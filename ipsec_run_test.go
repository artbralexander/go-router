package main

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// lockedXFRM lets a test read a fake kernel that an engine's goroutines use.
type lockedXFRM struct {
	mu sync.Mutex
	*fakeXFRM
}

func (k *lockedXFRM) AddSA(s espSA) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.fakeXFRM.AddSA(s)
}
func (k *lockedXFRM) UpdateSA(s espSA) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.fakeXFRM.UpdateSA(s)
}
func (k *lockedXFRM) DelSA(a netip.Addr, s uint32) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.fakeXFRM.DelSA(a, s)
}
func (k *lockedXFRM) Usage(a netip.Addr, s uint32) (espUsage, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.fakeXFRM.Usage(a, s)
}
func (k *lockedXFRM) count() int { k.mu.Lock(); defer k.mu.Unlock(); return len(k.sas) }

// Two runners over real UDP sockets on 127.0.0.1 and 127.0.0.2.
func TestIPsecRunnerSockets(t *testing.T) {
	t.Parallel()
	addrs := []string{"127.0.0.1", "127.0.0.2"}
	ports := map[string]map[uint16]netip.AddrPort{}
	var pmu sync.Mutex
	var ends []*ipsecRunner
	var routers []*Router
	var kern []*lockedXFRM
	for i, a := range addrs {
		k := &lockedXFRM{fakeXFRM: &fakeXFRM{sas: map[string]espSA{}, use: map[string]*espUsage{}, policies: map[string]ipsecPolicies{}, seen: map[string]bool{},
			born: map[string]time.Time{}, now: time.Now, t: t}}
		x := newIPsecRunner(k, func() {})
		x.engine.env.Local = func(*ikeConnConf) (netip.Addr, error) { return netip.MustParseAddr(a), nil }
		x.listen = func(at netip.AddrPort, _ string, _ bool) (net.PacketConn, error) {
			if at.Addr().Is6() {
				return nil, errors.New("no IPv6 here")
			}
			pc, err := net.ListenPacket("udp4", a+":0")
			if err != nil {
				return nil, err
			}
			pmu.Lock()
			defer pmu.Unlock()
			if ports[a] == nil {
				ports[a] = map[uint16]netip.AddrPort{}
			}
			ports[a][at.Port()] = pc.LocalAddr().(*net.UDPAddr).AddrPort()
			return &portMapConn{PacketConn: pc, me: a, port: at.Port(), ports: ports, mu: &pmu}, nil
		}
		x.binder = newVRFBinder("ipsec", nil, x.open)
		x.binder.set(svcVRFs{svcVRFDefault})
		r := &Router{st: newUnitState(), super: newSupervisor(false), ctx: t.Context()}
		if err := r.openIPsec(x, func() {}); err != nil {
			t.Fatal(err)
		}
		routers = append(routers, r)
		if s := x.binder.listeners(svcVRFs{svcVRFDefault}); len(s) != 1 || s[0].State != "listening" {
			if strings.Contains(fmt.Sprint(s), "assign") {
				t.Skip("no 127.0.0.2 here")
			}
			t.Fatal(s)
		}
		c := testIKEConf()
		c.Remote, c.Passive = netip.MustParseAddr(addrs[1-i]), i == 1
		x.engine.Configure([]ikeConnConf{c}, ikeGlobals{}.of(nil))
		ends, kern = append(ends, x), append(kern, k)
		t.Cleanup(x.binder.closeAll)
	}
	deadline := time.Now().Add(20 * time.Second)
	for kern[0].count() != 2 || kern[1].count() != 2 {
		if time.Now().After(deadline) {
			a, _ := ends[0].engine.Status()
			b, _ := ends[1].engine.Status()
			t.Fatalf("no tunnel: %+v\n%+v", a, b)
		}
		for _, x := range ends {
			x.engine.Tick()
		}
		time.Sleep(20 * time.Millisecond)
	}
	st := ends[0].status()
	if !st.Tunnels[0].Up || st.Tunnels[0].State != "UP" || len(st.Tunnels[0].IKE[0].Children) != 1 {
		t.Fatalf("%+v", st)
	}
	// A stop tells the peer, whose SAs end long before its liveness check: the sockets must
	// still be open then.
	began := time.Now()
	routers[0].stopUnit("ipsec")
	if n := kern[1].count(); n != 0 {
		t.Errorf("the peer still has %d SAs: nobody told it", n)
	}
	if d := time.Since(began); d >= ipsecGoodbye {
		t.Errorf("the stop took %v although the peer answered", d)
	}
	if len(ends[0].socks) != 0 {
		t.Error("the sockets are still open")
	}
	routers[1].stopUnit("ipsec")
	if kern[0].count()+kern[1].count() != 0 {
		t.Error("SAs left after a shutdown")
	}
}

// portMapConn makes sockets on free ports look like ones on 500 and 4500.
type portMapConn struct {
	net.PacketConn
	me    string
	port  uint16
	ports map[string]map[uint16]netip.AddrPort
	mu    *sync.Mutex
}

func (c *portMapConn) ReadFrom(b []byte) (int, net.Addr, error) {
	n, from, err := c.PacketConn.ReadFrom(b)
	if err != nil {
		return n, from, err
	}
	src := from.(*net.UDPAddr).AddrPort()
	c.mu.Lock()
	defer c.mu.Unlock()
	for a, m := range c.ports {
		for p, real := range m {
			if real == src {
				return n, &svcAddr{UDPAddr: net.UDPAddrFromAddrPort(netip.AddrPortFrom(netip.MustParseAddr(a), p)), local: netip.MustParseAddr(c.me)}, nil
			}
		}
	}
	return n, from, nil
}

func (c *portMapConn) WriteTo(b []byte, to net.Addr) (int, error) {
	a := to.(*svcAddr).AddrPort()
	c.mu.Lock()
	real, ok := c.ports[a.Addr().Unmap().String()][a.Port()]
	c.mu.Unlock()
	if !ok {
		return 0, errors.New("nobody there")
	}
	return c.PacketConn.WriteTo(b, net.UDPAddrFromAddrPort(real))
}

type testCertStore struct {
	roots   *x509.CertPool
	key     crypto.Signer
	cert    *x509.Certificate
	revoked func() error
}

func (s *testCertStore) request(string) []byte { return []byte{4} }
func (s *testCertStore) sign(_, kind string, signed []byte, hashes []uint16) ([][]byte, uint8, []byte, error) {
	if ikeKeyKind(s.key.Public()) != kind {
		return nil, 0, nil, errors.New("wrong kind of key")
	}
	m, sig, err := ikeSign(s.key, signed, hashes)
	return [][]byte{s.cert.Raw}, m, sig, err
}
func (s *testCertStore) verify(_, kind string, id ikeID, ps []ikePayload, method uint8, signed, sig []byte, now time.Time) (func() error, error) {
	chains, err := verifyIKECert(s.roots, id, ps, now)
	if err != nil {
		return nil, err
	}
	leaf := chains[0][0]
	if ikeKeyKind(leaf.PublicKey) != kind {
		return nil, errors.New("wrong kind of key")
	}
	if err := ikeVerify(leaf.PublicKey, method, signed, sig); err != nil || s.revoked == nil {
		return nil, err
	}
	return s.revoked, s.revoked()
}
func (s *testCertStore) subject(string) (ikeID, error) {
	return ikeID{Type: ikeIDDN, Data: string(s.cert.RawSubject)}, nil
}

func TestIKECertificates(t *testing.T) {
	good, evil := newIKETestCA(t, "good CA"), newIKETestCA(t, "evil CA")
	ec, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	rs, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(good.cert)
	store := func(ca *ikeTestCA, k crypto.Signer, name string) *testCertStore {
		return &testCertStore{roots: pool, key: k, cert: ca.issue(t, k, name, nil)}
	}
	fqdn := func(s string) ikeID { return ikeID{ikeIDFQDN, s} }
	for _, tc := range []struct {
		name   string
		a, b   *testCertStore
		ka, kb string // the kinds the ends claim
		ida    ikeID
		wantA  ikeIDMatch // what B wants A to be
		ok     bool
	}{
		{"ecdsa and rsa, names", store(good, ec, "a.example.com"), store(good, rs, "b.example.com"), ikeAuthEC, ikeAuthRSA, fqdn("a.example.com"), ikeIDMatch{Dom: "example.com"}, true},
		{"subject as identity", store(good, ec, "a.example.com"), store(good, rs, "b.example.com"), ikeAuthEC, ikeAuthRSA, ikeID{Type: ikeIDDN}, ikeIDMatch{Any: true}, true},
		{"another CA", store(evil, ec, "a.example.com"), store(good, rs, "b.example.com"), ikeAuthEC, ikeAuthRSA, fqdn("a.example.com"), ikeIDMatch{Any: true}, false},
		{"a name the certificate lacks", store(good, ec, "a.example.com"), store(good, rs, "b.example.com"), ikeAuthEC, ikeAuthRSA, fqdn("c.example.com"), ikeIDMatch{Any: true}, false},
		{"a peer that is not wanted", store(good, ec, "a.example.com"), store(good, rs, "b.example.com"), ikeAuthEC, ikeAuthRSA, fqdn("a.example.com"), ikeIDMatch{ID: fqdn("x.example.com")}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			n := newIKEPair(t, 1, func(i int, c *ikeConnConf) { c.Disabled = true })
			n.ends[0].e.certs, n.ends[1].e.certs = tc.a, tc.b
			edit := func(i int, c *ikeConnConf) {
				c.TrustPoint, c.PSKLocal, c.PSKRemote, c.Passive = "T", nil, nil, i == 1
				if i == 0 {
					c.AuthLocal, c.AuthRemote, c.LocalID = tc.ka, tc.kb, tc.ida
				} else {
					c.AuthLocal, c.AuthRemote, c.LocalID = tc.kb, tc.ka, fqdn("b.example.com")
					c.RemoteIDs = []ikeIDMatch{tc.wantA}
				}
			}
			n.ends[0].configure(edit)
			n.ends[1].configure(edit)
			if tc.ok {
				n.until(20*time.Second, "one SA and traffic", n.settled)
				return
			}
			n.run(40 * time.Second)
			if len(n.ends[0].k.sas)+len(n.ends[1].k.sas) != 0 {
				t.Fatal("a tunnel came up")
			}
			t.Log(n.ends[1].conn().lastErr)
		})
	}
}

func TestIPsecLinks(t *testing.T) {
	const out = `[{"ifname":"Tunnel1","link":"WAN","ifalias":"bgprouter:ipsec","mtu":1422,"linkinfo":{"info_kind":"xfrm","info_data":{"if_id":"0x42001234"}}},
{"ifname":"ipsec0","link":null,"mtu":1500,"linkinfo":{"info_kind":"xfrm","info_data":{"if_id":7}}}]`
	l, err := parseXfrmLinks([]byte(out))
	if err != nil || !reflect.DeepEqual(l, map[string]xfrmLink{"Tunnel1": {ipsecAlias, 0x42001234, "WAN", 1422}, "ipsec0": {"", 7, "", 1500}}) {
		t.Fatal(l, err)
	}
	try := func(name string, id uint32, vrf string) (string, error) {
		var cmds []string
		err := ensureXfrmLink(name, id, vrf, 1400, func(a ...string) ([]byte, error) {
			if a[1] == "-j" {
				return []byte(out), nil
			}
			cmds = append(cmds, strings.Join(a[2:], " "))
			return nil, nil
		})
		return strings.Join(cmds, "; "), err
	}
	for _, x := range []struct {
		name string
		id   uint32
		vrf  string
		want string
	}{
		{"Tunnel1", 0x42001234, "WAN", "set dev Tunnel1 mtu 1400 up"}, // kept, with its routes
		{"Tunnel1", 0x42001234, "", "delete dev Tunnel1; add name Tunnel1 type xfrm if_id 1107300916; set dev Tunnel1 alias bgprouter:ipsec mtu 1400 up"},
		{"Tunnel2", 0x42000001, "WAN", "add name Tunnel2 type xfrm dev WAN if_id 1107296257; set dev Tunnel2 alias bgprouter:ipsec mtu 1400 up"},
	} {
		if got, err := try(x.name, x.id, x.vrf); got != x.want || err != nil {
			t.Errorf("%s: %q %v, want %q", x.name, got, err, x.want)
		}
	}
	if got, err := try("ipsec0", 0x42000001, ""); err == nil || got != "" {
		t.Error("somebody else's interface was taken:", got)
	}
}

func TestIPsecGuardRoutes(t *testing.T) {
	msg := func(typ, proto uint8, table uint32, p string, via ...int) []byte {
		pfx := netip.MustParsePrefix(p)
		fam := uint8(afINET)
		if pfx.Addr().Is6() {
			fam = afINET6
		}
		b := []byte{fam, uint8(pfx.Bits()), 0, 0, 0, proto, 0, typ, 0, 0, 0, 0}
		b = rtattr(b, rtaTable, nlU32(table))
		if pfx.Bits() > 0 {
			b = rtattr(b, rtaDst, pfx.Addr().AsSlice())
		}
		if len(via) == 1 {
			return rtattr(b, rtaOif, nlU32(uint32(via[0])))
		}
		var mp []byte
		for _, i := range via {
			mp = binary.NativeEndian.AppendUint16(mp, 16)
			mp = append(mp, 0, 0)
			mp = append(mp, nlU32(uint32(i))...)
			mp = rtattr(mp, rtaGateway, []byte{10, 0, 0, 1})
		}
		if via != nil {
			b = rtattr(b, rtaMultipath, mp)
		}
		return b
	}
	for _, x := range []struct {
		b   []byte
		ok  bool
		via []int
	}{
		{msg(rtnUnicast, 186, 254, "10.2.0.0/16", 5), true, []int{5}},
		{msg(rtnUnicast, 186, 1001, "0.0.0.0/0", 5, 6), true, []int{5, 6}},
		{msg(rtnUnicast, 2, 254, "2001:db8:1::/64", 7), true, []int{7}},
		{msg(rtnUnicast, 2, 254, "fe80::/64", 7), false, nil},
		{msg(rtnUnicast, 2, 255, "10.0.0.1/32", 7), false, nil},
		{msg(rtnBlackhole, 4, 254, "10.0.0.0/8"), false, nil},
	} {
		g, guard, via, ok := ipsecRouteVia(x.b)
		if ok != x.ok || guard || !slices.Equal(via, x.via) {
			t.Errorf("%x: %v %v %v %v", x.b, g, guard, via, ok)
		}
		if !ok {
			continue
		}
		// the guard made from it is recognised when read back, and is no other route
		m := ipsecGuardMsg(g)
		if m[7] != rtnUnreachable || m[5] != rtprotIPsecGuard {
			t.Errorf("guard message %x", m)
		}
		if back, guard, _, ok := ipsecRouteVia(m); !ok || !guard || back != g {
			t.Errorf("%v read back as %v %v %v", g, back, guard, ok)
		}
	}
}

func TestIPsecHeld(t *testing.T) {
	c := ipsecParse(t, ipsecTestConfig)
	if got := ipsecTunnels(c); !slices.Equal(got, []string{"Tunnel1", "Tunnel2"}) {
		t.Fatal(got)
	}
	if ipsecHeld("Tunnel1") {
		t.Error("held without a stop")
	}
}

func TestIPsecFirewall(t *testing.T) {
	c := ipsecParse(t, strings.Replace(ipsecTestConfig, "\nend\n", "\nfirewall\n input-policy drop\n!\nend\n", 1))
	all := strings.Join(controlPlaneRules(c), "\n")
	for _, want := range []string{"ip saddr 198.51.100.1/32 udp dport { 500, 4500 }", "ip saddr 198.51.100.1/32 meta l4proto 50", "ip6 saddr 2001:db8:1::1/128 udp dport { 500, 4500 }"} {
		if !strings.Contains(all, want) {
			t.Errorf("no rule %q in\n%s", want, all)
		}
	}
	if strings.Contains(all, "l4proto 47") {
		t.Error("GRE is open for an IPsec tunnel")
	}
}

func TestIPsecOnVPP(t *testing.T) {
	c := ipsecParse(t, strings.Replace(ipsecTestConfig, "interface Tunnel1\n", "interface eth1\n vrf forwarding WAN\n ip address 192.0.2.1 255.255.255.0\n!\ninterface Tunnel1\n", 1))
	c.VPP = &VPPConfig{}
	if why := vppTunnelModes(c)["Tunnel1"]; !strings.Contains(why, "IPsec runs in the kernel") {
		t.Error(why)
	}
	got := map[string]string{}
	tunnelVPPModes(c, func(n, why string) { got[n] = why })
	if !strings.Contains(got["eth1"], "source of Tunnel1") {
		t.Errorf("the outside port stays in VPP: %v", got)
	}
}

func TestCLICryptoShow(t *testing.T) {
	_, c, out := newFakeRouter(t)
	now := time.Date(2030, 1, 1, 12, 0, 0, 0, time.UTC)
	c.clock = func() time.Time { return now }
	st := IPsecStatus{Tunnels: []IPsecTunnelStatus{
		{Name: "Tunnel1", Profile: "PARTNER", FVRF: "WAN", Local: "192.0.2.1", Remote: "198.51.100.1", IfID: 0x42001234, State: "UP", Up: true, Since: now.Add(-time.Hour), MTU: 1422,
			IKE: []IKESAStatus{{State: "READY", Initiator: true, SPILocal: "0011223344556677", SPIRemote: "8899aabbccddeeff", Local: "192.0.2.1:4500", Remote: "198.51.100.1:4500", NAT: "the peer",
				Suite: "aes-gcm-256/prf-sha384/group20", RemoteID: "vpn.example.com", RemoteAuth: "pre-share", LocalAuth: "pre-share", Fragments: true, Created: now.Add(-time.Hour), Rekey: now.Add(time.Hour), Expires: now.Add(2 * time.Hour), Heard: now.Add(-3 * time.Second),
				Children: []ChildSAStatus{{SPIIn: 0x11223344, SPIOut: 0x55667788, Suite: "aes-gcm-256", Encap: "ESP in UDP", Carries: "IPv4", Replay: 1024, Created: now.Add(-time.Minute), Rekey: now.Add(30 * time.Minute), Expires: now.Add(time.Hour), InPackets: 7, InBytes: 700, OutPackets: 9, OutBytes: 900}}}}},
		{Name: "Tunnel2", Profile: "CLOUD", Remote: "203.0.113.1", State: "DOWN", Error: "the peer refused: AUTHENTICATION_FAILED", ErrorAt: now.Add(-10 * time.Second)},
	}}
	cleared := ""
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/crypto/ipsec", func(w http.ResponseWriter, _ *http.Request) { _ = json.NewEncoder(w).Encode(st) })
	mux.HandleFunc("POST /api/crypto/ipsec/clear", func(w http.ResponseWriter, r *http.Request) { cleared = r.URL.RawQuery })
	srv := httptest.NewServer(mux)
	defer srv.Close()
	c.api = strings.TrimPrefix(srv.URL, "http://")
	wantLines(t, cliRun(t, c, out, "show crypto ikev2 sa"), "192.0.2.1:4500", "READY", "initiator", "WAN/none", "aes-gcm-256/prf-sha384/group20")
	wantLines(t, cliRun(t, c, out, "show crypto ikev2 sa detailed"), "Remote identity: vpn.example.com", "NAT: the peer", "peer last heard: 3s ago", "rekey in: 1h0m0s")
	wantLines(t, cliRun(t, c, out, "show crypto ipsec sa"), "inbound spi: 0x11223344, outbound spi: 0x55667788", "#pkts encaps: 9 (900 bytes)", "no SAs: what is routed into the tunnel is dropped")
	if s := cliRun(t, c, out, "show crypto ipsec sa interface Tunnel2"); strings.Contains(s, "Tunnel1") || !strings.Contains(s, "Tunnel2") {
		t.Error(s)
	}
	wantLines(t, cliRun(t, c, out, "show crypto session"), "Session status: UP", "Phase1_id: vpn.example.com", "Last error: the peer refused: AUTHENTICATION_FAILED (10s ago)")
	for cmd, want := range map[string]string{"clear crypto sa": "what=sa", "clear crypto ikev2 sa interface Tunnel1": "interface=Tunnel1&what=ike", "clear crypto session": "what=ike"} {
		if cliRun(t, c, out, cmd); cleared != want {
			t.Errorf("%s: %q, want %q", cmd, cleared, want)
		}
	}
}

// Nothing the show commands or the debug log print may hold a key.
func TestIPsecStatusHasNoSecrets(t *testing.T) {
	n := newIKEPair(t, 3, nil)
	n.until(20*time.Second, "one SA and traffic", n.settled)
	st, _ := n.ends[0].e.Status()
	b, _ := json.Marshal(st)
	text := string(b) + n.ends[0].log.String() + n.ends[1].log.String()
	var secrets [][]byte
	secrets = append(secrets, n.ends[0].conn().conf.PSKLocal)
	for _, s := range n.ends[0].k.sas {
		secrets = append(secrets, s.Encr)
	}
	k := n.ends[0].conn().sas[0].keys
	secrets = append(secrets, k.D, k.Ei, k.Er, k.Pi, k.Pr)
	for _, s := range secrets {
		if len(s) == 0 {
			t.Fatal("no secret to look for")
		}
		if strings.Contains(text, string(s)) || strings.Contains(strings.ToLower(text), fmt.Sprintf("%x", []byte(s))) || bytes.Contains([]byte(text), s) {
			t.Error("a secret is shown")
		}
	}
}

// A tunnel that is shut down refuses its networks and static routes instead of leaving
// them to the default route.
func TestIPsecShutGuards(t *testing.T) {
	text := `router-id 10.0.0.1
vrf definition IN
!
crypto ikev2 keyring K
 peer any
  address 0.0.0.0 0.0.0.0
  pre-shared-key a-long-key-with-many-characters
!
crypto ikev2 profile P
 match identity remote address 198.51.100.1
 authentication local pre-share
 authentication remote pre-share
 keyring local K
!
crypto ipsec profile P
 set ikev2-profile P
!
interface Tunnel1
 ip address 10.0.0.1 255.255.255.252
 ipv6 address 2001:db8:ff::1/64
 tunnel source 192.0.2.1
 tunnel destination 198.51.100.1
 tunnel mode ipsec ipv4
 tunnel protection ipsec profile P
 shutdown
!
interface Tunnel2
 vrf forwarding IN
 ip address 10.0.1.1 255.255.255.252
 tunnel source 192.0.2.1
 tunnel destination 198.51.100.2
 tunnel mode ipsec ipv4
 tunnel protection ipsec profile P
 shutdown
!
ip route 0.0.0.0 0.0.0.0 192.0.2.254
ip route 10.2.0.0 255.255.0.0 Tunnel1
ip route 10.3.0.0 255.255.0.0 10.0.0.2
ip route 10.3.0.0 255.255.0.0 Null0 250
ip route vrf IN 10.4.0.0 255.255.0.0 Tunnel2
`
	table := func(v string) uint32 { return map[string]uint32{"IN": 1000}[v] }
	got := map[string]bool{}
	for _, g := range ipsecShutGuards(ipsecParse(t, text), table) {
		got[fmt.Sprint(g.Table, " ", g.Prefix)] = true
	}
	want := []string{"254 10.0.0.0/30", "254 2001:db8:ff::/64", "254 10.2.0.0/16", "254 10.3.0.0/16", "1000 10.0.1.0/30", "1000 10.4.0.0/16"}
	for _, w := range want {
		if !got[w] {
			t.Errorf("no guard %s", w)
		}
	}
	if len(got) != len(want) {
		t.Errorf("guards %v", got)
	}
	if g := ipsecShutGuards(ipsecParse(t, strings.ReplaceAll(text, " shutdown\n", "")), table); len(g) != 0 {
		t.Errorf("guards of tunnels that are not shut: %v", g)
	}
}

// Typed by hand, "tunnel mode ipsec" and "tunnel protection" come one after the other.
func TestCLIIPsecTunnelTypedLineByLine(t *testing.T) {
	base := `router-id 10.0.0.1
crypto ikev2 keyring K
 peer any
  address 0.0.0.0 0.0.0.0
  pre-shared-key a-long-key-with-many-characters
!
crypto ikev2 profile P
 match identity remote address 198.51.100.1
 authentication local pre-share
 authentication remote pre-share
 keyring local K
!
crypto ipsec profile P
 set ikev2-profile P
`
	src, dst, addr := "tunnel source 192.0.2.1", "tunnel destination 198.51.100.1", "ip address 10.0.0.1 255.255.255.252"
	mode, prot := "tunnel mode ipsec ipv4", "tunnel protection ipsec profile P"
	for _, lines := range [][]string{{addr, src, dst, mode, prot}, {src, dst, prot, mode, addr}, {mode, prot, src, dst, addr}} {
		g := newModelRig(t, base)
		g.mustApply(t, append(append([]string{"interface Tunnel1"}, lines...), "end")...)
		if c := g.r.config(); len(ipsecTunnels(c)) != 1 {
			t.Errorf("%v: no tunnel", lines)
		}
		if bad := refusals(g.session(t, "interface Tunnel1", "no "+prot, "end")); len(bad) == 0 {
			t.Error("a tunnel without protection was accepted")
		} else if !strings.Contains(strings.Join(bad, " "), "needs \"tunnel protection") {
			t.Errorf("refused with %v", bad)
		}
	}
}

// Guards of a tunnel that is removed go at once, also when it was only shut down before or
// the router has just started; those of a tunnel that comes back stay for a while.
func TestIPsecGuardsGone(t *testing.T) {
	g := func(s string) ipsecGuard { return ipsecGuard{254, netip.MustParsePrefix(s)} }
	net1, route, net2 := g("10.0.0.0/30"), g("10.2.0.0/16"), g("10.0.1.0/30")
	all := []ipsecGuard{net1, route, net2}
	for _, tc := range []struct {
		name     string
		was, now ipsecGuardSets
		gone     []ipsecGuard
		later    bool
	}{
		{"no shutdown", ipsecGuardSets{[]ipsecGuard{net1, route}, all}, ipsecGuardSets{nil, all}, nil, true},
		{"removed while shut", ipsecGuardSets{[]ipsecGuard{net1, route}, all}, ipsecGuardSets{nil, []ipsecGuard{net2}}, []ipsecGuard{net1, route}, false},
		{"removed after no shutdown", ipsecGuardSets{nil, all}, ipsecGuardSets{nil, []ipsecGuard{net2}}, []ipsecGuard{net1, route}, false},
		{"its route removed", ipsecGuardSets{[]ipsecGuard{net1, route}, all}, ipsecGuardSets{[]ipsecGuard{net1}, []ipsecGuard{net1, net2}}, []ipsecGuard{route}, false},
		{"nothing changes", ipsecGuardSets{[]ipsecGuard{net1}, all}, ipsecGuardSets{[]ipsecGuard{net1}, all}, nil, false},
	} {
		if gone, later := tc.was.gone(tc.now); !slices.Equal(gone, tc.gone) || later != tc.later {
			t.Errorf("%s: %v at once, later %v", tc.name, gone, later)
		}
	}
}

// The same through the unit, which the router makes anew for every change: shut, no
// shutdown, a route more, the tunnel removed.
func TestIPsecGuardUnit(t *testing.T) {
	kernel := map[netip.Prefix]bool{}
	write := ipsecWriteGuards
	ipsecWriteGuards = func(list []ipsecGuard, add bool) error {
		for _, g := range list {
			if delete(kernel, g.Prefix); add {
				kernel[g.Prefix] = true
			}
		}
		return nil
	}
	defer func() { ipsecWriteGuards = write; ipsecGuarded.Store(nil); ipsecGuardsAt.Store(nil) }()
	cfg := func(shut bool, routes ...string) *Config {
		c := &Config{Interfaces: []InterfaceConf{{Name: "Tunnel1", Shutdown: shut, Addresses: []string{"10.0.0.1/30"}, GRE: &GREConfig{Mode: "ipsec-ipv4"}}}}
		for _, p := range routes {
			c.StaticRoutes = append(c.StaticRoutes, StaticRoute{Prefix: p, Interface: "Tunnel1"})
		}
		return c
	}
	r := &Router{st: &unitState{stops: map[string]func(){}}}
	step := func(name string, c *Config, want int, timer bool) {
		t.Helper()
		ipsecGuardsAt.Store(nil)
		if err := r.ipsecGuardUnit().update(nil, c); err != nil {
			t.Fatal(err)
		}
		if len(kernel) != want || (ipsecGuardsAt.Load() != nil) != timer {
			t.Errorf("%s: guards %v, timer %v", name, kernel, ipsecGuardsAt.Load() != nil)
		}
	}
	if err := r.ipsecGuardUnit().start(cfg(false, "10.2.0.0/16")); err != nil || len(kernel) != 0 {
		t.Fatal(err, kernel)
	}
	step("another route", cfg(false, "10.2.0.0/16", "10.99.0.0/16"), 0, false)
	step("shutdown", cfg(true, "10.2.0.0/16", "10.99.0.0/16"), 3, false)
	step("one route less", cfg(true, "10.99.0.0/16"), 2, false)
	step("no shutdown", cfg(false, "10.99.0.0/16"), 2, true) // until the timer
	r.st.stops["ipsec-guards"]()                             // no interface Tunnel1
	if len(kernel) != 0 {
		t.Errorf("left after the tunnel's removal: %v", kernel)
	}
}
