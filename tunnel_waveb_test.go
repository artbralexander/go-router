package main

import (
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// Wave B tunnels: Ethernet over GRE, VXLAN and GENEVE interfaces, keepalives, host
// name destinations, multipoint GRE with NHRP (DMVPN).

const waveBIOS = `router-id 192.0.2.1
interface eth1
 ip address 192.0.2.1 255.255.255.0
 ipv6 address 2001:db8:f::1/64
!
interface Loopback0
 ip address 198.51.100.1 255.255.255.255
!
bridge 1 protocol ieee
!
interface Tunnel1
 tunnel mode ethernet gre ipv4
 tunnel source eth1
 tunnel destination 192.0.2.2
 tunnel key 5
 bridge-group 1
!
interface Tunnel2
 tunnel mode ethernet gre ipv6
 tunnel source 2001:db8:f::1
 tunnel destination 2001:db8:f::2
 ip address 10.0.2.1 255.255.255.0
!
interface vxlan100
 vxlan vni 100
 vxlan source Loopback0
 vxlan ingress-replication 192.0.2.2
 vxlan ingress-replication 192.0.2.3
 vxlan udp-port 8472
 mtu 1450
 bridge-group 1
!
interface vxlan200
 vxlan vni 200
 vxlan source eth1
 vxlan mcast-group 239.1.1.1
 vxlan ttl 16
!
interface geneve7
 geneve vni 7
 geneve destination 192.0.2.9
 ip address 10.0.7.1 255.255.255.252
!
interface Tunnel3
 tunnel source eth1
 tunnel destination peer.example.net
 keepalive 5 3
 ip address 10.0.3.1 255.255.255.252
!
interface Tunnel10
 tunnel mode gre multipoint
 tunnel source eth1
 tunnel key 42
 ip address 10.255.0.2 255.255.255.0
 ip nhrp network-id 1
 ip nhrp authentication s3cret
 ip nhrp holdtime 600
 ip nhrp nhs 10.255.0.1 nbma 192.0.2.254
 ip nhrp shortcut
`

func TestTunnelWaveBIOS(t *testing.T) {
	c, err := parseIOS(waveBIOS)
	if err != nil {
		t.Fatal(err)
	}
	by := map[string]*GREConfig{}
	for _, ic := range c.Interfaces {
		by[ic.Name] = ic.GRE
	}
	if g := by["Tunnel1"]; g == nil || g.Mode != "gretap" || c.L2.port("Tunnel1").BridgeGroup != 1 {
		t.Fatalf("Tunnel1 %+v", g)
	}
	if g := by["vxlan100"]; g == nil || g.Mode != "vxlan" || g.VNI != 100 || !reflect.DeepEqual(g.Peers, []string{"192.0.2.2", "192.0.2.3"}) || g.Port != 8472 {
		t.Fatalf("vxlan100 %+v", g)
	}
	if g := by["geneve7"]; g == nil || g.Mode != "geneve" || g.Destination != "192.0.2.9" {
		t.Fatalf("geneve7 %+v", g)
	}
	if g := by["Tunnel3"]; g.Destination != "peer.example.net" || *g.Keepalive != (GREKeepalive{5, 3}) {
		t.Fatalf("Tunnel3 %+v", g)
	}
	n := by["Tunnel10"].NHRP
	if n == nil || n.NetworkID != 1 || n.Auth != "s3cret" || n.Holdtime != 600 || !n.Shortcut || n.NHS[0] != (NHRPServer{"10.255.0.1", "192.0.2.254"}) {
		t.Fatalf("nhrp %+v", n)
	}
	out := renderIOS(c)
	d, err := parseIOS(out)
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	named := func(c *Config) map[string]InterfaceConf {
		m := map[string]InterfaceConf{}
		for _, ic := range c.Interfaces {
			m[ic.Name] = ic
		}
		return m
	}
	if renderIOS(d) != out || !reflect.DeepEqual(named(c), named(d)) {
		t.Fatalf("round trip differs:\n%s\n---\n%s", out, renderIOS(d))
	}
	for _, want := range []string{" tunnel mode ethernet gre ipv4\n", " vxlan ingress-replication 192.0.2.3\n", " keepalive 5 3\n", " ip nhrp nhs 10.255.0.1 nbma 192.0.2.254\n", " geneve vni 7\n"} {
		if !strings.Contains(out, want) {
			t.Errorf("no %q in\n%s", want, out)
		}
	}
	if red, _ := redactLine(" ip nhrp authentication s3cret"); strings.Contains(red, "s3cret") {
		t.Fatal(red)
	}
}

func TestTunnelWaveBValidation(t *testing.T) {
	base := "router-id 192.0.2.1\ninterface eth1\n ip address 192.0.2.1 255.255.255.0\n!\n"
	for _, bad := range []string{
		"interface Tunnel1\n tunnel source eth1\n tunnel destination 192.0.2.2\n bridge-group 1\n",     // L2 port on a routed tunnel
		"interface vxlan5\n vxlan source eth1\n vxlan ingress-replication 192.0.2.2\n",                 // no VNI
		"interface vxlan5\n vxlan vni 5\n vxlan source eth1\n vxlan ingress-replication 2001:db8::1\n", // family
		"interface vxlan5\n vxlan vni 5\n vxlan source eth1\n vxlan mcast-group 192.0.2.7\n",           // not multicast
		"interface vxlan5\n vxlan vni 5\n vxlan source eth1\n vxlan mcast-group 239.1.1.1\n vxlan ingress-replication 192.0.2.2\n",
		"interface vxlan5\n vxlan vni 5\n vxlan source eth1\n!\ninterface vxlan6\n vxlan vni 5\n vxlan source eth1\n", // same VNI
		"interface Tunnel5\n vxlan vni 5\n vxlan source eth1\n",                                                       // name
		"interface vxlan5\n tunnel source eth1\n tunnel destination 192.0.2.2\n",                                      // name for a GRE
		"interface geneve1\n geneve vni 1\n",                                                                          // no destination
		"interface Tunnel1\n tunnel mode gre ipv6\n tunnel source 2001:db8::1\n tunnel destination 2001:db8::2\n keepalive 10 3\n",
		"interface Tunnel1\n tunnel source eth1\n tunnel destination bad_name!\n",
		"interface Tunnel1\n tunnel mode gre multipoint\n tunnel source eth1\n ip address 10.0.0.1 255.255.255.0\n", // no NHRP
		"interface Tunnel1\n tunnel mode gre multipoint\n tunnel source eth1\n tunnel destination 192.0.2.2\n ip address 10.0.0.1 255.255.255.0\n ip nhrp network-id 1\n",
		"interface Tunnel1\n tunnel mode gre multipoint\n tunnel source eth1\n ip address 10.0.0.1 255.255.255.0\n ip nhrp network-id 1\n ip nhrp nhs 10.0.0.254\n", // NHS without NBMA
		"interface Tunnel1\n tunnel mode gre multipoint\n tunnel source eth1\n ip address 10.0.0.1 255.255.255.0\n ip nhrp network-id 1\n ip nhrp authentication waytoolongkey\n",
		"interface Tunnel1\n tunnel source eth1\n tunnel destination 192.0.2.2\n ip address 10.0.0.1 255.255.255.0\n ip nhrp network-id 1\n ip nhrp redirect\n",
		"interface Tunnel1\n tunnel mode gre multipoint\n tunnel source eth1\n ipv6 address 2001:db8:9::1/64\n ip nhrp network-id 1\n", // no IPv4
		"interface Tunnel1\n tunnel source eth1\n tunnel destination 192.0.2.2\n ip address 10.0.0.1 255.255.255.0\n keepalive 0 3\n",
	} {
		if _, err := parseIOS(base + bad); err == nil {
			t.Errorf("accepted:\n%s", bad)
		}
	}
	// EVPN owns its VNIs and device names
	evpn := base + "router bgp 65000\n address-family l2vpn evpn\n  advertise-all-vni\n  vni 100\n"
	if _, err := parseIOS(evpn + "!\ninterface vxlan5\n vxlan vni 100\n vxlan source eth1\n"); err == nil {
		t.Error("EVPN VNI accepted")
	}
}

func TestTunnelWaveBCreate(t *testing.T) {
	c, err := parseIOS(waveBIOS)
	if err != nil {
		t.Fatal(err)
	}
	var cmds []string
	run := func(args ...string) ([]byte, error) {
		if args[1] == "-j" {
			return []byte(`[{"ifname":"vxlan9","ifalias":"bgprouter:gre","linkinfo":{"info_kind":"vxlan"}},{"ifname":"vxlan10100","linkinfo":{"info_kind":"vxlan"}}]`), nil
		}
		if args[0] == "bridge" || args[2] == "add" || args[2] == "delete" {
			cmds = append(cmds, strings.Join(args, " "))
		}
		return nil, nil
	}
	if _, err := startGRE(c.Interfaces, run); err != nil {
		t.Fatal(err)
	}
	want := []string{
		"ip link delete dev vxlan9", // ours, left over; EVPN's vxlan10100 is not
		"ip link add name Tunnel1 type gretap local 192.0.2.1 remote 192.0.2.2 key 5",
		"ip link add name Tunnel2 type ip6gretap local 2001:db8:f::1 remote 2001:db8:f::2",
		"ip link add name vxlan100 type vxlan id 100 local 198.51.100.1 dstport 8472",
		"bridge fdb append 00:00:00:00:00:00 dev vxlan100 dst 192.0.2.2",
		"bridge fdb append 00:00:00:00:00:00 dev vxlan100 dst 192.0.2.3",
		"ip link add name vxlan200 type vxlan id 200 local 192.0.2.1 group 239.1.1.1 dev eth1 dstport 4789 ttl 16",
		"ip link add name geneve7 type geneve id 7 remote 192.0.2.9 dstport 6081",
		"ip link add name Tunnel3 type gre local 192.0.2.1 remote 0.0.0.1", // until the name resolves
		"ip link add name Tunnel10 type gre local 192.0.2.1 key 42",
	}
	if !reflect.DeepEqual(cmds, want) {
		t.Fatalf("%q", cmds)
	}
	if u := l2TunnelUnits(c); !reflect.DeepEqual(u, []string{"gre Tunnel1", "gre Tunnel2", "gre geneve7", "gre vxlan100", "gre vxlan200"}) {
		t.Fatal(u)
	}
}

func TestTunnelWaveBFirewallAndVPP(t *testing.T) {
	c, err := parseIOS(waveBIOS + "!\nfirewall\n input-policy drop\n")
	if err != nil {
		t.Fatal(err)
	}
	all := strings.Join(controlPlaneRules(c), "\n")
	for _, want := range []string{"ip saddr 192.0.2.2/32 meta l4proto 47", "ip saddr 192.0.2.3/32 udp dport 8472", "udp dport 4789", "ip saddr 192.0.2.9/32 udp dport 6081",
		"ip daddr 192.0.2.1/32 meta l4proto 47"} {
		if !strings.Contains(all, want) {
			t.Errorf("no %q in\n%s", want, all)
		}
	}
	if strings.Contains(all, "meta l4proto \n") || strings.Contains(all, "l4proto  ") {
		t.Errorf("empty protocol in\n%s", all)
	}
	v, err := parseIOS(`router-id 192.0.2.1
dataplane vpp
 port eth1 af-packet veth1
 port eth2 af-packet veth2
!
interface eth1
 ip address 192.0.2.1 255.255.255.0
!
interface eth2
 ip address 198.51.100.1 255.255.255.0
!
interface Tunnel1
 tunnel source eth1
 tunnel destination 192.0.2.2
 keepalive 10 3
 ip address 10.0.1.1 255.255.255.252
!
interface geneve1
 geneve vni 1
 geneve destination 198.51.100.7
 ip address 10.0.2.1 255.255.255.252
`)
	if err != nil {
		t.Fatal(err)
	}
	ports := vppPortModes(v)
	if !strings.Contains(ports["eth1"], "keepalive") || !strings.Contains(ports["eth2"], "towards geneve1: tunnel mode geneve") {
		t.Fatalf("%q", ports)
	}
	if tm := vppTunnelModes(v); !strings.Contains(tm["Tunnel1"], "keepalive") {
		t.Fatalf("%q", tm)
	}
}

// ---- keepalives and the monitor

func TestGREKeepalivePacket(t *testing.T) {
	l, r := netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("192.0.2.2")
	key := uint32(9)
	p := greKeepalivePacket(l, r, &key, 7)
	if len(p) != 20+8+20+8 || ipChecksum(p[:20]) != 0 || p[9] != 47 || p[20] != 0x20 || binary.BigEndian.Uint16(p[22:]) != 0x0800 {
		t.Fatalf("% x", p)
	}
	inner := p[28:]
	if ipChecksum(inner[:20]) != 0 || !isKeepaliveReply(inner, l, r, &key) {
		t.Fatal("the reflected inner packet is not recognised")
	}
	if isKeepaliveReply(inner, l, r, nil) || isKeepaliveReply(p, l, r, &key) || isKeepaliveReply(inner[:22], l, r, &key) {
		t.Fatal("accepted a packet that is not our reply")
	}
	s := newKAState(3)
	for i, want := range []bool{true, true, false, false} {
		s.tick()
		if s.up != want {
			t.Fatalf("tick %d: up %v", i, s.up)
		}
	}
	s.reply()
	if !s.up || s.missed != 0 {
		t.Fatal("a reply did not bring it up")
	}
}

type fakeTunnelOps struct {
	mu      sync.Mutex
	ups     []bool
	remotes []string
	addr    netip.Addr
	asked   []time.Time // lookups
	echo    bool        // the far end reflects keepalives
	conn    *fakeKAConn
}

func (f *fakeTunnelOps) setUp(_ string, up bool) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.ups = append(f.ups, up)
	return nil
}
func (f *fakeTunnelOps) setRemote(_, _, r string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.remotes = append(f.remotes, r)
	return nil
}
func (f *fakeTunnelOps) resolve(string, bool) (netip.Addr, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.asked = append(f.asked, time.Now())
	if !f.addr.IsValid() {
		return f.addr, errors.New("no such host")
	}
	return f.addr, nil
}
func (f *fakeTunnelOps) openKeepalive(string) (kaConn, error) {
	f.conn = &fakeKAConn{ops: f, in: make(chan []byte, 16), done: make(chan struct{})}
	return f.conn, nil
}
func (f *fakeTunnelOps) state() ([]bool, []string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]bool(nil), f.ups...), append([]string(nil), f.remotes...)
}

type fakeKAConn struct {
	ops  *fakeTunnelOps
	in   chan []byte
	done chan struct{}
	once sync.Once
}

func (c *fakeKAConn) send(pkt []byte, _ netip.Addr) error {
	c.ops.mu.Lock()
	echo := c.ops.echo
	c.ops.mu.Unlock()
	if echo {
		c.in <- append([]byte(nil), pkt[24:]...) // the far end decapsulates; we read the inner packet
	}
	return nil
}
func (c *fakeKAConn) recv(buf []byte) (int, error) {
	select {
	case p := <-c.in:
		return copy(buf, p), nil
	case <-c.done:
		return 0, io.EOF
	}
}
func (c *fakeKAConn) Close() error { c.once.Do(func() { close(c.done) }); return nil }

func TestTunnelMonitorKeepaliveAndResolution(t *testing.T) {
	ops := &fakeTunnelOps{echo: true, addr: netip.MustParseAddr("192.0.2.2")}
	g := GREConfig{Source: "192.0.2.1", Destination: "peer.example.net", Keepalive: &GREKeepalive{Period: 1, Retries: 2}}
	m := newTunnelMonitor("Tunnel9", g, ops, func() bool { return false })
	m.tick, m.resolveT = 20*time.Millisecond, 30*time.Millisecond
	done := make(chan struct{})
	go m.run(done)
	defer close(done)
	waitFor := func(what string, f func() bool) {
		t.Helper()
		for i := 0; i < 200; i++ {
			if f() {
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
		t.Fatalf("timed out: %s", what)
	}
	waitFor("resolved", func() bool {
		_, r := ops.state()
		rt, _ := tunnelRuntimeOf("Tunnel9")
		return len(r) == 1 && r[0] == "192.0.2.2" && rt.LineProtocolUp && rt.KeepaliveRcvd > 0
	})
	ops.mu.Lock()
	ops.echo = false
	ops.mu.Unlock()
	waitFor("down after unanswered keepalives", func() bool {
		u, _ := ops.state()
		return len(u) > 0 && !u[len(u)-1]
	})
	ops.mu.Lock()
	ops.echo, ops.addr = true, netip.MustParseAddr("192.0.2.3")
	ops.mu.Unlock()
	waitFor("up again at a new address", func() bool {
		u, r := ops.state()
		return len(u) > 1 && u[len(u)-1] && r[len(r)-1] == "192.0.2.3"
	})
}

// A tunnel whose first lookup fails, because the router's own forwarder or its uplink is not
// up yet, asks again soon; without an address it does not ask all the time.
func TestTunnelFirstLookupRetried(t *testing.T) {
	ops := &fakeTunnelOps{}
	g := GREConfig{Source: "192.0.2.1", Destination: "late.example.net"}
	m := newTunnelMonitor("Tunnel7", g, ops, func() bool { return false })
	if m.resolveT != time.Minute || m.retryT != time.Second {
		t.Fatalf("every %s, first %s", m.resolveT, m.retryT)
	}
	m.resolveT, m.retryT = 640*time.Millisecond, 10*time.Millisecond // the same ratio
	done := make(chan struct{})
	start := time.Now()
	go m.run(done)
	defer close(done)
	asked := func() []time.Time { ops.mu.Lock(); defer ops.mu.Unlock(); return slices.Clone(ops.asked) }
	waitFor(t, 10*time.Second, "nine lookups", func() bool { return len(asked()) >= 9 })
	at := asked()
	for i, wait := 1, 10*time.Millisecond; i < len(at); i, wait = i+1, min(2*wait, m.resolveT) {
		if d := at[i].Sub(at[i-1]); d < wait-time.Millisecond {
			t.Errorf("lookup %d after %s, want %s", i, d, wait)
		}
	}
	if u, _ := ops.state(); len(u) != 1 || u[0] {
		t.Errorf("the tunnel must be down, once: %v", u)
	}
	t.Logf("%d lookups in %s", len(at), time.Since(start))

	// resolves at the second lookup: long before the normal interval
	ops2 := &fakeTunnelOps{}
	m2 := newTunnelMonitor("Tunnel6", g, ops2, func() bool { return false })
	m2.resolveT, m2.retryT = time.Hour, 10*time.Millisecond
	done2 := make(chan struct{})
	go m2.run(done2)
	defer close(done2)
	waitFor(t, 5*time.Second, "the first lookup", func() bool { ops2.mu.Lock(); defer ops2.mu.Unlock(); return len(ops2.asked) > 0 })
	ops2.mu.Lock()
	ops2.addr = netip.MustParseAddr("192.0.2.2")
	ops2.mu.Unlock()
	waitFor(t, 10*time.Second, "the line protocol", func() bool { rt, _ := tunnelRuntimeOf("Tunnel6"); return rt.LineProtocolUp })
}

// ---- NHRP

// nhrpFuzzFix makes random bytes a candidate NHRP packet: right family, version, size
// and checksum, so that the parser's deeper paths are reached.
func nhrpFuzzFix(b []byte) []byte {
	if len(b) < nhrpFixedLen {
		return b
	}
	b = append([]byte(nil), b...)
	binary.BigEndian.PutUint16(b[0:], 1)
	binary.BigEndian.PutUint16(b[2:], 0x0800)
	b[16] = 1
	binary.BigEndian.PutUint16(b[10:], uint16(len(b)))
	binary.BigEndian.PutUint16(b[12:], 0)
	binary.BigEndian.PutUint16(b[12:], ipChecksum(b))
	return b
}

func TestNHRPCodec(t *testing.T) {
	a := netip.MustParseAddr
	p := &nhrpPacket{Type: nhrpRegistrationRequest, HopCount: 255, Flags: nhrpFlagUReg, RequestID: 77,
		SrcNBMA: a("192.0.2.2"), SrcProto: a("10.255.0.2"), DstProto: a("10.255.0.1"),
		CIEs:    []nhrpCIE{{PrefixLen: 0xff, Holdtime: 7200, NBMA: a("192.0.2.2"), Proto: a("10.255.0.2")}},
		HasAuth: true, Auth: []byte("key"), Exts: []nhrpExt{{Type: nhrpExtResponder, Compulsory: true, Data: []byte{}}}}
	b := p.encode()
	// fixed header as Cisco and FRR write it
	if binary.BigEndian.Uint16(b[0:]) != 1 || binary.BigEndian.Uint16(b[2:]) != 0x0800 || b[16] != 1 || b[17] != 3 || b[18] != 4 ||
		int(binary.BigEndian.Uint16(b[10:])) != len(b) || ipChecksum(b) != 0 || binary.BigEndian.Uint16(b[14:]) != 20+8+12+12+8 {
		t.Fatalf("% x", b)
	}
	d, err := decodeNHRP(b)
	if err != nil {
		t.Fatal(err)
	}
	p.Exts[0].Data = nil
	d.Exts[0].Data = nil
	if !reflect.DeepEqual(p, d) {
		t.Fatalf("%+v\n%+v", p, d)
	}
	// FRR 10.2.1 nhrpd's registration request, as captured on the wire
	frr, _ := hex.DecodeString("00010800000000000001005ce38c00340103040004040002000000" +
		"01c6122a0d0aff00030aff0001002000000000012c0000000080040000800500008003000000090014" +
		"002000000000000004000400c6122a0b0aff000180000000")
	if d, err := decodeNHRP(frr); err != nil || d.Type != nhrpRegistrationRequest || d.SrcNBMA != a("198.18.42.13") || d.SrcProto != a("10.255.0.3") ||
		len(d.CIEs) != 1 || d.CIEs[0].Holdtime != 300 || d.CIEs[0].Proto.IsValid() || len(d.Exts) != 4 {
		t.Fatalf("FRR registration: %+v %v", d, err)
	}
	ti := &nhrpPacket{Type: nhrpTrafficIndication, HopCount: 1, SrcNBMA: a("192.0.2.1"), SrcProto: a("10.255.0.1"), DstProto: a("10.1.0.5"), Payload: []byte{0x45, 1, 2, 3}}
	if d, err := decodeNHRP(ti.encode()); err != nil || !reflect.DeepEqual(d.Payload, ti.Payload) {
		t.Fatal(d, err)
	}
	for _, bad := range [][]byte{nil, b[:20], append(append([]byte(nil), b[:30]...), 1)} {
		if _, err := decodeNHRP(bad); err == nil {
			t.Errorf("accepted % x", bad)
		}
	}
	broken := append([]byte(nil), b...)
	broken[25] ^= 1
	if _, err := decodeNHRP(broken); err == nil {
		t.Error("bad checksum accepted")
	}
}

// nhrpNet connects engines by NBMA address; packets queue until pumped, so that no
// engine is entered while it holds its lock.
type nhrpNet struct {
	nodes map[netip.Addr]*nhrpNode
	queue []nhrpFrame
}

type nhrpFrame struct {
	pkt      []byte
	from, to netip.Addr
}

type nhrpNode struct {
	net     *nhrpNet
	nbma    netip.Addr
	e       *nhrpEngine
	neigh   map[netip.Addr]netip.Addr
	routes  map[netip.Prefix]netip.Addr
	rib     map[netip.Prefix][2]any // prefix -> next hop, via tunnel
	missing []netip.Addr
}

func (n *nhrpNode) send(pkt []byte, nbma netip.Addr) error {
	n.net.queue = append(n.net.queue, nhrpFrame{append([]byte(nil), pkt...), n.nbma, nbma})
	return nil
}
func (n *nhrpNode) neighSet(p, nbma netip.Addr) error { n.neigh[p] = nbma; return nil }
func (n *nhrpNode) neighDel(p netip.Addr) error       { delete(n.neigh, p); return nil }
func (n *nhrpNode) unresolved() []netip.Addr          { m := n.missing; n.missing = nil; return m }
func (n *nhrpNode) route(a netip.Addr) (netip.Prefix, netip.Addr, bool, bool) {
	best := netip.Prefix{}
	for p := range n.rib {
		if p.Contains(a) && (!best.IsValid() || p.Bits() > best.Bits()) {
			best = p
		}
	}
	if !best.IsValid() {
		return best, netip.Addr{}, false, false
	}
	r := n.rib[best]
	nh, _ := r[0].(netip.Addr)
	return best, nh, r[1].(bool), true
}
func (n *nhrpNode) routeSet(p netip.Prefix, via netip.Addr) { n.routes[p] = via }
func (n *nhrpNode) routeDel(p netip.Prefix)                 { delete(n.routes, p) }

func (nn *nhrpNet) pump(now time.Time) {
	for len(nn.queue) > 0 {
		f := nn.queue[0]
		nn.queue = nn.queue[1:]
		if n := nn.nodes[f.to]; n != nil {
			n.e.handle(f.pkt, f.from, now)
		}
	}
}

func TestNHRPDMVPNPhases(t *testing.T) {
	a, pf := netip.MustParseAddr, netip.MustParsePrefix
	now := time.Unix(1000, 0)
	nn := &nhrpNet{nodes: map[netip.Addr]*nhrpNode{}}
	tunnel := pf("10.255.0.0/24")
	add := func(nbma, self string, cfg NHRPConfig, rib map[netip.Prefix][2]any) *nhrpNode {
		n := &nhrpNode{net: nn, nbma: a(nbma), neigh: map[netip.Addr]netip.Addr{}, routes: map[netip.Prefix]netip.Addr{}, rib: rib}
		rib[tunnel] = [2]any{netip.Addr{}, true}
		n.e = newNHRPEngine("Tunnel0", cfg, netip.PrefixFrom(a(self), 24), a(nbma), true, netip.Addr{}, n, now)
		nn.nodes[a(nbma)] = n
		return n
	}
	spokeCfg := NHRPConfig{NetworkID: 1, Auth: "k", Holdtime: 300, Shortcut: true, NHS: []NHRPServer{{"10.255.0.1", "192.0.2.1"}}}
	hub := add("192.0.2.1", "10.255.0.1", NHRPConfig{NetworkID: 1, Auth: "k", Redirect: true}, map[netip.Prefix][2]any{
		pf("10.1.0.0/24"): {a("10.255.0.2"), true}, pf("10.2.0.0/24"): {a("10.255.0.3"), true}})
	sa := add("192.0.2.2", "10.255.0.2", spokeCfg, map[netip.Prefix][2]any{pf("10.1.0.0/24"): {netip.Addr{}, false}, pf("10.0.0.0/8"): {a("10.255.0.1"), true}})
	sb := add("192.0.2.3", "10.255.0.3", spokeCfg, map[netip.Prefix][2]any{pf("10.2.0.0/24"): {netip.Addr{}, false}, pf("10.0.0.0/8"): {a("10.255.0.1"), true}})
	// phase 1: registration
	for _, n := range []*nhrpNode{hub, sa, sb} {
		n.e.tick(now)
	}
	nn.pump(now)
	if hub.neigh[a("10.255.0.2")] != a("192.0.2.2") || hub.neigh[a("10.255.0.3")] != a("192.0.2.3") {
		t.Fatalf("hub neighbours %v", hub.neigh)
	}
	if st := sa.e.status(now); st.NHS[0].State != "up" || st.Role != "spoke" || sa.neigh[a("10.255.0.1")] != a("192.0.2.1") {
		t.Fatalf("spoke %+v %v", st, sa.neigh)
	}
	// phase 3: the hub forwards A's packet for B's LAN back into the tunnel
	pkt := make([]byte, 28)
	pkt[0] = 0x45
	copy(pkt[12:], a("10.1.0.5").AsSlice())
	copy(pkt[16:], a("10.2.0.5").AsSlice())
	hub.e.forwarded(pkt, a("192.0.2.2"), now)
	nn.pump(now)
	if sa.routes[pf("10.2.0.0/24")] != a("10.255.0.3") || sa.neigh[a("10.255.0.3")] != a("192.0.2.3") {
		t.Fatalf("no shortcut on A: routes %v neigh %v (stats %v)", sa.routes, sa.neigh, sa.e.stats)
	}
	if sb.neigh[a("10.255.0.2")] != a("192.0.2.2") {
		t.Fatalf("B did not learn A: %v", sb.neigh)
	}
	hub.e.forwarded(pkt, a("192.0.2.2"), now) // rate limited
	if len(nn.queue) != 0 {
		t.Fatal("second traffic indication within 10 s")
	}
	// phase 2: B's kernel could not resolve A2's tunnel address: B asks the hub
	sa2 := add("192.0.2.4", "10.255.0.4", spokeCfg, map[netip.Prefix][2]any{})
	sa2.e.tick(now)
	nn.pump(now)
	sb.missing = []netip.Addr{a("10.255.0.4")}
	sb.e.tick(now.Add(2 * time.Second))
	nn.pump(now)
	if sb.neigh[a("10.255.0.4")] != a("192.0.2.4") {
		t.Fatalf("phase 2: %v", sb.neigh)
	}
	// a packet with the wrong key is dropped
	bad := &nhrpPacket{Type: nhrpRegistrationRequest, HopCount: 255, SrcNBMA: a("192.0.2.66"), SrcProto: a("10.255.0.66"), DstProto: a("10.255.0.1"),
		CIEs: []nhrpCIE{{PrefixLen: 0xff, Holdtime: 60}}, HasAuth: true, Auth: []byte("nope")}
	hub.e.handle(bad.encode(), a("192.0.2.66"), now)
	if _, ok := hub.neigh[a("10.255.0.66")]; ok || hub.e.stats["authentication failures"] != 1 {
		t.Fatal("registration with the wrong key accepted")
	}
	// expiry: the shortcut goes with its holding time, static mappings stay
	later := now.Add(301 * time.Second)
	sa.e.tick(later)
	if _, ok := sa.routes[pf("10.2.0.0/24")]; ok {
		t.Fatal("shortcut did not expire")
	}
	if sa.neigh[a("10.255.0.1")] != a("192.0.2.1") {
		t.Fatal("the hub's mapping expired")
	}
	// clear drops what was learned
	st := hub.e.status(now)
	if len(st.Entries) < 3 || st.Entries[0].Type != "dynamic" {
		t.Fatalf("%+v", st.Entries)
	}
}

func TestShowNHRPAndDMVPN(t *testing.T) {
	st := []nhrpStatus{{Interface: "Tunnel0", NetworkID: 1, Address: "10.255.0.2/24", NBMA: "192.0.2.2", Role: "spoke", Shortcut: true,
		NHS: []nhsView{{Address: "10.255.0.1", NBMA: "192.0.2.1", State: "up"}},
		Entries: []nhrpEntryView{{Address: "10.255.0.1/32", NBMA: "192.0.2.1", Type: "nhs"}, {Address: "10.255.0.3/32", NBMA: "192.0.2.3", Type: "resolved", Expires: 280},
			{Address: "10.2.0.0/24", Via: "10.255.0.3", NBMA: "192.0.2.3", Type: "shortcut", Expires: 280}}}}
	var out strings.Builder
	renderNHRP(&out, st, false)
	for _, want := range []string{"10.255.0.3/32 via 10.255.0.3", "Tunnel0 created", "NBMA address: 192.0.2.3", "10.2.0.0/24 via 10.255.0.3", "Type: shortcut"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("no %q in\n%s", want, out.String())
		}
	}
	out.Reset()
	renderDMVPN(&out, st, false)
	for _, want := range []string{"Interface: Tunnel0, IPv4 NHRP Details", "Type:Spoke, NHRP Peers:2", "192.0.2.1", "10.255.0.1", "UP", "S", "D"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("no %q in\n%s", want, out.String())
		}
	}
}

// Keepalives do not wait for a name server.
func TestTunnelKeepaliveOutlivesStuckLookup(t *testing.T) {
	k := newStall(t)
	ops := &stuckTunnelOps{fakeTunnelOps: &fakeTunnelOps{echo: true, addr: netip.MustParseAddr("192.0.2.2")}, k: k}
	g := GREConfig{Source: "192.0.2.1", Destination: "peer.example.net", Keepalive: &GREKeepalive{Period: 1, Retries: 3}}
	m := newTunnelMonitor("Tunnel8", g, ops, func() bool { return false })
	m.tick, m.resolveT = 20*time.Millisecond, 50*time.Millisecond
	done := make(chan struct{})
	go m.run(done)
	defer close(done)
	waitFor(t, 5*time.Second, "resolved", func() bool { rt, _ := tunnelRuntimeOf("Tunnel8"); return rt.LineProtocolUp })
	k.stick()
	waitFor(t, 5*time.Second, "a lookup", func() bool { return k.asked.Load() > 0 })
	rt, _ := tunnelRuntimeOf("Tunnel8")
	waitFor(t, 5*time.Second, "more keepalives", func() bool {
		now, _ := tunnelRuntimeOf("Tunnel8")
		return now.KeepaliveSent > rt.KeepaliveSent+5 && now.LineProtocolUp
	})
}

type stuckTunnelOps struct {
	*fakeTunnelOps
	k *stall
}

func (o *stuckTunnelOps) resolve(h string, v6 bool) (netip.Addr, error) {
	o.k.wait()
	return o.fakeTunnelOps.resolve(h, v6)
}
