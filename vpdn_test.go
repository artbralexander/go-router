package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

const vpdnBase = "router-id 192.0.2.1\n"

const vpdnLNSText = `hostname lns
ip local pool VPN 10.9.0.10 10.9.0.12
ipv6 local pool VPN6 2001:db8:9::/56 64
username alice password 0 alice-secret
interface Loopback0
 ip address 10.9.0.1 255.255.255.255
interface Virtual-Template2
 ip unnumbered Loopback0
 peer default ip address pool VPN
 peer default ipv6 pool VPN6
 ppp authentication ms-chap-v2 chap
 ppp timeout idle 900
 ppp timeout absolute 1440
 ppp ipcp dns 10.9.0.53 10.9.0.54
vpdn enable
vpdn-group REMOTE
 description remote users
 accept-dialin
  protocol l2tp
  virtual-template 2
 terminate-from hostname lac.example.com
 local name lns.example.com
 source-ip 192.0.2.2
 session-limit 100
 l2tp tunnel password 0 tunnel-secret
 l2tp tunnel hello 30
 l2tp tunnel receive-window 16
 l2tp hidden
`

const vpdnLACText = `hostname lac
vpdn enable
vpdn-group ISP
 request-dialin
  protocol l2tp
 initiate-to ip 192.0.2.2
 initiate-to ip 192.0.2.3
 l2tp tunnel password 0 tunnel-secret
pppoe server eth1 vpdn-group ISP
pppoe server eth1 ac name BRAS
`

const vpdnCryptoText = `crypto ikev2 keyring KEYS
 peer ANY
  address 0.0.0.0 0.0.0.0
  pre-shared-key a-long-shared-secret-1
crypto ikev2 profile L2TP
 match identity remote key-id CLIENTS
 authentication remote pre-share
 authentication local pre-share
 keyring local KEYS
crypto ipsec transform-set TS esp-gcm 256
 mode transport
crypto ipsec profile L2TP
 set transform-set TS
 set ikev2-profile L2TP
`

func vpdnParse(t *testing.T, text string) *Config {
	t.Helper()
	c, err := parseIOS(vpdnBase + text)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestIOSVPDNRoundTrip(t *testing.T) {
	for _, text := range []string{vpdnLNSText, vpdnLACText, vpdnCryptoText + strings.Replace(vpdnLNSText, " l2tp hidden\n", " no l2tp tunnel authentication\n l2tp security crypto-profile L2TP\n", 1)} {
		c := vpdnParse(t, text)
		out := renderIOS(c)
		for _, l := range strings.Split(text, "\n") {
			if l != "" && !strings.Contains(out, l+"\n") && !strings.HasPrefix(l, "interface ") && !strings.Contains(l, "Loopback0") {
				t.Errorf("not rendered: %q", l)
			}
		}
		again, err := parseIOS(out)
		if err != nil {
			t.Fatalf("%v\n%s", err, out)
		}
		if a, b := renderIOS(again), out; a != b {
			t.Fatalf("round trip:\n%s\n---\n%s", a, b)
		}
		p := planVPDN(c)
		if p == nil || len(p.Groups) != 1 || len(p.Idle) != 0 {
			t.Fatalf("plan %+v", p)
		}
	}
	c := vpdnParse(t, vpdnLNSText)
	g := planVPDN(c).Groups[0]
	if !g.Accept || g.Host != "lns.example.com" || g.From != "lac.example.com" || !g.Auth || !g.Hidden || g.Hello != 30*time.Second || g.Window != 16 || g.Sessions != 100 {
		t.Fatalf("group %+v", g)
	}
	p := planVPDN(c).Tmpls["REMOTE"].Conf
	opts := p.serverOptions()
	for _, w := range []string{"require-mschap-v2\n", "require-chap\n", "idle 900\n", "maxconnect 86400\n", "ms-dns 10.9.0.53\n", "ms-dns 10.9.0.54\n"} {
		if !strings.Contains(opts, w) {
			t.Errorf("pppd options lack %q:\n%s", w, opts)
		}
	}
	if p.Local != "10.9.0.1" || p.Sessions != 3 || p.MTU != vpdnMTU || p.IPv6Pool != "2001:db8:9::/56" {
		t.Fatalf("template %+v", p)
	}
}

func TestVPDNIdleGroups(t *testing.T) {
	for _, c := range []struct{ from, to, want string }{
		{"vpdn enable\n", "", "vpdn enable"},
		{"  protocol l2tp\n", "", "protocol l2tp"},
		{" l2tp tunnel password 0 tunnel-secret\n", "", "l2tp tunnel password"},
		{"  virtual-template 2\n", "", "no virtual-template"},
		{"  virtual-template 2\n", "  virtual-template 3\n", "not configured"},
		{"ip local pool VPN 10.9.0.10 10.9.0.12\n", "", "no ip local pool VPN"},
		{"ip local pool VPN 10.9.0.10 10.9.0.12\n", "ip local pool VPN 10.9.0.1 10.9.0.12\n", "own address"},
		{" ip unnumbered Loopback0\n", "", "no address"},
		{"2001:db8:9::/56 64", "2001:db8:9::/63 64", "no /64 for each"},
		{"2001:db8:9::/56 64", "2001:db8:9::/48 56", "/64 prefixes"},
		{" l2tp hidden\n", " l2tp security crypto-profile NONE\n", "no crypto ipsec profile NONE"},
		{" source-ip 192.0.2.2\n", " l2tp security crypto-profile NONE\n", "source-ip"},
		{"vpdn enable\n", "vpdn enable\npppoe server eth1 10.9.0.2 pool VPN\n", "uses the same pool"},
		{"vpdn enable\n", "vpdn enable\npppoe server eth1 10.8.0.1 10.9.0.12 4\n", "same addresses"},
	} {
		if !strings.Contains(vpdnLNSText, c.from) {
			t.Fatalf("bad case %q", c.from)
		}
		p := planVPDN(vpdnParse(t, strings.Replace(vpdnLNSText, c.from, c.to, 1)))
		if len(p.Groups) != 0 || !strings.Contains(p.Idle["REMOTE"], c.want) {
			t.Errorf("%q -> %q: %q, want %q", c.from, c.to, p.Idle["REMOTE"], c.want)
		}
	}
}

func TestVPDNRejects(t *testing.T) {
	ts := vpdnCryptoText + strings.Replace(vpdnLNSText, " l2tp hidden\n", " l2tp security crypto-profile L2TP\n", 1)
	for name, text := range map[string]string{
		"two securities at one address": ts + "vpdn-group OTHER\n accept-dialin\n  protocol l2tp\n",
		"LNS group forwards PPPoE":      vpdnLNSText + "pppoe server eth1 vpdn-group REMOTE\n",
		"PPPoE users and forwarding":    vpdnLACText + "pppoe server eth1 ppp authentication pap\n",
		"zone on a template":            vpdnLNSText + "zone security LAN\ninterface Virtual-Template2\n zone-member security LAN\n",
		"static route":                  vpdnLNSText + "ip route 10.1.0.0 255.255.0.0 Virtual-Template2\n",
		"ppp settings elsewhere":        "interface eth1\n peer default ip address pool X\n",
		"tunnel and ppp":                strings.Replace(vpdnLNSText, " ip unnumbered Loopback0\n", " ip unnumbered Loopback0\n tunnel mode gre ip\n tunnel source 192.0.2.1\n tunnel destination 192.0.2.9\n", 1),
		"shut template":                 strings.Replace(vpdnLNSText, " ppp timeout idle 900\n", " shutdown\n", 1),
		"no such vrf":                   strings.Replace(vpdnLNSText, " l2tp hidden\n", " vpn vrf RED\n", 1),
		"a tunnel at the same address": ts + `interface Tunnel1
 ip address 10.8.0.1 255.255.255.0
 ip nhrp network-id 1
 tunnel mode gre multipoint
 tunnel source 192.0.2.2
 tunnel protection ipsec profile L2TP
`,
	} {
		if _, err := parseIOS(vpdnBase + text); err == nil {
			t.Errorf("%s: accepted", name)
		} else {
			t.Log(name+":", err)
		}
	}
}

func TestVPDNSecretsHidden(t *testing.T) {
	c := vpdnParse(t, vpdnLNSText)
	b, _ := json.Marshal(redactedConfig(c))
	if s := string(b) + renderIOS(redactedConfig(c)); strings.Contains(s, "tunnel-secret") || strings.Contains(s, "alice-secret") {
		t.Fatal("a secret shows")
	}
}

func TestVPDNFirewallAndIPsec(t *testing.T) {
	rules := strings.Join(controlPlaneRules(vpdnParse(t, vpdnLNSText)), "\n")
	if !strings.Contains(rules, "192.0.2.2 udp dport 1701") {
		t.Fatalf("LNS port closed:\n%s", rules)
	}
	rules = strings.Join(controlPlaneRules(vpdnParse(t, vpdnLACText)), "\n")
	if !strings.Contains(rules, "ip saddr 192.0.2.2/32 udp dport 1701") || !strings.Contains(rules, "ip saddr 192.0.2.3/32 udp dport 1701") {
		t.Fatalf("LAC port closed:\n%s", rules)
	}
	c := vpdnParse(t, vpdnCryptoText+strings.Replace(vpdnLNSText, " l2tp hidden\n", " l2tp security crypto-profile L2TP\n", 1))
	rules = strings.Join(controlPlaneRules(c), "\n")
	if !strings.Contains(rules, "ip daddr 192.0.2.2 udp dport { 500, 4500 }") || !strings.Contains(rules, "ip daddr 192.0.2.2 meta l4proto 50") {
		t.Fatalf("IPsec closed:\n%s", rules)
	}
	conns, err := ipsecConns(c)
	if err != nil || len(conns) != 1 || !conns[0].Dynamic || conns[0].Port != 1701 || !conns[0].Transport || conns[0].Source != "192.0.2.2" {
		t.Fatalf("%v %+v", err, conns)
	}
	p := planVPDN(c)
	if len(p.Shields) != 1 || p.Shields[0] != (ipsecShield{Local: netip.MustParseAddr("192.0.2.2"), Port: 1701}) {
		t.Fatalf("shields %+v", p.Shields)
	}
	// UDP to our port in, from our port out, of any other port of anybody
	in, out := shieldSelector(p.Shields[0], xfrmPolicyIn), shieldSelector(p.Shields[0], xfrmPolicyOut)
	if in[44] != 17 || fmt.Sprintf("%x", in[32:40]) != "06a5ffff00000000" || in[42] != 32 || in[43] != 0 ||
		out[44] != 17 || fmt.Sprintf("%x", out[32:40]) != "0000000006a5ffff" || out[42] != 0 || out[43] != 32 {
		t.Fatalf("selectors\n%x\n%x", in, out)
	}
	if _, own := ownGREPolicy(xfrmShieldPolicy(p.Shields[0], xfrmPolicyIn)); !own {
		t.Fatal("the shield would survive a crash")
	}
	// the LAC side: one connection per server, which we open
	text := strings.NewReplacer(" l2tp tunnel password 0 tunnel-secret\n", " l2tp tunnel password 0 tunnel-secret\n source-ip 192.0.2.1\n l2tp security crypto-profile L2TP\n").Replace(vpdnLACText)
	conns, err = ipsecConns(vpdnParse(t, vpdnCryptoText+text))
	if err != nil || len(conns) != 2 || conns[0].Dynamic || conns[0].Remote.String() != "192.0.2.2" || conns[1].Name != "vpdn:ISP:2" {
		t.Fatalf("%v %+v", err, conns)
	}
}

// ---------------------------------------------------------------- the runner

// vpdnFake is a kernel in memory: listeners exchange datagrams, and "pppd" runs until
// it is stopped.
type vpdnFake struct {
	addr netip.Addr
	net  *vpdnFakeNet
	mu   sync.Mutex
	recv func(l2tp2Path, []byte)
	args [][]string
	ppp  map[l2tp2ID]func(error)
	brid map[l2tp2ID]vpdnCall
	tuns int
	fail error
	opts int
	// the kernel is stuck in what concerns this peer
	stuck    netip.Addr
	inTunnel *stall
	inPPP    *stall
}

func (f *vpdnFake) hang(s *stall, p l2tp2Path) {
	if s != nil && p.Remote.Addr() == f.stuck {
		s.wait()
	}
}

type vpdnFakeNet struct {
	mu   sync.Mutex
	at   map[netip.Addr]*vpdnFake
	lose int // so many datagrams more
}

func (n *vpdnFakeNet) add(addr string) *vpdnFake {
	f := &vpdnFake{addr: netip.MustParseAddr(addr), net: n, ppp: map[l2tp2ID]func(error){}, brid: map[l2tp2ID]vpdnCall{}}
	n.mu.Lock()
	n.at[f.addr] = f
	n.mu.Unlock()
	return f
}

func (f *vpdnFake) deliver(from, to netip.AddrPort, b []byte) {
	f.net.mu.Lock()
	o := f.net.at[to.Addr()]
	if o != nil && f.net.lose > 0 {
		f.net.lose--
		o = nil
	}
	f.net.mu.Unlock()
	if o == nil {
		return
	}
	b = append([]byte(nil), b...)
	go func() {
		o.mu.Lock()
		recv := o.recv
		o.mu.Unlock()
		if recv != nil {
			recv(l2tp2Path{Local: to.Addr(), Remote: from}, b)
		}
	}()
}

type vpdnFakeSock struct {
	f *vpdnFake
	p l2tp2Path
}

func (s vpdnFakeSock) Send(p l2tp2Path, b []byte) error {
	s.f.deliver(netip.AddrPortFrom(p.Local, l2tpPort), p.Remote, b)
	return nil
}
func (s vpdnFakeSock) Close() { s.f.mu.Lock(); s.f.recv = nil; s.f.mu.Unlock() }

type vpdnFakeTun struct{ vpdnFakeSock }

func (t vpdnFakeTun) Send(b []byte) error { return t.vpdnFakeSock.Send(t.p, b) }
func (t vpdnFakeTun) Close()              { t.f.mu.Lock(); t.f.tuns--; t.f.mu.Unlock() }
func (t vpdnFakeTun) PPP(s l2tp2SessInfo, args []string, done func(error)) (func(), error) {
	t.f.hang(t.f.inPPP, s.Path)
	t.f.mu.Lock()
	defer t.f.mu.Unlock()
	if t.f.fail != nil {
		return nil, t.f.fail
	}
	t.f.args = append(t.f.args, args)
	var once sync.Once
	end := func(err error) {
		once.Do(func() {
			t.f.mu.Lock()
			delete(t.f.ppp, s.l2tp2ID)
			t.f.mu.Unlock()
			go done(err)
		})
	}
	t.f.ppp[s.l2tp2ID] = end
	return func() { go end(nil) }, nil
}
func (t vpdnFakeTun) Bridge(s l2tp2SessInfo, p vpdnCall) (func(), error) {
	t.f.mu.Lock()
	defer t.f.mu.Unlock()
	t.f.brid[s.l2tp2ID] = p
	return func() { t.f.mu.Lock(); delete(t.f.brid, s.l2tp2ID); t.f.mu.Unlock() }, nil
}

func (f *vpdnFake) Listen(_ string, recv func(l2tp2Path, []byte), _ func(error)) (vpdnListener, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.recv = recv
	return vpdnFakeSock{f: f}, nil
}
func (f *vpdnFake) Source(string, netip.Addr) (netip.Addr, error) { return f.addr, nil }
func (f *vpdnFake) Tunnel(t l2tp2TunInfo, _ func(l2tp2Path, []byte)) (vpdnTunnel, error) {
	f.hang(f.inTunnel, t.Path)
	f.mu.Lock()
	defer f.mu.Unlock()
	f.tuns++
	return vpdnFakeTun{vpdnFakeSock{f, t.Path}}, nil
}
func (f *vpdnFake) Prepare(p PPPoEConfig, base string) (string, error) {
	f.opts++
	return base, os.MkdirAll(base+"-sessions", 0o700)
}
func (f *vpdnFake) IPv6(ctx context.Context, _ PPPoEConfig) { <-ctx.Done() }

func (f *vpdnFake) count() (tuns, ppp, bridges int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.tuns, len(f.ppp), len(f.brid)
}

func (n *vpdnFakeNet) router(t *testing.T, addr string, c *Config) (*vpdnRunner, *vpdnFake) {
	t.Helper()
	f := n.add(addr)
	ctx, cancel := context.WithCancel(context.Background())
	x := newVPDNRunner(ctx, f, t.TempDir())
	x.binder.index = func(string) int { return 1 }
	if err := errors.Join(x.apply(planVPDN(c)), x.binder.sync()); err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() { defer close(done); _ = x.run(ctx) }()
	t.Cleanup(func() { x.close(); cancel(); <-done })
	return x, f
}

func vpdnWait(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for end := time.Now().Add(20 * time.Second); time.Now().Before(end); time.Sleep(5 * time.Millisecond) {
		if ok() {
			return
		}
	}
	t.Fatal("timeout: " + what)
}

func TestVPDNRunner(t *testing.T) {
	t.Parallel()
	n := &vpdnFakeNet{at: map[netip.Addr]*vpdnFake{}}
	text := strings.Replace(vpdnLNSText, " terminate-from hostname lac.example.com\n", "", 1)
	lns, lf := n.router(t, "192.0.2.2", vpdnParse(t, text))
	lac, cf := n.router(t, "192.0.2.1", vpdnParse(t, vpdnLACText))

	type call struct {
		gone chan struct{}
		end  chan string
	}
	dial := func(sid uint16) call {
		c := call{make(chan struct{}), make(chan string, 1)}
		go func() {
			c.end <- lac.forward("ISP", &vpdnCall{Iface: "eth1", SID: sid, MAC: net.HardwareAddr{2, 0, 0, 0, 0, byte(sid)}}, c.gone)
		}()
		return c
	}
	a, b, c := dial(1), dial(2), dial(3)
	vpdnWait(t, "three sessions", func() bool {
		_, p, _ := lf.count()
		_, _, br := cf.count()
		return p == 3 && br == 3
	})
	if tun, _, _ := lf.count(); tun != 1 {
		t.Fatalf("%d tunnels", tun)
	}
	line := strings.Join(lf.args[0], " ")
	if !strings.HasPrefix(line, "ifname vt2-0 remotenumber 192.0.2.1 file ") || !strings.HasSuffix(line, " 10.9.0.1:10.9.0.10") {
		t.Fatalf("pppd %s", line)
	}
	// the pool has three addresses
	if why := <-dial(4).end; !strings.Contains(why, "no facilities") {
		t.Fatalf("fourth session: %s", why)
	}
	// ip-up reports a user
	if err := os.WriteFile(filepath.Join(lns.tmpls["REMOTE"].dir, "vt2-0"), []byte("alice\n10.9.0.10\n1\n\n1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	users := 0
	for _, s := range lns.status().Tunnels[0].Sessions {
		if s.User == "alice" && s.Address == "10.9.0.10" && s.State == "established" {
			users++
		} else if s.State != "authenticating" {
			t.Fatalf("session %+v", s)
		}
	}
	if users != 1 {
		t.Fatal("the user does not show")
	}
	// the PPPoE side hangs up: the address is free again and the next caller gets it
	close(a.gone)
	vpdnWait(t, "hang-up", func() bool { _, p, _ := lf.count(); return p == 2 })
	<-a.end
	vpdnWait(t, "free address", func() bool { lns.mu.Lock(); defer lns.mu.Unlock(); return len(lns.used) == 4 })
	d := dial(5)
	vpdnWait(t, "the next caller", func() bool { _, p, _ := lf.count(); return p == 3 })
	// pppd ends by itself: the LAC hears of it
	lf.mu.Lock()
	for _, end := range lf.ppp {
		go end(errors.New("exit status 11"))
		break
	}
	lf.mu.Unlock()
	select {
	case why := <-b.end:
		t.Log(why)
	case why := <-c.end:
		t.Log(why)
	case why := <-d.end:
		t.Log(why)
	case <-time.After(10 * time.Second):
		t.Fatal("the LAC does not know")
	}
	// the same configuration again changes nothing, another MTU ends the sessions
	cfg := vpdnParse(t, text)
	if err := lns.apply(planVPDN(cfg)); err != nil {
		t.Fatal(err)
	}
	if _, p, _ := lf.count(); p != 2 || lf.opts != 1 {
		t.Fatalf("%d sessions, options written %d times", p, lf.opts)
	}
	cfg.ifaceByName("vtemplate2").MTU = 1400
	if err := lns.apply(planVPDN(cfg)); err != nil {
		t.Fatal(err)
	}
	vpdnWait(t, "an end of the sessions", func() bool {
		tun, p, _ := lf.count()
		_, _, br := cf.count()
		return tun == 0 && p == 0 && br == 0
	})
}

// A router that stops tells its peers, also when the first message is lost: the unit
// closes its sockets last.
func TestVPDNStopTellsThePeer(t *testing.T) {
	t.Parallel()
	n := &vpdnFakeNet{at: map[netip.Addr]*vpdnFake{}}
	_, lf := n.router(t, "192.0.2.2", vpdnParse(t, strings.Replace(vpdnLNSText, " terminate-from hostname lac.example.com\n", "", 1)))
	f := n.add("192.0.2.1")
	r := &Router{st: newUnitState(), super: newSupervisor(false), ctx: t.Context()}
	x := newVPDNRunner(r.ctx, f, t.TempDir())
	x.binder.index = func(string) int { return 1 }
	if err := errors.Join(x.apply(planVPDN(vpdnParse(t, vpdnLACText))), r.runVPDN(x)); err != nil {
		t.Fatal(err)
	}
	go x.forward("ISP", &vpdnCall{Iface: "eth1", SID: 1, MAC: net.HardwareAddr{2, 0, 0, 0, 0, 1}}, nil)
	vpdnWait(t, "a session", func() bool { _, p, _ := lf.count(); _, _, b := f.count(); return p == 1 && b == 1 })
	vpdnWait(t, "a quiet tunnel", func() bool {
		x.engine.mu.Lock()
		defer x.engine.mu.Unlock()
		for _, t := range x.engine.tunnels {
			return t.state == l2tp2Up && len(t.ch.queue) == 0
		}
		return false
	})
	n.mu.Lock()
	n.lose = 1
	n.mu.Unlock()
	r.stopUnit("vpdn")
	n.mu.Lock()
	lost := n.lose == 0
	n.mu.Unlock()
	if !lost {
		t.Fatal("nothing was sent")
	}
	if x.engine.Unheard() {
		t.Fatal("the router did not wait for the peer")
	}
	vpdnWait(t, "an end at the peer", func() bool { tun, p, _ := lf.count(); return tun == 0 && p == 0 })
	if r.st.vpdn.Load() != nil || f.recv != nil {
		t.Fatal("something is left")
	}
}

// Groups with the same template share its addresses and devices.
func TestVPDNSharedTemplate(t *testing.T) {
	t.Parallel()
	n := &vpdnFakeNet{at: map[netip.Addr]*vpdnFake{}}
	text := vpdnLNSText + "vpdn-group OTHER\n accept-dialin\n  protocol l2tp\n  virtual-template 2\n source-ip 192.0.2.2\n l2tp tunnel password 0 tunnel-secret\n"
	lns, lf := n.router(t, "192.0.2.2", vpdnParse(t, text))
	if lf.opts != 1 || lns.tmpls["REMOTE"] == nil || lns.tmpls["REMOTE"] != lns.tmpls["OTHER"] {
		t.Fatal("two templates")
	}
	a, _ := n.router(t, "192.0.2.1", vpdnParse(t, vpdnLACText))
	b, _ := n.router(t, "192.0.2.9", vpdnParse(t, strings.Replace(vpdnLACText, " initiate-to ip 192.0.2.3\n", " local name lac.example.com\n", 1)))
	for i, x := range []*vpdnRunner{a, b} {
		go x.forward("ISP", &vpdnCall{Iface: "eth1", SID: uint16(i + 1), MAC: net.HardwareAddr{2, 0, 0, 0, 0, byte(i)}}, nil)
	}
	vpdnWait(t, "two sessions", func() bool { _, p, _ := lf.count(); return p == 2 })
	lf.mu.Lock()
	defer lf.mu.Unlock()
	if x, y := lf.args[0], lf.args[1]; x[1] == y[1] || x[len(x)-1] == y[len(y)-1] {
		t.Fatalf("%v and %v", x, y)
	}
}

// A host that opens sessions and never authenticates gets a few, not the whole pool.
func TestVPDNPendingLimit(t *testing.T) {
	t.Parallel()
	n := &vpdnFakeNet{at: map[netip.Addr]*vpdnFake{}}
	text := strings.NewReplacer(" terminate-from hostname lac.example.com\n", "", "10.9.0.12", "10.9.0.100").Replace(vpdnLNSText)
	_, lf := n.router(t, "192.0.2.2", vpdnParse(t, text))
	lac, _ := n.router(t, "192.0.2.1", vpdnParse(t, vpdnLACText))
	ends := make(chan string, 20)
	for i := range 20 {
		go func() {
			ends <- lac.forward("ISP", &vpdnCall{Iface: "eth1", SID: uint16(i + 1), MAC: net.HardwareAddr{2, 0, 0, 0, 0, 1}}, nil)
		}()
	}
	for range 20 - vpdnMaxPending {
		select {
		case <-ends:
		case <-time.After(20 * time.Second):
			t.Fatal("too many sessions")
		}
	}
	if _, p, _ := lf.count(); p != vpdnMaxPending {
		t.Fatalf("%d sessions, want %d", p, vpdnMaxPending)
	}
}

// A kernel that is stuck with one tunnel (modprobe, pppd) holds up nobody else, and the
// tunnel itself still answers its peer. What is given up meanwhile leaves nothing.
func TestVPDNStuckKernel(t *testing.T) {
	t.Parallel()
	for _, where := range []string{"tunnel", "pppd"} {
		t.Run(where, func(t *testing.T) {
			t.Parallel()
			n := &vpdnFakeNet{at: map[netip.Addr]*vpdnFake{}}
			text := strings.Replace(vpdnLNSText, " terminate-from hostname lac.example.com\n", "", 1)
			lns, lf := n.router(t, "192.0.2.2", vpdnParse(t, text))
			s := newStall(t)
			s.stick()
			lf.stuck = netip.MustParseAddr("192.0.2.1")
			if where == "tunnel" {
				lf.inTunnel = s
			} else {
				lf.inPPP = s
			}
			a, af := n.router(t, "192.0.2.1", vpdnParse(t, vpdnLACText))
			b, _ := n.router(t, "192.0.2.9", vpdnParse(t, vpdnLACText))
			dial := func(x *vpdnRunner, sid uint16) (chan struct{}, chan string) {
				gone, end := make(chan struct{}), make(chan string, 1)
				go func() {
					end <- x.forward("ISP", &vpdnCall{Iface: "eth1", SID: sid, MAC: net.HardwareAddr{2, 0, 0, 0, 0, byte(sid)}}, gone)
				}()
				return gone, end
			}
			gone, _ := dial(a, 1)
			vpdnWait(t, "a stuck kernel", func() bool { return s.asked.Load() > 0 })
			quiet := make(chan bool, 1)
			go func() {
				// another client comes and goes
				hang, _ := dial(b, 2)
				vpdnWait(t, "the other client", func() bool { _, p, _ := lf.count(); return p == 1 })
				close(hang)
				vpdnWait(t, "its end", func() bool { _, p, _ := lf.count(); return p == 0 })
				// the stuck tunnel's peer is heard: everything it sent is acknowledged
				vpdnWait(t, "acknowledgements", func() bool {
					_, _, br := af.count()
					a.engine.mu.Lock()
					defer a.engine.mu.Unlock()
					for _, t := range a.engine.tunnels {
						return br == 1 && t.state == l2tp2Up && len(t.ch.queue) == 0
					}
					return false
				})
				states := ""
				for _, t := range lns.status().Tunnels {
					for _, s := range t.Sessions {
						states += s.State
					}
				}
				quiet <- states == "connecting"
			}()
			select {
			case ok := <-quiet:
				if !ok {
					t.Errorf("status %+v", lns.status().Tunnels)
				}
			case <-time.After(30 * time.Second):
				t.Fatal("everything waits for the stuck tunnel")
			}
			// the client gives up before its session has started
			close(gone)
			vpdnWait(t, "the hang-up", func() bool { lns.mu.Lock(); defer lns.mu.Unlock(); return len(lns.sess) == 0 })
			s.release()
			vpdnWait(t, "nothing left", func() bool {
				_, p, _ := lf.count()
				lns.mu.Lock()
				defer lns.mu.Unlock()
				return p == 0 && len(lns.used) == 0 && len(lns.jobs) == 0
			})
			// and the next session of the tunnel works
			dial(a, 3)
			vpdnWait(t, "the next session", func() bool { _, p, _ := lf.count(); return p == 1 })
		})
	}
}

func TestPPPoERelayArgs(t *testing.T) {
	c, ok := parseRelayArgs(strings.Fields("plugin pppoe.so nic-eth1 rp_pppoe_sess 17:02:00:00:00:00:0a file /dev/null 192.0.0.8:0.0.0.0 mtu 1492"))
	if !ok || c.SID != 17 || c.MAC.String() != "02:00:00:00:00:0a" {
		t.Fatalf("%v %+v", ok, c)
	}
	for _, s := range []string{"", "0:02:00:00:00:00:0a", "70000:02:00:00:00:00:0a", "17:02:00:00:00:00", "x"} {
		if _, ok := parseRelayArgs(strings.Fields(s)); ok {
			t.Errorf("%q accepted", s)
		}
	}
}

func TestCLIShowVPDN(t *testing.T) {
	st := VPDNStatus{Enabled: true, Groups: []VPDNGroupState{{Name: "REMOTE"}, {Name: "OLD", Problem: "no virtual-template"}},
		Tunnels: []VPDNTunnel{{ID: 7, PeerID: 9, Group: "REMOTE", Role: "LNS", State: "established", Local: "192.0.2.2", Remote: "192.0.2.1:1701", PeerName: "lac",
			Sessions: []VPDNSession{{ID: 11, PeerID: 12, State: "established", Device: "vt2-0", User: "alice", Address: "10.9.0.10"}}}}}
	c, out := newStatusCLI(t, map[string]any{"/api/vpdn": st})
	wantLines(t, cliRun(t, c, out, "show vpdn"), "L2TP tunnels: 1, sessions: 1", "vpdn-group REMOTE: running", "vpdn-group OLD: not running: no virtual-template")
	wantLines(t, cliRun(t, c, out, "show vpdn tunnel"), "192.0.2.1:1701")
	wantLines(t, cliRun(t, c, out, "show vpdn session"), "alice")
}

func TestVPDNDeviceNames(t *testing.T) {
	for n, want := range map[string]bool{"vt2-0": true, "vt10-4095": true, "vt2": false, "eth0-1": false, "2-0": false, "vtemplate2": false, "vt-1": false, "vtx-1": false} {
		if isVPDNDevice(n) != want {
			t.Errorf("%s", n)
		}
	}
}

// IKE for L2TP: the selectors are UDP 1701, also behind a NAT and across rekeying.
func TestIKEL2TP(t *testing.T) {
	for _, nat := range []string{"", "203.0.113.7"} {
		edit := greEdit(func(i int, c *ikeConnConf) {
			c.Port, c.Keys, c.Passive = l2tpPort, nil, i == 1
			c.Life.Child, c.Life.IKE = 3*time.Minute, 10*time.Minute
		})
		n := newIKEPair(t, 11, func(_ int, c *ikeConnConf) { c.Disabled = true })
		if nat != "" {
			n.nat = netip.MustParseAddr(nat)
		}
		n.ends[0].configure(edit)
		n.ends[1].configure(edit)
		n.until(20*time.Second, "one SA and traffic", n.settled)
		for range 900 {
			n.run(time.Second)
			if !n.works() {
				t.Fatalf("interrupted\n%s", n.ends[0].log)
			}
		}
		for i := range n.ends {
			if p, s := n.grePolicy(i), func() espSA { s, _ := n.ends[i].outbound(); return s }(); p.Port != l2tpPort || s.Port != l2tpPort || !s.Transport || p.Host != n.ends0(1-i) {
				t.Errorf("end %d: policy %+v, SA %+v", i, p, s)
			}
		}
	}
	// a GRE tunnel at the other end is not taken for L2TP
	n := newIKEPair(t, 12, greEdit(func(i int, c *ikeConnConf) {
		if c.Passive = i == 1; c.Passive {
			c.Port = l2tpPort
		}
	}))
	n.run(30 * time.Second)
	if e := n.ends[1].conn().lastErr; !strings.Contains(e, "do not hold L2TP") || len(n.ends[1].k.sas) != 0 {
		t.Fatal(e)
	}
}

// A client may send from any port (RFC 3193 section 4), but only to ours.
func TestIKEL2TPSelectors(t *testing.T) {
	a := netip.MustParseAddr("192.0.2.9")
	ts := func(proto uint8, from, to uint16) []ikeTS {
		return []ikeTS{{Proto: proto, PortA: from, PortB: to, From: a, To: a}}
	}
	for _, c := range []struct {
		ts   []ikeTS
		own  bool
		want string
	}{
		{ts(17, 1701, 1701), true, "1701-1701"}, {ts(17, 0, 65535), true, "1701-1701"}, {ts(0, 0, 65535), true, "1701-1701"},
		{ts(17, 1702, 1702), true, ""}, {ts(6, 0, 65535), true, ""}, {ts(47, 0, 65535), true, ""},
		{ts(17, 0, 65535), false, "0-65535"}, {ts(0, 0, 65535), false, "0-65535"}, {ts(17, 40000, 40000), false, "40000-40000"}, {ts(47, 0, 65535), false, ""},
	} {
		got := ""
		if s, ok := tsHost(l2tpPort, c.ts, a, c.own); ok {
			if got = fmt.Sprintf("%d-%d", s.PortA, s.PortB); s.Proto != 17 {
				t.Errorf("%v: protocol %d", c.ts, s.Proto)
			}
		}
		if got != c.want {
			t.Errorf("%v own=%v: %q, want %q", c.ts, c.own, got, c.want)
		}
	}
}

func TestVPDNProtectedAddressPerVRF(t *testing.T) {
	text := "vrf definition RED\n" + vpdnCryptoText + strings.Replace(vpdnLNSText, " l2tp hidden\n", " l2tp security crypto-profile L2TP\n", 1) +
		"vpdn-group OTHER\n accept-dialin\n  protocol l2tp\n  virtual-template 2\n vpn vrf RED\n l2tp tunnel password 0 x\n"
	if p := planVPDN(vpdnParse(t, text)); len(p.Groups) != 2 {
		t.Fatalf("idle: %v", p.Idle)
	}
	if _, err := parseIOS(vpdnBase + text + " source-ip 192.0.2.2\n"); err == nil {
		t.Fatal("the same address in another VRF: accepted, and the policy would block it")
	}
}

// The routers of lab/ipsec/l2tp.sh: a mistake in them should not need the VM to show.
func TestVPDNLabConfigurations(t *testing.T) {
	b, err := os.ReadFile("lab/ipsec/l2tp.sh")
	if err != nil {
		t.Fatal(err)
	}
	for start, groups := range map[string]int{"lnsconf() { cat <<X\n": 4, "begin lac <<X\n": 2} {
		_, text, ok := strings.Cut(string(b), start)
		text, _, ok2 := strings.Cut(text, "\nX\n")
		if !ok || !ok2 {
			t.Fatalf("no %q in the script", start)
		}
		c, err := parseIOS(strings.ReplaceAll(text, "$KEY", "lab-key") + "\n")
		if err != nil {
			t.Error(err)
			continue
		}
		if p := planVPDN(c); len(p.Groups) != groups {
			t.Errorf("%s: %d groups run, idle: %v", start, len(p.Groups), p.Idle)
		}
	}
}

// The port is open in the VRFs of the groups that run and nowhere else: every VRF has a
// socket of its own also next to the global table's, and without a group there is none.
func TestVPDNListens(t *testing.T) {
	const lns = "router-id 192.0.2.1\nvrf definition RED\ninterface Virtual-Template1\n ip address 10.9.0.1 255.255.255.255\n peer default ip address pool P\nip local pool P 10.9.0.2 10.9.0.9\n%svpdn-group A\n no l2tp tunnel authentication\n accept-dialin\n  protocol l2tp\n  virtual-template 1\n%s"
	for _, tc := range []struct {
		enable, more, want string
	}{
		{"vpdn enable\n", "", "default listening"},
		{"vpdn enable\n", "vpdn-group B\n no l2tp tunnel authentication\n accept-dialin\n  protocol l2tp\n  virtual-template 1\n vpn vrf RED\n", "default listening, RED listening"},
		{"vpdn enable\n", " vpn vrf RED\n", "RED listening"},
		{"", "", ""},
	} {
		c, err := parseIOS(fmt.Sprintf(lns, tc.enable, tc.more))
		if err != nil {
			t.Fatal(err)
		}
		n := &vpdnFakeNet{at: map[netip.Addr]*vpdnFake{}}
		x, _ := n.router(t, "192.0.2.1", c)
		var got []string
		for _, l := range x.listeners() {
			got = append(got, l.VRF+" "+l.State)
		}
		if s := strings.Join(got, ", "); s != tc.want {
			t.Errorf("%q%q: listens in %q, want %q; idle: %v", tc.enable, tc.more, s, tc.want, planVPDN(c).Idle)
		}
	}
}

// L2TP with IPsec and crypto maps share the engine: at two addresses they live beside each
// other, at one nobody could tell whose an unknown peer is.
func TestVPDNBesideCryptoMap(t *testing.T) {
	lns := vpdnCryptoText + strings.Replace(vpdnLNSText, " l2tp hidden\n", " no l2tp tunnel authentication\n l2tp security crypto-profile L2TP\n", 1)
	cmap := `ip access-list extended ROAMING
 permit ip 10.1.0.0 0.0.255.255 10.128.0.0 0.127.255.255
crypto dynamic-map ROAM 10
 match address ROAMING
 set ikev2-profile L2TP
crypto map VPN 65000 ipsec-isakmp dynamic ROAM
interface eth7
 ip address %s 255.255.255.0
 crypto map VPN
`
	c := vpdnParse(t, lns+fmt.Sprintf(cmap, "198.51.100.1"))
	if len(c.vpdnProtected()) != 1 {
		t.Fatalf("the group is idle: %v", planVPDN(c).Idle)
	}
	script, _ := cmapShieldSpec(c).(string)
	for _, own := range []string{"192.0.2.2", "198.51.100.1"} {
		if !strings.Contains(script, own) {
			t.Errorf("the shield of the map does not let IKE and ESP of %s pass:\n%s", own, script)
		}
	}
	_, err := parseIOS(vpdnBase + lns + fmt.Sprintf(cmap, "192.0.2.2"))
	if err == nil || !strings.Contains(err.Error(), "vpdn-group REMOTE") || !strings.Contains(err.Error(), "same local address") {
		t.Errorf("two that accept unknown peers at one address: %v", err)
	}
}
