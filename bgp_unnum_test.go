package main

import (
	"bytes"
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"
)

const unnumConfig = `router-id 192.0.2.1
!
vrf definition red
!
interface eth3
 vrf forwarding red
!
route-map IN permit 10
!
router bgp 65001
 neighbor FABRIC peer-group
 neighbor FABRIC remote-as external
 neighbor eth1 interface remote-as 65002
 neighbor eth1 description leaf 1
 neighbor eth1 timers 3 9
 neighbor eth1 bfd
 neighbor eth2 interface v6only peer-group FABRIC
 neighbor eth2.100 interface remote-as internal
 neighbor eth2.100 peer-group FABRIC
 !
 address-family ipv6 unicast
  neighbor eth1 activate
  neighbor eth1 route-map IN in
 exit-address-family
 !
 address-family ipv4 vrf red
  neighbor eth3 interface remote-as external
  neighbor eth3 activate
 exit-address-family
`

func parseOK(t *testing.T, text string) *Config {
	t.Helper()
	c, err := parseIOS(text)
	if err != nil {
		t.Fatalf("%v\n%s", err, text)
	}
	return c
}

func TestIOSUnnumberedRoundTrip(t *testing.T) {
	c := parseOK(t, unnumConfig)
	ns := c.BGP.Neighbors
	if len(ns) != 3 || !ns[0].Interface || ns[0].RemoteAS != 65002 || ns[0].HoldTime != 9 || !ns[0].BFD ||
		!ns[1].V6Only || ns[1].PeerGroup != "FABRIC" || ns[2].RemoteASType != "internal" || ns[2].PeerGroup != "FABRIC" {
		t.Fatalf("neighbors: %+v", ns)
	}
	if len(c.BGP.PeerGroups) != 1 {
		t.Fatalf("peer groups: %v", c.BGP.PeerGroups)
	}
	if v := c.VRFs[0].BGP; v == nil || len(v.Neighbors) != 1 || !v.Neighbors[0].Interface {
		t.Fatalf("vrf: %+v", v)
	}
	text := renderIOS(c)
	for _, l := range []string{" neighbor eth1 interface remote-as 65002\n", " neighbor eth2 interface v6only peer-group FABRIC\n",
		" neighbor eth2.100 interface remote-as internal\n neighbor eth2.100 peer-group FABRIC\n", "  neighbor eth3 interface remote-as external\n"} {
		if !strings.Contains(text, l) {
			t.Errorf("missing %q in\n%s", l, text)
		}
	}
	again := parseOK(t, text)
	if !jsonEqual(canonicalConfig(c), canonicalConfig(again)) || renderIOS(again) != text {
		t.Fatalf("round trip:\n%s\n---\n%s", text, renderIOS(again))
	}
	c.InterfaceNaming = namingCisco
	cisco := renderIOS(c)
	if !strings.Contains(cisco, " neighbor GigabitEthernet0/0/1 interface remote-as 65002\n") {
		t.Fatalf("cisco names:\n%s", cisco)
	}
	if got := parseOK(t, cisco); got.BGP.Neighbors[0].Address != "eth1" {
		t.Fatalf("cisco names read back: %+v", got.BGP.Neighbors[0])
	}
}

// The split form, and lines about the neighbor before the one that makes it one.
func TestIOSUnnumberedSplitForm(t *testing.T) {
	c := parseOK(t, "router-id 192.0.2.1\nrouter bgp 65001\n neighbor eth1 description early\n neighbor eth1 interface\n neighbor eth1 remote-as external\n")
	if n := c.BGP.Neighbors; len(n) != 1 || !n[0].Interface || n[0].Description != "early" || n[0].RemoteASType != "external" || len(c.BGP.PeerGroups) != 0 {
		t.Fatalf("%+v %+v", n, c.BGP.PeerGroups)
	}
	// without "interface" a name still is a peer group
	c = parseOK(t, "router-id 192.0.2.1\nrouter bgp 65001\n neighbor eth1 peer-group\n neighbor eth1 remote-as external\n")
	if len(c.BGP.Neighbors) != 0 || len(c.BGP.PeerGroups) != 1 {
		t.Fatalf("%+v", c.BGP)
	}
}

func TestIOSUnnumberedErrors(t *testing.T) {
	bgp := "router-id 192.0.2.1\nvrf definition red\ninterface eth3\n vrf forwarding red\nrouter bgp 65001\n"
	for lines, want := range map[string]string{
		" neighbor eth1 interface\n": "remote-as",
		" neighbor eth1 interface remote-as 65002\n neighbor eth1 ebgp-multihop 3\n":         "ebgp-multihop",
		" neighbor eth1 interface remote-as 65002\n neighbor eth1 update-source Loopback0\n": "update-source",
		" neighbor Loopback0 interface remote-as 65002\n":                                    "loopback",
		" neighbor eth3 interface remote-as 65002\n":                                         "VRF red",
		" neighbor eth1 interface peer-group NONE\n":                                         "not defined",
		" address-family ipv4 vrf red\n  neighbor eth1 interface remote-as 65002\n":          "default VRF",
		" address-family ipv4 vrf red\n  neighbor eth3 remote-as 65002\n":                    "neighbor IFNAME interface",
	} {
		if _, err := parseIOS(bgp + lines); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: %v, want %q", lines, err, want)
		}
	}
	for _, j := range []string{
		`{"router_id":"192.0.2.1","bgp":{"asn":65001,"neighbors":[{"address":"192.0.2.2","interface":true,"remote_as":65002}]}}`,
		`{"router_id":"192.0.2.1","bgp":{"asn":65001,"neighbors":[{"address":"192.0.2.2","v6only":true,"remote_as":65002}]}}`,
	} {
		if _, err := parseConfig([]byte(j)); err == nil {
			t.Errorf("accepted: %s", j)
		}
	}
}

// Inherited settings that make no sense on a link are ignored, not refused.
func TestUnnumberedInheritsFromGroup(t *testing.T) {
	c := parseOK(t, "router-id 192.0.2.1\nrouter bgp 65001\n neighbor G peer-group\n neighbor G remote-as 65002\n neighbor G update-source Loopback0\n neighbor G ebgp-multihop 5\n neighbor eth1 interface peer-group G\n")
	b, err := newBGP(c.BGP, c.routerID, nil)
	if err != nil {
		t.Fatal(err)
	}
	p := b.peerAt(ifPeerKey("eth1"))
	if p == nil || p.unnum == nil || p.cfg.LocalAddress != "" || p.cfg.EBGPMultihop != 0 || !p.cfg.ExtendedNextHop || p.name() != "eth1" {
		t.Fatalf("%+v", p)
	}
}

func TestCLIUnnumberedConfigure(t *testing.T) {
	e := newE2ERig(t, "router-id 192.0.2.1\ninterface eth1\n!\nrouter bgp 65001\n bgp default ipv4-unicast\n neighbor G peer-group\n neighbor G remote-as external\n")
	nbr := func() *NeighborConfig {
		if ns := e.r.config().BGP.Neighbors; len(ns) == 1 {
			return &ns[0]
		}
		return nil
	}
	e.mustApply(t, "router bgp 65001", "neighbor Gi0/0/1 interface remote-as 65002", "neighbor eth1 timers 3 9",
		"address-family ipv6", "neighbor eth1 activate", "end")
	if n := nbr(); n == nil || n.Address != "eth1" || !n.Interface || n.RemoteAS != 65002 || n.HoldTime != 9 || !contains(n.Families, "ipv6") {
		t.Fatalf("%+v", n)
	}
	// another AS replaces the line, and so does the group form
	e.mustApply(t, "router bgp 65001", "neighbor eth1 interface remote-as 65003", "end")
	if n := nbr(); n == nil || n.RemoteAS != 65003 || n.HoldTime != 9 {
		t.Fatalf("%+v", n)
	}
	e.mustApply(t, "router bgp 65001", "neighbor eth1 interface v6only peer-group G", "end")
	if n := nbr(); n == nil || n.hasRemoteAS() || n.PeerGroup != "G" || !n.V6Only {
		t.Fatalf("%+v", n)
	}
	e.mustApply(t, "router bgp 65001", "neighbor eth1 remote-as internal", "no neighbor eth1 peer-group G", "end")
	if n := nbr(); n == nil || n.RemoteASType != "internal" || n.PeerGroup != "" || !n.V6Only {
		t.Fatalf("%+v", n)
	}
	// removing the interface line removes the neighbor, not turns it into a group
	for _, no := range []string{"no neighbor eth1 interface", "no neighbor eth1", "no neighbor eth1 interface remote-as 65002"} {
		e.mustApply(t, "router bgp 65001", "no neighbor eth1", "end")
		e.mustApply(t, "router bgp 65001", "neighbor eth1 interface remote-as 65002", "neighbor eth1 timers 3 9", "address-family ipv6", "neighbor eth1 activate", "end")
		if nbr() == nil {
			t.Fatal("not added again")
		}
		out := e.session(t, "router bgp 65001", no, "end")
		bg := e.r.config().BGP
		if len(bg.Neighbors) != 0 || len(bg.PeerGroups) != 1 || strings.Contains(out, "%") {
			t.Fatalf("%s: %s %+v %+v", no, out, bg.Neighbors, bg.PeerGroups)
		}
	}
	line, _ := completeWithInterfaces(iosGrammar()[modeBGP], "neighbor et", func() []string { return []string{"eth1", "lo"} })
	if line != "neighbor eth1 " {
		t.Errorf("completion: %q", line)
	}
}

// ---------------------------------------------------------------- discovery

type fakeND struct {
	mu    sync.Mutex
	links map[string]ndLink
	conns []*fakeNDConn
}

type fakeNDConn struct {
	sent   [][]byte
	closed chan struct{}
	once   sync.Once
	fail   error
}

func (f *fakeND) Link(n string) (ndLink, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	l, ok := f.links[n]
	return l, ok
}
func (f *fakeND) Open(string, int) (ndConn, error) {
	c := &fakeNDConn{closed: make(chan struct{})}
	f.conns = append(f.conns, c)
	return c, nil
}
func (c *fakeNDConn) Send(_, _ netip.Addr, p []byte) error {
	if c.fail != nil {
		return c.fail
	}
	c.sent = append(c.sent, bytes.Clone(p))
	return nil
}
func (c *fakeNDConn) Recv([]byte) (int, netip.Addr, int, error) {
	<-c.closed
	return 0, netip.Addr{}, 0, io.EOF
}
func (c *fakeNDConn) Close() error { c.once.Do(func() { close(c.closed) }); return nil }

var testMAC = net.HardwareAddr{2, 0, 0, 0, 0, 1}

// unnumPeer is a speaker with one interface neighbor on eth1 (ifindex 5, fe80::1).
func unnumPeer(t *testing.T, n NeighborConfig) (*BGP, *Peer, *fakeND) {
	t.Helper()
	n.Address, n.Interface = "eth1", true
	if !n.hasRemoteAS() {
		n.RemoteAS = 65002
	}
	b, err := newBGP(&BGPConfig{ASN: 65001, Neighbors: []NeighborConfig{n}}, ip("192.0.2.1"), newMainRIB(&fakeFIB{routes: map[netip.Prefix]Route{}}))
	if err != nil {
		t.Fatal(err)
	}
	b.log = discardLogger()
	nd := &fakeND{links: map[string]ndLink{"eth1": {Index: 5, Up: true, MAC: testMAC, LL: []netip.Addr{ip("fe80::1")}}}}
	p := b.peerAt(ifPeerKey("eth1"))
	p.unnum.nd = nd
	t.Cleanup(func() { p.unnum.mu.Lock(); p.unnum.closeConn(); p.unnum.mu.Unlock() })
	return b, p, nd
}

func raPacket(life uint16) []byte {
	b := make([]byte, 16)
	b[0], b[6], b[7] = 134, byte(life>>8), byte(life)
	return b
}

func TestPresenceRA(t *testing.T) {
	b := presenceRA(testMAC)
	if len(b) != 24 || b[0] != 134 || !bytes.Equal(b[4:16], make([]byte, 12)) || !bytes.Equal(b[16:], append([]byte{1, 1}, testMAC...)) {
		t.Fatalf("the advertisement must have lifetime 0 and no options but the MAC: %x", b)
	}
}

func TestRAFrom(t *testing.T) {
	ll := ip("fe80::2")
	for _, c := range []struct {
		pkt  []byte
		src  netip.Addr
		hops int
		ok   bool
	}{
		{raPacket(0), ll, 255, true}, {raPacket(1800), ll, 255, true},
		{raPacket(0), ll, 254, false}, {raPacket(0), ll, -1, false},
		{raPacket(0), ip("2001:db8::2"), 255, false}, {raPacket(0)[:12], ll, 255, false},
		{append([]byte{134, 1}, make([]byte, 14)...), ll, 255, false}, {[]byte{135, 0, 0, 0, 0, 0, 0, 0}, ll, 255, false},
	} {
		if _, ok := raFrom(c.pkt, c.src, c.hops); ok != c.ok {
			t.Errorf("%x from %s hops %d: %v", c.pkt, c.src, c.hops, ok)
		}
	}
}

func TestUnnumberedDiscovery(t *testing.T) {
	b, p, nd := unnumPeer(t, NeighborConfig{})
	n, now := p.unnum, time.Now()
	remote := func() string {
		a, _, err := n.remote()
		if err != nil {
			return err.Error()
		}
		return a.String()
	}
	want := func(what, s string) {
		t.Helper()
		if got := remote(); !strings.Contains(got, s) {
			t.Fatalf("%s: %q, want %q", what, got, s)
		}
	}
	link := func(l ndLink, ok bool) {
		nd.mu.Lock()
		defer nd.mu.Unlock()
		if delete(nd.links, "eth1"); ok {
			nd.links["eth1"] = l
		}
	}
	up := nd.links["eth1"]

	link(up, false)
	p.discoverStep(now)
	want("interface appears late", "does not exist")
	noLL := up
	noLL.LL = nil
	link(noLL, true)
	p.discoverStep(now)
	want("no link-local address yet", "no IPv6 link-local")
	c := nd.conns[0]
	if len(c.sent) != 0 {
		t.Fatal("sent without a source address")
	}
	link(up, true)
	c.fail = io.ErrShortWrite // duplicate address detection
	p.discoverStep(now)
	c.fail = nil
	p.discoverStep(now)
	want("up", "waiting for a router advertisement")
	if len(c.sent) != 2 || c.sent[0][0] != 134 || c.sent[1][0] != 133 {
		t.Fatalf("want an advertisement and a solicitation: %x", c.sent)
	}

	p.heardND(c, raPacket(0), ip("fe80::1"), 255, now) // our own
	want("own packet", "waiting")
	p.heardND(c, raPacket(0), ip("fe80::2"), 255, now)
	want("heard", "fe80::2")

	// the neighbor changes its address: the old one does not answer and goes
	now = now.Add(time.Minute)
	p.heardND(c, raPacket(0), ip("fe80::3"), 255, now)
	want("two", "2 routers on eth1 (fe80::2, fe80::3)")
	now = now.Add(20 * time.Second)
	p.heardND(c, raPacket(0), ip("fe80::3"), 255, now)
	p.discoverStep(now.Add(6 * time.Second))
	want("changed address", "fe80::3")

	// two routers that both keep answering: refused as long as both are there
	for i := 0; i < 10; i++ {
		now = now.Add(10 * time.Second)
		p.heardND(c, raPacket(0), ip("fe80::3"), 255, now)
		p.heardND(c, raPacket(0), ip("fe80::4"), 255, now)
		p.discoverStep(now)
		want("two routers", "2 routers")
	}
	if err := p.admit(ip("fe80::3%eth1"), now); err == nil {
		t.Fatal("accepted a session on an ambiguous link")
	}

	// a neighbor that falls silent is remembered for its advertised maximum, then gone
	p.discoverStep(now.Add(26 * time.Second))
	want("both silent", "waiting")
	p.heardND(c, raPacket(0), ip("fe80::2"), 255, now)
	p.discoverStep(now.Add(29 * time.Minute))
	want("silent for a while", "fe80::2")
	p.discoverStep(now.Add(31 * time.Minute))
	want("expired", "waiting")

	// link flap
	p.heardND(c, raPacket(0), ip("fe80::2"), 255, now)
	down := up
	down.Up = false
	link(down, true)
	p.discoverStep(now)
	want("down", "is down")
	if !b.linkDown[5] {
		t.Error("the link is not marked down")
	}
	select {
	case <-c.closed:
	default:
		t.Error("socket left open on a dead link")
	}
	link(up, true)
	p.discoverStep(now)
	want("up again", "waiting")
	if b.linkDown[5] || len(nd.conns) != 2 {
		t.Errorf("down %v, sockets %d", b.linkDown, len(nd.conns))
	}
	p.heardND(c, raPacket(0), ip("fe80::9"), 255, now)
	want("packet from the old socket", "waiting")

	// deleted and created again between two looks: the index tells
	p.heardND(nd.conns[1], raPacket(0), ip("fe80::2"), 255, now)
	again := up
	again.Index = 9
	link(again, true)
	p.discoverStep(now)
	want("new interface", "waiting")
	if len(nd.conns) != 3 || !b.linkDown[5] {
		t.Errorf("sockets %d, down %v", len(nd.conns), b.linkDown)
	}
}

func TestUnnumberedOwnRA(t *testing.T) {
	b, p, nd := unnumPeer(t, NeighborConfig{})
	served := false
	b.raServed = func(n string) bool { return served && n == "eth1" }
	now := time.Now()
	count := func() (ra int) {
		for _, m := range nd.conns[0].sent {
			if m[0] == 134 {
				ra++
			}
		}
		return
	}
	for i := 0; i < 60; i++ {
		p.discoverStep(now.Add(time.Duration(i) * time.Second))
	}
	if n := count(); n < 6 || n > 9 {
		t.Fatalf("%d advertisements in a minute", n)
	}
	served = true // "ipv6 nd" on the interface: those advertisements announce us
	before := count()
	for i := 60; i < 120; i++ {
		p.discoverStep(now.Add(time.Duration(i) * time.Second))
	}
	p.heardND(nd.conns[0], []byte{133, 0, 0, 0, 0, 0, 0, 0}, ip("fe80::2"), 255, now.Add(2*time.Minute))
	if count() != before {
		t.Fatal("advertised next to the interface's own advertisements")
	}
	served = false
	p.discoverStep(now.Add(3 * time.Minute))
	at := now.Add(3 * time.Minute)
	before = count()
	p.heardND(nd.conns[0], []byte{133, 0, 0, 0, 0, 0, 0, 0}, ip("fe80::2"), 255, at.Add(time.Second))
	p.heardND(nd.conns[0], []byte{133, 0, 0, 0, 0, 0, 0, 0}, ip("fe80::2"), 255, at.Add(4*time.Second))
	p.heardND(nd.conns[0], []byte{133, 0, 0, 0, 0, 0, 0, 0}, ip("fe80::2"), 255, at.Add(5*time.Second))
	if count() != before+1 {
		t.Fatalf("solicitations must be answered at most every 3 s: %d", count()-before)
	}
}

func TestUnnumberedAdmit(t *testing.T) {
	b, p, _ := unnumPeer(t, NeighborConfig{})
	now := time.Now()
	if p.admit(ip("fe80::2%eth1"), now) == nil {
		t.Fatal("accepted before the interface was seen")
	}
	p.discoverStep(now)
	if p.admit(ip("2001:db8::2"), now) == nil {
		t.Fatal("accepted a global address")
	}
	if err := p.admit(ip("fe80::2%eth1"), now); err != nil { // it heard us before we heard it
		t.Fatal(err)
	}
	if a, _, _ := p.unnum.remote(); a != ip("fe80::2") {
		t.Fatalf("not learned: %s", a)
	}
	if p.admit(ip("fe80::3%eth1"), now) == nil {
		t.Fatal("accepted a second router")
	}
	if b.ifPeer(ip("fe80::2%eth1")) != p || b.ifPeer(ip("fe80::2%eth2")) != nil || b.ifPeer(ip("fe80::2")) != nil || b.ifPeer(ip("192.0.2.2")) != nil {
		t.Fatal("a connection belongs to the interface it arrived on")
	}

	_, p, _ = unnumPeer(t, NeighborConfig{Password: "k"})
	p.discoverStep(now)
	if err := p.admit(ip("fe80::2%eth1"), now); err != errKeyWait {
		t.Fatalf("accepted without the key on the listener: %v", err)
	}
	p.unnum.keyed, p.unnum.keyedAt = ip("fe80::2"), now
	if err := p.admit(ip("fe80::2%eth1"), now.Add(100*time.Millisecond)); err != errKeyWait {
		t.Fatalf("accepted what may have connected before the key: %v", err)
	}
	if err := p.admit(ip("fe80::2%eth1"), now.Add(2*time.Second)); err != nil {
		t.Fatal(err)
	}
}

func TestListenerKeysShared(t *testing.T) {
	k := &listenerKeys{held: map[netip.Addr]*heldKey{}}
	mk := func(pw string) *Peer { return &Peer{cfg: NeighborConfig{Password: pw}} }
	a, b, c := mk("x"), mk("x"), mk("y")
	k.held[ip("fe80::2")] = &heldKey{password: "x", users: map[*Peer]bool{a: true}}
	if err := k.acquire(nil, ip("fe80::2"), b); err != nil {
		t.Fatal(err)
	}
	if k.acquire(nil, ip("fe80::2"), c) == nil {
		t.Fatal("two keys for one address")
	}
	k.release(nil, ip("fe80::2"), a)
	k.release(nil, ip("fe80::2"), c) // holds nothing
	if k.held[ip("fe80::2")] == nil {
		t.Fatal("removed while in use")
	}
	k.release(nil, ip("fe80::2"), b)
	if len(k.held) != 0 {
		t.Fatal("left behind")
	}
}

// ---------------------------------------------------------------- next hops

// unnumRIB is a speaker with interface neighbors on eth1 (5) and eth2 (6), whose
// link-local addresses are the same.
func unnumRIB(t *testing.T) (*BGP, *session, *session, *fakeFIB) {
	t.Helper()
	fib := &fakeFIB{routes: map[netip.Prefix]Route{}}
	b, err := newBGP(&BGPConfig{ASN: 65001, MaximumPathsEBGP: 4, ASPathMultipathRelax: true, Neighbors: []NeighborConfig{
		{Address: "eth1", Interface: true, RemoteAS: 65002}, {Address: "eth2", Interface: true, RemoteAS: 65002}}}, ip("192.0.2.1"), newMainRIB(fib))
	if err != nil {
		t.Fatal(err)
	}
	b.log = discardLogger()
	mk := func(name string, idx int) *session {
		s := &session{peer: b.peerAt(ifPeerKey(name)), ifindex: idx, local6LL: ip("fe80::1"), localAddr: ip("fe80::1%" + name), remoteAddr: ip("fe80::2%" + name),
			remoteID: ip("192.0.2.2"), extNH: true, families: map[afiSafi]bool{famIPv4: true, famIPv6: true}, adjOut: map[nlri]struct{}{}, qsig: make(chan struct{}, 1)}
		b.sessions[s] = struct{}{}
		return s
	}
	return b, mk("eth1", 5), mk("eth2", 6), fib
}

func viaPeer(nh string) *pathAttrs {
	a := &pathAttrs{Origin: originIGP, LinkLocal: ip("fe80::2"), ASPath: []asSegment{{asSequence, []uint32{65002}}}}
	if nh != "" {
		a.NextHop = ip(nh)
	}
	return a
}

func TestUnnumberedECMPAndLinkDown(t *testing.T) {
	b, s1, s2, fib := unnumRIB(t)
	for _, p := range []string{"198.51.100.0/24", "2001:db8:1::/48"} {
		n := prefixNLRI(pfx(p))
		b.addPath(s1, n, viaPeer(""), nil)
		b.addPath(s2, n, viaPeer("2001:db8:ffff::2"), nil) // a global address no route reaches
		r := fib.routes[n.Prefix]
		if r.NextHop != ip("fe80::2") || r.Ifindex != 5 || len(r.Alt) != 1 || r.Alt[0].Addr != ip("fe80::2") || r.Alt[0].Ifindex != 6 {
			t.Fatalf("%s: want both links: %+v", p, r)
		}
		b.setLinkState(5, false)
		if r := fib.routes[n.Prefix]; r.Ifindex != 6 || len(r.Alt) != 0 {
			t.Fatalf("%s: link down: %+v", p, r)
		}
		b.setLinkState(6, false)
		if r, ok := fib.routes[n.Prefix]; ok {
			t.Fatalf("%s: both links down: %+v", p, r)
		}
		b.setLinkState(5, true)
		b.setLinkState(6, true)
		if r := fib.routes[n.Prefix]; len(r.Alt) != 1 {
			t.Fatalf("%s: links back: %+v", p, r)
		}
	}
	// what the kernel is told: RTA_VIA with each link's index
	r := fib.routes[pfx("198.51.100.0/24")]
	via := append(binary.NativeEndian.AppendUint16(nil, afINET6), ip("fe80::2").AsSlice()...)
	if m := routeMsg(rtmNewRoute, &r, rtTableMain); bytes.Count(m, rtattr(nil, rtaVia, via)) != 2 {
		t.Errorf("no multipath over both links in %x", m)
	}
}

func TestUnnumberedMixedECMP(t *testing.T) {
	b, s1, _, fib := unnumRIB(t)
	testConnected(b.mrib, "192.0.2.0/24")
	num := &session{peer: &Peer{addr: ip("192.0.2.9"), cfg: NeighborConfig{RemoteAS: 65002}}, local4: ip("192.0.2.1"), remoteID: ip("192.0.2.9"),
		families: map[afiSafi]bool{famIPv4: true}, adjOut: map[nlri]struct{}{}, qsig: make(chan struct{}, 1)}
	n := prefixNLRI(pfx("198.51.100.0/24"))
	b.addPath(s1, n, viaPeer(""), nil)
	b.addPath(num, n, &pathAttrs{Origin: originIGP, NextHop: ip("192.0.2.9"), ASPath: viaPeer("").ASPath}, nil)
	r := fib.routes[n.Prefix]
	if len(r.Alt) != 1 || r.NextHop != ip("fe80::2") || r.Ifindex != 5 || r.Alt[0].Addr != ip("192.0.2.9") {
		t.Fatalf("%+v", r)
	}
	b.mrib.Delete("connected", pfx("192.0.2.0/24"))
	b.nextHopScan()
	if r := fib.routes[n.Prefix]; len(r.Alt) != 0 || r.Ifindex != 5 {
		t.Fatalf("the numbered path must go with its subnet: %+v", r)
	}
}

func TestUnnumberedExport(t *testing.T) {
	b, s1, s2, _ := unnumRIB(t)
	n4, n6 := prefixNLRI(pfx("198.51.100.0/24")), prefixNLRI(pfx("2001:db8:1::/48"))
	ll := ip("fe80::1")
	for _, n := range []nlri{n4, n6} {
		a := b.exportAttrs(s1, &bgpPath{NLRI: n, Attrs: &pathAttrs{Origin: originIGP}})
		if a == nil || a.NextHop != ll || a.LinkLocal != ll {
			t.Fatalf("%s to a link without addresses: %+v", n, a)
		}
		u, err := decodeUpdate(encodeMPUpdate(n.Fam, a, []nlri{n}, nil, true, nil)[bgpHeaderLen:], true)
		if err != nil || u.MPReach == nil || u.MPReach.NextHop != ll || u.MPReach.LinkLocal != ll {
			t.Fatalf("%s: %v %+v", n, err, u)
		}
	}
	s1.local6 = ip("2001:db8::1")
	if a := b.exportAttrs(s1, &bgpPath{NLRI: n6, Attrs: &pathAttrs{Origin: originIGP}}); a.NextHop != ip("2001:db8::1") || a.LinkLocal != ll {
		t.Fatalf("with a global address: %+v", a)
	}

	// to an iBGP neighbor with an address: never the link-local address of another link
	ib := &session{peer: &Peer{addr: ip("2001:db8:2::2"), ibgp: true, cfg: NeighborConfig{RemoteAS: 65001}}, local6: ip("2001:db8:2::1"), local6LL: ip("fe80::7"),
		ifindex: 8, local4: ip("192.0.2.1"), families: s1.families, adjOut: map[nlri]struct{}{}}
	for _, n := range []nlri{n4, n6} {
		a := b.exportAttrs(ib, &bgpPath{NLRI: n, src: s2, Attrs: viaPeer("")})
		want := ip("192.0.2.1")
		if n.Fam == famIPv6 {
			want = ip("2001:db8:2::1")
		}
		if a == nil || a.NextHop != want || a.LinkLocal == ip("fe80::2") {
			t.Fatalf("%s to iBGP: %+v", n, a)
		}
	}
	ib.local6, ib.local6LL, ib.peer.addr = netip.Addr{}, netip.Addr{}, ip("192.0.2.77")
	if a := b.exportAttrs(ib, &bgpPath{NLRI: n6, src: s2, Attrs: viaPeer("")}); a != nil {
		t.Fatalf("no IPv6 address to give: the route must be withheld: %+v", a)
	}
	// iBGP interface neighbor, route from another link: our address on its link
	s1.peer.ibgp, s1.local6 = true, netip.Addr{}
	if a := b.exportAttrs(s1, &bgpPath{NLRI: n6, src: s2, Attrs: viaPeer("")}); a == nil || a.NextHop != ll {
		t.Fatalf("iBGP interface neighbor: %+v", a)
	}
}

func TestUnnumberedNextHopPeerAddress(t *testing.T) {
	b, s1, _, fib := unnumRIB(t)
	b.pol = mustPolicy(t, &PolicyConfig{RouteMaps: map[string][]RouteMapEntry{"PA": {{Seq: 10, Action: "permit", Set: RouteMapSet{NextHop: "peer-address"}}}}})
	s1.peer.cfg.RouteMapIn, s1.peer.cfg.RouteMapOut = "PA", "PA"
	for _, n := range []nlri{prefixNLRI(pfx("198.51.100.0/24")), prefixNLRI(pfx("2001:db8:1::/48"))} {
		b.addPath(s1, n, viaPeer("2001:db8:ffff::2"), nil)
		if r := fib.routes[n.Prefix]; r.NextHop != ip("fe80::2") || r.Ifindex != 5 {
			t.Errorf("%s: %+v", n, r)
		}
	}
}

func TestUnnumberedStatusAndClear(t *testing.T) {
	b, s1, _, _ := unnumRIB(t)
	n := prefixNLRI(pfx("198.51.100.0/24"))
	b.addPath(s1, n, viaPeer(""), nil)
	s1.peer.est, s1.peer.state = s1, "Established"
	st := b.NeighborStatus()
	if len(st) != 2 || st[0].Address != "eth1" || st[0].Unnumbered == nil || st[0].Unnumbered.Address != "fe80::2" || st[0].Unnumbered.Local != "fe80::1" {
		t.Fatalf("%+v", st)
	}
	if r := b.RIBStatus(); len(r) != 1 || r[0].From != "eth1" || r[0].NextHop != "fe80::2" {
		t.Fatalf("%+v", r)
	}
	if _, p, err := b.session("eth1"); err != nil || p != s1.peer {
		t.Fatal(err)
	}
	if _, _, err := b.session("eth7"); err == nil {
		t.Fatal("found eth7")
	}
	if h := s1.bmpHeader(time.Now()); !bytes.Equal(h[10:26], ip("fe80::2").AsSlice()) {
		t.Errorf("BMP peer address: %x", h)
	}
}

// ---------------------------------------------------------------- reconfiguration

func TestUnnumberedReconfigure(t *testing.T) {
	b, s1, s2, _ := unnumRIB(t)
	p1, p2 := s1.peer, s2.peer
	cfg := *b.cfg
	cfg.Neighbors = []NeighborConfig{{Address: "eth1", Interface: true, RemoteAS: 65002, Description: "leaf", V6Only: true, Weight: 5},
		{Address: "eth2", Interface: true, RemoteAS: 65003}, {Address: "eth3", Interface: true, RemoteASType: "external"}}
	if err := b.reconfigure(&cfg, b.pol, false); err != nil {
		t.Fatal(err)
	}
	if b.peerAt(ifPeerKey("eth1")) != p1 || p1.cfg.Weight != 5 {
		t.Error("eth1 must keep its session")
	}
	if p := b.peerAt(ifPeerKey("eth2")); p == nil || p == p2 || p.cfg.RemoteAS != 65003 {
		t.Error("eth2 has a new AS")
	}
	if b.peerAt(ifPeerKey("eth3")) == nil {
		t.Error("eth3 was not added")
	}
	cfg.Neighbors = cfg.Neighbors[:1]
	if err := b.reconfigure(&cfg, b.pol, false); err != nil || len(b.peerMap()) != 1 {
		t.Errorf("%v: %d neighbors", err, len(b.peerMap()))
	}
}

// A BFD packet that starts a session is matched by the link when the address is on several.
func TestBFDDuplicateLinkLocal(t *testing.T) {
	b := newBFD(nil)
	b.log = discardLogger()
	b.dial = func(netip.Addr, netip.Addr, string, bool) (bfdSender, error) { return nil, io.EOF }
	up := map[string]int{}
	for _, i := range []string{"eth1", "eth2"} {
		defer b.Watch(ip("fe80::2"), netip.Addr{}, i, false, "", func(bool) { up[i]++ })()
	}
	pkt := (&bfdPacket{Version: bfdVersion, State: bfdDown, DetectMult: 3, MyDisc: 77, DesiredMinTx: 1000000, RequiredMinRx: 300000}).encode()
	for i := 0; i < 3; i++ {
		b.receive(pkt, ip("fe80::2%eth2"), false, 255)
	}
	for k, s := range b.sessions {
		if want := uint64(3); k.iface == "eth2" && s.rxCount != want || k.iface == "eth1" && s.rxCount != 0 {
			t.Errorf("%s received %d", k.iface, s.rxCount)
		}
	}
}

// ---------------------------------------------------------------- VPP and firewall

func TestVPPInterfaceNeighbor(t *testing.T) {
	c := parseOK(t, "router-id 192.0.2.1\ndataplane vpp\n port eth1 af-packet veth1\n port eth2 af-packet veth2\n!\nrouter bgp 65001\n neighbor eth1 interface remote-as external\n")
	w := vppIfWants(c, func(string) uint32 { return 0 })
	if !w["eth1"].IP4 || w["eth2"].IP4 || w["eth1"].Kernel != "" {
		t.Fatalf("%+v", w)
	}
	d, f, _ := vppRig(t)
	if err := d.connect(f); err != nil {
		t.Fatal(err)
	}
	d.setIfaces(w)
	tee := &vppTeeFIB{inner: orderFIB{&[]string{}}, dp: d}
	_ = tee.Replace(&Route{Prefix: pfx("198.51.100.0/24"), NextHop: ip("fe80::2"), Ifindex: 5, Proto: "bgp", Alt: []PathNH{{Addr: ip("fe80::2"), Ifindex: 6}}})
	d.sync()
	if !f.ip4On[1] || f.ip4On[2] {
		t.Errorf("IPv4 on the ports: %v", f.ip4On)
	}
	r := f.route(0, "198.51.100.0/24")
	if r == nil || len(r.Paths) != 2 || r.Paths[0].NextHop != ip("fe80::2") || r.Paths[0].SwIfIndex == r.Paths[1].SwIfIndex {
		t.Errorf("IPv4 route over both links: %+v", r)
	}
	w = map[string]vppIfWant{"eth1": {MTU: 1500}, "eth2": w["eth2"]}
	d.setIfaces(w)
	d.sync()
	if f.ip4On[1] {
		t.Error("IPv4 left on after the neighbor went")
	}
}

func TestFirewallAllowsInterfaceNeighbor(t *testing.T) {
	c := parseOK(t, strings.Replace(unnumConfig, "neighbor eth3 activate", "neighbor eth3 bfd\n  neighbor eth3 activate", 1))
	rules := strings.Join(controlPlaneRules(c), "\n")
	for _, want := range []string{
		`iifname { "eth1" } ip6 saddr fe80::/10 ip6 daddr fe80::/10 tcp dport 179`,
		`iifname { "eth1" } ip6 saddr fe80::/10 ip6 daddr fe80::/10 udp dport { 3784, 3785 }`,
		`iifname { "eth2" } ip6 saddr fe80::/10 ip6 daddr fe80::/10 tcp dport 179`,
		`iifname { "eth3", "red" } ip6 saddr fe80::/10 ip6 daddr fe80::/10 udp dport { 3784, 3785 }`,
	} {
		if !strings.Contains(rules, want) {
			t.Errorf("missing %s in\n%s", want, rules)
		}
	}
}

// Settings a VRF neighbor has once are written in both address families: "no" in one
// removes them, and "no neighbor GROUP peer-group" removes the group.
func TestCLINegateBGPShared(t *testing.T) {
	e := newE2ERig(t, `router-id 1.1.1.1
vrf definition red
router bgp 65001
 neighbor G peer-group
 neighbor G remote-as 65009
 address-family ipv6 unicast
  neighbor G activate
 exit-address-family
 address-family ipv4 vrf red
  neighbor 10.0.0.2 remote-as 65002
  neighbor 10.0.0.2 password lab-key
  neighbor 10.0.0.2 activate
  redistribute connected
 exit-address-family
 address-family ipv6 vrf red
  neighbor 10.0.0.2 remote-as 65002
  neighbor 10.0.0.2 activate
 exit-address-family
`)
	e.mustApply(t, "router bgp 65001", "no neighbor G peer-group", "address-family ipv4 vrf red",
		"no neighbor 10.0.0.2 password", "no redistribute connected", "end")
	got := e.r.runningIOS()
	for _, gone := range []string{"neighbor G", "password", "redistribute"} {
		if strings.Contains(got, gone) {
			t.Errorf("%q still configured:\n%s", gone, got)
		}
	}
	if strings.Count(got, "neighbor 10.0.0.2 activate") != 2 {
		t.Errorf("the neighbor must stay in both families:\n%s", got)
	}
}

// A next hop (a loopback) that is reached through an unnumbered BGP route: the route
// leaves over the same links, and stops when they are gone.
func TestUnnumberedCarriesNextHops(t *testing.T) {
	b, s1, s2, fib := unnumRIB(t)
	for _, c := range [][3]string{{"192.0.2.2/32", "192.0.2.2", "203.0.113.0/24"}, {"2001:db8::2/128", "2001:db8::2", "2001:db8:5::/48"}} {
		n := prefixNLRI(pfx(c[0]))
		b.addPath(s1, n, viaPeer(""), nil)
		b.addPath(s2, n, viaPeer(""), nil)
		b.mrib.Set(&Route{Prefix: pfx(c[2]), Proto: "static", Distance: 1, NextHop: ip(c[1])})
		r := fib.routes[pfx(c[2])]
		if r.NextHop != ip("fe80::2") || r.Ifindex != 5 || len(r.Alt) != 1 || r.Alt[0].Addr != ip("fe80::2") || r.Alt[0].Ifindex != 6 {
			t.Fatalf("%s: want both links: %+v", c[2], r)
		}
		b.setLinkState(5, false)
		if r := fib.routes[pfx(c[2])]; r.Ifindex != 6 || len(r.Alt) != 0 {
			t.Fatalf("%s: link down: %+v", c[2], r)
		}
		b.setLinkState(6, false)
		if r, ok := fib.routes[pfx(c[2])]; ok {
			t.Fatalf("%s: both links down: %+v", c[2], r)
		}
		b.setLinkState(5, true)
		b.setLinkState(6, true)
	}
}
