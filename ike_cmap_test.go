package main

import (
	"bytes"
	"crypto/rand"
	"fmt"
	"log/slog"
	mrand "math/rand"
	"net/netip"
	"slices"
	"sort"
	"strings"
	"testing"
	"time"
)

// cmapNet is some routers with crypto maps on one simulated network. Each is built from
// IOS text; its kernel is fakeXFRM, whose policies and SAs decide about packets.
type cmapNet struct {
	t     testing.TB
	now   time.Time
	rnd   *mrand.Rand
	nodes map[netip.Addr]*cmapNode
	queue []cmapFlight
	loss  float64
}

type cmapFlight struct {
	at time.Time
	p  ikePacket
}

type cmapNode struct {
	n    *cmapNet
	addr netip.Addr
	e    *ikeEngine
	k    *fakeXFRM
	log  *bytes.Buffer
	dead bool
}

func newCMapNet(t testing.TB, seed int64) *cmapNet {
	return &cmapNet{t: t, now: time.Unix(1800000000, 0), rnd: mrand.New(mrand.NewSource(seed)), nodes: map[netip.Addr]*cmapNode{}}
}

const cmapTestIKE = `crypto ikev2 keyring K
 peer all
  address 0.0.0.0 0.0.0.0
  pre-shared-key correct-horse-battery-staple
crypto ikev2 profile P
 match identity remote address 0.0.0.0 0.0.0.0
 authentication local pre-share
 authentication remote pre-share
 keyring local K
`

// cmapNodeConf is a router's text: its WAN address, access lists and map entries.
func cmapNodeConf(addr, lists, maps string) string {
	return lists + cmapTestIKE + maps + "interface eth0\n ip address " + addr + " 255.255.255.0\n crypto map M\n"
}

func (n *cmapNet) add(addr, text string) *cmapNode {
	n.t.Helper()
	d := &cmapNode{n: n, addr: netip.MustParseAddr(addr), log: &bytes.Buffer{}}
	d.k = &fakeXFRM{sas: map[string]espSA{}, use: map[string]*espUsage{}, policies: map[string]ipsecPolicies{}, seen: map[string]bool{},
		born: map[string]time.Time{}, now: func() time.Time { return n.now }, t: n.t}
	d.e = newIKEEngine(ikeEnv{Now: func() time.Time { return n.now }, Rand: n.rnd, Kernel: d.k,
		Local: func(*ikeConnConf) (netip.Addr, error) { return d.addr, nil },
		Send: func(p ikePacket) {
			if !p.Keepalive && n.rnd.Float64() >= n.loss {
				n.queue = append(n.queue, cmapFlight{n.now.Add(time.Duration(n.rnd.Int63n(int64(20 * time.Millisecond)))), ikePacket{Local: p.Remote, Remote: p.Local, Data: bytes.Clone(p.Data)}})
			}
		},
		Log: slog.New(slog.NewTextHandler(d.log, nil))})
	n.nodes[d.addr] = d
	d.configure(text)
	return d
}

func (d *cmapNode) configure(text string) {
	d.n.t.Helper()
	c, err := cmapParse(text)
	if err != nil {
		d.n.t.Fatalf("%v\n%s", err, text)
	}
	conns, err := ipsecConns(c)
	maps, _, err2 := cryptoMaps(c)
	if err != nil || err2 != nil || len(maps) == 0 {
		d.n.t.Fatal(err, err2, len(maps))
	}
	d.e.Configure(conns, d.e.glob)
	d.e.ConfigureMaps(maps)
}

func (n *cmapNet) run(d time.Duration) {
	for end := n.now.Add(d); n.now.Before(end); {
		next := n.now.Add(100 * time.Millisecond)
		for {
			sort.SliceStable(n.queue, func(a, b int) bool { return n.queue[a].at.Before(n.queue[b].at) })
			if len(n.queue) == 0 || n.queue[0].at.After(next) {
				break
			}
			f := n.queue[0]
			n.queue = n.queue[1:]
			n.now = f.at
			if to := n.nodes[f.p.Local.Addr()]; to != nil && !to.dead {
				to.e.Input(f.p)
			}
		}
		n.now = next
		for _, a := range slices.SortedFunc(func(yield func(netip.Addr) bool) {
			for a := range n.nodes {
				if !yield(a) {
					return
				}
			}
		}, netip.Addr.Compare) {
			if d := n.nodes[a]; !d.dead {
				d.e.Tick()
			}
		}
	}
}

func (n *cmapNet) dump() string {
	s := ""
	for a, d := range n.nodes {
		s += fmt.Sprintf("== %s\n%s\nmaps %+v\nSAs:\n", a, d.log, d.k.maps)
		for id, x := range d.k.sas {
			s += fmt.Sprintf("  %s in=%v reqid %x %s\n", id, x.In, x.Reqid, x.Box)
		}
	}
	return s
}

func (n *cmapNet) until(d time.Duration, what string, ok func() bool) {
	n.t.Helper()
	for end := n.now.Add(d); n.now.Before(end); n.run(100 * time.Millisecond) {
		if ok() {
			return
		}
	}
	if !ok() {
		n.t.Fatalf("not within %v: %s\n%s", d, what, n.dump())
	}
}

func testPkt(src, dst string, proto uint8, sport, dport uint16) cmapPkt {
	return cmapPkt{netip.MustParseAddr(src), netip.MustParseAddr(dst), proto, sport, dport}
}

// forward sends a packet out of the router's interface: "clear", "drop", or "esp ADDR"
// when the router at ADDR takes it out of an SA.
func (d *cmapNode) forward(k cmapPkt) string {
	var best *cmapPolicy
	for _, t := range d.k.maps {
		for i := range t.Policies {
			p := &t.Policies[i]
			if p.Box.v6() == k.Src.Is6() && p.ICMPv6 == 0 && p.Box.has(k) && (best == nil || p.Prio < best.Prio) {
				best = p
			}
		}
	}
	switch {
	case best == nil || best.Action == cmapBypass:
		return "clear"
	case best.Action == cmapBlock:
		return "drop"
	}
	var out *espSA
	for id, s := range d.k.sas {
		if !s.In && s.Reqid == best.Reqid && s.Transport == best.Transport && s.Src == best.Local && s.Dst == best.Remote && s.Box.has(k) &&
			(out == nil || d.k.born[id].After(d.k.born[xkey(out.Dst, out.SPI)])) {
			out = &s
		}
	}
	if out == nil {
		d.e.Acquire(best.Reqid, k)
		return "drop"
	}
	to := d.n.nodes[out.Dst]
	if to == nil {
		return "lost"
	}
	in, ok := to.k.sas[xkey(out.Dst, out.SPI)]
	back := cmapPkt{k.Dst, k.Src, k.Proto, k.DPort, k.SPort}
	if to.dead || !ok || !in.In || !bytes.Equal(in.Encr, out.Encr) || in.Transport != out.Transport || !in.Box.has(back) {
		return "lost"
	}
	d.k.use[xkey(out.Dst, out.SPI)].Packets++
	to.k.use[xkey(out.Dst, out.SPI)].Packets++
	return "esp " + to.addr.String()
}

const (
	siteA = "ip access-list extended TO-B\n permit ip 10.1.0.0 0.0.255.255 10.2.0.0 0.0.255.255\n"
	siteB = "ip access-list extended TO-A\n permit ip 10.2.0.0 0.0.255.255 10.1.0.0 0.0.255.255\n"
	mapA  = "crypto map M 10 ipsec-isakmp\n match address TO-B\n set peer 198.51.100.1\n set ikev2-profile P\n"
	mapB  = "crypto map M 10 ipsec-isakmp\n match address TO-A\n set peer 192.0.2.1\n set ikev2-profile P\n"
)

func TestCMapOnDemand(t *testing.T) {
	for seed := range int64(10) {
		n := newCMapNet(t, seed)
		a, b := n.add("192.0.2.1", cmapNodeConf("192.0.2.1", siteA, mapA)), n.add("198.51.100.1", cmapNodeConf("198.51.100.1", siteB, mapB))
		n.run(time.Minute)
		if len(a.k.sas)+len(b.k.sas) != 0 {
			t.Fatal("negotiated without traffic")
		}
		go1, go2 := testPkt("10.1.2.3", "10.2.3.4", 17, 5, 6), testPkt("10.2.3.4", "10.1.2.3", 6, 80, 1000)
		if got := a.forward(testPkt("10.1.2.3", "203.0.113.9", 17, 5, 6)); got != "clear" {
			t.Fatal(got)
		}
		n.until(5*time.Second, "SA after a packet", func() bool { return a.forward(go1) == "esp 198.51.100.1" })
		if got := b.forward(go2); got != "esp 192.0.2.1" {
			t.Fatal(got, n.dump())
		}
		// both rekeys, with traffic all the time
		for end := n.now.Add(26 * time.Hour); n.now.Before(end); n.run(20 * time.Second) {
			if x, y := a.forward(go1), b.forward(go2); x != "esp 198.51.100.1" || y != "esp 192.0.2.1" {
				t.Fatalf("%s %s at %s\n%s", x, y, n.now, n.dump())
			}
		}
		if len(a.k.sas) > 4 || len(b.k.sas) > 4 {
			t.Fatal("SAs are left over", n.dump())
		}
		// the peer goes: closed, and back when it is
		b.dead = true
		n.until(5*time.Minute, "dead peer noticed", func() bool { return a.forward(go1) == "drop" })
		n.add("198.51.100.1", cmapNodeConf("198.51.100.1", siteB, mapB)) // restarted
		n.until(3*time.Minute, "back", func() bool { return a.forward(go1) == "esp 198.51.100.1" })
	}
}

// Several entries with one peer share its IKE SA; denied traffic goes to the next entry.
func TestCMapEntriesAndDeny(t *testing.T) {
	n := newCMapNet(t, 1)
	lists := `ip access-list extended L1
 deny ip any host 10.2.0.9
 deny tcp any any eq 22
 permit ip 10.1.0.0 0.0.255.255 10.2.0.0 0.0.255.255
ip access-list extended L2
 permit ip 10.1.0.0 0.0.255.255 host 10.2.0.9
 permit ip 10.3.0.0 0.0.255.255 10.2.0.0 0.0.255.255
`
	lists2 := `ip access-list extended R1
 permit ip 10.2.0.0 0.0.255.255 10.1.0.0 0.0.255.255
ip access-list extended R2
 permit ip host 10.2.0.9 10.1.0.0 0.0.255.255
 permit ip 10.2.0.0 0.0.255.255 10.3.0.0 0.0.255.255
`
	tail := " set ikev2-profile P\n"
	a := n.add("192.0.2.1", cmapNodeConf("192.0.2.1", lists, "crypto ipsec transform-set CBC esp-aes 256 esp-sha512-hmac\ncrypto map M 10 ipsec-isakmp\n match address L1\n set peer 198.51.100.1\n"+tail+
		"crypto map M 20 ipsec-isakmp\n match address L2\n set peer 198.51.100.1\n set transform-set CBC\n set pfs group19\n"+tail))
	n.add("198.51.100.1", cmapNodeConf("198.51.100.1", lists2, "crypto ipsec transform-set CBC esp-aes 256 esp-sha512-hmac\ncrypto map M 5 ipsec-isakmp\n match address R2\n set peer 192.0.2.1\n set transform-set CBC\n set pfs group19\n"+tail+
		"crypto map M 7 ipsec-isakmp\n match address R1\n set peer 192.0.2.1\n"+tail))
	n.until(time.Minute, "all flows", func() bool {
		ok := true
		for _, k := range []cmapPkt{testPkt("10.1.0.1", "10.2.0.1", 1, 0, 0), testPkt("10.1.0.1", "10.2.0.9", 1, 0, 0), testPkt("10.3.0.1", "10.2.0.7", 1, 0, 0),
			testPkt("10.1.0.1", "10.2.0.9", 6, 1000, 22)} {
			ok = a.forward(k) == "esp 198.51.100.1" && ok
		}
		return ok
	})
	if got := a.forward(testPkt("10.1.0.1", "10.2.0.1", 6, 1000, 22)); got != "clear" {
		t.Error("denied by the only list that has it:", got)
	}
	ups := 0
	for _, c := range a.e.conns {
		ups += len(c.sas)
		for _, sa := range c.sas {
			for _, ch := range sa.children {
				if (ch.flow.conf().Seq == 20) != (ch.suite.Integ == integSHA512) {
					t.Errorf("entry %d has %s", ch.flow.conf().Seq, ch.suite)
				}
			}
		}
	}
	if ups != 1 {
		t.Errorf("%d IKE SAs\n%s", ups, n.dump())
	}
}

// The peer's list is narrower: the SA is, and other addresses get SAs of their own.
func TestCMapNarrowing(t *testing.T) {
	n := newCMapNet(t, 3)
	a := n.add("192.0.2.1", cmapNodeConf("192.0.2.1", siteA, mapA))
	b := n.add("198.51.100.1", cmapNodeConf("198.51.100.1", "ip access-list extended TO-A\n permit ip 10.2.1.0 0.0.0.255 10.1.0.0 0.0.255.255\n permit ip 10.2.2.0 0.0.0.255 10.1.0.0 0.0.255.255\n", mapB))
	x, y, z := testPkt("10.1.0.1", "10.2.1.1", 1, 0, 0), testPkt("10.1.0.1", "10.2.2.1", 1, 0, 0), testPkt("10.1.0.1", "10.2.3.1", 1, 0, 0)
	n.until(time.Minute, "both networks", func() bool {
		return a.forward(y) == "esp 198.51.100.1" && a.forward(x) == "esp 198.51.100.1"
	})
	for range 30 { // the peer has no list for it: never in clear, and the others go on
		if got := a.forward(z); got != "drop" {
			t.Fatal(got)
		}
		n.run(5 * time.Second)
	}
	if a.forward(x) != "esp 198.51.100.1" || a.forward(y) != "esp 198.51.100.1" {
		t.Error("the working SAs suffered", n.dump())
	}
	if got := b.forward(testPkt("10.2.1.1", "10.1.0.1", 1, 0, 0)); got != "esp 192.0.2.1" {
		t.Error("back:", got)
	}
}

// A peer that agrees to less than a packet needs must not be asked again at once: each time
// it would give the same SA again. Another host, for which it would agree, still gets through.
func TestCMapNarrowedSAsDoNotPileUp(t *testing.T) {
	n := newCMapNet(t, 11)
	a := n.add("192.0.2.1", cmapNodeConf("192.0.2.1", siteA, mapA))
	n.add("198.51.100.1", cmapNodeConf("198.51.100.1", "ip access-list extended TO-A\n permit ip host 10.2.1.1 10.1.0.0 0.0.255.255\n permit ip host 10.2.2.1 10.1.0.0 0.0.255.255\n", mapB))
	x, y, z := testPkt("10.1.0.1", "10.2.1.1", 1, 0, 0), testPkt("10.1.0.1", "10.2.2.1", 1, 0, 0), testPkt("10.1.0.1", "10.2.3.1", 1, 0, 0)
	n.until(time.Minute, "the first host", func() bool { return a.forward(x) == "esp 198.51.100.1" })
	ups := func() int { return strings.Count(a.log.String(), "ipsec sa up") }
	was := ups()
	for range 600 { // two minutes
		if got := a.forward(z); got != "drop" {
			t.Fatal(got)
		}
		n.run(200 * time.Millisecond)
	}
	if got := ups() - was; got == 0 || got > 10 {
		t.Errorf("%d more SAs in two minutes", got)
	}
	n.until(45*time.Second, "another host", func() bool { return a.forward(y) == "esp 198.51.100.1" })
	if a.forward(x) != "esp 198.51.100.1" {
		t.Error("the first host lost its SA")
	}
}

func TestCMapFailover(t *testing.T) {
	n := newCMapNet(t, 4)
	entry := "crypto map M 10 ipsec-isakmp\n match address TO-B\n set peer 198.51.100.2\n set peer 198.51.100.1 default\n set ikev2-profile P\n"
	a := n.add("192.0.2.1", cmapNodeConf("192.0.2.1", siteA, entry))
	p1 := n.add("198.51.100.1", cmapNodeConf("198.51.100.1", siteB, mapB))
	p2 := n.add("198.51.100.2", cmapNodeConf("198.51.100.2", siteB, mapB))
	k := testPkt("10.1.0.1", "10.2.1.1", 1, 0, 0)
	n.until(10*time.Second, "the default peer", func() bool { return a.forward(k) == "esp 198.51.100.1" })
	p1.dead = true
	n.until(3*time.Minute, "the other peer", func() bool { return a.forward(k) == "esp 198.51.100.2" })
	n.run(10 * time.Minute)
	if got := a.forward(k); got != "esp 198.51.100.2" {
		t.Error("did not stay:", got)
	}
	p2.dead = true
	p1.dead = false
	n.until(3*time.Minute, "and back", func() bool { return a.forward(k) == "esp 198.51.100.1" })
	// a peer that connects itself is the one to use
	p2.dead = false
	n.until(time.Minute, "the peer's own SA", func() bool {
		p2.forward(testPkt("10.2.1.1", "10.1.0.1", 1, 0, 0))
		return a.forward(k) == "esp 198.51.100.2"
	})
}

func TestCMapDynamic(t *testing.T) {
	n := newCMapNet(t, 5)
	hub := "ip access-list extended ROAM\n permit ip 10.2.0.0 0.0.255.255 10.0.0.0 0.255.255.255\n"
	h := n.add("198.51.100.1", cmapNodeConf("198.51.100.1", hub+siteB, "crypto dynamic-map D 10\n match address ROAM\n set ikev2-profile P\n reverse-route\n"+
		"crypto map M 65000 ipsec-isakmp dynamic D\n"))
	spoke := func(addr, net string) *cmapNode {
		return n.add(addr, cmapNodeConf(addr, "ip access-list extended TO-B\n permit ip "+net+" 0.0.255.255 10.2.0.0 0.0.255.255\n", mapA))
	}
	x, y := spoke("192.0.2.1", "10.1.0.0"), spoke("192.0.2.2", "10.3.0.0")
	k := testPkt("10.2.0.1", "10.1.0.1", 1, 0, 0)
	if got := h.forward(k); got != "drop" {
		t.Fatal("no client yet:", got)
	}
	n.until(time.Minute, "both clients", func() bool {
		x.forward(testPkt("10.1.0.1", "10.2.0.1", 1, 0, 0))
		y.forward(testPkt("10.3.0.1", "10.2.0.1", 1, 0, 0))
		return h.forward(k) == "esp 192.0.2.1" && h.forward(testPkt("10.2.0.1", "10.3.0.1", 1, 0, 0)) == "esp 192.0.2.2"
	})
	if got := h.forward(testPkt("10.2.0.1", "10.4.0.1", 1, 0, 0)); got != "drop" {
		t.Error("a network nobody has:", got)
	}
	if r := h.e.MapRoutes(); len(r) != 2 || r[0].Prefix.Bits() != 16 {
		t.Errorf("reverse routes %+v", r)
	}
	// somebody else asks for the same network
	z := spoke("192.0.2.3", "10.1.0.0")
	for range 20 {
		z.forward(testPkt("10.1.0.1", "10.2.0.1", 1, 0, 0))
		n.run(time.Second)
	}
	if got := h.forward(k); got != "esp 192.0.2.1" {
		t.Error("the network was taken over:", got)
	}
	// it goes, and its network is blocked again
	x.e.Shutdown()
	delete(n.nodes, x.addr)
	z.dead = true
	n.until(time.Minute, "client gone", func() bool { return h.forward(k) == "drop" })
	if len(h.e.MapRoutes()) != 1 || len(h.e.maps[0].peers) != 1 {
		t.Error("something of the client stayed")
	}
}

func TestCMapConfigChanges(t *testing.T) {
	n := newCMapNet(t, 6)
	conf := cmapNodeConf("192.0.2.1", siteA, mapA)
	a := n.add("192.0.2.1", conf)
	n.add("198.51.100.1", cmapNodeConf("198.51.100.1", siteB+" permit ip 10.2.0.0 0.0.255.255 10.7.0.0 0.0.255.255\n", mapB))
	k := testPkt("10.1.0.1", "10.2.1.1", 1, 0, 0)
	n.until(10*time.Second, "up", func() bool { return a.forward(k) == "esp 198.51.100.1" })
	spi := func() (out []string) {
		for id, s := range a.k.sas {
			if !s.In {
				out = append(out, id)
			}
		}
		return out
	}
	was := spi()
	more := strings.Replace(conf, "10.2.0.0 0.0.255.255\n", "10.2.0.0 0.0.255.255\n permit ip 10.7.0.0 0.0.255.255 10.2.0.0 0.0.255.255\n", 1)
	a.configure(strings.Replace(more, "set peer", "set security-association lifetime seconds 1800\n set peer", 1))
	if !slices.Equal(was, spi()) || a.forward(k) != "esp 198.51.100.1" {
		t.Error("another line in the list ended the running SA")
	}
	n.until(10*time.Second, "the new line", func() bool { return a.forward(testPkt("10.7.0.1", "10.2.1.1", 1, 0, 0)) == "esp 198.51.100.1" })
	a.configure(strings.Replace(conf, "permit ip 10.1.0.0 0.0.255.255", "permit ip 10.7.0.0 0.0.255.255", 1))
	if got := a.forward(k); got != "clear" {
		t.Error("no longer in the list:", got)
	}
	n.run(10 * time.Second) // late packets still have the inbound SA for a while
	if len(a.k.sas) != 2 {
		t.Error("the removed line's SAs are still there", n.dump())
	}
	// an entry that is being typed: its traffic is dropped, the others' goes on
	a.configure(strings.Replace(conf, mapA, "crypto map M 5 ipsec-isakmp\n match address TO-B\n"+strings.Replace(mapA, "TO-B", "OTHER", 1)+"ip access-list extended OTHER\n permit ip 10.7.0.0 0.0.255.255 10.2.0.0 0.0.255.255\n", 1))
	if x, y := a.forward(k), a.forward(testPkt("10.7.0.1", "10.2.1.1", 1, 0, 0)); x != "drop" || y != "esp 198.51.100.1" {
		t.Error("incomplete entry:", x, y)
	}
	n.run(time.Minute)
	// a full stop leaves no policy, and nothing brings one back
	full := *a
	full.e = newIKEEngine(a.e.env)
	full.configure(conf)
	full.e.Shutdown()
	if err := full.e.dropMaps(); err != nil || len(a.k.maps) != 0 {
		t.Error("policies after a stop:", err, a.k.maps)
	}
	n.now = n.now.Add(5 * time.Second)
	if full.e.Tick(); len(a.k.maps) != 0 {
		t.Error("policies came back")
	}
	a.e.ConfigureMaps(nil)
	a.e.Configure(nil, a.e.glob)
	a.e.ConfigureMaps(nil)
	n.run(10 * time.Second)
	if len(a.k.sas) != 0 || len(a.k.maps) != 0 || len(a.e.reqids) != 0 {
		t.Error("something is left", len(a.k.sas), a.k.maps)
	}
}

func TestCMapIdle(t *testing.T) {
	n := newCMapNet(t, 7)
	a := n.add("192.0.2.1", cmapNodeConf("192.0.2.1", siteA, mapA+" set security-association idle-time 120\n"))
	n.add("198.51.100.1", cmapNodeConf("198.51.100.1", siteB, mapB))
	k := testPkt("10.1.0.1", "10.2.1.1", 1, 0, 0)
	n.until(10*time.Second, "up", func() bool { return a.forward(k) == "esp 198.51.100.1" })
	for range 20 {
		n.run(time.Minute)
		if a.forward(k) != "esp 198.51.100.1" {
			t.Fatal("an SA in use was closed")
		}
	}
	n.until(5*time.Minute, "idle SA closed", func() bool { return len(a.k.sas) == 0 })
	n.until(10*time.Second, "up again", func() bool { return a.forward(k) == "esp 198.51.100.1" })
}

// Both ends begin at once, over a bad network: it settles and nothing is left over.
func TestCMapBothEndsBadNetwork(t *testing.T) {
	for seed := range int64(30) {
		n := newCMapNet(t, seed)
		n.loss = 0.2
		a, b := n.add("192.0.2.1", cmapNodeConf("192.0.2.1", siteA, mapA)), n.add("198.51.100.1", cmapNodeConf("198.51.100.1", siteB, mapB))
		k, r := testPkt("10.1.0.1", "10.2.1.1", 1, 0, 0), testPkt("10.2.1.1", "10.1.0.1", 1, 0, 0)
		both := func() bool {
			x, y := a.forward(k), b.forward(r)
			return x == "esp 198.51.100.1" && y == "esp 192.0.2.1"
		}
		n.until(3*time.Minute, "both directions", both)
		n.run(3 * time.Minute)
		n.until(time.Minute, "still", both)
		n.until(5*time.Minute, "one pair of SAs", func() bool { both(); return len(a.k.sas) == 2 && len(b.k.sas) == 2 })
	}
}

func TestCMapTransport(t *testing.T) {
	n := newCMapNet(t, 8)
	ts := "crypto ipsec transform-set T esp-gcm 256\n mode transport require\n"
	a := n.add("192.0.2.1", cmapNodeConf("192.0.2.1", "ip access-list extended TO-B\n permit tcp host 192.0.2.1 host 198.51.100.1 eq 179\n", ts+mapA+" set transform-set T\n"))
	n.add("198.51.100.1", cmapNodeConf("198.51.100.1", "ip access-list extended TO-A\n permit tcp host 198.51.100.1 eq 179 host 192.0.2.1\n", ts+mapB+" set transform-set T\n"))
	n.until(10*time.Second, "up", func() bool {
		return a.forward(testPkt("192.0.2.1", "198.51.100.1", 6, 4000, 179)) == "esp 198.51.100.1"
	})
	for _, s := range a.k.sas {
		if !s.Transport {
			t.Error("tunnel mode")
		}
	}
	if got := a.forward(testPkt("192.0.2.1", "198.51.100.1", 6, 179, 4000)); got != "clear" {
		t.Error("the other direction's port:", got)
	}
}

// The kernel keeps the request of a daemon that is gone, and is silent about the same reqid.
func TestIKEReqidsDifferAfterRestart(t *testing.T) {
	env := ikeEnv{Now: time.Now, Rand: rand.Reader}
	seen := map[uint32]bool{}
	for range 20 {
		e := newIKEEngine(env)
		id := e.newReqid()
		if !isIPsecIfID(id) || id == ipsecIfIDBase || id == e.newReqid() {
			t.Fatalf("reqid %#x", id)
		}
		seen[id] = true
	}
	if len(seen) < 18 {
		t.Fatalf("20 starts used only %d different first reqids", len(seen))
	}
}
