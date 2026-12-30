package main

import (
	"bytes"
	"math/rand"
	"net/netip"
	"reflect"
	"testing"
	"time"
)

func mnTestMessages() (mnRequest, mnCookie, mnState, mnProbe) {
	return mnRequest{Txn: 9, Flags: mnWant, Port: 51821, Peer: ip("10.255.0.2"), PeerPort: 51831, Cookie: [16]byte{1, 2}, Attempt: 77,
			Local: []netip.AddrPort{mustAP("192.168.1.10:51821"), mustAP("[2001:db8::1]:51821")}},
		mnCookie{Txn: 9, Cookie: [16]byte{3}},
		mnState{Txn: 9, Flags: mnBound, Refused: mnNoPort, Port: 51821, Peer: ip("2001:db8::2"), PeerPort: 51831, RelayPort: 52001, Seen: mustAP("198.51.100.1:4000"),
			Attempt: 77, Age: 120, Candidates: []netip.AddrPort{mustAP("203.0.113.1:5000"), mustAP("192.168.2.10:51821"), mustAP("203.0.113.1:5001"), mustAP("[2001:db8::9]:1")}},
		mnProbe{Attempt: 77, Txn: 10, Flags: mnProven, Port: 51821, PeerPort: 51831}
}

func mnSeeds() [][]byte {
	a, b, c, d := mnTestMessages()
	return [][]byte{a.bytes(), b.bytes(), c.bytes(), d.bytes()}
}

func mnFuzz(b []byte) {
	_, _ = parseMNRequest(b)
	_, _ = parseMNCookie(b)
	_, _ = parseMNState(b)
	_, _ = parseMNProbe(b)
	mnKind(b)
	wgPacket(b)
	_, _ = mnFuzzDir.open(b)
}

var mnFuzzDir, _ = mnDirection(make([]byte, 32), [32]byte{1}, [32]byte{2})

func TestWGRelayMessages(t *testing.T) {
	a, b, c, d := mnTestMessages()
	pad := func(x []byte) []byte { return append(x, make([]byte, 20)...) }
	if m, err := parseMNRequest(pad(a.bytes())); err != nil || !reflect.DeepEqual(m, a) {
		t.Errorf("%+v %v", m, err)
	}
	if m, err := parseMNCookie(pad(b.bytes())); err != nil || m != b {
		t.Errorf("%+v %v", m, err)
	}
	if m, err := parseMNState(pad(c.bytes())); err != nil || !reflect.DeepEqual(m, c) {
		t.Errorf("%+v %v", m, err)
	}
	if m, err := parseMNProbe(pad(d.bytes())); err != nil || m != d {
		t.Errorf("%+v %v", m, err)
	}
	if n := len(c.bytes()); n > mnRelayPad {
		t.Errorf("the longest status has %d octets", n)
	}
	rng := rand.New(rand.NewSource(1))
	ka, pa := natSimKey(rng)
	kb, pb := natSimKey(rng)
	as, ar, err := mnPairKeys(ka, pa, pb)
	if err != nil {
		t.Fatal(err)
	}
	bs, br, err := mnPairKeys(kb, pb, pa)
	if err != nil || as.id != br.id || bs.id != ar.id || as.id == ar.id {
		t.Fatal("the two ends have other keys", err)
	}
	m := as.seal(mnPing, d.bytes(), mnPingPad)
	if len(m) != mnPingLen || mnKind(m) != mnPing || wgPacket(m) {
		t.Fatalf("%x", m)
	}
	if _, err := br.open(m); err != nil {
		t.Error(err)
	}
	for i := range m {
		x := bytes.Clone(m)
		x[i] ^= 1
		if _, err := br.open(x); err == nil {
			t.Fatalf("octet %d can be changed", i)
		}
	}
	if _, err := bs.open(m); err == nil {
		t.Error("a message can be sent back to its sender")
	}
	if _, _, err := mnPairKeys(ka, pa, [32]byte{}); err == nil {
		t.Error("a key of small order is taken")
	}
}

// relayRig is a relay and sites that speak to it directly.
type relayRig struct {
	t     *testing.T
	r     *mnRelay
	c     *mnRelayConf
	now   time.Time
	sites map[string]*rigSite
	out   []rigOut
	txn   uint64
}
type rigSite struct {
	id         netip.Addr
	pub        [32]byte
	send, recv mnDir
	cookie     [16]byte
}
type rigOut struct {
	port uint16
	to   netip.AddrPort
	b    []byte
}

func newRelayRig(t *testing.T, ports int, sites ...string) *relayRig {
	g := &relayRig{t: t, now: time.Unix(1800000000, 0), sites: map[string]*rigSite{}, c: &mnRelayConf{FirstPort: 52000, Ports: ports, Forward: true}}
	g.r = newMNRelay(func(port uint16, to netip.AddrPort, b []byte) { g.out = append(g.out, rigOut{port, to, b}) })
	rng := rand.New(rand.NewSource(1))
	g.c.Priv, g.c.Pub = natSimKey(rng)
	for _, id := range sites {
		k, pub := natSimKey(rng)
		s := &rigSite{id: ip(id), pub: pub}
		s.send, s.recv, _ = mnPairKeys(k, pub, g.c.Pub)
		g.sites[id] = s
		g.c.Sites = append(g.c.Sites, mnRelaySite{ID: s.id, Key: pub, Devices: []mnDevice{{51820, []uint64{mnControl}}, {51821, []uint64{7}}, {51822, []uint64{8, 9}}}})
	}
	g.r.configure(g.c)
	return g
}

// bind sends a Bind, answers the challenge, and returns the last status sent to that address.
func (g *relayRig) bind(site string, port uint16, peer string, from string, at uint16, flags byte) *mnState {
	g.t.Helper()
	s := g.sites[site]
	for range 3 {
		g.txn++
		g.out = nil
		m := mnRequest{Txn: g.txn, Flags: flags, Port: port, Peer: ip(peer), PeerPort: port, Cookie: s.cookie}
		g.r.input(at, mustAP(from), s.send.seal(mnBind, m.bytes(), mnRelayPad), g.now)
		for _, o := range g.out {
			if len(o.b) > mnRelayLen {
				g.t.Error("the answer is larger than the question")
			}
			plain, err := s.recv.open(o.b)
			if err != nil || o.to != mustAP(from) {
				continue
			}
			if mnKind(o.b) == mnStatus {
				st, err := parseMNState(plain)
				if err != nil {
					g.t.Fatal(err)
				}
				return &st
			}
			c, _ := parseMNCookie(plain)
			s.cookie = c.Cookie
		}
	}
	return nil
}

// join binds at the rendezvous and at the port it names.
func (g *relayRig) join(site string, port uint16, peer, from string) uint16 {
	g.t.Helper()
	st := g.bind(site, port, peer, from, g.c.FirstPort, 0)
	if st == nil || st.Refused != mnOK || st.RelayPort == 0 {
		g.t.Fatalf("%s to %s: %+v", site, peer, st)
	}
	if st.RelayPort != g.c.FirstPort {
		g.bind(site, port, peer, from, st.RelayPort, 0)
	}
	return st.RelayPort
}

func wgTestPacket(n int) []byte { return append([]byte{4, 0, 0, 0}, make([]byte, n-4)...) }

const (
	rigA, rigB, rigC = "10.255.0.1", "10.255.0.2", "10.255.0.3"
	atA, atB, atC    = "198.51.100.1:4000", "203.0.113.1:5000", "203.0.113.77:6000"
)

func TestWGRelayForwards(t *testing.T) {
	g := newRelayRig(t, 8, rigA, rigB, rigC)
	pa := g.join(rigA, 51821, rigB, atA)
	if _, _, ok := g.r.input(pa, mustAP(atA), wgTestPacket(96), g.now); ok {
		t.Error("forwarded before the other site is there")
	}
	pb := g.join(rigB, 51821, rigA, atB)
	pc := g.join(rigC, 51821, rigA, atC)
	pa2 := g.join(rigA, 51821, rigC, atA)
	if pa == pa2 {
		t.Fatal("one port means two peers of a device")
	}
	for _, c := range []struct {
		port uint16
		from string
		out  uint16
		to   string
	}{{pa, atA, pb, atB}, {pb, atB, pa, atA}, {pa2, atA, pc, atC}, {pc, atC, pa2, atA}} {
		out, to, ok := g.r.input(c.port, mustAP(c.from), wgTestPacket(96), g.now)
		if !ok || out != c.out || to != mustAP(c.to) {
			t.Errorf("from %s at %d: %d %v %v, want %d %s", c.from, c.port, out, to, ok, c.out, c.to)
		}
	}
	for _, c := range []struct {
		name string
		from string
		b    []byte
	}{{"another port of the same address", "198.51.100.1:4001", wgTestPacket(96)}, {"a stranger", "192.0.2.200:1", wgTestPacket(96)}, {"no WireGuard packet", atA, []byte("GET / HTTP/1.1\r\n\r\n....................")}, {"an empty packet", atA, nil}} {
		g.out = nil
		if _, _, ok := g.r.input(pa, mustAP(c.from), c.b, g.now); ok || len(g.out) != 0 {
			t.Errorf("%s: forwarded or answered", c.name)
		}
	}
	// silent for too long
	g.now = g.now.Add(relayIdle)
	g.r.tick(g.now)
	if _, _, ok := g.r.input(pa, mustAP(atA), wgTestPacket(96), g.now); ok || len(g.r.pairs)+len(g.r.flows)+len(g.r.ports) != 0 {
		t.Errorf("a silent site is kept: %d pairs, %d flows, %d ports", len(g.r.pairs), len(g.r.flows), len(g.r.ports))
	}
}

// The number of ports limits the peers of one device, not the sites.
func TestWGRelayPorts(t *testing.T) {
	var ids []string
	for i := range 6 {
		ids = append(ids, "10.255.0."+string(rune('1'+i)))
	}
	g := newRelayRig(t, 4, ids...)
	addr := func(i int, dev uint16) string {
		return netip.AddrPortFrom(netip.AddrFrom4([4]byte{203, 0, 113, byte(i + 1)}), dev).String()
	}
	full := 0
	for i := range ids {
		used := map[uint16]bool{}
		for j := range ids {
			if i == j {
				continue
			}
			for _, dev := range []uint16{51821, 51822} {
				st := g.bind(ids[i], dev, ids[j], addr(i, dev), 52000, 0)
				switch {
				case st == nil:
					t.Fatal("no answer")
				case st.Refused == mnNoPort && st.RelayPort == 0:
					full++
				case st.RelayPort < 52000 || st.RelayPort > 52003 || dev == 51821 && used[st.RelayPort]:
					t.Fatalf("%+v", st)
				case dev == 51821:
					used[st.RelayPort] = true
				}
			}
		}
		if len(used) != 4 {
			t.Errorf("site %d uses %d ports of 4", i, len(used))
		}
	}
	if full != 6*2 { // five peers, four ports
		t.Errorf("%d refusals", full)
	}
}

func TestWGRelayAuthorization(t *testing.T) {
	g := newRelayRig(t, 8, rigA, rigB, rigC)
	g.c.Sites[2].Devices = []mnDevice{{51821, []uint64{99}}}
	g.r.configure(g.c)
	if st := g.bind(rigA, 51821, rigC, atA, 52000, 0); st == nil || st.Refused != mnNotAllowed || st.RelayPort != 0 {
		t.Errorf("no common route target: %+v", st)
	}
	if st := g.bind(rigA, 51821, "10.255.0.9", atA, 52000, 0); st == nil || st.Refused != mnNotAllowed {
		t.Errorf("a site that is not enrolled: %+v", st)
	}
	if st := g.bind(rigA, 9999, rigB, atA, 52000, 0); st == nil || st.Refused != mnNotAllowed {
		t.Errorf("a device the site does not advertise: %+v", st)
	}
	pa, pb := g.join(rigA, 51821, rigB, atA), g.join(rigB, 51821, rigA, atB)
	// the cookie proves one address only
	s := g.sites[rigA]
	g.txn++
	g.out = nil
	replay := s.send.seal(mnBind, mnRequest{Txn: g.txn, Port: 51821, Peer: ip(rigB), PeerPort: 51821, Cookie: s.cookie}.bytes(), mnRelayPad)
	g.r.input(pa, mustAP("192.0.2.66:1"), replay, g.now)
	if len(g.out) != 1 || mnKind(g.out[0].b) != mnChallenge {
		t.Fatalf("%d answers to a Bind from a new address", len(g.out))
	}
	if out, to, ok := g.r.input(pb, mustAP(atB), wgTestPacket(64), g.now); !ok || out != pa || to != mustAP(atA) {
		t.Error("an address that has proven nothing gets the traffic")
	}
	// revoked: cut off at once, not even answered
	all := g.c.Sites
	c := *g.c
	c.Sites = all[1:]
	g.r.configure(&c)
	g.out = nil
	if _, _, ok := g.r.input(pb, mustAP(atB), wgTestPacket(64), g.now); ok {
		t.Error("forwarded to a revoked site")
	}
	g.r.input(pa, mustAP(atA), wgTestPacket(64), g.now)
	if st := g.bind(rigA, 51821, rigB, atA, pa, 0); st != nil || len(g.out) != 0 {
		t.Error("a revoked site is answered")
	}
	if len(g.r.pairs) != 0 || g.r.sites[ip(rigB)].pairs != 0 {
		t.Error("its pair is kept")
	}
}

func TestWGRelayLimits(t *testing.T) {
	g := newRelayRig(t, 8, rigA, rigB, rigC)
	g.c.Limits = mnLimits{PairPackets: 1000, SitePairs: 1}
	g.r.configure(g.c)
	pa := g.join(rigA, 51821, rigB, atA)
	g.join(rigB, 51821, rigA, atB)
	if st := g.bind(rigA, 51822, rigB, atA, 52000, 0); st == nil || st.Refused != mnFull {
		t.Errorf("%+v", st)
	}
	passed := 0
	for range 10000 {
		g.now = g.now.Add(100 * time.Microsecond) // ten times too many, for a second
		if _, _, ok := g.r.input(pa, mustAP(atA), wgTestPacket(96), g.now); ok {
			passed++
		}
	}
	if passed < 1000 || passed > 1250 {
		t.Errorf("%d packets passed, limit 1000 a second", passed)
	}
	if s := g.r.status4show(); s.Counts["rate limit"] == 0 || s.Pairs[0].Dropped == 0 || s.Pairs[0].BytesAB != uint64(96*passed) {
		t.Errorf("%+v", s)
	}
	// Binds are limited too
	s := g.sites[rigA]
	g.out = nil
	for range 5000 {
		g.r.input(52000, mustAP("192.0.2.9:9"), s.send.seal(mnBind, mnRequest{Txn: 1, Port: 51821, Peer: ip(rigB), PeerPort: 51821}.bytes(), mnRelayPad), g.now)
	}
	if len(g.out) > 1000 {
		t.Errorf("%d answers to 5000 Binds at once", len(g.out))
	}
}

func BenchmarkWGRelay(b *testing.B) {
	t := &testing.T{}
	g := newRelayRig(t, 8, rigA, rigB)
	pa := g.join(rigA, 51821, rigB, atA)
	g.join(rigB, 51821, rigA, atB)
	pkt, from := wgTestPacket(1452), mustAP(atA)
	for b.Loop() {
		if _, _, ok := g.r.input(pa, from, pkt, g.now); !ok {
			b.Fatal("dropped")
		}
	}
}
