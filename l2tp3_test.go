package main

import (
	"encoding/binary"
	"fmt"
	mrand "math/rand"
	"math/rand/v2"
	"net/netip"
	"os"
	"slices"
	"strings"
	"testing"
	"time"
)

// l2tpNet joins L2TPv3 engines by a network that loses, doubles and reorders packets,
// in simulated time.
type l2tpNet struct {
	t     *testing.T
	rng   *rand.Rand
	now   time.Time
	ends  map[netip.Addr]*l2tpEnd
	queue []l2tpFlight
	loss  float64
	cut   bool
	seen  func(from, to netip.Addr, b []byte)
}

type l2tpFlight struct {
	at       time.Time
	from, to netip.Addr
	b        []byte
}

type l2tpEnd struct {
	n     *l2tpNet
	addr  netip.Addr
	e     *l2tp3Engine
	wants []l2tpWant
}

func newL2TPNet(t *testing.T, seed uint64) *l2tpNet {
	return &l2tpNet{t: t, rng: rand.New(rand.NewPCG(seed, 1)), now: time.Unix(1700000000, 0), ends: map[netip.Addr]*l2tpEnd{}}
}

func (n *l2tpNet) add(addr string) *l2tpEnd {
	x := &l2tpEnd{n: n, addr: ip(addr)}
	x.start()
	n.ends[x.addr] = x
	return x
}

// start is a router that boots: it remembers nothing.
func (x *l2tpEnd) start() {
	x.e = newL2TP3Engine(discardLogger(), func(p l2tpPath, b []byte) { x.n.packet(p.Local, p.Remote, b) }, func() {})
}

func (n *l2tpNet) packet(from, to netip.Addr, b []byte) {
	if n.seen != nil {
		n.seen(from, to, b)
	}
	for copies := 1; copies > 0; copies-- {
		if n.cut || n.rng.Float64() < n.loss {
			continue
		}
		if n.loss > 0 && n.rng.IntN(10) == 0 {
			copies++
		}
		d := 5 * time.Millisecond
		if n.loss > 0 {
			d += time.Duration(n.rng.IntN(300)) * time.Millisecond // out of order
		}
		n.queue = append(n.queue, l2tpFlight{n.now.Add(d), from, to, b})
	}
}

func (x *l2tpEnd) set(ws ...l2tpWant) {
	x.wants = ws
	x.e.SetWants(ws, nil, x.addr, "host-"+x.addr.String(), x.n.now)
}

func (n *l2tpNet) run(d time.Duration) {
	for end := n.now.Add(d); n.now.Before(end); {
		n.now = n.now.Add(50 * time.Millisecond)
		q := n.queue
		n.queue = nil
		for _, f := range q {
			if f.at.After(n.now) {
				n.queue = append(n.queue, f)
			} else if x := n.ends[f.to]; x != nil {
				x.e.Input(l2tpPath{Local: f.to, Remote: f.from}, f.b, n.now)
			}
		}
		for _, x := range n.ends {
			x.e.Tick(n.now)
		}
	}
}

func (n *l2tpNet) until(what string, max time.Duration, f func() bool) {
	n.t.Helper()
	for end := n.now.Add(max); !f(); n.run(100 * time.Millisecond) {
		if !n.now.Before(end) {
			for a, x := range n.ends {
				n.t.Logf("%s: %+v\n%+v", a, x.e.Tunnels(), x.e.States())
			}
			n.t.Fatalf("not within %s: %s", max, what)
		}
	}
}

func l2tpTestWant(local, remote string, vc uint32, f func(w *l2tpWant)) l2tpWant {
	w := l2tpWant{Key: fmt.Sprint("vc", vc), Path: l2tpPath{Local: ip(local), Remote: ip(remote)}, VCID: vc, PWType: pwTypeEth, MTU: 1500, Active: true}
	if f != nil {
		f(&w)
	}
	return w
}

const l2tpA, l2tpB = "192.0.2.1", "192.0.2.2"

func l2tpPair(t *testing.T, seed uint64, fa, fb func(w *l2tpWant)) (n *l2tpNet, a, b *l2tpEnd) {
	n = newL2TPNet(t, seed)
	a, b = n.add(l2tpA), n.add(l2tpB)
	a.set(l2tpTestWant(l2tpA, l2tpB, 100, fa))
	b.set(l2tpTestWant(l2tpB, l2tpA, 100, fb))
	return
}

func (x *l2tpEnd) up(key string) bool { return x.e.States()[key].Up }

// agree checks that two ends of a pseudowire have matching forwarding state.
func l2tpAgree(t *testing.T, sa, sb l2tpSessState) {
	t.Helper()
	if !sa.Up || !sb.Up || sa.LocalSID == 0 || sa.LocalSID != sb.RemoteSID || sb.LocalSID != sa.RemoteSID ||
		sa.LocalCookie != sb.RemoteCookie || sb.LocalCookie != sa.RemoteCookie || sa.Sublayer != sb.Sublayer ||
		sa.SeqRx && !sb.SeqTx || sb.SeqRx && !sa.SeqTx {
		t.Fatalf("the ends do not agree:\n%+v\n%+v", sa, sb)
	}
}

func TestL2TP3Session(t *testing.T) {
	class := func(k L2TPClassConfig) func(w *l2tpWant) { return func(w *l2tpWant) { w.Class = k } }
	auth := L2TPClassConfig{Name: "K", Password: "hidepw", Digests: []L2TPDigest{{Secret: "s1", Hash: "sha"}}, Hidden: true, CookieSize: 8, Hostname: "pe"}
	for name, c := range map[string][2]func(w *l2tpWant){
		"plain":                  {nil, nil},
		"checksum only":          {class(L2TPClassConfig{Name: "K", Digests: []L2TPDigest{{}}}), class(L2TPClassConfig{Name: "K", Digests: []L2TPDigest{{}}})},
		"digest, hidden, cookie": {class(auth), class(auth)},
		"digest from the password": {class(L2TPClassConfig{Name: "K", Password: "s1", Digests: []L2TPDigest{{}}}),
			class(L2TPClassConfig{Name: "Z", Digests: []L2TPDigest{{Secret: "s1"}}})},
		"changing the secret": {class(L2TPClassConfig{Name: "K", Digests: []L2TPDigest{{Secret: "new"}, {Secret: "s1", Hash: "sha"}}}),
			class(L2TPClassConfig{Name: "K", Digests: []L2TPDigest{{Secret: "s1", Hash: "sha"}}, CookieSize: 4})},
		"one side sequences": {func(w *l2tpWant) { w.SeqTx, w.SeqRx = true, true }, nil},
		"vlan":               {func(w *l2tpWant) { w.PWType = pwTypeEthVLAN }, func(w *l2tpWant) { w.PWType = pwTypeEthVLAN }},
	} {
		t.Run(name, func(t *testing.T) {
			for swap := range 2 {
				for seed := range uint64(5) {
					n, a, b := l2tpPair(t, seed, c[swap], c[1-swap])
					n.until("up", 15*time.Second, func() bool { return a.up("vc100") && b.up("vc100") })
					n.run(15 * time.Second)
					l2tpAgree(t, a.e.States()["vc100"], b.e.States()["vc100"])
					if ta, tb := a.e.Tunnels()[0], b.e.Tunnels()[0]; ta.LocalID != tb.RemoteID || ta.Sessions != 1 || tb.Sessions != 1 ||
						ta.Initiator == tb.Initiator || ta.State != "established" || ta.Vendor != "bgprouter" {
						t.Fatalf("%+v\n%+v", ta, tb)
					}
					if len(a.e.conns) != 1 || len(b.e.conns) != 1 || len(a.e.sess) != 1 || len(b.e.sess) != 1 {
						t.Fatalf("left over: %d %d connections, %d %d sessions", len(a.e.conns), len(b.e.conns), len(a.e.sess), len(b.e.sess))
					}
				}
			}
		})
	}
}

// Without a digest a message is acknowledged by one without a body, which every peer
// understands; with a digest only the explicit ACK is allowed (RFC 3931 section 6.15).
func TestL2TP3Acknowledges(t *testing.T) {
	for _, digest := range []bool{false, true} {
		f := func(w *l2tpWant) {
			if digest {
				w.Class = L2TPClassConfig{Name: "K", Digests: []L2TPDigest{{Secret: "s1"}}}
			}
		}
		n := newL2TPNet(t, 1)
		a, b := n.add(l2tpA), n.add(l2tpB)
		empty, explicit := 0, 0
		n.seen = func(_, _ netip.Addr, p []byte) {
			m, err := l2tpDecode(p)
			if err != nil {
				t.Fatal(err)
			}
			if len(m.AVPs) == 0 {
				empty++
			} else if m.isAck() {
				explicit++
			}
		}
		a.set(l2tpTestWant(l2tpA, l2tpB, 100, f))
		b.set(l2tpTestWant(l2tpB, l2tpA, 100, f))
		n.until("up", 15*time.Second, func() bool { return a.up("vc100") && b.up("vc100") })
		n.run(3 * time.Minute)
		if digest && (empty > 0 || explicit == 0) || !digest && (empty == 0 || explicit > 0) {
			t.Errorf("digest %v: %d empty messages, %d explicit ACKs", digest, empty, explicit)
		}
	}
}

// The end that answered the control connection leaves the calls to the other for a while:
// there are peers that call after 5 s and cannot lose a tie.
func TestL2TP3PeerCallsFirst(t *testing.T) {
	for seed := range uint64(5) {
		n := newL2TPNet(t, seed)
		a, b := n.add(l2tpA), n.add(l2tpB)
		calls := map[netip.Addr]time.Time{}
		n.seen = func(from, _ netip.Addr, p []byte) {
			if m, err := l2tpDecode(p); err == nil && m.typ() == l2tpICRQ && calls[from].IsZero() {
				calls[from] = n.now
			}
		}
		// neither end has the other's pseudowire, so each must call for its own
		a.set(l2tpTestWant(l2tpA, l2tpB, 100, nil))
		b.set(l2tpTestWant(l2tpB, l2tpA, 200, nil))
		n.until("both called", 30*time.Second, func() bool { return len(calls) == 2 })
		opener, other := a, b
		if !a.e.Tunnels()[0].Initiator {
			opener, other = b, a
		}
		if d := calls[other.addr].Sub(calls[opener.addr]); d < 5500*time.Millisecond || d > 10*time.Second {
			t.Errorf("seed %d: the answering end called %s after the opener", seed, d)
		}
	}
}

// No secret and, with hidden AVPs, no cookie or session ID goes over the wire in clear.
func TestL2TP3HidesOnTheWire(t *testing.T) {
	k := L2TPClassConfig{Name: "K", Password: "hidepw", Digests: []L2TPDigest{{Secret: "digestpw"}}, Hidden: true, CookieSize: 8}
	f := func(w *l2tpWant) { w.Class = k }
	n := newL2TPNet(t, 1)
	a, b := n.add(l2tpA), n.add(l2tpB)
	var wire strings.Builder
	n.seen = func(_, _ netip.Addr, p []byte) { wire.Write(p) }
	a.set(l2tpTestWant(l2tpA, l2tpB, 100, f))
	b.set(l2tpTestWant(l2tpB, l2tpA, 100, f))
	n.until("up", 15*time.Second, func() bool { return a.up("vc100") && b.up("vc100") })
	for _, x := range []*l2tpEnd{a, b} {
		st := x.e.States()["vc100"]
		id := string(binary.BigEndian.AppendUint32(nil, st.LocalSID))
		for what, s := range map[string]string{"cookie": st.LocalCookie, "session ID": id, "password": "hidepw", "secret": "digestpw"} {
			if strings.Contains(wire.String(), s) {
				t.Errorf("the %s is on the wire", what)
			}
		}
	}
}

// Any losses, reordering and restarts end in one connection and one session per
// pseudowire on which both sides agree.
func TestL2TP3LossyNetwork(t *testing.T) {
	seeds := envInt("LAB_L2TP_ITER", 40)
	for seed := range uint64(seeds) {
		n := newL2TPNet(t, seed)
		a, b := n.add(l2tpA), n.add(l2tpB)
		k := L2TPClassConfig{Name: "K", Digests: []L2TPDigest{{Secret: "x"}}, CookieSize: 8, Hidden: seed%2 == 0, Hello: 10, Retries: 5, InitialRetries: 5}
		wants := func(l, r string, active, seq bool) (ws []l2tpWant) {
			for vc := uint32(1); vc <= 8; vc++ {
				ws = append(ws, l2tpTestWant(l, r, vc, func(w *l2tpWant) { w.Class, w.Active, w.SeqTx = k, active, seq }))
			}
			return ws
		}
		a.set(wants(l2tpA, l2tpB, true, false)...)
		b.set(wants(l2tpB, l2tpA, true, false)...)
		n.loss = 0.25
		for range 12 {
			n.run(time.Duration(n.rng.IntN(20000)) * time.Millisecond)
			x, l, r := a, l2tpA, l2tpB
			if n.rng.IntN(2) == 0 {
				x, l, r = b, l2tpB, l2tpA
			}
			switch n.rng.IntN(6) {
			case 0: // crash
				x.start()
				x.set(x.wants...)
			case 1: // planned restart
				x.e.Close(n.now)
				x.start()
				x.set(x.wants...)
			case 2:
				x.set(wants(l, r, n.rng.IntN(2) == 0, false)...)
			case 3:
				x.set(wants(l, r, true, n.rng.IntN(2) == 0)...)
			case 4:
				x.set(wants(l, r, true, false)[:3]...)
			case 5:
				x.e.Reset(netip.Addr{}, n.now)
			}
		}
		a.set(wants(l2tpA, l2tpB, true, false)...)
		b.set(wants(l2tpB, l2tpA, true, true)...)
		n.loss = 0
		n.until(fmt.Sprintf("seed %d: all up", seed), 4*time.Minute, func() bool {
			sa, sb := a.e.States(), b.e.States()
			for vc := 1; vc <= 8; vc++ {
				if k := fmt.Sprint("vc", vc); !sa[k].Up || !sb[k].Up || sa[k].LocalSID != sb[k].RemoteSID {
					return false
				}
			}
			return true
		})
		n.run(90 * time.Second)
		sa, sb := a.e.States(), b.e.States()
		for key := range sa {
			l2tpAgree(t, sa[key], sb[key])
		}
		if len(a.e.conns) != 1 || len(b.e.conns) != 1 || len(a.e.sess) != 8 || len(b.e.sess) != 8 {
			t.Fatalf("seed %d left over: %d %d connections, %d %d sessions", seed, len(a.e.conns), len(b.e.conns), len(a.e.sess), len(b.e.sess))
		}
	}
}

func TestL2TP3Reasons(t *testing.T) {
	k := func(f func(k *L2TPClassConfig)) func(w *l2tpWant) {
		return func(w *l2tpWant) { w.Class.Name = "K"; f(&w.Class) }
	}
	secret := func(s string) func(w *l2tpWant) {
		return k(func(k *L2TPClassConfig) { k.Digests = []L2TPDigest{{Secret: s}} })
	}
	for name, c := range map[string]struct {
		a, b   func(w *l2tpWant)
		ra, rb string // one of the two ends says it
	}{
		"mtu":                 {nil, func(w *l2tpWant) { w.MTU = 9000 }, "MTU mismatch", "MTU mismatch"},
		"type":                {nil, func(w *l2tpWant) { w.PWType = pwTypeEthVLAN }, "pseudowire type not supported", "PW type mismatch"},
		"vc":                  {nil, func(w *l2tpWant) { w.VCID = 101 }, "no such circuit at the peer", "no such circuit at the peer"},
		"secret":              {secret("x"), secret("y"), "digest does not match", "digest does not match"},
		"one digest":          {secret("x"), nil, "digest does not match", "requires a digest"},
		"hidden, no password": {k(func(k *L2TPClassConfig) { k.Hidden, k.Password = true, "pw" }), nil, "", "hidden AVPs"},
		"circuit":             {func(w *l2tpWant) { w.Active = false }, nil, "", "remote attachment circuit down"},
	} {
		t.Run(name, func(t *testing.T) {
			n, a, b := l2tpPair(t, 3, c.a, c.b)
			var ra, rb string
			for range 60 {
				n.run(time.Second)
				ra += a.e.States()["vc100"].Reason + "\n"
				rb += b.e.States()["vc100"].Reason + "\n"
			}
			if b.up("vc100") || a.up("vc100") && name != "circuit" {
				t.Error("came up")
			}
			if !strings.Contains(ra, c.ra) && !strings.Contains(rb, c.rb) {
				t.Errorf("a:\n%s\nb:\n%s", ra, rb)
			}
			if c.ra == "" && !strings.Contains(rb, c.rb) {
				t.Errorf("b:\n%s", rb)
			}
		})
	}
}

func TestL2TP3Changes(t *testing.T) {
	n, a, b := l2tpPair(t, 1, nil, nil)
	up := func() bool { return a.up("vc100") && b.up("vc100") }
	n.until("up", 15*time.Second, up)
	n.run(15 * time.Second)
	id, sid := a.e.Tunnels()[0].LocalID, a.e.States()["vc100"].LocalSID

	// the circuit goes down and up: told with SLI, the session stays
	a.set(l2tpTestWant(l2tpA, l2tpB, 100, func(w *l2tpWant) { w.Active = false }))
	n.until("remote circuit down", 2*time.Second, func() bool { return b.e.States()["vc100"].Reason == "remote attachment circuit down" })
	a.set(l2tpTestWant(l2tpA, l2tpB, 100, nil))
	n.until("up again", 2*time.Second, up)
	// another pseudowire does not touch the first
	a.set(l2tpTestWant(l2tpA, l2tpB, 100, nil), l2tpTestWant(l2tpA, l2tpB, 200, nil))
	b.set(l2tpTestWant(l2tpB, l2tpA, 100, nil), l2tpTestWant(l2tpB, l2tpA, 200, nil))
	n.until("second", 70*time.Second, func() bool { return up() && a.up("vc200") && b.up("vc200") })
	// timers change in place
	quick := func(w *l2tpWant) { w.Class.Hello = 5; w.Class.Retries = 5 }
	a.set(l2tpTestWant(l2tpA, l2tpB, 100, quick), l2tpTestWant(l2tpA, l2tpB, 200, quick))
	n.run(time.Second)
	if a.e.Tunnels()[0].LocalID != id || a.e.States()["vc100"].LocalSID != sid {
		t.Error("the connection or the session was not kept")
	}
	// removed on one side
	a.set(l2tpTestWant(l2tpA, l2tpB, 100, quick))
	n.until("removed", 2*time.Second, func() bool { return !b.up("vc200") && up() })

	// the peer disappears: the hello finds out
	n.cut = true
	n.until("dead", 2*time.Minute, func() bool { return !a.up("vc100") })
	if r := a.e.States()["vc100"].Reason; !strings.Contains(r, "the peer does not answer") {
		t.Error(r)
	}
	n.cut = false
	n.until("back", 3*time.Minute, up)

	// a planned stop is told at once
	b.e.Close(n.now)
	n.run(200 * time.Millisecond)
	if st := a.e.States()["vc100"]; st.Up || !strings.Contains(st.Reason, "being shut down") {
		t.Errorf("%+v", st)
	}
	b.start()
	b.set(b.wants[:1]...)
	n.until("after the restart", time.Minute, up)
	// and the last pseudowire takes the connection with it
	a.set()
	n.run(l2tpClosedLinger + time.Second)
	if len(a.e.Paths()) != 0 || b.up("vc100") {
		t.Errorf("left: %v", a.e.Paths())
	}
}

func TestL2TP3ManualKeepalive(t *testing.T) {
	keep := func(w *l2tpWant) { w.KeepaliveOnly = true }
	n, a, b := l2tpPair(t, 1, keep, keep)
	n.until("up", 15*time.Second, func() bool { return a.up("vc100") && b.up("vc100") })
	if len(a.e.sess)+len(b.e.sess) != 0 {
		t.Error("a static pseudowire was signalled")
	}
	// session IDs of static pseudowires are not given out, and taken back
	n, a, b = l2tpPair(t, 1, nil, nil)
	n.until("up", 15*time.Second, func() bool { return a.up("vc100") && b.up("vc100") })
	sid := a.e.States()["vc100"].LocalSID
	a.e.SetWants(a.wants, []uint32{sid}, a.addr, "a", n.now)
	n.until("up with another ID", time.Minute, func() bool {
		return a.up("vc100") && b.up("vc100") && a.e.States()["vc100"].LocalSID != sid
	})
}

// Two pseudowires to a peer with different classes: one runs, the other says why not.
func TestL2TP3OneClassPerPeer(t *testing.T) {
	n, a, b := l2tpPair(t, 1, nil, nil)
	a.set(l2tpTestWant(l2tpA, l2tpB, 100, nil), l2tpTestWant(l2tpA, l2tpB, 200, func(w *l2tpWant) { w.Class.Name = "OTHER" }))
	n.until("up", 15*time.Second, func() bool { return a.up("vc100") && b.up("vc100") })
	if r := a.e.States()["vc200"].Reason; !strings.Contains(r, "another pseudowire to this peer uses l2tp-class") {
		t.Error(r)
	}
}

// An SCCRQ flood with the peer's address neither disturbs the connection nor grows
// without bound, and what does not belong to a configured peer is not answered at all.
func TestL2TP3Flood(t *testing.T) {
	n, a, b := l2tpPair(t, 1, nil, nil)
	up := func() bool { return a.up("vc100") && b.up("vc100") }
	n.until("up", 15*time.Second, up)
	n.run(15 * time.Second)
	id := a.e.Tunnels()[0].LocalID
	path := a.wants[0].Path
	answers := 0
	n.seen = func(from, _ netip.Addr, _ []byte) {
		if from == a.addr {
			answers++
		}
	}
	sccrq := func(i int) []byte {
		return l2tp3Msg(l2tpSCCRQ).add(avpHostName, true, []byte("x")).addU32(avpRouterID, true, 1).addU32(avpAssignedCCID, true, uint32(i+1)).
			add(avpPWCapabilities, true, []byte{0, 5}).add(avpTieBreaker, true, make([]byte, 8)).encode()
	}
	for i := range 20000 {
		a.e.Input(path, sccrq(i), n.now)
	}
	if len(a.e.conns) > 1+l2tpMaxPending || answers > l2tpSCCRQBurst {
		t.Errorf("%d connections, %d answers", len(a.e.conns), answers)
	}
	n.run(40 * time.Second)
	if st := a.e.Tunnels()[0]; !up() || st.LocalID != id || st.Refused == 0 || st.Pending != 0 || len(a.e.conns) != 1 {
		t.Errorf("after the flood: %+v", st)
	}
	answers = 0
	n.run(100 * time.Millisecond)
	a.e.Input(l2tpPath{Local: path.Local, Remote: ip("198.51.100.9")}, sccrq(1), n.now)
	m := l2tp3Msg(l2tpStopCCN).add(avpResultCode, true, l2tpResult(1, 0, ""))
	m.ID = 12345 // a guess at the connection ID
	a.e.Input(path, m.encode(), n.now)
	if answers != 0 || !up() {
		t.Error("answered or believed a stranger")
	}
	// a peer that asks forever and never acknowledges
	c := a.e.conns[id]
	for i := range 20000 {
		m := l2tp3Msg(l2tpICRQ).addU32(avpLocalSession, true, uint32(i+1)).addU16(avpPWType, true, 5).add(avpRemoteEndID, true, []byte("9"))
		m.ID, m.Ns, m.Nr = id, c.ch.nr, c.ch.ns
		if len(c.ch.queue) > 0 {
			m.Nr = c.ch.queue[0].Ns
		}
		a.e.Input(path, m.encode(), n.now)
	}
	if len(c.ch.queue) > l2tpMaxQueue+1 {
		t.Errorf("%d answers queued", len(c.ch.queue))
	}
}

// Whatever arrives, authentic or not, the engine keeps running.
func TestL2TP3RandomInput(t *testing.T) {
	n, a, b := l2tpPair(t, 1, nil, nil)
	var sent [][]byte
	n.seen = func(from, _ netip.Addr, p []byte) {
		if from == b.addr {
			sent = append(sent, p)
		}
	}
	n.until("up", 15*time.Second, func() bool { return a.up("vc100") && b.up("vc100") })
	before := recoveredPanics.Load()
	rng := mrand.New(mrand.NewSource(1))
	for range 50000 {
		m := mutate(rng, sent[rng.Intn(len(sent))])
		a.e.Input(a.wants[0].Path, m, n.now)
		if rng.Intn(20) == 0 {
			n.run(50 * time.Millisecond)
		}
		if len(a.e.conns) > 60 {
			t.Fatalf("%d connections", len(a.e.conns))
		}
	}
	if recoveredPanics.Load() != before {
		t.Error("a message made the engine panic")
	}
	n.run(3 * time.Minute)
	n.until("recovered", 3*time.Minute, func() bool { return a.up("vc100") && b.up("vc100") })
}

// TestL2TP3Capture writes the packets of a whole conversation to the file LAB_L2TP_PCAP,
// for lab/l2tp-decode.sh, where Wireshark's dissector checks the messages and their
// digests. Without the variable it only checks that the conversation has every message.
func TestL2TP3Capture(t *testing.T) {
	hash := os.Getenv("LAB_L2TP_HASH")
	f := func(w *l2tpWant) {
		w.Class = L2TPClassConfig{Name: "K", Digests: []L2TPDigest{{Secret: "labdigest", Hash: hash}}, CookieSize: 8, Hello: 10}
		w.SeqRx = true
	}
	n := newL2TPNet(t, 1)
	a, b := n.add(l2tpA), n.add(l2tpB)
	pcap := binary.LittleEndian.AppendUint32(nil, 0xa1b2c3d4)
	pcap = append(pcap, 2, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 0, 0, 101, 0, 0, 0) // raw IP
	types := map[uint16]bool{}
	// Both ends send an SCCRQ and one loses the tie. The dissector keeps the nonces of the
	// first one it sees, so the loser's is left out of the file.
	sccrqs := map[netip.Addr][2]int{}
	n.seen = func(from, to netip.Addr, p []byte) {
		m, err := l2tpDecode(p)
		if err != nil {
			t.Error(err)
			return
		}
		types[m.typ()] = true
		ip := []byte{0x45, 0, 0, 0, 0, 0, 0, 0, 64, 115, 0, 0}
		binary.BigEndian.PutUint16(ip[2:], uint16(24+len(p)))
		ip = append(append(append(ip, from.AsSlice()...), to.AsSlice()...), 0, 0, 0, 0)
		ip = append(ip, p...)
		start := len(pcap)
		pcap = binary.LittleEndian.AppendUint32(pcap, uint32(n.now.Unix()))
		pcap = binary.LittleEndian.AppendUint32(pcap, uint32(n.now.Nanosecond()/1000))
		pcap = binary.LittleEndian.AppendUint32(binary.LittleEndian.AppendUint32(pcap, uint32(len(ip))), uint32(len(ip)))
		pcap = append(pcap, ip...)
		if m.typ() == l2tpSCCRQ {
			sccrqs[from] = [2]int{start, len(pcap)}
		}
	}
	a.set(l2tpTestWant(l2tpA, l2tpB, 100, f))
	b.set(l2tpTestWant(l2tpB, l2tpA, 100, f))
	n.until("up", 15*time.Second, func() bool { return a.up("vc100") && b.up("vc100") })
	loser := b.addr
	if !a.e.Tunnels()[0].Initiator {
		loser = a.addr
	}
	if x, ok := sccrqs[loser]; ok {
		pcap = slices.Delete(pcap, x[0], x[1])
	}
	n.run(15 * time.Second)
	f2 := func(w *l2tpWant) { f(w); w.Active = false }
	a.set(l2tpTestWant(l2tpA, l2tpB, 100, f2))
	n.run(time.Second)
	a.set(l2tpTestWant(l2tpA, l2tpB, 200, f))
	n.run(time.Second)
	a.set()
	n.run(time.Second)
	for _, k := range []uint16{l2tpSCCRQ, l2tpSCCRP, l2tpSCCCN, l2tpICRQ, l2tpICRP, l2tpICCN, l2tpSLI, l2tpCDN, l2tpHello, l2tpStopCCN, l2tpACK} {
		if !types[k] {
			t.Errorf("no %s", l2tpMsgName(k))
		}
	}
	if file := os.Getenv("LAB_L2TP_PCAP"); file != "" {
		if err := os.WriteFile(file, pcap, 0o644); err != nil {
			t.Fatal(err)
		}
	}
}
