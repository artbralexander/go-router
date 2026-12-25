package main

import (
	"bytes"
	"errors"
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

// ikeNet is a simulated network with a clock: it delays, reorders, loses and duplicates
// datagrams, and can put a NAT in front of end 0.
type ikeNet struct {
	t     testing.TB
	now   time.Time
	rnd   *mrand.Rand
	ends  [2]*ikeEnd
	queue []ikeFlight
	loss  float64
	dup   float64
	delay time.Duration // up to this much, at random
	nat   netip.Addr    // end 0 appears with this address
	ports map[uint16]uint16
	drop  func(from int, p ikePacket) bool
	sent  int
	big   int // largest datagram seen
}

type ikeFlight struct {
	at time.Time
	to int
	p  ikePacket
}

type ikeEnd struct {
	n      *ikeNet
	i      int
	e      *ikeEngine
	k      *fakeXFRM
	addr   netip.Addr
	log    *bytes.Buffer
	frozen bool
}

// fakeXFRM keeps SAs and policies as the kernel would.
type fakeXFRM struct {
	sas      map[string]espSA
	use      map[string]*espUsage
	policies map[string]ipsecPolicies
	maps     []cmapTable
	seen     map[string]bool // every key ever installed
	fail     error
	gaps     int // times the last outbound SA went
	hasty    int // times one went less than a second after a newer one came
	born     map[string]time.Time
	now      func() time.Time
	t        testing.TB
}

func xkey(dst netip.Addr, spi uint32) string { return fmt.Sprintf("%s/%08x", dst, spi) }

func (k *fakeXFRM) AddSA(s espSA) error {
	id := xkey(s.Dst, s.SPI)
	if k.fail != nil {
		return k.fail
	}
	if _, dup := k.sas[id]; dup {
		return errors.New("file exists")
	}
	if len(s.Encr) != s.Suite.Encr.keyLen() || len(s.Integ) != integKeyLen(s.Suite.Integ) || !s.V4 && !s.V6 {
		k.t.Errorf("bad SA %+v", s)
	}
	s.Encr, s.Integ = bytes.Clone(s.Encr), bytes.Clone(s.Integ)
	kk := fmt.Sprint(s.In, "/", string(s.Encr))
	if k.seen[kk] {
		k.t.Error("a key was used twice")
	}
	k.seen[kk] = true
	k.sas[id], k.use[id], k.born[id] = s, &espUsage{}, k.now()
	return nil
}
func (k *fakeXFRM) UpdateSA(s espSA) error {
	id := xkey(s.Dst, s.SPI)
	old, ok := k.sas[id]
	if !ok {
		return errors.New("no such SA")
	}
	old.SPort, old.DPort = s.SPort, s.DPort
	k.sas[id] = old
	return nil
}
func (k *fakeXFRM) MoveSA(dst netip.Addr, spi uint32, s espSA) error {
	id, to := xkey(dst, spi), xkey(s.Dst, s.SPI)
	old, ok := k.sas[id]
	if _, dup := k.sas[to]; !ok || dup && to != id || old.In != s.In || !bytes.Equal(old.Encr, s.Encr) || old.Reqid != s.Reqid {
		k.t.Errorf("cannot move %s to %s", id, to)
		return errors.New("cannot move")
	}
	use, born := k.use[id], k.born[id]
	delete(k.sas, id)
	k.sas[to], k.use[to], k.born[to] = s, use, born
	return nil
}
func (k *fakeXFRM) DelSA(dst netip.Addr, spi uint32) error {
	if _, ok := k.sas[xkey(dst, spi)]; !ok {
		return errors.New("no such SA")
	}
	gone := k.sas[xkey(dst, spi)]
	delete(k.use, xkey(dst, spi))
	delete(k.sas, xkey(dst, spi))
	if !gone.In {
		others, next := 0, time.Time{} // the first that came after it
		for id, s := range k.sas {
			if s.In || s.IfID != gone.IfID || s.Reqid != gone.Reqid {
				continue
			}
			others++
			if at := k.born[id]; at.After(k.born[xkey(dst, spi)]) && (next.IsZero() || at.Before(next)) {
				next = at
			}
		}
		if others == 0 {
			k.gaps++
		} else if !next.IsZero() && k.now().Sub(next) < time.Second {
			k.hasty++
		}
	}
	return nil
}
func (k *fakeXFRM) Usage(dst netip.Addr, spi uint32) (espUsage, error) {
	if u := k.use[xkey(dst, spi)]; u != nil {
		return *u, nil
	}
	return espUsage{}, errors.New("no such SA")
}
func (k *fakeXFRM) SetCryptoMaps(l []cmapTable) error {
	k.maps = l
	return k.fail
}
func pkey(p ipsecPolicies) string {
	if p.GRE { // one per peer
		return p.Tunnel + "|" + p.Host.String()
	}
	if len(p.Hosts) > 0 { // one per client
		return fmt.Sprint(p.Tunnel, "|", p.Reqid)
	}
	return p.Tunnel
}
func (k *fakeXFRM) SetPolicies(p ipsecPolicies) error { k.policies[pkey(p)] = p; return nil }
func (k *fakeXFRM) hasPolicy(tunnel string) bool {
	for _, p := range k.policies {
		if p.Tunnel == tunnel {
			return true
		}
	}
	return false
}
func (k *fakeXFRM) DelPolicies(p ipsecPolicies) error {
	c, ok := k.policies[pkey(p)]
	if !ok {
		return errors.New("no policy")
	}
	c.V4, c.V6 = c.V4 && !p.V4, c.V6 && !p.V6
	k.policies[pkey(p)] = c
	if !c.V4 && !c.V6 {
		delete(k.policies, pkey(p))
	}
	return nil
}

var (
	ikeA = netip.MustParseAddr("192.0.2.1")
	ikeB = netip.MustParseAddr("198.51.100.1")
)

func testIKEConf() ikeConnConf {
	return ikeConnConf{Name: "Tunnel1", IfID: 1, V4: true, V6: true, AuthLocal: ikeAuthPSK, AuthRemote: ikeAuthPSK,
		PSKLocal: secretBytes("correct horse battery"), PSKRemote: secretBytes("correct horse battery"), Replay: 1024,
		RemoteIDs: []ikeIDMatch{{Any: true}},
		IKE:       []ikePropConf{{Encr: []ikeEncr{{encrAESGCM, 256}, {encrAESCBC, 256}}, Integ: []uint16{integSHA256}, PRF: []uint16{prfSHA256}, Groups: []uint16{groupX25519, groupP256}}},
		ESP:       []ikePropConf{{Encr: []ikeEncr{{encrAESGCM, 256}, {encrAESCBC, 128}}, Integ: []uint16{integSHA256}}},
		Life:      ikeLife{IKE: 24 * time.Hour, Child: time.Hour, DPD: 30 * time.Second, DPDTry: 5 * time.Second}}
}

// newIKEPair makes two engines; edit changes the configuration of each end.
func newIKEPair(t testing.TB, seed int64, edit func(i int, c *ikeConnConf)) *ikeNet {
	n := &ikeNet{t: t, now: time.Unix(1800000000, 0), rnd: mrand.New(mrand.NewSource(seed)), ports: map[uint16]uint16{}, delay: 20 * time.Millisecond}
	for i, a := range []netip.Addr{ikeA, ikeB} {
		n.ends[i] = &ikeEnd{n: n, i: i, addr: a, log: &bytes.Buffer{}}
		n.ends[i].start()
		n.ends[i].configure(edit)
	}
	return n
}

func (d *ikeEnd) start() {
	d.k = &fakeXFRM{sas: map[string]espSA{}, use: map[string]*espUsage{}, policies: map[string]ipsecPolicies{}, seen: map[string]bool{},
		born: map[string]time.Time{}, now: func() time.Time { return d.n.now }, t: d.n.t}
	n := d.n
	d.e = newIKEEngine(ikeEnv{Now: func() time.Time { return n.now }, Rand: n.rnd, Kernel: d.k,
		Local: func(*ikeConnConf) (netip.Addr, error) { return d.addr, nil },
		Send:  func(p ikePacket) { n.send(d.i, p) },
		Log: slog.New(slog.NewTextHandler(d.log, &slog.HandlerOptions{ReplaceAttr: func(_ []string, a slog.Attr) slog.Attr {
			if a.Key == slog.TimeKey {
				return slog.String("t", n.now.Sub(time.Unix(1800000000, 0)).Truncate(time.Millisecond).String())
			}
			return a
		}}))})
}

func (d *ikeEnd) conf(edit func(int, *ikeConnConf)) ikeConnConf {
	c := testIKEConf()
	c.Remote = d.n.ends0(1 - d.i)
	if edit != nil {
		edit(d.i, &c)
	}
	return c
}

func (n *ikeNet) ends0(i int) netip.Addr {
	if i == 0 {
		if n.nat.IsValid() {
			return n.nat
		}
		return ikeA
	}
	return ikeB
}

func (d *ikeEnd) configure(edit func(int, *ikeConnConf)) {
	d.e.Configure([]ikeConnConf{d.conf(edit)}, d.e.glob)
}

func (n *ikeNet) send(from int, p ikePacket) {
	n.sent++
	p.Data = bytes.Clone(p.Data)
	n.big = max(n.big, len(p.Data))
	if n.drop != nil && n.drop(from, p) || p.Keepalive {
		return
	}
	src, dst := p.Local, p.Remote
	if n.nat.IsValid() && from == 0 {
		if n.ports[src.Port()] == 0 {
			n.ports[src.Port()] = uint16(20000 + n.rnd.Intn(20000))
		}
		src = netip.AddrPortFrom(n.nat, n.ports[src.Port()])
	}
	if n.nat.IsValid() && from == 1 {
		found := false
		for in, out := range n.ports {
			if out == dst.Port() {
				dst, found = netip.AddrPortFrom(ikeA, in), true
			}
		}
		if !found {
			return // no mapping
		}
	}
	for {
		if n.rnd.Float64() >= n.loss {
			n.queue = append(n.queue, ikeFlight{n.now.Add(time.Duration(n.rnd.Int63n(int64(n.delay) + 1))), 1 - from, ikePacket{Local: dst, Remote: src, Data: p.Data}})
		}
		if n.rnd.Float64() >= n.dup {
			return
		}
	}
}

// run lets time pass in steps of 100 ms.
func (n *ikeNet) run(d time.Duration) {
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
			if !n.ends[f.to].frozen {
				n.ends[f.to].e.Input(f.p)
			}
		}
		n.now = next
		for _, d := range n.ends {
			if !d.frozen {
				d.e.Tick()
			}
		}
	}
}

func (n *ikeNet) until(d time.Duration, what string, ok func() bool) {
	n.t.Helper()
	for end := n.now.Add(d); n.now.Before(end); n.run(100 * time.Millisecond) {
		if ok() {
			return
		}
	}
	if !ok() {
		n.t.Fatalf("not within %v: %s\nA: %s\nB: %s\nlog A:\n%s\nlog B:\n%s", d, what, n.ends[0].state(), n.ends[1].state(), n.ends[0].log, n.ends[1].log)
	}
}

func (d *ikeEnd) state() string {
	s := ""
	for _, c := range d.e.conns {
		for _, sa := range c.sas {
			s += fmt.Sprintf("[%s %s i=%v", saStateNames[sa.state], sa.ourSPI(), sa.initiator)
			for _, ch := range sa.children {
				s += fmt.Sprintf(" %08x>%08x in=%v out=%v replaced=%v closing=%v", ch.spiIn, ch.spiOut, ch.hasIn, ch.hasOut, ch.replaced, ch.closing)
			}
			s += "] "
		}
		s += "last error: " + c.lastErr
	}
	return s
}

func (d *ikeEnd) conn() *ikeConn { return d.e.conns["Tunnel1"] }

// outbound is the SA the kernel would send with: the newest.
func (d *ikeEnd) outbound() (espSA, bool) {
	var best *childSA
	for _, sa := range d.conn().sas {
		for _, ch := range sa.children {
			if ch.hasOut && (best == nil || ch.created.After(best.created)) {
				best = ch
			}
		}
	}
	if best == nil {
		return espSA{}, false
	}
	s, ok := d.k.sas[xkey(best.sa.remote.Addr(), best.spiOut)]
	return s, ok
}

// passes sends one ESP packet from an end to the other and says whether it is accepted.
func (n *ikeNet) passes(from int) bool {
	a, b := n.ends[from], n.ends[1-from]
	out, ok := a.outbound()
	if !ok || !a.k.hasPolicy("Tunnel1") || !b.k.hasPolicy("Tunnel1") {
		return false
	}
	id := xkey(b.addr, out.SPI)
	in, ok := b.k.sas[id]
	if !ok || !bytes.Equal(in.Encr, out.Encr) || !bytes.Equal(in.Integ, out.Integ) || in.Suite != out.Suite || in.Encap != out.Encap {
		return false
	}
	a.k.use[xkey(out.Dst, out.SPI)].Packets++
	b.k.use[id].Packets++
	return true
}

func (n *ikeNet) works() bool { return n.passes(0) && n.passes(1) }

// settled is one IKE SA and one child at each end, and nothing else in the kernel.
func (n *ikeNet) settled() bool {
	for _, d := range n.ends {
		c := d.conn()
		if len(c.sas) != 1 || c.sas[0].state != saUp || len(c.sas[0].children) != 1 || len(d.k.sas) != 2 {
			return false
		}
	}
	return n.works()
}

func TestIKETunnelComesUp(t *testing.T) {
	for _, tc := range []struct {
		name string
		edit func(int, *ikeConnConf)
		both bool
	}{
		{"one end initiates", func(i int, c *ikeConnConf) { c.Passive = i == 1 }, false},
		{"the other end initiates", func(i int, c *ikeConnConf) { c.Passive = i == 0 }, false},
		{"both ends initiate", nil, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for seed := range int64(20) {
				n := newIKEPair(t, seed, tc.edit)
				n.until(20*time.Second, "one SA and traffic", n.settled)
			}
		})
	}
}

func TestIKEEverySuite(t *testing.T) {
	for _, encr := range []ikeEncr{{encrAESGCM, 128}, {encrAESGCM, 256}, {encrAESCBC, 128}, {encrAESCBC, 256}} {
		for _, h := range []uint16{0, 1, 2} {
			for g := range ikeGroups {
				if modpPrime(g) != nil && (h != 0 || encr.Bits != 256) {
					continue // slow, and the group does not depend on the rest
				}
				n := newIKEPair(t, 1, func(i int, c *ikeConnConf) {
					c.Passive = i == 1
					c.IKE = []ikePropConf{{Encr: []ikeEncr{encr}, Integ: []uint16{integSHA256 + h}, PRF: []uint16{prfSHA256 + h}, Groups: []uint16{g}}}
					c.ESP = []ikePropConf{{Encr: []ikeEncr{encr}, Integ: []uint16{integSHA256 + h}, ESN: true}}
					c.PFS = g
					c.Life.Child = time.Minute
				})
				n.until(5*time.Second, "tunnel", n.settled)
				first := n.ends[0].conn().sas[0].children[0].spiIn
				n.until(2*time.Minute, "rekey with PFS", func() bool { return n.settled() && n.ends[0].conn().sas[0].children[0].spiIn != first })
				s := n.ends[0].conn().sas[0].children[0].suite
				if s.Group != g || !s.ESN || s.Encr != encr {
					t.Errorf("suite %s", s)
				}
			}
		}
	}
}

// The tunnel must never stop working because the network is bad or because both ends
// rekey at the same moment, and nothing may be left over.
func TestIKERekeyOverBadNetwork(t *testing.T) {
	for _, tc := range []struct {
		name      string
		loss, dup float64
		delay     time.Duration
	}{{"clean", 0, 0, 10 * time.Millisecond}, {"slow", 0, 0.1, 1500 * time.Millisecond}, {"lossy", 0.2, 0.2, 800 * time.Millisecond}} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			for seed := range int64(25) {
				n := newIKEPair(t, seed, func(i int, c *ikeConnConf) {
					c.Life.IKE, c.Life.Child = 10*time.Minute, 3*time.Minute
					c.Life.DPDTry = 10 * time.Second
				})
				n.loss, n.dup, n.delay = tc.loss, tc.dup, tc.delay
				n.until(3*time.Minute, "first SA", n.settled)
				n.ends[0].k.gaps, n.ends[1].k.gaps = 0, 0 // both may have connected at once
				down, longest, until := 0, 0, time.Duration(0)
				for range 3600 {
					n.run(time.Second)
					if n.works() {
						down = 0
					} else {
						down++
						if longest = max(longest, down); down == longest {
							until = n.now.Sub(time.Unix(1800000000, 0))
						}
					}
				}
				if limit := map[string]int{"clean": 0, "slow": 6, "lossy": 60}[tc.name]; longest > limit {
					t.Errorf("seed %d: no traffic for %d s until %v\n%s\n%s", seed, longest, until, n.ends[0].log, n.ends[1].log)
				}
				// one missing between two calls to the kernel is enough to lose packets
				if g := n.ends[0].k.gaps + n.ends[1].k.gaps; tc.name == "clean" && g != 0 {
					t.Errorf("seed %d: %d times without an outbound SA", seed, g)
				}
				// and so is one that goes right after the next has come: a CPU may be between
				// the two (measured in docs/ipsec.md)
				if h := n.ends[0].k.hasty + n.ends[1].k.hasty; h != 0 {
					t.Errorf("seed %d: %d times an outbound SA went right after a newer one came", seed, h)
				}
				if up := n.ends[0].conn().upCount; tc.name != "lossy" && up > 2 {
					t.Errorf("seed %d: %d IKE SAs were set up from scratch", seed, up)
				}
				n.loss, n.dup, n.delay = 0, 0, 10*time.Millisecond
				n.until(8*time.Minute, "back to one SA", n.settled)
			}
		})
	}
}

// The IKE SA ends just after a child was rekeyed, and the next one is up before the
// replaced outbound SA has gone: that one stays its second after the newest too.
func TestIKEOldOutboundAfterReconnect(t *testing.T) {
	for wait := 100 * time.Millisecond; wait < time.Second; wait += 200 * time.Millisecond {
		n := newIKEPair(t, 1, func(i int, c *ikeConnConf) { c.Passive = i == 0 })
		n.until(20*time.Second, "tunnel", n.settled)
		d := n.ends[0]
		sa := d.conn().sas[0]
		old := sa.children[0].spiOut
		sa.addTask(&ikeTask{kind: taskRekeyChild, child: sa.children[0]})
		n.until(5*time.Second, "rekeyed", func() bool { c := sa.children; return len(c) == 1 && c[0].hasOut && c[0].spiOut != old })
		n.run(wait)
		n.ends[1].start()
		n.ends[1].configure(func(i int, c *ikeConnConf) { c.Passive = i == 0 })
		n.until(700*time.Millisecond, "a new IKE SA", func() bool {
			s := d.conn().sas
			return len(s) == 1 && s[0] != sa && len(s[0].children) == 1 && s[0].children[0].hasOut
		})
		n.run(3 * time.Second)
		if d.k.hasty != 0 {
			t.Errorf("%v after the rekey: an outbound SA went right after a newer one came", wait)
		}
		if _, there := d.k.sas[xkey(ikeB, old)]; there || !n.works() {
			t.Error("the old SA stayed, or the tunnel does not work")
		}
	}
}

// An SA that is older than the one that waits to be removed did not take over from it: when
// the one that did has gone, the next one that comes gives the waiting one its second again.
func TestIKEOldOutboundBesideOlder(t *testing.T) {
	n := newIKEPair(t, 1, func(i int, c *ikeConnConf) { c.Passive = i == 0 })
	n.until(20*time.Second, "tunnel", n.settled)
	d := n.ends[0]
	sa := d.conn().sas[0]
	add := func(replaces *childSA) *childSA {
		ch := sa.newChild(sa.children[0].suite, d.e.newSPI(), d.e.newSPI(), true, true, nil, d.e.random(32), d.e.random(32), false)
		ch.replaces = replaces
		if err := sa.addChild(ch); err != nil {
			t.Fatal(err)
		}
		sa.installOut(ch)
		return ch
	}
	waits := add(nil) // beside the first, which stays
	heir := add(waits)
	sa.removeChild(waits, true)
	sa.removeChild(heir, false)
	n.run(700 * time.Millisecond)
	if _, there := d.k.sas[xkey(ikeB, waits.spiOut)]; !there || d.k.hasty != 0 {
		t.Fatal("the test did not make its situation", there, d.k.hasty)
	}
	add(nil)
	n.run(3 * time.Second)
	if d.k.hasty != 0 {
		t.Error("an outbound SA went right after a newer one came")
	}
	if _, there := d.k.sas[xkey(ikeB, waits.spiOut)]; there {
		t.Error("the old SA stayed")
	}
}

// A peer that rekeys about once a second: each replaced outbound SA still goes after its
// second, and none goes early.
func TestIKEFastRekeyLeavesNoOldSAs(t *testing.T) {
	n := newIKEPair(t, 1, func(i int, c *ikeConnConf) { c.Passive = i == 0 })
	n.until(20*time.Second, "tunnel", n.settled)
	d := n.ends[0]
	outs := func() (out int) {
		for _, s := range d.k.sas {
			if !s.In {
				out++
			}
		}
		return out
	}
	for i := range 30 {
		sa := n.ends[1].conn().sas[0]
		old := sa.children[0].spiIn
		sa.addTask(&ikeTask{kind: taskRekeyChild, child: sa.children[0]})
		n.until(800*time.Millisecond, "rekeyed", func() bool { return len(sa.children) == 1 && sa.children[0].spiIn != old })
		n.run(100 * time.Millisecond)
		if got := outs(); got > 4 {
			t.Fatalf("%d outbound SAs after %d rekeyings", got, i+1)
		}
		n.run(500 * time.Millisecond)
	}
	if d.k.hasty != 0 || d.k.gaps != 0 {
		t.Errorf("%d went early, %d gaps", d.k.hasty, d.k.gaps)
	}
	n.run(10 * time.Second)
	if len(d.k.sas) != 2 {
		t.Error(len(d.k.sas), "SAs at rest")
	}
}

// Both ends start the same rekey in the same instant.
func TestIKESimultaneousRekey(t *testing.T) {
	for _, kind := range []int{taskRekeyChild, taskRekeyIKE} {
		for seed := range int64(40) {
			n := newIKEPair(t, seed, func(i int, c *ikeConnConf) { c.Passive = i == 1 })
			n.delay = 300 * time.Millisecond
			n.until(20*time.Second, "tunnel", n.settled)
			spi := n.ends[0].conn().sas[0].spiI
			child := n.ends[0].conn().sas[0].children[0].spiIn
			if seed%4 == 1 { // one direction is slow: its request arrives late
				first := true
				n.drop = func(from int, p ikePacket) bool {
					if from == 0 && first {
						first = false
						return true
					}
					return false
				}
			}
			for _, d := range n.ends {
				sa := d.conn().sas[0]
				task := &ikeTask{kind: kind}
				if kind == taskRekeyChild {
					task.child = sa.children[0]
				}
				sa.addTask(task)
			}
			for range 40 {
				n.run(500 * time.Millisecond)
				if !n.passes(0) || !n.passes(1) {
					t.Fatalf("kind %d seed %d: interrupted\n%s\n%s", kind, seed, n.ends[0].state(), n.ends[1].state())
				}
			}
			n.until(time.Minute, "one SA", n.settled)
			sa := n.ends[0].conn().sas[0]
			if kind == taskRekeyIKE && sa.spiI == spi || kind == taskRekeyChild && sa.children[0].spiIn == child {
				t.Errorf("kind %d seed %d: not rekeyed", kind, seed)
			}
			if n.ends[0].conn().upCount != 1 {
				t.Errorf("kind %d seed %d: the tunnel was set up again", kind, seed)
			}
		}
	}
}

// The answer to the rekeying of the IKE SA arrives only after one of the last tries. The end
// that answered keeps the old SA until then, and asks nothing on the new one, which the
// other does not know yet: the tunnel stays.
func TestIKERekeyLateAnswer(t *testing.T) {
	for _, late := range []time.Duration{8 * time.Second, 20 * time.Second, 35 * time.Second, 50 * time.Second} {
		for asks := range 2 {
			for _, child := range []bool{false, true} { // the other end wants to rekey the child meanwhile
				n := newIKEPair(t, 1, func(i int, c *ikeConnConf) { c.Passive = i == 1 })
				n.until(20*time.Second, "tunnel", n.settled)
				name := fmt.Sprintf("%v late, end %d asks, child %v", late, asks, child)
				old := n.ends[0].conn().sas[0].spiI
				var first time.Time
				n.drop = func(from int, p ikePacket) bool {
					m, err := parseIKE(p.Data)
					if err != nil || from == asks || m.SPIi != old || m.Exchange != ikeCreateChild || !m.response() {
						return false
					}
					if first.IsZero() {
						first = n.now
					}
					return n.now.Sub(first) < late
				}
				n.ends[asks].conn().sas[0].addTask(&ikeTask{kind: taskRekeyIKE})
				n.until(10*time.Second, "the request", func() bool { return !first.IsZero() })
				if child {
					for _, sa := range n.ends[1-asks].conn().sas {
						if len(sa.children) == 1 {
							sa.addTask(&ikeTask{kind: taskRekeyChild, child: sa.children[0]})
						}
					}
				}
				for range 400 {
					n.run(500 * time.Millisecond)
					if !n.passes(0) || !n.passes(1) {
						t.Fatalf("%s: interrupted after %v\n%s\n%s", name, n.now.Sub(first), n.ends[0].log, n.ends[1].log)
					}
				}
				n.until(time.Minute, "one SA", n.settled)
				if n.ends[0].conn().sas[0].spiI == old || n.ends[0].conn().upCount != 1 || n.ends[1].conn().upCount != 1 {
					t.Errorf("%s: not rekeyed, or set up again\n%s\n%s", name, n.ends[0].log, n.ends[1].log)
				}
			}
		}
	}
}

// Both ends rekey the IKE SA at once, one is done and deletes the old SA, and the other
// hears nothing of that: neither an answer to its own request nor the delete. It has to go
// on with the SA of the first one's rekey.
func TestIKESimultaneousRekeyUnanswered(t *testing.T) {
	for seed := range int64(6) {
		for x := range 2 { // whose request is not answered
			for _, dpd := range []time.Duration{0, 10 * time.Second, 30 * time.Second} {
				for _, late := range []bool{false, true} {
					n := newIKEPair(t, seed, func(i int, c *ikeConnConf) { c.Passive, c.Life.DPD = i == 1, dpd })
					n.until(20*time.Second, "tunnel", n.settled)
					old, start := n.ends[0].conn().sas[0].spiI, n.now
					n.drop = func(from int, p ikePacket) bool {
						m, err := parseIKE(p.Data)
						if err != nil || m.SPIi != old {
							return false
						}
						if late { // the other end's request arrives, its answer and its delete for a while do not
							return from != x && n.now.Sub(start) < 40*time.Second && (m.Exchange == ikeInfo || m.response())
						}
						return from == x && m.Exchange == ikeCreateChild && !m.response() || from != x && m.Exchange == ikeInfo
					}
					for _, d := range n.ends {
						d.conn().sas[0].addTask(&ikeTask{kind: taskRekeyIKE})
					}
					name := fmt.Sprintf("seed %d, end %d has no answer, dpd %v, late %v", seed, x, dpd, late)
					for range 400 {
						n.run(500 * time.Millisecond)
						if !n.passes(0) || !n.passes(1) {
							t.Fatalf("%s: interrupted after %v\n%s\n%s", name, n.now.Sub(start), n.ends[0].log, n.ends[1].log)
						}
					}
					n.until(3*time.Minute, "one SA", n.settled)
					if n.ends[0].conn().sas[0].spiI == old || n.ends[0].conn().upCount != 1 || n.ends[1].conn().upCount != 1 {
						t.Errorf("%s: not rekeyed, or set up again\n%s\n%s", name, n.ends[0].log, n.ends[1].log)
					}
				}
			}
		}
	}
}

func TestIKENAT(t *testing.T) {
	for _, passive := range []int{1, -1} {
		n := newIKEPair(t, 3, nil)
		n.nat = netip.MustParseAddr("203.0.113.9")
		edit := func(i int, c *ikeConnConf) { c.Passive = i == passive }
		n.ends[1].configure(edit)
		n.ends[0].configure(edit)
		n.until(3*time.Minute, "tunnel through a NAT", n.settled)
		a, b := n.ends[0].conn().sas[0], n.ends[1].conn().sas[0]
		if !a.natLocal || a.natRemote || b.natLocal || !b.natRemote {
			t.Errorf("NAT seen as %v %v, %v %v", a.natLocal, a.natRemote, b.natLocal, b.natRemote)
		}
		if a.local.Port() != ikeNATTPort || b.local.Port() != ikeNATTPort || b.remote.Port() != n.ports[ikeNATTPort] {
			t.Errorf("ports %v %v %v", a.local, b.local, b.remote)
		}
		out, _ := n.ends[1].outbound()
		if !out.Encap || out.DPort != n.ports[ikeNATTPort] || out.SPort != ikeNATTPort {
			t.Errorf("encapsulation %v %d %d", out.Encap, out.SPort, out.DPort)
		}
		// the NAT forgets its mappings
		n.ports = map[uint16]uint16{}
		n.until(2*time.Minute, "the new port is used", func() bool {
			out, _ := n.ends[1].outbound()
			return out.DPort == n.ports[ikeNATTPort] && n.ports[ikeNATTPort] != 0
		})
		if n.ends[0].conn().upCount != 1 {
			t.Error("the tunnel was set up again")
		}
	}
	n := newIKEPair(t, 4, func(i int, c *ikeConnConf) { c.ForceEncap = i == 0 })
	n.until(20*time.Second, "forced encapsulation", n.settled)
	if out, _ := n.ends[1].outbound(); !out.Encap {
		t.Error("the peer does not encapsulate")
	}
}

// Both ends connect at once, and one obeys INITIAL_CONTACT to the letter, as strongSwan does:
// it deletes every other SA, also the one it has just set up itself.
func TestIKESimultaneousConnectInitialContact(t *testing.T) {
	for seed := range int64(60) {
		n := newIKEPair(t, seed, nil)
		n.ends[seed%2].e.contactRecent = 0
		n.delay = 200 * time.Millisecond
		n.until(3*time.Second, "tunnel", n.settled)
		for range 50 {
			n.run(100 * time.Millisecond)
			if !n.works() {
				t.Fatalf("seed %d: traffic lost after %v\nA:\n%s\nB:\n%s", seed, n.now.Sub(time.Unix(1800000000, 0)), n.ends[0].log, n.ends[1].log)
			}
		}
	}
}

func TestIKEPeerDies(t *testing.T) {
	n := newIKEPair(t, 5, func(i int, c *ikeConnConf) { c.Passive = i == 1 })
	n.until(20*time.Second, "tunnel", n.settled)
	n.ends[1].frozen = true
	n.until(70*time.Second, "the dead peer is noticed", func() bool { return len(n.ends[0].k.sas) == 0 && len(n.ends[0].k.policies) == 0 })
	// the peer restarts and has forgotten everything
	n.ends[1].start()
	n.ends[1].frozen = false
	n.ends[1].configure(func(i int, c *ikeConnConf) { c.Passive = true })
	n.until(3*time.Minute, "tunnel after the restart", n.settled)

	// a restarted initiator replaces what the other end still has
	n.ends[0].start()
	n.ends[0].configure(nil)
	n.until(20*time.Second, "INITIAL_CONTACT clears the old SA", n.settled)

	// silence with DPD on demand is no reason to ask
	n = newIKEPair(t, 6, func(i int, c *ikeConnConf) { c.Life.OnDemand = true })
	n.until(20*time.Second, "tunnel", n.settled)
	n.run(time.Minute)
	before := n.sent
	n.run(10 * time.Minute)
	if n.sent != before {
		t.Errorf("%d packets while idle", n.sent-before)
	}
}

func TestIKERefusals(t *testing.T) {
	for _, tc := range []struct {
		name, want string
		edit       func(int, *ikeConnConf)
		ike        bool // the IKE SA comes up
	}{
		{"wrong key", "pre-shared key", func(i int, c *ikeConnConf) {
			if i == 1 {
				c.PSKLocal, c.PSKRemote = secretBytes("another"), secretBytes("another")
			}
		}, false},
		{"wrong key in one direction", "pre-shared key", func(i int, c *ikeConnConf) {
			if i == 1 {
				c.PSKLocal = secretBytes("another")
			}
		}, false},
		{"identity", "identity", func(i int, c *ikeConnConf) { c.RemoteIDs = []ikeIDMatch{{ID: ikeID{ikeIDFQDN, "x.example.com"}}} }, false},
		{"no common IKE proposal", "proposal", func(i int, c *ikeConnConf) {
			if i == 1 {
				c.IKE = []ikePropConf{{Encr: []ikeEncr{{encrAESGCM, 128}}, PRF: []uint16{prfSHA256}, Groups: []uint16{groupP256}}}
			}
		}, false},
		{"no common ESP proposal", "NO_PROPOSAL_CHOSEN", func(i int, c *ikeConnConf) {
			if i == 1 {
				c.ESP = []ikePropConf{{Encr: []ikeEncr{{encrAESGCM, 128}}}}
			}
		}, true},
		{"no common IP version", "TS_UNACCEPTABLE", func(i int, c *ikeConnConf) { c.V4, c.V6 = i == 0, i == 1 }, true},
	} {
		n := newIKEPair(t, 7, func(i int, c *ikeConnConf) {
			c.Passive = i == 1
			tc.edit(i, c)
		})
		n.run(5 * time.Minute)
		for _, d := range n.ends {
			if len(d.k.sas) != 0 || len(d.k.policies) != 0 {
				t.Errorf("%s: something reached the kernel", tc.name)
			}
			up := slices.ContainsFunc(d.conn().sas, func(sa *ikeSA) bool { return sa.state == saUp })
			if up && !tc.ike {
				t.Errorf("%s: an IKE SA is up", tc.name)
			}
			if strings.Contains(d.log.String(), "another") || strings.Contains(d.log.String(), "horse") {
				t.Errorf("%s: a key was logged", tc.name)
			}
		}
		if got := n.ends[0].conn().lastErr + n.ends[1].conn().lastErr; !strings.Contains(got, tc.want) {
			t.Errorf("%s: reported %q", tc.name, got)
		}
		if n.sent > 200 {
			t.Errorf("%s: %d packets in 5 minutes", tc.name, n.sent)
		}
	}
	// one IP version in common is enough
	n := newIKEPair(t, 8, func(i int, c *ikeConnConf) { c.V6 = i == 0 })
	n.until(20*time.Second, "tunnel for IPv4", n.settled)
	if p := n.ends[0].k.policies["Tunnel1"]; !p.V4 || p.V6 {
		t.Errorf("policies %+v", p)
	}
}

func TestIKEGroupNegotiation(t *testing.T) {
	n := newIKEPair(t, 9, func(i int, c *ikeConnConf) {
		c.Passive = i == 1
		if i == 1 {
			c.IKE[0].Groups = []uint16{groupP256}
		}
	})
	n.until(20*time.Second, "INVALID_KE_PAYLOAD is followed", n.settled)
	if g := n.ends[0].conn().sas[0].suite.Group; g != groupP256 {
		t.Errorf("group %d", g)
	}
}

func TestIKECookies(t *testing.T) {
	n := newIKEPair(t, 10, func(i int, c *ikeConnConf) { c.Passive = i == 1 })
	b := n.ends[1].e
	b.glob.CookieAt = 0
	n.until(20*time.Second, "tunnel with a cookie", n.settled)
	if b.stats.Cookies == 0 {
		t.Error("no cookie was asked for")
	}
	// a flood with the peer's address makes no state without cookies, and little with
	b.glob.CookieAt = ikeCookieAt
	dh, _ := newIKEDH(groupX25519, n.rnd)
	conf := testIKEConf()
	for i := range 500 {
		var spi ikeSPI
		n.rnd.Read(spi[:])
		spi[0] |= 1
		msg := encodeIKEClear(ikeHeader{SPIi: spi, Exchange: ikeSAInit, Flags: ikeFlagInitiator}, []ikePayload{
			{Type: ikePSA, Body: encodeIKESA(ikeOffer(conf.IKE, ikeProtoIKE, nil, nil))},
			{Type: ikePKE, Body: encodeIKEKE(groupX25519, dh.Public)}, {Type: ikePNonce, Body: bytes.Repeat([]byte{byte(i)}, 32)}})
		b.Input(ikePacket{Local: netip.AddrPortFrom(ikeB, 500), Remote: netip.AddrPortFrom(ikeA, 500), Data: msg})
		b.Input(ikePacket{Local: netip.AddrPortFrom(ikeB, 500), Remote: netip.MustParseAddrPort("203.0.113.66:500"), Data: msg})
	}
	if len(b.sas) > ikeCookieAt+1 {
		t.Errorf("%d SAs after a flood", len(b.sas))
	}
	if b.stats.Unknown != 500 {
		t.Errorf("%d packets from unknown peers", b.stats.Unknown)
	}
	n.run(time.Minute)
	if !n.settled() {
		t.Errorf("the flood disturbed the tunnel: %s", n.ends[1].state())
	}
}

func TestIKEFragmentation(t *testing.T) {
	big := func(i int, c *ikeConnConf) {
		// a very long offer
		for range 20 {
			c.ESP = append(c.ESP, c.ESP[0])
		}
		c.LocalID = ikeID{ikeIDKeyID, strings.Repeat("x", 200)}
	}
	n := newIKEPair(t, 11, func(i int, c *ikeConnConf) { big(i, c); c.IKE = testIKEConf().IKE })
	n.drop = func(_ int, p ikePacket) bool { return len(p.Data) > ikeDefaultFrag }
	n.loss, n.dup = 0.1, 0.3
	n.until(2*time.Minute, "tunnel with fragments", n.works)
	frags := false
	n2 := newIKEPair(t, 12, big)
	n2.ends[1].e.glob.FragSize = 0
	n2.drop = func(_ int, p ikePacket) bool {
		if m, err := parseIKE(p.Data); err == nil && m.Sealed != nil && m.Sealed.Total > 0 {
			frags = true
		}
		return false
	}
	n2.until(20*time.Second, "tunnel without fragments", n2.works)
	if frags {
		t.Error("fragments were sent to a peer that does not support them")
	}
	if n2.big <= ikeDefaultFrag {
		t.Error("the test message is too small")
	}
}

func TestIKEConfigureAndClear(t *testing.T) {
	n := newIKEPair(t, 13, nil)
	n.until(20*time.Second, "tunnel", n.settled)
	spi := n.ends[0].conn().sas[0].spiI
	child := n.ends[0].conn().sas[0].children[0].spiIn
	n.ends[0].configure(nil)
	n.ends[0].configure(func(i int, c *ikeConnConf) { c.Life.Child, c.Life.IKE = 20*time.Minute, 12*time.Hour })
	if sa := n.ends[0].conn().sas[0]; sa.spiI != spi || sa.children[0].spiIn != child || sa.children[0].expireAt.Sub(n.now) > 20*time.Minute {
		t.Error("a new lifetime disturbed the SAs or did not take effect")
	}
	n.ends[0].e.Clear("Tunnel1", true)
	n.until(20*time.Second, "a new child SA", func() bool { return n.settled() && n.ends[0].conn().sas[0].children[0].spiIn != child })
	if n.ends[0].conn().sas[0].spiI != spi {
		t.Error("the IKE SA was cleared too")
	}
	n.ends[0].e.Clear("", false)
	n.until(20*time.Second, "a new IKE SA", func() bool { return n.settled() && n.ends[0].conn().sas[0].spiI != spi })
	n.ends[0].configure(func(i int, c *ikeConnConf) { c.Disabled = true })
	n.until(10*time.Second, "shutdown reaches both ends", func() bool {
		return len(n.ends[0].k.sas)+len(n.ends[1].k.sas)+len(n.ends[0].k.policies)+len(n.ends[1].k.policies) == 0
	})
	n.ends[0].configure(nil)
	n.until(time.Minute, "no shutdown", n.settled)
	n.ends[0].e.Shutdown()
	if len(n.ends[0].k.sas)+len(n.ends[0].k.policies)+len(n.ends[0].e.sas) != 0 {
		t.Error("something is left after the shutdown")
	}
	n.ends[0].frozen = true
	n.until(10*time.Second, "the peer learns of the shutdown", func() bool { return len(n.ends[1].k.sas) == 0 })
}

func TestIKEVolumeLimit(t *testing.T) {
	n := newIKEPair(t, 14, func(i int, c *ikeConnConf) { c.Life.ChildBytes = 1000; c.Passive = i == 1 })
	n.until(20*time.Second, "tunnel", n.settled)
	old := n.ends[0].conn().sas[0].children[0]
	n.ends[0].k.use[xkey(ikeB, old.spiOut)].Bytes = 850
	n.until(30*time.Second, "rekey after 80% of the volume", func() bool { return n.settled() && n.ends[0].conn().sas[0].children[0] != old })
	old = n.ends[0].conn().sas[0].children[0]
	n.ends[0].k.use[xkey(ikeB, old.spiOut)].Packets = ikeMaxPackets
	n.until(30*time.Second, "rekey before the sequence numbers end", func() bool { return n.settled() && n.ends[0].conn().sas[0].children[0] != old })
}

// An answer may take any time and requests come in any order, but whatever an attacker
// who cannot decrypt sends must change nothing.
func TestIKEInjection(t *testing.T) {
	n := newIKEPair(t, 15, nil)
	n.until(20*time.Second, "tunnel", n.settled)
	var seen [][]byte
	n.drop = func(_ int, p ikePacket) bool { seen = append(seen, p.Data); return false }
	n.run(2 * time.Minute)
	n.drop = nil
	if len(seen) == 0 {
		t.Fatal("nothing to replay")
	}
	spi := n.ends[1].conn().sas[0].spiI
	for i := range 5000 {
		b := bytes.Clone(seen[i%len(seen)])
		for range i % 4 {
			b[n.rnd.Intn(len(b))] ^= byte(1 + n.rnd.Intn(255))
		}
		for to, d := range n.ends {
			d.e.Input(ikePacket{Local: netip.AddrPortFrom(d.addr, 500), Remote: netip.AddrPortFrom(n.ends[1-to].addr, 500), Data: b})
		}
	}
	n.run(3 * time.Minute)
	if !n.settled() || n.ends[1].conn().sas[0].spiI != spi {
		t.Errorf("replayed and changed messages had an effect: %s", n.ends[1].state())
	}
}

// The MODP groups are only there for who asks for them: the built-in proposals neither
// offer nor accept one, for the IKE SA and for a peer's PFS.
func TestIKEModpOnlyWhenConfigured(t *testing.T) {
	for _, p := range ikeOffer(ikeDefaultProposals, ikeProtoIKE, nil, nil) {
		for _, tr := range p.Transforms {
			if tr.Type == ikeTDH && modpPrime(tr.ID) != nil {
				t.Errorf("group %d is offered by default", tr.ID)
			}
		}
	}
	modp := []ikePropConf{{Encr: []ikeEncr{{encrAESGCM, 256}}, PRF: []uint16{prfSHA256}, Groups: []uint16{groupMODP2048}}}
	for _, initiator := range []int{0, 1} { // the end with the built-in proposals
		n := newIKEPair(t, 31, func(i int, c *ikeConnConf) {
			c.Passive = i != initiator
			c.IKE = modp
			if i == 0 {
				c.IKE = ikeDefaultProposals
			}
		})
		n.run(time.Minute)
		for i, d := range n.ends {
			if len(d.k.sas) != 0 {
				t.Errorf("initiator %d: end %d has SAs with a peer that only does MODP", initiator, i)
			}
		}
	}
	n := newIKEPair(t, 32, func(i int, c *ikeConnConf) {
		c.Passive = i == 1
		c.IKE = modp
		if i == 0 {
			c.IKE = append(slices.Clone(ikeDefaultProposals), modp...)
		}
	})
	n.until(time.Minute, "a tunnel with MODP by configuration", n.settled)
	if g := n.ends[0].conn().sas[0].suite.Group; g != groupMODP2048 {
		t.Errorf("group %d", g)
	}
}

// The peer's DPD is answered, and the SAs stay, while nobody can tell whether the tunnel's
// source address is still there.
func TestIKETunnelOutlivesStuckKernel(t *testing.T) {
	k := newStall(t)
	was := ifaceOfAddr
	defer func() { ifaceOfAddr = was }()
	ifaceOfAddr = func(netip.Addr) string { k.wait(); return "eth0" }
	n := newIKEPair(t, 1, func(i int, c *ikeConnConf) {
		if i == 0 {
			c.Source = ikeA.String()
		}
	})
	x := newIPsecRunner(n.ends[0].k, func() {})
	n.ends[0].e.env.Local = x.local
	run := func(d time.Duration) { // in the network's time, which stands still when the engine hangs
		t.Helper()
		done := make(chan struct{})
		go func() { defer close(done); n.run(d) }()
		select {
		case <-done:
		case <-time.After(20 * time.Second):
			t.Fatal("the engine waits for the kernel")
		}
	}
	k.stick() // from the start: no address yet, and no reason to complain
	run(10 * time.Second)
	if s := n.ends[0].log.String(); strings.Contains(s, "no source address") {
		t.Error(s)
	}
	k.release()
	for end := time.Now().Add(10 * time.Second); !n.settled(); run(time.Second) {
		if time.Now().After(end) {
			t.Fatal("no tunnel: " + n.ends[0].state())
		}
		time.Sleep(5 * time.Millisecond)
	}
	a, b := n.ends[0].conn().sas[0], n.ends[1].conn().sas[0]
	k.stick()
	run(5 * time.Minute)
	if k.asked.Load() == 0 {
		t.Fatal("nobody asked the stuck kernel")
	}
	if !n.settled() || n.ends[0].conn().sas[0] != a || n.ends[1].conn().sas[0] != b {
		t.Errorf("the tunnel was lost: %s / %s", n.ends[0].state(), n.ends[1].state())
	}
	k.release()
}
