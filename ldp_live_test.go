package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"math/rand"
	"net"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

func init() {
	ldpLiveWait, ldpLiveCalm, ldpLiveOther = time.Second, 300*time.Millisecond, 3*time.Second
}

// liveLDPCopy is what the next process reads: everything went through JSON, except the
// connections.
func liveLDPCopy(t *testing.T, h *liveLDP) *liveLDP {
	t.Helper()
	b, err := json.Marshal(h)
	if err != nil {
		t.Fatal(err)
	}
	out := &liveLDP{}
	if err := json.Unmarshal(b, out); err != nil {
		t.Fatal(err)
	}
	for i := range h.Sessions {
		out.Sessions[i].conn = h.Sessions[i].conn
	}
	return out
}

func liveLabelsCopy(t *testing.T, a *labelSpace) *labelSpace {
	t.Helper()
	b, err := json.Marshal(a.handOver())
	h := &liveLabels{}
	if err == nil {
		err = json.Unmarshal(b, h)
	}
	if err != nil {
		t.Fatal(err)
	}
	n := newLabelSpace()
	n.adoptLive(h)
	return n
}

func TestLabelSpaceLiveUpgrade(t *testing.T) {
	a := newLabelSpace()
	a.SetRange(100, 120)
	x, _ := a.AllocFor(labelOwnerBGPVPN, "x")
	y, _ := a.AllocFor(labelOwnerBGPVPN, "y")
	l, _ := a.Alloc(labelOwnerLDP)
	gone, _ := a.AllocFor(labelOwnerBGPLU, "gone")
	a.Reserve(labelOwnerVRF("red"), 5000)

	b := liveLabelsCopy(t, a)
	b.SetRange(100, 120)
	if v, _ := b.Alloc(labelOwnerMVPN); slices.Contains([]uint32{x, y, l, gone}, v) {
		t.Errorf("another owner got label %d of the previous process", v)
	}
	if v, _ := b.AllocBlock(labelOwnerL2VPN, 3); v <= gone {
		t.Errorf("a block at %d holds labels of the previous process", v)
	}
	if v, _ := b.AllocFor(labelOwnerBGPLU, "y"); v == y {
		t.Error("another owner with the same use got the label")
	}
	if v, _ := b.AllocFor(labelOwnerBGPVPN, "y"); v != y {
		t.Errorf("y has label %d, had %d", v, y)
	}
	twice, _ := b.AllocFor(labelOwnerBGPVPN, "y")
	if twice == y {
		t.Error("the label was given out twice")
	}
	b.Free(labelOwnerBGPVPN, twice) // a use has one label, or the next process cannot tell which
	if !b.Reserve(labelOwnerLDP, l) || !b.Reserve(labelOwnerVRF("red"), 5000) {
		t.Error("an owner cannot take its own number again")
	}
	// another upgrade before everybody has asked
	c := liveLabelsCopy(t, b)
	c.SetRange(100, 120)
	if v, _ := c.AllocFor(labelOwnerBGPVPN, "x"); v != x {
		t.Errorf("x has label %d after two upgrades, had %d", v, x)
	}
	if v, _ := c.AllocFor(labelOwnerBGPVPN, "y"); v != y {
		t.Errorf("y has label %d after two upgrades, had %d", v, y)
	}
	// a full range is worse than an old label
	n := 0
	for {
		if _, ok := c.Alloc(labelOwnerLDP); !ok {
			break
		}
		n++
	}
	if n != 19 || len(c.live.old) != 1 { // 21 less x and y; VRF red's is outside
		t.Errorf("%d labels from the full range, %d old ones left", n, len(c.live.old))
	}
	d := liveLabelsCopy(t, a)
	d.SetRange(100, 120)
	d.dropLive()
	if v, ok := d.AllocBlock(labelOwnerL2VPN, 21); !ok || v != 100 {
		t.Error("labels nobody asked for are not free afterwards")
	}
}

// watchLFIB is a kernel table that remembers what each label was set to.
type watchLFIB struct {
	fakeLFIB
	hist map[uint32][]string
}

func (f *watchLFIB) Replace(label uint32, paths []lfibPath) error {
	_ = f.fakeLFIB.Replace(label, paths)
	f.mu.Lock()
	defer f.mu.Unlock()
	if h := f.hist[label]; len(h) == 0 || h[len(h)-1] != f.m[label] {
		f.hist[label] = append(h, f.m[label])
	}
	return nil
}

func (f *watchLFIB) Delete(label uint32) error {
	_ = f.fakeLFIB.Delete(label)
	f.mu.Lock()
	defer f.mu.Unlock()
	f.hist[label] = append(f.hist[label], "gone")
	return nil
}

// forget starts the history anew.
func (f *watchLFIB) forget() {
	f.mu.Lock()
	defer f.mu.Unlock()
	clear(f.hist)
}

func (f *watchLFIB) history(label uint32) []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.hist[label])
}

// ldpLiveRouter is a router whose process can be replaced: links, kernel table and addresses
// stay, everything else is new.
type ldpLiveRouter struct {
	t    *testing.T
	net  *ldpTestNet
	cfg  MPLSConfig
	lfib *watchLFIB
	l    *LDP
	rib  *MainRIB
	stop func()
}

func newLDPLiveRouter(t *testing.T, bus *ldpTestBus, cfg MPLSConfig, lsr string, ifaces map[string]string) *ldpLiveRouter {
	id := netip.MustParseAddr(lsr)
	r := &ldpLiveRouter{t: t, net: &ldpTestNet{bus: bus, transport: id, ifaces: map[string]netip.Addr{}, md5: map[netip.Addr]string{}}, cfg: cfg,
		lfib: &watchLFIB{fakeLFIB: fakeLFIB{m: map[uint32]string{}}, hist: map[uint32][]string{}}}
	r.cfg.HelloInterval = 1
	for name, a := range ifaces {
		r.net.ifaces[name] = netip.MustParsePrefix(a).Addr()
		r.cfg.Interfaces = append(r.cfg.Interfaces, name)
	}
	r.start(nil, newLabelSpace(), nil)
	t.Cleanup(func() { r.stop() })
	return r
}

func (r *ldpLiveRouter) start(h *liveLDP, space *labelSpace, prot *ldpProtConf) {
	id := r.net.transport
	r.rib = newMainRIB(newFakeFIB())
	r.rib.Set(&Route{Prefix: netip.PrefixFrom(id, 32), Proto: "connected", Ifindex: 1})
	for _, a := range r.net.ifaces {
		p, _ := a.Prefix(24)
		r.rib.Set(&Route{Prefix: p, Proto: "connected", Ifindex: int(a.As4()[2])})
	}
	r.l = newLDP(&r.cfg, id, r.rib, r.net, r.lfib, space)
	r.l.adopt(h, prot)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	l := r.l
	go func() { defer close(done); _ = l.Run(ctx) }()
	r.stop = sync.OnceFunc(func() {
		cancel()
		select {
		case <-done:
		case <-time.After(20 * time.Second):
			r.t.Error("LDP did not stop")
		}
	})
}

// replace is a live upgrade without the exec.
func (r *ldpLiveRouter) replace() *liveLDP {
	r.t.Helper()
	h := liveLDPCopy(r.t, r.l.handOver())
	space := liveLabelsCopy(r.t, r.l.labelsp)
	prot := r.l.prot.Load()
	r.stop()
	r.start(h, space, prot)
	return h
}

func (r *ldpLiveRouter) route(proto, prefix, gw string) {
	g := netip.MustParseAddr(gw)
	r.rib.Set(&Route{Prefix: netip.MustParsePrefix(prefix), NextHop: g, Ifindex: int(g.As4()[2]), Proto: proto, Distance: distOSPF})
}

func (r *ldpLiveRouter) local(prefix string) uint32 {
	r.l.mu.Lock()
	defer r.l.mu.Unlock()
	if b := r.l.local[netip.MustParsePrefix(prefix)]; b != nil {
		return b.label
	}
	return 0
}

func (r *ldpLiveRouter) session(lsr string) *ldpSession {
	r.l.mu.Lock()
	defer r.l.mu.Unlock()
	s := r.l.sessions[ldpID{LSR: netip.MustParseAddr(lsr)}]
	if s == nil || s.state != "operational" {
		return nil
	}
	return s
}

// bound returns what r knows of the bindings of lsr.
func (r *ldpLiveRouter) bound(lsr string) map[netip.Prefix]uint32 {
	r.l.mu.Lock()
	defer r.l.mu.Unlock()
	if s := r.l.sessions[ldpID{LSR: netip.MustParseAddr(lsr)}]; s != nil {
		return maps.Clone(s.bindings)
	}
	return nil
}

func (r *ldpLiveRouter) locals() map[netip.Prefix]uint32 {
	r.l.mu.Lock()
	defer r.l.mu.Unlock()
	out := map[netip.Prefix]uint32{}
	for p, b := range r.l.local {
		out[p] = b.label
	}
	return out
}

func liveSeed(t *testing.T) *rand.Rand {
	seed := time.Now().UnixNano()
	if s, err := strconv.ParseInt(os.Getenv("LAB_SEED"), 10, 64); err == nil {
		seed = s
	}
	t.Logf("LAB_SEED=%d", seed)
	return rand.New(rand.NewSource(seed))
}

func needLoopbacks(t *testing.T, a string) {
	ln, err := net.Listen("tcp4", a+":0")
	if err != nil {
		t.Skip("no extra loopback addresses: ", err)
	}
	ln.Close()
}

// A - B - C: B is replaced again and again while A and C change their bindings. Its neighbors
// keep their sessions, its labels their numbers, and the kernel's entries never change.
func TestLDPLiveUpgrade(t *testing.T) {
	t.Parallel()
	needLoopbacks(t, "127.0.31.1")
	rnd := liveSeed(t)
	bus := newLDPBus()
	const aID, bID, cID = "127.0.31.1", "127.0.31.2", "127.0.31.3"
	a := newLDPLiveRouter(t, bus, MPLSConfig{}, aID, map[string]string{"lab": "10.0.1.1/24"})
	b := newLDPLiveRouter(t, bus, MPLSConfig{}, bID, map[string]string{"lab": "10.0.1.2/24", "lbc": "10.0.2.1/24"})
	c := newLDPLiveRouter(t, bus, MPLSConfig{}, cID, map[string]string{"lbc": "10.0.2.2/24"})
	routes := func() {
		b.route("ospf", aID+"/32", "10.0.1.1")
		b.route("ospf", cID+"/32", "10.0.2.2")
		b.route("ospf", "10.77.0.0/16", "10.0.2.2")
	}
	routes()
	a.route("ospf", cID+"/32", "10.0.1.2")
	a.route("ospf", bID+"/32", "10.0.1.2")
	a.route("ospf", "10.77.0.0/16", "10.0.1.2")
	c.route("ospf", aID+"/32", "10.0.2.1")
	c.route("static", "10.77.0.0/16", "10.0.2.9")
	swap := func() string { return fmt.Sprintf("swap %d via 10.0.2.2", c.local("10.77.0.0/16")) }
	ldpWait(t, "labels from A to C", func() bool {
		l := b.local("10.77.0.0/16")
		return l >= 16 && b.lfib.get(l) == swap() && a.bound(bID)[netip.MustParsePrefix("10.77.0.0/16")] == l && c.session(bID) != nil
	})
	label, toC := b.local("10.77.0.0/16"), b.local(cID+"/32")
	sa, sc := a.session(bID), c.session(bID)
	entry, entryC := b.lfib.get(label), b.lfib.get(toC)
	since := sa.since
	b.lfib.forget() // what came before the label switched path was complete

	// A and C announce and withdraw all the time
	stop, done := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(done)
		rnd := rand.New(rand.NewSource(1))
		for i := 0; ; i++ {
			select {
			case <-stop:
				return
			case <-time.After(time.Millisecond):
			}
			p := netip.PrefixFrom(netip.AddrFrom4([4]byte{10, 99, byte(rnd.Intn(2)), byte(rnd.Intn(256))}), 32)
			r, gw := a, "10.0.1.9"
			if i%2 == 1 {
				r, gw = c, "10.0.2.9"
			}
			if rnd.Intn(3) == 0 {
				r.rib.Delete("static", p)
			} else {
				r.route("static", p.String(), gw)
			}
		}
	}()
	check := func(when string) {
		t.Helper()
		if a.session(bID) != sa || c.session(bID) != sc {
			t.Fatalf("%s: a neighbor's session started again", when)
		}
		if b.local("10.77.0.0/16") != label || b.local(cID+"/32") != toC {
			t.Fatalf("%s: B's labels changed", when)
		}
		if h := b.lfib.history(label); len(h) != 0 && !slices.Equal(h, []string{entry}) {
			t.Fatalf("%s: the kernel's entry changed: %v", when, h)
		}
	}
	for i := range 12 {
		time.Sleep(time.Duration(rnd.Intn(150)) * time.Millisecond)
		b.replace()
		check(fmt.Sprintf("replacement %d", i))
		if rnd.Intn(2) == 0 { // else the next one comes before the IGP
			time.Sleep(time.Duration(rnd.Intn(100)) * time.Millisecond)
			routes()
		}
	}
	routes()
	close(stop)
	<-done
	same := func(x, y map[netip.Prefix]uint32) bool { return maps.Equal(x, y) }
	ldpWait(t, "everybody knows the same bindings", func() bool {
		return same(a.bound(bID), b.locals()) && same(c.bound(bID), b.locals()) && same(b.bound(aID), a.locals()) && same(b.bound(cID), c.locals())
	})
	ldpWait(t, "the takeover is over", func() bool { b.l.mu.Lock(); defer b.l.mu.Unlock(); return b.l.live == nil })
	check("at the end")
	if got := b.lfib.get(toC); got != entryC {
		t.Errorf("the entry toward C is %q, was %q", got, entryC)
	}
	if s := b.session(aID); s == nil || s.since.Unix() != since.Unix() && s.since.Unix() != since.Unix()-1 && s.since.Unix() != since.Unix()+1 {
		t.Error("the session's age starts again")
	}
	if got, want := b.lfib.size(), 3; got != want {
		t.Errorf("%d entries in the kernel, want %d", got, want)
	}
}

// Routes that do not come back lose their label, and one of another protocol waits until the
// old one's time is over.
func TestLDPLiveUpgradeSettles(t *testing.T) {
	t.Parallel()
	needLoopbacks(t, "127.0.32.1")
	bus := newLDPBus()
	const aID, bID = "127.0.32.1", "127.0.32.2"
	a := newLDPLiveRouter(t, bus, MPLSConfig{}, aID, map[string]string{"sab": "10.0.1.1/24"})
	b := newLDPLiveRouter(t, bus, MPLSConfig{}, bID, map[string]string{"sab": "10.0.1.2/24"})
	for _, p := range []string{"10.1.0.0/16", "10.2.0.0/16", "10.3.0.0/16"} {
		b.route("ospf", p, "10.0.1.1")
	}
	ldpWait(t, "A has B's bindings", func() bool { return a.bound(bID)[netip.MustParsePrefix("10.3.0.0/16")] >= 16 })
	l1, l2, l3 := b.local("10.1.0.0/16"), b.local("10.2.0.0/16"), b.local("10.3.0.0/16")
	ldpWait(t, "the kernel has them", func() bool { return b.lfib.size() == 3 })
	s := a.session(bID)
	b.replace()
	b.route("ospf", "10.1.0.0/16", "10.0.1.1")
	b.route("static", "10.3.0.0/16", "10.0.1.7")
	time.Sleep(300 * time.Millisecond)
	if b.local("10.2.0.0/16") != l2 || b.lfib.get(l2) == "" {
		t.Error("a label went before its route had the time to come back")
	}
	if h := b.lfib.history(l3); len(h) != 1 {
		t.Errorf("another protocol's route took the label over at once: %v", h)
	}
	ldpWait(t, "the label of the lost route is withdrawn", func() bool {
		_, ok := a.bound(bID)[netip.MustParsePrefix("10.2.0.0/16")]
		return !ok && b.lfib.get(l2) == ""
	})
	ldpWait(t, "the other route is used", func() bool { return b.lfib.get(l3) == "pop via 10.0.1.7" })
	if b.local("10.1.0.0/16") != l1 || len(b.lfib.history(l1)) != 1 {
		t.Errorf("the route that came back: label %d, was %d, %v", b.local("10.1.0.0/16"), l1, b.lfib.history(l1))
	}
	if a.session(bID) != s {
		t.Error("the session started again")
	}
	// the passive side and one that has just started, too
	for range 5 {
		a.replace()
		b.replace()
	}
	ldpWait(t, "the session is up", func() bool { return a.session(bID) != nil && b.session(aID) != nil })
}

// The byte streams of a session across handovers at any point, with a neighbor that sends in
// pieces and reads slowly: nothing is lost, doubled or torn.
func TestLDPLiveUpgradeStreams(t *testing.T) {
	t.Parallel()
	rnd := liveSeed(t)
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	peer, err := net.Dial("tcp4", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()
	ours, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	_ = ours.(*net.TCPConn).SetWriteBuffer(4096)
	_ = peer.(*net.TCPConn).SetReadBuffer(4096)
	me, nbr := ldpID{LSR: netip.MustParseAddr("192.0.2.1")}, ldpID{LSR: netip.MustParseAddr("192.0.2.2")}
	h := &liveLDP{ID: me, Transport: me.LSR,
		Sessions: []liveLDPSession{{Peer: nbr, State: "operational", Hold: time.Hour, Keepalive: time.Hour, MaxPDU: ldpMaxPDU, conn: ours.(*net.TCPConn)}},
		Adjs:     []liveLDPAdj{{Peer: nbr, Source: nbr.LSR, Transport: nbr.LSR, Hold: time.Hour, Theirs: time.Hour}}}
	next := func(h *liveLDP) *LDP {
		rib := newMainRIB(nil)
		l := newLDP(&MPLSConfig{}, me.LSR, rib, &ldpTestNet{transport: me.LSR}, nil, nil)
		l.adopt(h, nil)
		return l
	}
	l := next(h)
	const in, out = 3000, 6000
	prefix := func(i int) netip.Prefix {
		return netip.PrefixFrom(netip.AddrFrom4([4]byte{10, byte(i >> 16), byte(i >> 8), byte(i)}), 32)
	}
	seed := rnd.Int63()
	go func() { // the neighbor sends in pieces of any size
		rnd := rand.New(rand.NewSource(seed))
		var b []byte
		for i := range in {
			b = append(b, ldpPDU(nbr, ldpLabelMsg(ldpMsgLabelMapping, uint32(i+1), []ldpFEC{{Prefix: prefix(i)}}, int64(16+i)))...)
		}
		for len(b) > 0 {
			n := min(len(b), 1+rnd.Intn(97))
			if _, err := peer.Write(b[:n]); err != nil {
				return
			}
			b = b[n:]
			if rnd.Intn(8) == 0 {
				time.Sleep(time.Duration(rnd.Intn(300)) * time.Microsecond)
			}
		}
	}()
	got := make(chan error, 1)
	go func() { // and reads slowly
		rnd := rand.New(rand.NewSource(2))
		want, last := 0, uint32(0)
		for want < out {
			pdu, err := ldpReadPDU(peer)
			if err != nil {
				got <- fmt.Errorf("after %d mappings: %v", want, err)
				return
			}
			_, msgs, err := ldpParsePDU(pdu)
			if err != nil {
				got <- fmt.Errorf("after %d mappings: %v", want, err)
				return
			}
			for _, m := range msgs {
				if m.ID <= last {
					got <- fmt.Errorf("message %d after %d", m.ID, last)
					return
				}
				last = m.ID
				if m.Type != ldpMsgLabelMapping {
					continue
				}
				f, _, err := ldpParseLabelMsg(&m)
				if err != nil || len(f) != 1 || f[0].Prefix != prefix(want) {
					got <- fmt.Errorf("mapping %d is %v, %v", want, f, err)
					return
				}
				want++
			}
			if rnd.Intn(20) == 0 {
				time.Sleep(time.Duration(rnd.Intn(2000)) * time.Microsecond)
			}
		}
		got <- nil
	}()
	partial, unsent, handovers := 0, 0, 0
	replace := func() {
		h := liveLDPCopy(t, l.handOver())
		if len(h.Sessions) != 1 {
			t.Fatal("the session was not handed over")
		}
		if len(h.Sessions[0].Partial) > 0 {
			partial++
		}
		if len(h.Sessions[0].Unsent) > 0 {
			unsent++
		}
		handovers++
		l = next(h)
	}
	for sent := 0; sent < out; {
		l.mu.Lock()
		s := l.sessions[nbr]
		for range 1 + rnd.Intn(30) {
			if sent < out && len(s.out) < ldpQueue/2 {
				l.send(s, ldpLabelMsg(ldpMsgLabelMapping, l.nextID(), []ldpFEC{{Prefix: prefix(sent)}}, int64(16+sent)))
				sent++
			}
		}
		l.mu.Unlock()
		if rnd.Intn(4) == 0 {
			time.Sleep(time.Duration(rnd.Intn(1000)) * time.Microsecond)
		}
		if rnd.Intn(3) == 0 {
			replace()
		}
	}
	for done := false; !done; {
		select {
		case err := <-got:
			if err != nil {
				t.Fatal(err)
			}
			done = true
		case <-time.After(time.Duration(rnd.Intn(20)) * time.Millisecond):
			replace()
		}
	}
	ldpWait(t, "all of the neighbor's bindings arrived", func() bool { l.mu.Lock(); defer l.mu.Unlock(); return len(l.sessions[nbr].bindings) == in })
	l.mu.Lock()
	for i := range in {
		if v := l.sessions[nbr].bindings[prefix(i)]; v != uint32(16+i) {
			t.Fatalf("binding %d is %d", i, v)
		}
	}
	l.mu.Unlock()
	t.Logf("%d handovers, %d in the middle of a message that arrived, %d with unsent ones", handovers, partial, unsent)
	if partial == 0 || unsent == 0 {
		t.Error("no handover hit the middle of a message: the test proves nothing")
	}
}

// Pseudowires keep their labels and sessions: the other end notices nothing.
func TestLDPLiveUpgradePseudowire(t *testing.T) {
	t.Parallel()
	needLoopbacks(t, "127.0.33.1")
	bus := newLDPBus()
	aID, bID := netip.MustParseAddr("127.0.33.1"), netip.MustParseAddr("127.0.33.2")
	a := newLDPLiveRouter(t, bus, MPLSConfig{}, aID.String(), map[string]string{"pab": "10.0.1.1/24"})
	b := newLDPLiveRouter(t, bus, MPLSConfig{}, bID.String(), map[string]string{"pab": "10.0.1.2/24"})
	toB, toA := map[string]PWSpec{"x": pw128(bID, 100, 1500, pwCWAuto)}, map[string]PWSpec{"x": pw128(aID, 100, 1500, pwCWAuto)}
	a.l.SetPseudowires(toB)
	b.l.SetPseudowires(toA)
	state := func(r *ldpLiveRouter) PWState {
		for _, s := range r.l.PWStates() {
			return s
		}
		return PWState{}
	}
	ldpWait(t, "the pseudowire is up", func() bool { return state(a).Up && state(b).Up })
	was, mine, s := state(a), state(b), a.session(bID.String())
	a.l.mu.Lock()
	ver := a.l.pwVersion
	a.l.mu.Unlock()
	for range 3 {
		b.replace()
		b.l.SetPseudowires(toA)
	}
	time.Sleep(1500 * time.Millisecond) // hellos, and everything else that could end it
	if now := state(a); now != was || a.session(bID.String()) != s {
		t.Errorf("the other end saw it: %+v, was %+v", now, was)
	}
	if now := state(b); now.LocalLabel != mine.LocalLabel || now.RemoteLabel != mine.RemoteLabel || !now.Up {
		t.Errorf("after the takeover: %+v, was %+v", now, mine)
	}
	a.l.mu.Lock()
	if a.l.pwVersion != ver {
		t.Error("the other end's pseudowire changed for a moment")
	}
	a.l.mu.Unlock()
	// signalling goes on
	down := pw128(aID, 100, 1500, pwCWAuto)
	down.Status = pwStatusACRxFault
	b.l.SetPseudowires(map[string]PWSpec{"x": down})
	ldpWait(t, "the other end hears of a fault", func() bool { return state(a).RemoteStatus == pwStatusACRxFault })
	// nobody asks for it any more
	b.replace()
	ldpWait(t, "a pseudowire that nobody wants is withdrawn", func() bool { return !state(a).HasRemote })
}

// A protected session stays protected, the adjacencies and the synchronization stay, and a
// session that does not fit ends in an orderly way.
func TestLDPLiveUpgradeAdopt(t *testing.T) {
	t.Parallel()
	needLoopbacks(t, "127.0.34.1")
	bus := newLDPBus()
	const aID, bID = "127.0.34.1", "127.0.34.2"
	a := newLDPLiveRouter(t, bus, MPLSConfig{AcceptTargeted: true}, aID, map[string]string{"qab": "10.0.1.1/24"})
	b := newLDPLiveRouter(t, bus, MPLSConfig{HelloHoldtime: 5, TargetHoldtime: 5}, bID, map[string]string{"qab": "10.0.1.2/24"})
	a.route("ospf", bID+"/32", "10.0.1.2")
	b.route("ospf", aID+"/32", "10.0.1.1")
	b.l.setProtection(&ldpProtConf{})
	targeted := ldpAdjKey{"", ldpID{LSR: netip.MustParseAddr(aID)}}
	hasAdj := func() bool { b.l.mu.Lock(); defer b.l.mu.Unlock(); return b.l.adjs[targeted] != nil }
	ldpWait(t, "the targeted adjacency", func() bool { return hasAdj() && a.session(bID) != nil })
	// the link goes: only the protection keeps the session
	a.net.mu.Lock()
	delete(a.net.ifaces, "qab")
	a.net.mu.Unlock()
	lost := func() bool {
		b.l.mu.Lock()
		defer b.l.mu.Unlock()
		st := b.l.protSt[targeted.peer]
		return st != nil && !st.lostAt.IsZero()
	}
	ldpWait(t, "B protects the session", lost)
	s := a.session(bID)
	old := b.l
	h := b.replace()
	// its own hold time is short, so the last hellos asked for more
	a.l.mu.Lock()
	for k, adj := range a.l.adjs {
		if k.peer.LSR.String() == bID && adj.theirs != 5*time.Second && adj.theirs != ldpLastHold*time.Second {
			t.Errorf("hold time %s", adj.theirs)
		}
	}
	a.l.mu.Unlock()
	time.Sleep(time.Second)
	if !lost() || !hasAdj() || s == nil || a.session(bID) != s {
		t.Error("the protection did not go on")
	}
	if len(h.Protected) != 1 || h.Protected[0].Lost == 0 || old.handOverDone() != true {
		t.Errorf("handed over: %+v", h.Protected)
	}

	// another router ID: the neighbor is told
	h = liveLDPCopy(t, b.l.handOver())
	h.ID.LSR = netip.MustParseAddr("192.0.2.9")
	space := newLabelSpace()
	b.stop()
	b.start(h, space, nil)
	ldpWait(t, "the session ends", func() bool { return a.session(bID) != s })
}

// handOverDone is for the test: the old process leaves everything as it is.
func (l *LDP) handOverDone() bool {
	l.mu.Lock()
	n := len(l.local)
	l.mu.Unlock()
	l.recompute()
	l.SetPseudowires(nil)
	l.setProtection(nil)
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.handing && len(l.local) == n && len(l.sessions) > 0
}

// The labels of the previous process are pushed before LDP runs, and given up when it never
// does. Not parallel: the handover is one of the process.
func TestLDPLiveUpgradeBeforeLDP(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	peer, err := net.Dial("tcp4", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()
	c, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	me, nbr := ldpID{LSR: netip.MustParseAddr("192.0.2.1")}, ldpID{LSR: netip.MustParseAddr("192.0.2.2")}
	fec, gw := netip.MustParsePrefix("198.51.100.0/24"), netip.MustParseAddr("192.0.2.2")
	h := &liveLDP{ID: me, Transport: me.LSR, Kernel: true,
		Sessions: []liveLDPSession{{Peer: nbr, State: "operational", Hold: time.Hour, Keepalive: time.Hour, MaxPDU: ldpMaxPDU,
			Addrs: []netip.Addr{gw}, Bindings: map[netip.Prefix]uint32{fec: 777}, conn: c.(*net.TCPConn)}},
		Adjs: []liveLDPAdj{{Iface: "eth0", Peer: nbr, Source: gw, Transport: nbr.LSR, Hold: time.Hour}}}
	box := func() {
		liveLDPBox.Lock()
		liveLDPBox.h, liveLDPBox.rib = h, nil
		liveLDPBox.Unlock()
	}
	box()
	defer takeLiveLDP()
	fib := newFakeFIB()
	rib := newMainRIB(fib)
	rib.Set(&Route{Prefix: netip.MustParsePrefix("192.0.2.0/24"), Proto: "connected", Ifindex: 2})
	liveLDPLabels(&Config{}, rib) // LDP is not configured
	rib.Set(&Route{Prefix: fec, NextHop: gw, Ifindex: 2, Proto: "static", Distance: 1})
	if r, _ := fib.get(fec); len(r.Labels) != 0 {
		t.Errorf("labels %v without LDP", r.Labels)
	}
	liveLDPLabels(&Config{MPLS: &MPLSConfig{Interfaces: []string{"eth0"}}}, rib)
	rib.Relabel()
	if r, _ := fib.get(fec); !slices.Equal(r.Labels, []uint32{777}) {
		t.Errorf("labels %v before LDP runs, want 777", r.Labels)
	}
	dropLiveLDP()
	if r, _ := fib.get(fec); len(r.Labels) != 0 {
		t.Errorf("labels %v of sessions that ended", r.Labels)
	}
	_ = peer.SetReadDeadline(time.Now().Add(5 * time.Second))
	pdu, err := ldpReadPDU(peer)
	if err != nil {
		t.Fatal(err)
	}
	_, msgs, _ := ldpParsePDU(pdu)
	if code, _ := ldpParseStatus(&msgs[0]); code != ldpStatusFatal|ldpStatusShutdown {
		t.Errorf("the neighbor was told 0x%x", code)
	}
	if _, err := ldpReadPDU(peer); err == nil {
		t.Error("the connection is still open")
	}
}

// A version must know LDP's part, or the sessions are not handed over.
func TestLiveUpgradeParts(t *testing.T) {
	var out bytes.Buffer
	if err := runLiveCheck(strings.NewReader("hostname r\nrouter-id 192.0.2.1\n"), &out); err != nil {
		t.Fatal(err)
	}
	var p liveProbe
	if err := json.Unmarshal(out.Bytes(), &p); err != nil || !slices.Contains(p.Parts, livePartLDP) {
		t.Errorf("live-check says %s", out.String())
	}
	// what an older version prints and reads
	p = liveProbe{}
	if err := json.Unmarshal([]byte(`{"live":1,"version":"0.11.1"}`), &p); err != nil || len(p.Parts) != 0 || p.Live != liveFormat {
		t.Errorf("%+v", p)
	}
	// neighbors whose timers are too short are named
	l := &LDP{adjs: map[ldpAdjKey]*ldpAdj{}, sessions: map[ldpID]*ldpSession{}}
	for i, hold := range []time.Duration{3 * time.Second, 15 * time.Second} {
		id := ldpID{LSR: netip.AddrFrom4([4]byte{192, 0, 2, byte(i)})}
		l.adjs[ldpAdjKey{"eth0", id}] = &ldpAdj{key: ldpAdjKey{"eth0", id}, theirs: hold}
		l.sessions[id] = &ldpSession{state: "operational", hold: 3 * time.Minute}
	}
	if r := l.liveRisks(); len(r) != 1 || !strings.Contains(r[0], "192.0.2.0") {
		t.Errorf("risks: %q", r)
	}
	if (*LDP)(nil).liveRisks() != nil {
		t.Error("risks without LDP")
	}
}
