package main

import (
	"context"
	"net/netip"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeCTKernel is a conntrack table for the engine tests.
type fakeCTKernel struct {
	mu      sync.Mutex
	table   map[ctsKey]ctsEntry
	created int
	updated []ctsEntry
}

func newFakeCTKernel(es ...ctsEntry) *fakeCTKernel {
	k := &fakeCTKernel{table: map[ctsKey]ctsEntry{}}
	for _, e := range es {
		k.table[e.key()] = e
	}
	return k
}

func (k *fakeCTKernel) dump() ([]ctsEntry, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	var out []ctsEntry
	for _, e := range k.table {
		out = append(out, e)
	}
	return out, nil
}

func (k *fakeCTKernel) create(e *ctsEntry, mask, minTO uint32) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	if _, ok := k.table[e.key()]; ok {
		return errCTSExists
	}
	x := *e
	x.Mark &= mask
	x.Timeout = max(x.Timeout, minTO)
	k.table[e.key()] = x
	k.created++
	return nil
}

func (k *fakeCTKernel) update(e *ctsEntry, mask, timeout uint32) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	x, ok := k.table[e.key()]
	if !ok {
		return errCTSExists
	}
	x.Timeout = timeout
	x.Mark = x.Mark&^mask | e.Mark&mask
	k.table[e.key()] = x
	k.updated = append(k.updated, x)
	return nil
}

func (k *fakeCTKernel) has(e ctsEntry) bool {
	k.mu.Lock()
	defer k.mu.Unlock()
	_, ok := k.table[e.key()]
	return ok
}

// ctsPair is two engines over a lossy in-memory link. Messages queue and are
// delivered by pump, so that no engine calls the other while holding its lock.
type ctsPair struct {
	t      *testing.T
	a, b   *ctSync
	ka, kb *fakeCTKernel
	mu     sync.Mutex
	queue  []ctsPacket
	drop   func(from string, b []byte) bool
	master map[string]bool
}

type ctsPacket struct {
	to   string
	data []byte
}

func ctsTestSettings() ctsSettings {
	return newCTSSettings(&CTSyncConfig{Interface: "eth3", Key: "pair-secret-1", Group: "LAN"})
}

func newCTSPair(t *testing.T, ka, kb *fakeCTKernel) *ctsPair {
	p := &ctsPair{t: t, ka: ka, kb: kb, master: map[string]bool{}}
	mk := func(name, other string, k *fakeCTKernel) *ctSync {
		s := newCTSync(ctsTestSettings(), k, func(b []byte) error {
			p.mu.Lock()
			defer p.mu.Unlock()
			if p.drop != nil && p.drop(name, b) {
				return nil
			}
			p.queue = append(p.queue, ctsPacket{to: other, data: append([]byte(nil), b...)})
			return nil
		}, func() bool {
			p.mu.Lock()
			defer p.mu.Unlock()
			return p.master[name]
		})
		s.pace = func(int) {}
		s.logf = func(string, ...any) {}
		return s
	}
	p.a, p.b = mk("a", "b", ka), mk("b", "a", kb)
	return p
}

func (p *ctsPair) setMaster(name string, v bool) {
	p.mu.Lock()
	p.master[name] = v
	p.mu.Unlock()
}

// settle delivers messages until nothing is in flight.
func (p *ctsPair) settle() {
	for range 1000 {
		p.a.bulkWG.Wait()
		p.b.bulkWG.Wait()
		p.mu.Lock()
		q := p.queue
		p.queue = nil
		p.mu.Unlock()
		if len(q) == 0 {
			return
		}
		for _, m := range q {
			if m.to == "a" {
				p.a.input(m.data, "b")
			} else {
				p.b.input(m.data, "a")
			}
		}
	}
	p.t.Fatal("the engines never settled")
}

func ctsConn4(i int) ctsEntry {
	e := ctsTestEntry4()
	e.Orig.SPort = uint16(30000 + i)
	e.Reply.DPort = uint16(60000 + i)
	return e
}

func (s *ctSync) cacheHas(e ctsEntry) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, ok := s.cache[e.key()]
	return ok
}

func (s *ctSync) cacheLen() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.cache)
}

func TestCTSyncReplicatesEvents(t *testing.T) {
	e1, e2 := ctsConn4(1), ctsConn4(2)
	p := newCTSPair(t, newFakeCTKernel(e1, e2), newFakeCTKernel())
	p.a.event(e1, false)
	p.a.event(e2, false)
	p.a.flush()
	p.settle()
	// the first message from a new peer also asks for its whole table
	if !p.b.cacheHas(e1) || !p.b.cacheHas(e2) || !p.b.status().Synced {
		t.Fatalf("cache %d, status %+v", p.b.cacheLen(), p.b.status())
	}
	p.a.event(e1, true)
	p.a.flush()
	p.settle()
	if p.b.cacheHas(e1) || !p.b.cacheHas(e2) {
		t.Fatal("destroy not applied")
	}
	st := p.b.status().Stats
	if st.RxDestroys != 1 || st.LostMessages != 0 || st.BulksReceived != 1 {
		t.Fatalf("stats %+v", st)
	}
}

func TestCTSyncLossLeadsToBulk(t *testing.T) {
	es := []ctsEntry{ctsConn4(1), ctsConn4(2), ctsConn4(3)}
	ka := newFakeCTKernel(es...)
	p := newCTSPair(t, ka, newFakeCTKernel())
	p.a.tick() // hello: b learns a, asks for the table
	p.settle()
	if !p.b.status().Synced || p.b.cacheLen() != 3 {
		t.Fatalf("initial bulk: %d", p.b.cacheLen())
	}
	// a connection b never hears of, and one a no longer has: lost messages
	extra := ctsConn4(9)
	ka.mu.Lock()
	ka.table[extra.key()] = extra
	delete(ka.table, es[0].key())
	ka.mu.Unlock()
	p.drop = func(from string, b []byte) bool { return from == "a" && b[5] == ctsUpdate }
	p.a.event(extra, false)
	p.a.flush()
	p.drop = func(from string, b []byte) bool { return from == "a" && b[5] == ctsDestroy }
	p.a.event(es[0], true)
	p.a.flush()
	p.drop = nil
	p.settle()
	if p.b.cacheHas(extra) {
		t.Fatal("lost update arrived")
	}
	// the next hello names a sequence number b never got
	p.a.tick()
	p.settle()
	if !p.b.cacheHas(extra) || p.b.cacheHas(es[0]) || p.b.cacheLen() != 3 {
		t.Fatalf("after the loss: %d entries, has extra %v, has destroyed %v", p.b.cacheLen(), p.b.cacheHas(extra), p.b.cacheHas(es[0]))
	}
	if st := p.b.status().Stats; st.LostMessages != 2 || st.BulksReceived != 2 || st.BulkRequests != 2 {
		t.Fatalf("stats %+v", st)
	}
	// a gap in the middle: the message after it shows it
	n := 0
	p.drop = func(from string, b []byte) bool {
		if from != "a" || b[5] != ctsUpdate {
			return false
		}
		n++
		return n%2 == 0
	}
	for i := 10; i < 14; i++ {
		p.a.event(ctsConn4(i), false)
		p.a.flush()
	}
	p.drop = nil
	p.settle()
	if st := p.b.status().Stats; st.LostMessages < 3 || st.BulksReceived < 3 {
		t.Fatalf("gap not seen: %+v", st)
	}
}

func TestCTSyncAuthReplayAndClock(t *testing.T) {
	e := ctsConn4(1)
	p := newCTSPair(t, newFakeCTKernel(e), newFakeCTKernel())
	var captured []byte
	p.drop = func(from string, b []byte) bool {
		if from == "a" && b[5] == ctsUpdate && captured == nil {
			captured = append([]byte(nil), b...)
		}
		return false
	}
	p.a.event(e, false)
	p.a.flush()
	p.settle()
	p.b.input(captured, "a") // a replay
	if st := p.b.status().Stats; st.RxDuplicates != 1 {
		t.Fatalf("replay: %+v", st)
	}
	// another key
	o := newCTSync(newCTSSettings(&CTSyncConfig{Interface: "eth3", Key: "wrong-secret"}), newFakeCTKernel(), func(b []byte) error {
		p.b.input(b, "x")
		return nil
	}, nil)
	o.mu.Lock()
	o.emitLocked(ctsHello, 0, 0, nil)
	o.mu.Unlock()
	if st := p.b.status().Stats; st.RxAuthFailures != 1 {
		t.Fatalf("auth: %+v", st)
	}
	// a clock outside the window
	p.a.now = func() time.Time { return time.Now().Add(-time.Hour) }
	p.a.tick()
	p.settle()
	if st := p.b.status().Stats; st.RxStale == 0 {
		t.Fatalf("stale: %+v", st)
	}
}

func TestCTSyncPeerRestart(t *testing.T) {
	e := ctsConn4(1)
	ka := newFakeCTKernel(e)
	p := newCTSPair(t, ka, newFakeCTKernel())
	p.a.tick()
	p.settle()
	// a new engine on the same kernel: a new node
	a2 := newCTSync(ctsTestSettings(), ka, p.a.send, p.a.master)
	a2.pace, a2.logf = func(int) {}, func(string, ...any) {}
	p.a = a2
	a2.tick()
	p.settle()
	st := p.b.status()
	if st.Stats.PeerRestarts != 1 || st.Stats.BulksReceived != 2 || !st.Synced || st.PeerNode != a2.status().Node {
		t.Fatalf("status %+v", st)
	}
}

func TestCTSyncCommitOnMaster(t *testing.T) {
	es := []ctsEntry{ctsConn4(1), ctsConn4(2), ctsConn4(3)}
	old := es[2]
	old.Timeout = 5
	kb := newFakeCTKernel(old) // b forwarded this one itself before
	p := newCTSPair(t, newFakeCTKernel(es...), kb)
	p.a.tick()
	p.settle()
	// another sync group: nothing happens
	p.b.transition("WAN", true)
	if kb.created != 0 {
		t.Fatal("committed for another sync group")
	}
	p.setMaster("b", true)
	p.b.transition("LAN", true)
	lc := p.b.status().LastCommit
	if lc == nil || lc.Entries != 3 || lc.Created != 2 || lc.Updated != 1 || lc.Failed != 0 {
		t.Fatalf("commit %+v", lc)
	}
	for _, e := range es {
		if !kb.has(e) {
			t.Fatalf("not committed: %+v", e)
		}
	}
	if u := kb.updated[0]; u.Timeout != es[2].Timeout {
		t.Fatalf("existing entry: timeout %d", u.Timeout)
	}
	// a second group of the sync group taking over commits nothing more
	p.b.transition("LAN", true)
	if p.b.status().Stats.Commits != 1 {
		t.Fatal("committed twice")
	}
	// still master through another group: no purge
	p.b.transition("LAN", false)
	if n := len(kb.updated); n != 1 {
		t.Fatalf("purged while still master: %d", n)
	}
	// the last group gives up: the kernel's entries get the purge timeout
	p.setMaster("b", false)
	p.b.transition("LAN", false)
	p.b.bulkWG.Wait()
	kb.mu.Lock()
	for _, e := range kb.table {
		if e.Timeout > ctsDefaultPurge {
			t.Errorf("not purged: %+v", e)
		}
	}
	kb.mu.Unlock()
	// and the next takeover commits again
	p.setMaster("b", true)
	p.b.transition("LAN", true)
	if p.b.status().Stats.Commits != 2 {
		t.Fatal("no second commit")
	}
}

func TestCTSyncFilters(t *testing.T) {
	s := newCTSync(ctsTestSettings(), newFakeCTKernel(), func([]byte) error { return nil }, nil)
	s.cfg.ignore = []netip.Prefix{netip.MustParsePrefix("10.9.0.0/16")}
	router := netip.MustParseAddr("203.0.113.1")
	s.local = func(a netip.Addr) bool { return a == router }
	fwd := ctsConn4(1)
	if !s.want(&fwd) {
		t.Fatal("forwarded NAT connection not synchronised")
	}
	own := fwd
	own.Orig.Src = router
	toRouter := fwd
	toRouter.Orig.Dst, toRouter.Status = router, ipsConfirmed
	portForward := toRouter
	portForward.Status |= ipsDstNAT
	sync := fwd
	sync.Proto, sync.Orig.DPort = 17, ctsDefaultPort
	ignored := fwd
	ignored.Orig.Src = netip.MustParseAddr("10.9.1.1")
	loop := fwd
	loop.Orig.Dst = netip.MustParseAddr("127.0.0.1")
	for name, e := range map[string]ctsEntry{"router's own": own, "to the router": toRouter, "sync traffic": sync, "ignored": ignored, "loopback": loop} {
		if s.want(&e) {
			t.Errorf("%s synchronised", name)
		}
	}
	if !s.want(&portForward) {
		t.Fatal("port forward to the router's address not synchronised")
	}
	s.event(own, false)
	if s.status().Stats.Ignored != 1 {
		t.Fatal("ignored event not counted")
	}
}

func TestCTSyncSplitBrain(t *testing.T) {
	p := newCTSPair(t, newFakeCTKernel(), newFakeCTKernel())
	p.setMaster("a", true)
	p.setMaster("b", true)
	p.a.tick()
	p.settle()
	if p.b.status().SplitBrain {
		t.Fatal("a takeover's overlap is a split brain")
	}
	later := time.Now().Add(2500 * time.Millisecond)
	p.b.now = func() time.Time { return later }
	p.a.tick()
	p.settle()
	st := p.b.status()
	if !st.SplitBrain || st.Stats.SplitBrains != 1 || !st.PeerMaster {
		t.Fatalf("status %+v", st)
	}
	p.setMaster("a", false)
	p.a.tick()
	p.settle()
	if p.b.status().SplitBrain {
		t.Fatal("split brain not over")
	}
}

func TestCTSyncPeerDownAndPeriodicBulk(t *testing.T) {
	e := ctsConn4(1)
	p := newCTSPair(t, newFakeCTKernel(e), newFakeCTKernel())
	p.a.tick()
	p.settle()
	base := time.Now()
	p.b.now = func() time.Time { return base.Add(10 * time.Second) }
	p.b.tick()
	if st := p.b.status(); st.Peer != "down" {
		t.Fatalf("peer %s", st.Peer)
	}
	// the resync interval elapsed: a sends its table on its own
	p.a.now = func() time.Time { return base.Add(2 * ctsDefaultResync * time.Second) }
	p.b.now = p.a.now
	sent := p.a.status().Stats.BulksSent
	p.a.tick()
	p.settle()
	if p.a.status().Stats.BulksSent != sent+1 {
		t.Fatal("no periodic bulk")
	}
	if st := p.b.status(); st.Peer != "up" {
		t.Fatalf("peer %s", st.Peer)
	}
	p.a.overflow()
	p.settle()
	if st := p.a.status().Stats; st.EventOverflows != 1 || st.BulksSent != sent+2 {
		t.Fatalf("overflow: %+v", st)
	}
	p.b.clear(false)
	if p.b.cacheLen() != 0 {
		t.Fatal("cache not cleared")
	}
	p.settle()
	if p.b.cacheLen() != 1 {
		t.Fatal("no bulk after clear")
	}
	p.b.clear(true)
	if (p.b.status().Stats != CTSyncStats{}) {
		t.Fatal("statistics not cleared")
	}
	p.a.close()
	p.b.close()
	if p.b.cacheLen() != 0 {
		t.Fatal("close kept the cache")
	}
}

func TestCTSyncRunStops(t *testing.T) {
	s := newCTSync(ctsTestSettings(), newFakeCTKernel(), func([]byte) error { return nil }, nil)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { s.run(ctx); close(done) }()
	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("run did not stop")
	}
}

const haBase = `router-id 192.0.2.1
interface eth0
 ip address 192.0.2.1/24
interface eth3
 ip address 10.255.0.1/30
!
`

func TestRedundancyIOS(t *testing.T) {
	text := haBase + `interface eth0
 vrrp delay minimum 5 reload 60
 vrrp 1 address-family ipv4
  address 192.0.2.254
  sync-group LAN
redundancy
 conntrack sync interface eth3 peer 10.255.0.2
 conntrack sync group LAN
 conntrack sync key s3cret-key
 conntrack sync port 3800
 conntrack sync resync-interval 60
 conntrack sync purge-timeout 30
 conntrack sync mark-mask 0x00ffffff
 conntrack sync ignore 10.9.0.0/16
 conntrack sync ignore 2001:db8::/32
`
	c, err := parseIOS(text)
	if err != nil {
		t.Fatal(err)
	}
	mask := uint32(0x00ffffff)
	want := &HAConfig{
		ConntrackSync: &CTSyncConfig{Interface: "eth3", Peer: "10.255.0.2", Group: "LAN", Key: "s3cret-key", Port: 3800,
			ResyncInterval: 60, PurgeTimeout: 30, MarkMask: &mask, Ignore: []string{"10.9.0.0/16", "2001:db8::/32"}},
		VRRPDelays: []VRRPDelay{{Interface: "eth0", Minimum: 5, Reload: 60}},
	}
	if !reflect.DeepEqual(c.Redundancy, want) {
		t.Fatalf("got %+v %+v", c.Redundancy, c.Redundancy.ConntrackSync)
	}
	out := renderIOS(c)
	got, err := parseIOS(out)
	if err != nil || !reflect.DeepEqual(got, c) {
		t.Fatalf("round trip: %v\n%s", err, out)
	}
	wantLines(t, out, " vrrp delay minimum 5 reload 60", "redundancy", " conntrack sync interface eth3 peer 10.255.0.2",
		" conntrack sync mark-mask 0x00ffffff", " conntrack sync ignore 2001:db8::/32")
	// defaults are not written; reload only
	c, err = parseIOS(haBase + "interface eth0\n vrrp delay reload 30\n vrrp 1 address-family ipv4\n  address 192.0.2.254\nredundancy\n conntrack sync interface eth3\n conntrack sync key abcdefgh\n conntrack sync port 3780\n")
	if err != nil {
		t.Fatal(err)
	}
	out = renderIOS(c)
	if strings.Contains(out, "port") || !strings.Contains(out, " vrrp delay reload 30") {
		t.Fatal(out)
	}
	if got, err := parseIOS(out); err != nil || !reflect.DeepEqual(got, c) {
		t.Fatalf("round trip: %v\n%s", err, out)
	}
	// the key is a secret
	red := redactIOS(renderIOS(c))
	if strings.Contains(red, "abcdefgh") || !strings.Contains(red, "conntrack sync key") {
		t.Fatal(red)
	}
	if rc := redactedConfig(c); rc.Redundancy.ConntrackSync.Key == "abcdefgh" {
		t.Fatal("key in the redacted model")
	}
}

func TestRedundancyValidation(t *testing.T) {
	vrrp := "interface eth0\n vrrp 1 address-family ipv4\n  address 192.0.2.254\n  sync-group LAN\n"
	bad := map[string]string{
		"no vrrp":        "redundancy\n conntrack sync interface eth3\n conntrack sync key abcdefgh\n",
		"no key":         vrrp + "redundancy\n conntrack sync interface eth3\n",
		"short key":      vrrp + "redundancy\n conntrack sync interface eth3\n conntrack sync key abc\n",
		"unknown iface":  vrrp + "redundancy\n conntrack sync interface eth7\n conntrack sync key abcdefgh\n",
		"unknown group":  vrrp + "redundancy\n conntrack sync interface eth3\n conntrack sync key abcdefgh\n conntrack sync group WAN\n",
		"no interface":   vrrp + "redundancy\n conntrack sync key abcdefgh\n",
		"bad mark mask":  vrrp + "redundancy\n conntrack sync interface eth3\n conntrack sync key abcdefgh\n conntrack sync mark-mask zz\n",
		"delay no iface": "interface eth9\n vrrp delay reload 10\n",
	}
	for name, text := range bad {
		if _, err := parseIOS(haBase + text); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := parseIOS(haBase + vrrp + "redundancy\n conntrack sync interface eth3 peer 2001:db8::2\n conntrack sync key abcdefgh\n conntrack sync group LAN\n"); err != nil {
		t.Fatal(err)
	}
	// a firewall rule accepts the sync messages on the link; the link stays in the kernel on VPP
	c, _ := parseIOS(haBase + vrrp + "redundancy\n conntrack sync interface eth3\n conntrack sync key abcdefgh\n")
	if rules := strings.Join(controlPlaneRules(c), "\n"); !strings.Contains(rules, `iifname { "eth3" } udp dport 3780`) {
		t.Fatal(rules)
	}
	c, err := parseIOS(haBase + vrrp + "redundancy\n conntrack sync interface eth3\n conntrack sync key abcdefgh\ndataplane vpp\n port eth3 af-packet v3\n port eth0 af-packet v0\n")
	if err != nil {
		t.Fatal(err)
	}
	if why := vppPortModes(c)["eth3"]; why != "conntrack sync" {
		t.Fatalf("vpp mode %q", why)
	}
}
