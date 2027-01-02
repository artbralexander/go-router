package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

// TestLiveBGPSession hands an established session to a second speaker, as an upgrade does.
// The neighbor must keep its session and its routes; what the new speaker does not
// announce any more goes, and routes that changed meanwhile arrive.
func TestLiveBGPSession(t *testing.T) {
	defer func(d time.Duration) { liveQuiet = d }(liveQuiet)
	liveQuiet = 500 * time.Millisecond
	pa, pb := freePort(t, "127.0.0.1"), freePort(t, "127.0.0.2")
	conf := func(nets ...string) *BGPConfig {
		return &BGPConfig{ASN: 65001, Listen: "127.0.0.1:" + strconv.Itoa(pa), HoldTime: 9, ConnectRetry: 1, Networks: nets,
			Neighbors: []NeighborConfig{{Address: "127.0.0.2", RemoteAS: 65002, Port: pb, LocalAddress: "127.0.0.1", NextHopIPv6: "2001:db8::a"}}}
	}
	speaker := func(c *BGPConfig, id string, m *MainRIB) (*BGP, context.CancelFunc) {
		b, err := newBGP(c, ip(id), m)
		if err != nil {
			t.Fatal(err)
		}
		b.log = discardLogger()
		ctx, cancel := context.WithCancel(context.Background())
		go b.Run(ctx)
		return b, cancel
	}
	ribB := loopRIB()
	b, stopB := speaker(&BGPConfig{ASN: 65002, Listen: "127.0.0.2:" + strconv.Itoa(pb), HoldTime: 9, ConnectRetry: 1,
		Networks:  []string{"10.20.0.0/16", "2001:db8:20::/48"},
		Neighbors: []NeighborConfig{{Address: "127.0.0.1", RemoteAS: 65001, Passive: true, NextHopIPv6: "2001:db8::b"}}}, "2.2.2.2", ribB)
	defer stopB()
	old, stopOld := speaker(conf("10.10.0.0/16", "10.11.0.0/16"), "1.1.1.1", loopRIB())
	waitFor(t, 10*time.Second, "routes of the first speaker", func() bool {
		return selected(ribB, "10.10.0.0/16") != nil && selected(ribB, "10.11.0.0/16") != nil && selected(old.mrib, "10.20.0.0/16") != nil
	})
	peer := b.peerAt(ip("127.0.0.1"))
	peer.mu.Lock()
	est := peer.est
	peer.mu.Unlock()
	lost := false
	watch := func() {
		peer.mu.Lock()
		same := peer.est == est
		peer.mu.Unlock()
		lost = lost || !same || selected(ribB, "10.10.0.0/16") == nil
	}

	for round := range 2 { // the second speaker hands over as well
		l := old.handOver()
		if len(l) != 1 || len(l[0].Out) == 0 {
			t.Fatalf("round %d: %d sessions handed over", round, len(l))
		}
		old.lis.close("")
		j, err := json.Marshal(l) // what survives the file, and the connection
		conn := l[0].conn
		var got []liveSession
		if err != nil || json.Unmarshal(j, &got) != nil {
			t.Fatal(err)
		}
		got[0].conn = conn
		setLiveBGP(got)
		nets := []string{"10.10.0.0/16", "10.12.0.0/16"}
		rib := loopRIB()
		next, stop := speaker(conf(nets...), "1.1.1.1", rib)
		defer stop()
		waitFor(t, 10*time.Second, "the new speaker's routes", func() bool {
			watch()
			return selected(ribB, "10.12.0.0/16") != nil && selected(ribB, "10.11.0.0/16") == nil &&
				selected(rib, "10.20.0.0/16") != nil
		})
		// longer than the hold time would be too long for a test: keepalives are every 3 s
		for end := time.Now().Add(time.Second); time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
			watch()
		}
		if lost {
			t.Fatalf("round %d: the neighbor lost the session or a route", round)
		}
		old = next
	}
	defer stopOld()
	liveBGP.Store(nil)
}

// A version that negotiates another session must not take the old one over.
func TestLiveBGPOtherOpen(t *testing.T) {
	open := func(f func(*bgpOpenMsg)) []byte {
		o := &bgpOpenMsg{ASN: 65001, HoldTime: 90, RouterID: ip("1.1.1.1"), Families: []afiSafi{famIPv4}, GRTime: 120}
		f(o)
		return encodeOpen(o)
	}
	base := open(func(*bgpOpenMsg) {})
	if !sameOpen(base, open(func(o *bgpOpenMsg) { o.GRRestarted, o.GRFams = true, map[afiSafi]bool{famIPv4: true} })) {
		t.Error("the restart bits make a difference")
	}
	// long-lived graceful restart: a router without kernel routes has not kept forwarding
	llgr := func(fwd bool, stale uint32) []byte {
		return open(func(o *bgpOpenMsg) {
			o.GRFams = map[afiSafi]bool{famIPv4: fwd}
			o.LLGR = map[afiSafi]llgrFam{famIPv4: {Fwd: fwd, Time: stale}}
		})
	}
	if !sameOpen(llgr(true, 3600), llgr(false, 3600)) {
		t.Error("the forwarding bit of long-lived graceful restart makes a difference")
	}
	if sameOpen(llgr(true, 3600), llgr(true, 60)) || sameOpen(llgr(true, 3600), base) {
		t.Error("another stale time makes no difference")
	}
	for name, f := range map[string]func(*bgpOpenMsg){
		"family":    func(o *bgpOpenMsg) { o.Families = append(o.Families, famIPv6) },
		"hold time": func(o *bgpOpenMsg) { o.HoldTime = 30 },
		"add-path":  func(o *bgpOpenMsg) { o.AddPath = map[afiSafi]uint8{famIPv4: 3} },
	} {
		if sameOpen(base, open(f)) {
			t.Errorf("another %s makes no difference", name)
		}
	}
	if sameOpen(base, nil) || sameOpen(nil, nil) {
		t.Error("no OPEN is the same as another")
	}
}

// The new process's BFD session goes on: same discriminators, up from the first packet,
// and down again when the neighbor stays silent.
func TestLiveBFD(t *testing.T) {
	mk := func() *BFD {
		b := newBFD(&BFDConfig{})
		b.log = discardLogger()
		b.dial = func(netip.Addr, netip.Addr, string, bool) (bfdSender, error) { return nil, errors.New("no socket") }
		return b
	}
	old := mk()
	k := bfdKey{peer: ip("192.0.2.2"), iface: "eth0"}
	old.mu.Lock()
	s := old.newSession(k, 3, 300000, 300000, false, false)
	s.state, s.remoteDisc, s.remoteMult, s.remoteMinRx, s.remoteDesiredTx, s.advTx = bfdUp, 77, 3, 300000, 300000, 300000
	my := s.myDisc
	old.mu.Unlock()
	h := old.handOver()
	j, _ := json.Marshal(h)
	h = nil
	if err := json.Unmarshal(j, &h); err != nil || len(h) != 1 {
		t.Fatalf("%v: %d sessions", err, len(h))
	}
	setLiveBFD(h)
	next := mk()
	next.mu.Lock()
	n := next.newSession(k, 3, 300000, 300000, false, false)
	other := next.newSession(bfdKey{peer: ip("192.0.2.3"), iface: "eth0"}, 3, 300000, 300000, false, false)
	next.mu.Unlock()
	if n.state != bfdUp || n.myDisc != my || n.remoteDisc != 77 || next.byDisc[my] != n {
		t.Fatalf("not resumed: state %d, discriminators %d/%d", n.state, n.myDisc, n.remoteDisc)
	}
	if other.state != bfdDown || other.myDisc == my {
		t.Fatal("a session that was not handed over is up")
	}
	now := time.Now()
	next.tick(now.Add(time.Second))
	if n.state != bfdUp {
		t.Fatal("down before the neighbor had a chance to be heard")
	}
	next.tick(now.Add(10 * time.Second))
	if n.state != bfdDown {
		t.Fatal("a silent neighbor stays up")
	}
}

func TestLiveWatch(t *testing.T) {
	bad := errors.New("evpn: failed")
	run := func(results ...error) error {
		i := 0
		return liveWatch(context.Background(), func() error {
			e := results[min(i, len(results)-1)]
			i++
			return e
		}, 30*time.Millisecond, time.Millisecond, 3)
	}
	if err := run(bad, bad, nil, bad, nil); err != nil {
		t.Errorf("healthy in the end: %v", err)
	}
	if err := run(bad); !errors.Is(err, bad) {
		t.Errorf("never healthy: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := liveWatch(ctx, func() error { return nil }, time.Minute, time.Minute, 3); err == nil {
		t.Error("a router that stops accepts the version")
	}
}

// The installed program is replaced only when the new one is accepted, and is kept.
func TestLiveAccept(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "bgprouter")
	write := func(p, s string) {
		if err := os.WriteFile(p, []byte(s), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	read := func(p string) string { b, _ := os.ReadFile(p); return string(b) }
	write(target, "old")
	write(filepath.Join(dir, "new"), "new")
	if err := copyProgram(filepath.Join(dir, "new"), target+".next"); err != nil {
		t.Fatal(err)
	}
	if read(target) != "old" {
		t.Fatal("replaced before it was accepted")
	}
	if err := acceptLive(target+".next", target); err != nil {
		t.Fatal(err)
	}
	if read(target) != "new" || read(target+".prev") != "old" {
		t.Fatalf("now %q, before %q", read(target), read(target+".prev"))
	}
	if err := acceptLive(target, target); err != nil || read(target) != "new" {
		t.Fatal("accepting the same program changed it")
	}
}

func TestLiveCheck(t *testing.T) {
	var out bytes.Buffer
	if err := runLiveCheck(strings.NewReader("hostname r1\nrouter-id 1.1.1.1\n"), &out); err != nil {
		t.Fatal(err)
	}
	var p liveProbe
	if err := json.Unmarshal(out.Bytes(), &p); err != nil || p.Live != liveFormat || p.Version != version {
		t.Fatalf("%v: %+v", err, p)
	}
	if err := runLiveCheck(strings.NewReader("no such command\n"), &out); err == nil {
		t.Error("a configuration that does not load is accepted")
	}
}

// Features that end with the process are named before the command begins.
func TestLiveLosses(t *testing.T) {
	for _, x := range []struct{ name, conf, want string }{
		{"nat64", nat64Base + "nat64 prefix stateful 64:ff9b::/96\nnat64 v6v4 static 2001:db8:1::80 203.0.113.80\n", "NAT64"},
		{"464xlat", "interface Tunnel1\n tunnel source eth0\n tunnel mode nat64 clat\n", "464XLAT"},
		{"ds-lite", "interface Tunnel1\n tunnel source eth0\n tunnel destination 2001:db8::1\n tunnel mode ds-lite\n", "DS-Lite"},
		{"pppoe with lists", pppAAAText, "PPPoE server with AAA"},
		{"pppoe without", "ip local pool S 10.8.0.10 10.8.0.12\npppoe server eth1 10.8.0.1 pool S\n", ""},
		{"distance vector protocols", "interface eth0\n ip address 192.0.2.1 255.255.255.0\n babel enable\nrouter rip\n network 192.0.2.0\n" +
			"router eigrp 1\n network 192.0.2.0\nrouter babel\n redistribute connected\n", ""},
		{"protocols in a vrf", "vrf definition red\ninterface eth0\n vrf forwarding red\n ip address 192.0.2.1 255.255.255.0\n ip ospf 2 area 0\n" +
			"router ospf 2 vrf red\nrouter rip\n address-family ipv4 vrf red\n  network 192.0.2.0\n", ""},
	} {
		c := pppAAAParse(t, x.conf)
		r := &Router{cfg: c}
		got := strings.Join(r.liveLosses(), "\n")
		if x.want == "" && got != "" || !strings.Contains(got, x.want) {
			t.Errorf("%s: %q, want %q", x.name, got, x.want)
		}
	}
}

func liveTestRouter(comps map[string]string) (*Router, context.CancelFunc) {
	r := &Router{super: newSupervisor(false)}
	for n, st := range comps {
		r.super.set(n, st, errors.New("no such device"))
	}
	ctx, cancel := context.WithCancel(context.Background())
	r.ctx = ctx
	return r, cancel
}

// What did not work before the takeover does not count against the new version.
func TestLiveHealthJudgesNewFailuresOnly(t *testing.T) {
	old, stop := liveTestRouter(map[string]string{"wan": compFailed, "ddns": compRetrying, "ntp": compRunning})
	defer stop()
	before := old.super.troubled()
	if !slices.Equal(before, []string{"ddns", "ntp", "wan"}) { // ntp has just been started once more
		t.Fatalf("before: %v", before)
	}
	old.super.comps["ntp"].Since = time.Now().Add(-time.Hour)
	if slices.Contains(old.super.troubled(), "ntp") {
		t.Error("a component that has recovered counts as one in trouble")
	}
	r, stop2 := liveTestRouter(map[string]string{"wan": compFailed, "ddns": compRetrying})
	defer stop2()
	if err := r.healthSince(before); err != nil {
		t.Errorf("goes back for an old failure: %v", err)
	}
	if r.liveHealth() == nil {
		t.Error("a kernel patch is not told of the failures")
	}
	r.super.set("evpn", compFailed, errors.New("new"))
	if err := r.healthSince(before); err == nil || !strings.Contains(err.Error(), "evpn") || strings.Contains(err.Error(), "wan") {
		t.Errorf("new failure: %v", err)
	}
}

func TestLiveLossesOfParts(t *testing.T) {
	c := mustIOS(t, "router-id 192.0.2.1\nvrf definition red\ninterface eth0\n ip address 192.0.2.1 255.255.255.0\n mpls ip\ninterface eth1\n vrf forwarding red\n"+
		" ip address 198.51.100.1 255.255.255.0\n ip ospf 2 area 0\nrouter ospf 2 vrf red\n router-id 198.51.100.1\nrouter rip\n network 192.0.2.0\n")
	got := strings.Join(partLosses(c, nil), "\n")
	for _, want := range []string{"LDP:", "RIP, EIGRP or Babel:", "OSPF or IS-IS in a VRF:"} {
		if !strings.Contains(got, want) {
			t.Errorf("no warning about %q in\n%s", want, got)
		}
	}
	if got := partLosses(c, liveParts); len(got) > 0 {
		t.Errorf("this version understands itself: %q", got)
	}
}
