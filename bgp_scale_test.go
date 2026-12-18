package main

import (
	"encoding/binary"
	"fmt"
	"math/rand"
	"net/netip"
	"os"
	"runtime"
	"runtime/pprof"
	"strconv"
	"testing"
	"time"
)

// Internet-scale tests. BGP_SCALE_N sets the IPv4 route count (default 20000,
// a full table is about 1000000); IPv6 gets a fifth of it.
//
//	BGP_SCALE_N=1000000 go test -count=1 -run TestBGPFullTable -v -timeout 30m .

func scaleN() int {
	if v, err := strconv.Atoi(os.Getenv("BGP_SCALE_N")); err == nil && v > 0 {
		return v
	}
	return 20000
}

type scaleFeed struct {
	updates []*bgpUpdateMsg
	routes  int
}

// genFeed builds UPDATE messages like a transit provider's: many prefixes share
// attributes, AS paths are 2-6 hops, prefix lengths follow the Internet's mix.
func genFeed(n, n6 int, peerAS uint32, nh4, nh6 netip.Addr, seed int64) *scaleFeed {
	r := rand.New(rand.NewSource(seed))
	f := &scaleFeed{}
	nattr := max(1, n/8) // roughly 1 distinct attribute set per 8 prefixes
	attrs := make([]*pathAttrs, nattr)
	for i := range attrs {
		path := []uint32{peerAS}
		for h := r.Intn(5) + 1; h > 0; h-- {
			path = append(path, 1000+uint32(r.Intn(60000)))
		}
		a := &pathAttrs{Origin: originIGP, NextHop: nh4, ASPath: []asSegment{{asSequence, path}}}
		if r.Intn(3) == 0 {
			a.Communities = []uint32{uint32(path[len(path)-1])<<16 | uint32(r.Intn(1000))}
		}
		attrs[i] = a
	}
	seen := map[netip.Prefix]bool{}
	for len(seen) < n {
		l := 24
		switch x := r.Intn(100); {
		case x < 5:
			l = 16 + r.Intn(5)
		case x < 15:
			l = 21 + r.Intn(3)
		case x < 25:
			l = 20
		}
		a := r.Uint32() &^ (1<<(32-l) - 1)
		if a>>24 == 0 || a>>24 >= 224 || a>>24 == 127 || a>>24 == 10 {
			continue
		}
		var b [4]byte
		binary.BigEndian.PutUint32(b[:], a)
		p := netip.PrefixFrom(netip.AddrFrom4(b), l)
		if seen[p] {
			continue
		}
		seen[p] = true
		ai := r.Intn(nattr)
		if last := len(f.updates) - 1; last >= 0 && f.updates[last].Attrs == attrs[ai] && len(f.updates[last].NLRI) < 400 {
			f.updates[last].NLRI = append(f.updates[last].NLRI, p)
		} else {
			f.updates = append(f.updates, &bgpUpdateMsg{Attrs: attrs[ai], NLRI: []netip.Prefix{p}})
		}
		f.routes++
	}
	for i := 0; i < n6; i++ {
		var a [16]byte
		// unique per index, so both feeds carry the same prefixes
		a[0], a[1] = 0x20, 0x01
		binary.BigEndian.PutUint32(a[2:6], uint32(i)*2654435761)
		p := netip.PrefixFrom(netip.AddrFrom16(a), 48).Masked()
		at := attrs[r.Intn(nattr)].clone()
		at.NextHop = nh6
		f.updates = append(f.updates, &bgpUpdateMsg{Attrs: at, MPReach: &mpReach{Fam: famIPv6, NextHop: nh6, NLRI: []nlri{prefixNLRI(p)}}})
		f.routes++
	}
	return f
}

func heapMB() float64 {
	runtime.GC()
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	return float64(m.HeapAlloc) / (1 << 20)
}

// TestBGPFullTable loads a transit feed from two eBGP peers, exports the best
// paths to an iBGP peer, then withdraws one feed and resets the other.
func TestBGPFullTable(t *testing.T) {
	n := scaleN()
	n6 := n / 5
	base := heapMB()
	fib := &fakeFIB{routes: map[netip.Prefix]Route{}}
	b := &BGP{cfg: &BGPConfig{ASN: 65000}, mrib: newMainRIB(fib), dests: map[nlri]*bgpDest{},
		sessions: map[*session]struct{}{}, pol: mustPolicy(t, &PolicyConfig{}), log: discardLogger()}
	testConnected(b.mrib, "10.0.0.0/16", "2001:db8::/64")
	fams := map[afiSafi]bool{famIPv4: true, famIPv6: true}
	mk := func(addr string, ibgp bool, as uint32) *session {
		return &session{peer: &Peer{addr: ip(addr), ibgp: ibgp, cfg: NeighborConfig{RemoteAS: as}}, remoteID: ip(addr), local4: ip("10.0.0.1"),
			local6: ip("2001:db8::1"), families: fams, adjOut: map[nlri]struct{}{}, as4: true, qsig: make(chan struct{}, 1)}
	}
	p1, p2, ibgp := mk("10.0.0.2", false, 65001), mk("10.0.1.2", false, 65002), mk("10.0.2.2", true, 65000)

	feed1 := genFeed(n, n6, 65001, ip("10.0.0.2"), ip("2001:db8::2"), 1)
	feed2 := genFeed(n, n6, 65002, ip("10.0.1.2"), ip("2001:db8::3"), 1) // same prefixes: two paths each
	t.Logf("feeds: %d updates, %d routes each; heap before %.0f MB", len(feed1.updates), feed1.routes, base)
	// wire round trip so decoding is part of the measurement
	wire := func(f *scaleFeed) [][]byte {
		var out [][]byte
		for _, u := range f.updates {
			if u.MPReach != nil {
				out = append(out, encodeMPUpdate(famIPv6, u.Attrs, u.MPReach.NLRI, nil, true, nil))
			} else {
				out = append(out, encodeUpdate(u, true))
			}
		}
		return out
	}
	w1, w2 := wire(feed1), wire(feed2)
	feed1, feed2 = nil, nil
	load := func(s *session, w [][]byte) time.Duration {
		start := time.Now()
		for _, m := range w {
			u, err := decodeUpdate(m[19:], true)
			if err != nil {
				t.Fatal(err)
			}
			b.handleUpdate(s, u)
		}
		return time.Since(start)
	}
	d1 := load(p1, w1)
	t.Logf("peer 1: %d messages in %v (%.0f routes/s)", len(w1), d1, float64(n+n6)/d1.Seconds())
	b.mu.Lock()
	b.sessions[ibgp] = struct{}{}
	b.mu.Unlock()
	start := time.Now()
	b.mu.Lock()
	b.sendFullTable(ibgp)
	b.mu.Unlock()
	t.Logf("export to iBGP peer: %v, %d queued messages", time.Since(start), len(ibgp.queue))
	d2 := load(p2, w2)
	w1, w2 = nil, nil
	ibgp.qmu.Lock()
	ibgp.queue = nil
	ibgp.qmu.Unlock()
	t.Logf("peer 2 (second path for every prefix): %v (%.0f routes/s)", d2, float64(n+n6)/d2.Seconds())
	b.mu.Lock()
	dests, inFIB := len(b.dests), len(b.mrib.Selected())-2 // without the two connected subnets
	b.mu.Unlock()
	t.Logf("destinations %d, selected %d, heap %.0f MB (%.0f bytes per destination)", dests, inFIB, heapMB(), (heapMB()-base)*(1<<20)/float64(dests))
	if dests != n+n6 || inFIB != n+n6 {
		t.Fatalf("destinations %d, selected %d, want %d", dests, inFIB, n+n6)
	}
	if f := os.Getenv("BGP_SCALE_HEAPPROFILE"); f != "" {
		runtime.GC()
		if w, err := os.Create(f); err == nil {
			pprof.WriteHeapProfile(w)
			w.Close()
		}
	}
	// withdraw everything peer 1 sent: every prefix switches to peer 2 (or stays)
	start = time.Now()
	b.sessionDown(p1)
	t.Logf("peer 1 down: %v", time.Since(start))
	start = time.Now()
	b.sessionDown(p2)
	t.Logf("peer 2 down: %v, destinations left %d", time.Since(start), len(b.dests))
	if len(b.dests) != 0 {
		t.Fatalf("%d destinations left after both feeds went down", len(b.dests))
	}
	_ = fmt.Sprint
}
