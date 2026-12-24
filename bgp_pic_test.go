package main

import (
	"fmt"
	"math/rand"
	"net/netip"
	"testing"
)

// picRig is a speaker with two internal and two external neighbors on their own links
// (ifindex 11-14, 192.0.2.0/28 and so on), and the routes the RIB gave the kernel.
type picRig struct {
	b    *BGP
	s    []*session
	fib  *fakeFIB
	link []string
}

func newPICRig(t *testing.T, o BGPAFOptions) *picRig {
	t.Helper()
	fib := &fakeFIB{routes: map[netip.Prefix]Route{}}
	b, _, _ := policyBGP(t, nil, NeighborConfig{})
	b.mrib, b.nhTrack = newMainRIB(fib), true
	b.cfg.AFOptions = map[string]BGPAFOptions{"ipv4": o, "ipv6": o}
	r := &picRig{b: b, fib: fib}
	for i := 0; i < 4; i++ {
		subnet := fmt.Sprintf("192.0.2.%d/28", i*16)
		r.link = append(r.link, subnet)
		r.connected(i, true)
		p := &Peer{addr: ip(fmt.Sprintf("192.0.2.%d", i*16+2)), ibgp: i < 2, bgp: b, cfg: NeighborConfig{RemoteAS: uint32(65000 + i)}}
		if i < 2 {
			p.cfg.RemoteAS = 65000
		}
		s := &session{peer: p, remoteID: p.addr, local4: ip(fmt.Sprintf("192.0.2.%d", i*16+1)), ifindex: 11 + i,
			families: map[afiSafi]bool{famIPv4: true, famIPv6: true}, adjOut: map[nlri]struct{}{}}
		b.sessions[s] = struct{}{}
		r.s = append(r.s, s)
	}
	return r
}

func (r *picRig) connected(i int, on bool) {
	p := pfx(r.link[i])
	if on {
		r.b.mrib.Set(&Route{Prefix: p, Proto: "connected", Ifindex: 11 + i})
	} else {
		r.b.mrib.Delete("connected", p)
	}
}

func (r *picRig) attrs(i int, pref uint32) *pathAttrs {
	a := &pathAttrs{Origin: originIGP, NextHop: r.s[i].peer.addr, LocalPref: pref, HasLocalPref: true}
	if i >= 2 {
		a.ASPath = []asSegment{{asSequence, []uint32{uint32(65000 + i)}}}
	}
	return a
}

func (r *picRig) add(i int, p string, pref uint32) {
	r.b.mu.Lock()
	defer r.b.mu.Unlock()
	r.b.addPath(r.s[i], prefixNLRI(pfx(p)), r.attrs(i, pref), nil)
}

func (r *picRig) del(i int, p string) {
	r.b.mu.Lock()
	defer r.b.mu.Unlock()
	r.b.removePath(prefixNLRI(pfx(p)), r.s[i])
}

func TestPICInstallsBackup(t *testing.T) {
	const p = "198.51.100.0/24"
	r := newPICRig(t, BGPAFOptions{Install: true})
	r.add(2, p, 200)
	r.add(3, p, 100)
	d := r.b.dests[prefixNLRI(pfx(p))]
	if d.backup == nil || d.backup.src != r.s[3] {
		t.Fatalf("backup %+v", d.backup)
	}
	via := func(want string) {
		t.Helper()
		if got := r.fib.routes[pfx(p)]; got.NextHop != ip(want) || got.Backup != nil {
			t.Fatalf("installed %+v, want via %s", got, want)
		}
	}
	via("192.0.2.34")
	// each event alone moves the traffic, and its end moves it back, without BGP
	for _, ev := range []struct {
		name string
		do   func(fail bool)
	}{
		{"link", func(fail bool) { r.b.mrib.FailLink(13, fail) }},
		{"bfd", func(fail bool) { r.s[2].peer.dead.Store(fail); r.b.mrib.FailPaths() }},
		{"next hop", func(fail bool) { r.connected(2, !fail) }},
	} {
		ev.do(true)
		via("192.0.2.50")
		if !r.b.mrib.BackupActive(pfx(p)) {
			t.Fatal(ev.name, ": not shown as active")
		}
		if d.best.src != r.s[2] {
			t.Fatal(ev.name, ": best path selection should not have run")
		}
		ev.do(false)
		via("192.0.2.34")
	}
	// both gone: whatever the RIB had stays until BGP decides
	r.b.mrib.FailLink(13, true)
	r.b.mrib.FailLink(14, true)
	via("192.0.2.34")
	r.b.mrib.FailLink(13, false)
	r.b.mrib.FailLink(14, false)
	r.del(3, p)
	if d.backup != nil || r.b.mrib.table[pfx(p)].sel.Backup != nil {
		t.Fatal("the backup outlived its path")
	}
}

func TestPICOffByDefault(t *testing.T) {
	const p = "198.51.100.0/24"
	r := newPICRig(t, BGPAFOptions{})
	r.add(2, p, 200)
	r.add(3, p, 100)
	if sel := r.b.mrib.table[pfx(p)].sel; sel.Backup != nil || sel.from != nil || r.b.mrib.npic != 0 {
		t.Fatalf("%+v", sel)
	}
	r.b.mrib.FailLink(13, true)
	if got := r.fib.routes[pfx(p)]; got.NextHop != ip("192.0.2.34") {
		t.Fatalf("switched without the command: %+v", got)
	}
	r = newPICRig(t, BGPAFOptions{SelectBackup: true})
	r.add(2, p, 200)
	r.add(3, p, 100)
	if r.b.dests[prefixNLRI(pfx(p))].backup == nil || r.b.mrib.table[pfx(p)].sel.Backup != nil {
		t.Fatal("select backup computes the path and installs nothing")
	}
}

// A path with the best path's own next hop is no backup.
func TestPICBackupHasAnotherExit(t *testing.T) {
	const p = "198.51.100.0/24"
	r := newPICRig(t, BGPAFOptions{Install: true})
	r.add(0, p, 200)
	b := r.b
	b.mu.Lock()
	a := r.attrs(1, 150)
	a.NextHop = r.s[0].peer.addr // two route reflectors, one exit
	b.addPath(r.s[1], prefixNLRI(pfx(p)), a, nil)
	b.mu.Unlock()
	if d := b.dests[prefixNLRI(pfx(p))]; d.backup != nil {
		t.Fatalf("backup through the same exit: %+v", d.backup)
	}
	r.add(3, p, 100)
	if d := b.dests[prefixNLRI(pfx(p))]; d.backup == nil || d.backup.src != r.s[3] {
		t.Fatalf("backup %+v", d.backup)
	}
}

// Multipath: a failed path leaves the others, and the backup waits for the last one.
func TestPICMultipath(t *testing.T) {
	const p = "198.51.100.0/24"
	r := newPICRig(t, BGPAFOptions{Install: true})
	r.b.cfg.MaximumPathsEBGP, r.b.cfg.ASPathMultipathRelax = 4, true
	r.add(2, p, 200)
	r.add(3, p, 200)
	r.add(0, p, 100)
	n := func() int { x := r.fib.routes[pfx(p)]; return len(x.paths()) }
	if n() != 2 {
		t.Fatalf("installed %+v", r.fib.routes[pfx(p)])
	}
	r.b.mrib.FailLink(13, true)
	if got := r.fib.routes[pfx(p)]; n() != 1 || got.NextHop != ip("192.0.2.50") {
		t.Fatalf("installed %+v", got)
	}
	r.b.mrib.FailLink(14, true)
	if got := r.fib.routes[pfx(p)]; n() != 1 || got.NextHop != ip("192.0.2.2") {
		t.Fatalf("installed %+v", got)
	}
	r.b.mrib.FailLink(13, false)
	r.b.mrib.FailLink(14, false)
	if n() != 2 {
		t.Fatalf("installed %+v", r.fib.routes[pfx(p)])
	}
}

// After any sequence of events the kernel has, for every prefix, the first path in
// BGP's order that can forward: the best one, or the backup while only that can.
func TestPICRandomEvents(t *testing.T) {
	for seed := int64(0); seed < 40; seed++ {
		rnd := rand.New(rand.NewSource(seed))
		r := newPICRig(t, BGPAFOptions{Install: true})
		prefixes := []string{"198.51.100.0/24", "203.0.113.0/24", "203.0.113.128/25"}
		down, dead, gone := map[int]bool{}, map[int]bool{}, map[int]bool{}
		for step := 0; step < 150; step++ {
			i, p := rnd.Intn(4), prefixes[rnd.Intn(len(prefixes))]
			switch rnd.Intn(6) {
			case 0, 1:
				r.add(i, p, uint32(100+rnd.Intn(4)*10))
			case 2:
				r.del(i, p)
			case 3:
				down[i] = !down[i]
				r.b.mrib.FailLink(11+i, down[i])
			case 4:
				dead[i] = !dead[i]
				r.s[i].peer.dead.Store(dead[i])
				r.b.mrib.FailPaths()
			case 5:
				gone[i] = !gone[i]
				r.connected(i, !gone[i])
				r.b.mu.Lock() // what nextHopLoop does later
				for n := range r.b.dests {
					r.b.recompute(n)
				}
				r.b.mu.Unlock()
			}
			works := func(x *bgpPath) bool {
				k := x.src.ifindex - 11
				return !down[k] && !dead[k] && !gone[k]
			}
			for _, p := range prefixes {
				got, in := r.fib.routes[pfx(p)]
				d := r.b.dests[prefixNLRI(pfx(p))]
				if d == nil || d.best == nil {
					if in {
						t.Fatalf("seed %d step %d: %s installed without a path: %+v", seed, step, p, got)
					}
					continue
				}
				want := d.best
				if !works(want) && d.backup != nil && works(d.backup) {
					want = d.backup
				}
				if !in || got.NextHop != want.Attrs.NextHop {
					t.Fatalf("seed %d step %d: %s installed %+v, want via %s", seed, step, p, got, want.Attrs.NextHop)
				}
			}
		}
		if len(r.b.mrib.selSet["bgp"]) != r.b.mrib.npic {
			t.Fatalf("seed %d: %d routes counted, %d selected", seed, r.b.mrib.npic, len(r.b.mrib.selSet["bgp"]))
		}
	}
}

// In a VRF: the backup of a VPN route with the same RD is imported beside the best one,
// and used when the label switched path to the first PE goes.
func TestPICVPN(t *testing.T) {
	rig := newVRFRig(t, VRFConfig{Name: "red", RD: "65000:1", RouteTargets: []string{"65000:100"}}, nil)
	g, v := rig.global, rig.v
	fib := &fakeFIB{routes: map[netip.Prefix]Route{}}
	v.mrib.fib = &vrfFIB{inner: fib, global: g.mrib, mpls: true, name: "red"}
	v.mrib.reach = g.mrib.Reaches
	g.cfg.AFOptions = map[string]BGPAFOptions{"ipv4-vpn": {Install: true}}
	v.bgp.cfg.AFOptions = (&Config{BGP: g.cfg}).vrfAFOptions(nil)
	testConnected(g.mrib, "192.0.2.0/28", "192.0.2.16/28")
	lsp := func(pe, gw string, on bool) {
		p := netip.PrefixFrom(ip(pe), 32)
		if on {
			g.mrib.Set(&Route{Prefix: p, Proto: "ospf", NextHop: ip(gw), Distance: 110})
		} else {
			g.mrib.Delete("ospf", p)
		}
		v.mrib.ResyncMPLS()
	}
	g.mrib.SetLabeler(func(fec netip.Prefix, _ netip.Addr) (uint32, bool) { return 100 + uint32(fec.Addr().As4()[0]), true })
	lsp("2.2.2.2", "192.0.2.2", true)
	lsp("3.3.3.3", "192.0.2.18", true)

	rd, _ := parseRD("65000:9")
	n := nlri{Fam: famVPNv4, RD: rd, Prefix: pfx("198.51.100.0/24")}
	path := func(pe string, pref, label uint32) *session {
		s := &session{peer: &Peer{addr: ip(pe), ibgp: true, bgp: g, cfg: NeighborConfig{RemoteAS: 65000}}, remoteID: ip(pe),
			families: map[afiSafi]bool{famVPNv4: true}, adjOut: map[nlri]struct{}{}}
		a := peAttrs("65000:100")
		a.NextHop, a.LocalPref = ip(pe), pref
		g.mu.Lock()
		g.importPath(s, n, 0, a, mplsLabelField(label, true))
		g.mu.Unlock()
		return s
	}
	path("2.2.2.2", 200, 2001)
	path("3.3.3.3", 100, 3001)
	rig.m.drain()
	d := v.bgp.dests[prefixNLRI(n.Prefix)]
	if d == nil || len(d.paths) != 2 || d.backup == nil || d.backup.vpn.PE != ip("3.3.3.3") {
		t.Fatalf("paths in the VRF: %+v", d)
	}
	via := func(gw string, labels ...uint32) {
		t.Helper()
		got := fib.routes[n.Prefix]
		if got.NextHop != ip(gw) || fmt.Sprint(got.Labels) != fmt.Sprint(labels) {
			t.Fatalf("installed %+v, want %s %v", got, gw, labels)
		}
	}
	via("192.0.2.2", 102, 2001)
	lsp("2.2.2.2", "", false)
	via("192.0.2.18", 103, 3001)
	lsp("2.2.2.2", "192.0.2.2", true)
	via("192.0.2.2", 102, 2001)
	// the link toward the first PE
	g.mrib.FailLink(900, true)
	v.mrib.FailLink(900, true)
	via("192.0.2.18", 103, 3001)
	g.mrib.FailLink(900, false)
	v.mrib.FailLink(900, false)
	via("192.0.2.2", 102, 2001)
	// the option goes: so does the second path
	g.mu.Lock()
	old := *g.cfg
	g.cfg.AFOptions = nil
	g.extrasChanged(&old, g.cfg)
	g.mu.Unlock()
	rig.m.drain()
	if d := v.bgp.dests[prefixNLRI(n.Prefix)]; len(d.paths) != 1 {
		t.Fatalf("%d paths left in the VRF", len(d.paths))
	}
}
