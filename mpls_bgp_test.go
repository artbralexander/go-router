package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"reflect"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// Inter-AS MPLS with BGP labels (bgp_labels.go, mpls_bgp.go): option B label
// allocation and swaps, labeled unicast transit, the route-target filter,
// option C transport, MPLS without LDP.

// labelRig is an ASBR (AS 64500) with eBGP neighbors A (AS 64501) and B
// (AS 64502) on connected networks and an iBGP neighbor I, all in VPNv4/VPNv6.
func labelRig(t *testing.T, fams ...afiSafi) (b *BGP, sa, sb, si *session) {
	t.Helper()
	m := newMainRIB(&fakeFIB{routes: map[netip.Prefix]Route{}})
	m.Set(&Route{Proto: "connected", Prefix: pfx("192.0.2.0/24"), Ifindex: 2})
	m.Set(&Route{Proto: "connected", Prefix: pfx("198.51.100.0/24"), Ifindex: 3})
	m.Set(&Route{Proto: "connected", Prefix: pfx("203.0.113.0/24"), Ifindex: 4})
	b = &BGP{cfg: &BGPConfig{ASN: 64500, NoRTFilter: true}, mrib: m, routerID: ip("10.255.0.1"),
		dests: map[nlri]*bgpDest{}, sessions: map[*session]struct{}{}, pol: mustPolicy(t, &PolicyConfig{}), log: discardLogger(),
		peers: map[netip.Addr]*Peer{}, networks: map[netip.Prefix]bool{}, netRM: map[netip.Prefix]string{}}
	if len(fams) == 0 {
		fams = []afiSafi{famVPNv4, famVPNv6}
	}
	mk := func(addr, local string, as uint32) *session {
		f := map[afiSafi]bool{}
		for _, x := range fams {
			f[x] = true
		}
		p := &Peer{bgp: b, addr: ip(addr), ibgp: as == 64500, cfg: NeighborConfig{Address: addr, RemoteAS: as}}
		s := &session{peer: p, local4: ip(local), families: f, adjOut: map[nlri]struct{}{}, qsig: make(chan struct{}, 1), refresh: true}
		p.est = s
		b.peers[p.addr] = p
		b.sessions[s] = struct{}{}
		return s
	}
	return b, mk("192.0.2.2", "192.0.2.1", 64501), mk("198.51.100.2", "198.51.100.1", 64502), mk("203.0.113.2", "203.0.113.1", 64500)
}

// sent decodes what s was sent: per route, its label and next hop; a withdrawal
// removes the route. It empties the queue.
type sentRoute struct {
	label uint32
	nh    netip.Addr
}

func sent(t *testing.T, s *session, got map[nlri]sentRoute) (refreshes int) {
	t.Helper()
	s.qmu.Lock()
	q := s.queue
	s.queue, s.qbytes = nil, 0
	s.qmu.Unlock()
	for _, raw := range q {
		if raw[18] == bgpRouteRefresh {
			refreshes++
			continue
		}
		u, err := decodeUpdate(raw[bgpHeaderLen:], true)
		if err != nil {
			t.Fatal(err)
		}
		if r := u.MPUnreach; r != nil {
			for _, n := range r.NLRI {
				n.Fam = n.Fam.ribFamily()
				delete(got, n)
			}
		}
		if r := u.MPReach; r != nil {
			for _, n := range r.NLRI {
				v := readLabel(r.labels[n]) >> 4
				n.Fam = n.Fam.ribFamily()
				got[n] = sentRoute{v, r.NextHop}
			}
		}
	}
	return refreshes
}

func vpnRoute(t *testing.T, rd, prefix string) nlri {
	t.Helper()
	d, err := parseRD(rd)
	if err != nil {
		t.Fatal(err)
	}
	fam := famVPNv4
	if strings.Contains(prefix, ":") {
		fam = famVPNv6
	}
	return nlri{Fam: fam, Prefix: pfx(prefix), RD: d}
}

func rtOf(t *testing.T, s string) uint64 {
	t.Helper()
	v, err := parseRouteTarget(s)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func fromA(t *testing.T, nh string) *pathAttrs {
	return &pathAttrs{NextHop: ip(nh), ASPath: []asSegment{{asSequence, []uint32{64501}}}, ExtCommunities: []uint64{rtOf(t, "64501:1"), rtOf(t, "64501:7")}}
}

// recLFIB records the label table it is given.
type recLFIB struct {
	m    map[uint32][]lfibPath
	fail error
}

func (f *recLFIB) Replace(label uint32, paths []lfibPath) error {
	if f.fail != nil {
		return f.fail
	}
	f.m[label] = slices.Clone(paths)
	return nil
}

func (f *recLFIB) Delete(label uint32) error { delete(f.m, label); return nil }

// Option B: a VPN route passed from one AS to another gets a label of this
// router, which swaps it for the received label toward the neighbor it came
// from. The withdrawal frees the label and removes the entry.
func TestBGPOptionBLabelSwap(t *testing.T) {
	for _, tc := range []struct{ prefix, nh string }{{"10.1.1.0/24", "192.0.2.2"}, {"2001:db8:a::/48", "192.0.2.2"}} {
		b, sa, sb, si := labelRig(t)
		n := vpnRoute(t, "64501:100", tc.prefix)
		b.mu.Lock()
		b.addPath(sa, n, fromA(t, tc.nh), mplsLabelField(38, true))
		b.mu.Unlock()
		gotB, gotI, gotA := map[nlri]sentRoute{}, map[nlri]sentRoute{}, map[nlri]sentRoute{}
		sent(t, sb, gotB)
		sent(t, si, gotI)
		sent(t, sa, gotA)
		r, ok := gotB[n]
		if !ok || r.label < 16 || r.label == 38 || r.nh.Unmap() != ip("198.51.100.1") {
			t.Fatalf("%s to the other AS: %+v %v", tc.prefix, r, ok)
		}
		// iBGP without next-hop-self: next hop and label unchanged
		if ri := gotI[n]; ri.label != 38 || ri.nh.Unmap() != ip("192.0.2.2") {
			t.Fatalf("%s to iBGP: %+v", tc.prefix, ri)
		}
		if len(gotA) != 0 {
			t.Fatalf("sent back to its source: %v", gotA)
		}
		// extended communities pass unchanged
		if a := b.exportAttrs(sb, b.dests[n].best); !slices.Equal(a.ExtCommunities, fromA(t, tc.nh).ExtCommunities) {
			t.Fatalf("route targets %v", a.ExtCommunities)
		}
		bs := b.LabelBindings()
		if len(bs) != 1 || bs[0].Label != r.label || bs[0].NH != ip("192.0.2.2") || !slices.Equal(bs[0].Out, []uint32{38}) {
			t.Fatalf("binding %+v", bs)
		}
		if o, _ := b.lbl.space.Owner(r.label); o != labelOwnerBGPVPN {
			t.Fatalf("owner %q", o)
		}
		st := b.RIBStatus()
		if i := slices.IndexFunc(st, func(x BGPRouteStatus) bool { return x.Best && x.Prefix == tc.prefix }); i < 0 || st[i].InLabel != fmt.Sprint(r.label) || st[i].Labels != "38" {
			t.Fatalf("status %+v", st)
		}
		dp := &recLFIB{m: map[uint32][]lfibPath{}}
		lf := newBGPLFIB(b.mrib, dp)
		lf.sync(b.LabelBindings())
		if p := dp.m[r.label]; len(p) != 1 || p[0].NextHop != ip("192.0.2.2") || p[0].Ifindex != 2 || !slices.Equal(p[0].Out, []uint32{38}) {
			t.Fatalf("lfib %+v", dp.m)
		}
		if e := lf.entries(); len(e) != 1 || e[0].Proto != "bgp" || e[0].RD != "64501:100" || e[0].Reason != "" {
			t.Fatalf("entries %+v", e)
		}
		// a new label from A moves the swap
		b.mu.Lock()
		b.addPath(sa, n, fromA(t, tc.nh), mplsLabelField(39, true))
		b.mu.Unlock()
		lf.sync(b.LabelBindings())
		if p := dp.m[r.label]; !slices.Equal(p[0].Out, []uint32{39}) {
			t.Fatalf("after relabel %+v", dp.m)
		}
		sent(t, sb, gotB)
		if gotB[n].label != r.label {
			t.Fatalf("label changed with the swap: %+v", gotB[n])
		}
		b.mu.Lock()
		b.withdrawPath(sa, n)
		b.mu.Unlock()
		sent(t, sb, gotB)
		if _, ok := gotB[n]; ok {
			t.Fatal("not withdrawn")
		}
		if len(b.LabelBindings()) != 0 {
			t.Fatal("binding kept")
		}
		if _, held := b.lbl.space.Owner(r.label); held {
			t.Fatal("label not freed")
		}
		lf.sync(b.LabelBindings())
		if len(dp.m) != 0 {
			t.Fatalf("entry left %v", dp.m)
		}
	}
}

// next-hop-self toward iBGP allocates like eBGP; next-hop-unchanged toward
// eBGP (option C between route reflectors) keeps the label and next hop; a
// neighbor going away gives its labels back.
func TestBGPLabelNextHopModes(t *testing.T) {
	b, sa, sb, si := labelRig(t)
	si.peer.cfg.NextHopSelf = true
	sb.peer.cfg.NextHopUnchanged = true
	n := vpnRoute(t, "64501:100", "10.1.1.0/24")
	b.mu.Lock()
	b.addPath(sa, n, fromA(t, "192.0.2.2"), mplsLabelField(38, true))
	b.mu.Unlock()
	gotB, gotI := map[nlri]sentRoute{}, map[nlri]sentRoute{}
	sent(t, sb, gotB)
	sent(t, si, gotI)
	if r := gotB[n]; r.label != 38 || r.nh != ip("192.0.2.2") {
		t.Fatalf("next-hop-unchanged %+v", r)
	}
	ri := gotI[n]
	if ri.label == 38 || ri.label < 16 || ri.nh != ip("203.0.113.1") {
		t.Fatalf("next-hop-self %+v", ri)
	}
	b.sessionDown(si)
	if len(b.LabelBindings()) != 0 {
		t.Fatal("the label outlived the only neighbor it was advertised to")
	}
	// a VRF's own route keeps the VRF label
	local := vpnRoute(t, "64500:1", "10.9.0.0/24")
	b.mu.Lock()
	b.setLocal(local, &pathAttrs{Origin: originIGP, ExtCommunities: []uint64{rtOf(t, "64500:1")}}, mplsLabelField(1000, true))
	b.mu.Unlock()
	sent(t, sb, gotB)
	if r := gotB[local]; r.label != 1000 {
		t.Fatalf("local VPN route %+v", r)
	}
}

// The route-target filter: VPN routes no VRF imports are dropped unless the
// filter is off or the router reflects VPN routes; importing a route target
// asks the neighbors for their routes again.
func TestBGPRouteTargetFilter(t *testing.T) {
	b, sa, _, _ := labelRig(t)
	b.cfg.NoRTFilter = false
	b.mu.Lock()
	b.updateRTFilter()
	n := vpnRoute(t, "64501:100", "10.1.1.0/24")
	b.addPath(sa, n, fromA(t, "192.0.2.2"), mplsLabelField(38, true))
	b.mu.Unlock()
	if b.dests[n] != nil || sa.rtDropped != 1 {
		t.Fatalf("not filtered: %v %d", b.dests[n], sa.rtDropped)
	}
	b.rtcVRF(map[uint64]bool{rtOf(t, "64501:7"): true}, 1)
	if r := sent(t, sa, map[nlri]sentRoute{}); r != 2 {
		t.Fatalf("route refresh requests %d, want VPNv4 and VPNv6", r)
	}
	b.mu.Lock()
	b.addPath(sa, n, fromA(t, "192.0.2.2"), mplsLabelField(38, true))
	b.mu.Unlock()
	if b.dests[n] == nil {
		t.Fatal("imported route target filtered")
	}
	b.rtcVRF(map[uint64]bool{rtOf(t, "64501:7"): true}, -1)
	if b.dests[n] != nil {
		t.Fatal("route kept after the import went")
	}
	// no bgp default route-target filter, by reconfiguration: a refresh again
	b.mu.Lock()
	b.cfg.NoRTFilter = true
	b.updateRTFilter()
	b.mu.Unlock()
	if r := sent(t, sa, map[nlri]sentRoute{}); r != 2 {
		t.Fatalf("refresh after relaxing: %d", r)
	}
	b.mu.Lock()
	b.addPath(sa, n, fromA(t, "192.0.2.2"), mplsLabelField(38, true))
	b.mu.Unlock()
	if b.dests[n] == nil {
		t.Fatal("filter off: route dropped")
	}
	// a route reflector with VPN clients keeps everything
	b2, sa2, _, si2 := labelRig(t)
	b2.cfg.NoRTFilter = false
	si2.peer.cfg.RRClient, si2.peer.cfg.Families = true, []string{"ipv4-vpn"}
	b2.mu.Lock()
	b2.updateRTFilter()
	b2.addPath(sa2, n, fromA(t, "192.0.2.2"), mplsLabelField(38, true))
	b2.mu.Unlock()
	if b2.dests[n] == nil {
		t.Fatal("route reflector filtered a VPN route")
	}
}

// Labeled unicast transit: a route passed on with next hop self gets a label
// that swaps to the received one, or pops for implicit null and for a route
// received without a label; a route this router originates is implicit null.
func TestBGPLUTransitLabels(t *testing.T) {
	b, sa, sb, _ := labelRig(t, famIPv4, famLU4)
	n := prefixNLRI(pfx("10.255.1.1/32"))
	for _, tc := range []struct {
		in  []byte
		out []uint32
	}{{mplsLabelField(100, true), []uint32{100}}, {mplsLabelField(3, true), nil}, {nil, nil}} {
		b.mu.Lock()
		b.addPath(sa, n, fromA(t, "192.0.2.2"), tc.in)
		b.mu.Unlock()
		got := map[nlri]sentRoute{}
		sent(t, sb, got)
		r, ok := got[n]
		if !ok || r.label < 16 || r.nh != ip("198.51.100.1") {
			t.Fatalf("%x: %+v %v", tc.in, r, ok)
		}
		bs := b.LabelBindings()
		if len(bs) != 1 || bs[0].Label != r.label || !slices.Equal(bs[0].Out, tc.out) {
			t.Fatalf("%x: binding %+v", tc.in, bs)
		}
		if o, _ := b.lbl.space.Owner(r.label); o != labelOwnerBGPLU {
			t.Fatalf("owner %q", o)
		}
	}
	local := prefixNLRI(pfx("10.255.0.1/32"))
	b.mu.Lock()
	b.setLocal(local, &pathAttrs{Origin: originIGP}, nil)
	b.mu.Unlock()
	got := map[nlri]sentRoute{}
	sent(t, sb, got)
	if got[local].label != labelImplicitNul {
		t.Fatalf("local route %+v", got[local])
	}
	sb.peer.cfg.SendLabel = map[string]string{"ipv4": "explicit-null"}
	if v := readLabel(b.luLabel(sb, famLU4, local, &pathAttrs{NextHop: ip("198.51.100.1")}, b.dests[local].best)) >> 4; v != 0 {
		t.Fatalf("explicit null %d", v)
	}
}

// A labeled unicast route this router originates for a prefix the RIB forwards
// to another router (the option C ASBR's "network" for its PE's loopback) gets a
// label of its own that follows the IGP route and its LDP label, as on IOS; a
// prefix of this router keeps implicit null.
func TestBGPLUOriginatedForwarded(t *testing.T) {
	b, _, sb, _ := labelRig(t, famIPv4, famLU4)
	m := newMainRIB(&fakeFIB{routes: map[netip.Prefix]Route{}})
	m.Set(&Route{Proto: "connected", Prefix: pfx("192.0.2.0/24"), Ifindex: 2})
	m.Set(&Route{Proto: "connected", Prefix: pfx("10.255.0.1/32"), Ifindex: 1})
	m.Set(&Route{Proto: "ospf", Prefix: pfx("10.255.7.7/32"), NextHop: ip("192.0.2.9"), Ifindex: 2})
	m.labeler = func(fec netip.Prefix, _ netip.Addr) (uint32, bool) { return 55, fec == pfx("10.255.7.7/32") }
	b.mu.Lock()
	b.mrib = m
	own, pe := prefixNLRI(pfx("10.255.0.1/32")), prefixNLRI(pfx("10.255.7.7/32"))
	b.setLocal(own, &pathAttrs{Origin: originIGP}, nil)
	b.setLocal(pe, &pathAttrs{Origin: originIGP}, nil)
	b.mu.Unlock()
	got := map[nlri]sentRoute{}
	sent(t, sb, got)
	if got[own].label != labelImplicitNul {
		t.Fatalf("own loopback %+v", got[own])
	}
	r := got[pe]
	if r.label < 16 {
		t.Fatalf("PE loopback %+v", r)
	}
	bs := b.LabelBindings()
	if len(bs) != 1 || bs[0].Label != r.label || bs[0].NH != ip("10.255.7.7") || len(bs[0].Out) != 0 {
		t.Fatalf("binding %+v", bs)
	}
	lf := newBGPLFIB(m, &recLFIB{m: map[uint32][]lfibPath{}})
	lf.sync(bs)
	if e := lf.entries(); len(e) != 1 || len(e[0].Paths) != 1 || !slices.Equal(e[0].Paths[0].Out, []uint32{55}) || e[0].Paths[0].NextHop != ip("192.0.2.9") {
		t.Fatalf("swap %+v", e)
	}
	b.mu.Lock()
	if v, ok := b.inLabel(pe, b.dests[pe].best); !ok || v != r.label {
		t.Errorf("show label %d %v", v, ok)
	}
	b.removePath(pe, nil)
	b.mu.Unlock()
	if bs := b.LabelBindings(); len(bs) != 0 {
		t.Fatalf("label kept after the route went: %+v", bs)
	}
	if o, _ := b.lbl.space.Owner(r.label); o != "" {
		t.Fatalf("label still owned by %q", o)
	}
}

// The IGP route to an originated prefix often arrives after the network
// statement: the route is then advertised again with a label of its own, and
// with implicit null again when the prefix becomes this router's.
func TestBGPLUOriginatedLateIGP(t *testing.T) {
	b, _, sb, _ := labelRig(t, famIPv4, famLU4)
	b.nhTrack = true
	pe := prefixNLRI(pfx("10.255.7.7/32"))
	b.mu.Lock()
	b.setLocal(pe, &pathAttrs{Origin: originIGP}, nil)
	b.mu.Unlock()
	got := map[nlri]sentRoute{}
	sent(t, sb, got)
	if got[pe].label != labelImplicitNul {
		t.Fatalf("before the IGP route: %+v", got[pe])
	}
	b.mrib.Set(&Route{Proto: "ospf", Prefix: pfx("10.255.7.7/32"), NextHop: ip("192.0.2.9"), Ifindex: 2})
	b.nextHopScan()
	got = map[nlri]sentRoute{}
	sent(t, sb, got)
	if r := got[pe]; r.label < 16 {
		t.Fatalf("after the IGP route: %+v", r)
	}
	if bs := b.LabelBindings(); len(bs) != 1 || bs[0].NH != ip("10.255.7.7") {
		t.Fatalf("binding %+v", bs)
	}
	b.mrib.Delete("ospf", pfx("10.255.7.7/32"))
	b.mrib.Set(&Route{Proto: "connected", Prefix: pfx("10.255.7.7/32"), Ifindex: 1})
	b.nextHopScan()
	got = map[nlri]sentRoute{}
	sent(t, sb, got)
	if got[pe].label != labelImplicitNul {
		t.Fatalf("now local: %+v", got[pe])
	}
	if bs := b.LabelBindings(); len(bs) != 0 {
		t.Fatalf("label kept: %+v", bs)
	}
}

// "set mpls-label": a neighbor's outbound route-map with the clause sends only
// the routes it chose; an origination route-map with it labels only its routes.
func TestBGPSetMPLSLabel(t *testing.T) {
	b, _, sb, _ := labelRig(t, famIPv4, famLU4)
	pc := &PolicyConfig{
		PrefixLists: map[string][]PrefixListEntry{"LOOPS": {{Seq: 5, Action: "permit", Prefix: "10.255.0.0/16", LE: 32}}},
		RouteMaps: map[string][]RouteMapEntry{"LU": {
			{Seq: 10, Action: "permit", Match: RouteMapMatch{PrefixList: "LOOPS"}, Set: RouteMapSet{MPLSLabel: true}},
			{Seq: 20, Action: "permit"}}},
	}
	b.pol = mustPolicy(t, pc)
	sb.peer.cfg.RouteMapOut = "LU"
	b.mu.Lock()
	b.setLocal(prefixNLRI(pfx("10.255.0.1/32")), &pathAttrs{Origin: originIGP}, nil)
	b.setLocal(prefixNLRI(pfx("172.16.0.0/16")), &pathAttrs{Origin: originIGP}, nil)
	b.mu.Unlock()
	got := map[nlri]sentRoute{}
	sent(t, sb, got)
	if _, ok := got[prefixNLRI(pfx("10.255.0.1/32"))]; !ok || len(got) != 1 {
		t.Fatalf("sent %v", got)
	}
	// on the network statement's route-map instead
	b2, _, sb2, _ := labelRig(t, famIPv4, famLU4)
	b2.pol = mustPolicy(t, pc)
	b2.netRM[pfx("10.255.0.1/32")] = "LU"
	b2.mu.Lock()
	b2.originate(prefixNLRI(pfx("10.255.0.1/32")), &pathAttrs{Origin: originIGP}, "LU")
	b2.setLocal(prefixNLRI(pfx("172.16.0.0/16")), &pathAttrs{Origin: originIGP}, nil)
	b2.mu.Unlock()
	got = map[nlri]sentRoute{}
	sent(t, sb2, got)
	if _, ok := got[prefixNLRI(pfx("10.255.0.1/32"))]; !ok || len(got) != 1 {
		t.Fatalf("origination: sent %v", got)
	}
	c, err := parseIOS("router-id 1.1.1.1\nroute-map LU permit 10\n set mpls-label\n!\nend\n")
	if err != nil || !c.Policy.RouteMaps["LU"][0].Set.MPLSLabel || !strings.Contains(renderIOS(c), " set mpls-label") {
		t.Fatalf("grammar: %v", err)
	}
}

// IPv6 labeled unicast over an IPv4 session (6PE): our IPv4 address,
// IPv4-mapped, is the next hop.
func TestBGPLU6OverIPv4(t *testing.T) {
	b, sa, sb, _ := labelRig(t, famIPv6, famLU6)
	n := prefixNLRI(pfx("2001:db8:1::/48"))
	b.mu.Lock()
	b.addPath(sa, n, &pathAttrs{NextHop: netip.AddrFrom16(ip("192.0.2.2").As16()), ASPath: []asSegment{{asSequence, []uint32{64501}}}}, mplsLabelField(200, true))
	b.mu.Unlock()
	got := map[nlri]sentRoute{}
	sent(t, sb, got)
	r := got[n]
	if !r.nh.Is4In6() || r.nh.Unmap() != ip("198.51.100.1") || r.label < 16 {
		t.Fatalf("6PE %+v", r)
	}
	bs := b.LabelBindings()
	if len(bs) != 1 || bs[0].NH != ip("192.0.2.2") || !slices.Equal(bs[0].Out, []uint32{200}) {
		t.Fatalf("binding %+v", bs)
	}
}

// Option C: a VPN next hop reached through a BGP labeled unicast route gets
// the LDP label toward the LU next hop, then the LU label, then the VPN label.
func TestOptionCTransport(t *testing.T) {
	fib := &fakeFIB{routes: map[netip.Prefix]Route{}}
	m := newMainRIB(fib)
	m.Set(&Route{Proto: "connected", Prefix: pfx("10.0.0.0/24"), Ifindex: 2})
	m.Set(&Route{Proto: "ospf", Prefix: pfx("10.255.0.9/32"), NextHop: ip("10.0.0.1"), Ifindex: 2})
	m.labeler = func(fec netip.Prefix, _ netip.Addr) (uint32, bool) {
		if fec == pfx("10.255.0.9/32") {
			return 55, true
		}
		return 0, false
	}
	m.Set(&Route{Proto: "bgp", Prefix: pfx("10.255.1.1/32"), NextHop: ip("10.255.0.9"), Labels: []uint32{77}, lu: true})
	m.Set(&Route{Proto: "bgp", Prefix: pfx("10.255.1.2/32"), NextHop: ip("10.0.0.1"), lu: true}) // implicit null from a neighbor
	for _, tc := range []struct {
		nh   string
		want []PathNH
	}{
		{"10.255.1.1", []PathNH{{Addr: ip("10.0.0.1"), Ifindex: 2, Labels: []uint32{55, 77}}}},
		{"10.255.1.2", []PathNH{{Addr: ip("10.0.0.1"), Ifindex: 2}}},
		{"10.255.0.9", []PathNH{{Addr: ip("10.0.0.1"), Ifindex: 2, Labels: []uint32{55}}}},
	} {
		got := m.Transport(ip(tc.nh))
		for i := range got {
			if len(got[i].Labels) == 0 {
				got[i].Labels = nil
			}
		}
		if !reflect.DeepEqual(got, tc.want) {
			t.Errorf("%s: %+v, want %+v", tc.nh, got, tc.want)
		}
	}
	inner := &fakeFIB{routes: map[netip.Prefix]Route{}}
	f := &vrfFIB{inner: inner, global: m, mpls: true}
	if err := f.Replace(&Route{Prefix: pfx("172.16.1.0/24"), Proto: "bgp", Encap: "mpls", NextHop: ip("10.255.1.1"), Labels: []uint32{1000}}); err != nil {
		t.Fatal(err)
	}
	if r := inner.routes[pfx("172.16.1.0/24")]; !slices.Equal(r.Labels, []uint32{55, 77, 1000}) || r.NextHop != ip("10.0.0.1") {
		t.Fatalf("vpn route %+v", r)
	}
	// option B over a remote ASBR: the swap pushes the transport labels too
	lf := newBGPLFIB(m, &recLFIB{m: map[uint32][]lfibPath{}})
	lf.sync([]bgpLocalLabel{{Label: 500, N: prefixNLRI(pfx("10.9.0.0/16")), NH: ip("10.255.1.1"), Out: []uint32{40}},
		{Label: 501, N: prefixNLRI(pfx("10.8.0.0/16")), NH: ip("10.99.0.1"), Out: []uint32{41}}})
	e := lf.entries()
	if len(e) != 2 || !slices.Equal(e[0].Paths[0].Out, []uint32{55, 77, 40}) || e[1].Reason == "" {
		t.Fatalf("swaps %+v", e)
	}
}

// A VRF started before the kernel's MPLS programs its VPN routes when MPLS
// comes up, without a restart.
func TestVRFPicksUpMPLSLate(t *testing.T) {
	g := newMainRIB(nil)
	g.Set(&Route{Proto: "connected", Prefix: pfx("192.0.2.0/24"), Ifindex: 2})
	var on atomic.Bool
	inner := &fakeFIB{routes: map[netip.Prefix]Route{}}
	v := newMainRIB(&vrfFIB{inner: inner, global: g, on: &on, name: "red"})
	v.Set(&Route{Prefix: pfx("172.16.1.0/24"), Proto: "bgp", Encap: "mpls", NextHop: ip("192.0.2.2"), Labels: []uint32{38}})
	if _, ok := inner.routes[pfx("172.16.1.0/24")]; ok {
		t.Fatal("installed without MPLS")
	}
	on.Store(true)
	v.ResyncMPLS()
	if r, ok := inner.routes[pfx("172.16.1.0/24")]; !ok || !slices.Equal(r.Labels, []uint32{38}) {
		t.Fatalf("after MPLS came up: %+v %v", r, ok)
	}
}

// The configuration side: what needs kernel MPLS, which interfaces accept
// labelled packets, and the new commands' round trip.
func TestMPLSBGPConfig(t *testing.T) {
	text := `hostname asbr
router-id 10.255.0.1
!
interface eth1
 ip address 192.0.2.1 255.255.255.0
!
interface eth2
 ip address 198.51.100.1 255.255.255.0
!
interface eth3
 ip address 203.0.113.1 255.255.255.0
 mpls bgp forwarding
!
router bgp 64500
 bgp default ipv4-unicast
 no bgp default route-target filter
 neighbor 192.0.2.2 remote-as 64501
 neighbor 198.51.100.2 remote-as 64502
 neighbor 198.51.100.2 ebgp-multihop 255
 address-family vpnv4 unicast
  neighbor 192.0.2.2 activate
  neighbor 198.51.100.2 activate
  neighbor 198.51.100.2 next-hop-unchanged
 exit-address-family
!
end
`
	c, err := parseIOS(text)
	if err != nil {
		t.Fatal(err)
	}
	if !c.BGP.NoRTFilter || !slices.Equal(c.MPLSBGPForwarding, []string{"eth3"}) {
		t.Fatalf("parsed %v %v", c.BGP.NoRTFilter, c.MPLSBGPForwarding)
	}
	if !c.bgpMPLS() || !c.mplsKernelWanted() {
		t.Fatal("BGP labels need kernel MPLS")
	}
	// eth1: a directly connected VPN neighbor; eth2's neighbor is multihop; eth3 explicit
	if got := c.mplsBGPIfaces(); !slices.Equal(got, []string{"eth1", "eth3"}) {
		t.Fatalf("interfaces %v", got)
	}
	out := renderIOS(c)
	for _, l := range []string{" no bgp default route-target filter", "interface eth3\n ip address 203.0.113.1 255.255.255.0\n mpls bgp forwarding"} {
		if !strings.Contains(out, l) {
			t.Fatalf("render lacks %q:\n%s", l, out)
		}
	}
	d, err := parseIOS(out)
	if err != nil || !reflect.DeepEqual(c, d) {
		t.Fatalf("round trip: %v\n%s", err, out)
	}
	plain, _ := parseIOS("router-id 1.1.1.1\nrouter bgp 64500\n neighbor 192.0.2.2 remote-as 64501\n!\nend\n")
	if plain.bgpMPLS() || plain.mplsKernelWanted() {
		t.Fatal("plain BGP wants MPLS")
	}
	if _, err := parseIOS("router-id 1.1.1.1\nvrf definition red\n!\ninterface eth1\n vrf forwarding red\n mpls bgp forwarding\n!\nend\n"); err == nil {
		t.Fatal("mpls bgp forwarding accepted in a VRF")
	}
	// VPP: a BGP MPLS port is forwarded by the kernel unless the backend is vpp
	if p := planMPLSAccel(&Config{MPLS: &MPLSConfig{Backend: mplsBackendTC}, MPLSBGPForwarding: []string{"eth3"}}); p == nil || len(p.Ifaces) != 1 || p.Ifaces[0].Iface != "eth3" {
		t.Fatalf("plan %+v", p)
	}
}

// The label table reaches VPP through the single writer, like LDP's entries.
func TestBGPLabelsVPP(t *testing.T) {
	d, f, _ := vppRig(t)
	fw, log, _, _ := newFwdRig(t)
	plan := &mplsAccelPlan{VPP: true, Entries: mplsDefaultEntries, Ifaces: []mplsIfPlan{{Iface: "eth1", Backend: "vpp", VPPName: "eth1"}}}
	fw.configure(mplsBackendVPP, plan)
	if err := d.connect(f); err != nil {
		t.Fatal(err)
	}
	fw.setVPP(func(p *mplsAccelPlan) (mplsAccel, error) { return newVPPMPLS(p, d) })
	m := newMainRIB(nil)
	m.Set(&Route{Proto: "connected", Prefix: pfx("10.1.0.0/24"), Ifindex: 5})
	lf := newBGPLFIB(m, mplsFwdLDP{fw})
	lf.sync([]bgpLocalLabel{{Label: 600, N: vpnRoute(t, "64501:1", "10.1.1.0/24"), NH: ip("10.1.0.2"), Out: []uint32{38}}})
	if !slices.Contains(log.ops, "kernel set 600") {
		t.Fatalf("kernel %v", log.ops)
	}
	if r := f.mpls["600/true"]; r == nil || !slices.Equal(r.Paths[0].Labels, []uint32{38}) {
		t.Fatalf("VPP %+v", r)
	}
	lf.clear()
	if f.mpls["600/true"] != nil {
		t.Fatal("VPP kept the label")
	}
	// without the kernel table the entry is listed with the reason
	lf2 := newBGPLFIB(m, &recLFIB{m: map[uint32][]lfibPath{}, fail: errors.New("no kernel MPLS table")})
	lf2.sync([]bgpLocalLabel{{Label: 601, N: prefixNLRI(pfx("10.7.0.0/16")), NH: ip("10.1.0.2")}})
	if e := lf2.entries(); len(e) != 1 || e[0].Reason != "no kernel MPLS table" {
		t.Fatalf("entries %+v", e)
	}
}

func TestCLIShowBGPLabels(t *testing.T) {
	rib := []BGPRouteStatus{
		{Family: "ipv4-vpn", RD: "64500:100", Prefix: "10.3.3.0/24", Best: true, NextHop: "0.0.0.0", From: "local", Labels: "1000", InLabel: "1000"},
		{Family: "ipv4-vpn", RD: "64501:100", Prefix: "10.1.1.0/24", Best: true, NextHop: "192.0.2.2", From: "192.0.2.2", Labels: "38", InLabel: "17"},
		{Family: "ipv4-unicast", Prefix: "10.255.0.1/32", Best: true, NextHop: "0.0.0.0", From: "local", InLabel: "imp-null"},
		{Family: "ipv4-unicast", Prefix: "10.255.1.1/32", Best: true, NextHop: "192.0.2.2", From: "192.0.2.2", Labels: "3", InLabel: "18"},
	}
	status := MPLSStatus{Waiting: "LDP is not configured", Kernel: false, KernelReason: "kernel MPLS routing (CONFIG_MPLS_ROUTING) is not available",
		Interfaces: []MPLSIfStatus{{Name: "eth1", Up: true, BGP: true}},
		Forwarding: []lfibEntry{{Label: 17, FEC: pfx("10.1.1.0/24"), RD: "64501:100", Proto: "bgp", Reason: "no kernel MPLS table",
			Paths: []lfibPath{{NextHop: ip("192.0.2.2"), Out: []uint32{38}, Iface: "eth1"}}},
			{Label: 1000, VRF: "red", Proto: "vrf"}},
		Space: []LabelOwnership{{17, labelOwnerBGPVPN}, {1000, "vrf:red"}}}
	mux := http.NewServeMux()
	j := func(path string, v any) {
		mux.HandleFunc(path, func(w http.ResponseWriter, _ *http.Request) { json.NewEncoder(w).Encode(v) })
	}
	j("/api/bgp/rib", rib)
	j("/api/vrfs", []VRFStatus{{Name: "red", RD: "64500:100"}})
	j("/api/mpls", status)
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	out := &strings.Builder{}
	c := &cliCtx{api: strings.TrimPrefix(srv.URL, "http://"), out: out, host: "asbr"}
	wantLines(t, cliRun(t, c, out, "show bgp vpnv4 unicast all labels"),
		"Network      Next Hop   In label/Out label",
		"Route Distinguisher: 64500:100 (red)",
		"10.3.3.0/24  0.0.0.0    1000/nolabel(red)",
		"Route Distinguisher: 64501:100",
		"10.1.1.0/24  192.0.2.2  17/38")
	wantLines(t, cliRun(t, c, out, "show bgp ipv4 unicast labels"),
		"10.255.0.1/32  0.0.0.0    imp-null/nolabel",
		"10.255.1.1/32  192.0.2.2  18/imp-null")
	wantLines(t, cliRun(t, c, out, "show mpls forwarding-table"),
		"% The kernel does not forward MPLS packets: kernel MPLS routing",
		"17           38              64501:100:10.1.1.0/24  eth1                192.0.2.2",
		"1000         Pop Label       vrf red",
		"% 17 (64501:100:10.1.1.0/24): not installed: no kernel MPLS table")
	wantLines(t, cliRun(t, c, out, "show mpls interfaces"), "eth1       No  No      Yes  No      Yes")
	wantLines(t, cliRun(t, c, out, "show mpls label table"), "17     bgp-vpn", "1000   vrf:red")
}

// VPNv6 everywhere VPNv4 works: option B over IPv6 sessions (IPv6 next hops,
// swap toward an IPv6 neighbor), the route-target filter, next-hop modes, a
// VRF's own route, and 6VPE option C (an IPv4-mapped next hop resolved through
// labeled unicast).
func TestBGPVPNv6Scenarios(t *testing.T) {
	m := newMainRIB(&fakeFIB{routes: map[netip.Prefix]Route{}})
	m.Set(&Route{Proto: "connected", Prefix: pfx("2001:db8:1::/64"), Ifindex: 2})
	m.Set(&Route{Proto: "connected", Prefix: pfx("2001:db8:2::/64"), Ifindex: 3})
	m.Set(&Route{Proto: "connected", Prefix: pfx("2001:db8:3::/64"), Ifindex: 4})
	b := &BGP{cfg: &BGPConfig{ASN: 64500}, mrib: m, routerID: ip("10.255.0.1"),
		dests: map[nlri]*bgpDest{}, sessions: map[*session]struct{}{}, pol: mustPolicy(t, &PolicyConfig{}), log: discardLogger(),
		peers: map[netip.Addr]*Peer{}, networks: map[netip.Prefix]bool{}, netRM: map[netip.Prefix]string{}}
	mk := func(addr, local string, as uint32) *session {
		p := &Peer{bgp: b, addr: ip(addr), ibgp: as == 64500, cfg: NeighborConfig{Address: addr, RemoteAS: as}}
		s := &session{peer: p, local6: ip(local), families: map[afiSafi]bool{famVPNv6: true}, adjOut: map[nlri]struct{}{}, qsig: make(chan struct{}, 1), refresh: true}
		p.est = s
		b.peers[p.addr] = p
		b.sessions[s] = struct{}{}
		return s
	}
	sa, sb, si := mk("2001:db8:1::2", "2001:db8:1::1", 64501), mk("2001:db8:2::2", "2001:db8:2::1", 64502), mk("2001:db8:3::2", "2001:db8:3::1", 64500)
	si.peer.cfg.NextHopSelf = true
	b.mu.Lock()
	b.updateRTFilter()
	b.mu.Unlock()

	// the route-target filter applies to VPNv6 too
	n := vpnRoute(t, "64501:100", "2001:db8:a::/48")
	from := &pathAttrs{NextHop: ip("2001:db8:1::2"), ASPath: []asSegment{{asSequence, []uint32{64501}}}, ExtCommunities: []uint64{rtOf(t, "64501:7")}}
	b.mu.Lock()
	b.addPath(sa, n, from, mplsLabelField(38, true))
	b.mu.Unlock()
	if b.dests[n] != nil {
		t.Fatal("VPNv6 route without an imported route target kept")
	}
	if r := sent(t, sa, map[nlri]sentRoute{}); r != 0 {
		t.Fatalf("refresh before any import: %d", r)
	}
	b.rtcVRF(map[uint64]bool{rtOf(t, "64501:7"): true}, 1)
	if r := sent(t, sa, map[nlri]sentRoute{}); r != 1 {
		t.Fatalf("VPNv6 route refresh requests %d, want 1", r)
	}
	b.mu.Lock()
	b.addPath(sa, n, from, mplsLabelField(38, true))
	b.mu.Unlock()

	// option B over IPv6 sessions: own label, IPv6 next hop of the session
	gotB, gotI := map[nlri]sentRoute{}, map[nlri]sentRoute{}
	sent(t, sb, gotB)
	sent(t, si, gotI)
	rb, ri := gotB[n], gotI[n]
	if rb.label < 16 || rb.label == 38 || rb.nh != ip("2001:db8:2::1") {
		t.Fatalf("to the other AS: %+v", rb)
	}
	if ri.label != rb.label || ri.nh != ip("2001:db8:3::1") {
		t.Fatalf("to iBGP with next-hop-self: %+v (eBGP got %d)", ri, rb.label)
	}
	dp := &recLFIB{m: map[uint32][]lfibPath{}}
	lf := newBGPLFIB(m, dp)
	lf.sync(b.LabelBindings())
	if p := dp.m[rb.label]; len(p) != 1 || p[0].NextHop != ip("2001:db8:1::2") || p[0].Ifindex != 2 || !slices.Equal(p[0].Out, []uint32{38}) {
		t.Fatalf("swap toward the IPv6 neighbor %+v", dp.m)
	}
	// next-hop-unchanged keeps label and next hop
	sb.peer.cfg.NextHopUnchanged = true
	b.mu.Lock()
	b.softOut(sb)
	b.mu.Unlock()
	sent(t, sb, gotB)
	if r := gotB[n]; r.label != 38 || r.nh != ip("2001:db8:1::2") {
		t.Fatalf("next-hop-unchanged %+v", r)
	}
	sb.peer.cfg.NextHopUnchanged = false
	// withdrawal frees the label and the swap
	b.mu.Lock()
	b.withdrawPath(sa, n)
	b.mu.Unlock()
	sent(t, sb, gotB)
	lf.sync(b.LabelBindings())
	if _, ok := gotB[n]; ok || len(dp.m) != 0 || len(b.LabelBindings()) != 0 {
		t.Fatalf("after withdrawal: sent %v lfib %v", gotB, dp.m)
	}
	// a VRF's own VPNv6 route keeps the VRF label
	local := vpnRoute(t, "64500:1", "2001:db8:9::/48")
	b.mu.Lock()
	b.setLocal(local, &pathAttrs{Origin: originIGP, ExtCommunities: []uint64{rtOf(t, "64500:1")}}, mplsLabelField(1000, true))
	b.mu.Unlock()
	sent(t, sb, gotB)
	if r := gotB[local]; r.label != 1000 || r.nh != ip("2001:db8:2::1") {
		t.Fatalf("local VPNv6 route %+v", r)
	}

	// 6VPE option C: an IPv4-mapped next hop through labeled unicast and LDP
	g := newMainRIB(&fakeFIB{routes: map[netip.Prefix]Route{}})
	g.Set(&Route{Proto: "connected", Prefix: pfx("10.0.0.0/24"), Ifindex: 2})
	g.Set(&Route{Proto: "ospf", Prefix: pfx("10.255.0.9/32"), NextHop: ip("10.0.0.1"), Ifindex: 2})
	g.labeler = func(fec netip.Prefix, _ netip.Addr) (uint32, bool) { return 55, fec == pfx("10.255.0.9/32") }
	g.Set(&Route{Proto: "bgp", Prefix: pfx("10.255.1.1/32"), NextHop: ip("10.255.0.9"), Labels: []uint32{77}, lu: true})
	inner := &fakeFIB{routes: map[netip.Prefix]Route{}}
	f := &vrfFIB{inner: inner, global: g, mpls: true}
	if err := f.Replace(&Route{Prefix: pfx("2001:db8:5::/48"), Proto: "bgp", Encap: "mpls", NextHop: ip("::ffff:10.255.1.1"), Labels: []uint32{2001}}); err != nil {
		t.Fatal(err)
	}
	if r := inner.routes[pfx("2001:db8:5::/48")]; !slices.Equal(r.Labels, []uint32{55, 77, 2001}) || r.NextHop != ip("10.0.0.1") || r.Ifindex != 2 {
		t.Fatalf("6VPE route %+v", r)
	}
	// option B swap of a VPNv6 route learned over IPv4 (IPv4-mapped next hop)
	lf6 := newBGPLFIB(g, &recLFIB{m: map[uint32][]lfibPath{}})
	lf6.sync([]bgpLocalLabel{{Label: 600, N: vpnRoute(t, "64501:1", "2001:db8:6::/48"), NH: ip("10.255.1.1"), Out: []uint32{42}}})
	if e := lf6.entries(); len(e) != 1 || !slices.Equal(e[0].Paths[0].Out, []uint32{55, 77, 42}) || e[0].RD != "64501:1" {
		t.Fatalf("VPNv6 swap over LU %+v", e)
	}
}

// The configuration lines the inter-AS lab (lab/interas) uses parse and render
// back unchanged.
func TestInterASConfigLines(t *testing.T) {
	text := `hostname pe1
router-id 10.255.0.1
ipv6 unicast-routing
!
interface Loopback0
 ip address 10.255.0.1 255.255.255.255
 ipv6 address 2001:db8:ff::1/128
!
interface eth1
 ip address 192.0.2.1 255.255.255.0
 mpls bgp forwarding
!
router bgp 64500
 bgp default ipv4-unicast
 no bgp default route-target filter
 no bgp fast-external-fallover
 neighbor 192.0.2.2 remote-as 64501
 neighbor 10.255.1.1 remote-as 64501
 neighbor 10.255.1.1 ebgp-multihop 255
 neighbor 10.255.1.1 update-source Loopback0
 neighbor 10.255.0.2 remote-as 64500
 neighbor 10.255.0.2 update-source Loopback0
 address-family ipv4 unicast
  network 10.255.0.1 mask 255.255.255.255
  neighbor 192.0.2.2 activate
  neighbor 192.0.2.2 send-label
  neighbor 10.255.0.2 activate
  neighbor 10.255.0.2 send-label
  neighbor 10.255.0.2 next-hop-self
 exit-address-family
 address-family ipv6 unicast
  network 2001:db8:ff::1/128
  neighbor 192.0.2.2 activate
  neighbor 192.0.2.2 send-label
  neighbor 10.255.0.2 activate
  neighbor 10.255.0.2 send-label
  neighbor 10.255.0.2 next-hop-self
 exit-address-family
 address-family vpnv4 unicast
  neighbor 10.255.1.1 activate
  neighbor 10.255.1.1 next-hop-unchanged
 exit-address-family
 address-family vpnv6 unicast
  neighbor 10.255.1.1 activate
  neighbor 10.255.1.1 next-hop-unchanged
 exit-address-family
!
end
`
	c, err := parseIOS(text)
	if err != nil {
		t.Fatal(err)
	}
	if !c.BGP.NoRTFilter || !c.BGP.NoFastExternalFallover || !slices.Equal(c.MPLSBGPForwarding, []string{"eth1"}) {
		t.Fatalf("parsed %+v", c.BGP)
	}
	nb := map[string]NeighborConfig{}
	for _, n := range c.BGP.Neighbors {
		nb[n.Address] = n
	}
	if !nb["10.255.0.2"].NextHopSelf || !nb["10.255.1.1"].NextHopUnchanged || nb["192.0.2.2"].SendLabel["ipv6"] == "" {
		t.Fatalf("neighbors %+v", nb)
	}
	c2, err := parseIOS(renderIOS(c))
	if err != nil {
		t.Fatal(err)
	}
	if a, b := renderIOS(c), renderIOS(c2); a != b {
		t.Fatalf("round trip:\n%s\n---\n%s", a, b)
	}
}

// fast-external-fallover: an interface going down resets the directly
// connected eBGP sessions over it, not multihop or iBGP ones, and not when off.
func TestBGPFastExternalFallover(t *testing.T) {
	b, sa, sb, si := labelRig(t)
	sb.peer.cfg.EBGPMultihop = 255
	conns := map[*session]net.Conn{}
	for _, s := range []*session{sa, sb, si} {
		c1, c2 := net.Pipe()
		t.Cleanup(func() { c1.Close(); c2.Close() })
		s.conn, s.ifindex, conns[s] = c1, 2, c2
	}
	closed := func(s *session) bool {
		conns[s].SetReadDeadline(time.Now().Add(50 * time.Millisecond))
		_, err := conns[s].Read(make([]byte, 1))
		return err != nil && !errors.Is(err, os.ErrDeadlineExceeded)
	}
	b.fastFallover(3) // another interface
	if closed(sa) {
		t.Fatal("reset for another interface")
	}
	b.cfg.NoFastExternalFallover = true
	b.fastFallover(2)
	if closed(sa) {
		t.Fatal("reset with no bgp fast-external-fallover")
	}
	b.cfg.NoFastExternalFallover = false
	b.fastFallover(2)
	if !closed(sa) || closed(sb) || closed(si) {
		t.Fatalf("direct eBGP reset %v, multihop %v, iBGP %v", closed(sa), closed(sb), closed(si))
	}
}

// A VPN route from an eBGP neighbor goes into the VRF with the eBGP distance (20),
// one from an iBGP neighbor with the iBGP distance (200), as on IOS; "distance bgp"
// changes both.
func TestVPNImportDistance(t *testing.T) {
	p := netip.MustParsePrefix("192.0.2.0/24")
	path := func(ebgp bool) *bgpPath {
		return &bgpPath{Attrs: &pathAttrs{}, vpn: &vpnImport{PE: netip.MustParseAddr("10.100.0.1"), Labels: []uint32{17}, EBGP: ebgp}}
	}
	b := &BGP{}
	if r := b.pathRoute(p, path(true)); r == nil || r.Distance != distEBGP {
		t.Fatalf("eBGP import: %+v, want distance %d", r, distEBGP)
	}
	if r := b.pathRoute(p, path(false)); r == nil || r.Distance != distIBGP {
		t.Fatalf("iBGP import: %+v, want distance %d", r, distIBGP)
	}
	b.cfg = &BGPConfig{Distance: &BGPDistance{External: 30, Internal: 210, Local: 220}}
	if r := b.pathRoute(p, path(true)); r.Distance != 30 {
		t.Fatalf("eBGP import with distance bgp 30 210 220: %d", r.Distance)
	}
	if r := b.pathRoute(p, path(false)); r.Distance != 210 {
		t.Fatalf("iBGP import with distance bgp 30 210 220: %d", r.Distance)
	}
}
