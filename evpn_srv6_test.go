package main

import (
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"
)

// The rig of EVPN over MPLS (evpn_mpls_test.go) with SRv6: each PE has a runtime with a
// locator, and frames go where the SIDs of these runtimes say.

func (r *evRig) addr(pe string) netip.Addr {
	if r.sr == nil {
		return ip(pe)
	}
	return ip("2001:db8::" + pe[strings.LastIndex(pe, ".")+1:])
}

func (r *evRig) plan(pe string, evis ...int) *evMPLSPlan {
	p := evTestPlan(pe, evis...)
	p.ID = p.PE
	if r.sr != nil {
		p.PE, p.SRv6 = r.addr(pe), true
		for i := range p.EVIs {
			p.EVIs[i].Loc = "MAIN"
		}
	}
	return p
}

func (r *evRig) overSRv6() {
	r.sr = map[string]*srv6Node{}
	n := NeighborConfig{}
	n.setAFOptions("evpn", func(o *NeighborAFOptions) { o.SRv6 = true })
	r.src = &session{peer: &Peer{cfg: n}}
	r.step = func() (busy bool) {
		for _, pe := range slices.Sorted(maps.Keys(r.sr)) {
			r.sr[pe].sync()
			if n := r.nodes[pe]; n != nil {
				select {
				case <-n.e.mpls.sr.kick:
					n.e.mpls.sr.sync()
					n.e.mpls.flush()
					busy = true
				default:
				}
				n.e.mpls.sr.neighbors(false) // as EVPN.Run does
			}
		}
		return busy
	}
}

// evSRLinks has the devices of a PE as interfaces.
type evSRLinks struct {
	*fakeSRv6
	ev  *evFake
	idx map[string]int
}

func (f *evSRLinks) Links() map[string]srv6Link {
	out := f.fakeSRv6.Links()
	for n, p := range f.ev.pws {
		n += "o"
		if f.idx[n] == 0 {
			f.idx[n] = 100 + len(f.idx)
		}
		out[n] = srv6Link{Index: f.idx[n], MTU: 1500, Up: p.Up}
	}
	return out
}

func (r *evRig) addSRv6(pe string, i int, e *EVPN, ev *evFake) {
	s := newSRv6(&evSRLinks{newFakeSRv6(), ev, map[string]int{}}, newSRv6Alloc(""))
	s.log = discardLogger()
	s.configure(srv6Want{Locators: []srv6Loc{testLoc("MAIN", fmt.Sprintf("fc00:0:%d::/48", i+1), i == 1)}, Source: r.addr(pe), Domain: []string{"eth0"}})
	x := e.mpls.sr
	x.node = func() evSIDNode { return s }
	x.reach = func(st *srv6State, sid netip.Addr) ([]PathNH, string) {
		for to, n := range r.sr {
			if n.want.Locators[0].Prefix.Contains(sid) {
				if to == pe {
					return nil, "it is in this router's locator MAIN"
				}
				if r.lost[to] {
					break
				}
				return []PathNH{{Ifindex: 2, Addr: ip("fe80::1")}, {Ifindex: 3}}, ""
			}
		}
		return nil, "no route to it but a default route"
	}
	s.subscribe(x.wake)
	s.sync()
	r.sr[pe] = s
}

// arriveSID is where a frame to a SID comes out.
func (r *evRig) arriveSID(tx pwTxValue) (pe string, pw l2PWPlan) {
	if tx.OutIf == 0 {
		return "", l2PWPlan{} // dropped at the sender
	}
	for pe, n := range r.sr {
		for _, s := range n.state().SIDs {
			if s.Installed && s.Match.Contains(tx.SID) && s.Iface != "" {
				if tx.Src == r.addr(pe) || !slices.Equal(tx.OutIfs, []uint32{2, 3}) {
					r.t.Errorf("encapsulation %+v to %s", tx, pe)
				}
				return pe, r.ev[pe].pws[strings.TrimSuffix(s.Iface, "o")]
			}
		}
	}
	r.t.Errorf("nobody has the SID %s", tx.SID)
	return "", l2PWPlan{}
}

func TestEVPNSRv6Multihoming(t *testing.T)      { evTestMultihoming(t, true) }
func TestEVPNSRv6SetPlanAndStop(t *testing.T)   { evTestPlanAndStop(t, true) }
func TestEVPNSRv6VPWSAllActive(t *testing.T)    { evTestWireAllActive(t, true) }
func TestEVPNSRv6VPWSSingleActive(t *testing.T) { evTestWireSingleActive(t, true) }
func TestEVPNSRv6VPWSAnyOrder(t *testing.T)     { evTestWireAnyOrder(t, true) }

func TestEVPNSRv6Basic(t *testing.T) {
	r := newEVRigOver(t, true, []string{vA, vB, vC}, nil)
	r.wantFlood("start", vA, "s1", vA+" po1", vB+" po1", vB+" s1", vC+" po1", vC+" s1")
	r.hear(vA, "s1", mhHost)
	r.poll(2 * time.Second)
	r.wantAt("learned", vB, vA+" s1")
	r.wantAt("learned", vC, vA+" s1")

	// what is on the wire (RFC 9252 section 6, RFC 9819)
	b := r.bgp[vA]
	seen := map[uint8]bool{}
	for n, d := range b.dests {
		if n.Fam != famEVPN || d.best == nil {
			continue
		}
		e, err := evpnFromKey(n.EVPN, d.best.extra)
		if err != nil {
			t.Fatal(err)
		}
		seen[e.Type] = true
		s, ok := d.best.Attrs.srv6L2()
		if !ok || d.best.Attrs.NextHop != r.addr(vA) {
			t.Fatalf("%s: %+v", n, d.best.Attrs)
		}
		if l := s.Block + s.Node + s.Func; l != 64 || s.TransLen != 0 || !pfx("fc00:0:1::/48").Contains(s.SID) {
			t.Errorf("%s: %+v", n, s)
		}
		switch e.Type {
		case evpnIMET:
			if s.Behavior != sidEndDT2M || s.Arg != 16 || readLabel(d.best.Attrs.PMSI[2:]) != evImplicitNull {
				t.Errorf("%s: %+v, tunnel %x", n, s, d.best.Attrs.PMSI)
			}
		case evpnMACIP:
			if s.Behavior != sidEndDT2U || s.Arg != 0 || !slices.Equal(e.Labels, []uint32{evImplicitNull}) {
				t.Errorf("%s: %+v, labels %v", n, s, e.Labels)
			}
		}
	}
	if !seen[evpnIMET] || !seen[evpnMACIP] {
		t.Errorf("routes %v", seen)
	}

	// the runtime knows the SIDs of the others: nobody outside may send there
	if g := r.sr[vA].dp.(*evSRLinks).guard; !strings.Contains(g, "fc00:0:2::/48") || !strings.Contains(g, "fc00:0:3::/48") {
		t.Errorf("border %s", g)
	}
	if l := r.ev[vB].near; !slices.Equal(l, []evNear{{2, ip("fe80::1")}, {3, r.sr[vA].state().Locators[0].sid(0x40)}, {3, r.sr[vA].state().Locators[0].sid(0x41)}, {3, r.sr[vC].state().Locators[0].sid(0x40)}}) {
		t.Errorf("neighbors %v", l)
	}

	r.lost[vA] = true
	r.nodes[vB].e.mpls.flush()
	r.wantAt("no path", vB)
	r.wantFlood("no path", vB, "s1", vB+" po1", vC+" po1", vC+" s1")
	if st := r.nodes[vB].e.MPLSStatus(); !strings.Contains(st.Instances[0].Peers[0].Reason, "no route to it") {
		t.Errorf("%+v", st.Instances[0].Peers)
	}
	r.lost[vA] = false
	r.nodes[vB].e.mpls.flush()
	r.wantAt("path again", vB, vA+" s1")
	n := r.ev[vB].writes
	r.nodes[vB].e.mpls.flush()
	r.sync()
	if r.ev[vB].writes != n {
		t.Errorf("an unchanged routing table writes %d times", r.ev[vB].writes-n)
	}

	// SIDs in the place of numbers
	st := r.nodes[vB].e.MPLSStatus()
	x := st.Instances[0]
	if x.Label != 0 || x.SID != "fc00:0:2:e001::" && x.SID != "fc00:0:2:e000::" || x.Peers[0].SID == "" || len(x.MACs) != 1 || len(x.MACs[0].SIDs) != 1 || st.Encap != "srv6" {
		t.Errorf("status %+v", st)
	}

	// the host moves
	r.age(vA, mhHost)
	r.hear(vC, "po1", mhHost)
	r.poll(4 * time.Second)
	r.wantAt("moved", vA, vC+" po1")
	r.wantAt("moved", vB, vC+" po1")

	// A's segment routing stops: its routes go, and come back
	node := r.nodes[vA].e.mpls.sr.node
	r.nodes[vA].e.mpls.sr.node = func() evSIDNode { return nil }
	r.nodes[vA].e.mpls.sr.wake()
	r.sync()
	r.wantFlood("A without SIDs", vB, "s1", vB+" po1", vC+" po1", vC+" s1")
	r.wantAt("A without SIDs", vA)
	r.nodes[vA].e.mpls.sr.node = node
	r.nodes[vA].e.mpls.sr.wake()
	r.sync()
	r.wantFlood("A with SIDs", vB, "s1", vA+" po1", vA+" s1", vB+" po1", vC+" po1", vC+" s1")

	// nothing is left of PEs that go away
	r.off[vA], r.off[vC] = true, true
	r.sync()
	if x := r.nodes[vB].e.mpls.sr; len(r.ev[vB].nhs) != 0 || len(x.ids) != 2 || len(x.in) != 0 {
		t.Errorf("left: %v, %d numbers, %d routes", r.ev[vB].nhs, len(x.ids), len(x.in))
	}
	if g := r.sr[vB].remote[evSIDOwner]; len(g) != 0 {
		t.Errorf("border %v", g)
	}
}

// Routes this PE must not use, and how much of a SID a route may carry in its label field.
func TestEVPNSRv6Received(t *testing.T) {
	r := newEVRigOver(t, true, []string{vA, vB}, nil)
	e := r.nodes[vA].e
	rt := routeTarget(65000, mhVNI)
	good := srv6Service{SID: ip("fc00:0:2:77::"), Behavior: sidEndDT2U, Block: 32, Node: 16, Func: 16}
	with := func(f func(s *srv6Service)) []byte {
		s := good
		f(&s)
		return encodeSRv6(psidL2Service, s)
	}
	mp := &session{peer: &Peer{}}
	for name, x := range map[string]struct {
		sid   []byte
		label uint32
		ecs   []uint64
		nh    string
		src   *session
		want  string
	}{
		"plain":             {with(func(*srv6Service) {}), evImplicitNull, nil, "", nil, "fc00:0:2:77::"},
		"uDT2U":             {with(func(s *srv6Service) { s.Behavior = sidUDT2U }), evImplicitNull, nil, "", nil, "fc00:0:2:77::"},
		"unknown behavior":  {with(func(s *srv6Service) { s.Behavior = 999 }), evImplicitNull, nil, "", nil, "fc00:0:2:77::"},
		"no structure":      {with(func(s *srv6Service) { s.Block, s.Node, s.Func = 0, 0, 0 }), evImplicitNull, nil, "", nil, "fc00:0:2:77::"},
		"transposed":        {with(func(s *srv6Service) { s.SID, s.TransLen, s.TransOff = ip("fc00:0:2::"), 16, 48 }), 0x007800, nil, "", nil, "fc00:0:2:78::"},
		"transposed, 24":    {with(func(s *srv6Service) { s.SID, s.Func, s.TransLen, s.TransOff = ip("fc00:0:2::"), 24, 24, 48 }), 0x123456, nil, "", nil, "fc00:0:2:1234:5600::"},
		"End.DT2M":          {with(func(s *srv6Service) { s.Behavior = sidEndDT2M }), evImplicitNull, nil, "", nil, ""},
		"End.DT46":          {with(func(s *srv6Service) { s.Behavior = sidEndDT46 }), evImplicitNull, nil, "", nil, ""},
		"no SID":            {with(func(s *srv6Service) { s.SID = netip.IPv6Unspecified() }), evImplicitNull, nil, "", nil, ""},
		"multicast":         {with(func(s *srv6Service) { s.SID = ip("ff02::1") }), evImplicitNull, nil, "", nil, ""},
		"link-local":        {with(func(s *srv6Service) { s.SID = ip("fe80::1") }), evImplicitNull, nil, "", nil, ""},
		"MPLS":              {nil, 500 << 4, nil, "", nil, ""},
		"an L3 service":     {encodeSRv6L3(good), evImplicitNull, nil, "", nil, ""},
		"VXLAN":             {with(func(*srv6Service) {}), evImplicitNull, []uint64{encapVXLAN()}, "", nil, ""},
		"IPv4 next hop":     {with(func(*srv6Service) {}), evImplicitNull, nil, vB, nil, ""},
		"our own next hop":  {with(func(*srv6Service) {}), evImplicitNull, nil, "2001:db8::1", nil, ""},
		"neighbor not told": {with(func(*srv6Service) {}), evImplicitNull, nil, "", mp, ""},
		"our own locator":   {with(func(s *srv6Service) { s.SID = ip("fc00:0:1:40::") }), evImplicitNull, nil, "", nil, "-"},
	} {
		src := x.src
		if src == nil {
			src = r.src
		}
		n, extra := (&evpnRoute{Type: evpnMACIP, RD: rdIP(ip(vB), 9), MAC: hwaddr(mhHost), Labels: []uint32{x.label}}).nlri()
		e.process(evpnEvent{n, &bgpPath{src: src, Attrs: &pathAttrs{NextHop: ip(orStr(x.nh, "2001:db8::2")), ExtCommunities: append(x.ecs, rt), PrefixSID: x.sid}, extra: extra}})
		got := ""
		if id := r.ev[vA].macs[mhVNI][mhHost]; id != 0 {
			got = "-"
			if v := r.ev[vA].nhs[id]; v != nil {
				got = v.SID.String()
			}
		}
		if got != x.want {
			t.Errorf("%s: frames go to %q, want %q", name, got, x.want)
		}
		e.process(evpnEvent{n, nil})
		if len(r.ev[vA].macs[mhVNI]) != 0 || len(e.mpls.sr.ids) != 2+1 { // its own two, and that of B's floods
			t.Errorf("%s: left %v, %d numbers", name, r.ev[vA].macs, len(e.mpls.sr.ids))
		}
	}
}

// The argument of a segment, as other routers may send it (RFC 9819 section 3.3).
func TestEVPNSRv6SegmentArgument(t *testing.T) {
	r := newEVRigOver(t, true, []string{vA}, map[string]mhSegPlan{vA: prefSeg(100)})
	e := r.nodes[vA].e
	pe := ip("2001:db8::9")
	rt := routeTarget(65000, mhVNI)
	seg := esiID(mhTestESI)
	send := func(imetArg int, ad *srv6Service, ec uint64) pwTxValue {
		t.Helper()
		imet, _ := (&evpnRoute{Type: evpnIMET, RD: rdIP(ip(vB), 9), IP: pe}).nlri()
		s := srv6Service{SID: ip("fc00:0:9:41::"), Behavior: sidEndDT2M, Block: 32, Node: 16, Func: 16, Arg: imetArg}
		e.process(evpnEvent{imet, &bgpPath{src: r.src, Attrs: &pathAttrs{NextHop: pe, ExtCommunities: []uint64{rt}, PMSI: pmsiIngressReplication(evImplicitNull, pe), PrefixSID: encodeSRv6(psidL2Service, s)}}})
		n, extra := (&evpnRoute{Type: evpnEthAD, RD: rdIP(ip(vB), 1), ESI: seg, EthTag: ethTagES, Labels: []uint32{0}}).nlri()
		a := &pathAttrs{NextHop: pe, ExtCommunities: []uint64{rt, esiLabelEC(false) | ec}}
		if ad != nil {
			a.PrefixSID = encodeSRv6(psidL2Service, *ad)
		}
		e.process(evpnEvent{n, &bgpPath{src: r.src, Attrs: a, extra: extra}})
		e.mh.run()
		e.mpls.syncFilter()
		x := e.mpls.sr
		x.reach = func(*srv6State, netip.Addr) ([]PathNH, string) {
			return []PathNH{{Ifindex: 2, Addr: ip("fe80::1")}}, ""
		}
		e.mpls.flush()
		for _, p := range r.ev[vA].pws {
			if p.EV == evFloodTx {
				if v, ok := p.ESITx[1]; ok {
					return v
				}
				return p.Tx
			}
		}
		t.Fatal("no device for floods")
		return pwTxValue{}
	}
	arg := func(sid string, bits, tl, to int) *srv6Service {
		return &srv6Service{SID: ip(sid), Behavior: sidEndDT2M, Block: 32, Node: 16, Func: 16, Arg: bits, TransLen: tl, TransOff: to}
	}
	for name, x := range map[string]struct {
		imet int
		ad   *srv6Service
		ec   uint64
		want string // "": dropped
	}{
		"argument":             {16, arg("::beef:0:0:0", 16, 0, 0), evImplicitNull, "fc00:0:9:41:beef::"},
		"argument in the ESI":  {16, arg("::", 16, 16, 64), 0xbee100, "fc00:0:9:41:bee1::"},
		"no route per segment": {16, nil, evImplicitNull, "fc00:0:9:41::"},
		"none in type 3":       {0, arg("::beef:0:0:0", 16, 0, 0), evImplicitNull, "fc00:0:9:41::"},
		"none in type 1":       {16, arg("::", 0, 0, 0), evImplicitNull, "fc00:0:9:41::"},
		"they differ":          {16, arg("::beef:0:0:0", 24, 0, 0), evImplicitNull, ""},
	} {
		v := send(x.imet, x.ad, x.ec)
		got := v.SID.String()
		if v.OutIf == 0 {
			got = ""
		}
		if got != x.want {
			t.Errorf("%s: broadcasts of the segment go to %q, want %q", name, got, x.want)
		}
	}

	// and what this PE says of its own
	for n, d := range r.bgp[vA].dests {
		x, _ := evpnFromKey(n.EVPN, nil)
		if x == nil || x.Type != evpnEthAD || x.EthTag != ethTagES || d.best == nil {
			continue
		}
		s, ok := d.best.Attrs.srv6L2()
		want := *arg("::1:0:0:0", 16, 0, 0)
		want.Block, want.Node = 24, 24 // the structure of our locator
		if !ok || s != want || esiLabelFromEC(d.best.Attrs.ExtCommunities) != labelImplicitNul {
			t.Errorf("%s: %+v %x", n, s, d.best.Attrs.ExtCommunities)
		}
		return
	}
	t.Error("no Ethernet A-D route of the segment")
}
