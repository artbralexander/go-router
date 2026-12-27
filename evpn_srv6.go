package main

import (
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strings"
)

// EVPN over SRv6 (RFC 9252 section 6, RFC 9819). The engine is that of EVPN over MPLS
// (evpn_mpls.go), which works with labels: one for known unicast of an instance, one for
// flooded frames, one per Ethernet segment, one per point-to-point service. Here a label is
// only a number inside this router that stands for a SID, or for a segment's argument, and
// evSRv6 translates at the four places where labels leave the engine:
//
//   - routes on their way to BGP (announce) and from it (receive);
//   - the encapsulation toward a PE (path, encap): H.Encaps.L2.Red, evpn_srv6_bpf.go;
//   - the devices where frames come out (rx): the kernel's End.DX2 routes deliver there.
//     The bridge behind the device then does what End.DT2U and End.DT2M say, and a SID
//     with a segment's argument has a device of its own, as a pair of labels has.
//
// A SID is announced only when the kernel has it, and a frame is only sent to a SID whose
// route stays inside the SR domain. The border is the one of all SIDs (srv6_guard.go).

const (
	evEncapSRv6 = "srv6"
	evArgBits   = 16 // Arg.FE2: the segment's number
	evSIDFirst  = 1 << 10
	evSIDLast   = 1<<20 - 1 // what a label field holds
	evSIDOwner  = "evpn"
)

func (e *EVPNInstance) srv6() bool { return e.Encapsulation == evEncapSRv6 }

// srv6Lacks says what an instance over SRv6 needs and does not have.
func (c *Config) srv6Lacks(in *EVPNInstance, p *evMPLSPlan) string {
	if c.SRv6 == nil {
		return "segment-routing srv6 is not configured"
	}
	if in.Locator == "" {
		return "no locator (segment-routing srv6 locator NAME)"
	}
	l, ok := srv6FindLoc(c.srv6Locators(), in.Locator)
	switch {
	case !ok:
		return "locator " + in.Locator + " is not defined or has no prefix"
	case !in.PointToPoint && l.Prefix.Bits()+l.Func+evArgBits > 128:
		return fmt.Sprintf("locator %s leaves less than %d bits for the ethernet segments", l.Name, evArgBits)
	case !p.PE.IsValid():
		return "no source address: configure \"encapsulation source-address\" or an IPv6 address on a loopback interface"
	case len(c.srv6Domain()) == 0:
		return "no interface is in the SR domain (\"segment-routing srv6\" on the interface)"
	}
	return ""
}

// evSIDNode is the part of the SRv6 runtime that is used here.
type evSIDNode interface {
	state() *srv6State
	setL2(who string, l []srv6L2)
	setRemote(who string, ps []netip.Prefix)
}

// evLabelUse says what a label of this PE is for.
type evLabelUse struct {
	Loc, Owner string
	Behavior   uint16
	Arg        uint32 // of a segment: its number, no SID of its own
}

// evSID is what a number stands for: a SID here (use), a SID of another PE (svc), or the
// argument of a segment (arg, and svc.Arg bits of it).
type evSID struct {
	key  evSIDKey
	refs int
}

type evSIDKey struct {
	use evLabelUse
	svc srv6Service
	arg uint32
}

// evNear is a neighbor on the way to a SID.
type evNear struct {
	Ifindex int
	Addr    netip.Addr
}

// evRoute is a route of the engine and what BGP has of it.
type evRoute struct {
	attrs *pathAttrs
	extra []byte
	sent  string
}

type evSRv6 struct {
	m     *evpnMPLS
	node  func() evSIDNode // nil while segment routing does not run
	reach func(st *srv6State, sid netip.Addr) ([]PathNH, string)

	ids    map[uint32]*evSID
	by     map[evSIDKey]uint32
	next   uint32
	in     map[nlri][]uint32 // the numbers in a received route
	out    map[nlri]*evRoute
	rx     map[string][2]uint32 // where frames to a SID, or a SID and an argument, come out
	remote bool                 // other PEs' SIDs have changed
	near   map[evNear]bool      // the neighbors on the way to them
	kept   []evNear
	warned map[string]bool
	kick   chan struct{}

	seen *srv6State // what mine was made from
	mine map[[2]string]srv6Service
}

func newEVSRv6(m *evpnMPLS) *evSRv6 {
	return &evSRv6{m: m, node: func() evSIDNode { return nil }, reach: func(*srv6State, netip.Addr) ([]PathNH, string) { return nil, "no route" },
		ids: map[uint32]*evSID{}, by: map[evSIDKey]uint32{}, next: evSIDFirst, in: map[nlri][]uint32{}, out: map[nlri]*evRoute{},
		rx: map[string][2]uint32{}, near: map[evNear]bool{}, warned: map[string]bool{}, kick: make(chan struct{}, 1)}
}

// wake has the engine look at the runtime's state again.
func (x *evSRv6) wake() {
	if x == nil {
		return
	}
	select {
	case x.kick <- struct{}{}:
	default:
	}
}

func (x *evSRv6) state() *srv6State {
	if n := x.node(); n != nil {
		return n.state()
	}
	return nil
}

func (x *evSRv6) once(key, msg string, args ...any) {
	if !x.warned[key] {
		x.warned[key] = true
		x.m.e.log.Warn(msg, args...)
	}
}

// evpnOverSRv6 connects the engine with the runtime and the routing table.
func (r *Router) evpnOverSRv6(x *evSRv6) {
	x.node = func() evSIDNode {
		if n := r.srv6.Load(); n != nil {
			return n
		}
		return nil
	}
	x.reach = func(st *srv6State, sid netip.Addr) ([]PathNH, string) {
		if why := srv6Reach(r.mrib, st, sid); why != "" {
			return nil, why
		}
		gws, _ := r.mrib.Gateways(sid, ribKey{})
		return gws, ""
	}
	r.srv6EVPN.Store(x)
}

// ---------------------------------------------------------------- numbers

// number gives a key its number and counts the user.
func (x *evSRv6) number(k evSIDKey) (uint32, bool) {
	if h, ok := x.by[k]; ok {
		x.ids[h].refs++
		return h, true
	}
	if len(x.ids) > evSIDLast-evSIDFirst {
		x.once("full", "too many SIDs in EVPN routes: the rest is not used", "sids", len(x.ids))
		return 0, false
	}
	for x.ids[x.next] != nil {
		x.step()
	}
	h := x.next
	x.step() // one that was given back is not used again soon
	x.ids[h], x.by[k] = &evSID{k, 1}, h
	x.remote = x.remote || k.svc.SID.IsValid()
	return h, true
}

func (x *evSRv6) step() {
	if x.next++; x.next > evSIDLast {
		x.next = evSIDFirst
	}
}

func (x *evSRv6) release(h uint32) {
	if s := x.ids[h]; s != nil {
		if s.refs--; s.refs <= 0 {
			delete(x.ids, h)
			delete(x.by, s.key)
			x.remote = x.remote || s.key.svc.SID.IsValid()
		}
	}
}

// local is the SID a number of this PE stands for, once the kernel has it.
func (x *evSRv6) local(h uint32) (srv6Service, bool) {
	s, st := x.ids[h], x.state()
	if s == nil || st == nil || s.key.use.Loc == "" {
		return srv6Service{}, false
	}
	if x.seen != st {
		x.seen, x.mine = st, map[[2]string]srv6Service{}
		for i := range st.SIDs {
			if l := &st.SIDs[i]; l.Installed && l.ArgVal == 0 {
				x.mine[[2]string{l.Locator, l.Owner}] = l.service()
			}
		}
	}
	svc, ok := x.mine[[2]string{s.key.use.Loc, s.key.use.Owner}]
	return svc, ok
}

// alloc is a label, or a number for a SID.
func (m *evpnMPLS) alloc(u evLabelUse) (uint32, bool) {
	if m.sr != nil {
		return m.sr.number(evSIDKey{use: u})
	}
	return m.labels.Alloc()
}

func evUse(evi uint32, loc, what string, behavior uint16) evLabelUse {
	return evLabelUse{Loc: loc, Owner: fmt.Sprintf("evi:%d:%s", evi, what), Behavior: behavior}
}

// ---------------------------------------------------------------- frames that arrive

// setRx takes the labels out of a device's plan: the kernel's routes for the SIDs deliver
// there instead, after done.
func (x *evSRv6) setRx(p *l2PWPlan) (done func()) {
	k, name := [2]uint32{p.RxLabel, p.RxESI}, p.Name
	p.RxLabel, p.RxESI, p.Rx = 0, 0, pwRxValue{}
	return func() {
		if k[0] != 0 && x.rx[name] != k {
			x.rx[name] = k
			x.push()
		}
	}
}

func (x *evSRv6) delRx(name string) {
	if _, had := x.rx[name]; had {
		delete(x.rx, name)
		x.push()
	}
}

// push tells the runtime which SIDs there should be.
func (x *evSRv6) push() {
	n := x.node()
	if n == nil {
		return
	}
	var l []srv6L2
	for _, dev := range sortedKeys(x.rx) {
		k := x.rx[dev]
		s := x.ids[k[0]]
		if s == nil {
			continue
		}
		u := s.key.use
		w := srv6L2{Loc: u.Loc, Owner: u.Owner, Behavior: u.Behavior, Iface: dev + "o"}
		if u.Behavior == sidEndDT2M {
			w.ArgLen = evArgBits
		}
		if k[1] != 0 {
			a := x.ids[k[1]]
			if a == nil || a.key.use.Arg == 0 {
				continue
			}
			w.Arg = a.key.use.Arg
		}
		l = append(l, w)
	}
	n.setL2(evSIDOwner, l)
}

// stop takes everything back that the runtime was told.
func (x *evSRv6) stop() {
	clear(x.rx)
	clear(x.ids)
	clear(x.by)
	x.push()
	x.border()
}

// segmentArg is the argument that stands for a segment of this PE.
func (m *evpnMPLS) segmentArg(esi esiID) uint32 {
	if s := m.e.mh.byESI[esi]; s != nil {
		return uint32(s.ID)
	}
	return 0
}

// counters adds what the kernel counted at the SIDs of a device.
func (m *evpnMPLS) counters(dev string) (l2PWCounters, bool) {
	c, ok := m.dp.Counters(dev)
	if m.sr == nil {
		return c, ok
	}
	if st := m.sr.state(); st != nil {
		for _, s := range st.SIDs {
			if s.Iface == dev+"o" {
				c.RxPackets, c.RxBytes, c.RxDropped = c.RxPackets+s.Packets, c.RxBytes+s.Bytes, c.RxDropped+s.Errors
			}
		}
	}
	return c, ok
}

// ---------------------------------------------------------------- frames that leave

// path is the way to a PE's SID.
func (x *evSRv6) path(h uint32) evPath {
	s, st := x.ids[h], x.state()
	switch {
	case s == nil || !s.key.svc.SID.IsValid():
		return evPath{why: "no SID"}
	case st == nil:
		return evPath{why: "segment routing over IPv6 does not run"}
	case !st.Ready:
		return evPath{why: orStr(st.Why, "segment routing over IPv6 is not ready")}
	}
	nhs, why := x.reach(st, s.key.svc.SID)
	if why != "" || len(nhs) == 0 {
		return evPath{why: "SID " + s.key.svc.SID.String() + ": " + orStr(why, "no route")}
	}
	p := evPath{svc: s.key.svc, src: st.Source, out: nhs[0].Ifindex, via: nhs[0].Addr}
	for _, n := range nhs {
		if i := uint32(n.Ifindex); !slices.Contains(p.outs, i) && len(p.outs) < evOutIfs {
			p.outs = append(p.outs, i)
		}
		if !n.Addr.IsValid() {
			n.Addr = s.key.svc.SID
		}
		x.near[evNear{n.Ifindex, n.Addr}] = true
	}
	slices.Sort(p.outs)
	return p
}

// encap is the encapsulation to a SID, with the argument of the segment the frame is from
// (RFC 9819 section 3.3).
func (x *evSRv6) encap(p evPath, labels []uint32) pwTxValue {
	v := pwTxValue{OutIf: uint32(p.out), SID: p.svc.SID, Src: p.src, OutIfs: p.outs}
	if len(labels) < 2 || p.svc.Arg == 0 {
		return v
	}
	a := x.ids[labels[1]]
	switch {
	case a == nil || a.key.svc.Arg == 0:
	case a.key.svc.Arg != p.svc.Arg:
		// the frame could come back to its segment: it is dropped (no interface)
		x.once("arg "+p.svc.SID.String(), "the lengths of a PE's argument for ethernet segments differ between its routes: broadcasts of the segment are not sent to it",
			"sid", p.svc.SID, "type3", p.svc.Arg, "type1", a.key.svc.Arg)
		v.OutIf, v.OutIfs = 0, nil
	default:
		v.SID = sidPutBits(v.SID, p.svc.Block+p.svc.Node+p.svc.Func, p.svc.Arg, a.key.arg)
	}
	return v
}

// neighbors has the kernel resolve the next routers: the programs only look them up.
func (x *evSRv6) neighbors(always bool) {
	l := slices.SortedFunc(maps.Keys(x.near), func(a, b evNear) int {
		if a.Ifindex != b.Ifindex {
			return a.Ifindex - b.Ifindex
		}
		return a.Addr.Compare(b.Addr)
	})
	if !always && slices.Equal(l, x.kept) {
		return
	}
	x.kept = l
	x.m.dp.KeepNeighbors(l)
}

// sync follows the runtime: its SIDs, and whether they are there.
func (x *evSRv6) sync() {
	x.push()
	for n, r := range x.out {
		x.send(n, r)
	}
	x.border()
}

// border tells the runtime where the other PEs' SIDs are: nobody outside may send there.
func (x *evSRv6) border() {
	n := x.node()
	if n == nil {
		x.remote = true
		return
	}
	set := map[netip.Prefix]bool{}
	for _, s := range x.ids {
		if s.key.svc.SID.IsValid() {
			set[s.key.svc.net()] = true
		}
	}
	x.remote = false
	n.setRemote(evSIDOwner, slices.Collect(maps.Keys(set)))
}

// ---------------------------------------------------------------- routes to BGP

// announce and retract stand between the engine and BGP.
func (e *EVPN) announce(n nlri, a *pathAttrs, extra []byte) {
	if e.mpls == nil || e.mpls.sr == nil {
		e.bgp.SetLocal(n, a, extra)
		return
	}
	x := e.mpls.sr
	r := x.out[n]
	if r == nil {
		r = &evRoute{}
		x.out[n] = r
	}
	r.attrs, r.extra = a, extra
	x.send(n, r)
}

func (e *EVPN) retract(n nlri) {
	if e.mpls != nil && e.mpls.sr != nil {
		r := e.mpls.sr.out[n]
		delete(e.mpls.sr.out, n)
		if r == nil || r.sent == "" {
			return
		}
	}
	e.bgp.RemoveLocal(n)
}

// send gives BGP a route with SIDs in place of the numbers, if they are there.
func (x *evSRv6) send(n nlri, r *evRoute) {
	a, extra, ok := x.withSIDs(n, r.attrs, r.extra)
	sig := ""
	if ok {
		sig = fmt.Sprint(a.NextHop, a.ExtCommunities, a.PMSI, a.PrefixSID, extra)
	}
	switch {
	case sig == r.sent:
		return
	case sig == "":
		x.m.e.bgp.RemoveLocal(n)
	default:
		x.m.e.bgp.SetLocal(n, a, extra)
	}
	r.sent = sig
}

// evImplicitNull is a label field that carries nothing of the SID (RFC 9252 section 6).
const evImplicitNull = labelImplicitNul << 4

func (x *evSRv6) withSIDs(n nlri, a *pathAttrs, extra []byte) (*pathAttrs, []byte, bool) {
	r, err := evpnFromKey(n.EVPN, extra)
	if err != nil {
		return nil, nil, false
	}
	if r.Type == evpnES {
		return a, extra, true
	}
	a = a.clone()
	if r.Type == evpnEthAD && r.EthTag == ethTagES {
		svc, ok := x.segmentService(esiID(r.ESI), esiLabelFromEC(a.ExtCommunities))
		if !ok {
			return nil, nil, false
		}
		a.PrefixSID = encodeSRv6(psidL2Service, svc)
		for i, c := range a.ExtCommunities {
			if uint16(c>>48) == ecESILabel {
				a.ExtCommunities[i] = c&^0xffffff | evImplicitNull
			}
		}
		return a, extra, true
	}
	field := r.label()
	if r.Type == evpnIMET {
		if len(a.PMSI) < 5 {
			return nil, nil, false
		}
		field = readLabel(a.PMSI[2:5])
		a.PMSI = append(appendLabel(slices.Clone(a.PMSI[:2]), evImplicitNull), a.PMSI[5:]...)
	}
	svc, ok := x.local(fieldLabel(field))
	if !ok {
		return nil, nil, false
	}
	a.PrefixSID = encodeSRv6(psidL2Service, svc)
	if r.Type != evpnIMET {
		labels := []uint32{evImplicitNull}
		if len(r.Labels) > 1 { // the VRF of the host (evpn_mpls_l3.go)
			if l3, ok := x.vrfService(fieldLabel(r.Labels[1]), r.IP.Is6()); ok {
				labels = append(labels, evImplicitNull)
				a.PrefixSID = append(a.PrefixSID, encodeSRv6(psidL3Service, l3)...)
			}
		}
		r.Labels = labels
		_, extra = r.nlri()
	}
	return a, extra, true
}

// vrfService is the SID of the VRF whose MPLS label the engine was given for it.
func (x *evSRv6) vrfService(label uint32, v6 bool) (srv6Service, bool) {
	for _, v := range x.m.e.irb.plan.VNIs {
		if v.L3Label == label && v.VRF != "" {
			return x.state().service(v.VRF, v6)
		}
	}
	return srv6Service{}, false
}

// segmentService is what the Ethernet A-D route of a segment says: the argument alone, at
// its place in the SIDs of the segment's instances (RFC 9819 section 3.1).
func (x *evSRv6) segmentService(esi esiID, h uint32) (srv6Service, bool) {
	st, s := x.state(), x.m.e.mh.byESI[esi]
	if st == nil || s == nil {
		return srv6Service{}, false
	}
	name, bridged := "", false
	for _, v := range x.m.e.sortedVNIs() {
		if s.Access[v.vni] != "" {
			name, bridged = v.mpls.plan.Loc, true
			break
		}
	}
	if !bridged {
		for _, w := range x.m.sortedWires() {
			if s.Access[w.plan.ID] != "" {
				name = w.plan.Loc
				break
			}
		}
	}
	l, ok := srv6FindLoc(st.Locators, name)
	if !ok {
		return srv6Service{}, false
	}
	svc := srv6Service{SID: netip.IPv6Unspecified(), Behavior: l.behavior(sidEndDT2M), Block: l.Block, Node: l.Node, Func: l.Func}
	if a := x.ids[h]; bridged && a != nil && a.key.use.Arg != 0 {
		svc.Arg = evArgBits
		svc.SID = sidPutBits(svc.SID, l.Block+l.Node+l.Func, evArgBits, a.key.use.Arg)
	}
	return svc, true
}

// ---------------------------------------------------------------- routes from BGP

// receive is a route as the engine reads it, with numbers for its SIDs; nil for one that
// cannot be used. done is called when the engine has taken it.
func (x *evSRv6) receive(n nlri, best *bgpPath) (out *bgpPath, done func()) {
	old := x.in[n]
	delete(x.in, n)
	if best != nil && best.src != nil {
		var hs []uint32
		if out, hs = x.withNumbers(n, best); len(hs) > 0 {
			x.in[n] = hs
		}
	}
	return out, func() {
		for _, h := range old {
			x.release(h)
		}
		if x.remote {
			x.border()
		}
	}
}

func (x *evSRv6) withNumbers(n nlri, best *bgpPath) (*bgpPath, []uint32) {
	r, err := evpnFromKey(n.EVPN, best.extra)
	if err != nil {
		return nil, nil
	}
	if r.Type == evpnES {
		return best, nil
	}
	a := best.Attrs
	if best.src.peer == nil || !best.src.peer.cfg.srv6VPN(famEVPN) || !mplsEncap(a.ExtCommunities) {
		return nil, nil
	}
	c := *best
	c.Attrs = a.clone()
	a = c.Attrs
	svc, has := a.srv6L2()
	if r.Type == evpnEthAD && r.EthTag == ethTagES {
		var h uint32
		if v, bits := evArgOf(svc, a.ExtCommunities); has && bits > 0 {
			h, _ = x.number(evSIDKey{svc: srv6Service{Arg: bits}, arg: v})
		}
		for i, ec := range a.ExtCommunities {
			if uint16(ec>>48) == ecESILabel {
				a.ExtCommunities[i] = ec&^0xffffff | uint64(h)<<4
			}
		}
		if h == 0 {
			return &c, nil
		}
		return &c, []uint32{h}
	}
	field := r.label()
	if r.Type == evpnIMET {
		if len(a.PMSI) < 5 {
			return nil, nil
		}
		field = readLabel(a.PMSI[2:5])
	}
	if !has || !svc.valid() || !evSIDFor(r.Type, svc.Behavior) {
		return nil, nil
	}
	if svc.SID = svc.restoreField(field); !sidAddr(svc.SID) {
		return nil, nil
	}
	svc.TransLen, svc.TransOff = 0, 0
	if end := svc.Block + svc.Node + svc.Func; end > 0 && r.Type == evpnIMET { // the argument comes with another route
		p, _ := svc.SID.Prefix(end)
		svc.SID = p.Addr()
	} else if r.Type != evpnIMET {
		svc.Arg = 0
	}
	h, ok := x.number(evSIDKey{svc: svc})
	if !ok {
		return nil, nil
	}
	if r.Type == evpnIMET {
		a.PMSI = append(appendLabel(slices.Clone(a.PMSI[:2]), h<<4), a.PMSI[5:]...)
	} else {
		if len(r.Labels) == 0 {
			r.Labels = []uint32{0}
		}
		r.Labels[0] = h << 4
		_, c.extra = r.nlri()
	}
	return &c, []uint32{h}
}

// evSIDFor: the behaviors a route type can have (RFC 9252 sections 6.1 to 6.3), and those
// this router does not know.
func evSIDFor(typ uint8, b uint16) bool {
	switch b {
	case sidEndDT2M, sidUDT2M:
		return typ == evpnIMET
	case sidEndDT2U, sidUDT2U, sidEndDX2, sidUDX2, sidEndDX2V, sidUDX2V:
		return typ == evpnMACIP || typ == evpnEthAD
	}
	return sidNames[b] == "" || b == sidOpaque
}

// evArgOf reads the argument for a segment out of its Ethernet A-D route.
func evArgOf(s srv6Service, ecs []uint64) (arg uint32, bits int) {
	off := s.Block + s.Node + s.Func
	if !s.valid() || s.Arg == 0 || s.Arg > 32 || off+s.Arg > 128 || evSIDFor(evpnMACIP, s.Behavior) {
		return 0, 0
	}
	if s.TransLen > 0 {
		for _, c := range ecs {
			if uint16(c>>48) == ecESILabel {
				s.SID = s.restoreField(uint32(c) & 0xffffff)
			}
		}
	}
	return sidGetBits(s.SID, off, s.Arg), s.Arg
}

// ---------------------------------------------------------------- status

// sidText is the SID behind a number.
func (x *evSRv6) sidText(h uint32) string {
	if s := x.ids[h]; s != nil && s.key.svc.SID.IsValid() {
		return s.key.svc.SID.String()
	}
	if svc, ok := x.local(h); ok {
		return svc.SID.String()
	}
	return ""
}

// shown puts the SIDs in the place of the numbers.
func (x *evSRv6) shown(st *EVPNMPLSStatus) {
	st.Encap, st.ESILabels, st.Core = evEncapSRv6, nil, nil
	for _, d := range sortedKeys(stateDomain(x.state())) {
		st.Core = append(st.Core, d)
	}
	for i := range st.Instances {
		v := &st.Instances[i]
		v.SID, v.FloodSID, v.Label, v.FloodLabel = x.sidText(v.Label), x.sidText(v.FloodLabel), 0, 0
		for j := range v.Peers {
			p := &v.Peers[j]
			p.SID, p.Label = x.sidText(p.Label), 0
			p.Transport = nil
		}
		for j := range v.MACs {
			m := &v.MACs[j]
			for _, l := range m.Labels {
				m.SIDs = append(m.SIDs, orStr(x.sidText(l), "-"))
			}
			m.Labels = nil
		}
		for j := range v.Services {
			s := &v.Services[j]
			s.SID, s.Label, s.Labels = x.sidText(s.Label), 0, nil
		}
	}
}

// stateDomain is the SR domain by interface name.
func stateDomain(st *srv6State) map[string]bool {
	m := map[string]bool{}
	if st != nil {
		for _, n := range st.Domain {
			m[n] = true
		}
	}
	return m
}

// evpnSIDs shows the SIDs of a route in the BGP table: that of the instance, and that of
// the VRF after it.
func (r *BGPRouteStatus) evpnSIDs(n nlri, x *bgpPath) {
	e, err := evpnFromKey(n.EVPN, x.extra)
	if err != nil {
		return
	}
	var sids, names []string
	add := func(s srv6Service, field uint32, err error) {
		text := ""
		if s.valid() {
			names = append(names, sidBehaviorName(s.Behavior))
			text = s.restoreField(field).String()
		}
		if err != nil {
			text = "unusable: " + err.Error()
		}
		sids = append(sids, text)
	}
	at := func(i int) uint32 {
		if i < len(e.Labels) {
			return e.Labels[i]
		}
		return 0
	}
	if s, has := x.Attrs.srv6L2(); has {
		field := at(0)
		if e.Type == evpnIMET && len(x.Attrs.PMSI) >= 5 {
			field = readLabel(x.Attrs.PMSI[2:5])
		}
		var err error
		if !s.valid() {
			err = fmt.Errorf("no usable SID in the route")
		}
		add(s, field, err)
	}
	if s, has, err := x.Attrs.srv6L3For(e.IP.Is6() || e.Type == evpnIPPrefix && e.Prefix.Addr().Is6()); has {
		add(s, at(int(b2i(e.Type == evpnMACIP))), err)
	}
	if len(sids) > 0 {
		r.SID, r.SIDBehavior = strings.Join(sids, ", "), strings.Join(names, ", ")
	}
}
