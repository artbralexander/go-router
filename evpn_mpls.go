package main

import (
	"fmt"
	"log/slog"
	"maps"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"time"
)

// EVPN over MPLS (RFC 7432). The engine is the one of VXLAN: MAC routes, mobility,
// Ethernet segments and the election do not depend on the encapsulation. A second EVPN
// value runs it for the MPLS instances, with this type for what differs:
//
//   - labels instead of a VNI. Each instance has one for known unicast and one for
//     flooded frames, each Ethernet segment one that is added under the flood label to
//     frames that came from the segment (split horizon, RFC 7432 section 8.3);
//   - route targets alone decide which instances use a route;
//   - a label switched path to every PE, from the RIB (LDP, BGP labeled unicast, or a
//     direct neighbor), followed as it changes;
//   - a dataplane of eBPF programs (evpn_mpls_bpf.go) next to the pseudowires' one.
//
// Everything runs under EVPN.mu.

// evDataplane is what an instance needs of the kernel, besides mhDataplane. The devices
// are plans like those of pseudowires (l2vpn_dp.go).
type evDataplane interface {
	SetCore(ifaces []string) error
	SetBridge(b l2BridgePlan) error
	DelBridge(id int) error
	SetPW(p l2PWPlan) error
	DelPW(name string) error
	Counters(pw string) (l2PWCounters, bool)
	// SetNexthop programs the encapsulation toward one PE and label; nil removes it and
	// frames for it are dropped.
	SetNexthop(id uint32, v *pwTxValue) error
	// SetNHGroup spreads flows over next hops; an empty one drops, nil removes it.
	SetNHGroup(id uint32, members []uint32) error
	// SetXconnect joins an interface and a device of a point-to-point service.
	SetXconnect(ac, pw string) error
	DelXconnect(ac string) error
	ACUp(name string) bool
	ACIndex(name string) int
	// SetMAC puts a MAC behind the instance's unicast port, to a next hop or group.
	SetMAC(evi uint32, mac []byte, id uint32) error
	DelMAC(evi uint32, mac []byte) error
	NexthopCounters(id uint32) l2PWCounters
	// SetSegments sets the split horizon and the flooding of the segments' ports.
	SetSegments(ports []evESPort) error
	SetLease(until time.Time) error
	// KeepNeighbors has the kernel resolve the next routers toward SIDs (evpn_srv6.go).
	KeepNeighbors(l []evNear)
	// Close removes everything.
	Close()
}

// evPort says what a device of an instance is for.
type evPort uint8

const (
	evNone     evPort = iota
	evMain            // known unicast, both directions
	evFlood           // frames the others flooded; or, with RxESI, those of one segment
	evFloodTx         // floods to one PE
	evWirePort        // a point-to-point service (evpn_vpws.go)
)

// evESPort is the access port of a local segment in an instance.
type evESPort struct {
	Port   string
	Flood  bool   // this PE is the designated forwarder
	Source uint32 // names the segment in l2PWPlan.ESITx: frames from the port are of it
	Block  string // the device of the segment's own frames: never back to the port
	// the device where flooded frames come out: to the port only while the daemon lives
	Flooded string
}

// evInst is the MPLS side of an instance.
type evInst struct {
	plan  evInstPlan
	uni   uint32 // label of known unicast (types 1 and 2)
	bum   uint32 // label of flooded frames (type 3)
	imets map[nlri]*evImet
	tx    map[netip.Addr]*evTx
	esi   map[esiID]string // the devices of the segments' frames
	gone  l2PWCounters     // sent to next hops that are not used any more
}

// evTx is the flood device toward a PE.
type evTx struct {
	name string
	plan l2PWPlan
	why  string
	up   bool
}

type evNHKey struct {
	evi   uint32
	pe    netip.Addr
	label uint32
}

type evNexthop struct {
	id    uint32
	refs  int
	value *pwTxValue
}

type evGroup struct {
	keys []evNHKey
	sent []uint32
}

type evpnMPLS struct {
	e         *EVPN
	sr        *evSRv6 // over SRv6 (evpn_srv6.go): the labels here are numbers for SIDs
	dp        evDataplane
	labels    interface{ Alloc() (uint32, bool) }
	free      func(uint32)
	transport func(netip.Addr) []PathNH
	subscribe func() (<-chan struct{}, func())
	core      func() []string

	nhs      map[evNHKey]*evNexthop
	nextID   uint32
	groups   map[uint32]*evGroup
	esi      map[esiID]uint32 // the labels of the segments here
	names    map[string]bool  // numbered devices in use
	pws      map[string]l2PWPlan
	bridges  map[int]l2BridgePlan
	coreSet  []string
	segments []evESPort
	paths    map[evPathKey]evPath // of this pass
	errs     map[string]string

	wires      map[uint32]*evWire // point-to-point services (evpn_vpws.go)
	wireRoutes map[nlri]wireRoute
	wireSeq    uint64
}

// evPath is the way to a PE.
type evPath struct {
	out  int
	via  netip.Addr
	push []uint32
	why  string // not reachable
	// over SRv6
	svc  srv6Service
	src  netip.Addr
	outs []uint32
}

// evPathKey: over SRv6 each SID has a way of its own.
type evPathKey struct {
	pe    netip.Addr
	label uint32
}

const (
	// evMaxTransport leaves room for the service label and the segment's
	evMaxTransport  = evMaxLabels - 2
	l2AttrC         = 4 // Layer 2 Attributes: control word wanted
	ecL2Attr        = 0x0604
	tunnelEncapMPLS = 10
	evNoPath        = "no labelled path to the PE"
)

// fieldLabel reads the label out of a 3-octet label field, whose low 4 bits are not
// part of it. With VXLAN the whole field is the VNI.
func fieldLabel(f uint32) uint32 { return f >> 4 }

func (v *evpnVNI) labelField() uint32 {
	if v.mpls != nil {
		return v.mpls.uni << 4
	}
	return v.vni
}

func (e *EVPN) encapEC() []uint64 {
	if e.mpls != nil {
		return nil // MPLS is what no community means, and what IOS sends
	}
	return []uint64{encapVXLAN()}
}

// mplsEncap: a route is for MPLS, by its encapsulation communities (RFC 8365 section 5.1.3).
func mplsEncap(ecs []uint64) bool {
	other := false
	for _, c := range ecs {
		if uint16(c>>48) == ecEncapsulation {
			if uint16(c) == tunnelEncapMPLS {
				return true
			}
			other = true
		}
	}
	return !other
}

// evpnLabelShown is the label field of a route as show commands print it.
func evpnLabelShown(f uint32, ecs []uint64) uint32 {
	if mplsEncap(ecs) {
		return fieldLabel(f)
	}
	return f
}

func esiLabelFromEC(ecs []uint64) uint32 {
	for _, c := range ecs {
		if uint16(c>>48) == ecESILabel {
			return fieldLabel(uint32(c) & 0xffffff)
		}
	}
	return 0
}

func l2AttrEC(flags, mtu uint16) uint64 {
	return uint64(ecL2Attr)<<48 | uint64(flags)<<32 | uint64(mtu)<<16
}

func l2AttrFromEC(ecs []uint64) (flags, mtu uint16, ok bool) {
	for _, c := range ecs {
		if uint16(c>>48) == ecL2Attr {
			return uint16(c >> 32), uint16(c >> 16), true
		}
	}
	return 0, 0, false
}

// newEVPNMPLS makes the instance for a plan. dp also implements mhDataplane.
func newEVPNMPLS(p *evMPLSPlan, b *BGP, dp evpnDataplane, ev evDataplane, labels labelOwnerView) *EVPN {
	e := newEVPNEngine(&EVPNConfig{}, b, p.PE, p.ID, dp)
	e.log = slog.With("proto", "evpn", "encapsulation", map[bool]string{true: evEncapSRv6, false: "mpls"}[p.SRv6])
	m := &evpnMPLS{e: e, dp: ev, labels: labels, free: labels.Free, nhs: map[evNHKey]*evNexthop{}, groups: map[uint32]*evGroup{},
		esi: map[esiID]uint32{}, names: map[string]bool{}, pws: map[string]l2PWPlan{}, bridges: map[int]l2BridgePlan{}, errs: map[string]string{},
		wires: map[uint32]*evWire{}, wireRoutes: map[nlri]wireRoute{},
		transport: func(netip.Addr) []PathNH { return nil }, core: func() []string { return nil }}
	e.mpls = m
	if p.SRv6 {
		m.sr = newEVSRv6(m)
		m.free = m.sr.release
	}
	e.mh.member = &mhLinksMPLS
	for _, x := range p.EVIs {
		m.add(x)
	}
	m.setWires(p.Wires)
	b.mu.Lock()
	b.onEVPNMPLS = e.enqueue
	b.mu.Unlock()
	return e
}

func (m *evpnMPLS) add(x evInstPlan) *evpnVNI {
	v := newEVPNVNI(x.ID)
	v.mpls = &evInst{imets: map[nlri]*evImet{}, tx: map[netip.Addr]*evTx{}, esi: map[esiID]string{}}
	m.apply(v, x)
	var ok1, ok2 bool
	v.mpls.uni, ok1 = m.alloc(evUse(x.ID, x.Loc, "unicast", sidEndDT2U))
	v.mpls.bum, ok2 = m.alloc(evUse(x.ID, x.Loc, "flood", sidEndDT2M))
	if !ok1 || !ok2 {
		m.e.log.Error("no MPLS labels left: the instance cannot run", "evi", x.ID)
		m.errs["labels of instance "+strconv.Itoa(int(x.ID))] = "none left"
	}
	m.e.vnis[x.ID] = v
	return v
}

func (m *evpnMPLS) apply(v *evpnVNI, x evInstPlan) {
	v.mpls.plan = x
	v.rd, v.exportRT, v.ports = x.RD, x.Exp, x.ACs
	v.bridge, v.vxlan = l2BridgeName(x.Bridge), evMainName(x.ID)+"i"
	v.importRT = map[uint64]bool{}
	for _, rt := range x.Imp {
		v.importRT[rt] = true
	}
}

func evMainName(evi uint32) string  { return fmt.Sprintf("l2ev%d", evi) }
func evFloodName(evi uint32) string { return fmt.Sprintf("l2eb%d", evi) }

// deviceName finds a free name for a device of which there can be many.
func (m *evpnMPLS) deviceName(prefix string) string {
	for i := 0; ; i++ {
		if n := prefix + strconv.Itoa(i); !m.names[n] {
			m.names[n] = true
			return n
		}
	}
}

// start brings an instance's bridge and devices up and announces it.
func (m *evpnMPLS) start(v *evpnVNI) {
	x := &v.mpls.plan
	m.syncBridge(v)
	m.setPW(l2PWPlan{VPP: x.VPP, Name: evMainName(v.vni), EV: evMain, EVI: v.vni, Bridge: x.Bridge, MTU: x.MTU, Up: true,
		RxLabel: v.mpls.uni, Rx: pwRxValue{CW: x.CW}})
	m.setPW(l2PWPlan{VPP: x.VPP, Name: evFloodName(v.vni), EV: evFlood, EVI: v.vni, Bridge: x.Bridge, MTU: x.MTU, Up: true,
		RxLabel: v.mpls.bum, Rx: pwRxValue{CW: x.CW}})
	m.note("instance "+strconv.Itoa(int(v.vni)), m.e.dp.EnsureVNI(v, m.e.vtep))
	m.e.log.Info("evpn instance up", "evi", v.vni, "rd", v.rd, "bridge-domain", x.Bridge, "label", v.mpls.uni, "flood-label", v.mpls.bum, "ports", v.ports)
	m.e.announce(m.e.imetNLRI(v), m.e.attrs(v, true), nil)
}

func (m *evpnMPLS) syncBridge(v *evpnVNI) {
	x := &v.mpls.plan
	b := l2BridgePlan{VPP: x.VPP, ID: x.Bridge, Interfaces: x.ACs, Aging: x.Aging, Routed: x.Routed}
	m.bridges[x.Bridge] = b
	m.note(fmt.Sprintf("bridge-domain %d", x.Bridge), m.dp.SetBridge(b))
}

// note keeps an error until the same step succeeds; it is logged once.
func (m *evpnMPLS) note(what string, err error) {
	if err == nil {
		if m.errs[what] != "" {
			m.e.log.Info("works again", "what", what)
			delete(m.errs, what)
		}
		return
	}
	if m.errs[what] != err.Error() {
		m.e.log.Warn(what, "err", err)
		m.errs[what] = err.Error()
	}
}

func (m *evpnMPLS) setPW(p l2PWPlan) {
	if old, had := m.pws[p.Name]; had && planEqual(old, p) && evPlanEqual(old, p) && m.errs[p.Name] == "" {
		return
	}
	m.pws[p.Name] = p
	m.putPW(p)
}

func (m *evpnMPLS) putPW(p l2PWPlan) {
	if m.sr != nil {
		defer m.sr.setRx(&p)() // when the device is there
	}
	m.note(p.Name, m.dp.SetPW(p))
}

func evPlanEqual(a, b l2PWPlan) bool {
	return slices.Equal(a.NHs, b.NHs) && a.EV == b.EV && a.EVI == b.EVI && a.RxESI == b.RxESI && maps.EqualFunc(a.ESITx, b.ESITx, pwTxEqual)
}

func pwTxEqual(a, b pwTxValue) bool {
	return a.OutIf == b.OutIf && a.NextHop == b.NextHop && a.CW == b.CW && a.PushTCI == b.PushTCI && a.TTL == b.TTL && slices.Equal(a.Labels, b.Labels) &&
		a.SID == b.SID && a.Src == b.Src && slices.Equal(a.OutIfs, b.OutIfs)
}

func (m *evpnMPLS) delPW(name string) {
	if _, had := m.pws[name]; had {
		delete(m.pws, name)
		delete(m.names, name)
		delete(m.errs, name)
		m.e.warn("remove "+name, m.dp.DelPW(name))
		if m.sr != nil {
			m.sr.delRx(name)
		}
	}
}

// remove ends an instance: its routes, those of others in it, and its devices.
func (m *evpnMPLS) remove(v *evpnVNI) {
	e := m.e
	if v.gw != nil {
		v.gw.unpair() // evpn_multisite.go
	}
	e.gates.setPEs(v.mpls.plan.Bridge, nil)
	e.irb.forget(v)
	for mac := range v.local {
		e.dropLocal(v, mac)
	}
	for a, h := range v.hosts {
		e.dropHost(v, a, h)
	}
	for k, p := range e.progs {
		if k.vni != v.vni {
			continue
		}
		delete(e.progs, k)
		if u := slices.DeleteFunc(slices.Clone(e.used[k.n]), func(x uint32) bool { return x == v.vni }); len(u) > 0 {
			e.used[k.n] = u
		} else {
			delete(e.used, k.n)
		}
		e.unprogram(k.n, p)
	}
	for k := range e.mh.groups {
		if k.vni == v.vni {
			e.mh.setGroup(v, k, nil, false)
		}
	}
	for mac := range v.fdb { // synchronized entries on a segment's port
		e.setFDB(v, mac, evpnFDB{})
	}
	e.retract(e.imetNLRI(v))
	for _, n := range v.mpls.esi {
		m.delPW(n)
	}
	m.delPW(evFloodName(v.vni))
	m.delPW(evMainName(v.vni))
	x := v.mpls.plan
	delete(m.bridges, x.Bridge)
	delete(m.errs, fmt.Sprintf("bridge-domain %d", x.Bridge))
	delete(m.errs, "instance "+strconv.Itoa(int(v.vni)))
	delete(m.errs, "labels of instance "+strconv.Itoa(int(v.vni)))
	e.warn("remove bridge-domain", m.dp.DelBridge(x.Bridge))
	for _, l := range []uint32{v.mpls.uni, v.mpls.bum} {
		if l != 0 {
			m.free(l)
		}
	}
	delete(e.vnis, v.vni)
	e.log.Info("evpn instance removed", "evi", v.vni)
}

// SetPlan gives a running instance a changed configuration: instances that stay as they
// are do not notice. The caller replays BGP's routes.
func (e *EVPN) SetPlan(p *evMPLSPlan, mh mhPlan) {
	e.mu.Lock()
	defer e.mu.Unlock()
	m := e.mpls
	want := map[uint32]evInstPlan{}
	for _, x := range p.EVIs {
		want[x.ID] = x
	}
	for _, v := range e.sortedVNIs() {
		x, ok := want[v.vni]
		old := v.mpls.plan
		if !ok || old.RD != x.RD || old.CW != x.CW || old.Loc != x.Loc || old.Bridge != x.Bridge || old.MTU != x.MTU || old.VPP != x.VPP || !slices.Equal(old.Exp, x.Exp) || !slices.Equal(old.Imp, x.Imp) {
			// first the segments' routes that name the instance
			for _, s := range e.mh.segs {
				if s.Access[v.vni] != "" {
					s.Access = maps.Clone(s.Access)
					delete(s.Access, v.vni)
					if e.mh.started && s.up {
						e.mh.advertise(s)
					}
				}
			}
			m.remove(v)
			continue
		}
		if !slices.Equal(old.ACs, x.ACs) || old.Aging != x.Aging || old.Routed != x.Routed {
			m.apply(v, x)
			m.syncBridge(v)
			e.irb.silence(v) // SetIRB comes next, and listens on the new ports
			e.warn("evpn instance", e.dp.EnsureVNI(v, e.vtep))
		}
	}
	for _, x := range p.EVIs {
		if e.vnis[x.ID] == nil {
			if v := m.add(x); e.mh.started {
				m.start(v)
			}
		}
	}
	m.setWires(p.Wires)
	e.mh.setPlan(mh)
	if e.mh.started {
		e.mh.run()
		m.syncFilter()
	}
}

// stop is the end of Withdraw.
func (m *evpnMPLS) stop() {
	for _, v := range m.e.sortedVNIs() {
		m.remove(v)
	}
	m.setWires(nil)
	for esi, l := range m.esi {
		m.free(l)
		delete(m.esi, esi)
	}
	if m.sr != nil {
		m.sr.stop()
	}
	m.dp.Close()
}

// tick follows what does not announce itself, and tries again what failed.
func (m *evpnMPLS) tick() {
	if c := m.core(); !slices.Equal(c, m.coreSet) || m.errs["core interfaces"] != "" {
		m.coreSet = slices.Clone(c)
		m.note("core interfaces", m.dp.SetCore(c))
	}
	for _, v := range m.e.sortedVNIs() {
		if m.errs[fmt.Sprintf("bridge-domain %d", v.mpls.plan.Bridge)] != "" {
			m.syncBridge(v)
		}
		if k := "instance " + strconv.Itoa(int(v.vni)); m.errs[k] != "" {
			m.note(k, m.e.dp.EnsureVNI(v, m.e.vtep))
		}
	}
	for n, p := range m.pws {
		if m.errs[n] != "" {
			m.putPW(p)
		}
	}
	m.setSegments()
	m.flush()
	if m.sr != nil {
		m.sr.neighbors(true)
	}
}

// ---------------------------------------------------------------- routes

func (m *evpnMPLS) attrs(v *evpnVNI, imet bool) *pathAttrs {
	a := &pathAttrs{Origin: originIGP, NextHop: m.e.vtep, ExtCommunities: slices.Clone(v.exportRT)}
	if imet {
		a.PMSI = pmsiIngressReplication(v.mpls.bum<<4, m.e.vtep)
		if v.mpls.plan.CW {
			a.ExtCommunities = append(a.ExtCommunities, l2AttrEC(l2AttrC, 0))
		}
	}
	return a
}

// importers are the instances whose route targets take a route.
func (m *evpnMPLS) importers(ecs []uint64) (out []uint32) {
	for _, v := range m.e.sortedVNIs() {
		if slices.ContainsFunc(ecs, func(c uint64) bool { return isRouteTarget(c) && v.importRT[c] }) {
			out = append(out, v.vni)
		}
	}
	return out
}

func (m *evpnMPLS) resolve(r *evpnRoute, best *bgpPath) []evpnProg {
	a := best.Attrs
	pe := a.NextHop.Unmap()
	if !m.usablePE(pe) || !mplsEncap(a.ExtCommunities) {
		return nil
	}
	p := evpnProg{kind: r.Type, vtep: pe}
	switch r.Type {
	case evpnIMET:
		t := a.PMSI
		if len(t) < 5 || t[1] != tunnelIngressR {
			return nil
		}
		p.label = fieldLabel(readLabel(t[2:5]))
		flags, _, _ := l2AttrFromEC(a.ExtCommunities)
		p.cw = flags&l2AttrC != 0
	case evpnMACIP:
		p.label = fieldLabel(r.label())
		p.macIP(r, a.ExtCommunities)
	default:
		return nil
	}
	if p.label < mplsLabelMin {
		return nil // reserved: no instance could tell the frames apart
	}
	var out []evpnProg
	for _, evi := range m.importers(a.ExtCommunities) {
		q := p
		q.vni = evi
		out = append(out, q)
	}
	return out
}

// imet follows the PEs of an instance.
func (m *evpnMPLS) imet(v *evpnVNI, n nlri, p *evpnProg) {
	i := v.mpls
	pe := netip.Addr{}
	if old := i.imets[n]; old != nil {
		pe = old.vtep
	}
	if p != nil {
		q := evImet(*p)
		i.imets[n] = &q
		if pe.IsValid() && pe != p.vtep {
			m.syncPE(v, pe)
		}
		pe = p.vtep
	} else {
		delete(i.imets, n)
	}
	m.syncPE(v, pe)
	pes := map[netip.Addr]bool{}
	for _, p := range i.imets {
		pes[p.vtep] = true
	}
	m.e.gates.setPEs(i.plan.Bridge, pes)
}

type evImet evpnProg

// flood is a PE's label for flooded frames.
func (i *evInst) flood(pe netip.Addr) (label uint32, cw, ok bool) {
	for _, p := range i.imets {
		if p.vtep == pe && (!ok || p.label < label) {
			label, cw, ok = p.label, p.cw, true
		}
	}
	return label, cw, ok
}

// syncPE brings the flood device of a PE, and what depends on its control word, in line.
func (m *evpnMPLS) syncPE(v *evpnVNI, pe netip.Addr) {
	m.syncTx(v, pe)
	for k := range m.nhs {
		if k.evi == v.vni && k.pe == pe {
			m.resolveNH(k)
		}
	}
}

func (m *evpnMPLS) syncTx(v *evpnVNI, pe netip.Addr) {
	i := v.mpls
	label, cw, ok := i.flood(pe)
	t := i.tx[pe]
	if !ok {
		if t != nil {
			m.e.log.Info("remote pe removed", "evi", v.vni, "pe", pe)
			delete(i.tx, pe)
			m.delPW(t.name)
		}
	} else {
		if t == nil {
			t = &evTx{name: m.deviceName("l2et")}
			i.tx[pe] = t
			m.e.log.Info("remote pe added", "evi", v.vni, "pe", pe, "label", label)
		}
		path := m.path(pe, label)
		if cw && i.plan.VPP {
			path.why = orStr(path.why, vppPeerCWEr)
		}
		p := l2PWPlan{VPP: i.plan.VPP, Name: t.name, EV: evFloodTx, EVI: v.vni, Bridge: i.plan.Bridge, MTU: i.plan.MTU, Up: path.why == ""}
		if p.Up {
			p.Tx = m.encap(path, cw, label)
			p.ESITx = map[uint32]pwTxValue{}
			for _, s := range m.e.mh.segs {
				if l := m.peerESILabel(s.ESI, pe); l != 0 && s.Access[v.vni] != "" {
					p.ESITx[uint32(s.ID)] = m.encap(path, cw, label, l)
				}
			}
		}
		if t.up != p.Up || t.why != path.why {
			m.e.log.Info("path to pe", "evi", v.vni, "pe", pe, "up", p.Up, "reason", path.why)
		}
		t.plan, t.why, t.up = p, path.why, p.Up
		m.setPW(p)
	}
}

// via is the next router toward a PE, for show commands.
func (m *evpnMPLS) via(tx pwTxValue, pe netip.Addr, label uint32) string {
	if m.sr != nil {
		if a := m.path(pe, label).via; a.IsValid() {
			return a.String()
		}
		return "a direct link"
	}
	return tx.NextHop.String()
}

// peerESILabel is the label a PE of a segment wants on frames that come from it.
func (m *evpnMPLS) peerESILabel(esi esiID, pe netip.Addr) uint32 {
	for n := range m.e.mh.index[esi] {
		if r := m.e.mh.routes[n]; r.typ == evpnEthAD && r.vni == 0 && r.vtep == pe && r.label != 0 {
			return r.label
		}
	}
	return 0
}

// ---------------------------------------------------------------- transport

func (m *evpnMPLS) encap(p evPath, cw bool, labels ...uint32) pwTxValue {
	if m.sr != nil {
		return m.sr.encap(p, labels)
	}
	return p.encap(cw, labels...)
}

func (p evPath) encap(cw bool, labels ...uint32) pwTxValue {
	return pwTxValue{OutIf: uint32(p.out), NextHop: p.via, CW: cw, Labels: append(slices.Clone(p.push), labels...)}
}

// usablePE: the next hop of a route is another PE with this router's encapsulation.
func (m *evpnMPLS) usablePE(pe netip.Addr) bool {
	return pe.IsValid() && pe != m.e.vtep && pe.Is4() == (m.sr == nil)
}

// path is the way to a PE now; remembered for the pass in flush.
func (m *evpnMPLS) path(pe netip.Addr, label uint32) evPath {
	key := evPathKey{pe: pe}
	if m.sr != nil {
		key.label = label
	}
	if p, ok := m.paths[key]; ok {
		return p
	}
	if m.sr != nil {
		p := m.sr.path(label)
		if m.paths != nil {
			m.paths[key] = p
		}
		return p
	}
	p := evPath{why: evNoPath}
	for _, h := range m.transport(pe) {
		if h.Ifindex == 0 || !h.Addr.Is4() {
			continue
		}
		if len(h.Labels) > evMaxTransport {
			p.why = fmt.Sprintf("the path to the PE has %d labels, at most %d are possible", len(h.Labels), evMaxTransport)
			continue
		}
		p = evPath{out: h.Ifindex, via: h.Addr, push: h.Labels}
		break
	}
	if m.paths != nil {
		m.paths[key] = p
	}
	return p
}

// reaches: there is a labelled path to every PE that has routes for what the segment
// serves. LDP can take much longer than the IGP and BGP.
func (m *evpnMPLS) reaches(s *mhSeg) bool {
	ok := func(pe netip.Addr, label uint32) bool {
		why := m.path(pe, label).why
		return why == "" || m.sr == nil && why != evNoPath
	}
	for id := range s.Access {
		if v := m.e.vnis[id]; v != nil {
			for pe := range v.mpls.tx {
				if label, _, _ := v.mpls.flood(pe); !ok(pe, label) {
					return false
				}
			}
		}
		if w := m.wires[id]; w != nil {
			picks, _ := m.pickWire(w)
			for _, r := range picks {
				if !ok(r.pe, r.label) {
					return false
				}
			}
		}
	}
	return true
}

// flush follows the routing table.
func (m *evpnMPLS) flush() {
	m.paths = map[evPathKey]evPath{}
	defer func() { m.paths = nil }()
	if m.sr != nil {
		clear(m.sr.near)
		defer m.sr.neighbors(false)
	}
	for _, v := range m.e.sortedVNIs() {
		for pe := range v.mpls.tx {
			m.syncTx(v, pe)
		}
	}
	for k := range m.nhs { // of PEs without a type 3 route
		m.resolveNH(k)
	}
	m.syncWires()
}

func (m *evpnMPLS) ref(k evNHKey) *evNexthop {
	h := m.nhs[k]
	if h == nil {
		m.nextID++
		h = &evNexthop{id: m.nextID}
		m.nhs[k] = h
		m.resolveNH(k)
	}
	h.refs++
	return h
}

func (m *evpnMPLS) unref(k evNHKey) {
	h := m.nhs[k]
	if h == nil {
		return
	}
	if h.refs--; h.refs <= 0 {
		delete(m.nhs, k)
		if v := m.e.vnis[k.evi]; v != nil {
			v.mpls.gone.addTx(m.dp.NexthopCounters(h.id))
		} else if w := m.wires[k.evi]; w != nil {
			w.gone.addTx(m.dp.NexthopCounters(h.id))
		}
		if h.value != nil {
			m.e.warn("next hop", m.dp.SetNexthop(h.id, nil))
		}
	}
}

func (m *evpnMPLS) resolveNH(k evNHKey) {
	h := m.nhs[k]
	var val *pwTxValue
	if p := m.path(k.pe, k.label); p.why == "" {
		cw, vpp := false, false
		if v := m.e.vnis[k.evi]; v != nil {
			_, cw, _ = v.mpls.flood(k.pe)
			vpp = v.mpls.plan.VPP
		} else if w := m.wires[k.evi]; w != nil {
			cw, vpp = m.wireCW(w, k), w.plan.VPP
		}
		if !cw || !vpp { // vppPeerCWEr
			x := m.encap(p, cw, k.label)
			val = &x
		}
	}
	if (val == nil) == (h.value == nil) && (val == nil || pwTxEqual(*val, *h.value)) {
		return
	}
	was := h.value != nil
	if err := m.dp.SetNexthop(h.id, val); err != nil {
		m.e.warn("next hop", err)
		return // tried again at the next pass
	}
	h.value = val
	if was != (val != nil) {
		for id, g := range m.groups {
			if slices.Contains(g.keys, k) {
				m.syncGroup(id)
			}
		}
	}
}

// ---------------------------------------------------------------- groups and MACs

// aliasLabels are the labels to reach the PEs of a segment with: that of the Ethernet A-D
// route per instance (aliasing), or of a MAC route.
func (m *evpnMPLS) aliasLabels(v *evpnVNI, k mhKey, pes []netip.Addr) []uint32 {
	out := make([]uint32, len(pes))
	for i, pe := range pes {
		for n := range m.e.mh.index[k.esi] {
			if r := m.e.mh.routes[n]; r.typ == evpnEthAD && r.vni != 0 && r.vtep == pe && slices.Contains(r.uses(), k.vni) {
				out[i] = max(out[i], r.label)
			}
		}
		if out[i] != 0 {
			continue
		}
		for _, rs := range v.routes {
			for _, r := range rs {
				if r.esi == k.esi && r.vtep == pe {
					out[i] = max(out[i], r.label)
				}
			}
		}
	}
	return out
}

func (m *evpnMPLS) setGroup(id uint32, v *evpnVNI, pes []netip.Addr, labels []uint32) {
	g := m.groups[id]
	if g == nil {
		g = &evGroup{}
		m.groups[id] = g
	}
	old := g.keys
	g.keys = nil
	for i, pe := range pes {
		if labels[i] != 0 {
			k := evNHKey{v.vni, pe, labels[i]}
			g.keys = append(g.keys, k)
			m.ref(k)
		}
	}
	m.syncGroup(id)
	for _, k := range old {
		m.unref(k)
	}
}

func (m *evpnMPLS) syncGroup(id uint32) {
	g := m.groups[id]
	ids := []uint32{}
	for _, k := range g.keys {
		if h := m.nhs[k]; h != nil && h.value != nil {
			ids = append(ids, h.id)
		}
	}
	if g.sent != nil && slices.Equal(g.sent, ids) {
		return
	}
	if err := m.dp.SetNHGroup(id, ids); err != nil {
		m.e.warn("next hop group", err)
		return
	}
	g.sent = ids
}

func (m *evpnMPLS) delGroup(id uint32) {
	if g := m.groups[id]; g != nil {
		delete(m.groups, id)
		m.e.warn("next hop group", m.dp.SetNHGroup(id, nil))
		for _, k := range g.keys {
			m.unref(k)
		}
	}
}

// setFDB is EVPN.setFDB for MPLS.
func (m *evpnMPLS) setFDB(v *evpnVNI, mac string, hw net.HardwareAddr, have, want evpnFDB) {
	e := m.e
	remote := func(f evpnFDB) bool { return f.kind == fdbVTEP || f.kind == fdbGroup }
	key := func(f evpnFDB) evNHKey { return evNHKey{v.vni, f.vtep, f.label} }
	switch {
	case remote(have) && !remote(want):
		if want.kind == fdbNone {
			e.log.Info("remote mac removed", "evi", v.vni, "mac", mac)
		}
		e.warn("mac", m.dp.DelMAC(v.vni, hw))
	case have.kind == fdbPort && want.kind != fdbPort:
		e.warn("mac", e.mh.dp.DelSegmentMAC(v, have.port, hw))
	}
	switch want.kind {
	case fdbVTEP:
		e.log.Info("remote mac installed", "evi", v.vni, "mac", mac, "pe", want.vtep, "label", want.label)
		e.warn("mac", m.dp.SetMAC(v.vni, hw, m.ref(key(want)).id))
	case fdbGroup:
		e.log.Info("remote mac installed", "evi", v.vni, "mac", mac, "esi", want.esi)
		e.warn("mac", m.dp.SetMAC(v.vni, hw, e.mh.groups[mhKey{want.esi, v.vni}].id))
	case fdbPort:
		e.warn("mac", e.mh.dp.AddSegmentMAC(v, want.port, hw))
		if l := v.local[mac]; l != nil {
			l.added = e.now()
		}
	}
	if have.kind == fdbVTEP {
		m.unref(key(have))
	}
	if want.kind == fdbNone {
		delete(v.fdb, mac)
	} else {
		v.fdb[mac] = want
	}
}

// ---------------------------------------------------------------- Ethernet segments here

// esiLabel is the label of a segment, as the ESI label community carries it.
func (e *EVPN) esiLabel(esi esiID) uint64 {
	if e.mpls == nil {
		return 0
	}
	return uint64(e.mpls.segmentLabel(esi)) << 4
}

func (m *evpnMPLS) segmentLabel(esi esiID) uint32 {
	l := m.esi[esi]
	if l == 0 {
		var ok bool
		if l, ok = m.alloc(evLabelUse{Owner: "es:" + esi.String(), Arg: m.segmentArg(esi)}); !ok {
			m.e.log.Error("no label left for an ethernet segment: its broadcasts can return to it", "esi", esi)
			return 0
		}
		m.esi[esi] = l
	}
	return l
}

// syncFilter sets the split horizon and the designated forwarder of the segments, and the
// labels of the others' segments on what is flooded to them.
func (m *evpnMPLS) syncFilter() {
	var ports []evESPort
	for _, v := range m.e.sortedVNIs() {
		i := v.mpls
		want := map[esiID]bool{}
		for _, s := range m.e.mh.segs {
			port := s.Access[v.vni]
			if port == "" {
				continue
			}
			want[s.ESI] = true
			if i.esi[s.ESI] == "" {
				i.esi[s.ESI] = m.deviceName("l2es")
			}
			m.setPW(l2PWPlan{VPP: i.plan.VPP, Name: i.esi[s.ESI], EV: evFlood, EVI: v.vni, Bridge: i.plan.Bridge, MTU: i.plan.MTU, Up: true,
				RxLabel: i.bum, RxESI: m.segmentLabel(s.ESI), Rx: pwRxValue{CW: i.plan.CW}})
			ports = append(ports, evESPort{Port: port, Flood: s.df[v.vni].DF, Source: uint32(s.ID), Block: i.esi[s.ESI] + "i", Flooded: evFloodName(v.vni) + "i"})
		}
		for esi, n := range i.esi {
			if !want[esi] {
				delete(i.esi, esi)
				m.delPW(n)
			}
		}
		for pe := range i.tx {
			m.syncTx(v, pe)
		}
	}
	for esi, l := range m.esi {
		if m.e.mh.byESI[esi] == nil {
			m.free(l)
			delete(m.esi, esi)
		}
	}
	m.segments = ports
	m.setSegments()
}

// setSegments is repeated: the dataplane does what is new, also on a port that came back.
func (m *evpnMPLS) setSegments() {
	m.note("ethernet segments", m.dp.SetSegments(m.segments))
	m.e.mh.filterEr = m.errs["ethernet segments"]
}

// ---------------------------------------------------------------- status

// EVIPeerStatus is another PE of an instance.
type EVIPeerStatus struct {
	PE          string       `json:"pe"`
	Label       uint32       `json:"flood_label"`
	SID         string       `json:"flood_sid,omitempty"`
	ControlWord bool         `json:"control_word"`
	Up          bool         `json:"up"`
	Reason      string       `json:"reason,omitempty"`
	Transport   []uint32     `json:"transport_labels,omitempty"`
	Interface   string       `json:"out_interface,omitempty"`
	NextHop     string       `json:"next_hop,omitempty"`
	Device      string       `json:"device"`
	Counters    l2PWCounters `json:"counters"`
}

// EVIMACStatus is a MAC address of an instance.
type EVIMACStatus struct {
	MAC    string   `json:"mac"`
	Local  bool     `json:"local"`
	Port   string   `json:"port,omitempty"`
	PEs    []string `json:"pes,omitempty"`
	Labels []uint32 `json:"labels,omitempty"`
	SIDs   []string `json:"sids,omitempty"`
	ESI    string   `json:"esi,omitempty"`
	Seq    uint32   `json:"sequence"`
	IPs    []string `json:"ips,omitempty"`
}

// EVIStatus is an EVPN instance over MPLS.
type EVIStatus struct {
	ID           uint32             `json:"id"`
	Up           bool               `json:"up"`
	Reason       string             `json:"reason,omitempty"` // why it does not run
	RD           string             `json:"rd,omitempty"`
	ImportRT     []string           `json:"import_rt,omitempty"`
	ExportRT     []string           `json:"export_rt,omitempty"`
	BridgeDomain int                `json:"bridge_domain,omitempty"`
	Label        uint32             `json:"unicast_label,omitempty"`
	FloodLabel   uint32             `json:"flood_label,omitempty"`
	SID          string             `json:"unicast_sid,omitempty"`
	FloodSID     string             `json:"flood_sid,omitempty"`
	ControlWord  bool               `json:"control_word"`
	Interfaces   []string           `json:"interfaces,omitempty"`
	Peers        []EVIPeerStatus    `json:"peers,omitempty"`
	MACs         []EVIMACStatus     `json:"macs,omitempty"`
	Unicast      l2PWCounters       `json:"unicast_counters"`
	Flooded      l2PWCounters       `json:"flood_counters"`
	PointToPoint bool               `json:"point_to_point,omitempty"`
	Services     []EVIServiceStatus `json:"services,omitempty"`
}

// EVPNMPLSStatus is /api/evpn/mpls.
type EVPNMPLSStatus struct {
	PE        string            `json:"pe,omitempty"`
	Encap     string            `json:"encapsulation,omitempty"`
	Core      []string          `json:"core_interfaces,omitempty"`
	Instances []EVIStatus       `json:"instances"`
	Segments  MHStatus          `json:"segments"`
	ESILabels map[string]uint32 `json:"segment_labels,omitempty"`
	Errors    map[string]string `json:"errors,omitempty"`
}

func (e *EVPN) MPLSStatus() (st EVPNMPLSStatus) {
	st = EVPNMPLSStatus{Segments: e.MHStatus(), ESILabels: map[string]uint32{}}
	e.mu.Lock()
	defer e.mu.Unlock()
	m := e.mpls
	st.PE, st.Encap, st.Core, st.Errors = e.vtep.String(), "mpls", slices.Clone(m.coreSet), maps.Clone(m.errs)
	if m.sr != nil {
		defer m.sr.shown(&st)
	}
	for esi, l := range m.esi {
		st.ESILabels[esi.String()] = l
	}
	for _, v := range e.sortedVNIs() {
		i := v.mpls
		x := EVIStatus{ID: v.vni, Up: true, RD: v.rd.String(), BridgeDomain: i.plan.Bridge, Label: i.uni, FloodLabel: i.bum, ControlWord: i.plan.CW, Interfaces: v.ports}
		for _, rt := range i.plan.Imp {
			x.ImportRT = append(x.ImportRT, extCommString(rt))
		}
		for _, rt := range i.plan.Exp {
			x.ExportRT = append(x.ExportRT, extCommString(rt))
		}
		x.Unicast, _ = m.counters(evMainName(v.vni))
		x.Unicast.addTx(i.gone)
		for k, h := range m.nhs {
			if k.evi == v.vni {
				x.Unicast.addTx(m.dp.NexthopCounters(h.id))
			}
		}
		x.Flooded, _ = m.counters(evFloodName(v.vni))
		for _, n := range i.esi {
			c, _ := m.counters(n)
			x.Flooded.RxPackets, x.Flooded.RxBytes, x.Flooded.RxDropped = x.Flooded.RxPackets+c.RxPackets, x.Flooded.RxBytes+c.RxBytes, x.Flooded.RxDropped+c.RxDropped
		}
		for _, pe := range sortedAddrs(i.tx) {
			t := i.tx[pe]
			label, cw, _ := i.flood(pe)
			p := EVIPeerStatus{PE: pe.String(), Label: label, ControlWord: cw, Up: t.up, Reason: t.why, Device: t.name}
			if t.up {
				p.Transport = t.plan.Tx.Labels[:max(len(t.plan.Tx.Labels)-1, 0)]
				p.Interface, p.NextHop = ifnameOf(int(t.plan.Tx.OutIf)), m.via(t.plan.Tx, pe, label)
			}
			p.Counters, _ = m.counters(t.name)
			x.Flooded.addTx(p.Counters)
			x.Peers = append(x.Peers, p)
		}
		x.MACs = m.macs(v)
		st.Instances = append(st.Instances, x)
	}
	for _, w := range m.sortedWires() {
		p := &w.plan
		i := slices.IndexFunc(st.Instances, func(x EVIStatus) bool { return x.ID == p.EVI })
		if i < 0 {
			x := EVIStatus{ID: p.EVI, Up: true, PointToPoint: true, RD: p.RD.String(), ControlWord: p.CW}
			for _, rt := range p.Imp {
				x.ImportRT = append(x.ImportRT, extCommString(rt))
			}
			for _, rt := range p.Exp {
				x.ExportRT = append(x.ExportRT, extCommString(rt))
			}
			st.Instances = append(st.Instances, x)
			i = len(st.Instances) - 1
		}
		st.Instances[i].Services = append(st.Instances[i].Services, m.wireStatus(w))
	}
	return st
}

func (c *l2PWCounters) addTx(o l2PWCounters) {
	c.TxPackets += o.TxPackets
	c.TxBytes += o.TxBytes
	c.TxNoNeigh += o.TxNoNeigh
	c.TxDropped += o.TxDropped
	c.NoTx = c.NoTx || o.NoTx
}

func (m *evpnMPLS) macs(v *evpnVNI) (out []EVIMACStatus) {
	ips := func(mac string) []string { return addrStrings(sortedAddrs(v.macIPs[mac])) }
	esiText := func(e esiID) string {
		if e.isZero() {
			return ""
		}
		return e.String()
	}
	for mac, l := range v.local {
		out = append(out, EVIMACStatus{MAC: mac, Local: true, Port: l.port, ESI: esiText(l.esi), Seq: l.seq, IPs: ips(mac), Labels: []uint32{v.mpls.uni}})
	}
	for mac, f := range v.fdb {
		if v.local[mac] != nil {
			continue
		}
		x := EVIMACStatus{MAC: mac, IPs: ips(mac)}
		if r := m.e.bestRoute(v, mac); r != nil {
			x.Seq, x.ESI = r.seq, esiText(r.esi)
		}
		switch f.kind {
		case fdbVTEP:
			x.PEs, x.Labels = []string{f.vtep.String()}, []uint32{f.label}
		case fdbGroup:
			if g := m.e.mh.groups[mhKey{f.esi, v.vni}]; g != nil {
				x.PEs, x.Labels = addrStrings(g.vteps), g.labels
			}
		}
		out = append(out, x)
	}
	slices.SortFunc(out, func(a, b EVIMACStatus) int {
		if a.MAC < b.MAC {
			return -1
		}
		return 1
	})
	return out
}

// evpnMPLSStatus adds the instances that do not run.
func evpnMPLSStatus(e *EVPN, c *Config) EVPNMPLSStatus {
	st := EVPNMPLSStatus{Segments: MHStatus{Segments: []MHSegmentStatus{}, Groups: []MHGroupStatus{}}}
	if e != nil {
		st = e.MPLSStatus()
	}
	if st.Instances == nil {
		st.Instances = []EVIStatus{}
	}
	_, idle := planEVPNMPLS(c)
	for _, i := range idle {
		if i.Service != "" {
			s := EVIServiceStatus{Name: i.Service, Reason: i.Why}
			if j := slices.IndexFunc(st.Instances, func(x EVIStatus) bool { return x.ID == uint32(i.ID) }); j >= 0 {
				st.Instances[j].Services = append(st.Instances[j].Services, s)
			} else {
				st.Instances = append(st.Instances, EVIStatus{ID: uint32(i.ID), PointToPoint: true, Reason: "no service can run", Services: []EVIServiceStatus{s}})
			}
			continue
		}
		st.Instances = append(st.Instances, EVIStatus{ID: uint32(i.ID), Reason: i.Why})
	}
	slices.SortFunc(st.Instances, func(a, b EVIStatus) int { return int(a.ID) - int(b.ID) })
	return st
}
