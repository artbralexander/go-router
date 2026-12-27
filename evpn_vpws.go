package main

import (
	"fmt"
	"hash/fnv"
	"net/netip"
	"slices"
	"strconv"
	"strings"
)

// EVPN-VPWS (RFC 8214): point-to-point services in an EVPN instance over MPLS.
//
//	l2vpn evpn instance 11 point-to-point
//	 vpws context CUSTOMER-A
//	  service target 200 source 100
//	  member eth3
//
// Each end advertises an Ethernet A-D route with its own service number (the source) as
// Ethernet tag, and sends to the PEs that advertise the other number (the target). There
// is no MAC learning. An end on an Ethernet segment is behind several PEs: all-active,
// flows are spread over them; single-active, the designated forwarder says that it is the
// primary one, the next in the election that it is the backup.
//
// A service runs next to the instances of evpn_mpls.go in the same engine, under EVPN.mu.
// In the segments' tables (mhSeg.Access) it has a number of its own, evWirePlan.ID.

const modeVPWS = "config-vpws"

func init() { modePrompt[modeVPWS] = "config-vpws" }

// EVPNService is a "vpws context".
type EVPNService struct {
	Name      string `json:"name"`
	Target    uint32 `json:"target,omitempty"` // the service number of the other end
	Source    uint32 `json:"source,omitempty"` // of this end
	Interface string `json:"interface,omitempty"`
	Shutdown  bool   `json:"shutdown,omitempty"`
}

const (
	evWireBase    = 1 << 31 // evWirePlan.ID, apart from instances
	evWireMaxTag  = 0xfffffe
	l2AttrP       = 2 // primary
	l2AttrB       = 1 // backup
	evpnTypeP2P   = "point-to-point"
	evpnTypeVLAN  = "vlan-based"
	labelOfMember = "service %s of instance %d"
)

func (e *EVPNInstance) kind() string {
	if e.PointToPoint {
		return evpnTypeP2P
	}
	return evpnTypeVLAN
}

func (e *EVPNInstance) service(name string) *EVPNService {
	for i := range e.Services {
		if e.Services[i].Name == name {
			return &e.Services[i]
		}
	}
	return nil
}

// evWirePlan is a service as it runs.
type evWirePlan struct {
	ID             uint32 // stable, evWireBase and more
	EVI            uint32
	Name           string
	RD             routeDist
	Imp, Exp       []uint64
	CW             bool
	Source, Target uint32
	AC             string
	MTU            int
	VPP            bool // VPP has it (runPlanEVPNMPLS)
	Loc            string
}

func (a evWirePlan) equal(b evWirePlan) bool {
	return a.ID == b.ID && a.EVI == b.EVI && a.Name == b.Name && a.RD == b.RD && a.CW == b.CW && a.Source == b.Source && a.Target == b.Target &&
		a.AC == b.AC && a.MTU == b.MTU && a.VPP == b.VPP && a.Loc == b.Loc && slices.Equal(a.Imp, b.Imp) && slices.Equal(a.Exp, b.Exp)
}

// planWires adds the services of a point-to-point instance.
func (c *Config) planWires(p *evMPLSPlan, in *EVPNInstance, x evInstPlan) (idle []evIdle) {
	if len(in.Services) == 0 {
		return []evIdle{{ID: in.ID, Why: "no vpws context"}}
	}
	for _, s := range in.Services {
		why := ""
		switch {
		case s.Shutdown:
			why = "shutdown"
		case s.Source == 0 || s.Target == 0:
			why = "no service target and source"
		case s.Interface == "":
			why = "no member interface"
		}
		if why != "" {
			idle = append(idle, evIdle{ID: in.ID, Service: s.Name, Why: why})
			continue
		}
		w := evWirePlan{EVI: x.ID, Name: s.Name, RD: x.RD, Imp: x.Imp, Exp: x.Exp, CW: x.CW, Source: s.Source, Target: s.Target, AC: s.Interface, MTU: l2vpnDefaultMTU, Loc: x.Loc}
		if ic := c.ifaceByName(s.Interface); ic != nil && ic.MTU != 0 {
			w.MTU = ic.MTU
		}
		h := fnv.New32a()
		fmt.Fprintf(h, "%d %s", in.ID, s.Name)
		w.ID = h.Sum32() | evWireBase
		for slices.ContainsFunc(p.Wires, func(o evWirePlan) bool { return o.ID == w.ID }) {
			w.ID = (w.ID + 1) | evWireBase
		}
		p.Wires = append(p.Wires, w)
	}
	return idle
}

// validateVPWS checks the services of all instances: numbers and ports are used once.
func (c *Config) validateVPWS() error {
	ac := map[string]string{}
	for _, in := range c.EVPN.Instances {
		if !in.PointToPoint {
			if len(in.Services) > 0 {
				return fmt.Errorf("l2vpn evpn instance %d: a vpws context needs a point-to-point instance", in.ID)
			}
			continue
		}
		src := map[uint32]string{}
		names := map[string]bool{}
		for _, s := range in.Services {
			user := fmt.Sprintf("l2vpn evpn instance %d vpws context %s", in.ID, s.Name)
			if s.Name == "" || strings.ContainsAny(s.Name, " \t\r\n") || names[s.Name] {
				return fmt.Errorf("%s: the name is empty, has a space or is used twice", user)
			}
			names[s.Name] = true
			if s.Source > evWireMaxTag || s.Target > evWireMaxTag {
				return fmt.Errorf("%s: service numbers are 1-%d", user, evWireMaxTag)
			}
			if s.Source != 0 {
				if o := src[s.Source]; o != "" {
					return fmt.Errorf("%s: %s has the source %d already", user, o, s.Source)
				}
				src[s.Source] = s.Name
			}
			if s.Interface == "" {
				continue
			}
			if err := validIfname(s.Interface); err != nil {
				return fmt.Errorf("%s: %w", user, err)
			}
			if isPWEther(s.Interface) || isL2VPNDevice(s.Interface) {
				return fmt.Errorf("%s: %s cannot be the member of a service", user, s.Interface)
			}
			if o := ac[s.Interface]; o != "" {
				return fmt.Errorf("%s: interface %s is used by %s", user, s.Interface, o)
			}
			ac[s.Interface] = user
		}
	}
	for i := range c.EVPN.Segments {
		s := &c.EVPN.Segments[i]
		switch s.Redundancy {
		case "", "all-active", "single-active":
		default:
			return fmt.Errorf("evpn ethernet-segment %d: redundancy must be all-active or single-active", s.ID)
		}
	}
	if c.L2 != nil {
		for _, p := range c.L2.Ports {
			if u := ac[p.Name]; u != "" && !evpnACPort(p) {
				return fmt.Errorf("%s: interface %s is also a switch port", u, p.Name)
			}
		}
	}
	used := func(port, by string) error {
		if u := ac[port]; u != "" {
			return fmt.Errorf("%s: interface %s is used by %s", u, port, by)
		}
		return nil
	}
	for _, v := range c.EVPN.VNIs {
		for _, p := range v.Ports {
			if err := used(p.Name, fmt.Sprintf("vni %d", v.VNI)); err != nil {
				return err
			}
		}
	}
	if l := c.L2VPN; l != nil {
		for _, b := range l.BridgeDomains {
			for _, p := range b.Interfaces {
				if err := used(p, fmt.Sprintf("bridge-domain %d", b.ID)); err != nil {
					return err
				}
			}
		}
		for _, x := range l.Xconnects {
			if u := ac[x.Interface]; u != "" {
				return fmt.Errorf("%s: interface %s is used by an xconnect", u, x.Interface)
			}
		}
	}
	return nil
}

// ---------------------------------------------------------------- grammar

func evpnServiceNode() *cliNode {
	return kw("vpws", "Point-to-point service (RFC 8214)",
		kw("context", "Service",
			param("WORD", "Name, on this router only").enter(modeVPWS).set(func(b *iosB, t []string) error {
				e := b.evi()
				if !e.PointToPoint {
					return fmt.Errorf("instance %d is vlan-based: a vpws context needs a point-to-point instance", e.ID)
				}
				b.evpnSvc = t[2]
				if e.service(t[2]) == nil {
					e.Services = append(e.Services, EVPNService{Name: t[2]})
				}
				return nil
			})))
}

func addEVPNServiceGrammar(g map[string]*cliNode) {
	svc := func(f func(s *EVPNService, t []string)) func(b *iosB, t []string) error {
		return func(b *iosB, t []string) error { f(b.evi().service(b.evpnSvc), t); return nil }
	}
	num := "<1-16777214>"
	g[modeVPWS] = kw("", "",
		kw("service", "Service numbers",
			kw("target", "The number of the other end",
				param(num, "Number",
					kw("source", "The number of this end",
						param(num, "Number").set(svc(func(s *EVPNService, t []string) { s.Target, s.Source = uint32(atoi(t[2])), uint32(atoi(t[4])) })).key(1))))),
		kw("member", "The interface to connect",
			interfaceParam("Port or VLAN subinterface").set(svc(func(s *EVPNService, t []string) { s.Interface = t[1] }))),
		kw("shutdown", "Stop the service").set(svc(func(s *EVPNService, _ []string) { s.Shutdown = true })),
	)
}

func renderEVPNServices(w func(int, string, ...any), in *EVPNInstance) {
	for _, s := range in.Services {
		w(1, "vpws context %s", s.Name)
		if s.Source != 0 {
			w(2, "service target %d source %d", s.Target, s.Source)
		}
		if s.Interface != "" {
			w(2, "member %s", s.Interface)
		}
		if s.Shutdown {
			w(2, "shutdown")
		}
	}
}

// ---------------------------------------------------------------- engine

// wireRoute is another PE's Ethernet A-D route with a service number.
type wireRoute struct {
	pe    netip.Addr
	esi   esiID
	tag   uint32
	label uint32
	flags uint16
	mtu   uint16
	rts   []uint64
	seq   uint64 // the order of arrival
}

type evWire struct {
	plan   evWirePlan
	label  uint32
	dev    string
	keys   []evNHKey
	sent   string // the route of a service without a segment
	acUp   bool
	up     bool
	why    string
	linked bool // the interface is connected
	fresh  bool // and has to be again
	acIdx  int  // the device the interface was last seen as
	gone   l2PWCounters
}

// wireRouteOf reads an Ethernet A-D route of a service. Those with the tag 0 or the
// highest one belong to segments.
func (m *evpnMPLS) wireRouteOf(n nlri, best *bgpPath) (wireRoute, bool) {
	if best == nil {
		return wireRoute{}, false
	}
	r, err := evpnFromKey(n.EVPN, best.extra)
	a := best.Attrs
	if err != nil || r.Type != evpnEthAD || r.EthTag == 0 || r.EthTag == ethTagES || !mplsEncap(a.ExtCommunities) {
		return wireRoute{}, false
	}
	x := wireRoute{pe: a.NextHop.Unmap(), esi: r.ESI, tag: r.EthTag, label: fieldLabel(r.label()), flags: l2AttrP}
	if f, mtu, ok := l2AttrFromEC(a.ExtCommunities); ok {
		x.flags, x.mtu = f, mtu
	}
	if !m.usablePE(x.pe) || x.flags&(l2AttrP|l2AttrB) == l2AttrP|l2AttrB {
		return wireRoute{}, false // both flags: treated as withdrawn (RFC 8214 section 3.1)
	}
	for _, c := range a.ExtCommunities {
		if isRouteTarget(c) {
			x.rts = append(x.rts, c)
		}
	}
	return x, true
}

// wire takes a route from BGP; run looks at the services afterwards.
func (m *evpnMPLS) wire(n nlri, best *bgpPath) {
	if x, ok := m.wireRouteOf(n, best); ok {
		m.wireSeq++
		x.seq = m.wireSeq
		if old, had := m.wireRoutes[n]; had && old.flags == x.flags {
			x.seq = old.seq // replayed, or changed in something else
		}
		m.wireRoutes[n] = x
	} else {
		delete(m.wireRoutes, n)
	}
}

func (m *evpnMPLS) sortedWires() []*evWire {
	var out []*evWire
	for _, w := range m.wires {
		out = append(out, w)
	}
	slices.SortFunc(out, func(a, b *evWire) int {
		if a.plan.EVI != b.plan.EVI {
			return int(a.plan.EVI) - int(b.plan.EVI)
		}
		return strings.Compare(a.plan.Name, b.plan.Name)
	})
	return out
}

func (m *evpnMPLS) wireImports(ecs []uint64) bool {
	for _, w := range m.wires {
		if slices.ContainsFunc(ecs, func(c uint64) bool { return slices.Contains(w.plan.Imp, c) }) {
			return true
		}
	}
	return false
}

func (w *evWire) String() string { return fmt.Sprintf(labelOfMember, w.plan.Name, w.plan.EVI) }

// setWires makes the services those of a plan. One that changed starts again; the others
// do not notice.
func (m *evpnMPLS) setWires(plans []evWirePlan) {
	want := map[uint32]evWirePlan{}
	for _, p := range plans {
		want[p.ID] = p
	}
	for _, w := range m.sortedWires() {
		if p, ok := want[w.plan.ID]; !ok || !p.equal(w.plan) {
			m.removeWire(w)
		}
	}
	for _, p := range plans {
		if m.wires[p.ID] != nil {
			continue
		}
		w := &evWire{plan: p, dev: m.deviceName("l2ew")}
		var ok bool
		if w.label, ok = m.alloc(evUse(p.EVI, p.Loc, "service:"+p.Name, sidEndDX2)); !ok {
			m.errs["labels of "+w.String()] = "none left"
			m.e.log.Error("no MPLS labels left: the service cannot run", "evi", p.EVI, "service", p.Name)
		}
		m.wires[p.ID] = w
	}
}

func (m *evpnMPLS) removeWire(w *evWire) {
	if s := m.e.mh.onPort(w.plan.ID, w.plan.AC); s != nil {
		// its route names a label that is free from now on
		n := m.wireNLRI(w, s.ESI)
		if _, had := s.sent[n]; had {
			delete(s.sent, n)
			m.e.retract(n)
		}
	}
	m.announceWire(w, false)
	if w.linked {
		m.e.warn("disconnect "+w.plan.AC, m.dp.DelXconnect(w.plan.AC))
	}
	m.delPW(w.dev)
	delete(m.names, w.dev)
	for _, k := range w.keys {
		m.unref(k)
	}
	if w.label != 0 {
		m.free(w.label)
	}
	for _, k := range []string{"labels of " + w.String(), "interface of " + w.String()} {
		delete(m.errs, k)
	}
	delete(m.wires, w.plan.ID)
	m.e.log.Info("evpn service removed", "evi", w.plan.EVI, "service", w.plan.Name)
}

func (m *evpnMPLS) wireNLRI(w *evWire, esi esiID) nlri {
	n, _ := (&evpnRoute{Type: evpnEthAD, RD: w.plan.RD, ESI: esi, EthTag: w.plan.Source, Labels: []uint32{w.label << 4}}).nlri()
	return n
}

// wireAdvert is the route of a service; s is the segment its port is on, or nil.
func (m *evpnMPLS) wireAdvert(w *evWire, s *mhSeg) mhAdvert {
	r := &evpnRoute{Type: evpnEthAD, RD: w.plan.RD, EthTag: w.plan.Source, Labels: []uint32{w.label << 4}}
	flags := uint16(l2AttrP)
	if s != nil {
		r.ESI = s.ESI
		if s.Single {
			flags = m.wireRole(w, s)
		}
	}
	if w.plan.CW {
		flags |= l2AttrC
	}
	n, extra := r.nlri()
	return mhAdvert{n, extra, &pathAttrs{Origin: originIGP, NextHop: m.e.vtep, ExtCommunities: append(slices.Clone(w.plan.Exp), l2AttrEC(flags, uint16(w.plan.MTU)))}}
}

// wireRole is what this PE is for a service on a single-active segment: the primary PE is
// the designated forwarder, the backup the one that would be without it.
func (m *evpnMPLS) wireRole(w *evWire, s *mhSeg) uint16 {
	d := s.df[w.plan.ID]
	if d.DF {
		return l2AttrP
	}
	if !d.Winner.IsValid() {
		return 0
	}
	cands, _ := m.e.mh.peersOf(s.ESI)
	cands = append(cands, m.e.mh.self(s))
	cands = slices.DeleteFunc(cands, func(c dfCandidate) bool { return c.Addr == d.Winner })
	if next, _ := electDF(cands, s.ESI, s.tag(w.plan.ID)); next.Addr == m.e.vtep {
		return l2AttrB
	}
	return 0
}

// announceWire advertises a service without a segment while its interface is up.
func (m *evpnMPLS) announceWire(w *evWire, on bool) {
	a := m.wireAdvert(w, nil)
	sig := ""
	if on && w.label != 0 {
		sig = fmt.Sprint(a.attrs.ExtCommunities, a.extra)
	}
	if sig == w.sent {
		return
	}
	w.sent = sig
	if sig == "" {
		m.e.retract(a.n)
	} else {
		m.e.announce(a.n, a.attrs, a.extra)
	}
}

// pickWire finds the PEs of the other end.
func (m *evpnMPLS) pickWire(w *evWire) (out []wireRoute, why string) {
	why = "no PE advertises service " + strconv.Itoa(int(w.plan.Target))
	var cands []wireRoute
	single := false
	for _, r := range m.wireRoutes {
		if r.tag != w.plan.Target || !slices.ContainsFunc(r.rts, func(c uint64) bool { return slices.Contains(w.plan.Imp, c) }) {
			continue
		}
		if r.label < mplsLabelMin {
			// FRR before 10.3 as route reflector clears the label of type 1 routes
			why = fmt.Sprintf("the route of %s has no label (label %d): check the route reflector", r.pe, r.label)
			continue
		}
		if r.mtu != 0 && int(r.mtu) != w.plan.MTU {
			why = fmt.Sprintf("MTU mismatch: local %d, %s has %d", w.plan.MTU, r.pe, r.mtu)
			continue
		}
		if !r.esi.isZero() {
			// the route of the whole segment is the one withdrawn first
			ad, one := m.segmentAD(r.esi, r.pe)
			if !ad {
				why = fmt.Sprintf("no Ethernet A-D route of %s for its segment", r.pe)
				continue
			}
			single = single || one
		}
		cands = append(cands, r)
	}
	if len(cands) == 0 {
		return nil, why
	}
	slices.SortFunc(cands, func(a, b wireRoute) int { return a.pe.Compare(b.pe) })
	// two ends with one number: the lowest address is as good as any, if all agree
	cands = slices.DeleteFunc(cands, func(r wireRoute) bool { return r.esi != cands[0].esi })
	if cands[0].esi.isZero() {
		return cands[:1], ""
	}
	with := func(flag uint16) (l []wireRoute) {
		for _, r := range cands {
			if r.flags&flag != 0 {
				l = append(l, r)
			}
		}
		return l
	}
	l := with(l2AttrP)
	if !single {
		if len(l) == 0 {
			return nil, "no PE of the segment is active"
		}
		return l, ""
	}
	if len(l) == 0 {
		l = with(l2AttrB) // the primary PE has gone
	}
	if len(l) == 0 {
		return nil, "no PE of the segment is primary or backup"
	}
	// two primary PEs while an election settles: the one that said so last
	slices.SortFunc(l, func(a, b wireRoute) int { return int(int64(b.seq) - int64(a.seq)) })
	return l[:1], ""
}

// segmentAD reports whether a PE advertises a segment, and as single-active.
func (m *evpnMPLS) segmentAD(esi esiID, pe netip.Addr) (ok, single bool) {
	for n := range m.e.mh.index[esi] {
		if r := m.e.mh.routes[n]; r.typ == evpnEthAD && r.vni == 0 && r.vtep == pe {
			ok, single = true, single || r.single
		}
	}
	return
}

// wireCW reports whether a PE wants the control word for a service.
func (m *evpnMPLS) wireCW(w *evWire, k evNHKey) bool {
	for _, r := range m.wireRoutes {
		if r.pe == k.pe && r.label == k.label && r.tag == w.plan.Target {
			return r.flags&l2AttrC != 0
		}
	}
	return false
}

// syncWires brings every service in line with routes, links, elections and paths.
func (m *evpnMPLS) syncWires() {
	for _, w := range m.sortedWires() {
		m.syncWire(w)
	}
}

func (m *evpnMPLS) syncWire(w *evWire) {
	s := m.e.mh.onPort(w.plan.ID, w.plan.AC)
	if up := m.dp.ACUp(w.plan.AC); up != w.acUp {
		w.acUp, w.fresh = up, up // it may be another device of the name
	}
	// deleted and made again between two looks
	if i := m.dp.ACIndex(w.plan.AC); i != 0 && i != w.acIdx {
		w.acIdx, w.fresh = i, w.acUp
	}
	m.announceWire(w, s == nil && w.acUp)
	picks, why := m.pickWire(w)
	old := w.keys
	w.keys = nil
	for _, r := range picks {
		k := evNHKey{w.plan.ID, r.pe, r.label}
		w.keys = append(w.keys, k)
		m.ref(k)
		m.resolveNH(k) // the control word may have changed
	}
	for _, k := range old {
		m.unref(k)
	}
	var ids []uint32
	for _, k := range w.keys {
		if h := m.nhs[k]; h.value != nil {
			ids = append(ids, h.id)
		} else {
			why = fmt.Sprintf("%s: %s", k.pe, orStr(m.path(k.pe, k.label).why, vppPeerCWEr))
		}
	}
	switch {
	case w.label == 0:
		why = "no MPLS label left"
	case !w.acUp:
		why = "interface " + w.plan.AC + " is down"
	case s != nil && !s.up:
		why = orStr(m.e.mh.hold, "the ethernet segment is down")
	case s != nil && s.Single && !s.df[w.plan.ID].DF:
		why = "standby: " + s.df[w.plan.ID].Why
		if a := s.df[w.plan.ID].Winner; a.IsValid() {
			why = "standby: " + a.String() + " is the designated forwarder"
		}
	case len(ids) > 0:
		why = ""
	}
	if up := why == ""; up != w.up || why != w.why {
		w.up, w.why = up, why
		m.e.log.Info("evpn service", "evi", w.plan.EVI, "service", w.plan.Name, "up", up, "reason", why)
	}
	m.setPW(l2PWPlan{VPP: w.plan.VPP, Name: w.dev, EV: evWirePort, EVI: w.plan.EVI, MTU: w.plan.MTU, Up: w.up, NHs: ids,
		RxLabel: w.label, Rx: pwRxValue{CW: w.plan.CW}})
	if m.errs[w.dev] == "" && (!w.linked || w.fresh) {
		err := m.dp.SetXconnect(w.plan.AC, w.dev)
		w.linked, w.fresh = w.linked || err == nil, w.fresh && err != nil
		m.note("interface of "+w.String(), err)
	}
}

// ---------------------------------------------------------------- status

// EVIServiceStatus is a point-to-point service.
type EVIServiceStatus struct {
	Name      string   `json:"name"`
	Up        bool     `json:"up"`
	Reason    string   `json:"reason,omitempty"`
	Interface string   `json:"interface,omitempty"`
	ACUp      bool     `json:"interface_up"`
	Source    uint32   `json:"source,omitempty"`
	Target    uint32   `json:"target,omitempty"`
	Label     uint32   `json:"label,omitempty"`
	SID       string   `json:"sid,omitempty"`
	MTU       int      `json:"mtu,omitempty"`
	ESI       string   `json:"esi,omitempty"`
	Role      string   `json:"role,omitempty"` // of this PE, on a segment
	PEs       []string `json:"pes,omitempty"`
	// Labels are what each PE is sent, transport labels first.
	Labels   [][]uint32   `json:"labels,omitempty"`
	SIDs     []string     `json:"sids,omitempty"`
	Counters l2PWCounters `json:"counters"`
}

func (m *evpnMPLS) wireStatus(w *evWire) EVIServiceStatus {
	p := &w.plan
	x := EVIServiceStatus{Name: p.Name, Up: w.up, Reason: w.why, Interface: p.AC, ACUp: w.acUp, Source: p.Source, Target: p.Target, Label: w.label, MTU: p.MTU}
	if s := m.e.mh.onPort(p.ID, p.AC); s != nil {
		x.ESI, x.Role = s.ESI.String(), "all-active"
		if s.Single {
			x.Role = map[uint16]string{l2AttrP: "primary", l2AttrB: "backup", 0: "standby"}[m.wireRole(w, s)]
		}
	}
	x.Counters, _ = m.counters(w.dev)
	x.Counters.addTx(w.gone)
	for _, k := range w.keys {
		h := m.nhs[k]
		x.PEs = append(x.PEs, k.pe.String())
		var ls []uint32
		if h.value != nil {
			ls = h.value.Labels
		}
		if m.sr != nil {
			x.SIDs = append(x.SIDs, "")
			if h.value != nil {
				x.SIDs[len(x.SIDs)-1] = h.value.SID.String()
			}
		}
		x.Labels = append(x.Labels, ls)
		x.Counters.addTx(m.dp.NexthopCounters(h.id))
	}
	return x
}

// showServices are the services of an instance in "show l2vpn evpn evi N detail".
func (c *cliCtx) showServices(l []EVIServiceStatus) {
	for _, s := range l {
		state := "up"
		if !s.Up {
			state = "down: " + s.Reason
		}
		fmt.Fprintf(c.out, "  Service %s: %s\n", s.Name, state)
		if s.Source == 0 || s.Interface == "" {
			continue
		}
		fmt.Fprintf(c.out, "    Interface %s, service target %d source %d, %s, MTU %d\n", s.Interface, s.Target, s.Source,
			map[bool]string{true: "SID " + s.SID, false: "label " + strconv.Itoa(int(s.Label))}[s.SID != ""], s.MTU)
		if s.ESI != "" {
			fmt.Fprintf(c.out, "    Ethernet segment %s, this PE is %s\n", s.ESI, s.Role)
		}
		for i, pe := range s.PEs {
			if len(s.Labels) == 0 { // over SRv6
				sid := "none: no way to the PE's SID"
				if i < len(s.SIDs) {
					sid = orStr(s.SIDs[i], sid)
				}
				fmt.Fprintf(c.out, "    PE %s, SID %s\n", pe, sid)
				continue
			}
			fmt.Fprintf(c.out, "    PE %s, labels %s\n", pe, orStr(labelStack(s.Labels[i]), "none: no labelled path to the PE"))
		}
		k := s.Counters
		fmt.Fprintf(c.out, "    Sent %s packets %s bytes, received %d packets %d bytes, dropped %d out %d in\n", k.sent(k.TxPackets), k.sent(k.TxBytes), k.RxPackets, k.RxBytes, k.TxDropped+k.TxNoNeigh, k.RxDropped)
	}
}

func labelStack(ls []uint32) string {
	var out []string
	for _, l := range ls {
		out = append(out, strconv.Itoa(int(l)))
	}
	return strings.Join(out, "/")
}

// showEVPNServices is "show l2vpn evpn vc": one line per service.
func (c *cliCtx) showEVPNServices() error {
	return c.withEVPNMPLS(func(st *EVPNMPLSStatus) {
		w := c.tab()
		fmt.Fprintln(w, "EVI\tService\tInterface\tTarget\tSource\tState\tPE(s)")
		var why []string
		for _, i := range st.Instances {
			for _, s := range i.Services {
				state := map[bool]string{true: "up", false: "down"}[s.Up]
				fmt.Fprintf(w, "%d\t%s\t%s\t%d\t%d\t%s\t%s\n", i.ID, s.Name, orStr(s.Interface, "-"), s.Target, s.Source, state, orStr(strings.Join(s.PEs, ", "), "-"))
				if !s.Up {
					why = append(why, fmt.Sprintf("Service %s of instance %d is down: %s", s.Name, i.ID, s.Reason))
				}
			}
		}
		w.Flush()
		for _, l := range why {
			fmt.Fprintln(c.out, l)
		}
	})
}
