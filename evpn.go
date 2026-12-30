package main

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"slices"
	"sort"
	"sync"
	"time"
)

// ============================================================================
// EVPN / VXLAN (RFC 7432 + RFC 8365), VLAN-based service, ingress replication.
//
// Per VNI we originate one IMET (type 3) route with a PMSI tunnel attribute,
// and one MAC (type 2) route per MAC learned on a local bridge port. Remote
// routes whose route target matches are programmed into the VXLAN FDB:
// type 3 -> flood-list entry (00:00:00:00:00:00 dst VTEP), type 2 -> MAC entry.
// ============================================================================

type EVPNConfig struct {
	VTEP string        `json:"vtep_ip"`
	VNIs []EVPNVNIConf `json:"vnis"`
	// Multihoming (evpn_mh_config.go)
	Segments     []EVPNSegment `json:"ethernet_segments,omitempty"`
	DelayRestore *int          `json:"es_delay_restore,omitempty"`
	MACHold      *int          `json:"es_mac_holdtime,omitempty"`
	// MAC mobility (evpn_mobility.go)
	MACDuplication *EVPNDuplication `json:"mac_duplication,omitempty"`
	IPDuplication  *EVPNDuplication `json:"ip_duplication,omitempty"`
	// EVPN over MPLS (evpn_mpls_config.go)
	RouterID  string         `json:"router_id,omitempty"` // PE address, or the interface that has it
	Instances []EVPNInstance `json:"instances,omitempty"`
	// Site makes this router one of several gateways between VXLAN and MPLS
	// (evpn_multisite_config.go)
	Site uint64 `json:"multisite_site,omitempty"`
}

type EVPNVNIConf struct {
	VNI         uint32     `json:"vni"`
	RouteTarget string     `json:"route_target"` // import + export; default ASN:VNI
	ImportRT    []string   `json:"import_rt"`
	ExportRT    []string   `json:"export_rt"`
	Bridge      string     `json:"bridge"`
	VXLAN       string     `json:"vxlan"`
	Ports       []IfaceRef `json:"ports"`
	// Addresses in the VNI (evpn_irb_config.go)
	RD             string `json:"rd,omitempty"`
	LocalLearning  string `json:"ip_local_learning,omitempty"` // "enable", "disable"; "" follows the gateway
	SuppressARP    bool   `json:"suppress_arp,omitempty"`
	AdvertiseSVI   bool   `json:"advertise_svi_ip,omitempty"`
	DefaultGateway bool   `json:"default_gateway_advertise,omitempty"`
	// BD is the bridge domain it is a member of (evpnVNIs)
	BD int `json:"-"`
	// The VNI of another fabric in the same bridge domain (evpn_sites_config.go)
	Stitch *EVPNStitch `json:"stitching,omitempty"`
	// Hosts that never move (evpn_mobility.go)
	StaticMACs []EVPNStaticMAC `json:"static_macs,omitempty"`
	// IGMP and MLD proxy (evpn_mcast_config.go)
	Multicast *EVPNMulticast `json:"multicast,omitempty"`
}

type IfaceRef struct {
	Name    string `json:"name"`
	Address string `json:"address"`
}

// evpnDataplane programs the kernel bridge/VXLAN devices.
type evpnDataplane interface {
	EnsureVNI(v *evpnVNI, vtep netip.Addr) error
	LocalMACs(v *evpnVNI) ([]net.HardwareAddr, error)
	AddRemoteMAC(v *evpnVNI, mac net.HardwareAddr, vtep netip.Addr) error
	DelRemoteMAC(v *evpnVNI, mac net.HardwareAddr, vtep netip.Addr) error
	AddFlood(v *evpnVNI, vtep netip.Addr) error
	DelFlood(v *evpnVNI, vtep netip.Addr) error
}

// evpnPortKeeper is a dataplane whose access ports are the kernel's: it puts those that were
// deleted and recreated back into their VNI's bridge.
type evpnPortKeeper interface{ KeepPorts(vnis []*evpnVNI) }

type evpnVNI struct {
	vni      uint32
	rd       routeDist
	importRT map[uint64]bool
	exportRT []uint64
	bridge   string
	vxlan    string
	ports    []string
	vxIdx    int
	brIdx    int
	local    map[string]*evpnLocal         // MAC -> this VTEP's own type-2 route
	routes   map[string]map[nlri]*evpnProg // MAC -> type-2 routes of other VTEPs
	fdb      map[string]evpnFDB            // MAC -> what is in the dataplane for it
	moves    map[string]*evpnMoves
	statics  map[string]evpnStatic         // static entries in the dataplane (evpn_mobility.go)
	claims   map[string]string             // MAC -> the conflict that was logged
	rewrote  map[string]time.Time          // entries that were lost (takeGone)
	lately   map[esiID]map[string]mhLately // evpn_single.go
	floods   map[netip.Addr]int
	// addresses of hosts (evpn_host.go)
	hosts   map[netip.Addr]*evpnHost          // here
	hroutes map[netip.Addr]map[nlri]*evpnProg // type-2 routes of other VTEPs
	neighs  map[netip.Addr]evpnNeigh          // entries in the kernel's neighbour table
	macIPs  map[string]map[netip.Addr]bool    // MAC -> addresses in any of the three
	mpls    *evInst                           // the MPLS side (evpn_mpls.go); nil with VXLAN
	// one of several sides of a bridge domain (evpn_multisite.go)
	gw     *evpnGW
	far    *evpnGW                // a VNI of this fabric: the gateway to another one (evpn_sites.go)
	dev    uint32                 // the VNI of the device, if it is not vni
	mirror map[string]*evpnMirror // MACs of the other side, advertised from here
	pw     map[string]*evpnLocal  // MPLS: MACs on pseudowires (RFC 8560)
}

// evpnProg is what a received route asks for.
type evpnProg struct {
	vni  uint32
	kind uint8
	mac  string
	vtep netip.Addr
	// type 2
	esi    esiID  // the Ethernet segment the MAC is on
	seq    uint32 // MAC mobility
	sticky bool
	proxy  bool // the VTEP has the MAC from another VTEP of the segment
	ip     netip.Addr
	router bool   // ND: the host is a router
	site   uint64 // of the gateway that brought it from another fabric (evpn_sites.go)
	// MPLS (evpn_mpls.go): the label to send with, and of an IMET route whether the
	// other end wants a control word
	label uint32
	cw    bool
}

// progKey is a route as one VNI uses it: with MPLS its route targets decide, and may
// match several instances.
type progKey struct {
	n   nlri
	vni uint32
}

type evpnEvent struct {
	n    nlri
	best *bgpPath
}

type EVPN struct {
	cfg  *EVPNConfig
	bgp  *BGP
	dp   evpnDataplane
	vtep netip.Addr
	log  *slog.Logger

	mu    *sync.Mutex // that of the other instance too, if there are gateways between them
	vnis  map[uint32]*evpnVNI
	progs map[progKey]evpnProg
	used  map[nlri][]uint32 // the VNIs in progs
	mh    *evpnMH           // Ethernet segments (evpn_mh.go)
	irb   *evpnIRB          // gateways and hosts (evpn_irb.go)
	mcast *evpnMcast        // selective multicast (evpn_mcast.go)
	mpls  *evpnMPLS         // the instance runs over MPLS (evpn_mpls.go)
	ms    *evpnMS           // VXLAN: gateways to MPLS (evpn_multisite.go)
	twin  *EVPN             // the instance of the other encapsulation, under the same lock
	home  *EVPN             // this is the instance of the other fabrics' VNIs, home that of ours (evpn_sites.go)
	far   *EVPN             // the other way around
	gates *bdGates          // bridge domains shared with pseudowires (evpn_multisite_gate.go)
	mobil mobilityPlan      // limits of moves and static MACs (evpn_mobility.go)
	id    netip.Addr
	now   func() time.Time

	others map[netip.Addr]bool // VTEPs of the other address family (evpn_underlay.go)

	qmu   sync.Mutex
	queue []evpnEvent
	qsig  chan struct{}
}

func newEVPNEngine(cfg *EVPNConfig, b *BGP, vtep, id netip.Addr, dp evpnDataplane) *EVPN {
	e := &EVPN{mu: &sync.Mutex{}, gates: newBDGates(), cfg: cfg, bgp: b, dp: dp, vtep: vtep, log: slog.With("proto", "evpn"),
		vnis: map[uint32]*evpnVNI{}, progs: map[progKey]evpnProg{}, used: map[nlri][]uint32{}, qsig: make(chan struct{}, 1), id: id, now: time.Now,
		mobil: mobilityPlan{MAC: cfg.MACDuplication.plan(), IP: cfg.IPDuplication.plan()}}
	e.mh = newEVPNMH(e)
	e.irb = newEVPNIRB(e)
	e.ms = newEVPNMS(e)
	e.mcast = newEVPNMcast(e)
	return e
}

func newEVPNVNI(vni uint32) *evpnVNI {
	return &evpnVNI{vni: vni, importRT: map[uint64]bool{}, local: map[string]*evpnLocal{}, routes: map[string]map[nlri]*evpnProg{},
		mirror: map[string]*evpnMirror{}, pw: map[string]*evpnLocal{}, fdb: map[string]evpnFDB{}, moves: map[string]*evpnMoves{},
		statics: map[string]evpnStatic{}, claims: map[string]string{}, rewrote: map[string]time.Time{}, floods: map[netip.Addr]int{},
		hosts: map[netip.Addr]*evpnHost{}, hroutes: map[netip.Addr]map[nlri]*evpnProg{}, neighs: map[netip.Addr]evpnNeigh{}, macIPs: map[string]map[netip.Addr]bool{}}
}

func newEVPN(cfg *EVPNConfig, b *BGP, routerID netip.Addr, dp evpnDataplane) (*EVPN, error) {
	vtep, err := parseVTEP(cfg.VTEP)
	if err != nil {
		return nil, err
	}
	e := newEVPNEngine(cfg, b, vtep, routerID, dp)
	for _, vc := range cfg.VNIs {
		if vc.VNI == 0 || vc.VNI > 0xffffff {
			return nil, fmt.Errorf("evpn: bad vni %d", vc.VNI)
		}
		v := newEVPNVNI(vc.VNI)
		v.rd, v.bridge, v.vxlan = rdIP(routerID, uint16(vc.VNI)), vc.Bridge, vc.VXLAN
		if vc.RD != "" {
			if v.rd, err = parseRD(vc.RD); err != nil {
				return nil, fmt.Errorf("evpn vni %d: %w", vc.VNI, err)
			}
		}
		if v.bridge == "" {
			v.bridge = fmt.Sprintf("br%d", vc.VNI)
		}
		if v.vxlan == "" {
			v.vxlan = fmt.Sprintf("vxlan%d", vc.VNI)
		}
		def := vc.RouteTarget
		if def == "" {
			def = fmt.Sprintf("%d:%d", b.cfg.ASN, vc.VNI)
		}
		imps, exps := vc.ImportRT, vc.ExportRT
		if len(imps) == 0 {
			imps = []string{def}
		}
		if len(exps) == 0 {
			exps = []string{def}
		}
		for _, s := range imps {
			rt, err := parseRouteTarget(s)
			if err != nil {
				return nil, err
			}
			v.importRT[rt] = true
		}
		for _, s := range exps {
			rt, err := parseRouteTarget(s)
			if err != nil {
				return nil, err
			}
			v.exportRT = append(v.exportRT, rt)
		}
		for _, p := range vc.Ports {
			if p.Name != "" {
				v.ports = append(v.ports, p.Name)
				continue
			}
			info, err := resolveIface("", p.Address)
			if err != nil {
				return nil, fmt.Errorf("evpn vni %d port: %w", vc.VNI, err)
			}
			v.ports = append(v.ports, info.Name)
		}
		e.vnis[vc.VNI] = v
	}
	if err := e.addFar(); err != nil {
		return nil, err
	}
	b.onEVPN = e.enqueue
	return e, nil
}

// enqueue is called by BGP with its lock held: never block.
func (e *EVPN) enqueue(n nlri, best *bgpPath) {
	if e.far != nil {
		e.far.enqueue(n, best) // with the routes of the other fabric, which are its own
	}
	if e.home == nil && best.otherFabricPath() {
		best = nil // for the VRFs and the instance of the other fabrics only (evpn_fabricvni.go)
	}
	e.qmu.Lock()
	e.queue = append(e.queue, evpnEvent{n, best})
	e.qmu.Unlock()
	select {
	case e.qsig <- struct{}{}:
	default:
	}
}

func (e *EVPN) Run(ctx context.Context) error {
	e.mu.Lock()
	// A server's links stay down for the start-up delay. That comes before anything else:
	// the kernel may have bridged for it all along, and the filters are made anew.
	e.mh.links()
	var rib <-chan struct{}
	if e.mpls != nil {
		for _, v := range e.sortedVNIs() {
			e.mpls.start(v)
		}
		e.mpls.tick()
		if e.mpls.subscribe != nil {
			var end func()
			rib, end = e.mpls.subscribe()
			defer end()
		}
	}
	for _, v := range e.sortedVNIs() {
		if e.mpls != nil {
			break
		}
		if v.gw != nil {
			v.gw.tick() // its bridge may not be there yet
			continue
		}
		if err := e.dp.EnsureVNI(v, e.vtep); err != nil {
			e.mu.Unlock()
			return fmt.Errorf("evpn vni %d: %w", v.vni, err)
		}
		e.log.Info("vni up", "vni", v.vni, "rd", v.rd, "bridge", v.bridge, "vxlan", v.vxlan, "ports", v.ports)
	}
	e.ms.start()
	e.mh.start()
	if e.mpls == nil { // the others flood to this router from now on: the filters are there
		e.imets()
	}
	e.irb.start()
	e.mu.Unlock()
	defer watchLinks(e.mh.linkEvent)()
	failed, end := e.runFar(ctx) // evpn_sites.go
	defer end()
	go e.mh.lease(ctx.Done())
	if e.mpls == nil {
		go e.mcast.loop(ctx)
	}
	keep, _ := e.dp.(evpnPortKeeper)
	var sr *evSRv6
	var sids chan struct{}
	if e.mpls != nil && e.mpls.sr != nil {
		sr = e.mpls.sr
		sids = sr.kick
	}
	tick := time.NewTicker(2 * time.Second)
	defer tick.Stop()
	e.pollLocal()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-tick.C:
			if keep != nil {
				keep.KeepPorts(e.sortedVNIs())
			}
			e.pollLocal()
			e.mu.Lock()
			if e.mpls != nil {
				e.mpls.tick()
			}
			for _, g := range e.gateways() {
				g.tick()
			}
			e.mu.Unlock()
		case <-rib:
			e.mu.Lock()
			e.mpls.flush()
			e.mu.Unlock()
		case <-sids: // evpn_srv6.go
			e.mu.Lock()
			sr.sync()
			e.mpls.flush()
			e.mu.Unlock()
		case <-e.irb.sig: // a host spoke (evpn_irb.go)
			e.pollLocal()
		case p := <-failed:
			panic(p)
		case <-e.mcast.imet:
			e.mu.Lock()
			e.imets()
			e.mu.Unlock()
		case <-e.mh.wake:
			e.mu.Lock()
			e.mh.run()
			e.mu.Unlock()
		case <-e.qsig:
			e.qmu.Lock()
			q := e.queue
			e.queue = nil
			e.qmu.Unlock()
			e.mu.Lock()
			for _, ev := range q {
				e.process(ev)
			}
			e.mh.run()
			if sr != nil {
				sr.neighbors(false)
			}
			e.mu.Unlock()
		}
	}
}

func (e *EVPN) sortedVNIs() []*evpnVNI {
	var vs []*evpnVNI
	for _, v := range e.vnis {
		vs = append(vs, v)
	}
	sort.Slice(vs, func(i, j int) bool { return vs[i].vni < vs[j].vni })
	return vs
}

func (e *EVPN) imetNLRI(v *evpnVNI) nlri {
	n, _ := (&evpnRoute{Type: evpnIMET, RD: v.rd, IP: e.vtep}).nlri()
	return n
}

func (e *EVPN) imets() {
	for _, v := range e.sortedVNIs() {
		if v.gw == nil { // a gateway says so when it joins (evpnGW.sync)
			e.announce(e.imetNLRI(v), e.attrs(v, true), nil)
		}
	}
}

func (e *EVPN) attrs(v *evpnVNI, imet bool) *pathAttrs {
	if e.mpls != nil {
		return e.mpls.attrs(v, imet)
	}
	a := &pathAttrs{Origin: originIGP, NextHop: e.vtep, ExtCommunities: append(append([]uint64(nil), v.exportRT...), encapVXLAN())}
	if e.home != nil {
		a.site = siteFar
	}
	if imet {
		a.PMSI = pmsiIngressReplication(v.vni, e.vtep)
		if e.mcast.proxies(v.vni) {
			a.ExtCommunities = append(a.ExtCommunities, mcastFlagsEC(true, true))
		}
	}
	return a
}

// resolve decides what (if anything) a remote EVPN route should program.
func (e *EVPN) resolve(n nlri, best *bgpPath) []evpnProg {
	r, err := evpnFromKey(n.EVPN, best.extra)
	if err != nil {
		return nil
	}
	if e.mpls != nil {
		return e.mpls.resolve(r, best)
	}
	vtep := best.Attrs.NextHop.Unmap()
	var vni uint32
	switch r.Type {
	case evpnIMET:
		p := best.Attrs.PMSI
		if len(p) < 5 || p[1] != tunnelIngressR {
			return nil
		}
		vni = readLabel(p[2:5])
		if a, ok := pmsiEndpoint(p); ok {
			vtep = a
		}
	case evpnMACIP:
		if len(r.Labels) == 0 {
			return nil
		}
		vni = r.Labels[0]
	default:
		return nil
	}
	v := e.vnis[vni]
	if v == nil || !vtep.IsValid() || vtep == e.vtep {
		return nil
	}
	match := false
	for _, c := range best.Attrs.ExtCommunities {
		if isRouteTarget(c) && v.importRT[c] {
			match = true
		}
	}
	if !match || e.otherSide(best) || e.foreign(vtep) || v.gw != nil && mplsEncap(best.Attrs.ExtCommunities) {
		return nil
	}
	p := evpnProg{vni: vni, kind: r.Type, vtep: vtep}
	if r.Type == evpnMACIP {
		if e.irb.ownRoute(vni, r) {
			return nil
		}
		p.macIP(r, best.Attrs.ExtCommunities)
	}
	return []evpnProg{p}
}

// macIP takes what a type 2 route says about its host.
func (p *evpnProg) macIP(r *evpnRoute, ecs []uint64) {
	p.ip = r.IP
	p.router = ndFlagsFromEC(ecs)&ndRouter != 0
	p.mac = r.MAC.String()
	p.esi = r.ESI
	p.seq, p.sticky = mobilityFromEC(ecs)
	p.proxy = proxyFromEC(ecs)
	p.site = siteFromEC(ecs)
	// the gateway of another VTEP does not move
	p.sticky = p.sticky || slices.Contains(ecs, defaultGatewayEC)
}

func (e *EVPN) process(ev evpnEvent) {
	if e.mpls != nil && e.mpls.sr != nil {
		best, done := e.mpls.sr.receive(ev.n, ev.best)
		ev.best = best
		defer done()
	}
	remote := ev.best != nil && ev.best.src != nil
	if t := ev.n.EVPN; len(t) > 0 && (t[0] == evpnEthAD || t[0] == evpnES) {
		if !remote {
			ev.best = nil
		}
		if e.mpls != nil {
			e.mpls.wire(ev.n, ev.best) // point-to-point services (evpn_vpws.go)
		}
		e.mh.route(ev.n, ev.best)
		return
	}
	var want []evpnProg
	if remote {
		want = e.resolve(ev.n, ev.best)
	}
	e.mcast.route(ev.n, map[bool]*bgpPath{true: ev.best}[remote], want)
	for _, vni := range e.used[ev.n] {
		if !slices.ContainsFunc(want, func(p evpnProg) bool { return p.vni == vni }) {
			k := progKey{ev.n, vni}
			old := e.progs[k]
			delete(e.progs, k)
			e.unprogram(ev.n, old)
		}
	}
	if len(want) == 0 {
		delete(e.used, ev.n)
		return
	}
	var vnis []uint32
	for _, p := range want {
		vnis = append(vnis, p.vni)
		k := progKey{ev.n, p.vni}
		old, had := e.progs[k]
		if had && old == p {
			continue
		}
		e.progs[k] = p
		// a changed MAC route is one step, so that the MAC is never without an entry
		if had && old.kind != evpnMACIP {
			e.unprogram(ev.n, old)
		}
		e.program(ev.n, p)
	}
	e.used[ev.n] = vnis
}

func (e *EVPN) program(n nlri, p evpnProg) {
	v := e.vnis[p.vni]
	switch p.kind {
	case evpnIMET:
		if e.mpls != nil {
			e.mpls.imet(v, n, &p)
			return
		}
		v.floods[p.vtep]++
		if v.floods[p.vtep] == 1 {
			e.mh.vtepChanged(p.vtep)
			e.log.Info("remote vtep added", "vni", p.vni, "vtep", p.vtep)
			if v.gw != nil && !v.gw.floodsTo(p.vtep) {
				return // tick adds them all when the device is there
			}
			if err := e.dp.AddFlood(v, p.vtep); err != nil {
				e.log.Warn("flood add", "err", err)
			}
		}
	case evpnMACIP:
		if p.ip.IsValid() {
			e.hostRoute(v, n, p.ip, &p)
		}
		e.macRoute(v, n, p.mac, &p)
		if p.ip.IsValid() {
			e.selectHost(v, p.ip)
			if g := v.joins(); g != nil {
				g.hostMoved(v, p.ip, p.mac)
			}
		}
	}
}

func (e *EVPN) unprogram(n nlri, p evpnProg) {
	v := e.vnis[p.vni]
	switch p.kind {
	case evpnIMET:
		if e.mpls != nil {
			e.mpls.imet(v, n, nil)
			return
		}
		v.floods[p.vtep]--
		if v.floods[p.vtep] <= 0 {
			delete(v.floods, p.vtep)
			e.mh.vtepChanged(p.vtep)
			e.log.Info("remote vtep removed", "vni", p.vni, "vtep", p.vtep)
			if v.gw != nil && !v.gw.floodsTo(p.vtep) {
				return
			}
			if err := e.dp.DelFlood(v, p.vtep); err != nil {
				e.log.Warn("flood del", "err", err)
			}
		}
	case evpnMACIP:
		if p.ip.IsValid() {
			e.hostRoute(v, n, p.ip, nil)
		}
		e.macRoute(v, n, p.mac, nil)
		if p.ip.IsValid() {
			e.selectHost(v, p.ip)
			if g := v.joins(); g != nil {
				g.hostMoved(v, p.ip, p.mac)
			}
		}
	}
}

// ---------------------------------------------------------------- status

type EVPNVNIStatus struct {
	VNI         uint32            `json:"vni"`
	RD          string            `json:"rd"`
	ImportRT    []string          `json:"import_rt"`
	ExportRT    []string          `json:"export_rt"`
	Bridge      string            `json:"bridge"`
	VXLAN       string            `json:"vxlan"`
	LocalMACs   []string          `json:"local_macs"`
	RemoteMACs  map[string]string `json:"remote_macs"`
	RemoteVTEPs []string          `json:"remote_vteps"`
	// StitchedTo: a VNI of another fabric, and the one of ours that it is joined to
	StitchedTo uint32 `json:"stitched_to,omitempty"`
}

func (e *EVPN) Status() (out []EVPNVNIStatus) {
	if e.far != nil {
		defer func() { out = append(out, e.far.Status()...) }()
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	for _, v := range e.sortedVNIs() {
		st := EVPNVNIStatus{VNI: v.vni, RD: v.rd.String(), Bridge: v.bridge, VXLAN: v.vxlan, RemoteMACs: map[string]string{}}
		if e.home != nil && v.gw != nil {
			st.StitchedTo = v.gw.plan.Home
		}
		for rt := range v.importRT {
			st.ImportRT = append(st.ImportRT, extCommString(rt))
		}
		sort.Strings(st.ImportRT)
		for _, rt := range v.exportRT {
			st.ExportRT = append(st.ExportRT, extCommString(rt))
		}
		for m := range v.local {
			st.LocalMACs = append(st.LocalMACs, m)
		}
		sort.Strings(st.LocalMACs)
		for m, f := range v.fdb {
			switch f.kind {
			case fdbVTEP:
				st.RemoteMACs[m] = f.vtep.String()
			case fdbGroup:
				st.RemoteMACs[m] = f.esi.String()
			}
		}
		for vt := range v.floods {
			st.RemoteVTEPs = append(st.RemoteVTEPs, vt.String())
		}
		sort.Strings(st.RemoteVTEPs)
		out = append(out, st)
	}
	return out
}

// evpnKeep lists the VNIs whose devices stay when the EVPN unit stops for the
// configuration next: those still configured, unless EVPN moves between VPP and the
// kernel (evpnChangesDP).
func evpnKeep(inVPP bool, next *Config) (keep []uint32) {
	if next == nil || next.EVPN == nil || next.BGP == nil {
		return nil
	}
	if evpnChangesDP(inVPP, next) {
		return nil
	}
	for _, v := range next.EVPN.VNIs {
		keep = append(keep, v.VNI)
	}
	return keep
}

// evpnChangesDP reports whether EVPN changes dataplane with the configuration next. The
// kernel's devices must go then: VPP's interface in Linux has the bridge's name.
func evpnChangesDP(inVPP bool, next *Config) bool {
	if next == nil || next.EVPN == nil || next.BGP == nil {
		return false
	}
	on, _ := vppEVPN(next)
	return on != inVPP
}

// releaseBridges gives the names of the VNIs' bridges to VPP. They are those of the configuration:
// a VNI in a bridge domain runs in that one's bridge, and its own is there only for the
// interface that has its name.
func (e *EVPN) releaseBridges(conf []EVPNVNIConf) {
	d, ok := e.dp.(interface{ ReleaseBridge(*evpnVNI) error })
	if !ok {
		return
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	for _, vc := range conf {
		v := &evpnVNI{vni: vc.VNI, bridge: evpnBridgeName(vc)}
		if x := e.vnis[vc.VNI]; x != nil && x.bridge == v.bridge {
			v = x
		}
		if err := d.ReleaseBridge(v); err != nil {
			e.log.Warn("evpn moves to VPP", "vni", v.vni, "err", err)
		}
	}
}
