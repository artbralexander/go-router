package main

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net"
	"net/netip"
	"slices"
	"sort"
	"sync"
	"sync/atomic"
	"time"
)

// ============================================================================
// VRFs: per-VRF routing table, RIB and BGP instance, and route leaking between
// the VRFs and the VPN address families of the default BGP instance:
//
//   export: a VRF's best IPv4/IPv6 paths (CE-learned, network, redistribute)
//           become VPNv4/VPNv6 routes (RD, export RTs, the VRF's MPLS label)
//           and/or EVPN type-5 routes (L3VNI, export RTs, router MAC).
//   import: VPN and type-5 routes from other PEs whose route targets match a
//           VRF's import RTs become paths in that VRF (MPLS: push the VPN
//           label toward the PE; EVPN: route via the remote VTEP over the
//           L3VNI, symmetric IRB). So do the addresses of MAC/IP routes, as host
//           routes, in VRFs that route between VNIs (evpn_vrfhost.go).
//
// BGP calls the hooks with its lock held, so the work is queued and done by
// the leaker goroutine, which takes the instances' locks one at a time.
// ============================================================================

// vrfDataplane programs VRF devices and L3VNIs.
type vrfDataplane interface {
	EnsureVRF(name string, table uint32) (int, error)
	DeleteVRF(name string) error
	// Enslave puts an interface into a VRF (up: and brings it up), or with vrfIdx 0
	// takes it out of whatever it is in
	Enslave(ifname string, vrfIdx int, up bool) error
	// table is the VRF's routing table (VPP's BVI goes there; the kernel
	// finds it through the VRF device)
	EnsureL3VNI(vrfIdx int, table, vni uint32, vtep netip.Addr, rmac net.HardwareAddr) (brIdx, vxIdx int, err error)
	DeleteL3VNI(vni uint32) error
	AddRMAC(brIdx, vxIdx int, vtep netip.Addr, rmac net.HardwareAddr) error
	DelRMAC(brIdx, vxIdx int, vtep netip.Addr, rmac net.HardwareAddr) error
}

type VRF struct {
	cfg   *VRFConfig
	p     *vrfParams
	name  string
	idx   int // VRF device
	brIdx int // L3VNI bridge
	vxIdx int
	brExt int // those of the second L3VNI (evpn_fabricvni.go)
	vxExt int
	rmac  net.HardwareAddr
	mrib  *MainRIB
	bgp   *BGP

	imported   map[string]importedRoute // guarded by VRFs.mu
	hostRoutes bool                     // install the host routes of type 2 routes (guarded by VRFs.mu)
	gw         vrfGateways              // guarded by VRFs.mu
	border     borderPlan               // guarded by VRFs.mu (evpn_border.go)

	exported map[nlri]bool // prefixes given to the default instance as VPN or type 5 routes (guarded by VRFs.mu)
	type5s   map[nlri]bool // those given as type 5 routes with an MPLS label (evpn_mpls_l3.go)
}

type importedRoute struct {
	prefix netip.Prefix
	pe     netip.Addr
	vni    uint32       // EVPN: of the device it leaves through
	rmac   string       // non-empty for EVPN (holds a router MAC reference)
	sidNet netip.Prefix // SRv6: the locator of its SID (srv6_vrf.go)
}

type leakEvent struct {
	vrf  *VRF // nil: a VPN route of the default instance changed (import)
	n    nlri
	best *bgpPath
	// backup: best is the path behind the best one of the same VPN route (bgp_pic.go)
	backup bool
	host   netip.Addr // a host has come to this VTEP or left it
	// done is closed when every event before this one has been processed (settle)
	done chan struct{}
}

type rmacKey struct {
	vrf  string
	vni  uint32
	vtep netip.Addr
	rmac string
}

// VRFs manages all VRFs and leaks routes between them and the VPN families.
type VRFs struct {
	global *BGP
	vrfs   []*VRF
	byName map[string]*VRF
	dp     vrfDataplane // nil in tests
	pol    *routePolicy
	vtep   netip.Addr
	log    *slog.Logger

	listMu  sync.RWMutex // vrfs and byName, which are replaced, never changed in place
	mu      sync.Mutex
	rmacRef map[rmacKey]int
	hosts   map[netip.Addr]map[nlri]*bgpPath // MAC/IP routes of other VTEPs with an L3VNI
	segs    vrfSegments                      // their Ethernet segments (evpn_massmove.go)
	local   *localHosts                      // hosts that are here (evpn_irb.go)
	mvpn    map[mvVRFFam][]uint64            // communities that name the PE and VRF of a source (mvpn.go)

	qmu   sync.Mutex
	queue []leakEvent
	qsig  chan struct{}

	// localBest is called after best path changes of VRF BGP instances were
	// processed: local leaking follows attribute changes (vrfleak_bgp.go)
	localBest atomic.Pointer[func()]

	sidNets map[netip.Prefix]int // guarded by mu (srv6_vrf.go)
	srv6    func() *srv6Node     // the SRv6 runtime (srv6_vrf.go); nil in tests without it
}

func newVRFs(global *BGP, pol *routePolicy, dp vrfDataplane, vtep netip.Addr) *VRFs {
	m := &VRFs{global: global, byName: map[string]*VRF{}, dp: dp, pol: pol, vtep: vtep,
		log: slog.With("proto", "vrf"), rmacRef: map[rmacKey]int{}, hosts: map[netip.Addr]map[nlri]*bgpPath{}, segs: newVRFSegments(), qsig: make(chan struct{}, 1)}
	if global != nil {
		global.mu.Lock()
		global.onVPN = func(n nlri, best *bgpPath) { m.enqueue(leakEvent{n: n, best: best}) }
		global.onVPNBackup = func(n nlri, x *bgpPath) { m.enqueue(leakEvent{n: n, best: x, backup: true}) }
		global.mu.Unlock()
		ribs := m.ribs
		global.vrfRIBs.Store(&ribs)
		global.pmu.Lock()
		global.acceptVRF = m.accept
		global.pmu.Unlock()
	}
	return m
}

// add registers a VRF (its RIB and BGP instance already created).
func (m *VRFs) add(v *VRF) {
	v.imported = map[string]importedRoute{}
	v.exported, v.type5s = map[nlri]bool{}, map[nlri]bool{}
	if v.bgp != nil {
		v.bgp.onBest = func(n nlri, best *bgpPath) { m.enqueue(leakEvent{vrf: v, n: n, best: best}) }
		p := v.p
		v.bgp.ownRD = func(rd routeDist) bool {
			return p.vpn && rd == p.rd || v.cfg.VNI != 0 && rd == p.evpnRD || p.fabric != nil && rd == p.fabric.rd
		}
	}
	m.global.rtcVRF(v.p.importRT, 1)
	m.listMu.Lock()
	defer m.listMu.Unlock()
	m.vrfs = append(slices.Clone(m.vrfs), v)
	byName := maps.Clone(m.byName)
	byName[v.name] = v
	m.byName = byName
}

// enqueue is called by BGP with its lock held: never block.
func (m *VRFs) enqueue(ev leakEvent) {
	m.qmu.Lock()
	m.queue = append(m.queue, ev)
	m.qmu.Unlock()
	select {
	case m.qsig <- struct{}{}:
	default:
	}
}

// settle waits, but not for ever, until the VRFs have every route BGP gave them so far.
func (m *VRFs) settle() {
	done := make(chan struct{})
	m.enqueue(leakEvent{done: done})
	select {
	case <-done:
	case <-time.After(grSettleWait):
	}
}

// Run processes leak events until ctx ends.
func (m *VRFs) Run(ctx context.Context) error {
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-m.qsig:
			m.drain()
		}
	}
}

// drain processes every queued event (also used by tests).
func (m *VRFs) drain() {
	for {
		m.qmu.Lock()
		q := m.queue
		m.queue = nil
		m.qmu.Unlock()
		if len(q) == 0 {
			return
		}
		m.mu.Lock()
		local := false
		for _, ev := range q {
			local = local || ev.vrf != nil
			if ev.done != nil {
				close(ev.done)
			} else if ev.host.IsValid() {
				m.importHost(ev.host)
			} else if ev.vrf != nil {
				if m.lookup(ev.vrf.name) != ev.vrf {
					continue // removed since the event was queued
				}
				m.exportRoute(ev.vrf, ev.n, ev.best)
			} else {
				m.importRoute(ev.n, ev.best, ev.backup)
			}
		}
		m.mu.Unlock()
		if f := m.localBest.Load(); f != nil && local {
			(*f)()
		}
	}
}

// ---------------------------------------------------------------- export

func setRouteTargets(a *pathAttrs, rts []uint64) {
	var keep []uint64
	for _, c := range a.ExtCommunities {
		if !isRouteTarget(c) && uint16(c>>48) != ecEncapsulation && uint16(c>>48) != ecRouterMAC {
			keep = append(keep, c)
		}
	}
	a.ExtCommunities = append(keep, rts...)
}

func routerMACComm(mac net.HardwareAddr) uint64 {
	v := uint64(ecRouterMAC) << 48
	for i := 0; i < 6 && i < len(mac); i++ {
		v |= uint64(mac[i]) << (40 - 8*i)
	}
	return v
}

func routerMACOf(a *pathAttrs) net.HardwareAddr {
	for _, c := range a.ExtCommunities {
		if uint16(c>>48) == ecRouterMAC {
			m := make(net.HardwareAddr, 6)
			for i := range m {
				m[i] = byte(c >> (40 - 8*i))
			}
			return m
		}
	}
	return nil
}

// routerMAC derives this router's MAC for the L3VNI bridges (locally administered).
func routerMAC(routerID netip.Addr) net.HardwareAddr {
	b := routerID.As4()
	return net.HardwareAddr{0x02, 0x00, b[0], b[1], b[2], b[3]}
}

func (v *VRF) vpnNLRI(n nlri) nlri {
	return nlri{Fam: vpnUnicast(n.Fam), RD: v.p.rd, Prefix: n.Prefix}
}

func (v *VRF) type5(p netip.Prefix) (nlri, []byte) {
	return v.type5Via(p, netip.Addr{})
}

func (m *VRFs) exportRoute(v *VRF, n nlri, best *bgpPath) {
	if m.global == nil {
		return
	}
	t5, t5extra := v.type5(n.Prefix)
	withdraw := func() {
		delete(v.exported, n)
		if v.p.vpn {
			m.global.RemoveLocal(v.vpnNLRI(n))
		}
		if v.cfg.VNI != 0 {
			m.global.RemoveLocal(t5)
		}
		m.exportFabric(v, n, nil)
		m.exportType5(v, n, nil)
	}
	// imported paths are not exported again (no transit between PEs); paths
	// leaked from another local VRF are, as before they carried their attributes
	toVPN, toEVPN, transit := true, true, false
	var attrs *pathAttrs
	if best != nil && best.importKey != "" && (best.vpn == nil || best.vpn.SrcVRF == "") {
		// unless this router is a gateway between them (evpn_border.go)
		toVPN, toEVPN, attrs = v.onward(n, best)
		transit = true
	} else if best != nil {
		attrs = best.Attrs.clone()
		attrs.fabric = fabricAny
	}
	if best == nil || !toVPN && !toEVPN {
		withdraw()
		return
	}
	r := &polRoute{n: n, a: attrs, weight: best.weight}
	if best.src != nil {
		r.peer = best.src.peer.addr
	}
	if !m.pol.Apply(v.cfg.ExportMap, r) {
		withdraw()
		return
	}
	r.a.HasLocalPref, r.a.PrefixSID = false, nil
	withOSPFInfo(r.a) // ospf_pe.go
	v.exported[n] = true
	if v.p.vpn && (!toVPN || len(v.p.exportRT) == 0) {
		m.global.RemoveLocal(v.vpnNLRI(n))
	} else if v.p.vpn {
		a := r.a.clone()
		setRouteTargets(a, v.p.exportRT)
		m.srv6Export(v, n.Fam, a) // srv6_vrf.go
		mvStrip(a)
		a.ExtCommunities = append(a.ExtCommunities, m.mvpn[mvVRFFam{v.name, n.Fam == famIPv6}]...) // mvpn.go
		m.global.SetLocal(v.vpnNLRI(n), a, mplsLabelField(v.p.label, true))
	}
	second := v.p.fabric != nil // the other fabrics get the route of exportFabric
	if v.cfg.VNI != 0 && (!toEVPN || second && r.a.fabric == fabricExternal) {
		m.global.RemoveLocal(t5)
	} else if v.cfg.VNI != 0 && m.vtep.IsValid() {
		a := r.a.clone()
		if second {
			a.fabric = fabricInternal
		}
		setRouteTargets(a, v.p.evpnExportRT)
		a.ExtCommunities = append(a.ExtCommunities, encapVXLAN(), routerMACComm(v.rmac))
		a.NextHop, a.LinkLocal = m.vtep, netip.Addr{}
		if gw := v.gatewayOf(n, best); !transit && gw.IsValid() {
			t5, t5extra = v.type5Via(n.Prefix, gw)
		}
		m.global.SetLocal(t5, a, t5extra)
	}
	if !toEVPN {
		r.a = nil
	}
	m.exportFabric(v, n, r.a)
	m.exportType5(v, n, r.a)
}

// ---------------------------------------------------------------- import

func rtMatch(cs []uint64, want map[uint64]bool) bool {
	for _, c := range cs {
		if isRouteTarget(c) && want[c] {
			return true
		}
	}
	return false
}

// importRoute gives the VRFs that want VPN route n its best path, or its backup, which
// they hold as a second path (bgp_pic.go).
func (m *VRFs) importRoute(n nlri, best *bgpPath, backup bool) {
	if n.Fam == famEVPN && len(n.EVPN) > 0 && n.EVPN[0] == evpnMACIP {
		if !backup { // several VTEPs of a host: sameSegment
			m.hostRoute(n, best)
		}
		return
	}
	if n.Fam == famEVPN && segmentAD(n) {
		if !backup {
			m.segmentRoute(n, best)
		}
		return
	}
	m.importTo(n, best, nil, backup)
}

// importTo gives a VPN route to every VRF that wants it. host is set for the address of a
// MAC/IP route, which is a route to one host.
func (m *VRFs) importTo(n nlri, best *bgpPath, host *hostImport, backup bool) {
	key := n.Fam.String() + " " + n.String()
	if backup {
		key += " backup"
	}
	evpn := n.Fam == famEVPN
	external := evpn && best != nil && best.src != nil && best.src.peer.externalFabric()
	rd := n.RD
	var prefix netip.Prefix
	var vni uint32
	var field uint32 // the label field of a route for a VRF: a VNI or an MPLS label
	var labels []uint32
	var rmac net.HardwareAddr
	var gw netip.Addr // evpn_gwip.go
	if evpn {
		var extra []byte
		if best != nil {
			extra = best.extra
		}
		er, err := evpnFromKey(n.EVPN, extra)
		switch {
		case err != nil:
			return
		case host != nil:
			prefix, vni = netip.PrefixFrom(er.IP, er.IP.BitLen()), host.vni
			field = host.label
		case er.Type != evpnIPPrefix:
			return
		default:
			prefix = er.Prefix
			if len(er.Labels) > 0 {
				vni = er.Labels[0]
				field = vni
			}
			gw = er.overlayGateway()
			if best != nil && er.badOverlay() {
				best = nil
			}
		}
		rd = er.RD
		if best != nil {
			rmac = routerMACOf(best.Attrs)
		}
	} else {
		prefix = n.Prefix
		if best != nil {
			labels = labelsFromField(best.extra)
		}
	}
	for _, v := range m.list() {
		if v.bgp == nil {
			continue
		}
		want := best != nil && best.src != nil && best.Attrs.NextHop.IsValid()
		var sid netip.Addr
		if want && evpn {
			if v.cfg.VNI == 0 {
				s, srv6 := m.srv6ImportEVPN(n, best, field, prefix.Addr().Is6()) // srv6_vrf.go
				if want = m.wantsMPLS(v, best, prefix, field, host, srv6); want && srv6 {
					sid, want = s, s.IsValid()
				}
			} else if v.byGateway(gw, vni) {
				want = rtMatch(best.Attrs.ExtCommunities, v.evpnTargets(external))
			} else if want = vni != 0 && v.takesVNI(vni) && rmac != nil && !otherVTEP(m.vtep, best.Attrs.NextHop.Unmap()) &&
				rtMatch(best.Attrs.ExtCommunities, v.evpnTargets(external)); want && host != nil {
				want = v.hostRoutes && v.ownVNI(vni) && !m.local.has(v.name, prefix.Addr())
			}
		} else if want {
			want = len(labels) > 0 && rtMatch(best.Attrs.ExtCommunities, v.p.importRT)
			if s, srv6 := m.srv6Import(n, best); want && srv6 { // srv6_vrf.go
				sid, want = s, s.IsValid()
			}
		}
		if host != nil && external && v.p.fabric == nil {
			want = false // evpn_fabricvni.go
		}
		wgIndex := 0
		if want && best.src.peer.cfg.overlay() {
			mesh := m.global.meshNow() // its unit may stop at any time
			if v.cfg.WG == nil || mesh == nil {
				want = false
			} else {
				view := mesh.view.Load()
				site := view.sites[best.Attrs.NextHop]
				wgIndex = view.links[v.name][best.Attrs.NextHop]
				want = wgIndex > 0 && site != nil && wgMatches(site.site, best.Attrs.ExtCommunities, v.p.importRT) && mesh.vpnPath(best)
			}
		}
		var attrs *pathAttrs
		if want {
			r := &polRoute{n: prefixNLRI(prefix), a: best.Attrs.clone(), peer: best.src.peer.addr}
			want = m.pol.Apply(v.cfg.ImportMap, r)
			attrs = r.a
			attrs.PrefixSID = nil // the VRF's own routes have no SID
		}
		old, had := v.imported[key]
		if !want {
			if had {
				v.bgp.RemoveImported(prefixNLRI(old.prefix), key)
				m.unrefRMAC(v, old)
				delete(v.imported, key)
			}
			continue
		}
		info := &vpnImport{From: n.String(), RD: rd, Peer: best.src.peer, PE: best.Attrs.NextHop, Labels: labels, VNI: vni,
			Fam: n.Fam, External: external,
			Ifindex: v.l3dev(vni).br, PeerID: best.src.remoteID, PeerAddr: best.src.peer.addr,
			EBGP: !best.src.peer.ibgp}
		if sid.IsValid() {
			info.SID, info.Labels = sid, nil
		}
		if host != nil {
			info.ESI = host.esi
		}
		if evpn && v.cfg.VNI == 0 {
			info.VNI, info.Labels, info.Ifindex = 0, []uint32{fieldLabel(field)}, 0
			if sid.IsValid() {
				info.Labels = nil
			}
		}
		if wgIndex != 0 {
			info.WireGuard, info.Ifindex, info.Labels = true, wgIndex, nil
		}
		ir := importedRoute{prefix: prefix, pe: info.PE, sidNet: sidNet(sid, best.Attrs)}
		m.srv6Ref(ir)
		if evpn && v.cfg.VNI != 0 && v.byGateway(gw, vni) {
			info.Gateway, info.VNI, info.Ifindex = gw, 0, 0
		} else if evpn && v.cfg.VNI != 0 {
			info.RMAC, ir.rmac, ir.vni = rmac.String(), rmac.String(), v.l3dev(vni).vni
			m.refRMAC(v, ir) // before releasing the old one: never flap a shared entry
		}
		if had {
			m.unrefRMAC(v, old)
			if old.prefix != prefix {
				v.bgp.RemoveImported(prefixNLRI(old.prefix), key)
			}
		}
		v.imported[key] = ir
		v.bgp.SetImported(prefixNLRI(prefix), key, attrs, info)
	}
}

func (m *VRFs) refRMAC(v *VRF, ir importedRoute) {
	if ir.rmac == "" {
		return
	}
	k := rmacKey{v.name, ir.vni, ir.pe, ir.rmac}
	m.rmacRef[k]++
	if m.rmacRef[k] == 1 && m.dp != nil {
		mac, _ := net.ParseMAC(ir.rmac)
		dev := v.l3dev(ir.vni)
		if err := m.dp.AddRMAC(dev.br, dev.vx, ir.pe, mac); err != nil {
			m.log.Warn("router mac", "vrf", v.name, "vtep", ir.pe, "rmac", ir.rmac, "err", err)
		}
	}
}

func (m *VRFs) unrefRMAC(v *VRF, ir importedRoute) {
	m.srv6Unref(ir)
	if ir.rmac == "" {
		return
	}
	k := rmacKey{v.name, ir.vni, ir.pe, ir.rmac}
	if m.rmacRef[k]--; m.rmacRef[k] > 0 {
		return
	}
	delete(m.rmacRef, k)
	if m.dp != nil {
		mac, _ := net.ParseMAC(ir.rmac)
		dev := v.l3dev(ir.vni)
		_ = m.dp.DelRMAC(dev.br, dev.vx, ir.pe, mac)
	}
}

// ---------------------------------------------------------------- sessions

// accept finds the neighbor of a connection the default instance accepted on a socket
// bound to device: its VRF decides, since addresses may repeat in other VRFs. It gets
// there when the VRF's own listener is not open, and for link-local addresses on kernels
// that do not match them with a socket bound to the VRF.
func (m *VRFs) accept(device string, remote netip.Addr) (*Peer, bool) {
	if device == "" {
		return nil, false
	}
	v := m.lookup(device)
	if v == nil {
		if v = m.lookup(ifaceMaster(device)); v == nil {
			return nil, false
		}
	}
	if v.bgp == nil {
		return nil, true
	}
	return v.bgp.neighborAt(remote), true
}

// ---------------------------------------------------------------- VRF FIB

// vrfFIB programs a VRF's kernel table. MPLS VPN routes are resolved through
// the default table: the VPN label is pushed toward the PE's next hop, under
// the LDP transport label when the PE is not a neighbor.
type vrfFIB struct {
	inner  FIB
	global *MainRIB
	mpls   bool             // the kernel forwards labelled packets (tests)
	on     *atomic.Bool     // the same, followed while the VRF runs (mpls_bgp.go)
	srv6   func() *srv6Node // srv6_vrf.go
	name   string
	warned map[string]bool // reasons already logged for skipped VPN routes
	// last is what was programmed for each MPLS route, so that a change in the
	// default table rewrites only the routes whose transport changed. The VRF
	// RIB calls every method with its lock held.
	last map[netip.Prefix]*Route
}

func (f *vrfFIB) refreshMapped() {
	if inner, ok := f.inner.(interface{ refreshMapped() }); ok {
		inner.refreshMapped()
	}
}

func (f *vrfFIB) kernelTable() (table, port uint32) {
	if inner, ok := f.inner.(interface{ kernelTable() (uint32, uint32) }); ok {
		return inner.kernelTable()
	}
	return 0, 0
}

func (f *vrfFIB) fibState(r *Route) fibState { // bgp_fibpending.go
	if a, ok := f.inner.(asyncFIB); ok {
		return a.fibState(r)
	}
	return fibOK
}

func (f *vrfFIB) onWritten(fn func([]netip.Prefix)) {
	if a, ok := f.inner.(asyncFIB); ok {
		a.onWritten(fn)
	}
}

func (f *vrfFIB) onEnded(fn func(netip.Prefix, func() bool, error)) { // fib_late.go
	if l, ok := f.inner.(lateTeller); ok {
		l.onEnded(fn)
	}
}

func (f *vrfFIB) unwritten(p netip.Prefix) bool {
	l, ok := f.inner.(interface{ unwritten(netip.Prefix) bool })
	return ok && l.unwritten(p)
}

func (f *vrfFIB) flush() {
	if l, ok := f.inner.(interface{ flush() }); ok {
		l.flush()
	}
}

// Close closes the table's own socket.
func (f *vrfFIB) Close() error {
	if c, ok := f.inner.(io.Closer); ok {
		return c.Close()
	}
	return nil
}

func (f *vrfFIB) connected(r *Route, on bool) {
	if cf, ok := f.inner.(connectedFIB); ok {
		cf.connected(r, on)
	}
}

func (f *vrfFIB) prep(r *Route) (*Route, error) {
	if r.Encap == "srv6" {
		return f.prepSRv6(r)
	}
	if r.Encap != "mpls" {
		return r, nil
	}
	if !f.mpls && (f.on == nil || !f.on.Load()) {
		f.noteOnce(slog.LevelWarn, "mpls", "VPN routes are not installed: the kernel does not forward MPLS (CONFIG_MPLS_ROUTING; see show mpls forwarding-table)")
		return nil, fmt.Errorf("%w: kernel MPLS routing (CONFIG_MPLS_ROUTING) not available", errFIBSkipped)
	}
	hops := r.paths()
	var paths []PathNH
	var shares []float64
	weighted := false
	for _, h := range hops {
		lsps := f.global.TransportColor(h.Addr, h.Color)
		if len(lsps) == 0 {
			// normal while the IGP or LDP converges: not a warning
			f.noteOnce(slog.LevelInfo, "nh "+h.Addr.String(), "VPN routes are not installed: no label switched path to their next hop", "nexthop", h.Addr)
			continue
		}
		delete(f.warned, "nh "+h.Addr.String())
		weighted = weighted || h.Weight > 0
		total := 0.0
		for _, p := range lsps { // a segment routing policy shares unevenly
			total += float64(max(p.Weight, 1))
			weighted = weighted || p.Weight > 0
		}
		for _, p := range lsps {
			if len(paths) == maxNextHops {
				break
			}
			p.Labels = append(slices.Clone(p.Labels), h.Labels...)
			paths = append(paths, p)
			shares = append(shares, float64(max(h.Weight, 1))*float64(max(p.Weight, 1))/total)
		}
	}
	if len(paths) == 0 {
		return nil, fmt.Errorf("%w: no label switched path to VPN next hop %s", errFIBPending, r.NextHop)
	}
	delete(f.warned, "mpls")
	if weighted {
		for i, w := range bwWeights(shares) { // bgp_linkbw.go
			paths[i].Weight = w
		}
	}
	cp := *r
	cp.Onlink, cp.Color = true, 0
	cp.NextHop, cp.Ifindex, cp.Labels, cp.Weight, cp.Alt = paths[0].Addr, paths[0].Ifindex, paths[0].Labels, paths[0].Weight, nil
	if len(paths) > 1 {
		cp.Alt = paths[1:]
	}
	return &cp, nil
}

// noteOnce logs why VPN routes are skipped, once per reason until it clears.
func (f *vrfFIB) noteOnce(level slog.Level, key, msg string, args ...any) {
	if f.warned[key] {
		return
	}
	if f.warned == nil {
		f.warned = map[string]bool{}
	}
	f.warned[key] = true
	slog.Log(context.Background(), level, msg, append([]any{"proto", "vrf", "vrf", f.name}, args...)...)
}

func (f *vrfFIB) Replace(r *Route) error {
	cp, err := f.prep(r)
	if err != nil {
		return err
	}
	return f.program(r.Prefix, cp)
}

// Refresh is Replace for a route the kernel already has: it writes only if the
// resolved path or labels differ.
func (f *vrfFIB) Refresh(r *Route) error {
	cp, err := f.prep(r)
	if err != nil {
		return err
	}
	if cp.same(f.last[r.Prefix]) {
		return nil
	}
	return f.program(r.Prefix, cp)
}

func (f *vrfFIB) program(p netip.Prefix, r *Route) error {
	if err := f.inner.Replace(r); err != nil {
		delete(f.last, p)
		return err
	}
	if f.last == nil {
		f.last = map[netip.Prefix]*Route{}
	}
	f.last[p] = r
	return nil
}

// Delete needs no resolution: the kernel matches on prefix, table and protocol.
func (f *vrfFIB) Delete(r *Route) error {
	delete(f.last, r.Prefix)
	return f.inner.Delete(r)
}

// watchTransport reprograms the VRFs' MPLS routes when the default table or the
// LDP labels change, since their next hops and transport labels come from there.
func (m *VRFs) watchTransport(ctx context.Context, changed <-chan struct{}) {
	for {
		select {
		case <-ctx.Done():
			return
		case <-changed:
			for _, v := range m.list() {
				v.mrib.ResyncMPLS()
			}
		}
	}
}

// ---------------------------------------------------------------- status

type VRFStatus struct {
	Name       string           `json:"name"`
	Table      uint32           `json:"table"`
	Interfaces []string         `json:"interfaces,omitempty"`
	RD         string           `json:"rd,omitempty"`
	ImportRT   []string         `json:"import_rt,omitempty"`
	ExportRT   []string         `json:"export_rt,omitempty"`
	Label      uint32           `json:"label,omitempty"`
	VNI        uint32           `json:"vni,omitempty"`
	EVPNRD     string           `json:"evpn_rd,omitempty"`
	RouterMAC  string           `json:"router_mac,omitempty"`
	Fabric     *VRFFabricStatus `json:"fabric_external,omitempty"` // the second L3VNI (evpn_fabricvni.go)
	Routes     int              `json:"routes"`
	Imported   int              `json:"imported"`
	Neighbors  int              `json:"bgp_neighbors"`
}

func rtStrings(rts []uint64) []string {
	var out []string
	for _, rt := range rts {
		out = append(out, extCommString(rt)[3:])
	}
	return out
}

func (m *VRFs) Status(ifaces []InterfaceConf) []VRFStatus {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []VRFStatus
	for _, v := range m.list() {
		s := VRFStatus{Name: v.name, Table: v.p.table, VNI: v.cfg.VNI, Imported: len(v.imported), Fabric: v.fabricStatus()}
		if v.mrib != nil {
			s.Routes = len(v.mrib.Selected())
		}
		if v.bgp != nil {
			s.Neighbors = len(v.bgp.peers)
		}
		for _, ic := range ifaces {
			if ic.VRF == v.name {
				s.Interfaces = append(s.Interfaces, ic.Name)
			}
		}
		if v.p.vpn {
			s.RD, s.Label = v.p.rd.String(), v.p.label
			s.ExportRT = rtStrings(v.p.exportRT)
			var imp []uint64
			for rt := range v.p.importRT {
				imp = append(imp, rt)
			}
			sort.Slice(imp, func(i, j int) bool { return imp[i] < imp[j] })
			s.ImportRT = rtStrings(imp)
		}
		if v.cfg.VNI != 0 {
			s.EVPNRD, s.RouterMAC = v.p.evpnRD.String(), v.rmac.String()
			if s.ExportRT == nil {
				s.ExportRT = rtStrings(v.p.evpnExportRT)
				for rt := range v.p.evpnImportRT {
					s.ImportRT = append(s.ImportRT, extCommString(rt)[3:])
				}
			}
		}
		out = append(out, s)
	}
	return out
}

// get returns a VRF by name.
func (m *VRFs) get(name string) (*VRF, error) {
	if m == nil {
		return nil, fmt.Errorf("vrf %s not found", name)
	}
	v := m.lookup(name)
	if v == nil {
		return nil, fmt.Errorf("vrf %s not found", name)
	}
	return v, nil
}

// ---------------------------------------------------------------- startup

// vrfConnectedFilter keeps interfaces that belong to a VRF (and the VRF
// devices themselves) out of the default table's connected routes.
func vrfConnectedFilter(cfg *Config) func(string) bool {
	names := map[string]bool{}
	for _, v := range cfg.VRFs {
		names[v.Name] = true
	}
	return defaultTableFilter(names, ifaceMaster, isVRFDevice)
}

// defaultTableFilter also drops the members of a VRF the configuration does not
// mention: something else made it, and its subnets are not in the default table.
func defaultTableFilter(vrfs map[string]bool, master func(string) string, isVRF func(string) bool) func(string) bool {
	return func(ifn string) bool {
		m := master(ifn)
		return !vrfs[ifn] && !vrfs[m] && (m == "" || !isVRF(m))
	}
}

// Create all transport VRFs before the tunnels, regardless of declaration order.
// ApplyPolicy switches the VRF instances and the leaker to a new compiled
// policy (a live route-map change) and leaks every route again through it.
func (m *VRFs) ApplyPolicy(cfg *Config) {
	m.setPolicy(cfg.policy)
	for _, v := range m.list() {
		i := slices.IndexFunc(cfg.VRFs, func(c VRFConfig) bool { return c.Name == v.name })
		if v.bgp != nil && i >= 0 {
			v.bgp.ApplyPolicy(cfg.vrfBGPConfig(&cfg.VRFs[i]), cfg.policy)
		}
	}
	m.releak()
}

func (m *VRFs) setPolicy(p *routePolicy) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.pol = p
}

// list and lookup read the set of VRFs, which changes while the router runs. They only
// take listMu, so they may be called with any other lock held.
func (m *VRFs) list() []*VRF {
	if m == nil {
		return nil
	}
	m.listMu.RLock()
	defer m.listMu.RUnlock()
	return m.vrfs
}

func (m *VRFs) lookup(name string) *VRF {
	if m == nil {
		return nil
	}
	m.listMu.RLock()
	defer m.listMu.RUnlock()
	return m.byName[name]
}

// ribs lists the VRFs' RIBs.
func (m *VRFs) ribs() (out []*MainRIB) {
	for _, v := range m.list() {
		if v.mrib != nil {
			out = append(out, v.mrib)
		}
	}
	return out
}

// remove withdraws everything one VRF exported and imported and forgets it. The other
// VRFs are not touched.
func (m *VRFs) remove(v *VRF) {
	m.mu.Lock()
	defer m.mu.Unlock()
	defer m.syncFabricHosts() // when v is no longer in the list
	if v.bgp != nil {
		v.bgp.mu.Lock()
		v.bgp.onBest = nil
		v.bgp.mu.Unlock()
		// What was exported, not what the VRF's BGP has now: a route that has just gone
		// from it may still have its withdrawal in the queue, which skips removed VRFs.
		for n := range maps.Clone(v.exported) {
			m.exportRoute(v, n, nil)
		}
	}
	for key, ir := range v.imported {
		m.unrefRMAC(v, ir)
		delete(v.imported, key)
	}
	m.global.rtcVRF(v.p.importRT, -1)
	m.listMu.Lock()
	defer m.listMu.Unlock()
	m.vrfs = slices.DeleteFunc(slices.Clone(m.vrfs), func(x *VRF) bool { return x == v })
	byName := maps.Clone(m.byName)
	delete(byName, v.name)
	m.byName = byName
}

// retarget gives a running VRF other route targets. The caller then offers all routes again
// (releak), which changes what is exported and imported.
func (m *VRFs) retarget(v *VRF, p *vrfParams) {
	m.mu.Lock()
	old := v.p.importRT
	v.p = p // first: rtcVRF asks the neighbors for routes of new targets again
	m.mu.Unlock()
	m.global.rtcVRF(p.importRT, 1) // and a target that stays is never without a user
	m.global.rtcVRF(old, -1)
}

// stop unhooks the leaker from the default instance.
func (m *VRFs) stop() {
	if m.global == nil {
		return
	}
	m.global.mu.Lock()
	m.global.onVPN, m.global.onVPNBackup = nil, nil
	m.global.mu.Unlock()
	m.global.vrfRIBs.Store(nil)
	m.local.onChange(nil)
	m.global.pmu.Lock()
	m.global.acceptVRF = nil
	m.global.pmu.Unlock()
}

// releak queues every leakable best path again.
func (m *VRFs) releak() {
	if m.global != nil {
		m.global.eachBest(func(n nlri, best *bgpPath) {
			if isVPN(n.Fam) || n.Fam == famEVPN && leaksToVRFs(n) {
				m.enqueue(leakEvent{n: n, best: best})
			}
		})
		m.global.eachVPNBackup(func(n nlri, x *bgpPath) { m.enqueue(leakEvent{n: n, best: x, backup: true}) })
	}
	for _, v := range m.list() {
		if v.bgp == nil {
			continue
		}
		v.bgp.offerAll() // bgp_bestext.go
	}
}

// eachBest calls f for every destination's best path, with the lock held.
func (b *BGP) eachBest(f func(n nlri, best *bgpPath)) {
	b.mu.Lock()
	defer b.mu.Unlock()
	for n, d := range b.dests {
		if d.best != nil {
			f(n, d.best)
		}
	}
}
