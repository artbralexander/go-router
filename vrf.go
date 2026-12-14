package main

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"slices"
	"sort"
	"strings"
	"sync"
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
//           L3VNI, symmetric IRB).
//
// BGP calls the hooks with its lock held, so the work is queued and done by
// the leaker goroutine, which takes the instances' locks one at a time.
// ============================================================================

// vrfDataplane programs VRF devices and L3VNIs.
type vrfDataplane interface {
	EnsureVRF(name string, table uint32) (int, error)
	DeleteVRF(name string) error
	Enslave(ifname string, vrfIdx int) error
	EnsureL3VNI(vrfIdx int, vni uint32, vtep netip.Addr, rmac net.HardwareAddr) (brIdx, vxIdx int, err error)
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
	rmac  net.HardwareAddr
	mrib  *MainRIB
	bgp   *BGP

	imported map[string]importedRoute // guarded by VRFs.mu
}

type importedRoute struct {
	prefix netip.Prefix
	pe     netip.Addr
	rmac   string // non-empty for EVPN (holds a router MAC reference)
}

type leakEvent struct {
	vrf  *VRF // nil: a VPN route of the default instance changed (import)
	n    nlri
	best *bgpPath
}

type rmacKey struct {
	vrf  string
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

	mu      sync.Mutex
	rmacRef map[rmacKey]int

	qmu   sync.Mutex
	queue []leakEvent
	qsig  chan struct{}
}

func newVRFs(global *BGP, pol *routePolicy, dp vrfDataplane, vtep netip.Addr) *VRFs {
	m := &VRFs{global: global, byName: map[string]*VRF{}, dp: dp, pol: pol, vtep: vtep,
		log: slog.With("proto", "vrf"), rmacRef: map[rmacKey]int{}, qsig: make(chan struct{}, 1)}
	if global != nil {
		global.onVPN = func(n nlri, best *bgpPath) { m.enqueue(leakEvent{n: n, best: best}) }
		global.acceptVRF = m.accept
	}
	return m
}

// add registers a VRF (its RIB and BGP instance already created).
func (m *VRFs) add(v *VRF) {
	v.imported = map[string]importedRoute{}
	m.vrfs = append(m.vrfs, v)
	m.byName[v.name] = v
	if v.bgp != nil {
		v.bgp.onBest = func(n nlri, best *bgpPath) { m.enqueue(leakEvent{vrf: v, n: n, best: best}) }
	}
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
		for _, ev := range q {
			if ev.vrf != nil {
				m.exportRoute(ev.vrf, ev.n, ev.best)
			} else {
				m.importRoute(ev.n, ev.best)
			}
		}
		m.mu.Unlock()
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
	return (&evpnRoute{Type: evpnIPPrefix, RD: v.p.evpnRD, Prefix: p, Labels: []uint32{v.cfg.VNI}}).nlri()
}

func (m *VRFs) exportRoute(v *VRF, n nlri, best *bgpPath) {
	if m.global == nil {
		return
	}
	t5, t5extra := v.type5(n.Prefix)
	withdraw := func() {
		if v.p.vpn {
			m.global.RemoveLocal(v.vpnNLRI(n))
		}
		if v.cfg.VNI != 0 {
			m.global.RemoveLocal(t5)
		}
	}
	// imported paths are not exported again (no transit between PEs)
	if best == nil || best.importKey != "" {
		withdraw()
		return
	}
	r := &polRoute{n: n, a: best.Attrs.clone(), weight: best.weight}
	if best.src != nil {
		r.peer = best.src.peer.addr
	}
	if !m.pol.Apply(v.cfg.ExportMap, r) {
		withdraw()
		return
	}
	r.a.HasLocalPref = false
	if v.p.vpn && len(v.p.exportRT) > 0 {
		a := r.a.clone()
		setRouteTargets(a, v.p.exportRT)
		m.global.SetLocal(v.vpnNLRI(n), a, mplsLabelField(v.p.label, true))
	}
	if v.cfg.VNI != 0 && m.vtep.IsValid() {
		a := r.a.clone()
		setRouteTargets(a, v.p.evpnExportRT)
		a.ExtCommunities = append(a.ExtCommunities, encapVXLAN(), routerMACComm(v.rmac))
		a.NextHop, a.LinkLocal = m.vtep, netip.Addr{}
		m.global.SetLocal(t5, a, t5extra)
	}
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

func (m *VRFs) importRoute(n nlri, best *bgpPath) {
	key := n.Fam.String() + " " + n.String()
	evpn := n.Fam == famEVPN
	var prefix netip.Prefix
	var vni uint32
	var labels []uint32
	var rmac net.HardwareAddr
	if evpn {
		var extra []byte
		if best != nil {
			extra = best.extra
		}
		er, err := evpnFromKey(n.EVPN, extra)
		if err != nil || er.Type != evpnIPPrefix {
			return
		}
		prefix = er.Prefix
		if len(er.Labels) > 0 {
			vni = er.Labels[0]
		}
		if best != nil {
			rmac = routerMACOf(best.Attrs)
		}
	} else {
		prefix = n.Prefix
		if best != nil {
			labels = labelsFromField(best.extra)
		}
	}
	for _, v := range m.vrfs {
		if v.bgp == nil {
			continue
		}
		want := best != nil && best.src != nil && best.Attrs.NextHop.IsValid()
		if want && evpn {
			want = v.cfg.VNI != 0 && vni != 0 && rmac != nil && rtMatch(best.Attrs.ExtCommunities, v.p.evpnImportRT)
		} else if want {
			want = len(labels) > 0 && rtMatch(best.Attrs.ExtCommunities, v.p.importRT)
		}
		wgIndex := 0
		if want && best.src.peer.cfg.overlay() {
			if v.cfg.WG == nil || m.global.mesh == nil {
				want = false
			} else {
				view := m.global.mesh.view.Load()
				site := view.sites[best.Attrs.NextHop]
				wgIndex = view.links[v.name][best.Attrs.NextHop]
				want = wgIndex > 0 && site != nil && wgMatches(site.site, best.Attrs.ExtCommunities, v.p.importRT) && m.global.mesh.vpnPath(best)
			}
		}
		var attrs *pathAttrs
		if want {
			r := &polRoute{n: prefixNLRI(prefix), a: best.Attrs.clone(), peer: best.src.peer.addr}
			want = m.pol.Apply(v.cfg.ImportMap, r)
			attrs = r.a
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
		info := &vpnImport{From: n.String(), PE: best.Attrs.NextHop, Labels: labels, VNI: vni,
			Ifindex: v.brIdx, PeerID: best.src.remoteID, PeerAddr: best.src.peer.addr}
		if wgIndex != 0 {
			info.WireGuard, info.Ifindex, info.Labels = true, wgIndex, nil
		}
		ir := importedRoute{prefix: prefix, pe: info.PE}
		if evpn {
			info.RMAC, ir.rmac = rmac.String(), rmac.String()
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
	k := rmacKey{v.name, ir.pe, ir.rmac}
	m.rmacRef[k]++
	if m.rmacRef[k] == 1 && m.dp != nil {
		mac, _ := net.ParseMAC(ir.rmac)
		if err := m.dp.AddRMAC(v.brIdx, v.vxIdx, ir.pe, mac); err != nil {
			m.log.Warn("router mac", "vrf", v.name, "vtep", ir.pe, "rmac", ir.rmac, "err", err)
		}
	}
}

func (m *VRFs) unrefRMAC(v *VRF, ir importedRoute) {
	if ir.rmac == "" {
		return
	}
	k := rmacKey{v.name, ir.pe, ir.rmac}
	if m.rmacRef[k]--; m.rmacRef[k] > 0 {
		return
	}
	delete(m.rmacRef, k)
	if m.dp != nil {
		mac, _ := net.ParseMAC(ir.rmac)
		_ = m.dp.DelRMAC(v.brIdx, v.vxIdx, ir.pe, mac)
	}
}

// ---------------------------------------------------------------- sessions

// accept finds the VRF BGP peer for a connection the default instance accepted
// (with net.ipv4.tcp_l3mdev_accept=1): the VRF owning the local address.
func (m *VRFs) accept(conn net.Conn, remote netip.Addr) *Peer {
	local := conn.LocalAddr().(*net.TCPAddr).AddrPort().Addr().Unmap()
	vrf := ""
	if ifs, err := net.Interfaces(); err == nil {
		for _, ifc := range ifs {
			addrs, _ := ifc.Addrs()
			for _, a := range addrs {
				if ipn, ok := a.(*net.IPNet); ok {
					if ip, ok := netip.AddrFromSlice(ipn.IP); ok && ip.Unmap() == local {
						vrf = ifaceMaster(ifc.Name)
						if _, isVRF := m.byName[ifc.Name]; isVRF {
							vrf = ifc.Name
						}
					}
				}
			}
		}
	}
	for _, v := range m.vrfs {
		if v.bgp != nil && (vrf == "" || v.name == vrf) {
			if p := v.bgp.peers[remote]; p != nil {
				return p
			}
		}
	}
	return nil
}

// ---------------------------------------------------------------- VRF FIB

// vrfFIB programs a VRF's kernel table. MPLS VPN routes are resolved through
// the default table: the VPN label is pushed toward the PE's next hop, under
// the LDP transport label when the PE is not a neighbor.
type vrfFIB struct {
	inner  FIB
	global *MainRIB
	mpls   bool
	// last is what was programmed for each MPLS route, so that a change in the
	// default table rewrites only the routes whose transport changed. The VRF
	// RIB calls every method with its lock held.
	last map[netip.Prefix]*Route
}

func (f *vrfFIB) prep(r *Route) (*Route, error) {
	if r.Encap != "mpls" {
		return r, nil
	}
	if !f.mpls {
		return nil, fmt.Errorf("%w: kernel MPLS routing (CONFIG_MPLS_ROUTING) not available", errFIBSkipped)
	}
	paths := f.global.Transport(r.NextHop)
	if len(paths) == 0 {
		return nil, fmt.Errorf("%w: no label switched path to VPN next hop %s", errFIBSkipped, r.NextHop)
	}
	for i := range paths {
		paths[i].Labels = append(slices.Clone(paths[i].Labels), r.Labels...)
	}
	cp := *r
	cp.Onlink = true
	cp.NextHop, cp.Ifindex, cp.Labels, cp.Alt = paths[0].Addr, paths[0].Ifindex, paths[0].Labels, nil
	if len(paths) > 1 {
		cp.Alt = paths[1:]
	}
	return &cp, nil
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
			for _, v := range m.vrfs {
				v.mrib.ResyncMPLS()
			}
		}
	}
}

// ---------------------------------------------------------------- status

type VRFStatus struct {
	Name       string   `json:"name"`
	Table      uint32   `json:"table"`
	Interfaces []string `json:"interfaces,omitempty"`
	RD         string   `json:"rd,omitempty"`
	ImportRT   []string `json:"import_rt,omitempty"`
	ExportRT   []string `json:"export_rt,omitempty"`
	Label      uint32   `json:"label,omitempty"`
	VNI        uint32   `json:"vni,omitempty"`
	EVPNRD     string   `json:"evpn_rd,omitempty"`
	RouterMAC  string   `json:"router_mac,omitempty"`
	Routes     int      `json:"routes"`
	Imported   int      `json:"imported"`
	Neighbors  int      `json:"bgp_neighbors"`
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
	for _, v := range m.vrfs {
		s := VRFStatus{Name: v.name, Table: v.p.table, VNI: v.cfg.VNI, Imported: len(v.imported)}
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
	v := m.byName[name]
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

// isVRFDevice reports whether name is a kernel VRF device.
func isVRFDevice(name string) bool {
	data, err := os.ReadFile("/sys/class/net/" + name + "/uevent")
	return err == nil && slices.Contains(strings.Fields(string(data)), "DEVTYPE=vrf")
}

// Create all transport VRFs before the tunnels, regardless of declaration order.
type routerLinks struct {
	vrfDataplane
	indices map[string]int
}

func startRouterLinks(cfg *Config, keys *keyStore) (*routerLinks, func(), error) {
	indices := map[string]int{}
	var dp vrfDataplane
	var err error
	var created []string
	cleanup := func() {
		for _, name := range created {
			_ = dp.DeleteVRF(name)
		}
	}
	if len(cfg.VRFs) > 0 {
		dp, err = newVRFDataplane()
		if err != nil {
			return nil, nil, err
		}
		for i, v := range cfg.VRFs {
			if indices[v.Name], err = dp.EnsureVRF(v.Name, v.tableID(i)); err != nil {
				cleanup()
				return nil, nil, fmt.Errorf("vrf %s: %w", v.Name, err)
			}
			created = append(created, v.Name)
		}
	}
	stopLo, err := startLoopbacks(cfg.Interfaces, execRunner)
	if err != nil {
		cleanup()
		return nil, nil, fmt.Errorf("loopback: %w", err)
	}
	stop, err := startGRE(cfg.Interfaces, execRunner)
	if err != nil {
		stopLo()
		cleanup()
		return nil, nil, fmt.Errorf("GRE: %w", err)
	}
	stopWG, err := startWireGuard(cfg.Interfaces, keys, execRunner, func() (wgDataplane, error) { return newWGKernelAs(wgIfAlias) }, restarting.Load)
	if err != nil {
		stop()
		stopLo()
		cleanup()
		return nil, nil, fmt.Errorf("WireGuard: %w", err)
	}
	stopTunnels := func() { stopWG(); stop(); stopLo() }
	syncAddresses(cfg, appliedAddresses, addrDelete)
	for _, ic := range cfg.Interfaces {
		if cfg.dialDevice(ic.Name) {
			continue
		}
		if ic.VRF != "" {
			err := dp.Enslave(ic.Name, indices[ic.VRF])
			if err != nil {
				stopTunnels()
				cleanup()
				return nil, nil, fmt.Errorf("vrf %s interface %s: %w", ic.VRF, ic.Name, err)
			}
		}
		for _, a := range ic.Addresses {
			if err := addrReplace(ic.Name, netip.MustParsePrefix(a), 0, 0); err != nil {
				slog.Warn("interface address", "if", ic.Name, "addr", a, "err", err)
			}
		}
	}
	return &routerLinks{dp, indices}, func() { stopTunnels(); cleanup() }, nil
}

// startVRFs creates L3VNIs, RIBs and BGP instances. It must
// run before the default BGP instance starts (it installs the leak hooks).
// The returned function tears the dataplane down again.
func (r *Router) startVRFs(ctx context.Context, cfg *Config, errc chan<- error, dp *routerLinks) (func(), error) {
	if len(cfg.VRFs) == 0 {
		return func() {}, nil
	}
	var vtep netip.Addr
	if cfg.EVPN != nil {
		vtep, _ = netip.ParseAddr(cfg.EVPN.VTEP)
	}
	var asn uint32
	if cfg.BGP != nil {
		asn = cfg.BGP.ASN
	}
	m := newVRFs(r.bgp, cfg.policy, dp, vtep)
	if r.bgp != nil {
		// let the default instance's listener accept sessions arriving in VRFs
		for _, k := range []string{"net/ipv4/tcp_l3mdev_accept", "net/ipv4/udp_l3mdev_accept"} {
			if err := writeSysctl(k, "1"); err != nil {
				m.log.Warn("sysctl", "key", k, "err", err)
			}
		}
	}
	mpls := mplsAvailable()
	if mpls {
		_ = writeSysctl("net/mpls/platform_labels", "1048575")
		for _, ic := range cfg.Interfaces {
			if ic.VRF == "" {
				_ = writeSysctl("net/mpls/conf/"+ic.Name+"/input", "1")
			}
		}
	} else {
		for _, v := range cfg.VRFs {
			if v.RD != "" {
				m.log.Warn("kernel MPLS routing not available (CONFIG_MPLS_ROUTING): VPNv4/VPNv6 routes are exchanged but not forwarded")
				break
			}
		}
	}
	var cleanup []func()
	done := func() {
		for i := len(cleanup) - 1; i >= 0; i-- {
			cleanup[i]()
		}
	}
	for i := range cfg.VRFs {
		vc := &cfg.VRFs[i]
		name := vc.Name
		p, err := vc.params(i, asn, cfg.routerID)
		if err != nil {
			done()
			return nil, fmt.Errorf("vrf %s: %w", name, err)
		}
		idx := dp.indices[name]

		v := &VRF{cfg: vc, p: p, name: name, idx: idx, rmac: routerMAC(cfg.routerID)}
		if vc.VNI != 0 {
			if v.brIdx, v.vxIdx, err = dp.EnsureL3VNI(idx, vc.VNI, vtep, v.rmac); err != nil {
				done()
				return nil, fmt.Errorf("vrf %s l3vni %d: %w", name, vc.VNI, err)
			}
			vni := vc.VNI
			cleanup = append(cleanup, func() { _ = dp.DeleteL3VNI(vni) })
		}
		var fib FIB
		if *cfg.InstallRoutes {
			if inner, err := newTableFIB(p.table); err != nil {
				m.log.Warn("vrf route installation disabled", "vrf", name, "err", err)
			} else {
				fib = &vrfFIB{inner: inner, global: r.mrib, mpls: mpls}
			}
		}
		v.mrib = newMainRIB(fib)
		v.mrib.name = name
		v.mrib.connected = func(ifn string) bool { return ifaceMaster(ifn) == name }
		go v.mrib.runConnected(ctx.Done())
		cleanup = append(cleanup, v.mrib.Close)
		cleanup = append(cleanup, startStaticRoutes(ctx, v.mrib, vc.StaticRoutes, kernelLink))
		if r.bgp != nil {
			if v.bgp, err = newBGP(cfg.vrfBGPConfig(vc), cfg.routerID, v.mrib); err != nil {
				done()
				return nil, fmt.Errorf("vrf %s: %w", name, err)
			}
			v.bgp.vrf = name
			r.bgp.mdns.attach(v.bgp)
			v.bgp.pol = cfg.policy
		}
		if mpls && p.vpn {
			label := p.label
			if err := mplsPopToVRF(label, idx, true); err != nil {
				m.log.Warn("mpls label", "vrf", name, "label", label, "err", err)
			}
			cleanup = append(cleanup, func() { _ = mplsPopToVRF(label, idx, false) })
		}
		m.add(v)
	}
	for _, v := range m.vrfs {
		if v.bgp != nil {
			go func() { errc <- v.bgp.Run(ctx) }()
		}
	}
	go func() { errc <- m.Run(ctx) }()
	if mpls {
		go m.watchTransport(ctx, r.mrib.Subscribe())
	}
	r.vrfs = m
	return done, nil
}

// ApplyPolicy switches the VRF instances and the leaker to a new compiled
// policy (a live route-map change) and leaks every route again through it.
// The VRF definitions themselves are unchanged (policyOnlyChange).
func (m *VRFs) ApplyPolicy(cfg *Config) {
	m.mu.Lock()
	m.pol = cfg.policy
	m.mu.Unlock()
	for i, v := range m.vrfs {
		if v.bgp != nil && i < len(cfg.VRFs) {
			v.bgp.ApplyPolicy(cfg.vrfBGPConfig(&cfg.VRFs[i]), cfg.policy)
		}
	}
	m.releak()
}

// releak queues every leakable best path again.
func (m *VRFs) releak() {
	if m.global != nil {
		m.global.eachBest(func(n nlri, best *bgpPath) {
			if isVPN(n.Fam) || n.Fam == famEVPN && len(n.EVPN) > 0 && n.EVPN[0] == evpnIPPrefix {
				m.enqueue(leakEvent{n: n, best: best})
			}
		})
	}
	for _, v := range m.vrfs {
		if v.bgp == nil {
			continue
		}
		v.bgp.eachBest(func(n nlri, best *bgpPath) {
			if n.Fam == famIPv4 || n.Fam == famIPv6 {
				m.enqueue(leakEvent{vrf: v, n: n, best: best})
			}
		})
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
