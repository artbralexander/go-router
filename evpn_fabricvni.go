package main

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"
)

// A second L3VNI of a VRF, for the other fabrics of a border gateway (evpn_border.go):
//
//	vrf definition red
//	 vni 5000                                     ! our fabric
//	 route-target both 65001:5000
//	 vni 6000 fabric-external                     ! the fabrics of fabric-external neighbors
//	 route-target both 65002:6000 fabric-external
//
// The VRF then has two bridges and VXLAN devices, and both lead into its one table. A route
// leaves through the device of the VNI it was received with, so its VTEP gets the VNI and
// router MAC it asked for, whichever neighbor it came from. Which route targets count, and
// which VNI this router announces, is a matter of the neighbor: fabric-external or not.
//
// A route of the VRF that both sides get is announced twice, once for each. The two need
// different route distinguishers, or they would be one route to BGP: the second has the
// router ID and the second VNI. Everything else is that of evpn_border.go: pathAttrs.fabric
// says who gets which.
//
// The neighbors of the other fabrics may be its leaves themselves, whose type 2 routes with
// an IP address say where a host is. A VRF with a second L3VNI that installs host routes
// takes them; the VNIs that they bridge stay apart.

// vrfFabric is what a VRF uses with the other fabrics.
type vrfFabric struct {
	vni      uint32
	rd       routeDist
	importRT map[uint64]bool
	exportRT []uint64
}

// externalVNI is the second L3VNI in effect. Without a first one it has none.
func (v *VRFConfig) externalVNI() uint32 {
	if v.VNI == 0 {
		return 0
	}
	return v.VNIExternal
}

// fabric derives the settings toward the other fabrics; nil without a second L3VNI. Without
// route targets of its own that side has the VRF's; with none at all, ASN:VNI as always.
func (v *VRFConfig) fabric(asn uint32, routerID netip.Addr, p *vrfParams) (*vrfFabric, error) {
	imp, err := parseRTs(v.RouteTargetsExternal, v.ImportRTExternal)
	if err != nil {
		return nil, err
	}
	exp, err := parseRTs(v.RouteTargetsExternal, v.ExportRTExternal)
	if err != nil {
		return nil, err
	}
	vni := v.externalVNI()
	if vni == 0 {
		return nil, nil
	}
	f := &vrfFabric{vni: vni, rd: rdIP(routerID, uint16(vni)), importRT: p.evpnImportRT, exportRT: p.evpnExportRT}
	if len(imp) == 0 && len(exp) == 0 {
		if !p.evpnRTsDefault {
			return f, nil
		}
		rt, err := parseRouteTarget(fmt.Sprintf("%d:%d", asn, vni))
		if err != nil {
			return nil, err
		}
		imp, exp = []uint64{rt}, []uint64{rt}
	}
	f.importRT, f.exportRT = map[uint64]bool{}, exp
	for _, rt := range imp {
		f.importRT[rt] = true
	}
	return f, nil
}

// checkFabricRDs: a second route distinguisher that is also another one of this router would
// make one route of two.
func checkFabricRDs(ps map[string]*vrfParams) error {
	for _, name := range sortedKeys(ps) {
		f := ps[name].fabric
		if f == nil {
			continue
		}
		for _, other := range sortedKeys(ps) {
			o := ps[other]
			if f.rd == o.rd || f.rd == o.evpnRD || other != name && o.fabric != nil && f.rd == o.fabric.rd {
				return fmt.Errorf("vrf %s: vni %d fabric-external has the route distinguisher %s, and so has vrf %s: use another vni or rd", name, f.vni, f.rd, other)
			}
		}
	}
	return nil
}

// ---------------------------------------------------------------- devices

// l3Device is the bridge and VXLAN device of an L3VNI.
type l3Device struct {
	vni    uint32
	br, vx int
}

// l3dev is the device for routes with this VNI.
func (v *VRF) l3dev(vni uint32) l3Device {
	if f := v.p.fabric; f != nil && vni == f.vni {
		return l3Device{f.vni, v.brExt, v.vxExt}
	}
	return l3Device{v.cfg.VNI, v.brIdx, v.vxIdx}
}

// takesVNI: the VRF can send with the VNI of a type 5 route. A VRF with one L3VNI does not
// look at it.
func (v *VRF) takesVNI(vni uint32) bool {
	return v.p.fabric == nil || v.ownVNI(vni)
}

func (v *VRF) ownVNI(vni uint32) bool {
	return vni == v.cfg.VNI || v.p.fabric != nil && vni == v.p.fabric.vni
}

// evpnTargets are the route targets the VRF takes routes with, from a neighbor of our fabric
// or of another.
func (v *VRF) evpnTargets(external bool) map[uint64]bool {
	if external && v.p.fabric != nil {
		return v.p.fabric.importRT
	}
	return v.p.evpnImportRT
}

// ---------------------------------------------------------------- announcing

// exportFabric announces a route of the VRF to the other fabrics with the second L3VNI, or
// takes it back (a nil, or not for them). VRFs.mu is held.
func (m *VRFs) exportFabric(v *VRF, n nlri, a *pathAttrs) {
	f := v.p.fabric
	if f == nil {
		return
	}
	// no gateway address: the other fabrics do not hear where the host is
	t5, extra := (&evpnRoute{Type: evpnIPPrefix, RD: f.rd, Prefix: n.Prefix, Labels: []uint32{f.vni}}).nlri()
	if a == nil || a.fabric == fabricInternal || !v.border.Fabrics || !m.vtep.IsValid() {
		m.global.RemoveLocal(t5)
		return
	}
	a = a.clone()
	a.fabric = fabricExternal
	setRouteTargets(a, f.exportRT)
	a.ExtCommunities = append(a.ExtCommunities, encapVXLAN(), routerMACComm(v.rmac))
	a.NextHop, a.LinkLocal = m.vtep, netip.Addr{}
	m.global.SetLocal(t5, a, extra)
}

// ---------------------------------------------------------------- host routes of other fabrics

// syncFabricHosts tells BGP whether a VRF uses the hosts' addresses in the type 2 routes of
// other fabrics. m.mu is held.
func (m *VRFs) syncFabricHosts() {
	if m.global == nil {
		return
	}
	m.global.takeFabricHosts(slices.ContainsFunc(m.list(), func(v *VRF) bool { return v.bgp != nil && v.p.fabric != nil && v.hostRoutes }))
}

// takeFabricHosts changes which routes are taken from fabric-external neighbors, and asks
// for them again.
func (b *BGP) takeFabricHosts(on bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.fabricHosts == on {
		return
	}
	b.fabricHosts = on
	for s := range b.sessions {
		if !s.families[famEVPN] || !s.peer.cfg.fabricExternal() {
			continue
		}
		if err := b.softIn(s); err != nil {
			b.log.Warn("the host routes of another fabric need a hard reset", "neighbor", s.peer.name(), "err", err)
		}
	}
}

// isHostRoute: a type 2 route with an IP address.
func isHostRoute(n nlri) bool { return len(n.EVPN) > 20 && n.EVPN[0] == evpnMACIP }

// otherFabricPath: the path is from another fabric, so nothing of it is bridged here.
func (x *bgpPath) otherFabricPath() bool {
	return x != nil && x.src != nil && x.src.peer.cfg.fabricExternal()
}

// ---------------------------------------------------------------- configuration

const fabricWord = "fabric-external" // as in "neighbor X peer-type fabric-external"

func addFabricVNIGrammar(g map[string]*cliNode) {
	vni := childNamed(g[modeVRF], "vni").children[0]
	// its own key: "vni 5000" and "vni 6000 fabric-external" do not replace each other
	vni.with(kw(fabricWord, "The L3VNI of the fabrics behind the fabric-external neighbors").key(1).set(func(b *iosB, t []string) error {
		b.curVRF().VNIExternal = uint32(atoi(t[1]))
		return nil
	}))
	for _, dir := range childNamed(g[modeVRF], "route-target").children {
		dir.children[0].with(kw(fabricWord, "For the routes of the fabric-external neighbors").set(func(b *iosB, t []string) error {
			if _, err := parseRouteTarget(t[2]); err != nil {
				return err
			}
			v := b.curVRF()
			l := map[string]*[]string{"both": &v.RouteTargetsExternal, "import": &v.ImportRTExternal, "export": &v.ExportRTExternal}[t[1]]
			*l = appendUnique(*l, t[2])
			return nil
		}).many())
	}
}

func renderFabricRTs(w func(depth int, f string, a ...any), v *VRFConfig) {
	for _, l := range []struct {
		dir string
		rts []string
	}{{"both", v.RouteTargetsExternal}, {"import", v.ImportRTExternal}, {"export", v.ExportRTExternal}} {
		for _, rt := range l.rts {
			w(1, "route-target %s %s %s", l.dir, rt, fabricWord)
		}
	}
}

// fabricRTLine: "no route-target both X" does not take "route-target both X fabric-external"
// along, which is another setting.
func fabricRTLine(mode string, canon []string, line string) bool {
	return mode == modeVRF && len(canon) == 3 && canon[0] == "route-target" && strings.HasSuffix(line, " "+fabricWord)
}

// ---------------------------------------------------------------- status

// VRFFabricStatus is a VRF's side toward the other fabrics (show vrf detail).
type VRFFabricStatus struct {
	VNI      uint32   `json:"vni"`
	RD       string   `json:"rd,omitempty"`
	ImportRT []string `json:"import_rt,omitempty"`
	ExportRT []string `json:"export_rt,omitempty"`
	Idle     string   `json:"idle,omitempty"` // why it is not used
}

// fabricStatus: m.mu is held.
func (v *VRF) fabricStatus() *VRFFabricStatus {
	f := v.p.fabric
	if f == nil {
		if v.cfg.VNIExternal != 0 {
			return &VRFFabricStatus{VNI: v.cfg.VNIExternal, Idle: "the vrf has no vni of its own fabric"}
		}
		return nil
	}
	s := &VRFFabricStatus{VNI: f.vni, RD: f.rd.String(), ExportRT: rtStrings(f.exportRT)}
	for rt := range f.importRT {
		s.ImportRT = append(s.ImportRT, extCommString(rt)[3:])
	}
	slices.Sort(s.ImportRT)
	if !v.border.Fabrics {
		s.Idle = "no neighbor has peer-type fabric-external"
	}
	return s
}

func (c *cliCtx) showVRFFabric(s *VRFFabricStatus) {
	if s == nil {
		return
	}
	if s.RD == "" {
		fmt.Fprintf(c.out, "  Fabric-external L3VNI %d: not used, %s\n", s.VNI, s.Idle)
		return
	}
	fmt.Fprintf(c.out, "  Fabric-external L3VNI %d, EVPN RD %s\n", s.VNI, s.RD)
	if s.Idle != "" {
		fmt.Fprintf(c.out, "    Nothing is announced with it: %s\n", s.Idle)
	}
	for _, l := range []struct {
		dir string
		rts []string
	}{{"Import", s.ImportRT}, {"Export", s.ExportRT}} {
		if len(l.rts) > 0 {
			fmt.Fprintf(c.out, "    %s route-targets: %s\n", l.dir, strings.Join(l.rts, " "))
		}
	}
}

// identity is the part of a VRF's settings that restarts it (Router.identity).
func (f *vrfFabric) identity() string {
	if f == nil {
		return ""
	}
	return fmt.Sprint(f.vni, f.rd, f.importRT, f.exportRT)
}
