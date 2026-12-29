package main

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"
)

// EVPN over MPLS (RFC 7432): the model, its validation, the IOS XE grammar and what the
// instance is given to run. See docs/evpn-mpls.md.
//
//	l2vpn evpn
//	 router-id 10.0.0.1
//	l2vpn evpn instance 10 vlan-based
//	 encapsulation mpls
//	bridge-domain 10
//	 member eth2
//	 member evpn-instance 10
//
// An instance (EVI) that lacks something to run is idle and says why, so that the lines
// can be typed in any order.

const modeEVI = "config-evpn-evi"

func init() { modePrompt[modeEVI] = "config-evpn-evi" }

// EVPNInstance is an EVPN instance with MPLS encapsulation. The bridge domain that has it
// as a member is what it connects.
type EVPNInstance struct {
	ID int `json:"id"` // 1-65535
	// RD defaults to PE address:ID, the route targets to ASN:ID.
	RD       string   `json:"rd,omitempty"`
	ImportRT []string `json:"import_rt,omitempty"`
	ExportRT []string `json:"export_rt,omitempty"`
	// Encapsulation is "mpls" (the default) or "srv6" (evpn_srv6.go), then with a locator.
	Encapsulation string `json:"encapsulation,omitempty"`
	Locator       string `json:"srv6_locator,omitempty"`
	// ControlWord asks the other PEs for a control word in the frames they send here.
	ControlWord bool `json:"control_word,omitempty"`
	// PointToPoint: the instance has services (evpn_vpws.go) instead of a bridge domain.
	PointToPoint bool          `json:"point_to_point,omitempty"`
	Services     []EVPNService `json:"services,omitempty"`
}

func (e *EVPNConfig) instance(id int) *EVPNInstance {
	if e == nil {
		return nil
	}
	for i := range e.Instances {
		if e.Instances[i].ID == id {
			return &e.Instances[i]
		}
	}
	return nil
}

// evInstPlan is one instance as it runs.
type evInstPlan struct {
	ID     uint32
	RD     routeDist
	Imp    []uint64
	Exp    []uint64
	CW     bool
	Bridge int
	ACs    []string
	Aging  int
	MTU    int
	Routed bool   // an interface l2bdN
	VPP    bool   // VPP has it (runPlanEVPNMPLS)
	Loc    string // over SRv6: the locator of its SIDs
}

// evMPLSPlan is what the EVPN instance over MPLS is given.
type evMPLSPlan struct {
	PE    netip.Addr
	ID    netip.Addr // of route distinguishers: PE over MPLS
	SRv6  bool       // evpn_srv6.go
	ASN   uint32
	EVIs  []evInstPlan
	Wires []evWirePlan // point-to-point services
}

// evIdle is an instance that does not run, and why.
type evIdle struct {
	ID      int    `json:"id"`
	Service string `json:"service,omitempty"`
	Why     string `json:"why"`
}

// evpnPE is this router's address in EVPN over MPLS.
func (c *Config) evpnPE() netip.Addr {
	if s := c.EVPN.RouterID; s != "" {
		if a, err := netip.ParseAddr(s); err == nil {
			return a
		}
		if ic := c.ifaceByName(s); ic != nil && ic.VRF == "" {
			for _, p := range ic.Addresses {
				if p, err := netip.ParsePrefix(p); err == nil && p.Addr().Is4() {
					return p.Addr()
				}
			}
		}
		return netip.Addr{}
	}
	l := c.L2VPN
	if l == nil {
		l = &L2VPNConfig{}
	}
	return l.routerIDOf(c)
}

// planEVPNMPLS works out the instances that can run; nil without any. All of a router run
// over MPLS or all over SRv6, because the segments and the election know a PE by one address:
// the first one that can run decides, and the others are idle.
func planEVPNMPLS(c *Config) (*evMPLSPlan, []evIdle) {
	if c.EVPN == nil {
		return nil, nil
	}
	srv6 := slices.ContainsFunc(c.EVPN.Instances, func(e EVPNInstance) bool { return e.srv6() })
	mpls := slices.ContainsFunc(c.EVPN.Instances, func(e EVPNInstance) bool { return !e.srv6() })
	if !srv6 || !mpls {
		return planEVPNOver(c, srv6, nil)
	}
	first := func(p *evMPLSPlan) int {
		n := 1 << 16
		if p != nil {
			for _, x := range p.EVIs {
				n = min(n, int(x.ID))
			}
			for _, x := range p.Wires {
				n = min(n, int(x.EVI))
			}
		}
		return n
	}
	a, _ := planEVPNOver(c, false, nil)
	b, _ := planEVPNOver(c, true, nil)
	lead := min(first(a), first(b))
	return planEVPNOver(c, first(b) < first(a), &lead)
}

// planEVPNOver plans the instances of one encapsulation. lead is the instance that decided
// between the two.
func planEVPNOver(c *Config, srv6 bool, lead *int) (*evMPLSPlan, []evIdle) {
	if c.EVPN == nil || len(c.EVPN.Instances) == 0 {
		return nil, nil
	}
	if c.BGP == nil {
		var idle []evIdle
		for _, in := range c.EVPN.Instances {
			idle = append(idle, evIdle{ID: in.ID, Why: "no router bgp"})
		}
		return nil, idle
	}
	p := &evMPLSPlan{PE: c.evpnPE(), ASN: c.BGP.ASN, SRv6: srv6}
	if p.ID = p.PE; srv6 {
		p.PE = c.srv6Source()
		if !p.ID.Is4() {
			p.ID = c.routerID
		}
	}
	var idle []evIdle
	vniRD := map[routeDist]uint32{}
	if c.vxlanEVPN() {
		for _, v := range c.EVPN.VNIs {
			rd := rdIP(c.routerID, uint16(v.VNI))
			if v.RD != "" {
				rd, _ = parseRD(v.RD)
			}
			vniRD[rd] = v.VNI
		}
		run, _ := c.stitches()
		for vni, s := range run {
			rd, _ := parseRD(s.RD)
			vniRD[rd] = vni
		}
	}
	for _, in := range c.EVPN.Instances {
		if in.srv6() != srv6 {
			if lead != nil {
				idle = append(idle, evIdle{ID: in.ID, Why: fmt.Sprintf("the instances of a router have one encapsulation, and instance %d decides: %s", *lead, map[bool]string{true: "srv6", false: "mpls"}[srv6])})
			}
			continue
		}
		x := evInstPlan{ID: uint32(in.ID), CW: in.ControlWord && !srv6, MTU: l2vpnDefaultMTU}
		if srv6 {
			x.Loc = in.Locator
		}
		why := ""
		var bd *BridgeDomainConfig
		if c.L2VPN != nil {
			for i := range c.L2VPN.BridgeDomains {
				if c.L2VPN.BridgeDomains[i].EVPNInstance == in.ID {
					bd = &c.L2VPN.BridgeDomains[i]
				}
			}
		}
		if in.RD != "" {
			x.RD, _ = parseRD(in.RD)
		} else if p.ID.Is4() {
			x.RD = rdIP(p.ID, uint16(in.ID))
		}
		switch {
		case srv6 && c.srv6Lacks(&in, p) != "":
			why = c.srv6Lacks(&in, p)
		case srv6 && bd != nil && bd.VNI != 0:
			// the gateway's routes and election have no SIDs (evpn_multisite.go)
			why = fmt.Sprintf("bridge-domain %d has vni %d: an instance over SRv6 is not joined to VXLAN", bd.ID, bd.VNI)
		case srv6 && bd != nil && bd.VFI != "":
			why = fmt.Sprintf("bridge-domain %d has vfi %s: an instance over SRv6 is not joined to pseudowires", bd.ID, bd.VFI)
		case !srv6 && !p.PE.Is4():
			why = "no PE address: router-id " + c.EVPN.RouterID + " has no IPv4 address"
		case bd != nil && in.PointToPoint:
			why = fmt.Sprintf("bridge-domain %d has a point-to-point instance as member", bd.ID)
		case bd == nil && !in.PointToPoint:
			why = "not a member of any bridge-domain"
		case vniRD[x.RD] != 0:
			why = fmt.Sprintf("vni %d has the same route distinguisher: set rd", vniRD[x.RD])
		}
		if why != "" {
			idle = append(idle, evIdle{ID: in.ID, Why: why})
			continue
		}
		def := []string{fmt.Sprintf("%d:%d", c.BGP.ASN, in.ID)}
		rts := func(l []string) (out []uint64) {
			if len(l) == 0 {
				l = def
			}
			for _, s := range l {
				rt, _ := parseRouteTarget(s)
				out = append(out, rt)
			}
			return out
		}
		x.Imp, x.Exp = rts(in.ImportRT), rts(in.ExportRT)
		if in.PointToPoint {
			idle = append(idle, c.planWires(p, &in, x)...)
			continue
		}
		x.Bridge, x.ACs, x.Aging = bd.ID, slices.Clone(bd.Interfaces), bd.aging()
		x.Routed = c.ifaceByName(l2BridgeName(bd.ID)) != nil
		for _, ac := range x.ACs {
			if ic := c.ifaceByName(ac); ic != nil && ic.MTU > x.MTU {
				x.MTU = ic.MTU
			}
		}
		p.EVIs = append(p.EVIs, x)
	}
	if len(p.EVIs)+len(p.Wires) == 0 {
		return nil, idle
	}
	return p, idle
}

// vxlanEVPN: the EVPN instance over VXLAN runs. "l2vpn evpn" with nothing but MPLS
// instances needs no VTEP, and neither does one whose last instance is gone.
func (c *Config) vxlanEVPN() bool {
	return c.EVPN != nil && (c.EVPN.VTEP != "" || len(c.EVPN.VNIs) > 0)
}

// evpnBridge: the bridge domain belongs to a running EVPN instance and not to the
// pseudowire manager.
func (c *Config) evpnBridge(id int) bool {
	p, _ := planEVPNMPLS(c)
	return p != nil && slices.ContainsFunc(p.EVIs, func(x evInstPlan) bool { return x.Bridge == id })
}

// evpnBridgesOnly: l2vpn has nothing but bridge domains of EVPN instances.
func (c *Config) evpnBridgesOnly() bool {
	l := c.L2VPN
	return len(l.Xconnects)+len(l.VFIs) == 0 && len(l.BridgeDomains) > 0 &&
		!slices.ContainsFunc(l.BridgeDomains, func(b BridgeDomainConfig) bool { return !c.evpnBridge(b.ID) })
}

// pseudowires is the l2vpn section without the bridge domains of EVPN instances. Those with
// pseudowires too stay: the manager needs to know the bridge, which EVPN makes.
func (c *Config) pseudowires() *L2VPNConfig {
	if c.L2VPN == nil {
		return nil
	}
	l := *c.L2VPN
	l.BridgeDomains = slices.DeleteFunc(slices.Clone(l.BridgeDomains), func(b BridgeDomainConfig) bool { return c.evpnBridge(b.ID) && b.VFI == "" })
	return &l
}

// planMHMPLS is planMH for the instances over MPLS. A segment belongs to one of the two:
// with ports in a VNI it stays with VXLAN.
func planMHMPLS(c *Config) mhPlan {
	p := planSegments(c)
	ev, _ := planEVPNMPLS(c)
	if ev == nil {
		p.Segs = nil
		return p
	}
	if c.vxlanEVPN() {
		p.Idle = nil // told there
	}
	p.Segs = slices.DeleteFunc(p.Segs, func(s mhSegPlan) bool {
		clear(s.Access)
		for _, x := range ev.EVIs {
			for _, ac := range x.ACs {
				if parent, vlan, sub := subInterface(ac); ac == s.Port || sub && parent == s.Port {
					s.Access[x.ID] = ac
					if sub {
						s.Tags[x.ID] = uint32(vlan)
					}
				}
			}
		}
		for _, x := range ev.Wires {
			if parent, _, sub := subInterface(x.AC); x.AC == s.Port || sub && parent == s.Port {
				s.Access[x.ID], s.Tags[x.ID] = x.AC, x.Source
			}
		}
		if len(s.Access) == 0 {
			return true
		}
		for _, v := range c.EVPN.VNIs {
			for _, ap := range v.Ports {
				if parent, _, sub := subInterface(ap.Name); ap.Name == s.Port || sub && parent == s.Port {
					p.Idle = append(p.Idle, mhIdle{s.ID, s.Port, "used by a VNI: a segment is either in VXLAN or in MPLS instances"})
					return true
				}
			}
		}
		return false
	})
	return p
}

func (c *Config) validateEVPNInstances() error {
	e := c.EVPN
	if e == nil {
		return nil
	}
	if s := e.RouterID; s != "" {
		if a, err := netip.ParseAddr(s); err == nil && (!a.Is4() || a.IsUnspecified() || a.IsMulticast()) {
			return fmt.Errorf("l2vpn evpn router-id %s: want an IPv4 address or an interface", s)
		} else if err != nil {
			if err := validIfname(s); err != nil {
				return fmt.Errorf("l2vpn evpn router-id: %w", err)
			}
		}
	}
	ids, rds := map[int]bool{}, map[string]int{}
	for _, in := range e.Instances {
		if in.ID < 1 || in.ID > 65535 || ids[in.ID] {
			return fmt.Errorf("l2vpn evpn instance %d is outside 1-65535 or defined twice", in.ID)
		}
		ids[in.ID] = true
		bad := func(err error) error { return fmt.Errorf("l2vpn evpn instance %d: %w", in.ID, err) }
		if in.Encapsulation != "" && in.Encapsulation != "mpls" && !in.srv6() {
			return bad(fmt.Errorf("encapsulation %s: an instance runs over mpls or srv6; a VXLAN service is a vni of l2vpn evpn", in.Encapsulation))
		}
		if strings.ContainsAny(in.Locator, " \t\r\n") {
			return bad(fmt.Errorf("locator %q: a name has no spaces", in.Locator))
		}
		if in.RD != "" {
			if _, err := parseRD(in.RD); err != nil {
				return bad(err)
			}
			if o, dup := rds[in.RD]; dup {
				return bad(fmt.Errorf("has the rd of instance %d", o))
			}
			rds[in.RD] = in.ID
		}
		if _, err := parseRTs(in.ImportRT, in.ExportRT); err != nil {
			return bad(err)
		}
	}
	return c.validateVPWS()
}

// validateEVPNBridge checks the EVPN side of a bridge domain.
func (c *Config) validateEVPNBridges() error {
	used := map[int]int{}
	for _, b := range c.L2VPN.BridgeDomains {
		if b.EVPNInstance == 0 {
			continue
		}
		user := fmt.Sprintf("bridge-domain %d", b.ID)
		if b.EVPNInstance < 0 || b.EVPNInstance > 65535 {
			return fmt.Errorf("%s: evpn-instance is outside 1-65535", user)
		}
		if o, dup := used[b.EVPNInstance]; dup {
			return fmt.Errorf("evpn-instance %d is a member of bridge-domain %d and %d", b.EVPNInstance, o, b.ID)
		}
		used[b.EVPNInstance] = b.ID
		if c.EVPN == nil {
			continue
		}
		for _, v := range c.EVPN.VNIs {
			for _, p := range v.Ports {
				if p.Name != "" && slices.Contains(b.Interfaces, p.Name) {
					return fmt.Errorf("%s: interface %s is an access port of vni %d", user, p.Name, v.VNI)
				}
			}
		}
	}
	return nil
}

// evpnACPort: a port with layer 2 settings that can be an attachment circuit all the same,
// because they are only about the links of a port-channel.
func evpnACPort(p L2Port) bool {
	return poIfRE.MatchString(p.Name) && p.Mode == "" && !p.Switchport && p.BridgeGroup == 0 && p.EthernetSegment != 0
}

// ---------------------------------------------------------------- grammar

func (b *iosB) evi() *EVPNInstance { return b.c.EVPN.instance(b.evpnEVI) }

// evpnInstanceNode is "l2vpn evpn instance N vlan-based".
func evpnInstanceNode() *cliNode {
	enter := func(b *iosB, t []string) error {
		e := b.evpnConf()
		b.evpnEVI = atoi(t[3])
		in := e.instance(b.evpnEVI)
		if in == nil {
			e.Instances = append(e.Instances, EVPNInstance{ID: b.evpnEVI, PointToPoint: t[4] == evpnTypeP2P})
		} else if in.kind() != t[4] {
			return fmt.Errorf("instance %d is %s: remove it first", b.evpnEVI, in.kind())
		}
		return nil
	}
	return kw("instance", "EVPN instance over MPLS or SRv6",
		param("<1-65535>", "Instance number (EVI), the same on every PE of the service",
			kw("vlan-based", "One bridge domain (RFC 7432 VLAN-based service)").enter(modeEVI).set(enter),
			kw("point-to-point", "Point-to-point services (EVPN-VPWS, RFC 8214)").enter(modeEVI).set(enter)))
}

// evpnRouterIDNode is "router-id" in "l2vpn evpn" mode.
func evpnRouterIDNode() *cliNode {
	set := func(b *iosB, t []string) error { b.evpnConf().RouterID = t[1]; return nil }
	return kw("router-id", "PE address of the EVPN instances over MPLS (default: l2vpn router-id, then the LDP router ID)",
		param("A.B.C.D", "Address").set(set).key(1),
		interfaceNameParam("Interface that has the address").set(set).key(1))
}

func addEVPNInstanceGrammar(g map[string]*cliNode) {
	evi := func(f func(e *EVPNInstance, t []string)) func(b *iosB, t []string) error {
		return func(b *iosB, t []string) error { f(b.evi(), t); return nil }
	}
	rt := func(imp, exp bool) *cliNode {
		return param("ASN:NN", "Route target").set(func(b *iosB, t []string) error {
			if _, err := parseRouteTarget(t[2]); err != nil {
				return err
			}
			e := b.evi()
			if imp {
				e.ImportRT = appendUnique(e.ImportRT, t[2])
			}
			if exp {
				e.ExportRT = appendUnique(e.ExportRT, t[2])
			}
			return nil
		}).many()
	}
	addEVPNServiceGrammar(g)
	g[modeEVI] = kw("", "",
		evpnServiceNode(),
		kw("encapsulation", "Encapsulation between the PEs",
			kw("mpls", "MPLS (the default)").set(evi(func(e *EVPNInstance, _ []string) { e.Encapsulation = "mpls" })),
			kw("srv6", "IPv6, to the SIDs of the other PEs (RFC 9252)").set(evi(func(e *EVPNInstance, _ []string) { e.Encapsulation = evEncapSRv6 }))),
		kw("segment-routing", "Segment routing",
			kw("srv6", "The SIDs of an instance with encapsulation srv6",
				kw("locator", "Locator the SIDs are allocated in",
					param("WORD", "Locator name").set(evi(func(e *EVPNInstance, t []string) { e.Locator = t[3] }))))),
		kw("rd", "Route distinguisher (default: PE address:instance)",
			param("ASN:NN", "Route distinguisher").set(evi(func(e *EVPNInstance, t []string) { e.RD = t[1] }))),
		kw("route-target", "Route targets (default: ASN:instance)",
			kw("both", "Import and export", rt(true, true)),
			kw("import", "Import", rt(true, false)),
			kw("export", "Export", rt(false, true))),
		kw("control-word", "Ask the other PEs for a control word, so that no router on the way takes a frame for IP").set(evi(func(e *EVPNInstance, _ []string) { e.ControlWord = true })),
	)
}

func renderEVPNInstances(w func(int, string, ...any), sep func(), e *EVPNConfig) {
	for _, in := range e.Instances {
		w(0, "l2vpn evpn instance %d %s", in.ID, in.kind())
		if in.Encapsulation != "" {
			w(1, "encapsulation %s", in.Encapsulation)
		}
		if in.Locator != "" {
			w(1, "segment-routing srv6 locator %s", in.Locator)
		}
		if in.RD != "" {
			w(1, "rd %s", in.RD)
		}
		for _, rt := range in.ImportRT {
			w(1, "route-target import %s", rt)
		}
		for _, rt := range in.ExportRT {
			w(1, "route-target export %s", rt)
		}
		if in.ControlWord {
			w(1, "control-word")
		}
		renderEVPNServices(w, &in)
		sep()
	}
}

// evpnMPLSPorts are the attachment circuits of running instances: VPP leaves them to the
// kernel.
func (c *Config) evpnMPLSPorts() (out []string) {
	if p, _ := planEVPNMPLS(c); p != nil {
		for _, x := range p.EVIs {
			out = append(out, x.ACs...)
		}
		for _, x := range p.Wires {
			out = append(out, x.AC)
		}
	}
	return out
}

// evpnMPLSCore are the interfaces labelled frames arrive on, as far as the configuration
// tells: those with "mpls ip", those of labelled BGP neighbors, and those whose subnet
// holds a neighbor in the EVPN family.
func (c *Config) evpnMPLSCore() []string {
	if p, _ := planEVPNMPLS(c); p != nil && p.SRv6 {
		return nil // the SR domain is another matter (srv6.go)
	}
	var out []string
	if c.MPLS != nil {
		out = append(out, c.MPLS.Interfaces...)
	}
	for _, n := range c.mplsBGPIfaces() {
		out = appendUnique(out, n)
	}
	for _, n := range c.BGP.Neighbors {
		e := c.BGP.effective(n)
		a, err := netip.ParseAddr(e.Address)
		if err != nil || !slices.Contains(e.Families, "evpn") && !slices.Contains(e.Families, "l2vpn-evpn") {
			continue
		}
		for _, ic := range c.Interfaces {
			if ic.VRF != "" || strings.HasPrefix(ic.Name, "lo") {
				continue
			}
			for _, s := range ic.Addresses {
				if p, err := netip.ParsePrefix(s); err == nil && p.Masked().Contains(a.Unmap()) {
					out = appendUnique(out, ic.Name)
				}
			}
		}
	}
	return out
}
