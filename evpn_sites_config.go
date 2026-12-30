package main

import (
	"fmt"
	"net/netip"
	"slices"
)

// Two VXLAN fabrics in one bridge domain (evpn_sites.go): the configuration, and what of it
// can run.
//
//	l2vpn evpn
//	 vni 10100                                  our fabric
//	  route-target both 65000:10100
//	  route-target both 65100:20100 stitching   the other one
//	  stitching vni 20100                       its number there (default: the same)
//	bridge-domain 10
//	 member vni 10100
//	evpn multisite border-gateway 100
//
// "route-target ... stitching" is that of IOS XE; the role of the gateways is that of NX-OS.

// EVPNStitch is the VNI of another fabric that a VNI is joined to.
type EVPNStitch struct {
	VNI      uint32   `json:"vni,omitempty"` // 0: the same number
	RD       string   `json:"rd,omitempty"`
	ImportRT []string `json:"import_rt,omitempty"`
	ExportRT []string `json:"export_rt,omitempty"`
	// Dev is the VNI of the kernel's device, if it cannot be the real one (evpnVNIs)
	Dev uint32 `json:"-"`
}

// farVNI is the number of the VNI in the other fabric.
func (v *EVPNVNIConf) farVNI() uint32 {
	if v.Stitch != nil && v.Stitch.VNI != 0 {
		return v.Stitch.VNI
	}
	return v.VNI
}

func (v *EVPNVNIConf) stitch() *EVPNStitch {
	if v.Stitch == nil {
		v.Stitch = &EVPNStitch{}
	}
	return v.Stitch
}

func (v *EVPNVNIConf) checkStitch() error {
	s := v.Stitch
	if s == nil {
		return nil
	}
	if s.VNI > 0xffffff {
		return fmt.Errorf("evpn vni %d: stitching vni %d is outside 1-16777215", v.VNI, s.VNI)
	}
	if s.RD != "" {
		if _, err := parseRD(s.RD); err != nil {
			return fmt.Errorf("evpn vni %d: stitching: %w", v.VNI, err)
		}
	}
	for _, rt := range slices.Concat(s.ImportRT, s.ExportRT) {
		if _, err := parseRouteTarget(rt); err != nil {
			return fmt.Errorf("evpn vni %d: stitching: %w", v.VNI, err)
		}
	}
	return nil
}

// vniUsers are the VNIs of this router by number, and what each is. They share a UDP port.
func (c *Config) vniUsers() map[uint32]string {
	out := map[uint32]string{}
	for i := range c.Interfaces {
		if g := c.Interfaces[i].GRE; g != nil && g.VNI != 0 && g.port() == vxlanPort {
			out[g.VNI] = "interface " + c.Interfaces[i].Name
		}
	}
	for i := range c.VRFs {
		if c.VRFs[i].VNI != 0 {
			out[c.VRFs[i].VNI] = "the L3VNI of vrf " + c.VRFs[i].Name
		}
		if n := c.VRFs[i].externalVNI(); n != 0 {
			out[n] = "the fabric-external L3VNI of vrf " + c.VRFs[i].Name
		}
	}
	if c.EVPN != nil {
		for _, v := range c.EVPN.VNIs {
			out[v.VNI] = "a VNI of this fabric"
		}
	}
	return out
}

// importRTs are the route targets that a VNI takes routes of our fabric by.
func (v *EVPNVNIConf) importRTs(asn uint32) (out []uint64) {
	l := v.ImportRT
	if len(l) == 0 {
		l = []string{orStr(v.RouteTarget, fmt.Sprintf("%d:%d", asn, v.VNI))}
	}
	for _, s := range l {
		if rt, err := parseRouteTarget(s); err == nil {
			out = append(out, rt)
		}
	}
	return out
}

// stitches are the VNIs of other fabrics that can run, by the VNI of ours, with all their
// settings; idle says why the others cannot.
func (c *Config) stitches() (run map[uint32]*EVPNStitch, idle map[uint32]string) {
	run, idle = map[uint32]*EVPNStitch{}, map[uint32]string{}
	if c.EVPN == nil || !slices.ContainsFunc(c.EVPN.VNIs, func(v EVPNVNIConf) bool { return v.Stitch != nil }) {
		return run, idle
	}
	users := c.vniUsers()
	numbers := map[uint16]bool{0: true} // of route distinguishers
	for _, v := range c.EVPN.VNIs {
		numbers[uint16(v.VNI)] = true
	}
	for _, in := range c.EVPN.Instances {
		numbers[uint16(in.ID)] = true
	}
	why := func(v *EVPNVNIConf) string {
		bd, far := c.bridgeOfVNI(v.VNI), v.farVNI()
		switch {
		case c.BGP == nil:
			return "no router bgp"
		case c.EVPN.VTEP == "":
			return "no vtep source"
		case bd == nil:
			return fmt.Sprintf("vni %d is not a member of a bridge-domain", v.VNI)
		case bd.EVPNInstance != 0:
			return fmt.Sprintf("bridge-domain %d has evpn-instance %d too: a gateway joins two sides, not three", bd.ID, bd.EVPNInstance)
		case bd.VFI != "":
			return fmt.Sprintf("bridge-domain %d has vfi %s too: a gateway joins two sides, not three", bd.ID, bd.VFI)
		case len(v.Stitch.ImportRT) == 0:
			return "no \"route-target import ... stitching\""
		case len(v.Stitch.ExportRT) == 0:
			return "no \"route-target export ... stitching\""
		case far != v.VNI && users[far] != "":
			return fmt.Sprintf("vni %d is %s", far, users[far])
		case far == v.VNI && !c.BGP.otherFabrics():
			ours := v.importRTs(c.BGP.ASN)
			for _, s := range v.Stitch.ImportRT {
				if rt, _ := parseRouteTarget(s); slices.Contains(ours, rt) {
					return fmt.Sprintf("both fabrics have vni %d and route target %s: nothing tells their routes apart (another vni or route target, or \"neighbor X peer-type fabric-external\")", far, s)
				}
			}
		}
		return ""
	}
	for i := range c.EVPN.VNIs {
		v := &c.EVPN.VNIs[i]
		if v.Stitch == nil {
			continue
		}
		if w := why(v); w != "" {
			idle[v.VNI] = w
			continue
		}
		s := *v.Stitch
		s.VNI = v.farVNI()
		users[s.VNI] = fmt.Sprintf("already joined to vni %d", v.VNI)
		run[v.VNI] = &s
	}
	free := uint32(0xffffff)
	for i := range c.EVPN.VNIs {
		v := &c.EVPN.VNIs[i]
		s := run[v.VNI]
		if s == nil {
			continue
		}
		if s.VNI == v.VNI {
			// the kernel has one device for a VNI (evpn_sites_linux.go)
			for users[free] != "" {
				free--
			}
			s.Dev, users[free] = free, "in use"
		}
		if s.RD == "" {
			n := uint16(s.VNI)
			for next := uint16(0xffff); numbers[n]; next-- {
				n = next
			}
			numbers[n] = true
			s.RD = rdIP(c.routerID, n).String()
		}
	}
	return run, idle
}

// stitchDevs is what evpnBase has of the devices: the JSON form of a VNI has no Dev.
func stitchDevs(vnis []EVPNVNIConf) (out []uint32) {
	for _, v := range vnis {
		if v.Stitch != nil {
			out = append(out, v.Stitch.Dev)
		}
	}
	return out
}

// farPlans are the gateways of the other fabrics' VNIs.
func farPlans(plans []gwPlan) (out []gwPlan) {
	for _, p := range plans {
		if p.Far != 0 {
			out = append(out, gwPlan{VNI: p.Far, BD: p.BD, Home: p.VNI})
		}
	}
	return out
}

// addFar makes the instance that has the VNIs of the other fabrics.
func (e *EVPN) addFar() error {
	var far *EVPN
	for _, vc := range e.cfg.VNIs {
		s := vc.Stitch
		if s == nil {
			continue
		}
		if far == nil {
			open, ok := e.dp.(interface{ FarDataplane() (evpnDataplane, error) })
			if !ok {
				return fmt.Errorf("evpn vni %d: this dataplane does not join VXLAN fabrics", vc.VNI)
			}
			dp, err := open.FarDataplane()
			if err != nil {
				return err
			}
			far = newEVPNFar(e, dp)
		}
		v := newEVPNVNI(s.VNI)
		v.dev, v.bridge, v.vxlan = s.Dev, vc.Bridge, farDevice(s.VNI)
		var err error
		if v.rd, err = parseRD(s.RD); err != nil {
			return fmt.Errorf("evpn vni %d: stitching: %w", vc.VNI, err)
		}
		for _, x := range s.ImportRT {
			rt, err := parseRouteTarget(x)
			if err != nil {
				return err
			}
			v.importRT[rt] = true
		}
		for _, x := range s.ExportRT {
			rt, err := parseRouteTarget(x)
			if err != nil {
				return err
			}
			v.exportRT = append(v.exportRT, rt)
		}
		far.vnis[s.VNI] = v
	}
	e.far = far
	return nil
}

func farDevice(vni uint32) string { return fmt.Sprintf("vxlan%ds", vni) }

// ---------------------------------------------------------------- grammar

// evpnRouteTargetNode is "route-target both|import|export RT [stitching]" of a VNI.
func evpnRouteTargetNode() *cliNode {
	stitching := func(imp, exp bool) *cliNode {
		return kw("stitching", "Of the other fabric that a border gateway joins the VNI to").set(func(b *iosB, t []string) error {
			if _, err := parseRouteTarget(t[2]); err != nil {
				return err
			}
			s := b.evpnVNI().stitch()
			if imp {
				s.ImportRT = appendUnique(s.ImportRT, t[2])
			}
			if exp {
				s.ExportRT = appendUnique(s.ExportRT, t[2])
			}
			return nil
		}).many()
	}
	return kw("route-target", "Route target",
		kw("both", "Import and export", param("ASN:NN", "Route target", stitching(true, true)).set(func(b *iosB, t []string) error { b.evpnVNI().RouteTarget = t[2]; return nil })),
		kw("import", "Import", param("ASN:NN", "Route target", stitching(true, false)).set(func(b *iosB, t []string) error {
			b.evpnVNI().ImportRT = appendUnique(b.evpnVNI().ImportRT, t[2])
			return nil
		}).many()),
		kw("export", "Export", param("ASN:NN", "Route target", stitching(false, true)).set(func(b *iosB, t []string) error {
			b.evpnVNI().ExportRT = appendUnique(b.evpnVNI().ExportRT, t[2])
			return nil
		}).many()),
	)
}

func evpnStitchNode() *cliNode {
	return kw("stitching", "The VNI of the other fabric that a border gateway joins this one to",
		kw("vni", "Its number there (default: the same)",
			param("<1-16777215>", "VNI").set(func(b *iosB, t []string) error {
				b.evpnVNI().stitch().VNI = uint32(atoi(t[2]))
				return nil
			})),
		kw("rd", "Route distinguisher of this router's routes in the other fabric (default: router ID and VNI)",
			param("ASN:NN", "Route distinguisher").set(func(b *iosB, t []string) error {
				if _, err := parseRD(t[2]); err != nil {
					return err
				}
				b.evpnVNI().stitch().RD = t[2]
				return nil
			})))
}

func stitchLines(s *EVPNStitch) (out []string) {
	if s == nil {
		return nil
	}
	for _, rt := range s.ImportRT {
		out = append(out, "route-target import "+rt+" stitching")
	}
	for _, rt := range s.ExportRT {
		out = append(out, "route-target export "+rt+" stitching")
	}
	if s.VNI != 0 {
		out = append(out, fmt.Sprintf("stitching vni %d", s.VNI))
	}
	if s.RD != "" {
		out = append(out, "stitching rd "+s.RD)
	}
	return out
}

// farSources says which VTEPs belong to which fabric, where both use one VNI number.
type farSources struct {
	VNI, Dev  uint32 // on the wire, and of the device
	Home, Far []netip.Addr
}
