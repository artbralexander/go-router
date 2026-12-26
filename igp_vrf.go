package main

import (
	"fmt"
	"log/slog"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
)

// ============================================================================
// IGP instances in VRFs, as FRR runs them: "router ospf 2 vrf red",
// "ipv6 router ospf 2 vrf red" and "router isis TAG vrf red" (FRR's "router ospf
// vrf red" and "router isis TAG vrf red" read the same). Each is a full instance of
// its protocol: the engine is the default one's, given the VRF's RIB, and it only
// sees the interfaces enslaved to the VRF device. Its routes go into the VRF's RIB,
// so the VRF's BGP can redistribute them into VPNv4/VPNv6 and the other way round.
//
// Configuration: VRFConfig.OSPF, .OSPF6 and .ISIS. IOS text puts the interface
// lines ("ip ospf N area A", "ipv6 ospf N area A", "ip router isis") of a VRF member
// into its VRF's instance when the text defines one; without one they stay with
// the default instance, which is what configurations from before this file did.
//
// The validators and planners written for the default instances run on a view of
// the configuration (igpView) whose OSPF/OSPF6/ISIS are the VRF's.
// ============================================================================

// igpInstance is the OSPF, OSPFv3 and IS-IS configuration of one routing table: the
// default instances (VRF "") or one VRF's.
type igpInstance struct {
	VRF   string
	OSPF  *OSPFConfig
	OSPF6 *OSPF6Config // IPv6
	ISIS  *ISISConfig

	OSPF6v4 *OSPF6Config // OSPFv3's IPv4 address family (ospfv3_config.go)
}

// igpInstances returns the default instances first, then those of each VRF that has any.
func (c *Config) igpInstances() []igpInstance {
	out := []igpInstance{{"", c.OSPF, c.ospf6In("", false), c.ISIS, c.ospf6In("", true)}}
	for i := range c.VRFs {
		v := &c.VRFs[i]
		v6, v4 := c.ospf6In(v.Name, false), c.ospf6In(v.Name, true)
		if v.OSPF != nil || v6 != nil || v4 != nil || v.ISIS != nil {
			out = append(out, igpInstance{v.Name, v.OSPF, v6, v.ISIS, v4})
		}
	}
	return out
}

// igpView is c with one instance's IGP sections in place of the default ones.
func (c *Config) igpView(in igpInstance) *Config {
	v := *c
	v.OSPF, v.OSPF6, v.ISIS = in.OSPF, in.OSPF6, in.ISIS
	return &v
}

func (c *Config) vrfConf(name string) *VRFConfig {
	for i := range c.VRFs {
		if c.VRFs[i].Name == name {
			return &c.VRFs[i]
		}
	}
	return nil
}

// ifaceRefVRF is the VRF of an interface an IGP names by name or by address; known
// is false when the configuration does not say.
func (c *Config) ifaceRefVRF(name, addr string) (vrf string, known bool) {
	if a, err := netip.ParseAddr(name); err == nil && addr == "" {
		name, addr = "", a.String() // OSPFv3 names an interface by its address in Name
	}
	for _, ic := range c.Interfaces {
		if name != "" {
			if ic.Name == name {
				return ic.VRF, true
			}
			continue
		}
		for _, s := range ic.Addresses {
			if p, err := netip.ParsePrefix(s); err == nil && p.Addr().String() == addr {
				return ic.VRF, true
			}
		}
	}
	for _, p := range c.PPPoE {
		if name != "" && p.Device == name {
			return p.VRF, true
		}
	}
	return "", false
}

// ---- validation

// validateVRFIGPs checks the IGP instances of the VRFs with the default instances'
// validators, and what only a VRF instance must satisfy.
func (c *Config) validateVRFIGPs() error {
	for _, in := range c.igpInstances()[1:] {
		v := c.igpView(in)
		where := "vrf " + in.VRF
		check := func(err error) error {
			if err != nil {
				return fmt.Errorf("%s: %w", where, err)
			}
			return nil
		}
		if in.OSPF != nil && in.OSPF.LinkState != nil || in.OSPF6 != nil && in.OSPF6.LinkState != nil || in.OSPF6v4 != nil && in.OSPF6v4.LinkState != nil ||
			in.ISIS != nil && in.ISIS.LinkState != nil {
			return check(errLSVRF) // bgp_ls.go
		}
		if o := in.OSPF; o != nil {
			if err := check(validateOSPFBase(o)); err != nil {
				return err
			}
			if err := checkIGPInstanceID("ospf", o.Process, o.RouterID); err != nil {
				return check(err)
			}
			if a, err := netip.ParseAddr(o.Area); err != nil || !a.Is4() { // the default instance finds out at start
				return check(fmt.Errorf("ospf: area %q is not a dotted-quad area id", o.Area))
			}
			if o.LDPSync {
				return check(fmt.Errorf("ospf: mpls ldp sync runs in the default instance only"))
			}
			if o.GR.restart() {
				return check(fmt.Errorf("ospf: graceful restart (restarting side) runs in the default instance only; the helper side works in a vrf"))
			}
			for _, a := range o.Areas {
				if len(a.VirtualLinks) > 0 {
					return check(fmt.Errorf("ospf: virtual links run in the default instance only"))
				}
			}
			for _, ic := range o.Interfaces {
				if err := c.checkIGPIface("ospf", in.VRF, ic.Name, ic.Address); err != nil {
					return check(err)
				}
			}
		}
		if o := in.OSPF6; o != nil && !o.v3 {
			if err := checkIGPInstanceID("ospf6", o.Process, o.RouterID); err != nil {
				return check(err)
			}
			if o.GR.restart() {
				return check(fmt.Errorf("ospf6: graceful restart (restarting side) runs in the default instance only; the helper side works in a vrf"))
			}
			for _, ic := range o.Interfaces {
				if err := c.checkIGPIface("ospf6", in.VRF, ic.Name, ""); err != nil {
					return check(err)
				}
			}
		}
		if s := in.ISIS; s != nil {
			if s.Tag != "" && !validISISTag(s.Tag) {
				return check(fmt.Errorf("isis: bad area tag %q", s.Tag))
			}
			if s.LDPSync {
				return check(fmt.Errorf("isis: mpls ldp sync runs in the default instance only"))
			}
			if s.GR.restart() {
				return check(fmt.Errorf("isis: graceful restart (restarting side) runs in the default instance only; the helper side works in a vrf"))
			}
			for _, ic := range s.Interfaces {
				if err := c.checkIGPIface("isis", in.VRF, ic.Name, ic.Address); err != nil {
					return check(err)
				}
			}
		}
		for _, f := range []func() error{v.validateOSPF6, v.validateISISRedist, v.validateISISLevels, v.validateISIS,
			func() error { return validateIGPOptions(v) }, func() error { return validateIGPGR(v) },
			func() error { return validateOSPFKeyChains(v) }} {
			if err := check(f()); err != nil {
				return err
			}
		}
	}
	return nil
}

func checkIGPInstanceID(proto string, process int, rid string) error {
	if process < 0 || process > 65535 {
		return fmt.Errorf("%s: process id %d out of range 1-65535", proto, process)
	}
	if rid != "" {
		if a, err := netip.ParseAddr(rid); err != nil || !a.Is4() {
			return fmt.Errorf("%s: router-id %q is not an IPv4 address", proto, rid)
		}
	}
	return nil
}

// checkIGPIface refuses an interface of a VRF instance that the configuration puts in
// another table. An interface the configuration does not describe is accepted: it
// may be made by something else, and the instance only uses it once it is in the VRF.
func (c *Config) checkIGPIface(proto, vrf, name, addr string) error {
	got, known := c.ifaceRefVRF(name, addr)
	if !known || got == vrf {
		return nil
	}
	where := "the default table"
	if got != "" {
		where = "vrf " + got
	}
	return fmt.Errorf("%s interface %s is in %s, not in vrf %s", proto, ifLabel(name, addr), where, vrf)
}

func validISISTag(s string) bool {
	if s == "" || len(s) > 64 {
		return false
	}
	for _, r := range s {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '_' || r == '.') {
			return false
		}
	}
	return true
}

// ---- IOS text

// vrfOSPF, vrfOSPF6 and vrfISIS return a VRF's instance, creating it.
func (b *iosB) vrfOSPF(vrf string) *OSPFConfig {
	v := b.curVRFNamed(vrf)
	if v.OSPF == nil {
		v.OSPF = &OSPFConfig{}
	}
	return v.OSPF
}

func (b *iosB) vrfOSPF6(vrf string) *OSPF6Config {
	v := b.curVRFNamed(vrf)
	if v.OSPF6 == nil {
		v.OSPF6 = &OSPF6Config{}
	}
	return v.OSPF6
}

func (b *iosB) vrfISIS(vrf string) *ISISConfig {
	v := b.curVRFNamed(vrf)
	if v.ISIS == nil {
		v.ISIS = &ISISConfig{}
	}
	return v.ISIS
}

// enterIGP starts a router block: "router ospf N [vrf NAME]", "router ospf vrf NAME",
// "ipv6 router ospf N [vrf NAME]", "router isis [TAG] [vrf NAME]". It finds the
// process ID, tag and VRF in the tokens after the protocol keyword.
func (b *iosB) enterIGP(proto string, t []string) {
	i := slices.Index(t, proto)
	var id, vrf string
	rest := t[i+1:]
	if len(rest) > 0 && rest[0] != "vrf" {
		id, rest = rest[0], rest[1:]
	}
	if len(rest) >= 2 && rest[0] == "vrf" {
		vrf = rest[1]
	}
	b.igpVRF = vrf
	switch {
	case proto == "isis" && vrf != "":
		b.vrfISIS(vrf).Tag = id
	case proto == "isis":
		b.isisExplicit = true
		b.isis()
	case vrf != "" && t[0] == "ipv6":
		n, _ := strconv.Atoi(id)
		b.vrfOSPF6(vrf).Process = n
	case vrf != "":
		n, _ := strconv.Atoi(id)
		b.vrfOSPF(vrf).Process = n
	case t[0] == "ipv6":
		b.ospf6Explicit = true
		b.ospf6()
	default:
		b.ospfExplicit = true
		b.ospf()
	}
}

// setIGPRouterID is "router-id A.B.C.D" in a router block: an instance in a VRF keeps
// its own, the default instances set the global one.
func (b *iosB) setIGPRouterID(v6 bool, id string) {
	switch {
	case v6 && b.v3.settings != nil: // router ospfv3 (ios_ospfv3.go)
		b.v3.settings.RouterID = id
	case b.igpVRF == "":
		b.c.RouterID = id
	case v6:
		b.vrfOSPF6(b.igpVRF).RouterID = id
	default:
		b.vrfOSPF(b.igpVRF).RouterID = id
	}
}

// moveVRFIGPIfaces puts the interface settings that interface blocks gave the default
// instances into the instance of the interface's VRF, where the text defines one.
// A default instance that only interface lines created, and that has none left, goes.
func (b *iosB) moveVRFIGPIfaces() {
	c := b.c
	if o := c.OSPF; o != nil {
		var keep []OSPFIfaceConf
		for _, ic := range o.Interfaces {
			vrf, _ := c.ifaceRefVRF(ic.Name, ic.Address)
			v := c.vrfConf(vrf)
			if vrf == "" || v == nil || v.OSPF == nil {
				keep = append(keep, ic)
				continue
			}
			if v.OSPF.Area == "" { // "" stays "": settings only, or the instance's default area
				v.OSPF.Area = ic.Area
			}
			mergeOSPFIface(v.OSPF, ic)
		}
		if len(keep) != len(o.Interfaces) {
			o.Interfaces = keep
			if !slices.ContainsFunc(keep, func(ic OSPFIfaceConf) bool { return ic.Area == o.Area }) {
				o.Area = "" // it came from a moved interface: the first remaining one's
				for _, ic := range keep {
					if ic.Area != "" {
						o.Area = ic.Area
						break
					}
				}
			}
			if len(keep) == 0 && !b.ospfExplicit {
				c.OSPF = nil
			}
		}
	}
	if o := c.OSPF6; o != nil {
		var keep []OSPF6IfaceConf
		for _, ic := range o.Interfaces {
			vrf, _ := c.ifaceRefVRF(ic.Name, "")
			v := c.vrfConf(vrf)
			if vrf == "" || v == nil || v.OSPF6 == nil {
				keep = append(keep, ic)
				continue
			}
			if v.OSPF6.Area == "" {
				v.OSPF6.Area = ic.Area
			}
			if i := slices.IndexFunc(v.OSPF6.Interfaces, func(x OSPF6IfaceConf) bool { return x.Name == ic.Name }); i >= 0 {
				v.OSPF6.Interfaces[i].Passive = v.OSPF6.Interfaces[i].Passive || ic.Passive
				ic.Passive = v.OSPF6.Interfaces[i].Passive
				v.OSPF6.Interfaces[i] = ic
			} else {
				v.OSPF6.Interfaces = append(v.OSPF6.Interfaces, ic)
			}
		}
		if len(keep) != len(o.Interfaces) {
			o.Interfaces = keep
			if !slices.ContainsFunc(keep, func(ic OSPF6IfaceConf) bool { return ic.Area == o.Area }) {
				o.Area = ""
				for _, ic := range keep {
					if ic.Area != "" {
						o.Area = ic.Area
						break
					}
				}
			}
			if len(keep) == 0 && !b.ospf6Explicit {
				c.OSPF6 = nil
			}
		}
	}
	if s := c.ISIS; s != nil {
		var keep []ISISIfaceConf
		for _, ic := range s.Interfaces {
			vrf, _ := c.ifaceRefVRF(ic.Name, ic.Address)
			v := c.vrfConf(vrf)
			if vrf == "" || v == nil || v.ISIS == nil {
				keep = append(keep, ic)
				continue
			}
			if i := slices.IndexFunc(v.ISIS.Interfaces, func(x ISISIfaceConf) bool { return x.Name == ic.Name && x.Address == ic.Address }); i >= 0 {
				ic.Passive = ic.Passive || v.ISIS.Interfaces[i].Passive
				v.ISIS.Interfaces[i] = ic
			} else {
				v.ISIS.Interfaces = append(v.ISIS.Interfaces, ic)
			}
		}
		if len(keep) != len(s.Interfaces) {
			s.Interfaces = keep
			if len(keep) == 0 && !b.isisExplicit {
				c.ISIS = nil
			}
		}
	}
}

// mergeOSPFIface adds an interface's settings to a VRF instance that may already know
// it from "passive-interface" in its router block.
func mergeOSPFIface(o *OSPFConfig, ic OSPFIfaceConf) {
	i := slices.IndexFunc(o.Interfaces, func(x OSPFIfaceConf) bool { return x.Name == ic.Name && x.Address == ic.Address })
	if i < 0 {
		o.Interfaces = append(o.Interfaces, ic)
		return
	}
	ic.Passive = ic.Passive || o.Interfaces[i].Passive
	if ic.Area == "" {
		ic.Area = o.Interfaces[i].Area
	}
	o.Interfaces[i] = ic
}

// ospfProc is the process ID the instance's interface lines name.
func (in igpInstance) ospfProc(process int) string {
	if in.VRF == "" || process == 0 {
		return "1"
	}
	return strconv.Itoa(process)
}

// routerLine is the line that opens the instance's block for proto ("router ospf",
// "ipv6 router ospf" or "router isis").
func (in igpInstance) routerLine(proto string) string {
	switch {
	case in.VRF == "" && proto == "router isis":
		return proto
	case in.VRF == "":
		return proto + " 1"
	case proto == "router isis" && in.ISIS.Tag != "":
		return proto + " " + in.ISIS.Tag + " vrf " + in.VRF
	case proto == "router isis":
		return proto + " vrf " + in.VRF
	case proto == "router ospf" && in.OSPF.Process != 0:
		return fmt.Sprintf("%s %d vrf %s", proto, in.OSPF.Process, in.VRF)
	case proto == "ipv6 router ospf" && in.OSPF6.Process != 0:
		return fmt.Sprintf("%s %d vrf %s", proto, in.OSPF6.Process, in.VRF)
	}
	return proto + " vrf " + in.VRF
}

// ---- runtime

// vrfIGP holds the IGP instances running in one VRF. Written by the units while the
// reconciler holds stateMu, read by the API under its read lock.
type vrfIGP struct {
	ospf  *OSPF
	ospf6 *OSPF6
	isis  *ISIS
	dv    dvIGP // RIP (rip_config.go)
	babel *Babel

	ospf6v4 *OSPF6 // OSPFv3's IPv4 address family
}

func (r *Router) vrfIGPOf(vrf string) *vrfIGP {
	if r.vrfIGPs == nil {
		r.vrfIGPs = map[string]*vrfIGP{}
	}
	h := r.vrfIGPs[vrf]
	if h == nil {
		h = &vrfIGP{}
		r.vrfIGPs[vrf] = h
	}
	return h
}

// inVRFOnly accepts the members of VRF vrf.
func inVRFOnly(vrf string) func(string) bool {
	return func(n string) bool { return ifaceMaster(n) == vrf }
}

// effectiveRID is the router ID of an instance: its own, or the global one.
func effectiveRID(own string, global netip.Addr) netip.Addr {
	if a, err := netip.ParseAddr(own); err == nil {
		return a
	}
	return global
}

// vrfRIBFor is the RIB of a running VRF, for the IGP units that depend on its unit.
func (r *Router) vrfRIBFor(vrf string) (*MainRIB, error) {
	if v := r.vrfs.lookup(vrf); v != nil && v.mrib != nil {
		return v.mrib, nil
	}
	return nil, fmt.Errorf("vrf %s is not running", vrf)
}

func vrfOSPFConf(vrf string) func(*Config) *OSPFConfig {
	return func(c *Config) *OSPFConfig {
		if v := c.vrfConf(vrf); v != nil {
			return v.OSPF
		}
		return nil
	}
}

func vrfOSPF6Conf(vrf string, v4 bool) func(*Config) *OSPF6Config {
	return func(c *Config) *OSPF6Config { return c.ospf6In(vrf, v4) }
}

func vrfISISConf(vrf string) func(*Config) *ISISConfig {
	return func(c *Config) *ISISConfig {
		if v := c.vrfConf(vrf); v != nil && v.ISIS != nil && v.ISIS.NET != "" {
			return v.ISIS
		}
		return nil
	}
}

// vrfIGPUnits are the units of the IGP instances of VRF vrf; they hold on to the VRF's
// unit, whose RIB they write.
func (r *Router) vrfIGPUnits(vrf string) []*unit {
	h := r.vrfIGPOf(vrf)
	ospf := igpUnit(r, "ospf vrf "+vrf, &h.ospf, vrfOSPFConf(vrf), ospfRestartReason,
		func(c *Config) (*OSPF, error) {
			cfg := vrfOSPFConf(vrf)(c)
			rib, err := r.vrfRIBFor(vrf)
			if err != nil {
				return nil, err
			}
			return newOSPFIn(vrf, cfg, effectiveRID(cfg.RouterID, c.routerID), rib)
		},
		func(o *OSPF, b *BFD) { o.mu.Lock(); o.bfd = b; o.mu.Unlock() },
		func(c *OSPFConfig) []string { return append(c.policyRefs(), ospfFilterLists(c)...) })
	ospf6At := func(name string, field **OSPF6, v4 bool) *unit {
		conf := vrfOSPF6Conf(vrf, v4)
		return igpUnit(r, name+" vrf "+vrf, field, conf, ospf6RestartReason,
			func(c *Config) (*OSPF6, error) {
				rib, err := r.vrfRIBFor(vrf)
				if err != nil {
					return nil, err
				}
				return newOSPF6In(vrf, conf(c), c.ospf6RouterID(vrf, v4), rib)
			},
			func(o *OSPF6, b *BFD) { o.mu.Lock(); o.bfd = b; o.mu.Unlock() },
			func(c *OSPF6Config) []string { return append(c.policyRefs(), c.filterLists()...) })
	}
	ospf6, ospf6v4 := ospf6At("ospf6", &h.ospf6, false), ospf6At(ospf6IPv4, &h.ospf6v4, true)
	isis := igpUnit(r, "isis vrf "+vrf, &h.isis, vrfISISConf(vrf), isisRestartReason,
		func(c *Config) (*ISIS, error) {
			rib, err := r.vrfRIBFor(vrf)
			if err != nil {
				return nil, err
			}
			return newISISIn(vrf, vrfISISConf(vrf)(c), c.routerID, rib)
		},
		func(s *ISIS, b *BFD) { s.mu.Lock(); s.bfd = b; s.mu.Unlock() },
		isisRouteMaps)
	for _, u := range []*unit{ospf, ospf6, ospf6v4, isis} {
		u.deps = []string{"vrf " + vrf}
	}
	return []*unit{ospf, ospf6, ospf6v4, isis}
}

// newOSPFIn is newOSPF for an instance in VRF vrf ("" is the default instance).
func newOSPFIn(vrf string, cfg *OSPFConfig, rid netip.Addr, mrib *MainRIB) (*OSPF, error) {
	o, err := newOSPF(cfg, rid, mrib)
	if err != nil || vrf == "" {
		return o, err
	}
	o.vrf, o.log = vrf, o.log.With("vrf", vrf)
	keep := inVRFOnly(vrf)
	o.resolve = func(name, addr string) (*ifaceInfo, error) { return resolveIfaceIn(name, addr, keep) }
	o.qol.scan = func() []ifAddr { return scanIPv4In(vrf) }
	o.cfg = expandNetworks(cfg, o.qol.scan())
	o.applyPE() // ospf_sham.go
	return o, nil
}

func newOSPF6In(vrf string, cfg *OSPF6Config, rid netip.Addr, mrib *MainRIB) (*OSPF6, error) {
	o, err := newOSPF6(cfg, rid, mrib)
	if err != nil || vrf == "" {
		return o, err
	}
	o.vrf, o.log = vrf, o.log.With("vrf", vrf)
	keep := inVRFOnly(vrf)
	o.resolve = o.withFamily(func(name string) (*ifaceInfo, error) { return resolveIface6In(name, keep) })
	o.applyPE() // ospf_sham.go
	return o, nil
}

func newISISIn(vrf string, cfg *ISISConfig, rid netip.Addr, mrib *MainRIB) (*ISIS, error) {
	s, err := newISIS(cfg, rid, mrib)
	if err != nil || vrf == "" {
		return s, err
	}
	s.vrf, s.log = vrf, s.log.With("vrf", vrf)
	keep := inVRFOnly(vrf)
	s.resolve = func(name, addr string) (*ifaceInfo, error) { return resolveIfaceIn(name, addr, keep) }
	return s, nil
}

// warnDefaultIGPInVRF logs the interfaces a default instance names that the
// configuration puts in a VRF: they ran like this before instances in VRFs existed,
// and still do, but the routes they bring go to the default table.
func warnDefaultIGPInVRF(c *Config, proto string, names [][2]string) {
	for _, n := range names {
		if vrf, _ := c.ifaceRefVRF(n[0], n[1]); vrf != "" {
			slog.Warn("interface of the default instance is in a vrf: its routes go to the default table; configure the instance in the vrf instead",
				"proto", proto, "if", ifLabel(n[0], n[1]), "vrf", vrf)
		}
	}
}

// igpFor picks the instance an API request names with ?vrf= (none: the default).
func igpFor[P any](r *Router, req *http.Request, def P, pick func(*vrfIGP) P) (P, string) {
	vrf := req.URL.Query().Get("vrf")
	if vrf == "" {
		return def, ""
	}
	var zero P
	if h := r.vrfIGPs[vrf]; h != nil {
		return pick(h), vrf
	}
	return zero, vrf
}

// igpRouterNodes is the grammar after "router ospf", "ipv6 router ospf" or "router
// isis": a process ID (an area tag for IS-IS), optionally followed by "vrf NAME", or
// FRR's "vrf NAME" alone.
func igpRouterNodes(proto string, mode string) []*cliNode {
	enter := func(b *iosB, t []string) error { b.enterIGP(proto, t); return nil }
	vrf := func() *cliNode {
		return kw("vrf", "Run the instance in a VRF", param("WORD", "VRF name").enter(mode).set(enter))
	}
	id := param("<1-65535>", "Process ID", vrf())
	if proto == "isis" {
		id = param("WORD", "ISO routing area tag", vrf())
	}
	return []*cliNode{vrf(), id.enter(mode).set(enter)}
}

func igpNotConfigured(proto, vrf string) string {
	if vrf == "" {
		return proto + " not configured"
	}
	return proto + " not configured in vrf " + vrf
}

func ospfIfaceRefs(o *OSPFConfig) (out [][2]string) {
	for _, ic := range o.Interfaces {
		out = append(out, [2]string{ic.Name, ic.Address})
	}
	return
}

func ospf6IfaceRefs(o *OSPF6Config) (out [][2]string) {
	for _, ic := range o.Interfaces {
		out = append(out, [2]string{ic.Name, ""})
	}
	return
}

func isisIfaceRefs(s *ISISConfig) (out [][2]string) {
	for _, ic := range s.Interfaces {
		out = append(out, [2]string{ic.Name, ic.Address})
	}
	return
}

// vrfNote is " (vrf NAME)" for show output, "" for the default instances.
func vrfNote(vrf string) string {
	if vrf == "" {
		return ""
	}
	return " (vrf " + vrf + ")"
}

func isisTagNote(tag string) string {
	if tag == "" {
		return ""
	}
	return " " + tag
}

// vrfRedistIGP is "redistribute ospf|ospf6|isis" in "address-family ipv4|ipv6 vrf NAME":
// the routes of the VRF's own instance of the protocol.
func vrfRedistIGP(proto, help string) *cliNode {
	return kw(proto, help).set(func(b *iosB, _ []string) error {
		b.c.BGP.Redistribute = appendUnique(b.c.BGP.Redistribute, proto)
		return nil
	}).many()
}

// negateIGPInterfaces drops the interface lines of the IGP instance "no ROUTER ..."
// removed, which would otherwise bring it back: those of the members of its VRF or,
// for a default instance, of the interfaces not in a VRF with an instance of its own.
func (s *cfgSession) negateIGPInterfaces(router string, canon []string, drop func(string) bool) {
	gone := tokenVRF(canon)
	have := map[string]bool{} // VRFs whose instance is still configured
	for _, l := range s.tree {
		if l.text == router || strings.HasPrefix(l.text, router+" ") {
			have[tokenVRF(strings.Fields(l.text))] = true
		}
	}
	if have[gone] {
		return // still there (the "no" removed a line inside it)
	}
	for _, l := range s.tree {
		if !strings.HasPrefix(l.text, "interface ") {
			continue
		}
		vrf := ""
		for _, c := range l.children {
			if v, ok := strings.CutPrefix(c.text, "vrf forwarding "); ok {
				vrf = strings.TrimSpace(v)
			}
		}
		owner := vrf
		if !have[vrf] && gone != vrf {
			owner = "" // no instance of its own: the default one has it
		}
		if owner == gone {
			l.children = slices.DeleteFunc(l.children, func(c *cfgLine) bool { return drop(c.text) })
		}
	}
}

// tokenVRF is NAME in "... vrf NAME", or "".
func tokenVRF(t []string) string {
	if i := slices.Index(t, "vrf"); i >= 0 && i+1 < len(t) {
		return t[i+1]
	}
	return ""
}
