package main

// "router ospfv3 N" with address families, as IOS XE configures OSPFv3 (RFC 5838):
//
//	interface GigabitEthernet1
//	 ospfv3 cost 20               every process and family on the interface
//	 ospfv3 1 hello-interval 5    both families of process 1
//	 ospfv3 1 ipv4 area 0         this enables the family on the interface
//	 ospfv3 1 ipv4 cost 30        this family only
//	router ospfv3 1
//	 router-id 192.0.2.1          every family of the process
//	 address-family ipv4 unicast
//	  redistribute static         this family only
//	 exit-address-family
//
// The model keeps what was configured where it was configured (OSPFv3Config), so that it
// is shown again as it was typed. settleOSPFv3 resolves it into one OSPF6Config per
// address family and routing table, the form "ipv6 router ospf" has always had, and the
// rest of the router only sees those: igpInstances returns both kinds. The older "ipv6
// router ospf" and "ipv6 ospf" lines stay a model of their own (Config.OSPF6).
//
// Precedence on an interface, as on IOS: "ospfv3 N ipv4|ipv6 ..." over "ospfv3 N ..."
// over "ospfv3 ...". In the router block the address family overrides the process.

import (
	"cmp"
	"fmt"
	"net/netip"
	"slices"
)

// OSPFv3Config is every "router ospfv3" block and "ospfv3" interface line.
type OSPFv3Config struct {
	Processes  []OSPFv3Process `json:"processes,omitempty"`
	Interfaces []OSPFv3Iface   `json:"interfaces,omitempty"`
}

// OSPFv3Process is "router ospfv3 N". Its settings apply to its address families.
type OSPFv3Process struct {
	Process int `json:"process"`
	OSPFv3Settings
	AddressFamilies []OSPFv3AF `json:"address_families,omitempty"`
}

// OSPFv3AF is "address-family ipv4|ipv6 unicast [vrf NAME]": one running instance.
type OSPFv3AF struct {
	Family string `json:"family"` // ipv4 or ipv6
	VRF    string `json:"vrf,omitempty"`
	OSPFv3Settings
}

// OSPFv3Settings are what a process and an address family can set. The IOS text offers
// redistribution, default-information, distance and area ranges in address families only.
type OSPFv3Settings struct {
	RouterID        string          `json:"router_id,omitempty"`
	Redistribute    []string        `json:"redistribute,omitempty"`
	Areas           []OSPF6AreaConf `json:"areas,omitempty"`
	Passive         []string        `json:"passive_interfaces,omitempty"`
	BFD             bool            `json:"bfd_all_interfaces,omitempty"`
	GRHelperDisable bool            `json:"graceful_restart_helper_disable,omitempty"`
	GR              *OSPFGRConfig   `json:"graceful_restart,omitempty"`
	MaxMetric       *OSPFMaxMetric  `json:"max_metric,omitempty"`
	IGPOptions
	OSPF6Options // ospf6_opts.go
}

// OSPFv3Iface is the "ospfv3" lines of one interface with one scope: Process 0 means
// every process, Family "" both address families.
type OSPFv3Iface struct {
	Name       string `json:"name"`
	Process    int    `json:"process,omitempty"`
	Family     string `json:"family,omitempty"`
	Area       string `json:"area,omitempty"` // enables the family; needs Process and Family
	InstanceID *int   `json:"instance_id,omitempty"`

	Network        string     `json:"network,omitempty"` // as OSPF6IfaceConf.Network
	Cost           int        `json:"cost,omitempty"`
	Priority       *int       `json:"priority,omitempty"`
	HelloInterval  int        `json:"hello_interval,omitempty"`
	DeadInterval   int        `json:"dead_interval,omitempty"`
	BFD            *bool      `json:"bfd,omitempty"`
	MTUIgnore      *bool      `json:"mtu_ignore,omitempty"`
	Auth           *OSPF6Auth `json:"auth,omitempty"`
	AuthNull       bool       `json:"auth_null,omitempty"` // no authentication, whatever a wider scope says
	OSPF6IfaceOpts            // ospf6_ifopts.go
}

// secretID tells the entries of one interface apart (matchElem in cfgmgmt_redact.go).
func (i OSPFv3Iface) secretID() string {
	return fmt.Sprintf("%s/%d/%s", i.Name, i.Process, i.Family)
}

func (i OSPFv3Iface) scope() string {
	s := "ospfv3"
	if i.Process != 0 {
		s += fmt.Sprintf(" %d", i.Process)
	}
	if i.Family != "" {
		s += " " + i.Family
	}
	return s
}

// ospf6Table names a running OSPFv3 instance: a routing table and an address family.
type ospf6Table struct {
	vrf string
	v4  bool
}

// ospf6In is the OSPFv3 instance of an address family in a routing table, however it was
// configured, or nil.
func (c *Config) ospf6In(vrf string, v4 bool) *OSPF6Config {
	if o := c.ospfv3Eff[ospf6Table{vrf, v4}]; o != nil {
		return o
	}
	if v4 {
		return nil
	}
	if vrf == "" {
		return c.OSPF6
	}
	if v := c.vrfConf(vrf); v != nil {
		return v.OSPF6
	}
	return nil
}

// ospf6RouterID is the router ID of that instance.
func (c *Config) ospf6RouterID(vrf string, v4 bool) netip.Addr {
	o := c.ospf6In(vrf, v4)
	if o == nil || vrf == "" && !o.v3 {
		return c.routerID // "ipv6 router ospf" has the router's own outside a VRF
	}
	return effectiveRID(o.RouterID, c.routerID)
}

// ospf6s are the instance's OSPFv3 configurations, IPv6 first.
func (in igpInstance) ospf6s() []*OSPF6Config {
	return slices.DeleteFunc([]*OSPF6Config{in.OSPF6, in.OSPF6v4}, func(o *OSPF6Config) bool { return o == nil })
}

func (c *OSPFv3Config) process(id int) *OSPFv3Process {
	i := slices.IndexFunc(c.Processes, func(p OSPFv3Process) bool { return p.Process == id })
	if i < 0 {
		c.Processes = append(c.Processes, OSPFv3Process{Process: id})
		i = len(c.Processes) - 1
	}
	return &c.Processes[i]
}

func (p *OSPFv3Process) family(fam, vrf string) *OSPFv3AF {
	i := slices.IndexFunc(p.AddressFamilies, func(a OSPFv3AF) bool { return a.Family == fam && a.VRF == vrf })
	if i < 0 {
		p.AddressFamilies = append(p.AddressFamilies, OSPFv3AF{Family: fam, VRF: vrf})
		i = len(p.AddressFamilies) - 1
	}
	return &p.AddressFamilies[i]
}

func (c *OSPFv3Config) iface(name string, process int, fam string) *OSPFv3Iface {
	i := slices.IndexFunc(c.Interfaces, func(x OSPFv3Iface) bool { return x.Name == name && x.Process == process && x.Family == fam })
	if i < 0 {
		c.Interfaces = append(c.Interfaces, OSPFv3Iface{Name: name, Process: process, Family: fam})
		i = len(c.Interfaces) - 1
	}
	return &c.Interfaces[i]
}

// settleOSPFv3 checks and tidies the "ospfv3" configuration and resolves it into the
// instances to run.
func (c *Config) settleOSPFv3() error {
	c.ospfv3Eff = nil
	o := c.OSPFv3
	if o == nil {
		return nil
	}
	seen := map[string]bool{}
	for _, p := range o.Processes {
		if p.Process < 1 || p.Process > 65535 {
			return fmt.Errorf("ospfv3: process id %d out of range 1-65535", p.Process)
		}
		if k := fmt.Sprint(p.Process); seen[k] {
			return fmt.Errorf("ospfv3 %d is defined twice", p.Process)
		} else {
			seen[k] = true
		}
		for _, a := range p.AddressFamilies {
			if a.Family != "ipv4" && a.Family != "ipv6" {
				return fmt.Errorf("ospfv3 %d: address family must be ipv4 or ipv6, got %q", p.Process, a.Family)
			}
			if a.VRF != "" && c.vrfConf(a.VRF) == nil {
				return fmt.Errorf("ospfv3 %d address-family %s: vrf %s is not defined", p.Process, a.Family, a.VRF)
			}
			if k := fmt.Sprintf("%d %s vrf %s", p.Process, a.Family, a.VRF); seen[k] {
				return fmt.Errorf("ospfv3 %d: address-family %s%s is defined twice", p.Process, a.Family, vrfNote(a.VRF))
			} else {
				seen[k] = true
			}
		}
	}
	for i := range o.Interfaces {
		if err := o.Interfaces[i].validate(); err != nil {
			return err
		}
	}
	o.Interfaces = slices.DeleteFunc(o.Interfaces, func(i OSPFv3Iface) bool {
		return marshal(i) == marshal(OSPFv3Iface{Name: i.Name, Process: i.Process, Family: i.Family})
	})
	slices.SortStableFunc(o.Interfaces, func(a, b OSPFv3Iface) int {
		if a.Name != b.Name {
			if ifaceLess(a.Name, b.Name) {
				return -1
			}
			return 1
		}
		return cmp.Or(cmp.Compare(a.Process, b.Process), cmp.Compare(a.Family, b.Family))
	})
	for n := 1; n < len(o.Interfaces); n++ {
		if a, b := o.Interfaces[n-1], o.Interfaces[n]; a.secretID() == b.secretID() {
			return fmt.Errorf("ospfv3 interface %s: %q is listed twice", b.Name, b.scope())
		}
	}
	// As on IOS, enabling OSPFv3 on an interface creates the process and the family.
	for _, i := range o.Interfaces {
		if i.Area != "" {
			vrf, _ := c.ifaceRefVRF(i.Name, "")
			if vrf != "" && c.vrfConf(vrf) == nil {
				return fmt.Errorf("ospfv3 interface %s: vrf %s is not defined", i.Name, vrf)
			}
			o.process(i.Process).family(i.Family, vrf)
		}
	}
	eff := map[ospf6Table]*OSPF6Config{}
	for pi := range o.Processes {
		p := &o.Processes[pi]
		for ai := range p.AddressFamilies {
			a := &p.AddressFamilies[ai]
			k := ospf6Table{a.VRF, a.Family == "ipv4"}
			where := fmt.Sprintf("ospfv3 %d address-family %s%s", p.Process, a.Family, vrfNote(a.VRF))
			if x := eff[k]; x != nil {
				return fmt.Errorf("%s: process %d runs this address family already; one process per address family and routing table is supported", where, x.Process)
			}
			if !k.v4 && c.ospf6In(a.VRF, false) != nil {
				return fmt.Errorf("%s: OSPFv3 for IPv6 is also configured with \"ipv6 router ospf\" or \"ipv6 ospf\" in the same routing table: remove one of the two", where)
			}
			e := c.resolveOSPFv3(p, a)
			if err := c.validateResolved(e, a.VRF); err != nil {
				return fmt.Errorf("%s: %w", where, err)
			}
			eff[k] = e
		}
	}
	for k, e := range eff { // an old IPv6 instance may use an instance ID that is IPv4's now
		if v6 := c.ospf6In(k.vrf, false); k.v4 && v6 != nil {
			for _, ic := range e.Interfaces {
				for _, jc := range v6.Interfaces {
					if ic.Name == jc.Name && !jc.Inactive && v6.instanceOf(jc) == ic.InstanceID {
						return fmt.Errorf("interface %s: OSPFv3 for IPv4 and for IPv6 both use instance %d", ic.Name, ic.InstanceID)
					}
				}
			}
		}
	}
	if len(eff) > 0 {
		c.ospfv3Eff = eff
	}
	if len(o.Processes) == 0 && len(o.Interfaces) == 0 {
		c.OSPFv3 = nil
	}
	return nil
}

func (i *OSPFv3Iface) validate() error {
	where := "ospfv3 interface " + i.Name
	switch {
	case i.Name == "":
		return fmt.Errorf("ospfv3 interface: name required")
	case i.Process < 0 || i.Process > 65535:
		return fmt.Errorf("%s: process id %d out of range 1-65535", where, i.Process)
	case i.Family != "" && i.Family != "ipv4" && i.Family != "ipv6":
		return fmt.Errorf("%s: address family must be ipv4 or ipv6, got %q", where, i.Family)
	case i.Family != "" && i.Process == 0:
		return fmt.Errorf("%s: an address family needs a process id", where)
	case i.Area != "" && i.Family == "":
		return fmt.Errorf("%s: area needs a process id and an address family", where)
	case i.InstanceID != nil && i.Area == "":
		return fmt.Errorf("%s: instance_id needs an area", where)
	case !validOSPFNetwork(i.Network):
		return fmt.Errorf("%s: unknown network type %q", where, i.Network)
	case i.Cost < 0 || i.Cost > 65535 || i.HelloInterval < 0 || i.HelloInterval > 65535 || i.DeadInterval < 0 || i.DeadInterval > 65535:
		return fmt.Errorf("%s: bad cost or timer", where)
	case i.Priority != nil && (*i.Priority < 0 || *i.Priority > 255):
		return fmt.Errorf("%s: priority must be 0-255", where)
	case i.Auth != nil && i.AuthNull:
		return fmt.Errorf("%s: authentication is both set and null", where)
	}
	if err := i.OSPF6IfaceOpts.check(); err != nil {
		return fmt.Errorf("%s: %w", where, err)
	}
	if i.Area != "" {
		if a, err := netip.ParseAddr(i.Area); err != nil || !a.Is4() {
			return fmt.Errorf("%s: bad area %q", where, i.Area)
		}
	}
	if id := i.InstanceID; id != nil {
		lo, hi := 0, 31
		if i.Family == "ipv4" {
			lo, hi = ospf6InstIPv4, 95
		}
		if *id < lo || *id > hi {
			return fmt.Errorf("%s: the instance ID of address family %s must be %d-%d", where, i.Family, lo, hi)
		}
		if *id == lo { // the default is not written out
			i.InstanceID = nil
		}
	}
	return i.Auth.validate(where)
}

// resolveOSPFv3 is the instance an address family runs as.
func (c *Config) resolveOSPFv3(p *OSPFv3Process, a *OSPFv3AF) *OSPF6Config {
	v4 := a.Family == "ipv4"
	e := &OSPF6Config{v3: true, v4: v4, Process: p.Process, Area: "0.0.0.0",
		RouterID: orStr(a.RouterID, p.RouterID), GRHelperDisable: p.GRHelperDisable || a.GRHelperDisable,
		Redistribute: slices.Clone(p.Redistribute), IGPOptions: p.IGPOptions.under(a.IGPOptions), OSPF6Options: p.OSPF6Options.under(a.OSPF6Options),
		GR: p.GR, MaxMetric: p.MaxMetric}
	for _, r := range a.Redistribute {
		e.Redistribute = appendUnique(e.Redistribute, r)
	}
	if a.VRF != "" && p.GR != nil && p.GR.Restart {
		// the restarting side runs in the default table only (igp_vrf.go): what the process
		// says about it is for its other families
		gr := *p.GR
		gr.Restart, gr.GracePeriod = false, 0
		e.GR = &gr
	}
	if a.VRF != "" {
		e.FlexAlgoIGP = a.FlexAlgoIGP // they run in the default table only: the process's are for its other families
	}
	if a.GR != nil {
		e.GR = a.GR
	}
	if a.MaxMetric != nil {
		e.MaxMetric = a.MaxMetric
	}
	for _, ar := range p.Areas {
		ar.Ranges, ar.FilterIn, ar.FilterOut = nil, "", "" // of one family
		if ar.NSSA != nil {
			n := *ar.NSSA
			n.Ranges, ar.NSSA = nil, &n
		}
		e.Areas = append(e.Areas, ar)
	}
	for _, ar := range a.Areas {
		i := slices.IndexFunc(e.Areas, func(x OSPF6AreaConf) bool { return x.ID == ar.ID })
		if i < 0 {
			e.Areas = append(e.Areas, ar)
			continue
		}
		x := &e.Areas[i]
		if ar.Type != "" {
			x.Type, x.NoSummary, x.DefaultOriginate, x.NSSA = ar.Type, ar.NoSummary, ar.DefaultOriginate, ar.NSSA
		}
		if ar.DefaultCost != 0 {
			x.DefaultCost = ar.DefaultCost
		}
		x.Ranges, x.FilterIn, x.FilterOut, x.ShamLinks = ar.Ranges, ar.FilterIn, ar.FilterOut, ar.ShamLinks
		x.VirtualLinks = ar.VirtualLinks
		x.AuthKeyChain = orStr(ar.AuthKeyChain, x.AuthKeyChain)
	}
	for _, i := range c.OSPFv3.Interfaces {
		if i.Area == "" || i.Process != p.Process || i.Family != a.Family {
			continue
		}
		if vrf, _ := c.ifaceRefVRF(i.Name, ""); vrf != a.VRF {
			continue
		}
		m := OSPFv3Iface{}
		for _, s := range c.OSPFv3.Interfaces { // sorted: the widest scope first
			if s.Name == i.Name && (s.Process == 0 || s.Process == p.Process) && (s.Family == "" || s.Family == a.Family) {
				m.override(s)
			}
		}
		ic := OSPF6IfaceConf{Name: i.Name, Area: i.Area, Network: m.Network, Cost: m.Cost, Priority: m.Priority,
			HelloInterval: m.HelloInterval, DeadInterval: m.DeadInterval, Auth: m.Auth, MTUIgnore: m.MTUIgnore != nil && *m.MTUIgnore,
			BFD: p.BFD || a.BFD, OSPF6IfaceOpts: m.OSPF6IfaceOpts, Passive: passiveIn(&a.OSPFv3Settings, &p.OSPFv3Settings, i.Name)}
		if m.Auth == nil && !m.AuthNull {
			for _, ar := range e.Areas {
				if ar.AuthKeyChain != "" && ar.ID == ic.Area {
					ic.Auth = &OSPF6Auth{KeyChain: ar.AuthKeyChain}
				}
			}
		}
		if m.BFD != nil {
			ic.BFD = *m.BFD
		}
		if i.InstanceID != nil {
			ic.InstanceID = *i.InstanceID
		} else if v4 {
			ic.InstanceID = ospf6InstIPv4
		}
		e.Interfaces = append(e.Interfaces, ic)
	}
	return e
}

// override applies the settings of a narrower scope.
func (i *OSPFv3Iface) override(s OSPFv3Iface) {
	i.Network, i.Cost = orStr(s.Network, i.Network), cmp.Or(s.Cost, i.Cost)
	i.HelloInterval, i.DeadInterval = cmp.Or(s.HelloInterval, i.HelloInterval), cmp.Or(s.DeadInterval, i.DeadInterval)
	i.Priority, i.BFD, i.MTUIgnore = cmp.Or(s.Priority, i.Priority), cmp.Or(s.BFD, i.BFD), cmp.Or(s.MTUIgnore, i.MTUIgnore)
	if s.Auth != nil || s.AuthNull {
		i.Auth, i.AuthNull = s.Auth, s.AuthNull
	}
	i.OSPF6IfaceOpts.override(s.OSPF6IfaceOpts)
}

// passiveIn asks the settings, the narrowest first, whether an interface is passive.
func passiveIn(af, process *OSPFv3Settings, name string) bool {
	for _, s := range []*OSPFv3Settings{af, process} {
		switch {
		case slices.Contains(s.Passive, name):
			return true
		case slices.Contains(s.NonPassive, name):
			return false
		}
	}
	return af.PassiveDefault || process.PassiveDefault
}

// under returns the options with those of an address family on top. What is passive is
// settled per interface (passiveIn).
func (o IGPOptions) under(a IGPOptions) IGPOptions {
	if a.RedistOptions != nil {
		m := map[string]IGPRedist{}
		for _, x := range []map[string]IGPRedist{o.RedistOptions, a.RedistOptions} {
			for k, v := range x {
				m[k] = v
			}
		}
		o.RedistOptions = m
	}
	o.PassiveDefault, o.NonPassive, o.PE = false, nil, a.PE // ospf_pe.go: address families only
	o.DefaultInfo, o.DistanceOSPF = cmp.Or(a.DefaultInfo, o.DefaultInfo), cmp.Or(a.DistanceOSPF, o.DistanceOSPF)
	o.MaximumPaths, o.LinkState = cmp.Or(a.MaximumPaths, o.MaximumPaths), cmp.Or(a.LinkState, o.LinkState)
	o.FastReroute = cmp.Or(a.FastReroute, o.FastReroute)
	o.DefaultMetric, o.LogAdjacency = cmp.Or(a.DefaultMetric, o.DefaultMetric), cmp.Or(a.LogAdjacency, o.LogAdjacency)
	o.Distribute = o.Distribute.under(a.Distribute)
	o.Distance, o.RefBandwidth = cmp.Or(a.Distance, o.Distance), cmp.Or(a.RefBandwidth, o.RefBandwidth)
	o.SPFThrottle, o.LSAThrottle, o.LSAArrival = cmp.Or(a.SPFThrottle, o.SPFThrottle), cmp.Or(a.LSAThrottle, o.LSAThrottle), cmp.Or(a.LSAArrival, o.LSAArrival)
	return o
}

// validateResolved runs the checks of "ipv6 router ospf" on a resolved instance.
func (c *Config) validateResolved(e *OSPF6Config, vrf string) error {
	if err := checkIGPInstanceID("ospfv3", e.Process, e.RouterID); err != nil {
		return err
	}
	if vrf != "" && e.GR.restart() {
		return fmt.Errorf("graceful restart (restarting side) runs in the default instance only; the helper side works in a vrf")
	}
	v := *c
	v.OSPF, v.ISIS, v.BGP, v.OSPF6, v.ospfv3Eff = nil, nil, nil, e, nil
	for _, f := range []func() error{v.validateOSPF6, func() error { return validateIGPOptions(&v) }, func() error { return validateIGPGR(&v) }} {
		if err := f(); err != nil {
			return err
		}
	}
	return nil
}

// validateOSPF6KeyChains checks that every key chain the interfaces name exists and that
// its keys suit the authentication trailer.
func validateOSPF6KeyChains(c *Config, o *OSPF6Config) error {
	ifs := slices.Clone(o.Interfaces)
	for _, a := range o.Areas {
		for _, v := range a.VirtualLinks {
			ifs = append(ifs, v.iface())
		}
	}
	for _, i := range ifs {
		if i.Auth == nil || i.Auth.KeyChain == "" {
			continue
		}
		where := "interface " + i.Name
		kc := keyChainOf(c.KeyChains, i.Auth.KeyChain)
		if kc == nil {
			return fmt.Errorf("%s: key chain %q is not defined", where, i.Auth.KeyChain)
		}
		for _, k := range kc.Keys {
			switch where := fmt.Sprintf("%s: key chain %s key %d", where, kc.Name, k.ID); {
			case k.ID < 1 || k.ID > 65535:
				return fmt.Errorf("%s: OSPFv3 key ids are 1-65535", where)
			case (&OSPF6Auth{Algorithm: k.Algorithm}).hashFunc() == nil:
				return fmt.Errorf("%s: OSPFv3 needs cryptographic-algorithm hmac-sha-1, hmac-sha-256, hmac-sha-384 or hmac-sha-512", where)
			}
		}
	}
	return nil
}
