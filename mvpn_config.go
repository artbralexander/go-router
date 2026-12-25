package main

import (
	"fmt"
	"net/netip"
	"slices"
)

// Multicast VPNs (RFC 6513, RFC 6514): the model, the IOS XE grammar and what is given to
// run. See docs/mvpn.md.
//
//	vrf definition RED
//	 rd 65000:1
//	 route-target both 65000:1
//	 address-family ipv4
//	  mdt auto-discovery ingress-replication
//	  mdt default ingress-replication
//	  mdt overlay use-bgp spt-only
//	router bgp 65000
//	 address-family ipv4 mvpn
//	  neighbor 10.0.0.9 activate
//
// A VRF that lacks something to run is idle and says why, so that the lines can be typed
// in any order.

const modeVRFAF = "config-vrf-af"

func init() { modePrompt[modeVRFAF] = "config-vrf-af" }

const (
	mvDefaultJoins   = 1000  // flows of a VRF and family in each direction
	mvDefaultSources = 1000  // active sources of a VRF and family in each direction
	mvMaxRoutes      = 10000 // joins, answers and sources that one router announces
)

// MVPNConfig is "address-family ipv4|ipv6" of a VRF definition.
type MVPNConfig struct {
	AutoDiscovery bool `json:"auto_discovery,omitempty"` // mdt auto-discovery ingress-replication
	Default       bool `json:"default,omitempty"`        // mdt default ingress-replication
	// Overlay is "spt-only", or "shared" for "mdt overlay use-bgp" alone, which asks for
	// shared trees across the core too: it runs as spt-only and says so.
	Overlay string `json:"overlay,omitempty"`
	Joins   int    `json:"join_limit,omitempty"`
	Sources int    `json:"source_limit,omitempty"`
}

func (m *MVPNConfig) empty() bool { return m == nil || *m == MVPNConfig{} }

// mvFamPlan is one address family of a VRF.
type mvFamPlan struct{ Joins, Sources int }

type mvVRFPlan struct {
	Name     string
	Num      uint16 // in the VRF Route Import community
	Table    uint32
	RD       routeDist
	Imp, Exp []uint64
	Fam      [2]*mvFamPlan // IPv4, IPv6
}

type mvPlan struct {
	PE   netip.Addr
	ASN  uint32
	VRFs []mvVRFPlan
}

// mvIdle is an address family of a VRF that does not run, and why.
type mvIdle struct {
	VRF    string `json:"vrf"`
	Family string `json:"family"`
	Why    string `json:"why"`
}

// mvpnPE is this router's address in multicast VPNs: that of its other services over MPLS.
func (c *Config) mvpnPE() netip.Addr {
	l := c.L2VPN
	if l == nil {
		l = &L2VPNConfig{}
	}
	return l.routerIDOf(c)
}

func (c *Config) mvpnConfigured() bool {
	return slices.ContainsFunc(c.VRFs, func(v VRFConfig) bool { return !v.MVPN.empty() || !v.MVPN6.empty() })
}

// planMVPN works out the VRFs that can run; nil without any.
func planMVPN(c *Config) (*mvPlan, []mvIdle) {
	if !c.mvpnConfigured() {
		return nil, nil
	}
	p := &mvPlan{PE: c.mvpnPE()}
	if c.BGP != nil {
		p.ASN = c.BGP.ASN
	}
	var idle []mvIdle
	for i := range c.VRFs {
		v := &c.VRFs[i]
		x := mvVRFPlan{Name: v.Name}
		for v6, m := range []*MVPNConfig{v.MVPN, v.MVPN6} {
			if m.empty() {
				continue
			}
			why := ""
			var vp *vrfParams
			if c.BGP == nil {
				why = "no router bgp"
			} else if q, err := v.params(p.ASN, c.routerID); err != nil {
				why = err.Error()
			} else if vp = q; !vp.vpn {
				why = "the VRF has no rd"
			}
			switch pc, _ := c.pimResolved(c.pimConf(v6 == 1, v.Name), v6 == 1); {
			case why != "":
			case len(vp.importRT) == 0 || len(vp.exportRT) == 0:
				why = "the VRF has no route-target to import or export"
			case !p.PE.Is4():
				why = "no address of this PE: a loopback with an IPv4 address, or router-id"
			case !m.AutoDiscovery:
				why = "no mdt auto-discovery ingress-replication"
			case !m.Default:
				why = "no mdt default ingress-replication"
			case m.Overlay == "":
				why = "no mdt overlay use-bgp spt-only"
			case pc == nil:
				why = "no multicast routing in the VRF: " + [2]string{"ip multicast-routing vrf " + v.Name + ", and ip pim sparse-mode on its interfaces", "ipv6 multicast-routing vrf " + v.Name}[v6]
			}
			if why != "" {
				idle = append(idle, mvIdle{v.Name, afiName(v6 == 1), why})
				continue
			}
			x.Fam[v6] = &mvFamPlan{Joins: orInt(m.Joins, mvDefaultJoins), Sources: orInt(m.Sources, mvDefaultSources)}
			x.Num, x.Table, x.RD, x.Exp, x.Imp = uint16(v.num), vp.table, vp.rd, vp.exportRT, nil
			for rt := range vp.importRT {
				x.Imp = append(x.Imp, rt)
			}
			slices.Sort(x.Imp)
		}
		if x.Fam != [2]*mvFamPlan{} {
			p.VRFs = append(p.VRFs, x)
		}
	}
	if len(p.VRFs) == 0 {
		return nil, idle
	}
	return p, idle
}

func afiName(v6 bool) string {
	if v6 {
		return "ipv6"
	}
	return "ipv4"
}

func (c *Config) validateMVPN() error {
	for _, v := range c.VRFs {
		for _, m := range []*MVPNConfig{v.MVPN, v.MVPN6} {
			if m == nil {
				continue
			}
			if m.Overlay != "" && m.Overlay != "shared" && m.Overlay != "spt-only" {
				return fmt.Errorf("vrf %s: mdt overlay must be shared or spt-only", v.Name)
			}
			if m.Joins < 0 || m.Joins > mvMaxRoutes || m.Sources < 0 || m.Sources > mvMaxRoutes {
				return fmt.Errorf("vrf %s: mdt limits are 1 to %d", v.Name, mvMaxRoutes)
			}
		}
	}
	return nil
}

// ---------------------------------------------------------------- grammar

func (b *iosB) vrfMVPN() *MVPNConfig {
	v := b.curVRF()
	m := &v.MVPN
	if b.vrfAF == "ipv6" {
		m = &v.MVPN6
	}
	if *m == nil {
		*m = &MVPNConfig{}
	}
	return *m
}

func addMVPNGrammar(g map[string]*cliNode) {
	enter := func(fam string) *cliNode {
		return kw(fam, "Address family").enter(modeVRFAF).set(func(b *iosB, _ []string) error {
			b.vrfAF = fam
			b.vrfMVPN()
			return nil
		})
	}
	g[modeVRF].children = append(g[modeVRF].children,
		kw("address-family", "Settings of one address family (multicast VPN)", enter("ipv4"), enter("ipv6")))
	set := func(f func(m *MVPNConfig, t []string)) func(b *iosB, t []string) error {
		return func(b *iosB, t []string) error { f(b.vrfMVPN(), t); return nil }
	}
	g[modeVRFAF] = kw("", "",
		kw("mdt", "Multicast VPN",
			kw("auto-discovery", "Find the other PEs of the VPN with BGP",
				kw("ingress-replication", "Tunnels are copies per PE").set(set(func(m *MVPNConfig, _ []string) { m.AutoDiscovery = true }))),
			kw("default", "How multicast crosses the core",
				kw("ingress-replication", "One labelled copy per PE that wants a flow").set(set(func(m *MVPNConfig, _ []string) { m.Default = true }))),
			kw("overlay", "How PEs tell each other which flows they want",
				kw("use-bgp", "Routes of BGP's address family mvpn",
					kw("spt-only", "Source trees only").set(set(func(m *MVPNConfig, _ []string) { m.Overlay = "spt-only" })),
				).set(set(func(m *MVPNConfig, _ []string) { m.Overlay = "shared" }))),
			kw("limit", "Bounds of what the VRF may put into the core's BGP",
				kw("joins", "Flows joined across the core, in each direction",
					param("<1-10000>", "Flows (1000)").set(set(func(m *MVPNConfig, t []string) { m.Joins = atoi(t[3]) }))),
				kw("sources", "Active sources announced, in each direction",
					param("<1-10000>", "Sources (1000)").set(set(func(m *MVPNConfig, t []string) { m.Sources = atoi(t[3]) }))))))
}

func renderVRFMVPN(w func(depth int, f string, a ...any), v *VRFConfig) {
	for v6, m := range []*MVPNConfig{v.MVPN, v.MVPN6} {
		if m == nil {
			continue
		}
		w(1, "address-family %s", afiName(v6 == 1))
		if m.AutoDiscovery {
			w(2, "mdt auto-discovery ingress-replication")
		}
		if m.Default {
			w(2, "mdt default ingress-replication")
		}
		switch m.Overlay {
		case "spt-only":
			w(2, "mdt overlay use-bgp spt-only")
		case "shared":
			w(2, "mdt overlay use-bgp")
		}
		if m.Joins != 0 {
			w(2, "mdt limit joins %d", m.Joins)
		}
		if m.Sources != 0 {
			w(2, "mdt limit sources %d", m.Sources)
		}
		w(1, "exit-address-family")
	}
}
