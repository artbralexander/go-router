package main

// LDP label allocation control, the forwarding of a FEC, and diagnostics.
//
// LDP binds a label to the connected, static and IGP (OSPF, IS-IS) IPv4
// routes of the global table, as IOS XE and FRR do. iBGP- and eBGP-learned
// routes are never FECs: across an AS boundary labels come from BGP (labeled
// unicast, RFC 8277, or VPNv4/VPNv6), see docs/interas.md. A BGP route still
// travels on an LSP: the RIB pushes the label of the route its next hop
// resolves through (label.go).
//
//   - "mpls ldp label" / " allocate global prefix-list NAME" (IOS XE): only the
//     eligible prefixes the list permits get a local label;
//   - " allocate global host-routes": only /32 prefixes.
//
// A FEC whose next hop has no binding from that neighbor still gets an LFIB
// entry that pops the label and forwards the packet unlabelled (IOS "No
// Label"): the label was advertised, so upstream routers push it.

import (
	"fmt"
	"net/netip"
	"slices"
)

// LDPLabelAlloc is the "mpls ldp label" allocation filter.
type LDPLabelAlloc struct {
	// PrefixList restricts local labels to the eligible prefixes it permits
	// (IOS XE "allocate global prefix-list"). It never makes a route eligible.
	PrefixList string `json:"prefix_list,omitempty"`
}

func (a *LDPLabelAlloc) validate(c *Config) error {
	if a == nil {
		return nil
	}
	if n := a.PrefixList; n != "" && (c.Policy == nil || c.Policy.PrefixLists[n] == nil) {
		return fmt.Errorf("mpls ldp label allocate global prefix-list: ip prefix-list %s is not defined", n)
	}
	return nil
}

// ldpAllocConf is the compiled filter LDP reads, replaced in place.
type ldpAllocConf struct {
	list string
	pol  *routePolicy
}

func compileLDPAlloc(c *Config) *ldpAllocConf {
	if c.MPLS == nil || c.MPLS.LabelAlloc == nil || c.MPLS.LabelAlloc.PrefixList == "" {
		return nil
	}
	n := c.MPLS.LabelAlloc.PrefixList
	pc := &PolicyConfig{PrefixLists: map[string][]PrefixListEntry{}}
	if c.Policy != nil {
		pc.PrefixLists[n] = c.Policy.PrefixLists[n]
	}
	pol, err := compilePolicy(pc, 0)
	if err != nil {
		pol = nil // validated already; a nil policy denies everything
	}
	return &ldpAllocConf{list: n, pol: pol}
}

// ldpRestartSpec is what restarts LDP when it changes: not the allocation
// filter, which is changed in place.
func ldpRestartSpec(m *MPLSConfig) *MPLSConfig {
	cp := m.ldpOnly()
	cp.LabelAlloc = nil
	return cp
}

// ldpAllocSpec is the allocation unit's slice of the configuration: the
// setting and the prefix-list it names.
func ldpAllocSpec(c *Config) any {
	if c.MPLS == nil || c.MPLS.LabelAlloc == nil {
		return nil
	}
	a := *c.MPLS.LabelAlloc
	var list []PrefixListEntry
	if a.PrefixList != "" && c.Policy != nil {
		list = c.Policy.PrefixLists[a.PrefixList]
	}
	return struct {
		A    LDPLabelAlloc
		List []PrefixListEntry
	}{a, list}
}

// permits applies "allocate global prefix-list".
func (a *ldpAllocConf) permits(p netip.Prefix) bool {
	return a == nil || a.list == "" || a.pol.PrefixListPermits(a.list, p)
}

// setAllocation changes the allocation filter of a running LDP.
func (l *LDP) setAllocation(a *ldpAllocConf) {
	l.alloc.Store(a)
	l.kick()
}

// ldpEligibleProtos lists the protocols whose routes are FECs.
var ldpEligibleProtos = []string{"connected", "static", "ospf", "ospf6", "isis", "rip", "eigrp", "babel"} // ospf6: OSPFv3's IPv4 routes

// ldpFECPaths is the label forwarding of one FEC: per path the label the
// neighbor bound, or pop and forward unlabelled when it bound none.
func ldpFECPaths(p netip.Prefix, hops []PathNH, labels ldpLabels) []lfibPath {
	var out []lfibPath
	for _, hop := range hops {
		np := lfibPath{NextHop: hop.Addr, Ifindex: hop.Ifindex}
		if len(hop.Labels) > 0 { // a static route over a BGP route
			np.Out = hop.Labels
		} else if v, ok := labels[p][hop.Addr]; !ok {
			np.Untagged = true // IOS "No Label"
		} else if v != ldpImplicitNull {
			np.Out = []uint32{v}
		}
		out = append(out, np)
	}
	return out
}

// ---------------------------------------------------------------- diagnostics

// LDPExplain says why a prefix has, or lacks, a local binding.
type LDPExplain struct {
	Prefix string `json:"prefix"`
	Proto  string `json:"protocol,omitempty"`
	Bound  bool   `json:"bound"`
	Reason string `json:"reason"`
}

// LDPAllocStatus is the allocation filter.
type LDPAllocStatus struct {
	PrefixList string `json:"prefix_list,omitempty"`
	HostRoutes bool   `json:"host_routes_only,omitempty"`
}

// selectedRoute returns the selected route of exactly p.
func (m *MainRIB) selectedRoute(p netip.Prefix) (Route, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if e := m.table[p]; e != nil && e.sel != nil {
		return *e.sel, true
	}
	return Route{}, false
}

// explain answers "why has p no local label". Caller must not hold mu.
func (l *LDP) explain(p netip.Prefix) LDPExplain {
	p = p.Masked()
	out := LDPExplain{Prefix: p.String()}
	r, ok := l.mrib.selectedRoute(p)
	l.mu.Lock()
	loc := l.local[p]
	l.mu.Unlock()
	a := l.alloc.Load()
	if ok {
		out.Proto = r.Proto
	}
	switch {
	case loc != nil:
		out.Bound, out.Reason = true, "local label "+labelName(loc.label)
	case !ok:
		out.Reason = "no route to exactly this prefix in the global table"
	case !p.Addr().Is4():
		out.Reason = "LDP binds IPv4 prefixes only"
	case r.Proto == "bgp":
		out.Reason = "BGP route: not eligible (LDP binds connected, static and IGP routes; across AS boundaries use BGP labeled unicast or VPNv4/VPNv6)"
	case !slices.Contains(ldpEligibleProtos, r.Proto):
		out.Reason = "protocol " + r.Proto + ": not eligible (LDP binds connected, static and IGP routes)"
	case p.Bits() == 0:
		out.Reason = "the default route gets no label"
	case p.Addr().IsMulticast():
		out.Reason = "multicast prefix"
	case l.cfg.HostRoutesOnly && p.Bits() != 32:
		out.Reason = "not a host route (mpls ldp label / allocate global host-routes)"
	case !a.permits(p):
		out.Reason = "denied by prefix-list " + a.list + " (mpls ldp label / allocate global prefix-list)"
	default:
		out.Reason = "eligible, not bound yet (out of labels, or LDP is not running)"
	}
	return out
}

func (l *LDP) allocStatus() *LDPAllocStatus {
	a := l.alloc.Load()
	if a == nil && !l.cfg.HostRoutesOnly {
		return nil
	}
	st := &LDPAllocStatus{HostRoutes: l.cfg.HostRoutesOnly}
	if a != nil {
		st.PrefixList = a.list
	}
	return st
}

// transportRoutes fills in the route to each neighbor's transport address:
// across an AS boundary it is often a BGP or static route, not an IGP one, and
// LDP needs nothing more than that the address is reachable.
func (l *LDP) transportRoutes(ns []LDPNbrStatus) {
	for i := range ns {
		a, err := netip.ParseAddr(ns[i].Transport)
		if err != nil {
			continue
		}
		r, ok := l.mrib.Lookup(a)
		switch {
		case !ok:
			ns[i].TransportRoute = "none"
		case r.Proto == "connected":
			ns[i].TransportRoute = "connected " + r.Prefix.String()
		case r.NextHop.IsValid():
			ns[i].TransportRoute = r.Proto + " " + r.Prefix.String() + " via " + r.NextHop.String()
		default:
			ns[i].TransportRoute = r.Proto + " " + r.Prefix.String()
		}
	}
}

// ---------------------------------------------------------------- grammar

const modeLDPLabel = "config-ldp-lbl"

// ldpLabelAllocate is "allocate global host-routes|prefix-list NAME", in the
// "mpls ldp label" sub-mode and after "mpls ldp label" on one line.
func ldpLabelAllocate() *cliNode {
	return kw("allocate", "Which prefixes get labels",
		kw("global", "The global routing table",
			kw("host-routes", "Only /32 prefixes").set(func(b *iosB, _ []string) error { b.mpls().HostRoutesOnly = true; return nil }),
			kw("prefix-list", "Only the prefixes a prefix-list permits",
				param("WORD", "IP prefix-list name").set(func(b *iosB, t []string) error {
					m := b.mpls()
					if m.LabelAlloc == nil {
						m.LabelAlloc = &LDPLabelAlloc{}
					}
					m.LabelAlloc.PrefixList = t[len(t)-1]
					return nil
				}))))
}

func addLDPLabelGrammar(g map[string]*cliNode) {
	modePrompt[modeLDPLabel] = "config-ldp-lbl"
	g[modeLDPLabel] = kw("", "", ldpLabelAllocate())
}

// negateLDPLabel makes the one-line "no mpls ldp label allocate ..." remove
// the line from the "mpls ldp label" sub-mode, where the configuration shows
// it, and the sub-mode when it is left empty. It returns how many lines went.
func (s *cfgSession) negateLDPLabel(canon []string) int {
	if s.mode() != modeGlobal || len(canon) <= 3 || !slices.Equal(canon[:3], []string{"mpls", "ldp", "label"}) {
		return 0
	}
	list := s.container()
	removed := 0
	*list = slices.DeleteFunc(*list, func(l *cfgLine) bool {
		if l.text != "mpls ldp label" {
			return false
		}
		n := len(l.children)
		l.children = slices.DeleteFunc(l.children, func(c *cfgLine) bool { return tokensHavePrefix(c.text, canon[3:]) })
		removed += n - len(l.children)
		return n > 0 && len(l.children) == 0
	})
	return removed
}

// renderLDPLabel writes the "mpls ldp label" sub-mode, as IOS XE shows it.
func renderLDPLabel(line func(string, ...any), w func(int, string, ...any), m *MPLSConfig) {
	line("mpls ldp label")
	if m.HostRoutesOnly {
		w(1, "allocate global host-routes")
	}
	if a := m.LabelAlloc; a != nil && a.PrefixList != "" {
		w(1, "allocate global prefix-list %s", a.PrefixList)
	}
}
