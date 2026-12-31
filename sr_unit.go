package main

import (
	"cmp"
	"encoding/json"
	"fmt"
	"log/slog"
	"maps"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
)

// Segment routing in the router: its unit, how LDP and it use each other's labels, and
// its status.

type srSpec struct {
	C              *SRMPLSConfig
	Wanted         bool
	Global, Local  []string // configured labels in the way
	ExplicitNullLo bool     // the kernel must pop explicit null anyway (LDP)
	Delay          *PerfMeasureConfig
	SRLG           []LinkSRLG
	Unmapped       []string // affinities without a bit, to report
	TE             *SRTEConfig
}

func (r *Router) srSpec(c *Config) any {
	m := c.srMPLS()
	if m == nil {
		if !c.srte6On() {
			return nil
		}
		return srSpec{TE: c.srTE()} // policies over SRv6 only (srv6_policy.go)
	}
	vrfs := map[string]uint32{}
	for i := range c.VRFs {
		vrfs[c.VRFs[i].Name] = c.VRFs[i].labelID()
	}
	return srSpec{C: m, Wanted: c.srWanted(), Global: c.srLabelConflicts(m.global(), vrfs), Local: c.srLabelConflicts(m.local(), vrfs),
		ExplicitNullLo: c.MPLS != nil && c.MPLS.ExplicitNull, Delay: c.PerfMeasure, SRLG: c.SRLG, Unmapped: c.flexUnmapped(), TE: c.srTE()}
}

// srUnit runs segment routing. Everything about it changes in place: the IGPs send new
// SIDs, adjacencies stay.
func (r *Router) srUnit() *unit {
	loSet, ttl := false, false
	apply := func(c *Config) {
		s := r.srSpec(c).(srSpec)
		if s.Wanted && r.mplsOn.Load() {
			// labels that end here are popped into lo, which must take the labels under
			// them; reverse path filtering would drop the packets there
			for _, k := range [][2]string{{"net/mpls/conf/lo/input", "1"}, {"net/ipv4/conf/lo/rp_filter", "0"}} {
				if err := writeSysctl(k[0], k[1]); err != nil {
					slog.Warn("sysctl", "key", k[0], "err", err)
				}
			}
			loSet = true
		}
		r.sr.noPush.Store(!r.mplsOn.Load())
		r.sr.bgpOn.Store(c.bgpSR())
		var p *srParams // none: only policies over SRv6
		if s.C != nil {
			p = compileSR(s.C)
			c.flexParams(p) // flexalgo_config.go
		}
		r.sr.setPolicies(compileSRTE(s.TE)) // srte.go
		r.sr.configure(p, s.Global, s.Local)
	}
	// what labelled packets need, from when "segment-routing mpls" is there
	labelled := func(c *Config) {
		if ttl || c.srMPLS() == nil || !r.mplsOn.Load() {
			return
		}
		ttl = true
		// traceroute shows this hop; with LDP on the interface, LDP's responder answers
		takes := func(n string) bool {
			m := r.config().MPLS
			return slices.Contains(r.sr.ifaces(), n) && (m == nil || !slices.Contains(m.Interfaces, n))
		}
		if stop, err := startTTLResponder(takes, c.routerID, r.labelInstalled, nil, &r.ttlReplies); err != nil {
			slog.Warn("no ICMP time exceeded for labelled packets: traceroute will not show this hop", "proto", "sr", "err", err)
		} else {
			r.onStop("segment-routing", stop)
		}
	}
	return &unit{name: "segment-routing", class: classUpdate, deps: []string{"mpls-kernel"}, spec: r.srSpec,
		start: func(c *Config) error {
			apply(c)
			r.onStop("segment-routing", func() {
				r.sr.shut()
				if t := r.target; loSet && r.mplsOn.Load() && (t == nil || t.MPLS == nil || !t.MPLS.ExplicitNull) && !grExiting.Load() {
					_ = writeSysctl("net/mpls/conf/lo/input", "0")
				}
			})
			ttl = false
			labelled(c)
			r.launch("segment-routing", "segment routing", r.sr.Run)
			return nil
		},
		update: func(_, c *Config) error {
			apply(c)
			labelled(c)
			return nil
		}}
}

// labelInstalled finds who a label received on the wire belongs to, for the replies to
// expired packets.
func (r *Router) labelInstalled(label uint32) (lfibEntry, bool) {
	r.popMu.Lock()
	for n, p := range r.vpnPops {
		if p.label == label {
			r.popMu.Unlock()
			return lfibEntry{Label: label, VRF: n}, true
		}
	}
	r.popMu.Unlock()
	if e, ok := r.sr.installed(label); ok {
		return e, true
	}
	if e, ok := r.te.installed(label); ok {
		return e, true
	}
	if l := r.ldp; l != nil {
		return l.installed(label)
	}
	return lfibEntry{}, false
}

// srPaths fills in segment routing's label on the paths of a FEC whose neighbor has no
// LDP binding: an LSP that starts in the LDP part of the network goes on over segment
// routing (RFC 8661 section 3.2).
func (l *LDP) srPaths(p netip.Prefix, paths []lfibPath) []lfibPath {
	if l.sr == nil {
		return paths
	}
	for i := range paths {
		h := &paths[i]
		if !h.Untagged {
			continue
		}
		if v, ok := l.sr.label(p, srNH(PathNH{Addr: h.NextHop, Ifindex: h.Ifindex})); ok {
			h.Untagged, h.Out = false, nil
			if v != ldpImplicitNull {
				h.Out = []uint32{v}
			}
		}
	}
	return paths
}

// ---------------------------------------------------------------- status

// addMPLSStatus adds segment routing's labels and interfaces to "show mpls".
func (s *SR) addMPLSStatus(st *MPLSStatus) {
	if s == nil {
		return
	}
	for _, n := range s.ifaces() {
		i := slices.IndexFunc(st.Interfaces, func(x MPLSIfStatus) bool { return x.Name == n })
		if i < 0 {
			st.Interfaces = append(st.Interfaces, MPLSIfStatus{Name: n, Up: true})
			i = len(st.Interfaces) - 1
		}
		st.Interfaces[i].SR = true
	}
	slices.SortFunc(st.Interfaces, func(a, b MPLSIfStatus) int { return cmp.Compare(a.Name, b.Name) })
	s.mu.Lock()
	defer s.mu.Unlock()
	table := maps.Clone(s.res.Load().lfib)
	for l, e := range s.lfib { // the binding SIDs of policies (srte.go), and BGP's prefix SIDs
		if e.Proto == labelOwnerSRPolicy || e.Proto == "bgp" {
			if table == nil {
				table = map[uint32]lfibEntry{}
			}
			table[l] = e
		}
	}
	for l, e := range table {
		if x, ok := s.lfib[l]; ok { // as written: a repair path while a link has failed
			e = x
		}
		e.Paths = slices.Clone(e.Paths)
		if st.Kernel { // else the kernel has no label at all, which "show mpls" says once
			if e.Reason = s.failed[l]; e.Reason == "" && s.dpw.pending(l) {
				e.Reason = "waiting for the kernel"
			}
		}
		st.Forwarding = append(st.Forwarding, e)
	}
	slices.SortStableFunc(st.Forwarding, func(a, b lfibEntry) int { return cmp.Compare(a.Label, b.Label) })
}

// SRIGPStatus is one IGP's part of segment routing.
type SRIGPStatus struct {
	Proto   string           `json:"protocol"`
	Self    string           `json:"node,omitempty"`
	Ready   bool             `json:"ready"` // it has computed its topology
	Problem string           `json:"problem,omitempty"`
	Nodes   []srNode         `json:"nodes,omitempty"`
	Adjs    []srOwnAdj       `json:"adjacency_sids,omitempty"`
	Mapping []SRMapEntry     `json:"mapping_server_entries,omitempty"` // received and our own
	Flex    []FlexAlgoStatus `json:"flex_algo,omitempty"`
}

// SRMapEntry is a configured or received prefix-to-SID mapping.
type SRMapEntry struct {
	Prefix     netip.Prefix `json:"prefix"`
	Index      uint32       `json:"index"`
	Range      uint32       `json:"range"`
	Preference uint8        `json:"preference,omitempty"`
	Node       string       `json:"node,omitempty"`
}

// SRFlexSIDs are the configured SIDs of one algorithm and address family.
type SRFlexSIDs struct {
	Algorithm uint8        `json:"algorithm"`
	Connected []SRMapEntry `json:"connected_prefix_sid_map"`
}

// SRStatus is /api/segment-routing.
type SRStatus struct {
	State       string        `json:"state"` // disabled, waiting, enabled
	Global      SRBlock       `json:"global_block"`
	GlobalHeld  bool          `json:"global_block_held"`
	Local       SRBlock       `json:"local_block"`
	LocalHeld   bool          `json:"local_block_held"`
	Problems    []string      `json:"problems,omitempty"` // labels in the way, unusable lines, SID conflicts
	Preferred   []string      `json:"sr_label_preferred,omitempty"`
	ExplicitNul []string      `json:"explicit_null,omitempty"`
	Connected   []SRMapEntry  `json:"connected_prefix_sid_map,omitempty"`
	Mapping     []SRMapEntry  `json:"mapping_server,omitempty"`
	Flex        []SRFlexSIDs  `json:"flex_algo_connected,omitempty"` // the same per flexible algorithm
	SIDs        []srSIDStatus `json:"prefix_sids,omitempty"`
	IGPs        []SRIGPStatus `json:"igps,omitempty"`
	BGP         bool          `json:"bgp,omitempty"`           // prefix SIDs in BGP are on (bgp_prefixsid.go)
	Failed      []string      `json:"not_installed,omitempty"` // labels the kernel refused
}

func srMapEntries(ms []srMapping) []SRMapEntry {
	var out []SRMapEntry
	for _, m := range ms {
		out = append(out, SRMapEntry{m.Prefix, m.Index, m.Range, m.Pref, m.Node})
	}
	return out
}

func (s *SR) Status() SRStatus {
	if s == nil { // a router whose units have not run yet
		return SRStatus{State: "disabled"}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	st := SRStatus{State: "disabled"}
	c := s.conf
	if c == nil {
		return st
	}
	res := s.res.Load()
	st.BGP = s.bgpOn.Load()
	st.Global, st.Local = c.Global, c.Local
	st.GlobalHeld, st.LocalHeld = len(s.waiting) == 0, c.HasLocal && len(s.waitLocal) == 0
	st.State = "enabled"
	if !st.GlobalHeld {
		st.State = "waiting"
	}
	for _, w := range s.waiting {
		st.Problems = append(st.Problems, fmt.Sprintf("global block %s: %s", c.Global, w))
	}
	if !c.HasLocal {
		st.Problems = append(st.Problems, fmt.Sprintf("local block %s: overlaps the global block, not used", c.Local))
	}
	for _, w := range s.waitLocal {
		st.Problems = append(st.Problems, fmt.Sprintf("local block %s: %s", c.Local, w))
	}
	st.Problems = append(st.Problems, c.Dropped...)
	st.Problems = append(st.Problems, res.conflicts...)
	for i, n := range []string{"ipv4", "ipv6"} {
		if c.Preferred[i] {
			st.Preferred = append(st.Preferred, n)
		}
		if c.ExplicitNull[i] {
			st.ExplicitNul = append(st.ExplicitNul, n)
		}
	}
	st.Connected, st.Mapping = srMapEntries(c.Connected), srMapEntries(c.Mapping)
	st.Flex = c.flexStatus() // flexalgo_config.go
	for _, e := range res.sids {
		e.Paths = slices.Clone(e.Paths)
		st.SIDs = append(st.SIDs, e)
	}
	protos := map[string]bool{}
	for n := range s.clients {
		protos[n] = true
	}
	for n := range s.views {
		protos[n] = true
	}
	for _, n := range slices.Sorted(maps.Keys(protos)) {
		g := SRIGPStatus{Proto: n}
		if v := s.views[n]; v != nil {
			g.Ready, g.Self, g.Problem, g.Adjs, g.Mapping = true, v.Self, v.Problem, v.Adjs, srMapEntries(v.Mapping)
			g.Flex = v.FlexAlgos
			for _, id := range slices.Sorted(maps.Keys(v.Nodes)) {
				g.Nodes = append(g.Nodes, *v.Nodes[id])
			}
		}
		st.IGPs = append(st.IGPs, g)
	}
	st.Failed = srFailures(s.failed)
	return st
}

// srFailures lists the labels the kernel refused, one line for each reason: without MPLS
// in the kernel it refuses all of them.
func srFailures(failed map[uint32]string) []string {
	by := map[string][]string{}
	for _, l := range slices.Sorted(maps.Keys(failed)) {
		by[failed[l]] = append(by[failed[l]], strconv.FormatUint(uint64(l), 10))
	}
	var out []string
	for _, why := range slices.Sorted(maps.Keys(by)) {
		ls := by[why]
		if n := len(ls); n > 8 {
			ls = append(ls[:8:8], fmt.Sprintf("and %d more", n-8))
		}
		out = append(out, fmt.Sprintf("label %s: %s", strings.Join(ls, ", "), why))
	}
	return out
}

func (r *Router) registerSRAPI(mux *apiMux) {
	mux.HandleFunc("/api/segment-routing/policies", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(r.srPolicies()) // cli_srte.go
	})
	mux.HandleFunc("/api/segment-routing", func(w http.ResponseWriter, _ *http.Request) {
		st := r.sr.Status()
		if r.isis != nil {
			st.addSRv6Flex(r.isis.FlexStatus()) // srv6_flex.go
		}
		if r.ospf6 != nil {
			st.addSRv6Flex(r.ospf6.FlexStatus()) // flexalgo_ospf6.go
		}
		if b := r.bgpRef.Load(); b != nil {
			r.sr.addBGPSIDs(&st, b.SIDStatus()) // bgp_prefixsid.go
		}
		names := map[int]string{}
		for i := range st.SIDs {
			for j := range st.SIDs[i].Paths {
				p := &st.SIDs[i].Paths[j]
				if _, ok := names[p.Ifindex]; !ok {
					names[p.Ifindex] = ifNameOf(p.Ifindex)
				}
				p.Iface = names[p.Ifindex]
			}
		}
		flexIfNames(&st, names) // flexalgo.go
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(st)
	})
}

func blockNames(bs []SRBlock) string {
	var out []string
	for _, b := range bs {
		out = append(out, b.String())
	}
	if len(out) == 0 {
		return "-"
	}
	return strings.Join(out, ",")
}
