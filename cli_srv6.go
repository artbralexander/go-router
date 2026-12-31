package main

// "show segment-routing srv6 ..." and "show isis segment-routing srv6 locators", with
// their endpoints.

import (
	"cmp"
	"encoding/json"
	"fmt"
	"net/http"
	"net/netip"
	"slices"
	"strings"
)

// SRv6Status is /api/srv6.
type SRv6Status struct {
	Enabled      bool                `json:"enabled"`
	Source       netip.Addr          `json:"source_address,omitzero"`
	Ready        bool                `json:"encapsulation"`
	Why          string              `json:"reason,omitempty"`
	MTU          int                 `json:"mtu,omitempty"`
	PathMTU      int                 `json:"path_mtu,omitempty"` // learned, when it is what limits the MTU
	Interfaces   []SRv6IfaceStatus   `json:"interfaces"`
	Locators     []SRv6LocatorStatus `json:"locators"`
	SIDs         []srv6SID           `json:"sids"`
	Border       []netip.Prefix      `json:"border"`
	Problems     []string            `json:"problems,omitempty"`
	AllocatorMax int                 `json:"remembered_sids"`
	Policies     int                 `json:"policies"`             // in the kernel (srv6_policy.go)
	PolicyMTU    int                 `json:"policy_mtu,omitempty"` // of the packets inside
}

// SRv6IfaceStatus is an interface of the SR domain.
type SRv6IfaceStatus struct {
	Name string `json:"name"`
	Up   bool   `json:"up"`
}

// SRv6LocatorStatus is a locator of this router.
type SRv6LocatorStatus struct {
	Name     string       `json:"name"`
	Prefix   netip.Prefix `json:"prefix"`
	Block    int          `json:"block_len"`
	Node     int          `json:"node_len"`
	Func     int          `json:"func_len"`
	USID     bool         `json:"usid,omitempty"`
	Algo     uint8        `json:"algorithm"` // the flexible algorithm, or 0
	Up       bool         `json:"up"`        // its End SID is in the kernel
	SIDs     int          `json:"sids"`
	Problems string       `json:"reason,omitempty"`
}

// status describes the runtime; a nil one is SRv6 that is not configured.
func (s *srv6Node) status() SRv6Status {
	out := SRv6Status{Interfaces: []SRv6IfaceStatus{}, Locators: []SRv6LocatorStatus{}, SIDs: []srv6SID{}, Border: []netip.Prefix{}}
	st := s.state()
	if st == nil {
		return out
	}
	out.Enabled, out.Source, out.Ready, out.Why, out.MTU, out.PathMTU, out.Problems = true, st.Source, st.Ready, st.Why, st.MTU, st.PathMTU, st.Problems
	out.SIDs = append(out.SIDs, st.SIDs...)
	out.Border = append(out.Border, st.Border...)
	out.AllocatorMax = s.alloc.count()
	out.Policies, out.PolicyMTU = len(st.Policies), st.PolicyMTU
	s.mu.Lock()
	domain := slices.Clone(s.want.Domain)
	s.mu.Unlock()
	up := map[string]bool{}
	for _, n := range st.Domain {
		up[n] = true
	}
	for _, n := range domain {
		out.Interfaces = append(out.Interfaces, SRv6IfaceStatus{n, up[n]})
	}
	for _, l := range st.Locators {
		x := SRv6LocatorStatus{Name: l.Name, Prefix: l.Prefix, Block: l.Block, Node: l.Node, Func: l.Func, USID: l.USID, Algo: l.Algo}
		for _, e := range st.SIDs {
			if e.Locator != l.Name {
				continue
			}
			x.SIDs++
			if e.Owner == "end" {
				x.Up, x.Problems = e.Installed, e.Why
			}
		}
		out.Locators = append(out.Locators, x)
	}
	return out
}

func (r *Router) registerSRv6API(mux *apiMux) {
	reply := func(w http.ResponseWriter, v any) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(v)
	}
	mux.HandleFunc("GET /api/srv6", func(w http.ResponseWriter, _ *http.Request) {
		st := r.srv6.Load().status()
		if r.isis != nil && st.Enabled {
			st.Problems = append(slices.Clone(st.Problems), r.isis.srv6LocatorProblems()...) // srv6_flex.go
		}
		if r.ospf6 != nil && st.Enabled {
			st.Problems = append(slices.Clone(st.Problems), r.ospf6.srv6LocatorProblems()...) // flexalgo_ospf6.go
		}
		reply(w, st)
	})
	mux.HandleFunc("GET /api/isis/srv6", func(w http.ResponseWriter, _ *http.Request) {
		if r.isis == nil {
			http.Error(w, igpNotConfigured("isis", ""), http.StatusNotFound)
			return
		}
		reply(w, r.isis.SRv6Status())
	})
	mux.HandleFunc("GET /api/ospf6/srv6", func(w http.ResponseWriter, _ *http.Request) {
		if r.ospf6 == nil {
			http.Error(w, igpNotConfigured("ospf6", ""), http.StatusNotFound)
			return
		}
		reply(w, r.ospf6.SRv6Status()) // srv6_ospf6.go
	})
}

// ---------------------------------------------------------------- CLI

// srv6ShowNode is "srv6" under "show segment-routing" (srShowNode in cli_sr.go).
func srv6ShowNode() *cliNode {
	return kw("srv6", "Segment routing over IPv6",
		kw("locator", "Locators",
			param("WORD", "Locator name").do(func(c *cliCtx, a []string) error { return c.showSRv6Locators(a[len(a)-1]) })).
			do(func(c *cliCtx, _ []string) error { return c.showSRv6Locators("") }),
		kw("sid", "Local SIDs").do(func(c *cliCtx, _ []string) error { return c.showSRv6SIDs() }),
		kw("manager", "State of SRv6 on this router").do(func(c *cliCtx, _ []string) error { return c.showSRv6Manager() }),
	)
}

// isisSRv6ShowNode is "srv6" under "show isis segment-routing".
func isisSRv6ShowNode() *cliNode {
	return kw("srv6", "Segment routing over IPv6",
		kw("locators", "Locators and SIDs the routers announce").do(func(c *cliCtx, _ []string) error { return c.showISISSRv6() }))
}

func (c *cliCtx) srv6Status() (SRv6Status, error) {
	var st SRv6Status
	if err := c.get("/api/srv6", &st); err != nil {
		return st, err
	}
	if !st.Enabled {
		return st, fmt.Errorf("segment routing over IPv6 is not configured (\"segment-routing srv6\")")
	}
	return st, nil
}

func (c *cliCtx) showSRv6Locators(name string) error {
	st, err := c.srv6Status()
	if err != nil {
		return err
	}
	fmt.Fprintf(c.out, "%-20s %-28s %-5s %-5s %-14s %-6s %s\n", "Name", "Prefix", "Algo", "SIDs", "Block/Node/Fn", "Status", "Format")
	n := 0
	for _, l := range st.Locators {
		if name != "" && l.Name != name {
			continue
		}
		n++
		format := "classic"
		if l.USID {
			format = "usid-f3216"
		}
		fmt.Fprintf(c.out, "%-20s %-28s %-5d %-5d %-14s %-6s %s\n", l.Name, l.Prefix, l.Algo, l.SIDs, fmt.Sprintf("%d/%d/%d", l.Block, l.Node, l.Func), upDown(l.Up), format)
		if l.Problems != "" {
			fmt.Fprintf(c.out, "    %s\n", l.Problems)
		}
	}
	if name != "" && n == 0 {
		return fmt.Errorf("no locator %s", name)
	}
	return nil
}

func (c *cliCtx) showSRv6SIDs() error {
	st, err := c.srv6Status()
	if err != nil {
		return err
	}
	fmt.Fprintf(c.out, "%-32s %-22s %-28s %-10s %-9s %s\n", "SID", "Behavior", "Context", "Packets", "Errors", "State")
	for _, s := range st.SIDs {
		ctx := "default"
		switch {
		case s.VRF != "":
			ctx = "vrf " + s.VRF
		case s.Policy != "":
			ctx = "policy " + s.Policy
		case strings.HasPrefix(s.Owner, "evi:"): // the interface is a device of the EVPN dataplane
			ctx = "evi " + strings.Split(s.Owner, ":")[1]
		case s.Iface != "":
			ctx = s.Iface + " " + s.Neighbor.String()
		}
		state := "installed"
		if !s.Installed {
			state = "not installed: " + cmp.Or(s.Why, "unknown reason")
		}
		fmt.Fprintf(c.out, "%-32s %-22s %-28s %-10d %-9d %s\n", s.SID, s.Name, ctx, s.Packets, s.Errors, state)
	}
	return nil
}

func (c *cliCtx) showSRv6Manager() error {
	st, err := c.srv6Status()
	if err != nil {
		return err
	}
	src := "none"
	if st.Source.IsValid() {
		src = st.Source.String()
	}
	fmt.Fprintf(c.out, "Encapsulation: %s\n", map[bool]string{true: "ready", false: "not possible: " + st.Why}[st.Ready])
	fmt.Fprintf(c.out, "  Source address: %s\n  MTU of the packets inside: %d", src, st.MTU)
	if st.PathMTU > 0 {
		fmt.Fprintf(c.out, " (a link further away carries %d only)", st.PathMTU)
	}
	fmt.Fprintln(c.out)
	if st.Policies > 0 {
		fmt.Fprintf(c.out, "Policies: %d, MTU of the packets inside: %d\n", st.Policies, st.PolicyMTU)
	}
	fmt.Fprintf(c.out, "Locators: %d, SIDs: %d (%d functions remembered)\n", len(st.Locators), len(st.SIDs), st.AllocatorMax)
	fmt.Fprintln(c.out, "Interfaces of the SR domain:")
	for _, i := range st.Interfaces {
		fmt.Fprintf(c.out, "  %-16s %s\n", i.Name, upDown(i.Up))
	}
	if len(st.Interfaces) == 0 {
		fmt.Fprintln(c.out, "  none")
	}
	fmt.Fprintln(c.out, "Dropped at every other interface, packets to:")
	for _, p := range st.Border {
		fmt.Fprintf(c.out, "  %s\n", p)
	}
	if len(st.Problems) > 0 {
		fmt.Fprintln(c.out, "Problems:")
		for _, p := range st.Problems {
			fmt.Fprintf(c.out, "  %s\n", p)
		}
	}
	return nil
}

func (c *cliCtx) showISISSRv6() error {
	var ns []isisSRv6Node
	if err := c.get("/api/isis/srv6", &ns); err != nil {
		return err
	}
	level := 0
	for _, n := range ns {
		if n.Level != level {
			level = n.Level
			fmt.Fprintf(c.out, "IS-IS Level-%d SRv6 locators\n", level)
		}
		self := ""
		if n.Self {
			self = " (this router)"
		}
		fmt.Fprintf(c.out, "  %s%s\n", n.Name, self)
		for _, l := range n.Locators {
			down := ""
			if l.Down {
				down = ", from Level-2"
			}
			topo := ""
			if l.MT != 0 { // multi-topology
				topo = ", topology " + mtName(l.MT)
			}
			fmt.Fprintf(c.out, "    Locator %s, algorithm %d, metric %d%s%s\n", l.Prefix, l.Algo, l.Metric, topo, down)
			for _, s := range l.SIDs {
				fmt.Fprintf(c.out, "      %s %s\n", s.SID, s.Name)
			}
		}
		for _, s := range n.Adj {
			algo := ""
			if s.Algo != 0 {
				algo = fmt.Sprintf(", algorithm %d", s.Algo)
			}
			fmt.Fprintf(c.out, "    Adjacency %s: %s %s%s\n", s.Neighbor, s.SID, s.Name, algo)
		}
	}
	if len(ns) == 0 {
		fmt.Fprintln(c.out, "No router announces SRv6 locators")
	}
	return nil
}
