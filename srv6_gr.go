package main

// SRv6 and restarts of the router. A planned stop that keeps the routes of BGP or an IGP in
// the kernel (igp_gr.go, bgp_grrestart.go) keeps SRv6 there too: the SIDs, the encapsulation
// and the border, and a crash leaves everything as it is. While the router is away its
// neighbors use the SIDs it announced, End.X included, and the kept routes lead to the SIDs
// of others, so the border has to know them.
//
// The next process has neither: IS-IS and OSPFv3 originate nothing and run no SPF before their
// restart is over, and BGP learns its routes again one by one. So the runtime keeps what it was
// told in a file next to the API socket, which a full stop removes. The next process takes the
// adjacencies as the IGP's until the IGP replaces them, when it first originates after the
// restart (or at once, when it does not restart gracefully). The locators of others stay in the border
// for srv6RestartHold, beside those learned anew: one too many only drops packets from
// outside to an address in the SR domain.

import (
	"bytes"
	"encoding/json"
	"maps"
	"net/netip"
	"os"
	"slices"
	"time"
)

// srv6RestartHold is as long as the longest grace period of an IGP.
const srv6RestartHold = 30 * time.Minute

type srv6Handover struct {
	Remote   []netip.Prefix `json:"remote,omitempty"`
	Adj      []srv6Adj      `json:"isis_adjacencies,omitempty"`
	Locators []string       `json:"isis_locators,omitempty"`
	Adj3     []srv6Adj      `json:"ospf6_adjacencies,omitempty"`
	Loc3     []string       `json:"ospf6_locators,omitempty"`
	// the policies that were up, with the numbers their routes have (srv6_policy.go), and
	// the IGPs that the domain was known from
	Policies []srv6PolicyHeld `json:"policies,omitempty"`
	IGPs     []string         `json:"igps,omitempty"`
}

// saveHandover writes what the next process needs, when it has changed.
func (s *srv6Node) saveHandover() {
	if s.handover == "" {
		return
	}
	s.mu.Lock()
	h := srv6Handover{Adj: s.adjs["isis"], Locators: s.adjLoc["isis"], Adj3: s.adjs[srv6OSPF6Name], Loc3: s.adjLoc[srv6OSPF6Name]}
	all := map[netip.Prefix]struct{}{}
	for _, m := range s.remote {
		maps.Copy(all, m)
	}
	h.Policies = s.policiesHeld()
	if len(h.Policies) > 0 {
		h.IGPs = slices.Sorted(maps.Keys(s.topo))
		if !s.restart.IsZero() { // those that are not back yet
			h.IGPs = slices.Compact(slices.Sorted(slices.Values(append(h.IGPs, s.polIGPs...))))
		}
	}
	s.mu.Unlock()
	h.Remote = slices.SortedFunc(maps.Keys(all), func(a, b netip.Prefix) int {
		if c := a.Addr().Compare(b.Addr()); c != 0 {
			return c
		}
		return a.Bits() - b.Bits()
	})
	b, err := json.Marshal(h)
	if err == nil && bytes.Equal(b, s.handed) {
		return
	}
	if err == nil {
		tmp := s.handover + ".new"
		if err = os.WriteFile(tmp, b, 0o600); err == nil {
			err = os.Rename(tmp, s.handover)
		}
	}
	s.handed = b // an error is reported once, not every few seconds
	if err != nil {
		s.log.Warn("after a restart the router will not know the SR domain at first", "err", err)
	}
}

// resume takes over what the previous process left, and keeps the file from now on.
func (s *srv6Node) resume(path string, c *Config) {
	s.handover = path
	b, err := os.ReadFile(path)
	if err != nil {
		return
	}
	var h srv6Handover
	if err := json.Unmarshal(b, &h); err != nil {
		s.log.Warn("what the previous process knew of the SR domain is unreadable", "err", err)
		return
	}
	s.setRemote("restart", h.Remote)
	s.mu.Lock()
	s.restart = s.now().Add(srv6RestartHold)
	s.resumePolicies(h.Policies, h.IGPs)
	s.mu.Unlock()
	if c.ISIS != nil && c.ISIS.NET != "" && len(h.Locators) > 0 && slices.Equal(c.ISIS.SRv6Locators, h.Locators) {
		s.setAdjacencies("isis", h.Locators, h.Adj)
	}
	if o := c.ospf6In("", false); o != nil && len(h.Loc3) > 0 && !slices.ContainsFunc(h.Loc3, func(n string) bool { return !slices.Contains(o.SRv6Locators, n) }) {
		s.setAdjacencies(srv6OSPF6Name, h.Loc3, h.Adj3)
	}
}

// endRestart forgets the previous process's locators when their time is over. Caller holds mu.
func (s *srv6Node) endRestart() {
	if !s.restart.IsZero() && s.now().After(s.restart) {
		delete(s.remote, "restart")
		s.restart = time.Time{}
		clear(s.polHeld)
	}
}
