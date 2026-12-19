package main

// ============================================================================
// Route-map NAT, as on IOS: "ip nat inside source route-map NAME interface IF
// overload" (or "pool P overload"). The route-map's entries are taken in
// sequence order; the first whose matches all hold decides: a permit entry
// translates, a deny entry leaves the packet untranslated. NAT honours these
// matches only:
//
//	match ip address ACL [ACL...]   the source traffic (any of the lists permits it)
//	match interface IF [IF...]      the outgoing interface (any of them)
//
// An entry without matches matches everything; a packet no entry matches is not
// translated by this statement. Any other match or a set clause is rejected.
//
// nftables: one chain per entry and list, linked by goto, so that a list's deny
// line (or its end) moves on to the next list or entry and a deny entry returns
// straight out of the statement (a return there leaves the whole statement,
// as only the first chain was entered by jump).
// ============================================================================

import (
	"fmt"
	"reflect"
	"slices"
	"strconv"
	"strings"
)

// natRouteMapStrip returns an entry without what NAT uses: what is left is not supported.
func natRouteMapStrip(e RouteMapEntry) RouteMapEntry {
	e.Seq, e.Action = 0, ""
	e.Match.IPAddress, e.Match.Interface = nil, nil
	return e
}

// natRouteMapChains compiles statement i's route-map into chains named list_N
// (the entry point) and list_N_K_J. action is the translation.
func (c *FirewallConfig) natRouteMapChains(i int, rm, action string, groups *[]string) ([]string, error) {
	where := "ip nat inside source route-map " + rm
	entries, ok := c.natRouteMaps[rm]
	if !ok {
		return nil, fmt.Errorf("%s: route-map %s is not configured", where, rm)
	}
	entries = bySeq(entries, func(e RouteMapEntry) int { return e.Seq })
	id := fmt.Sprintf("list %d", i+1)
	type step struct {
		name  string
		entry RouteMapEntry
		acl   *aclProg // nil: the entry has no list
	}
	var steps []step
	for k, e := range entries {
		if rest := natRouteMapStrip(e); !reflect.DeepEqual(rest, RouteMapEntry{}) {
			what := "a clause"
			if l := routeMapLines(rest); len(l) > 0 {
				what = strconv.Quote(l[0])
			}
			return nil, fmt.Errorf("%s: sequence %d: %s is not supported by NAT (match ip address and match interface are)", where, e.Seq, what)
		}
		for _, n := range e.Match.Interface {
			if err := validIfname(n); err != nil {
				return nil, fmt.Errorf("%s: sequence %d: %w", where, e.Seq, err)
			}
		}
		name := func(j int) string {
			if k == 0 && j == 0 {
				return fmt.Sprintf("list_%d", i+1)
			}
			return fmt.Sprintf("list_%d_%d_%d", i+1, k, j)
		}
		if len(e.Match.IPAddress) == 0 {
			steps = append(steps, step{name(0), e, nil})
			continue
		}
		for j, l := range e.Match.IPAddress {
			prog, err := lookupACL(c, l, false)
			if err == nil {
				err = checkFirewallOnly(prog, "NAT")
			}
			if err != nil {
				return nil, fmt.Errorf("%s: sequence %d: %w", where, e.Seq, err)
			}
			if prog == nil {
				if !slices.ContainsFunc(c.AccessLists, func(x AccessList) bool { return x.Name == l }) &&
					!slices.ContainsFunc(c.ExtAccessLists, func(x ExtAccessList) bool { return x.Name == l }) {
					return nil, fmt.Errorf("%s: sequence %d: access list %s is not configured", where, e.Seq, l)
				}
				// an empty list permits everything
				prog = &aclProg{Name: l, Rules: []aclRule{{Permit: true, Proto: -1, ICMPType: -1, ICMPCode: -1, DSCP: -1, RTType: -1}}}
			}
			steps = append(steps, step{name(j), e, prog})
		}
	}
	if len(steps) == 0 {
		return []string{fmt.Sprintf("chain list_%d {\n    }", i+1)}, nil
	}
	var chains []string
	for s, st := range steps {
		next := "return" // the statement does not translate the packet
		if s+1 < len(steps) {
			next = "goto " + steps[s+1].name
		}
		// the next entry, past this entry's other lists
		nextEntry := "return"
		for t := s + 1; t < len(steps); t++ {
			if steps[t].entry.Seq != st.entry.Seq {
				nextEntry = "goto " + steps[t].name
				break
			}
		}
		verdict, kind := action, " out"
		if st.entry.Action == "deny" {
			verdict, kind = "return", " exempt"
		}
		lines := []string{"chain " + st.name + " {"}
		if ifs := st.entry.Match.Interface; len(ifs) > 0 {
			set, err := nftIfset(ifs)
			if err != nil {
				return nil, err
			}
			lines = append(lines, "  oifname != "+set+" "+nextEntry)
		}
		if st.acl == nil {
			lines = append(lines, "  "+natRule("", verdict, id+kind))
		} else {
			for _, r := range st.acl.Rules {
				for _, m := range natACLMatches(r, groups) {
					if r.Permit {
						lines = append(lines, "  "+natRule(m, verdict, id+kind))
					} else {
						lines = append(lines, "  "+strings.TrimSpace(m+" "+next))
					}
				}
			}
			lines = append(lines, "  "+next)
		}
		chains = append(chains, strings.Join(append(lines, "}"), "\n    "))
	}
	return chains, nil
}

// natRouteMapsOf is what route-map NAT reads from the routing policy.
func natRouteMapsOf(c *Config) map[string][]RouteMapEntry {
	if c.Policy == nil {
		return nil
	}
	return c.Policy.RouteMaps
}
