package main

// BGP address-family activation, as on IOS (docs/configuration.md, "Address-family
// activation"):
//
//   - Each neighbor and peer group has a state per family: activated (Families),
//     deactivated (Deactivated) or inherited (in neither list).
//   - A member inherits each family it leaves unset from its peer group; what the group
//     leaves unset follows "bgp default ipv4-unicast" (on by default): active in IPv4
//     unicast, inactive in every other family.
//   - Configurations written before these states existed (DefaultIPv4Unicast nil) had
//     another rule: no families at all meant IPv4 and IPv6 unicast, and a list meant
//     exactly that list. parseConfig converts them once into explicit states that give
//     the same families (migrateActivation), and the renderer always writes the
//     "bgp default ipv4-unicast" line, so text it wrote is never read with the old rule.

import (
	"fmt"
	"slices"
	"strings"
)

// afOrder is the order families are resolved, rendered and shown in.
var afOrder = []string{"ipv4", "ipv6", "ipv4-multicast", "ipv6-multicast", "ipv4-vpn", "ipv6-vpn", "rtfilter", "ipv4-flowspec", "ipv6-flowspec", "evpn", "vpls", "link-state", "ipv4-mvpn", "ipv6-mvpn", "ipv4-sr-policy", "ipv6-sr-policy"}

var afConfName = map[afiSafi]string{famIPv4: "ipv4", famIPv6: "ipv6", famIPv4M: "ipv4-multicast", famIPv6M: "ipv6-multicast",
	famVPNv4: "ipv4-vpn", famVPNv6: "ipv6-vpn", famRTC: "rtfilter", famFlow4: "ipv4-flowspec", famFlow6: "ipv6-flowspec", famEVPN: "evpn", famVPLS: "vpls", famLS: "link-state",
	famMVPN4: "ipv4-mvpn", famMVPN6: "ipv6-mvpn", famSRPol4: "ipv4-sr-policy", famSRPol6: "ipv6-sr-policy"}

// canonFamily is the configuration name of a family ("ipv4-unicast" and "ipv4" are
// both "ipv4"); an unknown name is returned unchanged for validation to report.
func canonFamily(s string) string {
	if f, err := parseFamily(s); err == nil {
		if n, ok := afConfName[f]; ok {
			return n
		}
	}
	return s
}

func hasFamily(list []string, fam string) bool {
	fam = canonFamily(fam)
	return slices.ContainsFunc(list, func(f string) bool { return canonFamily(f) == fam })
}

// withoutFamily returns list without fam (under any of its names).
func withoutFamily(list []string, fam string) []string {
	fam = canonFamily(fam)
	return slices.DeleteFunc(slices.Clone(list), func(f string) bool { return canonFamily(f) == fam })
}

// legacyActivation reports a configuration that predates activation states.
func (bg *BGPConfig) legacyActivation() bool { return bg.DefaultIPv4Unicast == nil }

// defaultIPv4 is "bgp default ipv4-unicast".
func (bg *BGPConfig) defaultIPv4() bool {
	return bg.DefaultIPv4Unicast == nil || *bg.DefaultIPv4Unicast
}

// afState resolves one family for a neighbor's own settings: +1 active, -1 inactive.
func (bg *BGPConfig) afState(n NeighborConfig, fam string, withGroup bool) int {
	st := -1
	if fam == "ipv4" && bg.defaultIPv4() {
		st = 1
	}
	layer := func(x NeighborConfig) {
		if hasFamily(x.Families, fam) {
			st = 1
		} else if hasFamily(x.Deactivated, fam) {
			st = -1
		}
	}
	if g, ok := bg.PeerGroups[n.PeerGroup]; withGroup && ok && n.PeerGroup != "" {
		layer(g)
	}
	layer(n)
	return st
}

// activeFamilies is the families a neighbor (its own settings, not yet merged with its
// group) is active in. Unknown names are kept at the end, for buildPeer to report.
func (bg *BGPConfig) activeFamilies(n NeighborConfig) []string {
	var out []string
	for _, f := range afOrder {
		if bg.afState(n, f, true) > 0 {
			out = append(out, f)
		}
	}
	for _, f := range n.Families {
		if !slices.Contains(afOrder, canonFamily(f)) {
			out = append(out, f)
		}
	}
	return out
}

// settleActivation brings the activation states into their one canonical form:
// converted from the old rule if needed, family names canonical, the IPv4 default
// written out for neighbors and groups (as IOS shows it under address-family ipv4),
// and deactivations that change nothing dropped.
func (bg *BGPConfig) settleActivation() error {
	bg.migrateActivation()
	canon := func(where string, n *NeighborConfig) error {
		var fams, off []string
		for _, f := range n.Families {
			if _, err := parseFamily(f); err != nil {
				return fmt.Errorf("%s: %w", where, err)
			}
			fams = appendUnique(fams, canonFamily(f))
		}
		for _, f := range n.Deactivated {
			if _, err := parseFamily(f); err != nil {
				return fmt.Errorf("%s: %w", where, err)
			}
			if slices.Contains(fams, canonFamily(f)) {
				return fmt.Errorf("%s: %s is both activated and deactivated", where, canonFamily(f))
			}
			off = appendUnique(off, canonFamily(f))
		}
		n.Families, n.Deactivated = fams, off
		return nil
	}
	settle := func(n *NeighborConfig, member bool) {
		if bg.defaultIPv4() && !member && !hasFamily(n.Families, "ipv4") && !hasFamily(n.Deactivated, "ipv4") {
			n.Families = append([]string{"ipv4"}, n.Families...)
		}
		// keep a deactivation only where the family would otherwise be active
		n.Deactivated = slices.DeleteFunc(n.Deactivated, func(f string) bool {
			probe := *n
			probe.Deactivated = nil
			return bg.afState(probe, f, member) < 0
		})
		if len(n.Deactivated) == 0 {
			n.Deactivated = nil
		}
	}
	for name, g := range bg.PeerGroups {
		if err := canon("peer-group "+name, &g); err != nil {
			return err
		}
		settle(&g, false)
		bg.PeerGroups[name] = g
	}
	for i := range bg.Neighbors {
		n := &bg.Neighbors[i]
		if err := canon("neighbor "+n.Address, n); err != nil {
			return err
		}
		_, member := bg.PeerGroups[n.PeerGroup]
		settle(n, member && n.PeerGroup != "")
	}
	return nil
}

// migrateActivation converts a configuration written for the old rule (no families =
// IPv4 and IPv6 unicast, a list = exactly that list, a member's list replaces its
// group's) into explicit states with "bgp default ipv4-unicast" on, keeping every
// neighbor's families.
func (bg *BGPConfig) migrateActivation() {
	if !bg.legacyActivation() {
		return
	}
	both := func(off []string) []string {
		var out []string
		for _, f := range []string{"ipv4", "ipv6"} {
			if !hasFamily(off, f) {
				out = append(out, f)
			}
		}
		return out
	}
	groupFams := map[string][]string{}
	for name, g := range bg.PeerGroups {
		if len(g.Families) == 0 {
			g.Families = both(g.Deactivated)
		}
		if !hasFamily(g.Families, "ipv4") {
			g.Deactivated = appendUnique(slices.Clone(g.Deactivated), "ipv4")
		}
		groupFams[name] = g.Families
		bg.PeerGroups[name] = g
	}
	for i := range bg.Neighbors {
		n := &bg.Neighbors[i]
		gf, member := groupFams[n.PeerGroup]
		member = member && n.PeerGroup != ""
		switch {
		case len(n.Families) == 0 && member:
			// inherits the group, which now says the same explicitly
		case len(n.Families) == 0:
			n.Families = both(n.Deactivated)
			if !hasFamily(n.Families, "ipv4") {
				n.Deactivated = appendUnique(slices.Clone(n.Deactivated), "ipv4")
			}
		default:
			// the old list replaced the group's: turn off what it would now inherit
			for _, f := range append([]string{"ipv4"}, gf...) {
				if !hasFamily(n.Families, f) {
					n.Deactivated = appendUnique(slices.Clone(n.Deactivated), canonFamily(f))
				}
			}
		}
	}
	on := true
	bg.DefaultIPv4Unicast = &on
}

// settledCopy returns bg in its canonical form without changing bg (the renderer uses
// it for configurations that did not come through parseConfig).
func (bg *BGPConfig) settledCopy() *BGPConfig {
	c := *bg
	c.Neighbors = slices.Clone(bg.Neighbors)
	for i := range c.Neighbors {
		c.Neighbors[i].Families = slices.Clone(c.Neighbors[i].Families)
		c.Neighbors[i].Deactivated = slices.Clone(c.Neighbors[i].Deactivated)
	}
	if bg.PeerGroups != nil {
		c.PeerGroups = map[string]NeighborConfig{}
		for k, g := range bg.PeerGroups {
			g.Families, g.Deactivated = slices.Clone(g.Families), slices.Clone(g.Deactivated)
			c.PeerGroups[k] = g
		}
	}
	if c.settleActivation() != nil {
		return bg
	}
	return &c
}

// vrfFamilies is the families of a neighbor in a VRF: active where it is configured
// ("neighbor X remote-as" in address-family ipv4|ipv6 vrf), unless deactivated there.
// JSON without any list keeps the old default, both unicast families. What a member's group
// deactivates is not known here (vrfGroupsInto).
func vrfFamilies(n NeighborConfig) []string {
	if noVRFFamilies(n) {
		return []string{"ipv4", "ipv6"}
	}
	var out []string
	for _, f := range slices.Concat(n.Families, n.InheritedFamilies) {
		if !hasFamily(n.Deactivated, f) {
			out = appendUnique(out, canonFamily(f))
		}
	}
	return out
}

// familyChange describes how the resolved families of a neighbor changed, or "" when
// only other settings did.
func familyChange(was, now NeighborConfig) string {
	a, b := was, now
	a.Families, b.Families = nil, nil
	if !jsonEqual(neighborPolicy(a), neighborPolicy(b)) {
		return ""
	}
	var out []string
	for _, f := range now.Families {
		if !hasFamily(was.Families, f) {
			out = append(out, "+"+f)
		}
	}
	for _, f := range was.Families {
		if !hasFamily(now.Families, f) {
			out = append(out, "-"+f)
		}
	}
	return strings.Join(out, " ")
}

func orNone(l []string) string {
	if len(l) == 0 {
		return "none"
	}
	return strings.Join(l, " ")
}
