package main

// ============================================================================
// Bridge firewall: access lists on layer 2 ports (IOS port ACLs, VyOS "firewall
// bridge").
//
//	mac access-list extended NO-STP-FROM-GUESTS
//	 10 deny any host 0180.c200.0000
//	 20 deny any any 0x88cc 0x0
//	 30 permit any any
//	interface eth3
//	 switchport mode access
//	 ip access-group GUEST-IN in
//	 ipv6 traffic-filter GUEST6-IN in
//	 mac access-group NO-STP-FROM-GUESTS in
//
// Frames bridged between ports never pass the inet hooks, so an "ip access-group"
// on a switch port or bridge-group port filters nothing there. On such a port, as
// on IOS, it is a port ACL: it filters every IP frame that enters the port,
// whether it is bridged to another port or addressed to the router, in table
// "bridge bgprouter" (hook prerouting). "mac access-group NAME in" filters the
// frames that are not IPv4 or IPv6 (ARP, other EtherTypes), with
// "mac access-list extended" entries on source and destination MAC (with
// wildcard masks) and EtherType, as IOS. Both lists end in an implicit deny for
// the frames they see. Inbound only; access ports and bridge-group ports only (a
// trunk's tagged frames are not IP frames to the bridge hook); no connection
// tracking (stateless, as IOS port ACLs): permit the replies too.
// ============================================================================

import (
	"encoding/json"
	"fmt"
	"log/slog"
	"net"
	"os/exec"
	"slices"
	"strconv"
	"strings"
)

// MACAccessList is "mac access-list extended NAME".
type MACAccessList struct {
	Name    string   `json:"name"`
	Entries []MACACE `json:"entries"`
}

// MACACE is one entry: "[SEQ] permit|deny SRC DST [TYPE MASK]", where SRC and
// DST are "any", "host H.H.H" or "H.H.H H.H.H" (address and wildcard bits).
type MACACE struct {
	Sequence    int    `json:"sequence,omitempty"`
	Action      string `json:"action"`
	Source      string `json:"source"`
	Destination string `json:"destination"`
	EtherType   *int   `json:"ethertype,omitempty"`
	EtherMask   int    `json:"ethertype_mask,omitempty"` // wildcard bits
}

// MACAccessGroup is "mac access-group NAME in" on a layer 2 port.
type MACAccessGroup struct {
	Interface string `json:"interface"`
	List      string `json:"list"`
}

// macMatch reads "any", "host H.H.H" or "H.H.H H.H.H" into an nftables match
// on field (saddr, daddr); "" for any.
func macMatch(s, field string) (string, error) {
	f := strings.Fields(s)
	switch {
	case len(f) == 1 && f[0] == "any":
		return "", nil
	case len(f) == 2 && f[0] == "host":
		hw, err := net.ParseMAC(f[1])
		if err != nil || len(hw) != 6 {
			return "", fmt.Errorf("bad MAC address %q", f[1])
		}
		return "ether " + field + " " + hw.String(), nil
	case len(f) == 2:
		hw, err := net.ParseMAC(f[0])
		wc, err2 := net.ParseMAC(f[1])
		if err != nil || err2 != nil || len(hw) != 6 || len(wc) != 6 {
			return "", fmt.Errorf("bad MAC address and wildcard %q", s)
		}
		mask, val := make(net.HardwareAddr, 6), make(net.HardwareAddr, 6)
		for i := range hw {
			mask[i] = ^wc[i]
			val[i] = hw[i] & mask[i]
		}
		if slices.Equal(mask, make(net.HardwareAddr, 6)) {
			return "", nil
		}
		if slices.Equal(mask, net.HardwareAddr{255, 255, 255, 255, 255, 255}) {
			return "ether " + field + " " + val.String(), nil
		}
		return fmt.Sprintf("ether %s & %s == %s", field, mask, val), nil
	}
	return "", fmt.Errorf("bad MAC match %q: any, host H.H.H or H.H.H H.H.H", s)
}

// macACEMatches checks an entry and returns its nftables matches.
func macACEMatches(e MACACE) ([]string, error) {
	if e.Action != "permit" && e.Action != "deny" {
		return nil, fmt.Errorf("bad action %q", e.Action)
	}
	var out []string
	for _, x := range []struct{ s, f string }{{e.Source, "saddr"}, {e.Destination, "daddr"}} {
		m, err := macMatch(x.s, x.f)
		if err != nil {
			return nil, err
		}
		if m != "" {
			out = append(out, m)
		}
	}
	if e.EtherType != nil {
		t, m := *e.EtherType, e.EtherMask
		if t < 0 || t > 0xffff || m < 0 || m > 0xffff {
			return nil, fmt.Errorf("bad EtherType %#x mask %#x", t, m)
		}
		if t == 0x0800 && m == 0 || t == 0x86dd && m == 0 {
			return nil, fmt.Errorf("EtherType %#04x: IP frames are filtered by ip access-group and ipv6 traffic-filter, not by a MAC access list", t)
		}
		if m == 0 {
			out = append(out, fmt.Sprintf("ether type 0x%04x", t))
		} else {
			out = append(out, fmt.Sprintf("ether type & 0x%04x == 0x%04x", 0xffff&^m, t&^m))
		}
	} else if e.EtherMask != 0 {
		return nil, fmt.Errorf("an EtherType mask needs an EtherType")
	}
	return out, nil
}

// macACEText is the IOS spelling of an entry, without its sequence number.
func macACEText(e MACACE) string {
	s := e.Action + " " + e.Source + " " + e.Destination
	if e.EtherType != nil {
		s += fmt.Sprintf(" 0x%x 0x%x", *e.EtherType, e.EtherMask)
	}
	return s
}

// normalizeMACACLs numbers entries without a sequence, as named IP lists.
func normalizeMACACLs(f *FirewallConfig) {
	for i := range f.MACAccessLists {
		top := 0
		es := f.MACAccessLists[i].Entries
		for j := range es {
			if es[j].Sequence == 0 {
				es[j].Sequence = top + 10
			}
			top = max(top, es[j].Sequence)
		}
		slices.SortStableFunc(es, func(a, b MACACE) int { return a.Sequence - b.Sequence })
	}
}

// l2FilterPorts are the interfaces whose frames the bridge firewall sees, by
// kind: "access", "bridge-group" or "trunk".
func l2FilterPorts(c *Config) map[string]string {
	out := map[string]string{}
	if c.L2 == nil {
		return out
	}
	for _, p := range c.L2.Ports {
		if p.ChannelGroup != 0 {
			continue // the port-channel is the bridge port
		}
		switch {
		case p.Mode == "trunk":
			out[p.Name] = "trunk"
		case p.Mode == "access" || p.Switchport || p.pvlan():
			out[p.Name] = "access"
		case p.BridgeGroup != 0:
			out[p.Name] = "bridge-group"
		}
	}
	return out
}

// bridgePlan is what table bridge bgprouter holds.
type bridgePlan struct {
	IP   []aclBinding // inbound IP access groups on layer 2 ports
	MAC  []macBinding
	Open map[string]bool // ports whose list leaves out hosts with one from the RADIUS server
}

// macBinding is a compiled "mac access-group NAME in".
type macBinding struct {
	Iface, List string
	Rules       [][]string // matches per entry
	Permit      []bool
	Seqs        []int
}

func (p *bridgePlan) empty() bool { return p == nil || len(p.IP)+len(p.MAC) == 0 }

// planBridge moves the access groups on layer 2 ports out of pol.Bindings and
// compiles the MAC access groups.
func planBridge(f *FirewallConfig, pol *fwPolicy) (*bridgePlan, error) {
	bp := &bridgePlan{Open: f.dot1xOpen}
	ports := f.l2Ports
	var keep []aclBinding
	for _, b := range pol.Bindings {
		kind, ok := ports[b.Iface]
		if !ok {
			keep = append(keep, b)
			continue
		}
		cmd := map[bool]string{false: "ip access-group", true: "ipv6 traffic-filter"}[b.V6]
		switch {
		case b.Out:
			return nil, fmt.Errorf("%s %s out on layer 2 port %s: port access lists filter inbound frames only", cmd, b.List, b.Iface)
		case kind == "trunk":
			return nil, fmt.Errorf("%s %s on trunk port %s: port access lists work on access and bridge-group ports only", cmd, b.List, b.Iface)
		}
		if b.Prog != nil {
			for _, r := range b.Prog.Rules {
				why := r.firewallOnly()
				if why == "" && r.SynProxy != nil {
					why = "synproxy"
				}
				if why == "" && (r.SrcGroup != nil && len(r.SrcGroup.FQDNs) > 0 || r.DstGroup != nil && len(r.DstGroup.FQDNs) > 0) {
					why = "an object group with DNS names"
				}
				if why != "" {
					return nil, fmt.Errorf("access list %s on layer 2 port %s: %s: port access lists cannot use %s", b.List, b.Iface, r.Text, why)
				}
			}
		}
		bp.IP = append(bp.IP, b)
	}
	pol.Bindings = keep
	seen := map[string]bool{}
	for _, g := range f.MACAccessGroups {
		kind, ok := ports[g.Interface]
		switch {
		case seen[g.Interface]:
			return nil, fmt.Errorf("interface %s has two mac access groups", g.Interface)
		case ports != nil && !ok:
			return nil, fmt.Errorf("mac access-group %s on %s: not a layer 2 port (switchport or bridge-group)", g.List, g.Interface)
		case kind == "trunk":
			return nil, fmt.Errorf("mac access-group %s on trunk port %s: access and bridge-group ports only", g.List, g.Interface)
		}
		seen[g.Interface] = true
		i := slices.IndexFunc(f.MACAccessLists, func(l MACAccessList) bool { return l.Name == g.List })
		if i < 0 {
			return nil, fmt.Errorf("mac access-group %s on %s: no such mac access list", g.List, g.Interface)
		}
		m := macBinding{Iface: g.Interface, List: g.List}
		for _, e := range f.MACAccessLists[i].Entries {
			r, err := macACEMatches(e)
			if err != nil {
				return nil, fmt.Errorf("mac access list %s: %s: %w", g.List, macACEText(e), err)
			}
			m.Rules, m.Permit, m.Seqs = append(m.Rules, r), append(m.Permit, e.Action == "permit"), append(m.Seqs, e.Sequence)
		}
		bp.MAC = append(bp.MAC, m)
	}
	if ports == nil {
		bp.MAC = nil // not compiled for a router (synproxySysctls and other policy users)
	}
	return bp, nil
}

// validateMACACLs checks the lists on their own, bound or not.
func validateMACACLs(f *FirewallConfig) error {
	names := map[string]bool{}
	for _, l := range f.MACAccessLists {
		if err := validObjName(l.Name); err != nil {
			return fmt.Errorf("mac access-list %q: %w", l.Name, err)
		}
		if names[l.Name] {
			return fmt.Errorf("mac access-list %s is defined twice", l.Name)
		}
		names[l.Name] = true
		seqs := map[int]bool{}
		for _, e := range l.Entries {
			if _, err := macACEMatches(e); err != nil {
				return fmt.Errorf("mac access list %s: %s: %w", l.Name, macACEText(e), err)
			}
			if e.Sequence < 0 || seqs[e.Sequence] && e.Sequence != 0 {
				return fmt.Errorf("mac access list %s: bad or duplicate sequence %d", l.Name, e.Sequence)
			}
			seqs[e.Sequence] = true
		}
	}
	return nil
}

// nftBridgeTable writes table bridge bgprouter.
func nftBridgeTable(bp *bridgePlan, groups *ogSet, w func(string, ...any)) {
	if bp.empty() {
		return
	}
	w("table bridge bgprouter {}")
	w("delete table bridge bgprouter")
	w("table bridge bgprouter {")
	var names []string
	for _, b := range bp.IP {
		if b.Prog != nil {
			names = append(names, b.Prog.groupNames()...)
		}
	}
	groups.NftDecls(w, names, "bridge")
	for v6, name := range dot1xOwnSets {
		if slices.ContainsFunc(bp.IP, func(b aclBinding) bool { return b.V6 == (v6 == 1) && bp.Open[b.Iface] }) {
			w("  set %s {", name)
			w("    type ifname . ether_addr")
			w("  }")
		}
	}
	var jumps []string
	for i, b := range bp.IP {
		chain := fmt.Sprintf("pacl%d", i)
		et := map[bool]string{false: "ip", true: "ip6"}[b.V6]
		jumps = append(jumps, fmt.Sprintf("iifname %s ether type %s jump %s", nftQuote(b.Iface), et, chain))
		w("  chain %s {", chain)
		if bp.Open[b.Iface] {
			w("    iifname . ether saddr @%s accept", dot1xOwnSets[map[bool]int{true: 1}[b.V6]])
		}
		if b.Prog != nil {
			for j := range b.Prog.Rules {
				for _, l := range nftACLRuleAs(b.Prog, j, "accept", "drop", "bridge ") {
					w("    %s", l)
				}
			}
			w("    counter drop comment %s", nftQuote(fmt.Sprintf("bridge %s %s implicit deny", b.Prog.family(), b.Prog.Name)))
		} else {
			w("    accept")
		}
		w("  }")
	}
	for i, m := range bp.MAC {
		chain := fmt.Sprintf("macl%d", i)
		jumps = append(jumps, fmt.Sprintf("iifname %s ether type != { ip, ip6 } jump %s", nftQuote(m.Iface), chain))
		w("  chain %s {", chain)
		for j, r := range m.Rules {
			verdict := map[bool]string{true: "accept", false: "drop"}[m.Permit[j]]
			w("    %s", strings.TrimSpace(strings.Join(r, " ")+" counter "+verdict+" comment "+nftQuote(fmt.Sprintf("mac %s seq %d", m.List, m.Seqs[j]))))
		}
		w("    counter drop comment %s", nftQuote("mac "+m.List+" implicit deny"))
		w("  }")
	}
	w("  chain prerouting {")
	w("    type filter hook prerouting priority filter; policy accept;")
	for _, j := range jumps {
		w("    %s", j)
	}
	w("  }")
	w("}")
}

// bridgeTableRemove drops table bridge bgprouter when no port list needs it;
// a kernel without bridge nftables has none to drop. Replaced by tests.
var bridgeTableRemove = func() {
	if err := exec.Command("nft", "delete", "table", "bridge", "bgprouter").Run(); err == nil {
		slog.Info("firewall: removed the bridge table: no port access lists left")
	}
}

// nftListTables lists table inet bgprouter and, when present, table bridge
// bgprouter, as one nft -j document, for the counters.
func nftListTables() ([]byte, error) {
	data, err := exec.Command("nft", nftListArgs("-j", "list", "table", "inet", "bgprouter")...).Output()
	if err != nil {
		return data, err
	}
	if listSets.active() { // the elements are missing: dynamic groups need theirs
		data = withDynamicSets(data)
	}
	br, err := exec.Command("nft", nftListArgs("-j", "list", "table", "bridge", "bgprouter")...).Output()
	if err != nil {
		return data, nil
	}
	return mergeNftJSON(data, br), nil
}

// mergeNftJSON joins the "nftables" arrays of two nft -j documents.
func mergeNftJSON(a, b []byte) []byte {
	var da, db struct {
		Nftables []json.RawMessage `json:"nftables"`
	}
	if json.Unmarshal(a, &da) != nil || json.Unmarshal(b, &db) != nil {
		return a
	}
	da.Nftables = append(da.Nftables, db.Nftables...)
	out, err := json.Marshal(da)
	if err != nil {
		return a
	}
	return out
}

// macACLViews are the MAC lists for show access-lists.
func macACLViews(f *FirewallConfig, cnt map[string]fwCount) []ACLView {
	var out []ACLView
	for _, l := range f.MACAccessLists {
		v := ACLView{Name: l.Name, Type: "mac"}
		for _, g := range f.MACAccessGroups {
			if g.List == l.Name {
				v.Bindings = append(v.Bindings, g.Interface+" in")
			}
		}
		for _, e := range l.Entries {
			n := sumKey(cnt, "mac "+l.Name+" seq "+strconv.Itoa(e.Sequence))
			v.Entries = append(v.Entries, ACLEntryView{Seq: e.Sequence, Text: macACEText(e), Packets: n.Packets, Bytes: n.Bytes})
		}
		out = append(out, v)
	}
	return out
}
