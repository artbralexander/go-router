package main

// WireGuard over an underlay in a VRF: "wireguard vrf NAME" on a WireGuard interface
// and "vrf NAME" in the "wireguard mesh" block, for a router whose Internet uplink (a
// PPPoE session, a WAN port) is in a VRF rather than the global table.
//
// Kernel WireGuard cannot bind its UDP socket to a VRF device. It sends from an
// unbound socket and looks the route up with its device's firewall mark. So:
//
//   - The device gets the mark wgUnderlayBit | table (wgUnderlayMark).
//   - An ip rule per underlay VRF, at preference wgUnderlayPref and for IPv4 and IPv6,
//     sends packets with that mark to the VRF's table: the encrypted packets leave
//     through the VRF's routes, from the address of its uplink.
//   - net.ipv4.udp_l3mdev_accept (which covers IPv6 too) lets the unbound socket
//     receive what arrives on an interface in a VRF.
//
// The mark uses bit 28, which no other area sets, and the table id in bits 0-15,
// matched with the mask wgUnderlayMask. That mask includes bit 27, so the NAT VRF rules
// (bit 27 + table, nat_vrf.go) never match WireGuard's packets, and this rule never
// matches theirs. PBR (bits 16-23) and multi-WAN (bits 24-26) do not overlap at all.
// The mark depends only on the VRF's table id, which is stable across reloads, so the
// devices and the rules agree whatever order the units run in.
//
// VPP carries a WireGuard interface itself when one of its ports in the underlay VRF
// has an address; the peers then name the VRF's table (vpp_tunnel.go). The mesh's
// devices are always the kernel's.

import (
	"fmt"
	"log/slog"
	"slices"
	"strconv"
	"sync"
)

const (
	// ip rule preference: after policy routing (500 + 2 per action, so that "ip local
	// policy" still decides) and multi-WAN (601-647), before NAT's VRF rules (990), the
	// l3mdev rule (1000) and the main table
	wgUnderlayPref = "970"
	wgUnderlayBit  = 0x10000000
	wgUnderlayMask = 0xf800ffff
)

// wgUnderlayMark is the firewall mark of a WireGuard device whose underlay is the VRF
// with this table, 0 for the global table.
func wgUnderlayMark(table uint32) uint32 {
	if table == 0 {
		return 0
	}
	return wgUnderlayBit | table
}

// wgUnderlayVRFs lists the VRFs WireGuard devices send through, sorted, each once.
func wgUnderlayVRFs(c *Config) []string {
	var out []string
	for _, ic := range c.Interfaces {
		if w := ic.WireGuard; w != nil && w.VRF != "" {
			out = append(out, w.VRF)
		}
	}
	if m := c.WGMesh; m != nil && m.VRF != "" {
		out = append(out, m.VRF)
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// validateWGUnderlay checks the underlay VRFs: they exist and their table fits the
// mark. A mesh whose source interface is in a VRF must name that VRF: the mesh would
// otherwise advertise an address its packets cannot leave from.
func validateWGUnderlay(c *Config) error {
	check := func(who, vrf string) error {
		i := slices.IndexFunc(c.VRFs, func(v VRFConfig) bool { return v.Name == vrf })
		if i < 0 {
			return fmt.Errorf("%s: vrf %s is not configured", who, vrf)
		}
		if t := c.VRFs[i].Table; t > 0xffff {
			return fmt.Errorf("%s: vrf %s: a WireGuard underlay VRF needs a table id of at most 65535, not %d", who, vrf, t)
		}
		return nil
	}
	for _, ic := range c.Interfaces {
		if w := ic.WireGuard; w != nil && w.VRF != "" {
			if err := check("interface "+ic.Name+": wireguard vrf", w.VRF); err != nil {
				return err
			}
		}
	}
	m := c.WGMesh
	if m == nil {
		return nil
	}
	if m.VRF != "" {
		if err := check("wireguard mesh: vrf", m.VRF); err != nil {
			return err
		}
	}
	if m.SourceInterface != "" {
		if in := c.interfaceVRF(m.SourceInterface); in != m.VRF {
			if in == "" {
				return fmt.Errorf("wireguard mesh: source-interface %s is in the global table, not in vrf %s", m.SourceInterface, m.VRF)
			}
			return fmt.Errorf("wireguard mesh: source-interface %s is in vrf %s: add \"vrf %s\" to the mesh block", m.SourceInterface, in, in)
		}
	}
	return nil
}

// wgUnderlayRuleArgs is the ip command that adds or deletes one family's rule.
func wgUnderlayRuleArgs(family, verb string, table uint32) []string {
	return []string{family, "rule", verb, "pref", wgUnderlayPref, "fwmark",
		fmt.Sprintf("%#x/%#x", wgUnderlayMark(table), uint32(wgUnderlayMask)), "lookup", strconv.FormatUint(uint64(table), 10)}
}

var wgUnderlayState struct {
	sync.Mutex
	synced bool
	tables []uint32
}

// syncWGUnderlay installs the rules of the given tables and removes the others. The
// first call also removes what an earlier run left at the preference. Rules are only
// rewritten when the set changes, so a reload does not interrupt the tunnels.
func syncWGUnderlay(tables []uint32, run func(...string) error) error {
	st := &wgUnderlayState
	st.Lock()
	defer st.Unlock()
	slices.Sort(tables)
	tables = slices.Compact(tables)
	if st.synced && slices.Equal(tables, st.tables) {
		return nil
	}
	for _, fam := range []string{"-4", "-6"} {
		for range 256 {
			if run(fam, "rule", "del", "pref", wgUnderlayPref) != nil {
				break
			}
		}
	}
	st.synced, st.tables = true, nil
	var firstErr error
	for _, t := range tables {
		ok := true
		for _, fam := range []string{"-4", "-6"} {
			if err := run(wgUnderlayRuleArgs(fam, "add", t)...); err != nil {
				slog.Warn("wireguard: underlay rule not installed", "table", t, "family", fam, "err", err)
				ok = false
				if firstErr == nil {
					firstErr = fmt.Errorf("ip %s rule for table %d: %w", fam, t, err)
				}
			}
		}
		if ok {
			st.tables = append(st.tables, t)
		} else {
			st.synced = false // try again with the next change
		}
	}
	return firstErr
}
