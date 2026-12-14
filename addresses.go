package main

import (
	"log/slog"
	"net/netip"
	"slices"
	"strings"
)

// The kernel keeps an address until somebody deletes it, and keeps IPv4 addresses when a
// link joins a VRF. So the addresses applied from the configuration are remembered from
// one reload to the next, and those no longer configured are deleted.

var appliedAddresses = map[string][]netip.Prefix{} // only touched by the reload loop

// syncAddresses deletes what an earlier configuration added and cfg no longer has, and
// records what cfg is about to add.
func syncAddresses(cfg *Config, applied map[string][]netip.Prefix, del func(string, netip.Prefix) error) {
	want := map[string][]netip.Prefix{}
	for _, ic := range cfg.Interfaces {
		if cfg.dialDevice(ic.Name) {
			continue
		}
		for _, a := range ic.Addresses {
			want[ic.Name] = append(want[ic.Name], netip.MustParsePrefix(a))
		}
	}
	for name, old := range applied {
		for _, p := range old {
			if !slices.Contains(want[name], p) {
				if err := del(name, p); err != nil {
					slog.Debug("remove interface address", "if", name, "addr", p, "err", err)
				}
			}
		}
		delete(applied, name)
	}
	for name, p := range want {
		applied[name] = p
	}
}

// dropAddresses is what IOS does when an interface moves between VRFs: its addresses
// belong to the old routing table, so they are removed and must be entered again.
func (s *cfgSession) dropAddresses(lines []*cfgLine, action, vrf string) []*cfgLine {
	var v4, v6 bool
	lines = slices.DeleteFunc(lines, func(l *cfgLine) bool {
		is4, is6 := strings.HasPrefix(l.text, "ip address "), strings.HasPrefix(l.text, "ipv6 address ")
		v4, v6 = v4 || is4, v6 || is6
		return is4 || is6
	})
	family := "IPv4"
	switch {
	case v4 && v6:
		family = "IPv4 and IPv6"
	case v6:
		family = "IPv6"
	case !v4:
		return lines
	}
	name := strings.TrimPrefix(s.stack[len(s.stack)-1].text, "interface ")
	s.c.out.Write([]byte("% Interface " + displayName(name, s.c.cisco) + " " + family +
		" disabled and address(es) removed due to " + action + " VRF " + vrf + "\n"))
	return lines
}

// vrfDefined reports whether the candidate configuration has the VRF.
func (s *cfgSession) vrfDefined(name string) bool {
	return slices.ContainsFunc(s.tree, func(l *cfgLine) bool { return l.text == "vrf definition "+name })
}
