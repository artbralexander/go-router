package main

// IOS grammar and rendering of VRRP, as on IOS XE (VRRPv3):
//
//	interface eth1
//	 vrrp 7 address-family ipv4
//	  address 192.0.2.254 primary
//	  priority 150
//	  preempt delay minimum 30
//	  track 1 decrement 60
//
// The IOS VRRPv2 one-line forms ("vrrp 7 ip A.B.C.D", "vrrp 7 priority 150",
// ...) are accepted too and mean the ipv4 address family. "virtual-mac" and
// "sync-group NAME" are extensions (see docs/vrrp.md).

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"
)

const modeVRRP = "config-if-vrrp"

func init() { modePrompt[modeVRRP] = "config-if-vrrp" }

// iosHA is the parser state of the HA area.
type iosHA struct {
	vrrpID  int
	vrrpFam string
	uplink  string // current "wan uplink NAME" (ios_mwan.go)
}

func (b *iosB) vrrpGroup(iface string, id int, fam string) *VRRPGroup {
	for i := range b.c.VRRP {
		g := &b.c.VRRP[i]
		if g.Interface == iface && g.ID == id && g.Family == fam {
			return g
		}
	}
	b.c.VRRP = append(b.c.VRRP, VRRPGroup{Interface: iface, ID: id, Family: fam})
	return &b.c.VRRP[len(b.c.VRRP)-1]
}

func (b *iosB) curVRRP() *VRRPGroup { return b.vrrpGroup(b.iface, b.ha.vrrpID, b.ha.vrrpFam) }

// vrrpAddress adds a virtual address; kind is "primary", "secondary" or "".
func vrrpAddress(g *VRRPGroup, s, kind string) error {
	if p, err := netip.ParsePrefix(s); err == nil {
		s = p.Addr().String()
	}
	a, err := netip.ParseAddr(s)
	if err != nil {
		return fmt.Errorf("bad address %q", s)
	}
	if a.Is4() != (g.Family == "ipv4") {
		return fmt.Errorf("%s is not an %s address", a, g.Family)
	}
	if slices.Contains(g.Addresses, a.String()) {
		return nil
	}
	primary := g.Family == "ipv4" && (kind == "primary" || kind == "" && !g.primarySet)
	if primary && len(g.Addresses) > 0 && g.primarySet {
		return fmt.Errorf("vrrp %d already has the primary address %s", g.ID, g.Addresses[0])
	}
	if primary {
		g.primarySet = true
		g.Addresses = append([]string{a.String()}, g.Addresses...)
		return nil
	}
	g.Addresses = append(g.Addresses, a.String())
	return nil
}

// vrrpCommands are the settings of a group; at is the index of the first token
// after "vrrp N" (legacy one-liners) or 0 (inside the address-family mode).
func vrrpCommands(cur func(b *iosB, t []string) *VRRPGroup, at int, legacy bool) []*cliNode {
	set := func(f func(g *VRRPGroup, t []string) error) func(b *iosB, t []string) error {
		return func(b *iosB, t []string) error { return f(cur(b, t), t[at:]) }
	}
	preempt := set(func(g *VRRPGroup, t []string) error {
		g.NoPreempt, g.PreemptDelay = false, 0
		if len(t) == 4 {
			g.PreemptDelay = atoi(t[3])
		}
		return nil
	})
	advUnit, advRange, advHelp := 1, "<10-40950>", "Milliseconds (default 1000)"
	if legacy {
		advUnit, advRange, advHelp = 1000, "<1-40>", "Seconds (default 1)"
	}
	nodes := []*cliNode{
		kw("priority", "Priority of this router in the group",
			param("<1-254>", "Priority, higher wins (default 100)").set(set(func(g *VRRPGroup, t []string) error {
				g.Priority = atoi(t[1])
				return nil
			}))),
		kw("preempt", "Take over from a master of lower priority (the default)",
			kw("delay", "Wait before taking over",
				kw("minimum", "Minimum delay",
					param("<0-3600>", "Seconds").set(preempt))),
		).negatable().set(func(b *iosB, t []string) error {
			g := cur(b, t)
			if t[0] == "no" {
				g.NoPreempt, g.PreemptDelay = true, 0
				return nil
			}
			g.NoPreempt, g.PreemptDelay = false, 0
			return nil
		}),
		kw("timers", "Advertisement timers",
			kw("advertise", "Advertisement interval",
				param(advRange, advHelp).set(set(func(g *VRRPGroup, t []string) error {
					g.AdvertiseMS = atoi(t[2]) * advUnit
					if g.AdvertiseMS == vrrpDefaultAdvert {
						g.AdvertiseMS = 0
					}
					return nil
				})))),
		kw("track", "Lower the priority while a track object is down",
			param("<1-1000>", "Track object number",
				kw("decrement", "Priority to take off",
					param("<1-255>", "Decrement").set(set(func(g *VRRPGroup, t []string) error {
						id := atoi(t[1])
						g.Tracks = slices.DeleteFunc(g.Tracks, func(x VRRPTrack) bool { return x.Track == id })
						g.Tracks = append(g.Tracks, VRRPTrack{Track: id, Decrement: atoi(t[3])})
						return nil
					})).many().key(at+2)))),
		kw("description", "Group description",
			param("LINE", "Up to 80 characters").set(set(func(g *VRRPGroup, t []string) error {
				g.Description = strings.Join(t[1:], " ")
				return nil
			}))),
		kw("shutdown", "Disable the group").set(set(func(g *VRRPGroup, _ []string) error {
			g.Shutdown = true
			return nil
		})),
	}
	if !legacy {
		nodes = append(nodes,
			kw("address", "Virtual address",
				param("A.B.C.D", "Virtual IPv4 address",
					kw("primary", "The primary address (the default)").set(set(func(g *VRRPGroup, t []string) error { return vrrpAddress(g, t[1], "primary") })).many().key(2),
					kw("secondary", "A further address").set(set(func(g *VRRPGroup, t []string) error { return vrrpAddress(g, t[1], "secondary") })).many().key(2),
				).set(set(func(g *VRRPGroup, t []string) error { return vrrpAddress(g, t[1], "") })).many().key(2),
				param("X:X::X", "Virtual IPv6 address",
					kw("primary", "The link-local address").set(set(func(g *VRRPGroup, t []string) error { return vrrpAddress(g, t[1], "primary") })).many().key(2),
				).set(set(func(g *VRRPGroup, t []string) error { return vrrpAddress(g, t[1], "") })).many().key(2),
				param("X:X::X/M", "Virtual IPv6 address with its prefix length").set(set(func(g *VRRPGroup, t []string) error { return vrrpAddress(g, t[1], "") })).many().key(2)),
			kw("virtual-mac", "Answer with the virtual MAC 00:00:5e:00:0x:ID on a macvlan device (extension)").set(set(func(g *VRRPGroup, _ []string) error {
				g.VirtualMAC = true
				return nil
			})),
			kw("sync-group", "Fail over together with the other groups of this name (extension)",
				param("WORD", "Sync group name").set(set(func(g *VRRPGroup, t []string) error {
					g.SyncGroup = t[1]
					return nil
				}))))
	}
	return nodes
}

// vrrpGrammar adds "vrrp ..." to the interface mode and the group's own mode.
func vrrpGrammar(g map[string]*cliNode) {
	legacyCur := func(b *iosB, t []string) *VRRPGroup {
		i := 1
		if t[0] == "no" {
			i = 2
		}
		return b.vrrpGroup(b.iface, atoi(t[i]), "ipv4")
	}
	legacy := vrrpCommands(legacyCur, 2, true)
	for _, n := range legacy {
		if n.word == "preempt" {
			// "vrrp N preempt" lines: the negatable keyword sits after the group number
			n.neg = false
		}
	}
	legacy = append(legacy,
		kw("ip", "Virtual IPv4 address (IOS VRRPv2 form; means address-family ipv4)",
			param("A.B.C.D", "Virtual address",
				kw("secondary", "A further address").set(func(b *iosB, t []string) error {
					return vrrpAddress(legacyCur(b, t), t[3], "secondary")
				}).many().key(4),
			).set(func(b *iosB, t []string) error {
				return vrrpAddress(legacyCur(b, t), t[3], "primary")
			}).many().key(4)))
	af := kw("address-family", "VRRPv3 group of an address family",
		kw("ipv4", "IPv4 group").enter(modeVRRP).set(func(b *iosB, t []string) error {
			b.ha.vrrpID, b.ha.vrrpFam = atoi(t[1]), "ipv4"
			b.curVRRP()
			return nil
		}),
		kw("ipv6", "IPv6 group").enter(modeVRRP).set(func(b *iosB, t []string) error {
			b.ha.vrrpID, b.ha.vrrpFam = atoi(t[1]), "ipv6"
			b.curVRRP()
			return nil
		}))
	g[modeIf].children = append(g[modeIf].children,
		kw("vrrp", "Virtual Router Redundancy Protocol (VRRPv3)",
			param("<1-255>", "Group number", append([]*cliNode{af}, legacy...)...)))
	g[modeVRRP] = kw("", "", vrrpCommands(func(b *iosB, _ []string) *VRRPGroup { return b.curVRRP() }, 0, false)...)
}

// renderVRRPInterface writes the groups into the interface blocks.
func renderVRRPInterface(c *Config, add func(iface, line string)) {
	renderVRRPDelays(c, add) // vrrp delay (ios_ha.go)
	gs := slices.Clone(c.VRRP)
	sortVRRP(gs)
	for _, g := range gs {
		add(g.Interface, fmt.Sprintf("vrrp %d address-family %s", g.ID, g.Family))
		sub := func(f string, a ...any) { add(g.Interface, " "+fmt.Sprintf(f, a...)) }
		if g.Description != "" {
			sub("description %s", g.Description)
		}
		for i, s := range g.Addresses {
			a, _ := netip.ParseAddr(s)
			switch {
			case g.Family == "ipv4" && i == 0:
				sub("address %s primary", s)
			case g.Family == "ipv4":
				sub("address %s secondary", s)
			case a.IsLinkLocalUnicast():
				sub("address %s primary", s)
			default:
				sub("address %s", s)
			}
		}
		if g.Priority != 0 && g.Priority != vrrpDefaultPriority {
			sub("priority %d", g.Priority)
		}
		if g.NoPreempt {
			sub("no preempt")
		} else if g.PreemptDelay > 0 {
			sub("preempt delay minimum %d", g.PreemptDelay)
		}
		if g.AdvertiseMS != 0 && g.AdvertiseMS != vrrpDefaultAdvert {
			sub("timers advertise %d", g.AdvertiseMS)
		}
		for _, t := range g.Tracks {
			sub("track %d decrement %d", t.Track, t.Decrement)
		}
		if g.VirtualMAC {
			sub("virtual-mac")
		}
		if g.SyncGroup != "" {
			sub("sync-group %s", g.SyncGroup)
		}
		if g.Shutdown {
			sub("shutdown")
		}
	}
}
