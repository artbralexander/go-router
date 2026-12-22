package main

// IOS-style grammar of the HA additions (extensions; see docs/ha.md):
//
//	redundancy
//	 conntrack sync interface IFNAME [peer A.B.C.D|X:X::X]
//	 conntrack sync group WORD
//	 conntrack sync key WORD
//	 conntrack sync port <1-65535>
//	 conntrack sync resync-interval <10-86400>
//	 conntrack sync purge-timeout <1-86400>
//	 conntrack sync mark-mask 0xHEX
//	 conntrack sync ignore PREFIX
//	interface eth1
//	 vrrp delay minimum <0-3600> reload <0-3600>   (as on IOS)

import (
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"
)

const modeRedundancy = "config-red"

func init() { modePrompt[modeRedundancy] = "config-red" }

func (b *iosB) redundancy() *HAConfig {
	if b.c.Redundancy == nil {
		b.c.Redundancy = &HAConfig{}
	}
	return b.c.Redundancy
}

func (b *iosB) ctSync() *CTSyncConfig {
	h := b.redundancy()
	if h.ConntrackSync == nil {
		h.ConntrackSync = &CTSyncConfig{}
	}
	return h.ConntrackSync
}

// redundancyGrammar adds "redundancy" and "vrrp delay" (called from haGrammar).
func redundancyGrammar(g map[string]*cliNode) {
	set := func(f func(s *CTSyncConfig, v string) error) func(b *iosB, t []string) error {
		return func(b *iosB, t []string) error { return f(b.ctSync(), t[len(t)-1]) }
	}
	num := func(f func(s *CTSyncConfig, n int)) func(b *iosB, t []string) error {
		return set(func(s *CTSyncConfig, v string) error { f(s, atoi(v)); return nil })
	}
	iface := func(b *iosB, t []string) error {
		s := b.ctSync()
		s.Interface, s.Peer = t[3], ""
		if len(t) == 6 {
			a, err := netip.ParseAddr(t[5])
			if err != nil {
				return fmt.Errorf("bad peer address %q", t[5])
			}
			s.Peer = a.String()
		}
		return nil
	}
	sync := kw("sync", "Synchronise the connection tracking table with the other router of an HA pair",
		kw("interface", "The dedicated link the routers synchronise over (its VRF is used)",
			interfaceParam("Interface name",
				kw("peer", "Unicast to the other router (default: multicast 225.0.0.50 on the link)",
					param("A.B.C.D", "Peer IPv4 address").set(iface),
					param("X:X::X", "Peer IPv6 address").set(iface)),
			).set(iface)),
		kw("group", "The VRRP sync group whose mastership puts the synchronised connections into the kernel",
			param("WORD", "Sync group name (default: any VRRP group)").set(set(func(s *CTSyncConfig, v string) error { s.Group = v; return nil }))),
		kw("key", "Authentication key (HMAC-SHA256) of the sync messages; the same on both routers",
			param("WORD", "8-128 characters").set(set(func(s *CTSyncConfig, v string) error { s.Key = v; return nil }))),
		kw("port", "UDP port",
			param("<1-65535>", "Port (default 3780)").set(num(func(s *CTSyncConfig, n int) {
				s.Port = n
				if n == ctsDefaultPort {
					s.Port = 0
				}
			}))),
		kw("resync-interval", "Send the whole table this often",
			param("<10-86400>", "Seconds (default 300)").set(num(func(s *CTSyncConfig, n int) {
				s.ResyncInterval = n
				if n == ctsDefaultResync {
					s.ResyncInterval = 0
				}
			}))),
		kw("purge-timeout", "When this router stops being master: the timeout its own connections get",
			param("<1-86400>", "Seconds (default 60)").set(num(func(s *CTSyncConfig, n int) {
				s.PurgeTimeout = n
				if n == ctsDefaultPurge {
					s.PurgeTimeout = 0
				}
			}))),
		kw("mark-mask", "Connection mark bits copied with a connection",
			param("WORD", "Mask, 0x00000000-0xffffffff (default 0xffffffff)").set(set(func(s *CTSyncConfig, v string) error {
				m, err := strconv.ParseUint(v, 0, 32)
				if err != nil {
					return fmt.Errorf("bad mark mask %q", v)
				}
				x := uint32(m)
				s.MarkMask = &x
				if x == 0xffffffff {
					s.MarkMask = nil
				}
				return nil
			}))),
		kw("ignore", "Do not synchronise the connections of a prefix",
			param("A.B.C.D/M", "IPv4 prefix").set(set(ctsIgnore)).many().key(4),
			param("X:X::X/M", "IPv6 prefix").set(set(ctsIgnore)).many().key(4)),
	)
	g[modeGlobal].children = append(g[modeGlobal].children,
		kw("redundancy", "High availability: conntrack and configuration synchronisation (extension)").enter(modeRedundancy).set(func(b *iosB, _ []string) error {
			b.redundancy()
			return nil
		}))
	g[modeRedundancy] = kw("", "", kw("conntrack", "Connection tracking", sync), cfgSyncGrammar()) // cfgSyncGrammar: ios_cfgsync.go

	delay := func(b *iosB, t []string) error {
		d := VRRPDelay{Interface: b.iface}
		for i := 2; i+1 < len(t); i += 2 {
			switch t[i] {
			case "minimum":
				d.Minimum = atoi(t[i+1])
			case "reload":
				d.Reload = atoi(t[i+1])
			}
		}
		h := b.redundancy()
		h.VRRPDelays = slices.DeleteFunc(h.VRRPDelays, func(x VRRPDelay) bool { return x.Interface == b.iface })
		h.VRRPDelays = append(h.VRRPDelays, d)
		return nil
	}
	reload := func() *cliNode {
		return kw("reload", "After the router starts",
			param("<0-3600>", "Seconds").set(delay))
	}
	for _, n := range g[modeIf].children {
		if n.word == "vrrp" {
			n.children = append(n.children,
				kw("delay", "Hold the interface's groups back before they take part",
					kw("minimum", "After the interface comes back from a fault",
						param("<0-3600>", "Seconds", reload()).set(delay)),
					reload()))
		}
	}
}

func ctsIgnore(s *CTSyncConfig, v string) error {
	p, err := netip.ParsePrefix(v)
	if err != nil {
		return fmt.Errorf("bad prefix %q", v)
	}
	if v = p.Masked().String(); !slices.Contains(s.Ignore, v) {
		s.Ignore = append(s.Ignore, v)
	}
	return nil
}

// renderRedundancy writes the redundancy block.
func renderRedundancy(c *Config, w func(depth int, f string, a ...any), sep func()) {
	if c.Redundancy == nil || c.Redundancy.ConntrackSync == nil && c.Redundancy.ConfigSync == nil {
		return
	}
	w(0, "redundancy")
	if cs := c.Redundancy.ConfigSync; cs != nil {
		renderCfgSync(cs, w) // ios_cfgsync.go
	}
	s := c.Redundancy.ConntrackSync
	if s == nil {
		sep()
		return
	}
	line := "conntrack sync interface " + s.Interface
	if s.Peer != "" {
		line += " peer " + s.Peer
	}
	w(1, "%s", line)
	if s.Group != "" {
		w(1, "conntrack sync group %s", s.Group)
	}
	if s.Key != "" {
		w(1, "conntrack sync key %s", s.Key)
	}
	if s.Port != 0 {
		w(1, "conntrack sync port %d", s.Port)
	}
	if s.ResyncInterval != 0 {
		w(1, "conntrack sync resync-interval %d", s.ResyncInterval)
	}
	if s.PurgeTimeout != 0 {
		w(1, "conntrack sync purge-timeout %d", s.PurgeTimeout)
	}
	if s.MarkMask != nil {
		w(1, "conntrack sync mark-mask 0x%08x", *s.MarkMask)
	}
	for _, p := range s.Ignore {
		w(1, "conntrack sync ignore %s", p)
	}
	sep()
}

// renderVRRPDelays writes "vrrp delay" into the interface blocks.
func renderVRRPDelays(c *Config, add func(iface, line string)) {
	if c.Redundancy == nil {
		return
	}
	ds := slices.Clone(c.Redundancy.VRRPDelays)
	slices.SortFunc(ds, func(a, b VRRPDelay) int { return strings.Compare(a.Interface, b.Interface) })
	for _, d := range ds {
		line := "vrrp delay"
		if d.Minimum != 0 {
			line += fmt.Sprintf(" minimum %d", d.Minimum)
		}
		if d.Reload != 0 || d.Minimum == 0 {
			line += fmt.Sprintf(" reload %d", d.Reload)
		}
		add(d.Interface, line)
	}
}
