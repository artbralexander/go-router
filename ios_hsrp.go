package main

// IOS grammar and rendering of HSRP:
//
//	interface eth1
//	 standby version 2
//	 standby 1 ip 192.0.2.254
//	 standby 1 priority 150
//	 standby 1 preempt delay minimum 30
//	 standby 1 authentication md5 key-string S3cret
//	 standby 1 track 1 decrement 60
//
// Without a number the group is 0 ("standby ip" is "standby 0 ip").

import (
	"fmt"
	"net/netip"
	"slices"
)

func (b *iosB) hsrpGroup(id int) *HSRPGroup {
	for i := range b.c.HSRP {
		if g := &b.c.HSRP[i]; g.Interface == b.iface && g.ID == id {
			return g
		}
	}
	b.c.HSRP = append(b.c.HSRP, HSRPGroup{Interface: b.iface, ID: id})
	return &b.c.HSRP[len(b.c.HSRP)-1]
}

func (b *iosB) hsrpInterface() *HSRPInterface {
	for i := range b.c.HSRPInterfaces {
		if b.c.HSRPInterfaces[i].Interface == b.iface {
			return &b.c.HSRPInterfaces[i]
		}
	}
	b.c.HSRPInterfaces = append(b.c.HSRPInterfaces, HSRPInterface{Interface: b.iface})
	return &b.c.HSRPInterfaces[len(b.c.HSRPInterfaces)-1]
}

// tidyHSRP drops an interface entry that says nothing but the defaults.
func (b *iosB) tidyHSRP() {
	b.c.HSRPInterfaces = slices.DeleteFunc(b.c.HSRPInterfaces, func(i HSRPInterface) bool {
		return i.Version == 0 && !i.UseBIA && i.Delay == nil
	})
}

func (g *HSRPGroup) family(f string) error {
	if g.Family != "" && g.Family != f {
		return fmt.Errorf("standby %d has %s addresses: use another group number for the other family", g.ID, g.Family)
	}
	g.Family = f
	return nil
}

// hsrpTimer reads "[msec] N" at i and returns milliseconds and the next index.
func hsrpTimer(t []string, i int) (ms, next int) {
	if t[i] == "msec" {
		return atoi(t[i+1]), i + 2
	}
	return atoi(t[i]) * 1000, i + 1
}

// hsrpCommands are the settings of a group: num tells whether the line has the number.
func hsrpCommands(num bool) []*cliNode {
	// f gets the group and the tokens from the setting's name on
	set := func(f func(g *HSRPGroup, t []string) error) func(b *iosB, t []string) error {
		return func(b *iosB, t []string) error {
			if num {
				return f(b.hsrpGroup(atoi(t[1])), t[2:])
			}
			return f(b.hsrpGroup(0), t[1:])
		}
	}
	k := func(n int) int { // tokens of the setting that identify it, after "standby [N]"
		if num {
			return n + 2
		}
		return n + 1
	}
	secondary := func(v6 bool) func(g *HSRPGroup, t []string) error {
		return func(g *HSRPGroup, t []string) error {
			s, fam := t[1], "ipv4"
			if v6 {
				fam = "ipv6"
				p, err := netip.ParsePrefix(s)
				if err != nil {
					return fmt.Errorf("bad prefix %q", s)
				}
				s = p.Addr().String()
			}
			if err := g.family(fam); err != nil {
				return err
			}
			g.Secondary = appendUnique(g.Secondary, s)
			return nil
		}
	}
	delay := set(func(g *HSRPGroup, t []string) error {
		g.Preempt, g.DelayMin, g.DelayReload, g.DelaySync = true, 0, 0, 0
		for i := 2; i+1 < len(t); i += 2 {
			switch t[i] {
			case "minimum":
				g.DelayMin = atoi(t[i+1])
			case "reload":
				g.DelayReload = atoi(t[i+1])
			case "sync":
				g.DelaySync = atoi(t[i+1])
			}
		}
		return nil
	})
	sync := func() *cliNode {
		return kw("sync", "Wait until the connections of the other router are synchronised, at most this long",
			param("<0-3600>", "Seconds").set(delay).key(k(1)))
	}
	reload := func() *cliNode {
		return kw("reload", "Delay after the router has started",
			param("<0-3600>", "Seconds", sync()).set(delay).key(k(1)))
	}
	timers := set(func(g *HSRPGroup, t []string) error {
		hello, i := hsrpTimer(t, 1)
		hold, _ := hsrpTimer(t, i)
		g.HelloMS, g.HoldMS = hello, hold
		return nil
	})
	hold := func() []*cliNode {
		return []*cliNode{
			kw("msec", "Hold time in milliseconds", param("<50-3000>", "Milliseconds").set(timers).key(k(1))),
			param("<2-255>", "Hold time in seconds (default 10)").set(timers).key(k(1)),
		}
	}
	auth := func(f func(g *HSRPGroup, t []string)) func(b *iosB, t []string) error {
		return set(func(g *HSRPGroup, t []string) error {
			g.AuthText, g.AuthKey, g.AuthChain, g.AuthTimeout = "", "", "", 0
			f(g, t)
			if g.AuthText == hsrpDefaultText {
				g.AuthText = ""
			}
			return nil
		})
	}
	key := auth(func(g *HSRPGroup, t []string) {
		g.AuthKey = t[3]
		if len(t) == 6 {
			g.AuthTimeout = atoi(t[5])
		}
	})
	track := set(func(g *HSRPGroup, t []string) error {
		x := HSRPTrack{Track: atoi(t[1])}
		switch {
		case len(t) == 4:
			if x.Decrement = atoi(t[3]); x.Decrement == hsrpDefaultDecrement {
				x.Decrement = 0
			}
		case len(t) == 3:
			x.Shutdown = true
		}
		g.Tracks = slices.DeleteFunc(g.Tracks, func(y HSRPTrack) bool { return y.Track == x.Track })
		g.Tracks = append(g.Tracks, x)
		return nil
	})
	ip := func(g *HSRPGroup, t []string) error {
		if err := g.family("ipv4"); err != nil {
			return err
		}
		g.Address = ""
		if len(t) > 1 {
			g.Address = t[1]
		}
		return nil
	}
	ip6 := func(g *HSRPGroup, t []string) error {
		if err := g.family("ipv6"); err != nil {
			return err
		}
		g.Address = ""
		if t[1] != "autoconfig" {
			g.Address = t[1]
		}
		return nil
	}
	return []*cliNode{
		kw("ip", "Virtual IPv4 address (none: learned from the active router)",
			param("A.B.C.D", "Virtual IP address",
				kw("secondary", "A further virtual address").set(set(secondary(false))).many().key(k(2)),
			).set(set(ip)),
		).set(set(ip)),
		kw("ipv6", "Virtual IPv6 address (needs version 2)",
			kw("autoconfig", "Link-local address derived from the virtual MAC").set(set(ip6)).key(k(1)),
			param("X:X::X", "Link-local virtual address").set(set(ip6)).key(k(1)),
			param("X:X::X/M", "Global virtual address with its prefix length").set(set(secondary(true))).many().key(k(2))),
		kw("priority", "Priority of this router in the group",
			param("<0-255>", "Priority, higher wins (default 100)").set(set(func(g *HSRPGroup, t []string) error {
				p := atoi(t[1])
				g.Priority = &p
				if p == hsrpDefaultPriority {
					g.Priority = nil
				}
				return nil
			}))),
		kw("preempt", "Take over from an active router of lower priority (default: no)",
			kw("delay", "Wait before taking over",
				kw("minimum", "Delay after a router of lower priority is heard",
					param("<0-3600>", "Seconds", reload(), sync()).set(delay).key(k(1))),
				reload(), sync()),
		).set(delay).key(k(1)),
		kw("timers", "Hello and hold time",
			kw("msec", "Hello interval in milliseconds", param("<15-999>", "Milliseconds", hold()...)),
			param("<1-254>", "Hello interval in seconds (default 3)", hold()...)),
		kw("track", "Follow a track object",
			param("<1-1000>", "Track object number",
				kw("decrement", "Lower the priority while the object is down",
					param("<1-255>", "Decrement (default 10)").set(track).many().key(k(2))),
				kw("shutdown", "Shut the group down while the object is down").set(track).many().key(k(2)),
			).set(track).many().key(k(2))),
		kw("authentication", "Authentication of the messages",
			kw("text", "Plain text, visible on the wire",
				param("WORD", "At most 8 characters (default cisco)").set(auth(func(g *HSRPGroup, t []string) { g.AuthText = t[2] })).key(k(1))),
			kw("md5", "MD5 digest",
				kw("key-string", "With one key",
					param("WORD", "Key, at most 64 characters",
						kw("timeout", "Accept the previous key for a while after a change",
							param("<0-32767>", "Seconds").set(key).key(k(1))),
					).set(key).key(k(1))),
				kw("key-chain", "With the keys of a key chain",
					param("WORD", "Key chain name").set(auth(func(g *HSRPGroup, t []string) { g.AuthChain = t[3] })).key(k(1)))),
			param("WORD", "Plain text, at most 8 characters").set(auth(func(g *HSRPGroup, t []string) { g.AuthText = t[1] })).key(k(1))),
		kw("name", "Name of the group: other groups can follow it, and synchronisation refers to it",
			param("WORD", "Group name").set(set(func(g *HSRPGroup, t []string) error { g.Name = t[1]; return nil }))),
		kw("mac-address", "Virtual MAC address instead of the well-known one",
			param("H.H.H", "MAC address").set(set(func(g *HSRPGroup, t []string) error {
				m, err := parseMACAddr(t[1])
				g.MAC = m
				return err
			}))),
		kw("follow", "Have the state of another group, without messages of its own",
			param("WORD", "Name of the group to follow").set(set(func(g *HSRPGroup, t []string) error { g.Follow = t[1]; return nil }))),
	}
}

// hsrpGrammar adds "standby ..." to the interface mode.
func hsrpGrammar(g map[string]*cliNode) {
	delay := func(b *iosB, t []string) error {
		d := hsrpDefaultDelay
		for i := 2; i+1 < len(t); i += 2 {
			if t[i] == "minimum" {
				d.Minimum = atoi(t[i+1])
			} else {
				d.Reload = atoi(t[i+1])
			}
		}
		b.hsrpInterface().Delay = &d
		if d == hsrpDefaultDelay {
			b.hsrpInterface().Delay = nil
		}
		b.tidyHSRP()
		return nil
	}
	reload := func() *cliNode {
		return kw("reload", "After the router starts (default 5)", param("<0-10000>", "Seconds").set(delay).key(2))
	}
	bia := func(b *iosB, _ []string) error { b.hsrpInterface().UseBIA = true; return nil }
	nodes := []*cliNode{
		kw("version", "HSRP version of the interface's groups",
			param("<1-2>", "1 (default) or 2").set(func(b *iosB, t []string) error {
				b.hsrpInterface().Version = 0
				if t[2] == "2" {
					b.hsrpInterface().Version = 2
				}
				b.tidyHSRP()
				return nil
			})),
		kw("delay", "Hold the interface's groups back before they take part",
			kw("minimum", "After the interface comes back (default 1)",
				param("<0-10000>", "Seconds", reload()).set(delay).key(2)),
			reload()),
		kw("use-bia", "Answer with the interface's own MAC address instead of the virtual one",
			kw("scope", "Which groups", kw("interface", "Those of this interface (always the case)").set(bia).key(2)),
		).set(bia).key(2),
		param("<0-4095>", "Group number (above 255 with version 2)", hsrpCommands(true)...),
	}
	g[modeIf].children = append(g[modeIf].children,
		kw("standby", "Hot Standby Router Protocol (HSRP)", append(nodes, hsrpCommands(false)...)...))
}

// renderHSRPInterface writes the groups into the interface blocks.
func renderHSRPInterface(c *Config, add func(iface, line string)) {
	for _, i := range c.HSRPInterfaces {
		if d := i.Delay; d != nil {
			add(i.Interface, fmt.Sprintf("standby delay minimum %d reload %d", d.Minimum, d.Reload))
		}
		if i.UseBIA {
			add(i.Interface, "standby use-bia")
		}
		if i.Version == 2 {
			add(i.Interface, "standby version 2")
		}
	}
	for i := range c.HSRP {
		g := &c.HSRP[i]
		w := func(f string, a ...any) { add(g.Interface, fmt.Sprintf("standby %d ", g.ID)+fmt.Sprintf(f, a...)) }
		start := len(g.Secondary)
		switch g.Family {
		case "ipv4":
			if g.Address != "" {
				w("ip %s", g.Address)
			} else {
				w("ip")
			}
			for _, s := range g.Secondary {
				w("ip %s secondary", s)
			}
		case "ipv6":
			if g.Address != "" {
				w("ipv6 %s", g.Address)
			} else if start == 0 {
				w("ipv6 autoconfig")
			}
			for _, s := range g.Secondary {
				w("ipv6 %s/%d", s, hsrpPrefixLen(c, g.Interface, s))
			}
		}
		if g.HelloMS != 0 {
			t := func(ms int, msec bool) string {
				if msec {
					return fmt.Sprintf("msec %d", ms)
				}
				return fmt.Sprint(ms / 1000)
			}
			w("timers %s %s", t(g.HelloMS, g.HelloMS < 1000), t(g.HoldMS, g.HoldMS%1000 != 0 || g.HoldMS < 2000))
		}
		if g.Priority != nil && *g.Priority != hsrpDefaultPriority {
			w("priority %d", *g.Priority)
		}
		if g.Preempt {
			line := "preempt"
			if g.DelayMin != 0 || g.DelayReload != 0 || g.DelaySync != 0 {
				line += " delay"
			}
			for _, d := range []struct {
				word string
				v    int
			}{{"minimum", g.DelayMin}, {"reload", g.DelayReload}, {"sync", g.DelaySync}} {
				if d.v != 0 {
					line += fmt.Sprintf(" %s %d", d.word, d.v)
				}
			}
			w("%s", line)
		}
		switch {
		case g.AuthKey != "" && g.AuthTimeout != 0:
			w("authentication md5 key-string %s timeout %d", g.AuthKey, g.AuthTimeout)
		case g.AuthKey != "":
			w("authentication md5 key-string %s", g.AuthKey)
		case g.AuthChain != "":
			w("authentication md5 key-chain %s", g.AuthChain)
		case g.AuthText != "" && g.AuthText != hsrpDefaultText:
			w("authentication text %s", g.AuthText)
		}
		if g.Name != "" {
			w("name %s", g.Name)
		}
		if g.MAC != "" {
			w("mac-address %s", ciscoMAC(g.MAC))
		}
		if g.Follow != "" {
			w("follow %s", g.Follow)
		}
		for _, t := range g.Tracks {
			switch {
			case t.Shutdown:
				w("track %d shutdown", t.Track)
			case t.Decrement != 0 && t.Decrement != hsrpDefaultDecrement:
				w("track %d decrement %d", t.Track, t.Decrement)
			default:
				w("track %d", t.Track)
			}
		}
	}
}

// hsrpPrefixLen is the length shown with a global virtual IPv6 address: that of the
// interface's prefix it is in. The address is always used as a /128.
func hsrpPrefixLen(c *Config, iface, s string) int {
	a, err := netip.ParseAddr(s)
	for _, ic := range c.Interfaces {
		if ic.Name != iface || err != nil {
			continue
		}
		for _, x := range ic.Addresses {
			if p, err := netip.ParsePrefix(x); err == nil && p.Contains(a) {
				return p.Bits()
			}
		}
	}
	return 64
}
