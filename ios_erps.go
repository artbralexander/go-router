package main

// IOS XE grammar, show and exec commands of Ethernet ring protection (erps.go):
//
//	ethernet ring g8032 profile NAME
//	 timer guard MILLISECONDS | hold-off SECONDS | wtr MINUTES
//	 non-revertive
//	ethernet ring g8032 RING
//	 open-ring
//	 exclusion-list vlan-ids LIST
//	 port0 interface IF
//	  monitor track N                                          (extension)
//	 port1 interface IF | none
//	 tcn-propagation
//	 instance N
//	  description TEXT
//	  profile NAME
//	  rpl port0|port1 owner|neighbor
//	  inclusion-list vlan-ids LIST
//	  aps-channel
//	   level N
//	   vlan N                                                  (extension)

import (
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

const (
	modeERPSProfile = "config-erp-profile"
	modeERPSRing    = "config-erp-ring"
	modeERPSPort    = "config-erp-ring-port"
	modeERPSInst    = "config-erp-inst"
	modeERPSAPS     = "config-erp-aps"
)

func init() {
	for _, m := range []string{modeERPSProfile, modeERPSRing, modeERPSPort, modeERPSInst, modeERPSAPS} {
		modePrompt[m] = m
	}
}

func (b *iosB) erps() *ERPSConfig {
	if b.c.ERPS == nil {
		b.c.ERPS = &ERPSConfig{}
	}
	return b.c.ERPS
}

func erpsGrammar(g map[string]*cliNode) *cliNode {
	type apply = func(b *iosB, t []string) error
	prof := func(f func(p *ERPSProfile, t []string)) apply {
		return func(b *iosB, t []string) error {
			p := b.erps().profile(b.oam.ring)
			if p == nil {
				return fmt.Errorf("outside a profile")
			}
			f(p, t)
			return nil
		}
	}
	ring := func(f func(b *iosB, r *ERPSRing, t []string) error) apply {
		return func(b *iosB, t []string) error {
			r := b.erps().ring(b.oam.ring)
			if r == nil {
				return fmt.Errorf("outside a ring")
			}
			return f(b, r, t)
		}
	}
	inst := func(f func(i *ERPSInstance, t []string) error) apply {
		return ring(func(b *iosB, r *ERPSRing, t []string) error {
			i := r.instance(b.oam.instance)
			if i == nil {
				return fmt.Errorf("outside an instance")
			}
			return f(i, t)
		})
	}
	list := func(set func(b *iosB, r *ERPSRing, v string) error) apply {
		return ring(func(b *iosB, r *ERPSRing, t []string) error {
			v, err := canonVLANList(t[2])
			if err != nil {
				return err
			}
			return set(b, r, v)
		})
	}

	g[modeERPSProfile] = kw("", "",
		kw("timer", "Timers",
			kw("guard", "How long old messages are ignored after a failure has ended", param("<10-2000>", "Milliseconds (default 500)").set(prof(func(p *ERPSProfile, t []string) { p.Guard = atoi(t[2]) }))),
			kw("hold-off", "How long a failure must last", param("<0-10>", "Seconds (default 0)").set(prof(func(p *ERPSProfile, t []string) { p.HoldOff = 1000 * atoi(t[2]) }))),
			kw("wtr", "How long the ring waits after a failure before it goes back to normal", param("<1-12>", "Minutes (default 5)").set(prof(func(p *ERPSProfile, t []string) { p.WTR = atoi(t[2]) })))),
		kw("non-revertive", "Stay as it is after a failure, until the operator clears it").set(prof(func(p *ERPSProfile, _ []string) { p.NonRevertive = true })),
	)

	port := func(n int) *cliNode {
		name := fmt.Sprint("port", n)
		at := func(p ERPSPort) apply {
			return ring(func(b *iosB, r *ERPSRing, t []string) error {
				q := p
				if len(t) > 2 {
					q.Interface = t[2]
				}
				if old := r.port(n); old.Interface == q.Interface {
					q.Track = old.Track
				}
				*r.port(n) = q
				b.oam.port = n
				return nil
			})
		}
		out := kw(name, []string{"The one direction of the ring", "The other direction of the ring"}[n],
			kw("interface", "A trunk port", interfaceParam("Interface name").enter(modeERPSPort).set(at(ERPSPort{})).key(1)))
		if n == 1 {
			out.with(kw("none", "The open ring ends here").set(at(ERPSPort{None: true})).key(1))
		}
		return out
	}
	g[modeERPSPort] = kw("", "", kw("monitor", "What else tells that the port has failed", kw("track", "A track object that is down",
		param("<1-1000>", "Track object").set(ring(func(b *iosB, r *ERPSRing, t []string) error {
			r.port(b.oam.port).Track = atoi(t[2])
			return nil
		})))))
	g[modeERPSRing] = kw("", "",
		kw("open-ring", "A sub-ring, which other rings close, without a virtual channel").set(ring(func(_ *iosB, r *ERPSRing, _ []string) error { r.Open = true; return nil })),
		kw("exclusion-list", "VLANs without protection: they pass always, and must have no loop", kw("vlan-ids", "List",
			param("LIST", "VLAN IDs, such as 10,20-30").set(list(func(_ *iosB, r *ERPSRing, v string) error { r.Exclusion = v; return nil })))),
		port(0), port(1),
		kw("tcn-propagation", "Tell the rings this open ring hangs on when it changes").set(ring(func(_ *iosB, r *ERPSRing, _ []string) error { r.TCN = true; return nil })),
		kw("instance", "The VLANs that are blocked together", param("<1-64>", "Number").enter(modeERPSInst).set(ring(func(b *iosB, r *ERPSRing, t []string) error {
			if b.oam.instance = atoi(t[1]); r.instance(b.oam.instance) == nil {
				r.Instances = append(r.Instances, ERPSInstance{ID: b.oam.instance})
			}
			return nil
		})).many()),
	)
	role := func(p string) *cliNode {
		set := func(i *ERPSInstance, t []string) error { i.RPLPort, i.RPLRole = t[1], t[2]; return nil }
		return kw(p, "Is this port",
			kw("owner", "This node blocks the link, and opens it when the ring fails").set(inst(set)).key(1),
			kw("neighbor", "This node is at the other end of the link").set(inst(set)).key(1))
	}
	g[modeERPSInst] = kw("", "",
		kw("description", "A text", param("LINE", "Text").set(inst(func(i *ERPSInstance, t []string) error { i.Description = strings.Join(t[1:], " "); return nil }))),
		kw("profile", "Timers", param("WORD", "Profile name").set(inst(func(i *ERPSInstance, t []string) error { i.Profile = t[1]; return nil }))),
		kw("rpl", "The ring protection link, which is blocked while the ring is whole", role("port0"), role("port1")),
		kw("inclusion-list", "The VLANs that are protected", kw("vlan-ids", "List", param("LIST", "VLAN IDs, such as 10,20-30").set(list(func(b *iosB, r *ERPSRing, v string) error {
			i := r.instance(b.oam.instance)
			if i == nil {
				return fmt.Errorf("outside an instance")
			}
			i.VLANs = v
			return nil
		})))),
		kw("aps-channel", "The messages of the ring").enter(modeERPSAPS).set(inst(func(*ERPSInstance, []string) error { return nil })),
	)
	g[modeERPSAPS] = kw("", "",
		kw("level", "Maintenance level, the same on every node", param("<0-7>", "Level (default 7)").set(inst(func(i *ERPSInstance, t []string) error { n := atoi(t[1]); i.APSLevel = &n; return nil }))),
		kw("vlan", "The VLAN of the messages, which nothing else uses", param("<1-4094>", "VLAN ID").set(inst(func(i *ERPSInstance, t []string) error { i.APSVLAN = atoi(t[1]); return nil }))),
	)

	return kw("ring", "Ring protection", kw("g8032", "ITU-T G.8032 version 2",
		kw("profile", "Timers for instances", param("WORD", "Name").enter(modeERPSProfile).set(func(b *iosB, t []string) error {
			if b.oam.ring = t[4]; b.erps().profile(t[4]) == nil {
				b.erps().Profiles = append(b.erps().Profiles, ERPSProfile{Name: t[4]})
			}
			return nil
		}).many()),
		param("WORD", "Name of a ring").enter(modeERPSRing).set(func(b *iosB, t []string) error {
			if b.oam.ring = t[3]; b.erps().ring(t[3]) == nil {
				b.erps().Rings = append(b.erps().Rings, ERPSRing{Name: t[3]})
			}
			return nil
		}).many()))
}

func renderERPS(w func(depth int, f string, a ...any), sep func(), c *ERPSConfig) {
	if c == nil {
		return
	}
	for _, p := range c.Profiles {
		w(0, "ethernet ring g8032 profile %s", p.Name)
		if p.Guard != 0 {
			w(1, "timer guard %d", p.Guard)
		}
		if p.HoldOff != 0 {
			w(1, "timer hold-off %d", p.HoldOff/1000)
		}
		if p.WTR != 0 {
			w(1, "timer wtr %d", p.WTR)
		}
		if p.NonRevertive {
			w(1, "non-revertive")
		}
		sep()
	}
	for i := range c.Rings {
		r := &c.Rings[i]
		w(0, "ethernet ring g8032 %s", r.Name)
		if r.Open {
			w(1, "open-ring")
		}
		if r.Exclusion != "" {
			w(1, "exclusion-list vlan-ids %s", r.Exclusion)
		}
		for n := range 2 {
			p := r.port(n)
			if p.None {
				w(1, "port%d none", n)
			}
			if p.Interface != "" {
				w(1, "port%d interface %s", n, p.Interface)
				if p.Track != 0 {
					w(2, "monitor track %d", p.Track)
				}
			}
		}
		if r.TCN {
			w(1, "tcn-propagation")
		}
		for _, x := range r.Instances {
			w(1, "instance %d", x.ID)
			if x.Description != "" {
				w(2, "description %s", x.Description)
			}
			if x.Profile != "" {
				w(2, "profile %s", x.Profile)
			}
			if x.RPLPort != "" {
				w(2, "rpl %s %s", x.RPLPort, x.RPLRole)
			}
			if x.VLANs != "" {
				w(2, "inclusion-list vlan-ids %s", x.VLANs)
			}
			if x.APSLevel != nil || x.APSVLAN != 0 {
				w(2, "aps-channel")
				if x.APSLevel != nil {
					w(3, "level %d", *x.APSLevel)
				}
				if x.APSVLAN != 0 {
					w(3, "vlan %d", x.APSVLAN)
				}
			}
		}
		sep()
	}
}

// ---------------------------------------------------------------- exec and show

func (c *cliCtx) erpsPost(q erpsReq) error {
	b, err := json.Marshal(q)
	if err != nil {
		return err
	}
	var ans string
	return c.postJSON("/api/ethernet-ring/command", string(b), &ans)
}

func erpsExecNode() *cliNode {
	at := func(action string, ports bool) *cliNode {
		do := func(port string) func(c *cliCtx, a []string) error {
			return func(c *cliCtx, a []string) error {
				return c.erpsPost(erpsReq{Ring: a[0], Instance: atoi(a[1]), Action: action, Port: port})
			}
		}
		id := param("<1-64>", "Instance")
		if ports {
			id.with(kw("port0", "Block port0").do(do("port0")), kw("port1", "Block port1").do(do("port1")))
		} else {
			id.do(do(""))
		}
		return param("WORD", "Ring name", kw("instance", "Instance of the ring", id))
	}
	return kw("ring", "Ring protection", kw("g8032", "ITU-T G.8032",
		kw("force-switch", "Block a port of this node instead of the ring protection link, whatever happens", at("force-switch", true)),
		kw("manual-switch", "The same, until something fails", at("manual-switch", true)),
		kw("clear", "End a switch of this node, or go back to normal without waiting", at("clear", false))))
}

func erpsClearNode() *cliNode {
	do := func(c *cliCtx, a []string) error {
		q := erpsReq{Action: "clear-statistics"}
		if len(a) > 0 {
			q.Ring = a[0]
		}
		if len(a) > 1 {
			q.Instance = atoi(a[1])
		}
		return c.erpsPost(q)
	}
	return kw("ring", "Ring protection", kw("g8032", "ITU-T G.8032", kw("statistics", "Counters",
		param("WORD", "Ring name", kw("instance", "One instance", param("<1-64>", "Instance").do(do))).do(do)).do(do)))
}

func erpsShowNode() *cliNode {
	show := func(f func(c *cliCtx, r *ERPSRingStatus, i *ERPSInstanceStatus), head func(c *cliCtx)) func(c *cliCtx, a []string) error {
		return func(c *cliCtx, a []string) error {
			var st ERPSStatus
			if err := c.get("/api/ethernet-ring", &st); err != nil {
				return err
			}
			if st.Note != "" {
				fmt.Fprintf(c.out, "%% Ring protection does not run, and the ring ports carry no traffic: %s\n", st.Note)
			}
			n := 0
			for k := range st.Rings {
				r := &st.Rings[k]
				if len(a) > 0 && a[0] != r.Name {
					continue
				}
				if r.Note != "" {
					fmt.Fprintf(c.out, "%% Ring %s does not run, and its ports carry no traffic: %s\n", r.Name, r.Note)
				}
				if len(r.Instances) == 0 {
					n++
					fmt.Fprintf(c.out, "%% Ring %s has no instance: only excluded VLANs pass\n", r.Name)
				}
				for j := range r.Instances {
					if i := &r.Instances[j]; len(a) < 2 || atoi(a[1]) == i.ID {
						if n++; n == 1 && head != nil {
							head(c)
						}
						f(c, r, i)
					}
				}
			}
			if n == 0 {
				fmt.Fprintln(c.out, "% No such ring (configure: ethernet ring g8032 NAME)")
			}
			return nil
		}
	}
	node := func(name, help string, f func(c *cliCtx, a []string) error) *cliNode {
		return kw(name, help, param("WORD", "Ring name", kw("instance", "One instance", param("<1-64>", "Instance").do(f))).do(f)).do(f)
	}
	return kw("ring", "Ring protection", kw("g8032", "ITU-T G.8032",
		node("brief", "One line per instance", show((*cliCtx).erpsBrief, func(c *cliCtx) {
			fmt.Fprint(c.out, "R: Interface is the RPL-link\nF: Interface is faulty\nB: Interface is blocked\nFS: Local forced switch\nMS: Local manual switch\n\n")
			fmt.Fprintf(c.out, "%-32s %-4s %-9s %-14s %-8s %s\n%s\n", "RingName", "Inst", "NodeType", "NodeState", "Port0", "Port1", strings.Repeat("-", 78))
		})),
		node("status", "Everything about an instance", show((*cliCtx).erpsShow, nil)),
		node("statistics", "Counters", show((*cliCtx).erpsStatistics, nil)),
		kw("profile", "Timers", param("WORD", "Profile name").do(erpsShowProfile)).do(erpsShowProfile)))
}

func erpsShowProfile(c *cliCtx, a []string) error {
	var cfg struct {
		ERPS *ERPSConfig `json:"ethernet_ring"`
	}
	if err := c.get("/api/config", &cfg); err != nil {
		return err
	}
	if cfg.ERPS != nil {
		for _, p := range cfg.ERPS.Profiles {
			if len(a) > 0 && a[0] != p.Name {
				continue
			}
			mode := "Revertive mode"
			if p.NonRevertive {
				mode = "Non-revertive mode"
			}
			fmt.Fprintf(c.out, "Ethernet ring profile name: %s\n  WTR interval: %d minutes\n  Guard interval: %d milliseconds\n  Hold-off interval: %d seconds\n  %s\n",
				p.Name, orInt(p.WTR, 5), orInt(p.Guard, 500), p.HoldOff/1000, mode)
		}
	}
	return nil
}

func erpsRole(s string) string {
	return map[string]string{"owner": "Owner", "neighbor": "Neighbor"}[s]
}

func (c *cliCtx) erpsBrief(r *ERPSRingStatus, i *ERPSInstanceStatus) {
	flags := []string{"-", "-"}
	for _, p := range i.Ports {
		var f []string
		for _, x := range []struct {
			on bool
			l  string
		}{{p.RPL, "R"}, {p.Failed, "F"}, {p.Blocked, "B"}, {p.Blocked && i.Command == "force-switch", "FS"}, {p.Blocked && i.Command == "manual-switch", "MS"}} {
			if x.on {
				f = append(f, x.l)
			}
		}
		flags[b2i(p.Port == "port1")] = strings.Join(f, ",")
	}
	role := erpsRole(i.Role)
	if role == "" {
		role = "Normal"
	}
	fmt.Fprintf(c.out, "%-32s %-4d %-9s %-14s %-8s %s\n", r.Name, i.ID, role, i.State, flags[0], flags[1])
}

func (c *cliCtx) erpsShow(r *ERPSRingStatus, i *ERPSInstanceStatus) {
	role := map[string]string{"owner": "RPL Owner", "neighbor": "RPL Neighbor"}[i.Role]
	if role == "" {
		role = "Interior"
	}
	open := ""
	if r.Open {
		open = " (open ring)"
	}
	fmt.Fprintf(c.out, "Ethernet ring %s%s instance %d is %s node in %s state\n", r.Name, open, i.ID, role, i.State)
	if i.Note != "" {
		fmt.Fprintf(c.out, "  %% %s\n", i.Note)
	}
	if i.Description != "" {
		fmt.Fprintf(c.out, "  Description: %s\n", i.Description)
	}
	if i.NodeID != "" {
		fmt.Fprintf(c.out, "  Node ID: %s, in this state since %s\n", ciscoMAC(i.NodeID), i.Since)
	}
	if i.Command != "" {
		fmt.Fprintf(c.out, "  Command of this node: %s\n", i.Command)
	}
	if i.OtherOwner != "" {
		fmt.Fprintf(c.out, "  %% Node %s owns the ring protection link too: configure one owner\n", ciscoMAC(i.OtherOwner))
	}
	for _, p := range i.Ports {
		watch := p.Interface
		if p.Track != 0 {
			watch += fmt.Sprintf(", track %d", p.Track)
		}
		var st []string
		if p.RPL {
			st = append(st, "RPL")
		}
		if p.Failed {
			st = append(st, "faulty")
		}
		st = append(st, map[bool]string{true: "blocked", false: "forwarding"}[p.Blocked])
		node := "none"
		if p.Node != "" {
			node = ciscoMAC(p.Node)
		}
		fmt.Fprintf(c.out, "  P%s: %s (Monitor: %s)\n\tStatus: %s\n\tRemote R-APS NodeId: %s, BPR: %d\n", p.Port[1:], p.Interface, watch, strings.Join(st, ", "), node, p.BPR)
		if p.Note != "" {
			fmt.Fprintf(c.out, "\t%% carries no traffic: %s\n", p.Note)
		}
	}
	fmt.Fprintf(c.out, "  APS Level: %d, VLAN: %d\n  Protected VLANs: %s\n", i.APSLevel, i.APSVLAN, i.VLANs)
	if r.Excluded != "" {
		fmt.Fprintf(c.out, "  VLANs without protection: %s\n", r.Excluded)
	}
	if r.Unprotected != "" {
		fmt.Fprintf(c.out, "  VLANs of the ports that do not pass (in no instance, not excluded): %s\n", r.Unprotected)
	}
	name := i.Profile
	if name == "" {
		name = "default"
	}
	left := func(ms int) string {
		if ms == 0 {
			return ""
		}
		return ", " + (time.Duration(ms) * time.Millisecond).Round(time.Second).String() + " left"
	}
	fmt.Fprintf(c.out, "  Profile: %s\n\tWTR interval: %d minutes%s\n\tGuard interval: %d milliseconds\n\tHold-off interval: %d seconds\n", name, i.WTR, left(i.WTRLeft), i.Guard, i.HoldOff/1000)
	if i.WTBLeft != 0 {
		fmt.Fprintf(c.out, "\tWTB timer%s\n", left(i.WTBLeft))
	}
	fmt.Fprintf(c.out, "\t%s\n\n", map[bool]string{true: "Revertive mode", false: "Non-revertive mode"}[i.Revertive])
}

func (c *cliCtx) erpsStatistics(r *ERPSRingStatus, i *ERPSInstanceStatus) {
	fmt.Fprintf(c.out, "Statistics for Ethernet ring %s instance %d\n  State changes: %d\n  Address table flushes: %d\n  R-APS sent: %d\n  R-APS ignored during the guard time: %d\n  R-APS malformed: %d\n",
		r.Name, i.ID, i.Changes, i.Flushes, i.Sent, i.Guarded, i.Malformed)
	for _, p := range i.Ports {
		fmt.Fprintf(c.out, "  P%s %s: %d R-APS received, %d frames dropped in all VLANs\n", p.Port[1:], p.Interface, p.Received, p.Dropped)
	}
	fmt.Fprintln(c.out)
}
