package main

import (
	"fmt"
	"net"
	"slices"
	"sort"
	"strconv"
	"strings"
)

const modeVLAN = "config-vlan"

func (b *iosB) l2() *L2Config {
	if b.c.L2 == nil {
		b.c.L2 = &L2Config{}
	}
	return b.c.L2
}

func (b *iosB) l2Port(name string) *L2Port {
	l := b.l2()
	if p := l.port(name); p != nil {
		return p
	}
	l.Ports = append(l.Ports, L2Port{Name: name})
	return &l.Ports[len(l.Ports)-1]
}

func (b *iosB) vlanDef(id int) *VLANConf {
	l := b.l2()
	for i := range l.VLANs {
		if l.VLANs[i].ID == id {
			return &l.VLANs[i]
		}
	}
	l.VLANs = append(l.VLANs, VLANConf{ID: id})
	return &l.VLANs[len(l.VLANs)-1]
}

func (b *iosB) bridgeDef(id int) *BridgeConf {
	l := b.l2()
	for i := range l.Bridges {
		if l.Bridges[i].ID == id {
			return &l.Bridges[i]
		}
	}
	l.Bridges = append(l.Bridges, BridgeConf{ID: id})
	return &l.Bridges[len(l.Bridges)-1]
}

func (b *iosB) channelDef(id int) *ChannelConf {
	l := b.l2()
	for i := range l.Channels {
		if l.Channels[i].ID == id {
			return &l.Channels[i]
		}
	}
	l.Channels = append(l.Channels, ChannelConf{ID: id})
	return &l.Channels[len(l.Channels)-1]
}

func (b *iosB) stp() *STPConf {
	l := b.l2()
	if l.STP == nil {
		l.STP = &STPConf{Mode: "rstp"}
	}
	return l.STP
}

// l2Global returns the layer 2 commands of global configuration mode.
func l2Global() []*cliNode {
	stpSet := func(f func(s *STPConf, v int)) func(b *iosB, t []string) error {
		return func(b *iosB, t []string) error { f(b.stp(), atoi(t[2])); return nil }
	}
	macStatic := func(b *iosB, t []string) error {
		hw, err := net.ParseMAC(t[3])
		if err != nil {
			return err
		}
		m := StaticMAC{MAC: hw.String(), Interface: t[len(t)-1]}
		if len(t) == 8 {
			m.VLAN = atoi(t[5])
		}
		l := b.l2()
		for i := range l.StaticMACs {
			if l.StaticMACs[i].MAC == m.MAC && l.StaticMACs[i].VLAN == m.VLAN {
				l.StaticMACs[i] = m
				return nil
			}
		}
		l.StaticMACs = append(l.StaticMACs, m)
		return nil
	}
	return []*cliNode{
		kw("vlan", "VLAN configuration",
			param("<1-4094>", "VLAN ID").enter(modeVLAN).set(func(b *iosB, t []string) error {
				b.vlan = atoi(t[1])
				b.vlanDef(b.vlan)
				return nil
			})),
		kw("spanning-tree", "Spanning tree configuration",
			kw("mode", "Spanning tree operating mode",
				kw("stp", "802.1D spanning tree (kernel)").set(func(b *iosB, _ []string) error { b.stp().Mode = "stp"; return nil }),
				kw("rstp", "802.1w rapid spanning tree").set(func(b *iosB, _ []string) error { b.stp().Mode = "rstp"; return nil }),
				kw("rapid-pvst", "Rapid spanning tree (same as rstp)").set(func(b *iosB, _ []string) error { b.stp().Mode = "rstp"; return nil })),
			kw("priority", "Bridge priority",
				param("<0-61440>", "Priority, a multiple of 4096").set(stpSet(func(s *STPConf, v int) { s.Priority = v }))),
			kw("forward-time", "Forward delay in seconds",
				param("<4-30>", "Seconds").set(stpSet(func(s *STPConf, v int) { s.ForwardTime = v }))),
			kw("hello-time", "Hello interval in seconds",
				param("<1-10>", "Seconds").set(stpSet(func(s *STPConf, v int) { s.HelloTime = v }))),
			kw("max-age", "Maximum age in seconds",
				param("<6-40>", "Seconds").set(stpSet(func(s *STPConf, v int) { s.MaxAge = v }))),
		),
		kw("mac", "MAC configuration commands",
			kw("address-table", "MAC forwarding table",
				kw("aging-time", "Aging time of dynamic entries",
					param("<0-1000000>", "Seconds").set(func(b *iosB, t []string) error { b.l2().MACAging = atoi(t[3]); return nil })),
				kw("static", "Static MAC address",
					param("H.H.H", "MAC address",
						kw("vlan", "VLAN", param("<1-4094>", "VLAN ID",
							kw("interface", "Output interface", interfaceParam("Interface name").set(macStatic).many())).many()),
						kw("interface", "Output interface", interfaceParam("Interface name").set(macStatic).many()))))),
		kw("bridge", "Bridging configuration",
			param("<1-9999>", "Bridge group number",
				kw("protocol", "Spanning tree protocol", kw("ieee", "IEEE 802.1D").set(func(b *iosB, t []string) error {
					b.bridgeDef(atoi(t[1])).STP = true
					return nil
				})),
				kw("priority", "Bridge priority", param("<0-65535>", "Priority").set(func(b *iosB, t []string) error {
					b.bridgeDef(atoi(t[1])).Priority = atoi(t[3])
					return nil
				})),
				kw("aging-time", "MAC aging time", param("<0-1000000>", "Seconds").set(func(b *iosB, t []string) error {
					b.bridgeDef(atoi(t[1])).Aging = atoi(t[3])
					return nil
				})),
			).set(func(b *iosB, t []string) error { b.bridgeDef(atoi(t[1])); return nil }).many()),
		kw("port-channel", "EtherChannel configuration",
			kw("load-balance", "Load balancing method",
				kw("src-mac", "Source MAC").set(lb("src-mac")),
				kw("dst-mac", "Destination MAC").set(lb("dst-mac")),
				kw("src-dst-mac", "Source and destination MAC").set(lb("src-dst-mac")),
				kw("src-dst-ip", "Source and destination IP").set(lb("src-dst-ip")),
				kw("src-dst-port", "Source and destination IP and port").set(lb("src-dst-port"))),
			param("<1-9999>", "Port-channel number",
				kw("lacp", "LACP settings",
					kw("rate", "LACP packet rate",
						kw("fast", "Every second").set(lacpRate("fast")),
						kw("slow", "Every 30 seconds").set(lacpRate("slow")))),
				kw("mode", "Bonding mode of a static port-channel (members use channel-group mode on)", bondModeNodes()...),
				kw("min-links", "Fewest members that must be up for the port-channel to be up",
					param("<1-16>", "Members").set(chSet(func(ch *ChannelConf, t []string) { ch.MinLinks = atoi(t[3]) }))),
				kw("link-monitor", "How member link failures are detected",
					kw("mii", "Poll the member's link state (the default, every 100 ms)",
						param("<10-10000>", "Milliseconds").set(chSet(func(ch *ChannelConf, t []string) { ch.MIIMon = atoi(t[4]) })).key(3)),
					kw("arp", "Send ARP probes to the arp-target addresses (static port-channels)",
						param("<100-10000>", "Milliseconds").set(chSet(func(ch *ChannelConf, t []string) { ch.ARPInterval = atoi(t[4]) })).key(3))),
				kw("arp-target", "Address the ARP link monitor probes",
					param("A.B.C.D", "IPv4 address").set(chSet(func(ch *ChannelConf, t []string) {
						if !slices.Contains(ch.ARPTargets, t[3]) {
							ch.ARPTargets = append(ch.ARPTargets, t[3])
						}
					})).many()),
				kw("primary", "Member that carries the traffic while it is up (active-backup, balance-tlb, balance-alb)",
					interfaceParam("Member interface").set(chSet(func(ch *ChannelConf, t []string) { ch.Primary = t[3] }))),
			).set(func(b *iosB, t []string) error { b.channelDef(atoi(t[1])); return nil })),
		kw("lacp", "Global LACP configuration",
			kw("system-priority", "LACP system priority",
				param("<1-65535>", "Priority (default 32768)").set(func(b *iosB, t []string) error {
					b.l2().LACPSystemPriority = atoi(t[2])
					return nil
				}))),
		kw("lldp", "Global LLDP configuration",
			kw("run", "Enable LLDP globally").set(func(b *iosB, _ []string) error {
				if b.l2().LLDP == nil {
					b.l2().LLDP = &LLDPConfig{}
				}
				return nil
			}),
			kw("timer", "LLDP transmit interval",
				param("<5-3600>", "Seconds").set(func(b *iosB, t []string) error { b.lldp().Interval = atoi(t[2]); return nil })),
			kw("holdtime", "LLDP hold time",
				param("<0-65535>", "Seconds").set(func(b *iosB, t []string) error { b.lldp().Holdtime = atoi(t[2]); return nil })),
		),
	}
}

func lb(m string) func(b *iosB, t []string) error {
	return func(b *iosB, _ []string) error { b.l2().LoadBalance = m; return nil }
}

// chSet applies a "port-channel N ..." setting.
func chSet(f func(ch *ChannelConf, t []string)) func(b *iosB, t []string) error {
	return func(b *iosB, t []string) error { f(b.channelDef(atoi(t[1])), t); return nil }
}

func bondModeNodes() []*cliNode {
	help := map[string]string{
		"active-backup": "One member carries the traffic, the others stand by",
		"balance-xor":   "Members chosen by the load-balance hash (the default for mode on)",
		"broadcast":     "Every frame on every member",
		"balance-rr":    "Round robin over the members",
		"balance-tlb":   "Adaptive transmit load balancing",
		"balance-alb":   "Adaptive transmit and receive load balancing",
	}
	var out []*cliNode
	for _, m := range bondModes {
		out = append(out, kw(m, help[m]).set(chSet(func(ch *ChannelConf, _ []string) { ch.Mode = m })).key(3))
	}
	return out
}

func lacpRate(r string) func(b *iosB, t []string) error {
	return func(b *iosB, t []string) error { b.channelDef(atoi(t[1])).LACPRate = r; return nil }
}

func (b *iosB) lldp() *LLDPConfig {
	l := b.l2()
	if l.LLDP == nil {
		l.LLDP = &LLDPConfig{}
	}
	return l.LLDP
}

// l2Interface returns the layer 2 commands of interface configuration mode.
func l2Interface() []*cliNode {
	port := func(f func(p *L2Port, t []string)) func(b *iosB, t []string) error {
		return func(b *iosB, t []string) error { f(b.l2Port(b.iface), t); return nil }
	}
	allowed := func(b *iosB, t []string) error {
		list, err := canonVLANList(t[len(t)-1])
		if err != nil {
			return err
		}
		p := b.l2Port(b.iface)
		if p.Mode == "" {
			p.Mode, p.Switchport = "trunk", false
		}
		p.Allowed = list
		return nil
	}
	// interfaces area: add, remove, except and none edit the current list
	allowedEdit := func(b *iosB, t []string) error {
		arg := ""
		if t[len(t)-1] != "none" {
			arg = t[len(t)-1]
		}
		p := b.l2Port(b.iface)
		list, err := vlanListEdit(p.Allowed, t[4], arg)
		if err != nil {
			return err
		}
		if p.Mode == "" {
			p.Mode, p.Switchport = "trunk", false
		}
		p.Allowed = list
		return nil
	}
	return []*cliNode{
		kw("switchport", "Set switching mode characteristics",
			kw("mode", "Set trunking mode of the interface",
				kw("access", "Set trunking mode to ACCESS unconditionally").set(port(func(p *L2Port, _ []string) { p.Mode, p.Switchport = "access", false })),
				kw("trunk", "Set trunking mode to TRUNK unconditionally").set(port(func(p *L2Port, _ []string) { p.Mode, p.Switchport = "trunk", false }))),
			kw("access", "Set access mode characteristics of the interface",
				kw("vlan", "Set VLAN when interface is in access mode",
					param("<1-4094>", "VLAN ID of the VLAN when this port is in access mode").set(port(func(p *L2Port, t []string) {
						if p.Mode == "" {
							p.Mode, p.Switchport = "access", false
						}
						p.AccessVLAN = atoi(t[3])
					})))),
			kw("trunk", "Set trunking characteristics of the interface",
				kw("allowed", "Set allowed VLAN characteristics when interface is in trunking mode",
					kw("vlan", "Set allowed VLANs when interface is in trunking mode",
						param("WORD", "VLAN IDs, e.g. 10,20,30-40, or all").set(allowed),
						kw("add", "Add VLANs to the current list",
							param("WORD", "VLAN IDs, e.g. 10,20,30-40").set(allowedEdit)),
						kw("remove", "Remove VLANs from the current list",
							param("WORD", "VLAN IDs, e.g. 10,20,30-40").set(allowedEdit)),
						kw("except", "All VLANs except the following",
							param("WORD", "VLAN IDs, e.g. 10,20,30-40").set(allowedEdit)),
						kw("none", "No VLANs").set(allowedEdit))),
				kw("native", "Set trunking native characteristics when interface is in trunking mode",
					kw("vlan", "Set native VLAN when interface is in trunking mode",
						param("<1-4094>", "Native VLAN ID").set(port(func(p *L2Port, t []string) {
							if p.Mode == "" {
								p.Mode, p.Switchport = "trunk", false
							}
							p.NativeVLAN = atoi(t[4])
						}))))),
			voiceNode(), // voice.go
			kw("protected", "Configure an interface to be a protected port").set(port(func(p *L2Port, _ []string) { p.Protected = true })),
		).set(port(func(p *L2Port, _ []string) {
			if p.Mode == "" {
				p.Switchport = true
			}
		})),
		kw("bridge-group", "Transparent bridging interface parameters",
			param("<1-9999>", "Assign an interface to a bridge group").set(port(func(p *L2Port, t []string) { p.BridgeGroup = atoi(t[1]) }))),
		kw("channel-group", "Etherchannel/port bundling configuration",
			param("<1-9999>", "Channel group number",
				kw("mode", "Etherchannel Mode of the interface",
					kw("active", "Enable LACP unconditionally").set(chMode("active")),
					kw("passive", "Enable LACP only if a LACP device is present").set(chMode("passive")),
					kw("on", "Enable Etherchannel only (static)").set(chMode("on"))))),
		kw("port-channel", "Port-channel interface subcommands",
			kw("min-links", "Fewest members that must be up for the port-channel to be up",
				param("<1-16>", "Members").set(func(b *iosB, t []string) error {
					m := poIfRE.FindStringSubmatch(b.iface)
					if m == nil {
						return fmt.Errorf("port-channel min-links belongs on a port-channel interface (po1, po2, ...)")
					}
					id, _ := strconv.Atoi(m[1])
					b.channelDef(id).MinLinks = atoi(t[2])
					return nil
				}))),
		kw("lacp", "LACP interface subcommands",
			kw("rate", "Set LACP packet rate",
				kw("fast", "LACP packets every second").set(ifLacpRate("fast")),
				kw("slow", "LACP packets every 30 seconds").set(ifLacpRate("slow")))),
		kw("spanning-tree", "Spanning Tree Subsystem",
			kw("portfast", "Enable an interface to move directly to forwarding on link up").set(port(func(p *L2Port, _ []string) { p.PortFast = true })),
			kw("bpduguard", "Don't accept BPDUs on this interface",
				kw("enable", "Enable BPDU guard").set(port(func(p *L2Port, _ []string) { p.BPDUGuard = true }))),
			kw("guard", "Change an interface's spanning tree guard mode",
				kw("root", "Disable root-port role (root guard)").set(port(func(p *L2Port, _ []string) { p.RootGuard = true }))),
			kw("cost", "Change an interface's spanning tree port path cost",
				param("<1-200000000>", "Path cost").set(port(func(p *L2Port, t []string) { p.STPCost = atoi(t[2]) }))),
			kw("port-priority", "Change an interface's spanning tree port priority",
				param("<0-240>", "Priority in steps of 16").set(port(func(p *L2Port, t []string) { p.STPPriority = atoi(t[2]) }))),
		),
		evpnInterfaceNode(), // EVPN multihoming (evpn_mh_config.go)
		kw("lldp", "LLDP interface subcommands",
			kw("transmit", "Enable LLDP transmit on this interface").negatable().set(port(func(p *L2Port, t []string) { p.NoLLDPTx = t[0] == "no" })),
			kw("receive", "Enable LLDP receive on this interface").negatable().set(port(func(p *L2Port, t []string) { p.NoLLDPRx = t[0] == "no" }))),
	}
}

func chMode(m string) func(b *iosB, t []string) error {
	return func(b *iosB, t []string) error {
		p := b.l2Port(b.iface)
		p.ChannelGroup, p.ChannelMode = atoi(t[1]), m
		b.channelDef(p.ChannelGroup)
		return nil
	}
}

// ifLacpRate applies "lacp rate" on a port-channel interface (poN).
func ifLacpRate(r string) func(b *iosB, t []string) error {
	return func(b *iosB, _ []string) error {
		m := poIfRE.FindStringSubmatch(b.iface)
		if m == nil {
			return fmt.Errorf("lacp rate belongs on a port-channel interface (po1, po2, ...)")
		}
		id, _ := strconv.Atoi(m[1])
		b.channelDef(id).LACPRate = r
		return nil
	}
}

// l2VLANMode returns the grammar of "vlan N" mode.
func l2VLANMode() *cliNode {
	return kw("", "",
		kw("name", "Ascertain the VLAN name",
			param("WORD", "The ascii name for the VLAN").set(func(b *iosB, t []string) error {
				b.vlanDef(b.vlan).Name = t[1]
				return nil
			})),
	)
}

// ---------------------------------------------------------------- rendering

// renderL2Global writes the global layer 2 commands (VLANs, spanning tree, MAC table,
// bridges, port-channels, LLDP).
func renderL2Global(w func(int, string, ...any), sep func(), l *L2Config) {
	if l == nil {
		return
	}
	vlans := append([]VLANConf(nil), l.VLANs...)
	sort.Slice(vlans, func(i, j int) bool { return vlans[i].ID < vlans[j].ID })
	for _, v := range vlans {
		w(0, "vlan %d", v.ID)
		if v.Name != "" {
			w(1, "name %s", v.Name)
		}
		for _, x := range v.privateLines() { // pvlan.go
			w(1, "%s", x)
		}
		sep()
	}
	wrote := false
	if s := l.STP; s != nil {
		w(0, "spanning-tree mode %s", s.Mode)
		if s.Priority != 0 {
			w(0, "spanning-tree priority %d", s.Priority)
		}
		if s.ForwardTime != 0 {
			w(0, "spanning-tree forward-time %d", s.ForwardTime)
		}
		if s.HelloTime != 0 {
			w(0, "spanning-tree hello-time %d", s.HelloTime)
		}
		if s.MaxAge != 0 {
			w(0, "spanning-tree max-age %d", s.MaxAge)
		}
		wrote = true
	}
	if l.NoSnooping {
		w(0, "no ip igmp snooping")
		wrote = true
	}
	if l.SnoopingQuerier {
		w(0, "ip igmp snooping querier")
		wrote = true
	}
	if l.MACAging != 0 {
		w(0, "mac address-table aging-time %d", l.MACAging)
		wrote = true
	}
	for _, m := range l.StaticMACs {
		if m.VLAN != 0 {
			w(0, "mac address-table static %s vlan %d interface %s", m.MAC, m.VLAN, m.Interface)
		} else {
			w(0, "mac address-table static %s interface %s", m.MAC, m.Interface)
		}
		wrote = true
	}
	for _, br := range l.Bridges {
		if br.STP {
			w(0, "bridge %d protocol ieee", br.ID)
		}
		if br.Priority != 0 {
			w(0, "bridge %d priority %d", br.ID, br.Priority)
		}
		if br.Aging != 0 {
			w(0, "bridge %d aging-time %d", br.ID, br.Aging)
		}
		if !br.STP && br.Priority == 0 && br.Aging == 0 {
			w(0, "bridge %d", br.ID)
		}
		wrote = true
	}
	if l.LoadBalance != "" {
		w(0, "port-channel load-balance %s", l.LoadBalance)
		wrote = true
	}
	for _, ch := range l.Channels {
		if ch.LACPRate != "" {
			w(0, "port-channel %d lacp rate %s", ch.ID, ch.LACPRate)
		}
		if ch.Mode != "" {
			w(0, "port-channel %d mode %s", ch.ID, ch.Mode)
		}
		if ch.MinLinks != 0 {
			w(0, "port-channel %d min-links %d", ch.ID, ch.MinLinks)
		}
		if ch.MIIMon != 0 {
			w(0, "port-channel %d link-monitor mii %d", ch.ID, ch.MIIMon)
		}
		if ch.ARPInterval != 0 {
			w(0, "port-channel %d link-monitor arp %d", ch.ID, ch.ARPInterval)
		}
		for _, a := range ch.ARPTargets {
			w(0, "port-channel %d arp-target %s", ch.ID, a)
		}
		if ch.Primary != "" {
			w(0, "port-channel %d primary %s", ch.ID, ch.Primary)
		}
	}
	if l.LACPSystemPriority != 0 {
		w(0, "lacp system-priority %d", l.LACPSystemPriority)
		wrote = true
	}
	if lc := l.LLDP; lc != nil {
		w(0, "lldp run")
		if lc.Interval != 0 {
			w(0, "lldp timer %d", lc.Interval)
		}
		if lc.Holdtime != 0 {
			w(0, "lldp holdtime %d", lc.Holdtime)
		}
		wrote = true
	}
	if wrote {
		sep()
	}
}

// l2InterfaceLines returns the per-interface lines of one port.
func l2InterfaceLines(p L2Port) []string {
	var out []string
	switch {
	case p.Mode == "" && p.Switchport:
		out = append(out, "switchport")
	case p.pvlan():
		out = append(out, "switchport mode private-vlan "+strings.TrimPrefix(p.Mode, "pvlan-"))
	case p.Mode != "":
		out = append(out, "switchport mode "+p.Mode)
	}
	out = append(out, p.privateLines()...)
	if p.Mode == "access" && p.AccessVLAN != 0 {
		out = append(out, fmt.Sprintf("switchport access vlan %d", p.AccessVLAN))
	}
	if p.Mode == "trunk" {
		if p.Allowed != "" {
			out = append(out, "switchport trunk allowed vlan "+p.Allowed)
		}
		if p.NativeVLAN != 0 {
			out = append(out, fmt.Sprintf("switchport trunk native vlan %d", p.NativeVLAN))
		}
	}
	if p.VoiceVLAN != "" {
		out = append(out, "switchport voice vlan "+p.VoiceVLAN)
	}
	if p.Protected {
		out = append(out, "switchport protected")
	}
	if p.BridgeGroup != 0 {
		out = append(out, fmt.Sprintf("bridge-group %d", p.BridgeGroup))
	}
	if p.ChannelGroup != 0 {
		out = append(out, fmt.Sprintf("channel-group %d mode %s", p.ChannelGroup, p.ChannelMode))
	}
	if p.PortFast {
		out = append(out, "spanning-tree portfast")
	}
	if p.BPDUGuard {
		out = append(out, "spanning-tree bpduguard enable")
	}
	if p.RootGuard {
		out = append(out, "spanning-tree guard root")
	}
	if p.STPCost != 0 {
		out = append(out, fmt.Sprintf("spanning-tree cost %d", p.STPCost))
	}
	if p.STPPriority != 0 {
		out = append(out, fmt.Sprintf("spanning-tree port-priority %d", p.STPPriority))
	}
	if p.NoLLDPTx {
		out = append(out, "no lldp transmit")
	}
	if p.NoLLDPRx {
		out = append(out, "no lldp receive")
	}
	return append(out, evpnInterfaceLines(p)...)
}

var _ = strings.TrimSpace
