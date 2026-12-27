package main

import (
	"fmt"
	"maps"
	"slices"
	"sort"
	"strconv"
	"strings"
)

// The layer 2 dataplane is driven with iproute2 (ip, bridge) and, for rapid spanning
// tree, mstpd's mstpctl. planL2 turns the configuration and the current kernel state
// into an ordered command list; applyL2 (l2_exec.go) runs it. Planning is pure so it is
// tested on every platform.

const l2Alias = "bgprouter-l2" // interface alias marking devices this code created

type l2Cmd struct {
	Args []string
	Soft bool // failure only warns (the tool or daemon may be absent)
	// Dev is the port or subinterface the command sets up, "" for the rest (bridges, bonds,
	// SVIs, removals): what l2_keeper.go runs again for a device that was recreated
	Dev string
}

func (c l2Cmd) String() string { return strings.Join(c.Args, " ") }

type l2Link struct {
	Kind     string // bridge, bond, vlan, veth, ...
	Master   string
	Alias    string
	BondMode string // for bonds: 802.3ad, balance-xor
	LACPRate string // for bonds: slow or fast
	Hash     string // for bonds: xmit_hash_policy
	VLAN     int    // for VLAN devices: the 802.1Q id
	Parent   string // for VLAN devices: the underlying device
	Proto    string // for VLAN devices: 802.1Q or 802.1ad
	// bonds: failure detection, min-links, primary, LACP system priority
	MIIMon      int
	ARPInterval int
	ARPTargets  []string
	MinLinks    int
	Primary     string
	SysPrio     int
	SysMAC      string // LACP system ID, all zeros for the bond's own MAC
	PortKey     int    // LACP user port key (vpc number)
	// bridges: multicast snooping and querier as the kernel has them
	SnoopOff bool
	Querier  bool
	STP      int // stp_state: 0 none, 1 the kernel's, 2 user space
}

type vlanFlags struct{ PVID, Untagged bool }

type l2State struct {
	Links     map[string]l2Link
	PortVLANs map[string]map[int]vlanFlags // bridge ports, from "bridge vlan show"
	Held      map[string]bool              // member links EVPN multihoming keeps down (evpn_mh_config.go)
	Fenced    map[string]int               // private VLAN ports that are guarded (pvlan.go)
	Rings     map[string]int               // ring ports that are guarded, with their native VLAN (erps_run.go)
	StaticFDB map[string]bool              // "mac|vlan|dev" of static entries on managed bridges
	// UserSTPRefused: this kernel keeps the spanning tree to itself (a container)
	UserSTPRefused bool
}

func fdbKey(mac string, vlan int, dev string) string {
	return strings.ToLower(mac) + "|" + strconv.Itoa(vlan) + "|" + dev
}

func channelDev(id int) string { return "po" + strconv.Itoa(id) }
func bridgeDev(id int) string  { return "bg" + strconv.Itoa(id) }

func hashPolicy(lb string) string {
	switch lb {
	case "src-mac", "dst-mac", "src-dst-mac":
		return "layer2"
	case "src-dst-port":
		return "layer3+4"
	}
	return "layer2+3"
}

// vlanRanges collapses sorted IDs into "a-b" / "a" strings for the bridge tool.
func vlanRanges(ids []int) []string {
	var out []string
	for i := 0; i < len(ids); {
		j := i
		for j+1 < len(ids) && ids[j+1] == ids[j]+1 {
			j++
		}
		if j > i {
			out = append(out, fmt.Sprintf("%d-%d", ids[i], ids[j]))
		} else {
			out = append(out, strconv.Itoa(ids[i]))
		}
		i = j + 1
	}
	return out
}

// desiredVLANs is what a switch port should carry.
func desiredVLANs(p *L2Port) (map[int]vlanFlags, error) {
	out := map[int]vlanFlags{}
	if p.Mode == "trunk" {
		ids, err := parseVLANList(p.Allowed)
		if err != nil {
			return nil, err
		}
		for _, v := range ids {
			out[v] = vlanFlags{}
		}
		if _, ok := out[p.native()]; ok {
			out[p.native()] = vlanFlags{PVID: true, Untagged: true}
		}
		return out, nil
	}
	if p.pvlan() && p.access() == 0 {
		return out, nil // not associated with a private VLAN yet
	}
	out[p.access()] = vlanFlags{PVID: true, Untagged: true}
	if v := p.voiceID(); v != 0 {
		out[v] = vlanFlags{}
	}
	return out, nil
}

// masters is the bridge or bond every layer 2 port belongs into.
func (l *L2Config) masters() map[string]string {
	out := map[string]string{}
	if l == nil {
		return out
	}
	for i := range l.Ports {
		p := &l.Ports[i]
		switch {
		case p.ChannelGroup != 0:
			out[p.Name] = channelDev(p.ChannelGroup)
		case p.isSwitchport():
			out[p.Name] = switchBridge
		case p.BridgeGroup != 0:
			out[p.Name] = bridgeDev(p.BridgeGroup)
		}
	}
	return out
}

func planL2(cfg *Config, st l2State) ([]l2Cmd, error) {
	l := cfg.L2
	if l == nil {
		l = &L2Config{}
	}
	var cmds []l2Cmd
	dev := "" // the port being set up
	run := func(a ...string) { cmds = append(cmds, l2Cmd{Args: a, Dev: dev}) }
	soft := func(a ...string) { cmds = append(cmds, l2Cmd{Args: a, Soft: true, Dev: dev}) }

	// ---- which devices should exist
	needSw := l.needsSwitch(cfg)
	want := map[string]bool{}
	if needSw {
		want[switchBridge] = true
	}
	for _, b := range l.Bridges {
		want[bridgeDev(b.ID)] = true
	}
	for _, ch := range l.Channels {
		want[channelDev(ch.ID)] = true
	}
	var svis []int
	for _, ic := range cfg.Interfaces {
		if m := sviRE.FindStringSubmatch(ic.Name); m != nil {
			id, _ := strconv.Atoi(m[1])
			svis = append(svis, id)
			want["vlan"+m[1]] = true
		}
	}
	sort.Ints(svis)
	type subDev struct {
		name, parent string
		vlan         int
		proto        string
	}
	var subs []subDev
	outers := map[string]subDev{} // QinQ: the devices carrying the outer tag
	shut := map[string]bool{}     // "shutdown" (iface_links.go keeps them down)
	for _, ic := range cfg.Interfaces {
		shut[ic.Name] = ic.Shutdown
		if parent, _, ok := subInterface(ic.Name); ok {
			if outer, _, qinq := ic.qinqOuter(); qinq {
				outers[outer] = subDev{outer, parent, ic.vlan(), ic.vlanProto()}
				subs = append(subs, subDev{ic.Name, outer, ic.InnerVLAN, "802.1Q"})
				want[outer] = true
			} else {
				subs = append(subs, subDev{ic.Name, parent, ic.vlan(), ic.vlanProto()})
			}
			want[ic.Name] = true
		}
	}
	sort.Slice(subs, func(i, j int) bool { return subs[i].name < subs[j].name })
	// up brings a device up, unless it is configured "shutdown"
	up := func(dev string) {
		if shut[dev] || st.Held[dev] {
			run("ip", "link", "set", dev, "down")
		} else {
			run("ip", "link", "set", dev, "up")
		}
	}
	// dropped notes a deleted device and the VLAN devices on it, which the kernel
	// deletes with it, and with them their VLANs and their place in a bridge: a device
	// made again under the same name is set up from nothing
	removed := map[string]bool{}
	var dropped func(dev string)
	dropped = func(dev string) {
		removed[dev] = true
		delete(st.PortVLANs, dev)
		if lk, ok := st.Links[dev]; ok {
			lk.Master = ""
			st.Links[dev] = lk
		}
		for n, lk := range st.Links {
			if lk.Parent == dev && lk.Kind == "vlan" && !removed[n] {
				dropped(n)
			}
		}
	}

	// ---- remove what an earlier configuration created
	var gone []string
	for n, lk := range st.Links {
		if managedRE.MatchString(n) && lk.Alias == l2Alias && !want[n] {
			gone = append(gone, n)
		}
	}
	rank := func(n string) int { // VLAN devices before the bridges under them, QinQ outer devices last
		switch {
		case strings.HasPrefix(n, "vlan"):
			return 0
		case qinqOuterRE.MatchString(n):
			return 2
		}
		return 1
	}
	sort.Slice(gone, func(i, j int) bool {
		if ri, rj := rank(gone[i]), rank(gone[j]); ri != rj {
			return ri < rj
		}
		return gone[i] < gone[j]
	})
	for _, n := range gone {
		if removed[n] {
			continue // went with the device under it
		}
		run("ip", "link", "del", n)
		dropped(n)
	}

	// ---- port roles
	roles := l.masters()
	// ports we enslaved before but no longer configured
	var freed []string
	for n, lk := range st.Links {
		if lk.Master != "" && managedRE.MatchString(lk.Master) && roles[n] == "" && !managedRE.MatchString(n) {
			if m, ok := st.Links[lk.Master]; ok && m.Alias == l2Alias {
				freed = append(freed, n)
			}
		}
	}
	sort.Strings(freed)
	for _, n := range freed {
		run("ip", "link", "set", n, "nomaster")
	}

	// ---- bonds
	chMode := map[int]string{}
	for _, p := range l.Ports {
		if p.ChannelGroup != 0 {
			chMode[p.ChannelGroup] = p.ChannelMode
		}
	}
	for _, ch := range l.Channels {
		dev := channelDev(ch.ID)
		mode, rate := ch.bondMode(chMode[ch.ID]), ""
		if mode == "802.3ad" {
			rate = orStr(ch.LACPRate, "slow")
		}
		sysPrio := 0
		if mode == "802.3ad" {
			sysPrio = l.LACPSystemPriority
		}
		hash := hashPolicy(l.LoadBalance)
		lk, ok := st.Links[dev]
		// every VTEP of an Ethernet segment is the same LACP system to its server
		sysMAC, haveMAC := "", ""
		if s := cfg.segmentOf(dev); s != nil && mode == "802.3ad" {
			sysMAC = s.lacpMAC()
		}
		// both routers of a vPC domain are one LACP system, and the vPC's number is the key:
		// links of two vPCs never become one bundle (mlag_config.go)
		portKey := 0
		if leg := cfg.vpcLegOf(dev); leg != nil && mode == "802.3ad" {
			sysMAC, portKey = cfg.VPC.systemMAC(), leg.ID
			sysPrio = orInt(cfg.VPC.SystemPriority, sysPrio)
		}
		if lk.SysMAC != "00:00:00:00:00:00" {
			haveMAC = lk.SysMAC
		}
		// the mode, LACP settings and a removed primary or system ID need a new bond
		if ok && lk.Kind == "bond" && (lk.BondMode != mode || (rate != "" && lk.LACPRate != rate) || lk.Hash != hash ||
			sysPrio != 0 && lk.SysPrio != sysPrio || sysPrio == 0 && lk.SysPrio != 0 && lk.SysPrio != 65535 ||
			lk.Primary != "" && ch.Primary == "" || lk.PortKey != portKey || haveMAC != "" && sysMAC == "") {
			run("ip", "link", "del", dev)
			haveMAC = ""
			dropped(dev)
			delete(st.Links, dev)
			for n, m := range st.Links { // its members are free, and join the new one below
				if m.Master == dev {
					m.Master = ""
					st.Links[n] = m
				}
			}
		}
		mon := []string{"miimon", strconv.Itoa(ch.miimon())}
		if ch.ARPInterval != 0 {
			mon = []string{"miimon", "0", "arp_interval", strconv.Itoa(ch.ARPInterval), "arp_ip_target", strings.Join(ch.ARPTargets, ",")}
		}
		if lk, ok := st.Links[dev]; !ok {
			a := append([]string{"ip", "link", "add", dev, "type", "bond", "mode", mode}, mon...)
			a = append(a, "xmit_hash_policy", hash)
			if rate != "" {
				a = append(a, "lacp_rate", rate)
			}
			if sysPrio != 0 {
				a = append(a, "ad_actor_sys_prio", strconv.Itoa(sysPrio))
			}
			if portKey != 0 {
				a = append(a, "ad_user_port_key", strconv.Itoa(portKey))
			}
			if ch.MinLinks != 0 {
				a = append(a, "min_links", strconv.Itoa(ch.MinLinks))
			}
			run(a...)
		} else if mii := ch.miimon(); lk.MIIMon != mii && (lk.MIIMon != 0 || lk.ARPInterval != 0 || mii != 100) ||
			lk.ARPInterval != ch.ARPInterval || !slices.Equal(lk.ARPTargets, ch.ARPTargets) || lk.MinLinks != ch.MinLinks {
			// failure detection and min-links change in place
			if ch.ARPInterval == 0 && lk.ARPInterval != 0 {
				mon = []string{"arp_interval", "0", "miimon", strconv.Itoa(ch.miimon())}
			}
			run(append(append([]string{"ip", "link", "set", dev, "type", "bond"}, mon...), "min_links", strconv.Itoa(ch.MinLinks))...)
		}
		if sysMAC != haveMAC {
			run("ip", "link", "set", dev, "type", "bond", "ad_actor_system", sysMAC)
		}
		run("ip", "link", "set", dev, "alias", l2Alias)
	}

	// ---- bridges
	bridgeOpts := func(stp int, prio, aging, fwd, hello, maxAge int) []string {
		o := []string{"stp_state", strconv.Itoa(stp)}
		if prio != 0 {
			o = append(o, "priority", strconv.Itoa(prio))
		}
		o = append(o, "ageing_time", strconv.Itoa(aging*100))
		if fwd != 0 {
			o = append(o, "forward_delay", strconv.Itoa(fwd*100))
		}
		if hello != 0 {
			o = append(o, "hello_time", strconv.Itoa(hello*100))
		}
		if maxAge != 0 {
			o = append(o, "max_age", strconv.Itoa(maxAge*100))
		}
		return o
	}
	mkBridge := func(dev string, opts []string) {
		// IGMP/MLD snooping: kernel default (on, no querier) unless configured otherwise
		have := st.Links[dev]
		if l.NoSnooping || have.SnoopOff {
			opts = append(opts, "mcast_snooping", map[bool]string{true: "0", false: "1"}[l.NoSnooping])
		}
		if l.SnoopingQuerier || have.Querier {
			opts = append(opts, "mcast_querier", map[bool]string{true: "1", false: "0"}[l.SnoopingQuerier])
		}
		if _, ok := st.Links[dev]; ok {
			// the kernel only asks who runs a spanning tree when one is switched on
			if want := opts[1]; have.STP != 0 && want != "0" && want != strconv.Itoa(have.STP) && !(want == "2" && st.UserSTPRefused) {
				run("ip", "link", "set", dev, "type", "bridge", "stp_state", "0")
			}
			run(append([]string{"ip", "link", "set", dev, "type", "bridge"}, opts...)...)
		} else {
			run(append([]string{"ip", "link", "add", dev, "type", "bridge"}, opts...)...)
		}
		run("ip", "link", "set", dev, "alias", l2Alias)
		up(dev)
	}
	if needSw {
		stp, prio, fwd, hello, maxAge := 0, 0, 0, 0, 0
		if s := l.STP; s != nil {
			stp, prio, fwd, hello, maxAge = 1, s.Priority, s.ForwardTime, s.HelloTime, s.MaxAge
			if prio == 0 {
				prio = 32768
			}
			if l.engineSTP() {
				stp = 2 // user-space spanning tree: bgprouter's own engine runs the protocol
			}
		}
		opts := bridgeOpts(stp, prio, orInt(l.MACAging, 300), fwd, hello, maxAge)
		opts = append(opts, "vlan_filtering", "1")
		if _, exists := st.Links[switchBridge]; !exists {
			opts = append(opts, "vlan_default_pvid", "0") // no implicit VLAN 1 on ports
		}
		mkBridge(switchBridge, opts)
	}
	for _, b := range l.Bridges {
		stp := 0
		if b.STP {
			stp = 1
		}
		mkBridge(bridgeDev(b.ID), bridgeOpts(stp, b.Priority, orInt(b.Aging, orInt(l.MACAging, 300)), 0, 0, 0))
	}

	// ---- SVIs
	for _, id := range svis {
		dev := "vlan" + strconv.Itoa(id)
		if _, ok := st.Links[dev]; !ok {
			run("ip", "link", "add", "link", switchBridge, "name", dev, "type", "vlan", "id", strconv.Itoa(id))
		}
		run("ip", "link", "set", dev, "alias", l2Alias)
		run("bridge", "vlan", "add", "dev", switchBridge, "vid", strconv.Itoa(id), "self")
		up(dev)
	}

	// ---- subinterfaces: 802.1Q devices on routed ports (GigabitEthernet0/0/1.100), and
	// for QinQ the outer-tag devices under them (eth1.q100, eth1.ad100)
	mkVLAN := func(sd subDev) {
		lk, exists := st.Links[sd.name]
		exists = exists && !removed[sd.name]
		if exists && lk.Alias == l2Alias && lk.Kind == "vlan" && (lk.VLAN != sd.vlan || lk.Parent != sd.parent || orStr(lk.Proto, "802.1Q") != sd.proto) {
			run("ip", "link", "del", sd.name) // the tag, its protocol or the parent changed
			dropped(sd.name)
			exists = false
		}
		if !exists {
			a := []string{"ip", "link", "add", "link", sd.parent, "name", sd.name, "type", "vlan"}
			if sd.proto != "802.1Q" {
				a = append(a, "protocol", sd.proto)
			}
			run(append(a, "id", strconv.Itoa(sd.vlan))...)
			run("ip", "link", "set", sd.name, "alias", l2Alias)
		}
	}
	for _, name := range slices.Sorted(maps.Keys(outers)) {
		sd := outers[name]
		dev = sd.name
		mkVLAN(sd)
		if !shut[sd.parent] && !st.Held[sd.parent] {
			soft("ip", "link", "set", sd.parent, "up")
		}
		run("ip", "link", "set", sd.name, "up")
	}
	for _, sd := range subs {
		dev = sd.name
		mkVLAN(sd)
		if _, qinq := outers[sd.parent]; !qinq && !shut[sd.parent] && !st.Held[sd.parent] {
			soft("ip", "link", "set", sd.parent, "up")
		}
		up(sd.name)
	}
	dev = ""

	// ---- enslave: bond members first, then everything into bridges
	var names []string
	for n := range roles {
		names = append(names, n)
	}
	sort.Strings(names)
	for pass := 0; pass < 2; pass++ {
		for _, n := range names {
			m := roles[n]
			isBond := strings.HasPrefix(m, "po")
			if (pass == 0) != isBond {
				continue
			}
			dev = n
			cur := st.Links[n].Master
			if cur == m {
				continue
			}
			if cur != "" {
				run("ip", "link", "set", n, "nomaster")
			}
			if isBond {
				run("ip", "link", "set", n, "down") // a bond only takes down interfaces
			}
			run("ip", "link", "set", n, "master", m)
			up(n)
		}
		dev = ""
		if pass == 0 {
			for _, ch := range l.Channels {
				if ch.Primary != "" {
					dev = ch.Primary
					run("ip", "link", "set", channelDev(ch.ID), "type", "bond", "primary", ch.Primary)
				}
				dev = ""
				up(channelDev(ch.ID))
			}
		}
	}

	// ---- per-port VLANs, spanning-tree and isolation settings
	rings := cfg.ERPS.ports()
	for i := range l.Ports {
		p := &l.Ports[i]
		m := roles[p.Name]
		if m == "" || strings.HasPrefix(m, "po") {
			continue
		}
		dev = p.Name
		if m == switchBridge {
			want, err := desiredVLANs(p)
			if err != nil {
				return nil, fmt.Errorf("interface %s: %w", p.Name, err)
			}
			if p.pvlan() && (st.Fenced[p.Name] == 0 || st.Fenced[p.Name] != p.access()) {
				want = nil // until the port's classifiers are in place (pvlan.go)
			}
			if rings[p.Name] {
				if native, ok := st.Rings[p.Name]; !ok || native != nativeOf(want) {
					want = nil // likewise (erps_run.go)
				}
			}
			if cfg.VPC != nil {
				delete(want, cfg.VPC.controlVLAN()) // the vpc peer link's own (mlag_config.go)
			}
			have := st.PortVLANs[p.Name]
			var del []int
			for v, f := range have {
				if w, ok := want[v]; !ok || w != f {
					del = append(del, v)
				}
			}
			sort.Ints(del)
			for _, r := range vlanRanges(del) {
				run("bridge", "vlan", "del", "dev", p.Name, "vid", r)
			}
			var tagged []int
			for v, f := range want {
				if h, ok := have[v]; ok && h == f {
					continue
				}
				if f.PVID {
					run("bridge", "vlan", "add", "dev", p.Name, "vid", strconv.Itoa(v), "pvid", "untagged")
				} else {
					tagged = append(tagged, v)
				}
			}
			sort.Ints(tagged)
			for _, r := range vlanRanges(tagged) {
				run("bridge", "vlan", "add", "dev", p.Name, "vid", r)
			}
		}
		onOff := func(b bool) string {
			if b {
				return "on"
			}
			return "off"
		}
		a := []string{"bridge", "link", "set", "dev", p.Name, "guard", onOff(p.BPDUGuard), "root_block", onOff(p.RootGuard),
			"isolated", onOff(p.Protected)}
		if p.STPCost != 0 {
			a = append(a, "cost", strconv.Itoa(p.STPCost))
		}
		if p.STPPriority != 0 {
			a = append(a, "priority", strconv.Itoa(p.STPPriority))
		}
		run(a...)
	}

	// ---- static MAC entries
	wantFDB := map[string]bool{}
	for _, m := range l.StaticMACs {
		dev = m.Interface
		master := roles[dev]
		if master == "" || strings.HasPrefix(master, "po") {
			continue // the interface is not in a bridge (yet)
		}
		a := []string{"bridge", "fdb", "replace", strings.ToLower(m.MAC), "dev", dev, "master", "static"}
		if m.VLAN != 0 && master == switchBridge {
			a = append(a, "vlan", strconv.Itoa(m.VLAN))
		}
		run(a...)
		wantFDB[fdbKey(m.MAC, m.VLAN, dev)] = true
	}
	dev = ""
	var stale []string
	for k := range st.StaticFDB {
		if !wantFDB[k] {
			stale = append(stale, k)
		}
	}
	sort.Strings(stale)
	for _, k := range stale {
		f := strings.Split(k, "|")
		a := []string{"bridge", "fdb", "del", f[0], "dev", f[2], "master"}
		if f[1] != "0" {
			a = append(a, "vlan", f[1])
		}
		soft(a...)
	}
	return cmds, nil
}
