package main

import (
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
)

// Layer 2: VLANs and switch ports (one VLAN-aware bridge, "sw0"), classic bridge groups
// ("bgN"), port-channels ("poN", LACP or static), spanning tree, the MAC table and LLDP.
// Interfaces named vlanN are switched virtual interfaces (SVIs) on the switch bridge, and
// an interface named bgN is the routed side of bridge group N; give them addresses with
// the ordinary "interface" settings.

const switchBridge = "sw0"

type L2Config struct {
	VLANs    []VLANConf    `json:"vlans,omitempty"`
	Ports    []L2Port      `json:"ports,omitempty"`
	Bridges  []BridgeConf  `json:"bridges,omitempty"`
	Channels []ChannelConf `json:"channels,omitempty"`
	// STP applies to the switch bridge; nil means spanning tree off.
	STP *STPConf `json:"stp,omitempty"`
	// MACAging is the MAC table aging time in seconds (default 300).
	MACAging   int         `json:"mac_aging,omitempty"`
	StaticMACs []StaticMAC `json:"static_macs,omitempty"`
	// LoadBalance picks the port-channel hash: src-mac, dst-mac, src-dst-mac, src-dst-ip, src-dst-port.
	LoadBalance string      `json:"load_balance,omitempty"`
	LLDP        *LLDPConfig `json:"lldp,omitempty"`
	// LACPSystemPriority is "lacp system-priority N" (default 32768).
	LACPSystemPriority int `json:"lacp_system_priority,omitempty"`
	// IGMP/MLD snooping on the switch and the bridge groups: on unless "no ip igmp
	// snooping"; "ip igmp snooping querier" makes the bridges send queries.
	NoSnooping      bool `json:"no_igmp_snooping,omitempty"`
	SnoopingQuerier bool `json:"igmp_snooping_querier,omitempty"`
	// "private-vlan mapping" on VLAN interfaces (pvlan.go)
	PVLANSVIs []PVLANSVI `json:"private_vlan_svis,omitempty"`
}

type VLANConf struct {
	ID   int    `json:"id"`
	Name string `json:"name,omitempty"`
	// private VLANs (pvlan.go): primary, isolated or community, and a primary VLAN's
	// secondaries
	Private     string `json:"private,omitempty"`
	Association string `json:"private_association,omitempty"`
}

// L2Port holds the layer 2 settings of one interface (a physical port or a port-channel).
type L2Port struct {
	Name string `json:"name"`
	// Mode is "access" or "trunk" for a switch port, or a private VLAN mode (pvlan.go);
	// empty for other kinds.
	Mode       string `json:"mode,omitempty"`
	AccessVLAN int    `json:"access_vlan,omitempty"` // default 1
	// Allowed is the trunk's VLAN list ("10,20,30-40"); empty means all.
	Allowed    string `json:"allowed,omitempty"`
	NativeVLAN int    `json:"native_vlan,omitempty"` // default 1
	// Switchport is set by a bare "switchport" (an access port in VLAN 1).
	Switchport bool `json:"switchport,omitempty"`
	// VoiceVLAN is a VLAN ID, dot1p, untagged or none (voice.go)
	VoiceVLAN string `json:"voice_vlan,omitempty"`
	Protected bool   `json:"protected,omitempty"` // isolated from other protected ports
	// BridgeGroup puts the port into classic bridge N.
	BridgeGroup int `json:"bridge_group,omitempty"`
	// ChannelGroup makes the port a member of port-channel N; ChannelMode is active,
	// passive (LACP) or on (static).
	ChannelGroup int    `json:"channel_group,omitempty"`
	ChannelMode  string `json:"channel_mode,omitempty"`
	PortFast     bool   `json:"portfast,omitempty"`
	BPDUGuard    bool   `json:"bpdu_guard,omitempty"`
	RootGuard    bool   `json:"root_guard,omitempty"`
	STPCost      int    `json:"stp_cost,omitempty"`
	STPPriority  int    `json:"stp_priority,omitempty"`
	stpPortMore         // stp_config.go
	NoLLDPTx     bool   `json:"no_lldp_tx,omitempty"`
	NoLLDPRx     bool   `json:"no_lldp_rx,omitempty"`
	// EVPN multihoming (evpn_mh_config.go): the Ethernet segment of a port-channel, and
	// an uplink whose loss takes the segments' links down
	EthernetSegment int  `json:"ethernet_segment,omitempty"`
	CoreTracking    bool `json:"evpn_core_tracking,omitempty"`
	// multichassis port-channel (mlag_config.go): "vpc N", "vpc peer-link", "vpc orphan-port suspend"
	VPC         int  `json:"vpc,omitempty"`
	VPCPeerLink bool `json:"vpc_peer_link,omitempty"`
	VPCOrphan   bool `json:"vpc_orphan_suspend,omitempty"`
	// private VLANs (pvlan.go), for the modes pvlan-host and pvlan-promiscuous
	PVHostPrimary   int    `json:"private_host_primary,omitempty"`
	PVHostSecondary int    `json:"private_host_secondary,omitempty"`
	PVMapPrimary    int    `json:"private_mapping_primary,omitempty"`
	PVMapping       string `json:"private_mapping,omitempty"`
}

// BridgeConf is a classic (VLAN-unaware) bridge group.
type BridgeConf struct {
	ID       int  `json:"id"`
	STP      bool `json:"stp,omitempty"` // "bridge N protocol ieee"
	Priority int  `json:"priority,omitempty"`
	Aging    int  `json:"aging,omitempty"` // seconds
}

type ChannelConf struct {
	ID       int    `json:"id"`
	LACPRate string `json:"lacp_rate,omitempty"` // slow (default) or fast
	// Mode is a bonding mode other than LACP ("port-channel N mode"): active-backup,
	// balance-xor, broadcast, balance-rr, balance-tlb or balance-alb, with static
	// members ("channel-group N mode on"). Empty follows the members: 802.3ad for
	// active/passive, balance-xor for on.
	Mode     string `json:"mode,omitempty"`
	MinLinks int    `json:"min_links,omitempty"` // "port-channel min-links N"
	// Link failure detection: MII polling every MIIMon ms (default 100), or ARP probes
	// to ARPTargets every ARPInterval ms instead.
	MIIMon      int      `json:"miimon,omitempty"`
	ARPInterval int      `json:"arp_interval,omitempty"`
	ARPTargets  []string `json:"arp_targets,omitempty"`
	Primary     string   `json:"primary,omitempty"` // preferred member (active-backup, balance-tlb/alb)
}

// bondModes are the modes "port-channel N mode" accepts.
var bondModes = []string{"active-backup", "balance-xor", "broadcast", "balance-rr", "balance-tlb", "balance-alb"}

// bondMode is the kernel bonding mode of a channel whose members use memberMode.
func (ch ChannelConf) bondMode(memberMode string) string {
	switch {
	case ch.Mode != "":
		return ch.Mode
	case memberMode == "on":
		return "balance-xor"
	}
	return "802.3ad"
}

// miimon is the MII polling interval the bond runs with: none with ARP monitoring.
func (ch ChannelConf) miimon() int {
	if ch.ARPInterval != 0 {
		return 0
	}
	return orInt(ch.MIIMon, 100)
}

type STPConf struct {
	// Mode is stp (802.1D, in the kernel), rstp (802.1w), rapid-pvst (802.1w per VLAN) or
	// mst (802.1s); the last three are bgprouter's own engines.
	Mode        string `json:"mode"`
	Priority    int    `json:"priority,omitempty"` // 0-61440 in steps of 4096; default 32768
	ForwardTime int    `json:"forward_time,omitempty"`
	HelloTime   int    `json:"hello_time,omitempty"`
	MaxAge      int    `json:"max_age,omitempty"`
	stpMore            // stp_config.go
}

type StaticMAC struct {
	MAC       string `json:"mac"`
	VLAN      int    `json:"vlan,omitempty"`
	Interface string `json:"interface"`
}

type LLDPConfig struct {
	Interval int `json:"interval,omitempty"` // transmit interval, seconds (default 30)
	Holdtime int `json:"holdtime,omitempty"` // TTL, seconds (default 120)
}

var (
	sviRE     = regexp.MustCompile(`^vlan([0-9]{1,4})$`)
	bgIfRE    = regexp.MustCompile(`^bg([0-9]{1,4})$`)
	poIfRE    = regexp.MustCompile(`^po([0-9]{1,4})$`)
	macRE     = regexp.MustCompile(`^[0-9a-fA-F]{2}(:[0-9a-fA-F]{2}){5}$`)
	managedRE = regexp.MustCompile(`^(sw0|bg[0-9]+|po[0-9]+|vlan[0-9]+|[a-z][a-z0-9_-]*[0-9]\.(q|ad)?[0-9]{1,4})$`)
	// the outer-tag device of QinQ subinterfaces (iface_config.go)
	qinqOuterRE = regexp.MustCompile(`^[a-z][a-z0-9_-]*[0-9]\.(q|ad)[0-9]{1,4}$`)
)

func (c *L2Config) port(name string) *L2Port {
	if c == nil {
		return nil
	}
	for i := range c.Ports {
		if c.Ports[i].Name == name {
			return &c.Ports[i]
		}
	}
	return nil
}

// access is the VLAN of the port's untagged frames; for a private VLAN port that is the
// primary VLAN, or 0 while none is configured.
func (p *L2Port) access() int {
	if p.pvlan() {
		return p.pvPrimaryVLAN()
	}
	return orInt(p.AccessVLAN, 1)
}
func (p *L2Port) native() int { return orInt(p.NativeVLAN, 1) }

// isSwitchport reports whether the port belongs to the switch bridge.
func (p *L2Port) isSwitchport() bool { return p.Mode != "" || p.Switchport }

// ---------------------------------------------------------------- VLAN lists

// parseVLANList reads "10,20,30-40" (or "all") into sorted unique IDs.
func parseVLANList(s string) ([]int, error) {
	s = strings.TrimSpace(s)
	if s == "none" {
		return []int{}, nil
	}
	if s == "" || s == "all" {
		out := make([]int, 0, 4094)
		for i := 1; i <= 4094; i++ {
			out = append(out, i)
		}
		return out, nil
	}
	seen := map[int]bool{}
	for _, part := range strings.Split(s, ",") {
		lo, hi, isRange := strings.Cut(strings.TrimSpace(part), "-")
		a, err := strconv.Atoi(lo)
		if err != nil {
			return nil, fmt.Errorf("bad VLAN %q", part)
		}
		b := a
		if isRange {
			if b, err = strconv.Atoi(hi); err != nil {
				return nil, fmt.Errorf("bad VLAN range %q", part)
			}
		}
		if a < 1 || b > 4094 || a > b {
			return nil, fmt.Errorf("VLAN range %q is outside 1-4094", part)
		}
		for v := a; v <= b; v++ {
			seen[v] = true
		}
	}
	out := make([]int, 0, len(seen))
	for v := range seen {
		out = append(out, v)
	}
	sort.Ints(out)
	return out, nil
}

// formatVLANList is the inverse: sorted IDs as "10,20,30-40".
func formatVLANList(ids []int) string {
	if len(ids) == 4094 {
		return "all"
	}
	var parts []string
	for i := 0; i < len(ids); {
		j := i
		for j+1 < len(ids) && ids[j+1] == ids[j]+1 {
			j++
		}
		if j > i {
			parts = append(parts, fmt.Sprintf("%d-%d", ids[i], ids[j]))
		} else {
			parts = append(parts, strconv.Itoa(ids[i]))
		}
		i = j + 1
	}
	return strings.Join(parts, ",")
}

// canonVLANList normalizes a list for storage ("all" becomes empty).
func canonVLANList(s string) (string, error) {
	ids, err := parseVLANList(s)
	if err != nil {
		return "", err
	}
	if len(ids) == 4094 {
		return "", nil
	}
	if len(ids) == 0 {
		return "none", nil
	}
	return formatVLANList(ids), nil
}

// vlanListEdit applies "switchport trunk allowed vlan add|remove|except|none" to the
// current list (empty: all) and returns the new list in canonical form.
func vlanListEdit(cur, op, arg string) (string, error) {
	have, err := parseVLANList(cur)
	if err != nil {
		return "", err
	}
	var by []int
	if op != "none" {
		if by, err = parseVLANList(arg); err != nil {
			return "", err
		}
	}
	set := map[int]bool{}
	switch op {
	case "add":
		for _, v := range have {
			set[v] = true
		}
		for _, v := range by {
			set[v] = true
		}
	case "remove", "except":
		if op == "except" {
			have, _ = parseVLANList("all")
		}
		for _, v := range have {
			set[v] = true
		}
		for _, v := range by {
			delete(set, v)
		}
	case "none":
	default:
		return "", fmt.Errorf("unknown VLAN list operation %q", op)
	}
	ids := make([]int, 0, len(set))
	for v := range set {
		ids = append(ids, v)
	}
	sort.Ints(ids)
	return canonVLANList(formatVLANListOrNone(ids))
}

func formatVLANListOrNone(ids []int) string {
	if len(ids) == 0 {
		return "none"
	}
	return formatVLANList(ids)
}

// ---------------------------------------------------------------- validation

func (c *L2Config) validate(cfg *Config) error {
	if err := c.validatePrivate(); err != nil {
		return err
	}
	seen := map[int]bool{}
	for _, v := range c.VLANs {
		if v.ID < 1 || v.ID > 4094 {
			return fmt.Errorf("vlan %d is outside 1-4094", v.ID)
		}
		if seen[v.ID] {
			return fmt.Errorf("vlan %d is defined twice", v.ID)
		}
		seen[v.ID] = true
		if strings.ContainsAny(v.Name, " \t\r\n") || len(v.Name) > 32 {
			return fmt.Errorf("vlan %d: name must be one word of at most 32 characters", v.ID)
		}
	}
	bridges := map[int]bool{}
	for _, b := range c.Bridges {
		if b.ID < 1 || b.ID > 9999 || bridges[b.ID] {
			return fmt.Errorf("bridge %d is invalid or defined twice", b.ID)
		}
		bridges[b.ID] = true
		if b.Priority < 0 || b.Priority > 65535 || b.Aging < 0 || b.Aging > 1000000 {
			return fmt.Errorf("bridge %d: priority 0-65535, aging-time 0-1000000", b.ID)
		}
	}
	channels := map[int]string{}
	for _, ch := range c.Channels {
		if ch.ID < 1 || ch.ID > 9999 {
			return fmt.Errorf("port-channel %d is outside 1-9999", ch.ID)
		}
		if _, dup := channels[ch.ID]; dup {
			return fmt.Errorf("port-channel %d is defined twice", ch.ID)
		}
		if ch.LACPRate != "" && ch.LACPRate != "fast" && ch.LACPRate != "slow" {
			return fmt.Errorf("port-channel %d: lacp rate must be fast or slow", ch.ID)
		}
		if err := ch.validateBond(); err != nil {
			return err
		}
		channels[ch.ID] = ""
	}
	if c.LACPSystemPriority < 0 || c.LACPSystemPriority > 65535 {
		return fmt.Errorf("lacp system-priority must be 1-65535")
	}
	ipPorts := map[string]bool{}
	for _, ic := range cfg.Interfaces {
		if len(ic.Addresses) > 0 {
			ipPorts[ic.Name] = true
		}
	}
	names := map[string]bool{}
	for i := range c.Ports {
		p := &c.Ports[i]
		if err := validIfname(p.Name); err != nil {
			return fmt.Errorf("port %q: %w", p.Name, err)
		}
		if names[p.Name] {
			return fmt.Errorf("interface %s has layer 2 settings twice", p.Name)
		}
		names[p.Name] = true
		if p.Name == switchBridge || sviRE.MatchString(p.Name) || bgIfRE.MatchString(p.Name) {
			return fmt.Errorf("interface %s is a bridge or SVI and cannot be a switch port", p.Name)
		}
		switch p.Mode {
		case "", "access", "trunk", modePVHost, modePVPromisc:
		default:
			return fmt.Errorf("interface %s: switchport mode must be access or trunk", p.Name)
		}
		if p.AccessVLAN < 0 || p.AccessVLAN > 4094 || p.NativeVLAN < 0 || p.NativeVLAN > 4094 {
			return fmt.Errorf("interface %s: VLAN out of range", p.Name)
		}
		if p.Allowed != "" {
			if _, err := parseVLANList(p.Allowed); err != nil {
				return fmt.Errorf("interface %s: %w", p.Name, err)
			}
		}
		if p.Mode != "trunk" && (p.Allowed != "" || p.NativeVLAN != 0) {
			return fmt.Errorf("interface %s: trunk settings need switchport mode trunk", p.Name)
		}
		if p.Mode != "access" && p.AccessVLAN != 0 {
			return fmt.Errorf("interface %s: access vlan needs switchport mode access", p.Name)
		}
		if err := validateVoice(p); err != nil {
			return err
		}
		roles := 0
		if p.isSwitchport() {
			roles++
		}
		if p.BridgeGroup != 0 {
			roles++
			if !bridges[p.BridgeGroup] {
				return fmt.Errorf("interface %s: bridge group %d is not defined (bridge %d protocol ieee)", p.Name, p.BridgeGroup, p.BridgeGroup)
			}
		}
		if roles > 1 {
			return fmt.Errorf("interface %s cannot be both a switch port and in a bridge group", p.Name)
		}
		if p.ChannelGroup != 0 {
			if roles > 0 || p.Protected {
				return fmt.Errorf("interface %s is a port-channel member: configure switchport/bridge-group on interface po%d instead", p.Name, p.ChannelGroup)
			}
			if poIfRE.MatchString(p.Name) {
				return fmt.Errorf("port-channel %s cannot join a channel group", p.Name)
			}
			if _, ok := channels[p.ChannelGroup]; !ok {
				return fmt.Errorf("interface %s: port-channel %d is not defined", p.Name, p.ChannelGroup)
			}
			switch p.ChannelMode {
			case "active", "passive", "on":
			default:
				return fmt.Errorf("interface %s: channel-group mode must be active, passive or on", p.Name)
			}
			if prev := channels[p.ChannelGroup]; prev != "" && (prev == "on") != (p.ChannelMode == "on") {
				return fmt.Errorf("port-channel %d mixes LACP (active/passive) and static (on) members", p.ChannelGroup)
			}
			channels[p.ChannelGroup] = p.ChannelMode
		} else if p.ChannelMode != "" {
			return fmt.Errorf("interface %s: channel mode without a channel group", p.Name)
		}
		if (p.isSwitchport() || p.BridgeGroup != 0 || p.ChannelGroup != 0) && ipPorts[p.Name] {
			return fmt.Errorf("interface %s is a layer 2 port: remove its IP address (put it on a vlan or bridge interface)", p.Name)
		}
		if p.STPCost < 0 || p.STPCost > 200000000 || p.STPPriority < 0 || p.STPPriority > 240 || p.STPPriority%16 != 0 {
			return fmt.Errorf("interface %s: spanning-tree cost 1-200000000, port-priority 0-240 in steps of 16", p.Name)
		}
		if err := p.validateSTP(); err != nil {
			return fmt.Errorf("interface %s: %w", p.Name, err)
		}
	}
	for id := range channels {
		if m := channels[id]; m == "" {
			return fmt.Errorf("port-channel %d has no member interface", id)
		}
	}
	for _, ch := range c.Channels {
		lacp := channels[ch.ID] != "on"
		if ch.Mode != "" && lacp {
			return fmt.Errorf("port-channel %d: mode %s needs static members (channel-group %d mode on)", ch.ID, ch.Mode, ch.ID)
		}
		if lacp && ch.ARPInterval != 0 {
			return fmt.Errorf("port-channel %d: LACP needs MII link monitoring, not ARP", ch.ID)
		}
		if ch.Primary != "" {
			p := c.port(ch.Primary)
			if p == nil || p.ChannelGroup != ch.ID {
				return fmt.Errorf("port-channel %d: primary %s is not a member", ch.ID, ch.Primary)
			}
			switch ch.Mode {
			case "active-backup", "balance-tlb", "balance-alb":
			default:
				return fmt.Errorf("port-channel %d: primary needs mode active-backup, balance-tlb or balance-alb", ch.ID)
			}
		}
	}
	if s := c.STP; s != nil {
		switch s.Mode {
		case "stp", "rstp", "rapid-pvst", "mst":
		default:
			return fmt.Errorf("spanning-tree mode must be stp, rstp, rapid-pvst or mst")
		}
		if err := s.validateMore(cfg); err != nil {
			return err
		}
		if s.Priority < 0 || s.Priority > 61440 || s.Priority%4096 != 0 {
			return fmt.Errorf("spanning-tree priority must be a multiple of 4096 up to 61440")
		}
		if s.ForwardTime != 0 && (s.ForwardTime < 4 || s.ForwardTime > 30) || s.HelloTime != 0 && (s.HelloTime < 1 || s.HelloTime > 10) || s.MaxAge != 0 && (s.MaxAge < 6 || s.MaxAge > 40) {
			return fmt.Errorf("spanning-tree timers: forward-time 4-30, hello-time 1-10, max-age 6-40")
		}
	}
	if c.MACAging < 0 || c.MACAging > 1000000 {
		return fmt.Errorf("mac aging-time must be 0-1000000 seconds")
	}
	switch c.LoadBalance {
	case "", "src-mac", "dst-mac", "src-dst-mac", "src-dst-ip", "src-dst-port":
	default:
		return fmt.Errorf("unknown port-channel load-balance %q", c.LoadBalance)
	}
	for _, m := range c.StaticMACs {
		if !macRE.MatchString(m.MAC) {
			return fmt.Errorf("static MAC %q is not aa:bb:cc:dd:ee:ff", m.MAC)
		}
		if m.VLAN < 0 || m.VLAN > 4094 {
			return fmt.Errorf("static MAC %s: VLAN out of range", m.MAC)
		}
		if validIfname(m.Interface) != nil {
			return fmt.Errorf("static MAC %s: bad interface %q", m.MAC, m.Interface)
		}
	}
	if l := c.LLDP; l != nil && (l.Interval < 0 || l.Interval > 3600 || l.Holdtime < 0 || l.Holdtime > 65535) {
		return fmt.Errorf("lldp: timer 1-3600, holdtime 0-65535")
	}
	// SVIs and bridge interfaces named in the interface list must refer to something real
	for _, ic := range cfg.Interfaces {
		if m := bgIfRE.FindStringSubmatch(ic.Name); m != nil {
			if id, _ := strconv.Atoi(m[1]); !bridges[id] {
				return fmt.Errorf("interface %s: bridge %d is not defined", ic.Name, id)
			}
		}
		if m := sviRE.FindStringSubmatch(ic.Name); m != nil {
			if id, _ := strconv.Atoi(m[1]); id < 1 || id > 4094 {
				return fmt.Errorf("interface %s: VLAN out of range", ic.Name)
			}
		}
	}
	return nil
}

// needsSwitch reports whether the switch bridge sw0 must exist.
func (c *L2Config) needsSwitch(cfg *Config) bool {
	if len(c.VLANs) > 0 || c.STP != nil {
		return true
	}
	for _, p := range c.Ports {
		if p.isSwitchport() {
			return true
		}
	}
	for _, ic := range cfg.Interfaces {
		if sviRE.MatchString(ic.Name) {
			return true
		}
	}
	return false
}

func (ch ChannelConf) validateBond() error {
	if ch.Mode != "" && !slices.Contains(bondModes, ch.Mode) {
		return fmt.Errorf("port-channel %d: mode must be one of %s", ch.ID, strings.Join(bondModes, ", "))
	}
	if ch.MinLinks < 0 || ch.MinLinks > 16 {
		return fmt.Errorf("port-channel %d: min-links must be 1-16", ch.ID)
	}
	if ch.MIIMon != 0 && (ch.MIIMon < 10 || ch.MIIMon > 10000) {
		return fmt.Errorf("port-channel %d: MII monitoring interval must be 10-10000 ms", ch.ID)
	}
	if (ch.ARPInterval != 0) != (len(ch.ARPTargets) > 0) {
		return fmt.Errorf("port-channel %d: ARP monitoring needs an interval and at least one target", ch.ID)
	}
	if ch.ARPInterval != 0 && (ch.ARPInterval < 100 || ch.ARPInterval > 10000) {
		return fmt.Errorf("port-channel %d: ARP monitoring interval must be 100-10000 ms", ch.ID)
	}
	if ch.ARPInterval != 0 && ch.MIIMon != 0 {
		return fmt.Errorf("port-channel %d: use MII or ARP link monitoring, not both", ch.ID)
	}
	if len(ch.ARPTargets) > 16 {
		return fmt.Errorf("port-channel %d: at most 16 ARP targets", ch.ID)
	}
	for _, a := range ch.ARPTargets {
		ip, err := netip.ParseAddr(a)
		if err != nil || !ip.Is4() || ip.IsMulticast() || ip.IsUnspecified() {
			return fmt.Errorf("port-channel %d: ARP target %q is not a unicast IPv4 address", ch.ID, a)
		}
	}
	return nil
}
