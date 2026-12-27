package main

// Multichassis port-channels without EVPN (NX-OS vPC): two routers are one LACP system to
// a switch or server, for plain VLANs. Here: the model, its validation, the grammar and
// the plan the engine (mlag.go) runs. See docs/vpc.md.
//
//	vpc domain 10
//	 peer-keepalive destination 192.0.2.2 source 192.0.2.1 vrf mgmt interval 1000 timeout 5
//	 key SECRET
//	 role priority 100
//	interface po10
//	 vpc peer-link
//	interface po1
//	 vpc 1
//	interface eth5
//	 vpc orphan-port suspend

import (
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"
)

const (
	modeVPC = "config-vpc-domain"

	vpcDefPriority = 32667 // as on NX-OS
	vpcDefVLAN     = 4094
	vpcDefRestore  = 30
	vpcDefReload   = 240
	vpcDefInterval = 1000 // ms
	vpcDefTimeout  = 5    // s
	vpcMaxLeg      = 1023 // the kernel's range of an LACP key
	vpcPort        = 3782 // UDP: hellos; TCP: the session
	vpcDev         = "vpc-peer"
	vpcAlias       = "bgprouter:vpc"
)

func init() { modePrompt[modeVPC] = "config-vpc-domain" }

// VPCDomain is "vpc domain N".
type VPCDomain struct {
	ID        int           `json:"id"`
	Keepalive *VPCKeepalive `json:"peer_keepalive,omitempty"`
	// Key authenticates the two routers to each other. The domain does nothing without it.
	Key            string `json:"key,omitempty"`
	RolePriority   int    `json:"role_priority,omitempty"` // default 32667, the lower is primary
	SystemMAC      string `json:"system_mac,omitempty"`    // default: from the domain number
	SystemPriority int    `json:"system_priority,omitempty"`
	DelayRestore   *int   `json:"delay_restore,omitempty"` // seconds, default 30
	ReloadDelay    int    `json:"reload_delay,omitempty"`  // auto-recovery after a start, seconds, default 240
	NoAutoRecovery bool   `json:"no_auto_recovery,omitempty"`
	ExcludeSVIs    string `json:"dual_active_exclude,omitempty"` // VLAN list
	ControlVLAN    int    `json:"control_vlan,omitempty"`        // default 4094
	PeerSwitch     bool   `json:"peer_switch,omitempty"`         // one spanning tree bridge ID for both
	// NoGraceful: both routers close the vPCs whose settings differ, not only the secondary.
	NoGraceful bool `json:"no_graceful_consistency,omitempty"`
	// PeerGateway: packets for the other router's MAC addresses are routed here (mlag_gw.go).
	PeerGateway bool `json:"peer_gateway,omitempty"`
	Track       int  `json:"track,omitempty"` // while it is down the vPCs are the other router's
}

// VPCKeepalive is the second path between the routers, beside the peer link.
type VPCKeepalive struct {
	Destination string `json:"destination"`
	Source      string `json:"source"`
	VRF         string `json:"vrf,omitempty"`
	Interval    int    `json:"interval,omitempty"` // ms, default 1000
	Timeout     int    `json:"timeout,omitempty"`  // s, default 5
}

func (d *VPCDomain) controlVLAN() int { return orInt(d.ControlVLAN, vpcDefVLAN) }

// systemMAC is the LACP system both routers show: one address per domain, locally
// administered. NX-OS uses a block of Cisco's for it (00:23:04:ee:be:xx).
func (d *VPCDomain) systemMAC() string {
	if d.SystemMAC != "" {
		return d.SystemMAC
	}
	return fmt.Sprintf("02:76:70:63:%02x:%02x", d.ID>>8&0xff, d.ID&0xff)
}

func (c *Config) validateVPC() error {
	d := c.VPC
	if c.L2 != nil {
		legs, link := map[int]string{}, ""
		for i := range c.L2.Ports {
			p := &c.L2.Ports[i]
			if p.VPC != 0 {
				if p.VPC < 1 || p.VPC > vpcMaxLeg {
					return fmt.Errorf("interface %s: vpc number must be 1-%d", p.Name, vpcMaxLeg)
				}
				if !poIfRE.MatchString(p.Name) {
					return fmt.Errorf("interface %s: \"vpc %d\" belongs on a port-channel", p.Name, p.VPC)
				}
				if o := legs[p.VPC]; o != "" {
					return fmt.Errorf("interface %s: vpc %d is on %s already", p.Name, p.VPC, o)
				}
				legs[p.VPC] = p.Name
			}
			if p.VPCPeerLink {
				if link != "" {
					return fmt.Errorf("interface %s: the vpc peer-link is %s already", p.Name, link)
				}
				if p.VPC != 0 || p.VPCOrphan {
					return fmt.Errorf("interface %s: the vpc peer-link cannot be a vpc or an orphan port too", p.Name)
				}
				link = p.Name
			}
		}
	}
	if d == nil {
		return nil
	}
	if d.ID < 1 || d.ID > 1000 {
		return fmt.Errorf("vpc domain must be 1-1000")
	}
	if d.Key != "" && (len(d.Key) < 8 || len(d.Key) > 128 || strings.ContainsAny(d.Key, " \t\r\n")) {
		return fmt.Errorf("vpc domain %d: key must be 8-128 characters without spaces", d.ID)
	}
	if d.RolePriority < 0 || d.RolePriority > 65535 || d.SystemPriority < 0 || d.SystemPriority > 65535 {
		return fmt.Errorf("vpc domain %d: priorities are 1-65535", d.ID)
	}
	if d.SystemMAC != "" {
		if err := unicastMAC(d.SystemMAC); err != nil {
			return fmt.Errorf("vpc domain %d: system-mac: %w", d.ID, err)
		}
	}
	if v := intOr(d.DelayRestore, vpcDefRestore); v < 0 || v > 3600 {
		return fmt.Errorf("vpc domain %d: delay restore must be 0-3600 seconds", d.ID)
	}
	if d.ReloadDelay != 0 && (d.ReloadDelay < 60 || d.ReloadDelay > 3600) {
		return fmt.Errorf("vpc domain %d: auto-recovery reload-delay must be 60-3600 seconds", d.ID)
	}
	if d.Track != 0 && !slices.ContainsFunc(c.Tracks, func(t TrackConfig) bool { return t.ID == d.Track }) {
		return fmt.Errorf("vpc domain %d: track %d is not configured", d.ID, d.Track)
	}
	if d.ExcludeSVIs != "" {
		if _, err := parseVLANList(d.ExcludeSVIs); err != nil {
			return fmt.Errorf("vpc domain %d: %w", d.ID, err)
		}
	}
	if k := d.Keepalive; k != nil {
		a, err := netip.ParseAddr(k.Destination)
		b, err2 := netip.ParseAddr(k.Source)
		if err != nil || err2 != nil || a.Is4() != b.Is4() || a == b {
			return fmt.Errorf("vpc domain %d: peer-keepalive needs two different addresses of one family", d.ID)
		}
		if k.Interval != 0 && (k.Interval < 400 || k.Interval > 10000) || k.Timeout != 0 && (k.Timeout < 3 || k.Timeout > 20) {
			return fmt.Errorf("vpc domain %d: peer-keepalive interval 400-10000 ms, timeout 3-20 s", d.ID)
		}
	}
	return c.validateVPCVLAN(d.controlVLAN())
}

// validateVPCVLAN keeps the VLAN the routers talk in for them alone. Only a configuration
// with a vPC domain has one.
func (c *Config) validateVPCVLAN(v int) error {
	if v < 2 || v > 4094 {
		return fmt.Errorf("vpc domain %d: peer-link control-vlan must be 2-4094", c.VPC.ID)
	}
	used := func(where string) error {
		return fmt.Errorf("%s: VLAN %d is reserved for the vpc peer link; use another VLAN here, or give vpc domain %d another one (peer-link control-vlan N, the same on both routers)", where, v, c.VPC.ID)
	}
	for _, ic := range c.Interfaces {
		if ic.Name == "vlan"+strconv.Itoa(v) {
			return used("interface " + ic.Name)
		}
	}
	if c.L2 == nil {
		return nil
	}
	for _, x := range c.L2.VLANs {
		if x.ID == v {
			return used("vlan " + strconv.Itoa(v))
		}
	}
	for i := range c.L2.Ports {
		p := &c.L2.Ports[i]
		if p.AccessVLAN == v || p.NativeVLAN == v || p.voiceID() == v {
			return used("interface " + p.Name)
		}
	}
	return nil
}

// ---------------------------------------------------------------- plan

// vpcLeg is a port-channel shared with the other router.
type vpcLeg struct {
	ID      int
	Port    string
	Members []string // that are not shut down
	Off     []string // the others: they stay down, and closed for when they come up again
	Reason  string   // why it is no vPC now; it is then an ordinary port-channel
	Hold    bool     // ... which must stay down: without LACP two of them would be a loop
}

// vpcPlan is what the engine runs. Comparable parts decide what an update touches.
type vpcPlan struct {
	Domain      int
	PeerLink    string
	LinkPorts   []string // ... and its member links, if it is a port-channel
	VLAN        int
	Down        []string   // interfaces the configuration shuts down: never brought up by vPC
	Src, Dst    netip.Addr // keepalive path
	VRF         string
	Interval    time.Duration
	Timeout     time.Duration
	Key         string
	Priority    int
	SystemMAC   string
	Restore     time.Duration
	Recover     time.Duration // of a running router whose peer went away; 0: never
	Reload      time.Duration // likewise, after a start without a peer
	Aging       time.Duration // of the MAC table
	Legs        []vpcLeg
	STP         string // the spanning tree mode, "" without one
	PeerSwitch  bool
	NoGraceful  bool
	Snoop       bool // IGMP and MLD snooping is on
	Track       int
	PeerGateway bool
	GwPorts     []vpcGwPort
	SVIs        []string   // shut on the secondary while the peer link is down
	Suspend     []string   // orphan ports shut then too
	Check       []vpcParam // to compare with the other router's
	Missing     []string   // VLANs of vPCs that the peer link does not carry
}

// planVPC returns the plan, or why the domain does nothing.
func planVPC(c *Config) (p vpcPlan, idle string) {
	d := c.VPC
	if d == nil {
		return p, "no \"vpc domain\""
	}
	p = vpcPlan{Domain: d.ID, VLAN: d.controlVLAN(), Key: d.Key, Priority: orInt(d.RolePriority, vpcDefPriority), SystemMAC: d.systemMAC(),
		Restore: time.Duration(intOr(d.DelayRestore, vpcDefRestore)) * time.Second}
	var link *L2Port
	if c.L2 != nil {
		for i := range c.L2.Ports {
			if c.L2.Ports[i].VPCPeerLink {
				link = &c.L2.Ports[i]
			}
		}
	}
	switch {
	case d.Key == "":
		return p, "no \"key\""
	case d.Keepalive == nil:
		return p, "no \"peer-keepalive\""
	case d.Keepalive.VRF != "" && !slices.ContainsFunc(c.VRFs, func(v VRFConfig) bool { return v.Name == d.Keepalive.VRF }):
		return p, "the keepalive's VRF " + d.Keepalive.VRF + " is not defined"
	case link == nil:
		return p, "no interface is the \"vpc peer-link\""
	case c.L2.STP != nil && !c.L2.engineSTP():
		return p, "the spanning tree is the kernel's (mode stp), which knows nothing of the other router: use mode rstp, rapid-pvst or mst"
	case link.Mode != "trunk":
		return p, "the peer link " + link.Name + " is not a trunk (switchport mode trunk)"
	}
	for i := range c.L2.Ports {
		m := &c.L2.Ports[i]
		if (m == link || m.ChannelGroup != 0 && channelDev(m.ChannelGroup) == link.Name) && slices.Contains(macsecPorts(c), m.Name) {
			return p, "MACsec is on " + m.Name + ", a link of the peer link"
		}
	}
	k := d.Keepalive
	p.Dst, _ = netip.ParseAddr(k.Destination)
	p.Src, _ = netip.ParseAddr(k.Source)
	p.VRF = k.VRF
	if c.L2.STP != nil {
		p.STP, p.PeerSwitch = c.L2.STP.Mode, d.PeerSwitch
	}
	p.NoGraceful, p.Snoop, p.Track, p.PeerGateway = d.NoGraceful, !c.L2.NoSnooping, d.Track, d.PeerGateway
	if d.PeerGateway {
		p.GwPorts = vpcGwPorts(c, link.Name)
	}
	p.Interval = time.Duration(orInt(k.Interval, vpcDefInterval)) * time.Millisecond
	p.Timeout = time.Duration(orInt(k.Timeout, vpcDefTimeout)) * time.Second
	if !d.NoAutoRecovery {
		p.Recover, p.Reload = 2*p.Timeout, time.Duration(orInt(d.ReloadDelay, vpcDefReload))*time.Second
	}
	for _, m := range c.L2.Ports {
		if m.ChannelGroup != 0 && channelDev(m.ChannelGroup) == link.Name {
			p.LinkPorts = append(p.LinkPorts, m.Name)
		}
	}
	slices.Sort(p.LinkPorts)
	p.PeerLink, p.Aging = link.Name, time.Duration(orInt(c.L2.MACAging, 300))*time.Second
	carried, _ := desiredVLANs(link)
	for _, ic := range c.Interfaces {
		m := sviRE.FindStringSubmatch(ic.Name)
		if m == nil || ic.Shutdown {
			continue
		}
		id := atoi(m[1])
		if _, ok := carried[id]; ok && !vlanInList(d.ExcludeSVIs, id) {
			p.SVIs = append(p.SVIs, ic.Name)
		}
	}
	for i := range c.L2.Ports {
		lp := &c.L2.Ports[i]
		if lp.VPCOrphan && !c.ifaceShutdown(lp.Name) {
			p.Suspend = append(p.Suspend, lp.Name)
		}
		if lp.VPC == 0 {
			continue
		}
		l := vpcLeg{ID: lp.VPC, Port: lp.Name}
		mode := ""
		var problem string
		for _, m := range c.L2.Ports {
			if m.ChannelGroup == 0 || channelDev(m.ChannelGroup) != lp.Name {
				continue
			}
			mode = m.ChannelMode
			if !c.ifaceShutdown(m.Name) && !c.ifaceShutdown(lp.Name) {
				l.Members = append(l.Members, m.Name)
			} else {
				l.Off = append(l.Off, m.Name)
			}
			if problem == "" {
				problem = vpcPortProblem(c, m.Name)
			}
		}
		if problem == "" {
			problem = vpcPortProblem(c, lp.Name)
		}
		switch {
		case mode == "on":
			l.Reason, l.Hold = "it needs LACP (channel-group mode active or passive)", true
		case !lp.isSwitchport():
			l.Reason = "it is not a switch port (switchport mode trunk or access)"
		case lp.EthernetSegment != 0:
			l.Reason = "it is an EVPN Ethernet segment"
		default:
			l.Reason = problem
		}
		slices.Sort(l.Members)
		slices.Sort(l.Off)
		p.Legs = append(p.Legs, l)
	}
	slices.SortFunc(p.Legs, func(a, b vpcLeg) int { return a.ID - b.ID })
	slices.Sort(p.SVIs)
	slices.Sort(p.Suspend)
	for _, ic := range c.Interfaces {
		if ic.Shutdown {
			p.Down = append(p.Down, ic.Name)
		}
	}
	slices.Sort(p.Down)
	p.Check, p.Missing = vpcParams(c, p), vpcMissing(c, p)
	return p, ""
}

// vpcPortProblem names a feature that admits single hosts on a port. The other router
// does not know what it has learned.
func vpcPortProblem(c *Config, port string) string {
	for i := range c.PortSecurity {
		if c.PortSecurity[i].Interface == port {
			return "port security is on " + port
		}
	}
	if slices.Contains(dot1xEnforced(c), port) {
		return "802.1X is on " + port
	}
	if slices.Contains(macsecPorts(c), port) { // our filters sit where frames are encrypted
		return "MACsec is on " + port
	}
	return ""
}

func vlanInList(list string, id int) bool {
	if list == "" {
		return false
	}
	ids, _ := parseVLANList(list)
	return slices.Contains(ids, id)
}

// vpcLegOf is the vPC of a port-channel that is one now; nil otherwise. The layer 2
// planner gives its bond the domain's LACP system.
func (c *Config) vpcLegOf(port string) *vpcLeg {
	if c.VPC == nil {
		return nil
	}
	p, idle := planVPC(c)
	if idle != "" {
		return nil
	}
	for i := range p.Legs {
		if p.Legs[i].Port == port && p.Legs[i].Reason == "" {
			return &p.Legs[i]
		}
	}
	return nil
}

// ---------------------------------------------------------------- grammar

func addVPCGrammar(g map[string]*cliNode) {
	g[modeGlobal].children = append(g[modeGlobal].children,
		kw("vpc", "Multichassis port-channels: two routers are one LACP system to a switch or server",
			kw("domain", "The pair of routers",
				param("<1-1000>", "Domain number, the same on both routers").enter(modeVPC).set(func(b *iosB, t []string) error {
					if b.c.VPC == nil {
						b.c.VPC = &VPCDomain{}
					}
					b.c.VPC.ID = atoi(t[2])
					return nil
				}).key(2))))
	num := func(f func(d *VPCDomain, n int)) func(b *iosB, t []string) error {
		return func(b *iosB, t []string) error { f(b.c.VPC, atoi(t[len(t)-1])); return nil }
	}
	keepalive := func(b *iosB, t []string) error {
		k := &VPCKeepalive{}
		for i := 1; i+1 < len(t); i += 2 {
			switch v := t[i+1]; t[i] {
			case "destination":
				k.Destination = v
			case "source":
				k.Source = v
			case "vrf":
				k.VRF = v
			case "interval":
				k.Interval = atoi(v)
			case "timeout":
				k.Timeout = atoi(v)
			}
		}
		if k.Timeout == vpcDefTimeout {
			k.Timeout = 0
		}
		if k.Interval == vpcDefInterval {
			k.Interval = 0
		}
		b.c.VPC.Keepalive = k
		return nil
	}
	timeout := func() *cliNode {
		return kw("timeout", "The peer is silent after this long", param("<3-20>", "Seconds (default 5)").set(keepalive).key(1))
	}
	interval := func() *cliNode {
		return kw("interval", "Time between two messages", param("<400-10000>", "Milliseconds (default 1000)", timeout()).set(keepalive).key(1))
	}
	source := func(help string) *cliNode {
		return kw("source", "This router's address", param(help, "Address",
			kw("vrf", "VRF of the path", param("WORD", "VRF name", interval(), timeout()).set(keepalive).key(1)),
			interval(), timeout()).set(keepalive).key(1))
	}
	g[modeVPC] = kw("", "",
		kw("peer-keepalive", "The second path to the other router, which must not use the peer link",
			kw("destination", "The other router's address",
				param("A.B.C.D", "IPv4 address", source("A.B.C.D")),
				param("X:X::X", "IPv6 address", source("X:X::X")))),
		kw("key", "Authenticates the routers to each other; the same on both, required",
			param("WORD", "8-128 characters").set(func(b *iosB, t []string) error { b.c.VPC.Key = t[1]; return nil })),
		kw("role", "Which router is the primary",
			kw("priority", "The lower one is primary when both start; there is no preemption",
				param("<1-65535>", "Priority (default 32667)").set(num(func(d *VPCDomain, n int) {
					d.RolePriority = n
					if n == vpcDefPriority {
						d.RolePriority = 0
					}
				})))),
		kw("system-mac", "LACP system ID of the pair, the same on both routers",
			param("H.H.H", "MAC address (default: from the domain number)").set(func(b *iosB, t []string) error {
				m, err := net.ParseMAC(t[1])
				if err != nil {
					return err
				}
				b.c.VPC.SystemMAC = m.String()
				return nil
			})),
		kw("system-priority", "LACP system priority of the pair, the same on both routers",
			param("<1-65535>", "Priority (default: lacp system-priority)").set(num(func(d *VPCDomain, n int) { d.SystemPriority = n }))),
		kw("delay", "Delays",
			kw("restore", "Keep the vPCs down after a start and after the peer link returns",
				param("<0-3600>", "Seconds (default 30)").set(num(func(d *VPCDomain, n int) {
					d.DelayRestore = &n
					if n == vpcDefRestore {
						d.DelayRestore = nil
					}
				})))),
		kw("auto-recovery", "Bring the vPCs up when the other router is gone (default)",
			kw("reload-delay", "How long to wait for the other router after a start",
				param("<60-3600>", "Seconds (default 240)").set(num(func(d *VPCDomain, n int) {
					d.ReloadDelay, d.NoAutoRecovery = n, false
					if n == vpcDefReload {
						d.ReloadDelay = 0
					}
				}))),
		).negatable().set(func(b *iosB, t []string) error { b.c.VPC.NoAutoRecovery = t[0] == "no"; return nil }).many(), // beside its delay
		kw("peer-switch", "Both routers are one bridge for the spanning tree, and both send its BPDUs").set(func(b *iosB, _ []string) error {
			b.c.VPC.PeerSwitch = true
			return nil
		}),
		kw("peer-gateway", "Route what is sent to the other router's MAC addresses, instead of passing it on").set(func(b *iosB, _ []string) error {
			b.c.VPC.PeerGateway = true
			return nil
		}),
		kw("track", "Leave the vPCs to the other router while a track object is down",
			param("<1-1000>", "Track object number").set(num(func(d *VPCDomain, n int) { d.Track = n }))),
		kw("graceful", "What happens to vPCs whose settings differ on the two routers",
			kw("consistency-check", "Only the secondary closes them (default); without it both do").
				negatable().set(func(b *iosB, t []string) error { b.c.VPC.NoGraceful = t[0] == "no"; return nil })),
		kw("dual-active", "While the peer link is down and the other router alive",
			kw("exclude", "What the secondary does not shut down",
				kw("interface-vlan", "VLAN interfaces",
					param("WORD", "VLAN IDs, e.g. 10,20,30-40").set(func(b *iosB, t []string) error {
						ids, err := parseVLANList(t[3])
						if err != nil {
							return err
						}
						b.c.VPC.ExcludeSVIs = formatVLANListOrNone(ids)
						return nil
					})))),
		kw("peer-link", "Settings of the peer link",
			kw("control-vlan", "VLAN the routers talk in, on the peer link only; the same on both, used for nothing else",
				param("<2-4094>", "VLAN ID (default 4094)").set(num(func(d *VPCDomain, n int) {
					d.ControlVLAN = n
					if n == vpcDefVLAN {
						d.ControlVLAN = 0
					}
				})))),
	)
	g[modeIf].children = append(g[modeIf].children, kw("vpc", "Multichassis port-channel",
		param("<1-1023>", "This port-channel is vPC N, together with the other router's vPC N").set(func(b *iosB, t []string) error {
			b.l2Port(b.iface).VPC = atoi(t[1])
			return nil
		}).key(1),
		kw("peer-link", "This trunk is the link to the other router").set(func(b *iosB, _ []string) error {
			b.l2Port(b.iface).VPCPeerLink = true
			return nil
		}),
		kw("orphan-port", "A port to a device that has a link to this router only",
			kw("suspend", "Shut it down when the secondary shuts its vPCs").set(func(b *iosB, _ []string) error {
				b.l2Port(b.iface).VPCOrphan = true
				return nil
			}))))
}

func vpcInterfaceLines(p L2Port) (out []string) {
	if p.VPC != 0 {
		out = append(out, fmt.Sprintf("vpc %d", p.VPC))
	}
	if p.VPCPeerLink {
		out = append(out, "vpc peer-link")
	}
	if p.VPCOrphan {
		out = append(out, "vpc orphan-port suspend")
	}
	return out
}

func renderVPC(c *Config, w func(depth int, f string, a ...any), sep func()) {
	d := c.VPC
	if d == nil {
		return
	}
	w(0, "vpc domain %d", d.ID)
	if k := d.Keepalive; k != nil {
		line := "peer-keepalive destination " + k.Destination + " source " + k.Source
		if k.VRF != "" {
			line += " vrf " + k.VRF
		}
		if k.Interval != 0 {
			line += " interval " + strconv.Itoa(k.Interval)
		}
		if k.Timeout != 0 {
			line += " timeout " + strconv.Itoa(k.Timeout)
		}
		w(1, "%s", line)
	}
	if d.Key != "" {
		w(1, "key %s", d.Key)
	}
	if d.RolePriority != 0 {
		w(1, "role priority %d", d.RolePriority)
	}
	if d.SystemMAC != "" {
		w(1, "system-mac %s", d.SystemMAC)
	}
	if d.SystemPriority != 0 {
		w(1, "system-priority %d", d.SystemPriority)
	}
	if d.PeerGateway {
		w(1, "peer-gateway")
	}
	if d.Track != 0 {
		w(1, "track %d", d.Track)
	}
	if d.DelayRestore != nil {
		w(1, "delay restore %d", *d.DelayRestore)
	}
	if d.NoAutoRecovery {
		w(1, "no auto-recovery")
	} else if d.ReloadDelay != 0 {
		w(1, "auto-recovery reload-delay %d", d.ReloadDelay)
	}
	if d.PeerSwitch {
		w(1, "peer-switch")
	}
	if d.NoGraceful {
		w(1, "no graceful consistency-check")
	}
	if d.ExcludeSVIs != "" {
		w(1, "dual-active exclude interface-vlan %s", d.ExcludeSVIs)
	}
	if d.ControlVLAN != 0 {
		w(1, "peer-link control-vlan %d", d.ControlVLAN)
	}
	sep()
}
