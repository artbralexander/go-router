package main

import (
	"fmt"
	"os"
	"sort"
	"strconv"
	"strings"
)

// Status of the layer 2 dataplane, read from sysfs, /proc/net/bonding and the bridge tool.

type l2Source struct {
	read func(path string) (string, error)
	list func(dir string) ([]string, error)
	run  l2Runner
}

func realL2Source() l2Source {
	return l2Source{
		read: func(p string) (string, error) { b, err := os.ReadFile(p); return strings.TrimSpace(string(b)), err },
		list: func(d string) ([]string, error) {
			ents, err := os.ReadDir(d)
			var out []string
			for _, e := range ents {
				out = append(out, e.Name())
			}
			return out, err
		},
		run: execRunner,
	}
}

type L2Status struct {
	VLANs    []VLANStatus    `json:"vlans"`
	Bridges  []BridgeStatus  `json:"bridges"`
	Ports    []L2PortStatus  `json:"ports"`
	MACs     []MACStatus     `json:"macs"`
	Channels []ChannelStatus `json:"channels"`
}

type VLANStatus struct {
	ID     int      `json:"id"`
	Name   string   `json:"name"`
	Ports  []string `json:"ports"`  // ports that carry the VLAN
	Active bool     `json:"active"` // the VLAN exists in the switch
}

type BridgeStatus struct {
	Name         string   `json:"name"`
	Kind         string   `json:"kind"` // switch or bridge-group
	STP          bool     `json:"stp"`
	Priority     int      `json:"priority"`
	BridgeID     string   `json:"bridge_id"`
	RootID       string   `json:"root_id"`
	RootPort     int      `json:"root_port"`
	RootCost     int      `json:"root_cost"`
	ForwardDelay int      `json:"forward_delay"` // seconds
	HelloTime    int      `json:"hello_time"`
	MaxAge       int      `json:"max_age"`
	Aging        int      `json:"aging"`
	TCN          bool     `json:"topology_change"`
	Protocol     string   `json:"protocol"` // ieee, rstp, rapid-pvst, mst or none
	Members      []string `json:"members"`
}

type L2PortStatus struct {
	Name      string `json:"name"`
	Bridge    string `json:"bridge"`
	Mode      string `json:"mode"` // access, trunk, bridge-group, ""
	Up        bool   `json:"up"`
	State     string `json:"state"` // forwarding, blocking, listening, learning, disabled
	Role      string `json:"role"`  // root, designated, alternate, disabled
	PortID    int    `json:"port_id"`
	Cost      int    `json:"cost"`
	Priority  int    `json:"priority"`
	Access    int    `json:"access_vlan,omitempty"`
	Native    int    `json:"native_vlan,omitempty"`
	VLANs     string `json:"vlans,omitempty"` // carried VLANs as a list
	PortFast  bool   `json:"portfast,omitempty"`
	Protected bool   `json:"protected,omitempty"`
	Edge      bool   `json:"edge,omitempty"`         // RSTP: operational edge port
	P2P       bool   `json:"p2p,omitempty"`          // RSTP: point-to-point link
	Legacy    bool   `json:"legacy,omitempty"`       // RSTP: the neighbor speaks 802.1D
	ErrDis    bool   `json:"err_disabled,omitempty"` // shut down by bpduguard
	RootInc   bool   `json:"root_inconsistent,omitempty"`
	// Inconsistent says why the spanning tree holds the port back: root, loop, pvid or type
	Inconsistent string `json:"inconsistent,omitempty"`
	Ring         bool   `json:"ring,omitempty"` // ring protection has the port, not spanning tree (erps_run.go)
}

type MACStatus struct {
	MAC    string `json:"mac"`
	VLAN   int    `json:"vlan"`
	Port   string `json:"port"`
	Bridge string `json:"bridge"`
	Static bool   `json:"static"`
}

type ChannelStatus struct {
	ID       int             `json:"id"`
	Dev      string          `json:"dev"`
	Protocol string          `json:"protocol"` // LACP, static
	Up       bool            `json:"up"`
	Members  []ChannelMember `json:"members"`
	// interfaces area: bonding details for "show etherchannel detail"
	Mode        string `json:"mode,omitempty"`   // kernel bonding mode (802.3ad, active-backup, ...)
	Active      string `json:"active,omitempty"` // currently active member (active-backup, tlb, alb)
	Primary     string `json:"primary,omitempty"`
	MIIMon      int    `json:"miimon,omitempty"`       // ms
	ARPInterval int    `json:"arp_interval,omitempty"` // ms
	ARPTargets  string `json:"arp_targets,omitempty"`
	MinLinks    int    `json:"min_links,omitempty"`
	LACPRate    string `json:"lacp_rate,omitempty"`
	SysPrio     int    `json:"system_priority,omitempty"`
}

type ChannelMember struct {
	Name    string `json:"name"`
	Bundled bool   `json:"bundled"`           // actively in the aggregate
	Partner string `json:"partner,omitempty"` // partner system MAC (LACP)
	Link    string `json:"link"`              // MII status
	// interfaces area
	Failures int    `json:"link_failures"`
	Speed    string `json:"speed,omitempty"`
	Duplex   string `json:"duplex,omitempty"`
}

// bondModeNames maps /proc/net/bonding's mode text to the kernel's mode name.
var bondModeNames = map[string]string{
	"IEEE 802.3ad Dynamic link aggregation": "802.3ad",
	"fault-tolerance (active-backup)":       "active-backup",
	"load balancing (xor)":                  "balance-xor",
	"load balancing (round-robin)":          "balance-rr",
	"fault-tolerance (broadcast)":           "broadcast",
	"transmit load balancing":               "balance-tlb",
	"adaptive load balancing":               "balance-alb",
}

var stpStates = map[string]string{"0": "disabled", "1": "listening", "2": "learning", "3": "forwarding", "4": "blocking"}

func atoiDef(s string) int { n, _ := strconv.ParseInt(strings.TrimSpace(s), 0, 64); return int(n) }

func collectL2(cfg *Config, src l2Source) L2Status {
	var st L2Status
	cfg = dot1xOverlay(cfg) // the VLANs of authorized hosts (dot1x_ports.go)
	l := cfg.L2
	if l == nil {
		l = &L2Config{}
	}
	var vlansOut map[string]map[int]vlanFlags
	if out, err := src.run("bridge", "-j", "vlan", "show"); err == nil {
		vlansOut, _ = parseBridgeVLANs(out)
	}

	// bridges: the switch and every bridge group
	type bsrc struct{ name, kind, protocol string }
	var bs []bsrc
	if l.needsSwitch(cfg) {
		proto := "none"
		if l.STP != nil {
			proto = map[string]string{"stp": "ieee", "rstp": "rstp", "rapid-pvst": "rapid-pvst", "mst": "mst"}[l.STP.Mode]
		}
		bs = append(bs, bsrc{switchBridge, "switch", proto})
	}
	for _, b := range l.Bridges {
		proto := "none"
		if b.STP {
			proto = "ieee"
		}
		bs = append(bs, bsrc{bridgeDev(b.ID), "bridge-group", proto})
	}
	portSeen := map[string]bool{}
	for _, b := range bs {
		base := "/sys/class/net/" + b.name + "/bridge/"
		rd := func(f string) string { s, _ := src.read(base + f); return s }
		bst := BridgeStatus{Name: b.name, Kind: b.kind, Protocol: b.protocol, STP: rd("stp_state") == "1" || rd("stp_state") == "2"}
		bst.Priority = atoiDef(rd("priority"))
		bst.BridgeID = rd("bridge_id")
		bst.RootID = rd("root_id")
		bst.RootPort = atoiDef(rd("root_port"))
		bst.RootCost = atoiDef(rd("root_path_cost"))
		// sysfs timers are in USER_HZ (1/100 s)
		bst.ForwardDelay, bst.HelloTime, bst.MaxAge = atoiDef(rd("forward_delay"))/100, atoiDef(rd("hello_time"))/100, atoiDef(rd("max_age"))/100
		bst.Aging = atoiDef(rd("ageing_time")) / 100
		bst.TCN = rd("topology_change") == "1"
		ports, _ := src.list("/sys/class/net/" + b.name + "/brif")
		sort.Strings(ports)
		rings := cfg.ERPS.ports()
		for _, p := range ports {
			bst.Members = append(bst.Members, p)
			pb := "/sys/class/net/" + b.name + "/brif/" + p + "/"
			prd := func(f string) string { s, _ := src.read(pb + f); return s }
			ps := L2PortStatus{Name: p, Bridge: b.name, State: stpStates[prd("state")], PortID: atoiDef(prd("port_no")),
				Cost: atoiDef(prd("path_cost")), Priority: atoiDef(prd("priority")), Protected: prd("isolated") == "1", Ring: b.name == switchBridge && rings[p]}
			if op, _ := src.read("/sys/class/net/" + p + "/operstate"); op == "up" || op == "unknown" {
				ps.Up = true
			}
			if cp := l.port(p); cp != nil {
				ps.PortFast = cp.PortFast
				switch {
				case cp.Mode == "trunk":
					ps.Mode, ps.Native = "trunk", cp.native()
					ps.VLANs = orStr(cp.Allowed, "all")
				case cp.pvlan():
					ps.Mode, ps.Access = cp.Mode, cp.access()
				case cp.isSwitchport():
					ps.Mode, ps.Access = "access", cp.access()
				case cp.BridgeGroup != 0:
					ps.Mode = "bridge-group"
				}
			}
			switch {
			case !bst.STP || ps.State == "disabled":
				ps.Role = "disabled"
				if !bst.STP && ps.State != "disabled" {
					ps.Role = "designated"
				}
			case bst.RootPort == ps.PortID && bst.RootPort != 0:
				ps.Role = "root"
			case ps.State == "blocking":
				ps.Role = "alternate"
			default:
				ps.Role = "designated"
			}
			st.Ports = append(st.Ports, ps)
			portSeen[p] = true
		}
		st.Bridges = append(st.Bridges, bst)
	}

	// VLANs: configured ones plus any a port carries
	vnames := map[int]string{}
	vports := map[int]map[string]bool{}
	for _, v := range l.VLANs {
		vnames[v.ID] = v.Name
		vports[v.ID] = map[string]bool{}
	}
	if _, ok := vports[1]; !ok && l.needsSwitch(cfg) {
		vports[1] = map[string]bool{}
		vnames[1] = "default"
	}
	for _, p := range st.Ports {
		if p.Bridge != switchBridge {
			continue
		}
		ids := vlansOut[p.Name]
		if len(ids) == 0 { // no kernel data: derive from the configuration
			if cp := l.port(p.Name); cp != nil {
				want, _ := desiredVLANs(cp)
				ids = want
			}
		}
		for id := range ids {
			if cp := l.port(p.Name); cp != nil && cp.Mode == "trunk" && cp.Allowed == "" && id != 1 && vports[id] == nil {
				continue // "all" trunks do not create VLANs
			}
			if vports[id] == nil {
				vports[id] = map[string]bool{}
			}
			vports[id][p.Name] = true
		}
	}
	var ids []int
	for id := range vports {
		ids = append(ids, id)
	}
	sort.Ints(ids)
	for _, id := range ids {
		v := VLANStatus{ID: id, Name: vnames[id], Active: true}
		for p := range vports[id] {
			v.Ports = append(v.Ports, p)
		}
		sort.Strings(v.Ports)
		if v.Name == "" {
			v.Name = fmt.Sprintf("VLAN%04d", id)
		}
		st.VLANs = append(st.VLANs, v)
	}

	// MAC table
	if out, err := src.run("bridge", "-j", "fdb", "show"); err == nil {
		fdb, _ := parseFDB(out)
		for _, e := range fdb {
			if e.Master != switchBridge && !bgIfRE.MatchString(e.Master) {
				continue
			}
			if e.State == "permanent" || e.MAC == "33:33:00:00:00:01" || strings.HasPrefix(e.MAC, "01:00:5e") || strings.HasPrefix(e.MAC, "33:33") {
				continue
			}
			st.MACs = append(st.MACs, MACStatus{MAC: e.MAC, VLAN: e.VLAN, Port: e.Dev, Bridge: e.Master, Static: e.State == "static"})
		}
		sort.Slice(st.MACs, func(i, j int) bool {
			a, b := st.MACs[i], st.MACs[j]
			if a.VLAN != b.VLAN {
				return a.VLAN < b.VLAN
			}
			return a.MAC < b.MAC
		})
	}

	// port-channels
	for _, ch := range l.Channels {
		dev := channelDev(ch.ID)
		cs := ChannelStatus{ID: ch.ID, Dev: dev, Protocol: "LACP"}
		txt, err := src.read("/proc/net/bonding/" + dev)
		if err == nil {
			cs = parseBonding(ch.ID, dev, txt)
		} else {
			for _, p := range l.Ports {
				if p.ChannelGroup == ch.ID {
					cs.Members = append(cs.Members, ChannelMember{Name: p.Name})
					if p.ChannelMode == "on" {
						cs.Protocol = "static"
					}
				}
			}
		}
		if op, _ := src.read("/sys/class/net/" + dev + "/operstate"); op == "up" {
			cs.Up = true
		}
		st.Channels = append(st.Channels, cs)
	}
	return st
}

// parseBonding reads /proc/net/bonding/poN.
func parseBonding(id int, dev, txt string) ChannelStatus {
	cs := ChannelStatus{ID: id, Dev: dev, Protocol: "static"}
	var cur *ChannelMember
	var aggs []string // aggregator of each member
	activeAgg := ""
	inActive, inPartner := false, false
	for _, ln := range strings.Split(txt, "\n") {
		k, v, ok := strings.Cut(ln, ":")
		if !ok {
			continue
		}
		k, v = strings.TrimSpace(k), strings.TrimSpace(v)
		switch k {
		case "Bonding Mode":
			if strings.Contains(v, "802.3ad") {
				cs.Protocol = "LACP"
			}
			cs.Mode = orStr(bondModeNames[v], v)
		case "Currently Active Slave":
			if v != "None" {
				cs.Active = v
			}
		case "Primary Slave":
			if f := strings.Fields(v); len(f) > 0 && f[0] != "None" {
				cs.Primary = f[0]
			}
		case "MII Polling Interval (ms)":
			cs.MIIMon = atoiDef(v)
		case "ARP Polling Interval (ms)":
			cs.ARPInterval = atoiDef(v)
		case "ARP IP target/s (n.n.n.n form)":
			cs.ARPTargets = v
		case "Min links":
			cs.MinLinks = atoiDef(v)
		case "LACP rate":
			cs.LACPRate = v
		case "System priority":
			if cur == nil {
				cs.SysPrio = atoiDef(v)
			}
		case "Link Failure Count":
			if cur != nil {
				cur.Failures = atoiDef(v)
			}
		case "Speed":
			if cur != nil {
				cur.Speed = v
			}
		case "Duplex":
			if cur != nil {
				cur.Duplex = v
			}
		case "Active Aggregator Info":
			inActive = true
		case "Slave Interface":
			cs.Members = append(cs.Members, ChannelMember{Name: v})
			aggs = append(aggs, "")
			cur = &cs.Members[len(cs.Members)-1]
			inActive, inPartner = false, false
		case "MII Status":
			if cur != nil {
				cur.Link = v
			}
		case "Aggregator ID":
			if cur != nil {
				aggs[len(aggs)-1] = v
			} else if inActive {
				activeAgg = v
			}
		case "details partner lacp pdu":
			inPartner = true
		case "details actor lacp pdu":
			inPartner = false
		case "system mac address":
			if inPartner && cur != nil {
				cur.Partner = v
			}
		}
	}
	for i := range cs.Members {
		m := &cs.Members[i]
		if cs.Protocol == "static" {
			m.Bundled = m.Link == "up"
		} else {
			m.Bundled = aggs[i] != "" && aggs[i] == activeAgg && m.Link == "up"
		}
	}
	return cs
}

// overlayRSTP replaces what sysfs reports for the switch bridge with the RSTP engine's own
// view: with user-space spanning tree the kernel knows port states but not roles.
func overlayRSTP(st *L2Status, rs *rstpStatus) {
	if rs == nil {
		return
	}
	for i := range st.Bridges {
		b := &st.Bridges[i]
		if b.Name != switchBridge {
			continue
		}
		b.STP, b.Protocol = true, "rstp"
		b.BridgeID, b.RootID = rs.BridgeID, rs.RootID
		b.RootPort, b.RootCost = rs.RootPortID, rs.RootCost
		b.HelloTime, b.MaxAge, b.ForwardDelay = rs.Hello, rs.MaxAge, rs.ForwardDelay
		b.TCN = rs.TCActive
		if n, err := strconv.ParseInt(strings.SplitN(rs.BridgeID, ".", 2)[0], 16, 32); err == nil {
			b.Priority = int(n)
		}
	}
	for i := range st.Ports {
		p := &st.Ports[i]
		if p.Bridge != switchBridge {
			continue
		}
		for _, rp := range rs.Ports {
			if rp.Name != p.Name {
				continue
			}
			p.State, p.Role = rp.State, rp.Role
			p.PortID, p.Priority, p.Cost = rp.No, rp.Priority, rp.Cost
			p.Edge, p.P2P, p.Legacy, p.ErrDis, p.RootInc = rp.Edge, rp.P2P, rp.Legacy, rp.ErrDisabled, rp.RootGuarded
			p.Inconsistent = rp.Inconsistent
		}
	}
}
