package main

import (
	"log/slog"
	"slices"
	"time"
)

// What the spanning tree engines share: RSTP (rstp.go), Rapid PVST+ (pvst.go, one RSTP
// engine per VLAN) and MSTP (mstp.go).

// stpFilterEdgeTx is how many BPDUs a port sends after link up before "portfast bpdufilter
// default" silences it, as on Cisco switches.
const stpFilterEdgeTx = 10

func (c rstpPortConf) p2p(full bool) bool {
	switch c.LinkType {
	case "point-to-point":
		return true
	case "shared":
		return false
	}
	return full
}

// guarded reports whether a BPDU error-disables the port. "bpduguard enable" does so on
// every port and the global default on edge ports; mode rstp has always applied both to
// edge ports only, and still does.
func (c rstpPortConf) guarded(edge bool) bool {
	return c.BPDUGuard && (edge || c.GuardAnyPort)
}

func stpGuardLog(port string) {
	slog.Warn("spanning tree: bpduguard error-disabled port", "proto", "stp", "port", port)
}

// stpStatus is what "show spanning-tree" prints for the switch bridge.
type stpStatus struct {
	Mode      string              `json:"mode"` // rstp, rapid-pvst or mst; empty when no engine runs
	Bridge    string              `json:"bridge,omitempty"`
	Region    *mstRegionStatus    `json:"region,omitempty"`
	Instances []stpInstanceStatus `json:"instances"`
	Defaults  *STPConf            `json:"settings,omitempty"`
	NoTree    string              `json:"vlans_without_tree,omitempty"` // rapid-pvst: "no spanning-tree vlan"
}

type mstRegionStatus struct {
	Name      string        `json:"name"`
	Revision  int           `json:"revision"`
	Digest    string        `json:"digest"`
	MaxHops   int           `json:"max_hops"`
	Instances []MSTInstance `json:"instances"`
}

// stpInstanceStatus is one tree: the common one (rstp), a VLAN's or an MST instance.
type stpInstanceStatus struct {
	Name     string `json:"name"` // sw0, VLAN0010, MST1
	ID       int    `json:"id"`
	VLANs    string `json:"vlans,omitempty"`
	BridgeID string `json:"bridge_id"` // priority (with the instance or VLAN), dot, MAC address
	RootID   string `json:"root_id"`
	RootCost int    `json:"root_cost"`
	RootPort string `json:"root_port,omitempty"`
	// RootPortNo is the kernel's port number
	RootPortNo       int             `json:"root_port_no,omitempty"`
	MasterPort       string          `json:"master_port,omitempty"`   // MST: the way out of the region
	RegionalRoot     string          `json:"regional_root,omitempty"` // MST0
	InternalCost     int             `json:"internal_cost,omitempty"` // MST0: to the regional root
	RemainingHops    int             `json:"remaining_hops,omitempty"`
	Hello            int             `json:"hello_time"`
	MaxAge           int             `json:"max_age"`
	ForwardDelay     int             `json:"forward_delay"`
	RootHello        int             `json:"root_hello_time"`
	RootMaxAge       int             `json:"root_max_age"`
	RootForwardDelay int             `json:"root_forward_delay"`
	TopoChanges      uint64          `json:"topology_changes"`
	TCActive         bool            `json:"topology_change,omitempty"`
	TCAgo            int             `json:"topology_change_ago,omitempty"` // seconds
	TCPort           string          `json:"topology_change_port,omitempty"`
	Ports            []stpPortStatus `json:"ports"`
}

type stpPortStatus struct {
	Name           string `json:"name"`
	No             int    `json:"no"`
	Priority       int    `json:"priority"`
	Cost           int    `json:"cost"`
	Role           string `json:"role"`  // root, designated, alternate, backup, master, disabled
	State          string `json:"state"` // forwarding, learning, blocking, disabled
	Edge           bool   `json:"edge,omitempty"`
	P2P            bool   `json:"p2p"`
	Legacy         bool   `json:"legacy,omitempty"`       // the neighbor speaks 802.1D
	Boundary       string `json:"boundary,omitempty"`     // MST: the other side is outside the region (STP, RSTP, MST)
	Inconsistent   string `json:"inconsistent,omitempty"` // root, loop, pvid, type
	ErrDisabled    bool   `json:"err_disabled,omitempty"`
	Filter         bool   `json:"bpdu_filter,omitempty"`
	RootGuard      bool   `json:"root_guard,omitempty"`
	LoopGuard      bool   `json:"loop_guard,omitempty"`
	BPDUGuard      bool   `json:"bpdu_guard,omitempty"`
	DesignRoot     string `json:"designated_root,omitempty"`
	DesignBr       string `json:"designated_bridge,omitempty"`
	DesignPort     int    `json:"designated_port,omitempty"`
	DesignCost     int    `json:"designated_cost"`
	FwdTimer       int    `json:"forward_timer"`
	AgeTimer       int    `json:"message_age_timer"`
	FwdTransitions uint64 `json:"forward_transitions"`
	RxBPDU         uint64 `json:"rx_bpdu"`
	TxBPDU         uint64 `json:"tx_bpdu"`
}

func (p *stpPortStatus) settings(c rstpPortConf) {
	p.RootGuard, p.LoopGuard, p.BPDUGuard = c.RootGuard, c.LoopGuard, c.BPDUGuard
}

// errDisabled are the error-disabled ports of a status.
func (st *stpStatus) errDisabled() []string {
	var out []string
	for _, i := range st.Instances {
		for _, p := range i.Ports {
			if p.ErrDisabled && !slices.Contains(out, p.Name) {
				out = append(out, p.Name)
			}
		}
	}
	return out
}

// ---- the parts of the RSTP engine beside the protocol of 802.1D

// speedCostShort is the 16 bit path cost of a link speed in Mb/s ("pathcost method short").
func speedCostShort(mbps int) uint32 {
	switch {
	case mbps <= 0:
		return 4
	case mbps < 100:
		return 100
	case mbps < 1000:
		return 19
	case mbps < 10000:
		return 4
	case mbps < 20000:
		return 2
	}
	return 1
}

func (p *rstpPort) setConf(conf rstpPortConf) {
	if conf.AdminEdge != p.conf.AdminEdge {
		p.operEdge = conf.AdminEdge
	}
	if conf.Filter != p.conf.Filter {
		p.filterTx = 0
	}
	if conf.RootGuard && !p.conf.RootGuard && p.infoIs == iReceived {
		p.infoIs, p.selected = iAged, false // the next BPDU meets the guard
	}
	p.conf = conf
	p.p2p = conf.p2p(p.full)
	if !conf.LoopGuard {
		p.loopIncons = false
	}
	if !conf.RootGuard {
		p.rootIncons = 0
	}
}

// clearLoop ends the loop-inconsistent state of a port that hears BPDUs again.
func (b *rstpBridge) clearLoop(p *rstpPort) {
	if p.loopIncons {
		p.loopIncons = false
		p.fdWhile = b.conf.Fwd
		slog.Info("spanning tree: loop guard unblocked port", "proto", "stp", "bridge", b.name, "port", p.name)
	}
}

// SetConf changes priority and timers in place.
func (b *rstpBridge) SetConf(conf rstpConf) {
	b.mu.Lock()
	defer b.mu.Unlock()
	conf.defaults()
	if conf == b.conf {
		return
	}
	b.conf = conf
	b.id = makeBridgeID(conf.Priority, [6]byte(b.id[2:]))
	for _, p := range b.ports {
		p.cost = b.pathCost(p)
		p.selected = false
	}
	b.run()
}

// with runs f on a port and lets the engine settle.
func (b *rstpBridge) with(port string, f func(p *rstpPort)) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if p := b.ports[port]; p != nil {
		f(p)
		b.run()
	}
}

// Recover brings an error-disabled port back.
func (b *rstpBridge) Recover(port string) {
	b.with(port, func(p *rstpPort) { p.errDisabled = false; b.refresh(p) })
}

// ErrDisable takes a port down as BPDU guard does.
func (b *rstpBridge) ErrDisable(port string) {
	b.with(port, func(p *rstpPort) { p.errDisabled = true; b.refresh(p) })
}

// DetectProtocols makes a port speak RSTP again until it hears 802.1D.
func (b *rstpBridge) DetectProtocols(port string) {
	b.with(port, func(p *rstpPort) { p.sendRSTP, p.mdelayWhile, p.newInfo = true, 0, true })
}

// Inconsistent holds a port back: kind is pvid (the neighbor's VLAN is not ours) or type (a
// trunk's BPDU on an access port). It ends when no such BPDU came for three hello times.
func (b *rstpBridge) Inconsistent(port, kind string) {
	b.with(port, func(p *rstpPort) {
		if p.vlanIncons != kind {
			slog.Warn("spanning tree: inconsistent "+map[string]string{"pvid": "peer VLAN", "type": "port type"}[kind]+", port blocked", "proto", "stp", "bridge", b.name, "port", port)
		}
		p.vlanIncons, p.pvidIncons = kind, 3*b.conf.Hello
	})
}

func (p *rstpPort) inconsistent() string {
	switch {
	case p.vlanIncons != "":
		return p.vlanIncons
	case p.loopIncons:
		return "loop"
	case p.rootIncons > 0:
		return "root"
	}
	return ""
}

// Instance is the engine's status as one spanning tree instance.
func (b *rstpBridge) Instance() stpInstanceStatus {
	b.mu.Lock()
	defer b.mu.Unlock()
	st := stpInstanceStatus{Name: b.name, BridgeID: b.id.String(), RootID: b.rootPV.root.String(), RootCost: int(b.rootPV.cost),
		Hello: b.conf.Hello, MaxAge: b.conf.MaxAge, ForwardDelay: b.conf.Fwd,
		RootHello: b.rootTimes.hello, RootMaxAge: b.rootTimes.maxAge, RootForwardDelay: b.rootTimes.fwd, TopoChanges: b.tcCount, TCPort: b.tcPort}
	if !b.tcTime.IsZero() {
		st.TCAgo = int(time.Since(b.tcTime).Seconds())
	}
	if b.rootPort != nil {
		st.RootPort, st.RootPortNo = b.rootPort.name, b.rootPort.conf.No
	}
	for _, n := range b.portNames() {
		p := b.ports[n]
		ps := stpPortStatus{Name: n, No: p.conf.No, Priority: int(p.id >> 8), Cost: int(p.cost), Role: p.role.String(),
			State: kstateNames[max(p.kstate, 0)], Edge: p.operEdge, P2P: p.p2p, Legacy: !p.sendRSTP, Inconsistent: p.inconsistent(),
			ErrDisabled: p.errDisabled, Filter: p.conf.Filter || p.conf.FilterEdge && p.operEdge,
			DesignRoot: p.portPV.root.String(), DesignBr: p.portPV.bridge.String(), DesignPort: int(p.portPV.port), DesignCost: int(p.portPV.cost),
			FwdTimer: p.fdWhile, AgeTimer: p.rcvdInfoFor, FwdTransitions: p.fwdTrans, RxBPDU: p.rx, TxBPDU: p.tx}
		ps.settings(p.conf)
		st.TCActive = st.TCActive || p.tcWhile != 0
		st.Ports = append(st.Ports, ps)
	}
	return st
}
