package main

import (
	"bytes"
	"fmt"
	"log/slog"
	"slices"
	"sort"
	"sync"
	"time"
)

// A Rapid Spanning Tree Protocol (IEEE 802.1D-2004 clause 17) engine for one bridge, in
// the common spanning tree (no per-VLAN instances). The engine is pure: it is driven by
// Receive, Tick and LinkChange and acts through an rstpIO, so the tests wire several
// engines into a network without a kernel.
//
// What follows the standard: priority vectors, port information (superior, repeated,
// inferior, agreement), role selection, the proposal/agreement handshake with sync, edge
// ports, point-to-point detection, topology change propagation, migration to and from
// legacy 802.1D bridges (configuration BPDUs and TCNs). What it simplifies: the
// re-root timers (rrWhile/reRoot) and the recent-backup timer are not used to delay
// designated ports, and disputes are not detected.

const (
	rstpMigrateTime = 3 // seconds a port stays in legacy mode after an 802.1D BPDU
	rstpEdgeDelay   = 3

	// kernel bridge port states
	kDisabled   = 0
	kLearning   = 2
	kForwarding = 3
	kBlocking   = 4
)

type rstpRole uint8

const (
	rDisabled rstpRole = iota
	rRoot
	rDesignated
	rAlternate
	rBackup
)

func (r rstpRole) String() string {
	return [...]string{"disabled", "root", "designated", "alternate", "backup"}[r]
}

type rstpInfo uint8

const (
	iDisabled rstpInfo = iota
	iAged
	iMine
	iReceived
)

// pvec is a spanning tree priority vector. Lower is better, compared field by field.
type pvec struct {
	root   bridgeID
	cost   uint32
	bridge bridgeID
	port   uint16
}

func (a pvec) cmp(b pvec) int {
	if c := bytes.Compare(a.root[:], b.root[:]); c != 0 {
		return c
	}
	if a.cost != b.cost {
		if a.cost < b.cost {
			return -1
		}
		return 1
	}
	if c := bytes.Compare(a.bridge[:], b.bridge[:]); c != 0 {
		return c
	}
	switch {
	case a.port < b.port:
		return -1
	case a.port > b.port:
		return 1
	}
	return 0
}

var worstPV = pvec{
	root:   bridgeID{0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff},
	cost:   0xffffffff,
	bridge: bridgeID{0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff},
	port:   0xffff,
}

// rtimes are the timer values a BPDU carries, in seconds.
type rtimes struct{ msgAge, maxAge, hello, fwd int }

type rstpConf struct {
	Priority uint16
	Hello    int
	Fwd      int
	MaxAge   int
	TxHold   int
	// ShortCost is "spanning-tree pathcost method short": the 16 bit costs of 802.1D-1998
	ShortCost bool
}

func (c *rstpConf) defaults() {
	if c.Priority == 0 {
		c.Priority = 32768
	}
	if c.Hello == 0 {
		c.Hello = 2
	}
	if c.Fwd == 0 {
		c.Fwd = 15
	}
	if c.MaxAge == 0 {
		c.MaxAge = 20
	}
	if c.TxHold == 0 {
		c.TxHold = 6
	}
}

type rstpPortConf struct {
	No        int // kernel port number, unique on the bridge
	Priority  int // 0-240 in steps of 16; 0 means 128, -1 means 0
	Cost      int // 0 means derive from the link speed
	AdminEdge bool
	BPDUGuard bool
	RootGuard bool

	GuardAnyPort bool // BPDU guard acts on ports that are not edge ports too
	LoopGuard    bool
	Filter       bool   // "bpdufilter enable": neither send nor read BPDUs
	FilterEdge   bool   // "portfast bpdufilter default": stop sending on edge ports
	LinkType     string // point-to-point or shared; empty follows the duplex

	stpPairPort // the port's part in a vPC domain (mlag_stp.go)
}

// rstpIO is how the engine acts on the world.
type rstpIO interface {
	Send(port string, bpdu []byte)
	SetState(port string, state int)
	Flush(port string)
}

type rstpPort struct {
	name string
	conf rstpPortConf
	id   uint16
	cost uint32

	linkUp      bool
	speed       int
	p2p         bool
	errDisabled bool
	rootIncons  int // seconds left in root-inconsistent state (root guard)
	loopIncons  bool
	pvidIncons  int    // seconds left in which the port is held because of vlanIncons
	vlanIncons  string // pvid or type (Rapid PVST+, pvst.go)
	full        bool
	filterTx    int // BPDUs sent since link up
	fwdTrans    uint64

	infoIs      rstpInfo
	portPV      pvec
	portTimes   rtimes
	designPV    pvec
	role        rstpRole
	selRole     rstpRole
	selected    bool
	updtInfo    bool
	proposed    bool
	proposing   bool
	agree       bool
	agreed      bool
	synced      bool
	sync        bool
	learn       bool
	forward     bool
	learning    bool
	forwarding  bool
	wasFwd      bool
	operEdge    bool
	sendRSTP    bool
	newInfo     bool
	tcAck       bool
	tcWhile     int
	fdWhile     int
	helloWhen   int
	rcvdInfoFor int
	mdelayWhile int
	txCount     int
	kstate      int

	adopt  map[int]int // states to start with, by tree (Adopt)
	edgeOK bool        // ... and whether it may still be an edge port
	frozen bool        // its information does not age (Freeze)

	rx, tx uint64
}

func (p *rstpPort) enabled() bool { return p.linkUp && !p.errDisabled }

type rstpBridge struct {
	mu    sync.Mutex
	name  string
	conf  rstpConf
	id    bridgeID
	io    rstpIO
	flush []string // ports to flush when the states are written (applyKernel)
	adopt map[string]stpAdopt
	waits bool // something waits for a shared port to be blocked (blocking)
	ports map[string]*rstpPort

	rootPV    pvec
	rootPort  *rstpPort
	rootTimes rtimes
	tcCount   uint64
	tcTime    time.Time
	tcPort    string
}

func newRSTPBridge(name string, conf rstpConf, mac [6]byte, io rstpIO) *rstpBridge {
	conf.defaults()
	return &rstpBridge{name: name, conf: conf, id: makeBridgeID(conf.Priority, mac), io: io, ports: map[string]*rstpPort{}}
}

// speedCost is the 802.1D-2004 long path cost for a link speed in Mb/s.
func speedCost(mbps int) uint32 {
	if mbps <= 0 {
		return 20000
	}
	c := 20000000 / mbps
	if c < 1 {
		c = 1
	}
	return uint32(c)
}

func (b *rstpBridge) portID(p *rstpPort) uint16 {
	prio := p.conf.Priority
	if prio == 0 {
		prio = 128
	}
	prio = max(prio, 0)
	return uint16(prio&0xf0)<<8 | uint16(p.conf.No&0xfff)
}

// AddPort starts running the protocol on a port. The link starts down; call LinkChange.
func (b *rstpBridge) AddPort(name string, conf rstpPortConf) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if p := b.ports[name]; p != nil {
		p.setConf(conf)
		p.id = b.portID(p)
		p.cost = b.pathCost(p)
		p.selected = false
		b.run()
		return
	}
	p := &rstpPort{name: name, conf: conf, sendRSTP: true, kstate: -1, full: true}
	p.p2p = conf.p2p(true)
	p.id = b.portID(p)
	p.cost = b.pathCost(p)
	p.portPV = worstPV
	p.adopt, p.edgeOK = b.adopt[name].states, b.adopt[name].edge
	delete(b.adopt, name)
	b.ports[name] = p
	b.run()
}

// RemovePort stops the protocol on a port that left the bridge.
func (b *rstpBridge) RemovePort(name string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if _, ok := b.ports[name]; !ok {
		return
	}
	delete(b.ports, name)
	for _, q := range b.ports {
		q.selected = false
	}
	b.run()
}

func (b *rstpBridge) pathCost(p *rstpPort) uint32 {
	if p.conf.Cost > 0 {
		return uint32(p.conf.Cost)
	}
	if b.conf.ShortCost {
		return speedCostShort(p.speed)
	}
	return speedCost(p.speed)
}

// LinkChange reports the carrier, speed and duplex of a port.
func (b *rstpBridge) LinkChange(name string, up bool, speedMbps int, full bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	p := b.ports[name]
	if p == nil {
		return
	}
	if p.speed != speedMbps || p.full != full {
		p.speed, p.full, p.p2p = speedMbps, full, p.conf.p2p(full)
		if c := b.pathCost(p); c != p.cost {
			p.cost = c
			for _, q := range b.ports {
				q.selected = false
			}
		}
	}
	if !up {
		p.adopt = nil
	}
	if p.linkUp != up {
		p.linkUp = up
		if !up {
			p.errDisabled = false // a bounce clears an error-disabled port
		}
		b.refresh(p)
	}
	b.run()
}

// refresh applies a change of the port's enabled state.
func (b *rstpBridge) refresh(p *rstpPort) {
	switch {
	case !p.enabled() && p.infoIs != iDisabled:
		p.infoIs = iDisabled
		p.portPV = worstPV
		p.selected = false
		p.learn, p.forward = false, false
		p.tcWhile = 0
		p.proposed, p.proposing, p.agree, p.agreed = false, false, false, false
		p.newInfo = false
		p.loopIncons, p.pvidIncons, p.vlanIncons = false, 0, ""
	case p.enabled() && p.infoIs == iDisabled:
		p.infoIs = iAged
		p.selected = false
		p.sendRSTP = true
		p.mdelayWhile = 0
		p.operEdge = p.conf.AdminEdge
		p.filterTx = 0
		p.fdWhile = b.conf.Fwd
		p.helloWhen = 0
		p.synced, p.sync = false, false
		if p.adopt != nil {
			p.operEdge = p.operEdge && p.edgeOK
			if p.adopt[0] == kForwarding {
				p.learn, p.forward, p.learning, p.forwarding, p.wasFwd = true, true, true, true, true
				p.fdWhile, p.kstate = 0, kForwarding
			}
			p.adopt = nil
		}
	}
}

// Receive handles one BPDU (the bytes after the LLC header) that arrived on a port.
func (b *rstpBridge) Receive(name string, raw []byte) {
	b.mu.Lock()
	defer b.mu.Unlock()
	p := b.ports[name]
	if p == nil || !p.enabled() || p.conf.Filter {
		return
	}
	m, err := DecodeBPDU(raw)
	if err != nil {
		return
	}
	p.rx++
	b.rcv(p, m)
	b.run()
}

func secs(v uint16) int { return int(v >> 8) }

func (b *rstpBridge) rcv(p *rstpPort, m *BPDU) {
	if p.conf.guarded(p.operEdge) {
		stpGuardLog(p.name)
		p.errDisabled = true
		b.refresh(p)
		return
	}
	p.operEdge = false
	b.clearLoop(p)
	if m.Type == bpduTCN {
		if p.role == rDesignated {
			p.tcAck = true
			p.newInfo = true
			b.topologyChangeFrom(p)
		}
		return
	}
	legacy := m.Type == bpduConfig
	if legacy {
		p.sendRSTP = false
		p.mdelayWhile = rstpMigrateTime
	} else if !p.sendRSTP && p.mdelayWhile == 0 {
		p.sendRSTP = true
	}
	mt := rtimes{msgAge: secs(m.MsgAge), maxAge: secs(m.MaxAge), hello: secs(m.Hello), fwd: secs(m.Fwd)}
	if mt.hello == 0 {
		mt.hello = b.conf.Hello
	}
	if mt.maxAge > 0 && mt.msgAge >= mt.maxAge {
		return // the information is too old to use
	}
	mpv := pvec{root: m.Root, cost: m.Cost, bridge: m.Bridge, port: m.Port}
	role := bpduRoleDesig
	if !legacy {
		role = m.Role()
	}
	if role == bpduRoleDesig {
		base := p.portPV
		if p.infoIs != iReceived && p.infoIs != iMine {
			base = worstPV
		}
		c := mpv.cmp(base)
		same := p.infoIs == iReceived && mpv.bridge == p.portPV.bridge && mpv.port == p.portPV.port
		switch {
		case c < 0 || (same && (c != 0 || mt != p.portTimes)):
			// what this port would say as designated port, which is what root guard insists on
			if own := (pvec{root: b.rootPV.root, cost: b.rootPV.cost, bridge: b.id, port: p.id}); p.conf.RootGuard && mpv.bridge != b.id && mpv.cmp(own) < 0 {
				if p.rootIncons == 0 {
					slog.Warn("rstp: root guard blocked a superior BPDU", "proto", "stp", "port", p.name, "root", mpv.root.String())
				}
				p.rootIncons = 3 * b.conf.Hello
				return
			}
			if p.infoIs != iReceived || mpv != p.portPV {
				p.agree = false
			}
			p.agreed, p.proposing = false, false
			if !legacy && m.Flags&bpduFlagProposal != 0 {
				p.proposed = true
			}
			p.portPV, p.portTimes, p.infoIs = mpv, mt, iReceived
			p.rcvdInfoFor = 3 * mt.hello
			p.selected = false
			b.recordTC(p, m)
		case c == 0 && mt == p.portTimes:
			if !legacy && m.Flags&bpduFlagProposal != 0 {
				p.proposed = true
			}
			p.rcvdInfoFor = 3 * mt.hello
			b.recordTC(p, m)
		default:
			// inferior designated information: answer with our own
			if p.role == rDesignated {
				p.newInfo = true
			}
		}
		return
	}
	// information from a root, alternate or backup port: not from a designated port
	if mpv.cmp(p.designPV) >= 0 {
		if !legacy && m.Flags&bpduFlagAgreement != 0 && p.p2p {
			p.agreed, p.proposing = true, false
		} else {
			p.agreed = false
		}
		b.recordTC(p, m)
	}
}

// recordTC handles the topology change flags of a received BPDU.
func (b *rstpBridge) recordTC(p *rstpPort, m *BPDU) {
	if m.Flags&bpduFlagTCAck != 0 && p.role == rRoot {
		p.tcWhile = 0
	}
	if m.Flags&bpduFlagTC != 0 {
		b.topologyChangeFrom(p)
	}
}

// topologyChangeFrom propagates a topology change learned on port from to every other
// port that can forward, flushing what they learned.
func (b *rstpBridge) topologyChangeFrom(from *rstpPort) {
	for _, q := range b.ports {
		if q == from || q.operEdge || (q.role != rRoot && q.role != rDesignated) {
			continue
		}
		b.newTcWhile(q)
		b.flush = append(b.flush, q.name)
	}
}

func (b *rstpBridge) newTcWhile(p *rstpPort) {
	if p.tcWhile != 0 {
		return
	}
	if p.sendRSTP {
		p.tcWhile = b.conf.Hello + 1
	} else {
		p.tcWhile = b.rootTimes.maxAge + b.rootTimes.fwd
		if p.tcWhile == 0 {
			p.tcWhile = b.conf.MaxAge + b.conf.Fwd
		}
	}
	p.newInfo = true
}

// Tick advances every timer by one second.
func (b *rstpBridge) Tick() {
	b.mu.Lock()
	defer b.mu.Unlock()
	dec := func(v *int) bool {
		if *v > 0 {
			*v--
			return *v == 0
		}
		return false
	}
	names := b.portNames()
	for _, n := range names {
		p := b.ports[n]
		p.txCount = 0
		if !p.enabled() {
			continue
		}
		dec(&p.fdWhile)
		dec(&p.mdelayWhile)
		dec(&p.tcWhile)
		if dec(&p.pvidIncons) {
			slog.Info("spanning tree: port consistent again", "proto", "stp", "bridge", b.name, "port", p.name, "was", p.vlanIncons)
			p.vlanIncons = ""
			p.fdWhile = b.conf.Fwd
		}
		if dec(&p.rootIncons) {
			p.selected = false
		}
		if p.rcvdInfoFor > 0 && !p.frozen && dec(&p.rcvdInfoFor) && p.infoIs == iReceived {
			p.infoIs = iAged
			p.selected = false
			if p.conf.LoopGuard && p.role != rDesignated && p.role != rDisabled {
				p.loopIncons = true
				slog.Warn("spanning tree: loop guard blocked port", "proto", "stp", "bridge", b.name, "port", p.name)
			}
			slog.Info("rstp: port information aged out", "proto", "stp", "port", p.name)
		}
		if dec(&p.helloWhen) || p.helloWhen == 0 {
			p.helloWhen = b.conf.Hello
			if p.role == rDesignated || (p.role == rRoot && p.tcWhile != 0) {
				p.newInfo = true
			}
		}
	}
	b.run()
}

func (b *rstpBridge) portNames() []string {
	names := make([]string, 0, len(b.ports))
	for n := range b.ports {
		names = append(names, n)
	}
	sort.Strings(names)
	return names
}

// run executes the state machines until nothing changes, then transmits.
func (b *rstpBridge) run() {
	names := b.portNames()
	for range 4 { // again when something waited for a state that is written now
		b.waits = false
		b.settle(names)
		if !b.applyKernel(names) || !b.waits {
			break
		}
	}
	for _, n := range names {
		b.transmit(b.ports[n])
	}
}

func (b *rstpBridge) settle(names []string) {
	for iter := 0; iter < 200; iter++ {
		changed := false
		for _, n := range names {
			if !b.ports[n].selected {
				b.updtRolesTree(names)
				changed = true
				break
			}
		}
		for _, n := range names {
			p := b.ports[n]
			if p.selected && p.updtInfo {
				b.update(p)
				changed = true
			}
		}
		for _, n := range names {
			p := b.ports[n]
			if p.selected && !p.updtInfo && b.prt(p, names) {
				changed = true
			}
		}
		for _, n := range names {
			if b.pst(b.ports[n]) {
				changed = true
			}
		}
		if !changed {
			break
		}
	}
}

// updtRolesTree selects the root port and every port's role.
func (b *rstpBridge) updtRolesTree(names []string) {
	best := pvec{root: b.id, cost: 0, bridge: b.id, port: 0}
	var rp *rstpPort
	var bestRx uint16
	for _, n := range names {
		p := b.ports[n]
		if p.infoIs != iReceived || p.portPV.bridge == b.id || p.conf.PeerLink {
			continue
		}
		v := p.portPV
		v.cost += p.cost
		c := v.cmp(best)
		if c < 0 || (c == 0 && rp != nil && p.id < bestRx) {
			best, rp, bestRx = v, p, p.id
		}
	}
	for _, n := range names {
		// the peer link of a vPC domain costs nothing, and is the way to the root unless this
		// router has a better one: of two that are as good, the other end decides alike
		p := b.ports[n]
		if own := (pvec{root: best.root, cost: best.cost, bridge: b.id, port: p.id}); p.conf.PeerLink && p.infoIs == iReceived && p.portPV.cmp(own) < 0 {
			best, rp = p.portPV, p
		}
	}
	oldRoot := b.rootPort
	b.rootPV, b.rootPort = best, rp
	if rp != nil {
		b.rootTimes = rp.portTimes
	} else {
		b.rootTimes = rtimes{0, b.conf.MaxAge, b.conf.Hello, b.conf.Fwd}
	}
	if oldRoot != rp {
		if rp != nil {
			slog.Info("rstp: root port", "proto", "stp", "bridge", b.name, "port", rp.name, "root", best.root.String(), "cost", best.cost)
		} else {
			slog.Info("rstp: this bridge is the root", "proto", "stp", "bridge", b.name, "id", b.id.String())
		}
	}
	for _, n := range names {
		p := b.ports[n]
		p.designPV = pvec{root: b.rootPV.root, cost: b.rootPV.cost, bridge: b.id, port: p.id}
		switch p.infoIs {
		case iDisabled:
			p.selRole = rDisabled
		case iAged:
			p.selRole, p.updtInfo = rDesignated, true
		case iMine:
			p.selRole = rDesignated
			if p.portPV != p.designPV {
				p.updtInfo = true
			}
		case iReceived:
			switch {
			case p == rp:
				p.selRole, p.updtInfo = rRoot, false
			case p.designPV.cmp(p.portPV) < 0:
				p.selRole, p.updtInfo = rDesignated, true
			case p.portPV.bridge != b.id || p.conf.PeerLink:
				p.selRole, p.updtInfo = rAlternate, false
			default:
				p.selRole, p.updtInfo = rBackup, false
			}
		}
		p.selected = true
	}
}

// update makes the port's recorded information the one this bridge advertises.
func (b *rstpBridge) update(p *rstpPort) {
	same := p.infoIs == iMine && p.designPV.cmp(p.portPV) <= 0
	p.proposing, p.proposed = false, false
	p.agreed = p.agreed && same
	p.synced = p.synced && p.agreed
	p.portPV = p.designPV
	p.portTimes = b.rootTimes
	p.updtInfo = false
	p.infoIs = iMine
	p.rcvdInfoFor = 0
	p.newInfo = true
}

func (b *rstpBridge) setSyncTree() {
	for _, q := range b.ports {
		q.sync = true
	}
}

func (b *rstpBridge) allSynced() bool {
	for _, q := range b.ports {
		if !q.selected || q.role != q.selRole {
			return false
		}
		if q.role != rRoot && !q.synced {
			return false
		}
		if q.conf.Leg && !q.forward && !q.learn && (q.kstate == kForwarding || q.kstate == kLearning || stpBusy(b.io, q.name, 0)) {
			b.waits = true // the other router's half may still forward
			return false
		}
	}
	return true
}

// prt runs the port role transitions and reports whether anything changed.
func (b *rstpBridge) prt(p *rstpPort, names []string) bool {
	ch := false
	set := func(dst *bool, v bool) {
		if *dst != v {
			*dst = v
			ch = true
		}
	}
	setInt := func(dst *int, v int) {
		if *dst != v {
			*dst = v
			ch = true
		}
	}
	if p.role != p.selRole {
		old := p.role
		p.role = p.selRole
		ch = true
		slog.Debug("rstp: port role", "proto", "stp", "port", p.name, "from", old.String(), "to", p.role.String())
		if p.role != rDesignated {
			p.proposing = false
		}
		if p.role != rRoot && p.role != rAlternate && p.role != rBackup {
			p.agree = false
		}
		switch p.role {
		case rDisabled, rAlternate, rBackup:
			p.learn, p.forward = false, false
			p.tcWhile = 0
			if p.role != rDisabled {
				p.fdWhile = b.conf.Fwd
			} else {
				p.fdWhile = b.conf.MaxAge
			}
			p.synced, p.sync = true, false
		case rRoot:
			// a new root port: every other port must be synced (discarding or edge) before
			// the bridge agrees to the new path, or a loop could form through it
			p.agree = false
			b.setSyncTree()
		}
	}
	switch p.role {
	case rDisabled:
		set(&p.synced, true)
		set(&p.sync, false)
	case rRoot:
		if p.pvidIncons > 0 { // until its information ages out and the port turns designated
			if p.learn || p.forward {
				p.learn, p.forward = false, false
				ch = true
			}
			set(&p.synced, true)
			set(&p.sync, false)
			break
		}
		if p.proposed && !p.agree {
			b.setSyncTree()
			p.proposed = false
			ch = true
		}
		if (b.allSynced() && !p.agree) || (p.proposed && p.agree) {
			p.proposed, p.sync, p.agree, p.newInfo = false, false, true, true
			ch = true
		}
		if !p.learn && (p.fdWhile == 0 || (p.sendRSTP && p.agree)) {
			p.learn = true
			p.fdWhile = b.conf.Fwd
			ch = true
		}
		if p.learn && !p.forward && (p.fdWhile == 0 || (p.sendRSTP && p.agree)) {
			p.forward = true
			p.fdWhile = 0
			ch = true
		}
		set(&p.synced, true)
		set(&p.sync, false)
	case rDesignated:
		if p.rootIncons > 0 || p.loopIncons || p.pvidIncons > 0 {
			// root guard: advertise but never forward while superior BPDUs arrive; loop
			// guard: until a BPDU arrives again; Rapid PVST+: while the VLANs do not match
			if p.learn || p.forward {
				p.learn, p.forward = false, false
				ch = true
			}
			set(&p.synced, true)
			set(&p.sync, false)
			break
		}
		if !p.forward && !p.agreed && !p.proposing && !p.operEdge {
			p.proposing = true
			p.newInfo = true
			ch = true
		}
		if (!p.learning && !p.forwarding && !p.synced) || (p.agreed && !p.synced) || (p.operEdge && !p.synced) || (p.sync && p.synced) {
			p.synced, p.sync = true, false
			ch = true
		}
		if p.sync && !p.synced && !p.operEdge && (p.learn || p.forward) {
			p.learn, p.forward = false, false
			p.fdWhile = b.conf.Fwd
			ch = true
		}
		if (p.fdWhile == 0 || p.agreed || p.operEdge) && !p.sync && !p.learn {
			p.learn = true
			p.fdWhile = b.conf.Fwd
			ch = true
		}
		if (p.fdWhile == 0 || p.agreed || p.operEdge) && !p.sync && p.learn && !p.forward {
			p.forward = true
			p.fdWhile = 0
			p.agreed = p.sendRSTP
			ch = true
		}
	case rAlternate, rBackup:
		if p.learn || p.forward {
			p.learn, p.forward = false, false
			ch = true
		}
		setInt(&p.fdWhile, b.conf.Fwd)
		set(&p.synced, true)
		set(&p.sync, false)
		if p.role == rAlternate {
			if p.proposed && !p.agree {
				b.setSyncTree()
				p.proposed = false
				ch = true
			}
			if (b.allSynced() && !p.agree) || (p.proposed && p.agree) {
				p.proposed, p.agree, p.newInfo = false, true, true
				ch = true
			}
		}
	}
	return ch
}

// pst applies learn/forward to the learning/forwarding states, and detects topology
// changes (a port that starts forwarding) and flushes (a port that stops).
func (b *rstpBridge) pst(p *rstpPort) bool {
	ch := false
	if p.learn != p.learning {
		p.learning = p.learn
		ch = true
	}
	if p.forward != p.forwarding {
		p.forwarding = p.forward
		ch = true
	}
	if p.forwarding && !p.wasFwd {
		p.wasFwd = true
		slog.Info("rstp: port forwarding", "proto", "stp", "bridge", b.name, "port", p.name, "role", p.role.String())
		if !p.operEdge && (p.role == rRoot || p.role == rDesignated) {
			b.tcCount, b.tcTime, b.tcPort = b.tcCount+1, time.Now(), p.name
			p.fwdTrans++
			b.newTcWhile(p)
			b.topologyChangeFrom(p)
		}
	} else if !p.forwarding && p.wasFwd {
		p.wasFwd = false
		slog.Info("rstp: port left forwarding", "proto", "stp", "bridge", b.name, "port", p.name, "role", p.role.String())
		b.flush = append(b.flush, p.name)
	}
	return ch
}

// transmit sends a BPDU if the port has news and has not used up its hold count.
func (b *rstpBridge) transmit(p *rstpPort) {
	if !p.enabled() || !p.selected || p.updtInfo || !p.newInfo || p.role == rDisabled || p.conf.Filter {
		return
	}
	if p.txCount >= b.conf.TxHold {
		return
	}
	var times rtimes
	if b.rootPort == nil {
		times = rtimes{0, b.conf.MaxAge, b.conf.Hello, b.conf.Fwd}
	} else {
		times = b.rootTimes
		times.msgAge++
		if times.msgAge >= times.maxAge {
			p.newInfo = false
			return
		}
	}
	p.newInfo = false
	bp := &BPDU{Root: p.designPV.root, Cost: p.designPV.cost, Bridge: b.id, Port: p.id,
		MsgAge: uint16(times.msgAge) << 8, MaxAge: uint16(times.maxAge) << 8, Hello: uint16(times.hello) << 8, Fwd: uint16(times.fwd) << 8}
	if !p.sendRSTP {
		switch p.role {
		case rRoot:
			if p.tcWhile == 0 {
				return
			}
			bp = &BPDU{Type: bpduTCN}
		case rDesignated:
			bp.Type = bpduConfig
			if p.tcWhile != 0 {
				bp.Flags |= bpduFlagTC
			}
			if p.tcAck {
				bp.Flags |= bpduFlagTCAck
				p.tcAck = false
			}
		default:
			return
		}
	} else {
		bp.Type, bp.Version = bpduRST, 2
		switch p.role {
		case rRoot:
			bp.SetRole(bpduRoleRoot)
		case rDesignated:
			bp.SetRole(bpduRoleDesig)
		default:
			bp.SetRole(bpduRoleAltBackup)
		}
		if p.proposing && p.role == rDesignated {
			bp.Flags |= bpduFlagProposal
		}
		if p.learning {
			bp.Flags |= bpduFlagLearning
		}
		if p.forwarding {
			bp.Flags |= bpduFlagForward
		}
		if p.agree && p.role != rDesignated {
			bp.Flags |= bpduFlagAgreement
		}
		if p.tcWhile != 0 && (p.role == rRoot || p.role == rDesignated) {
			bp.Flags |= bpduFlagTC
		}
	}
	if p.conf.FilterEdge && p.operEdge {
		if p.filterTx >= stpFilterEdgeTx {
			return
		}
		p.filterTx++
	}
	p.txCount++
	p.tx++
	b.io.Send(p.name, EncodeBPDU(bp))
}

// applyKernel writes the states: first the ports that stop forwarding, then those that
// start, so that there is no loop in between. It comes before the BPDUs, since an agreement
// promises that the other ports block, and what ports learned is flushed last: a frame that
// arrives between a flush and the block teaches the bridge an address behind a port that no
// longer forwards, and the host is lost until the entry ages out.
//
// It reports whether a state has changed.
func (b *rstpBridge) applyKernel(names []string) bool {
	changed := b.setStates(names, false) + b.setStates(names, true)
	slices.Sort(b.flush)
	for _, n := range slices.Compact(b.flush) {
		b.io.Flush(n)
	}
	b.flush = nil
	return changed > 0
}

func (b *rstpBridge) setStates(names []string, forward bool) (changed int) {
	for _, n := range names {
		p := b.ports[n]
		if p.adopt != nil {
			continue // it keeps what it has until its link is known
		}
		want := kBlocking
		switch {
		case !p.enabled() || p.role == rDisabled:
			want = kDisabled
		case p.forwarding:
			want = kForwarding
		case p.learning:
			want = kLearning
		}
		if want != p.kstate && (want == kForwarding) == forward {
			p.kstate = want
			b.io.SetState(p.name, want)
			changed++
		}
	}
	return changed
}

// ---- status

type rstpPortStatus struct {
	Name         string `json:"name"`
	No           int    `json:"no"`
	PortID       int    `json:"port_id"`
	Priority     int    `json:"priority"`
	Cost         int    `json:"cost"`
	Role         string `json:"role"`
	State        string `json:"state"`
	Edge         bool   `json:"edge"`
	P2P          bool   `json:"p2p"`
	Legacy       bool   `json:"legacy,omitempty"` // talking 802.1D to this neighbor
	ErrDisabled  bool   `json:"err_disabled,omitempty"`
	RootGuarded  bool   `json:"root_inconsistent,omitempty"`
	Inconsistent string `json:"inconsistent,omitempty"`
	DesignRoot   string `json:"designated_root,omitempty"`
	DesignBr     string `json:"designated_bridge,omitempty"`
	DesignCost   int    `json:"designated_cost,omitempty"`
	RxBPDU       uint64 `json:"rx_bpdu"`
	TxBPDU       uint64 `json:"tx_bpdu"`
}

type rstpStatus struct {
	Running      bool             `json:"running"`
	BridgeID     string           `json:"bridge_id"`
	RootID       string           `json:"root_id"`
	RootCost     int              `json:"root_cost"`
	RootPort     string           `json:"root_port,omitempty"`
	RootPortID   int              `json:"root_port_id"`
	Hello        int              `json:"hello_time"`
	MaxAge       int              `json:"max_age"`
	ForwardDelay int              `json:"forward_delay"`
	TopoChanges  uint64           `json:"topology_changes"`
	TCActive     bool             `json:"topology_change"`
	Ports        []rstpPortStatus `json:"ports"`
}

var kstateNames = map[int]string{kDisabled: "disabled", kLearning: "learning", kForwarding: "forwarding", kBlocking: "blocking"}

func (b *rstpBridge) Status() rstpStatus {
	b.mu.Lock()
	defer b.mu.Unlock()
	st := rstpStatus{Running: true, BridgeID: b.id.String(), RootID: b.rootPV.root.String(), RootCost: int(b.rootPV.cost),
		Hello: b.rootTimes.hello, MaxAge: b.rootTimes.maxAge, ForwardDelay: b.rootTimes.fwd, TopoChanges: b.tcCount}
	if b.rootPort != nil {
		st.RootPort = b.rootPort.name
		st.RootPortID = b.rootPort.conf.No
	}
	for _, n := range b.portNames() {
		p := b.ports[n]
		ks := p.kstate
		if ks < 0 {
			ks = kDisabled
		}
		ps := rstpPortStatus{Name: p.name, No: p.conf.No, PortID: int(p.id), Priority: int(p.id >> 8), Cost: int(p.cost), Role: p.role.String(),
			State: kstateNames[ks], Edge: p.operEdge, P2P: p.p2p, Legacy: !p.sendRSTP, ErrDisabled: p.errDisabled, RootGuarded: p.rootIncons > 0, Inconsistent: p.inconsistent(),
			RxBPDU: p.rx, TxBPDU: p.tx}
		if p.infoIs == iReceived {
			ps.DesignRoot, ps.DesignBr, ps.DesignCost = p.portPV.root.String(), p.portPV.bridge.String(), int(p.portPV.cost)
		}
		if p.tcWhile != 0 {
			st.TCActive = true
		}
		st.Ports = append(st.Ports, ps)
	}
	return st
}

func (s rstpStatus) String() string { return fmt.Sprintf("rstp root %s via %s", s.RootID, s.RootPort) }
