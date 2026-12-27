package main

import (
	"bytes"
	"cmp"
	"log/slog"
	"slices"
	"sort"
	"strconv"
	"sync"
	"time"
)

// A Multiple Spanning Tree Protocol engine (IEEE 802.1Q-2005 clause 13) for one bridge.
// Like the RSTP engine it is pure: Receive, Tick and LinkChange drive it and it acts
// through an stpTreeIO, so the tests wire several engines into a network.
//
// The bridge runs one common tree (the CIST, instance 0) and one tree per MST instance.
// Every port has a full set of state machines per tree; one BPDU carries them all. Bridges
// with the same configuration identifier (name, revision, VLAN mapping) form a region,
// which looks like one bridge from outside: at its boundary the ports of the instances
// follow the CIST's (a CIST root port is the master port of every instance).
//
// The machines are those of the standard, with their names: port information (pim), role
// selection (prs), role transitions (prt), topology change (tcm), protocol migration and
// transmission. Reception is handled at once instead of through rcvdMsg flags, because the
// machines are always settled between two events. Different from the standard: forwardDelay
// is always the forward delay (the standard shortens it to the hello time next to RSTP
// bridges; Cisco switches do not either), and edge ports are configured, never detected.

// stpTreeIO is how the engines with several trees act on the world. inst is the MST
// instance, or the VLAN for Rapid PVST+.
type stpTreeIO interface {
	Send(port string, bpdu []byte)
	SetState(port string, inst, state int)
	Flush(port string, inst int)
}

const rMaster rstpRole = rBackup + 1 // an MST instance's port toward the CIST root outside the region

// stpRoleName names every role, the master port included.
func stpRoleName(r rstpRole) string {
	if r == rMaster {
		return "master"
	}
	return r.String()
}

// mstVec is a priority vector of the CIST; an MST instance leaves root and ext zero.
type mstVec struct {
	root  bridgeID
	ext   uint32 // cost from the region to the CIST root
	rroot bridgeID
	intc  uint32 // cost inside the region
	desBr bridgeID
	desPt uint16
}

func (a mstVec) cmp(b mstVec) int {
	if c := bytes.Compare(a.root[:], b.root[:]); c != 0 {
		return c
	}
	if c := cmp.Compare(a.ext, b.ext); c != 0 {
		return c
	}
	if c := bytes.Compare(a.rroot[:], b.rroot[:]); c != 0 {
		return c
	}
	if c := cmp.Compare(a.intc, b.intc); c != 0 {
		return c
	}
	if c := bytes.Compare(a.desBr[:], b.desBr[:]); c != 0 {
		return c
	}
	return cmp.Compare(a.desPt, b.desPt)
}

// sameSource reports whether both vectors were sent by the same port of the same bridge,
// whatever priorities it had.
func (a mstVec) sameSource(b mstVec) bool {
	return bytes.Equal(a.desBr[2:], b.desBr[2:]) && a.desPt&0x0fff == b.desPt&0x0fff
}

type mstTimes struct{ msgAge, maxAge, fwd, hello, hops int }

type mstpInstConf struct {
	ID       int
	Priority uint16
}

type mstpConf struct {
	Name      string
	Revision  uint16
	VLANs     mstVLANMap
	Instances []mstpInstConf // with the CIST (0), whose priority is the bridge's
	Hello     int
	Fwd       int
	MaxAge    int
	MaxHops   int
	TxHold    int
}

func (c *mstpConf) defaults() {
	c.Hello, c.Fwd, c.MaxAge = orInt(c.Hello, 2), orInt(c.Fwd, 15), orInt(c.MaxAge, 20)
	c.MaxHops, c.TxHold = orInt(c.MaxHops, 20), orInt(c.TxHold, 6)
	if !slices.ContainsFunc(c.Instances, func(i mstpInstConf) bool { return i.ID == 0 }) {
		c.Instances = append([]mstpInstConf{{ID: 0, Priority: 32768}}, c.Instances...)
	}
	sort.Slice(c.Instances, func(i, j int) bool { return c.Instances[i].ID < c.Instances[j].ID })
}

type mstpPortConf struct {
	rstpPortConf
	TreeCost map[int]int // internal cost per instance
	TreePrio map[int]int // port priority per instance
}

type tcmState uint8

const (
	tcInactive tcmState = iota
	tcLearning
	tcActive
)

// mstpPT is the state of one port in one tree (names as in the standard).
type mstpPT struct {
	id   uint16
	cost uint32 // internal path cost

	infoIs                 rstpInfo
	portPV                 mstVec
	portTimes              mstTimes
	designPV               mstVec
	role                   rstpRole
	selRole                rstpRole
	reselect               bool
	selected               bool
	updtInfo               bool
	proposed               bool
	proposing              bool
	agree                  bool
	agreed                 bool
	synced                 bool
	sync                   bool
	reRoot                 bool
	disputed               bool
	disputes, disputeWhile int  // seconds with a BPDU that disputed the port, and how long they count
	disputeNow             bool // this second is counted
	mastered               bool
	learn                  bool
	forward                bool
	rcvdTc                 bool
	tcProp                 bool
	tc                     tcmState
	fdWhile                int
	rrWhile                int
	rbWhile                int
	tcWhile                int
	infoWhile              int  // rcvdInfoWhile
	loopIncons             bool // loop guard: BPDUs stopped arriving on a port that was not designated
	rootIncons             bool // root guard: the neighbor offers a better root
	kstate                 int
	wasFwd                 bool
	fwdTrans               uint64 // transitions to forwarding
}

type mstpPort struct {
	name  string
	conf  mstpPortConf
	speed int
	full  bool
	ext   uint32 // external path cost

	linkUp      bool
	errDisabled bool
	operEdge    bool
	sendRSTP    bool
	mdelayWhile int
	helloWhen   int
	txCount     int
	filterTx    int // BPDUs sent since link up, for the bpdufilter default
	newInfo     bool
	newInfoMsti bool
	tcAck       bool
	infoIntern  bool // the port's information comes from this region
	inside      bool // the last BPDU came from this region
	outside     bool // or from another: a boundary port
	version     int  // of the last BPDU received
	t           []*mstpPT

	adopt  map[int]int // states to start with, by instance (Adopt)
	edgeOK bool
	frozen bool // its information does not age (Freeze)

	rx, tx uint64
}

func (p *mstpPort) enabled() bool { return p.linkUp && !p.errDisabled }
func (p *mstpPort) p2p() bool     { return p.conf.p2p(p.full) }

type mstpTree struct {
	id        int
	bid       bridgeID
	rootPV    mstVec
	rootTimes mstTimes
	rootPort  *mstpPort
	tcCount   uint64
	tcHold    int // seconds in which further notifications belong to the last change
	tcTime    time.Time
	tcPort    string
}

type mstpBridge struct {
	mu    sync.Mutex
	name  string
	mac   [6]byte
	conf  mstpConf
	cid   mstConfigID
	io    stpTreeIO
	trees []*mstpTree // the CIST first
	ports map[string]*mstpPort
	names []string // sorted
	now   func() time.Time
	flush []mstpFlush // to flush when the states are written (applyKernel)
	adopt map[string]stpAdopt
	waits bool // something waits for a shared port to be blocked (allSynced)
}

func newMSTPBridge(name string, conf mstpConf, mac [6]byte, io stpTreeIO) *mstpBridge {
	b := &mstpBridge{name: name, mac: mac, io: io, ports: map[string]*mstpPort{}, now: time.Now}
	b.configure(conf)
	return b
}

func (b *mstpBridge) configure(conf mstpConf) {
	conf.Instances = slices.Clone(conf.Instances)
	conf.defaults()
	b.conf = conf
	b.cid = newMSTConfigID(conf.Name, conf.Revision, &conf.VLANs)
	b.trees = nil
	for _, i := range conf.Instances {
		b.trees = append(b.trees, &mstpTree{id: i.ID, bid: makeBridgeID(i.Priority&0xf000|uint16(i.ID), b.mac)})
	}
}

// SetConf applies new settings. A change of the region or its instances starts every tree
// again, as the standard asks; priorities and timers change in place.
func (b *mstpBridge) SetConf(conf mstpConf) {
	b.mu.Lock()
	defer b.mu.Unlock()
	old := b.conf
	conf.Instances = slices.Clone(conf.Instances)
	conf.defaults()
	ids := func(c mstpConf) (out []int) {
		for _, i := range c.Instances {
			out = append(out, i.ID)
		}
		return out
	}
	if newMSTConfigID(conf.Name, conf.Revision, &conf.VLANs) != b.cid || !slices.Equal(ids(old), ids(conf)) {
		b.configure(conf)
		for _, n := range b.names {
			p := b.ports[n]
			had := map[int]*mstpPT{}
			for i, x := range p.t {
				if i < len(old.Instances) {
					had[old.Instances[i].ID] = x
				}
			}
			b.initPort(p)
			for i, x := range p.t { // what the kernel has stays known
				if h := had[b.trees[i].id]; h != nil {
					x.kstate = h.kstate
				}
			}
			b.refresh(p)
		}
	} else {
		b.conf = conf
		for i, c := range conf.Instances {
			b.trees[i].bid = makeBridgeID(c.Priority&0xf000|uint16(c.ID), b.mac)
		}
		b.reselectAll()
	}
	b.run()
}

func (b *mstpBridge) reselectAll() {
	for _, p := range b.ports {
		for _, pt := range p.t {
			pt.reselect, pt.selected = true, false
		}
	}
}

// initPort gives a port fresh state in every tree.
func (b *mstpBridge) initPort(p *mstpPort) {
	p.t = nil
	for range b.trees {
		p.t = append(p.t, &mstpPT{kstate: -1, reselect: true})
	}
	p.newInfo, p.newInfoMsti, p.tcAck, p.infoIntern = false, false, false, false
	b.portParams(p)
}

// portParams derives port identifiers and costs from the settings.
func (b *mstpBridge) portParams(p *mstpPort) {
	p.ext = speedCost(p.speed)
	if p.conf.Cost > 0 {
		p.ext = uint32(p.conf.Cost)
	}
	for i, pt := range p.t {
		id := b.trees[i].id
		prio := orInt(p.conf.Priority, 128)
		if v, ok := p.conf.TreePrio[id]; ok {
			prio = v
		}
		pt.id = uint16(prio&0xf0)<<8 | uint16(p.conf.No&0xfff)
		pt.cost = p.ext
		if v := p.conf.TreeCost[id]; v > 0 {
			pt.cost = uint32(v)
		}
		pt.reselect, pt.selected = true, false
	}
}

// AddPort starts running the protocol on a port, or changes its settings.
func (b *mstpBridge) AddPort(name string, conf mstpPortConf) {
	b.mu.Lock()
	defer b.mu.Unlock()
	p := b.ports[name]
	if p == nil {
		p = &mstpPort{name: name, conf: conf, sendRSTP: true, full: true}
		b.ports[name] = p
		b.names = append(b.names, name)
		sort.Strings(b.names)
		b.initPort(p)
		p.adopt, p.edgeOK = b.adopt[name].states, b.adopt[name].edge
		delete(b.adopt, name)
	} else {
		if conf.AdminEdge != p.conf.AdminEdge {
			p.operEdge = conf.AdminEdge
		}
		if conf.Filter != p.conf.Filter {
			p.filterTx = 0
		}
		p.conf = conf
		if !conf.LoopGuard {
			for _, pt := range p.t {
				b.clearLoop(pt)
			}
		}
		b.portParams(p)
	}
	b.reselectAll()
	b.run()
}

func (b *mstpBridge) RemovePort(name string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.ports[name] == nil {
		return
	}
	delete(b.ports, name)
	b.names = slices.DeleteFunc(b.names, func(n string) bool { return n == name })
	b.reselectAll()
	b.run()
}

// LinkChange reports the carrier, speed and duplex of a port.
func (b *mstpBridge) LinkChange(name string, up bool, speedMbps int, full bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	p := b.ports[name]
	if p == nil || p.linkUp == up && p.speed == speedMbps && p.full == full && p.adopt == nil {
		return
	}
	if !up {
		p.adopt = nil
	}
	if p.speed != speedMbps {
		p.speed = speedMbps
		b.portParams(p)
		b.reselectAll()
	}
	p.full = full
	if p.linkUp != up {
		p.linkUp = up
		if !up {
			p.errDisabled = false // a bounce clears an error-disabled port
		}
		b.refresh(p)
	}
	b.run()
}

// Recover brings an error-disabled port back.
func (b *mstpBridge) Recover(name string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if p := b.ports[name]; p != nil && p.errDisabled {
		p.errDisabled = false
		b.refresh(p)
		b.run()
	}
}

// DetectProtocols is "clear spanning-tree detected-protocols": try RSTP and MSTP again.
func (b *mstpBridge) DetectProtocols(name string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	for _, p := range b.ports {
		if name == "" || p.name == name {
			p.sendRSTP, p.mdelayWhile = true, rstpMigrateTime
			p.newInfo = true
		}
	}
	b.run()
}

// refresh applies a change of the port's enabled state.
func (b *mstpBridge) refresh(p *mstpPort) {
	if p.enabled() {
		p.sendRSTP, p.mdelayWhile = true, rstpMigrateTime
		p.operEdge = p.conf.AdminEdge
		p.helloWhen, p.txCount, p.filterTx, p.version, p.inside, p.outside = 0, 0, 0, 0, false, false
		for _, pt := range p.t {
			if pt.infoIs == iDisabled {
				pt.infoIs = iAged
				pt.fdWhile = b.conf.Fwd
			}
			pt.reselect, pt.selected = true, false
		}
		if p.adopt != nil {
			p.operEdge = p.operEdge && p.edgeOK
			for i, pt := range p.t {
				if p.adopt[b.trees[i].id] == kForwarding {
					pt.learn, pt.forward, pt.wasFwd, pt.fdWhile, pt.kstate, pt.tc = true, true, true, 0, kForwarding, tcActive
				}
			}
			p.adopt = nil
		}
		return
	}
	p.newInfo, p.newInfoMsti, p.tcAck, p.infoIntern = false, false, false, false
	for _, pt := range p.t {
		pt.infoIs = iDisabled
		pt.proposed, pt.proposing, pt.agree, pt.agreed = false, false, false, false
		pt.disputed, pt.mastered, pt.loopIncons = false, false, false
		pt.infoWhile = 0
		pt.reselect, pt.selected = true, false
	}
}

func (b *mstpBridge) clearLoop(pt *mstpPT) {
	if pt.loopIncons {
		pt.loopIncons = false
		pt.fdWhile = b.trees[0].rootTimes.fwd
	}
}

// Receive handles one BPDU (the bytes after the LLC header) that arrived on a port.
func (b *mstpBridge) Receive(name string, raw []byte) {
	b.mu.Lock()
	defer b.mu.Unlock()
	p := b.ports[name]
	if p == nil || !p.enabled() || p.conf.Filter {
		return
	}
	m, err := decodeMSTBPDU(raw)
	if err != nil {
		return
	}
	p.rx++
	if p.conf.guarded(p.operEdge) {
		stpGuardLog(p.name)
		p.errDisabled = true
		b.refresh(p)
		b.run()
		return
	}
	p.operEdge = false
	for i, pt := range p.t {
		if pt.loopIncons {
			slog.Info("spanning tree: loop guard unblocked port", "proto", "stp", "port", name, "instance", b.trees[i].id)
			b.clearLoop(pt)
		}
	}
	// protocol migration
	if m.Type == bpduRST {
		p.version = int(m.Version)
		if !p.sendRSTP && p.mdelayWhile == 0 {
			p.sendRSTP, p.mdelayWhile = true, rstpMigrateTime
		}
	} else {
		p.version = 0
		if p.sendRSTP && p.mdelayWhile == 0 {
			p.sendRSTP, p.mdelayWhile = false, rstpMigrateTime
		}
	}
	b.rcv(p, m)
	b.run()
}

type mstRcvd uint8

const (
	rcvOther mstRcvd = iota
	rcvSuperior
	rcvRepeated
	rcvInferiorDesignated
	rcvNotDesignated
)

func classify(pt *mstpPT, role int, pv mstVec, tm mstTimes) mstRcvd {
	c := pv.cmp(pt.portPV)
	switch role {
	case bpduRoleDesig:
		switch {
		case c < 0 || pv.sameSource(pt.portPV) && (c != 0 || pt.infoIs == iReceived && tm != pt.portTimes):
			return rcvSuperior
		case c == 0:
			if pt.infoIs == iReceived {
				return rcvRepeated
			}
			return rcvOther // our own, looped back to the same port
		}
		return rcvInferiorDesignated
	case bpduRoleRoot, bpduRoleAltBackup:
		if c >= 0 {
			return rcvNotDesignated
		}
	}
	return rcvOther
}

func (b *mstpBridge) rcv(p *mstpPort, m *mstBPDU) {
	cist := p.t[0]
	if m.Type == bpduTCN {
		p.inside, p.outside = false, true
		// a topology change from an 802.1D bridge concerns every tree
		if cist.role == rDesignated {
			p.tcAck, p.newInfo = true, true
		}
		for i, pt := range p.t {
			pt.rcvdTc = true
			b.tcLearnt(p, i)
		}
		return
	}
	internal := m.MST && m.ConfigID == b.cid
	p.inside, p.outside = internal, !internal
	tm := mstTimes{msgAge: secs(m.MsgAge), maxAge: secs(m.MaxAge), fwd: secs(m.Fwd), hello: max(secs(m.Hello), 1), hops: b.conf.MaxHops}
	pv := mstVec{root: m.Root, ext: m.Cost, rroot: m.Bridge, desBr: m.Bridge, desPt: m.Port}
	if m.MST {
		pv.intc, pv.desBr = m.IntCost, m.CISTBr
		if internal {
			tm.hops = int(m.Hops)
		}
	}
	if tm.maxAge > 0 && tm.msgAge >= tm.maxAge {
		return // the information is too old to use
	}
	role, flags := bpduRoleDesig, m.Flags
	if m.Type == bpduRST {
		role = m.Role()
	} else {
		flags &= bpduFlagTC | bpduFlagTCAck
	}
	// the whole port: the CIST's information, which stands for every instance when it comes
	// from outside the region
	b.rcvTree(p, 0, role, flags, pv, tm, internal)
	if !internal {
		for i, pt := range p.t[1:] {
			pt.mastered = false
			if pt.infoIs == iReceived { // from when the neighbor was in this region
				pt.infoIs = iAged
				pt.reselect, pt.selected = true, false
			}
			if role == bpduRoleDesig && flags&bpduFlagProposal != 0 {
				pt.proposed = cist.proposed
			}
			pt.agreed, pt.proposing = cist.agreed, cist.proposing
			if cist.disputed {
				pt.disputed, pt.agreed = true, false
			}
			if flags&bpduFlagTC != 0 {
				pt.rcvdTc = true
				b.tcLearnt(p, i+1)
			}
		}
		return
	}
	for _, x := range m.MSTIs {
		i := b.treeIndex(x.MSTID())
		if i <= 0 {
			continue
		}
		br := makeBridgeID(uint16(x.BridgePrio&0xf0)<<8|uint16(x.MSTID()), [6]byte(m.CISTBr[2:]))
		v := mstVec{rroot: x.Root, intc: x.Cost, desBr: br, desPt: uint16(x.PortPrio&0xf0)<<8 | m.Port&0x0fff}
		f := x.Flags &^ mstFlagMaster
		if f&bpduFlagAgreement != 0 && (m.Root != cist.portPV.root || m.Cost != cist.portPV.ext || m.Bridge != cist.portPV.rroot) {
			f &^= bpduFlagAgreement // an agreement about another CIST
		}
		p.t[i].mastered = x.Flags&mstFlagMaster != 0 && p.p2p()
		b.rcvTree(p, i, x.Role(), f, v, mstTimes{hello: tm.hello, hops: int(x.Hops)}, true)
	}
}

func (b *mstpBridge) treeIndex(id int) int {
	return slices.IndexFunc(b.trees, func(t *mstpTree) bool { return t.id == id })
}

// rcvTree is the RECEIVE part of the port information machine for one tree.
func (b *mstpBridge) rcvTree(p *mstpPort, i, role int, flags uint8, pv mstVec, tm mstTimes, internal bool) {
	pt := p.t[i]
	kind := classify(pt, role, pv, tm)
	if i == 0 && kind == rcvRepeated && p.infoIntern != internal {
		kind = rcvSuperior // the neighbor joined or left the region: every instance looks again
	}
	recordProposal := func() {
		if role == bpduRoleDesig && flags&bpduFlagProposal != 0 {
			pt.proposed = true
		}
	}
	recordAgreement := func() {
		if p.p2p() && flags&bpduFlagAgreement != 0 {
			pt.agreed, pt.proposing = true, false
		} else {
			pt.agreed = false
		}
	}
	tcFlags := func() {
		if flags&bpduFlagTC != 0 {
			pt.rcvdTc = true
			b.tcLearnt(p, i)
		}
		if i == 0 && flags&bpduFlagTCAck != 0 {
			pt.tcWhile = 0
		}
	}
	alive := func() {
		pt.infoWhile = 0
		if internal && tm.hops > 1 || !internal && tm.msgAge+1 <= tm.maxAge {
			pt.infoWhile = 3 * tm.hello
		}
	}
	switch kind {
	case rcvSuperior:
		if i == 0 {
			p.infoIntern = internal
		}
		same := pt.infoIs == iReceived && pv.cmp(pt.portPV) <= 0
		pt.agreed, pt.proposing = false, false
		recordProposal()
		tcFlags()
		pt.agree = pt.agree && same
		recordAgreement()
		pt.synced = pt.synced && pt.agreed
		pt.portPV, pt.portTimes, pt.infoIs = pv, tm, iReceived
		alive()
		pt.reselect, pt.selected = true, false
	case rcvRepeated:
		if i == 0 {
			p.infoIntern = internal
		}
		recordProposal()
		tcFlags()
		recordAgreement()
		alive()
	case rcvInferiorDesignated:
		if flags&bpduFlagLearning != 0 {
			// the neighbor does not hear us and lets traffic through: a one-way link
			// Ordinary while a network converges, and then several come at once, sent before
			// the neighbor could hear our answer; in three different seconds it is not.
			pt.disputeWhile = 3 * b.conf.Hello
			if !pt.disputeNow {
				pt.disputes, pt.disputeNow = pt.disputes+1, true
			}
			if pt.disputes == 3 {
				pt.disputes++ // told once
				slog.Warn("spanning tree: dispute, the neighbor does not hear this port", "proto", "stp", "port", p.name, "instance", b.trees[i].id)
			}
			pt.disputed, pt.agreed = true, false
		} else if i == 0 {
			p.newInfo = true // answer with our own
		} else {
			p.newInfoMsti = true
		}
	case rcvNotDesignated:
		recordAgreement()
		tcFlags()
	}
}

// ---- timers

func (b *mstpBridge) Tick() {
	b.mu.Lock()
	defer b.mu.Unlock()
	dec := func(v *int) {
		if *v > 0 {
			*v--
		}
	}
	for _, t := range b.trees {
		dec(&t.tcHold)
	}
	for _, n := range b.names {
		p := b.ports[n]
		dec(&p.txCount)
		if !p.enabled() {
			continue
		}
		dec(&p.mdelayWhile)
		for i, pt := range p.t {
			dec(&pt.fdWhile)
			dec(&pt.rrWhile)
			dec(&pt.rbWhile)
			dec(&pt.tcWhile)
			if !p.frozen {
				dec(&pt.infoWhile)
			}
			pt.disputeNow = false
			if dec(&pt.disputeWhile); pt.disputeWhile == 0 {
				pt.disputes = 0
			}
			if pt.infoIs == iReceived && pt.infoWhile == 0 {
				if p.conf.LoopGuard && pt.role != rDesignated && pt.role != rDisabled {
					pt.loopIncons = true
					slog.Warn("spanning tree: loop guard blocked port", "proto", "stp", "port", p.name, "instance", b.trees[i].id)
				}
				slog.Info("spanning tree: port information aged out", "proto", "stp", "port", p.name, "instance", b.trees[i].id)
			}
		}
		if dec(&p.helloWhen); p.helloWhen == 0 {
			p.helloWhen = b.conf.Hello
			for i, pt := range p.t {
				if pt.role == rDesignated || pt.role == rRoot && pt.tcWhile != 0 {
					if i == 0 {
						p.newInfo = true
					} else {
						p.newInfoMsti = true
					}
				}
			}
		}
	}
	b.run()
}

// ---- the machines

// run executes the state machines until nothing changes, then transmits.
func (b *mstpBridge) run() {
	for range 4 { // again when something waited for a state that is written now
		b.waits = false
		b.settle()
		if !b.applyKernel() || !b.waits {
			break
		}
	}
	for _, n := range b.names {
		b.transmit(b.ports[n])
	}
}

func (b *mstpBridge) settle() {
	for iter := 0; iter < 1000; iter++ {
		changed := false
		for _, n := range b.names {
			p := b.ports[n]
			for i, pt := range p.t {
				changed = b.pim(p, i, pt) || changed
			}
		}
		for i := range b.trees {
			changed = b.prs(i) || changed
		}
		for _, n := range b.names {
			p := b.ports[n]
			for i, pt := range p.t {
				if pt.selected && !pt.updtInfo {
					changed = b.prt(p, i, pt) || changed
				}
			}
		}
		for _, n := range b.names {
			p := b.ports[n]
			for i, pt := range p.t {
				changed = b.tcm(p, i, pt) || changed
			}
		}
		if !changed {
			break
		}
	}
	b.rootGuard()
}

// rootGuard notes the ports that root guard holds back. A guarded port is never selected as
// the root port, so one that hears of a better root is an alternate port and blocks.
func (b *mstpBridge) rootGuard() {
	for _, n := range b.names {
		p := b.ports[n]
		for i, pt := range p.t {
			if v := p.conf.RootGuard && p.enabled() && b.superior(p, i); v != pt.rootIncons {
				pt.rootIncons = v
				if v {
					slog.Warn("spanning tree: root guard blocked port", "proto", "stp", "port", n, "instance", b.trees[i].id, "root", pt.portPV.treeRoot(i).String())
				} else {
					slog.Info("spanning tree: root guard unblocked port", "proto", "stp", "port", n, "instance", b.trees[i].id)
				}
			}
		}
	}
}

// news marks that the port has something to say about a tree.
func (p *mstpPort) news(i int) {
	if i == 0 {
		p.newInfo = true
	} else {
		p.newInfoMsti = true
	}
}

// pim: aging and the UPDATE state.
func (b *mstpBridge) pim(p *mstpPort, i int, pt *mstpPT) bool {
	switch {
	case pt.selected && pt.updtInfo:
		same := pt.infoIs == iMine && pt.designPV.cmp(pt.portPV) <= 0
		pt.proposing, pt.proposed = false, false
		pt.agreed = pt.agreed && same
		pt.synced = pt.synced && pt.agreed
		pt.portPV, pt.portTimes = pt.designPV, b.trees[i].rootTimes
		pt.updtInfo, pt.infoIs = false, iMine
		p.news(i)
		return true
	case pt.infoIs == iReceived && pt.infoWhile == 0:
		pt.infoIs = iAged
		pt.reselect, pt.selected = true, false
		return true
	}
	return false
}

// prs selects the root port and every port's role in a tree.
func (b *mstpBridge) prs(i int) bool {
	need := false
	for _, p := range b.ports {
		need = need || p.t[i].reselect
	}
	if !need {
		return false
	}
	for _, p := range b.ports {
		p.t[i].reselect = false
	}
	b.updtRolesTree(i)
	for _, p := range b.ports {
		p.t[i].selected = true
	}
	return true
}

func (b *mstpBridge) updtRolesTree(i int) {
	t := b.trees[i]
	best := mstVec{rroot: t.bid, desBr: t.bid}
	if i == 0 {
		best.root = t.bid
	}
	var rp *mstpPort
	for _, n := range b.names {
		p := b.ports[n]
		pt := p.t[i]
		if pt.infoIs != iReceived || p.conf.PeerLink || p.conf.RootGuard || bytes.Equal(pt.portPV.desBr[2:], b.mac[:]) {
			continue
		}
		if own := b.mac[:]; bytes.Equal(pt.portPV.rroot[2:], own) || bytes.Equal(pt.portPV.root[2:], own) {
			continue // an echo of what this bridge said before, perhaps with another priority: it would know
		}
		v := pt.portPV
		if i == 0 && !p.infoIntern {
			v.ext += p.ext
			v.rroot, v.intc = t.bid, 0
		} else {
			v.intc += pt.cost
		}
		if c := v.cmp(best); c < 0 || c == 0 && rp != nil && pt.id < rp.t[i].id {
			best, rp = v, p
		}
	}
	for _, p := range b.ports { // see rstpBridge.updtRolesTree
		pt := p.t[i]
		own := best
		own.desBr, own.desPt = t.bid, pt.id
		if p.conf.PeerLink && pt.infoIs == iReceived && pt.portPV.cmp(own) < 0 {
			best, rp = pt.portPV, p
		}
	}
	oldRoot, oldPort := t.rootPV, t.rootPort
	t.rootPV, t.rootPort = best, rp
	switch {
	case rp == nil:
		t.rootTimes = mstTimes{maxAge: b.conf.MaxAge, fwd: b.conf.Fwd, hello: b.conf.Hello, hops: b.conf.MaxHops}
	case i == 0 && !rp.infoIntern:
		t.rootTimes = rp.t[i].portTimes
		t.rootTimes.msgAge++
		t.rootTimes.hops = b.conf.MaxHops
	default:
		t.rootTimes = rp.t[i].portTimes
		t.rootTimes.hops--
	}
	if oldPort != rp {
		if rp != nil {
			slog.Info("spanning tree: root port", "proto", "stp", "bridge", b.name, "instance", t.id, "port", rp.name, "root", best.treeRoot(i).String())
		} else {
			slog.Info("spanning tree: this bridge is the root", "proto", "stp", "bridge", b.name, "instance", t.id, "id", t.bid.String())
		}
	}
	outer := func(p *mstpPort) bool { return p != nil && !p.infoIntern }
	if i == 0 && (oldRoot.ext != 0 || best.ext != 0 || outer(oldPort) || outer(rp)) &&
		(oldRoot.root != best.root || oldRoot.ext != best.ext || oldRoot.rroot != best.rroot || oldPort != rp && (outer(oldPort) || outer(rp))) {
		// The standard only looks at a change of the regional root. But the instances'
		// agreements were made about all of this: with the region's way out as it was.
		b.syncMaster()
	}
	for _, n := range b.names {
		p := b.ports[n]
		pt := p.t[i]
		d := t.rootPV
		d.desBr, d.desPt = t.bid, pt.id
		if i == 0 && !p.sendRSTP {
			d.rroot, d.intc = t.bid, 0 // an 802.1D neighbor sees only this bridge
		}
		pt.designPV = d
		if i > 0 && p.t[0].infoIs == iReceived && !p.infoIntern && pt.infoIs != iDisabled {
			// a boundary port follows the CIST
			switch p.t[0].selRole {
			case rRoot:
				pt.selRole, pt.updtInfo = rMaster, false
				continue
			case rAlternate, rBackup:
				pt.selRole, pt.updtInfo = p.t[0].selRole, false
				continue
			}
		}
		switch pt.infoIs {
		case iDisabled:
			pt.selRole = rDisabled
		case iAged:
			pt.selRole, pt.updtInfo = rDesignated, true
		case iMine:
			pt.selRole = rDesignated
			pt.updtInfo = pt.portPV != d || pt.portTimes != t.rootTimes
		case iReceived:
			switch {
			case p == rp:
				pt.selRole, pt.updtInfo = rRoot, false
			case d.cmp(pt.portPV) < 0:
				pt.selRole, pt.updtInfo = rDesignated, true
			case !bytes.Equal(pt.portPV.desBr[2:], b.mac[:]) || p.conf.PeerLink:
				pt.selRole, pt.updtInfo = rAlternate, false
			default:
				pt.selRole, pt.updtInfo = rBackup, false
			}
		}
	}
	if i == 0 {
		// the instances of a boundary port take their roles from the CIST's
		for _, p := range b.ports {
			for _, pt := range p.t[1:] {
				pt.reselect, pt.selected = true, false
			}
		}
	}
}

// treeRoot is the root of a tree: the CIST root, or an instance's regional root.
func (v mstVec) treeRoot(i int) bridgeID {
	if i == 0 {
		return v.root
	}
	return v.rroot
}

// syncMaster holds the instances' ports back while the region's way to the CIST root moves:
// the old and the new master port must not forward at the same time. A designated port counts
// too (the standard asks infoInternal, which only tells about better information received).
func (b *mstpBridge) syncMaster() {
	for _, p := range b.ports {
		for _, pt := range p.t[1:] {
			if pt.role == rMaster { // opens again once the instance is in step
				pt.learn, pt.forward, pt.fdWhile = false, false, b.trees[0].rootTimes.fwd
			}
		}
		if !p.infoIntern && !p.inside {
			continue
		}
		for _, pt := range p.t[1:] {
			pt.agree, pt.agreed, pt.synced, pt.sync = false, false, false, true
		}
	}
}

func (b *mstpBridge) each(i int, f func(pt *mstpPT)) {
	for _, p := range b.ports {
		f(p.t[i])
	}
}

func (b *mstpBridge) allSynced(i int, self *mstpPT) bool {
	ok := true
	b.each(i, func(q *mstpPT) {
		if !q.selected || q.role != q.selRole || q.updtInfo {
			ok = false
			return
		}
		switch self.role {
		case rRoot, rAlternate, rBackup:
			ok = ok && (q.role == rRoot || q.synced)
		default:
			ok = ok && (q == self || q.synced)
		}
	})
	for n, p := range b.ports {
		if q := p.t[i]; p.conf.Leg && q != self && !q.forward && !q.learn && (q.kstate == kForwarding || q.kstate == kLearning || stpBusy(b.io, n, b.trees[i].id)) {
			b.waits = true // the other router's half may still forward
			ok = false
		}
	}
	return ok
}

// prt runs the port role transitions of one port in one tree and reports a change.
func (b *mstpBridge) prt(p *mstpPort, i int, pt *mstpPT) bool {
	fwd := b.trees[0].rootTimes.fwd
	was := *pt
	setSync := func() { b.each(i, func(q *mstpPT) { q.sync = true }) }
	reRooted := func() bool {
		ok := true
		b.each(i, func(q *mstpPT) { ok = ok && (q == pt || q.rrWhile == 0) })
		return ok
	}
	if pt.role != pt.selRole {
		slog.Debug("spanning tree: port role", "proto", "stp", "port", p.name, "instance", b.trees[i].id, "from", stpRoleName(pt.role), "to", stpRoleName(pt.selRole))
		old := pt.role
		pt.role = pt.selRole
		switch pt.role {
		case rDisabled, rAlternate, rBackup:
			pt.learn, pt.forward = false, false
			if pt.role != rDisabled {
				pt.fdWhile = fwd
			}
		case rDesignated, rMaster:
			if old == rDisabled {
				pt.fdWhile = fwd
			}
			if pt.role == rMaster && old == rDesignated {
				// it forwarded as one of the region's exits and is now the way to the root:
				// only once the rest of the instance is in step (below, "all")
				pt.learn, pt.forward, pt.fdWhile = false, false, fwd
			}
		}
		if pt.role == rBackup {
			pt.rbWhile = 2 * b.trees[0].rootTimes.hello
		}
	}
	if pt.role != rDesignated && pt.role != rMaster {
		pt.disputed = false
	}
	if c := p.t[0]; i > 0 && p.outside && !c.forward {
		// on a boundary port no instance is more open than the common tree: the traffic of
		// every VLAN meets one tree on the other side. The delays run together.
		pt.forward = false
		if !c.learn {
			pt.learn, pt.fdWhile = false, c.fdWhile
		}
	}
	boundary := i > 0 && p.outside
	switch pt.role {
	case rDisabled:
		pt.fdWhile = b.trees[0].rootTimes.maxAge
		pt.synced, pt.sync, pt.reRoot, pt.rrWhile = true, false, false, 0
	case rRoot:
		if pt.proposed && !pt.agree {
			setSync()
			pt.proposed = false
		}
		if all := b.allSynced(i, pt); all && !pt.agree || pt.proposed && pt.agree {
			pt.proposed, pt.sync, pt.agree = false, false, true
			p.news(i)
		}
		if pt.agreed && !pt.synced || pt.sync && pt.synced {
			pt.synced, pt.sync = true, false
		}
		if !pt.forward && !pt.reRoot {
			b.each(i, func(q *mstpPT) { q.reRoot = true })
		}
		pt.rrWhile = fwd
		if pt.reRoot && pt.forward {
			pt.reRoot = false
		}
		ready := pt.fdWhile == 0 || reRooted() && pt.rbWhile == 0 && p.sendRSTP
		if ready && !pt.learn {
			pt.learn, pt.fdWhile = true, fwd
		} else if ready && !pt.forward {
			pt.forward, pt.fdWhile = true, 0
		}
	case rDesignated, rMaster:
		if pt.role == rMaster {
			if pt.proposed && !pt.agree {
				setSync()
				pt.proposed = false
			}
		} else if !pt.forward && !pt.agreed && !pt.proposing && !p.operEdge {
			pt.proposing = true
			p.news(i)
		}
		all := b.allSynced(i, pt)
		if all && (pt.proposed || !pt.agree) {
			// the standard also ends sync here, which would let a port that syncMaster has
			// just told to stop go on forwarding
			pt.proposed, pt.agree = false, true
			p.news(i)
		}
		if !pt.learn && !pt.forward && !pt.synced || (pt.agreed || p.operEdge) && !pt.synced || pt.sync && pt.synced {
			pt.rrWhile, pt.synced, pt.sync = 0, true, false
		}
		if pt.reRoot && pt.rrWhile == 0 {
			pt.reRoot = false
		}
		hold := pt.sync && !pt.synced || pt.reRoot && pt.rrWhile != 0 || pt.disputed
		if hold && !p.operEdge || pt.loopIncons {
			if pt.learn || pt.forward {
				pt.learn, pt.forward = false, false
				pt.fdWhile = fwd
			} else if pt.disputed {
				pt.fdWhile = fwd
			}
			pt.disputed, pt.rrWhile = false, 0 // a port that discards is no longer the old root port
			break
		}
		pt.disputed = false
		ready := pt.fdWhile == 0 || p.operEdge || pt.role == rDesignated && pt.agreed || pt.role == rMaster && all
		if ready && (pt.rrWhile == 0 || !pt.reRoot) && !pt.sync {
			if !pt.learn {
				if !boundary || p.t[0].learn {
					pt.learn, pt.fdWhile = true, fwd
				}
			} else if !pt.forward && (!boundary || p.t[0].forward) {
				pt.forward, pt.fdWhile = true, 0
				pt.agreed = p.sendRSTP
			}
		}
	case rAlternate, rBackup:
		pt.fdWhile = fwd
		pt.synced, pt.sync, pt.reRoot, pt.rrWhile = true, false, false, 0
		if pt.role == rBackup {
			pt.rbWhile = 2 * b.trees[0].rootTimes.hello
		}
		if pt.proposed && !pt.agree {
			setSync()
			pt.proposed, pt.sync = false, false
		}
		if b.allSynced(i, pt) && !pt.agree || pt.proposed && pt.agree {
			pt.proposed, pt.agree = false, true
			p.news(i)
		}
	}
	return *pt != was
}

// ---- topology changes

func (b *mstpBridge) tcLearnt(p *mstpPort, i int) {
	t := b.trees[i]
	if t.tcHold == 0 { // the first of a series
		t.tcHold = b.trees[0].rootTimes.hello + 2
		t.tcCount, t.tcTime, t.tcPort = t.tcCount+1, b.now(), p.name
	}
}

func (b *mstpBridge) newTcWhile(p *mstpPort, i int, pt *mstpPT) {
	if pt.tcWhile != 0 {
		return
	}
	if p.sendRSTP {
		pt.tcWhile = b.trees[0].rootTimes.hello + 1
		p.news(i)
	} else {
		pt.tcWhile = b.trees[0].rootTimes.maxAge + b.trees[0].rootTimes.fwd
		if i == 0 {
			p.newInfo = true
		}
	}
}

// tcm is the topology change machine.
func (b *mstpBridge) tcm(p *mstpPort, i int, pt *mstpPT) bool {
	was := *pt
	active := pt.role == rRoot || pt.role == rDesignated || pt.role == rMaster
	propagate := func() {
		b.each(i, func(q *mstpPT) {
			if q != pt {
				q.tcProp = true
			}
		})
	}
	switch pt.tc {
	case tcInactive:
		pt.rcvdTc, pt.tcProp = false, false
		if pt.learn {
			pt.tc = tcLearning
		}
	case tcLearning:
		pt.rcvdTc, pt.tcProp = false, false
		switch {
		case active && pt.forward && !p.operEdge:
			// a port starts forwarding: the topology changes
			pt.tc = tcActive
			b.tcLearnt(p, i)
			b.newTcWhile(p, i, pt)
			propagate()
			p.news(i)
		case !active && !pt.learn:
			pt.tc = tcInactive
			pt.tcWhile = 0
			b.flush = append(b.flush, mstpFlush{p.name, b.trees[i].id})
		}
	case tcActive:
		switch {
		case !active || p.operEdge:
			pt.tc = tcLearning
		case pt.rcvdTc:
			pt.rcvdTc = false
			if !p.sendRSTP {
				b.newTcWhile(p, i, pt)
			}
			propagate()
		case pt.tcProp:
			pt.tcProp = false
			b.newTcWhile(p, i, pt)
			b.flush = append(b.flush, mstpFlush{p.name, b.trees[i].id})
		}
	}
	if pt.forward != pt.wasFwd {
		pt.wasFwd = pt.forward
		if pt.forward {
			pt.fwdTrans++
		}
		slog.Info("spanning tree: port "+map[bool]string{true: "forwarding", false: "left forwarding"}[pt.forward],
			"proto", "stp", "bridge", b.name, "instance", b.trees[i].id, "port", p.name, "role", stpRoleName(pt.role))
	}
	return *pt != was
}

// ---- transmission

func (b *mstpBridge) transmit(p *mstpPort) {
	if !p.enabled() || p.conf.Filter || p.txCount >= b.conf.TxHold {
		return
	}
	master := false
	for _, pt := range p.t {
		if !pt.selected || pt.updtInfo {
			return
		}
		master = master || pt.role == rMaster
	}
	cist := p.t[0]
	if !p.newInfo && (!p.newInfoMsti || master || !p.sendRSTP) {
		return
	}
	p.newInfo, p.newInfoMsti = false, false
	if p.conf.FilterEdge && p.operEdge {
		if p.filterTx >= stpFilterEdgeTx {
			return
		}
		p.filterTx++
	}
	ports := b.trees[0].rootTimes
	bp := BPDU{Root: cist.designPV.root, Cost: cist.designPV.ext, Bridge: b.trees[0].bid, Port: cist.id,
		MsgAge: uint16(ports.msgAge) << 8, MaxAge: uint16(ports.maxAge) << 8, Hello: uint16(b.conf.Hello) << 8, Fwd: uint16(ports.fwd) << 8}
	var raw []byte
	if !p.sendRSTP {
		switch cist.role {
		case rRoot:
			if cist.tcWhile == 0 {
				return
			}
			bp = BPDU{Type: bpduTCN}
		case rDesignated:
			bp.Type = bpduConfig
			if cist.tcWhile != 0 {
				bp.Flags |= bpduFlagTC
			}
			if p.tcAck {
				bp.Flags |= bpduFlagTCAck
			}
			p.tcAck = false
		default:
			return
		}
		raw = EncodeBPDU(&bp)
	} else {
		p.tcAck = false
		bp.Bridge = cist.designPV.rroot
		bp.Flags = cist.flags()
		m := &mstBPDU{BPDU: bp, ConfigID: b.cid, IntCost: cist.designPV.intc, CISTBr: b.trees[0].bid, Hops: uint8(ports.hops)}
		for i, pt := range p.t[1:] {
			t := b.trees[i+1]
			x := mstiMsg{Flags: pt.flags(), Root: pt.designPV.rroot, Cost: pt.designPV.intc, Hops: uint8(t.rootTimes.hops),
				BridgePrio: uint8(t.bid.Priority()>>8) & 0xf0, PortPrio: uint8(pt.id>>8) & 0xf0}
			if b.mastered(p, i+1) {
				x.Flags |= mstFlagMaster
			}
			m.MSTIs = append(m.MSTIs, x)
		}
		raw = encodeMSTBPDU(m)
	}
	p.txCount++
	p.tx++
	b.io.Send(p.name, raw)
}

// mastered: the Master flag tells the neighbor that its instance reaches the master port
// through this bridge.
func (b *mstpBridge) mastered(self *mstpPort, i int) bool {
	pt := self.t[i]
	switch pt.role {
	case rRoot, rDesignated:
		for _, q := range b.ports {
			if q != self && (q.t[i].role == rMaster || q.t[i].mastered) {
				return true
			}
		}
	}
	return false
}

func (pt *mstpPT) flags() uint8 {
	var f BPDU
	switch pt.role {
	case rRoot:
		f.SetRole(bpduRoleRoot)
	case rDesignated:
		f.SetRole(bpduRoleDesig)
	case rMaster:
		f.SetRole(bpduRoleUnknown)
	default:
		f.SetRole(bpduRoleAltBackup)
	}
	for _, x := range []struct {
		on  bool
		bit uint8
	}{{pt.proposing && pt.role == rDesignated, bpduFlagProposal}, {pt.learn, bpduFlagLearning}, {pt.forward, bpduFlagForward},
		{pt.agree, bpduFlagAgreement}, {pt.tcWhile != 0, bpduFlagTC}} {
		if x.on {
			f.Flags |= x.bit
		}
	}
	return f.Flags
}

// applyKernel writes the states and flushes, in the order that rstpBridge.applyKernel explains.
func (b *mstpBridge) applyKernel() bool {
	changed := b.setStates(false) + b.setStates(true)
	done := map[mstpFlush]bool{}
	for _, f := range b.flush {
		if !done[f] {
			done[f] = true
			b.io.Flush(f.port, f.inst)
		}
	}
	b.flush = nil
	return changed > 0
}

type mstpFlush struct {
	port string
	inst int
}

func (b *mstpBridge) setStates(forward bool) (changed int) {
	for _, n := range b.names {
		p := b.ports[n]
		if p.adopt != nil {
			continue // it keeps what it has until its link is known
		}
		for i, pt := range p.t {
			want := kBlocking
			switch {
			case !p.enabled() || pt.role == rDisabled:
				want = kDisabled
			case pt.forward:
				want = kForwarding
			case pt.learn:
				want = kLearning
			}
			if want != pt.kstate && (want == kForwarding) == forward {
				if (pt.kstate == kForwarding || pt.kstate == kLearning) && !forward {
					// also when the state machines have started again (SetConf)
					b.flush = append(b.flush, mstpFlush{p.name, b.trees[i].id})
				}
				pt.kstate = want
				b.io.SetState(p.name, b.trees[i].id, want)
				changed++
			}
		}
	}
	return changed
}

// ---- status

func (b *mstpBridge) Status() []stpInstanceStatus {
	b.mu.Lock()
	defer b.mu.Unlock()
	var out []stpInstanceStatus
	for i, t := range b.trees {
		st := stpInstanceStatus{Name: stpInstName("mst", t.id), ID: t.id, VLANs: b.conf.VLANs.vlans(t.id), BridgeID: t.bid.String(), RootID: t.rootPV.treeRoot(i).String(), RootCost: int(t.rootPV.intc),
			Hello: b.conf.Hello, MaxAge: b.conf.MaxAge, ForwardDelay: b.conf.Fwd,
			RootHello: t.rootTimes.hello, RootMaxAge: b.trees[0].rootTimes.maxAge, RootForwardDelay: b.trees[0].rootTimes.fwd,
			TopoChanges: t.tcCount, TCPort: t.tcPort, RemainingHops: t.rootTimes.hops}
		if !t.tcTime.IsZero() {
			st.TCAgo = int(b.now().Sub(t.tcTime).Seconds())
		}
		if i == 0 {
			st.RootCost, st.RegionalRoot, st.InternalCost = int(t.rootPV.ext), t.rootPV.rroot.String(), int(t.rootPV.intc)
		}
		if t.rootPort != nil {
			st.RootPort, st.RootPortNo = t.rootPort.name, t.rootPort.conf.No
		} else if i > 0 && b.trees[0].rootPort != nil && !b.trees[0].rootPort.infoIntern {
			st.MasterPort = b.trees[0].rootPort.name
		}
		for _, n := range b.names {
			p := b.ports[n]
			pt := p.t[i]
			ps := stpPortStatus{Name: n, No: p.conf.No, Priority: int(pt.id >> 8), Cost: int(pt.cost), Role: stpRoleName(pt.role),
				State: kstateNames[max(pt.kstate, 0)], Edge: p.operEdge, P2P: p.p2p(), Legacy: !p.sendRSTP, ErrDisabled: p.errDisabled,
				Filter: p.conf.Filter || p.conf.FilterEdge && p.operEdge, RxBPDU: p.rx, TxBPDU: p.tx, FwdTransitions: pt.fwdTrans,
				DesignRoot: pt.portPV.treeRoot(i).String(), DesignBr: pt.portPV.desBr.String(), DesignPort: int(pt.portPV.desPt), DesignCost: int(pt.portPV.intc),
				FwdTimer: pt.fdWhile, AgeTimer: pt.infoWhile}
			ps.settings(p.conf.rstpPortConf)
			st.TCActive = st.TCActive || pt.tcWhile != 0
			if i == 0 {
				ps.Cost, ps.DesignCost = int(p.ext), int(pt.portPV.ext)
				if p.infoIntern && pt.infoIs == iReceived {
					ps.Cost = int(pt.cost)
				}
			}
			switch {
			case !p.enabled():
			case pt.loopIncons:
				ps.Inconsistent = "loop"
			case pt.rootIncons:
				ps.Inconsistent = "root"
			}
			if p.enabled() && (p.outside || p.t[0].infoIs == iReceived && !p.infoIntern) { // a designated port hears agreements only
				ps.Boundary = map[bool]string{true: "STP", false: "RSTP"}[p.version == 0]
				if p.version >= 3 {
					ps.Boundary = "MST" // another region
				}
			}
			st.Ports = append(st.Ports, ps)
		}
		out = append(out, st)
	}
	return out
}

// superior reports a port whose neighbor offers a better root than the one in use.
func (b *mstpBridge) superior(p *mstpPort, i int) bool {
	if p.t[0].infoIs == iReceived && !p.infoIntern {
		i = 0 // a boundary port is blocked in every instance
	}
	pt := p.t[i]
	if pt.infoIs != iReceived {
		return false
	}
	a, r := pt.portPV.treeRoot(i), b.trees[i].rootPV.treeRoot(i)
	return bytes.Compare(a[:], r[:]) < 0
}

// VLANs of an instance, as a list.
func (m *mstVLANMap) vlans(inst int) string {
	var ids []int
	for v := 1; v < 4095; v++ {
		if int(m[v]) == inst {
			ids = append(ids, v)
		}
	}
	if len(ids) == 0 {
		return "none"
	}
	if len(ids) == 4094 {
		return "1-4094"
	}
	return formatVLANList(ids)
}

func stpInstName(mode string, id int) string {
	if mode == "mst" {
		return "MST" + strconv.Itoa(id)
	}
	return "VLAN" + strconv.Itoa(10000 + id)[1:]
}
