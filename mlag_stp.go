package main

// Spanning tree in a vPC domain (docs/vpc.md#spanning-tree). Each router is a bridge of its
// own, with its own engine (rstp.go, pvst.go, mstp.go). Two things are shared:
//
//   - the legs. The primary's engine runs them; the secondary does what it is told: it sets
//     the states, hands over the BPDUs it receives, and sends the primary's where the
//     primary cannot. A device behind a leg sees one bridge;
//   - the peer link, which must never block: a leg of the secondary stands for a port of the
//     primary only as long as the peer link joins them. So it costs nothing, and always one
//     of the two routers has its root port there (updtRolesTree). Where it does not forward,
//     because the two engines are still negotiating, the secondary's legs block too.
//
// An engine must not say that a port blocks before both halves of it do. When a leg stops
// forwarding, Busy holds the engine's promises back until the other router has confirmed.
//
// When the primary's daemon is silent, nothing changes: the secondary keeps the states,
// repeats the primary's BPDUs and does not let the information of the peer link age. When
// the primary is gone, the secondary's engine takes the legs over as they are.
//
// Lock order: the engine's lock, then vpcTrees.mu, then the agent's. So nothing here calls
// the engine with mu held. op puts the changes that come from outside in a row.

import (
	"bytes"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"time"
)

// stpPairPort is what a port is in a vPC domain.
type stpPairPort struct {
	PeerLink bool
	Leg      bool // the other router has a half of it
}

type stpAdopt struct {
	states map[int]int // by tree
	edge   bool
}

// stpPairEngine is what a vPC domain needs of an engine beyond stpEngine.
type stpPairEngine interface {
	stpEngine
	// Adopt says with which states a port that is added next starts, when its link is up.
	Adopt(port string, states map[int]int, edge bool)
	// Freeze keeps what was heard on a port from aging.
	Freeze(port string, on bool)
	// Settle looks again at what waited for Busy.
	Settle()
	// SetMAC changes the bridge ID.
	SetMAC(mac [6]byte)
}

// stpBusy asks whether the other half of a shared port may still forward in a tree.
func stpBusy(io any, port string, tree int) bool {
	b, ok := io.(interface {
		Busy(port string, tree int) bool
	})
	return ok && b.Busy(port, tree)
}

// stpRefused: a spanning tree of ours is configured, and the kernel kept its own.
var stpRefused atomic.Bool

const (
	vpcLegPortNo  = 1024 // legs have the same port number on both routers
	vpcPortNoBit  = 2048 // peer-switch: the other ports of one of the two
	vpcMaxTrees   = 4096
	vpcMaxBPDU    = 1500
	vpcTreesBatch = 4096

	// how long a daemon that starts over open legs waits for its role: longer than hellos
	// take, and shorter than the neighbors wait for its BPDUs
	vpcRoleWait = 2 * time.Second
)

// ---------------------------------------------------------------- messages

// vpcTreeState is the state of one of the primary's legs in a tree.
type vpcTreeState struct {
	Leg   int `json:"leg"`
	Tree  int `json:"tree"` // VLAN, MST instance or 0
	State int `json:"state"`
}

type vpcTreeRef struct {
	Leg  int `json:"leg"`
	Tree int `json:"tree"`
}

// vpcBPDU is a BPDU received on a leg, for the primary, or one of the primary's for it.
type vpcBPDU struct {
	Leg  int    `json:"leg"`
	SSTP bool   `json:"sstp,omitempty"`
	Tag  int    `json:"tag,omitempty"`
	VLAN int    `json:"vlan,omitempty"`
	Data []byte `json:"data,omitempty"` // none: the primary does not send it any more
}

type vpcSTPMsg struct {
	Mode   string         `json:"mode,omitempty"` // of the sender: the trees' numbers mean something else in another
	Ask    bool           `json:"ask,omitempty"`  // the receiver's whole table is wanted
	Full   bool           `json:"full,omitempty"` // this is it: what is not in States is unknown
	Seq    uint32         `json:"seq,omitempty"`  // of States
	States []vpcTreeState `json:"states,omitempty"`
	Ack    uint32         `json:"ack,omitempty"` // the kernel has the states of this Seq
	BPDUs  []vpcBPDU      `json:"bpdus,omitempty"`
	Flush  []vpcTreeRef   `json:"flush,omitempty"`
	Heard  []int          `json:"heard,omitempty"` // legs with a bridge behind them
}

func (m *vpcSTPMsg) check() error {
	if m == nil {
		return nil
	}
	if len(m.States) > vpcTreesBatch || len(m.BPDUs) > 64 || len(m.Flush) > vpcTreesBatch || len(m.Heard) > vpcMaxLeg {
		return errors.New("too many spanning tree entries")
	}
	bad := func(leg, tree int) bool { return leg < 1 || leg > vpcMaxLeg || tree < 0 || tree >= vpcMaxTrees }
	for _, s := range m.States {
		if bad(s.Leg, s.Tree) || kstateNames[s.State] == "" {
			return fmt.Errorf("bad spanning tree state %+v", s)
		}
	}
	for _, f := range m.Flush {
		if bad(f.Leg, f.Tree) {
			return fmt.Errorf("bad flush %+v", f)
		}
	}
	for _, x := range m.BPDUs {
		if bad(x.Leg, x.Tag) || bad(x.Leg, x.VLAN) || len(x.Data) > vpcMaxBPDU {
			return fmt.Errorf("bad BPDU for vpc %d", x.Leg)
		}
	}
	for _, l := range m.Heard {
		if bad(l, 0) {
			return fmt.Errorf("vpc %d is out of range", l)
		}
	}
	return nil
}

// ---------------------------------------------------------------- the trees

// vpcSTPView is what the domain's engine (mlag.go) says at a moment.
type vpcSTPView struct {
	Run      bool            // this router's engine runs the legs
	Follow   bool            // the other one's does
	Session  uint64          // number of the session, 0 without one
	LinkUp   bool            // the peer link, as the spanning tree is to see it
	LinkGen  uint64          // counts how often its carrier came back
	Own      bool            // this router shows its own bridge ID, not the pair's
	Open     map[string]bool // this router's legs that carry frames, by port
	PeerOpen map[string]bool
}

// vpcTreesIO is the kernel and the ports.
func (v vpcSTPView) equal(o vpcSTPView) bool {
	return v.Run == o.Run && v.Follow == o.Follow && v.Session == o.Session && v.LinkUp == o.LinkUp && v.LinkGen == o.LinkGen &&
		v.Own == o.Own && maps.Equal(v.Open, o.Open) && maps.Equal(v.PeerOpen, o.PeerOpen)
}

type vpcTreesIO interface {
	SetState(port string, tree, state int)
	Flush(port string, tree int)
	Send(port string, f vpcBPDU)
	Configure(e stpEngine, p rstpPortInfo) // AddPort with the settings of the configuration
	States(p rstpPortInfo) map[int]int     // the states a port has now
}

type vpcBPDUKey struct {
	SSTP bool
	VLAN int
}

type vpcBPDUCopy struct {
	vpcBPDU
	at time.Time
}

type vpcTreeLeg struct {
	id      int
	port    string
	info    rstpPortInfo
	present bool        // the port is in the bridge
	running bool        // the engine has it
	states  map[int]int // what this engine decided, or the other router's told; nil: unknown
	set     map[int]int // what the kernel was told
	speed   int         // of the link when it was last up
	heard   bool        // a bridge is behind it
	busy    map[int]uint32
	copies  map[vpcBPDUKey]vpcBPDUCopy // sent by this router's engine, or to be repeated
	open    bool
	peer    bool // the other router's half is open
}

type vpcTrees struct {
	e    stpPairEngine
	io   vpcTreesIO
	out  func(*vpcSTPMsg) bool // to the other router; false without a session
	mode string                // the engine's
	ownM [6]byte

	op sync.Mutex // before the engine's lock

	mu       sync.Mutex
	linkName string
	link     rstpPortInfo
	linkIn   bool        // the peer link is in the engine
	linkSt   map[int]int // its state in each tree
	view     vpcSTPView
	legs     map[string]*vpcTreeLeg
	seq      uint32
	sw       bool // peer-switch
	pairM    [6]byte
	bit      int
	mac      [6]byte // the bridge ID's now
	now      func() time.Time
	started  time.Time // when the agent started with this domain; zero: the domain came later
	viewed   bool      // the domain's engine runs
	ready    func()    // the wait for the role is over; it must not block
}

func newVPCTrees(p vpcPlan, e stpPairEngine, mac [6]byte, io vpcTreesIO, out func(*vpcSTPMsg) bool) *vpcTrees {
	send := out
	out = func(m *vpcSTPMsg) bool { m.Mode = p.STP; return send(m) }
	t := &vpcTrees{e: e, io: io, out: out, mode: p.STP, ownM: mac, mac: mac, linkSt: map[int]int{}, legs: map[string]*vpcTreeLeg{}, now: time.Now}
	t.plan(p)
	return t
}

// plan takes the domain's settings. The ports follow with the next look at them.
func (t *vpcTrees) plan(p vpcPlan) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.linkName, t.sw = p.PeerLink, p.PeerSwitch
	t.pairM, _ = parseMAC6(p.SystemMAC)
	t.bit = 0
	if p.PeerSwitch && p.Dst.Less(p.Src) { // the two must not use the same port identifiers
		t.bit = vpcPortNoBit
	}
	have := map[string]bool{}
	for _, l := range p.Legs {
		if l.Reason != "" {
			continue
		}
		have[l.Port] = true
		if x := t.legs[l.Port]; x == nil || x.id != l.ID {
			t.legs[l.Port] = &vpcTreeLeg{id: l.ID, port: l.Port}
		}
	}
	maps.DeleteFunc(t.legs, func(p string, _ *vpcTreeLeg) bool { return !have[p] })
}

func (t *vpcTrees) isLink(port string) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	return port == t.linkName
}

// owns reports whether a port is the domain's: a leg or the peer link.
func (t *vpcTrees) owns(port string) bool {
	if t == nil {
		return false
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	return port == t.linkName || t.legs[port] != nil
}

// dress gives a port its part in the domain, and its number.
func (t *vpcTrees) dress(p *rstpPortInfo) {
	if t == nil {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if l := t.legs[p.Name]; l != nil {
		p.Pair.Leg, p.No = true, vpcLegPortNo|l.id
		return
	}
	p.Pair.PeerLink = p.Name == t.linkName
	p.No |= t.bit
}

// port takes what the agent saw of a port, and reports whether it is the domain's.
func (t *vpcTrees) port(p rstpPortInfo) bool {
	if !t.owns(p.Name) {
		return false
	}
	t.op.Lock()
	defer t.op.Unlock()
	t.mu.Lock()
	state, news := p.State, false
	p.State = "" // only the first look asks for it
	if p.Name == t.linkName {
		news = t.link != p
		if t.link.Name == "" {
			x := p
			x.State = state
			t.linkSt = t.io.States(x)
		}
		t.link = p
	} else if l := t.legs[p.Name]; l != nil {
		news = !l.present || l.info != p
		if !l.present {
			x := p
			x.State = state
			l.set = t.io.States(x)
		}
		l.info, l.present = p, true
		if p.Up && p.Speed > 0 {
			l.speed = p.Speed
		}
	}
	t.mu.Unlock()
	if news {
		t.settle()
	}
	return true
}

// gone forgets a port that left the bridge; the agent takes it out of the engine.
func (t *vpcTrees) gone(port string) {
	if t == nil {
		return
	}
	t.op.Lock()
	defer t.op.Unlock()
	t.mu.Lock()
	defer t.mu.Unlock()
	if port == t.linkName {
		t.link, t.linkIn, t.linkSt = rstpPortInfo{}, false, map[int]int{}
	}
	if l := t.legs[port]; l != nil {
		l.present, l.running, l.set, l.busy = false, false, nil, nil
	}
}

func (v vpcSTPView) anyOpen() bool {
	for _, on := range v.Open {
		if on {
			return true
		}
	}
	return false
}

// waits: the daemon has started, and the legs that the last one left open are not in the
// engine yet, because the role of this router is not known. The engine must get no port
// before them: it would open another way to the devices behind the legs, and close the loop.
// Until then the kernel forwards as it did while no daemon ran.
func (t *vpcTrees) waits() bool {
	if t == nil {
		return false
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	switch {
	case t.started.IsZero() || t.view.Run || t.view.Follow:
		return false
	case !t.viewed:
		return t.now().Sub(t.started) < vpcRoleWait
	}
	return t.view.anyOpen()
}

// update takes the domain's view.
func (t *vpcTrees) update(v vpcSTPView) {
	if t == nil {
		return
	}
	waited := t.waits()
	t.op.Lock()
	defer t.op.Unlock()
	t.mu.Lock()
	waited = waited || !t.viewed // the wait for the first view may have run out
	t.viewed = true
	if !v.Run && !v.Follow && !t.started.IsZero() && v.anyOpen() && t.now().Sub(t.started) >= vpcRoleWait {
		v.Run = true // nobody else does. If the other router turns up as the primary, this one follows it
	}
	old := t.view
	defer func() {
		if waited && t.ready != nil && !t.waits() {
			t.ready()
		}
	}()
	if v.equal(old) {
		t.mu.Unlock()
		return
	}
	t.view = v
	if v.Session != old.Session || v.Follow != old.Follow || v.Run != old.Run {
		for _, l := range t.legs {
			l.busy = nil
		}
		switch {
		case v.Session == 0:
		case v.Follow:
			t.out(&vpcSTPMsg{Ask: true})
		case v.Run && old.Run:
			t.sendAll()
		}
	}
	if v.LinkGen != old.LinkGen && v.LinkUp { // the kernel blocks a port whose link comes up
		for tree, st := range t.linkSt {
			t.io.SetState(t.linkName, tree, st)
		}
	}
	for port, l := range t.legs {
		was, wasPeer := l.open, l.peer
		l.open, l.peer = v.Open[port], v.PeerOpen[port]
		if l.open && !was {
			for tree, st := range l.set {
				t.io.SetState(port, tree, st)
			}
		}
		if wasPeer && !l.peer {
			l.busy = nil
		}
	}
	t.mu.Unlock()
	t.settle()
}

// settle brings the engine in line with the view. op is held.
func (t *vpcTrees) settle() {
	t.mu.Lock()
	v, link, linkIn := t.view, t.link, t.linkIn
	mac := t.ownM
	if t.sw && !v.Own {
		mac = t.pairM
	}
	newMAC := mac != t.mac
	t.mac = mac
	t.mu.Unlock()
	if newMAC {
		t.e.SetMAC(mac)
	}
	if link.Name != "" && (v.Run || v.Follow) { // before, nobody knows whether it is to forward
		if !linkIn {
			t.mu.Lock()
			t.linkIn = true
			st := maps.Clone(t.linkSt)
			t.mu.Unlock()
			t.e.Adopt(link.Name, st, false)
			t.io.Configure(t.e, link)
		}
		t.e.LinkChange(link.Name, v.LinkUp, link.Speed, true)
		t.e.Freeze(link.Name, v.Session == 0 && v.LinkUp)
	}
	t.mu.Lock()
	legs := slices.Collect(maps.Values(t.legs))
	t.mu.Unlock()
	slices.SortFunc(legs, func(a, b *vpcTreeLeg) int { return a.id - b.id })
	for _, l := range legs {
		t.mu.Lock()
		run, up := v.Run && l.present, l.open || l.peer
		start, stop := run && !l.running, !run && l.running
		info := l.info
		if l.speed > 0 {
			info.Speed = l.speed
		}
		l.running = run
		a := maps.Clone(l.set)
		if start {
			l.states, l.copies = maps.Clone(a), nil
		}
		if stop {
			l.states, l.copies = nil, nil
		}
		edge := !l.heard
		t.mu.Unlock()
		switch {
		case stop:
			t.e.RemovePort(l.port)
			continue
		case !run:
			continue
		case start:
			t.e.Adopt(l.port, a, edge)
			t.io.Configure(t.e, info)
		}
		t.e.LinkChange(l.port, up, info.Speed, true)
		if start {
			t.mu.Lock()
			for tree := range l.states {
				t.tell(l, tree)
			}
			t.mu.Unlock()
		}
	}
	t.e.Settle()
	t.mu.Lock()
	defer t.mu.Unlock()
	for _, l := range t.legs {
		t.apply(l)
	}
}

// apply sets a followed leg's states. mu is held.
func (t *vpcTrees) apply(l *vpcTreeLeg) {
	if !l.present || !t.view.Follow || !t.linkIn || !t.view.LinkUp || l.states == nil {
		// without the peer link they stay, until the domain closes the leg or takes it over;
		// and until the primary has said something
		return
	}
	trees := map[int]bool{}
	for tree := range t.linkSt {
		trees[tree] = true
	}
	for tree := range l.states {
		trees[tree] = true
	}
	for tree := range trees {
		want := kBlocking
		if st, ok := l.states[tree]; ok && t.linkSt[tree] == kForwarding {
			want = st
		}
		if cur, ok := l.set[tree]; ok && cur == want {
			continue
		}
		if l.set == nil {
			l.set = map[int]int{}
		}
		l.set[tree] = want
		t.io.SetState(l.port, tree, want)
	}
}

// ---------------------------------------------------------------- the engine's side

// setState takes a decision of this router's engine about any port.
func (t *vpcTrees) setState(port string, tree, st int) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if port == t.linkName {
		was := t.linkSt[tree]
		t.linkSt[tree] = st
		if st == kForwarding {
			t.io.SetState(port, tree, st)
		}
		if (was == kForwarding) != (st == kForwarding) {
			for _, l := range t.legs { // blocked before the peer link, opened after it
				if l.running {
					t.tell(l, tree)
					continue
				}
				if l.states == nil && st == kForwarding {
					l.states = map[int]int{} // not told yet: closed
				}
				t.apply(l)
			}
		}
		if st != kForwarding {
			t.io.SetState(port, tree, st)
		}
		return
	}
	l := t.legs[port]
	if l == nil || !l.running {
		if l == nil {
			t.io.SetState(port, tree, st)
		}
		return
	}
	if l.states == nil {
		l.states = map[int]int{}
	}
	if l.set == nil {
		l.set = map[int]int{}
	}
	l.states[tree], l.set[tree] = st, st
	t.io.SetState(port, tree, st)
	t.tell(l, tree)
}

// told is what the other router's half of a leg is to do: nothing passes there while the
// peer link does not join it to this router.
func (t *vpcTrees) told(l *vpcTreeLeg, tree int) int {
	if st := l.states[tree]; t.linkSt[tree] == kForwarding || st == kDisabled {
		return st
	}
	return kBlocking
}

func (t *vpcTrees) tell(l *vpcTreeLeg, tree int) {
	if t.view.Session == 0 {
		return
	}
	t.seq++
	st := t.told(l, tree)
	if t.out(&vpcSTPMsg{Seq: t.seq, States: []vpcTreeState{{l.id, tree, st}}}) && l.peer && st != kForwarding && st != kLearning {
		if l.busy == nil {
			l.busy = map[int]uint32{}
		}
		l.busy[tree] = t.seq
	}
}

// Busy: the other router has not confirmed yet that its half blocks.
func (t *vpcTrees) busy(port string, tree int) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	l := t.legs[port]
	return l != nil && l.busy[tree] != 0
}

func (t *vpcTrees) flush(port string, tree int) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if l := t.legs[port]; l != nil && l.running { // before this router tells what it hears from now on
		t.out(&vpcSTPMsg{Flush: []vpcTreeRef{{l.id, tree}}})
	}
	t.io.Flush(port, tree)
}

// send takes a BPDU of this router's engine, and reports whether the port is a leg.
func (t *vpcTrees) send(port string, f vpcBPDU) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	l := t.legs[port]
	if l == nil {
		return false
	}
	if l.open {
		t.io.Send(port, f)
	}
	f.Leg, f.Data = l.id, bytes.Clone(f.Data)
	k := vpcBPDUKey{f.SSTP, f.VLAN}
	old, ok := l.copies[k]
	if l.copies == nil {
		l.copies = map[vpcBPDUKey]vpcBPDUCopy{}
	}
	l.copies[k] = vpcBPDUCopy{f, t.now()}
	if !ok || !bytes.Equal(old.Data, f.Data) { // the other router repeats what it has
		t.out(&vpcSTPMsg{BPDUs: []vpcBPDU{f}})
	}
	return true
}

// received takes a BPDU that arrived on a port, and reports whether it is not for this
// router's engine.
func (t *vpcTrees) received(port string, f vpcBPDU) bool {
	if t == nil {
		return false
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	l := t.legs[port]
	if l == nil {
		return false
	}
	if !l.heard {
		l.heard = true
		t.out(&vpcSTPMsg{Heard: []int{l.id}})
	}
	if l.running {
		return false
	}
	if t.view.Follow {
		f.Leg, f.Data = l.id, bytes.Clone(f.Data)
		t.out(&vpcSTPMsg{BPDUs: []vpcBPDU{f}})
	}
	return true
}

// ---------------------------------------------------------------- the other router's side

func (t *vpcTrees) leg(id int) *vpcTreeLeg {
	for _, l := range t.legs {
		if l.id == id {
			return l
		}
	}
	return nil
}

// designated reports whether a BPDU is one that a port sends again and again. With MST the
// port may be the root port of the common tree and designated in an instance.
func designated(b []byte) bool {
	if m, err := decodeMSTBPDU(b); err == nil && slices.ContainsFunc(m.MSTIs, func(x mstiMsg) bool { return x.Role() == bpduRoleDesig }) {
		return true
	}
	m, err := DecodeBPDU(b)
	return err == nil && (m.Type == bpduConfig || m.Type == bpduRST && m.Role() == bpduRoleDesig)
}

func (t *vpcTrees) message(m *vpcSTPMsg) {
	if t == nil || m == nil {
		return
	}
	t.op.Lock()
	defer t.op.Unlock()
	type arrival struct {
		port string
		vpcBPDU
	}
	var in []arrival // for the engine
	settle := false
	t.mu.Lock()
	if m.Ask && t.view.Run {
		t.sendAll()
	}
	for _, id := range m.Heard {
		if l := t.leg(id); l != nil {
			l.heard = true
		}
	}
	if m.Ack != 0 {
		for _, l := range t.legs {
			maps.DeleteFunc(l.busy, func(_ int, seq uint32) bool { return seq <= m.Ack })
		}
		settle = true
	}
	bpdus := m.BPDUs
	if t.view.Follow && m.Mode != t.mode {
		// one of the two changes its mode a moment before the other: these are other trees.
		// The new engine tells its states when it starts, or when this router asks
		bpdus = nil
	} else if t.view.Follow {
		if m.Full {
			for _, l := range t.legs {
				l.states, l.copies = map[int]int{}, nil
			}
		}
		for _, s := range m.States {
			if l := t.leg(s.Leg); l != nil {
				if l.states == nil {
					l.states = map[int]int{}
				}
				l.states[s.Tree] = s.State
			}
		}
		if m.Full || len(m.States) > 0 {
			for _, l := range t.legs {
				t.apply(l)
			}
		}
		if m.Seq != 0 {
			t.out(&vpcSTPMsg{Ack: m.Seq})
		}
		for _, f := range m.Flush {
			if l := t.leg(f.Leg); l != nil && l.present {
				t.io.Flush(l.port, f.Tree)
			}
		}
	}
	for _, f := range bpdus {
		l := t.leg(f.Leg)
		switch {
		case l == nil:
		case l.running:
			if len(f.Data) > 0 {
				l.heard = true
				in = append(in, arrival{l.port, f})
			}
		case t.view.Follow:
			k := vpcBPDUKey{f.SSTP, f.VLAN}
			if l.copies == nil {
				l.copies = map[vpcBPDUKey]vpcBPDUCopy{}
			}
			if len(f.Data) == 0 || !designated(f.Data) {
				delete(l.copies, k)
			} else if len(l.copies) < 2*vpcMaxTrees {
				l.copies[k] = vpcBPDUCopy{f, t.now()}
			}
			if len(f.Data) > 0 && l.open && t.speaks(l) {
				t.io.Send(l.port, f)
			}
		}
	}
	t.mu.Unlock()
	for _, f := range in {
		if p, ok := t.e.(*pvstBridge); ok && f.SSTP {
			p.ReceiveSSTP(f.port, f.Tag, f.VLAN, f.Data)
		} else if !f.SSTP {
			t.e.Receive(f.port, f.Data)
		}
	}
	if settle {
		t.e.Settle()
	}
}

// speaks reports whether this router sends the other one's BPDUs on its half of a leg.
func (t *vpcTrees) speaks(l *vpcTreeLeg) bool {
	return t.sw && !t.view.Own || !l.peer || t.view.Session == 0
}

// sendAll tells the other router every state, and what to repeat.
func (t *vpcTrees) sendAll() {
	t.seq++
	m := &vpcSTPMsg{Full: true, Seq: t.seq}
	for _, l := range t.legs {
		if !l.running {
			continue
		}
		if l.heard {
			m.Heard = append(m.Heard, l.id)
		}
		for tree := range l.states {
			if len(m.States) == vpcTreesBatch {
				t.out(m)
				m = &vpcSTPMsg{Seq: t.seq}
			}
			m.States = append(m.States, vpcTreeState{l.id, tree, t.told(l, tree)})
		}
	}
	t.out(m)
	for _, l := range t.legs {
		for _, c := range l.copies {
			t.out(&vpcSTPMsg{BPDUs: []vpcBPDU{c.vpcBPDU}})
		}
	}
}

// tick repeats BPDUs once in a hello time, and withdraws those the engine stopped sending.
func (t *vpcTrees) tick(now time.Time) {
	if t == nil {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	for _, l := range t.legs {
		for k, c := range l.copies {
			hello := 2 * time.Second
			if m, err := DecodeBPDU(c.Data); err == nil {
				hello = time.Duration(max(1, min(secs(m.Hello), 10))) * time.Second
			}
			age := now.Sub(c.at) + 100*time.Millisecond
			switch {
			case l.running && age > 3*hello:
				delete(l.copies, k)
				c.Data = nil
				t.out(&vpcSTPMsg{BPDUs: []vpcBPDU{c.vpcBPDU}})
			case t.view.Follow && l.open && age >= hello && t.speaks(l):
				c.at = now
				l.copies[k] = c
				t.io.Send(l.port, c.vpcBPDU)
			}
		}
	}
}

// ---------------------------------------------------------------- the engines

func (b *rstpBridge) Adopt(port string, states map[int]int, edge bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.adopt == nil {
		b.adopt = map[string]stpAdopt{}
	}
	if states == nil {
		states = map[int]int{}
	}
	b.adopt[port] = stpAdopt{states, edge}
}

func (b *rstpBridge) Freeze(port string, on bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if p := b.ports[port]; p != nil {
		p.frozen = on
	}
}

func (b *rstpBridge) Settle() {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.run()
}

func (b *rstpBridge) SetMAC(mac [6]byte) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.id = makeBridgeID(b.id.Priority(), mac)
	for _, p := range b.ports {
		p.selected = false
	}
	b.run()
}

func (b *pvstBridge) Adopt(port string, states map[int]int, edge bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.adopt == nil {
		b.adopt = map[string]stpAdopt{}
	}
	b.adopt[port] = stpAdopt{states, edge}
}

func (b *pvstBridge) Freeze(port string, on bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if p := b.ports[port]; p != nil {
		p.frozen = on
		for _, t := range b.trees {
			t.Freeze(port, on)
		}
	}
}

func (b *pvstBridge) Settle() {
	b.mu.Lock()
	defer b.mu.Unlock()
	for _, v := range slices.Sorted(maps.Keys(b.trees)) {
		b.trees[v].Settle()
	}
}

func (b *pvstBridge) SetMAC(mac [6]byte) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.mac = mac
	for _, v := range slices.Sorted(maps.Keys(b.trees)) {
		b.trees[v].SetMAC(mac)
	}
}

func (io pvstTreeIO) Busy(port string, _ int) bool { return stpBusy(io.b.io, port, io.vlan) }

func (b *mstpBridge) Adopt(port string, states map[int]int, edge bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.adopt == nil {
		b.adopt = map[string]stpAdopt{}
	}
	if states == nil {
		states = map[int]int{}
	}
	b.adopt[port] = stpAdopt{states, edge}
}

func (b *mstpBridge) Freeze(port string, on bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if p := b.ports[port]; p != nil {
		p.frozen = on
	}
}

func (b *mstpBridge) Settle() {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.run()
}

func (b *mstpBridge) SetMAC(mac [6]byte) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.mac = mac
	for _, t := range b.trees {
		t.bid = makeBridgeID(t.bid.Priority(), mac)
	}
	b.reselectAll()
	b.run()
}

// ---------------------------------------------------------------- the agent

func (r *RSTP) pair() *vpcTrees {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.trees
}

func (io rstpAgentIO) Busy(port string, tree int) bool {
	t := io.r.pair()
	return t != nil && t.busy(port, tree)
}

// vpcTreesRT is the running agent's part in the domain; nil without one.
var vpcTreesRT atomic.Pointer[vpcTrees]

// pairUp joins the agent to the vPC domain the configuration has, if it can run.
func (r *RSTP) pairUp(cfg *Config, e stpEngine, mac [6]byte, start bool) {
	var t *vpcTrees
	if p, idle := planVPC(cfg); idle == "" {
		if pe, ok := e.(stpPairEngine); ok {
			t = newVPCTrees(p, pe, mac, agentTrees{r}, func(m *vpcSTPMsg) bool {
				x := vpcRT.Load()
				return x != nil && x.core.sendSTP(m)
			})
			if start {
				t.started, t.ready = time.Now(), func() {
					select {
					case r.again <- struct{}{}:
					default:
					}
				}
			}
		}
	}
	r.mu.Lock()
	r.trees = t
	r.mu.Unlock()
	vpcTreesRT.Store(t)
	if x := vpcRT.Load(); x != nil && t != nil {
		t.update(x.core.stpView(time.Now()))
	}
}

// vpcTreesSpec is what of a vPC domain the spanning tree follows: a change of it is a
// change for the unit.
func vpcTreesSpec(c *Config) any {
	p, idle := planVPC(c)
	if idle != "" {
		return nil
	}
	s := struct {
		Link, MAC string
		Switch    bool
		Src, Dst  netip.Addr
		Legs      []string
	}{Link: p.PeerLink, MAC: p.SystemMAC, Switch: p.PeerSwitch, Src: p.Src, Dst: p.Dst}
	for _, l := range p.Legs {
		if l.Reason == "" {
			s.Legs = append(s.Legs, fmt.Sprint(l.ID, " ", l.Port))
		}
	}
	return s
}

// pairChange follows a change of the configuration.
func (r *RSTP) pairChange(cfg *Config, e stpEngine) {
	p, idle := planVPC(cfg)
	t := r.pair()
	if idle == "" {
		for _, l := range p.Legs {
			if l.Reason == "" && !t.owns(l.Port) {
				e.RemovePort(l.Port) // the domain decides about it from now on
			}
		}
	}
	switch {
	case idle == "" && t != nil:
		t.op.Lock()
		was := map[string]bool{}
		t.mu.Lock()
		for n, l := range t.legs {
			was[n] = l.running
		}
		t.mu.Unlock()
		t.plan(p)
		for n, running := range was {
			if running && !t.owns(n) {
				e.RemovePort(n) // an ordinary port from now on
			}
		}
		t.mu.Lock()
		var again []rstpPortInfo // the settings may have changed
		if t.linkIn {
			again = append(again, t.link)
		}
		for _, l := range t.legs {
			if l.running {
				again = append(again, l.info)
			}
		}
		t.mu.Unlock()
		for _, x := range again {
			r.configurePort(cfg, e, x)
		}
		t.settle() // the bridge ID follows peer-switch and system-mac
		t.op.Unlock()
	case idle == "":
		mac, err := r.host.BridgeMAC()
		if err == nil {
			r.pairUp(cfg, e, mac, false)
		}
	case t != nil:
		r.mu.Lock()
		r.trees = nil
		r.mu.Unlock()
		vpcTreesRT.Store(nil)
		if pe, ok := e.(stpPairEngine); ok {
			pe.SetMAC(t.ownM)
			pe.Freeze(t.linkName, false)
		}
	}
}

// agentTrees is the agent as the vPC domain's ports see it.
type agentTrees struct{ r *RSTP }

func (a agentTrees) SetState(port string, tree, state int) {
	if a.r.vs != nil {
		a.r.vs.SetState(port, tree, state)
		return
	}
	if tree == 0 { // RSTP has no other
		a.r.setOne(port, state)
	}
}

func (a agentTrees) Flush(port string, tree int) {
	if x := vpcRT.Load(); x != nil {
		defer x.poke(vpcPokeSlow)
		defer x.core.flushed(port, time.Now())
	}
	if a.r.vs != nil {
		a.r.vs.Flush(port, tree)
		return
	}
	_ = a.r.host.Flush(port)
}

func (a agentTrees) Send(port string, f vpcBPDU) {
	if f.SSTP {
		a.r.sendSSTPOn(port, f.Tag, f.VLAN, f.Data)
		return
	}
	a.r.sendOn(port, f.Data)
}

func (a agentTrees) Configure(e stpEngine, p rstpPortInfo) { a.r.configurePort(a.r.config(), e, p) }

func (a agentTrees) States(p rstpPortInfo) map[int]int {
	if a.r.vs != nil {
		if kstateOf[p.State] != kForwarding { // the VLANs' states say nothing
			a.r.vs.open(p.Name)
			return map[int]int{}
		}
		return a.r.vs.adopt(p.Name)
	}
	st, ok := kstateOf[p.State]
	if !ok {
		return map[int]int{}
	}
	return map[int]int{0: st}
}
