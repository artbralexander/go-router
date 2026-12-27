package main

// The engine of a vPC domain (NX-OS "vpc", docs/vpc.md): what a router does with its legs,
// the port-channels it shares with the other router. It does no I/O. What it learns comes
// in as hellos, session messages and observations of the kernel, and what it wants goes
// out as hellos, messages and vpcWants, which a worker applies (mlag_run.go).
//
// The kernel is slow at times, and stuck at others. So nothing here assumes that an order
// was carried out: every step that another one depends on waits for an observation that
// shows it, made after the order (vpcObs.Applied).
//
// What must hold, whatever fails:
//
//   - a frame that came in by the peer link leaves by a leg only while the other router's
//     leg is closed. The other router opens its leg only after this one has said that it
//     blocks such frames, and that is said only once it does;
//   - a router that opens a leg without asking has cut the peer link before, for everything
//     but the control VLAN. It stays cut until the two have a session again and agree.
//
// The second is why a wrong guess about the other router (dead, or only silent?) can never
// make a loop. It can only cost connectivity, so guesses are made late.

import (
	"cmp"
	"fmt"
	"log/slog"
	"maps"
	"net"
	"slices"
	"sync"
	"time"
)

// vpcSTPWait is how long the primary's spanning tree still counts on a peer link that is
// lost, so that the secondary can close its legs first.
const vpcSTPWait = 500 * time.Millisecond

const (
	// what a leg tells the other router
	vpcClosed = "closed"
	vpcWant   = "want"
	vpcOpen   = "open"

	vpcRoleNone      = 0
	vpcRolePrimary   = 1
	vpcRoleSecondary = 2

	vpcAckWait   = time.Second     // a bundle that formed must be opened within this time
	vpcRetryWait = 3 * time.Second // the link is down this long before the next try
	vpcAskEvery  = 100 * time.Millisecond
	// after a few seconds without an answer both ends send LACP every 30 s only. A closed leg
	// that waited longer than this is taken down for a moment first: that starts it anew
	vpcLACPQuiet = 3 * time.Second
	vpcFlap      = 500 * time.Millisecond
	vpcSlip      = 2 * time.Second // a gap between two ticks: the process did not run
)

// how a leg's member links are set
const (
	vpcGateClosed = iota // nothing passes
	vpcGateJoin          // only LACP
	vpcGateOpen
)

type vpcMACKey struct {
	MAC  [6]byte
	VLAN int
}

func (k vpcMACKey) hw() net.HardwareAddr { return net.HardwareAddr(k.MAC[:]) }

// vpcHeard is a MAC address this router has heard itself.
type vpcHeard struct {
	vpcMACKey
	Port string // "" for an address of the router
	At   time.Time
	Ext  bool // the entry is one that this router wrote
}

const vpcWhyAgain = "starting LACP again"

// vpcObsLeg is what the kernel has for a leg.
type vpcObsLeg struct {
	Exists  bool // the port-channel
	Marked  bool // one of our filters is on it
	Pass    bool // ... which lets frames from the peer link out
	Down    bool // every member link is administratively down
	Carrier bool // a member link has a carrier
	LACP    bool // a member carries traffic in both directions
	Gate    int  // the most open one of the members
	Mixed   bool // the members are not all alike
	Loose   bool // a member that is shut down could still carry frames
}

type vpcObs struct {
	Applied uint64 // version of the wants that were applied before this was read
	At      time.Time
	Link    bool // the peer link has a carrier
	Cut     bool // it is cut for everything but the control VLAN
	Legs    map[int]vpcObsLeg
}

type vpcWantLeg struct {
	ID      int
	Port    string
	Members []string
	Off     []string // shut down: closed whatever the leg does
	Down    bool
	Gate    int
	Pass    bool
}

type vpcWants struct {
	Ver  uint64
	Cut  bool
	Legs []vpcWantLeg
	Shut []string // VLAN interfaces and orphan ports of a suspended secondary
	Hold []string // member links of static port-channels
}

type vpcPath struct {
	heard time.Time // the last hello that counts
	since time.Time // since when they come
	seq   uint64
	node  uint64
	pong  uint32
	next  time.Time // the next hello is due
	reply bool      // the other router asked
	bad   string    // why the last hello did not count
	badAt time.Time
}

type vpcPhase int

const (
	phaseHeld    vpcPhase = iota // links down
	phaseClosed                  // links up, nothing passes
	phaseJoining                 // LACP passes
	phaseOpen
)

type vpcLegState struct {
	vpcLeg
	phase  vpcPhase
	ver    uint64 // the wants of the last change of phase
	since  time.Time
	retry  time.Time // held until then
	delay  bool      // delay restore applies
	joined time.Time // the bundle formed
	why    string    // why it does not carry traffic
	pinged uint32    // the session ping that must be answered before the bundle may form
	heldUp time.Time // since when a closed leg has a carrier

	said  string // state last told to the other router
	seq   uint32
	acked bool // the other router blocks since seq

	peer    string // state of the other router's leg, "" when not known
	owe     uint32 // its seq that needs an ack, 0: none
	blockAt uint64 // the wants that first blocked for it
	pass    bool

	flushed time.Time // the spanning tree changed behind it
}

type vpcRemote struct {
	leg   int
	at    time.Time
	stale bool
}

type vpcLocal struct {
	leg  int
	port string
	at   time.Time
	// the topology has changed since: it counts only if it is still heard, and the other
	// router is told again, because it has forgotten the address too
	again bool
}

type vpcCore struct {
	mu   sync.Mutex
	plan vpcPlan
	log  *slog.Logger
	node uint64
	mac  [6]byte

	start, last time.Time
	ver         uint64
	obs         vpcObs
	paths       [2]vpcPath
	ping        uint32
	pings       uint32 // sent in the session
	pong        uint32 // the highest session ping that was answered
	needPong    uint32 // a hello on the keepalive path proves something only from here on
	peerPing    [2]uint32
	seq         uint64

	role, peerRole uint8
	peerPrio       uint16
	peerMAC        [6]byte
	peerNode       uint64
	peerBroken     bool // it has lost the peer link
	peerLACP       string
	met            bool // the other router was heard in this run

	sessions uint64 // how many there were
	session  bool   // TLS is up
	sentFull bool
	synced   bool // ... and both have the other's full state
	out      []vpcMsg
	broken   bool // the peer link is lost, on either side
	kernelAt time.Time
	probing  time.Time

	dual      bool // suspended: secondary, peer link lost, the other router alive
	alone     bool // the other router is gone
	cut       bool
	leaving   bool
	restoreAt time.Time
	legs      map[int]*vpcLegState
	reason    string // why the domain is not up

	stpLink bool // the peer link as the spanning tree is to see it (stpView)
	stpLost time.Time
	stpGen  uint64
	stpHold string // why the spanning tree keeps the legs closed

	// the consistency check (mlag_check.go)
	params         []vpcParam // on their way
	peerParams     []vpcParam
	peerNoGraceful bool
	judged         bool
	compared       []VPCParam
	differs        map[int]string // by vPC, 0: the domain
	noSwitch       string         // why peer-switch has no effect
	peerSnoops     bool           // it passes on IGMP and MLD
	gateway        *vpcGatewayMsg // the other router's, as last told
	trackDown      bool
	trackAt        time.Time // since when
	peerTrack      bool      // its track object is down

	local  map[vpcMACKey]vpcLocal
	remote map[vpcMACKey]vpcRemote
	event  []VPCEvent
}

// VPCEvent is an entry of the history in "show vpc".
type VPCEvent struct {
	Time time.Time `json:"time"`
	Text string    `json:"text"`
}

func newVPCCore(p vpcPlan, node uint64, mac [6]byte, now time.Time, log *slog.Logger) *vpcCore {
	c := &vpcCore{plan: p, node: node, mac: mac, log: log, start: now, last: now, ver: 1,
		legs: map[int]*vpcLegState{}, local: map[vpcMACKey]vpcLocal{}, remote: map[vpcMACKey]vpcRemote{}}
	c.restoreAt = now.Add(p.Restore)
	for _, l := range p.Legs {
		c.addLeg(l, now)
	}
	return c
}

func (c *vpcCore) addLeg(l vpcLeg, now time.Time) {
	c.legs[l.ID] = &vpcLegState{vpcLeg: l, since: now, delay: true, said: vpcOpen, seq: 1, ver: c.ver}
}

func (c *vpcCore) note(now time.Time, format string, a ...any) {
	t := fmt.Sprintf(format, a...)
	c.log.Info("vpc: " + t)
	c.event = append(c.event, VPCEvent{now, t})
	if len(c.event) > 50 {
		c.event = c.event[1:]
	}
}

// adopt takes over the legs a run of the daemon before this one left in use: they are up,
// and one of our filters is on them. Everything else starts closed.
func (c *vpcCore) adopt(o vpcObs, now time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.obs = o
	c.cut = o.Cut
	for id, l := range c.legs {
		x := o.Legs[id]
		if l.Reason == "" && x.Marked && !x.Down && x.Carrier && x.LACP && x.Gate == vpcGateOpen && !x.Mixed {
			l.phase, l.delay = phaseOpen, false
			if x.Pass {
				// the other router's leg was closed, and it cannot open it without asking
				l.peer, l.pass = vpcClosed, true
			}
			c.note(now, "vpc %d taken over from the previous run", id)
		}
	}
}

// configure changes the plan of a running engine. What the transport needs is changed by
// a restart of that (mlag_run.go).
func (c *vpcCore) configure(p vpcPlan, now time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.plan = p
	c.ver++
	c.judge(now)
	again := false
	seen := map[int]bool{}
	for _, l := range p.Legs {
		seen[l.ID] = true
		old := c.legs[l.ID]
		if old == nil || old.Port != l.Port || (old.Reason == "") != (l.Reason == "") {
			c.addLeg(l, now)
			again = true
			if c.synced { // both have been up for long: nothing to wait for
				c.legs[l.ID].delay = false
			}
			continue
		}
		old.vpcLeg = l
	}
	for id := range c.legs {
		if !seen[id] {
			delete(c.legs, id)
		}
	}
	if c.synced {
		c.sendFull(now)
		if again {
			c.out = append(c.out, vpcMsg{Again: true})
		}
	}
}

// ---------------------------------------------------------------- hellos

func (c *vpcCore) alive(path int, now time.Time) bool {
	return !c.paths[path].heard.IsZero() && now.Sub(c.paths[path].heard) < c.plan.Timeout
}

// silent is how long nothing was heard on either path.
func (c *vpcCore) silent(now time.Time) time.Duration {
	t := c.start
	for _, p := range c.paths {
		if p.heard.After(t) {
			t = p.heard
		}
	}
	return now.Sub(t)
}

type vpcSend struct {
	Path int
	vpcHello
}

// hellos are what is due now.
func (c *vpcCore) hellos(now time.Time) []vpcSend {
	c.mu.Lock()
	defer c.mu.Unlock()
	var out []vpcSend
	// after an event the other router is asked at once, until it answers
	asking := c.needPong != 0 && c.paths[vpcPathAlive].pong < c.needPong
	for i := range c.paths {
		p := &c.paths[i]
		if !p.reply && now.Before(p.next) {
			continue
		}
		c.seq++
		c.ping++
		h := vpcHello{Path: uint8(i), Role: c.role, Domain: uint16(c.plan.Domain), Priority: uint16(c.plan.Priority), Node: c.node, You: c.peerNode,
			Seq: c.seq, Ping: c.ping, Pong: c.peerPing[i], MAC: c.mac}
		if c.linkLost(now) {
			h.Flags |= vpcFlagLinkDown
		}
		if c.synced {
			h.Flags |= vpcFlagSession
		}
		every := c.plan.Interval
		if asking && i == vpcPathAlive {
			h.Flags |= vpcFlagAsk
			every = min(every, vpcAskEvery)
		} else if !c.alive(i, now) {
			h.Flags |= vpcFlagAsk
		}
		if !p.reply {
			p.next = now.Add(every)
		}
		p.reply = false
		out = append(out, vpcSend{i, h})
	}
	return out
}

// hello takes a hello that is authentic.
func (c *vpcCore) hello(path int, h vpcHello, now time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.slip(now)
	p := &c.paths[path]
	bad := ""
	switch {
	case h.Node == c.node:
		return // our own, a loop on the path
	case int(h.Path) != path:
		bad = "a hello of the other path arrived here: are the paths separate?"
	case int(h.Domain) != c.plan.Domain:
		bad = fmt.Sprintf("the other router is in vpc domain %d", h.Domain)
	case h.MAC == c.mac:
		bad = "the other router has the same MAC address"
	}
	if bad != "" {
		p.bad, p.badAt = bad, now
		return
	}
	if h.You != c.node { // it does not know this run yet, or this is an old message
		p.reply = true
		if h.You == 0 || c.peerNode == 0 || !c.alive(vpcPathLink, now) && !c.alive(vpcPathAlive, now) {
			c.meet(h)
		}
		return
	}
	if h.Node != c.peerNode {
		c.meet(h)
	}
	if h.Node == p.node && h.Seq <= p.seq {
		return // repeated
	}
	if p.heard.IsZero() || !c.alive(path, now) {
		p.since = now
		c.note(now, "the other router answers on the %s", vpcPathName(path))
	}
	p.node, p.seq, p.heard, p.bad = h.Node, h.Seq, now, ""
	p.pong = max(p.pong, h.Pong)
	c.peerPing[path] = max(c.peerPing[path], h.Ping)
	if h.Flags&vpcFlagAsk != 0 {
		p.reply = true
	}
	c.met = true
	c.peerPrio, c.peerMAC, c.peerRole = h.Priority, h.MAC, h.Role
	c.peerBroken = h.Flags&vpcFlagLinkDown != 0
	c.elect(now)
	c.step(now)
}

// meet notes the other router's run. Its numbers start again.
func (c *vpcCore) meet(h vpcHello) {
	if h.Node == c.peerNode {
		return
	}
	c.peerNode, c.peerPing = h.Node, [2]uint32{}
	for i := range c.paths {
		c.paths[i].pong = 0
	}
	if c.needPong != 0 {
		c.needPong = c.ping + 1
	}
}

func vpcPathName(path int) string {
	if path == vpcPathLink {
		return "peer link"
	}
	return "keepalive path"
}

// first says whether this router comes before the other one: the lower priority, then the
// lower MAC address.
func (c *vpcCore) first() bool {
	if d := cmp.Compare(uint16(c.plan.Priority), c.peerPrio); d != 0 {
		return d < 0
	}
	return slices.Compare(c.mac[:], c.peerMAC[:]) < 0
}

// elect gives this router its role. One that has a role keeps it; if both claim the same
// one, after both were alone, the order decides.
func (c *vpcCore) elect(now time.Time) {
	want := c.role
	switch {
	case c.peerRole == vpcRoleNone && c.role == vpcRoleNone, c.peerRole == c.role:
		want = vpcRoleSecondary
		if c.first() {
			want = vpcRolePrimary
		}
	case c.role == vpcRoleNone:
		want = vpcRoleSecondary
		if c.peerRole == vpcRoleSecondary {
			want = vpcRolePrimary
		}
	}
	if want != c.role {
		c.role = want
		c.note(now, "this router is %s", vpcRoleName(want))
	}
}

func vpcRoleName(r uint8) string {
	return [...]string{"none", "primary", "secondary"}[min(r, 2)]
}

// linkLost: this router has no peer link. A carrier alone is not one: if hellos come by the
// keepalive path only, the peer link does not carry frames.
func (c *vpcCore) linkLost(now time.Time) bool {
	return !c.obs.Link || !c.alive(vpcPathLink, now) && c.alive(vpcPathAlive, now) &&
		now.Sub(c.start) > c.plan.Timeout && now.Sub(c.paths[vpcPathAlive].since) > c.plan.Timeout
}

// ---------------------------------------------------------------- session

// connected starts a session: nothing the last one agreed on counts, except what the
// kernel does.
func (c *vpcCore) connected(now time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.dropSession()
	c.session = true
	c.step(now)
	c.sendFull(now)
}

func (c *vpcCore) disconnected(now time.Time, why string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.session {
		return
	}
	if c.synced {
		c.note(now, "session lost: %s", why)
	}
	c.dropSession()
	c.step(now)
}

func (c *vpcCore) dropSession() {
	c.session, c.synced, c.sentFull, c.out, c.params = false, false, false, nil, nil
	for _, l := range c.legs {
		l.acked, l.owe, l.pinged = false, 0, 0
	}
}

// inSession reports whether the session still counts; the transport closes it otherwise.
func (c *vpcCore) inSession() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.session
}

// messages are what is to be sent, in order.
func (c *vpcCore) messages() []vpcMsg {
	c.mu.Lock()
	defer c.mu.Unlock()
	m := c.out
	c.out = nil
	return m
}

func (c *vpcCore) sendFull(now time.Time) {
	for part := range slices.Chunk(c.plan.Check, vpcParamBatch) {
		c.out = append(c.out, vpcMsg{Params: part})
	}
	track := c.trackDown
	m := vpcMsg{Full: true, LACP: c.plan.SystemMAC, NoGraceful: c.plan.NoGraceful, Snoops: c.plan.Snoop, Track: &track}
	for _, id := range slices.Sorted(maps.Keys(c.legs)) {
		l := c.legs[id]
		m.Legs = append(m.Legs, vpcLegMsg{id, l.seq, l.said})
	}
	c.sentFull = true
	c.out = append(c.out, m)
	var b []vpcMACMsg
	for k, v := range c.local {
		b = append(b, vpcMACMsg{MAC: k.hw().String(), VLAN: k.VLAN, Leg: v.leg, Age: vpcAge(now, v.at)})
		if len(b) == vpcBatch {
			c.out, b = append(c.out, vpcMsg{MACs: b}), nil
		}
	}
	c.out = append(c.out, vpcMsg{MACs: b, Done: true})
}

func vpcAge(now, at time.Time) int { return int(max(0, now.Sub(at)) / time.Second) }

// message takes a message of the session.
func (c *vpcCore) message(m vpcMsg, now time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.session {
		return
	}
	if m.Ping != 0 {
		c.out = append(c.out, vpcMsg{Pong: m.Ping})
	}
	c.pong = max(c.pong, m.Pong)
	if m.Track != nil {
		c.peerTrack = *m.Track
	}
	if m.Gateway != nil {
		c.gateway = m.Gateway
	}
	if m.Again {
		c.sendFull(now)
	}
	if len(c.params)+len(m.Params) <= vpcMaxParams {
		c.params = append(c.params, m.Params...)
	}
	if m.Full {
		c.peerLACP, c.peerNoGraceful, c.peerSnoops = m.LACP, m.NoGraceful, m.Snoops
		c.peerParams, c.params = c.params, nil
		c.judge(now)
		there := map[int]bool{}
		for _, x := range m.Legs {
			there[x.ID] = true
		}
		for id, l := range c.legs {
			if !there[id] { // it has no such leg, so nothing leaves by it
				l.peer, l.owe = vpcClosed, 0
			}
		}
		for k, r := range c.remote {
			r.stale = true
			c.remote[k] = r
		}
	}
	for _, x := range m.Legs {
		l := c.legs[x.ID]
		if l == nil || l.Reason != "" {
			// no leg here that could send a copy: an ordinary port-channel is another LACP
			// system, and the server uses one of the two
			if x.State != vpcClosed {
				c.out = append(c.out, vpcMsg{Acks: []vpcAck{{x.ID, x.Seq}}})
			}
			continue
		}
		if x.State != l.peer {
			c.log.Debug("vpc: the other router's leg", "vpc", x.ID, "state", x.State)
		}
		l.peer, l.owe = x.State, 0
		if x.State != vpcClosed {
			l.owe = x.Seq
			if l.pass {
				l.pass = false
				c.ver++
				l.blockAt = c.ver
			}
		}
	}
	for _, a := range m.Acks {
		if l := c.legs[a.ID]; l != nil && a.Seq == l.seq && l.said != vpcClosed {
			l.acked = true
		}
	}
	for _, x := range m.MACs {
		c.remoteMAC(x, now)
	}
	if m.Done {
		for k, r := range c.remote {
			if r.stale {
				delete(c.remote, k)
			}
		}
	}
	if m.Full && !c.synced {
		c.synced = true
		c.note(now, "session with the other router is up")
		if c.dual || c.reason != "" || c.broken {
			c.delayAll(now)
		}
		c.dual = false
	}
	c.step(now)
}

// delayAll makes legs that are not in use wait: the tables of this router fill first.
func (c *vpcCore) delayAll(now time.Time) {
	c.restoreAt = now.Add(c.plan.Restore)
	for _, l := range c.legs {
		if l.phase == phaseHeld {
			l.delay = true
		}
	}
}

func (c *vpcCore) say(l *vpcLegState, state string) {
	if l.said == state {
		return
	}
	l.said = state
	l.seq++
	l.acked = false
	if c.sentFull {
		c.out = append(c.out, vpcMsg{Legs: []vpcLegMsg{{l.ID, l.seq, state}}})
	}
}

// ---------------------------------------------------------------- the state machine

func (c *vpcCore) observed(o vpcObs, now time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.obs = o
	c.step(now)
}

// kernelAnswers notes that the other router's kernel answered a probe, whatever its daemon does.
func (c *vpcCore) kernelAnswers(now time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.kernelAt = now
}

// probe reports whether the kernel of the other router is to be asked now: its daemon is
// silent, but the peer link has a carrier, so it may still forward.
func (c *vpcCore) probe(now time.Time) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.obs.Link && c.silent(now) > c.plan.Timeout
}

func (c *vpcCore) tick(now time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.step(now)
}

// leave takes the legs down before the router stops, if the other one can carry on.
func (c *vpcCore) leave(now time.Time) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.synced {
		return false
	}
	c.leaving = true
	c.step(now)
	return true
}

// left reports whether every leg is down and the other router was told.
func (c *vpcCore) left() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, l := range c.legs {
		if l.Reason == "" && l.said != vpcClosed {
			return false
		}
	}
	return len(c.out) == 0
}

func (l *vpcLegState) to(c *vpcCore, p vpcPhase, now time.Time) {
	if l.phase == p {
		return
	}
	c.ver++
	if p == phaseOpen {
		c.note(now, "vpc %d is open", l.ID)
	} else if l.phase == phaseOpen {
		c.note(now, "vpc %d is closed: %s", l.ID, l.why)
	}
	l.phase, l.ver, l.since, l.joined, l.pinged, l.heldUp = p, c.ver, now, time.Time{}, 0, time.Time{}
}

// seen returns the observation of a leg, if it was made after its last change.
func (c *vpcCore) seen(l *vpcLegState) (vpcObsLeg, bool) {
	x, ok := c.obs.Legs[l.ID]
	return x, ok && c.obs.Applied >= l.ver
}

// slip moves the clocks on when this process did not run: it has observed no silence.
func (c *vpcCore) slip(now time.Time) {
	if gap := now.Sub(c.last); gap > vpcSlip {
		c.start = c.start.Add(gap)
		c.restoreAt = c.restoreAt.Add(gap)
		for i := range c.paths {
			if !c.paths[i].heard.IsZero() {
				c.paths[i].heard, c.paths[i].since = c.paths[i].heard.Add(gap), c.paths[i].since.Add(gap)
			}
		}
	}
	c.last = now
}

func (c *vpcCore) step(now time.Time) {
	c.slip(now)
	c.stepLink(now)
	c.stepPeer(now)
	for _, id := range slices.Sorted(maps.Keys(c.legs)) {
		c.stepLeg(c.legs[id], now)
	}
	c.stepCut(now)
}

func (c *vpcCore) stepLink(now time.Time) {
	lost := c.linkLost(now)
	was := c.broken
	c.broken = lost || c.peerBroken && c.alive(vpcPathAlive, now)
	switch {
	case c.broken && !was:
		c.needPong = c.ping + 1
		c.paths[vpcPathAlive].next = now
		if c.met {
			c.note(now, "the peer link is lost")
		}
	case !c.broken && was:
		c.needPong = 0
	}
	if c.broken { // nothing can come in there, and it may come back while this daemon does not run
		for _, l := range c.legs {
			if l.pass {
				l.pass = false
				c.ver++
				l.blockAt = c.ver
			}
		}
	}
}

func (c *vpcCore) stepPeer(now time.Time) {
	heard := c.alive(vpcPathLink, now) || c.alive(vpcPathAlive, now)
	// ---- is the other router gone?
	wait := c.plan.Recover
	if !c.met {
		wait = c.plan.Reload
	}
	gone := wait > 0 && c.silent(now) >= wait
	if gone && c.obs.Link {
		// its daemon says nothing, but its kernel may still forward, and this peer link too
		if c.probing.IsZero() {
			c.probing = now
		}
		gone = now.Sub(c.probing) >= c.plan.Timeout && now.Sub(c.kernelAt) >= c.plan.Timeout
	} else {
		c.probing = time.Time{}
	}
	switch {
	case c.synced:
		c.alone = false
	case gone && !c.alone:
		c.alone = true
		c.role = vpcRolePrimary
		c.note(now, "the other router is gone: this one carries on alone")
		if c.met {
			for _, l := range c.legs { // it ran before: its tables are full
				l.delay = false
			}
		} else {
			c.restoreAt = now
		}
	}
	// ---- the secondary leaves the legs to the primary when the peer link is lost
	proof := c.needPong != 0 && c.paths[vpcPathAlive].pong >= c.needPong && c.alive(vpcPathAlive, now)
	switch {
	case c.dual && (c.alone || c.synced || c.role == vpcRolePrimary):
		c.dual = false
		c.ver++
	case !c.dual && c.broken && proof && c.role == vpcRoleSecondary && !c.synced:
		c.dual, c.alone = true, false
		c.ver++
		c.note(now, "the peer link is lost and the primary is alive: its legs carry the traffic")
	}
	if c.synced && (!c.obs.Link || !c.alive(vpcPathLink, now)) { // TCP would notice much later
		c.note(now, "session lost: the other router is silent on the peer link")
		c.dropSession()
	}
	// ---- why not up
	switch {
	case c.synced:
		c.reason = ""
	case c.alone:
		c.reason = "the other router is gone; this one carries on alone"
	case c.dual:
		c.reason = "suspended: the peer link is lost and the primary is alive"
	case c.broken && heard:
		c.reason = "the peer link is lost, the other router is alive"
	case !c.met:
		c.reason = "waiting for the other router"
		if c.plan.Reload == 0 {
			c.reason += " (no auto-recovery)"
		}
	case !heard && c.obs.Link && now.Sub(c.kernelAt) < 2*c.plan.Timeout:
		c.reason = "the other router's daemon does not answer, but its kernel does: nothing changes until it is back"
	case !heard:
		c.reason = "the other router does not answer"
	default:
		c.reason = "no session with the other router"
	}
}

// free: legs may be opened without asking, as soon as the peer link is cut.
func (c *vpcCore) free(now time.Time) bool {
	return c.alone || c.broken && !c.synced && c.role == vpcRolePrimary && c.alive(vpcPathAlive, now)
}

func (c *vpcCore) stepLeg(l *vpcLegState, now time.Time) {
	x, fresh := c.seen(l)
	if l.Reason != "" {
		l.why = l.Reason
		c.say(l, vpcClosed)
		return
	}
	// what the other router needs to know before anything else
	if l.owe != 0 && c.sentFull && !l.pass && fresh && c.obs.Applied >= l.blockAt && (x.Marked && !x.Pass || !x.Exists) {
		c.out = append(c.out, vpcMsg{Acks: []vpcAck{{l.ID, l.owe}}})
		l.owe = 0
	}
	if pass := l.peer == vpcClosed && !c.broken && !c.alone; pass != l.pass {
		l.pass = pass
		c.ver++
		if !pass {
			l.blockAt = c.ver
		}
	}
	blocked := fresh && c.obs.Applied >= l.blockAt && x.Marked && !x.Pass || l.peer == vpcClosed && c.synced
	hold := ""
	switch {
	case c.leaving:
		hold = "the router stops"
	case c.dual:
		hold = "the peer link is lost and the primary is alive"
	case len(l.Members) == 0:
		hold = "it is shut down"
	case c.stpHold != "" && c.plan.STP != "":
		hold = c.stpHold
	default:
		hold = cmp.Or(c.disagrees(l), c.offTrack(l, now))
	}
	free := c.free(now)
	may := free && c.obs.Cut && c.cut || c.synced
	switch l.phase {
	case phaseHeld:
		if l.why == "" || hold != "" {
			l.why = orStr(hold, "starting")
		}
		if fresh && (x.Down || !x.Exists) && x.Gate == vpcGateClosed && !x.Loose {
			c.say(l, vpcClosed)
		}
		switch {
		case hold != "":
		case !may:
			l.why = orStr(c.reason, "starting")
			if free {
				l.why = "cutting the peer link"
			}
			// a running router's link may come up closed: it opens faster then
			if !l.delay && c.met && now.After(l.retry) && fresh && l.said == vpcClosed {
				l.to(c, phaseClosed, now)
			}
		case l.delay && now.Before(c.restoreAt):
			l.why = fmt.Sprintf("delay restore, %d s left", int(c.restoreAt.Sub(now)/time.Second)+1)
		case now.Before(l.retry):
			if l.why != vpcWhyAgain {
				l.why = "the other router did not answer in time; next try soon"
			}
		case fresh && l.said == vpcClosed:
			l.delay = false
			l.to(c, phaseClosed, now)
		}
	case phaseClosed:
		if hold != "" {
			l.why = hold
			l.to(c, phaseHeld, now)
			break
		}
		if fresh && x.Gate == vpcGateClosed && !x.Loose {
			c.say(l, vpcClosed)
		}
		if fresh && !x.Carrier {
			l.heldUp = time.Time{}
		} else if fresh && l.heldUp.IsZero() {
			l.heldUp = now
		}
		join := func() {
			if now.Sub(l.heldUp) > vpcLACPQuiet {
				l.why, l.retry = vpcWhyAgain, now.Add(vpcFlap)
				l.to(c, phaseHeld, now)
				return
			}
			l.to(c, phaseJoining, now)
		}
		switch {
		case !fresh:
		case !x.Carrier:
			l.why = "no link"
		case !may:
			l.why = orStr(c.reason, "waiting for the other router")
		case l.said != vpcClosed:
		case free:
			join()
		case l.pinged == 0:
			// a daemon that hangs has a session too. Once the bundle forms, the partner
			// sends frames here: the other router must be there to answer
			c.pings++
			l.pinged = c.pings
			c.out = append(c.out, vpcMsg{Ping: l.pinged})
			l.why = "asking the other router"
		case c.pong >= l.pinged:
			l.pinged = 0
			join()
		}
	case phaseJoining:
		switch {
		case hold != "":
			l.why = hold
			l.to(c, phaseHeld, now)
		case !may:
			// the partner may use the link already: it must see it go
			l.why = orStr(c.reason, "waiting for the other router")
			l.retry = now.Add(vpcRetryWait)
			l.to(c, phaseHeld, now)
		case !fresh:
		case !x.Carrier:
			l.why = "no link"
			l.to(c, phaseClosed, now)
		case !x.LACP:
			l.why = "LACP has no partner yet"
			l.joined = time.Time{}
			if l.said == vpcWant {
				c.say(l, vpcClosed)
			}
		default:
			if l.joined.IsZero() {
				l.joined = now
			}
			l.why = "waiting for the other router to block"
			c.say(l, vpcWant)
			switch {
			case blocked && (l.acked && c.synced || free && c.obs.Cut && c.cut):
				l.to(c, phaseOpen, now)
				l.why = ""
				c.say(l, vpcOpen)
			case now.Sub(l.joined) > vpcAckWait:
				l.retry = now.Add(vpcRetryWait)
				l.to(c, phaseHeld, now)
			}
		}
	case phaseOpen:
		l.why = ""
		switch {
		case hold != "":
			l.why = hold
			l.to(c, phaseHeld, now)
		case !fresh:
		case !x.Marked: // made again behind our back
			l.why = "its filter was missing"
			l.to(c, phaseHeld, now)
		case !x.Carrier:
			l.why = "no link"
			l.to(c, phaseClosed, now)
		case !x.LACP:
			l.why = "LACP has lost its partner"
			l.to(c, phaseClosed, now)
		}
	}
}

// stepCut decides about the peer link: cut before legs open without asking, and joined
// again when both routers know the state of all legs and block what they must.
func (c *vpcCore) stepCut(now time.Time) {
	if !c.cut {
		if c.free(now) {
			c.cut = true
			c.ver++
		}
		return
	}
	if !c.synced || c.broken || c.alone {
		return
	}
	for _, l := range c.legs {
		if l.Reason != "" {
			continue
		}
		x, ok := c.obs.Legs[l.ID]
		if !ok || c.obs.Applied < max(l.ver, l.blockAt) || l.peer != vpcClosed && (!x.Marked || x.Pass) || l.owe != 0 ||
			l.said != vpcClosed && !l.acked {
			return
		}
	}
	c.cut = false
	c.ver++
	c.note(now, "both routers agree: the peer link carries frames again")
}

// wants is what the kernel should have.
func (c *vpcCore) wants() vpcWants {
	c.mu.Lock()
	defer c.mu.Unlock()
	w := vpcWants{Ver: c.ver, Cut: c.cut}
	for _, id := range slices.Sorted(maps.Keys(c.legs)) {
		l := c.legs[id]
		if l.Reason != "" {
			if l.Hold {
				w.Hold = append(w.Hold, l.Members...)
			}
			continue
		}
		x := vpcWantLeg{ID: id, Port: l.Port, Members: l.Members, Off: l.Off, Pass: l.pass}
		switch l.phase {
		case phaseHeld:
			x.Down = true
		case phaseJoining:
			x.Gate = vpcGateJoin
		case phaseOpen:
			x.Gate = vpcGateOpen
		}
		w.Legs = append(w.Legs, x)
	}
	if c.dual {
		w.Shut = slices.Concat(c.plan.SVIs, c.plan.Suspend)
	}
	return w
}

// ---------------------------------------------------------------- spanning tree

// sendSTP queues a message of the spanning tree (mlag_stp.go).
func (c *vpcCore) sendSTP(m *vpcSTPMsg) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.synced {
		return false
	}
	c.out = append(c.out, vpcMsg{STP: m})
	return true
}

func (c *vpcCore) holdSTP(why string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.stpHold = why
}

// stpView is what the spanning tree needs to know. When the peer link fails, both engines
// learn of it only after the secondary has closed its legs, or this router stands alone:
// a port that opened before would be a loop through them.
func (c *vpcCore) stpView(now time.Time) vpcSTPView {
	c.mu.Lock()
	defer c.mu.Unlock()
	if real := c.obs.Link && !c.obs.Cut && !c.cut && !c.broken; real {
		if !c.stpLost.IsZero() {
			c.stpGen++
		}
		c.stpLink, c.stpLost = true, time.Time{}
	} else if c.stpLink {
		if c.stpLost.IsZero() {
			c.stpLost = now
		}
		if c.dual || c.alone || c.free(now) && now.Sub(c.stpLost) > vpcSTPWait {
			c.stpLink = false
		}
	}
	v := vpcSTPView{Run: c.role == vpcRolePrimary, Follow: c.role == vpcRoleSecondary, LinkUp: c.stpLink, LinkGen: c.stpGen, Own: c.dual || c.noSwitch != "",
		Open: map[string]bool{}, PeerOpen: map[string]bool{}}
	if c.synced {
		v.Session = c.sessions
	}
	for _, l := range c.legs {
		if l.Reason != "" {
			continue
		}
		if l.phase == phaseOpen {
			v.Open[l.Port] = true
		}
		if l.peer != "" && l.peer != vpcClosed && !c.alone && (c.synced || !c.free(now)) {
			v.PeerOpen[l.Port] = true
		}
	}
	return v
}

// ---------------------------------------------------------------- IGMP and MLD

// snoopView is what the exchange of multicast receivers needs to know (mlag_mcast.go).
func (c *vpcCore) snoopView() vpcSnoopView {
	c.mu.Lock()
	defer c.mu.Unlock()
	v := vpcSnoopView{Legs: map[int]vpcSnoopLeg{}}
	if c.synced && c.plan.Snoop && c.peerSnoops {
		v.Session = c.sessions
	}
	for id, l := range c.legs {
		if l.Reason == "" {
			v.Legs[id] = vpcSnoopLeg{l.Port, l.Members, l.phase == phaseOpen}
		}
	}
	return v
}

func (c *vpcCore) sendSnoop(ms []vpcSnoopMsg) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.synced && c.peerSnoops {
		for part := range slices.Chunk(ms, vpcSnoopBatch) {
			c.out = append(c.out, vpcMsg{Snoop: part})
		}
	}
}

// ---------------------------------------------------------------- MAC addresses

// legOf is the leg a port is, 0 for another port.
func (c *vpcCore) legOf(port string) int {
	for id, l := range c.legs {
		if l.Port == port && l.Reason == "" {
			return id
		}
	}
	return 0
}

// heard takes the addresses this router has heard, all of them, and tells the other router
// what changed.
func (c *vpcCore) heard(hs []vpcHeard, now time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	var news []vpcMACMsg
	have := map[vpcMACKey]bool{}
	for _, h := range hs {
		if h.Port == c.plan.PeerLink || h.VLAN == 0 {
			continue
		}
		v := vpcLocal{leg: c.legOf(h.Port), port: h.Port, at: h.At}
		if l := c.legs[v.leg]; l != nil && h.Ext && h.At.Before(l.flushed) {
			continue // the bridge spares such an entry when it flushes the port
		}
		have[h.vpcMACKey] = true
		old, ok := c.local[h.vpcMACKey]
		if !ok && len(c.local) >= vpcMaxMACs {
			continue
		}
		if r, there := c.remote[h.vpcMACKey]; there && (r.leg != v.leg || v.leg == 0) {
			if r.at.After(h.At) {
				continue // it has moved there since
			}
			delete(c.remote, h.vpcMACKey)
			ok = false // the other router must hear of it
		}
		c.local[h.vpcMACKey] = v
		if !ok || old.leg != v.leg || old.again {
			news = append(news, vpcMACMsg{MAC: h.hw().String(), VLAN: h.VLAN, Leg: v.leg, Age: vpcAge(now, h.At)})
		}
	}
	for k, v := range c.local {
		if have[k] {
			continue
		}
		// a leg that fails loses its addresses, but the server is still there
		if l := c.legs[v.leg]; l != nil && l.phase != phaseOpen && !v.again && now.Sub(v.at) < c.plan.Aging {
			continue
		}
		delete(c.local, k)
		news = append(news, vpcMACMsg{MAC: k.hw().String(), VLAN: k.VLAN, Gone: true})
	}
	if !c.sentFull {
		return // the full state has them
	}
	for part := range slices.Chunk(news, vpcBatch) {
		c.out = append(c.out, vpcMsg{MACs: part})
	}
}

// flushed follows a topology change of the spanning tree: what is known of the addresses
// behind a leg, from either router, is worth nothing any more. The bridge forgets what it
// learned, but not the entries that this router wrote: with them the frames would go on to
// where the network blocks them. Without them the frames are flooded until the address is heard.
func (c *vpcCore) flushed(port string, now time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	id := c.legOf(port)
	if id == 0 {
		return
	}
	c.legs[id].flushed = now
	for k, v := range c.local {
		if v.leg == id {
			v.again = true
			c.local[k] = v
		}
	}
	maps.DeleteFunc(c.remote, func(_ vpcMACKey, r vpcRemote) bool { return r.leg == id })
}

func (c *vpcCore) remoteMAC(x vpcMACMsg, now time.Time) {
	hw, _ := net.ParseMAC(x.MAC)
	k := vpcMACKey{[6]byte(hw), x.VLAN}
	if x.Gone {
		delete(c.remote, k)
		return
	}
	at := now.Add(-time.Duration(min(x.Age, 1e6)) * time.Second)
	if v, ok := c.local[k]; ok && (v.leg != x.Leg || v.leg == 0) {
		if v.at.After(at) {
			return // it is here; the other router hears so
		}
		delete(c.local, k)
	}
	if _, ok := c.remote[k]; ok || len(c.remote) < vpcMaxMACs {
		c.remote[k] = vpcRemote{leg: x.Leg, at: at}
	}
}

// places are the entries this router's bridge needs for what it does not hear itself:
// an address behind a leg is reached by the own leg, or by the peer link while that is
// closed; one behind a port of the other router always by the peer link. While that carries
// nothing there is no entry: the frames are flooded, and find another way if there is one.
func (c *vpcCore) places() map[vpcMACKey]string {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := map[vpcMACKey]string{}
	dead := c.broken || c.cut || c.alone
	where := func(leg int) string {
		if l := c.legs[leg]; l != nil && l.Reason == "" && l.phase == phaseOpen {
			return l.Port
		}
		return c.plan.PeerLink
	}
	for k, v := range c.local {
		if l := c.legs[v.leg]; v.leg != 0 && !v.again && l != nil && l.phase != phaseOpen && !dead {
			out[k] = c.plan.PeerLink
		}
	}
	for k, r := range c.remote {
		if port := where(r.leg); port != c.plan.PeerLink || !dead {
			out[k] = port
		}
	}
	return out
}
