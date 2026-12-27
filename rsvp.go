package main

import (
	"cmp"
	"log/slog"
	"maps"
	"net/netip"
	"slices"
	"time"
)

// The RSVP-TE engine: sessions, soft state, bandwidth and labels of the label switched
// paths through, from and to this router. It has no goroutine, socket or clock: messages
// come in through Input, time through Tick, and everything it wants done goes to the
// rsvpEnv, which must not call back. The TE manager (te.go) owns it and its lock.
//
// Every path has one rsvpLSP. Upstream of it is the previous hop (none at the head),
// downstream the next hop (none at the tail). The label is allocated when the reservation
// arrives, written to the label table, and only then told to the previous hop.

const (
	rsvpMaxLSPs     = 20000 // through this router
	rsvpMaxPerPeer  = 5000  // from one previous hop
	rsvpRetryFirst  = 500 * time.Millisecond
	rsvpRetryMax    = 7
	rsvpHelloEvery  = time.Second
	rsvpHelloMisses = 4
	rsvpListPerMsg  = 300
	rsvpEtherIPv4   = 0x0800
)

type rsvpConf struct {
	Refresh   time.Duration
	Misses    int
	Reduction bool
	Hello     bool
}

// rsvpIface is an interface with traffic engineering.
type rsvpIface struct {
	Name    string
	Index   int
	Prefix  netip.Prefix // our address with its length
	Bytes   uint64       // that may be reserved
	FlowMax uint64       // by one reservation; 0: no limit
	Up      bool
	MTU     int

	booked map[rsvpSession]map[rsvpSender]rsvpBooking
}

type rsvpBooking struct {
	rate   uint64
	hold   uint8
	shared bool // with the other paths of the tunnel (SE)
}

func (i *rsvpIface) addr() netip.Addr { return i.Prefix.Addr() }

// rsvpPacket is a message to send. With NextHop the packet leaves through Iface to that
// neighbor whatever the routing table says; Labels are pushed on it.
type rsvpPacket struct {
	Data     []byte
	Src, Dst netip.Addr
	Alert    bool // the router alert option
	TTL      uint8
	Iface    string
	NextHop  netip.Addr
	Labels   []uint32
}

type rsvpEnv interface {
	Send(p rsvpPacket)
	Local(a netip.Addr) bool
	// Route finds strict hops to an address for an LSP that came without them.
	Route(to netip.Addr, l *rsvpLSP) ([]teStep, error)
	AllocLabel() (uint32, bool)
	FreeLabel(l uint32)
	Program(label uint32, p *lfibPath) // nil: delete
	Event(l *rsvpLSP, e rsvpEvent)     // about a path that starts here
	Booked()                           // what is free on a link changed
}

type rsvpEvent struct {
	Kind string // up, changed, error, down
	Err  *rsvpError
}

// rsvpLSP is the state of one path.
type rsvpLSP struct {
	Session rsvpSession
	Sender  rsvpSender
	Attr    rsvpAttr
	Rate    uint64
	Head    bool
	Tail    bool
	Since   time.Time

	// upstream
	Prev     netip.Addr
	PrevLIH  uint32
	InIface  string
	eroIn    []rsvpERO
	hasERO   bool
	rroIn    []rsvpRR
	record   bool
	fastRR   bool
	unknown  [][]byte
	ads      *rsvpAds
	pathEnd  time.Time
	pathIn   *rsvpMsgID
	ttl      uint8
	upSender *rsvpSender // what the previous hop calls the path since it repaired it (RFC 4090)

	// downstream
	OutIface string
	Next     netip.Addr
	EROOut   []rsvpERO
	pathSent bool
	pathOut  rsvpTimer
	resvEnd  time.Time
	resvIn   *rsvpMsgID

	// the reservation
	Resv     bool
	InLabel  uint32 // 0: none
	OutLabel uint32
	RRODown  []rsvpRR
	LastErr  *rsvpError

	Backup   *rsvpBackup // te_frr.go
	backedUp netip.Addr  // the next hop Backup was found to end at
	Repair   bool        // traffic takes the backup
}

func (l *rsvpLSP) shared() bool { return l.Attr.Flags&rsvpAttrSE != 0 }

// rsvpTimer sends something and repeats it: soon after a change, then at the refresh
// interval. With refresh reduction a message has an ID, and once it is acknowledged a
// summary refresh replaces it.
type rsvpTimer struct {
	next  time.Time
	gap   time.Duration
	id    *rsvpMsgID
	acked bool
	tries int
	retry time.Time
}

type rsvpGroupKey struct {
	s    rsvpSession
	prev netip.Addr
}

// rsvpNbr is a neighbor, by the address it uses in its RSVP_HOP objects.
type rsvpNbr struct {
	Addr      netip.Addr
	Iface     string
	Reduction bool
	acks      []rsvpMsgID
	list      []rsvpMsgID // for the next summary refresh
	theirs    uint32      // hello instance
	heard     time.Time
	helloAt   time.Time
	lost      bool
	seen      time.Time
}

type rsvpInKey struct {
	nbr       netip.Addr
	epoch, id uint32
}

type rsvpInRef struct {
	resv bool
	s    rsvpSession
	snd  rsvpSender // of a path
}

type rsvpOutRef struct {
	lsp   *rsvpLSP // a Path
	group rsvpGroupKey
}

// RSVPCounters count messages.
type RSVPCounters struct {
	In, Out          map[uint8]uint64
	Malformed        uint64
	Refused, Dropped uint64 // over a limit; not for us
	Retransmitted    uint64
}

type rsvpEngine struct {
	conf    rsvpConf
	env     rsvpEnv
	log     *slog.Logger
	rnd     func() float64 // 0 to 1
	ifs     map[string]*rsvpIface
	lsps    map[rsvpSession]map[rsvpSender]*rsvpLSP
	n       int
	groups  map[rsvpGroupKey]*rsvpTimer // the Resv messages we send
	backups map[string]*rsvpBackup      // by the interface they protect (te_frr.go)
	nbrs    map[netip.Addr]*rsvpNbr
	in      map[rsvpInKey]rsvpInRef
	out     map[uint32]rsvpOutRef
	epoch   uint32
	lastID  uint32
	hello   uint32 // our instance
	count   RSVPCounters
}

func newRSVPEngine(env rsvpEnv, rnd func() float64) *rsvpEngine {
	return &rsvpEngine{conf: rsvpConf{Refresh: 30 * time.Second, Misses: 4}, env: env, log: slog.With("proto", "rsvp"), rnd: rnd,
		ifs: map[string]*rsvpIface{}, lsps: map[rsvpSession]map[rsvpSender]*rsvpLSP{}, groups: map[rsvpGroupKey]*rsvpTimer{}, backups: map[string]*rsvpBackup{},
		nbrs: map[netip.Addr]*rsvpNbr{}, in: map[rsvpInKey]rsvpInRef{}, out: map[uint32]rsvpOutRef{},
		epoch: uint32(rnd()*0xfffffe) + 1, hello: uint32(rnd()*0x7ffffffe) + 1,
		count: RSVPCounters{In: map[uint8]uint64{}, Out: map[uint8]uint64{}}}
}

func (e *rsvpEngine) lifetime(refresh time.Duration) time.Duration {
	return time.Duration((float64(e.conf.Misses) - 0.5) * 1.5 * float64(refresh))
}

// all lists the paths in a fixed order; the callers may delete while they go through it.
func (e *rsvpEngine) all() []*rsvpLSP {
	out := make([]*rsvpLSP, 0, e.n)
	for _, m := range e.lsps {
		for _, l := range m {
			out = append(out, l)
		}
	}
	slices.SortFunc(out, func(a, b *rsvpLSP) int {
		return cmp.Or(a.Session.compare(b.Session),
			a.Sender.Addr.Compare(b.Sender.Addr), cmp.Compare(a.Sender.LSP, b.Sender.LSP))
	})
	return out
}

func (e *rsvpEngine) live(l *rsvpLSP) bool { return e.lsps[l.Session][l.Sender] == l }

// ---------------------------------------------------------------- interfaces and bandwidth

// SetIfaces replaces the interfaces. Paths over one that is gone or down fail.
func (e *rsvpEngine) SetIfaces(now time.Time, ifs []rsvpIface) {
	want := map[string]bool{}
	var failed []string
	for _, i := range ifs {
		want[i.Name] = true
		old := e.ifs[i.Name]
		n := i
		n.booked = map[rsvpSession]map[rsvpSender]rsvpBooking{}
		if old != nil {
			n.booked = old.booked
			if old.Up && !i.Up || old.Prefix != i.Prefix || old.Index != i.Index {
				failed = append(failed, i.Name)
			}
		}
		e.ifs[i.Name] = &n
	}
	for _, n := range slices.Sorted(maps.Keys(e.ifs)) {
		if !want[n] {
			failed = append(failed, n)
			e.ifs[n].Up = false
		}
	}
	for _, n := range failed {
		e.linkFailed(now, n)
	}
	for n := range e.ifs {
		if !want[n] {
			for _, l := range e.all() { // what came in there
				if l.InIface == n && !l.Head {
					e.drop(now, l, true, true)
				}
			}
			delete(e.ifs, n)
		}
	}
	for _, n := range slices.Sorted(maps.Keys(e.ifs)) { // less bandwidth than is booked
		e.squeeze(now, e.ifs[n], nil)
	}
}

func (i *rsvpIface) sessions() map[rsvpSession]rsvpBooking {
	out := map[rsvpSession]rsvpBooking{}
	for s, m := range i.booked {
		t := rsvpBooking{hold: 7, shared: true}
		for _, b := range m {
			if b.shared {
				t.rate = max(t.rate, b.rate)
			} else {
				t.rate += b.rate
			}
			t.hold = min(t.hold, b.hold)
		}
		out[s] = t
	}
	return out
}

// free returns the bandwidth left for each setup priority.
func (i *rsvpIface) free() (f [8]uint64) {
	for p := range f {
		f[p] = i.Bytes
	}
	for _, b := range i.sessions() {
		for p := int(b.hold); p < 8; p++ {
			f[p] -= min(f[p], b.rate)
		}
	}
	return f
}

// fits reports whether an LSP can get its bandwidth, if need be from worse ones.
func (i *rsvpIface) fits(l *rsvpLSP) bool {
	if i.FlowMax != 0 && l.Rate > i.FlowMax {
		return false
	}
	have := uint64(0)
	if l.shared() {
		for snd, b := range i.booked[l.Session] {
			if b.shared || snd == l.Sender {
				have = max(have, b.rate)
			}
		}
	} else {
		have = i.booked[l.Session][l.Sender].rate
	}
	return l.Rate <= have || i.free()[l.Attr.Setup]+have >= l.Rate
}

func (e *rsvpEngine) book(now time.Time, l *rsvpLSP) bool {
	i := e.ifs[l.OutIface]
	if i == nil || !i.Up || !i.fits(l) {
		return false
	}
	m := i.booked[l.Session]
	if m == nil {
		m = map[rsvpSender]rsvpBooking{}
		i.booked[l.Session] = m
	}
	b := rsvpBooking{l.Rate, l.Attr.Hold, l.shared()}
	if m[l.Sender] == b {
		return true
	}
	m[l.Sender] = b
	if l.Rate > 0 {
		e.env.Booked()
		e.squeeze(now, i, &l.Session)
	}
	return true
}

func (e *rsvpEngine) unbook(l *rsvpLSP) {
	i := e.ifs[l.OutIface]
	if i == nil {
		return
	}
	if b, ok := i.booked[l.Session][l.Sender]; ok {
		delete(i.booked[l.Session], l.Sender)
		if len(i.booked[l.Session]) == 0 {
			delete(i.booked, l.Session)
		}
		if b.rate > 0 {
			e.env.Booked()
		}
	}
}

// squeeze ends the least important paths while more is booked than there is. The tunnel
// that just got its bandwidth is spared.
func (e *rsvpEngine) squeeze(now time.Time, i *rsvpIface, spare *rsvpSession) {
	for {
		var sum uint64
		var worst *rsvpSession
		var wb rsvpBooking
		for s, b := range i.sessions() {
			sum += b.rate
			if spare != nil && s == *spare || b.rate == 0 {
				continue
			}
			if worst == nil || b.hold > wb.hold || b.hold == wb.hold && (b.rate < wb.rate || b.rate == wb.rate && s.compare(*worst) < 0) {
				worst, wb = &s, b
			}
		}
		if sum <= i.Bytes || worst == nil {
			return
		}
		for _, l := range e.all() {
			if l.Session == *worst && l.OutIface == i.Name && e.live(l) {
				e.fail(now, l, rsvpError{Code: rsvpErrPolicy, Value: rsvpValPreempted})
			}
		}
		delete(i.booked, *worst)
	}
}

func (s rsvpSession) compare(o rsvpSession) int {
	return cmp.Or(s.Dst.Compare(o.Dst), cmp.Compare(s.Tunnel, o.Tunnel), cmp.Compare(s.Ext, o.Ext))
}

// ---------------------------------------------------------------- paths from here

// Signal starts a path along steps. The caller chose a sender that no other path has.
func (e *rsvpEngine) Signal(now time.Time, l *rsvpLSP, steps []teStep) bool {
	var out *rsvpIface
	for _, i := range e.ifs {
		if i.addr() == steps[0].Out && i.Up {
			out = i
		}
	}
	if out == nil {
		return false
	}
	l.Head, l.Since, l.ttl = true, now, 255
	l.OutIface, l.Next = out.Name, steps[0].In
	l.EROOut = teERO(steps)
	if !out.fits(l) {
		return false
	}
	e.add(l)
	e.triggerPath(now, l)
	return true
}

func teERO(steps []teStep) []rsvpERO {
	var out []rsvpERO
	for _, s := range steps {
		out = append(out, rsvpERO{Prefix: netip.PrefixFrom(s.In, 32)})
	}
	return out
}

// Tear ends a path that starts here.
func (e *rsvpEngine) Tear(now time.Time, l *rsvpLSP) {
	if e.live(l) {
		e.drop(now, l, false, true)
	}
}

// Stop ends every path, with messages to the neighbors.
func (e *rsvpEngine) Stop(now time.Time) {
	for _, l := range e.all() {
		if e.live(l) {
			e.drop(now, l, true, true)
		}
	}
}

func (e *rsvpEngine) add(l *rsvpLSP) {
	m := e.lsps[l.Session]
	if m == nil {
		m = map[rsvpSender]*rsvpLSP{}
		e.lsps[l.Session] = m
	}
	m[l.Sender] = l
	e.n++
}

// ---------------------------------------------------------------- sending

func (e *rsvpEngine) flags() uint8 {
	if e.conf.Reduction {
		return rsvpFlagReduction
	}
	return 0
}

func (e *rsvpEngine) emit(m *rsvpMsg, p rsvpPacket) {
	m.Flags = e.flags()
	if p.TTL == 0 {
		p.TTL = 255
	}
	m.TTL = p.TTL
	p.Data = m.encode()
	e.count.Out[m.Type]++
	e.log.Debug("sent", "type", rsvpTypeName(m.Type), "to", p.Dst, "via", p.NextHop, "if", p.Iface, "session", m.Session, "sender", m.Sender)
	e.env.Send(p)
}

// toNeighbor sends a message addressed to a neighbor, with what is waiting to be
// acknowledged to it.
func (e *rsvpEngine) toNeighbor(a netip.Addr, ifname string, m *rsvpMsg) {
	i := e.ifs[ifname]
	if i == nil {
		return
	}
	if n := e.nbrs[a]; n != nil && len(n.acks) > 0 && m.Type != rsvpHello {
		k := min(len(n.acks), 32)
		m.Acks, n.acks = n.acks[:k:k], n.acks[k:]
	}
	p := rsvpPacket{Src: i.addr(), Dst: a}
	if i.Prefix.Masked().Contains(a) {
		p.Iface, p.NextHop = ifname, a
	}
	e.emit(m, p)
}

func (e *rsvpEngine) reduces(a netip.Addr) bool {
	n := e.nbrs[a]
	return e.conf.Reduction && n != nil && n.Reduction
}

// arm prepares a timer for a message that changed (again) and returns the ID it gets.
func (e *rsvpEngine) arm(now time.Time, t *rsvpTimer, to netip.Addr, ref rsvpOutRef) *rsvpMsgID {
	e.disarm(t)
	t.gap = min(time.Second, e.conf.Refresh)
	t.next = now.Add(t.gap)
	if !e.reduces(to) {
		return nil
	}
	e.identify(now, t, ref)
	return t.id
}

// identify gives a message an ID, which the neighbor acknowledges.
func (e *rsvpEngine) identify(now time.Time, t *rsvpTimer, ref rsvpOutRef) {
	e.lastID++
	t.id, t.acked, t.tries = &rsvpMsgID{Flags: rsvpAckDesired, Epoch: e.epoch, ID: e.lastID}, false, 0
	t.retry = now.Add(rsvpRetryFirst)
	e.out[e.lastID] = ref
}

func (e *rsvpEngine) disarm(t *rsvpTimer) {
	if t.id != nil {
		delete(e.out, t.id.ID)
	}
	*t = rsvpTimer{}
}

// again says when to repeat: twice the last gap up to the refresh interval, which is
// jittered (RFC 2205 3.7).
func (e *rsvpEngine) again(now time.Time, t *rsvpTimer) {
	t.gap = min(2*t.gap, e.conf.Refresh)
	d := t.gap
	if d == e.conf.Refresh {
		d = time.Duration((0.5 + e.rnd()) * float64(d))
	}
	t.next = now.Add(d)
}

func (e *rsvpEngine) triggerPath(now time.Time, l *rsvpLSP) {
	e.arm(now, &l.pathOut, l.Next, rsvpOutRef{lsp: l})
	e.sendPath(l)
}

func (e *rsvpEngine) pathMsg(l *rsvpLSP, typ uint8) (*rsvpMsg, rsvpPacket) {
	i := e.ifs[l.OutIface]
	snd := l.Sender
	m := &rsvpMsg{Type: typ, Session: l.Session, HasSession: true, Hop: &rsvpHop{i.addr(), uint32(i.Index)}, Sender: &snd, Rate: l.Rate, HasRate: true, Ads: l.ads.through(i)} // freeRtr wants it in a PathTear too
	return m, rsvpPacket{Src: snd.Addr, Dst: l.Session.Dst, Alert: true, Iface: i.Name, NextHop: l.Next, TTL: l.ttl}
}

func (e *rsvpEngine) sendPath(l *rsvpLSP) {
	i := e.ifs[l.OutIface]
	if i == nil || l.Repair {
		e.sendRepairPath(l) // te_frr.go
		return
	}
	m, p := e.pathMsg(l, rsvpPath)
	m.RefreshMS, m.LabelReq, m.HasERO, m.ERO = uint32(e.conf.Refresh/time.Millisecond), rsvpEtherIPv4, true, l.EROOut
	a := l.Attr
	m.Attr, m.FastRR, m.Unknown, m.ID = &a, l.fastRR, l.unknown, l.pathOut.id
	if l.record {
		m.HasRRO = true
		m.RRO = append([]rsvpRR{{Addr: i.addr()}}, l.rroIn...)
	}
	l.pathSent = true
	e.emit(m, p)
}

// resvMsg describes the reservations of a tunnel for one previous hop. All go into one
// message: a receiver may take a shared reservation's list as complete.
func (e *rsvpEngine) resvMsg(k rsvpGroupKey, typ uint8, only *rsvpLSP) (*rsvpMsg, string) {
	m := &rsvpMsg{Type: typ, Session: k.s, HasSession: true, Style: rsvpStyleSE}
	in := ""
	for _, l := range e.all() {
		if l.Session != k.s || l.Prev != k.prev || l.Head || only != nil && l != only || only == nil && !l.Tail && !l.Resv {
			continue
		}
		i := e.ifs[l.InIface]
		if i == nil {
			continue
		}
		in = l.InIface
		m.Hop = &rsvpHop{i.addr(), l.PrevLIH}
		if !l.shared() {
			m.Style = rsvpStyleFF
		}
		m.Rate, m.HasRate = max(m.Rate, l.Rate), typ == rsvpResv
		f := rsvpFlow{Sender: l.Sender, Label: l.InLabel}
		if l.upSender != nil {
			f.Sender = *l.upSender
		}
		if l.Tail {
			f.Label = ldpImplicitNull
		}
		if l.record && typ == rsvpResv {
			fl := uint8(0)
			if l.Backup != nil {
				fl |= 1
			}
			if l.Repair {
				fl |= 2
			}
			f.RRO = append(f.RRO, rsvpRR{Addr: i.addr(), Flags: fl})
			if l.Attr.Flags&rsvpAttrRecord != 0 {
				f.RRO = append(f.RRO, rsvpRR{IsLab: true, Flags: 1, Label: f.Label})
			}
			f.RRO = append(f.RRO, l.RRODown...)
		}
		m.Flows = append(m.Flows, f)
	}
	return m, in
}

func (e *rsvpEngine) sendResv(k rsvpGroupKey) bool {
	t := e.groups[k]
	m, in := e.resvMsg(k, rsvpResv, nil)
	if t == nil || len(m.Flows) == 0 {
		if t != nil {
			e.disarm(t)
			delete(e.groups, k)
		}
		return false
	}
	m.RefreshMS, m.ID = uint32(e.conf.Refresh/time.Millisecond), t.id
	e.toNeighbor(k.prev, in, m)
	return true
}

func (e *rsvpEngine) triggerResv(now time.Time, l *rsvpLSP) {
	if l.Head {
		return
	}
	k := rsvpGroupKey{l.Session, l.Prev}
	t := e.groups[k]
	if t == nil {
		t = &rsvpTimer{}
		e.groups[k] = t
	}
	e.arm(now, t, l.Prev, rsvpOutRef{group: k})
	e.sendResv(k)
}

// pathErr tells the head of a path about an error, through the previous hops.
func (e *rsvpEngine) pathErr(l *rsvpLSP, err rsvpError) {
	if l.Head {
		l.LastErr = &err
		e.env.Event(l, rsvpEvent{"error", &err})
		return
	}
	snd := l.Sender
	if l.upSender != nil {
		snd = *l.upSender
	}
	e.toNeighbor(l.Prev, l.InIface, &rsvpMsg{Type: rsvpPathErr, Session: l.Session, HasSession: true, Err: &err, Sender: &snd, Rate: l.Rate, HasRate: true})
}

func (e *rsvpEngine) node(ifname string) netip.Addr {
	if i := e.ifs[ifname]; i != nil {
		return i.addr()
	}
	return netip.IPv4Unspecified()
}

// ---------------------------------------------------------------- the end of things

// unreserve takes the label and the bandwidth of a path back.
func (e *rsvpEngine) unreserve(l *rsvpLSP) {
	if l.InLabel != 0 {
		e.env.Program(l.InLabel, nil)
		e.env.FreeLabel(l.InLabel)
	}
	if l.Resv {
		e.unbook(l)
	}
	if l.resvIn != nil {
		delete(e.in, rsvpInKey{l.Next, l.resvIn.Epoch, l.resvIn.ID})
	}
	l.InLabel, l.OutLabel, l.Resv, l.RRODown, l.resvIn = 0, 0, false, nil, nil
	l.Backup, l.Repair = nil, false
}

// resvTear tells the previous hop that a reservation is gone.
func (e *rsvpEngine) resvTear(now time.Time, l *rsvpLSP) {
	k := rsvpGroupKey{l.Session, l.Prev}
	if l.Head || e.groups[k] == nil {
		return
	}
	m, in := e.resvMsg(k, rsvpResvTear, l)
	if len(m.Flows) > 0 {
		e.toNeighbor(l.Prev, in, m)
	}
}

// drop forgets a path and tells the neighbors on the sides asked for.
func (e *rsvpEngine) drop(now time.Time, l *rsvpLSP, up, down bool) {
	if up && (l.Tail || l.Resv) {
		e.resvTear(now, l)
	}
	if down && !l.Tail && l.pathSent && e.ifs[l.OutIface] != nil {
		m, p := e.pathMsg(l, rsvpPathTear)
		if l.Repair {
			e.repairTear(l, m)
		} else {
			e.emit(m, p)
		}
	}
	e.unreserve(l)
	e.disarm(&l.pathOut)
	if l.pathIn != nil {
		delete(e.in, rsvpInKey{l.Prev, l.pathIn.Epoch, l.pathIn.ID})
	}
	if e.live(l) {
		delete(e.lsps[l.Session], l.Sender)
		if len(e.lsps[l.Session]) == 0 {
			delete(e.lsps, l.Session)
		}
		e.n--
	}
	k := rsvpGroupKey{l.Session, l.Prev}
	if t := e.groups[k]; t != nil {
		if m, _ := e.resvMsg(k, rsvpResv, nil); len(m.Flows) == 0 {
			e.disarm(t)
			delete(e.groups, k)
		} else if up || down {
			e.triggerResv(now, &rsvpLSP{Session: k.s, Prev: k.prev}) // the list is shorter
		}
	}
}

// fail ends a path because of an error here: the head hears why, both sides that it is over.
func (e *rsvpEngine) fail(now time.Time, l *rsvpLSP, err rsvpError) {
	if !err.Node.IsValid() {
		err.Node = e.node(cmp.Or(l.OutIface, l.InIface))
	}
	if !l.Head {
		e.pathErr(l, err)
	}
	e.drop(now, l, true, true)
	if l.Head {
		l.LastErr = &err
		e.env.Event(l, rsvpEvent{"down", &err})
	}
}

// lostResv handles a reservation that ended downstream. The path state stays: the next
// hop may reserve again.
func (e *rsvpEngine) lostResv(now time.Time, l *rsvpLSP, err *rsvpError) {
	if !l.Resv {
		return
	}
	e.resvTear(now, l)
	e.unreserve(l)
	if l.Head {
		e.env.Event(l, rsvpEvent{"down", err})
		return
	}
	k := rsvpGroupKey{l.Session, l.Prev}
	if m, _ := e.resvMsg(k, rsvpResv, nil); len(m.Flows) > 0 {
		e.triggerResv(now, l)
	} else if t := e.groups[k]; t != nil {
		e.disarm(t)
		delete(e.groups, k)
	}
}

// LinkFailed ends or repairs every path that leaves through an interface.
func (e *rsvpEngine) linkFailed(now time.Time, ifname string) {
	for _, l := range e.all() {
		if e.live(l) && l.OutIface == ifname && !l.Tail {
			e.hopFailed(now, l)
		}
	}
}

// LinkDown is told by the link monitor, before any protocol notices.
func (e *rsvpEngine) LinkDown(now time.Time, ifname string) {
	if i := e.ifs[ifname]; i != nil && i.Up {
		i.Up = false
		e.linkFailed(now, ifname)
	}
}

func (e *rsvpEngine) hopFailed(now time.Time, l *rsvpLSP) {
	if l.Repair || e.repair(now, l) { // te_frr.go
		return
	}
	e.fail(now, l, rsvpError{Code: rsvpErrRouting, Value: rsvpValNoRoute})
}
