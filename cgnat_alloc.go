package main

// The allocator of carrier-grade NAT (cgnat.go): which subscriber has which address and
// port blocks. It has no I/O of its own; what the kernel and the log have to be told is
// collected (dirty, log) and handed over by the engine in cgnat_run.go.
//
// A block is used by one subscriber at a time. How full it is comes from the connections
// the kernel reports. When three quarters of its ports are in use, the subscriber gets
// another block of the same address, and new connections use that one; the old block stays
// with the subscriber until it has had no connection for cgnHold. A connection the
// allocator did not expect (made before it started, or copied from the other router of an
// HA pair) gives its block to the subscriber when the block is free; otherwise it only
// keeps the block from being handed out.

import (
	"net/netip"
	"slices"
	"time"
)

// cgnKey is a subscriber: an inside address in a VRF's conntrack zone.
type cgnKey struct {
	zone uint16
	ip   uint32
}

func (k cgnKey) addr() netip.Addr { return u32Addr(k.ip) }

type cgnBlock struct {
	addr, n  int32 // index of the address, number of the block
	sub      *cgnSub
	reserved bool
	shared   bool // connections of several subscribers from before: nobody gets it until they end
	conns    int  // connections, also those of others
	pins     int  // reserved ports (reservePort)
	ports    map[uint32]int32
	distinct [3]int32 // ports in use: TCP, UDP, ICMP
	since    time.Time
	idle     time.Time // the last connection ended (or, without an owner, it was released)
}

type cgnSub struct {
	key    cgnKey
	addr   int32
	blocks []*cgnBlock
	cur    *cgnBlock
	conns  int
	idle   time.Time
	since  time.Time
	full   bool // it needed another block and could not have one
	// what the kernel's map has for it
	written   string
	writtenAt time.Time
}

type cgnPool struct {
	plan   cgnPoolPlan
	index  map[uint32]int32 // address -> index
	per    int              // blocks of an address
	blocks [][]cgnBlock
	next   []int32 // where the search for a free block goes on
	free   []int   // free blocks of each address
	nsubs  []int
	subs   map[cgnKey]*cgnSub
	last   map[cgnKey]int32 // the address a subscriber had before
	dirty  map[*cgnSub]bool // the kernel's map does not have them right
	gone   []cgnKey         // subscribers whose element must go
	log    func(cgnEvent)

	misses, quota, exhausted, allocated, released uint64
	lastMissLog                                   time.Time
}

// cgnEvent is something the log is told.
type cgnEvent struct {
	Kind   string // block, block-free, pair, pair-free, session, session-end, addresses-exhausted, ports-exhausted, quota
	Time   time.Time
	Zone   uint16
	Inside netip.Addr
	Global netip.Addr
	Lo, Hi int
	Pool   string
	// a session's
	Proto         int
	InPort, GPort uint16
	Outside       netip.AddrPort
}

const cgnLastMax = 1 << 17

func newCGNPool(plan cgnPoolPlan, log func(cgnEvent)) *cgnPool {
	n := len(plan.Addrs)
	p := &cgnPool{plan: plan, index: make(map[uint32]int32, n), blocks: make([][]cgnBlock, n), next: make([]int32, n), free: make([]int, n), nsubs: make([]int, n),
		subs: map[cgnKey]*cgnSub{}, last: map[cgnKey]int32{}, dirty: map[*cgnSub]bool{}, log: log}
	if plan.blocks() {
		p.per = cgnPorts / plan.Size
	}
	for i, a := range plan.Addrs {
		p.index[addrToU32(a)] = int32(i)
		p.blocks[i] = make([]cgnBlock, p.per)
		p.free[i] = p.per
		for j := range p.blocks[i] {
			b := &p.blocks[i][j]
			b.addr, b.n = int32(i), int32(j)
			lo, hi := p.ports(b)
			b.reserved = slices.ContainsFunc(plan.Reserved, func(r cgnReserved) bool { return r.Addr == a && r.Lo <= hi && lo <= r.Hi })
			if b.reserved {
				p.free[i]--
			}
		}
	}
	return p
}

// ports are the first and last port of a block.
func (p *cgnPool) ports(b *cgnBlock) (lo, hi int) {
	lo = cgnFirstPort + int(b.n)*p.plan.Size
	return lo, lo + p.plan.Size - 1
}

// blockAt is the block of a port; nil for a port no block has.
func (p *cgnPool) blockAt(a int32, port uint16) *cgnBlock {
	if p.per == 0 || port < cgnFirstPort {
		return nil
	}
	if n := (int(port) - cgnFirstPort) / p.plan.Size; n < p.per {
		return &p.blocks[a][n]
	}
	return nil
}

func (b *cgnBlock) available() bool { return b.sub == nil && b.conns == 0 && !b.reserved && !b.shared }

// share marks a free block that has connections of several subscribers.
func (p *cgnPool) share(b *cgnBlock) {
	if b.available() {
		b.shared = true
		p.free[b.addr]--
	}
}

// take gives a block to a subscriber.
func (p *cgnPool) take(s *cgnSub, b *cgnBlock, now time.Time) {
	b.sub, b.since, b.idle = s, now, now
	p.free[b.addr]--
	s.blocks, s.full = append(s.blocks, b), false
	p.allocated++
	lo, hi := p.ports(b)
	p.log(cgnEvent{Kind: "block", Time: now, Zone: s.key.zone, Inside: s.key.addr(), Global: p.plan.Addrs[b.addr], Lo: lo, Hi: hi, Pool: p.plan.Name})
}

// drop takes a block away from its subscriber.
func (p *cgnPool) drop(b *cgnBlock, now time.Time) {
	s := b.sub
	s.blocks = slices.DeleteFunc(s.blocks, func(x *cgnBlock) bool { return x == b })
	if s.cur == b {
		s.cur = nil
		if len(s.blocks) > 0 {
			s.cur = s.blocks[0]
		}
		p.mark(s)
	}
	b.sub, b.idle = nil, now
	if b.conns == 0 && !b.reserved {
		p.free[b.addr]++
	}
	s.full = false
	p.released++
	lo, hi := p.ports(b)
	p.log(cgnEvent{Kind: "block-free", Time: now, Zone: s.key.zone, Inside: s.key.addr(), Global: p.plan.Addrs[b.addr], Lo: lo, Hi: hi, Pool: p.plan.Name})
}

// freeBlock finds a free block of an address. The search goes round, so that a released
// block rests as long as possible.
func (p *cgnPool) freeBlock(a int32, now time.Time) *cgnBlock {
	if p.free[a] <= 0 {
		return nil
	}
	var warm *cgnBlock
	for i := range p.per {
		n := (int(p.next[a]) + i) % p.per
		b := &p.blocks[a][n]
		if !b.available() {
			continue
		}
		if !b.idle.IsZero() && now.Sub(b.idle) < cgnCoolDown {
			if warm == nil {
				warm = b
			}
			continue
		}
		p.next[a] = int32((n + 1) % p.per)
		return b
	}
	return warm
}

// address chooses the address of a new subscriber: the one it had, or the one with the
// fewest subscribers. -1 when all are full.
func (p *cgnPool) address(k cgnKey) int32 {
	ok := func(a int32) bool { return p.nsubs[a] < p.plan.Limit && (p.per == 0 || p.free[a] > 0) }
	if a, had := p.last[k]; had && ok(a) {
		return a
	}
	best := int32(-1)
	for a := range p.nsubs {
		if ok(int32(a)) && !p.wholeReserved(a) && (best < 0 || p.nsubs[a] < p.nsubs[best]) {
			best = int32(a)
		}
	}
	return best
}

// wholeReserved: a one-to-one static translation has the address.
func (p *cgnPool) wholeReserved(a int) bool {
	return slices.ContainsFunc(p.plan.Reserved, func(r cgnReserved) bool { return r.Addr == p.plan.Addrs[a] && r.Lo == 0 })
}

func (p *cgnPool) join(k cgnKey, a int32, now time.Time) *cgnSub {
	s := &cgnSub{key: k, addr: a, since: now, idle: now}
	p.subs[k] = s
	p.nsubs[a]++
	delete(p.last, k)
	return s
}

// mark notes that the kernel has to be told about the subscriber.
func (p *cgnPool) mark(s *cgnSub) { p.dirty[s] = true }

// assign makes sure that a subscriber who asked has an address and a block. It reports
// false when there is none.
func (p *cgnPool) assign(k cgnKey, now time.Time) bool {
	s := p.subs[k]
	if s != nil && (p.per == 0 || s.cur != nil) {
		return true
	}
	if s == nil {
		a := p.address(k)
		if a < 0 {
			p.misses++
			if now.Sub(p.lastMissLog) >= time.Minute {
				p.lastMissLog = now
				p.log(cgnEvent{Kind: "addresses-exhausted", Time: now, Zone: k.zone, Inside: k.addr(), Pool: p.plan.Name})
			}
			return false
		}
		s = p.join(k, a, now)
		if p.per == 0 {
			p.log(cgnEvent{Kind: "pair", Time: now, Zone: k.zone, Inside: k.addr(), Global: p.plan.Addrs[a], Pool: p.plan.Name})
		}
	}
	if p.per > 0 {
		b := p.freeBlock(s.addr, now)
		if b == nil {
			p.exhaust(s, "ports-exhausted", now)
			return false
		}
		p.take(s, b, now)
		s.cur = b
	}
	p.mark(s)
	return true
}

// cgnProtoIndex is where a protocol's ports are counted.
func cgnProtoIndex(proto int) int {
	switch proto {
	case 6:
		return 0
	case 17:
		return 1
	case 1:
		return 2
	}
	return -1
}

func (b *cgnBlock) most() int32 { return max(b.distinct[0], b.distinct[1], b.distinct[2]) }

// open counts a connection of subscriber k through address a. It returns what close needs.
func (p *cgnPool) open(k cgnKey, a int32, proto int, port uint16, now time.Time) (s *cgnSub, b *cgnBlock) {
	i := cgnProtoIndex(proto)
	if p.per > 0 {
		if i < 0 {
			return nil, nil
		}
		if b = p.blockAt(a, port); b == nil || b.reserved {
			return nil, nil
		}
	}
	s = p.subs[k]
	switch {
	case p.per == 0:
		if s == nil && !p.wholeReserved(int(a)) {
			s = p.join(k, a, now)
			p.log(cgnEvent{Kind: "pair", Time: now, Zone: k.zone, Inside: k.addr(), Global: p.plan.Addrs[a], Pool: p.plan.Name})
			p.mark(s)
		}
		if s == nil {
			return nil, nil
		}
	case b.sub == nil && b.conns == 0 && !b.shared:
		if s == nil {
			s = p.join(k, a, now)
		}
		p.take(s, b, now)
		if s.cur == nil {
			s.cur = b
			p.mark(s)
		}
	}
	if s != nil {
		s.conns++
	}
	if b == nil {
		return s, nil
	}
	b.conns++
	if b.ports == nil {
		b.ports = map[uint32]int32{}
	}
	key := uint32(i)<<16 | uint32(port)
	if b.ports[key]++; b.ports[key] == 1 {
		b.distinct[i]++
		if s != nil && s.cur == b && int(b.distinct[i])*4 >= p.plan.Size*3 {
			p.grow(s, now)
		}
	}
	return s, b
}

// grow moves a subscriber whose block is filling up to another one.
func (p *cgnPool) grow(s *cgnSub, now time.Time) {
	var best *cgnBlock
	for _, b := range s.blocks {
		if b != s.cur && b.addr == s.addr && int(b.most())*2 <= p.plan.Size && (best == nil || b.most() < best.most()) {
			best = b
		}
	}
	if best == nil {
		if len(s.blocks) >= p.plan.MaxSets {
			p.exhaust(s, "quota", now)
			return
		}
		if best = p.freeBlock(s.addr, now); best == nil {
			p.exhaust(s, "ports-exhausted", now)
			return
		}
		p.take(s, best, now)
	}
	s.cur = best
	p.mark(s)
}

// exhaust notes, once, that a subscriber cannot have another block.
func (p *cgnPool) exhaust(s *cgnSub, kind string, now time.Time) {
	if s.full {
		return
	}
	s.full = true
	if kind == "quota" {
		p.quota++
	} else {
		p.exhausted++
	}
	p.log(cgnEvent{Kind: kind, Time: now, Zone: s.key.zone, Inside: s.key.addr(), Global: p.plan.Addrs[s.addr], Pool: p.plan.Name})
}

// close is the end of a connection that open counted.
func (p *cgnPool) close(s *cgnSub, b *cgnBlock, proto int, port uint16, now time.Time) {
	if s != nil {
		if s.conns--; s.conns == 0 {
			s.idle = now
		}
	}
	if b == nil {
		return
	}
	if b.conns--; b.conns == 0 {
		b.idle = now
		if b.sub == nil && !b.reserved {
			p.free[b.addr]++
			b.shared = false
		}
	}
	i := cgnProtoIndex(proto)
	key := uint32(i)<<16 | uint32(port)
	if b.ports[key]--; b.ports[key] <= 0 {
		delete(b.ports, key)
		b.distinct[i]--
	}
	if s != nil && s.full && s.cur != nil && int(s.cur.most())*2 <= p.plan.Size {
		s.full = false
	}
	// a full block that is the current one: move on as soon as another has emptied
	if s != nil && b.sub == s && s.cur != nil && s.cur != b && int(s.cur.most())*4 >= p.plan.Size*3 && int(b.most())*2 <= p.plan.Size {
		s.cur = b
		p.mark(s)
	}
}

// expire releases what has been idle for hold.
func (p *cgnPool) expire(now time.Time, hold time.Duration) {
	for k, s := range p.subs {
		for _, b := range slices.Clone(s.blocks) {
			if b.conns == 0 && b.pins == 0 && now.Sub(b.idle) >= hold {
				p.drop(b, now)
			}
		}
		if len(s.blocks) > 0 || s.conns > 0 || p.per == 0 && now.Sub(s.idle) < hold {
			continue
		}
		p.leave(k, s, now)
	}
}

// leave forgets a subscriber without blocks, but not the address it had.
func (p *cgnPool) leave(k cgnKey, s *cgnSub, now time.Time) {
	delete(p.subs, k)
	delete(p.dirty, s)
	p.nsubs[s.addr]--
	if len(p.last) >= cgnLastMax {
		for x := range p.last { // any: it is a preference, not a promise
			delete(p.last, x)
			break
		}
	}
	p.last[k] = s.addr
	if s.written != "" {
		p.gone = append(p.gone, k)
	}
	if p.per == 0 {
		p.log(cgnEvent{Kind: "pair-free", Time: now, Zone: k.zone, Inside: k.addr(), Global: p.plan.Addrs[s.addr], Pool: p.plan.Name})
	}
}

// reservePort keeps a port of a subscriber's own blocks for a mapping that another part of
// the router makes (a port mapping protocol): the wanted one if it can, else any without a
// connection. The block then stays until releasePort. ok is false when the subscriber can
// have no block, or no port of its blocks is free.
func (p *cgnPool) reservePort(k cgnKey, proto int, want uint16, now time.Time) (g netip.AddrPort, ok bool) {
	i := cgnProtoIndex(proto)
	if i < 0 || i == 2 || p.per == 0 || !p.assign(k, now) {
		return g, false
	}
	s := p.subs[k]
	try := func(b *cgnBlock, port int) bool {
		key := uint32(i)<<16 | uint32(port)
		if b == nil || b.sub != s || b.ports[key] > 0 {
			return false
		}
		if b.ports == nil {
			b.ports = map[uint32]int32{}
		}
		b.ports[key]++
		b.distinct[i]++
		b.pins++
		g, ok = netip.AddrPortFrom(p.plan.Addrs[b.addr], uint16(port)), true
		return true
	}
	if try(p.blockAt(s.addr, want), int(want)) {
		return g, ok
	}
	for _, b := range s.blocks {
		lo, hi := p.ports(b)
		for port := lo; port <= hi; port++ {
			if try(b, port) {
				return g, ok
			}
		}
	}
	return g, false
}

// releasePort gives back what reservePort returned.
func (p *cgnPool) releasePort(g netip.AddrPort, proto int, now time.Time) {
	a, ok := p.index[addrToU32(g.Addr())]
	if b := p.blockAt(a, g.Port()); ok && b != nil && b.pins > 0 {
		b.pins--
		i := cgnProtoIndex(proto)
		key := uint32(i)<<16 | uint32(g.Port())
		if b.ports[key]--; b.ports[key] <= 0 {
			delete(b.ports, key)
			b.distinct[i]--
		}
		if b.conns == 0 {
			b.idle = now
		}
	}
}

// restore puts back a subscriber from an earlier run or an earlier configuration, as far
// as it fits this pool. since is when it got each block.
func (p *cgnPool) restore(k cgnKey, addr netip.Addr, blocks []cgnSavedBlock, now time.Time) {
	a, ok := p.index[addrToU32(addr)]
	if !ok || p.subs[k] != nil || p.wholeReserved(int(a)) {
		return
	}
	s := p.join(k, a, now)
	for _, sb := range blocks {
		at, ok := p.index[addrToU32(sb.Global)]
		if !ok || p.plan.Size == 0 || sb.Size != p.plan.Size {
			continue
		}
		b := p.blockAt(at, uint16(sb.First))
		if b == nil || !b.available() {
			continue
		}
		b.sub, b.since, b.idle = s, sb.Since, now
		p.free[at]--
		s.blocks = append(s.blocks, b)
		if at == a && (s.cur == nil || sb.Current) {
			s.cur = b
		}
	}
	if p.per > 0 && s.cur == nil {
		if len(s.blocks) == 0 {
			delete(p.subs, k)
			p.nsubs[a]--
			p.last[k] = a
			return
		}
		s.cur = s.blocks[0]
	}
	p.mark(s)
}

// cgnSavedBlock is a block in the saved state.
type cgnSavedBlock struct {
	Global  netip.Addr `json:"global"`
	First   int        `json:"first"`
	Size    int        `json:"size"`
	Since   time.Time  `json:"since"`
	Current bool       `json:"current,omitempty"`
}

func (p *cgnPool) saved(s *cgnSub) []cgnSavedBlock {
	var out []cgnSavedBlock
	for _, b := range s.blocks {
		lo, _ := p.ports(b)
		out = append(out, cgnSavedBlock{p.plan.Addrs[b.addr], lo, p.plan.Size, b.since, b == s.cur})
	}
	return out
}

// value is what the kernel's map must have for a subscriber.
func (p *cgnPool) value(s *cgnSub) []byte {
	if p.per == 0 {
		a := p.plan.Addrs[s.addr].As4()
		return a[:]
	}
	if s.cur == nil {
		return nil
	}
	lo, hi := p.ports(s.cur)
	return cgnRangeData(p.plan.Addrs[s.cur.addr], lo, hi)
}

// cgnRangeData is a port range of an address as the kernel stores it in an interval map:
// the lowest value, then the highest, each field padded to 4 bytes.
func cgnRangeData(a netip.Addr, lo, hi int) []byte {
	g := a.As4()
	return []byte{g[0], g[1], g[2], g[3], byte(lo >> 8), byte(lo), 0, 0, g[0], g[1], g[2], g[3], byte(hi >> 8), byte(hi), 0, 0}
}
