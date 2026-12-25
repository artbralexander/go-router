package main

import (
	"encoding/binary"
	"errors"
	"math"
	"net/netip"
	"slices"
	"sort"
	"time"
)

// Bootstrap router (RFC 5059): candidate BSRs elect one of them, candidate RPs announce
// themselves to it, and it floods the resulting RP-set to every PIM router hop by hop.
// The routers then compute the same RP for each group (hash, RFC 7761 4.7.2). Scoped
// zones are not implemented: a scoped message is treated like the others.

var (
	pimBSPeriod   = 60 * time.Second
	pimBSTimeout  = 130 * time.Second
	pimBSMinEvery = 10 * time.Second
	pimBSUnit     = time.Second // unit of BS_Rand_Override, 5 to 23 of them
	pimCRPEvery   = 60 * time.Second
)

// ---- messages

type bsmRP struct {
	Addr     netip.Addr
	Holdtime uint16
	Priority uint8
}

type bsmGroup struct {
	Prefix  netip.Prefix
	Bidir   bool
	RPCount int // RPs of the range in all fragments
	RPs     []bsmRP
}

type bsmMsg struct {
	Tag      uint16
	HashLen  uint8
	Priority uint8
	BSR      netip.Addr
	Groups   []bsmGroup
}

const pimNoForward = 0x80 // in the second byte of the PIM header

func (m *bsmMsg) encode(noForward bool) []byte {
	b := binary.BigEndian.AppendUint16(nil, m.Tag)
	b = appendEncUnicast(append(b, m.HashLen, m.Priority), m.BSR)
	for _, g := range m.Groups {
		b = appendEncRange(b, g.Prefix, g.Bidir)
		b = append(b, byte(g.RPCount), byte(len(g.RPs)), 0, 0)
		for _, r := range g.RPs {
			b = appendEncUnicast(b, r.Addr)
			b = binary.BigEndian.AppendUint16(b, r.Holdtime)
			b = append(b, r.Priority, 0)
		}
	}
	if noForward {
		return pimMessageFlags(pimBootstrap, pimNoForward, b)
	}
	return pimMessage(pimBootstrap, b)
}

func parseBSM(b []byte) (_ *bsmMsg, err error) {
	defer recoverInput("pim bootstrap", &err)
	if len(b) < 4 {
		return nil, errPIMShort
	}
	m := &bsmMsg{Tag: binary.BigEndian.Uint16(b), HashLen: b[2], Priority: b[3]}
	if m.BSR, b, err = parseEncUnicast(b[4:]); err != nil {
		return nil, err
	}
	if int(m.HashLen) > m.BSR.BitLen() {
		return nil, errors.New("bad hash mask length")
	}
	for len(b) > 0 {
		g, r, err := parseGroupRange(b)
		if err != nil {
			return nil, err
		}
		if len(r) < 4 {
			return nil, errPIMShort
		}
		bg := bsmGroup{Prefix: g, Bidir: b[2]&pimEncBidir != 0, RPCount: int(r[0])}
		n := int(r[1])
		b = r[4:]
		for ; n > 0; n-- {
			var rp bsmRP
			if rp.Addr, b, err = parseEncUnicast(b); err != nil {
				return nil, err
			}
			if len(b) < 4 {
				return nil, errPIMShort
			}
			rp.Holdtime, rp.Priority = binary.BigEndian.Uint16(b), b[2]
			b = b[4:]
			bg.RPs = append(bg.RPs, rp)
		}
		m.Groups = append(m.Groups, bg)
	}
	return m, nil
}

// parseGroupRange reads an encoded group address as a prefix.
func parseGroupRange(b []byte) (netip.Prefix, []byte, error) {
	a, n, r, err := parseEncGroup(b)
	if err != nil {
		return netip.Prefix{}, nil, err
	}
	if n < 4 || n > a.BitLen() || !a.IsMulticast() {
		return netip.Prefix{}, nil, errors.New("bad group range")
	}
	return netip.PrefixFrom(a, n).Masked(), r, nil
}

func appendEncRange(b []byte, g netip.Prefix, bidir bool) []byte {
	n := len(b)
	b = appendEncGroup(b, g.Addr(), g.Bits())
	if bidir {
		b[n+2] = pimEncBidir
	}
	return b
}

type crpAdv struct {
	Holdtime uint16
	Priority uint8
	RP       netip.Addr
	Groups   []bsrRange
}

func (m *crpAdv) encode() []byte {
	b := binary.BigEndian.AppendUint16([]byte{byte(len(m.Groups)), m.Priority}, m.Holdtime)
	b = appendEncUnicast(b, m.RP)
	for _, g := range m.Groups {
		b = appendEncRange(b, g.Prefix, g.Bidir)
	}
	return pimMessage(pimCandRP, b)
}

func parseCRPAdv(b []byte) (_ *crpAdv, err error) {
	defer recoverInput("pim candidate rp", &err)
	if len(b) < 4 {
		return nil, errPIMShort
	}
	m, n := &crpAdv{Priority: b[1], Holdtime: binary.BigEndian.Uint16(b[2:])}, int(b[0])
	if m.RP, b, err = parseEncUnicast(b[4:]); err != nil {
		return nil, err
	}
	for ; n > 0; n-- {
		g, r, err := parseGroupRange(b)
		if err != nil {
			return nil, err
		}
		m.Groups = append(m.Groups, bsrRange{g, b[2]&pimEncBidir != 0})
		b = r
	}
	return m, nil
}

// ---- RP-set and hash

type bsrRP struct {
	prio  uint8
	exp   time.Time
	since time.Time
	hold  uint16
}

// bsrRange is a group range of the RP-set; sparse and bidirectional RPs of a range are
// apart.
type bsrRange struct {
	netip.Prefix
	Bidir bool
}

type bsrSet map[bsrRange]map[netip.Addr]*bsrRP

// pick chooses the RP of a group: the longest range (a bidirectional one before an equal
// one that is not, and only if bidirOK), then the lowest priority value, the highest hash
// and the highest address.
func (s bsrSet) pick(g netip.Addr, hashLen int, bidirOK bool) (rp netip.Addr, bidir, ok bool) {
	var set map[netip.Addr]*bsrRP
	n := -1
	for p, m := range s {
		if len(m) > 0 && (bidirOK || !p.Bidir) && p.Contains(g) && (p.Bits() > n || p.Bits() == n && p.Bidir) {
			set, n, bidir = m, p.Bits(), p.Bidir
		}
	}
	var best netip.Addr
	var bestPrio uint8
	var bestHash uint32
	for a, r := range set {
		h := rpHash(g, hashLen, a)
		if !best.IsValid() || r.prio < bestPrio || r.prio == bestPrio && (h > bestHash || h == bestHash && a.Compare(best) > 0) {
			best, bestPrio, bestHash = a, r.prio, h
		}
	}
	return best, bidir, best.IsValid()
}

// rpHash is Value(G,M,C) of RFC 7761 4.7.2; an IPv6 address counts as the XOR of its words.
func rpHash(g netip.Addr, maskLen int, c netip.Addr) uint32 {
	if p, err := g.Prefix(maskLen); err == nil {
		g = p.Addr()
	}
	const a, b = 1103515245, 12345
	return (a*((a*addrWord(g)+b)^addrWord(c)) + b) & 0x7fffffff
}

func addrWord(a netip.Addr) uint32 {
	var w uint32
	for b := a.AsSlice(); len(b) >= 4; b = b[4:] {
		w ^= binary.BigEndian.Uint32(b)
	}
	return w
}

// ---- state

type bsrState struct {
	// "" accepts any BSR, "preferred" follows one; as a candidate the router is
	// "pending", "elected" or a "candidate" behind a better one.
	state    string
	addr     netip.Addr // the BSR we follow, or ourselves
	prio     uint8
	hash     int
	timer    time.Time // Bootstrap Timer
	since    time.Time
	set      bsrSet
	last     [][]byte // the bodies of the last Bootstrap message, for new neighbors
	lastTag  uint16
	partial  map[bsrRange][]bsmRP
	started  time.Time
	accepted bool

	own     netip.Addr // our address as a candidate
	ownPrio int
	ownHash int
	crp     bsrSet // elected: what the candidate RPs told us
	dead    bsrSet // elected: withdrawn, announced once more with holdtime zero
	sentAt  time.Time
	nextCRP time.Time
	crpTo   netip.Addr
	crpSent map[netip.Addr][]bsrRange // our announcements at the BSR
	rx, tx  uint64
}

func newBSRState() bsrState {
	return bsrState{set: bsrSet{}, crp: bsrSet{}, dead: bsrSet{}, partial: map[bsrRange][]bsmRP{}, crpSent: map[netip.Addr][]bsrRange{}, started: time.Now()}
}

// candAddr is the address of a candidate given by interface or address; invalid while
// the interface has none.
func (p *PIM) candAddr(ifname, addr string) netip.Addr {
	if addr != "" {
		if a, err := netip.ParseAddr(addr); err == nil && p.isLocal(a) {
			return a
		}
		return netip.Addr{}
	}
	if i := p.byName[ifname]; i != nil && !p.v6 {
		return i.addr()
	}
	info, err := p.links.look(pimIfKey{name: ifname}, p.resolver(ifname, ""))
	if err != nil {
		return netip.Addr{}
	}
	if p.v6 {
		if len(info.Addr6) == 0 {
			return netip.Addr{}
		}
		return info.Addr6[0].Addr()
	}
	return info.Addr
}

// weightBetter compares candidates: the higher priority, then the higher address.
func weightBetter(p1 uint8, a1 netip.Addr, p2 uint8, a2 netip.Addr) bool {
	return p1 > p2 || p1 == p2 && a1.Compare(a2) > 0
}

// bsrFollowConfig takes over a changed configuration, and the candidate's address.
func (p *PIM) bsrFollowConfig(now time.Time) {
	b, c := &p.bsr, p.cfg.BSRCandidate
	own := netip.Addr{}
	if c != nil {
		own = p.candAddr(c.Interface, c.Address)
	}
	prio, hash := 0, 0
	if c != nil {
		prio, hash = c.Priority, c.hashLen(p.v6)
	}
	if own == b.own && prio == b.ownPrio && hash == b.ownHash {
		return
	}
	if b.state == "elected" {
		p.originateBSM(now, true) // step down
	}
	b.own, b.ownPrio, b.ownHash = own, prio, hash
	if own.IsValid() {
		if b.state == "" || b.state == "pending" || b.state == "elected" || !b.addr.IsValid() || weightBetter(uint8(c.Priority), own, b.prio, b.addr) {
			p.bsrPending(now)
		} else {
			b.state = "candidate"
		}
		return
	}
	switch b.state {
	case "candidate":
		b.state = "preferred"
	case "pending", "elected":
		b.state, b.addr = "", netip.Addr{}
	}
}

func (c *PIMBSRConf) hashLen(v6 bool) int {
	switch {
	case c.HashLen != nil:
		return *c.HashLen
	case v6:
		return 126
	}
	return 0
}

func (p *PIM) bsrPending(now time.Time) {
	b, c := &p.bsr, p.cfg.BSRCandidate
	my := uint8(c.Priority)
	best, bestAddr := my, b.own
	if b.addr.IsValid() && b.addr != b.own {
		best, bestAddr = max(b.prio, my), b.addr
	}
	delay := 5 + 2*math.Log2(1+float64(best-my))
	word := func(a netip.Addr) float64 { return float64(binary.BigEndian.Uint32(a.AsSlice())) }
	if best == my {
		delay += math.Log2(1+max(0, word(bestAddr)-word(b.own))) / 16
	} else {
		delay += 2 - word(b.own)/(1<<31)
	}
	b.state, b.addr, b.prio, b.hash = "pending", b.own, my, c.hashLen(p.v6)
	b.timer = now.Add(time.Duration(delay * float64(pimBSUnit)))
	b.since = now
}

func (p *PIM) bsrTimers(now time.Time) {
	b := &p.bsr
	p.bsrFollowConfig(now)
	for _, set := range []bsrSet{b.set, b.crp} {
		for g, m := range set {
			for a, r := range m {
				if now.After(r.exp) {
					delete(m, a)
					p.recompute()
				}
			}
			if len(m) == 0 {
				delete(set, g)
			}
		}
	}
	if b.state != "" && !now.Before(b.timer) {
		switch b.state {
		case "pending":
			b.state, b.since = "elected", now
			b.crp, b.dead, b.crpTo = bsrSet{}, bsrSet{}, netip.Addr{}
			p.log.Info("this router is the bootstrap router", "addr", b.own, "priority", b.prio)
			p.candidateRPs(now)
			p.originateBSM(now, false)
		case "elected":
			p.originateBSM(now, false)
		case "candidate":
			p.log.Info("bootstrap router lost", "bsr", b.addr)
			p.bsrPending(now)
		case "preferred":
			p.log.Info("bootstrap router lost", "bsr", b.addr)
			// what it told us stays for another holdtime, until a new one is elected
			for _, m := range b.set {
				for _, r := range m {
					r.exp = now.Add(time.Duration(r.hold) * time.Second)
				}
			}
			b.state, b.addr, b.last = "", netip.Addr{}, nil
		}
	}
	p.candidateRPs(now)
}

// ---- receiving

func (p *PIM) recvBSM(i *pimIface, src, dst netip.Addr, flags byte, body []byte) {
	b := &p.bsr
	b.rx++
	m, err := parseBSM(body)
	if err != nil || i.cfg.BSRBorder || p.isLocal(m.BSR) || m.BSR.Is6() != p.v6 {
		return
	}
	now := time.Now()
	forward := false
	if dst.IsMulticast() && flags&pimNoForward == 0 {
		if r, ok := p.rpfFor(m.BSR); !ok || r.ifc != i || r.nbr != src {
			p.log.Debug("bootstrap message from the wrong side", "if", i.ifc.Name, "src", src, "bsr", m.BSR)
			return
		}
		forward = true
	} else if b.accepted || now.After(b.started.Add(pimBSPeriod)) {
		return // a refresh for routers that have just started
	}
	preferred := b.state == "" || m.BSR == b.addr && m.Priority >= b.prio || weightBetter(m.Priority, m.BSR, b.prio, b.addr)
	switch {
	case preferred:
		p.followBSR(m, body, now)
		if forward {
			p.floodBSM(pimMessage(pimBootstrap, body), i)
		}
	case b.state == "candidate" && m.BSR == b.addr:
		// our BSR stepped down
		p.floodBSM(pimMessage(pimBootstrap, body), i)
		if weightBetter(uint8(p.cfg.BSRCandidate.Priority), b.own, m.Priority, m.BSR) {
			b.prio = m.Priority
			p.bsrPending(now)
		} else {
			p.followBSR(m, body, now)
		}
	case b.state == "preferred" && m.BSR == b.addr:
		p.followBSR(m, body, now) // lower than before, and still the only one we know
		p.floodBSM(pimMessage(pimBootstrap, body), i)
	case b.state == "pending":
		p.floodBSM(pimMessage(pimBootstrap, body), i)
	case b.state == "elected":
		if b.timer = b.sentAt.Add(pimBSMinEvery); b.timer.Before(now) {
			p.originateBSM(now, false)
		}
	}
}

func (p *PIM) followBSR(m *bsmMsg, body []byte, now time.Time) {
	b := &p.bsr
	if b.addr != m.BSR || b.state == "pending" || b.state == "elected" {
		p.log.Info("bootstrap router", "addr", m.BSR, "priority", m.Priority)
		b.since = now
	}
	b.state = "preferred"
	if b.own.IsValid() {
		b.state = "candidate"
	}
	if b.lastTag != m.Tag || b.addr != m.BSR {
		b.last, b.partial = nil, map[bsrRange][]bsmRP{}
	}
	if len(b.last) < 64 {
		b.last = append(b.last, slices.Clone(body))
	}
	b.addr, b.prio, b.hash, b.lastTag, b.accepted = m.BSR, m.Priority, int(m.HashLen), m.Tag, true
	b.timer = now.Add(pimBSTimeout)
	for _, g := range m.Groups {
		k, rps := bsrRange{g.Prefix, g.Bidir}, g.RPs
		if len(rps) < g.RPCount { // the rest is in other fragments
			rps = append(b.partial[k], rps...)
			b.partial[k] = rps
			if len(rps) < g.RPCount {
				continue
			}
			delete(b.partial, k)
		}
		b.storeRange(k, rps, now)
	}
	p.recompute()
	p.candidateRPs(now)
}

// storeRange replaces the RPs of a group range.
func (b *bsrState) storeRange(g bsrRange, rps []bsmRP, now time.Time) {
	old, set := b.set[g], map[netip.Addr]*bsrRP{}
	for _, r := range rps {
		if r.Holdtime == 0 || r.Addr.IsMulticast() || r.Addr.IsUnspecified() {
			continue
		}
		n := &bsrRP{prio: r.Priority, hold: r.Holdtime, exp: now.Add(time.Duration(r.Holdtime) * time.Second), since: now}
		if o := old[r.Addr]; o != nil {
			n.since = o.since
		}
		set[r.Addr] = n
	}
	if len(set) == 0 {
		delete(b.set, g)
		return
	}
	b.set[g] = set
}

// floodBSM forwards a Bootstrap message to every PIM neighbor; from is where it came from.
func (p *PIM) floodBSM(msg []byte, from *pimIface) {
	for _, i := range p.ifaces {
		if i.cfg.BSRBorder || len(i.nbrs) == 0 || i == from && len(i.nbrs) == 1 {
			continue
		}
		p.bsr.tx++
		p.multicastPIM(i, msg)
	}
}

// primeNeighbor gives a router that has just started the RP-set.
func (p *PIM) primeNeighbor(i *pimIface, nbr *pimNbr) {
	if len(p.bsr.last) == 0 || i.cfg.BSRBorder {
		return
	}
	for _, n := range i.nbrs { // the DR does it, or who would be the DR without nbr
		if n != nbr && (n.drPrio > i.drPrio || n.drPrio == i.drPrio && n.addr.Compare(i.addr()) > 0) {
			return
		}
	}
	p.sendHello(i, i.holdtime())
	for _, body := range p.bsr.last {
		p.multicastPIM(i, pimMessageFlags(pimBootstrap, pimNoForward, body))
	}
}

// ---- the elected BSR

func (p *PIM) recvCRPAdv(m *crpAdv, now time.Time) {
	b := &p.bsr
	if b.state != "elected" || m.RP.Is6() != p.v6 || m.RP.IsMulticast() || m.RP.IsUnspecified() {
		return
	}
	if len(m.Groups) == 0 {
		m.Groups = []bsrRange{{Prefix: p.cfg.allGroups(p.v6)}}
	}
	changed := false
	for _, g := range m.Groups {
		old := b.crp[g][m.RP]
		if m.Holdtime == 0 {
			if old != nil {
				delete(b.crp[g], m.RP)
				if b.dead[g] == nil {
					b.dead[g] = map[netip.Addr]*bsrRP{}
				}
				b.dead[g][m.RP] = old
				changed = true
			}
			continue
		}
		if b.crp[g] == nil {
			if len(b.crp) >= 1000 {
				continue
			}
			b.crp[g] = map[netip.Addr]*bsrRP{}
		}
		if old == nil && len(b.crp[g]) >= 200 {
			continue
		}
		r := &bsrRP{prio: m.Priority, hold: m.Holdtime, exp: now.Add(time.Duration(m.Holdtime) * time.Second), since: now}
		if old != nil {
			r.since = old.since
		}
		changed = changed || old == nil || old.prio != r.prio
		b.crp[g][m.RP] = r
	}
	if changed {
		b.timer = now
		if t := b.sentAt.Add(pimBSMinEvery); t.After(now) {
			b.timer = t
		}
	}
}

// originateBSM floods the RP-set; stepDown gives the role away at once.
func (p *PIM) originateBSM(now time.Time, stepDown bool) {
	b := &p.bsr
	m := bsmMsg{Tag: uint16(p.rnd.Uint32()), HashLen: uint8(b.hash), Priority: b.prio, BSR: b.addr}
	if stepDown {
		m.Priority = 0
	}
	minHold := uint16(pimBSPeriod.Seconds()*2.5 + 1)
	ranges := map[bsrRange][]bsmRP{}
	for g, set := range b.crp {
		for a, r := range set {
			ranges[g] = append(ranges[g], bsmRP{a, max(r.hold, minHold), r.prio})
		}
	}
	for g, set := range b.dead {
		for a, r := range set {
			if b.crp[g][a] == nil {
				ranges[g] = append(ranges[g], bsmRP{a, 0, r.prio})
			}
		}
	}
	b.dead = bsrSet{}
	for g, rps := range ranges {
		sort.Slice(rps, func(x, y int) bool { return rps[x].Addr.Less(rps[y].Addr) })
		m.Groups = append(m.Groups, bsmGroup{Prefix: g.Prefix, Bidir: g.Bidir, RPCount: len(rps), RPs: rps})
		b.storeRange(g, rps, now)
	}
	for g := range b.set {
		if ranges[g] == nil {
			delete(b.set, g)
		}
	}
	sort.Slice(m.Groups, func(x, y int) bool {
		a, b := m.Groups[x], m.Groups[y]
		return a.Prefix.String() < b.Prefix.String() || a.Prefix == b.Prefix && a.Bidir && !b.Bidir
	})
	b.last, b.accepted = nil, true
	for _, part := range m.fragments(1300) {
		msg := part.encode(false)
		b.last = append(b.last, msg[4:])
		p.floodBSM(msg, nil)
	}
	b.sentAt, b.timer = now, now.Add(pimBSPeriod)
	p.recompute()
}

// fragments cuts a Bootstrap message into parts of at most size bytes (semantic
// fragmentation, RFC 5059 4.1.1).
func (m *bsmMsg) fragments(size int) []bsmMsg {
	alen := 2 + m.BSR.BitLen()/8
	head, perGroup, perRP := 4+4+alen, 2+alen+4, alen+4
	var out []bsmMsg
	cur, used := *m, head
	cur.Groups = nil
	next := func() { out = append(out, cur); cur.Groups, used = nil, head }
	for _, g := range m.Groups {
		for rps := g.RPs; len(rps) > 0; {
			if used+perGroup+perRP > size {
				next()
			}
			n := min(len(rps), (size-used-perGroup)/perRP)
			cur.Groups = append(cur.Groups, bsmGroup{Prefix: g.Prefix, Bidir: g.Bidir, RPCount: g.RPCount, RPs: rps[:n]})
			used += perGroup + n*perRP
			rps = rps[n:]
		}
	}
	return append(out, cur)
}

// ---- candidate RP

// candidateRPs announces this router's RPs to the BSR, and takes back what the
// configuration no longer has.
func (p *PIM) candidateRPs(now time.Time) {
	b := &p.bsr
	bsr := netip.Addr{}
	if b.state == "elected" || b.state == "candidate" || b.state == "preferred" {
		bsr = b.addr
	}
	if !bsr.IsValid() {
		return
	}
	want := map[netip.Addr][]bsrRange{}
	prio := map[netip.Addr]uint8{}
	every := pimCRPEvery
	for _, c := range p.cfg.RPCandidates {
		a := p.candAddr(c.Interface, c.Address)
		if !a.IsValid() {
			continue
		}
		for _, r := range c.ranges(p.v6) {
			if !r.Deny {
				want[a] = append(want[a], bsrRange{r.Prefix, c.Bidir})
			}
		}
		prio[a] = uint8(c.priority(p.v6))
		if c.Interval > 0 {
			every = min(every, time.Duration(c.Interval)*time.Second)
		}
	}
	if b.crpTo != bsr {
		b.crpTo, b.crpSent, b.nextCRP = bsr, map[netip.Addr][]bsrRange{}, now
	}
	same := len(want) == len(b.crpSent)
	for a, gs := range want {
		same = same && slices.Equal(gs, b.crpSent[a])
	}
	if same && now.Before(b.nextCRP) {
		return
	}
	send := func(m *crpAdv) {
		if len(m.Groups) == 0 {
			return
		}
		for len(m.Groups) > 0 {
			part, n := *m, min(len(m.Groups), 60)
			part.Groups, m.Groups = m.Groups[:n], m.Groups[n:]
			if b.state == "elected" {
				p.recvCRPAdv(&part, now)
			} else {
				p.sendUni(part.RP, bsr, part.encode())
			}
		}
	}
	for a, gs := range b.crpSent {
		var gone []bsrRange
		for _, g := range gs {
			if !slices.Contains(want[a], g) {
				gone = append(gone, g)
			}
		}
		send(&crpAdv{RP: a, Groups: gone})
	}
	hold := uint16(min(every.Seconds()*2.5+0.5, 65000))
	for a, gs := range want {
		send(&crpAdv{RP: a, Priority: prio[a], Holdtime: max(hold, 1), Groups: gs})
	}
	b.crpSent = want
	b.nextCRP = now.Add(every)
}

// bsrGoodbye hands the roles over when the instance stops.
func (p *PIM) bsrGoodbye(now time.Time) {
	keep := *p.cfg
	keep.RPCandidates = nil
	p.cfg = &keep
	if len(p.bsr.crpSent) > 0 {
		p.candidateRPs(now)
	}
	if p.bsr.state == "elected" {
		p.originateBSM(now, true)
	}
}

// ---- status

type PIMBSRStatus struct {
	State    string   `json:"state"`
	Address  string   `json:"address,omitempty"`
	Priority int      `json:"priority"`
	HashLen  int      `json:"hash_mask_length"`
	Uptime   string   `json:"uptime,omitempty"`
	Expires  string   `json:"expires,omitempty"` // the next message we send or must hear
	Own      string   `json:"candidate,omitempty"`
	OwnPrio  int      `json:"candidate_priority,omitempty"`
	RPs      []string `json:"candidate_rps,omitempty"`
	NextAdv  string   `json:"next_advertisement,omitempty"`
	Rx       uint64   `json:"rx,omitempty"`
	Tx       uint64   `json:"tx,omitempty"`
}

func (p *PIM) bsrStatus(now time.Time) *PIMBSRStatus {
	b := &p.bsr
	if b.state == "" && !b.own.IsValid() && len(p.cfg.RPCandidates) == 0 {
		return nil
	}
	s := &PIMBSRStatus{State: b.state, Priority: int(b.prio), HashLen: b.hash, Rx: b.rx, Tx: b.tx}
	if b.state == "" {
		s.State = "none"
	}
	if b.addr.IsValid() {
		s.Address = b.addr.String()
		s.Uptime = now.Sub(b.since).Round(time.Second).String()
		s.Expires = max(b.timer.Sub(now), 0).Round(time.Second).String()
	}
	if b.own.IsValid() {
		s.Own, s.OwnPrio = b.own.String(), p.cfg.BSRCandidate.Priority
	}
	for a := range b.crpSent {
		s.RPs = append(s.RPs, a.String())
	}
	sort.Strings(s.RPs)
	if len(s.RPs) > 0 {
		s.NextAdv = max(b.nextCRP.Sub(now), 0).Round(time.Second).String()
	}
	return s
}
