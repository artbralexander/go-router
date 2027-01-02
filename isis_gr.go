package main

// IS-IS graceful restart (RFC 8706), both sides. The mechanism below it (marker files,
// kernel routes that a planned stop keeps, the sweep) is the one of all IGPs (igp_gr.go).
//
// Planned stop ("nsf ietf"): the hellos carry the PR bit and a hold time as long as the
// grace period, so the neighbors keep the adjacency while the router is away, also those
// that know nothing of graceful restart, and the kernel keeps the routes.
//
// Restart: the new process sends hellos with the RR bit. A helper leaves the adjacency Up,
// answers with RA and the time that is left, and sends its CSNP and all its LSPs. The router
// neither originates LSPs nor runs SPF; it keeps its own old LSPs as the neighbors give them
// back. It is done when each neighbor in those LSPs is adjacent again and everything their
// CSNPs list is here, or when the grace period ends. Then it originates its LSPs, runs SPF,
// which writes the routes again, and the sweep deletes the kernel routes that are left.
//
// Helper: on unless "nsf ietf helper disable". The adjacency of a neighbor that restarts
// keeps its state, whatever its hellos say, until its hold time ends, and BFD going down
// does not end it.
//
// Not done: the SA bit (a router that starts without a restart asks to be left out until
// its database is complete); "set-overload-bit on-startup" serves that purpose.

import (
	"encoding/binary"
	"time"
)

const (
	tlvRestart = 211

	restartRR = 0x01 // restart request
	restartRA = 0x02 // restart acknowledgement
	restartPR = 0x08 // planned restart
	restartPA = 0x10 // planned restart acknowledgement

	isisGRRetry = 3 * time.Second // T1
)

// isisRestart is a decoded restart TLV.
type isisRestart struct {
	flags byte
	left  time.Duration
	about *sysID // the neighbor an acknowledgement is for
}

func parseRestart(v []byte) *isisRestart {
	if len(v) < 1 {
		return nil
	}
	r := &isisRestart{flags: v[0]}
	if len(v) >= 3 {
		r.left = time.Duration(binary.BigEndian.Uint16(v[1:])) * time.Second
	}
	if len(v) >= 9 {
		id := sysID(v[3:9])
		r.about = &id
	}
	return r
}

// isisGRSync is what the CSNPs received on a circuit during this router's restart list.
type isisGRSync struct {
	start, end bool // the ranges of the CSNPs began at the first and ended at the last ID
	seen       map[lspID]uint32
}

func (cl *circLevel) grSNP(b []byte) {
	g := &cl.gr
	if g.seen == nil {
		g.seen = map[lspID]uint32{}
	}
	g.start = g.start || lspID(b[17:25]) == lspID{}
	g.end = g.end || lspID(b[25:33]) == lspID{0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff}
	for _, t := range parseTLVs(b[33:]) {
		if t.t != tlvLSPEntries {
			continue
		}
		for e := t.v; len(e) >= 16; e = e[16:] {
			if binary.BigEndian.Uint16(e) != 0 {
				g.seen[lspID(e[2:10])] = binary.BigEndian.Uint32(e[10:])
			}
		}
	}
}

func (lv *isisLevel) holds(g *isisGRSync) bool {
	for id, seq := range g.seen {
		if l := lv.lsdb[id]; l == nil || l.seq < seq {
			return false
		}
	}
	return true
}

// ---- the restarting router

// grBegin picks up a restart found when the router started. Caller holds s.mu.
func (s *ISIS) grBegin() {
	s.gr.begin(igpGRTakeBoot(igpBootKey("isis", s.vrf)), s.log)
}

// grHold is the hold time to announce instead of h.
func (s *ISIS) grHold(h uint16) uint16 {
	switch {
	case s.leaving:
		return goodbyeHoldTime
	case s.gr.stopping:
		return uint16(s.cfg.GR.period() / time.Second)
	case s.gr.restarting:
		return max(h, uint16(max(time.Until(s.gr.until)/time.Second, 0)))
	}
	return h
}

// graceStop tells the neighbors that this router goes away for up to period, and waits up
// to wait for them to confirm it. It returns the number of neighbors told.
func (s *ISIS) graceStop(period time.Duration, _ uint8, wait time.Duration) int {
	s.mu.Lock()
	s.gr.stopping = true
	told := 0
	for _, c := range s.circuits {
		for _, a := range c.adjs {
			a.ra = false
			if a.state == adjUp {
				told++
			}
		}
	}
	s.mu.Unlock()
	s.log.Info("graceful restart: neighbors told", "neighbors", told, "grace_period", period)
	var next time.Time
	for end := time.Now().Add(wait); told > 0 && time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
		s.mu.Lock()
		waiting, send := 0, time.Now().After(next)
		for _, c := range s.circuits {
			n := 0
			for _, a := range c.adjs {
				if a.state == adjUp && !a.ra {
					n++
				}
			}
			if waiting += n; n > 0 && send {
				s.sendHellos(c)
			}
		}
		s.mu.Unlock()
		if waiting == 0 {
			break
		}
		if send {
			next = time.Now().Add(250 * time.Millisecond)
		}
	}
	return told
}

func (s *ISIS) sendHellos(c *isisCircuit) {
	if !c.lan {
		s.sendP2PHello(c)
		return
	}
	for n := 1; n <= 2; n++ {
		if c.hasLevel(n) && s.lv[n] != nil {
			s.sendLANHello(c, n)
		}
	}
}

// grAccept: the neighbor confirms our restart, so the adjacency is Up at once instead of
// after a new three-way handshake (RFC 8706 section 3.2.1).
func (s *ISIS) grAccept(h *helloInfo) bool {
	r := h.restart
	return s.gr.restarting && r != nil && r.flags&restartRA != 0 && r.about != nil && *r.about == s.sys
}

// grKeepOwn stores this router's own LSP from before the restart.
func (s *ISIS) grKeepOwn(lv *isisLevel, c *isisCircuit, cl *circLevel, l *isisLSP) {
	lv.seqs[l.id] = max(lv.seqs[l.id], l.seq)
	if ours := lv.lsdb[l.id]; ours == nil || lspNewer(l.seq, l.remaining(), ours.seq, ours.remaining()) > 0 {
		lv.lsdb[l.id] = l
	}
	delete(cl.srm, l.id)
	delete(cl.req, l.id)
	if !c.lan {
		cl.ssn[l.id] = true
	}
}

func (s *ISIS) grTick(now time.Time) {
	if !s.gr.restarting {
		return
	}
	for _, c := range s.circuits { // T1
		if at := now.Add(isisGRRetry); c.p2pHelloAt.After(at) {
			c.p2pHelloAt = at
		}
	}
	if now.After(s.gr.until) {
		s.grExit("grace period expired")
		return
	}
	if s.asking { // interfaces that are only not open yet are not gone, nor are their neighbors
		return
	}
	done := true
	s.eachLevel(func(lv *isisLevel) { done = done && s.grSynced(lv, now) })
	if done {
		s.grExit("databases synchronized")
	}
}

// grCircuitSynced reports whether a neighbor at this level has sent all it has.
func (s *ISIS) grCircuitSynced(c *isisCircuit, lv *isisLevel, now time.Time) bool {
	ups := c.upAdjs(lv.n)
	if len(ups) == 0 {
		return false
	}
	cl := c.ls[lv.n]
	complete := cl.gr.start && cl.gr.end
	if !complete && (cl.dis || !c.lan) {
		// A neighbor without RFC 8706 leaves the CSNPs to the DIS, and on a point-to-point
		// circuit sends one, once, perhaps before the adjacency is Up here. It answers ours
		// with what it lacks here.
		wait := 2 * isisGRRetry
		if c.lan {
			wait = c.csnpInt + isisGRRetry
		}
		complete = true
		for _, a := range ups {
			complete = complete && !a.ra && now.Sub(a.since) > wait
		}
	}
	return complete && lv.holds(&cl.gr)
}

// grSynced: every adjacency of the LSPs from before the restart is back, and every neighbor
// has sent its database.
func (s *ISIS) grSynced(lv *isisLevel, now time.Time) bool {
	var active []*isisCircuit
	wait := time.Duration(0)
	for _, c := range s.circuits {
		if c.passive || !c.hasLevel(lv.n) {
			continue
		}
		active = append(active, c)
		wait = max(wait, time.Duration(c.holdTime())*time.Second)
	}
	ups := 0
	for _, c := range active {
		if n := len(c.upAdjs(lv.n)); n > 0 {
			ups += n
			if !s.grCircuitSynced(c, lv, now) {
				return false
			}
		}
	}
	lost, back := s.grLinkLost(now) // igp_linkdown.go
	if back {
		return false
	}
	old := s.parseNodes(lv)
	own := old[nodeOf(s.sys, 0)]
	if own == nil { // no neighbor had this router's LSP
		return len(active) == 0 || ups > 0 || now.Sub(s.gr.started) > wait
	}
	for nb := range own.nbrs {
		if !s.grBack(active, lv, nb, old[nb]) && !(lost && s.grBehindLost(active, lv, nb)) {
			return false
		}
	}
	return true
}

// grBack reports whether the adjacency that led to nb is up again.
func (s *ISIS) grBack(active []*isisCircuit, lv *isisLevel, nb isisNode, pn *isisNodeInfo) bool {
	for _, c := range active {
		ups := c.upAdjs(lv.n)
		if nb[6] == 0 {
			for _, a := range ups {
				if !c.lan && a.sys == nb.sys() {
					return true
				}
			}
			continue
		}
		if c.lan && c.ls[lv.n].lanID == [7]byte(nb) && len(ups) > 0 {
			if nb.sys() != s.sys || pn == nil {
				return true
			}
			members := map[sysID]bool{s.sys: true}
			for _, a := range ups {
				members[a.sys] = true
			}
			for m := range pn.nbrs { // this router's own pseudonode: its new LSP must miss nobody
				if !members[m.sys()] {
					return false
				}
			}
			return true
		}
	}
	return false
}

// grExit ends the restart: new LSPs, routes, and then the sweep.
func (s *ISIS) grExit(reason string) {
	s.updateRedist()
	s.eachLevel(s.originate)
	for range 2 { // Level 1 and Level 2 feed each other: attached bit, leaked routes
		s.eachLevel(func(lv *isisLevel) {
			lv.spfDirty = false
			s.spf(lv)
			if lv.dirty {
				s.originate(lv)
			}
		})
	}
	s.installRoutes()
	for _, c := range s.circuits {
		for _, a := range c.adjs {
			a.ra = false
		}
		for n := 1; n <= 2; n++ {
			c.ls[n].gr = isisGRSync{}
		}
	}
	s.gr.end(reason, s.log)
	for _, c := range s.circuits {
		if !c.passive {
			s.sendHellos(c) // the helpers see that it is over
		}
	}
}

// ---- the helper

// helpRestart looks at the restart TLV of a hello from a; level is 0 on a point-to-point
// circuit. It reports true when the hello must not change the adjacency.
func (s *ISIS) helpRestart(c *isisCircuit, a *isisAdj, h *helloInfo, level int) bool {
	r := h.restart
	if r != nil && r.about != nil && *r.about == s.sys && r.flags&(restartRA|restartPA) != 0 {
		a.ra = s.gr.restarting || s.gr.stopping
		if s.gr.restarting && r.flags&restartRA != 0 && r.left > 0 {
			if t := time.Now().Add(r.left); t.Before(s.gr.until) { // T3: the first helper to give up
				s.gr.until = t
			}
		}
	}
	if r == nil || r.flags&(restartRR|restartPR) == 0 || s.cfg.GRHelperDisable || a.state != adjUp {
		if a.helping {
			s.log.Info("graceful restart: neighbor is back", "if", c.ifc.Name, "nbr", s.name(a.sys))
		}
		a.helping, a.rrAt = false, time.Time{}
		a.excused.Store(false)
		return false
	}
	first := !a.helping
	a.helping = true
	a.excused.Store(true)
	if r.flags&restartRR == 0 { // it will go away: its hello has the hold time to wait
		if first {
			s.log.Info("graceful restart: neighbor announces a restart", "if", c.ifc.Name, "nbr", s.name(a.sys), "within", h.hold)
			a.hold, a.last = h.hold, time.Now()
			s.sendHellos(c)
		}
		return false
	}
	if first { // not announced: what its hello asks for
		a.hold, a.last = h.hold, time.Now()
	}
	if a.rrAt.IsZero() {
		s.log.Info("graceful restart: helping", "if", c.ifc.Name, "nbr", s.name(a.sys), "until", a.last.Add(a.hold).Format(time.TimeOnly))
	}
	a.rrAt, a.extCirc, a.tlv3way = time.Now(), h.rExt, h.has3way
	s.sendHellos(c)
	for n := 1; n <= 2; n++ {
		if s.lv[n] == nil || a.mask&(1<<(n-1)) == 0 || !s.grSendsFor(c, a, n) {
			continue
		}
		for id, l := range s.lv[n].lsdb {
			if l.remaining() > 0 {
				c.ls[n].srm[id] = time.Time{}
			}
		}
		s.sendCSNP(c, n)
	}
	return true
}

// grSendsFor: on a LAN one helper sends the database, the DIS, or the next one after a
// DIS that restarts itself.
func (s *ISIS) grSendsFor(c *isisCircuit, a *isisAdj, level int) bool {
	cl := c.ls[level]
	if !c.lan || cl.dis {
		return true
	}
	if isisNode(cl.lanID).sys() != a.sys {
		return false
	}
	for _, x := range c.upAdjs(level) {
		if x != a && (x.prio > c.prio || x.prio == c.prio && string(x.mac) > string(c.ifc.MAC)) {
			return false
		}
	}
	return true
}

// restartTLV is the value of the restart TLV of the next hello on c, nil for none.
func (s *ISIS) restartTLV(c *isisCircuit, level int) []byte {
	if s.gr.stopping {
		return []byte{restartPR, 0, 0}
	}
	if s.gr.restarting {
		now := time.Now()
		for n := 1; n <= 2; n++ {
			if s.lv[n] == nil || !c.hasLevel(n) || level != 0 && level != n {
				continue
			}
			if level == 0 && len(c.adjs) > 0 && c.adjs[0].mask&(1<<(n-1)) == 0 {
				continue
			}
			if !s.grCircuitSynced(c, s.lv[n], now) {
				return []byte{restartRR, 0, 0}
			}
		}
	}
	var last *isisAdj
	for _, a := range c.adjs {
		if a.helping && (level == 0 || int(a.level) == level) && (last == nil || a.rrAt.After(last.rrAt)) {
			last = a
		}
	}
	switch {
	case last != nil:
		f := byte(restartRA)
		if last.rrAt.IsZero() {
			f = restartPA
		}
		left := max(last.hold-time.Since(last.last), 0) / time.Second
		return append(binary.BigEndian.AppendUint16([]byte{f}, uint16(left)), last.sys[:]...)
	case s.cfg.GR.restart():
		return []byte{0, 0, 0}
	}
	return nil
}

func (s *ISIS) grStatus() *IGPGRStatus {
	n := 0
	for _, c := range s.circuits {
		for _, a := range c.adjs {
			if a.helping {
				n++
			}
		}
	}
	return s.gr.status(s.cfg.GR, s.cfg.GRHelperDisable, n)
}
