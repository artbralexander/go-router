package main

// Child SAs (the ESP keys of a tunnel), the CREATE_CHILD_SA exchange, and rekeying of
// both kinds of SA, including both ends doing it at once (RFC 7296 2.8).
//
// Rekeying loses no packets: the new inbound SA is in the kernel before the peer can
// use it; the end that answers a rekey goes on sending with the old SA until the other
// end deletes it or sends with the new one, which say that it has the new one (our
// answer may be lost, and arrive only with a repeated request); and a replaced inbound SA stays
// a few seconds for packets on their way.

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"time"
)

// espSA is one direction of a child SA for the kernel.
type espSA struct {
	Tunnel       string
	IfID         uint32
	Src, Dst     netip.Addr
	SPI          uint32
	In           bool
	Suite        ikeSuite
	Encr, Integ  secretBytes
	Encap        bool // ESP in UDP
	SPort, DPort uint16
	Replay       int
	ClearDF      bool
	V4, V6       bool          // IP versions carried
	Life         time.Duration // the kernel drops the SA after it, should the daemon be gone

	// Reqid tells apart the clients of a Virtual-Template, and the peers of a protected
	// GRE tunnel, which has no interface ID (ike_gre.go)
	Reqid          uint32
	Transport      bool
	SelSrc, SelDst netip.Addr // the only addresses that GRE may have inside
	Port           uint16     // L2TP instead of GRE
	Box            cmapBox    // of a crypto map: the only traffic inside
	Group          bool       // of a GETVPN group (gkm_dp.go)

	carry *espCarry // of an SA that takes over from one with other addresses
}

// ipsecPolicies are a tunnel's policies: what leaves the tunnel interface is encrypted,
// and only what was decrypted by its SAs enters it.
type ipsecPolicies struct {
	Tunnel        string
	IfID          uint32
	Local, Remote netip.Addr
	V4, V6        bool

	// of a client of a Virtual-Template: its addresses, and what it may reach
	Hosts []netip.Addr
	Nets  []netip.Prefix

	// of a protected GRE tunnel (xfrm_gre.go)
	GRE       bool
	Reqid     uint32
	Host      netip.Addr // the peer's address in the GRE packets
	Transport bool
	Keys      []uint32 // the tunnels' GRE keys
	Port      uint16   // L2TP instead of GRE
}

func (p ipsecPolicies) equal(o ipsecPolicies) bool {
	return p.Tunnel == o.Tunnel && p.IfID == o.IfID && p.Local == o.Local && p.Remote == o.Remote && p.V4 == o.V4 && p.V6 == o.V6 &&
		p.GRE == o.GRE && p.Port == o.Port && p.Reqid == o.Reqid && p.Host == o.Host && p.Transport == o.Transport && slices.Equal(p.Keys, o.Keys) &&
		slices.Equal(p.Hosts, o.Hosts) && slices.Equal(p.Nets, o.Nets)
}

type espUsage struct{ Packets, Bytes uint64 }

// ipsecKernel is the ESP dataplane.
type ipsecKernel interface {
	AddSA(espSA) error
	UpdateSA(espSA) error // new UDP ports
	// MoveSA replaces an SA by one with other addresses that goes on where it was
	MoveSA(dst netip.Addr, spi uint32, to espSA) error
	DelSA(dst netip.Addr, spi uint32) error
	Usage(dst netip.Addr, spi uint32) (espUsage, error)
	SetPolicies(ipsecPolicies) error
	DelPolicies(ipsecPolicies) error
	SetCryptoMaps([]cmapTable) error // all there are; also repeated, to have them put right
}

type doomedSA struct {
	conn  *ikeConn
	dst   netip.Addr
	spi   uint32
	at    time.Time
	outNo uint64    // of an outbound SA, its place in the order
	flow  *cmapFlow // of a crypto map
}

func (d doomedSA) out() bool { return d.outNo != 0 }

const (
	ikeMaxChildren = 8
	// How long an outbound SA outlives the moment a newer one takes over. The kernel sends
	// with the newest, but a CPU that began to look for one just before does not see it: if
	// the old one is gone by then, it drops the packet and tells the sender "unreachable".
	ikeOldOutbound   = time.Second
	ikeChildRetry    = 10 * time.Second
	ikeMaxPackets    = 3_000_000_000 // rekey before 2^32 without extended sequence numbers
	ikeSupersedeAge  = time.Minute
	ikeRekeyRetry    = 30 * time.Second
	ikeDeleteTries   = 3
	ikeContactRecent = 10 * time.Second
)

type childSA struct {
	sa            *ikeSA
	spiIn, spiOut uint32
	suite         ikeSuite
	keyIn, keyOut [2]secretBytes // encryption, integrity
	v4, v6        bool
	hasIn, hasOut bool
	replaces      *childSA
	byPeer        *childSA   // what the peer's own rekey made while ours is outstanding
	transport     bool       // GRE: transport mode was agreed
	host          netip.Addr // GRE: the peer's address in the GRE packets
	replaced      bool       // rekeyed, going away
	closing       bool       // a delete is on its way
	minNonce      []byte

	life                       time.Duration // the one it was made with
	created, rekeyAt, expireAt time.Time
	outNo                      uint64 // order in which the outbound SAs were installed
	in, out                    espUsage

	// of a crypto map (ike_cmap.go)
	flow        *cmapFlow
	box         cmapBox
	active      time.Time // when it last carried something
	lastPackets uint64
}

func (ch *childSA) schedule(from time.Time) {
	l, _ := ch.childLife()
	if ch.life == 0 {
		ch.life = l
	}
	l = min(l, ch.life) // a longer lifetime counts from the next SA on
	ch.expireAt = from.Add(l)
	ch.rekeyAt = from.Add(ch.sa.e.jitter(l - rekeyMargin(l)))
}

func (ch *childSA) kernelSA(in bool) espSA {
	sa, c := ch.sa, &ch.sa.conn.conf
	k := espSA{Tunnel: c.Name, IfID: c.IfID, In: in, Suite: ch.suite, Replay: c.Replay, ClearDF: c.ClearDF, V4: ch.v4, V6: ch.v6,
		Encap: sa.natLocal || sa.natRemote, Life: ch.life + 5*time.Minute}
	if in {
		k.Src, k.Dst, k.SPI, k.SPort, k.DPort = sa.remote.Addr(), sa.local.Addr(), ch.spiIn, sa.remote.Port(), sa.local.Port()
		k.Encr, k.Integ = ch.keyIn[0], ch.keyIn[1]
		k.SelSrc, k.SelDst = ch.host, sa.local.Addr()
	} else {
		k.Src, k.Dst, k.SPI, k.SPort, k.DPort = sa.local.Addr(), sa.remote.Addr(), ch.spiOut, sa.local.Port(), sa.remote.Port()
		k.Encr, k.Integ = ch.keyOut[0], ch.keyOut[1]
		k.SelSrc, k.SelDst = sa.local.Addr(), ch.host
	}
	if c.GRE {
		k.Reqid, k.Transport, k.Port = sa.conn.reqid, ch.transport, c.Port
	} else if c.Access != nil {
		k.Reqid = sa.conn.reqid
	} else if ch.flow != nil {
		k.Reqid, k.Transport, k.Box, k.Replay = ch.flow.reqid, ch.transport, ch.box, ch.flow.conf().ESP.Replay
	}
	return k
}

func (ch *childSA) updateEncap() {
	if ch.hasIn {
		if err := ch.sa.e.env.Kernel.UpdateSA(ch.kernelSA(true)); err != nil {
			ch.sa.e.log(ch.sa.conn).Error("ipsec sa not updated", "err", err)
		}
	}
	if ch.hasOut {
		if err := ch.sa.e.env.Kernel.UpdateSA(ch.kernelSA(false)); err != nil {
			ch.sa.e.log(ch.sa.conn).Error("ipsec sa not updated", "err", err)
		}
	}
}

// addChild installs the inbound SA and takes the child into the books.
func (sa *ikeSA) addChild(ch *childSA) error {
	ch.sa, ch.created = sa, sa.e.env.Now()
	if sa.conn.conf.CMap != "" && ch.flow == nil {
		return errors.New("no entry of the crypto map is for it")
	}
	ch.schedule(ch.created)
	if sa.conn.conf.GRE {
		if err := sa.e.claimHost(sa, ch); err != nil {
			return err
		}
	}
	if err := sa.e.env.Kernel.AddSA(ch.kernelSA(true)); err != nil {
		return fmt.Errorf("the kernel refused the inbound SA: %w", err)
	}
	ch.hasIn = true
	sa.children = append(sa.children, ch)
	sa.childFails = 0
	if ch.flow != nil {
		sa.flowUp(ch)
	}
	sa.e.syncPolicies(sa.conn)
	sa.e.log(sa.conn).Info("ipsec sa up", "in", fmt.Sprintf("%08X", ch.spiIn), "out", fmt.Sprintf("%08X", ch.spiOut), "suite", ch.suite.String())
	return nil
}

// installOut starts sending with a child, and stops sending with the one it replaces.
func (sa *ikeSA) installOut(ch *childSA) {
	if ch.hasOut || ch.closing {
		return
	}
	if err := sa.e.env.Kernel.AddSA(ch.kernelSA(false)); err != nil {
		sa.closeChild(ch, "the kernel refused the outbound SA: "+err.Error())
		return
	}
	ch.hasOut = true
	sa.e.outs++
	ch.outNo = sa.e.outs
	// An older one that waits to be removed stays its moment after this one if this one takes
	// over from it: the IKE SA may have ended meanwhile, and with it the SA that had replaced
	// the older one. While that one is there nothing changes for the older: with a rekeying
	// every second it would otherwise never go. One that is older still never took over.
	for i := range sa.e.doomed {
		d := &sa.e.doomed[i]
		if d.outNo == 0 || d.conn != sa.conn || d.flow != ch.flow {
			continue
		}
		if !slices.ContainsFunc(sa.conn.sas, func(s *ikeSA) bool {
			return slices.ContainsFunc(s.children, func(x *childSA) bool {
				return x != ch && x.hasOut && !x.closing && x.outNo > d.outNo && ch.covers(x)
			})
		}) {
			d.at = sa.e.env.Now().Add(ikeOldOutbound)
		}
	}
	defer sa.e.changed(sa.conn)
	if old := ch.replaces; old != nil {
		old.dropOut()
		ch.replaces.replaced = true
		ch.replaces = nil
	}
	// a child that the peer made anew without rekeying: older ones are leftovers
	for _, o := range slices.Clone(sa.children) {
		if o != ch && !o.replaced && !o.closing && ch.created.Sub(o.created) > ikeSupersedeAge && ch.covers(o) {
			sa.closeChild(o, "superseded")
		}
	}
}

// dropOut stops sending with a child: at once if that ends the traffic or an older SA
// takes over, a moment later if a newer one has.
func (ch *childSA) dropOut() {
	if !ch.hasOut {
		return
	}
	ch.hasOut = false
	e, dst := ch.sa.e, ch.sa.remote.Addr()
	for _, sa := range ch.sa.conn.sas {
		for _, x := range sa.children {
			if x.hasOut && !x.closing && x.outNo > ch.outNo && x.covers(ch) {
				e.doomed = append(e.doomed, doomedSA{ch.sa.conn, dst, ch.spiOut, e.env.Now().Add(ikeOldOutbound), ch.outNo, ch.flow})
				return
			}
		}
	}
	e.delSA(ch.sa.conn, dst, ch.spiOut, true)
}

// removeChild forgets a child. late keeps its inbound SA a moment for packets on their
// way.
func (sa *ikeSA) removeChild(ch *childSA, late bool) {
	// the new outbound SA before the old one goes: the kernel refuses packets without one
	for _, n := range slices.Clone(sa.children) {
		if n.replaces == ch {
			sa.installOut(n)
		}
	}
	ch.dropOut()
	if ch.hasIn {
		ch.hasIn = false
		d := doomedSA{sa.conn, sa.local.Addr(), ch.spiIn, sa.e.env.Now().Add(ikeOldInbound), 0, ch.flow}
		if late {
			sa.e.doomed = append(sa.e.doomed, d)
		} else {
			sa.e.delSA(sa.conn, d.dst, d.spi, false)
		}
	}
	for _, k := range [][2]secretBytes{ch.keyIn, ch.keyOut} {
		clear(k[0])
		clear(k[1])
	}
	sa.children = slices.DeleteFunc(sa.children, func(x *childSA) bool { return x == ch })
	sa.tasks = slices.DeleteFunc(sa.tasks, func(t *ikeTask) bool { return t.child == ch })
	sa.e.syncPolicies(sa.conn)
}

func (sa *ikeSA) dropChildren() {
	for _, ch := range sa.children {
		ch.replaces, ch.closing = nil, true // none takes over from another
	}
	for _, ch := range slices.Clone(sa.children) {
		sa.removeChild(ch, false)
	}
}

// closeChild deletes a child in an exchange with the peer.
func (sa *ikeSA) closeChild(ch *childSA, why string) {
	if ch.closing {
		return
	}
	ch.closing = true
	for _, n := range slices.Clone(sa.children) {
		if n.replaces == ch {
			sa.installOut(n)
		}
	}
	ch.dropOut()
	sa.e.log(sa.conn).Info("ipsec sa deleted", "in", fmt.Sprintf("%08X", ch.spiIn), "reason", why)
	sa.addTask(&ikeTask{kind: taskDeleteChild, child: ch})
}

// childDeleted handles the peer's delete of the SA it receives with, ours to send with.
// The answer names our half, unless we asked for the same thing at the same moment.
func (sa *ikeSA) childDeleted(spi uint32) uint32 {
	for _, o := range sa.conn.sas { // the peer may still use the IKE SA that was replaced
		for _, ch := range o.children {
			if ch.spiOut != spi {
				continue
			}
			own := ch.spiIn
			if ch.closing {
				own = 0
			}
			replaced := ch.replaced || slices.ContainsFunc(o.children, func(n *childSA) bool { return n.replaces == ch })
			if !replaced {
				sa.e.log(sa.conn).Info("ipsec sa deleted by the peer", "in", fmt.Sprintf("%08X", ch.spiIn))
				o.childNext = sa.e.env.Now().Add(sa.e.jitter(2 * time.Second))
			}
			o.removeChild(ch, true)
			return own
		}
	}
	return 0
}

func (sa *ikeSA) sentPackets() uint64 {
	n := sa.sentBefore
	for _, ch := range sa.children {
		n += ch.out.Packets
	}
	return n
}

func (sa *ikeSA) tickChildren(now time.Time) {
	poll := now.Sub(sa.pollAt) >= ikeUsagePoll
	if poll {
		sa.pollAt = now
	}
	for _, ch := range slices.Clone(sa.children) {
		_, limit := ch.childLife()
		if poll {
			ch.poll(now)
		}
		most := max(ch.in.Packets, ch.out.Packets)
		bytes := max(ch.in.Bytes, ch.out.Bytes)
		switch {
		case ch.closing:
		case now.After(ch.expireAt), limit > 0 && bytes >= limit, !ch.suite.ESN && most >= 1<<32-1<<24:
			sa.closeChild(ch, "lifetime expired")
		case ch.idle(now):
			sa.closeChild(ch, "idle")
		case ch.replaces != nil && !ch.hasOut && ch.in.Packets > 0:
			sa.installOut(ch) // the peer uses the new SA: it has it
		case ch.replaced || !ch.hasOut:
		case now.After(ch.rekeyAt), limit > 0 && bytes >= limit/10*8, !ch.suite.ESN && most >= ikeMaxPackets:
			if !sa.busyWith(taskRekeyChild, ch) {
				ch.rekeyAt = now.Add(sa.e.jitter(ikeRekeyRetry))
				sa.addTask(&ikeTask{kind: taskRekeyChild, child: ch})
			}
		}
	}
	if sa.conn.cmap != nil {
		sa.tickFlows(now)
		return
	}
	if !sa.conn.conf.GKM.on() && len(sa.children) == 0 && sa.conn.initiates() && now.After(sa.childNext) && !sa.busyWith(taskNewChild, nil) {
		sa.childNext = now.Add(sa.e.jitter(min(ikeChildRetry<<min(sa.childFails, 5), 5*time.Minute)))
		sa.childFails++
		sa.addTask(&ikeTask{kind: taskNewChild})
	}
}

func (ch *childSA) poll(now time.Time) {
	k := ch.sa.e.env.Kernel
	if ch.hasOut {
		if u, err := k.Usage(ch.sa.remote.Addr(), ch.spiOut); err == nil {
			ch.out = u
		}
	}
	if ch.hasIn {
		if u, err := k.Usage(ch.sa.local.Addr(), ch.spiIn); err == nil {
			if u.Packets > ch.in.Packets {
				ch.sa.hear(now) // authenticated by ESP
			}
			ch.in = u
		}
	}
}

// ---------------------------------------------------------------- policies

func (e *ikeEngine) policiesOf(c *ikeConn) ipsecPolicies {
	if c.conf.GRE {
		return c.grePolicies()
	}
	p := ipsecPolicies{Tunnel: c.conf.Name, IfID: c.conf.IfID, Local: c.local, Remote: c.conf.Remote}
	for _, sa := range c.sas {
		for _, ch := range sa.children {
			p.V4, p.V6 = p.V4 || ch.v4, p.V6 || ch.v6
		}
	}
	if c.client != nil {
		c.accessPolicies(&p)
	}
	return p
}

// syncPolicies has the kernel's policies follow the child SAs. A tunnel interface without
// a policy drops what is routed into it, so there is no moment of clear text.
func (e *ikeEngine) syncPolicies(c *ikeConn) {
	if c.conf.CMap != "" {
		e.syncMaps(e.env.Now(), true)
		return
	}
	p := e.policiesOf(c)
	if !p.V4 && !p.V6 {
		e.dropPolicies(c)
		return
	}
	if c.policies != nil && c.policies.equal(p) {
		return
	}
	old := c.policies
	if err := e.env.Kernel.SetPolicies(p); err != nil {
		e.log(c).Error("ipsec policies not installed: the tunnel carries nothing", "err", err)
		return
	}
	c.policies = &p
	e.changed(c)
	if old != nil && old.GRE {
		if old.Host != p.Host || old.Local != p.Local {
			_ = e.env.Kernel.DelPolicies(*old)
		}
		return
	}
	if old != nil && (old.V4 && !p.V4 || old.V6 && !p.V6) {
		gone := *old
		gone.V4, gone.V6 = old.V4 && !p.V4, old.V6 && !p.V6
		_ = e.env.Kernel.DelPolicies(gone)
	}
}

func (e *ikeEngine) dropPolicies(c *ikeConn) {
	if c.policies != nil {
		if err := e.env.Kernel.DelPolicies(*c.policies); err != nil {
			e.log(c).Error("ipsec policies not removed", "err", err)
		}
		c.policies = nil
		e.changed(c)
	}
}

// ---------------------------------------------------------------- tasks

const (
	taskAlive = iota
	taskRekeyIKE
	taskDeleteIKE
	taskNewChild
	taskRekeyChild
	taskDeleteChild
	taskGroup      // gkm.go
	taskLeaveGroup // gkm_gm.go
	taskPath       // ike_mobike.go
)

// ikeTask is a request waiting for its turn: only one may be outstanding.
type ikeTask struct {
	kind   int
	child  *childSA
	group  uint16 // rekey of the IKE SA: the group the peer asked for
	after  time.Time
	tries  int
	spiIn  uint32 // taskDeleteChild without child: an SA that was never installed
	report bool
	flow   *cmapFlow // taskNewChild of a crypto map
	gkm    string    // taskGroup, taskLeaveGroup: the group

	// what its request asked for: the answer needs it, perhaps in another process
	// (ike_live.go), so it is here and not in a closure
	offer *childOffer  // taskNewChild, taskRekeyChild
	rekey *ikeRekeying // taskRekeyIKE
	test  *ikePathTest // taskPath
}

// ikeRekeying is the IKE SA that a rekeying of ours asks for.
type ikeRekeying struct {
	spi   ikeSPI
	ni    []byte
	dh    *ikeDH
	offer []ikeProposal
}

func (sa *ikeSA) busyWith(kind int, ch *childSA) bool {
	is := func(t *ikeTask) bool { return t != nil && t.kind == kind && t.child == ch && t.flow == nil }
	return is(sa.doing) || slices.ContainsFunc(sa.tasks, is)
}

func (sa *ikeSA) addTask(t *ikeTask) {
	if sa.state != saUp && t.kind != taskDeleteIKE || t.spiIn == 0 && sa.busyWith(t.kind, t.child) {
		return
	}
	sa.tasks = append(sa.tasks, t)
}

// later puts a task back after a TEMPORARY_FAILURE.
func (sa *ikeSA) later(t *ikeTask) bool {
	t.tries++
	t.after = sa.e.env.Now().Add(sa.e.jitter(ikeTempRetry))
	if t.tries < 6 {
		sa.tasks = append(sa.tasks, t)
		return true
	}
	return false
}

// unknown says that the peer asked for this SA but may not have our answer yet. It repeats
// its request on the old SA for up to 86 seconds and knows nothing of this one, so requests
// here wait: unanswered, they would end the SA with all that has moved to it. The peer has
// the answer when it uses this SA or deletes the old one.
func (sa *ikeSA) unknown() bool {
	if old := sa.replaces; old != nil && old.state != saUp && old.state != saReplaced {
		sa.replaces = nil
	}
	return sa.replaces != nil && sa.state == saUp
}

// pump starts the next request if none is outstanding.
func (sa *ikeSA) pump(now time.Time) {
	if sa.unknown() {
		return
	}
	if sa.pending != nil || sa.state != saUp && sa.state != saReplaced && sa.state != saClosing {
		return
	}
	for i, t := range sa.tasks {
		if now.Before(t.after) {
			continue
		}
		sa.tasks = slices.Delete(sa.tasks, i, i+1)
		sa.doing = t
		sa.run(t)
		if sa.pending == nil {
			sa.doing = nil
		}
		return
	}
}

// then is what is done with the answer to a task's request.
func (sa *ikeSA) then(done func([]ikePayload, ikeNotifies)) func([]ikePayload) {
	return func(ps []ikePayload) {
		sa.doing = nil
		ns, err := parseIKENotifies(ps)
		if err != nil {
			sa.kill("malformed answer")
			return
		}
		done(ps, ns)
	}
}

// answer is then for a task whose state is all in it.
func (sa *ikeSA) answer(t *ikeTask) func([]ikePayload) {
	return sa.then(func(ps []ikePayload, ns ikeNotifies) { sa.answered(t, ps, ns) })
}

func (sa *ikeSA) answered(t *ikeTask, ps []ikePayload, ns ikeNotifies) {
	switch t.kind {
	case taskDeleteIKE:
		sa.kill("deleted")
	case taskDeleteChild:
		if t.child != nil && slices.Contains(sa.children, t.child) {
			sa.removeChild(t.child, true)
		}
	case taskNewChild, taskRekeyChild:
		sa.childAnswer(t, t.offer, ps, ns)
	case taskRekeyIKE:
		sa.rekeyed(t, ps, ns)
	case taskPath:
		sa.pathAnswer(t.test, ns)
	}
}

func (sa *ikeSA) run(t *ikeTask) {
	ask := func(exchange uint8, ps []ikePayload) { sa.request(exchange, ps, sa.answer(t)) }
	group := func(exchange uint8, ps []ikePayload, done func([]ikePayload, ikeNotifies)) {
		sa.request(exchange, ps, sa.then(done))
	}
	switch t.kind {
	case taskAlive:
		ask(ikeInfo, nil)
		if sa.pending != nil { // the interval between tries is part of the configuration
			sa.pending.max = ikeDPDTries
			sa.pending.every = sa.conn.conf.Life.DPDTry
			if sa.pending.every > 0 {
				sa.pending.at = sa.e.env.Now().Add(sa.pending.every)
			}
		}
	case taskDeleteIKE:
		ask(ikeInfo, []ikePayload{ikeDelete{Proto: ikeProtoIKE}.payload()})
		if sa.pending != nil {
			sa.pending.max = ikeDeleteTries
		}
	case taskDeleteChild:
		spi := t.spiIn
		if t.child != nil {
			spi = t.child.spiIn
		}
		ask(ikeInfo, []ikePayload{ikeDelete{Proto: ikeProtoESP, SPIs: []uint32{spi}}.payload()})
	case taskNewChild, taskRekeyChild:
		sa.runChild(t, ask)
	case taskRekeyIKE:
		sa.runRekey(t, ask)
	case taskGroup:
		sa.runGKM(t, group)
	case taskLeaveGroup:
		sa.runLeave(t, group)
	case taskPath:
		sa.runPath(t, ask)
	}
}

// askFunc is for the tasks of a group, which are not handed over.
type askFunc func(exchange uint8, ps []ikePayload, done func([]ikePayload, ikeNotifies))

// ---------------------------------------------------------------- child SAs, asking

// childOffer is a child SA being negotiated by us.
type childOffer struct {
	spi    uint32
	offer  []ikeProposal
	v4, v6 bool
	ni     []byte
	dh     *ikeDH
	old    *childSA

	gre       bool // a GRE tunnel's: the selectors are two hosts and protocol 47
	transport bool
	me, peer  netip.Addr
	port      uint16 // not GRE but L2TP

	access   bool // a client's: its address is the peer's selector
	tsi, tsr []ikeTS

	flow *cmapFlow // a crypto map's
	box  cmapBox
}

func (e *ikeEngine) newSPI() uint32 {
	for {
		spi := binary.BigEndian.Uint32(e.random(4))
		used := spi < 256 // reserved
		for _, sa := range e.sas {
			used = used || slices.ContainsFunc(sa.children, func(c *childSA) bool { return c.spiIn == spi })
		}
		used = used || slices.ContainsFunc(e.doomed, func(d doomedSA) bool { return d.spi == spi })
		if !used {
			return spi
		}
	}
}

func spiBytes(s uint32) []byte { return binary.BigEndian.AppendUint32(nil, s) }

// newChildOffer prepares our side; dh is nil in IKE_AUTH and the key pair otherwise. For
// a crypto map f is the flow, and nil is the first that waits; without one there is no
// offer.
func (e *ikeEngine) newChildOffer(sa *ikeSA, dh *ikeDH, f *cmapFlow, old *childSA) *childOffer {
	c := &sa.conn.conf
	x := &childOffer{spi: e.newSPI(), v4: c.V4, v6: c.V6, dh: dh}
	if c.GRE {
		x.gre, x.transport, x.me, x.peer, x.port = true, c.Transport, sa.local.Addr(), sa.conn.greHost(), c.Port
	}
	if c.Access != nil {
		x.access = true
		x.tsr, x.tsi = sa.conn.accessTS()
	}
	esp := c.ESP
	if c.CMap != "" {
		if f == nil && sa.conn.cmap != nil {
			f = sa.conn.cmap.wanted(sa.conn, e.env.Now())
		}
		if f == nil {
			return nil
		}
		x.offerFlow(sa, f, old)
		esp = f.conf().ESP.ESP
	}
	var groups []uint16
	if dh != nil {
		groups = []uint16{dh.Group}
	}
	x.offer = ikeOffer(esp, ikeProtoESP, spiBytes(x.spi), groups)
	return x
}

func (x *childOffer) payloads(front []ikePayload) []ikePayload {
	ps := append(front, ikePayload{Type: ikePSA, Body: encodeIKESA(x.offer)})
	if x.ni != nil {
		ps = append(ps, ikePayload{Type: ikePNonce, Body: x.ni})
	}
	if x.dh != nil {
		ps = append(ps, ikePayload{Type: ikePKE, Body: encodeIKEKE(x.dh.Group, x.dh.Public)})
	}
	if x.gre {
		return append(ps, greTSPayloads(protectTS(x.port, x.me), protectTS(x.port, x.peer), x.transport)...)
	}
	if x.transport {
		ps = append(ps, ikeNotify{Type: ikeNTransport}.payload())
	}
	if x.access || x.flow != nil {
		return append(ps, ikePayload{Type: ikePTSi, Body: encodeIKETS(x.tsi)}, ikePayload{Type: ikePTSr, Body: encodeIKETS(x.tsr)})
	}
	ts := encodeIKETS(anyTS(x.v4, x.v6))
	return append(ps, ikePayload{Type: ikePTSi, Body: ts}, ikePayload{Type: ikePTSr, Body: ts})
}

// negotiated checks the peer's answer and makes the child, not yet installed.
func (x *childOffer) negotiated(sa *ikeSA, ps []ikePayload, ns ikeNotifies) (*childSA, error) {
	if f, ok := ns.failure(); ok {
		return nil, fmt.Errorf("the peer refused the ipsec sa: %s", ikeNotifyName(f.Type))
	}
	body, err := onePayload(ps, ikePSA, "SA")
	if err != nil {
		return nil, errors.New("the peer's answer has no ipsec sa")
	}
	// from here on the peer has the SA: refusing it means deleting it there
	refuse := func(err error) (*childSA, error) {
		sa.addTask(&ikeTask{kind: taskDeleteChild, spiIn: x.spi})
		return nil, err
	}
	props, err := parseIKESA(body)
	if err != nil {
		return refuse(err)
	}
	suite, ok := checkAnswer(x.offer, props, 4)
	if !ok {
		return refuse(errors.New("the peer chose ESP algorithms that were not offered"))
	}
	_, transport := ns.get(ikeNTransport)
	if transport && !x.transport {
		return refuse(errors.New("the peer chose transport mode, which was not offered"))
	}
	bi, err1 := onePayload(ps, ikePTSi, "TSi")
	br, err2 := onePayload(ps, ikePTSr, "TSr")
	tsi, err3 := parseIKETS(bi)
	tsr, err4 := parseIKETS(br)
	if err := errors.Join(err1, err2); err != nil {
		return refuse(err)
	}
	if err := errors.Join(err3, err4); err != nil {
		return refuse(err)
	}
	v4, v6 := narrowTS(tsi, tsr, x.v4, x.v6)
	box := x.box
	if x.flow != nil {
		if box, err = x.flowAnswer(tsi, tsr, transport); err != nil {
			return refuse(err)
		}
		v4, v6 = x.v4, x.v6
	} else if x.gre {
		if err := x.greAnswer(sa, tsi, tsr, transport); err != nil {
			return refuse(err)
		}
		v4, v6 = x.v4, x.v6
	} else if x.access {
		a, err := sa.conn.accessAgree(tsr, tsi)
		if err != nil {
			return refuse(err)
		}
		v4, v6 = a.v4, a.v6
	} else if !v4 && !v6 {
		return refuse(fmt.Errorf("the peer narrowed the traffic selectors to %v and %v; a tunnel interface needs 0.0.0.0/0 or ::/0", tsi, tsr))
	}
	ni, nr := sa.ni, sa.nr
	var shared []byte
	if x.ni != nil {
		ni = x.ni
		n, err := onePayload(ps, ikePNonce, "nonce")
		if err != nil || !goodNonce(n) {
			return refuse(errors.New("the peer's answer has no nonce"))
		}
		nr = slices.Clone(n)
	}
	if x.dh != nil {
		if shared, err = x.dh.answer(ps); err != nil {
			return refuse(err)
		}
	}
	ch := sa.newChild(suite, x.spi, binary.BigEndian.Uint32(props[0].SPI), v4, v6, shared, ni, nr, x.ni != nil || sa.initiator)
	ch.transport, ch.host, ch.flow, ch.box = transport, x.peer, x.flow, box
	return ch, nil
}

// answer computes the shared secret from the KE payload of an answer.
func (d *ikeDH) answer(ps []ikePayload) ([]byte, error) {
	ke, err := onePayload(ps, ikePKE, "KE")
	if err != nil {
		return nil, err
	}
	g, pub, err := parseIKEKE(ke)
	if err != nil || g != d.Group {
		return nil, errors.New("the peer's key exchange is of another group")
	}
	return d.Shared(pub)
}

// newChild derives the keys. asked says whether we began the exchange: the keys of the
// "initiator" are of that exchange's, not of the IKE SA's.
func (sa *ikeSA) newChild(s ikeSuite, spiIn, spiOut uint32, v4, v6 bool, shared, ni, nr []byte, asked bool) *childSA {
	k := deriveChildKeys(sa.suite.PRF, sa.keys.D, s, shared, ni, nr)
	clear(shared)
	i, r := [2]secretBytes{k.EncrI, k.IntegI}, [2]secretBytes{k.EncrR, k.IntegR}
	ch := &childSA{sa: sa, suite: s, spiIn: spiIn, spiOut: spiOut, v4: v4, v6: v6, minNonce: lowerNonce(ni, nr)}
	if asked {
		ch.keyOut, ch.keyIn = i, r
	} else {
		ch.keyOut, ch.keyIn = r, i
	}
	return ch
}

// accept finishes the child SA of IKE_AUTH.
func (x *childOffer) accept(sa *ikeSA, ps []ikePayload, ns ikeNotifies) error {
	ch, err := x.negotiated(sa, ps, ns)
	if err != nil {
		return err
	}
	return sa.use(ch)
}

// use installs both directions.
func (sa *ikeSA) use(ch *childSA) error {
	if err := sa.addChild(ch); err != nil {
		sa.addTask(&ikeTask{kind: taskDeleteChild, spiIn: ch.spiIn})
		return err
	}
	sa.installOut(ch)
	return nil
}

func (sa *ikeSA) childFailed(err error) {
	c := sa.conn
	if c.lastErr != err.Error() {
		sa.e.log(c).Warn("ipsec sa not established", "err", err)
	}
	c.lastErr, c.errAt = err.Error(), sa.e.env.Now()
	sa.childNext = sa.e.env.Now().Add(sa.e.jitter(min(ikeChildRetry<<min(sa.childFails, 5), 5*time.Minute)))
	sa.childFails++
}

func (sa *ikeSA) runChild(t *ikeTask, ask func(uint8, []ikePayload)) {
	old := t.child
	if old != nil && (old.closing || old.replaced || !slices.Contains(sa.children, old)) {
		return
	}
	flow, pfs := t.flow, sa.conn.conf.PFS
	if old != nil {
		flow = old.flow
	}
	if flow != nil {
		if pfs = flow.conf().ESP.PFS; old == nil && flow.served() || sa.e.reqids[flow.reqid] != flow {
			return
		}
	} else if old == nil && len(sa.children) > 0 {
		return // the peer was faster
	}
	var dh *ikeDH
	if g := pfs; g != 0 {
		var err error
		if dh, err = newIKEDH(g, sa.e.env.Rand); err != nil {
			sa.childFailed(err)
			return
		}
	}
	x := sa.e.newChildOffer(sa, dh, flow, old)
	if x == nil {
		return
	}
	x.ni, x.old = sa.e.random(32), old
	var front []ikePayload
	if old != nil {
		front = append(front, ikeNotify{Proto: ikeProtoESP, SPI: spiBytes(old.spiIn), Type: ikeNRekeySA}.payload())
	}
	t.offer = x
	ask(ikeCreateChild, x.payloads(front))
}

func (sa *ikeSA) childAnswer(t *ikeTask, x *childOffer, ps []ikePayload, ns ikeNotifies) {
	defer x.dh.wipe()
	if sa.state != saUp {
		return // going away, and the new child with it
	}
	old := x.old
	if old != nil && !slices.Contains(sa.children, old) {
		old = nil // deleted meanwhile
	}
	if f, bad := ns.failure(); bad {
		switch f.Type {
		case ikeNTemporaryFailure:
			sa.later(t)
			return
		case ikeNChildNotFound:
			if old != nil && old.byPeer == nil {
				sa.removeChild(old, false) // the peer no longer has it
				sa.childNext = time.Time{}
			}
			return
		case ikeNNoAdditionalSAs:
			sa.conn.next = sa.e.env.Now()
			sa.close("the peer allows no further SA in this one")
			return
		}
	}
	ch, err := x.negotiated(sa, ps, ns)
	if err != nil {
		if x.old == nil || old != nil {
			sa.childFailed(err)
		}
		return
	}
	if x.old != nil && x.old.byPeer != nil { // also if the peer has deleted the old one by now
		theirs := x.old.byPeer
		x.old.byPeer = nil
		if slices.Contains(sa.children, theirs) {
			if string(ch.minNonce) < string(theirs.minNonce) {
				// both ends rekeyed at once and ours has the lowest nonce: it goes, and the
				// peer deletes the old one
				sa.addTask(&ikeTask{kind: taskDeleteChild, spiIn: ch.spiIn})
				return
			}
			theirs.replaces, theirs.replaced = nil, true // the peer deletes it
		}
	}
	ch.replaces = old
	if err := sa.use(ch); err != nil {
		sa.childFailed(err)
		return
	}
	if old != nil && !old.closing {
		old.closing = true
		sa.addTask(&ikeTask{kind: taskDeleteChild, child: old})
	}
}

// ---------------------------------------------------------------- CREATE_CHILD_SA, answering

func (sa *ikeSA) createRequest(ps []ikePayload, ns ikeNotifies, reply func([]ikePayload), now time.Time) {
	no := func(typ uint16) { reply([]ikePayload{ikeNotify{Type: typ}.payload()}) }
	if sa.state != saUp {
		no(ikeNTemporaryFailure)
		return
	}
	body, err := onePayload(ps, ikePSA, "SA")
	var offer []ikeProposal
	if err == nil {
		offer, err = parseIKESA(body)
	}
	if err != nil {
		no(ikeNInvalidSyntax)
		return
	}
	if offer[0].Proto == ikeProtoIKE {
		sa.rekeyRequest(offer, ps, reply, now)
		return
	}
	if sa.doing != nil && sa.doing.kind == taskRekeyIKE {
		no(ikeNTemporaryFailure)
		return
	}
	var old *childSA
	if n, ok := ns.get(ikeNRekeySA); ok {
		if len(n.SPI) == 4 {
			spi := binary.BigEndian.Uint32(n.SPI)
			for _, ch := range sa.children {
				if ch.spiOut == spi {
					old = ch
				}
			}
		}
		if old == nil {
			reply([]ikePayload{ikeNotify{Proto: ikeProtoESP, SPI: n.SPI, Type: ikeNChildNotFound}.payload()})
			return
		}
		if old.closing || old.replaced || old.byPeer != nil {
			no(ikeNTemporaryFailure)
			return
		}
	}
	most := ikeMaxChildren
	if sa.conn.cmap != nil {
		most = cmapMaxChildren
	}
	if len(sa.children) >= most {
		no(ikeNNoAdditionalSAs)
		return
	}
	ch, out, err := sa.answerChild(ps, ns, false, old)
	if err != nil {
		sa.e.log(sa.conn).Warn("ipsec sa refused", "err", err)
	} else if old == nil {
		sa.installOut(ch)
	} else {
		ch.replaces = old
		if sa.doing != nil && sa.doing.kind == taskRekeyChild && sa.doing.child == old {
			old.byPeer = ch
		}
	}
	reply(out)
}

// answerChild makes a child SA from a request, in IKE_AUTH (first) or CREATE_CHILD_SA.
// On an error the payloads are the notify that says why.
func (sa *ikeSA) answerChild(ps []ikePayload, ns ikeNotifies, first bool, old *childSA) (*childSA, []ikePayload, error) {
	c := &sa.conn.conf
	no := func(typ uint16, data []byte, err error) (*childSA, []ikePayload, error) {
		return nil, []ikePayload{ikeNotify{Type: typ, Data: data}.payload()}, err
	}
	bs, err1 := onePayload(ps, ikePSA, "SA")
	bi, err2 := onePayload(ps, ikePTSi, "TSi")
	br, err3 := onePayload(ps, ikePTSr, "TSr")
	if err := errors.Join(err1, err2, err3); err != nil {
		return no(ikeNInvalidSyntax, nil, err)
	}
	offer, err1 := parseIKESA(bs)
	tsi, err2 := parseIKETS(bi)
	tsr, err3 := parseIKETS(br)
	if err := errors.Join(err1, err2, err3); err != nil {
		return no(ikeNInvalidSyntax, nil, err)
	}
	esp, pfs := c.ESP, c.PFS
	var flow *cmapFlow
	var box cmapBox
	if c.CMap != "" { // the traffic says which entry's settings apply
		var err error
		if flow, box, err = sa.flowFor(tsi, tsr, old); err != nil {
			return no(ikeNTSUnacceptable, nil, err)
		}
		esp, pfs = flow.conf().ESP.ESP, flow.conf().ESP.PFS
	}
	rule := dhRule{ignore: first}
	var group uint16
	var pub []byte
	if !first {
		if ke := findPayload(ps, ikePKE); ke != nil {
			var err error
			if group, pub, err = parseIKEKE(ke); err != nil {
				return no(ikeNInvalidSyntax, nil, err)
			}
		}
		rule.prefer = group
		if pfs != 0 {
			rule.groups, rule.require = []uint16{pfs}, true
		} else {
			for _, p := range c.IKE {
				rule.groups = append(rule.groups, p.Groups...) // the peer wants PFS: welcome
			}
		}
	}
	prop, suite, ok := chooseProposal(offer, esp, ikeProtoESP, 4, rule)
	if !ok {
		return no(ikeNNoProposal, nil, errors.New("no ESP proposal in common with the peer"))
	}
	if suite.Group != 0 && suite.Group != group {
		return no(ikeNInvalidKE, binary.BigEndian.AppendUint16(nil, suite.Group), fmt.Errorf("the peer is asked for group %d", suite.Group))
	}
	v4, v6 := narrowTS(tsi, tsr, c.V4, c.V6)
	var g greAgreed
	var acc accessAgreed
	if flow != nil {
		_, asked := ns.get(ikeNTransport)
		g.transport = asked && flow.conf().ESP.Transport && sa.hostToHost(box)
		if err := flow.checkMode(g.transport); err != nil {
			return no(ikeNTSUnacceptable, nil, err)
		}
		v4, v6 = !box.v6(), box.v6()
	} else if c.GRE {
		_, asked := ns.get(ikeNTransport)
		var err error
		if g, err = sa.greRequest(tsi, tsr, asked); err != nil {
			return no(ikeNTSUnacceptable, nil, err)
		}
		v4, v6 = c.V4, c.V6
	} else if c.Access != nil {
		var err error
		if acc, err = sa.conn.accessAgree(tsi, tsr); err != nil {
			return no(ikeNTSUnacceptable, nil, err)
		}
		v4, v6 = acc.v4, acc.v6
	} else if !v4 && !v6 {
		return no(ikeNTSUnacceptable, nil, fmt.Errorf("the peer's traffic selectors %v and %v are not acceptable: a tunnel interface needs 0.0.0.0/0 or ::/0 on both sides", tsi, tsr))
	}
	ni, nr := sa.ni, sa.nr
	var out []ikePayload
	var shared []byte
	if !first {
		n, err := onePayload(ps, ikePNonce, "nonce")
		if err != nil || !goodNonce(n) {
			return no(ikeNInvalidSyntax, nil, errors.New("no nonce"))
		}
		ni, nr = slices.Clone(n), sa.e.random(32)
		if suite.Group != 0 {
			dh, err := newIKEDH(suite.Group, sa.e.env.Rand)
			if err == nil {
				shared, err = dh.Shared(pub)
			}
			if err != nil {
				return no(ikeNInvalidSyntax, nil, err)
			}
			defer dh.wipe()
			out = append(out, ikePayload{Type: ikePKE, Body: encodeIKEKE(dh.Group, dh.Public)})
		}
		out = append([]ikePayload{{Type: ikePNonce, Body: nr}}, out...)
	}
	var peer uint32
	for _, p := range offer {
		if p.Num == prop.Num && p.Proto == ikeProtoESP {
			peer = binary.BigEndian.Uint32(p.SPI)
			break
		}
	}
	if peer < 256 {
		return no(ikeNInvalidSyntax, nil, errors.New("reserved SPI"))
	}
	spi := sa.e.newSPI()
	prop.SPI = spiBytes(spi)
	ch := sa.newChild(suite, spi, peer, v4, v6, shared, ni, nr, false)
	ch.transport, ch.host, ch.flow, ch.box = g.transport, g.host, flow, box
	if err := sa.addChild(ch); err != nil {
		return no(ikeNNoProposal, nil, err)
	}
	if c.GRE {
		out = append([]ikePayload{{Type: ikePSA, Body: encodeIKESA([]ikeProposal{prop})}}, out...)
		return ch, append(out, greTSPayloads(g.tsi, g.tsr, g.transport)...), nil
	}
	if flow != nil {
		us, them := box.ts()
		g.tsi, g.tsr = them, us
		out = append([]ikePayload{{Type: ikePSA, Body: encodeIKESA([]ikeProposal{prop})}}, out...)
		return ch, append(out, greTSPayloads(g.tsi, g.tsr, g.transport)...), nil
	}
	ts := encodeIKETS(anyTS(v4, v6))
	out = append([]ikePayload{{Type: ikePSA, Body: encodeIKESA([]ikeProposal{prop})}}, out...)
	if c.Access != nil {
		return ch, append(out, ikePayload{Type: ikePTSi, Body: encodeIKETS(acc.hosts)}, ikePayload{Type: ikePTSr, Body: encodeIKETS(acc.nets)}), nil
	}
	return ch, append(out, ikePayload{Type: ikePTSi, Body: ts}, ikePayload{Type: ikePTSr, Body: ts}), nil
}

// ---------------------------------------------------------------- rekeying the IKE SA

// heir is the SA that replaces sa, with the same peer, addresses and capabilities.
func (sa *ikeSA) heir(initiator bool, spiI, spiR ikeSPI, suite ikeSuite, ni, nr, shared []byte) *ikeSA {
	n := &ikeSA{e: sa.e, conn: sa.conn, initiator: initiator, spiI: spiI, spiR: spiR, suite: suite, ni: ni, nr: nr,
		local: sa.local, remote: sa.remote, natLocal: sa.natLocal, natRemote: sa.natRemote, frag: sa.frag, mobike: sa.mobike,
		sigHashes: sa.sigHashes, peerID: sa.peerID, peerAuth: sa.peerAuth, certs: sa.certs, recheck: sa.recheck, recheckAt: sa.recheckAt, authed: sa.authed}
	seed := ikePRF(sa.suite.PRF, sa.keys.D, shared, ni, nr)
	clear(shared)
	if !n.derive(seed) {
		return nil
	}
	now := sa.e.env.Now()
	n.state, n.created, n.sent = saUp, now, now
	n.childNext = now.Add(ikeRekeyedWait) // it is about to inherit children, not to ask for one
	n.hear(now)
	n.schedule(now)
	sa.e.sas[n.ourSPI()] = n
	sa.conn.sas = append(sa.conn.sas, n)
	return n
}

// moveTo hands the children to the SA that replaces this one.
func (sa *ikeSA) moveTo(n *ikeSA) {
	n.sentBefore = 0
	for _, ch := range sa.children {
		ch.sa = n
	}
	n.children = append(n.children, sa.children...)
	n.childNext, n.childFails = sa.childNext, sa.childFails
	for _, t := range sa.tasks { // work on the children goes along
		if t.kind == taskDeleteChild || t.kind == taskRekeyChild || t.kind == taskNewChild || t.gkm != "" {
			n.tasks = append(n.tasks, t)
		}
	}
	n.gkm, sa.gkm = sa.gkm, nil
	if sa.mobike { // it may have moved since n was made
		n.remote, n.natLocal, n.natRemote, n.moves = sa.remote, sa.natLocal, sa.natRemote, sa.moves
		if n.trying = sa.trying; n.trying != nil {
			n.testPath()
		}
	}
	sa.children, sa.tasks = nil, nil
	sa.state = saReplaced
	sa.heard = sa.e.env.Now()
	n.hear(sa.heard)
	sa.e.log(sa.conn).Info("ike sa rekeyed", "suite", n.suite.String())
}

// adopt goes on with the SA of the peer's rekey although our own request, made at the same
// time, has no answer. That one may never come: the peer has deleted the old SA when its
// own rekey was done, and its delete can get lost.
func (sa *ikeSA) adopt() {
	n := sa.successor
	sa.successor = nil
	if n.state == saUp {
		sa.moveTo(n)
	}
}

func deletesIKE(ps []ikePayload) bool {
	return slices.ContainsFunc(ps, func(p ikePayload) bool {
		return p.Type == ikePDelete && len(p.Body) > 0 && p.Body[0] == ikeProtoIKE
	})
}

func (sa *ikeSA) newIKESPI() ikeSPI {
	for {
		var s ikeSPI
		copy(s[:], sa.e.random(8))
		if s != (ikeSPI{}) && sa.e.sas[s] == nil {
			return s
		}
	}
}

func (sa *ikeSA) runRekey(t *ikeTask, ask func(uint8, []ikePayload)) {
	if sa.state != saUp {
		return
	}
	group := t.group
	if group == 0 {
		group = sa.suite.Group // the group the peer is known to accept
	}
	dh, err := newIKEDH(group, sa.e.env.Rand)
	if err != nil {
		sa.e.log(sa.conn).Error("ike sa not rekeyed", "err", err)
		return
	}
	spi, ni := sa.newIKESPI(), sa.e.random(32)
	offer := ikeOffer(sa.conn.conf.IKE, ikeProtoIKE, spi[:], nil)
	ps := []ikePayload{{Type: ikePSA, Body: encodeIKESA(offer)}, {Type: ikePNonce, Body: ni},
		{Type: ikePKE, Body: encodeIKEKE(group, dh.Public)}}
	t.rekey = &ikeRekeying{spi, ni, dh, offer}
	ask(ikeCreateChild, ps)
}

// rekeyed handles the answer to a rekeying of ours.
func (sa *ikeSA) rekeyed(t *ikeTask, ps []ikePayload, ns ikeNotifies) {
	x := t.rekey
	defer x.dh.wipe()
	n, err := sa.rekeyAnswer(t, x.spi, x.ni, x.dh, x.offer, ps, ns)
	theirs := sa.successor
	sa.successor = nil
	if theirs != nil && theirs.state != saUp {
		theirs = nil
	}
	switch {
	case sa.state != saUp:
		// "clear" in the meantime: the new SA goes too
		if n != nil {
			n.close("cleared")
		}
		if theirs != nil {
			theirs.close("cleared")
		}
	case n != nil && (theirs == nil || string(n.minNonce) > string(theirs.minNonce)):
		sa.moveTo(n)
		sa.close("rekeyed")
		if theirs != nil {
			// the peer deletes it, unless our answer got lost with the old SA
			theirs.unusedAt = sa.e.env.Now().Add(ikeContactRecent)
		}
	case theirs != nil:
		sa.moveTo(theirs) // and the peer deletes this one
		if n != nil {
			n.close("both ends rekeyed at once")
		}
	case err != nil:
		sa.e.log(sa.conn).Warn("ike sa not rekeyed", "err", err)
		sa.conn.lastErr, sa.conn.errAt = err.Error(), sa.e.env.Now()
		sa.rekeyAt = sa.e.env.Now().Add(sa.e.jitter(ikeRekeyRetry))
	}
}

// rekeyAnswer returns the new SA, or nil and an error, or nil and nil when it will be
// tried again.
func (sa *ikeSA) rekeyAnswer(t *ikeTask, spi ikeSPI, ni []byte, dh *ikeDH, offer []ikeProposal, ps []ikePayload, ns ikeNotifies) (*ikeSA, error) {
	if f, bad := ns.failure(); bad {
		switch {
		case sa.successor != nil:
			return nil, nil
		case f.Type == ikeNTemporaryFailure && sa.state == saUp && sa.later(t):
			return nil, nil
		case f.Type == ikeNInvalidKE && len(f.Data) == 2 && t.group == 0 && sa.state == saUp:
			g := binary.BigEndian.Uint16(f.Data)
			if g != dh.Group && slices.ContainsFunc(offer, func(p ikeProposal) bool { return p.offers(ikeTDH, g, 0) }) {
				sa.tasks = append(sa.tasks, &ikeTask{kind: taskRekeyIKE, group: g})
				return nil, nil
			}
		}
		return nil, fmt.Errorf("the peer refused to rekey the IKE SA: %s", ikeNotifyName(f.Type))
	}
	body, err1 := onePayload(ps, ikePSA, "SA")
	nr, err2 := onePayload(ps, ikePNonce, "nonce")
	if err := errors.Join(err1, err2); err != nil {
		return nil, err
	}
	props, err := parseIKESA(body)
	if err != nil {
		return nil, err
	}
	suite, ok := checkAnswer(offer, props, 8)
	if !ok || suite.Group != dh.Group || !goodNonce(nr) || ikeSPI(props[0].SPI) == (ikeSPI{}) {
		return nil, errors.New("the peer's answer to the rekeying does not fit the request")
	}
	shared, err := dh.answer(ps)
	if err != nil {
		return nil, err
	}
	n := sa.heir(true, spi, ikeSPI(props[0].SPI), suite, ni, slices.Clone(nr), shared)
	if n == nil {
		return nil, errors.New("no cipher")
	}
	return n, nil
}

func (sa *ikeSA) rekeyRequest(offer []ikeProposal, ps []ikePayload, reply func([]ikePayload), now time.Time) {
	no := func(typ uint16, data []byte) { reply([]ikePayload{ikeNotify{Type: typ, Data: data}.payload()}) }
	if sa.successor != nil || sa.doing != nil && sa.doing.kind != taskRekeyIKE && sa.doing.kind != taskAlive {
		no(ikeNTemporaryFailure, nil) // RFC 7296 2.25.2
		return
	}
	ke, err1 := onePayload(ps, ikePKE, "KE")
	ni, err2 := onePayload(ps, ikePNonce, "nonce")
	if errors.Join(err1, err2) != nil || !goodNonce(ni) {
		no(ikeNInvalidSyntax, nil)
		return
	}
	g, pub, err := parseIKEKE(ke)
	if err != nil {
		no(ikeNInvalidSyntax, nil)
		return
	}
	prop, suite, ok := chooseProposal(offer, sa.conn.conf.IKE, ikeProtoIKE, 8, dhRule{prefer: g})
	if !ok {
		no(ikeNNoProposal, nil)
		return
	}
	if suite.Group != g {
		no(ikeNInvalidKE, binary.BigEndian.AppendUint16(nil, suite.Group))
		return
	}
	var spiI ikeSPI
	for _, p := range offer {
		if p.Num == prop.Num && p.Proto == ikeProtoIKE {
			copy(spiI[:], p.SPI)
			break
		}
	}
	dh, err := newIKEDH(g, sa.e.env.Rand)
	var shared []byte
	if err == nil {
		shared, err = dh.Shared(pub)
		defer dh.wipe()
	}
	if err != nil || spiI == (ikeSPI{}) {
		no(ikeNInvalidSyntax, nil)
		return
	}
	nr, spiR := sa.e.random(32), sa.newIKESPI()
	prop.SPI = spiR[:]
	n := sa.heir(false, spiI, spiR, suite, slices.Clone(ni), nr, shared)
	if n == nil {
		no(ikeNNoProposal, nil)
		return
	}
	n.replaces = sa
	reply([]ikePayload{{Type: ikePSA, Body: encodeIKESA([]ikeProposal{prop})}, {Type: ikePNonce, Body: nr},
		{Type: ikePKE, Body: encodeIKEKE(g, dh.Public)}})
	if sa.doing != nil && sa.doing.kind == taskRekeyIKE {
		sa.successor = n // both at once: the nonces decide when our answer comes
		return
	}
	sa.moveTo(n)
	n.pump(now)
}
