package main

import (
	"slices"
	"time"
)

// Saying goodbye (docs/routing.md, "Stopping an IGP"). An instance that ends tells its
// neighbors with hellos that do not list them any more: they take the adjacency down at
// once instead of sending traffic to a stopped router until the dead or hold time ends. A
// planned graceful restart, of this instance or of BGP over it, says nothing of the kind:
// the neighbors must keep their routes.

// goodbyeHoldTime is the hold time of an IS-IS goodbye, for a neighbor that does not look
// at whom the hello lists (a point-to-point one without RFC 5303).
const goodbyeHoldTime = 1

// saysGoodbye reports whether an instance that stops now leaves for good.
func (g *igpGR) saysGoodbye() bool { return !grExiting.Load() && !g.stopping }

// goodbyeAll tells the neighbors on every interface. The caller holds o.mu and closes the
// sockets afterwards: a virtual link sends through another interface's.
func (o *OSPF) goodbyeAll() {
	if !o.gr.saysGoodbye() {
		return
	}
	for _, i := range o.ifaces {
		o.sayGoodbye(i)
	}
}

func (o *OSPF) sayGoodbye(i *ospfIface) {
	if i.passive || len(i.nbrs) == 0 {
		return
	}
	nbrs := i.nbrs
	i.nbrs = nil
	defer func() { i.nbrs = nbrs }()
	if !i.nbma {
		o.sendHello(i)
		return
	}
	for a := range nbrs {
		o.send(i, a, ospfHello, encodeHello(o.helloPkt(i)))
	}
}

// goodbyeAll is OSPFv2's. The caller holds o.mu.
func (o *OSPF6) goodbyeAll() {
	if !o.gr.saysGoodbye() {
		return
	}
	for _, i := range o.ifaces {
		if i.passive || len(i.nbrs) == 0 {
			continue
		}
		nbrs := i.nbrs
		i.nbrs = nil
		body := encodeHello6(o.helloPkt(i))
		i.nbrs = nbrs
		if !i.nbma {
			o.send(i, allSPF6Routers, ospfHello, body)
			continue
		}
		for _, n := range nbrs {
			o.send(i, n.addr, ospfHello, body)
		}
	}
}

// goodbyeAll withdraws the router's LSPs, then sends hellos without neighbors: on a
// point-to-point circuit that is the three-way state Down. The hellos alone are not enough
// on a LAN whose designated router stops: FRR keeps announcing its link to the pseudonode
// when no neighbor is left there, and the LSPs live on for up to 20 minutes, so that every
// router would go on computing paths through this one. The caller holds s.mu.
func (s *ISIS) goodbyeAll() {
	if !s.gr.saysGoodbye() {
		return
	}
	s.leaving = true
	s.gr.restarting = false // a restart TLV would ask for help
	s.eachLevel(s.purgeAll)
	for _, c := range s.circuits {
		if c.passive || len(c.adjs) == 0 {
			continue
		}
		adjs := c.adjs
		c.adjs = nil
		s.sendHellos(c)
		c.adjs = adjs
	}
}

// purgeAll sends a purge of each of the router's own LSPs to the neighbors of a level, at
// once: there is no later for the flooding timers.
func (s *ISIS) purgeAll(lv *isisLevel) {
	for id, l := range lv.lsdb {
		if sysOfLSP(id) != s.sys || l.remaining() == 0 {
			continue
		}
		p := s.makeLSP(lv, id, max(l.seq, lv.seqs[id])+1, 0, 0, s.purgeTLVs())
		for _, c := range s.circuits {
			if !c.passive && c.hasLevel(lv.n) && len(c.upAdjs(lv.n)) > 0 {
				s.send(c, lv.n, p.wire())
			}
		}
	}
}

// leaveNHRP ends NHRP on a tunnel, whose sockets are still open. A tunnel that is only made
// again keeps its mappings at the peers.
func (r *Router) leaveNHRP(name string) {
	if t := r.target; t != nil && slices.ContainsFunc(t.Interfaces, func(ic InterfaceConf) bool {
		return ic.Name == name && ic.GRE != nil && ic.GRE.NHRP != nil
	}) {
		return
	}
	nhrpEngines.Lock()
	e := nhrpEngines.m[name]
	nhrpEngines.Unlock()
	if e != nil {
		e.leave()
	}
}

// leave tells the hubs, and the spokes that have a mapping for this router, that its
// address is gone: they drop the mapping and the shortcuts through it instead of keeping
// them for the holding time. On a protected tunnel IKE has said so already, and the SAs
// that could carry this are gone.
func (e *nhrpEngine) leave() {
	if grExiting.Load() {
		return
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.sec != nil {
		return
	}
	purge := func(p *nhrpPacket) *nhrpPacket {
		p.RequestID = e.newID()
		p.CIEs = []nhrpCIE{e.selfCIE(nhrpHostPrefix)}
		return p
	}
	for _, s := range e.nhs {
		if s.up && s.nbma.IsValid() {
			e.sendTo(purge(e.base(nhrpPurgeRequest, s.addr)), s.nbma)
		}
	}
	for a, en := range e.entries {
		if en.Type == "resolved" || en.Type == "dynamic" && len(e.nhs) > 0 {
			e.sendTo(purge(e.base(nhrpPurgeRequest, a)), en.NBMA)
		}
	}
}

// l2tpGoodbye is how long a stopping router waits for its L2TPv3 peers to confirm the end
// of the connections: enough to send a lost message once more.
const l2tpGoodbye = 2500 * time.Millisecond

// Leave closes every connection and forgets the pseudowires: nothing new is set up. The
// messages that say so are sent again by Tick until Left.
func (e *l2tp3Engine) Leave(now time.Time) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.now = now
	for _, p := range e.peers {
		e.closePeer(p, 6, "")
	}
	clear(e.peers)
	clear(e.sess)
	e.run()
}

// Left reports whether the peers have confirmed it.
func (e *l2tp3Engine) Left() bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	for _, c := range e.conns {
		if len(c.ch.queue) > 0 {
			return false
		}
	}
	return true
}

// goodbye tells the peers, while the sockets are open, and waits a moment for them.
func (r *l2tpRunner) goodbye() {
	r.eng.Leave(time.Now())
	for end := time.Now().Add(l2tpGoodbye); time.Now().Before(end) && !r.eng.Left(); time.Sleep(20 * time.Millisecond) {
		r.eng.Tick(time.Now())
	}
}
