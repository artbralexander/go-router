package main

// DMVPN with "tunnel protection ipsec profile" (docs/dmvpn.md): NHRP says which peers
// need an IPsec SA, and does nothing with a peer before there is one.
//
//   - A spoke registers with a hub when the SA with the hub is up, again as soon as it is
//     back after a loss, and reports the hub down while there is none.
//   - A resolved spoke is held back until its SA is up: its neighbour entry points at the
//     hub meanwhile, so packets take the long way, encrypted, instead of being dropped.
//     Without an SA after nhrpSecureWait it stays so for a while (nhrpSecureRetry).
//   - The spoke that answers a resolution request begins the negotiation, and its answer
//     waits for the SA for a moment: then only one of the two connects. An answer that
//     cannot wait goes through the hub.
//   - Mappings and shortcuts learned this way go when the SA is lost, and the SA goes when
//     they expire (ike_gre.go).
//
// Behind a NAT a spoke has an address of its own and a translated one. The hub tells it
// the latter in the NAT address extension of its registration, and spokes put it in the
// resolution requests and answers they send, as FRR and Cisco routers do. With transport
// mode the translated address is the peer's; with tunnel mode the GRE packets carry the
// spoke's own, so nobody can connect to that spoke, only the other way around.

import (
	"context"
	"log/slog"
	"maps"
	"net/netip"
	"slices"
	"sync"
	"time"
)

const (
	nhrpSecureWait  = 30 * time.Second // for the SA with a resolved spoke
	nhrpSecureRetry = 2 * time.Minute  // via the hub after that, before the next attempt
	nhrpReplyWait   = 3 * time.Second  // an answer waits for the direct path
	nhrpViaHub      = "via hub"        // type of a neighbour entry that stands in
)

// nhrpSecurity is what NHRP needs from IPsec. Its methods may not call back.
type nhrpSecurity interface {
	secured(nbma netip.Addr) bool
	// outer is the address the peer connects from, not valid when unknown
	outer(nbma netip.Addr) netip.Addr
	// setPeers names the peers: true to connect to them. nil when NHRP stops.
	setPeers(map[netip.Addr]bool)
	transport() bool
}

// nhrpWait is a resolved peer whose SA is not up yet.
type nhrpWait struct {
	nbma      netip.Addr
	initiate  bool
	since     time.Time
	expires   time.Time
	target    netip.Addr                 // what was asked for
	shortcuts map[netip.Prefix]time.Time // to install, with their end
	reply     *nhrpPacket                // our answer to the peer
}

func natExt(cies ...nhrpCIE) nhrpExt { return nhrpExt{Type: nhrpExtNAT, Data: encodeCIEs(cies)} }

// natCIEs are the entries of a packet's NAT address extension.
func (p *nhrpPacket) natCIEs() (cies []nhrpCIE, present bool) {
	for _, x := range p.Exts {
		if x.Type == nhrpExtNAT {
			cies, err := decodeCIEs(x.Data)
			return cies, err == nil
		}
	}
	return nil, false
}

// natAddr is the translated address of a station, if the packet has one.
func (p *nhrpPacket) natAddr(proto netip.Addr) netip.Addr {
	cies, _ := p.natCIEs()
	for _, c := range cies {
		if c.Proto == proto && c.NBMA.IsValid() {
			return c.NBMA
		}
	}
	return netip.Addr{}
}

// natSelf adds our translated address to a packet for another spoke.
func (e *nhrpEngine) natSelf(p *nhrpPacket) {
	if e.sec != nil && e.mapped.IsValid() && e.mapped != e.nbma {
		c := e.selfCIE(nhrpHostPrefix)
		c.NBMA = e.mapped
		p.Exts = append(p.Exts, natExt(c))
		p.Flags |= nhrpFlagNAT
	}
}

// registerExt asks the hub which address it sees.
func (e *nhrpEngine) registerExt(p *nhrpPacket, s *nhsState) {
	if e.sec != nil {
		p.Flags |= nhrpFlagNAT
		p.Exts = append(p.Exts, natExt(nhrpCIE{PrefixLen: 32, NBMA: s.nbma, Proto: s.addr}))
	}
}

// registeredExt answers that on the hub: from is where the registration came from.
func (e *nhrpEngine) registeredExt(req, r *nhrpPacket, from netip.Addr) {
	cies, asked := req.natCIEs()
	if e.sec == nil || !asked {
		return
	}
	if o := e.sec.outer(from); o.IsValid() && o != req.SrcNBMA {
		cies = append(cies, nhrpCIE{PrefixLen: 32, NBMA: o, Proto: req.SrcProto})
	}
	r.Exts = []nhrpExt{natExt(cies...)}
}

// registered reads it on the spoke. The first entry is what we sent, the second is ours.
func (e *nhrpEngine) registered(p *nhrpPacket) {
	if e.sec == nil {
		return
	}
	var now netip.Addr
	if cies, _ := p.natCIEs(); len(cies) > 1 {
		now = cies[len(cies)-1].NBMA
	}
	if now != e.mapped {
		e.mapped = now
		if now.IsValid() {
			slog.Info("nhrp: this router is behind a NAT", "if", e.name, "address", now.String())
		}
	}
}

// peerAddr is where a peer's GRE packets come from, and whether it can be connected to.
func (e *nhrpEngine) peerAddr(p *nhrpPacket, proto, nbma netip.Addr) (netip.Addr, bool) {
	m := p.natAddr(proto)
	switch {
	case !m.IsValid() || m == nbma:
		return nbma, true
	case e.sec.transport():
		return m, true
	}
	return nbma, false
}

func (e *nhrpEngine) hub() *nhsState {
	var hub *nhsState
	for _, s := range e.nhs {
		if s.nbma.IsValid() && (hub == nil || s.up && !hub.up) {
			hub = s
		}
	}
	return hub
}

// await takes a resolved peer: at once when it is secured already, or else when it is.
// e.mu is held.
func (e *nhrpEngine) await(proto, nbma netip.Addr, initiate bool, expires, now time.Time) *nhrpWait {
	w := e.waits[proto]
	if w == nil || w.nbma != nbma {
		w = &nhrpWait{since: now, shortcuts: map[netip.Prefix]time.Time{}}
		e.waits[proto] = w
	}
	w.nbma, w.initiate, w.expires = nbma, w.initiate || initiate, expires
	if hub := e.hub(); hub != nil && e.entries[proto] == nil && proto != hub.addr {
		e.setEntry(proto, hub.nbma, nhrpViaHub, now.Add(nhrpSecureWait+nhrpSecureRetry), now)
	}
	return w
}

// configuredPeer is a peer that registered with us or is configured: resolution must not
// replace what we know of it.
func (e *nhrpEngine) configuredPeer(proto netip.Addr) *nhrpEntry {
	if en := e.entries[proto]; en != nil && en.Type != "resolved" && en.Type != nhrpViaHub {
		return en
	}
	return nil
}

func (e *nhrpEngine) addShortcut(pf netip.Prefix, via, nbma netip.Addr, expires, now time.Time) {
	if s := e.shortcuts[pf]; s == nil || s.Via != via {
		e.env.routeSet(pf, via)
		slog.Info("nhrp: shortcut", "if", e.name, "prefix", pf, "via", via, "nbma", nbma)
		e.shortcuts[pf] = &nhrpShortcut{Via: via, Created: now}
	}
	e.shortcuts[pf].Expires = expires
}

func (e *nhrpEngine) dropShortcuts(via netip.Addr) {
	for p, s := range e.shortcuts {
		if s.Via == via {
			delete(e.shortcuts, p)
			e.env.routeDel(p)
		}
	}
}

// tickSecure follows the SAs. e.mu is held.
func (e *nhrpEngine) tickSecure(now time.Time) {
	if e.sec == nil {
		return
	}
	for proto, w := range e.waits {
		switch {
		case now.After(w.expires):
			delete(e.waits, proto)
		case e.sec.secured(w.nbma):
			delete(e.waits, proto)
			e.setEntry(proto, w.nbma, "resolved", w.expires, now)
			if en := e.entries[proto]; en != nil {
				en.Behind = !w.initiate
			}
			if w.reply != nil {
				e.sendTo(w.reply, w.nbma)
			}
			for pf, end := range w.shortcuts {
				e.addShortcut(pf, proto, w.nbma, end, now)
			}
		case now.Sub(w.since) > nhrpSecureWait:
			delete(e.waits, proto)
			slog.Warn("nhrp: no IPsec SA with a spoke, its traffic stays on the way through the hub", "if", e.name, "addr", proto, "nbma", w.nbma)
			e.stats["peers without an SA"]++
			if en := e.entries[proto]; en != nil && en.Type == nhrpViaHub {
				en.Expires = now.Add(nhrpSecureRetry)
			}
			if w.target.IsValid() {
				e.asked[w.target] = now.Add(nhrpSecureRetry - nhrpAskAgain)
			}
		case w.reply != nil && now.Sub(w.since) > nhrpReplyWait:
			e.replyViaHub(w)
		}
	}
	for proto, en := range e.entries {
		if en.Type == "resolved" && !e.sec.secured(en.NBMA) {
			slog.Info("nhrp: mapping without an IPsec SA dropped", "if", e.name, "addr", proto, "nbma", en.NBMA)
			delete(e.entries, proto)
			_ = e.env.neighDel(proto)
			e.dropShortcuts(proto)
		}
	}
	e.sec.setPeers(e.peerSet())
}

func (e *nhrpEngine) replyViaHub(w *nhrpWait) {
	if hub := e.hub(); hub != nil && w.reply != nil {
		e.sendTo(w.reply, hub.nbma)
	}
	w.reply = nil
}

func (e *nhrpEngine) peerSet() map[netip.Addr]bool {
	out := map[netip.Addr]bool{}
	for _, s := range e.nhs {
		if s.nbma.IsValid() {
			out[s.nbma] = true
		}
	}
	for _, en := range e.entries {
		if en.Type != nhrpViaHub {
			out[en.NBMA] = out[en.NBMA] || en.Type == "static" || en.Type == "nhs" || en.Type == "resolved" && !en.Behind
		}
	}
	for _, w := range e.waits {
		out[w.nbma] = out[w.nbma] || w.initiate
	}
	return out
}

// nhsSecure is the part of a hub's registration that waits for its SA: false while there
// is none.
func (e *nhrpEngine) nhsSecure(s *nhsState, now time.Time) bool {
	if e.sec == nil || !s.nbma.IsValid() {
		return true
	}
	ok := e.sec.secured(s.nbma)
	switch {
	case ok && !s.secured:
		s.next, s.waiting, s.misses = now, false, 0
	case !ok && s.up:
		s.up, s.since = false, now
		slog.Warn("nhrp: hub lost, its IPsec SA is down", "if", e.name, "nhs", s.addr)
	}
	s.secured = ok
	return ok
}

// secureRequest answers a resolution request on a protected tunnel.
func (e *nhrpEngine) secureRequest(p, r *nhrpPacket, now time.Time) {
	e.natSelf(r)
	if en := e.configuredPeer(p.SrcProto); en != nil {
		e.sendTo(r, en.NBMA) // we are its hub, or it is ours
		return
	}
	if len(p.CIEs) == 0 || !p.SrcProto.IsValid() || !p.SrcNBMA.IsValid() || !e.multipoint || !e.self.Contains(p.SrcProto) {
		return
	}
	nbma, reachable := e.peerAddr(p, p.SrcProto, p.SrcNBMA)
	expires := now.Add(time.Duration(max(int(p.CIEs[0].Holdtime), 1)) * time.Second)
	if en := e.entries[p.SrcProto]; en != nil && en.Type == "resolved" && en.NBMA == nbma && e.sec.secured(nbma) {
		en.Expires = expires
		e.sendTo(r, nbma)
		return
	}
	w := e.await(p.SrcProto, nbma, reachable, expires, now)
	w.reply = r
	if !reachable || nbma != p.SrcNBMA || e.mapped.IsValid() {
		e.replyViaHub(w) // with a NAT in the way both ends may have to begin
	}
	e.tickSecure(now)
}

// secureReply uses one entry of a resolution reply on a protected tunnel.
func (e *nhrpEngine) secureReply(p *nhrpPacket, c nhrpCIE, pend *nhrpPending, pf netip.Prefix, shortcut bool, expires, now time.Time) {
	if c.Proto == e.self.Addr() || !e.self.Contains(c.Proto) {
		return
	}
	if en := e.configuredPeer(c.Proto); en != nil { // the target is behind a hub
		if shortcut {
			e.addShortcut(pf, c.Proto, en.NBMA, expires, now)
		}
		return
	}
	nbma, reachable := e.peerAddr(p, c.Proto, c.NBMA)
	w := e.await(c.Proto, nbma, reachable, expires, now)
	w.target = pend.target
	if shortcut {
		w.shortcuts[pf] = expires
	}
	e.tickSecure(now)
}

// forwardReply passes on a resolution reply that is for another spoke.
func (e *nhrpEngine) forwardReply(p *nhrpPacket, raw []byte) {
	en := e.entries[p.SrcProto]
	if en == nil || en.Type == nhrpViaHub || p.HopCount <= 1 {
		return
	}
	e.stats["forwarded resolution reply"]++
	if err := e.env.send(nhrpNextHop(raw, p.HopCount-1), en.NBMA); err != nil {
		slog.Debug("nhrp: forward", "if", e.name, "err", err)
	}
}

// waitViews are the peers that wait for an SA, for the show commands.
func (e *nhrpEngine) waitViews(left func(time.Time) int, stamp func(time.Time) string) []nhrpEntryView {
	var out []nhrpEntryView
	for _, a := range slices.SortedFunc(maps.Keys(e.waits), func(x, y netip.Addr) int { return x.Compare(y) }) {
		w := e.waits[a]
		out = append(out, nhrpEntryView{Address: a.String() + "/32", NBMA: w.nbma.String(), Type: "resolving", IPsec: "down", Created: stamp(w.since), Expires: left(w.since.Add(nhrpSecureWait))})
	}
	return out
}

// ---------------------------------------------------------------- the running router

// nhrpIPsec is the nhrpSecurity of a tunnel: the router's IPsec engine, which may be
// started, stopped and reconfigured meanwhile.
type nhrpIPsec struct {
	engine func() *ikeEngine
	tunnel string
}

func (s nhrpIPsec) secured(nbma netip.Addr) bool {
	e := s.engine()
	return e != nil && e.Secured(s.tunnel, nbma)
}

func (s nhrpIPsec) outer(nbma netip.Addr) netip.Addr {
	if e := s.engine(); e != nil {
		return e.PeerOuter(s.tunnel, nbma)
	}
	return netip.Addr{}
}

func (s nhrpIPsec) setPeers(m map[netip.Addr]bool) {
	if e := s.engine(); e != nil {
		e.SetPeers(s.tunnel, m)
	}
}

func (s nhrpIPsec) transport() bool {
	e := s.engine()
	return e != nil && e.Transports(s.tunnel)
}

// nhrpWakes are the tunnels whose NHRP wants to know at once that an SA came or went.
var nhrpWakes sync.Map // tunnel -> chan struct{}

// nhrpWake is the IPsec engine's Changed: it only leaves a note.
func nhrpWake(tunnel string) {
	if c, ok := nhrpWakes.Load(tunnel); ok {
		select {
		case c.(chan struct{}) <- struct{}{}:
		default:
		}
	}
}

// protect connects a tunnel's NHRP to IPsec; wake says when to call tick early.
func (e *nhrpEngine) protect(ctx context.Context, r *Router) (wake chan struct{}) {
	wake = make(chan struct{}, 1)
	e.sec = nhrpIPsec{func() *ikeEngine {
		if x := r.st.ipsec.Load(); x != nil {
			return x.engine
		}
		return nil
	}, e.name}
	nhrpWakes.Store(e.name, wake)
	go func() {
		<-ctx.Done()
		nhrpWakes.CompareAndDelete(e.name, wake)
	}()
	return wake
}
