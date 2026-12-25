package main

// IKE for protected GRE tunnels (docs/ipsec.md): the traffic selectors are the two outer
// addresses and protocol 47, in transport or tunnel mode, and one configured tunnel may
// have many peers.
//
// A point-to-point tunnel is one ikeConn, as an IPsec tunnel is. A multipoint tunnel is a
// template (conf.Dynamic): it holds no SA itself, and every peer gets a connection made
// from it. Peers come from two sides: NHRP names those it wants to reach (SetPeers), and
// others connect to us. For the latter the connection is tentative until the peer has
// authenticated. The profile says which identities are accepted, the keyring which key
// each of them must know.

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"time"
)

const (
	ikeUnwantedTime  = time.Minute // SAs with a peer that NHRP does not know go after it
	ikeHalfOpenMulti = 256         // half-open SAs of a multipoint tunnel
)

// ikeRingKey is a keyring entry of a template: whom it is for, and the keys.
type ikeRingKey struct {
	Name          string
	Net           netip.Prefix // not valid: for an identity
	ID            ikeIDMatch
	Local, Remote secretBytes
}

// pickKey finds the key of a peer: an entry for exactly its address, then one for its
// identity, then the longest prefix. id is nil when the peer has not said who it is; then
// identity entries are the last resort, if the profile accepts their identity.
func pickKey(ring []ikeRingKey, remote netip.Addr, id *ikeID, match []ikeIDMatch) *ikeRingKey {
	var best *ikeRingKey
	for i := range ring {
		if k := &ring[i]; k.Net.IsValid() && k.Net.Contains(remote) && (best == nil || k.Net.Bits() > best.Net.Bits()) {
			best = k
		}
	}
	if best != nil && (best.Net.IsSingleIP() || id == nil) {
		return best
	}
	for i := range ring {
		if k := &ring[i]; !k.Net.IsValid() && (id != nil && k.ID.match(*id) || id == nil && slices.Contains(match, k.ID)) {
			return k
		}
	}
	return best
}

// chooseKey picks the pre-shared keys of an attempt with a template's peer.
func (sa *ikeSA) chooseKey(id *ikeID) error {
	c := &sa.conn.conf
	if c.Ring == nil {
		return nil
	}
	k := pickKey(c.Ring, sa.remote.Addr(), id, c.RemoteIDs)
	if k == nil {
		if id != nil {
			return fmt.Errorf("the keyring has no key for the peer %s at %s", id, sa.remote.Addr())
		}
		return fmt.Errorf("the keyring has no key for the peer at %s", sa.remote.Addr())
	}
	sa.psk = &[2]secretBytes{slices.Clone(k.Local), slices.Clone(k.Remote)}
	return nil
}

// pskOf are the keys that prove our identity and the peer's.
func (sa *ikeSA) pskOf() (local, remote secretBytes) {
	if sa.psk != nil {
		return sa.psk[0], sa.psk[1]
	}
	return sa.conn.conf.PSKLocal, sa.conn.conf.PSKRemote
}

func (sa *ikeSA) wipePSK() {
	if sa.psk != nil {
		clear(sa.psk[0])
		clear(sa.psk[1])
		sa.psk = nil
	}
}

// tunnels are the names of the interfaces a connection protects.
func (c *ikeConnConf) tunnels() []string { return append([]string{c.Name}, c.Also...) }

func (c *ikeConn) greHost() netip.Addr {
	if c.host.IsValid() {
		return c.host
	}
	return c.conf.Remote
}

// ---------------------------------------------------------------- templates and peers

// peerState says whether NHRP knows a peer, and whether it wants us to connect to it.
func (t *ikeConn) peerState(c *ikeConn) (known, initiate bool) {
	for _, m := range t.peers {
		for _, a := range []netip.Addr{c.host, c.conf.Remote} {
			if i, ok := m[a]; ok {
				known, initiate = true, initiate || i
			}
		}
	}
	return known, initiate
}

// initiates says whether it is ours to begin negotiations.
func (c *ikeConn) initiates() bool {
	if c.conf.Passive || c.conf.Dynamic {
		return false
	}
	if c.conf.CMap != "" { // when a packet wants it
		return c.tmpl == nil && c.cmap != nil && c.cmap.wanted(c, c.cmap.e.env.Now()) != nil
	}
	if c.tmpl == nil {
		return true
	}
	_, i := c.tmpl.peerState(c)
	return i && !c.tentative
}

// fromTemplate makes the connection of one peer.
func (e *ikeEngine) fromTemplate(t *ikeConn, remote netip.Addr, tentative bool, now time.Time) *ikeConn {
	c := &ikeConn{conf: t.conf, tmpl: t, tentative: tentative, local: t.local, checked: now, next: now, reqid: e.newReqid(), cmap: t.cmap}
	c.conf.Dynamic, c.conf.Remote = false, remote
	e.connSeq++
	e.conns[fmt.Sprintf("%s|%d", t.conf.Name, e.connSeq)] = c
	return c
}

// newReqid gives a connection the number that ties its policies to its SAs.
func (e *ikeEngine) newReqid() uint32 {
	for {
		e.reqSeq++
		id := ipsecIfIDBase | e.reqSeq&^ipsecIfIDMask
		used := id == ipsecIfIDBase || e.reqids[id] != nil
		for _, c := range e.conns {
			used = used || c.reqid == id || c.conf.IfID == id
		}
		if !used {
			return id
		}
	}
}

func (e *ikeEngine) template(tunnel string) *ikeConn {
	for _, c := range e.conns {
		if c.conf.Dynamic && slices.Contains(c.conf.tunnels(), tunnel) {
			return c
		}
	}
	return nil
}

// SetPeers tells a multipoint tunnel's peers, by the outer address of their GRE packets:
// true for those to connect to, false for those that connect to us. nil: the tunnel's
// NHRP has stopped.
func (e *ikeEngine) SetPeers(tunnel string, peers map[netip.Addr]bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	t := e.template(tunnel)
	if t == nil {
		return
	}
	if peers == nil {
		delete(t.peers, tunnel)
		return
	}
	if t.peers == nil {
		t.peers = map[string]map[netip.Addr]bool{}
	}
	t.peers[tunnel] = peers
	if t.conf.Passive || t.conf.Disabled || !t.local.IsValid() {
		return
	}
	now := e.env.Now()
	for a, initiate := range peers {
		if !initiate || a == t.local {
			continue
		}
		found := false
		for _, c := range e.conns {
			found = found || c.tmpl == t && !c.tentative && (c.conf.Remote == a || c.host == a)
		}
		if !found {
			e.fromTemplate(t, a, false, now)
		}
	}
}

// Secured says whether GRE packets of a tunnel to a peer are encrypted now.
func (e *ikeEngine) Secured(tunnel string, host netip.Addr) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	for _, c := range e.conns {
		if c.policies == nil || !c.policies.GRE || c.policies.Host != host || !slices.Contains(c.conf.tunnels(), tunnel) {
			continue
		}
		for _, sa := range c.sas {
			if slices.ContainsFunc(sa.children, func(ch *childSA) bool { return ch.hasOut && !ch.closing }) {
				return true
			}
		}
	}
	return false
}

// PeerOuter is the address that a peer's IKE and ESP come from.
func (e *ikeEngine) PeerOuter(tunnel string, host netip.Addr) netip.Addr {
	e.mu.Lock()
	defer e.mu.Unlock()
	for _, c := range e.conns {
		if c.policies != nil && c.policies.Host == host && slices.Contains(c.conf.tunnels(), tunnel) {
			return c.conf.Remote
		}
	}
	return netip.Addr{}
}

// Transports says whether a tunnel's GRE packets go by transport mode if the peer agrees.
func (e *ikeEngine) Transports(tunnel string) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	t := e.template(tunnel)
	return t != nil && t.conf.Transport
}

func (e *ikeEngine) changed(c *ikeConn) {
	if e.env.Changed != nil && c.conf.GRE {
		for _, n := range c.conf.tunnels() {
			e.env.Changed(n)
		}
	}
}

// tidy ends what a template's connection no longer is for; true: forget it.
func (e *ikeEngine) tidy(c *ikeConn, now time.Time) bool {
	known, initiate := c.tmpl.peerState(c)
	if known || c.tentative || len(c.tmpl.peers) == 0 {
		c.unwanted = time.Time{}
	} else if c.unwanted.IsZero() {
		c.unwanted = now
	} else if now.Sub(c.unwanted) > ikeUnwantedTime {
		for _, sa := range slices.Clone(c.sas) {
			sa.close("the peer is no longer used")
		}
	}
	if len(c.sas) > 0 || initiate && !c.tentative || slices.ContainsFunc(e.doomed, func(d doomedSA) bool { return d.conn == c }) {
		return false
	}
	if c.lastErr != "" && c.errAt.After(c.tmpl.errAt) {
		c.tmpl.lastErr, c.tmpl.errAt = fmt.Sprintf("%s: %s", c.conf.Remote, c.lastErr), c.errAt
	}
	e.dropPolicies(c)
	return true
}

func (e *ikeEngine) forget(c *ikeConn, why string) {
	e.dropConn(c, why)
	for name, o := range e.conns {
		if o == c {
			delete(e.conns, name)
		}
	}
}

// settle gives an authenticated peer its connection: the one there is with the same peer
// already, which NHRP or an earlier SA made, or the tentative one for good.
func (sa *ikeSA) settle() {
	c := sa.conn
	if c.tmpl == nil {
		return
	}
	if c.conf.Access != nil { // every client is a connection of its own
		c.tentative, c.peer = false, sa.peerID
		return
	}
	if c.tentative {
		for _, o := range sa.e.conns {
			if o == c || o.tmpl != c.tmpl || o.tentative || o.conf.Remote != c.conf.Remote || o.peer != (ikeID{}) && o.peer != sa.peerID {
				continue
			}
			c.sas = slices.DeleteFunc(c.sas, func(x *ikeSA) bool { return x == sa })
			sa.conn = o
			o.sas = append(o.sas, sa)
			o.peer, o.unwanted = sa.peerID, time.Time{} // the peer gets the full time to register
			return
		}
		c.tentative = false
	}
	c.peer = sa.peerID
}

// claimHost sees to it that GRE packets to one address belong to one peer.
func (e *ikeEngine) claimHost(sa *ikeSA, ch *childSA) error {
	c := sa.conn
	for _, o := range e.conns {
		if o == c || !o.conf.GRE || o.conf.Dynamic || o.tentative || o.local != c.local {
			continue
		}
		own := o.policies != nil && o.policies.Host == ch.host
		if ch.host != sa.remote.Addr() && !own {
			// an address behind a NAT, which the peer only claims
			own = o.conf.Remote == ch.host && o.peer != c.peer
		}
		if !own {
			continue
		}
		if c.tmpl == nil || o.tmpl == nil || ch.host != sa.remote.Addr() && o.peer != c.peer {
			return fmt.Errorf("%s belongs to the peer %s already", ch.host, o.peer)
		}
		if o.peer != c.peer {
			e.log(c).Warn("ipsec: another peer has this address now: with several behind one NAT, only tunnel mode works", "was", o.peer.String(), "is", c.peer.String())
		}
		e.forget(o, "another connection has the peer's address")
	}
	c.host = ch.host
	return nil
}

// grePolicies are the policies of the newest child SA.
func (c *ikeConn) grePolicies() ipsecPolicies {
	p := ipsecPolicies{Tunnel: c.conf.Name, GRE: true, Port: c.conf.Port, Reqid: c.reqid, Local: c.local, Remote: c.conf.Remote, Keys: c.conf.Keys}
	var best *childSA
	for _, sa := range c.sas {
		for _, ch := range sa.children {
			if best == nil || best.closing && !ch.closing || best.closing == ch.closing && !ch.created.Before(best.created) {
				best = ch
			}
		}
	}
	if best != nil {
		p.V4, p.V6, p.Host, p.Transport = best.v4, best.v6, best.host, best.transport
	}
	return p
}

// ---------------------------------------------------------------- traffic selectors

func greTS(a netip.Addr) ikeTS { return ikeTS{Proto: protoGRE, PortB: 65535, From: a, To: a} }

// protectTS is what one end of a protected tunnel sends: GRE, or with a port UDP, which
// for L2TP is 1701 at our end always, and at the peer's when we asked for the tunnel.
func protectTS(port uint16, a netip.Addr) ikeTS {
	if port == 0 {
		return greTS(a)
	}
	return ikeTS{Proto: protoUDP, PortA: port, PortB: port, From: a, To: a}
}

// fitTS says whether a selector holds a tunnel's packets for one end. The port of a
// peer that connects to us is its own choice (RFC 3193 section 4), so any will do.
func fitTS(port uint16, t ikeTS, own bool) bool {
	if port == 0 {
		return tsGRE(t)
	}
	return (t.Proto == 0 || t.Proto == protoUDP) && t.PortA <= t.PortB && (!own || t.PortA <= port && port <= t.PortB)
}

// narrowTS1 is a fitting selector cut down to one address and the tunnel's packets.
func narrowTS1(port uint16, t ikeTS, a netip.Addr, own bool) ikeTS {
	if port == 0 || own {
		return protectTS(port, a)
	}
	return ikeTS{Proto: protoUDP, PortA: t.PortA, PortB: t.PortB, From: a, To: a}
}

func greTSPayloads(tsi, tsr ikeTS, transport bool) []ikePayload {
	var ps []ikePayload
	if transport {
		ps = append(ps, ikeNotify{Type: ikeNTransport}.payload())
	}
	return append(ps, ikePayload{Type: ikePTSi, Body: encodeIKETS([]ikeTS{tsi})}, ikePayload{Type: ikePTSr, Body: encodeIKETS([]ikeTS{tsr})})
}

// tsGRE says whether a selector lets all GRE through.
func tsGRE(t ikeTS) bool {
	return (t.Proto == 0 || t.Proto == protoGRE) && t.PortA == 0 && t.PortB == 65535
}

// tsHost finds the selector that holds a tunnel's packets for an address, narrowed.
func tsHost(port uint16, list []ikeTS, a netip.Addr, own bool) (ikeTS, bool) {
	for _, t := range list {
		if fitTS(port, t, own) && t.From.Is4() == a.Is4() && t.From.Compare(a) <= 0 && a.Compare(t.To) <= 0 {
			return narrowTS1(port, t, a, own), true
		}
	}
	return ikeTS{}, false
}

// tsSingle is the first selector of one address, narrowed.
func tsSingle(port uint16, list []ikeTS, like netip.Addr, own bool) (ikeTS, bool) {
	for _, t := range list {
		if fitTS(port, t, own) && t.From == t.To && t.From.Is4() == like.Is4() {
			return narrowTS1(port, t, t.From, own), true
		}
	}
	return ikeTS{}, false
}

type greAgreed struct {
	transport bool
	host      netip.Addr
	tsi, tsr  ikeTS
}

// greRequest answers the peer's selectors. Narrower is what we make of wider ones: just
// GRE between the two addresses.
func (sa *ikeSA) greRequest(tsi, tsr []ikeTS, asked bool) (greAgreed, error) {
	c := &sa.conn.conf
	remote, local := sa.remote.Addr(), sa.local.Addr()
	g := greAgreed{transport: asked && c.Transport, host: remote}
	what := "GRE"
	if c.Port != 0 {
		what = "L2TP"
	}
	if c.NeedTransport && !g.transport {
		return g, errors.New("the peer asks for tunnel mode, and the transform set requires transport mode")
	}
	hi, okI := tsHost(c.Port, tsi, remote, false)
	hr, okR := tsHost(c.Port, tsr, local, true)
	if okI && okR {
		g.tsi, g.tsr = hi, hr
		return g, nil
	}
	if !sa.natLocal && !sa.natRemote {
		return g, fmt.Errorf("the peer's traffic selectors %v and %v do not hold %s from %s to %s", tsi, tsr, what, remote, local)
	}
	ti, ok1 := tsSingle(c.Port, tsi, remote, false)
	tr, ok2 := tsSingle(c.Port, tsr, local, true)
	if g.transport {
		// addresses as seen before a NAT: they mean the IKE SA's (RFC 7296 2.23.1), and
		// the peer wants to read its own in the answer
		if okI {
			ti, ok1 = hi, true
		}
		if okR {
			tr, ok2 = hr, true
		}
		if !ok1 || !ok2 {
			return g, fmt.Errorf("the peer's traffic selectors %v and %v are not %s between two addresses", tsi, tsr, what)
		}
		g.tsi, g.tsr = ti, tr
		return g, nil
	}
	a := ti.From
	switch {
	case !okR:
		return g, fmt.Errorf("the peer sends %s to %v, behind a NAT: that needs transport mode (\"mode transport\" in the transform set)", what, tsr)
	case !ok1 || !a.IsGlobalUnicast() || a == local:
		return g, fmt.Errorf("the peer's traffic selector %v is not %s from one address", tsi, what)
	case c.Port != 0:
		return g, errors.New("the peer is behind a NAT and asks for tunnel mode: L2TP needs transport mode then (\"mode transport\" in the transform set)")
	case sa.conn.tmpl == nil:
		return g, fmt.Errorf("the peer sends GRE from %s, behind a NAT: a point-to-point tunnel needs transport mode for that (\"mode transport\" in the transform set)", a)
	}
	for _, m := range sa.conn.tmpl.peers {
		if m[a] {
			return g, fmt.Errorf("the peer behind a NAT claims %s, which NHRP has for another", a)
		}
	}
	g.host, g.tsi, g.tsr = a, ti, hr
	return g, nil
}

// greAnswer checks what the peer made of ours.
func (x *childOffer) greAnswer(sa *ikeSA, tsi, tsr []ikeTS, transport bool) error {
	if sa.conn.conf.NeedTransport && !transport {
		return errors.New("the peer declined transport mode, which the transform set requires")
	}
	if len(tsi) == 1 && len(tsr) == 1 {
		if tsi[0] == protectTS(x.port, x.me) && tsr[0] == protectTS(x.port, x.peer) {
			return nil
		}
		if a, b := tsi[0], tsr[0]; transport && (sa.natLocal || sa.natRemote) && a == protectTS(x.port, a.From) && b == protectTS(x.port, b.From) {
			return nil // each end has its own view of a translated address
		}
	}
	what := "GRE"
	if x.port != 0 {
		what = "L2TP"
	}
	return fmt.Errorf("the peer narrowed the traffic selectors to %v and %v; %s between %s and %s was asked for", tsi, tsr, what, x.me, x.peer)
}
