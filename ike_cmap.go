package main

// IKE for crypto maps (docs/ipsec.md, "Crypto maps").
//
// A map on an interface is one cmapState. Each permit line's pair of networks is a flow,
// with its own ESP SAs, tied to the flow's policies by a reqid. The peers are ordinary
// connections of the engine; they begin when a packet needs an SA (Acquire), not before,
// and one IKE SA serves all flows of its peer. An entry with several peers uses one at a
// time: the next one when that does not answer, and whichever connects to us.
//
// The entries of a dynamic map only accept. Their peers' connections come from a template,
// as those of a multipoint GRE tunnel do, and each network a peer asks for becomes a flow
// of its own, inside what the entry's access list permits.

import (
	"errors"
	"fmt"
	"net/netip"
	"reflect"
	"slices"
	"time"
)

const (
	cmapWantTime     = 45 * time.Second // how long a packet keeps a flow wanted
	cmapWantTimeMany = 2 * time.Minute  // with several peers to try
	cmapInitTries    = 3                // of IKE_SA_INIT, before the next peer has its turn
	cmapMaxChildren  = 256              // of one peer
	cmapSyncEvery    = time.Second
	cmapMissRetry    = 30 * time.Second // at most, after an SA that the peer made too narrow
)

// cmapFlow is one pair of networks with SAs of its own.
type cmapFlow struct {
	m     *cmapState
	entry int // index into the map's entries
	box   cmapBox
	reqid uint32
	of    *cmapFlow // of a dynamic map's peer: the flow of the access list
	owner *ikeConn  // and the peer

	want   time.Time // until then a packet wants it
	packet cmapPkt   // the one that did
	asked  cmapPkt   // the one the last request was for
	next   time.Time // when to ask for an SA again
	fails  int
}

type cmapState struct {
	e       *ikeEngine
	conf    cmapConf
	flows   []*cmapFlow // as conf.Flows
	peers   []*cmapFlow // of the peers of dynamic entries
	current []int       // per entry: which of its connections is in use
	synced  time.Time
	table   cmapTable
}

func (f *cmapFlow) conf() *cmapEntryConf { return &f.m.conf.Entries[f.entry] }

func (m *cmapState) conn(entry int) *ikeConn {
	e := &m.conf.Entries[entry]
	if len(e.Conns) == 0 {
		return nil // incomplete
	}
	return m.e.conns[e.Conns[min(m.current[entry], len(e.Conns)-1)]]
}

// ---------------------------------------------------------------- configuration

// ConfigureMaps takes over the maps; Configure has had their connections before. A flow
// that did not change keeps its SAs.
func (e *ikeEngine) ConfigureMaps(list []cmapConf) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.configureMaps(list)
	e.syncMaps(e.env.Now(), true)
}

func (e *ikeEngine) configureMaps(list []cmapConf) {
	old := e.maps
	e.maps = nil
	for _, conf := range list {
		var was *cmapState
		if i := slices.IndexFunc(old, func(m *cmapState) bool { return m.conf.Name == conf.Name }); i >= 0 {
			was = old[i]
			old = slices.Delete(old, i, i+1)
		}
		e.maps = append(e.maps, e.newMap(conf, was))
	}
	for _, m := range old {
		for _, f := range append(m.flows, m.peers...) {
			e.dropFlow(f, "crypto map removed")
		}
	}
	for _, c := range e.conns {
		c.cmap = nil
		if i := slices.IndexFunc(e.maps, func(m *cmapState) bool { return m.conf.Name == c.conf.CMap }); i >= 0 {
			c.cmap = e.maps[i]
		}
	}
}

func (e *ikeEngine) newMap(conf cmapConf, was *cmapState) *cmapState {
	m := &cmapState{e: e, conf: conf, current: make([]int, len(conf.Entries))}
	if was == nil {
		was = &cmapState{e: e}
	}
	sameEntry := func(a, b cmapEntryConf) bool { return a.Seq == b.Seq && a.DynSeq == b.DynSeq }
	for i, x := range conf.Entries {
		for j, o := range was.conf.Entries {
			if sameEntry(x, o) && len(o.Conns) > 0 {
				m.current[i] = max(slices.Index(x.Conns, o.Conns[min(was.current[j], len(o.Conns)-1)]), 0)
			}
		}
	}
	settings := func(x cmapESP) cmapESP {
		x.Life, x.Bytes = 0, 0
		return x
	}
	left := slices.Clone(was.flows)
	for _, fc := range conf.Flows {
		x := conf.Entries[fc.Entry]
		i := slices.IndexFunc(left, func(f *cmapFlow) bool {
			o := *f.conf()
			return f.box == fc.Box && sameEntry(o, x) && reflect.DeepEqual(settings(o.ESP), settings(x.ESP))
		})
		if i < 0 {
			m.flows = append(m.flows, &cmapFlow{m: m, entry: fc.Entry, box: fc.Box})
			continue
		}
		m.flows = append(m.flows, left[i])
		left = slices.Delete(left, i, i+1)
	}
	for _, f := range left {
		e.dropFlow(f, "configuration changed")
	}
	for _, p := range was.peers {
		if i := slices.Index(m.flows, p.of); i >= 0 {
			m.peers = append(m.peers, p)
			p.entry = conf.Flows[i].Entry
		} else {
			e.dropFlow(p, "configuration changed")
		}
	}
	// from here on the flows belong to the new map
	for i, f := range m.flows {
		f.m, f.entry = m, conf.Flows[i].Entry
		if f.reqid == 0 {
			f.reqid = e.newReqid()
			e.reqids[f.reqid] = f
		}
	}
	for _, p := range m.peers {
		p.m = m
	}
	for _, f := range append(slices.Clone(m.flows), m.peers...) {
		if f.conf().Passive {
			f.want = time.Time{}
		}
		for _, ch := range e.flowChildren(f) {
			c := ch.sa.conn
			if c.tmpl == nil && !slices.Contains(f.conf().Conns, c.conf.Name) {
				ch.sa.closeChild(ch, "configuration changed") // no longer a peer of the entry
				continue
			}
			ch.schedule(ch.created)
		}
	}
	return m
}

// flowChildren are the child SAs of a flow, wherever they are.
func (e *ikeEngine) flowChildren(f *cmapFlow) (out []*childSA) {
	for _, c := range e.conns {
		for _, sa := range c.sas {
			for _, ch := range sa.children {
				if ch.flow == f {
					out = append(out, ch)
				}
			}
		}
	}
	return out
}

func (e *ikeEngine) dropFlow(f *cmapFlow, why string) {
	for _, ch := range e.flowChildren(f) {
		ch.replaces = nil
		ch.sa.closeChild(ch, why)
	}
	f.want = time.Time{}
	delete(e.reqids, f.reqid)
}

// ---------------------------------------------------------------- when to connect

// Acquire is the kernel's request for an SA: a packet has met a policy without one.
func (e *ikeEngine) Acquire(reqid uint32, k cmapPkt) {
	e.mu.Lock()
	defer e.mu.Unlock()
	f := e.reqids[reqid]
	if f == nil || f.owner != nil || f.conf().Passive || f.conf().dynamic() {
		return // a tunnel's, or the peer's to begin
	}
	now := e.env.Now()
	if f.want.Before(now) {
		e.env.Log.Debug("ipsec sa wanted", "map", f.m.conf.Name, "entry", f.conf().Seq, "from", k.Src.String(), "to", k.Dst.String(), "proto", k.Proto)
	}
	f.want, f.packet = now.Add(cmapWantTime), k
	if len(f.conf().Conns) > 1 {
		f.want = now.Add(cmapWantTimeMany)
	}
}

// wanted is the first flow that waits for an SA with this peer.
func (m *cmapState) wanted(c *ikeConn, now time.Time) *cmapFlow {
	for _, f := range m.flows {
		if f.want.After(now) && m.conn(f.entry) == c && !f.served() {
			return f
		}
	}
	return nil
}

// served says whether the packet that wanted the flow has its SA by now.
func (f *cmapFlow) served() bool {
	for _, ch := range f.m.e.flowChildren(f) {
		if ch.hasOut && !ch.closing && ch.box.has(f.packet) {
			f.want = time.Time{}
			return true
		}
	}
	return false
}

// tickFlows asks for the ESP SAs that packets want.
func (sa *ikeSA) tickFlows(now time.Time) {
	m := sa.conn.cmap
	for _, f := range m.flows {
		if !f.want.After(now) || now.Before(f.next) || m.conn(f.entry) != sa.conn || f.served() || len(sa.children) >= cmapMaxChildren {
			continue
		}
		t := &ikeTask{kind: taskNewChild, flow: f}
		if !sa.busyFlow(f) {
			f.failed(now)
			sa.addTask(t)
		}
	}
}

func (sa *ikeSA) busyFlow(f *cmapFlow) bool {
	is := func(t *ikeTask) bool { return t != nil && t.kind == taskNewChild && t.flow == f }
	return is(sa.doing) || slices.ContainsFunc(sa.tasks, is)
}

// failed puts off the next attempt; an SA that comes up forgets it.
func (f *cmapFlow) failed(now time.Time) {
	f.next = now.Add(f.m.e.jitter(min(5*time.Second<<min(f.fails, 6), 5*time.Minute)))
	f.fails++
}

// peerFailed gives the next peer of each entry its turn.
func (m *cmapState) peerFailed(c *ikeConn) {
	moved := false
	for i := range m.conf.Entries {
		if n := len(m.conf.Entries[i].Conns); n > 1 && m.conn(i) == c {
			m.current[i] = (m.current[i] + 1) % n
			moved = true
			if o := m.conn(i); o != nil {
				o.next = m.e.env.Now()
				m.e.env.Log.Info("ipsec: next peer of the crypto map", "map", m.conf.Name, "entry", m.conf.Entries[i].Seq, "was", c.conf.Remote.String(), "is", o.conf.Remote.String())
			}
		}
	}
	if moved {
		m.sync()
	}
}

// alternatives says whether another peer could serve what this one does.
func (m *cmapState) alternatives(c *ikeConn) bool {
	return slices.ContainsFunc(m.conf.Entries, func(e cmapEntryConf) bool {
		return len(e.Conns) > 1 && slices.Contains(e.Conns, c.conf.Name)
	})
}

// tick returns idle entries to their first peer.
func (m *cmapState) tick(now time.Time) {
	for i, cur := range m.current {
		if cur == 0 {
			continue
		}
		busy := slices.ContainsFunc(m.flows, func(f *cmapFlow) bool {
			return f.entry == i && (f.want.After(now) || len(m.e.flowChildren(f)) > 0)
		})
		if !busy {
			m.current[i] = 0
		}
	}
}

// ---------------------------------------------------------------- negotiating

// offerFlow makes an offer of ours ask for a flow; old is the SA to replace.
func (x *childOffer) offerFlow(sa *ikeSA, f *cmapFlow, old *childSA) {
	x.flow, x.box = f, f.box
	x.v4, x.v6 = !f.box.v6(), f.box.v6()
	if old == nil {
		f.asked = f.packet
	}
	if old != nil {
		x.box = old.box
	} else if f.box.has(f.packet) {
		// first the packet's addresses, which tell a peer that narrows where to (RFC 7296 2.9)
		h := f.box
		h.Local, h.Remote = netip.PrefixFrom(f.packet.Src, f.packet.Src.BitLen()), netip.PrefixFrom(f.packet.Dst, f.packet.Dst.BitLen())
		if h != f.box {
			l, r := h.ts()
			x.tsi, x.tsr = append(x.tsi, l), append(x.tsr, r)
		}
	}
	l, r := x.box.ts()
	x.tsi, x.tsr = append(x.tsi, l), append(x.tsr, r)
	x.transport = f.conf().ESP.Transport && sa.hostToHost(x.box)
}

// hostToHost says whether transport mode can carry a box: only the two ends themselves,
// at the addresses the peer sees.
func (sa *ikeSA) hostToHost(b cmapBox) bool {
	return !sa.natLocal && !sa.natRemote && b.Local.IsSingleIP() && b.Local.Addr() == sa.local.Addr() &&
		b.Remote.IsSingleIP() && b.Remote.Addr() == sa.remote.Addr()
}

func (f *cmapFlow) checkMode(transport bool) error {
	if f.conf().ESP.NeedTransport && !transport {
		return errors.New("the transform set requires transport mode, which needs two hosts as the traffic, without NAT, and a peer that agrees")
	}
	return nil
}

// flowAnswer checks the peer's answer to offerFlow.
func (x *childOffer) flowAnswer(tsi, tsr []ikeTS, transport bool) (cmapBox, error) {
	b, err := cmapAnswer(x.box, tsi, tsr)
	if err == nil {
		err = x.flow.checkMode(transport)
	}
	return b, err
}

// flowFor finds the flow for the peer's request: its first selectors, which may be those of
// a packet, choose the flow, and the SA gets as much of it as all of them hold.
func (sa *ikeSA) flowFor(remote, local []ikeTS, old *childSA) (*cmapFlow, cmapBox, error) {
	c := sa.conn
	m := c.cmap
	if m == nil {
		return nil, cmapBox{}, errors.New("the crypto map is gone")
	}
	var may []*cmapFlow
	if old != nil {
		may = []*cmapFlow{old.flow}
	} else {
		for _, f := range m.flows {
			if e := f.conf(); c.tmpl != nil && e.dynamic() && len(e.Conns) > 0 || c.tmpl == nil && slices.Contains(e.Conns, c.conf.Name) {
				may = append(may, f)
			}
		}
	}
	for _, l0 := range local {
		for _, r0 := range remote {
			for _, f := range may {
				if _, ok := f.box.narrow(l0, r0); !ok {
					continue
				}
				var best cmapBox
				for _, l := range local {
					for _, r := range remote {
						if b, ok := f.box.narrow(l, r); ok && (!best.valid() || b.size() < best.size()) {
							best = b
						}
					}
				}
				if f.conf().dynamic() && old == nil {
					return m.peerFlow(sa, f, best)
				}
				return f, best, nil
			}
		}
	}
	return nil, cmapBox{}, fmt.Errorf("no access list of the crypto map permits any of the traffic %v to %v that the peer asks for", local, remote)
}

// peerFlow is the flow of a dynamic map's peer. Two peers cannot have the same network;
// one that comes back from another address takes its own over.
func (m *cmapState) peerFlow(sa *ikeSA, of *cmapFlow, b cmapBox) (*cmapFlow, cmapBox, error) {
	c := sa.conn
	for _, p := range slices.Clone(m.peers) {
		if p.owner == c && p.of == of && p.box.holds(b) {
			return p, b, nil
		}
		if _, ok := p.box.meet(b); !ok || p.owner == c {
			continue
		}
		if p.owner.peer != c.peer {
			return nil, b, fmt.Errorf("%s asks for %s, and the peer %s at %s has %s", c.peer, b, p.owner.peer, p.owner.conf.Remote, p.box)
		}
		m.e.log(c).Info("ipsec: the peer has a new address", "was", p.owner.conf.Remote.String(), "traffic", p.box.String())
		for _, ch := range m.e.flowChildren(p) {
			ch.sa.closeChild(ch, "the peer connected from another address")
		}
		m.forget(p)
	}
	f := &cmapFlow{m: m, entry: of.entry, box: b, of: of, owner: c, reqid: m.e.newReqid()}
	return f, b, nil
}

func (m *cmapState) forget(p *cmapFlow) {
	m.peers = slices.DeleteFunc(m.peers, func(x *cmapFlow) bool { return x == p })
	delete(m.e.reqids, p.reqid)
}

// flowUp takes over what a new child SA says: the entry's peer is the one it came from.
func (sa *ikeSA) flowUp(ch *childSA) {
	f := ch.flow
	if !f.asked.Src.IsValid() || ch.box.has(f.asked) {
		f.fails, f.next = 0, time.Time{}
	} else if t := sa.e.env.Now().Add(sa.e.jitter(cmapMissRetry)); f.next.After(t) {
		// The peer agreed to less than the list has, and the packet that needed an SA is still
		// without one. Asking again at once would give the same SA again, without end; but
		// another packet, for which the peer would agree, must not wait for long either.
		f.next = t
	}
	if f.owner != nil {
		if !slices.Contains(f.m.peers, f) {
			f.m.peers = append(f.m.peers, f)
			f.m.e.reqids[f.reqid] = f
		}
		return
	}
	i := slices.Index(f.conf().Conns, sa.conn.conf.Name)
	if i < 0 || i == f.m.current[f.entry] {
		return
	}
	f.m.current[f.entry] = i
	for _, o := range f.m.flows {
		if o.entry != f.entry {
			continue
		}
		for _, x := range f.m.e.flowChildren(o) {
			if x.sa.conn != sa.conn {
				x.sa.closeChild(x, "another peer of the entry has taken over")
			}
		}
	}
}

// covers says whether traffic of an older SA has a place in ch.
func (ch *childSA) covers(o *childSA) bool {
	if ch.flow != nil {
		return ch.flow == o.flow && ch.box.holds(o.box)
	}
	return (ch.v4 || !o.v4) && (ch.v6 || !o.v6)
}

// childLife are the limits of a child SA.
func (ch *childSA) childLife() (time.Duration, uint64) {
	if ch.flow != nil {
		x := ch.flow.conf().ESP
		return x.Life, x.Bytes
	}
	l := ch.sa.conn.conf.Life
	return l.Child, l.ChildBytes
}

// idle says whether an SA has carried nothing for the entry's idle time.
func (ch *childSA) idle(now time.Time) bool {
	if ch.flow == nil {
		return false
	}
	if n := ch.in.Packets + ch.out.Packets; n != ch.lastPackets || ch.active.IsZero() {
		ch.lastPackets, ch.active = n, now
	}
	max := ch.flow.conf().Idle
	return max > 0 && now.Sub(ch.active) > max
}

// ---------------------------------------------------------------- policies

// tableOf builds the policies of a map as things are now.
func (m *cmapState) tableOf() cmapTable {
	t := cmapTable{Name: m.conf.Name, Ifaces: m.conf.Ifaces, V6: m.conf.V6}
	if t.V6 {
		t.Policies = cmapNDPolicies()
	}
	live := map[*cmapFlow][]*childSA{}
	for _, c := range m.e.conns {
		if c.cmap != m {
			continue
		}
		for _, sa := range c.sas {
			for _, ch := range sa.children {
				live[ch.flow] = append(live[ch.flow], ch)
			}
		}
	}
	protect := func(f *cmapFlow, c *ikeConn, b cmapBox, prio uint32) {
		p := cmapPolicy{Box: b, Action: cmapBlock, Prio: prio}
		if c != nil && c.local.IsValid() {
			p.Action, p.Local, p.Remote, p.Reqid = cmapProtect, c.local, c.conf.Remote, f.reqid
			p.Transport = slices.ContainsFunc(live[f], func(ch *childSA) bool { return ch.transport })
			if len(live[f]) == 0 && c.tmpl == nil {
				x := f.conf().ESP
				p.Transport = x.Transport && b.Local == netip.PrefixFrom(c.local, c.local.BitLen()) && b.Remote == netip.PrefixFrom(c.conf.Remote, c.conf.Remote.BitLen())
			}
		}
		t.Policies = append(t.Policies, p)
	}
	for i, x := range m.conf.Items {
		switch {
		case x.Flow < 0:
			t.Policies = append(t.Policies, cmapPolicy{Box: x.Box, Action: cmapBypass, Prio: cmapItemPrio(i, nil)})
		case !m.conf.Entries[m.conf.Flows[x.Flow].Entry].dynamic():
			f := m.flows[x.Flow]
			protect(f, m.conn(f.entry), x.Box, cmapItemPrio(i, nil))
		default:
			for _, p := range m.peers {
				if b, ok := p.box.meet(x.Box); ok && p.of == m.flows[x.Flow] {
					protect(p, p.owner, b, cmapItemPrio(i, &b))
				}
			}
			t.Policies = append(t.Policies, cmapPolicy{Box: x.Box, Action: cmapBlock, Prio: cmapItemPrio(i, nil)})
		}
	}
	return t
}

func (m *cmapState) sync() { m.e.syncMaps(m.e.env.Now(), true) }

// syncMaps has the kernel's policies follow. Once a second it repeats what it wants: an
// interface may have been made anew.
func (e *ikeEngine) syncMaps(now time.Time, always bool) {
	if len(e.maps) == 0 && !e.mapped || !always && now.Sub(e.mapsAt) < cmapSyncEvery {
		return
	}
	e.mapsAt = now
	var list []cmapTable
	for _, m := range e.maps {
		for _, p := range slices.Clone(m.peers) {
			if len(e.flowChildren(p)) == 0 {
				m.forget(p)
			}
		}
		m.table = m.tableOf()
		list = append(list, m.table)
	}
	err := e.env.Kernel.SetCryptoMaps(list)
	if e.mapped = len(list) > 0; err != nil {
		if e.mapErr != err.Error() {
			e.env.Log.Error("ipsec policies of the crypto maps not installed: their traffic is dropped", "err", err)
		}
		e.mapErr = err.Error()
		return
	}
	e.mapErr = ""
}

// ---------------------------------------------------------------- routes

// cmapVia is a network behind a peer, for "reverse-route".
type cmapVia struct {
	VRF    string
	Prefix netip.Prefix
	Via    netip.Addr
	Route  cmapRoute
}

// MapRoutes are the routes that "reverse-route" wants now.
func (e *ikeEngine) MapRoutes() (out []cmapVia) {
	e.mu.Lock()
	defer e.mu.Unlock()
	add := func(m *cmapState, x *cmapEntryConf, p netip.Prefix, peer netip.Addr) {
		v := cmapVia{VRF: m.conf.VRF, Prefix: p, Via: x.Route.Gateway, Route: x.Route}
		if !v.Via.IsValid() {
			v.Via = peer
		}
		if p.Bits() > 0 && !slices.Contains(out, v) && !(p.Contains(v.Via) && p.IsSingleIP()) {
			out = append(out, v)
		}
	}
	for _, m := range e.maps {
		for _, f := range append(slices.Clone(m.flows), m.peers...) {
			x := f.conf()
			if !x.Route.On {
				continue
			}
			if x.Route.Static && f.owner == nil {
				if c := m.conn(f.entry); c != nil {
					add(m, x, f.box.Remote, c.conf.Remote)
				}
				continue
			}
			for _, ch := range e.flowChildren(f) {
				if ch.hasOut && !ch.closing {
					add(m, x, ch.box.Remote, ch.sa.conn.conf.Remote)
				}
			}
		}
	}
	return out
}
