package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/netip"
	"slices"
	"strings"
	"time"
)

// MSDP (RFC 3618): RPs tell each other which sources are active, so that every domain, or
// every member of an anycast RP set, keeps its own RP. It is a part of the IPv4 PIM instance
// and runs in its goroutine: sessions only read and write messages. A source announced by a
// peer is joined over its shortest-path tree when this router is the group's RP and has
// receivers on the shared tree (msdpTrees, called while the trees are derived).

// timers of RFC 3618 section 5; variables for the tests
var (
	msdpAdvertise = 60 * time.Second // SA-Advertisement-Timer
	msdpSAState   = 150 * time.Second
	msdpKeep      = 60 * time.Second
	msdpHold      = 75 * time.Second
	msdpRetry     = 30 * time.Second
	msdpRegLife   = 185 * time.Second // how long a Register keeps a source active (RP_Keepalive_Period)
)

const msdpMaxSA = 20000

// MSDPConfig is "ip msdp ...".
type MSDPConfig struct {
	Peers []MSDPPeer `json:"peers,omitempty"`
	// Originator is the interface whose address is the RP address in our SA messages.
	Originator string `json:"originator_id,omitempty"`
	// Retry is the time between connection attempts in seconds (30).
	Retry int `json:"connect_retry,omitempty"`
}

type MSDPPeer struct {
	Address string `json:"address"`
	// Source is an interface or address to connect from.
	Source      string `json:"connect_source,omitempty"`
	RemoteAS    uint32 `json:"remote_as,omitempty"`
	Description string `json:"description,omitempty"`
	Password    string `json:"password,omitempty"`
	MeshGroup   string `json:"mesh_group,omitempty"`
	FilterIn    string `json:"sa_filter_in,omitempty"`
	FilterOut   string `json:"sa_filter_out,omitempty"`
	SALimit     int    `json:"sa_limit,omitempty"`
	Keepalive   int    `json:"keepalive,omitempty"`
	Hold        int    `json:"hold_time,omitempty"`
	Default     bool   `json:"default_peer,omitempty"`
	Shutdown    bool   `json:"shutdown,omitempty"`
	// Undeclared: there are settings for the address but no "ip msdp peer" line; it is no peer.
	Undeclared bool `json:"undeclared,omitempty"`

	in, out *mcastList // the lists behind the filters (resolveFilters)
}

func (c *PIMConfig) validateMSDP(v6 bool) error {
	m := c.MSDP
	if m == nil {
		return nil
	}
	if v6 {
		return errors.New("msdp exists for IPv4 only")
	}
	seen := map[netip.Addr]bool{}
	for _, x := range m.Peers {
		a, err := netip.ParseAddr(x.Address)
		if err != nil || !a.Is4() || a.IsMulticast() || a.IsUnspecified() {
			return fmt.Errorf("msdp peer %q is not an IPv4 address", x.Address)
		}
		if seen[a] {
			return fmt.Errorf("msdp peer %s listed twice", a)
		}
		seen[a] = true
		if (x.Keepalive != 0 || x.Hold != 0) && (x.Keepalive < 1 || x.Hold <= x.Keepalive) {
			return fmt.Errorf("msdp peer %s: the hold time must be longer than the keepalive interval", a)
		}
		if x.SALimit < 0 || m.Retry < 0 {
			return fmt.Errorf("msdp peer %s: bad number", a)
		}
	}
	return nil
}

// active lists the peers that are configured to run.
func (m *MSDPConfig) active() (out []MSDPPeer) {
	if m != nil {
		for _, x := range m.Peers {
			if !x.Undeclared && !x.Shutdown {
				out = append(out, x)
			}
		}
	}
	return out
}

// ---------------------------------------------------------------- state

// msdpNet is how sessions reach the network; the tests connect routers in memory.
type msdpNet interface {
	Listen() (net.Listener, error)
	// SetKey installs a peer's TCP MD5 key on the listener; an empty one removes it.
	SetKey(ln net.Listener, peer netip.Addr, password string) error
	Dial(ctx context.Context, local, remote netip.Addr, password string) (net.Conn, error)
	// Local is the address a session to remote comes from.
	Local(remote netip.Addr, source string) (netip.Addr, error)
	// Accepts: an accepted connection belongs to this routing table and has the password.
	Accepts(c net.Conn, password string) bool
}

type msdpState struct {
	net    msdpNet
	peers  map[netip.Addr]*msdpPeer
	cache  map[msdpKey]*msdpEntry
	local  map[sgKey]time.Time // the sources we announce, and since when
	ev     chan msdpEvent
	ln     net.Listener
	nextLn time.Time
	next   time.Time // the periodic announcement
	full   time.Time
	change bool // the configuration changed
	bgp    func(rp netip.Addr) msdpBGPPath
}

type msdpKey struct {
	sgKey
	RP netip.Addr
}

type msdpEntry struct {
	from       netip.Addr
	since, exp time.Time
}

type msdpPeer struct {
	cfg    MSDPPeer
	addr   netip.Addr
	local  netip.Addr
	state  string // Connect, Listen, Up
	gen    int    // of the connection; events of an older one are ignored
	conn   net.Conn
	out    chan []byte
	since  time.Time
	keep   time.Time // next keepalive
	hold   time.Time
	retry  time.Time
	busy   bool // a connection attempt is running
	keyed  bool // the listener has the peer's key
	count  int  // cached sources from this peer
	resets int
	rx, tx uint64 // SA messages
	bad    uint64 // sources refused: RPF, filter or limit
	err    string
	noted  time.Time
}

type msdpEvent struct {
	peer  *msdpPeer
	gen   int
	conn  net.Conn // a connection we made or accepted
	from  netip.Addr
	typ   byte
	value []byte
	err   error
}

// msdpBGPPath is what BGP knows about the way to an RP.
type msdpBGPPath struct {
	Neighbor, NextHop netip.Addr
	AS                uint32
}

func newMSDPState() msdpState {
	return msdpState{peers: map[netip.Addr]*msdpPeer{}, cache: map[msdpKey]*msdpEntry{}, local: map[sgKey]time.Time{},
		ev: make(chan msdpEvent, 256), change: true}
}

func (x *msdpPeer) times() (keep, hold time.Duration) {
	if x.cfg.Hold > 0 {
		return time.Duration(x.cfg.Keepalive) * time.Second, time.Duration(x.cfg.Hold) * time.Second
	}
	return msdpKeep, msdpHold
}

func (p *PIM) msdpRetryEvery() time.Duration {
	if p.cfg.MSDP != nil && p.cfg.MSDP.Retry > 0 {
		return time.Duration(p.cfg.MSDP.Retry) * time.Second
	}
	return msdpRetry
}

// ---------------------------------------------------------------- sessions

// msdpFollow takes over the configured peers. A session whose own settings did not change
// stays up.
func (p *PIM) msdpFollow(now time.Time) {
	m := &p.msdp
	m.change = false
	want := map[netip.Addr]MSDPPeer{}
	for _, c := range p.cfg.MSDP.active() {
		want[netip.MustParseAddr(c.Address)] = c
	}
	for a, x := range m.peers {
		c, ok := want[a]
		if ok && c.Source == x.cfg.Source && c.Password == x.cfg.Password {
			refilter := !c.in.equal(x.cfg.in) || !c.out.equal(x.cfg.out) || c.MeshGroup != x.cfg.MeshGroup
			x.cfg = c
			if refilter && x.conn != nil {
				p.msdpRecheck(x)
				p.msdpSendAll(x)
			}
			continue
		}
		p.msdpDown(x, "configuration changed", now)
		if m.ln != nil && x.keyed {
			_ = m.net.SetKey(m.ln, a, "")
		}
		if !ok {
			for k, e := range m.cache {
				if e.from == a {
					delete(m.cache, k)
				}
			}
		}
		delete(m.peers, a)
	}
	for a, c := range want {
		if m.peers[a] == nil {
			m.peers[a] = &msdpPeer{cfg: c, addr: a, state: "Down", since: now}
		}
	}
	if len(m.peers) == 0 {
		if m.ln != nil {
			m.ln.Close()
			m.ln = nil
		}
		clear(m.local)
	}
	p.dirty = true
}

// msdpRecheck drops what the inbound filter no longer allows from a peer.
func (p *PIM) msdpRecheck(x *msdpPeer) {
	for k, e := range p.msdp.cache {
		if e.from == x.addr && !x.cfg.in.permits(k.S, k.G) {
			delete(p.msdp.cache, k)
			x.count--
		}
	}
}

func (p *PIM) msdpListen(now time.Time) {
	m := &p.msdp
	if m.ln != nil || now.Before(m.nextLn) {
		return
	}
	m.nextLn = now.Add(p.msdpRetryEvery())
	ln, err := m.net.Listen()
	if err != nil {
		p.log.Warn("msdp: cannot listen", "err", err)
		return
	}
	m.ln = ln
	for _, x := range m.peers {
		x.keyed, x.retry = false, now
	}
	ctx, ev := p.ctx, m.ev
	go func() {
		for {
			c, err := ln.Accept()
			if errors.Is(err, net.ErrClosed) || ctx.Err() != nil {
				return
			}
			if err != nil {
				time.Sleep(100 * time.Millisecond) // out of file descriptors
				continue
			}
			ap, _ := netip.ParseAddrPort(c.RemoteAddr().String())
			msdpPost(ctx, ev, msdpEvent{conn: c, from: ap.Addr().Unmap()})
		}
	}()
}

// msdpPost hands an event to the instance; a connection in it is closed when that has stopped.
func msdpPost(ctx context.Context, ch chan<- msdpEvent, e msdpEvent) {
	select {
	case ch <- e:
	case <-ctx.Done():
		if e.conn != nil {
			e.conn.Close()
		}
	}
}

func (p *PIM) msdpTimers(now time.Time) {
	m := &p.msdp
	if m.net == nil {
		return
	}
	if m.change {
		p.msdpFollow(now)
	}
	if len(m.peers) == 0 && len(m.cache) == 0 {
		return
	}
	if len(m.peers) > 0 {
		p.msdpListen(now)
	}
	for _, x := range m.peers {
		keep, _ := x.times()
		switch {
		case x.conn != nil && now.After(x.hold):
			p.msdpDown(x, "hold time expired", now)
		case x.conn != nil && !now.Before(x.keep):
			x.keep = now.Add(keep)
			p.msdpSend(x, encodeMSDP(msdpKeepalive, nil))
		case x.conn == nil && !x.busy && !now.Before(x.retry):
			p.msdpConnect(x, now)
		}
	}
	for k, e := range m.cache {
		if now.After(e.exp) {
			if x := m.peers[e.from]; x != nil {
				x.count--
			}
			delete(m.cache, k)
		}
	}
	p.msdpAnnounce(now)
}

// msdpConnect starts a session: the router with the lower address connects, the other one
// waits (RFC 3618 section 11).
func (p *PIM) msdpConnect(x *msdpPeer, now time.Time) {
	m := &p.msdp
	x.retry = now.Add(p.msdpRetryEvery())
	local, err := m.net.Local(x.addr, x.cfg.Source)
	if err == nil && !local.IsValid() {
		err = errors.New("no address to connect from")
	}
	if err != nil {
		x.state, x.err = "Down", err.Error()
		return
	}
	if local == x.addr {
		x.state, x.err = "Down", "the peer's address is our own"
		return
	}
	x.local = local
	if m.ln != nil && !x.keyed {
		if err := m.net.SetKey(m.ln, x.addr, x.cfg.Password); err != nil && x.cfg.Password != "" {
			x.state, x.err = "Down", "password: "+err.Error()
			return
		}
		x.keyed = true
	}
	if x.addr.Less(local) {
		x.state = "Listen"
		return
	}
	x.state, x.busy = "Connect", true
	x.gen++
	ctx, gen, peer, pw, ev := p.ctx, x.gen, x.addr, x.cfg.Password, m.ev
	go func() {
		c, err := m.net.Dial(ctx, local, peer, pw)
		msdpPost(ctx, ev, msdpEvent{peer: x, gen: gen, conn: c, err: err})
	}()
}

func (p *PIM) msdpHandle(e msdpEvent) {
	m, now := &p.msdp, time.Now()
	x := e.peer
	if x == nil { // accepted
		x = m.peers[e.from]
		// one in state Up is replaced: the peer would not connect if it still had the old one
		if x == nil || !x.keyed || x.busy || x.state != "Listen" && x.state != "Up" ||
			!m.net.Accepts(e.conn, x.cfg.Password) {
			e.conn.Close()
			return
		}
		if x.conn != nil {
			p.msdpDown(x, "the peer connected again", now)
		}
		p.msdpUp(x, e.conn, now)
		return
	}
	if m.peers[x.addr] != x || e.gen != x.gen {
		if e.conn != nil {
			e.conn.Close()
		}
		return
	}
	switch {
	case e.conn != nil:
		x.busy = false
		p.msdpUp(x, e.conn, now)
	case e.err != nil && x.conn == nil: // the attempt failed
		x.busy, x.err = false, e.err.Error()
	case e.err != nil:
		p.msdpDown(x, e.err.Error(), now)
	default:
		_, hold := x.times()
		x.hold = now.Add(hold)
		if e.typ == msdpSA {
			x.rx++
			rp, list, err := parseMSDPSA(e.value)
			if err != nil {
				p.msdpDown(x, err.Error(), now)
				return
			}
			p.msdpReceive(x, rp, list, now)
		}
	}
}

func (p *PIM) msdpUp(x *msdpPeer, c net.Conn, now time.Time) {
	keep, hold := x.times()
	x.gen++
	x.conn, x.out, x.state, x.since, x.err = c, make(chan []byte, 1024), "Up", now, ""
	x.keep, x.hold = now.Add(keep), now.Add(hold)
	p.log.Info("msdp peer up", "peer", x.addr)
	ctx, ev, gen, out := p.ctx, p.msdp.ev, x.gen, x.out
	go func() {
		r := bufio.NewReader(c)
		for {
			typ, value, err := readMSDP(r)
			msdpPost(ctx, ev, msdpEvent{peer: x, gen: gen, typ: typ, value: value, err: err})
			if err != nil {
				return
			}
		}
	}()
	go func() {
		defer c.Close() // wakes the reader, which reports the end
		for b := range out {
			_ = c.SetWriteDeadline(time.Now().Add(30 * time.Second))
			if _, err := c.Write(b); err != nil {
				return
			}
		}
	}()
	p.msdpSend(x, encodeMSDP(msdpKeepalive, nil))
	p.msdpSendAll(x)
}

func (p *PIM) msdpDown(x *msdpPeer, why string, now time.Time) {
	x.gen++
	x.busy = false
	if x.conn == nil {
		return
	}
	p.log.Warn("msdp peer down", "peer", x.addr, "reason", why)
	close(x.out)
	x.conn.Close()
	// its sources stay until they run out: a session that returns soon disturbs nobody
	x.conn, x.out, x.state, x.since, x.err = nil, nil, "Down", now, why
	x.resets++
	x.retry = now.Add(min(p.msdpRetryEvery(), 5*time.Second))
	if x.addr.Less(x.local) {
		x.retry, x.state = now, "Listen"
	}
}

func (p *PIM) msdpSend(x *msdpPeer, b []byte) {
	if x.conn == nil {
		return
	}
	select {
	case x.out <- b:
	default:
		p.msdpDown(x, "the peer does not read", time.Now())
	}
}

func (p *PIM) msdpStop() {
	for _, x := range p.msdp.peers {
		p.msdpDown(x, "stopped", time.Now())
	}
	if p.msdp.ln != nil {
		p.msdp.ln.Close()
		p.msdp.ln = nil
	}
}

// ---------------------------------------------------------------- source active messages

// msdpGroupOK: groups that stay inside a router's own domain are not announced.
func (p *PIM) msdpGroupOK(k sgKey) bool {
	return groupOK(k.G) && !p.isSSM(k.G) && !p.isBidir(k.G) && k.G != autoRPAnnounce && k.G != autoRPDiscovery && k.S.IsValid() && !k.S.IsUnspecified() &&
		!k.S.IsMulticast() && !k.S.IsLoopback() && !k.S.IsLinkLocalUnicast()
}

// msdpOriginates: the source is active and registered here, or attached here.
func (p *PIM) msdpOriginates(sg *pimSG, now time.Time) (netip.Addr, bool) {
	if sg.dense || sg.bidir || sg.refused || !p.msdpGroupOK(sgKey{sg.s, sg.g}) {
		return netip.Addr{}, false
	}
	rp, ok := p.rpFor(sg.g)
	if !ok || !p.isLocal(rp) {
		return netip.Addr{}, false
	}
	attached := sg.local && sg.data && sg.keep.After(now) && sg.rpf.ifc != nil && sg.rpf.ifc.isDR()
	return rp, attached || now.Before(sg.regSeen.Add(msdpRegLife))
}

// msdpAnnounce sends new sources of this RP at once and all of them every minute.
func (p *PIM) msdpAnnounce(now time.Time) {
	m := &p.msdp
	if len(m.peers) == 0 {
		return
	}
	all := !now.Before(m.next)
	if all {
		m.next = now.Add(msdpAdvertise)
	}
	send, active := map[netip.Addr][]sgKey{}, map[sgKey]bool{}
	for k, sg := range p.sgs {
		rp, ok := p.msdpOriginates(sg, now)
		if !ok {
			continue
		}
		active[k] = true
		_, known := m.local[k]
		if !known {
			m.local[k] = now
		}
		if all || !known {
			send[rp] = append(send[rp], k)
		}
	}
	maps.DeleteFunc(m.local, func(k sgKey, _ time.Time) bool { return !active[k] })
	for rp, list := range send {
		for _, x := range m.peers {
			p.msdpTell(x, p.originatorID(rp), list)
		}
	}
}

// msdpAddr is the IPv4 address of an interface given as connect-source or originator-id
// (or an address): the first one that is not 127.0.0.1.
func msdpAddr(spec string) (netip.Addr, error) {
	if a, err := netip.ParseAddr(spec); err == nil {
		return a, nil
	}
	addrs, err := interfaceAddrs(spec)
	if err != nil {
		return netip.Addr{}, err
	}
	for _, a := range addrs {
		if a.Is4() && !a.IsLoopback() {
			return a, nil
		}
	}
	return netip.Addr{}, fmt.Errorf("%s has no IPv4 address", spec)
}

func (p *PIM) originatorID(rp netip.Addr) netip.Addr {
	if c := p.cfg.MSDP; c != nil && c.Originator != "" {
		if a, err := msdpAddr(c.Originator); err == nil {
			return a
		}
	}
	return rp
}

// msdpTell sends sources of one RP to a peer, without those its filter refuses.
func (p *PIM) msdpTell(x *msdpPeer, rp netip.Addr, list []sgKey) {
	if x.conn == nil {
		return
	}
	var ok []sgKey
	for _, k := range list {
		if x.cfg.out.permits(k.S, k.G) {
			ok = append(ok, k)
		}
	}
	for part := range slices.Chunk(ok, msdpSAMax) {
		x.tx++
		p.msdpSend(x, encodeMSDPSA(rp, part))
	}
}

// msdpSendAll gives a peer everything it should know: our sources and those of others.
func (p *PIM) msdpSendAll(x *msdpPeer) {
	by, now := map[netip.Addr][]sgKey{}, time.Now()
	for k := range p.msdp.local {
		if sg := p.sgs[k]; sg != nil {
			if rp, ok := p.msdpOriginates(sg, now); ok {
				rp = p.originatorID(rp)
				by[rp] = append(by[rp], k)
			}
		}
	}
	for k, e := range p.msdp.cache {
		if p.msdpPasses(p.msdp.peers[e.from], x) {
			by[k.RP] = append(by[k.RP], k.sgKey)
		}
	}
	for rp, list := range by {
		p.msdpTell(x, rp, list)
	}
}

// msdpPasses: what one peer said is told to another, except within a mesh group, whose
// members all talk to each other (RFC 3618 section 10.2).
func (p *PIM) msdpPasses(from, to *msdpPeer) bool {
	return from != nil && from != to && (from.cfg.MeshGroup == "" || from.cfg.MeshGroup != to.cfg.MeshGroup)
}

func (p *PIM) msdpReceive(x *msdpPeer, rp netip.Addr, list []sgKey, now time.Time) {
	m := &p.msdp
	refuse := func(n int, why string) {
		x.bad += uint64(n)
		if now.Sub(x.noted) > time.Minute {
			x.noted = now
			p.log.Info("msdp: sources refused", "peer", x.addr, "rp", rp, "reason", why)
		}
	}
	if p.isLocal(rp) {
		return // our own, back over another peer; or an anycast RP without originator-id
	}
	if !p.msdpRPF(x, rp) {
		refuse(len(list), "the peer is not on the way to the RP")
		return
	}
	var fresh []sgKey
	for _, k := range list {
		if !p.msdpGroupOK(k) {
			continue
		}
		if !x.cfg.in.permits(k.S, k.G) {
			refuse(1, "sa-filter")
			continue
		}
		key := msdpKey{k, rp}
		e := m.cache[key]
		if e == nil {
			if len(m.cache) >= msdpMaxSA || x.cfg.SALimit > 0 && x.count >= x.cfg.SALimit {
				refuse(1, "limit")
				continue
			}
			e = &msdpEntry{from: x.addr, since: now}
			m.cache[key] = e
			x.count++
		} else if e.from != x.addr {
			if o := m.peers[e.from]; o != nil {
				o.count--
			}
			e.from = x.addr
			x.count++
		}
		e.exp = now.Add(msdpSAState)
		fresh = append(fresh, k)
	}
	if len(fresh) == 0 {
		return
	}
	p.dirty = true // msdpTrees
	for _, o := range m.peers {
		if p.msdpPasses(x, o) && o.addr != rp {
			p.msdpTell(o, rp, fresh)
		}
	}
}

// msdpRPF is the peer-RPF check of RFC 3618 section 10.1.3, which keeps SA messages from
// looping: they are taken only from the peer on the way to the RP that sent them.
func (p *PIM) msdpRPF(x *msdpPeer, rp netip.Addr) bool {
	if x.addr == rp || x.cfg.MeshGroup != "" || x.cfg.Default || len(p.msdp.peers) == 1 {
		return true
	}
	r, ok := p.lookup(rp)
	if !ok {
		return false
	}
	for _, nh := range r.paths() {
		if nh.Addr == x.addr {
			return true
		}
	}
	if p.msdp.bgp == nil {
		return false
	}
	b := p.msdp.bgp(rp)
	if b.Neighbor == x.addr || b.NextHop == x.addr {
		return true
	}
	if x.cfg.RemoteAS == 0 || b.AS != x.cfg.RemoteAS {
		return false
	}
	// several peers in the neighboring AS: the highest address
	for _, o := range p.msdp.peers {
		if o.conn != nil && o.cfg.RemoteAS == b.AS && x.addr.Less(o.addr) {
			return false
		}
	}
	return true
}

// msdpTrees keeps (S,G) state for the announced sources of groups that have receivers on
// this RP's shared tree. It runs after the shared trees are derived.
func (p *PIM) msdpTrees(now time.Time) {
	if len(p.msdp.cache) == 0 {
		return
	}
	wanted := map[netip.Addr]bool{}
	for g, s := range p.stars {
		if s.isRP && len(p.starOlist(g, now)) > 0 {
			wanted[g] = true
		}
	}
	if len(wanted) == 0 {
		return
	}
	for k := range p.msdp.cache {
		if !wanted[k.G] {
			continue
		}
		if sg := p.getSG(k.S, k.G); sg != nil {
			sg.spt = true
			sg.keep = now.Add(p.keepalive())
		}
	}
}

// ---------------------------------------------------------------- status

type MSDPPeerStatus struct {
	Address     string `json:"address"`
	State       string `json:"state"` // Up, Listen, Connect, Down or Shutdown
	Local       string `json:"local,omitempty"`
	AS          uint32 `json:"remote_as,omitempty"`
	Description string `json:"description,omitempty"`
	MeshGroup   string `json:"mesh_group,omitempty"`
	FilterIn    string `json:"sa_filter_in,omitempty"`
	FilterOut   string `json:"sa_filter_out,omitempty"`
	Default     bool   `json:"default_peer,omitempty"`
	Since       string `json:"since,omitempty"` // time in this state
	Resets      int    `json:"resets"`
	Sources     int    `json:"sources"` // in the cache
	Limit       int    `json:"sa_limit,omitempty"`
	Refused     uint64 `json:"refused"`
	SARx        uint64 `json:"sa_rx"`
	SATx        uint64 `json:"sa_tx"`
	Error       string `json:"last_error,omitempty"`
}

type MSDPSource struct {
	Source  string `json:"source"`
	Group   string `json:"group"`
	RP      string `json:"rp"`
	Peer    string `json:"peer,omitempty"`  // empty: this router announces it
	Local   bool   `json:"local,omitempty"` // registered at or attached to this router
	Uptime  string `json:"uptime"`
	Expires string `json:"expires,omitempty"`
	Joined  bool   `json:"joined,omitempty"` // this router has joined the source's tree
}

type MSDPStatus struct {
	Originator string           `json:"originator_id,omitempty"`
	Peers      []MSDPPeerStatus `json:"peers"`
	Sources    []MSDPSource     `json:"sources"`
}

func (p *PIM) msdpStatus() MSDPStatus {
	p.mu.Lock()
	defer p.mu.Unlock()
	st, now := MSDPStatus{Peers: []MSDPPeerStatus{}, Sources: []MSDPSource{}}, time.Now()
	if p.cfg.MSDP == nil {
		return st
	}
	st.Originator = p.cfg.MSDP.Originator
	age := func(t time.Time) string { return now.Sub(t).Round(time.Second).String() }
	for _, c := range p.cfg.MSDP.Peers {
		if c.Undeclared {
			continue
		}
		s := MSDPPeerStatus{Address: c.Address, State: "Shutdown", AS: c.RemoteAS, Description: c.Description, MeshGroup: c.MeshGroup,
			FilterIn: c.FilterIn, FilterOut: c.FilterOut, Default: c.Default, Limit: c.SALimit}
		if x := p.msdp.peers[netip.MustParseAddr(c.Address)]; x != nil {
			s.State, s.Since, s.Resets, s.Sources = x.state, age(x.since), x.resets, x.count
			s.Refused, s.SARx, s.SATx, s.Error = x.bad, x.rx, x.tx, x.err
			if x.local.IsValid() {
				s.Local = x.local.String()
			}
		}
		st.Peers = append(st.Peers, s)
	}
	joined := func(k sgKey) bool {
		sg := p.sgs[k]
		return sg != nil && !sg.local && p.joinDesired(sg, now)
	}
	for k, e := range p.msdp.cache {
		st.Sources = append(st.Sources, MSDPSource{Source: k.S.String(), Group: k.G.String(), RP: k.RP.String(), Peer: e.from.String(),
			Uptime: age(e.since), Expires: e.exp.Sub(now).Round(time.Second).String(), Joined: joined(k.sgKey)})
	}
	for k, t := range p.msdp.local {
		rp, _ := p.rpFor(k.G)
		st.Sources = append(st.Sources, MSDPSource{Source: k.S.String(), Group: k.G.String(), RP: p.originatorID(rp).String(), Local: true,
			Uptime: age(t), Joined: joined(k)})
	}
	slices.SortFunc(st.Sources, func(a, b MSDPSource) int {
		if c := netip.MustParseAddr(a.Group).Compare(netip.MustParseAddr(b.Group)); c != 0 {
			return c
		}
		if c := netip.MustParseAddr(a.Source).Compare(netip.MustParseAddr(b.Source)); c != 0 {
			return c
		}
		return strings.Compare(a.RP, b.RP)
	})
	return st
}

// msdpClear resets the session of one peer, or of all, or empties the cache.
func (p *PIM) msdpClear(peer netip.Addr, cache bool) (n int, err error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if cache {
		n = len(p.msdp.cache)
		clear(p.msdp.cache)
		for _, x := range p.msdp.peers {
			x.count = 0
		}
		p.dirty = true
		return n, nil
	}
	if peer.IsValid() && p.msdp.peers[peer] == nil {
		return 0, fmt.Errorf("%s is no MSDP peer", peer)
	}
	for a, x := range p.msdp.peers {
		if !peer.IsValid() || a == peer {
			p.msdpDown(x, "cleared", time.Now())
			n++
		}
	}
	return n, nil
}

// msdpBGP finds the BGP path behind the route to an RP.
func (r *Router) msdpBGP(vrf string, rib *MainRIB, rp netip.Addr) (out msdpBGPPath) {
	b := r.bgpRef.Load()
	if vrf != "" {
		b = r.vrfBGPOf(vrf)
	}
	rt, ok := rib.Lookup(rp)
	if b == nil || !ok {
		return out
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	d := b.dests[nlri{Fam: famIPv4, Prefix: rt.Prefix}]
	if d == nil || d.best == nil {
		return out
	}
	out.NextHop, out.AS = d.best.Attrs.NextHop, d.best.Attrs.neighborAS()
	if s := d.best.src; s != nil {
		out.Neighbor = s.remoteAddr
	}
	return out
}
