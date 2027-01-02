package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net"
	"net/netip"
	"slices"
	"sort"
	"sync"
	"sync/atomic"
	"time"
)

// LDP (RFC 5036): discovery with link and targeted hellos, sessions over TCP,
// and downstream unsolicited label distribution with independent control and
// liberal label retention. The bindings feed two places: the LFIB (swap or pop
// an incoming label, mpls.go) and the main RIB, which pushes the next hop's
// label onto IP routes (label.go).

var ldpAllRouters = netip.AddrFrom4([4]byte{224, 0, 0, 2})

const (
	ldpRetryMin = 2 * time.Second
	ldpRetryMax = 30 * time.Second

	ldpQueue = 4096 // messages that wait for a neighbor to read
)

// ldpHelloConn is a UDP socket on port 646, on one interface or (for targeted
// hellos) on the transport address.
type ldpHelloConn interface {
	Send(dst netip.Addr, b []byte) error
	Recv(b []byte) (int, netip.Addr, error)
	Close() error
}

// ldpNet is the operating system side of LDP, replaced in tests.
type ldpNet interface {
	OpenHello(ifname string, local netip.Addr) (ldpHelloConn, error)
	Listen(local netip.Addr) (net.Listener, error)
	Dial(ctx context.Context, local, remote netip.Addr, password string) (net.Conn, error)
	SetMD5(ln net.Listener, peer netip.Addr, password string) error
	Interface(name string) (index int, up bool, addrs []netip.Addr)
	Addresses() []netip.Addr
}

type ldpAdjKey struct {
	iface string // "" for a targeted adjacency
	peer  ldpID
}

type ldpAdj struct {
	key       ldpAdjKey
	source    netip.Addr
	transport netip.Addr
	hold      time.Duration // 0: never expires
	theirs    time.Duration // what the neighbor proposed
	expires   time.Time
	since     time.Time
}

type ldpSession struct {
	peer      ldpID
	conn      net.Conn
	out       chan []byte
	closed    bool
	active    bool
	state     string // initialized, opensent, openrec, operational
	hold      time.Duration
	lastRx    time.Time
	lastTx    time.Time
	since     time.Time
	addrs     map[netip.Addr]bool
	bindings  map[netip.Prefix]uint32 // received; kept whether or not used (liberal retention)
	msgID     uint32
	maxPDU    int
	keepalive time.Duration
	pwRemote  map[string]*pwRemote // pseudowire mappings received, by pwFEC.key(true)
	live      ldpSessionLive       // ldp_live.go
}

type ldpIface struct {
	name  string
	conn  ldpHelloConn
	index int
	next  time.Time
}

type ldpLocal struct {
	label  uint32
	egress bool   // connected: we are the end of the path
	proto  string // of the route
}

type ldpDial struct {
	next    time.Time
	backoff time.Duration
	running bool
}

// LDP is one label switching router's LDP instance.
type LDP struct {
	cfg       *MPLSConfig
	id        ldpID
	transport netip.Addr
	mrib      *MainRIB
	net       *lateLDPNet   // ldp_late.go
	dp        mplsDataplane // nil: no kernel MPLS
	dpw       lateWriter[uint32]
	log       *slog.Logger

	mu        sync.Mutex
	ctx       context.Context
	listener  net.Listener
	targeted  ldpHelloConn
	nextTgt   time.Time
	ifaces    map[string]*ldpIface
	adjs      map[ldpAdjKey]*ldpAdj
	sessions  map[ldpID]*ldpSession
	dials     map[ldpID]*ldpDial
	local     map[netip.Prefix]*ldpLocal
	sr        *SR                  // labels for neighbors without LDP (sr_unit.go); nil: none
	labelsp   *labelSpace          // the router's shared label space (label_alloc.go)
	lfib      map[uint32]lfibEntry // what is installed
	lfibWant  map[uint32]lfibEntry
	lfibFail  map[uint32]int // labels whose install failed, with the number of tries
	addrs     []netip.Addr
	msgID     uint32
	labels    atomic.Pointer[ldpLabels]
	dirty     chan struct{}
	fullWarn  bool
	wg        sync.WaitGroup
	closeDone bool
	early     map[netip.Addr]*ldpEarly // connections that came before a Hello
	waiting   string                   // why the sockets are not open yet

	// pseudowires (ldp_pw.go)
	pws       map[string]*pwLocal
	pwLastSig string              // the pseudowire states L2VPN was last woken for
	pwPeers   map[netip.Addr]bool // remote PEs: targeted hellos go to them and are accepted from them
	pwNotify  chan struct{}
	pwVersion uint64
	macFlush  []MACFlush // MAC withdrawals received, for L2VPN to take

	// "mpls ldp label" allocation filter (ldp_label.go)
	alloc atomic.Pointer[ldpAllocConf]

	// session protection (ldp_protect.go)
	prot   atomic.Pointer[ldpProtConf]
	protSt map[ldpID]*ldpProtState

	// live upgrade (ldp_live.go)
	handing   bool // another process goes on: nothing changes here any more
	lastHello bool
	live      *ldpLive // what the previous process left and is not confirmed yet
}

// ldpLabels is the snapshot the RIB reads without any lock: for each FEC the
// label each neighbor address wants to receive.
type ldpLabels map[netip.Prefix]map[netip.Addr]uint32

// newLDP creates LDP. Its labels come from space, the router's shared label
// space (label_alloc.go), as owner "ldp"; nil gives it a private one (tests).
func newLDP(cfg *MPLSConfig, routerID netip.Addr, mrib *MainRIB, nw ldpNet, dp mplsDataplane, space *labelSpace) *LDP {
	if space == nil {
		space = newLabelSpace()
	}
	space.SetRange(cfg.labelRange())
	l := &LDP{
		cfg: cfg, id: ldpID{LSR: cfg.lsrID(routerID)}, transport: cfg.transport(routerID),
		mrib: mrib, net: &lateLDPNet{ldpNet: nw}, dp: dp, log: slog.Default().With("proto", "ldp"),
		ifaces: map[string]*ldpIface{}, adjs: map[ldpAdjKey]*ldpAdj{}, sessions: map[ldpID]*ldpSession{},
		dials: map[ldpID]*ldpDial{}, local: map[netip.Prefix]*ldpLocal{}, labelsp: space,
		early: map[netip.Addr]*ldpEarly{},
		lfib:  map[uint32]lfibEntry{}, dirty: make(chan struct{}, 1), pwNotify: make(chan struct{}, 1),
	}
	l.dpw.bulk = true
	l.labels.Store(liveLDPBound()) // after a live upgrade those of the previous process (ldp_live.go)
	if dp != nil {
		mrib.SetLabeler(l.label)
	}
	return l
}

// label answers the RIB: the label to push to send a packet for fec to the
// neighbor owning nexthop. ok is false when there is no binding; a binding of
// implicit null means "send it unlabelled".
func (l *LDP) label(fec netip.Prefix, nexthop netip.Addr) (uint32, bool) {
	v, ok := (*l.labels.Load())[fec][nexthop]
	return v, ok
}

func (l *LDP) kick() {
	select {
	case l.dirty <- struct{}{}:
	default:
	}
}

// open opens the listener and the targeted hello socket. They need the transport
// address, which may not be configured yet: LDP waits for it and the rest of the
// router carries on. ok is false when ctx ended first.
func (l *LDP) open(ctx context.Context) (ln net.Listener, tc ldpHelloConn, ok bool) {
	retry := time.NewTicker(500 * time.Millisecond)
	defer retry.Stop()
	for {
		ln, err := l.net.Listen(l.transport)
		if err == nil {
			if tc, err = l.net.OpenHello("", l.transport); err == nil {
				l.setWaiting("")
				return ln, tc, true
			}
			ln.Close()
		}
		why := fmt.Sprintf("cannot use transport address %s (it must be an address of an interface): %v", l.transport, err)
		if l.setWaiting(why) {
			l.log.Warn("ldp is waiting", "reason", why)
		}
		select {
		case <-ctx.Done():
			return nil, nil, false
		case <-retry.C:
		}
	}
}

// setWaiting records why LDP is not running, and reports whether that is news.
func (l *LDP) setWaiting(why string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	news := why != l.waiting
	l.waiting = why
	return news
}

// Run serves LDP until ctx ends.
func (l *LDP) Run(ctx context.Context) error {
	defer func() {
		if !l.handing { // after shutdown: nothing is bound any more
			l.labelsp.FreeOwner(labelOwnerLDP)
		}
	}()
	ln, tc, ok := l.open(ctx)
	if !ok {
		l.endAdopted()
		return nil
	}
	l.mu.Lock()
	l.ctx, l.listener, l.targeted = ctx, ln, tc
	for _, n := range l.cfg.Neighbors {
		if n.Password != "" {
			l.setMD5(netip.MustParseAddr(n.Address), n.Password)
		}
	}
	for k, a := range l.adjs { // of the previous process (ldp_live.go)
		if pw := l.password(k.peer, a.transport); pw != "" {
			l.setMD5(a.transport, pw)
		}
	}
	l.mu.Unlock()
	l.log.Info("ldp started", "id", l.id, "transport", l.transport, "interfaces", l.cfg.Interfaces)
	l.wg.Add(2)
	go l.accept(ln)
	go l.receiveHellos(tc, "")
	rib := l.mrib.Subscribe()
	defer l.mrib.Unsubscribe(rib)
	tick := time.NewTicker(500 * time.Millisecond)
	defer tick.Stop()
	l.mu.Lock()
	l.timers(time.Now())
	l.mu.Unlock()
	l.recompute()
	for {
		select {
		case <-ctx.Done():
			l.shutdown()
			return nil
		case <-rib:
			l.recompute()
		case <-l.dirty:
			l.recompute()
		case now := <-tick.C:
			l.mu.Lock()
			if l.handing {
				l.mu.Unlock()
				continue
			}
			l.timers(now)
			l.liveTick(now)
			if l.lateLFIB(); len(l.lfibFail) > 0 {
				l.syncLFIB(l.lfibWant)
			}
			l.publishSync() // ldp_igp_sync.go
			l.mu.Unlock()
		}
	}
}

func (l *LDP) setMD5(peer netip.Addr, password string) {
	if err := l.net.SetMD5(l.listener, peer, password); err != nil {
		l.log.Warn("tcp md5", "peer", peer, "err", err)
	}
}

func (l *LDP) neighborConf(a netip.Addr) *LDPNeighbor {
	for i := range l.cfg.Neighbors {
		if l.cfg.Neighbors[i].Address == a.String() {
			return &l.cfg.Neighbors[i]
		}
	}
	return nil
}

func (l *LDP) password(peer ldpID, transport netip.Addr) string {
	for _, a := range []netip.Addr{peer.LSR, transport} {
		if n := l.neighborConf(a); n != nil && n.Password != "" {
			return n.Password
		}
	}
	return ""
}

func (l *LDP) nextID() uint32 { l.msgID++; return l.msgID }

// timers sends hellos, expires adjacencies and sessions and starts connections.
func (l *LDP) timers(now time.Time) {
	interval := time.Duration(orDefault(l.cfg.HelloInterval, 5)) * time.Second
	// interfaces come and go: (re)open sockets and send link hellos
	for _, name := range l.cfg.Interfaces {
		idx, up, addrs := l.net.Interface(name)
		i := l.ifaces[name]
		if i != nil && (!up || len(addrs) == 0 || idx != i.index) {
			i.conn.Close()
			delete(l.ifaces, name)
			for k := range l.adjs {
				if k.iface == name {
					l.dropAdj(k, "interface down")
				}
			}
			i = nil
		}
		if i == nil {
			if !up || len(addrs) == 0 {
				continue
			}
			conn, err := l.net.OpenHello(name, addrs[0])
			if err == errNotYet {
				continue
			}
			if err != nil {
				l.log.Warn("cannot open hello socket, will retry", "if", name, "err", err)
				continue
			}
			i = &ldpIface{name: name, conn: conn, index: idx}
			l.ifaces[name] = i
			l.wg.Add(1)
			go l.receiveHellos(conn, name)
			l.log.Info("interface up", "if", name, "addr", addrs[0])
		}
		if !now.Before(i.next) {
			hold := l.sendHello(name, i)
			i.next = now.Add(min(interval, time.Duration(hold)*time.Second/3+1))
		}
	}
	l.net.unwanted()
	l.protTick(now) // ldp_protect.go
	if !now.Before(l.nextTgt) {
		l.sendTargeted()
		l.nextTgt = now.Add(interval)
	}
	for k, a := range l.adjs {
		if a.hold != 0 && now.After(a.expires) {
			l.dropAdj(k, "hello hold timer expired")
		}
	}
	for _, s := range l.sessions {
		if now.Sub(s.lastRx) > s.hold {
			l.closeSession(s, ldpStatusKeepaliveTimer, "keepalive timer expired")
			continue
		}
		if s.state == "operational" && now.Sub(s.lastTx) >= s.keepalive {
			l.send(s, ldpMsg{Type: ldpMsgKeepalive, ID: l.nextID()})
		}
	}
	l.connect(now)
	// none at all: after a takeover the kernel has not answered yet
	if addrs := l.net.Addresses(); !slices.Equal(addrs, l.addrs) && (len(addrs) > 0 || l.live == nil) {
		var added, removed []netip.Addr
		for _, a := range addrs {
			if !slices.Contains(l.addrs, a) {
				added = append(added, a)
			}
		}
		for _, a := range l.addrs {
			if !slices.Contains(addrs, a) {
				removed = append(removed, a)
			}
		}
		l.addrs = addrs
		for _, s := range l.sessions {
			if s.state != "operational" {
				continue
			}
			if len(added) > 0 {
				l.send(s, ldpAddressMsg(ldpMsgAddress, l.nextID(), added))
			}
			if len(removed) > 0 {
				l.send(s, ldpAddressMsg(ldpMsgAddressWithdraw, l.nextID(), removed))
			}
		}
	}
}

// sendHello sends a link hello and returns its hold time in seconds.
func (l *LDP) sendHello(name string, i *ldpIface) uint16 {
	h := ldpHello{HoldTime: l.helloHold(l.cfg.HelloHoldtime, 15), Transport: l.transport}
	if err := i.conn.Send(ldpAllRouters, ldpPDU(l.id, h.msg(l.nextID()))); err != nil {
		l.log.Debug("hello send", "if", name, "err", err)
	}
	return h.HoldTime
}

// sendTargeted sends hellos to configured targeted neighbors, and answers the
// routers that asked for them.
func (l *LDP) sendTargeted() {
	to := map[netip.Addr]bool{} // destination -> ask for replies
	for _, n := range l.cfg.Neighbors {
		if n.Targeted {
			to[netip.MustParseAddr(n.Address)] = true
		}
	}
	for a := range l.pwPeers {
		to[a] = true
	}
	l.protTargets(to) // ldp_protect.go
	for k, a := range l.adjs {
		if k.iface == "" {
			if _, ok := to[a.source]; !ok {
				to[a.source] = false
			}
		}
	}
	for dst, req := range to {
		h := ldpHello{HoldTime: l.helloHold(l.cfg.TargetHoldtime, 45), Targeted: true, Request: req, Transport: l.transport}
		if err := l.targeted.Send(dst, ldpPDU(l.id, h.msg(l.nextID()))); err != nil {
			l.log.Debug("targeted hello send", "to", dst, "err", err)
		}
	}
}

func (l *LDP) receiveHellos(conn ldpHelloConn, iface string) {
	defer l.wg.Done()
	buf := make([]byte, 65535)
	for {
		n, src, err := conn.Recv(buf)
		if err != nil {
			if l.ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			time.Sleep(time.Second) // for example the interface went down
			l.mu.Lock()
			gone := iface != "" && (l.ifaces[iface] == nil || l.ifaces[iface].conn != conn)
			l.mu.Unlock()
			if gone {
				return
			}
			continue
		}
		id, msgs, err := ldpParsePDU(buf[:n])
		if err != nil {
			l.log.Debug("bad hello PDU", "from", src, "err", err)
			continue
		}
		l.mu.Lock()
		for i := range msgs {
			if msgs[i].Type != ldpMsgHello {
				continue
			}
			h, err := ldpParseHello(&msgs[i])
			if err != nil {
				l.log.Debug("bad hello", "from", src, "err", err)
				continue
			}
			l.hello(iface, id, src, h, time.Now())
		}
		l.mu.Unlock()
	}
}

// hello creates or refreshes an adjacency. Caller holds mu.
func (l *LDP) hello(iface string, id ldpID, src netip.Addr, h ldpHello, now time.Time) {
	if l.handing {
		return
	}
	if id.LSR == l.id.LSR || id.Space != 0 {
		return // our own, or a per-interface label space we do not support
	}
	ours := orDefault(l.cfg.HelloHoldtime, 15)
	def := 15
	if h.Targeted {
		iface = ""
		n := l.neighborConf(src)
		if n == nil {
			n = l.neighborConf(id.LSR)
		}
		if !(n != nil && n.Targeted) && !(l.cfg.AcceptTargeted && h.Request) && !l.pwPeers[src] && !l.pwPeers[id.LSR] && !l.protAccepts(id) {
			return
		}
		ours, def = orDefault(l.cfg.TargetHoldtime, 45), 45
	} else if iface == "" {
		return // a link hello on the targeted socket
	}
	theirs := int(h.HoldTime)
	if theirs == 0 {
		theirs = def
	}
	hold := time.Duration(min(ours, theirs)) * time.Second
	if theirs == 0xFFFF && ours == 0xFFFF {
		hold = 0
	}
	tr := h.Transport
	if !tr.IsValid() {
		tr = src
	}
	k := ldpAdjKey{iface, id}
	a := l.adjs[k]
	if a == nil {
		a = &ldpAdj{key: k, since: now}
		l.adjs[k] = a
		l.log.Info("adjacency up", "neighbor", id, "if", ldpIfaceName(iface), "transport", tr)
		// answer at once, so the neighbor forms its side without waiting
		if i := l.ifaces[iface]; i != nil {
			i.next = time.Time{}
		} else {
			l.nextTgt = time.Time{}
		}
		if pw := l.password(id, tr); pw != "" {
			l.setMD5(tr, pw)
		}
	} else if a.transport != tr {
		if s := l.sessions[id]; s != nil {
			l.closeSession(s, ldpStatusShutdown, "neighbor changed its transport address")
		}
		if pw := l.password(id, tr); pw != "" {
			l.setMD5(tr, pw)
		}
	}
	a.source, a.transport, a.hold, a.expires = src, tr, hold, now.Add(hold)
	a.theirs = time.Duration(theirs) * time.Second
	if e := l.early[tr]; e != nil && e.id == id {
		delete(l.early, tr)
		close(e.done)
	}
	if l.sessions[id] == nil {
		l.connect(now)
	}
}

func ldpIfaceName(n string) string {
	if n == "" {
		return "targeted"
	}
	return n
}

func (l *LDP) dropAdj(k ldpAdjKey, why string) {
	delete(l.adjs, k)
	l.log.Info("adjacency down", "neighbor", k.peer, "if", ldpIfaceName(k.iface), "reason", why)
	if l.adjacency(k.peer) != nil {
		return
	}
	delete(l.dials, k.peer)
	if s := l.sessions[k.peer]; s != nil {
		l.closeSession(s, ldpStatusHoldExpired, "no hello adjacency left")
	}
}

// adjacency returns any adjacency with the peer.
func (l *LDP) adjacency(peer ldpID) *ldpAdj {
	var best *ldpAdj
	for k, a := range l.adjs {
		if k.peer == peer && (best == nil || k.iface < best.key.iface) {
			best = a
		}
	}
	return best
}

// ldpActive reports whether we open the TCP connection: the higher transport
// address does (RFC 5036 section 2.5.2).
func ldpActive(ours, theirs netip.Addr) bool { return theirs.Less(ours) }

// connect dials the peers we are the active side for. Caller holds mu.
func (l *LDP) connect(now time.Time) {
	if l.ctx == nil || l.ctx.Err() != nil || l.handing {
		return
	}
	for _, a := range l.adjs {
		peer, tr := a.key.peer, a.transport
		if l.sessions[peer] != nil || !ldpActive(l.transport, tr) {
			continue
		}
		d := l.dials[peer]
		if d == nil {
			d = &ldpDial{}
			l.dials[peer] = d
		}
		if d.running || now.Before(d.next) {
			continue
		}
		d.running = true
		pw := l.password(peer, tr)
		l.wg.Add(1)
		go func() {
			defer l.wg.Done()
			ctx, cancel := context.WithTimeout(l.ctx, 10*time.Second)
			defer cancel()
			conn, err := l.net.Dial(ctx, l.transport, tr, pw)
			l.mu.Lock()
			defer l.mu.Unlock()
			d.running = false
			d.backoff = min(max(d.backoff*2, ldpRetryMin), ldpRetryMax)
			d.next = time.Now().Add(d.backoff)
			switch {
			case err != nil:
				l.log.Debug("connect", "neighbor", peer, "transport", tr, "err", err)
			case l.ctx.Err() != nil || l.handing || l.sessions[peer] != nil || l.adjacency(peer) == nil:
				conn.Close()
			default:
				s := l.newSession(peer, conn, true)
				l.sendInit(s)
				s.state = "opensent"
				l.wg.Add(1)
				go l.read(s)
			}
		}()
	}
}

func (l *LDP) accept(ln net.Listener) {
	defer l.wg.Done()
	for {
		conn, err := ln.Accept()
		if err != nil {
			if l.ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			time.Sleep(time.Second)
			continue
		}
		l.wg.Add(1)
		go func() {
			defer l.wg.Done()
			l.passive(conn)
		}()
	}
}

// ldpEarly is a connection whose neighbor has sent no Hello yet.
type ldpEarly struct {
	id   ldpID
	done chan struct{} // closed: look again
}

const (
	// a neighbor that may connect has our Hello, and sends its own every 5 s by default. It
	// must be less than the 15 s after which it gives up
	ldpEarlyWait = 6 * time.Second
	ldpEarlyMax  = 16
)

// waitHello waits for the Hello of a neighbor that has connected already. The two sides
// find each other in any order: ours may have reached it while its own is still on the way,
// or waits for mu. A refused neighbor tries again after 15 s, and twice as long each time
// (RFC 5036 section 2.5.3). The caller holds mu, which is free meanwhile, and is a goroutine
// of this connection.
func (l *LDP) waitHello(id ldpID, remote netip.Addr) {
	if l.ctx.Err() != nil || !remote.IsValid() || id.LSR == l.id.LSR {
		return
	}
	if l.password(id, remote) != "" {
		// Without an adjacency the listener had the key only if it is configured for the
		// address of the connection: otherwise nothing has authenticated it.
		if n := l.neighborConf(remote); n == nil || n.Password == "" {
			return
		}
	}
	old := l.early[remote]
	if old == nil && len(l.early) >= ldpEarlyMax {
		return
	}
	if old != nil {
		close(old.done) // one for each address: the newest
	}
	e := &ldpEarly{id, make(chan struct{})}
	l.early[remote] = e
	l.mu.Unlock()
	t := time.NewTimer(ldpEarlyWait)
	defer t.Stop()
	select {
	case <-e.done:
	case <-t.C:
	case <-l.ctx.Done():
	}
	l.mu.Lock()
	if l.early[remote] == e {
		delete(l.early, remote)
	}
}

// passive handles an incoming connection: the first PDU names the neighbor.
func (l *LDP) passive(conn net.Conn) {
	_ = conn.SetReadDeadline(time.Now().Add(15 * time.Second))
	pdu, err := ldpReadPDU(conn)
	if err != nil {
		conn.Close()
		return
	}
	id, msgs, err := ldpParsePDU(pdu)
	if err != nil || len(msgs) == 0 || msgs[0].Type != ldpMsgInit {
		conn.Close()
		return
	}
	_ = conn.SetReadDeadline(time.Time{})
	l.mu.Lock()
	remote := ldpAddrOf(conn.RemoteAddr())
	known := func() bool {
		a := l.adjacency(id)
		return a != nil && a.transport == remote && l.ctx.Err() == nil
	}
	if l.handing {
		l.mu.Unlock()
		conn.Close() // it comes again
		return
	}
	if !known() {
		l.waitHello(id, remote) // releases mu meanwhile
	}
	if !known() {
		l.mu.Unlock()
		l.log.Info("rejecting session: no hello adjacency", "neighbor", id, "from", remote)
		_ = conn.SetWriteDeadline(time.Now().Add(time.Second))
		_, _ = conn.Write(ldpPDU(l.id, ldpNotification(1, ldpStatusFatal|ldpStatusNoHello, msgs[0].ID, ldpMsgInit)))
		conn.Close()
		return
	}
	if l.handing {
		l.mu.Unlock()
		conn.Close()
		return
	}
	if old := l.sessions[id]; old != nil {
		l.closeSession(old, ldpStatusShutdown, "replaced by a new connection")
	}
	s := l.newSession(id, conn, false)
	for i := range msgs {
		l.receive(s, &msgs[i])
	}
	l.mu.Unlock()
	l.wg.Add(1)
	l.read(s)
}

func ldpAddrOf(a net.Addr) netip.Addr {
	if t, ok := a.(*net.TCPAddr); ok {
		ip, _ := netip.AddrFromSlice(t.IP)
		return ip.Unmap()
	}
	return netip.Addr{}
}

func ldpReadPDU(r io.Reader) ([]byte, error) {
	h := make([]byte, 4)
	if _, err := io.ReadFull(r, h); err != nil {
		return nil, err
	}
	n, err := ldpPDULen(h)
	if err != nil {
		return nil, err
	}
	b := make([]byte, n)
	copy(b, h)
	_, err = io.ReadFull(r, b[4:])
	return b, err
}

func (l *LDP) holdtime() time.Duration {
	return time.Duration(orDefault(l.cfg.Holdtime, 180)) * time.Second
}

func (l *LDP) newSession(peer ldpID, conn net.Conn, active bool) *ldpSession {
	now := time.Now()
	s := &ldpSession{
		peer: peer, conn: conn, active: active, out: make(chan []byte, ldpQueue), state: "initialized",
		hold: l.holdtime(), keepalive: l.holdtime() / 3, lastRx: now, lastTx: now, since: now,
		addrs: map[netip.Addr]bool{}, bindings: map[netip.Prefix]uint32{}, maxPDU: ldpMaxPDU, live: newLDPSessionLive(conn),
	}
	l.sessions[peer] = s
	l.startSession(s)
	return s
}

// startSession starts the session's writer.
func (l *LDP) startSession(s *ldpSession) {
	l.wg.Add(1)
	go func() {
		defer l.wg.Done()
		s.write() // ldp_live.go
	}()
}

// send queues messages for a session, packed into PDUs. Caller holds mu.
func (l *LDP) send(s *ldpSession, msgs ...ldpMsg) {
	if s.closed || len(msgs) == 0 {
		return
	}
	s.lastTx = time.Now()
	select {
	case s.out <- ldpPDUs(l.id, s.maxPDU, msgs):
	default:
		l.closeSession(s, ldpStatusShutdown, "neighbor is not reading")
	}
}

func (l *LDP) sendInit(s *ldpSession) {
	l.send(s, ldpSessionParams{Version: ldpVersion, Keepalive: uint16(l.holdtime() / time.Second), MaxPDU: ldpMaxPDU,
		Receiver: s.peer}.msg(l.nextID()))
}

// closeSession tears a session down, telling the neighbor why when status is
// not zero. Caller holds mu.
func (l *LDP) closeSession(s *ldpSession, status uint32, why string) {
	if s.closed {
		return
	}
	if status != 0 {
		select {
		case s.out <- ldpPDU(l.id, ldpNotification(l.nextID(), ldpStatusFatal|status, 0, 0)):
		default:
		}
	}
	s.closed = true
	close(s.out) // the writer drains, then closes the connection
	if l.sessions[s.peer] == s {
		delete(l.sessions, s.peer)
	}
	l.log.Info("session down", "neighbor", s.peer, "reason", why)
	l.pwSessionChanged()
	l.kick()
}

// read processes a session's PDUs until the connection fails.
func (l *LDP) read(s *ldpSession) {
	defer l.wg.Done()
	for {
		in := &livePart{r: s.live.in}
		pdu, err := ldpReadPDU(in)
		if err != nil {
			l.mu.Lock()
			if l.handing {
				l.mu.Unlock()
				s.park(in.got)
				return
			}
			l.closeSession(s, 0, "connection closed: "+err.Error())
			l.mu.Unlock()
			return
		}
		id, msgs, err := ldpParsePDU(pdu)
		l.mu.Lock()
		if s.closed {
			l.mu.Unlock()
			return
		}
		if l.handing {
			l.mu.Unlock()
			s.park(in.got) // the next process understands it
			return
		}
		s.lastRx = time.Now()
		for i := range msgs {
			if s.closed {
				break
			}
			l.receive(s, &msgs[i])
		}
		if err != nil {
			l.closeSession(s, ldpStatusMalformedTLV, err.Error())
		} else if id != s.peer {
			l.closeSession(s, ldpStatusBadLDPID, "neighbor changed its LDP identifier")
		}
		l.mu.Unlock()
	}
}

// receive handles one session message. Caller holds mu.
func (l *LDP) receive(s *ldpSession, m *ldpMsg) {
	if s.closed {
		return
	}
	bad := func(err error) {
		l.closeSession(s, ldpStatusMalformedTLV, err.Error())
	}
	if m.Type != ldpMsgInit && m.Type != ldpMsgKeepalive && m.Type != ldpMsgNotification && s.state != "operational" {
		l.closeSession(s, ldpStatusShutdown, fmt.Sprintf("message 0x%04x before the session was up", m.Type))
		return
	}
	switch m.Type {
	case ldpMsgInit:
		p, err := ldpParseInit(m)
		switch {
		case err != nil:
			bad(err)
		case p.Version != ldpVersion:
			l.closeSession(s, ldpStatusBadVersion, "bad protocol version")
		case p.Receiver != l.id:
			l.closeSession(s, ldpStatusNoHello, fmt.Sprintf("neighbor addressed %s, we are %s", p.Receiver, l.id))
		case p.Keepalive == 0:
			l.closeSession(s, ldpStatusMalformedTLV, "zero keepalive time")
		case s.state == "operational" || s.state == "openrec":
			l.closeSession(s, ldpStatusShutdown, "unexpected initialization")
		default:
			s.hold = min(l.holdtime(), time.Duration(p.Keepalive)*time.Second)
			s.keepalive = s.hold / 3
			if p.MaxPDU > 256 && int(p.MaxPDU) < s.maxPDU {
				s.maxPDU = int(p.MaxPDU)
			}
			if s.state == "initialized" {
				l.sendInit(s)
			}
			l.send(s, ldpMsg{Type: ldpMsgKeepalive, ID: l.nextID()})
			s.state = "openrec"
		}
	case ldpMsgKeepalive:
		if s.state == "openrec" {
			l.operational(s)
		}
	case ldpMsgNotification:
		code, ok := ldpParseStatus(m)
		if !ok {
			return
		}
		if code&ldpStatusFatal != 0 {
			l.closeSession(s, 0, "neighbor sent "+ldpStatusName(code))
		} else if code&0x3FFFFFFF == ldpStatusPWStatus {
			l.pwStatusNotification(s, m)
		} else {
			l.log.Debug("notification", "neighbor", s.peer, "status", ldpStatusName(code))
		}
	case ldpMsgAddress, ldpMsgAddressWithdraw:
		if m.Type == ldpMsgAddressWithdraw && m.tlv(ldpTLVFEC) != nil {
			l.macWithdraw(s, m) // RFC 4762 section 6.2: a MAC address withdrawal
			return
		}
		addrs, err := ldpParseAddresses(m)
		if err != nil {
			bad(err)
			return
		}
		for _, a := range addrs {
			if m.Type == ldpMsgAddress {
				s.addrs[a] = true
			} else {
				delete(s.addrs, a)
			}
		}
		l.kick()
	case ldpMsgLabelMapping:
		fecs, label, err := ldpParseLabelMsg(m)
		if err != nil || label < 0 {
			bad(errors.New("bad label mapping"))
			return
		}
		for _, f := range fecs {
			if f.PW != nil {
				l.pwMapping(s, m, f.PW, uint32(label))
			} else if !f.Wildcard {
				s.bindings[f.Prefix] = uint32(label)
			}
		}
		l.kick()
	case ldpMsgLabelWithdraw:
		fecs, label, err := ldpParseLabelMsg(m)
		if err != nil {
			bad(err)
			return
		}
		match := func(v uint32) bool { return label < 0 || uint32(label) == v }
		for _, f := range fecs {
			if f.PW != nil {
				l.pwLabelWithdraw(s, f.PW)
				continue
			}
			if f.Wildcard {
				maps.DeleteFunc(s.bindings, func(_ netip.Prefix, v uint32) bool { return match(v) })
			} else if v, ok := s.bindings[f.Prefix]; ok && match(v) {
				delete(s.bindings, f.Prefix)
			}
		}
		l.send(s, ldpLabelMsg(ldpMsgLabelRelease, l.nextID(), fecs, label))
		l.kick()
	case ldpMsgLabelRequest:
		fecs, _, err := ldpParseLabelMsg(m)
		if err != nil {
			bad(err)
			return
		}
		for _, f := range fecs {
			if f.PW != nil {
				l.pwLabelRequest(s, m, f.PW)
				continue
			}
			if loc := l.local[f.Prefix]; loc != nil && !f.Wildcard {
				r := ldpLabelMsg(ldpMsgLabelMapping, l.nextID(), []ldpFEC{f}, int64(loc.label))
				r.TLVs = append(r.TLVs, ldpTLV{Type: ldpTLVRequestID, Value: []byte{byte(m.ID >> 24), byte(m.ID >> 16), byte(m.ID >> 8), byte(m.ID)}})
				l.send(s, r)
			} else {
				l.send(s, ldpNotification(l.nextID(), ldpStatusNoRoute, m.ID, m.Type))
			}
		}
	case ldpMsgLabelRelease, ldpMsgLabelAbort:
		// labels are not reused soon after a withdraw, so releases need no
		// bookkeeping; a pseudowire's label released by the peer does
		if m.Type == ldpMsgLabelRelease {
			if fecs, label, err := ldpParseLabelMsg(m); err == nil {
				for _, f := range fecs {
					if f.PW != nil {
						l.pwLabelRelease(s, m, f.PW, label)
					}
				}
			}
		}
	default:
		if !m.Unknown {
			l.send(s, ldpNotification(l.nextID(), ldpStatusUnknownMsg, m.ID, m.Type))
		}
	}
}

// operational brings a session up: advertise our addresses and every label.
func (l *LDP) operational(s *ldpSession) {
	s.state, s.since = "operational", time.Now()
	delete(l.dials, s.peer)
	l.log.Info("session up", "neighbor", s.peer, "holdtime", s.hold)
	msgs := []ldpMsg{}
	if len(l.addrs) > 0 {
		msgs = append(msgs, ldpAddressMsg(ldpMsgAddress, l.nextID(), l.addrs))
	}
	fecs := slices.SortedFunc(maps.Keys(l.local), func(a, b netip.Prefix) int {
		if prefixLess(a, b) {
			return -1
		}
		return 1
	})
	for _, p := range fecs {
		msgs = append(msgs, ldpLabelMsg(ldpMsgLabelMapping, l.nextID(), []ldpFEC{{Prefix: p}}, int64(l.local[p].label)))
	}
	l.send(s, msgs...)
	l.pwSessionChanged()
}

// allocate returns a free label from the shared label space, or false when
// the range is used up. Every label LDP binds (FECs and pseudowires) comes
// from here and goes back through release.
func (l *LDP) allocate() (uint32, bool) { return l.labelsp.Alloc(labelOwnerLDP) }

// release gives a label from allocate back.
func (l *LDP) release(label uint32) { l.labelsp.Free(labelOwnerLDP, label) }

// ldpFECRoute reports whether LDP binds a label to the route: connected,
// static and IGP routes only, never BGP-learned ones (ldp_label.go).
func (l *LDP) ldpFECRoute(r *Route) bool {
	p := r.Prefix
	if !slices.Contains(ldpEligibleProtos, r.Proto) {
		return false
	}
	return p.Addr().Is4() && p.Bits() > 0 && !p.Addr().IsMulticast() &&
		(!l.cfg.HostRoutesOnly || p.Bits() == 32) && l.alloc.Load().permits(p)
}

// recompute brings local bindings, the LFIB and the labels the RIB pushes in
// line with the routes and the neighbors' bindings.
func (l *LDP) recompute() {
	routes := l.mrib.ForwardingRoutes()
	l.mu.Lock()
	if l.handing {
		l.mu.Unlock()
		return
	}
	want := map[netip.Prefix]ForwardingRoute{}
	for _, r := range routes {
		if l.ldpFECRoute(&r.Route) {
			want[r.Prefix] = r
		}
	}
	changed := map[*ldpSession][]ldpMsg{}
	each := func(m ldpMsg) {
		for _, s := range l.sessions {
			if s.state == "operational" {
				m.ID = l.nextID()
				changed[s] = append(changed[s], m)
			}
		}
	}
	held := l.liveHeld(want) // ldp_live.go
	for p, loc := range l.local {
		if _, wait := held[p]; wait {
			continue
		}
		if r, ok := want[p]; ok && (r.Proto == "connected") == loc.egress {
			loc.proto = r.Proto
			continue
		}
		each(ldpLabelMsg(ldpMsgLabelWithdraw, 0, []ldpFEC{{Prefix: p}}, int64(loc.label)))
		if !loc.egress {
			l.release(loc.label)
		}
		delete(l.local, p)
	}
	for _, p := range ldpSortedPrefixes(want) {
		if l.local[p] != nil {
			continue
		}
		loc := &ldpLocal{egress: want[p].Proto == "connected", proto: want[p].Proto}
		if loc.egress {
			loc.label = l.egressLabel()
		} else {
			v, ok := l.allocate()
			if !ok {
				if !l.fullWarn {
					lo, hi := l.labelsp.Range()
					l.log.Warn("out of labels: some routes get no label", "range", fmt.Sprintf("%d-%d", lo, hi))
					l.fullWarn = true
				}
				continue
			}
			loc.label = v
		}
		l.local[p] = loc
		each(ldpLabelMsg(ldpMsgLabelMapping, 0, []ldpFEC{{Prefix: p}}, int64(loc.label)))
	}
	for s, msgs := range changed {
		l.send(s, msgs...)
	}

	labels := l.remoteLabels()
	lfib := map[uint32]lfibEntry{}
	for p, loc := range l.local {
		if loc.egress {
			continue // the kernel already handles explicit null, and implicit null never arrives
		}
		if _, wait := held[p]; wait {
			continue // the kernel has the previous process's entry
		}
		e := lfibEntry{Label: loc.label, FEC: p, Paths: l.srPaths(p, ldpFECPaths(p, want[p].Paths, labels))} // LDP to SR (sr_unit.go)
		if len(e.Paths) > 0 {
			lfib[loc.label] = e
		}
	}
	l.syncLFIB(lfib)
	l.liveSettled() // ldp_live.go
	old := *l.labels.Load()
	same := maps.EqualFunc(old, labels, func(a, b map[netip.Addr]uint32) bool { return maps.Equal(a, b) })
	if !same {
		l.labels.Store(&labels)
	}
	l.mu.Unlock()
	if !same {
		l.mrib.Relabel()  // without mu: the RIB must never wait on LDP
		l.sr.ldpChanged() // SR to LDP (sr.go)
	}
}

// egressLabel is what a neighbor gets for a prefix that ends here.
func (l *LDP) egressLabel() uint32 {
	if l.cfg.ExplicitNull {
		return ldpExplicitNull
	}
	return ldpImplicitNull
}

// remoteLabels is the label that each neighbor address wants to receive, for each FEC.
// Caller holds mu.
func (l *LDP) remoteLabels() ldpLabels {
	// which session owns each neighbor address: the addresses it advertised
	// (RFC 5036 section 3.5.5), and the sources of its link hellos, which are
	// its addresses on our links even if it left one out
	owner := map[netip.Addr]*ldpSession{}
	for _, s := range l.sessions {
		if s.state == "operational" {
			for a := range s.addrs {
				owner[a] = s
			}
		}
	}
	for k, a := range l.adjs {
		if s := l.sessions[k.peer]; k.iface != "" && s != nil && s.state == "operational" && owner[a.source] == nil {
			owner[a.source] = s
		}
	}
	labels := ldpLabels{}
	for a, s := range owner {
		for p, v := range s.bindings {
			if labels[p] == nil {
				labels[p] = map[netip.Addr]uint32{}
			}
			labels[p][a] = v
		}
	}
	return labels
}

func ldpSortedPrefixes[V any](m map[netip.Prefix]V) []netip.Prefix {
	out := slices.Collect(maps.Keys(m))
	sort.Slice(out, func(i, j int) bool { return prefixLess(out[i], out[j]) })
	return out
}

// syncLFIB programs the difference to the kernel. Caller holds mu.
func (l *LDP) syncLFIB(want map[uint32]lfibEntry) {
	l.lfibWant = want
	if l.dp == nil {
		return
	}
	for label := range l.lfibFail {
		if _, ok := want[label]; !ok {
			delete(l.lfibFail, label)
		}
	}
	for label := range l.lfib {
		if _, ok := want[label]; !ok {
			if err := l.dpw.do(label, false, func() error { return l.dp.Delete(label) }); err != nil {
				l.log.Warn("lfib delete", "label", label, "err", err)
			}
			delete(l.lfib, label)
		}
	}
	for label, e := range want {
		if old, ok := l.lfib[label]; ok && old.equal(e) {
			continue
		}
		if err := l.dpw.do(label, true, func() error { return l.dp.Replace(label, e.Paths) }); err != nil {
			l.lfibFailed(label, e, err)
			continue
		}
		if !l.dpw.pending(label) {
			delete(l.lfibFail, label)
		}
		l.lfib[label] = e
	}
}

// lfibFailed notes that a label is not installed. Caller holds mu.
func (l *LDP) lfibFailed(label uint32, e lfibEntry, err error) {
	delete(l.lfib, label)
	if l.lfibFail == nil {
		l.lfibFail = map[uint32]int{}
	}
	l.lfibFail[label]++
	// retried on the next tick: warn only if that fails too, and only once
	level := slog.LevelDebug
	switch l.lfibFail[label] {
	case 1:
		level = slog.LevelInfo
	case 2:
		level = slog.LevelWarn
	}
	l.log.Log(context.Background(), level, "lfib install, will retry", "label", label, "prefix", e.FEC, "err", err)
}

func (l *LDP) shutdown() {
	l.mu.Lock()
	if l.handing { // another process has the sessions and the labels
		for _, i := range l.ifaces {
			i.conn.Close()
		}
		l.targeted.Close()
		l.listener.Close()
		l.mu.Unlock()
		l.wg.Wait()
		return
	}
	for _, s := range l.sessions {
		l.closeSession(s, ldpStatusShutdown, "shutting down")
	}
	for _, i := range l.ifaces {
		i.conn.Close()
	}
	l.targeted.Close()
	l.listener.Close()
	l.net.unwanted()
	l.syncLFIB(nil)
	clear(l.local) // their labels go back to the label space when Run returns
	l.labels.Store(&ldpLabels{})
	ldpSyncState.Store(nil) // ldp_igp_sync.go
	l.mu.Unlock()
	l.mrib.Relabel()
	l.wg.Wait()
	l.dpw.flush() // the labels are free for others when Run returns
}

// reserve keeps LDP from allocating a label a VRF uses (one added while LDP
// runs). The VRFs are to reserve their labels in the shared space themselves;
// until then the label is held for them here.
func (l *LDP) reserve(label uint32) {
	l.labelsp.Reserve(labelOwnerVRF(""), label)
}
