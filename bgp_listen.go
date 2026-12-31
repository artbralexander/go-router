package main

// Listening sockets and the keys they hold.
//
// The kernel checks TCP MD5 and TCP-AO signatures of a new connection against the keys of
// the listening socket. It selects a key by the neighbor's address, and one address can
// be a different neighbor in each VRF (and, for link-local addresses, on each link). So
// every instance listens for itself, with its own keys only:
//
//   - the default instance on "bgp listen" (default :179),
//   - each VRF's instance on the same address and port, bound to the VRF device,
//   - each interface neighbor (bgp_unnum.go) with a key on its interface's link-local
//     address.
//
// The kernel prefers the most specific socket, so a connection reaches the one whose keys
// apply. TCP_MD5SIG_FLAG_IFINDEX would keep the keys of all VRFs on one socket, but needs
// Linux 5.6, does not tell links apart and has a fixed budget of option memory for every
// key of the socket; a socket per VRF works on every kernel with VRFs.
//
// A key on a listener is not proof that a connection was signed: it may have been waiting
// since before the key was there, or have reached another socket. So every connection for a
// neighbor with a key is checked again after accept (verifyKey), and refused unless its
// own socket has the configured key. See docs/routing.md#session-protection.

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net"
	"net/netip"
	"slices"
	"sync"
	"syscall"
	"time"
)

// lnKey is the TCP MD5 password or the TCP-AO key of a neighbor; the zero value is none.
type lnKey struct {
	Password string
	AO       TCPAOConfig
}

func neighborKey(n *NeighborConfig) lnKey {
	if n.TCPAO != nil {
		return lnKey{AO: *n.TCPAO}
	}
	return lnKey{Password: n.Password}
}

func (k lnKey) isSet() bool { return k != lnKey{} }
func (k lnKey) isAO() bool  { return k.AO != TCPAOConfig{} }

// keySetter puts a key on a socket or removes it.
type keySetter func(p netip.Prefix, k lnKey, remove bool) error

type heldKey struct {
	k lnKey
	// at is when the key came to a socket that was listening already (zero: before), and
	// replaced says that another key was there until then
	at       time.Time
	replaced bool
}

// bgpListener is one listening socket and its keys.
type bgpListener struct {
	mu     sync.Mutex
	ln     net.Listener // nil: not listening
	addr   string
	index  int    // of the device the socket is bound to
	err    string // why it is not listening
	set    keySetter
	held   map[netip.Prefix]heldKey
	failed map[netip.Prefix]string    // keys the kernel refused, and why
	gone   map[netip.Prefix]time.Time // when keys were removed, for a while
}

// apply makes the socket's keys those in want. Caller holds l.mu.
func (l *bgpListener) apply(want map[netip.Prefix]lnKey, at time.Time, log *slog.Logger) {
	if l.held == nil {
		l.held = map[netip.Prefix]heldKey{}
	}
	before := l.failed
	l.failed = map[netip.Prefix]string{}
	drop := func(p netip.Prefix, k lnKey) {
		if err := l.set(p, k, true); err != nil {
			log.Warn("removing a TCP key from the listener", "peer", keyFor(p), "err", err)
		}
		delete(l.held, p)
		if l.gone == nil {
			l.gone = map[netip.Prefix]time.Time{}
		}
		l.gone[p] = at
	}
	// a neighbor whose key changes is removed and added again, in two steps
	replaced := map[netip.Prefix]bool{}
	for p, t := range l.gone {
		if at.Sub(t) > 10*time.Second {
			delete(l.gone, p)
		} else {
			replaced[p] = true
		}
	}
	// removals first: a TCP-AO key cannot overlap another one with the same IDs, nor an
	// MD5 key
	for _, p := range slices.SortedFunc(maps.Keys(l.held), comparePrefix) {
		h := l.held[p]
		if k := want[p]; k == h.k {
			continue
		} else if k.isSet() {
			replaced[p] = true
			if !k.isAO() && !h.k.isAO() {
				continue // the kernel replaces an MD5 key in place
			}
		}
		drop(p, h.k)
	}
	for _, p := range slices.SortedFunc(maps.Keys(want), comparePrefix) {
		k := want[p]
		h, ok := l.held[p]
		if ok && h.k == k {
			continue
		}
		if err := l.set(p, k, false); err != nil {
			why := err.Error()
			if errors.Is(err, syscall.ENOMEM) {
				why += " (the socket's option memory is used up: raise the sysctl net.core.optmem_max)"
			}
			if before[p] != why {
				log.Warn("no key for incoming connections: they are refused", "peer", keyFor(p), "err", why)
			}
			l.failed[p] = why
			if ok {
				drop(p, h.k) // never keep a key that is no longer configured
			}
			continue
		}
		l.held[p] = heldKey{k, at, replaced[p]}
	}
}

func comparePrefix(a, b netip.Prefix) int {
	if c := b.Bits() - a.Bits(); c != 0 { // the most specific first
		return c
	}
	return a.Addr().Compare(b.Addr())
}

// keyFor shows the address or range a key is for.
func keyFor(p netip.Prefix) string {
	if p.IsSingleIP() {
		return p.Addr().String()
	}
	return p.String()
}

// close stops listening.
func (l *bgpListener) close(why string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.closeLocked(why)
}

func (l *bgpListener) closeLocked(why string) {
	if l.ln != nil {
		l.ln.Close()
	}
	l.ln, l.set, l.held, l.failed, l.gone, l.err = nil, nil, nil, nil, nil, why
}

func (l *bgpListener) listening() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.ln != nil
}

// openSockets is the instance's listening sockets, its VRFs' and its interface neighbors'.
// One bound to a device cannot normally share the port with one that is not: the kernel
// allows it when both have SO_REUSEPORT. They have it only while another one is opened,
// so that the port stays protected from a second router on the host.
type openSockets struct {
	mu    sync.Mutex
	lns   map[net.Listener]bool
	early bool // the address may come later (listenBGP)
}

func (o *openSockets) listen(ctx context.Context, addr, device string, keys func(keySetter)) (net.Listener, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	share := func(on bool) {
		for ln := range o.lns {
			if setReusePort(ln, on) != nil {
				delete(o.lns, ln) // closed
			}
		}
	}
	share(true)
	defer func() { share(false) }()
	ln, err := listenBGP(ctx, addr, device, len(o.lns) > 0, o.early, keys)
	if err != nil {
		return nil, err
	}
	if o.lns == nil {
		o.lns = map[net.Listener]bool{}
	}
	o.lns[ln] = true
	return ln, nil
}

// open starts listening, with the keys set before the first connection can arrive.
// Caller holds l.mu.
func (l *bgpListener) open(ctx context.Context, socks *openSockets, addr, device string, index int, want map[netip.Prefix]lnKey, log *slog.Logger) error {
	l.closeLocked("")
	ln, err := socks.listen(ctx, addr, device, func(set keySetter) {
		l.set = set
		l.apply(want, time.Time{}, log)
	})
	if err != nil {
		l.closeLocked("not listening: " + err.Error())
		return err
	}
	l.ln, l.addr, l.index, l.set = ln, addr, index, listenerKeySetter(ln)
	return nil
}

// verify decides whether a connection accepted from l carries the key k.
func (l *bgpListener) verify(conn net.Conn, ra netip.Addr, k lnKey, now time.Time) error {
	if !k.isSet() {
		return nil
	}
	ra = ra.WithZone("").Unmap()
	// what the listener holds for this address
	l.mu.Lock()
	var h heldKey
	bits := -1
	for p, x := range l.held {
		if p.Contains(ra) && p.Bits() > bits {
			h, bits = x, p.Bits()
		}
	}
	l.mu.Unlock()
	if h.k != k {
		return errors.New("it is not signed with the neighbor's key")
	}
	settled := h.at.IsZero() || now.Sub(h.at) >= time.Second
	if k.isAO() {
		// the socket tells the key's IDs, not the key: after a change that kept the IDs,
		// one signed with the old key may still have been waiting
		if h.replaced && !settled {
			return errors.New("the key was just changed")
		}
		if err := checkAOConn(conn, &k.AO); err != nil {
			return fmt.Errorf("TCP-AO: %w", err)
		}
		return nil
	}
	switch err := checkMD5Conn(conn, k.Password); {
	case errors.Is(err, errKeyUnknown):
		// The kernel does not say (no inet_diag). What it accepted after the key was in
		// place is signed; what may have been waiting since before is refused.
		if !settled {
			return errors.New("the key was just installed")
		}
		return nil
	default:
		return err
	}
}

// errKeyUnknown: the kernel cannot tell the MD5 key of a connection.
var errKeyUnknown = errors.New("the kernel does not tell the connection's key")

// ---------------------------------------------------------------- the keys an instance needs

// wantKeys is the keys for the instance's listener: its neighbors with an address and its
// listen ranges.
func (b *BGP) wantKeys() map[netip.Prefix]lnKey {
	b.pmu.RLock()
	defer b.pmu.RUnlock()
	all := map[netip.Prefix]lnKey{} // with the neighbors that have none
	for _, a := range slices.SortedFunc(maps.Keys(b.peers), netip.Addr.Compare) {
		p := b.peers[a]
		if p.unnum != nil || p.dynamic != "" {
			continue
		}
		// link-local neighbors on two links may share an address: the first one's key
		// counts, the other one's connections do not verify (inboundProblem)
		if h := hostPrefix(a); !all[h].isSet() {
			all[h] = neighborKey(&p.cfg)
		}
	}
	for _, lr := range b.cfg.ListenRanges {
		if p, err := netip.ParsePrefix(lr.Prefix); err == nil {
			p = p.Masked()
			if _, ok := all[p]; !ok {
				n := b.cfg.effective(NeighborConfig{PeerGroup: lr.PeerGroup})
				all[p] = neighborKey(&n)
			}
		}
	}
	return disjointKeys(all)
}

func hostPrefix(a netip.Addr) netip.Prefix {
	a = a.Unmap().WithZone("")
	return netip.PrefixFrom(a, a.BitLen())
}

// disjointKeys turns the key (or none) of each address and range into what the kernel must
// be given. It takes the longest matching MD5 key, so only addresses within a range that
// have another kind of protection are cut out of the range; TCP-AO keys must not overlap
// anything.
func disjointKeys(all map[netip.Prefix]lnKey) map[netip.Prefix]lnKey {
	out := map[netip.Prefix]lnKey{}
	for p, k := range all {
		if !k.isSet() {
			continue
		}
		var cut []netip.Prefix
		for q, x := range all {
			if q.Bits() > p.Bits() && p.Contains(q.Addr()) && (k.isAO() || x.isAO() || !x.isSet()) {
				cut = append(cut, q)
			}
		}
		for _, r := range subtractPrefixes(p, cut) {
			if _, ok := all[r]; r == p || !ok {
				out[r] = k
			}
		}
	}
	return out
}

// subtractPrefixes is p without the prefixes in cut.
func subtractPrefixes(p netip.Prefix, cut []netip.Prefix) []netip.Prefix {
	var in []netip.Prefix
	for _, c := range cut {
		if c.Bits() <= p.Bits() && c.Contains(p.Addr()) {
			return nil
		}
		if p.Contains(c.Addr()) {
			in = append(in, c)
		}
	}
	if len(in) == 0 {
		return []netip.Prefix{p}
	}
	low := netip.PrefixFrom(p.Addr(), p.Bits()+1)
	raw := p.Addr().AsSlice()
	raw[p.Bits()/8] |= 0x80 >> (p.Bits() % 8)
	a, _ := netip.AddrFromSlice(raw)
	return append(subtractPrefixes(low, in), subtractPrefixes(netip.PrefixFrom(a, p.Bits()+1), in)...)
}

// syncKeys brings the listener's keys in line with the neighbors.
func (b *BGP) syncKeys() {
	b.lis.mu.Lock()
	defer b.lis.mu.Unlock()
	if b.lis.ln != nil {
		b.lis.apply(b.wantKeys(), time.Now(), b.log)
	}
}

// retryKeys tries keys the kernel refused again: it may have been short of option memory.
func (b *BGP) retryKeys(ctx context.Context) {
	t := time.NewTicker(keyRetry)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		b.lis.mu.Lock()
		again := len(b.lis.failed) > 0
		b.lis.mu.Unlock()
		if again {
			b.syncKeys()
		}
	}
}

const keyRetry = 10 * time.Second

// keyFailure is why the listener does not have the key of a neighbor with an address.
func (b *BGP) keyFailure(a netip.Addr) string {
	b.lis.mu.Lock()
	defer b.lis.mu.Unlock()
	return b.lis.failed[hostPrefix(a)]
}

// rangeKey is the key a connection from inside a listen range needs.
func (b *BGP) rangeKey(ra netip.Addr) lnKey {
	b.pmu.RLock()
	defer b.pmu.RUnlock()
	lr, ok := b.cfg.listenRangeFor(ra)
	if !ok {
		return lnKey{}
	}
	n := b.cfg.effective(NeighborConfig{PeerGroup: lr.PeerGroup})
	return neighborKey(&n)
}

// inboundProblem says why connections a neighbor with a key opens are refused ("": they
// are not).
func (b *BGP) inboundProblem(p *Peer) string {
	k := neighborKey(&p.cfg)
	if !k.isSet() || p.dynamic != "" {
		return ""
	}
	l, at := &b.lis, hostPrefix(p.addr)
	if p.unnum != nil {
		l, at = &p.unnum.lis, linkLocals
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	switch {
	case l.ln == nil:
		return l.err
	case l.failed[at] != "":
		return l.failed[at]
	case l.held[at].k != k:
		return "another neighbor with this address has a different key"
	}
	return ""
}

// ---------------------------------------------------------------- accepting

// listenPort is the default instance's listening address, once it listens.
func (b *BGP) listenPort() (string, bool) {
	if !b.lis.listening() {
		return "", false
	}
	return b.cfg.Listen, true // not changed in place (bgpFixed)
}

// listenVRF keeps a VRF instance's listener: the VRF device may be created again, with
// another index, and the default instance starts to listen when it is ready.
func (b *BGP) listenVRF(ctx context.Context) {
	defer b.lis.close("")
	wait := 100 * time.Millisecond
	for {
		if b.vrfListenStep(ctx) {
			wait = time.Second
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
	}
}

// vrfListenStep opens the listener again if it is needed; done says nothing is left to be
// waited for closely.
func (b *BGP) vrfListenStep(ctx context.Context) (done bool) {
	addr, ok := b.listenVia.listenPort()
	idx := deviceIndex(b.vrf)
	l := &b.lis
	l.mu.Lock()
	defer l.mu.Unlock()
	switch {
	case !ok:
		l.closeLocked("the default instance is not listening yet")
		return false
	case idx == 0:
		l.closeLocked("not listening: the VRF device does not exist")
		return true
	}
	if l.ln != nil && l.index == idx {
		return true
	}
	was := l.err
	if err := l.open(ctx, &b.listenVia.socks, addr, b.vrf, idx, b.wantKeys(), b.log); err != nil {
		if l.err != was {
			b.log.Warn("not listening in the VRF: only connections this router opens are signed", "vrf", b.vrf, "addr", addr, "err", err)
		}
		return true
	}
	b.log.Info("listening", "vrf", b.vrf, "addr", addr)
	go b.serve(ctx, l, l.ln, func(_ net.Conn, ra netip.Addr) (*BGP, *Peer) { return b.vrfPeer(ra) })
	return true
}

// findPeer is the neighbor of a connection the default instance accepted, and its instance.
// A connection in a VRF that reached this socket belongs to the VRF's neighbors, then to
// leakedPeer.
func (b *BGP) findPeer(conn net.Conn, ra netip.Addr) (*BGP, *Peer) {
	return b.peerOn(connDevice(conn), ra)
}

// peerOn is findPeer for a connection on a socket bound to device ("": none).
func (b *BGP) peerOn(device string, ra netip.Addr) (*BGP, *Peer) {
	b.pmu.RLock()
	vrf := b.acceptVRF
	b.pmu.RUnlock()
	if vrf != nil {
		if p, ok := vrf(device, ra); ok {
			if p == nil {
				p = b.leakedPeer(ra)
			}
			if p == nil {
				return nil, nil
			}
			return p.bgp, p
		}
	}
	return b, b.neighborAt(ra)
}

// leakedPeer finds the default instance's neighbor for a connection that arrived in a VRF
// which has no neighbor with that address: a configured neighbor may be reached through the
// VRF ("nexthop-vrf"). It is never a listen range's, which would open the range to every VRF.
// The connection is verified against the listener that took it: that of a VRF does not hold
// the default instance's keys, so a neighbor with a key is refused there.
func (b *BGP) leakedPeer(ra netip.Addr) *Peer {
	if p := b.peerAt(ra); p != nil && p.dynamic == "" && p.unnum == nil {
		return p
	}
	return nil
}

// vrfPeer is findPeer for a connection a VRF's own listener accepted. The VRF's neighbors
// and listen ranges come before the default instance's, which may use the same addresses.
func (b *BGP) vrfPeer(ra netip.Addr) (*BGP, *Peer) {
	if p := b.neighborAt(ra); p != nil {
		return b, p
	}
	b.pmu.RLock()
	_, inRange := b.cfg.listenRangeFor(ra)
	b.pmu.RUnlock()
	if inRange {
		return b, nil
	}
	if p := b.listenVia.leakedPeer(ra); p != nil {
		return b.listenVia, p
	}
	return b, nil
}

// neighborAt finds the configured neighbor for a connection from ra.
func (b *BGP) neighborAt(ra netip.Addr) *Peer {
	if p := b.peerAt(ra); p != nil {
		return p
	}
	return b.ifPeer(ra)
}

// serve accepts connections until the listener is closed.
func (b *BGP) serve(ctx context.Context, l *bgpListener, ln net.Listener, find func(net.Conn, netip.Addr) (*BGP, *Peer)) {
	var backoff time.Duration
	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			// out of descriptors or memory: retry, but slower each time, as net/http does,
			// instead of spinning on the error and filling the log
			backoff = min(max(2*backoff, 5*time.Millisecond), time.Second)
			if backoff == time.Second || backoff == 5*time.Millisecond {
				b.log.Warn("accept", "err", err, "retry_in", backoff)
			}
			select {
			case <-ctx.Done():
				return
			case <-time.After(backoff):
			}
			continue
		}
		backoff = 0
		ra := conn.RemoteAddr().(*net.TCPAddr).AddrPort().Addr().Unmap()
		p, err := b.admitConn(ctx, l, conn, ra, find)
		if err != nil {
			b.log.Info("rejecting connection", "addr", ra, "reason", err)
			conn.Close()
			continue
		}
		if p.cfg.overlay() {
			if err := p.bgp.meshNow().intoTunnel(conn); err != nil {
				b.log.Info("rejecting connection", "addr", ra, "reason", err)
				conn.Close()
				continue
			}
		}
		if ttl, minTTL := bgpTTLs(&p.cfg); ttl != 0 || minTTL != 0 {
			if err := connTTLs(conn, ttl, minTTL); err != nil {
				b.log.Warn("ttl settings on incoming connection", "peer", ra, "err", err)
			}
		}
		go p.handleConn(conn, false)
	}
}

// admitConn finds the neighbor of an incoming connection and checks that it may connect.
func (b *BGP) admitConn(ctx context.Context, l *bgpListener, conn net.Conn, ra netip.Addr, find func(net.Conn, netip.Addr) (*BGP, *Peer)) (*Peer, error) {
	owner, p := find(conn, ra)
	now := time.Now()
	if p == nil && owner != nil {
		// a listen range; checked first, so that only a signed connection makes a neighbor
		if err := l.verify(conn, ra, owner.rangeKey(ra), now); err != nil {
			return nil, err
		}
		p = owner.dynamicPeer(ctx, ra)
	}
	if p == nil {
		return nil, errors.New("unconfigured peer")
	}
	if err := l.verify(conn, ra, neighborKey(&p.cfg), now); err != nil {
		return nil, err
	}
	if p.quiet() {
		if p.bgp.stopping.Load() {
			return nil, errors.New("this router is stopping")
		}
		if p.cfg.Shutdown {
			return nil, errors.New("neighbor shut down")
		}
		if p.noFamily {
			return nil, errors.New("neighbor not active in any address family")
		}
		return nil, errors.New("neighbor held off (flapping or maximum-prefix)")
	}
	if p.unnum != nil {
		if err := p.admit(ra, now); err != nil {
			return nil, fmt.Errorf("interface neighbor %s: %w", p.name(), err)
		}
	}
	return p, nil
}
