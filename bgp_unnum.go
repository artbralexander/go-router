package main

// BGP unnumbered: "neighbor IFNAME interface ..." is a neighbor known by the interface
// it is on. The session runs between the two routers' IPv6 link-local addresses, and
// IPv4 routes use them as next hops (RFC 8950), so the link needs no addresses.
//
//   - Identity. The same fe80:: address may be on several links, so such a neighbor is
//     never identified by its address. Its key in BGP.peers is fe80::%IFNAME (ifPeerKey),
//     which is no host's address and does not change when the neighbor's does.
//   - Discovery. The neighbor's address is the source of the router advertisements heard
//     on the interface (raTable). This router advertises itself the same way, with router
//     lifetime 0 so that no host takes it for a default gateway, unless the interface has
//     its own "ipv6 nd" advertisements, which are left alone.
//   - An interface neighbor needs a link with one other router. With several, no new
//     session starts (which one would be meant is not known) and the status says so; an
//     established session stays.
//
// See docs/routing.md#bgp-unnumbered.

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

var unnumBase = netip.MustParseAddr("fe80::")

// ifPeerKey is the key of the interface neighbor on ifname in BGP.peers.
func ifPeerKey(ifname string) netip.Addr { return unnumBase.WithZone(ifname) }

// peerName is how a neighbor is shown: the interface name of an interface neighbor, else
// the address.
func peerName(a netip.Addr) string {
	if a.Zone() != "" && a.WithZone("") == unnumBase {
		return a.Zone()
	}
	return a.String()
}

// key identifies the neighbor in a speaker.
func (n NeighborConfig) key() (netip.Addr, error) {
	if n.Interface {
		if err := validIfname(n.Address); err != nil {
			return netip.Addr{}, err
		}
		return ifPeerKey(n.Address), nil
	}
	a, err := netip.ParseAddr(n.Address)
	if err != nil {
		return netip.Addr{}, fmt.Errorf("bad neighbor address %q", n.Address)
	}
	return a.Unmap(), nil
}

// parsePeerName is the key of a neighbor named by an operator.
func parsePeerName(s string) (netip.Addr, error) {
	if a, err := netip.ParseAddr(s); err == nil {
		return a.Unmap(), nil
	}
	if err := validIfname(s); err != nil {
		return netip.Addr{}, fmt.Errorf("bad neighbor %q", s)
	}
	return ifPeerKey(s), nil
}

func (p *Peer) name() string { return peerName(p.addr) }

// checkInterfaceNeighbors validates the interface neighbors of one instance (vrf "" is
// the default). The interface itself may not exist yet.
func (c *Config) checkInterfaceNeighbors(vrf string, ns []NeighborConfig) error {
	seen := map[string]bool{}
	for _, n := range ns {
		if !n.Interface {
			if n.V6Only {
				return fmt.Errorf("neighbor %s: v6only applies to interface neighbors", n.Address)
			}
			continue
		}
		w := "neighbor " + n.Address
		if vrf != "" {
			w = "vrf " + vrf + ": " + w
		}
		_, addrErr := netip.ParseAddr(n.Address)
		switch {
		case validIfname(n.Address) != nil || addrErr == nil:
			return fmt.Errorf("%s: not an interface name", w)
		case n.Address == "lo" || loopbackRE.MatchString(n.Address):
			return fmt.Errorf("%s: a loopback interface has no neighbor", w)
		case seen[n.Address]:
			return fmt.Errorf("%s: configured twice", w)
		case n.LocalAddress != "":
			return fmt.Errorf("%s: update-source does not apply: the session uses the interface's link-local address", w)
		case n.EBGPMultihop > 1:
			return fmt.Errorf("%s: ebgp-multihop does not apply to an interface neighbor", w)
		case n.BFDMode == "multi-hop":
			return fmt.Errorf("%s: an interface neighbor uses single-hop bfd", w)
		case vrf != "" && n.PeerGroup != "":
			return fmt.Errorf("%s: peer groups are not available in a VRF", w)
		case n.meshPeer():
			return fmt.Errorf("%s: mesh sessions need an address", w)
		}
		if have := c.vrfOf(n.Address); have != vrf {
			in := func(v string) string {
				if v == "" {
					return "the default VRF"
				}
				return "VRF " + v
			}
			return fmt.Errorf("%s: the interface is in %s, the neighbor in %s", w, in(have), in(vrf))
		}
		seen[n.Address] = true
	}
	return nil
}

// interfaceNeighbors lists the interfaces with a BGP neighbor, in every VRF.
func (c *Config) interfaceNeighbors() (names []string) {
	if c.BGP == nil {
		return nil
	}
	ns := slices.Clone(c.BGP.Neighbors)
	for _, v := range c.VRFs {
		if v.BGP != nil {
			ns = append(ns, v.BGP.Neighbors...)
		}
	}
	for _, n := range ns {
		if n.Interface {
			names = append(names, n.Address)
		}
	}
	return names
}

// vppInterfaceNeighbors is interfaceNeighbors when VPP needs to know.
func (c *Config) vppInterfaceNeighbors() []string {
	if c.VPP == nil {
		return nil
	}
	return c.interfaceNeighbors()
}

// unnumberedSettings drops what a peer group or template may bring that has no meaning
// for an interface neighbor, and turns on what it needs.
func unnumberedSettings(n NeighborConfig) NeighborConfig {
	n.LocalAddress, n.EBGPMultihop, n.BFDMode = "", 0, ""
	n.WGOverlay, n.WGDiscovery, n.WGVPN = false, nil, nil
	n.ExtendedNextHop = true
	return n
}

// ---------------------------------------------------------------- routers on the link

const (
	raPeerInterval = 10 * time.Second // our advertisements
	raMinSpacing   = 3 * time.Second  // RFC 4861 MIN_DELAY_BETWEEN_RAS
	// a router stays known this long after its last advertisement: the longest interval
	// RFC 4861 allows, so that a neighbor that advertises rarely is not forgotten
	raPeerLife = 1800 * time.Second
	// with several routers known, each is asked for an advertisement (a solicitation)
	// and forgotten when it does not answer for this long: a neighbor that changed its
	// address is replaced, two real routers both remain
	raAmbiguous = 25 * time.Second
	raSolicit   = 4 * time.Second
)

// raTable is the routers heard on one link. It holds no locks and reads no clock.
type raTable struct {
	last      map[netip.Addr]time.Time
	solicits  int // sent since the link came up or since the last change
	solicitAt time.Time
}

// heard records an advertisement (or another sign of life) from a; new reports a router
// that was not known.
func (t *raTable) heard(a netip.Addr, now time.Time) (isNew bool) {
	if t.last == nil {
		t.last = map[netip.Addr]time.Time{}
	}
	_, known := t.last[a]
	if !known {
		if len(t.last) >= 16 {
			return false // someone is making addresses up; the link is ambiguous already
		}
		if len(t.last) > 0 {
			// give the routers known so far the time to answer the solicitation
			for k := range t.last {
				t.last[k] = now
			}
			t.solicits, t.solicitAt = 0, time.Time{}
		}
	}
	t.last[a] = now
	return !known
}

// expire forgets silent routers and reports whether any was.
func (t *raTable) expire(now time.Time) bool {
	life := raPeerLife
	if len(t.last) > 1 {
		life = raAmbiguous
	}
	n := len(t.last)
	for a, at := range t.last {
		if now.Sub(at) > life {
			delete(t.last, a)
		}
	}
	return len(t.last) != n
}

func (t *raTable) flush() { *t = raTable{} }

func (t *raTable) routers() []netip.Addr {
	out := make([]netip.Addr, 0, len(t.last))
	for a := range t.last {
		out = append(out, a)
	}
	slices.SortFunc(out, netip.Addr.Compare)
	return out
}

// solicit reports whether to send a router solicitation now: three while nobody is
// known (RFC 4861 6.3.7), and as long as several are.
func (t *raTable) solicit(now time.Time) bool {
	if len(t.last) == 1 || len(t.last) == 0 && t.solicits >= 3 || now.Sub(t.solicitAt) < raSolicit {
		return false
	}
	t.solicits++
	t.solicitAt = now
	return true
}

// raFrom checks a received ICMPv6 message: a router advertisement counts only with hop
// limit 255 (it cannot have crossed a router) and a link-local source (RFC 4861 6.1.2).
func raFrom(pkt []byte, src netip.Addr, hops int) (kind byte, ok bool) {
	if hops != 255 || len(pkt) < 8 || pkt[1] != 0 {
		return 0, false
	}
	switch pkt[0] {
	case 133: // router solicitation: from a host or router starting up
		return 133, true
	case 134:
		return 134, len(pkt) >= 16 && src.Is6() && src.IsLinkLocalUnicast()
	}
	return 0, false
}

func linkLayerOption(b []byte, mac net.HardwareAddr) []byte {
	if len(mac) == 6 {
		b = append(append(b, 1, 1), mac...) // source link-layer address
	}
	return b
}

// presenceRA is the advertisement that tells the neighbor our address and nothing else:
// router lifetime 0 (not a default router), no prefixes, no flags, hop limit unspecified.
func presenceRA(mac net.HardwareAddr) []byte {
	b := make([]byte, 16)
	b[0] = 134
	return linkLayerOption(b, mac)
}

func routerSolicit(mac net.HardwareAddr) []byte {
	b := make([]byte, 8)
	b[0] = 133
	return linkLayerOption(b, mac)
}

// ---------------------------------------------------------------- the interface

// ndLink is the state of an interface.
type ndLink struct {
	Index int
	Up    bool
	MAC   net.HardwareAddr
	LL    []netip.Addr // link-local addresses, without zone
}

// ndConn sends and receives router discovery on one interface.
type ndConn interface {
	// Send sends from src, and fails while src may not be used yet (duplicate
	// address detection).
	Send(src, dst netip.Addr, pkt []byte) error
	Recv(buf []byte) (n int, src netip.Addr, hops int, err error)
	Close() error
}

// ndBackend is the kernel's side; tests replace it.
type ndBackend interface {
	Link(ifname string) (ndLink, bool)
	Open(ifname string, index int) (ndConn, error)
}

// kernelND reads interfaces through the net package, at most about once a second for all
// interface neighbors together.
type kernelND struct {
	mu    sync.Mutex
	at    time.Time
	links map[string]ndLink
}

var realND = &kernelND{}

func (k *kernelND) Link(name string) (ndLink, bool) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if now := time.Now(); now.Sub(k.at) > 800*time.Millisecond {
		ifs, err := net.Interfaces()
		if err != nil {
			return ndLink{}, false
		}
		k.at, k.links = now, make(map[string]ndLink, len(ifs))
		for _, i := range ifs {
			k.links[i.Name] = ndLink{Index: i.Index, Up: i.Flags&net.FlagUp != 0 && i.Flags&net.FlagRunning != 0, MAC: i.HardwareAddr}
		}
	}
	l, ok := k.links[name]
	if !ok {
		return l, false
	}
	if addrs, err := (&net.Interface{Index: l.Index, Name: name}).Addrs(); err == nil {
		for _, a := range addrs {
			if ipn, ok := a.(*net.IPNet); ok {
				if ip, ok := netip.AddrFromSlice(ipn.IP); ok && ip.Is6() && !ip.Is4In6() && ip.IsLinkLocalUnicast() {
					l.LL = append(l.LL, ip)
				}
			}
		}
	}
	return l, true
}

func (*kernelND) Open(ifname string, index int) (ndConn, error) { return openNDSocket(ifname, index) }

// ---------------------------------------------------------------- the neighbor

var (
	errNoRouterYet = errors.New("waiting for a router advertisement from the neighbor")
	errKeyWait     = errors.New("the key for incoming connections is not in place")
)

// ifNeighbor is the discovery side of an interface neighbor.
type ifNeighbor struct {
	name string
	nd   ndBackend

	mu        sync.Mutex
	tab       raTable
	link      ndLink
	present   bool
	sockErr   string // why router discovery does not run
	raOther   bool   // the interface has its own "ipv6 nd" advertisements
	warned    string
	warnedKey netip.Addr
	keyed     netip.Addr // listener key installed for this address
	keyedAt   time.Time

	conn   ndConn
	sent   int
	sentAt time.Time
}

// remote is the neighbor's address, without zone, or why there is none.
func (n *ifNeighbor) remote() (netip.Addr, ndLink, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.remoteLocked()
}

func (n *ifNeighbor) remoteLocked() (netip.Addr, ndLink, error) {
	switch {
	case !n.present:
		return netip.Addr{}, n.link, fmt.Errorf("interface %s does not exist", n.name)
	case !n.link.Up:
		return netip.Addr{}, n.link, fmt.Errorf("interface %s is down", n.name)
	case len(n.link.LL) == 0:
		return netip.Addr{}, n.link, fmt.Errorf("interface %s has no IPv6 link-local address", n.name)
	}
	rs := n.tab.routers()
	switch len(rs) {
	case 0:
		if n.sockErr != "" {
			return netip.Addr{}, n.link, errors.New("router discovery: " + n.sockErr)
		}
		return netip.Addr{}, n.link, errNoRouterYet
	case 1:
		return rs[0], n.link, nil
	}
	return netip.Addr{}, n.link, ambiguousLink(n.name, rs)
}

func ambiguousLink(name string, rs []netip.Addr) error {
	var l []string
	for _, a := range rs {
		l = append(l, a.String())
	}
	return fmt.Errorf("%d routers on %s (%s): an interface neighbor needs a link with one other router", len(rs), name, strings.Join(l, ", "))
}

func newIfNeighbor(name string, nd ndBackend) *ifNeighbor {
	if nd == nil {
		nd = realND
	}
	return &ifNeighbor{name: name, nd: nd}
}

func (p *Peer) kickNow() {
	select {
	case p.kick <- struct{}{}:
	default:
	}
}

// discover runs router discovery for an interface neighbor until ctx ends.
func (p *Peer) discover(ctx context.Context) {
	n := p.unnum
	wake := make(chan struct{}, 1)
	stop := watchLinks(func(name string, _ bool) {
		if name == n.name {
			select {
			case wake <- struct{}{}:
			default:
			}
		}
	})
	defer stop()
	defer func() {
		n.mu.Lock()
		n.closeConn()
		n.mu.Unlock()
	}()
	t := time.NewTicker(time.Second)
	defer t.Stop()
	for {
		p.discoverStep(time.Now())
		select {
		case <-ctx.Done():
			return
		case <-wake:
		case <-t.C:
		}
	}
}

func (n *ifNeighbor) closeConn() {
	if n.conn != nil {
		n.conn.Close()
		n.conn = nil
	}
}

// discoverStep follows the interface and sends what is due.
func (p *Peer) discoverStep(now time.Time) {
	n, b := p.unnum, p.bgp
	link, ok := n.nd.Link(n.name)
	served := b.raServed != nil && b.raServed(n.name)

	n.mu.Lock()
	was, wasThere := n.link, n.present
	before, _, _ := n.remoteLocked()
	replaced := wasThere && (!ok || link.Index != was.Index)
	n.link, n.present, n.raOther = link, ok, served
	if replaced || !link.Up {
		n.tab.flush()
		n.closeConn()
		n.sent, n.sentAt = 0, time.Time{}
	}
	if ok && link.Up {
		if n.conn == nil {
			c, err := n.nd.Open(n.name, link.Index)
			if err != nil {
				n.sockErr = err.Error()
			} else {
				n.conn, n.sockErr = c, ""
				go p.hear(c)
			}
		}
		n.tab.expire(now)
		n.sendDue(now)
	}
	after, _, aerr := n.remoteLocked()
	ends := []int{}
	if replaced || wasThere && was.Up && !link.Up {
		ends = append(ends, was.Index)
	}
	n.warn(p, aerr)
	n.mu.Unlock()

	if len(ends) > 0 {
		p.linkLost(was.Index, replaced)
	}
	if ok {
		b.setLinkState(link.Index, link.Up)
	}
	p.checkLocal(link, ok)
	if after != before {
		if after.IsValid() {
			b.log.Info("interface neighbor found", "peer", p.name(), "address", after)
		}
		p.kickNow()
	}
}

// warn logs, once, that the link has several routers. Caller holds n.mu.
func (n *ifNeighbor) warn(p *Peer, err error) {
	msg := ""
	if len(n.tab.last) > 1 && err != nil {
		msg = err.Error()
	}
	if msg != "" && msg != n.warned {
		p.bgp.log.Warn("interface neighbor: "+msg, "peer", p.name())
	}
	n.warned = msg
}

// sendDue sends our advertisement and solicitations. Caller holds n.mu.
func (n *ifNeighbor) sendDue(now time.Time) {
	if n.conn == nil || len(n.link.LL) == 0 {
		return
	}
	src := n.link.LL[0]
	if !n.raOther {
		every := raPeerInterval
		if n.sent < 3 { // RFC 4861 6.2.4: the first few are sent faster
			every = raMinSpacing
		}
		if n.sent == 0 || now.Sub(n.sentAt) >= every {
			n.sendRA(now)
		}
	}
	if n.tab.solicit(now) {
		if err := n.conn.Send(src, allRoutersLL, routerSolicit(n.link.MAC)); err != nil {
			n.tab.solicits--
			n.tab.solicitAt = time.Time{}
		}
	}
}

var allRoutersLL = netip.MustParseAddr("ff02::2")

func (n *ifNeighbor) sendRA(now time.Time) {
	// an error is an address still being checked for duplicates: tried again next second
	if err := n.conn.Send(n.link.LL[0], allNodes, presenceRA(n.link.MAC)); err == nil {
		n.sent++
		n.sentAt = now
	}
}

// hear reads router discovery messages until the socket closes.
func (p *Peer) hear(c ndConn) {
	buf := make([]byte, 1500)
	for {
		l, src, hops, err := c.Recv(buf)
		if err != nil {
			return
		}
		p.heardND(c, buf[:l], src.WithZone(""), hops, time.Now())
	}
}

func (p *Peer) heardND(c ndConn, pkt []byte, src netip.Addr, hops int, now time.Time) {
	kind, ok := raFrom(pkt, src, hops)
	if !ok {
		return
	}
	n := p.unnum
	n.mu.Lock()
	if n.conn != c || slices.Contains(n.link.LL, src) {
		n.mu.Unlock() // an old socket, or our own packet
		return
	}
	if kind == 133 {
		if !n.raOther && len(n.link.LL) > 0 && now.Sub(n.sentAt) >= raMinSpacing {
			n.sendRA(now)
		}
		n.mu.Unlock()
		return
	}
	before, _, _ := n.remoteLocked()
	n.tab.heard(src, now)
	after, _, aerr := n.remoteLocked()
	n.warn(p, aerr)
	n.mu.Unlock()
	if after != before {
		if after.IsValid() {
			p.bgp.log.Info("interface neighbor found", "peer", p.name(), "address", after)
		}
		p.kickNow()
	}
}

// linkLost ends the sessions over a link that went down or away. gone: the interface no
// longer exists under that index, so nothing learned through it can be used again.
func (p *Peer) linkLost(index int, gone bool) {
	b := p.bgp
	b.setLinkState(index, false)
	b.pmu.RLock()
	keep := b.cfg.NoFastExternalFallover && !gone
	b.pmu.RUnlock()
	if keep {
		return
	}
	p.mu.Lock()
	var ss []*session
	for s := range p.sessions {
		if s.ifindex == index {
			ss = append(ss, s)
		}
	}
	p.mu.Unlock()
	for _, s := range ss {
		b.log.Info("interface down: resetting the interface neighbor", "peer", p.name(), "ifindex", index)
		s.conn.Close()
	}
}

// checkLocal resets a session whose own address has left the interface: the neighbor
// would keep sending to it until the hold time ends.
func (p *Peer) checkLocal(link ndLink, present bool) {
	if !present || !link.Up {
		return
	}
	p.mu.Lock()
	s := p.est
	p.mu.Unlock()
	if s != nil && s.ifindex == link.Index && !slices.Contains(link.LL, s.localAddr.WithZone("")) {
		p.bgp.log.Warn("our link-local address changed: resetting the session", "peer", p.name(), "was", s.localAddr)
		s.conn.Close()
	}
}

// admit decides on a connection from ra that arrived on the neighbor's interface.
func (p *Peer) admit(ra netip.Addr, now time.Time) error {
	ra = ra.WithZone("")
	if !ra.Is6() || !ra.IsLinkLocalUnicast() {
		return errors.New("not from a link-local address")
	}
	n := p.unnum
	n.mu.Lock()
	learned := false
	if n.present && n.link.Up && len(n.tab.last) == 0 {
		// it heard us first: a connection says who the neighbor is as well as an
		// advertisement does
		n.tab.heard(ra, now)
		learned = true
	}
	a, _, err := n.remoteLocked()
	keyed, at := n.keyed, n.keyedAt
	n.mu.Unlock()
	if learned {
		p.kickNow()
	}
	switch {
	case err != nil:
		return err
	case a != ra:
		return fmt.Errorf("the router on %s is %s, not %s", n.name, a, ra)
	}
	if p.cfg.Password != "" || p.cfg.TCPAO != nil {
		// The kernel checks signatures only while the listener has the key. A connection
		// made before that may be waiting unsigned: refuse for a moment after.
		if keyed != ra || now.Sub(at) < time.Second {
			return errKeyWait
		}
	}
	// the neighbor changed its address while the old session still waits for its hold time
	p.mu.Lock()
	old := p.est
	p.mu.Unlock()
	if old != nil && old.remoteAddr.WithZone("") != ra {
		p.bgp.log.Info("the neighbor has a new address: replacing the session", "peer", p.name(), "was", old.remoteAddr, "address", ra)
		old.close()
	}
	return nil
}

// ifPeer finds the interface neighbor for a connection from a link-local address: the
// zone is the interface it arrived on.
func (b *BGP) ifPeer(ra netip.Addr) *Peer {
	if !ra.Is6() || !ra.IsLinkLocalUnicast() || ra.Zone() == "" {
		return nil
	}
	return b.peerAt(ifPeerKey(zoneIface(ra.Zone())))
}

// zoneIface is the interface name of a zone, which is a number when the net package did
// not know the interface.
func zoneIface(zone string) string {
	if i, err := strconv.Atoi(zone); err == nil {
		if ifc, err := net.InterfaceByIndex(i); err == nil {
			return ifc.Name
		}
	}
	return zone
}

// ---------------------------------------------------------------- listener keys

// listenerKeys is the TCP MD5 and TCP-AO keys the listener holds for interface neighbors.
// The kernel selects a key by address alone (and VRF), so two links whose neighbors use
// one link-local address share it. When their keys differ the first one stays, and the
// other neighbor's incoming connections are refused: the session this router opens,
// which has its own socket and key, still works.
type listenerKeys struct {
	mu   sync.Mutex
	held map[netip.Addr]*heldKey
}

type heldKey struct {
	password string
	ao       *TCPAOConfig
	users    map[*Peer]bool
}

func (k *listenerKeys) acquire(ln net.Listener, a netip.Addr, p *Peer) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	if h := k.held[a]; h != nil {
		if h.password != p.cfg.Password || !jsonEqual(h.ao, p.cfg.TCPAO) {
			return errors.New("another interface neighbor with the same link-local address has a different key")
		}
		h.users[p] = true
		return nil
	}
	var err error
	if p.cfg.TCPAO != nil {
		err = listenerAO(ln, a, p.cfg.TCPAO, false)
	} else {
		err = listenerMD5(ln, a, p.cfg.Password)
	}
	if err != nil {
		return err
	}
	if k.held == nil {
		k.held = map[netip.Addr]*heldKey{}
	}
	k.held[a] = &heldKey{p.cfg.Password, p.cfg.TCPAO, map[*Peer]bool{p: true}}
	return nil
}

func (k *listenerKeys) release(ln net.Listener, a netip.Addr, p *Peer) {
	k.mu.Lock()
	defer k.mu.Unlock()
	h := k.held[a]
	if h == nil || !h.users[p] {
		return
	}
	if delete(h.users, p); len(h.users) > 0 {
		return
	}
	delete(k.held, a)
	if ln == nil {
		return
	}
	if h.ao != nil {
		_ = listenerAO(ln, a, h.ao, true)
	} else {
		_ = listenerMD5(ln, a, "")
	}
}

// acceptor is the instance whose listener takes this one's connections.
func (b *BGP) acceptor() *BGP {
	if b.listenVia != nil {
		return b.listenVia
	}
	return b
}

// syncKey keeps the listener's key at the neighbor's current address (zero: none).
func (p *Peer) syncKey(a netip.Addr) {
	if p.cfg.Password == "" && p.cfg.TCPAO == nil {
		return
	}
	n, via := p.unnum, p.bgp.acceptor()
	via.pmu.RLock()
	ln := via.ln
	via.pmu.RUnlock()
	n.mu.Lock()
	have := n.keyed
	n.mu.Unlock()
	if have == a || ln == nil && a.IsValid() {
		return
	}
	if have.IsValid() {
		via.lnKeys.release(ln, have, p)
	}
	got := netip.Addr{}
	if a.IsValid() {
		if err := via.lnKeys.acquire(ln, a, p); err != nil {
			n.mu.Lock()
			repeated := n.warnedKey == a
			n.warnedKey = a
			n.mu.Unlock()
			if !repeated {
				p.bgp.log.Warn("no key for incoming connections of the interface neighbor: only this router opens the session", "peer", p.name(), "address", a, "err", err)
			}
		} else {
			got = a
		}
	}
	n.mu.Lock()
	n.keyed, n.keyedAt = got, time.Now()
	n.mu.Unlock()
}

// ---------------------------------------------------------------- next hops

// setLinkState records whether the link behind an interface neighbor is up. Its
// link-local next hops have no connected route that would go away with the link, so the
// paths through it are taken out of (and back into) best path selection here.
func (b *BGP) setLinkState(index int, up bool) {
	if index <= 0 {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.linkDown[index] == !up {
		return
	}
	if up {
		delete(b.linkDown, index)
	} else {
		if b.linkDown == nil {
			b.linkDown = map[int]bool{}
		}
		b.linkDown[index] = true
	}
	var again []nlri
	for n, d := range b.dests {
		if n.Fam != famIPv4 && n.Fam != famIPv6 {
			continue
		}
		for _, x := range d.paths {
			if x.src != nil && x.src.peer.unnum != nil && x.src.ifindex == index {
				again = append(again, n)
				break
			}
		}
	}
	for _, n := range again {
		b.recompute(n)
	}
}

// UnnumberedStatus is what the neighbor status adds for an interface neighbor.
type UnnumberedStatus struct {
	Address   string   `json:"address,omitempty"`          // the neighbor's link-local address
	Local     string   `json:"local,omitempty"`            // ours, of the session
	Routers   []string `json:"routers,omitempty"`          // routers heard on the link
	Problem   string   `json:"problem,omitempty"`          // why no session can start
	OwnRA     bool     `json:"own_ra,omitempty"`           // we advertise with router lifetime 0
	SilentRA  bool     `json:"configured_ra,omitempty"`    // the interface's own "ipv6 nd" does
	ExtendNH  bool     `json:"extended_nexthop,omitempty"` // negotiated
	NoKeyedIn bool     `json:"no_incoming_key,omitempty"`  // see listenerKeys
}

// unnumStatus is nil for a neighbor with an address. Caller holds p.mu.
func (p *Peer) unnumStatus() *UnnumberedStatus {
	n := p.unnum
	if n == nil {
		return nil
	}
	st := &UnnumberedStatus{}
	if s := p.est; s != nil {
		st.Address, st.Local, st.ExtendNH = s.remoteAddr.WithZone("").String(), s.localAddr.WithZone("").String(), s.extNH
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	a, _, err := n.remoteLocked()
	if st.Address == "" && a.IsValid() {
		st.Address = a.String()
	}
	if err != nil {
		st.Problem = err.Error()
	}
	for _, r := range n.tab.routers() {
		st.Routers = append(st.Routers, r.String())
	}
	st.OwnRA, st.SilentRA = !n.raOther, n.raOther
	st.NoKeyedIn = a.IsValid() && (p.cfg.Password != "" || p.cfg.TCPAO != nil) && n.keyed != a
	return st
}

// setRAIfaces publishes which interfaces have their own router advertisements.
func (r *Router) setRAIfaces(c *RAConfig) {
	if c == nil {
		r.raIfaces.Store(nil)
		return
	}
	var l []string
	for _, i := range c.Interfaces {
		l = append(l, i.Name)
	}
	r.raIfaces.Store(&l)
}

// vrfBGPBFD lets the BFD sockets, which are in no VRF, take the packets of a VRF's
// neighbors.
func (r *Router) vrfBGPBFD(v *VRFConfig) {
	if v.BGP == nil || !slices.ContainsFunc(v.BGP.Neighbors, func(n NeighborConfig) bool { return n.BFD }) {
		return
	}
	if err := writeSysctl("net/ipv4/udp_l3mdev_accept", "1"); err != nil {
		slog.Warn("sysctl", "key", "net/ipv4/udp_l3mdev_accept", "err", err)
	}
}

// raServes reports whether the interface has its own router advertisements.
func (r *Router) raServes(ifname string) bool {
	c := r.raIfaces.Load()
	return c != nil && slices.Contains(*c, ifname)
}

// ---------------------------------------------------------------- the session

// unnumBFD is the BFD session of an interface neighbor, which follows its address.
type unnumBFD struct {
	to     netip.Addr
	cancel func()
}

func (u *unnumBFD) stop() {
	if u.cancel != nil {
		u.cancel()
	}
	*u = unnumBFD{}
}

// watch moves the BFD session to address a. It is single-hop on the interface, whatever
// the kind of BGP session: the neighbor is on the link.
func (u *unnumBFD) watch(p *Peer, a netip.Addr) {
	e := p.bgp.bfd
	if e == nil || !p.cfg.BFD || u.to == a {
		return
	}
	k := bfdKey{a, netip.Addr{}, p.unnum.name, false}
	p.mu.Lock()
	p.bfdKeys = []bfdKey{k}
	p.mu.Unlock()
	old := *u
	*u = unnumBFD{a, e.Watch(k.peer, k.local, k.iface, false, p.cfg.BFDProfile, p.bfdReset)}
	old.stop()
}

// unnumTarget is where to connect for an interface neighbor: its address, with the
// interface as a number (the net package remembers names for a minute, too long when an
// interface is created again), and the device to bind to.
func (p *Peer) unnumTarget(bfd *unnumBFD, idle bool) (netip.Addr, string, bool) {
	a, link, err := p.unnum.remote()
	if err != nil {
		if idle {
			p.mu.Lock()
			p.state, p.lastError = "Idle", keepShutdownText(p.lastError, err.Error())
			p.mu.Unlock()
		}
		return p.addr, p.unnum.name, false
	}
	p.syncKey(a)
	bfd.watch(p, a)
	return a.WithZone(strconv.Itoa(link.Index)), p.unnum.name, true
}

// localAddrsOn returns the first IPv4 address and global IPv6 address of an interface
// (by name or number), and its index.
func localAddrsOn(zone string) (v4, v6 netip.Addr, idx int) {
	ifc, err := net.InterfaceByName(zone)
	if err != nil {
		if i, e := strconv.Atoi(zone); e == nil {
			ifc, err = net.InterfaceByIndex(i)
		}
	}
	if err != nil {
		return
	}
	addrs, _ := ifc.Addrs()
	for _, x := range addrs {
		if ipn, ok := x.(*net.IPNet); ok {
			if ip, ok := netip.AddrFromSlice(ipn.IP); ok && ip.Unmap().Is4() && !ip.Unmap().IsLoopback() && !v4.IsValid() {
				v4 = ip.Unmap()
			}
		}
	}
	if g, _ := ipv6Addrs(addrs); len(g) > 0 {
		v6 = g[0].Addr()
	}
	return v4, v6, ifc.Index
}
