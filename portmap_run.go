package main

// The port mapping server: sockets on each inside interface, who may use them, the
// choice of the outside address, and what is told to the clients when it changes.
//
// All sockets are bound to their inside interface, so a request from the outside or
// from another VRF does not reach them, whatever the firewall says. Of what arrives,
// only packets with a source on the interface's own subnets are looked at: an answer
// can only go to a neighbor, and a mapping can only lead to one.

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"net"
	"net/http"
	"net/netip"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	pmTick       = 2 * time.Second
	ssdpInterval = 600 * time.Second // between announcements; they are valid for ssdpMaxAge
	pmBurst      = 60                // requests of one host at once
	pmRate       = 20                // and a second
	pmMaxHosts   = 4096              // rate limiters kept
	ssdpMaxWait  = 64                // searches waiting for their answer
)

// pmIfInfo is an interface as the kernel has it.
type pmIfInfo struct {
	Index int
	Up    bool
	Addrs []netip.Prefix
}

// pmEnv is the router around the server; tests replace it.
type pmEnv struct {
	iface   func(name string) (pmIfInfo, error)
	outside func(r pmRealmPlan, now string) (iface string, addr netip.Addr)
	// group tells about VRRP and HSRP on an interface: standby when it has groups and
	// is active in none of them, and the virtual addresses it is active for
	group     func(name string) (standby bool, vips []netip.Addr)
	traffic   func(name string) (rx, tx [2]uint64)
	listenPMP func(name string, v6 bool) (net.PacketConn, error)
	listenSD  func(name string, index int, v6 bool) (net.PacketConn, error)
	listenTCP func(name string, port int, v6 bool) (net.Listener, error)
	dial      func(ctx context.Context, name string, to netip.AddrPort) (net.Conn, error)
}

type pmServerStats struct {
	NATPMP      uint64 `json:"nat_pmp"`      // datagrams answered on port 5351, NAT-PMP
	PCP         uint64 `json:"pcp"`          // and PCP
	Searches    uint64 `json:"searches"`     // SSDP
	HTTP        uint64 `json:"http"`         // UPnP requests
	HTTPRefused uint64 `json:"http_refused"` // with a Host or Origin that is not a control point's
	OffLink     uint64 `json:"off_link"`     // the source is not a host of the interface's subnets
	Limited     uint64 `json:"rate_limited"`
}

// pmLink is an inside interface.
type pmLink struct {
	name    string
	vrf     string
	info    pmIfInfo
	vips    []netip.Addr
	standby bool
	reason  string // why it does not listen
	http    int    // the port it listens on
	want    string // what its sockets were opened for
	stops   []func()
	pmp     map[bool]net.PacketConn // by IPv6
	ssdp    map[bool]net.PacketConn
	alive   time.Time // next announcement
	early   int       // announcements still to be repeated soon
}

type pmServer struct {
	eng    *pmEngine
	env    pmEnv
	now    func() time.Time
	limit  *pmLimiter
	gena   *genaTable
	boot   uint32
	wake   chan struct{}
	waits  chan struct{} // SSDP answers waiting
	bye    atomic.Bool   // the feature goes, not only this process
	saving atomic.Bool

	mu      sync.Mutex
	set     *pmSettings
	links   map[string]*pmLink
	upSince map[string]time.Time
	changed map[string]bool // tables whose clients have news; true: announce the epoch
	stats   pmServerStats
	ctx     context.Context
}

func newPMServer(e *pmEngine, env pmEnv) *pmServer {
	s := &pmServer{eng: e, env: env, now: time.Now, limit: &pmLimiter{}, boot: uint32(time.Now().Unix() & 0x7fffffff),
		wake: make(chan struct{}, 1), waits: make(chan struct{}, ssdpMaxWait), links: map[string]*pmLink{}, upSince: map[string]time.Time{}, changed: map[string]bool{}, ctx: context.Background()}
	s.gena = newGENA(env.dial)
	e.notify = s.note
	return s
}

// note is called by the engine: it only leaves word.
func (s *pmServer) note(vrf string, reset bool) {
	s.mu.Lock()
	s.changed[vrf] = s.changed[vrf] || reset
	s.mu.Unlock()
	s.poke()
}

func (s *pmServer) poke() {
	select {
	case s.wake <- struct{}{}:
	default:
	}
}

func (s *pmServer) count(f func(*pmServerStats)) {
	s.mu.Lock()
	f(&s.stats)
	s.mu.Unlock()
}

// configure takes new settings; the sockets follow at the next look.
func (s *pmServer) configure(set *pmSettings) {
	s.mu.Lock()
	s.set = set
	s.mu.Unlock()
	s.poke()
}

// idle is why the settings in use leave an interface alone.
func (s *pmServer) idle(iface string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.set == nil {
		return ""
	}
	return s.set.plan.Idle[iface]
}

// Run keeps everything in step until ctx ends.
func (s *pmServer) Run(ctx context.Context) error {
	s.mu.Lock()
	s.ctx = ctx
	s.mu.Unlock()
	defer s.close()
	t := time.NewTicker(pmTick)
	defer t.Stop()
	for {
		s.refresh()
		select {
		case <-ctx.Done():
			return nil
		case <-t.C:
		case <-s.wake:
		}
	}
}

// close closes the sockets and waits for their loops.
func (s *pmServer) close() {
	s.mu.Lock()
	links := s.links
	s.links = map[string]*pmLink{}
	s.mu.Unlock()
	for _, l := range links {
		if s.bye.Load() {
			s.announce(l, "ssdp:byebye")
		}
		s.shut(l)
	}
	s.eng.save()
}

// shut closes the sockets of an interface and waits for their loops.
func (s *pmServer) shut(l *pmLink) {
	s.mu.Lock()
	stops := l.stops
	l.stops, l.want, l.pmp, l.ssdp = nil, "", nil, nil
	s.mu.Unlock()
	for _, f := range slices.Backward(stops) {
		f()
	}
}

// refresh looks at the interfaces and makes sockets, outside addresses, leases and the
// state file follow.
func (s *pmServer) refresh() {
	s.mu.Lock()
	set := s.set
	s.mu.Unlock()
	if set == nil {
		return
	}
	now := s.now()
	for _, r := range set.plan.Realms {
		cur, _, _ := s.eng.outside(r.VRF)
		iface, addr := s.env.outside(r, cur.Iface)
		if err := s.eng.setOutside(r.VRF, iface, addr); err != nil {
			slog.Error("port mapping: rules not loaded", "err", err)
		}
		s.mu.Lock()
		if !addr.IsValid() {
			delete(s.upSince, r.VRF)
		} else if s.upSince[r.VRF].IsZero() || cur.Addr != addr {
			s.upSince[r.VRF] = now
		}
		s.mu.Unlock()
	}
	s.refreshLinks(set, now)
	s.eng.expire(s.onLink)
	s.gena.drop(func(x *genaSub) bool {
		_, _, ok := s.peerOf(x.peer.Iface, x.peer.Host)
		return !ok || !set.conf.speaks("upnp")
	})
	s.tell(set)
	if s.saving.CompareAndSwap(false, true) { // a slow disk must not hold up the leases
		go func() {
			defer s.saving.Store(false)
			s.eng.save()
		}()
	}
}

// refreshLinks opens and closes sockets.
func (s *pmServer) refreshLinks(set *pmSettings, now time.Time) {
	want := map[string]string{} // interface to VRF
	for _, r := range set.plan.Realms {
		for _, n := range r.In {
			want[n] = r.VRF
		}
	}
	s.mu.Lock()
	var gone []*pmLink
	for n, l := range s.links {
		if v, ok := want[n]; !ok || v != l.vrf {
			gone = append(gone, l)
			delete(s.links, n)
		}
	}
	s.mu.Unlock()
	for _, l := range gone {
		s.announce(l, "ssdp:byebye")
		s.shut(l)
	}
	for n, vrf := range want {
		s.mu.Lock()
		l := s.links[n]
		if l == nil {
			l = &pmLink{name: n, vrf: vrf}
			s.links[n] = l
		}
		s.mu.Unlock()
		info, err := s.env.iface(n)
		standby, vips := s.env.group(n)
		reason := ""
		switch {
		case err != nil:
			reason = "the interface does not exist"
		case !info.Up:
			reason = "the interface is down"
		case standby:
			reason = "the other router of its VRRP or HSRP group is active"
		}
		key := ""
		if reason == "" {
			key = fmt.Sprint(info.Index, set.conf.Protocols, set.conf.Pinholes, set.conf.httpPort())
		}
		s.mu.Lock()
		same := l.want == key && l.reason == ""
		before, was := l.info.Addrs, l.reason
		if err != nil {
			info.Addrs = before // its hosts may come back with it
		}
		l.info, l.standby, l.vips = info, standby, vips
		s.mu.Unlock()
		opened := ""
		if !same || key == "" {
			if key == "" && standby {
				s.announce(l, "ssdp:byebye")
			}
			s.shut(l)
			if key != "" {
				if err := s.open(l, set, info); err != nil {
					s.shut(l)
					reason = err.Error()
					if was != reason {
						slog.Warn("port mapping: cannot listen", "interface", n, "err", err)
					}
				} else {
					opened = key
					l.alive, l.early = now, 2
				}
			}
			s.mu.Lock()
			l.reason, l.want = reason, opened
			s.mu.Unlock()
		} else if !slices.Equal(before, info.Addrs) {
			l.alive = now // the description is somewhere else
		}
		if l.want != "" && !now.Before(l.alive) {
			s.announce(l, "ssdp:alive")
			l.alive = now.Add(ssdpInterval + rand.N(60*time.Second))
			if l.early > 0 {
				l.early--
				l.alive = now.Add(3 * time.Second)
			}
		}
	}
}

// open opens the sockets of an interface.
func (s *pmServer) open(l *pmLink, set *pmSettings, info pmIfInfo) error {
	fams := []bool{false}
	if set.conf.Pinholes {
		fams = append(fams, true)
	}
	pmp, ssdp := map[bool]net.PacketConn{}, map[bool]net.PacketConn{}
	loop := func(c net.PacketConn, f func(net.PacketConn, []byte, net.Addr)) {
		done := make(chan struct{})
		go func() {
			defer close(done)
			buf := make([]byte, ssdpMaxLen+1)
			for {
				n, from, err := c.ReadFrom(buf)
				if errors.Is(err, net.ErrClosed) {
					return
				}
				if err != nil {
					slog.Debug("port mapping: receive", "interface", l.name, "err", err)
					s.lost(l.name)
					return
				}
				f(c, buf[:n], from)
			}
		}()
		l.stops = append(l.stops, func() { c.Close(); <-done })
	}
	if set.conf.speaks("nat-pmp") || set.conf.speaks("pcp") {
		for _, v6 := range fams {
			c, err := s.env.listenPMP(l.name, v6)
			if err != nil {
				return fmt.Errorf("udp port %d: %w", pmUDPPort, err)
			}
			pmp[v6] = c
			loop(c, func(c net.PacketConn, b []byte, from net.Addr) { s.servePMP(l.name, c, b, from) })
		}
	}
	if set.conf.speaks("upnp") {
		lis, err := s.env.listenTCP(l.name, set.conf.httpPort(), set.conf.Pinholes)
		if err != nil {
			return fmt.Errorf("tcp port %d: %w", set.conf.httpPort(), err)
		}
		l.stops = append(l.stops, s.serveIGD(l.name, lis))
		for _, v6 := range fams {
			c, err := s.env.listenSD(l.name, info.Index, v6)
			if err != nil {
				return fmt.Errorf("udp port %d: %w", ssdpPort, err)
			}
			ssdp[v6] = c
			loop(c, func(c net.PacketConn, b []byte, from net.Addr) { s.serveSSDP(l.name, c, b, from) })
		}
	}
	s.mu.Lock()
	l.pmp, l.ssdp, l.http = pmp, ssdp, set.conf.httpPort()
	s.mu.Unlock()
	return nil
}

// lost has the sockets of an interface opened again at the next look.
func (s *pmServer) lost(iface string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if l := s.links[iface]; l != nil && l.reason == "" {
		l.reason = "its sockets are opened again"
	}
}

// ---------------------------------------------------------------- who asks

// onNet tells whether an address is a host's on one of the prefixes, not the router's.
func (i pmIfInfo) onNet(a netip.Addr) bool {
	ok := false
	for _, p := range i.Addrs {
		if p.Addr() == a {
			return false
		}
		if !p.Contains(a) {
			continue
		}
		if a.Is4() && p.Bits() < 31 && (a == p.Masked().Addr() || a == lastAddr(p)) {
			return false // the network and broadcast addresses
		}
		ok = true
	}
	return ok
}

// onLink answers true when it cannot tell.
func (s *pmServer) onLink(iface string, host netip.Addr) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	l := s.links[iface]
	if l == nil || !l.info.Up || !slices.ContainsFunc(l.info.Addrs, func(p netip.Prefix) bool { return p.Addr().Is4() == host.Is4() }) {
		return true
	}
	return l.info.onNet(host) && !slices.Contains(l.vips, host)
}

// peerOf admits a host: one that is on a subnet of the inside interface, by an address
// that can be reached.
func (s *pmServer) peerOf(iface string, host netip.Addr) (pmPeer, *pmSettings, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	l, set := s.links[iface], s.set
	if l == nil || set == nil || l.standby || !host.IsValid() || !host.IsGlobalUnicast() || host.Is6() && (host.IsPrivate() || !set.conf.Pinholes) ||
		!l.info.onNet(host) || slices.Contains(l.vips, host) {
		return pmPeer{}, nil, false
	}
	return pmPeer{VRF: l.vrf, Iface: iface, Host: host}, set, true
}

func (s *pmServer) hostFor(p pmPeer, set *pmSettings) *igdHost {
	h := &igdHost{eng: s.eng, set: set, peer: p, uuid: s.eng.id(), version: set.conf.version(), traffic: s.env.traffic}
	s.mu.Lock()
	if t := s.upSince[p.VRF]; !t.IsZero() {
		h.up = s.now().Sub(t)
	}
	s.mu.Unlock()
	return h
}

// ---------------------------------------------------------------- NAT-PMP, PCP, SSDP

func (s *pmServer) servePMP(iface string, c net.PacketConn, b []byte, from net.Addr) {
	src := connAddr(from)
	peer, set, ok := s.peerOf(iface, src)
	if !ok {
		s.count(func(c *pmServerStats) { c.OffLink++ })
		return
	}
	if !s.limit.allow(src, s.now()) {
		s.count(func(c *pmServerStats) { c.Limited++ })
		return
	}
	out := (&pmpHandler{eng: s.eng, set: set, peer: peer}).answer(b)
	if out == nil {
		return
	}
	s.count(func(c *pmServerStats) {
		if b[0] == 0 {
			c.NATPMP++
		} else {
			c.PCP++
		}
	})
	_, _ = c.WriteTo(out, from)
}

// location is the URL of the description for a host: by the router's address on the
// host's own subnet, the virtual one when there is one.
func (l *pmLink) location(host netip.Addr) string {
	var at netip.Addr
	for _, p := range l.info.Addrs {
		a := p.Addr()
		if host.Is6() {
			if a.Is6() && a.IsGlobalUnicast() && !a.IsPrivate() && (!at.IsValid() || p.Contains(host)) {
				at = a
			}
		} else if a.Is4() && p.Contains(host) {
			if !at.IsValid() {
				at = a
			}
			for _, v := range l.vips {
				if p.Contains(v) {
					at = v
				}
			}
		}
	}
	if !at.IsValid() {
		return ""
	}
	return "http://" + netip.AddrPortFrom(at, uint16(l.http)).String() + "/igd.xml"
}

func (s *pmServer) serveSSDP(iface string, c net.PacketConn, b []byte, from net.Addr) {
	q, ok := parseSSDP(b)
	if !ok {
		return // an announcement of another device, mostly
	}
	src := connAddr(from)
	s.mu.Lock()
	l, set := s.links[iface], s.set
	if l == nil || set == nil || l.standby {
		s.mu.Unlock()
		return
	}
	on := l.info.onNet(src) && !src.IsMulticast()
	if src.Is6() && (!set.conf.Pinholes || !src.IsLinkLocalUnicast() && src.IsPrivate()) {
		on = false
	}
	where := l.location(src)
	s.mu.Unlock()
	if !on {
		s.count(func(c *pmServerStats) { c.OffLink++ })
		return
	}
	// a search for link-local addresses only cannot be matched with an IPv6 access list
	if where == "" || !src.IsLinkLocalUnicast() && !set.mayAsk(src) {
		return
	}
	if !s.limit.allow(src, s.now()) {
		s.count(func(c *pmServerStats) { c.Limited++ })
		return
	}
	version := set.conf.version()
	hits := ssdpMatch(ssdpTargets(igdTree(version, set.conf.Pinholes), version, s.eng.id()), q.ST)
	if len(hits) == 0 {
		return
	}
	s.count(func(c *pmServerStats) { c.Searches++ })
	select {
	case s.waits <- struct{}{}:
	default:
		return
	}
	var wait time.Duration
	if q.MX > 0 { // spread, but early: clients give up before MX
		wait = rand.N(min(time.Duration(q.MX)*time.Second/2, 500*time.Millisecond))
	}
	time.AfterFunc(wait, func() {
		defer func() { <-s.waits }()
		for _, t := range hits {
			if _, err := c.WriteTo(ssdpAnswer(t, where, s.boot, s.now()), from); err != nil {
				return
			}
		}
	})
}

// announce sends the announcements of the device on an interface.
func (s *pmServer) announce(l *pmLink, kind string) {
	s.mu.Lock()
	set, conns := s.set, l.ssdp
	info := l.info
	s.mu.Unlock()
	if set == nil {
		return
	}
	version := set.conf.version()
	for v6, c := range conns {
		group, where := ssdpGroup4, ""
		if v6 {
			group = ssdpGroup6
		}
		for _, p := range info.Addrs {
			if p.Addr().Is6() == v6 && where == "" {
				where = l.location(p.Addr())
			}
		}
		if where == "" {
			continue
		}
		for _, t := range ssdpTargets(igdTree(version, set.conf.Pinholes), version, s.eng.id()) {
			if _, err := c.WriteTo(ssdpNotify(t, kind, group.String(), where, s.boot), net.UDPAddrFromAddrPort(group)); err != nil {
				slog.Debug("port mapping: announcement", "interface", l.name, "err", err)
				break
			}
		}
	}
}

// tell sends the news to the clients: UPnP events to the subscribers, and when the
// outside address changed the announcements of NAT-PMP and PCP, ten times with growing
// pauses (RFC 6886 section 3.2.1, RFC 6887 section 14.1.3).
func (s *pmServer) tell(set *pmSettings) {
	s.mu.Lock()
	news := s.changed
	s.changed = map[string]bool{}
	ctx := s.ctx
	s.mu.Unlock()
	for vrf, reset := range news {
		for _, sub := range s.gena.list(vrf, s.now()) {
			s.gena.send(sub, s.hostFor(sub.peer, set).events(sub.service))
		}
		if reset {
			go s.announceEpoch(ctx, vrf)
		}
	}
}

func (s *pmServer) announceEpoch(ctx context.Context, vrf string) {
	start, _, _ := s.eng.outside(vrf)
	for i, wait := 0, 250*time.Millisecond; i < 10; i, wait = i+1, wait*2 {
		o, sec, ok := s.eng.outside(vrf)
		if !ok || !o.Epoch.Equal(start.Epoch) {
			return // the next change announces itself
		}
		s.mu.Lock()
		set := s.set
		var conns []struct {
			v6 bool
			c  net.PacketConn
		}
		for _, l := range s.links {
			if l.vrf == vrf && !l.standby {
				for v6, c := range l.pmp {
					conns = append(conns, struct {
						v6 bool
						c  net.PacketConn
					}{v6, c})
				}
			}
		}
		s.mu.Unlock()
		for _, x := range conns {
			to := net.UDPAddrFromAddrPort(netip.AddrPortFrom(netip.AddrFrom4([4]byte{224, 0, 0, 1}), pmClientPort))
			if x.v6 {
				to = net.UDPAddrFromAddrPort(netip.AddrPortFrom(netip.IPv6LinkLocalAllNodes(), pmClientPort))
			}
			if set.conf.speaks("nat-pmp") && !x.v6 && !set.cgnIn(vrf) { // else each host has its own address
				_, _ = x.c.WriteTo(natpmpAddress(o.Addr, sec), to)
			}
			if set.conf.speaks("pcp") {
				_, _ = x.c.WriteTo(pcpAnswerHeader(pcpAnnounce, pcpSuccess, 0, sec), to)
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
	}
}

// ---------------------------------------------------------------- limits

// pmLimiter lets each host send a burst, and then pmRate requests a second.
type pmLimiter struct {
	mu    sync.Mutex
	hosts map[netip.Addr]*pmBucket
}

type pmBucket struct {
	left float64
	at   time.Time
}

func (l *pmLimiter) allow(a netip.Addr, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	b := l.hosts[a]
	if b == nil {
		if l.hosts == nil {
			l.hosts = map[netip.Addr]*pmBucket{}
		}
		if len(l.hosts) >= pmMaxHosts {
			for k, x := range l.hosts {
				if now.Sub(x.at) > pmBurst/pmRate*time.Second { // full again
					delete(l.hosts, k)
				}
			}
			if len(l.hosts) >= pmMaxHosts {
				return false
			}
		}
		b = &pmBucket{left: pmBurst, at: now}
		l.hosts[a] = b
	}
	b.left = min(pmBurst, b.left+max(0, now.Sub(b.at).Seconds())*pmRate)
	b.at = now
	if b.left < 1 {
		return false
	}
	b.left--
	return true
}

// ---------------------------------------------------------------- the router

// pmIfaceInfo reads an interface's index, state and addresses.
func pmIfaceInfo(name string) (pmIfInfo, error) {
	ifc, err := net.InterfaceByName(name)
	if err != nil {
		return pmIfInfo{}, err
	}
	i := pmIfInfo{Index: ifc.Index, Up: ifc.Flags&net.FlagUp != 0}
	as, err := ifc.Addrs()
	if err != nil {
		return i, err
	}
	for _, a := range as {
		if n, ok := a.(*net.IPNet); ok {
			if p, err := netip.ParsePrefix(n.String()); err == nil {
				i.Addrs = append(i.Addrs, netip.PrefixFrom(p.Addr().Unmap(), p.Bits()))
			}
		}
	}
	return i, nil
}

// pmChooseOutside picks the outside interface of a table: the one the default route
// leaves by, the current one while it is among them; without such a route the current
// one, and then the first with an address.
func pmChooseOutside(r pmRealmPlan, now string, def []string, addr func(string) netip.Addr) (string, netip.Addr) {
	order := r.Out
	if now != "" && slices.Contains(r.Out, now) {
		order = append([]string{now}, r.Out...)
	}
	for _, routed := range []bool{true, false} {
		if !routed { // the default route leads to a provider that translates
			for _, n := range r.Shared {
				if slices.Contains(def, n) {
					return n, netip.Addr{}
				}
			}
		}
		for _, n := range order {
			if routed && !slices.Contains(def, n) {
				continue
			}
			if a := addr(n); a.IsValid() {
				return n, a
			}
		}
	}
	if len(r.Shared) > 0 {
		return r.Shared[0], netip.Addr{}
	}
	return "", netip.Addr{}
}

// pmOutsideOf looks for the outside of a table. On an interface with a virtual address
// that is active here, that address: it moves to the other router with the connections.
func (r *Router) pmOutsideOf(p pmRealmPlan, now string) (string, netip.Addr) {
	var def []string
	if m := r.ribOf(p.VRF); m != nil {
		if rt, ok := m.selectedExact(netip.PrefixFrom(netip.IPv4Unspecified(), 0)); ok && rt.Type == "" {
			for _, x := range rt.paths() {
				i := x.Ifindex
				if i == 0 && x.Addr.IsValid() {
					i, _ = m.ConnectedIfindex(x.Addr)
				}
				if ifc, err := net.InterfaceByIndex(i); err == nil {
					def = append(def, ifc.Name)
				}
			}
		}
	}
	return pmChooseOutside(p, now, def, func(n string) netip.Addr {
		i, err := pmIfaceInfo(n)
		if err != nil || !i.Up {
			return netip.Addr{}
		}
		_, vips := r.pmGroups(n)
		for _, v := range vips {
			if v.Is4() && v.IsGlobalUnicast() {
				return v
			}
		}
		for _, a := range i.Addrs {
			if a.Addr().Is4() && a.Addr().IsGlobalUnicast() {
				return a.Addr()
			}
		}
		return netip.Addr{}
	})
}

// pmGroupState reads VRRP and HSRP on an interface.
func pmGroupState(all []VRRPStatus, iface string) (standby bool, vips []netip.Addr) {
	groups, active := 0, 0
	for _, g := range all {
		if g.Interface != iface || g.State == "Shutdown" {
			continue
		}
		groups++
		if g.State != "Master" && g.State != "Active" {
			continue
		}
		active++
		for _, t := range g.Addresses {
			t, _, _ = strings.Cut(t, "/")
			if a, err := netip.ParseAddr(t); err == nil {
				vips = append(vips, a)
			}
		}
	}
	return groups > 0 && active == 0, vips
}

func (r *Router) pmGroups(n string) (standby bool, vips []netip.Addr) {
	h := r.haState()
	h.mu.Lock()
	v, s := h.vrrp, h.hsrp
	h.mu.Unlock()
	return pmGroupState(slices.Concat(v.status(""), s.redundancy()), n)
}

func (r *Router) pmEnv() pmEnv {
	return pmEnv{
		iface:   pmIfaceInfo,
		outside: r.pmOutsideOf,
		group:   r.pmGroups,
		traffic: func(n string) (rx, tx [2]uint64) {
			views, _ := r.allInterfaceViews()
			for _, v := range views {
				if v.Name == n {
					return [2]uint64{v.RxBytes, v.RxPackets}, [2]uint64{v.TxBytes, v.TxPackets}
				}
			}
			return
		},
		listenPMP: func(n string, v6 bool) (net.PacketConn, error) {
			a := netip.IPv4Unspecified()
			if v6 {
				a = netip.IPv6Unspecified()
			}
			return listenSvcUDP(netip.AddrPortFrom(a, pmUDPPort), n, false)
		},
		listenSD: openSSDP,
		listenTCP: func(n string, port int, v6 bool) (net.Listener, error) {
			lc := net.ListenConfig{Control: bindToDevice(n)}
			lc.SetMultipathTCP(false)
			if !v6 {
				return lc.Listen(context.Background(), "tcp4", net.JoinHostPort("", strconv.Itoa(port)))
			}
			return lc.Listen(context.Background(), "tcp", net.JoinHostPort("::", strconv.Itoa(port)))
		},
		dial: func(ctx context.Context, n string, to netip.AddrPort) (net.Conn, error) {
			d := net.Dialer{Control: bindToDevice(n)}
			d.SetMultipathTCP(false)
			return d.DialContext(ctx, "tcp", to.String())
		},
	}
}

// ---------------------------------------------------------------- the unit

// portMapUnit is always present, so that the table an earlier process left goes away
// when the feature was removed while no daemon ran.
func (r *Router) portMapUnit() *unit {
	return &unit{name: "port-mapping", class: classResource,
		spec: func(c *Config) any {
			if c.PortMap == nil {
				return struct{ On bool }{}
			}
			vrfs := map[string]string{}
			for _, r := range planPortMap(c).Realms {
				for _, n := range slices.Concat(r.In, r.Out, r.Shared) {
					vrfs[n] = r.VRF
				}
			}
			var rules []string
			for k, who := range pmRouterPorts(c) {
				rules = append(rules, fmt.Sprint(k.proto, " ", k.port, " ", who))
			}
			slices.Sort(rules)
			return struct {
				On     bool
				P      *PortMapConfig
				F      *FirewallConfig
				Groups []ObjectGroup
				VRFs   map[string]string
				Ports  []string
				Maps   map[string][]RouteMapEntry // of source NAT statements
			}{true, c.PortMap, c.Firewall, c.ObjectGroups, vrfs, rules, natRouteMapsOf(c)}
		},
		start:  r.startPortMap,
		update: func(_, c *Config) error { return r.startPortMap(c) }}
}

func (r *Router) startPortMap(c *Config) error {
	portMaps.file = pmStateFile
	if c.PortMap == nil {
		if r.portMap != nil {
			r.portMap.bye.Store(true)
			r.stopUnit("port-mapping")
		}
		if _, err := exec.LookPath("nft"); err != nil {
			return nil
		}
		if err := portMaps.configure(nil); err != nil {
			slog.Debug("no port mapping table to remove", "err", err)
		}
		return nil
	}
	if err := bindObjectGroups(c); err != nil {
		return err
	}
	set := pmSettingsOf(c)
	if set.aclErr != "" {
		slog.Warn("port mapping: the access list permits nobody", "access_list", c.PortMap.AccessList, "reason", set.aclErr)
	}
	for n, why := range set.plan.Idle {
		if r.portMap != nil && r.portMap.idle(n) == why {
			continue // said before
		}
		slog.Warn("port mapping does nothing on this interface", "interface", n, "reason", why)
	}
	if err := portMaps.configure(set); err != nil {
		return r.optional("port-mapping", fmt.Errorf("ip nat port-mapping: %w", err))
	}
	if r.portMap == nil {
		s := newPMServer(portMaps, r.pmEnv())
		s.configure(set)
		r.setService(func() { r.portMap = s })
		r.onStop("port-mapping", func() {
			r.setService(func() { r.portMap = nil })
			if r.target != nil { // the kernel keeps the mappings over a restart of the daemon
				if err := portMaps.configure(nil); err != nil {
					slog.Warn("port mapping stop", "err", err)
				}
			}
		})
		r.launch("port-mapping", "port-mapping", s.Run)
		return nil
	}
	r.portMap.configure(set)
	return nil
}

// ---------------------------------------------------------------- API

// PortMapStatus is what /api/nat/port-mapping answers.
type PortMapStatus struct {
	Enabled         bool             `json:"enabled"`
	Protocols       []string         `json:"protocols"`
	Interfaces      []PortMapIface   `json:"interfaces"`
	Outside         []PortMapOutside `json:"outside"`
	Mappings        []PortMapEntry   `json:"mappings"`
	FirstPort       int              `json:"first_port"`
	LastPort        int              `json:"last_port"`
	MaxLease        int              `json:"max_lease"`
	HostLimit       int              `json:"host_limit"`
	TotalLimit      int              `json:"total_limit"`
	Pinholes        bool             `json:"ipv6_pinholes"`
	UPnPVersion     int              `json:"upnp_version"`
	UPnPPort        int              `json:"upnp_port"`
	AccessList      string           `json:"access_list,omitempty"`
	AccessListError string           `json:"access_list_error,omitempty"`
	Subscriptions   int              `json:"event_subscriptions"`
	Counters        pmCounters       `json:"counters"`
	Requests        pmServerStats    `json:"requests"`
}

type PortMapIface struct {
	Interface string `json:"interface"`
	VRF       string `json:"vrf,omitempty"`
	Listening bool   `json:"listening"`
	Reason    string `json:"reason,omitempty"`
}

type PortMapOutside struct {
	VRF       string `json:"vrf,omitempty"`
	Interface string `json:"interface,omitempty"`
	Address   string `json:"address,omitempty"`
	Epoch     uint32 `json:"epoch"`
	Reason    string `json:"reason,omitempty"` // what is wrong with it
	Note      string `json:"note,omitempty"`
}

// PortMapEntry is one mapping.
type PortMapEntry struct {
	VRF         string    `json:"vrf,omitempty"`
	Interface   string    `json:"interface"`
	Protocol    string    `json:"protocol"`
	Outside     string    `json:"outside,omitempty"` // address; none while the outside is down
	OutsidePort uint16    `json:"outside_port"`
	Host        string    `json:"host"`
	Port        uint16    `json:"port"`
	Remote      string    `json:"remote,omitempty"`
	Source      string    `json:"source"`
	Description string    `json:"description,omitempty"`
	Created     time.Time `json:"created"`
	Expires     time.Time `json:"expires"`
}

// id is the UUID of the UPnP device.
func (e *pmEngine) id() string {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.uuid
}

func (e *pmEngine) status(st *PortMapStatus) {
	e.mu.Lock()
	defer e.mu.Unlock()
	st.Counters = e.stats
	s := e.set
	if s == nil {
		return
	}
	c := &s.conf
	st.Enabled, st.FirstPort, st.LastPort, st.MaxLease = true, c.firstPort(), c.lastPort(), c.maxLease()
	st.HostLimit, st.TotalLimit, st.Pinholes, st.UPnPVersion, st.UPnPPort = c.hostLimit(), c.totalLimit(), c.Pinholes, c.version(), c.httpPort()
	st.AccessList, st.AccessListError = c.AccessList, s.aclErr
	for _, p := range pmProtocols {
		if c.speaks(p) {
			st.Protocols = append(st.Protocols, p)
		}
	}
	for n, why := range s.plan.Idle {
		st.Interfaces = append(st.Interfaces, PortMapIface{Interface: n, Reason: why})
	}
	for _, r := range s.plan.Realms {
		o := e.out[r.VRF]
		x := PortMapOutside{VRF: r.VRF, Interface: o.Iface, Address: addrText(o.Addr), Epoch: uint32(max(0, e.now().Sub(o.Epoch)/time.Second))}
		if s.cgnIn(r.VRF) {
			x.Note = "carrier-grade NAT: hosts it translates get ports of their own on its addresses"
		}
		if o.Shared {
			x.Reason = errPMShared.Error()
		} else if !o.Addr.IsValid() {
			x.Reason = "no outside interface has an IPv4 address (" + strings.Join(r.Out, ", ") + ")"
		} else if p := s.poolUses(o.Addr); p != "" {
			x.Reason = "the address belongs to the one-to-one NAT pool " + p + ": nothing can be mapped"
		} else if a := o.Addr; a.IsPrivate() || netip.PrefixFrom(netip.AddrFrom4([4]byte{100, 64, 0, 0}), 10).Contains(a) {
			x.Reason = "the address is private: another NAT in front of this router may keep connections out"
		}
		st.Outside = append(st.Outside, x)
	}
	for _, m := range e.maps {
		x := PortMapEntry{VRF: m.VRF, Interface: m.Iface, Protocol: pmProtoName(m.Proto), OutsidePort: m.Outside, Host: m.Host.String(), Port: m.Port,
			Remote: addrText(m.Remote), Source: m.Source, Description: m.Desc, Created: m.Created, Expires: m.Expires}
		if m.v6() {
			x.Outside = x.Host
		} else if o := e.out[m.VRF]; o != nil {
			x.Outside = addrText(m.outside(o.Addr))
		}
		st.Mappings = append(st.Mappings, x)
	}
	slices.SortStableFunc(st.Mappings, func(a, b PortMapEntry) int {
		if c := strings.Compare(a.VRF, b.VRF); c != 0 {
			return c
		}
		x, _ := netip.ParseAddr(a.Host)
		y, _ := netip.ParseAddr(b.Host)
		if c := x.Compare(y); c != 0 {
			return c
		}
		if a.Protocol != b.Protocol {
			return strings.Compare(a.Protocol, b.Protocol)
		}
		return int(a.OutsidePort) - int(b.OutsidePort)
	})
}

func portMapStatus(e *pmEngine, s *pmServer) PortMapStatus {
	st := PortMapStatus{Protocols: []string{}, Interfaces: []PortMapIface{}, Outside: []PortMapOutside{}, Mappings: []PortMapEntry{}}
	e.status(&st)
	if s != nil {
		st.Subscriptions = s.gena.count()
		s.mu.Lock()
		st.Requests = s.stats
		for _, l := range s.links {
			st.Interfaces = append(st.Interfaces, PortMapIface{Interface: l.name, VRF: l.vrf, Listening: l.want != "" && l.reason == "", Reason: l.reason})
		}
		s.mu.Unlock()
	}
	slices.SortFunc(st.Interfaces, func(a, b PortMapIface) int { return strings.Compare(a.Interface, b.Interface) })
	return st
}

// pmClearFilter reads what to clear: all=1, or any of host, proto, port and vrf.
func pmClearFilter(q map[string][]string) (func(*pmMapping) bool, error) {
	get := func(k string) string {
		if v := q[k]; len(v) > 0 {
			return v[0]
		}
		return ""
	}
	host, port := netip.Addr{}, 0
	if t := get("host"); t != "" {
		a, err := netip.ParseAddr(t)
		if err != nil {
			return nil, fmt.Errorf("bad host address %q", t)
		}
		host = a.Unmap()
	}
	proto := get("proto")
	if proto != "" && proto != "tcp" && proto != "udp" {
		return nil, errors.New("proto must be tcp or udp")
	}
	if t := get("port"); t != "" {
		if port = atoi(t); port < 1 || port > 65535 || strconv.Itoa(port) != t {
			return nil, fmt.Errorf("bad port %q", t)
		}
	}
	vrf := get("vrf")
	if !host.IsValid() && proto == "" && port == 0 && vrf == "" && get("all") == "" {
		return nil, errors.New("say which mappings: all=1, host, proto, port or vrf")
	}
	return func(m *pmMapping) bool {
		return (!host.IsValid() || m.Host == host) && (proto == "" || pmProtoName(m.Proto) == proto) && (port == 0 || int(m.Outside) == port) &&
			(vrf == "" || m.VRF == vrf || vrf == "default" && m.VRF == "")
	}, nil
}

func (r *Router) portMapAPI(mux *apiMux, js func(http.ResponseWriter, any)) {
	mux.HandleFunc("/api/nat/port-mapping", func(w http.ResponseWriter, _ *http.Request) {
		r.svcMu.Lock()
		s := r.portMap
		r.svcMu.Unlock()
		js(w, portMapStatus(portMaps, s))
	})
	mux.HandleFunc("/api/nat/port-mapping/clear", func(w http.ResponseWriter, req *http.Request) {
		if req.Method != http.MethodPost {
			http.Error(w, "POST only", 405)
			return
		}
		match, err := pmClearFilter(req.URL.Query())
		if err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		n, err := portMaps.clear(match)
		if err != nil {
			http.Error(w, err.Error(), 500)
			return
		}
		js(w, ctClearResult{n})
	})
}
