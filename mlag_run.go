package main

// Running a vPC domain (mlag.go): the worker that carries out what the engine wants, the
// hellos on both paths, the session, the held links for the layer 2 planner, the unit and
// the API. The goroutine that sends hellos asks the kernel for nothing but to send them.

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net"
	"net/http"
	"net/netip"
	"runtime"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"time"
)

// vpcEntry is a MAC table entry the router wrote.
type vpcEntry struct {
	Port string
	Ext  bool // not learned by the bridge
}

// vpcKernel is the kernel side (mlag_linux.go), or the tests' model of it. The methods are
// called by the two workers only, never by what keeps the neighbor: they may take long.
type vpcKernel interface {
	// Setup makes the control VLAN device and loads the programs. It is called again and
	// again, and does what is missing.
	Setup(p vpcPlan) error
	Apply(p vpcPlan, w vpcWants) error
	Observe(p vpcPlan, ver uint64) vpcObs
	// Heard returns what this router hears itself, and every entry on the shared ports
	Heard(p vpcPlan, now time.Time) ([]vpcHeard, map[vpcMACKey]vpcEntry, error)
	Place(k vpcMACKey, port string) error
	Unplace(k vpcMACKey, port string) error
	Shut(name string, down bool) error
	// Listen, Replay and Flood are for mlag_mcast.go, and called by its worker
	Listen(port string, fn func(tagged bool, tci uint16, frame []byte)) (io.Closer, error)
	Replay(r vpcReplay) error
	Flood(port string, on bool)
	// Remove takes everything back; the legs' links are down then
	Remove(p vpcPlan)
	Close()
}

// vpcSockets are the hellos' sockets, one per path.
type vpcSocket struct {
	pc  net.PacketConn
	to  net.Addr
	key string // what it was opened for
}

type vpcRuntime struct {
	core *vpcCore
	mc   *vpcSnoop
	k    vpcKernel
	log  *slog.Logger

	mu      sync.Mutex
	plan    vpcPlan
	setup   string // why Setup failed
	link    string // address of the peer on the peer link
	sockErr [2]string
	sessErr string
	badKey  uint64
	shut    []string

	key    atomic.Pointer[[]byte]
	socks  [2]atomic.Pointer[vpcSocket]
	poked  [5]chan struct{} // hellos, fast worker, slow worker, multicast, gateways
	own    func() *vpcGatewayMsg
	openTC func() (tcBackend, error)
	track  func(id int) bool // whether a track object is down
	epoch  atomic.Uint64     // of the transport: another one ends the session
	stopIt context.CancelFunc
	wg     sync.WaitGroup
}

const (
	vpcPokeHello = iota
	vpcPokeFast
	vpcPokeSlow
	vpcPokeSnoop
	vpcPokeGateway
)

// vpcRT is the running domain; nil without one.
var vpcRT atomic.Pointer[vpcRuntime]

func (x *vpcRuntime) poke(i int) {
	select {
	case x.poked[i] <- struct{}{}:
	default:
	}
}

func newVPCRuntime(p vpcPlan, k vpcKernel, node uint64, mac [6]byte, log *slog.Logger) *vpcRuntime {
	x := &vpcRuntime{own: vpcOwnGateways, openTC: openTCBackend, core: newVPCCore(p, node, mac, time.Now(), log), mc: newVPCSnoop(), k: k, log: log, plan: p}
	for i := range x.poked {
		x.poked[i] = make(chan struct{}, 1)
	}
	key := vpcHelloKey(p.Key)
	x.key.Store(&key)
	return x
}

func (x *vpcRuntime) start() {
	ctx, cancel := context.WithCancel(context.Background())
	x.stopIt = cancel
	run := func(f func(context.Context)) {
		x.wg.Add(1)
		go func() {
			defer x.wg.Done()
			for ctx.Err() == nil { // a panic must not end what holds the pair together
				func() {
					defer recoverInput("vpc", nil)
					f(ctx)
				}()
			}
		}()
	}
	run(x.fast)
	run(x.slow)
	run(x.sendHellos)
	run(x.dial)
	run(x.listen)
	run(x.probe)
	run(x.snoop)
	run(x.gateways)
}

func (x *vpcRuntime) planNow() vpcPlan {
	x.mu.Lock()
	defer x.mu.Unlock()
	return x.plan
}

// pause waits for a poke, at most d.
func (x *vpcRuntime) pause(ctx context.Context, i int, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-x.poked[i]:
	case <-t.C:
	}
	return true
}

// ---------------------------------------------------------------- the workers

const (
	vpcPoll = 50 * time.Millisecond
	// while a bundle forms: the partner uses the link as soon as LACP agrees, and what it
	// sends until the leg is open is lost
	vpcPollJoin = 10 * time.Millisecond
)

func (x *vpcRuntime) fast(ctx context.Context) {
	var last, setup time.Time
	said := ""
	poll := vpcPoll
	for x.pause(ctx, vpcPokeFast, poll) {
		p, now := x.planNow(), time.Now()
		if now.Sub(setup) > time.Second {
			setup = now
			why := ""
			if err := x.k.Setup(p); err != nil {
				why = err.Error()
			}
			x.mu.Lock()
			x.setup = why
			x.mu.Unlock()
			if why != "" && why != said {
				x.log.Warn("vpc: the peer link cannot be used yet", "err", why)
			}
			said = why
			x.openSockets(p)
		}
		x.core.setTrack(p.Track != 0 && x.track != nil && x.track(p.Track), now)
		for range 5 { // a step often leads to the next one
			w := x.core.wants()
			poll = vpcPoll
			if slices.ContainsFunc(w.Legs, func(l vpcWantLeg) bool { return l.Gate == vpcGateJoin }) {
				poll = vpcPollJoin
			}
			if err := x.k.Apply(p, w); err != nil && now.Sub(last) > 10*time.Second {
				last = now
				x.log.Warn("vpc: the kernel refused a change", "err", err)
			}
			x.core.observed(x.k.Observe(p, w.Ver), time.Now())
			if hold := ""; p.STP != "" {
				if stpRefused.Load() {
					hold = "the kernel keeps its own spanning tree, which knows nothing of the other router"
				}
				x.core.holdSTP(hold)
				vpcTreesRT.Load().update(x.core.stpView(time.Now()))
			}
			x.poke(vpcPokeHello)
			if x.core.version() == w.Ver {
				break
			}
			x.poke(vpcPokeSlow)
		}
	}
}

func (c *vpcCore) version() uint64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.ver
}

// told takes a message of the session.
func (x *vpcRuntime) told(m vpcMsg) {
	x.core.message(m, time.Now())
	if len(m.MACs) > 0 || m.Done {
		x.poke(vpcPokeSlow) // frames go astray until the entries are written
	}
	vpcTreesRT.Load().message(m.STP)
	if len(m.Snoop) > 0 {
		x.mc.told(m.Snoop, time.Now())
		x.poke(vpcPokeSnoop)
	}
	x.poke(vpcPokeFast)
}

// slow does what depends on the size of the MAC table, and shuts ports.
func (x *vpcRuntime) slow(ctx context.Context) {
	var warned time.Time
	for x.pause(ctx, vpcPokeSlow, time.Second) {
		p := x.planNow()
		x.shutPorts(x.core.wants().Shut, p.Down)
		now := time.Now()
		heard, have, err := x.k.Heard(p, now)
		if err != nil {
			if now.Sub(warned) > time.Minute {
				warned = now
				x.log.Warn("vpc: the MAC table cannot be read", "err", err)
			}
			continue
		}
		x.core.heard(heard, now)
		x.poke(vpcPokeHello)
		want := x.core.places()
		var errs []error
		for k, port := range want {
			if have[k].Port != port {
				if err := x.k.Place(k, port); err != nil {
					errs = append(errs, err)
				}
			}
		}
		for k, e := range have {
			if e.Ext && want[k] == "" {
				if err := x.k.Unplace(k, e.Port); err != nil {
					errs = append(errs, err)
				}
			}
		}
		if len(errs) > 0 && now.Sub(warned) > time.Minute {
			warned = now
			x.log.Warn("vpc: MAC addresses were not written", "failed", len(errs), "err", errs[0])
		}
	}
}

// shutPorts shuts the ports of a suspended secondary, and brings up again what it has shut,
// except what the configuration has shut down since.
func (x *vpcRuntime) shutPorts(want, off []string) {
	x.mu.Lock()
	have := x.shut
	x.shut = want
	x.mu.Unlock()
	for _, n := range want {
		if !slices.Contains(have, n) {
			x.log.Info("vpc: interface shut while the peer link is lost", "interface", n)
		}
		if err := x.k.Shut(n, true); err != nil && !slices.Contains(have, n) {
			x.log.Warn("vpc: interface not shut", "interface", n, "err", err)
		}
	}
	for _, n := range have {
		if !slices.Contains(want, n) && !slices.Contains(off, n) {
			if err := x.k.Shut(n, false); err != nil {
				x.log.Warn("vpc: interface not brought up", "interface", n, "err", err)
			}
		}
	}
}

// snoop is the worker of mlag_mcast.go.
func (x *vpcRuntime) snoop(ctx context.Context) {
	type sock struct {
		idx, leg int
		c        io.Closer
	}
	socks := map[string]sock{}
	defer func() {
		for _, s := range socks {
			s.c.Close()
		}
	}()
	var warned time.Time
	warn := func(what string, err error) {
		if now := time.Now(); now.Sub(warned) > time.Minute {
			warned = now
			x.log.Warn("vpc: "+what, "err", err)
		}
	}
	for x.pause(ctx, vpcPokeSnoop, 200*time.Millisecond) {
		v := x.core.snoopView()
		legOf := map[string]int{}
		for id, l := range v.Legs {
			for _, m := range l.Members {
				legOf[m] = id
			}
		}
		for port, s := range socks {
			if legOf[port] != s.leg || sysfsIfindex(port) != s.idx {
				s.c.Close()
				delete(socks, port)
			}
		}
		for port, id := range legOf {
			if _, ok := socks[port]; ok {
				continue
			}
			c, err := x.k.Listen(port, func(tagged bool, tci uint16, f []byte) {
				if !tagged {
					tci = 0
				}
				x.mc.heard(id, int(tci&0xfff), f, time.Now())
				x.poke(vpcPokeSnoop)
			})
			if err != nil {
				if sysfsIfindex(port) != 0 {
					x.mc.missed(id, time.Now())
					warn("IGMP and MLD cannot be heard on "+port, err)
				}
				continue
			}
			socks[port] = sock{sysfsIfindex(port), id, c}
		}
		for port, flood := range x.mc.step(v, time.Now()) {
			x.k.Flood(port, flood)
		}
		out, in := x.mc.take()
		if len(out) > 0 {
			x.core.sendSnoop(out)
		}
		for _, r := range in {
			if err := x.k.Replay(r); err != nil {
				warn("an IGMP or MLD message was not played back", err)
				break
			}
		}
	}
}

// probe asks the kernel of the other router when its daemon is silent.
func (x *vpcRuntime) probe(ctx context.Context) {
	t := time.NewTicker(500 * time.Millisecond)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		if !x.core.probe(time.Now()) {
			continue
		}
		p := x.planNow()
		x.mu.Lock()
		link := x.link
		x.mu.Unlock()
		if link == "" { // not heard in this run: everyone on the link is asked
			link = "ff02::1"
		}
		var wg sync.WaitGroup
		for _, c := range []IPSLAConfig{{Target: p.Dst.String(), VRF: p.VRF, SourceIP: p.Src.String()}, {Target: link, SourceInterface: vpcDev}} {
			wg.Add(1)
			go func() {
				defer wg.Done()
				c.Timeout = 1000
				if vpcEcho(ctx, c) {
					x.core.kernelAnswers(time.Now())
				}
			}()
		}
		wg.Wait()
	}
}

// vpcEcho pings; tests replace it.
var vpcEcho = func(ctx context.Context, c IPSLAConfig) bool {
	if a, err := netip.ParseAddr(c.Target); err == nil && a.IsMulticast() {
		return vpcEchoAll(ctx, c)
	}
	return icmpEchoProbe(ctx, c).code == slaOK
}

// vpcEchoAll reports whether anybody but this router answers on the peer link.
func vpcEchoAll(ctx context.Context, c IPSLAConfig) bool {
	lc := net.ListenConfig{Control: bindToDevice(c.SourceInterface)}
	pc, err := lc.ListenPacket(ctx, "ip6:ipv6-icmp", "::")
	if err != nil {
		return false
	}
	defer pc.Close()
	_ = pc.SetDeadline(time.Now().Add(time.Second))
	id := uint16(time.Now().UnixNano())
	if _, err := pc.WriteTo(icmpEcho(true, id, 1, []byte("bgprouter vpc probe")), &net.IPAddr{IP: net.ParseIP(c.Target), Zone: c.SourceInterface}); err != nil {
		return false
	}
	own := map[string]bool{}
	if ifc, err := net.InterfaceByName(c.SourceInterface); err == nil {
		as, _ := ifc.Addrs()
		for _, a := range as {
			if n, ok := a.(*net.IPNet); ok {
				own[n.IP.String()] = true
			}
		}
	}
	buf := make([]byte, 1500)
	for {
		n, from, err := pc.ReadFrom(buf)
		if err != nil {
			return false
		}
		if ip, ok := from.(*net.IPAddr); ok && isEchoReply(buf[:n], true, id, 1) && !own[ip.IP.String()] {
			return true
		}
	}
}

// ---------------------------------------------------------------- hellos

func (x *vpcRuntime) openSockets(p vpcPlan) {
	for i := range x.socks {
		open, want := vpcLinkSocket, ""
		if ifc, err := net.InterfaceByName(vpcDev); err == nil {
			want = strconv.Itoa(ifc.Index)
		}
		if i == vpcPathAlive {
			open, want = vpcAliveSocket, fmt.Sprint(p.Src, p.Dst, p.VRF)
		}
		old := x.socks[i].Load()
		if old != nil && old.key == want {
			continue
		}
		if old != nil {
			x.socks[i].Store(nil)
			old.pc.Close()
		}
		s, err := (*vpcSocket)(nil), error(errNoIface)
		if want != "" {
			s, err = open(p)
		}
		msg := ""
		if err != nil {
			msg = err.Error()
		} else {
			s.key = want
			x.socks[i].Store(s)
			go x.receive(i, s, p)
		}
		x.mu.Lock()
		x.sockErr[i] = msg
		x.mu.Unlock()
	}
}

func vpcLinkSocket(vpcPlan) (*vpcSocket, error) {
	lc := net.ListenConfig{Control: bindToDevice(vpcDev)}
	pc, err := lc.ListenPacket(context.Background(), "udp6", "[::]:"+strconv.Itoa(vpcPort))
	if err != nil {
		return nil, err
	}
	return &vpcSocket{pc: pc, to: &net.UDPAddr{IP: net.ParseIP("ff02::1"), Port: vpcPort, Zone: vpcDev}}, nil
}

func vpcAliveSocket(p vpcPlan) (*vpcSocket, error) {
	lc := net.ListenConfig{}
	if p.VRF != "" {
		lc.Control = bindToDevice(p.VRF)
	}
	pc, err := lc.ListenPacket(context.Background(), "udp", netip.AddrPortFrom(p.Src, vpcPort).String())
	if err != nil {
		return nil, err
	}
	return &vpcSocket{pc: pc, to: net.UDPAddrFromAddrPort(netip.AddrPortFrom(p.Dst, vpcPort))}, nil
}

func (x *vpcRuntime) receive(path int, s *vpcSocket, p vpcPlan) {
	defer func() { // opened again by the worker
		if x.socks[path].CompareAndSwap(s, nil) {
			s.pc.Close()
		}
	}()
	defer recoverInput("vpc hello", nil)
	b := make([]byte, 512)
	for {
		n, from, err := s.pc.ReadFrom(b)
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				continue
			}
			time.Sleep(100 * time.Millisecond) // an ICMP error of the other end
			if x.socks[path].Load() != s {
				return
			}
			continue
		}
		ua, ok := from.(*net.UDPAddr)
		if !ok {
			continue
		}
		src := ua.AddrPort().Addr().Unmap()
		if path == vpcPathAlive && src.WithZone("") != p.Dst.WithZone("") {
			continue
		}
		h, err := parseVPCHello(b[:n], *x.key.Load())
		if err != nil {
			x.badHello(path, err)
			continue
		}
		if path == vpcPathLink && h.Node != x.core.node {
			x.mu.Lock()
			x.link = src.WithZone("").String()
			x.mu.Unlock()
		}
		x.core.hello(path, h, time.Now())
		x.poke(vpcPokeHello)
	}
}

func (x *vpcRuntime) badHello(path int, err error) {
	x.mu.Lock()
	x.badKey++
	first := x.badKey == 1
	x.mu.Unlock()
	c := x.core
	c.mu.Lock()
	c.paths[path].bad, c.paths[path].badAt = err.Error(), time.Now()
	c.mu.Unlock()
	if first {
		x.log.Warn("vpc: hello refused", "path", vpcPathName(path), "err", err)
	}
}

func (x *vpcRuntime) sendHellos(ctx context.Context) {
	for x.pause(ctx, vpcPokeHello, vpcPoll) {
		now := time.Now()
		v := x.core.version()
		x.core.tick(now)
		key := *x.key.Load()
		for _, h := range x.core.hellos(now) {
			if s := x.socks[h.Path].Load(); s != nil {
				_ = s.pc.SetWriteDeadline(now.Add(100 * time.Millisecond))
				_, _ = s.pc.WriteTo(h.encode(key), s.to)
			}
		}
		if x.core.version() != v {
			x.poke(vpcPokeFast)
		}
	}
}

// ---------------------------------------------------------------- the session

func (x *vpcRuntime) tls(p vpcPlan) (*tls.Config, error) {
	cert, err := pairCert(p.Key, "bgprouter vpc v1")
	if err != nil {
		return nil, err
	}
	return pairTLS(cert), nil
}

func (x *vpcRuntime) sessionError(s string) {
	x.mu.Lock()
	x.sessErr = s
	x.mu.Unlock()
}

// mayTalk: the peer is there, and there is no session. dial says which of the two starts it.
func (c *vpcCore) mayTalk(now time.Time) (ok, dial bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return !c.session && c.obs.Link && c.alive(vpcPathLink, now), c.node < c.peerNode
}

func (x *vpcRuntime) dial(ctx context.Context) {
	for ctx.Err() == nil {
		select {
		case <-ctx.Done():
			return
		case <-time.After(200 * time.Millisecond):
		}
		if ok, dial := x.core.mayTalk(time.Now()); !ok || !dial {
			continue
		}
		p, epoch := x.planNow(), x.epoch.Load()
		x.mu.Lock()
		link := x.link
		x.mu.Unlock()
		tc, err := x.tls(p)
		if err != nil {
			x.sessionError(err.Error())
			continue
		}
		d := tls.Dialer{NetDialer: &net.Dialer{Timeout: 3 * time.Second, Control: bindToDevice(vpcDev)}, Config: tc}
		dctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		conn, err := d.DialContext(dctx, "tcp6", net.JoinHostPort(link+"%"+vpcDev, strconv.Itoa(vpcPort)))
		cancel()
		if err != nil {
			x.sessionError(err.Error())
			time.Sleep(500 * time.Millisecond)
			continue
		}
		x.talk(ctx, conn, epoch)
	}
}

func (x *vpcRuntime) listen(ctx context.Context) {
	for ctx.Err() == nil {
		ifc, err := net.InterfaceByName(vpcDev)
		var ln net.Listener
		if err == nil {
			lc := net.ListenConfig{Control: bindToDevice(vpcDev)}
			ln, err = lc.Listen(ctx, "tcp6", "[::]:"+strconv.Itoa(vpcPort))
		}
		if err != nil {
			select {
			case <-ctx.Done():
			case <-time.After(time.Second):
			}
			continue
		}
		lctx, cancel := context.WithCancel(ctx)
		go func() { // the device was made again: so must the socket
			for {
				select {
				case <-lctx.Done():
					ln.Close()
					return
				case <-time.After(time.Second):
				}
				if now, err := net.InterfaceByName(vpcDev); err != nil || now.Index != ifc.Index {
					ln.Close()
					return
				}
			}
		}()
		var busy atomic.Int32
		for {
			conn, err := ln.Accept()
			if err != nil {
				break
			}
			x.mu.Lock()
			link := x.link
			x.mu.Unlock()
			ap, _ := netip.ParseAddrPort(conn.RemoteAddr().String())
			if ap.Addr().WithZone("").String() != link || busy.Load() >= 4 {
				conn.Close()
				continue
			}
			busy.Add(1)
			go func() {
				defer busy.Add(-1)
				defer recoverInput("vpc session", nil)
				defer conn.Close()
				p, epoch := x.planNow(), x.epoch.Load()
				tc, err := x.tls(p)
				if err != nil {
					return
				}
				s := tls.Server(conn, tc)
				hctx, done := context.WithTimeout(lctx, 5*time.Second)
				err = s.HandshakeContext(hctx)
				done()
				if err != nil {
					x.sessionError(err.Error())
					return
				}
				// the other router starts a new one when it has lost the last one
				x.core.disconnected(time.Now(), "the other router started a new one")
				x.talk(lctx, s, epoch)
			}()
		}
		cancel()
	}
}

// talk runs the session on a connection until it ends.
func (x *vpcRuntime) talk(ctx context.Context, conn net.Conn, epoch uint64) {
	defer conn.Close()
	x.sessionError("")
	num := x.core.open(time.Now())
	ended := make(chan string, 1)
	go func() {
		why := "the connection was closed"
		defer func() { ended <- why }()
		defer recoverInput("vpc session", nil)
		sc := bufio.NewScanner(conn)
		sc.Buffer(make([]byte, 64<<10), vpcMaxLine)
		for sc.Scan() {
			m, err := parseVPCMsg(sc.Bytes())
			if err != nil {
				why = "bad message: " + err.Error()
				return
			}
			if !x.core.current(num) {
				return
			}
			x.told(m)
		}
		if err := sc.Err(); err != nil {
			why = err.Error()
		}
	}()
	t := time.NewTicker(10 * time.Millisecond)
	defer t.Stop()
	end := func(why string) {
		if x.core.current(num) {
			x.core.disconnected(time.Now(), why)
		}
		x.poke(vpcPokeFast)
	}
	for {
		select {
		case <-ctx.Done():
			end("this router stops")
			return
		case why := <-ended:
			end(why)
			return
		case <-t.C:
		}
		if !x.core.current(num) || x.epoch.Load() != epoch {
			end("the settings of the domain changed")
			return
		}
		for _, m := range x.core.messages() {
			b, err := json.Marshal(m)
			if err == nil {
				_ = conn.SetWriteDeadline(time.Now().Add(3 * time.Second))
				_, err = conn.Write(append(b, '\n'))
			}
			if err != nil {
				end(err.Error())
				return
			}
		}
	}
}

// open starts a session and returns its number; current tells whether it still counts.
func (c *vpcCore) open(now time.Time) uint64 {
	c.connected(now)
	c.mu.Lock()
	defer c.mu.Unlock()
	c.sessions++
	return c.sessions
}

func (c *vpcCore) current(num uint64) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.session && c.sessions == num
}

// ---------------------------------------------------------------- start, change, stop

// configure changes a running domain in place. Only what the paths and the session depend
// on makes them start again; the legs do not notice.
func (x *vpcRuntime) configure(p vpcPlan) {
	x.mu.Lock()
	old := x.plan
	x.plan = p
	x.mu.Unlock()
	if old.Key != p.Key {
		key := vpcHelloKey(p.Key)
		x.key.Store(&key)
	}
	if old.Key != p.Key || old.VLAN != p.VLAN || old.PeerLink != p.PeerLink {
		x.epoch.Add(1)
	}
	x.core.configure(p, time.Now())
	x.poke(vpcPokeFast)
	x.poke(vpcPokeSlow)
}

// leave hands the legs to the other router, if there is one that says it can take them.
func (x *vpcRuntime) leave() {
	if !x.core.leave(time.Now()) {
		return
	}
	x.log.Info("vpc: the port-channels are left to the other router")
	x.poke(vpcPokeFast)
	for end := time.Now().Add(2 * time.Second); time.Now().Before(end) && !x.core.left(); {
		time.Sleep(10 * time.Millisecond)
	}
	time.Sleep(20 * time.Millisecond) // the last message leaves
}

func (x *vpcRuntime) halt() {
	x.stopIt()
	for i := range x.socks {
		if s := x.socks[i].Swap(nil); s != nil {
			s.pc.Close()
		}
	}
	done := make(chan struct{})
	go func() { x.wg.Wait(); close(done) }()
	lateWaitFor(done, 5*time.Second)
}

// remove ends the domain: its legs become ordinary port-channels, which the layer 2 unit
// makes again after this.
func (x *vpcRuntime) remove() {
	x.leave()
	x.halt()
	x.shutPorts(nil, x.planNow().Down)
	x.k.Remove(x.planNow())
	x.vpcGwRemove()
	x.k.Close()
}

// vpcHeld are the ports the layer 2 planner must leave down: the member links of legs that
// are closed, or that nobody looks after yet.
func vpcHeld(c *Config, held map[string]bool) map[string]bool {
	if c.VPC == nil {
		return held
	}
	p, idle := planVPC(c)
	if idle != "" {
		return held
	}
	out := maps.Clone(held)
	if out == nil {
		out = map[string]bool{}
	}
	x := vpcRT.Load()
	for _, l := range p.Legs {
		if l.Reason != "" && !l.Hold || l.Reason == "" && x != nil && x.core.linksUp(l) {
			continue
		}
		for _, m := range l.Members {
			out[m] = true
		}
	}
	for _, l := range p.Legs {
		if l.Reason == "" {
			for _, m := range l.Off {
				out[m] = true
			}
		}
	}
	if x != nil {
		x.mu.Lock()
		for _, n := range x.shut {
			out[n] = true
		}
		x.mu.Unlock()
	}
	return out
}

// linksUp: the layer 2 planner may bring up the links of a leg that is open. Those of a
// closed one, or of one whose device was made again, are the worker's: filter first.
func (c *vpcCore) linksUp(l vpcLeg) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	s := c.legs[l.ID]
	return s != nil && s.Port == l.Port && s.Reason == "" && s.phase == phaseOpen
}

// vpcSpec is what the unit is for; nil without a domain that can run.
type vpcSpec struct{ P vpcPlan }

func (r *Router) vpcUnit() *unit {
	u := &unit{name: "vpc", class: classUpdate, resync: true, deps: []string{"layer2"},
		spec: func(c *Config) any {
			p, idle := planVPC(c)
			if idle != "" {
				return nil
			}
			return vpcSpec{p}
		},
		start: func(c *Config) error {
			if runtime.GOOS != "linux" {
				return nil
			}
			p, _ := planVPC(c)
			k, mac, err := openVPCKernel(p)
			if err != nil {
				return fmt.Errorf("vpc: %w", err)
			}
			var b [8]byte
			_, _ = rand.Read(b[:])
			x := newVPCRuntime(p, k, binary.BigEndian.Uint64(b[:])|1, mac, slog.Default().With("proto", "l2"))
			x.track = r.tracker().Down
			if err := k.Setup(p); err != nil {
				x.setup = err.Error()
			}
			x.core.adopt(k.Observe(p, 0), time.Now())
			vpcRT.Store(x)
			x.start()
			r.onStop("vpc", func() {
				if r.target == nil || restarting.Load() {
					x.halt() // the kernel goes on as it is
					x.k.Close()
				} else {
					x.remove()
				}
				vpcRT.Store(nil)
			})
			return nil
		}}
	u.update = func(_, c *Config) error {
		if x := vpcRT.Load(); x != nil {
			p, _ := planVPC(c)
			x.configure(p)
		}
		return nil
	}
	return u
}

// vpcAllow are the rules of the input chain (firewall_allow.go).
func (a *allowList) vpc() {
	p, idle := planVPC(a.c)
	if idle != "" {
		return
	}
	a.add("vpc peer link", "iifname %q meta l4proto { tcp, udp } th dport %d", vpcDev, vpcPort)
	a.add("vpc peer link", "iifname %q meta l4proto ipv6-icmp", vpcDev)
	fam, icmp := "ip", "icmp"
	if p.Dst.Is6() {
		fam, icmp = "ip6", "ipv6-icmp"
	}
	a.add("vpc peer-keepalive", "%s saddr %s udp dport %d", fam, p.Dst, vpcPort)
	a.add("vpc peer-keepalive", "%s saddr %s meta l4proto %s", fam, p.Dst, icmp)
}

// ---------------------------------------------------------------- status

// VPCTrack is the state of the domain's track object.
type VPCTrack struct {
	ID   int  `json:"id"`
	Up   bool `json:"up"`
	Peer bool `json:"peer_up"`
}

// VPCStatus is /api/vpc.
type VPCStatus struct {
	Domain       int        `json:"domain"`
	State        string     `json:"state"` // up, down, idle
	Reason       string     `json:"reason,omitempty"`
	Role         string     `json:"role"`
	Priority     int        `json:"priority"`
	MAC          string     `json:"mac,omitempty"`
	SystemMAC    string     `json:"system_mac"`
	PeerRole     string     `json:"peer_role,omitempty"`
	PeerPriority int        `json:"peer_priority,omitempty"`
	PeerMAC      string     `json:"peer_mac,omitempty"`
	PeerLink     VPCPath    `json:"peer_link"`
	Keepalive    VPCPath    `json:"peer_keepalive"`
	Session      bool       `json:"session"`
	SessionError string     `json:"session_error,omitempty"`
	ControlVLAN  int        `json:"control_vlan"`
	Cut          bool       `json:"peer_link_cut"` // no frames cross the peer link
	Suspended    bool       `json:"suspended"`
	Shut         []string   `json:"shut,omitempty"`
	Warnings     []string   `json:"warnings,omitempty"`
	Legs         []VPCLeg   `json:"vpcs"`
	Orphans      []string   `json:"orphan_ports,omitempty"`
	Local        int        `json:"local_macs"`
	Remote       int        `json:"remote_macs"`
	Snooping     bool       `json:"snooping"`
	STP          string     `json:"spanning_tree,omitempty"` // mode
	PeerSwitch   bool       `json:"peer_switch"`             // both show one bridge ID now
	PeerGateway  *int       `json:"peer_gateway,omitempty"`  // addresses of the other router this one routes for
	Track        *VPCTrack  `json:"track,omitempty"`
	Graceful     bool       `json:"graceful_consistency"`
	Compared     bool       `json:"compared"` // the other router has sent its values
	Consistency  []VPCParam `json:"consistency,omitempty"`
	Events       []VPCEvent `json:"events,omitempty"`
}

// VPCPath is one of the two paths to the other router.
type VPCPath struct {
	Interface   string `json:"interface,omitempty"`
	Source      string `json:"source,omitempty"`
	Destination string `json:"destination,omitempty"`
	VRF         string `json:"vrf,omitempty"`
	Up          bool   `json:"up"`
	Heard       *int   `json:"heard_ms,omitempty"` // since the last hello
	Interval    int    `json:"interval_ms"`
	Timeout     int    `json:"timeout_ms"`
	Error       string `json:"error,omitempty"`
}

// VPCLeg is a vPC.
type VPCLeg struct {
	ID        int       `json:"id"`
	Interface string    `json:"interface"`
	Members   []string  `json:"members"`
	State     string    `json:"state"` // up, down, idle
	Reason    string    `json:"reason,omitempty"`
	Peer      string    `json:"peer"`      // up, down, unknown
	FromLink  bool      `json:"from_link"` // frames from the peer link may leave by it
	Since     time.Time `json:"since"`
	Flood     bool      `json:"all_multicast"` // it gets all multicast, not only what its receivers ask for
}

func vpcStatus(c *Config) *VPCStatus {
	d := c.VPC
	if d == nil {
		return nil
	}
	p, idle := planVPC(c)
	st := &VPCStatus{Domain: d.ID, State: "idle", Reason: idle, Role: "none", Priority: p.Priority, SystemMAC: p.SystemMAC, ControlVLAN: p.VLAN, Legs: []VPCLeg{}}
	st.Orphans = vpcOrphans(c)
	if k := d.Keepalive; k != nil {
		st.Keepalive = VPCPath{Source: k.Source, Destination: k.Destination, VRF: k.VRF}
	}
	x := vpcRT.Load()
	if idle != "" || x == nil {
		if idle == "" {
			st.State, st.Reason = "down", "not running (see the log)"
		}
		return st
	}
	x.mu.Lock()
	setup, link, sockErr, sessErr := x.setup, x.link, x.sockErr, x.sessErr
	st.Shut = slices.Clone(x.shut)
	x.mu.Unlock()
	st.PeerLink.Interface, st.PeerLink.Destination = p.PeerLink, link
	x.core.fill(st, time.Now())
	for i := range st.Legs {
		st.Legs[i].Flood = st.Legs[i].State != "idle" && x.mc.floods(st.Legs[i].ID)
	}
	for i, pt := range []*VPCPath{&st.PeerLink, &st.Keepalive} {
		if sockErr[i] != "" {
			pt.Error = sockErr[i]
		}
	}
	if setup != "" {
		st.PeerLink.Error = setup
	}
	if !st.Session {
		st.SessionError = sessErr
	}
	return st
}

func (c *vpcCore) fill(st *VPCStatus, now time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	st.State, st.Reason = "up", c.reason
	if !c.synced {
		st.State = "down"
	}
	st.Role, st.MAC = vpcRoleName(c.role), net.HardwareAddr(c.mac[:]).String()
	if c.met {
		st.PeerRole, st.PeerPriority, st.PeerMAC = vpcRoleName(c.peerRole), int(c.peerPrio), net.HardwareAddr(c.peerMAC[:]).String()
	}
	for i, p := range []*VPCPath{&st.PeerLink, &st.Keepalive} {
		s := c.paths[i]
		p.Interval, p.Timeout = int(c.plan.Interval/time.Millisecond), int(c.plan.Timeout/time.Millisecond)
		p.Up = c.alive(i, now)
		if !s.heard.IsZero() {
			ms := int(now.Sub(s.heard) / time.Millisecond)
			p.Heard = &ms
		}
		if s.bad != "" && now.Sub(s.badAt) < time.Minute {
			p.Error = s.bad
		}
	}
	if !c.obs.Link {
		st.PeerLink.Up = false
		st.PeerLink.Error = orStr(st.PeerLink.Error, "no link")
	}
	st.Session, st.Cut, st.Suspended = c.synced, c.cut, c.dual
	st.Local, st.Remote = len(c.local), len(c.remote)
	st.Events = slices.Clone(c.event)
	if c.plan.PeerGateway {
		n := 0
		if c.gateway != nil {
			n = len(c.gateway.Own)
		}
		st.PeerGateway = &n
	}
	if c.plan.Track != 0 {
		st.Track = &VPCTrack{c.plan.Track, !c.trackDown, !c.peerTrack}
	}
	st.STP, st.PeerSwitch = c.plan.STP, c.plan.PeerSwitch && !c.dual && c.noSwitch == ""
	st.Snooping = c.plan.Snoop
	st.Graceful = !c.plan.NoGraceful && !c.peerNoGraceful
	st.Compared, st.Consistency = c.judged, slices.Clone(c.compared)
	st.Warnings = append(st.Warnings, c.plan.Missing...)
	if c.noSwitch != "" {
		st.Warnings = append(st.Warnings, "peer-switch has no effect: "+c.noSwitch)
	}
	for _, p := range c.compared {
		if !p.OK && p.Type == 1 {
			st.Warnings = append(st.Warnings, "the routers are not configured alike: see show vpc consistency-parameters")
			break
		}
	}
	if c.synced && c.peerLACP != c.plan.SystemMAC {
		st.Warnings = append(st.Warnings, "the routers have different system-macs ("+c.plan.SystemMAC+", "+c.peerLACP+"): a device uses the links to one of them only")
	}
	if c.synced && !c.alive(vpcPathAlive, now) {
		st.Warnings = append(st.Warnings, "the peer-keepalive path is down: if the peer link fails too, both routers forward on their own")
	}
	for _, id := range slices.Sorted(maps.Keys(c.legs)) {
		l := c.legs[id]
		v := VPCLeg{ID: id, Interface: l.Port, Members: append([]string{}, l.Members...), State: "down", Reason: l.why, Peer: "unknown", FromLink: l.pass, Since: l.since}
		switch {
		case l.Reason != "":
			v.State = "idle"
		case l.phase == phaseOpen:
			v.State, v.Reason = "up", ""
		}
		switch l.peer {
		case vpcOpen:
			v.Peer = "up"
		case vpcClosed, vpcWant:
			v.Peer = "down"
		}
		st.Legs = append(st.Legs, v)
	}
}

// vpcOrphans are the switch ports that lead to one router only.
func vpcOrphans(c *Config) (out []string) {
	if c.L2 == nil {
		return nil
	}
	for i := range c.L2.Ports {
		if p := &c.L2.Ports[i]; p.isSwitchport() && p.VPC == 0 && !p.VPCPeerLink {
			out = append(out, p.Name)
		}
	}
	slices.Sort(out)
	return out
}

// vpcCoPP are the other router's addresses, for the control plane's guard (copp.go).
func vpcCoPP(*Router) (out []coppPeer) {
	x := vpcRT.Load()
	if x == nil {
		return nil
	}
	x.mu.Lock()
	defer x.mu.Unlock()
	out = append(out, coppPeer{addr: x.plan.Dst, port: vpcPort})
	if a, err := netip.ParseAddr(x.link); err == nil {
		out = append(out, coppPeer{addr: a, port: vpcPort})
	}
	return out
}

// vpcVPPModes: the port-channels, LACP and the classifiers are the kernel's.
func vpcVPPModes(c *Config, set func(name, why string)) {
	if c.L2 == nil || c.VPC == nil {
		return
	}
	for i := range c.L2.Ports {
		p := &c.L2.Ports[i]
		on := c.L2.port(channelDev(p.ChannelGroup))
		if p.VPC != 0 || p.VPCPeerLink || p.ChannelGroup != 0 && on != nil && (on.VPC != 0 || on.VPCPeerLink) {
			set(p.Name, "vpc")
		}
	}
}

func (r *Router) vpcAPI(mux *apiMux, js func(http.ResponseWriter, any)) {
	mux.HandleFunc("GET /api/vpc", func(w http.ResponseWriter, _ *http.Request) {
		st := vpcStatus(r.config())
		if st == nil {
			http.Error(w, "no vpc domain is configured", http.StatusNotFound)
			return
		}
		js(w, st)
	})
}
