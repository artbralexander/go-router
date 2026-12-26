package main

// "ip sla responder": the far end of the UDP operations. It answers control messages (RFC
// 6812, UDP port 1167) by opening the port they ask for, for the time they ask for, and
// returns the measurement packets of that sender with its time stamps and a sequence
// number.
//
// What keeps it harmless to others: an answer is never longer than the question and goes
// only to where the question came from; a measurement port takes packets of the hosts that
// asked for it and of nobody else; ports under 1024 are not opened; answers are recognised
// and never answered, so two responders cannot be made to talk to each other; the number
// of ports, senders and the time are limited; and with "ip sla key-chain" only signed
// requests count.

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

const (
	slaMaxSockets  = 256
	slaMaxSenders  = 4096
	slaMaxOpen     = 2 * time.Hour
	slaStaticKeep  = 5 * time.Minute // a sender of a permanent port is forgotten
	slaMinPort     = 1024
	slaTCPDeadline = 2 * time.Second
)

// SLAResponderStatus is "show ip sla responder".
type SLAResponderStatus struct {
	Enabled      bool               `json:"enabled"`
	KeyChain     string             `json:"key_chain,omitempty"`
	Listeners    []SvcListener      `json:"listeners,omitempty"`
	Ports        []SLARespPortState `json:"ports,omitempty"`
	Senders      []SLASender        `json:"senders,omitempty"`
	Requests     uint64             `json:"control_requests"`
	Refused      uint64             `json:"control_refused"`
	AuthFailures uint64             `json:"authentication_failures"`
	Packets      uint64             `json:"measurement_packets"`
	Dropped      uint64             `json:"measurement_dropped"`
}

// SLARespPortState is a permanent port with its state.
type SLARespPortState struct {
	SLAResponderPort
	State string `json:"state"`
}

// SLASender is a host the responder is measuring with.
type SLASender struct {
	Source  string    `json:"source"`
	Local   string    `json:"local"`
	VRF     string    `json:"vrf,omitempty"`
	Until   time.Time `json:"until"`
	Packets uint32    `json:"packets"`
}

type slaSockKey struct {
	dev string
	at  netip.AddrPort
}

type slaSender struct {
	until time.Time
	seq   uint32
	seen  bool // a packet came: its port is known
}

type slaRespSock struct {
	key     slaSockKey
	conn    net.PacketConn
	static  bool
	senders map[netip.AddrPort]*slaSender
}

type slaResponder struct {
	mu     sync.Mutex
	socks  map[slaSockKey]*slaRespSock
	st     SLAResponderStatus
	closed bool
	wg     sync.WaitGroup
	now    func() time.Time
	// open binds a measurement port; tests replace it
	open func(dev string, at netip.AddrPort) (net.PacketConn, error)
}

func newSLAResponder() *slaResponder {
	return &slaResponder{socks: map[slaSockKey]*slaRespSock{}, now: time.Now, open: slaListenUDP}
}

func slaListenUDP(dev string, at netip.AddrPort) (net.PacketConn, error) {
	lc := net.ListenConfig{}
	if dev != "" {
		lc.Control = bindToDevice(dev)
	}
	network := "udp4"
	if at.Addr().Is6() {
		network = "udp6"
	}
	return lc.ListenPacket(context.Background(), network, at.String())
}

// serveControl reads control messages from one socket until it closes.
func (r *slaResponder) serveControl(pc net.PacketConn) error {
	buf := make([]byte, 2048)
	for {
		n, from, err := pc.ReadFrom(buf)
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return err
			}
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() || errors.Is(err, syscall.ECONNREFUSED) {
				continue
			}
			return err
		}
		if out := r.control(buf[:n], from); out != nil {
			_, _ = pc.WriteTo(out, from)
		}
	}
}

// control handles one control message and returns the answer, nil for none.
func (r *slaResponder) control(b []byte, from net.Addr) []byte {
	src, ok := udpSource(from)
	if !ok || src.Port == slaControlPort { // an answer of another responder
		return nil
	}
	m, err := parseSLAControl(b)
	if err != nil {
		if len(b) < slaHeaderLen || b[0] != slaVersion || b[2] != 0 || b[3] != 0 {
			return nil
		}
		r.count(func(s *SLAResponderStatus) { s.Requests++; s.Refused++ })
		out := slices.Clone(b)
		out[3] = slaStFormat
		return out
	}
	now := r.now()
	secret, signed, authOK := "", false, true
	if name := slaKeyChain(); name != "" || m.Mode != slaAuthNone {
		authOK = false
		if ch, found := lookupKeyChain(name); found && name != "" {
			if k, valid := ch.acceptKey(int(m.KeyID), now); valid && slaVerify(b, &m, k.KeyString) {
				secret, signed, authOK = k.KeyString, true, true
			}
		}
	}
	out := m
	out.Status, out.AuthStatus, out.UDPStatus, out.Digest = 0, 0, 0, [32]byte{}
	out.Sent = toNTP(now)
	if !authOK {
		out.Status, out.AuthStatus = slaStAuth, slaStAuth
		r.count(func(s *SLAResponderStatus) { s.Requests++; s.Refused++; s.AuthFailures++ })
		slog.Debug("ip sla responder: authentication failure", "from", src.String(), "key", m.KeyID)
		return out.pack()
	}
	port, status := r.openFor(&m, src.AddrPort(), from, now)
	out.DstPort, out.UDPStatus = port, status
	if status != slaStOK {
		out.Status = slaStFail
		out.DstPort = m.DstPort
	}
	r.count(func(s *SLAResponderStatus) {
		s.Requests++
		if status != slaStOK {
			s.Refused++
		}
	})
	p := out.pack()
	if signed {
		slaSign(p, out.Mode, secret)
	}
	return p
}

func (r *slaResponder) count(f func(s *SLAResponderStatus)) {
	r.mu.Lock()
	f(&r.st)
	r.mu.Unlock()
}

// openFor opens the port a request names for the host that sent it. The addresses in the
// message are not trusted: behind NAT they are wrong, and they could name anybody.
func (r *slaResponder) openFor(m *slaControl, src netip.AddrPort, from net.Addr, now time.Time) (uint16, uint16) {
	dev, local := "", m.Dst
	if a, ok := from.(*svcAddr); ok {
		dev = a.vrf
		if a.local.IsValid() {
			local = a.local
		}
	}
	local, peer := local.Unmap(), src.Addr().Unmap()
	if m.DstPort != 0 && m.DstPort < slaMinPort || !local.IsValid() || local.IsUnspecified() || local.IsMulticast() || local.Is4() != peer.Is4() {
		return 0, slaStFail
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return 0, slaStFail
	}
	k := slaSockKey{dev, netip.AddrPortFrom(local, m.DstPort)}
	any := slaSockKey{dev, netip.AddrPortFrom(netip.IPv4Unspecified(), m.DstPort)}
	if local.Is6() {
		any.at = netip.AddrPortFrom(netip.IPv6Unspecified(), m.DstPort)
	}
	s := r.socks[k]
	if x := r.socks[any]; x != nil && x.static || s != nil && s.static { // open anyway
		return m.DstPort, slaStOK
	}
	total := 0
	for _, x := range r.socks {
		total += len(x.senders)
	}
	if total >= slaMaxSenders || s == nil && len(r.socks) >= slaMaxSockets {
		return 0, slaStFail
	}
	if s == nil {
		pc, err := r.open(dev, k.at)
		if err != nil {
			slog.Debug("ip sla responder: cannot open the port", "addr", k.at, "vrf", dev, "err", err)
			if errors.Is(err, syscall.EADDRINUSE) {
				return 0, slaStPortUsed
			}
			return 0, slaStFail
		}
		if m.DstPort == 0 {
			a, ok := pc.LocalAddr().(*net.UDPAddr)
			if !ok {
				pc.Close()
				return 0, slaStFail
			}
			k.at = netip.AddrPortFrom(local, uint16(a.Port))
		}
		s = &slaRespSock{key: k, conn: pc, senders: map[netip.AddrPort]*slaSender{}}
		r.socks[k] = s
		r.wg.Add(1)
		go func() { defer r.wg.Done(); r.serveMeasure(s) }()
	}
	open := min(time.Duration(m.Duration)*time.Millisecond, slaMaxOpen)
	who := netip.AddrPortFrom(peer, m.SrcPort)
	s.senders[who] = &slaSender{until: now.Add(max(open, time.Second))}
	r.deadline(s)
	if m.SrcPort != 0 {
		// a word to the sender's port first: a firewall in front of this router, its own
		// included, then takes the measurement packets as answers
		_, _ = s.conn.WriteTo(make([]byte, 4), net.UDPAddrFromAddrPort(who))
	}
	return k.at.Port(), slaStOK
}

// deadline makes the socket's reader wake when its last sender has expired. Caller holds
// r.mu.
func (r *slaResponder) deadline(s *slaRespSock) {
	if s.static {
		return
	}
	var end time.Time
	for _, x := range s.senders {
		if x.until.After(end) {
			end = x.until
		}
	}
	_ = s.conn.SetReadDeadline(time.Now().Add(end.Sub(r.now())))
}

// expire forgets the senders whose time is over, and reports whether none is left.
// Caller holds r.mu.
func (r *slaResponder) expire(s *slaRespSock, now time.Time) bool {
	for k, x := range s.senders {
		if !now.Before(x.until) {
			delete(s.senders, k)
		}
	}
	return len(s.senders) == 0
}

// serveMeasure answers the measurement packets of a port until it closes: when its time is
// over, or for a permanent one when the socket is closed.
func (r *slaResponder) serveMeasure(s *slaRespSock) error {
	defer s.conn.Close()
	buf := make([]byte, slaMaxSize+slaMeasureLen)
	for {
		n, from, err := s.conn.ReadFrom(buf)
		now := r.now()
		if err != nil {
			var ne net.Error
			if errors.Is(err, syscall.ECONNREFUSED) {
				continue
			}
			r.mu.Lock()
			over := !errors.As(err, &ne) || !ne.Timeout() || r.closed
			if !over && !s.static {
				if over = r.expire(s, now); !over {
					r.deadline(s)
				}
			}
			if over && r.socks[s.key] == s {
				delete(r.socks, s.key)
			}
			r.mu.Unlock()
			if over {
				return err
			}
			continue
		}
		if r.measure(s, buf[:n], from, now) {
			_, _ = s.conn.WriteTo(buf[:n], from)
		}
	}
}

// measure fills the responder's part into a measurement packet in place; false drops it.
func (r *slaResponder) measure(s *slaRespSock, b []byte, from net.Addr, now time.Time) bool {
	m, ok := parseSLAMeasure(b)
	src, isUDP := udpSource(from)
	r.mu.Lock()
	defer r.mu.Unlock()
	if !ok || !isUDP || m.RespSent != 0 || m.RespRecv != 0 { // not ours, or an answer
		r.st.Dropped++
		return false
	}
	who := src.AddrPort()
	who = netip.AddrPortFrom(who.Addr().Unmap(), who.Port())
	x := s.sender(who, now)
	if x == nil && s.static {
		if len(s.senders) >= slaMaxSenders {
			r.expire(s, now)
		}
		if len(s.senders) < slaMaxSenders {
			x = &slaSender{}
			s.senders[who] = x
		}
	}
	if x == nil {
		r.st.Dropped++
		return false
	}
	if s.static {
		x.until = now.Add(slaStaticKeep)
		if m.Seq == 1 {
			x.seq = 0 // the sender starts anew
		}
	}
	x.seq++
	x.seen = true
	r.st.Packets++
	synced, est := slaClock()
	m.RespRecv, m.RespSeq, m.ROffset = toNTP(now), x.seq, slaOffset(synced, est)
	m.RespSent = toNTP(r.now())
	m.put(b)
	return true
}

// sender finds who a packet belongs to. NAT may have changed the port that the control
// message named, so the first unknown port of a known host is taken for it.
func (s *slaRespSock) sender(who netip.AddrPort, now time.Time) *slaSender {
	if x := s.senders[who]; x != nil {
		if !now.Before(x.until) {
			return nil
		}
		return x
	}
	if s.static {
		return nil
	}
	for k, x := range s.senders {
		if k.Addr() == who.Addr() && !x.seen && now.Before(x.until) {
			delete(s.senders, k)
			s.senders[who] = x
			return x
		}
	}
	return nil
}

// openStatic opens a permanent port for a vrfBinder.
func (r *slaResponder) openStatic(p SLAResponderPort) func(string, func(error)) (func(), error) {
	return func(dev string, failed func(error)) (func(), error) {
		addrs := []netip.Addr{netip.IPv4Unspecified(), netip.IPv6Unspecified()}
		if p.Address != "" {
			a, err := netip.ParseAddr(p.Address)
			if err != nil {
				return nil, err
			}
			addrs = []netip.Addr{a.Unmap()}
		}
		var cl []func()
		var errs []error
		var wg sync.WaitGroup
		for _, a := range addrs {
			at := netip.AddrPortFrom(a, uint16(p.Port))
			if p.Type == "tcp-connect" {
				l, err := slaListenTCP(dev, at)
				if err != nil {
					errs = append(errs, err)
					continue
				}
				wg.Add(1)
				go func() { defer wg.Done(); slaServeTCP(l, failed) }()
				cl = append(cl, func() { l.Close() })
				continue
			}
			var pc net.PacketConn
			var err error
			if a.IsUnspecified() { // answers from the address asked
				pc, err = listenSvcUDP(at, dev, false)
			} else {
				pc, err = r.open(dev, at)
			}
			if err != nil {
				errs = append(errs, err)
				continue
			}
			s := &slaRespSock{key: slaSockKey{dev, at}, conn: pc, static: true, senders: map[netip.AddrPort]*slaSender{}}
			r.mu.Lock()
			r.socks[s.key] = s
			r.mu.Unlock()
			wg.Add(1)
			go func() {
				defer wg.Done()
				if err := r.serveMeasure(s); err != nil && !errors.Is(err, net.ErrClosed) {
					failed(err)
				}
			}()
			cl = append(cl, func() { pc.Close() })
		}
		if len(cl) == 0 {
			return nil, errors.Join(errs...)
		}
		return func() {
			for _, f := range cl {
				f()
			}
			wg.Wait()
		}, nil
	}
}

func slaListenTCP(dev string, at netip.AddrPort) (net.Listener, error) {
	lc := net.ListenConfig{}
	lc.SetMultipathTCP(false)
	if dev != "" {
		lc.Control = bindToDevice(dev)
	}
	network := "tcp4"
	if at.Addr().Is6() {
		network = "tcp6"
	}
	return lc.Listen(context.Background(), network, at.String())
}

// slaServeTCP takes connections and closes them: a tcp-connect operation wants no more.
func slaServeTCP(l net.Listener, failed func(error)) {
	for {
		c, err := l.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			var ne net.Error
			if errors.As(err, &ne) || errors.Is(err, syscall.EMFILE) || errors.Is(err, syscall.ECONNABORTED) {
				time.Sleep(50 * time.Millisecond)
				continue
			}
			failed(err)
			return
		}
		_ = c.SetDeadline(time.Now().Add(slaTCPDeadline))
		_ = c.Close()
	}
}

// close ends the ports that control messages opened.
func (r *slaResponder) close() {
	r.mu.Lock()
	r.closed = true
	for _, s := range r.socks {
		if !s.static {
			s.conn.Close()
		}
	}
	r.mu.Unlock()
	r.wg.Wait()
}

func (r *slaResponder) status() SLAResponderStatus {
	r.mu.Lock()
	defer r.mu.Unlock()
	st := r.st
	now := r.now()
	for _, s := range r.socks {
		for who, x := range s.senders {
			if now.Before(x.until) {
				st.Senders = append(st.Senders, SLASender{Source: who.String(), Local: s.key.at.String(), VRF: s.key.dev, Until: x.until, Packets: x.seq})
			}
		}
	}
	slices.SortFunc(st.Senders, func(a, b SLASender) int {
		return strings.Compare(a.Local+" "+a.Source, b.Local+" "+b.Source)
	})
	return st
}

// ---------------------------------------------------------------- unit and API

// slaRespRun is the running responder.
type slaRespRun struct {
	eng     *slaResponder
	control *vrfBinder
	bind    svcVRFs
	ports   []SLAResponderPort
	binders []*vrfBinder
}

// slaPortBind is where a permanent port answers: its VRF, or the global table.
func slaPortBind(c *Config, p SLAResponderPort) svcVRFs {
	if p.VRF == "" {
		if len(c.VRFs) == 0 {
			return nil
		}
		return svcVRFs{svcVRFDefault}
	}
	return svcVRFs{p.VRF}
}

// slaKeyUnit publishes "ip sla key-chain" to the operations and the responder.
func (r *Router) slaKeyUnit() *unit {
	u := &unit{name: "ip-sla-key-chain", class: classUpdate,
		spec: func(c *Config) any {
			if c.SLAKeyChain == "" {
				return nil
			}
			return c.SLAKeyChain
		},
		start: func(c *Config) error {
			if keyChainOf(c.KeyChains, c.SLAKeyChain) == nil {
				slog.Warn("ip sla key-chain: no such key chain; control messages cannot be signed", "name", c.SLAKeyChain)
			}
			setSLAKeyChain(c.SLAKeyChain)
			delete(r.st.stops, "ip-sla-key-chain") // an update: one stop is enough
			r.onStop("ip-sla-key-chain", func() { setSLAKeyChain("") })
			return nil
		}}
	u.update = func(_, c *Config) error { return u.start(c) }
	return u
}

// slaResponderUnit runs the responder. A change opens every port anew: the operations of
// other routers repeat by themselves.
func (r *Router) slaResponderUnit() *unit {
	const name = "ip-sla-responder"
	return &unit{name: name, class: classResource, deps: []string{"service-vrfs"},
		spec: func(c *Config) any {
			x := c.SLAResponder
			if x == nil || !x.Enabled && len(x.Ports) == 0 {
				return nil
			}
			return struct {
				R    SLAResponderConfig
				VRFs bool
			}{*x, len(c.VRFs) > 0}
		},
		start: func(c *Config) error {
			x := c.SLAResponder
			run := &slaRespRun{eng: newSLAResponder(), bind: x.bind(), ports: x.Ports}
			r.slaResp.Store(run)
			r.onStop(name, func() { r.slaResp.Store(nil); run.eng.close() })
			for i, p := range x.Ports {
				b := newVRFBinder("ip sla responder "+p.Type+" "+strconv.Itoa(p.Port), slaPortBind(c, p), run.eng.openStatic(p))
				run.binders = append(run.binders, b)
				if err := b.sync(); err != nil { // the address may come later: tried again
					slog.Warn("ip sla responder: port not open yet", "port", p.Port, "err", err)
				}
				r.onStop(name, b.closeAll)
				r.launch(name, name+"-port-"+strconv.Itoa(i), b.run)
			}
			if !x.Enabled {
				return nil
			}
			run.control = newVRFBinder("ip sla responder", run.bind, udpOpener(func(dev string) ([]net.PacketConn, error) {
				return listenSvc(dev, ":"+strconv.Itoa(slaControlPort))
			}, run.eng.serveControl))
			return r.startBinder(name, run.control)
		}}
}

func (r *Router) slaRespStatus() SLAResponderStatus {
	run := r.slaResp.Load()
	if run == nil {
		return SLAResponderStatus{}
	}
	st := run.eng.status()
	st.KeyChain = slaKeyChain()
	if run.control != nil {
		st.Enabled = true
		st.Listeners = run.control.listeners(run.bind)
	}
	for i, p := range run.ports {
		s := SLARespPortState{SLAResponderPort: p, State: "listening"}
		b := run.binders[i]
		b.mu.Lock()
		for _, k := range b.socks {
			if k.err != "" {
				s.State = k.err
			}
		}
		b.mu.Unlock()
		st.Ports = append(st.Ports, s)
	}
	return st
}

func (r *Router) slaAPI(mux *apiMux, js func(http.ResponseWriter, any)) {
	mux.HandleFunc("GET /api/ip-sla/aggregated", func(w http.ResponseWriter, _ *http.Request) { js(w, r.trackerIfRunning().Aggregated()) })
	mux.HandleFunc("GET /api/ip-sla/history", func(w http.ResponseWriter, _ *http.Request) { js(w, r.trackerIfRunning().SLAHistories()) })
	mux.HandleFunc("GET /api/ip-sla/reactions", func(w http.ResponseWriter, _ *http.Request) { js(w, r.trackerIfRunning().Reactions()) })
	mux.HandleFunc("GET /api/ip-sla/responder", func(w http.ResponseWriter, _ *http.Request) { js(w, r.slaRespStatus()) })
	mux.HandleFunc("GET /api/ip-sla/twamp", func(w http.ResponseWriter, _ *http.Request) { js(w, r.twampStatus()) })
}

// slaResponderAllow are the accept rules of the responder (firewall_allow.go). The
// ports that control messages open need none: see openFor.
func (a *allowList) slaResponderAllow() {
	x := a.c.SLAResponder
	if x == nil {
		return
	}
	if x.Enabled {
		for _, in := range a.boundMatches(x.bind()) {
			a.add("ip sla responder", "%sudp dport %d", in, slaControlPort)
		}
	}
	for _, p := range x.Ports {
		proto, dst := "udp", ""
		if p.Type == "tcp-connect" {
			proto = "tcp"
		}
		if ad, err := netip.ParseAddr(p.Address); err == nil {
			dst = "ip daddr " + ad.String() + " "
			if ad.Is6() {
				dst = "ip6 daddr " + ad.String() + " "
			}
		}
		for _, in := range a.boundMatches(slaPortBind(a.c, p)) {
			a.add("ip sla responder "+p.Type, "%s%s%s dport %d", in, dst, proto, p.Port)
		}
	}
}

// slaSvcBindings are the responder's sockets that must keep out of VRFs (svc_vrf.go).
func slaSvcBindings(c *Config) []svcBinding {
	x := c.SLAResponder
	if x == nil {
		return nil
	}
	var out []svcBinding
	if x.Enabled {
		out = append(out, svcBinding{name: "ip sla responder", vrfs: x.bind(), udp: []int{slaControlPort}, line: "ip sla responder vrf"})
	}
	for _, p := range x.Ports {
		b := svcBinding{name: "ip sla responder " + p.Type, vrfs: slaPortBind(c, p), line: "ip sla responder " + p.Type + " ... vrf"}
		if p.Type == "tcp-connect" {
			b.tcp = []int{p.Port}
		} else {
			b.udp = []int{p.Port}
		}
		out = append(out, b)
	}
	return out
}
