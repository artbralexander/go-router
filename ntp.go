package main

// NTP client and server (docs/system.md#ntp). The image has no NTP daemon of its own
// that could be bound to a VRF or authenticated, so the router polls its servers
// itself and disciplines the kernel clock with adjtimex: a small offset is slewed, a
// large one (over 128 ms, seen twice, or at the first synchronisation) is stepped.
// Selection is simpler than RFC 5905's clustering: candidates are the reachable,
// synchronised and (when required) authenticated servers; with three or more, those
// far from the median offset are falsetickers; the preferred server wins, else the
// lowest stratum and root distance. With "ntp access-group serve-only" the router
// answers clients itself.

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"net"
	"net/netip"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// NTPConfig is "ntp ..." (IOS).
type NTPConfig struct {
	Servers      []NTPServer `json:"servers,omitempty"`
	Keys         []NTPKey    `json:"keys,omitempty"`
	Authenticate bool        `json:"authenticate,omitempty"`    // ntp authenticate
	TrustedKeys  []int       `json:"trusted_keys,omitempty"`    // ntp trusted-key N
	Source       string      `json:"source,omitempty"`          // ntp source IF
	ServeACL     string      `json:"serve_acl,omitempty"`       // ntp access-group serve-only ACL
	VRFs         []string    `json:"vrfs,omitempty"`            // ntp vrf NAME: the server answers only in these ("default": the global table; svc_vrf.go)
	Master       int         `json:"master,omitempty"`          // ntp master [STRATUM]: serve unsynchronised
	NoUpdateTime bool        `json:"no_clock_update,omitempty"` // "no ntp update-clock": measure only (extension)
}

// NTPServer is "ntp server [vrf V] HOST [key N] [prefer] [source IF] [version N] [iburst] [minpoll N] [maxpoll N]".
type NTPServer struct {
	Host    string `json:"host"`
	VRF     string `json:"vrf,omitempty"`
	Key     int    `json:"key,omitempty"`
	Prefer  bool   `json:"prefer,omitempty"`
	Source  string `json:"source,omitempty"`
	Version int    `json:"version,omitempty"` // 3 or 4 (default 4)
	IBurst  bool   `json:"iburst,omitempty"`
	MinPoll int    `json:"minpoll,omitempty"` // log2 seconds, 4..17 (default 6)
	MaxPoll int    `json:"maxpoll,omitempty"` // default 10
}

// NTPKey is "ntp authentication-key N md5|sha1|sha256 SECRET".
type NTPKey struct {
	ID     int    `json:"id"`
	Type   string `json:"type"`
	Secret string `json:"secret"`
}

func (s NTPServer) minPoll() int { return orInt(s.MinPoll, 6) }
func (s NTPServer) maxPoll() int { return max(orInt(s.MaxPoll, 10), s.minPoll()) }
func (s NTPServer) version() int { return orInt(s.Version, 4) }

var ntpSecretRE = func(s string) bool {
	if s == "" || len(s) > 64 {
		return false
	}
	for _, r := range s {
		if r <= ' ' || r > '~' {
			return false
		}
	}
	return true
}

func (n *NTPConfig) validate(c *Config) error {
	if n == nil {
		return nil
	}
	keys := map[int]bool{}
	for _, k := range n.Keys {
		if k.ID < 1 || k.ID > 65535 {
			return fmt.Errorf("authentication-key %d: must be 1-65535", k.ID)
		}
		if keys[k.ID] {
			return fmt.Errorf("authentication-key %d is defined twice", k.ID)
		}
		keys[k.ID] = true
		if !slices.Contains([]string{"md5", "sha1", "sha256"}, k.Type) {
			return fmt.Errorf("authentication-key %d: type must be md5, sha1 or sha256", k.ID)
		}
		if k.Secret != redacted && !ntpSecretRE(k.Secret) {
			return fmt.Errorf("authentication-key %d: the key is 1-64 printable characters without spaces", k.ID)
		}
	}
	for _, id := range n.TrustedKeys {
		if !keys[id] {
			return fmt.Errorf("trusted-key %d: no such authentication-key", id)
		}
	}
	vrfs := map[string]bool{}
	for _, v := range c.VRFs {
		vrfs[v.Name] = true
	}
	seen := map[string]bool{}
	for _, s := range n.Servers {
		if err := checkNTPHost(s.Host); err != nil {
			return err
		}
		k := s.VRF + "|" + strings.ToLower(s.Host)
		if seen[k] {
			return fmt.Errorf("server %s is configured twice", s.Host)
		}
		seen[k] = true
		if s.VRF != "" && !vrfs[s.VRF] {
			return fmt.Errorf("server %s: vrf %s is not defined", s.Host, s.VRF)
		}
		if s.Key != 0 && !keys[s.Key] {
			return fmt.Errorf("server %s: key %d is not defined (ntp authentication-key)", s.Host, s.Key)
		}
		if s.Key != 0 && n.Authenticate && !slices.Contains(n.TrustedKeys, s.Key) {
			return fmt.Errorf("server %s: key %d is not trusted (ntp trusted-key %d)", s.Host, s.Key, s.Key)
		}
		if s.Version != 0 && (s.Version < 3 || s.Version > 4) {
			return fmt.Errorf("server %s: version must be 3 or 4", s.Host)
		}
		if s.MinPoll != 0 && (s.MinPoll < 4 || s.MinPoll > 17) || s.MaxPoll != 0 && (s.MaxPoll < 4 || s.MaxPoll > 17) {
			return fmt.Errorf("server %s: minpoll and maxpoll are 4-17 (log2 seconds)", s.Host)
		}
		if s.MinPoll != 0 && s.MaxPoll != 0 && s.MaxPoll < s.MinPoll {
			return fmt.Errorf("server %s: maxpoll is below minpoll", s.Host)
		}
		if s.Source != "" {
			if err := validIfname(s.Source); err != nil {
				return fmt.Errorf("server %s: source %w", s.Host, err)
			}
		}
	}
	if n.Source != "" {
		if err := validIfname(n.Source); err != nil {
			return fmt.Errorf("source %w", err)
		}
	}
	if n.ServeACL != "" && !c.hasAccessList(n.ServeACL) {
		return fmt.Errorf("access-group serve-only %s: no such access list", n.ServeACL)
	}
	if err := settleVRFList("ntp", &n.VRFs); err != nil {
		return err
	}
	if n.Master < 0 || n.Master > 15 {
		return fmt.Errorf("master: stratum must be 1-15")
	}
	if n.Master > 0 && n.ServeACL == "" {
		return fmt.Errorf("master needs \"ntp access-group serve-only ACL\": nobody would be served")
	}
	return nil
}

func checkNTPHost(h string) error {
	if _, err := netip.ParseAddr(h); err == nil {
		if strings.Contains(h, "%") {
			return fmt.Errorf("server %s: no zone index", h)
		}
		return nil
	}
	if err := checkHostName(strings.TrimSuffix(h, ".")); err != nil || !strings.Contains(h, ".") && len(h) > 63 {
		return fmt.Errorf("server %q is neither an address nor a host name", h)
	}
	return nil
}

// ---------------------------------------------------------------- clock control

// clockControl adjusts the system clock; ntp_linux.go has the kernel's, tests a fake.
type clockControl interface {
	Step(d time.Duration) error
	Slew(d time.Duration) error
	// Synced tells the kernel the clock is synchronised, with an error estimate (the
	// kernel then also keeps the hardware clock in step).
	Synced(maxErr, estErr time.Duration) error
}

const (
	ntpStepThreshold = 0.128 // seconds
	ntpPort          = 123
	ntpPanic         = 1000.0 // seconds: refused after the first synchronisation
)

// ---------------------------------------------------------------- engine

type ntpPeer struct {
	cfg   NTPServer
	key   *ntpKey
	src   string // source interface
	addr  netip.Addr
	reach uint8
	poll  int // log2 seconds
	good  int // good samples at this poll
	last  time.Time

	samples []ntpSample // newest last, at most 8
	offset  float64
	delay   float64
	jitter  float64
	disp    float64

	stratum   uint8
	refID     uint32
	leap      uint8
	rootDelay float64
	rootDisp  float64
	auth      string // "", "ok", "failed"
	err       string
	denied    time.Time // kiss-o'-death DENY/RSTR until
	state     byte      // '*' system peer, '+' candidate, 'x' falseticker, ' ' none
	sent      uint64
	received  uint64
}

func (p *ntpPeer) filtered() (ntpSample, bool) {
	if len(p.samples) == 0 {
		return ntpSample{}, false
	}
	best := p.samples[0]
	for _, s := range p.samples[1:] {
		if s.delay < best.delay {
			best = s
		}
	}
	return best, true
}

func (p *ntpPeer) rootDistance() float64 {
	return p.rootDelay/2 + p.rootDisp + p.delay/2 + p.disp + p.jitter
}

type ntpEngine struct {
	mu    sync.Mutex
	cfg   NTPConfig
	keys  map[int]*ntpKey
	peers []*ntpPeer
	clock clockControl
	ref   func() *clockRef // the time of PTP while that sets the clock (sysclock.go)
	now   func() time.Time
	// query sends one request; tests replace it
	query func(ctx context.Context, p *ntpPeer, pkt []byte) ([]byte, time.Time, time.Time, error)
	// interval turns a poll exponent into a wait; tests shorten it
	interval func(exp int) time.Duration

	sysPeer    *ntpPeer
	synced     bool
	everSynced bool
	bigCount   int // consecutive samples over the step threshold
	lastAdjust time.Time
	lastOffset float64
	clockErr   string
	disagrees  bool // PTP sets the clock, and the servers have another time
	void       bool // the clock had another owner and was not corrected since
	steps      int
	slews      int

	served    uint64
	refused   uint64
	serveRate map[netip.Addr]int
}

func newNTPEngine(cfg *NTPConfig, clock clockControl) *ntpEngine {
	e := &ntpEngine{clock: clock, now: time.Now, ref: func() *clockRef { return nil }, interval: func(exp int) time.Duration { return time.Duration(1<<exp) * time.Second }}
	e.query = e.udpQuery
	e.setConfig(cfg)
	return e
}

// setConfig takes a new configuration: servers that stay keep their state.
func (e *ntpEngine) setConfig(cfg *NTPConfig) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.cfg = *cfg
	e.keys = map[int]*ntpKey{}
	for _, k := range cfg.Keys {
		e.keys[k.ID] = &ntpKey{id: k.ID, typ: k.Type, secret: []byte(k.Secret)}
	}
	old := map[string]*ntpPeer{}
	for _, p := range e.peers {
		old[p.cfg.VRF+"|"+p.cfg.Host] = p
	}
	e.peers = nil
	for _, s := range cfg.Servers {
		p := old[s.VRF+"|"+s.Host]
		if p == nil || p.cfg != s {
			p = &ntpPeer{cfg: s, poll: s.minPoll(), state: ' '}
		}
		p.key = nil
		if s.Key != 0 {
			p.key = e.keys[s.Key]
		}
		p.src = orStr(s.Source, cfg.Source)
		e.peers = append(e.peers, p)
	}
	if e.sysPeer != nil && !slices.Contains(e.peers, e.sysPeer) {
		e.sysPeer = nil
	}
	e.selectLocked()
}

// run polls every server until ctx ends.
func (e *ntpEngine) run(ctx context.Context) error {
	var wg sync.WaitGroup
	e.mu.Lock()
	peers := slices.Clone(e.peers)
	e.mu.Unlock()
	for _, p := range peers {
		wg.Add(1)
		go func() { defer wg.Done(); e.pollLoop(ctx, p) }()
	}
	wg.Wait()
	return nil
}

func (e *ntpEngine) pollLoop(ctx context.Context, p *ntpPeer) {
	burst := 0
	if p.cfg.IBurst {
		burst = 4
	}
	wait := time.Duration(0)
	for {
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
		e.poll(ctx, p)
		e.mu.Lock()
		next := e.interval(p.poll)
		if burst > 0 { // iburst: the first exchanges two seconds apart
			burst--
			next = e.interval(1)
		}
		if !p.denied.IsZero() && p.denied.After(e.now()) {
			next = p.denied.Sub(e.now())
		}
		e.mu.Unlock()
		// spread the polls a little, as ntpd does, so that many routers do not
		// arrive at a server in step
		wait = next - next/16 + time.Duration(randUint64()%uint64(next/8+1))
	}
}

func randUint64() uint64 {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return binary.BigEndian.Uint64(b[:])
}

// poll makes one exchange with a server and feeds the result to the clock.
func (e *ntpEngine) poll(ctx context.Context, p *ntpPeer) {
	e.mu.Lock()
	req := &ntpPacket{Version: uint8(p.cfg.version()), Mode: ntpModeClient, Poll: int8(p.poll), Transmit: ntpTime(randUint64())}
	key := p.key
	nonce := req.Transmit
	p.reach <<= 1
	p.sent++
	e.mu.Unlock()
	raw, t1, t4, err := e.query(ctx, p, req.marshal(key))
	e.mu.Lock()
	defer e.mu.Unlock()
	if err == nil {
		err = e.accept(p, raw, nonce, t1, t4)
	}
	if err != nil {
		if p.err != err.Error() {
			slog.Debug("ntp server not usable", "proto", "ntp", "server", p.cfg.Host, "err", err)
		}
		p.err = err.Error()
		if p.reach == 0 {
			p.poll = p.cfg.minPoll()
			p.good = 0
			p.samples = nil
		}
	} else {
		p.err = ""
		p.received++
		p.good++
		if p.good >= 8 && p.poll < p.cfg.maxPoll() {
			p.poll++
			p.good = 0
		}
	}
	e.selectLocked()
	if err == nil && p == e.sysPeer {
		e.discipline(p)
	}
}

// accept checks a reply (RFC 5905 8 "packet sanity") and records the sample.
func (e *ntpEngine) accept(p *ntpPeer, raw []byte, nonce ntpTime, t1, t4 time.Time) error {
	r, err := parseNTP(raw)
	if err != nil {
		return err
	}
	if r.Mode != ntpModeServer {
		return fmt.Errorf("reply has mode %d", r.Mode)
	}
	if r.Origin != nonce {
		return errors.New("reply does not answer our request (bogus or replayed)")
	}
	if p.key != nil || e.cfg.Authenticate {
		if p.key == nil {
			p.auth = "failed"
			return errors.New("ntp authenticate is on and the server has no key")
		}
		if !p.key.verify(raw, r) {
			p.auth = "failed"
			return errors.New("authentication failed (wrong key or no MAC)")
		}
		p.auth = "ok"
	}
	if r.Stratum == 0 { // kiss-o'-death
		code := strings.Trim(refIDString(1, r.RefID), ".")
		switch code {
		case "DENY", "RSTR":
			p.denied = e.now().Add(time.Hour)
			return fmt.Errorf("server refuses us (kiss code %s): not asked again for an hour", code)
		case "RATE":
			p.poll = min(p.poll+1, 17)
			return errors.New("server asks us to poll less often (kiss code RATE)")
		}
		return fmt.Errorf("kiss code %s", code)
	}
	if r.Leap == ntpLeapUnsync || r.Stratum >= ntpMaxStratum {
		p.stratum, p.leap = r.Stratum, r.Leap
		return errors.New("server is not synchronised")
	}
	if r.Transmit == 0 || r.Receive == 0 {
		return errors.New("reply has no timestamps")
	}
	t2, t3 := fromNTP(r.Receive, t1), fromNTP(r.Transmit, t1)
	off, delay := ntpExchange(t1, t2, t3, t4)
	if delay > 16 {
		return fmt.Errorf("round trip of %.1f s is too long", delay)
	}
	p.reach |= 1
	p.last = e.now()
	p.stratum, p.refID, p.leap = r.Stratum, r.RefID, r.Leap
	p.rootDelay, p.rootDisp = ntpShortSeconds(r.RootDelay), ntpShortSeconds(r.RootDisp)
	p.samples = append(p.samples, ntpSample{at: p.last, offset: off, delay: delay, disp: math.Pow(2, float64(r.Precision))})
	if len(p.samples) > 8 {
		p.samples = p.samples[1:]
	}
	best, _ := p.filtered()
	p.offset, p.delay, p.disp = best.offset, best.delay, best.disp
	var sq float64
	for _, s := range p.samples {
		sq += (s.offset - best.offset) * (s.offset - best.offset)
	}
	p.jitter = math.Sqrt(sq / float64(len(p.samples)))
	return nil
}

// selectLocked marks the candidates and chooses the system peer.
func (e *ntpEngine) selectLocked() {
	now := e.now()
	var cands []*ntpPeer
	for _, p := range e.peers {
		p.state = ' '
		_, ok := p.filtered()
		if !ok || p.reach == 0 || p.leap == ntpLeapUnsync || p.stratum == 0 || p.stratum >= ntpMaxStratum ||
			p.err != "" && p.reach&1 == 0 || p.auth == "failed" || p.denied.After(now) {
			continue
		}
		cands = append(cands, p)
	}
	if len(cands) >= 3 {
		offs := make([]float64, len(cands))
		for i, p := range cands {
			offs[i] = p.offset
		}
		sort.Float64s(offs)
		median := offs[len(offs)/2]
		if len(offs)%2 == 0 {
			median = (offs[len(offs)/2-1] + offs[len(offs)/2]) / 2
		}
		var keep []*ntpPeer
		for _, p := range cands {
			if math.Abs(p.offset-median) > math.Max(ntpStepThreshold, 4*p.rootDistance()) {
				p.state = 'x'
				continue
			}
			keep = append(keep, p)
		}
		cands = keep
	}
	var best *ntpPeer
	for _, p := range cands {
		p.state = '+'
		switch {
		case best == nil:
			best = p
		case p.cfg.Prefer != best.cfg.Prefer:
			if p.cfg.Prefer {
				best = p
			}
		case p.stratum != best.stratum:
			if p.stratum < best.stratum {
				best = p
			}
		case p.rootDistance() < best.rootDistance():
			best = p
		}
	}
	// keep the current system peer unless the new one is clearly better: no flapping
	// between two equal servers
	if cur := e.sysPeer; cur != nil && best != nil && cur != best && slices.Contains(cands, cur) &&
		cur.cfg.Prefer == best.cfg.Prefer && cur.stratum == best.stratum && cur.rootDistance() < 2*best.rootDistance() {
		best = cur
	}
	if best != nil {
		best.state = '*'
	}
	if best != e.sysPeer {
		if best != nil {
			slog.Info("ntp: new time source", "proto", "ntp", "server", best.cfg.Host, "stratum", best.stratum)
		} else if e.sysPeer != nil {
			slog.Warn("ntp: no usable time source", "proto", "ntp")
		}
	}
	e.sysPeer = best
	e.synced = best != nil && e.everSynced && e.clockErr == "" && !e.void && !e.held()
}

// held: PTP sets the clock at the moment, NTP only measures (sysclock.go).
func (e *ntpEngine) held() bool {
	c, ok := e.clock.(interface{ held() bool })
	return ok && c.held()
}

// clockChanged voids what was measured: somebody else stepped the clock, or it has another owner.
func (e *ntpEngine) clockChanged() {
	e.mu.Lock()
	defer e.mu.Unlock()
	for _, p := range e.peers {
		p.samples, p.offset = nil, 0
	}
	e.bigCount, e.clockErr, e.disagrees = 0, "", false
	e.synced, e.void = false, true // until the next correction
}

// discipline steers the clock by the system peer's offset.
func (e *ntpEngine) discipline(p *ntpPeer) {
	off := p.offset
	if held := e.held(); held || e.cfg.NoUpdateTime {
		if far := held && math.Abs(off) > ntpStepThreshold; far != e.disagrees {
			if e.disagrees = far; far {
				slog.Warn("ntp: the time of PTP, which sets the clock, is not that of the NTP server", "proto", "ntp",
					"server", p.cfg.Host, "offset", time.Duration(off*float64(time.Second)).Round(time.Microsecond))
			}
		}
		e.lastOffset = off
		return
	}
	abs := math.Abs(off)
	var err error
	switch {
	case abs > ntpPanic && e.everSynced:
		err = fmt.Errorf("offset %.0f s is over the %.0f s limit: not followed (set the clock with \"clock set\")", off, ntpPanic)
	case abs > ntpStepThreshold:
		e.bigCount++
		if e.everSynced && e.bigCount < 2 {
			return // a single spike: wait for the next sample
		}
		d := time.Duration(off * float64(time.Second))
		if err = e.clock.Step(d); err == nil {
			e.steps++
			slog.Warn("ntp: clock stepped", "proto", "ntp", "offset", d.Round(time.Microsecond), "server", p.cfg.Host)
			for _, q := range e.peers { // offsets measured before the step are void
				q.samples = nil
				q.offset = 0
			}
		}
	default:
		e.bigCount = 0
		if err = e.clock.Slew(time.Duration(off * float64(time.Second))); err == nil {
			e.slews++
		}
	}
	if err == nil {
		dist := time.Duration(p.rootDistance() * float64(time.Second))
		err = e.clock.Synced(dist+time.Second/2, dist)
	}
	if err != nil {
		if e.clockErr != err.Error() {
			slog.Warn("ntp: cannot adjust the clock", "proto", "ntp", "err", err)
		}
		e.clockErr = err.Error()
		e.synced = false
		return
	}
	if !e.everSynced {
		slog.Info("ntp: clock synchronised", "proto", "ntp", "server", p.cfg.Host, "offset", time.Duration(off*float64(time.Second)).Round(time.Microsecond))
	}
	e.clockErr = ""
	e.everSynced, e.synced, e.void = true, true, false
	e.lastAdjust, e.lastOffset = e.now(), off
}

// ---------------------------------------------------------------- sockets

// ntpQueryTimeout is how long a reply is waited for.
var ntpQueryTimeout = 3 * time.Second

// udpQuery sends one request from the server's VRF and source and waits for the reply.
func (e *ntpEngine) udpQuery(ctx context.Context, p *ntpPeer, pkt []byte) ([]byte, time.Time, time.Time, error) {
	e.mu.Lock()
	cfg, src := p.cfg, p.src
	addr := p.addr
	again := p.reach == 0 && p.sent%8 == 1 // resolve again while unreachable
	e.mu.Unlock()
	if !addr.IsValid() || again && net.ParseIP(cfg.Host) == nil {
		a, err := resolveIn(ctx, cfg.VRF, cfg.Host)
		if err != nil {
			return nil, time.Time{}, time.Time{}, err
		}
		addr = a
		e.mu.Lock()
		p.addr = a
		e.mu.Unlock()
	}
	d := net.Dialer{Control: bindToDevice(cfg.VRF), Timeout: ntpQueryTimeout}
	if cfg.VRF == "" {
		d.Control = nil
	}
	if src != "" {
		la, err := ifaceSourceAddr(src, addr.Is6())
		if err != nil {
			return nil, time.Time{}, time.Time{}, err
		}
		d.LocalAddr = &net.UDPAddr{IP: la.AsSlice(), Zone: la.Zone()}
	}
	conn, err := d.DialContext(ctx, "udp", netip.AddrPortFrom(addr, 123).String())
	if err != nil {
		return nil, time.Time{}, time.Time{}, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(ntpQueryTimeout))
	t1 := time.Now()
	if _, err := conn.Write(pkt); err != nil {
		return nil, t1, t1, err
	}
	buf := make([]byte, 512)
	for {
		n, err := conn.Read(buf)
		t4 := time.Now()
		if err != nil {
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				return nil, t1, t4, errors.New("no reply")
			}
			return nil, t1, t4, err
		}
		return buf[:n], t1, t4, nil
	}
}

// ifaceSourceAddr is the address of an interface to send from, of the family wanted.
func ifaceSourceAddr(name string, v6 bool) (netip.Addr, error) {
	ifc, err := net.InterfaceByName(name)
	if err != nil {
		return netip.Addr{}, fmt.Errorf("source interface %s: %w", name, err)
	}
	addrs, _ := ifc.Addrs()
	for _, a := range addrs {
		pfx, err := netip.ParsePrefix(a.String())
		if err != nil {
			continue
		}
		ad := pfx.Addr()
		if ad.Is6() == v6 && !ad.IsLinkLocalUnicast() {
			return ad, nil
		}
	}
	fam := "IPv4"
	if v6 {
		fam = "IPv6"
	}
	return netip.Addr{}, fmt.Errorf("source interface %s has no %s address", name, fam)
}

// resolveIn looks a name up through the router's resolver, from a VRF.
func resolveIn(ctx context.Context, vrf, host string) (netip.Addr, error) {
	if a, err := netip.ParseAddr(host); err == nil {
		return a, nil
	}
	r := &net.Resolver{PreferGo: true}
	if vrf != "" {
		r.Dial = func(ctx context.Context, network, address string) (net.Conn, error) {
			d := net.Dialer{Control: bindToDevice(vrf)}
			return d.DialContext(ctx, network, address)
		}
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	addrs, err := r.LookupNetIP(ctx, "ip", host)
	if err != nil {
		return netip.Addr{}, fmt.Errorf("cannot resolve %s: %w", host, err)
	}
	if len(addrs) == 0 {
		return netip.Addr{}, fmt.Errorf("cannot resolve %s", host)
	}
	for _, a := range addrs { // IPv4 first: more often reachable from a home router
		if a.Unmap().Is4() {
			return a.Unmap(), nil
		}
	}
	return addrs[0], nil
}

// ---------------------------------------------------------------- server

// serveReply answers one client request, or returns nil to drop it.
func (e *ntpEngine) serveReply(raw []byte, from netip.Addr, rx time.Time, permit func(netip.Addr) bool) []byte {
	req, err := parseNTP(raw)
	if err != nil || req.Mode != ntpModeClient {
		return nil
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if !permit(from) {
		e.refused++
		return nil
	}
	if e.serveRate == nil {
		e.serveRate = map[netip.Addr]int{}
	}
	if e.serveRate[from]++; e.serveRate[from] > 8 { // per second, see ntpServer.run
		e.refused++
		return nil
	}
	resp := &ntpPacket{Version: req.Version, Mode: ntpModeServer, Poll: req.Poll, Precision: -20,
		Origin: req.Transmit, Receive: toNTP(rx)}
	switch p, ref := e.sysPeer, e.ref(); {
	case ref != nil && (ref.Stratum != 0 || e.cfg.Master > 0): // PTP sets the clock
		var id [4]byte
		copy(id[:], ref.ID)
		resp.Stratum, resp.RefID = ref.Stratum, binary.BigEndian.Uint32(id[:])
		if ref.Stratum == 0 { // the grandmaster does not say where its time is from
			resp.Stratum = uint8(e.cfg.Master)
		}
		resp.RootDelay, resp.RootDisp, resp.RefTime = secondsToShort(ref.Delay), secondsToShort(ref.Disp), toNTP(ref.At)
	case e.synced && p != nil:
		resp.Stratum = p.stratum + 1
		resp.RootDelay = secondsToShort(p.rootDelay + p.delay)
		resp.RootDisp = secondsToShort(p.rootDisp + p.disp + p.jitter)
		resp.RefTime = toNTP(e.lastAdjust)
		if p.addr.Is4() {
			resp.RefID = binary.BigEndian.Uint32(p.addr.AsSlice())
		} else {
			b := p.addr.As16()
			resp.RefID = binary.BigEndian.Uint32(b[:4])
		}
	case e.cfg.Master > 0:
		resp.Stratum = uint8(e.cfg.Master)
		resp.RefID = binary.BigEndian.Uint32([]byte("LOCL"))
		resp.RefTime = toNTP(rx.Add(-time.Minute))
		resp.RootDisp = secondsToShort(0.01)
	default:
		resp.Leap, resp.Stratum = ntpLeapUnsync, 0
		resp.RefID = binary.BigEndian.Uint32([]byte("INIT"))
		resp.Stratum = ntpMaxStratum
	}
	var key *ntpKey
	if req.MAC != nil {
		k := e.keys[int(req.KeyID)]
		if k == nil || !k.verify(raw, req) || e.cfg.Authenticate && !slices.Contains(e.cfg.TrustedKeys, k.id) {
			e.refused++
			return nil // a client that signs with a key we do not share gets no answer
		}
		key = k
	}
	e.served++
	resp.Transmit = toNTP(time.Now())
	return resp.marshal(key)
}

// ntpServer answers clients on UDP port 123 in the VRFs chosen with "ntp vrf". It
// outlives changes of the client side, whose engine it asks for each packet.
type ntpServer struct {
	engine func() *ntpEngine // nil result: being replaced
	permit atomic.Pointer[func(netip.Addr) bool]
	vrfs   atomic.Pointer[svcVRFs]
	bind   *vrfBinder
}

func newNTPServer(engine func() *ntpEngine, v svcVRFs, permit func(netip.Addr) bool) *ntpServer {
	s := &ntpServer{engine: engine}
	s.permit.Store(&permit)
	s.vrfs.Store(&v)
	s.bind = newVRFBinder("ntp", v, udpOpener(func(dev string) ([]net.PacketConn, error) {
		return listenSvc(dev, fmt.Sprintf(":%d", ntpPort))
	}, s.serve))
	return s
}

// set changes who is served and where; sockets that stay are not touched.
func (s *ntpServer) set(v svcVRFs, permit func(netip.Addr) bool) {
	s.permit.Store(&permit)
	s.vrfs.Store(&v)
	s.bind.set(v)
}

// serve answers on one socket until it is closed.
func (s *ntpServer) serve(conn net.PacketConn) error {
	buf := make([]byte, 512)
	for {
		n, from, err := conn.ReadFrom(buf)
		rx := time.Now()
		if err != nil {
			return err
		}
		ua, ok := udpSource(from)
		e := s.engine()
		if !ok || e == nil {
			continue
		}
		src, _ := netip.AddrFromSlice(ua.IP)
		if out := e.serveReply(buf[:n], src.Unmap(), rx, *s.permit.Load()); out != nil {
			_, _ = conn.WriteTo(out, from)
		}
	}
}

// run follows the VRFs and starts each second's request budget.
func (s *ntpServer) run(ctx context.Context) error {
	go func() {
		t := time.NewTicker(time.Second)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				if e := s.engine(); e != nil {
					e.mu.Lock()
					clear(e.serveRate)
					e.mu.Unlock()
				}
			}
		}
	}()
	return s.bind.run(ctx)
}

// fill adds the server's state to the status.
func (s *ntpServer) fill(st *NTPStatus) {
	st.Listeners = s.bind.listeners(*s.vrfs.Load())
	var why []string
	for _, l := range st.Listeners {
		if l.State == "listening" {
			st.Serving = true
		} else {
			why = append(why, l.VRF+": "+l.State)
		}
	}
	st.ServeError = strings.Join(why, "; ")
}

// ---------------------------------------------------------------- status

// NTPStatus is what "show ntp status" and "show ntp associations" print.
type NTPStatus struct {
	Synchronized  bool          `json:"synchronized"`
	Stratum       int           `json:"stratum"`
	Reference     string        `json:"reference,omitempty"`
	OffsetMS      float64       `json:"offset_ms"`
	RootDelayMS   float64       `json:"root_delay_ms"`
	RootDispMS    float64       `json:"root_dispersion_ms"`
	LastUpdate    string        `json:"last_update,omitempty"`
	ClockError    string        `json:"clock_error,omitempty"`
	ClockUpdate   bool          `json:"clock_update"`
	ClockOwner    string        `json:"clock_owner,omitempty"` // ptp: PTP sets the clock, NTP measures
	Disagrees     bool          `json:"ptp_differs,omitempty"` // ... and the NTP servers have another time
	Steps         int           `json:"steps"`
	Slews         int           `json:"slews"`
	Serving       bool          `json:"serving"`
	ServeError    string        `json:"serve_error,omitempty"`
	Served        uint64        `json:"served"`
	Listeners     []SvcListener `json:"listeners,omitempty"` // the VRFs clients are served in
	Refused       uint64        `json:"refused"`
	Master        int           `json:"master,omitempty"`
	Authenticate  bool          `json:"authenticate"`
	Associations  []NTPAssoc    `json:"associations"`
	KernelSynced  *bool         `json:"kernel_synced,omitempty"`
	KernelOffsetU int64         `json:"kernel_offset_us,omitempty"`
}

type NTPAssoc struct {
	Server    string  `json:"server"`
	Address   string  `json:"address,omitempty"`
	VRF       string  `json:"vrf,omitempty"`
	Source    string  `json:"source,omitempty"`
	State     string  `json:"state"` // "*", "+", "x" or " "
	Stratum   int     `json:"stratum"`
	RefID     string  `json:"ref_id,omitempty"`
	Reach     string  `json:"reach"` // octal, as ntpq shows it
	PollSec   int     `json:"poll"`
	WhenSec   int     `json:"when"` // seconds since the last reply, -1: never
	DelayMS   float64 `json:"delay_ms"`
	OffsetMS  float64 `json:"offset_ms"`
	JitterMS  float64 `json:"jitter_ms"`
	Prefer    bool    `json:"prefer,omitempty"`
	Key       int     `json:"key,omitempty"`
	Auth      string  `json:"auth,omitempty"`
	Error     string  `json:"error,omitempty"`
	Version   int     `json:"version"`
	Sent      uint64  `json:"sent"`
	Received  uint64  `json:"received"`
	RootDelay float64 `json:"root_delay_ms"`
	RootDisp  float64 `json:"root_dispersion_ms"`
}

func (e *ntpEngine) status() NTPStatus {
	e.mu.Lock()
	defer e.mu.Unlock()
	ms := func(s float64) float64 { return math.Round(s*1e6) / 1e3 }
	st := NTPStatus{Synchronized: e.synced, Stratum: ntpMaxStratum, ClockError: e.clockErr, ClockUpdate: !e.cfg.NoUpdateTime,
		Steps: e.steps, Slews: e.slews, Served: e.served, Refused: e.refused,
		Master: e.cfg.Master, Authenticate: e.cfg.Authenticate, Associations: []NTPAssoc{}}
	if e.held() {
		st.ClockOwner, st.Disagrees = "ptp", e.disagrees
	}
	if p := e.sysPeer; p != nil {
		st.Stratum = int(p.stratum) + 1
		st.Reference = p.addr.String()
		st.OffsetMS = ms(p.offset)
		st.RootDelayMS = ms(p.rootDelay + p.delay)
		st.RootDispMS = ms(p.rootDisp + p.disp + p.jitter)
	} else if e.cfg.Master > 0 {
		st.Stratum = e.cfg.Master
		st.Reference = ".LOCL."
	}
	if !e.lastAdjust.IsZero() {
		st.LastUpdate = e.lastAdjust.In(sysLocation()).Format(time.RFC3339)
	}
	now := e.now()
	for _, p := range e.peers {
		a := NTPAssoc{Server: p.cfg.Host, VRF: p.cfg.VRF, Source: p.src, State: string(p.state), Stratum: int(p.stratum),
			Reach: strconv.FormatUint(uint64(p.reach), 8), PollSec: 1 << p.poll, WhenSec: -1,
			DelayMS: ms(p.delay), OffsetMS: ms(p.offset), JitterMS: ms(p.jitter), Prefer: p.cfg.Prefer, Key: p.cfg.Key,
			Auth: p.auth, Error: p.err, Version: p.cfg.version(), Sent: p.sent, Received: p.received,
			RootDelay: ms(p.rootDelay), RootDisp: ms(p.rootDisp)}
		if p.addr.IsValid() {
			a.Address = p.addr.String()
		}
		if p.stratum > 0 && p.stratum < ntpMaxStratum {
			a.RefID = refIDString(p.stratum, p.refID)
		} else if p.stratum == 0 {
			a.Stratum = ntpMaxStratum
		}
		if !p.last.IsZero() {
			a.WhenSec = int(now.Sub(p.last).Seconds())
		}
		st.Associations = append(st.Associations, a)
	}
	return st
}
