package main

// The runtime of subscriber sessions (docs/subscribers.md): who is there, what the method
// lists say about him, and the session with its addresses, speed, access list, limits and
// accounting. What the operating system does is behind subKernel (subscriber_linux.go),
// which the tests replace.
//
// Hosts are found in two ways. The programs report those that they do not know
// (subscriber_bpf.go); and the DHCP server and relay agent ask before they answer a host
// (gate), and tell what they gave it (bound).
//
// x.mu guards everything here. Nothing waits for a server with it held.

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net"
	"net/netip"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	subLease     = 120 * time.Second // how long sessions go on without the daemon
	subRenew     = 10 * time.Second
	subPoll      = 100 * time.Millisecond
	subWaitMax   = 512 // logins that wait for a server
	subWaitPort  = 256 // of one interface; half of them for hosts that tried before
	subHold      = 60 * time.Second
	subHoldDead  = 10 * time.Second // no server answered
	subHeldMax   = 8192
	subNoAddress = 90 * time.Second // from the login to an address
	subAddrMax   = 16
	subAnswerIn  = 15 * time.Second
	subLogMax    = 20 // refusals in the log per minute
	subFailMax   = 32

	protoSub = "subscriber" // RIB: Framed-Route

	subWhyLease  = "the DHCP lease is over"
	subWhyGone   = "the host gave its address back"
	subWhyNoAddr = "the host has no address"
	subWhyIface  = "the interface is gone"
	subWhyConfig = "ip subscriber was removed or changed"
	subWhyLost   = "the session could not be taken over after a restart"
	subWhyFilter = "its access list cannot be used any more"
)

func init() {
	for why, cause := range map[string]uint32{subWhyLease: radTermLostCarrier, subWhyGone: radTermUserRequest, subWhyNoAddr: radTermUserError,
		subWhyIface: radTermLostCarrier, subWhyConfig: radTermAdminReset, subWhyLost: radTermNASRequest, subWhyFilter: radTermNASError} {
		vpnCauses[why] = cause
	}
}

// subscriberRT is the runtime; the DHCP server and relay agent find it here.
var subscriberRT = newSubscribers(openSubKernel, func() *aaaEngine { return aaaRT.engine() })

type subKernel interface {
	tcBackend
	Now() uint64  // of the programs' clock
	Boot() string // changes with each boot
	Nets(port string) []netip.Prefix
	Raise(port string) error // up, now that it is closed
	Lower(port string) error
	// Greet makes a host learn the router's addresses at once: it asked before it was
	// let in, and has given up or waits.
	Greet(port string, mac [6]byte, host netip.Addr)
	LoadACLs(script string) error // "": none
	HasACLs() bool
	// Queues makes the classes of a device, bit/s by session number; reset: from nothing.
	Queues(dev string, set map[uint32]uint64, del []uint32, reset bool) error
	NoQueues(dev string)
}

// subKey is what a session is known by: l2-connected a MAC address, routed an address or
// an IPv6 /64.
type subKey struct {
	Port string
	MAC  [6]byte
	Host netip.Prefix
}

func (k subKey) String() string {
	if k.Host.IsValid() {
		if k.Host.IsSingleIP() {
			return k.Host.Addr().String()
		}
		return k.Host.String()
	}
	return dotMAC(k.MAC)
}

// dotMAC is the notation of IOS, which is also the user name of a login by MAC address.
func dotMAC(m [6]byte) string {
	return fmt.Sprintf("%02x%02x.%02x%02x.%02x%02x", m[0], m[1], m[2], m[3], m[4], m[5])
}

// subAddr is an address of a session.
type subAddr struct {
	P    netip.Prefix
	How  string // dhcp, radius, learned or route
	Seen time.Time
}

type subSess struct {
	Key     subKey
	N       uint32 // for the programs
	ID      string // also the accounting ID
	VRF     string
	User    string
	Method  string
	Radius  bool
	Grant   subGrant
	Filter  string
	Speed   userSpeed
	Addrs   []subAddr
	Lease   time.Time // of DHCP; zero: none, or without end
	Remote  string
	Circuit string
	Name    string // of the host, from DHCP

	Limit, Idle time.Duration
	Begun, Up   time.Time
	Until       time.Time
	Active      time.Time
	Acct        vpnSession
	In, Out     espUsage // with Base
	Base        [2]espUsage

	rate   subPolicyRate
	queued bool // its class is there
	notes  []string
	lines  *subLine
}

// subAsk is a host that wants in.
type subAsk struct {
	Key             subKey
	Addr            netip.Addr // known already
	Remote, Circuit string
	Name            string
	Again           []func() // what waits for the login
	Begun           time.Time
}

type SubFailure struct {
	Time      time.Time `json:"time"`
	Interface string    `json:"interface"`
	Host      string    `json:"host"`
	Reason    string    `json:"reason"`
}

type subPortRT struct {
	line     *subLine
	idx      int
	attached bool
	down     bool // kept down by us
	err      string
	nets     []netip.Prefix
	own      map[string]bool // keys of the router's addresses in the map
	crowd    subCrowd
	waiting  int
	queues   *subQueues
}

// subQueues is what a device's classes should be and are. The worker owns have.
type subQueues struct {
	want  map[uint32]uint64
	have  map[uint32]uint64
	idx   int
	dirty bool
	err   string
	retry time.Time
}

type subRouteKey struct {
	vrf    string
	prefix netip.Prefix
}

type subscribers struct {
	open   func() (subKernel, error)
	engine func() *aaaEngine
	client *dot1xClient
	acct   *vpnAcct
	rib    func(vrf string) *MainRIB
	now    func() time.Time
	file   string

	mu       sync.Mutex
	k        subKernel
	err      string
	cfg      *Config
	plan     *subPlan
	ports    map[string]*subPortRT
	sess     map[subKey]*subSess
	byN      map[uint32]*subSess
	nextN    uint32
	owner    map[subRouteKey]*subSess
	wide     map[subRouteKey]*subSess // those of owner that are no single address and no /64
	wait     map[subKey]*subAsk
	held     map[subKey]time.Time
	failures []SubFailure
	logged   int
	logSince time.Time
	acls     map[string]uint32 // numbers of the access lists in use
	aclText  string
	routes   map[subRouteKey]*subSess
	renewed  time.Time
	ticks    int
	running  bool
	restored bool

	// what has to be in the file before a server hears of it
	dirty   bool
	saved   time.Time
	pause   time.Duration
	records []vpnRecord            // not given to acct yet
	ending  map[string]subSavedEnd // stops that no server has taken yet
	filing  sync.Mutex

	any  atomic.Bool // there are interfaces with subscribers
	view subView
	stop chan struct{}
	done sync.WaitGroup
	kick chan struct{} // for the queues
}

func newSubscribers(open func() (subKernel, error), engine func() *aaaEngine) *subscribers {
	x := &subscribers{open: open, engine: engine, client: newDot1xClient(engine), acct: newVPNAcct("subscribers", engine), now: time.Now, file: subStateFile, kick: make(chan struct{}, 1)}
	x.reset()
	return x
}

func (x *subscribers) reset() {
	x.ports, x.sess, x.byN, x.owner, x.wide = map[string]*subPortRT{}, map[subKey]*subSess{}, map[uint32]*subSess{}, map[subRouteKey]*subSess{}, map[subRouteKey]*subSess{}
	x.wait, x.held, x.acls, x.routes, x.ending = map[subKey]*subAsk{}, map[subKey]time.Time{}, map[string]uint32{}, map[subRouteKey]*subSess{}, map[string]subSavedEnd{}
	x.plan = &subPlan{}
}

// subView is what others ask without the lock.
type subView struct {
	mu    sync.RWMutex
	gated map[string]int // interface index that is closed
}

func (v *subView) gate(port string) int { v.mu.RLock(); defer v.mu.RUnlock(); return v.gated[port] }

// subHeld adds the interfaces with subscribers that are not closed yet to those that must
// stay down (dot1xHeld).
func subHeld(c *Config, index func(string) int, held map[string]bool) map[string]bool {
	for _, p := range subPorts(c) {
		if idx := index(p); idx != 0 && subscriberRT.view.gate(p) != idx {
			if held == nil {
				held = map[string]bool{}
			}
			held[p] = true
		}
	}
	return held
}

func (x *subscribers) publish() {
	g := map[string]int{}
	for n, p := range x.ports {
		g[n] = -1
		if p.attached {
			g[n] = p.idx
		}
	}
	x.any.Store(len(g) > 0)
	x.view.mu.Lock()
	x.view.gated = g
	x.view.mu.Unlock()
}

// mayUp answers the registry of err-disabled ports (errdisable.go).
func (x *subscribers) mayUp(name string, index int) bool {
	g := x.view.gate(name)
	return g == 0 || g == index
}

// ---------------------------------------------------------------- floods

// subCrowd admits new hosts of one interface to the queue for a login, by the same rule as
// the programs: some at once, further ones only when they come back.
type subCrowd struct {
	second   int64
	new, rep int
	tried    map[subKey]time.Time
}

func (c *subCrowd) pass(k subKey, now time.Time) (again, ok bool) {
	if s := now.Unix(); s != c.second {
		c.second, c.new, c.rep = s, 0, 0
	}
	t, before := c.tried[k]
	before = before && now.Sub(t) < 30*time.Second
	if c.new < subNewPerSec && !before {
		c.new++
		return false, true
	}
	if before && c.rep < subRepPerSec {
		c.rep++
		return true, true
	}
	if len(c.tried) >= subFilterLen || c.tried == nil {
		c.tried = map[subKey]time.Time{}
	}
	c.tried[k] = now
	return before, false
}

// ---------------------------------------------------------------- new hosts

// hostKey is the session that a host belongs to.
func (l *subLine) hostKey(mac [6]byte, a netip.Addr) (k subKey, ok bool) {
	k.Port = l.Name
	if !l.Routed {
		k.MAC = mac
		return k, mac != [6]byte{}
	}
	if !a.IsValid() || a.IsUnspecified() || a.IsMulticast() || a.IsLoopback() || a.IsLinkLocalUnicast() || slices.Contains(l.Own, a) {
		return k, false
	}
	bits := 32
	if a.Is6() {
		bits = 64
	}
	k.Host, _ = a.Prefix(bits)
	return k, true
}

// poll takes the hosts that the programs reported.
func (x *subscribers) poll() {
	x.mu.Lock()
	defer x.mu.Unlock()
	if x.k == nil || len(x.ports) == 0 {
		return
	}
	kvs, err := x.k.Dump(sbmSeen)
	if err != nil || len(kvs) == 0 {
		return
	}
	at := map[int]*subPortRT{}
	for _, p := range x.ports {
		at[p.idx] = p
	}
	for _, kv := range kvs {
		_ = x.k.Del(sbmSeen, kv.Key)
		idx, mac, a, ok := parseSubSeen(kv.Key)
		if p := at[idx]; ok && p != nil && idx != 0 {
			x.hear(p, mac, a, len(kv.Val) == 8 && binary.NativeEndian.Uint64(kv.Val) > 1)
		}
	}
}

// hear is a packet of a host without a session, or with an address that its session does
// not have.
func (x *subscribers) hear(p *subPortRT, mac [6]byte, a netip.Addr, again bool) {
	k, ok := p.line.hostKey(mac, a)
	if !ok {
		return
	}
	if s := x.sess[k]; s != nil {
		if a.IsValid() && x.learn(p, s, a) == nil {
			x.greet(s, a)
		}
		return
	}
	if !p.line.Routed && a.Is4() && !x.onLink(p, a) {
		a = netip.Addr{} // it gets nowhere with it; the session may still be right for others
	}
	x.begin(p, &subAsk{Key: k, Addr: a}, again)
}

// onLink tells whether a host of the interface can have the address.
func (x *subscribers) onLink(p *subPortRT, a netip.Addr) bool {
	if a.IsLinkLocalUnicast() {
		return a.Is6()
	}
	if slices.Contains(p.line.Own, a) || a.IsMulticast() || a.IsLoopback() || a.IsUnspecified() {
		return false
	}
	return slices.ContainsFunc(append(slices.Clip(p.nets), p.line.Nets...), func(n netip.Prefix) bool {
		if !n.Contains(a) {
			return false
		}
		if a.Is4() && n.Bits() < 31 {
			v, first := addrToU32(a), addrToU32(n.Addr())
			return v != first && v != first+uint32(1)<<(32-n.Bits())-1
		}
		return true
	})
}

// begin asks the method lists about a host, unless too many wait or it was refused lately.
// It reports whether the answer is awaited.
func (x *subscribers) begin(p *subPortRT, q *subAsk, again bool) bool {
	l, now := p.line, x.now()
	if w := x.wait[q.Key]; w != nil {
		if q.Addr.IsValid() && !w.Addr.IsValid() {
			w.Addr = q.Addr
		}
		if len(q.Again) > 0 { // the newest message counts
			w.Again, w.Remote, w.Circuit = q.Again, orStr(q.Remote, w.Remote), orStr(q.Circuit, w.Circuit)
		}
		return true
	}
	if !x.running || now.Before(x.held[q.Key]) {
		return false
	}
	if l.Problem != "" {
		x.refuse(q, l.Problem, subHold)
		return false
	}
	room := subWaitPort / 2
	if again {
		room = subWaitPort
	}
	if p.waiting >= room || len(x.wait) >= subWaitMax {
		x.fail(q, "too many hosts wait for an answer")
		return false
	}
	if len(x.sess) >= subMaxSess {
		x.refuse(q, fmt.Sprintf("there are %d sessions, the most this router has", subMaxSess), subHold)
		return false
	}
	q.Begun = now
	x.wait[q.Key] = q
	p.waiting++
	plan, ask := x.plan, *q
	go func() {
		v, g, err := x.authorize(l, plan, ask)
		x.answer(q, v, g, err)
	}()
	return true
}

func (x *subscribers) fail(q *subAsk, why string) {
	now := x.now()
	x.failures = append(x.failures, SubFailure{now, ciscoName(q.Key.Port), q.Key.String(), why})
	if n := len(x.failures) - subFailMax; n > 0 {
		x.failures = slices.Delete(x.failures, 0, n)
	}
	if now.Sub(x.logSince) >= time.Minute {
		if n := x.logged - subLogMax; n > 0 {
			slog.Warn("subscribers: more hosts were refused", "number", n)
		}
		x.logSince, x.logged = now, 0
	}
	if x.logged++; x.logged <= subLogMax {
		slog.Warn("subscribers: host refused", "interface", ciscoName(q.Key.Port), "host", q.Key.String(), "reason", why)
	}
}

// refuse leaves a host alone for a while.
func (x *subscribers) refuse(q *subAsk, why string, hold time.Duration) {
	x.fail(q, why)
	if len(x.held) >= subHeldMax {
		return
	}
	x.held[q.Key] = x.now().Add(hold)
	if p := x.ports[q.Key.Port]; p != nil && p.idx != 0 && x.k != nil {
		_ = x.k.Put(sbmHeld, subSeenKey(p.idx, q.Key.MAC, q.Key.Host.Addr()), binary.NativeEndian.AppendUint64(nil, x.k.Now()+uint64(hold)))
	}
}

func (x *subscribers) release(k subKey) {
	delete(x.held, k)
	if p := x.ports[k.Port]; p != nil && p.idx != 0 && x.k != nil {
		_ = x.k.Del(sbmHeld, subSeenKey(p.idx, k.MAC, k.Host.Addr()))
	}
}

// ---------------------------------------------------------------- the login

var errSubDead = errors.New("no server answers")

// identity is the user name of a login; "" when the host does not have it.
func (q *subAsk) identity(id string) string {
	switch id {
	case subIDMAC:
		if q.Key.MAC != [6]byte{} {
			return dotMAC(q.Key.MAC)
		}
	case subIDRemote:
		return q.Remote
	case subIDCircuit:
		return q.Circuit
	case subIDSource:
		if q.Key.Host.IsValid() {
			return q.Key.String()
		}
		if q.Addr.IsValid() && !q.Addr.IsLinkLocalUnicast() {
			return q.Addr.String()
		}
	}
	return ""
}

// authorize runs the first action whose identifier the host has.
func (x *subscribers) authorize(l *subLine, plan *subPlan, q subAsk) (v pppVerdict, g subGrant, err error) {
	e := x.engine()
	if !e.active() {
		return v, g, errors.New("AAA is off (aaa new-model)")
	}
	for _, a := range l.Auth {
		user := q.identity(a.ID)
		if user == "" {
			continue
		}
		v.Msg = user
		end := time.Now().Add(subAnswerIn)
		last := errors.New("aaa authorization network " + a.List.Name + " has no method that knows this host")
		for _, m := range a.List.Methods {
			switch {
			case m == "none":
				v.Method = "none"
				return v, g, nil
			case m == "local":
				if !plan.Users[user] {
					continue
				}
				v.Method = "local"
				g.vpnGrant, g.Local = plan.Grants[user], true
				return v, g, nil
			case !strings.HasPrefix(m, "group "):
				continue
			}
			servers := x.client.serversOf(e, AAAList{Methods: []string{m}}, "auth")
			for i, s := range servers {
				wait := time.Until(end) / time.Duration(len(servers)-i)
				if x.client.isDead(s.dead) {
					wait = min(wait, pppDeadTry)
				}
				resp, err := x.ask(e, l, q, user, a.Password, s, wait)
				x.client.mark(s.dead, err != nil)
				if err != nil {
					last = fmt.Errorf("%w (%s: %w)", errSubDead, s.s.Name, err)
					continue
				}
				v.Method, v.Reply = "RADIUS server "+s.s.Name, resp
				if resp.Code != radAccessAccept {
					return v, g, fmt.Errorf("refused by the %s", v.Method)
				}
				g = subReadGrant(resp)
				if g.Bad != "" {
					return v, g, fmt.Errorf("what the server grants cannot be used: %s", g.Bad)
				}
				return v, g, nil
			}
		}
		return v, g, last
	}
	return v, g, errors.New("it has none of the identifiers that the control policy asks for")
}

func (x *subscribers) ask(e *aaaEngine, l *subLine, q subAsk, user, password string, s dot1xServer, wait time.Duration) (*radiusPacket, error) {
	ctx, cancel := context.WithTimeout(context.Background(), wait)
	defer cancel()
	return e.radiusExchange(ctx, s.g, s.s, s.s.authPort(), func(local netip.Addr) ([]byte, *radiusPacket, error) {
		p, err := newRadiusRequest(radAccessRequest)
		if err != nil {
			return nil, nil, err
		}
		p.addString(radUserName, user)
		p.add(radUserPassword, radiusHidePassword([]byte(password), []byte(s.s.Key), p.Auth))
		radiusNAS(p, e.nas, local)
		p.addInt(radServiceType, 5) // Outbound: the host has not proven anything
		p.addInt(radNASPortType, radPortEthernet)
		p.addString(radNASPortID, l.Name)
		p.addString(radCallingStation, q.Key.String())
		if q.Addr.Is4() {
			p.add(radFramedIP, q.Addr.AsSlice())
		}
		for _, o := range [][2]string{{"remote-id-tag", q.Remote}, {"circuit-id-tag", q.Circuit}} {
			if o[1] != "" && len(o[1]) < 200 {
				p.add(radVendorSpecific, ciscoAV(o[0]+"="+o[1]))
			}
		}
		b, err := radiusSign(p, []byte(s.s.Key))
		return b, p, err
	})
}

func ciscoAV(s string) []byte {
	return append(append(binary.BigEndian.AppendUint32(nil, radVendorCisco), radCiscoAVPair, byte(len(s)+2)), s...)
}

// subGrant is what the server, or the attribute list of a local user, gives one host.
type subGrant struct {
	pppGrant
	Filter string // Filter-Id
}

// subReadGrant reads an Access-Accept.
func subReadGrant(p *radiusPacket) (g subGrant) {
	rest := radiusPacket{Code: p.Code}
	filter := ""
	for _, a := range p.Attrs {
		switch a.Type {
		case radServiceType, radFramedProtocol, radUserName: // of whatever the server thinks this is
		case radFilterID:
			filter = string(a.Value)
		default:
			rest.Attrs = append(rest.Attrs, a)
		}
	}
	g = subGrant{pppReadGrant(&rest), filter}
	if g.Net6.IsValid() || g.PD.IsValid() || g.Pool6 != "" || g.PDPool != "" || g.Addr6.IsValid() {
		g.Ignored = append(g.Ignored, "IPv6 addresses and prefixes (hosts have what the interface advertises)")
	}
	if g.MTU != 0 {
		g.Ignored = append(g.Ignored, "Framed-MTU")
	}
	if len(g.DNS4)+len(g.DNS6) > 0 {
		g.Ignored = append(g.Ignored, "DNS servers (the DHCP pool names them)")
	}
	return g
}

// answer ends a login. What waited for it goes on without the lock.
func (x *subscribers) answer(q *subAsk, v pppVerdict, g subGrant, err error) {
	x.mu.Lock()
	p := x.ports[q.Key.Port]
	if x.wait[q.Key] != q || p == nil || !x.running { // the interface went meanwhile
		x.mu.Unlock()
		return
	}
	delete(x.wait, q.Key)
	p.waiting--
	if err == nil {
		err = x.admit(p, q, v, g)
	}
	if err != nil {
		hold := subHold
		if errors.Is(err, errSubDead) {
			hold = subHoldDead
		}
		x.refuse(q, err.Error(), hold)
		x.mu.Unlock()
		return
	}
	x.mu.Unlock()
	for _, f := range q.Again {
		f()
	}
}

// admit makes the session.
func (x *subscribers) admit(p *subPortRT, q *subAsk, v pppVerdict, g subGrant) error {
	l, now := p.line, x.now()
	if l.Problem != "" {
		return errors.New(l.Problem)
	}
	s := &subSess{Key: q.Key, ID: newAuditID()[:16], VRF: l.VRF, User: v.Msg, Method: v.Method, Radius: v.Reply != nil, Grant: g, Filter: subFilterName(g.Filter), Speed: g.Speed,
		Remote: q.Remote, Circuit: q.Circuit, Name: q.Name, Limit: g.Limit, Idle: g.Idle, Begun: now, Active: now, lines: l}
	if g.Limit > 0 {
		s.Until = now.Add(g.Limit)
	}
	if err := x.settle(s); err != nil {
		return err
	}
	if !l.Routed {
		if err := x.number(p, s, q); err != nil {
			return err
		}
	} else if g.Addr4.IsValid() || g.Pool4 != "" {
		s.Grant.Ignored = append(s.Grant.Ignored, "Framed-IP-Address, Framed-Pool (the host has its address)")
	}
	if err := x.install(p, s); err != nil {
		x.remove(s)
		return err
	}
	if len(s.Grant.Ignored) > 0 {
		slog.Warn("subscribers: attributes are ignored", "user", s.User, "attributes", strings.Join(s.Grant.Ignored, ", "))
	}
	slog.Info("subscribers: session", "interface", l.title(), "host", s.Key.String(), "user", s.User, "by", s.Method)
	if !l.Routed && q.Addr.IsValid() && x.learn(p, s, q.Addr) == nil {
		x.greet(s, q.Addr)
	}
	x.up(s)
	return nil
}

func subFilterName(f string) string { return strings.TrimSuffix(f, ".in") }

// settle checks what a session is to have besides addresses, before it is there or when
// the configuration or the server changes it.
func (x *subscribers) settle(s *subSess) error {
	r, notes, err := x.speed(s.Speed, s.lines)
	if err != nil {
		return fmt.Errorf("the speed of the session: %w", err)
	}
	if s.Filter != "" {
		if strings.HasSuffix(s.Filter, ".out") {
			return fmt.Errorf("Filter-Id %q: only what a host sends can be filtered", ikePrintable(s.Filter))
		}
		if _, err := x.aclProgs(s.Filter); err != nil {
			return fmt.Errorf("Filter-Id: %w", err)
		}
	}
	for _, n := range notes {
		if !slices.Contains(s.notes, n) {
			slog.Warn("subscribers: speed", "user", s.User, "host", s.Key.String(), "problem", n)
		}
	}
	s.rate, s.notes = r, notes
	return nil
}

// speed turns what the server names into rates.
func (x *subscribers) speed(u userSpeed, l *subLine) (r subPolicyRate, notes []string, err error) {
	half := func(h speedHalf, out bool) (bps uint64, burst uint64, err error) {
		if h.Policy == "" {
			return h.Bps, 0, nil
		}
		p, ok := x.plan.Rates[h.Policy]
		if !ok {
			return 0, 0, fmt.Errorf("no policy-map %s", h.Policy)
		}
		if out {
			if p.NoteOut != "" {
				notes = append(notes, p.NoteOut)
			}
			return p.Out, 0, nil
		}
		if p.NoteIn != "" {
			notes = append(notes, p.NoteIn)
		}
		return p.In, p.BurstIn, nil
	}
	if r.In, r.BurstIn, err = half(u.In, false); err != nil {
		return r, nil, err
	}
	if r.Out, _, err = half(u.Out, true); err != nil {
		return r, nil, err
	}
	if r.Out != 0 && l != nil && l.Queue {
		notes = append(notes, "the interface has a service-policy output: what goes to the host is policed, not queued")
	}
	return r, notes, nil
}

// number finds the IPv4 address that the session must have, if the server says one.
func (x *subscribers) number(p *subPortRT, s *subSess, q *subAsk) error {
	g := &s.Grant
	if g.Addr4.IsValid() || g.Pool4 != "" {
		if g.Addr4.IsValid() {
			if !x.onLink(p, g.Addr4) {
				return fmt.Errorf("Framed-IP-Address %s is no host address of %s", g.Addr4, p.line.title())
			}
			if o := x.holder(s, netip.PrefixFrom(g.Addr4, 32)); o != nil {
				return fmt.Errorf("Framed-IP-Address %s belongs to the session of %s", g.Addr4, o.Key)
			}
		} else {
			pool, ok := x.plan.Pools[g.Pool4]
			if !ok {
				return fmt.Errorf("no ip local pool %s", g.Pool4)
			}
			taken := map[netip.Addr]bool{} // promised to a host that has not come for it yet
			for _, o := range x.sess {
				taken[o.Grant.Addr4] = true
			}
			i := slices.IndexFunc(pool, func(a netip.Addr) bool {
				return !taken[a] && x.onLink(p, a) && x.holder(s, netip.PrefixFrom(a, 32)) == nil
			})
			if i < 0 {
				return fmt.Errorf("no free address for %s in the pool %s", p.line.title(), g.Pool4)
			}
			g.Addr4 = pool[i]
		}
		if q.Addr.Is4() && q.Addr != g.Addr4 {
			q.Addr = netip.Addr{} // it has to change its address first
		}
	}
	return nil
}

// ---------------------------------------------------------------- addresses

// holder is another session that has an address or a part of a prefix.
func (x *subscribers) holder(s *subSess, p netip.Prefix) *subSess {
	look := func(q netip.Prefix) *subSess {
		if o := x.owner[subRouteKey{s.VRF, q}]; o != nil && o != s {
			return o
		}
		return nil
	}
	if o := look(p); o != nil {
		return o
	}
	if p.Addr().Is6() && p.Bits() > 64 {
		n, _ := p.Addr().Prefix(64)
		if o := look(n); o != nil {
			return o
		}
	}
	for k, o := range x.wide {
		if o != s && k.vrf == s.VRF && k.prefix.Overlaps(p) {
			return o
		}
	}
	if !p.IsSingleIP() {
		for k, o := range x.owner {
			if o != s && k.vrf == s.VRF && k.prefix.Overlaps(p) {
				return o
			}
		}
	}
	return nil
}

// claim gives a session an address. An address that another session has stays there,
// however new the packet: it could be forged.
func (x *subscribers) claim(p *subPortRT, s *subSess, n netip.Prefix, how string) error {
	for i := range s.Addrs {
		if s.Addrs[i].P == n {
			s.Addrs[i].Seen = x.now()
			return nil
		}
	}
	if o := x.holder(s, n); o != nil {
		return fmt.Errorf("%s belongs to the session of %s on %s", n, o.Key, ciscoName(o.Key.Port))
	}
	if how == "learned" && len(s.Addrs) >= subAddrMax {
		i := slices.IndexFunc(s.Addrs, func(a subAddr) bool { return a.How == "learned" })
		if i < 0 {
			return fmt.Errorf("it has %d addresses", len(s.Addrs))
		}
		x.unclaim(p, s, i)
	}
	if !n.Addr().IsLinkLocalUnicast() { // each link has its own
		x.owner[subRouteKey{s.VRF, n}] = s
		if !n.IsSingleIP() && n.Bits() != 64 {
			x.wide[subRouteKey{s.VRF, n}] = s
		}
	} else if o := x.linkLocal(s, n); o != nil {
		return fmt.Errorf("%s belongs to the session of %s", n, o.Key)
	}
	s.Addrs = append(s.Addrs, subAddr{n, how, x.now()})
	x.dirty = true
	if err := x.k.Put(sbmAddr, subAddrKey(p.idx, n), subU32(s.N)); err != nil {
		x.unclaim(p, s, len(s.Addrs)-1)
		return err
	}
	return nil
}

// linkLocal is another session of the link with a link-local address: the map knows.
func (x *subscribers) linkLocal(s *subSess, n netip.Prefix) *subSess {
	p := x.ports[s.Key.Port]
	if v := x.k.Get(sbmAddr, subAddrKey(p.idx, n)); len(v) == 4 {
		if o := x.byN[binary.NativeEndian.Uint32(v)]; o != s && o != nil && slices.ContainsFunc(o.Addrs, func(a subAddr) bool { return a.P == n }) {
			return o
		}
	}
	return nil
}

func (x *subscribers) unclaim(p *subPortRT, s *subSess, i int) {
	n := s.Addrs[i].P
	s.Addrs = slices.Delete(s.Addrs, i, i+1)
	k := subRouteKey{s.VRF, n}
	if x.owner[k] == s {
		delete(x.owner, k)
		delete(x.wide, k)
	}
	if p != nil && x.k != nil && p.idx != 0 {
		_ = x.k.Del(sbmAddr, subAddrKey(p.idx, n))
	}
	x.dirty = true
}

// learn takes an address that a session's host uses.
func (x *subscribers) learn(p *subPortRT, s *subSess, a netip.Addr) error {
	l := p.line
	err := func() error {
		if a.Is4() {
			switch {
			case !l.Learn:
				return errors.New("only addresses from DHCP are admitted")
			case s.Grant.Addr4.IsValid() && a != s.Grant.Addr4:
				return fmt.Errorf("%s is not the address that the server gave the host", a)
			}
		}
		if !x.onLink(p, a) {
			return fmt.Errorf("%s is no host address of the interface", a)
		}
		return x.claim(p, s, netip.PrefixFrom(a, a.BitLen()), "learned")
	}()
	if err != nil {
		if n := "an address was refused: " + err.Error(); !slices.Contains(s.notes, n) && len(s.notes) < 8 {
			s.notes = append(s.notes, n)
			slog.Warn("subscribers: address refused", "host", s.Key.String(), "interface", l.title(), "reason", err)
		}
		return err
	}
	x.up(s)
	return nil
}

func (x *subscribers) greet(s *subSess, a netip.Addr) {
	if !s.lines.Routed && a.IsValid() {
		x.k.Greet(s.Key.Port, s.Key.MAC, a)
	}
}

// ---------------------------------------------------------------- sessions

// install writes a session for the programs and claims what it brings along.
func (x *subscribers) install(p *subPortRT, s *subSess) error {
	if p.idx == 0 {
		return errors.New(subWhyIface)
	}
	for range subMaxSess + 1 {
		if x.nextN++; x.nextN > subMaxSess {
			x.nextN = 1
		}
		if x.byN[x.nextN] == nil {
			break
		}
	}
	if x.byN[x.nextN] != nil {
		return errors.New("no number is free")
	}
	s.N = x.nextN
	x.sess[s.Key], x.byN[s.N] = s, s
	x.dirty = true
	if err := x.k.Put(sbmCount, subU32(s.N), make([]byte, subCountLen)); err != nil {
		return err
	}
	if err := x.put(s); err != nil {
		return err
	}
	old := s.Addrs // of a session that is taken over
	s.Addrs = nil
	for _, a := range old {
		if err := x.claim(p, s, a.P, a.How); err != nil {
			slog.Warn("subscribers: an address is lost", "host", s.Key.String(), "err", err)
		}
	}
	if s.lines.Routed {
		if err := x.claim(p, s, s.Key.Host, "learned"); err != nil {
			return err
		}
	}
	for _, r := range s.Grant.Routes {
		if err := x.claim(p, s, r.Prefix, "route"); err != nil {
			return fmt.Errorf("Framed-Route: %w", err)
		}
	}
	if !s.lines.Routed {
		if err := x.k.Put(sbmMAC, dot1xHostKey(p.idx, s.Key.MAC), subU32(s.N)); err != nil {
			return err
		}
	}
	x.syncRoutes()
	return nil
}

// put writes what the programs do with a session's packets.
func (x *subscribers) put(s *subSess) error {
	v := subSessVal{In: newSubRate(s.rate.In, s.rate.BurstIn)}
	if s.Filter != "" {
		n, err := x.acl(s.Filter)
		if err != nil {
			return err
		}
		v.ACL = subACLMajor<<16 | n
	}
	p := x.ports[s.Key.Port]
	switch {
	case s.rate.Out == 0:
		x.queue(p, s.N, 0)
		s.queued = false
	case s.lines.Queue:
		v.Out = newSubRate(s.rate.Out, 0)
	default: // policed until its queue is there
		x.queue(p, s.N, s.rate.Out)
		if s.queued = p.queues.err == "" && p.queues.have[s.N] == s.rate.Out; s.queued {
			v.Class = qosMajor<<16 | s.N
		} else {
			v.Out = newSubRate(s.rate.Out, 0)
		}
	}
	return x.k.Put(sbmSess, subU32(s.N), v.marshal())
}

// up begins the accounting, with the first address that goes beyond the link.
func (x *subscribers) up(s *subSess) {
	if !s.Up.IsZero() || !slices.ContainsFunc(s.Addrs, func(a subAddr) bool { return a.How != "route" && !a.P.Addr().IsLinkLocalUnicast() }) {
		return
	}
	now := x.now()
	s.Up, s.Active = now, now
	if s.lines.Acct != "" {
		every := x.plan.Every
		if every == 0 {
			every = s.Grant.Interim
		}
		s.Acct = vpnSession{ID: s.ID, List: s.lines.Acct, Since: now, Every: every}
		x.record(s, radAcctStart, 0)
	}
	x.syncRoutes()
}

func (s *subSess) hosts() (out []netip.Addr) {
	for _, a := range s.Addrs {
		if a.How != "route" && a.P.IsSingleIP() && !a.P.Addr().IsLinkLocalUnicast() {
			out = append(out, a.P.Addr())
		}
	}
	return out
}

func (x *subscribers) record(s *subSess, status, cause uint32) {
	now := x.now()
	r := vpnRecord{Status: status, List: s.Acct.List, ID: s.Acct.ID, User: s.User, Iface: s.Key.Port, Hosts: s.hosts(), Class: s.Grant.Class, Authentic: radAuthenticLocal,
		Cause: cause, At: now, PPP: &pppAcctInfo{IPoE: true, PortType: radPortEthernet, Calling: s.Key.String()}}
	if s.Key.Host.IsValid() && !s.Key.Host.IsSingleIP() {
		r.PPP.Net6 = s.Key.Host
	}
	if s.Radius {
		r.Authentic = radAuthenticRADIUS
	}
	if status != radAcctStart {
		r.Seconds, r.In, r.Out = int(now.Sub(s.Acct.Since)/time.Second), s.In, s.Out
	}
	s.Acct.Last = now
	x.records = append(x.records, r)
	x.dirty = true
}

func (x *subscribers) look(s *subSess) {
	if x.k == nil {
		return
	}
	v := x.k.Get(sbmCount, subU32(s.N))
	if v == nil {
		return
	}
	in, out := parseSubCount(v)
	in.add(s.Base[0])
	out.add(s.Base[1])
	if in.Packets > s.In.Packets { // what the router sends keeps nobody alive
		s.Active = x.now()
	}
	s.In, s.Out = in, out
}

// end closes a session.
func (x *subscribers) end(s *subSess, why string) {
	if x.sess[s.Key] != s {
		return
	}
	// closed first, so that the counters are the last word
	p := x.ports[s.Key.Port]
	if p != nil && p.idx != 0 && x.k != nil {
		_ = x.k.Del(sbmMAC, dot1xHostKey(p.idx, s.Key.MAC))
		_ = x.k.Del(sbmSess, subU32(s.N))
	}
	x.look(s)
	if s.Acct.ID != "" {
		x.record(s, radAcctStop, vpnCause(why))
	}
	slog.Info("subscribers: session ends", "interface", ciscoName(s.Key.Port), "host", s.Key.String(), "user", s.User, "reason", why)
	x.remove(s)
	x.syncRoutes()
}

func (x *subscribers) remove(s *subSess) {
	p := x.ports[s.Key.Port]
	for len(s.Addrs) > 0 {
		x.unclaim(p, s, len(s.Addrs)-1)
	}
	if x.k != nil {
		if p != nil && p.idx != 0 {
			_ = x.k.Del(sbmMAC, dot1xHostKey(p.idx, s.Key.MAC))
		}
		_ = x.k.Del(sbmSess, subU32(s.N))
		_ = x.k.Del(sbmCount, subU32(s.N))
	}
	if p != nil && s.N != 0 {
		x.queue(p, s.N, 0)
	}
	if x.sess[s.Key] == s {
		delete(x.sess, s.Key)
	}
	delete(x.byN, s.N)
	x.dirty = true
}

// ---------------------------------------------------------------- DHCP

// gate is asked by the DHCP server and relay agent before they do anything for a client.
// false: not now. again is called when the client is let in.
func (x *subscribers) gate(port string, req *dhcpPacket, again func()) bool {
	x.mu.Lock()
	defer x.mu.Unlock()
	p := x.ports[port]
	if p == nil || p.line.Routed { // relay agents are behind a routed one
		return true
	}
	if len(req.CHAddr) != 6 || req.relayed() {
		return false
	}
	k := subKey{Port: port, MAC: [6]byte(req.CHAddr)}
	if s := x.sess[k]; s != nil {
		s.Name = orStr(dhcpHostname(req.Options[optHostname]), s.Name)
		return true
	}
	if t := req.msgType(); !p.line.DHCP || t != dhcpDiscover && t != dhcpRequest {
		return false
	}
	if x.wait[k] == nil && x.now().Before(x.held[k]) {
		return false
	}
	q := &subAsk{Key: k, Name: dhcpHostname(req.Options[optHostname]), Again: []func(){again}}
	if ri := parseRelayInfo(req.Options[optRelayInfo]); ri != nil {
		q.Circuit, q.Remote = subOpt82(ri[relaySubCircuitID]), subOpt82(ri[relaySubRemoteID])
	}
	seen := false
	if x.wait[k] == nil {
		var ok bool
		if seen, ok = p.crowd.pass(k, x.now()); !ok {
			return false
		}
	}
	x.begin(p, q, seen)
	return false
}

// subOpt82 is a suboption as a user name: as it is when it is text, otherwise in hex.
func subOpt82(b []byte) string {
	if len(b) > 100 {
		b = b[:100]
	}
	if s := string(b); s == ikePrintable(s) {
		return s
	}
	return hex.EncodeToString(b)
}

// fixed is the address that a client of a DHCP pool must have, if a server says one.
func (x *subscribers) fixed(vrf string, pool netip.Prefix, mac string) (a netip.Addr, ok bool) {
	if !x.any.Load() {
		return a, false
	}
	hw, err := net.ParseMAC(mac)
	if err != nil || len(hw) != 6 {
		return a, false
	}
	x.mu.Lock()
	defer x.mu.Unlock()
	for n, p := range x.ports {
		if s := x.sess[subKey{Port: n, MAC: [6]byte(hw)}]; s != nil && p.line.VRF == vrf && s.Grant.Addr4.IsValid() && pool.Contains(s.Grant.Addr4) {
			return s.Grant.Addr4, true
		}
	}
	return a, false
}

// taken tells whether an address belongs to another host: it must not be offered.
func (x *subscribers) taken(vrf string, a netip.Addr, mac string) bool {
	if !x.any.Load() {
		return false
	}
	x.mu.Lock()
	defer x.mu.Unlock()
	o := x.owner[subRouteKey{vrf, netip.PrefixFrom(a, a.BitLen())}]
	return o != nil && net.HardwareAddr(o.Key.MAC[:]).String() != mac
}

// bound is told which address a client has got, before the client is. false: another
// session has it, and the client must not get this answer.
func (x *subscribers) bound(port string, hw []byte, a netip.Addr, lease time.Duration) bool {
	x.mu.Lock()
	defer x.mu.Unlock()
	p := x.ports[port]
	if p == nil || p.line.Routed {
		return true
	}
	if len(hw) != 6 {
		return false
	}
	s := x.sess[subKey{Port: port, MAC: [6]byte(hw)}]
	if s == nil {
		return false
	}
	n := netip.PrefixFrom(a, a.BitLen())
	// one lease: an address of before, or one the host chose itself, is not its own any more
	for i := len(s.Addrs) - 1; i >= 0; i-- {
		if o := s.Addrs[i]; o.P != n && o.P.Addr().Is4() && o.How != "route" {
			x.unclaim(p, s, i)
		}
	}
	if err := x.claim(p, s, n, "dhcp"); err != nil {
		slog.Warn("subscribers: a lease is not given", "host", s.Key.String(), "interface", p.line.title(), "reason", err)
		return false
	}
	for i := range s.Addrs {
		if s.Addrs[i].P == n {
			s.Addrs[i].How = "dhcp"
		}
	}
	s.Lease = time.Time{}
	if lease > 0 {
		s.Lease = x.now().Add(lease)
	}
	if s.Grant.Addr4.IsValid() && s.Grant.Addr4 != a {
		s.Grant.Ignored = append(s.Grant.Ignored, "Framed-IP-Address (another DHCP server decides)")
		s.Grant.Addr4 = netip.Addr{}
	}
	x.up(s)
	x.syncRoutes()
	return true
}

// released is told that a client gave its address back.
func (x *subscribers) released(port string, hw []byte, a netip.Addr) {
	x.mu.Lock()
	defer x.mu.Unlock()
	if len(hw) != 6 {
		return
	}
	s := x.sess[subKey{Port: port, MAC: [6]byte(hw)}]
	if s != nil && slices.ContainsFunc(s.Addrs, func(o subAddr) bool { return o.How == "dhcp" && o.P.Addr() == a }) {
		x.end(s, subWhyGone)
	}
}

func dhcpLeaseOf(p *dhcpPacket) time.Duration {
	if v := p.Options[optLeaseTime]; len(v) == 4 {
		if n := binary.BigEndian.Uint32(v); n != 1<<32-1 {
			return time.Duration(n) * time.Second
		}
	}
	return 0
}

// ---------------------------------------------------------------- access lists

func (x *subscribers) aclProgs(name string) ([2]*aclProg, error) {
	return dot1xACLProgs(&Config{Firewall: x.plan.FW, ObjectGroups: x.plan.Groups}, dot1xGrant{Filter: name})
}

// acl is the number of a list; the kernel has the list before a session uses it.
func (x *subscribers) acl(name string) (uint32, error) {
	if n := x.acls[name]; n != 0 {
		return n, nil
	}
	n := uint32(1)
	for ; slices.Contains(slices.Collect(maps.Values(x.acls)), n); n++ {
	}
	x.acls[name] = n
	if err := x.loadACLs(false); err != nil {
		delete(x.acls, name)
		return 0, err
	}
	return n, nil
}

func (x *subscribers) loadACLs(force bool) error {
	text, err := x.aclScript()
	if err != nil || text == x.aclText && !force {
		return err
	}
	if err := x.k.LoadACLs(text); err != nil {
		return err
	}
	x.aclText = text
	return nil
}

const subTable = "bgprouter_ipoe"

// aclScript is the table of the lists in use: one chain per list, whatever number of
// sessions have it. The program says which list a packet has to pass, by its priority.
func (x *subscribers) aclScript() (string, error) {
	if len(x.acls) == 0 {
		return "", nil
	}
	var b strings.Builder
	w := func(f string, a ...any) { fmt.Fprintf(&b, f+"\n", a...) }
	w("table netdev %s {}", subTable)
	w("delete table netdev %s", subTable)
	w("table netdev %s {", subTable)
	progs := map[string][2]*aclProg{}
	var groups []string
	for _, n := range sortedKeys(x.acls) {
		p, err := x.aclProgs(n)
		if err != nil {
			return "", err
		}
		progs[n] = p
		for _, f := range p {
			if f != nil {
				groups = append(groups, f.groupNames()...)
			}
		}
	}
	og, err := (&Config{ObjectGroups: x.plan.Groups}).objGroups()
	if err != nil {
		return "", err
	}
	og.NftDecls(w, groups, "netdev")
	for _, n := range sortedKeys(x.acls) {
		id := x.acls[n]
		for v6, p := range progs[n] {
			if p == nil {
				continue
			}
			w("  chain l%d_%d {", id, 4+2*v6)
			for j := range p.Rules {
				for _, l := range nftACLRuleAs(p, j, "return", "drop", "subscriber ") {
					w("    %s", l)
				}
			}
			w("    counter drop comment %s", nftQuote(p.Name+" implicit deny"))
			w("  }")
		}
		w("  chain l%d {", id)
		for v6, p := range progs[n] {
			if p != nil {
				w("    meta protocol %s jump l%d_%d", []string{"ip", "ip6"}[v6], id, 4+2*v6)
			}
		}
		w("    meta priority set 0:0 accept")
		w("  }")
	}
	for i, port := range sortedKeys(x.ports) {
		if x.ports[port].idx == 0 {
			continue
		}
		w("  chain port%d {", i)
		w("    type filter hook ingress device %s priority -160; policy accept;", nftQuote(port))
		for _, n := range sortedKeys(x.acls) {
			w("    meta priority %x:%x goto l%d", subACLMajor, x.acls[n], x.acls[n])
		}
		w("  }")
	}
	w("}")
	return b.String(), nil
}

// ---------------------------------------------------------------- queues

// queue says what class a session should have; 0: none.
func (x *subscribers) queue(p *subPortRT, n uint32, bps uint64) {
	if p == nil {
		return
	}
	if p.queues == nil {
		p.queues = &subQueues{want: map[uint32]uint64{}, have: map[uint32]uint64{}}
	}
	q := p.queues
	if bps == q.want[n] {
		return
	}
	if q.want[n] = bps; bps == 0 {
		delete(q.want, n)
	}
	q.dirty = true
	select {
	case x.kick <- struct{}{}:
	default:
	}
}

// shape brings the classes in line. tc runs without the lock.
func (x *subscribers) shape() {
	x.mu.Lock()
	type job struct {
		dev   string
		p     *subPortRT
		q     *subQueues
		k     subKernel
		set   map[uint32]uint64
		del   []uint32
		reset bool
		none  bool
		idx   int
	}
	var jobs []job
	for n, p := range x.ports {
		q := p.queues
		if q == nil || !q.dirty || p.idx == 0 || x.k == nil || q.err != "" && x.now().Before(q.retry) {
			continue
		}
		j := job{dev: n, p: p, q: q, k: x.k, set: map[uint32]uint64{}, idx: p.idx, none: len(q.want) == 0}
		if q.idx != p.idx || q.err != "" || len(q.have) == 0 {
			q.have, j.reset = map[uint32]uint64{}, true
		}
		for s, r := range q.want {
			if q.have[s] != r {
				j.set[s] = r
			}
		}
		for s := range q.have {
			if q.want[s] == 0 {
				j.del = append(j.del, s)
			}
		}
		q.dirty = false
		jobs = append(jobs, j)
	}
	x.mu.Unlock()
	for _, j := range jobs {
		var err error
		if j.none {
			j.k.NoQueues(j.dev)
		} else {
			err = j.k.Queues(j.dev, j.set, j.del, j.reset)
		}
		x.mu.Lock()
		q := j.q
		if x.ports[j.dev] != j.p || j.p.idx != j.idx {
			q.dirty = true
			x.mu.Unlock()
			continue
		}
		q.idx = j.idx
		if err != nil {
			if q.err == "" {
				slog.Warn("subscribers: no queues; what goes to the hosts is policed", "interface", ciscoName(j.dev), "err", err)
			}
			q.err, q.dirty, q.retry, q.have = err.Error(), true, x.now().Add(sessQoSRetry), map[uint32]uint64{}
			for _, s := range x.sess {
				if s.Key.Port == j.dev && s.queued {
					_ = x.put(s)
				}
			}
			x.mu.Unlock()
			continue
		}
		fresh := q.err != ""
		q.err = ""
		if j.none {
			q.have = map[uint32]uint64{}
		}
		for _, s := range j.del {
			delete(q.have, s)
		}
		for s, r := range j.set {
			q.have[s] = r
		}
		for n := range j.set {
			if s := x.byN[n]; s != nil && s.Key.Port == j.dev {
				_ = x.put(s)
			}
		}
		if fresh {
			slog.Info("subscribers: queues are there", "interface", ciscoName(j.dev))
		}
		x.mu.Unlock()
	}
}

// ---------------------------------------------------------------- routes

// syncRoutes makes the RIB have the Framed-Routes of the sessions that are up.
func (x *subscribers) syncRoutes() {
	if x.rib == nil {
		return
	}
	want := map[subRouteKey]*subSess{}
	for k, s := range x.wide {
		want[k] = s
	}
	for k, s := range x.owner { // single addresses and /64 that are routes too
		if slices.ContainsFunc(s.Grant.Routes, func(r pppUserRoute) bool { return r.Prefix == k.prefix }) {
			want[k] = s
		}
	}
	for k, s := range want {
		if !s.Grant.hasRoute(k.prefix) || s.Up.IsZero() {
			delete(want, k)
		}
	}
	for k := range x.routes {
		if want[k] == nil {
			if m := x.rib(k.vrf); m != nil {
				m.Delete(protoSub, k.prefix)
			}
			delete(x.routes, k)
		}
	}
	for k, s := range want {
		p := x.ports[s.Key.Port]
		m := x.rib(k.vrf)
		if x.routes[k] == s || p == nil || m == nil {
			continue
		}
		r := &Route{Prefix: k.prefix, Ifindex: p.idx, Proto: protoSub, Distance: 1}
		for _, g := range s.Grant.Routes {
			if g.Prefix == k.prefix {
				r.Metric = g.Metric
			}
		}
		for _, a := range s.Addrs { // through the host; a link-local address will do in IPv6
			if a.How != "route" && a.P.IsSingleIP() && a.P.Addr().Is4() == k.prefix.Addr().Is4() {
				if r.NextHop = a.P.Addr(); a.P.Addr().IsLinkLocalUnicast() || a.P.Addr().Is4() {
					break
				}
			}
		}
		if !r.NextHop.IsValid() || s.lines.Routed {
			continue
		}
		m.Set(r)
		x.routes[k] = s
	}
}

func (g *subGrant) hasRoute(p netip.Prefix) bool {
	return slices.ContainsFunc(g.Routes, func(r pppUserRoute) bool { return r.Prefix == p })
}

// ---------------------------------------------------------------- interfaces

// configure takes a configuration over.
func (x *subscribers) configure(c *Config, plan *subPlan) error {
	if plan == nil {
		plan = &subPlan{}
	}
	x.mu.Lock()
	defer x.mu.Unlock()
	x.cfg, x.plan = c, plan
	for _, w := range plan.warnings() {
		slog.Warn("subscribers: " + w)
	}
	for n, p := range x.ports {
		l := plan.Lines[n]
		if l == nil || l.Routed != p.line.Routed || l.VRF != p.line.VRF {
			for _, s := range x.of(n) {
				x.end(s, subWhyConfig)
			}
		}
		if l == nil {
			x.drop(n, p)
		}
	}
	for n, l := range plan.Lines {
		p := x.ports[n]
		if p == nil {
			p = &subPortRT{own: map[string]bool{}}
			x.ports[n] = p
		}
		p.line = l
	}
	for k := range x.held { // the reason may be gone
		x.release(k)
	}
	x.publish()
	if len(x.ports) == 0 {
		x.closeKernel()
		return nil
	}
	if x.k == nil {
		k, err := x.load()
		if err != nil {
			x.err = err.Error()
			for n, p := range x.ports {
				x.hang(n, p, err)
			}
			return fmt.Errorf("subscribers: %w", err)
		}
		x.k, x.err = k, ""
	}
	if !x.restored {
		x.restored = true
		x.restore()
		for i := range subPrograms(0) {
			keep := map[string]bool{}
			for n := range x.ports {
				keep[n] = true
			}
			x.k.Sweep(i, keep)
		}
	}
	for _, s := range x.sess {
		s.lines = plan.Lines[s.Key.Port]
		old, was := s.rate, s.notes
		if err := x.settle(s); err != nil {
			if strings.HasPrefix(err.Error(), "Filter-Id") {
				x.end(s, subWhyFilter)
				continue
			}
			// a typing error makes nobody faster
			s.rate, s.notes = old, was
			if n := "it keeps the speed it has: " + err.Error(); !slices.Contains(s.notes, n) {
				s.notes = append(s.notes, n)
				slog.Warn("subscribers: a session keeps the speed it has", "user", s.User, "err", err)
			}
		}
	}
	used := map[string]bool{}
	for _, s := range x.sess {
		used[s.Filter] = true
	}
	maps.DeleteFunc(x.acls, func(n string, _ uint32) bool { return !used[n] })
	if err := x.loadACLs(false); err != nil {
		slog.Error("subscribers: access lists", "err", err)
		x.err = err.Error()
	}
	for _, s := range x.sess {
		if err := x.put(s); err != nil {
			slog.Warn("subscribers: session", "host", s.Key.String(), "err", err)
		}
	}
	return x.sync(true)
}

func (x *subscribers) load() (subKernel, error) {
	k, err := x.open()
	if err != nil {
		return nil, err
	}
	var seed [8]byte
	if _, err := rand.Read(seed[:]); err != nil {
		k.Close()
		return nil, err
	}
	if err := k.Load(subMapDefs, subPrograms(binary.NativeEndian.Uint64(seed[:]))); err != nil {
		k.Close()
		return nil, err
	}
	return k, nil
}

func (x *subscribers) of(port string) (out []*subSess) {
	for k, s := range x.sess {
		if k.Port == port {
			out = append(out, s)
		}
	}
	return out
}

// hang keeps an interface down that cannot be closed.
func (x *subscribers) hang(name string, p *subPortRT, why error) {
	if p.err != why.Error() {
		slog.Error("subscribers: the interface cannot be controlled and is kept down", "interface", ciscoName(name), "err", why)
	}
	p.err, p.down, p.attached = why.Error(), true, false
	x.publish()
	if x.k != nil {
		_ = x.k.Lower(name)
	} else if err := setLinkState(name, false); err != nil {
		slog.Debug("subscribers: link", "interface", name, "err", err)
	}
}

// drop opens an interface.
func (x *subscribers) drop(name string, p *subPortRT) {
	delete(x.ports, name)
	x.forget(name)
	if x.k == nil {
		return
	}
	for i := range subPrograms(0) {
		x.k.Detach(i, name)
	}
	if p.queues != nil && len(p.queues.want)+len(p.queues.have) > 0 {
		x.k.NoQueues(name)
	}
	if p.idx != 0 {
		_ = x.k.Del(sbmPort, subU32(uint32(p.idx)))
		_ = x.k.Del(sbmBudget, subU32(uint32(p.idx)))
		for k := range p.own {
			_ = x.k.Del(sbmAddr, []byte(k))
		}
	}
	if p.down && x.cfg != nil && !x.cfg.ifaceShutdown(name) {
		x.publish()
		_ = x.k.Raise(name)
	}
}

// forget drops the logins that wait on an interface.
func (x *subscribers) forget(name string) {
	for k := range x.wait {
		if k.Port == name {
			delete(x.wait, k)
		}
	}
	if p := x.ports[name]; p != nil {
		p.waiting = 0
	}
}

// putPort keeps an interface's entry alive.
func (x *subscribers) putPort(p *subPortRT) error {
	return x.k.Put(sbmPort, subU32(uint32(p.idx)), subPortVal(p.line.flags(), x.k.Now()+uint64(subLease)))
}

// putOwn makes the programs know the router's addresses.
func (x *subscribers) putOwn(p *subPortRT) error {
	want := map[string]bool{}
	for _, a := range p.line.Own {
		want[string(subAddrKey(p.idx, netip.PrefixFrom(a, a.BitLen())))] = true
	}
	for k := range p.own {
		if !want[k] {
			_ = x.k.Del(sbmAddr, []byte(k))
			delete(p.own, k)
		}
	}
	for k := range want {
		if !p.own[k] {
			if err := x.k.Put(sbmAddr, []byte(k), subU32(subOwn)); err != nil {
				return err
			}
			p.own[k] = true
		}
	}
	return nil
}

// sync closes the interfaces that are not closed yet, and follows those that are made
// again.
func (x *subscribers) sync(full bool) error {
	if x.k == nil {
		return nil
	}
	var errs []error
	changed := false
	for _, n := range sortedKeys(x.ports) {
		p := x.ports[n]
		if idx := x.k.Index(n); idx != p.idx {
			for _, s := range x.of(n) {
				x.end(s, subWhyIface)
			}
			x.forget(n)
			if p.idx != 0 {
				_ = x.k.Del(sbmPort, subU32(uint32(p.idx)))
				_ = x.k.Del(sbmBudget, subU32(uint32(p.idx)))
				for k := range p.own {
					_ = x.k.Del(sbmAddr, []byte(k))
				}
			}
			p.idx, p.attached, p.own, p.queues, changed = idx, false, map[string]bool{}, nil, true
			p.down = idx != 0 // the keepers leave a new device down until it is closed (subHeld)
			if x.aclText != "" {
				if err := x.loadACLs(true); err != nil {
					errs = append(errs, err)
				}
			}
		}
		if p.idx == 0 {
			continue
		}
		if full {
			p.nets = x.k.Nets(n)
		}
		if err := x.putOwn(p); err != nil {
			errs = append(errs, err)
		}
		on := p.attached && (!full || x.k.Attached(0, n) && x.k.Attached(1, n))
		if !on || full {
			err := x.putPort(p) // the entry first: the programs refuse everything without one
			if err == nil && x.k.Get(sbmBudget, subU32(uint32(p.idx))) == nil {
				err = x.k.Put(sbmBudget, subU32(uint32(p.idx)), make([]byte, 24))
			}
			for i := 0; i < 2 && err == nil && !on; i++ {
				err = x.k.Attach(i, n)
			}
			if err != nil {
				x.hang(n, p, err)
				errs = append(errs, fmt.Errorf("%s: %w", n, err))
				continue
			}
			if !p.attached {
				p.attached, p.err, changed = true, "", true
			}
		}
		if p.down {
			p.down = false
			x.publish()
			if x.cfg == nil || !x.cfg.ifaceShutdown(n) {
				if err := x.k.Raise(n); err != nil {
					errs = append(errs, err)
				}
			}
		}
	}
	if changed {
		x.publish()
	}
	return errors.Join(errs...)
}

// tick runs every second.
func (x *subscribers) tick() {
	x.mu.Lock()
	defer x.mu.Unlock()
	x.ticks++
	if len(x.ports) == 0 {
		return
	}
	now := x.now()
	if x.k == nil {
		if x.ticks%10 == 0 { // the kernel refused at first
			c, plan := x.cfg, x.plan
			x.mu.Unlock()
			err := x.configure(c, plan)
			x.mu.Lock()
			if err != nil {
				slog.Debug("subscribers", "err", err)
			}
		}
		return
	}
	full := x.ticks%5 == 0
	if err := x.sync(full); err != nil && err.Error() != x.err {
		x.err = err.Error()
		slog.Warn("subscribers: not fully in effect", "err", err)
	} else if err == nil {
		x.err = ""
	}
	if x.ticks%30 == 0 && x.aclText != "" && !x.k.HasACLs() {
		slog.Warn("subscribers: the access lists were gone from the kernel")
		if err := x.loadACLs(true); err != nil {
			slog.Error("subscribers: access lists", "err", err)
		}
	}
	for k, t := range x.held {
		if now.After(t) {
			delete(x.held, k)
		}
	}
	for _, s := range x.sess {
		due := s.Acct.ID != "" && s.Acct.Every > 0 && now.Sub(s.Acct.Last) >= s.Acct.Every
		if due || s.Idle > 0 && x.ticks%5 == 0 || x.ticks%60 == 0 {
			x.look(s)
		}
		if due {
			x.record(s, radAcctInterim, 0)
		}
		switch {
		case !s.Until.IsZero() && !now.Before(s.Until):
			x.end(s, vpnWhyTime)
		case s.Idle > 0 && now.Sub(s.Active) > s.Idle+5*time.Second:
			x.end(s, vpnWhyIdle)
		case !s.Lease.IsZero() && now.After(s.Lease):
			x.end(s, subWhyLease)
		case s.Up.IsZero() && now.Sub(s.Begun) > subNoAddress:
			x.end(s, subWhyNoAddr)
		}
	}
	for _, p := range x.ports {
		if q := p.queues; q != nil && q.err != "" && now.After(q.retry) {
			select {
			case x.kick <- struct{}{}:
			default:
			}
		}
	}
	if x.ticks%60 == 0 {
		x.dirty = true // the counters
	}
}

func (x *subscribers) closeKernel() {
	if x.k == nil {
		return
	}
	_ = x.k.LoadACLs("")
	x.k.Close()
	x.k, x.aclText, x.acls = nil, "", map[string]uint32{}
}

// start begins to talk to hosts and servers.
func (x *subscribers) start() {
	x.mu.Lock()
	defer x.mu.Unlock()
	if x.running {
		return
	}
	x.running = true
	stop := make(chan struct{})
	x.stop = stop
	loop := func(every time.Duration, f func()) {
		x.done.Add(1)
		go func() {
			defer x.done.Done()
			t := time.NewTicker(every)
			defer t.Stop()
			for {
				select {
				case <-stop:
					return
				case <-t.C:
					f()
				}
			}
		}()
	}
	loop(subPoll, x.poll)
	loop(time.Second, func() { x.tick(); x.flush(false) })
	x.done.Add(1)
	go func() {
		defer x.done.Done()
		for {
			select {
			case <-stop:
				return
			case <-x.kick:
				x.shape()
			}
		}
	}()
}

// halt stops it. With keep the sessions stay as they are, for the next start.
func (x *subscribers) halt(keep bool) {
	x.mu.Lock()
	if x.running {
		x.running = false
		close(x.stop)
	}
	for n := range x.ports {
		x.forget(n)
	}
	if !keep {
		for _, s := range slices.Collect(maps.Values(x.sess)) {
			x.end(s, subWhyConfig)
		}
		for n, p := range x.ports {
			x.drop(n, p)
		}
		x.closeKernel()
	} else if x.k != nil {
		for _, s := range x.sess {
			x.look(s)
		}
		for _, p := range x.ports {
			if p.idx != 0 {
				_ = x.putPort(p)
			}
		}
		x.dirty = true
	}
	x.mu.Unlock()
	x.done.Wait()
	x.flush(true)
	if keep { // the process ends; otherwise the records go on their way without us
		x.acct.drain(vpnAcctDrain)
		x.flush(true) // which stops have been taken
	} else {
		_ = os.Remove(x.file)
		x.mu.Lock()
		x.reset()
		x.publish()
		x.restored = false
		x.mu.Unlock()
	}
}
