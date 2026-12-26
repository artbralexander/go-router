package main

// The runtime of the vpdn-groups (docs/l2tp.md): sockets, the kernel's tunnels, a pppd
// per session of an LNS group, the bridge to PPPoE of a LAC group, the unit "vpdn" and
// the API. Everything the operating system does is behind vpdnKernel (vpdn_linux.go),
// which the tests replace.
//
// Lock order: the engine's, then the runner's. The engine calls the runner with its lock
// held; code that holds the runner's lock never calls the engine. Neither is ever held while
// the operating system works (a socket, modprobe, pppd): each tunnel has a queue of such
// jobs, which run one after the other in a goroutine of the tunnel (enqueue).

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

// vpdnMaxPending is how many sessions of one address may be without an authenticated
// user: each costs an address of the pool and a process.
const (
	vpdnMaxPending  = 8
	vpdnPendingTime = 60 * time.Second

	vpdnGoodbye = 2500 * time.Millisecond // for a stopping router's peers to acknowledge, with one repetition
)

type vpdnKernel interface {
	// Listen opens the socket on port 1701 in a VRF; recv runs until it is closed.
	Listen(vrf string, recv func(l2tp2Path, []byte), failed func(error)) (vpdnListener, error)
	// Source is the address the router uses toward a peer.
	Source(vrf string, to netip.Addr) (netip.Addr, error)
	// Tunnel makes the kernel handle a tunnel's data packets. Its control messages
	// arrive on a socket of its own from then on.
	Tunnel(t l2tp2TunInfo, recv func(l2tp2Path, []byte)) (vpdnTunnel, error)
	// Prepare writes pppd's options of a template to files that begin with base.
	Prepare(p PPPoEConfig, base string) (options string, err error)
	// IPv6 numbers the sessions of a template until the context ends.
	IPv6(ctx context.Context, p PPPoEConfig)
}

type vpdnListener interface {
	Send(l2tp2Path, []byte) error
	Close()
}

type vpdnTunnel interface {
	Send([]byte) error
	// PPP starts pppd on a session. done is called when it has ended.
	PPP(s l2tp2SessInfo, args []string, done func(error)) (stop func(), err error)
	// Bridge joins a session with a PPPoE session.
	Bridge(s l2tp2SessInfo, p vpdnCall) (stop func(), err error)
	Close()
}

// vpdnCall is a PPPoE session to forward.
type vpdnCall struct {
	Iface string
	SID   uint16
	MAC   net.HardwareAddr
	done  chan string // gets the reason of the end; has room for one
}

// isVPDNDevice reports the device of an LNS session: vtN-SLOT. The user's address on it
// is a connected route: the kernel makes it, and VPP and "redistribute connected" need it.
func isVPDNDevice(name string) bool {
	t, slot, ok := strings.Cut(strings.TrimPrefix(name, "vt"), "-")
	if !ok || !strings.HasPrefix(name, "vt") {
		return false
	}
	_, e1 := strconv.ParseUint(t, 10, 16)
	_, e2 := strconv.ParseUint(slot, 10, 32)
	return e1 == nil && e2 == nil
}

func (v *vpdnCall) String() string { return fmt.Sprintf("%s session %d %s", v.Iface, v.SID, v.MAC) }

// vpdnTmpl is a Virtual-Template in use by a group.
type vpdnTmpl struct {
	num     int
	conf    PPPoEConfig
	options string
	dir     string // session records
	stop    func()
}

type vpdnSess struct {
	info    l2tp2SessInfo
	device  string
	address netip.Addr
	tmpl    *vpdnTmpl
	started time.Time
	user    bool   // known to have logged in
	stop    func() // set once it runs
	source  string
}

// vpdnTun is a tunnel; its control messages go through the listener until the kernel has it.
type vpdnTun struct {
	info l2tp2TunInfo
	k    vpdnTunnel
}

type vpdnRunner struct {
	engine *l2tp2Engine
	kernel vpdnKernel
	aaa    func(line string) (*pppLineConn, error) // for templates with method lists (ppp_aaa_run.go)
	binder *vrfBinder
	dir    string
	ctx    context.Context

	mu       sync.Mutex
	listen   map[string]vpdnListener // by VRF
	tunnels  map[uint16]*vpdnTun
	jobs     map[uint16][]func() // by tunnel; the first is running
	paths    map[l2tp2Path]uint16
	sess     map[l2tp2ID]*vpdnSess
	tmpls    map[string]*vpdnTmpl // by group; groups may share one
	used     map[string]bool      // devices and addresses ("VRF/ADDRESS") that a pppd has
	idle     map[string]string    // groups that do not run, and why
	names    []string             // all groups
	shields  map[string]ipsecShield
	tmplSeq  int
	shutdown bool
}

func newVPDNRunner(ctx context.Context, k vpdnKernel, dir string) *vpdnRunner {
	x := &vpdnRunner{kernel: k, ctx: ctx, dir: dir, listen: map[string]vpdnListener{}, tunnels: map[uint16]*vpdnTun{}, jobs: map[uint16][]func(){}, paths: map[l2tp2Path]uint16{},
		sess: map[l2tp2ID]*vpdnSess{}, tmpls: map[string]*vpdnTmpl{}, used: map[string]bool{}, shields: map[string]ipsecShield{}}
	x.engine = newL2TP2Engine(x, slog.With("proto", "l2tp"))
	x.binder = newVRFBinder("l2tp", nil, x.open)
	x.binder.want = nil
	return x
}

func (x *vpdnRunner) input(p l2tp2Path, b []byte) { x.engine.Input(p, b, time.Now()) }

func (x *vpdnRunner) open(dev string, failed func(error)) (func(), error) {
	l, err := x.kernel.Listen(dev, x.input, failed)
	if err != nil {
		return nil, err
	}
	x.mu.Lock()
	x.listen[dev] = l
	x.mu.Unlock()
	return func() {
		x.mu.Lock()
		if x.listen[dev] == l {
			delete(x.listen, dev)
		}
		x.mu.Unlock()
		l.Close()
	}, nil
}

// vpdnPlan is what the unit runs, and its spec.
type vpdnPlan struct {
	Groups  []l2tp2Group
	Tmpls   map[string]vpdnTmplPlan // by group
	Idle    map[string]string
	Names   []string
	Shields []ipsecShield
	VRFs    []string // the VRF devices to listen on; "" is the global table
}

type vpdnTmplPlan struct {
	Num   int
	Conf  PPPoEConfig
	Addrs []netip.Addr
	MTU   int
	DNS   []string
	AAA   bool
}

// vpdnPlanOf leaves the names of the method lists out: other lists end no session.
func vpdnPlanOf(num int, conf PPPoEConfig) vpdnTmplPlan {
	conf.PPPLists = PPPLists{}
	return vpdnTmplPlan{num, conf, conf.poolAddrs, conf.MTU, conf.DNS, conf.aaa}
}

func planVPDN(c *Config) *vpdnPlan {
	if c.VPDN == nil || len(c.VPDN.Groups) == 0 {
		return nil
	}
	p := &vpdnPlan{Tmpls: map[string]vpdnTmplPlan{}, Idle: map[string]string{}}
	for i := range c.VPDN.Groups {
		g := &c.VPDN.Groups[i]
		p.Names = append(p.Names, g.Name)
		if why := c.vpdnProblem(g); why != "" {
			p.Idle[g.Name] = why
			continue
		}
		e := g.engineGroup(c.Hostname)
		e.Key = g.CryptoProfile
		if e.Accept {
			t, _ := c.vpdnTemplate(g)
			tp := vpdnPlanOf(g.VirtualTemplate, t)
			p.Tmpls[g.Name] = tp
			b, _ := json.Marshal(tp)
			e.Key += string(b)
		}
		p.Groups = append(p.Groups, e)
		p.VRFs = appendUnique(p.VRFs, g.VRF)
	}
	for _, ic := range c.vpdnProtected() {
		s := ipsecShield{Port: l2tpPort}
		s.Local, _ = netip.ParseAddr(ic.GRE.Source)
		s.Remote, _ = netip.ParseAddr(ic.GRE.Destination)
		p.Shields = append(p.Shields, s)
	}
	return p
}

// apply takes over a plan; nil ends everything.
func (x *vpdnRunner) apply(p *vpdnPlan) error {
	if p == nil {
		p = &vpdnPlan{}
	}
	// the policies that refuse unprotected packets stand before anything listens
	for _, s := range p.Shields {
		if _, ok := x.shields[s.String()]; ok {
			continue
		}
		if err := ipsecShieldOp(s, true); err != nil {
			_ = ipsecShieldOp(s, false)
			return fmt.Errorf("the policy that keeps unprotected L2TP out: %w", err)
		}
		x.shields[s.String()] = s
	}
	groups := p.Groups
	next := map[string]*vpdnTmpl{}
	var errs []error
	x.mu.Lock()
	old := x.tmpls
	x.mu.Unlock()
	for name, t := range p.Tmpls {
		same := func(m map[string]*vpdnTmpl) *vpdnTmpl {
			for _, o := range m {
				if jsonEqual(o.plan(), t) {
					return o
				}
			}
			return nil
		}
		if o := same(next); o != nil {
			next[name] = o
			continue
		}
		if o := same(old); o != nil {
			next[name] = o
			continue
		}
		n, err := x.newTemplate(t)
		if err != nil {
			errs = append(errs, fmt.Errorf("vpdn-group %s: %w", name, err))
			groups = slices.DeleteFunc(slices.Clone(groups), func(g l2tp2Group) bool { return g.Name == name })
			continue
		}
		next[name] = n
	}
	x.engine.SetGroups(groups, time.Now()) // ends the sessions of what changed
	x.mu.Lock()
	x.tmpls, x.idle, x.names = next, p.Idle, p.Names
	x.mu.Unlock()
	kept := map[*vpdnTmpl]bool{}
	for _, o := range next {
		kept[o] = true
	}
	for _, o := range old {
		if !kept[o] { // its sessions go first
			x.settle(5 * time.Second)
			break
		}
	}
	for _, o := range old {
		if !kept[o] {
			kept[o] = true
			o.stop()
		}
	}
	// a socket for each VRF, also next to the global table's: no unbound one that hears
	// VRFs no group is in; and none at all without a group, where svcVRFs means everywhere
	x.binder.mu.Lock()
	x.binder.want = p.VRFs
	x.binder.mu.Unlock()
	_ = x.binder.sync()
	for k, s := range x.shields {
		if !slices.ContainsFunc(p.Shields, func(o ipsecShield) bool { return o.String() == k }) {
			if err := ipsecShieldOp(s, false); err != nil {
				errs = append(errs, err)
			}
			delete(x.shields, k)
		}
	}
	return errors.Join(errs...)
}

func (t *vpdnTmpl) plan() vpdnTmplPlan {
	return vpdnPlanOf(t.num, t.conf)
}

func (x *vpdnRunner) newTemplate(p vpdnTmplPlan) (*vpdnTmpl, error) {
	x.tmplSeq++
	base := filepath.Join(x.dir, strconv.Itoa(x.tmplSeq))
	closeLine := func() {}
	if p.AAA {
		if x.aaa == nil {
			return nil, errors.New("the users need AAA, which does not run")
		}
		line, err := x.aaa(p.Conf.Interface)
		if err != nil {
			return nil, err
		}
		p.Conf.line, closeLine = line, line.close
	}
	t := &vpdnTmpl{num: p.Num, conf: p.Conf, dir: base + "-sessions"}
	opts, err := x.kernel.Prepare(p.Conf, base)
	if err != nil {
		closeLine()
		return nil, err
	}
	t.options, t.stop = opts, closeLine
	if p.Conf.IPv6Pool != "" {
		ctx, cancel := context.WithCancel(x.ctx)
		done := make(chan struct{})
		go func() { defer close(done); x.kernel.IPv6(ctx, p.Conf) }()
		t.stop = func() { cancel(); <-done; closeLine() }
	}
	return t, nil
}

func (x *vpdnRunner) run(ctx context.Context) error {
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case now := <-tick.C:
			x.engine.Tick(now)
		}
	}
}

// close ends all sessions, telling the peers, and waits a moment for pppd to go and
// for the peers to have heard: the sockets that repeat a lost message go with us.
func (x *vpdnRunner) close() {
	x.mu.Lock()
	x.shutdown = true
	x.mu.Unlock()
	x.engine.Stop(0, "the router stops", time.Now())
	start := time.Now()
	for time.Since(start) < 6*time.Second {
		x.mu.Lock()
		n := len(x.used) + len(x.jobs)
		x.mu.Unlock()
		if n == 0 && (time.Since(start) > vpdnGoodbye || !x.engine.Unheard()) {
			break
		}
		time.Sleep(50 * time.Millisecond)
		x.engine.Tick(time.Now()) // run has ended already
	}
	x.binder.closeAll()
	if err := x.apply(nil); err != nil {
		slog.Warn("l2tp: not removed", "err", err)
	}
}

// ---------------------------------------------------------------- what the engine calls

// enqueue runs f after the earlier jobs of a tunnel. Caller holds x.mu.
func (x *vpdnRunner) enqueue(tunnel uint16, f func()) {
	x.jobs[tunnel] = append(x.jobs[tunnel], f)
	if len(x.jobs[tunnel]) > 1 {
		return
	}
	go func() {
		for {
			f()
			x.mu.Lock()
			q := x.jobs[tunnel][1:]
			if len(q) == 0 {
				delete(x.jobs, tunnel)
				x.mu.Unlock()
				return
			}
			x.jobs[tunnel], f = q, q[0]
			x.mu.Unlock()
		}
	}()
}

// settle waits until all jobs are done, for d at most: one may be stuck in the kernel.
func (x *vpdnRunner) settle(d time.Duration) {
	for end := time.Now().Add(d); time.Now().Before(end); time.Sleep(5 * time.Millisecond) {
		x.mu.Lock()
		idle := len(x.jobs) == 0 || x.shutdown // close has waited already
		x.mu.Unlock()
		if idle {
			return
		}
	}
}

func (x *vpdnRunner) Send(p l2tp2Path, b []byte) {
	x.mu.Lock()
	var t vpdnTunnel
	if r := x.tunnels[x.paths[p]]; r != nil {
		t = r.k
	}
	l := x.listen[p.VRF]
	x.mu.Unlock()
	var err error
	switch {
	case t != nil:
		err = t.Send(b)
	case l != nil:
		err = l.Send(p, b)
	default:
		return
	}
	if err != nil { // no route, or IPsec is not up: it is sent again
		slog.Debug("l2tp: not sent", "peer", p.Remote.String(), "err", err)
	}
}

func (x *vpdnRunner) TunnelUp(t l2tp2TunInfo) {
	r := &vpdnTun{info: t}
	x.mu.Lock()
	defer x.mu.Unlock()
	x.tunnels[t.ID], x.paths[t.Path] = r, t.ID
	x.enqueue(t.ID, func() {
		x.mu.Lock()
		wanted := x.tunnels[t.ID] == r
		x.mu.Unlock()
		if !wanted {
			return
		}
		k, err := x.kernel.Tunnel(t, x.input)
		if err != nil {
			slog.Error("l2tp: the kernel has no tunnel", "peer", t.Path.Remote.String(), "err", err)
			x.engine.TunnelFailed(t, err.Error(), time.Now())
			return
		}
		x.mu.Lock()
		r.k = k // TunnelDown's job closes it, also when that was called meanwhile
		x.mu.Unlock()
	})
}

func (x *vpdnRunner) TunnelDown(id uint16) {
	x.mu.Lock()
	defer x.mu.Unlock()
	r := x.tunnels[id]
	if r == nil {
		return
	}
	delete(x.tunnels, id)
	if x.paths[r.info.Path] == id {
		delete(x.paths, r.info.Path)
	}
	x.enqueue(id, func() {
		x.mu.Lock()
		k := r.k
		x.mu.Unlock()
		if k != nil {
			k.Close()
		}
	})
}

func (x *vpdnRunner) SessionUp(s l2tp2SessInfo) {
	v := &vpdnSess{info: s, started: time.Now()}
	x.mu.Lock()
	defer x.mu.Unlock()
	x.sess[s.l2tp2ID] = v
	x.enqueue(s.Tunnel, func() {
		stop, err := x.startSession(v)
		if err != nil {
			x.engine.SessionEnd(s, err.Error(), time.Now())
			return
		}
		x.mu.Lock()
		v.stop = stop // SessionDown's job calls it, also when that was called meanwhile
		x.mu.Unlock()
		x.engine.SessionStarted(s, time.Now())
	})
}

// startSession starts pppd or the bridge of a session.
func (x *vpdnRunner) startSession(v *vpdnSess) (stop func(), err error) {
	s := v.info
	x.mu.Lock()
	var t vpdnTunnel
	if r := x.tunnels[s.Tunnel]; r != nil && x.sess[s.l2tp2ID] == v && !x.shutdown {
		t = r.k
	}
	x.mu.Unlock()
	if t == nil {
		return nil, errors.New("no tunnel")
	}
	if !s.Accept {
		call, ok := s.Token.(*vpdnCall)
		if !ok {
			return nil, errors.New("nothing to connect the call with")
		}
		if stop, err = t.Bridge(s, *call); err != nil {
			slog.Error("l2tp: PPPoE session not forwarded", "pppoe", call.String(), "err", err)
			return nil, err
		}
		x.mu.Lock()
		v.source = call.String()
		x.mu.Unlock()
		return stop, nil
	}
	args, release, err := x.reserve(v)
	if err != nil {
		return nil, err
	}
	stop, err = t.PPP(s, args, func(err error) {
		release()
		why := "the PPP session ended"
		if err != nil {
			why += ": " + err.Error()
		}
		x.engine.SessionEnd(s, why, time.Now())
	})
	if err != nil {
		release()
		slog.Error("l2tp: pppd not started", "err", err)
	}
	return stop, err
}

// reserve takes a device and an address for a session of an LNS group, until release is
// called, and returns the arguments of its pppd.
func (x *vpdnRunner) reserve(v *vpdnSess) (args []string, release func(), err error) {
	s := v.info
	x.findUsers(s.Path.Remote.Addr())
	x.mu.Lock()
	defer x.mu.Unlock()
	m := x.tmpls[s.Group]
	if m == nil {
		return nil, nil, errors.New("the group has no virtual-template")
	}
	pending := 0
	for _, o := range x.sess {
		if o.waiting(s.Path.Remote.Addr()) {
			pending++
		}
	}
	if pending >= vpdnMaxPending {
		return nil, nil, errors.New("too many sessions of this address wait for authentication")
	}
	device := func(slot int) string { return fmt.Sprintf("vt%d-%d", m.num, slot) }
	owns := func(a netip.Addr) string { return m.conf.VRF + "/" + a.String() }
	addrs := m.conf.poolAddrs
	if m.conf.aaa { // the user gets his address when he logs in (ppp_aaa_run.go)
		addrs = make([]netip.Addr, pppPoolMax)
	}
	slot := -1
	for i, a := range addrs {
		if !x.used[device(i)] && (m.conf.aaa || !x.used[owns(a)]) {
			slot = i
			break
		}
	}
	if slot < 0 {
		return nil, nil, fmt.Errorf("ip local pool %s has no address left", m.conf.Pool)
	}
	v.tmpl, v.address, v.device = m, addrs[slot], device(slot)
	args = []string{"ifname", v.device, "remotenumber", s.Path.Remote.Addr().String(), "file", m.options}
	if m.conf.aaa {
		args = append(args, pppPortArgs(v.device)...)
		args = append(args, m.conf.Local+":")
	} else {
		args = append(args, m.conf.Local+":"+v.address.String())
	}
	keys := []string{v.device}
	if v.address.IsValid() {
		keys = append(keys, owns(v.address))
	}
	for _, k := range keys {
		x.used[k] = true
	}
	return args, func() {
		x.mu.Lock()
		defer x.mu.Unlock()
		for _, k := range keys {
			delete(x.used, k)
		}
	}, nil
}

// waiting reports whether v is a session of a that may still log in.
func (v *vpdnSess) waiting(a netip.Addr) bool {
	return v.tmpl != nil && !v.user && v.info.Path.Remote.Addr() == a && time.Since(v.started) < vpdnPendingTime
}

// findUsers looks which of an address's sessions have a user by now: ip-up has written
// their records.
func (x *vpdnRunner) findUsers(a netip.Addr) {
	files := map[*vpdnSess]string{}
	x.mu.Lock()
	for _, o := range x.sess {
		if o.waiting(a) {
			files[o] = filepath.Join(o.tmpl.dir, o.device)
		}
	}
	x.mu.Unlock()
	for o, f := range files {
		if _, err := os.Stat(f); err == nil {
			x.mu.Lock()
			o.user = true
			x.mu.Unlock()
		}
	}
}

func (x *vpdnRunner) SessionDown(s l2tp2SessInfo, reason string) {
	tell := func() {
		if call, ok := s.Token.(*vpdnCall); ok {
			select {
			case call.done <- reason:
			default:
			}
		}
	}
	x.mu.Lock()
	defer x.mu.Unlock()
	v := x.sess[s.l2tp2ID]
	if v == nil {
		tell()
		return
	}
	delete(x.sess, s.l2tp2ID)
	x.enqueue(s.Tunnel, func() {
		x.mu.Lock()
		stop := v.stop
		x.mu.Unlock()
		if stop != nil {
			stop()
		}
		tell()
	})
}

// ---------------------------------------------------------------- PPPoE sessions to forward

// forward carries one PPPoE session over the group's tunnel until either side ends.
// gone is closed when the PPPoE session has ended.
func (x *vpdnRunner) forward(group string, call *vpdnCall, gone <-chan struct{}) string {
	call.done = make(chan string, 1)
	id, err := x.engine.Open(group, call.MAC.String(), call, func(g l2tp2Group, to netip.Addr) (netip.Addr, error) {
		if g.Source.IsValid() {
			return g.Source, nil
		}
		return x.kernel.Source(g.VRF, to)
	}, time.Now())
	if err != nil {
		return err.Error()
	}
	select {
	case why := <-call.done:
		return why
	case <-gone:
		x.engine.Hangup(id, "the PPPoE session ended", time.Now())
		return "the PPPoE session ended"
	}
}

// startVPDNRelay makes the program that pppoe-server starts in the place of pppd, and the
// socket where it reports a session. It is "bgprouter pppoe-relay", and stays connected as
// long as the session lives; when we close the connection it exits, and pppoe-server ends
// the session.
func (r *Router) startVPDNRelay(p PPPoEConfig) (program string, stop func(), err error) {
	self, err := os.Executable()
	if err != nil {
		return "", nil, err
	}
	dir, err := os.MkdirTemp("", "bgprouter-relay-")
	if err != nil {
		return "", nil, err
	}
	quote := func(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }
	sock := filepath.Join(dir, "sock")
	program = filepath.Join(dir, "relay")
	l, err := net.Listen("unix", sock)
	if err == nil {
		if err = os.WriteFile(program, []byte("#!/bin/sh\nexec "+quote(self)+" pppoe-relay "+quote(sock)+" \"$@\"\n"), 0o700); err != nil {
			l.Close()
		}
	}
	if err != nil {
		_ = os.RemoveAll(dir)
		return "", nil, err
	}
	go r.serveVPDNRelay(l, p)
	return program, func() { l.Close(); _ = os.RemoveAll(dir) }, nil
}

func (r *Router) serveVPDNRelay(l net.Listener, p PPPoEConfig) {
	for {
		conn, err := l.Accept()
		if err != nil {
			return
		}
		go func() {
			defer conn.Close()
			_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
			rd := bufio.NewReader(conn)
			line, err := rd.ReadString('\n')
			call, ok := parseRelayArgs(strings.Fields(line))
			if err != nil || !ok {
				slog.Warn("pppoe: a session to forward without its number", "interface", p.Interface)
				return
			}
			call.Iface = p.Interface
			_ = conn.SetReadDeadline(time.Time{})
			gone := make(chan struct{})
			go func() { defer close(gone); _, _ = rd.ReadByte() }()
			x := r.st.vpdn.Load()
			if x == nil {
				slog.Warn("pppoe: session not forwarded: no vpdn-group runs", "pppoe", call.String())
				return
			}
			slog.Info("pppoe: session forwarded", "pppoe", call.String(), "group", p.VPDNGroup)
			why := x.forward(p.VPDNGroup, &call, gone)
			slog.Info("pppoe: forwarded session ended", "pppoe", call.String(), "reason", why)
		}()
	}
}

// parseRelayArgs finds the session in pppd's arguments: "SID:aa:bb:cc:dd:ee:ff".
func parseRelayArgs(args []string) (vpdnCall, bool) {
	for _, a := range args {
		sid, mac, ok := strings.Cut(a, ":")
		if !ok {
			continue
		}
		n, err := strconv.ParseUint(sid, 10, 16)
		if err != nil || n == 0 {
			continue
		}
		if hw, err := net.ParseMAC(mac); err == nil && len(hw) == 6 {
			return vpdnCall{SID: uint16(n), MAC: hw}, true
		}
	}
	return vpdnCall{}, false
}

// runPPPoERelay is "bgprouter pppoe-relay SOCKET ARGS...".
func runPPPoERelay(args []string) error {
	if len(args) < 2 {
		return errors.New("usage: bgprouter pppoe-relay SOCKET PPPD-ARGUMENTS")
	}
	conn, err := net.Dial("unix", args[0])
	if err != nil {
		return err
	}
	defer conn.Close()
	if _, err := fmt.Fprintln(conn, strings.Join(args[1:], " ")); err != nil {
		return err
	}
	_, _ = conn.Read(make([]byte, 1)) // until the daemon closes it, or pppoe-server ends us
	return nil
}

// ---------------------------------------------------------------- unit, status, API

func (r *Router) vpdnUnit(deps []string) *unit {
	u := &unit{name: "vpdn", class: classUpdate, deps: deps,
		spec: func(c *Config) any {
			if p := planVPDN(c); p != nil {
				return p
			}
			return nil
		}}
	u.start = func(c *Config) error {
		p := planVPDN(c)
		for _, n := range p.Names {
			if why := p.Idle[n]; why != "" && c.VPDN.Enable {
				slog.Warn("vpdn-group does not run", "group", n, "reason", why)
			}
		}
		if len(p.Tmpls) > 0 {
			if err := ensurePPPSecretsFiles(); err != nil {
				return r.optional("vpdn", err)
			}
		}
		dir, err := os.MkdirTemp("", "bgprouter-vpdn-")
		if err != nil {
			return err
		}
		x := newVPDNRunner(r.ctx, newVPDNKernel(), dir)
		x.aaa = r.openPPPLine
		if err := x.apply(p); err != nil {
			x.close()
			_ = os.RemoveAll(dir)
			return r.optional("vpdn", err)
		}
		return r.runVPDN(x)
	}
	u.update = func(_, c *Config) error {
		x := r.st.vpdn.Load()
		if x == nil {
			return u.start(c)
		}
		return x.apply(planVPDN(c))
	}
	return u
}

// runVPDN opens the sockets and starts a runner that has its plan. What is added last
// stops first: the sockets close after the peers have been told.
func (r *Router) runVPDN(x *vpdnRunner) error {
	r.st.vpdn.Store(x)
	err := r.startBinder("vpdn", x.binder)
	r.onStop("vpdn", func() {
		r.st.vpdn.Store(nil)
		x.close()
		_ = os.RemoveAll(x.dir)
	})
	if err != nil {
		return err
	}
	r.launch("vpdn", "vpdn", x.run)
	return nil
}

// VPDNStatus is /api/vpdn.
type VPDNStatus struct {
	Enabled bool             `json:"enabled"`
	Groups  []VPDNGroupState `json:"groups"`
	Tunnels []VPDNTunnel     `json:"tunnels"`
	Listen  []SvcListener    `json:"listen,omitempty"`
	Stats   L2TP2Stats       `json:"counters"`
}

type VPDNGroupState struct {
	Name    string `json:"name"`
	Problem string `json:"problem,omitempty"` // why it does not run
}

func (x *vpdnRunner) status() VPDNStatus {
	var out VPDNStatus
	out.Tunnels, out.Stats = x.engine.Status()
	out.Groups = []VPDNGroupState{}
	records := map[*VPDNSession]string{}
	x.mu.Lock()
	for _, n := range x.names {
		out.Groups = append(out.Groups, VPDNGroupState{n, x.idle[n]})
	}
	for i := range out.Tunnels {
		t := &out.Tunnels[i]
		for j := range t.Sessions {
			s := &t.Sessions[j]
			v := x.sess[l2tp2ID{t.ID, s.ID}]
			if v == nil {
				continue
			}
			s.Device, s.Source = v.device, v.source
			if v.tmpl != nil && v.stop != nil {
				records[s] = filepath.Join(v.tmpl.dir, v.device)
			}
		}
	}
	x.mu.Unlock()
	for s, file := range records {
		s.State = "authenticating"
		if b, err := os.ReadFile(file); err == nil { // written by ip-up
			if f := strings.Split(string(b), "\n"); len(f) >= 2 {
				s.State, s.User, s.Address = l2tp2Up.String(), f[0], f[1]
			}
		}
	}
	return out
}

func (r *Router) registerVPDNAPI(mux *apiMux) {
	mux.HandleFunc("GET /api/vpdn", func(w http.ResponseWriter, _ *http.Request) {
		st := VPDNStatus{Groups: []VPDNGroupState{}, Tunnels: []VPDNTunnel{}}
		if x := r.st.vpdn.Load(); x != nil {
			st = x.status()
			st.Enabled = true
			st.Listen = x.listeners()
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(st)
	})
	mux.HandleFunc("POST /api/vpdn/clear", func(w http.ResponseWriter, req *http.Request) {
		q := req.URL.Query()
		x := r.st.vpdn.Load()
		n := 0
		tunnel, _ := strconv.ParseUint(q.Get("tunnel"), 10, 16)
		session, _ := strconv.ParseUint(q.Get("session"), 10, 16)
		user := q.Get("user")
		switch {
		case x == nil:
		case q.Get("all") == "1":
			n = x.engine.Stop(0, "cleared by the operator", time.Now())
		case user != "":
			for _, t := range x.status().Tunnels {
				for _, s := range t.Sessions {
					if s.User == user && x.engine.Hangup(l2tp2ID{t.ID, s.ID}, "cleared by the operator", time.Now()) {
						n++
					}
				}
			}
		case tunnel == 0:
			http.Error(w, "give all, user, or tunnel with or without session", http.StatusBadRequest)
			return
		case session != 0:
			if x.engine.Hangup(l2tp2ID{uint16(tunnel), uint16(session)}, "cleared by the operator", time.Now()) {
				n = 1
			}
		default:
			n = x.engine.Stop(uint16(tunnel), "cleared by the operator", time.Now())
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"cleared": n})
	})
}

// listeners is where the runner listens, for the show command.
func (x *vpdnRunner) listeners() (out []SvcListener) {
	x.binder.mu.Lock()
	defer x.binder.mu.Unlock()
	for _, d := range x.binder.want {
		l := SvcListener{VRF: orStr(d, svcVRFDefault), State: "not listening"}
		if s := x.binder.socks[d]; s != nil {
			l.State = orStr(s.err, "listening")
		}
		out = append(out, l)
	}
	return out
}
