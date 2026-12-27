package main

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net/http"
	"os"
	"slices"
	"strconv"
	"sync"
	"time"
)

// The runtime of link OAM (linkoam.go): a packet socket per port, the driver's counters,
// and the two classifiers that turn a port into a mirror during a remote loopback.
//
// A port in loopback sends what it receives back to where it came from. That is safe only
// as long as nobody else gets those frames, and as long as it ends. So the classifiers are
// the first on the port, let nothing in or out but OAMPDUs and the frames sent back, and
// hold a time that the daemon keeps moving: a port whose daemon is gone or stuck is an
// ordinary port again after lkLoopLife, and so is the port at the other end when it has
// heard no OAMPDU for its timeout.

const (
	linkOAMPrio = 1 // the first on a port; vPC has 2 and 3 (tcprog.go)

	lkLoopLife = 5 * time.Second
	lkLoopMark = 0x4f414d04 // a frame on its way back
	lkTestType = 0x9000     // of the frames that test a loopback (Ethernet loopback)

	// a value: mode, pad, the time until when it holds, frames passed, frames dropped
	lkValueLen = 32
)

var (
	linkOAMMaps  = []guardMapDef{{"lkoam_loop", 1, 4, lkValueLen, 1024, 0}}
	linkOAMProgs = []tcProg{
		{"bgpr_lkoam_in", false, linkOAMPrio, func(fds []int) *bpfAsm { return linkOAMProgram(fds, false) }},
		{"bgpr_lkoam_out", true, linkOAMPrio, func(fds []int) *bpfAsm { return linkOAMProgram(fds, true) }},
	}
)

func linkOAMProgram(fds []int, egress bool) *bpfAsm {
	a := newBPFAsm()
	be := func(v uint16) int32 { return int32(binary.NativeEndian.Uint16(binary.BigEndian.AppendUint16(nil, v))) }
	a.movX(r6, r1)
	a.ldx(bpfW, r1, r6, skbIfindex)
	a.stx(bpfW, rFP, -4, r1)
	bpfLookup(a, fds[0], -4)
	a.jK(bpfJEQ, r0, 0, "pass")
	a.movX(r7, r0)
	a.call(fnKtimeGetNS)
	a.ldx(bpfDW, r1, r7, 8)
	a.jX(bpfJLE, r1, r0, "pass") // the daemon fell silent
	a.ldx(bpfW, r8, r7, 0)
	a.movK(r9, 0)
	a.ldx(bpfW, r1, r6, skbVlanPresent)
	a.jK(bpfJNE, r1, 0, "typed")
	a.st(bpfW, rFP, -16, 0)
	a.movX(r1, r6)
	a.movK(r2, 12)
	a.movX(r3, rFP)
	a.addK(r3, -16)
	a.movK(r4, 3)
	a.call(fnSkbLoadBytes)
	a.jK(bpfJNE, r0, 0, "typed")
	a.ldx(bpfH, r9, rFP, -16)
	a.jK(bpfJNE, r9, be(slowEtherType), "typed")
	a.ldx(bpfB, r1, rFP, -14)
	a.jK(bpfJEQ, r1, slowOAM, "pass")
	a.label("typed")
	if egress {
		a.jK(bpfJEQ, r8, lkLooping, "marked")
		a.jK(bpfJEQ, r9, be(lkTestType), "leave")
		a.ja("drop")
		a.label("marked")
		a.ldx(bpfW, r1, r6, skbMark)
		a.jK(bpfJNE, r1, lkLoopMark, "drop")
		a.movK(r1, 0)
		a.stx(bpfW, r6, skbMark, r1)
		a.label("leave")
		a.movK(r1, 1)
		a.xadd(r7, 16, r1)
		a.movK(r0, tcActOK)
		a.exit()
	} else {
		a.jK(bpfJNE, r8, lkLooping, "drop")
		a.movK(r1, lkLoopMark)
		a.stx(bpfW, r6, skbMark, r1)
		a.ldx(bpfW, r1, r6, skbIfindex)
		a.movK(r2, 0)
		a.call(fnRedirect)
		a.exit()
	}
	a.label("drop")
	a.movK(r1, 1)
	a.xadd(r7, 24, r1)
	a.movK(r0, tcActShot)
	a.exit()
	a.label("pass")
	a.movK(r0, tcActUnspec)
	a.exit()
	return a
}

// linkOAMFilter lets the frames to the slow protocols' address through that others sent.
func linkOAMFilter() [][4]uint32 {
	return [][4]uint32{
		{0x20, 0, 0, 0xfffff000 + 4}, // pkttype
		{0x15, 5, 0, 4},              // PACKET_OUTGOING
		{0x20, 0, 0, 0},
		{0x15, 0, 3, 0x0180c200},
		{0x28, 0, 0, 4},
		{0x15, 0, 1, 0x0002},
		{0x06, 0, 0, 0xffff},
		{0x06, 0, 0, 0},
	}
}

type linkOAMRuntime struct {
	open    func(snapIface) (snapConn, error)
	openTC  func() (tcBackend, error)
	list    func(c *Config) []snapIface // slow: every five seconds
	link    func(i *snapIface)
	count   func(port string) lkCounters
	now     func() time.Time
	mono    func() int64 // the clock of bpf_ktime_get_ns
	disable func(port, cause, why string) error
	enable  func(port, cause string) error

	mu    sync.Mutex
	cfg   *Config
	eng   *lkEngine
	ifs   map[string]snapIface
	socks map[string]*snapSock
	bad   map[string]string
	out   []snapOut
	acts  []snapAct
	loops map[string]int // ports with an entry, and its mode
	sync  time.Time      // when the classifiers were last looked after
	hold  time.Time      // no loopback waits for the kernel before
	tests map[uint32]*lkTest
	last  uint32
	looks time.Time
	n     int
	stop  chan struct{}
	done  chan struct{}

	sendMu sync.Mutex

	// The loop does not wait for the kernel (late.go): the other end would give the session up.
	lists  late[*Config, []snapIface]
	links  late[string, snapIface]
	opens  late[snapSockKey, snapOpened]
	counts late[string, lkCounters]
	actw   lateWriter[string]   // a port going down or coming up
	tcw    lateWriter[struct{}] // only its orders touch in and eg, and shutdown after them
	in     tcPorts
	eg     tcPorts

	tcMu sync.Mutex // what became of the orders
	be   tcBackend
	noTC string
	idx  map[string]int // of the ports with an entry
}

// lkTest counts the frames of a loopback test that came back.
type lkTest struct {
	port string
	size int
	seen map[uint32]bool
	bad  int
}

func newLinkOAMRuntime() *linkOAMRuntime {
	r := &linkOAMRuntime{list: snapIfaces, link: snapLink, count: lkSysCounters, now: time.Now, mono: monotonicNS, openTC: openTCBackend,
		open:    func(i snapIface) (snapConn, error) { return openGroupConn(i, slowGroup, linkOAMFilter()) },
		disable: errDisabled.disable, enable: errDisabled.clear}
	r.tcw.after = func(_ struct{}, _ bool, err error) {
		if err != nil {
			slog.Debug("link oam", "proto", "oam", "err", err)
		}
	}
	r.reset()
	return r
}

var linkOAMRT = newLinkOAMRuntime()

func (r *linkOAMRuntime) reset() {
	r.cfg, r.eng, r.out, r.acts = nil, nil, nil, nil
	r.ifs, r.socks, r.bad = map[string]snapIface{}, map[string]*snapSock{}, map[string]string{}
	r.loops, r.in, r.eg, r.tests = map[string]int{}, tcPorts{prog: 0}, tcPorts{prog: 1}, map[uint32]*lkTest{}
}

func lkSysCounters(port string) lkCounters {
	n := func(f string) uint64 {
		v, _ := strconv.ParseUint(snapSysfs(port, "statistics/"+f), 10, 64)
		return v
	}
	return lkCounters{n("rx_packets"), n("rx_errors"), n("rx_crc_errors")}
}

// lkHostOf is what the engine sees of the runtime. The runtime's lock is held.
type lkHostOf struct{ r *linkOAMRuntime }

func (h lkHostOf) Send(port string, f []byte) {
	h.r.out = append(h.r.out, snapOut{port: port, payload: f})
}

func (h lkHostOf) Counters(port string) (lkCounters, bool) {
	return h.r.counts.ask(port, func() lkCounters { return h.r.count(port) })
}

func (h lkHostOf) Disable(port, cause, why string) {
	h.r.acts = append(h.r.acts, snapAct{port, func() {
		if err := h.r.disable(port, cause, why); err != nil {
			slog.Warn("link oam: the port does not go down", "proto", "oam", "if", port, "err", err)
		}
	}})
}

// lkStartWait is how long the start of a loopback waits for the kernel: whoever asked for it
// must know whether it holds.
const lkStartWait = 500 * time.Millisecond

// Loop starts, renews and ends the loopback of a port. A start is refused when the classifiers
// are not in place in time. Renewing and ending are a write to a map, which waits for nobody;
// the programs of a port that is open come off when the kernel gets to it.
func (h lkHostOf) Loop(port string, mode int) error {
	r := h.r
	old := r.loops[port]
	if mode == lkOpen {
		delete(r.loops, port)
		err := r.renew(port, lkOpen)
		return errors.Join(err, r.order(false, nil))
	}
	r.loops[port] = mode
	if old == mode {
		err := r.renew(port, mode)
		if now := r.now(); now.Sub(r.sync) >= time.Second {
			r.sync = now
			err = errors.Join(err, r.order(true, nil))
		}
		return err
	}
	var late error
	err := r.order(true, &late)
	if err == nil {
		wait := lkStartWait
		if time.Now().Before(r.hold) { // nobody may hold the others up by asking again and again
			wait = lateGrace
		}
		if lateWaitFor(r.tcw.flushed(), wait) {
			err = late
		} else {
			r.hold = time.Now().Add(10 * time.Second)
			err = errors.New("the kernel is busy, try again")
		}
	}
	if err != nil {
		delete(r.loops, port)
		_ = r.renew(port, lkOpen)
		_ = r.order(false, nil)
	}
	return err
}

func (r *linkOAMRuntime) entry(be tcBackend, idx, mode int) error {
	k, v := ne32(uint32(idx)), make([]byte, lkValueLen)
	if old := be.Get(0, k); len(old) == lkValueLen {
		copy(v, old)
	}
	copy(v, ne32(uint32(mode)))
	copy(v[8:], ne64(uint64(r.mono()+int64(lkLoopLife))))
	return be.Put(0, k, v)
}

// renew moves the time until when the entry of a port holds, or removes it.
func (r *linkOAMRuntime) renew(port string, mode int) error {
	r.tcMu.Lock()
	be, idx := r.be, r.idx[port]
	r.tcMu.Unlock()
	switch {
	case be == nil || idx == 0:
		return nil
	case mode != lkOpen:
		return r.entry(be, idx, mode)
	case be.Get(0, ne32(uint32(idx))) != nil:
		return be.Del(0, ne32(uint32(idx)))
	}
	return nil
}

// order brings the classifiers in line with loops. What the kernel says goes to res when that
// is done (r.tcw.flush). Caller holds mu.
func (r *linkOAMRuntime) order(check bool, res *error) error {
	loops := maps.Clone(r.loops)
	return r.tcw.do(struct{}{}, true, func() error {
		err := r.syncTC(loops, check)
		if res != nil {
			*res = err
		}
		return err
	})
}

// syncTC is an order of tcw. It writes the entry of a port before it attaches the programs.
func (r *linkOAMRuntime) syncTC(loops map[string]int, check bool) error {
	r.tcMu.Lock()
	be := r.be
	r.tcMu.Unlock()
	if be == nil {
		var err error
		if be, err = r.openTC(); err == nil {
			if err = be.Load(linkOAMMaps, linkOAMProgs); err != nil {
				be.Close()
			}
		}
		if err != nil {
			r.tcMu.Lock()
			r.noTC = err.Error()
			r.tcMu.Unlock()
			return err
		}
		// an earlier run that crashed in a loopback: its entries have run out, the programs go
		be.Sweep(0, nil)
		be.Sweep(1, nil)
		r.in, r.eg = tcPorts{prog: 0}, tcPorts{prog: 1}
	}
	want, keys, idx := map[string]bool{}, map[string]bool{}, map[string]int{}
	for port := range loops {
		if idx[port] = be.Index(port); idx[port] == 0 {
			return errNoIface
		}
		want[port] = true
		keys[string(ne32(uint32(idx[port])))] = true
	}
	r.tcMu.Lock()
	r.be, r.noTC, r.idx = be, "", idx
	r.tcMu.Unlock()
	for port, mode := range loops {
		if err := r.entry(be, idx[port], mode); err != nil {
			return err
		}
	}
	// the ports out of the loopback first
	for _, p := range []*tcPorts{&r.in, &r.eg} {
		for port, err := range p.sync(be, want, check) {
			return fmt.Errorf("%s: %w", port, err)
		}
	}
	all, err := be.Dump(0)
	for _, kv := range all {
		if !keys[string(kv.Key)] {
			err = errors.Join(err, be.Del(0, kv.Key))
		}
	}
	return err
}

func (r *linkOAMRuntime) flush() {
	r.sendMu.Lock()
	defer r.sendMu.Unlock()
	r.mu.Lock()
	out, acts := r.out, r.acts
	r.out, r.acts = nil, nil
	conns := map[string]snapConn{}
	for k, s := range r.socks {
		conns[k] = s.conn
	}
	r.mu.Unlock()
	for _, o := range out {
		if c := conns[o.port]; c != nil {
			if err := c.Send(o.payload); err != nil {
				slog.Debug("link oam: cannot send", "proto", "oam", "if", o.port, "err", err)
			}
		}
	}
	for _, a := range acts {
		_ = r.actw.do(a.port, false, func() error { a.f(); return nil })
	}
}

func (r *linkOAMRuntime) scanned(ifs []snapIface) {
	r.ifs = map[string]snapIface{}
	for _, i := range ifs {
		r.ifs[i.Name] = i
		r.links.learn(i.Name, i)
	}
	keep := func(p string) bool { _, ok := r.ifs[p]; return ok }
	r.links.forget(keep, func(snapIface) {})
	r.counts.forget(keep, func(lkCounters) {})
}

// sockets opens the missing sockets and closes those of ports that are gone.
func (r *linkOAMRuntime) sockets() {
	on := func(port string) bool { p := r.cfg.LinkOAM.port(port); return p != nil && p.Enabled }
	for name, s := range r.socks {
		if i, ok := r.ifs[name]; !ok || i.Index != s.iface.Index || i.MAC.String() != s.iface.MAC.String() || !on(name) {
			close(s.stop)
			lateClose(s.conn)
			delete(r.socks, name)
		}
	}
	want := map[snapSockKey]bool{}
	for name, i := range r.ifs {
		if r.socks[name] != nil || !on(name) {
			continue
		}
		want[i.key()] = true
		o, ok := r.opens.take(i.key(), func() (o snapOpened) { o.conn, o.err = r.open(i); return o })
		if !ok {
			continue // the kernel has not answered yet
		}
		conn, err := o.conn, o.err
		if err != nil {
			if r.bad[name] != err.Error() {
				slog.Warn("link oam: cannot open the interface", "proto", "oam", "if", name, "err", err)
			}
			r.bad[name] = err.Error()
			continue
		}
		delete(r.bad, name)
		s := &snapSock{conn: conn, iface: i, stop: make(chan struct{})}
		r.socks[name] = s
		go r.read(name, s)
	}
	r.opens.forget(func(k snapSockKey) bool { return want[k] }, snapOpened.drop)
}

func (r *linkOAMRuntime) read(port string, s *snapSock) {
	buf := make([]byte, 2048)
	for {
		n, err := s.conn.Recv(buf)
		select {
		case <-s.stop:
			return
		default:
		}
		if err != nil {
			if errors.Is(err, os.ErrClosed) {
				return
			}
			select { // ENETDOWN is reported once when the link goes down
			case <-s.stop:
				return
			case <-time.After(200 * time.Millisecond):
			}
			continue
		}
		r.receive(port, buf[:n])
	}
}

func (r *linkOAMRuntime) receive(port string, f []byte) {
	r.mu.Lock()
	if r.eng != nil {
		if len(f) >= 26 && binary.BigEndian.Uint16(f[12:]) == lkTestType {
			r.testFrame(port, f)
		} else {
			r.eng.receive(port, f, r.now())
		}
	}
	r.mu.Unlock()
	r.flush()
}

func (r *linkOAMRuntime) configure(c *Config) {
	ifs := r.list(c) // a new configuration can wait for the kernel, the OAMPDUs cannot
	r.mu.Lock()
	old := r.cfg
	r.cfg = c
	if r.eng == nil {
		r.eng = newLKEngine(lkHostOf{r})
		_ = r.order(false, nil) // loads the programs
	}
	r.lists.forget(nil, func([]snapIface) {})
	r.scanned(ifs)
	now := r.now()
	r.eng.configure(c.LinkOAM, now)
	r.eng.setPorts(r.ifs)
	if old != nil {
		r.release(old, c.LinkOAM)
	}
	r.mu.Unlock()
	r.tcw.flush()
	r.flush()
	r.mu.Lock()
	r.sockets()
	r.mu.Unlock()
}

// release brings up the ports whose reason to be down is not configured any more.
func (r *linkOAMRuntime) release(old *Config, c *LinkOAMConfig) {
	if old.LinkOAM == nil {
		return
	}
	for _, o := range old.LinkOAM.Ports {
		n := c.port(o.Interface)
		on := n != nil && n.Enabled
		for cause, keep := range map[string]bool{errOAMRemote: on && len(n.RemoteDisable) > 0, errOAMMonitor: on && n.HighDisable && !n.NoMonitor} {
			if !keep {
				r.acts = append(r.acts, snapAct{o.Interface, func() {
					if err := r.enable(o.Interface, cause); err != nil {
						slog.Warn("link oam: the port does not come up", "proto", "oam", "if", o.Interface, "err", err)
					}
				}})
			}
		}
	}
}

func (r *linkOAMRuntime) tick() {
	r.mu.Lock()
	if r.eng == nil {
		r.mu.Unlock()
		return
	}
	now := r.now()
	if now.Sub(r.looks) >= time.Second {
		r.looks = now
		if r.n++; r.n%5 == 0 {
			c := r.cfg
			if ifs, ok := r.lists.ask(c, func() []snapIface { return r.list(c) }); ok {
				r.scanned(ifs)
			}
		} else {
			for name, i := range r.ifs {
				now, ok := r.links.ask(name, func() snapIface { r.link(&i); return i })
				if ok && now.Index == i.Index {
					i.Up, i.Flaps, i.Duplex = now.Up, now.Flaps, now.Duplex
					r.ifs[name] = i
				}
			}
		}
		r.sockets()
		r.eng.setPorts(r.ifs)
	}
	r.eng.tick(now)
	r.mu.Unlock()
	r.flush()
}

func (r *linkOAMRuntime) start() {
	r.stop, r.done = make(chan struct{}), make(chan struct{})
	go func(stop, done chan struct{}) {
		defer close(done)
		t := time.NewTicker(200 * time.Millisecond)
		defer t.Stop()
		for {
			select {
			case <-stop:
				return
			case <-t.C:
				r.tick()
			}
		}
	}(r.stop, r.done)
}

func (r *linkOAMRuntime) shutdown(restart bool) {
	if r.stop != nil {
		close(r.stop)
		<-r.done
		r.stop = nil
	}
	r.mu.Lock()
	if r.eng == nil {
		r.mu.Unlock()
		return
	}
	r.eng.configure(nil, r.now()) // ends every loopback
	if !restart {
		r.release(r.cfg, nil)
	}
	r.mu.Unlock()
	r.flush()
	r.actw.flush()
	r.tcw.flush()
	r.tcMu.Lock()
	if r.be != nil {
		r.be.Close()
	}
	r.be, r.noTC, r.idx = nil, "", nil
	r.tcMu.Unlock()
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, s := range r.socks {
		close(s.stop)
		lateClose(s.conn)
	}
	r.opens.forget(nil, snapOpened.drop)
	r.lists.forget(nil, func([]snapIface) {})
	r.reset()
}

// gasp tells the other ends that the router reboots (reload.go).
func (r *linkOAMRuntime) gasp() {
	r.mu.Lock()
	if r.eng != nil {
		r.eng.gasp(r.now())
	}
	r.mu.Unlock()
	r.flush()
}

func (r *Router) linkOAMUnit() *unit {
	u := &unit{name: "ethernet-oam", class: classUpdate, deps: []string{"layer2", "interfaces"},
		spec: func(c *Config) any {
			if !c.LinkOAM.running() {
				return nil
			}
			return struct{ C *LinkOAMConfig }{c.LinkOAM}
		},
		start: func(c *Config) error {
			linkOAMRT.configure(c)
			linkOAMRT.start()
			r.onStop("ethernet-oam", func() { linkOAMRT.shutdown(r.target == nil || restarting.Load()) })
			return nil
		}}
	u.update = func(_, c *Config) error { linkOAMRT.configure(c); return nil }
	return u
}

// linkOAMVPPModes hands the ports to the kernel: VPP has no link OAM, and drops its frames.
func linkOAMVPPModes(c *Config, set func(name, why string)) {
	if c.LinkOAM != nil {
		for _, p := range c.LinkOAM.Ports {
			if p.Enabled {
				set(p.Interface, "link OAM (ethernet oam)")
			}
		}
	}
}

// ---------------------------------------------------------------- loopback test

type linkOAMLoopReq struct {
	Interface string `json:"interface"`
	Action    string `json:"action"` // start, stop or test
	Count     int    `json:"count,omitempty"`
	Size      int    `json:"size,omitempty"`
}

// LinkOAMTest is what became of the frames of a loopback test.
type LinkOAMTest struct {
	Sent     int `json:"sent"`
	Received int `json:"received"`
	Bad      int `json:"bad"` // came back with other contents
}

func (r *linkOAMRuntime) testFrame(port string, f []byte) {
	t := r.tests[binary.BigEndian.Uint32(f[14:])]
	if t == nil || t.port != port {
		return
	}
	n := binary.BigEndian.Uint32(f[18:])
	if len(f) < t.size || slices.ContainsFunc(f[22:t.size], func(b byte) bool { return b != byte(n) }) {
		t.bad++
		return
	}
	t.seen[n] = true
}

func (r *linkOAMRuntime) test(q linkOAMLoopReq, gone <-chan struct{}, wait func(time.Duration)) (res LinkOAMTest, err error) {
	q.Count, q.Size = orInt(q.Count, 100), orInt(q.Size, 64)
	if q.Count < 1 || q.Count > 10000 || q.Size < 60 || q.Size > 1514 {
		return res, errors.New("count 1-10000, size 60-1514")
	}
	ready := func() (*lkPort, error) {
		if r.eng != nil {
			if p := r.eng.ports[q.Interface]; p != nil && p.loop == lkClosed && p.asked.IsZero() && !p.leaving {
				return p, nil
			}
		}
		return nil, fmt.Errorf("%s: the other end is not in loopback (ethernet oam remote-loopback start interface %s)", q.Interface, q.Interface)
	}
	r.mu.Lock()
	p, err := ready()
	if err != nil {
		r.mu.Unlock()
		return res, err
	}
	r.last++
	id, t := r.last, &lkTest{port: q.Interface, size: q.Size, seen: map[uint32]bool{}}
	r.tests[id] = t
	src := mac6Of(p.iface.MAC)
	r.mu.Unlock()
	defer func() {
		r.mu.Lock()
		delete(r.tests, id)
		r.mu.Unlock()
	}()
	for n := range q.Count {
		select {
		case <-gone:
			return res, errors.New("cancelled")
		default:
		}
		f := slices.Concat(slowGroup[:], src[:])
		f = binary.BigEndian.AppendUint16(f, lkTestType)
		f = binary.BigEndian.AppendUint32(f, id)
		f = binary.BigEndian.AppendUint32(f, uint32(n))
		for len(f) < q.Size {
			f = append(f, byte(n))
		}
		r.mu.Lock()
		if _, err := ready(); err != nil {
			r.mu.Unlock()
			return res, err
		}
		r.out = append(r.out, snapOut{port: q.Interface, payload: f})
		r.mu.Unlock()
		r.flush()
		res.Sent++
		if n%10 == 9 {
			wait(10 * time.Millisecond)
		}
	}
	for range 20 {
		r.mu.Lock()
		res.Received, res.Bad = len(t.seen), t.bad
		r.mu.Unlock()
		if res.Received+res.Bad >= res.Sent {
			break
		}
		wait(50 * time.Millisecond)
	}
	return res, nil
}

// ---------------------------------------------------------------- status and API

// LinkOAMStatus is /api/link-oam.
type LinkOAMStatus struct {
	Note  string              `json:"note,omitempty"` // why there is no remote loopback
	Ports []LinkOAMPortStatus `json:"ports"`
}

type LinkOAMPortStatus struct {
	Interface string          `json:"interface"`
	Note      string          `json:"note,omitempty"`
	State     string          `json:"state"`
	Up        bool            `json:"up"` // the session
	Mode      string          `json:"mode"`
	Loopback  string          `json:"loopback"` // none, local (this port sends back) or remote (the other end does)
	LoopNote  string          `json:"loopback_note,omitempty"`
	Local     LinkOAMEnd      `json:"local"`
	Remote    *LinkOAMEnd     `json:"remote,omitempty"`
	Heard     int             `json:"heard_ms,omitempty"` // since the last OAMPDU
	Failures  []string        `json:"remote_failures,omitempty"`
	MinRate   int             `json:"min_rate"`
	MaxRate   int             `json:"max_rate"`
	Timeout   int             `json:"timeout"`
	Counters  LinkOAMCounters `json:"counters"`
	Monitors  []LinkOAMWatch  `json:"monitors,omitempty"`
	Events    []LinkOAMEvent  `json:"events"`
}

// LinkOAMEnd is what one end says of itself.
type LinkOAMEnd struct {
	MAC      string `json:"mac"`
	OUI      string `json:"oui"`
	Mode     string `json:"mode"`
	Loopback bool   `json:"remote_loopback"`
	Events   bool   `json:"link_events"`
	Unidir   bool   `json:"unidirectional"`
	Vars     bool   `json:"mib_retrieval"`
	MaxPDU   int    `json:"max_pdu"`
	Revision int    `json:"revision"`
}

type LinkOAMCounters struct {
	TxInfo      uint64 `json:"tx_information"`
	RxInfo      uint64 `json:"rx_information"`
	TxEvent     uint64 `json:"tx_event"`
	RxEvent     uint64 `json:"rx_event"`
	TxLoop      uint64 `json:"tx_loopback_control"`
	RxLoop      uint64 `json:"rx_loopback_control"`
	RxOther     uint64 `json:"rx_other"`
	Malformed   uint64 `json:"malformed"`
	Looped      uint64 `json:"own_received"`
	Dropped     uint64 `json:"dropped"`
	Sessions    uint64 `json:"sessions"`
	LoopFrames  uint64 `json:"loopback_frames"`
	LoopDropped uint64 `json:"loopback_dropped"`
}

type LinkOAMWatch struct {
	Kind   string `json:"kind"`
	Window int    `json:"window"`
	Unit   string `json:"unit"`
	Low    int    `json:"low"`
	High   int    `json:"high,omitempty"`
	Events int    `json:"events"`
}

type LinkOAMEvent struct {
	Time   string `json:"time"`
	Remote bool   `json:"remote,omitempty"`
	Text   string `json:"text"`
}

func lkEnd(mac mac6, i *lkInfo) LinkOAMEnd {
	mode := "passive"
	if i.Config&lkCfgActive != 0 {
		mode = "active"
	}
	return LinkOAMEnd{MAC: mac6Text(mac), OUI: fmt.Sprintf("%02x%02x%02x", i.OUI[0], i.OUI[1], i.OUI[2]), Mode: mode, Loopback: i.Config&lkCfgLoopback != 0,
		Events: i.Config&lkCfgEvents != 0, Unidir: i.Config&lkCfgUnidir != 0, Vars: i.Config&lkCfgVars != 0, MaxPDU: int(i.MaxPDU), Revision: int(i.Revision)}
}

func (r *linkOAMRuntime) status() LinkOAMStatus {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.tcMu.Lock()
	be, note := r.be, r.noTC
	r.tcMu.Unlock()
	st := LinkOAMStatus{Note: note, Ports: []LinkOAMPortStatus{}}
	if r.eng == nil {
		return st
	}
	now := r.now()
	for name, p := range r.eng.ports {
		x := LinkOAMPortStatus{Interface: name, State: string(p.state), Up: p.state == lkOperative, Loopback: []string{"none", "local", "remote"}[p.loop], LoopNote: p.loopNote,
			Local: lkEnd(mac6Of(p.iface.MAC), p.info()), MinRate: orInt(p.conf.MinRate, 1), MaxRate: orInt(p.conf.MaxRate, 10), Timeout: orInt(p.conf.Timeout, 5), Events: []LinkOAMEvent{}}
		x.Mode = x.Local.Mode
		switch {
		case r.bad[name] != "":
			x.Note = "Not running: " + r.bad[name]
		case p.iface.Index == 0:
			x.Note = "Not running: there is no such Ethernet port"
		}
		if p.peer != nil {
			e := lkEnd(p.mac, p.peer)
			x.Remote, x.Heard = &e, int(now.Sub(p.heard)/time.Millisecond)
			for _, f := range lkFaults {
				if p.flags&f.flag != 0 {
					x.Failures = append(x.Failures, f.name)
				}
			}
		}
		x.Counters = LinkOAMCounters{p.tx[lkCodeInfo], p.rx[lkCodeInfo], p.tx[lkCodeEvent], p.rx[lkCodeEvent], p.tx[lkCodeLoopback], p.rx[lkCodeLoopback],
			p.rx[lkCodeVarReq] + p.rx[lkCodeVarResp] + p.rx[5], p.malformed, p.looped, p.dropped, p.sessions, 0, 0}
		if be != nil && p.loop != lkOpen {
			if v := be.Get(0, ne32(uint32(p.iface.Index))); len(v) == lkValueLen {
				x.Counters.LoopFrames, x.Counters.LoopDropped = binary.NativeEndian.Uint64(v[16:]), binary.NativeEndian.Uint64(v[24:])
			}
		}
		if !p.conf.NoMonitor {
			for i, m := range lkMonitors {
				w := p.conf.monitor(i)
				x.Monitors = append(x.Monitors, LinkOAMWatch{m.name, orInt(w.Window, m.defWin), m.unit, orInt(w.Low, m.defLow), w.High, int(p.mon[i].events)})
			}
		}
		for _, l := range p.log {
			x.Events = append(x.Events, LinkOAMEvent{l.at.UTC().Format(time.RFC3339), l.remote, l.what})
		}
		st.Ports = append(st.Ports, x)
	}
	slices.SortFunc(st.Ports, func(a, b LinkOAMPortStatus) int { return compareIfnames(a.Interface, b.Interface) })
	return st
}

func (r *linkOAMRuntime) clear(port string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.eng == nil || port != "" && r.eng.ports[port] == nil {
		return errors.New("ethernet oam does not run there")
	}
	for name, p := range r.eng.ports {
		if port == "" || port == name {
			p.tx, p.rx, p.malformed, p.looped, p.dropped, p.sessions, p.log = [6]uint64{}, [6]uint64{}, 0, 0, 0, 0, nil
			for i := range p.mon {
				p.mon[i].events = 0
			}
		}
	}
	return nil
}

func (r *linkOAMRuntime) loopback(q linkOAMLoopReq) (err error) {
	r.mu.Lock()
	switch {
	case r.eng == nil:
		err = errors.New("ethernet oam does not run")
	case q.Action == "start":
		err = r.eng.startLoop(q.Interface, r.now())
	case q.Action == "stop":
		err = r.eng.stopLoop(q.Interface, r.now())
	default:
		err = errors.New("action must be start, stop or test")
	}
	r.mu.Unlock()
	r.flush()
	return err
}

func registerLinkOAMAPI(mux *apiMux) {
	reply := func(w http.ResponseWriter, v any) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(v)
	}
	mux.HandleFunc("GET /api/link-oam", func(w http.ResponseWriter, _ *http.Request) { reply(w, linkOAMRT.status()) })
	mux.Handle("POST /api/link-oam/clear", localOnly(func(w http.ResponseWriter, req *http.Request) {
		if err := linkOAMRT.clear(req.URL.Query().Get("interface")); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		reply(w, "ok")
	}))
	mux.Handle("POST /api/link-oam/loopback", localOnly(func(w http.ResponseWriter, req *http.Request) {
		var q linkOAMLoopReq
		err := decodeDiagBody(req, &q)
		var res LinkOAMTest
		switch {
		case err != nil:
		case q.Action == "test":
			res, err = linkOAMRT.test(q, req.Context().Done(), time.Sleep)
		default:
			err = linkOAMRT.loopback(q)
		}
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		reply(w, res)
	}))
}
