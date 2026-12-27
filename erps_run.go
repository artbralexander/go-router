package main

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

// The runtime of Ethernet ring protection (erps.go).
//
// Who owns the forwarding state of a ring port: this file, and nobody else. Spanning tree
// leaves the ports of a configured ring alone (rstp_agent.go), and the state the bridge
// itself has for them is kept at forwarding, so that only the classifiers decide. Layer 2
// gives a ring port no VLAN until the classifiers are on it (erpsFence, planL2), and a
// port that leaves a ring goes through the bridge's spanning tree again from the start.
//
// Two locks: cfgMu for everything that may wait for the kernel's network lock (programs,
// VLANs, port states), mu for the state machines, which only write to a map and to a
// socket. A ring must not wait because another interface is coming up: whether a port has a
// link is asked through late.go.

// erpsFence says which ring ports have their classifiers, and with which native VLAN.
type erpsFenceT struct {
	mu    sync.Mutex
	ports map[string][2]int // interface index, native VLAN
}

var erpsFence = &erpsFenceT{}

// get lists the ports that are still the devices that were set up, with their native VLAN.
func (f *erpsFenceT) get(index func(string) int) map[string]int {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := map[string]int{}
	for p, v := range f.ports {
		if index(p) == v[0] {
			out[p] = v[1]
		}
	}
	return out
}

func (f *erpsFenceT) set(ports map[string][2]int) (changed bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	changed = !maps.Equal(f.ports, ports)
	f.ports = maps.Clone(ports)
	return changed
}

func nativeOf(vlans map[int]vlanFlags) int {
	for v, f := range vlans {
		if f.PVID {
			return v
		}
	}
	return 0
}

// erpsKernel is what the runtime does outside the classifiers.
type erpsKernel interface {
	Carrier(port string) bool
	MAC(port string) (mac6, bool)
	NodeID() (mac6, bool)
	// Layer2 brings the ports to what planL2 wants, which asks the fence.
	Layer2(c *Config, ports map[string]bool) error
	// Forwarding makes the bridge's own state of the port and of its VLANs forwarding.
	Forwarding(port string) error
	// Leave takes the port out of the bridge if a spanning tree runs there.
	Leave(port string) error
	Flush(port string, vlans []int) error
}

type erpsRun struct {
	erpsInstPlan
	*erpsInst
	num    int // its states are erpsStateOf(num, port)
	slots  [2]int
	stop   bool   // removed
	on     bool   // the engine has started
	bad    string // why states cannot be written
	logged time.Time
}

func erpsStateOf(num, port int) int { return 1 + 2*num + port } // 0 always passes

type erpsRuntime struct {
	dev    *oamDevice
	openTC func() (tcBackend, error)
	kern   erpsKernel
	fence  *erpsFenceT
	track  func(id int) bool
	now    func() time.Time

	cfgMu  sync.Mutex
	cfg    *Config
	be     tcBackend
	noTC   string
	in, eg tcPorts
	ports  tcTable
	vlans  tcTable
	bad    map[string]string // ports, why they are closed
	oam    bool              // the device is ours to release

	mu      sync.Mutex
	plan    []erpsRingPlan
	eng     *erpsEngine
	runs    map[string]*erpsRun
	index   map[string]int // of the ports that are ready
	macs    map[string]mac6
	out     []erpsOut
	telling bool

	links late[string, bool] // carrier

	sendMu sync.Mutex
	flushC chan struct{}
	flushQ map[string]map[int]bool // port -> VLANs, with mu
	kick   chan struct{}
	stop   chan struct{}
	wg     sync.WaitGroup
}

type erpsOut struct {
	port  int
	frame []byte
}

func newERPSRuntime(dev *oamDevice, open func() (tcBackend, error), kern erpsKernel, fence *erpsFenceT) *erpsRuntime {
	r := &erpsRuntime{dev: dev, openTC: open, kern: kern, fence: fence, now: time.Now, track: func(int) bool { return true }}
	r.reset()
	return r
}

var erpsRT = newERPSRuntime(oamDev, openTCBackend, sysERPS{}, erpsFence)

func (r *erpsRuntime) reset() {
	r.cfg, r.be, r.noTC, r.plan, r.out = nil, nil, "", nil, nil
	r.in, r.eg = tcPorts{prog: 0}, tcPorts{prog: 1}
	r.ports, r.vlans = tcTable{m: emPort}, tcTable{m: emVLAN}
	r.bad, r.runs, r.index, r.macs = map[string]string{}, map[string]*erpsRun{}, map[string]int{}, map[string]mac6{}
	r.eng = &erpsEngine{h: erpsHostOf{r}}
	r.flushQ, r.flushC, r.kick = map[string]map[int]bool{}, make(chan struct{}, 1), make(chan struct{}, 1)
}

// ---------------------------------------------------------------- what the engine does

type erpsHostOf struct{ r *erpsRuntime }

func (h erpsHostOf) run(i *erpsInst) *erpsRun { return h.r.runs[i.key] }

func (h erpsHostOf) Send(i *erpsInst, port int, m *rapsMsg) {
	r, x := h.r, h.run(i)
	name := x.Ports[port]
	idx := r.index[name]
	if idx == 0 {
		return
	}
	r.out = append(r.out, erpsOut{idx, oamFrame(rapsGroup(1), r.macs[name], x.APS, 7, m.pdu(x.Level).encode())})
}

func (h erpsHostOf) Block(i *erpsInst, port int, traffic, raps bool) {
	r, x := h.r, h.run(i)
	k := ne32(uint32(erpsStateOf(x.num, port)))
	err := r.be.Put(emState, k, erpsStateValue(!traffic, !raps))
	if err != nil { // without an entry nothing passes
		err = errors.Join(err, r.be.Del(emState, k))
		slog.Error("ring protection: cannot write the state of a port, trying to close it", "proto", "erps", "ring", x.Ring, "instance", x.ID, "if", x.Ports[port], "err", err)
	}
	x.bad = ""
	if err != nil {
		x.bad = err.Error()
	}
}

// Flush forgets the addresses behind the ring ports, and tells the rings this one hangs on.
func (h erpsHostOf) Flush(i *erpsInst) {
	r, x := h.r, h.run(i)
	r.flush(x)
	if !x.Open || r.telling {
		return
	}
	tell := false
	for _, p := range r.plan {
		if p.Name == x.Ring {
			tell = p.TCN
		}
	}
	r.telling = true
	for _, o := range r.runs {
		if o.on && o.Ring != x.Ring {
			if o.Open {
				r.flush(o)
			} else {
				r.eng.topology(o.erpsInst, r.now(), tell)
			}
		}
	}
	r.telling = false
}

func (r *erpsRuntime) flush(x *erpsRun) {
	for _, p := range x.Ports {
		if p == "" {
			continue
		}
		if r.flushQ[p] == nil {
			r.flushQ[p] = map[int]bool{}
		}
		for _, v := range x.VLANs {
			r.flushQ[p][v] = true
		}
	}
	select {
	case r.flushC <- struct{}{}:
	default:
	}
}

func (h erpsHostOf) Changed(i *erpsInst, why string) {
	x := h.run(i)
	level := slog.LevelInfo
	switch i.state {
	case erpsProtect, erpsForced:
		level = slog.LevelWarn
	}
	logAt(level, "ring protection: state "+string(i.state), "proto", "erps", "ring", x.Ring, "instance", x.ID, "why", why)
	if i.state == erpsProtect || i.state == erpsIdle && !x.logged.IsZero() {
		sev := sevInfo
		if i.state == erpsProtect {
			sev = sevWarning
		}
		callHome.note(chPoint{Group: "interface", Object: "ring " + x.Key, Severity: sev, Text: "ring protection: " + string(i.state) + ", " + why})
	}
	x.logged = i.now
}

func logAt(level slog.Level, msg string, a ...any) { slog.Log(context.Background(), level, msg, a...) }

// doFlush runs beside the state machines: the kernel's network lock can take a while.
func (r *erpsRuntime) doFlush() {
	r.mu.Lock()
	q := r.flushQ
	r.flushQ = map[string]map[int]bool{}
	r.mu.Unlock()
	for _, p := range slices.Sorted(maps.Keys(q)) {
		if err := r.kern.Flush(p, slices.Sorted(maps.Keys(q[p]))); err != nil {
			slog.Debug("ring protection: flush", "proto", "erps", "if", p, "err", err)
		}
	}
}

// send gives the frames of the state machines to the ports, in order.
func (r *erpsRuntime) send() {
	r.sendMu.Lock()
	defer r.sendMu.Unlock()
	r.mu.Lock()
	out := r.out
	r.out = nil
	r.mu.Unlock()
	for _, o := range out {
		if err := r.dev.send(o.port, oamMarkDown, o.frame); err != nil {
			slog.Debug("ring protection: cannot send", "proto", "erps", "ifindex", o.port, "err", err)
		}
	}
}

func (r *erpsRuntime) receive(x *erpsRun, port, dir int, f []byte) {
	group := rapsGroup(1)
	if dir != oamDirIn || len(f) < 18 || [6]byte(f[:6]) != group {
		return
	}
	p, err := parseOAM(f[14:])
	if err == nil && p.Level != x.Level { // of another layer
		return
	}
	var m *rapsMsg
	if err == nil {
		m, err = parseRAPS(p)
	}
	r.mu.Lock()
	switch {
	case x.stop || !x.on:
	case err != nil:
		x.badN++
	default:
		r.eng.receive(x.erpsInst, port, m, r.now())
	}
	r.mu.Unlock()
	r.send()
}

// ---------------------------------------------------------------- configuration

func (p *erpsInstPlan) sameRing(o *erpsInstPlan) bool {
	return p.APS == o.APS && p.Level == o.Level && p.Owner == o.Owner && p.Nbr == o.Nbr && p.RPL == o.RPL && p.Open == o.Open && p.Ports == o.Ports
}

func (r *erpsRuntime) configure(c *Config) error {
	r.cfgMu.Lock()
	defer r.cfgMu.Unlock()
	first := r.be == nil
	if first {
		be, err := r.openTC()
		if err == nil {
			if err = be.Load(erpsMaps, erpsProgs); err != nil {
				be.Close()
			}
		}
		if err == nil {
			err = be.Put(emState, ne32(0), erpsStateValue(true, true))
		}
		if err != nil {
			r.noTC = err.Error()
			r.cfg = c
			r.mu.Lock()
			r.plan = planERPS(c)
			r.mu.Unlock()
			return err
		}
		r.be, r.noTC = be, ""
	}
	if !r.oam {
		if err := r.dev.acquire(); err != nil {
			return err
		}
		r.oam = true
	}
	r.cfg = c
	plan := planERPS(c)
	ringPorts := c.ERPS.ports()
	r.links.forget(func(p string) bool { return ringPorts[p] }, func(bool) {})
	r.mu.Lock()
	r.plan = plan
	want := map[string]erpsInstPlan{}
	for _, ring := range plan {
		for _, i := range ring.Insts {
			if i.Why == "" {
				want[i.Key] = i
			}
		}
	}
	for k, x := range r.runs {
		if n, ok := want[k]; ok && x.sameRing(&n) {
			if !slices.Equal(x.VLANs, n.VLANs) {
				r.flush(x)
			}
			x.erpsInstPlan = n
			r.timers(x)
			if !x.revert || !x.owner {
				x.stopTimers()
			} else if x.on && x.state == erpsPending && x.wtr.IsZero() && x.wtb.IsZero() && !x.anyFailed() {
				x.wtr = r.now().Add(x.wtrT)
			}
			continue
		}
		r.remove(x)
	}
	var added []*erpsRun
	used := map[int]bool{}
	for _, x := range r.runs {
		used[x.num] = true
	}
	for _, k := range slices.Sorted(maps.Keys(want)) {
		if r.runs[k] != nil {
			continue
		}
		x := &erpsRun{erpsInstPlan: want[k], slots: [2]int{-1, -1}}
		for used[x.num] {
			x.num++
		}
		used[x.num] = true
		x.erpsInst = &erpsInst{key: k, owner: x.Owner, nbr: x.Nbr, rpl: x.RPL, open: x.Open}
		r.timers(x)
		for p := range 2 {
			x.sides[p].exists = x.Ports[p] != ""
		}
		r.runs[k] = x
		added = append(added, x)
	}
	r.mu.Unlock()
	for _, x := range added {
		for p, port := range x.Ports {
			if port == "" {
				continue
			}
			n, err := r.dev.slot(port, x.APS, func(dir int, f []byte, _ time.Time) { r.receive(x, p, dir, f) })
			if err != nil {
				return err
			}
			x.slots[p] = n
		}
	}
	err := r.maintain(true, first)
	r.poll()
	return err
}

func (r *erpsRuntime) timers(x *erpsRun) {
	x.guardT, x.hold, x.wtrT, x.revert = x.Guard, x.Hold, x.WTR, x.Revertive
}

// remove ends an instance. Its VLANs pass no more: the states go first.
func (r *erpsRuntime) remove(x *erpsRun) {
	for p := range 2 {
		_ = r.be.Del(emState, ne32(uint32(erpsStateOf(x.num, p))))
		if x.Ports[p] != "" && x.slots[p] >= 0 {
			r.dev.drop(x.slots[p])
		}
	}
	x.stop = true
	delete(r.runs, x.Key)
}

// maintain brings the maps, the classifiers, the fence and the bridge in line with the
// plan, and starts the state machines whose ports were looked after. cfgMu is held.
func (r *erpsRuntime) maintain(check, first bool) error {
	var errs []error
	oam := r.dev.index()
	ports, vlans := map[string][]byte{}, map[string][]byte{}
	attach, natives, wantBad := map[string]bool{}, map[string][2]int{}, map[string]string{}
	index := map[string]int{}
	vkey := func(idx, v int) string { return string(ne32(uint32(idx), uint32(v))) }
	devs := map[string]int{}
	for _, ring := range r.plan { // only configure writes it, with cfgMu
		for _, p := range ring.Ports {
			if p != "" {
				devs[p] = r.be.Index(p)
			}
		}
	}
	r.mu.Lock()
	for _, ring := range r.plan {
		for _, p := range ring.Ports {
			if p == "" || ring.Why != "" {
				continue
			}
			idx := devs[p]
			if idx == 0 {
				wantBad[p] = "there is no such interface"
				continue
			}
			lp := r.cfg.L2.port(p)
			have, _ := desiredVLANs(lp)
			native := nativeOf(have)
			ports[string(ne32(uint32(idx)))] = erpsPortValue(native)
			attach[p], natives[p], index[p] = true, [2]int{idx, native}, idx
			for _, v := range ring.Excluded {
				vlans[vkey(idx, v)] = erpsVLANValue(0, 0, 0)
			}
		}
	}
	for _, x := range r.runs {
		for p, port := range x.Ports {
			if index[port] == 0 {
				continue
			}
			for _, v := range x.VLANs {
				slot := uint16(0)
				if v == x.APS {
					slot = oamSlot(x.slots[p], oamDirIn)
				}
				vlans[vkey(index[port], v)] = erpsVLANValue(erpsStateOf(x.num, p), oam, slot)
			}
		}
	}
	r.mu.Unlock()
	if oam == 0 {
		errs = append(errs, errors.New("the device "+oamDevName+" is missing"))
	}
	mapErr := errors.Join(r.vlans.sync(r.be, vlans), r.ports.sync(r.be, ports))

	// ports that leave: closed as long as they are in the bridge, then out of it
	var left []string
	for _, tc := range []*tcPorts{&r.in, &r.eg} {
		for p := range tc.index {
			if !attach[p] && !slices.Contains(left, p) {
				left = append(left, p)
			}
		}
	}
	ringPorts := r.cfg.ERPS.ports()
	for _, p := range left {
		if !ringPorts[p] {
			if err := r.kern.Leave(p); err != nil {
				errs = append(errs, err)
			}
		}
	}
	redo := map[string]bool{}
	for _, p := range left {
		redo[p] = true
	}
	if first { // of an earlier run
		r.be.Sweep(0, attach)
		r.be.Sweep(1, attach)
	}
	in, out := r.in.sync(r.be, attach, check), r.eg.sync(r.be, attach, check)
	for p := range attach {
		err := errors.Join(mapErr, in[p], out[p])
		if err != nil {
			wantBad[p] = err.Error()
			errs = append(errs, fmt.Errorf("%s: %w", p, err))
			delete(natives, p)
			delete(index, p)
		}
	}
	old := r.fence.get(r.be.Index)
	if r.fence.set(natives) || check && len(r.bad) > 0 {
		for p, n := range natives {
			if o, ok := old[p]; !ok || o != n[1] || r.bad[p] != "" {
				redo[p] = true
			}
		}
		for p := range old {
			if _, ok := natives[p]; !ok {
				redo[p] = true
			}
		}
	}
	if len(redo) > 0 {
		if err := r.kern.Layer2(r.cfg, redo); err != nil {
			errs = append(errs, err)
			for p := range redo {
				if attach[p] && wantBad[p] == "" {
					wantBad[p] = err.Error()
				}
				delete(index, p)
			}
		}
	}
	for p := range natives {
		if r.kern.Carrier(p) {
			if err := r.kern.Forwarding(p); err != nil {
				errs = append(errs, fmt.Errorf("%s: %w", p, err))
			}
		}
	}
	r.bad = wantBad

	macs := map[string]mac6{}
	for p := range index {
		if m, ok := r.kern.MAC(p); ok {
			macs[p] = m
		}
	}
	node, ok := r.kern.NodeID()
	r.mu.Lock()
	defer r.mu.Unlock()
	r.index, r.macs = index, macs
	for _, k := range slices.Sorted(maps.Keys(r.runs)) {
		if x := r.runs[k]; !x.on {
			if !ok {
				errs = append(errs, errors.New("the switch has no address yet"))
				break
			}
			x.node, x.on = node, true
			for p, port := range x.Ports { // a port that does not work is no news later
				if port != "" && !r.works(port, x.Tracks[p]) {
					x.sides[p].down, x.sides[p].failed = true, true
				}
			}
			r.eng.start(x.erpsInst, r.now())
		}
	}
	return errors.Join(errs...)
}

// works says whether a ring port is in place, has a link, and whatever watches it is up. A link
// the kernel has never told about is down; one it does not tell about now is as it was.
func (r *erpsRuntime) works(port string, track int) bool {
	up, _ := r.links.ask(port, func() bool { return r.kern.Carrier(port) })
	return r.index[port] != 0 && up && (track == 0 || r.track(track))
}

// poll looks at the links and runs the timers. It is called every erpsPoll.
func (r *erpsRuntime) poll() {
	r.mu.Lock()
	now, up := r.now(), map[string]bool{}
	kick := false
	for _, x := range r.runs {
		if !x.on {
			continue
		}
		for p, port := range x.Ports {
			if port == "" {
				continue
			}
			key := port + "\x00" + strconv.Itoa(x.Tracks[p])
			ok, seen := up[key]
			if !seen {
				ok = r.works(port, x.Tracks[p])
				up[key] = ok
			}
			if ok == x.sides[p].down {
				kick = kick || ok // the bridge has made its own mind up about the port
				r.eng.link(x.erpsInst, p, !ok, now)
			}
		}
		r.eng.tick(x.erpsInst, now)
	}
	r.mu.Unlock()
	r.send()
	if kick {
		select {
		case r.kick <- struct{}{}:
		default:
		}
	}
}

// erpsPoll is short because the kernel tells about a lost link only after up to a second,
// while the state it can be asked for is always right.
const erpsPoll = 10 * time.Millisecond

func (r *erpsRuntime) start() {
	r.stop = make(chan struct{})
	stop := r.stop
	loop := func(every time.Duration, more chan struct{}, f func()) {
		r.wg.Add(1)
		go func() {
			defer r.wg.Done()
			t := time.NewTicker(every)
			defer t.Stop()
			for {
				select {
				case <-stop:
					return
				case <-more:
				case <-t.C:
				}
				f()
			}
		}()
	}
	loop(erpsPoll, nil, r.poll)
	loop(time.Second, r.flushC, r.doFlush)
	n, last := 0, ""
	loop(time.Second, r.kick, func() {
		r.cfgMu.Lock()
		defer r.cfgMu.Unlock()
		if r.be == nil {
			return
		}
		n++
		msg := ""
		if err := r.maintain(n%5 == 0, false); err != nil {
			msg = err.Error()
		}
		if msg != "" && msg != last {
			slog.Warn("ring protection not fully in effect; the ports concerned carry no traffic", "proto", "erps", "err", msg)
		}
		last = msg
	})
}

// shutdown leaves the ports as they are when the router only restarts. Otherwise the
// ports are ordinary ones again: closed until they are out of the bridge if a spanning
// tree runs there, which then takes them in like new ones.
func (r *erpsRuntime) shutdown(restart bool) {
	if r.stop != nil {
		close(r.stop)
		r.wg.Wait()
		r.stop = nil
	}
	r.cfgMu.Lock()
	defer r.cfgMu.Unlock()
	r.mu.Lock()
	for _, x := range r.runs {
		x.stop = true
		for p := range 2 {
			if x.slots[p] >= 0 {
				r.dev.drop(x.slots[p])
			}
		}
	}
	r.mu.Unlock()
	if r.be != nil {
		if !restart {
			ports := map[string]bool{}
			for p := range r.in.index {
				ports[p] = true
				if err := r.kern.Leave(p); err != nil {
					slog.Warn("ring protection: cleaning up", "proto", "erps", "if", p, "err", err)
				}
			}
			r.fence.set(nil)
			if err := r.kern.Layer2(r.cfg, ports); err != nil { // no VLANs: layer 2 comes after this
				slog.Warn("ring protection: cleaning up", "proto", "erps", "err", err)
			}
			r.in.sync(r.be, nil, false)
			r.eg.sync(r.be, nil, false)
		}
		r.be.Close()
	}
	if r.oam {
		r.dev.release()
		r.oam = false
	}
	r.reset()
}

func (r *Router) erpsUnit() *unit {
	configure := func(c *Config) {
		if err := erpsRT.configure(c); err != nil {
			slog.Warn("ring protection not fully in effect; the ports concerned carry no traffic", "proto", "erps", "err", err)
		}
	}
	u := &unit{name: "ethernet-ring", class: classUpdate, deps: []string{"layer2"}, resync: true,
		spec: func(c *Config) any {
			if c.ERPS == nil || len(c.ERPS.Rings) == 0 {
				return nil
			}
			ports := []L2Port{}
			for _, p := range slices.Sorted(maps.Keys(c.ERPS.ports())) {
				if lp := c.L2.port(p); lp != nil {
					ports = append(ports, *lp)
				}
			}
			return struct {
				C *ERPSConfig
				P []L2Port
			}{c.ERPS, ports}
		},
		start: func(c *Config) error {
			erpsRT.track = func(id int) bool { return r.trackerIfRunning().Up(id) }
			configure(c)
			erpsRT.start()
			r.onStop("ethernet-ring", func() { erpsRT.shutdown(r.target == nil || restarting.Load()) })
			return nil
		}}
	u.update = func(_, c *Config) error { configure(c); return nil }
	return u
}

// erpsVPPModes hands the ports to the kernel: VPP has no ring protection.
func erpsVPPModes(c *Config, set func(name, why string)) {
	if c.ERPS != nil {
		for _, p := range slices.Sorted(maps.Keys(c.ERPS.ports())) {
			set(p, "ring protection (ethernet ring g8032)")
		}
	}
}

// erpsVLANBlocked says whether ring protection keeps a VLAN from passing a port.
func erpsVLANBlocked(port string, vlan int) bool { return erpsRT.blocked(port, vlan) }

func (r *erpsRuntime) blocked(port string, vlan int) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, ring := range r.plan {
		if !slices.Contains(ring.Ports[:], port) {
			continue
		}
		if ring.Why != "" {
			return true
		}
		if slices.Contains(ring.Excluded, vlan) {
			return false
		}
		for _, x := range r.runs {
			if x.Ring == ring.Name && slices.Contains(x.VLANs, vlan) {
				return !x.on || x.sides[slices.Index(ring.Ports[:], port)].blocked
			}
		}
		return true
	}
	return false
}

// ---------------------------------------------------------------- the kernel

type sysERPS struct{}

func (sysERPS) Carrier(port string) bool { return snapSysfs(port, "carrier") == "1" }

func (sysERPS) MAC(port string) (mac6, bool) {
	m, err := parseMAC6(snapSysfs(port, "address"))
	return m, err == nil
}

func (k sysERPS) NodeID() (mac6, bool) {
	m, ok := k.MAC(switchBridge)
	return m, ok && m != mac6{}
}

func (sysERPS) Layer2(c *Config, ports map[string]bool) error {
	dot1xL2.Lock()
	defer dot1xL2.Unlock()
	st, err := readL2State(execRunner)
	if err != nil {
		return err
	}
	cmds, err := planL2Held(c, st, sysfsIfindex)
	if err != nil {
		return err
	}
	return execL2(slices.DeleteFunc(cmds, func(c l2Cmd) bool { return !ports[c.Dev] || sysfsIfindex(c.Dev) == 0 }), execRunner, slog.Debug)
}

func (sysERPS) Leave(port string) error {
	if ifaceMaster(port) != switchBridge || snapSysfs(switchBridge, "bridge/stp_state") == "0" {
		return nil
	}
	if out, err := execRunner("ip", "link", "set", port, "nomaster"); err != nil {
		return fmt.Errorf("%s: %w: %s", port, err, strings.TrimSpace(string(out)))
	}
	return nil
}

func registerERPSAPI(mux *apiMux) {
	reply := func(w http.ResponseWriter, v any) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(v)
	}
	mux.HandleFunc("GET /api/ethernet-ring", func(w http.ResponseWriter, _ *http.Request) { reply(w, erpsRT.status()) })
	mux.Handle("POST /api/ethernet-ring/command", localOnly(func(w http.ResponseWriter, req *http.Request) {
		var q erpsReq
		err := decodeDiagBody(req, &q)
		if err == nil {
			err = erpsRT.command(q)
		}
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		reply(w, "ok")
	}))
}

// erpsReq is a command of the operator.
type erpsReq struct {
	Ring     string `json:"ring"`
	Instance int    `json:"instance,omitempty"` // 0: all, for clear-statistics
	Action   string `json:"action"`             // force-switch, manual-switch, clear or clear-statistics
	Port     string `json:"port,omitempty"`     // port0 or port1
}

func (r *erpsRuntime) command(q erpsReq) (err error) {
	r.mu.Lock()
	n := 0
	for _, x := range r.runs {
		if q.Ring != "" && x.Ring != q.Ring || q.Instance != 0 && x.ID != q.Instance || !x.on {
			continue
		}
		n++
		port := slices.Index([]string{"port0", "port1"}, q.Port)
		switch q.Action {
		case "clear-statistics":
			x.switches, x.flushes, x.txN, x.guarded, x.badN = 0, 0, 0, 0, 0
			x.sides[0].rx, x.sides[1].rx = 0, 0
		case "clear", "force-switch", "manual-switch":
			if q.Ring == "" || q.Instance == 0 {
				err = errors.New("name a ring and an instance")
				break
			}
			switch q.Action {
			case "clear":
				err = r.eng.clear(x.erpsInst, r.now())
			case "force-switch":
				err = r.eng.command(x.erpsInst, rapsFS, port, r.now())
			default:
				err = r.eng.command(x.erpsInst, rapsMS, port, r.now())
			}
		default:
			err = errors.New("action must be force-switch, manual-switch, clear or clear-statistics")
		}
		if err != nil {
			break
		}
	}
	r.mu.Unlock()
	r.send()
	if err == nil && n == 0 {
		err = errors.New("no such ring instance runs here")
	}
	return err
}

// ---------------------------------------------------------------- status

// ERPSStatus is /api/ethernet-ring.
type ERPSStatus struct {
	Note  string           `json:"note,omitempty"`
	Rings []ERPSRingStatus `json:"rings"`
}

type ERPSRingStatus struct {
	Name        string               `json:"name"`
	Note        string               `json:"note,omitempty"` // why it does not run
	Open        bool                 `json:"open"`
	TCN         bool                 `json:"tcn_propagation"`
	Excluded    string               `json:"exclusion_vlans,omitempty"`
	Unprotected string               `json:"blocked_vlans,omitempty"` // in no instance and not excluded: they do not pass
	Instances   []ERPSInstanceStatus `json:"instances"`
}

type ERPSInstanceStatus struct {
	ID          int              `json:"id"`
	Description string           `json:"description,omitempty"`
	Note        string           `json:"note,omitempty"`
	Role        string           `json:"role"` // owner, neighbor or interior
	State       string           `json:"state"`
	Since       string           `json:"since,omitempty"`
	NodeID      string           `json:"node_id,omitempty"`
	Command     string           `json:"command,omitempty"` // force-switch or manual-switch, of this node
	VLANs       string           `json:"vlans"`
	APSVLAN     int              `json:"aps_vlan"`
	APSLevel    int              `json:"aps_level"`
	Profile     string           `json:"profile,omitempty"`
	Guard       int              `json:"guard_ms"`
	HoldOff     int              `json:"hold_off_ms"`
	WTR         int              `json:"wtr_minutes"`
	Revertive   bool             `json:"revertive"`
	WTRLeft     int              `json:"wtr_left_ms,omitempty"`
	WTBLeft     int              `json:"wtb_left_ms,omitempty"`
	OtherOwner  string           `json:"other_owner,omitempty"` // a second node that owns the ring protection link
	Ports       []ERPSPortStatus `json:"ports"`
	Changes     uint64           `json:"state_changes"`
	Flushes     uint64           `json:"flushes"`
	Sent        uint64           `json:"raps_sent"`
	Guarded     uint64           `json:"raps_ignored_guard"`
	Malformed   uint64           `json:"raps_malformed"`
}

type ERPSPortStatus struct {
	Port      string `json:"port"` // port0 or port1
	Interface string `json:"interface"`
	Note      string `json:"note,omitempty"`
	RPL       bool   `json:"rpl"`
	Failed    bool   `json:"failed"`
	Blocked   bool   `json:"blocked"`
	Track     int    `json:"track,omitempty"`
	Node      string `json:"remote_node,omitempty"` // of the last R-APS message
	BPR       int    `json:"remote_bpr"`
	Received  uint64 `json:"raps_received"`
	Dropped   uint64 `json:"dropped"` // frames of any VLAN that did not pass, both directions
}

func (r *erpsRuntime) status() ERPSStatus {
	r.cfgMu.Lock()
	defer r.cfgMu.Unlock()
	r.mu.Lock()
	defer r.mu.Unlock()
	st := ERPSStatus{Note: r.noTC, Rings: []ERPSRingStatus{}}
	now := r.now()
	left := func(t time.Time) int {
		if t.IsZero() {
			return 0
		}
		return max(int(t.Sub(now)/time.Millisecond), 1)
	}
	for _, ring := range r.plan {
		s := ERPSRingStatus{Name: ring.Name, Note: ring.Why, Open: ring.Open, TCN: ring.TCN, Unprotected: ring.Bare, Instances: []ERPSInstanceStatus{}}
		conf := r.cfg.ERPS.ring(ring.Name)
		s.Excluded = conf.Exclusion
		for _, p := range ring.Insts {
			i := ERPSInstanceStatus{ID: p.ID, Note: p.Why, Role: "interior", State: "not running", VLANs: formatVLANListOrNone(p.VLANs), APSVLAN: p.APS, APSLevel: p.Level,
				Guard: int(p.Guard / time.Millisecond), HoldOff: int(p.Hold / time.Millisecond), WTR: int(p.WTR / time.Minute), Revertive: p.Revertive, Ports: []ERPSPortStatus{}}
			if p.Owner {
				i.Role = "owner"
			} else if p.Nbr {
				i.Role = "neighbor"
			}
			if q := conf.instance(p.ID); q != nil {
				i.Description, i.Profile = q.Description, q.Profile
			}
			x := r.runs[p.Key]
			if x != nil && x.on {
				i.State, i.Since, i.NodeID = string(x.state), x.since.UTC().Format(time.RFC3339), mac6Text(x.node)
				i.WTRLeft, i.WTBLeft = left(x.wtr), left(x.wtb)
				i.Command = map[uint8]string{rapsFS: "force-switch", rapsMS: "manual-switch"}[x.cmd.kind]
				if !x.otherT.IsZero() && now.Sub(x.otherT) < time.Minute {
					i.OtherOwner = mac6Text(x.other)
				}
				i.Changes, i.Flushes, i.Sent, i.Guarded, i.Malformed = x.switches, x.flushes, x.txN, x.guarded, x.badN
				if x.bad != "" {
					i.Note = x.bad
				}
			}
			for n, port := range p.Ports {
				if port == "" {
					continue
				}
				o := ERPSPortStatus{Port: "port" + strconv.Itoa(n), Interface: port, Note: r.bad[port], RPL: (p.Owner || p.Nbr) && p.RPL == n, Blocked: true, Track: p.Tracks[n]}
				if x != nil && x.on {
					d := x.sides[n]
					o.Failed, o.Blocked, o.Received, o.BPR = d.failed, d.blocked, d.rx, d.bpr
					if d.have {
						o.Node = mac6Text(d.node)
					}
				}
				if idx := r.index[port]; idx != 0 && r.be != nil {
					if v := r.be.Get(emPort, ne32(uint32(idx))); len(v) == erpsPortLen {
						o.Dropped = binary.NativeEndian.Uint64(v[8:])
					}
				}
				i.Ports = append(i.Ports, o)
			}
			s.Instances = append(s.Instances, i)
		}
		st.Rings = append(st.Rings, s)
	}
	return st
}
