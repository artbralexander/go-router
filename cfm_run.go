package main

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net"
	"net/http"
	"os"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"time"
)

// The runtime of connectivity fault management: the classifiers on the ports, the frames
// from and to them (oam_dev.go), the clock, and the reports of defects.

// oamPort is what the runtimes of Ethernet OAM know of an interface.
type oamPort struct {
	Index int
	MAC   mac6
}

// oamKernelView is the state of ports; the tests have their own.
type oamKernelView interface {
	Port(name string) (oamPort, bool)
	Status(name string, vlan int) (up, forwarding bool)
	// FDB is the port of a bridge behind which an address is
	FDB(bridge string, vlan int, mac mac6) (string, bool)
	Members(bridge string) []string
}

type cfmRuntime struct {
	dev    *oamDevice
	openTC func() (tcBackend, error)
	view   oamKernelView
	now    func() time.Time

	mu     sync.Mutex
	cfg    *Config
	plan   []cfmPoint
	eng    *cfmEngine
	ending bool // the classifiers get no orders any more
	slots  map[cfmSpot]int
	ports  map[string]oamPort // of the plan's ports
	alarms []cfmAlarm
	change bool
	wake   chan struct{}
	stop   chan struct{}
	done   chan struct{}

	// CCMs do not wait for the kernel (late.go): the orders of tcw write the classifiers and
	// make the device. Only they touch these, and shutdown after them.
	tcw    lateWriter[struct{}]
	have   bool // holds the device
	oamIdx int
	in     tcPorts
	out    tcPorts
	table  tcTable

	tcMu    sync.Mutex // what became of the orders
	be      tcBackend
	why     string            // why nothing runs
	bad     map[string]string // why a port has no classifier
	rewrite bool              // the counters start again
}

func newCFMRuntime(dev *oamDevice, openTC func() (tcBackend, error), view oamKernelView) *cfmRuntime {
	r := &cfmRuntime{dev: dev, openTC: openTC, view: view, now: time.Now, wake: make(chan struct{}, 1)}
	r.tcw.after = func(_ struct{}, _ bool, err error) {
		if err != nil {
			slog.Debug("ethernet cfm", "proto", "cfm", "err", err)
		}
	}
	r.reset()
	return r
}

func (r *cfmRuntime) reset() {
	r.cfg, r.plan, r.eng, r.ending = nil, nil, newCFMEngine(cfmHostOf{r}), false
	r.have, r.oamIdx, r.in, r.out, r.table = false, 0, tcPorts{prog: 0}, tcPorts{prog: 1}, tcTable{}
	r.slots, r.ports = map[cfmSpot]int{}, map[string]oamPort{}
	r.alarms, r.change = nil, false
}

var cfmRT = newCFMRuntime(oamDev, openTCBackend, newLateOAMView(sysOAMView{}))

// Hooks of other parts: SNMP (mon_unit.go) and the track objects (track.go).
var (
	snmpCFMHook  atomic.Pointer[func(a cfmAlarm)]
	trackCFMHook atomic.Pointer[func()]
)

// ---------------------------------------------------------------- the engine's host

type cfmHostOf struct{ r *cfmRuntime }

func (h cfmHostOf) Send(port string, up bool, f []byte) {
	p, ok := h.r.ports[port]
	if !ok {
		if p, ok = h.r.view.Port(port); !ok {
			return
		}
	}
	mark := oamMarkDown
	if up {
		mark = oamMarkUp
		if lit, fwd := h.r.view.Status(port, h.vlanOf(port, f)); !lit || !fwd {
			h.over(port, f)
			return
		}
	}
	if err := h.r.dev.send(p.Index, mark, f); err != nil {
		slog.Debug("cfm: cannot send", "proto", "cfm", "if", port, "err", err)
	}
}

// vlanOf is the VLAN of a frame that enters the switch at a port, 0 on others.
func (h cfmHostOf) vlanOf(port string, f []byte) int {
	vlans := cfmPortVLANs(h.r.cfg, port)
	if f[12] == 0x81 && f[13] == 0 && vlans != nil {
		return int(binary.BigEndian.Uint16(f[14:]) & 0xfff)
	}
	for v, x := range vlans {
		if x.PVID {
			return v
		}
	}
	return 0
}

// over sends a frame of an up MEP whose port is down or blocked. The kernel's bridge takes
// nothing from such a port, so the frame goes to the others, as the bridge would send it.
func (h cfmHostOf) over(port string, f []byte) {
	vlan, body := h.vlanOf(port, f), f
	if f[12] == 0x81 && f[13] == 0 && vlan != 0 {
		body = append(slices.Clone(f[:12]), f[16:]...)
	}
	to := map[string][]byte{}
	if vlan != 0 {
		for i := range h.r.cfg.L2.Ports {
			name := h.r.cfg.L2.Ports[i].Name
			if x, ok := cfmPortVLANs(h.r.cfg, name)[vlan]; ok && x.Untagged {
				to[name] = body
			} else if ok {
				to[name] = slices.Concat(body[:12], []byte{0x81, 0, 0xe0 | uint8(vlan>>8), uint8(vlan)}, body[12:])
			}
		}
		if f[0]&1 == 0 {
			if out, ok := h.r.view.FDB(switchBridge, vlan, mac6(f[:6])); ok {
				to = map[string][]byte{out: to[out]}
			}
		}
	} else if id := cfmBridgeDomain(h.r.cfg, port); id != 0 {
		for _, name := range h.r.view.Members(l2BridgeName(id)) {
			to[name] = f
		}
	}
	delete(to, port)
	for name, f := range to {
		p, ok := h.r.view.Port(name)
		if up, fwd := h.r.view.Status(name, vlan); f == nil || !ok || !up || !fwd {
			continue
		}
		if err := h.r.dev.send(p.Index, oamMarkOver, f); err != nil {
			slog.Debug("cfm: cannot send", "proto", "cfm", "if", name, "err", err)
		}
	}
}

func (h cfmHostOf) MAC(port string) (mac6, bool) {
	p, ok := h.r.ports[port]
	return p.MAC, ok
}

func (h cfmHostOf) Status(port string, vlan int) (bool, bool) { return h.r.view.Status(port, vlan) }

func (h cfmHostOf) Egress(p *cfmPoint, mac mac6) (string, int, bool) {
	switch {
	case p.VLAN != 0:
		port, ok := h.r.view.FDB(switchBridge, p.VLAN, mac)
		if !ok {
			return "", 0, false
		}
		vid := p.VLAN
		if f, on := cfmPortVLANs(h.r.cfg, port)[p.VLAN]; on && f.Untagged {
			vid = 0
		}
		return port, vid, true
	case p.bridgeID != 0:
		port, ok := h.r.view.FDB(l2BridgeName(p.bridgeID), 0, mac)
		return port, 0, ok
	}
	return "", 0, false
}

func (h cfmHostOf) Alarm(a cfmAlarm) { h.r.alarms = append(h.r.alarms, a) }
func (h cfmHostOf) Changed()         { h.r.change = true }

// ---------------------------------------------------------------- the kernel's view

type sysOAMView struct{}

func (sysOAMView) Port(name string) (oamPort, bool) {
	i, err := net.InterfaceByName(name)
	if err != nil || len(i.HardwareAddr) != 6 {
		return oamPort{}, false
	}
	return oamPort{i.Index, mac6Of(i.HardwareAddr)}, true
}

func (sysOAMView) Status(name string, vlan int) (up, fwd bool) {
	up = snapSysfs(name, "carrier") == "1"
	st := snapSysfs(name, "brport/state")
	return up, st == "" || st == strconv.Itoa(kForwarding) && (vlan == 0 || !stpVLANBlocked(name, vlan) && !erpsVLANBlocked(name, vlan))
}

func (sysOAMView) FDB(bridge string, vlan int, mac mac6) (string, bool) {
	a := []string{"bridge", "-j", "fdb", "get", mac6Text(mac), "br", bridge}
	if vlan != 0 {
		a = append(a, "vlan", strconv.Itoa(vlan))
	}
	out, err := execRunner(a...)
	if err != nil {
		return "", false
	}
	return parseFDBGet(out, bridge)
}

func (sysOAMView) Members(bridge string) (out []string) {
	es, _ := os.ReadDir("/sys/class/net/" + bridge + "/brif")
	for _, e := range es {
		out = append(out, e.Name())
	}
	return out
}

// lateOAMView has the last known answers while the kernel is slow.
type lateOAMView struct {
	v       oamKernelView
	ports   late[string, lateOAMPort]
	states  late[lateOAMKey, [2]bool]
	fdb     late[lateOAMKey, string]
	members late[string, []string]
}

type lateOAMPort struct {
	oamPort
	ok bool
}

type lateOAMKey struct {
	name string
	vlan int
	mac  mac6
}

func newLateOAMView(v oamKernelView) *lateOAMView {
	l := &lateOAMView{v: v}
	l.fdb.wait = 200 * time.Millisecond // it runs a program; without an answer a traceroute ends here
	return l
}

func (l *lateOAMView) Port(name string) (oamPort, bool) {
	p, _ := l.ports.ask(name, func() (p lateOAMPort) { p.oamPort, p.ok = l.v.Port(name); return p })
	return p.oamPort, p.ok
}

func (l *lateOAMView) Status(name string, vlan int) (up, fwd bool) {
	s, ok := l.states.ask(lateOAMKey{name: name, vlan: vlan}, func() (s [2]bool) { s[0], s[1] = l.v.Status(name, vlan); return s })
	return s[0] || !ok, s[1] || !ok
}

// FDB keeps no answers: the addresses come from outside.
func (l *lateOAMView) FDB(bridge string, vlan int, mac mac6) (string, bool) {
	l.fdb.mu.Lock()
	full := len(l.fdb.m) >= 64
	l.fdb.mu.Unlock()
	if full {
		l.fdb.forget(nil, func(string) {})
		return "", false
	}
	port, _ := l.fdb.take(lateOAMKey{bridge, vlan, mac}, func() string { p, _ := l.v.FDB(bridge, vlan, mac); return p })
	return port, port != ""
}

func (l *lateOAMView) Members(bridge string) []string {
	m, _ := l.members.ask(bridge, func() []string { return l.v.Members(bridge) })
	return m
}

// parseFDBGet reads the port from "bridge -j fdb get". The bridge's own addresses are
// behind no port.
func parseFDBGet(out []byte, bridge string) (string, bool) {
	var es []struct {
		Ifname string `json:"ifname"`
		State  string `json:"state"`
	}
	if json.Unmarshal(out, &es) != nil {
		return "", false
	}
	for _, e := range es {
		if e.Ifname != "" && e.Ifname != bridge && e.State != "permanent" {
			return e.Ifname, true
		}
	}
	return "", false
}

// ---------------------------------------------------------------- configuration

// flush does with no lock held what the engine asked for.
func (r *cfmRuntime) flush() {
	r.mu.Lock()
	alarms, change := r.alarms, r.change
	r.alarms, r.change = nil, false
	r.mu.Unlock()
	if change {
		if f := trackCFMHook.Load(); f != nil {
			(*f)()
		}
	}
	for _, a := range alarms {
		sev, text := sevNotice, fmt.Sprintf("Ethernet CFM: MEP %d of domain %s, service %s on %s: fault cleared", a.MPID, a.Domain, a.Service, a.Interface)
		if a.Defect != 0 {
			sev, text = sevError, fmt.Sprintf("Ethernet CFM: MEP %d of domain %s, service %s on %s: defect %s", a.MPID, a.Domain, a.Service, a.Interface, cfmDefectNames[a.Defect])
			if f := snmpCFMHook.Load(); f != nil {
				(*f)(a)
			}
		}
		callHome.note(chPoint{Group: "interface", Object: fmt.Sprintf("cfm %s %s %d", a.Domain, a.Service, a.MPID), Interface: a.Interface, Severity: sev, Text: text})
	}
}

func (r *cfmRuntime) configure(c *Config) error {
	r.mu.Lock()
	r.cfg, r.plan = c, planCFM(c)
	r.scan()
	var late error
	err := r.apply(&late)
	r.mu.Unlock()
	r.tcw.flush() // a new configuration can wait for the kernel, the CCMs cannot
	if err == nil {
		err = late
	}
	r.kick()
	r.flush()
	return err
}

func (r *cfmRuntime) kick() {
	select {
	case r.wake <- struct{}{}:
	default:
	}
}

// scan looks at the interfaces of the plan, and says whether one is another than before.
func (r *cfmRuntime) scan() bool {
	now := map[string]oamPort{}
	if r.cfg == nil {
		return false
	}
	for _, p := range r.plan {
		if _, ok := now[p.Port]; !ok {
			if i, ok := r.view.Port(p.Port); ok {
				now[p.Port] = i
			}
		}
	}
	same := maps.Equal(now, r.ports)
	r.ports = now
	return !same
}

// apply makes the engine, the classifiers and their entries fit the plan.
func (r *cfmRuntime) apply(res *error) error {
	r.eng.configure(r.cfg.CFM, r.cfg.Hostname, slices.Clone(r.plan), r.now())
	return r.sync(true, res)
}

type cfmWrite struct {
	port     string
	idx, vid int
	slot     int
	in, out  cfmEntry
}

// sync orders the entries and the classifiers. What the kernel says goes to res when that is
// done (r.tcw.flush). Caller holds mu.
func (r *cfmRuntime) sync(check bool, res *error) error {
	if r.ending {
		return nil
	}
	var want []cfmWrite
	for spot, keys := range r.eng.spots {
		port, ok := r.ports[spot.port]
		if !ok {
			continue
		}
		n, ok := r.slots[spot]
		if !ok {
			var err error
			if n, err = r.dev.slot(spot.port, spot.vid, r.receiver(spot)); err != nil {
				return fmt.Errorf("ethernet cfm: %w", err)
			}
			r.slots[spot] = n
		}
		var ps []*cfmPoint
		var mip mac6
		for _, k := range keys {
			if m := r.eng.meps[k]; m != nil {
				ps = append(ps, &m.p)
			} else if m := r.eng.mips[k]; m != nil {
				ps, mip = append(ps, &m.p), m.mac
			}
		}
		w := cfmWrite{port: spot.port, idx: port.Index, vid: spot.vid, slot: n}
		w.in, w.out = cfmEntries(ps, mip)
		want = append(want, w)
	}
	for spot, n := range r.slots {
		if len(r.eng.spots[spot]) == 0 {
			r.dev.drop(n)
			delete(r.slots, spot)
		}
	}
	return r.tcw.do(struct{}{}, true, func() error {
		err := r.write(want, check)
		if err != nil {
			err = fmt.Errorf("ethernet cfm: %w", err)
		}
		if res != nil {
			*res = err
		}
		return err
	})
}

// write is an order of tcw.
func (r *cfmRuntime) write(points []cfmWrite, check bool) (err error) {
	bad := map[string]string{}
	r.tcMu.Lock()
	be, rewrite := r.be, r.rewrite
	r.rewrite = false
	r.tcMu.Unlock()
	stopped := func(err error) error {
		r.tcMu.Lock()
		defer r.tcMu.Unlock()
		r.why = err.Error()
		return err
	}
	if !r.have {
		if err := r.dev.acquire(); err != nil {
			return stopped(err)
		}
		r.have = true
	}
	if be == nil {
		if be, err = r.openTC(); err == nil {
			if err = be.Load(cfmMaps, cfmProgs); err != nil {
				be.Close()
			}
		}
		if err != nil {
			return stopped(err)
		}
		be.Sweep(0, nil)
		be.Sweep(1, nil)
	}
	r.tcMu.Lock()
	r.be, r.why = be, ""
	r.tcMu.Unlock()
	if rewrite {
		r.table.have = nil
	}
	if check || r.oamIdx == 0 {
		r.oamIdx = r.dev.index()
	}
	want, vals := map[string]bool{}, map[string][]byte{}
	for _, w := range points {
		if r.oamIdx != 0 {
			vals[string(cfmKey(w.idx, w.vid, oamDirIn))] = w.in.value(r.oamIdx, oamSlot(w.slot, oamDirIn))
			vals[string(cfmKey(w.idx, w.vid, oamDirOut))] = w.out.value(r.oamIdx, oamSlot(w.slot, oamDirOut))
			want[w.port] = true
		}
	}
	if err := r.table.sync(be, vals); err != nil {
		return err
	}
	for _, t := range []*tcPorts{&r.in, &r.out} {
		for p, e := range t.sync(be, want, check) {
			bad[p] = e.Error()
			if e != errNoIface {
				err = fmt.Errorf("%s: %w", p, e)
			}
		}
	}
	r.tcMu.Lock()
	r.bad = bad
	r.tcMu.Unlock()
	return err
}

func (r *cfmRuntime) receiver(spot cfmSpot) func(int, []byte, time.Time) {
	return func(dir int, f []byte, stamp time.Time) {
		r.mu.Lock()
		if r.cfg != nil {
			r.eng.input(spot.port, spot.vid, dir, f, stamp, r.now())
		}
		busy := len(r.alarms) > 0 || r.change
		r.mu.Unlock()
		if busy {
			r.kick()
		}
	}
}

func (r *cfmRuntime) start() {
	r.stop, r.done = make(chan struct{}), make(chan struct{})
	go r.run(r.stop, r.done)
}

func (r *cfmRuntime) run(stop, done chan struct{}) {
	defer close(done)
	t := time.NewTimer(0)
	defer t.Stop()
	var looked time.Time
	n := 0
	for {
		select {
		case <-stop:
			return
		case <-r.wake:
		case <-t.C:
		}
		now := r.now()
		r.mu.Lock()
		if now.Sub(looked) >= time.Second {
			looked = now
			n++
			var err error
			if r.scan() {
				err = r.apply(nil)
			} else {
				err = r.sync(n%5 == 0, nil)
			}
			if err != nil {
				slog.Debug("ethernet cfm", "proto", "cfm", "err", err)
			}
		}
		next := r.eng.tick(now)
		r.mu.Unlock()
		r.flush()
		if s := looked.Add(time.Second); s.Before(next) {
			next = s
		}
		t.Reset(max(next.Sub(r.now()), time.Millisecond))
	}
}

func (r *cfmRuntime) shutdown() {
	if r.stop != nil {
		close(r.stop)
		<-r.done
		r.stop = nil
	}
	r.mu.Lock()
	r.ending = true
	for _, n := range r.slots {
		r.dev.drop(n)
	}
	r.mu.Unlock()
	r.tcw.flush()
	if r.be != nil {
		r.in.sync(r.be, nil, false)
		r.out.sync(r.be, nil, false)
		r.be.Close()
	}
	if r.have {
		r.dev.release()
	}
	r.tcMu.Lock()
	r.be, r.why, r.bad, r.rewrite = nil, "", nil, false
	r.tcMu.Unlock()
	r.mu.Lock()
	defer r.mu.Unlock()
	r.reset()
}

func (r *Router) cfmUnit() *unit {
	configure := func(c *Config) {
		if err := cfmRT.configure(c); err != nil {
			slog.Warn("ethernet cfm", "proto", "cfm", "err", err)
		}
	}
	u := &unit{name: "ethernet-cfm", class: classUpdate, deps: []string{"layer2", "interfaces", "l2vpn"},
		spec: func(c *Config) any {
			if c.CFM == nil || !c.CFM.Enabled {
				return nil
			}
			var ports []L2Port
			if c.L2 != nil {
				ports = c.L2.Ports
			}
			var ifs []string // whose kind decides what fits
			for _, i := range c.Interfaces {
				ifs = append(ifs, fmt.Sprint(i.Name, i.GRE != nil, i.WireGuard != nil))
			}
			return struct {
				C     *CFMConfig
				Host  string
				Ports []L2Port
				VPN   *L2VPNConfig
				Ifs   []string
			}{c.CFM, c.Hostname, ports, c.L2VPN, ifs}
		},
		start: func(c *Config) error {
			configure(c)
			hook := func() {
				if t := r.trackerIfRunning(); t != nil {
					t.Evaluate()
				}
			}
			trackCFMHook.Store(&hook)
			cfmRT.start()
			r.onStop("ethernet-cfm", func() {
				trackCFMHook.Store(nil)
				cfmRT.shutdown()
			})
			return nil
		}}
	u.update = func(_, c *Config) error { configure(c); return nil }
	return u
}

// cfmVPPModes hands the ports with maintenance points to the kernel: VPP has CFM neither
// for its ports nor a way to hand over single frames by their level.
func cfmVPPModes(c *Config, set func(name, why string)) {
	for _, p := range planCFM(c) {
		if p.Idle == "" {
			name := p.Port
			if m := subIfaceRE.FindStringSubmatch(name); m != nil {
				name = m[1]
			}
			set(name, "Ethernet CFM (maintenance points)")
		}
	}
}

// ---------------------------------------------------------------- status

// CFMStatus is /api/cfm.
type CFMStatus struct {
	Enabled bool           `json:"enabled"`
	Note    string         `json:"note,omitempty"`
	Domains []CFMDomain    `json:"domains"`
	Points  []CFMPoint     `json:"points"`
	Remote  []CFMRemote    `json:"remote"`
	Errors  []CFMErrorLine `json:"errors"`
	Traces  []CFMTrace     `json:"traceroute_cache"`
	Bad     uint64         `json:"bad_frames"`
}

// CFMPoint is a maintenance point of this router.
type CFMPoint struct {
	Interface string   `json:"interface"`
	Domain    string   `json:"domain,omitempty"`
	Service   string   `json:"service,omitempty"`
	On        string   `json:"on"` // vlan N, port, bridge-domain N or xconnect
	Level     int      `json:"level"`
	Type      string   `json:"type"` // Up, Down or MIP
	MPID      int      `json:"mpid,omitempty"`
	MAC       string   `json:"mac,omitempty"`
	Auto      bool     `json:"auto,omitempty"`
	CC        bool     `json:"continuity_check,omitempty"`
	Interval  string   `json:"interval,omitempty"`
	Defects   []string `json:"defects,omitempty"`
	RDI       bool     `json:"sends_rdi,omitempty"`
	Alarm     string   `json:"alarm,omitempty"`
	Idle      string   `json:"idle,omitempty"`
	CCMTx     uint64   `json:"ccm_sent"`
	CCMRx     uint64   `json:"ccm_received"`
	CCMBad    uint64   `json:"ccm_wrong"`
	LBRTx     uint64   `json:"loopback_replies"`
	LTRTx     uint64   `json:"linktrace_replies"`
	DMRTx     uint64   `json:"delay_replies"`
	SLRTx     uint64   `json:"loss_replies"`
	Refused   uint64   `json:"refused"` // frames the point kept from passing
	Limited   uint64   `json:"limited"` // frames above the rate the daemon takes
}

// CFMRemote is a remote MEP as one local MEP sees it.
type CFMRemote struct {
	MPID      int    `json:"mpid"`
	MAC       string `json:"mac,omitempty"`
	Domain    string `json:"domain"`
	Service   string `json:"service"`
	On        string `json:"on"`
	Level     int    `json:"level"`
	Interface string `json:"interface"`
	LocalMPID int    `json:"local_mpid"`
	Up        bool   `json:"up"`
	Static    bool   `json:"static,omitempty"`
	State     string `json:"state"` // up, down or never heard
	RDI       bool   `json:"rdi,omitempty"`
	Port      string `json:"port_status,omitempty"`
	Iface     string `json:"interface_status,omitempty"`
	Sender    string `json:"sender,omitempty"`
	Age       int    `json:"age"`   // seconds since the last CCM
	Since     int    `json:"since"` // seconds in this state
	Received  uint64 `json:"received"`
	Lost      uint64 `json:"lost"` // gaps in the sequence numbers
}

type CFMErrorLine struct {
	MPID      int    `json:"mpid,omitempty"`
	MAC       string `json:"mac,omitempty"`
	Domain    string `json:"domain"`
	Service   string `json:"service"`
	Level     int    `json:"level"`
	Interface string `json:"interface"`
	LocalMPID int    `json:"local_mpid"`
	Reason    string `json:"reason"`
	Detail    string `json:"detail,omitempty"`
	Age       int    `json:"age"`
}

type CFMTrace struct {
	ID      uint32       `json:"id"`
	Domain  string       `json:"domain"`
	Service string       `json:"service"`
	On      string       `json:"on"`
	Level   int          `json:"level"`
	Target  string       `json:"target"`
	MPID    int          `json:"mpid,omitempty"`
	TTL     int          `json:"ttl"`
	Age     int          `json:"age"`
	Reached bool         `json:"reached"`
	Hops    []CFMHopLine `json:"hops"`
}

type CFMHopLine struct {
	Hop       int    `json:"hop"`
	MAC       string `json:"mac"`
	Host      string `json:"host,omitempty"`
	Ingress   string `json:"ingress,omitempty"`
	InAction  string `json:"ingress_action,omitempty"`
	Egress    string `json:"egress,omitempty"`
	OutAction string `json:"egress_action,omitempty"`
	Relay     string `json:"relay"` // RlyHit, RlyFDB or RlyMPDB
	Forwarded bool   `json:"forwarded"`
	Terminal  bool   `json:"terminal"`
}

var (
	cfmPortStates = map[uint8]string{1: "Blocked", 2: "Up"}
	cfmIfStates   = map[uint8]string{1: "Up", 2: "Down", 3: "Testing", 4: "Unknown", 5: "Dormant", 6: "Not present", 7: "Lower layer down"}
)

func (p *cfmPoint) on() string {
	switch {
	case p.service != nil:
		return p.service.of()
	case p.VLAN != 0:
		return "vlan " + strconv.Itoa(p.VLAN)
	case p.bridgeID != 0:
		return "bridge-domain " + strconv.Itoa(p.bridgeID)
	}
	return "port"
}

func (r *cfmRuntime) status() CFMStatus {
	r.mu.Lock()
	defer r.mu.Unlock()
	st := CFMStatus{Domains: []CFMDomain{}, Points: []CFMPoint{}, Remote: []CFMRemote{}, Errors: []CFMErrorLine{}, Traces: []CFMTrace{}}
	if r.cfg == nil {
		return st
	}
	now := r.now()
	age := func(t time.Time) int { return max(int(now.Sub(t)/time.Second), 0) }
	r.tcMu.Lock()
	be, bad := r.be, r.bad
	st.Enabled, st.Note, st.Bad = true, r.why, r.eng.bad
	r.tcMu.Unlock()
	st.Domains = append(st.Domains, r.cfg.CFM.Domains...)
	counter := func(spot cfmSpot) (refused, limited uint64) {
		if be == nil {
			return
		}
		for dir := range 2 {
			if v := be.Get(0, cfmKey(r.ports[spot.port].Index, spot.vid, dir)); len(v) == cfmValueLen {
				refused += binary.NativeEndian.Uint64(v[cfmvRefused:])
				limited += binary.NativeEndian.Uint64(v[cfmvLimited:])
			}
		}
		return
	}
	for i := range r.eng.plan {
		p := &r.eng.plan[i]
		x := CFMPoint{Interface: p.Port, Domain: p.Domain, Service: p.Service, On: p.on(), Level: p.Level, Type: p.direction(), MPID: p.MPID, Auto: p.Auto, Idle: p.Idle}
		if p.service != nil && p.mep() {
			x.CC, x.Interval = p.service.CC, orStr(p.service.Interval, "10s")
		}
		if x.Idle == "" {
			x.Idle = bad[p.Port]
		}
		if x.Idle == "" && r.cfg.VPP != nil && vppPortModes(r.cfg)[p.Port] == "" && slices.ContainsFunc(r.cfg.VPP.Ports, func(v VPPPort) bool { return v.Name == p.Port }) {
			x.Idle = "VPP forwards this port"
		}
		if m := r.eng.meps[p.key()]; m != nil && p.mep() {
			x.MAC, x.Defects, x.RDI, x.CCMTx, x.CCMRx, x.CCMBad = mac6Text(m.mac), cfmDefects(m.defects), m.rdi, m.tx, m.rx, m.badRx
			x.LBRTx, x.LTRTx, x.DMRTx, x.SLRTx = m.lbrTx, m.ltrTx, m.dmrTx, m.slrTx
			if m.fngPresent {
				x.Alarm = cfmDefectNames[m.reported]
			}
			for _, id := range slices.Sorted(maps.Keys(m.rmeps)) {
				q := m.rmeps[id]
				y := CFMRemote{MPID: id, Domain: p.Domain, Service: p.Service, On: p.on(), Level: p.Level, Interface: p.Port, LocalMPID: p.MPID, Up: q.up, Static: q.static,
					State: "never heard", RDI: q.up && q.rdi, Port: cfmPortStates[q.port], Iface: cfmIfStates[q.iface], Sender: q.sender, Since: age(q.since), Received: q.rx, Lost: q.lost}
				if q.seen {
					y.MAC, y.Age, y.State = mac6Text(q.mac), age(q.last), "down"
				}
				if q.up {
					y.State = "up"
				}
				st.Remote = append(st.Remote, y)
			}
		} else if m := r.eng.mips[p.key()]; m != nil && !p.mep() {
			x.MAC, x.LBRTx, x.LTRTx = mac6Text(m.mac), m.lbrTx, m.ltrTx
		}
		if x.MAC != "" {
			x.Refused, x.Limited = counter(cfmSpot{p.Port, p.VID})
		}
		st.Points = append(st.Points, x)
	}
	for _, k := range slices.Sorted(maps.Keys(r.eng.errs)) {
		x := r.eng.errs[k]
		if m := r.eng.meps[x.mep]; m != nil {
			l := CFMErrorLine{MPID: x.mpid, Domain: m.p.Domain, Service: m.p.Service, Level: m.p.Level, Interface: m.p.Port, LocalMPID: m.p.MPID, Reason: x.reason, Detail: x.detail, Age: age(x.at)}
			if x.mac != (mac6{}) {
				l.MAC = mac6Text(x.mac)
			}
			st.Errors = append(st.Errors, l)
		}
	}
	for _, id := range r.eng.order {
		st.Traces = append(st.Traces, r.eng.trace[id].line(now))
	}
	return st
}

func (t *cfmTrace) line(now time.Time) CFMTrace {
	x := CFMTrace{ID: t.ID, Domain: t.Domain, Service: t.Service, On: t.of, Level: t.Level, Target: mac6Text(t.Target), MPID: t.MPID, TTL: t.TTL, Age: int(now.Sub(t.At) / time.Second), Hops: []CFMHopLine{}}
	in := map[uint8]string{1: "IngOk", 2: "IngDown", 3: "IngBlocked", 4: "IngVid"}
	out := map[uint8]string{1: "EgrOK", 2: "EgrDown", 3: "EgrBlocked", 4: "EgrVid"}
	for _, h := range t.Hops {
		l := CFMHopLine{Hop: t.TTL - int(h.TTL), MAC: mac6Text(h.from), Host: h.sender, Forwarded: h.Forwarded, Terminal: h.Terminal,
			Relay: map[uint8]string{1: "RlyHit", 2: "RlyFDB", 3: "RlyMPDB"}[h.Relay]}
		if h.Ingress != nil {
			l.Ingress, l.InAction = orStr(h.Ingress.Name, mac6Text(h.Ingress.MAC)), in[h.Ingress.Action]
		}
		if h.Egress != nil {
			l.Egress, l.OutAction = orStr(h.Egress.Name, mac6Text(h.Egress.MAC)), out[h.Egress.Action]
		}
		x.Reached = x.Reached || h.Relay == oamRlyHit
		x.Hops = append(x.Hops, l)
	}
	return x
}

// ---------------------------------------------------------------- ping and traceroute

// cfmAskReq is the body of POST /api/cfm/ping and /api/cfm/traceroute.
type cfmAskReq struct {
	Domain    string `json:"domain"`
	Service   string `json:"service,omitempty"`
	VLAN      int    `json:"vlan,omitempty"`
	Port      bool   `json:"port,omitempty"`
	Interface string `json:"interface,omitempty"`
	Source    int    `json:"source_mpid,omitempty"`
	MPID      int    `json:"mpid,omitempty"` // the target: a remote MEP
	MAC       string `json:"mac,omitempty"`  // or an address; "" with MPID 0 asks every MEP
	Repeat    int    `json:"repeat,omitempty"`
	Size      int    `json:"size,omitempty"`
	Timeout   *int   `json:"timeout,omitempty"`  // seconds
	Interval  int    `json:"interval,omitempty"` // milliseconds
	TTL       int    `json:"ttl,omitempty"`
}

// cfmPingEvent is a line of the answer to a ping.
type cfmPingEvent struct {
	pingEvent
	MAC string   `json:"mac,omitempty"`
	Who []string `json:"answered,omitempty"` // the addresses that answered
}

func (q *cfmAskReq) check() error {
	if q.Domain == "" {
		return errors.New("the domain is missing")
	}
	if q.Repeat < 0 || q.Repeat > 100000 || q.Size < 0 || q.Size > 8192 || q.Interval < 0 || q.Interval > 3600000 || q.TTL < 0 || q.TTL > 255 ||
		q.Timeout != nil && (*q.Timeout < 0 || *q.Timeout > 60) {
		return errors.New("repeat 1-100000, size 0-8192, timeout 0-60, interval up to 3600000 ms, ttl 1-255")
	}
	return nil
}

func (r *cfmRuntime) source(q *cfmAskReq) (*cfmMEPState, mac6, error) {
	if r.cfg == nil {
		return nil, mac6{}, errors.New("ethernet cfm is not enabled (configure: ethernet cfm global)")
	}
	m, err := r.eng.find(q.Domain, q.Service, q.VLAN, q.Port, q.Interface, q.Source)
	if err != nil {
		return nil, mac6{}, err
	}
	switch {
	case q.MPID != 0:
		t, err := m.target(q.MPID)
		return m, t, err
	case q.MAC != "":
		s, err := parseMACAddr(q.MAC)
		if err != nil {
			return nil, mac6{}, err
		}
		b, _ := parseMACBytes(s)
		return m, mac6(b), nil
	}
	return m, oamGroup(m.p.Level, false), nil
}

func (r *cfmRuntime) ping(q cfmAskReq, gone <-chan struct{}, send func(cfmPingEvent) error) error {
	if err := q.check(); err != nil {
		return err
	}
	type answer struct {
		from mac6
		at   time.Time
		ok   bool
	}
	count, timeout := orInt(q.Repeat, 5), 5*time.Second
	if q.Timeout != nil {
		timeout = max(time.Duration(*q.Timeout)*time.Second, 10*time.Millisecond)
	}
	data := make([]byte, q.Size)
	for i := range data {
		data[i] = byte(i)
	}
	ev := cfmPingEvent{pingEvent: pingEvent{Type: "start", Size: q.Size, Sent: count}}
	var sum int64
	who := map[string]bool{}
	done := pingEvent{Type: "done"}
	for i := range count {
		ch := make(chan answer, 64)
		r.mu.Lock()
		m, target, err := r.source(&q)
		if err != nil {
			r.mu.Unlock()
			return err
		}
		all := target[0]&1 != 0
		var payload []byte
		if q.Size > 0 {
			payload = data
		}
		sent := time.Now()
		k := r.eng.sendLBM(m, target, payload, func(from mac6, _ *cfmMEPState, p *oamPDU, _ time.Time) {
			select {
			case ch <- answer{from, time.Now(), string(p.tlv(oamTLVData)) == string(payload)}:
			default:
			}
		})
		if i == 0 {
			ev.MAC, ev.Source = mac6Text(target), fmt.Sprintf("MEP %d on %s", m.p.MPID, m.p.Port)
		}
		r.mu.Unlock()
		if i == 0 {
			if err := send(ev); err != nil {
				return nil
			}
		}
		res := cfmPingEvent{pingEvent: pingEvent{Type: "probe", Code: "."}}
		t := time.NewTimer(timeout)
	wait:
		for {
			select {
			case a := <-ch:
				who[mac6Text(a.from)] = true
				if res.Code != "!" {
					res.Code, res.RTTus = "!", a.at.Sub(sent).Microseconds()
					if !a.ok {
						res.Code = "C"
					}
				}
				if !all {
					break wait
				}
			case <-t.C:
				break wait
			case <-gone:
				break wait
			}
		}
		t.Stop()
		r.mu.Lock()
		delete(r.eng.wait, k)
		r.mu.Unlock()
		done.Sent++
		if res.Code == "!" {
			done.Received++
			sum += res.RTTus
			if done.Received == 1 || res.RTTus < done.MinUs {
				done.MinUs = res.RTTus
			}
			done.MaxUs = max(done.MaxUs, res.RTTus)
			done.AvgUs = sum / int64(done.Received)
		}
		if err := send(res); err != nil {
			return nil
		}
		if q.Interval > 0 && i+1 < count {
			select {
			case <-time.After(time.Until(sent.Add(time.Duration(q.Interval) * time.Millisecond))):
			case <-gone:
				return nil
			}
		}
		select {
		case <-gone:
			return nil
		default:
		}
	}
	return send(cfmPingEvent{pingEvent: done, Who: slices.Sorted(maps.Keys(who))})
}

func (r *cfmRuntime) traceroute(q cfmAskReq, gone <-chan struct{}) (CFMTrace, error) {
	if err := q.check(); err != nil {
		return CFMTrace{}, err
	}
	r.mu.Lock()
	m, target, err := r.source(&q)
	if err == nil && target[0]&1 != 0 {
		err = errors.New("a traceroute needs the MEP ID or the address of the target")
	}
	if err != nil {
		r.mu.Unlock()
		return CFMTrace{}, err
	}
	t := r.eng.startTrace(m, target, q.MPID, orInt(q.TTL, 64), r.now())
	r.mu.Unlock()
	timeout := 5 * time.Second
	if q.Timeout != nil {
		timeout = max(time.Duration(*q.Timeout)*time.Second, 100*time.Millisecond)
	}
	deadline := time.After(timeout)
	for {
		select {
		case <-deadline:
		case <-gone:
		case <-time.After(100 * time.Millisecond):
			r.mu.Lock()
			l := t.line(r.now())
			r.mu.Unlock()
			// every hop up to the target is there: no reason to wait longer
			if !l.Reached || !slices.ContainsFunc(l.Hops, func(h CFMHopLine) bool { return h.Relay == "RlyHit" && h.Hop <= len(l.Hops) }) {
				continue
			}
		}
		r.mu.Lock()
		defer r.mu.Unlock()
		return t.line(r.now()), nil
	}
}

// trackUp is the state of a track object.
func (r *cfmRuntime) trackUp(t TrackConfig) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.cfg == nil {
		return false
	}
	up, _ := r.eng.healthy(t.CFMDomain, t.CFMService, t.CFMMPID)
	return up
}

func (r *cfmRuntime) clear(what, domain string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.cfg == nil {
		return nil
	}
	switch what {
	case "errors":
		for k, x := range r.eng.errs {
			if m := r.eng.meps[x.mep]; !x.persistent && (domain == "" || m != nil && m.p.Domain == domain) {
				delete(r.eng.errs, k)
			}
		}
	case "remote":
		for _, m := range r.eng.meps {
			if domain == "" || m.p.Domain == domain {
				for id := range m.rmeps {
					delete(r.eng.errs, m.p.key()+fmt.Sprint(" lost ", id))
				}
				clear(m.rmeps)
				r.eng.staticRMEPs(m, r.now())
			}
		}
	case "traceroute-cache":
		clear(r.eng.trace)
		r.eng.order = nil
	case "statistics":
		for _, m := range r.eng.meps {
			m.tx, m.rx, m.badRx, m.lbrTx, m.ltrTx, m.dmrTx, m.slrTx = 0, 0, 0, 0, 0, 0, 0
			for _, q := range m.rmeps {
				q.rx, q.lost = 0, 0
			}
		}
		for _, m := range r.eng.mips {
			m.lbrTx, m.ltrTx = 0, 0
		}
		r.eng.bad, r.eng.stray = 0, 0
		r.tcMu.Lock()
		r.rewrite = true // written again, the kernel's counters start from zero
		r.tcMu.Unlock()
		_ = r.sync(false, nil)
	default:
		return errors.New("what must be errors, remote, statistics or traceroute-cache")
	}
	return nil
}

func registerCFMAPI(mux *apiMux) {
	reply := func(w http.ResponseWriter, v any) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(v)
	}
	mux.HandleFunc("GET /api/cfm", func(w http.ResponseWriter, _ *http.Request) { reply(w, cfmRT.status()) })
	mux.Handle("POST /api/cfm/clear", localOnly(func(w http.ResponseWriter, req *http.Request) {
		if err := cfmRT.clear(req.URL.Query().Get("what"), req.URL.Query().Get("domain")); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		reply(w, "ok")
	}))
	ask := func(f func(w http.ResponseWriter, req *http.Request, q cfmAskReq)) http.Handler {
		return localOnly(func(w http.ResponseWriter, req *http.Request) {
			var q cfmAskReq
			if err := decodeDiagBody(req, &q); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			if !diagAcquire() {
				http.Error(w, "too many diagnostics are running", http.StatusTooManyRequests)
				return
			}
			defer diagRelease()
			f(w, req, q)
		})
	}
	mux.Handle("POST /api/cfm/ping", ask(func(w http.ResponseWriter, req *http.Request, q cfmAskReq) {
		var s *diagStream
		err := cfmRT.ping(q, req.Context().Done(), func(ev cfmPingEvent) error {
			if s == nil {
				s = newDiagStream(w)
			}
			return s.send(ev)
		})
		switch {
		case err != nil && s == nil:
			http.Error(w, err.Error(), http.StatusBadRequest)
		case err != nil:
			_ = s.send(cfmPingEvent{pingEvent: pingEvent{Type: "error", Error: err.Error()}})
		}
	}))
	mux.Handle("POST /api/cfm/traceroute", ask(func(w http.ResponseWriter, req *http.Request, q cfmAskReq) {
		t, err := cfmRT.traceroute(q, req.Context().Done())
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		reply(w, t)
	}))
}
