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
	"net/netip"
	"os"
	"slices"
	"strings"
	"sync"
	"time"
)

// The runtime of CDP and UDLD: a packet socket per port, link state, and a classifier
// that keeps their frames from being bridged. A switch that speaks these protocols does
// not pass them on: a neighbor behind it would believe that it is directly connected. The
// bridge knows only 01:80:c2:00:00:0X as such addresses, hence the program. Where neither
// protocol runs, the frames pass as any multicast.

// snapIface is a port as the engines see it.
type snapIface struct {
	Name   string
	Index  int
	MAC    net.HardwareAddr
	Up     bool // it has a carrier
	Flaps  int  // changes when the link went down and up between two looks
	Fibre  bool
	Duplex string
	Addrs  []netip.Addr
}

type snapConn interface {
	Send(frame []byte) error
	Recv(buf []byte) (int, error)
	Close() error
}

const (
	stIndexCDP  = 1
	stIndexUDLD = 2
)

var (
	snapMaps  = []guardMapDef{{"snap_port", 1, 4, 4, 4096, 0}}
	snapProgs = []tcProg{{"bgpr_l2ctl", false, 0x0700, snapProgram}}
)

// snapProgram drops the frames the daemon has already had from its packet socket.
func snapProgram(fds []int) *bpfAsm {
	a := newBPFAsm()
	a.movX(r6, r1)
	a.ldx(bpfW, r1, r6, 0)
	a.jK(bpfJLT, r1, snapHeaderLen, "pass")
	a.movX(r1, r6) // the headers may be outside the linear part
	a.movK(r2, 0)
	a.movX(r3, rFP)
	a.addK(r3, -24)
	a.movK(r4, snapHeaderLen)
	a.call(fnSkbLoadBytes)
	a.jK(bpfJNE, r0, 0, "pass")
	be := binary.NativeEndian
	word := func(off int16, b string) {
		a.ldx(bpfW, r1, rFP, -24+off)
		a.ldImm64(r2, uint64(be.Uint32([]byte(b))))
		a.jX(bpfJNE, r1, r2, "pass")
	}
	word(0, "\x01\x00\x0c\xcc")
	a.ldx(bpfH, r1, rFP, -24+4)
	a.jK(bpfJNE, r1, 0xcccc, "pass")
	word(14, "\xaa\xaa\x03\x00")
	a.ldx(bpfH, r1, rFP, -24+18)
	a.jK(bpfJNE, r1, int32(be.Uint16([]byte{0, 0x0c})), "pass")
	a.ldx(bpfH, r7, rFP, -24+20)
	a.ldx(bpfW, r1, r6, skbIfindex)
	a.stx(bpfW, rFP, -28, r1)
	bpfLookup(a, fds[0], -28)
	a.jK(bpfJEQ, r0, 0, "pass")
	a.ldx(bpfW, r8, r0, 0)
	a.jK(bpfJEQ, r7, int32(be.Uint16([]byte{snapCDP >> 8, snapCDP & 0xff})), "cdp")
	a.jK(bpfJNE, r7, int32(be.Uint16([]byte{snapUDLD >> 8, snapUDLD & 0xff})), "pass")
	a.jK(bpfJSET, r8, stIndexUDLD, "drop")
	a.ja("pass")
	a.label("cdp")
	a.jK(bpfJSET, r8, stIndexCDP, "drop")
	a.ja("pass")
	a.label("drop")
	a.movK(r0, tcActShot)
	a.exit()
	a.label("pass")
	a.movK(r0, tcActUnspec)
	a.exit()
	return a
}

type snapOut struct {
	port    string
	pid     uint16
	payload []byte
}

type snapSock struct {
	conn  snapConn
	iface snapIface
	stop  chan struct{}
}

type snapRuntime struct {
	open   func(snapIface) (snapConn, error)
	openTC func() (tcBackend, error)
	list   func(c *Config) []snapIface // slow: every five seconds
	link   func(i *snapIface)          // the link state, every second
	now    func() time.Time

	// a port is shut down, and brought up, with no lock held
	disable func(port, cause, why string) error
	enable  func(port, cause string) error

	mu     sync.Mutex
	cfg    *Config
	ifs    map[string]snapIface
	cdp    *cdpEngine
	udld   *udldEngine
	socks  map[string]*snapSock
	bad    map[string]string // why a port has no socket
	out    []snapOut
	acts   []func()
	be     tcBackend
	noTC   string
	ports  tcPorts
	table  tcTable
	ticks  int
	stop   chan struct{}
	done   chan struct{}
	sendMu sync.Mutex // keeps the order of what several goroutines send
}

func newSnapRuntime() *snapRuntime {
	r := &snapRuntime{open: openSNAPConn, openTC: openTCBackend, list: snapIfaces, link: snapLink, now: time.Now,
		disable: errDisabled.disable, enable: errDisabled.clear}
	r.reset()
	return r
}

func (r *snapRuntime) reset() {
	r.cfg, r.ifs, r.socks, r.bad = nil, map[string]snapIface{}, map[string]*snapSock{}, map[string]string{}
	r.ports, r.table, r.out, r.acts = tcPorts{}, tcTable{}, nil, nil
	r.cdp, r.udld = nil, nil
}

func snapSysfs(name, file string) string {
	b, _ := os.ReadFile("/sys/class/net/" + name + "/" + file)
	return strings.TrimSpace(string(b))
}

func snapLink(i *snapIface) {
	i.Up = snapSysfs(i.Name, "carrier") == "1"
	i.Flaps = atoiDef(snapSysfs(i.Name, "carrier_changes"))
	i.Duplex = ""
	if d := snapSysfs(i.Name, "duplex"); i.Up && (d == "full" || d == "half") {
		i.Duplex = d
	}
}

const ethPortFibre = 3

// snapIfaces are the ports CDP and UDLD can run on: those of LLDP.
func snapIfaces(c *Config) []snapIface {
	var out []snapIface
	addrs := func(name string) []netip.Addr {
		i, err := net.InterfaceByName(name)
		if err != nil {
			return nil
		}
		l, err := i.Addrs()
		if err != nil {
			return nil
		}
		var v4, v6 []netip.Addr
		for _, a := range l {
			if n, ok := a.(*net.IPNet); ok {
				if ip, ok := netip.AddrFromSlice(n.IP); ok {
					if ip = ip.Unmap(); ip.Is4() {
						v4 = append(v4, ip)
					} else {
						v6 = append(v6, ip)
					}
				}
			}
		}
		return append(v4, v6...)
	}
	for _, l := range lldpPorts(c)() {
		ni, err := net.InterfaceByName(l.Name)
		if err != nil {
			continue
		}
		i := snapIface{Name: l.Name, Index: ni.Index, MAC: l.MAC}
		if s, err := ethtoolGet(l.Name); err == nil {
			i.Fibre = s.Port == ethPortFibre
		}
		// a switch port has no address: the one of its VLAN is how to reach the router
		if v, ok := cdpNative(c, l.Name); ok {
			i.Addrs = addrs(fmt.Sprintf("vlan%d", v))
		} else {
			i.Addrs = addrs(l.Name)
		}
		snapLink(&i)
		out = append(out, i)
	}
	return out
}

func (r *snapRuntime) send(port string, pid uint16, payload []byte) {
	r.out = append(r.out, snapOut{port, pid, payload})
}

// flush does what the engines asked for, after the lock is released.
func (r *snapRuntime) flush() {
	r.sendMu.Lock()
	defer r.sendMu.Unlock()
	r.mu.Lock()
	out, acts := r.out, r.acts
	r.out, r.acts = nil, nil
	socks := map[string]*snapSock{}
	for k, v := range r.socks {
		socks[k] = v
	}
	r.mu.Unlock()
	for _, o := range out {
		if s := socks[o.port]; s != nil {
			if err := s.conn.Send(encodeSNAP(s.iface.MAC, o.pid, o.payload)); err != nil {
				slog.Debug("cdp/udld: cannot send", "proto", "cdp", "if", o.port, "err", err)
			}
		}
	}
	for _, f := range acts {
		f()
	}
}

func (r *snapRuntime) configure(c *Config) error {
	r.mu.Lock()
	r.cfg = c
	r.scan()
	if r.cdp == nil {
		r.cdp = newCDPEngine(r.send)
		device := "bgprouter"
		var low string
		for _, i := range r.ifs {
			if m := strings.ReplaceAll(i.MAC.String(), ":", ""); low == "" || m < low {
				low = m
			}
		}
		if low != "" {
			device = strings.ToUpper(low)
		}
		r.udld = newUDLDEngine(device, r.send, func(port, why string) {
			r.acts = append(r.acts, func() {
				if err := r.disable(port, errUDLD, why); err != nil {
					slog.Warn("udld: the port does not go down", "proto", "udld", "if", port, "err", err)
				}
			})
		}, func(port string) {
			r.acts = append(r.acts, func() {
				if err := r.enable(port, errUDLD); err != nil {
					slog.Warn("udld: the port does not come up", "proto", "udld", "if", port, "err", err)
				}
			})
		})
	}
	now := r.now()
	r.cdp.configure(c, now)
	r.udld.configure(c)
	r.sockets(true)
	r.cdp.setPorts(r.ifs, now)
	r.udld.setPorts(r.ifs, now)
	if r.be == nil {
		be, err := r.openTC()
		if err == nil {
			if err = be.Load(snapMaps, snapProgs); err != nil {
				be.Close()
			}
		}
		if err != nil {
			r.noTC = err.Error()
		} else {
			r.be, r.noTC = be, ""
			be.Sweep(0, r.trapped())
		}
	}
	err := r.syncTC(true)
	r.mu.Unlock()
	r.flush()
	r.mu.Lock()
	r.sockets(false)
	r.mu.Unlock()
	return err
}

func (r *snapRuntime) scan() {
	r.ifs = map[string]snapIface{}
	for _, i := range r.list(r.cfg) {
		r.ifs[i.Name] = i
	}
}

func (r *snapRuntime) runs(port string) (cdp, udld bool) {
	return r.cfg.CDP.on(port), r.cfg.UDLD.mode(port, r.ifs[port].Fibre) != ""
}

// sockets opens the missing sockets and closes those of ports that are gone. With keep, the
// ports on which the protocols were just turned off keep theirs, to say goodbye.
func (r *snapRuntime) sockets(keep bool) {
	for name, s := range r.socks {
		i, ok := r.ifs[name]
		cdp, udld := r.runs(name)
		if !ok || i.Index != s.iface.Index || i.MAC.String() != s.iface.MAC.String() || !cdp && !udld && !keep {
			close(s.stop)
			_ = s.conn.Close()
			delete(r.socks, name)
		}
	}
	for name, i := range r.ifs {
		cdp, udld := r.runs(name)
		if r.socks[name] != nil || !cdp && !udld {
			if !cdp && !udld {
				delete(r.bad, name)
			}
			continue
		}
		conn, err := r.open(i)
		if err != nil {
			if r.bad[name] != err.Error() {
				slog.Warn("cdp/udld: cannot open the interface", "proto", "cdp", "if", name, "err", err)
			}
			r.bad[name] = err.Error()
			continue
		}
		delete(r.bad, name)
		s := &snapSock{conn: conn, iface: i, stop: make(chan struct{})}
		r.socks[name] = s
		go r.read(name, s)
	}
}

func (r *snapRuntime) read(port string, s *snapSock) {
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

func (r *snapRuntime) receive(port string, frame []byte) {
	pid, b, ok := parseSNAP(frame)
	if !ok {
		return
	}
	r.mu.Lock()
	if r.cfg != nil {
		switch pid {
		case snapCDP:
			r.cdp.receive(port, b, r.now())
		case snapUDLD:
			r.udld.receive(port, b, r.now())
		}
	}
	r.mu.Unlock()
	r.flush()
}

// trapped are the layer 2 ports on which one of the protocols runs.
func (r *snapRuntime) trapped() map[string]bool {
	out := map[string]bool{}
	if r.cfg.L2 == nil {
		return out
	}
	for i := range r.cfg.L2.Ports {
		p := &r.cfg.L2.Ports[i]
		if cdp, udld := r.runs(p.Name); (cdp || udld) && r.ifs[p.Name].Index != 0 && (p.isSwitchport() || p.BridgeGroup != 0 || p.ChannelGroup != 0) {
			out[p.Name] = true
		}
	}
	return out
}

func (r *snapRuntime) syncTC(check bool) error {
	want := r.trapped()
	if r.be == nil {
		if len(want) == 0 {
			return nil
		}
		return fmt.Errorf("CDP and UDLD frames are bridged as well: %s", r.noTC)
	}
	vals := map[string][]byte{}
	for name := range want {
		cdp, udld := r.runs(name)
		vals[string(ne32(uint32(r.ifs[name].Index)))] = ne32(uint32(b2i(cdp)*stIndexCDP | b2i(udld)*stIndexUDLD))
	}
	if err := r.table.sync(r.be, vals); err != nil {
		return err
	}
	for p, err := range r.ports.sync(r.be, want, check) {
		if err != errNoIface {
			return fmt.Errorf("%s: %w", p, err)
		}
	}
	return nil
}

func (r *snapRuntime) start() {
	r.stop, r.done = make(chan struct{}), make(chan struct{})
	go tcLoop(r.stop, r.done, r.tick)
}

func (r *snapRuntime) tick() {
	r.mu.Lock()
	if r.cfg == nil {
		r.mu.Unlock()
		return
	}
	if r.ticks++; r.ticks%5 == 0 {
		r.scan()
	} else {
		for name, i := range r.ifs {
			r.link(&i)
			r.ifs[name] = i
		}
	}
	r.sockets(false)
	now := r.now()
	r.cdp.setPorts(r.ifs, now)
	r.udld.setPorts(r.ifs, now)
	r.cdp.tick(now)
	r.udld.tick(now)
	err := r.syncTC(r.ticks%5 == 0)
	r.mu.Unlock()
	if err != nil {
		slog.Debug("cdp/udld", "proto", "cdp", "err", err)
	}
	r.flush()
}

// shutdown ends both protocols. UDLD always tells its neighbors: in aggressive mode they
// would shut their port down while this router restarts.
func (r *snapRuntime) shutdown(restart bool) {
	if r.stop != nil {
		close(r.stop)
		<-r.done
		r.stop = nil
	}
	r.mu.Lock()
	if r.cfg == nil {
		r.mu.Unlock()
		return
	}
	r.udld.stop()
	if !restart {
		r.cdp.stop()
		for name := range r.udld.ports {
			r.udld.enable(name)
		}
	}
	r.mu.Unlock()
	r.flush()
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, s := range r.socks {
		close(s.stop)
		_ = s.conn.Close()
	}
	if r.be != nil {
		if !restart {
			r.ports.sync(r.be, nil, false)
		}
		r.be.Close()
		r.be = nil
	}
	r.reset()
}

var snapRT = newSnapRuntime()

func (r *Router) snapUnit() *unit {
	configure := func(c *Config) {
		if err := snapRT.configure(c); err != nil {
			slog.Warn("cdp/udld", "err", err)
		}
	}
	u := &unit{name: "cdp-udld", class: classUpdate, deps: []string{"layer2"},
		spec: func(c *Config) any {
			if !c.CDP.running() && !c.UDLD.running() {
				return nil
			}
			var ports []L2Port
			if c.L2 != nil {
				ports = c.L2.Ports
			}
			return struct {
				C     *CDPConfig
				U     *UDLDConfig
				Host  string
				Ports []L2Port
			}{c.CDP, c.UDLD, c.Hostname, ports}
		},
		start: func(c *Config) error {
			configure(c)
			snapRT.start()
			r.onStop("cdp-udld", func() { snapRT.shutdown(restarting.Load()) })
			return nil
		}}
	u.update = func(_, c *Config) error { configure(c); return nil }
	return u
}

func (r *snapRuntime) cdpStatus() CDPStatus {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.cfg == nil {
		return CDPStatus{Ports: []CDPPort{}, Neighbors: []CDPNeighbor{}}
	}
	st := r.cdp.status(r.now())
	for i := range st.Ports {
		st.Ports[i].Note = r.note(st.Ports[i].Interface)
	}
	return st
}

func (r *snapRuntime) udldStatus() UDLDStatus {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.cfg == nil {
		return UDLDStatus{Ports: []UDLDPort{}}
	}
	st := r.udld.status(r.now())
	for i := range st.Ports {
		st.Ports[i].Note = r.note(st.Ports[i].Interface)
	}
	return st
}

// note says why a protocol does not work as it should on a port.
func (r *snapRuntime) note(port string) string {
	if s := r.bad[port]; s != "" {
		return "Not running: " + s
	}
	if r.cfg.VPP != nil && vppPortModes(r.cfg)[port] == "" && slices.ContainsFunc(r.cfg.VPP.Ports, func(p VPPPort) bool { return p.Name == port }) {
		return "Neighbors are not heard: VPP forwards this port. \"cdp enable\" on it moves it to the kernel."
	}
	if r.be == nil && r.trapped()[port] {
		return "The frames are bridged as well: " + r.noTC
	}
	return ""
}

func (r *snapRuntime) clearCDP(what string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.cdp == nil {
		return
	}
	if what == "counters" {
		r.cdp.tx, r.cdp.rx, r.cdp.txV1, r.cdp.rxV1, r.cdp.bad, r.cdp.full = 0, 0, 0, 0, 0, 0
		return
	}
	for _, p := range r.cdp.ports {
		clear(p.nbrs)
	}
}

// udldReset brings the ports back that UDLD shut down.
func udldReset() (int, error) {
	n := 0
	var first error
	for _, p := range slices.Sorted(maps.Keys(errDisabled.held())) {
		if !errDisabled.has(p, errUDLD) {
			continue
		}
		n++
		if err := errDisabled.recover(p, true, "udld reset", func(cause string, _ time.Time) bool { return cause == errUDLD }); err != nil && first == nil {
			first = err
		}
	}
	return n, first
}

// snapVPPModes hands the ports to the kernel on which the configuration names CDP or UDLD:
// VPP does not pass their frames on. "cdp run" alone moves no port.
func snapVPPModes(c *Config, set func(name, why string)) {
	if c.CDP.running() {
		for p, on := range c.CDP.Ports {
			if on {
				set(p, "CDP (cdp enable)")
			}
		}
	}
	if c.UDLD != nil {
		for p, m := range c.UDLD.Ports {
			if m != udldOff {
				set(p, "UDLD (udld port)")
			}
		}
	}
}

func udldResetNode() *cliNode {
	return kw("udld", "Unidirectional link detection",
		kw("reset", "Bring the ports up again that UDLD shut down").do(func(c *cliCtx, _ []string) error {
			return c.post("/api/udld/reset")
		}))
}

func registerSnapAPI(mux *apiMux) {
	reply := func(w http.ResponseWriter, v any) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(v)
	}
	mux.HandleFunc("GET /api/cdp", func(w http.ResponseWriter, _ *http.Request) { reply(w, snapRT.cdpStatus()) })
	mux.HandleFunc("GET /api/udld", func(w http.ResponseWriter, _ *http.Request) { reply(w, snapRT.udldStatus()) })
	mux.Handle("POST /api/cdp/clear", localOnly(func(w http.ResponseWriter, req *http.Request) {
		what := req.URL.Query().Get("what")
		if what != "table" && what != "counters" {
			http.Error(w, "what must be table or counters", http.StatusBadRequest)
			return
		}
		snapRT.clearCDP(what)
		reply(w, "ok")
	}))
	mux.Handle("POST /api/udld/reset", localOnly(func(w http.ResponseWriter, _ *http.Request) {
		n, err := udldReset()
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		reply(w, map[string]int{"ports": n})
	}))
}
