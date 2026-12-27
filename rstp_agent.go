package main

import (
	"context"
	"fmt"
	"log/slog"
	"maps"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

// The spanning tree agent connects an engine (RSTP, Rapid PVST+ or MSTP) to the system: it
// watches the ports of the switch bridge, opens a BPDU socket on each, feeds link changes and
// BPDUs to the engine, ticks its timers once a second and writes the port states it decides
// into the kernel. What only trees per VLAN need is in stp_agent.go.

type rstpPortInfo struct {
	Name  string
	No    int // kernel port number
	Index int // of the device: another one under the same name is a new port
	MAC   [6]byte
	Up    bool
	Speed int // Mb/s, 0 if unknown
	Full  bool
	State string // the kernel's port state as sysfs gives it, "" if unknown
	Pair  stpPairPort
}

type rstpConn interface {
	Send(bpdu []byte) error
	Recv() ([]byte, error)
	Close() error
}

type rstpHost interface {
	BridgeMAC() ([6]byte, error)
	Ports() ([]rstpPortInfo, error)
	Open(p rstpPortInfo) (rstpConn, error)
	SetState(port string, state int) error
	Flush(port string) error
	// UserSTP reports whether the kernel hands BPDUs to user space (stp_state 2). It does
	// not when no /sbin/bridge-stp helper is reachable, as in a container.
	UserSTP() bool
}

type RSTP struct {
	host rstpHost
	tick time.Duration
	vs   *vlanStates // modes with a tree per VLAN or instance

	again chan struct{} // look at the ports now

	syncMu sync.Mutex // one pass over the ports, or change of the settings, at a time

	mu    sync.Mutex
	cfg   *Config
	br    stpEngine
	conns map[string]*rstpPortConn
	want  map[string]int // mode rstp: the port states the engine decided
	trees *vpcTrees      // the ports shared with the other router of a vPC domain (mlag_stp.go); nil without one
}

type rstpPortConn struct {
	info rstpPortInfo
	conn rstpConn
	sstp sstpConn // mode rapid-pvst
}

func newRSTP(cfg *Config, host rstpHost) *RSTP {
	return &RSTP{cfg: cfg, host: host, tick: time.Second, conns: map[string]*rstpPortConn{}, want: map[string]int{}, again: make(chan struct{}, 1)}
}

// rstpConfFrom turns the configuration into engine settings.
func rstpConfFrom(l *L2Config) rstpConf {
	var c rstpConf
	if s := l.STP; s != nil {
		c.Priority = uint16(s.Priority)
		c.Hello, c.Fwd, c.MaxAge = s.HelloTime, s.ForwardTime, s.MaxAge
		c.TxHold, c.ShortCost = s.TxHold, s.ShortCost
	}
	c.defaults()
	return c
}

func rstpPortConfFrom(l *L2Config, p rstpPortInfo) rstpPortConf {
	pc := rstpPortConf{No: p.No}
	cp := l.port(p.Name)
	if cp != nil {
		pc.Priority, pc.Cost = cp.STPPriority, cp.STPCost
		pc.AdminEdge, pc.BPDUGuard, pc.RootGuard = cp.PortFast, cp.BPDUGuard, cp.RootGuard
	}
	l.stpPortDefaults(&pc, cp)
	if pc.stpPairPort = p.Pair; p.Pair.PeerLink { // nothing may keep it from forwarding
		pc.AdminEdge, pc.BPDUGuard, pc.RootGuard, pc.LoopGuard, pc.Filter, pc.FilterEdge = false, false, false, false, false, false
		pc.LinkType = "point-to-point"
	}
	return pc
}

// engineIO adapts the host to the engine.
type rstpAgentIO struct{ r *RSTP }

func (io rstpAgentIO) Send(port string, bpdu []byte) {
	if t := io.r.pair(); t != nil && t.send(port, vpcBPDU{Data: bpdu}) {
		return
	}
	io.r.sendOn(port, bpdu)
}

func (r *RSTP) sendOn(port string, bpdu []byte) {
	io := rstpAgentIO{r}
	io.r.mu.Lock()
	pc := io.r.conns[port]
	io.r.mu.Unlock()
	if pc != nil {
		stpTrace("sent", port, 0, bpdu)
		if err := pc.conn.Send(bpdu); err != nil {
			slog.Debug("rstp: send failed", "proto", "stp", "port", port, "err", err)
		}
	}
}

func (io rstpAgentIO) SetState(port string, state int) {
	if t := io.r.pair(); t != nil {
		t.setState(port, 0, state)
		return
	}
	io.r.setOne(port, state)
}

func (r *RSTP) setOne(port string, state int) {
	io := rstpAgentIO{r}
	io.r.mu.Lock()
	io.r.want[port] = state
	io.r.mu.Unlock()
	if err := io.r.host.SetState(port, state); err != nil {
		slog.Warn("rstp: could not set port state", "proto", "stp", "port", port, "state", kstateNames[state], "err", err)
	}
}

func (io rstpAgentIO) Flush(port string) {
	if t := io.r.pair(); t != nil {
		t.flush(port, 0)
		return
	}
	_ = io.r.host.Flush(port)
}

// Run blocks until ctx ends. If the kernel does not hand BPDUs to user space it logs why
// and leaves the bridge to the kernel's 802.1D.
func (r *RSTP) Run(ctx context.Context) error {
	if !r.config().L2.engineSTP() {
		<-ctx.Done()
		return nil
	}
	stpRefused.Store(!r.host.UserSTP())
	if stpRefused.Load() {
		slog.Warn("rstp: the kernel kept its own spanning tree (user-space STP needs the bridge in the initial network namespace and a /sbin/bridge-stp the kernel can run, which a container cannot provide); running 802.1D in the kernel instead",
			"proto", "stp", "bridge", switchBridge)
		<-ctx.Done()
		return nil
	}
	mac, err := r.host.BridgeMAC()
	if err != nil {
		return err
	}
	r.syncMu.Lock()
	cfg := r.config()
	mode := cfg.L2.STP.Mode
	vh, _ := r.host.(stpVLANHost)
	if cfg.L2.perVLANSTP() {
		if vh == nil {
			r.syncMu.Unlock()
			return fmt.Errorf("spanning-tree mode %s: this system has no port states per VLAN", mode)
		}
		r.vs = newVLANStates(vh, r.host.SetState, vlanTree(cfg))
		runningVLANStates.Store(r.vs)
		defer runningVLANStates.CompareAndSwap(r.vs, nil)
	}
	if mode == "rapid-pvst" {
		if err := vh.DropSSTP(true); err != nil {
			slog.Warn("spanning tree: the bridge will also forward other switches' SSTP BPDUs: they cannot be dropped", "proto", "stp", "err", err)
		}
		defer func() { _ = vh.DropSSTP(false) }()
	}
	br := r.newEngine(cfg, mac)
	r.mu.Lock()
	r.br = br
	r.mu.Unlock()
	r.pairUp(cfg, br, mac, true)
	r.syncMu.Unlock()
	slog.Info(mode+" started", "proto", "stp", "bridge", switchBridge, "id", makeBridgeID(rstpConfFrom(cfg.L2).Priority, mac).String())
	defer func() {
		r.syncMu.Lock()
		defer r.syncMu.Unlock()
		r.mu.Lock()
		conns := r.conns
		r.br, r.conns, r.trees = nil, map[string]*rstpPortConn{}, nil
		r.mu.Unlock()
		for _, pc := range conns {
			pc.close()
		}
	}()
	r.sync(ctx, br)
	// Looking at the ports waits for the kernel's network lock, which one interface that is
	// coming up can hold for seconds. The hellos on the other ports must not wait with it:
	// the neighbors would take this bridge for dead.
	look := make(chan struct{}, 1)
	var looker sync.WaitGroup
	looker.Add(1)
	go func() {
		defer looker.Done()
		for range look {
			r.sync(ctx, br)
			r.noteErrDisabled()
		}
	}()
	defer looker.Wait() // before the ports are closed
	defer close(look)
	t := time.NewTicker(r.tick)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-r.again:
			select {
			case look <- struct{}{}:
			default: // one is due already
			}
		case <-t.C:
			select {
			case look <- struct{}{}:
			default: // still busy with the last look
			}
			br.Tick()
			r.pair().tick(time.Now())
		}
	}
}

// sync reconciles the engine's ports and link states with the kernel's.
func (r *RSTP) sync(ctx context.Context, br stpEngine) {
	r.syncMu.Lock()
	defer r.syncMu.Unlock()
	r.syncLocked(ctx, br)
}

func (r *RSTP) syncLocked(ctx context.Context, br stpEngine) {
	if r.pair().waits() {
		return
	}
	cfg := r.config()
	ports, err := r.host.Ports()
	if err != nil {
		return
	}
	// the ports shared with the other router of a vPC domain first: the engine must know them
	// before it opens another way to the devices behind them
	slices.SortStableFunc(ports, func(a, b rstpPortInfo) int {
		first := func(p rstpPortInfo) int {
			if r.pair().owns(p.Name) {
				return 0
			}
			return 1
		}
		return first(a) - first(b)
	})
	seen, up := map[string]bool{}, map[string]int{}
	rings := cfg.ERPS.ports()
	for _, p := range ports {
		if rings[p.Name] {
			continue // the ring protection has it (erps_run.go)
		}
		seen[p.Name] = true
		r.mu.Lock()
		pc := r.conns[p.Name]
		r.mu.Unlock()
		if pc != nil && pc.info.Index != p.Index { // recreated and back in the bridge since the last tick
			r.drop(br, p.Name)
			pc = nil
		}
		if pc == nil {
			conn, err := r.host.Open(p)
			if err != nil {
				slog.Warn("rstp: cannot open a BPDU socket", "proto", "stp", "port", p.Name, "err", err)
				continue
			}
			pc = &rstpPortConn{info: p, conn: conn}
			pvst, _ := br.(*pvstBridge)
			if pvst != nil {
				if pc.sstp, err = r.vs.host.OpenSSTP(p); err != nil {
					slog.Warn("spanning tree: cannot open a socket for SSTP BPDUs", "proto", "stp", "port", p.Name, "err", err)
				}
			}
			if r.vs != nil && !r.pair().owns(p.Name) {
				r.vs.open(p.Name)
			}
			r.mu.Lock()
			r.conns[p.Name] = pc
			r.mu.Unlock()
			if !r.pair().port(p) {
				r.configurePort(cfg, br, p)
			}
			go r.rx(ctx, br, p.Name, conn)
			if pc.sstp != nil {
				go r.rxSSTP(ctx, pvst, p.Name, pc.sstp)
			}
		}
		if s, ok := kstateOf[p.State]; ok && p.Up {
			up[p.Name] = s
		}
		if !r.pair().port(p) {
			br.LinkChange(p.Name, p.Up, p.Speed, p.Full)
		}
	}
	r.settle(up)
	r.mu.Lock()
	var gone []string
	for n := range r.conns {
		if !seen[n] {
			gone = append(gone, n)
		}
	}
	r.mu.Unlock()
	for _, n := range gone {
		r.drop(br, n)
	}
}

func (r *RSTP) drop(br stpEngine, port string) {
	r.mu.Lock()
	pc := r.conns[port]
	delete(r.conns, port)
	delete(r.want, port)
	r.mu.Unlock()
	pc.close()
	if r.vs != nil {
		r.vs.close(port)
	}
	r.pair().gone(port)
	br.RemovePort(port)
}

// settle corrects the port states the kernel changed by itself: a link that bounced
// between two looks leaves its port blocking although the engine saw nothing.
func (r *RSTP) settle(up map[string]int) {
	if r.vs != nil {
		r.vs.reconcile(up)
		return
	}
	for _, port := range slices.Sorted(maps.Keys(up)) {
		r.mu.Lock()
		want, ok := r.want[port]
		r.mu.Unlock()
		if ok && want != up[port] {
			_ = r.host.SetState(port, want)
		}
	}
}

var kstateOf = map[string]int{"0": kDisabled, "2": kLearning, "3": kForwarding, "4": kBlocking}

func (pc *rstpPortConn) close() {
	pc.conn.Close()
	if pc.sstp != nil {
		pc.sstp.Close()
	}
}

func (r *RSTP) config() *Config {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.cfg
}

func (r *RSTP) rx(ctx context.Context, br stpEngine, port string, conn rstpConn) {
	for {
		raw, err := conn.Recv()
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			r.mu.Lock()
			cur := r.conns[port]
			r.mu.Unlock()
			if cur == nil || cur.conn != conn {
				return // the port was removed
			}
			time.Sleep(200 * time.Millisecond) // a link flap makes a packet socket fail once
			continue
		}
		stpTrace("received", port, 0, raw)
		if !r.pair().received(port, vpcBPDU{Data: raw}) {
			br.Receive(port, raw)
		}
	}
}

// Status returns the RSTP engine's view, or nil if mode rstp is not running.
func (r *RSTP) Status() *rstpStatus {
	br, ok := r.engine().(*rstpBridge)
	if !ok {
		return nil
	}
	st := br.Status()
	for i := range st.Ports {
		st.Ports[i].ErrDisabled = st.Ports[i].ErrDisabled || errDisabled.has(st.Ports[i].Name, errBPDU)
	}
	return &st
}

func parseMAC6(s string) ([6]byte, error) {
	var m [6]byte
	parts := strings.Split(s, ":")
	if len(parts) != 6 {
		return m, fmt.Errorf("bad MAC %q", s)
	}
	for i, p := range parts {
		v, err := strconv.ParseUint(p, 16, 8)
		if err != nil {
			return m, fmt.Errorf("bad MAC %q", s)
		}
		m[i] = byte(v)
	}
	return m, nil
}
