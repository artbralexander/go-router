package main

import (
	"context"
	"fmt"
	"log/slog"
	"strconv"
	"strings"
	"sync"
	"time"
)

// The RSTP agent connects an rstpBridge to the system: it watches the ports of the switch
// bridge, opens a BPDU socket on each, feeds link changes and BPDUs to the engine, ticks
// its timers once a second and writes the port states it decides into the kernel.

type rstpPortInfo struct {
	Name  string
	No    int // kernel port number
	Index int // of the device: another one under the same name is a new port
	MAC   [6]byte
	Up    bool
	Speed int // Mb/s, 0 if unknown
	Full  bool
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
	cfg  *Config
	host rstpHost
	tick time.Duration

	mu    sync.Mutex
	br    *rstpBridge
	conns map[string]*rstpPortConn
}

type rstpPortConn struct {
	info rstpPortInfo
	conn rstpConn
}

func newRSTP(cfg *Config, host rstpHost) *RSTP {
	return &RSTP{cfg: cfg, host: host, tick: time.Second, conns: map[string]*rstpPortConn{}}
}

// rstpConfFrom turns the configuration into engine settings.
func rstpConfFrom(l *L2Config) rstpConf {
	var c rstpConf
	if s := l.STP; s != nil {
		c.Priority = uint16(s.Priority)
		c.Hello, c.Fwd, c.MaxAge = s.HelloTime, s.ForwardTime, s.MaxAge
	}
	c.defaults()
	return c
}

func rstpPortConfFrom(l *L2Config, p rstpPortInfo) rstpPortConf {
	pc := rstpPortConf{No: p.No}
	if cp := l.port(p.Name); cp != nil {
		pc.Priority, pc.Cost = cp.STPPriority, cp.STPCost
		pc.AdminEdge, pc.BPDUGuard, pc.RootGuard = cp.PortFast, cp.BPDUGuard, cp.RootGuard
	}
	return pc
}

// engineIO adapts the host to the engine.
type rstpAgentIO struct{ r *RSTP }

func (io rstpAgentIO) Send(port string, bpdu []byte) {
	io.r.mu.Lock()
	pc := io.r.conns[port]
	io.r.mu.Unlock()
	if pc != nil {
		if err := pc.conn.Send(bpdu); err != nil {
			slog.Debug("rstp: send failed", "proto", "stp", "port", port, "err", err)
		}
	}
}

func (io rstpAgentIO) SetState(port string, state int) {
	if err := io.r.host.SetState(port, state); err != nil {
		slog.Warn("rstp: could not set port state", "proto", "stp", "port", port, "state", kstateNames[state], "err", err)
	}
}

func (io rstpAgentIO) Flush(port string) { _ = io.r.host.Flush(port) }

// Run blocks until ctx ends. If the kernel does not hand BPDUs to user space it logs why
// and leaves the bridge to the kernel's 802.1D.
func (r *RSTP) Run(ctx context.Context) error {
	l := r.cfg.L2
	if l == nil || l.STP == nil || l.STP.Mode != "rstp" {
		<-ctx.Done()
		return nil
	}
	if !r.host.UserSTP() {
		slog.Warn("rstp: the kernel kept its own spanning tree (user-space STP needs the bridge in the initial network namespace and a /sbin/bridge-stp the kernel can run, which a container cannot provide); running 802.1D in the kernel instead",
			"proto", "stp", "bridge", switchBridge)
		<-ctx.Done()
		return nil
	}
	mac, err := r.host.BridgeMAC()
	if err != nil {
		return err
	}
	br := newRSTPBridge(switchBridge, rstpConfFrom(l), mac, rstpAgentIO{r})
	r.mu.Lock()
	r.br = br
	r.mu.Unlock()
	slog.Info("rstp started", "proto", "stp", "bridge", switchBridge, "id", br.id.String())
	defer func() {
		r.mu.Lock()
		for _, pc := range r.conns {
			pc.conn.Close()
		}
		r.conns = map[string]*rstpPortConn{}
		r.mu.Unlock()
	}()
	r.sync(ctx, br)
	t := time.NewTicker(r.tick)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-t.C:
			r.sync(ctx, br)
			br.Tick()
		}
	}
}

// sync reconciles the engine's ports and link states with the kernel's.
func (r *RSTP) sync(ctx context.Context, br *rstpBridge) {
	ports, err := r.host.Ports()
	if err != nil {
		return
	}
	seen := map[string]bool{}
	for _, p := range ports {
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
			r.mu.Lock()
			r.conns[p.Name] = pc
			r.mu.Unlock()
			br.AddPort(p.Name, rstpPortConfFrom(r.cfg.L2, p))
			go r.rx(ctx, br, p.Name, conn)
		}
		br.LinkChange(p.Name, p.Up, p.Speed, p.Full)
	}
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

func (r *RSTP) drop(br *rstpBridge, port string) {
	r.mu.Lock()
	pc := r.conns[port]
	delete(r.conns, port)
	r.mu.Unlock()
	pc.conn.Close()
	br.RemovePort(port)
}

func (r *RSTP) rx(ctx context.Context, br *rstpBridge, port string, conn rstpConn) {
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
		br.Receive(port, raw)
	}
}

// Status returns the engine's view, or nil if RSTP is not running.
func (r *RSTP) Status() *rstpStatus {
	r.mu.Lock()
	br := r.br
	r.mu.Unlock()
	if br == nil {
		return nil
	}
	st := br.Status()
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
