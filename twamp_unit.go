package main

// The unit "ip-sla-twamp": the sockets of the TWAMP server and the reflectors, which follow
// configuration changes in place, so that running sessions of other routers survive them.
// Also the status for "show ip sla twamp" and "show ip sla twamp-light".

import (
	"cmp"
	"context"
	"encoding/hex"
	"errors"
	"log/slog"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"sync"
	"time"
)

// TWAMPStatus is what the server and the reflectors do.
type TWAMPStatus struct {
	Enabled     bool               `json:"enabled"` // clients can connect
	Port        int                `json:"port,omitempty"`
	Why         string             `json:"why,omitempty"` // what is wrong or missing
	Listeners   []SvcListener      `json:"listeners,omitempty"`
	Reflector   string             `json:"reflector,omitempty"` // the UDP socket of the test packets
	Refused     uint64             `json:"connections_refused"`
	Dropped     uint64             `json:"packets_dropped"`
	Connections []TWAMPConnection  `json:"connections,omitempty"`
	Sessions    []TWAMPSession     `json:"sessions,omitempty"`
	Light       []TWAMPLightStatus `json:"light,omitempty"`
}

// TWAMPConnection is a control connection.
type TWAMPConnection struct {
	ID       uint32    `json:"id"`
	Client   string    `json:"client"`
	Port     int       `json:"client_port"`
	VRF      string    `json:"vrf,omitempty"`
	Mode     string    `json:"mode"`
	State    string    `json:"state"`
	Active   bool      `json:"tests_running"`
	Requests uint32    `json:"test_requests"`
	Since    time.Time `json:"since"`
}

// TWAMPSession is a test session that a client set up.
type TWAMPSession struct {
	SID        string `json:"session_id"`
	Connection uint32 `json:"connection_id"`
	RecvAddr   string `json:"receiver_address"`
	RecvPort   int    `json:"receiver_port"`
	SendAddr   string `json:"sender_address"`
	SendPort   int    `json:"sender_port"`
	VRF        string `json:"vrf,omitempty"`
	State      string `json:"state"` // requested, active or stopped
	DSCP       int    `json:"dscp"`
	Padding    uint32 `json:"padding"`
	Received   uint64 `json:"packets_received"`
	Sent       uint64 `json:"packets_sent"`
}

// TWAMPLightStatus is a session without a control protocol.
type TWAMPLightStatus struct {
	TWAMPLight
	State    string    `json:"state"`
	Received uint64    `json:"packets_received"`
	Sent     uint64    `json:"packets_sent"`
	Senders  int       `json:"senders"` // streams heard of lately
	Last     time.Time `json:"last"`
}

func (e *twampEngine) status() TWAMPStatus {
	e.mu.Lock()
	defer e.mu.Unlock()
	now := e.now()
	st := TWAMPStatus{Enabled: e.plan.server != nil, Why: e.plan.why, Refused: e.refused.Load(), Dropped: e.dropped.Load()}
	if st.Enabled {
		st.Port = e.plan.server.port()
	}
	for _, c := range e.conns {
		x := TWAMPConnection{ID: c.id, Client: c.peer.Addr().String(), Port: int(c.peer.Port()), VRF: c.vrf, Mode: "Unauthenticated",
			State: "Setup", Active: c.active, Requests: c.requests, Since: c.since}
		if c.up {
			x.State = "Connected"
		}
		st.Connections = append(st.Connections, x)
	}
	slices.SortFunc(st.Connections, func(a, b TWAMPConnection) int { return cmp.Compare(a.ID, b.ID) })
	for _, s := range e.tests {
		x := TWAMPSession{SID: hex.EncodeToString(s.sid[:]), Connection: s.conn.id, RecvAddr: s.local.String(), RecvPort: twampPort,
			SendAddr: s.key.peer.Addr().String(), SendPort: int(s.key.peer.Port()), VRF: s.key.vrf, State: "requested",
			DSCP: int(s.dscp), Padding: s.pad, Received: s.received, Sent: s.sent}
		switch {
		case !s.stopped.IsZero() && !s.live(now):
			continue
		case !s.stopped.IsZero():
			x.State = "stopped"
		case !s.started.IsZero():
			x.State = "active"
		}
		st.Sessions = append(st.Sessions, x)
	}
	slices.SortFunc(st.Sessions, func(a, b TWAMPSession) int {
		return cmp.Or(cmp.Compare(a.Connection, b.Connection), cmp.Compare(a.SendPort, b.SendPort), cmp.Compare(a.SID, b.SID))
	})
	for _, s := range e.light {
		st.Light = append(st.Light, TWAMPLightStatus{TWAMPLight: *s.light, Received: s.received, Sent: s.sent, Senders: len(s.flows), Last: s.last})
	}
	return st
}

// twampRun is the running engine with its sockets.
type twampRun struct {
	eng *twampEngine

	mu      sync.Mutex
	port    int // of control
	control *vrfBinder
	udp     map[int]*vrfBinder
}

// twampPorts are the UDP ports to reflect on, each with the devices to bind to.
func (p *twampPlan) ports() map[int][]string {
	out := map[int][]string{}
	add := func(port int, dev string) {
		if !slices.Contains(out[port], dev) {
			out[port] = append(out[port], dev)
		}
	}
	if p.server != nil {
		for _, d := range p.server.bind().devices() {
			add(twampPort, d)
		}
	}
	for _, l := range p.light {
		add(l.LocalPort, l.VRF)
	}
	return out
}

// open is the open function of a vrfBinder for test packets.
func (e *twampEngine) open(port int) func(string, func(error)) (func(), error) {
	return func(dev string, failed func(error)) (func(), error) {
		var cs []twampConn
		var errs []error
		for _, a := range []netip.Addr{netip.IPv4Unspecified(), netip.IPv6Unspecified()} {
			c, err := listenTWAMP(dev, netip.AddrPortFrom(a, uint16(port)))
			if err != nil {
				errs = append(errs, err)
				continue
			}
			cs = append(cs, c)
		}
		if len(cs) == 0 {
			return nil, errors.Join(errs...)
		}
		var wg sync.WaitGroup
		for _, c := range cs {
			wg.Add(1)
			go func() {
				defer wg.Done()
				if err := e.serve(c, uint16(port)); err != nil && !errors.Is(err, net.ErrClosed) {
					failed(err)
				}
			}()
		}
		return func() {
			for _, c := range cs {
				c.Close()
			}
			wg.Wait()
		}, nil
	}
}

func (e *twampEngine) listen(port int) func(string, func(error)) (func(), error) {
	return func(dev string, failed func(error)) (func(), error) {
		var ls []net.Listener
		var errs []error
		for _, a := range []netip.Addr{netip.IPv4Unspecified(), netip.IPv6Unspecified()} {
			l, err := slaListenTCP(dev, netip.AddrPortFrom(a, uint16(port)))
			if err != nil {
				errs = append(errs, err)
				continue
			}
			ls = append(ls, l)
		}
		if len(ls) == 0 {
			return nil, errors.Join(errs...)
		}
		var wg sync.WaitGroup
		for _, l := range ls {
			wg.Add(1)
			go func() {
				defer wg.Done()
				if err := e.accept(l); err != nil && !errors.Is(err, net.ErrClosed) {
					failed(err)
				}
			}()
		}
		return func() {
			for _, l := range ls {
				l.Close()
			}
			wg.Wait()
		}, nil
	}
}

// configure brings engine and sockets to a configuration; sockets that stay are not
// touched. An address that cannot be bound yet is tried again (run).
func (r *twampRun) configure(p *twampPlan) error {
	r.eng.configure(p)
	r.mu.Lock()
	defer r.mu.Unlock()
	var errs []error
	if r.control != nil && (p.server == nil || r.port != p.server.port()) {
		r.control.closeAll()
		r.control = nil
	}
	if p.server != nil {
		if r.control == nil {
			r.port = p.server.port()
			r.control = newVRFBinder("ip sla server twamp", p.server.bind(), r.eng.listen(r.port))
			errs = append(errs, r.control.sync())
		} else {
			r.control.set(p.server.bind())
		}
	}
	ports := p.ports()
	for port, b := range r.udp {
		if ports[port] == nil {
			b.closeAll()
			delete(r.udp, port)
		}
	}
	for port, devs := range ports {
		b := r.udp[port]
		if b == nil {
			b = newVRFBinder("ip sla responder twamp udp port "+strconv.Itoa(port), nil, r.eng.open(port))
			r.udp[port] = b
		}
		b.mu.Lock()
		b.want = devs
		b.mu.Unlock()
		errs = append(errs, b.sync())
	}
	return errors.Join(errs...)
}

// run follows the VRF devices, opens what could not be opened and forgets old sessions.
func (r *twampRun) run(ctx context.Context) error {
	t := time.NewTicker(2 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-t.C:
		}
		r.eng.sweep()
		r.mu.Lock()
		if r.control != nil {
			_ = r.control.sync()
		}
		for _, b := range r.udp {
			_ = b.sync()
		}
		r.mu.Unlock()
	}
}

func (r *twampRun) close() {
	r.mu.Lock()
	if r.control != nil {
		r.control.closeAll()
	}
	r.mu.Unlock()
	r.eng.close() // the last answers still need the reflector's sockets
	r.mu.Lock()
	for _, b := range r.udp {
		b.closeAll()
	}
	r.mu.Unlock()
}

func (r *twampRun) status() TWAMPStatus {
	st := r.eng.status()
	r.mu.Lock()
	defer r.mu.Unlock()
	state := func(port int, dev string) string {
		b := r.udp[port]
		if b == nil {
			return "not listening"
		}
		b.mu.Lock()
		defer b.mu.Unlock()
		if s := b.socks[dev]; s == nil {
			return "not listening"
		} else if s.err != "" {
			return s.err
		}
		return "listening"
	}
	if r.control != nil {
		r.eng.mu.Lock()
		p := r.eng.plan.server
		r.eng.mu.Unlock()
		if p != nil {
			st.Listeners = r.control.listeners(p.bind())
			st.Reflector = "listening"
			for _, d := range p.bind().devices() {
				if s := state(twampPort, d); s != "listening" {
					st.Reflector = s
				}
			}
		}
	}
	for i := range st.Light {
		l := &st.Light[i]
		if l.State = state(l.LocalPort, l.VRF); l.State == "listening" {
			l.State = "Active"
		}
	}
	return st
}

// twampUnit runs the server and the reflectors.
func (r *Router) twampUnit() *unit {
	const name = "ip-sla-twamp"
	u := &unit{name: name, class: classUpdate, deps: []string{"service-vrfs"},
		spec: func(c *Config) any {
			if c.TWAMP == nil {
				return nil
			}
			return newTWAMPPlan(c).comparable()
		}}
	apply := func(run *twampRun, c *Config) {
		p := newTWAMPPlan(c)
		if p.why != "" {
			slog.Warn("ip sla twamp: the server takes no clients", "why", p.why)
		}
		if err := run.configure(p); err != nil { // tried again every two seconds
			slog.Warn("ip sla twamp: a port is not open yet", "err", err)
		}
	}
	u.start = func(c *Config) error {
		run := &twampRun{eng: newTWAMPEngine(&twampPlan{}), udp: map[int]*vrfBinder{}}
		r.twamp.Store(run)
		r.onStop(name, func() { r.twamp.Store(nil); run.close() })
		apply(run, c)
		r.launch(name, name, run.run)
		return nil
	}
	u.update = func(_, c *Config) error {
		if run := r.twamp.Load(); run != nil {
			apply(run, c)
		}
		return nil
	}
	return u
}

// comparable is the plan in a form the reconciler can compare, the access list included.
func (p *twampPlan) comparable() any {
	acl := []string{}
	if p.acl != nil {
		for _, r := range p.acl.rules {
			acl = append(acl, strconv.FormatBool(r.permit)+" "+strconv.FormatBool(r.v6)+" "+strconv.FormatBool(r.any)+" "+r.p.String())
		}
	}
	return struct {
		Server    *TWAMPServer
		Responder TWAMPResponder
		Light     []TWAMPLight
		ACL       []string
		Why       string
	}{p.server, p.responder, p.light, acl, p.why}
}

func (r *Router) twampStatus() TWAMPStatus {
	run := r.twamp.Load()
	if run == nil {
		return TWAMPStatus{}
	}
	return run.status()
}
