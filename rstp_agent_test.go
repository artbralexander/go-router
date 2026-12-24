package main

import (
	"context"
	"errors"
	"strconv"
	"sync"
	"testing"
	"time"
)

// a fake kernel for the agent: ports, link state, port states, and BPDU "cables"

type fakeRHost struct {
	mu      sync.Mutex
	userSTP bool
	mac     [6]byte
	ports   []rstpPortInfo
	states  map[string]int
	flushed map[string]int
	stall   chan struct{} // not nil: reading the ports waits until it is closed
	conns   map[string]*fakeRConn
	peer    map[string]string // port -> "host/port" key of the other end
	hosts   map[string]*fakeRHost
	name    string
}

type fakeRConn struct {
	h      *fakeRHost
	port   string
	in     chan []byte
	got    uint64 // BPDUs that arrived
	closed bool
}

func newFakeRHost(name string, mac byte, ports ...string) *fakeRHost {
	h := &fakeRHost{userSTP: true, mac: [6]byte{2, 0, 0, 0, 0, mac}, states: map[string]int{}, flushed: map[string]int{}, conns: map[string]*fakeRConn{}, name: name, hosts: map[string]*fakeRHost{}, peer: map[string]string{}}
	for i, p := range ports {
		h.ports = append(h.ports, rstpPortInfo{Name: p, No: i + 1, Up: true, Speed: 1000, Full: true})
	}
	return h
}

func (h *fakeRHost) BridgeMAC() ([6]byte, error) { return h.mac, nil }
func (h *fakeRHost) UserSTP() bool               { return h.userSTP }
func (h *fakeRHost) Ports() ([]rstpPortInfo, error) {
	h.mu.Lock()
	stall := h.stall
	h.mu.Unlock()
	if stall != nil {
		<-stall
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]rstpPortInfo(nil), h.ports...), nil
}
func (h *fakeRHost) Open(p rstpPortInfo) (rstpConn, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	c := &fakeRConn{h: h, port: p.Name, in: make(chan []byte, 64)}
	h.conns[p.Name] = c
	return c, nil
}
func (h *fakeRHost) SetState(port string, st int) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.states[port] = st
	return nil
}
func (h *fakeRHost) Flush(port string) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.flushed[port]++
	return nil
}
func (h *fakeRHost) state(port string) int {
	h.mu.Lock()
	defer h.mu.Unlock()
	if v, ok := h.states[port]; ok {
		return v
	}
	return -1
}
func (h *fakeRHost) setUp(port string, up bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	for i := range h.ports {
		if h.ports[i].Name == port {
			h.ports[i].Up = up
		}
	}
}

func (c *fakeRConn) Send(b []byte) error {
	c.h.mu.Lock()
	key := c.h.peer[c.port]
	c.h.mu.Unlock()
	if key == "" {
		return nil
	}
	var hn, pn string
	for i := range key {
		if key[i] == '/' {
			hn, pn = key[:i], key[i+1:]
		}
	}
	ph := c.h.hosts[hn]
	ph.mu.Lock()
	defer ph.mu.Unlock() // the other end may be closed at any time
	if pc := ph.conns[pn]; pc != nil && !pc.closed {
		select {
		case pc.in <- append([]byte(nil), b...):
			pc.got++
		default:
		}
	}
	return nil
}
func (c *fakeRConn) Recv() ([]byte, error) {
	b, ok := <-c.in
	if !ok {
		return nil, errors.New("closed")
	}
	return b, nil
}
func (c *fakeRConn) Close() error {
	c.h.mu.Lock()
	defer c.h.mu.Unlock()
	if !c.closed {
		c.closed = true
		close(c.in)
	}
	return nil
}

func rstpTestConfig(prio int) *Config {
	cfg, err := parseIOS("router-id 1.1.1.1\nspanning-tree mode rstp\nspanning-tree priority " + strconv.Itoa(prio) + "\ninterface eth1\n switchport\ninterface eth2\n switchport\n spanning-tree portfast\nend\n")
	if err != nil {
		panic(err)
	}
	return cfg
}

func rstpWait(t *testing.T, what string, cond func() bool) {
	t.Helper()
	for i := 0; i < 300; i++ {
		if cond() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

func TestRSTPAgentTwoSwitches(t *testing.T) {
	a := newFakeRHost("a", 1, "eth1", "eth2")
	b := newFakeRHost("b", 2, "eth1")
	a.hosts, b.hosts = map[string]*fakeRHost{"a": a, "b": b}, map[string]*fakeRHost{"a": a, "b": b}
	a.peer["eth1"], b.peer["eth1"] = "b/eth1", "a/eth1"
	ra, rb := newRSTP(rstpTestConfig(4096), a), newRSTP(rstpTestConfig(32768), b)
	ra.tick, rb.tick = 20*time.Millisecond, 20*time.Millisecond
	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	for _, r := range []*RSTP{ra, rb} {
		wg.Add(1)
		go func(r *RSTP) { defer wg.Done(); r.Run(ctx) }(r)
	}
	defer func() { cancel(); wg.Wait() }()

	rstpWait(t, "both ends forwarding", func() bool { return a.state("eth1") == kForwarding && b.state("eth1") == kForwarding })
	// the portfast port forwards at once
	rstpWait(t, "edge port forwarding", func() bool { return a.state("eth2") == kForwarding })
	st := rb.Status()
	if st == nil || st.RootPort != "eth1" || st.RootID != ra.Status().BridgeID {
		t.Fatalf("B status %+v", st)
	}
	if ps := ra.Status().Ports; len(ps) != 2 || !ps[1].Edge {
		t.Errorf("A ports %+v", ps)
	}
	// the cable is pulled
	a.setUp("eth1", false)
	rstpWait(t, "A's port disabled", func() bool { return a.state("eth1") == kDisabled })
	// a port leaves the bridge
	a.mu.Lock()
	a.ports = a.ports[:1]
	a.mu.Unlock()
	rstpWait(t, "port removed", func() bool { return len(ra.Status().Ports) == 1 })
}

// The kernel does not answer questions about the ports while an interface comes up slowly.
// The hellos go on: the neighbor must not take the root for dead.
func TestRSTPAgentHellosWhileKernelBusy(t *testing.T) {
	a := newFakeRHost("a", 1, "eth1", "eth2")
	b := newFakeRHost("b", 2, "eth1")
	a.hosts, b.hosts = map[string]*fakeRHost{"a": a, "b": b}, map[string]*fakeRHost{"a": a, "b": b}
	a.peer["eth1"], b.peer["eth1"] = "b/eth1", "a/eth1"
	ra, rb := newRSTP(rstpTestConfig(4096), a), newRSTP(rstpTestConfig(32768), b)
	ra.tick, rb.tick = 20*time.Millisecond, 20*time.Millisecond
	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	for _, r := range []*RSTP{ra, rb} {
		wg.Add(1)
		go func(r *RSTP) { defer wg.Done(); r.Run(ctx) }(r)
	}
	defer func() { cancel(); wg.Wait() }()
	rstpWait(t, "both ends forwarding", func() bool { return a.state("eth1") == kForwarding && b.state("eth1") == kForwarding })

	stall := make(chan struct{})
	a.mu.Lock()
	a.stall = stall
	a.mu.Unlock()
	defer close(stall) // runs before the wait for the agents
	hellos := func() uint64 {
		b.mu.Lock()
		defer b.mu.Unlock()
		return b.conns["eth1"].got
	}
	// information lives for three hellos of two ticks: count twice that
	start := hellos()
	rstpWait(t, "hellos while the kernel is busy", func() bool { return hellos() >= start+6 })
	if st := rb.Status(); st.RootPort != "eth1" {
		t.Errorf("B took the root for dead: %+v", st)
	}
}

func TestRSTPAgentKernelRefusesUserSTP(t *testing.T) {
	h := newFakeRHost("a", 1, "eth1")
	h.userSTP = false
	r := newRSTP(rstpTestConfig(4096), h)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- r.Run(ctx) }()
	time.Sleep(50 * time.Millisecond)
	if r.Status() != nil {
		t.Error("engine started although the kernel did not hand over BPDUs")
	}
	select {
	case <-done:
		t.Fatal("Run returned early: main would treat that as a failure")
	default:
	}
	cancel()
	if err := <-done; err != nil {
		t.Error(err)
	}
	if h.state("eth1") != -1 {
		t.Error("touched port states without owning the spanning tree")
	}
}

func TestRSTPConfFrom(t *testing.T) {
	cfg, err := parseIOS("router-id 1.1.1.1\nspanning-tree mode rstp\nspanning-tree priority 8192\nspanning-tree hello-time 1\nspanning-tree forward-time 10\nspanning-tree max-age 12\n" +
		"interface eth1\n switchport\n spanning-tree portfast\n spanning-tree bpduguard enable\n spanning-tree guard root\n spanning-tree cost 777\n spanning-tree port-priority 64\nend\n")
	if err != nil {
		t.Fatal(err)
	}
	c := rstpConfFrom(cfg.L2)
	if c.Priority != 8192 || c.Hello != 1 || c.Fwd != 10 || c.MaxAge != 12 || c.TxHold != 6 {
		t.Errorf("%+v", c)
	}
	pc := rstpPortConfFrom(cfg.L2, rstpPortInfo{Name: "eth1", No: 5})
	if pc.No != 5 || !pc.AdminEdge || !pc.BPDUGuard || !pc.RootGuard || pc.Cost != 777 || pc.Priority != 64 {
		t.Errorf("%+v", pc)
	}
	if pc := rstpPortConfFrom(cfg.L2, rstpPortInfo{Name: "other", No: 6}); pc.AdminEdge || pc.No != 6 {
		t.Errorf("unconfigured port %+v", pc)
	}
}

func TestParseMAC6(t *testing.T) {
	if m, err := parseMAC6("02:00:0a:0b:0c:0d"); err != nil || m != [6]byte{2, 0, 10, 11, 12, 13} {
		t.Errorf("%v %v", m, err)
	}
	for _, bad := range []string{"", "02:00", "zz:00:00:00:00:00", "1:2:3:4:5:6:7"} {
		if _, err := parseMAC6(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

// A device that is deleted, recreated and back in the bridge between two looks at the port
// list is a new port: its BPDU socket was bound to the old device.
func TestRSTPAgentRecreatedPort(t *testing.T) {
	a := newFakeRHost("a", 1, "eth1", "eth2")
	b := newFakeRHost("b", 2, "eth1")
	a.hosts, b.hosts = map[string]*fakeRHost{"a": a, "b": b}, map[string]*fakeRHost{"a": a, "b": b}
	a.peer["eth1"], b.peer["eth1"] = "b/eth1", "a/eth1"
	a.ports[0].Index, a.ports[1].Index, b.ports[0].Index = 4, 5, 6
	ra, rb := newRSTP(rstpTestConfig(4096), a), newRSTP(rstpTestConfig(32768), b)
	ra.tick, rb.tick = 20*time.Millisecond, 20*time.Millisecond
	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	for _, r := range []*RSTP{ra, rb} {
		wg.Add(1)
		go func(r *RSTP) { defer wg.Done(); r.Run(ctx) }(r)
	}
	defer func() { cancel(); wg.Wait() }()
	rstpWait(t, "both ends forwarding", func() bool { return a.state("eth1") == kForwarding && b.state("eth1") == kForwarding })

	b.mu.Lock()
	old := b.conns["eth1"]
	b.ports[0].Index, b.states["eth1"] = 9, kDisabled
	b.mu.Unlock()
	rstpWait(t, "a new socket", func() bool {
		b.mu.Lock()
		defer b.mu.Unlock()
		return b.conns["eth1"] != old && old.closed
	})
	rstpWait(t, "the new port forwarding", func() bool { return b.state("eth1") == kForwarding })
	if st := rb.Status(); len(st.Ports) != 1 || st.RootPort != "eth1" {
		t.Errorf("status %+v", st)
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.conns["eth2"].closed {
		t.Error("another port was opened again")
	}
}
