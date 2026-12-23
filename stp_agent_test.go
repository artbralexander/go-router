package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeVHost is a fakeRHost whose kernel has port states per VLAN and carries SSTP frames.
type fakeVHost struct {
	*fakeRHost
	vmu    sync.Mutex
	vlans  map[string]map[int]int // port -> VLAN -> state
	sstp   map[string]*fakeSSTP
	drop   []bool
	flushV map[string]map[int]int
	bad    map[string]string // a moment in which a port let a VLAN through that the engine had not released
	others map[string]*fakeVHost
}

type fakeSSTP struct {
	h      *fakeVHost
	port   string
	in     chan swFrame
	closed bool
}

func newFakeVHost(name string, mac byte, vlans []int, ports ...string) *fakeVHost {
	h := &fakeVHost{fakeRHost: newFakeRHost(name, mac, ports...), vlans: map[string]map[int]int{}, sstp: map[string]*fakeSSTP{}, flushV: map[string]map[int]int{}, bad: map[string]string{}}
	for i := range h.ports {
		h.ports[i].State = "4"
	}
	for _, p := range ports {
		h.vlans[p] = map[int]int{}
		for _, v := range vlans {
			h.vlans[p][v] = kForwarding // as the kernel adds them
		}
	}
	return h
}

func (h *fakeVHost) SetState(port string, st int) error {
	h.vmu.Lock()
	if st == kForwarding && h.state(port) == -1 {
		for v, s := range h.vlans[port] {
			if s == kForwarding && v != 99 {
				h.bad[port] = fmt.Sprintf("forwards before VLAN %d blocks", v)
			}
		}
	}
	h.vmu.Unlock()
	h.fakeRHost.mu.Lock()
	for i := range h.ports {
		if h.ports[i].Name == port {
			h.ports[i].State = fmt.Sprint(st)
		}
	}
	h.fakeRHost.mu.Unlock()
	return h.fakeRHost.SetState(port, st)
}

func (h *fakeVHost) PortVLANs() (map[string][]vlanState, error) {
	h.vmu.Lock()
	defer h.vmu.Unlock()
	out := map[string][]vlanState{}
	for p, m := range h.vlans {
		out[p] = stateRanges(sortedKeysInt(m), func(v int) int { return m[v] })
	}
	return out, nil
}

func sortedKeysInt(m map[int]int) []int {
	var out []int
	for k := range m {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}

func (h *fakeVHost) SetVLANState(port string, s vlanState) error {
	h.vmu.Lock()
	defer h.vmu.Unlock()
	for v := s.From; v <= s.To; v++ {
		if _, ok := h.vlans[port][v]; !ok {
			return errors.New("no such VLAN on the port")
		}
		h.vlans[port][v] = s.State
	}
	return nil
}

func (h *fakeVHost) FlushVLANs(port string, vlans []int) error {
	h.vmu.Lock()
	defer h.vmu.Unlock()
	if h.flushV[port] == nil {
		h.flushV[port] = map[int]int{}
	}
	for _, v := range vlans {
		h.flushV[port][v]++
	}
	return nil
}

func (h *fakeVHost) DropSSTP(on bool) error {
	h.vmu.Lock()
	defer h.vmu.Unlock()
	h.drop = append(h.drop, on)
	return nil
}

func (h *fakeVHost) OpenSSTP(p rstpPortInfo) (sstpConn, error) {
	h.vmu.Lock()
	defer h.vmu.Unlock()
	c := &fakeSSTP{h: h, port: p.Name, in: make(chan swFrame, 256)}
	h.sstp[p.Name] = c
	return c, nil
}

func (c *fakeSSTP) Send(tag, vlan int, bpdu []byte) error {
	c.h.fakeRHost.mu.Lock()
	hn, pn, ok := strings.Cut(c.h.peer[c.port], "/")
	c.h.fakeRHost.mu.Unlock()
	if !ok {
		return nil
	}
	peer := c.h.others[hn]
	peer.vmu.Lock()
	defer peer.vmu.Unlock()
	if to := peer.sstp[pn]; to != nil && !to.closed {
		select {
		case to.in <- swFrame{tag: tag, vlan: vlan, bpdu: slices.Clone(bpdu)}:
		default:
		}
	}
	return nil
}

func (c *fakeSSTP) Recv() (int, int, []byte, error) {
	f, ok := <-c.in
	if !ok {
		return 0, 0, nil, errors.New("closed")
	}
	return f.tag, f.vlan, f.bpdu, nil
}

func (c *fakeSSTP) Close() error {
	c.h.vmu.Lock()
	defer c.h.vmu.Unlock()
	if !c.closed {
		c.closed = true
		close(c.in)
	}
	return nil
}

func (h *fakeVHost) vlan(port string, v int) int {
	h.vmu.Lock()
	defer h.vmu.Unlock()
	return h.vlans[port][v]
}

func stpTestConfig(t *testing.T, text string) *Config {
	t.Helper()
	c, err := parseIOS("router-id 1.1.1.1\n" + text + "\nend\n")
	if err != nil {
		t.Fatal(err)
	}
	return c
}

const stpTrunks = "vlan 10\nvlan 20\ninterface eth1\n switchport\n switchport mode trunk\ninterface eth2\n switchport\n switchport mode trunk\n"

// stpAgents joins two switches by two trunks.
func stpAgents(t *testing.T, ta, tb string, vlans []int) (a, b *fakeVHost, ra, rb *RSTP, ctx context.Context) {
	a, b = newFakeVHost("a", 1, vlans, "eth1", "eth2"), newFakeVHost("b", 2, vlans, "eth1", "eth2")
	for _, h := range []*fakeVHost{a, b} {
		h.hosts, h.others = map[string]*fakeRHost{"a": a.fakeRHost, "b": b.fakeRHost}, map[string]*fakeVHost{"a": a, "b": b}
	}
	for _, p := range []string{"eth1", "eth2"} {
		a.peer[p], b.peer[p] = "b/"+p, "a/"+p
	}
	ra, rb = newRSTP(stpTestConfig(t, ta), a), newRSTP(stpTestConfig(t, tb), b)
	ra.tick, rb.tick = 20*time.Millisecond, 20*time.Millisecond
	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	for _, r := range []*RSTP{ra, rb} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := r.Run(ctx); err != nil {
				t.Error(err)
			}
		}()
	}
	t.Cleanup(func() { cancel(); wg.Wait() })
	return a, b, ra, rb, ctx
}

func TestSTPAgentMST(t *testing.T) {
	t.Parallel()
	region := "spanning-tree mode mst\nspanning-tree mst configuration\n name r\n instance 1 vlan 10\n instance 2 vlan 20\n"
	a, b, ra, rb, ctx := stpAgents(t, region+"spanning-tree mst 0-2 priority 4096\n"+stpTrunks, region+stpTrunks, []int{1, 10, 20})
	// one tree: eth1 forwards, eth2 is the alternate port in every instance
	rstpWait(t, "convergence", func() bool {
		return b.vlan("eth1", 1) == kForwarding && b.vlan("eth1", 10) == kForwarding && b.vlan("eth1", 20) == kForwarding && a.vlan("eth2", 10) == kForwarding &&
			b.vlan("eth2", 1) == kBlocking && b.vlan("eth2", 10) == kBlocking && b.vlan("eth2", 20) == kBlocking && rb.STP().Mode == "mst"
	})
	for _, v := range []int{1, 10, 20} {
		if b.vlan("eth2", v) != kBlocking {
			t.Errorf("VLAN %d on b's eth2 is %d", v, b.vlan("eth2", v))
		}
	}
	if b.state("eth2") != kForwarding {
		t.Error("the port state itself must forward: the VLANs decide")
	}
	for n, h := range map[string]*fakeVHost{"a": a, "b": b} {
		if len(h.bad) != 0 {
			t.Errorf("%s: %v", n, h.bad)
		}
	}
	if st := rb.STP(); st.Mode != "mst" || len(st.Instances) != 3 || st.Region == nil || st.Region.Name != "r" || st.Instances[1].RootPort != "eth1" {
		t.Errorf("%+v", st)
	}
	// instance 2 moves to the other link; nothing else changes
	rb.reconfigure(ctx, stpTestConfig(t, region+strings.Replace(stpTrunks, "interface eth2\n switchport\n", "interface eth2\n switchport\n spanning-tree mst 2 cost 10\n", 1)))
	rstpWait(t, "instance 2 on eth2", func() bool { return b.vlan("eth2", 20) == kForwarding && b.vlan("eth1", 20) == kBlocking })
	if b.vlan("eth1", 10) != kForwarding || b.vlan("eth2", 10) != kBlocking {
		t.Error("instance 1 moved too")
	}
	// VLAN 10 moves into instance 2 on both
	moved := strings.Replace(region, " instance 1 vlan 10\n instance 2 vlan 20\n", " instance 2 vlan 10,20\n", 1)
	ra.reconfigure(ctx, stpTestConfig(t, moved+"spanning-tree mst 0,2 priority 4096\n"+stpTrunks))
	rb.reconfigure(ctx, stpTestConfig(t, moved+strings.Replace(stpTrunks, "interface eth2\n switchport\n", "interface eth2\n switchport\n spanning-tree mst 2 cost 10\n", 1)))
	rstpWait(t, "VLAN 10 on eth2", func() bool {
		return b.vlan("eth2", 10) == kForwarding && b.vlan("eth1", 10) == kBlocking && b.vlan("eth1", 1) == kForwarding
	})
	// the kernel changes states behind the agent's back
	b.vmu.Lock()
	b.vlans["eth2"][1] = kForwarding // an added VLAN forwards
	b.vmu.Unlock()
	b.fakeRHost.mu.Lock()
	b.ports[0].State = "4" // a link that bounced between two looks
	b.fakeRHost.mu.Unlock()
	rstpWait(t, "correction", func() bool { return b.vlan("eth2", 1) == kBlocking && b.state("eth1") == kForwarding })
	ra.DetectProtocols("")
	// a cable is pulled
	b.setUp("eth2", false)
	a.setUp("eth2", false)
	rstpWait(t, "failover", func() bool { return b.vlan("eth1", 10) == kForwarding && b.vlan("eth1", 20) == kForwarding })
}

func TestSTPAgentRapidPVST(t *testing.T) {
	t.Parallel()
	mode := "spanning-tree mode rapid-pvst\nspanning-tree extend system-id\n"
	// VLAN 98 is on the trunks and in no switch: it blocks. VLAN 30 has no tree on b
	a, b, _, rb, ctx := stpAgents(t, mode+"spanning-tree vlan 1,10 root primary\n"+stpTrunks, mode+"no spanning-tree vlan 30\nspanning-tree vlan 20 priority 4096\nvlan 30\n"+stpTrunks, []int{1, 10, 20, 30, 98})
	rstpWait(t, "convergence", func() bool {
		return b.vlan("eth1", 10) == kForwarding && a.vlan("eth1", 20) == kForwarding && a.vlan("eth2", 20) == kBlocking && b.vlan("eth2", 10) == kBlocking && b.vlan("eth2", 1) == kBlocking
	})
	if b.vlan("eth2", 30) != kForwarding || b.vlan("eth1", 98) != kBlocking || a.vlan("eth1", 30) != kBlocking {
		t.Errorf("VLAN 30 %d on b, %d on a, VLAN 98 %d", b.vlan("eth2", 30), a.vlan("eth1", 30), b.vlan("eth1", 98))
	}
	st := rb.STP()
	if st.Mode != "rapid-pvst" || len(st.Instances) != 3 || st.NoTree != "30" || st.Instances[2].RootID != st.Instances[2].BridgeID {
		t.Errorf("%+v", st)
	}
	a.vmu.Lock()
	if !slices.Equal(a.drop, []bool{true}) {
		t.Errorf("SSTP drop %v", a.drop)
	}
	a.vmu.Unlock()
	// a VLAN's priority changes in place
	rb.reconfigure(ctx, stpTestConfig(t, mode+"no spanning-tree vlan 30\nspanning-tree vlan 10,20 priority 4096\nvlan 30\n"+stpTrunks))
	rstpWait(t, "VLAN 10 with b as root", func() bool { return a.vlan("eth2", 10) == kBlocking && b.vlan("eth2", 10) == kForwarding })
}

func TestSTPAgentErrDisable(t *testing.T) {
	h := newFakeRHost("a", 1, "eth1", "eth2")
	r := newRSTP(stpTestConfig(t, "spanning-tree mode rstp\ninterface eth2\n switchport\n spanning-tree portfast\n spanning-tree bpduguard enable\n"), h)
	r.tick = 10 * time.Millisecond
	saved := errDisabled
	defer func() { errDisabled = saved }()
	downs := 0 // times the link was taken down
	errDisabled = newErrDisable(func(p string, up bool) error {
		h.mu.Lock()
		defer h.mu.Unlock()
		for i := range h.ports {
			if h.ports[i].Name == p {
				h.ports[i].Up = up
			}
		}
		if !up {
			downs++
		}
		return nil
	})
	errDisabled.onRecover(errBPDU, r.Recover)
	downsNow := func() int { h.mu.Lock(); defer h.mu.Unlock(); return downs }
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- r.Run(ctx) }()
	defer func() { cancel(); <-done }()
	bpdu := func() {
		h.mu.Lock()
		c := h.conns["eth2"]
		h.mu.Unlock()
		c.in <- EncodeBPDU(&BPDU{Type: bpduRST, Version: 2, Flags: 0x0c, Root: makeBridgeID(4096, swMAC(9)), Bridge: makeBridgeID(4096, swMAC(9)), Port: 1, MaxAge: 20 << 8, Hello: 2 << 8, Fwd: 15 << 8})
	}
	for n := 1; n <= 2; n++ { // a port that recovers and hears a BPDU goes down again
		rstpWait(t, "edge port", func() bool { return h.state("eth2") == kForwarding })
		bpdu()
		rstpWait(t, "BPDU guard", func() bool {
			return downsNow() == n && errDisabled.has("eth2", errBPDU) && h.state("eth2") == kDisabled
		})
		time.Sleep(50 * time.Millisecond)
		if d := downsNow(); d != n {
			t.Errorf("link taken down %d times, want %d", d, n)
		}
		if st := r.STP(); !slices.Equal(st.errDisabled(), []string{"eth2"}) {
			t.Errorf("shown as err-disabled: %v", st.errDisabled())
		}
		if n == 1 {
			if err := errDisabled.recover("eth2", true, "test", func(string, time.Time) bool { return true }); err != nil {
				t.Fatal(err)
			}
		}
	}
	// the guard stays on the port: a change of something else does not bring it back
	guard := "spanning-tree mode rstp\ninterface eth2\n switchport\n spanning-tree portfast\n"
	r.reconfigure(ctx, stpTestConfig(t, "spanning-tree priority 4096\n"+guard+" spanning-tree bpduguard enable\n"))
	if !errDisabled.has("eth2", errBPDU) {
		t.Error("released although BPDU guard is still configured")
	}
	r.reconfigure(ctx, stpTestConfig(t, guard))
	rstpWait(t, "forwarding without the guard", func() bool { return h.state("eth2") == kForwarding && !errDisabled.has("eth2", errBPDU) })
}

// port settings of mode rstp follow the configuration without a restart of the tree
func TestRSTPAgentReconfigure(t *testing.T) {
	h := newFakeRHost("a", 1, "eth1", "eth2")
	text := "spanning-tree mode rstp\ninterface eth1\n switchport\ninterface eth2\n switchport\n"
	r := newRSTP(stpTestConfig(t, text), h)
	r.tick = 10 * time.Millisecond
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- r.Run(ctx) }()
	defer func() { cancel(); <-done }()
	rstpWait(t, "forwarding", func() bool { return h.state("eth1") == kForwarding })
	r.reconfigure(ctx, stpTestConfig(t, "spanning-tree priority 4096\n"+text+" spanning-tree cost 7\n spanning-tree portfast\n"))
	st := r.Status()
	if !strings.HasPrefix(st.BridgeID, "1000.") || st.Ports[1].Cost != 7 || !st.Ports[1].Edge || h.state("eth1") != kForwarding {
		t.Errorf("%+v", st)
	}
	// a bounce between two looks leaves the kernel's port blocking
	h.mu.Lock()
	h.ports[0].State, h.states["eth1"] = "4", kBlocking
	h.mu.Unlock()
	rstpWait(t, "correction", func() bool { return h.state("eth1") == kForwarding })
}

// ---------------------------------------------------------------- the kernel's messages

func TestSTPNetlinkMessages(t *testing.T) {
	// as "bridge vlan set dev IF vid 10-19 state blocking" sends it (little endian)
	b := vlanStateBody(7, vlanState{10, 19, kBlocking})
	want := "0700000007000000" + "1c000180" + "0800010040000a00" + "0600020013000000" + "0500030004000000"
	if got := hex.EncodeToString(b); got != want {
		t.Errorf("RTM_NEWVLAN %s\nwant        %s", got, want)
	}
	if got, want := hex.EncodeToString(vlanStateBody(7, vlanState{10, 10, kForwarding})), "0700000007000000"+"14000180"+"0800010040000a00"+"0500030003000000"; got != want {
		t.Errorf("one VLAN %s\nwant     %s", got, want)
	}
	if got, want := hex.EncodeToString(portStateBody(7, kForwarding)), "07000000070000000000000000000000"+"0c000c80"+"0500010003000000"; got != want {
		t.Errorf("RTM_SETLINK %s\nwant        %s", got, want)
	}
	if got, want := hex.EncodeToString(fdbFlushBody(7, 10)), "070000000700000000000400"+"060005000a000000"+"0800080007000000"+"06001000c0000000"+"0500110010000000"; got != want {
		t.Errorf("RTM_DELNEIGH %s\nwant         %s", got, want)
	}
	idx, l := parseVLANStates(append(b, vlanStateBody(7, vlanState{30, 30, kForwarding})[8:]...))
	if idx != 7 || !slices.Equal(l, []vlanState{{10, 19, kBlocking}, {30, 30, kForwarding}}) {
		t.Errorf("%d %v", idx, l)
	}
	for i := range len(b) {
		parseVLANStates(b[:i])
	}
	if r := stateRanges([]int{1, 2, 3, 5, 6}, func(v int) int { return map[bool]int{true: 3, false: 4}[v < 3] }); !slices.Equal(r, []vlanState{{1, 2, 3}, {3, 3, 4}, {5, 6, 4}}) {
		t.Error(r)
	}
	if s := sstpDropScript(true); !strings.Contains(s, `meta ibrname "sw0" ether daddr 01:00:0c:cc:cc:cd drop`) || strings.Contains(sstpDropScript(false), "chain") {
		t.Error(s)
	}
	// the filter lets exactly the SSTP group through
	run := func(f []byte) bool {
		a := uint32(0)
		for pc := 0; ; pc++ {
			switch x := sstpFilterProg[pc]; x[0] {
			case 0x20:
				a = uint32(f[x[3]])<<24 | uint32(f[x[3]+1])<<16 | uint32(f[x[3]+2])<<8 | uint32(f[x[3]+3])
			case 0x28:
				a = uint32(f[x[3]])<<8 | uint32(f[x[3]+1])
			case 0x15:
				if a == x[3] {
					pc += int(x[1])
				} else {
					pc += int(x[2])
				}
			case 0x06:
				return x[3] != 0
			}
		}
	}
	f := encodeSSTP(swMAC(1), 0, 1, make([]byte, 36))
	if !run(f) || run(bytes.Replace(f, []byte{0xcc, 0xcd}, []byte{0xcc, 0xcc}, 1)) || run(EncodeBPDUFrame(swMAC(1), make([]byte, 35))) {
		t.Error("SSTP socket filter")
	}
}
