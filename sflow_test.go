package main

import (
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func TestSFlowConfig(t *testing.T) {
	txt := `router-id 1.1.1.1
vrf definition mgmt
!
sflow collector-ip 192.0.2.9 vrf mgmt
sflow collector-port 6400
sflow sampling-rate 100
sflow counter-poll-interval 0
sflow max-sampled-size 96
sflow agent-ip 10.0.0.1
sflow data-source interface eth1
sflow data-source interface eth2
`
	c, err := parseIOS(txt)
	if err != nil {
		t.Fatal(err)
	}
	s := c.SFlow
	if s == nil || s.Collector != "192.0.2.9" || s.VRF != "mgmt" || s.port() != 6400 || s.rate() != 100 || s.poll() != 0 || s.header() != 96 ||
		s.AgentIP != "10.0.0.1" || len(s.Interfaces) != 2 || !s.active() {
		t.Fatalf("%+v", s)
	}
	out := renderIOS(c)
	for _, l := range strings.Split(strings.TrimSpace(txt[strings.Index(txt, "sflow"):]), "\n") {
		if !strings.Contains(out, l+"\n") {
			t.Errorf("render lacks %q\n%s", l, out)
		}
	}
	c2, err := parseIOS(out)
	if err != nil || renderIOS(c2) != out {
		t.Fatalf("round trip: %v\n%s", err, out)
	}
	d, _ := parseIOS("router-id 1.1.1.1\nsflow collector-ip 2001:db8::9\n")
	if d.SFlow.active() || d.SFlow.rate() != 4096 || d.SFlow.poll() != 20 || d.SFlow.header() != 128 {
		t.Errorf("defaults %+v (no data source: not active)", d.SFlow)
	}
	for _, bad := range []string{
		"sflow collector-ip 192.0.2.9 vrf nope\n",
		"sflow sampling-rate 0\n",
		"sflow max-sampled-size 20\n",
		"sflow counter-poll-interval 5000\n",
	} {
		if _, err := parseIOS("router-id 1.1.1.1\n" + bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestSFlowFilter(t *testing.T) {
	f := sflowFilter(100, 128)
	if len(f) != 7 || f[2][3] != 0xfffff000+56 || f[3] != [4]uint32{0x94, 0, 0, 100} || f[5][3] != 128 || f[6][3] != 0 {
		t.Fatalf("%v", f)
	}
	// jumps land on the drop
	if 1+1+int(f[1][1]) != 6 || 4+1+int(f[4][2]) != 6 {
		t.Fatalf("jump targets %v", f)
	}
	if g := sflowFilter(1, 64); len(g) != 4 || g[2][3] != 64 {
		t.Fatalf("rate 1: %v", g)
	}
}

// sflowDecoded is what the test decoder reads from a datagram.
type sflowDecoded struct {
	agent   netip.Addr
	seq     uint32
	flows   []sflowFlowDec
	ctrs    []sflowIfCounters
	samples int
}

type sflowFlowDec struct {
	seq, src, rate, pool, input, frameLen, stripped uint32
	hdr                                             []byte
}

func decodeSFlow(t *testing.T, b []byte) sflowDecoded {
	t.Helper()
	p := 0
	u32 := func() uint32 { v := binary.BigEndian.Uint32(b[p:]); p += 4; return v }
	u64 := func() uint64 { v := binary.BigEndian.Uint64(b[p:]); p += 8; return v }
	var d sflowDecoded
	if u32() != 5 {
		t.Fatal("version")
	}
	switch u32() {
	case 1:
		d.agent, _ = netip.AddrFromSlice(b[p : p+4])
		p += 4
	case 2:
		d.agent, _ = netip.AddrFromSlice(b[p : p+16])
		p += 16
	}
	u32()
	d.seq = u32()
	u32()
	d.samples = int(u32())
	for i := 0; i < d.samples; i++ {
		typ, l := u32(), int(u32())
		end := p + l
		switch typ {
		case 1:
			f := sflowFlowDec{seq: u32(), src: u32(), rate: u32(), pool: u32()}
			u32()
			f.input = u32()
			u32()
			if u32() != 1 || u32() != 1 {
				t.Fatal("record")
			}
			u32()
			if u32() != 1 {
				t.Fatal("header protocol")
			}
			f.frameLen, f.stripped = u32(), u32()
			hl := int(u32())
			f.hdr = b[p : p+hl]
			d.flows = append(d.flows, f)
		case 2:
			u32()
			u32()
			if u32() != 1 || u32() != 1 {
				t.Fatal("counter record")
			}
			u32()
			c := sflowIfCounters{Index: u32(), Type: u32(), Speed: u64(), Direction: u32(), Status: u32(), InOctets: u64()}
			c.InUcast = u32()
			p += 5 * 4
			c.OutOctets = u64()
			c.OutUcast = u32()
			d.ctrs = append(d.ctrs, c)
		}
		p = end
	}
	if p != len(b) {
		t.Fatalf("datagram length %d, decoded %d", len(b), p)
	}
	return d
}

func TestSFlowEncode(t *testing.T) {
	hdr := []byte{1, 2, 3, 4, 5} // padded to 8
	d := sflowDatagram(netip.MustParseAddr("10.0.0.1"), 7, 1000, [][]byte{
		sflowFlowSample(3, 2, 100, 300, 0, 1500, hdr),
		sflowCounterSample(1, sflowIfCounters{Index: 2, Type: 6, Speed: 1e9, InOctets: 1 << 40, InUcast: 9, OutOctets: 5, OutUcast: 4}),
	})
	got := decodeSFlow(t, d)
	if got.agent.String() != "10.0.0.1" || got.seq != 7 || len(got.flows) != 1 || len(got.ctrs) != 1 {
		t.Fatalf("%+v", got)
	}
	f := got.flows[0]
	if f.seq != 3 || f.src != 2 || f.rate != 100 || f.pool != 300 || f.input != 2 || f.frameLen != 1504 || f.stripped != 4 || string(f.hdr) != string(hdr) {
		t.Errorf("flow %+v", f)
	}
	if c := got.ctrs[0]; c.Index != 2 || c.Speed != 1e9 || c.InOctets != 1<<40 || c.InUcast != 9 || c.OutOctets != 5 || c.OutUcast != 4 {
		t.Errorf("counters %+v", c)
	}
	v6 := decodeSFlow(t, sflowDatagram(netip.MustParseAddr("2001:db8::1"), 1, 0, nil))
	if v6.agent.String() != "2001:db8::1" {
		t.Error("IPv6 agent")
	}
}

type fakeSFlowSrc struct{ ch chan []byte }

func (f *fakeSFlowSrc) Read() ([]byte, int, error) {
	b, ok := <-f.ch
	if !ok {
		return nil, 0, errors.New("closed")
	}
	return b, 1000, nil
}
func (f *fakeSFlowSrc) Close() error { defer func() { recover() }(); close(f.ch); return nil }

func TestSFlowAgent(t *testing.T) {
	ln, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Skip(err)
	}
	defer ln.Close()
	src := &fakeSFlowSrc{ch: make(chan []byte, 10)}
	a := &sflowAgent{
		open: func(iface string, rate, snap int) (sflowSource, error) {
			if iface == "bad0" {
				return nil, errors.New("no such device")
			}
			if rate != 10 || snap != 128 {
				t.Errorf("rate %d snap %d", rate, snap)
			}
			return src, nil
		},
		ifindex: func(string) uint32 { return 0 },
		dial:    func(c *SFlowConfig) (net.Conn, error) { return net.DialUDP("udp", nil, ln.LocalAddr().(*net.UDPAddr)) },
		counters: func(iface string) (sflowIfCounters, error) {
			return sflowIfCounters{Index: 42, Type: 6, InOctets: 1000, Status: 3}, nil
		},
	}
	c := &Config{SFlow: &SFlowConfig{Collector: "127.0.0.1", SamplingRate: 10, PollInterval: 1, AgentIP: "10.9.9.9", Interfaces: []string{"lo0x", "bad0"}}}
	a.configure(c)
	defer a.configure(&Config{})
	src.ch <- []byte("frame-one")
	src.ch <- []byte("frame-two")
	buf := make([]byte, 9000)
	var flows, ctrs int
	deadline := time.Now().Add(5 * time.Second)
	for (flows < 2 || ctrs < 1) && time.Now().Before(deadline) {
		ln.SetReadDeadline(deadline)
		n, err := ln.Read(buf)
		if err != nil {
			break
		}
		d := decodeSFlow(t, buf[:n])
		if d.agent.String() != "10.9.9.9" {
			t.Errorf("agent %s", d.agent)
		}
		for _, f := range d.flows {
			if f.rate != 10 || f.frameLen != 1004 || f.pool < 10*f.seq || !strings.HasPrefix(string(f.hdr), "frame-") {
				t.Errorf("flow %+v", f)
			}
		}
		flows += len(d.flows)
		for _, x := range d.ctrs {
			if x.Index != 42 || x.InOctets != 1000 {
				t.Errorf("counters %+v", x)
			}
		}
		ctrs += len(d.ctrs)
	}
	if flows != 2 || ctrs < 1 {
		t.Fatalf("flows %d counters %d", flows, ctrs)
	}
	st := a.status()
	if !st.Running || st.FlowSamples != 2 || st.Datagrams == 0 || len(st.Sources) != 2 || st.Sources[0].Error == "" || st.Sources[1].Samples != 2 {
		t.Errorf("status %+v", st)
	}
	a.configure(&Config{})
	if st := a.status(); st.Running {
		t.Error("still running")
	}
}

// A data source whose interface appears late, is recreated, or whose socket fails is
// sampled again, with the sample numbers going on.
func TestSFlowFollowsInterface(t *testing.T) {
	var opened []*fakeSFlowSrc
	index := uint32(0)
	a := &sflowAgent{
		open: func(string, int, int) (sflowSource, error) {
			if index == 0 {
				return nil, errors.New("no such device")
			}
			s := &fakeSFlowSrc{ch: make(chan []byte, 10)}
			opened = append(opened, s)
			return s, nil
		},
		ifindex:  func(string) uint32 { return index },
		dial:     func(*SFlowConfig) (net.Conn, error) { return nil, errors.New("none") },
		counters: func(string) (sflowIfCounters, error) { return sflowIfCounters{}, errors.New("none") },
	}
	a.configure(&Config{SFlow: &SFlowConfig{Collector: "127.0.0.1", SamplingRate: 10, Interfaces: []string{"lo0x"}}})
	defer a.configure(&Config{})
	// set changes the interface and waits until n sockets were opened
	set := func(idx uint32, n int) *fakeSFlowSrc {
		t.Helper()
		a.mu.Lock()
		index = idx
		a.mu.Unlock()
		var s *fakeSFlowSrc
		eventually(t, 5*time.Second, "socket opened", func() bool {
			a.mu.Lock()
			defer a.mu.Unlock()
			if len(opened) == n {
				s = opened[n-1]
			}
			return s != nil
		})
		return s
	}
	sample := func(s *fakeSFlowSrc, idx, want uint32) {
		t.Helper()
		s.ch <- []byte("frame")
		eventually(t, 5*time.Second, "sample counted", func() bool {
			x := a.status().Sources[0]
			return x.Samples == want && x.IfIndex == idx && x.Error == ""
		})
	}
	if x := a.status().Sources[0]; x.Error == "" {
		t.Fatalf("no error for a missing interface: %+v", x)
	}
	sample(set(7, 1), 7, 1) // it appears
	sample(set(8, 2), 8, 2) // it is deleted and created again
	a.mu.Lock()
	s := opened[1]
	a.mu.Unlock()
	s.Close() // its socket fails
	sample(set(8, 3), 8, 3)
}
