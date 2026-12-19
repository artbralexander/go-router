package main

import (
	"bytes"
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func ip4Pkt(src, dst [4]byte, proto byte, sport, dport uint16) []byte {
	b := make([]byte, 40)
	b[0], b[9] = 0x45, proto
	binary.BigEndian.PutUint16(b[2:], 40)
	copy(b[12:], src[:])
	copy(b[16:], dst[:])
	binary.BigEndian.PutUint16(b[20:], sport)
	binary.BigEndian.PutUint16(b[22:], dport)
	b[33] = 0x02 // SYN, for TCP
	return b
}

func ip6Pkt(proto byte, sport, dport uint16) []byte {
	b := make([]byte, 48)
	b[0], b[6] = 0x60, proto
	b[8], b[9], b[23] = 0x20, 0x01, 1
	b[24], b[25], b[39] = 0x20, 0x01, 2
	binary.BigEndian.PutUint16(b[40:], sport)
	binary.BigEndian.PutUint16(b[42:], dport)
	return b
}

func TestCapFilter(t *testing.T) {
	tcp := ip4Pkt([4]byte{10, 0, 0, 1}, [4]byte{10, 0, 0, 2}, 6, 40000, 22)
	udp6 := ip6Pkt(17, 5353, 53)
	cases := []struct {
		f          string
		tcp, udp6  bool
		arp, other bool
	}{
		{"any", true, true, true, true},
		{"", true, true, true, true},
		{"ip", true, false, false, false},
		{"ip6", false, true, false, false},
		{"arp", false, false, true, false},
		{"host 10.0.0.2", true, false, false, false},
		{"src host 10.0.0.2", false, false, false, false},
		{"dst host 10.0.0.2 and tcp", true, false, false, false},
		{"net 2001::/16", false, true, false, false},
		{"src net 10.0.0.0/8 dst port 22", true, false, false, false},
		{"port 53", false, true, false, false},
		{"src port 53", false, false, false, false},
		{"proto udp", false, true, false, false},
		{"proto 6", true, false, false, false},
	}
	arp := make([]byte, 28)
	binary.BigEndian.PutUint16(arp[2:], 0x0800)
	for _, c := range cases {
		f, err := parseCapFilter(c.f)
		if err != nil {
			t.Errorf("%q: %v", c.f, err)
			continue
		}
		if got := f.match(0x0800, tcp); got != c.tcp {
			t.Errorf("%q on tcp: %v", c.f, got)
		}
		if got := f.match(0x86dd, udp6); got != c.udp6 {
			t.Errorf("%q on udp6: %v", c.f, got)
		}
		if got := f.match(0x0806, arp); got != c.arp {
			t.Errorf("%q on arp: %v", c.f, got)
		}
		if got := f.match(0x88cc, []byte{1}); got != c.other {
			t.Errorf("%q on lldp: %v", c.f, got)
		}
		f.match(0x0800, []byte{0x45}) // truncated packets never panic
		f.match(0x86dd, []byte{0x60, 0})
	}
	for _, bad := range []string{"host", "host x", "net 10.0.0.1", "port 70000", "proto bogus", "src tcp", "tcpdump-ish ||"} {
		if _, err := parseCapFilter(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestCapSummaryAndPcap(t *testing.T) {
	tcp := ip4Pkt([4]byte{10, 0, 0, 1}, [4]byte{10, 0, 0, 2}, 6, 40000, 22)
	f := capFrame{Time: time.Unix(1000, 5000), Iface: "eth1", Etype: 0x0800, Hatype: 1, Addr: []byte{1, 2, 3, 4, 5, 6}, Data: tcp, OrigLen: 40}
	if s := f.summary(); s != "10.0.0.1:40000 > 10.0.0.2:22 TCP [S], length 40" {
		t.Errorf("summary %q", s)
	}
	echo := ip6Pkt(58, 0, 0)
	echo[40] = 128
	if s := (capFrame{Etype: 0x86dd, Data: echo, OrigLen: 48}).summary(); s != "2001::1 > 2001::2 ICMPv6 echo request, length 48" {
		t.Errorf("summary %q", s)
	}
	var buf bytes.Buffer
	if err := writePcap(&buf, []capFrame{f, {Time: time.Unix(1001, 0), Out: true, Etype: 0x86dd, Data: echo, OrigLen: 100}}, 1514); err != nil {
		t.Fatal(err)
	}
	b := buf.Bytes()
	if binary.LittleEndian.Uint32(b) != 0xa1b2c3d4 || binary.LittleEndian.Uint32(b[20:]) != 113 {
		t.Fatalf("header % x", b[:24])
	}
	r := b[24:]
	if binary.LittleEndian.Uint32(r[0:]) != 1000 || binary.LittleEndian.Uint32(r[4:]) != 5 || binary.LittleEndian.Uint32(r[8:]) != 56 ||
		binary.BigEndian.Uint16(r[16:]) != 0 || binary.BigEndian.Uint16(r[30:]) != 0x0800 {
		t.Errorf("record % x", r[:32])
	}
	r = r[16+56:]
	if binary.LittleEndian.Uint32(r[8:]) != 64 || binary.LittleEndian.Uint32(r[12:]) != 116 || binary.BigEndian.Uint16(r[16:]) != 4 {
		t.Errorf("second record % x", r[:32])
	}
}

// fakeCapSource yields queued frames, then blocks until closed.
type fakeCapSource struct {
	ch     chan capFrame
	closed chan struct{}
	once   sync.Once
}

func (f *fakeCapSource) Read() (capFrame, error) {
	select {
	case fr := <-f.ch:
		return fr, nil
	case <-f.closed:
		return capFrame{}, errors.New("closed")
	}
}
func (f *fakeCapSource) Close() error { f.once.Do(func() { close(f.closed) }); return nil }

func TestCaptureManager(t *testing.T) {
	m := &capManager{points: map[string]*CapPoint{}, now: time.Now}
	src := map[string]*fakeCapSource{}
	old := capOpen
	defer func() { capOpen = old }()
	capOpen = func(name string, snap int) (capSource, error) {
		if name == "broken" {
			return nil, errors.New("no permission")
		}
		s := &fakeCapSource{ch: make(chan capFrame, 100), closed: make(chan struct{})}
		src[name] = s
		return s, nil
	}
	exists := func(n string) bool { return n == "eth1" || n == "eth2" || n == "broken" }
	var exported []byte
	export := func(_ string, d []byte) error { exported = d; return nil }
	do := func(r CapRequest) (string, error) { return m.do(r, exists, export) }
	if _, err := do(CapRequest{Name: "c1", Action: "start"}); err == nil {
		t.Error("start of an undefined capture")
	}
	if _, err := do(CapRequest{Name: "c1", Action: "match", Match: "proto bogus"}); err == nil {
		t.Error("bad filter accepted")
	}
	if _, err := do(CapRequest{Name: "c1", Action: "start"}); err == nil || !strings.Contains(err.Error(), "no interface") {
		t.Errorf("start without interface: %v", err)
	}
	for _, r := range []CapRequest{
		{Name: "c1", Action: "interface", Interface: "eth1", Direction: "in"},
		{Name: "c1", Action: "interface", Interface: "eth2", Direction: "both"},
		{Name: "c1", Action: "match", Match: "tcp port 22"},
		{Name: "c1", Action: "limit", Packets: 2},
	} {
		if _, err := do(r); err != nil {
			t.Fatalf("%+v: %v", r, err)
		}
	}
	for _, bad := range []CapRequest{
		{Name: "c1", Action: "interface", Interface: "eth9", Direction: "in"},
		{Name: "c1", Action: "interface", Interface: "eth1", Direction: "sideways"},
		{Name: "c1", Action: "limit", Packets: 100001},
		{Name: "c1", Action: "limit", PacketLen: 10},
		{Name: "c1", Action: "limit"},
		{Name: "bad name!", Action: "match"},
		{Name: "c1", Action: "explode"},
	} {
		if _, err := do(bad); err == nil {
			t.Errorf("%+v accepted", bad)
		}
	}
	if _, err := do(CapRequest{Name: "c1", Action: "start"}); err != nil {
		t.Fatal(err)
	}
	if _, err := do(CapRequest{Name: "c1", Action: "match", Match: "any"}); err == nil {
		t.Error("changed while active")
	}
	ssh := ip4Pkt([4]byte{10, 0, 0, 1}, [4]byte{10, 0, 0, 2}, 6, 40000, 22)
	web := ip4Pkt([4]byte{10, 0, 0, 1}, [4]byte{10, 0, 0, 2}, 6, 40000, 80)
	src["eth1"].ch <- capFrame{Etype: 0x0800, Data: ssh, Out: true, Iface: "eth1"} // outbound: not wanted on eth1
	src["eth1"].ch <- capFrame{Etype: 0x0800, Data: web, Iface: "eth1"}            // filtered
	src["eth1"].ch <- capFrame{Etype: 0x0800, Data: ssh, Iface: "eth1"}
	src["eth2"].ch <- capFrame{Etype: 0x0800, Data: ssh, Out: true, Iface: "eth2"}
	deadline := time.Now().Add(5 * time.Second)
	for {
		ps := m.list()
		if ps[0].State == "inactive" {
			if ps[0].Captured != 2 || ps[0].StopReason != "packet limit" {
				t.Errorf("%+v", ps[0])
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("capture did not stop at its packet limit")
		}
		time.Sleep(10 * time.Millisecond)
	}
	lines, _ := m.buffer("c1", true)
	if len(lines) != 2 || !strings.Contains(lines[0].Summary, ":22 TCP") || lines[0].Hex == "" {
		t.Errorf("%+v", lines)
	}
	if _, err := do(CapRequest{Name: "c1", Action: "export", File: "/x"}); err != nil || len(exported) != 24+2*(16+56) {
		t.Errorf("export %v %d", err, len(exported))
	}
	// stop by hand, then delete
	do(CapRequest{Name: "c1", Action: "limit", Packets: 100})
	if _, err := do(CapRequest{Name: "c1", Action: "start"}); err != nil {
		t.Fatal(err)
	}
	if msg, err := do(CapRequest{Name: "c1", Action: "stop"}); err != nil || !strings.Contains(msg, "Stopped") {
		t.Errorf("stop %q %v", msg, err)
	}
	if _, err := do(CapRequest{Name: "c1", Action: "stop"}); err == nil {
		t.Error("stop of a stopped capture")
	}
	do(CapRequest{Name: "c1", Action: "clear"})
	if l, _ := m.buffer("c1", false); len(l) != 0 {
		t.Errorf("clear left %d", len(l))
	}
	// an interface that cannot be opened: nothing starts, nothing leaks
	do(CapRequest{Name: "c2", Action: "interface", Interface: "eth1", Direction: "both"})
	do(CapRequest{Name: "c2", Action: "interface", Interface: "broken", Direction: "both"})
	if _, err := do(CapRequest{Name: "c2", Action: "start"}); err == nil {
		t.Error("broken interface started")
	}
	select {
	case <-src["eth1"].closed:
	default:
		t.Error("the socket opened before the failure was not closed")
	}
	if _, err := do(CapRequest{Name: "c1", Action: "delete"}); err != nil || len(m.list()) != 1 {
		t.Errorf("delete %v %d", err, len(m.list()))
	}
}

func TestExportCapture(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "a.pcap")
	if err := exportCapture(p, []byte("x")); err != nil {
		t.Fatal(err)
	}
	if err := exportCapture(p, []byte("y")); err == nil {
		t.Error("an existing file was overwritten")
	}
	if b, _ := os.ReadFile(p); string(b) != "x" {
		t.Errorf("%q", b)
	}
	if err := exportCapture("rel.pcap", nil); err == nil {
		t.Error("relative path accepted")
	}
}

func TestCLICapture(t *testing.T) {
	old, oldMgr := capOpen, captures
	defer func() { capOpen, captures = old, oldMgr }()
	captures = &capManager{points: map[string]*CapPoint{}, now: time.Now}
	capOpen = func(string, int) (capSource, error) {
		return &fakeCapSource{ch: make(chan capFrame), closed: make(chan struct{})}, nil
	}
	c, out, _ := diagRig(t)
	wantLines(t, cliRun(t, c, out, "show monitor capture"), "No capture points")
	wantLines(t, cliRun(t, c, out, "monitor capture cap1 interface nosuch0 both"), "% no interface nosuch0")
	// interface-naming cisco (the VM image default): IOS names and kernel names both work
	oldExists := capIfaceExists
	defer func() { capIfaceExists = oldExists }()
	capIfaceExists = func(n string) bool { return n == "eth1" || n == "eth1.201" }
	c.cisco = true
	for _, name := range []string{"Gi0/0/1.201", "GigabitEthernet0/0/1.201", "eth1.201", "Gi0/0/1"} {
		wantLines(t, cliRun(t, c, out, "monitor capture names interface "+name+" both"), "")
	}
	got := captures.points["names"].Interfaces
	if len(got) != 2 || got[0].Name != "eth1.201" || got[1].Name != "eth1" {
		t.Fatalf("capture interfaces %+v, want eth1.201 and eth1", got)
	}
	cliRun(t, c, out, "monitor capture names delete")
	c.cisco = false
	wantLines(t, cliRun(t, c, out, "monitor capture cap1 match host 10.0.0.1 and port 22"), "")
	wantLines(t, cliRun(t, c, out, "monitor capture cap1 limit packets 50"), "")
	wantLines(t, cliRun(t, c, out, "show monitor capture cap1"), "Status Information for Capture cap1", "Filter: host 10.0.0.1 and port 22", "packets 50", "Status : Inactive")
	wantLines(t, cliRun(t, c, out, "monitor capture cap1 start"), "has no interface")
	wantLines(t, cliRun(t, c, out, "monitor capture cap1 match port x"), `% bad port "x"`)
	wantLines(t, cliRun(t, c, out, "show monitor capture cap1 buffer brief"), "")
	wantLines(t, cliRun(t, c, out, "show monitor capture nosuch"), "% no capture point nosuch")
	wantLines(t, cliRun(t, c, out, "monitor capture cap1 delete"), "")
	wantLines(t, cliRun(t, c, out, "show monitor capture"), "No capture points")
}
