package main

import (
	"errors"
	"fmt"
	"math/rand"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"testing"
)

const swHead = "router-id 192.0.2.1\n"

// iosAgain checks that rendering and parsing give the configuration back.
func iosAgain(t testing.TB, c *Config) string {
	t.Helper()
	text := renderIOS(c)
	c2 := mustIOS(t, text)
	if !reflect.DeepEqual(c, c2) {
		t.Fatalf("round trip changed the configuration:\n%s\n----\n%s", text, renderIOS(c2))
	}
	return text
}

const spanTestConfig = `router-id 192.0.2.1
vrf definition mgmt
!
vlan 10
!
interface eth1
 switchport mode access
 switchport access vlan 10
!
interface eth2
 switchport mode trunk
 switchport trunk allowed vlan 10,20
!
monitor session 1 description to the IDS
monitor session 1 source interface eth1
monitor session 1 source interface eth2 rx
monitor session 1 destination interface eth8
monitor session 1 destination interface eth9 encapsulation replicate
monitor session 2 source vlan 10 rx
monitor session 2 source vlan 20 tx
monitor session 2 destination interface eth7
monitor session 3 type erspan-source
 description to the collector
 source interface eth2
 filter vlan 20
 destination
  erspan-id 101
  vrf mgmt
  ip address 192.0.2.9
  ip ttl 64
  ip dscp 8
  mtu 128
  origin ip address 192.0.2.1
 no shutdown
!
monitor session 4 type erspan-destination
 destination interface eth6
 source
  erspan-id 102
  ip address 192.0.2.1
!
`

func TestMonitorIOS(t *testing.T) {
	c := mustIOS(t, spanTestConfig)
	text := iosAgain(t, c)
	for _, l := range []string{"monitor session 1 source interface eth2 rx\n", "monitor session 1 destination interface eth9 encapsulation replicate\n",
		"monitor session 3 type erspan-source\n", " no shutdown\n", "  mtu 128\n", " source\n  erspan-id 102\n"} {
		if !strings.Contains(text, l) {
			t.Errorf("%q is missing in\n%s", l, text)
		}
	}
	if len(c.MonitorSessions) != 4 || c.MonitorSessions[3].NoShutdown || !c.MonitorSessions[2].NoShutdown {
		t.Fatalf("%+v", c.MonitorSessions)
	}
}

func TestMonitorValidation(t *testing.T) {
	for _, x := range []struct{ lines, want string }{
		{"monitor session 1 source interface eth1\nmonitor session 1 source vlan 10\n", "not both"},
		{"monitor session 1 destination interface eth1\nmonitor session 2 destination interface eth1\n", "already a destination"},
		{"monitor session 1 source interface eth1\nmonitor session 2 destination interface eth1\n", "is the destination of session 2"},
		{"interface eth1\n ip address 192.0.2.1/24\nmonitor session 1 destination interface eth1\n", "has an IP address"},
		{"interface eth1\n switchport mode access\nmonitor session 1 destination interface eth1\n", "is a switch port"},
		{"monitor session 1 source interface Loopback1\n", "loopback"},
		{"monitor session 1 source vlan 10\nmonitor session 1 filter vlan 10\n", "filter vlan belongs"},
		{"monitor session 1 type erspan-source\n destination\n  vrf nope\n", "not defined"},
		{"monitor session 1 type erspan-source\n destination\n  ip address 224.0.0.1\n", "unicast"},
	} {
		if _, err := parseIOS(swHead + x.lines); err == nil || !strings.Contains(err.Error(), x.want) {
			t.Errorf("%q: %v, want %q", x.lines, err, x.want)
		}
	}
}

type fakeIP struct {
	calls []string
	fail  string
}

func (f *fakeIP) run(args ...string) ([]byte, error) {
	l := strings.Join(args, " ")
	if f.fail != "" && strings.Contains(l, f.fail) {
		return []byte("Operation not supported"), errors.New("exit status 2")
	}
	f.calls = append(f.calls, l)
	return nil, nil
}

func testFrame(dst, src string, etherType uint16, payload ...byte) []byte {
	b := append(append([]byte{}, mustMAC(dst)...), mustMAC(src)...)
	b = append(b, byte(etherType>>8), byte(etherType))
	b = append(b, payload...)
	for len(b) < 60 {
		b = append(b, 0)
	}
	return b
}

func sentTo(s []tcSent) string {
	var out []string
	for _, x := range s {
		out = append(out, fmt.Sprintf("%s/%d", x.port, x.vlan))
	}
	slices.Sort(out)
	return strings.Join(out, " ")
}

func TestMonitorCopies(t *testing.T) {
	f := newFakePorts(t, "eth1", "eth2", "eth3", "eth6", "eth7", "eth8", "eth9", "span3", "span4")
	ipc := &fakeIP{}
	e := newSpanEngine(f.open, ipc.run)
	if err := e.configure(mustIOS(t, spanTestConfig)); err != nil {
		t.Fatal(err)
	}
	fr := testFrame("02:00:00:00:00:01", "02:00:00:00:00:02", 0x0806)
	for _, x := range []struct {
		port   string
		egress bool
		vlan   int
		want   string
	}{
		{"eth1", false, -1, "eth7/-1 eth8/-1 eth9/-1"}, // VLAN 10 untagged
		{"eth1", true, -1, "eth8/-1 eth9/-1"},
		{"eth2", false, 10, "eth7/-1 eth8/-1 eth9/10"},
		{"eth2", false, 20, "eth8/-1 eth9/20 span3/20"},
		{"eth2", true, 20, "eth7/-1 span3/20"},
		{"eth2", true, 10, ""},
		{"eth2", false, -1, "eth8/-1 eth9/-1"}, // native VLAN 1
		{"eth3", false, -1, ""},
	} {
		got, ok, sent := f.run(x.port, x.egress, tcFrame{b: fr, vlan: x.vlan, tcIndex: 7})
		if s := sentTo(sent); s != x.want || !ok {
			t.Errorf("%s egress=%v vlan %d: copies %q, want %q (passed %v)", x.port, x.egress, x.vlan, s, x.want, ok)
		}
		if got.vlan != x.vlan || got.tcIndex != 7 || string(got.b) != string(fr) {
			t.Errorf("%s: the original frame changed: %+v", x.port, got)
		}
		for _, s := range sent {
			if s.tcIndex != 0 || string(s.b) != string(fr) {
				t.Errorf("%s: copy at %s: %+v", x.port, s.port, s.tcFrame)
			}
		}
	}
	// a destination port carries nothing but copies
	for _, p := range []string{"eth8", "eth6", "span3"} {
		for _, eg := range []bool{false, true} {
			if _, ok, sent := f.run(p, eg, tcFrame{b: fr, vlan: -1}); ok || len(sent) > 0 {
				t.Errorf("%s egress=%v let a foreign frame pass", p, eg)
			}
		}
	}
	// session 3's own packets are not copied into session 3 again; other GRE is
	gre := func(src, dst string) []byte {
		p := make([]byte, 40)
		p[0], p[9] = 0x45, 47
		copy(p[12:], netip.MustParseAddr(src).AsSlice())
		copy(p[16:], netip.MustParseAddr(dst).AsSlice())
		return testFrame("02:00:00:00:00:01", "02:00:00:00:00:02", 0x0800, p...)
	}
	for _, x := range []struct {
		b    []byte
		want string
	}{
		{gre("192.0.2.1", "192.0.2.9"), "eth7/-1"},
		{gre("192.0.2.1", "192.0.2.8"), "eth7/-1 span3/20"},
		{gre("192.0.2.9", "192.0.2.1"), "eth7/-1 span3/20"},
	} {
		if _, _, sent := f.run("eth2", true, tcFrame{b: x.b, vlan: 20}); sentTo(sent) != x.want {
			t.Errorf("GRE packet: copies %q, want %q", sentTo(sent), x.want)
		}
		// the same with the tag inside the frame
		in := append(append(append([]byte{}, x.b[:12]...), 0x81, 0, 0, 20), x.b[12:]...)
		if _, _, sent := f.run("eth2", true, tcFrame{b: in, vlan: 20}); sentTo(sent) != x.want {
			t.Errorf("GRE packet with an inner tag: copies %q, want %q", sentTo(sent), x.want)
		}
	}
	st := e.status()
	if !st[0].Up || st[0].Copies[0].Packets != 5 || st[0].Copies[0].Bytes != 5*60 || st[0].Copies[0].Failed != 0 {
		t.Errorf("session 1: %+v", st[0])
	}
	if st[3].Up || st[3].Reason != "administratively down" {
		t.Errorf("session 4: %+v", st[3])
	}
	want := "ip link add name span3 type erspan seq key 101 local 192.0.2.1 remote 192.0.2.9 dev mgmt erspan_ver 1 erspan 0 ttl 64 tos 32 nopmtudisc ignore-df"
	if !slices.Contains(ipc.calls, want) || !slices.Contains(ipc.calls, "ip link set dev span3 alias bgprouter:span addrgenmode none mtu 132 up") {
		t.Errorf("commands:\n%s", strings.Join(ipc.calls, "\n"))
	}
}

func TestMonitorERSPANDestination(t *testing.T) {
	c := mustIOS(t, swHead+"monitor session 4 type erspan-destination\n destination interface eth6\n no shutdown\n source\n  erspan-id 102\n  ip address 192.0.2.1\n")
	f := newFakePorts(t, "eth6", "span4")
	e := newSpanEngine(f.open, (&fakeIP{}).run)
	if err := e.configure(c); err != nil {
		t.Fatal(err)
	}
	fr := testFrame("ff:ff:ff:ff:ff:ff", "02:00:00:00:00:02", 0x0806)
	_, ok, sent := f.run("span4", false, tcFrame{b: fr, vlan: 30})
	if ok || sentTo(sent) != "eth6/30" {
		t.Errorf("reached the router: %v, copies %q", ok, sentTo(sent))
	}
	if !c.internalDevices()["span4"] {
		t.Error("the ERSPAN device is not hidden")
	}
	a := &allowList{c: c, seen: map[string]bool{}}
	if a.erspan(); len(a.lines) != 1 || !strings.Contains(a.lines[0], "ip daddr 192.0.2.1 meta l4proto 47") {
		t.Errorf("firewall: %v", a.lines)
	}
}

// TestMonitorFollowsPorts: random configurations and ports that come and go always give
// the programs and maps that a fresh start gives, and nothing is left at the end.
func TestMonitorFollowsPorts(t *testing.T) {
	rng := rand.New(rand.NewSource(1))
	ports := []string{"eth1", "eth2", "eth3", "eth6", "eth7", "eth8", "eth9", "span3", "span4"}
	text := func() string {
		var b strings.Builder
		b.WriteString("interface eth2\n switchport mode trunk\n!\n")
		for id, dst := range []string{"eth7", "eth8", "eth9"} {
			if rng.Intn(3) == 0 {
				continue
			}
			for _, p := range ports[:3] {
				if rng.Intn(2) == 0 {
					fmt.Fprintf(&b, "monitor session %d source interface %s %s\n", id+1, p, []string{"rx", "tx", "both"}[rng.Intn(3)])
				}
			}
			if rng.Intn(2) == 0 {
				fmt.Fprintf(&b, "monitor session %d filter vlan 10-%d\n", id+1, 10+rng.Intn(5))
			}
			fmt.Fprintf(&b, "monitor session %d destination interface %s\n", id+1, dst)
		}
		return b.String()
	}
	type state struct {
		On   []string
		Maps string
	}
	look := func(f *fakePorts, be tcBackend) state {
		s := state{On: f.attached()}
		for _, m := range []int{smSrc, smSlot, smVLAN, smDst} {
			kv, _ := be.Dump(m)
			s.Maps += fmt.Sprintln(m, kv)
		}
		return s
	}
	f := newFakePorts(t, ports...)
	e := newSpanEngine(f.open, (&fakeIP{}).run)
	next := 100
	for i := 0; i < 300; i++ {
		c := mustIOS(t, swHead+text())
		if err := e.configure(c); err != nil {
			t.Fatal(err)
		}
		if rng.Intn(3) == 0 { // a port goes, or comes back as another device
			p := ports[rng.Intn(3)]
			if f.ifs[p] != 0 && rng.Intn(2) == 0 {
				delete(f.ifs, p)
			} else {
				next++
				f.ifs[p] = next
			}
			for k := range f.on {
				if k.port == p {
					delete(f.on, k)
				}
			}
			e.ticks = 4
			e.tick()
		}
		g := newFakePorts(t)
		g.ifs = f.ifs
		e2 := newSpanEngine(g.open, (&fakeIP{}).run)
		if err := e2.configure(c); err != nil {
			t.Fatal(err)
		}
		if a, b := look(f, e.be), look(g, e2.be); !reflect.DeepEqual(a, b) {
			t.Fatalf("step %d\n%s\nis    %+v\nfresh %+v", i, renderIOS(c), a, b)
		}
	}
	e.start()
	e.shutdown()
	if len(f.on) > 0 {
		t.Errorf("left on the ports: %v", f.attached())
	}
}

func TestMonitorNotPossible(t *testing.T) {
	e := newSpanEngine(func() (tcBackend, error) { return nil, errors.New("no eBPF") }, (&fakeIP{}).run)
	c := mustIOS(t, swHead+"monitor session 1 source interface eth1\nmonitor session 1 destination interface eth2\n")
	if err := e.configure(c); err == nil {
		t.Error("no error")
	}
	if st := e.status(); st[0].Up || !strings.Contains(st[0].Reason, "no eBPF") {
		t.Errorf("%+v", st)
	}
	f := newFakePorts(t, "eth1")
	e = newSpanEngine(f.open, (&fakeIP{}).run)
	_ = e.configure(c)
	if st := e.status(); st[0].Up || st[0].Reason != "eth2: no such interface" {
		t.Errorf("%+v", st)
	}
	e.shutdown()
}
