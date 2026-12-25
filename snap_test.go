package main

import (
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"math/rand"
	"net"
	"net/netip"
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
)

// Frames that Cisco switches sent, from the test captures of tcpdump (UDLD.pcap,
// 3560_CDP.pcap).
var ciscoUDLD = []string{
	"01000ccccccc001906eab8810044aaaa0300000c011121036d850001000f464f43313033315a374a47000200094769302f310003000800000000000400050700050005050006000653310007000800000001",
	"01000ccccccc001873de57830058aaaa0300000c01112200805d0001000f464f433130323558345733000200094661302f310003001c00000001000b464f43313033315a374a4700054769302f31000400050700050005050006000653320007000800000001",
}

const ciscoCDP = "01000ccccccc001906eab8850182aaaa0300000c200002b4b0bd0001000a537769746368000500c4436973636f20494f5320536f6674776172652c20433335363020536f667477617265202843333536302d414456495053455256494345534b392d4d292c2056657273696f6e2031322e3228323529534542342c2052454c4541534520534f4654574152452028666331290a436f707972696768742028632920313938362d3230303520627920436973636f2053797374656d732c20496e632e0a436f6d70696c6564205475652033302d4175672d30352031373a35362062792079656e616e6800060018636973636f2057532d4333353630472d3234505300020011000000010101cc0004c0a80001000300164769676162697445746865726e6574302f3500040008000000280008002400000c011200000000ffffffff010221ff000000000000001906eab880ff0000000900074c6162000a00060001000b0005010012000500001300050000160011000000010101cc0004c0a80001001a00100000000100000000ffffffff"

// snapResum gives a message the right checksum, so that random changes to it are parsed.
func snapResum(b []byte) []byte {
	if len(b) < 4 {
		return b
	}
	b = slices.Clone(b)
	b[2], b[3] = 0, 0
	binary.BigEndian.PutUint16(b[2:], snapSum(b, sumLowOctet))
	return b
}

func TestCDPFromCisco(t *testing.T) {
	pid, b, ok := parseSNAP(unhex(t, ciscoCDP))
	if !ok || pid != snapCDP {
		t.Fatal(pid, ok)
	}
	m, err := ParseCDP(b)
	if err != nil {
		t.Fatal(err)
	}
	if m.Version != 2 || m.TTL != 180 || m.DeviceID != "Switch" || m.PortID != "GigabitEthernet0/5" || m.Platform != "cisco WS-C3560G-24PS" ||
		m.Caps != cdpCapSwitch|cdpCapIGMP || m.VTPDomain != "Lab" || m.NativeVLAN != 1 || m.Duplex != "full" || !strings.HasPrefix(m.SoftVer, "Cisco IOS Software, C3560") ||
		len(m.Addrs) != 1 || m.Addrs[0].String() != "192.168.0.1" || !reflect.DeepEqual(m.Addrs, m.MgmtAddrs) {
		t.Errorf("%+v", m)
	}
}

func TestCDPCodec(t *testing.T) {
	m := &CDPMsg{Version: 2, TTL: 180, DeviceID: "sw1.example.com", PortID: "eth1", Addrs: []netip.Addr{ip("192.0.2.1"), ip("2001:db8::1")}, MgmtAddrs: []netip.Addr{ip("192.0.2.1")},
		Caps: cdpCapRouter | cdpCapSwitch, SoftVer: "bgprouter 1", Platform: "bgprouter", HasNative: true, NativeVLAN: 100, Duplex: "half", HasVoice: true, VoiceVLAN: 200, VoiceQuery: true}
	for n := range 4 { // even and odd lengths
		m.DeviceID += "x"
		b := m.Encode()
		if len(b)%2 != 0 {
			t.Errorf("%d: %d octets", n, len(b))
		}
		got, err := ParseCDP(b)
		if err != nil || !reflect.DeepEqual(got, m) {
			t.Fatalf("%v\n%+v\n%+v", err, got, m)
		}
		if f := encodeSNAP(net.HardwareAddr{2, 0, 0, 0, 0, 1}, snapCDP, b); true {
			if pid, p, ok := parseSNAP(f); !ok || pid != snapCDP || string(p) != string(b) {
				t.Errorf("frame: %x", f)
			}
		}
	}
	// an odd message, with the checksum as Cisco and as others calculate it
	for _, last := range []byte{'a', 0xe9} {
		odd := snapTLV([]byte{2, 180, 0, 0}, cdpDeviceID, []byte{'s', 'w', last})
		for _, k := range []snapSumKind{sumInternet, sumCisco} {
			b := slices.Clone(odd)
			binary.BigEndian.PutUint16(b[2:], snapSum(b, k))
			if _, err := ParseCDP(b); err != nil {
				t.Errorf("last octet %#x, checksum %d: %v", last, k, err)
			}
			b[3] ^= 0x40
			if _, err := ParseCDP(b); err == nil {
				t.Error("a wrong checksum is accepted")
			}
		}
	}
	// what a neighbor sends must not reach the terminal as control characters
	m.DeviceID = "a\x1b[2J\x07b\r\n"
	if got, err := ParseCDP(m.Encode()); err != nil || got.DeviceID != "a[2Jb" {
		t.Errorf("%q %v", got.DeviceID, err)
	}
}

func TestUDLDCodec(t *testing.T) {
	for i, h := range ciscoUDLD {
		f := unhex(t, h)
		_, b, ok := parseSNAP(f)
		m, err := ParseUDLD(b)
		if !ok || err != nil {
			t.Fatal(ok, err)
		}
		if got := encodeSNAP(f[6:12], snapUDLD, m.Encode()); string(got) != string(f) {
			t.Errorf("%d:\n%x\n%x", i, got, f)
		}
		if m.Interval != 7 || m.Timeout != 5 || m.Name != fmt.Sprintf("S%d", i+1) || len(m.Echo) != i {
			t.Errorf("%+v", m)
		}
	}
	odd := (&UDLDMsg{Op: udldProbe, ID: UDLDID{"A", "eth1"}, HasEcho: true, Interval: 15, Name: "ab"}).Encode()
	if len(odd)%2 == 0 {
		odd = (&UDLDMsg{Op: udldProbe, ID: UDLDID{"A", "eth1"}, HasEcho: true, Interval: 15, Name: "abc"}).Encode()
	}
	if _, err := ParseUDLD(odd); err != nil {
		t.Error(err)
	}
	for _, m := range []UDLDMsg{{Op: 4, ID: UDLDID{"A", "1"}}, {Op: 1, ID: UDLDID{"", "1"}}, {Op: 1, ID: UDLDID{"A", ""}}} {
		if _, err := ParseUDLD(m.Encode()); err == nil {
			t.Errorf("%+v is accepted", m)
		}
	}
}

// snapWorld is a set of routers whose ports are joined by pairs of fibres.
type snapWorld struct {
	t    testing.TB
	now  time.Time
	devs map[string]*snapDev
	to   map[string][]string // "A/eth1" -> the ports its transmitter reaches
	mute map[string]bool     // light, but no frames, from this port
	wire []snapInFlight
	log  []string // op of every UDLD message, with the second it was sent
	t0   time.Time
}

type snapInFlight struct {
	from string
	f    []byte
}

type snapDev struct {
	name  string
	w     *snapWorld
	r     *snapRuntime
	ports []string
	down  map[string]bool // admin or err-disabled
	flaps map[string]int
	was   map[string]bool
	dis   map[string]string
	text  string
	f     *fakePorts
	n     int
}

type snapFakeConn struct {
	d    *snapDev
	port string
	done chan struct{}
}

func (c *snapFakeConn) Send(f []byte) error {
	c.d.w.wire = append(c.d.w.wire, snapInFlight{c.d.name + "/" + c.port, slices.Clone(f)})
	return nil
}
func (c *snapFakeConn) Recv([]byte) (int, error) { <-c.done; return 0, os.ErrClosed }
func (c *snapFakeConn) Close() error             { close(c.done); return nil }

func newSnapWorld(t testing.TB) *snapWorld {
	t0 := time.Unix(1_700_000_000, 0)
	return &snapWorld{t: t, now: t0, t0: t0, devs: map[string]*snapDev{}, to: map[string][]string{}, mute: map[string]bool{}}
}

func (w *snapWorld) router(name, text string, ports ...string) *snapDev {
	d := &snapDev{name: name, w: w, ports: ports, down: map[string]bool{}, flaps: map[string]int{}, was: map[string]bool{}, dis: map[string]string{}, n: len(w.devs) + 1, f: newFakePorts(w.t, ports...)}
	w.devs[name] = d
	d.boot(text)
	return d
}

func (d *snapDev) boot(text string) {
	d.w.t.Helper()
	r := newSnapRuntime()
	d.r = r
	r.now = func() time.Time { return d.w.now }
	d.patience(time.Minute)
	r.open = func(i snapIface) (snapConn, error) { return &snapFakeConn{d, i.Name, make(chan struct{})}, nil }
	r.openTC = d.f.open
	r.link = func(i *snapIface) {
		i.Up = d.carrier(i.Name)
		if i.Up != d.was[i.Name] {
			d.was[i.Name] = i.Up
			d.flaps[i.Name]++
		}
		i.Flaps = d.flaps[i.Name]
	}
	r.list = func(*Config) []snapIface {
		var out []snapIface
		for n, p := range d.ports {
			i := snapIface{Name: p, Index: 10 + n, MAC: net.HardwareAddr{2, 0, 0, 0, byte(d.n), byte(n)}, Duplex: "full", Fibre: strings.HasPrefix(p, "eth"), Addrs: []netip.Addr{ip(fmt.Sprintf("192.0.2.%d", d.n))}}
			r.link(&i)
			out = append(out, i)
		}
		return out
	}
	r.disable = func(p, cause, why string) error { d.down[p], d.dis[p] = true, why; return nil }
	r.enable = func(p, cause string) error {
		if d.dis[p] != "" {
			delete(d.dis, p)
			delete(d.down, p)
		}
		return nil
	}
	d.configure(text)
}

// patience is how long the router waits for the kernel's answers. The world has its own time, so
// a busy machine must not make them late.
func (d *snapDev) patience(w time.Duration) {
	d.r.lists.wait, d.r.links.wait, d.r.opens.wait, d.r.tcw.wait, d.r.actw.wait = w, w, w, w, w
}

func (d *snapDev) configure(text string) {
	d.w.t.Helper()
	d.text = text
	if err := d.r.configure(mustIOS(d.w.t, swHead+"hostname "+d.name+"\n"+text)); err != nil {
		d.w.t.Fatal(err)
	}
	d.w.deliver()
}

// carrier: light arrives.
func (d *snapDev) carrier(port string) bool {
	if d.down[port] {
		return false
	}
	me := d.name + "/" + port
	for from, to := range d.w.to {
		if slices.Contains(to, me) {
			dev, p, _ := strings.Cut(from, "/")
			if x := d.w.devs[dev]; x != nil && !x.down[p] {
				return true
			}
		}
	}
	return false
}

func (w *snapWorld) join(a, b string) { w.to[a], w.to[b] = []string{b}, []string{a} }

func (w *snapWorld) deliver() {
	for n := 0; len(w.wire) > 0; n++ {
		if n > 10000 {
			w.t.Fatal("the routers answer each other without end")
		}
		x := w.wire[0]
		w.wire = w.wire[1:]
		if pid, b, _ := parseSNAP(x.f); pid == snapUDLD {
			m, err := ParseUDLD(b)
			if err != nil {
				w.t.Fatal(err)
			}
			w.log = append(w.log, fmt.Sprintf("%d %s %d/%d", int(w.now.Sub(w.t0)/time.Second), x.from, m.Op, m.Flags))
		}
		dev, p, _ := strings.Cut(x.from, "/")
		if w.mute[x.from] || w.devs[dev].down[p] {
			continue
		}
		for _, to := range w.to[x.from] {
			dev, p, _ := strings.Cut(to, "/")
			if d := w.devs[dev]; d != nil && d.r != nil && !d.down[p] {
				d.r.receive(p, x.f)
			}
		}
	}
}

func (w *snapWorld) run(seconds int) {
	for range seconds {
		w.now = w.now.Add(time.Second)
		for _, n := range []string{"A", "B", "C"} {
			if d := w.devs[n]; d != nil {
				d.r.tick()
				w.deliver()
			}
		}
	}
}

func (d *snapDev) udld(port string) UDLDPort {
	for _, p := range d.r.udldStatus().Ports {
		if p.Interface == port {
			return p
		}
	}
	return UDLDPort{}
}

func (d *snapDev) cdp() string {
	var out []string
	for _, n := range d.r.cdpStatus().Neighbors {
		out = append(out, n.LocalPort+"-"+n.DeviceID+"/"+n.PortID)
	}
	return strings.Join(out, " ")
}

func TestCDPNeighbors(t *testing.T) {
	w := newSnapWorld(t)
	a := w.router("A", "cdp run\ncdp timer 10\ncdp holdtime 30\ninterface eth1\n switchport trunk native vlan 7\n switchport mode trunk\n", "eth1", "eth2")
	b := w.router("B", "cdp run\ninterface eth1\n switchport access vlan 5\n switchport voice vlan 9\n", "eth1", "eth2")
	w.join("A/eth1", "B/eth1")
	w.join("A/eth2", "B/eth2")
	w.run(3)
	if a.cdp() != "eth1-B/eth1 eth2-B/eth2" || b.cdp() != "eth1-A/eth1 eth2-A/eth2" {
		t.Fatalf("%q %q", a.cdp(), b.cdp())
	}
	n := a.r.cdpStatus().Neighbors[0]
	if n.CapLetters != "R S" || n.NativeVLAN != 5 || n.VoiceVLAN == nil || *n.VoiceVLAN != 9 || n.Mismatch != "native VLAN 7 here, 5 there" || n.Addresses[0] != "192.0.2.2" || n.Duplex != "full" {
		t.Errorf("%+v", n)
	}
	// a port without CDP, and one that comes back
	b.configure("cdp run\ninterface eth1\n switchport access vlan 7\ninterface eth2\n no cdp enable\n")
	if a.cdp() != "eth1-B/eth1" || b.cdp() != "eth1-A/eth1" {
		t.Errorf("after no cdp enable: %q %q", a.cdp(), b.cdp())
	}
	w.run(1)
	if n := a.r.cdpStatus().Neighbors[0]; n.NativeVLAN != 7 || n.Mismatch != "" || n.VoiceVLAN != nil {
		t.Errorf("the change was not announced: %+v", n)
	}
	// silence: B keeps A for A's holdtime
	w.mute["A/eth1"] = true
	w.run(25)
	if b.cdp() == "" {
		t.Error("forgotten too early")
	}
	w.run(10)
	if b.cdp() != "" {
		t.Error("kept after the holdtime")
	}
	w.mute = map[string]bool{}
	a.down["eth1"] = true
	w.run(1)
	if a.cdp() != "" || b.cdp() != "" {
		t.Error("kept after the link went down")
	}
	delete(a.down, "eth1")
	w.run(3)
	if a.cdp() != "eth1-B/eth1" || b.cdp() != "eth1-A/eth1" {
		t.Errorf("%q %q", a.cdp(), b.cdp())
	}
	// a restart of the daemon leaves the neighbors' entries alone, a stop takes them
	a.r.shutdown(true)
	w.deliver()
	if b.cdp() == "" {
		t.Error("goodbye at a restart")
	}
	a.boot(a.text)
	w.run(2)
	a.configure("cdp timer 10\n")
	if b.cdp() != "" || a.r.cdpStatus().Enabled {
		t.Error("no goodbye")
	}
}

func TestCDPTelephone(t *testing.T) {
	w := newSnapWorld(t)
	for conf, want := range map[string]int{"9": 9, "dot1p": 0, "untagged": 4095, "5": 4095, "none": -1} {
		a := w.router("A", "cdp run\ninterface eth1\n switchport access vlan 5\n switchport voice vlan "+conf+"\n", "eth1")
		w.to["phone/1"], w.to["A/eth1"] = []string{"A/eth1"}, nil
		w.devs["phone"] = &snapDev{name: "phone", w: w}
		w.run(20)
		var sent [][]byte
		send := func() {
			a.r.receive("eth1", encodeSNAP(net.HardwareAddr{2, 0, 0, 0, 9, 9}, snapCDP, (&CDPMsg{Version: 2, TTL: 180, DeviceID: "SEP1", PortID: "Port 1", Caps: cdpCapPhone, VoiceQuery: true}).Encode()))
			for _, x := range w.wire {
				sent = append(sent, x.f)
			}
			w.wire = nil
		}
		send()
		if len(sent) != 1 {
			t.Fatalf("%s: %d answers", conf, len(sent))
		}
		_, b, _ := parseSNAP(sent[0])
		m, err := ParseCDP(b)
		if err != nil || m.HasVoice != (want >= 0) || want >= 0 && m.VoiceVLAN != want {
			t.Errorf("%s: %+v %v", conf, m, err)
		}
		for range 50 { // a storm of questions gets no storm of answers
			send()
		}
		if len(sent) != 1 {
			t.Errorf("%d answers", len(sent))
		}
	}
	a := w.devs["A"]
	for i := range 1000 { // made-up neighbors
		a.r.receive("eth1", encodeSNAP(net.HardwareAddr{2, 0, 0, 0, 9, 9}, snapCDP, (&CDPMsg{Version: 2, TTL: 180, DeviceID: fmt.Sprint("d", i), PortID: "1"}).Encode()))
	}
	if st := a.r.cdpStatus(); len(st.Neighbors) != cdpMaxNbrs || st.Full == 0 {
		t.Errorf("%d neighbors", len(st.Neighbors))
	}
}

func TestUDLDTimeline(t *testing.T) {
	w := newSnapWorld(t)
	w.to["A/eth1"], w.to["B/eth1"] = []string{"B/eth1"}, []string{"A/eth1"}
	a := w.router("A", "interface eth1\n udld port\n", "eth1")
	b := w.router("B", "udld aggressive\n", "eth1", "gi1")
	w.run(60)
	// as in the capture: a probe that asks for resynchronisation, echoes for the five
	// seconds of the detection, probes at 7 seconds, then at 15
	var at []string
	for _, l := range w.log {
		if f := strings.Fields(l); f[1] == "A/eth1" {
			at = append(at, f[0]+":"+f[2])
		}
	}
	if got := strings.Join(at, " "); got != "1:1/3 1:2/0 2:2/0 3:2/0 4:2/0 5:2/0 6:1/1 13:1/1 20:1/1 27:1/1 34:1/1 49:1/1" {
		t.Error(got)
	}
	for _, d := range []*snapDev{a, b} {
		p := d.udld("eth1")
		if p.State != udldBidir || p.Phase != "Advertisement - Single neighbor detected" || p.Interval != 15 || len(d.dis) != 0 || p.Neighbors[0].Expires < 25 {
			t.Errorf("%s: %+v %v", d.name, p, d.dis)
		}
	}
	if b.udld("gi1").Interface != "" { // no fibre port
		t.Error("UDLD runs on a copper port")
	}
}

func TestUDLDFaults(t *testing.T) {
	const on = "udld enable\n"
	for _, mode := range []string{"udld enable\n", "udld aggressive\n"} {
		// B's transmitter reaches nobody from the start, or later
		for _, later := range []bool{false, true} {
			w := newSnapWorld(t)
			a, b := w.router("A", mode, "eth1"), w.router("B", mode, "eth1")
			w.join("A/eth1", "B/eth1")
			if later {
				w.run(60)
			}
			w.mute["B/eth1"] = true
			w.run(70)
			// B hears A, and A hears nobody: B is told so. In aggressive mode A may give
			// up first, when its neighbor falls silent.
			if later && a.dis["eth1"] == "aggressive mode: the neighbor is silent" && mode == "udld aggressive\n" {
				// the link is down as well
			} else if len(b.dis) != 1 || !strings.Contains(b.dis["eth1"], "A eth1 does not hear this port") || b.udld("eth1").State != udldUni {
				t.Errorf("%q later %v: %v %v %+v", mode, later, a.dis, b.dis, b.udld("eth1"))
			}
			// repaired and brought up again
			w.mute = map[string]bool{}
			for _, d := range w.devs {
				clear(d.dis)
				clear(d.down)
			}
			w.run(30)
			if b.udld("eth1").State != udldBidir || a.udld("eth1").State != udldBidir {
				t.Errorf("after the repair: %+v", b.udld("eth1"))
			}
		}
		// the fibres are crossed: A reaches B, B reaches C, C reaches A
		w := newSnapWorld(t)
		for _, n := range []string{"A", "B", "C"} {
			w.router(n, mode, "eth1")
		}
		w.to["A/eth1"], w.to["B/eth1"], w.to["C/eth1"] = []string{"B/eth1"}, []string{"C/eth1"}, []string{"A/eth1"}
		w.run(30)
		n := 0
		for _, d := range w.devs {
			n += len(d.dis)
			for _, why := range d.dis {
				if !strings.Contains(why, "instead of this port") {
					t.Error(why)
				}
			}
		}
		if n == 0 {
			t.Error("the crossed fibres were not found")
		}
	}
	// a loop in the cable
	w := newSnapWorld(t)
	a := w.router("A", on, "eth1", "eth2")
	w.to["A/eth1"] = []string{"A/eth1"}
	w.run(3)
	if a.dis["eth1"] == "" || a.udld("eth1").State != udldLoop {
		t.Errorf("%+v", a.udld("eth1"))
	}
	// taken off the port, UDLD lets it come up
	a.configure("udld enable\ninterface eth1\n udld port disable\n")
	if len(a.dis) != 0 || len(a.down) != 0 {
		t.Errorf("%v", a.dis)
	}
	// two ports of one router joined to each other are fine
	w = newSnapWorld(t)
	a = w.router("A", on, "eth1", "eth2")
	w.join("A/eth1", "A/eth2")
	w.run(30)
	if a.udld("eth1").State != udldBidir || a.udld("eth2").State != udldBidir {
		t.Errorf("%+v", a.r.udldStatus())
	}
}

func TestUDLDSilence(t *testing.T) {
	for _, mode := range []string{"udld enable\n", "udld aggressive\n"} {
		w := newSnapWorld(t)
		a, b := w.router("A", mode, "eth1", "eth2"), w.router("B", mode, "eth1")
		w.join("A/eth1", "B/eth1")
		w.join("A/eth2", "other/1") // a neighbor without UDLD
		w.devs["other"] = &snapDev{name: "other", w: w}
		w.run(60)
		if len(a.dis) != 0 || a.udld("eth2").State != udldUnknown {
			t.Fatalf("%v %+v", a.dis, a.udld("eth2"))
		}
		// a restart and an orderly end are no failure
		b.r.shutdown(true)
		w.deliver()
		w.run(90)
		if len(a.dis) != 0 || a.udld("eth1").State != udldUnknown {
			t.Errorf("%s: a restart of the neighbor: %v %+v", mode, a.dis, a.udld("eth1"))
		}
		b.boot(mode)
		w.run(60)
		if a.udld("eth1").State != udldBidir {
			t.Errorf("%+v", a.udld("eth1"))
		}
		// both directions fail, with the light on
		w.mute["A/eth1"], w.mute["B/eth1"] = true, true
		w.run(40)
		if len(a.dis) != 0 {
			t.Errorf("%s: too early: %v", mode, a.dis)
		}
		w.run(30)
		if want := mode == "udld aggressive\n"; (len(a.dis)+len(b.dis) > 0) != want { // the first to give up takes the link down
			t.Errorf("%s: silent neighbor: %v %v", mode, a.dis, b.dis)
		}
		if mode == "udld enable\n" && a.udld("eth1").State != udldUndetermined {
			t.Errorf("%+v", a.udld("eth1"))
		}
	}
}

// TestUDLDRandom: whatever happens on a healthy link, UDLD never shuts it down; and a one-way
// link is always found.
func TestUDLDRandom(t *testing.T) {
	for seed := range int64(150) {
		rng := rand.New(rand.NewSource(seed))
		w := newSnapWorld(t)
		confs := []string{"udld enable\n", "udld aggressive\n", "udld enable\nudld message time 1\n", "udld aggressive\nudld message time 90\n", "", "udld enable\ncdp run\n"}
		pick := func() string { return confs[rng.Intn(len(confs))] }
		w.router("A", pick(), "eth1")
		w.router("B", pick(), "eth1")
		w.join("A/eth1", "B/eth1")
		for range 60 {
			d := w.devs[[]string{"A", "B"}[rng.Intn(2)]]
			switch rng.Intn(6) {
			case 0: // the link goes down
				d.down["eth1"] = true
				w.run(rng.Intn(3))
				delete(d.down, "eth1")
			case 1:
				d.configure(pick())
			case 2: // a restart
				d.r.shutdown(true)
				w.deliver()
				w.run(rng.Intn(20))
				d.boot(d.text)
			case 3: // a lost message
				p := d.name + "/eth1"
				w.mute[p] = true
				w.run(1)
				delete(w.mute, p)
			}
			w.run(rng.Intn(12))
			if len(w.devs["A"].dis)+len(w.devs["B"].dis) > 0 {
				t.Fatalf("seed %d: a healthy link was shut down: %v %v", seed, w.devs["A"].dis, w.devs["B"].dis)
			}
		}
		for _, d := range w.devs {
			if d.text == "" {
				d.configure("udld enable\n")
			}
		}
		w.run(20)
		w.mute[[]string{"A/eth1", "B/eth1"}[rng.Intn(2)]] = true
		w.run(300)
		if len(w.devs["A"].dis)+len(w.devs["B"].dis) == 0 {
			t.Fatalf("seed %d: the one-way link stays up", seed)
		}
	}
}

func TestSnapFramesAreNotBridged(t *testing.T) {
	const l2 = "interface eth1\n switchport mode trunk\ninterface eth2\n switchport mode access\ninterface eth3\n switchport mode access\n no cdp enable\n"
	w := newSnapWorld(t)
	a := w.router("A", "cdp run\n"+l2+"interface eth1\n udld port\n", "eth1", "eth2", "eth3", "eth4")
	if got := strings.Join(a.f.attached(), " "); got != "eth1 bgpr_l2ctl eth2 bgpr_l2ctl" {
		t.Error(got)
	}
	src := net.HardwareAddr{2, 0, 0, 0, 0, 1}
	cdp, udld, vtp := encodeSNAP(src, snapCDP, make([]byte, 90)), encodeSNAP(src, snapUDLD, nil), encodeSNAP(src, 0x2003, nil)
	for _, x := range []struct {
		port string
		f    []byte
		pass bool
	}{{"eth1", cdp, false}, {"eth1", udld, false}, {"eth1", vtp, true}, {"eth2", cdp, false}, {"eth2", udld, true}, {"eth3", cdp, true},
		{"eth1", testFrame("ff:ff:ff:ff:ff:ff", "02:00:00:00:00:01", 0x0800, make([]byte, 60)...), true}, {"eth1", []byte{1, 0, 0xc, 0xcc, 0xcc, 0xcc}, true}} {
		if _, ok, _ := a.f.run(x.port, false, tcFrame{b: x.f, vlan: -1}); ok != x.pass {
			t.Errorf("%s %x: passed %v", x.port, x.f[:min(len(x.f), 22)], ok)
		}
	}
	a.configure("cdp run\ninterface eth2\n switchport mode access\n")
	if got := strings.Join(a.f.attached(), " "); got != "eth2 bgpr_l2ctl" {
		t.Error(got)
	}
	a.r.shutdown(false)
	if got := a.f.attached(); len(got) != 0 {
		t.Error(got)
	}
	// without eBPF the protocols run, and the operator is told
	a.r.openTC = func() (tcBackend, error) { return nil, errors.New("no eBPF") }
	if err := a.r.configure(mustIOS(t, swHead+"cdp run\n"+l2)); err == nil || !strings.Contains(a.r.cdpStatus().Ports[0].Note, "no eBPF") {
		t.Errorf("%v %+v", err, a.r.cdpStatus().Ports)
	}
}

func TestSnapFilter(t *testing.T) {
	src := net.HardwareAddr{2, 0, 0, 0, 0, 1}
	run := func(f []byte, pkttype uint32) bool {
		var acc uint32
		prog := snapFilter()
		for pc := 0; ; pc++ {
			switch i := prog[pc]; i[0] {
			case 0x20:
				if i[3] == 0xfffff004 {
					acc = pkttype
				} else {
					acc = binary.BigEndian.Uint32(f[i[3]:])
				}
			case 0x28:
				acc = uint32(binary.BigEndian.Uint16(f[i[3]:]))
			case 0x15:
				if acc == i[3] {
					pc += int(i[1])
				} else {
					pc += int(i[2])
				}
			case 0x06:
				return i[3] != 0
			}
		}
	}
	f := encodeSNAP(src, snapCDP, nil)
	if !run(f, 2) || run(f, 4) || run(testFrame("01:00:0c:cc:cc:cd", "02:00:00:00:00:01", 0x0800), 2) || run(testFrame("ff:ff:ff:ff:ff:ff", "02:00:00:00:00:01", 0x0800), 1) {
		t.Error("the socket filter is wrong")
	}
}

func TestNeighborProtocolsIOS(t *testing.T) {
	text := iosAgain(t, mustIOS(t, swHead+`cdp run
cdp timer 30
cdp holdtime 100
no cdp advertise-v2
udld aggressive
udld message time 20
errdisable recovery cause udld
interface eth1
 switchport mode access
 switchport access vlan 10
 switchport voice vlan 20
 no cdp enable
 udld port disable
interface eth2
 cdp enable
 udld port aggressive
interface eth3
 udld port
 switchport voice vlan dot1p
`))
	for _, l := range []string{"cdp run\ncdp timer 30\ncdp holdtime 100\nno cdp advertise-v2\n", "udld aggressive\nudld message time 20\n", " switchport voice vlan 20\n", " no cdp enable\n", " cdp enable\n", " udld port aggressive\n", " udld port\n", " switchport voice vlan dot1p\n"} {
		if !strings.Contains(text, l) {
			t.Errorf("%q is missing in\n%s", l, text)
		}
	}
	if c := mustIOS(t, swHead+"cdp advertise-v2\n"); c.CDP != nil {
		t.Error("a default left a section")
	}
	if c := mustIOS(t, swHead); c.CDP.running() || c.UDLD.running() {
		t.Error("on by default")
	}
	c := mustIOS(t, swHead+"vlan 20\ninterface eth1\n switchport mode access\n switchport access vlan 10\n switchport voice vlan 20\ninterface eth2\n switchport access vlan 10\n switchport voice vlan 10\ninterface eth3\n switchport mode trunk\n switchport voice vlan 20\n")
	for port, want := range map[string]map[int]vlanFlags{"eth1": {10: {PVID: true, Untagged: true}, 20: {}}, "eth2": {10: {PVID: true, Untagged: true}}} {
		if got, err := desiredVLANs(c.L2.port(port)); err != nil || !reflect.DeepEqual(got, want) {
			t.Errorf("%s: %v %v", port, got, err)
		}
	}
	if _, _, ok := c.L2.port("eth3").voice(); ok {
		t.Error("a trunk has a voice VLAN")
	}
}

func TestLLDPMED(t *testing.T) {
	d := &LLDPDU{ChassisSub: 4, ChassisID: []byte{2, 0, 0, 0, 0, 9}, PortSub: 5, PortID: []byte("eth0"), TTL: 30,
		MED: &LLDPMED{Caps: 0x33, Class: 3, Policies: []MEDPolicy{{App: 1, Tagged: true, VLAN: 200, CoS: 5, DSCP: 46}, {App: 2, Unknown: true}}}}
	if got, err := ParseLLDPDU(d.Encode()); err != nil || !reflect.DeepEqual(got, d) {
		t.Errorf("%v %+v", err, got)
	}
	// the policy of voice VLAN 200: 01 | U=0 T=1 X=0 VLAN(12) prio(3) DSCP(6)
	if b := (&LLDPMED{Policies: d.MED.Policies[:1]}).encode(nil); hex.EncodeToString(b) != "fe070012bb01000000"+"fe080012bb020141916e" {
		t.Errorf("%x", b)
	}
	c := mustIOS(t, swHead+"lldp run\ninterface eth1\n switchport access vlan 10\n switchport voice vlan 200\n")
	l := newLLDP(c)
	l.chassis, l.fast = net.HardwareAddr{2, 0, 0, 0, 0, 1}, time.Millisecond
	conn := &medConn{sent: make(chan []byte, 100)}
	p := &lldpPort{iface: lldpIface{Name: "eth1", MAC: l.chassis}, conn: conn, stop: make(chan struct{}), kick: make(chan struct{}, 1)}
	l.ports["eth1"] = p
	go l.txLoop(p)
	defer close(p.stop)
	next := func() *LLDPDU {
		select {
		case b := <-conn.sent:
			d, err := ParseLLDPDU(b)
			if err != nil {
				t.Fatal(err)
			}
			return d
		case <-time.After(30 * time.Second):
			t.Fatal("nothing sent")
			return nil
		}
	}
	if d := next(); d.MED != nil {
		t.Error("MED before an endpoint was heard")
	}
	l.handle(p, d.Encode())
	for range 3 { // the fast start
		if d := next(); d.MED == nil || !reflect.DeepEqual(d.MED.Policies, []MEDPolicy{{App: 1, Tagged: true, VLAN: 200, CoS: 5, DSCP: 46}}) || d.MED.Class != medClassNet {
			t.Errorf("%+v", d.MED)
		}
	}
	// a new voice VLAN is announced without a restart
	l.setConfig(mustIOS(t, swHead+"lldp run\ninterface eth1\n switchport access vlan 10\n switchport voice vlan untagged\n"))
	if d := next(); d.MED == nil || !reflect.DeepEqual(d.MED.Policies, []MEDPolicy{{App: 1, CoS: 5, DSCP: 46}}) {
		t.Errorf("%+v", d.MED)
	}
}

type medConn struct{ sent chan []byte }

func (c *medConn) Send(b []byte) error      { c.sent <- b; return nil }
func (c *medConn) Recv([]byte) (int, error) { select {} }
func (c *medConn) Close() error             { return nil }

// UDLD in aggressive mode takes a port down whose neighbor falls silent: B must not fall silent
// because its kernel is stuck.
func TestUDLDOutlivesStuckKernel(t *testing.T) {
	k := newStall(t)
	w := newSnapWorld(t)
	a, b := w.router("A", "cdp run\nudld aggressive\n", "eth1"), w.router("B", "cdp run\nudld aggressive\n", "eth1", "eth2")
	w.join("A/eth1", "B/eth1")
	w.run(60)
	if a.udld("eth1").State != udldBidir || b.udld("eth1").State != udldBidir {
		t.Fatalf("%+v", a.udld("eth1"))
	}
	last := b.r.list(nil)
	b.patience(0)
	b.r.list = func(*Config) []snapIface { k.wait(); return last }
	b.r.link = func(i *snapIface) { k.wait(); i.Up, i.Flaps = last[0].Up, last[0].Flaps }
	b.r.open = func(i snapIface) (snapConn, error) { k.wait(); return nil, errors.New("not now") }
	b.r.be = stuckTC{b.r.be, k}
	k.stick()
	done := make(chan struct{})
	go func() { defer close(done); w.run(200) }()
	select {
	case <-done:
	case <-time.After(20 * time.Second):
		t.Fatal("the loop waits for the kernel")
	}
	if k.asked.Load() == 0 {
		t.Fatal("nobody asked the stuck kernel")
	}
	if len(a.dis)+len(b.dis) != 0 || a.udld("eth1").State != udldBidir || a.cdp() != "eth1-B/eth1" {
		t.Errorf("%v %v %+v %q", a.dis, b.dis, a.udld("eth1"), a.cdp())
	}
	k.release()
	b.r.tcw.flush()
}
