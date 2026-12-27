package main

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"net"
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
)

// TestLinkOAMFrames holds the codec against frames written out by hand from IEEE 802.3
// clause 57 (figures 57-9 to 57-14 and table 57-12).
func TestLinkOAMFrames(t *testing.T) {
	src := mac6{2, 0, 0, 0, 0, 1}
	head := "0180c2000002" + "020000000001" + "8809" + "03"
	info := &lkInfo{Revision: 3, State: lkParserLoop | lkMuxDiscard, Config: lkCfgActive | lkCfgLoopback | lkCfgEvents, MaxPDU: 1518, OUI: [3]byte{0, 0, 0x0c}, Vendor: 7}
	tlv := "10" + "01" + "0003" + "05" + "0d" + "05ee" + "00000c" + "00000007"
	for _, c := range []struct {
		name string
		p    lkPDU
		hex  string
	}{
		{"information", lkPDU{Flags: lkLocalStable | lkRemoteStable, Local: info, Remote: info}, "0050" + "00" + "01" + tlv + "02" + tlv},
		{"event", lkPDU{Flags: 0x50, Code: lkCodeEvent, Seq: 9, Events: []lkEvent{
			{Type: lkEvSymbol, Stamp: 1, Window: 2, Threshold: 3, Errors: 4, Total: 5, Events: 6},
			{Type: lkEvFrame, Stamp: 1, Window: 10, Threshold: 1, Errors: 4, Total: 5, Events: 6},
			{Type: lkEvFramePeriod, Stamp: 1, Window: 10, Threshold: 1, Errors: 4, Total: 5, Events: 6},
			{Type: lkEvFrameSeconds, Stamp: 1, Window: 600, Threshold: 1, Errors: 4, Total: 5, Events: 6}}},
			"0050" + "01" + "0009" +
				"01280001" + "0000000000000002" + "0000000000000003" + "0000000000000004" + "0000000000000005" + "00000006" +
				"021a0001" + "000a" + "00000001" + "00000004" + "0000000000000005" + "00000006" +
				"031c0001" + "0000000a" + "00000001" + "00000004" + "0000000000000005" + "00000006" +
				"04120001" + "0258" + "0001" + "0004" + "00000005" + "00000006"},
		{"loopback control", lkPDU{Flags: 0x50, Code: lkCodeLoopback, Command: lkLoopEnable}, "0050" + "04" + "01"},
	} {
		want, _ := hex.DecodeString(head + c.hex)
		want = append(want, make([]byte, max(60-len(want), 0))...)
		got := c.p.frame(src)
		if !bytes.Equal(got, want) {
			t.Errorf("%s:\n got %x\nwant %x", c.name, got, want)
		}
		from, p, ok, err := parseLinkOAM(got)
		if !ok || err != nil || from != src || !reflect.DeepEqual(*p, c.p) {
			t.Errorf("%s: read back %+v %v %v, want %+v", c.name, p, ok, err, c.p)
		}
	}
	if _, _, ok, _ := parseLinkOAM((&lkPDU{}).frame(src)[:17]); ok {
		t.Error("a cut frame is read")
	}
	lacp := (&lkPDU{}).frame(src)
	lacp[14] = 1
	if _, _, ok, _ := parseLinkOAM(lacp); ok {
		t.Error("LACP is read as OAM")
	}
}

type lkFrame struct {
	from string
	f    []byte
}

// lkWorld joins ports of routers by links.
type lkWorld struct {
	t    *testing.T
	now  time.Time
	devs map[string]*lkDev
	to   map[string]string
	cut  map[string]bool // frames from this port are lost
	wire []lkFrame
	hear []string // frames that reached the bridge behind a port
}

type lkDev struct {
	name  string
	w     *lkWorld
	r     *linkOAMRuntime
	f     *fakePorts
	ports []string
	down  map[string]string // port -> cause
	cnt   map[string]*lkCounters
	n     int
}

type lkConn struct {
	d    *lkDev
	port string
	done chan struct{}
}

func (c *lkConn) Send(f []byte) error { // through the egress classifiers, as in the kernel
	c.d.send(c.port, f)
	return nil
}
func (c *lkConn) Recv([]byte) (int, error) { <-c.done; return 0, os.ErrClosed }
func (c *lkConn) Close() error             { close(c.done); return nil }

func (d *lkDev) send(port string, f []byte) {
	if d.down[port] != "" {
		return
	}
	if fr, ok, _ := d.f.run(port, true, tcFrame{b: slices.Clone(f), vlan: -1}); ok {
		d.w.wire = append(d.w.wire, lkFrame{d.name + "/" + port, fr.b})
	}
}

func newLKWorld(t *testing.T) *lkWorld {
	return &lkWorld{t: t, now: time.Unix(1_700_000_000, 0), devs: map[string]*lkDev{}, to: map[string]string{}, cut: map[string]bool{}}
}

func (w *lkWorld) join(a, b string) { w.to[a], w.to[b] = b, a }

func (w *lkWorld) router(name, text string, ports ...string) *lkDev {
	d := &lkDev{name: name, w: w, f: newFakePorts(w.t, ports...), ports: ports, down: map[string]string{}, cnt: map[string]*lkCounters{}, n: len(w.devs) + 1}
	for _, p := range ports {
		d.cnt[p] = &lkCounters{}
	}
	w.devs[name] = d
	d.boot(text)
	return d
}

func (d *lkDev) boot(text string) {
	r := newLinkOAMRuntime()
	d.r = r
	r.now = func() time.Time { return d.w.now }
	r.mono = func() int64 { return d.w.now.UnixNano() }
	r.open = func(i snapIface) (snapConn, error) { return &lkConn{d, i.Name, make(chan struct{})}, nil }
	r.openTC = d.f.open
	r.count = func(p string) lkCounters { return *d.cnt[p] }
	r.link = func(i *snapIface) {
		dev, p, _ := strings.Cut(d.w.to[d.name+"/"+i.Name], "/")
		i.Up = d.down[i.Name] == "" && d.w.devs[dev] != nil && d.w.devs[dev].down[p] == ""
	}
	r.list = func(*Config) (out []snapIface) {
		for n, p := range d.ports {
			i := snapIface{Name: p, Index: 10 + n, MAC: net.HardwareAddr{2, 0, 0, 0, byte(d.n), byte(n)}}
			r.link(&i)
			out = append(out, i)
		}
		return out
	}
	r.disable = func(p, cause, why string) error { d.down[p] = cause; return nil }
	r.enable = func(p, cause string) error {
		if d.down[p] == cause {
			delete(d.down, p)
		}
		return nil
	}
	d.patience(time.Minute)
	d.configure(text)
}

// patience is how long the router waits for the kernel's answers: the world has its own time.
func (d *lkDev) patience(w time.Duration) {
	d.r.lists.wait, d.r.links.wait, d.r.opens.wait, d.r.counts.wait, d.r.tcw.wait, d.r.actw.wait = w, w, w, w, w, w
}

func (d *lkDev) configure(text string) {
	d.w.t.Helper()
	d.r.configure(mustIOS(d.w.t, "router-id 10.0.0.1\nhostname "+d.name+"\n"+text))
	d.w.deliver()
}

func (w *lkWorld) deliver() {
	for n := 0; len(w.wire) > 0; n++ {
		if n > 5000 {
			w.t.Fatal("frames go round without end")
		}
		x := w.wire[0]
		w.wire = w.wire[1:]
		to := w.to[x.from]
		dev, port, _ := strings.Cut(to, "/")
		d := w.devs[dev]
		if d == nil || w.cut[x.from] || d.down[port] != "" {
			continue
		}
		d.cnt[port].Frames++
		if d.r != nil && [6]byte(x.f[:6]) == slowGroup {
			d.r.receive(port, x.f)
		}
		w.devs[dev].f.vm.now = uint64(w.now.UnixNano())
		fr, ok, back := d.f.run(port, false, tcFrame{b: slices.Clone(x.f), vlan: -1})
		for _, b := range back {
			w.wire = append(w.wire, lkFrame{dev + "/" + b.port, b.b})
		}
		if ok && [6]byte(x.f[:6]) != slowGroup {
			w.hear = append(w.hear, to+" "+string(fr.b[14:]))
		}
	}
}

func (w *lkWorld) run(seconds float64) {
	for range int(seconds * 5) {
		w.now = w.now.Add(200 * time.Millisecond)
		for _, n := range []string{"A", "B"} {
			if d := w.devs[n]; d != nil {
				d.f.vm.now = uint64(w.now.UnixNano())
				if d.r != nil {
					d.r.tick()
				}
				w.deliver()
			}
		}
	}
}

func (d *lkDev) port(p string) LinkOAMPortStatus {
	d.w.t.Helper()
	for _, x := range d.r.status().Ports {
		if x.Interface == p {
			return x
		}
	}
	d.w.t.Fatalf("%s: link OAM does not run on %s", d.name, p)
	return LinkOAMPortStatus{}
}

func (d *lkDev) has(p, what string) bool {
	return slices.ContainsFunc(d.port(p).Events, func(e LinkOAMEvent) bool { return strings.Contains(e.Text, what) })
}

// traffic sends an ordinary frame from the bridge of d and tells where it was heard.
func (d *lkDev) traffic(port, text string) []string {
	d.w.hear = nil
	d.send(port, append([]byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 2, 9, 9, 9, 9, 9, 8, 0}, text...))
	d.w.deliver()
	return d.w.hear
}

const lkOn = "interface eth1\n ethernet oam\n"

func lkPair(t *testing.T, a, b string) (*lkWorld, *lkDev, *lkDev) {
	w := newLKWorld(t)
	w.join("A/eth1", "B/eth1")
	return w, w.router("A", a, "eth1", "eth2"), w.router("B", b, "eth1", "eth2")
}

func TestLinkOAMDiscovery(t *testing.T) {
	w, a, b := lkPair(t, lkOn, lkOn+" ethernet oam mode passive\n")
	w.run(3)
	pa, pb := a.port("eth1"), b.port("eth1")
	if !pa.Up || !pb.Up || pa.Remote.Mode != "passive" || pb.Remote.Mode != "active" || pa.Remote.MAC != "02:00:00:00:02:00" {
		t.Fatalf("no session: %+v\n%+v", pa, pb)
	}
	// a second a frame, and no more
	n := pa.Counters.TxInfo
	w.run(20)
	if d := a.port("eth1").Counters.TxInfo - n; d < 18 || d > 22 {
		t.Errorf("%d information OAMPDUs in 20 seconds", d)
	}
	// only B hears A: the session ends at B when A falls silent, and at A when it hears so
	w.cut["B/eth1"] = true
	w.run(6)
	if pa = a.port("eth1"); pa.Up || pa.Remote != nil || !a.has("eth1", "silent") {
		t.Errorf("A does not notice: %+v", pa)
	}
	if b.port("eth1").Up {
		t.Error("B believes in a session that A has ended")
	}
	w.cut["B/eth1"] = false
	w.run(3)
	if !a.port("eth1").Up || !b.port("eth1").Up {
		t.Error("the session does not come back")
	}
	// two passive ends stay quiet
	w, a, b = lkPair(t, lkOn+" ethernet oam mode passive\n", lkOn+" ethernet oam mode passive\n")
	w.run(5)
	if x := a.port("eth1"); x.Counters.TxInfo != 0 || b.port("eth1").Counters.TxInfo != 0 || x.State != string(lkWait) {
		t.Errorf("a passive end begins: %+v", x)
	}
	// a link that is looped is no neighbor
	w = newLKWorld(t)
	w.join("A/eth1", "A/eth1")
	a = w.router("A", lkOn, "eth1")
	w.run(3)
	if x := a.port("eth1"); x.Up || x.Remote != nil || x.Counters.Looped == 0 {
		t.Errorf("a port finds itself: %+v", x)
	}
}

func TestLinkOAMRemoteFailure(t *testing.T) {
	act := " ethernet oam remote-failure dying-gasp action error-disable-interface\n"
	w, a, b := lkPair(t, lkOn, lkOn+act)
	w.run(3)
	a.r.gasp()
	w.deliver()
	if !b.has("eth1", "dying-gasp") || b.down["eth1"] != errOAMRemote {
		t.Fatalf("B: %+v, down %v", b.port("eth1"), b.down)
	}
	b.configure(lkOn) // the action is taken off: the port comes back
	if b.down["eth1"] != "" {
		t.Error("the port stays down without the action")
	}
	w.run(4)
	if !b.port("eth1").Up {
		t.Error("no session after the failure")
	}
}

func TestLinkOAMMonitor(t *testing.T) {
	w, a, b := lkPair(t, lkOn+" ethernet oam link-monitor frame window 10\n ethernet oam link-monitor frame threshold low 5\n ethernet oam link-monitor frame threshold high 50\n"+
		" ethernet oam link-monitor high-threshold action error-disable-interface\n ethernet oam link-monitor frame-seconds window 100\n ethernet oam link-monitor frame-period window 1\n", lkOn)
	w.run(3)
	c := a.cnt["eth1"]
	w.run(1)
	c.Errors += 4 // below the threshold of "frame"
	w.run(2.2)
	if a.has("eth1", "errored frames in a window of 10 x") {
		t.Error("an event below the threshold")
	}
	c.Errors += 6
	c.Frames += 10000
	w.run(3)
	if !a.has("eth1", "6 errored frames in a window of 10 x 100 ms (threshold 5)") || !a.has("eth1", "errored frames in a window of 1 x 10000 frames") {
		t.Errorf("no events: %+v", a.port("eth1").Events)
	}
	if !b.has("eth1", "6 errored frames in 1 s") {
		t.Errorf("B was not told: %+v", b.port("eth1").Events)
	}
	n := 0
	for _, e := range b.port("eth1").Events {
		n += int(b2i(strings.Contains(e.Text, "6 errored frames in 1 s")))
	}
	if n != 1 {
		t.Errorf("the event is there %d times", n)
	}
	w.run(10)
	if !a.has("eth1", "2 errored seconds in a window of 100 x") {
		t.Errorf("no errored seconds: %+v", a.port("eth1").Events)
	}
	if a.down["eth1"] != "" {
		t.Error("the port is down below the high threshold")
	}
	c.Errors += 60
	w.run(2)
	if a.down["eth1"] != errOAMMonitor || !b.has("eth1", "critical-event") {
		t.Errorf("the high threshold: down %v, B %+v", a.down, b.port("eth1").Events)
	}
	// off
	w, a, _ = lkPair(t, lkOn+" no ethernet oam link-monitor on\n", lkOn)
	w.run(3)
	a.cnt["eth1"].Errors += 1000
	w.run(20)
	if a.has("eth1", "errored") {
		t.Error("events although monitoring is off")
	}
}

const lkLoopOK = lkOn + " ethernet oam remote-loopback supported\n"

func TestLinkOAMLoopback(t *testing.T) {
	w, a, b := lkPair(t, lkLoopOK, lkLoopOK)
	ask := func(d *lkDev, action string) error {
		err := d.r.loopback(linkOAMLoopReq{Interface: "eth1", Action: action})
		w.deliver()
		return err
	}
	open := func(when string) {
		t.Helper()
		if h := a.traffic("eth1", "x"); !slices.Equal(h, []string{"B/eth1 x"}) {
			t.Errorf("%s: from A: %v", when, h)
		}
		if h := b.traffic("eth1", "y"); !slices.Equal(h, []string{"A/eth1 y"}) {
			t.Errorf("%s: from B: %v", when, h)
		}
		if n := len(a.f.on) + len(b.f.on); n != 0 {
			t.Errorf("%s: programs left: %v %v", when, a.f.attached(), b.f.attached())
		}
	}
	if err := ask(a, "start"); err == nil {
		t.Error("a loopback without a session")
	}
	w.run(3)
	open("before")
	if err := ask(a, "start"); err != nil {
		t.Fatal(err)
	}
	w.run(1)
	if a.port("eth1").Loopback != "remote" || b.port("eth1").Loopback != "local" {
		t.Fatalf("A %s, B %s", a.port("eth1").Loopback, b.port("eth1").Loopback)
	}
	// no frame of either bridge gets anywhere, for as long as it takes
	for range 20 {
		if h := append(a.traffic("eth1", "x"), b.traffic("eth1", "y")...); len(h) != 0 {
			t.Fatalf("traffic during the loopback: %v", h)
		}
		w.run(1)
	}
	res, err := a.r.test(linkOAMLoopReq{Interface: "eth1", Count: 50, Size: 200}, nil, func(time.Duration) { w.deliver() })
	if err != nil || res != (LinkOAMTest{50, 50, 0}) {
		t.Errorf("test: %+v %v", res, err)
	}
	if err := ask(b, "stop"); err == nil {
		t.Error("the end that sends back can stop what it did not start")
	}
	if err := ask(a, "stop"); err != nil {
		t.Fatal(err)
	}
	w.run(1)
	open("after")

	// the end that asked disappears: the other one stops by itself
	_ = ask(a, "start")
	w.run(1)
	w.cut["A/eth1"] = true
	w.run(6)
	if x := b.port("eth1"); x.Loopback != "none" {
		t.Errorf("B still sends back: %s", x.Loopback)
	}
	w.cut["A/eth1"] = false
	w.run(8)
	open("after silence")

	// the daemon that sends back dies: its port is an ordinary one after five seconds
	_ = ask(a, "start")
	w.run(1)
	b.r = nil
	if h := a.traffic("eth1", "x"); len(h) != 0 {
		t.Errorf("%v", h)
	}
	w.run(6)
	if h := b.traffic("eth1", "y"); len(h) != 1 {
		t.Errorf("the port of a dead daemon: %v", h)
	}
	b.boot(lkLoopOK) // and the next run takes the programs off
	w.run(8)
	open("after a crash")

	// not where it is not allowed
	b.configure(lkOn)
	w.run(1)
	if err := ask(a, "start"); err == nil || !strings.Contains(err.Error(), "does not support") {
		t.Errorf("start: %v", err)
	}
	a.f.fail = fmt.Errorf("no eBPF")
	b.configure(lkLoopOK)
	a.r.be = nil
	w.run(1)
	if err := ask(a, "start"); err == nil || a.port("eth1").Loopback != "none" {
		t.Errorf("a loopback without classifiers: %v", err)
	}
	a.f.fail = nil

	// taking the configuration away ends it
	_ = ask(a, "start")
	w.run(1)
	a.configure(lkOn)
	w.run(2)
	open("without the configuration")
	a.configure(lkLoopOK)
	w.run(2)
	_ = ask(b, "start")
	w.run(1)
	b.r.shutdown(false)
	w.deliver()
	b.r = nil
	w.run(6)
	open("after the end of the unit")
}

// Both ends ask at the same time: the higher address wins, and nobody hangs.
func TestLinkOAMLoopbackRace(t *testing.T) {
	w, a, b := lkPair(t, lkLoopOK, lkLoopOK)
	w.run(3)
	for _, d := range []*lkDev{a, b} {
		d.r.mu.Lock()
		if err := d.r.eng.startLoop("eth1", w.now); err != nil {
			t.Fatal(err)
		}
		d.r.mu.Unlock()
	}
	a.r.flush()
	b.r.flush()
	w.deliver()
	w.run(3)
	if a.port("eth1").Loopback != "local" || b.port("eth1").Loopback != "remote" {
		t.Errorf("A %s, B %s", a.port("eth1").Loopback, b.port("eth1").Loopback)
	}
}

// inTime fails the test when f waits for the kernel.
func inTime(t *testing.T, f func()) {
	t.Helper()
	done := make(chan struct{})
	go func() { defer close(done); f() }()
	select {
	case <-done:
	case <-time.After(20 * time.Second):
		t.Fatal("a loop waits for the kernel")
	}
}

// stuckIndex cannot tell which device a port is.
type stuckIndex struct {
	tcBackend
	k *stall
}

func (s stuckIndex) Index(port string) int { s.k.wait(); return s.tcBackend.Index(port) }

// A session and a loopback go on while the kernel is stuck, and a loopback ends in time; one
// that the kernel does not confirm does not start.
func TestLinkOAMOutlivesStuckKernel(t *testing.T) {
	k := newStall(t)
	w, a, b := lkPair(t, lkLoopOK, lkLoopOK)
	w.run(3)
	if err := a.r.loopback(linkOAMLoopReq{Interface: "eth1", Action: "start"}); err != nil {
		t.Fatal(err)
	}
	w.run(1)
	if a.port("eth1").Loopback != "remote" || b.port("eth1").Loopback != "local" {
		t.Fatalf("no loopback: %+v", b.port("eth1"))
	}
	last := b.r.list(nil)
	b.patience(0)
	b.r.list = func(*Config) []snapIface { k.wait(); return last }
	b.r.link = func(i *snapIface) { k.wait(); i.Up = true }
	b.r.count = func(string) lkCounters { k.wait(); return lkCounters{} }
	b.r.be = stuckIndex{b.r.be, k}
	k.stick()
	sessions := a.port("eth1").Counters.Sessions
	inTime(t, func() { w.run(20) })
	if k.asked.Load() == 0 {
		t.Fatal("nobody asked the stuck kernel")
	}
	if x := a.port("eth1"); !x.Up || x.Counters.Sessions != sessions || x.Loopback != "remote" || b.port("eth1").Loopback != "local" {
		t.Errorf("the session or the loopback ended: %+v", x)
	}
	if h := a.traffic("eth1", "x"); len(h) != 0 {
		t.Errorf("a frame gets through a port in loopback: %v", h)
	}
	inTime(t, func() {
		if err := a.r.loopback(linkOAMLoopReq{Interface: "eth1", Action: "stop"}); err != nil {
			t.Error(err)
		}
		w.run(2)
	})
	if h := b.traffic("eth1", "y"); len(h) != 1 || b.port("eth1").Loopback != "none" {
		t.Errorf("the port stays closed: %v", h)
	}
	inTime(t, func() {
		err := b.r.loopback(linkOAMLoopReq{Interface: "eth1", Action: "start"})
		if err == nil || !strings.Contains(err.Error(), "not be safe") {
			t.Errorf("a loopback nobody confirmed: %v", err)
		}
		w.run(2)
	})
	if !a.port("eth1").Up || b.port("eth1").Loopback != "none" {
		t.Errorf("%+v", b.port("eth1"))
	}
	k.release()
	b.r.tcw.flush()
	w.run(2)
	if h := b.traffic("eth1", "z"); len(h) != 1 {
		t.Errorf("after the kernel is back: %v", h)
	}
}

func TestLinkOAMConfig(t *testing.T) {
	text := "router-id 10.0.0.1\ninterface eth1\n ethernet oam\n ethernet oam mode passive\n ethernet oam max-rate 5\n ethernet oam min-rate 2\n ethernet oam timeout 10\n" +
		" no ethernet oam link-monitor on\n ethernet oam link-monitor frame window 20\n ethernet oam link-monitor receive-crc threshold high 7\n" +
		" ethernet oam link-monitor high-threshold action error-disable-interface\n ethernet oam remote-failure critical-event action error-disable-interface\n" +
		" ethernet oam remote-loopback supported\n ethernet oam remote-loopback timeout 4\n!\n"
	c := mustIOS(t, text)
	out := renderIOS(c)
	for _, l := range strings.Split(text, "\n") {
		if !strings.Contains(out, l) {
			t.Errorf("%q is missing in\n%s", l, out)
		}
	}
	if c2 := mustIOS(t, out); !reflect.DeepEqual(c.LinkOAM, c2.LinkOAM) {
		t.Errorf("round trip: %+v, %+v", c.LinkOAM, c2.LinkOAM)
	}
	c = mustIOS(t, "router-id 10.0.0.1\ninterface eth1\n ethernet oam mode active\n ethernet oam timeout 5\n ethernet oam link-monitor on\n ethernet oam link-monitor frame threshold high none\n!\n")
	if c.LinkOAM != nil {
		t.Errorf("lines that state defaults: %+v", c.LinkOAM)
	}
}

func TestLinkOAMVPPModes(t *testing.T) {
	c := idIOS(t, "dataplane vpp\n port eth1 af-packet v1\n port eth2 af-packet v2\ninterface eth1\n ethernet oam\ninterface eth2\n ethernet oam timeout 9\n")
	m := vppPortModes(c)
	if !strings.Contains(m["eth1"], "link OAM") || m["eth2"] != "" {
		t.Errorf("modes: %v", m)
	}
}

func linkOAMSeeds() [][]byte {
	src := mac6{2, 0, 0, 0, 0, 1}
	i := &lkInfo{Config: lkCfgActive | lkCfgLoopback | lkCfgEvents, MaxPDU: 1518}
	return [][]byte{
		(&lkPDU{Flags: 0x50, Local: i}).frame(src),
		(&lkPDU{Flags: 0x57, Local: i, Remote: i}).frame(src),
		(&lkPDU{Flags: 0x50, Code: lkCodeEvent, Seq: 2, Events: []lkEvent{{Type: lkEvSymbol}, {Type: lkEvFrame}, {Type: lkEvFramePeriod}, {Type: lkEvFrameSeconds}}}).frame(src),
		(&lkPDU{Flags: 0x50, Code: lkCodeLoopback, Command: lkLoopEnable}).frame(src),
		(&lkPDU{Flags: 0x50, Code: lkCodeVarReq}).frame(src),
	}
}

type lkNoHost struct{}

func (lkNoHost) Send(string, []byte)                {}
func (lkNoHost) Counters(string) (lkCounters, bool) { return lkCounters{}, true }
func (lkNoHost) Loop(string, int) error             { return nil }
func (lkNoHost) Disable(string, string, string)     {}

// linkOAMFuzz gives a frame to a port with a session.
func linkOAMFuzz(b []byte) {
	now := time.Unix(1_800_000_000, 0)
	e := newLKEngine(lkNoHost{})
	e.configure(&LinkOAMConfig{Ports: []LinkOAMPort{{Interface: "eth1", Enabled: true, Loopback: true}}}, now)
	e.setPorts(map[string]snapIface{"eth1": {Name: "eth1", Index: 1, Up: true, MAC: net.HardwareAddr{2, 0, 0, 0, 0, 9}}})
	e.tick(now)
	e.receive("eth1", linkOAMSeeds()[0], now)
	e.receive("eth1", b, now)
	e.tick(now.Add(time.Second))
}
