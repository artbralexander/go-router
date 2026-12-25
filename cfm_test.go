package main

import (
	"fmt"
	"maps"
	"os"
	"slices"
	"strings"
	"testing"
	"time"
)

// oamNet is a network of bridges in memory. Every port has its classifiers (they run in
// the interpreter) and every bridge its daemon, so a frame takes the way it takes in the
// kernel: ingress, bridge, egress, wire.
type oamNet struct {
	t       testing.TB
	now     time.Time
	bridges map[string]*oamBridge
	queue   []func()
	hops    int
	wire    func(from *oamBridge, f tcFrame) (delay time.Duration, lost bool) // what a link does
	data    func(b *oamBridge, port string, f tcFrame)                        // frames that are not OAM's, where they leave
}

type oamBridge struct {
	net   *oamNet
	name  string
	id    int
	fp    *fakePorts
	dev   *oamDevice
	rt    *cfmRuntime
	cfg   *Config
	fdb   map[string]string // "vlan mac" -> port
	down  map[string]bool
	block map[string]bool
	peer  map[string]oamEnd
	host  []tcFrame // what reached the bridge itself
	quit  chan struct{}
	skew  time.Duration // how far the bridge's clock is ahead
	alarm []cfmAlarm
	vlans map[string]map[int]vlanFlags // what the ports really have, for those in it (erps_run_test.go)
}

func (b *oamBridge) portVLANs(port string) map[int]vlanFlags {
	if v, ok := b.vlans[port]; ok {
		return v
	}
	return cfmPortVLANs(b.cfg, port)
}

type oamEnd struct {
	b    *oamBridge
	port string
}

const testOAMIndex = 99

func newOAMNet(t testing.TB) *oamNet {
	return &oamNet{t: t, now: time.Unix(1_800_000_000, 0), bridges: map[string]*oamBridge{}}
}

func (n *oamNet) bridge(name string, ports ...string) *oamBridge {
	b := &oamBridge{net: n, name: name, id: len(n.bridges) + 1, fp: newFakePorts(n.t, ports...), fdb: map[string]string{}, down: map[string]bool{}, block: map[string]bool{},
		peer: map[string]oamEnd{}, quit: make(chan struct{})}
	b.fp.ifs[oamDevName] = testOAMIndex
	b.dev = &oamDevice{open: func() (oamIO, error) { return b, nil }}
	b.rt = newCFMRuntime(b.dev, b.fp.open, b)
	b.rt.now = func() time.Time { return n.now.Add(b.skew) }
	b.rt.eng.clock = b.rt.now
	b.rt.tcw.wait = time.Minute // the net has its own time
	n.bridges[name] = b
	n.t.Cleanup(func() { close(b.quit) })
	return b
}

func (n *oamNet) link(a *oamBridge, ap string, b *oamBridge, bp string) {
	a.peer[ap], b.peer[bp] = oamEnd{b, bp}, oamEnd{a, ap}
}

func (b *oamBridge) load(text string) {
	b.net.t.Helper()
	c, err := parseIOS("hostname " + b.name + "\nrouter-id 1.1.1." + fmt.Sprint(b.id) + "\n" + text)
	if err != nil {
		b.net.t.Fatal(err)
	}
	b.cfg = c
	if err := b.rt.configure(c); err != nil {
		b.net.t.Fatal(err)
	}
	b.rt.eng.clock = b.rt.now
}

// oamKernelView
func (b *oamBridge) mac(port string) mac6 {
	return mac6{0x02, 0, 0, 0, byte(b.id), byte(b.fp.ifs[port])}
}
func (b *oamBridge) Port(name string) (oamPort, bool) {
	i := b.fp.ifs[name]
	return oamPort{i, b.mac(name)}, i != 0
}
func (b *oamBridge) Status(p string, _ int) (bool, bool) { return !b.down[p], !b.block[p] }
func (b *oamBridge) FDB(_ string, vlan int, m mac6) (string, bool) {
	p, ok := b.fdb[fmt.Sprint(vlan, m)]
	return p, ok
}

// oamIO
func (b *oamBridge) Index() int { return testOAMIndex }
func (b *oamBridge) Recv([]byte) (int, time.Time, error) {
	<-b.quit
	return 0, time.Time{}, os.ErrClosed
}
func (b *oamBridge) Close() error            { return nil }
func (b *oamBridge) Members(string) []string { return slices.Sorted(maps.Keys(b.fp.ifs)) }
func (b *oamBridge) Send(ifindex, mark int, f []byte) error {
	port := b.fp.name(ifindex)
	fr := untagTest(f)
	switch mark {
	case oamMarkUp:
		fr.mark = oamMarkUp
		b.net.queue = append(b.net.queue, func() { b.receive(port, fr) })
	case oamMarkOver:
		b.net.queue = append(b.net.queue, func() { b.leave(port, "", fr) })
	default:
		fr.mark = oamMarkDown
		b.net.queue = append(b.net.queue, func() { b.leave(port, "", fr) })
	}
	return nil
}

func untagTest(f []byte) tcFrame {
	f = slices.Clone(f)
	if f[12] == 0x81 && f[13] == 0 {
		v := int(f[14])<<8 | int(f[15])
		return tcFrame{b: append(f[:12:12], f[16:]...), vlan: v & 0xfff}
	}
	return tcFrame{b: f, vlan: -1}
}

func (b *oamBridge) punted(sent []tcSent) {
	for _, s := range sent {
		if s.port == oamDevName && s.rx {
			b.dev.receive(slices.Clone(s.b), b.net.now.Add(b.skew))
		}
	}
}

// receive is a frame that arrives at a port, from the wire or from an up MEP.
func (b *oamBridge) receive(port string, fr tcFrame) {
	if b.down[port] {
		return
	}
	fr, ok, sent := b.fp.run(port, false, fr)
	b.punted(sent)
	if !ok || b.block[port] || b.cfg == nil {
		return
	}
	if fr.mark != 0 {
		b.net.t.Fatalf("%s: a frame enters the bridge with mark %#x", b.name, fr.mark)
	}
	vlans := b.portVLANs(port)
	v := fr.vlan
	if v < 0 {
		for id, f := range vlans {
			if f.PVID {
				v = id
			}
		}
	}
	if _, ok := vlans[v]; !ok {
		return
	}
	src, dst := mac6(fr.b[6:12]), mac6(fr.b[:6])
	b.fdb[fmt.Sprint(v, src)] = port
	if dst[0]&1 != 0 || dst == b.mac(port) {
		b.host = append(b.host, fr)
	}
	out := ""
	if dst[0]&1 == 0 {
		out = b.fdb[fmt.Sprint(v, dst)]
	}
	for _, p := range slices.Sorted(maps.Keys(b.fp.ifs)) {
		f, ok := b.portVLANs(p)[v]
		if p == port || !ok || b.block[p] || out != "" && p != out {
			continue
		}
		x := fr
		x.b, x.vlan = slices.Clone(fr.b), v
		b.leave(p, port, x)
		_ = f
	}
}

func (b *oamBridge) leave(port, from string, fr tcFrame) {
	if f, ok := b.portVLANs(port)[fr.vlan]; ok && f.Untagged && from != "" {
		fr.vlan = -1 // the bridge took the tag off before the classifiers
	}
	fr.iif = from
	fr, ok, sent := b.fp.run(port, true, fr)
	b.punted(sent)
	if !ok || b.down[port] {
		return
	}
	if b.net.data != nil && (fr.b[12] != 0x89 || fr.b[13] != 0x02) {
		b.net.data(b, port, fr)
	}
	if o := b.peer[port]; o.b != nil {
		fr.mark, fr.iif = 0, ""
		var d time.Duration
		if b.net.wire != nil {
			var lost bool
			if d, lost = b.net.wire(b, fr); lost {
				return
			}
		}
		b.net.queue = append(b.net.queue, func() {
			b.net.now = b.net.now.Add(d)
			o.b.receive(o.port, fr)
		})
	}
}

func (n *oamNet) run() {
	n.t.Helper()
	for i := 0; len(n.queue) > 0; i++ {
		f := n.queue[0]
		n.queue = n.queue[1:]
		f()
		if i > 100000 {
			n.t.Fatal("the frames never end: a loop")
		}
	}
}

func (n *oamNet) advance(d time.Duration) {
	n.t.Helper()
	const step = 100 * time.Millisecond
	for end := n.now.Add(d); n.now.Before(end); {
		n.now = n.now.Add(step)
		for _, k := range slices.Sorted(maps.Keys(n.bridges)) {
			b := n.bridges[k]
			b.rt.mu.Lock()
			b.rt.eng.tick(n.now)
			b.alarm = append(b.alarm, b.rt.alarms...)
			b.rt.mu.Unlock()
			b.rt.flush()
		}
		n.run()
	}
}

func (b *oamBridge) point(mpid int) CFMPoint {
	for _, p := range b.rt.status().Points {
		if p.MPID == mpid {
			return p
		}
	}
	return CFMPoint{Idle: "none"}
}

func (b *oamBridge) remote(mpid int) CFMRemote {
	for _, r := range b.rt.status().Remote {
		if r.MPID == mpid {
			return r
		}
	}
	return CFMRemote{}
}

func (n *oamNet) ping(b *oamBridge, q cfmAskReq) (who []string) {
	n.t.Helper()
	b.rt.mu.Lock()
	m, to, err := b.rt.source(&q)
	if err != nil {
		b.rt.mu.Unlock()
		n.t.Fatal(err)
	}
	b.rt.eng.sendLBM(m, to, []byte("x"), func(from mac6, _ *cfmMEPState, _ *oamPDU, _ time.Time) { who = append(who, mac6Text(from)) })
	b.rt.mu.Unlock()
	n.run()
	slices.Sort(who)
	return who
}

func (n *oamNet) trace(b *oamBridge, q cfmAskReq, ttl int) CFMTrace {
	n.t.Helper()
	b.rt.mu.Lock()
	m, to, err := b.rt.source(&q)
	if err != nil {
		b.rt.mu.Unlock()
		n.t.Fatal(err)
	}
	t := b.rt.eng.startTrace(m, to, q.MPID, ttl, n.now)
	b.rt.mu.Unlock()
	n.run()
	return t.line(n.now)
}

// Three bridges in a row. The customer's domain (level 5) goes from the outer ports of a
// and c, up MEPs, through MIPs in b; the operator's (level 2) runs on the link a-b.
const (
	cfmTestA = `vlan 10
ethernet cfm global
ethernet cfm domain CUST level 5
 service S10 vlan 10
  continuity-check
  continuity-check interval 1s
ethernet cfm domain OPER level 2
 service L vlan 10 direction down
  continuity-check
  continuity-check interval 1s
interface eth1
 switchport mode access
 switchport access vlan 10
 ethernet cfm mep domain CUST mpid 1 vlan 10
interface eth2
 switchport mode trunk
 ethernet cfm mep domain OPER mpid 101 vlan 10
`
	cfmTestB = `vlan 10
ethernet cfm global
ethernet cfm domain CUST level 5
 mip auto-create
 service S10 vlan 10
ethernet cfm domain OPER level 2
 service L vlan 10 direction down
  continuity-check
  continuity-check interval 1s
interface eth1
 switchport mode trunk
 ethernet cfm mep domain OPER mpid 102 vlan 10
interface eth2
 switchport mode trunk
`
	cfmTestC = `vlan 10
ethernet cfm global
ethernet cfm domain CUST level 5
 service S10 vlan 10
  continuity-check
  continuity-check interval 1s
interface eth1
 switchport mode trunk
interface eth2
 switchport mode access
 switchport access vlan 10
 ethernet cfm mep domain CUST mpid 2 vlan 10
`
)

func cfmChain(t testing.TB) (n *oamNet, a, b, c *oamBridge) {
	n = newOAMNet(t)
	a, b, c = n.bridge("a", "eth1", "eth2"), n.bridge("b", "eth1", "eth2"), n.bridge("c", "eth1", "eth2")
	n.link(a, "eth2", b, "eth1")
	n.link(b, "eth2", c, "eth1")
	a.load(cfmTestA)
	b.load(cfmTestB)
	c.load(cfmTestC)
	return
}

func TestCFMContinuity(t *testing.T) {
	n, a, b, c := cfmChain(t)
	n.advance(3 * time.Second)
	for _, x := range []struct {
		b    *oamBridge
		mpid int
		mac  mac6
	}{{a, 2, cfmUpMAC(c.mac("eth2"))}, {c, 1, cfmUpMAC(a.mac("eth1"))}, {a, 102, b.mac("eth1")}, {b, 101, a.mac("eth2")}} {
		if r := x.b.remote(x.mpid); !r.Up || r.MAC != mac6Text(x.mac) || r.Port != "Up" || r.Iface != "Up" || r.RDI {
			t.Errorf("%s sees MEP %d as %+v", x.b.name, x.mpid, r)
		}
	}
	// the customers' ports get none of it
	for _, x := range []*oamBridge{a, c} {
		if x.point(map[*oamBridge]int{a: 1, c: 2}[x]).CCMRx == 0 {
			t.Errorf("%s: no CCM was counted", x.name)
		}
	}

	// b's side of the link to a fails one way: a hears nothing any more and says so
	b.down["eth1"] = true
	n.advance(10 * time.Second)
	if r := a.remote(102); r.Up || r.State != "down" {
		t.Errorf("MEP 102 is still up: %+v", r)
	}
	if r := a.remote(2); r.Up {
		t.Errorf("MEP 2 is still up: %+v", r)
	}
	if p := a.point(101); !p.RDI || p.Alarm != "RemoteCCM" || !slices.Contains(p.Defects, "RemoteCCM") {
		t.Errorf("%+v", p)
	}
	if len(a.alarm) != 2 {
		t.Errorf("alarms: %+v", a.alarm)
	}
	b.down["eth1"] = false
	n.advance(1500 * time.Millisecond)
	if r := a.remote(2); !r.Up {
		t.Errorf("MEP 2 did not come back: %+v", r)
	}
	n.advance(15 * time.Second)
	if p := a.point(101); p.RDI || p.Alarm != "" || len(p.Defects) != 0 {
		t.Errorf("after the repair: %+v", p)
	}
	if len(a.alarm) != 4 || a.alarm[3].Defect != 0 {
		t.Errorf("alarms after the repair: %+v", a.alarm)
	}
	if st := a.rt.status(); len(st.Errors) != 0 {
		t.Errorf("errors after the repair: %+v", st.Errors)
	}
}

func TestCFMInterfaceStatusAndRDI(t *testing.T) {
	n, a, _, c := cfmChain(t)
	n.advance(3 * time.Second)
	// c's customer port goes down: the up MEP still sends, through the other ports, and
	// says so; it hears nothing, which it does not take for a loss
	c.down["eth2"] = true
	n.advance(20 * time.Second)
	if r := a.remote(2); !r.Up || r.Iface != "Down" || r.Port != "Up" && r.Port != "Blocked" {
		t.Fatalf("%+v", r)
	}
	if p := a.point(1); !slices.Contains(p.Defects, "MACstatus") || p.Alarm != "MACstatus" || !p.RDI {
		t.Errorf("%+v", p)
	}
	if r := c.remote(1); !r.Up {
		t.Errorf("a deaf MEP lost its neighbor: %+v", r)
	}
	c.down["eth2"] = false
	n.advance(500 * time.Millisecond)
	if r := c.remote(1); !r.Up {
		t.Errorf("lost right after the port came back: %+v", r)
	}
	n.advance(2 * time.Second)
	if r := c.remote(1); !r.Up || r.RDI {
		t.Errorf("a's MEP has no defect any more: %+v", r)
	}
	n.advance(15 * time.Second)
	if p := a.point(1); len(p.Defects) != 0 || p.Alarm != "" {
		t.Errorf("%+v", p)
	}
}

func TestCFMLoopback(t *testing.T) {
	n, a, b, c := cfmChain(t)
	n.advance(3 * time.Second)
	if who := n.ping(a, cfmAskReq{Domain: "CUST", VLAN: 10, MPID: 2}); !slices.Equal(who, []string{mac6Text(cfmUpMAC(c.mac("eth2")))}) {
		t.Errorf("ping to MEP 2: %v", who)
	}
	if who := n.ping(a, cfmAskReq{Domain: "OPER", VLAN: 10, MPID: 102}); !slices.Equal(who, []string{mac6Text(b.mac("eth1"))}) {
		t.Errorf("ping to MEP 102: %v", who)
	}
	// both MIPs of b
	for _, p := range []string{"eth1", "eth2"} {
		m := mac6Text(cfmUpMAC(b.mac(p)))
		if who := n.ping(a, cfmAskReq{Domain: "CUST", Service: "S10", MAC: m}); !slices.Equal(who, []string{m}) {
			t.Errorf("ping to the MIP on %s: %v", p, who)
		}
	}
	if who := n.ping(a, cfmAskReq{Domain: "CUST", VLAN: 10}); len(who) != 1 {
		t.Errorf("multicast ping: %v", who)
	}
	if who := n.ping(a, cfmAskReq{Domain: "CUST", VLAN: 10, MAC: "02:02:02:02:02:02"}); len(who) != 0 {
		t.Errorf("somebody answered for an address that does not exist: %v", who)
	}
}

func TestCFMLinktrace(t *testing.T) {
	n, a, b, c := cfmChain(t)
	n.advance(3 * time.Second)
	tr := n.trace(a, cfmAskReq{Domain: "CUST", VLAN: 10, MPID: 2}, 64)
	if !tr.Reached || len(tr.Hops) != 2 {
		t.Fatalf("%+v", tr)
	}
	h := tr.Hops[0]
	if h.Hop != 1 || h.Host != "b" || h.Ingress != "eth1" || h.InAction != "IngOk" || h.Egress != "eth2" || h.OutAction != "EgrOK" || h.Relay != "RlyFDB" || !h.Forwarded {
		t.Errorf("hop 1: %+v", h)
	}
	h = tr.Hops[1]
	if h.Hop != 2 || h.Host != "c" || h.Relay != "RlyHit" || !h.Terminal || h.Egress != "eth2" || h.MAC != mac6Text(cfmUpMAC(c.mac("eth2"))) {
		t.Errorf("hop 2: %+v", h)
	}
	if tr := n.trace(a, cfmAskReq{Domain: "CUST", VLAN: 10, MPID: 2}, 1); tr.Reached || len(tr.Hops) != 1 || tr.Hops[0].Forwarded {
		t.Errorf("ttl 1: %+v", tr)
	}
	// the target is the MIP itself, on either side of b
	for _, p := range []string{"eth1", "eth2"} {
		tr = n.trace(a, cfmAskReq{Domain: "CUST", VLAN: 10, MAC: mac6Text(cfmUpMAC(b.mac(p)))}, 64)
		if p == "eth1" && (!tr.Reached || len(tr.Hops) != 1) {
			t.Errorf("trace to the MIP on %s: %+v", p, tr)
		}
	}
	// a station that only the forwarding tables know
	host := mac6{2, 9, 9, 9, 9, 9}
	for _, x := range []struct {
		b *oamBridge
		p string
	}{{a, "eth2"}, {b, "eth2"}, {c, "eth2"}} {
		x.b.fdb[fmt.Sprint(10, host)] = x.p
	}
	tr = n.trace(a, cfmAskReq{Domain: "CUST", VLAN: 10, MAC: mac6Text(host)}, 64)
	if tr.Reached || len(tr.Hops) != 2 || tr.Hops[1].Relay != "RlyFDB" || !tr.Hops[1].Terminal {
		t.Errorf("trace to a station: %+v", tr)
	}
	// a port that spanning tree blocks: the trace ends there and says why
	b.block["eth2"] = true
	tr = n.trace(a, cfmAskReq{Domain: "CUST", VLAN: 10, MPID: 2}, 64)
	if len(tr.Hops) != 1 || tr.Hops[0].OutAction != "EgrBlocked" || tr.Hops[0].Forwarded {
		t.Errorf("trace to a blocked port: %+v", tr)
	}
}

func TestCFMWrongCCMs(t *testing.T) {
	n, a, b, c := cfmChain(t)
	n.advance(3 * time.Second)
	bad := func(want, defect string) {
		t.Helper()
		n.advance(6 * time.Second)
		st := a.rt.status()
		if len(st.Errors) == 0 || !slices.ContainsFunc(st.Errors, func(e CFMErrorLine) bool { return strings.Contains(e.Reason, want) }) {
			t.Errorf("%s: %+v", want, st.Errors)
		}
		if p := a.point(1); !slices.Contains(p.Defects, defect) {
			t.Errorf("%s: %+v", want, p)
		}
	}
	c.load(strings.Replace(cfmTestC, "service S10", "service S11", 1))
	bad("another domain or service", "XconCCM")
	c.load(strings.Replace(cfmTestC, "mpid 2", "mpid 1", 1))
	bad("another MEP has this MEP's ID", "ErrorCCM")
	c.load(strings.Replace(cfmTestC, "interval 1s", "interval 100ms", 1))
	bad("interval", "ErrorCCM")
	c.load(strings.Replace(cfmTestC, "level 5", "level 4", 1))
	// b's MIPs are at level 5 only: the frames pass and reach a's up MEP of level 5
	bad("lower maintenance level", "XconCCM")
	_ = b
}

// The levels: a MEP keeps its own and the lower ones from passing, in both directions,
// and higher ones pass.
func TestCFMLevels(t *testing.T) {
	n, a, _, _ := cfmChain(t)
	n.advance(time.Second)
	ccm := func(level, vid int) tcFrame {
		f := untagTest(oamFrame(oamGroup(level, false), mac6{2, 8, 8, 8, 8, 8}, vid, 0, (&ccmMsg{Period: 4, MEPID: 9}).pdu(level).encode()))
		return f
	}
	for _, x := range []struct {
		port   string
		egress bool
		level  int
		vid    int
		pass   bool
	}{
		{"eth1", false, 5, 0, false}, {"eth1", false, 0, 0, false}, {"eth1", false, 6, 0, true}, // from the customer
		{"eth1", true, 5, 0, false}, {"eth1", true, 6, 0, true},
		{"eth2", false, 2, 10, false}, {"eth2", false, 3, 10, true}, {"eth2", false, 2, 11, true},
		{"eth2", true, 2, 10, false}, {"eth2", true, 1, 10, false}, {"eth2", true, 5, 10, true},
	} {
		if _, ok, _ := a.fp.run(x.port, x.egress, ccm(x.level, x.vid)); ok != x.pass {
			t.Errorf("%s egress %v level %d VLAN %d: passes %v", x.port, x.egress, x.level, x.vid, ok)
		}
	}
	// what is not CFM is none of its business
	f := tcFrame{b: make([]byte, 60), vlan: 10}
	if _, ok, sent := a.fp.run("eth2", false, f); !ok || len(sent) != 0 {
		t.Error("a data frame did not pass")
	}
	// R-APS belongs to ring protection
	f = untagTest(oamFrame(rapsGroup(1), mac6{2, 8, 8, 8, 8, 8}, 10, 0, (&rapsMsg{}).pdu(0).encode()))
	if _, ok, _ := a.fp.run("eth2", false, f); !ok {
		t.Error("an R-APS frame did not pass")
	}
	if p := a.point(101); p.Refused == 0 {
		t.Error("the refused frames are not counted")
	}
	// more frames than the daemon takes are dropped, not bridged
	for range oamPuntRate + 10 {
		if _, ok, _ := a.fp.run("eth2", false, ccm(2, 10)); ok {
			t.Fatal("a frame passed")
		}
	}
	if p := a.point(101); p.Limited == 0 {
		t.Error("no limit")
	}
}

func TestCFMStaticRemoteMEPs(t *testing.T) {
	n, a, _, _ := cfmChain(t)
	a.load(strings.Replace(cfmTestA, "  continuity-check interval 1s\nethernet", "  continuity-check interval 1s\n  continuity-check static rmep\n  mep mpid 1\n  mep mpid 2\n  mep mpid 3\nethernet", 1))
	n.advance(2 * time.Second)
	if p := a.point(1); len(p.Defects) != 0 {
		t.Errorf("too early: %+v", p)
	}
	n.advance(3 * time.Second)
	if p := a.point(1); !slices.Contains(p.Defects, "RemoteCCM") {
		t.Errorf("MEP 3 is missing: %+v", p)
	}
	if st := a.rt.status(); len(st.Errors) != 1 || st.Errors[0].MPID != 3 || st.Errors[0].Reason != "Remote MEP Missing" {
		t.Errorf("%+v", st.Errors)
	}
	up := func(mpid int) bool {
		return a.rt.trackUp(TrackConfig{Type: "ethernet-cfm", CFMDomain: "CUST", CFMService: "S10", CFMMPID: mpid})
	}
	if !up(2) || up(3) || up(0) {
		t.Errorf("track: %v %v %v", up(2), up(3), up(0))
	}
}

// A configuration change that does not concern a MEP leaves its state alone, and nothing
// is left on the ports at the end.
func TestCFMReconfigure(t *testing.T) {
	n, a, _, _ := cfmChain(t)
	n.advance(3 * time.Second)
	a.load(cfmTestA + "interface eth3\n shutdown\n")
	if r := a.remote(2); !r.Up {
		t.Error("the state of MEP 1 is lost")
	}
	a.load(strings.Replace(cfmTestA, " ethernet cfm mep domain OPER mpid 101 vlan 10\n", "", 1))
	if got := a.fp.attached(); !slices.Equal(got, []string{"eth1 bgpr_cfm_in", "eth1 bgpr_cfm_out"}) {
		t.Errorf("attached: %v", got)
	}
	a.rt.shutdown()
	if got := a.fp.attached(); len(got) != 0 {
		t.Errorf("left behind: %v", got)
	}
	if a.dev.users != 0 || len(a.dev.slots) != 0 {
		t.Errorf("the device has %d users and %d slots", a.dev.users, len(a.dev.slots))
	}
}

func TestCFMPlan(t *testing.T) {
	c := mustIOS(t, `router-id 1.1.1.1
vlan 10
vlan 20
ethernet cfm global
ethernet cfm domain HIGH level 6
 service h10 vlan 10
 service hport port
ethernet cfm domain LOW level 3
 mip auto-create lower-mep-only
 service l10 vlan 10 direction down
 service l20 vlan 20 direction down
  mep mpid 7
interface eth1
 switchport mode trunk
 ethernet cfm mep domain HIGH mpid 1 vlan 10
 ethernet cfm mep domain LOW mpid 1 vlan 10
 ethernet cfm mip level 7 vlan 10,20,30
interface eth2
 switchport mode access
 switchport access vlan 20
 ethernet cfm mep domain LOW mpid 2 vlan 10
 ethernet cfm mep domain LOW mpid 3 vlan 20
interface eth3
 ethernet cfm mep domain HIGH mpid 4 vlan 10
 ethernet cfm mep domain NONE mpid 4 port
 ethernet cfm mep domain LOW mpid 5 vlan 20
 ethernet cfm mip level 2
interface eth4
 channel-group 1 mode active
 ethernet cfm mep domain HIGH mpid 9 port
 ethernet cfm mep domain LOW mpid 9 vlan 10
`)
	var got []string
	for _, p := range planCFM(c) {
		got = append(got, strings.TrimSpace(fmt.Sprintf("%s v%d t%d l%d %s %d %s", p.Port, p.VLAN, p.VID, p.Level, p.direction(), p.MPID, p.Idle)))
	}
	want := []string{
		"eth1 v10 t10 l6 Up 1",
		"eth1 v10 t10 l3 Down 1",
		"eth2 v10 t0 l3 Down 2 the port does not carry VLAN 10",
		"eth2 v20 t0 l3 Down 3 the service lists its MEP IDs (mep mpid), and 3 is not among them",
		"eth3 v10 t0 l6 Up 4 an up MEP needs a switch port; use \"direction down\" in the service",
		"eth3 v0 t0 l0 Down 4 domain NONE is not configured",
		"eth3 v20 t20 l3 Down 5 the service lists its MEP IDs (mep mpid), and 5 is not among them",
		"eth4 v0 t0 l6 Down 9",
		"eth4 v10 t0 l3 Down 9 the port is a member of port-channel 1; only a \"port\" MEP works on a member",
		"eth1 v10 t10 l7 MIP 0",
		"eth1 v20 t20 l7 MIP 0",
		"eth1 v30 t30 l7 MIP 0",
		"eth3 v0 t0 l2 MIP 0 not a switch port, bridge domain or xconnect: a MIP is a point that frames pass",
	}
	if !slices.Equal(got, want) {
		t.Errorf("got\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	if again := mustIOS(t, renderIOS(c)); renderIOS(again) != renderIOS(c) {
		t.Errorf("does not come back:\n%s", renderIOS(c))
	}
}

// A domain that makes no MIPs does not hide the higher one that does.
func TestCFMAutoMIPs(t *testing.T) {
	var got []string
	for _, p := range planCFM(mustIOS(t, "router-id 1.1.1.1\n"+cfmTestB)) {
		got = append(got, fmt.Sprintf("%s l%d %s", p.Port, p.Level, p.direction()))
	}
	if want := []string{"eth1 l2 Down", "eth1 l5 MIP", "eth2 l5 MIP"}; !slices.Equal(got, want) {
		t.Errorf("got %q, want %q", got, want)
	}
}

func TestCFMConfigErrors(t *testing.T) {
	base := "router-id 1.1.1.1\nethernet cfm global\nethernet cfm domain D level 3\n"
	for _, x := range []struct{ text, want string }{
		{" service a vlan 10\n service b vlan 10\n", "is on vlan 10 already"},
		{" service 70000 vlan 10\n", "0-65535"},
		{" service vl vlan 10\n", "Invalid input"},
		{" service icc ABCDEF 12345678 vlan 10\n", "at most 13"},
		{" service a vlan 10\n service b vlan 20\ninterface eth1\n ethernet cfm mep domain D mpid 1 vlan 10\n ethernet cfm mep domain D mpid 2 vlan 10\n", "twice"},
		{" service a vlan 10\ninterface eth1\n ethernet cfm mep domain D mpid 1 vlan 10\ninterface eth2\n ethernet cfm mep domain D mpid 1 vlan 10\n", "in use on interface eth1"},
		{" service a vlan 10\nethernet cfm domain E level 2\n id dns D\n service a vlan 10\nethernet cfm domain F level 2\n id dns D\n service a vlan 11\n", "the same identifier"},
	} {
		if _, err := parseIOS(base + x.text); err == nil || !strings.Contains(err.Error(), x.want) {
			t.Errorf("%q: %v", x.text, err)
		}
	}
}

func TestOAMInject(t *testing.T) {
	code, err := oamInject().assemble()
	if err != nil {
		t.Fatal(err)
	}
	vm := &bpfVM{maps: map[int]*vmMap{}}
	for _, x := range []struct {
		mark    uint32
		verdict int32
		ingress bool
	}{{oamMarkDown, tcActRedirect, false}, {oamMarkUp, tcActRedirect, true}, {oamMarkOver, tcActRedirect, false}, {0, tcActShot, false}} {
		r, err := vm.runProg(code, vmRun{frame: make([]byte, 60), tc: true, mark: x.mark, prio: 12})
		if err != nil || int32(r.verdict) != x.verdict || x.verdict == tcActRedirect && (r.redirect != 12 || r.ingress != x.ingress || r.prio != 7) || x.mark == oamMarkOver && r.mark != 0 {
			t.Errorf("mark %#x: %+v %v", x.mark, r, err)
		}
	}
}

func TestParseFDBGet(t *testing.T) {
	for _, x := range []struct{ in, port string }{
		{`[{"mac":"02:00:00:00:00:01","ifname":"eth1","vlan":10,"flags":[],"master":"sw0","state":""}]`, "eth1"},
		{`[{"mac":"02:00:00:00:00:01","ifname":"eth1","flags":[],"master":"sw0","state":"permanent"}]`, ""},
		{`[{"mac":"02:00:00:00:00:01","ifname":"sw0","flags":["self"],"state":"permanent"}]`, ""},
		{``, ""},
	} {
		if p, _ := parseFDBGet([]byte(x.in), "sw0"); p != x.port {
			t.Errorf("%s: %q", x.in, p)
		}
	}
}

func TestCFMVPPModes(t *testing.T) {
	c := mustIOS(t, `router-id 1.1.1.1
dataplane vpp
 port eth1 af-packet v1
 port eth2 af-packet v2
 port eth3 af-packet v3
ethernet cfm global
ethernet cfm domain D level 1
 service P port
interface eth1
 ethernet cfm mep domain D mpid 1 port
interface eth2
 ethernet cfm mep domain D mpid 2 vlan 10
interface eth3
 ip address 192.0.2.1 255.255.255.0
`)
	// a MEP that does not run (no such service) needs nothing of the kernel
	if m := vppPortModes(c); m["eth1"] != "Ethernet CFM (maintenance points)" || m["eth2"] != "" || m["eth3"] != "" {
		t.Errorf("%v", m)
	}
}

// stuckOAM is a kernel's view that does not answer.
type stuckOAM struct {
	oamKernelView
	k *stall
}

func (s stuckOAM) Port(n string) (oamPort, bool) { s.k.wait(); return s.oamKernelView.Port(n) }
func (s stuckOAM) Status(n string, v int) (up, fwd bool) {
	s.k.wait()
	return s.oamKernelView.Status(n, v)
}
func (s stuckOAM) FDB(b string, v int, m mac6) (string, bool) {
	s.k.wait()
	return s.oamKernelView.FDB(b, v, m)
}

// The CCMs go on while the kernel is stuck: the other end must see no defect.
func TestCFMOutlivesStuckKernel(t *testing.T) {
	k := newStall(t)
	n := newOAMNet(t)
	a, b, c := n.bridge("a", "eth1", "eth2"), n.bridge("b", "eth1", "eth2"), n.bridge("c", "eth1", "eth2")
	n.link(a, "eth2", b, "eth1")
	n.link(b, "eth2", c, "eth1")
	v := newLateOAMView(stuckOAM{a, k})
	v.ports.wait, v.states.wait = time.Minute, time.Minute
	a.rt.view = v
	a.load(cfmTestA)
	b.load(cfmTestB)
	c.load(cfmTestC)
	n.advance(10 * time.Second)
	if x := b.remote(101); !x.Up || len(b.point(102).Defects) != 0 {
		t.Fatalf("before: %+v %+v", x, b.point(102))
	}
	v.ports.wait, v.states.wait, a.rt.tcw.wait = 0, 0, 0
	a.dev.io = stuckOAMDev{a.dev.io, k}
	k.stick()
	look := func() { // as the runtime does every second
		a.rt.mu.Lock()
		defer a.rt.mu.Unlock()
		if a.rt.scan() {
			t.Error("the ports changed")
		}
		if err := a.rt.sync(true, nil); err != nil {
			t.Error(err)
		}
	}
	within(t, func() {
		for range 20 {
			look()
			n.advance(time.Second)
		}
		for i := range 200 { // addresses from outside must not pile up
			v.FDB("sw0", 10, mac6{2, 1, 1, 1, 1, byte(i)})
		}
	})
	if k.asked.Load() == 0 {
		t.Fatal("nobody asked the stuck kernel")
	}
	if x := b.remote(101); !x.Up || len(b.point(102).Defects) != 0 || x.Lost != 0 {
		t.Errorf("stuck: %+v %+v", x, b.point(102))
	}
	v.fdb.mu.Lock()
	if len(v.fdb.m) > 64 {
		t.Errorf("%d questions about addresses", len(v.fdb.m))
	}
	v.fdb.mu.Unlock()
	k.release()
	a.rt.tcw.flush()
}
