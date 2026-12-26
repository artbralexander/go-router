package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"
)

const ptpTestText = `hostname r
router-id 1.1.1.1
clock protocol ptp
interface Loopback1
 ip address 192.0.2.1 255.255.255.255
interface eth2
 vrf forwarding red
vrf definition red
ptp clock boundary domain 24
 priority1 1
 priority2 0
 local-priority 5
 utc-offset 38
 time-properties persist 600
 clock-port up slave local-priority 3
  transport ipv4 unicast interface Loopback1
  clock source 198.51.100.1 1
  clock source 198.51.100.2
  delay-asymmetry -250
  sync interval -4
  announce interval -2
  announce timeout 5
  delay-req interval -3
 clock-port down master
  transport ipv6 multicast interface eth2
  delay-mechanism p2p
  time-stamping software
 clock-port both
  transport ipv4 unicast interface eth3
  clock source 198.51.100.5
  clock destination 198.51.100.6
`

func TestPTPConfig(t *testing.T) {
	c, err := parseIOS(ptpTestText)
	if err != nil {
		t.Fatal(err)
	}
	text := renderIOS(c)
	d, err := parseIOS(text)
	if err != nil {
		t.Fatal(err)
	}
	if again := renderIOS(d); again != text {
		t.Errorf("changed:\n%s\n---\n%s", text, again)
	}
	for _, l := range strings.Split(strings.TrimSpace(ptpTestText[strings.Index(ptpTestText, "ptp clock"):]), "\n") {
		if !strings.Contains(text, l+"\n") {
			t.Errorf("not rendered: %q", l)
		}
	}
	pl := planPTP(c)
	if !pl.Steer || !pl.Boundary || pl.Clock != (ptpClockCfg{Domain: 24, Priority1: 1, LocalPrio: 5, UTC: 38, Persist: 10 * time.Minute}) {
		t.Errorf("%+v", pl)
	}
	for _, p := range pl.Ports {
		if p.Why != "" {
			t.Errorf("%s: %s", p.Name, p.Why)
		}
	}
	if q := pl.Ports[1]; q.VRF != "red" || !q.Cfg.P2P || !q.Software || q.Cfg.Role != ptpMasterOnly || q.Loopback {
		t.Errorf("%+v", q)
	}
	if q := pl.Ports[0]; !q.Loopback || len(q.Cfg.Sources) != 2 || q.Cfg.Sources[0].Prio != 1 || q.Cfg.Sync != -4 || q.Cfg.Asymmetry != -250 {
		t.Errorf("%+v", q)
	}
}

// What does not fit is idle with a reason; only values out of range are errors.
func TestPTPConfigIdle(t *testing.T) {
	for _, x := range []struct{ clock, ports, why string }{
		{"boundary domain 0", " clock-port a\n", "\"transport\" is missing"},
		{"boundary domain 0", " clock-port a slave\n  transport ipv4 unicast interface eth1\n", "\"clock source\" is missing"},
		{"boundary domain 0", " clock-port a master\n  transport ipv4 unicast interface eth1\n", "\"clock destination\" is missing"},
		{"boundary domain 0", " clock-port a\n  transport ipv6 unicast interface eth1\n  clock source 192.0.2.1\n", "not an IPv6 address"},
		{"boundary domain 0", " clock-port a\n  transport ipv4 multicast interface Loopback1\n", "loopback"},
		{"boundary domain 0", " clock-port a\n  transport ipv4 unicast interface eth1\n  clock source 192.0.2.1\n  delay-mechanism p2p\n", "needs multicast"},
		{"boundary domain 0", " clock-port a profile g8275.1\n  transport ethernet multicast interface eth1\n", "domain from 24 to 43"},
		{"boundary domain 24", " clock-port a profile g8275.1\n  transport ipv4 multicast interface eth1\n", "needs \"transport ethernet"},
		{"ordinary domain 0", " clock-port z\n  transport ipv4 multicast interface eth1\n clock-port a\n  transport ipv4 multicast interface eth2\n", "ordinary clock has one port"},
		{"boundary domain 0", " clock-port z\n  transport ipv4 multicast interface eth1\n clock-port a\n  transport ethernet multicast interface eth1\n", "uses interface eth1 already"},
		{"boundary domain 0", " clock-port a\n  transport ethernet multicast interface eth9\n", "layer 2 port"},
	} {
		c, err := parseIOS("hostname r\nrouter-id 1.1.1.1\ninterface eth9\n switchport\nptp clock " + x.clock + "\n" + x.ports)
		if err != nil {
			t.Errorf("%s: %v", x.why, err)
			continue
		}
		pl := planPTP(c)
		if got := pl.Ports[len(pl.Ports)-1].Why; !strings.Contains(got, x.why) {
			t.Errorf("%q, want %q", got, x.why)
		}
		if len(pl.Ports) > 1 && pl.Ports[0].Why != "" {
			t.Errorf("the first port: %s", pl.Ports[0].Why)
		}
	}
	for _, bad := range []string{`{"domain":128}`, `{"domain":0,"priority1":256}`, `{"domain":0,"ports":[{"name":"a","sync_interval":-8}]}`,
		`{"domain":0,"ports":[{"name":"a"},{"name":"a"}]}`, `{"domain":0,"ports":[{"name":"a","sources":[{"address":"224.0.0.1"}]}]}`} {
		if _, err := parseConfig([]byte(`{"router_id":"1.1.1.1","ptp":` + bad + `}`)); err == nil {
			t.Errorf("accepted: %s", bad)
		}
	}
}

func TestPTPOnVPP(t *testing.T) {
	c, err := parseIOS(`hostname r
router-id 1.1.1.1
dataplane vpp
 port eth1 af-packet veth1
 port eth2 af-packet veth2
 port eth3 af-packet veth3
interface eth3.7
 encapsulation dot1Q 7
ptp clock boundary domain 0
 clock-port a
  transport ethernet multicast interface eth1
 clock-port b
  transport ipv4 multicast interface eth2
 clock-port c
  transport ethernet multicast interface eth3.7
`)
	if err != nil {
		t.Fatal(err)
	}
	if m := vppPortModes(c); m["eth1"] != "PTP over Ethernet" || m["eth2"] != "" || m["eth3"] == "" {
		t.Errorf("%v", m)
	}
}

func TestPTPFirewall(t *testing.T) {
	c, err := parseIOS(ptpTestText)
	if err != nil {
		t.Fatal(err)
	}
	a := &allowList{c: c, seen: map[string]bool{}}
	a.ptp()
	got := strings.Join(a.lines, "\n")
	wantLines(t, got, "ip saddr 198.51.100.1 udp dport 319-320", `iifname { "eth2", "red" } meta nfproto ipv6 udp dport 319-320`,
		`iifname { "eth3" } ip saddr 198.51.100.6 udp dport 319-320`)
	if strings.Contains(got, "Loopback1") {
		t.Error("nothing arrives on a loopback interface")
	}
}

// ---------------------------------------------------------------- the runner

// ptpTestClock is a clock that is off from the real one and runs at a rate of its own.
type ptpTestClock struct {
	mu      sync.Mutex
	off     float64 // ns
	last    time.Time
	osc     float64
	freq    float64
	steps   int
	slews   int
	leap    int
	fail    error
	statuss int
}

func (c *ptpTestClock) now() int64 { return c.when(time.Now()) }

// when is what the clock shows at a moment. The tests read all clocks at the same one, so that
// a busy machine adds no error.
func (c *ptpTestClock) when(now time.Time) int64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.at(now)
}

func (c *ptpTestClock) at(now time.Time) int64 {
	if !c.last.IsZero() {
		c.off += now.Sub(c.last).Seconds() * (c.osc + c.freq)
	}
	c.last = now
	return now.UnixNano() + int64(c.off)
}

func (c *ptpTestClock) set(f func()) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.fail != nil {
		return c.fail
	}
	c.at(time.Now())
	f()
	return nil
}

func (c *ptpTestClock) shift(d float64) error {
	return c.set(func() { c.off += d; c.steps++ })
}
func (c *ptpTestClock) Freq(p float64) error { return c.set(func() { c.freq = p }) }
func (c *ptpTestClock) Rate() float64        { c.mu.Lock(); defer c.mu.Unlock(); return c.freq }
func (c *ptpTestClock) MaxPPB() float64      { return 1e6 }
func (c *ptpTestClock) Close()               {}

// ptpTestSys is the same as the system clock.
type ptpTestSys struct{ *ptpTestClock }

func (c ptpTestSys) Step(d time.Duration) error { return c.shift(float64(d)) }
func (c ptpTestSys) Slew(d time.Duration) error {
	return c.set(func() { c.slews++; c.off += float64(d) })
}
func (c ptpTestSys) Synced(time.Duration, time.Duration) error { return nil }
func (c ptpTestSys) Status(leap int, _, _ time.Duration) error {
	return c.set(func() { c.leap = leap; c.statuss++ })
}

// ptpTestCard is the same as the clock of a network card.
type ptpTestCard struct {
	*ptpTestClock
	sys *ptpTestClock
}

func (c ptpTestCard) Step(d float64) error { return c.shift(d) }
func (c ptpTestCard) Compare() (int64, int64, error) {
	now := time.Now()
	return c.when(now), c.sys.when(now), nil
}

// ptpTestNet joins runners.
type ptpTestNet struct {
	mu    sync.Mutex
	conns []*ptpTestConn
}

type ptpTestHost struct {
	n      *ptpTestNet
	sys    *ptpTestClock
	card   *ptpTestClock // nil: no hardware time stamps
	addr   netip.Addr
	mute   string // "hw", "all": no time stamps of sent messages
	deaf   bool   // the card stamps nothing that it receives
	mu     sync.Mutex
	opened []string
	hwOn   int
	gone   bool
	run    *ptpRun
	clock  *sysClock
	voids  int
}

type ptpTestConn struct {
	h       *ptpTestHost
	hw      bool
	mute    bool
	in      chan func(got func([]byte, int64, bool, netip.Addr))
	done    chan struct{}
	closing sync.Once
}

func (c *ptpTestConn) index() int { return 7 }
func (c *ptpTestConn) Close()     { c.closing.Do(func() { close(c.done) }) }
func (c *ptpTestConn) stamp(now time.Time) int64 {
	if c.hw {
		return c.h.card.when(now)
	}
	return c.h.sys.when(now)
}

func (c *ptpTestConn) send(b []byte, typ uint8, _ netip.Addr) (int64, bool, error) {
	now := time.Now()
	at := c.stamp(now)
	c.h.n.mu.Lock()
	defer c.h.n.mu.Unlock()
	for _, o := range c.h.n.conns {
		if o.h == c.h {
			continue
		}
		at := o.stamp(now.Add(5 * time.Microsecond))
		select {
		case o.in <- func(got func([]byte, int64, bool, netip.Addr)) { got(b, at, !o.hw || !o.h.deaf, c.h.addr) }:
		default:
		}
	}
	return at, ptpIsEvent(typ) && !c.mute, nil
}

func (c *ptpTestConn) receive(got func([]byte, int64, bool, netip.Addr)) error {
	for {
		select {
		case <-c.done:
			return errors.New("closed")
		case f := <-c.in:
			f(got)
		}
	}
}

func (n *ptpTestNet) host(t *testing.T, i byte, off float64, card *ptpTestClock, cfg string) *ptpTestHost {
	h := &ptpTestHost{n: n, sys: &ptpTestClock{off: off}, card: card, addr: netip.AddrFrom4([4]byte{192, 0, 2, i})}
	h.clock = newSysClock(ptpTestSys{h.sys})
	h.clock.changed = func() { h.mu.Lock(); h.voids++; h.mu.Unlock() }
	h.run = newPTPRun(h.clock, ptpOS{
		iface: func(string) (int, bool, net.HardwareAddr) {
			h.mu.Lock()
			defer h.mu.Unlock()
			return 7, !h.gone, net.HardwareAddr{2, 0, 0, 0, 0, i}
		},
		hwInfo: func(string) (string, string) {
			if card == nil {
				return "", "no hardware time stamps"
			}
			return "ptp0", ""
		},
		hwOn: func(string, bool) (func(), error) {
			h.mu.Lock()
			defer h.mu.Unlock()
			h.hwOn++
			return func() { h.mu.Lock(); h.hwOn--; h.mu.Unlock() }, nil
		},
		phc: func(string) (ptpPHC, error) { return ptpTestCard{card, h.sys}, nil },
		open: func(pl ptpPortPlan, hw, sched bool) (ptpConn, error) {
			c := &ptpTestConn{h: h, hw: hw, in: make(chan func(func([]byte, int64, bool, netip.Addr)), 256), done: make(chan struct{}),
				mute: h.mute == "all" || h.mute == "hw" && hw}
			h.mu.Lock()
			h.opened = append(h.opened, fmt.Sprintf("%s hw=%v sched=%v", pl.Name, hw, sched))
			h.mu.Unlock()
			n.mu.Lock()
			defer n.mu.Unlock()
			for j, o := range n.conns { // the one before it is closed
				if o.h == h {
					n.conns = append(n.conns[:j], n.conns[j+1:]...)
					break
				}
			}
			n.conns = append(n.conns, c)
			return c, nil
		}})
	h.apply(t, cfg)
	return h
}

func (h *ptpTestHost) apply(t *testing.T, cfg string) {
	t.Helper()
	c, err := parseIOS("hostname r\nrouter-id 1.1.1.1\n" + cfg)
	if err != nil {
		t.Fatal(err)
	}
	h.run.apply(planPTP(c))
}

func (h *ptpTestHost) opens() []string {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]string(nil), h.opened...)
}

const (
	ptpFast      = "  sync interval -5\n  announce interval -3\n  delay-req interval -5\n"
	ptpTestSlave = "clock protocol ptp\nptp clock ordinary domain 0\n clock-port a slave\n  transport ipv4 multicast interface eth1\n" + ptpFast
	ptpTestGM    = "ptp clock ordinary domain 0\n priority1 10\n clock-port a master\n  transport ipv4 multicast interface eth1\n" + ptpFast
)

func ptpApart(a, b *ptpTestClock) float64 {
	now := time.Now()
	return math.Abs(float64(a.when(now) - b.when(now)))
}

func TestPTPRunner(t *testing.T) {
	t.Parallel()
	n := &ptpTestNet{}
	m := n.host(t, 1, 0, nil, ptpTestGM)
	s := n.host(t, 2, 90e9, nil, ptpTestSlave)
	s.sys.osc = 40_000
	ctx := t.Context()
	go m.run.run(ctx)
	sctx, stop := context.WithCancel(ctx)
	ended := make(chan struct{})
	go func() { s.run.run(sctx); close(ended) }()
	eventually(t, 30*time.Second, "the slave follows", func() bool { return s.run.status().State == "PHASE_ALIGNED" })
	st := s.run.status()
	if !st.SetsClock || st.Parent == nil || st.Ports[0].State != "Slave" || st.Ports[0].Stamps != "software" || st.Clocks[0].Steps != 1 {
		t.Errorf("%+v", st)
	}
	if d := ptpApart(s.sys, m.sys); d > 1e6 {
		t.Errorf("%s apart", ptpDuration(d))
	}
	eventually(t, 5*time.Second, "NTP's reference", func() bool { return s.clock.ref.Load() != nil })
	if r := s.clock.ref.Load(); r.Stratum != 0 || r.ID != "PTP" {
		t.Errorf("a master of class 248 is no stratum 1: %+v", r)
	}
	if st := m.run.status(); st.SetsClock || !strings.Contains(st.ClockNote, "clock protocol ptp") || st.Ports[0].State != "Master" {
		t.Errorf("master: %+v", st)
	}

	// in place: a priority, an interval
	opened, changes := len(s.opens()), s.run.status().Changes
	s.apply(t, strings.Replace(ptpTestSlave, "domain 0\n", "domain 0\n priority2 7\n", 1))
	if st := s.run.status(); st.Priority2 != 7 || st.Changes != changes || st.State != "PHASE_ALIGNED" || len(s.opens()) != opened {
		t.Errorf("not in place: %+v", st)
	}
	// anew: the clock keeps its owner and does not jump
	s.apply(t, strings.Replace(ptpTestSlave, "clock-port a", "clock-port b", 1))
	if !s.clock.ownedByPTP() {
		t.Error("the owner changed")
	}
	eventually(t, 30*time.Second, "the new port follows", func() bool {
		st := s.run.status()
		return st.State == "PHASE_ALIGNED" && st.Ports[0].Name == "b" && st.Clocks[0].Steps == 1
	})

	// the interface goes and comes back
	s.mu.Lock()
	s.gone = true
	s.mu.Unlock()
	eventually(t, 10*time.Second, "the port is closed", func() bool { st := s.run.status(); return st.Ports[0].State == "Faulty" && st.State == "HOLDOVER" })
	s.mu.Lock()
	s.gone = false
	s.mu.Unlock()
	eventually(t, 30*time.Second, "it follows again", func() bool { return s.run.status().State == "PHASE_ALIGNED" })

	// the master jumps by a second: refused, until the operator accepts it
	if err := s.run.step(); err == nil {
		t.Error("a step without a reason")
	}
	_ = m.sys.shift(1e9)
	eventually(t, 10*time.Second, "refused", func() bool { return strings.Contains(s.run.status().Why, "not followed") })
	if err := s.run.step(); err != nil {
		t.Error(err)
	}
	eventually(t, 30*time.Second, "accepted", func() bool { st := s.run.status(); return st.State == "PHASE_ALIGNED" && st.Clocks[0].Steps == 2 })

	rate := s.sys.Rate()
	stop()
	<-ended
	if s.clock.ownedByPTP() || s.clock.ref.Load() != nil || s.sys.Rate() == 0 || math.Abs(s.sys.Rate()-rate) > 50_000 {
		t.Errorf("after the end: owner %v, rate %f, was %f", s.clock.ownedByPTP(), s.sys.Rate(), rate)
	}
}

// Cards with a clock: the master's card follows its system clock, the slave's follows the
// master, and the slave's system clock its card. PTP time is ahead of both system clocks.
func TestPTPRunnerHardware(t *testing.T) {
	t.Parallel()
	n := &ptpTestNet{}
	mc, sc := &ptpTestClock{off: -1.7e18, osc: 9000}, &ptpTestClock{off: -1.6e18, osc: -12_000}
	m := n.host(t, 1, 0, mc, ptpTestGM)
	s := n.host(t, 2, -3e9, sc, ptpTestSlave)
	ctx := t.Context()
	go m.run.run(ctx)
	go s.run.run(ctx)
	defer func() {
		if t.Failed() {
			t.Logf("master %+v\nslave %+v", m.run.status(), s.run.status())
		}
	}()
	eventually(t, 60*time.Second, "the system clock follows", func() bool {
		st := s.run.status()
		return st.State == "PHASE_ALIGNED" && len(st.Clocks) == 2 && st.Clocks[0].Name == "system" && st.Clocks[0].State == "PHASE_ALIGNED"
	})
	if sc.steps > 2 || s.sys.steps != 1 { // the card had the time of its own system clock first
		t.Errorf("the card was stepped %d times, the system clock %d times", sc.steps, s.sys.steps)
	}
	if d := ptpApart(sc, mc); d > 1e5 {
		t.Errorf("cards %s apart", ptpDuration(d))
	}
	if d := ptpApart(s.sys, m.sys); d > 1e6 {
		t.Errorf("system clocks %s apart", ptpDuration(d))
	}
	now := time.Now()
	if d := float64(sc.when(now)-s.sys.when(now)) - 37e9; math.Abs(d) > 1e6 {
		t.Errorf("the card is not 37 s ahead: %s", ptpDuration(d))
	}
	if st := s.run.status(); st.Ports[0].Stamps != "hardware (ptp0)" || !st.Properties.PTPTimescale {
		t.Errorf("%+v", st)
	}
}

// A card that does not tell when it sent: software stamps, then those of the send queue.
func TestPTPRunnerNoStamps(t *testing.T) {
	t.Parallel()
	for mute, want := range map[string]string{"hw": "[a hw=true sched=false a hw=false sched=false]",
		"all": "[a hw=true sched=false a hw=false sched=false a hw=false sched=true]"} {
		n := &ptpTestNet{}
		h := n.host(t, 1, 0, &ptpTestClock{}, ptpTestGM)
		h.mute = mute
		go h.run.run(t.Context())
		eventually(t, 30*time.Second, "other time stamps", func() bool { return fmt.Sprint(h.opens()) == want })
		h.mu.Lock()
		on := h.hwOn
		h.mu.Unlock()
		if on != 0 {
			t.Errorf("the card is still set to stamp (%d)", on)
		}
		if st := h.run.status(); st.Ports[0].StampsNote == "" {
			t.Error("no reason shown")
		}
	}
}

// A card that does not stamp what it receives, such as one that does not know a version of PTP.
func TestPTPRunnerDeafCard(t *testing.T) {
	t.Parallel()
	n := &ptpTestNet{}
	m := n.host(t, 1, 0, nil, ptpTestGM)
	s := n.host(t, 2, 1e6, &ptpTestClock{}, ptpTestSlave)
	s.deaf = true
	go m.run.run(t.Context())
	go s.run.run(t.Context())
	eventually(t, 30*time.Second, "the slave follows with software time stamps", func() bool {
		st := s.run.status()
		return st.State == "PHASE_ALIGNED" && st.Ports[0].Stamps == "software" && strings.Contains(st.Ports[0].StampsNote, "received")
	})
	if st := s.run.status(); len(st.Clocks) != 1 {
		t.Errorf("the clock of the card is still there: %+v", st.Clocks)
	}
}

// ---------------------------------------------------------------- the owner of the clock

func TestPTPClockOwner(t *testing.T) {
	k := &ptpTestClock{}
	s := newSysClock(ptpTestSys{k})
	right := true
	s.right = func() bool { return right }
	voids := 0
	s.changed = func() { voids++ }
	ntp := ntpClock{s}
	if ntp.Step(time.Second) != nil || k.steps != 1 {
		t.Error("NTP owns the clock at first")
	}
	if (ptpSysSteer{s}).Freq(1) == nil || (ptpSysSteer{s}).Step(1) == nil {
		t.Error("PTP changes a clock that is not its own")
	}
	if why, _ := s.claim(5e9, time.Hour, false); !strings.Contains(why, "synchronised already") || s.ownedByPTP() {
		t.Errorf("taken although NTP says otherwise: %q", why)
	}
	if why, _ := s.claim(1e6, time.Second, false); why == "" {
		t.Error("taken too early")
	}
	if why, was := s.claim(1e6, time.Minute, false); why != "" || !was || voids != 1 {
		t.Errorf("not taken: %q %v %d", why, was, voids)
	}
	if ntp.Step(time.Second) == nil || ntp.Slew(1) == nil || ntp.Synced(1, 1) == nil || !ntp.held() {
		t.Error("two owners")
	}
	s.ref.Store(&clockRef{})
	s.release("test")
	s.release("test")
	if s.ref.Load() != nil || ntp.held() || voids != 2 {
		t.Errorf("not released, %d", voids)
	}
	right = false
	if why, was := s.claim(5e18, 0, false); why != "" || was {
		t.Error("a clock that nobody has set is free")
	}
	s.release("test")
	right = true
	if why, _ := s.claim(5e9, 0, true); why != "" {
		t.Error("the operator said so")
	}
}

// NTP while PTP sets the clock: it measures, serves PTP's time, and begins anew afterwards.
func TestPTPAndNTP(t *testing.T) {
	k := &ptpTestClock{}
	s := newSysClock(ptpTestSys{k})
	e := newNTPEngine(&NTPConfig{Servers: []NTPServer{{Host: "192.0.2.9"}}}, ntpClock{s})
	e.ref = s.ref.Load
	s.changed = e.clockChanged
	s.right = func() bool { return e.status().Synchronized }
	p := e.peers[0]
	measure := func(off float64) {
		e.mu.Lock()
		defer e.mu.Unlock()
		p.samples, p.offset, p.reach, p.stratum = []ntpSample{{offset: off, delay: 0.01}}, off, 1, 2
		e.selectLocked()
		e.discipline(p)
	}
	ask := func() *ntpPacket {
		b := e.serveReply((&ntpPacket{Version: 4, Mode: ntpModeClient, Transmit: 5}).marshal(nil), netip.MustParseAddr("192.0.2.77"), time.Now(), func(netip.Addr) bool { return true })
		r, err := parseNTP(b)
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	measure(3)
	if !e.status().Synchronized || k.steps != 1 || ask().Stratum != 3 {
		t.Fatalf("NTP: %+v", e.status())
	}
	if why, _ := s.claim(1e6, time.Minute, false); why != "" {
		t.Fatal(why)
	}
	measure(0.5) // PTP is wrong, or NTP
	st := e.status()
	if st.Synchronized || st.ClockOwner != "ptp" || !st.Disagrees || k.steps != 1 {
		t.Errorf("%+v", st)
	}
	if r := ask(); r.Stratum != ntpMaxStratum {
		t.Errorf("stratum %d without a time", r.Stratum)
	}
	s.ref.Store(&clockRef{Stratum: 1, ID: "PTP", Disp: 1e-5, At: time.Now()})
	if r := ask(); r.Stratum != 1 || r.RefID != 0x50545000 || r.Leap != 0 {
		t.Errorf("%+v", r)
	}
	s.ref.Store(&clockRef{ID: "PTP", At: time.Now()}) // nobody says where this time is from
	if r := ask(); r.Stratum != ntpMaxStratum {
		t.Errorf("stratum %d", r.Stratum)
	}
	e.cfg.Master = 9
	if r := ask(); r.Stratum != 9 || r.RefID != 0x50545000 {
		t.Errorf("%+v", r)
	}
	s.release("test")
	if e.status().Synchronized {
		t.Error("NTP has not corrected the clock yet")
	}
	measure(0.001)
	if st := e.status(); !st.Synchronized || st.ClockOwner != "" || st.Disagrees {
		t.Errorf("%+v", st)
	}
}

func TestPTPLeapDay(t *testing.T) {
	for d, want := range map[string]bool{"2026-12-31T23:59:59Z": true, "2027-06-30T00:00:00Z": true, "2027-01-01T00:00:00Z": false, "2027-03-31T12:00:00Z": false} {
		at, _ := time.Parse(time.RFC3339, d)
		if ptpLeapDay(at) != want {
			t.Error(d)
		}
	}
}

func ptpFuzz(b []byte) {
	_, _ = parsePTP(b)
	s := newPTPSim(nil)
	for _, role := range []ptpRole{ptpSlaveOnly, ptpDynamic, ptpMasterOnly} {
		p := ptpSimPort(role)
		p.P2P = role == ptpDynamic
		n := s.node("n", ptpSimCfg(), ptpServoSW, true, p)
		n.down = true
		n.e.setUp(0, true, n.tb, s.now())
		for i := range int64(4) {
			n.e.input(0, append([]byte(nil), b...), s.at+i, true, n.addr, s.now())
			n.e.tick(s.now().Add(time.Duration(i) * time.Second))
		}
	}
}

func ptpSeeds() (out [][]byte) {
	src := ptpPortID{ptpClockID{1, 2, 3, 4, 5, 6, 7, 8}, 1}
	for typ := range ptpTypeNames {
		m := ptpMsg{Type: typ, Minor: 1, Flags: ptpFlagTwoStep | ptpFlagPTPTimescale, Source: src, Seq: 1, Time: ptpSimEpoch, GM: src.Clock, Priority1: 1, UTCOffset: 37}
		out = append(out, m.pack())
	}
	return out
}

func TestPTPShow(t *testing.T) {
	n := &ptpTestNet{}
	h := n.host(t, 1, 0, nil, ptpTestSlave+" clock-port more\n")
	st := h.run.status()
	st.Parent = &PTPForeignStatus{Port: "a", PortID: "0x0200-1", Address: "192.0.2.9", GM: "0x0300", Class: 6, Accuracy: "Within 100 ns", Priority1: 5}
	st.Ports[0].Foreign = []PTPForeignStatus{*st.Parent}
	st.Ports[0].In = map[string]uint64{"Sync": 12}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/ptp", func(w http.ResponseWriter, _ *http.Request) { _ = json.NewEncoder(w).Encode(st) })
	srv := httptest.NewServer(mux)
	defer srv.Close()
	out := &strings.Builder{}
	c := &cliCtx{api: strings.TrimPrefix(srv.URL, "http://"), out: out, host: "r1"}
	wantLines(t, renderMetrics(metricsInput{PTP: &st}), "bgprouter_ptp_aligned 0", "bgprouter_ptp_offset_seconds", `bgprouter_ptp_clock_steps_total{clock="system"} 0`)
	for cmd, want := range map[string][]string{
		"show ptp clock running":                 {"PTP Ordinary Clock [Domain 0]", "PORT SUMMARY", "SESSION INFORMATION", "System clock: not set by PTP", "\"transport\" is missing", "192.0.2.9"},
		"show ptp clock dataset default":         {"Priority1: 128", "Domain Number: 0", "Slave Only: No"},
		"show ptp clock dataset current":         {"Steps Removed"},
		"show ptp clock dataset parent":          {"Class: 6", "0x0300"},
		"show ptp clock dataset time-properties": {"Current UTC Offset: 37", "Persist: 300"},
		"show ptp port dataset port":             {"PORT [a]", "PORT [more]", "Not-slave: False"},
		"show ptp port dataset foreign-master":   {"* 0x0200-1", "Within 100 ns"},
		"show ptp port counters":                 {"Sync     12", "malformed 0"},
	} {
		wantLines(t, cliRun(t, c, out, cmd), want...)
	}
}
