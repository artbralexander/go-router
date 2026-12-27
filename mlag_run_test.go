package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"regexp"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const vpcTestConfig = swHead + `vlan 10
!
vlan 20
!
interface eth1
 channel-group 10 mode active
!
interface eth2
 channel-group 1 mode active
!
interface eth3
 channel-group 1 mode active
!
interface eth4
 switchport access vlan 10
 vpc orphan-port suspend
!
interface po1
 switchport mode trunk
 vpc 1
!
interface po10
 switchport mode trunk
 vpc peer-link
!
interface vlan10
 ip address 192.0.2.1/24
!
interface vlan20
 ip address 198.51.100.1/24
!
vpc domain 7
 peer-keepalive destination 203.0.113.2 source 203.0.113.1
 key vpcsecret1
!
`

func TestVPCIOS(t *testing.T) {
	c := mustIOS(t, vpcTestConfig)
	text := iosAgain(t, c)
	for _, l := range []string{"vpc domain 7\n peer-keepalive destination 203.0.113.2 source 203.0.113.1\n key vpcsecret1\n", " vpc 1\n", " vpc peer-link\n", " vpc orphan-port suspend\n"} {
		if !strings.Contains(text, l) {
			t.Errorf("%q is missing in\n%s", l, text)
		}
	}
	all := strings.Replace(vpcTestConfig, " key vpcsecret1\n", ` key vpcsecret1
 role priority 100
 system-mac 0200.0000.0777
 system-priority 5
 delay restore 0
 auto-recovery reload-delay 300
 dual-active exclude interface-vlan 20
 peer-link control-vlan 4000
 peer-switch
 peer-gateway
 track 5
 no graceful consistency-check
`, 1)
	all += "\ntrack 5 interface eth9 line-protocol\n"
	all = strings.Replace(all, "source 203.0.113.1", "source 203.0.113.1 interval 500 timeout 4", 1)
	c = mustIOS(t, all)
	iosAgain(t, c)
	p, idle := planVPC(c)
	if idle != "" || p.VLAN != 4000 || p.Priority != 100 || p.SystemMAC != "02:00:00:00:07:77" || p.Restore != 0 || p.Reload != 300*time.Second ||
		p.Interval != 500*time.Millisecond || p.Timeout != 4*time.Second || !slices.Equal(p.SVIs, []string{"vlan10"}) || !slices.Equal(p.Suspend, []string{"eth4"}) || !p.PeerGateway || p.Track != 5 {
		t.Errorf("%q %+v", idle, p)
	}
	c = mustIOS(t, strings.Replace(vpcTestConfig, " key vpcsecret1\n", " key vpcsecret1\n no auto-recovery\n", 1))
	iosAgain(t, c)
	if p, _ := planVPC(c); p.Recover != 0 || p.Reload != 0 {
		t.Errorf("no auto-recovery: %+v", p)
	}
	// the key is a secret in both forms, and comes back
	hidden := redactIOS(text)
	js, _ := json.Marshal(redactedConfig(mustIOS(t, vpcTestConfig)))
	if strings.Contains(hidden, "vpcsecret1") || strings.Contains(string(js), "vpcsecret1") {
		t.Error("the key is shown")
	}
	if back, err := restoreIOSSecrets(hidden, text); err != nil || back != text {
		t.Errorf("the key does not come back: %v", err)
	}
	for _, x := range [][2]string{
		{"interface eth1\n vpc 1\n", "belongs on a port-channel"},
		{"interface po1\n switchport mode trunk\n vpc 1\ninterface po2\n switchport mode trunk\n vpc 1\n", "is on po1 already"},
		{"interface po1\n switchport mode trunk\n vpc peer-link\ninterface po2\n switchport mode trunk\n vpc peer-link\n", "is po1 already"},
		{"vpc domain 1\n key short\n", "8-128"},
		{"vpc domain 1\n track 5\n", "track 5 is not configured"},
		{"vpc domain 1\n peer-keepalive destination 192.0.2.1 source 192.0.2.1\n", "two different addresses"},
	} {
		if _, err := parseIOS(swHead + x[0]); err == nil || !strings.Contains(err.Error(), x[1]) {
			t.Errorf("%q: %v", x[0], err)
		}
	}
}

// What is missing leaves the domain idle, with a reason, and its port-channels as they
// would be without it. It never stops a start.
func TestVPCIdle(t *testing.T) {
	for _, x := range []struct{ old, new, want string }{
		{" key vpcsecret1\n", "", `no "key"`},
		{" peer-keepalive destination 203.0.113.2 source 203.0.113.1\n", "", "no \"peer-keepalive\""},
		{"source 203.0.113.1", "source 203.0.113.1 vrf mgmt", "mgmt is not defined"},
		{" vpc peer-link\n", "", "peer-link"},
		{"interface po10\n switchport mode trunk\n", "interface po10\n switchport access vlan 10\n", "not a trunk"},
		{"vlan 20\n", "vlan 20\n!\nspanning-tree mode stp\n", "spanning tree"},
	} {
		text := strings.Replace(vpcTestConfig, x.old, x.new, 1)
		if text == vpcTestConfig {
			t.Fatalf("%q is not in the configuration", x.old)
		}
		c, err := parseIOS(text)
		if err != nil {
			t.Errorf("%s: does not load: %v", x.want, err)
			continue
		}
		st := vpcStatus(c)
		if st == nil || st.State != "idle" || !strings.Contains(st.Reason, x.want) {
			t.Errorf("want %q: %+v", x.want, st)
		}
		if h := vpcHeld(c, nil); len(h) != 0 {
			t.Errorf("%s: %v are held down", x.want, h)
		}
		if c.vpcLegOf("po1") != nil {
			t.Errorf("%s: po1 still gets the domain's LACP system", x.want)
		}
	}
	// legs that cannot be one
	c := mustIOS(t, strings.ReplaceAll(vpcTestConfig, "channel-group 1 mode active", "channel-group 1 mode on"))
	if p, _ := planVPC(c); len(p.Legs) != 1 || !p.Legs[0].Hold || !strings.Contains(p.Legs[0].Reason, "LACP") {
		t.Errorf("a static channel: %+v", p.Legs)
	}
	if h := vpcHeld(c, nil); !h["eth2"] || !h["eth3"] || h["eth1"] {
		t.Errorf("a static channel's links are not held down: %v", h)
	}
}

// The control VLAN is reserved only where there is a domain: 4094 used by a configuration
// without one means what it always did.
func TestVPCControlVLAN(t *testing.T) {
	uses := []string{"vlan 4094\n", "vlan 4094\ninterface eth7\n switchport access vlan 4094\n", "interface vlan4094\n ip address 192.0.2.9/24\n",
		"interface eth7\n switchport mode trunk\n switchport trunk native vlan 4094\n"}
	for _, u := range uses {
		c := mustIOS(t, swHead+u)
		iosAgain(t, c)
		_, err := parseIOS(swHead + u + "vpc domain 1\n")
		if err == nil || !strings.Contains(err.Error(), "reserved for the vpc peer link") || !strings.Contains(err.Error(), "control-vlan") {
			t.Errorf("%q with a domain: %v", u, err)
		}
		if _, err := parseIOS(swHead + u + "vpc domain 1\n peer-link control-vlan 4000\n"); err != nil {
			t.Errorf("%q with another control VLAN: %v", u, err)
		}
	}
	// a trunk that allows every VLAN does not carry it
	c := mustIOS(t, vpcTestConfig)
	cmds, err := planL2(c, l2State{Links: map[string]l2Link{}})
	if err != nil {
		t.Fatal(err)
	}
	trunk := false
	for _, x := range cmds {
		s := strings.Join(x.Args, " ")
		if !strings.Contains(s, "vlan add") || !strings.Contains(s, "po10") {
			continue
		}
		trunk = true
		if strings.Contains(s, "4094") {
			t.Errorf("the peer link carries the control VLAN for the bridge: %s", s)
		}
	}
	if !trunk {
		t.Error("the peer link gets no VLANs")
	}
}

func TestVPCLayer2(t *testing.T) {
	c := mustIOS(t, vpcTestConfig)
	held := vpcHeld(c, map[string]bool{"x": true})
	if !held["eth2"] || !held["eth3"] || !held["x"] || held["eth1"] || held["eth4"] {
		t.Errorf("held before the engine runs: %v", held)
	}
	plan := func(c *Config, st l2State) string {
		cmds, err := planL2(c, st)
		if err != nil {
			t.Fatal(err)
		}
		var b strings.Builder
		for _, x := range cmds {
			b.WriteString(strings.Join(x.Args, " ") + "\n")
		}
		return b.String()
	}
	out := plan(c, l2State{Links: map[string]l2Link{}, Held: held})
	po1 := ""
	for _, l := range strings.Split(out, "\n") {
		if strings.Contains(l, "add") && strings.Contains(l, "po1 ") && strings.Contains(l, "bond") {
			po1 += l + "\n"
		}
		if strings.Contains(l, "po10 ") && strings.Contains(l, "ad_user_port_key") {
			t.Errorf("the peer link is no vPC: %s", l)
		}
	}
	if !strings.Contains(po1, "ad_user_port_key 1") || !strings.Contains(out, "ad_actor_system 02:76:70:63:00:07") {
		t.Errorf("po1 is not the domain's LACP system:\n%s", out)
	}
	for _, m := range []string{"eth2", "eth3"} {
		if regexp.MustCompile(`(?m)set (dev )?` + m + ` .*\bup\b`).MatchString(out) {
			t.Errorf("%s comes up before anything guards it:\n%s", m, out)
		}
	}
	// a port-channel that is none any more is made anew, without the key
	no := mustIOS(t, strings.Replace(vpcTestConfig, " vpc 1\n", "", 1))
	st := l2State{Links: map[string]l2Link{"po1": {Kind: "bond", Alias: l2Alias, BondMode: "802.3ad", LACPRate: "slow", Hash: "layer2+3", MIIMon: 100, SysMAC: "02:76:70:63:00:07", PortKey: 1}}}
	if out := plan(no, st); !strings.Contains(out, "link del po1") {
		t.Errorf("po1 keeps the domain's LACP system:\n%s", out)
	}
}

func vpcPorts(t *testing.T, vlan int) *fakePorts {
	f := newFakePorts(t, "po10", "po1", "eth2", "eth9")
	if err := f.Load(nil, vpcPrograms(f.ifs["po10"], vlan, 77)); err != nil {
		t.Fatal(err)
	}
	return f
}

func TestVPCClassifiers(t *testing.T) {
	f := vpcPorts(t, 4094)
	data := testFrame("ff:ff:ff:ff:ff:ff", "02:00:00:00:00:02", 0x0800)
	lacp := append(testFrame("01:80:c2:00:00:02", "02:00:00:00:00:02", ethLACP)[:14], make([]byte, 110)...)
	lacp[14], lacp[15] = 1, 1
	lacp[16], lacp[17], lacp[30], lacp[31] = 1, 20, 0, 3
	lacp[36], lacp[37], lacp[50], lacp[51] = 2, 20, 77, 4
	on := func(port string, progs ...int) {
		for k := range f.on {
			delete(f.on, k)
		}
		for _, p := range progs {
			if err := f.Attach(p, port); err != nil {
				t.Fatal(err)
			}
		}
	}
	check := func(what, port string, egress bool, fr tcFrame, want bool) {
		t.Helper()
		if _, ok, _ := f.run(port, egress, fr); ok != want {
			t.Errorf("%s: passed %v, want %v", what, ok, want)
		}
	}
	on("po1", vpcProgBlock)
	check("block: from the peer link", "po1", true, tcFrame{b: data, vlan: 10, iif: "po10"}, false)
	check("block: untagged from the peer link", "po1", true, tcFrame{b: data, vlan: -1, iif: "po10"}, false)
	check("block: from another port", "po1", true, tcFrame{b: data, vlan: 10, iif: "eth9"}, true)
	check("block: from the router itself", "po1", true, tcFrame{b: data, vlan: 10}, true)
	on("po1", vpcProgPass)
	check("pass: from the peer link", "po1", true, tcFrame{b: data, vlan: 10, iif: "po10"}, true)
	for _, eg := range []bool{false, true} {
		on("eth2", vpcProgGateIn, vpcProgGateOut)
		check("gate: data", "eth2", eg, tcFrame{b: data, vlan: -1}, false)
		check("gate: LACP", "eth2", eg, tcFrame{b: lacp, vlan: -1}, false)
		on("eth2", vpcProgJoinIn, vpcProgJoinOut)
		check("join: data", "eth2", eg, tcFrame{b: data, vlan: -1}, false)
		check("join: LACP", "eth2", eg, tcFrame{b: lacp, vlan: -1}, true)
		on("po10", vpcProgLinkIn, vpcProgLinkOut)
		check("cut: a VLAN", "po10", eg, tcFrame{b: data, vlan: 10}, false)
		check("cut: untagged", "po10", eg, tcFrame{b: data, vlan: -1}, false)
		check("cut: the control VLAN", "po10", eg, tcFrame{b: data, vlan: 4094}, true)
	}
	on("eth2", vpcProgPortIn, vpcProgPortOut)
	out, _, _ := f.run("eth2", true, tcFrame{b: bytes.Clone(lacp), vlan: -1})
	if out.b[30] != 77 || out.b[31] != 3 || out.b[50] != 77 {
		t.Errorf("sent: actor port %x, partner port %x", out.b[30:32], out.b[50:52])
	}
	in, _, _ := f.run("eth2", false, tcFrame{b: bytes.Clone(lacp), vlan: -1})
	if in.b[30] != 0 || in.b[50] != 0 || in.b[51] != 4 {
		t.Errorf("received: actor port %x, partner port %x", in.b[30:32], in.b[50:52])
	}
	marker := bytes.Clone(lacp)
	marker[14] = 2
	if out, _, _ := f.run("eth2", true, tcFrame{b: bytes.Clone(marker), vlan: -1}); !bytes.Equal(out.b, marker) {
		t.Error("a marker message was changed")
	}
}

// After a crash a leg is kept only if it forwards with a filter on it. One without is
// taken down before anything else.
func TestVPCAdoptsOnlyGuardedLegs(t *testing.T) {
	now := time.Now()
	p, _ := planVPC(mustIOS(t, vpcTestConfig))
	good := vpcObsLeg{Exists: true, Marked: true, Gate: vpcGateOpen, Carrier: true, LACP: true}
	for _, x := range []struct {
		name string
		f    func(o *vpcObsLeg)
		keep bool
	}{
		{"as it was", func(*vpcObsLeg) {}, true},
		{"passing for the other router", func(o *vpcObsLeg) { o.Pass = true }, true},
		{"no filter", func(o *vpcObsLeg) { o.Marked = false }, false},
		{"no LACP", func(o *vpcObsLeg) { o.LACP = false }, false},
		{"half of its links closed", func(o *vpcObsLeg) { o.Mixed = true }, false},
		{"closed", func(o *vpcObsLeg) { o.Gate = vpcGateClosed }, false},
	} {
		c := newVPCCore(p, 5, [6]byte{2, 0, 0, 0, 0, 1}, now, slog.New(slog.DiscardHandler))
		o := good
		x.f(&o)
		c.adopt(vpcObs{Link: true, At: now, Legs: map[int]vpcObsLeg{1: o}}, now)
		c.tick(now)
		w := c.wants()
		if len(w.Legs) != 1 || w.Legs[0].Down == x.keep {
			t.Errorf("%s: %+v, want kept %v", x.name, w.Legs, x.keep)
		}
	}
}

// vpcStuck is a kernel that never answers.
type vpcStuck struct{ until chan struct{} }

func (k vpcStuck) Setup(vpcPlan) error           { <-k.until; return errors.New("stuck") }
func (k vpcStuck) Apply(vpcPlan, vpcWants) error { <-k.until; return nil }
func (k vpcStuck) Observe(vpcPlan, uint64) vpcObs {
	<-k.until
	return vpcObs{}
}
func (k vpcStuck) Heard(vpcPlan, time.Time) ([]vpcHeard, map[vpcMACKey]vpcEntry, error) {
	<-k.until
	return nil, nil, nil
}
func (k vpcStuck) Place(vpcMACKey, string) error   { return nil }
func (k vpcStuck) Unplace(vpcMACKey, string) error { return nil }
func (k vpcStuck) Shut(string, bool) error         { return nil }
func (k vpcStuck) Listen(string, func(bool, uint16, []byte)) (io.Closer, error) {
	<-k.until
	return nil, errors.New("stuck")
}
func (k vpcStuck) Replay(vpcReplay) error { <-k.until; return nil }
func (k vpcStuck) Flood(string, bool)     { <-k.until }
func (k vpcStuck) Remove(vpcPlan)         {}
func (k vpcStuck) Close()                 {}

// vpcCount counts what is sent, and never receives.
type vpcCount struct {
	net.PacketConn
	n atomic.Int64
}

func (c *vpcCount) WriteTo(b []byte, _ net.Addr) (int, error) { c.n.Add(1); return len(b), nil }
func (c *vpcCount) SetWriteDeadline(time.Time) error          { return nil }
func (c *vpcCount) Close() error                              { return nil }

// The hellos go on, and the status answers, while the kernel does not.
func TestVPCStuckKernel(t *testing.T) {
	t.Parallel()
	p, _ := planVPC(mustIOS(t, vpcTestConfig))
	p.Interval = 400 * time.Millisecond
	k := vpcStuck{make(chan struct{})}
	x := newVPCRuntime(p, k, 5, [6]byte{2, 0, 0, 0, 0, 1}, slog.New(slog.DiscardHandler))
	var sent [2]*vpcCount
	for i := range sent {
		sent[i] = &vpcCount{}
		x.socks[i].Store(&vpcSocket{pc: sent[i], to: &net.UDPAddr{}, key: "test"})
	}
	ctx, cancel := context.WithCancel(context.Background())
	x.stopIt = cancel
	for _, f := range []func(context.Context){x.fast, x.slow, x.sendHellos} {
		x.wg.Add(1)
		go func() { defer x.wg.Done(); f(ctx) }()
	}
	time.Sleep(2500 * time.Millisecond)
	for i, s := range sent {
		if n := s.n.Load(); n < 4 {
			t.Errorf("%s: %d hellos in 2.5 s with a stuck kernel", vpcPathName(i), n)
		}
	}
	done := make(chan struct{})
	go func() { var st VPCStatus; x.core.fill(&st, time.Now()); close(done) }()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Error("the status waits for the kernel")
	}
	close(k.until)
	x.halt()
}

// vpcMACs is a kernel that does nothing but take entries.
type vpcMACs struct {
	vpcStuck
	placed chan string
}

func (k vpcMACs) Heard(vpcPlan, time.Time) ([]vpcHeard, map[vpcMACKey]vpcEntry, error) {
	return nil, map[vpcMACKey]vpcEntry{}, nil
}
func (k vpcMACs) Place(m vpcMACKey, port string) error {
	select {
	case k.placed <- port:
	default:
	}
	return nil
}

// An address that the other router tells of is written at once, not at the next look.
func TestVPCWritesNewsAtOnce(t *testing.T) {
	t.Parallel()
	p, _ := planVPC(mustIOS(t, vpcTestConfig))
	k := vpcMACs{placed: make(chan string, 1)}
	x := newVPCRuntime(p, k, 5, [6]byte{2, 0, 0, 0, 0, 1}, slog.New(slog.DiscardHandler))
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	x.core.observed(vpcObs{Link: true, At: time.Now()}, time.Now())
	x.core.connected(time.Now())
	go x.slow(ctx) // looks for the first time after a second
	x.told(vpcMsg{MACs: []vpcMACMsg{{MAC: "02:00:00:00:00:09", VLAN: 10}}})
	select {
	case <-k.placed:
	case <-time.After(700 * time.Millisecond):
		t.Fatal("nothing was written within 0.7 s")
	}
}

func TestVPCShow(t *testing.T) {
	heard := 300
	st := VPCStatus{Domain: 7, State: "up", Role: "primary", Priority: 100, SystemMAC: "02:76:70:63:00:07", PeerRole: "secondary", PeerPriority: 200, Session: true,
		PeerLink: VPCPath{Interface: "po10", Up: true, Heard: &heard, Interval: 1000, Timeout: 5000}, Keepalive: VPCPath{Source: "203.0.113.1", Destination: "203.0.113.2", Error: "network is unreachable"},
		Legs: []VPCLeg{{ID: 1, Interface: "po1", Members: []string{"eth2", "eth3"}, State: "down", Reason: "waits for the other router, whose daemon does not answer", Peer: "up"},
			{ID: 2, Interface: "po2", State: "up", Peer: "up"}}, Orphans: []string{"eth4", "eth5"}, Shut: []string{"eth4"}, Warnings: []string{"something is odd"}, STP: "rstp", Compared: true, PeerGateway: new(int), Track: &VPCTrack{ID: 5, Peer: true},
		Consistency: []VPCParam{{"spanning-tree mode", 1, 0, "rstp", "mst", false}, {"native VLAN", 1, 1, "1", "99", false}}}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { json.NewEncoder(w).Encode(st) }))
	defer srv.Close()
	out := &strings.Builder{}
	c := &cliCtx{api: strings.TrimPrefix(srv.URL, "http://"), out: out, host: "r1"}
	for cmd, want := range map[string][]string{
		"show vpc":                                      {"vPC domain", "primary", "po10 alive, last heard 0.3 s ago", "network is unreachable", "% something is odd", "eth2,eth3", "daemon does not answer", "it needs peer-gateway too", "5 down, other router's up"},
		"show vpc brief":                                {"po2"},
		"show vpc 1":                                    {"po1"},
		"show vpc consistency-parameters global":        {"spanning-tree mode", "rstp", "mst", "differs", "Type 1: where it differs both routers close"},
		"show vpc consistency-parameters vpc 1":         {"native VLAN", "1", "99"},
		"show vpc consistency-parameters vpc 2":         {"has no vpc 2"},
		"show vpc consistency-parameters interface po1": {"native VLAN"},
		"show vpc role":                                 {"secondary", "200"},
		"show vpc peer-keepalive":                       {"203.0.113.2", "timeout 5000 ms"},
		"show vpc orphan-ports":                         {"eth4  shut while the peer link is lost", "eth5"},
	} {
		wantLines(t, cliRun(t, c, out, cmd), want...)
	}
	if s := cliRun(t, c, out, "show vpc 1"); strings.Contains(s, "po2") {
		t.Errorf("show vpc 1 shows others:\n%s", s)
	}
}

func vpcFuzz(b []byte) {
	_, _ = parseVPCHello(b, []byte("key"))
	if m, err := parseVPCMsg(b); err == nil {
		c := newVPCCore(vpcPlan{Timeout: 5 * time.Second, Aging: time.Minute, Legs: []vpcLeg{{ID: 1, Port: "po1", Members: []string{"eth1"}}}}, 1, [6]byte{2}, time.Now(), slog.New(slog.DiscardHandler))
		c.connected(time.Now())
		c.message(m, time.Now())
		c.tick(time.Now())
		c.messages()
		c.places()
	}
}

func vpcSeeds() [][]byte {
	m, _ := json.Marshal(vpcMsg{Full: true, LACP: "02:76:70:63:00:07", Legs: []vpcLegMsg{{1, 1, "open"}}, Acks: []vpcAck{{1, 1}}, MACs: []vpcMACMsg{{MAC: "02:00:00:00:00:09", VLAN: 10, Leg: 1}}, Ping: 1,
		Params: []vpcParam{{"MTU", 1, 1, "1500"}}, STP: &vpcSTPMsg{Full: true, Seq: 1, States: []vpcTreeState{{1, 0, 3}}, BPDUs: []vpcBPDU{{Leg: 1, Data: []byte{0, 0, 2, 2}}}, Flush: []vpcTreeRef{{1, 0}}, Heard: []int{1}}})
	return [][]byte{vpcHello{Domain: 7, Node: 9}.encode([]byte("key")), m}
}

// A member link that is shut down, by itself or with its port-channel, stays the leg's:
// nothing else would keep its frames in when it comes up again.
func TestVPCShutdown(t *testing.T) {
	leg := func(text string) (vpcLeg, vpcPlan, map[string]bool) {
		c := mustIOS(t, text)
		p, idle := planVPC(c)
		if idle != "" || len(p.Legs) != 1 {
			t.Fatal(idle, p.Legs)
		}
		return p.Legs[0], p, vpcHeld(c, nil)
	}
	l, p, held := leg(strings.Replace(vpcTestConfig, " vpc 1\n", " vpc 1\n shutdown\n", 1))
	if len(l.Members) != 0 || !slices.Equal(l.Off, []string{"eth2", "eth3"}) || !held["eth2"] || !held["eth3"] || !slices.Contains(p.Down, "po1") {
		t.Errorf("the port-channel is shut down: %+v, held %v, down %v", l, held, p.Down)
	}
	l, _, held = leg(strings.Replace(vpcTestConfig, "interface eth2\n", "interface eth2\n shutdown\n", 1))
	if !slices.Equal(l.Members, []string{"eth3"}) || !slices.Equal(l.Off, []string{"eth2"}) || !held["eth2"] {
		t.Errorf("a member is shut down: %+v, held %v", l, held)
	}
	defer vpcRT.Store(vpcRT.Load())
	c := mustIOS(t, vpcTestConfig)
	p, _ = planVPC(c)
	rt := newVPCRuntime(p, vpcStuck{}, 1, [6]byte{2}, slog.New(slog.DiscardHandler))
	vpcRT.Store(rt)
	for ph, want := range map[vpcPhase]bool{phaseHeld: true, phaseClosed: true, phaseJoining: true, phaseOpen: false} {
		rt.core.legs[1].phase = ph
		if vpcHeld(c, nil)["eth2"] != want {
			t.Errorf("phase %d: held %v", ph, !want)
		}
	}
	k := &vpcShutLog{}
	x := newVPCRuntime(vsPlan(1), k, 1, [6]byte{2}, slog.New(slog.DiscardHandler))
	x.shutPorts([]string{"vlan10", "vlan20"}, nil)
	x.shutPorts(nil, []string{"vlan20"})
	if !slices.Equal(k.up, []string{"vlan10"}) {
		t.Errorf("brought up %v; vlan20 is shut down by the configuration", k.up)
	}
}

type vpcShutLog struct {
	vpcStuck
	up []string
}

func (k *vpcShutLog) Shut(name string, down bool) error {
	if !down {
		k.up = append(k.up, name)
	}
	return nil
}

// The address a router is known by does not change when it starts again: the LACP port
// numbers follow from it.
func TestVPCOwnMAC(t *testing.T) {
	p, _ := planVPC(mustIOS(t, vpcTestConfig))
	if !slices.Equal(p.LinkPorts, []string{"eth1"}) {
		t.Fatal(p.LinkPorts)
	}
	files := map[string]string{"eth1 address": "02:00:00:00:00:11", "po10 address": "5a:11:22:33:44:55"}
	read := func(dev, file string) string { return files[dev+" "+file] }
	first := vpcOwnMAC(p, read)
	// the link joins, and has the port-channel's address from then on
	files["eth1 bonding_slave/perm_hwaddr"], files["eth1 address"] = "02:00:00:00:00:11", "5a:11:22:33:44:55"
	if got := vpcOwnMAC(p, read); got != first || got != [6]byte{2, 0, 0, 0, 0, 0x11} {
		t.Errorf("%x, then %x", first, got)
	}
	// the link comes after the daemon: the first start knows the random address only
	delete(files, "eth1 address")
	delete(files, "eth1 bonding_slave/perm_hwaddr")
	first = vpcOwnMAC(p, read)
	files[vpcDev+" ifalias"], files["eth1 address"] = vpcAlias+" "+net.HardwareAddr(first[:]).String(), "02:00:00:00:00:11"
	if got := vpcOwnMAC(p, read); got != first || got != [6]byte{0x5a, 0x11, 0x22, 0x33, 0x44, 0x55} {
		t.Errorf("a link that came late: %x, then %x", first, got)
	}
	if got := vpcOwnMAC(p, func(string, string) string { return "" }); got != [6]byte{} {
		t.Errorf("no device: %x", got)
	}
}

// On VPP the kernel forwards the ports of vPCs and of the peer link, and says why.
func TestVPCOnVPP(t *testing.T) {
	c := mustIOS(t, vpcTestConfig+"dataplane vpp\n port eth1 af-packet v1\n port eth2 af-packet v2\n port eth3 af-packet v3\n port eth8 af-packet v8\n")
	m := vppPortModes(c)
	for _, p := range []string{"eth1", "eth2", "eth3"} {
		if m[p] == "" {
			t.Errorf("%s has no reason to be in kernel mode: %v", p, m)
		}
	}
	if m["eth8"] != "" {
		t.Errorf("eth8 is in kernel mode: %s", m["eth8"])
	}
	t.Log(m)
}
