package main

import (
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"
	"time"
)

// erpsSwitch is a switch of an oamNet with ring protection: the classifiers in the
// interpreter, the VLANs planL2 gives, and a bridge that floods and learns.
type erpsSwitch struct {
	*oamBridge
	e     *erpsRuntime
	track map[int]bool
	left  []string // ports that went out of the bridge
	fail  error    // of Layer2
}

func (s *erpsSwitch) Carrier(p string) bool     { return s.fp.ifs[p] != 0 && !s.down[p] }
func (s *erpsSwitch) MAC(p string) (mac6, bool) { return s.mac(p), true }
func (s *erpsSwitch) NodeID() (mac6, bool)      { return mac6{2, 0, 0, 0, byte(s.id), 0}, true }
func (s *erpsSwitch) Forwarding(p string) error { delete(s.block, p); return nil }
func (s *erpsSwitch) Leave(p string) error      { s.left = append(s.left, p); return nil }
func (s *erpsSwitch) Flush(p string, v []int) error {
	for k, port := range s.fdb {
		var vlan int
		fmt.Sscan(k, &vlan)
		if port == p && slices.Contains(v, vlan) {
			delete(s.fdb, k)
		}
	}
	return nil
}

func (s *erpsSwitch) Layer2(c *Config, ports map[string]bool) error {
	if s.fail != nil {
		return s.fail
	}
	st := l2State{Links: map[string]l2Link{}, PortVLANs: s.vlans, Rings: s.e.fence.get(func(p string) int { return s.fp.ifs[p] })}
	cmds, err := planL2(c, st)
	if err != nil {
		return err
	}
	for _, x := range cmds {
		if len(x.Args) < 7 || x.Args[1] != "vlan" || !ports[x.Dev] {
			continue
		}
		ids, _ := parseVLANList(x.Args[6])
		for _, v := range ids {
			if x.Args[2] == "del" {
				delete(s.vlans[x.Dev], v)
			} else {
				pvid := slices.Contains(x.Args, "pvid")
				s.vlans[x.Dev][v] = vlanFlags{pvid, pvid}
			}
		}
	}
	return nil
}

type erpsNet struct {
	*oamNet
	sw map[string]*erpsSwitch
	at map[string]int // copies of the last frame that left the hosts' ports
}

// newERPSNet joins switches to a ring: eth2 of each to eth1 of the next. eth9 is a host's.
func newERPSNet(t testing.TB, names ...string) *erpsNet {
	n := &erpsNet{oamNet: newOAMNet(t), sw: map[string]*erpsSwitch{}}
	for _, name := range names {
		b := n.bridge(name, "eth1", "eth2", "eth3", "eth9")
		b.vlans = map[string]map[int]vlanFlags{"eth1": {}, "eth2": {}, "eth3": {}}
		s := &erpsSwitch{oamBridge: b, track: map[int]bool{}}
		s.e = newERPSRuntime(b.dev, b.fp.open, s, &erpsFenceT{})
		s.e.now = b.rt.now
		s.e.links.wait = time.Minute // the net has its own time
		s.e.track = func(id int) bool { return s.track[id] }
		n.sw[name] = s
	}
	for i, name := range names {
		n.link(n.sw[name].oamBridge, "eth2", n.sw[names[(i+1)%len(names)]].oamBridge, "eth1")
	}
	n.data = func(b *oamBridge, port string, _ tcFrame) {
		if port == "eth9" {
			n.at[b.name]++
		}
	}
	return n
}

const erpsSwitchText = `vlan 10
vlan 20
vlan 30
vlan 99
interface eth1
 switchport mode trunk
 switchport trunk allowed vlan 10,20,30,99
interface eth2
 switchport mode trunk
 switchport trunk allowed vlan 10,20,30,99
interface eth9
 switchport mode trunk
 switchport trunk allowed vlan 10,20,30
`

func erpsRingText(role string) string {
	return `ethernet ring g8032 profile fast
 timer wtr 1
ethernet ring g8032 R
 exclusion-list vlan-ids 30
 port0 interface eth1
 port1 interface eth2
 instance 1
  profile fast
` + role + `  inclusion-list vlan-ids 10
  aps-channel
   vlan 99
`
}

func (n *erpsNet) load(name, text string) {
	n.t.Helper()
	s := n.sw[name]
	s.cfg = idIOS(n.t, "hostname "+name+"\n"+text)
	if s.e.cfg == nil { // the layer 2 unit starts first
		_ = s.Layer2(s.cfg, map[string]bool{"eth1": true, "eth2": true, "eth3": true})
	}
	if err := s.e.configure(s.cfg); err != nil {
		n.t.Fatal(err)
	}
}

func (n *erpsNet) advance(d time.Duration) {
	n.t.Helper()
	const step = 10 * time.Millisecond
	for end := n.now.Add(d); n.now.Before(end); {
		n.now = n.now.Add(step)
		for _, k := range slices.Sorted(maps.Keys(n.sw)) {
			s := n.sw[k]
			s.fp.vm.now += uint64(step)
			if s.e.be != nil {
				s.e.poll()
				s.e.doFlush()
			}
		}
		n.run()
	}
}

func (n *erpsNet) cut(name, port string, down bool) {
	a := n.sw[name]
	o := a.peer[port]
	a.down[port], o.b.down[o.port] = down, down
}

// flood sends a broadcast into the host port of a switch and says how many copies each
// other switch gives to its host. A loop ends the test (oamNet.run).
func (n *erpsNet) flood(name string, vlan int) string {
	n.t.Helper()
	n.at = map[string]int{}
	f := slices.Concat([]byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 2, 0xaa, 0, 0, 0, byte(n.sw[name].id), 0x08, 0x00}, make([]byte, 46))
	n.sw[name].receive("eth9", tcFrame{b: f, vlan: vlan})
	n.run()
	var out []string
	for _, k := range slices.Sorted(maps.Keys(n.at)) {
		out = append(out, fmt.Sprint(k, n.at[k]))
	}
	return strings.Join(out, " ")
}

func (n *erpsNet) want(what, from string, vlan int, copies string) {
	n.t.Helper()
	if got := n.flood(from, vlan); got != copies {
		n.t.Errorf("%s: a broadcast of %s in VLAN %d reaches %q, want %q", what, from, vlan, got, copies)
	}
}

func erpsTestRing(t testing.TB) *erpsNet {
	n := newERPSNet(t, "A", "B", "C", "D")
	n.load("A", erpsSwitchText+erpsRingText("  rpl port1 owner\n"))
	n.load("B", erpsSwitchText+erpsRingText("  rpl port0 neighbor\n"))
	n.load("C", erpsSwitchText+erpsRingText(""))
	n.load("D", erpsSwitchText+erpsRingText(""))
	return n
}

func TestERPSRing(t *testing.T) {
	n := erpsTestRing(t)
	n.advance(6 * time.Second)
	n.want("a ring that has just started", "A", 10, "B1 C1 D1")
	n.advance(70 * time.Second)
	for name, s := range n.sw {
		if st := s.e.status(); st.Rings[0].Instances[0].State != "Idle" || st.Rings[0].Unprotected != "20" {
			t.Fatalf("%s: %+v", name, st)
		}
	}
	n.want("idle", "A", 10, "B1 C1 D1")
	n.want("idle", "C", 10, "A1 B1 D1")
	n.want("a VLAN in no instance", "A", 20, "")
	if !n.sw["A"].e.blocked("eth2", 10) || n.sw["A"].e.blocked("eth1", 10) || !n.sw["A"].e.blocked("eth1", 20) || n.sw["A"].e.blocked("eth2", 30) || n.sw["A"].e.blocked("eth9", 10) {
		t.Error("what CFM is told about the ports is wrong")
	}
	if s := n.sw["A"].e.status().Rings[0].Instances[0]; s.Role != "owner" || !s.Ports[1].RPL || !s.Ports[1].Blocked || s.Ports[0].Blocked || s.Ports[1].Dropped == 0 {
		t.Errorf("owner: %+v", s)
	}

	// addresses learned on one way round are forgotten when the ring takes the other
	n.flood("D", 10)
	if n.sw["A"].fdb["10 [2 170 0 0 0 4]"] != "eth1" {
		t.Fatalf("A learned %v", n.sw["A"].fdb)
	}
	n.cut("C", "eth2", true)
	n.advance(50 * time.Millisecond)
	if n.sw["B"].fdb["10 [2 170 0 0 0 4]"] != "" {
		t.Error("B still sends to D over the link that failed")
	}
	n.want("a failure", "A", 10, "B1 C1 D1")
	n.want("a failure", "D", 10, "A1 B1 C1")
	n.cut("C", "eth2", false)
	n.advance(3 * time.Second)
	n.want("recovery", "A", 10, "B1 C1 D1")
	n.advance(70 * time.Second)
	if s := n.sw["B"].e.status().Rings[0].Instances[0]; s.State != "Idle" || !s.Ports[0].Blocked {
		t.Errorf("back: %+v", s)
	}
	n.want("back to normal", "B", 10, "A1 C1 D1")

	// what an operator asks for
	if err := n.sw["C"].e.command(erpsReq{Ring: "R", Instance: 1, Action: "force-switch", Port: "port0"}); err != nil {
		t.Fatal(err)
	}
	n.advance(50 * time.Millisecond)
	n.want("forced switch", "B", 10, "A1 C1 D1")
	if s := n.sw["A"].e.status().Rings[0].Instances[0]; s.State != "Forced Switch" || s.Ports[1].Blocked {
		t.Errorf("forced switch: %+v", s)
	}
	for _, q := range []erpsReq{{Ring: "R", Instance: 2, Action: "clear"}, {Ring: "R", Action: "clear"}, {Ring: "R", Instance: 1, Action: "force-switch"}, {Ring: "R", Instance: 1, Action: "x"}} {
		if err := n.sw["C"].e.command(q); err == nil {
			t.Errorf("%+v is accepted", q)
		}
	}
}

// A VLAN that is excluded has no protection, so a ring is a loop for it.
func TestERPSExcluded(t *testing.T) {
	n := erpsTestRing(t)
	n.advance(time.Second)
	n.cut("C", "eth2", true) // so that there is none
	n.advance(time.Second)
	n.want("excluded VLAN", "A", 30, "B1 C1 D1")
}

// Whatever a node is told to do, the ring has no loop while it does it and works after it.
func TestERPSReconfigure(t *testing.T) {
	n := erpsTestRing(t)
	n.advance(70 * time.Second)
	a := n.sw["A"]
	start := a.e.runs["R instance 1"].erpsInst
	n.load("A", strings.Replace(erpsSwitchText+erpsRingText("  rpl port1 owner\n"), "inclusion-list vlan-ids 10", "inclusion-list vlan-ids 10,20", 1))
	if a.e.runs["R instance 1"].erpsInst != start || start.state != erpsIdle {
		t.Error("a new VLAN list starts the instance again")
	}
	n.want("one more VLAN", "A", 20, "")
	for _, x := range []string{"B", "C", "D"} {
		n.load(x, strings.Replace(erpsSwitchText+erpsRingText(map[string]string{"B": "  rpl port0 neighbor\n"}[x]), "inclusion-list vlan-ids 10", "inclusion-list vlan-ids 10,20", 1))
		n.want("one more VLAN", "A", 10, "B1 C1 D1")
	}
	n.want("one more VLAN", "A", 20, "B1 C1 D1")

	// the device of a ring port is made again: no VLANs until the classifiers are on it
	a.fp.ifs["eth1"], a.vlans["eth1"] = 50, map[int]vlanFlags{1: {true, true}}
	for k := range a.fp.on {
		if k.port == "eth1" {
			delete(a.fp.on, k)
		}
	}
	if err := a.Layer2(a.cfg, map[string]bool{"eth1": true}); err != nil || len(a.vlans["eth1"]) != 0 {
		t.Fatalf("VLANs %v without classifiers, %v", a.vlans["eth1"], err)
	}
	if err := a.e.maintain(true, false); err != nil || len(a.vlans["eth1"]) != 4 {
		t.Fatalf("VLANs %v, %v", a.vlans["eth1"], err)
	}
	n.advance(80 * time.Second)
	n.want("a new device", "A", 10, "B1 C1 D1")

	// the switch leaves the ring: its ports leave the bridge first
	a.cfg = idIOS(t, erpsSwitchText+"ethernet ring g8032 other\n")
	a.left = nil
	if err := a.e.configure(a.cfg); err != nil {
		t.Fatal(err)
	}
	slices.Sort(a.left)
	if !slices.Equal(a.left, []string{"eth1", "eth2"}) || len(a.fp.attached()) != 0 || len(a.vlans["eth1"]) != 4 {
		t.Errorf("left %v, attached %v, VLANs %v", a.left, a.fp.attached(), a.vlans["eth1"])
	}
}

// What stays on the ports when the daemon stops or crashes, and what does not.
func TestERPSRestart(t *testing.T) {
	n := erpsTestRing(t)
	n.advance(70 * time.Second)
	a := n.sw["A"]
	a.e.shutdown(true)
	if !slices.Contains(a.fp.attached(), "eth2 bgpr_erps_in") || !slices.Contains(a.fp.attached(), "eth1 bgpr_erps_out") {
		t.Fatalf("attached: %v", a.fp.attached())
	}
	n.want("without its daemon", "A", 10, "B1 C1 D1")
	n.advance(20 * time.Second)
	n.want("without its daemon", "B", 10, "A1 C1 D1")
	if err := a.e.configure(a.cfg); err != nil {
		t.Fatal(err)
	}
	n.advance(2 * time.Second)
	n.want("started again", "A", 10, "B1 C1 D1")
	a.e.shutdown(false)
	if len(a.fp.attached()) != 0 || len(a.vlans["eth1"])+len(a.vlans["eth2"]) != 0 {
		t.Errorf("attached %v, VLANs %v", a.fp.attached(), a.vlans)
	}
}

// The owner starts again while its protection link is in use: the block moves, and nobody
// may send to where the hosts were before.
func TestERPSOwnerRestartFlushes(t *testing.T) {
	n := erpsTestRing(t)
	n.advance(70 * time.Second)
	n.cut("C", "eth2", true)
	n.advance(time.Second)
	n.cut("C", "eth2", false)
	n.advance(3 * time.Second)
	n.flood("A", 10)
	const host = "10 [2 170 0 0 0 1]"
	if n.sw["B"].fdb[host] != "eth1" {
		t.Fatalf("B learned %v", n.sw["B"].fdb)
	}
	a := n.sw["A"]
	a.e.shutdown(true)
	if err := a.e.configure(a.cfg); err != nil {
		t.Fatal(err)
	}
	n.advance(8 * time.Second)
	if n.sw["B"].fdb[host] != "" {
		t.Error("B still sends to A over the protection link")
	}
	n.want("the owner is back", "A", 10, "B1 C1 D1")
}

func TestERPSFailsClosed(t *testing.T) {
	n := erpsTestRing(t)
	n.advance(70 * time.Second)
	a := n.sw["A"]
	// a ring that cannot run
	n.load("A", strings.Replace(erpsSwitchText+erpsRingText("  rpl port1 owner\n"), " switchport mode trunk\n switchport trunk allowed vlan 10,20,30,99", " switchport mode access", 1))
	if s := a.e.status().Rings[0]; s.Note != "eth1 is no trunk (switchport mode trunk)" || len(a.vlans["eth1"])+len(a.vlans["eth2"]) != 0 {
		t.Errorf("%q, VLANs %v", s.Note, a.vlans)
	}
	// an instance that cannot
	n.load("A", strings.Replace(erpsSwitchText+erpsRingText("  rpl port1 owner\n"), "   vlan 99\n", "", 1))
	n.want("no R-APS channel", "A", 10, "")
	n.load("A", erpsSwitchText+erpsRingText("  rpl port1 owner\n"))
	n.advance(80 * time.Second)
	n.want("and back", "A", 10, "B1 C1 D1")

	// BPDUs end at a ring port, and so does what has no entry
	for _, dst := range []string{"0180c2000000", "01000ccccccd"} {
		if _, ok, _ := a.fp.run("eth1", false, tcFrame{b: append(unhex(t, dst+"020000000009"), make([]byte, 48)...), vlan: -1}); ok {
			t.Errorf("a frame to %s passes", dst)
		}
	}
	if _, ok, _ := a.fp.run("eth1", false, tcFrame{b: append(unhex(t, "0180c2000003020000000009888e"), make([]byte, 46)...), vlan: -1}); !ok {
		t.Error("EAPOL does not pass")
	}

	// classifiers that cannot be loaded
	b := newERPSNet(t, "X", "Y")
	x := b.sw["X"]
	x.fp.fail = fmt.Errorf("no eBPF")
	x.cfg = idIOS(t, erpsSwitchText+erpsRingText(""))
	_ = x.Layer2(x.cfg, map[string]bool{"eth1": true, "eth2": true})
	if err := x.e.configure(x.cfg); err == nil || len(x.vlans["eth1"]) != 0 || x.e.status().Note == "" || !x.e.blocked("eth1", 10) {
		t.Errorf("%v, VLANs %v", err, x.vlans)
	}
}

func TestERPSTrack(t *testing.T) {
	n := erpsTestRing(t)
	c := n.sw["C"]
	c.track[5] = true
	n.load("C", "track 5 interface eth9 line-protocol\n"+erpsSwitchText+strings.Replace(erpsRingText(""), "port1 interface eth2\n", "port1 interface eth2\n  monitor track 5\n", 1))
	n.advance(80 * time.Second)
	if s := c.e.status().Rings[0].Instances[0]; s.State != "Idle" || s.Ports[1].Track != 5 {
		t.Fatalf("%+v", s)
	}
	c.track[5] = false
	n.advance(50 * time.Millisecond)
	if s := c.e.status().Rings[0].Instances[0]; s.State != "Protection" || !s.Ports[1].Failed || !s.Ports[1].Blocked {
		t.Errorf("%+v", s)
	}
	n.want("a track object that is down", "D", 10, "A1 B1 C1")
}

func TestERPSPlan(t *testing.T) {
	base := `vlan 10
vlan 20
vlan 99
interface eth1
 switchport mode trunk
 switchport trunk allowed vlan 10,20,99
interface eth2
 switchport mode trunk
 switchport trunk allowed vlan 10,20
interface eth3
 switchport mode trunk
`
	for _, x := range []struct{ name, text, ring, inst string }{
		{"no port1", " port0 interface eth1\n instance 1\n", "port1 is not configured", "port1 is not configured"},
		{"closed ring with an end", " port0 interface eth1\n port1 none\n", "port1 none needs open-ring", ""},
		{"one port twice", " port0 interface eth1\n port1 interface eth1\n", "both ports are eth1", ""},
		{"not a switch port", " port0 interface eth1\n port1 interface eth7\n", "eth7 is no trunk (switchport mode trunk)", ""},
		{"no channel", " port0 interface eth1\n port1 interface eth3\n instance 1\n  inclusion-list vlan-ids 10\n", "", "aps-channel has no vlan"},
		{"channel not on a port", " port0 interface eth1\n port1 interface eth2\n instance 1\n  aps-channel\n   vlan 99\n", "", "vlan 99 of the R-APS channel is not allowed on every ring port"},
		{"no such profile", " port0 interface eth1\n port1 interface eth3\n instance 1\n  profile X\n  aps-channel\n   vlan 99\n", "", "there is no profile X"},
		{"excluded and included", " exclusion-list vlan-ids 10\n port0 interface eth1\n port1 interface eth3\n instance 1\n  inclusion-list vlan-ids 10\n  aps-channel\n   vlan 99\n", "", "vlan 10 is in the exclusion list as well"},
		{"end of an open ring", " open-ring\n port0 interface eth1\n port1 none\n instance 1\n  rpl port1 owner\n  aps-channel\n   vlan 99\n", "", "rpl port1: the ring has no port1 here"},
		{"good", " port0 interface eth1\n port1 interface eth3\n instance 1\n  inclusion-list vlan-ids 10\n  aps-channel\n   vlan 99\n", "", ""},
	} {
		p := planERPS(idIOS(t, base+"ethernet ring g8032 R\n"+x.text))[0]
		inst := ""
		if len(p.Insts) > 0 {
			inst = p.Insts[0].Why
		}
		if p.Why != x.ring || inst != x.inst {
			t.Errorf("%s: %q, %q", x.name, p.Why, inst)
		}
	}
	c := idIOS(t, base+"ethernet ring g8032 R\n port0 interface eth1\n port1 interface eth3\n instance 1\n  aps-channel\n   vlan 99\nethernet ring g8032 S\n port0 interface eth1\n port1 interface eth2\n")
	if p := planERPS(c); p[1].Why != "eth1 is a port of ring R" || p[0].Why != "" || !slices.Equal(p[0].Insts[0].VLANs, []int{99}) {
		t.Errorf("%+v", p)
	}
}

func TestERPSConfig(t *testing.T) {
	text := `track 7 interface eth1 line-protocol
ethernet ring g8032 profile P
 timer guard 100
 timer hold-off 2
 timer wtr 1
 non-revertive
!
ethernet ring g8032 major
 exclusion-list vlan-ids 1-9,4000
 port0 interface eth1
  monitor track 7
 port1 interface po2
 instance 1
  description the first half
  profile P
  rpl port1 neighbor
  inclusion-list vlan-ids 10-19
  aps-channel
   level 5
   vlan 99
 instance 2
  rpl port0 owner
  aps-channel
   vlan 98
!
ethernet ring g8032 sub
 open-ring
 port0 interface eth3
 port1 none
 tcn-propagation
`
	c := idIOS(t, text)
	out := renderIOS(c)
	for _, l := range strings.Split(text, "\n") {
		if !strings.Contains(out, l) {
			t.Errorf("%q is missing in\n%s", l, out)
		}
	}
	if d := mustIOS(t, out); renderIOS(d) != out || *d.ERPS.Rings[0].Instances[0].APSLevel != 5 {
		t.Error("the round trip changes the configuration")
	}
	for _, bad := range []string{
		"ethernet ring g8032 prof\n", "ethernet ring g8032 R\n port0 interface eth1\n  monitor track 9\n",
		"ethernet ring g8032 R\n port0 none\n", "ethernet ring g8032 R\n instance 65\n", "ethernet ring g8032 R\n instance 1\n  inclusion-list vlan-ids 5000\n",
	} {
		if _, err := parseIOS("router-id 1.1.1.1\n" + bad); err == nil || strings.Contains(err.Error(), "router_id") {
			t.Errorf("accepted:\n%s", bad)
		}
	}
}

func TestERPSVPPModes(t *testing.T) {
	c := idIOS(t, "dataplane vpp\n port eth1 af-packet v1\n port eth2 af-packet v2\nethernet ring g8032 R\n port0 interface eth1\n port1 interface eth2\n")
	if m := vppPortModes(c); m["eth1"] == "" || m["eth2"] == "" {
		t.Errorf("%v", m)
	}
}

func TestERPSShow(t *testing.T) {
	n := erpsTestRing(t)
	n.advance(70 * time.Second)
	st := n.sw["A"].e.status()
	var out strings.Builder
	c := &cliCtx{out: &out}
	r := &st.Rings[0]
	c.erpsBrief(r, &r.Instances[0])
	c.erpsShow(r, &r.Instances[0])
	c.erpsStatistics(r, &r.Instances[0])
	wantLines(t, out.String(),
		"R                                1    Owner     Idle                    R,B",
		"Ethernet ring R instance 1 is RPL Owner node in Idle state",
		"  Port0: eth1 (Monitor: eth1)",
		"	Status: RPL, blocked",
		"  VLANs of the ports that do not pass (in no instance, not excluded): 20",
		"	WTR interval: 1 minutes",
		"Statistics for Ethernet ring R instance 1")
}

// "show spanning-tree" does not claim the ports of a ring.
func TestERPSNotInSpanningTree(t *testing.T) {
	cfg, err := parseIOS(statusIOS)
	if err != nil {
		t.Fatal(err)
	}
	cfg.ERPS = &ERPSConfig{Rings: []ERPSRing{{Name: "R", Port0: ERPSPort{Interface: "eth2"}}}}
	st := collectL2(cfg, statusSource())
	var got []string
	for _, p := range kernelInstance(&st, st.Bridges[0]).Ports {
		got = append(got, p.Name)
	}
	if want := []string{"eth1", "po1"}; !slices.Equal(got, want) {
		t.Errorf("got %q, want %q", got, want)
	}
}

type stuckRing struct {
	erpsKernel
	k *stall
}

func (s stuckRing) Carrier(p string) bool { s.k.wait(); return s.erpsKernel.Carrier(p) }

type stuckOAMDev struct {
	oamIO
	k *stall
}

func (s stuckOAMDev) Index() int { s.k.wait(); return s.oamIO.Index() }

// The owner's kernel is stuck: its messages go on, its ports stay as they are, and it still
// takes part when a link fails somewhere else.
func TestERPSOutlivesStuckKernel(t *testing.T) {
	k := newStall(t)
	n := erpsTestRing(t)
	n.advance(76 * time.Second)
	a := n.sw["A"]
	inst := func(s *erpsSwitch) ERPSInstanceStatus { return s.e.status().Rings[0].Instances[0] }
	if inst(a).State != "Idle" {
		t.Fatalf("%+v", inst(a))
	}
	a.e.links.wait = 0
	a.e.kern = stuckRing{a, k}
	a.dev.io = stuckOAMDev{a.dev.io, k}
	sent := inst(a).Sent
	k.stick()
	done := make(chan struct{})
	go func() { // the loop beside
		defer close(done)
		a.e.cfgMu.Lock()
		defer a.e.cfgMu.Unlock()
		_ = a.e.maintain(true, false)
	}()
	inTime(t, func() { n.advance(20 * time.Second) })
	if k.asked.Load() < 2 {
		t.Fatal("nobody asked the stuck kernel")
	}
	if x := inst(n.sw["C"]); x.State != "Idle" {
		t.Errorf("C: %+v", x)
	}
	n.want("a stuck kernel", "A", 10, "B1 C1 D1")
	n.cut("C", "eth2", true)
	inTime(t, func() { n.advance(50 * time.Millisecond) })
	n.want("a failure elsewhere", "A", 10, "B1 C1 D1")
	k.release()
	<-done
	if x := inst(a); x.Sent <= sent || x.State != "Protection" {
		t.Errorf("A: %+v", x)
	}
}
