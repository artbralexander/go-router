package main

import (
	"net"
	"strings"
	"testing"
	"time"
)

func (d *mhBridge) free(m net.HardwareAddr) {
	if p := d.static[m.String()]; p != "" {
		panic("the static entry on " + p + " holds the MAC there")
	}
}
func (d *mhBridge) AccessPort(_ *evpnVNI, port string) (int, bool) { return 1, d.up[port] }
func (d *mhBridge) AddStaticMAC(v *evpnVNI, port string, m net.HardwareAddr) error {
	if _, ok := d.remote[m.String()]; ok {
		panic("static entry beside a remote one")
	}
	delete(d.table[v.vni], m.String())
	d.static[m.String()] = port
	return nil
}
func (d *mhBridge) DelStaticMAC(_ *evpnVNI, port string, m net.HardwareAddr) error {
	if d.static[m.String()] == port {
		delete(d.static, m.String())
	}
	return nil
}

// setStatic configures mhHost on a port of a VTEP ("" removes it).
func (r *mhRig) setStatic(vtep, port string) {
	p := mobilityPlan{MAC: (*EVPNDuplication)(nil).plan(), IP: (*EVPNDuplication)(nil).plan()}
	if port != "" {
		p.Static = map[uint32][]EVPNStaticMAC{mhVNI: {{mhHost, port}}}
	}
	r.nodes[vtep].e.SetMobility(p)
	r.poll(2 * time.Second)
}

func (r *mhRig) adverts(step, vtep string, seq uint32, sticky bool) {
	r.t.Helper()
	e := r.nodes[vtep].e
	l := e.vnis[mhVNI].local[mhHost]
	if l == nil {
		r.t.Errorf("%s: %s advertises nothing", step, vtep)
		return
	}
	e.bgp.mu.Lock()
	defer e.bgp.mu.Unlock()
	if s, st := mobilityFromEC(e.bgp.dests[l.n].best.Attrs.ExtCommunities); s != seq || st != sticky {
		r.t.Errorf("%s: %s advertises sequence %d sticky %v, want %d %v", step, vtep, s, st, seq, sticky)
	}
}

func TestEVPNStaticMAC(t *testing.T) {
	r := newMHRig(t, []string{vA, vB, vC}, nil)
	// known before the host has spoken
	r.setStatic(vA, "s1")
	r.want("configured", map[string]string{vA: "s1 (static)", vB: vA, vC: vA})
	r.adverts("configured", vA, 0, true)
	// its address elsewhere, on another VTEP and on another port of this one
	for i := 0; i < 10; i++ {
		r.hear(vB, "s1", mhHost)
		r.hear(vA, "po1", mhHost)
		r.poll(2 * time.Second)
	}
	r.want("heard elsewhere", map[string]string{vA: "s1 (static)", vB: vA, vC: vA})
	r.adverts("heard elsewhere", vA, 0, true)
	if r.nodes[vB].e.vnis[mhVNI].claims[mhHost] != claimedHere {
		t.Error("nothing was logged where the address was heard")
	}
	if m := r.nodes[vB].e.vnis[mhVNI].moves[mhHost]; m != nil {
		t.Errorf("counted as a move: %+v", m)
	}
	// the port goes down: no longer advertised, and another VTEP may have the MAC
	r.link(vA, "s1", false)
	r.poll(2 * time.Second)
	r.want("port down", map[string]string{vA: "", vB: "", vC: ""})
	r.hear(vB, "s1", mhHost)
	r.poll(2 * time.Second)
	r.want("heard at another VTEP", map[string]string{vA: vB, vB: "s1", vC: vB})
	r.link(vA, "s1", true)
	r.poll(4 * time.Second)
	r.want("port up", map[string]string{vA: "s1 (static)", vB: vA, vC: vA})
	r.adverts("port up", vA, 1, true)
	// another port, then not static any more
	r.setStatic(vA, "po1")
	r.want("other port", map[string]string{vA: "po1 (static)", vB: vA, vC: vA})
	r.setStatic(vA, "")
	r.want("removed", map[string]string{vA: "", vB: "", vC: ""})
	r.hear(vA, "po1", mhHost)
	r.poll(2 * time.Second)
	r.want("learned", map[string]string{vA: "po1", vB: vA, vC: vA})
	r.adverts("learned", vA, 0, false)
	// a MAC that is learned already becomes static in place
	r.setStatic(vA, "po1")
	r.want("static again", map[string]string{vA: "po1 (static)", vB: vA, vC: vA})
	r.adverts("static again", vA, 0, true)
	r.nodes[vA].e.Withdraw(nil)
	if s := r.nodes[vA].dp.static; len(s) != 0 {
		t.Errorf("left behind: %v", s)
	}
}

// Configured at two VTEPs: the lower address has it, whatever came first.
func TestEVPNStaticMACTwice(t *testing.T) {
	for _, order := range [][]string{{vA, vB}, {vB, vA}} {
		r := newMHRig(t, []string{vA, vB, vC}, nil)
		r.setStatic(order[0], "s1")
		r.setStatic(order[1], "s1")
		r.poll(10 * time.Second)
		r.want("both", map[string]string{vA: "s1 (static)", vB: vA, vC: vA})
		if r.nodes[vB].e.vnis[mhVNI].claims[mhHost] != claimedTwice {
			t.Error("the conflict was not logged")
		}
		r.setStatic(vA, "")
		r.poll(2 * time.Second)
		r.want("one left", map[string]string{vA: vB, vB: "s1 (static)", vC: vB})
	}
}

// Another implementation that takes a static MAC over does not get it.
func TestEVPNStaticMACClaimedByOther(t *testing.T) {
	r := newMHRig(t, []string{vA, vB}, nil)
	r.setStatic(vA, "s1")
	e := r.nodes[vA].e
	v := e.vnis[mhVNI]
	n, _ := (&evpnRoute{Type: evpnMACIP, RD: rdIP(ip(vC), 1), MAC: hwaddr(mhHost), Labels: []uint32{mhVNI}}).nlri()
	e.mu.Lock()
	e.macRoute(v, n, mhHost, &evpnProg{vni: mhVNI, kind: evpnMACIP, mac: mhHost, vtep: ip(vC), seq: 7})
	e.mu.Unlock()
	r.poll(4 * time.Second)
	r.want("claimed", map[string]string{vA: "s1 (static)", vB: vA})
	if v.claims[mhHost] != claimedThere {
		t.Errorf("logged %q", v.claims[mhHost])
	}
}

// On a segment the other VTEPs repeat that the MAC is static, and stop when it is not.
func TestEVPNStaticMACOnSegment(t *testing.T) {
	r := newMHRig(t, []string{vA, vB, vC}, map[string]mhSegPlan{vA: prefSeg(100), vB: prefSeg(200)})
	r.setStatic(vA, "po1")
	both := vA + "+" + vB
	r.want("configured", map[string]string{vA: "po1 (static)", vB: "po1 (synced)", vC: both})
	r.adverts("configured", vA, 0, true)
	r.adverts("proxy", vB, 0, true)
	r.hear(vC, "s1", mhHost)
	r.poll(4 * time.Second)
	r.want("heard elsewhere", map[string]string{vA: "po1 (static)", vB: "po1 (synced)", vC: both})
	// the host's traffic comes over the other link
	r.hear(vB, "po1", mhHost)
	r.poll(4 * time.Second)
	r.want("traffic at the other VTEP", map[string]string{vA: "po1 (static)", vB: "po1 (synced)", vC: both})
	if l := r.nodes[vB].e.vnis[mhVNI].local[mhHost]; !l.active {
		t.Error("the traffic was not noticed")
	}
	r.setStatic(vA, "")
	r.adverts("removed", vB, 0, false)
	r.adverts("removed", vA, 0, false)
}

// The address of a static host is as sticky as its MAC.
func TestEVPNStaticMACHost(t *testing.T) {
	r := newIRBRig(t, nil)
	r.setStatic(vA, "s1")
	r.speak(vA, "s1", mhHost, "192.168.100.10")
	for _, n := range r.nodes[vB].e.IRBStatus().VNIs[0].Hosts {
		if n.IP == "192.168.100.10" && n.Sticky {
			return
		}
	}
	t.Errorf("%+v", r.nodes[vB].e.IRBStatus().VNIs[0].Hosts)
}

func TestEVPNDuplicationLimits(t *testing.T) {
	r := newMHRig(t, []string{vA, vB}, nil)
	limits := func(d *EVPNDuplication) {
		for _, n := range r.nodes {
			n.e.SetMobility(mobilityPlan{MAC: d.plan(), IP: (*EVPNDuplication)(nil).plan()})
		}
	}
	frozen := func() (out string) {
		for _, a := range []string{vA, vB} {
			if m := r.nodes[a].e.vnis[mhVNI].moves[mhHost]; m != nil && r.clock.Before(m.frozen) {
				out += a + " "
			}
		}
		return out
	}
	flap := func(n int) {
		for i := 0; i < n; i++ {
			r.hear([]string{vA, vB}[i%2], "s1", mhHost)
			r.poll(2 * time.Second)
		}
	}
	limits(&EVPNDuplication{Limit: 2, Time: 60, Freeze: 20})
	flap(5) // learned at A, then two moves each
	if f := frozen(); f != "" {
		t.Fatalf("frozen early on %s", f)
	}
	flap(6)
	if frozen() == "" {
		t.Fatal("not frozen after more than two moves")
	}
	r.poll(24 * time.Second)
	if f := frozen(); f != "" {
		t.Errorf("still frozen on %s after 20 seconds", f)
	}
	// moves that are far apart are no duplicate
	r.poll(120 * time.Second)
	for i := 0; i < 12; i++ {
		r.hear([]string{vA, vB}[i%2], "s1", mhHost)
		r.poll(40 * time.Second)
	}
	if f := frozen(); f != "" {
		t.Errorf("slow moves are a duplicate on %s", f)
	}
	r.poll(120 * time.Second)
	limits(&EVPNDuplication{Limit: 2, Time: 60, Freeze: -1})
	flap(14)
	f := frozen()
	r.poll(3600 * time.Second)
	if f == "" || frozen() != f {
		t.Fatalf("permanent: frozen on %q, an hour later on %q", f, frozen())
	}
	var held bool
	for _, n := range r.nodes {
		for _, d := range n.e.IRBStatus().VNIs[0].Duplicates {
			held = held || d.Held && d.Frozen == 0 && d.Limit == 2 && d.Window == 60
		}
		n.e.ClearDuplicates(0, "")
	}
	if !held || frozen() != "" {
		t.Errorf("held %v, after clear frozen on %q", held, frozen())
	}
}

const mobilityConfig = `hostname r
router-id 10.0.0.1
router bgp 65001
 neighbor 10.99.0.1 remote-as 65000
 address-family l2vpn evpn
  neighbor 10.99.0.1 activate
l2vpn evpn
 vtep source 10.0.0.1
 mac duplication limit 10 time 60 freeze permanent
 ip duplication limit 3 time 90
 vni 10100
  member interface eth1
  member interface eth2
  mac-address static 0200.0000.00aa interface eth1
  mac-address static 0200.0000.00bb interface eth2
end
`

func TestEVPNMobilityConfig(t *testing.T) {
	c, err := parseIOS(mobilityConfig)
	if err != nil {
		t.Fatal(err)
	}
	text := renderIOS(c)
	wantLines(t, text, " mac duplication limit 10 time 60 freeze permanent", " ip duplication limit 3 time 90",
		"  mac-address static 0200.0000.00aa interface eth1", "  mac-address static 0200.0000.00bb interface eth2")
	d, err := parseIOS(text)
	if err != nil || mhJSON(c) != mhJSON(d) {
		t.Errorf("round trip: %v\n%s\n%s", err, mhJSON(c), mhJSON(d))
	}
	p := planMobility(c)
	if p.MAC != (dupLimit{10, time.Minute, -1}) || p.IP != (dupLimit{3, 90 * time.Second, 90 * time.Second}) || len(p.Static[10100]) != 2 {
		t.Errorf("plan %+v", p)
	}
	// limits and static MACs change in place
	e := c.EVPN
	base := mhJSON(evpnBaseOf(c).VNIs)
	e.VNIs[0].StaticMACs = nil
	if mhJSON(evpnBaseOf(c).VNIs) != base {
		t.Error("a static MAC restarts EVPN")
	}
	if p := planMobility(&Config{EVPN: &EVPNConfig{}}); p.MAC != (dupLimit{5, 3 * time.Minute, 3 * time.Minute}) {
		t.Errorf("defaults %+v", p)
	}
	for old, x := range map[string][2]string{
		"limit 10 time 60 freeze permanent": {"limit 1 time 60", "limit"},
		"static 0200.0000.00aa":             {"static 0100.0000.00aa", "multicast"},
	} {
		if _, err := parseIOS(strings.Replace(mobilityConfig, old, x[0], 1)); err == nil {
			t.Errorf("%q accepted", x[0])
		}
	}
	c, _ = parseIOS(mobilityConfig)
	c.EVPN.VNIs[0].StaticMACs[1].MAC = "02:00:00:00:00:AA"
	if err := c.validateMobility(); err == nil || !strings.Contains(err.Error(), "twice") {
		t.Errorf("one MAC twice: %v", err)
	}
}

// The limits belong into the block of all of EVPN, also when there are only instances: under
// the block before it the saved configuration would not load.
func TestEVPNDuplicationBesideInstances(t *testing.T) {
	for _, line := range []string{"mac duplication limit 9 time 60", "ip duplication limit 9 time 60 freeze permanent"} {
		c, err := parseIOS("router-id 192.0.2.1\nrouter bgp 65001\nl2vpn evpn\n " + line + "\nl2vpn evpn instance 7 vlan-based\n rd 65001:100\n")
		if err != nil {
			t.Fatal(err)
		}
		out := renderIOS(c)
		if !strings.Contains(out, "l2vpn evpn\n "+line+"\n") {
			t.Errorf("%s is not in its block:\n%s", line, out)
		}
		if _, err := parseIOS(out); err != nil {
			t.Errorf("%s: the saved configuration does not load: %v", line, err)
		}
	}
}
