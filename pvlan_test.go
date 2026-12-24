package main

import (
	"errors"
	"fmt"
	"math/rand"
	"slices"
	"strings"
	"testing"
)

const pvlanTestConfig = swHead + `vlan 100
 private-vlan primary
 private-vlan association 101-103
!
vlan 101
 private-vlan isolated
!
vlan 102
 private-vlan community
!
vlan 103
 private-vlan community
!
interface eth1
 switchport mode private-vlan host
 switchport private-vlan host-association 100 101
!
interface eth2
 switchport mode private-vlan host
 switchport private-vlan host-association 100 101
!
interface eth3
 switchport mode private-vlan host
 switchport private-vlan host-association 100 102
!
interface eth4
 switchport mode private-vlan host
 switchport private-vlan host-association 100 102
!
interface eth5
 switchport mode private-vlan host
 switchport private-vlan host-association 100 103
!
interface eth6
 switchport mode private-vlan promiscuous
 switchport private-vlan mapping 100 101-103
!
interface eth7
 switchport mode private-vlan promiscuous
 switchport private-vlan mapping 100 102
!
interface eth8
 switchport mode trunk
!
interface vlan100
 ip address 192.0.2.1/24
 private-vlan mapping 101-102
!
`

func TestPrivateVLANIOS(t *testing.T) {
	text := iosAgain(t, mustIOS(t, pvlanTestConfig))
	for _, l := range []string{" private-vlan association 101-103\n", " switchport mode private-vlan host\n switchport private-vlan host-association 100 101\n",
		" switchport mode private-vlan promiscuous\n switchport private-vlan mapping 100 102\n", " private-vlan mapping 101-102\n"} {
		if !strings.Contains(text, l) {
			t.Errorf("%q is missing in\n%s", l, text)
		}
	}
	for _, x := range [][2]string{
		{"vlan 1\n private-vlan primary\n", "cannot be a private VLAN"},
		{"vlan 5\n private-vlan primary\n private-vlan association 5\n", "with itself"},
		{"vlan 5\n private-vlan association 6\n", "belongs to a primary"},
		{"vlan 5\n private-vlan primary\n private-vlan association 6,7\nvlan 6\n private-vlan isolated\nvlan 7\n private-vlan isolated\n", "one isolated"},
		{"vlan 5\n private-vlan primary\n private-vlan association 7\nvlan 6\n private-vlan primary\n private-vlan association 7\n", "already associated"},
		{"vlan 5\n private-vlan community\ninterface eth1\n switchport access vlan 5\n", "is a private VLAN"},
		{"interface eth1\n private-vlan mapping 5\n", "belongs on a VLAN interface"},
	} {
		if _, err := parseIOS(swHead + x[0]); err == nil || !strings.Contains(err.Error(), x[1]) {
			t.Errorf("%q: %v", x[0], err)
		}
	}
}

// pvSwitch is a VLAN-aware bridge with this unit's classifiers on its ports.
type pvSwitch struct {
	t     *testing.T
	f     *fakePorts
	e     *pvEngine
	vlans map[string]int // "bridge vlan": the pvid of a port
	cfg   *Config
	fail  bool
}

func newPVSwitch(t *testing.T, text string, ports ...string) *pvSwitch {
	s := &pvSwitch{t: t, f: newFakePorts(t, append(ports, "vlan100")...), vlans: map[string]int{}}
	s.e = newPVEngine(s.f.open, s.bridge, &pvFence{})
	s.configure(text)
	return s
}

func (s *pvSwitch) bridge(a ...string) ([]byte, error) {
	if s.fail {
		return nil, errors.New("no")
	}
	switch strings.Join(a[:3], " ") {
	case "bridge vlan add":
		s.vlans[a[4]] = atoi(a[6])
	case "bridge vlan del":
		if s.vlans[a[4]] == atoi(a[6]) {
			delete(s.vlans, a[4])
		}
	}
	return nil, nil
}

// configure applies the layer 2 unit first, as the router does.
func (s *pvSwitch) configure(text string) {
	s.t.Helper()
	s.cfg = mustIOS(s.t, text)
	st := l2State{Links: map[string]l2Link{}, PortVLANs: map[string]map[int]vlanFlags{}, Fenced: s.e.fence.get()}
	for p, v := range s.vlans {
		st.PortVLANs[p] = map[int]vlanFlags{v: {PVID: true, Untagged: true}}
	}
	cmds, err := planL2(s.cfg, st)
	if err != nil {
		s.t.Fatal(err)
	}
	for _, c := range cmds {
		if len(c.Args) >= 7 && c.Args[1] == "vlan" && s.f.ifs[c.Args[4]] != 0 && s.cfg.L2.port(c.Args[4]) != nil && s.cfg.L2.port(c.Args[4]).Mode != "trunk" {
			_, _ = s.bridge(c.Args...)
		}
	}
	if err := s.e.configure(s.cfg); err != nil {
		s.t.Fatal(err)
	}
}

// send floods a frame from a port ("" for the router itself, in VLAN 100) and returns the
// ports it leaves, with the tag it has there on trunks.
func (s *pvSwitch) send(from string, fr tcFrame) []string {
	s.t.Helper()
	vlan := 100
	if from != "" {
		var ok bool
		if fr, ok, _ = s.f.run(from, false, fr); !ok {
			return nil
		}
		p := s.cfg.L2.port(from)
		if vlan = fr.vlan; vlan < 0 {
			if vlan = s.vlans[from]; p.Mode == "trunk" {
				vlan = p.native()
			}
		} else if vlan &= 0xfff; p.Mode != "trunk" && vlan != s.vlans[from] {
			return nil
		}
	}
	if vlan == 0 {
		return nil
	}
	out := []string{}
	for port := range s.f.ifs {
		if port == from {
			continue
		}
		g := fr
		g.iif, g.vlan = from, -1
		if port == "vlan100" {
			if from == "" || vlan != 100 {
				continue
			}
			g.iif = port
			if _, ok, _ := s.f.run(port, false, g); ok {
				out = append(out, port)
			}
			continue
		}
		p := s.cfg.L2.port(port)
		switch {
		case p == nil:
			continue
		case p.Mode == "trunk":
			if vlan != p.native() {
				g.vlan = vlan
			}
		case s.vlans[port] != vlan:
			continue
		}
		g, ok, _ := s.f.run(port, true, g)
		if !ok {
			continue
		}
		if g.tcIndex != 0 {
			s.t.Errorf("%s: the mark left the switch", port)
		}
		if p.Mode == "trunk" {
			port += fmt.Sprintf("/%d", g.vlan&0xfff)
			if g.vlan < 0 {
				port = p.Name
			}
		}
		out = append(out, port)
	}
	slices.Sort(out)
	return out
}

func TestPrivateVLANWhoReachesWhom(t *testing.T) {
	s := newPVSwitch(t, pvlanTestConfig, "eth1", "eth2", "eth3", "eth4", "eth5", "eth6", "eth7", "eth8")
	fr := testFrame("ff:ff:ff:ff:ff:ff", "02:00:00:00:00:02", 0x0806)
	for _, x := range []struct {
		from string
		vlan int
		want string
	}{
		{"eth1", -1, "eth6 eth8/101 vlan100"},           // isolated
		{"eth3", -1, "eth4 eth6 eth7 eth8/102 vlan100"}, // community
		{"eth5", -1, "eth6 eth8/103"},                   // community that the SVI is not mapped to
		{"eth6", -1, "eth1 eth2 eth3 eth4 eth5 eth7 eth8/100 vlan100"},
		{"eth7", -1, "eth3 eth4 eth6 eth8/100 vlan100"},
		{"eth8", 101, "eth6 vlan100"}, // from the other switch
		{"eth8", 102, "eth3 eth4 eth6 eth7 vlan100"},
		{"eth8", 100, "eth1 eth2 eth3 eth4 eth5 eth6 eth7 vlan100"},
		{"eth8", 0x5000 | 102, "eth3 eth4 eth6 eth7 vlan100"},
		{"eth8", 20, ""},
		{"", -1, "eth1 eth2 eth3 eth4 eth5 eth6 eth7 eth8/100"}, // the router
	} {
		// a mark left over from elsewhere must not matter
		for _, idx := range []uint32{0, pvFlag | 102} {
			if got := strings.Join(s.send(x.from, tcFrame{b: fr, vlan: x.vlan, tcIndex: idx}), " "); got != x.want {
				t.Errorf("from %q vlan %d: reached %q, want %q", x.from, x.vlan, got, x.want)
			}
		}
	}
	// the priority survives the change of the tag
	g, _, _ := s.f.run("eth8", false, tcFrame{b: fr, vlan: 0xa000 | 102})
	if g.vlan != 0xa000|100 {
		t.Errorf("tag on the way in: %#x", g.vlan)
	}
	if g, _, _ = s.f.run("eth8", true, tcFrame{b: fr, vlan: g.vlan, tcIndex: g.tcIndex, iif: "eth8"}); g.vlan != 0xa000|102 {
		t.Errorf("tag on the way out: %#x", g.vlan)
	}
	st := s.e.status()
	if len(st.VLANs) != 3 || strings.Join(st.VLANs[1].Ports, " ") != "eth3 eth4 eth6 eth7" || len(st.SVIs) != 1 || st.SVIs[0].Mapping != "101-102" || st.SVIs[0].Dropped == 0 {
		t.Errorf("%+v", st)
	}
	if !st.Ports[0].Active || st.Ports[0].Dropped == 0 {
		t.Errorf("%+v", st.Ports[0])
	}
}

// TestPrivateVLANFailsClosed: a port without its classifiers has no VLAN.
func TestPrivateVLANFailsClosed(t *testing.T) {
	c := mustIOS(t, pvlanTestConfig)
	cmds, err := planL2(c, l2State{Links: map[string]l2Link{}})
	if err != nil {
		t.Fatal(err)
	}
	for _, x := range cmds {
		if s := x.String(); strings.HasPrefix(s, "bridge vlan add dev eth") && !strings.Contains(s, "dev eth8") {
			t.Errorf("before the classifiers: %s", s)
		}
	}
	s := newPVSwitch(t, pvlanTestConfig, "eth1", "eth6", "eth8")
	if s.vlans["eth1"] != 100 || s.vlans["eth6"] != 100 {
		t.Fatalf("%v", s.vlans)
	}
	// the port comes back as a new device, without classifiers
	s.f.ifs["eth1"] = 99
	delete(s.vlans, "eth1")
	for k := range s.f.on {
		if k.port == "eth1" {
			delete(s.f.on, k)
		}
	}
	s.e.tick()
	if s.vlans["eth1"] != 100 || !slices.Contains(s.f.attached(), "eth1 bgpr_pvlan_out") {
		t.Errorf("after the device was replaced: %v %v", s.vlans, s.f.attached())
	}
	// an association that is gone takes the port out
	s.configure(strings.Replace(pvlanTestConfig, "association 101-103", "association 102-103", 1))
	if s.vlans["eth1"] != 0 || s.vlans["eth6"] != 100 {
		t.Errorf("%v", s.vlans)
	}
	if st := s.e.status(); st.Ports[0].Active || !strings.Contains(st.Ports[0].Reason, "is not an isolated or community VLAN") {
		t.Errorf("%+v", st.Ports[0])
	}
	// a port that becomes an ordinary one belongs to the layer 2 unit
	s.configure(swHead + "vlan 100\n private-vlan primary\ninterface eth1\n switchport access vlan 7\n")
	if s.vlans["eth1"] != 7 {
		t.Errorf("%v", s.vlans)
	}
	s.configure(pvlanTestConfig)
	s.e.start()
	s.e.shutdown(false)
	if len(s.vlans) != 0 || len(s.f.on) != 0 {
		t.Errorf("left: %v %v", s.vlans, s.f.attached())
	}
	// a kernel without eBPF
	e := newPVEngine(func() (tcBackend, error) { return nil, errors.New("no eBPF") }, s.bridge, &pvFence{})
	if err := e.configure(c); err == nil || len(s.vlans) != 0 || e.status().Ports[0].Active {
		t.Errorf("%v %v", err, s.vlans)
	}
}

// TestPrivateVLANRandom compares two switches, joined by a trunk, with the rules in words.
func TestPrivateVLANRandom(t *testing.T) {
	rng := rand.New(rand.NewSource(3))
	fr := testFrame("ff:ff:ff:ff:ff:ff", "02:00:00:00:00:02", 0x0806)
	type port struct {
		sec int // 0: promiscuous
		mp  map[int]bool
	}
	for round := range 40 {
		var sw [2]*pvSwitch
		var ports [2]map[string]port
		native := []string{"", " switchport trunk native vlan 100\n", " switchport trunk native vlan 102\n"}[rng.Intn(3)]
		for i := range sw {
			ports[i] = map[string]port{}
			b := strings.Builder{}
			b.WriteString(pvlanTestConfig[:strings.Index(pvlanTestConfig, "interface eth1")])
			b.WriteString("interface eth9\n switchport mode trunk\n" + native)
			for n := 1; n <= 5; n++ {
				name := fmt.Sprintf("eth%d", n)
				if rng.Intn(4) > 0 {
					p := port{sec: 101 + rng.Intn(3)}
					ports[i][name] = p
					fmt.Fprintf(&b, "interface %s\n switchport mode private-vlan host\n switchport private-vlan host-association 100 %d\n", name, p.sec)
					continue
				}
				p := port{mp: map[int]bool{101 + rng.Intn(3): true, 101 + rng.Intn(3): true}}
				ports[i][name] = p
				l := []int{}
				for v := range p.mp {
					l = append(l, v)
				}
				slices.Sort(l)
				fmt.Fprintf(&b, "interface %s\n switchport mode private-vlan promiscuous\n switchport private-vlan mapping 100 %s\n", name, formatVLANList(l))
			}
			sw[i] = newPVSwitch(t, b.String(), "eth1", "eth2", "eth3", "eth4", "eth5", "eth9")
		}
		may := func(a, b port, sameSwitch bool) bool {
			switch {
			case a.sec == 0 && b.sec == 0:
				return true
			case a.sec == 0: // the other switch does not know the port's mapping, only its VLAN
				return !sameSwitch || a.mp[b.sec]
			case b.sec == 0:
				return b.mp[a.sec]
			}
			return a.sec == b.sec && a.sec != 101
		}
		for i := range sw {
			for name, a := range ports[i] {
				got := map[string]bool{}
				for _, o := range sw[i].send(name, tcFrame{b: fr, vlan: -1}) {
					if base, tag, ok := strings.Cut(o, "/"); base == "eth9" {
						v := -1
						if ok {
							v = atoi(tag)
						}
						for _, x := range sw[1-i].send("eth9", tcFrame{b: fr, vlan: v}) {
							got[fmt.Sprint(1-i, x)] = true
						}
						continue
					}
					got[fmt.Sprint(i, o)] = true
				}
				for j := range sw {
					for n, b := range ports[j] {
						if i == j && n == name {
							continue
						}
						if want := may(a, b, i == j); got[fmt.Sprint(j, n)] != want {
							t.Fatalf("round %d (%q): switch %d %s %+v -> switch %d %s %+v: %v, want %v", round, native, i, name, a, j, n, b, !want, want)
						}
					}
				}
			}
		}
	}
}
