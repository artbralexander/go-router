package main

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"
)

const teConfigText = `
router-id 192.0.2.1
mpls traffic-eng tunnels
mpls traffic-eng reoptimize timers frequency 0
ip rsvp signalling hello
ip rsvp signalling refresh reduction
ip rsvp signalling refresh interval 5000
ip rsvp signalling refresh misses 3
ip explicit-path name north
 index 1 next-address 10.0.1.2
 index 5 next-address loose 192.0.2.4
 index 9 exclude-address 10.0.9.1
!
interface lo
 ip address 192.0.2.1 255.255.255.255
!
interface eth1
 ip address 10.0.1.1 255.255.255.0
 mpls traffic-eng tunnels
 mpls traffic-eng administrative-weight 0
 mpls traffic-eng attribute-flags 0x5
 mpls traffic-eng backup-path Tunnel9
 ip rsvp bandwidth 100000 5000
!
interface eth2
 ip address 10.0.2.1 255.255.255.0
 mpls traffic-eng tunnels
 ip rsvp bandwidth
!
interface Tunnel1
 ip unnumbered lo
 tunnel destination 192.0.2.4
 tunnel mode mpls traffic-eng
 tunnel mpls traffic-eng autoroute announce
 tunnel mpls traffic-eng autoroute metric relative -2
 tunnel mpls traffic-eng priority 3 2
 tunnel mpls traffic-eng bandwidth 2000
 tunnel mpls traffic-eng affinity 0x1 mask 0xFF
 tunnel mpls traffic-eng path-option 5 explicit name north lockdown
 tunnel mpls traffic-eng path-option 10 dynamic
 tunnel mpls traffic-eng path-selection metric igp
 tunnel mpls traffic-eng record-route
 tunnel mpls traffic-eng fast-reroute
!
router ospf 1
 mpls traffic-eng area 0.0.0.0
 mpls traffic-eng router-id lo
!
router isis
 net 49.0001.0000.0000.0001.00
 mpls traffic-eng level-1
 mpls traffic-eng level-2
!
`

func TestTEIOSRoundTrip(t *testing.T) {
	c, err := parseIOS(teConfigText)
	if err != nil {
		t.Fatal(err)
	}
	text := renderIOS(c)
	for _, l := range strings.Split(teConfigText, "\n") {
		if l = strings.TrimSpace(l); l != "" && l != "!" && !strings.Contains(strings.ToLower(text), strings.ToLower(l)) {
			t.Errorf("%q is not in the saved configuration", l)
		}
	}
	again, err := parseIOS(text)
	if err != nil {
		t.Fatalf("%v\n%s", err, text)
	}
	// the interfaces were typed in another order than they are saved in
	if t2 := renderIOS(again); t2 != text {
		t.Errorf("the configuration changes when it is saved and loaded:\n%s\nthen\n%s", text, t2)
	}
	if x := *c.TE; !jsonEqual(x.Paths, again.TE.Paths) || len(x.Interfaces) != len(again.TE.Interfaces) {
		t.Errorf("traffic engineering: %+v, want %+v", again.TE, x)
	}
}

// TestTEIncompleteTunnel: what is missing is a reason, not an error.
func TestTEIncompleteTunnel(t *testing.T) {
	for _, x := range []struct{ cut, want string }{
		{"mpls traffic-eng tunnels\nmpls traffic-eng re", "mpls traffic-eng tunnels is not configured"},
		{" tunnel destination 192.0.2.4\n", "no tunnel destination"},
		{" tunnel mpls traffic-eng path-option 5 explicit name north lockdown\n tunnel mpls traffic-eng path-option 10 dynamic\n", "no path option"},
		{"", ""},
	} {
		repl := ""
		if strings.HasPrefix(x.cut, "mpls") {
			repl = "mpls traffic-eng re"
		}
		text := teConfigText
		if x.cut != "" {
			text = strings.Replace(teConfigText, x.cut, repl, 1)
		}
		c, err := parseIOS(text)
		if err != nil {
			t.Errorf("without %q: %v", x.cut, err)
			continue
		}
		for i := range c.Interfaces {
			if ic := &c.Interfaces[i]; ic.GRE != nil {
				if got := c.teTunnelProblem(ic); got != x.want {
					t.Errorf("without %q: %q, want %q", x.cut, got, x.want)
				}
			}
		}
	}
}

// labTE is a TE manager for a router of the IGP labs, whose links all have 10 Mb/s.
func labTE(ifs ...string) *TE {
	x := newTE(newLabelSpace(), &srLFIB{m: map[uint32][]lfibPath{}})
	x.log = discardLogger()
	x.link = func(name string) teLinkState {
		return teLinkState{Index: 1, Prefix: netip.MustParsePrefix("10.0.0.1/24"), Up: true, Mbps: 10}
	}
	c := &teConf{}
	for i, name := range ifs {
		c.Ifaces = append(c.Ifaces, TEIface{Name: name, Tunnels: true, RSVP: true, Kbps: 8000, Flags: uint32(1) << i})
	}
	x.configure(time.Now(), c)
	x.step(time.Now())()
	return x
}

// teViewIs waits until the view has the links, as "from>to local flags metric".
func teViewIs(t *testing.T, x *TE, proto, area string, want ...string) {
	t.Helper()
	got := map[string]bool{}
	eventually(t, 20*time.Second, "the topology of "+area, func() bool {
		x.mu.Lock()
		defer x.mu.Unlock()
		clear(got)
		for _, v := range x.views[proto] {
			if v.Area != area {
				continue
			}
			for _, n := range v.Nodes {
				for _, l := range n.Links {
					got[fmt.Sprintf("%s>%s %s %x %d", n.ID, l.To, l.Local, l.Flags, l.Free[7]*8/1000)] = true
				}
			}
		}
		for _, w := range want {
			if !got[w] {
				return false
			}
		}
		return len(got) == len(want)
	})
	if t.Failed() {
		t.Logf("has %v", got)
	}
}

// TestTEOSPFNetwork: point-to-point link and LAN, with segment routing on at the same
// time, whose LSAs must stay as they are.
func TestTEOSPFNetwork(t *testing.T) {
	t.Parallel()
	l := newOSPFLab(t)
	tes := map[string]*TE{}
	add := func(name, rid string, ifs ...labIf) (*srTestNode, *OSPF) {
		var names []string
		for i := range ifs {
			names = append(names, name+"-"+string(rune('a'+i)))
		}
		x, o := l.srRouter(name, rid, OSPFConfig{TE: &TEIGPConfig{Areas: []string{"0.0.0.0"}}}, srLoopMap(map[string]uint32{rid + "/32": uint32(name[0] - 'a' + 1)}), ifs...)
		m := labTE(names[1:]...)
		o.mu.Lock()
		o.te = m
		o.teAttach()
		o.mu.Unlock()
		tes[name] = m
		return x, o
	}
	lo := func(a string) labIf { return labIf{addr: a, loop: true} }
	a, _ := add("a", "192.0.2.1", lo("192.0.2.1/32"), labIf{seg: "ab", addr: "10.0.1.1/24"})
	b, _ := add("b", "192.0.2.2", lo("192.0.2.2/32"), labIf{seg: "ab", addr: "10.0.1.2/24"}, labIf{seg: "lan", addr: "10.0.2.2/24", bcast: true})
	c, oc := add("c", "192.0.2.3", lo("192.0.2.3/32"), labIf{seg: "lan", addr: "10.0.2.3/24", bcast: true})
	srTestNet{a, b, c}.mustForward(t, "192.0.2.1/32", "192.0.2.2/32", "192.0.2.3/32")
	var dr string
	eventually(t, 20*time.Second, "a designated router", func() bool {
		oc.mu.Lock()
		defer oc.mu.Unlock()
		for _, i := range oc.ifaces {
			if !i.p2p && i.dr.IsValid() && i.state != "Waiting" {
				dr = i.dr.String()
			}
		}
		return dr != ""
	})
	ab := []string{"192.0.2.1>192.0.2.2 10.0.1.1 1 8000", "192.0.2.2>192.0.2.1 10.0.1.2 1 8000"}
	all := append(ab, "192.0.2.2>"+dr+" 10.0.2.2 2 8000", "192.0.2.3>"+dr+" 10.0.2.3 1 8000")
	for _, x := range tes {
		teViewIs(t, x, "ospf", "0.0.0.0", all...)
	}
	// a path over the LAN
	tes["a"].mu.Lock()
	_, p, _, err := tes["a"].cspf(teRequest{To: ip("192.0.2.3"), Bytes: 1000000})
	tes["a"].mu.Unlock()
	if err != nil || len(p) != 2 || p[1].In != ip("10.0.2.3") {
		t.Errorf("path to c: %+v %v", p, err)
	}
	// taken out of the configuration at c
	oc.mu.Lock()
	cfg := *oc.cfg
	oc.mu.Unlock()
	cfg.TE = nil
	oc.reconfigure(&cfg)
	teViewIs(t, tes["a"], "ospf", "0.0.0.0", all[:3]...)
	srTestNet{a, b, c}.mustForward(t, "192.0.2.3/32")
}

func TestTEISISNetwork(t *testing.T) {
	t.Parallel()
	n := newISISNet(t)
	lan := func(name string) ISISIfaceConf { c := fastIf(name); c.Network = "broadcast"; return c }
	tes := map[string]*TE{}
	add := func(cfg ISISConfig, sid uint32, ifs ...isisIf) *srTestNode {
		cfg.TE = &TEIGPConfig{Levels: []int{2}}
		x := n.srRouter(cfg, srLoopMap(map[string]uint32{ifs[0].addr: sid}), ifs...)
		var names []string
		for _, i := range ifs[1:] {
			names = append(names, i.name)
		}
		s := n.rtrs[len(n.rtrs)-1].s
		s.te = labTE(names...)
		tc := *s.te.conf
		tc.RID = map[string]netip.Addr{"isis": netip.MustParsePrefix(ifs[0].addr).Addr()} // the test's routers share a router ID
		s.te.configure(time.Now(), &tc)
		s.teAttach()
		tes[cfg.Hostname] = s.te
		return x
	}
	net := srTestNet{
		add(isisCfg("a", "0001", "", loopIf("lo"), fastIf("e1")), 1, isisIf{"lo", "", "192.0.2.1/32"}, isisIf{"e1", "ab", "10.0.1.1/24"}),
		add(isisCfg("b", "0002", "", loopIf("lo"), fastIf("e1"), lan("e2")), 2, isisIf{"lo", "", "192.0.2.2/32"}, isisIf{"e1", "ab", "10.0.1.2/24"}, isisIf{"e2", "lan", "10.0.2.2/24"}),
		add(isisCfg("c", "0003", "", loopIf("lo"), lan("e1")), 3, isisIf{"lo", "", "192.0.2.3/32"}, isisIf{"e1", "lan", "10.0.2.3/24"}),
	}
	n.start()
	net.mustForward(t, "192.0.2.1/32", "192.0.2.2/32", "192.0.2.3/32")
	eventually(t, 20*time.Second, "a path over the LAN", func() bool {
		x := tes["a"]
		x.mu.Lock()
		defer x.mu.Unlock()
		_, p, _, err := x.cspf(teRequest{To: ip("192.0.2.3"), Bytes: 1000000})
		return err == nil && len(p) == 2 && p[0].In == ip("10.0.1.2") && p[1].In == ip("10.0.2.3") && p[1].Out == ip("10.0.2.2")
	})
	// another bandwidth is told to everybody
	x := tes["b"]
	x.mu.Lock()
	c := *x.conf
	x.mu.Unlock()
	c.Ifaces = []TEIface{c.Ifaces[0], c.Ifaces[1]}
	c.Ifaces[1].Kbps = 500
	x.configure(time.Now(), &c)
	x.step(time.Now())()
	eventually(t, 20*time.Second, "b's bandwidth at a", func() bool {
		y := tes["a"]
		y.mu.Lock()
		defer y.mu.Unlock()
		_, _, _, err := y.cspf(teRequest{To: ip("192.0.2.3"), Bytes: 1000000})
		return err != nil && strings.Contains(err.Error(), "bandwidth")
	})
}

// A link's attributes for tunnels and those for flexible algorithms are different settings
// (RFC 9479, RFC 9492): each is announced once, in its own place, and read by its own user.
func TestTENextToFlexAlgoISIS(t *testing.T) {
	t.Parallel()
	n := newISISNet(t)
	var rs []*ISIS
	for i, name := range []string{"a", "b"} {
		lo := fmt.Sprintf("192.0.2.%d/32", i+1)
		e := fastIf("e1")
		e.Affinity, e.TEMetric = []string{"RED"}, 55
		cfg := isisCfg(name, fmt.Sprintf("%04d", i+1), "", loopIf("lo"), e)
		cfg.TE = &TEIGPConfig{Levels: []int{2}}
		cfg.FlexAlgoIGP = FlexAlgoIGP{Affinities: []AffinityBit{{"RED", 3}}, FlexAlgos: []FlexAlgoConfig{{Algorithm: 128, Advertise: true, Metric: "te"}}}
		one := srLoopMap(map[string]uint32{lo: uint32(i + 1)})
		x := n.srRouter(cfg, one, isisIf{"lo", "", lo}, isisIf{"e1", "ab", fmt.Sprintf("10.0.1.%d/24", i+1)})
		ps := flexParamsOf(one, map[string]uint32{"128 " + lo: uint32(801 + i)}, nil)
		ps.SRLG = map[string][]uint32{"e1": {100}} // names the link by its addresses, as traffic engineering does
		x.sr.configure(ps, nil, nil)
		s := n.rtrs[i].s
		s.te = labTE("e1")
		tc := *s.te.conf
		w := uint32(77)
		tc.Ifaces[0].Weight = &w
		tc.RID = map[string]netip.Addr{"isis": netip.MustParsePrefix(lo).Addr()}
		s.te.configure(time.Now(), &tc)
		s.te.step(time.Now())()
		s.teAttach()
		rs = append(rs, s)
	}
	n.start()
	b := rs[1]
	var counts map[uint8]int
	eventually(t, 20*time.Second, "a's link with both kinds of attributes at b", func() bool {
		b.mu.Lock()
		defer b.mu.Unlock()
		counts = map[uint8]int{}
		legacy, flex := teAttrs{}, flexAttr{}
		for id, l := range b.lv[2].lsdb {
			if sysOfLSP(id) != rs[0].sys {
				continue
			}
			f := &isisFlexNode{prefixes: map[netip.Prefix]*isisFlexPrefix{}, defs: map[uint8]*flexDef{}}
			for _, v := range l.tlvs() {
				f.read(v, 0, id[7] == 0)
				if v.t == tlvExtISReach && len(v.v) >= 11 {
					subs := v.v[11 : 11+int(v.v[10])]
					legacy = decodeISISTE(subs)
					for _, x := range parseTLVs(subs) {
						counts[x.t]++
					}
				}
			}
			for i := range f.links {
				flex = f.attr(&f.links[i])
			}
		}
		return legacy.Flags == 1 && legacy.Metric == 77 && legacy.Local == ip("10.0.1.1") && legacy.Remote == ip("10.0.1.2") &&
			flex.TE == 55 && flex.Group.has(3) && !flex.Group.has(0) && slices.Equal(flex.SRLG, []uint32{100})
	})
	for _, k := range []uint8{3, 6, 8, 9, 10, 11, 18, isisSubASLA} {
		if counts[k] != 1 {
			t.Errorf("sub-TLV %d is there %d times: %v", k, counts[k], counts)
		}
	}
	teViewIs(t, b.te, "isis", "level-2", rs[0].sys.String()+">"+rs[1].sys.String()+" 10.0.1.1 1 8000", rs[1].sys.String()+">"+rs[0].sys.String()+" 10.0.1.2 1 8000")
}

func TestTENextToFlexAlgoOSPF(t *testing.T) {
	t.Parallel()
	l := newOSPFLab(t)
	bits := FlexAlgoIGP{Affinities: []AffinityBit{{"RED", 3}}, FlexAlgos: []FlexAlgoConfig{{Algorithm: 128, Advertise: true, Metric: "te"}}}
	flex := FlexAlgoIface{Affinity: []string{"RED"}, TEMetric: 55}
	var os []*OSPF
	for i, name := range []string{"a", "b"} {
		_, o := l.flexOSPF(name, i+1, "", OSPFConfig{TE: &TEIGPConfig{Areas: []string{"0.0.0.0"}}}, bits, nil, labIf{seg: "ab", addr: fmt.Sprintf("10.0.1.%d/24", i+1), flex: flex})
		m := labTE(name + "-b")
		o.mu.Lock()
		o.te = m
		o.teAttach()
		o.mu.Unlock()
		os = append(os, o)
	}
	b := os[1]
	teViewIs(t, b.te, "ospf", "0.0.0.0", "192.0.2.1>192.0.2.2 10.0.1.1 1 8000", "192.0.2.2>192.0.2.1 10.0.1.2 1 8000")
	eventually(t, 20*time.Second, "a's attributes for flexible algorithms at b", func() bool {
		b.mu.Lock()
		defer b.mu.Unlock()
		te, found := 0, 0
		for k, x := range b.lsdb {
			if k.Adv != addrToU32(ip("192.0.2.1")) {
				continue
			}
			if isTEOpaque(k) && k.ID&0xffffff != 0 {
				te++
			}
			if k.Type == lsaOpaqueArea && k.ID>>24 == ospfOpaqueLink {
				e, err := decodeOSPFExtLink(x.body())
				if subs, _ := flexChoose(e.ASLA); err == nil && len(e.ASLA) == 1 {
					if at := ospfAttrTypes.decode(subs); at.TE == 55 && at.Group.has(3) && !at.Group.has(0) {
						found++
					}
				}
			}
		}
		return te == 1 && found == 1
	})
}
