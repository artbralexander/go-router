package main

import (
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"
)

func pimSeedBSM() *bsmMsg {
	return &bsmMsg{Tag: 7, HashLen: 30, Priority: 100, BSR: ip("10.0.0.9"), Groups: []bsmGroup{
		{Prefix: netip.MustParsePrefix("224.0.0.0/4"), RPCount: 2, RPs: []bsmRP{{ip("10.0.0.1"), 150, 0}, {ip("10.0.0.2"), 150, 10}}},
		{Prefix: netip.MustParsePrefix("239.1.0.0/16"), RPCount: 1, RPs: []bsmRP{{ip("10.0.0.3"), 0, 1}}}}}
}

func TestPIMBSMCodec(t *testing.T) {
	m := pimSeedBSM()
	b := m.encode(true)
	if b[0] != 0x24 || b[1] != pimNoForward {
		t.Errorf("header % x", b[:4])
	}
	got, err := parseBSM(b[4:])
	if err != nil {
		t.Fatal(err)
	}
	if got.Tag != 7 || got.HashLen != 30 || got.Priority != 100 || got.BSR != m.BSR || len(got.Groups) != 2 ||
		got.Groups[0].Prefix != m.Groups[0].Prefix || !slices.Equal(got.Groups[0].RPs, m.Groups[0].RPs) || got.Groups[1].RPs[0].Holdtime != 0 {
		t.Errorf("%+v", got)
	}
	c := &crpAdv{Holdtime: 150, Priority: 5, RP: ip("10.0.0.1"), Groups: []bsrRange{{netip.MustParsePrefix("239.0.0.0/8"), true}}}
	if g, err := parseCRPAdv(c.encode()[4:]); err != nil || g.RP != c.RP || g.Priority != 5 || !slices.Equal(g.Groups, c.Groups) {
		t.Errorf("%+v %v", g, err)
	}
	for n := range b[4:] {
		parseBSM(b[4 : 4+n]) // no panic
	}
}

// The values were computed with big integers from the formula in RFC 7761 4.7.2.
func TestPIMRPHash(t *testing.T) {
	for _, x := range []struct {
		g    string
		m    int
		c    string
		want uint32
	}{{"239.1.1.1", 30, "10.0.0.1", 1679372561}, {"239.1.1.1", 30, "10.0.0.2", 694951000}, {"239.1.1.4", 30, "10.0.0.1", 514038453},
		{"239.1.1.4", 30, "10.0.0.2", 1677100540}, {"ff3e::1234", 126, "2001:db8::1", 1986521677}} {
		if h := rpHash(ip(x.g), x.m, ip(x.c)); h != x.want {
			t.Errorf("%s/%d %s: %d, want %d", x.g, x.m, x.c, h, x.want)
		}
	}
	rp := func(p uint8) *bsrRP { return &bsrRP{prio: p} }
	set := bsrSet{{netip.MustParsePrefix("224.0.0.0/4"), false}: {ip("10.0.0.1"): rp(0), ip("10.0.0.2"): rp(0)},
		{netip.MustParsePrefix("239.1.0.0/16"), false}: {ip("10.0.0.3"): rp(9), ip("10.0.0.4"): rp(10)}}
	if a, _, _ := set.pick(ip("239.1.2.3"), 30, false); a != ip("10.0.0.3") {
		t.Errorf("longest range, then priority: %s", a)
	}
	// with a mask of 30 bits, four consecutive groups share an RP, and both RPs get groups
	used := map[netip.Addr]int{}
	for i := 0; i < 256; i += 4 {
		first, _, _ := set.pick(netip.AddrFrom4([4]byte{225, 0, 0, byte(i)}), 30, false)
		for j := 1; j < 4; j++ {
			if a, _, _ := set.pick(netip.AddrFrom4([4]byte{225, 0, 0, byte(i + j)}), 30, false); a != first {
				t.Errorf("group %d goes to %s, group %d to %s", i, first, i+j, a)
			}
		}
		used[first]++
	}
	if len(used) != 2 || used[ip("10.0.0.1")] < 10 || used[ip("10.0.0.2")] < 10 {
		t.Errorf("not spread: %v", used)
	}
}

func TestPIMBSMFragments(t *testing.T) {
	m := &bsmMsg{Tag: 1, BSR: ip("10.0.0.9")}
	for g := 0; g < 5; g++ {
		x := bsmGroup{Prefix: netip.PrefixFrom(netip.AddrFrom4([4]byte{239, byte(g), 0, 0}), 16), RPCount: 100}
		for r := 0; r < 100; r++ {
			x.RPs = append(x.RPs, bsmRP{netip.AddrFrom4([4]byte{10, byte(g), 0, byte(r)}), 150, 0})
		}
		m.Groups = append(m.Groups, x)
	}
	b := newBSRState()
	p := &PIM{bsr: b, cfg: &PIMConfig{}, log: discardLogger()}
	parts := m.fragments(1300)
	if len(parts) < 4 {
		t.Fatalf("%d parts", len(parts))
	}
	for n, part := range parts {
		msg := part.encode(false)
		if len(msg) > 1300 {
			t.Errorf("part %d has %d bytes", n, len(msg))
		}
		got, err := parseBSM(msg[4:])
		if err != nil {
			t.Fatal(err)
		}
		p.followBSR(got, msg[4:], time.Now())
	}
	for g := 0; g < 5; g++ {
		if n := len(p.bsr.set[bsrRange{Prefix: m.Groups[g].Prefix}]); n != 100 {
			t.Errorf("range %d has %d RPs", g, n)
		}
	}
}

func (r *pimLabRouter) rpOf(g string) string { return r.pim.groupRP(ip(g)).RP }

func (r *pimLabRouter) bsr() PIMBSRStatus {
	if b := r.status().BSR; b != nil {
		return *b
	}
	return PIMBSRStatus{}
}

// bsrLine is H1 - R1 - R2 - R3 - H3. R1 and R3 are candidate BSRs, both are candidate RPs.
func bsrLine(t *testing.T, r1, r2, r3 PIMConfig) (l *pimLab, r [4]*pimLabRouter) {
	l = newPIMLab(t)
	r[1] = l.router("R1", "1.1.1.1", r1, []pimRoute{pfxRoute("10.23.0.0/24", "10.12.0.2", "R1-b"), pfxRoute("10.3.0.0/24", "10.12.0.2", "R1-b")},
		pimLabIf{seg: "h1", addr: "10.1.0.1/24"}, pimLabIf{seg: "l12", addr: "10.12.0.1/24"})
	r[2] = l.router("R2", "2.2.2.2", r2, []pimRoute{pfxRoute("10.1.0.0/24", "10.12.0.1", "R2-a"), pfxRoute("10.3.0.0/24", "10.23.0.3", "R2-b")},
		pimLabIf{seg: "l12", addr: "10.12.0.2/24"}, pimLabIf{seg: "l23", addr: "10.23.0.2/24"})
	r[3] = l.router("R3", "3.3.3.3", r3, []pimRoute{pfxRoute("10.1.0.0/24", "10.23.0.2", "R3-a"), pfxRoute("10.12.0.0/24", "10.23.0.2", "R3-a")},
		pimLabIf{seg: "l23", addr: "10.23.0.3/24"}, pimLabIf{seg: "h3", addr: "10.3.0.3/24"})
	return l, r
}

func TestPIMBSRElectionAndFailover(t *testing.T) {
	t.Parallel()
	ten, one := 10, 1
	c1 := PIMConfig{BSRCandidate: &PIMBSRConf{Interface: "R1-b", Priority: 10}, RPCandidates: []PIMRPCandConf{{Interface: "R1-b", Priority: &ten}}}
	c3 := PIMConfig{BSRCandidate: &PIMBSRConf{Interface: "R3-a", Priority: 200}, RPCandidates: []PIMRPCandConf{{Interface: "R3-a", Priority: &one}}}
	l, r := bsrLine(t, c1, PIMConfig{}, c3)
	all := func(want string) func() bool {
		return func() bool {
			return r[1].rpOf("239.1.1.1") == want && r[2].rpOf("239.1.1.1") == want && r[3].rpOf("239.1.1.1") == want
		}
	}
	waitFor(t, 15*time.Second, "R3 elected, and its RP everywhere", func() bool {
		return r[3].bsr().State == "elected" && r[1].bsr().State == "candidate" && r[2].bsr().State == "preferred" && all("10.23.0.3")()
	})
	if b := r[2].bsr(); b.Address != "10.23.0.3" || b.Priority != 200 {
		t.Errorf("%+v", b)
	}
	// a router that starts later learns the RP-set from its neighbor, without waiting
	r4 := l.router("R4", "4.4.4.4", PIMConfig{}, []pimRoute{pfxRoute("10.23.0.0/24", "10.12.0.2", "R4-a"), pfxRoute("10.1.0.0/24", "10.12.0.1", "R4-a")},
		pimLabIf{seg: "l12", addr: "10.12.0.4/24"})
	waitFor(t, 10*time.Second, "R4 has the RP", func() bool { return r4.rpOf("239.1.1.1") == "10.23.0.3" })

	h := l.host("h3", "10.3.0.100")
	h.join("239.1.1.1", false)
	l.stream("h1", "10.1.0.100", "239.1.1.1")
	waitFor(t, 15*time.Second, "traffic through the learned RP", func() bool { return h.got("10.1.0.100", "239.1.1.1") > 5 })

	// R3 no longer is a candidate of either kind: it hands both roles to R1
	if err := r[3].pim.Reconfigure(&PIMConfig{Interfaces: r[3].pim.cfg.Interfaces}, ip("3.3.3.3")); err != nil {
		t.Fatal(err)
	}
	waitFor(t, 15*time.Second, "R1 took over", func() bool { return r[1].bsr().State == "elected" && all("10.12.0.1")() })
	n := h.got("10.1.0.100", "239.1.1.1")
	waitFor(t, 15*time.Second, "traffic with the new RP", func() bool { return h.got("10.1.0.100", "239.1.1.1") > n+10 })
}

func TestPIMBSRLostWithoutGoodbye(t *testing.T) {
	t.Parallel()
	c1 := PIMConfig{BSRCandidate: &PIMBSRConf{Interface: "R1-b", Priority: 10}, RPCandidates: []PIMRPCandConf{{Interface: "R1-b"}}}
	c3 := PIMConfig{BSRCandidate: &PIMBSRConf{Interface: "R3-a", Priority: 200}}
	l, r := bsrLine(t, c1, PIMConfig{}, c3)
	waitFor(t, 15*time.Second, "R3 elected", func() bool { return r[1].bsr().Address == "10.23.0.3" && r[3].rpOf("239.1.1.1") == "10.12.0.1" })
	// cut R3 off
	s := l.seg("l23").pim
	s.mu.Lock()
	s.conns = slices.DeleteFunc(s.conns, func(c *memPkt) bool { return c.addr == ip("10.23.0.3") })
	s.mu.Unlock()
	waitFor(t, 15*time.Second, "R1 took over", func() bool { return r[1].bsr().State == "elected" && r[2].bsr().Address == "10.12.0.1" })
}

func TestPIMBSRBorder(t *testing.T) {
	t.Parallel()
	l, r := bsrLine(t, PIMConfig{BSRCandidate: &PIMBSRConf{Interface: "R1-b"}, RPCandidates: []PIMRPCandConf{{Interface: "R1-b"}}}, PIMConfig{}, PIMConfig{})
	_ = l
	waitFor(t, 15*time.Second, "the RP everywhere", func() bool { return r[3].rpOf("239.1.1.1") == "10.12.0.1" })
	c := *r[2].pim.cfg
	c.Interfaces = slices.Clone(c.Interfaces)
	c.Interfaces[1].BSRBorder = true
	if err := r[2].pim.Reconfigure(&c, ip("2.2.2.2")); err != nil {
		t.Fatal(err)
	}
	waitFor(t, 15*time.Second, "R3 forgets the bootstrap router", func() bool { return r[3].bsr().Address == "" })
	if r[2].bsr().Address != "10.12.0.1" {
		t.Error("R2 lost it too")
	}
}

// A static RP is not replaced by a learned one, and groups without a static RP use it.
func TestPIMStaticBeforeLearnedRP(t *testing.T) {
	t.Parallel()
	st := PIMConfig{RPs: []PIMRPConf{{Address: "10.12.0.2", PIMGroups: PIMGroups{Group: "239.5.0.0/16"}}}}
	_, r := bsrLine(t, PIMConfig{BSRCandidate: &PIMBSRConf{Interface: "R1-b"}, RPCandidates: []PIMRPCandConf{{Interface: "R1-b"}}}, st, st)
	waitFor(t, 15*time.Second, "both kinds", func() bool {
		return r[3].rpOf("239.5.1.1") == "10.12.0.2" && r[3].rpOf("239.6.1.1") == "10.12.0.1"
	})
}

func TestPIMAutoRP(t *testing.T) {
	t.Parallel()
	c1 := PIMConfig{AutoRP: &PIMAutoRPConf{Announce: []PIMRPCandConf{{Interface: "R1-b", TTL: 8, PIMGroups: PIMGroups{Group: "239.0.0.0/8"}}}}}
	c2 := PIMConfig{AutoRP: &PIMAutoRPConf{Listener: true}}
	c3 := PIMConfig{AutoRP: &PIMAutoRPConf{Discovery: &PIMDiscConf{Interface: "R3-a", TTL: 8}}}
	l, r := bsrLine(t, c1, c2, c3)
	waitFor(t, 20*time.Second, "the mapping everywhere", func() bool {
		return r[1].rpOf("239.1.1.1") == "10.12.0.1" && r[2].rpOf("239.1.1.1") == "10.12.0.1" && r[3].rpOf("239.1.1.1") == "10.12.0.1"
	})
	if r[2].rpOf("225.1.1.1") != "" {
		t.Error("a group outside of the range has an RP")
	}
	h := l.host("h3", "10.3.0.100")
	h.join("239.1.1.1", false)
	l.stream("h1", "10.1.0.100", "239.1.1.1")
	waitFor(t, 15*time.Second, "traffic", func() bool { return h.got("10.1.0.100", "239.1.1.1") > 5 })
	// the RP stops announcing itself: the mapping goes
	if err := r[1].pim.Reconfigure(&PIMConfig{Interfaces: r[1].pim.cfg.Interfaces}, ip("1.1.1.1")); err != nil {
		t.Fatal(err)
	}
	waitFor(t, 20*time.Second, "the mapping is gone", func() bool { return r[2].rpOf("239.1.1.1") == "" && r[3].rpOf("239.1.1.1") == "" })
}

func TestAutoRPCodec(t *testing.T) {
	m := &autoRPMsg{Discovery: true, Holdtime: 181, RPs: []autoRPEntry{{ip("10.0.0.1"), []autoRPGroup{
		{netip.MustParsePrefix("224.0.0.0/4"), false, false}, {netip.MustParsePrefix("239.0.0.0/8"), true, false}}}}}
	b := m.encode()
	if b[0] != 0x12 || b[1] != 1 || len(b) != 8+6+12 {
		t.Errorf("% x", b)
	}
	got, err := parseAutoRP(b)
	if err != nil || !got.Discovery || got.Holdtime != 181 || got.RPs[0].RP != ip("10.0.0.1") || !slices.Equal(got.RPs[0].Groups, m.RPs[0].Groups) {
		t.Errorf("%+v %v", got, err)
	}
}

// Two routers share the RP address 10.9.9.9. The source registers with one of them, the
// receiver joined at the other.
func TestPIMAnycastRP(t *testing.T) {
	t.Parallel()
	l := newPIMLab(t)
	any := []PIMAnycastConf{{"10.9.9.9", "10.12.0.1"}, {"10.9.9.9", "10.12.0.2"}}
	cfg := PIMConfig{RPs: []PIMRPConf{{Address: "10.9.9.9"}}}
	rpc := cfg
	rpc.AnycastRP = any
	r0 := l.router("R0", "10.0.0.1", cfg, []pimRoute{pfxRoute("0.0.0.0/0", "10.1.0.1", "R0-b")},
		pimLabIf{seg: "src", addr: "10.0.0.1/24"}, pimLabIf{seg: "l01", addr: "10.1.0.9/24"})
	r1 := l.router("R1", "1.1.1.1", rpc, []pimRoute{pfxRoute("10.0.0.0/24", "10.1.0.9", "R1-a"), pfxRoute("10.23.0.0/24", "10.12.0.2", "R1-b"), pfxRoute("10.3.0.0/24", "10.12.0.2", "R1-b")},
		pimLabIf{seg: "l01", addr: "10.1.0.1/24"}, pimLabIf{seg: "l12", addr: "10.12.0.1/24"}, pimLabIf{seg: "lo1", addr: "10.9.9.9/32"})
	r2 := l.router("R2", "2.2.2.2", rpc, []pimRoute{pfxRoute("10.0.0.0/23", "10.12.0.1", "R2-a"), pfxRoute("10.1.0.0/24", "10.12.0.1", "R2-a"), pfxRoute("10.3.0.0/24", "10.23.0.3", "R2-b")},
		pimLabIf{seg: "l12", addr: "10.12.0.2/24"}, pimLabIf{seg: "l23", addr: "10.23.0.2/24"}, pimLabIf{seg: "lo2", addr: "10.9.9.9/32"})
	r3 := l.router("R3", "3.3.3.3", cfg, []pimRoute{pfxRoute("0.0.0.0/0", "10.23.0.2", "R3-a")},
		pimLabIf{seg: "l23", addr: "10.23.0.3/24"}, pimLabIf{seg: "rcv", addr: "10.3.0.3/24"})
	_, _ = r0, r3
	l.mu.Lock()
	l.byAddr[ip("10.9.9.9")] = r1 // the nearest one of the source's router
	l.mu.Unlock()
	h := l.host("rcv", "10.3.0.100")
	h.join("239.1.1.1", false)
	waitFor(t, 10*time.Second, "the join at R2", func() bool {
		for _, m := range r2.status().Mroutes {
			if m.Source == "*" && len(m.Outgoing) > 0 {
				return true
			}
		}
		return false
	})
	l.stream("src", "10.0.0.100", "239.1.1.1")
	waitFor(t, 15*time.Second, "traffic to the other RP's receiver", func() bool { return h.got("10.0.0.100", "239.1.1.1") > 5 })
	if tx := r1.status().RegisterTx; tx == 0 {
		t.Error("R1 passed no Register on")
	}
}

func TestPIMRPConfigText(t *testing.T) {
	text := `hostname r1
router-id 1.1.1.1
vrf definition red
ip multicast-routing
ip multicast-routing vrf red
ip pim rp-address 10.9.9.9 GROUPS override
ip pim bsr-candidate eth0 30 100
ip pim rp-candidate eth0 group-list 239.0.0.0/8 interval 30 priority 5
ip pim send-rp-announce eth0 scope 16 group-list GROUPS
ip pim send-rp-discovery eth0 scope 16
ip pim autorp listener
ip pim anycast-rp 10.9.9.9 10.0.0.1
ip pim anycast-rp 10.9.9.9 10.0.0.2
ip pim spt-threshold infinity
ip pim vrf red rp-address 10.8.8.8
ip access-list standard GROUPS
 deny 239.255.0.0 0.0.255.255
 permit 239.0.0.0 0.255.255.255
interface eth0
 ip address 10.0.0.1 255.255.255.0
 ip pim sparse-mode
 ip pim bsr-border
 ip igmp query-max-response-time 5
interface eth1
 vrf forwarding red
 ip address 10.0.0.1 255.255.255.0
 ip pim sparse-mode
end
`
	c, err := parseIOS(text)
	if err != nil {
		t.Fatal(err)
	}
	red := c.pimConf(false, "red")
	if red == nil || len(red.Interfaces) != 1 || red.Interfaces[0].Name != "eth1" || red.RPs[0].Address != "10.8.8.8" || len(c.PIM.Interfaces) != 1 {
		t.Fatalf("default %+v red %+v", c.PIM, red)
	}
	pc, _ := c.pimResolved(c.PIM, false)
	if err := pc.validate(); err != nil {
		t.Error(err)
	}
	p, err := newPIM(pc, ip("1.1.1.1"), nil)
	if err != nil {
		t.Fatal(err)
	}
	for g, want := range map[string]bool{"239.1.1.1": true, "239.255.1.1": false, "225.1.1.1": false} {
		if _, _, ok := p.staticRP(ip(g)); ok != want {
			t.Errorf("%s has a static RP: %v", g, ok)
		}
	}
	out := renderIOS(c)
	for _, w := range strings.Split(text, "\n") {
		if strings.HasPrefix(w, "ip pim") || strings.HasPrefix(w, " ip pim") || strings.HasPrefix(w, "ip multicast") || strings.HasPrefix(w, " ip igmp") {
			if !strings.Contains(out, w+"\n") {
				t.Errorf("%q is not in the rendered text", w)
			}
		}
	}
	c2, err := parseIOS(out)
	if err != nil {
		t.Fatal(err)
	}
	if renderIOS(c2) != out {
		t.Errorf("not stable:\n%s\n---\n%s", out, renderIOS(c2))
	}
	// a VRF member without multicast routing in its VRF stays where it always was
	c, err = parseIOS("router-id 1.1.1.1\nvrf definition red\ninterface eth1\n vrf forwarding red\n ip address 10.0.0.1 255.255.255.0\n ip pim sparse-mode\nend\n")
	if err != nil || c.pimConf(false, "red") != nil || c.PIM == nil || len(c.PIM.Interfaces) != 1 {
		t.Errorf("%v %+v", err, c.PIM)
	}
}
