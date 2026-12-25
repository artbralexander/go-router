package main

import (
	"bytes"
	"encoding/hex"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func TestPIMBidirCodec(t *testing.T) {
	m := &pimDFMsg{Sub: pimDFMsgBack, RP: ip("10.0.0.1"), Sender: dfMetric{110, 20}, Target: ip("10.0.0.2"), TargetMetric: dfMetric{90, 5}, Interval: 1000}
	b := m.encode()
	// PIM version 2, type 10, subtype 3; then the fields of RFC 5015 3.7.2
	want := "2a30" + hex.EncodeToString(b[2:4]) + "01000a000001" + "0000006e00000014" + "01000a000002" + "0000005a00000005" + "03e8"
	if hex.EncodeToString(b) != want {
		t.Errorf("%x, want %s", b, want)
	}
	for _, m := range []*pimDFMsg{m, {Sub: pimDFMsgOffer, RP: ip("2001:db8::1"), Sender: dfInfinite},
		{Sub: pimDFMsgPass, RP: ip("10.0.0.1"), Target: ip("10.0.0.2")}} {
		b := m.encode()
		typ, body, err := pimParse(b)
		if got, err2 := parsePIMDF(b[1], body); typ != pimDFElection || err != nil || err2 != nil || *got != *m {
			t.Errorf("%+v %v %v", got, err, err2)
		}
	}
	jp := &pimJoinPruneMsg{Upstream: ip("10.0.0.2"), Groups: []pimJPGroup{
		{Group: ip("239.1.1.1"), Bidir: true, Joins: []pimSrc{{Addr: ip("10.0.0.1"), Wildcard: true}}}, {Group: ip("239.1.1.2")}}}
	if _, body, err := pimParse(jp.encode()); err != nil {
		t.Error(err)
	} else if g, err := parsePIMJoinPrune(body); err != nil || !g.Groups[0].Bidir || g.Groups[1].Bidir || body[12] != 0x80 {
		t.Errorf("%+v %v %x", g, err, body)
	}
	h := &pimHelloMsg{Holdtime: 105, Bidir: true}
	if hb := h.encode(); !bytes.HasSuffix(hb, []byte{0, 22, 0, 0}) {
		t.Errorf("hello %x", hb)
	} else if g, _ := parsePIMHello(hb[4:]); !g.Bidir {
		t.Error("the option is lost")
	}
	bs := &bsmMsg{BSR: ip("10.0.0.9"), Groups: []bsmGroup{{Prefix: netip.MustParsePrefix("239.0.0.0/8"), Bidir: true, RPCount: 1, RPs: []bsmRP{{ip("10.0.0.1"), 150, 0}}}}}
	if g, err := parseBSM(bs.fragments(1300)[0].encode(false)[4:]); err != nil || !g.Groups[0].Bidir {
		t.Errorf("%+v %v", g, err)
	}
	a := &autoRPMsg{RPs: []autoRPEntry{{ip("10.0.0.1"), []autoRPGroup{{netip.MustParsePrefix("239.0.0.0/8"), false, true}}}}}
	if g, err := parseAutoRP(a.encode()); err != nil || g.RPs[0].Groups[0] != a.RPs[0].Groups[0] {
		t.Errorf("%+v %v", g, err)
	}
}

// A bidirectional range is used only with bidir-enable, and then comes before an equal
// sparse one.
func TestPIMBidirRPChoice(t *testing.T) {
	pfx := netip.MustParsePrefix("239.0.0.0/8")
	p, err := newPIM(&PIMConfig{RPs: []PIMRPConf{{Address: "10.0.0.1"}, {Address: "10.0.0.2", PIMGroups: PIMGroups{Group: "239.1.0.0/16"}, Bidir: true}}}, ip("9.9.9.9"), nil)
	if err != nil {
		t.Fatal(err)
	}
	p.ssm = netip.MustParsePrefix("232.0.0.0/8")
	set := bsrSet{{pfx, false}: {ip("10.0.0.3"): {}}, {pfx, true}: {ip("10.0.0.4"): {}}}
	auto := map[autoRPGroup]*autoRPMap{{pfx, false, false}: {rp: ip("10.0.0.5")}, {pfx, false, true}: {rp: ip("10.0.0.6")}}
	for n, x := range []struct {
		on    bool
		stat  string
		bsr   string
		auto  string
		bidir bool
	}{{false, "10.0.0.1", "10.0.0.3", "10.0.0.5", false}, {true, "10.0.0.2", "10.0.0.4", "10.0.0.6", true}} {
		p.cfg.BidirEnable = x.on
		if r, ok := p.rpChoice(ip("239.1.1.1")); !ok || r.addr != ip(x.stat) || r.bidir != x.bidir {
			t.Errorf("%d static: %+v", n, r)
		}
		if a, b, _ := set.pick(ip("239.1.1.1"), 0, x.on); a != ip(x.bsr) || b != x.bidir {
			t.Errorf("%d bsr: %s %v", n, a, b)
		}
		p.auto.set = auto
		if a, b, _ := p.autoRP(ip("239.1.1.1")); a != ip(x.auto) || b != x.bidir {
			t.Errorf("%d auto-rp: %s %v", n, a, b)
		}
	}
	p.auto.set = map[autoRPGroup]*autoRPMap{{pfx, true, false}: {rp: ip("10.0.0.5")}, {pfx, false, true}: {rp: ip("10.0.0.6")}}
	if a, _, ok := p.autoRP(ip("239.1.1.1")); ok {
		t.Errorf("a denied range gave %s", a)
	}
}

func (r *pimLabRouter) df(ifn, rp string) PIMDFStatus {
	for _, d := range r.status().Forwarders {
		if d.Interface == ifn && d.RP == rp {
			return d
		}
	}
	return PIMDFStatus{}
}

func (r *pimLabRouter) star(g string) MrouteStatus {
	for _, m := range r.status().Mroutes {
		if m.Source == "*" && m.Group == g {
			return m
		}
	}
	return MrouteStatus{}
}

const bidirRP, bidirGrp = "10.99.0.1", "239.1.1.1"

func bidirConf() PIMConfig {
	return PIMConfig{BidirEnable: true, RPs: []PIMRPConf{{Address: bidirRP, PIMGroups: PIMGroups{Group: "239.0.0.0/8"}, Bidir: true}}}
}

// bidirNet: hosts on h1 (R1 and R2, which both lead to R3), on h3 (R3), and on h4 (R4
// behind R3). The RP address is a phantom one on R3's network rpl.
//
//	h1 - R1 - l13 - R3 - rpl
//	 \ - R2 - l23 - /  \ - l34 - R4 - h4
func bidirNet(t *testing.T, conf func() PIMConfig) (l *pimLab, r [5]*pimLabRouter) {
	l = newPIMLab(t)
	via := func(nh, ifn string, more ...string) (out []pimRoute) {
		for _, p := range append(more, "10.99.0.0/24", "10.4.0.0/24") {
			out = append(out, pfxRoute(p, nh, ifn))
		}
		return out
	}
	r[1] = l.router("R1", "1.1.1.1", conf(), via("10.13.0.3", "R1-b"), pimLabIf{seg: "h1", addr: "10.1.0.1/24"}, pimLabIf{seg: "l13", addr: "10.13.0.1/24"})
	r[2] = l.router("R2", "2.2.2.2", conf(), via("10.23.0.3", "R2-b"), pimLabIf{seg: "h1", addr: "10.1.0.2/24"}, pimLabIf{seg: "l23", addr: "10.23.0.2/24"})
	r[3] = l.router("R3", "3.3.3.3", conf(), []pimRoute{pfxRoute("10.1.0.0/24", "10.13.0.1", "R3-a"), pfxRoute("10.4.0.0/24", "10.34.0.4", "R3-d")},
		pimLabIf{seg: "l13", addr: "10.13.0.3/24"}, pimLabIf{seg: "l23", addr: "10.23.0.3/24"}, pimLabIf{seg: "rpl", addr: "10.99.0.3/24"}, pimLabIf{seg: "l34", addr: "10.34.0.3/24"})
	r[4] = l.router("R4", "4.4.4.4", conf(), via("10.34.0.3", "R4-a", "10.1.0.0/24"), pimLabIf{seg: "l34", addr: "10.34.0.4/24"}, pimLabIf{seg: "h4", addr: "10.4.0.4/24"})
	return l, r
}

func bidirElected(r [5]*pimLabRouter) func() bool {
	return func() bool {
		// equal metrics: the higher address
		return r[2].df("R2-a", bidirRP).State == "Win" && r[1].df("R1-a", bidirRP).State == "Lose" && r[1].df("R1-a", bidirRP).DF == "10.1.0.2" &&
			r[3].df("R3-a", bidirRP).Self && r[3].df("R3-b", bidirRP).Self && r[3].df("R3-d", bidirRP).Self && r[3].df("R3-c", bidirRP).State == "RP link" &&
			r[4].df("R4-b", bidirRP).Self && r[4].df("R4-a", bidirRP).DF == "10.34.0.3"
	}
}

func TestPIMBidirTree(t *testing.T) {
	t.Parallel()
	l, r := bidirNet(t, bidirConf)
	waitFor(t, 15*time.Second, "forwarders elected", bidirElected(r))
	h1, h4 := l.host("h1", "10.1.0.50"), l.host("h4", "10.4.0.50")
	// the Joins carry the B bit: pimbd takes no other
	tap := &memPkt{seg: l.seg("l34").pim, addr: ip("10.34.0.99"), ch: make(chan memMsg, 256), done: make(chan struct{})}
	tap.seg.mu.Lock()
	tap.seg.conns = append(tap.seg.conns, tap)
	tap.seg.mu.Unlock()
	h1.join(bidirGrp, false)
	h4.join(bidirGrp, true)
	waitFor(t, 10*time.Second, "the tree reaches both", func() bool {
		s := r[3].star(bidirGrp)
		return strings.Contains(strings.Join(s.Outgoing, ","), "R3-b") && strings.Contains(strings.Join(s.Outgoing, ","), "R3-d")
	})
	joins := 0
	for len(tap.ch) > 0 {
		typ, body, err := pimParse((<-tap.ch).data)
		if err != nil || typ != pimJoinPrune {
			continue
		}
		if m, err := parsePIMJoinPrune(body); err != nil || len(m.Groups) != 1 || !m.Groups[0].Bidir {
			t.Errorf("%+v %v", m, err)
		}
		joins++
	}
	if joins == 0 {
		t.Error("no Join seen")
	}
	if s := r[3].star(bidirGrp); strings.Contains(strings.Join(s.Outgoing, ","), "R3-a") || !strings.Contains(s.Flags, "B") {
		t.Errorf("R3 %+v", s)
	}
	// Both directions at once, from hosts on receiving links and a link without receivers. The
	// simulated kernel drops a packet that has no entry yet (Linux queues it), so each router
	// on the way costs one: count from the moment both directions work.
	waitFor(t, 10*time.Second, "both hear each other", func() bool {
		l.source("h1", "10.1.0.60", bidirGrp)
		l.source("h4", "10.4.0.60", bidirGrp)
		return h4.got("10.1.0.60", bidirGrp) > 0 && h1.got("10.4.0.60", bidirGrp) > 0
	})
	const n = 5
	count := func() [5]int {
		return [5]int{h4.got("10.1.0.60", bidirGrp), h1.got("10.4.0.60", bidirGrp), l.wire("h4", "10.1.0.60", bidirGrp),
			l.wire("h1", "10.4.0.60", bidirGrp), l.wire("rpl", "10.1.0.60", bidirGrp)}
	}
	before := count()
	for k := 0; k < n; k++ {
		l.source("h1", "10.1.0.60", bidirGrp)
		l.source("h4", "10.4.0.60", bidirGrp)
		time.Sleep(60 * time.Millisecond)
	}
	after := count()
	for k, name := range []string{"h4 heard", "h1 heard", "on h4's link", "on h1's link", "on the RP's link"} {
		if d := after[k] - before[k]; d != n {
			t.Errorf("%s: %d packets of %d", name, d, n)
		}
	}
	if w := l.wire("l13", "10.1.0.60", bidirGrp); w != 0 {
		t.Errorf("R1 is not the forwarder and sent %d packets", w)
	}
	for k, x := range r {
		if x != nil && x.status().RegisterTx != 0 {
			t.Errorf("R%d sent Registers", k)
		}
	}
	h1.leave(bidirGrp)
	waitFor(t, 10*time.Second, "the branch is cut", func() bool { return !strings.Contains(strings.Join(r[3].star(bidirGrp).Outgoing, ","), "R3-b") })
}

// The forwarder goes away, comes back, and gets worse: one takes over each time.
func TestPIMBidirForwarderChanges(t *testing.T) {
	t.Parallel()
	l, r := bidirNet(t, bidirConf)
	waitFor(t, 15*time.Second, "forwarders elected", bidirElected(r))
	h4 := l.host("h4", "10.4.0.50")
	h4.join(bidirGrp, false)
	l.stream("h1", "10.1.0.60", bidirGrp)
	waitFor(t, 10*time.Second, "traffic", func() bool { return h4.got("10.1.0.60", bidirGrp) > 3 })

	setRoute := func(x *pimLabRouter, rs []pimRoute) {
		x.pim.mu.Lock()
		x.routes = rs
		x.pim.recompute()
		x.pim.mu.Unlock()
	}
	old := r[2].routes
	setRoute(r[2], nil) // R2 loses its way to the RP address
	waitFor(t, 10*time.Second, "R1 takes over", func() bool {
		return r[1].df("R1-a", bidirRP).State == "Win" && r[2].df("R2-a", bidirRP).DF == "10.1.0.1"
	})
	n := h4.got("10.1.0.60", bidirGrp)
	waitFor(t, 5*time.Second, "traffic through R1", func() bool { return h4.got("10.1.0.60", bidirGrp) > n+3 })
	setRoute(r[2], old) // a better offer: R1 backs off and passes the role on
	waitFor(t, 10*time.Second, "R2 again", func() bool {
		return r[2].df("R2-a", bidirRP).State == "Win" && r[1].df("R1-a", bidirRP).State == "Lose" && r[1].df("R1-a", bidirRP).DF == "10.1.0.2"
	})
	n = h4.got("10.1.0.60", bidirGrp)
	waitFor(t, 5*time.Second, "traffic through R2", func() bool { return h4.got("10.1.0.60", bidirGrp) > n+3 })
	w, got := l.wire("h1", "10.1.0.60", bidirGrp), l.wire("h4", "10.1.0.60", bidirGrp)
	time.Sleep(time.Second)
	if w, got = l.wire("h1", "10.1.0.60", bidirGrp)-w, l.wire("h4", "10.1.0.60", bidirGrp)-got; got > w+1 || got < w-2 {
		t.Errorf("%d packets sent, %d arrived", w, got)
	}
}

// The kernel asks for an entry that it was given: it lost it, or a packet was on its way
// while the entry came. It gets it again, in both kinds of trees.
func TestPIMKernelAsksAgain(t *testing.T) {
	t.Parallel()
	const sparse = "238.1.1.1"
	l, r := bidirNet(t, func() PIMConfig {
		c := bidirConf()
		c.RPs = append(c.RPs, PIMRPConf{Address: "10.34.0.3"})
		return c
	})
	waitFor(t, 15*time.Second, "forwarders elected", bidirElected(r))
	h4 := l.host("h4", "10.4.0.50")
	for _, g := range []string{bidirGrp, sparse} {
		h4.join(g, false)
		l.stream("h1", "10.1.0.60", g)
		waitFor(t, 15*time.Second, "traffic of "+g, func() bool { return h4.got("10.1.0.60", g) > 3 })
		if err := r[4].mr.DelMFC(ip("10.1.0.60"), ip(g)); err != nil {
			t.Fatal(err)
		}
		n := h4.got("10.1.0.60", g)
		waitFor(t, 5*time.Second, "traffic again of "+g, func() bool { return h4.got("10.1.0.60", g) > n+3 })
	}
}

// Switching bidirectional PIM on and off, with a sparse group beside it that never notices.
func TestPIMBidirReconfigure(t *testing.T) {
	t.Parallel()
	conf := func() PIMConfig {
		c := bidirConf()
		c.BidirEnable = false
		c.RPs = append(c.RPs, PIMRPConf{Address: "10.34.0.3"})
		return c
	}
	l, r := bidirNet(t, conf)
	h4 := l.host("h4", "10.4.0.50")
	h4.join(bidirGrp, false)
	h4.join("225.1.1.1", false)
	l.stream("h1", "10.1.0.60", "225.1.1.1")
	l.stream("h1", "10.1.0.60", bidirGrp)
	for _, x := range r[1:3] {
		x.pim.mu.Lock()
		x.routes = append(x.routes, pfxRoute("10.34.0.0/24", x.routes[0].nh.String(), x.routes[0].ifname))
		x.pim.mu.Unlock()
	}
	waitFor(t, 15*time.Second, "sparse groups work", func() bool { return h4.got("10.1.0.60", "225.1.1.1") > 3 && h4.got("10.1.0.60", bidirGrp) > 3 })
	if len(r[3].status().Forwarders) != 0 {
		t.Error("an election without bidir-enable")
	}
	set := func(on bool) {
		for _, x := range r[1:] {
			c := *x.pim.cfg
			c.BidirEnable = on
			if err := x.pim.Reconfigure(&c, x.pim.rid); err != nil {
				t.Fatal(err)
			}
		}
	}
	for _, on := range []bool{true, false} {
		set(on)
		if on {
			waitFor(t, 15*time.Second, "forwarders elected", bidirElected(r))
		}
		waitFor(t, 10*time.Second, "the group follows", func() bool { return strings.Contains(r[4].star(bidirGrp).Flags, "B") == on })
		a, b := h4.got("10.1.0.60", bidirGrp), h4.got("10.1.0.60", "225.1.1.1")
		waitFor(t, 10*time.Second, "both groups work", func() bool { return h4.got("10.1.0.60", bidirGrp) > a+5 && h4.got("10.1.0.60", "225.1.1.1") > b+5 })
	}
}

func TestPIMBidirV6(t *testing.T) {
	t.Parallel()
	l := newPIMLab(t)
	l.v6 = true
	conf := PIMConfig{BidirEnable: true, RPs: []PIMRPConf{{Address: "2001:db8:12::2", Bidir: true}}}
	r1 := l.router("R1", "1.1.1.1", conf, []pimRoute{pfxRoute("2001:db8:3::/64", "fe80::2", "R1-b")},
		pimLabIf{seg: "h1", addr: "2001:db8:1::1/64"}, pimLabIf{seg: "l12", addr: "2001:db8:12::1/64"})
	r2 := l.router("R2", "2.2.2.2", conf, []pimRoute{pfxRoute("2001:db8:1::/64", "fe80::1", "R2-a")},
		pimLabIf{seg: "l12", addr: "2001:db8:12::2/64"}, pimLabIf{seg: "h3", addr: "2001:db8:3::2/64"})
	h := l.host("h3", "fe80::50")
	h.join("ff0e::1234", false)
	waitFor(t, 15*time.Second, "elected", func() bool { return r1.df("R1-a", "2001:db8:12::2").Self && r2.df("R2-b", "2001:db8:12::2").Self })
	l.stream("h1", "2001:db8:1::60", "ff0e::1234")
	waitFor(t, 10*time.Second, "traffic", func() bool { return h.got("2001:db8:1::60", "ff0e::1234") > 3 })
}

func TestPIMBidirConfig(t *testing.T) {
	text := `hostname r1
router-id 1.1.1.1
!
interface eth0
 ip address 10.0.0.1 255.255.255.0
 ip pim sparse-mode
!
ip multicast-routing
ip pim bidir-enable
ip pim rp-address 10.0.0.9 group-list 239.0.0.0/8 override bidir
ip pim rp-address 10.0.0.8 bidir
ip pim rp-candidate eth0 group-list 238.0.0.0/8 interval 30 bidir
ip pim send-rp-announce eth0 scope 16 bidir
ipv6 multicast-routing
ipv6 pim bidir-enable
ipv6 pim rp-address 2001:db8::1 ff0e::/16 bidir
ipv6 pim bsr candidate rp 2001:db8::1 priority 3 bidir
`
	c, err := parseIOS(text)
	if err != nil {
		t.Fatal(err)
	}
	if p := c.PIM; !p.BidirEnable || !p.RPs[0].Bidir || !p.RPs[0].Override || !p.RPs[1].Bidir || !p.RPCandidates[0].Bidir || p.RPCandidates[0].Interval != 30 ||
		!p.AutoRP.Announce[0].Bidir || !c.PIM6.BidirEnable || !c.PIM6.RPs[0].Bidir || !c.PIM6.RPCandidates[0].Bidir {
		t.Errorf("%+v %+v", c.PIM, c.PIM6)
	}
	out := string(renderIOS(c))
	for _, line := range strings.Split(text, "\n") {
		if strings.Contains(line, "bidir") && !strings.Contains(out, line+"\n") {
			t.Errorf("missing %q in\n%s", line, out)
		}
	}
}
