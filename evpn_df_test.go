package main

import (
	"fmt"
	"math/rand"
	"net/netip"
	"slices"
	"strings"
	"testing"
)

func TestDFElectionCommunity(t *testing.T) {
	for _, x := range []struct {
		c    dfCandidate
		wire uint64
		text string
	}{
		{dfCandidate{}, 0x0606000000000000, "DF:(alg: 0)"},
		{dfCandidate{Alg: dfAlgHRW, AC: true}, 0x0606014000000000, "DF:(alg: 1, ac)"},
		{dfCandidate{Alg: dfAlgPref, Pref: 0x1234, DP: true}, 0x0606028000001234, "DF:(alg: 2, pref: 4660, dp)"},
		{dfCandidate{Alg: dfAlgLowest, Pref: 5, DP: true, AC: true}, 0x060603c000000005, "DF:(alg: 3, pref: 5, dp, ac)"},
	} {
		if got := dfElectionEC(x.c); got != x.wire {
			t.Errorf("%+v: %016x, want %016x", x.c, got, x.wire)
		}
		if got := dfFromEC([]uint64{encapVXLAN(), x.wire}); got != x.c {
			t.Errorf("%016x: %+v", x.wire, got)
		}
		if got := extCommString(x.wire); got != x.text {
			t.Errorf("%016x: %q, want %q", x.wire, got, x.text)
		}
	}
	a, b := dfElectionEC(dfCandidate{Alg: 2, Pref: 9}), dfElectionEC(dfCandidate{Alg: 2, Pref: 8})
	for _, cs := range [][]uint64{nil, {encapVXLAN()}, {a, b}, {b, a}} {
		if got := dfFromEC(cs); got != (dfCandidate{}) {
			t.Errorf("%x: %+v, want the default algorithm", cs, got)
		}
	}
	if got := dfFromEC([]uint64{a, a}); got.Pref != 9 {
		t.Errorf("the same community twice: %+v", got)
	}
}

func TestDFElectionRules(t *testing.T) {
	c := func(a string, alg uint8, pref uint16, opts string) dfCandidate {
		return dfCandidate{Addr: ip(a), Alg: alg, Pref: pref, DP: strings.Contains(opts, "d"), AC: strings.Contains(opts, "a"), NoAC: strings.Contains(opts, "n")}
	}
	for _, x := range []struct {
		name, want, rule string
		cands            []dfCandidate
	}{
		{"lowest", vB, "lowest preference 100", []dfCandidate{c(vA, 3, 200, ""), c(vB, 3, 100, "")}},
		{"lowest, tie", vA, "equal preference 100, lowest address", []dfCandidate{c(vB, 3, 100, ""), c(vA, 3, 100, "")}},
		{"highest and lowest", vA, "different algorithms", []dfCandidate{c(vA, 3, 200, ""), c(vB, 2, 300, "")}},
		// RFC 9785 section 4.1 e
		{"DP decides a tie", vB, "not preempted", []dfCandidate{c(vA, 2, 500, ""), c(vB, 2, 500, "d")}},
		{"DP decides a tie, lowest", vB, "not preempted", []dfCandidate{c(vA, 3, 500, ""), c(vB, 3, 500, "d")}},
		{"both DP", vA, "lowest address", []dfCandidate{c(vA, 2, 500, "d"), c(vB, 2, 500, "d")}},
		{"DP is no preference", vA, "highest preference 501", []dfCandidate{c(vA, 2, 501, ""), c(vB, 2, 500, "d")}},
		{"without the VNI", vA, "1 of 2 VTEPs have the VNI", []dfCandidate{c(vA, 2, 1, "a"), c(vB, 2, 500, "an")}},
		{"one without access-driven", vA, "not all VTEPs announce access-driven", []dfCandidate{c(vA, 2, 1, ""), c(vB, 2, 500, "an")}},
		{"nobody has the VNI", vB, "highest preference 500", []dfCandidate{c(vA, 2, 1, "an"), c(vB, 2, 500, "an")}},
		{"IPv4 before IPv6", vC, "lowest address", []dfCandidate{c(v6A, 2, 1, ""), c(vC, 2, 1, "")}},
	} {
		w, rule := electDF(x.cands, mhTestESI, 10100)
		if w.Addr != ip(x.want) || !strings.Contains(rule, x.rule) {
			t.Errorf("%s: %s (%s)", x.name, w.Addr, rule)
		}
	}
}

// The weights spread the VNIs, and the loss of a VTEP moves only its own.
func TestDFElectionHRW(t *testing.T) {
	var all []dfCandidate
	for _, a := range []string{vA, vB, vC, v6A} {
		all = append(all, dfCandidate{Addr: ip(a), Alg: dfAlgHRW})
	}
	won := map[netip.Addr]int{}
	for vni := uint32(1); vni <= 4000; vni++ {
		w, _ := electDF(all, mhTestESI, vni)
		won[w.Addr]++
		less, _ := electDF(all[1:], mhTestESI, vni)
		if w.Addr != all[0].Addr && less.Addr != w.Addr {
			t.Fatalf("vni %d moved from %s to %s when %s was lost", vni, w.Addr, less.Addr, all[0].Addr)
		}
	}
	for _, c := range all {
		if n := won[c.Addr]; n < 700 || n > 1300 {
			t.Errorf("%s has %d of 4000 VNIs", c.Addr, n)
		}
	}
	// worked out from RFC 8584 section 3.2, with Python's zlib.crc32
	if w := hrwWeight(ip("192.0.2.1"), mhTestESI, 10100); w != 539590058 {
		t.Errorf("weight %d, want %d", w, 539590058)
	}
}

// The example of RFC 9785 section 4.3: PE3 returns and does not take the role back, until
// PE2 is lost too.
func TestDFNonRevertive(t *testing.T) {
	seg := func(p uint16) mhSegPlan { return mhSegPlan{Alg: dfAlgPref, Pref: p, NonRev: true} }
	r := newMHRig(t, []string{vA, vB, vC}, map[string]mhSegPlan{vA: seg(100), vB: seg(200), vC: seg(300)})
	want := func(step, df string, announced ...string) {
		t.Helper()
		if d := r.df(); !slices.Equal(d, []string{df}) {
			t.Errorf("%s: DF %v, want %s", step, d, df)
		}
		for i, v := range []string{vA, vB, vC} {
			c := r.nodes[v].e.mh.self(r.nodes[v].e.mh.segs[0])
			if got := fmt.Sprint(c.Pref, " ", c.DP); i < len(announced) && announced[i] != "" && got != announced[i] {
				t.Errorf("%s: %s announces %s, want %s", step, v, got, announced[i])
			}
		}
	}
	want("start", vC, "100 true", "200 true", "300 true")
	r.link(vC, "po1", false)
	want("PE3 lost", vB)
	r.link(vC, "po1", true)
	want("PE3 back", vB, "100 true", "200 true", "200 false")
	if s := r.nodes[vC].e.MHStatus().Segments[0]; s.ConfPref == nil || *s.ConfPref != 300 || s.VTEPs[0].Pref != 200 || !strings.Contains(s.VNIs[0].Why, "not preempted") {
		t.Errorf("status %+v", s)
	}
	r.link(vA, "po1", false)
	r.link(vA, "po1", true)
	want("PE1 back, which has nothing to take", vB, "100 true", "200 true", "200 false")
	r.link(vB, "po1", false)
	want("PE2 lost", vC, "100 true", "", "300 true")
	r.link(vB, "po1", true)
	want("PE2 back", vC, "100 true", "200 true", "300 true")
	// an administrative change does move it
	p := r.nodes[vC].e.mh.plan
	p.Segs = slices.Clone(p.Segs)
	p.Segs[0].Pref = 50
	r.nodes[vC].e.SetMH(p)
	r.sync()
	want("maintenance", vB)
}

// Whatever fails and returns in whatever order, all agree on one forwarder, and with
// non-revertive the return of a VTEP moves nothing.
func TestDFNonRevertiveRandom(t *testing.T) {
	rnd := rand.New(rand.NewSource(9))
	vs := []string{vA, vB, vC}
	for round := 0; round < 60; round++ {
		on := map[string]mhSegPlan{}
		alg := uint8(dfAlgPref + rnd.Intn(2))
		for _, v := range vs {
			on[v] = mhSegPlan{Alg: alg, Pref: uint16(100 + 100*rnd.Intn(3)), NonRev: true}
		}
		r := newMHRig(t, vs, on)
		up := map[string]bool{vA: true, vB: true, vC: true}
		for i := 0; i < 25; i++ {
			before := r.df()
			v := vs[rnd.Intn(3)]
			up[v] = !up[v]
			r.link(v, "po1", up[v])
			after := r.df()
			n := 0
			for _, u := range up {
				n += int(b2i(u))
			}
			if want := min(n, 1); len(after) != want {
				t.Fatalf("round %d step %d: %d VTEPs up, DF %v", round, i, n, after)
			}
			if up[v] && len(before) == 1 && !slices.Equal(before, after) {
				t.Fatalf("round %d step %d: the return of %s moved the role from %v to %v", round, i, v, before, after)
			}
		}
	}
}

// A VTEP that does not have the VNI is not elected for it.
func TestDFAccessDriven(t *testing.T) {
	for _, ac := range []bool{false, true} {
		seg := func(p uint16) mhSegPlan { return mhSegPlan{Alg: dfAlgPref, Pref: p, AC: ac} }
		r := newMHRig(t, []string{vA, vB}, map[string]mhSegPlan{vA: seg(100), vB: seg(200)})
		p := r.nodes[vB].e.mh.plan
		p.Segs = slices.Clone(p.Segs)
		p.Segs[0].Access = map[uint32]string{}
		r.nodes[vB].e.SetMH(p)
		r.sync()
		if d := r.df(); slices.Equal(d, []string{vA}) != ac {
			t.Errorf("access-driven %v: DF %v", ac, d)
		}
		p.Segs[0].Access = map[uint32]string{mhVNI: "po1"}
		r.nodes[vB].e.SetMH(p)
		r.sync()
		if d := r.df(); !slices.Equal(d, []string{vB}) {
			t.Errorf("access-driven %v: DF %v with the VNI on both", ac, d)
		}
	}
}

func TestIOSDFElection(t *testing.T) {
	text := strings.Replace(mhTestConfig, " df-election preference 50000\n",
		" redundancy single-active\n df-election algorithm lowest-preference\n df-election preference 50000\n df-election non-revertive\n df-election access-driven\n", 1)
	c, err := parseIOS(text)
	if err != nil {
		t.Fatal(err)
	}
	s := planMH(c).Segs[0]
	if s.Alg != dfAlgLowest || s.Pref != 50000 || !s.NonRev || !s.AC || !s.Single || s.LACPMAC != "" || !slices.Equal(s.SubVLANs, []uint16{200}) {
		t.Errorf("%+v", s)
	}
	out := renderIOS(c)
	if again, err := parseIOS(out); err != nil || renderIOS(again) != out || !strings.Contains(out, " df-election non-revertive\n df-election access-driven\n") {
		t.Errorf("round trip (%v):\n%s", err, out)
	}
	c.EVPN.Segments[0].DFAlgorithm = "dice"
	if err := c.validateMH(); err == nil {
		t.Error("an unknown algorithm was accepted")
	}
}
