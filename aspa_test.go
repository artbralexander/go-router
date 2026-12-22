package main

import (
	"encoding/json"
	"math/rand"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
)

// letters turns "FCA" into the AS path F C A, nearest AS first.
func letters(s string) (out []uint32) {
	for _, r := range s {
		out = append(out, 65000+uint32(r-'A')+1)
	}
	return out
}

func letterTable(rows ...string) aspaTable { // "ACD": A's providers are C and D; "G" alone: AS 0
	t := aspaTable{}
	for _, r := range rows {
		l := letters(r)
		if ps := l[1:]; len(ps) > 0 {
			slices.Sort(ps)
			t[l[0]] = ps
		} else {
			t[l[0]] = []uint32{0}
		}
	}
	return t
}

func seq(as ...uint32) []asSegment { return []asSegment{{asSequence, as}} }

// The worked examples the authors of the draft publish with it (ASPA path verification
// examples, IETF SIDROPS), with the ramp lengths of each.
func TestASPADraftExamples(t *testing.T) {
	one := letterTable("ACD", "BE", "CF", "DFG", "G")
	three := letterTable("H", "K", "LK", "P", "Q", "RQ", "SR")
	for _, c := range []struct {
		t                              aspaTable
		path, role                     string
		maxUp, minUp, maxDown, minDown int
		want                           string
	}{
		{one, "FCA", rolePeer, 3, 3, 0, 0, aspaValid},
		{one, "DCA", rolePeer, 2, 2, 0, 0, aspaInvalid},
		{one, "DFCA", rolePeer, 4, 3, 0, 0, aspaUnknown},
		{one, "DEB", rolePeer, 3, 2, 0, 0, aspaUnknown},
		{one, "ADEB", rolePeer, 3, 2, 0, 0, aspaInvalid},
		{one, "ADGEB", rolePeer, 3, 2, 0, 0, aspaInvalid},
		{one, "ACF", rolePeer, 2, 1, 0, 0, aspaInvalid},
		{one, "ACFG", rolePeer, 1, 1, 0, 0, aspaInvalid},
		{one, "EB", rolePeer, 2, 2, 0, 0, aspaValid},

		{one, "EGFCA", roleCustomer, 4, 3, 2, 1, aspaUnknown},
		{one, "EGDA", roleCustomer, 3, 3, 2, 1, aspaValid},
		{one, "EDCA", roleCustomer, 2, 2, 2, 1, aspaUnknown},
		{one, "EGDCA", roleCustomer, 2, 2, 2, 1, aspaInvalid},
		{one, "CFDG", roleCustomer, 1, 1, 4, 2, aspaUnknown},
		{one, "DGEB", roleCustomer, 3, 2, 2, 2, aspaValid},
		{one, "CDGEB", roleCustomer, 3, 2, 1, 1, aspaInvalid},
		{one, "FCA", roleCustomer, 3, 3, 2, 1, aspaValid},
		{one, "EA", roleCustomer, 1, 1, 2, 1, aspaValid},
		{one, "ECA", roleCustomer, 2, 2, 2, 1, aspaValid},

		{three, "JH", rolePeer, 1, 1, 0, 0, aspaInvalid},
		{three, "KJH", roleCustomer, 1, 1, 1, 1, aspaInvalid},
		{three, "QP", rolePeer, 1, 1, 0, 0, aspaInvalid},
		{three, "QP", roleCustomer, 1, 1, 1, 1, aspaValid},
		{three, "RQP", roleCustomer, 1, 1, 2, 2, aspaValid},
	} {
		p := letters(c.path)
		got := c.t.verify(seq(p...), p[0], c.role)
		if want := (aspaVerdict{c.want, "", len(p), c.maxUp, c.minUp, c.maxDown, c.minDown}); got != want {
			t.Errorf("%s as %s: %+v, want %+v", c.path, c.role, got, want)
		}
		// every role that uses the upstream procedure gives the same answer
		if c.role == rolePeer {
			for _, r := range []string{roleProvider, roleRS, roleRSClient} {
				if got := c.t.verify(seq(p...), p[0], r).State; got != c.want {
					t.Errorf("%s as %s: %s", c.path, r, got)
				}
			}
		}
		// prepending changes nothing
		var pre []uint32
		for i, x := range p {
			for n := 0; n <= i%3; n++ {
				pre = append(pre, x)
			}
		}
		if got := c.t.verify(seq(pre...), p[0], c.role); got.State != c.want || got.Length != len(p) {
			t.Errorf("%s prepended: %+v", c.path, got)
		}
	}
}

func TestASPASpecialPaths(t *testing.T) {
	tb := letterTable("ACD", "CF")
	a, c, f := uint32(65001), uint32(65003), uint32(65006)
	for _, x := range []struct {
		name     string
		segs     []asSegment
		neighbor uint32
		role     string
		want     string
		reason   string
	}{
		{"empty", nil, c, roleProvider, aspaInvalid, "empty"},
		{"empty segment", seq(), c, roleProvider, aspaInvalid, "empty"},
		{"origin is the neighbor", seq(c), c, roleProvider, aspaValid, ""},
		{"first AS is another", seq(c, a), f, roleProvider, aspaInvalid, "first AS"},
		{"transparent route server", seq(c, a), f, roleRSClient, aspaValid, ""},
		{"route server's own first AS check", seq(c, a), f, roleRS, aspaInvalid, "first AS"},
		{"AS_SET at the origin", []asSegment{{asSequence, []uint32{c, a}}, {asSet, []uint32{1, 2}}}, c, roleProvider, aspaInvalid, "AS_SET"},
		{"AS_SET from a provider", []asSegment{{asSequence, []uint32{c}}, {asSet, []uint32{a}}}, c, roleCustomer, aspaInvalid, "AS_SET"},
		{"confederation segment", []asSegment{{3, []uint32{65100}}, {asSequence, []uint32{c, a}}}, c, roleProvider, aspaInvalid, "confederation"},
		{"two sequences", []asSegment{{asSequence, []uint32{f, c}}, {asSequence, []uint32{c, a}}}, f, roleProvider, aspaValid, ""},
		// a neighbor with 2-byte AS numbers that lost the AS4_PATH: AS_TRANS is an AS like any other
		{"AS_TRANS with no record", seq(c, 23456), c, roleProvider, aspaUnknown, ""},
		{"AS_TRANS as provider", seq(23456, a), 23456, roleProvider, aspaInvalid, ""},
	} {
		v := tb.verify(x.segs, x.neighbor, x.role)
		if v.State != x.want || !strings.Contains(v.Reason, x.reason) || x.reason == "" && v.Reason != "" {
			t.Errorf("%s: %+v", x.name, v)
		}
		if e := tb.explain(x.segs, x.neighbor, x.role); e.State != x.want || e.Reason == "" {
			t.Errorf("%s: explained as %+v", x.name, e)
		}
	}
	if tb := (aspaTable{a: {0}}); tb.authorized(a, 0) != authNot {
		t.Error("AS 0 is nobody's provider")
	}
}

// slowVerify follows the text of sections 5.5 and 5.6 word for word: the ramps as the
// draft defines them, looked for from the start of every hop.
func slowVerify(t aspaTable, p []uint32, down bool) string {
	n := len(p)
	as := func(i int) uint32 { return p[n-i] } // AS(1) is the origin
	ramp := func(hop func(i int) aspaAuth, stop func(aspaAuth) bool) int {
		for i := 1; i < n; i++ {
			if stop(hop(i)) {
				return i
			}
		}
		return n
	}
	up := func(i int) aspaAuth { return t.authorized(as(i), as(i+1)) }
	dn := func(i int) aspaAuth { return t.authorized(as(n-i+1), as(n-i)) }
	no := func(a aspaAuth) bool { return a == authNot }
	unsure := func(a aspaAuth) bool { return a != authProvider }
	maxs, mins := ramp(up, no), ramp(up, unsure)
	if down {
		maxs, mins = maxs+ramp(dn, no), mins+ramp(dn, unsure)
	}
	if maxs < n {
		return aspaInvalid
	}
	if mins < n {
		return aspaUnknown
	}
	return aspaValid
}

func TestASPAVerifyRandom(t *testing.T) {
	r := rand.New(rand.NewSource(1))
	count := map[string]int{}
	for i := 0; i < 200000; i++ {
		tb := aspaTable{}
		for c := uint32(1); c <= 6; c++ {
			var ps []uint32
			for p := uint32(1); p <= 6; p++ {
				if p != c && r.Intn(3) > 0 {
					ps = append(ps, p)
				}
			}
			switch r.Intn(4) {
			case 0:
			case 1:
				tb[c] = []uint32{0}
			default:
				if len(ps) > 0 {
					tb[c] = ps
				}
			}
		}
		var p []uint32
		for n := 1 + r.Intn(6); len(p) < n; {
			if x := 1 + uint32(r.Intn(6)); len(p) == 0 || p[len(p)-1] != x {
				p = append(p, x)
			}
		}
		for _, role := range []string{rolePeer, roleCustomer} {
			want := slowVerify(tb, p, role == roleCustomer)
			count[role+want]++
			if got := tb.verify(seq(p...), p[0], role); got.State != want {
				t.Fatalf("%v %v as %s: %+v, want %s", tb, p, role, got, want)
			}
			if e := tb.explain(seq(p...), p[0], role); e.State != want || e.Reason == "" {
				t.Fatalf("%+v", e)
			}
		}
	}
	if len(count) != 6 {
		t.Fatal("not every result came up", count)
	}
}

func TestASPAUnion(t *testing.T) {
	a := aspaTable{1: {0}, 2: {5, 7}, 3: {9}}
	b := aspaTable{1: {4}, 2: {6, 7}, 4: {0}}
	got := aspaUnion([]aspaTable{a, b, {4: {0}}})
	if want := (aspaTable{1: {4}, 2: {5, 6, 7}, 3: {9}, 4: {0}}); !reflect.DeepEqual(got, want) {
		t.Fatal(got)
	}
	if !reflect.DeepEqual(a, aspaTable{1: {0}, 2: {5, 7}, 3: {9}}) || !reflect.DeepEqual(b, aspaTable{1: {4}, 2: {6, 7}, 4: {0}}) {
		t.Fatal("a table in use was changed")
	}
	if aspaUnion(nil) != nil {
		t.Fatal("no cache, no records")
	}
}

// ---------------------------------------------------------------- in BGP

const aspaFrom = 65002 // policyBGP's external neighbor

func pathAttrsOf(as ...uint32) *pathAttrs {
	return &pathAttrs{Origin: originIGP, ASPath: seq(as...), NextHop: ip("10.0.0.2")}
}

// aspaOf is the state of the only path of a prefix, "-" without a path.
func aspaOf(b *BGP, p string) string {
	b.mu.Lock()
	defer b.mu.Unlock()
	if d := b.dests[prefixNLRI(pfx(p))]; d != nil && len(d.paths) > 0 {
		return d.paths[0].aspa
	}
	return "-"
}

func TestASPAImport(t *testing.T) {
	b, se, si := softBGP(t, &PolicyConfig{}, NeighborConfig{LocalRole: roleProvider})
	tb := aspaTable{100: {aspaFrom}, 200: {300}}
	feed := func(s *session, p string, as ...uint32) {
		b.handleUpdate(s, &bgpUpdateMsg{Attrs: pathAttrsOf(as...), NLRI: []netip.Prefix{pfx(p)}})
	}
	check := func(what string, want map[string]string) {
		t.Helper()
		for p, w := range want {
			if got := aspaOf(b, p); got != w {
				t.Errorf("%s: %s is %q, want %q", what, p, got, w)
			}
		}
	}
	good, leaked, open := "10.1.0.0/16", "10.2.0.0/16", "10.3.0.0/16"
	feed(se, good, aspaFrom, 100)
	b.installRPKI(nil, tb)
	check("off", map[string]string{good: ""})

	b.cfg.ASPAValidate = true
	feed(se, good, aspaFrom, 100)
	feed(se, leaked, aspaFrom, 200)
	feed(se, open, aspaFrom, 400)
	feed(si, "10.4.0.0/16", 200, 100)
	want := map[string]string{good: aspaValid, leaked: aspaInvalid, open: aspaUnknown, "10.4.0.0/16": ""}
	check("validating only marks", want)
	if len(se.rovIn) != 3 {
		t.Fatal("received routes kept", len(se.rovIn))
	}

	// new records: the routes they concern change, the others are left alone
	b.mu.Lock()
	before := b.dests[prefixNLRI(pfx(good))].best
	b.mu.Unlock()
	queued(se)
	b.installRPKI(nil, aspaTable{100: {aspaFrom}, 200: {aspaFrom}, 400: {0}})
	check("new records", map[string]string{good: aspaValid, leaked: aspaValid, open: aspaInvalid})
	b.mu.Lock()
	if b.dests[prefixNLRI(pfx(good))].best != before {
		t.Error("a route whose state is the same was imported again")
	}
	b.mu.Unlock()
	if types, _ := queued(se); slices.Contains(types, bgpRouteRefresh) {
		t.Error("new records need no route refresh")
	}

	// reject-invalid: gone, but kept to come back
	b.cfg.ASPARejectInvalid = true
	b.reimport()
	check("reject", map[string]string{good: aspaValid, leaked: aspaValid})
	b.installRPKI(nil, tb)
	check("reject", map[string]string{good: aspaValid, leaked: "-", open: aspaUnknown})
	st, err := b.ASPAStatus(url.Values{"prefix": {leaked}})
	if err != nil || len(st.Routes) != 1 || st.Routes[0].Used || st.Routes[0].State != aspaInvalid ||
		!strings.Contains(st.Routes[0].Reason, "AS 200 does not list AS 65002 as a provider") {
		t.Fatalf("%v %+v", err, st)
	}
	if st.Paths[aspaValid] != 1 || st.Paths[aspaInvalid] != 1 || st.Paths[aspaUnknown] != 1 {
		t.Fatalf("%+v", st.Paths)
	}
	if l := b.Leaks(); len(l) != 1 || l[0].Prefix != leaked {
		t.Fatalf("%+v", l)
	}
	b.installRPKI(nil, nil)
	check("no records", map[string]string{good: aspaUnknown, leaked: aspaUnknown, open: aspaUnknown})
	b.handleUpdate(se, &bgpUpdateMsg{Withdrawn: []netip.Prefix{pfx(good), pfx(leaked), pfx(open)}})
	if len(se.rovIn) != 0 {
		t.Fatal("withdrawn routes are still kept", se.rovIn)
	}
}

// The origin validation and the path validation refuse independently.
func TestASPAWithOriginValidation(t *testing.T) {
	b, se, _ := softBGP(t, &PolicyConfig{}, NeighborConfig{LocalRole: roleProvider})
	b.cfg.RPKICache, b.cfg.RejectInvalid, b.cfg.ASPAValidate = "192.0.2.1:323", true, true
	b.installRPKI(roaTable{pfx("10.1.0.0/16"): {{999, 16}}}, aspaTable{100: {0}})
	for _, p := range []string{"10.1.0.0/16", "10.2.0.0/16"} {
		b.handleUpdate(se, &bgpUpdateMsg{Attrs: pathAttrsOf(aspaFrom, 100), NLRI: []netip.Prefix{pfx(p)}})
	}
	if aspaOf(b, "10.1.0.0/16") != "-" || aspaOf(b, "10.2.0.0/16") != aspaInvalid {
		t.Fatal(aspaOf(b, "10.1.0.0/16"), aspaOf(b, "10.2.0.0/16"))
	}
}

func TestASPAWithoutRole(t *testing.T) {
	b, se, _ := softBGP(t, &PolicyConfig{}, NeighborConfig{})
	b.cfg.ASPARejectInvalid = true
	b.aspas = aspaTable{100: {0}}
	b.handleUpdate(se, &bgpUpdateMsg{Attrs: pathAttrsOf(aspaFrom, 100), NLRI: []netip.Prefix{pfx("10.1.0.0/16")}})
	if got := aspaOf(b, "10.1.0.0/16"); got != "" {
		t.Fatal(got)
	}
	st, _ := b.ASPAStatus(url.Values{"prefix": {"10.1.0.0/16"}})
	if !slices.Equal(st.NoRole, []string{"10.0.0.2"}) || len(st.Routes) != 1 || !strings.Contains(st.Routes[0].Reason, "no local-role") || !st.Routes[0].Used {
		t.Fatalf("%+v", st)
	}
}

// local-as: the path checked is the one received, without our own AS in front.
func TestASPALocalAS(t *testing.T) {
	b, se, _ := softBGP(t, &PolicyConfig{}, NeighborConfig{LocalRole: roleProvider, LocalAS: 65099})
	b.cfg.ASPAValidate = true
	b.aspas = aspaTable{100: {aspaFrom}, aspaFrom: {0}}
	b.handleUpdate(se, &bgpUpdateMsg{Attrs: pathAttrsOf(aspaFrom, 100), NLRI: []netip.Prefix{pfx("10.1.0.0/16")}})
	if got := aspaOf(b, "10.1.0.0/16"); got != aspaValid {
		t.Fatal(got)
	}
	b.mu.Lock()
	path := b.dests[prefixNLRI(pfx("10.1.0.0/16"))].best.Attrs.asPathString()
	b.mu.Unlock()
	if path != "65099 65002 100" {
		t.Fatal("this test needs local-as to prepend", path)
	}
}

// A path of a neighbor with 2-byte AS numbers is checked after AS4_PATH was merged.
func TestASPATwoByteNeighbor(t *testing.T) {
	b, se, _ := softBGP(t, &PolicyConfig{}, NeighborConfig{LocalRole: roleProvider})
	b.cfg.ASPAValidate = true
	b.aspas = aspaTable{4200000001: {aspaFrom}}
	raw := encodeUpdate(&bgpUpdateMsg{Attrs: pathAttrsOf(aspaFrom, 4200000001), NLRI: []netip.Prefix{pfx("10.1.0.0/16")}}, false)
	u, err := decodeUpdate(raw[bgpHeaderLen:], false)
	if err != nil {
		t.Fatal(err)
	}
	b.handleUpdate(se, u)
	if got := aspaOf(b, "10.1.0.0/16"); got != aspaValid {
		t.Fatal(got, u.Attrs.asPathString())
	}
}

func TestRouteMapMatchValidation(t *testing.T) {
	c, err := parseIOS(`router-id 1.1.1.1
router bgp 65000
 bgp rpki server tcp 192.0.2.1 port 323
 bgp rpki aspa validate
 neighbor 10.0.0.2 remote-as 65002
 neighbor 10.0.0.2 local-role provider
 neighbor 10.0.0.2 route-map IN in
!
route-map IN deny 10
 match aspa invalid
!
route-map IN permit 20
 match rpki valid
 match aspa valid
 set local-preference 200
!
route-map IN permit 30
 match rpki not-found
 match aspa unknown
 set local-preference 50
!
end
`)
	if err != nil {
		t.Fatal(err)
	}
	text := renderIOS(c)
	wantLines(t, text, " match aspa invalid\n", " match rpki valid\n match aspa valid\n", " match rpki not-found\n", " bgp rpki aspa validate\n", " neighbor 10.0.0.2 local-role provider\n")
	if d, err := parseIOS(text); err != nil || !reflect.DeepEqual(c, d) {
		t.Fatal(err, text)
	}

	b, se, si := softBGP(t, c.Policy, NeighborConfig{RouteMapIn: "IN", LocalRole: roleProvider})
	b.cfg.RPKIServers, b.cfg.ASPAValidate = c.BGP.RPKIServers, true
	b.installRPKI(roaTable{pfx("10.1.0.0/16"): {{100, 16}}}, aspaTable{100: {aspaFrom}, 200: {0}})
	feed := func(p string, as ...uint32) {
		b.handleUpdate(se, &bgpUpdateMsg{Attrs: pathAttrsOf(as...), NLRI: []netip.Prefix{pfx(p)}})
	}
	feed("10.1.0.0/16", aspaFrom, 100)
	feed("10.2.0.0/16", aspaFrom, 300)
	feed("10.3.0.0/16", aspaFrom, 200) // invalid
	feed("10.4.0.0/16", aspaFrom, 100) // valid, not-found: no entry
	lp := func(p string) uint32 {
		b.mu.Lock()
		defer b.mu.Unlock()
		if d := b.dests[prefixNLRI(pfx(p))]; d != nil {
			return d.best.Attrs.LocalPref
		}
		return 0
	}
	if lp("10.1.0.0/16") != 200 || lp("10.2.0.0/16") != 50 || lp("10.3.0.0/16") != 0 || lp("10.4.0.0/16") != 0 {
		t.Fatal(lp("10.1.0.0/16"), lp("10.2.0.0/16"), lp("10.3.0.0/16"), lp("10.4.0.0/16"))
	}
	// the data changes: the route-map decides again
	b.installRPKI(roaTable{pfx("10.1.0.0/16"): {{100, 16}}}, aspaTable{100: {0}, 200: {aspaFrom}, 300: {0}})
	if lp("10.1.0.0/16") != 0 || lp("10.2.0.0/16") != 0 || lp("10.3.0.0/16") != 0 {
		t.Fatal("after the change", lp("10.1.0.0/16"), lp("10.2.0.0/16"))
	}
	// outbound: the state is that of the path being sent
	b.pol = mustPolicy(t, &PolicyConfig{RouteMaps: map[string][]RouteMapEntry{"OUT": {{Seq: 10, Action: "permit", Match: RouteMapMatch{ASPA: aspaValid}}}}})
	si.peer.cfg.RouteMapOut = "OUT"
	p := &bgpPath{NLRI: prefixNLRI(pfx("10.9.0.0/16")), Attrs: pathAttrsOf(aspaFrom), src: se}
	if b.exportPolicy(si, p, p.Attrs.clone()) != nil {
		t.Error("a path that was not validated matched")
	}
	if p.aspa = aspaValid; b.exportPolicy(si, p, p.Attrs.clone()) == nil {
		t.Error("a valid path did not match")
	}
	for _, bad := range []RouteMapMatch{{ASPA: "not-found"}, {RPKI: "unknown"}} {
		if _, err := compilePolicy(&PolicyConfig{RouteMaps: map[string][]RouteMapEntry{"X": {{Seq: 10, Action: "permit", Match: bad}}}}, 1); err == nil {
			t.Errorf("accepted %+v", bad)
		}
	}
}

// Turning validation on, to rejecting, and off again changes the routes, not the session.
func TestASPAReconfigureInPlace(t *testing.T) {
	b, se, _ := softBGP(t, &PolicyConfig{}, NeighborConfig{LocalRole: roleProvider, SoftReconfigIn: true})
	b.aspas = aspaTable{100: {0}}
	b.handleUpdate(se, &bgpUpdateMsg{Attrs: pathAttrsOf(aspaFrom, 100), NLRI: []netip.Prefix{pfx("10.1.0.0/16")}})
	for i, step := range []struct {
		validate, reject bool
		want             string
	}{{true, false, aspaInvalid}, {false, true, "-"}, {true, false, aspaInvalid}, {false, false, ""}} {
		cfg := *b.cfg
		cfg.ASPAValidate, cfg.ASPARejectInvalid = step.validate, step.reject
		if bgpFixed(&cfg) != bgpFixed(b.cfg) {
			t.Fatal("the change needs a restart of BGP")
		}
		if err := b.reconfigure(&cfg, b.pol, false); err != nil {
			t.Fatal(err)
		}
		if got := aspaOf(b, "10.1.0.0/16"); got != step.want {
			t.Errorf("step %d: %q, want %q", i, got, step.want)
		}
		if se.peer.est != se || len(b.sessions) != 2 {
			t.Fatal("session reset")
		}
	}
	// without stored routes, the neighbor is asked for them
	se.adjIn, se.peer.cfg.SoftReconfigIn, se.refresh = nil, false, true
	queued(se)
	b.reimport()
	if types, _ := queued(se); len(types) != 2 || types[0] != bgpRouteRefresh {
		t.Fatal("no route refresh", types)
	}
}

func TestASPAIOSNegate(t *testing.T) {
	e := newE2ERig(t, "router-id 1.1.1.1\nrouter bgp 65000\n neighbor 10.0.0.2 remote-as 65002\nend\n")
	e.mustApply(t, "router bgp 65000", "bgp rpki aspa validate", "bgp rpki aspa reject-invalid", "neighbor 10.0.0.2 local-role customer strict-mode", "end")
	c := e.r.config().BGP
	if !c.ASPAValidate || !c.ASPARejectInvalid || c.Neighbors[0].LocalRole != roleCustomer || !c.Neighbors[0].LocalRoleStrict {
		t.Fatalf("%+v", c)
	}
	e.mustApply(t, "router bgp 65000", "neighbor 10.0.0.2 local-role peer", "no bgp rpki aspa reject-invalid", "end")
	c = e.r.config().BGP
	if !c.ASPAValidate || c.ASPARejectInvalid || c.Neighbors[0].LocalRole != rolePeer || c.Neighbors[0].LocalRoleStrict {
		t.Fatalf("%+v", c)
	}
	e.mustApply(t, "router bgp 65000", "no neighbor 10.0.0.2 local-role", "no bgp rpki aspa validate", "end")
	c = e.r.config().BGP
	if c.aspaOn() || c.Neighbors[0].LocalRole != "" {
		t.Fatalf("%+v", c)
	}
}

func TestCLIShowASPA(t *testing.T) {
	b, se, _ := softBGP(t, &PolicyConfig{}, NeighborConfig{LocalRole: roleCustomer})
	b.cfg.ASPARejectInvalid = true
	b.aspas = aspaTable{100: {200, 300}, 200: {0}, aspaFrom: {0}}
	b.handleUpdate(se, &bgpUpdateMsg{Attrs: pathAttrsOf(aspaFrom, 400, 200, 100), NLRI: []netip.Prefix{pfx("10.1.0.0/16")}})
	mux := http.NewServeMux()
	registerASPAAPI(mux, func(http.ResponseWriter, *http.Request) *BGP { return b }, func(w http.ResponseWriter, v any) { json.NewEncoder(w).Encode(v) })
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	out := &strings.Builder{}
	c := &cliCtx{api: strings.TrimPrefix(srv.URL, "http://"), out: out, host: "r1", clock: func() time.Time { return testNow }}
	for cmd, lines := range map[string][]string{
		"show ip bgp rpki aspa":              {"invalid paths are not used", "ASPA records in use: 3", "0 valid, 1 invalid, 0 unknown"},
		"show ip bgp rpki aspa records":      {"100          200 300", "200          none (AS 0)"},
		"show ip bgp rpki aspa customer 100": {"100          200 300"},
		"show ip bgp rpki aspa customer 7":   {"% No ASPA record"},
		"show ip bgp rpki aspa route 10.1.0.0/16": {"10.1.0.0/16 from 10.0.0.2 (AS 65002), not used", "AS path: 65002 400 200 100",
			"ASPA: invalid (downstream procedure, our role: customer)",
			"the climb from the origin ends at AS 200 (AS 400 is not its provider) and the descent to us starts at AS 65002 (AS 400 is not its provider)",
			"up   AS 100 -> AS 200: authorized provider", "up   AS 200 -> AS 400: NOT an authorized provider", "down AS 65002 -> AS 400: NOT an authorized provider",
			"path length 4, up-ramp 2 to 2, down-ramp 1 to 1"},
		"show ip bgp rpki aspa route 10.9.0.0/16":         {"% No neighbor sent this prefix"},
		"show ip bgp rpki aspa path provider 300 100":     {"ASPA: valid (upstream", "every hop goes"},
		"show ip bgp rpki aspa path provider 300 100 500": {"ASPA: unknown", "no ASPA record: 500"},
		"show ip bgp rpki aspa path customer 300 500 100": {"ASPA: unknown", "no ASPA record: 300, 500"},
		"show ip bgp rpki aspa path provider 9 300 100":   {"ASPA: unknown", "no ASPA record: 300"},
		"show ip bgp rpki aspa path provider 1 x":         {"bad AS number"},
		"show ip bgp leaks":                               {"10.1.0.0/16 from 10.0.0.2"},
	} {
		wantLines(t, cliRun(t, c, out, cmd), lines...)
	}
	wantLines(t, cliRun(t, c, out, "show ip bgp rpki aspa path peer 500 100"), "ASPA: invalid",
		"AS 100 does not list AS 500 as a provider, so AS 500 did not get the route from a customer")
	for _, bad := range []string{"customer=x", "prefix=x", "path=1&role=x", "path=%20&role=peer"} {
		resp, err := http.Get(srv.URL + "/api/bgp/aspa?" + bad)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusBadRequest {
			t.Error(bad, resp.StatusCode)
		}
	}
}

// Validation of a full table: BGP_SCALE_N as in TestBGPFullTable.
func TestASPAFullTable(t *testing.T) {
	n := scaleN()
	const ases = 80000
	r := rand.New(rand.NewSource(3))
	table := func(seed int64) aspaTable {
		tb, r := aspaTable{}, rand.New(rand.NewSource(seed))
		for c := uint32(1000); c < 1000+ases; c++ {
			if r.Intn(2) == 0 {
				continue
			}
			var ps []uint32
			for i := 0; i < 3; i++ {
				ps = append(ps, 1000+uint32(r.Intn(ases)))
			}
			slices.Sort(ps)
			tb[c] = slices.Compact(ps)
		}
		return tb
	}
	run := func(validate bool) (load time.Duration, mem float64, b *BGP) {
		b, se, _ := softBGP(t, &PolicyConfig{}, NeighborConfig{LocalRole: roleCustomer})
		b.cfg.ASPAValidate = validate
		b.aspas = table(1)
		feed := genFeed(n, 0, aspaFrom, ip("10.0.0.2"), ip("2001:db8::2"), 1)
		base := heapMB()
		start := time.Now()
		for _, u := range feed.updates {
			b.handleUpdate(se, u)
		}
		load = time.Since(start)
		return load, heapMB() - base, b
	}
	offLoad, offMem, _ := run(false)
	onLoad, onMem, b := run(true)
	t.Logf("%d routes, %d ASPA records: load %v without, %v with validation; heap +%.0f MB without, +%.0f MB with", n, len(b.aspas), offLoad, onLoad, offMem, onMem)

	one := func(tb aspaTable) aspaTable { // one record changes
		out := aspaTable{}
		for k, v := range tb {
			out[k] = v
		}
		out[1000+uint32(r.Intn(ases))] = []uint32{0}
		return out
	}
	measure := func(what string, tb aspaTable) {
		b.mu.Lock()
		old := map[pathKey]string{}
		for s := range b.sessions {
			for k, v := range s.rovIn {
				old[k] = v.aspa
			}
		}
		b.mu.Unlock()
		start := time.Now()
		b.installRPKI(nil, tb)
		d := time.Since(start)
		changed := 0
		b.mu.Lock()
		defer b.mu.Unlock()
		for s := range b.sessions {
			for k, v := range s.rovIn {
				if v.aspa != old[k] {
					changed++
				}
				if want := tb.verify(v.attrs.ASPath, aspaFrom, roleCustomer).State; v.aspa != want {
					t.Fatalf("%v: %s, want %s", k, v.aspa, want)
				}
			}
		}
		t.Logf("revalidation, %s: %v, %d routes changed state", what, d, changed)
	}
	measure("one record changed", one(b.aspas))
	measure("every record changed", table(2))
}
