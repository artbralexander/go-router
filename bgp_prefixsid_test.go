package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"math/rand"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"
)

// BGP prefix SIDs (RFC 8669): bgp_prefixsid.go.

func TestBGPPrefixSIDBytes(t *testing.T) {
	for _, x := range []struct {
		name string
		got  []byte
		want string
	}{
		{"label index", encodeLabelIndex(258), "01 0007 00 0000 00000102"},
		{"originator SRGB", encodeOriginatorSRGB(SRBlock{16000, 23999}), "03 0008 0000 003e80 001f40"},
	} {
		if h := hex.EncodeToString(x.got); h != strings.ReplaceAll(x.want, " ", "") {
			t.Errorf("%s: %s, want %s", x.name, h, x.want)
		}
	}
	a := &pathAttrs{PrefixSID: slices.Concat(encodeOriginatorSRGB(SRBlock{16000, 23999}, SRBlock{100, 199}), encodeLabelIndex(7))}
	if i, ok := a.labelIndex(); !ok || i != 7 || blockNames(a.originSRGB()) != "16000-23999,100-199" {
		t.Errorf("read back %d %v %v", i, ok, a.originSRGB())
	}
	a.setLabelIndex(9)
	if i, _ := a.labelIndex(); i != 9 || len(a.originSRGB()) != 2 {
		t.Errorf("set label-index: %x", a.PrefixSID)
	}
}

// TestBGPPrefixSIDErrors: RFC 8669 section 6 and RFC 7606. The routes and the session stay
// whatever is wrong with the attribute.
func TestBGPPrefixSIDErrors(t *testing.T) {
	index, srgb := encodeLabelIndex(5), encodeOriginatorSRGB(SRBlock{16000, 23999})
	unknown := []byte{200, 0, 2, 1, 2}
	srv6 := encodeSRv6L3(srv6Service{SID: ip("fc00:0:2::"), Behavior: sidEndDT46})
	n := nlri{Fam: famLU4, Prefix: pfx("192.0.2.9/32")}
	for _, x := range []struct {
		name string
		v    []byte
		keep []byte // nil: discarded
	}{
		{"label index", index, index},
		{"with SRGB and what nobody knows", slices.Concat(index, srgb, unknown), slices.Concat(index, srgb, unknown)},
		{"with an SRv6 service", slices.Concat(index, srv6), slices.Concat(index, srv6)},
		{"the first of two counts", slices.Concat(index, encodeLabelIndex(6), srgb, encodeOriginatorSRGB(SRBlock{1, 2})), slices.Concat(index, srgb)},
		{"no label index", slices.Concat(srgb, unknown), nil},
		{"label index too short", []byte{1, 0, 6, 0, 0, 0, 0, 0, 5}, nil},
		{"label index too long", []byte{1, 0, 8, 0, 0, 0, 0, 0, 0, 5, 0}, nil},
		{"SRGB without a block", slices.Concat(index, []byte{3, 0, 2, 0, 0}), nil},
		{"SRGB with a part of a block", slices.Concat(index, []byte{3, 0, 9, 0, 0, 0, 0x3e, 0x80, 0, 0x1f, 0x40, 0}), nil},
		{"TLV longer than the attribute", slices.Concat(index, []byte{200, 0, 9, 1}), nil},
		{"broken TLV header", slices.Concat(index, []byte{200, 0}), nil},
	} {
		a := &pathAttrs{Origin: originIGP, NextHop: ip("10.0.0.2"), PrefixSID: x.v}
		raw := encodeMPUpdate(famLU4, a, []nlri{n}, nil, true, func(nlri) []byte { return mplsLabelField(30, true) })[bgpHeaderLen:]
		u, err := decodeUpdate(raw, true)
		if err != nil || u.Malformed != "" || len(u.MPReach.NLRI) != 1 {
			t.Errorf("%s: the routes are lost: %v %+v", x.name, err, u)
			continue
		}
		if !bytes.Equal(u.Attrs.PrefixSID, x.keep) || slices.Contains(u.Discarded, uint8(attrPrefixSID)) != (x.keep == nil) {
			t.Errorf("%s: kept %x, discarded %v", x.name, u.Attrs.PrefixSID, u.Discarded)
		}
	}
	// in another family a label index means nothing, so its length does not matter either
	a := &pathAttrs{Origin: originIGP, NextHop: ip("2001:db8::2"), PrefixSID: slices.Concat([]byte{1, 0, 1, 0}, srv6)}
	vpn := nlri{Fam: famVPNv6, Prefix: pfx("2001:db8:7::/48")}
	u, err := decodeUpdate(encodeMPUpdate(famVPNv6, a, []nlri{vpn}, nil, true, func(nlri) []byte { return mplsLabelField(5, true) })[bgpHeaderLen:], true)
	if err != nil || len(u.Discarded) != 0 || !bytes.Equal(u.Attrs.PrefixSID, a.PrefixSID) {
		t.Errorf("VPN route: %v %+v", err, u)
	}
}

// ---------------------------------------------------------------- a router

// sidRig is labelRig for labeled unicast, with segment routing on in both families.
type sidRig struct {
	t       *testing.T
	b       *BGP
	a, c, i *session // eBGP, eBGP, iBGP
	sr      *SR
	lfib    *srLFIB
	dyn     *recLFIB
	table   *bgpLFIB
	got     map[*session]map[nlri]sentRoute
	attr    map[*session]map[nlri][]byte // the prefix SID attribute each route was last sent with
}

func newSIDRig(t *testing.T, change func(c *BGPConfig)) *sidRig {
	b, sa, sb, si := labelRig(t, famLU4, famLU6, famIPv4, famIPv6)
	r := &sidRig{t: t, b: b, a: sa, c: sb, i: si, got: map[*session]map[nlri]sentRoute{}, attr: map[*session]map[nlri][]byte{}, dyn: &recLFIB{m: map[uint32][]lfibPath{}}}
	for _, s := range []*session{sa, sb, si} {
		s.peer.cfg.SendLabel = map[string]string{"ipv4": "send-label", "ipv6": "send-label"}
		s.peer.cfg.NextHopSelf = true
		s.as4, s.local6 = true, netip.AddrFrom16(s.local4.As16())
		r.got[s], r.attr[s] = map[nlri]sentRoute{}, map[nlri][]byte{}
	}
	b.cfg.AFOptions = map[string]BGPAFOptions{"ipv4": {SegmentRoutingMPLS: true}, "ipv6": {SegmentRoutingMPLS: true}}
	if change != nil {
		change(b.cfg)
	}
	r.sr, r.lfib, _ = testSR(b.mrib)
	r.sr.bgpOn.Store(true)
	b.sr = r.sr
	r.table = newBGPLFIB(b.mrib, r.dyn)
	r.table.sr = r.sr
	r.sr.configure(testSRParams(), nil, nil)
	return r
}

func (r *sidRig) trust(ss ...*session) {
	for _, s := range ss {
		s.peer.cfg.AFOptions = map[string]NeighborAFOptions{"ipv4": {PrefixSID: "enable"}, "ipv6": {PrefixSID: "enable"}}
	}
}

func sidAttrs(from *session, tlvs ...[]byte) *pathAttrs {
	a := &pathAttrs{Origin: originIGP, NextHop: from.peer.addr, PrefixSID: slices.Concat(tlvs...)}
	if !from.peer.ibgp {
		a.ASPath = []asSegment{{asSequence, []uint32{from.peer.cfg.RemoteAS}}}
	}
	return a
}

func (r *sidRig) learn(from *session, p string, label uint32, tlvs ...[]byte) {
	a := sidAttrs(from, tlvs...)
	n := prefixNLRI(pfx(p))
	if n.Fam == famIPv6 { // 6PE
		a.NextHop = netip.AddrFrom16(a.NextHop.As16())
	}
	r.b.addPath(from, n, a, mplsLabelField(label, true))
}

// settle does what the goroutines do, and reads what the neighbors were sent.
func (r *sidRig) settle() {
	r.t.Helper()
	select {
	case <-r.sr.bgpTell:
	default:
	}
	r.b.SIDReview()
	r.table.sync(r.b.LabelBindings())
	r.sr.mu.Lock()
	res := r.sr.res.Load()
	table := r.sr.withBGP(res, res.lfib)
	r.sr.mu.Unlock()
	r.sr.syncLFIB(table)
	r.sr.dpw.flush()
	for s, got := range r.got {
		s.qmu.Lock()
		q := slices.Clone(s.queue)
		s.qmu.Unlock()
		for _, raw := range q {
			if raw[18] != bgpUpdate {
				continue
			}
			u, err := decodeUpdate(raw[bgpHeaderLen:], true)
			if err != nil || len(u.Discarded) > 0 || u.Malformed != "" {
				r.t.Fatalf("%s was sent a bad message: %v %+v", s.peer.name(), err, u)
			}
			if u.MPReach != nil {
				for _, n := range u.MPReach.NLRI {
					n.Fam = n.Fam.ribFamily()
					r.attr[s][n] = u.Attrs.PrefixSID
				}
			}
			for _, p := range u.NLRI {
				r.attr[s][prefixNLRI(p)] = u.Attrs.PrefixSID
			}
		}
		sent(r.t, s, got)
	}
}

func (r *sidRig) sent(s *session, p string) (label uint32, tlvs []byte) {
	r.t.Helper()
	n := prefixNLRI(pfx(p))
	x, ok := r.got[s][n]
	if !ok {
		r.t.Fatalf("%s does not have %s", s.peer.name(), p)
	}
	return x.label, r.attr[s][n]
}

// forwards checks a label of the table that packets arrive with.
func (r *sidRig) forwards(label uint32, want string) {
	r.t.Helper()
	ps, ok := r.lfib.get(label)
	if !ok {
		ps, ok = r.dyn.m[label]
	}
	if got := outText(lfibEntry{Paths: ps}); !ok && want != "" || got != want {
		r.t.Errorf("label %d: %q (%v), want %q", label, got, ok, want)
	}
}

// TestBGPPrefixSIDTransit: a router on the way takes the label the index says, swaps it
// for the label the neighbor sent, and passes the attribute on as it came.
func TestBGPPrefixSIDTransit(t *testing.T) {
	for _, p := range []string{"10.255.0.9/32", "2001:db8:255::9/128"} {
		r := newSIDRig(t, nil)
		r.trust(r.a)
		tlvs := slices.Concat(encodeLabelIndex(9), encodeOriginatorSRGB(SRBlock{800000, 807999}), []byte{200, 0, 2, 1, 2})
		r.learn(r.a, p, 800009, tlvs)
		r.settle()
		if l, a := r.sent(r.i, p); l != 16009 || !bytes.Equal(a, tlvs) {
			t.Errorf("%s: the internal neighbor got label %d, attribute %x", p, l, a)
		}
		if l, a := r.sent(r.c, p); l != 16009 || len(a) != 0 {
			t.Errorf("%s: the external neighbor got label %d, attribute %x", p, l, a)
		}
		ps, _ := r.lfib.get(16009)
		if len(ps) != 1 || ps[0].NextHop.Unmap() != ip("192.0.2.2") || !slices.Equal(ps[0].Out, []uint32{800009}) {
			t.Errorf("%s: label 16009 forwards to %+v", p, ps)
		}
		if len(r.dyn.m) != 0 {
			t.Errorf("%s: a dynamic label too: %v", p, r.dyn.m)
		}
		// the neighbor's label changes, ours does not
		r.learn(r.a, p, labelImplicitNul, tlvs)
		r.settle()
		if ps, _ := r.lfib.get(16009); len(ps) != 1 || len(ps[0].Out) != 0 {
			t.Errorf("%s: after implicit null label 16009 forwards to %+v", p, ps)
		}
		r.b.withdrawPath(r.a, prefixNLRI(pfx(p)))
		r.settle()
		if _, ok := r.lfib.get(16009); ok || len(r.b.sids.of)+len(r.b.sids.byIdx) != 0 {
			t.Errorf("%s: left behind after the withdrawal: %+v", p, r.b.sids)
		}
	}
}

// TestBGPPrefixSIDTrust: RFC 8669 sections 5 and 8.
func TestBGPPrefixSIDTrust(t *testing.T) {
	const p = "10.255.0.9/32"
	for _, x := range []struct {
		name    string
		ext, in string // the option of the external neighbors and of the internal one
		from    string
		label   uint32 // 0: dynamic
		toI     bool   // the attribute goes to the internal neighbor (from a), or to c (from i)
	}{
		{"external by default", "", "", "a", 0, false},
		{"external accepted", "enable", "", "a", 16009, true},
		{"internal by default", "", "", "i", 16009, false},
		{"internal to an external one of the domain", "enable", "", "i", 16009, true},
		{"internal refused", "", "disable", "i", 0, false},
	} {
		r := newSIDRig(t, nil)
		for _, s := range []*session{r.a, r.c} {
			s.peer.cfg.AFOptions = map[string]NeighborAFOptions{"ipv4": {PrefixSID: x.ext}}
		}
		r.i.peer.cfg.AFOptions = map[string]NeighborAFOptions{"ipv4": {PrefixSID: x.in}}
		from, to := r.a, r.i
		if x.from == "i" {
			from, to = r.i, r.c
		}
		r.learn(from, p, 30, encodeLabelIndex(9))
		r.settle()
		l, a := r.sent(to, p)
		if x.label != 0 && l != x.label || x.label == 0 && l >= 16000 || (len(a) > 0) != x.toI {
			t.Errorf("%s: sent with label %d, attribute %x", x.name, l, a)
		}
		if from.sidIgnored != (x.label == 0) {
			t.Errorf("%s: noted as ignored: %v", x.name, from.sidIgnored)
		}
	}
}

// TestBGPPrefixSIDReflected: a route reflector out of the path changes neither the label
// nor the attribute, and works without segment routing.
func TestBGPPrefixSIDReflected(t *testing.T) {
	for _, on := range []bool{true, false} {
		r := newSIDRig(t, func(c *BGPConfig) {
			if !on {
				c.AFOptions = nil
			}
		})
		other := &session{peer: &Peer{bgp: r.b, addr: ip("203.0.113.9"), ibgp: true, cfg: NeighborConfig{Address: "203.0.113.9", RemoteAS: 64500, RRClient: true, SendLabel: map[string]string{"ipv4": "send-label"}}},
			local4: ip("203.0.113.1"), families: map[afiSafi]bool{famLU4: true}, adjOut: map[nlri]struct{}{}, qsig: make(chan struct{}, 1)}
		r.b.sessions[other] = struct{}{}
		r.got[other], r.attr[other] = map[nlri]sentRoute{}, map[nlri][]byte{}
		tlvs := slices.Concat([]byte{99, 0, 1, 7}, encodeLabelIndex(9), encodeOriginatorSRGB(SRBlock{17000, 17999}))
		r.learn(r.i, "10.255.0.9/32", 17009, tlvs)
		r.settle()
		if l, a := r.sent(other, "10.255.0.9/32"); l != 17009 || !bytes.Equal(a, tlvs) || r.got[other][prefixNLRI(pfx("10.255.0.9/32"))].nh != ip("203.0.113.2") {
			t.Errorf("segment routing %v: reflected with label %d, attribute %x", on, l, a)
		}
	}
}

// TestBGPPrefixSIDUnlabelled: the attribute is for labeled unicast only, both ways.
func TestBGPPrefixSIDUnlabelled(t *testing.T) {
	r := newSIDRig(t, nil)
	r.trust(r.a, r.c)
	r.c.peer.cfg.SendLabel = nil
	delete(r.c.families, famLU4)
	n := prefixNLRI(pfx("10.255.0.9/32"))
	r.learn(r.a, "10.255.0.9/32", 30, encodeLabelIndex(9), []byte{200, 0, 1, 1})
	r.settle()
	if a := r.attr[r.c][n]; !bytes.Equal(a, []byte{200, 0, 1, 1}) {
		t.Errorf("sent to an unlabelled neighbor: %x", a)
	}
	r.b.withdrawPath(r.a, n)
	r.b.addPath(r.c, n, sidAttrs(r.c, encodeLabelIndex(9)), nil)
	r.settle()
	if l, a := r.sent(r.a, "10.255.0.9/32"); l >= 16000 || len(a) != 0 {
		t.Errorf("an index of an unlabelled route is used: label %d, attribute %x", l, a)
	}
}

// TestBGPPrefixSIDConflicts: what cannot be used costs the stable label and nothing else,
// and the label comes back when the reason is gone.
func TestBGPPrefixSIDConflicts(t *testing.T) {
	r := newSIDRig(t, nil)
	r.trust(r.a)
	const p, q = "10.255.0.9/32", "10.255.0.8/32"
	dynamic := func(p string) {
		t.Helper()
		l, a := r.sent(r.i, p)
		if l >= 16000 || len(a) == 0 {
			t.Errorf("%s: label %d, attribute %x; want a dynamic label and the attribute", p, l, a)
		}
		r.forwards(l, outText(lfibEntry{Paths: r.dyn.m[l]}))
	}
	derived := func(p string, want uint32) {
		t.Helper()
		if l, _ := r.sent(r.i, p); l != want {
			t.Errorf("%s: label %d, want %d", p, l, want)
		}
	}
	r.learn(r.a, p, 30, encodeLabelIndex(8000)) // the block has 0-7999
	r.settle()
	dynamic(p)
	r.learn(r.a, p, 30, encodeLabelIndex(7999))
	r.settle()
	derived(p, 23999)

	r.learn(r.a, p, 30, encodeLabelIndex(9))
	r.learn(r.a, q, 31, encodeLabelIndex(9)) // two prefixes with one index: neither has it
	r.settle()
	dynamic(p)
	dynamic(q)
	if _, ok := r.lfib.get(16009); ok {
		t.Error("label 16009 is installed for one of two prefixes")
	}
	st := SRStatus{State: "enabled"}
	r.sr.addBGPSIDs(&st, r.b.SIDStatus())
	if len(st.SIDs) != 2 || len(st.Problems) != 2 || !strings.Contains(st.Problems[0], q+" index 9 of 192.0.2.2: "+p+" has it too") {
		t.Errorf("status %+v %q", st.SIDs, st.Problems)
	}
	r.learn(r.a, q, 31, encodeLabelIndex(8)) // solved
	r.settle()
	derived(p, 16009)
	derived(q, 16008)
	if len(r.dyn.m) != 0 || len(r.b.lbl.space.used) != 0 {
		t.Errorf("dynamic labels left: %v %v", r.dyn.m, r.b.lbl.space.used)
	}

	// an IGP comes with index 9 for another prefix: it wins, whatever its distance
	v := srTestView()
	v.Prefixes[pfx("192.0.2.77/32")] = &srPrefix{Paths: via("10.0.0.2"), Adverts: []srAdvert{srAd("r2", 9, 10)}}
	r.sr.publish("isis", v, nil)
	r.settle()
	dynamic(p)
	derived(q, 16008)
	if e := r.sr.lfib[16009]; e.FEC != pfx("192.0.2.77/32") {
		t.Errorf("label 16009 is for %s", e.FEC)
	}
	r.sr.publish("isis", nil, nil)
	r.settle()
	derived(p, 16009)
	r.forwards(16009, outText(lfibEntry{Paths: []lfibPath{{NextHop: ip("192.0.2.2"), Ifindex: 2, Out: []uint32{30}}}}))
}

// TestBGPPrefixSIDSameAsIGP: an IGP and BGP agree on the SID of a prefix: one label, and
// the IGP's entry.
func TestBGPPrefixSIDSameAsIGP(t *testing.T) {
	r := newSIDRig(t, nil)
	r.trust(r.a)
	v := srTestView()
	v.Prefixes[pfx("10.255.0.9/32")] = &srPrefix{Paths: via("10.0.0.2"), Adverts: []srAdvert{srAd("r2", 9, 10)}}
	r.sr.publish("isis", v, nil)
	r.learn(r.a, "10.255.0.9/32", 30, encodeLabelIndex(9))
	r.settle()
	if l, _ := r.sent(r.i, "10.255.0.9/32"); l != 16009 {
		t.Errorf("label %d", l)
	}
	if e := r.sr.lfib[16009]; e.Proto != "sr" {
		t.Errorf("label 16009: %+v", e)
	}
	r.sr.publish("isis", nil, nil)
	r.settle()
	if e := r.sr.lfib[16009]; e.Proto != "bgp" || len(e.Paths) != 1 {
		t.Errorf("label 16009 without the IGP: %+v", e)
	}
	// another index for the same prefix in BGP: both labels lead there
	r.sr.publish("isis", v, nil)
	r.learn(r.a, "10.255.0.9/32", 30, encodeLabelIndex(10))
	r.settle()
	if l, _ := r.sent(r.i, "10.255.0.9/32"); l != 16010 || r.sr.lfib[16009].Proto != "sr" || r.sr.lfib[16010].Proto != "bgp" {
		t.Errorf("label %d, %+v", l, r.sr.lfib)
	}
}

// TestBGPPrefixSIDOriginate: this router's own prefixes and those it takes from an IGP.
func TestBGPPrefixSIDOriginate(t *testing.T) {
	r := newSIDRig(t, nil)
	c := srLoopMap(map[string]uint32{"10.255.0.1/32": 1})
	r.sr.configure(compileSR(c), nil, nil)
	r.b.mrib.Set(&Route{Proto: "connected", Prefix: pfx("10.255.0.1/32"), Ifindex: 1})
	r.b.pol = mustPolicy(t, &PolicyConfig{RouteMaps: map[string][]RouteMapEntry{"IDX": {{Seq: 10, Action: "permit", Set: RouteMapSet{LabelIndex: u32(44)}}}}})
	own, far := prefixNLRI(pfx("10.255.0.1/32")), prefixNLRI(pfx("10.255.0.2/32"))
	r.b.originate(own, &pathAttrs{Origin: originIGP}, "")
	r.settle()
	want := slices.Concat(encodeLabelIndex(1), encodeOriginatorSRGB(srDefaultGlobal))
	if l, a := r.sent(r.i, "10.255.0.1/32"); l != labelImplicitNul || !bytes.Equal(a, want) {
		t.Errorf("own prefix: label %d, attribute %x, want %x", l, a, want)
	}
	if _, a := r.sent(r.c, "10.255.0.1/32"); len(a) != 0 {
		t.Errorf("own prefix sent out of the domain with %x", a)
	}
	if ps, _ := r.lfib.get(16001); len(ps) != 1 || ps[0].Ifindex != 1 || ps[0].NextHop.IsValid() {
		t.Errorf("label 16001 does not end here: %+v", ps)
	}
	if in := r.b.RIBStatus()[0].InLabel; in != "imp-null" {
		t.Errorf("in label %s", in)
	}

	r.b.originate(own, &pathAttrs{Origin: originIGP}, "IDX") // the route-map counts more than the map
	r.settle()
	if _, a := r.sent(r.i, "10.255.0.1/32"); !bytes.Equal(a, slices.Concat(encodeLabelIndex(44), encodeOriginatorSRGB(srDefaultGlobal))) {
		t.Errorf("with set label-index: %x", a)
	}
	if _, ok := r.lfib.get(16001); ok {
		t.Error("label 16001 is left")
	}
	// the index goes with the route-map
	r.b.originate(own, &pathAttrs{Origin: originIGP}, "")
	r.settle()
	if _, a := r.sent(r.i, "10.255.0.1/32"); !bytes.Equal(a, want) {
		t.Errorf("without the route-map again: %x", a)
	}

	// a prefix from an IGP: its SID, and a label that goes on there
	r.b.mrib.Set(&Route{Proto: "isis", Distance: 115, Prefix: far.Prefix, NextHop: ip("203.0.113.7"), Ifindex: 4})
	r.b.originate(far, &pathAttrs{Origin: originIncomplete}, "")
	r.settle()
	if l, a := r.sent(r.i, "10.255.0.2/32"); l >= 16000 || len(a) != 0 {
		t.Errorf("no SID in the IGP yet: label %d, attribute %x", l, a)
	}
	v := srTestView()
	v.Prefixes[far.Prefix] = &srPrefix{Paths: via("10.0.0.2"), Adverts: []srAdvert{srAd("r2", 2, 10)}}
	r.sr.publish("isis", v, nil)
	r.settle()
	if l, a := r.sent(r.i, "10.255.0.2/32"); l != 16002 || !bytes.Equal(a, slices.Concat(encodeLabelIndex(2), encodeOriginatorSRGB(srDefaultGlobal))) {
		t.Errorf("a prefix with the IGP's SID: label %d, attribute %x", l, a)
	}
	if e := r.sr.lfib[16002]; e.Proto != "sr" {
		t.Errorf("label 16002: %+v", e)
	}
}

// TestBGPPrefixSIDRemovedByConfig: segment routing in BGP, and as a whole, goes and comes
// while the routes stay.
func TestBGPPrefixSIDRemovedByConfig(t *testing.T) {
	r := newSIDRig(t, nil)
	r.trust(r.a)
	r.learn(r.a, "10.255.0.9/32", 30, encodeLabelIndex(9))
	label := func(want uint32) {
		t.Helper()
		r.settle()
		l, a := r.sent(r.i, "10.255.0.9/32")
		if want != 0 && l != want || want == 0 && l >= 16000 || len(a) == 0 {
			t.Errorf("label %d, attribute %x, want %d", l, a, want)
		}
		if ps, ok := r.lfib.get(16009); ok != (want == 16009) {
			t.Errorf("label 16009: %+v", ps)
		}
	}
	label(16009)
	set := func(on bool) {
		old := *r.b.cfg
		cfg := old
		cfg.AFOptions = nil
		if on {
			cfg.AFOptions = map[string]BGPAFOptions{"ipv4": {SegmentRoutingMPLS: true}}
		}
		r.b.mu.Lock()
		r.b.cfg = &cfg
		r.b.extrasChanged(&old, &cfg)
		r.b.mu.Unlock()
	}
	set(false)
	label(0)
	set(true)
	label(16009)
	r.sr.configure(nil, nil, nil)
	label(0)
	if s := r.b.RIBStatus()[0].PrefixSID; s == nil || !strings.Contains(s.Problem, "does not run") {
		t.Errorf("status %+v", s)
	}
	r.sr.configure(compileSR(&SRMPLSConfig{GlobalBlock: &SRBlock{17000, 17999}}), nil, nil)
	label(17009)
	r.b.ReleaseLabels()
	r.table.clear()
	if len(r.sr.bgp) != 0 || len(r.b.lbl.space.used) != 0 {
		t.Errorf("left when BGP stopped: %v %v", r.sr.bgp, r.b.lbl.space.used)
	}
}

// TestBGPPrefixSIDRandom: in any order of events, the labels are those of a router that
// learns the final routes in one go, but for the numbers of the dynamic ones.
func TestBGPPrefixSIDRandom(t *testing.T) {
	seed := time.Now().UnixNano()
	rng := rand.New(rand.NewSource(seed))
	prefixes := []string{"10.255.0.1/32", "10.255.0.2/32", "10.255.0.3/32", "2001:db8:255::1/128"}
	for round := 0; round < 60; round++ {
		r := newSIDRig(t, nil)
		r.trust(r.a, r.c)
		type key struct {
			s *session
			p string
		}
		state := map[key]int{} // index+1; 0: no attribute
		var igp uint32
		for step := 0; step < 25; step++ {
			switch k := (key{[]*session{r.a, r.c, r.i}[rng.Intn(3)], prefixes[rng.Intn(4)]}); rng.Intn(6) {
			case 0:
				r.b.withdrawPath(k.s, prefixNLRI(pfx(k.p)))
				delete(state, k)
			case 1:
				if igp = uint32(rng.Intn(4)); igp == 0 {
					r.sr.publish("isis", nil, nil)
				} else {
					v := srTestView()
					v.Prefixes[pfx("10.255.0.1/32")] = &srPrefix{Paths: via("10.0.0.2"), Adverts: []srAdvert{srAd("r2", igp, 10)}}
					r.sr.publish("isis", v, nil)
				}
			default:
				state[k] = rng.Intn(5)
				if state[k] == 0 {
					r.learn(k.s, k.p, 30)
				} else {
					r.learn(k.s, k.p, 30, encodeLabelIndex(uint32(state[k]-1)))
				}
			}
			if rng.Intn(3) == 0 {
				r.settle()
			}
		}
		r.settle()
		byIdx, best := map[uint32][]nlri{}, map[nlri]uint32{}
		for n, d := range r.b.dests {
			if i, ok := d.best.Attrs.labelIndex(); ok {
				byIdx[i], best[n] = append(byIdx[i], n), i
			}
		}
		for n, d := range r.b.dests {
			i, ok := best[n]
			want := ok && len(byIdx[i]) == 1 && !(igp == i && igp != 0 && n.Prefix != pfx("10.255.0.1/32"))
			for _, s := range []*session{r.a, r.c, r.i} {
				if d.best.src == s || s.peer.ibgp && d.best.src.peer.ibgp {
					continue
				}
				l, a := r.sent(s, n.Prefix.String())
				if want && l != 16000+i || !want && l >= 16000 || (len(a) > 0) != ok {
					t.Fatalf("seed %d: %s to %s with label %d, attribute %x; index %d (%v), usable %v, IGP %d", seed, n, s.peer.name(), l, a, i, ok, want, igp)
				}
				if ps, ok := r.lfib.get(l); want && !ok {
					t.Fatalf("seed %d: label %d of %s is not installed: %v", seed, l, n, ps)
				}
				if _, ok := r.dyn.m[l]; !want && !ok {
					t.Fatalf("seed %d: label %d of %s is not installed", seed, l, n)
				}
			}
		}
		used := 0
		for _, e := range r.b.LabelBindings() {
			if !e.SID {
				used++
			}
		}
		if used != len(r.b.lbl.space.used) || used != len(r.dyn.m) {
			t.Fatalf("seed %d: %d dynamic labels bound, %d held, %d installed", seed, used, len(r.b.lbl.space.used), len(r.dyn.m))
		}
	}
}

// TestBGPPrefixSIDRestart: the labels stay in the kernel at a planned stop, and what an
// earlier process left is deleted only when BGP has its routes back.
func TestBGPPrefixSIDRestart(t *testing.T) {
	r := newSIDRig(t, nil)
	r.trust(r.a)
	r.learn(r.a, "10.255.0.9/32", 30, encodeLabelIndex(9))
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); r.sr.Run(ctx) }()
	r.settle()
	eventually(t, 10*time.Second, "label 16009", func() bool { _, ok := r.lfib.get(16009); return ok })
	grExiting.Store(true)
	defer grExiting.Store(false)
	grKeep(&Config{BGP: &BGPConfig{GracefulRestart: true}})
	defer grKeptProtos.Store(nil)
	cancel()
	<-done
	r.sr.shut()
	r.table.clear()
	if _, ok := r.lfib.get(16009); !ok {
		t.Fatal("a graceful stop removes the label the neighbors go on using")
	}
	grExiting.Store(false)

	s, f, _ := testSR(newMainRIB(nil)) // the next process
	f.m[16009], f.m[16500] = nil, nil
	s.stray = func(SRBlock) ([]uint32, error) { return []uint32{16009, 16500}, nil }
	waits := true
	s.bgpOn.Store(true)
	s.bgpWaits = func() bool { return waits }
	s.configure(testSRParams(), nil, nil)
	s.started = time.Now().Add(-time.Minute)
	s.sweep()
	s.started = time.Now().Add(-10 * time.Minute)
	s.sweep()
	if s.swept {
		t.Fatal("swept before BGP had its routes")
	}
	waits = false
	s.setBGP(map[uint32]lfibEntry{16009: {Label: 16009, FEC: pfx("10.255.0.9/32"), Proto: "bgp", Paths: []lfibPath{{NextHop: ip("192.0.2.2"), Ifindex: 2}}}})
	s.mu.Lock()
	table := s.withBGP(s.res.Load(), s.res.Load().lfib)
	s.mu.Unlock()
	s.syncLFIB(table)
	eventually(t, 10*time.Second, "the sweep", func() bool { s.sweep(); return s.swept })
	s.dpw.flush()
	if _, ok := f.get(16009); !ok {
		t.Error("a label in use was swept")
	}
	if _, ok := f.get(16500); ok {
		t.Error("label 16500 of the earlier process is still there")
	}
}

// ---------------------------------------------------------------- configuration and show

const prefixSIDConfigText = `!
segment-routing mpls
 connected-prefix-sid-map
  address-family ipv4
   10.255.0.1/32 index 1 range 1
  exit-address-family
!
router bgp 64500
 bgp router-id 10.255.0.1
 neighbor FABRIC peer-group
 neighbor FABRIC remote-as 64501
 neighbor 192.0.2.2 peer-group FABRIC
 neighbor 203.0.113.2 remote-as 64500
 !
 address-family ipv4
  network 10.255.0.1 mask 255.255.255.255 route-map IDX
  segment-routing mpls
  neighbor FABRIC send-label
  neighbor FABRIC prefix-sid
  neighbor 192.0.2.2 activate
  neighbor 203.0.113.2 activate
  neighbor 203.0.113.2 send-label
  neighbor 203.0.113.2 prefix-sid disable
 exit-address-family
 !
 address-family ipv6
  segment-routing mpls
 exit-address-family
!
route-map IDX permit 10
 set label-index 0
!
`

func TestBGPPrefixSIDConfig(t *testing.T) {
	c, err := parseIOS(prefixSIDConfigText)
	if err != nil {
		t.Fatal(err)
	}
	text := renderIOS(c)
	for _, l := range []string{"  segment-routing mpls", "  neighbor FABRIC prefix-sid\n", "  neighbor 203.0.113.2 prefix-sid disable", " set label-index 0"} {
		if !strings.Contains(text, l) {
			t.Errorf("%q is not in the saved configuration:\n%s", l, text)
		}
	}
	if strings.Count(text, "  segment-routing mpls") != 2 {
		t.Errorf("not in both address families:\n%s", text)
	}
	again, err := parseIOS(text)
	if err != nil || !jsonEqual(c, again) {
		t.Errorf("not the same after saving and loading: %v\n%s", err, text)
	}
	if !c.bgpSR() || !c.srWanted() || !c.mplsKernelWanted() {
		t.Error("segment routing does not run for BGP alone")
	}
	for _, n := range c.BGP.Neighbors {
		p := &Peer{ibgp: n.RemoteAS == 64500, cfg: c.BGP.effective(n)}
		if p.sidDomain(famIPv4) != (n.Address == "192.0.2.2") {
			t.Errorf("neighbor %s in the domain: %v", n.Address, p.sidDomain(famIPv4))
		}
	}
	for _, bad := range []string{
		`{"router_id":"1.1.1.1","bgp":{"asn":64500,"af_options":{"ipv4-vpn":{"segment_routing_mpls":true}}}}`,
		`{"router_id":"1.1.1.1","bgp":{"asn":64500,"neighbors":[{"address":"192.0.2.2","remote_as":1,"af_options":{"ipv4":{"prefix_sid":"yes"}}}]}}`,
		`{"router_id":"1.1.1.1","bgp":{"asn":64500,"neighbors":[{"address":"192.0.2.2","remote_as":1,"af_options":{"ipv4-vpn":{"prefix_sid":"enable"}}}]}}`,
	} {
		if _, err := parseConfig([]byte(bad)); err == nil || !strings.Contains(err.Error(), "prefix") && !strings.Contains(err.Error(), "segment_routing") {
			t.Errorf("%s: %v", bad, err)
		}
	}
	if c, err := parseIOS("router-id 1.1.1.1\nrouter bgp 64500\n address-family ipv4\n  segment-routing mpls\n"); err != nil || c.srWanted() {
		t.Errorf("without the global segment-routing mpls: %v", err) // idle, not an error
	}
}

func TestBGPPrefixSIDShow(t *testing.T) {
	r := newSIDRig(t, nil)
	r.trust(r.a)
	r.learn(r.a, "10.255.0.9/32", 30, encodeLabelIndex(9), encodeOriginatorSRGB(SRBlock{17000, 17999}))
	r.learn(r.a, "10.255.0.8/32", 31, encodeLabelIndex(9000))
	r.settle()
	cl, _, _ := newVRFCLI(t)
	var buf bytes.Buffer
	cl.out = &buf
	st := r.sr.Status()
	r.sr.addBGPSIDs(&st, r.b.SIDStatus())
	b, _ := json.Marshal(st)
	var back SRStatus
	if err := json.Unmarshal(b, &back); err != nil {
		t.Fatal(err)
	}
	cl.showSRState(back)
	cl.srSIDTable(back, func(srSIDStatus) bool { return true })
	for _, x := range r.b.RIBStatus() {
		if x.PrefixSID == nil {
			t.Errorf("%s without its SID", x.Prefix)
			continue
		}
		buf.WriteString(strings.Join(x.PrefixSID.lines(), "\n") + "\n")
	}
	text := buf.String()
	for _, want := range []string{"BGP                        : 2 prefix SIDs", "BGP 192.0.2.2", "16009", "30 via ", "unused: outside the global block 16000-23999",
		"sr-label index 0x9 (9), local label 16009", "Originator SRGB: 17000-17999", "Label index not used: outside"} {
		if !strings.Contains(text, want) {
			t.Errorf("%q is missing in\n%s", want, text)
		}
	}
	if strings.Contains(text, "Nothing runs segment routing") {
		t.Error("BGP runs it")
	}
	t.Log("\n" + text)
}

// A route-map that gives a whole table one index: the conflict is told once for all, and the
// last prefix that keeps the index gets its label.
func TestBGPPrefixSIDOneIndexForMany(t *testing.T) {
	r := newSIDRig(t, nil)
	r.trust(r.a)
	const n = 3000
	name := func(i int) string { return netip.AddrFrom4([4]byte{198, 18, byte(i >> 8), byte(i)}).String() + "/32" }
	for i := range n {
		r.learn(r.a, name(i), uint32(1000+i), encodeLabelIndex(9))
	}
	if st := r.b.sids.of[nlri{Fam: famIPv4, Prefix: pfx(name(n - 1))}]; st.Label != 0 || st.Problem != sidManyText {
		t.Errorf("the last one: %+v", st)
	}
	if len(r.b.sids.warned) > sidManySame+1 {
		t.Errorf("%d different warnings", len(r.b.sids.warned))
	}
	for i := 1; i < n; i++ {
		r.learn(r.a, name(i), uint32(1000+i), encodeLabelIndex(uint32(20+i)))
	}
	r.settle()
	if l, _ := r.sent(r.i, name(0)); l != 16009 {
		t.Errorf("alone again: label %d", l)
	}
}
