package main

import (
	"cmp"
	"encoding/binary"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"
)

// encodeSRPolicyAttr is the inverse of decodeSRPolicyAttr.
func encodeSRPolicyAttr(p *srPolicyAttr) []byte {
	word := func(v uint32) []byte { return binary.BigEndian.AppendUint32([]byte{0, 0}, v) }
	subs := []tunnelSubTLV{{srpSubPreference, word(p.Pref)}}
	if p.BSID != 0 {
		v := word(p.BSID << 12)
		if p.NeedID {
			v[0] = 0x80
		}
		subs = append(subs, tunnelSubTLV{srpSubBindingSID, v})
	}
	if b := p.Bind6; b.wanted() {
		if b.Any {
			b.SID = netip.IPv6Unspecified()
		}
		v := append([]byte{byte(b2i(p.NeedID))<<7 | 0x20, 0}, b.SID.AsSlice()...)
		v = append(binary.BigEndian.AppendUint16(v, sidEndB6), 0, 0, 32, 16, 16, 0)
		subs = append(subs, tunnelSubTLV{srpSubSRv6BSID, v})
	}
	for _, l := range p.Lists {
		v := []byte{0, srpSegWeight, 6}
		v = append(v, word(l.Weight)...)
		for _, s := range l.Segs {
			if s.isSID() {
				v = append(append(v, srpSegSID, 18, byte(b2i(!l.Trust))<<7, 0), s.SID.AsSlice()...)
				continue
			}
			v = append(append(v, srpSegLabel, 6), word(s.Label<<12)...)
		}
		subs = append(subs, tunnelSubTLV{srpSubList, v})
	}
	for t, n := range map[uint8]string{srpSubPathName: p.PathNm, srpSubPolicyName: p.PolicyName} {
		if n != "" {
			subs = append(subs, tunnelSubTLV{t, append([]byte{0}, n...)})
		}
	}
	slices.SortStableFunc(subs, func(a, b tunnelSubTLV) int { return cmp.Compare(a.Type, b.Type) })
	out, _ := encodeTunnelEncap([]tunnelTLV{{Type: tunnelSRPolicy, Sub: subs}})
	return out
}

func srpAttrs(p *srPolicyAttr, targets ...string) *pathAttrs {
	a := &pathAttrs{Origin: originIGP, HasLocalPref: true, LocalPref: 100, NextHop: ip("10.0.1.2"), TunnelEncap: encodeSRPolicyAttr(p)}
	for _, s := range targets {
		id, _, _ := strings.Cut(s, ":")
		if !strings.Contains(id, ".") { // of type AS number
			a.ExtCommunities = append(a.ExtCommunities, ecTransAS2RT<<48|65000<<32|1)
			continue
		}
		a.ExtCommunities = append(a.ExtCommunities, ecTransIPv4RT<<48|uint64(addrToU32(ip(id)))<<16)
	}
	return a
}

// srpTestPolicy6 is a policy over SRv6.
func srpTestPolicy6() *srPolicyAttr {
	seg := func(s string) srteSeg { return srteSeg{SID: ip(s)} }
	return &srPolicyAttr{Pref: 200, Bind6: srte6Bind{SID: ip("fc00:0:1:9::")}, NeedID: true, PathNm: "six",
		Lists: []srteList{{Weight: 2, Trust: true, Segs: []srteSeg{seg("fc00:0:3:1::"), seg("fc00:0:5:1::")}}, {Weight: 1, Segs: []srteSeg{seg("fc00:0:5:1::")}}}}
}

func srpTestPolicy() *srPolicyAttr {
	return &srPolicyAttr{Pref: 200, BSID: 15001, NeedID: true, PolicyName: "GOLD", PathNm: "one",
		Lists: []srteList{{Weight: 2, Segs: []srteSeg{{Label: 16003}, {Label: 16005}}}, {Weight: 1, Segs: []srteSeg{{Label: 16005}}}}}
}

func TestSRPolicyWire(t *testing.T) {
	// one candidate path, byte by byte as RFC 9830 has it
	attr := srHex(t, strings.Join(strings.Fields(`00 0f 00 2c
		0c 06 00 00 00 00 00 c8
		0d 06 80 00 03 a9 90 00
		80 00 19 00
		   09 06 00 00 00 00 00 02
		   01 06 00 00 03 e8 30 00
		   01 06 00 00 03 e8 50 00`), ""))
	p, err := decodeSRPolicyAttr(attr)
	if err != nil || p.Pref != 200 || p.BSID != 15001 || !p.NeedID || len(p.Lists) != 1 || p.Lists[0].Weight != 2 ||
		fmt.Sprint(p.Lists[0].Segs) != fmt.Sprint([]srteSeg{{Label: 16003}, {Label: 16005}}) || p.Lists[0].Problem != "" {
		t.Fatalf("%+v %v", p, err)
	}
	if got := encodeSRPolicyAttr(p); string(got) != string(attr) {
		t.Errorf("the test encoder writes %x", got)
	}
	want := srpTestPolicy()
	if p, err := decodeSRPolicyAttr(encodeSRPolicyAttr(want)); err != nil || fmt.Sprint(*p) != fmt.Sprint(*want) {
		t.Errorf("%+v %v", p, err)
	}
	for _, k := range []srteKey{{10, ip("192.0.2.5")}, {4294967295, ip("2001:db8::5")}} {
		n := srPolicyNLRI(7, k)
		b := appendSRPolicyNLRI(nil, n)
		if len(b) != 1+int(b[0])/8 {
			t.Errorf("%s: length %d in %d bytes", n, b[0], len(b))
		}
		ns, err := decodeSRPolicyNLRI(n.Fam, append(b, b...))
		if err != nil || len(ns) != 2 || ns[1] != n || n.String() != fmt.Sprintf("[7][%d][%s]", k.Color, k.Endpoint) {
			t.Errorf("%s: %v %v", n, ns, err)
		}
		for _, bad := range [][]byte{b[:len(b)-1], append([]byte{b[0] - 8}, b[1:]...), {b[0]}} {
			if _, err := decodeSRPolicyNLRI(n.Fam, bad); err == nil {
				t.Errorf("%x accepted", bad)
			}
		}
	}
}

func TestSRPolicyWireSRv6(t *testing.T) {
	// binding SID with its behavior, and a list with a SID to be verified
	attr := srHex(t, strings.Join(strings.Fields(`00 0f 00 3c
		14 1a a0 00 20 01 0d b8 00 01 00 0f 00 00 00 00 00 00 00 00 00 0e 00 00 20 10 10 00
		80 00 1d 00
		   09 06 00 00 00 00 00 03
		   0d 12 80 00 20 01 0d b8 00 03 00 01 00 00 00 00 00 00 00 00`), ""))
	w, err := decodeSRPolicyAttr(attr)
	if err != nil || w.Bind6.SID != ip("2001:db8:1:f::") || !w.NeedID || len(w.Lists) != 1 || w.Lists[0].Weight != 3 || w.Lists[0].Trust || w.Lists[0].Segs[0].SID != ip("2001:db8:3:1::") {
		t.Fatalf("%+v %v", w, err)
	}
	p := srpTestPolicy6()
	got, err := decodeSRPolicyAttr(encodeSRPolicyAttr(p))
	if err != nil || fmt.Sprint(*got) != fmt.Sprint(*p) {
		t.Fatalf("%+v %v", got, err)
	}
	p.Bind6 = srte6Bind{Any: true}
	if got, err = decodeSRPolicyAttr(encodeSRPolicyAttr(p)); err != nil || got.Bind6 != p.Bind6 {
		t.Errorf("no SID, a behavior only: %+v %v", got, err)
	}
	sid := ip("2001:db8:1:f::").AsSlice()
	sub := func(typ uint8, flags byte, more ...byte) tunnelSubTLV {
		return tunnelSubTLV{typ, append(append([]byte{flags, 0}, sid...), more...)}
	}
	for name, tc := range map[string]struct {
		subs []tunnelSubTLV
		need bool
		bad  string
	}{
		"the older form":          {[]tunnelSubTLV{sub(srpSubBindingSID, 0x80)}, true, ""},
		"both":                    {[]tunnelSubTLV{sub(srpSubBindingSID, 0), sub(srpSubSRv6BSID, 0x80)}, true, ""},
		"End.B6.Encaps.Red":       {[]tunnelSubTLV{sub(srpSubSRv6BSID, 0x20, 0, 27, 0, 0, 32, 16, 16, 0)}, false, ""},
		"a behavior of another":   {[]tunnelSubTLV{sub(srpSubSRv6BSID, 0x20, 0, 5, 0, 0, 32, 16, 16, 0)}, false, "behavior End.X"},
		"the first of two counts": {[]tunnelSubTLV{sub(srpSubSRv6BSID, 0), sub(srpSubSRv6BSID, 0xa0, 0, 5, 0, 0, 0, 0, 0, 0)}, false, ""},
	} {
		b, _ := encodeTunnelEncap([]tunnelTLV{{Type: tunnelSRPolicy, Sub: tc.subs}})
		p, err := decodeSRPolicyAttr(b)
		if err != nil || p.Bind6.SID != ip("2001:db8:1:f::") || p.NeedID != tc.need || (tc.bad == "") != (p.Bind6.Problem == "") || !strings.Contains(p.Bind6.Problem, tc.bad) {
			t.Errorf("%s: %+v %v", name, p, err)
		}
	}
}

// Section 5 of RFC 9830: what is malformed is a withdrawal, never a reset; what is only
// unknown makes its segment list useless.
func TestSRPolicyErrors(t *testing.T) {
	n := srPolicyNLRI(1, srteKey{10, ip("192.0.2.5")})
	tlv := func(subs ...tunnelSubTLV) []byte {
		b, err := encodeTunnelEncap([]tunnelTLV{{Type: tunnelSRPolicy, Sub: subs}})
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	other, _ := encodeTunnelEncap([]tunnelTLV{{Type: 8}})
	good := encodeSRPolicyAttr(srpTestPolicy())
	for name, tc := range map[string]struct {
		attr     []byte
		targets  []string
		comm     []uint32
		withdraw bool
		list     string
	}{
		"good":                      {attr: good, targets: []string{"10.255.0.1:0"}},
		"NO_ADVERTISE":              {attr: good, comm: []uint32{commNoAdvertise}},
		"neither":                   {attr: good, withdraw: true},
		"another kind of target":    {attr: good, targets: []string{"65000:1"}, withdraw: true},
		"ENLP length":               {attr: tlv(tunnelSubTLV{srpSubENLP, []byte{0, 0}}), targets: []string{"10.255.0.1:0"}, withdraw: true},
		"priority length":           {attr: tlv(tunnelSubTLV{srpSubPriority, []byte{0}}), targets: []string{"10.255.0.1:0"}, withdraw: true},
		"no attribute":              {targets: []string{"10.255.0.1:0"}, withdraw: true},
		"another tunnel":            {attr: other, targets: []string{"10.255.0.1:0"}, withdraw: true},
		"two policies":              {attr: append(slices.Clone(good), good...), targets: []string{"10.255.0.1:0"}, withdraw: true},
		"preference":                {attr: tlv(tunnelSubTLV{srpSubPreference, []byte{0, 0, 1}}), targets: []string{"10.255.0.1:0"}, withdraw: true},
		"binding SID":               {attr: tlv(tunnelSubTLV{srpSubBindingSID, make([]byte, 5)}), targets: []string{"10.255.0.1:0"}, withdraw: true},
		"list without a byte":       {attr: tlv(tunnelSubTLV{srpSubList, nil}), targets: []string{"10.255.0.1:0"}, withdraw: true},
		"segment that overruns":     {attr: tlv(tunnelSubTLV{srpSubList, []byte{0, 1, 6, 0}}), targets: []string{"10.255.0.1:0"}, withdraw: true},
		"segment length":            {attr: tlv(tunnelSubTLV{srpSubList, []byte{0, 1, 5, 0, 0, 0, 0, 0}}), targets: []string{"10.255.0.1:0"}, withdraw: true},
		"weight length":             {attr: tlv(tunnelSubTLV{srpSubList, []byte{0, 9, 2, 0, 0}}), targets: []string{"10.255.0.1:0"}, withdraw: true},
		"two weights":               {attr: tlv(tunnelSubTLV{srpSubList, slices.Repeat([]byte{9, 6, 0, 0, 0, 0, 0, 1}, 2)}), targets: []string{"10.255.0.1:0"}, withdraw: true},
		"segment of type B, no SID": {attr: tlv(tunnelSubTLV{srpSubList, append([]byte{0, 13, 18}, make([]byte, 18)...)}), targets: []string{"10.255.0.1:0"}, list: "segment 1, ::, cannot be a SID"},
		"segment of type B, length": {attr: tlv(tunnelSubTLV{srpSubList, append([]byte{0, 13, 20}, make([]byte, 20)...)}), targets: []string{"10.255.0.1:0"}, withdraw: true},
		"type B, B flag, 18 long":   {attr: tlv(tunnelSubTLV{srpSubList, append([]byte{0, 13, 18, 0x10}, make([]byte, 17)...)}), targets: []string{"10.255.0.1:0"}, withdraw: true},
		"BSID 26 long, no B flag":   {attr: tlv(tunnelSubTLV{srpSubSRv6BSID, make([]byte, 26)}), targets: []string{"10.255.0.1:0"}, withdraw: true},
		"segment of type C":         {attr: tlv(tunnelSubTLV{srpSubList, append([]byte{0, 3, 6}, make([]byte, 6)...)}), targets: []string{"10.255.0.1:0"}, list: "segment type 3 is not supported, only labels (type A) and SRv6 SIDs (type B)"},
		"SRv6 binding SID, length":  {attr: tlv(tunnelSubTLV{srpSubSRv6BSID, make([]byte, 20)}), targets: []string{"10.255.0.1:0"}, withdraw: true},
		"weight 0":                  {attr: tlv(tunnelSubTLV{srpSubList, []byte{0, 9, 6, 0, 0, 0, 0, 0, 0}}), targets: []string{"10.255.0.1:0"}, list: "its weight is 0"},
		"reserved label":            {attr: tlv(tunnelSubTLV{srpSubList, []byte{0, 1, 6, 0, 0, 0, 0, 0x30, 0}}), targets: []string{"10.255.0.1:0"}, list: "segment 1 is the reserved label 3"},
		"sub-TLVs nobody knows":     {attr: tlv(tunnelSubTLV{99, []byte{1}}, tunnelSubTLV{srpSubList, []byte{0, 1, 6, 0, 0, 3, 0xe8, 0x30, 0}}), targets: []string{"10.255.0.1:0"}},
		"SRv6 binding SID, 18 long": {attr: tlv(tunnelSubTLV{srpSubBindingSID, make([]byte, 18)}), targets: []string{"10.255.0.1:0"}},
	} {
		a := srpAttrs(srpTestPolicy(), tc.targets...)
		a.TunnelEncap, a.Communities = tc.attr, tc.comm
		m := encodeMPUpdate(n.Fam, a, []nlri{n}, nil, true, nil)[bgpHeaderLen:]
		u, err := decodeUpdateOpts(m, updateOpts{as4: true})
		if err != nil {
			t.Errorf("%s: the session would be reset: %v", name, err)
			continue
		}
		if (u.Malformed != "") != tc.withdraw {
			t.Errorf("%s: withdrawn: %q", name, u.Malformed)
		}
		if tc.withdraw || name == "NO_ADVERTISE" {
			continue
		}
		p, err := decodeSRPolicyAttr(u.Attrs.TunnelEncap)
		if known := name != "sub-TLVs nobody knows"; err == nil && known != (p.Problem == "") {
			t.Errorf("%s: %q", name, p.Problem)
		}
		if err != nil || tc.list != "" && p.Lists[0].Problem != tc.list {
			t.Errorf("%s: %+v %v", name, p, err)
		}
	}
	// a withdrawal needs neither
	if u, err := decodeUpdateOpts(encodeMPUpdate(n.Fam, nil, nil, []nlri{n}, true, nil)[bgpHeaderLen:], updateOpts{as4: true}); err != nil || u.Malformed != "" || len(u.MPUnreach.NLRI) != 1 {
		t.Errorf("withdrawal: %+v %v", u, err)
	}
}

// A route reflector uses what is for it, passes on what is for others, and keeps to
// NO_ADVERTISE.
func TestSRPolicyRoutes(t *testing.T) {
	b, _, si := policyBGP(t, nil, NeighborConfig{})
	b.routerID = ip("10.255.0.1")
	testConnected(b.mrib, "10.0.1.0/24")
	s2 := &session{peer: &Peer{addr: ip("10.0.2.2"), ibgp: true, cfg: NeighborConfig{RemoteAS: 65000}}, local4: ip("10.0.2.1"), localAddr: ip("10.0.2.1"), as4: true, adjOut: map[nlri]struct{}{}}
	s3 := &session{peer: &Peer{addr: ip("10.0.3.2"), ibgp: true, cfg: NeighborConfig{RemoteAS: 65000}}, local4: ip("10.0.3.1"), localAddr: ip("10.0.3.1"), as4: true, adjOut: map[nlri]struct{}{}}
	si.peer.cfg.RRClient, si.remoteID, si.as4 = true, ip("7.7.7.7"), true
	ext := &session{peer: &Peer{addr: ip("10.0.4.2"), cfg: NeighborConfig{RemoteAS: 65009}}, local4: ip("10.0.4.1"), localAddr: ip("10.0.4.1"), as4: true, adjOut: map[nlri]struct{}{}}
	for _, s := range []*session{si, s2, s3, ext} {
		s.families = map[afiSafi]bool{famIPv4: true, famSRPol4: s != s3, famSRPol6: s != s3}
		b.sessions[s] = struct{}{}
	}
	got := map[string]*srteBGPCand{}
	b.onSRPolicy = func(n nlri, c *srteBGPCand) {
		if c == nil {
			delete(got, n.String())
		} else {
			got[n.String()] = c
		}
	}
	send := func(n nlri, a *pathAttrs) {
		t.Helper()
		var reach, unreach []nlri
		if a != nil {
			reach = []nlri{n}
		} else {
			unreach = []nlri{n}
		}
		u, err := decodeUpdateOpts(encodeMPUpdate(n.Fam, a, reach, unreach, true, nil)[bgpHeaderLen:], updateOpts{as4: true})
		if err != nil {
			t.Fatal(err)
		}
		b.handleUpdate(si, u)
	}
	mine, theirs, both, quiet, six := srPolicyNLRI(1, srteKey{10, ip("192.0.2.5")}), srPolicyNLRI(2, srteKey{10, ip("192.0.2.5")}),
		srPolicyNLRI(3, srteKey{11, ip("192.0.2.5")}), srPolicyNLRI(4, srteKey{12, ip("192.0.2.5")}), srPolicyNLRI(5, srteKey{10, ip("2001:db8::5")})
	send(mine, srpAttrs(srpTestPolicy(), "10.255.0.1:0"))
	send(theirs, srpAttrs(srpTestPolicy(), "10.255.0.2:0"))
	send(both, srpAttrs(srpTestPolicy(), "10.255.0.2:0", "10.255.0.1:9"))
	q := srpAttrs(srpTestPolicy())
	q.Communities = []uint32{commNoAdvertise}
	send(quiet, q)
	send(six, srpAttrs(srpTestPolicy(), "10.255.0.1:0"))
	for _, n := range []nlri{mine, both, quiet, six} {
		c := got[n.String()]
		if c == nil || c.Pref != 200 || c.BSID != 15001 || c.Node != (srteNode{65000, ip("7.7.7.7")}) || len(c.Lists) != 2 || c.Name != "one" {
			t.Errorf("%s: %+v", n, c)
		}
	}
	if got[theirs.String()] != nil || len(got) != 4 {
		t.Errorf("used: %v", got)
	}
	reflected := map[nlri]netip.Addr{}
	for _, u := range lsSent(t, s2) {
		if u.MPReach == nil {
			continue
		}
		if u.Malformed != "" || u.Attrs.OriginatorID != ip("7.7.7.7") || string(u.Attrs.TunnelEncap) != string(encodeSRPolicyAttr(srpTestPolicy())) {
			t.Errorf("reflected: %+v", u.Attrs)
		}
		for _, n := range u.MPReach.NLRI {
			reflected[n] = u.MPReach.NextHop
		}
	}
	if len(reflected) != 4 || reflected[quiet].IsValid() || reflected[six] != ip("10.0.1.2") {
		t.Errorf("reflected %v", reflected)
	}
	if n := len(lsSent(t, s3)); n != 0 {
		t.Errorf("%d updates to a neighbor without the family", n)
	}
	if n := len(lsSent(t, ext)); n != 0 {
		t.Errorf("%d updates to an external neighbor", n)
	}
	used := 0
	for _, r := range b.RIBStatus() {
		used += btoi(r.SRPolicy)
	}
	if used != 4 || len(b.mrib.All()) != 1 {
		t.Errorf("%d marked as used, %d routes in the main table", used, len(b.mrib.All()))
	}
	// another target, a malformed one, and a withdrawal all take it away
	send(mine, srpAttrs(srpTestPolicy(), "10.255.0.2:0"))
	send(both, srpAttrs(srpTestPolicy()))
	send(six, nil)
	if len(got) != 1 {
		t.Errorf("still used: %v", got)
	}
}

func TestSRPolicyFamilyConfig(t *testing.T) {
	text := `router-id 10.255.0.1
router bgp 65000
 neighbor 192.0.2.9 remote-as 65000
 address-family ipv4 sr-policy
  neighbor 192.0.2.9 activate
  neighbor 192.0.2.9 route-reflector-client
 address-family ipv6 sr-policy
  neighbor 192.0.2.9 activate
`
	c, err := parseIOS(text)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range []afiSafi{famSRPol4, famSRPol6} {
		if g, err := parseFamily(f.String()); err != nil || g != f {
			t.Errorf("%s: %v %v", f, g, err)
		}
	}
	out := renderIOS(c)
	again, err := parseIOS(out)
	if err != nil || !jsonEqual(c, again) {
		t.Errorf("%v\n%s", err, out)
	}
	wantLines(t, out, " address-family ipv4 sr-policy", " address-family ipv6 sr-policy", "  neighbor 192.0.2.9 activate")
	if fs := c.BGP.Neighbors[0].Families; !slices.Contains(fs, "ipv4-sr-policy") || !slices.Contains(fs, "ipv6-sr-policy") {
		t.Errorf("families %v", fs)
	}
}
