package main

import (
	"context"
	"net/netip"
	"reflect"
	"strconv"
	"testing"
	"time"
)

func apAttrs(nh string, as ...uint32) *pathAttrs {
	return &pathAttrs{Origin: originIGP, NextHop: ip(nh), ASPath: []asSegment{{asSequence, as}}}
}

func TestAddPathCapabilityCodec(t *testing.T) {
	o := &bgpOpenMsg{ASN: 65001, HoldTime: 90, RouterID: ip("1.1.1.1"), Families: []afiSafi{famIPv4, famIPv6},
		AddPath: map[afiSafi]uint8{famIPv4: addPathRX | addPathTX, famIPv6: addPathRX}}
	msg := encodeOpen(o)
	back, err := decodeOpen(msg[19:])
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(back.AddPath, o.AddPath) {
		t.Errorf("capability %v", back.AddPath)
	}
	if plain, _ := decodeOpen(encodeOpen(&bgpOpenMsg{ASN: 1, RouterID: ip("1.1.1.1"), Families: []afiSafi{famIPv4}})[19:]); plain.AddPath != nil {
		t.Error("no capability expected")
	}
}

func TestAddPathUpdateCodecIPv4(t *testing.T) {
	u := &bgpUpdateMsg{Attrs: apAttrs("10.0.0.1", 65002), NLRI: []netip.Prefix{pfx("10.1.0.0/16"), pfx("10.1.0.0/16")}, NLRIIDs: []uint32{7, 9},
		Withdrawn: []netip.Prefix{pfx("10.2.0.0/24")}, WithdrawnIDs: []uint32{3}}
	msg := encodeUpdate(u, true)
	got, err := decodeUpdateAP(msg[19:], true, func(f afiSafi) bool { return f == famIPv4 })
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got.NLRIIDs, []uint32{7, 9}) || !reflect.DeepEqual(got.WithdrawnIDs, []uint32{3}) ||
		len(got.NLRI) != 2 || got.Withdrawn[0] != pfx("10.2.0.0/24") {
		t.Errorf("%+v", got)
	}
	// decoding without ADD-PATH must not accept the same bytes as clean NLRI
	if g, err := decodeUpdate(msg[19:], true); err == nil && reflect.DeepEqual(g.NLRI, u.NLRI) {
		t.Error("plain decode must not agree")
	}
}

func TestAddPathUpdateCodecIPv6AndMulticast(t *testing.T) {
	for _, fam := range []afiSafi{famIPv6, famIPv4M} {
		p := pfx("2001:db8:1::/48")
		a := apAttrs("10.0.0.1", 65002)
		if fam == famIPv6 {
			a.NextHop = ip("2001:db8::1")
		} else {
			p = pfx("10.9.0.0/16")
		}
		n := []nlri{{Fam: fam, Prefix: p}}
		msg := encodeMPUpdateAP(fam, a, n, []uint32{42}, nil, nil, true, nil)
		u, err := decodeUpdateAP(msg[19:], true, func(afiSafi) bool { return true })
		if err != nil || u.MPReach == nil || !reflect.DeepEqual(u.MPReach.IDs, []uint32{42}) || u.MPReach.NLRI[0].Prefix != p {
			t.Fatalf("%v reach: %v %+v", fam, err, u.MPReach)
		}
		msg = encodeMPUpdateAP(fam, nil, nil, nil, n, []uint32{43}, true, nil)
		u, err = decodeUpdateAP(msg[19:], true, func(afiSafi) bool { return true })
		if err != nil || u.MPUnreach == nil || !reflect.DeepEqual(u.MPUnreach.IDs, []uint32{43}) {
			t.Fatalf("%v unreach: %v %+v", fam, err, u.MPUnreach)
		}
	}
}

func TestAddPathTruncatedID(t *testing.T) {
	if _, _, err := decodePrefixesID([]byte{0, 0, 1}, false); err == nil {
		t.Error("truncated identifier accepted")
	}
	if _, _, err := decodePrefixesID([]byte{0, 0, 0, 1, 24, 10}, false); err == nil {
		t.Error("truncated prefix accepted")
	}
	// non-prefix families never carry identifiers
	if famEVPN.isPrefix() {
		t.Error("EVPN is not a prefix family")
	}
}

func TestAddPathNegotiation(t *testing.T) {
	s := &session{families: map[afiSafi]bool{famIPv4: true, famIPv6: true, famEVPN: true}}
	mine := map[afiSafi]uint8{famIPv4: 3, famIPv6: addPathTX}
	theirs := map[afiSafi]uint8{famIPv4: 3, famIPv6: addPathTX, famEVPN: 3}
	s.negotiateAddPath(mine, theirs)
	if !s.addRX[famIPv4] || !s.addTX[famIPv4] {
		t.Error("both directions on IPv4")
	}
	if s.addRX[famIPv6] || s.addTX[famIPv6] {
		t.Error("send/send negotiates nothing")
	}
	if s.addRX[famEVPN] || s.addTX[famEVPN] {
		t.Error("EVPN has no ADD-PATH here")
	}
	s2 := &session{families: map[afiSafi]bool{famIPv4: true}}
	s2.negotiateAddPath(map[afiSafi]uint8{famIPv4: addPathTX}, map[afiSafi]uint8{famIPv4: addPathRX})
	if !s2.addTX[famIPv4] || s2.addRX[famIPv4] {
		t.Error("we send, they receive")
	}
	s3 := &session{families: map[afiSafi]bool{famIPv4: true}}
	s3.negotiateAddPath(nil, map[afiSafi]uint8{famIPv4: 3})
	if s3.addRX != nil || s3.addTX != nil {
		t.Error("not advertised by us: no ADD-PATH")
	}
}

func TestAddPathModes(t *testing.T) {
	for in, want := range map[string]uint8{"": 0, "rx": 1, "tx-all": 2, "tx-best-per-as": 2, "both": 3} {
		if m, err := addPathMode(in); err != nil || m != want {
			t.Errorf("%q: %d %v", in, m, err)
		}
	}
	if _, err := addPathMode("x"); err == nil {
		t.Error("bad mode")
	}
	p := &Peer{families: []afiSafi{famIPv4, famEVPN, famIPv6M}, cfg: NeighborConfig{AddPath: "tx-all", AddPathRX: true}}
	if c := p.addPathCaps(); len(c) != 2 || c[famIPv4] != 3 || c[famIPv6M] != 3 {
		t.Errorf("caps %v", c)
	}
	if (&Peer{cfg: NeighborConfig{}}).addPathCaps() != nil {
		t.Error("off by default")
	}
}

func TestAddPathReceiveKeepsPaths(t *testing.T) {
	b, se, _ := policyBGP(t, &PolicyConfig{}, NeighborConfig{AddPath: "rx"})
	se.addRX = map[afiSafi]bool{famIPv4: true}
	n := prefixNLRI(pfx("10.1.0.0/16"))
	b.addPathID(se, n, 1, apAttrs("10.0.0.2", 65002, 65010), nil)
	b.addPathID(se, n, 2, apAttrs("10.0.0.3", 65002), nil)
	d := b.dests[n]
	if len(d.paths) != 2 {
		t.Fatalf("both identifiers must coexist: %d", len(d.paths))
	}
	if d.best.rid != 2 {
		t.Errorf("shorter AS path wins: id %d", d.best.rid)
	}
	// re-advertising id 1 replaces only that path
	b.addPathID(se, n, 1, apAttrs("10.0.0.2", 65002), nil)
	if len(d.paths) != 2 {
		t.Errorf("replace, not add: %d", len(d.paths))
	}
	b.withdrawPathID(se, n, 2)
	if d = b.dests[n]; d == nil || len(d.paths) != 1 || d.paths[0].rid != 1 || d.best.rid != 1 {
		t.Fatalf("withdrawing id 2 must leave id 1: %+v", d)
	}
	b.withdrawPathID(se, n, 2) // unknown identifier: no effect
	if len(b.dests[n].paths) != 1 {
		t.Error("withdraw of an unknown id removed a path")
	}
	b.withdrawPathID(se, n, 1)
	if b.dests[n] != nil {
		t.Error("destination must disappear")
	}
}

func TestAddPathHandleUpdateIDs(t *testing.T) {
	b, se, _ := policyBGP(t, &PolicyConfig{}, NeighborConfig{AddPath: "rx"})
	se.addRX = map[afiSafi]bool{famIPv4: true, famIPv6: true}
	a := apAttrs("10.0.0.2", 65002)
	b.handleUpdate(se, &bgpUpdateMsg{Attrs: a, NLRI: []netip.Prefix{pfx("10.1.0.0/16"), pfx("10.1.0.0/16")}, NLRIIDs: []uint32{5, 6}})
	if len(b.dests[prefixNLRI(pfx("10.1.0.0/16"))].paths) != 2 {
		t.Fatal("classic NLRI with ids")
	}
	b.handleUpdate(se, &bgpUpdateMsg{Withdrawn: []netip.Prefix{pfx("10.1.0.0/16")}, WithdrawnIDs: []uint32{5}})
	if len(b.dests[prefixNLRI(pfx("10.1.0.0/16"))].paths) != 1 {
		t.Fatal("classic withdraw with id")
	}
	a6 := apAttrs("10.0.0.2", 65002)
	a6.NextHop = ip("2001:db8::2")
	n6 := nlri{Fam: famIPv6, Prefix: pfx("2001:db8:5::/48")}
	b.handleUpdate(se, &bgpUpdateMsg{Attrs: a6, MPReach: &mpReach{Fam: famIPv6, NextHop: ip("2001:db8::2"), NLRI: []nlri{n6, n6}, IDs: []uint32{1, 2}}})
	if len(b.dests[n6].paths) != 2 {
		t.Fatal("MP reach with ids")
	}
	b.handleUpdate(se, &bgpUpdateMsg{MPUnreach: &mpUnreach{Fam: famIPv6, NLRI: []nlri{n6}, IDs: []uint32{1}}})
	if d := b.dests[n6]; d == nil || len(d.paths) != 1 || d.paths[0].rid != 2 {
		t.Fatal("MP unreach with id")
	}
}

// capture decodes everything queued to a session.
func apSent(t *testing.T, s *session) (reach map[uint32]*pathAttrs, withdrawn []uint32) {
	t.Helper()
	reach = map[uint32]*pathAttrs{}
	s.qmu.Lock()
	q := s.queue
	s.queue = nil
	s.qmu.Unlock()
	for _, m := range q {
		u, err := decodeUpdateAP(m[19:], true, func(afiSafi) bool { return true })
		if err != nil {
			t.Fatal(err)
		}
		for i := range u.NLRI {
			reach[u.NLRIIDs[i]] = u.Attrs
		}
		withdrawn = append(withdrawn, u.WithdrawnIDs...)
	}
	return
}

func addTXRig(t *testing.T, cfg NeighborConfig) (*BGP, *session, *session, *session) {
	b, se, si := policyBGP(t, &PolicyConfig{}, NeighborConfig{AddPath: "rx"})
	se.addRX = map[afiSafi]bool{famIPv4: true}
	out := &session{peer: &Peer{addr: ip("10.0.9.2"), ibgp: true, cfg: cfg}, local4: ip("10.0.9.1"),
		families: map[afiSafi]bool{famIPv4: true}, adjOut: map[nlri]struct{}{}, addTX: map[afiSafi]bool{famIPv4: true},
		qsig: make(chan struct{}, 1), done: make(chan struct{}), as4: true}
	out.peer.cfg.RemoteAS = 65001
	b.sessions[out] = struct{}{}
	_ = si
	return b, se, si, out
}

func TestAddPathSendAllPaths(t *testing.T) {
	b, se, si, out := addTXRig(t, NeighborConfig{AddPath: "tx-all"})
	n := prefixNLRI(pfx("10.1.0.0/16"))
	b.addPath(se, n, apAttrs("10.0.0.2", 65002), nil)
	b.addPath(si, n, &pathAttrs{Origin: originIGP, NextHop: ip("10.0.1.2"), ASPath: []asSegment{{asSequence, []uint32{65003, 65004}}}, HasLocalPref: true, LocalPref: 100}, nil)
	_ = si
	reach, _ := apSent(t, out)
	// the iBGP-learned path is not reflected to an iBGP client-less peer, so only the eBGP one goes
	if len(reach) != 1 {
		t.Fatalf("expected one path, got %d", len(reach))
	}
	// a second eBGP path from another session
	se2 := &session{peer: &Peer{addr: ip("10.0.2.2"), cfg: NeighborConfig{RemoteAS: 65005}}, local4: ip("10.0.2.1"),
		families: map[afiSafi]bool{famIPv4: true}, adjOut: map[nlri]struct{}{}}
	b.addPath(se2, n, apAttrs("10.0.2.2", 65005, 65006, 65007), nil)
	reach, wd := apSent(t, out)
	if len(reach) != 2 || len(wd) != 0 {
		t.Fatalf("both eBGP paths must be sent: %v %v", reach, wd)
	}
	ids := map[uint32]bool{}
	for id, a := range reach {
		if id == 0 || ids[id] {
			t.Errorf("identifiers must be distinct and non-zero: %d", id)
		}
		ids[id] = true
		if a == nil {
			t.Error("attributes missing")
		}
	}
	// withdrawing the second path withdraws exactly its identifier
	var gone uint32
	for _, x := range b.dests[n].paths {
		if x.src == se2 {
			gone = x.sid
		}
	}
	b.withdrawPath(se2, n)
	reach, wd = apSent(t, out)
	if !reflect.DeepEqual(wd, []uint32{gone}) {
		t.Errorf("withdrawn ids %v, want [%d]", wd, gone)
	}
	if len(reach) != 1 {
		t.Errorf("surviving path re-sent: %d", len(reach))
	}
	// the last path leaves: the prefix is withdrawn and tracking cleared
	b.withdrawPath(se, n)
	_, wd = apSent(t, out)
	if len(wd) != 1 || len(out.addOut[n]) != 0 {
		t.Errorf("final withdraw %v %v", wd, out.addOut)
	}
	if _, ok := out.adjOut[n]; ok {
		t.Error("adjOut not cleared")
	}
}

func TestAddPathIdentifierStableAcrossAttributeChange(t *testing.T) {
	b, se, _, out := addTXRig(t, NeighborConfig{AddPath: "tx-all"})
	n := prefixNLRI(pfx("10.1.0.0/16"))
	b.addPath(se, n, apAttrs("10.0.0.2", 65002), nil)
	r1, _ := apSent(t, out)
	b.addPath(se, n, apAttrs("10.0.0.2", 65002, 65009), nil)
	r2, wd := apSent(t, out)
	if len(r1) != 1 || len(r2) != 1 || len(wd) != 0 {
		t.Fatalf("%v %v %v", r1, r2, wd)
	}
	for id := range r1 {
		if r2[id] == nil {
			t.Errorf("identifier changed: %v -> %v", r1, r2)
		}
	}
}

func TestAddPathLimitAndBestPerAS(t *testing.T) {
	b, se, _, out := addTXRig(t, NeighborConfig{AddPath: "tx-all", AddPathLimit: 2})
	n := prefixNLRI(pfx("10.1.0.0/16"))
	mk := func(addr string, as uint32) *session {
		return &session{peer: &Peer{addr: ip(addr), cfg: NeighborConfig{RemoteAS: as}}, local4: ip("10.0.2.1"),
			families: map[afiSafi]bool{famIPv4: true}, adjOut: map[nlri]struct{}{}}
	}
	b.addPath(se, n, apAttrs("10.0.0.2", 65002), nil)
	b.addPath(mk("10.0.3.2", 65003), n, apAttrs("10.0.3.2", 65003), nil)
	b.addPath(mk("10.0.4.2", 65004), n, apAttrs("10.0.4.2", 65004), nil)
	apSent(t, out)
	b.exportAdd(out, n)
	if r, _ := apSent(t, out); len(r) != 2 {
		t.Errorf("limit 2: %d paths", len(r))
	}
	// best path per neighboring AS: two paths via AS 65002, one via 65003
	b2, se2, _, out2 := addTXRig(t, NeighborConfig{AddPath: "tx-best-per-as"})
	b2.addPathID(se2, n, 1, apAttrs("10.0.0.2", 65002, 65020), nil)
	b2.addPathID(se2, n, 2, apAttrs("10.0.0.3", 65002), nil)
	b2.addPath(mk("10.0.3.2", 65003), n, apAttrs("10.0.3.2", 65003), nil)
	apSent(t, out2)
	b2.exportAdd(out2, n)
	r, _ := apSent(t, out2)
	if len(r) != 2 {
		t.Fatalf("one path per neighboring AS: %d", len(r))
	}
	for _, a := range r {
		if a.neighborAS() == 65002 && a.asPathLen() != 1 {
			t.Errorf("best path of AS 65002 expected: %s", a.asPathString())
		}
	}
}

func TestAddPathDoesNotAffectPlainPeers(t *testing.T) {
	b, se, si := policyBGP(t, &PolicyConfig{}, NeighborConfig{})
	n := prefixNLRI(pfx("10.1.0.0/16"))
	b.addPath(se, n, apAttrs("10.0.0.2", 65002), nil)
	b.addPath(si, n, &pathAttrs{Origin: originIGP, NextHop: ip("10.0.1.2"), HasLocalPref: true, LocalPref: 50}, nil)
	if len(b.dests[n].paths) != 2 {
		t.Fatal("plain sessions keep one path per peer")
	}
	b.addPath(se, n, apAttrs("10.0.0.2", 65002, 1), nil)
	if len(b.dests[n].paths) != 2 {
		t.Error("id 0 replaces id 0")
	}
}

func TestAddPathIOSRoundTrip(t *testing.T) {
	for line, want := range map[string]string{
		"addpath-tx-all-paths":       "tx-all",
		"addpath-tx-bestpath-per-AS": "tx-best-per-as",
		"addpath-rx":                 "rx",
		"addpath-tx-all-paths\n neighbor 10.0.0.2 addpath-rx": "both",
	} {
		c, err := parseIOS("router-id 1.1.1.1\nrouter bgp 65000\n neighbor 10.0.0.2 remote-as 65001\n neighbor 10.0.0.2 " + line + "\n neighbor 10.0.0.2 addpath-limit 4\n")
		if err != nil {
			t.Fatalf("%q: %v", line, err)
		}
		n := c.BGP.Neighbors[0]
		if n.AddPath != want || n.AddPathLimit != 4 {
			t.Errorf("%q: %+v", line, n)
		}
		back, err := parseIOS(renderIOS(c))
		if err != nil || back.BGP.Neighbors[0].AddPath != want || back.BGP.Neighbors[0].AddPathLimit != 4 {
			t.Errorf("%q round trip: %v\n%s", line, err, renderIOS(c))
		}
	}
	c, _ := parseIOS("router-id 1.1.1.1\nrouter bgp 65000\n neighbor 10.0.0.2 remote-as 65001\n neighbor 10.0.0.2 addpath-tx-bestpath-per-AS\n neighbor 10.0.0.2 addpath-rx\n")
	back, _ := parseIOS(renderIOS(c))
	if n := back.BGP.Neighbors[0]; n.AddPath != "tx-best-per-as" || !n.AddPathRX {
		t.Errorf("per-AS plus rx: %+v", n)
	}
}

// TestAddPathLive: S1 and S2 originate the same prefix to A; A sends all paths
// to R, which receives them with ADD-PATH and keeps both.
func TestAddPathLive(t *testing.T) {
	t.Parallel()
	p1, p2, pa, pr := freePort(t, "127.0.0.1"), freePort(t, "127.0.0.2"), freePort(t, "127.0.0.3"), freePort(t, "127.0.0.4")
	mk := func(c *BGPConfig, id string) *BGP {
		b, err := newBGP(c, ip(id), loopRIB())
		if err != nil {
			t.Fatal(err)
		}
		b.log = discardLogger()
		return b
	}
	fam := []string{"ipv4"}
	l := func(h string, p int) string { return h + ":" + strconv.Itoa(p) }
	s1 := mk(&BGPConfig{ASN: 65011, Listen: l("127.0.0.1", p1), HoldTime: 9, ConnectRetry: 1, Networks: []string{"10.50.0.0/24"},
		Neighbors: []NeighborConfig{{Address: "127.0.0.3", RemoteAS: 65001, Port: pa, LocalAddress: "127.0.0.1", Families: fam}}}, "1.1.1.1")
	s2 := mk(&BGPConfig{ASN: 65012, Listen: l("127.0.0.2", p2), HoldTime: 9, ConnectRetry: 1, Networks: []string{"10.50.0.0/24"},
		Neighbors: []NeighborConfig{{Address: "127.0.0.3", RemoteAS: 65001, Port: pa, LocalAddress: "127.0.0.2", Families: fam}}}, "2.2.2.2")
	a := mk(&BGPConfig{ASN: 65001, Listen: l("127.0.0.3", pa), HoldTime: 9, ConnectRetry: 1, Neighbors: []NeighborConfig{
		{Address: "127.0.0.1", RemoteAS: 65011, Port: p1, LocalAddress: "127.0.0.3", Families: fam, Passive: true},
		{Address: "127.0.0.2", RemoteAS: 65012, Port: p2, LocalAddress: "127.0.0.3", Families: fam, Passive: true},
		{Address: "127.0.0.4", RemoteAS: 65099, Port: pr, LocalAddress: "127.0.0.3", Families: fam, AddPath: "tx-all"}}}, "3.3.3.3")
	r := mk(&BGPConfig{ASN: 65099, Listen: l("127.0.0.4", pr), HoldTime: 9, ConnectRetry: 1, Neighbors: []NeighborConfig{
		{Address: "127.0.0.3", RemoteAS: 65001, Port: pa, LocalAddress: "127.0.0.4", Families: fam, AddPath: "rx", Passive: true}}}, "4.4.4.4")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	for _, s := range []*BGP{s1, s2, a, r} {
		go s.Run(ctx)
	}
	n := prefixNLRI(pfx("10.50.0.0/24"))
	count := func(b *BGP) int {
		b.mu.Lock()
		defer b.mu.Unlock()
		if d := b.dests[n]; d != nil {
			return len(d.paths)
		}
		return 0
	}
	waitFor(t, 20*time.Second, "two paths at the ADD-PATH receiver", func() bool { return count(r) == 2 && count(a) == 2 })
	// without ADD-PATH the receiver would have kept one path; now withdraw one source
	s2.mu.Lock()
	s2.removePath(n, nil)
	s2.mu.Unlock()
	waitFor(t, 20*time.Second, "one path after a withdrawal", func() bool { return count(r) == 1 })
	b := r.RIBStatus()
	if len(b) == 0 {
		t.Error("no routes in status")
	}
}

func TestAddPathStatus(t *testing.T) {
	b, se, _ := policyBGP(t, &PolicyConfig{}, NeighborConfig{AddPath: "both"})
	se.addRX, se.addTX = map[afiSafi]bool{famIPv4: true}, map[afiSafi]bool{famIPv4: true, famIPv6: true}
	b.sessions[se] = struct{}{}
	se.peer.est = se
	b.peers = map[netip.Addr]*Peer{se.peer.addr: se.peer}
	for _, st := range b.NeighborStatus() {
		if st.AddPath["ipv4-unicast"] != "RX and TX" || st.AddPath["ipv6-unicast"] != "TX" {
			t.Errorf("status %v", st.AddPath)
		}
		return
	}
	t.Error("no neighbor status")
}
