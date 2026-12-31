package main

import (
	"context"
	"encoding/binary"
	"net"
	"net/netip"
	"strings"
	"testing"
)

// RFC 7606: a malformed path attribute must not reset the session. The routes of the
// UPDATE are treated as withdrawn, or the attribute alone is dropped.

type rawAttr7606 struct {
	flags, typ uint8
	value      []byte
}

// rawUpdate builds an UPDATE body from attributes written exactly as given.
func rawUpdate(attrs []rawAttr7606, nlri ...netip.Prefix) []byte {
	var ab []byte
	for _, a := range attrs {
		ab = append(ab, a.flags, a.typ, byte(len(a.value)))
		ab = append(ab, a.value...)
	}
	b := binary.BigEndian.AppendUint16(nil, 0)
	b = binary.BigEndian.AppendUint16(b, uint16(len(ab)))
	b = append(b, ab...)
	for _, p := range nlri {
		b = appendPrefix(b, p)
	}
	return b
}

// goodAttrs7606 is ORIGIN, AS_PATH (65002) and NEXT_HOP 10.0.0.2, with extras after them.
func goodAttrs7606(extra ...rawAttr7606) []rawAttr7606 {
	return append([]rawAttr7606{
		{flagTransitive, attrOrigin, []byte{0}},
		{flagTransitive, attrASPath, []byte{asSequence, 1, 0, 0, 0xfd, 0xea}},
		{flagTransitive, attrNextHop, []byte{10, 0, 0, 2}},
	}, extra...)
}

func TestBGPMalformedAttributeHandling(t *testing.T) {
	const opt, optTrans = flagOptional, flagOptional | flagTransitive
	p := pfx("10.1.0.0/16")
	cases := []struct {
		name     string
		attrs    []rawAttr7606
		external bool
		withdraw bool    // routes treated as withdrawn
		discard  []uint8 // attributes dropped, routes kept
		check    func(*pathAttrs) bool
	}{
		{name: "well formed", attrs: goodAttrs7606(rawAttr7606{optTrans, attrCommunities, []byte{0, 1, 0, 2}}),
			check: func(a *pathAttrs) bool { return len(a.Communities) == 1 }},
		{name: "origin length", attrs: []rawAttr7606{{flagTransitive, attrOrigin, []byte{0, 0}},
			{flagTransitive, attrASPath, nil}, {flagTransitive, attrNextHop, []byte{10, 0, 0, 2}}}, withdraw: true},
		{name: "origin value", attrs: []rawAttr7606{{flagTransitive, attrOrigin, []byte{3}},
			{flagTransitive, attrASPath, nil}, {flagTransitive, attrNextHop, []byte{10, 0, 0, 2}}}, withdraw: true},
		{name: "as path segment type", attrs: []rawAttr7606{{flagTransitive, attrOrigin, []byte{0}},
			{flagTransitive, attrASPath, []byte{9, 1, 0, 0, 0xfd, 0xea}}, {flagTransitive, attrNextHop, []byte{10, 0, 0, 2}}}, withdraw: true},
		{name: "as path overrun", attrs: []rawAttr7606{{flagTransitive, attrOrigin, []byte{0}},
			{flagTransitive, attrASPath, []byte{asSequence, 2, 0, 0, 0xfd, 0xea}}, {flagTransitive, attrNextHop, []byte{10, 0, 0, 2}}}, withdraw: true},
		{name: "as path empty segment", attrs: []rawAttr7606{{flagTransitive, attrOrigin, []byte{0}},
			{flagTransitive, attrASPath, []byte{asSequence, 0}}, {flagTransitive, attrNextHop, []byte{10, 0, 0, 2}}}, withdraw: true},
		{name: "next hop length", attrs: []rawAttr7606{{flagTransitive, attrOrigin, []byte{0}},
			{flagTransitive, attrASPath, nil}, {flagTransitive, attrNextHop, []byte{10, 0, 0}}}, withdraw: true},
		{name: "med length", attrs: goodAttrs7606(rawAttr7606{opt, attrMED, []byte{1, 2}}), withdraw: true},
		{name: "local pref length, internal", attrs: goodAttrs7606(rawAttr7606{flagTransitive, attrLocalPref, []byte{1}}), withdraw: true},
		{name: "local pref from external is ignored", attrs: goodAttrs7606(rawAttr7606{flagTransitive, attrLocalPref, []byte{1}}),
			external: true, check: func(a *pathAttrs) bool { return !a.HasLocalPref }},
		{name: "local pref kept from internal", attrs: goodAttrs7606(rawAttr7606{flagTransitive, attrLocalPref, []byte{0, 0, 0, 200}}),
			check: func(a *pathAttrs) bool { return a.HasLocalPref && a.LocalPref == 200 }},
		{name: "atomic aggregate length", attrs: goodAttrs7606(rawAttr7606{flagTransitive, attrAtomicAggregate, []byte{1}}),
			discard: []uint8{attrAtomicAggregate}, check: func(a *pathAttrs) bool { return !a.AtomicAggregate }},
		{name: "aggregator length", attrs: goodAttrs7606(rawAttr7606{optTrans, attrAggregator, []byte{0, 1, 10, 0, 0, 1}}),
			discard: []uint8{attrAggregator}, check: func(a *pathAttrs) bool { return !a.AggregatorAddr.IsValid() }},
		{name: "communities length", attrs: goodAttrs7606(rawAttr7606{optTrans, attrCommunities, []byte{0, 1, 0}}), withdraw: true},
		{name: "communities empty", attrs: goodAttrs7606(rawAttr7606{optTrans, attrCommunities, nil}), withdraw: true},
		{name: "extended communities length", attrs: goodAttrs7606(rawAttr7606{optTrans, attrExtCommunities, make([]byte, 7)}), withdraw: true},
		{name: "large communities length", attrs: goodAttrs7606(rawAttr7606{optTrans, attrLargeCommunity, make([]byte, 13)}), withdraw: true},
		{name: "originator id length", attrs: goodAttrs7606(rawAttr7606{opt, attrOriginatorID, []byte{1, 2, 3}}), withdraw: true},
		{name: "originator id from external is ignored", attrs: goodAttrs7606(rawAttr7606{opt, attrOriginatorID, []byte{1, 2, 3}}),
			external: true, check: func(a *pathAttrs) bool { return !a.OriginatorID.IsValid() }},
		{name: "cluster list length", attrs: goodAttrs7606(rawAttr7606{opt, attrClusterList, []byte{1, 2, 3, 4, 5}}), withdraw: true},
		{name: "cluster list from external is ignored", attrs: goodAttrs7606(rawAttr7606{opt, attrClusterList, []byte{1, 2, 3, 4, 5}}),
			external: true, check: func(a *pathAttrs) bool { return len(a.ClusterList) == 0 }},
		{name: "wrong flags on a well-known attribute", attrs: []rawAttr7606{{flagOptional | flagTransitive, attrOrigin, []byte{0}},
			{flagTransitive, attrASPath, nil}, {flagTransitive, attrNextHop, []byte{10, 0, 0, 2}}}, withdraw: true},
		{name: "wrong flags on an optional attribute", attrs: goodAttrs7606(rawAttr7606{flagTransitive, attrCommunities, []byte{0, 1, 0, 2}}), withdraw: true},
		{name: "aigp", attrs: goodAttrs7606(rawAttr7606{opt, attrAIGP, []byte{9, 0, 3, 1, 0, 11, 0, 0, 0, 0, 0, 0, 1, 0}}),
			check: func(a *pathAttrs) bool { return a.HasAIGP && a.AIGP == 256 }},
		{name: "aigp TLV length", attrs: goodAttrs7606(rawAttr7606{opt, attrAIGP, []byte{1, 0, 10, 0, 0, 0, 0, 0, 0, 1}}),
			discard: []uint8{attrAIGP}, check: func(a *pathAttrs) bool { return !a.HasAIGP }},
		{name: "aigp TLV overrun", attrs: goodAttrs7606(rawAttr7606{opt, attrAIGP, []byte{1, 0, 11, 0}}),
			discard: []uint8{attrAIGP}, check: func(a *pathAttrs) bool { return !a.HasAIGP }},
		{name: "aigp marked transitive", attrs: goodAttrs7606(rawAttr7606{optTrans, attrAIGP, []byte{1, 0, 11, 0, 0, 0, 0, 0, 0, 1, 0}}),
			discard: []uint8{attrAIGP}, check: func(a *pathAttrs) bool { return !a.HasAIGP }},
		// a label index is for labeled unicast (TestBGPPrefixSIDErrors); elsewhere it is not looked at
		{name: "prefix SID with a label index of an odd length on an unlabelled route", attrs: goodAttrs7606(rawAttr7606{optTrans, attrPrefixSID, []byte{1, 0, 1, 0}}),
			check: func(a *pathAttrs) bool { return len(a.PrefixSID) == 4 }},
		{name: "prefix SID TLV overrun", attrs: goodAttrs7606(rawAttr7606{optTrans, attrPrefixSID, []byte{1, 0, 7, 0}}),
			discard: []uint8{attrPrefixSID}, check: func(a *pathAttrs) bool { return len(a.PrefixSID) == 0 }},
		{name: "prefix SID not marked transitive", attrs: goodAttrs7606(rawAttr7606{opt, attrPrefixSID, encodeLabelIndex(1)}),
			discard: []uint8{attrPrefixSID}, check: func(a *pathAttrs) bool { return len(a.PrefixSID) == 0 }},
		{name: "d-path with unicast routes", attrs: goodAttrs7606(rawAttr7606{optTrans, attrDPath, []byte{1, 0, 0, 0, 1, 0, 1, 70}}), withdraw: true},
		{name: "d-path overrun", attrs: goodAttrs7606(rawAttr7606{optTrans, attrDPath, []byte{2, 0, 0, 0, 1, 0, 1, 70}}), withdraw: true},
		{name: "duplicate attribute: the first one counts", attrs: goodAttrs7606(
			rawAttr7606{opt, attrMED, []byte{0, 0, 0, 5}}, rawAttr7606{opt, attrMED, []byte{1, 2}}),
			check: func(a *pathAttrs) bool { return a.HasMED && a.MED == 5 }},
		{name: "missing as path", attrs: []rawAttr7606{{flagTransitive, attrOrigin, []byte{0}},
			{flagTransitive, attrNextHop, []byte{10, 0, 0, 2}}}, withdraw: true},
		{name: "missing next hop", attrs: []rawAttr7606{{flagTransitive, attrOrigin, []byte{0}},
			{flagTransitive, attrASPath, nil}}, withdraw: true},
		{name: "no attributes at all", withdraw: true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			u, err := decodeUpdateOpts(rawUpdate(c.attrs, p), updateOpts{as4: true, external: c.external})
			if err != nil {
				t.Fatalf("the session would be reset: %v", err)
			}
			if (u.Malformed != "") != c.withdraw {
				t.Fatalf("malformed = %q, want treat-as-withdraw %v", u.Malformed, c.withdraw)
			}
			if len(u.NLRI) != 1 || u.NLRI[0] != p {
				t.Fatalf("the routes to withdraw are lost: %v", u.NLRI)
			}
			if len(u.Discarded) != len(c.discard) || (len(c.discard) > 0 && u.Discarded[0] != c.discard[0]) {
				t.Fatalf("discarded %v, want %v", u.Discarded, c.discard)
			}
			if c.check != nil && !c.check(u.Attrs) {
				t.Fatalf("attributes %+v", u.Attrs)
			}
		})
	}
}

// An attribute that runs past the attributes field hides whatever follows it, but the
// NLRI field is still found, and its routes are withdrawn.
func TestBGPAttributeOverrunTreatedAsWithdraw(t *testing.T) {
	ab := []byte{flagTransitive, attrOrigin, 1, 0,
		flagOptional | flagTransitive, attrCommunities, 200, 0, 1} // claims 200 bytes, has 2
	b := binary.BigEndian.AppendUint16(nil, 0)
	b = binary.BigEndian.AppendUint16(b, uint16(len(ab)))
	b = append(b, ab...)
	b = appendPrefix(b, pfx("10.1.0.0/16"))
	u, err := decodeUpdate(b, true)
	if err != nil || u.Malformed == "" || len(u.NLRI) != 1 {
		t.Fatalf("err %v, update %+v", err, u)
	}
	// one stray byte where an attribute header should be
	b = binary.BigEndian.AppendUint16(nil, 0)
	b = binary.BigEndian.AppendUint16(b, 1)
	b = append(b, 0x40)
	b = appendPrefix(b, pfx("10.1.0.0/16"))
	if u, err = decodeUpdate(b, true); err != nil || u.Malformed == "" || len(u.NLRI) != 1 {
		t.Fatalf("err %v, update %+v", err, u)
	}
}

// What cannot be taken apart still resets the session: the message framing, the NLRI
// fields and the multiprotocol attributes.
func TestBGPUnparseableUpdateStillResets(t *testing.T) {
	good := goodAttrs7606()
	mp := func(nlri ...byte) rawAttr7606 {
		v := []byte{0, 2, 1, 16}
		v = append(v, make([]byte, 16)...)
		v = append(v, 0)
		return rawAttr7606{flagOptional, attrMPReach, append(v, nlri...)}
	}
	cases := map[string][]byte{
		"truncated message":       {0, 0, 0},
		"withdrawn overruns":      {0, 9, 0, 0},
		"attributes overrun":      {0, 0, 0, 9, 1},
		"nlri prefix length":      append(rawUpdate(good), 33, 1, 2, 3, 4, 5),
		"mp_reach truncated nlri": rawUpdate(append(good, mp(64, 0x20, 0x01))),
		"two mp_reach":            rawUpdate(append(good, mp(), mp())),
		"unknown well-known":      rawUpdate(append(good, rawAttr7606{flagTransitive, 99, []byte{1}}), pfx("10.1.0.0/16")),
	}
	for name, b := range cases {
		if u, err := decodeUpdate(b, true); err == nil {
			t.Errorf("%s: accepted: %+v", name, u)
		} else if _, ok := err.(*notifyError); !ok {
			t.Errorf("%s: %v is not a NOTIFICATION", name, err)
		}
	}
}

// A malformed UPDATE with MP_REACH_NLRI after the bad attribute: its routes are still
// found and reported, so that they can be withdrawn.
func TestBGPMalformedKeepsMPReachRoutes(t *testing.T) {
	v := []byte{0, 2, 1, 16}
	v = append(v, ip("2001:db8::1").AsSlice()...)
	v = append(v, 0)
	v = appendPrefix(v, pfx("2001:db8:1::/48"))
	attrs := []rawAttr7606{
		{flagTransitive, attrOrigin, []byte{0}},
		{flagTransitive, attrASPath, []byte{asSequence, 1, 0, 0, 0xfd, 0xea}},
		{flagOptional | flagTransitive, attrCommunities, []byte{1, 2, 3}},
		{flagOptional, attrMPReach, v},
	}
	u, err := decodeUpdate(rawUpdate(attrs), true)
	if err != nil || u.Malformed == "" || u.MPReach == nil || len(u.MPReach.NLRI) != 1 {
		t.Fatalf("err %v, update %+v", err, u)
	}
}

func hasBest(b *BGP, p netip.Prefix) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	d := b.dests[prefixNLRI(p)]
	return d != nil && d.best != nil
}

// The RIB side: the routes of a malformed UPDATE are withdrawn, the withdrawals it
// carries still apply, other routes of the neighbor stay, and the neighbor counts it.
func TestBGPTreatAsWithdraw(t *testing.T) {
	b, se, _ := softBGP(t, &PolicyConfig{}, NeighborConfig{SoftReconfigIn: true})
	feed := func(body []byte) *bgpUpdateMsg {
		t.Helper()
		u, err := decodeUpdateOpts(body, updateOpts{as4: true, external: true})
		if err != nil {
			t.Fatal(err)
		}
		b.handleUpdate(se, u)
		return u
	}
	a, c, d := pfx("10.1.0.0/16"), pfx("10.2.0.0/16"), pfx("10.3.0.0/16")
	v6 := pfx("2001:db8:1::/48")
	mp := []byte{0, 2, 1, 16}
	mp = append(mp, ip("2001:db8::2").AsSlice()...)
	mp = append(mp, 0)
	mp = appendPrefix(mp, v6)
	feed(rawUpdate(goodAttrs7606(rawAttr7606{flagOptional, attrMPReach, mp}), a, c, d))
	for _, p := range []netip.Prefix{a, c, d, v6} {
		if !hasBest(b, p) {
			t.Fatalf("%s not learned", p)
		}
	}

	// a and the IPv6 route are announced again with a broken COMMUNITIES attribute; the
	// same message withdraws c
	body := rawUpdate(goodAttrs7606(rawAttr7606{flagOptional | flagTransitive, attrCommunities, []byte{1, 2, 3}},
		rawAttr7606{flagOptional, attrMPReach, mp}), a)
	wd := appendPrefix(nil, c)
	body = append(append(binary.BigEndian.AppendUint16(nil, uint16(len(wd))), wd...), body[2:]...)
	if u := feed(body); u.Malformed == "" {
		t.Fatal("not reported as malformed")
	}
	for _, p := range []netip.Prefix{a, c, v6} {
		if hasBest(b, p) {
			t.Errorf("%s is still in the table", p)
		}
		if _, ok := se.adjIn[pathKey{n: prefixNLRI(p)}]; ok {
			t.Errorf("%s is still in the Adj-RIB-In", p)
		}
	}
	if !hasBest(b, d) {
		t.Errorf("%s, which the malformed UPDATE did not mention, is gone", d)
	}
	if got := se.peer.malformed.Load(); got != 1 {
		t.Errorf("malformed counter %d, want 1", got)
	}

	// attribute discard: the route is installed without the attribute
	feed(rawUpdate(goodAttrs7606(rawAttr7606{flagOptional | flagTransitive, attrAggregator, []byte{1, 2, 3}}), a))
	if !hasBest(b, a) {
		t.Fatalf("%s not learned again", a)
	}
	if se.peer.discarded.Load() != 1 || se.peer.malformed.Load() != 1 {
		t.Errorf("counters: %d discarded, %d malformed", se.peer.discarded.Load(), se.peer.malformed.Load())
	}
	var st BGPNeighborStatus
	for _, n := range b.NeighborStatus() {
		if n.Address == "10.0.0.2" {
			st = n
		}
	}
	if st.Malformed != 1 || st.Discarded != 1 {
		t.Errorf("neighbor status reports %d malformed, %d discarded", st.Malformed, st.Discarded)
	}
}

// End to end over TCP: a neighbor that sends a malformed UPDATE keeps its session, and
// the routes it sends afterwards are still accepted.
func TestBGPLiveMalformedUpdateKeepsSession(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	b, err := newBGP(&BGPConfig{ASN: 65000, ConnectRetry: 1, HoldTime: 90, Listen: "127.0.0.1:0",
		Neighbors: []NeighborConfig{{Address: "127.0.0.1", RemoteAS: 65002, Port: ln.Addr().(*net.TCPAddr).Port}}},
		netip.MustParseAddr("1.1.1.1"), loopRIB())
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go b.Run(ctx)

	conn, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if typ, _, err := readBGPMessage(conn); err != nil || typ != bgpOpen {
		t.Fatalf("expected OPEN: type %d, %v", typ, err)
	}
	send := func(m []byte) {
		t.Helper()
		if _, err := conn.Write(m); err != nil {
			t.Fatal(err)
		}
	}
	send(encodeOpen(&bgpOpenMsg{ASN: 65002, HoldTime: 90, RouterID: ip("2.2.2.2"), Families: []afiSafi{famIPv4}}))
	send(encodeKeepalive())
	// what the router sends from here on, a NOTIFICATION included, is recorded
	gotNotification := make(chan struct{})
	go func() {
		for {
			typ, _, err := readBGPMessage(conn)
			if err != nil {
				return
			}
			if typ == bgpNotification {
				close(gotNotification)
				return
			}
		}
	}()
	a, c := pfx("10.1.0.0/16"), pfx("10.2.0.0/16")
	attrs := []rawAttr7606{
		{flagTransitive, attrOrigin, []byte{0}},
		{flagTransitive, attrASPath, []byte{asSequence, 1, 0, 0, 0xfd, 0xea}},
		{flagTransitive, attrNextHop, []byte{127, 0, 0, 1}},
	}
	send(bgpMessage(bgpUpdate, rawUpdate(attrs, a)))
	ldpWait(t, "the first route", func() bool { return hasBest(b, a) })

	bad := append(attrs[:3:3], rawAttr7606{flagOptional | flagTransitive, attrCommunities, []byte{1, 2, 3}})
	send(bgpMessage(bgpUpdate, rawUpdate(bad, a)))
	ldpWait(t, "the malformed route to be withdrawn", func() bool { return !hasBest(b, a) })

	send(bgpMessage(bgpUpdate, rawUpdate(attrs, c)))
	ldpWait(t, "a route after the malformed UPDATE", func() bool { return hasBest(b, c) })
	select {
	case <-gotNotification:
		t.Fatal("the router sent a NOTIFICATION")
	default:
	}
	st := b.NeighborStatus()
	if len(st) != 1 || st[0].State != "Established" || st[0].Malformed != 1 {
		t.Fatalf("neighbor status %+v", st)
	}
}

// "show bgp neighbors" reports the RFC 7606 counters, and only for a neighbor that has some.
func TestCLIShowNeighborMalformedUpdates(t *testing.T) {
	_, c, out := newFakeRouter(t)
	cliRun(t, c, out, "show bgp neighbors 10.91.4.3")
	wantLines(t, out.String(), "Malformed updates: 3 treated as withdrawn, 1 attributes discarded")
	wantLines(t, out.String(), "Routes not advertised (attributes too large for a message): 2")
	out.Reset()
	cliRun(t, c, out, "show bgp neighbors 10.91.1.3")
	if strings.Contains(out.String(), "Malformed updates") {
		t.Errorf("counter shown for a neighbor without malformed updates:\n%s", out.String())
	}
}
