package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

// lsLinkHex is an NLRI written by hand: a link between two OSPF routers of area 0.
const lsLinkHex = "0002" + "0051" + "03" + "0000000000000007" +
	"0100" + "0018" + "02000004" + "0000fde8" + "02020004" + "00000000" + "02030004" + "01010101" +
	"0101" + "0018" + "02000004" + "0000fde8" + "02020004" + "00000000" + "02030004" + "02020202" +
	"01030004" + "0a000c01" + "01040004" + "0a000c02"

const lsLinkText = "[E][O][I0x7][N[c65000][a0.0.0.0][r1.1.1.1]][R[c65000][a0.0.0.0][r2.2.2.2]][L[i10.0.12.1][n10.0.12.2]]/664"

func TestLinkStateNLRIBytes(t *testing.T) {
	raw := mustHex(lsLinkHex)
	raw[3] = byte(len(raw) - 4)
	ns, _, bad, err := decodeLSNLRI(raw, false)
	if err != nil || bad.n != 0 || len(ns) != 1 {
		t.Fatalf("%v %v %v", ns, bad, err)
	}
	if got := ns[0].String(); got != lsLinkText {
		t.Errorf("text\n got %s\nwant %s", got, lsLinkText)
	}
	if got := appendLSNLRI(nil, ns[0]); !bytes.Equal(got, raw) {
		t.Errorf("sent on as %x\nreceived %x", got, raw)
	}
	// the encoder of our own routes writes the same bytes
	d := func(id uint32) *lsNodeDesc { return &lsNodeDesc{AS: 65000, HasArea: true, ID: lsRouterID(id)} }
	o := lsOrigin{lsProtoOSPF, 7, 65000}
	own := o.nlri(lsLink, d(0x01010101), lsAddrTLV(lsTLVNbr4, ip("10.0.12.2")), lsTLV{lsTLVRemoteNode, d(0x02020202).encode()}, lsAddrTLV(lsTLVIf4, ip("10.0.12.1")))
	if own != ns[0] {
		t.Errorf("encoded %x\nwant    %x", own.EVPN, ns[0].EVPN)
	}
}

func lsTestNLRI(typ uint16, tlvs ...lsTLV) []byte {
	v := append([]byte{lsProtoOSPF}, make([]byte, 8)...)
	for _, t := range tlvs {
		v = appendLSTLV(v, t.T, t.V)
	}
	return appendLSTLV(nil, typ, v)
}

// RFC 9552 section 8.2.2: which NLRI are left out, and that the others of the message stay.
func TestLinkStateNLRIErrors(t *testing.T) {
	node := func(ts ...lsTLV) []byte {
		var b []byte
		for _, x := range ts {
			b = appendLSTLV(b, x.T, x.V)
		}
		return b
	}
	as, area, rid := lsU32(lsTLVAS, 1), lsU32(lsTLVArea, 0), lsU32(lsTLVRouterID, 9)
	good := lsTestNLRI(lsNode, lsTLV{lsTLVLocalNode, node(as, area, rid)})
	for _, c := range []struct {
		name string
		b    []byte
		keep bool
	}{
		{"good", lsTestNLRI(lsPrefix4, lsTLV{lsTLVLocalNode, node(as, rid)}, lsReachTLV(pfx("10.0.0.0/8"))), true},
		{"unknown sub-tlv in order", lsTestNLRI(lsNode, lsTLV{lsTLVLocalNode, node(as, rid, lsU32(700, 1))}), true},
		{"unknown tlv", lsTestNLRI(lsNode, lsTLV{lsTLVLocalNode, node(as, rid)}, lsU32(9999, 1)), true},
		{"the same tlv twice, ordered by value", lsTestNLRI(lsLink, lsTLV{lsTLVLocalNode, node(rid)}, lsTLV{lsTLVRemoteNode, node(rid)}, lsU32(lsTLVIf4, 1), lsU32(lsTLVIf4, 2)), true},
		{"unknown nlri type, whatever is in it", appendLSTLV(nil, 77, []byte{1, 2, 3}), true},
		{"odd value of a known tlv", lsTestNLRI(lsNode, lsTLV{lsTLVLocalNode, node(lsTLV{lsTLVAS, []byte{1}}, rid)}), true}, // not the business of a propagator
		{"tlvs out of order", lsTestNLRI(lsLink, lsTLV{lsTLVRemoteNode, node(rid)}, lsTLV{lsTLVLocalNode, node(rid)}), false},
		{"longer before shorter", lsTestNLRI(lsNode, lsTLV{lsTLVLocalNode, node(rid)}, lsTLV{900, []byte{1, 2}}, lsTLV{900, []byte{3}}), false},
		{"sub-tlvs out of order", lsTestNLRI(lsNode, lsTLV{lsTLVLocalNode, node(rid, as)}), false},
		{"sub-tlv twice", lsTestNLRI(lsNode, lsTLV{lsTLVLocalNode, node(as, as, rid)}), false},
		{"tlv longer than the nlri", appendLSTLV(nil, lsNode, append(make([]byte, 9), 1, 0, 0, 9, 1)), false},
		{"sub-tlv longer than the tlv", lsTestNLRI(lsNode, lsTLV{lsTLVLocalNode, []byte{2, 0, 0, 9, 1}}), false},
		{"no room for the identifier", appendLSTLV(nil, lsNode, []byte{3, 0, 0}), false},
	} {
		for _, addPath := range []bool{false, true} {
			var b []byte
			for i, x := range [][]byte{good, c.b, good} {
				if addPath {
					b = binary.BigEndian.AppendUint32(b, uint32(i+1))
				}
				b = append(b, x...)
			}
			ns, ids, bad, err := decodeLSNLRI(b, addPath)
			want := 2
			if c.keep {
				want = 3
			}
			if err != nil || len(ns) != want || bad.n != 3-want || (bad.why != "") != !c.keep {
				t.Errorf("%s: %d routes, skipped %+v, err %v; want %d", c.name, len(ns), bad, err, want)
			}
			if addPath && (len(ids) != want || ids[len(ids)-1] != 3) {
				t.Errorf("%s: identifiers %v", c.name, ids)
			}
		}
	}
	// framing errors leave nothing to go on with
	for _, b := range [][]byte{{0}, {0, 1, 0}, {0, 1, 0, 9, 1}, append(slices.Clone(good), 0, 1)} {
		if _, _, _, err := decodeLSNLRI(b, false); err == nil {
			t.Errorf("%x accepted", b)
		}
	}
}

func lsUpdate(a *pathAttrs, reach, unreach []byte) []byte {
	var attrs []byte
	if reach != nil {
		attrs = encodeAttrs(a, true, false)
		attrs = appendAttr(attrs, flagOptional, attrMPReach, append([]byte{0x40, 4, 71, 4, 10, 0, 0, 2, 0}, reach...))
	}
	if unreach != nil {
		attrs = appendAttr(attrs, flagOptional, attrMPUnreach, append([]byte{0x40, 4, 71}, unreach...))
	}
	b := binary.BigEndian.AppendUint16([]byte{0, 0}, uint16(len(attrs)))
	return append(b, attrs...)
}

func lsNodeBytes(rid uint32) []byte {
	d := &lsNodeDesc{AS: 65000, HasArea: true, ID: lsRouterID(rid)}
	return appendLSNLRI(nil, lsOrigin{Proto: lsProtoOSPF, AS: 65000}.nlri(lsNode, d))
}

func TestLinkStateUpdateErrors(t *testing.T) {
	a := &pathAttrs{Origin: originIGP, HasLocalPref: true, LocalPref: 100, LinkState: encodeLSAttr([]lsTLV{{lsTLVNodeName, []byte("r1")}})}
	two := updateOpts{as4: true, lsDisable: true}
	u, err := decodeUpdateOpts(lsUpdate(a, lsNodeBytes(1), nil), two)
	if err != nil || len(u.MPReach.NLRI) != 1 || !bytes.Equal(u.Attrs.LinkState, a.LinkState) || u.MPReach.NextHop != ip("10.0.0.2") || u.Malformed != "" {
		t.Fatalf("%+v %v", u, err)
	}
	// a malformed attribute is dropped, the object stays
	for name, bad := range map[string][]byte{"overrun": {4, 2, 0, 9, 'r'}, "half a header": {4, 2, 0}} {
		x := a.clone()
		x.LinkState = bad
		u, err := decodeUpdateOpts(lsUpdate(x, lsNodeBytes(1), nil), two)
		if err != nil || len(u.MPReach.NLRI) != 1 || u.Attrs.LinkState != nil || !slices.Equal(u.Discarded, []uint8{attrLinkState}) || u.Malformed != "" {
			t.Errorf("%s: %+v %v", name, u, err)
		}
	}
	// the order of the attribute's TLVs, and what they are, do not matter
	x := a.clone()
	x.LinkState = append(appendLSTLV(nil, 60000, []byte{1}), a.LinkState...)
	if u, err := decodeUpdateOpts(lsUpdate(x, lsNodeBytes(1), nil), two); err != nil || !bytes.Equal(u.Attrs.LinkState, x.LinkState) {
		t.Errorf("unordered attribute: %v", err)
	}
	// broken framing costs the family, or the session when there is no other family
	for _, m := range [][]byte{lsUpdate(a, []byte{0, 1, 0, 99}, nil), lsUpdate(nil, nil, []byte{0, 1, 0, 99})} {
		if u, err := decodeUpdateOpts(m, two); err != nil || !u.LSDisable {
			t.Errorf("with other families: %+v %v", u, err)
		}
		if _, err := decodeUpdateOpts(m, updateOpts{as4: true}); err == nil {
			t.Error("link state alone: the session must be reset")
		}
	}
}

// lsBGP is a speaker with an eBGP neighbor and an iBGP one, both with link state.
func lsBGP(t *testing.T) (*BGP, *session, *session) {
	b, se, si := policyBGP(t, nil, NeighborConfig{})
	for _, s := range []*session{se, si} {
		s.families = map[afiSafi]bool{famIPv4: true, famLS: true}
		s.localAddr, s.as4 = s.local4, true
		b.sessions[s] = struct{}{}
	}
	return b, se, si
}

func lsSent(t *testing.T, s *session) []*bgpUpdateMsg {
	t.Helper()
	s.qmu.Lock()
	defer s.qmu.Unlock()
	var out []*bgpUpdateMsg
	for _, m := range s.queue {
		u, err := decodeUpdateOpts(m[bgpHeaderLen:], updateOpts{as4: true, addPath: func(f afiSafi) bool { return s.addTX[f] }})
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, u)
	}
	s.queue, s.qbytes = nil, 0
	return out
}

func lsCount(b *BGP) int {
	n := 0
	for k := range b.dests {
		if k.Fam == famLS {
			n++
		}
	}
	return n
}

func lsHandle(t *testing.T, b *BGP, s *session, m []byte) {
	t.Helper()
	u, err := decodeUpdateOpts(m, updateOpts{as4: true, lsDisable: len(s.families) > 1})
	if err != nil {
		t.Fatal(err)
	}
	b.handleUpdate(s, u)
}

// A router between two others passes on what it does not know, byte for byte.
func TestLinkStatePropagation(t *testing.T) {
	b, se, si := lsBGP(t)
	attr := append(appendLSTLV(nil, 65000, []byte{9, 9}), encodeLSAttr([]lsTLV{{lsTLVNodeName, []byte("r1")}})...)
	unknown := appendLSTLV(nil, 40, []byte{1, 2, 3})
	other := lsTestNLRI(lsNode, lsTLV{lsTLVLocalNode, appendLSTLV(nil, 777, []byte{1})}, lsU32(9999, 5))
	a := &pathAttrs{Origin: originIGP, ASPath: []asSegment{{asSequence, []uint32{65002}}}, LinkState: attr}
	raw := slices.Concat(lsNodeBytes(1), other, unknown)
	lsHandle(t, b, se, lsUpdate(a, raw, nil))
	if n := lsCount(b); n != 3 {
		t.Fatalf("%d routes", n)
	}
	var got []byte
	for _, u := range lsSent(t, si) {
		if u.MPReach.NextHop != ip("10.0.0.2") { // iBGP: unchanged
			t.Errorf("next hop %v", u.MPReach.NextHop)
		}
		if !bytes.Equal(u.Attrs.LinkState, attr) {
			t.Errorf("attribute %x, want %x", u.Attrs.LinkState, attr)
		}
		for _, n := range u.MPReach.NLRI {
			got = appendLSNLRI(got, n)
		}
	}
	if !bytes.Equal(got, raw) {
		t.Errorf("sent %x\nwant %x", got, raw)
	}
	// no main RIB route, and the eBGP side gets nothing of its own back
	if len(b.mrib.All()) != 0 || len(lsSent(t, se)) != 0 {
		t.Error("link state left the BGP table")
	}

	// from the iBGP side to the eBGP side: this router's address and AS
	lsHandle(t, b, si, lsUpdate(&pathAttrs{Origin: originIGP, HasLocalPref: true, LocalPref: 100, LinkState: attr}, lsNodeBytes(5), nil))
	us := lsSent(t, se)
	if len(us) != 1 || us[0].MPReach.NextHop != ip("10.0.0.1") || us[0].Attrs.asPathString() != "65000" || !bytes.Equal(us[0].Attrs.LinkState, attr) {
		t.Fatalf("to eBGP: %+v", us)
	}
	// withdrawn again
	lsHandle(t, b, si, lsUpdate(nil, nil, lsNodeBytes(5)))
	if us = lsSent(t, se); len(us) != 1 || us[0].MPUnreach == nil || len(us[0].MPUnreach.NLRI) != 1 || lsCount(b) != 3 {
		t.Fatalf("withdrawal: %+v", us)
	}
}

func TestLinkStateReflection(t *testing.T) {
	b, _, si := lsBGP(t)
	b.routerID = ip("1.1.1.1")
	si.peer.cfg.RRClient, si.remoteID = true, ip("7.7.7.7")
	s2 := &session{peer: &Peer{addr: ip("10.0.2.2"), ibgp: true, cfg: NeighborConfig{RemoteAS: 65000}}, local4: ip("10.0.2.1"), localAddr: ip("10.0.2.1"), as4: true,
		families: map[afiSafi]bool{famLS: true}, adjOut: map[nlri]struct{}{}}
	b.sessions[s2] = struct{}{}
	lsHandle(t, b, si, lsUpdate(&pathAttrs{Origin: originIGP, HasLocalPref: true, LocalPref: 100}, lsNodeBytes(5), nil))
	us := lsSent(t, s2)
	if len(us) != 1 || us[0].MPReach.NextHop != ip("10.0.0.2") || us[0].Attrs.OriginatorID != ip("7.7.7.7") || len(us[0].Attrs.ClusterList) != 1 {
		t.Fatalf("reflected: %+v", us)
	}
}

func TestLinkStateFamilyGivenUp(t *testing.T) {
	b, se, si := lsBGP(t)
	a := &pathAttrs{Origin: originIGP, ASPath: []asSegment{{asSequence, []uint32{65002}}}}
	se.adjIn = map[pathKey]adjInRoute{}
	lsHandle(t, b, se, lsUpdate(a, slices.Concat(lsNodeBytes(1), lsNodeBytes(2)), nil))
	lsHandle(t, b, si, lsUpdate(&pathAttrs{Origin: originIGP, HasLocalPref: true, LocalPref: 100}, lsNodeBytes(3), nil))
	b.handleUpdate(se, &bgpUpdateMsg{Attrs: &pathAttrs{Origin: originIGP, NextHop: ip("10.0.0.2"), ASPath: a.ASPath}, NLRI: []netip.Prefix{pfx("10.9.0.0/16")}})
	if lsCount(b) != 3 || se.nrecv != 3 {
		t.Fatalf("%d routes, %d received", lsCount(b), se.nrecv)
	}
	lsHandle(t, b, se, lsUpdate(a, []byte{0, 1, 0, 99}, nil))
	if lsCount(b) != 1 || se.nrecv != 1 || !se.lsOff || b.dests[prefixNLRI(pfx("10.9.0.0/16"))] == nil || !se.eorIn[famLS] {
		t.Fatalf("after the broken message: %d routes, %d received, eor %v", lsCount(b), se.nrecv, se.eorIn)
	}
	for k := range se.adjIn {
		if k.n.Fam == famLS {
			t.Error("still in the Adj-RIB-In")
		}
	}
	// nothing more is taken from this neighbor, and a withdrawal is no End-of-RIB for IPv4
	lsHandle(t, b, se, lsUpdate(a, lsNodeBytes(4), nil))
	lsHandle(t, b, se, lsUpdate(nil, nil, lsNodeBytes(4)))
	if lsCount(b) != 1 || se.eorIn[famIPv4] {
		t.Fatalf("%d routes, eor %v", lsCount(b), se.eorIn)
	}
	// the other neighbor is not concerned
	lsHandle(t, b, si, lsUpdate(&pathAttrs{Origin: originIGP, HasLocalPref: true, LocalPref: 100}, lsNodeBytes(6), nil))
	if lsCount(b) != 2 {
		t.Error("the other neighbor's routes are ignored too")
	}
}

func TestLinkStateMalformedIsNoEndOfRIB(t *testing.T) {
	b, se, _ := lsBGP(t)
	bad := appendLSTLV(nil, lsNode, []byte{1})
	lsHandle(t, b, se, lsUpdate(nil, nil, bad))
	if se.eorIn[famLS] || se.peer.lsBad.Load() != 1 {
		t.Fatalf("eor %v, counted %d", se.eorIn, se.peer.lsBad.Load())
	}
	lsHandle(t, b, se, lsUpdate(nil, nil, []byte{}))
	if !se.eorIn[famLS] {
		t.Error("End-of-RIB not seen")
	}
}

// Section 8.2.2: a route that has become too large loses its attribute, not its object.
func TestLinkStateTooLarge(t *testing.T) {
	b, _, si := lsBGP(t)
	n := lsOrigin{Proto: lsProtoOSPF, AS: 65000}.nlri(lsNode, &lsNodeDesc{AS: 65000, ID: lsRouterID(1)})
	b.SetLocal(n, &pathAttrs{Origin: originIGP, LinkState: encodeLSAttr([]lsTLV{{lsTLVOpaqueNode, make([]byte, 3900)}})}, nil)
	if us := lsSent(t, si); len(us) != 1 || len(us[0].Attrs.LinkState) != 3904 || us[0].MPReach.NextHop != ip("10.0.1.1") {
		t.Fatalf("one that fits: %+v", us)
	}
	big := &pathAttrs{Origin: originIGP, LinkState: encodeLSAttr([]lsTLV{{lsTLVOpaqueNode, make([]byte, 4100)}})}
	b.SetLocal(n, big, nil)
	if us := lsSent(t, si); len(us) != 1 || us[0].MPReach == nil || us[0].Attrs.LinkState != nil || si.peer.oversize.Load() != 1 {
		t.Fatalf("one that does not: %+v", us)
	}
	if len(b.dests[n].best.Attrs.LinkState) != 4104 {
		t.Error("the table's own copy was changed")
	}
	// too large even so
	big = big.clone()
	big.Communities = make([]uint32, 1100)
	b.SetLocal(n, big, nil)
	if us := lsSent(t, si); len(us) != 1 || us[0].MPUnreach == nil {
		t.Fatalf("still too large: %+v", us)
	}
}

// Two sessions over TCP: the family, ADD-PATH for it, route refresh and withdrawal.
func TestLinkStateLive(t *testing.T) {
	pa, pb := freePort(t, "127.0.0.1"), freePort(t, "127.0.0.2")
	fam := []string{"link-state"}
	mk := func(rid, me, peer string, port, peerPort int, passive bool) *BGP {
		n := NeighborConfig{Address: peer, RemoteAS: 65000, Port: peerPort, Passive: passive, Families: fam, AddPath: "tx-all", AddPathRX: true}
		if !passive {
			n.LocalAddress = me
		}
		b, err := newBGP(&BGPConfig{ASN: 65000, Listen: me + ":" + strconv.Itoa(port), HoldTime: 9, ConnectRetry: 1, Neighbors: []NeighborConfig{n}}, ip(rid), loopRIB())
		if err != nil {
			t.Fatal(err)
		}
		b.log = discardLogger()
		return b
	}
	a := mk("1.1.1.1", "127.0.0.1", "127.0.0.2", pa, pb, false)
	b := mk("2.2.2.2", "127.0.0.2", "127.0.0.1", pb, 0, true)
	o := lsOrigin{Proto: lsProtoISIS2, AS: 65000}
	node := o.nlri(lsNode, &lsNodeDesc{AS: 65000, ID: []byte{0, 0, 0, 0, 0, 1}})
	attr := encodeLSAttr([]lsTLV{{lsTLVNodeName, []byte("r1")}})
	a.SetLocal(node, &pathAttrs{Origin: originIGP, LinkState: attr}, nil)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go a.Run(ctx)
	go b.Run(ctx)
	have := func() []LSRoute {
		rs, err := b.LinkState(url.Values{})
		if err != nil {
			t.Fatal(err)
		}
		return rs
	}
	waitFor(t, 10*time.Second, "the node", func() bool { return len(have()) == 1 })
	r := have()[0]
	if r.Prefix != "[V][L2][I0x0][N[c65000][s0000.0000.0001.00]]/264" || r.NextHop != "127.0.0.1" || r.From != "127.0.0.1" || len(r.Attributes) != 1 || r.Attributes[0].Value != "r1" {
		t.Errorf("route %+v", r)
	}
	if st := b.NeighborStatus()[0]; !strings.Contains(st.AddPath["link-state"], "RX") || st.PfxRcvd["link-state"] != 1 || !slices.Equal(st.Families, []string{"link-state"}) {
		t.Errorf("neighbor %+v", st)
	}
	link := o.nlri(lsLink, &lsNodeDesc{AS: 65000, ID: []byte{0, 0, 0, 0, 0, 1}}, lsTLV{lsTLVRemoteNode, (&lsNodeDesc{AS: 65000, ID: []byte{0, 0, 0, 0, 0, 2}}).encode()})
	a.SetLocal(link, &pathAttrs{Origin: originIGP}, nil)
	waitFor(t, 5*time.Second, "the link", func() bool { return len(have()) == 2 })
	a.RemoveLocal(node)
	waitFor(t, 5*time.Second, "the withdrawal", func() bool { rs := have(); return len(rs) == 1 && rs[0].NLRIType == "link" })
}

// ---- the producer

type fakeLSDB struct {
	m   uint64
	ids []uint32
}

func (d *fakeLSDB) mark() uint64 { return d.m }
func (d *fakeLSDB) size() int    { return len(d.ids) }
func (d *fakeLSDB) objects(o lsOrigin) map[nlri][]byte {
	c := newLSObjects(o)
	for _, id := range d.ids {
		c.node(&lsNodeDesc{AS: o.AS, ID: lsRouterID(id)}, []lsTLV{{lsTLVNodeFlags, []byte{0}}})
	}
	return c.m
}

func TestLinkStateThrottle(t *testing.T) {
	b, _, si := lsBGP(t)
	var db *fakeLSDB
	feed := func(d LSDistribute) []*lsFeed {
		return []*lsFeed{{proto: lsProtoOSPF, conf: d, read: func() lsDB {
			if db == nil {
				return nil
			}
			c := *db
			return &c
		}}}
	}
	p := &lsProducer{log: discardLogger()}
	p.set(b, 65000, feed(LSDistribute{Throttle: 10}))
	now := time.Now()
	step := func(after time.Duration, want int, what string) {
		t.Helper()
		now = now.Add(after)
		p.tick(now)
		if n := lsCount(b); n != want {
			t.Fatalf("%s: %d routes, want %d", what, n, want)
		}
	}
	step(0, 0, "the protocol is not up yet")
	db = &fakeLSDB{1, []uint32{1, 2}}
	step(time.Second, 2, "the first database goes out at once")
	lsSent(t, si)
	db = &fakeLSDB{2, []uint32{1, 2}}
	step(time.Second, 2, "waiting")
	if s := p.status(now)[0]; !s.Waiting || s.Nodes != 2 || !s.Running {
		t.Errorf("status %+v", s)
	}
	step(9*time.Second, 2, "a refresh")
	if us := lsSent(t, si); len(us) != 0 {
		t.Errorf("a refresh without a change sends %d updates", len(us))
	}
	db = &fakeLSDB{3, []uint32{1}}
	step(time.Second, 1, "a refresh does not start the timer")
	if us := lsSent(t, si); len(us) != 1 || us[0].MPUnreach == nil {
		t.Errorf("only the node that went is withdrawn: %+v", us)
	}
	db = &fakeLSDB{4, nil}
	step(time.Second, 1, "too early")
	db = &fakeLSDB{5, []uint32{1, 3}}
	step(8*time.Second, 1, "still too early")
	step(time.Second, 2, "the interval is over: only the last state")
	if us := lsSent(t, si); len(us) != 1 || us[0].MPReach == nil {
		t.Errorf("node 1 did not change: %+v", us)
	}

	// another instance-id: other routes, now, and the old ones go
	p.set(b, 65000, feed(LSDistribute{Throttle: 10, InstanceID: 9}))
	step(time.Second, 2, "instance-id changed")
	for n := range b.dests {
		if parseLSKey(n).instance != 9 {
			t.Errorf("left over: %s", n)
		}
	}
	// a new BGP instance gets everything
	b2, _, _ := lsBGP(t)
	p.set(b2, 65000, feed(LSDistribute{Throttle: 10, InstanceID: 9}))
	b = b2
	step(time.Second, 2, "BGP restarted")
	p.set(b, 65000, nil)
	step(0, 0, "not distributed any more")
	p.set(b, 65000, feed(LSDistribute{}))
	step(time.Second, 2, "again")
	p.stop()
	if lsCount(b) != 0 {
		t.Error("the routes stay after the stop")
	}
}

// lsTexts are the objects of a database as text, with their attributes.
func lsTexts(db lsDB, o lsOrigin) map[string]string {
	out := map[string]string{}
	if db == nil {
		return out
	}
	for n, a := range db.objects(o) {
		var l []string
		for _, f := range lsRoute(n, BGPRouteStatus{}, a).Attributes {
			l = append(l, f.Name+"="+f.Value)
		}
		s := n.String()
		out[s[:strings.LastIndex(s, "/")]] = strings.Join(l, " ")
	}
	return out
}

func lsWant(t *testing.T, got map[string]string, want ...string) {
	t.Helper()
	m := map[string]string{}
	for i := 0; i < len(want); i += 2 {
		m[want[i]] = want[i+1]
	}
	for k, v := range m {
		if g, ok := got[k]; !ok || g != v {
			t.Errorf("%s\n   got  %q (there: %v)\n   want %q", k, g, ok, v)
		}
	}
	for k, v := range got {
		if _, ok := m[k]; !ok {
			t.Errorf("not expected: %s %q", k, v)
		}
	}
}

// lsAgree waits until every router reports the same objects, which RFC 9552 asks of
// several producers of one domain, and the ones listed.
func lsAgree(t *testing.T, o lsOrigin, dbs []func() lsDB, want ...string) {
	t.Helper()
	var last map[string]string
	end := time.Now().Add(40 * time.Second)
	for time.Now().Before(end) {
		same := true
		last = lsTexts(dbs[0](), o)
		for _, d := range dbs[1:] {
			same = same && reflect.DeepEqual(last, lsTexts(d(), o))
		}
		if same && len(last) == len(want)/2 {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	lsWant(t, last, want...)
	for i, d := range dbs[1:] {
		if x := lsTexts(d(), o); !reflect.DeepEqual(last, x) {
			t.Errorf("router %d reports something else than router 0:\n%v\n%v", i+1, x, last)
		}
	}
}

func TestLinkStateFromOSPF(t *testing.T) {
	t.Parallel()
	l := newOSPFLab(t)
	// r1 --p2p-- r2 ==LAN== r3
	r1 := l.router("r1", "1.1.1.1", OSPFConfig{}, labIf{seg: "p", addr: "10.0.12.1/24", cost: 10}, labIf{addr: "192.0.2.1/32", loop: true})
	r2 := l.router("r2", "2.2.2.2", OSPFConfig{}, labIf{seg: "p", addr: "10.0.12.2/24", cost: 20}, labIf{seg: "lan", addr: "10.0.23.2/24", cost: 5, bcast: true, prio: new(int)})
	one := 1
	r3 := l.router("r3", "3.3.3.3", OSPFConfig{}, labIf{seg: "lan", addr: "10.0.23.3/24", cost: 7, net: "broadcast", prio: &one})
	n := func(r string) string { return "[V][O][I0x5][N[c65000][a0.0.0.0][r" + r + "]]" }
	p := func(r, p string) string {
		return "[T][O][I0x5][N[c65000][a0.0.0.0][r" + r + "]][P[o0x01][p" + p + "]]"
	}
	e := func(a, b, l string) string {
		return "[E][O][I0x5][N[c65000][a0.0.0.0][r" + a + "]][R[c65000][a0.0.0.0][r" + b + "]][L" + l + "]"
	}
	eventually(t, 40*time.Second, "the LAN", func() bool {
		return len(lsTexts(r1.linkState(), lsOrigin{lsProtoOSPF, 5, 65000})) == 14
	})
	// which router became DR depends on who was first: r2 has priority 1 as well
	dr := "3.3.3.3][d10.0.23.3"
	if _, ok := lsTexts(r1.linkState(), lsOrigin{lsProtoOSPF, 5, 65000})[n(dr)]; !ok {
		dr = "2.2.2.2][d10.0.23.2"
	}
	lsAgree(t, lsOrigin{lsProtoOSPF, 5, 65000}, []func() lsDB{r1.linkState, r2.linkState, r3.linkState},
		n("1.1.1.1"), "node_flags=none", n("2.2.2.2"), "node_flags=none", n("3.3.3.3"), "node_flags=none", n(dr), "node_flags=none",
		e("1.1.1.1", "2.2.2.2", "[i10.0.12.1][n10.0.12.2]"), "igp_metric=10", e("2.2.2.2", "1.1.1.1", "[i10.0.12.2][n10.0.12.1]"), "igp_metric=20",
		e("2.2.2.2", dr, "[i10.0.23.2]"), "igp_metric=5", e("3.3.3.3", dr, "[i10.0.23.3]"), "igp_metric=7",
		e(dr, "2.2.2.2", "[n10.0.23.2]"), "igp_metric=0", e(dr, "3.3.3.3", "[n10.0.23.3]"), "igp_metric=0",
		p("1.1.1.1", "192.0.2.1/32"), "metric=0", p("1.1.1.1", "10.0.12.0/24"), "metric=10", p("2.2.2.2", "10.0.12.0/24"), "metric=20",
		p(dr, "10.0.23.0/24"), "metric=0")
}

func TestLinkStateFromOSPFv3(t *testing.T) {
	t.Parallel()
	l := newOSPF6Lab(t)
	r1 := l.router("r1", "1.1.1.1", OSPF6Config{}, labIf6{seg: "p", addr: "2001:db8:12::1/64", ll: "fe80::1", cost: 10}, labIf6{addr: "2001:db8:1::1/128", loop: true})
	r2 := l.router("r2", "2.2.2.2", OSPF6Config{}, labIf6{seg: "p", addr: "2001:db8:12::2/64", ll: "fe80::2", cost: 20}, labIf6{seg: "lan", addr: "2001:db8:23::2/64", ll: "fe80::22", cost: 5, bcast: true, prio: new(int)})
	r3 := l.router("r3", "3.3.3.3", OSPF6Config{}, labIf6{seg: "lan", addr: "2001:db8:23::3/64", ll: "fe80::33", cost: 7, bcast: true})
	n := func(r string) string { return "[V][O3][I0x0][N[c65000][a0.0.0.0][r" + r + "]]" }
	p := func(r, p string) string {
		return "[T][O3][I0x0][N[c65000][a0.0.0.0][r" + r + "]][P[o0x01][p" + p + "]]"
	}
	e := func(a, b, l string) string {
		return "[E][O3][I0x0][N[c65000][a0.0.0.0][r" + a + "]][R[c65000][a0.0.0.0][r" + b + "]][L[l" + l + "]]"
	}
	dr := "3.3.3.3][d0.0.0.10"
	lsAgree(t, lsOrigin{lsProtoOSPF6, 0, 65000}, []func() lsDB{r1.linkState, r2.linkState, r3.linkState},
		n("1.1.1.1"), "node_flags=router, v6", n("2.2.2.2"), "node_flags=router, v6", n("3.3.3.3"), "node_flags=router, v6", n(dr), "node_flags=none",
		e("1.1.1.1", "2.2.2.2", "10.10"), "igp_metric=10", e("2.2.2.2", "1.1.1.1", "10.10"), "igp_metric=20",
		e("2.2.2.2", dr, "11.10"), "igp_metric=5", e("3.3.3.3", dr, "10.10"), "igp_metric=7",
		"[E][O3][I0x0][N[c65000][a0.0.0.0][r"+dr+"]][R[c65000][a0.0.0.0][r2.2.2.2]][L[l10.11]]", "igp_metric=0",
		"[E][O3][I0x0][N[c65000][a0.0.0.0][r"+dr+"]][R[c65000][a0.0.0.0][r3.3.3.3]][L[l10.10]]", "igp_metric=0",
		p("1.1.1.1", "2001:db8:1::1/128"), "metric=0",
		p("1.1.1.1", "2001:db8:12::/64"), "metric=10", p("2.2.2.2", "2001:db8:12::/64"), "metric=20",
		p(dr, "2001:db8:23::/64"), "metric=0")
}

func TestLinkStateFromISIS(t *testing.T) {
	t.Parallel()
	net := newISISNet(t)
	ifc := func(name string, m, prio int, bcast bool) ISISIfaceConf {
		c := fastIf(name)
		c.Metric, c.Priority = m, &prio
		if bcast {
			c.Network = "broadcast"
		}
		return c
	}
	r1 := net.router(isisCfg("r1", "0001", "", ifc("eth0", 10, 64, false), ISISIfaceConf{Name: "lo"}),
		isisIf{"eth0", "p", "10.0.12.1/24"}, isisIf{"lo", "", "192.0.2.1/32"})
	r2 := net.router(isisCfg("r2", "0002", "", ifc("eth0", 20, 64, false), ifc("eth1", 5, 1, true)),
		isisIf{"eth0", "p", "10.0.12.2/24"}, isisIf{"eth1", "lan", "10.0.23.2/24"})
	r3 := net.router(isisCfg("r3", "0003", "", ifc("eth0", 7, 100, true)), isisIf{"eth0", "lan", "10.0.23.3/24"})
	net.start()
	if r1.s.linkState(1) != nil {
		t.Error("a level the router does not run")
	}
	o := lsOrigin{lsProtoISIS2, 0, 65000}
	db := func(r *isisRouter) func() lsDB { return func() lsDB { return r.s.linkState(2) } }
	pn := ""
	eventually(t, 40*time.Second, "the pseudonode", func() bool {
		for k := range lsTexts(db(r1)(), o) {
			if strings.HasPrefix(k, "[V]") && !strings.HasSuffix(k, ".00]]") {
				pn = k[strings.LastIndex(k, "[s")+2 : len(k)-2]
				return strings.HasPrefix(pn, "0000.0000.0003.")
			}
		}
		return false
	})
	n := func(r string) string { return "[V][L2][I0x0][N[c65000][s" + r + "]]" }
	p := func(r, p string) string { return "[T][L2][I0x0][N[c65000][s" + r + "]][P[p" + p + "]]" }
	e := func(a, b, l string) string {
		return "[E][L2][I0x0][N[c65000][s" + a + "]][R[c65000][s" + b + "]][L" + l + "]"
	}
	const s1, s2, s3 = "0000.0000.0001.00", "0000.0000.0002.00", "0000.0000.0003.00"
	got := lsTexts(db(r1)(), o)
	link12 := ""
	for k := range got { // whether the link carries addresses is up to the router that reports it
		if strings.HasPrefix(k, "[E]") && strings.Contains(k, "[N[c65000][s"+s1) {
			link12 = k[strings.LastIndex(k, "[L")+2 : len(k)-1]
		}
	}
	t.Logf("link descriptors of r1's link: %q", link12)
	flags := func(host string) string { return "node_flags=none name=" + host + " isis_area=49.0001" }
	lsAgree(t, o, []func() lsDB{db(r1), db(r2), db(r3)},
		n(s1), flags("r1"), n(s2), flags("r2"), n(s3), flags("r3"), n(pn), "node_flags=none",
		e(s1, s2, link12), "igp_metric=10", e(s2, s1, ""), "igp_metric=20", e(s2, pn, ""), "igp_metric=5", e(s3, pn, ""), "igp_metric=7",
		e(pn, s2, ""), "igp_metric=0", e(pn, s3, ""), "igp_metric=0",
		p(s1, "192.0.2.1/32"), "prefix_flags=none metric=0", p(s1, "10.0.12.0/24"), "prefix_flags=none metric=10",
		p(s2, "10.0.12.0/24"), "prefix_flags=none metric=20", p(s2, "10.0.23.0/24"), "prefix_flags=none metric=5", p(s3, "10.0.23.0/24"), "prefix_flags=none metric=7")
}

// ---- databases put together by hand

func lsOSPFTestDB(rid uint32, lsas ...*ospfLSA) *OSPF {
	o := &OSPF{rid: rid, lsdb: map[lsaKey]*ospfLSA{}}
	for _, l := range lsas {
		l.at = time.Now()
		o.lsdb[l.lsaKey] = l
	}
	return o
}

func lsAddrU32(s string) uint32 { return addrToU32(ip(s)) }

func opaqueTLVs(ts ...lsTLV) []byte {
	var b []byte
	for _, t := range ts {
		b = appendLSTLV(b, t.T, t.V)
		for len(b)%4 != 0 {
			b = append(b, 0)
		}
	}
	return b
}

// What the live labs do not have: areas, externals, NSSA, TE, unnumbered links, and
// routers that are gone or not linked both ways.
func TestLinkStateOSPFDatabase(t *testing.T) {
	lsa := func(typ uint8, area, id, adv uint32, opts uint8, body []byte) *ospfLSA {
		return buildLSA(lsaKey{typ, id, adv, area}, opts, initialSeq, body)
	}
	p2p := func(id, data uint32, m uint16) routerLink {
		return routerLink{ID: id, Data: data, Type: linkP2P, Metric: m}
	}
	te := opaqueTLVs(lsTLV{2, opaqueTLVs(lsTLV{1, []byte{1}}, lsU32(2, 2), lsAddrTLV(3, ip("10.0.12.1")), lsU32(5, 77), lsU32(9, 5), lsTLV{16, []byte{0, 0, 0, 1, 0, 0, 0, 2}})})
	virt := routerLink{ID: 9, Data: 1, Type: linkVirtual, Metric: 4}
	gone := lsa(lsaExternal, 0, lsAddrU32("203.0.113.0"), 2, optE, encodeExternalLSATag(0xffffff00, 5, true, 0, 0))
	gone.baseAge = maxAge
	o := lsOSPFTestDB(1,
		lsa(lsaRouter, 0, 1, 1, optE, encodeRouterLSA(0, []routerLink{p2p(2, lsAddrU32("10.0.12.1"), 10), p2p(3, 4, 6), virt, p2p(8, lsAddrU32("10.0.18.1"), 1)})),
		lsa(lsaRouter, 0, 2, 2, optE, encodeRouterLSA(3, []routerLink{p2p(1, lsAddrU32("10.0.12.2"), 11)})),
		lsa(lsaRouter, 0, 3, 3, optE, encodeRouterLSA(0, []routerLink{p2p(1, 9, 6)})),
		lsa(lsaRouter, 0, 8, 8, optE, encodeRouterLSA(0, []routerLink{{ID: lsAddrU32("10.8.0.0"), Data: 0xffff0000, Type: linkStub, Metric: 1}})), // does not know router 1
		lsa(lsaRouter, 0, 9, 9, optE, encodeRouterLSA(1, []routerLink{{ID: 1, Data: 7, Type: linkVirtual, Metric: 4}})),
		lsa(lsaOpaqueArea, 0, 1<<24, 1, 0, te), lsa(lsaOpaqueArea, 0, 1<<24|1, 2, 0, opaqueTLVs(lsAddrTLV(1, ip("192.0.2.2")))),
		lsa(lsaOpaqueArea, 0, 4<<24, 2, 0, opaqueTLVs(lsTLV{7, []byte("two\x1b[2J")})),
		lsa(lsaSummary, 0, lsAddrU32("10.50.0.0"), 2, 0, encodeSummaryLSA(0xffff0000, 30)),
		lsa(lsaSummary, 0, lsAddrU32("10.51.0.0"), 2, 0, encodeSummaryLSA(0xffff0000, lsInfinity)),
		lsa(lsaASBRSum, 0, 70, 2, 0, encodeSummaryLSA(0, 9)),
		lsa(lsaExternal, 0, lsAddrU32("198.51.100.0"), 70, optE, encodeExternalLSATag(0xffffff00, 20, true, lsAddrU32("10.0.12.9"), 99)),
		lsa(lsaExternal, 0, lsAddrU32("198.51.100.0"), 71, optE, encodeExternalLSATag(0xffffff00, 20, false, 0, 0)), // nobody can reach 71
		gone,
		lsa(lsaRouter, 5, 1, 1, 0, encodeRouterLSA(1, nil)), lsa(lsaNSSA, 5, lsAddrU32("10.60.0.0"), 1, optNP, encodeExternalLSATag(0xffff0000, 3, false, 0, 0)))
	n := func(area, r string) string { return "[V][O][I0x0][N[c65000][a" + area + "][r" + r + "]]" }
	e := func(a, b, l string) string {
		return "[E][O][I0x0][N[c65000][a0.0.0.0][r" + a + "]][R[c65000][a0.0.0.0][r" + b + "]][L[" + l + "]]"
	}
	lsWant(t, lsTexts(o.linkState(), lsOrigin{lsProtoOSPF, 0, 65000}),
		n("0.0.0.0", "0.0.0.1"), "node_flags=none", n("0.0.0.0", "0.0.0.2"), "node_flags=external, abr name=two?[2J local_router_id=192.0.2.2",
		n("0.0.0.0", "0.0.0.3"), "node_flags=none", n("0.0.0.0", "0.0.0.9"), "node_flags=abr", n("0.0.0.5", "0.0.0.1"), "node_flags=abr",
		e("0.0.0.1", "0.0.0.2", "i10.0.12.1][n10.0.12.2"), "remote_router_id=192.0.2.2 admin_group=0x00000005 te_metric=77 igp_metric=10 srlg=1 2",
		e("0.0.0.2", "0.0.0.1", "i10.0.12.2][n10.0.12.1"), "local_router_id=192.0.2.2 igp_metric=11",
		e("0.0.0.1", "0.0.0.3", "l4.9"), "igp_metric=6", e("0.0.0.3", "0.0.0.1", "l9.4"), "igp_metric=6",
		"[T][O][I0x0][N[c65000][a0.0.0.0][r0.0.0.2]][P[o0x02][p10.50.0.0/16]]", "metric=30",
		"[T][O][I0x0][N[c65000][r0.0.0.70]][P[o0x04][p198.51.100.0/24]]", "route_tag=99 metric=20 forwarding_address=10.0.12.9",
		"[T][O][I0x0][N[c65000][a0.0.0.5][r0.0.0.1]][P[o0x05][p10.60.0.0/16]]", "prefix_flags=propagate metric=3")

	// a refresh with the same content is another mark, the same database is the same one
	m := o.linkState().mark()
	if o.linkState().mark() != m {
		t.Error("the mark depends on the order of the map")
	}
	k := lsaKey{lsaRouter, 3, 3, 0}
	o.lsdb[k] = buildLSA(k, optE, initialSeq+1, o.lsdb[k].body())
	if o.linkState().mark() == m {
		t.Error("a new LSA does not change the mark")
	}
	if lsTexts(lsOSPFTestDB(1).linkState(), lsOrigin{}); len(lsOSPFTestDB(1).linkState().objects(lsOrigin{})) != 0 {
		t.Error("objects from an empty database")
	}
}

func TestLinkStateOSPFv3Database(t *testing.T) {
	o := &OSPF6{rid: 1, lsdb: map[lsa6Key]*lsa6{}}
	add := func(typ uint16, scope, id, adv uint32, body []byte) {
		k := lsa6Key{Type: typ, Scope: scope, ID: id, Adv: adv}
		l := buildLSA6(k, initialSeq, body)
		l.at = time.Now()
		o.lsdb[k] = l
	}
	p2p := func(me, nbrIf, nbr uint32) router6Link {
		return router6Link{Type: link6P2P, Metric: 10, IfaceID: me, NbrIfaceID: nbrIf, NbrRouterID: nbr}
	}
	opts := uint32(ospf6OptR | ospf6OptV6)
	add(lsa6Router, 0, 0, 1, encodeRouter6LSA(0, opts, []router6Link{p2p(1, 5, 2)}))
	add(lsa6Router, 0, 7, 1, encodeRouter6LSA(0xff, 0, []router6Link{p2p(2, 6, 2)})) // a second part: its flags do not count
	add(lsa6Router, 0, 0, 2, encodeRouter6LSA(3, ospf6OptV6, []router6Link{p2p(5, 1, 1), p2p(6, 2, 1)}))
	add(lsa6InterPfx, 0, 1, 2, encodeInterPfx6LSA(30, pfx("2001:db8:50::/48")))
	add(lsa6External, 0, 1, 2, encodeExternal6LSA(pfx("2001:db8:60::/48"), 20, true, ip("2001:db8::9")))
	n := func(r string) string { return "[V][O3][I0x0][N[c65000][a0.0.0.0][r" + r + "]]" }
	e := func(a, b, l string) string {
		return "[E][O3][I0x0][N[c65000][a0.0.0.0][r" + a + "]][R[c65000][a0.0.0.0][r" + b + "]][L[l" + l + "]]"
	}
	lsWant(t, lsTexts(o.linkState(), lsOrigin{lsProtoOSPF6, 0, 65000}),
		n("0.0.0.1"), "node_flags=router, v6", n("0.0.0.2"), "node_flags=external, abr, v6",
		e("0.0.0.1", "0.0.0.2", "1.5"), "igp_metric=10", e("0.0.0.1", "0.0.0.2", "2.6"), "igp_metric=10",
		e("0.0.0.2", "0.0.0.1", "5.1"), "igp_metric=10", e("0.0.0.2", "0.0.0.1", "6.2"), "igp_metric=10",
		"[T][O3][I0x0][N[c65000][a0.0.0.0][r0.0.0.2]][P[o0x02][p2001:db8:50::/48]]", "metric=30",
		"[T][O3][I0x0][N[c65000][r0.0.0.2]][P[o0x04][p2001:db8:60::/48]]", "metric=20 forwarding_address=2001:db8::9")
}

func lsISISTestDB(lsps map[string][]tlv) *ISIS {
	s := &ISIS{sys: sysID{0, 0, 0, 0, 0, 1}, lv: [3]*isisLevel{2: {n: 2, lsdb: map[lspID]*isisLSP{}}}}
	for id, ts := range lsps {
		var k lspID
		copy(k[:], mustHex(id))
		raw := make([]byte, 27)
		raw[26] = 3
		for _, t := range ts {
			if t.t == 0 { // the flags
				raw[26] = t.v[0]
				continue
			}
			raw = append(append(raw, t.t, byte(len(t.v))), t.v...)
		}
		s.lv[2].lsdb[k] = &isisLSP{id: k, seq: 1, life: 1200, at: time.Now(), raw: raw}
	}
	return s
}

func TestLinkStateISISDatabase(t *testing.T) {
	sub := func(ts ...tlv) []byte {
		var b []byte
		for _, t := range ts {
			b = append(append(b, t.t, byte(len(t.v))), t.v...)
		}
		return b
	}
	reach := func(nbr byte, metric byte, subs []byte) []byte {
		return append([]byte{0, 0, 0, 0, 0, nbr, 0, 0, 0, metric, byte(len(subs))}, subs...)
	}
	mt2 := func(b []byte) []byte { return append([]byte{0, 2}, b...) }
	s := lsISISTestDB(map[string][]tlv{
		"0000000000010000": {{0, []byte{0x07}}, {tlvAreaAddr, mustHex("0349000105490002ffff")}, {tlvHostname, []byte("one")}, {tlvTERouterID, []byte{192, 0, 2, 1}}, {tlvMTs, []byte{0, 0, 0, 2}},
			{tlvExtISReach, reach(2, 10, sub(tlv{6, []byte{10, 0, 12, 1}}, tlv{8, []byte{10, 0, 12, 2}}, tlv{4, []byte{0, 0, 0, 3, 0, 0, 0, 4}}, tlv{18, []byte{0, 0, 9}}, tlv{9, mustHex("4cbebc20")}, tlv{31, []byte{1, 2}}))},
			{tlvISReachOld, append([]byte{0, 10, 0x80, 0x80, 0x80}, 0, 0, 0, 0, 0, 2, 0)},
			{tlvMTISReach, mt2(reach(2, 33, sub(tlv{4, []byte{0, 0, 0, 3, 0, 0, 0, 4}})))}},
		"0000000000010001": {{tlvExtIPReach, append([]byte{0, 0, 0, 7, 24, 10, 1, 1}, append([]byte{0, 0, 0, 8, 0xc0 | 24, 10, 1, 2, 6}, 1, 4, 0, 0, 0, 42)...)},
			{tlvExtIPReach, []byte{0xff, 0, 0, 0, 32, 10, 9, 9, 9}}, {tlvMTIPv6Reach, mt2([]byte{0, 0, 0, 5, 0, 32, 0x20, 1, 0xd, 0xb8})}},
		"0000000000020000": {{0, []byte{0x0b}}, {tlvExtISReach, slices.Concat(reach(1, 20, nil), reach(3, 1, nil))}, {tlvMTISReach, mt2(reach(1, 34, nil))}},
		"0000000000030000": {{tlvHostname, []byte("three")}}, // does not report router 2
	})
	n := func(r string) string { return "[V][L2][I0x0][N[c65000][s0000.0000.000" + r + ".00]]" }
	e := func(a, b, l string) string {
		return "[E][L2][I0x0][N[c65000][s0000.0000.000" + a + ".00]][R[c65000][s0000.0000.000" + b + ".00]][L" + l + "]"
	}
	p := func(p string) string { return "[T][L2][I0x0][N[c65000][s0000.0000.0001.00]][P" + p + "]" }
	lsWant(t, lsTexts(s.linkState(2), lsOrigin{lsProtoISIS2, 0, 65000}),
		n("1"), "topologies=0 2 node_flags=overload name=one isis_area=49.0001 isis_area=49.0002.ffff local_router_id=192.0.2.1", n("2"), "node_flags=attached",
		e("1", "2", "[i10.0.12.1][n10.0.12.2]"), "link_ids=3.4 local_router_id=192.0.2.1 max_bandwidth=800000 kbit/s te_metric=9 igp_metric=10",
		e("1", "2", "[l3.4][t0x0002]"), "local_router_id=192.0.2.1 igp_metric=33",
		e("2", "1", ""), "remote_router_id=192.0.2.1 igp_metric=20", e("2", "1", "[t0x0002]"), "remote_router_id=192.0.2.1 igp_metric=34",
		p("[p10.1.1.0/24]"), "prefix_flags=none metric=7", p("[p10.1.2.0/24]"), "prefix_flags=down route_tag=42 metric=8", p("[p10.9.9.9/32]"), "prefix_flags=none",
		p("[t0x0002][p2001:db8::/32]"), "prefix_flags=none metric=5")
}

// lsFuzzDBs runs bytes through the translators as every part of a database they read.
func lsFuzzDBs(b []byte) {
	o := lsOSPFTestDB(1, buildLSA(lsaKey{lsaRouter, 1, 1, 0}, 0, initialSeq, encodeRouterLSA(0, []routerLink{{ID: 2, Data: 9, Type: linkP2P}})))
	o6 := &OSPF6{rid: 1, lsdb: map[lsa6Key]*lsa6{}}
	for _, typ := range []uint8{lsaRouter, lsaNetwork, lsaSummary, lsaASBRSum, lsaExternal, lsaNSSA, lsaOpaqueArea, lsaOpaqueAS} {
		for _, id := range []uint32{2, 1<<24 | 2, 4<<24 | 2, 7<<24 | 2, 8<<24 | 2} {
			l := buildLSA(lsaKey{typ, id, 1 + id&1, 0}, 0, initialSeq, b)
			l.at = time.Now()
			o.lsdb[l.lsaKey] = l
		}
	}
	for _, typ := range []uint16{lsa6Router, lsa6Network, lsa6InterPfx, lsa6InterRtr, lsa6External, lsa6NSSA, lsa6IntraPfx, lsa6RI, lsa6Locator, lsa6LocatorAS, lsa6ERouter, lsa6EInterPfx, lsa6EExternal, lsa6ENSSA, lsa6EIntraPfx} {
		l := buildLSA6(lsa6Key{Type: typ, ID: 1, Adv: 1}, initialSeq, b)
		l.at = time.Now()
		o6.lsdb[l.lsa6Key] = l
	}
	raw := append(make([]byte, 27), b...)
	is := lsISISTestDB(nil)
	is.lv[2].lsdb[lspID{0, 0, 0, 0, 0, 1}] = &isisLSP{id: lspID{0, 0, 0, 0, 0, 1}, life: 1200, at: time.Now(), raw: raw}
	o4 := &OSPF6{rid: 1, v4: true, lsdb: o6.lsdb}
	for _, db := range []lsDB{o.linkState(), o6.linkState(), o4.linkState(), is.linkState(2)} {
		for n, a := range db.objects(lsOrigin{Proto: 1, AS: 1}) {
			typ, v := lsKeyParts(n)
			if err := checkLSNLRI(typ, v); err != nil {
				panic(fmt.Sprintf("we would originate a malformed route: %v: %x", err, v))
			}
			if err := checkLSAttr(a); err != nil {
				panic(err)
			}
			lsRoute(n, BGPRouteStatus{}, a)
		}
	}
}

func lsFuzzShow(b []byte) {
	for _, addPath := range []bool{false, true} {
		ns, _, _, _ := decodeLSNLRI(b, addPath)
		for _, n := range ns {
			lsRoute(n, BGPRouteStatus{Prefix: n.String()}, nil)
		}
	}
	if checkLSAttr(b) == nil {
		lsRoute(nlri{Fam: famLS}, BGPRouteStatus{}, b)
	}
	for t := range lsFieldNames {
		lsValue(t, b, true)
		lsValue(t, b, false)
		lsSRValue(lsProtoISIS2, t, b)
		lsSRValue(lsProtoOSPF, t, b)
		lsSRValue(lsProtoOSPF6, t, b)
	}
}

func lsFuzzSeeds() (nlris, bodies [][]byte) {
	raw := mustHex(lsLinkHex)
	raw[3] = byte(len(raw) - 4)
	return [][]byte{raw, lsNodeBytes(1), encodeLSAttr([]lsTLV{{lsTLVNodeName, []byte("r")}, lsU32(lsTLVPrefixMetric, 1), {lsTLVNodeFlags, []byte{0xff}}})},
		[][]byte{encodeRouterLSA(0, []routerLink{{ID: 1, Data: 9, Type: linkP2P}, {ID: 2, Data: 5, Type: linkTransit}}), encodeRouter6LSA(1, 0x13, []router6Link{{Type: link6P2P, NbrRouterID: 1}}),
			opaqueTLVs(lsTLV{2, opaqueTLVs(lsU32(2, 2), lsU32(5, 77))}), {tlvExtISReach, 11, 0, 0, 0, 0, 0, 1, 0, 0, 0, 5, 0, tlvExtIPReach, 8, 0, 0, 0, 7, 24, 10, 1, 1},
			encodeExternal6LSA(pfx("2001:db8::/32"), 20, true, ip("2001:db8::9")),
			encodeOSPF6Locator(ospf6Locator{Prefix: pfx("fc00:0:1::/48"), Type: loc6Intra}, &srv6SID{SID: ip("fc00:0:1::1"), Behavior: sidEnd, Block: 32, Node: 16, Func: 16}),
			append(make([]byte, 12), ospf6Range(srMapping{Prefix: pfx("2001:db8::/32"), Index: 3, Range: 4})...),
			appendTLV(nil, tlvSRv6Locator, append([]byte{0, 0}, isisLocatorEntry(srv6Loc{Prefix: pfx("fc00:0:1::/48")}, &srv6SID{SID: ip("fc00:0:1::1"), Behavior: sidEnd})...))}
}

// ---- configuration, show commands

func TestLinkStateConfig(t *testing.T) {
	const text = "router-id 1.1.1.1\nrouter ospf 1\n distribute link-state instance-id 18446744073709551615 throttle 20\n" +
		"router isis\n net 49.0001.0000.0000.0001.00\n distribute link-state\nipv6 router ospf 1\n distribute link-state throttle 3 instance-id 4\n" +
		"router bgp 65000\n bgp default ipv4-unicast\n neighbor 10.0.0.2 remote-as 65000\n address-family link-state link-state\n  neighbor 10.0.0.2 activate\n  neighbor 10.0.0.2 route-reflector-client\n"
	c := afParse(t, text)
	want := []LSDistribute{{18446744073709551615, 20}, {}, {4, 3}}
	if *c.OSPF.LinkState != want[0] || *c.ISIS.LinkState != want[1] || *c.OSPF6.LinkState != want[2] {
		t.Fatalf("%+v %+v %+v", c.OSPF.LinkState, c.ISIS.LinkState, c.OSPF6.LinkState)
	}
	wantFams(t, "neighbor", afFams(t, c, "10.0.0.2"), "ipv4", "link-state")
	out := renderIOS(c)
	wantLines(t, out, " distribute link-state instance-id 18446744073709551615 throttle 20\n", " distribute link-state\n", " distribute link-state instance-id 4 throttle 3\n",
		" address-family link-state link-state\n  neighbor 10.0.0.2 activate\n")
	js, _ := json.Marshal(c.OSPF.LinkState)
	if string(js) != `{"instance_id":"18446744073709551615","throttle":20}` {
		t.Errorf("json %s", js)
	}
	if s := linkStateSpec(c).(lsSpec); len(s.Feeds) != 3 || s.AS != 65000 {
		t.Errorf("spec %+v", s)
	}
	for _, x := range []string{"router ospf 1\n distribute link-state\n", "router bgp 65000\n neighbor 10.0.0.2 remote-as 65000\n"} {
		if s := linkStateSpec(afParse(t, "router-id 1.1.1.1\n"+x)); s != nil {
			t.Errorf("%q starts the producer: %+v", x, s)
		}
	}

	v3 := func(l4, l6 string) string {
		return "router-id 1.1.1.1\nrouter ospfv3 1\n address-family ipv4 unicast\n  " + l4 + "\n address-family ipv6 unicast\n  " + l6 + "\n" +
			"interface eth0\n ip address 10.0.0.1 255.255.255.0\n ospfv3 1 ipv4 area 0\n ospfv3 1 ipv6 area 0\nrouter bgp 65000\n"
	}
	c = afParse(t, v3("distribute link-state instance-id 1", "distribute link-state instance-id 2"))
	if s := linkStateSpec(c).(lsSpec); s.Feeds[ospf6IPv4].InstanceID != 1 || s.Feeds["ospf6"].InstanceID != 2 {
		t.Errorf("address families: %+v", s)
	}
	for name, bad := range map[string]string{
		"two databases in one instance": v3("distribute link-state", "distribute link-state"),
		"throttle":                      "router-id 1.1.1.1\nrouter ospf 1\n distribute link-state throttle 3601\n",
		"instance":                      "router-id 1.1.1.1\nrouter ospf 1\n distribute link-state instance-id 18446744073709551616\n",
		"vrf":                           "router-id 1.1.1.1\nvrf definition red\n rd 65000:1\nrouter ospf 2 vrf red\n distribute link-state\n",
	} {
		if _, err := parseIOS(bad); err == nil {
			t.Errorf("%s: accepted", name)
		} else {
			t.Logf("%s: %v", name, err)
		}
	}
}

func TestCLIShowLinkState(t *testing.T) {
	b, se, si := lsBGP(t)
	se.remoteID = ip("7.7.7.7")
	lsHandle(t, b, se, lsUpdate(&pathAttrs{Origin: originIGP, ASPath: []asSegment{{asSequence, []uint32{65002}}}, LinkState: encodeLSAttr([]lsTLV{{lsTLVNodeName, []byte("r\x07nine")}, {60000, []byte{1, 2}}})}, lsNodeBytes(9), nil))
	p := &lsProducer{log: discardLogger()}
	db := lsOSPFTestDB(1, buildLSA(lsaKey{lsaRouter, 1, 1, 0}, 0, initialSeq, encodeRouterLSA(0, []routerLink{{ID: lsAddrU32("10.8.0.0"), Data: 0xffff0000, Type: linkStub, Metric: 1}})))
	p.set(b, 65000, []*lsFeed{{proto: lsProtoOSPF, conf: LSDistribute{InstanceID: 3}, read: func() lsDB { return db.linkState() }}, {proto: lsProtoISIS1, read: func() lsDB { return nil }}, {proto: lsProtoOSPF6, family: "ipv4", read: func() lsDB { return nil }}})
	p.tick(time.Now())
	_ = si
	r := &Router{bgp: b}
	r.lsProd.bgp, r.lsProd.feeds = p.bgp, p.feeds
	mux := newAPIMux()
	js := func(w http.ResponseWriter, v any) { json.NewEncoder(w).Encode(v) }
	registerLinkStateAPI(mux, r, js)
	mux.HandleFunc("/api/system", func(w http.ResponseWriter, _ *http.Request) {
		js(w, map[string]any{"RouterID": "1.1.1.1", "ASN": 65000})
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	_, c, out := newFakeRouter(t)
	c.api = strings.TrimPrefix(srv.URL, "http://")
	const nine = "[V][O][I0x0][N[c65000][a0.0.0.0][r0.0.0.9]]/312"
	got := cliRun(t, c, out, "show bgp link-state link-state")
	t.Log(got)
	wantLines(t, got, " *>  "+nine+"\n     10.0.0.2 ", "65002 i", " *>  [T][O][I0x3][N[c65000][a0.0.0.0][r0.0.0.1]][P[o0x01][p10.8.0.0/16]]", "32768 i", "Displayed 3 routes and 3 total paths")
	got = cliRun(t, c, out, "show bgp link-state link-state detail")
	t.Log(got)
	wantLines(t, got, "BGP routing table entry for "+nine, "node of ospf, instance-id 0", "Local node: router 0.0.0.9, area 0.0.0.0, AS 65000", "name (1026)", "r?nine", "unknown (60000)", "0x0102",
		"from 10.0.0.2 (7.7.7.7), next hop 10.0.0.2, AS path 65002", "originated by this router")
	if got = cliRun(t, c, out, "show bgp link-state link-state prefix"); !strings.Contains(got, "Displayed 1 routes") || strings.Contains(got, "[V]") {
		t.Errorf("prefixes only:\n%s", got)
	}
	if got = cliRun(t, c, out, "show bgp link-state link-state neighbors 10.0.0.2 routes"); !strings.Contains(got, "Displayed 1 routes") || !strings.Contains(got, nine) {
		t.Errorf("of a neighbor:\n%s", got)
	}
	got = cliRun(t, c, out, "show bgp link-state link-state sources")
	t.Log(got)
	wantLines(t, got, "ospf, instance-id 3, throttle 5 s", "1 nodes, 0 links, 1 IPv4 prefixes", "ospfv3 address-family ipv4, instance-id 0", "The protocol is not running")
	if strings.Contains(got, "isis") {
		t.Error("a level that does not run is listed")
	}
	for path, code := range map[string]int{"?type=x": 400, "?vrf=red": 404, "?protocol=ospf": 200} {
		resp, err := http.Get(srv.URL + "/api/bgp/link-state" + path)
		if err != nil || resp.StatusCode != code {
			t.Errorf("%s: %v %v", path, resp.StatusCode, err)
		}
	}
}
