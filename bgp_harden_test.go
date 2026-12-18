package main

import (
	"context"
	"encoding/binary"
	"net"
	"net/netip"
	"reflect"
	"strings"
	"testing"
	"time"
)

// scriptedPeer starts a speaker (AS 65000, router ID 1.1.1.1) that dials a listener the
// test owns, and returns the accepted connection once the speaker's OPEN has arrived.
func scriptedPeer(t *testing.T, remoteAS uint32) (*BGP, net.Conn) {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	b, err := newBGP(&BGPConfig{ASN: 65000, ConnectRetry: 1, HoldTime: 90, Listen: "127.0.0.1:0",
		Neighbors: []NeighborConfig{{Address: "127.0.0.1", RemoteAS: remoteAS, Port: ln.Addr().(*net.TCPAddr).Port}}},
		netip.MustParseAddr("1.1.1.1"), loopRIB())
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go b.Run(ctx)
	conn, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	if typ, _, err := readBGPMessage(conn); err != nil || typ != bgpOpen {
		t.Fatalf("expected OPEN: type %d, %v", typ, err)
	}
	return b, conn
}

// The identifier check of RFC 6286: an external neighbor may have ours, an internal one
// may not. The check used to be the other way round.
func TestBGPSameRouterID(t *testing.T) {
	for _, c := range []struct {
		name   string
		as     uint32
		refuse bool
	}{{"external", 65002, false}, {"internal", 65000, true}} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			_, conn := scriptedPeer(t, c.as)
			open := encodeOpen(&bgpOpenMsg{ASN: c.as, HoldTime: 90, RouterID: ip("1.1.1.1"), Families: []afiSafi{famIPv4}})
			if _, err := conn.Write(open); err != nil {
				t.Fatal(err)
			}
			typ, body, err := readBGPMessage(conn)
			if err != nil {
				t.Fatal(err)
			}
			got := typ == bgpNotification && len(body) >= 2 && body[0] == 2 && body[1] == 3
			if got != c.refuse || (!c.refuse && typ != bgpKeepalive) {
				t.Fatalf("answer: type %d body %v", typ, body)
			}
		})
	}
}

func TestBGPAS4PathMerge(t *testing.T) {
	seq := func(as ...uint32) asSegment { return asSegment{asSequence, as} }
	set := func(as ...uint32) asSegment { return asSegment{asSet, as} }
	for _, c := range []struct {
		name            string
		path, as4, want []asSegment
	}{
		{"OLD speakers in front", []asSegment{seq(65001, 65002, asTrans, asTrans)}, []asSegment{seq(4200000001, 4200000002)},
			[]asSegment{seq(65001, 65002, 4200000001, 4200000002)}},
		{"nothing in front", []asSegment{seq(asTrans, 65005)}, []asSegment{seq(4200000001, 65005)}, []asSegment{seq(4200000001, 65005)}},
		{"AS4_PATH too long is ignored", []asSegment{seq(asTrans)}, []asSegment{seq(4200000001, 4200000002)}, []asSegment{seq(asTrans)}},
		{"a set counts as one", []asSegment{seq(65001), set(65002, 65003), seq(asTrans)}, []asSegment{seq(4200000001)},
			[]asSegment{seq(65001), set(65002, 65003), seq(4200000001)}},
		{"confederation segments stay", []asSegment{{asConfedSequence, []uint32{64512}}, seq(65001, asTrans)}, []asSegment{seq(4200000001)},
			[]asSegment{{asConfedSequence, []uint32{64512}}, seq(65001, 4200000001)}},
	} {
		if got := mergeAS4Path(c.path, c.as4); !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s: got %v want %v", c.name, got, c.want)
		}
	}
}

func as4Attrs(path []byte, extra ...rawAttr7606) []rawAttr7606 {
	return append([]rawAttr7606{
		{flagTransitive, attrOrigin, []byte{0}},
		{flagTransitive, attrASPath, path},
		{flagTransitive, attrNextHop, []byte{10, 0, 0, 2}},
	}, extra...)
}

func TestBGPAS4FromOldSpeaker(t *testing.T) {
	path2 := []byte{asSequence, 2, 0xfd, 0xe9, 0x5b, 0xa0} // 65001 23456
	as4 := binary.BigEndian.AppendUint32([]byte{asSequence, 1}, 4200000001)
	agg2 := []byte{0x5b, 0xa0, 10, 0, 0, 9} // AGGREGATOR AS_TRANS 10.0.0.9
	as4agg := append(binary.BigEndian.AppendUint32(nil, 4200000001), 10, 0, 0, 9)
	ot := uint8(flagOptional | flagTransitive)
	decode := func(as4Session bool, attrs []rawAttr7606) *bgpUpdateMsg {
		t.Helper()
		u, err := decodeUpdate(rawUpdate(attrs, pfx("10.1.0.0/16")), as4Session)
		if err != nil || u.Malformed != "" {
			t.Fatalf("%v %+v", err, u)
		}
		return u
	}
	u := decode(false, as4Attrs(path2, rawAttr7606{ot, attrAS4Path, as4}))
	if want := []uint32{65001, 4200000001}; !reflect.DeepEqual(u.Attrs.ASPath[0].ASNs, want) || len(u.Attrs.Unknown) != 0 {
		t.Fatalf("merged path %v, unknown %v", u.Attrs.ASPath, u.Attrs.Unknown)
	}
	u = decode(false, as4Attrs(path2, rawAttr7606{ot, attrAggregator, agg2}, rawAttr7606{ot, attrAS4Aggregator, as4agg}, rawAttr7606{ot, attrAS4Path, as4}))
	if u.Attrs.AggregatorAS != 4200000001 || u.Attrs.ASPath[0].ASNs[1] != 4200000001 {
		t.Fatalf("aggregator %d path %v", u.Attrs.AggregatorAS, u.Attrs.ASPath)
	}
	// an aggregator that is itself a two-byte speaker: both attributes are ignored
	agg := []byte{0xfd, 0xe8, 10, 0, 0, 9} // 65000
	u = decode(false, as4Attrs(path2, rawAttr7606{ot, attrAggregator, agg}, rawAttr7606{ot, attrAS4Path, as4}))
	if u.Attrs.ASPath[0].ASNs[1] != asTrans || u.Attrs.AggregatorAS != 65000 {
		t.Fatalf("AS4_PATH used behind an OLD aggregator: %v", u.Attrs.ASPath)
	}
	// a malformed AS4_PATH is dropped; the routes stay
	u = decode(false, as4Attrs(path2, rawAttr7606{ot, attrAS4Path, []byte{asSequence, 3, 0, 0}}))
	if len(u.NLRI) != 1 || !reflect.DeepEqual(u.Discarded, []uint8{attrAS4Path}) || u.Attrs.ASPath[0].ASNs[1] != asTrans {
		t.Fatalf("malformed AS4_PATH: %+v", u)
	}
	// from a NEW speaker the attributes must not be there and are ignored, not passed on
	path4 := binary.BigEndian.AppendUint32(binary.BigEndian.AppendUint32([]byte{asSequence, 2}, 65001), 65002)
	u = decode(true, as4Attrs(path4, rawAttr7606{ot, attrAS4Path, as4}))
	if !reflect.DeepEqual(u.Attrs.ASPath[0].ASNs, []uint32{65001, 65002}) || len(u.Attrs.Unknown) != 0 {
		t.Fatalf("AS4_PATH from a NEW speaker: %v %v", u.Attrs.ASPath, u.Attrs.Unknown)
	}
}

// attrTypes lists the path attribute types of an encoded attribute block.
func attrTypes(b []byte) map[uint8][]byte {
	out := map[uint8][]byte{}
	for len(b) >= 3 {
		flags, typ := b[0], b[1]
		l, off := int(b[2]), 3
		if flags&flagExtLen != 0 {
			l, off = int(binary.BigEndian.Uint16(b[2:])), 4
		}
		out[typ] = b[off : off+l]
		b = b[off+l:]
	}
	return out
}

func TestBGPAS4ToOldSpeaker(t *testing.T) {
	a := &pathAttrs{ASPath: []asSegment{{asConfedSequence, []uint32{64512}}, {asSequence, []uint32{65001, 4200000001}}},
		NextHop: ip("10.0.0.1"), AggregatorAS: 4200000002, AggregatorAddr: ip("10.0.0.9")}
	old := attrTypes(encodeAttrs(a, false, true))
	want := binary.BigEndian.AppendUint32(binary.BigEndian.AppendUint32([]byte{asSequence, 2}, 65001), 4200000001)
	if !reflect.DeepEqual(old[attrAS4Path], want) {
		t.Errorf("AS4_PATH %v, want %v (no confederation segment)", old[attrAS4Path], want)
	}
	if g := old[attrAS4Aggregator]; len(g) != 8 || binary.BigEndian.Uint32(g) != 4200000002 {
		t.Errorf("AS4_AGGREGATOR %v", g)
	}
	if g := old[attrAggregator]; len(g) != 6 || binary.BigEndian.Uint16(g) != asTrans {
		t.Errorf("AGGREGATOR %v", g)
	}
	newer := attrTypes(encodeAttrs(a, true, true))
	if _, ok := newer[attrAS4Path]; ok {
		t.Error("AS4_PATH sent to a NEW speaker")
	}
	small := attrTypes(encodeAttrs(&pathAttrs{ASPath: []asSegment{{asSequence, []uint32{65001}}}, NextHop: ip("10.0.0.1")}, false, true))
	if _, ok := small[attrAS4Path]; ok {
		t.Error("AS4_PATH sent for a path that fits in two bytes")
	}
	// and a full round trip through an OLD session gives the path back
	u, err := decodeUpdate(encodeUpdate(&bgpUpdateMsg{Attrs: a, NLRI: []netip.Prefix{pfx("10.1.0.0/16")}}, false)[bgpHeaderLen:], false)
	if err != nil || !reflect.DeepEqual(u.Attrs.ASPath, a.ASPath) || u.Attrs.AggregatorAS != a.AggregatorAS {
		t.Fatalf("round trip: %v %+v", err, u)
	}
}

// End to end with a neighbor that has no four-byte AS capability.
func TestBGPLiveOldSpeaker(t *testing.T) {
	t.Parallel()
	b, conn := scriptedPeer(t, 65002)
	caps := []byte{1, 4, 0, 1, 0, 1} // IPv4 unicast only: no capability 65
	body := []byte{4, 0xfd, 0xea, 0, 90, 2, 2, 2, 2}
	body = append(body, openParams(caps)...)
	conn.Write(bgpMessage(bgpOpen, body))
	conn.Write(encodeKeepalive())
	path := []byte{asSequence, 2, 0xfd, 0xea, 0x5b, 0xa0} // 65002 23456
	as4 := binary.BigEndian.AppendUint32(binary.BigEndian.AppendUint32([]byte{asSequence, 2}, 65002), 4200000001)
	attrs := []rawAttr7606{
		{flagTransitive, attrOrigin, []byte{0}},
		{flagTransitive, attrASPath, path},
		{flagTransitive, attrNextHop, []byte{127, 0, 0, 1}},
		{flagOptional | flagTransitive, attrAS4Path, as4},
	}
	p := pfx("10.7.0.0/16")
	go func() {
		for {
			if _, _, err := readBGPMessage(conn); err != nil {
				return
			}
		}
	}()
	conn.Write(bgpMessage(bgpUpdate, rawUpdate(attrs, p)))
	ldpWait(t, "the route", func() bool { return hasBest(b, p) })
	b.mu.Lock()
	got := b.dests[prefixNLRI(p)].best.Attrs.ASPath
	b.mu.Unlock()
	if !reflect.DeepEqual(got, []asSegment{{asSequence, []uint32{65002, 4200000001}}}) {
		t.Fatalf("path %v", got)
	}
}

func TestBGPOpenManyCapabilities(t *testing.T) {
	small := encodeOpen(&bgpOpenMsg{ASN: 65000, HoldTime: 90, RouterID: ip("1.1.1.1"), Families: []afiSafi{famIPv4}})
	if small[bgpHeaderLen+9] == 255 {
		t.Fatal("a short OPEN uses the extended format")
	}
	var fams []afiSafi
	for i := 0; i < 60; i++ { // 360 bytes of multiprotocol capabilities alone
		fams = append(fams, mkFam(1, uint8(i+1)))
	}
	big := encodeOpen(&bgpOpenMsg{ASN: 4200000001, HoldTime: 90, RouterID: ip("1.1.1.1"), Families: fams})
	if big[bgpHeaderLen+9] != 255 || big[bgpHeaderLen+10] != 255 {
		t.Fatal("a long OPEN does not use the RFC 9072 format")
	}
	o, err := decodeOpen(big[bgpHeaderLen:])
	if err != nil || !reflect.DeepEqual(o.Families, fams) || o.ASN != 4200000001 {
		t.Fatalf("%v: %d families, AS %d", err, len(o.Families), o.ASN)
	}
	// each optional parameter stays within its one-byte length
	ext := big[bgpHeaderLen+13:]
	for len(ext) > 0 {
		l := int(binary.BigEndian.Uint16(ext[1:]))
		if l > 255 {
			t.Fatalf("a parameter of %d bytes", l)
		}
		ext = ext[3+l:]
	}
}

// A route whose attributes cannot fit in a 4096-byte UPDATE is not sent, and one that
// was sent before in a smaller version is withdrawn.
func TestBGPOversizeRouteWithdrawn(t *testing.T) {
	b, se, si := softBGP(t, nil, NeighborConfig{})
	si.peer.bgp = b
	n := prefixNLRI(pfx("10.9.0.0/16"))
	attrs := func(comms int) *pathAttrs {
		a := &pathAttrs{NextHop: ip("10.0.0.2"), ASPath: []asSegment{{asSequence, []uint32{65002}}}}
		for i := 0; i < comms; i++ {
			a.Communities = append(a.Communities, 65002<<16|uint32(i))
		}
		return a
	}
	b.mu.Lock()
	b.addPath(se, n, attrs(10), nil)
	b.mu.Unlock()
	types, bodies := queued(si)
	if len(types) != 1 {
		t.Fatalf("small route: %d messages", len(types))
	}
	b.mu.Lock()
	b.addPath(se, n, attrs(1100), nil) // 4400 bytes of communities
	b.mu.Unlock()
	types, bodies = queued(si)
	if len(types) != 1 {
		t.Fatalf("large route: %d messages", len(types))
	}
	u, err := decodeUpdate(bodies[0], false)
	if err != nil || len(u.Withdrawn) != 1 || len(u.NLRI) != 0 {
		t.Fatalf("expected a withdrawal: %v %+v", err, u)
	}
	if si.peer.oversize.Load() != 1 {
		t.Fatalf("oversize count %d", si.peer.oversize.Load())
	}
	for _, m := range bodies {
		if len(m)+bgpHeaderLen > bgpMaxLen {
			t.Fatal("a message longer than 4096 bytes")
		}
	}
}

// A neighbor that stops reading is reset when its queue is full, instead of the queue
// taking the router's memory.
func TestBGPOutputQueueBounded(t *testing.T) {
	old := bgpMaxQueue
	bgpMaxQueue = 10000
	defer func() { bgpMaxQueue = old }()
	b := &BGP{log: discardLogger()}
	a, c := net.Pipe()
	defer c.Close()
	s := &session{peer: &Peer{bgp: b, addr: ip("10.0.0.2")}, conn: a, qsig: make(chan struct{}, 1), done: make(chan struct{})}
	got := make(chan []byte, 1)
	go func() {
		_, body, _ := readBGPMessage(c) // the NOTIFICATION
		got <- body
	}()
	for i := 0; i < 20; i++ {
		s.enqueue(make([]byte, 1000))
	}
	select {
	case body := <-got:
		if len(body) < 2 || body[0] != 6 || body[1] != 8 {
			t.Fatalf("NOTIFICATION %v", body)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no NOTIFICATION")
	}
	s.qmu.Lock()
	defer s.qmu.Unlock()
	if s.qbytes != 0 || len(s.queue) != 0 || !s.qfull {
		t.Fatalf("queue after overflow: %d bytes, %d messages", s.qbytes, len(s.queue))
	}
}

func TestBGPTimerValidation(t *testing.T) {
	for _, c := range []struct {
		json, err string
	}{
		{`"hold_time":2`, "hold_time"},
		{`"hold_time":70000`, "hold_time"},
		{`"connect_retry":-1`, "connect_retry"},
		{`"neighbors":[{"address":"10.0.0.2","remote_as":2,"hold_time":70000}]`, "hold time"},
		{`"neighbors":[{"address":"10.0.0.2","remote_as":2,"keepalive":-5}]`, "keepalive"},
	} {
		_, err := parseConfig([]byte(`{"router_id":"1.1.1.1","bgp":{"asn":1,` + c.json + `}}`))
		if err == nil || !strings.Contains(err.Error(), c.err) {
			t.Errorf("%s: %v", c.json, err)
		}
	}
	if _, err := parseConfig([]byte(`{"router_id":"1.1.1.1","bgp":{"asn":1,"hold_time":3,"connect_retry":1}}`)); err != nil {
		t.Error(err)
	}
}
