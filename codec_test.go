package main

import (
	"bytes"
	"encoding/binary"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"reflect"
	"testing"
)

func pfx(s string) netip.Prefix { return netip.MustParsePrefix(s) }
func ip(s string) netip.Addr    { return netip.MustParseAddr(s) }

// ---------------------------------------------------------------- checksums

func TestIPChecksum(t *testing.T) {
	// RFC 1071 example
	b := []byte{0x00, 0x01, 0xf2, 0x03, 0xf4, 0xf5, 0xf6, 0xf7}
	if got := ipChecksum(b); got != ^uint16(0xddf2) {
		t.Fatalf("checksum = %#04x", got)
	}
	pkt := buildOSPF(ospfHello, 0x01010101, 0, []byte{1, 2, 3, 4})
	if ipChecksum(pkt) != 0 {
		t.Fatal("built OSPF packet does not verify")
	}
}

func TestFletcherRoundTrip(t *testing.T) {
	for _, n := range []int{20, 21, 64, 333, 1400} {
		buf := make([]byte, n)
		for i := range buf {
			buf[i] = byte(i*7 + 3)
		}
		off := 14
		cs := fletcherChecksum(buf, off)
		binary.BigEndian.PutUint16(buf[off:], cs)
		if !fletcherValid(buf) {
			t.Fatalf("len %d: checksum %#04x does not verify", n, cs)
		}
		buf[n-1] ^= 0xff
		if fletcherValid(buf) {
			t.Fatalf("len %d: corrupted buffer still verifies", n)
		}
	}
}

// ---------------------------------------------------------------- BGP

func TestBGPOpenRoundTrip(t *testing.T) {
	for _, asn := range []uint32{65001, 4200000001} {
		raw := encodeOpen(&bgpOpenMsg{ASN: asn, HoldTime: 90, RouterID: ip("10.0.0.1"), Families: []afiSafi{famIPv4, famIPv6, famEVPN}})
		typ, body, err := readBGPMessage(bytes.NewReader(raw))
		if err != nil || typ != bgpOpen {
			t.Fatalf("read: %v %d", err, typ)
		}
		o, err := decodeOpen(body)
		if err != nil {
			t.Fatal(err)
		}
		if o.ASN != asn || o.HoldTime != 90 || o.RouterID != ip("10.0.0.1") || !o.FourByteAS || !o.RouteRefresh || !reflect.DeepEqual(o.Families, []afiSafi{famIPv4, famIPv6, famEVPN}) {
			t.Fatalf("decoded %+v", o)
		}
		if asn > 0xffff && binary.BigEndian.Uint16(body[1:3]) != asTrans {
			t.Fatal("4-octet ASN must be sent as AS_TRANS in the fixed field")
		}
	}
}

func TestBGPOpenErrors(t *testing.T) {
	raw := encodeOpen(&bgpOpenMsg{ASN: 1, HoldTime: 90, RouterID: ip("1.1.1.1")})
	body := append([]byte(nil), raw[bgpHeaderLen:]...)
	body[0] = 3
	if _, err := decodeOpen(body); err == nil || err.(*notifyError).Code != 2 || err.(*notifyError).Subcode != 1 {
		t.Fatalf("bad version: %v", err)
	}
	if _, _, err := readBGPMessage(bytes.NewReader(make([]byte, 19))); err == nil || err.(*notifyError).Code != 1 {
		t.Fatalf("bad marker: %v", err)
	}
}

func TestBGPUpdateRoundTrip(t *testing.T) {
	a := &pathAttrs{
		Origin: originIGP, ASPath: []asSegment{{asSequence, []uint32{65002, 4200000000}}, {asSet, []uint32{1, 2}}},
		NextHop: ip("192.0.2.1"), MED: 50, HasMED: true, LocalPref: 200, HasLocalPref: true,
		Communities: []uint32{0xfde80064}, AtomicAggregate: true, AggregatorAS: 65002, AggregatorAddr: ip("9.9.9.9"),
		Unknown: []rawAttr{{Flags: flagOptional | flagTransitive | flagPartial, Type: 99, Value: []byte{1, 2, 3}}},
	}
	u := &bgpUpdateMsg{
		Withdrawn: []netip.Prefix{pfx("10.1.0.0/16"), pfx("0.0.0.0/0")},
		Attrs:     a,
		NLRI:      []netip.Prefix{pfx("192.168.1.0/24"), pfx("172.16.0.0/12"), pfx("10.9.8.7/32")},
	}
	raw := encodeUpdate(u, true)
	_, body, err := readBGPMessage(bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	got, err := decodeUpdate(body, true)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, u) {
		t.Fatalf("round trip mismatch:\n got %+v\nwant %+v", got.Attrs, u.Attrs)
	}
	if got.Attrs.asPathLen() != 3 || got.Attrs.asPathString() != "65002 4200000000 {1,2}" {
		t.Fatalf("as path %q len %d", got.Attrs.asPathString(), got.Attrs.asPathLen())
	}
}

func TestBGPUpdate2ByteAS(t *testing.T) {
	a := &pathAttrs{ASPath: []asSegment{{asSequence, []uint32{65001, 4200000000}}}, NextHop: ip("1.1.1.1")}
	raw := encodeUpdate(&bgpUpdateMsg{Attrs: a, NLRI: []netip.Prefix{pfx("10.0.0.0/8")}}, false)
	got, err := decodeUpdate(raw[bgpHeaderLen:], false)
	if err != nil {
		t.Fatal(err)
	}
	// AS_TRANS on the wire, the real number in AS4_PATH: the round trip restores it
	if want := []uint32{65001, 4200000000}; !reflect.DeepEqual(got.Attrs.ASPath[0].ASNs, want) {
		t.Fatalf("got %v want %v", got.Attrs.ASPath[0].ASNs, want)
	}
}

func TestBGPUpdateMissingMandatory(t *testing.T) {
	// NLRI with ORIGIN only: a missing well-known attribute. RFC 7606 section 3.d: the
	// routes are treated as withdrawn and the session is kept (RFC 4271 reset it, 3/3).
	var attrs []byte
	attrs = appendAttr(attrs, flagTransitive, attrOrigin, []byte{0})
	b := binary.BigEndian.AppendUint16(nil, 0)
	b = binary.BigEndian.AppendUint16(b, uint16(len(attrs)))
	b = append(b, attrs...)
	b = appendPrefix(b, pfx("10.0.0.0/8"))
	u, err := decodeUpdate(b, true)
	if err != nil || u.Malformed != "AS_PATH is missing" || len(u.NLRI) != 1 {
		t.Fatalf("got %v, %+v", err, u)
	}
}

func TestBGPEndOfRIB(t *testing.T) {
	raw := encodeUpdate(&bgpUpdateMsg{}, true)
	if len(raw) != 23 {
		t.Fatalf("EoR length %d", len(raw))
	}
	u, err := decodeUpdate(raw[bgpHeaderLen:], true)
	if err != nil || len(u.NLRI)+len(u.Withdrawn) != 0 || u.Attrs != nil {
		t.Fatalf("%v %+v", err, u)
	}
}

func TestPrefixCodec(t *testing.T) {
	ps := []netip.Prefix{pfx("0.0.0.0/0"), pfx("10.0.0.0/8"), pfx("10.128.0.0/9"), pfx("1.2.3.4/32"), pfx("192.168.0.0/23")}
	var b []byte
	for _, p := range ps {
		b = appendPrefix(b, p)
	}
	got, err := decodePrefixes(b, false)
	if err != nil || !reflect.DeepEqual(got, ps) {
		t.Fatalf("%v %v", got, err)
	}
	if _, err := decodePrefixes([]byte{33, 1, 2, 3, 4, 5}, false); err == nil {
		t.Fatal("accepted /33")
	}
	if _, err := decodePrefixes([]byte{24, 10, 0}, false); err == nil {
		t.Fatal("accepted truncated prefix")
	}
}

func TestBGPBestPath(t *testing.T) {
	b := &BGP{cfg: &BGPConfig{ASN: 65000}}
	ebgp := &Peer{addr: ip("10.0.0.2")}
	ebgp2 := &Peer{addr: ip("10.0.0.3")}
	ibgp := &Peer{addr: ip("10.0.0.4"), ibgp: true}
	s1 := &session{peer: ebgp, remoteID: ip("2.2.2.2")}
	s2 := &session{peer: ebgp2, remoteID: ip("3.3.3.3")}
	s3 := &session{peer: ibgp, remoteID: ip("1.1.1.1")}
	path := func(s *session, asns ...uint32) *bgpPath {
		return &bgpPath{src: s, Attrs: &pathAttrs{ASPath: []asSegment{{asSequence, asns}}}}
	}
	cases := []struct {
		name string
		x, y *bgpPath
	}{
		{"local wins", &bgpPath{Attrs: &pathAttrs{}}, path(s1, 1)},
		{"shorter as path", path(s1, 1), path(s2, 1, 2)},
		{"higher local pref", &bgpPath{src: s3, Attrs: &pathAttrs{LocalPref: 300, HasLocalPref: true, ASPath: []asSegment{{asSequence, []uint32{1, 2, 3}}}}}, path(s1, 1)},
		{"lower origin", &bgpPath{src: s2, Attrs: &pathAttrs{Origin: originIGP, ASPath: []asSegment{{asSequence, []uint32{1}}}}}, &bgpPath{src: s1, Attrs: &pathAttrs{Origin: originIncomplete, ASPath: []asSegment{{asSequence, []uint32{1}}}}}},
		{"lower med same neighbor as", &bgpPath{src: s2, Attrs: &pathAttrs{MED: 5, ASPath: []asSegment{{asSequence, []uint32{7}}}}}, &bgpPath{src: s1, Attrs: &pathAttrs{MED: 10, ASPath: []asSegment{{asSequence, []uint32{7}}}}}},
		{"ebgp over ibgp", path(s2, 1), path(s3, 1)},
		{"lower router id", path(s1, 1), path(s2, 2)},
	}
	for _, c := range cases {
		if !b.better(c.x, c.y) || b.better(c.y, c.x) {
			t.Errorf("%s: wrong preference", c.name)
		}
	}
}

func TestBGPExportPolicy(t *testing.T) {
	b := &BGP{cfg: &BGPConfig{ASN: 65000}}
	ebgpPeer := &Peer{addr: ip("10.0.0.2"), cfg: NeighborConfig{RemoteAS: 65002}}
	ibgpPeer := &Peer{addr: ip("10.0.0.4"), ibgp: true, cfg: NeighborConfig{RemoteAS: 65000}}
	ibgpPeer2 := &Peer{addr: ip("10.0.0.5"), ibgp: true, cfg: NeighborConfig{RemoteAS: 65000}}
	all := map[afiSafi]bool{famIPv4: true, famIPv6: true}
	se := &session{peer: ebgpPeer, localAddr: ip("10.0.0.1"), local4: ip("10.0.0.1"), local6: ip("2001:db8::1"), families: all}
	si := &session{peer: ibgpPeer, localAddr: ip("10.0.1.1"), local4: ip("10.0.1.1"), families: all}
	si2 := &session{peer: ibgpPeer2, localAddr: ip("10.0.2.1"), local4: ip("10.0.2.1"), families: all}

	learned := &bgpPath{NLRI: prefixNLRI(pfx("10.9.0.0/16")), src: si, Attrs: &pathAttrs{NextHop: ip("10.9.9.9"), LocalPref: 150, HasLocalPref: true, MED: 7, HasMED: true,
		ASPath: []asSegment{{asSequence, []uint32{65010}}}}}
	a := b.exportAttrs(se, learned)
	if a == nil || a.asPathString() != "65000 65010" || a.NextHop != ip("10.0.0.1") || a.HasLocalPref || a.HasMED {
		t.Fatalf("ebgp export: %+v", a)
	}
	if b.exportAttrs(si2, learned) != nil {
		t.Fatal("iBGP route must not be sent to another iBGP peer")
	}
	if b.exportAttrs(si, learned) != nil {
		t.Fatal("route must not be sent back to its source")
	}
	loop := &bgpPath{NLRI: prefixNLRI(pfx("10.8.0.0/16")), src: si, Attrs: &pathAttrs{ASPath: []asSegment{{asSequence, []uint32{65002}}}}}
	if b.exportAttrs(se, loop) != nil {
		t.Fatal("route containing the peer's AS must not be sent")
	}
	local := &bgpPath{NLRI: prefixNLRI(pfx("10.7.0.0/16")), Attrs: &pathAttrs{}}
	a = b.exportAttrs(si, local)
	if a == nil || a.NextHop != ip("10.0.1.1") || !a.HasLocalPref || a.LocalPref != 100 || len(a.ASPath) != 0 {
		t.Fatalf("ibgp local export: %+v", a)
	}
	v6 := &bgpPath{NLRI: prefixNLRI(pfx("2001:db8:5::/48")), src: si, Attrs: &pathAttrs{NextHop: ip("2001:db8:9::9")}}
	if a = b.exportAttrs(se, v6); a == nil || a.NextHop != ip("2001:db8::1") {
		t.Fatalf("ipv6 ebgp export must set our global IPv6 next hop: %+v", a)
	}
	if learned.Attrs.asPathString() != "65010" || !learned.Attrs.HasLocalPref {
		t.Fatal("export mutated the stored path")
	}
}

// ---------------------------------------------------------------- OSPF

func TestOSPFHelloRoundTrip(t *testing.T) {
	h := &ospfHelloPkt{Mask: ip("255.255.255.0"), HelloInt: 10, Options: optE, Priority: 1, DeadInt: 40,
		DR: ip("10.0.0.1"), BDR: ip("10.0.0.2"), Neighbors: []uint32{0x01010101, 0x02020202}}
	pkt := buildOSPF(ospfHello, 0x03030303, 0, encodeHello(h))
	hdr, body, err := parseOSPF(pkt)
	if err != nil || hdr.Type != ospfHello || hdr.RouterID != 0x03030303 {
		t.Fatal(err, hdr)
	}
	got, err := decodeHello(body)
	if err != nil || !reflect.DeepEqual(got, h) {
		t.Fatalf("%+v %v", got, err)
	}
	pkt[30] ^= 1
	if _, _, err := parseOSPF(pkt); err == nil {
		t.Fatal("corrupted packet accepted")
	}
}

func TestOSPFLSA(t *testing.T) {
	links := []routerLink{{ID: 0x0a000001, Data: 0x0a000002, Type: linkTransit, Metric: 10},
		{ID: 0xc0a80100, Data: 0xffffff00, Type: linkStub, Metric: 1}}
	k := lsaKey{lsaRouter, 0x02020202, 0x02020202, 0}
	l := buildLSA(k, optE, initialSeq, encodeRouterLSA(0x02, links))
	if !l.checksumOK() {
		t.Fatal("LSA checksum invalid")
	}
	p, n, err := parseLSA(l.wire(1))
	if err != nil || n != len(l.raw) || p.lsaKey != k || p.Seq != initialSeq || p.Age() != 1 || !p.checksumOK() {
		t.Fatalf("%v %+v", err, p)
	}
	flags, got := decodeRouterLSA(p.body())
	if flags != 0x02 || !reflect.DeepEqual(got, links) {
		t.Fatalf("%x %+v", flags, got)
	}
	// newer instance comparisons
	newer := buildLSA(k, optE, initialSeq+1, encodeRouterLSA(0, nil))
	if lsaCompare(newer, l) <= 0 || lsaCompare(l, newer) >= 0 || lsaCompare(l, p) != 0 {
		t.Fatal("lsaCompare by sequence")
	}
	aged := *l
	aged.baseAge = maxAge
	if lsaCompare(&aged, l) <= 0 {
		t.Fatal("MaxAge instance must be considered newer")
	}
	e, ok := decodeExternalLSA(encodeExternalLSA(0xffff0000, 20))
	if !ok || !e.E2 || e.Metric != 20 || e.Mask != 0xffff0000 {
		t.Fatalf("%+v", e)
	}
}

func TestOSPFDRElection(t *testing.T) {
	o := &OSPF{rid: 0x01010101, log: discardLogger(), cfg: &OSPFConfig{}}
	i := &ospfIface{ifc: &ifaceInfo{Name: "eth0", Addr: ip("10.0.0.1")}, prio: 1, state: "Waiting", nbrs: map[netip.Addr]*ospfNbr{}}
	add := func(a string, rid uint32, prio uint8) *ospfNbr {
		n := &ospfNbr{ifc: i, addr: ip(a), rid: rid, prio: prio, state: nbrTwoWay,
			lsReq: map[lsaKey]*ospfLSA{}, rxmt: map[lsaKey]*ospfLSA{}}
		i.nbrs[n.addr] = n
		return n
	}
	r2 := add("10.0.0.2", 0x02020202, 1)
	add("10.0.0.3", 0x03030303, 0) // ineligible
	o.elect(i)
	// round 1: nobody declares DR, so the BDR candidate (highest RID) is promoted to DR
	if i.dr != ip("10.0.0.2") || i.state != "DROther" {
		t.Fatalf("round 1: dr=%v bdr=%v state=%s", i.dr, i.bdr, i.state)
	}
	// round 2: R2 now declares itself DR in its hellos; we become BDR
	r2.dr = r2.addr
	o.elect(i)
	if i.dr != ip("10.0.0.2") || i.bdr != ip("10.0.0.1") || i.state != "Backup" {
		t.Fatalf("fresh election: dr=%v bdr=%v state=%s", i.dr, i.bdr, i.state)
	}
	// an existing DR is not pre-empted by a higher priority router
	i2 := &ospfIface{ifc: &ifaceInfo{Name: "eth1", Addr: ip("10.1.0.1")}, prio: 1, state: "Waiting", nbrs: map[netip.Addr]*ospfNbr{}}
	n := &ospfNbr{ifc: i2, addr: ip("10.1.0.9"), rid: 0x09090909, prio: 255, state: nbrTwoWay, lsReq: map[lsaKey]*ospfLSA{}, rxmt: map[lsaKey]*ospfLSA{}}
	i2.nbrs[n.addr] = n
	m := &ospfNbr{ifc: i2, addr: ip("10.1.0.5"), rid: 0x05050505, prio: 1, state: nbrTwoWay, lsReq: map[lsaKey]*ospfLSA{}, rxmt: map[lsaKey]*ospfLSA{}}
	m.dr = m.addr
	i2.nbrs[m.addr] = m
	o.elect(i2)
	if i2.dr != ip("10.1.0.5") || i2.bdr != ip("10.1.0.9") {
		t.Fatalf("non-preemption: dr=%v bdr=%v", i2.dr, i2.bdr)
	}
}

// TestOSPFSPF builds a small LSDB by hand:
//
//	R1(root) --p2p(10)-- R2 --transit net 10.2.0.0/24 (DR R3)-- R3 --stub 192.168.3.0/24
func TestOSPFSPF(t *testing.T) {
	mrib := newMainRIB(nil)
	o, _ := newOSPF(&OSPFConfig{Area: "0.0.0.0", HelloInterval: 10, DeadInterval: 40}, ip("1.1.1.1"), mrib)
	o.log = discardLogger()
	ifc := &ospfIface{ifc: &ifaceInfo{Name: "eth0", Index: 7, Addr: ip("10.1.0.1"), Prefix: pfx("10.1.0.0/24"), Bits: 24}, p2p: true,
		nbrs: map[netip.Addr]*ospfNbr{}}
	ifc.nbrs[ip("10.1.0.2")] = &ospfNbr{ifc: ifc, rid: 0x02020202, addr: ip("10.1.0.2"), state: nbrFull}
	o.attach(ifc, 0)
	r1, r2, r3 := uint32(0x01010101), uint32(0x02020202), uint32(0x03030303)
	add := func(k lsaKey, body []byte) { o.lsdb[k] = buildLSA(k, optE, initialSeq, body) }
	add(lsaKey{lsaRouter, r1, r1, 0}, encodeRouterLSA(0, []routerLink{
		{ID: r2, Data: 0x0a010001, Type: linkP2P, Metric: 10},
		{ID: 0x0a010000, Data: 0xffffff00, Type: linkStub, Metric: 10}}))
	add(lsaKey{lsaRouter, r2, r2, 0}, encodeRouterLSA(0, []routerLink{
		{ID: r1, Data: 0x0a010002, Type: linkP2P, Metric: 10},
		{ID: 0x0a020003, Data: 0x0a020002, Type: linkTransit, Metric: 5}}))
	add(lsaKey{lsaRouter, r3, r3, 0}, encodeRouterLSA(0x02, []routerLink{
		{ID: 0x0a020003, Data: 0x0a020003, Type: linkTransit, Metric: 1},
		{ID: 0xc0a80300, Data: 0xffffff00, Type: linkStub, Metric: 2}}))
	nb := binary.BigEndian.AppendUint32(nil, 0xffffff00)
	nb = binary.BigEndian.AppendUint32(nb, r3)
	nb = binary.BigEndian.AppendUint32(nb, r2)
	add(lsaKey{lsaNetwork, 0x0a020003, r3, 0}, nb)
	add(lsaKey{lsaExternal, 0xac100000, r3, 0}, encodeExternalLSA(0xfff00000, 20))
	o.spf()
	want := map[string]uint32{"10.2.0.0/24": 15, "192.168.3.0/24": 17, "172.16.0.0/12": 20}
	for p, cost := range want {
		r := o.routes[pfx(p)]
		if r == nil || r.Metric != cost || r.NextHop != ip("10.1.0.2") || r.Ifindex != 7 {
			t.Errorf("%s: got %+v want cost %d via 10.1.0.2", p, r, cost)
		}
	}
	if o.routes[pfx("10.1.0.0/24")] != nil {
		t.Error("own stub network must not be a route")
	}
}

// ---------------------------------------------------------------- IS-IS

func TestParseNET(t *testing.T) {
	area, sys, err := parseNET("49.0001.1921.6800.1001.00")
	if err != nil || !bytes.Equal(area, []byte{0x49, 0x00, 0x01}) || sys.String() != "1921.6800.1001" {
		t.Fatalf("%x %s %v", area, sys, err)
	}
	if _, _, err := parseNET("49.0001.0000.0000.0001.01"); err == nil {
		t.Fatal("NSEL must be 00")
	}
}

func TestISISOriginateAndParse(t *testing.T) {
	mrib := newMainRIB(nil)
	s, err := newISIS(&ISISConfig{NET: "49.0001.0000.0000.0001.00", Hostname: "r1"}, ip("1.1.1.1"), mrib)
	if err != nil {
		t.Fatal(err)
	}
	s.log = discardLogger()
	c := s.newCircuit(ISISIfaceConf{}, &ifaceInfo{Name: "eth0", Prefix: pfx("10.0.0.0/24")}, 1)
	var nb sysID
	nb[5] = 2
	c.adjs = []*isisAdj{{sys: nb, state: adjUp, mask: 2}}
	s.circuits = []*isisCircuit{c}
	s.redist = map[netip.Prefix]Route{pfx("172.16.0.0/16"): {}}
	lv := s.lv[2]
	s.originate(lv)
	var id lspID
	copy(id[:], s.sys[:])
	own := lv.lsdb[id]
	if own == nil || own.seq != 1 {
		t.Fatal("no own LSP")
	}
	if _, ok := c.ls[2].srm[id]; !ok {
		t.Fatal("own LSP not flagged for flooding")
	}
	l, err := parseLSP(own.wire())
	if err != nil {
		t.Fatal(err)
	}
	var host string
	var isNbrs int
	var prefixes []string
	for _, tl := range l.tlvs() {
		switch tl.t {
		case tlvHostname:
			host = string(tl.v)
		case tlvExtISReach:
			isNbrs += len(tl.v) / 11
		case tlvExtIPReach:
			for v := tl.v; len(v) >= 5; {
				bits := int(v[4] & 0x3f)
				n := (bits + 7) / 8
				var a [4]byte
				copy(a[:], v[5:5+n])
				prefixes = append(prefixes, netip.PrefixFrom(netip.AddrFrom4(a), bits).String())
				v = v[5+n:]
			}
		}
	}
	if host != "r1" || isNbrs != 1 || !reflect.DeepEqual(prefixes, []string{"10.0.0.0/24", "172.16.0.0/16"}) {
		t.Fatalf("host=%q nbrs=%d prefixes=%v", host, isNbrs, prefixes)
	}
	// unchanged content must not bump the sequence number
	s.originate(lv)
	if lv.lsdb[id].seq != 1 {
		t.Fatal("re-origination without change bumped seq")
	}
	// corrupting the LSP must be detected
	bad := own.wire()
	bad[40] ^= 0xff
	if _, err := parseLSP(bad); err == nil {
		t.Fatal("corrupted LSP accepted")
	}
}

func TestMainRIBSelection(t *testing.T) {
	f := &fakeFIB{routes: map[netip.Prefix]Route{}}
	m := newMainRIB(f)
	m.Set(&Route{Prefix: pfx("10.0.0.0/24"), Proto: "connected", Ifindex: 2}) // next hops must be reachable
	p := pfx("192.168.1.0/24")
	m.Set(&Route{Prefix: p, NextHop: ip("10.0.0.2"), Proto: "isis", Distance: distISIS, Metric: 20})
	m.Set(&Route{Prefix: p, NextHop: ip("10.0.0.3"), Proto: "ospf", Distance: distOSPF, Metric: 30})
	if f.routes[p].Proto != "ospf" {
		t.Fatalf("expected ospf, got %+v", f.routes[p])
	}
	m.Set(&Route{Prefix: p, NextHop: ip("10.0.0.4"), Proto: "bgp", Distance: distEBGP})
	if f.routes[p].NextHop != ip("10.0.0.4") {
		t.Fatalf("expected eBGP, got %+v", f.routes[p])
	}
	m.Delete("bgp", p)
	m.Replace("ospf", nil)
	if f.routes[p].Proto != "isis" {
		t.Fatalf("expected isis fallback, got %+v", f.routes[p])
	}
	m.Set(&Route{Prefix: p, Proto: "connected", Distance: 0})
	if _, ok := f.routes[p]; ok {
		t.Fatal("connected route must remove the kernel route")
	}
	if got := m.RedistSet("bgp", []string{"isis"}); len(got) != 0 {
		t.Fatalf("redistribution must use selected routes only: %v", got)
	}
}

type fakeFIB struct{ routes map[netip.Prefix]Route }

func (f *fakeFIB) Replace(r *Route) error { f.routes[r.Prefix] = *r; return nil }
func (f *fakeFIB) Delete(r *Route) error  { delete(f.routes, r.Prefix); return nil }

func discardLogger() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

// ---------------------------------------------------------------- MP-BGP / EVPN

func TestMPBGPIPv6RoundTrip(t *testing.T) {
	a := &pathAttrs{Origin: originIGP, ASPath: []asSegment{{asSequence, []uint32{65002}}},
		NextHop: ip("2001:db8::2"), LinkLocal: ip("fe80::2")}
	reach := []nlri{prefixNLRI(pfx("2001:db8:1::/64")), prefixNLRI(pfx("::/0")), prefixNLRI(pfx("2001:db8:ff::1/128"))}
	raw := encodeMPUpdate(famIPv6, a, reach, nil, true, nil)
	u, err := decodeUpdate(raw[bgpHeaderLen:], true)
	if err != nil {
		t.Fatal(err)
	}
	r := u.MPReach
	if r == nil || r.Fam != famIPv6 || r.NextHop != ip("2001:db8::2") || r.LinkLocal != ip("fe80::2") || !reflect.DeepEqual(r.NLRI, reach) {
		t.Fatalf("mp_reach %+v", r)
	}
	if len(u.NLRI) != 0 || u.Attrs.NextHop.IsValid() {
		t.Fatal("IPv6 update must not carry classic NLRI or NEXT_HOP")
	}
	raw = encodeMPUpdate(famIPv6, nil, nil, reach[:1], true, nil)
	u, err = decodeUpdate(raw[bgpHeaderLen:], true)
	if err != nil || u.MPUnreach == nil || !reflect.DeepEqual(u.MPUnreach.NLRI, reach[:1]) {
		t.Fatalf("mp_unreach %v %+v", err, u.MPUnreach)
	}
	// End-of-RIB for IPv6: empty MP_UNREACH
	raw = encodeMPUpdate(famIPv6, nil, nil, nil, true, nil)
	u, err = decodeUpdate(raw[bgpHeaderLen:], true)
	if err != nil || u.MPUnreach == nil || u.MPUnreach.Fam != famIPv6 || len(u.MPUnreach.NLRI) != 0 {
		t.Fatalf("EoR %v %+v", err, u.MPUnreach)
	}
}

func TestOpenWithoutMPMeansIPv4(t *testing.T) {
	// OPEN with only the 4-octet AS capability
	b := []byte{4, 0xfd, 0xe9, 0, 90, 1, 1, 1, 1, 8, 2, 6, 65, 4, 0, 0, 0xfd, 0xe9}
	o, err := decodeOpen(b)
	if err != nil || !reflect.DeepEqual(o.Families, []afiSafi{famIPv4}) {
		t.Fatalf("%v %+v", err, o)
	}
}

func TestEVPNRoutes(t *testing.T) {
	rd := rdIP(ip("10.0.0.1"), 100)
	mac, _ := net.ParseMAC("aa:bb:cc:00:00:01")
	routes := []*evpnRoute{
		{Type: evpnMACIP, RD: rd, MAC: mac, Labels: []uint32{10100}},
		{Type: evpnMACIP, RD: rd, MAC: mac, IP: ip("192.168.100.10"), Labels: []uint32{10100, 5000}},
		{Type: evpnMACIP, RD: rd, MAC: mac, IP: ip("2001:db8::10"), Labels: []uint32{10100}},
		{Type: evpnIMET, RD: rd, IP: ip("10.0.0.1")},
		{Type: evpnIPPrefix, RD: rd, Prefix: pfx("10.50.0.0/16"), GW: ip("0.0.0.0"), Labels: []uint32{5000}},
	}
	extras := map[nlri][]byte{}
	var b []byte
	var keys []nlri
	for _, r := range routes {
		n, extra := r.nlri()
		keys = append(keys, n)
		b = appendEVPNNLRI(b, n, extra)
	}
	got, err := decodeEVPNNLRI(b, extras)
	if err != nil || !reflect.DeepEqual(got, keys) {
		t.Fatalf("%v\n got %v\nwant %v", err, got, keys)
	}
	for i, n := range got {
		r, err := evpnFromKey(n.EVPN, extras[n])
		if err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(r.value(), routes[i].value()) {
			t.Errorf("route %d: value mismatch", i)
		}
	}
	// ESI/labels are not part of the key: a label change is an implicit update of the same route
	a, _ := (&evpnRoute{Type: evpnMACIP, RD: rd, MAC: mac, Labels: []uint32{1}}).nlri()
	c, _ := (&evpnRoute{Type: evpnMACIP, RD: rd, MAC: mac, Labels: []uint32{2}}).nlri()
	if a != c {
		t.Fatal("labels must not be part of the route key")
	}
	if s := got[1].String(); s != "RD 10.0.0.1:100 [2]:[0]:[48]:[aa:bb:cc:00:00:01]:[32]:[192.168.100.10]" {
		t.Fatalf("string %q", s)
	}
	// full MP-BGP round trip with attributes
	attrs := &pathAttrs{Origin: originIGP, NextHop: ip("10.0.0.1"),
		ExtCommunities: []uint64{routeTarget(65001, 100), encapVXLAN()}, PMSI: pmsiIngressReplication(10100, ip("10.0.0.1"))}
	raw := encodeMPUpdate(famEVPN, attrs, keys, nil, true, func(n nlri) []byte { return extras[n] })
	u, err := decodeUpdate(raw[bgpHeaderLen:], true)
	if err != nil || u.MPReach == nil || len(u.MPReach.NLRI) != len(keys) || u.MPReach.NextHop != ip("10.0.0.1") {
		t.Fatalf("%v %+v", err, u.MPReach)
	}
	if !reflect.DeepEqual(u.Attrs.ExtCommunities, attrs.ExtCommunities) || !bytes.Equal(u.Attrs.PMSI, attrs.PMSI) {
		t.Fatalf("attrs %+v", u.Attrs)
	}
	if extCommsString(u.Attrs.ExtCommunities) != "RT:65001:100 ET:8" {
		t.Fatalf("ext comm %q", extCommsString(u.Attrs.ExtCommunities))
	}
}

func TestParseRouteTarget(t *testing.T) {
	rt, err := parseRouteTarget("65001:100")
	if err != nil || rt != routeTarget(65001, 100) {
		t.Fatal(err)
	}
	rt, err = parseRouteTarget("4200000000:7")
	if err != nil || extCommString(rt) != "RT:4200000000:7" {
		t.Fatal(err, extCommString(rt))
	}
	if _, err := parseRouteTarget("x"); err == nil {
		t.Fatal("accepted garbage")
	}
}
