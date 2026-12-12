package main

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"net/netip"
	"reflect"
	"strings"
	"testing"
)

func mustRT(s string) uint64 {
	v, err := parseRouteTarget(s)
	if err != nil {
		panic(err)
	}
	return v
}

func mustAttr(t testing.TB, s *wgSiteAdvert) []byte {
	t.Helper()
	v, err := s.attr(defaultWGTunnelType, defaultWGContainerTLV)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func testSite() *wgSiteAdvert {
	var k [32]byte
	for i := range k {
		k[i] = byte(i + 1)
	}
	return &wgSiteAdvert{
		SiteID:    netip.MustParseAddr("10.255.0.1"),
		Port:      51820,
		PublicKey: k,
		Epoch:     7,
		VRFs: []wgVRFEntry{
			{RT: mustRT("203873:100"), Port: 51821, TunnelAddr: netip.MustParsePrefix("100.64.1.1/24")},
			{RT: mustRT("203873:200"), Port: 51822},
			{RT: mustRT("203873:300"), Port: 51823, TunnelAddr: netip.MustParsePrefix("fd00:64::1/64")},
		},
		Endpoints: []wgEndpoint{
			{Flags: wgEPStatic, LocalPort: 51821, Addr: netip.MustParseAddr("198.51.100.10"), Port: 51821, Seq: 1000},
			{Flags: wgEPNAT, LocalPort: 51822, Seq: 1000},
			{Flags: wgEPDynamic, LocalPort: 51820, Addr: netip.MustParseAddr("2001:db8:a::1"), Port: 51820, Seq: 1001},
		},
	}
}

func testKey(b byte) ed25519.PrivateKey { return ed25519.NewKeyFromSeed(bytes.Repeat([]byte{b}, 32)) }

// The wire format, pinned byte for byte: one TLV of type 0xFF57 holding the container
// (code 253, 2-octet length) with site ID, key, epoch, wg0 port and one NAT record.
func TestWGAdvertWireFormat(t *testing.T) {
	s := &wgSiteAdvert{SiteID: netip.MustParseAddr("10.255.0.1"), Port: 51820, Epoch: 1,
		Endpoints: []wgEndpoint{{Flags: wgEPNAT, LocalPort: 51821, Seq: 1}}}
	got := hex.EncodeToString(mustAttr(t, s))
	want := "ff57" + "004a" + // tunnel type, TLV length 74
		"fd" + "0047" + // container sub-TLV, 2-octet length 71
		"060004" + "0aff0001" + // site ID
		"010020" + strings.Repeat("00", 32) + // public key
		"020004" + "00000001" + // epoch
		"080002" + "ca6c" + // wg0 listen port 51820
		"07000e" + "04" + "ca6d" + "00" + "0000" + "0000000000000001" // NAT record: device 51821, no address, seq 1
	if got != want {
		t.Fatalf("encoding\n got %s\nwant %s", got, want)
	}
}

func TestWGAdvertRoundTrip(t *testing.T) {
	s := testSite()
	nk := [32]byte{9, 9, 9}
	s.NextKey, s.NextKeyEpoch = &nk, 8
	s.sign(testKey(3), defaultWGTunnelType)
	s.addObserved(wgEndpoint{LocalPort: 51822, Addr: netip.MustParseAddr("203.0.113.5"), Port: 40001, Seq: 2000},
		netip.MustParseAddr("10.255.255.1"), testKey(4), defaultWGTunnelType)
	v := mustAttr(t, s)
	tlvs, err := decodeTunnelEncap(v)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(mustEncode(t, tlvs), v) {
		t.Fatal("decode/encode is not byte-exact")
	}
	got, err := parseWGSite(tlvs, defaultWGTunnelType, defaultWGContainerTLV)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, s) {
		t.Fatalf("round trip\n got %+v\nwant %+v", got, s)
	}
	if !got.verify(testKey(3).Public().(ed25519.PublicKey), defaultWGTunnelType) {
		t.Fatal("site signature does not verify after the round trip")
	}
	if !got.verifyObserved(got.Endpoints[3], testKey(4).Public().(ed25519.PublicKey), defaultWGTunnelType) {
		t.Fatal("observed record does not verify after the round trip")
	}

	// The codes are configurable; the default type then finds nothing.
	v2, err := s.attr(0xFFF0, 254)
	if err != nil {
		t.Fatal(err)
	}
	tlvs2, _ := decodeTunnelEncap(v2)
	if g, err := parseWGSite(tlvs2, 0xFFF0, 254); err != nil || !reflect.DeepEqual(g, s) {
		t.Fatalf("custom codes: %v", err)
	}
	if g, err := parseWGSite(tlvs2, defaultWGTunnelType, defaultWGContainerTLV); g != nil || err != nil {
		t.Fatalf("other tunnel type must be ignored, got %+v %v", g, err)
	}
}

// A site whose WireGuard TLV breaks an RFC 9012 rule is disregarded; a second, valid
// WireGuard TLV with the same container still counts, one with another container does
// not.
func TestWGAdvertTLVs(t *testing.T) {
	s := testSite()
	c := s.container(true, true)
	bad := tunnelTLV{Type: defaultWGTunnelType, Sub: []tunnelSubTLV{
		{Type: subTLVUDPPort, Value: []byte{1}}, {Type: defaultWGContainerTLV, Value: []byte("junk")}}}
	good := s.tlvs(defaultWGTunnelType, defaultWGContainerTLV)[0]
	got, err := parseWGSite([]tunnelTLV{bad, good, good}, defaultWGTunnelType, defaultWGContainerTLV)
	if err != nil || !reflect.DeepEqual(got, s) {
		t.Fatalf("got %+v, %v", got, err)
	}
	o := testSite()
	o.Epoch++
	if _, err := parseWGSite([]tunnelTLV{good, o.tlvs(defaultWGTunnelType, defaultWGContainerTLV)[0]}, defaultWGTunnelType, defaultWGContainerTLV); err == nil {
		t.Error("TLVs with different containers accepted")
	}
	two := tunnelTLV{Type: defaultWGTunnelType, Sub: []tunnelSubTLV{{Type: defaultWGContainerTLV, Value: c}, {Type: defaultWGContainerTLV, Value: c}}}
	if _, err := parseWGSite([]tunnelTLV{two}, defaultWGTunnelType, defaultWGContainerTLV); err == nil {
		t.Error("two containers in one TLV accepted")
	}
	// A site behind NAT may advertise no endpoint at all: anchors add observed ones.
	n := testSite()
	n.Endpoints = nil
	if got, err := parseWGSite(n.tlvs(defaultWGTunnelType, defaultWGContainerTLV), defaultWGTunnelType, defaultWGContainerTLV); err != nil || got == nil {
		t.Fatalf("advertisement without endpoints: %v", err)
	}
}

func TestWGAdvertContainerErrors(t *testing.T) {
	s := testSite()
	rec := func(b ...byte) []byte { return appendInner(s.container(false, false), wgInEndpoint, b) }
	seq := make([]byte, 8)
	for name, c := range map[string][]byte{
		"no key":          appendInner(appendInner(nil, wgInSiteID, []byte{10, 0, 0, 1}), wgInEpoch, []byte{0, 0, 0, 1}),
		"no site ID":      appendInner(appendInner(nil, wgInPublicKey, make([]byte, 32)), wgInEpoch, []byte{0, 0, 0, 1}),
		"short key":       appendInner(nil, wgInPublicKey, []byte{1}),
		"bad VRF entry":   appendInner(s.container(false, false), wgInVRF, []byte{1, 2, 3}),
		"bad prefix":      appendInner(s.container(false, false), wgInVRF, append(make([]byte, 10), 33, 1, 2, 3, 4)),
		"two keys":        appendInner(s.container(false, false), wgInPublicKey, make([]byte, 32)),
		"two ports":       appendInner(s.container(false, false), wgInPort, []byte{0, 1}),
		"truncated":       s.container(false, false)[:10],
		"short signature": appendInner(s.container(false, false), wgInSignature, []byte{1}),
		"short record":    rec(wgEPNAT, 0),
		"static, no addr": rec(append([]byte{wgEPStatic, 0, 1, 0, 0, 0}, seq...)...),
		"port, no addr":   rec(append([]byte{wgEPNAT, 0, 1, 0, 0, 9}, seq...)...),
		"addr length 5":   rec(append([]byte{wgEPStatic, 0, 1, 5, 1, 2, 3, 4, 5, 0, 1}, seq...)...),
		"trailing bytes":  rec(append(append([]byte{wgEPNAT, 0, 1, 0, 0, 0}, seq...), 7)...),
		"observed, no signature": rec(append(append([]byte{wgEPObserved, 0, 1, 4, 192, 0, 2, 1, 0, 1}, seq...),
			4, 10, 0, 0, 1)...),
		"observer length 3": rec(append(append(append([]byte{wgEPObserved, 0, 1, 4, 192, 0, 2, 1, 0, 1}, seq...),
			3, 10, 0, 0), make([]byte, 64)...)...),
	} {
		var x wgSiteAdvert
		if err := x.parseContainer(c); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// Unknown inner TLVs and unknown flag bits are skipped, for later extensions.
	var x wgSiteAdvert
	if err := x.parseContainer(appendInner(rec(append([]byte{0x80 | wgEPNAT, 0, 1, 0, 0, 0}, seq...)...), 200, []byte("future"))); err != nil {
		t.Errorf("extensions: %v", err)
	}
}

func TestWGAdvertSignature(t *testing.T) {
	priv := testKey(5)
	pub := priv.Public().(ed25519.PublicKey)
	s := testSite()
	if s.verify(pub, defaultWGTunnelType) {
		t.Fatal("unsigned advertisement verified")
	}
	s.sign(priv, defaultWGTunnelType)
	if !s.verify(pub, defaultWGTunnelType) {
		t.Fatal("signature does not verify")
	}
	if s.verify(testKey(6).Public().(ed25519.PublicKey), defaultWGTunnelType) {
		t.Fatal("verified with the wrong key")
	}
	if s.verify(pub, 0xFFF0) {
		t.Fatal("verified for another tunnel type")
	}
	// Anchors add observed records without breaking the site's signature.
	s.addObserved(wgEndpoint{LocalPort: 51821, Addr: netip.MustParseAddr("203.0.113.5"), Port: 40001, Seq: 5},
		netip.MustParseAddr("10.255.255.1"), testKey(7), defaultWGTunnelType)
	if !s.verify(pub, defaultWGTunnelType) {
		t.Fatal("observed record broke the site signature")
	}
	for name, mut := range map[string]func(*wgSiteAdvert){
		"endpoint": func(a *wgSiteAdvert) { a.Endpoints[0].Addr = netip.MustParseAddr("203.0.113.66") },
		"seq":      func(a *wgSiteAdvert) { a.Endpoints[2].Seq++ },
		"port":     func(a *wgSiteAdvert) { a.Port++ },
		"key":      func(a *wgSiteAdvert) { a.PublicKey[0] ^= 1 },
		"epoch":    func(a *wgSiteAdvert) { a.Epoch++ },
		"site":     func(a *wgSiteAdvert) { a.SiteID = netip.MustParseAddr("10.255.0.9") },
		"vrf port": func(a *wgSiteAdvert) { a.VRFs[0].Port = 1 },
		"next key": func(a *wgSiteAdvert) { a.NextKey = &[32]byte{1} },
		"dropped":  func(a *wgSiteAdvert) { a.Endpoints = a.Endpoints[1:] },
	} {
		c := *s
		c.Endpoints = append([]wgEndpoint(nil), s.Endpoints...)
		c.VRFs = append([]wgVRFEntry(nil), s.VRFs...)
		mut(&c)
		if c.verify(pub, defaultWGTunnelType) {
			t.Errorf("tampered %s still verifies", name)
		}
	}
}

func TestWGAdvertObserved(t *testing.T) {
	anchor, anchorPub := netip.MustParseAddr("10.255.255.1"), testKey(8).Public().(ed25519.PublicKey)
	s := testSite()
	e := wgEndpoint{LocalPort: 51822, Addr: netip.MustParseAddr("203.0.113.5"), Port: 40001, Seq: 2000}
	s.addObserved(e, anchor, testKey(8), defaultWGTunnelType)
	obs := s.Endpoints[len(s.Endpoints)-1]
	if !obs.observed() || obs.Observer != anchor || !s.verifyObserved(obs, anchorPub, defaultWGTunnelType) {
		t.Fatalf("observed record %+v does not verify", obs)
	}
	if s.verifyObserved(obs, testKey(9).Public().(ed25519.PublicKey), defaultWGTunnelType) {
		t.Fatal("verified with another anchor's key")
	}
	if s.verifyObserved(s.Endpoints[0], anchorPub, defaultWGTunnelType) {
		t.Fatal("a site record verified as observed")
	}
	for name, mut := range map[string]func(*wgEndpoint){
		"addr":     func(e *wgEndpoint) { e.Addr = netip.MustParseAddr("203.0.113.6") },
		"port":     func(e *wgEndpoint) { e.Port++ },
		"seq":      func(e *wgEndpoint) { e.Seq++ },
		"device":   func(e *wgEndpoint) { e.LocalPort++ },
		"observer": func(e *wgEndpoint) { e.Observer = netip.MustParseAddr("10.255.255.2") },
	} {
		c := obs
		mut(&c)
		if s.verifyObserved(c, anchorPub, defaultWGTunnelType) {
			t.Errorf("tampered %s still verifies", name)
		}
	}
	// The record is bound to the site: copied onto another site's route it fails.
	other := testSite()
	other.SiteID = netip.MustParseAddr("10.255.0.2")
	if other.verifyObserved(obs, anchorPub, defaultWGTunnelType) {
		t.Fatal("observed record verified for another site")
	}
	// A newer observation of the same device and family replaces the anchor's old one;
	// another family, device or anchor adds a record.
	n := len(s.Endpoints)
	e.Seq, e.Port = 3000, 40002
	s.addObserved(e, anchor, testKey(8), defaultWGTunnelType)
	if len(s.Endpoints) != n || s.Endpoints[n-1].Seq != 3000 {
		t.Fatalf("replacement: %d records, last %+v", len(s.Endpoints), s.Endpoints[n-1])
	}
	s.addObserved(wgEndpoint{LocalPort: 51822, Addr: netip.MustParseAddr("2001:db8:5::1"), Port: 40001, Seq: 3001}, anchor, testKey(8), defaultWGTunnelType)
	s.addObserved(wgEndpoint{LocalPort: 51821, Addr: netip.MustParseAddr("203.0.113.5"), Port: 40003, Seq: 3002}, anchor, testKey(8), defaultWGTunnelType)
	s.addObserved(e, netip.MustParseAddr("10.255.255.2"), testKey(9), defaultWGTunnelType)
	if len(s.Endpoints) != n+3 {
		t.Fatalf("want %d records, got %d", n+3, len(s.Endpoints))
	}
}

func FuzzWGContainer(f *testing.F) {
	s := testSite()
	s.sign(testKey(1), defaultWGTunnelType)
	s.addObserved(wgEndpoint{LocalPort: 1, Addr: netip.MustParseAddr("192.0.2.1"), Port: 2, Seq: 3}, netip.MustParseAddr("10.0.0.1"), testKey(2), defaultWGTunnelType)
	f.Add(s.container(true, true))
	f.Fuzz(func(t *testing.T, b []byte) {
		var s wgSiteAdvert
		if s.parseContainer(b) != nil {
			return
		}
		var s2 wgSiteAdvert
		if err := s2.parseContainer(s.container(true, true)); err != nil || !reflect.DeepEqual(s, s2) {
			t.Fatalf("container round trip: %v\n%+v\n%+v", err, s, s2)
		}
	})
}

func TestWGDirectTLV(t *testing.T) {
	priv := testKey(8)
	pub := priv.Public().(ed25519.PublicKey)
	s := testSite()
	s.Direct = &wgDirect{Families: wgDirectIPv4VPN | wgDirectIPv6VPN, MaxSessions: 4}
	s.sign(priv, defaultWGTunnelType)
	tlvs, err := decodeTunnelEncap(mustAttr(t, s))
	if err != nil {
		t.Fatal(err)
	}
	got, err := parseWGSite(tlvs, defaultWGTunnelType, defaultWGContainerTLV)
	if err != nil || !reflect.DeepEqual(got, s) || !got.verify(pub, defaultWGTunnelType) {
		t.Fatalf("direct TLV round trip: %v\n got %+v\nwant %+v", err, got, s)
	}
	// The offer is covered by the signature.
	c := *got
	c.Direct = &wgDirect{Families: wgDirectIPv4VPN, MaxSessions: 4}
	if c.verify(pub, defaultWGTunnelType) {
		t.Fatal("changed offer still verifies")
	}
	c.Direct = nil
	if c.verify(pub, defaultWGTunnelType) {
		t.Fatal("removed offer still verifies")
	}
	// Without the offer the container is what it was before the TLV existed.
	if bytes.Contains(testSite().container(true, true), []byte{wgInDirect, 0, 2}) {
		t.Fatal("offer encoded when absent")
	}
}

// A TLV this build does not know is not interpreted but survives a decode and encode, so
// the signature of a site running a newer version still verifies, and a TLV 11 in a form
// this build does not know (another length) is treated the same way.
func TestWGUnknownInnerTLVsKeepSignature(t *testing.T) {
	priv := testKey(9)
	pub := priv.Public().(ed25519.PublicKey)
	s := testSite()
	s.Direct = &wgDirect{Families: 1, MaxSessions: 2}
	s.Extra = appendInner(appendInner(nil, 99, []byte("future")), 120, []byte{1, 2, 3})
	s.sign(priv, defaultWGTunnelType)
	tlvs, err := decodeTunnelEncap(mustAttr(t, s))
	if err != nil {
		t.Fatal(err)
	}
	got, err := parseWGSite(tlvs, defaultWGTunnelType, defaultWGContainerTLV)
	if err != nil || !bytes.Equal(got.Extra, s.Extra) || !got.verify(pub, defaultWGTunnelType) {
		t.Fatalf("unknown TLVs lost or signature broken: %v", err)
	}
	long := testSite()
	long.Extra = appendInner(nil, wgInDirect, []byte{3, 9, 0xAA})
	long.sign(priv, defaultWGTunnelType)
	tlvs, _ = decodeTunnelEncap(mustAttr(t, long))
	got, err = parseWGSite(tlvs, defaultWGTunnelType, defaultWGContainerTLV)
	if err != nil || got.Direct != nil || !got.verify(pub, defaultWGTunnelType) {
		t.Fatalf("longer direct TLV: direct=%v err=%v", got.Direct, err)
	}
	dup := append(s.container(false, false), appendInner(nil, wgInDirect, []byte{1, 1})...)
	if err := (&wgSiteAdvert{}).parseContainer(dup); err == nil {
		t.Fatal("duplicate direct TLV accepted")
	}
}

func TestMeshCapabilityCodec(t *testing.T) {
	fams := []afiSafi{famVPNv4, famVPNv6}
	open := &bgpOpenMsg{ASN: 65000, HoldTime: 90, RouterID: ip("1.1.1.1"), Families: fams, MeshCode: 249, MeshFams: fams}
	got, err := decodeOpen(encodeOpen(open)[bgpHeaderLen:])
	if err != nil {
		t.Fatal(err)
	}
	mf, ok := parseMeshCap(got.Caps[249])
	if !ok || !reflect.DeepEqual(mf, fams) {
		t.Fatalf("capability %v %v", mf, ok)
	}
	if !got.FourByteAS || len(got.Families) != 2 {
		t.Fatal("ordinary capabilities disturbed")
	}
	// Absent unless asked for.
	plain, _ := decodeOpen(encodeOpen(&bgpOpenMsg{ASN: 65000, HoldTime: 90, RouterID: ip("1.1.1.1"), Families: fams})[bgpHeaderLen:])
	if _, has := plain.Caps[249]; has {
		t.Fatal("capability sent without MeshCode")
	}
	for name, v := range map[string][]byte{
		"empty": nil, "unknown version": {2, 0, 1, 1}, "ragged": {1, 0, 1}, "short": {1, 0},
	} {
		if f, ok := parseMeshCap(v); ok && name != "short" || name == "short" && ok && len(f) != 0 {
			t.Errorf("%s accepted: %v", name, f)
		}
	}
	// A capability with the same code but a value we cannot read is not membership.
	if _, ok := parseMeshCap([]byte{9, 0, 1, 1}); ok {
		t.Fatal("future version accepted")
	}
	// Unknown capabilities, in any code, are kept and do not break the OPEN.
	raw := encodeOpen(&bgpOpenMsg{ASN: 65000, HoldTime: 90, RouterID: ip("1.1.1.1"), Families: fams, MeshCode: 200, MeshFams: nil})
	g2, err := decodeOpen(raw[bgpHeaderLen:])
	if err != nil || len(g2.Caps[200]) != 1 {
		t.Fatalf("unknown capability lost: %v %v", g2.Caps, err)
	}
}
