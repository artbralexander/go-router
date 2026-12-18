package main

import (
	"bytes"
	"encoding/hex"
	"net/netip"
	"slices"
	"testing"
)

func TestVPLSNLRIBlock(t *testing.T) {
	// RFC 4761 NLRI: length 17, RD 65000:200, VE ID 2, VBO 1, VBS 10, label base 800000 (BoS set)
	wire, _ := hex.DecodeString("0011" + "0000fde8000000c8" + "0002" + "0001" + "000a" + "c35001")
	extras := map[nlri][]byte{}
	ns, err := decodeVPLSNLRI(wire, extras)
	if err != nil || len(ns) != 1 {
		t.Fatal(ns, err)
	}
	r, err := decodeVPLSKey(ns[0].EVPN, extras[ns[0]])
	if err != nil {
		t.Fatal(err)
	}
	if r.RD.String() != "65000:200" || r.VEID != 2 || r.VBO != 1 || r.VBS != 10 || r.LabelBase != 800000 || r.ad() {
		t.Fatalf("%+v", r)
	}
	if got := appendVPLSNLRI(nil, ns[0], extras[ns[0]]); !bytes.Equal(got, wire) {
		t.Fatalf("re-encoded % x", got)
	}
	if !r.covers(1) || !r.covers(10) || r.covers(11) || r.covers(0) {
		t.Error("covers")
	}
	if r.labelFor(5) != 800004 {
		t.Error("labelFor", r.labelFor(5))
	}
	if s := ns[0].String(); s != "RD 65000:200 VE 2 offset 1" {
		t.Error(s)
	}
	// a withdrawal without the block still encodes 17 octets
	if got := appendVPLSNLRI(nil, ns[0], nil); len(got) != 19 || !bytes.Equal(got[:14], wire[:14]) {
		t.Errorf("withdraw % x", got)
	}
}

func TestVPLSNLRIAD(t *testing.T) {
	// the auto-discovery route with a one-octet length in bits (96), as Cisco IOS
	// XE sends it (captured, addresses changed), then an RFC 4761 label block
	wire, _ := hex.DecodeString("60" + "0000fde8000000c8" + "c0000207" + "0011" + "0000fde8000000c8" + "0003000b000a" + "000641")
	extras := map[nlri][]byte{}
	ns, err := decodeVPLSNLRI(wire, extras)
	if err != nil || len(ns) != 2 {
		t.Fatal(ns, err)
	}
	r, _ := decodeVPLSKey(ns[0].EVPN, extras[ns[0]])
	if !r.ad() || r.PE != netip.MustParseAddr("192.0.2.7") || r.RD.String() != "65000:200" {
		t.Fatalf("%+v", r)
	}
	// same RD, but the 6074 and 4761 routes are different NLRI
	if ns[0] == ns[1] {
		t.Fatal("keys collide")
	}
	var out []byte
	for _, n := range ns {
		out = appendVPLSNLRI(out, n, extras[n])
	}
	if !bytes.Equal(out, wire) {
		t.Fatalf("re-encoded % x", out)
	}
}

// Every length form decodes to the same routes: two octets in bytes (the RFCs),
// two octets in bits, one octet in bits (Cisco); and both encoders round-trip.
func TestVPLSNLRILengthUnits(t *testing.T) {
	ad, block := "0000fde8000000c8"+"c0000207", "0000fde8000000c8"+"0003000b000a"+"000641"
	var first []nlri
	var firstExtra map[nlri][]byte
	for _, h := range []string{"000c" + ad + "0011" + block, "0060" + ad + "0088" + block, "60" + ad + "88" + block} {
		w, _ := hex.DecodeString(h)
		ex := map[nlri][]byte{}
		ns, err := decodeVPLSNLRI(w, ex)
		if err != nil || len(ns) != 2 {
			t.Fatalf("%s: %v %v", h, ns, err)
		}
		if first == nil {
			first, firstExtra = ns, ex
		} else if !slices.Equal(ns, first) || !bytes.Equal(ex[ns[1]], firstExtra[first[1]]) {
			t.Errorf("%s decodes differently", h)
		}
	}
	r, _ := decodeVPLSKey(first[1].EVPN, firstExtra[first[1]])
	if r.VEID != 3 || r.VBO != 11 || r.VBS != 10 || r.LabelBase != 100 {
		t.Errorf("block %+v", r)
	}
	defer func(v bool) { vplsADCiscoForm = v }(vplsADCiscoForm)
	for _, cisco := range []bool{false, true} {
		vplsADCiscoForm = cisco
		w := appendVPLSNLRI(nil, first[0], nil)
		want := map[bool]string{false: "000c" + ad, true: "60" + ad}[cisco]
		if hex.EncodeToString(w) != want {
			t.Errorf("cisco form %v: % x", cisco, w)
		}
		if ns, err := decodeVPLSNLRI(w, nil); err != nil || ns[0] != first[0] {
			t.Errorf("cisco form %v: round trip %v %v", cisco, ns, err)
		}
	}
	// a one-octet length that is not a whole number of octets
	if _, err := decodeVPLSNLRI([]byte{0x61, 0, 0}, nil); err == nil {
		t.Error("length 97 bits accepted")
	}
}

func TestVPLSNLRIErrors(t *testing.T) {
	for _, h := range []string{"00", "0011" + "00", "000d" + "00000000000000000000000000", "0005" + "0000000000"} {
		b, _ := hex.DecodeString(h)
		if _, err := decodeVPLSNLRI(b, nil); err == nil {
			t.Errorf("%s: no error", h)
		}
	}
	for _, k := range []string{"", "B123", "X" + string(make([]byte, 12))} {
		if _, err := decodeVPLSKey(k, nil); err == nil {
			t.Errorf("%q: no error", k)
		}
	}
}

func TestVPLSCommunities(t *testing.T) {
	c := layer2Info(true, 1500)
	if hex.EncodeToString(bytes.Clone(be64(c))) != "800a130205dc0000" {
		t.Errorf("layer2 info %016x", c)
	}
	enc, cw, mtu, ok := parseLayer2Info([]uint64{routeTarget(65000, 1), c})
	if !ok || enc != l2infoVPLS || !cw || mtu != 1500 {
		t.Error(enc, cw, mtu, ok)
	}
	rt, _ := parseRouteTarget("65000:200")
	id := l2vpnIDComm(rt)
	if id != 0x000afde8000000c8 {
		t.Errorf("l2vpn id %016x", id)
	}
	back, ok := l2vpnIDOf([]uint64{rt, id})
	if !ok || back != rt {
		t.Errorf("%016x", back)
	}
	if hex.EncodeToString(vplsAGI(rt)) != "000afde8000000c8" { // as Cisco IOS XE
		t.Errorf("agi % x", vplsAGI(rt))
	}
}

func be64(v uint64) []byte {
	return []byte{byte(v >> 56), byte(v >> 48), byte(v >> 40), byte(v >> 32), byte(v >> 24), byte(v >> 16), byte(v >> 8), byte(v)}
}

// A VPLS route goes through the UPDATE codec with its block intact.
func TestVPLSUpdateRoundTrip(t *testing.T) {
	r := &vplsRoute{VEID: 3, VBO: 1, VBS: 10, LabelBase: 1000}
	r.RD, _ = parseRD("65000:200")
	n, extra := r.nlri()
	a := &pathAttrs{Origin: 0, NextHop: netip.MustParseAddr("192.0.2.5"), HasLocalPref: true, LocalPref: 100,
		ExtCommunities: []uint64{routeTarget(65000, 200), layer2Info(false, 1500)}}
	msg := encodeMPUpdate(famVPLS, a, []nlri{n}, nil, true, func(nlri) []byte { return extra })
	u, err := decodeUpdate(msg[19:], true)
	if err != nil {
		t.Fatal(err)
	}
	if u.MPReach == nil || len(u.MPReach.NLRI) != 1 || u.MPReach.NLRI[0] != n || u.MPReach.NextHop != a.NextHop {
		t.Fatalf("%+v", u)
	}
	got, _ := decodeVPLSKey(n.EVPN, u.MPReach.labels[n])
	if got.LabelBase != 1000 || got.VBS != 10 {
		t.Fatalf("%+v", got)
	}
	wd := encodeMPUpdate(famVPLS, nil, nil, []nlri{n}, true, nil)
	u, err = decodeUpdate(wd[19:], true)
	if err != nil || u.MPUnreach == nil || len(u.MPUnreach.NLRI) != 1 || u.MPUnreach.NLRI[0] != n {
		t.Fatalf("%+v %v", u, err)
	}
}
