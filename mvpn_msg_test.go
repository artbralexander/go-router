package main

import (
	"encoding/hex"
	"slices"
	"strings"
	"testing"
)

func mvTestRoutes(v6 bool) []*mvRoute {
	rd, _ := parseRD("65000:7")
	s, g, pe := ip("192.0.2.10"), ip("232.1.1.1"), ip("10.0.0.1")
	if v6 {
		s, g = ip("2001:db8::10"), ip("ff3e::1")
	}
	sp := &mvRoute{Type: mvSPMSI, RD: rd, S: s, G: g, Origin: pe}
	return []*mvRoute{{Type: mvIntraASI, RD: rd, Origin: pe}, sp, {Type: mvLeaf, RD: rd, S: s, G: g, Key: sp.nlri(v6).EVPN, Origin: ip("10.0.0.2")},
		{Type: mvSource, RD: rd, S: s, G: g}, {Type: mvSourceC, RD: rd, AS: 65000, S: s, G: g}}
}

func TestMVPNRoutes(t *testing.T) {
	for _, v6 := range []bool{false, true} {
		var ns []nlri
		for _, r := range mvTestRoutes(v6) {
			n := r.nlri(v6)
			got, err := decodeMVPNKey(n.Fam, n.EVPN)
			if err != nil || *got != *r {
				t.Errorf("%s: %+v %v, want %+v", r, got, err, r)
			}
			ns = append(ns, n)
		}
		// a type that is not known here is kept as it is, and passed on
		ns = append(ns, nlri{Fam: mvFamily(v6), EVPN: "\x09\x03abc"})
		a := &pathAttrs{Origin: originIGP, NextHop: ip("10.0.0.1"), HasLocalPref: true, LocalPref: 100, PMSI: mvPMSI(true, 0, ip("10.0.0.1"))}
		m := encodeMPUpdate(mvFamily(v6), a, ns, nil, true, nil)
		u, err := decodeUpdateAP(m[bgpHeaderLen:], true, nil)
		if err != nil || u.MPReach == nil || !slices.Equal(u.MPReach.NLRI, ns) || u.MPReach.NextHop != ip("10.0.0.1") {
			t.Fatalf("update: %+v %v", u, err)
		}
		if leaf, label, pe, ok := mvTunnel(u.Attrs.PMSI); !leaf || label != 0 || pe != ip("10.0.0.1") || !ok {
			t.Errorf("tunnel %v %d %s %v", leaf, label, pe, ok)
		}
	}
	// the wire format, written out from RFC 6514 section 4.6
	r := mvTestRoutes(false)[4]
	if got := hex.EncodeToString([]byte(r.nlri(false).EVPN)); got != "0716"+"0000fde800000007"+"0000fde8"+"20c000020a"+"20e8010101" {
		t.Errorf("source tree join %s", got)
	}
	if s := mvTestRoutes(false)[2].String(); s != "[4][3][65000:7][192.0.2.10][232.1.1.1][10.0.0.1][10.0.0.2]" {
		t.Errorf("leaf route shown as %s", s)
	}
}

// A known type whose fields do not fit is left out; one that runs over the end is an error.
func TestMVPNRoutesMalformed(t *testing.T) {
	good := mvTestRoutes(false)[4].nlri(false)
	for name, k := range map[string]string{
		"short": good.EVPN[:1] + "\x05abcde", "source length": strings.Replace(good.EVPN, "\x20\xc0", "\x18\xc0", 1),
		"no group": "\x05\x0e" + good.EVPN[2:10] + good.EVPN[14:19] + "\x00", "an octet more": "\x07\x17" + good.EVPN[2:] + "x",
	} {
		ns, err := decodeMVPNNLRI(famMVPN4, []byte(k+good.EVPN))
		if err != nil || !slices.Equal(ns, []nlri{good}) {
			t.Errorf("%s: %q %v", name, ns, err)
		}
	}
	if _, err := decodeMVPNNLRI(famMVPN4, []byte(good.EVPN[:9])); err == nil {
		t.Error("a route that ends early is accepted")
	}
}

func TestMVPNCommunities(t *testing.T) {
	pe := ip("10.0.0.1")
	cs := []uint64{mvImportEC(pe, 7), mvSourceASEC(65000), mvSourceASEC(4200000001)}
	if s := extCommsText(cs); s != "MVPN VRF:10.0.0.1:7 MVPN AS:65000:0 MVPN AS:4200000001:0" {
		t.Error(s)
	}
	if a, n, ok := mvImportOf(cs); a != pe || n != 7 || !ok {
		t.Error(a, n, ok)
	}
	for _, as := range []uint32{65000, 4200000001} {
		if got, ok := mvSourceASOf([]uint64{mvSourceASEC(as)}); got != as || !ok {
			t.Errorf("source AS %d read as %d", as, got)
		}
	}
	if rt := extCommString(mvRouteTarget(pe, 7)); rt != "RT:10.0.0.1:7" {
		t.Error(rt)
	}
	// a customer cannot say where its sources are
	a := &pathAttrs{ExtCommunities: append(cs, mvRouteTarget(pe, 7))}
	if mvStrip(a); len(a.ExtCommunities) != 1 {
		t.Errorf("left: %s", extCommsText(a.ExtCommunities))
	}
}

func mvFuzz(b []byte) {
	for _, f := range []afiSafi{famMVPN4, famMVPN6} {
		ns, _ := decodeMVPNNLRI(f, b)
		for _, n := range ns {
			_ = n.String()
		}
	}
	mvTunnel(b)
}

func mvSeeds() (out [][]byte) {
	for _, v6 := range []bool{false, true} {
		var b []byte
		for _, r := range mvTestRoutes(v6) {
			b = append(b, r.nlri(v6).EVPN...)
		}
		out = append(out, b)
	}
	return out
}
