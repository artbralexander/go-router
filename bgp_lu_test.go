package main

import (
	"bytes"
	"testing"
)

func TestBGPLUCodec(t *testing.T) {
	for _, tc := range []struct {
		f     afiSafi
		p, nh string
	}{
		{famLU4, "192.0.2.128/25", "10.0.0.1"},
		{famLU6, "2001:db8:1::/65", "2001:db8::1"},
		{famLU4, "0.0.0.0/0", "10.0.0.1"},
		{famLU6, "2001:db8::1/128", "2001:db8::2"},
	} {
		n := nlri{Fam: tc.f, Prefix: pfx(tc.p)}
		a := &pathAttrs{NextHop: ip(tc.nh)}
		l := mplsLabelField(12345, true)
		raw := encodeMPUpdate(tc.f, a, []nlri{n}, nil, true, func(nlri) []byte { return l })
		u, err := decodeUpdate(raw[bgpHeaderLen:], true)
		if err != nil || u.MPReach == nil || len(u.MPReach.NLRI) != 1 || u.MPReach.NLRI[0] != n || !bytes.Equal(u.MPReach.labels[n], l) || u.MPReach.NextHop != a.NextHop {
			t.Fatalf("%s reach: %v %+v", tc.p, err, u)
		}
		raw = encodeMPUpdate(tc.f, nil, nil, []nlri{n}, true, nil)
		u, err = decodeUpdate(raw[bgpHeaderLen:], true)
		if err != nil || u.MPUnreach == nil || len(u.MPUnreach.NLRI) != 1 || u.MPUnreach.NLRI[0] != n {
			t.Fatalf("%s withdraw: %v %+v", tc.p, err, u)
		}
	}
	for _, bad := range [][]byte{{23, 0, 0, 1}, {24, 0, 0}, {57, 0, 0, 1, 1, 1, 1, 1, 1}, {25, 0, 0, 1}} {
		if _, err := decodeMPNLRI(famLU4, bad, map[nlri][]byte{}); err == nil {
			t.Fatalf("accepted %x", bad)
		}
	}
}
