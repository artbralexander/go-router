package main

import (
	"encoding/binary"
	"net/netip"
	"testing"
)

func TestTCPMD5SigLayout(t *testing.T) {
	b, err := tcpMD5Sig(netip.MustParseAddr("10.1.2.3"), "secret", false)
	if err != nil {
		t.Fatal(err)
	}
	if len(b) != tcpMD5Len {
		t.Fatalf("len %d", len(b))
	}
	if binary.LittleEndian.Uint16(b[0:]) != 2 || string(b[4:8]) != "\x0a\x01\x02\x03" {
		t.Errorf("AF_INET address: % x", b[:8])
	}
	if binary.LittleEndian.Uint16(b[130:]) != 6 || string(b[136:142]) != "secret" {
		t.Errorf("key fields: % x", b[128:144])
	}
	// IPv4 peer on an IPv6 (dual-stack) socket is written IPv4-mapped.
	b, err = tcpMD5Sig(netip.MustParseAddr("10.1.2.3"), "k", true)
	if err != nil {
		t.Fatal(err)
	}
	want := netip.MustParseAddr("::ffff:10.1.2.3").As16()
	if binary.LittleEndian.Uint16(b[0:]) != 10 || string(b[8:24]) != string(want[:]) {
		t.Errorf("mapped address: % x", b[:24])
	}
	b, err = tcpMD5Sig(netip.MustParseAddr("2001:db8::1"), "k", true)
	if err != nil || string(b[8:24]) != string(netip.MustParseAddr("2001:db8::1").AsSlice()) {
		t.Errorf("IPv6 peer: %v % x", err, b[:24])
	}
	if _, err := tcpMD5Sig(netip.MustParseAddr("2001:db8::1"), "k", false); err == nil {
		t.Error("IPv6 peer accepted on an IPv4 socket")
	}
	if _, err := tcpMD5Sig(netip.MustParseAddr("10.1.2.3"), "", false); err == nil {
		t.Error("empty key accepted")
	}
	long := make([]byte, 81)
	for i := range long {
		long[i] = 'a'
	}
	if _, err := tcpMD5Sig(netip.MustParseAddr("10.1.2.3"), string(long), false); err == nil {
		t.Error("81-byte key accepted")
	}
}

func TestBGPTTLs(t *testing.T) {
	cases := []struct {
		n        NeighborConfig
		ttl, min int
	}{
		{NeighborConfig{}, 0, 0},
		{NeighborConfig{EBGPMultihop: 5}, 5, 0},
		{NeighborConfig{TTLSecurity: 1}, 255, 255},
		{NeighborConfig{TTLSecurity: 3}, 255, 253},
	}
	for _, c := range cases {
		if ttl, min := bgpTTLs(&c.n); ttl != c.ttl || min != c.min {
			t.Errorf("%+v: got %d %d want %d %d", c.n, ttl, min, c.ttl, c.min)
		}
	}
}
