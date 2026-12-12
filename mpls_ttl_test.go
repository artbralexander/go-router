package main

import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"slices"
	"testing"
	"time"
)

// labelled builds label stack entries with the given TTL on each, bottom marked.
func labelled(ttl byte, labels ...uint32) []byte {
	var b []byte
	for i, l := range labels {
		v := l<<12 | uint32(ttl)
		if i == len(labels)-1 {
			v |= 1 << 8
		}
		b = binary.BigEndian.AppendUint32(b, v)
	}
	return b
}

// probe is a UDP traceroute probe from 192.168.3.10 to 192.168.2.10.
func probe(payload int) []byte {
	p := make([]byte, 28+payload)
	p[0], p[8], p[9] = 0x45, 1, 17
	binary.BigEndian.PutUint16(p[2:], uint16(len(p)))
	copy(p[12:], []byte{192, 168, 3, 10, 192, 168, 2, 10})
	binary.BigEndian.PutUint16(p[20:], 40000)
	binary.BigEndian.PutUint16(p[22:], 33434)
	return p
}

func TestMPLSParseExpired(t *testing.T) {
	ip := probe(10)
	pkt := append(append(labelled(1, 18, 2000), ip...), 0, 0, 0, 0) // Ethernet padding
	stack, got, ok := parseExpired(pkt)
	if !ok || !bytes.Equal(stack, pkt[:8]) || !bytes.Equal(got, ip) {
		t.Fatalf("stack % x ip % x ok %v", stack, got, ok)
	}
	change := func(f func([]byte)) []byte {
		p := probe(10)
		f(p)
		return append(labelled(1, 18), p...)
	}
	for name, p := range map[string][]byte{
		"no bottom of stack": {0, 0x01, 0x20, 1},
		"short":              append(labelled(1, 18), ip[:12]...),
		"IPv6":               change(func(p []byte) { p[0] = 0x60 }),
		"truncated":          change(func(p []byte) { binary.BigEndian.PutUint16(p[2:], 500) }),
		"later fragment":     change(func(p []byte) { p[7] = 1 }),
		"unspecified source": change(func(p []byte) { copy(p[12:16], []byte{0, 0, 0, 0}) }),
		"multicast source":   change(func(p []byte) { p[12] = 224 }),
		"ICMP error":         change(func(p []byte) { p[9], p[20] = 1, 11 }),
	} {
		if _, _, ok := parseExpired(p); ok {
			t.Errorf("%s: answered", name)
		}
	}
	// an echo request is answered
	if _, _, ok := parseExpired(change(func(p []byte) { p[9], p[20] = 1, 8 })); !ok {
		t.Error("echo request not answered")
	}
}

func TestMPLSBuildTimeExceeded(t *testing.T) {
	stack := labelled(1, 18, 2000)
	for _, orig := range [][]byte{probe(10), probe(400)} {
		p := buildTimeExceeded(netip.MustParseAddr("10.1.3.1"), stack, orig, 7)
		if want := 20 + 8 + ttlQuoteLen + 8 + len(stack); len(p) != want || int(binary.BigEndian.Uint16(p[2:])) != want {
			t.Fatalf("length %d, want %d", len(p), want)
		}
		if ipChecksum(p[:20]) != 0 || ipChecksum(p[20:]) != 0 {
			t.Error("bad IP or ICMP checksum")
		}
		if !slices.Equal(p[12:20], []byte{10, 1, 3, 1, 192, 168, 3, 10}) {
			t.Errorf("addresses % d", p[12:20])
		}
		if p[20] != 11 || p[21] != 0 || p[25] != 32 {
			t.Errorf("icmp header % x", p[20:28])
		}
		n := min(len(orig), ttlQuoteLen)
		if !bytes.Equal(p[28:28+n], orig[:n]) {
			t.Error("quoted datagram differs")
		}
		ext := p[28+ttlQuoteLen:]
		if ext[0] != 0x20 || ipChecksum(ext) != 0 || binary.BigEndian.Uint16(ext[4:]) != 12 || ext[6] != 1 || ext[7] != 1 || !bytes.Equal(ext[8:], stack) {
			t.Errorf("extension % x", ext)
		}
	}
}

func TestMPLSRouteTTLReply(t *testing.T) {
	nh := netip.MustParseAddr("10.1.2.2")
	table := map[uint32]lfibEntry{
		18: {Label: 18, Paths: []lfibPath{{NextHop: nh, Ifindex: 3, Out: []uint32{24}}}}, // swap
		19: {Label: 19, Paths: []lfibPath{{NextHop: nh, Ifindex: 3}}},                    // pop
		20: {Label: 20},
	}
	lfib := func(l uint32) (lfibEntry, bool) { e, ok := table[l]; return e, ok }
	vrfs := map[uint32]string{1000: "red"}
	for _, c := range []struct {
		name   string
		stack  []byte
		ok     bool
		path   bool
		vrf    string
		labels []byte
	}{
		{"swap", labelled(1, 18), true, true, "", labelled(64, 24)},
		{"swap under a VPN label", labelled(1, 18, 2000), true, true, "", labelled(64, 24, 2000)},
		{"pop to plain IP", labelled(1, 19), true, true, "", nil},
		{"pop to the VPN label", labelled(1, 19, 2000), true, true, "", labelled(64, 2000)},
		{"our VPN label", labelled(1, 1000), true, false, "red", nil},
		{"explicit null alone", labelled(1, 0), true, false, "", nil},
		{"explicit null over our VPN label", labelled(1, 0, 1000), true, false, "red", nil},
		{"unknown label", labelled(1, 99), false, false, "", nil},
		{"no path", labelled(1, 20), false, false, "", nil},
	} {
		to, ok := routeTTLReply(c.stack, lfib, vrfs)
		if ok != c.ok || (to.path != nil) != c.path || to.vrf != c.vrf || !bytes.Equal(to.labels, c.labels) {
			t.Errorf("%s: ok %v path %v vrf %q labels % x", c.name, ok, to.path, to.vrf, to.labels)
		}
	}
}

func TestMPLSTTLRateLimit(t *testing.T) {
	b := tokenBucket{rate: 5}
	now := time.Unix(100, 0)
	take := func() (n int) {
		for range 20 {
			if b.take(now) {
				n++
			}
		}
		return
	}
	if n := take(); n != 5 {
		t.Errorf("burst %d", n)
	}
	now = now.Add(400 * time.Millisecond)
	if n := take(); n != 2 {
		t.Errorf("after 400 ms %d", n)
	}
	now = now.Add(time.Hour)
	if n := take(); n != 5 {
		t.Errorf("after an hour %d", n)
	}
}
