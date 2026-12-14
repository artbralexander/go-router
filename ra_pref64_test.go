package main

import (
	"encoding/binary"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func TestRAPREF64Option(t *testing.T) {
	for _, c := range []struct {
		prefix string
		plc    uint16
	}{{"64:ff9b::/96", 0}, {"2001:db8:64::/64", 1}, {"2001:db8:6400::/56", 2}, {"2001:db8:64::/48", 3},
		{"2001:db8:6400::/40", 4}, {"2001:db8::/32", 5}} {
		r := testRA()
		r.pref64 = netip.MustParsePrefix(c.prefix)
		var opt []byte
		for _, o := range parseRAOpts(t, r.buildRA()) {
			if o.typ == 38 {
				opt = o.data
			}
		}
		if len(opt) != 14 {
			t.Fatalf("%s: PREF64 option %x", c.prefix, opt)
		}
		v := binary.BigEndian.Uint16(opt)
		if v&7 != c.plc {
			t.Errorf("%s: prefix length code %d, want %d", c.prefix, v&7, c.plc)
		}
		if v>>3 != 75 { // 3 x 200 s, in units of 8 s
			t.Errorf("%s: scaled lifetime %d", c.prefix, v>>3)
		}
		var a [16]byte
		copy(a[:], opt[2:])
		if got := netip.PrefixFrom(netip.AddrFrom16(a), netip.MustParsePrefix(c.prefix).Bits()); got != netip.MustParsePrefix(c.prefix) {
			t.Errorf("prefix %s, want %s", got, c.prefix)
		}
	}
}

func TestRAPREF64Lifetime(t *testing.T) {
	for _, c := range []struct {
		life time.Duration
		want uint16
	}{{0, 0}, {time.Second, 1}, {8 * time.Second, 1}, {9 * time.Second, 2}, {600 * time.Second, 75}, {5400 * time.Second, 675}, {100000 * time.Second, 8191}} {
		b := appendPREF64(nil, nat64WKP, c.life)
		if len(b) != 16 || b[0] != 38 || b[1] != 2 {
			t.Fatalf("%x", b)
		}
		if got := binary.BigEndian.Uint16(b[2:]) >> 3; got != c.want {
			t.Errorf("%s: scaled %d, want %d", c.life, got, c.want)
		}
	}
}

func TestRAWithoutPREF64(t *testing.T) {
	for _, o := range parseRAOpts(t, testRA().buildRA()) {
		if o.typ == 38 {
			t.Fatal("PREF64 sent without being configured")
		}
	}
}

func TestRAPREF64Config(t *testing.T) {
	text := "router-id 192.0.2.1\ninterface lan0\n ipv6 address 2001:db8:1::1/64\n ipv6 nd ra\n ipv6 nd ra nat64-prefix 64:ff9b::/96\n!\n"
	c := nat64Config(t, text)
	if c.RA == nil || c.RA.Interfaces[0].NAT64Prefix != "64:ff9b::/96" {
		t.Fatalf("%+v", c.RA)
	}
	out := renderIOS(c)
	wantLines(t, out, " ipv6 nd ra nat64-prefix 64:ff9b::/96")
	if d, err := parseIOS(out); err != nil || d.RA.Interfaces[0].NAT64Prefix != "64:ff9b::/96" {
		t.Fatalf("round trip: %v", err)
	}
	// host bits are dropped, as for nd prefix
	c = nat64Config(t, strings.Replace(text, "64:ff9b::/96", "64:ff9b::1/96", 1))
	if c.RA.Interfaces[0].NAT64Prefix != "64:ff9b::/96" {
		t.Errorf("%s", c.RA.Interfaces[0].NAT64Prefix)
	}
	for _, bad := range []string{"64:ff9b::/80", "64:ff9b::/128", "2001:db8::/16"} {
		if _, err := parseIOS(strings.Replace(text, "64:ff9b::/96", bad, 1)); err == nil {
			t.Errorf("accepted %s", bad)
		}
	}
}

func TestCLIShowRANAT64(t *testing.T) {
	c, out := newStatusCLI(t, map[string]any{"/api/ra": []RAStatus{{Interface: "lan0", Interval: "3m20s", Lifetime: 600,
		Prefixes: []string{"2001:db8:1::/64"}, NAT64: "64:ff9b::/96"}}})
	if err := c.showRA(); err != nil {
		t.Fatal(err)
	}
	wantLines(t, out.String(), "  prefix 2001:db8:1::/64", "  nat64 prefix 64:ff9b::/96")
}
