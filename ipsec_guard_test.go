package main

import (
	"net/netip"
	"slices"
	"testing"
)

func TestIPsecSpareGuards(t *testing.T) {
	pf, a := netip.MustParsePrefix, netip.MustParseAddr
	const tun, wan, table = 7, 8, 1001
	m := newMainRIB(&fakeFIB{map[netip.Prefix]Route{}})
	m.Set(&Route{Prefix: pf("10.255.0.0/24"), Proto: "connected", Ifindex: tun})
	m.Set(&Route{Prefix: pf("192.0.2.0/24"), Proto: "connected", Ifindex: wan})
	rib := func(x uint32) *MainRIB {
		if x == table {
			return m
		}
		return nil
	}
	guard := func(s string) ipsecGuard { return ipsecGuard{table, pf(s)} }
	old := []ipsecGuard{guard("10.2.0.0/24"), guard("10.255.0.0/24")}
	check := func(when string, spare, instead []ipsecGuard) {
		t.Helper()
		s, i := ipsecSpareGuards(old, rib, func(i int) bool { return i == tun })
		if !slices.Equal(s, spare) || !slices.Equal(i, instead) {
			t.Errorf("%s: spare %v, instead %v; want %v and %v", when, s, i, spare, instead)
		}
	}
	check("no wider route", nil, nil)
	m.Set(&Route{Prefix: pf("0.0.0.0/0"), Proto: "static", NextHop: a("192.0.2.254"), Distance: 1})
	check("the wider route leaves in clear", nil, nil)
	m.Set(&Route{Prefix: pf("10.0.0.0/8"), Proto: "bgp", NextHop: a("10.255.0.1"), Distance: 200})
	check("the hub's summary", []ipsecGuard{guard("10.2.0.0/24"), guard("10.255.0.0/24")}, []ipsecGuard{guard("10.0.0.0/8")})
	m.Set(&Route{Prefix: pf("10.0.0.0/8"), Proto: "bgp", NextHop: a("10.255.0.1"), Distance: 200, Alt: []PathNH{{Addr: a("192.0.2.254")}}})
	check("one of two paths leaves in clear", nil, nil)
	m.Set(&Route{Prefix: pf("10.0.0.0/8"), Proto: "bgp", NextHop: a("10.255.0.1"), Distance: 200})
	m.Set(&Route{Prefix: pf("10.2.0.0/16"), Proto: "static", NextHop: a("192.0.2.9"), Distance: 1})
	check("a closer route leaves in clear", []ipsecGuard{guard("10.255.0.0/24")}, []ipsecGuard{guard("10.0.0.0/8")})
	m.Set(&Route{Prefix: pf("10.2.0.0/16"), Proto: "static", Type: "blackhole", Distance: 1})
	check("a closer route discards", []ipsecGuard{guard("10.255.0.0/24")}, []ipsecGuard{guard("10.0.0.0/8")})
	m.Delete("static", pf("10.2.0.0/16"))
	old = append(old, guard("10.0.0.0/8"))
	check("the summary has a guard", []ipsecGuard{guard("10.2.0.0/24"), guard("10.255.0.0/24")}, nil)
	old = []ipsecGuard{{1002, pf("10.2.0.0/24")}}
	check("a table that is not known", nil, nil)
}
