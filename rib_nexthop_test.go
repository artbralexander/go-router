package main

import "net/netip"

// testConnected gives a test RIB attached subnets. A route whose next hop is in none
// of them, and that no other route leads to, is not selected.
func testConnected(m *MainRIB, subnets ...string) {
	for i, s := range subnets {
		m.Set(&Route{Prefix: netip.MustParsePrefix(s), Proto: "connected", Ifindex: 900 + i})
	}
}

// loopRIB is a RIB without a FIB for speakers that peer over 127.0.0.0/8.
func loopRIB() *MainRIB {
	m := newMainRIB(nil)
	testConnected(m, "127.0.0.0/8", "2001:db8::/32")
	return m
}

func ribSelected(m *MainRIB, p string) *Route {
	for _, r := range m.Selected() {
		if r.Prefix == netip.MustParsePrefix(p) {
			return &r
		}
	}
	return nil
}
