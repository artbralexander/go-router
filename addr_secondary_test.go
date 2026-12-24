package main

import (
	"slices"
	"strings"
	"testing"
)

// As on IOS, "ip address" replaces the primary address only.
func TestPrimaryAddressKeepsSecondaries(t *testing.T) {
	const start = `router-id 192.0.2.1
interface Loopback0
 ip address 192.0.2.1 255.255.255.255
 ip address 198.51.100.1 255.255.255.255 secondary
 ip address 198.51.100.2 255.255.255.255 secondary
 ipv6 address 2001:db8::1/128
!
`
	for _, tc := range []struct {
		name  string
		lines []string
		want  string
	}{
		{"replace the primary", []string{"ip address 192.0.2.9 255.255.255.255"}, "192.0.2.9/32 198.51.100.1/32 198.51.100.2/32 2001:db8::1/128"},
		{"with a prefix length", []string{"ip address 192.0.2.9/32"}, "192.0.2.9/32 198.51.100.1/32 198.51.100.2/32 2001:db8::1/128"},
		{"another secondary", []string{"ip address 198.51.100.3 255.255.255.255 secondary"}, "192.0.2.1/32 198.51.100.1/32 198.51.100.2/32 198.51.100.3/32 2001:db8::1/128"},
		{"the same primary again", []string{"ip address 192.0.2.1 255.255.255.255"}, "192.0.2.1/32 198.51.100.1/32 198.51.100.2/32 2001:db8::1/128"},
		{"another mask for a secondary", []string{"ip address 198.51.100.1 255.255.255.0 secondary"}, "192.0.2.1/32 198.51.100.2/32 198.51.100.1/24 2001:db8::1/128"},
		{"promote a secondary", []string{"ip address 198.51.100.1 255.255.255.255"}, "198.51.100.1/32 198.51.100.2/32 2001:db8::1/128"},
		{"remove a secondary", []string{"no ip address 198.51.100.1 255.255.255.255 secondary"}, "192.0.2.1/32 198.51.100.2/32 2001:db8::1/128"},
		{"remove all", []string{"no ip address"}, "2001:db8::1/128"},
		{"IPv6 is additive", []string{"ipv6 address 2001:db8::2/128"}, "192.0.2.1/32 198.51.100.1/32 198.51.100.2/32 2001:db8::1/128 2001:db8::2/128"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newE2ERig(t, start)
			e.mustApply(t, append(append([]string{"interface Loopback0"}, tc.lines...), "end")...)
			c := e.r.config()
			i := slices.IndexFunc(c.Interfaces, func(ic InterfaceConf) bool { return strings.EqualFold(ic.Name, "Loopback0") })
			if i < 0 {
				t.Fatal("no Loopback0")
			}
			a := slices.Clone(c.Interfaces[i].Addresses)
			slices.SortStableFunc(a, func(x, y string) int { return btoi(strings.Contains(x, ":")) - btoi(strings.Contains(y, ":")) })
			if got := strings.Join(a, " "); got != tc.want {
				t.Errorf("addresses %s, want %s\n%s", got, tc.want, renderIOS(c))
			}
		})
	}
}

// Several changes in one session: a promoted secondary does not come back later.
func TestPrimaryAddressSession(t *testing.T) {
	e := newE2ERig(t, "router-id 192.0.2.1\ninterface eth0\n ip address 192.0.2.1 255.255.255.0\n ip address 192.0.2.2 255.255.255.0 secondary\n!\n")
	e.mustApply(t, "interface eth0", "ip address 192.0.2.2 255.255.255.0", "ip address 192.0.2.3 255.255.255.0", "end")
	if a := e.r.config().Interfaces[0].Addresses; !slices.Equal(a, []string{"192.0.2.3/24"}) {
		t.Errorf("addresses %v", a)
	}
}

// The order of the lines in a file does not matter, and rendering is stable.
func TestSecondaryBeforePrimary(t *testing.T) {
	c, err := parseIOS("router-id 192.0.2.1\ninterface eth0\n ipv6 address 2001:db8::1/64\n ip address 198.51.100.1/24 secondary\n ip address 192.0.2.1/24\n ip address 192.0.2.9/24\n!\n")
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"192.0.2.9/24", "2001:db8::1/64", "198.51.100.1/24"}
	if a := c.Interfaces[0].Addresses; !slices.Equal(a, want) {
		t.Fatalf("addresses %v, want %v", a, want)
	}
	d, err := parseIOS(renderIOS(c))
	if err != nil || !slices.Equal(d.Interfaces[0].Addresses, want) {
		t.Errorf("round trip %v %v", d.Interfaces[0].Addresses, err)
	}
}

// What is taken off an interface before the wanted addresses are set in order.
func TestStaleAddressesNewPrimary(t *testing.T) {
	had := appliedIface{Addrs: []string{"192.0.2.1/24", "198.51.100.1/24", "2001:db8::1/64"}}
	for _, tc := range []struct{ now, want string }{
		{"192.0.2.1/24 198.51.100.1/24 2001:db8::1/64", ""},
		{"192.0.2.1/24 2001:db8::1/64", "198.51.100.1/24"},
		{"192.0.2.9/24 198.51.100.1/24 2001:db8::1/64", "192.0.2.1/24 198.51.100.1/24"},
		{"198.51.100.1/24 192.0.2.1/24 2001:db8::1/64", "192.0.2.1/24 198.51.100.1/24"},
		{"", "192.0.2.1/24 198.51.100.1/24 2001:db8::1/64"},
	} {
		if got := strings.Join(staleAddresses(had, appliedIface{Addrs: strings.Fields(tc.now)}), " "); got != tc.want {
			t.Errorf("now %q: removed %q, want %q", tc.now, got, tc.want)
		}
	}
}

// Without its primary an interface keeps the secondaries as such, also when the
// configuration is saved and loaded; the primary typed again replaces none of them.
func TestPrimaryAddressRemovedAndTypedAgain(t *testing.T) {
	const start = "router-id 192.0.2.1\ninterface eth0\n ip address 192.0.2.1 255.255.255.0\n ip address 198.51.100.1 255.255.255.0 secondary\n!\n"
	e := newE2ERig(t, start)
	e.mustApply(t, "interface eth0", "no ip address 192.0.2.1 255.255.255.0", "end")
	c := e.r.config()
	if ic := c.Interfaces[0]; !slices.Equal(ic.Addresses, []string{"198.51.100.1/24"}) || !ic.NoPrimary {
		t.Fatalf("%+v", ic)
	}
	text := renderIOS(c)
	if !strings.Contains(text, " ip address 198.51.100.1 255.255.255.0 secondary\n") {
		t.Fatalf("not a secondary any more:\n%s", text)
	}
	if d, err := parseIOS(text); err != nil || renderIOS(d) != text {
		t.Errorf("round trip: %v", err)
	}
	e.mustApply(t, "interface eth0", "ip address 192.0.2.1 255.255.255.0", "end")
	if ic := e.r.config().Interfaces[0]; !slices.Equal(ic.Addresses, []string{"192.0.2.1/24", "198.51.100.1/24"}) || ic.NoPrimary {
		t.Errorf("%+v", ic)
	}
}
