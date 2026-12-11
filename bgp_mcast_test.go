package main

import (
	"context"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestMulticastFamilyNames(t *testing.T) {
	for s, want := range map[string]afiSafi{"ipv4-multicast": famIPv4M, "ipv6-multicast": famIPv6M} {
		f, err := parseFamily(s)
		if err != nil || f != want || f.String() != s {
			t.Errorf("%s: %v %v %s", s, f, err, f)
		}
		if !f.isMcast() || !f.isPrefix() {
			t.Errorf("%s not a multicast prefix family", s)
		}
	}
	if famIPv4M.afi() != 1 || famIPv4M.safi() != 2 || famIPv6M.afi() != 2 || famIPv6M.safi() != 2 {
		t.Error("AFI/SAFI numbers")
	}
	if famIPv4.isMcast() || !famIPv6M.is6p() || famIPv4M.is6p() {
		t.Error("family predicates")
	}
}

func TestMulticastNLRICodec(t *testing.T) {
	for _, fam := range []afiSafi{famIPv4M, famIPv6M} {
		p := pfx("10.1.0.0/16")
		if fam == famIPv6M {
			p = pfx("2001:db8:1::/48")
		}
		n := nlri{Fam: fam, Prefix: p}
		a := &pathAttrs{Origin: originIGP, NextHop: ip("192.0.2.1")}
		if fam == famIPv6M {
			a.NextHop = ip("2001:db8::1")
		}
		a.prepend(65001)
		msg := encodeMPUpdate(fam, a, []nlri{n}, nil, true, nil)
		u, err := decodeUpdate(msg[19:], true)
		if err != nil {
			t.Fatal(err)
		}
		if u.MPReach == nil || u.MPReach.Fam != fam || len(u.MPReach.NLRI) != 1 || u.MPReach.NLRI[0] != n || u.MPReach.NextHop != a.NextHop {
			t.Errorf("%s reach: %+v", fam, u.MPReach)
		}
		msg = encodeMPUpdate(fam, nil, nil, []nlri{n}, true, nil)
		u, err = decodeUpdate(msg[19:], true)
		if err != nil || u.MPUnreach == nil || u.MPUnreach.Fam != fam || len(u.MPUnreach.NLRI) != 1 {
			t.Errorf("%s unreach: %v %+v", fam, err, u.MPUnreach)
		}
	}
}

func TestMulticastIOSRoundTrip(t *testing.T) {
	text := `hostname r1
router-id 1.1.1.1
ip routing
ipv6 unicast-routing
!
router bgp 65001
 neighbor 10.0.0.2 remote-as 65002
 address-family ipv4 unicast
  neighbor 10.0.0.2 activate
 exit-address-family
 address-family ipv4 multicast
  neighbor 10.0.0.2 activate
  network 10.50.0.0 mask 255.255.0.0
 exit-address-family
 address-family ipv6 multicast
  neighbor 10.0.0.2 activate
  network 2001:db8:50::/48
 exit-address-family
!
end
`
	c, err := parseIOS(text)
	if err != nil {
		t.Fatal(err)
	}
	if got := c.BGP.MulticastNetworks; len(got) != 2 || got[0] != "10.50.0.0/16" || got[1] != "2001:db8:50::/48" {
		t.Errorf("multicast networks %v", got)
	}
	n := c.BGP.Neighbors[0]
	if !contains(n.Families, "ipv4-multicast") || !contains(n.Families, "ipv6-multicast") || !contains(n.Families, "ipv4") {
		t.Errorf("families %v", n.Families)
	}
	out := renderIOS(c)
	for _, w := range []string{"address-family ipv4 multicast", "address-family ipv6 multicast", "network 10.50.0.0 mask 255.255.0.0", "network 2001:db8:50::/48"} {
		if !strings.Contains(out, w) {
			t.Errorf("render lacks %q:\n%s", w, out)
		}
	}
	c2, err := parseIOS(out)
	if err != nil {
		t.Fatal(err)
	}
	if renderIOS(c2) != out {
		t.Error("render is not stable across a round trip")
	}
	if _, err := parseIOS(strings.Replace(text, "network 2001:db8:50::/48", "network 10.9.0.0 mask 255.255.0.0", 1)); err == nil {
		t.Error("IPv4 network accepted in the IPv6 multicast family")
	}
}

// Multicast routes cross a real session, stay out of the FIB, and unicast is unaffected.
func TestMulticastLive(t *testing.T) {
	pa, pb := freePort(t, "127.0.0.1"), freePort(t, "127.0.0.2")
	ribA, ribB := newMainRIB(nil), newMainRIB(nil)
	fams := []string{"ipv4", "ipv6", "ipv4-multicast", "ipv6-multicast"}
	a, err := newBGP(&BGPConfig{ASN: 65001, Listen: "127.0.0.1:" + strconv.Itoa(pa), HoldTime: 9, ConnectRetry: 1,
		Networks: []string{"10.10.0.0/16"}, MulticastNetworks: []string{"10.77.0.0/16"},
		Neighbors: []NeighborConfig{{Address: "127.0.0.2", RemoteAS: 65002, Port: pb, LocalAddress: "127.0.0.1", Families: fams}}}, ip("1.1.1.1"), ribA)
	if err != nil {
		t.Fatal(err)
	}
	b, err := newBGP(&BGPConfig{ASN: 65002, Listen: "127.0.0.2:" + strconv.Itoa(pb), HoldTime: 9, ConnectRetry: 1,
		MulticastNetworks: []string{"10.88.0.0/16", "2001:db8:88::/48"},
		Neighbors:         []NeighborConfig{{Address: "127.0.0.1", RemoteAS: 65001, Passive: true, Families: fams, NextHopIPv6: "2001:db8::b"}}}, ip("2.2.2.2"), ribB)
	if err != nil {
		t.Fatal(err)
	}
	a.log, b.log = discardLogger(), discardLogger()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go a.Run(ctx)
	go b.Run(ctx)
	has := func(x *BGP, fam afiSafi, p string) bool {
		x.mu.Lock()
		defer x.mu.Unlock()
		d := x.dests[nlri{Fam: fam, Prefix: pfx(p)}]
		return d != nil && d.best != nil
	}
	waitFor(t, 10*time.Second, "multicast routes", func() bool {
		return has(a, famIPv4M, "10.88.0.0/16") && has(a, famIPv6M, "2001:db8:88::/48") && has(b, famIPv4M, "10.77.0.0/16")
	})
	if selected(ribA, "10.88.0.0/16") != nil || selected(ribB, "10.77.0.0/16") != nil {
		t.Error("a multicast route was installed in the unicast RIB")
	}
	if has(a, famIPv4, "10.88.0.0/16") {
		t.Error("multicast route leaked into the unicast table")
	}
	var seen bool
	for _, r := range a.RIBStatus() {
		if r.Family == "ipv4-multicast" && r.Prefix == "10.88.0.0/16" && r.Best {
			seen = true
			if r.NextHop != "127.0.0.2" {
				t.Errorf("next hop %s", r.NextHop)
			}
		}
	}
	if !seen {
		t.Error("RIBStatus lacks the multicast route")
	}
}

func TestMcastRPF(t *testing.T) {
	b, err := newBGP(&BGPConfig{ASN: 65001}, ip("1.1.1.1"), newMainRIB(nil))
	if err != nil {
		t.Fatal(err)
	}
	put := func(fam afiSafi, p, nh string) {
		n := nlri{Fam: fam, Prefix: pfx(p)}
		b.dests[n] = &bgpDest{best: &bgpPath{NLRI: n, Attrs: &pathAttrs{NextHop: ip(nh)}}}
	}
	put(famIPv4M, "10.0.0.0/8", "192.0.2.1")
	put(famIPv4M, "10.5.0.0/16", "192.0.2.2")
	put(famIPv4, "10.5.5.0/24", "192.0.2.3") // unicast routes never answer an RPF lookup here
	if nh, ok := b.mcastRPF(ip("10.5.5.5")); !ok || nh != ip("192.0.2.2") {
		t.Errorf("longest multicast match: %v %v", nh, ok)
	}
	if nh, ok := b.mcastRPF(ip("10.9.9.9")); !ok || nh != ip("192.0.2.1") {
		t.Errorf("covering route: %v %v", nh, ok)
	}
	if _, ok := b.mcastRPF(ip("172.16.0.1")); ok {
		t.Error("no route expected")
	}
	if _, ok := b.mcastRPF(ip("2001:db8::1")); ok {
		t.Error("IPv6 is not served")
	}
}
