package main

import (
	"slices"
	"strings"
	"testing"
)

func TestDefaultOriginatePerFamily(t *testing.T) {
	cfg := `router-id 1.1.1.1
router bgp 65000
 neighbor SITES peer-group
 neighbor SITES remote-as 65000
 neighbor 2001:db8::12 peer-group SITES
 neighbor 2001:db8::13 peer-group SITES
 neighbor 2001:db8::14 remote-as 65001
 neighbor 2001:db8::14 default-originate
 address-family ipv4 unicast
  neighbor SITES activate
  neighbor 2001:db8::12 default-originate
 address-family ipv6 unicast
  neighbor SITES activate
  neighbor SITES default-originate
`
	c, err := parseIOS(cfg)
	if err != nil {
		t.Fatal(err)
	}
	fams := map[string][]string{}
	for _, n := range c.BGP.Neighbors {
		e := c.BGP.effective(n)
		if !e.DefaultOriginate {
			t.Errorf("%s does not originate", n.Address)
		}
		got := slices.Clone(e.DefaultOriginateFamilies)
		slices.Sort(got)
		fams[n.Address] = got
	}
	for addr, want := range map[string][]string{
		"2001:db8::12": {"ipv4", "ipv6"}, // its own plus the group's
		"2001:db8::13": {"ipv6"},
		"2001:db8::14": nil, // router level: every family
	} {
		if !slices.Equal(fams[addr], want) {
			t.Errorf("%s: %v, want %v", addr, fams[addr], want)
		}
	}
	text := renderIOS(c)
	c2, err := parseIOS(text)
	if err != nil || renderIOS(c2) != text {
		t.Fatalf("round trip: %v\n%s", err, text)
	}
	for _, l := range []string{"\n neighbor 2001:db8::14 default-originate\n", "\n  neighbor SITES default-originate\n", "\n  neighbor 2001:db8::12 default-originate\n"} {
		if !strings.Contains(text, l) {
			t.Errorf("missing %q in\n%s", l, text)
		}
	}
	if strings.Count(text, "default-originate") != 3 {
		t.Errorf("rendered:\n%s", text)
	}
}

func TestDefaultOriginateSendsOnlyItsFamily(t *testing.T) {
	b, se, _ := policyBGP(t, nil, NeighborConfig{DefaultOriginate: true, DefaultOriginateFamilies: []string{"ipv6"}})
	se.families = map[afiSafi]bool{famIPv4: true, famIPv6: true}
	se.local6 = pfx("2001:db8::1/128").Addr()
	b.defaultOriginate(se)
	if _, sent := se.adjOut[prefixNLRI(pfx("0.0.0.0/0"))]; sent {
		t.Error("sent the IPv4 default")
	}
	if _, sent := se.adjOut[prefixNLRI(pfx("::/0"))]; !sent {
		t.Error("did not send the IPv6 default")
	}
}

func TestDefaultOriginateWithAddPath(t *testing.T) {
	b, se, _ := policyBGP(t, nil, NeighborConfig{DefaultOriginate: true})
	se.families = map[afiSafi]bool{famIPv4: true}
	se.addTX = map[afiSafi]bool{famIPv4: true}
	se.qsig = make(chan struct{}, 1)
	b.defaultOriginate(se)
	if len(se.queue) != 1 {
		t.Fatalf("%d messages", len(se.queue))
	}
	u, err := decodeUpdateAP(se.queue[0][19:], false, func(afiSafi) bool { return true })
	if err != nil || len(u.NLRI) != 1 || u.NLRI[0] != pfx("0.0.0.0/0") {
		t.Fatalf("an ADD-PATH peer cannot read it: %v %+v", err, u)
	}
}
