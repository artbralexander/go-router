package main

import (
	"fmt"
	mrand "math/rand"
	"net/netip"
	"strings"
	"testing"
)

// The compiled list must decide as the access lists do, entry by entry: a permit protects
// by its entry, a deny goes on with the next.
func TestCMapCompileAsLists(t *testing.T) {
	rnd := mrand.New(mrand.NewSource(1))
	addr := func() string { return fmt.Sprintf("10.0.%d.%d", rnd.Intn(4), rnd.Intn(4)) }
	side := func() string {
		switch rnd.Intn(4) {
		case 0:
			return "any"
		case 1:
			return "host " + addr()
		case 2:
			return fmt.Sprintf("10.0.%d.0 0.0.0.255", rnd.Intn(4))
		}
		return fmt.Sprintf("10.0.%d.0 0.0.1.255", 2*rnd.Intn(2))
	}
	for round := range 400 {
		var text strings.Builder
		names := []string{"A", "B", "C"}[:1+rnd.Intn(3)]
		for _, l := range names {
			fmt.Fprintf(&text, "ip access-list extended %s\n", l)
			for range 1 + rnd.Intn(4) {
				verb := []string{"permit", "permit", "deny"}[rnd.Intn(3)]
				switch rnd.Intn(3) {
				case 0:
					fmt.Fprintf(&text, " %s ip %s %s\n", verb, side(), side())
				case 1:
					fmt.Fprintf(&text, " %s tcp %s %s eq %d\n", verb, side(), side(), 80+rnd.Intn(2))
				default:
					fmt.Fprintf(&text, " %s udp %s eq %d %s\n", verb, side(), 80+rnd.Intn(2), side())
				}
			}
			fmt.Fprintf(&text, " permit ip host 192.0.2.%d host 192.0.2.9\n", len(l))
		}
		c, err := cmapParse(text.String())
		if err != nil {
			t.Fatal(err, text.String())
		}
		var lists [][]cmapRule
		var progs []*aclProg
		for _, l := range names {
			r, err := cmapRules(c.Firewall, l, false)
			if err != nil {
				t.Fatal(err)
			}
			p, _ := lookupACL(c.Firewall, l, false)
			lists, progs = append(lists, r), append(progs, p)
		}
		flows, items, err := cmapCompile(lists)
		if err != nil {
			t.Fatal(err)
		}
		for range 300 {
			k := cmapPkt{Src: netip.MustParseAddr(addr()), Dst: netip.MustParseAddr(addr()), Proto: []uint8{1, 6, 17}[rnd.Intn(3)]}
			if k.Proto != 1 {
				k.SPort, k.DPort = uint16(80+rnd.Intn(3)), uint16(80+rnd.Intn(3))
			}
			want := -1
			for i, p := range progs {
				for _, r := range p.Rules {
					if b, err := cmapBoxes(&r, false); err == nil && b[0].has(k) {
						if r.Permit {
							want = i
						}
						break
					}
				}
				if want >= 0 {
					break
				}
			}
			got := cmapDecide(items, k)
			if got >= 0 {
				if !flows[got].Box.has(k) {
					t.Fatalf("round %d: %+v is not in its flow %s", round, k, flows[got].Box)
				}
				got = flows[got].Entry
			}
			if got != want {
				t.Fatalf("round %d: %+v: entry %d, want %d\n%s\n%+v", round, k, got, want, text.String(), items)
			}
		}
	}
}

func TestCMapBoxesRefused(t *testing.T) {
	for line, why := range map[string]string{
		"permit tcp any any range 80 90":                 "eq PORT",
		"permit tcp any any established":                 "established",
		"permit icmp any any echo":                       "ICMP type",
		"permit ip any any dscp ef":                      "IPsec cannot select",
		"permit tcp any any gt 1023":                     "eq PORT",
		"permit ip any any fragments":                    "",
		"deny ip 10.0.0.0 0.0.0.255 192.0.2.0 0.0.0.255": "permits nothing",
	} {
		c, err := cmapParse("ip access-list extended L\n " + line + "\n")
		if err != nil {
			t.Logf("%s: not a list line here: %v", line, err)
			continue
		}
		if _, err := cmapRules(c.Firewall, "L", false); err == nil || !strings.Contains(err.Error(), why) {
			t.Errorf("%s: %v, want %q", line, err, why)
		}
	}
	c, _ := cmapParse("access-list 10 permit any\n")
	if _, err := cmapRules(c.Firewall, "10", false); err == nil || !strings.Contains(err.Error(), "standard") {
		t.Error(err)
	}
}

func TestCMapNarrow(t *testing.T) {
	pfx := netip.MustParsePrefix
	ts := func(from, to string, proto uint8, a, b uint16) ikeTS {
		return ikeTS{Proto: proto, PortA: a, PortB: b, From: ip(from), To: ip(to)}
	}
	box := cmapBox{Local: pfx("10.1.0.0/16"), Remote: pfx("10.2.0.0/16")}
	all := ts("0.0.0.0", "255.255.255.255", 0, 0, 65535)
	for _, x := range []struct {
		l, r ikeTS
		want string
	}{
		{all, all, "10.1.0.0/16 to 10.2.0.0/16"},
		{ts("10.1.2.0", "10.1.2.255", 0, 0, 65535), all, "10.1.2.0/24 to 10.2.0.0/16"},
		{ts("10.1.2.0", "10.1.3.127", 0, 0, 65535), all, "10.1.2.0/24 to 10.2.0.0/16"},
		{ts("10.1.2.0", "10.1.2.255", 6, 0, 65535), ts("10.2.0.1", "10.2.0.1", 6, 80, 80), "10.1.2.0/24/6 to 10.2.0.1/32/6/80"},
		{ts("10.1.2.0", "10.1.2.255", 6, 1, 65535), all, ""},
		{ts("10.9.0.0", "10.9.0.255", 0, 0, 65535), all, ""},
		{ts("10.1.0.0", "10.1.0.255", 6, 0, 65535), ts("10.2.0.0", "10.2.0.255", 17, 0, 65535), ""},
	} {
		b, ok := box.narrow(x.l, x.r)
		if ok != (x.want != "") || ok && b.String() != x.want {
			t.Errorf("%v %v: %s %v, want %s", x.l, x.r, b, ok, x.want)
		}
	}
	// answers to our own request
	l, r := box.ts()
	host := ts("10.1.0.1", "10.1.0.1", 0, 0, 65535)
	if b, err := cmapAnswer(box, []ikeTS{host, l}, []ikeTS{r}); err != nil || b != box {
		t.Error(b, err)
	}
	for name, ls := range map[string][]ikeTS{"two networks": {ts("10.1.0.0", "10.1.0.255", 0, 0, 65535), ts("10.1.2.0", "10.1.2.255", 0, 0, 65535)},
		"wider": {all}, "a range": {ts("10.1.0.0", "10.1.2.255", 0, 0, 65535)}, "nothing": nil} {
		if b, err := cmapAnswer(box, ls, []ikeTS{r}); err == nil {
			t.Errorf("%s: accepted as %s", name, b)
		}
	}
}

// cmapParse reads a configuration that needs nothing else.
func cmapParse(text string) (*Config, error) {
	return parseIOS("router bgp 65001\n bgp router-id 192.0.2.250\n!\n" + text)
}
