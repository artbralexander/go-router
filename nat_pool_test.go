package main

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

// Pool allocation options reach the snat statement and survive the round trip.
func TestNATPoolFlags(t *testing.T) {
	for _, tc := range []struct{ opts, nft string }{
		{"", "snat to 203.0.113.10-203.0.113.12 comment"},
		{" persistent", "snat to 203.0.113.10-203.0.113.12 persistent comment"},
		{" random", "snat to 203.0.113.10-203.0.113.12 random comment"},
		{" fully-random", "snat to 203.0.113.10-203.0.113.12 fully-random comment"},
		{" persistent fully-random", "snat to 203.0.113.10-203.0.113.12 persistent,fully-random comment"},
	} {
		cfg := natInterfaces + "access-list 2 permit 10.0.0.0 0.0.0.255\nip nat pool PUB 203.0.113.10 203.0.113.12 prefix-length 24" + tc.opts +
			"\nip nat inside source list 2 pool PUB overload\n"
		c, s := natRuleset(t, cfg)
		if !strings.Contains(s, tc.nft) {
			t.Errorf("%q: missing %q\n%s", tc.opts, tc.nft, s)
		}
		text := renderIOS(c)
		wantLines(t, text, "ip nat pool PUB 203.0.113.10 203.0.113.12 prefix-length 24"+tc.opts)
		d, err := parseIOS(text)
		if err != nil || !reflect.DeepEqual(c.Firewall, d.Firewall) {
			t.Fatalf("round trip: %v\n%s", err, text)
		}
	}
	for _, bad := range []string{
		"ip nat pool P 10.0.0.1 10.0.0.2 prefix-length 24 random fully-random",
		"ip nat pool P 10.0.0.1 10.0.0.2 prefix-length 24 random random",
	} {
		if _, err := parseIOS("router-id 192.0.2.1\n" + bad + "\n"); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
	c, err := parseIOS(natInterfaces + "access-list 2 permit any\nip nat pool P 10.0.0.1 10.0.0.2 prefix-length 24\nip nat inside source list 2 pool P overload\n")
	if err != nil {
		t.Fatal(err)
	}
	c.Firewall.NATPools[0].Random = "sticky"
	js, _ := json.Marshal(c)
	if _, err := parseConfig(js); err == nil || !strings.Contains(err.Error(), "sticky") {
		t.Errorf("accepted a bad random option in JSON: %v", err)
	}
}
