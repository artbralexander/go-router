package main

import (
	"slices"
	"testing"
)

// Zone order follows the "zone security" blocks, not the first "zone-member security"
// line that names a zone: renderIOS writes interfaces before the zone blocks, so
// otherwise each round trip would reorder the zones (QA phase 2, defect 2).
func TestZoneOrderSurvivesRoundTrip(t *testing.T) {
	const text = `hostname r1
router-id 10.0.0.1
interface eth1
 zone-member security GUEST
!
interface eth2
 zone-member security LAN
!
zone security WAN
zone security LAN
zone security GUEST
`
	names := func(c *Config) []string {
		var n []string
		for _, z := range c.Firewall.Zones.Zones {
			n = append(n, z.Name)
		}
		return n
	}
	c, err := parseIOS(text)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"WAN", "LAN", "GUEST"}
	if got := names(c); !slices.Equal(got, want) {
		t.Fatalf("zones %v, want %v", got, want)
	}
	for i := 0; i < 3; i++ {
		if c, err = parseIOS(renderIOS(c)); err != nil {
			t.Fatal(err)
		}
		if got := names(c); !slices.Equal(got, want) {
			t.Fatalf("round trip %d: zones %v, want %v", i+1, got, want)
		}
	}
}
