package main

import "testing"

func condRig(t *testing.T, typ string) (*BGP, *session, *session) {
	pc := &PolicyConfig{
		PrefixLists: map[string][]PrefixListEntry{
			"ADV":  {{Seq: 5, Action: "permit", Prefix: "10.1.0.0/16"}},
			"COND": {{Seq: 5, Action: "permit", Prefix: "192.0.2.0/24"}},
		},
		RouteMaps: map[string][]RouteMapEntry{
			"ADV":  {{Seq: 10, Action: "permit", Match: RouteMapMatch{PrefixList: "ADV"}}},
			"COND": {{Seq: 10, Action: "permit", Match: RouteMapMatch{PrefixList: "COND"}}},
		},
	}
	b, se, si := policyBGP(t, pc, NeighborConfig{AdvertiseMap: "ADV", ConditionMap: "COND", ConditionType: typ})
	b.sessions[se] = struct{}{}
	b.sessions[si] = struct{}{}
	return b, se, si
}

func condAttrs() *pathAttrs {
	return &pathAttrs{Origin: originIGP, NextHop: ip("10.0.1.2"), HasLocalPref: true, LocalPref: 100}
}

func TestBGPConditionalAdvertisement(t *testing.T) {
	for _, typ := range []string{"exist", "non-exist"} {
		t.Run(typ, func(t *testing.T) {
			b, se, si := condRig(t, typ)
			adv, other, cond := prefixNLRI(pfx("10.1.0.0/16")), prefixNLRI(pfx("10.2.0.0/16")), prefixNLRI(pfx("192.0.2.0/24"))
			b.evalCond(se)
			b.addPath(si, adv, condAttrs(), nil)
			b.addPath(si, other, condAttrs(), nil)
			sent := func(n nlri) bool { _, ok := se.adjOut[n]; return ok }
			// condition route absent
			if typ == "exist" && (sent(adv) || !sent(other)) {
				t.Fatalf("exist-map without match: adv=%v other=%v", sent(adv), sent(other))
			}
			if typ == "non-exist" && (!sent(adv) || !sent(other)) {
				t.Fatalf("non-exist-map without match: adv=%v other=%v", sent(adv), sent(other))
			}
			// condition route appears
			b.addPath(si, cond, condAttrs(), nil)
			b.condRun()
			if typ == "exist" && (!sent(adv) || !sent(other)) {
				t.Fatalf("exist-map with match: adv=%v other=%v", sent(adv), sent(other))
			}
			if typ == "non-exist" && (sent(adv) || !sent(other)) {
				t.Fatalf("non-exist-map with match: adv=%v other=%v", sent(adv), sent(other))
			}
			// and goes away again
			b.withdrawPath(si, cond)
			b.condRun()
			if (typ == "exist") == sent(adv) {
				t.Fatalf("after withdrawal adv=%v", sent(adv))
			}
			// the unconditional peer always gets everything
			if _, ok := si.adjOut[adv]; ok {
				t.Fatal("iBGP peer learned the route itself; it must not be sent back")
			}
		})
	}
}

func TestConditionalAdvertisementConfig(t *testing.T) {
	c, err := parseIOS("router-id 1.1.1.1\nip prefix-list P seq 5 permit 10.0.0.0/8\nroute-map A permit 10\n match ip address prefix-list P\nroute-map C permit 10\n match ip address prefix-list P\nrouter bgp 65000\n neighbor 10.0.0.2 remote-as 65002\n neighbor 10.0.0.2 advertise-map A non-exist-map C\nend\n")
	if err != nil {
		t.Fatal(err)
	}
	n := c.BGP.Neighbors[0]
	if n.AdvertiseMap != "A" || n.ConditionMap != "C" || n.ConditionType != "non-exist" {
		t.Fatalf("%+v", n)
	}
	c2, err := parseIOS(renderIOS(c))
	if err != nil || c2.BGP.Neighbors[0].ConditionType != "non-exist" {
		t.Fatalf("round trip: %v", err)
	}
	if _, err := parseIOS("router-id 1.1.1.1\nrouter bgp 65000\n neighbor 10.0.0.2 remote-as 65002\n neighbor 10.0.0.2 advertise-map A exist-map C\nend\n"); err == nil {
		t.Fatal("undefined route-maps must be rejected")
	}
}
