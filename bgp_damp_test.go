package main

import (
	"testing"
	"time"
)

func dampRig(t *testing.T) (*BGP, *session, *time.Time) {
	b, se, _ := policyBGP(t, &PolicyConfig{}, NeighborConfig{})
	b.damp = newDamp(&DampeningConfig{})
	now := time.Now()
	b.damp.now = func() time.Time { return now }
	return b, se, &now
}

func dampAttrs(nh string, as ...uint32) *pathAttrs {
	return &pathAttrs{Origin: originIGP, NextHop: ip(nh), ASPath: []asSegment{{asSequence, as}}}
}

func TestDampeningSuppressAndReuse(t *testing.T) {
	b, se, now := dampRig(t)
	n := prefixNLRI(pfx("10.1.0.0/16"))
	a := dampAttrs("10.0.0.2", 65002)
	b.addPath(se, n, a, nil)
	if d := b.dests[n]; d == nil || d.best == nil {
		t.Fatal("route not installed")
	}
	// two withdraw/announce cycles reach 2000
	for i := 0; i < 2; i++ {
		b.withdrawPath(se, n)
		b.addPath(se, n, a, nil)
	}
	d := b.dests[n]
	if d == nil || len(d.paths) != 1 || !d.paths[0].damped || d.best != nil {
		t.Fatalf("route should be held but suppressed: %+v", d)
	}
	st := b.DampeningStatus()
	if len(st) != 1 || !st[0].Damped || st[0].Penalty < 1900 || st[0].Reuse == "" {
		t.Fatalf("status %+v", st)
	}
	// decays below 750 after ~ 15*log2(2000/750) = 21 min
	*now = now.Add(15 * time.Minute)
	b.dampSweep()
	if b.dests[n].best != nil {
		t.Fatal("reused too early")
	}
	*now = now.Add(10 * time.Minute)
	b.dampSweep()
	if b.dests[n].best == nil || b.dests[n].paths[0].damped {
		t.Fatal("route not released after decay")
	}
}

func TestDampeningAttrChangeAndIBGP(t *testing.T) {
	b, se, _ := dampRig(t)
	n := prefixNLRI(pfx("10.2.0.0/16"))
	for i := 0; i < 6; i++ { // alternate attributes: 500 per change
		b.addPath(se, n, dampAttrs("10.0.0.2", 65002, uint32(65003+i%2*10)), nil)
	}
	if d := b.dests[n]; d.best != nil {
		t.Fatalf("attribute flapping should suppress (penalty %+v)", b.DampeningStatus())
	}
	// identical re-advertisement adds nothing
	b2, se2, _ := dampRig(t)
	for i := 0; i < 10; i++ {
		b2.addPath(se2, n, dampAttrs("10.0.0.2", 65002), nil)
	}
	if b2.dests[n].best == nil {
		t.Error("identical updates must not be penalized")
	}
	// iBGP is never dampened
	b3, _, si := policyBGP(t, &PolicyConfig{}, NeighborConfig{})
	b3.damp = newDamp(&DampeningConfig{})
	for i := 0; i < 5; i++ {
		b3.withdrawPath(si, n)
		b3.addPath(si, n, dampAttrs("10.0.1.2", 65000), nil)
	}
	if b3.dests[n].best == nil {
		t.Error("iBGP route dampened")
	}
}

func TestDampeningValidate(t *testing.T) {
	for _, bad := range []DampeningConfig{{Suppress: 500, Reuse: 750}, {HalfLife: 50}, {HalfLife: 30, MaxSuppress: 10}} {
		if bad.validate() == nil {
			t.Errorf("%+v accepted", bad)
		}
	}
	if (&DampeningConfig{}).validate() != nil {
		t.Error("defaults rejected")
	}
}

func TestDampeningIOSRoundTrip(t *testing.T) {
	for _, line := range []string{"bgp dampening", "bgp dampening 10", "bgp dampening 10 800 3000 40"} {
		c, err := parseIOS("router-id 1.1.1.1\nrouter bgp 65000\n " + line + "\n")
		if err != nil {
			t.Fatalf("%q: %v", line, err)
		}
		if c.BGP.Dampening == nil {
			t.Fatalf("%q: not set", line)
		}
		text := renderIOS(c)
		back, err := parseIOS(text)
		if err != nil || !reflectEqualDamp(back.BGP.Dampening, c.BGP.Dampening) {
			t.Fatalf("%q: round trip %v\n%s", line, err, text)
		}
	}
	c, _ := parseIOS("router-id 1.1.1.1\nrouter bgp 65000\n bgp dampening 10 800 3000 40\n")
	if d := c.BGP.Dampening; d.HalfLife != 10 || d.Reuse != 800 || d.Suppress != 3000 || d.MaxSuppress != 40 {
		t.Errorf("%+v", d)
	}
	if _, err := parseIOS("router-id 1.1.1.1\nrouter bgp 65000\n bgp dampening 10 3000 800 40\n"); err == nil {
		t.Error("suppress below reuse accepted")
	}
}

func reflectEqualDamp(a, b *DampeningConfig) bool {
	if a == nil || b == nil {
		return a == b
	}
	return a.withDefaults() == b.withDefaults()
}
