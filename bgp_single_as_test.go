package main

import (
	"net/netip"
	"slices"
	"strings"
	"testing"
)

// One BGP instance per router, as on IOS: "router bgp N" with another AS is refused at
// once in configure terminal, and the session stays in global configuration mode.
func TestCLIBGPSecondASRefused(t *testing.T) {
	const running = "router-id 1.1.1.1\nrouter bgp 203873\n neighbor 10.0.0.2 remote-as 65002\n"
	t.Run("another AS", func(t *testing.T) {
		e := newE2ERig(t, running)
		out := e.session(t, "router bgp 6500", "neighbor 10.0.0.9 remote-as 65009", "end")
		if !strings.Contains(out, "% BGP is already running; AS is 203873") {
			t.Fatalf("second AS not refused:\n%s", out)
		}
		// the next line is read in global mode, not in a BGP block of AS 6500
		if !strings.Contains(out, "Invalid input") {
			t.Fatalf("the session entered BGP mode:\n%s", out)
		}
		if strings.Contains(out, "Configuration rejected") {
			t.Fatalf("refused only at the end:\n%s", out)
		}
		bg := e.r.config().BGP
		if bg.ASN != 203873 || len(bg.Neighbors) != 1 {
			t.Fatalf("running BGP changed: %+v", bg)
		}
	})
	t.Run("same AS enters the block", func(t *testing.T) {
		e := newE2ERig(t, running)
		e.mustApply(t, "router bgp 203873", "neighbor 10.0.0.9 remote-as 65009", "end")
		if n := len(e.r.config().BGP.Neighbors); n != 2 {
			t.Fatalf("neighbors: %d", n)
		}
	})
	t.Run("new AS after no router bgp", func(t *testing.T) {
		e := newE2ERig(t, running)
		e.mustApply(t, "no router bgp 203873", "router bgp 6500", "neighbor 10.0.0.9 remote-as 65009", "end")
		if bg := e.r.config().BGP; bg == nil || bg.ASN != 6500 || len(bg.Neighbors) != 1 {
			t.Fatalf("BGP not replaced: %+v", bg)
		}
	})
	t.Run("commit mode", func(t *testing.T) {
		e := newE2ERig(t, running+"service commit-mode\n")
		out := e.session(t, "router bgp 6500", "commit", "end")
		if !strings.Contains(out, "% BGP is already running; AS is 203873") {
			t.Fatalf("second AS not refused:\n%s", out)
		}
		if e.r.config().BGP.ASN != 203873 {
			t.Fatal(e.r.config().BGP.ASN)
		}
	})
	t.Run("configuration file", func(t *testing.T) {
		_, err := parseIOS(running + "router bgp 6500\n")
		if err == nil || !strings.Contains(err.Error(), "BGP is already running; AS is 203873") {
			t.Fatalf("err = %v", err)
		}
	})
}

// A VRF that shows the outside one AS (64999) while the router runs 203873 and the sites
// behind the VRF use private ASNs: local-as no-prepend replace-as and remove-private-as all
// on the VRF's upstream neighbor, configured in IOS text and applied by the VRF instance.
func TestVRFFaceAS(t *testing.T) {
	c := mustParse(t, "router-id 1.1.1.1\nvrf definition cust\n rd 203873:10\n"+
		"router bgp 203873\n address-family ipv4 vrf cust\n"+
		"  neighbor 192.0.2.2 remote-as 174\n"+
		"  neighbor 192.0.2.2 local-as 64999 no-prepend replace-as\n"+
		"  neighbor 192.0.2.2 remove-private-as all\n"+
		"  neighbor 192.0.2.2 activate\n"+
		"  neighbor 10.1.0.2 remote-as 65101\n"+
		"  neighbor 10.1.0.2 activate\n"+
		" exit-address-family\n")
	bc := c.vrfBGPConfig(&c.VRFs[0])
	peer := func(addr string) NeighborConfig {
		for _, n := range bc.Neighbors {
			if n.Address == addr {
				return bc.effective(n)
			}
		}
		t.Fatalf("no VRF neighbor %s", addr)
		return NeighborConfig{}
	}
	up, site := peer("192.0.2.2"), peer("10.1.0.2")
	if up.LocalAS != 64999 || !up.LocalASNoPrepend || !up.LocalASReplace || up.RemovePrivateAS != "all" {
		t.Fatalf("upstream settings lost in the VRF: %+v", up)
	}

	b := &BGP{cfg: bc, vrf: "cust", mrib: newMainRIB(&fakeFIB{routes: map[netip.Prefix]Route{}}),
		dests: map[nlri]*bgpDest{}, sessions: map[*session]struct{}{}, pol: c.policy, log: discardLogger()}
	fams := map[afiSafi]bool{famIPv4: true}
	sUp := &session{peer: &Peer{addr: ip("192.0.2.2"), cfg: up, localAS: bc.effectiveLocalAS(up)}, local4: ip("192.0.2.1"), families: fams, adjOut: map[nlri]struct{}{}}
	sSite := &session{peer: &Peer{addr: ip("10.1.0.2"), cfg: site}, local4: ip("10.1.0.1"), families: fams, adjOut: map[nlri]struct{}{}}

	// a site's route leaves the VRF as AS 64999 alone: no 203873, no 65101
	n := prefixNLRI(pfx("198.51.100.0/24"))
	b.addPath(sSite, n, &pathAttrs{Origin: originIGP, NextHop: ip("10.1.0.2"), ASPath: []asSegment{{asSequence, []uint32{65101}}}}, nil)
	if out := b.exportAttrs(sUp, b.dests[n].best); out == nil || !slices.Equal(asPath(out), []uint32{64999}) {
		t.Fatalf("toward the upstream: %v", out)
	}
	// the upstream's routes are not given the face AS (no-prepend)
	m := prefixNLRI(pfx("203.0.113.0/24"))
	b.addPath(sUp, m, &pathAttrs{Origin: originIGP, NextHop: ip("192.0.2.2"), ASPath: []asSegment{{asSequence, []uint32{174}}}}, nil)
	if d := b.dests[m]; d == nil || !slices.Equal(asPath(d.best.Attrs), []uint32{174}) {
		t.Fatalf("from the upstream: %+v", d)
	}
	// the sites see the real AS, which local-as does not touch
	if out := b.exportAttrs(sSite, b.dests[m].best); out == nil || !slices.Equal(asPath(out), []uint32{203873, 174}) {
		t.Fatalf("toward a site: %v", out)
	}
}
