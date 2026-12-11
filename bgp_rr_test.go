package main

import (
	"net/netip"
	"testing"
)

func rrRig(t *testing.T) (b *BGP, c1, c2, nc *session) {
	t.Helper()
	b, _, _ = policyBGP(t, &PolicyConfig{}, NeighborConfig{})
	b.routerID = ip("1.1.1.1")
	mk := func(addr string, client bool) *session {
		return &session{peer: &Peer{addr: ip(addr), ibgp: true, cfg: NeighborConfig{RemoteAS: 65000, RRClient: client}},
			remoteID: ip(addr), local4: ip("10.0.9.1"), families: map[afiSafi]bool{famIPv4: true}, adjOut: map[nlri]struct{}{}}
	}
	return b, mk("10.0.9.2", true), mk("10.0.9.3", true), mk("10.0.9.4", false)
}

func rrAttrs() *pathAttrs {
	return &pathAttrs{Origin: originIGP, NextHop: ip("10.0.9.2"), HasLocalPref: true, LocalPref: 100}
}

func TestBGPRouteReflection(t *testing.T) {
	b, c1, c2, nc := rrRig(t)
	n := prefixNLRI(pfx("192.0.2.0/24"))
	// from a client: reflected to the other client and to non-clients
	b.addPath(c1, n, rrAttrs(), nil)
	best := b.dests[n].best
	for _, to := range []*session{c2, nc} {
		a := b.exportAttrs(to, best)
		if a == nil {
			t.Fatalf("client route not reflected to %s", to.peer.addr)
		}
		if a.OriginatorID != c1.remoteID || len(a.ClusterList) != 1 || a.ClusterList[0] != ip("1.1.1.1") {
			t.Errorf("reflected attrs: originator %v cluster %v", a.OriginatorID, a.ClusterList)
		}
		if a.NextHop != ip("10.0.9.2") {
			t.Errorf("reflection must keep the next hop, got %v", a.NextHop)
		}
	}
	// from a non-client: only to clients
	b.withdrawPath(c1, n)
	b.addPath(nc, n, rrAttrs(), nil)
	best = b.dests[n].best
	if b.exportAttrs(c1, best) == nil {
		t.Error("non-client route must reach clients")
	}
	// a second non-client: not reflected
	nc2 := &session{peer: &Peer{addr: ip("10.0.9.5"), ibgp: true, cfg: NeighborConfig{RemoteAS: 65000}}, local4: ip("10.0.9.1")}
	if b.exportAttrs(nc2, best) != nil {
		t.Error("non-client route must not reach another non-client")
	}
	// explicit cluster id is used and prepended to an existing list
	b.cfg.ClusterID = "9.9.9.9"
	a := rrAttrs()
	a.ClusterList = []netip.Addr{ip("7.7.7.7")}
	a.OriginatorID = ip("5.5.5.5")
	b.addPath(c1, n, a, nil)
	out := b.exportAttrs(c2, b.dests[n].best)
	if out == nil || out.OriginatorID != ip("5.5.5.5") || len(out.ClusterList) != 2 || out.ClusterList[0] != ip("9.9.9.9") {
		t.Errorf("cluster list not prepended: %+v", out)
	}
}

func TestBGPRouteReflectionLoops(t *testing.T) {
	b, c1, _, _ := rrRig(t)
	n := prefixNLRI(pfx("192.0.2.0/24"))
	a := rrAttrs()
	a.OriginatorID = ip("1.1.1.1") // our own route came back
	b.addPath(c1, n, a, nil)
	if _, ok := b.dests[n]; ok && len(b.dests[n].paths) > 0 {
		t.Error("route with our router id as originator must be dropped")
	}
	a = rrAttrs()
	a.ClusterList = []netip.Addr{ip("3.3.3.3"), ip("1.1.1.1")}
	b.addPath(c1, n, a, nil)
	if _, ok := b.dests[n]; ok && len(b.dests[n].paths) > 0 {
		t.Error("route with our cluster id in the cluster list must be dropped")
	}
	// eBGP export strips the reflection attributes
	a = rrAttrs()
	a.OriginatorID = ip("5.5.5.5")
	a.ClusterList = []netip.Addr{ip("3.3.3.3")}
	b.addPath(c1, n, a, nil)
	ebgp := &session{peer: &Peer{addr: ip("10.0.0.2"), cfg: NeighborConfig{RemoteAS: 65002}}, local4: ip("10.0.0.1")}
	out := b.exportAttrs(ebgp, b.dests[n].best)
	if out == nil || out.OriginatorID.IsValid() || len(out.ClusterList) != 0 {
		t.Errorf("eBGP export leaked reflection attributes: %+v", out)
	}
}

func TestBGPRouteReflectionIOS(t *testing.T) {
	txt := "router-id 1.1.1.1\nrouter bgp 65000\n bgp cluster-id 9.9.9.9\n neighbor 10.0.9.2 remote-as 65000\n neighbor 10.0.9.2 route-reflector-client\n address-family ipv4 unicast\n  neighbor 10.0.9.2 activate\n"
	c, err := parseIOS(txt)
	if err != nil {
		t.Fatal(err)
	}
	if c.BGP.ClusterID != "9.9.9.9" || !c.BGP.Neighbors[0].RRClient {
		t.Fatalf("not parsed: %+v", c.BGP)
	}
	c2, err := parseIOS(renderIOS(c))
	if err != nil {
		t.Fatal(err)
	}
	if c2.BGP.ClusterID != "9.9.9.9" || !c2.BGP.Neighbors[0].RRClient {
		t.Error("round trip lost route reflection settings")
	}
}
