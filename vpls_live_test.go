package main

import (
	"context"
	"net/netip"
	"strconv"
	"testing"
	"time"
)

// TestVPLSLive: two PEs exchange VPLS label blocks (RFC 4761) and auto-discovery
// routes (RFC 6074) over a real BGP session, and work out matching labels.
func TestVPLSLive(t *testing.T) {
	t.Parallel()
	pa, pb := freePort(t, "127.0.0.1"), freePort(t, "127.0.0.2")
	fam := []string{"vpls"}
	a, _ := newBGP(&BGPConfig{ASN: 65000, Listen: "127.0.0.1:" + strconv.Itoa(pa), HoldTime: 9, ConnectRetry: 1,
		Neighbors: []NeighborConfig{{Address: "127.0.0.2", RemoteAS: 65000, Port: pb, LocalAddress: "127.0.0.1", Families: fam}}},
		ip("1.1.1.1"), newMainRIB(nil))
	b, _ := newBGP(&BGPConfig{ASN: 65000, Listen: "127.0.0.2:" + strconv.Itoa(pb), HoldTime: 9, ConnectRetry: 1,
		Neighbors: []NeighborConfig{{Address: "127.0.0.1", RemoteAS: 65000, Passive: true, Families: fam}}},
		ip("2.2.2.2"), newMainRIB(nil))
	a.log, b.log = discardLogger(), discardLogger()
	conf := func(id string, ve uint16) *Config {
		return &Config{BGP: &BGPConfig{ASN: 65000}, MPLS: &MPLSConfig{Interfaces: []string{"eth0"}}, routerID: ip(id),
			L2VPN: &L2VPNConfig{VFIs: []VFIConfig{
				{Name: "B", VPNID: 10, Autodiscovery: "bgp", VEID: ve},
				{Name: "AD", VPNID: 20, Autodiscovery: "ldp"}},
				BridgeDomains: []BridgeDomainConfig{{ID: 10, VFI: "B"}, {ID: 20, VFI: "AD"}}}}
	}
	mk := func(bg *BGP, id string, ve uint16, base uint32) *L2VPN {
		m := newL2VPN(conf(id, ve), nil, bg, nil, newFakeL2DP(), discardLogger())
		m.alloc = &fakeAlloc{next: base}
		m.transport = func(x netip.Addr) []PathNH { return []PathNH{{Addr: x, Ifindex: 3}} }
		bg.mu.Lock()
		bg.onVPLS = m.onVPLS
		bg.mu.Unlock()
		return m
	}
	ma, mb := mk(a, "1.1.1.1", 1, 1000), mk(b, "2.2.2.2", 2, 2000)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go a.Run(ctx)
	go b.Run(ctx)
	go ma.Run(ctx)
	go mb.Run(ctx)
	pw := func(m *L2VPN, id string) L2VPNPWStatus {
		for _, p := range m.Status(false).Pseudowires {
			if p.ID == id {
				return p
			}
		}
		return L2VPNPWStatus{}
	}
	waitFor(t, 15*time.Second, "VPLS pseudowires up", func() bool {
		return pw(ma, "vfi:B:ve2").Up && pw(mb, "vfi:B:ve1").Up
	})
	x, y := pw(ma, "vfi:B:ve2"), pw(mb, "vfi:B:ve1")
	// a: block 1000-1009 for VE 1-10, so it receives VE 2 on 1001; b sends 1001
	if x.LocalLabel != 1001 || y.RemoteLabel != 1001 || y.LocalLabel != 2000 || x.RemoteLabel != 2000 || x.Peer != "2.2.2.2" {
		t.Errorf("labels a %+v b %+v", x, y)
	}
	// auto-discovery found the other PE for the LDP-signalled instance
	waitFor(t, 10*time.Second, "auto-discovery", func() bool {
		return pw(ma, "vfi:AD:2.2.2.2").Signal == "ldp-129" && pw(mb, "vfi:AD:1.1.1.1").Signal == "ldp-129"
	})
	// idle: an unchanged route is not set again, so BGP and the managers do not
	// wake each other up (each pass used to re-advertise every route)
	time.Sleep(500 * time.Millisecond)
	na, nb := ma.syncs.Load(), mb.syncs.Load()
	time.Sleep(time.Second)
	if da, db := ma.syncs.Load()-na, mb.syncs.Load()-nb; da > 5 || db > 5 {
		t.Errorf("%d and %d syncs in a second while idle", da, db)
	}
	// b leaves the VPLS: a withdraws the pseudowire
	c := conf("2.2.2.2", 2)
	c.L2VPN.VFIs = c.L2VPN.VFIs[1:]
	c.L2VPN.BridgeDomains = c.L2VPN.BridgeDomains[1:]
	mb.configure(c)
	waitFor(t, 10*time.Second, "withdrawal", func() bool { return pw(ma, "vfi:B:ve2").ID == "" })
}
