package main

import (
	"context"
	"net"
	"net/netip"
	"strconv"
	"testing"
	"time"
)

func directSite(id string, asn uint32, role uint8, rt string, offer *wgDirect) *wgLearned {
	s := &wgSiteAdvert{SiteID: ip(id), Port: 51820, Direct: offer}
	if rt != "" {
		s.VRFs = []wgVRFEntry{{RT: mustRT(rt), Port: 51901}}
	}
	return &wgLearned{site: s, cert: &wgCert{SiteID: ip(id), Role: role, ASN: asn}, asn: asn}
}

func directRig(t *testing.T, d *WGDirectConf) (*wgMesh, *wgSiteAdvert) {
	t.Helper()
	b, _, _ := policyBGP(t, &PolicyConfig{}, NeighborConfig{})
	b.cfg.ConnectRetry = 1
	b.peers = map[netip.Addr]*Peer{}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	b.runCtx = ctx
	m := newWGMesh(&Config{BGP: b.cfg, WGMesh: &WGMeshConfig{SiteID: "10.255.0.5", DirectPeering: d}}, b, nil, nil)
	b.mesh = m
	return m, &wgSiteAdvert{SiteID: m.id, VRFs: []wgVRFEntry{{RT: mustRT("65000:100"), Port: 51901}}}
}

var both = &wgDirect{Families: wgDirectIPv4VPN | wgDirectIPv6VPN, MaxSessions: 4}

func TestWGDirectWanted(t *testing.T) {
	m, local := directRig(t, &WGDirectConf{})
	sites := map[netip.Addr]*wgLearned{
		ip("10.255.0.3"): directSite("10.255.0.3", 4200000003, certRoleSpoke, "65000:100", both),
		ip("10.255.0.9"): directSite("10.255.0.9", 4200000009, certRoleSpoke, "65000:100", both),
		// none of these qualify
		ip("10.255.0.1"): directSite("10.255.0.1", 4200000001, certRoleAnchor, "65000:100", both),
		ip("10.255.0.4"): directSite("10.255.0.4", 4200000004, certRoleSpoke, "65000:100", nil),
		ip("10.255.0.6"): directSite("10.255.0.6", 4200000006, certRoleSpoke, "65000:999", both),
		ip("10.255.0.7"): directSite("10.255.0.7", 0, certRoleSpoke, "65000:100", both),
		ip("10.255.0.8"): directSite("10.255.0.8", 65000, certRoleSpoke, "65000:100", both),
		ip("10.255.0.2"): directSite("10.255.0.2", 4200000002, certRoleSpoke, "65000:100", &wgDirect{}),
	}
	got := m.directWanted(sites, nil, local)
	if len(got) != 2 || got[0].Address != "10.255.0.3" || got[1].Address != "10.255.0.9" {
		t.Fatalf("wanted %+v", got)
	}
	// The AS comes from the certificate, never from configuration or the advertisement path.
	if got[0].RemoteAS != 4200000003 || got[1].RemoteAS != 4200000009 || got[0].RemoteASType != "" {
		t.Fatalf("AS not from the certificate: %+v", got)
	}
	// We are 10.255.0.5: the lower site ID dials, the higher waits.
	if got[0].Passive != true || got[1].Passive != false {
		t.Fatalf("dialer rule: %v %v", got[0].Passive, got[1].Passive)
	}
	if !got[0].WGOverlay || !got[0].WGDirect || got[0].LocalAddress != "10.255.0.5" || len(got[0].WGVPN) != 2 {
		t.Fatalf("session shape: %+v", got[0])
	}

	// Our family list narrows the offer, and an offer of only the other family excludes the site.
	m.cfg.WGMesh.DirectPeering.Families = []string{"ipv6-vpn"}
	sites[ip("10.255.0.9")].site.Direct = &wgDirect{Families: wgDirectIPv4VPN}
	got = m.directWanted(sites, nil, local)
	if len(got) != 1 || got[0].Address != "10.255.0.3" || len(got[0].Families) != 1 || got[0].Families[0] != "ipv6-vpn" {
		t.Fatalf("families: %+v", got)
	}
	// max-sessions bounds the count, lowest site ID first.
	m.cfg.WGMesh.DirectPeering = &WGDirectConf{MaxSessions: 1}
	sites[ip("10.255.0.9")].site.Direct = both
	if got = m.directWanted(sites, nil, local); len(got) != 1 || got[0].Address != "10.255.0.3" {
		t.Fatalf("max-sessions: %+v", got)
	}
	// Only direct sessions keep a site no anchor vouches for. A stale site without an
	// established session goes once the grace has passed (measured from the last anchor, or
	// from the start of the process); one with an established session stays; "keep" never
	// drops one.
	t0 := time.Now()
	st := sites[ip("10.255.0.3")]
	st.stale, st.staleSince = true, t0
	count := func(d *WGDirectConf, began, now time.Time, up func(netip.Addr) bool) int {
		m.cfg.WGMesh.DirectPeering = d
		clear(m.direct)
		c := map[netip.Addr]*wgLearned{}
		for k, v := range sites {
			c[k] = v
		}
		m.keepSites(c, began, now, up)
		return len(c)
	}
	n := len(sites)
	none := func(netip.Addr) bool { return false }
	all := func(netip.Addr) bool { return true }
	if got := count(&WGDirectConf{}, t0, t0.Add(30*time.Second), none); got != n {
		t.Fatalf("stale site dropped inside the grace period: %d of %d", got, n)
	}
	if got := count(&WGDirectConf{}, t0, t0.Add(61*time.Second), none); got != n-1 {
		t.Fatalf("stale site without a session kept past the grace: %d of %d", got, n)
	}
	if got := count(&WGDirectConf{}, t0, t0.Add(time.Hour), all); got != n {
		t.Fatalf("established direct session dropped for staleness: %d of %d", got, n)
	}
	if got := count(&WGDirectConf{}, t0, t0.Add(time.Hour).Add(time.Minute), none); got != n-1 {
		t.Fatalf("default grace not applied: %d of %d", got, n)
	}
	// A restart starts the clock again, so the cache can be dialed.
	if got := count(&WGDirectConf{}, t0.Add(time.Hour), t0.Add(time.Hour+10*time.Second), none); got != n {
		t.Fatalf("restart did not get its grace: %d of %d", got, n)
	}
	if got := count(&WGDirectConf{StaleGrace: 5}, t0, t0.Add(6*time.Second), none); got != n-1 {
		t.Fatalf("drop-after 5: %d of %d", got, n)
	}
	// The end of a direct session starts it as well: a short break costs no site.
	m.cfg.WGMesh.DirectPeering = &WGDirectConf{}
	keep := func(at time.Duration, up func(netip.Addr) bool) bool {
		c := map[netip.Addr]*wgLearned{ip("10.255.0.3"): st}
		m.keepSites(c, t0, t0.Add(at), up)
		return len(c) == 1
	}
	if !keep(time.Hour, all) || !keep(time.Hour+59*time.Second, none) || keep(time.Hour+61*time.Second, none) {
		t.Fatal("the grace does not start with the end of the direct session")
	}
	if got := count(&WGDirectConf{KeepStale: true}, t0, t0.Add(48*time.Hour), none); got != n {
		t.Fatalf("stale-sites keep dropped a site: %d of %d", got, n)
	}
	st.stale = false
	m.cfg.WGMesh.DirectPeering = &WGDirectConf{}
	// Off by default.
	m.cfg.WGMesh.DirectPeering = nil
	if got = m.directWanted(sites, nil, local); len(got) != 0 {
		t.Fatal("direct peering wanted while off")
	}
}

func TestWGDirectSyncAndTeardown(t *testing.T) {
	m, local := directRig(t, &WGDirectConf{})
	b := m.b
	op := ip("10.255.0.77")
	b.peers[op] = &Peer{bgp: b, addr: op, cfg: NeighborConfig{Address: op.String(), RemoteAS: 65077}}
	sites := map[netip.Addr]*wgLearned{
		ip("10.255.0.3"): directSite("10.255.0.3", 4200000003, certRoleSpoke, "65000:100", both),
		op:               directSite("10.255.0.77", 4200000077, certRoleSpoke, "65000:100", both),
	}
	b.syncDirect(m.directWanted(sites, nil, local))
	p := b.peerAt(ip("10.255.0.3"))
	if p == nil || !p.cfg.WGDirect || p.cancel == nil {
		t.Fatal("direct peer not created")
	}
	if b.peerAt(op).cfg.WGDirect || b.peerAt(op).cfg.RemoteAS != 65077 {
		t.Fatal("an operator-configured neighbor was replaced")
	}
	if n, _ := b.directCount(); n != 1 {
		t.Fatalf("direct peers %d", n)
	}
	// An established session is aborted when the site goes away.
	c1, c2 := net.Pipe()
	defer c2.Close()
	s := &session{peer: p, conn: c1, done: make(chan struct{}), qsig: make(chan struct{}, 1)}
	p.mu.Lock()
	p.sessions = map[*session]struct{}{s: {}}
	p.mu.Unlock()
	read := make(chan byte, 1)
	go func() {
		buf := make([]byte, 64)
		if n, _ := c2.Read(buf); n > bgpHeaderLen {
			read <- buf[18]
		} else {
			read <- 0
		}
	}()
	// The certificate's AS changed (rotation): the peer is replaced, not kept.
	sites[ip("10.255.0.3")].cert.ASN = 4200000333
	sites[ip("10.255.0.3")].site.Direct = both
	b.syncDirect(m.directWanted(sites, nil, local))
	if q := b.peerAt(ip("10.255.0.3")); q == nil || q == p || q.cfg.RemoteAS != 4200000333 {
		t.Fatal("peer not replaced after the AS changed")
	}
	select {
	case typ := <-read:
		if typ != bgpNotification {
			t.Fatalf("old session got message type %d, want NOTIFICATION", typ)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("old session not told to stop")
	}
	// The site leaves (expired, revoked, withdrawn, cache hold over): the peer goes.
	delete(sites, ip("10.255.0.3"))
	b.syncDirect(m.directWanted(sites, nil, local))
	if b.peerAt(ip("10.255.0.3")) != nil {
		t.Fatal("peer kept after its site left")
	}
	if b.peerAt(op) == nil {
		t.Fatal("operator neighbor removed by the sync")
	}
}

func TestWGDirectPreferredOverAnchorCopy(t *testing.T) {
	for _, directFirst := range []bool{true, false} {
		b, anchor, _ := policyBGP(t, &PolicyConfig{}, NeighborConfig{})
		direct := &session{peer: &Peer{addr: ip("10.0.0.3"), cfg: NeighborConfig{RemoteAS: 65002, WGDirect: true}}, local4: ip("10.0.0.1"), families: anchor.families, adjOut: map[nlri]struct{}{}}
		a := func() *pathAttrs {
			return &pathAttrs{Origin: originIGP, NextHop: ip("10.0.0.2"), ASPath: []asSegment{{asSequence, []uint32{65002}}}}
		}
		n := prefixNLRI(pfx("10.44.0.0/24"))
		if directFirst {
			b.addPath(direct, n, a(), nil)
			b.addPath(anchor, n, a(), nil)
		} else {
			b.addPath(anchor, n, a(), nil)
			time.Sleep(2 * time.Millisecond)
			b.addPath(direct, n, a(), nil)
		}
		if d := b.dests[n]; d == nil || d.best == nil || d.best.src != direct {
			t.Fatalf("direct first=%v: best is not the direct copy", directFirst)
		}
		b.withdrawPath(direct, n)
		if d := b.dests[n]; d == nil || d.best == nil || d.best.src != anchor {
			t.Fatal("anchor copy not used after the direct session's route went")
		}
	}
}

// A direct session must be a mesh session on both ends.
func TestWGDirectSessionNeedsCapability(t *testing.T) {
	for _, tc := range []struct {
		name string
		cap  bool
		want string
	}{{"with capability", true, "keepalive"}, {"without", false, "notification 2/7"}} {
		t.Run(tc.name, func(t *testing.T) {
			m, _ := directRig(t, &WGDirectConf{})
			b := m.b
			b.routerID = ip("10.255.0.5")
			remote := ip("10.255.0.3")
			m.view.Store(&wgView{control: map[netip.Addr]uint32{remote: 4200000003}})
			p := &Peer{bgp: b, addr: remote, cfg: NeighborConfig{Address: remote.String(), RemoteAS: 4200000003, WGOverlay: true, WGDirect: true, WGVPN: []string{"ipv4-vpn"}}, families: []afiSafi{famVPNv4}}
			c1, c2 := net.Pipe()
			defer c2.Close()
			s := &session{peer: p, conn: c1, localAddr: m.id, done: make(chan struct{}), qsig: make(chan struct{}, 1), families: map[afiSafi]bool{}, adjOut: map[nlri]struct{}{}}
			p.sessions = map[*session]struct{}{s: {}}
			errc := make(chan error, 1)
			go func() { errc <- s.run() }()
			c2.SetDeadline(time.Now().Add(5 * time.Second))
			typ, body, err := readBGPMessage(c2)
			if err != nil || typ != bgpOpen {
				t.Fatalf("our OPEN: %v %d", err, typ)
			}
			ours, err := decodeOpen(body)
			if err != nil || len(ours.Caps[249]) == 0 {
				t.Fatalf("we did not send the capability: %v %v", ours, err)
			}
			peerOpen := &bgpOpenMsg{ASN: 4200000003, HoldTime: 90, RouterID: remote, Families: []afiSafi{famVPNv4}}
			if tc.cap {
				peerOpen.MeshCode, peerOpen.MeshFams = 249, []afiSafi{famVPNv4}
			}
			c2.Write(encodeOpen(peerOpen))
			typ, body, err = readBGPMessage(c2)
			if err != nil {
				t.Fatal(err)
			}
			got := "keepalive"
			if typ == bgpNotification {
				n := decodeNotification(body)
				got = "notification " + strconv.Itoa(int(n.Code)) + "/" + strconv.Itoa(int(n.Subcode))
			} else if typ != bgpKeepalive {
				got = "other"
			}
			if got != tc.want {
				t.Fatalf("got %s, want %s", got, tc.want)
			}
			c2.Close()
			<-errc
		})
	}
}

// A spoke exports only what its own VRFs originate. Routes learned from another site, over
// a direct session or through an anchor, are never passed on, and a direct session only
// accepts routes whose next hop is the sender itself.
func TestWGDirectSpokeNeverRelays(t *testing.T) {
	m, _ := directRig(t, &WGDirectConf{})
	m.cfg.WGMesh.Role = wgRoleSpoke
	peer, third := ip("10.255.0.3"), ip("10.255.0.4")
	m.view.Store(&wgView{
		control: map[netip.Addr]uint32{peer: 4200000003},
		sites: map[netip.Addr]*wgLearned{
			peer:  directSite("10.255.0.3", 4200000003, certRoleSpoke, "65000:100", both),
			third: directSite("10.255.0.4", 4200000004, certRoleSpoke, "65000:100", both),
		},
	})
	s := &session{peer: &Peer{addr: peer, cfg: NeighborConfig{RemoteAS: 4200000003, WGOverlay: true, WGDirect: true, WGVPN: []string{"ipv4-vpn"}}}}
	learned := &bgpPath{src: s, Attrs: &pathAttrs{NextHop: peer}}
	if m.allowExport(learned, s) {
		t.Fatal("a spoke re-advertised a route learned from another site")
	}
	mk := func(nh netip.Addr, asn uint32) *pathAttrs {
		a := &pathAttrs{NextHop: nh, ExtCommunities: []uint64{mustRT("65000:100")}}
		a.prepend(asn)
		return a
	}
	if !m.vpnSource(s, mk(peer, 4200000003)) {
		t.Fatal("the sender's own route refused")
	}
	if m.vpnSource(s, mk(third, 4200000004)) {
		t.Fatal("a direct session accepted another site's route")
	}
}
