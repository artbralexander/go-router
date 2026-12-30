package main

import (
	"bytes"
	"encoding/base64"
	"net/netip"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
)

func discoveryRig(t *testing.T) (*wgMesh, *session, *wgSiteAdvert, *pathAttrs, time.Time) {
	t.Helper()
	e, keys, now := localSiteRig(t)
	c := e.r.config()
	site, err := c.WGMesh.localAdvert(keys, c.BGP.ASN, []wgVRFEntry{{RT: mustRT("65550:100"), Port: 51901}}, nil, now)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := site.attr(c.WGMesh.tunnelType(), c.WGMesh.containerCode())
	if err != nil {
		t.Fatal(err)
	}
	b, s, _ := policyBGP(t, &PolicyConfig{}, NeighborConfig{WGDiscovery: []string{"ipv4", "ipv6"}, RouteServerClient: true})
	s.peer.cfg.RemoteAS = c.BGP.ASN
	b.sessions[s] = struct{}{}
	a := &pathAttrs{NextHop: site.SiteID, TunnelEncap: raw}
	a.prepend(c.BGP.ASN)
	conf := *c.WGMesh
	conf.SiteID = "10.255.0.1"
	conf.Role = wgRoleAnchor
	conf.Anchors = nil
	b.mesh = newWGMesh(&Config{BGP: b.cfg, WGMesh: &conf}, b, nil, keys)
	return b.mesh, s, site, a, now
}

func TestWGDiscoveryIsolation(t *testing.T) {
	m, s, site, a, now := discoveryRig(t)
	n := prefixNLRI(netip.MustParsePrefix(wgHost(site.SiteID)))
	m.b.addPath(s, n, a, nil)
	if s.nrecv != 1 || len(m.b.dests) != 0 || len(m.b.mrib.Selected()) != 0 {
		t.Fatal("discovery route reached ordinary RIB or was lost")
	}
	other := &session{peer: &Peer{addr: ip("192.0.2.55"), cfg: NeighborConfig{WGDiscovery: []string{"ipv4"}, RemoteAS: 4200000003, RouteServerClient: true}}, families: s.families, as4: true}
	m.b.sessions[other] = struct{}{}
	local := *site
	local.SiteID = m.id
	m.exchange(&local, now)
	raw := other.wgOut[site.SiteID]
	if len(raw) == 0 || s.wgOut[site.SiteID] != nil {
		t.Fatal("failed split horizon")
	}
	msg, err := decodeUpdate(raw[bgpHeaderLen:], true)
	if err != nil || !bytes.Equal(msg.Attrs.TunnelEncap, a.TunnelEncap) || msg.Attrs.firstAS() != s.peer.remoteAS() {
		t.Fatalf("server changed site: %v", err)
	}
	count := len(other.queue)
	m.exchange(&local, now)
	if len(other.queue) != count {
		t.Fatal("unchanged site resent")
	}
	m.b.setLocal(prefixNLRI(pfx("203.0.113.0/24")), &pathAttrs{}, nil)
	if len(other.queue) != count {
		t.Fatal("exported ordinary route to discovery")
	}
	m.b.withdrawPath(s, n)
	m.exchange(&local, now)
	if len(other.queue) != count+1 || s.nrecv != 0 {
		t.Fatal("missing withdrawal")
	}
	u, err := decodeUpdate(other.queue[count][bgpHeaderLen:], true)
	if err != nil || len(u.Withdrawn) != 1 || u.Withdrawn[0] != n.Prefix {
		t.Fatal("wrong withdrawal")
	}
}

func TestWGDiscoveryRejections(t *testing.T) {
	m, s, site, a, now := discoveryRig(t)
	n := prefixNLRI(netip.MustParsePrefix(wgHost(site.SiteID)))
	for _, name := range []string{"nonhost", "mismatch", "unsigned", "malformed", "missing", "bad ASN", "loop", "old epoch", "old sequence", "wrong port", "expired", "revoked", "untrusted", "nat", "wrong family", "wrong anchor"} {
		t.Run(name, func(t *testing.T) {
			m.receive(s, n, a, now)
			if s.nrecv != 1 {
				t.Fatal("valid candidate rejected")
			}
			when := now
			before := m.rejected.Load()
			x := a.clone()
			altered := *site
			altered.Endpoints = slices.Clone(site.Endpoints)
			route := n
			switch name {
			case "nonhost":
				route = prefixNLRI(pfx("10.255.0.0/24"))
			case "mismatch":
				route = prefixNLRI(pfx("10.255.0.4/32"))
			case "unsigned":
				altered.Signature = nil
			case "malformed":
				x.TunnelEncap = []byte{0xff}
			case "missing":
				x.TunnelEncap = nil
			case "bad ASN":
				x.ASPath[0].ASNs = append(x.ASPath[0].ASNs, 65008)
			case "loop":
				x.prepend(m.b.cfg.ASN)
			case "old epoch":
				altered.Epoch--
			case "old sequence":
				altered.Endpoints[0].Seq--
			case "wrong port":
				altered.Endpoints[0].LocalPort++
			case "expired":
				when = now.Add(2 * time.Hour)
			case "revoked":
				m.trust.Revoked[42] = true
				defer delete(m.trust.Revoked, 42)
			case "untrusted":
				roots := m.trust.Roots
				m.trust.Roots = nil
				defer func() { m.trust.Roots = roots }()
			case "nat":
				altered.Endpoints[0].Flags = wgEPNAT
			case "wrong family":
				s.peer.cfg.WGDiscovery = []string{"ipv6"}
				defer func() { s.peer.cfg.WGDiscovery = []string{"ipv4", "ipv6"} }()
			case "wrong anchor":
				m.cfg.WGMesh.Anchors = []WGAnchorConf{{Address: s.peer.addr.String(), Key: base64.StdEncoding.EncodeToString(site.PublicKey[:])}}
				defer func() { m.cfg.WGMesh.Anchors = nil }()
			}
			if !reflect.DeepEqual(altered, *site) {
				if name != "unsigned" {
					altered.sign(testKey(12), m.cfg.WGMesh.tunnelType())
				}
				var err error
				x.TunnelEncap, err = altered.attr(m.cfg.WGMesh.tunnelType(), m.cfg.WGMesh.containerCode())
				if err != nil {
					t.Fatal(err)
				}
			}
			m.receive(s, route, x, when)
			if m.rejected.Load() != before+1 || s.wgIn[route.Prefix.Addr()] != nil {
				t.Fatal("bad candidate accepted")
			}
		})
	}
}

func TestWGDiscoveryRedundancy(t *testing.T) {
	m, s, site, a, now := discoveryRig(t)
	n := prefixNLRI(netip.MustParsePrefix(wgHost(site.SiteID)))
	other := &session{peer: &Peer{addr: ip("192.0.2.10"), cfg: s.peer.cfg}, families: s.families}
	m.b.sessions[other] = struct{}{}
	m.receive(s, n, a, now)
	m.receive(other, n, a, now)
	m.b.sessionDown(s)
	if got := m.exchange(nil, now); got[site.SiteID] == nil || got[site.SiteID].from != other.peer.addr {
		t.Fatal("lost surviving anchor")
	}
	if len(m.exchange(nil, now.Add(2*time.Hour))) != 0 {
		t.Fatal("expired site retained")
	}
}

func TestWGSequenceRestart(t *testing.T) {
	m, _, site, _, now := discoveryRig(t)
	path := filepath.Join(t.TempDir(), "epochs.json")
	w := &wgWorker{wgMesh: m}
	if err := w.sequence(path, site, now); err != nil {
		t.Fatal(err)
	}
	raw := slices.Clone(site.Signature)
	if err := w.sequence(path, site, now.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(raw, site.Signature) {
		t.Fatal("unchanged endpoint changed signature")
	}
	seq := site.Endpoints[0].Seq
	site.Endpoints[0].Addr = ip("2001:db8::10")
	if err := w.sequence(path, site, now); err != nil || site.Endpoints[0].Seq <= seq {
		t.Fatal("WAN update not advanced", err)
	}
	seq = site.Endpoints[0].Seq
	restarted := &wgWorker{wgMesh: m}
	if err := restarted.loadState(path); err != nil {
		t.Fatal(err)
	}
	if err := restarted.sequence(path, site, now.Add(-time.Minute)); err != nil || site.Endpoints[0].Seq <= seq {
		t.Fatal("restart regressed", err)
	}
}

func TestWGVPNResolution(t *testing.T) {
	vc := VRFConfig{Name: "red", RD: "65000:1", RouteTargets: []string{"65000:100"}, WG: &VRFWGConf{ListenPort: 51901}}
	r := newVRFRig(t, vc, &PolicyConfig{})
	r.v.idx = 8
	id := r.pe.peer.addr
	r.pe.peer.ibgp = false
	r.pe.peer.cfg = NeighborConfig{RemoteAS: 65002, WGOverlay: true, WGVPN: []string{"ipv4-vpn", "ipv6-vpn"}}
	m := newWGMesh(&Config{WGMesh: &WGMeshConfig{SiteID: "10.255.0.1"}}, r.global, r.m, nil)
	r.global.mesh = m
	remote := &wgSiteAdvert{PublicKey: [32]byte{1}, SiteID: id, Port: 51820, VRFs: []wgVRFEntry{{Port: 51901, RT: mustRT("65000:100")}}}
	v := &wgView{sites: map[netip.Addr]*wgLearned{id: {site: remote, asn: 65002}}, control: map[netip.Addr]uint32{id: 65002}, links: map[string]map[netip.Addr]int{"red": {id: 19}}}
	m.view.Store(v)
	a := peAttrs("65000:100")
	a.NextHop = id
	a.prepend(65002)
	for _, prefix := range []string{"10.44.0.0/24", "2001:db8:44::/48"} {
		p := pfx(prefix)
		n := r.v.vpnNLRI(prefixNLRI(p))
		n.RD = rdIP(id, 9)
		r.global.addPath(r.pe, n, a, mplsLabelField(4000, true))
		r.m.drain()
		selected, ok := r.v.mrib.Lookup(p.Addr())
		if !ok || selected.Encap != "wireguard" || selected.Ifindex != 19 || len(selected.Labels) != 0 || selected.NextHop.IsValid() {
			t.Fatalf("bad WG route %+v", selected)
		}
		plans := m.plans(&wgSiteAdvert{PublicKey: [32]byte{2}, SiteID: m.id, Port: 51820}, v.sites)
		if len(plans) != 2 || !slices.Contains(plans[1].peers[id].AllowedIPs, p) || slices.Contains(plans[0].peers[id].AllowedIPs, p) {
			t.Fatal("wrong allowed IP scope")
		}
	}
	down := *v
	down.links = nil
	m.publish(&down)
	r.m.drain()
	if len(r.v.mrib.Selected()) != 0 {
		t.Fatal("stale overlay in RIB")
	}
	m.publish(v)
	r.m.drain()
	if len(r.v.mrib.Selected()) != 2 {
		t.Fatal("did not recover VPN")
	}
	r.v.cfg.WG = nil
	r.m.releak()
	r.m.drain()
	if len(r.v.mrib.Selected()) != 0 {
		t.Fatal("VPN imported without overlay")
	}
}

func TestWGMeshGrammarErrors(t *testing.T) {
	for _, tc := range []struct{ family, cmd, want string }{
		{"ipv4", "next-hop wireguard-overlay", "requires VPN"},
		{"vpnv4", "tunnel-encapsulation wireguard send receive", "requires unicast"},
	} {
		_, err := parseIOS("router-id 1.1.1.1\nrouter bgp 65001\n neighbor 10.1.1.1 remote-as external\n address-family " + tc.family + "\n  neighbor 10.1.1.1 " + tc.cmd + "\n")
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Fatal(err)
		}
	}
}

// A discovery route never has its own prefix as next hop: FRR rejects such a route
// ("prefix loops through itself") and an FRR neighbor would drop the mesh's site routes.
func TestWGDiscoveryNextHop(t *testing.T) {
	m, s, site, _, now := discoveryRig(t)
	local := *site
	local.SiteID = m.id
	s.peer.cfg.RouteServerClient = false
	s.as4 = true
	m.exchange(&local, now)
	raw := s.wgOut[m.id]
	if len(raw) == 0 {
		t.Fatal("own site not sent")
	}
	if lastAttrType(t, raw[bgpHeaderLen:]) != attrTunnelEncap {
		t.Error("the Tunnel Encapsulation attribute is not last")
	}
	u, err := decodeUpdate(raw[bgpHeaderLen:], true)
	if err != nil || u.MPReach == nil {
		t.Fatalf("not an MP update: %v", err)
	}
	if u.Attrs.NextHop != s.local4 || u.MPReach.NextHop != s.local4 || u.Attrs.NextHop == m.id {
		t.Errorf("next hop %v / %v, want the session address %v and not the site ID %v", u.Attrs.NextHop, u.MPReach.NextHop, s.local4, m.id)
	}
	// IPv4 unicast in MP_REACH also carries NEXT_HOP, which FRR demands.
	if !bytes.Contains(raw, []byte{flagTransitive, attrNextHop, 4}) {
		t.Error("no NEXT_HOP attribute next to the IPv4 MP_REACH_NLRI")
	}

	// No usable local address, no route: nothing is sent with an invalid next hop.
	bare := &session{peer: &Peer{addr: ip("192.0.2.9"), cfg: NeighborConfig{WGDiscovery: []string{"ipv4"}, RemoteAS: 65010}}, families: s.families, as4: true}
	m.b.sessions[bare] = struct{}{}
	m.exchange(&local, now)
	if bare.wgOut[m.id] != nil {
		t.Error("sent a site route without a next hop")
	}
}

func TestWGDiscoveryNextHopFamily(t *testing.T) {
	s := &session{local4: ip("192.0.2.1")}
	if got := discoveryNextHop(s, ip("10.255.9.2")); got != ip("192.0.2.1") {
		t.Errorf("IPv4 site: %v", got)
	}
	if got := discoveryNextHop(s, ip("fd00::2")); !got.Is4In6() || got.Unmap() != ip("192.0.2.1") {
		t.Errorf("IPv6 site over an IPv4 session: %v", got)
	}
	s.local6 = ip("2001:db8::1")
	if got := discoveryNextHop(s, ip("fd00::2")); got != ip("2001:db8::1") {
		t.Errorf("IPv6 site with an IPv6 address: %v", got)
	}
	if got := discoveryNextHop(&session{}, ip("fd00::2")); got.IsValid() {
		t.Errorf("no address: %v", got)
	}
}

// A discovery neighbor may send its sites before the mesh runs: they are asked for again.
func TestWGDiscoveryBeforeTheMeshRuns(t *testing.T) {
	m, s, site, a, _ := discoveryRig(t)
	b := m.b
	b.mesh = nil
	s.refresh = true
	n := prefixNLRI(netip.MustParsePrefix(wgHost(site.SiteID)))
	b.addPath(s, n, a, nil)
	if len(s.wgIn) != 0 || len(s.queue) != 0 {
		t.Fatal("a site was taken without a mesh")
	}
	refreshes := func() (k int) {
		for _, q := range s.queue {
			if q[bgpHeaderLen-1] == 5 { // ROUTE-REFRESH
				k++
			}
		}
		s.queue = nil
		return k
	}
	b.attachMesh(m)
	if k := refreshes(); k != len(s.families) {
		t.Fatalf("%d route refreshes for %d families when the mesh started", k, len(s.families))
	}
	b.addPath(s, n, a, nil)
	if len(s.wgIn) != 1 {
		t.Fatal("the site sent again was not taken")
	}
	// a change that leaves the trust alone asks for nothing; another trust does
	m.vrfs = &VRFs{}
	m.next.Store(&wgNext{m.cfg, m.trust})
	m.takeConfig(nil)
	if k := refreshes(); k != 0 {
		t.Fatalf("%d route refreshes without a change of the trust", k)
	}
	trust := m.trust
	trust.Revoked = map[uint64]bool{4711: true}
	m.next.Store(&wgNext{m.cfg, trust})
	m.takeConfig(nil)
	if refreshes() != len(s.families) {
		t.Fatal("no route refresh after a change of the trust")
	}
	// so does another key of an anchor: its own advertisement was refused and forgotten
	cp, mm := *m.cfg, *m.cfg.WGMesh
	mm.Anchors = append(slices.Clone(mm.Anchors), WGAnchorConf{Address: "192.0.2.77", Port: 51820, Key: testAnchorKey})
	cp.WGMesh = &mm
	m.next.Store(&wgNext{&cp, trust})
	m.takeConfig(nil)
	if refreshes() != len(s.families) {
		t.Fatal("no route refresh after a change of the anchors")
	}
}

// TestWGExportOverIPv6Site: the overlay of an IPv6 site ID has no IPv4 address at all. VPN
// routes of both families leave with the site as next hop.
func TestWGExportOverIPv6Site(t *testing.T) {
	r := newVRFRig(t, VRFConfig{Name: "red", RD: "65000:1", RouteTargets: []string{"65000:100"}, WG: &VRFWGConf{ListenPort: 51901}}, &PolicyConfig{})
	site, peer := ip("fd00:255::1"), ip("fd00:255::2")
	s := r.pe
	s.peer.addr, s.peer.ibgp = peer, false
	s.peer.cfg = NeighborConfig{RemoteAS: 65002, WGOverlay: true, WGVPN: []string{"ipv4-vpn", "ipv6-vpn"}}
	s.local4, s.local6, s.local6LL = netip.Addr{}, site, netip.Addr{}
	m := newWGMesh(&Config{WGMesh: &WGMeshConfig{SiteID: site.String()}}, r.global, r.m, nil)
	m.view.Store(&wgView{control: map[netip.Addr]uint32{peer: 65002}})
	r.global.mesh = m
	for _, prefix := range []string{"10.44.0.0/24", "2001:db8:44::/48"} {
		n := r.v.vpnNLRI(prefixNLRI(pfx(prefix)))
		a := r.global.exportAttrs(s, &bgpPath{NLRI: n, Attrs: peAttrs("65000:100")})
		if a == nil || a.NextHop != site {
			t.Errorf("%s: sent with %+v, want next hop %v", prefix, a, site)
		}
	}
}
