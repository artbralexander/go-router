package main

import (
	"context"
	"log/slog"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"time"
)

// Automatic direct eBGP sessions between sites (docs/wg-mesh-internals.md, "Direct
// peering"). A site that offers them in its signed advertisement, shares a route target with
// us and has a certificate that names its AS gets a neighbor with no configuration:
// the remote AS is the certificate's, the session runs between the two site IDs inside wg-ctl,
// and the one with the lower site ID dials. The neighbor lives exactly as long as the site is
// in the view: expiry, revocation, withdrawal or the end of the cache hold remove it.

// directFamilies are the VPN families both sides agreed to exchange: ours, in our order,
// that the site's offer includes.
func directFamilies(ours []string, offer *wgDirect) []string {
	var out []string
	for _, f := range ours {
		bit := uint8(wgDirectIPv6VPN)
		if f == "ipv4-vpn" {
			bit = wgDirectIPv4VPN
		}
		if offer.Families&bit != 0 {
			out = append(out, f)
		}
	}
	return out
}

// directWanted lists the neighbors we want, at most the configured number, lowest site ID
// first so that the same sites win after a restart. local carries our own VRF entries.
// A site with a session of the other kind (anchorWanted) needs none.
func (m *wgMesh) directWanted(sites map[netip.Addr]*wgLearned, enrolled map[netip.Addr]enrolledPeer, local *wgSiteAdvert) []NeighborConfig {
	d := m.cfg.WGMesh.DirectPeering
	if d == nil || local == nil || !m.id.IsValid() {
		return nil
	}
	ids := make([]netip.Addr, 0, len(sites))
	for id := range sites {
		ids = append(ids, id)
	}
	slices.SortFunc(ids, func(a, b netip.Addr) int { return a.Compare(b) })
	var out []NeighborConfig
	for _, id := range ids {
		r := sites[id]
		if len(out) >= d.maxSessions() {
			break
		}
		if id == m.id || enrolled[id].Key != [32]byte{} || r.site.Direct == nil || r.cert.Role != certRoleSpoke || r.cert.ASN == 0 || r.cert.ASN == m.b.cfg.ASN {
			continue
		}
		fams := directFamilies(d.families(), r.site.Direct)
		if len(fams) == 0 || !sharesRT(local, r.site) {
			continue
		}
		out = append(out, NeighborConfig{
			Address: id.String(), RemoteAS: r.cert.ASN, Families: fams, WGOverlay: true, WGVPN: fams,
			LocalAddress: m.id.String(), EBGPMultihop: 2, WGDirect: true,
			MaxPrefix: m.cfg.WGMesh.maxPrefix(), MaxPrefixRestart: wgPrefixRestart,
			Passive:     !m.id.Less(id), // the lower site ID dials
			Description: "wireguard mesh direct session",
		})
	}
	return out
}

// anchorWanted lists the sessions that follow from enrollments: an anchor's with every
// enrolled site, and ours with every anchor that we enrolled with. One session carries the
// sites (unicast routes to the site IDs, which only the mesh reads) and the VPN routes.
func (m *wgMesh) anchorWanted(enrolled map[netip.Addr]enrolledPeer) []NeighborConfig {
	c := m.cfg.WGMesh
	fam := "ipv4"
	if m.id.Is6() {
		fam = "ipv6"
	}
	var out []NeighborConfig
	for id, p := range enrolled {
		n := NeighborConfig{
			Address: id.String(), RemoteAS: p.ASN, Families: []string{fam}, WGDiscovery: []string{fam}, WGOverlay: true, WGAuto: true,
			LocalAddress: m.id.String(), EBGPMultihop: 2, MaxPrefix: c.maxPrefix(), MaxPrefixRestart: wgPrefixRestart,
			Passive:           !p.Client, // the one that has the "anchor" line dials
			RouteServer:       p.Role == certRoleAnchor,
			RouteServerClient: c.role() == wgRoleAnchor,
			Description:       "wireguard mesh enrolled site",
		}
		if p.Client {
			n.Description = "wireguard mesh anchor"
		}
		if !c.DiscoveryOnly && !p.Only {
			n.WGVPN = []string{"ipv4-vpn", "ipv6-vpn"}
			n.Families = append(n.Families, n.WGVPN...)
		}
		out = append(out, n)
	}
	slices.SortFunc(out, func(a, b NeighborConfig) int { return strings.Compare(a.Address, b.Address) })
	return out
}

func sharesRT(a, b *wgSiteAdvert) bool {
	for _, x := range a.VRFs {
		for _, y := range b.VRFs {
			if x.RT == y.RT && x.Port != 0 && y.Port != 0 {
				return true
			}
		}
	}
	return false
}

// syncDirect makes the automatic neighbors match want: it starts missing ones, replaces
// those whose configuration changed (a new AS in a rotated certificate) and stops the rest.
func (b *BGP) syncDirect(want []NeighborConfig) {
	b.pmu.Lock()
	var stop []*Peer
	have := map[netip.Addr]*Peer{}
	for a, p := range b.peers {
		if p.cfg.meshAuto() {
			have[a] = p
		}
	}
	wanted := map[netip.Addr]bool{}
	for _, cfg := range want {
		a, err := netip.ParseAddr(cfg.Address)
		if err != nil || b.runCtx == nil {
			continue
		}
		if cfg.Port == 0 {
			cfg.Port = 179
		}
		if lr, ok := b.cfg.listenRangeFor(a); ok && cfg.WGAuto && cfg.Passive && b.cfg.effective(NeighborConfig{PeerGroup: lr.PeerGroup}).WGOverlay {
			continue // the operator's peer group for enrolled sites has its say
		}
		wanted[a] = true
		if p := have[a]; p != nil {
			if reflect.DeepEqual(p.cfg, cfg) {
				continue
			}
			stop = append(stop, p)
			delete(b.peers, a)
		} else if b.peers[a] != nil {
			continue // an operator-configured neighbor owns this address
		}
		p := &Peer{bgp: b, cfg: cfg, addr: a, state: "Idle", kick: make(chan struct{}, 1)}
		for _, f := range cfg.Families {
			if fam, err := parseFamily(f); err == nil {
				p.families = append(p.families, fam)
			}
		}
		var ctx context.Context
		ctx, p.cancel = context.WithCancel(b.runCtx)
		b.peers[a] = p
		slog.Info("wireguard mesh: automatic session", "kind", cfg.Description, "peer", a, "remote_as", cfg.RemoteAS, "dials", !cfg.Passive, "families", strings.Join(cfg.Families, ","))
		go p.run(ctx)
	}
	for a, p := range have {
		if !wanted[a] && b.peers[a] == p {
			stop = append(stop, p)
			delete(b.peers, a)
		}
	}
	b.pmu.Unlock()
	for _, p := range stop {
		slog.Info("wireguard mesh: automatic session removed", "peer", p.addr)
		p.cancel()
		p.mu.Lock()
		ss := make([]*session, 0, len(p.sessions))
		for s := range p.sessions {
			ss = append(ss, s)
		}
		p.mu.Unlock()
		for _, s := range ss {
			go s.abort(notif(6, 3)) // Cease: peer de-configured
		}
	}
}

// keepSites removes the stale sites nothing keeps alive: only direct sessions keep a site
// when no anchor vouches for it. A stale site with an established direct session stays; one
// without goes once the grace period has passed: from the last time an anchor vouched, from the
// start of this process (so a restart can dial from the cache) or from the end of its last
// direct session (so a short break costs no site), whichever was last. Nothing is dropped when
// the grace is "keep".
func (m *wgMesh) keepSites(sites map[netip.Addr]*wgLearned, began, now time.Time, up func(netip.Addr) bool) {
	d := m.cfg.WGMesh.DirectPeering
	grace := d.staleGrace()
	if d != nil && d.KeepStale {
		return
	}
	if d == nil {
		grace = defaultStaleGrace * time.Second
	}
	for id := range m.direct {
		if sites[id] == nil {
			delete(m.direct, id)
		}
	}
	for id, r := range sites {
		if up != nil && up(id) {
			m.direct[id] = now
			continue
		}
		if !r.stale {
			continue
		}
		since := r.staleSince
		for _, t := range []time.Time{began, m.direct[id]} {
			if t.After(since) {
				since = t
			}
		}
		if now.Sub(since) >= grace {
			delete(sites, id)
		}
	}
}

// meshUp reports whether a session with a site is established, whoever made it.
func (b *BGP) meshUp(id netip.Addr) bool {
	p := b.peerMap()[id]
	if p == nil || !p.cfg.overlay() {
		return false
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.est != nil
}

// directUp reports whether the automatic session to a site is established.
func (b *BGP) directUp(id netip.Addr) bool {
	p := b.peerMap()[id]
	if p == nil || !p.cfg.WGDirect {
		return false
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.est != nil
}

// directCount is the number of automatic neighbors, for status and metrics.
func (b *BGP) directCount() (configured, established int) {
	for _, p := range b.peerMap() {
		if !p.cfg.WGDirect {
			continue
		}
		configured++
		p.mu.Lock()
		if p.est != nil {
			established++
		}
		p.mu.Unlock()
	}
	return
}
