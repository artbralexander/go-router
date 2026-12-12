package main

import (
	"context"
	"log/slog"
	"net/netip"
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
func (m *wgMesh) directWanted(sites map[netip.Addr]*wgLearned, local *wgSiteAdvert) []NeighborConfig {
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
		if id == m.id || r.site.Direct == nil || r.cert.Role != certRoleSpoke || r.cert.ASN == 0 || r.cert.ASN == m.b.cfg.ASN {
			continue
		}
		fams := directFamilies(d.families(), r.site.Direct)
		if len(fams) == 0 || !sharesRT(local, r.site) {
			continue
		}
		out = append(out, NeighborConfig{
			Address: id.String(), RemoteAS: r.cert.ASN, Families: fams, WGOverlay: true, WGVPN: fams,
			LocalAddress: m.id.String(), EBGPMultihop: 2, WGDirect: true,
			Passive:     !m.id.Less(id), // the lower site ID dials
			Description: "wireguard mesh direct session",
		})
	}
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
		if p.cfg.WGDirect {
			have[a] = p
		}
	}
	wanted := map[netip.Addr]bool{}
	for _, cfg := range want {
		a, err := netip.ParseAddr(cfg.Address)
		if err != nil || b.runCtx == nil {
			continue
		}
		wanted[a] = true
		if p := have[a]; p != nil {
			if p.cfg.RemoteAS == cfg.RemoteAS && slices.Equal(p.cfg.Families, cfg.Families) && p.cfg.Passive == cfg.Passive {
				continue
			}
			stop = append(stop, p)
			delete(b.peers, a)
		} else if b.peers[a] != nil {
			continue // an operator-configured neighbor owns this address
		}
		if cfg.Port == 0 {
			cfg.Port = 179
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
		slog.Info("wireguard mesh: direct peer", "peer", a, "remote_as", cfg.RemoteAS, "dials", !cfg.Passive, "families", strings.Join(cfg.Families, ","))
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
		slog.Info("wireguard mesh: direct peer removed", "peer", p.addr)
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
// without goes once the grace period (from the last time an anchor vouched, or from the
// start of this process, so a restart can dial from the cache) has passed. Nothing is
// dropped when the grace is "keep".
func (m *wgMesh) keepSites(sites map[netip.Addr]*wgLearned, began, now time.Time, up func(netip.Addr) bool) {
	d := m.cfg.WGMesh.DirectPeering
	grace := d.staleGrace()
	if d != nil && d.KeepStale {
		return
	}
	if d == nil {
		grace = defaultStaleGrace * time.Second
	}
	for id, r := range sites {
		if !r.stale {
			continue
		}
		since := r.staleSince
		if began.After(since) {
			since = began
		}
		if now.Sub(since) >= grace && (up == nil || !up(id)) {
			delete(sites, id)
		}
	}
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
