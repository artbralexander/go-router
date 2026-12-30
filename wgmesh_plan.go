package main

import (
	"fmt"
	"math/rand"
	"net/netip"
	"slices"
	"time"
)

type wgPathStatus struct {
	Site, VRF, Device, Endpoint, Fingerprint, State string
	Epoch                                           uint32
	LastHandshake                                   time.Time
	RxBytes, TxBytes                                uint64
	AllowedIPs                                      []netip.Prefix
	NextProbe                                       time.Time
	Backoff                                         int
	Result                                          string
	Stale                                           bool   // served from the site cache
	NextKey                                         string // fingerprint of the key the site announced to rotate to
	Problem                                         string `json:",omitempty"` // what fails for this peer, or for its device
}

type wgChoice struct {
	first, current netip.AddrPort
	since, next    time.Time
	backoff        int
	probing        bool
	before         time.Time
	beforeRx       uint64
	result         string
}

func (m *WGMeshConfig) choices(local, remote *wgSiteAdvert, port uint16) []netip.AddrPort {
	var out []netip.AddrPort
	for _, pref := range m.pathPreference() {
		v4 := pref == wgPathIPv4Direct
		if !slices.ContainsFunc(local.Endpoints, func(ep wgEndpoint) bool { return ep.Addr.IsValid() && ep.Addr.Is4() == v4 }) && !m.behindNAT(v4) {
			continue
		}
		for _, ep := range remote.Endpoints {
			if ep.Addr.IsValid() && ep.Addr.Is4() == v4 {
				p := port
				if p == remote.Port {
					p = ep.Port
				}
				out = append(out, netip.AddrPortFrom(ep.Addr, p))
				break
			}
		}
	}
	return out
}

func (c *wgChoice) selectPath(m *WGMeshConfig, opts []netip.AddrPort, p wgPeerState, now time.Time) (netip.AddrPort, bool) {
	base, limit, fixed := m.probe()
	if c.first != opts[0] || !slices.Contains(opts, c.current) {
		*c = wgChoice{first: opts[0], current: opts[0], since: now, backoff: base}
	}
	healthy := !p.LastHandshake.IsZero() && now.Sub(p.LastHandshake) < 180*time.Second && p.Endpoint == c.current
	if len(opts) < 2 {
		return c.current, healthy
	}
	schedule := func() {
		c.next = now.Add(time.Duration(float64(c.backoff) * (.8 + .4*rand.Float64()) * float64(time.Second)))
	}
	switch {
	case c.probing:
		if healthy && (p.LastHandshake.After(c.before) || p.RxBytes > c.beforeRx) {
			c.probing = false
			c.backoff = base
			c.result = "success"
			c.next = time.Time{}
			return c.current, true
		}
		if now.Sub(c.since) >= 2*time.Second {
			c.probing = false
			c.result = "timeout"
			c.current = opts[1]
			c.since = now
			if !fixed {
				c.backoff = min(limit, 2*c.backoff)
			}
			schedule()
		}
		// Keep the route during a bounded probe on an established path.
		return c.current, !c.before.IsZero() && now.Sub(c.before) < 180*time.Second
	case c.current == opts[0] && !healthy && now.Sub(c.since) >= 10*time.Second:
		c.current = opts[1]
		c.since = now
		schedule()
	case c.current != opts[0] && (!now.Before(c.next) || (!healthy && now.Sub(c.since) >= 10*time.Second)):
		c.current = opts[0]
		c.since = now
		c.probing = true
		c.before = p.LastHandshake
		c.beforeRx = p.RxBytes
		c.result = "probing"
	}
	return c.current, healthy
}

type wgPlan struct {
	inherited                    map[[32]byte]bool
	name, vrf                    string
	port, master, mtu, keepalive int
	fwmark                       uint32 // the underlay VRF's mark (wg_underlay.go)
	address                      netip.Prefix
	peers                        map[netip.Addr]*wgPeerChange
	// spare holds, per site, a second peer for the key it announced to rotate to. It has
	// no AllowedIPs: it only lets that key's handshake complete.
	spare map[netip.Addr]*wgPeerChange
	// renew has the peers that are removed first, so that they start with a new handshake
	// (enrolledPeer.Renew).
	renew map[[32]byte]bool
}

func wgRemoteVRF(site *wgSiteAdvert, imports map[uint64]bool) (wgVRFEntry, bool) {
	var match wgVRFEntry
	for _, v := range site.VRFs {
		if !imports[v.RT] {
			continue
		}
		if v.Port == 0 || v.Port == site.Port || match.Port != 0 && match.Port != v.Port {
			return wgVRFEntry{}, false
		}
		match = v
	}
	return match, match.Port != 0
}

// Build one peer set per device. Prefix ownership follows the VRF's selected
// path, never the union of every candidate or routes in another VRF.
func (m *wgMesh) plans(local *wgSiteAdvert, sites map[netip.Addr]*wgLearned, enrolled map[netip.Addr]enrolledPeer) []*wgPlan {
	c := m.cfg.WGMesh
	mtu := 1420
	if slices.ContainsFunc(local.Endpoints, func(e wgEndpoint) bool { return e.Addr.Is6() }) || c.behindNAT(false) {
		mtu = 1400
	}
	ctl := &wgPlan{name: "wg-ctl", port: int(local.Port), mtu: mtu, keepalive: c.keepalive(), fwmark: m.underlay.Load(), peers: map[netip.Addr]*wgPeerChange{}, spare: map[netip.Addr]*wgPeerChange{}}
	plans := []*wgPlan{ctl}
	keys := map[[32]byte]int{local.PublicKey: 1}
	for _, r := range sites {
		keys[r.site.PublicKey]++
		if r.site.NextKey != nil {
			keys[*r.site.NextKey]++
		}
	}
	for id, e := range enrolled {
		if r := sites[id]; r == nil || e.Key != r.site.PublicKey && (r.site.NextKey == nil || e.Key != *r.site.NextKey) {
			keys[e.Key]++
		}
	}
	// A site that enrolled has shown that it holds its key, and may have a tunnel before
	// anything is known of it but its certificate.
	for id, e := range enrolled {
		if keys[e.Key] == 1 {
			ctl.peers[id] = &wgPeerChange{PublicKey: e.Key, ReplaceIPs: true, AllowedIPs: []netip.Prefix{netip.PrefixFrom(id, id.BitLen())}}
		}
	}
	for id, r := range sites {
		if keys[r.site.PublicKey] != 1 || id.Is4() != local.SiteID.Is4() {
			continue
		}
		primary := r.site.PublicKey
		if m.cut[id] == r.site.PublicKey {
			delete(m.cut, id) // the advertisement caught up with the switch
		}
		if e, ok := enrolled[id]; ok {
			if ctl.peers[id] == nil {
				continue // its key is somebody else's too
			}
			primary = e.Key
		}
		if nk := r.site.NextKey; nk != nil && keys[*nk] == 1 {
			if m.cut[id] == *nk {
				primary = *nk // its next key has completed a handshake: it is the key now
			} else if primary != *nk {
				ctl.spare[id] = &wgPeerChange{PublicKey: *nk, ReplaceIPs: true}
			}
		}
		ctl.peers[id] = &wgPeerChange{PublicKey: primary, ReplaceIPs: true, AllowedIPs: []netip.Prefix{netip.PrefixFrom(id, id.BitLen())}}
	}
	if m.vrfs == nil {
		return plans
	}
	for _, v := range m.vrfs.list() {
		w := v.cfg.WG
		if w == nil || w.ListenPort == 0 || !v.p.vpn || len(v.p.exportRT) == 0 || v.idx == 0 {
			continue
		}
		p := &wgPlan{name: "wg-" + v.name, vrf: v.name, master: v.idx, port: w.ListenPort, mtu: w.MTU, keepalive: w.Keepalive, fwmark: ctl.fwmark, peers: map[netip.Addr]*wgPeerChange{}, spare: map[netip.Addr]*wgPeerChange{}}
		if p.mtu == 0 {
			p.mtu = mtu
		}
		if p.keepalive == 0 {
			p.keepalive = c.keepalive()
		}
		for _, entry := range local.VRFs {
			if entry.Port == uint16(p.port) {
				p.address = entry.TunnelAddr
				break
			}
		}
		for id, peer := range ctl.peers {
			if sites[id] == nil {
				continue // enrolled, and has not told its VRFs yet
			}
			remote, ok := wgRemoteVRF(sites[id].site, v.p.importRT)
			if !ok {
				continue
			}
			q := &wgPeerChange{PublicKey: peer.PublicKey, ReplaceIPs: true}
			if remote.TunnelAddr.IsValid() {
				a := remote.TunnelAddr.Addr()
				q.AllowedIPs = []netip.Prefix{netip.PrefixFrom(a, a.BitLen())}
			}
			p.peers[id] = q
			if sp := ctl.spare[id]; sp != nil {
				p.spare[id] = &wgPeerChange{PublicKey: sp.PublicKey, ReplaceIPs: true}
			}
		}
		if v.mrib != nil {
			for _, route := range v.mrib.Selected() {
				if route.Encap != "wireguard" {
					continue
				}
				q := p.peers[route.wgPeer]
				if q != nil {
					q.AllowedIPs = append(q.AllowedIPs, route.Prefix)
				}
			}
		}
		plans = append(plans, p)
	}
	return plans
}

func wgPrefixOrder(a, b netip.Prefix) int {
	if c := a.Addr().Compare(b.Addr()); c != 0 {
		return c
	}
	return a.Bits() - b.Bits()
}

// A no-op reconcile does not rewrite peer endpoints or restart handshakes.
func (p *wgPlan) diff(d *wgDeviceState, priv *secretKey, pub [32]byte) (*wgDeviceChange, error) {
	change := &wgDeviceChange{Name: p.name}
	if !d.HasKey || d.PublicKey != pub {
		change.PrivateKey = priv
	}
	if d.ListenPort != p.port {
		change.ListenPort = &p.port
	}
	if d.FwMark != p.fwmark {
		change.FwMark = &p.fwmark
	}
	existing := map[[32]byte]wgPeerState{}
	for _, peer := range d.Peers {
		existing[peer.PublicKey] = peer
	}
	owners := map[netip.Prefix]netip.Addr{}
	for id, q := range p.peers {
		for _, prefix := range q.AllowedIPs {
			if old, ok := owners[prefix]; ok && old != id {
				return nil, fmt.Errorf("%s: conflicting owners for %s", p.name, prefix)
			}
			owners[prefix] = id
		}
		old, found := existing[q.PublicKey]
		delete(existing, q.PublicKey)
		delete(p.inherited, q.PublicKey)
		q.Keepalive = &p.keepalive
		slices.SortFunc(q.AllowedIPs, wgPrefixOrder)
		q.AllowedIPs = slices.Compact(q.AllowedIPs)
		slices.SortFunc(old.AllowedIPs, wgPrefixOrder)
		if found && p.renew[q.PublicKey] {
			change.Peers = append(change.Peers, wgPeerChange{PublicKey: q.PublicKey, Remove: true})
			found = false
		}
		// without an endpoint it calls us, and WireGuard knows from where
		if !found || q.Endpoint.IsValid() && old.Endpoint != q.Endpoint || old.Keepalive != p.keepalive || !slices.Equal(old.AllowedIPs, q.AllowedIPs) {
			change.Peers = append(change.Peers, *q)
		}
	}
	for _, q := range p.spare {
		old, found := existing[q.PublicKey]
		delete(existing, q.PublicKey)
		delete(p.inherited, q.PublicKey)
		q.Keepalive = &p.keepalive
		if !found || q.Endpoint.IsValid() && old.Endpoint != q.Endpoint || old.Keepalive != p.keepalive || len(old.AllowedIPs) != 0 {
			change.Peers = append(change.Peers, *q)
		}
	}
	for key, old := range existing {
		// Keep the existing handshake during restart, but do not authorize traffic
		// until the signed advertisement is seen again.
		if p.inherited[key] {
			if len(old.AllowedIPs) != 0 {
				change.Peers = append(change.Peers, wgPeerChange{PublicKey: key, ReplaceIPs: true, UpdateOnly: true})
			}
			continue
		}
		change.Peers = append(change.Peers, wgPeerChange{PublicKey: key, Remove: true})
	}
	if change.PrivateKey == nil && change.ListenPort == nil && change.FwMark == nil && len(change.Peers) == 0 {
		return nil, nil
	}
	return change, nil
}

// switched lists the sites whose next key has completed a handshake more recently than
// the key the plan uses, which means the site switched. The next key is certified by the
// site's root-signed certificate, so only the site can have completed that handshake.
func (p *wgPlan) switched(state map[[32]byte]wgPeerState) map[netip.Addr][32]byte {
	var out map[netip.Addr][32]byte
	for id, sp := range p.spare {
		q := p.peers[id]
		if q == nil {
			continue
		}
		if hs := state[sp.PublicKey].LastHandshake; !hs.IsZero() && hs.After(state[q.PublicKey].LastHandshake) {
			if out == nil {
				out = map[netip.Addr][32]byte{}
			}
			out[id] = sp.PublicKey
		}
	}
	return out
}
