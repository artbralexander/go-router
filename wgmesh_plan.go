package main

import (
	"fmt"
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
	// NAT is how a peer is reached that is behind NAT as we are (wgmesh_nat_mesh.go)
	NAT *punchStatus `json:",omitempty"`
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

type wgPlan struct {
	inherited                    map[[32]byte]bool
	name, vrf                    string
	port, master, mtu, keepalive int
	fwmark                       uint32 // the underlay VRF's mark (wg_underlay.go)
	address                      netip.Prefix
	peers                        map[netip.Addr]*wgPeerChange
	// spare holds, per site, a second peer for the other key of a rotation: the one it will
	// change to, or, after the change, the one before. It has no AllowedIPs: it only lets that
	// key's handshake complete.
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
	for t := range m.cut {
		if sites[t.site] == nil {
			delete(m.cut, t)
		}
	}
	for id, r := range sites {
		e, ok := enrolled[id]
		if keys[r.site.PublicKey] != 1 || id.Is4() != local.SiteID.Is4() || ok && ctl.peers[id] == nil {
			continue // its key is somebody else's too
		}
		use, spare := m.tunnelKeys(ctl.name, id, r.site, e, keys)
		if spare != nil {
			ctl.spare[id] = &wgPeerChange{PublicKey: *spare, ReplaceIPs: true}
		}
		ctl.peers[id] = &wgPeerChange{PublicKey: use, ReplaceIPs: true, AllowedIPs: []netip.Prefix{netip.PrefixFrom(id, id.BitLen())}}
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
		for id := range ctl.peers {
			if sites[id] == nil {
				continue // enrolled, and has not told its VRFs yet
			}
			remote, ok := wgRemoteVRF(sites[id].site, v.p.importRT)
			if !ok {
				continue
			}
			use, spare := m.tunnelKeys(p.name, id, sites[id].site, enrolled[id], keys)
			q := &wgPeerChange{PublicKey: use, ReplaceIPs: true}
			if remote.TunnelAddr.IsValid() {
				a := remote.TunnelAddr.Addr()
				q.AllowedIPs = []netip.Prefix{netip.PrefixFrom(a, a.BitLen())}
			}
			p.peers[id] = q
			if spare != nil {
				p.spare[id] = &wgPeerChange{PublicKey: *spare, ReplaceIPs: true}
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

// wgTunnel is the tunnel to a site in one device.
type wgTunnel struct {
	device string
	site   netip.Addr
}

// wgCut is a site's change of key as one device has seen it: by a handshake.
type wgCut struct {
	key [32]byte
	at  time.Time
}

// tunnelKeys tells which key of a site a device uses, and the other one that the site may have
// now (nil when there is none). While a rotation is announced, each device goes by its own
// handshakes: that one tunnel works with the next key does not say that another does. Nor does
// an enrollment with it. The site changes all its devices in one pass and calls over each
// (callAll), and our spare peers call it, so the handshake is there at once where the
// tunnel works; where it does not, taking the key early would only end the routes.
func (m *wgMesh) tunnelKeys(device string, id netip.Addr, site *wgSiteAdvert, e enrolledPeer, keys map[[32]byte]int) (use [32]byte, spare *[32]byte) {
	cur, next := site.PublicKey, site.NextKey
	if keys[cur] != 1 {
		return e.Key, nil // another site claims it: only the enrollment counts
	}
	if next != nil && keys[*next] != 1 {
		next = nil // another site claims it too
	}
	t := wgTunnel{device, id}
	cut, seen := m.cut[t]
	if seen && (next == nil || cut.key != cur && cut.key != *next) {
		delete(m.cut, t) // the advertisement caught up with the switch
		seen = false
	}
	use = cur
	if e.Key != [32]byte{} && (device == "wg-ctl" || e.Key != cur && (next == nil || e.Key != *next)) {
		use = e.Key
		seen = seen && cut.at.After(e.Since) // the site has said since which key it has
	}
	if seen {
		use = cut.key
	}
	switch {
	case next == nil:
	case use != *next:
		spare = next
	default:
		spare = &cur // it may come back with it, restored from a backup
	}
	return use, spare
}

// switched lists the sites whose spare key has completed a handshake more recently than
// the key the plan uses, which means that the site has changed to it. Both keys have a
// root-signed certificate of the site, so only the site can have completed that handshake.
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
