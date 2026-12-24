package main

// bgp fast-external-fallover (IOS, on by default): when the interface of a
// directly connected eBGP session goes down (administratively, carrier lost, or
// deleted), the session is reset at once instead of waiting for the hold timer.
// The link monitor (iface_stats.go) reports the interface; "no bgp
// fast-external-fallover" turns it off per instance. An interface neighbor (bgp_unnum.go)
// is on the link whatever its AS, so its iBGP sessions are reset as well.

import (
	"log/slog"
	"net"
)

// linkChanged is called by the link monitor with every report about an interface.
func (r *Router) linkChanged(index int, up bool) {
	if rt := r.vpp.Load(); rt != nil {
		index, up = rt.links.translate(index, up) // vpp_link.go
	}
	r.portLinkChanged(index, up)
}

// portLinkChanged is linkChanged for the interface that counts, and for the subinterfaces on
// it when VPP drives the port: nothing else tells of them.
func (r *Router) portLinkChanged(index int, up bool) {
	r.oneLinkChanged(index, up)
	rt := r.vpp.Load()
	if rt == nil {
		return
	}
	ifs, _ := net.Interfaces()
	all := make([]int, len(ifs))
	for n, i := range ifs {
		all[n] = i.Index
	}
	for _, i := range rt.links.over(index, all) {
		r.oneLinkChanged(i, up && r.linkIsUp(i))
	}
}

func (r *Router) oneLinkChanged(index int, up bool) {
	n := 0
	for _, m := range r.ribs() { // the default table first: the VRFs' tunnels stand on it
		if m != nil {
			n += m.FailLink(index, !up) // rib_pic.go
		}
	}
	if n > 0 {
		slog.Info("backup paths: forwarding changed", "ifindex", index, "up", up, "prefixes", n)
	}
	r.igpLinkChanged(index, up) // igp_linkdown.go, after the repair paths
	if !up {
		r.linkDown(index)
	}
}

// linkDown handles an interface that went down.
func (r *Router) linkDown(index int) {
	r.stateMu.RLock()
	bs := []*BGP{r.bgp}
	for _, v := range r.vrfs.list() {
		bs = append(bs, v.bgp)
	}
	r.stateMu.RUnlock()
	for _, b := range bs {
		if b != nil {
			b.fastFallover(index)
		}
	}
}

// fastFallover resets the directly connected eBGP sessions over interface index.
func (b *BGP) fastFallover(index int) {
	if index <= 0 {
		return
	}
	b.mu.Lock()
	if b.cfg.NoFastExternalFallover {
		b.mu.Unlock()
		return
	}
	var hit []*session
	for s := range b.sessions {
		p := s.peer
		if p == nil || p.ibgp && p.unnum == nil || p.cfg.EBGPMultihop > 1 || p.cfg.TTLSecurity > 1 || s.ifindex != index || s.conn == nil {
			continue
		}
		hit = append(hit, s)
	}
	b.mu.Unlock()
	for _, s := range hit {
		b.log.Info("interface down: resetting the directly connected eBGP session (fast-external-fallover)", "peer", s.peer.name(), "ifindex", index)
		s.conn.Close() // a NOTIFICATION would not get through the dead link
	}
}
