package main

// Best external: when the best path is internal, this router's own external path is
// normally unknown to the rest of the AS, which then has no way out but the one in use.
// With "bgp additional-paths select best-external" or "neighbor X advertise
// best-external" the best external path is advertised to internal neighbors that would
// get nothing for the prefix otherwise. In a VRF the path of the CE is exported to the
// other PEs although the VRF itself prefers the route of another PE.

import (
	"maps"
	"slices"
)

// wantsExternal reports whether the best external path of n matters to anyone. Caller
// holds mu.
func (b *BGP) wantsExternal(n nlri) bool {
	if n.Fam != famIPv4 && n.Fam != famIPv6 && !isVPN(n.Fam) {
		return false
	}
	if b.cfg.afOptions(n.Fam).SelectBestExternal {
		return true
	}
	for s := range b.sessions {
		if s.peer.ibgp && s.peer.cfg.afOptions(n.Fam).BestExternal {
			return true
		}
	}
	return false
}

func (x *bgpPath) external() bool { return x.src != nil && !x.src.peer.ibgp && !x.src.peer.confed }

// externalPath picks the best external path when best is internal. Caller holds mu.
func (b *BGP) externalPath(n nlri, usable []*bgpPath, best *bgpPath) *bgpPath {
	if best == nil || best.isLocal() || best.external() || !b.wantsExternal(n) {
		return nil
	}
	var ext []*bgpPath
	for _, x := range usable {
		if x.external() {
			ext = append(ext, x)
		}
	}
	return b.selectBest(ext)
}

// exportChoice is the path to advertise to s: best, or the best external path where best
// is an internal route that s does not get from this router. Caller holds mu.
func (b *BGP) exportChoice(s *session, n nlri, best *bgpPath) *bgpPath {
	if best == nil || !s.peer.ibgp {
		return best
	}
	d := b.dests[n]
	if d == nil || d.ext == nil || d.best != best {
		return best
	}
	if !b.cfg.afOptions(n.Fam).SelectBestExternal && !s.peer.cfg.afOptions(n.Fam).BestExternal {
		return best
	}
	silent := best.src == s || best.importKey != "" ||
		best.src != nil && best.src.peer.ibgp && !best.src.peer.cfg.RRClient && !s.peer.cfg.RRClient
	if silent {
		return d.ext
	}
	return best
}

// leakChoice is the path of a VRF's destination to export to the VPN: the best one, or
// the best external one when the best came from another PE. A route from a PE with the
// same route distinguisher is left alone: the export would replace that very route in
// the VPN table. Caller holds mu.
func (b *BGP) leakChoice(n nlri, d *bgpDest) *bgpPath {
	best := d.best
	if best == nil || best.importKey == "" || best.vpn == nil || best.vpn.SrcVRF != "" || d.ext == nil ||
		!b.cfg.afOptions(n.Fam).SelectBestExternal || b.ownRD != nil && b.ownRD(best.vpn.RD) {
		return best
	}
	return d.ext
}

// notifyBest tells the hook what the VRF offers for n now. Caller holds mu.
func (b *BGP) notifyBest(n nlri, d *bgpDest) {
	if b.onBest == nil {
		return
	}
	best := b.leakChoice(n, d)
	if best == d.best { // else the external path does not depend on the one installed
		if hold, drop := b.fibGate(n); hold {
			return
		} else if drop {
			best = nil
		}
	}
	b.onBest(n, best)
}

// offerAll tells the hook about every route again.
func (b *BGP) offerAll() {
	b.mu.Lock()
	defer b.mu.Unlock()
	for n, d := range b.dests {
		if d.best != nil && (n.Fam == famIPv4 || n.Fam == famIPv6) {
			b.notifyBest(n, d)
		}
	}
}

// extStart finds the external paths a new session is the first to want: they are only
// computed while somebody does. Caller holds mu.
func (b *BGP) extStart(s *session) {
	if !s.peer.ibgp {
		return
	}
	for _, f := range []afiSafi{famIPv4, famIPv6, famVPNv4, famVPNv6} {
		if !s.peer.cfg.afOptions(f).BestExternal || b.cfg.afOptions(f).SelectBestExternal {
			continue
		}
		for _, n := range slices.Collect(maps.Keys(b.dests)) {
			if d := b.dests[n]; n.Fam == f && d != nil && d.ext == nil && d.best != nil && !d.best.isLocal() && !d.best.external() {
				b.recompute(n)
			}
		}
	}
}
