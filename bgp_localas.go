package main

// "neighbor X local-as N [no-prepend [replace-as]]": the neighbor sees us as AS N. As on
// IOS and FRR, that AS goes in the OPEN, the session is external when the neighbor's AS
// differs from it (even when the neighbor is in our real AS: the usual AS migration), and
// a route whose AS path holds it is a loop.
//
// A local-as that cannot describe an external session is ignored, never refused, so that
// a configuration an older release accepted still boots (docs/routing.md#local-as):
// our own AS, the neighbor's remote-as, a "remote-as internal" or confederation neighbor,
// and a route-reflector client (which needs iBGP).

// effectiveLocalAS is the local-as presented to a neighbor (peer group and templates
// applied), or 0 when there is none or it is ignored.
func (bg *BGPConfig) effectiveLocalAS(n NeighborConfig) uint32 {
	la := n.LocalAS
	switch {
	case la == 0, la == bg.ASN, la == n.RemoteAS, n.RemoteASType == "internal", n.RRClient, n.meshPeer():
		return 0
	case n.RemoteAS != 0 && n.RemoteAS != bg.ASN && isConfedPeer(bg, n.RemoteAS):
		return 0
	}
	return la
}

// neighborKind says whether a neighbor is internal or a confederation peer, taking its
// local-as into account: with one, the session is external.
func (bg *BGPConfig) neighborKind(n NeighborConfig) (ibgp, confed bool) {
	if bg.effectiveLocalAS(n) != 0 {
		return false, false
	}
	return peerKind(bg, bg.resolveAS(n).RemoteAS)
}

// localASIgnored reports a local-as that is configured but has no effect, for a warning.
func (bg *BGPConfig) localASIgnored(n NeighborConfig) bool {
	return n.LocalAS != 0 && bg.effectiveLocalAS(n) == 0
}

// setKind classes a new neighbor from its configuration.
func (p *Peer) setKind() {
	bg := p.bgp.cfg
	p.localAS = bg.effectiveLocalAS(p.cfg)
	p.ibgp, p.confed = bg.neighborKind(p.cfg)
	if bg.localASIgnored(p.cfg) {
		p.bgp.log.Warn("local-as ignored: it cannot make this session external", "peer", p.name(), "local_as", p.cfg.LocalAS, "remote_as", p.cfg.RemoteAS)
	}
}
