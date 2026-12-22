package main

import (
	"fmt"
	"slices"
)

// BGP confederations (RFC 5065). ASN is this router's member AS inside the
// confederation; ConfedID is the AS number the confederation shows to the
// outside world; ConfedPeers lists the other member ASes.

const (
	asConfedSequence = 3
	asConfedSet      = 4
)

func isConfedSeg(t byte) bool { return t == asConfedSequence || t == asConfedSet }

// peerKind classifies a neighbor's AS: iBGP, confederation eBGP, or eBGP.
func peerKind(c *BGPConfig, remote uint32) (ibgp, confed bool) {
	if remote == c.ASN {
		return true, false
	}
	return false, c.ConfedID != 0 && slices.Contains(c.ConfedPeers, remote)
}

func (c *BGPConfig) validateConfed() error {
	if c.ConfedID == 0 {
		if len(c.ConfedPeers) > 0 {
			return fmt.Errorf("confederation peers need a confederation identifier")
		}
		return nil
	}
	if c.ConfedID == c.ASN {
		return fmt.Errorf("confederation identifier must differ from the member AS")
	}
	seen := map[uint32]bool{}
	for _, p := range c.ConfedPeers {
		switch {
		case p == 0:
			return fmt.Errorf("bad confederation peer AS 0")
		case p == c.ASN:
			return fmt.Errorf("confederation peers must not include the local member AS")
		case p == c.ConfedID:
			return fmt.Errorf("confederation peers must not include the confederation identifier")
		case seen[p]:
			return fmt.Errorf("duplicate confederation peer %d", p)
		}
		seen[p] = true
	}
	return nil
}

// openAS is the AS number announced in the OPEN to a peer: its local-as when one is in
// effect, else the confederation identifier outside the confederation, else our AS.
func (b *BGP) openAS(p *Peer) uint32 {
	if p.localAS != 0 {
		return p.localAS
	}
	if b.cfg.ConfedID != 0 && !p.confed && !p.ibgp {
		return b.cfg.ConfedID
	}
	return b.cfg.ASN
}

func (a *pathAttrs) prependConfed(asn uint32) {
	if len(a.ASPath) > 0 && a.ASPath[0].Type == asConfedSequence && len(a.ASPath[0].ASNs) < 255 {
		a.ASPath[0].ASNs = append([]uint32{asn}, a.ASPath[0].ASNs...)
		return
	}
	a.ASPath = append([]asSegment{{Type: asConfedSequence, ASNs: []uint32{asn}}}, a.ASPath...)
}

// stripConfed removes the confederation segments; the receiver must be a private copy.
func (a *pathAttrs) stripConfed() {
	out := a.ASPath[:0]
	for _, s := range a.ASPath {
		if !isConfedSeg(s.Type) {
			out = append(out, s)
		}
	}
	a.ASPath = out
}

// prependOut adds this router's AS for an advertisement to s: the member AS as a
// confederation segment inside the confederation, otherwise the public AS with
// the confederation segments removed.
func (b *BGP) prependOut(a *pathAttrs, s *session) {
	switch {
	case s.peer.confed:
		a.prependConfed(b.cfg.ASN)
	case b.cfg.ConfedID != 0:
		a.stripConfed()
		a.prepend(b.cfg.ConfedID)
	default:
		a.prepend(b.cfg.ASN)
	}
}

// confedLoop reports a path that already contains our member AS, or (from true
// eBGP) our confederation identifier.
func (b *BGP) confedLoop(a *pathAttrs, fromConfed bool) bool {
	if b.cfg.ConfedID == 0 {
		return false
	}
	for _, s := range a.ASPath {
		for _, x := range s.ASNs {
			if isConfedSeg(s.Type) && x == b.cfg.ASN {
				return true
			}
			if !isConfedSeg(s.Type) && x == b.cfg.ConfedID {
				return true
			}
		}
	}
	return false
}

func isConfedPeer(c *BGPConfig, remote uint32) bool {
	_, confed := peerKind(c, remote)
	return confed
}
