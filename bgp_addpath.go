package main

import (
	"fmt"
	"net/netip"
	"sort"
)

// BGP ADD-PATH (RFC 7911) for the IPv4/IPv6 unicast and multicast families.
//
// Receive: a path identifier arrives with every prefix, and paths from one
// peer with different identifiers coexist in the RIB. Send: every usable path
// of a prefix (best first, up to AddPathLimit) goes to the peer under a stable
// identifier, so the peer can pick its own best path.

const (
	addPathRX = 1
	addPathTX = 2
)

func addPathMode(s string) (uint8, error) {
	switch s {
	case "":
		return 0, nil
	case "rx":
		return addPathRX, nil
	case "tx-all", "tx-best-per-as":
		return addPathTX, nil
	case "both":
		return addPathRX | addPathTX, nil
	}
	return 0, fmt.Errorf("bad addpath mode %q", s)
}

// addPathCaps is the capability we advertise to a peer.
func (p *Peer) addPathCaps() map[afiSafi]uint8 {
	m, _ := addPathMode(p.cfg.AddPath)
	if p.cfg.AddPathRX {
		m |= addPathRX
	}
	if m == 0 {
		return nil
	}
	out := map[afiSafi]uint8{}
	for _, f := range p.families {
		if f.takesAddPath() {
			out[f] = m
		}
	}
	return out
}

// negotiateAddPath fixes, per family, whether we receive and/or send path identifiers.
func (s *session) negotiateAddPath(mine, theirs map[afiSafi]uint8) {
	for f := range s.families {
		if !f.takesAddPath() {
			continue
		}
		if mine[f]&addPathRX != 0 && theirs[f]&addPathTX != 0 {
			if s.addRX == nil {
				s.addRX = map[afiSafi]bool{}
			}
			s.addRX[f] = true
		}
		if mine[f]&addPathTX != 0 && theirs[f]&addPathRX != 0 {
			if s.addTX == nil {
				s.addTX = map[afiSafi]bool{}
			}
			s.addTX[f] = true
		}
	}
}

type addPathID struct {
	n  nlri
	id uint32
}

// matches reports whether x is the path s advertised under identifier id.
func (x *bgpPath) matches(s *session, id uint32) bool {
	return x.rid == id && (x.src == s || x.staleOf(s))
}

// pathID returns the identifier under which x is advertised to ADD-PATH peers.
func (b *BGP) pathID(x *bgpPath) uint32 {
	if x.sid == 0 {
		b.pidSeq++
		x.sid = b.pidSeq
	}
	return x.sid
}

// addPathPaths lists the usable paths of a destination, best first.
func (b *BGP) addPathPaths(d *bgpDest) []*bgpPath {
	if d == nil {
		return nil
	}
	ps := make([]*bgpPath, 0, len(d.paths))
	for _, x := range d.paths {
		if !x.damped && !x.unreach {
			ps = append(ps, x)
		}
	}
	sort.SliceStable(ps, func(i, j int) bool { return b.better(ps[i], ps[j]) })
	return ps
}

// exportAdd synchronizes what an ADD-PATH peer holds for n with our paths.
func (b *BGP) exportAdd(s *session, n nlri) {
	if !s.families[n.Fam] || b.handing {
		return
	}
	hold, drop := b.fibGate(n) // bgp_fibpending.go
	if hold {
		return
	}
	limit := s.peer.cfg.AddPathLimit
	type sent struct {
		id uint32
		a  *pathAttrs
		x  *bgpPath
	}
	var send []sent
	perAS := s.peer.cfg.AddPath == "tx-best-per-as"
	seenAS := map[uint32]bool{}
	for _, x := range b.addPathPaths(b.dests[n]) {
		if drop {
			break
		}
		if limit > 0 && len(send) >= limit {
			break
		}
		if perAS {
			as := x.Attrs.neighborAS()
			if seenAS[as] {
				continue
			}
			seenAS[as] = true
		}
		if a := b.exportAttrs(s, x); a != nil {
			send = append(send, sent{b.pathID(x), a, x})
		}
	}
	if s.addOut == nil {
		s.addOut = map[nlri]map[uint32]struct{}{}
	}
	old := s.addOut[n]
	keep := map[uint32]struct{}{}
	for _, p := range send {
		keep[p.id] = struct{}{}
	}
	var gone []uint32
	for id := range old {
		if _, ok := keep[id]; !ok {
			gone = append(gone, id)
		}
	}
	sort.Slice(gone, func(i, j int) bool { return gone[i] < gone[j] })
	for _, id := range gone {
		if n.Fam == famIPv4 {
			s.enqueue(encodeUpdate(&bgpUpdateMsg{Withdrawn: []netip.Prefix{n.Prefix}, WithdrawnIDs: []uint32{id}}, s.as4))
		} else {
			s.enqueue(encodeMPUpdateAP(n.Fam, nil, nil, nil, []nlri{n}, []uint32{id}, s.as4, nil))
		}
	}
	for _, p := range send {
		if n.Fam == famIPv4 && !p.a.NextHop.Is6() {
			s.enqueue(encodeUpdate(&bgpUpdateMsg{Attrs: p.a, NLRI: []netip.Prefix{n.Prefix}, NLRIIDs: []uint32{p.id}}, s.as4))
		} else {
			s.enqueue(encodeMPUpdateAP(n.Fam, p.a, []nlri{n}, []uint32{p.id}, nil, nil, s.as4, func(nlri) []byte { return nil }))
		}
	}
	if len(keep) == 0 {
		delete(s.addOut, n)
		delete(s.adjOut, n)
		return
	}
	s.addOut[n] = keep
	s.adjOut[n] = struct{}{}
}

// exportAddAll refreshes n for every ADD-PATH peer. Caller holds mu.
func (b *BGP) exportAddAll(n nlri) {
	for s := range b.sessions {
		if s.addTX[n.Fam] && !s.orf.wait[n.Fam] && !b.slowHold(s, n) {
			b.exportAdd(s, n)
		}
	}
}

func idAt(ids []uint32, i int) uint32 {
	if i < len(ids) {
		return ids[i]
	}
	return 0
}

func mapSet(m map[string]string, k, v string) map[string]string {
	if m == nil {
		m = map[string]string{}
	}
	m[k] = v
	return m
}
