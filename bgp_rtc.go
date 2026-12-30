package main

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"slices"
)

// RFC 4684 membership NLRI are bit strings of up to 96 bits. Store them
// in the existing comparable prefix key, never in the IP routing table.
const famRTC afiSafi = 1<<8 | 132

func rtcNLRI(as uint32, rt uint64) nlri {
	var raw [16]byte
	binary.BigEndian.PutUint32(raw[:4], as)
	binary.BigEndian.PutUint64(raw[4:12], rt)
	return nlri{Fam: famRTC, Prefix: netip.PrefixFrom(netip.AddrFrom16(raw), 96)}
}

func rtcOrigin(p netip.Prefix) uint32 {
	a := p.Addr().As16()
	return binary.BigEndian.Uint32(a[:4])
}

type rtcRange struct {
	bits int
	rt   uint64
}

func rtcTarget(p netip.Prefix) rtcRange {
	a := p.Addr().As16()
	return rtcRange{p.Bits() - 32, binary.BigEndian.Uint64(a[4:12])}
}

func rtcName(p netip.Prefix) string {
	if p.Bits() == 0 {
		return "default"
	}
	t := rtcTarget(p)
	if t.bits == 64 {
		return fmt.Sprintf("%d:%s", rtcOrigin(p), extCommText(t.rt))
	}
	return fmt.Sprintf("%d:%016x/%d", rtcOrigin(p), t.rt, t.bits)
}

func decodeRTC(data []byte) ([]nlri, error) {
	var ns []nlri
	for len(data) > 0 {
		bits := int(data[0])
		size := (bits + 7) / 8
		if bits > 96 || bits > 0 && bits < 32 || len(data) < size+1 {
			return nil, fmt.Errorf("invalid RT membership length %d", bits)
		}
		var a [16]byte
		copy(a[:], data[1:1+size])
		ns = append(ns, nlri{Fam: famRTC, Prefix: netip.PrefixFrom(netip.AddrFrom16(a), bits).Masked()})
		data = data[size+1:]
	}
	return ns, nil
}

// Count equivalent ranges from different origin ASes independently.
// A /0 requests everything. A /32 matches every route target, but a VPN
// route without a target still needs the default membership.
type rtcFilter struct {
	batch, added, removed bool
	members               map[netip.Prefix]bool
	ranges                map[rtcRange]int
	lengths               []int
}

func (f *rtcFilter) change(p netip.Prefix, add bool) bool {
	if f.members[p] == add {
		return false
	}
	if f.members == nil {
		f.members = map[netip.Prefix]bool{}
		f.ranges = map[rtcRange]int{}
	}
	t := rtcTarget(p)
	if add {
		f.members[p] = true
		f.ranges[t]++
		if f.ranges[t] > 1 {
			return false
		}
		if t.bits >= 0 && !slices.Contains(f.lengths, t.bits) {
			f.lengths = append(f.lengths, t.bits)
		}
	} else {
		delete(f.members, p)
		f.ranges[t]--
		if f.ranges[t] > 0 {
			return false
		}
		delete(f.ranges, t)
	}
	return true
}

func (f *rtcFilter) permits(cs []uint64) bool {
	if f.ranges[rtcRange{-32, 0}] > 0 {
		return true
	}
	for _, c := range cs {
		if !isRouteTarget(c) {
			continue
		}
		for _, bits := range f.lengths {
			mask := ^uint64(0) << (64 - bits)
			if f.ranges[rtcRange{bits, c & mask}] > 0 {
				return true
			}
		}
	}
	return false
}

// Interests are per peer, not just the single best RTC path. Recheck
// outbound policy and send only VPN routes whose eligibility changed.
func (b *BGP) rtcReconcile(n nlri, paths []*bgpPath) {
	for s := range b.sessions {
		if !s.families[famRTC] {
			continue
		}
		member := slices.ContainsFunc(paths, func(x *bgpPath) bool { return x.src == s })
		if !s.rtc.change(n.Prefix, member) {
			continue
		}

		s.rtc.added = s.rtc.added || member
		s.rtc.removed = s.rtc.removed || !member
		if !s.rtc.batch {
			b.rtcFlush(s)
		}
	}
}

// Batch an MP_UPDATE containing many memberships into one VPN table pass.
func (b *BGP) rtcFlush(s *session) {
	f := &s.rtc
	f.batch = false
	if !f.added && !f.removed {
		return
	}
	for k, d := range b.dests {
		if !isVPN(k.Fam) && !isMVPN(k.Fam) || !s.families[k.Fam] || d.best == nil {
			continue
		}
		_, sent := s.adjOut[k]
		if sent && !f.removed || !sent && !f.added {
			continue
		}
		if (b.exportAttrs(s, d.best) != nil) != sent {
			b.exportTo(s, k, d.best)
		}
	}
	f.added, f.removed = false, false
}

func (b *BGP) rtcDefault(s *session) {
	if !s.families[famRTC] || !s.peer.cfg.RTCDefault || b.handing {
		return
	}
	n := nlri{Fam: famRTC, Prefix: netip.PrefixFrom(netip.IPv6Unspecified(), 0)}
	a := b.exportAttrs(s, &bgpPath{NLRI: n, Attrs: &pathAttrs{Origin: originIGP}})
	if a == nil {
		if _, sent := s.adjOut[n]; sent {
			delete(s.adjOut, n)
			s.enqueue(encodeMPUpdate(famRTC, nil, nil, []nlri{n}, s.as4, nil))
		}
		return
	}
	s.adjOut[n] = struct{}{}
	s.enqueue(encodeMPUpdate(famRTC, a, []nlri{n}, nil, s.as4, nil))
}

// A target may be imported by several VRFs. The first and last reference
// change the advertised membership. No VRF lock is taken from BGP.
func (b *BGP) rtcVRF(targets map[uint64]bool, delta int) {
	if b == nil {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.rtcRefs == nil {
		b.rtcRefs = map[uint64]int{}
	}
	added, removed := false, false
	for rt := range targets {
		b.rtcRefs[rt] += delta
		if b.rtcRefs[rt] == 0 {
			delete(b.rtcRefs, rt)
			removed = true
			b.removePath(rtcNLRI(b.cfg.ASN, rt), nil)
		} else if b.rtcRefs[rt] == 1 && delta > 0 {
			added = true
			if b.rtcPeers > 0 {
				b.setLocal(rtcNLRI(b.cfg.ASN, rt), &pathAttrs{Origin: originIGP}, nil)
			}
		}
	}
	// the route-target filter follows the VRFs' imports (bgp_labels.go)
	if added && !b.rtKeepAll && !b.cfg.NoRTFilter {
		b.rtRefresh()
	}
	if removed && !b.rtKeepAll && !b.cfg.NoRTFilter {
		b.rtPrune()
	}
}

func (b *BGP) rtcPeer(delta int) {
	b.rtcPeers += delta
	if b.rtcPeers == 1 && delta > 0 {
		for rt := range b.rtcRefs {
			b.setLocal(rtcNLRI(b.cfg.ASN, rt), &pathAttrs{Origin: originIGP}, nil)
		}
	} else if b.rtcPeers == 0 {
		for rt := range b.rtcRefs {
			b.removePath(rtcNLRI(b.cfg.ASN, rt), nil)
		}
	}
}

// RFC 4684 section 3.2. When a non-client wins, a reflector can
// still advertise the alternative client path to other non-clients.
func (b *BGP) rtcBest(s *session, n nlri, best *bgpPath) *bgpPath {
	if best == nil || !s.peer.ibgp || rtcOrigin(n.Prefix) != b.cfg.ASN || best.src == nil || !best.src.peer.ibgp {
		return best
	}
	if s.peer.cfg.RRClient || best.src.peer.cfg.RRClient {
		return best
	}
	var clients []*bgpPath
	for _, x := range b.dests[n].paths {
		if x.src != nil && x.src.peer.cfg.RRClient && x.src != s {
			clients = append(clients, x)
		}
	}
	if len(clients) == 0 {
		return nil
	}
	return b.selectBest(clients)
}
