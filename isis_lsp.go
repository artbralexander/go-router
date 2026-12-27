package main

import (
	"bytes"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"sort"
	"time"
)

func lspNewer(seqA uint32, lifeA int, seqB uint32, lifeB int) int {
	if seqA != seqB {
		if seqA > seqB {
			return 1
		}
		return -1
	}
	if lifeA == 0 && lifeB != 0 {
		return 1
	}
	if lifeB == 0 && lifeA != 0 {
		return -1
	}
	return 0
}

func parseLSP(b []byte) (*isisLSP, error) { return parseLSPOpt(b, true) }

func parseLSPOpt(b []byte, checkSum bool) (_ *isisLSP, err error) {
	defer recoverInput("isis lsp", &err)
	if len(b) < 27 {
		return nil, errors.New("short lsp")
	}
	pl := int(binary.BigEndian.Uint16(b[8:10]))
	if pl < 27 || pl > len(b) {
		return nil, errors.New("bad lsp length")
	}
	b = b[:pl]
	l := &isisLSP{life: binary.BigEndian.Uint16(b[10:12]), seq: binary.BigEndian.Uint32(b[20:24]),
		checksum: binary.BigEndian.Uint16(b[24:26]), at: time.Now(), raw: append([]byte(nil), b...)}
	copy(l.id[:], b[12:20])
	if checkSum && l.life > 0 && !fletcherValid(l.raw[12:]) {
		return nil, errors.New("bad lsp checksum")
	}
	return l, nil
}

// lspAdj reports whether an LSP or SNP from src is acceptable on the circuit:
// it needs an Up adjacency at that level (on a LAN, with that very neighbor).
func (c *isisCircuit) lspAdj(level int, src net.HardwareAddr) bool {
	for _, a := range c.upAdjs(level) {
		if !c.lan || bytes.Equal(a.mac, src) {
			return true
		}
	}
	return false
}

func (s *ISIS) recvLSP(c *isisCircuit, level int, b []byte, src net.HardwareAddr) {
	lv := s.lv[level]
	if lv == nil || !c.hasLevel(level) || !c.lspAdj(level, src) {
		return
	}
	l, err := parseLSPOpt(b, !s.cfg.IgnoreLSPError)
	if err != nil {
		s.log.Debug("drop lsp", "err", err)
		return
	}
	if !verifyAuth(b[:len(l.raw)], 27, lv.auth, true) {
		s.log.Debug("drop lsp: authentication failed", "id", l.id)
		return
	}
	cl := c.ls[level]
	ours := lv.lsdb[l.id]
	if sysOfLSP(l.id) == s.sys {
		s.recvOwnLSP(lv, c, cl, l, ours)
		return
	}
	cmp := 1
	if ours != nil {
		cmp = lspNewer(l.seq, l.remaining(), ours.seq, ours.remaining())
	}
	switch {
	case cmp > 0:
		if l.remaining() == 0 {
			l = s.receivedPurge(lv, c, l, src) // isis_purge.go
		}
		if ours == nil || !bytes.Equal(ours.raw[26:], l.raw[26:]) || (ours.remaining() == 0) != (l.remaining() == 0) {
			lv.spfDirty = true
		}
		lv.lsdb[l.id] = l
		s.recordLSP(l)
		for _, o := range s.circuits {
			if !o.hasLevel(level) || o.passive {
				continue
			}
			ol := o.ls[level]
			if o == c {
				delete(ol.srm, l.id)
				continue
			}
			ol.srm[l.id] = time.Time{}
		}
		delete(cl.req, l.id)
		if !c.lan {
			cl.ssn[l.id] = true
		}
	case cmp == 0:
		delete(cl.srm, l.id)
		delete(cl.req, l.id)
		if !c.lan {
			cl.ssn[l.id] = true
		}
	default:
		cl.srm[l.id] = time.Time{}
		delete(cl.ssn, l.id)
	}
}

// recvOwnLSP handles a copy of one of our own LSPs coming back from a neighbor.
func (s *ISIS) recvOwnLSP(lv *isisLevel, c *isisCircuit, cl *circLevel, l, ours *isisLSP) {
	newer := ours == nil || l.seq > ours.seq ||
		(l.seq == ours.seq && l.checksum != ours.checksum && l.remaining() > 0) ||
		(l.seq == ours.seq && l.remaining() == 0)
	if !newer && lspNewer(l.seq, l.remaining(), ours.seq, ours.remaining()) < 0 {
		cl.srm[l.id] = time.Time{} // the neighbor holds an old one (ISO 10589 7.3.16.4)
		delete(cl.ssn, l.id)
		return
	}
	if !newer {
		delete(cl.srm, l.id) // the neighbor already holds our current LSP
		if !c.lan {
			cl.ssn[l.id] = true
		}
		return
	}
	if l.seq > lv.seqs[l.id] {
		lv.seqs[l.id] = l.seq
	}
	if s.gr.restarting { // it is taken back when the restart is over (isis_gr.go)
		s.grKeepOwn(lv, c, cl, l)
		return
	}
	if l.remaining() == 0 {
		s.logPurge(l) // isis_purge.go
	}
	if ours == nil && l.id[6] == 0 && l.id[7] == 0 && !s.leaving {
		lv.dirty, lv.ownAt = true, time.Time{} // there always is one, only not yet
		return
	}
	if ours == nil || ours.remaining() == 0 {
		if l.remaining() > 0 {
			s.purgeOwn(lv, l.id, l.seq) // a fragment or pseudonode we no longer generate
		}
		return
	}
	// Ours again, with a higher sequence number, at once: without it in the database another
	// neighbor's copy of the old one would look like an LSP this router no longer has.
	if len(ours.content) == 0 { // taken back after a restart (isis_gr.go): made anew by originate
		lv.dirty, lv.ownAt = true, time.Time{}
		return
	}
	seq := lv.seqs[l.id] + 1
	lv.seqs[l.id] = seq
	n := s.makeLSP(lv, l.id, seq, s.lspLife(), ours.content[0], ours.content[1:])
	n.content = ours.content
	lv.lsdb[l.id] = n
	s.flood(lv, l.id)
}

func (s *ISIS) recordLSP(l *isisLSP) {
	id := sysOfLSP(l.id)
	if l.id[6] != 0 || l.id[7] != 0 || l.life == 0 { // a purge has the name of who made it
		return
	}
	for _, t := range l.tlvs() {
		switch t.t {
		case tlvHostname:
			s.names[id] = string(t.v)
		case tlvAreaAddr:
			var as [][]byte
			for v := t.v; len(v) >= 1 && len(v) >= 1+int(v[0]); v = v[1+int(v[0]):] {
				as = append(as, append([]byte(nil), v[1:1+int(v[0])]...))
			}
			s.recordAreas(id, as)
		}
	}
}

// ---------------------------------------------------------------- SNPs

func snpSource(s *ISIS) []byte {
	return append(append([]byte(nil), s.sys[:]...), 0) // the circuit ID is zero (ISO 10589 9.10)
}

// recvSNP processes CSNPs and PSNPs.
func (s *ISIS) recvSNP(c *isisCircuit, level int, b []byte, complete bool, src net.HardwareAddr) {
	lv := s.lv[level]
	if lv == nil || !c.hasLevel(level) || !c.lspAdj(level, src) {
		return
	}
	hl := 17
	if complete {
		hl = 33
	}
	if len(b) < hl {
		return
	}
	pl := int(binary.BigEndian.Uint16(b[8:10]))
	if pl > len(b) || pl < hl || !verifyAuth(b[:pl], hl, lv.auth, false) {
		return
	}
	cl := c.ls[level]
	listed := map[lspID]bool{}
	if complete && s.gr.restarting {
		cl.grSNP(b[:pl]) // isis_gr.go
	}
	for _, t := range parseTLVs(b[hl:pl]) {
		if t.t != tlvLSPEntries {
			continue
		}
		for e := t.v; len(e) >= 16; e = e[16:] {
			life := int(binary.BigEndian.Uint16(e[0:2]))
			var id lspID
			copy(id[:], e[2:10])
			seq := binary.BigEndian.Uint32(e[10:14])
			listed[id] = true
			ours := lv.lsdb[id]
			if ours == nil {
				if seq != 0 && life != 0 && (sysOfLSP(id) != s.sys || s.gr.restarting) { // its own from before a restart too
					cl.req[id] = true
				}
				continue
			}
			switch lspNewer(seq, life, ours.seq, ours.remaining()) {
			case 0:
				delete(cl.srm, id) // acknowledged / in sync
			case 1:
				cl.req[id] = true
				delete(cl.srm, id)
			case -1:
				cl.srm[id] = time.Time{}
			}
		}
	}
	if complete {
		var start, end lspID
		copy(start[:], b[17:25])
		copy(end[:], b[25:33])
		for id, l := range lv.lsdb {
			if listed[id] || l.remaining() == 0 {
				continue
			}
			if bytes.Compare(id[:], start[:]) >= 0 && bytes.Compare(id[:], end[:]) <= 0 {
				cl.srm[id] = time.Time{}
			}
		}
	}
}

func lspEntry(life uint16, id lspID, seq uint32, cs uint16) []byte {
	e := binary.BigEndian.AppendUint16(nil, life)
	e = append(e, id[:]...)
	e = binary.BigEndian.AppendUint32(e, seq)
	return binary.BigEndian.AppendUint16(e, cs)
}

func (s *ISIS) entryTLVs(lv *isisLevel, ids []lspID) []byte {
	var out, v []byte
	n := 0
	for _, id := range ids {
		if l := lv.lsdb[id]; l != nil {
			v = append(v, lspEntry(uint16(l.remaining()), id, l.seq, l.checksum)...)
		} else {
			v = append(v, lspEntry(0, id, 0, 0)...)
		}
		n++
		if n == 15 {
			out = appendTLV(out, tlvLSPEntries, v)
			v, n = nil, 0
		}
	}
	if n > 0 {
		out = appendTLV(out, tlvLSPEntries, v)
	}
	return out
}

func (s *ISIS) sendCSNP(c *isisCircuit, level int) {
	lv := s.lv[level]
	if lv == nil {
		return
	}
	ids := s.sortedIDs(lv)
	perPDU := c.snpEntries(33, lv.auth) // isis_interop.go
	var next lspID
	for i := 0; i == 0 || i < len(ids); i += perPDU {
		chunk := ids[i:min(i+perPDU, len(ids))]
		start := next // the ranges leave no gap, or an LSP in it would never be asked for
		end := lspID{0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff}
		if i+perPDU < len(ids) {
			end = chunk[len(chunk)-1]
			next = end.next()
		}
		b := isisHeader(uint8(23+level), 33)
		b = append(b, 0, 0)
		b = append(b, snpSource(s)...)
		b = append(b, start[:]...)
		b = append(b, end[:]...)
		b = appendAuth(b, lv.auth)
		b = append(b, s.entryTLVs(lv, chunk)...)
		binary.BigEndian.PutUint16(b[8:], uint16(len(b)))
		sealAuth(b, 33, lv.auth, false)
		s.send(c, level, b)
	}
}

// sendPSNP acknowledges (SSN) and requests (req) LSPs.
func (s *ISIS) sendPSNP(c *isisCircuit, level int) {
	lv, cl := s.lv[level], c.ls[level]
	if len(cl.ssn) == 0 && len(cl.req) == 0 {
		return
	}
	var ids []lspID
	for id := range cl.ssn {
		ids = append(ids, id)
	}
	for id := range cl.req {
		if !cl.ssn[id] {
			ids = append(ids, id)
		}
	}
	sort.Slice(ids, func(a, b int) bool { return bytes.Compare(ids[a][:], ids[b][:]) < 0 })
	cl.ssn = map[lspID]bool{}
	cl.req = map[lspID]bool{}
	per := c.snpEntries(17, lv.auth)
	for len(ids) > 0 {
		chunk := ids[:min(per, len(ids))]
		ids = ids[len(chunk):]
		b := isisHeader(uint8(25+level), 17)
		b = append(b, 0, 0)
		b = append(b, snpSource(s)...)
		b = appendAuth(b, lv.auth)
		b = append(b, s.entryTLVs(lv, chunk)...)
		binary.BigEndian.PutUint16(b[8:], uint16(len(b)))
		sealAuth(b, 17, lv.auth, false)
		s.send(c, level, b)
	}
}

// ---------------------------------------------------------------- origination

func appendIPReach(v []byte, p netip.Prefix, metric uint32, down bool) []byte {
	v = binary.BigEndian.AppendUint32(v, metric)
	ctl := byte(p.Bits())
	if down {
		ctl |= 0x80
	}
	v = append(v, ctl)
	a := p.Addr().As4()
	return append(v, a[:(p.Bits()+7)/8]...)
}

func appendIPv6Reach(v []byte, p netip.Prefix, metric uint32, down bool) []byte {
	v = binary.BigEndian.AppendUint32(v, metric)
	var fl byte
	if down {
		fl = 0x80
	}
	v = append(v, fl, byte(p.Bits()))
	a := p.Addr().As16()
	return append(v, a[:(p.Bits()+7)/8]...)
}

func narrow(m uint32) byte { return byte(min(m, 63)) }

// packTLVs splits entries into TLVs of at most 255 bytes, each starting with head.
func packTLVs(t uint8, head []byte, ents [][]byte) [][]byte {
	var out [][]byte
	cur := append([]byte(nil), head...)
	n := 0
	for _, e := range ents {
		if len(cur)+len(e) > 255 && n > 0 {
			out = append(out, appendTLV(nil, t, cur))
			cur, n = append([]byte(nil), head...), 0
		}
		cur = append(cur, e...)
		n++
	}
	if n > 0 {
		out = append(out, appendTLV(nil, t, cur))
	}
	return out
}

type reachInfo struct {
	metric uint32
	down   bool
}

// redistLevel is the level that carries redistributed and default routes.
func (s *ISIS) redistLevel() int {
	if s.rmask&2 != 0 {
		return 2
	}
	return 1
}

// reachability collects the prefixes our LSP of this level advertises.
func (s *ISIS) reachability(lv *isisLevel) map[netip.Prefix]reachInfo {
	r := map[netip.Prefix]reachInfo{}
	add := func(p netip.Prefix, ri reachInfo) {
		if o, ok := r[p]; !ok || ri.metric < o.metric {
			r[p] = ri
		}
	}
	for _, c := range s.circuits {
		if lv.n == 1 && !c.hasLevel(1) {
			continue
		}
		if s.cfg.AdvertisePassiveOnly && !c.passive {
			continue
		}
		if c.cfg.PrefixSuppress && !c.passive {
			continue
		}
		m := c.metric
		if c.ifc.Loop {
			m = 0
		}
		add(c.ifc.Prefix, reachInfo{metric: m})
		if !isUnnumbered(c.ifc) { // an unnumbered link only borrows its addresses
			for _, p := range c.ifc.secondaryNets() {
				add(p, reachInfo{metric: m})
			}
		}
		for _, p := range c.ifc.Addr6 {
			add(p.Masked(), reachInfo{metric: m})
		}
	}
	for _, l := range s.srv6Locators() { // srv6_isis.go
		if l.Algo == 0 { // else it would be reached the ordinary way (srv6_flex.go)
			add(l.Prefix, reachInfo{})
		}
	}
	if lv.n == 2 {
		for p, m := range s.lv1Leak() {
			add(p, reachInfo{metric: m})
		}
	}
	if lv.n == 1 && s.cfg.LeakL2L1 && s.lv[2] != nil {
		for p, rt := range s.lv[2].routes {
			if _, own := r[p]; !own {
				if m, ok := s.isisLeakPermits(p, rt.Metric); ok { // leak route-map (isis_levels.go)
					add(p, reachInfo{metric: m, down: true})
				}
			}
		}
	}
	for p, rt := range s.redist {
		if _, ok := r[p]; !ok && s.redistMaskFor(p)&(1<<(lv.n-1)) != 0 { // levels (isis_levels.go)
			add(p, reachInfo{metric: rt.Metric}) // isis_redist.go
		}
	}
	if lv.n == s.redistLevel() {
		if s.cfg.DefaultOriginate {
			add(netip.MustParsePrefix("0.0.0.0/0"), reachInfo{})
			add(netip.MustParsePrefix("::/0"), reachInfo{})
		}
	}
	s.summarize(lv.n, r) // isis_summary.go
	return r
}

func (s *ISIS) lv1Leak() map[netip.Prefix]uint32 {
	if s.lv[1] == nil {
		return nil
	}
	return s.lv[1].leakUp
}

// ownTLVs builds the TLVs of our own non-pseudonode LSP. fixed ones go first.
func (s *ISIS) ownTLVs(lv *isisLevel) (fixed, items [][]byte) {
	fixed = append(fixed, appendTLV(nil, tlvAreaAddr, append([]byte{byte(len(s.area))}, s.area...)),
		appendTLV(nil, tlvProtocols, []byte{0xcc, 0x8e}), appendTLV(nil, tlvHostname, []byte(s.hostname)))
	rid := s.routerID.As4()
	fixed = append(fixed, appendTLV(nil, tlvIPIfAddr, rid[:]))
	if s.mtOn() {
		fixed = append(fixed, s.mtTLV(lv)) // isis_mt.go
	}
	fixed = append(fixed, s.capabilityTLVs(lv)...) // sr_isis.go
	fixed = append(fixed, s.teRouterTLV(lv.n)...)  // te_isis.go

	var wideIS, narrowIS [][]byte
	addIS := func(n [7]byte, m uint32, subs [][]byte) {
		wideIS = appendISReach(wideIS, n, m, subs) // sr_isis.go
		narrowIS = append(narrowIS, append([]byte{narrow(m), 0x80, 0x80, 0x80}, n[:]...))
	}
	for _, c := range s.circuits {
		if !c.hasLevel(lv.n) || c.passive {
			continue
		}
		if c.lan {
			if cl := c.ls[lv.n]; cl.lanID != ([7]byte{}) {
				addIS(cl.lanID, s.circMetric(c), s.adjSubTLVs(lv.n, c, c.upAdjs(lv.n), 0))
			}
			continue
		}
		for _, a := range c.upAdjs(lv.n) {
			addIS(nodeOf(a.sys, 0), s.circMetric(c), s.adjSubTLVs(lv.n, c, []*isisAdj{a}, 0))
		}
	}
	if s.style != "narrow" {
		items = append(items, packTLVs(tlvExtISReach, nil, wideIS)...)
	}
	if s.style != "wide" {
		items = append(items, packTLVs(tlvISReachOld, []byte{0}, narrowIS)...)
	}

	reach := s.reachability(lv)
	var v4, v6 []netip.Prefix
	for p := range reach {
		if p.Addr().Is4() {
			v4 = append(v4, p)
		} else {
			v6 = append(v6, p)
		}
	}
	sort.Slice(v4, func(a, b int) bool { return prefixLess(v4[a], v4[b]) })
	sort.Slice(v6, func(a, b int) bool { return prefixLess(v6[a], v6[b]) })
	var wideIP, narrowIP, ip6 [][]byte
	for _, p := range v4 {
		ri := reach[p]
		wideIP = append(wideIP, withPrefixSubs(appendIPReach(nil, p, ri.metric, ri.down), false, s.prefixSubTLVs(lv, p, ri)))
		mb := narrow(ri.metric)
		if ri.down {
			mb |= 0x80
		}
		a, m := p.Addr().As4(), p.Masked()
		_ = m
		mask := net.CIDRMask(p.Bits(), 32)
		narrowIP = append(narrowIP, append(append([]byte{mb, 0x80, 0x80, 0x80}, a[:]...), mask...))
	}
	for _, p := range v6 {
		ri := reach[p]
		ip6 = append(ip6, withPrefixSubs(appendIPv6Reach(nil, p, ri.metric, ri.down), true, s.prefixSubTLVs(lv, p, ri)))
	}
	if s.style != "narrow" {
		items = append(items, packTLVs(tlvExtIPReach, nil, wideIP)...)
	}
	if s.style != "wide" {
		items = append(items, packTLVs(tlvIPIntReach, nil, narrowIP)...)
	}
	if !s.multiTopology() {
		items = append(items, packTLVs(tlvIPv6Reach, nil, ip6)...)
	}
	if s.mtOn() {
		items = append(items, s.mtReach(lv, ip6)...) // isis_mt.go
	}
	items = append(items, s.srBindingTLVs()...)           // sr_isis.go
	items = append(items, s.flexSRLGTLVs(lv)...)          // flexalgo_isis.go
	return fixed, append(items, s.srv6LocatorTLVs(lv)...) // srv6_isis.go
}

// lspFlags is the flags byte of our LSPs: ATT, OL and the IS type.
func (s *ISIS) lspFlags(lv *isisLevel) byte {
	f := byte(1)
	if lv.n == 2 {
		f = 3
	}
	if s.overloaded() {
		f |= 0x04
	}
	if lv.n == 1 && s.rmask&2 != 0 && (s.cfg.SetAttached || s.l2Attached()) {
		f |= 0x08
	}
	return f
}

// l2Attached is true when the Level-2 topology reaches another area.
func (s *ISIS) l2Attached() bool {
	if s.lv[2] == nil {
		return false
	}
	return s.attachedIn(s.lv[2].tree)
}

// attachedIn is l2Attached for the Level-2 tree of one topology.
func (s *ISIS) attachedIn(tree map[isisNode]*isisVertex) bool {
	for n, v := range tree {
		if !v.done || n.sys() == s.sys || n[6] != 0 {
			continue
		}
		if as := s.areas[n.sys()]; len(as) > 0 && !s.areaOverlap(as) {
			return true
		}
	}
	return false
}

func (s *ISIS) originate(lv *isisLevel) {
	lv.dirty = false
	lv.ownAt = time.Now()
	active := map[lspID]bool{}
	s.srv6Adjacencies() // srv6_isis.go
	fixed, items := s.ownTLVs(lv)
	s.installFragments(lv, 0, s.lspFlags(lv), fixed, items, active)
	for _, c := range s.circuits {
		if !c.lan || c.passive || !c.hasLevel(lv.n) || !c.ls[lv.n].dis {
			continue
		}
		ids := []isisNode{nodeOf(s.sys, 0)}
		for _, a := range c.upAdjs(lv.n) {
			ids = append(ids, nodeOf(a.sys, 0))
		}
		var wideE, narrowE [][]byte
		for _, n := range ids {
			wideE = append(wideE, append(append([]byte(nil), n[:]...), 0, 0, 0, 0))
			narrowE = append(narrowE, append([]byte{0, 0x80, 0x80, 0x80}, n[:]...))
		}
		var pn [][]byte
		if s.style != "narrow" {
			pn = append(pn, packTLVs(tlvExtISReach, nil, wideE)...)
		}
		if s.style != "wide" {
			pn = append(pn, packTLVs(tlvISReachOld, []byte{0}, narrowE)...)
		}
		f := byte(1)
		if lv.n == 2 {
			f = 3
		}
		s.installFragments(lv, c.id, f, nil, pn, active)
	}
	// purge fragments and pseudonodes we no longer generate
	for id, l := range lv.lsdb {
		if sysOfLSP(id) == s.sys && !active[id] && l.remaining() > 0 {
			s.purgeOwn(lv, id, l.seq)
		}
	}
}

// installFragments packs TLVs into LSP fragments and installs those that changed.
func (s *ISIS) installFragments(lv *isisLevel, pn, flags byte, fixed, items [][]byte, active map[lspID]bool) {
	mtu := isisLSPMTU
	if s.cfg.LSPMTU > 0 {
		mtu = s.cfg.LSPMTU
	}
	budget := mtu - 27 - lv.auth.tlvLen()
	var frags [][]byte
	var cur []byte
	for _, t := range append(append([][]byte(nil), fixed...), items...) {
		if len(cur)+len(t) > budget && len(cur) > 0 {
			frags = append(frags, cur)
			cur = nil
		}
		cur = append(cur, t...)
	}
	frags = append(frags, cur)
	for i, body := range frags {
		var id lspID
		copy(id[:], s.sys[:])
		id[6], id[7] = pn, byte(i)
		active[id] = true
		content := append([]byte{flags}, body...)
		old := lv.lsdb[id]
		changed := old == nil || old.remaining() == 0 || !bytes.Equal(old.content, content)
		if !changed && time.Since(old.at) < s.lspRefresh() {
			continue
		}
		seq := lv.seqs[id]
		if old != nil && old.seq > seq {
			seq = old.seq
		}
		seq++
		lv.seqs[id] = seq
		l := s.makeLSP(lv, id, seq, s.lspLife(), flags, body)
		l.content = content
		lv.lsdb[id] = l
		if changed {
			lv.spfDirty = true
			if id[6] == 0 && id[7] == 0 {
				s.names[s.sys] = s.hostname
			}
		}
		s.flood(lv, id)
	}
}

func (s *ISIS) flood(lv *isisLevel, id lspID) {
	for _, c := range s.circuits {
		if !c.passive && c.hasLevel(lv.n) {
			c.ls[lv.n].srm[id] = time.Time{}
		}
	}
}

// makeLSP builds a signed, checksummed LSP.
func (s *ISIS) makeLSP(lv *isisLevel, id lspID, seq uint32, life uint16, flags byte, body []byte) *isisLSP {
	pdu := isisHeader(uint8(16+2*lv.n), 27)
	pdu = binary.BigEndian.AppendUint16(pdu, 0)
	pdu = binary.BigEndian.AppendUint16(pdu, life)
	pdu = append(pdu, id[:]...)
	pdu = binary.BigEndian.AppendUint32(pdu, seq)
	pdu = append(pdu, 0, 0, flags)
	pdu = appendAuth(pdu, lv.auth)
	pdu = append(pdu, body...)
	binary.BigEndian.PutUint16(pdu[8:], uint16(len(pdu)))
	sealAuth(pdu, 27, lv.auth, true)
	cs := fletcherChecksum(pdu[12:], 12)
	binary.BigEndian.PutUint16(pdu[24:], cs)
	return &isisLSP{id: id, seq: seq, checksum: cs, life: life, at: time.Now(), raw: pdu}
}

// purgeOwn replaces one of our LSPs with a purge (remaining lifetime zero).
func (s *ISIS) purgeOwn(lv *isisLevel, id lspID, seq uint32) {
	if lv.seqs[id] > seq {
		seq = lv.seqs[id]
	}
	seq++
	lv.seqs[id] = seq
	lv.lsdb[id] = s.makeLSP(lv, id, seq, 0, 0, s.purgeTLVs()) // isis_purge.go
	lv.spfDirty = true
	s.flood(lv, id)
}
