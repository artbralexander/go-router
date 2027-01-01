package main

import (
	"bytes"
	"encoding/binary"
	"net"
	"net/netip"
	"slices"
	"time"
)

// ---------------------------------------------------------------- hellos

func (s *ISIS) helloTimers(c *isisCircuit, now time.Time) {
	if !c.lan {
		if now.After(c.p2pHelloAt) {
			s.sendP2PHello(c)
			c.p2pHelloAt = now.Add(c.helloInt)
		}
		return
	}
	for n := 1; n <= 2; n++ {
		if !c.hasLevel(n) || s.lv[n] == nil {
			continue
		}
		cl := c.ls[n]
		if now.After(cl.helloAt) {
			s.sendLANHello(c, n)
			cl.helloAt = now.Add(c.lanHelloInterval(n))
		}
	}
}

// lanHelloInterval is a third of the configured interval on the DIS so a
// failed DIS is noticed quickly.
func (c *isisCircuit) lanHelloInterval(level int) time.Duration {
	if c.ls[level].dis {
		return max(time.Second, c.helloInt/3)
	}
	return c.helloInt
}

// helloCommon appends the TLVs shared by point-to-point and LAN hellos.
func (s *ISIS) helloCommon(c *isisCircuit, b []byte) []byte {
	b = appendAuth(b, c.auth)
	b = appendTLV(b, tlvAreaAddr, append([]byte{byte(len(s.area))}, s.area...))
	if c.ifc.LL.IsValid() {
		b = appendTLV(b, tlvProtocols, []byte{0xcc, 0x8e})
	} else {
		b = appendTLV(b, tlvProtocols, []byte{0xcc})
	}
	ip := c.ifc.Addr.As4()
	b = appendTLV(b, tlvIPIfAddr, ip[:])
	if c.ifc.LL.IsValid() {
		b = appendTLV(b, tlvIPv6IfAddr, c.ifc.LL.AsSlice())
	}
	if s.mtOn() {
		b = appendTLV(b, tlvMTs, s.helloMTs(c)) // isis_mt.go
	}
	return b
}

// helloFinish pads the hello to the circuit MTU, fixes the PDU length and seals the digest.
func (s *ISIS) helloFinish(c *isisCircuit, b []byte, hdr int) []byte {
	if c.padding {
		mtu := min(isisMTU, c.ifc.MTU-3)
		for len(b) < mtu {
			n := min(255, mtu-len(b)-2)
			if n < 0 {
				break
			}
			b = appendTLV(b, tlvPadding, make([]byte, n))
		}
	}
	binary.BigEndian.PutUint16(b[17:], uint16(len(b)))
	sealAuth(b, hdr, c.auth, false)
	return b
}

func (s *ISIS) sendP2PHello(c *isisCircuit) {
	b := isisHeader(isisP2PHello, 20)
	b = append(b, c.levels)
	b = append(b, s.sys[:]...)
	b = binary.BigEndian.AppendUint16(b, s.grHold(c.holdTime())) // isis_gr.go
	b = append(b, 0, 0, c.id)                                    // pdu length (patched), local circuit id
	b = s.helloCommon(c, b)
	state := byte(adjDown)
	v := []byte{0}
	v = binary.BigEndian.AppendUint32(v, uint32(c.ifc.Index))
	if len(c.adjs) > 0 {
		a := c.adjs[0]
		state = byte(a.state)
		if a.tlv3way { // both fields only when known (RFC 5303 3.1): a wrong circuit ID gets the hello dropped
			v = append(v, a.sys[:]...)
			v = binary.BigEndian.AppendUint32(v, a.extCirc)
		}
	}
	v[0] = state
	b = appendTLV(b, tlvP2P3Way, v)
	if v := s.restartTLV(c, 0); v != nil {
		b = appendTLV(b, tlvRestart, v) // isis_gr.go
	}
	s.send(c, 1, s.helloFinish(c, b, 20))
}

func (s *ISIS) sendLANHello(c *isisCircuit, level int) {
	b := isisHeader(uint8(14+level), 27)
	b = append(b, byte(1<<(level-1)))
	b = append(b, s.sys[:]...)
	hold := c.holdTime()
	if c.ls[level].dis {
		hold = uint16(c.lanHelloInterval(level)/time.Second) * uint16(c.mult)
	}
	b = binary.BigEndian.AppendUint16(b, s.grHold(hold))
	b = append(b, 0, 0, c.prio)
	lan := c.ls[level].lanID
	if lan == ([7]byte{}) {
		lan = [7]byte(append(append([]byte(nil), s.sys[:]...), c.id)) // until a DIS is elected, claim ourselves
	}
	b = append(b, lan[:]...)
	b = s.helloCommon(c, b)
	var nbrs []byte
	for _, a := range c.adjs {
		if a.level == uint8(level) {
			nbrs = append(nbrs, a.mac...)
		}
	}
	for len(nbrs) > 0 {
		n := min(len(nbrs), 252) / 6 * 6
		b = appendTLV(b, tlvISNeighbor, nbrs[:n])
		nbrs = nbrs[n:]
	}
	if v := s.restartTLV(c, level); v != nil {
		b = appendTLV(b, tlvRestart, v) // isis_gr.go
	}
	s.send(c, level, s.helloFinish(c, b, 27))
}

// ---------------------------------------------------------------- receiving hellos

type helloInfo struct {
	areas   [][]byte
	ipv4    []netip.Addr
	ipv6    []netip.Addr
	has3way bool
	rState  int
	rExt    uint32
	rNbr    *sysID
	macs    []net.HardwareAddr
	hold    time.Duration
	nsys    sysID
	mt6     bool         // takes part in the IPv6 topology (isis_mt.go)
	restart *isisRestart // graceful restart (isis_gr.go)
}

func parseHelloTLVs(b []byte) *helloInfo {
	defer recoverInput("isis hello", nil)
	h := &helloInfo{}
	for _, t := range parseTLVs(b) {
		switch t.t {
		case tlvAreaAddr:
			for v := t.v; len(v) >= 1 && len(v) >= 1+int(v[0]); v = v[1+int(v[0]):] {
				h.areas = append(h.areas, append([]byte(nil), v[1:1+int(v[0])]...))
			}
		case tlvP2P3Way:
			if len(t.v) >= 1 {
				h.has3way = true
				h.rState = int(t.v[0])
			}
			if len(t.v) >= 5 {
				h.rExt = binary.BigEndian.Uint32(t.v[1:5])
			}
			if len(t.v) >= 11 {
				var n sysID
				copy(n[:], t.v[5:11])
				h.rNbr = &n
			}
		case tlvISNeighbor:
			for v := t.v; len(v) >= 6; v = v[6:] {
				h.macs = append(h.macs, append(net.HardwareAddr(nil), v[:6]...))
			}
		case tlvIPIfAddr:
			for i := 0; i+4 <= len(t.v); i += 4 {
				h.ipv4 = append(h.ipv4, addr4(t.v[i:]))
			}
		case tlvMTs:
			h.mt6 = h.mt6 || hasMT(t.v, mtIPv6)
		case tlvRestart:
			h.restart = parseRestart(t.v)
		case tlvIPv6IfAddr:
			for i := 0; i+16 <= len(t.v); i += 16 {
				h.ipv6 = append(h.ipv6, netip.AddrFrom16([16]byte(t.v[i:i+16])))
			}
		}
	}
	return h
}

func (s *ISIS) areaOverlap(areas [][]byte) bool {
	for _, a := range areas {
		if bytes.Equal(a, s.area) {
			return true
		}
	}
	return false
}

func (s *ISIS) recvP2PHello(c *isisCircuit, b []byte, mac net.HardwareAddr) {
	if c.passive || c.lan || len(b) < 20 {
		return
	}
	pl := int(binary.BigEndian.Uint16(b[17:19]))
	if pl > len(b) || pl < 20 || !verifyAuth(b[:pl], 20, c.auth, false) {
		return
	}
	ctype := b[8] & 3
	var nsys sysID
	copy(nsys[:], b[9:15])
	if nsys == s.sys || ctype&c.levels == 0 {
		return
	}
	h := parseHelloTLVs(b[20:pl])
	h.hold = time.Duration(binary.BigEndian.Uint16(b[15:17])) * time.Second
	// usage: Level-2 whenever both ends run it; Level-1 only inside a common area
	var mask uint8
	if ctype&c.levels&2 != 0 && s.lv[2] != nil {
		mask |= 2
	}
	if ctype&c.levels&1 != 0 && s.lv[1] != nil && s.areaOverlap(h.areas) {
		mask |= 1
	}
	if mask == 0 {
		return // no usable level (area mismatch)
	}
	var a *isisAdj
	if len(c.adjs) > 0 {
		a = c.adjs[0]
		if a.sys != nsys {
			s.adjDown(c, a)
			a = nil
		}
	}
	if a == nil {
		a = &isisAdj{sys: nsys, state: adjDown}
		c.adjs = []*isisAdj{a}
	}
	if s.helpRestart(c, a, h, 0) { // isis_gr.go
		return
	}
	oldMask := a.mask
	mtChanged := a.mt6 != h.mt6
	a.mt6 = h.mt6
	s.newNextHop(a, h, mask)
	a.mask, a.ctype, a.tlv3way = mask, ctype, h.has3way
	a.hold, a.last, a.ipv4, a.ipv6, a.mac, a.extCirc, a.areas = h.hold, time.Now(), h.ipv4, h.ipv6, mac, h.rExt, h.areas
	s.recordAreas(nsys, h.areas)
	old := a.state
	rState := h.rState
	if !h.has3way || s.grAccept(h) {
		a.state = adjUp // no three-way handshake: hearing the neighbor is enough (RFC 5303 3.2)
	} else if h.rNbr != nil && *h.rNbr != s.sys {
		a.state = adjDown
	} else {
		switch {
		case rState == adjDown:
			a.state = adjInit
		case rState == adjInit:
			a.state = adjUp
		case rState == adjUp && old == adjInit:
			a.state = adjUp
		case rState == adjUp && old == adjDown:
			a.state = adjDown
		}
	}
	if old != a.state {
		s.logAdj(c, a, old)
		if a.state == adjUp {
			a.since = time.Now()
			for n := 1; n <= 2; n++ {
				if mask&(1<<(n-1)) != 0 {
					s.sendCSNP(c, n)
				}
			}
			s.sendP2PHello(c)
		}
	}
	if old == adjUp && a.state != adjUp {
		s.adjLost(c, a)
	}
	if old != a.state && (old == adjUp || a.state == adjUp) || (a.state == adjUp && (oldMask != mask || mtChanged)) {
		s.markDirty()
		s.markSPF()
	}
}

// newNextHop runs the SPF when hello h brings other addresses of a neighbor that is up: they
// are the next hops, and no LSP changes with them.
func (s *ISIS) newNextHop(a *isisAdj, h *helloInfo, mask uint8) {
	if a.state != adjUp || slices.Equal(a.ipv4, h.ipv4) && slices.Equal(a.ipv6, h.ipv6) {
		return
	}
	s.eachLevel(func(lv *isisLevel) { lv.spfDirty = lv.spfDirty || mask&(1<<(lv.n-1)) != 0 })
}

// bfdSync watches an adjacency's IPv4 and link-local IPv6 addresses with BFD
// while it is Up, and drops the adjacency when BFD reports the neighbor down.
func (s *ISIS) bfdSync(c *isisCircuit, a *isisAdj) {
	if a.state != adjUp {
		for _, f := range a.bfdStop {
			f()
		}
		a.bfdStop = nil
		return
	}
	index, hops := c.ifc.Index, append(slices.Clone(a.ipv4), a.ipv6...)
	fail := func(dead bool) {
		for _, h := range hops {
			s.mrib.FailNeighbor(index, h, dead) // fast-reroute, before SPF (rib_pic.go)
		}
	}
	if a.bfdStop == nil {
		fail(false) // the adjacency is up again
	}
	if s.bfd == nil || !c.cfg.BFD || a.bfdStop != nil {
		return
	}
	watch := func(peer, local netip.Addr) {
		bfd, dev := s.bfd, c.ifc.Name
		a.bfdStop = append(a.bfdStop, bfd.Watch(peer, local, dev, false, "", func(up bool) {
			// A neighbor that restarts gracefully takes its BFD session down with it, unless
			// its BFD does not depend on the process that restarts (RFC 5882 section 4.3). Its
			// hold time still runs.
			if !up && a.excused.Load() && !bfd.failedWithout(peer, local, dev, false) {
				return
			}
			fail(!up)
			if up {
				return
			}
			s.mu.Lock()
			defer s.mu.Unlock()
			for _, x := range c.adjs {
				if x == a && a.state == adjUp {
					s.log.Warn("bfd down, dropping adjacency", "if", c.ifc.Name, "nbr", s.name(a.sys))
					s.adjDown(c, a)
				}
			}
		}))
	}
	if len(a.ipv4) > 0 && c.ifc.Addr.IsValid() {
		watch(a.ipv4[0], c.ifc.Addr)
	}
	if len(a.ipv6) > 0 && c.ifc.LL.IsValid() {
		watch(a.ipv6[0], c.ifc.LL)
	}
}

func (s *ISIS) logAdj(c *isisCircuit, a *isisAdj, old int) {
	defer s.bfdSync(c, a)
	{
		s.log.Info("adjacency", "if", c.ifc.Name, "nbr", s.name(a.sys), "level", a.mask, "from", adjStateNm[old], "to", adjStateNm[a.state])
	}
}

func (s *ISIS) recordAreas(id sysID, areas [][]byte) {
	if len(areas) > 0 {
		s.areas[id] = areas
	}
}

func (s *ISIS) recvLANHello(c *isisCircuit, level int, b []byte, mac net.HardwareAddr) {
	if c.passive || !c.lan || !c.hasLevel(level) || s.lv[level] == nil || len(b) < 27 {
		return
	}
	pl := int(binary.BigEndian.Uint16(b[17:19]))
	if pl > len(b) || pl < 27 || !verifyAuth(b[:pl], 27, c.auth, false) {
		return
	}
	var nsys sysID
	copy(nsys[:], b[9:15])
	if nsys == s.sys {
		return
	}
	h := parseHelloTLVs(b[27:pl])
	if level == 1 && !s.areaOverlap(h.areas) {
		return
	}
	var a *isisAdj
	for _, x := range c.adjs {
		if x.sys == nsys && x.level == uint8(level) {
			a = x
		}
	}
	if a == nil {
		a = &isisAdj{sys: nsys, level: uint8(level), mask: 1 << (level - 1), state: adjInit}
		c.adjs = append(c.adjs, a)
		s.logAdj(c, a, adjDown)
	}
	if s.helpRestart(c, a, h, level) { // isis_gr.go
		return
	}
	mtChanged := a.mt6 != h.mt6
	a.mt6 = h.mt6
	s.newNextHop(a, h, a.mask)
	prio, lan := b[19]&0x7f, [7]byte(b[20:27])
	changed := a.prio != prio || a.lanID != lan || !bytes.Equal(a.mac, mac)
	a.hold, a.last = time.Duration(binary.BigEndian.Uint16(b[15:17]))*time.Second, time.Now()
	a.ipv4, a.ipv6, a.mac, a.areas, a.prio, a.lanID = h.ipv4, h.ipv6, mac, h.areas, prio, lan
	s.recordAreas(nsys, h.areas)
	seen := false
	for _, m := range h.macs {
		if bytes.Equal(m, c.ifc.MAC) {
			seen = true
		}
	}
	old := a.state
	if seen {
		a.state = adjUp
	} else {
		a.state = adjInit
	}
	if old != a.state {
		s.logAdj(c, a, old)
		if a.state == adjUp {
			a.since = time.Now()
			// help the new neighbor learn our LSPs; the DIS sends the CSNP
			cl := c.ls[level]
			for id, l := range s.lv[level].lsdb {
				if l.remaining() > 0 && sysOfLSP(id) == s.sys {
					cl.srm[id] = time.Time{}
				}
			}
		}
	}
	if (old == adjUp) != (a.state == adjUp) || a.state == adjUp && mtChanged {
		// even when the DIS stays: its pseudonode LSP lists the neighbors
		s.markDirty()
		s.markSPF()
		c.ls[level].csnpAt = time.Time{} // if we are the DIS: what the new neighbor lacks, or has for us
	}
	if old != a.state || changed {
		s.elect(c, level)
	}
}

func sysOfLSP(id lspID) sysID { var s sysID; copy(s[:], id[:6]); return s }

// elect runs the DIS election for a broadcast circuit and level.
func (s *ISIS) elect(c *isisCircuit, level int) {
	cl := c.ls[level]
	ups := c.upAdjs(level)
	oldLAN, oldDIS := cl.lanID, cl.dis
	if len(ups) == 0 {
		cl.dis, cl.lanID = false, [7]byte{}
	} else {
		best := (*isisAdj)(nil) // nil = ourselves
		bp, bm := c.prio, []byte(c.ifc.MAC)
		for _, a := range ups {
			if a.prio > bp || (a.prio == bp && bytes.Compare(a.mac, bm) > 0) {
				best, bp, bm = a, a.prio, a.mac
			}
		}
		switch {
		case best == nil:
			cl.dis = true
			cl.lanID = [7]byte(append(append([]byte(nil), s.sys[:]...), c.id))
		case [6]byte(best.lanID[:6]) == [6]byte(best.sys):
			cl.dis, cl.lanID = false, best.lanID
		default:
			return // the winner has not yet adopted the role
		}
	}
	if cl.lanID == oldLAN && cl.dis == oldDIS {
		return
	}
	s.log.Info("DIS elected", "if", c.ifc.Name, "level", level, "lan_id", isisNode(cl.lanID), "self", cl.dis)
	if cl.dis && !oldDIS {
		cl.csnpAt = time.Time{}
		cl.helloAt = time.Time{}
	}
	if oldDIS && !cl.dis || oldLAN != cl.lanID {
		s.lv[level].dirty = true
	}
	s.markDirty()
	s.markSPF()
}

// adjLost starts the repair of the routes through an adjacency that ends (igp_microloop.go).
func (s *ISIS) adjLost(c *isisCircuit, a *isisAdj) {
	if s.ctx != nil && s.ctx.Err() != nil {
		return
	}
	for _, h := range append(slices.Clone(a.ipv4), a.ipv6...) {
		s.hold.lost(PathKey{h, c.ifc.Index}, s.cfg.FastReroute.hold(), s.mrib, time.Now())
	}
}

// adjDown removes an adjacency and cleans up what depended on it.
func (s *ISIS) adjDown(c *isisCircuit, a *isisAdj) {
	for i, x := range c.adjs {
		if x == a {
			c.adjs = append(c.adjs[:i:i], c.adjs[i+1:]...)
			break
		}
	}
	if a.state == adjUp {
		s.adjLost(c, a)
		s.markDirty()
		s.markSPF()
	}
	for _, f := range a.bfdStop {
		f()
	}
	a.bfdStop = nil
	if !c.lan {
		c.ls = newCircuitLevels()
		return
	}
	if a.state == adjUp {
		s.elect(c, int(a.level))
	}
}
