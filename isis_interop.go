package main

import (
	"encoding/binary"
	"time"
)

// IS-IS details that matter with other implementations: metric limits (RFC 5305), what a
// narrow metric can carry, the size and ranges of sequence number PDUs (ISO 10589 7.3.15)
// and the refresh of this router's own LSPs.

const (
	isisMaxLinkMetric = 0xffffff   // a link not to be used for normal SPF (RFC 5305 section 3)
	isisMaxPathMetric = 0xfe000000 // a prefix with a higher metric is not used (RFC 5305 section 4)
)

// linkMetric is the metric of circuit c as the SPF reads it back from this router's own
// LSP: narrow TLVs carry at most 63, and with both styles the lower value counts.
func (s *ISIS) linkMetric(c *isisCircuit) uint32 {
	if s.style != "wide" {
		return min(s.circMetric(c), 63)
	}
	return s.circMetric(c)
}

func isisPathMetric(a, b uint32) uint32 {
	return uint32(min(uint64(a)+uint64(b), isisMaxPathMetric))
}

// nodeBefore orders two vertices at the same distance: pseudonodes first, because a LAN
// adds nothing to the distance of the routers on it, and those must not be settled before
// every equal-cost path to them is known.
func nodeBefore(a, b isisNode) bool {
	if pa, pb := a[6] != 0, b[6] != 0; pa != pb {
		return pa
	}
	return lessNode(a, b)
}

// snpEntries is how many LSP entries fit into one sequence number PDU on circuit c.
func (c *isisCircuit) snpEntries(hdr int, a *ISISAuth) int {
	mtu := 1492 // what every IS can receive
	if c.ifc.MTU > 3 {
		mtu = min(mtu, c.ifc.MTU-3)
	}
	room := mtu - hdr - a.tlvLen()
	n := room / (2 + 15*16) * 15
	if rest := room % (2 + 15*16); rest >= 18 {
		n += (rest - 2) / 16
	}
	return max(n, 1)
}

// next is the LSP ID that follows l.
func (l lspID) next() lspID {
	for i := len(l) - 1; i >= 0; i-- {
		l[i]++
		if l[i] != 0 {
			break
		}
	}
	return l
}

// refreshDue marks a level for origination when one of its own LSPs reaches the refresh
// age. An LSP keeps its age when an origination leaves its content alone, so the time of
// the last origination says nothing about it.
func (s *ISIS) refreshDue(lv *isisLevel, now time.Time) {
	for id, l := range lv.lsdb {
		if sysOfLSP(id) == s.sys && l.remaining() > 0 && now.Sub(l.at) >= s.lspRefresh() {
			lv.dirty = true
			return
		}
	}
}

// checkLSPSize warns, once per circuit, when an LSP does not fit it: it would be lost
// without a trace, and the neighbor would never learn the routes in it.
func (s *ISIS) checkLSPSize(c *isisCircuit, l *isisLSP) {
	if c.bigLSP || c.ifc.MTU <= 3 || len(l.raw) <= c.ifc.MTU-3 {
		return
	}
	c.bigLSP = true
	s.log.Warn("LSP is larger than the interface can send: set a lower lsp-mtu on the router that makes it",
		"if", c.ifc.Name, "lsp", l.id, "size", len(l.raw), "largest", c.ifc.MTU-3)
}

// isisJumboType is the Ethernet type of LLC frames that are too long for an 802.3 length
// (draft-ietf-isis-ext-eth). FRR and others send hellos that way on links with an MTU
// above 1500, because they pad them to the MTU.
const isisJumboType = 0x8870

// isisFrameLen is the length or type field of the frame that carries a PDU of n bytes.
func isisFrameLen(n int) uint16 {
	if n+3 > 1500 {
		return isisJumboType
	}
	return uint16(n + 3)
}

// isisFramePDU returns the IS-IS PDU in an Ethernet frame, or nil if it holds none.
func isisFramePDU(f []byte) []byte {
	if len(f) < 17+8 || f[14] != 0xfe || f[15] != 0xfe || f[16] != 0x03 || f[17] != 0x83 {
		return nil
	}
	n := int(binary.BigEndian.Uint16(f[12:14]))
	switch {
	case n == isisJumboType:
		return f[17:]
	case n >= 1536, n < 3+8:
		return nil
	}
	return f[17:min(14+n, len(f))]
}
