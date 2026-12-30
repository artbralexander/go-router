package main

import (
	"encoding/binary"
	"time"
)

// OSPF graceful restart, helper side (RFC 3623). A neighbor that is about to restart
// floods a Grace-LSA (link-local opaque type 3) naming a grace period. While the period
// runs we keep the adjacency in our router LSA and keep our routes, although the
// neighbor stops sending hellos. Helper mode ends when the Grace-LSA is flushed or its
// period runs out, whichever comes first.
//
// The restarting side is not implemented: a reload of this router tears its adjacencies
// down and re-forms them (the data plane keeps forwarding on the kernel routes).

const (
	graceOpaqueID  = 3 << 24 // opaque type 3 with instance 0
	graceTLVPeriod = 1
)

func validLSAType(t uint8) bool {
	return (t >= lsaRouter && t <= lsaNSSA && t != 6) || isOpaque(t)
}

// full reports whether the neighbor counts as fully adjacent for our LSAs.
func (n *ospfNbr) full() bool { return n.state == nbrFull || n.helper }

// grace4 reads the grace period (seconds) from a Grace-LSA body.
func gracePeriod(body []byte) (uint32, bool) {
	for len(body) >= 4 {
		t, l := binary.BigEndian.Uint16(body), int(binary.BigEndian.Uint16(body[2:]))
		if 4+l > len(body) {
			return 0, false
		}
		if t == graceTLVPeriod && l == 4 {
			return binary.BigEndian.Uint32(body[4:]), true
		}
		body = body[4+(l+3)&^3:]
	}
	return 0, false
}

// graceReason reads the restart reason TLV (type 2): 0 unknown, 1 software restart,
// 2 reload or upgrade, 3 switch to a redundant processor.
func graceReason(body []byte) uint8 {
	for len(body) >= 4 {
		t, l := binary.BigEndian.Uint16(body), int(binary.BigEndian.Uint16(body[2:]))
		if 4+l > len(body) || 4+(l+3)&^3 > len(body) && 4+l != len(body) {
			return 0
		}
		if t == 2 && l == 1 {
			return body[4]
		}
		body = body[min(4+(l+3)&^3, len(body)):]
	}
	return 0
}

// graceReceived handles a link-local opaque LSA from neighbor n. Caller holds mu.
// The LSA is about the link, so about its adjacencies in all areas (ospf_multiarea.go):
// the copy that comes over the second one is a duplicate, which nobody looks at.
func (o *OSPF) graceReceived(n *ospfNbr, l *ospfLSA) {
	o.graceFor(n, l)
	p := n.ifc
	if p.parent != nil {
		p = p.parent
	}
	for _, i := range append([]*ospfIface{p}, p.multis...) {
		if x := i.nbrs[n.addr]; x != nil && x != n && x.rid == n.rid {
			o.graceFor(x, l)
		}
	}
}

func (o *OSPF) graceFor(n *ospfNbr, l *ospfLSA) {
	if l.ID != graceOpaqueID || l.Adv != n.rid {
		return
	}
	if l.Age() == maxAge {
		if n.helper {
			o.exitHelper(n, "grace LSA flushed")
		}
		return
	}
	period, ok := gracePeriod(l.body())
	if !ok || !o.cfg.GR.helps(o.cfg.GRHelperDisable, n.rid, graceReason(l.body()), period) || n.state != nbrFull {
		return
	}
	left := time.Duration(period)*time.Second - time.Duration(l.Age())*time.Second
	if left <= 0 {
		return
	}
	if !n.helper {
		o.log.Info("graceful restart: helping neighbor", "nbr", u32ToAddr(n.rid), "period", left.Round(time.Second))
	}
	n.helper, n.helperUntil = true, time.Now().Add(left)
}

// exitHelper ends helper mode for n. Caller holds mu.
func (o *OSPF) exitHelper(n *ospfNbr, why string) {
	if !n.helper {
		return
	}
	n.helper = false
	o.log.Info("graceful restart: helper mode ended", "nbr", u32ToAddr(n.rid), "why", why)
	o.dirty, o.spfDirty = true, true
}

// ---- OSPFv3 (RFC 5187): the Grace-LSA has type 0x000B and the same TLVs.

func (n *ospf6Nbr) full() bool { return n.state == nbrFull || n.helper }

// graceReceived6 handles a Grace-LSA from neighbor n. Caller holds mu.
func (o *OSPF6) graceReceived6(n *ospf6Nbr, l *lsa6) {
	if l.Adv != n.rid {
		return
	}
	if l.Age() == ospf6MaxLSAAge {
		o.exitHelper6(n, "grace LSA flushed")
		return
	}
	period, ok := gracePeriod(l.body())
	if !ok || !o.cfg.GR.helps(o.cfg.GRHelperDisable, n.rid, graceReason(l.body()), period) || n.state != nbrFull {
		return
	}
	left := time.Duration(period)*time.Second - time.Duration(l.Age())*time.Second
	if left <= 0 {
		return
	}
	if !n.helper {
		o.log.Info("graceful restart: helping neighbor", "nbr", u32ToAddr(n.rid), "period", left.Round(time.Second))
	}
	n.helper, n.helperUntil = true, time.Now().Add(left)
}

func (o *OSPF6) exitHelper6(n *ospf6Nbr, why string) {
	if !n.helper {
		return
	}
	n.helper = false
	o.log.Info("graceful restart: helper mode ended", "nbr", u32ToAddr(n.rid), "why", why)
	o.dirty, o.spfDirty = true, true
}
