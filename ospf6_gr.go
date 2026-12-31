package main

import (
	"encoding/binary"
	"net/netip"
	"slices"
	"time"
)

// OSPFv3 graceful restart, restarting side (RFC 5187), and the helper's strict LSA
// checking. It works as OSPFv2's (ospf_gr.go): grace LSAs (type 0x000B, link-local,
// Link State ID the interface ID, period and reason TLVs) before a planned stop, then a
// frozen instance that re-forms its adjacencies and ends the restart once every
// adjacency of its pre-restart router LSA is full again.

func (o *OSPF6) grBegin() {
	if o.vrf != "" { // the boot marker is the default instance's (igp_vrf.go)
		return
	}
	o.gr.begin(igpGRTakeBoot(o.name()), o.log)
}

func (o *OSPF6) graceKey(i *ospf6Iface) lsa6Key {
	return lsa6Key{Type: lsa6Grace, ID: i.id, Adv: o.rid, Scope: i.id}
}

// graceStop floods grace LSAs before a planned stop and waits up to wait for the
// acknowledgements.
func (o *OSPF6) graceStop(period time.Duration, reason uint8, wait time.Duration) int {
	o.mu.Lock()
	sent := 0
	for _, i := range o.ifaces {
		if i.passive || i.conn == nil {
			continue
		}
		k := o.graceKey(i)
		delete(o.lastOrig, k)
		if o.originate(k, graceBody(period, reason, netip.Addr{})) {
			sent++
		}
	}
	o.gr.stopping = true
	o.mu.Unlock()
	o.log.Info("graceful restart: grace LSAs sent", "interfaces", sent, "grace_period", period, "reason", graceReasonName(reason))
	deadline := time.Now().Add(wait)
	next := time.Now().Add(250 * time.Millisecond)
	for time.Now().Before(deadline) {
		o.mu.Lock()
		waiting := 0
		resend := time.Now().After(next)
		for _, i := range o.ifaces {
			k := o.graceKey(i)
			for _, n := range i.nbrs {
				if l, ok := n.rxmt[k]; ok && n.state >= nbrExchange {
					waiting++
					if resend {
						o.sendLSU(i, n.addr, []*lsa6{l})
					}
				}
			}
		}
		o.mu.Unlock()
		if waiting == 0 {
			break
		}
		if resend {
			next = time.Now().Add(250 * time.Millisecond)
		}
		time.Sleep(20 * time.Millisecond)
	}
	return sent
}

func (o *OSPF6) grTick(now time.Time) {
	if !o.gr.restarting {
		return
	}
	if now.After(o.gr.until) {
		o.grExit("grace period expired")
		return
	}
	if why := o.grInconsistent(); why != "" {
		o.grExit(why)
		return
	}
	if !o.asking && o.grReformed(now) { // an interface that is only not open yet is not gone
		o.grExit("adjacencies re-formed")
	}
}

func (o *OSPF6) grNbr(rid uint32) *ospf6Nbr {
	for _, i := range o.ifaces {
		if n := i.nbrs[rid]; n != nil {
			return n
		}
	}
	return nil
}

func (o *OSPF6) ifaceByID(id uint32) *ospf6Iface {
	for _, i := range o.ifaces {
		if i.id == id {
			return i
		}
	}
	return nil
}

// grReformed: every adjacency of the pre-restart router LSAs is full again.
func (o *OSPF6) grReformed(now time.Time) bool {
	if o.anyExchanging() || o.grLinkWaits(now) {
		return false
	}
	for _, a := range o.areaList() {
		var active []*ospf6Iface
		for _, i := range a.ifaces {
			if !i.passive {
				active = append(active, i)
			}
		}
		if len(active) == 0 {
			continue
		}
		pre := o.view()[lsa6Key{lsa6Router, 0, o.rid, a.id}]
		if pre == nil || pre.Age() == ospf6MaxLSAAge {
			nbrs := 0
			for _, i := range active {
				for _, n := range i.nbrs {
					if n.state < nbrTwoWay || !o.shouldAdj(n) {
						continue
					}
					nbrs++
					if n.state != nbrFull {
						return false
					}
				}
				if i.state == "Waiting" {
					return false
				}
			}
			if nbrs == 0 && now.Sub(o.gr.started) < o.deadFor(active[0]) {
				return false
			}
			continue
		}
		_, _, links := decodeRouter6LSA(pre.body())
		for _, ln := range links {
			if lost, _ := o.grLinkGone(ln.IfaceID, now); lost {
				continue // its link went away during the restart (igp_linkdown.go)
			}
			switch ln.Type {
			case linkP2P:
				if n := o.grNbr(ln.NbrRouterID); n == nil || n.state != nbrFull {
					return false
				}
			case linkTransit:
				i := o.ifaceByID(ln.IfaceID)
				if i == nil {
					continue
				}
				if i.state == "Waiting" {
					return false
				}
				for _, n := range i.nbrs {
					if n.state >= nbrTwoWay && o.shouldAdj(n) && n.state != nbrFull {
						return false
					}
				}
				if i.dr != o.rid {
					if n := i.nbrs[i.dr]; n == nil || n.state != nbrFull {
						return false
					}
				} else if !o.grAttached(i) {
					return false
				}
			}
		}
	}
	return true
}

// grAttached is OSPFv2's (ospf_gr.go).
func (o *OSPF6) grAttached(i *ospf6Iface) bool {
	pre := o.view()[lsa6Key{lsa6Network, i.id, o.rid, i.area}]
	if pre == nil || pre.Age() == ospf6MaxLSAAge || len(pre.body()) < 4 {
		return true
	}
	for b := pre.body()[4:]; len(b) >= 4; b = b[4:] {
		rid := binary.BigEndian.Uint32(b)
		if n := i.nbrs[rid]; rid != o.rid && (n == nil || n.state != nbrFull) {
			return false
		}
	}
	return true
}

// grInconsistent: a full neighbour's LSA no longer lists this router.
func (o *OSPF6) grInconsistent() string {
	for _, a := range o.areaList() {
		pre := o.view()[lsa6Key{lsa6Router, 0, o.rid, a.id}]
		if pre == nil {
			continue
		}
		_, _, links := decodeRouter6LSA(pre.body())
		for _, ln := range links {
			switch ln.Type {
			case linkP2P:
				n := o.grNbr(ln.NbrRouterID)
				if n == nil || n.state != nbrFull {
					continue
				}
				theirs := o.view()[lsa6Key{lsa6Router, 0, n.rid, a.id}]
				if theirs == nil {
					continue
				}
				_, _, tl := decodeRouter6LSA(theirs.body())
				if !slices.ContainsFunc(tl, func(x router6Link) bool { return x.NbrRouterID == o.rid }) {
					return "router LSA of " + u32ToAddr(n.rid).String() + " lacks this router"
				}
			case linkTransit:
				i := o.ifaceByID(ln.IfaceID)
				if i == nil || i.dr == 0 || i.dr == o.rid {
					continue
				}
				n := i.nbrs[i.dr]
				if n == nil || n.state != nbrFull {
					continue
				}
				nl := o.view()[lsa6Key{lsa6Network, n.ifID, n.rid, a.id}]
				if nl == nil || nl.Age() == ospf6MaxLSAAge || len(nl.body()) < 4 {
					continue
				}
				found := false
				for b := nl.body()[4:]; len(b) >= 4; b = b[4:] {
					if binary.BigEndian.Uint32(b) == o.rid {
						found = true
					}
				}
				if !found {
					return "network LSA of " + u32ToAddr(n.rid).String() + " lacks this router"
				}
			}
		}
	}
	return ""
}

func (o *OSPF6) grExit(reason string) {
	o.gr.restarting = false
	for k, l := range o.lsdb {
		if k.Type == lsa6Grace && k.Adv == o.rid && l.Age() < ospf6MaxLSAAge {
			o.flush(k)
		}
	}
	if o.cfg.ExtendedOnly && o.flexOn() != nil {
		o.spf() // the LSAs that replace those from before the restart have the algorithms' SIDs in them
	}
	o.originateAll()
	o.spfDirty = false
	o.spf()
	o.gr.restarting = true
	o.gr.end(reason, o.log)
}

// grHello: take the DR and BDR the neighbours report (RFC 5187, as RFC 3623 2.2).
func (o *OSPF6) grHello(i *ospf6Iface, hp *ospf6Hello) {
	if !o.gr.restarting || i.noDR() || i.state != "Waiting" || hp.DR == 0 {
		return
	}
	i.dr, i.bdr = hp.DR, hp.BDR
	o.elect(i)
}

func (o *OSPF6) grLSAChanged(l *lsa6) {
	if !o.cfg.GR.strict() || l.Type == lsa6Grace {
		return
	}
	for _, i := range o.ifaces {
		for _, n := range i.nbrs {
			if n.helper && l.Adv != n.rid && i.floodsInto(l.lsa6Key) {
				o.exitHelper6(n, "topology change (strict LSA checking)")
			}
		}
	}
}

func (o *OSPF6) grStatus() *IGPGRStatus {
	helping := 0
	for _, i := range o.ifaces {
		for _, n := range i.nbrs {
			if n.helper {
				helping++
			}
		}
	}
	return o.gr.status(o.cfg.GR, o.cfg.GRHelperDisable, helping)
}

func (o *OSPF6) grShutdown() { o.gr.abandon() }
