package main

import (
	"encoding/binary"
	"net/netip"
	"slices"
	"time"
)

// OSPFv2 graceful restart, restarting side (RFC 3623 section 2), and the helper's
// strict LSA checking (section 3.2). The helper itself is in ospf_grace.go; the
// shared mechanism (markers, kept kernel routes, sweep) in igp_gr.go.
//
// Graceful stop: graceStop floods a grace LSA on every interface, waits briefly for
// the acknowledgements and freezes the instance (no LSA, no SPF), so that tearing it
// down changes nothing the neighbours see. The kernel keeps the OSPF routes.
//
// Restart: the new instance sends hellos and re-forms its adjacencies, takes the
// DR and BDR its neighbours report instead of electing anew, accepts the copies of its
// own LSAs the neighbours send without flushing or re-originating them, and neither
// originates LSAs nor runs SPF (so it neither disturbs the neighbours nor touches the
// kernel). The restart ends when every adjacency of its pre-restart router LSA (the
// copy the neighbours gave back) is full again, when a neighbour's LSA no longer lists
// it (the helper gave up), or when the grace period ends. It then originates its LSAs,
// flushes its grace LSAs, runs SPF (which writes the routes again) and sweeps the
// kernel routes of the previous process that it did not write.

// grBegin picks up a restart found at startup. Caller holds mu.
func (o *OSPF) grBegin() {
	if o.vrf != "" { // the boot marker is the default instance's (igp_vrf.go)
		return
	}
	o.gr.begin(igpGRTakeBoot("ospf"), o.log)
}

// graceKey is the key of our grace LSA on interface i.
func (o *OSPF) graceKey(i *ospfIface) lsaKey {
	return lsaKey{Type: lsaOpaqueLink, ID: graceOpaqueID, Adv: o.rid, Area: uint32(i.ifc.Index)}
}

// graceStop floods grace LSAs before a planned stop and waits up to wait for the
// neighbours to acknowledge them. It returns the number of interfaces it sent on.
func (o *OSPF) graceStop(period time.Duration, reason uint8, wait time.Duration) int {
	o.mu.Lock()
	sent := 0
	for _, i := range o.ifaces {
		if i.passive || i.virt != nil || i.conn == nil {
			continue
		}
		var addr netip.Addr
		if !i.p2p {
			addr = i.ifc.Addr // RFC 3623 appendix A: required on broadcast and NBMA networks
		}
		k := o.graceKey(i)
		delete(o.lastOrig, k)
		if o.originateOpts(k, i.ar.options()|optO, graceBody(period, reason, addr)) {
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
						o.sendLSU(i, n.addr, []*ospfLSA{l})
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

// grTick checks whether the restart is over. Caller holds mu.
func (o *OSPF) grTick(now time.Time) {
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

// grNbr finds a neighbour in an area by router ID.
func (a *ospfArea) grNbr(rid uint32) *ospfNbr {
	for _, i := range a.ifaces {
		for _, n := range i.nbrs {
			if n.rid == rid {
				return n
			}
		}
	}
	return nil
}

// grReformed reports whether every adjacency of the pre-restart router LSAs is full
// again. Caller holds mu.
func (o *OSPF) grReformed(now time.Time) bool {
	if o.anyExchanging() {
		return false
	}
	for _, a := range o.areas {
		var active []*ospfIface
		for _, i := range a.ifaces {
			if !i.passive && i.virt == nil {
				active = append(active, i)
			}
		}
		if len(active) == 0 {
			continue
		}
		pre := o.lsdb[lsaKey{lsaRouter, o.rid, o.rid, a.id}]
		if pre == nil || pre.Age() == maxAge {
			// no neighbour gave our router LSA back: done once every neighbour we
			// form an adjacency with is full, or after a dead interval without any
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
		_, links := decodeRouterLSA(pre.body())
		for _, ln := range links {
			if lost, wait := o.grLinkGone(ln.Data, now); wait {
				return false
			} else if lost && ln.Type != linkStub {
				continue // its link went away during the restart (igp_linkdown.go)
			}
			switch ln.Type {
			case linkP2P:
				if n := a.grNbr(ln.ID); n == nil || n.state != nbrFull {
					return false
				}
			case linkTransit:
				i := o.ifaceByAddr(ln.Data)
				if i == nil {
					continue // the interface is gone: nothing to wait for
				}
				if i.state == "Waiting" {
					return false
				}
				for _, n := range i.nbrs {
					if n.state >= nbrTwoWay && o.shouldAdj(n) && n.state != nbrFull {
						return false
					}
				}
				if i.dr != i.ifc.Addr {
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

// grAttached: as the DR of i, every router of the network LSA from before the restart is
// fully adjacent again (RFC 3623 2.2). Without one that has not been heard yet, the new
// network LSA would cut it off, and its routes would be deleted here.
func (o *OSPF) grAttached(i *ospfIface) bool {
	pre := o.lsdb[lsaKey{lsaNetwork, addrToU32(i.ifc.Addr), o.rid, i.area}]
	if pre == nil || pre.Age() == maxAge || len(pre.body()) < 4 {
		return true
	}
	for b := pre.body()[4:]; len(b) >= 4; b = b[4:] {
		rid := binary.BigEndian.Uint32(b)
		full := rid == o.rid
		for _, n := range i.nbrs {
			full = full || n.rid == rid && n.state == nbrFull
		}
		if !full {
			return false
		}
	}
	return true
}

func (o *OSPF) ifaceByAddr(a uint32) *ospfIface {
	for _, i := range o.ifaces {
		if !i.virtual() && addrToU32(i.ifc.Addr) == a {
			return i
		}
	}
	return nil
}

// grInconsistent finds a full neighbour whose LSA no longer lists this router,
// although the pre-restart router LSA had an adjacency with it: the helper ended
// helper mode, so waiting longer only delays the new routes (RFC 3623 2.2).
// Caller holds mu.
func (o *OSPF) grInconsistent() string {
	for _, a := range o.areas {
		pre := o.lsdb[lsaKey{lsaRouter, o.rid, o.rid, a.id}]
		if pre == nil {
			continue
		}
		_, links := decodeRouterLSA(pre.body())
		for _, ln := range links {
			switch ln.Type {
			case linkP2P:
				n := a.grNbr(ln.ID)
				if n == nil || n.state != nbrFull {
					continue
				}
				theirs := o.lsdb[lsaKey{lsaRouter, n.rid, n.rid, a.id}]
				if theirs == nil {
					continue
				}
				_, tl := decodeRouterLSA(theirs.body())
				if !slices.ContainsFunc(tl, func(x routerLink) bool {
					return x.ID == o.rid && (x.Type == linkP2P || x.Type == linkVirtual)
				}) {
					return "router LSA of " + u32ToAddr(n.rid).String() + " lacks this router"
				}
			case linkTransit:
				i := o.ifaceByAddr(ln.Data)
				if i == nil || !i.dr.IsValid() || i.dr == i.ifc.Addr {
					continue
				}
				n := i.nbrs[i.dr]
				if n == nil || n.state != nbrFull {
					continue
				}
				nl := o.lsdb[lsaKey{lsaNetwork, addrToU32(i.dr), n.rid, a.id}]
				if nl == nil || nl.Age() == maxAge || len(nl.body()) < 4 {
					continue
				}
				found := false
				for b := nl.body()[4:]; len(b) >= 4; b = b[4:] {
					if binary.BigEndian.Uint32(b) == o.rid {
						found = true
					}
				}
				if !found {
					return "network LSA of " + i.dr.String() + " lacks this router"
				}
			}
		}
	}
	return ""
}

// grExit ends the restart: our LSAs, SPF and the routes, then the sweep. Caller holds mu.
func (o *OSPF) grExit(reason string) {
	o.gr.restarting = false // lets originateAll and spf run
	for k, l := range o.lsdb {
		if k.Type == lsaOpaqueLink && k.ID == graceOpaqueID && k.Adv == o.rid && l.Age() < maxAge {
			o.flushLSA(k, l)
		}
	}
	o.originateAll()
	o.spfDirty = false
	o.spf()
	o.gr.restarting = true // for end
	o.gr.end(reason, o.log)
}

// flushLSA floods l with MaxAge (premature aging). Caller holds mu.
func (o *OSPF) flushLSA(k lsaKey, l *ospfLSA) {
	f := buildLSA(k, l.Options, l.Seq, l.body())
	f.baseAge = maxAge
	binary.BigEndian.PutUint16(f.raw[0:], maxAge)
	o.lsdb[k] = f
	delete(o.own, k)
	o.flood(f, nil)
}

// grHello: a restarting router takes the DR and BDR its neighbours report rather
// than electing anew, so the segment's network LSA does not change (RFC 3623 2.2).
// Caller holds mu.
func (o *OSPF) grHello(i *ospfIface, hp *ospfHelloPkt) {
	if !o.gr.restarting || i.noDR() || i.state != "Waiting" || !hp.DR.IsValid() || hp.DR.IsUnspecified() {
		return
	}
	i.dr, i.bdr = hp.DR, netip.Addr{}
	if hp.BDR.IsValid() && !hp.BDR.IsUnspecified() {
		i.bdr = hp.BDR
	}
	o.elect(i)
}

// grLSAChanged ends helper mode with strict LSA checking when an LSA that floods to a
// helped neighbour changed (RFC 3623 3.2). Caller holds mu.
func (o *OSPF) grLSAChanged(l *ospfLSA) {
	if !o.cfg.GR.strict() || isOpaque(l.Type) {
		return
	}
	for _, i := range o.ifaces {
		for _, n := range i.nbrs {
			if n.helper && l.Adv != n.rid && i.floodsInto(l.lsaKey) {
				o.exitHelper(n, "topology change (strict LSA checking)")
			}
		}
	}
}

// grStatus is the graceful restart part of Status. Caller holds mu.
func (o *OSPF) grStatus() *IGPGRStatus {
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

// grShutdown ends a restart in progress when the instance stops. Caller holds mu.
func (o *OSPF) grShutdown() { o.gr.abandon() }
