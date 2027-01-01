package main

// ============================================================================
// Live upgrade (live_upgrade.go): routing protocols other than BGP.
//
// OSPF, OSPFv3 and IS-IS restart gracefully (igp_gr.go), in the default table and, only
// here, in VRFs: a configured "nsf" exists for the default table alone. The default table's
// instances leave marker files; those in VRFs are listed in the handover, where a VRF's
// number, and so its kernel table, is known to be the same.
//
// Routes that a protocol redistributes come back one protocol after the other. Until all are
// back, the RIB offers the ones that the previous process redistributed (live_redist.go).
//
// The handover has all of it in one optional field. A version that does not know the field
// starts these protocols as after a stop.
// ============================================================================

import (
	"encoding/json"
	"log/slog"
	"net/netip"
	"sync"
	"time"
)

// liveIGPs is what the IGPs hand over.
type liveIGPs struct {
	Grace  []liveGrace                `json:"grace,omitempty"`  // instances in VRFs that restart gracefully
	Redist map[string][]liveRoute     `json:"redist,omitempty"` // by VRF, see live_redist.go
	State  map[string]json.RawMessage `json:"state,omitempty"`  // by unit: protocols that go on where they were (dv_live.go)
}

// liveGrace is an instance that has told its neighbors to wait.
type liveGrace struct {
	Proto string `json:"proto"`
	VRF   string `json:"vrf"`
	At    int64  `json:"at"`     // Unix seconds
	For   int    `json:"period"` // seconds
	// Shams are the sham links that were up, by their far end (ospf_sham.go): they return
	// with the VPN's routes, which come after the interfaces.
	Shams []netip.Addr `json:"shams,omitempty"`
}

var liveIGP struct {
	sync.Mutex
	h *liveIGPs // taken over
}

// setLiveIGPs is called by the new process, with nil when nothing was handed over.
func setLiveIGPs(h *liveIGPs) {
	if h == nil {
		h = &liveIGPs{}
	}
	liveIGP.Lock()
	liveIGP.h = h
	liveIGP.Unlock()
	setLiveStates(h.State)
}

// igpHandOver is the old process's side. The IGPs of the default table, and with them those
// in VRFs, have been told before (igpGracefulStop); grace is what that returned.
func (r *Router) igpHandOver(grace []liveGrace) *liveIGPs {
	return &liveIGPs{Grace: grace, State: r.statesHandOver(), Redist: r.redistHandOver()}
}

// eachVRFGrace calls stop for each OSPF and IS-IS instance in a VRF.
func (r *Router) eachVRFGrace(c *Config, stop func(vrf, proto string, gr *OSPFGRConfig, send func(time.Duration, uint8, time.Duration) int)) {
	for _, in := range c.igpInstances() {
		h := r.vrfIGPs[in.VRF]
		if in.VRF == "" || h == nil {
			continue
		}
		if in.OSPF != nil && h.ospf != nil {
			stop(in.VRF, "ospf", in.OSPF.GR, h.ospf.graceStop)
		}
		if in.OSPF6 != nil && h.ospf6 != nil {
			stop(in.VRF, "ospf6", in.OSPF6.GR, h.ospf6.graceStop)
		}
		if in.OSPF6v4 != nil && h.ospf6v4 != nil {
			stop(in.VRF, ospf6IPv4, in.OSPF6v4.GR, h.ospf6v4.graceStop)
		}
		if in.ISIS != nil && h.isis != nil {
			stop(in.VRF, "isis", in.ISIS.GR, h.isis.graceStop)
		}
	}
}

// upShams are the far ends of the sham links that are up with a neighbor.
func (r *Router) upShams(vrf, proto string) (out []netip.Addr) {
	h := r.vrfIGPs[vrf]
	if h == nil {
		return nil
	}
	switch o6 := map[string]*OSPF6{"ospf6": h.ospf6, ospf6IPv4: h.ospf6v4}[proto]; {
	case proto == "ospf" && h.ospf != nil:
		h.ospf.mu.Lock()
		defer h.ospf.mu.Unlock()
		for _, l := range h.ospf.sham.links {
			if l.v4 != nil && l.v4.hasFull() {
				out = append(out, l.dst)
			}
		}
	case o6 != nil:
		o6.mu.Lock()
		defer o6.mu.Unlock()
		for _, l := range o6.sham.links {
			if l.v6 != nil && len(l.v6.fullNbrs()) > 0 {
				out = append(out, l.dst)
			}
		}
	}
	return out
}

// shamsAway reports whether a sham link that was up before the restart is still missing.
func (s *shamLinks) away(before []netip.Addr) bool {
	for _, l := range s.links {
		for _, a := range before {
			if l.dst == a && !(l.v4 != nil && l.v4.hasFull()) && !(l.v6 != nil && len(l.v6.fullNbrs()) > 0) {
				return true
			}
		}
	}
	return false
}

// liveGRPrepare makes the restarts of the instances in VRFs ready to be taken, after
// igpGRPrepare has done so for the default table.
func liveGRPrepare(c *Config, kernel func(table uint32) func(proto string) ([]grKey, error), del func(proto string) func(grKey) error) {
	liveStatesPrepare(c, kernel, del) // dv_live.go
	liveIGP.Lock()
	var gs []liveGrace
	if liveIGP.h != nil {
		gs, liveIGP.h.Grace = liveIGP.h.Grace, nil
	}
	liveIGP.Unlock()
	by := map[string]map[string]igpMark{}
	now := time.Now()
	for _, g := range gs {
		if c.vrfConf(g.VRF) == nil {
			continue // its table is gone with it
		}
		until := time.Unix(g.At, 0).Add(time.Duration(g.For) * time.Second)
		if by[g.VRF] == nil {
			by[g.VRF] = map[string]igpMark{}
		}
		by[g.VRF][g.Proto] = igpMark{until: until, late: !until.After(now), shams: g.Shams}
	}
	igpBootsMu.Lock()
	defer igpBootsMu.Unlock()
	for _, vrf := range sortedKeys(by) {
		igpBootsFor(vrf, by[vrf], kernel(c.vrfTable(vrf)), del)
	}
}

// ---- until when the RIBs offer old routes

// liveRedistMax ends the wait for the protocols that routes are redistributed from: a BGP
// neighbor that never returns must not keep them for ever.
var liveRedistMax = 4 * time.Minute

// liveRedistEnd withdraws the routes of the previous process from redistribution, once
// every protocol has its own again.
func (r *Router) liveRedistEnd() {
	quiet, start := 0, time.Now()
	for quiet < 4 {
		select {
		case <-r.ctx.Done():
			return
		case <-time.After(time.Second):
		}
		if igpRestarting() || r.gr.waits() {
			quiet = 0
		} else {
			quiet++
		}
		if time.Since(start) > liveRedistMax {
			break
		}
	}
	n := 0
	for _, m := range r.ribs() {
		n += m.dropHeld()
	}
	if n > 0 {
		slog.Info("live upgrade: redistributed routes that did not come back are withdrawn", "routes", n)
	}
}
