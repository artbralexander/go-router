package main

import (
	"context"
	"net/netip"
	"slices"
	"time"
)

// ============================================================================
// Prefix delegation through the DHCPv6 relay agent, as on IOS: the agent reads the
// IA_PDs of the servers' Reply messages it relays, and routes each delegated prefix
// through the requesting router (the client's link-local address, or a relay agent
// further down) on the interface it serves, in that interface's VRF. The route goes
// when the prefix's valid lifetime ends, when the server withdraws it (lifetime 0),
// when the client releases or declines it, and when the agent stops.
// ============================================================================

// RelayPDBinding is a prefix delegated through the relay agent.
type RelayPDBinding struct {
	Prefix    netip.Prefix `json:"prefix"`
	Via       netip.Addr   `json:"via"`
	Interface string       `json:"interface"`
	VRF       string       `json:"vrf,omitempty"`
	Expires   time.Time    `json:"expires"`
}

func (r *dhcpRelay) setRoute(b RelayPDBinding, add bool) {
	if r.route != nil {
		r.route(b.VRF, b.Prefix, b.Via, b.Interface, add)
	}
}

// learnPD follows the delegations in a message relayed to a client (or to a relay
// agent further down, whose Relay-reply holds it).
func (r *dhcpRelay) learnPD(ifname string, peer netip.Addr, msg []byte, now time.Time) {
	if len(msg) > 0 && msg[0] == dh6RelayRepl {
		_, inner, err := parseDH6RelayChain(msg, dh6RelayRepl)
		if err != nil {
			return
		}
		msg = inner
	}
	m, err := parseDH6(msg)
	if err != nil || m.Type != dh6Reply || !peer.IsValid() {
		return
	}
	vrf := r.vrfOf(ifname)
	for _, o := range m.Opts {
		if o.Code != o6IAPD {
			continue
		}
		grants, err := dh6PDGrants(o.Data)
		if err != nil {
			continue
		}
		for _, g := range grants {
			r.mu.Lock()
			old, had := r.pd[g.prefix]
			if g.valid == 0 {
				if had {
					delete(r.pd, g.prefix)
					r.setRoute(old, false)
					r.counters["pd-withdrawn6"]++
				}
				r.mu.Unlock()
				continue
			}
			b := RelayPDBinding{Prefix: g.prefix, Via: peer, Interface: ifname, VRF: vrf, Expires: now.Add(time.Duration(g.valid) * time.Second)}
			r.pd[g.prefix] = b
			if had && (old.Via != b.Via || old.Interface != b.Interface || old.VRF != b.VRF) {
				r.setRoute(old, false)
			}
			if !had || old.Via != b.Via || old.Interface != b.Interface || old.VRF != b.VRF {
				r.setRoute(b, true)
				r.counters["pd-routes6"]++
			}
			r.mu.Unlock()
		}
	}
}

// releasedPD removes the routes of the prefixes a client releases or declines.
func (r *dhcpRelay) releasedPD(msg []byte, from netip.Addr) {
	m, err := parseDH6(msg)
	if err != nil {
		return
	}
	from = from.WithZone("") // as the Relay-reply names it
	for _, o := range m.Opts {
		if o.Code != o6IAPD {
			continue
		}
		req, err := parseDH6PDReq(o.Data)
		if err != nil {
			continue
		}
		r.mu.Lock()
		for _, h := range req.hints {
			if b, ok := r.pd[h]; ok && b.Via == from {
				delete(r.pd, h)
				r.setRoute(b, false)
				r.counters["pd-released6"]++
			}
		}
		r.mu.Unlock()
	}
}

func (r *dhcpRelay) expirePD(now time.Time) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for p, b := range r.pd {
		if !b.Expires.After(now) {
			delete(r.pd, p)
			r.setRoute(b, false)
			r.counters["pd-expired6"]++
		}
	}
}

func (r *dhcpRelay) expirePDLoop(ctx context.Context) {
	t := time.NewTicker(5 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-t.C:
			r.expirePD(now)
		}
	}
}

func (r *dhcpRelay) dropAllPD() {
	r.mu.Lock()
	defer r.mu.Unlock()
	for p, b := range r.pd {
		delete(r.pd, p)
		r.setRoute(b, false)
	}
}

func (r *dhcpRelay) pdBindings() []RelayPDBinding {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := []RelayPDBinding{}
	for _, b := range r.pd {
		out = append(out, b)
	}
	slices.SortFunc(out, func(a, b RelayPDBinding) int { return a.Prefix.Addr().Compare(b.Prefix.Addr()) })
	return out
}
