package main

import (
	"encoding/json"
	"fmt"
	"maps"
	"net/netip"
	"reflect"
	"slices"
)

// Incremental BGP configuration: neighbors, networks, redistribution, aggregates,
// policy and path selection change on a running speaker. What identifies the speaker
// or its listener needs a new instance.

// jsonEqual compares two configuration values as they would be written.
func jsonEqual(a, b any) bool {
	x, _ := json.Marshal(a)
	y, _ := json.Marshal(b)
	return string(x) == string(y)
}

// bgpFixed is the part of a BGP configuration that cannot change in place.
func bgpFixed(c *BGPConfig) string {
	x := *c
	x.Neighbors, x.PeerGroups, x.Networks, x.MulticastNetworks = nil, nil, nil, nil
	x.NetworkRouteMap, x.RedistRouteMap, x.Redistribute, x.Aggregates = nil, nil, nil, nil
	x.HoldTime, x.ConnectRetry, x.MaximumPathsEBGP, x.MaximumPathsIBGP = 0, 0, 0, 0
	x.AlwaysCompareMED, x.DeterministicMED, x.ASPathIgnore = false, false, false
	x.ASPathMultipathRelax, x.CompareRouterID, x.MEDMissingAsWorst = false, false, false
	x.Distance = nil                 // updated in place (bgp_qol.go)
	x.GracefulShutdown = false       // updated in place (bgp_gshut.go)
	x.NoRTFilter = false             // updated in place, with a route refresh (bgp_labels.go)
	x.NoFastExternalFallover = false // read at each link event (bgp_fallover.go)
	x.SelectDeferTime = 0            // read at startup only (bgp_grrestart.go)
	// caches come and go in place (bgp_rpki_multi.go)
	x.RPKICache, x.RPKIServers = "", nil
	x.ASPAValidate, x.ASPARejectInvalid = false, false // aspa.go
	// resolved into each neighbor's families (bgp_af.go)
	x.DefaultIPv4Unicast = nil
	x.SessionTemplates, x.PolicyTemplates = nil, nil                                                      // resolved into each neighbor (bgp_template.go)
	x.AFOptions, x.Backdoor, x.SuppressFIBPending, x.AIGPIgnore, x.SlowPeer = nil, nil, false, false, nil // extrasChanged
	b, _ := json.Marshal(&x)
	return string(b)
}

func bgpRestartReason(old, new *BGPConfig) string {
	a, b := bgpFixed(old), bgpFixed(new)
	if a == b {
		return ""
	}
	return "changed: " + changedPaths(a, b)
}

// neighborPolicy clears the settings that only need routes to be evaluated again.
func neighborPolicy(n NeighborConfig) NeighborConfig {
	n.RouteMapIn, n.RouteMapOut, n.PrefixListIn, n.PrefixListOut = "", "", "", ""
	n.FilterListIn, n.FilterListOut = "", "" // bgp_filterlist.go
	n.AFPolicy = nil                         // bgp_afpolicy.go
	n.NoSendCommunity, n.Weight, n.SoftReconfigIn = nil, 0, false
	n.AdvertiseMap, n.ConditionMap, n.ConditionType = "", "", ""
	n.Description, n.V6Only = "", false
	n.ShutdownMessage = ""                     // bgp_shutdown_msg.go: only sent when the neighbor goes down
	n.InheritSession, n.InheritPolicy = "", "" // what they bring is compared (bgp_template.go)
	n.setBFD(bfdSettings{})                    // changed on the running session (bgp_bfd.go)
	n = neighborOutOnly(n, NeighborConfig{})
	n.AFOptions = orfOnly(n.AFOptions) // bgp_afopts.go: only the filters are a capability
	return n
}

// neighborOutOnly copies from src the settings that change only what is sent to
// the neighbor: they are applied by sending the Adj-RIB-Out again (soft out), with
// no route refresh and no session reset.
func neighborOutOnly(dst, src NeighborConfig) NeighborConfig {
	setOutOnly(&dst, src)
	return dst
}

func setOutOnly(dst *NeighborConfig, src NeighborConfig) {
	dst.NextHopSelf, dst.NextHopSelfAll, dst.NextHopUnchanged = src.NextHopSelf, src.NextHopSelfAll, src.NextHopUnchanged
	dst.ASOverride, dst.RemovePrivateAS = src.ASOverride, src.RemovePrivateAS
	dst.AFOptions = outOnlyAFOptions(dst.AFOptions, src.AFOptions) // bgp_afopts.go
	dst.SlowPeer = src.SlowPeer                                    // bgp_slowpeer.go
}

// setPeerPolicy copies a neighbor's policy settings (those neighborPolicy clears)
// into the running peer's configuration, and writes nothing else: the session reads its
// timers and other settings without a lock. Caller holds p.mu.
func setPeerPolicy(c *NeighborConfig, n NeighborConfig) {
	c.RouteMapIn, c.RouteMapOut, c.PrefixListIn, c.PrefixListOut = n.RouteMapIn, n.RouteMapOut, n.PrefixListIn, n.PrefixListOut
	c.FilterListIn, c.FilterListOut = n.FilterListIn, n.FilterListOut
	c.AFPolicy = n.AFPolicy // bgp_afpolicy.go
	c.NoSendCommunity, c.Weight = n.NoSendCommunity, n.Weight
	c.SoftReconfigIn = n.SoftReconfigIn
	c.AdvertiseMap, c.ConditionMap, c.ConditionType = n.AdvertiseMap, n.ConditionMap, n.ConditionType
	setOutOnly(c, n)
	c.AFOptions = n.AFOptions // bgp_afopts.go
}

func effectiveNeighbors(c *BGPConfig) map[netip.Addr]NeighborConfig {
	out := map[netip.Addr]NeighborConfig{}
	for _, n := range c.Neighbors {
		n = c.effective(n)
		if a, err := n.key(); err == nil {
			if n.Port == 0 {
				n.Port = 179
			}
			if n.Interface {
				n = unnumberedSettings(n)
			}
			out[a] = n
		}
	}
	return out
}

// groupButBFD is a peer group without the settings that change on a running session.
func groupButBFD(c *BGPConfig, name string) NeighborConfig {
	g := c.PeerGroups[name]
	g.setBFD(bfdSettings{})
	return g
}

func prefixSet(list []string) map[netip.Prefix]string {
	out := map[netip.Prefix]string{}
	for _, s := range list {
		if p, err := netip.ParsePrefix(s); err == nil {
			out[p.Masked()] = s
		}
	}
	return out
}

// reconfigure applies cfg, which bgpRestartReason allowed, to the running speaker.
// policyChanged says the route-maps or lists themselves changed, which every session
// must be evaluated against again (a soft reset, not a session reset).
func (b *BGP) reconfigure(cfg *BGPConfig, pol *routePolicy, policyChanged bool) error {
	// build every new neighbor first, so that a bad one changes nothing
	b.mu.Lock()
	old := *b.cfg
	b.mu.Unlock()
	was, now := effectiveNeighbors(&old), effectiveNeighbors(cfg)

	b.mu.Lock()
	b.pmu.Lock()
	c := b.cfg
	c.Neighbors, c.PeerGroups = cfg.Neighbors, cfg.PeerGroups
	c.SessionTemplates, c.PolicyTemplates = cfg.SessionTemplates, cfg.PolicyTemplates // bgp_template.go
	c.Networks, c.MulticastNetworks = cfg.Networks, cfg.MulticastNetworks
	c.NetworkRouteMap, c.RedistRouteMap = cfg.NetworkRouteMap, cfg.RedistRouteMap
	c.Redistribute, c.Aggregates = cfg.Redistribute, cfg.Aggregates
	c.HoldTime, c.ConnectRetry = cfg.HoldTime, cfg.ConnectRetry
	c.MaximumPathsEBGP, c.MaximumPathsIBGP = cfg.MaximumPathsEBGP, cfg.MaximumPathsIBGP
	c.AlwaysCompareMED, c.DeterministicMED, c.ASPathIgnore = cfg.AlwaysCompareMED, cfg.DeterministicMED, cfg.ASPathIgnore
	c.ASPathMultipathRelax, c.CompareRouterID, c.MEDMissingAsWorst = cfg.ASPathMultipathRelax, cfg.CompareRouterID, cfg.MEDMissingAsWorst
	c.Distance = cfg.Distance
	c.AFOptions, c.Backdoor, c.SuppressFIBPending = cfg.AFOptions, cfg.Backdoor, cfg.SuppressFIBPending // extrasChanged
	c.AIGPIgnore, c.SlowPeer = cfg.AIGPIgnore, cfg.SlowPeer
	c.DefaultIPv4Unicast = cfg.DefaultIPv4Unicast
	c.NoFastExternalFallover = cfg.NoFastExternalFallover // bgp_fallover.go
	c.NoRTFilter = cfg.NoRTFilter                         // the filter follows at the end (bgp_labels.go)
	if c.GracefulShutdown != cfg.GracefulShutdown {       // bgp_gshut.go: stored routes again, both ways
		c.GracefulShutdown, policyChanged = cfg.GracefulShutdown, true
		b.log.Info("graceful shutdown", "on", cfg.GracefulShutdown)
	}
	// what BGP validates changes: the neighbors' routes are looked at again (aspa.go)
	revalidate := rpkiConfigured(c) != rpkiConfigured(cfg) || c.ASPAValidate != cfg.ASPAValidate || c.ASPARejectInvalid != cfg.ASPARejectInvalid
	c.RPKICache, c.RPKIServers = cfg.RPKICache, cfg.RPKIServers
	c.ASPAValidate, c.ASPARejectInvalid = cfg.ASPAValidate, cfg.ASPARejectInvalid
	runCtx := b.runCtx
	b.pmu.Unlock()
	b.pol = pol
	b.mu.Unlock()
	if b.rpki != nil && runCtx != nil {
		b.syncRPKI(runCtx, cfg) // bgp_rpki_multi.go
	}
	if revalidate && !policyChanged { // a policy change does the same at the end
		b.reimport()
	}

	// ---- neighbors
	var add []NeighborConfig
	for a, n := range was {
		m, ok := now[a]
		switch {
		case !ok:
			b.log.Info("neighbor removed", "peer", peerName(a))
			b.removePeer(a)
		case !jsonEqual(neighborPolicy(n), neighborPolicy(m)):
			if f := familyChange(n, m); f != "" {
				// as on IOS: the families are capabilities in the OPEN, so only a new
				// session can change them; the routes of a family go with it
				b.log.Warn("address families changed: resetting the session to renegotiate capabilities", "peer", peerName(a), "families", f)
			} else {
				b.log.Warn("configuration change resets the session", "peer", peerName(a), "reason", changedPaths(marshal(neighborPolicy(n)), marshal(neighborPolicy(m))))
			}
			if m.Shutdown && !n.Shutdown { // RFC 8203 (bgp_shutdown_msg.go)
				b.pmu.Lock()
				p := b.peers[a]
				b.pmu.Unlock()
				b.adminShutdown(a, p, m.ShutdownMessage)
			}
			b.removePeer(a)
			add = append(add, m)
		case !jsonEqual(n, m):
			b.updatePeer(a, m, !policyChanged)
		}
	}
	for a, m := range now {
		if _, ok := was[a]; !ok {
			add = append(add, m)
		}
	}
	// neighbors created from a listen range follow their peer group
	for a, p := range b.peerMap() {
		if p.dynamic == "" {
			continue
		}
		if !reflect.DeepEqual(groupButBFD(&old, p.cfg.PeerGroup), groupButBFD(cfg, p.cfg.PeerGroup)) ||
			!slices.Equal(old.effective(NeighborConfig{PeerGroup: p.cfg.PeerGroup}).Families, cfg.effective(NeighborConfig{PeerGroup: p.cfg.PeerGroup}).Families) {
			b.removePeer(a)
			continue
		}
		g := cfg.effective(NeighborConfig{PeerGroup: p.cfg.PeerGroup})
		p.changeBFD(g.bfdSettings())
	}
	for _, n := range add {
		p, err := b.buildPeer(n)
		if err != nil {
			return err
		}
		if err := b.addPeer(p); err != nil {
			return err
		}
	}

	b.syncKeys() // a peer group's key is the key of its listen ranges

	// ---- routes this speaker originates
	b.mu.Lock()
	b.updateNetworks(&old, cfg, policyChanged)
	b.updateAggregates(&old, cfg)
	b.distanceChanged(&old, cfg) // protocols area (bgp_qol.go)
	if old.MaximumPathsEBGP != cfg.MaximumPathsEBGP || old.MaximumPathsIBGP != cfg.MaximumPathsIBGP ||
		old.AlwaysCompareMED != cfg.AlwaysCompareMED || old.DeterministicMED != cfg.DeterministicMED ||
		old.ASPathIgnore != cfg.ASPathIgnore || old.ASPathMultipathRelax != cfg.ASPathMultipathRelax ||
		old.CompareRouterID != cfg.CompareRouterID || old.MEDMissingAsWorst != cfg.MEDMissingAsWorst {
		for _, n := range slices.Collect(maps.Keys(b.dests)) {
			b.recompute(n)
		}
	}
	b.extrasChanged(&old, cfg) // bgp_afopts.go
	b.updateRTFilter()         // route reflector clients or the filter setting may have changed
	b.mu.Unlock()
	select {
	case b.redistKick <- struct{}{}:
	default:
	}
	if policyChanged {
		b.ApplyPolicy(cfg, pol)
	}
	return nil
}

func marshal(v any) string {
	j, _ := json.Marshal(v)
	return string(j)
}

// updateNetworks originates and withdraws "network" statements; b.mu is held.
func (b *BGP) updateNetworks(old, cfg *BGPConfig, policyChanged bool) {
	want := prefixSet(cfg.Networks)
	for p := range b.networks {
		if _, ok := want[p]; ok {
			continue
		}
		delete(b.networks, p)
		delete(b.netRM, p)
		if r, ok := b.redist[p]; ok {
			b.originate(prefixNLRI(p), &pathAttrs{Origin: originIncomplete, MED: r.Metric, HasMED: true, ospf: r.ospfOrigin()}, cfg.RedistRouteMap[r.Proto])
		} else {
			b.removePath(prefixNLRI(p), nil)
		}
	}
	for p, s := range want {
		rm := cfg.NetworkRouteMap[s]
		if b.networks[p] && b.netRM[p] == rm && !policyChanged {
			continue
		}
		b.networks[p] = true
		delete(b.netRM, p)
		if rm != "" {
			b.netRM[p] = rm
		}
		b.originate(prefixNLRI(p), &pathAttrs{Origin: originIGP}, rm)
	}
	if !maps.Equal(old.RedistRouteMap, cfg.RedistRouteMap) {
		for p, r := range b.redist {
			if !b.networks[p] {
				b.originate(prefixNLRI(p), &pathAttrs{Origin: originIncomplete, MED: r.Metric, HasMED: true, ospf: r.ospfOrigin()}, cfg.RedistRouteMap[r.Proto])
			}
		}
	}
	multi := prefixSet(cfg.MulticastNetworks)
	for p := range b.mnetworks {
		if _, ok := multi[p]; !ok {
			delete(b.mnetworks, p)
			b.removePath(mcastNLRI(p), nil)
		}
	}
	for p := range multi {
		if !b.mnetworks[p] {
			b.mnetworks[p] = true
			b.originate(mcastNLRI(p), &pathAttrs{Origin: originIGP}, "")
		}
	}
}

// updateAggregates withdraws removed aggregates and originates new ones; b.mu is held.
func (b *BGP) updateAggregates(old, cfg *BGPConfig) {
	if jsonEqual(old.Aggregates, cfg.Aggregates) {
		return
	}
	for _, a := range b.aggs {
		a.count = 0
		b.syncAggregate(a)
	}
	b.aggs = nil
	b.initAggregates()
	for n, d := range b.dests {
		if d.best != nil && (n.Fam == famIPv4 || n.Fam == famIPv6) {
			for _, a := range b.aggs {
				if a.covers(n.Prefix) {
					a.count++
				}
			}
		}
	}
	for _, a := range b.aggs {
		b.syncAggregate(a)
	}
}

// addPeer starts a new neighbor on the running speaker.
func (b *BGP) addPeer(p *Peer) error {
	b.pmu.Lock()
	ctx := b.runCtx
	// A listen range may have made a dynamic neighbor of this address: before it was
	// configured, or when it reconnected while a change was replacing its peer. The
	// configured neighbor takes its place, and that of an automatic one of the mesh.
	for o := b.peers[p.addr]; o != nil && (o.dynamic != "" || o.cfg.meshAuto()) && p.dynamic == "" && !p.cfg.meshAuto(); o = b.peers[p.addr] {
		b.pmu.Unlock()
		b.log.Info("automatic neighbor replaced by the configured one", "peer", p.addr, "range", o.dynamic)
		b.removePeer(p.addr)
		b.pmu.Lock()
	}
	if b.peers[p.addr] != nil {
		b.pmu.Unlock()
		return fmt.Errorf("neighbor %s already exists", p.name())
	}
	b.peers[p.addr] = p
	b.pmu.Unlock()
	b.syncKeys()
	if p.cfg.TCPAO != nil && p.unnum == nil {
		if why := b.keyFailure(p.addr); why != "" {
			b.pmu.Lock()
			delete(b.peers, p.addr)
			b.pmu.Unlock()
			b.syncKeys()
			return fmt.Errorf("neighbor %s: %s", p.name(), why)
		}
	}
	b.log.Info("neighbor added", "peer", p.name(), "remote_as", p.cfg.RemoteAS)
	if ctx == nil {
		return nil // not running yet: Run starts it
	}
	b.startPeer(ctx, p)
	return nil
}

// removePeer ends one neighbor: its sessions get a Cease and its routes are withdrawn,
// including any kept for a graceful restart.
func (b *BGP) removePeer(a netip.Addr) {
	b.pmu.Lock()
	p := b.peers[a]
	delete(b.peers, a)
	b.pmu.Unlock()
	if p == nil {
		return
	}
	p.removed.Store(true)
	p.mu.Lock()
	cancel := p.cancel
	sessions := slices.Collect(maps.Keys(p.sessions))
	p.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	for _, s := range sessions {
		s.abort(notif(6, 3)) // Cease: peer de-configured
	}
	b.syncKeys()
	b.mu.Lock()
	defer b.mu.Unlock()
	if st := b.stale[p]; st != nil {
		st.timer.Stop()
		delete(b.stale, p)
	}
	// withdraw now rather than when the reader goroutine notices
	for n, d := range b.dests {
		for _, x := range slices.Clone(d.paths) {
			if x.src != nil && x.src.peer == p && x.importKey == "" {
				x.stale = false
				b.removePathID(n, x.src, x.rid)
			}
		}
	}
}

// updatePeer changes a neighbor's description, policy and BFD settings without touching
// the session.
func (b *BGP) updatePeer(a netip.Addr, n NeighborConfig, softReset bool) {
	p := b.peerAt(a)
	if p == nil {
		return
	}
	p.changeBFD(n.bfdSettings())
	b.mu.Lock()
	defer b.mu.Unlock()
	p.mu.Lock()
	policyOnly := p.cfg
	p.cfg.Description = n.Description
	setPeerPolicy(&p.cfg, n)
	policyOnly.Description = n.Description
	changed := !jsonEqual(policyOnly, p.cfg)
	// only outbound settings (next-hop-self and the like): send the routes again,
	// without asking the neighbor for its routes
	outOnly := jsonEqual(neighborOutOnly(policyOnly, p.cfg), p.cfg)
	s := p.est
	p.mu.Unlock()
	if !changed || !softReset || s == nil {
		return
	}
	if _, ok := b.sessions[s]; !ok {
		return
	}
	if outOnly {
		b.log.Info("outbound policy changed: sending the routes again", "peer", peerName(a))
		b.softOut(s)
		return
	}
	b.softReset(s, n)
}
