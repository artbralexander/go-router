package main

// "bgp graceful-shutdown" (RFC 8326, FRR's command): drain the router before
// maintenance. While it is configured, every route sent to a neighbor carries the
// GRACEFUL_SHUTDOWN community (65535:0), routes sent to iBGP and confederation
// neighbors have local preference 0, and routes received from eBGP neighbors get
// local preference 0 and the community here too. Neighbors that honour the
// community (FRR, IOS with a route-map, this router always) move their traffic
// to other exits; the sessions stay up. It applies to every BGP instance (the
// VRFs inherit it, as on FRR), and turning it on or off re-evaluates the stored
// routes and re-advertises them without resetting a session.

// gshutIn marks a route received from an eBGP neighbor while graceful shutdown
// is configured. a is a private copy. Caller holds b.mu.
func (b *BGP) gshutIn(s *session, a *pathAttrs) *pathAttrs {
	if !b.cfg.GracefulShutdown || s.peer.ibgp || s.peer.confed {
		return a
	}
	a = a.clone()
	a.LocalPref, a.HasLocalPref = 0, true
	if !containsU32(a.Communities, commGracefulShutdown) {
		a.Communities = append(a.Communities[:len(a.Communities):len(a.Communities)], commGracefulShutdown)
	}
	return a
}

// gshutOut marks an advertised route (after the outbound route-map, so that a
// route-map cannot take the community away). a is a private copy. Caller holds b.mu.
func (b *BGP) gshutOut(s *session, a *pathAttrs) {
	if !b.cfg.GracefulShutdown {
		return
	}
	if !containsU32(a.Communities, commGracefulShutdown) {
		a.Communities = append(a.Communities[:len(a.Communities):len(a.Communities)], commGracefulShutdown)
	}
	if s.peer.ibgp || s.peer.confed {
		a.LocalPref, a.HasLocalPref = 0, true
	}
}

// bgpGshutGrammar is "bgp graceful-shutdown" in router bgp.
func bgpGshutGrammar(g map[string]*cliNode) {
	if bgp := childNamed(g[modeBGP], "bgp"); bgp != nil {
		bgp.children = append(bgp.children, kw("graceful-shutdown", "Graceful shutdown: GRACEFUL_SHUTDOWN community and local preference 0 on every route").set(func(b *iosB, _ []string) error {
			b.c.BGP.GracefulShutdown = true
			return nil
		}))
	}
}
