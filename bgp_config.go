package main

import (
	"fmt"
	"net/netip"
	"reflect"
	"slices"
	"sort"
)

// effective returns the neighbor with every unset setting inherited from its
// peer group.
// Families comes out resolved per family (bgp_af.go): the families the neighbor is
// active in, Deactivated empty. Only a configuration that predates activation states
// (never one parseConfig returned) keeps the old whole-list inheritance.
func (bg *BGPConfig) effective(n NeighborConfig) NeighborConfig {
	if bg.legacyActivation() {
		return bg.merged(n, false)
	}
	fams := bg.activeFamilies(n)
	n = bg.merged(n, true)
	n.Families, n.Deactivated = fams, nil
	return n
}

func (bg *BGPConfig) merged(n NeighborConfig, resolved bool) NeighborConfig {
	n = bg.applyTemplates(n) // peer templates (bgp_template.go)
	g, ok := bg.PeerGroups[n.PeerGroup]
	if n.PeerGroup == "" || !ok {
		return bg.resolveAS(n)
	}
	if n.RemoteAS != 0 || n.RemoteASType != "" {
		g.RemoteAS, g.RemoteASType = 0, "" // the neighbor's own remote-as wins
	}
	// default-originate is inherited per address family, not as one setting
	origin := originateFamilies(n, g)
	// so are the filters configured inside an address family (bgp_afpolicy.go)
	afPolicy := mergeAFPolicy(n, g)
	nv, gv := reflect.ValueOf(&n).Elem(), reflect.ValueOf(g)
	for i := 0; i < nv.NumField(); i++ {
		switch nv.Type().Field(i).Name {
		case "Address", "PeerGroup", "AFPolicy", "AFOptions", "SlowPeer", "Interface", "V6Only":
			continue
		case "Families", "Deactivated":
			if resolved {
				continue
			}
		}
		if nv.Field(i).IsZero() {
			nv.Field(i).Set(gv.Field(i))
		}
	}
	n.DefaultOriginateFamilies = origin
	n.AFPolicy = afPolicy
	n.AFOptions = mergeAFOptions(n.AFOptions, g.AFOptions) // bgp_afopts.go
	n.SlowPeer = n.SlowPeer.merge(g.SlowPeer)              // bgp_slowpeer.go
	return bg.resolveAS(n)
}

// originateFamilies merges the families a neighbor and its group originate the
// default route in; nil means every family (or none, without DefaultOriginate).
func originateFamilies(n, g NeighborConfig) []string {
	switch {
	case !n.DefaultOriginate:
		return g.DefaultOriginateFamilies
	case !g.DefaultOriginate:
		return n.DefaultOriginateFamilies
	case len(n.DefaultOriginateFamilies) == 0 || len(g.DefaultOriginateFamilies) == 0:
		return nil
	}
	out := slices.Clone(g.DefaultOriginateFamilies)
	for _, f := range n.DefaultOriginateFamilies {
		out = appendUnique(out, f)
	}
	return out
}

// resolveAS turns "remote-as internal" into our AS. "external" keeps RemoteAS 0:
// the session learns the AS from the neighbor's OPEN.
func (bg *BGPConfig) resolveAS(n NeighborConfig) NeighborConfig {
	if n.RemoteASType == "internal" && n.RemoteAS == 0 {
		n.RemoteAS = bg.ASN
	}
	return n
}

// hasRemoteAS reports whether the neighbor's AS is configured in some form.
func (n NeighborConfig) hasRemoteAS() bool { return n.RemoteAS != 0 || n.RemoteASType != "" }

// dynamicNeighbor returns the configuration for an inbound connection from addr
// when it falls inside a listen range; count is how many dynamic neighbors the
// range already has.
func (bg *BGPConfig) dynamicNeighbor(addr netip.Addr, count func(ListenRange) int) (NeighborConfig, bool) {
	lr, ok := bg.listenRangeFor(addr)
	if !ok || lr.Limit > 0 && count(lr) >= lr.Limit {
		return NeighborConfig{}, false
	}
	return bg.effective(NeighborConfig{Address: addr.String(), PeerGroup: lr.PeerGroup, Passive: true}), true
}

// A broad discovery range must not swallow the more specific overlay range.
func (bg *BGPConfig) listenRangeFor(addr netip.Addr) (ListenRange, bool) {
	var best ListenRange
	bits := -1
	for _, lr := range bg.ListenRanges {
		if p, err := netip.ParsePrefix(lr.Prefix); err == nil && p.Contains(addr) && p.Bits() > bits {
			best, bits = lr, p.Bits()
		}
	}
	return best, bits >= 0
}

// validateBGP checks the BGP options that need no other section.
func (c *Config) validateBGP() error {
	bg := c.BGP
	if bg == nil {
		return nil
	}
	// the OPEN message carries the hold time in 16 bits; 1 and 2 are not allowed (RFC 4271)
	// (0 is the default, filled in by parseConfig)
	if bg.HoldTime != 0 && (bg.HoldTime < 3 || bg.HoldTime > 65535) {
		return fmt.Errorf("bgp hold_time must be 3 to 65535 seconds")
	}
	if bg.ConnectRetry < 0 || bg.ConnectRetry > 65535 {
		return fmt.Errorf("bgp connect_retry must be 1 to 65535 seconds")
	}
	if bg.BMPCollector != "" {
		ap, e := netip.ParseAddrPort(bg.BMPCollector)
		if e != nil || ap.Port() == 0 || ap.Addr().IsUnspecified() || ap.Addr().IsMulticast() {
			return fmt.Errorf("BMP collector needs a unicast IP:port")
		}
	}
	for _, r := range bg.FlowRules {
		if _, e := localFlow(r); e != nil {
			return e
		}
	}
	if bg.RPKICache != "" {
		ap, e := netip.ParseAddrPort(bg.RPKICache)
		if e != nil || ap.Port() == 0 || ap.Addr().IsUnspecified() || ap.Addr().IsMulticast() {
			return fmt.Errorf("rpki cache needs a unicast IP:port")
		}
	}
	if e := bg.validateRPKIServers(); e != nil { // bgp_rpki_multi.go
		return e
	}
	if e := bg.validateTemplates(); e != nil { // bgp_template.go
		return e
	}
	if e := bg.validateLLGR(); e != nil { // bgp_llgr.go
		return e
	}
	if bg.RejectInvalid && !rpkiConfigured(bg) {
		return fmt.Errorf("rpki reject-invalid requires cache")
	}
	names := make([]string, 0, len(bg.PeerGroups))
	for name := range bg.PeerGroups {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		g := bg.PeerGroups[name]
		if g.PeerGroup != "" || g.Address != "" || g.Interface {
			return fmt.Errorf("peer-group %s: cannot nest groups or set an address", name)
		}
		if err := checkNeighbor("peer-group "+name, g); err != nil {
			return err
		}
		if g.RemoteAS != 0 && g.RemoteASType != "" {
			return fmt.Errorf("peer-group %s: remote_as and remote_as_type are mutually exclusive", name)
		}
	}
	if err := c.checkInterfaceNeighbors("", bg.Neighbors); err != nil { // bgp_unnum.go
		return err
	}
	for _, n := range bg.Neighbors {
		w := "neighbor " + n.Address
		if err := validateShutdownMessage(bg.effective(n)); err != nil { // bgp_shutdown_msg.go
			return err
		}
		if n.PeerGroup != "" {
			if _, ok := bg.PeerGroups[n.PeerGroup]; !ok {
				return fmt.Errorf("%s: peer-group %q is not defined", w, n.PeerGroup)
			}
		}
		if n.RemoteAS != 0 && n.RemoteASType != "" {
			return fmt.Errorf("%s: remote_as and remote_as_type are mutually exclusive", w)
		}
		e := bg.effective(n)
		if err := checkNeighbor(w, e); err != nil {
			return err
		}
		if !e.hasRemoteAS() && c.BGP != nil {
			return fmt.Errorf("%s: remote-as is required", w)
		}
		if err := bg.checkPeerRole(w, e); err != nil {
			return err
		}
	}
	for _, lr := range bg.ListenRanges {
		if _, err := netip.ParsePrefix(lr.Prefix); err != nil {
			return fmt.Errorf("listen range %q: bad prefix", lr.Prefix)
		}
		g, ok := bg.PeerGroups[lr.PeerGroup]
		if !ok {
			return fmt.Errorf("listen range %s: peer-group %q is not defined", lr.Prefix, lr.PeerGroup)
		}
		if g.TCPAO != nil {
			return fmt.Errorf("TCP-AO requires a static peer")
		}
		if !g.hasRemoteAS() {
			return fmt.Errorf("listen range %s: peer-group %s needs a remote-as", lr.Prefix, lr.PeerGroup)
		}
		if err := bg.checkPeerRole("listen range "+lr.Prefix, bg.resolveAS(g)); err != nil {
			return err
		}
	}
	if bg.ClusterID != "" {
		if a, err := netip.ParseAddr(bg.ClusterID); err != nil || !a.Is4() {
			return fmt.Errorf("cluster-id %q must be an IPv4 address", bg.ClusterID)
		}
	}
	if bg.RestartTime < 0 || bg.RestartTime > 4095 || bg.StalePathTime < 0 || bg.StalePathTime > 4095 || bg.SelectDeferTime < 0 || bg.SelectDeferTime > 3600 {
		return fmt.Errorf("graceful-restart times must be 0-4095 seconds")
	}
	for _, ag := range bg.Aggregates {
		if _, err := netip.ParsePrefix(ag.Prefix); err != nil {
			return fmt.Errorf("aggregate-address %q: bad prefix", ag.Prefix)
		}
	}
	if bg.MaximumPathsEBGP < 0 || bg.MaximumPathsIBGP < 0 || bg.MaximumPathsEBGP > 64 || bg.MaximumPathsIBGP > 64 {
		return fmt.Errorf("maximum-paths must be between 1 and 64")
	}
	return nil
}

// checkPeerRole expects a neighbor with its remote AS resolved.
func (bg *BGPConfig) checkPeerRole(w string, n NeighborConfig) error {
	ibgp := n.RemoteAS == bg.ASN && bg.effectiveLocalAS(n) == 0 // a local-as makes it external
	if n.meshPeer() && ibgp {
		return fmt.Errorf("%s: mesh sessions need eBGP", w)
	}
	if n.RRClient && !ibgp {
		return fmt.Errorf("%s: route-reflector-client needs an iBGP neighbor", w)
	}
	if (n.RouteServer || n.RouteServerClient) && ibgp {
		return fmt.Errorf("%s: route-server and route-server-client need an eBGP neighbor", w)
	}
	if err := bg.checkLocalRole(w, n); err != nil { // bgp_role.go
		return err
	}
	return nil
}

func checkNeighbor(w string, n NeighborConfig) error {
	if k := n.TCPAO; k != nil {
		if err := k.validate(); err != nil {
			return fmt.Errorf("%s: %w", w, err)
		}
		if n.Password != "" || n.meshPeer() {
			return fmt.Errorf("%s: TCP-AO cannot be combined with TCP MD5 or mesh", w)
		}
	}
	if n.BFDMode != "" && n.BFDMode != "single-hop" && n.BFDMode != "multi-hop" {
		return fmt.Errorf("%s: invalid BFD mode", w)
	}
	if !n.BFD && (n.BFDStrict || n.BFDMode != "") {
		return fmt.Errorf("%s: BFD mode requires BFD", w)
	}
	for _, v := range n.FlowAccept {
		p, e := netip.ParsePrefix(v)
		if e != nil || p.Masked() != p || p.Addr().Is4In6() {
			return fmt.Errorf("%s: invalid FlowSpec scope", w)
		}
	}
	if n.RTCDefault && !slices.Contains(n.Families, "rtfilter") {
		return fmt.Errorf("%s: RT default requires rtfilter", w)
	}
	if n.meshPeer() && slices.Contains(n.Families, "rtfilter") {
		return fmt.Errorf("%s: rtfilter is incompatible with mesh sessions", w)
	}
	for f, mode := range n.SendLabel {
		if (f != "ipv4" && f != "ipv6") || (mode != "implicit-null" && mode != "explicit-null") {
			return fmt.Errorf("%s: invalid send-label family or mode %s %s", w, f, mode)
		}
		if len(n.Families) != 0 && !slices.Contains(n.Families, f) && !slices.Contains(n.Families, f+"-unicast") {
			return fmt.Errorf("%s: send-label requires %s activation", w, f)
		}
		if n.meshPeer() {
			return fmt.Errorf("%s: send-label cannot be used with wireguard overlay or discovery", w)
		}
	}
	if n.meshPeer() {
		if n.discovery() && n.overlay() {
			return fmt.Errorf("%s: discovery and overlay require separate sessions", w)
		}
		if n.DefaultOriginate || n.AddPath != "" || n.LocalAS != 0 || n.SoftReconfigIn {
			return fmt.Errorf("%s: mesh sessions exclude default-originate, add-path, local-as and soft reconfiguration", w)
		}
		for _, f := range n.WGDiscovery {
			if f != "ipv4" && f != "ipv6" {
				return fmt.Errorf("%s: discovery requires unicast", w)
			}
		}
		for _, f := range n.WGVPN {
			if f != "ipv4-vpn" && f != "ipv6-vpn" {
				return fmt.Errorf("%s: wireguard-overlay requires VPN", w)
			}
		}
	}
	switch n.RemoteASType {
	case "", "external", "internal":
	default:
		return fmt.Errorf("%s: remote_as_type must be external or internal", w)
	}
	if n.RouteServer && n.RouteServerClient {
		return fmt.Errorf("%s: a neighbor cannot be both route-server and route-server-client", w)
	}
	for _, f := range n.DefaultOriginateFamilies {
		if f != "ipv4" && f != "ipv6" {
			return fmt.Errorf("%s: default_originate_families must be ipv4 or ipv6", w)
		}
	}
	switch n.RemovePrivateAS {
	case "", "all", "replace":
	default:
		return fmt.Errorf("%s: remove_private_as must be all or replace", w)
	}
	if n.HoldTime != 0 && (n.HoldTime < 3 || n.HoldTime > 65535) {
		return fmt.Errorf("%s: hold time must be 0 or 3 to 65535 seconds", w)
	}
	if n.Keepalive < 0 || n.Keepalive > 65535 {
		return fmt.Errorf("%s: keepalive must be 0 to 65535 seconds", w)
	}
	if n.HoldTime > 0 && n.Keepalive > n.HoldTime {
		return fmt.Errorf("%s: keepalive must not exceed the hold time", w)
	}
	if n.MaxPrefix < 0 || n.AllowASIn < 0 || n.AllowASIn > 10 {
		return fmt.Errorf("%s: bad maximum-prefix or allowas-in", w)
	}
	if n.EBGPMultihop != 0 && n.TTLSecurity != 0 {
		return fmt.Errorf("%s: ebgp-multihop and ttl-security are mutually exclusive", w)
	}
	switch n.AddPath {
	case "", "rx", "tx-all", "tx-best-per-as", "both":
	default:
		return fmt.Errorf("%s: bad addpath mode %q", w, n.AddPath)
	}
	if n.LocalAS == 0 && (n.LocalASNoPrepend || n.LocalASReplace) {
		return fmt.Errorf("%s: local-as options need a local-as", w)
	}
	return nil
}

// listenLimit is the dynamic neighbor limit shared by the listen ranges.
func (bg *BGPConfig) listenLimit() int {
	for _, lr := range bg.ListenRanges {
		return lr.Limit
	}
	return 0
}
