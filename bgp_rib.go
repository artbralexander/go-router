package main

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"sort"
	"strconv"
	"time"
)

// BGP RIB: Adj-RIB-In (paths per source), Loc-RIB (best per NLRI) and
// Adj-RIB-Out (session.adjOut), for every negotiated address family.

type bgpPath struct {
	NLRI    nlri
	Attrs   *pathAttrs
	extra   []byte   // EVPN ESI/labels (non-key route fields)
	src     *session // nil = locally originated
	learned time.Time
	weight  uint32 // local to this router; locally originated paths default to 32768
	// importKey identifies a path a VRF imported from a VPN or EVPN type-5
	// route (src is nil); vpn says how to forward it.
	importKey string
	vpn       *vpnImport
}

// vpnImport is the data plane information of an imported VPN route.
type vpnImport struct {
	From     string     // the VPN route it came from (RD:prefix)
	PE       netip.Addr // remote PE / VTEP
	Labels   []uint32   // MPLS VPN label stack (BGP/MPLS VPN)
	VNI      uint32     // L3VNI (EVPN type-5)
	RMAC     string     // remote router MAC (EVPN type-5)
	Ifindex  int        // L3VNI bridge in the VRF (EVPN type-5)
	PeerID   netip.Addr
	PeerAddr netip.Addr
}

func (p *bgpPath) isLocal() bool { return p.src == nil && p.importKey == "" }

const weightLocal = 32768

type bgpDest struct {
	paths []*bgpPath
	best  *bgpPath
}

func (b *BGP) dest(n nlri) *bgpDest {
	d := b.dests[n]
	if d == nil {
		d = &bgpDest{}
		b.dests[n] = d
	}
	return d
}

// setLocal installs or replaces the locally originated path for n. Caller holds mu.
func (b *BGP) setLocal(n nlri, a *pathAttrs, extra []byte) {
	b.setLocalWeight(n, a, extra, weightLocal)
}

func (b *BGP) setLocalWeight(n nlri, a *pathAttrs, extra []byte, weight uint32) {
	d := b.dest(n)
	np := &bgpPath{NLRI: n, Attrs: a, extra: extra, learned: time.Now(), weight: weight}
	for i, x := range d.paths {
		if x.isLocal() {
			d.paths[i] = np
			b.recompute(n)
			return
		}
	}
	d.paths = append(d.paths, np)
	b.recompute(n)
}

// SetLocal / RemoveLocal are the locked entry points used by other subsystems (EVPN).
func (b *BGP) SetLocal(n nlri, a *pathAttrs, extra []byte) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.setLocal(n, a, extra)
}

func (b *BGP) RemoveLocal(n nlri) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.removePath(n, nil)
}

func (b *BGP) removePath(n nlri, src *session) bool {
	d := b.dests[n]
	if d == nil {
		return false
	}
	for i, x := range d.paths {
		if x.src == src && x.importKey == "" {
			d.paths = append(d.paths[:i], d.paths[i+1:]...)
			b.recompute(n)
			return true
		}
	}
	return false
}

func (b *BGP) addPath(s *session, n nlri, a *pathAttrs, extra []byte) {
	if s.adjIn != nil {
		s.adjIn[n] = adjInRoute{a, extra}
	}
	b.importPath(s, n, a, extra)
}

// withdrawPath handles a withdrawal received from s.
func (b *BGP) withdrawPath(s *session, n nlri) {
	if s.adjIn != nil {
		delete(s.adjIn, n)
	}
	b.removePath(n, s)
}

// importPath runs the inbound checks and policy and installs or removes the path.
func (b *BGP) importPath(s *session, n nlri, a *pathAttrs, extra []byte) {
	if !s.peer.ibgp && a.hasAS(b.cfg.ASN) {
		b.removePath(n, s) // AS loop: treat as withdraw
		return
	}
	a, weight, ok := b.importPolicy(s, n, a)
	if !ok {
		b.removePath(n, s) // denied by policy: treat as withdraw
		return
	}
	d := b.dest(n)
	np := &bgpPath{NLRI: n, Attrs: a, extra: extra, src: s, learned: time.Now(), weight: weight}
	for i, x := range d.paths {
		if x.src == s {
			d.paths[i] = np
			b.recompute(n)
			return
		}
	}
	d.paths = append(d.paths, np)
	b.recompute(n)
}

// handleUpdate applies a received UPDATE from session s.
func (b *BGP) handleUpdate(s *session, u *bgpUpdateMsg) {
	b.mu.Lock()
	defer b.mu.Unlock()
	base := u.Attrs
	if base != nil && !s.peer.ibgp && base.HasLocalPref {
		base = base.clone()
		base.HasLocalPref = false // LOCAL_PREF from eBGP is ignored
	}
	if s.families[famIPv4] {
		for _, p := range u.Withdrawn {
			b.withdrawPath(s, nlri{Fam: famIPv4, Prefix: p})
		}
		for _, p := range u.NLRI {
			b.addPath(s, nlri{Fam: famIPv4, Prefix: p}, base, nil)
		}
	}
	if r := u.MPUnreach; r != nil && s.families[r.Fam] {
		for _, n := range r.NLRI {
			b.withdrawPath(s, n)
		}
	}
	if r := u.MPReach; r != nil && s.families[r.Fam] && base != nil {
		a := base.clone()
		a.NextHop, a.LinkLocal = r.NextHop, r.LinkLocal
		if a.NextHop.IsValid() && a.NextHop.Is6() && a.NextHop.IsLinkLocalUnicast() {
			a.NextHop, a.LinkLocal = netip.Addr{}, a.NextHop
		}
		for _, n := range r.NLRI {
			b.addPath(s, n, a, r.labels[n])
		}
	}
}

func (b *BGP) sessionUp(s *session) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.sessions[s] = struct{}{}
	b.sendFullTable(s)
}

func (b *BGP) sendFullTable(s *session) {
	ns := make([]nlri, 0, len(b.dests))
	for n := range b.dests {
		ns = append(ns, n)
	}
	sort.Slice(ns, func(i, j int) bool { return nlriLess(ns[i], ns[j]) })
	for _, n := range ns {
		b.exportTo(s, n, b.dests[n].best)
	}
	// End-of-RIB markers (RFC 4724)
	fams := make([]afiSafi, 0, len(s.families))
	for f := range s.families {
		fams = append(fams, f)
	}
	sort.Slice(fams, func(i, j int) bool { return fams[i] < fams[j] })
	for _, f := range fams {
		if f == famIPv4 {
			s.enqueue(encodeUpdate(&bgpUpdateMsg{}, s.as4))
		} else {
			s.enqueue(encodeMPUpdate(f, nil, nil, nil, s.as4, nil))
		}
	}
}

func (b *BGP) sessionDown(s *session) {
	b.mu.Lock()
	defer b.mu.Unlock()
	delete(b.sessions, s)
	for n, d := range b.dests {
		for _, x := range d.paths {
			if x.src == s {
				b.removePath(n, s)
				break
			}
		}
	}
}

// routeRefresh answers a ROUTE-REFRESH (RFC 2918) by resending the Adj-RIB-Out
// for the requested family, followed by End-of-RIB.
func (b *BGP) routeRefresh(s *session, body []byte) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if _, ok := b.sessions[s]; !ok {
		return
	}
	if len(body) < 4 {
		b.sendFullTable(s)
		return
	}
	fam := mkFam(binary.BigEndian.Uint16(body), body[3])
	if !s.families[fam] {
		return
	}
	b.resendFamily(s, fam)
	if fam == famIPv4 {
		s.enqueue(encodeUpdate(&bgpUpdateMsg{}, s.as4))
	} else {
		s.enqueue(encodeMPUpdate(fam, nil, nil, nil, s.as4, nil))
	}
}

// resendFamily re-evaluates export policy for every route of fam toward s,
// sending updates and withdrawing routes that are no longer permitted. Caller holds mu.
func (b *BGP) resendFamily(s *session, fam afiSafi) {
	ns := make([]nlri, 0, len(b.dests))
	for n := range b.dests {
		if n.Fam == fam {
			ns = append(ns, n)
		}
	}
	sort.Slice(ns, func(i, j int) bool { return nlriLess(ns[i], ns[j]) })
	for _, n := range ns {
		b.exportTo(s, n, b.dests[n].best)
	}
}

// softOut resends the whole Adj-RIB-Out to s after an outbound policy change. Caller holds mu.
func (b *BGP) softOut(s *session) {
	for f := range s.families {
		b.resendFamily(s, f)
	}
}

// softIn re-applies inbound policy for s: from the stored Adj-RIB-In when
// soft-reconfiguration inbound is enabled, otherwise by asking the peer to
// resend its routes (ROUTE-REFRESH). Caller holds mu.
func (b *BGP) softIn(s *session) error {
	if s.adjIn != nil {
		ns := make([]nlri, 0, len(s.adjIn))
		for n := range s.adjIn {
			ns = append(ns, n)
		}
		sort.Slice(ns, func(i, j int) bool { return nlriLess(ns[i], ns[j]) })
		for _, n := range ns {
			e := s.adjIn[n]
			b.importPath(s, n, e.attrs, e.extra)
		}
		return nil
	}
	if !s.refresh {
		return fmt.Errorf("neighbor %s supports neither route refresh nor has soft-reconfiguration inbound: a hard reset is needed", s.peer.addr)
	}
	fams := make([]afiSafi, 0, len(s.families))
	for f := range s.families {
		fams = append(fams, f)
	}
	sort.Slice(fams, func(i, j int) bool { return fams[i] < fams[j] })
	for _, f := range fams {
		s.enqueue(encodeRouteRefresh(f))
	}
	return nil
}

func adjInFor(c NeighborConfig) map[nlri]adjInRoute {
	if c.SoftReconfigIn {
		return map[nlri]adjInRoute{}
	}
	return nil
}

// better reports whether path x is preferred over y (RFC 4271 9.1.2.2 plus common tie-breaks).
func (b *BGP) better(x, y *bgpPath) bool {
	if x.weight != y.weight {
		return x.weight > y.weight
	}
	if x.isLocal() != y.isLocal() {
		return x.isLocal()
	}
	lp := func(p *bgpPath) uint32 {
		if p.Attrs.HasLocalPref {
			return p.Attrs.LocalPref
		}
		return 100
	}
	if lx, ly := lp(x), lp(y); lx != ly {
		return lx > ly
	}
	if lx, ly := x.Attrs.asPathLen(), y.Attrs.asPathLen(); lx != ly {
		return lx < ly
	}
	if x.Attrs.Origin != y.Attrs.Origin {
		return x.Attrs.Origin < y.Attrs.Origin
	}
	if x.Attrs.neighborAS() == y.Attrs.neighborAS() && x.Attrs.MED != y.Attrs.MED {
		return x.Attrs.MED < y.Attrs.MED
	}
	if x.isLocal() {
		return false
	}
	// imported VPN paths count as internal
	if xi, yi := x.internal(), y.internal(); xi != yi {
		return !xi
	}
	xid, xa := x.origin()
	yid, ya := y.origin()
	if c := xid.Compare(yid); c != 0 {
		return c < 0
	}
	if c := xa.Compare(ya); c != 0 {
		return c < 0
	}
	return x.importKey < y.importKey
}

func (p *bgpPath) internal() bool { return p.src == nil || p.src.peer.ibgp }

// origin is the router ID and address of the peer a path came from.
func (p *bgpPath) origin() (netip.Addr, netip.Addr) {
	if p.src != nil {
		return p.src.remoteID, p.src.peer.addr
	}
	if p.vpn != nil {
		return p.vpn.PeerID, p.vpn.PeerAddr
	}
	return netip.Addr{}, netip.Addr{}
}

// setImported installs or replaces the path a VRF imported under key. Caller holds mu.
func (b *BGP) setImported(n nlri, key string, a *pathAttrs, v *vpnImport) {
	d := b.dest(n)
	np := &bgpPath{NLRI: n, Attrs: a, learned: time.Now(), importKey: key, vpn: v}
	for i, x := range d.paths {
		if x.importKey == key {
			d.paths[i] = np
			b.recompute(n)
			return
		}
	}
	d.paths = append(d.paths, np)
	b.recompute(n)
}

func (b *BGP) removeImported(n nlri, key string) {
	d := b.dests[n]
	if d == nil {
		return
	}
	for i, x := range d.paths {
		if x.importKey == key {
			d.paths = append(d.paths[:i], d.paths[i+1:]...)
			b.recompute(n)
			return
		}
	}
}

// SetImported / RemoveImported are the locked entry points used by VRF leaking.
func (b *BGP) SetImported(n nlri, key string, a *pathAttrs, v *vpnImport) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.setImported(n, key, a, v)
}

func (b *BGP) RemoveImported(n nlri, key string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.removeImported(n, key)
}

// recompute runs best path selection for n and propagates changes. Caller holds mu.
func (b *BGP) recompute(n nlri) {
	d := b.dests[n]
	if d == nil {
		return
	}
	var best *bgpPath
	for _, x := range d.paths {
		if best == nil || b.better(x, best) {
			best = x
		}
	}
	if len(d.paths) == 0 {
		delete(b.dests, n)
	}
	if best == d.best {
		return
	}
	d.best = best
	switch n.Fam {
	case famIPv4, famIPv6:
		b.syncMainRIB(n.Prefix, best)
		if b.onBest != nil {
			b.onBest(n, best)
		}
	case famVPNv4, famVPNv6:
		if b.onVPN != nil {
			b.onVPN(n, best)
		}
	case famEVPN:
		if b.onEVPN != nil {
			b.onEVPN(n, best)
		}
		if b.onVPN != nil && len(n.EVPN) > 0 && n.EVPN[0] == evpnIPPrefix {
			b.onVPN(n, best)
		}
	}
	for s := range b.sessions {
		b.exportTo(s, n, best)
	}
}

func (b *BGP) syncMainRIB(p netip.Prefix, best *bgpPath) {
	if best != nil && best.vpn != nil {
		// imported into a VRF: through the MPLS VPN label or the L3VNI
		v := best.vpn
		r := &Route{Prefix: p, NextHop: v.PE, Proto: "bgp", Distance: distIBGP, Metric: best.Attrs.MED}
		if v.VNI != 0 {
			r.Encap, r.VNI, r.Ifindex, r.Onlink = "vxlan", v.VNI, v.Ifindex, true
		} else {
			r.Encap, r.Labels = "mpls", v.Labels
		}
		b.mrib.Set(r)
		return
	}
	if best == nil || best.src == nil {
		b.mrib.Delete("bgp", p)
		return
	}
	dist := uint8(distEBGP)
	if best.src.peer.ibgp {
		dist = distIBGP
	}
	r := &Route{Prefix: p, NextHop: best.Attrs.NextHop, Proto: "bgp", Distance: dist, Metric: best.Attrs.MED}
	if p.Addr().Is6() && (!r.NextHop.IsValid() || r.NextHop.IsLinkLocalUnicast()) {
		r.NextHop, r.Ifindex = best.Attrs.LinkLocal, best.src.ifindex
	}
	if !r.NextHop.IsValid() {
		b.mrib.Delete("bgp", p)
		return
	}
	b.mrib.Set(r)
}

// exportTo sends the current best for n to session s (or withdraws it).
func (b *BGP) exportTo(s *session, n nlri, best *bgpPath) {
	if !s.families[n.Fam] {
		return
	}
	a := b.exportAttrs(s, best)
	if a != nil {
		s.adjOut[n] = struct{}{}
		if n.Fam == famIPv4 {
			s.enqueue(encodeUpdate(&bgpUpdateMsg{Attrs: a, NLRI: []netip.Prefix{n.Prefix}}, s.as4))
		} else {
			extra := best.extra
			s.enqueue(encodeMPUpdate(n.Fam, a, []nlri{n}, nil, s.as4, func(nlri) []byte { return extra }))
		}
		return
	}
	if _, ok := s.adjOut[n]; ok {
		delete(s.adjOut, n)
		if n.Fam == famIPv4 {
			s.enqueue(encodeUpdate(&bgpUpdateMsg{Withdrawn: []netip.Prefix{n.Prefix}}, s.as4))
		} else {
			s.enqueue(encodeMPUpdate(n.Fam, nil, nil, []nlri{n}, s.as4, nil))
		}
	}
}

func (b *BGP) exportAttrs(s *session, best *bgpPath) *pathAttrs {
	if best == nil || best.src == s {
		return nil
	}
	peerIBGP := s.peer.ibgp
	if peerIBGP && best.src != nil && best.src.peer.ibgp {
		return nil // no route reflection: iBGP-learned routes aren't sent to iBGP peers
	}
	if !peerIBGP && best.Attrs.hasAS(s.peer.cfg.RemoteAS) {
		return nil // the peer would reject it as a loop anyway
	}
	// well-known communities (RFC 1997): no confederations, so LOCAL_AS acts as NO_EXPORT
	for _, c := range best.Attrs.Communities {
		if c == commNoAdvertise || !peerIBGP && (c == commNoExport || c == commLocalAS) {
			return nil
		}
	}
	a := best.Attrs.clone()
	fam := best.NLRI.Fam
	nhSelf := !peerIBGP || best.src == nil || s.peer.cfg.NextHopSelf
	if fam == famEVPN {
		nhSelf = false // EVPN next hop is the originating VTEP
	}
	if nhSelf {
		switch fam {
		case famIPv4:
			if !s.local4.IsValid() {
				return nil
			}
			a.NextHop, a.LinkLocal = s.local4, netip.Addr{}
		case famIPv6:
			a.NextHop, a.LinkLocal = s.local6, s.local6LL
			if !a.NextHop.IsValid() {
				if !a.LinkLocal.IsValid() {
					return nil
				}
				a.NextHop, a.LinkLocal = a.LinkLocal, netip.Addr{}
			}
		case famVPNv4, famVPNv6:
			// VPN routes: an IPv4 PE address (IPv4-mapped for VPNv6 when
			// encoded), or the IPv6 session address over an IPv6 session
			a.NextHop, a.LinkLocal = s.local4, netip.Addr{}
			if fam == famVPNv6 && s.peer.addr.Is6() && s.local6.IsValid() {
				a.NextHop = s.local6
			}
			if !a.NextHop.IsValid() {
				return nil
			}
		}
	}
	if isVPN(fam) && !a.NextHop.IsValid() {
		return nil // never send a VPN route without a next hop
	}
	if fam == famIPv6 && !nhSelf && !a.NextHop.IsValid() {
		a.NextHop, a.LinkLocal = a.LinkLocal, netip.Addr{}
	}
	if peerIBGP {
		if !a.HasLocalPref {
			a.LocalPref, a.HasLocalPref = 100, true
		}
	} else {
		a.prepend(b.cfg.ASN)
		a.HasLocalPref = false
		if best.src != nil {
			a.HasMED = false // MED is non-transitive across ASes
		}
	}
	return b.exportPolicy(s, best, a)
}

// ---------------------------------------------------------------- status

type BGPNeighborStatus struct {
	Address      string         `json:"address"`
	RemoteAS     uint32         `json:"remote_as"`
	Type         string         `json:"type"`
	State        string         `json:"state"`
	RouterID     string         `json:"router_id,omitempty"`
	Uptime       string         `json:"uptime,omitempty"`
	Families     []string       `json:"families,omitempty"`
	PfxRcvd      map[string]int `json:"prefixes_received,omitempty"`
	PfxSent      map[string]int `json:"prefixes_sent,omitempty"`
	MsgIn        uint64         `json:"msg_in"`
	MsgOut       uint64         `json:"msg_out"`
	LastError    string         `json:"last_error,omitempty"`
	Description  string         `json:"description,omitempty"`
	Configured   []string       `json:"configured_families,omitempty"`
	SoftIn       bool           `json:"soft_reconfiguration_inbound,omitempty"`
	AdjIn        map[string]int `json:"prefixes_stored,omitempty"` // pre-policy, with soft-reconfiguration
	RouteRefresh bool           `json:"route_refresh,omitempty"`
}

type BGPRouteStatus struct {
	Family    string `json:"family"`
	Prefix    string `json:"prefix"`
	Best      bool   `json:"best"`
	Internal  bool   `json:"internal,omitempty"`
	PeerID    string `json:"peer_router_id,omitempty"`
	Age       string `json:"age,omitempty"`
	NextHop   string `json:"next_hop"`
	From      string `json:"from"`
	ASPath    string `json:"as_path"`
	Origin    string `json:"origin"`
	MED       string `json:"med"`
	LocalPref string `json:"local_pref"`
	ExtComm   string `json:"ext_communities,omitempty"`
	Labels    string `json:"labels,omitempty"`
	Weight    uint32 `json:"weight"`
	Comm      string `json:"communities,omitempty"`
	LargeComm string `json:"large_communities,omitempty"`
	Imported  string `json:"imported_from,omitempty"` // VRF: the VPN route this was imported from
	RD        string `json:"rd,omitempty"`            // VPN families: the route distinguisher (Prefix is the plain prefix)
}

func (b *BGP) NeighborStatus() []BGPNeighborStatus {
	b.mu.Lock()
	rcvd := map[*session]map[string]int{}
	sent := map[*session]map[string]int{}
	for n, d := range b.dests {
		for _, x := range d.paths {
			if x.src != nil {
				if rcvd[x.src] == nil {
					rcvd[x.src] = map[string]int{}
				}
				rcvd[x.src][n.Fam.String()]++
			}
		}
	}
	stored := map[*session]map[string]int{}
	for s := range b.sessions {
		m := map[string]int{}
		for n := range s.adjOut {
			m[n.Fam.String()]++
		}
		sent[s] = m
		if s.adjIn != nil {
			st := map[string]int{}
			for n := range s.adjIn {
				st[n.Fam.String()]++
			}
			stored[s] = st
		}
	}
	b.mu.Unlock()
	var out []BGPNeighborStatus
	for _, p := range b.peers {
		p.mu.Lock()
		st := BGPNeighborStatus{
			Address: p.addr.String(), RemoteAS: p.cfg.RemoteAS, State: p.state, Type: "ebgp",
			MsgIn: p.msgIn.Load(), MsgOut: p.msgOut.Load(), LastError: p.lastError, Description: p.cfg.Description,
			SoftIn: p.cfg.SoftReconfigIn,
		}
		if p.ibgp {
			st.Type = "ibgp"
		}
		for _, f := range p.families {
			st.Configured = append(st.Configured, f.String())
		}
		sort.Strings(st.Configured)
		if s := p.est; s != nil {
			st.RouterID = s.remoteID.String()
			st.Uptime = time.Since(p.upSince).Round(time.Second).String()
			st.PfxRcvd, st.PfxSent, st.AdjIn, st.RouteRefresh = rcvd[s], sent[s], stored[s], s.refresh
			for f := range s.families {
				st.Families = append(st.Families, f.String())
			}
			sort.Strings(st.Families)
			if st.PfxRcvd == nil {
				st.PfxRcvd = map[string]int{}
			}
		}
		p.mu.Unlock()
		out = append(out, st)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Address < out[j].Address })
	return out
}

func (b *BGP) RIBStatus() []BGPRouteStatus {
	b.mu.Lock()
	defer b.mu.Unlock()
	ns := make([]nlri, 0, len(b.dests))
	for n := range b.dests {
		ns = append(ns, n)
	}
	sort.Slice(ns, func(i, j int) bool { return nlriLess(ns[i], ns[j]) })
	var out []BGPRouteStatus
	for _, n := range ns {
		d := b.dests[n]
		for _, x := range d.paths {
			out = append(out, routeStatus(n, x, x == d.best))
		}
	}
	return out
}

// routeStatus describes one path for the API and CLI.
func routeStatus(n nlri, x *bgpPath, best bool) BGPRouteStatus {
	r := BGPRouteStatus{Family: n.Fam.String(), Prefix: n.String(), Best: best, ASPath: x.Attrs.asPathString(),
		Origin: []string{"i", "e", "?"}[x.Attrs.Origin], From: "local", ExtComm: extCommsText(x.Attrs.ExtCommunities),
		Weight: x.weight, Comm: communitiesString(x.Attrs.Communities), LargeComm: largeCommsString(x.Attrs.LargeCommunities)}
	if isVPN(n.Fam) {
		r.RD, r.Prefix = n.RD.String(), n.Prefix.String()
	}
	if x.Attrs.NextHop.IsValid() {
		r.NextHop = x.Attrs.NextHop.String()
	} else if x.Attrs.LinkLocal.IsValid() {
		r.NextHop = x.Attrs.LinkLocal.String()
	} else if n.Fam == famIPv6 {
		r.NextHop = "::"
	} else {
		r.NextHop = "0.0.0.0"
	}
	if x.src != nil {
		r.From = x.src.peer.addr.String()
		r.Internal = x.src.peer.ibgp
		if x.src.remoteID.IsValid() {
			r.PeerID = x.src.remoteID.String()
		}
	}
	if v := x.vpn; v != nil {
		r.From, r.Internal, r.Imported = v.PeerAddr.String(), true, v.From
		if v.PeerID.IsValid() {
			r.PeerID = v.PeerID.String()
		}
		if v.VNI != 0 {
			r.Labels = strconv.FormatUint(uint64(v.VNI), 10)
		} else if len(v.Labels) > 0 {
			r.Labels = strconv.FormatUint(uint64(v.Labels[0]), 10)
		}
	}
	if isVPN(n.Fam) {
		if ls := labelsFromField(x.extra); len(ls) > 0 {
			r.Labels = strconv.FormatUint(uint64(ls[0]), 10)
		}
	}
	if !x.learned.IsZero() {
		r.Age = time.Since(x.learned).Round(time.Second).String()
	}
	if x.Attrs.HasMED {
		r.MED = strconv.FormatUint(uint64(x.Attrs.MED), 10)
	}
	if x.Attrs.HasLocalPref {
		r.LocalPref = strconv.FormatUint(uint64(x.Attrs.LocalPref), 10)
	}
	if n.Fam == famEVPN {
		if er, err := evpnFromKey(n.EVPN, x.extra); err == nil && len(er.Labels) > 0 {
			r.Labels = strconv.FormatUint(uint64(er.Labels[0]), 10)
		}
	}
	return r
}

// session returns a neighbor and its established session (nil if none).
func (b *BGP) session(addr string) (*session, *Peer, error) {
	a, err := netip.ParseAddr(addr)
	if err != nil {
		return nil, nil, fmt.Errorf("bad neighbor address %q", addr)
	}
	p := b.peers[a.Unmap()]
	if p == nil {
		return nil, nil, fmt.Errorf("no such neighbor %s", addr)
	}
	p.mu.Lock()
	s := p.est
	p.mu.Unlock()
	return s, p, nil
}

var errNoSoftIn = errors.New("Inbound soft reconfiguration not enabled")

// AdjRIBIn returns the routes received from a neighbor before inbound policy
// (needs soft-reconfiguration inbound). Best marks routes accepted by policy.
func (b *BGP) AdjRIBIn(addr string) ([]BGPRouteStatus, error) {
	s, p, err := b.session(addr)
	if err != nil {
		return nil, err
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if s == nil {
		if !p.cfg.SoftReconfigIn {
			return nil, errNoSoftIn
		}
		return []BGPRouteStatus{}, nil
	}
	if s.adjIn == nil {
		return nil, errNoSoftIn
	}
	ns := make([]nlri, 0, len(s.adjIn))
	for n := range s.adjIn {
		ns = append(ns, n)
	}
	sort.Slice(ns, func(i, j int) bool { return nlriLess(ns[i], ns[j]) })
	out := []BGPRouteStatus{}
	for _, n := range ns {
		e := s.adjIn[n]
		r := routeStatus(n, &bgpPath{NLRI: n, Attrs: e.attrs, extra: e.extra, src: s}, false)
		if d := b.dests[n]; d != nil {
			for _, x := range d.paths {
				if x.src == s {
					r.Best = true
				}
			}
		}
		out = append(out, r)
	}
	return out, nil
}

// AdjRIBOut returns the routes advertised to a neighbor, with the attributes
// as sent (after outbound policy).
func (b *BGP) AdjRIBOut(addr string) ([]BGPRouteStatus, error) {
	s, _, err := b.session(addr)
	if err != nil {
		return nil, err
	}
	out := []BGPRouteStatus{}
	if s == nil {
		return out, nil
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	ns := make([]nlri, 0, len(s.adjOut))
	for n := range s.adjOut {
		ns = append(ns, n)
	}
	sort.Slice(ns, func(i, j int) bool { return nlriLess(ns[i], ns[j]) })
	for _, n := range ns {
		d := b.dests[n]
		if d == nil || d.best == nil {
			continue
		}
		a := b.exportAttrs(s, d.best)
		if a == nil {
			continue
		}
		r := routeStatus(n, &bgpPath{NLRI: n, Attrs: a, extra: d.best.extra, weight: d.best.weight}, true)
		out = append(out, r)
	}
	return out, nil
}
