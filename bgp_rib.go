package main

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
	"weak"
)

// BGP RIB: Adj-RIB-In (paths per source), Loc-RIB (best per NLRI) and
// Adj-RIB-Out (session.adjOut), for every negotiated address family.

type bgpPath struct {
	validation string
	aspa       string // AS path validation: valid, invalid, unknown, "" when not checked (aspa.go)
	NLRI       nlri
	Attrs      *pathAttrs
	extra      []byte   // EVPN ESI/labels (non-key route fields)
	src        *session // nil = locally originated
	learned    time.Time
	weight     uint32 // local to this router; locally originated paths default to 32768
	// importKey identifies a path a VRF imported from a VPN or EVPN type-5
	// route (src is nil); vpn says how to forward it.
	importKey string
	vpn       *vpnImport
	stale     bool // kept from a restarting peer (graceful restart helper)
	// Next hop tracking, set by pathUsable: the next hop the path resolves through
	// (invalid when it needs no resolving), whether it is unreachable, and the IGP
	// metric to it.
	nh      netip.Addr
	unreach bool
	igp     uint32
	damped  bool   // suppressed by route flap dampening
	rid     uint32 // ADD-PATH identifier received with the route
	sid     uint32 // ADD-PATH identifier we advertise it under
}

// vpnImport is the data plane information of an imported VPN route.
type vpnImport struct {
	Fam       afiSafi // of the route it was; External: from another EVPN fabric (evpn_border.go)
	External  bool
	WireGuard bool
	From      string     // the VPN route it came from (RD:prefix)
	RD        routeDist  // its route distinguisher
	Peer      *Peer      // the neighbor that sent it
	PE        netip.Addr // remote PE / VTEP
	Labels    []uint32   // MPLS VPN label stack (BGP/MPLS VPN)
	VNI       uint32     // L3VNI (EVPN type-5)
	RMAC      string     // remote router MAC (EVPN type-5)
	Ifindex   int        // L3VNI bridge in the VRF (EVPN type-5)
	PeerID    netip.Addr
	PeerAddr  netip.Addr
	// EBGP: the VPN route came from an eBGP neighbor (inter-AS option B, or a PE
	// directly in another AS), so the VRF route gets the eBGP distance, as on IOS
	EBGP bool
	// SrcVRF: leaked from this local VRF (vrfleak_bgp.go); the RIB's "leak" route
	// forwards it, so the path adds no BGP route to the RIB
	SrcVRF string
	// ESI is the Ethernet segment of the host a MAC/IP route is about (evpn_vrfhost.go)
	ESI esiID
	// SID: the packets go to this SRv6 SID instead of a label (srv6_vrf.go)
	SID netip.Addr
	// Gateway is the address in the VRF that a type 5 route goes through (evpn_gwip.go)
	Gateway netip.Addr
}

func (p *bgpPath) isLocal() bool { return p.src == nil && p.importKey == "" }

const weightLocal = 32768

type bgpDest struct {
	paths []*bgpPath
	best  *bgpPath
	multi []*bgpPath // equal-cost paths installed together with best (ECMP)
	// backup is installed behind best (bgp_pic.go), ext advertised where best is not
	// (bgp_bestext.go); vpnBackup is the one a VPN destination gave to the VRFs
	backup, ext, vpnBackup *bgpPath
	igp                    uint32   // best's metric when it was advertised (AIGP)
	fib                    fibState // bgp_fibpending.go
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
	if b.stopping.Load() && grDies(n) {
		return // withdrawn for good (bgp_grrestart.go)
	}
	b.setLocal(n, a, extra)
}

func (b *BGP) RemoveLocal(n nlri) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.removePath(n, nil)
}

func (b *BGP) removePath(n nlri, src *session) bool { return b.removePathID(n, src, 0) }

// removePathID removes the path src advertised under ADD-PATH identifier id.
func (b *BGP) removePathID(n nlri, src *session, id uint32) bool {
	d := b.dests[n]
	if d == nil {
		return false
	}
	for i, x := range d.paths {
		if (x.src == src || x.staleOf(src)) && x.rid == id && x.importKey == "" {
			if src != nil && src.nrecv > 0 {
				src.nrecv--
			}
			d.paths = append(d.paths[:i], d.paths[i+1:]...)
			b.recompute(n)
			return true
		}
	}
	return false
}

func (b *BGP) addPath(s *session, n nlri, a *pathAttrs, extra []byte) {
	b.addPathID(s, n, 0, a, extra)
}

// addPathID handles a received route carrying ADD-PATH identifier id.
func (b *BGP) addPathID(s *session, n nlri, id uint32, a *pathAttrs, extra []byte) {
	if s.peer.cfg.discovers(n.Fam) {
		if b.mesh != nil {
			b.mesh.receive(s, n, a, time.Now())
		}
		return
	}
	if s.peer.cfg.overlay() && (!s.peer.cfg.vpnFamily(n.Fam) || b.mesh == nil || !b.mesh.vpnSource(s, a)) {
		if b.mesh != nil && s.peer.cfg.vpnFamily(n.Fam) {
			b.mesh.refusedVPN(s, n, a, time.Now())
		}
		b.removePathID(n, s, id)
		return
	}
	if s.adjIn != nil {
		s.adjIn[pathKey{n, id}] = adjInRoute{attrs: a, extra: extra, id: id}
	}
	b.importPath(s, n, id, a, extra)
}

// withdrawPath handles a withdrawal received from s.
func (b *BGP) withdrawPath(s *session, n nlri) { b.withdrawPathID(s, n, 0) }

func (b *BGP) withdrawPathID(s *session, n nlri, id uint32) {
	if s.peer.cfg.discovers(n.Fam) {
		if n.Prefix.IsSingleIP() {
			delete(s.wgIn, n.Prefix.Addr())
			b.mesh.signal()
		}
		return
	}
	if s.adjIn != nil {
		delete(s.adjIn, pathKey{n, id})
	}
	delete(s.rovIn, rovKey{n, id})
	delete(s.leaks, pathKey{n, id})
	b.dampWithdraw(s, n, id)
	b.removePathID(n, s, id)
}

// importPath runs the inbound checks and policy and installs or removes the path.
func (b *BGP) importPath(s *session, n nlri, id uint32, a *pathAttrs, extra []byte) {
	if n.Fam.flow() && !acceptsFlow(s, n, a) {
		b.removePathID(n, s, id)
		return
	}
	if !srv6Accept(s, n, a) { // srv6_bgp.go
		b.removePathID(n, s, id)
		return
	}
	a = b.sidIn(s, n, a, extra)           // bgp_prefixsid.go
	leak := b.otcLeak(s, n, id, a, extra) // RFC 9234 (bgp_role.go)
	validation, aspa := b.rov(n, a), b.aspaState(s, n, a)
	if validation == "" && aspa == "" {
		delete(s.rovIn, rovKey{n, id})
	} else {
		if s.rovIn == nil {
			s.rovIn = map[rovKey]rovRoute{}
		}
		s.rovIn[rovKey{n, id}] = rovRoute{adjInRoute{a, extra, id}, validation, aspa}
		if validation == "invalid" && b.cfg.RejectInvalid || aspa == aspaInvalid && b.cfg.ASPARejectInvalid {
			b.removePathID(n, s, id)
			return
		}
	}
	if leak {
		b.removePathID(n, s, id)
		return
	}
	if !s.peer.ibgp && (a.countAS(b.cfg.ASN) > s.peer.cfg.AllowASIn || b.confedLoop(a, s.peer.confed) ||
		s.peer.localAS != 0 && a.countAS(s.peer.localAS) > s.peer.cfg.AllowASIn) { // local-as is ours too
		b.removePathID(n, s, id) // AS loop: treat as withdraw
		return
	}
	if !s.peer.ibgp && !s.peer.confed && !s.peer.cfg.RouteServer && a.firstAS() != s.peer.remoteAS() {
		// enforce-first-as, as FRR and Cisco do by default; a transparent route
		// server (RFC 7947) is exempt
		b.removePathID(n, s, id)
		return
	}
	if la := s.peer.localAS; la != 0 && !s.peer.cfg.LocalASNoPrepend {
		a = a.clone()
		a.prepend(la) // the path appears to have come through the local-as
	}
	if s.peer.ibgp && b.reflectLoop(a) {
		b.removePathID(n, s, id) // route reflection loop (RFC 4456 section 8)
		return
	}
	if b.rtFiltered(s, n, a) {
		s.rtDropped++
		b.removePathID(n, s, id) // no local VRF imports it (bgp_labels.go)
		return
	}
	a = b.dmzIn(s, n, aigpIn(s, n, a)) // bgp_linkbw.go, bgp_aigp.go
	a, weight, ok := b.importPolicyFor(s, n, a, pathValidation{validation, aspa})
	if !ok {
		b.removePathID(n, s, id) // denied by policy: treat as withdraw
		return
	}
	if a.aigpSet {
		a.aigpSet = false // the policy's own copy; from now on it accumulates
	}
	d := b.dest(n)
	np := &bgpPath{validation: validation, aspa: aspa, NLRI: n, Attrs: a, extra: extra, src: s, learned: time.Now(), weight: weight, rid: id}
	for i, x := range d.paths {
		if x.matches(s, id) {
			if x.src == s && x.samePath(np) {
				// A duplicate: the peer sent the path again unchanged (a neighbor
				// with addpath-tx-all-paths re-sends every path of a prefix when
				// one changes). Keep the path as it is: a new one would restart its
				// age, which decides between eBGP paths ("Older Path"), and flip
				// the best path back and forth.
				return
			}
			if x.src != s {
				s.nrecv++
			}
			np.sid = x.sid // same path, new attributes: keep its ADD-PATH identifier
			np.damped = b.dampImport(s, n, x, np)
			d.paths[i] = np
			b.recompute(n)
			return
		}
	}
	np.damped = b.dampImport(s, n, nil, np)
	d.paths = append(d.paths, np)
	s.nrecv++
	b.recompute(n)
	b.checkMaxPrefix(s)
}

// checkMaxPrefix enforces maximum-prefix: warn only, or reset the session with
// Cease/Maximum Number of Prefixes Reached (RFC 4486).
func (b *BGP) checkMaxPrefix(s *session) {
	limit := s.peer.cfg.MaxPrefix
	if limit <= 0 || s.nrecv <= limit || s.maxHit {
		return
	}
	s.maxHit = true
	if s.peer.cfg.MaxPrefixWarnOnly {
		b.log.Warn("maximum-prefix exceeded", "peer", s.peer.name(), "limit", limit, "received", s.nrecv)
		return
	}
	b.log.Warn("maximum-prefix exceeded, resetting session", "peer", s.peer.name(), "limit", limit)
	if m := s.peer.cfg.MaxPrefixRestart; m > 0 {
		s.peer.holdOff(time.Duration(m) * time.Minute)
	}
	if s.conn != nil {
		go s.abort(notif(6, 1))
	}
}

// handleUpdate applies a received UPDATE from session s.
func (b *BGP) handleUpdate(s *session, u *bgpUpdateMsg) {
	b.log.Debug("UPDATE received", "peer", s.peer.name(), "nlri", len(u.NLRI), "withdrawn", len(u.Withdrawn),
		"mp_reach", u.MPReach != nil, "mp_unreach", u.MPUnreach != nil, "malformed", u.Malformed) // "debug ip bgp"
	b.mu.Lock()
	defer b.mu.Unlock()
	b.lsReceived(s, u) // bgp_ls.go
	if s.families[famRTC] {
		s.rtc.batch = true
		defer b.rtcFlush(s)
	}
	if len(u.Withdrawn) == 0 && len(u.NLRI) == 0 && u.MPReach == nil {
		switch {
		case u.MPUnreach != nil && len(u.MPUnreach.NLRI) == 0 && u.MPUnreach.skipped.n == 0:
			b.endOfRIB(s.peer, u.MPUnreach.Fam.ribFamily()) // End-of-RIB (RFC 4724)
			b.grEOR(s, u.MPUnreach.Fam)
		case u.MPUnreach == nil && u.Attrs == nil:
			b.endOfRIB(s.peer, famIPv4)
			b.grEOR(s, famIPv4)
		}
	}
	bad := u.Malformed != ""
	b.noteMalformed(s, u)
	base := u.Attrs
	if bad {
		base = nil // the attributes of a malformed UPDATE are never used
	}
	if base != nil && !s.peer.ibgp && !s.peer.confed && base.HasLocalPref {
		base = base.clone()
		base.HasLocalPref = false // LOCAL_PREF from eBGP is ignored
	}
	base4 := base // for the classic IPv4 unicast routes
	if base != nil {
		base4 = b.intern(s.otcMark(famIPv4, base)) // bgp_role.go
	}
	if s.families[famIPv4] {
		for i, p := range u.Withdrawn {
			b.withdrawPathID(s, nlri{Fam: famIPv4, Prefix: p}, idAt(u.WithdrawnIDs, i))
		}
		for i, p := range u.NLRI {
			if bad {
				b.withdrawPathID(s, nlri{Fam: famIPv4, Prefix: p}, idAt(u.NLRIIDs, i))
				continue
			}
			b.addPathID(s, nlri{Fam: famIPv4, Prefix: p}, idAt(u.NLRIIDs, i), base4, nil)
		}
	}
	if r := u.MPUnreach; r != nil && s.families[r.Fam] {
		for i, n := range r.NLRI {
			n.Fam = n.Fam.ribFamily()
			b.withdrawPathID(s, n, idAt(r.IDs, i))
		}
	}
	if r := u.MPReach; r != nil && s.families[r.Fam] && bad {
		// RFC 7606 treat-as-withdraw: as if every route of the message had been withdrawn
		for i, n := range r.NLRI {
			n.Fam = n.Fam.ribFamily()
			b.withdrawPathID(s, n, idAt(r.IDs, i))
		}
	}
	if r := u.MPReach; r != nil && s.families[r.Fam] && base != nil {
		a := base.clone()
		a.NextHop, a.LinkLocal = r.NextHop, r.LinkLocal
		if a.NextHop.IsValid() && a.NextHop.Is6() && a.NextHop.IsLinkLocalUnicast() {
			a.NextHop, a.LinkLocal = netip.Addr{}, a.NextHop
		}
		a = b.intern(s.otcMark(r.Fam, a))
		for i, n := range r.NLRI {
			extra := r.labels[n]
			if n.Fam.labeled() && !validLU(n.Fam, extra) {
				n.Fam = n.Fam.ribFamily()
				b.withdrawPathID(s, n, 0)
				continue
			}
			n.Fam = n.Fam.ribFamily()
			b.addPathID(s, n, idAt(r.IDs, i), a, extra)
		}
	}
}

// noteMalformed counts and logs what RFC 7606 error handling did to an UPDATE: the
// session stays up, so this is the only trace of it. Caller holds mu.
func (b *BGP) noteMalformed(s *session, u *bgpUpdateMsg) {
	if u.Malformed == "" && len(u.Discarded) == 0 {
		return
	}
	if len(u.Discarded) > 0 {
		s.peer.discarded.Add(uint64(len(u.Discarded)))
	}
	routes := len(u.NLRI)
	if u.MPReach != nil {
		routes += len(u.MPReach.NLRI)
	}
	if u.Malformed != "" {
		s.peer.malformed.Add(1)
	}
	if now := time.Now(); now.Sub(s.malformedLog) >= time.Minute {
		s.malformedLog = now
		if u.Malformed != "" {
			b.log.Warn("malformed UPDATE: routes treated as withdrawn, session kept", "peer", s.peer.name(),
				"reason", u.Malformed, "routes", routes, "total", s.peer.malformed.Load())
		} else {
			names := make([]string, len(u.Discarded))
			for i, t := range u.Discarded {
				names[i] = attrName(t)
			}
			b.log.Warn("malformed attribute discarded, routes kept", "peer", s.peer.name(),
				"attributes", strings.Join(names, ", "), "total", s.peer.discarded.Load())
		}
	}
}

// intern returns the shared copy of an attribute set. Sets are immutable once
// interned: everything that changes attributes clones them first. Caller holds mu.
func (b *BGP) intern(a *pathAttrs) *pathAttrs {
	if b.attrIntern == nil {
		b.attrIntern = map[string]weak.Pointer[pathAttrs]{}
	}
	key := encodeAttrs(a, true, a.NextHop.Is4())
	key = append(key, a.LinkLocal.AsSlice()...)
	if a.NextHop.Is6() {
		key = append(key, a.NextHop.AsSlice()...)
	}
	k := string(key)
	if p := b.attrIntern[k].Value(); p != nil {
		return p
	}
	b.attrIntern[k] = weak.Make(a)
	if b.internAdds++; b.internAdds >= 100000 {
		b.internAdds = 0
		for k, w := range b.attrIntern {
			if w.Value() == nil {
				delete(b.attrIntern, k)
			}
		}
	}
	return a
}

func (b *BGP) sessionUp(s *session) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if s.families[famRTC] {
		b.rtcPeer(1)
	}
	b.sessions[s] = struct{}{}
	if s.bmp != nil {
		s.bmp.up = time.Now()
		if b.bmp != nil {
			b.bmpSend(s.bmpUp())
		}
	}
	b.evalCond(s)
	b.grReopened(s)
	b.extStart(s) // bgp_bestext.go
	b.orfStart(s) // bgp_orf.go
	b.sendFullTable(s)
	if c, ok := s.conn.(*liveConn); ok {
		b.resumed(s, c) // bgp_live.go
	}
	b.grCheckLocked()
}

func (b *BGP) sendFullTable(s *session) {
	if s.peer.cfg.discovery() { // the sites follow from the mesh (exchange)
		s.wgRefresh = true
		b.mesh.signal()
	}
	ns := make([]nlri, 0, len(b.dests))
	for n := range b.dests {
		if s.peer.cfg.discovers(n.Fam) {
			continue
		}
		ns = append(ns, n)
	}
	sort.Slice(ns, func(i, j int) bool { return nlriLess(ns[i], ns[j]) })
	b.exportMany(s, ns)
	b.defaultOriginate(s)
	b.rtcDefault(s)
	// End-of-RIB markers (RFC 4724), kept back while a restart defers (bgp_grrestart.go)
	if b.grDefer {
		s.eorOwed = true
		return
	}
	b.sendEOR(s)
}

func (b *BGP) sessionDown(s *session) {
	b.mu.Lock()
	defer b.mu.Unlock()
	delete(b.sessions, s)
	if b.lbl != nil {
		b.lbl.dropSession(s) // its labels are free once nobody else gets them (bgp_labels.go)
	}
	if s.bmp != nil && b.bmp != nil {
		reason := s.bmp.down
		if len(reason) == 0 {
			reason = []byte{4}
		}
		if s.bfdFailed.Load() {
			reason = append([]byte{1}, encodeNotification(notif(6, 10))...)
		}
		b.bmpSend(bmpFrame(2, append(s.bmpHeader(time.Now()), reason...)))
	}
	if s.families[famRTC] {
		b.rtcPeer(-1)
	}
	if s.peer.cfg.discovery() {
		b.mesh.signal()
	}
	if s.orf.timer != nil {
		s.orf.timer.Stop()
	}
	kept := map[afiSafi]bool{}
	for n, d := range b.dests {
		for _, x := range slices.Clone(d.paths) { // several with ADD-PATH
			if x.src == s {
				if !n.Fam.flow() && !s.bfdFailed.Load() && x.importKey == "" && !s.peer.cfg.overlay() && !s.peer.removed.Load() && b.keepOnDown(s, n.Fam, x) { // GR and LLGR (bgp_llgr.go)
					x.stale = true
					kept[n.Fam] = true
				} else {
					b.removePathID(n, s, x.rid)
				}
			}
		}
	}
	if len(kept) > 0 {
		b.startRetention(s, kept) // bgp_llgr.go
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
	if len(body) > 4 && !b.orfReceived(s, fam, body[4:]) { // bgp_orf.go
		return
	}
	if s.orf.wait[fam] {
		b.orfRelease(s, fam)
		return
	}
	b.resendFamily(s, fam)
	if s.peer.cfg.discovers(fam) {
		return
	}
	if fam == famIPv4 {
		s.enqueue(encodeUpdate(&bgpUpdateMsg{}, s.as4))
	} else {
		s.enqueue(encodeMPUpdate(fam, nil, nil, nil, s.as4, nil))
	}
}

// resendFamily re-evaluates export policy for every route of fam toward s,
// sending updates and withdrawing routes that are no longer permitted. Caller holds mu.
func (b *BGP) resendFamily(s *session, fam afiSafi) {
	if fam == famRTC {
		b.rtcDefault(s)
	}
	if s.peer.cfg.discovers(fam) {
		s.wgRefresh = true
		b.mesh.signal()
		return
	}
	ns := make([]nlri, 0, len(b.dests))
	for n := range b.dests {
		if n.Fam == fam.ribFamily() {
			ns = append(ns, n)
		}
	}
	sort.Slice(ns, func(i, j int) bool { return nlriLess(ns[i], ns[j]) })
	b.exportMany(s, ns)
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
		for _, k := range sortedPathKeys(s.adjIn, nil) {
			e := s.adjIn[k]
			b.importPath(s, k.n, e.id, e.attrs, e.extra)
		}
		b.orfChanged(s) // bgp_orf.go
		return nil
	}
	if !s.refresh {
		return fmt.Errorf("neighbor %s supports neither route refresh nor has soft-reconfiguration inbound: a hard reset is needed", s.peer.name())
	}
	fams := make([]afiSafi, 0, len(s.families))
	for f := range s.families {
		fams = append(fams, f)
	}
	sort.Slice(fams, func(i, j int) bool { return fams[i] < fams[j] })
	for _, f := range fams {
		if s.orf.tx[f] {
			b.sendORF(s, f) // the refresh carries the prefix-list (bgp_orf.go)
			continue
		}
		s.enqueue(encodeRouteRefresh(f))
	}
	return nil
}

// pathKey names one path a neighbor sent: the NLRI and its ADD-PATH identifier
// (0 without ADD-PATH). A neighbor with ADD-PATH sends several paths per prefix.
type pathKey struct {
	n  nlri
	id uint32
}

// sortedPathKeys lists the keys of m that keep accepts (all with nil), by
// prefix and then path identifier, so replays run in a fixed order.
func sortedPathKeys[V any](m map[pathKey]V, keep func(nlri) bool) []pathKey {
	ks := make([]pathKey, 0, len(m))
	for k := range m {
		if keep == nil || keep(k.n) {
			ks = append(ks, k)
		}
	}
	sort.Slice(ks, func(i, j int) bool {
		if ks[i].n != ks[j].n {
			return nlriLess(ks[i].n, ks[j].n)
		}
		return ks[i].id < ks[j].id
	})
	return ks
}

func adjInFor(c NeighborConfig) map[pathKey]adjInRoute {
	if c.SoftReconfigIn {
		return map[pathKey]adjInRoute{}
	}
	return nil
}

// better reports whether path x is preferred over y (RFC 4271 9.1.2.2 plus common tie-breaks).
func (b *BGP) better(x, y *bgpPath) bool {
	ok, _ := b.betterWhy(x, y)
	return ok
}

// betterWhy is better with the step that decided, named as FRR names it
// ("show ip bgp PREFIX": best (REASON)).
func (b *BGP) betterWhy(x, y *bgpPath) (bool, string) {
	if lx, ly := x.llgrStale(), y.llgrStale(); lx != ly { // least preferred (RFC 9494 4.3, bgp_llgr.go)
		return ly, "LLGR stale"
	}
	if x.weight != y.weight {
		return x.weight > y.weight, "Weight"
	}
	if x.isLocal() != y.isLocal() {
		return x.isLocal(), "Local Route"
	}
	lp := func(p *bgpPath) uint32 {
		if p.Attrs.HasLocalPref {
			return p.Attrs.LocalPref
		}
		if b.cfg.DefaultLocalPref != 0 {
			return b.cfg.DefaultLocalPref
		}
		return 100
	}
	if lx, ly := lp(x), lp(y); lx != ly {
		return lx > ly, "Local Pref"
	}
	if c := b.compareDPath(x, y); c != 0 { // evpn_border.go
		return c < 0, "Domain Path"
	}
	if c := b.aigpCompare(x, y); c != 0 { // bgp_aigp.go
		return c < 0, "AIGP"
	}
	if !b.cfg.ASPathIgnore {
		if lx, ly := x.Attrs.asPathLen(), y.Attrs.asPathLen(); lx != ly {
			return lx < ly, "AS Path"
		}
	}
	if x.Attrs.Origin != y.Attrs.Origin {
		return x.Attrs.Origin < y.Attrs.Origin, "Origin"
	}
	if b.cfg.AlwaysCompareMED || x.Attrs.neighborAS() == y.Attrs.neighborAS() {
		if mx, my := b.med(x.Attrs), b.med(y.Attrs); mx != my {
			return mx < my, "MED"
		}
	}
	if x.isLocal() {
		return false, "Nothing left to compare"
	}
	// imported VPN paths count as internal
	if xi, yi := x.internal(), y.internal(); xi != yi {
		return !xi, "Peer Type"
	}
	// the nearest exit: lowest IGP metric to the next hop (RFC 4271 9.1.2.2 e)
	if x.igp != y.igp {
		return x.igp < y.igp, "IGP Metric"
	}
	// a direct mesh session beats the same route learned through an anchor
	if xd, yd := x.src != nil && x.src.peer.cfg.WGDirect, y.src != nil && y.src.peer.cfg.WGDirect; xd != yd {
		return xd, "Direct mesh session"
	}
	// two eBGP paths: keep the older one (as FRR does) unless compare-routerid is set
	if !x.internal() && !b.cfg.CompareRouterID && x.src != nil && y.src != nil && !x.learned.Equal(y.learned) {
		return x.learned.Before(y.learned), "Older Path"
	}
	xid, xa := x.origin()
	yid, ya := y.origin()
	if o := x.Attrs.OriginatorID; o.IsValid() {
		xid = o
	}
	if o := y.Attrs.OriginatorID; o.IsValid() {
		yid = o
	}
	if c := xid.Compare(yid); c != 0 {
		return c < 0, "Router ID"
	}
	if lx, ly := len(x.Attrs.ClusterList), len(y.Attrs.ClusterList); lx != ly {
		return lx < ly, "Cluster length"
	}
	if c := xa.Compare(ya); c != 0 {
		return c < 0, "Neighbor IP"
	}
	// two ADD-PATH paths from one neighbor: the lower path ID, as FRR does, so
	// the choice does not depend on the order they arrived in
	if x.src != nil && x.src == y.src && x.rid != y.rid {
		return x.rid < y.rid, "Path ID"
	}
	return x.importKey < y.importKey, "Nothing left to compare"
}

// samePath reports whether np, received from the same neighbor under the same
// identifier, changes nothing about x.
func (x *bgpPath) samePath(np *bgpPath) bool {
	return x.weight == np.weight && x.validation == np.validation && x.aspa == np.aspa && !x.stale &&
		string(x.extra) == string(np.extra) && attrsSame(x.Attrs, np.Attrs)
}

// med is the MED used in comparisons; a missing MED is 0, or the worst value
// with bestpath med missing-as-worst.
func (b *BGP) med(a *pathAttrs) uint32 {
	if !a.HasMED && b.cfg.MEDMissingAsWorst {
		return 0xffffffff
	}
	return a.MED
}

// selectBest picks the best of paths. With deterministic-med the paths are
// grouped by neighbor AS first, so the result does not depend on arrival order.
func (b *BGP) selectBest(paths []*bgpPath) *bgpPath {
	var best *bgpPath
	pick := func(ps []*bgpPath) *bgpPath {
		var w *bgpPath
		for _, x := range ps {
			if w == nil || b.better(x, w) {
				w = x
			}
		}
		return w
	}
	if !b.cfg.DeterministicMED || b.cfg.AlwaysCompareMED || len(paths) < 3 {
		return pick(paths)
	}
	groups := map[uint32][]*bgpPath{}
	var order []uint32
	for _, x := range paths {
		k := x.Attrs.neighborAS()
		if _, ok := groups[k]; !ok {
			order = append(order, k)
		}
		groups[k] = append(groups[k], x)
	}
	var winners []*bgpPath
	for _, k := range order {
		winners = append(winners, pick(groups[k]))
	}
	best = pick(winners)
	return best
}

// multipaths lists the paths that may be installed together with best (ECMP).
func (b *BGP) multipaths(paths []*bgpPath, best *bgpPath) []*bgpPath {
	if best != nil && best.vpn != nil && !best.vpn.ESI.isZero() {
		return sameSegment(paths, best) // evpn_vrfhost.go
	}
	if !best.forwardable() {
		return nil
	}
	o := b.cfg.afOptions(best.NLRI.Fam) // a VRF's limits are per address family
	limit := max(b.cfg.MaximumPathsEBGP, o.MaximumPathsEBGP)
	if best.internal() && (best.vpn == nil || !best.vpn.EBGP) {
		limit = max(b.cfg.MaximumPathsIBGP, o.MaximumPathsIBGP)
	}
	if limit <= 1 {
		return nil
	}
	var out []*bgpPath
	for _, x := range paths {
		if x == best || !x.forwardable() || !sameTunnel(x, best) || b.compareDPath(x, best) != 0 || b.aigpCompare(x, best) != 0 || x.internal() != best.internal() || x.weight != best.weight || x.igp != best.igp {
			continue
		}
		xa, ba := x.Attrs, best.Attrs
		if xa.HasLocalPref != ba.HasLocalPref || xa.LocalPref != ba.LocalPref || xa.Origin != ba.Origin ||
			b.med(xa) != b.med(ba) {
			continue
		}
		if !b.cfg.ASPathIgnore && xa.asPathLen() != ba.asPathLen() {
			continue
		}
		if !best.internal() && !b.cfg.ASPathMultipathRelax && xa.asPathString() != ba.asPathString() {
			continue
		}
		out = append(out, x)
	}
	// a fixed order (several ADD-PATH paths may share a neighbor), so an
	// unchanged set compares equal and the FIB is not written again
	sort.Slice(out, func(i, j int) bool {
		_, x := out[i].origin()
		_, y := out[j].origin()
		if c := x.Compare(y); c != 0 {
			return c < 0
		}
		if out[i].rid != out[j].rid {
			return out[i].rid < out[j].rid
		}
		return out[i].importKey < out[j].importKey
	})
	if len(out) > limit-1 {
		out = out[:limit-1]
	}
	return out
}

// sameTunnel reports whether two paths can share one route: both plain, or both imported
// from the VPN over the same kind of tunnel to different PEs.
func sameTunnel(x, y *bgpPath) bool {
	if x.vpn == nil || y.vpn == nil {
		return x.vpn == nil && y.vpn == nil
	}
	if x.overlay() || y.overlay() {
		return x.overlay() && y.overlay() && x.vpn.EBGP == y.vpn.EBGP && x.vpn.Gateway != y.vpn.Gateway
	}
	return !x.vpn.WireGuard && !y.vpn.WireGuard && x.vpn.VNI == y.vpn.VNI && x.vpn.SID.IsValid() == y.vpn.SID.IsValid() && x.vpn.EBGP == y.vpn.EBGP && x.vpn.PE != y.vpn.PE
}

func (p *bgpPath) internal() bool {
	return p.src == nil || p.src.peer.ibgp || p.src.peer.confed
}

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
	b.grTouch(n) // bgp_grhold.go
	usable := d.paths
	if b.damp != nil || b.nhTrack {
		usable = make([]*bgpPath, 0, len(d.paths))
		for _, x := range d.paths {
			// pathUsable runs for a damped path too: it keeps the path's next hop state
			if ok := b.pathUsable(n, x); ok && !x.damped {
				usable = append(usable, x)
			}
		}
	}
	best := b.selectBest(usable)
	var multi []*bgpPath
	if n.Fam == famIPv4 || n.Fam == famIPv6 {
		multi = b.multipaths(usable, best)
	}
	if len(d.paths) == 0 {
		delete(b.dests, n)
	}
	backup, ext := b.backupPath(n, usable, best, multi), b.externalPath(n, usable, best) // bgp_pic.go, bgp_bestext.go
	igp := uint32(0)
	if best != nil && best.Attrs.HasAIGP {
		igp = best.igp // part of what is advertised (bgp_aigp.go)
	}
	if n.Fam == famRTC {
		b.rtcReconcile(n, usable)
	} else if best == d.best && slices.Equal(multi, d.multi) && ext == d.ext && igp == d.igp {
		if backup != d.backup { // concerns this router's own forwarding only
			d.backup = backup
			if n.Fam == famIPv4 || n.Fam == famIPv6 {
				b.syncMainRIB(n.Prefix, best, multi)
				b.fibFollow(n, d)
			}
			b.offerVPNBackup(n, d)
		}
		b.exportAddAll(n) // ADD-PATH peers also care about the other paths
		return
	}
	had := d.best != nil
	d.best, d.multi, d.backup, d.ext, d.igp = best, multi, backup, ext, igp
	b.labelFollow(n, best) // bgp_labels.go
	defer func() {
		if has := best != nil; has != had {
			b.aggAdjust(n, has)
		}
	}()
	switch n.Fam {
	case famFlow4, famFlow6:
		select {
		case b.flowChanged <- struct{}{}:
		default:
		}
	case famIPv4, famIPv6:
		b.syncMainRIB(n.Prefix, best, multi)
		b.fibFollow(n, d)  // bgp_fibpending.go
		b.notifyBest(n, d) // bgp_bestext.go
	case famVPNv4, famVPNv6:
		if b.onVPN != nil {
			b.onVPN(n, best)
		}
		if b.onMVPN != nil { // where the sources are
			b.onMVPN(n, best)
		}
		b.offerVPNBackup(n, d) // bgp_pic.go
	case famVPLS:
		if b.onVPLS != nil {
			b.onVPLS(n, best)
		}
	case famMVPN4, famMVPN6:
		if b.onMVPN != nil {
			b.onMVPN(n, best)
		}
	case famSRPol4, famSRPol6:
		if b.onSRPolicy != nil {
			b.onSRPolicy(n, b.srPolicyCandidate(n, best))
		}
	case famEVPN:
		if b.onEVPN != nil {
			b.onEVPN(n, best)
		}
		if b.onEVPNMPLS != nil {
			b.onEVPNMPLS(n, best)
		}
		if b.onVPN != nil && leaksToVRFs(n) {
			b.onVPN(n, best)
		}
	}
	for s := range b.sessions {
		b.exportTo(s, n, best)
	}
	b.condSchedule(n)
}

func (b *BGP) syncMainRIB(p netip.Prefix, best *bgpPath, multi []*bgpPath) {
	r := b.pathRoute(p, best)
	if r == nil || !b.applyRIBPolicy(r, best) { // bgp_ribpolicy.go
		b.mrib.Delete("bgp", p)
		return
	}
	var alts []*bgpPath
	for _, m := range multi {
		if q := b.pathRoute(p, m); q != nil {
			r.Alt = append(r.Alt, PathNH{Addr: q.NextHop, Ifindex: q.Ifindex, Labels: q.Labels, SID: q.SID, Color: q.Color})
			alts = append(alts, m)
		}
	}
	b.weighPaths(prefixNLRI(p).Fam, r, best, alts) // bgp_linkbw.go
	b.addBackup(p, r, best, alts)                  // bgp_pic.go
	b.mrib.Set(r)
}

// pathRoute is the main RIB route a path stands for, or nil if it has none.
func (b *BGP) pathRoute(p netip.Prefix, best *bgpPath) *Route {
	if best != nil && best.vpn != nil && best.vpn.SrcVRF != "" {
		return nil
	}
	if best != nil && best.vpn != nil {
		// imported into a VRF: through the MPLS VPN label or the L3VNI
		v := best.vpn
		r := &Route{Prefix: p, NextHop: v.PE, Proto: "bgp", Distance: b.distance(!v.EBGP), Metric: best.Attrs.MED}
		if v.WireGuard {
			r.ospf = ospfInfoFrom(best.Attrs.ExtCommunities)
			r.Encap, r.Ifindex, r.NextHop, r.wgPeer = "wireguard", v.Ifindex, netip.Addr{}, v.PE
			return r
		}
		if v.Gateway.IsValid() {
			r.NextHop, r.overlay = v.Gateway, true
		} else if v.VNI != 0 {
			r.Encap, r.VNI, r.Ifindex, r.Onlink = "vxlan", v.VNI, v.Ifindex, true
		} else if v.SID.IsValid() {
			r.Encap, r.SID, r.Color = "srv6", v.SID, routeColor(best.Attrs.ExtCommunities) // srv6_vrf.go
		} else {
			r.Encap, r.Labels, r.Color = "mpls", v.Labels, routeColor(best.Attrs.ExtCommunities)
		}
		r.ospf = ospfInfoFrom(best.Attrs.ExtCommunities) // ospf_pe.go
		return r
	}
	if best == nil || best.src == nil {
		return nil
	}
	dist := b.distance(false) // protocols area (bgp_qol.go)
	if best.src.peer.ibgp {
		dist = b.distance(true)
	}
	r := &Route{Prefix: p, NextHop: best.Attrs.NextHop, Proto: "bgp", Distance: dist, Metric: best.Attrs.MED, Color: routeColor(best.Attrs.ExtCommunities)}
	if best.labeled() {
		r.lu = true
		label := readLabel(best.extra) >> 4
		if label != labelImplicitNul {
			r.Labels = []uint32{label}
		}
	}
	// IOS XE can send an IPv4-mapped next hop in IPv6 MP_REACH. Keep
	// the wire attribute intact, but resolve the gateway in the IPv4 RIB.
	if p.Addr().Is6() && r.NextHop.Is4In6() {
		r.NextHop = r.NextHop.Unmap()
	}
	// an interface neighbor is on the link, whatever global address it also gives: the
	// link has no subnet that would reach that one (bgp_unnum.go)
	if best.src.peer.unnum != nil && best.Attrs.LinkLocal.IsValid() && best.src.ifindex != 0 {
		r.NextHop, r.Ifindex = best.Attrs.LinkLocal, best.src.ifindex
		return r
	}
	// an IPv6 next hop, also for an IPv4 prefix (RFC 8950), may be link-local
	if !r.NextHop.Is4() && (p.Addr().Is6() || best.Attrs.LinkLocal.IsValid()) && (!r.NextHop.IsValid() || r.NextHop.IsLinkLocalUnicast()) {
		r.NextHop, r.Ifindex = best.Attrs.LinkLocal, best.src.ifindex
	}
	if !r.NextHop.IsValid() {
		return nil
	}
	return r
}

// selfNextHop4 is our next hop for an IPv4 route sent to s: our IPv4 address,
// or with RFC 8950 our IPv6 address on an IPv6 session.
func (s *session) selfNextHop4(fam afiSafi) (nh, ll netip.Addr, ok bool) {
	if fam == famIPv4 && s.extNH && s.peer.addr.Is6() {
		if s.local6.IsValid() {
			return s.local6, s.local6LL, true
		}
		nh, ll = s.linkLocalOnly()
		return nh, ll, nh.IsValid()
	}
	return s.local4, netip.Addr{}, s.local4.IsValid()
}

// linkLocalOnly is our next hop where we have no global address: the link-local one,
// alone or, to an interface neighbor, in both places, as FRR sends and expects it.
func (s *session) linkLocalOnly() (nh, ll netip.Addr) {
	if s.peer.unnum != nil {
		return s.local6LL, s.local6LL
	}
	return s.local6LL, netip.Addr{}
}

// exportMany advertises the best path of every destination in ns (sorted) to s.
// Unicast routes with identical attributes share UPDATE messages, as every real
// implementation does, which matters for Internet-sized tables. Caller holds mu.
func (b *BGP) exportMany(s *session, ns []nlri) {
	if b.handing {
		return
	}
	type group struct {
		a     *pathAttrs
		nlris []nlri
	}
	groups := map[string]*group{}
	var order []string
	for _, n := range ns {
		if s.peer.cfg.discovers(n.Fam) {
			continue
		}
		var best *bgpPath
		if d := b.dests[n]; d != nil {
			best = d.best
		}
		if s.orf.wait[n.Fam] {
			continue // its prefix-list comes first (bgp_orf.go)
		}
		if (n.Fam != famIPv4 && n.Fam != famIPv6) || !s.families[n.Fam] || s.addTX[n.Fam] {
			b.exportTo(s, n, best)
			continue
		}
		best = b.exportChoice(s, n, best)
		if hold, drop := b.fibGate(n); hold { // bgp_fibpending.go
			continue
		} else if drop {
			best = nil
		}
		a := b.exportAttrs(s, best)
		if a == nil {
			b.exportTo(s, n, nil) // withdraws what was advertised before
			continue
		}
		s.adjOut[n] = struct{}{}
		key := string(encodeAttrs(a, s.as4, a.NextHop.Is4())) + string(a.NextHop.AsSlice()) + string(a.LinkLocal.AsSlice()) + string(rune('0'+n.Fam.afi()))
		g := groups[key]
		if g == nil {
			g = &group{a: a}
			groups[key] = g
			order = append(order, key)
		}
		g.nlris = append(g.nlris, n)
	}
	for _, k := range order {
		g := groups[k]
		room := bgpMaxLen - 19 - 4 - len(encodeAttrs(g.a, s.as4, g.a.NextHop.Is4())) - 80
		per := max(1, room/5) // an IPv4 NLRI is at most 5 bytes
		if g.nlris[0].Fam == famIPv6 {
			per = max(1, room/17)
		}
		for i := 0; i < len(g.nlris); i += per {
			chunk := g.nlris[i:min(i+per, len(g.nlris))]
			if chunk[0].Fam == famIPv4 && !g.a.NextHop.Is6() {
				ps := make([]netip.Prefix, len(chunk))
				for j, n := range chunk {
					ps[j] = n.Prefix
				}
				s.enqueue(encodeUpdate(&bgpUpdateMsg{Attrs: g.a, NLRI: ps}, s.as4))
			} else {
				s.enqueue(encodeMPUpdate(chunk[0].Fam, g.a, chunk, nil, s.as4, func(nlri) []byte { return nil }))
			}
		}
	}
}

// exportTo sends the current best for n to session s (or withdraws it).
func (b *BGP) exportTo(s *session, n nlri, best *bgpPath) {
	if s.peer.cfg.discovers(n.Fam) || b.handing {
		return
	}
	wire := s.wireFamily(n.Fam)
	if !s.families[wire] || s.orf.wait[n.Fam] || b.slowHold(s, n) { // bgp_orf.go, bgp_slowpeer.go
		return
	}
	if s.addTX[n.Fam] {
		b.exportAdd(s, n)
		return
	}
	if best != nil {
		best = b.exportChoice(s, n, best)     // bgp_bestext.go
		if hold, drop := b.fibGate(n); hold { // bgp_fibpending.go
			return
		} else if drop {
			best = nil
		}
	}
	if n.Fam == famRTC {
		if n.Prefix.Bits() == 0 && s.peer.cfg.RTCDefault {
			return
		}
		best = b.rtcBest(s, n, best)
	}
	a := b.exportAttrs(s, best)
	if wire.labeled() {
		k := n
		k.Fam = wire
		if a != nil && !b.luChosen(s, n.Fam, a, best) {
			a = nil // "set mpls-label" chose other routes (bgp_labels.go)
		}
		if a == nil || wire == famLU4 && !a.NextHop.Is4() {
			b.labelUnuse(n, s)
		}
		if a != nil && (wire != famLU4 || a.NextHop.Is4()) {
			s.adjOut[n] = struct{}{}
			label := b.luLabel(s, wire, n, a, best)
			if label != nil {
				s.enqueue(encodeMPUpdate(wire, a, []nlri{k}, nil, s.as4, func(nlri) []byte { return label }))
				return
			}
		}
		if _, ok := s.adjOut[n]; ok {
			delete(s.adjOut, n)
			s.enqueue(encodeMPUpdate(wire, nil, nil, []nlri{k}, s.as4, nil))
		}
		return
	}
	var extra []byte
	if a != nil && isVPN(n.Fam) {
		// this router's label when it puts itself in the path (bgp_labels.go)
		if extra = b.vpnOutLabel(s, n, a, best); extra == nil {
			a = nil
		}
	} else if best != nil {
		extra = evpnOutExtra(a, best)
	}
	if a == nil && isVPN(n.Fam) {
		b.labelUnuse(n, s)
	}
	if a != nil {
		s.adjOut[n] = struct{}{}
		if n.Fam == famIPv4 && !a.NextHop.Is6() {
			s.enqueue(encodeUpdate(&bgpUpdateMsg{Attrs: a, NLRI: []netip.Prefix{n.Prefix}}, s.as4))
		} else {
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

// clusterID is the route reflection cluster id: configured, else the router id.
func (b *BGP) clusterID() netip.Addr {
	if a, err := netip.ParseAddr(b.cfg.ClusterID); err == nil && a.Is4() {
		return a
	}
	return b.routerID
}

// reflectLoop reports whether a received iBGP route has already passed through
// this router: its originator is us, or our cluster id is in the cluster list.
func (b *BGP) reflectLoop(a *pathAttrs) bool {
	if a.OriginatorID.IsValid() && a.OriginatorID == b.routerID {
		return true
	}
	return slices.Contains(a.ClusterList, b.clusterID())
}

func (b *BGP) exportAttrs(s *session, best *bgpPath) *pathAttrs {
	if best == nil || best.src == s && !(best.NLRI.Fam == famRTC && s.peer.cfg.RRClient && rtcOrigin(best.NLRI.Prefix) == b.cfg.ASN) {
		return nil
	}
	if s.peer.cfg.discovers(best.NLRI.Fam) {
		return nil
	}
	if best.NLRI.Fam == famEVPN && !b.evpnSends(s, best) { // evpn_border.go, evpn_sites.go
		return nil
	}
	if s.peer.cfg.overlay() {
		if !s.peer.cfg.vpnFamily(best.NLRI.Fam) || b.mesh == nil || !b.mesh.allowExport(best, s) {
			return nil
		}
	} else if best.src != nil && best.src.peer.cfg.overlay() {
		return nil
	}
	if b.suppressed(best.NLRI) { // covered by a summary-only aggregate
		if best = b.unsuppress(s, best); best == nil { // bgp_ribpolicy.go
			return nil
		}
	}
	if !s.orfPermits(best.NLRI) {
		return nil // the neighbor's own prefix-list (bgp_orf.go)
	}
	if m := s.peer.cfg.AdvertiseMap; m != "" && s.condHold && best.NLRI.Fam.isPrefix() {
		if b.pol.Apply(m, &polRoute{n: best.NLRI, a: best.Attrs.clone(), peer: s.peer.addr, valid: best.valid()}) {
			return nil // conditional advertisement: the condition does not hold
		}
	}
	peerIBGP := s.peer.ibgp
	reflect := false
	if peerIBGP && best.src != nil && best.src.peer.ibgp {
		// iBGP-learned routes reach iBGP peers only through route reflection:
		// client routes go to everyone, non-client routes only to clients.
		if !best.src.peer.cfg.RRClient && !s.peer.cfg.RRClient {
			return nil
		}
		reflect = true
	}
	if !peerIBGP && best.Attrs.hasAS(s.peer.remoteAS()) && !s.peer.cfg.ASOverride && s.peer.cfg.AllowASIn == 0 {
		return nil // the peer would reject it as a loop anyway
	}
	// well-known communities (RFC 1997): no confederations, so LOCAL_AS acts as NO_EXPORT
	for _, c := range best.Attrs.Communities {
		if c == commNoAdvertise || !peerIBGP && (c == commLocalAS || c == commNoExport && !s.peer.confed) {
			return nil
		}
	}
	if best.llgrStale() && !s.llgrPeer() {
		return nil // long-lived stale routes only to neighbors that understand them (RFC 9494 4.5)
	}
	if isSRPolicy(best.NLRI.Fam) && !peerIBGP && !s.peer.confed {
		return nil // policies stay inside the AS (RFC 9830 4.2.3)
	}
	a := best.Attrs.clone()
	fam := best.NLRI.Fam
	if !dpathFamily(fam) {
		a.DPath = nil
	}
	if !b.otcOut(s, fam, a) { // RFC 9234 (bgp_role.go)
		return nil
	}
	// next-hop-self rewrites the routes this router passes on from outside the AS,
	// not the iBGP routes it reflects: those keep the next hop of the client that
	// sent them, as on IOS and FRR, unless "next-hop-self all" (FRR: force) says so.
	nhSelfCfg := s.peer.cfg.NextHopSelfAll || s.peer.cfg.NextHopSelf && !reflect
	nhSelf := !peerIBGP && !s.peer.confed && !s.peer.cfg.NextHopUnchanged && !s.peer.cfg.RouteServerClient || best.src == nil || nhSelfCfg
	if fam == famEVPN || isMVPN(fam) || fam == famVPLS && best.src == nil {
		nhSelf = false // EVPN next hop is the originating VTEP; a local VPLS route carries the PE address, and so do those of multicast VPNs
	}
	if nhSelf {
		switch fam {
		case famLS, famSRPol4, famSRPol6:
			a.NextHop, a.LinkLocal = s.lsNextHop() // bgp_ls.go
		case famRTC:
			a.NextHop, a.LinkLocal = s.local4, netip.Addr{}
			if !a.NextHop.IsValid() {
				a.NextHop = s.local6
			}
		case famIPv4, famIPv4M:
			var ok bool
			if a.NextHop, a.LinkLocal, ok = s.selfNextHop4(fam); !ok {
				return nil
			}
		case famIPv6, famIPv6M:
			if fam == famIPv6 && s.families[famLU6] && s.peer.addr.Is4() && s.local4.IsValid() {
				// IPv6 labeled unicast over an IPv4 session (6PE, RFC 4798): our
				// IPv4 address, IPv4-mapped (bgp_labels.go)
				a.NextHop, a.LinkLocal = netip.AddrFrom16(s.local4.As16()), netip.Addr{}
				break
			}
			a.NextHop, a.LinkLocal = s.local6, s.local6LL
			if !a.NextHop.IsValid() {
				if !a.LinkLocal.IsValid() {
					return nil
				}
				a.NextHop, a.LinkLocal = s.linkLocalOnly()
			}
		case famVPNv4, famVPNv6:
			// VPN routes: an IPv4 PE address (IPv4-mapped for VPNv6 when
			// encoded), or the IPv6 session address over an IPv6 session
			a.NextHop, a.LinkLocal = s.local4, netip.Addr{}
			if s.peer.cfg.overlay() {
				a.NextHop = b.mesh.id // the site, whatever addresses the session has (set again below)
			} else if fam == famVPNv6 && s.peer.addr.Is6() && s.local6.IsValid() {
				a.NextHop = s.local6
			}
			if !a.NextHop.IsValid() && len(best.Attrs.PrefixSID) == 0 { // srv6Out gives it one below
				return nil
			}
		}
	}
	if fam == famEVPN && best.src == nil && !a.NextHop.IsValid() {
		// a type 5 route with a VRF's MPLS label: our address, as in VPN routes
		if a.NextHop, a.LinkLocal = s.local4, (netip.Addr{}); !a.NextHop.IsValid() && len(best.Attrs.PrefixSID) == 0 {
			return nil
		}
	}
	// A link-local next hop belongs to the link it was learned on: an internal
	// peer gets the global address alone (RFC 2545).
	if fam == famIPv6 && !nhSelf && peerIBGP && a.NextHop.IsValid() && !a.NextHop.IsLinkLocalUnicast() {
		a.LinkLocal = netip.Addr{}
	}
	// a next hop learned over IPv6 (RFC 8950), passed on unchanged
	if fam == famIPv4 && !nhSelf && (a.NextHop.Is6() || !a.NextHop.IsValid() && a.LinkLocal.IsValid()) {
		// a neighbor without the capability cannot use it, and a link-local
		// address means nothing beyond its own link: send our own instead
		if !s.extNH || !a.NextHop.IsValid() {
			var ok bool
			if a.NextHop, a.LinkLocal, ok = s.selfNextHop4(fam); !ok {
				return nil
			}
		} else {
			a.LinkLocal = netip.Addr{}
		}
	}
	if !b.srv6Out(s, best, a) { // srv6_bgp.go
		return nil
	}
	if fam == famLS && !nhSelf {
		a.LinkLocal = netip.Addr{} // means nothing on another link
		if !a.NextHop.IsValid() {
			a.NextHop, a.LinkLocal = s.lsNextHop()
		}
	}
	if isVPN(fam) && !a.NextHop.IsValid() {
		return nil // never send a VPN route without a next hop
	}
	if fam.is6p() && !nhSelf && best.src != nil && !s.sameLink(best.src) {
		// a link-local address means nothing on another link
		if a.LinkLocal = (netip.Addr{}); !a.NextHop.IsValid() {
			if a.NextHop, a.LinkLocal = s.local6, s.local6LL; !a.NextHop.IsValid() {
				a.NextHop, a.LinkLocal = s.linkLocalOnly()
			}
			if !a.NextHop.IsValid() {
				return nil
			}
		}
	}
	if fam.is6p() && !nhSelf && !a.NextHop.IsValid() {
		a.NextHop, a.LinkLocal = a.LinkLocal, netip.Addr{}
	}
	if reflect {
		if !a.OriginatorID.IsValid() {
			a.OriginatorID = best.src.remoteID
		}
		a.ClusterList = append([]netip.Addr{b.clusterID()}, a.ClusterList...)
	}
	if peerIBGP || s.peer.confed {
		if !a.HasLocalPref {
			a.LocalPref, a.HasLocalPref = 100, true
		}
		if s.peer.confed {
			a.prependConfed(b.cfg.ASN)
			a.OriginatorID, a.ClusterList = netip.Addr{}, nil
		}
	} else {
		if s.peer.cfg.ASOverride {
			rs := s.peer.remoteAS()
			a.mapAS(func(x uint32) (uint32, bool) {
				if x == rs {
					return b.cfg.ASN, true
				}
				return x, true
			})
		}
		switch s.peer.cfg.RemovePrivateAS {
		case "all":
			a.mapAS(func(x uint32) (uint32, bool) { return x, !isPrivateAS(x) })
		case "replace":
			a.mapAS(func(x uint32) (uint32, bool) {
				if isPrivateAS(x) {
					return b.cfg.ASN, true
				}
				return x, true
			})
		}
		if s.peer.cfg.RouteServerClient && best.src != nil {
			// route server (RFC 7947): our AS is not added to learned paths
		} else if la := s.peer.localAS; la != 0 {
			if !s.peer.cfg.LocalASReplace {
				b.prependOut(a, s)
			}
			a.prepend(la)
		} else {
			b.prependOut(a, s)
		}
		a.OriginatorID, a.ClusterList = netip.Addr{}, nil // never leave the AS
		a.HasLocalPref = false
		if best.src != nil && !s.peer.cfg.RouteServerClient {
			a.HasMED = false // MED is non-transitive across ASes
		}
	}
	if fam == famRTC && s.peer.cfg.RRClient && rtcOrigin(best.NLRI.Prefix) == b.cfg.ASN {
		a.OriginatorID = b.routerID
		a.NextHop, a.LinkLocal = s.localAddr, netip.Addr{}
		if !a.NextHop.IsValid() {
			a.NextHop = s.local4
		}
	}
	b.bwOut(s, best, a, nhSelf) // bgp_linkbw.go
	a = b.exportPolicy(s, best, a)
	if a != nil {
		aigpOut(s, best, a)  // bgp_aigp.go
		b.sidOut(s, best, a) // bgp_prefixsid.go
	}
	a = keepLLGRStale(best, a) // bgp_llgr.go
	if fam.flow() && a != nil && !discardAction(a) {
		return nil
	}
	if a != nil && (isVPN(fam) || isMVPN(fam)) && s.families[famRTC] && !s.rtc.permits(a.ExtCommunities) {
		return nil
	}
	if a != nil && s.peer.cfg.overlay() {
		a.NextHop, a.LinkLocal = b.mesh.id, netip.Addr{}
		if best.src != nil {
			a.NextHop = best.Attrs.NextHop
		}
	}
	if a != nil && !b.attrsFit(s, best.NLRI, a) {
		return nil // withdrawn instead, so the neighbor does not keep an older version
	}
	return a
}

// updateRoom is what an UPDATE needs besides the path attributes for one route: the
// header, the two length fields, MP_REACH_NLRI's own fields with the longest next hop,
// and a generous NLRI (an EVPN MAC/IP route is 54 bytes).
const updateRoom = bgpHeaderLen + 4 + 4 + 5 + 32 + 64

// attrsFit reports whether a route with these attributes fits in one UPDATE (4096
// bytes). One that does not, say from a long AS path or thousands of communities, is
// not advertised: a longer message makes the neighbor reset the session.
func (b *BGP) attrsFit(s *session, n nlri, a *pathAttrs) bool {
	room := updateRoom
	if n.Fam == famLS {
		room += len(n.EVPN)
	}
	if len(encodeAttrs(a, s.as4, a.NextHop.Is4()))+room <= bgpMaxLen {
		return true
	}
	if n.Fam == famLS && a.LinkState != nil {
		b.lsShrink(s, n, a) // bgp_ls.go
		if len(encodeAttrs(a, s.as4, a.NextHop.Is4()))+room <= bgpMaxLen {
			return true
		}
	}
	s.peer.oversize.Add(1)
	if now := time.Now(); now.Sub(s.oversizeLog) >= time.Minute {
		s.oversizeLog = now
		b.log.Warn("route not advertised: its path attributes do not fit in a BGP message",
			"peer", s.peer.name(), "prefix", n.String(), "as_path_length", a.asPathLen(),
			"communities", len(a.Communities)+len(a.ExtCommunities)+len(a.LargeCommunities), "total", s.peer.oversize.Load())
	}
	return false
}

// ---------------------------------------------------------------- status

type BGPNeighborStatus struct {
	Address  string `json:"address"`
	RemoteAS uint32 `json:"remote_as"`
	// LocalAS is the AS this neighbor sees ("local-as"), set only when one is in effect
	LocalAS          uint32         `json:"local_as,omitempty"`
	LocalASNoPrepend bool           `json:"local_as_no_prepend,omitempty"`
	LocalASReplace   bool           `json:"local_as_replace_as,omitempty"`
	Type             string         `json:"type"`
	State            string         `json:"state"`
	RouterID         string         `json:"router_id,omitempty"`
	Uptime           string         `json:"uptime,omitempty"`
	Families         []string       `json:"families,omitempty"`
	PfxRcvd          map[string]int `json:"prefixes_received,omitempty"`
	PfxSent          map[string]int `json:"prefixes_sent,omitempty"`
	MsgIn            uint64         `json:"msg_in"`
	MsgOut           uint64         `json:"msg_out"`
	// RFC 7606: UPDATEs whose routes were treated as withdrawn, and malformed
	// attributes that were dropped, since the daemon started.
	Malformed uint64 `json:"malformed_updates,omitempty"`
	Discarded uint64 `json:"discarded_attributes,omitempty"`
	// routes not advertised because their attributes do not fit in a message
	Oversize  uint64 `json:"oversize_routes,omitempty"`
	LSIgnored uint64 `json:"malformed_link_state,omitempty"` // malformed link-state NLRI (bgp_ls.go)
	LastError string `json:"last_error,omitempty"`
	// InboundRefused is why connections the neighbor opens cannot be verified, with a key
	InboundRefused string            `json:"inbound_refused,omitempty"`
	Description    string            `json:"description,omitempty"`
	Configured     []string          `json:"configured_families,omitempty"`
	SoftIn         bool              `json:"soft_reconfiguration_inbound,omitempty"`
	AdjIn          map[string]int    `json:"prefixes_stored,omitempty"` // pre-policy, with soft-reconfiguration
	RouteRefresh   bool              `json:"route_refresh,omitempty"`
	AddPath        map[string]string `json:"addpath,omitempty"` // family -> "RX", "TX" or "RX and TX" (negotiated)
	// GR is the graceful restart state with this neighbor (bgp_grrestart.go)
	GR        *BGPNeighborGR `json:"graceful_restart,omitempty"`
	PeerGroup string         `json:"peer_group,omitempty"`
	// peer templates the neighbor inherits (bgp_template.go)
	InheritSession string `json:"inherit_peer_session,omitempty"`
	InheritPolicy  string `json:"inherit_peer_policy,omitempty"`
	// Unnumbered is set for an interface neighbor, whose Address is the interface name
	Unnumbered *UnnumberedStatus `json:"unnumbered,omitempty"`
	// Role is set with "local-role" or when the neighbor announces a role (bgp_role.go)
	Role *BGPNeighborRole `json:"role,omitempty"`
	// Slow is the output queue and the slow peer state (bgp_slowpeer.go)
	Slow *BGPNeighborSlow `json:"slow_peer,omitempty"`
	// ORF is the outbound route filtering negotiated, by family (bgp_orf.go)
	ORF map[string]BGPNeighborORF `json:"outbound_route_filter,omitempty"`
	// PrefixSIDIgnored: it sends prefix SIDs, but is outside of the domain (bgp_prefixsid.go)
	PrefixSIDIgnored bool `json:"prefix_sid_ignored,omitempty"`
}

type BGPRouteStatus struct {
	Validation  string `json:"rpki,omitempty"`
	ASPA        string `json:"aspa,omitempty"` // AS path validation (aspa.go)
	SID         string `json:"sid,omitempty"`  // SRv6 SID (srv6_bgp.go)
	SIDBehavior string `json:"sid_behavior,omitempty"`
	OTC         uint32 `json:"only_to_customer,omitempty"` // the AS in the OTC attribute (bgp_role.go)
	Family      string `json:"family"`
	Prefix      string `json:"prefix"`
	Best        bool   `json:"best"`
	Internal    bool   `json:"internal,omitempty"`
	PeerID      string `json:"peer_router_id,omitempty"`
	Age         string `json:"age,omitempty"`
	NextHop     string `json:"next_hop"`
	From        string `json:"from"`
	ASPath      string `json:"as_path"`
	Origin      string `json:"origin"`
	MED         string `json:"med"`
	LocalPref   string `json:"local_pref"`
	ExtComm     string `json:"ext_communities,omitempty"`
	Labels      string `json:"labels,omitempty"`
	Weight      uint32 `json:"weight"`
	Comm        string `json:"communities,omitempty"`
	LargeComm   string `json:"large_communities,omitempty"`
	// Inaccessible: the next hop is unreachable, so the path takes no part in best
	// path selection. IGPMetric is the metric of the route to the next hop.
	Inaccessible bool   `json:"inaccessible,omitempty"`
	IGPMetric    uint32 `json:"igp_metric,omitempty"`
	Imported     string `json:"imported_from,omitempty"` // VRF: the VPN route this was imported from
	Gateway      string `json:"gateway,omitempty"`       // the gateway of a type 5 route, in the VRF (evpn_gwip.go)
	RD           string `json:"rd,omitempty"`            // VPN families: the route distinguisher (Prefix is the plain prefix)
	LeakedFrom   string `json:"leaked_from,omitempty"`   // VRF: leaked from this local VRF (vrfleak_bgp.go)
	BestReason   string `json:"best_reason,omitempty"`   // the best path: the selection step that decided
	Stale        bool   `json:"stale,omitempty"`         // kept for a restarting neighbor (graceful restart)
	// InLabel is the label this router advertises the best path with: a number,
	// imp-null, or empty for none (bgp_labels.go; "show bgp ... labels")
	InLabel string `json:"in_label,omitempty"`
	// Backup: installed behind the best path (bgp_pic.go). BestExternal: advertised to
	// internal neighbors beside the best path (bgp_bestext.go). Multipath: shares the
	// traffic with the best path.
	Backup       bool    `json:"backup,omitempty"`
	BestExternal bool    `json:"best_external,omitempty"`
	Multipath    bool    `json:"multipath,omitempty"`
	AIGP         *uint64 `json:"aigp,omitempty"`           // accumulated IGP metric (bgp_aigp.go)
	DomainPath   string  `json:"domain_path,omitempty"`    // D-PATH: the domains it has left (evpn_border.go)
	SRPolicy     bool    `json:"sr_policy_used,omitempty"` // a policy that is for this router (bgp_srpolicy.go)
	FIB          string  `json:"fib_suppress,omitempty"`   // "pending" or "failed": not advertised (bgp_fibpending.go)

	// PrefixSID is the label index of labeled unicast (bgp_prefixsid.go)
	PrefixSID *BGPRouteSID `json:"prefix_sid,omitempty"`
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
				rcvd[x.src][x.src.wireFamily(n.Fam).String()]++
			}
		}
	}
	stored := map[*session]map[string]int{}
	for s := range b.sessions {
		m := map[string]int{}
		for n := range s.adjOut {
			m[s.wireFamily(n.Fam).String()]++
		}
		if s.peer.cfg.discovery() {
			if rcvd[s] == nil {
				rcvd[s] = map[string]int{}
			}
			for id := range s.wgIn {
				rcvd[s][prefixNLRI(netip.PrefixFrom(id, id.BitLen())).Fam.String()]++
			}
			for id := range s.wgOut {
				m[prefixNLRI(netip.PrefixFrom(id, id.BitLen())).Fam.String()]++
			}
		}
		sent[s] = m
		if s.adjIn != nil {
			st := map[string]int{}
			for k := range s.adjIn {
				st[s.wireFamily(k.n.Fam).String()]++
			}
			stored[s] = st
		}
	}
	grs := b.grNeighbors()
	leaks, noSID := map[*session]int{}, map[*session]bool{}
	slow, orf := map[*session]*BGPNeighborSlow{}, map[*session]map[string]BGPNeighborORF{}
	for s := range b.sessions {
		slow[s], orf[s] = b.slowStatus(s, time.Now()), s.orfStatus() // bgp_slowpeer.go, bgp_orf.go
		leaks[s], noSID[s] = len(s.leaks), s.sidIgnored
	}
	b.mu.Unlock()
	var out []BGPNeighborStatus
	for _, p := range b.peerMap() {
		refused := b.inboundProblem(p) // bgp_listen.go
		p.mu.Lock()
		st := BGPNeighborStatus{
			Address: p.name(), RemoteAS: p.remoteAS(), State: p.state, Type: "ebgp",
			MsgIn: p.msgIn.Load(), MsgOut: p.msgOut.Load(), Malformed: p.malformed.Load(), Discarded: p.discarded.Load(), Oversize: p.oversize.Load(), LSIgnored: p.lsBad.Load(), LastError: p.lastError, Description: p.cfg.Description,
			SoftIn: p.cfg.SoftReconfigIn,
		}
		if p.confed {
			st.Type = "confed"
		}
		if p.ibgp {
			st.Type = "ibgp"
		}
		if p.localAS != 0 {
			st.LocalAS, st.LocalASNoPrepend, st.LocalASReplace = p.localAS, p.cfg.LocalASNoPrepend, p.cfg.LocalASReplace
		}
		for _, f := range p.families {
			st.Configured = append(st.Configured, f.String())
		}
		sort.Strings(st.Configured)
		if p.noFamily {
			st.State, st.LastError = "Idle", "not active in any address family" // bgp_af.go
		}
		if s := p.est; s != nil {
			st.RouterID = s.remoteID.String()
			st.Slow, st.ORF, st.PrefixSIDIgnored = slow[s], orf[s], noSID[s]
			st.Uptime = time.Since(p.upSince).Round(time.Second).String()
			st.PfxRcvd, st.PfxSent, st.AdjIn, st.RouteRefresh = rcvd[s], sent[s], stored[s], s.refresh
			for f := range s.families {
				switch rx, tx := s.addRX[f], s.addTX[f]; {
				case rx && tx:
					st.AddPath = mapSet(st.AddPath, f.String(), "RX and TX")
				case rx:
					st.AddPath = mapSet(st.AddPath, f.String(), "RX")
				case tx:
					st.AddPath = mapSet(st.AddPath, f.String(), "TX")
				}
			}
			for f := range s.families {
				st.Families = append(st.Families, f.String())
			}
			sort.Strings(st.Families)
			if st.PfxRcvd == nil {
				st.PfxRcvd = map[string]int{}
			}
		}
		st.Unnumbered, st.InboundRefused = p.unnumStatus(), refused
		st.GR = grs[p]
		st.Role = p.roleStatus(leaks[p.est])                                            // bgp_role.go
		st.InheritSession, st.InheritPolicy = p.cfg.InheritSession, p.cfg.InheritPolicy // bgp_template.go
		st.PeerGroup = p.cfg.PeerGroup
		if st.GR == nil && b.cfg.GracefulRestart && !p.cfg.GracefulRestartDisable {
			st.GR = &BGPNeighborGR{Advertised: true, RestartTime: orInt(b.cfg.RestartTime, 120)}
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
	lu := map[afiSafi]bool{}
	for s := range b.sessions {
		lu[famIPv4] = lu[famIPv4] || s.families[famLU4]
		lu[famIPv6] = lu[famIPv6] || s.families[famLU6]
	}
	for _, n := range ns {
		d := b.dests[n]
		why := b.bestReason(d)
		for _, x := range d.paths {
			st := routeStatus(n, x, x == d.best)
			if x == d.best {
				st.BestReason = why
				st.InLabel = b.inLabelText(n, x, lu) // bgp_labels.go
				b.addSID(&st, n)                     // bgp_prefixsid.go
				st.FIB = []string{"", "pending", "failed"}[d.fib]
			}
			st.Backup, st.BestExternal, st.Multipath = x == d.backup, x == d.ext, slices.Contains(d.multi, x)
			st.SRPolicy = isSRPolicy(n.Fam) && x == d.best && x.src != nil && srPolicyForUs(x.Attrs, b.routerID)
			out = append(out, st)
		}
	}
	return out
}

// bestReason names the step of best-path selection that made d's best path win
// over the next best usable path ("show ip bgp PREFIX", as FRR shows it). Caller
// holds mu.
func (b *BGP) bestReason(d *bgpDest) string {
	if d.best == nil {
		return ""
	}
	var second *bgpPath
	for _, x := range d.paths {
		if x == d.best || x.damped || x.unreach {
			continue
		}
		if second == nil || b.better(x, second) {
			second = x
		}
	}
	if second == nil {
		return "First path received"
	}
	_, why := b.betterWhy(d.best, second)
	return why
}

// routeStatus describes one path for the API and CLI.
func routeStatus(n nlri, x *bgpPath, best bool) BGPRouteStatus {
	r := BGPRouteStatus{Validation: x.validation, ASPA: x.aspa, OTC: x.Attrs.OTC, Family: n.Fam.String(), Prefix: n.String(), Best: best, ASPath: x.Attrs.asPathString(),
		Origin: []string{"i", "e", "?"}[x.Attrs.Origin], From: "local", ExtComm: extCommsText(x.Attrs.ExtCommunities),
		Weight: x.weight, Comm: communitiesString(x.Attrs.Communities), LargeComm: largeCommsString(x.Attrs.LargeCommunities)}
	r.Inaccessible, r.IGPMetric, r.Stale = x.unreach, x.igp, x.stale
	r.PrefixSID = routeSID(x.Attrs)
	if isVPN(n.Fam) {
		r.RD, r.Prefix = n.RD.String(), n.Prefix.String()
	}
	if x.Attrs.NextHop.IsValid() {
		r.NextHop = x.Attrs.NextHop.String()
	} else if x.Attrs.LinkLocal.IsValid() {
		r.NextHop = x.Attrs.LinkLocal.String()
	} else if n.Fam.is6p() {
		r.NextHop = "::"
	} else {
		r.NextHop = "0.0.0.0"
	}
	if x.src != nil {
		r.From = x.src.peer.name()
		r.Internal = x.src.peer.ibgp
		if x.src.remoteID.IsValid() {
			r.PeerID = x.src.remoteID.String()
		}
	}
	if v := x.vpn; v != nil && v.SrcVRF != "" {
		r.Imported, r.LeakedFrom = v.From, v.SrcVRF
	} else if v != nil {
		r.From, r.Internal, r.Imported = peerName(v.PeerAddr), true, v.From
		if v.PeerID.IsValid() {
			r.PeerID = v.PeerID.String()
		}
		if x.overlay() {
			r.Gateway = v.Gateway.String()
		}
		if v.VNI != 0 {
			r.Labels = strconv.FormatUint(uint64(v.VNI), 10)
		} else if v.SID.IsValid() {
			r.SID = v.SID.String()
		} else if len(v.Labels) > 0 {
			r.Labels = strconv.FormatUint(uint64(v.Labels[0]), 10)
		}
	}
	if isVPN(n.Fam) || (n.Fam == famIPv4 || n.Fam == famIPv6) && len(x.extra) == 3 {
		if ls := labelsFromField(x.extra); len(ls) > 0 {
			r.Labels = strconv.FormatUint(uint64(ls[0]), 10)
		}
	}
	if svc, has := x.Attrs.srv6L3(); has && n.Fam != famEVPN { // srv6_bgp.go
		r.SIDBehavior = sidBehaviorName(svc.Behavior)
		if sid, _, err := srv6RouteSID(x, n.Fam.is6p()); err == nil {
			r.SID = sid.String()
		} else {
			r.SID = "unusable: " + err.Error()
		}
	}
	if n.Fam == famEVPN {
		r.evpnSIDs(n, x) // evpn_srv6.go
	}
	if !x.learned.IsZero() {
		r.Age = time.Since(x.learned).Round(time.Second).String()
	}
	r.DomainPath = dpathString(x.Attrs.DPath)
	if x.Attrs.HasAIGP {
		v := x.Attrs.AIGP
		r.AIGP = &v
	}
	if x.Attrs.HasMED {
		r.MED = strconv.FormatUint(uint64(x.Attrs.MED), 10)
	}
	if x.Attrs.HasLocalPref {
		r.LocalPref = strconv.FormatUint(uint64(x.Attrs.LocalPref), 10)
	}
	if _, l, _, ok := mvTunnel(x.Attrs.PMSI); ok && isMVPN(n.Fam) && l != 0 {
		r.Labels = strconv.FormatUint(uint64(l), 10)
	}
	if n.Fam == famVPLS {
		if vr, err := decodeVPLSKey(n.EVPN, x.extra); err == nil && vr.VBS > 0 {
			r.Labels = fmt.Sprintf("%d-%d", vr.LabelBase, vr.LabelBase+uint32(vr.VBS)-1)
		}
	}
	if n.Fam == famEVPN {
		if er, err := evpnFromKey(n.EVPN, x.extra); err == nil && len(er.Labels) > 0 {
			r.Labels = strconv.FormatUint(uint64(evpnLabelShown(er.Labels[0], x.Attrs.ExtCommunities)), 10)
			if gw := er.overlayGateway(); gw.IsValid() {
				r.Gateway = gw.String()
			}
		}
	}
	return r
}

// session returns a neighbor and its established session (nil if none).
func (b *BGP) session(addr string) (*session, *Peer, error) {
	a, err := parsePeerName(addr)
	if err != nil {
		return nil, nil, err
	}
	p := b.peerAt(a)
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
	out := []BGPRouteStatus{}
	for _, k := range sortedPathKeys(s.adjIn, nil) {
		n, e := k.n, s.adjIn[k]
		r := routeStatus(n, &bgpPath{NLRI: n, Attrs: e.attrs, extra: e.extra, src: s, rid: e.id}, false)
		if d := b.dests[n]; d != nil {
			for _, x := range d.paths {
				if x.src == s && x.rid == e.id {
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
		best := b.exportChoice(s, n, d.best) // bgp_bestext.go
		a := b.exportAttrs(s, best)
		if a == nil {
			continue
		}
		extra := b.shownOutLabel(s, n, a, best) // bgp_labels.go
		r := routeStatus(n, &bgpPath{NLRI: n, Attrs: a, extra: extra, weight: best.weight}, true)
		out = append(out, r)
	}
	return out, nil
}

// defaultOriginate advertises a default route to a neighbor configured with
// default-originate. The outbound route-map and prefix-list do not apply; the
// default-originate route-map, if any, is applied to the default route itself
// (a deny suppresses it). A real default route in the RIB is sent as usual.
func (b *BGP) defaultOriginate(s *session) {
	if !s.peer.cfg.DefaultOriginate || b.handing {
		return
	}
	for _, fam := range []afiSafi{famIPv4, famIPv6} {
		wire := s.wireFamily(fam)
		if only := s.peer.cfg.DefaultOriginateFamilies; !s.families[wire] || len(only) > 0 && !slices.Contains(only, strings.TrimSuffix(fam.String(), "-unicast")) {
			continue
		}
		p := netip.PrefixFrom(netip.IPv4Unspecified(), 0)
		if fam == famIPv6 {
			p = netip.PrefixFrom(netip.IPv6Unspecified(), 0)
		}
		n := prefixNLRI(p)
		a := &pathAttrs{Origin: originIGP}
		b.otcOut(s, fam, a) // bgp_role.go
		if s.peer.ibgp || s.peer.confed {
			a.LocalPref, a.HasLocalPref = 100, true
		}
		if !s.peer.ibgp {
			b.prependOut(a, s)
		}
		if fam == famIPv4 {
			a.NextHop, a.LinkLocal, _ = s.selfNextHop4(fam)
		} else {
			a.NextHop, a.LinkLocal = s.local6, s.local6LL
			if !a.NextHop.IsValid() {
				a.NextHop, a.LinkLocal = s.linkLocalOnly()
			}
		}
		if !a.NextHop.IsValid() {
			continue
		}
		if rm := s.peer.cfg.DefaultOriginateMap; rm != "" {
			r := &polRoute{n: n, a: a, peer: s.peer.addr, ebgpOut: !s.peer.ibgp}
			if !b.pol.Apply(rm, r) {
				continue
			}
		}
		if b.cfg.RequirePolicy && !s.peer.ibgp && !s.peer.confed {
			a = b.exportPolicy(s, &bgpPath{NLRI: n, Attrs: a}, a)
			if a == nil {
				if _, sent := s.adjOut[n]; sent {
					b.exportTo(s, n, nil)
				}
				continue
			}
		}
		s.adjOut[n] = struct{}{}
		if wire.labeled() {
			n.Fam = wire
			s.enqueue(encodeMPUpdate(wire, a, []nlri{n}, nil, s.as4, func(nlri) []byte { return s.nullLabel(wire) }))
			continue
		}
		// with ADD-PATH every NLRI carries an identifier; real paths count from 1
		var ids []uint32
		if s.addTX[fam] {
			ids = []uint32{0}
		}
		if fam == famIPv4 && !a.NextHop.Is6() {
			s.enqueue(encodeUpdate(&bgpUpdateMsg{Attrs: a, NLRI: []netip.Prefix{p}, NLRIIDs: ids}, s.as4))
		} else {
			s.enqueue(encodeMPUpdateAP(fam, a, []nlri{n}, ids, nil, nil, s.as4, func(nlri) []byte { return nil }))
		}
	}
}
