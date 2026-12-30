package main

import (
	"errors"
	"fmt"
	"hash/fnv"
	"net"
	"net/netip"
	"slices"
	"syscall"
	"time"
)

// The MAC table of an EVPN instance: which VTEP or Ethernet segment each MAC of a VNI
// is behind. Three things decide: what the dataplane learned on the access ports, the
// type 2 routes of the other VTEPs, and the state of the Ethernet segments.
//
//   - A MAC that turns up on an access port while another VTEP advertises it has moved
//     here: it is advertised with the next sequence number (RFC 7432 section 15), and
//     the other VTEP withdraws its route. With equal numbers the lowest VTEP address
//     wins. A MAC that keeps moving (a loop, or the same address twice) is left where
//     it is for a while.
//   - A MAC on an Ethernet segment is the same MAC on every VTEP of the segment. A VTEP
//     that hears of it from another one puts it on its own port-channel and advertises
//     it too, marked as a proxy, so that it survives the loss of the VTEP that heard it.
//     A proxy does not count as having heard the MAC: once no VTEP hears it, all drop
//     it after the hold time.

// localMAC is a MAC in the dataplane's table on an access port.
type localMAC struct {
	MAC  net.HardwareAddr
	Port string
	Ext  bool // put there by this router (a MAC of an Ethernet segment)
	Age  time.Duration
	// a configured MAC (evpn_mobility.go), and which device its port is
	Static bool
	heard  bool // the dataplane has learned it as well: an entry of another VTEP is gone
	portID int
	Gone   bool // not in the table, although this router wrote it as another VTEP's (lostFDB)
}

// evpnLocal is a MAC this VTEP advertises.
type evpnLocal struct {
	esi     esiID // its Ethernet segment, zero on a single-homed port
	port    string
	seq     uint32
	dynamic bool      // the dataplane has learned it itself
	active  bool      // heard here
	static  bool      // configured here (evpn_mobility.go)
	sticky  bool      // advertised as one that does not move
	added   time.Time // when the entry was written, if this router did
	hold    time.Time // when it goes, if no VTEP hears it
	n       nlri
	sent    string // what is advertised
	crowded bool   // more addresses than hostsPerMAC, logged
}

const (
	fdbNone  = iota
	fdbVTEP  // behind one VTEP
	fdbGroup // behind the VTEPs of an Ethernet segment
	fdbPort  // on this VTEP's port of an Ethernet segment, written by this router
)

type evpnFDB struct {
	kind uint8
	vtep netip.Addr
	esi  esiID
	port string
	// MPLS: the label of the route
	label uint32
}

// MAC moves: a MAC that moved here more often than the limit within the window stays where
// the other VTEPs say it is for a while (evpn_mobility.go).
type evpnMoves struct {
	at     []time.Time
	frozen time.Time // until then
}

// moved records a move of a MAC or IP address here and reports whether it may be advertised.
func (e *EVPN) moved(v *evpnVNI, mac string) bool {
	m := v.moves[mac]
	if m == nil {
		m = &evpnMoves{}
		v.moves[mac] = m
	}
	now, lim := e.now(), e.mobil.limitOf(mac)
	if now.Before(m.frozen) {
		return false
	}
	m.at = slices.DeleteFunc(m.at, func(t time.Time) bool { return now.Sub(t) > lim.Window })
	m.at = append(m.at, now)
	if len(m.at) > lim.Limit {
		m.at, m.frozen = nil, now.Add(lim.freeze())
		if a, err := netip.ParseAddr(mac); err == nil {
			e.log.Warn("duplicate ip address: it keeps moving between MAC addresses, not advertised from here for a while (two hosts with one address)",
				"vni", v.vni, "ip", a, "moves", lim.Limit, "for", lim.forHowLong())
			return false
		}
		e.log.Warn("duplicate mac: it keeps moving between VTEPs, not advertised for a while (a loop, or two hosts with one address)",
			"vni", v.vni, "mac", mac, "moves", lim.Limit, "for", lim.forHowLong())
		return false
	}
	return true
}

func (e *EVPN) localTable(v *evpnVNI) ([]localMAC, error) {
	if e.mh.dp != nil {
		return e.mh.dp.LocalFDB(v)
	}
	macs, err := e.dp.LocalMACs(v)
	var out []localMAC
	for _, m := range macs {
		out = append(out, localMAC{MAC: m})
	}
	return out, err
}

// pollLocal follows the MACs learned on the access ports.
func (e *EVPN) pollLocal() {
	e.mu.Lock()
	defer e.mu.Unlock()
	begin := time.Now()
	heard := e.irb.takeHeard()
	e.mh.run()
	var hosts map[int][]hostNeigh
	hostsRead := false
	for _, v := range e.sortedVNIs() {
		if g := v.joins(); g != nil && g.skips(v) {
			continue
		}
		macs, err := e.localTable(v)
		if err != nil {
			e.log.Warn("fdb read", "vni", v.vni, "err", err)
			continue
		}
		macs, gone := e.takeGone(v, macs)
		e.learn(v, macs)
		for _, mac := range gone {
			e.selectMAC(v, mac)
		}
		e.mh.forgetLately(v)
		if !e.irb.started || e.irb.dp == nil || !e.irb.vni(v).Learn {
			continue
		}
		if !hostsRead { // one table for all VNIs
			hostsRead = true
			if hosts, err = e.irb.dp.Hosts(); err != nil {
				e.log.Warn("neighbor table read", "err", err)
			}
		}
		if hosts != nil {
			e.learnHosts(v, hosts[v.brIdx], heard[v.vni])
			if g := v.joins(); g != nil && g.joint() {
				for mac := range v.local {
					g.selectMAC(mac) // the VTEPs hear of the addresses
				}
			}
		}
	}
	if e.irb.started {
		e.irb.advertiseSVIs()
	}
	e.irb.polled(time.Since(begin))
}

func (e *EVPN) learn(v *evpnVNI, macs []localMAC) {
	if g := v.joins(); g != nil && g.joint() {
		g.learn(macs) // evpn_multisite_mac.go
		return
	}
	if e.mpls != nil {
		macs = e.learnPW(v, macs)
	}
	now := e.now()
	seen := map[string]bool{}
	macs = e.withStatics(v, macs)
	for _, m := range macs {
		k := m.MAC.String()
		seg := e.mh.onPort(v.vni, m.Port)
		l := v.local[k]
		if isProbeMAC(k) {
			continue
		}
		if m.Ext {
			if l != nil && !l.dynamic && l.port == m.Port {
				seen[k] = true
				// traffic refreshes the entry: its age is less than the time it is there
				l.active = m.Age < time.Duration(e.mh.plan.Aging)*time.Second && now.Sub(l.added) > m.Age+time.Second
			} else if seg != nil && v.fdb[k].kind != fdbPort {
				e.warn("fdb del", e.mh.dp.DelSegmentMAC(v, m.Port, m.MAC)) // left over from an earlier run
			}
			continue
		}
		var esi esiID
		if seg != nil {
			if !seg.up || !seg.forwards(v.vni) {
				continue
			}
			esi = seg.ESI
		}
		if l != nil && l.esi == esi {
			seen[k] = true
			l.dynamic, l.active, l.static, l.port = true, true, m.Static, m.Port
			continue
		}
		best := e.bestRoute(v, k)
		var seq uint32
		if best != nil && (best.esi != esi || esi.isZero()) {
			if m.Static {
				if best.sticky && best.beats(0, true, e.vtep) {
					e.claimed(v, k, claimedTwice, best.vtep)
					if m.heard {
						e.forgetFDB(v, k) // write it again
					}
					e.selectMAC(v, k)
					continue
				}
			} else if best.sticky || !e.moved(v, k) {
				if best.sticky {
					e.claimed(v, k, claimedHere, best.vtep)
				}
				e.forgetFDB(v, k) // the dataplane has moved the entry: write it again
				e.selectMAC(v, k)
				continue
			}
			if !best.sticky {
				seq = best.seq + 1
			}
		} else if best != nil {
			seq = best.seq
		}
		if l != nil { // from one of this VTEP's segments or ports to another
			seq = max(seq, l.seq+1)
			e.dropLocal(v, k)
		}
		seen[k] = true
		v.local[k] = &evpnLocal{esi: esi, port: m.Port, seq: seq, dynamic: true, active: true, static: m.Static}
		if !esi.isZero() {
			e.mh.known(m.Port, m.MAC, true)
		}
		e.log.Info("local mac learned", "vni", v.vni, "mac", k, "port", m.Port, "seq", seq)
	}
	for k, l := range v.local {
		if !seen[k] {
			if l.esi.isZero() {
				e.log.Info("local mac aged out", "vni", v.vni, "mac", k)
				e.dropLocal(v, k)
			} else {
				l.dynamic, l.active, l.static = false, false, false
			}
		}
		e.selectMAC(v, k)
	}
	e.placeStatics(v, macs)
	e.forgetMoves(v)
}

// forgetMoves drops old moves.
func (e *EVPN) forgetMoves(v *evpnVNI) {
	now := e.now()
	for k, m := range v.moves {
		if now.After(m.frozen) && (len(m.at) == 0 || now.Sub(m.at[len(m.at)-1]) > e.mobil.limitOf(k).Window) {
			delete(v.moves, k)
		}
	}
}

// dropLocal withdraws this VTEP's route for a MAC.
func (e *EVPN) dropLocal(v *evpnVNI, mac string) {
	l := v.local[mac]
	if l == nil {
		return
	}
	delete(v.local, mac)
	if l.sent != "" {
		e.retract(l.n)
	}
	if !l.esi.isZero() {
		m, _ := net.ParseMAC(mac)
		e.mh.known(l.port, m, false)
	}
}

// macRoute stores, replaces or (p nil) removes a type 2 route of another VTEP.
func (e *EVPN) macRoute(v *evpnVNI, n nlri, mac string, p *evpnProg) {
	rs := v.routes[mac]
	if old := rs[n]; old != nil {
		e.mh.macVTEP(v.vni, old, -1)
		if p == nil {
			e.mh.withdrawn(v, mac, old)
		}
	}
	if p != nil {
		if rs == nil {
			rs = map[nlri]*evpnProg{}
			v.routes[mac] = rs
		}
		rs[n] = p
		e.mh.macVTEP(v.vni, p, 1)
		delete(v.pw, mac) // the latest news counts (RFC 8560)
	} else if delete(rs, n); len(rs) == 0 {
		delete(v.routes, mac)
		delete(v.claims, mac)
	}
	e.selectMAC(v, mac)
}

// bestRoute is the route of another VTEP that says where a MAC is: the latest move,
// then the lowest VTEP address. Routes that lead nowhere do not count.
func (e *EVPN) bestRoute(v *evpnVNI, mac string) *evpnProg {
	var best *evpnProg
	for _, r := range v.routes[mac] {
		if !e.mh.usable(v, r) || v.echo(r) {
			continue
		}
		if best == nil || r.sticky != best.sticky && r.sticky ||
			r.sticky == best.sticky && (r.seq > best.seq || r.seq == best.seq && r.vtep.Less(best.vtep)) {
			best = r
		}
	}
	return best
}

// selectMAC decides where a MAC is and makes the advertisement and the dataplane say so.
func (e *EVPN) selectMAC(v *evpnVNI, mac string) {
	if g := v.joins(); g != nil && g.takes(v, mac) {
		return
	}
	l, best := v.local[mac], e.bestRoute(v, mac)
	if l != nil && best != nil && (l.esi != best.esi || l.esi.isZero()) {
		switch {
		case best.beats(l.seq, l.static || l.sticky, e.vtep):
			e.log.Info("mac is behind another vtep", "vni", v.vni, "mac", mac, "vtep", best.vtep, "seq", best.seq)
			if l.static {
				e.claimed(v, mac, claimedTwice, best.vtep)
			}
			e.dropLocal(v, mac)
			l = nil
		case l.static && best.sticky:
			e.claimed(v, mac, claimedTwice, best.vtep)
		case l.static && best.seq > l.seq:
			e.claimed(v, mac, claimedThere, best.vtep)
		}
	}
	heard, static := false, false // by, or on, another VTEP of the segment
	if best != nil && !best.esi.isZero() {
		for _, r := range v.routes[mac] {
			heard = heard || r.esi == best.esi && !r.proxy
			static = static || r.esi == best.esi && !r.proxy && r.sticky
		}
	}
	if l == nil && best != nil && heard {
		if port := e.mh.portOf(best.esi, v.vni); port != "" {
			l = &evpnLocal{esi: best.esi, port: port, seq: best.seq}
			v.local[mac] = l
			m, _ := net.ParseMAC(mac)
			e.mh.known(port, m, true)
		}
	}
	if l != nil && !l.esi.isZero() {
		if best != nil && best.esi == l.esi {
			l.seq = max(l.seq, best.seq)
		} else {
			heard, static = false, false
		}
		switch now := e.now(); {
		case l.active || heard:
			l.hold = time.Time{}
		case l.hold.IsZero():
			l.hold = now.Add(time.Duration(e.mh.plan.Hold) * time.Second)
		case !now.Before(l.hold):
			e.log.Info("mac of an ethernet segment aged out", "vni", v.vni, "mac", mac, "esi", l.esi)
			e.dropLocal(v, mac)
			l = nil
		}
	}
	var want evpnFDB
	switch {
	case l != nil:
		if !l.dynamic {
			want = evpnFDB{kind: fdbPort, port: l.port}
		}
	case v.pw[mac] != nil: // the bridge has it on a pseudowire
	case best != nil:
		want = e.mh.remoteFDB(v, mac, best)
	}
	e.setFDB(v, mac, want)
	if l = v.local[mac]; l != nil {
		// the MAC of a segment is static on all its VTEPs, as long as the one that has it
		// configured says so: only a proxy repeats it
		l.sticky = l.static || !l.esi.isZero() && !l.active && static
		e.advertiseMAC(v, mac, l)
	}
	e.hostsOf(v, mac) // its addresses go where it is (evpn_host.go)
}

func (e *EVPN) advertiseMAC(v *evpnVNI, mac string, l *evpnLocal) {
	m, _ := net.ParseMAC(mac)
	n, extra := (&evpnRoute{Type: evpnMACIP, RD: v.rd, ESI: l.esi, MAC: m, Labels: []uint32{v.labelField()}}).nlri()
	a := e.attrs(v, false)
	if l.seq > 0 || l.sticky {
		a.ExtCommunities = append(a.ExtCommunities, macMobilityEC(l.seq, l.sticky))
	}
	if !l.esi.isZero() && !l.active {
		a.ExtCommunities = append(a.ExtCommunities, ndProxyEC())
	}
	if s := fmt.Sprint(l.esi, l.seq, l.sticky, l.active || l.esi.isZero()); s != l.sent {
		l.n, l.sent = n, s
		e.announce(n, a, extra)
	}
}

func (e *EVPN) warn(what string, err error) {
	if err != nil && !errors.Is(err, syscall.ENOENT) {
		e.log.Warn(what, "err", err)
	}
}

// forgetFDB: the dataplane has not got the entry of a MAC any more.
func (e *EVPN) forgetFDB(v *evpnVNI, mac string) {
	f, had := v.fdb[mac]
	delete(v.fdb, mac)
	if had && e.mpls != nil && f.kind == fdbVTEP {
		e.mpls.unref(evNHKey{v.vni, f.vtep, f.label})
	}
}

// lostFDB lists the entries of other VTEPs that a bridge should have, and has not: a frame
// of somebody else with the address moved the entry to another port, and that port went down
// before this router looked at the table. there are the addresses the bridge has on any port.
func lostFDB(v *evpnVNI, there map[string]bool) (out []localMAC) {
	sides := []*evpnVNI{v}
	if g := v.joins(); g != nil && g.joint() {
		sides = []*evpnVNI{g.xv, g.mv}
	}
	for _, s := range sides {
		for k, f := range s.fdb {
			if (f.kind == fdbVTEP || f.kind == fdbGroup) && !there[k] {
				if m, err := net.ParseMAC(k); err == nil {
					out = append(out, localMAC{MAC: m, Gone: true})
				}
			}
		}
	}
	return out
}

const evpnRewriteAgain = time.Minute // an entry the dataplane refuses is not tried every second

// takeGone takes the lost entries out of a table and forgets them, so that they are written again.
func (e *EVPN) takeGone(v *evpnVNI, macs []localMAC) (rest []localMAC, gone []string) {
	now := e.now()
	for k, t := range v.rewrote {
		if now.Sub(t) >= evpnRewriteAgain {
			delete(v.rewrote, k)
		}
	}
	for _, m := range macs {
		k := m.MAC.String()
		if !m.Gone {
			rest = append(rest, m)
		} else if _, lately := v.rewrote[k]; !lately {
			v.rewrote[k] = now
			gone = append(gone, k)
			e.forgetFDB(v, k)
			if g := v.joins(); g != nil && g.joint() {
				g.x.forgetFDB(g.xv, k)
				g.m.forgetFDB(g.mv, k)
			}
		}
	}
	return rest, gone
}

// setFDB moves the dataplane's entry of a MAC to where it should be.
func (e *EVPN) setFDB(v *evpnVNI, mac string, want evpnFDB) {
	have := v.fdb[mac]
	if have == want {
		return
	}
	if v.gw != nil && v == v.gw.xv && !v.gw.hasDevice() {
		return // tick selects them all when the device is there
	}
	m, _ := net.ParseMAC(mac)
	if want.kind != fdbNone {
		e.dropStatic(v, mac) // it would hold the MAC on its port
	}
	if e.mpls != nil {
		e.mpls.setFDB(v, mac, m, have, want)
		return
	}
	mh := e.mh.dp
	// An entry of the same kind is replaced; another kind is a different entry.
	switch {
	case have.kind == want.kind:
	case have.kind == fdbVTEP:
		if want.kind == fdbNone {
			e.log.Info("remote mac removed", "vni", v.vni, "mac", mac, "vtep", have.vtep)
		}
		e.warn("fdb del", e.dp.DelRemoteMAC(v, m, have.vtep))
	case have.kind == fdbGroup:
		e.warn("fdb del", mh.DelGroupMAC(v, m))
	case have.kind == fdbPort && want.kind == fdbNone:
		e.warn("fdb del", mh.DelSegmentMAC(v, have.port, m))
	}
	switch want.kind {
	case fdbNone:
		delete(v.fdb, mac)
		return
	case fdbVTEP:
		e.log.Info("remote mac installed", "vni", v.vni, "mac", mac, "vtep", want.vtep)
		e.warn("fdb add", e.dp.AddRemoteMAC(v, m, want.vtep))
	case fdbGroup:
		e.log.Info("remote mac installed", "vni", v.vni, "mac", mac, "esi", want.esi)
		e.warn("fdb add", mh.AddGroupMAC(v, m, e.mh.groups[mhKey{want.esi, v.vni}].id))
	case fdbPort:
		e.warn("fdb add", mh.AddSegmentMAC(v, want.port, m))
		if l := v.local[mac]; l != nil {
			l.added = e.now()
		}
	}
	v.fdb[mac] = want
}

// pickVTEP spreads the MACs of a segment over its VTEPs where the dataplane cannot
// spread their flows.
func pickVTEP(mac string, vteps []netip.Addr) netip.Addr {
	h := fnv.New32a()
	h.Write([]byte(mac))
	return vteps[h.Sum32()%uint32(len(vteps))]
}
