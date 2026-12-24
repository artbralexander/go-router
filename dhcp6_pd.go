package main

import (
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"
	"time"
)

// ============================================================================
// DHCPv6 prefix delegation server (RFC 8415 IA_PD), as on IOS:
//
//	ipv6 local pool CUSTOMERS 2001:db8:100::/40 56
//	ipv6 dhcp pool lan2
//	 prefix-delegation pool CUSTOMERS lifetime 86400 43200
//	 prefix-delegation 2001:db8:200::/48 0003000102aabbccddee
//
// A pool named after an interface serves the routers on that link; a pool with
// "link-address PREFIX" serves requests relayed from that link (and "vrf NAME"
// receives them in a VRF). Each bound prefix gets a route through the requesting
// router (its link-local address, or the relay agent's address when that agent is
// on a connected network), in the RIB of the pool's VRF, with protocol dhcp6-pd.
// ============================================================================

// IPv6LocalPool is "ipv6 local pool NAME PREFIX/LEN ASSIGNED-LEN".
type IPv6LocalPool struct {
	Name     string `json:"name"`
	Prefix   string `json:"prefix"`
	Assigned int    `json:"assigned_length"`
}

// DHCP6PDStatic is "prefix-delegation PREFIX/LEN DUID": a prefix reserved for a client.
type DHCP6PDStatic struct {
	Prefix string `json:"prefix"`
	DUID   string `json:"duid"`
}

const (
	dh6DefaultPDValid     = 2592000 // IOS: 30 days
	dh6DefaultPDPreferred = 604800  // IOS: 7 days
)

func (p *DHCP6IfaceConf) delegates() bool { return p.PDPool != "" || len(p.PDStatic) > 0 }
func (p *DHCP6IfaceConf) relayed() bool   { return p.LinkAddress != "" }
func (p *DHCP6IfaceConf) hasRange() bool  { return p.RangeStart != "" || p.RangeEnd != "" }

func (p *DHCP6IfaceConf) pdLifetimes() (valid, pref uint32) {
	valid, pref = dh6DefaultPDValid, dh6DefaultPDPreferred
	if p.PDValid > 0 {
		valid, pref = uint32(p.PDValid), uint32(p.PDPreferred)
	}
	return valid, pref
}

func parseLocalPool(lp IPv6LocalPool) (netip.Prefix, error) {
	pfx, err := netip.ParsePrefix(lp.Prefix)
	if err != nil || !pfx.Addr().Is6() || pfx.Addr().Is4In6() || pfx.Addr().Zone() != "" || pfx != pfx.Masked() ||
		!pfx.Addr().IsGlobalUnicast() || pfx.Bits() < 8 || pfx.Bits() > 64 && lp.Assigned != 128 {
		return netip.Prefix{}, fmt.Errorf("ipv6 local pool %s: expected a global IPv6 prefix /8 to /64 such as 2001:db8:100::/40, got %q", lp.Name, lp.Prefix)
	}
	if lp.Assigned == 128 { // single addresses for VPN clients (ipsec_access.go)
		if pfx.Bits() < 64 || pfx.Bits() > 120 {
			return netip.Prefix{}, fmt.Errorf("ipv6 local pool %s: a pool of single addresses (128) is a prefix /64 to /120, got %s", lp.Name, pfx)
		}
		return pfx, nil
	}
	if lp.Assigned < pfx.Bits() || lp.Assigned > 64 {
		return netip.Prefix{}, fmt.Errorf("ipv6 local pool %s: assigned length %d must be between %d and 64", lp.Name, lp.Assigned, pfx.Bits())
	}
	return pfx, nil
}

// validatePD checks the local pools and the prefix delegation, link address and VRF
// settings of the pools.
func (d *DHCP6Config) validatePD(c *Config) error {
	local := map[string]netip.Prefix{}
	for _, lp := range d.LocalPools {
		if lp.Name == "" || strings.ContainsAny(lp.Name, " \t\r\n") || len(lp.Name) > 64 {
			return fmt.Errorf("ipv6 local pool: bad name %q", lp.Name)
		}
		if _, dup := local[lp.Name]; dup {
			return fmt.Errorf("ipv6 local pool %s is defined twice", lp.Name)
		}
		pfx, err := parseLocalPool(lp)
		if err != nil {
			return err
		}
		for n, o := range local {
			if o.Overlaps(pfx) {
				return fmt.Errorf("ipv6 local pool %s overlaps pool %s", lp.Name, n)
			}
		}
		local[lp.Name] = pfx
	}
	static := map[netip.Prefix]string{}
	links := map[string][]netip.Prefix{}
	for _, p := range d.Interfaces {
		if p.PDPool != "" {
			if _, ok := local[p.PDPool]; !ok {
				return fmt.Errorf("%s: prefix-delegation pool %s: no such ipv6 local pool", p.Name, p.PDPool)
			}
			if slices.ContainsFunc(d.LocalPools, func(lp IPv6LocalPool) bool { return lp.Name == p.PDPool && lp.Assigned == 128 }) {
				return fmt.Errorf("%s: prefix-delegation pool %s holds single addresses (128)", p.Name, p.PDPool)
			}
		}
		if p.PDValid != 0 || p.PDPreferred != 0 {
			if p.PDPool == "" || p.PDValid < 60 || p.PDPreferred < 60 || p.PDPreferred > p.PDValid {
				return fmt.Errorf("%s: prefix-delegation lifetime: valid and preferred 60 seconds or more, preferred not above valid", p.Name)
			}
		}
		duids := map[string]bool{}
		for i := range p.PDStatic {
			s := &p.PDStatic[i]
			pfx, err := netip.ParsePrefix(s.Prefix)
			if err != nil || !pfx.Addr().Is6() || pfx.Addr().Is4In6() || pfx != pfx.Masked() || !pfx.Addr().IsGlobalUnicast() || pfx.Bits() < 8 || pfx.Bits() > 64 {
				return fmt.Errorf("%s: prefix-delegation %s: expected a global IPv6 prefix /8 to /64", p.Name, s.Prefix)
			}
			duid, err := normClientID(s.DUID)
			if err != nil || len(duid) < 4 || len(duid) > 260 {
				return fmt.Errorf("%s: prefix-delegation %s: DUID %q: expected 2 to 130 bytes in hex", p.Name, s.Prefix, s.DUID)
			}
			s.DUID = duid
			if duids[duid] {
				return fmt.Errorf("%s: prefix-delegation: DUID %s has two prefixes", p.Name, duid)
			}
			duids[duid] = true
			for o, n := range static {
				if o.Overlaps(pfx) {
					return fmt.Errorf("%s: prefix-delegation %s overlaps the reservation %s of pool %s", p.Name, pfx, o, n)
				}
			}
			static[pfx] = p.Name
		}
		if p.VRF != "" {
			if !p.relayed() {
				return fmt.Errorf("%s: vrf is for pools with a link-address; an interface pool uses the interface's VRF", p.Name)
			}
			if !c.hasVRF(p.VRF) {
				return fmt.Errorf("%s: vrf %s: no such vrf", p.Name, p.VRF)
			}
		}
		if !p.relayed() {
			continue
		}
		la, err := netip.ParsePrefix(p.LinkAddress)
		if err != nil || !la.Addr().Is6() || la.Addr().Is4In6() || !la.Addr().IsGlobalUnicast() || la.Bits() < 16 {
			return fmt.Errorf("%s: link-address: expected a global IPv6 prefix such as 2001:db8:5::/64, got %q", p.Name, p.LinkAddress)
		}
		la = la.Masked()
		for _, o := range links[p.VRF] {
			if o.Overlaps(la) {
				return fmt.Errorf("%s: link-address %s overlaps another pool's %s", p.Name, la, o)
			}
		}
		links[p.VRF] = append(links[p.VRF], la)
		if p.Delegated {
			return fmt.Errorf("%s: a pool with a link-address cannot take delegated host IDs", p.Name)
		}
		if p.hasRange() && (!la.Contains(dh6Address(p.RangeStart)) || !la.Contains(dh6Address(p.RangeEnd))) {
			return fmt.Errorf("%s: address range is outside link-address %s", p.Name, la)
		}
	}
	return nil
}

// ---------------------------------------------------------------- bindings

type dh6LocalPool struct {
	prefix   netip.Prefix
	assigned int
}

func (l dh6LocalPool) size() uint64 { return 1 << (l.assigned - l.prefix.Bits()) }

// nth is the i-th prefix of the assigned length.
func (l dh6LocalPool) nth(i uint64) netip.Prefix {
	a := l.prefix.Addr().As16()
	hi := binary.BigEndian.Uint64(a[:8]) | i<<(64-l.assigned)
	binary.BigEndian.PutUint64(a[:8], hi)
	return netip.PrefixFrom(netip.AddrFrom16(a), l.assigned)
}

func (l dh6LocalPool) holds(p netip.Prefix) bool {
	return p.Bits() == l.assigned && l.prefix.Contains(p.Addr()) && p == p.Masked()
}

// dh6RouteOp is a route to install (add) or remove for a binding.
type dh6RouteOp struct {
	b   dh6Binding
	add bool
}

// dh6PDState holds the delegated prefixes of every pool: local pools can be shared,
// so allocation looks at all bindings. Guarded by the server's lock.
type dh6PDState struct {
	local    map[string]dh6LocalPool
	reserved map[netip.Prefix]string // static prefix -> DUID
	binds    map[netip.Prefix]dh6Binding
	ops      []dh6RouteOp
	counters map[string]uint64
}

func newDH6PDState(cfg *DHCP6Config) *dh6PDState {
	s := &dh6PDState{binds: map[netip.Prefix]dh6Binding{}, counters: map[string]uint64{}}
	s.configure(cfg)
	return s
}

func (s *dh6PDState) configure(cfg *DHCP6Config) {
	s.local, s.reserved = map[string]dh6LocalPool{}, map[netip.Prefix]string{}
	if cfg == nil {
		return
	}
	for _, lp := range cfg.LocalPools {
		if pfx, err := parseLocalPool(lp); err == nil && lp.Assigned != 128 {
			s.local[lp.Name] = dh6LocalPool{pfx, lp.Assigned}
		}
	}
	for _, p := range cfg.Interfaces {
		for _, r := range p.PDStatic {
			if pfx, err := netip.ParsePrefix(r.Prefix); err == nil {
				s.reserved[pfx.Masked()] = r.DUID
			}
		}
	}
}

func (s *dh6PDState) count(k string) { s.counters[k]++ }

func pdRouted(b dh6Binding) bool { return b.State == "bound" && b.Via.IsValid() && b.Interface != "" }

func (s *dh6PDState) find(pool, duid string, id uint32) (dh6Binding, bool) {
	for _, b := range s.binds {
		if b.Pool == pool && b.DUID == duid && b.IAID == id && b.State != "declined" {
			return b, true
		}
	}
	return dh6Binding{}, false
}

// remove drops a binding and its route; counter names the event ("" counts nothing).
func (s *dh6PDState) remove(p netip.Prefix, counter string) {
	b, ok := s.binds[p]
	if !ok {
		return
	}
	delete(s.binds, p)
	if pdRouted(b) {
		s.ops = append(s.ops, dh6RouteOp{b, false})
	}
	if counter != "" {
		s.count(counter)
	}
}

// put records a binding, drops the IA's other prefix, and queues the route changes.
func (s *dh6PDState) put(b dh6Binding) {
	for p, o := range s.binds {
		if p != b.Prefix && o.Pool == b.Pool && o.DUID == b.DUID && o.IAID == b.IAID && o.State != "declined" {
			s.remove(p, "")
		}
	}
	old, had := s.binds[b.Prefix]
	s.binds[b.Prefix] = b
	same := had && old.Via == b.Via && old.Interface == b.Interface && old.VRF == b.VRF
	if had && pdRouted(old) && (!pdRouted(b) || !same) {
		s.ops = append(s.ops, dh6RouteOp{old, false})
	}
	if pdRouted(b) && (!had || !pdRouted(old) || !same) {
		s.ops = append(s.ops, dh6RouteOp{b, true})
	}
}

func (s *dh6PDState) expire(now time.Time) {
	for p, b := range s.binds {
		if !b.Expires.After(now) {
			ev := ""
			if b.State == "bound" {
				ev = "pd-expired"
			}
			s.remove(p, ev)
		}
	}
}

// free reports whether p overlaps no binding and no other client's reservation.
func (s *dh6PDState) free(p netip.Prefix, duid string) bool {
	for o := range s.binds {
		if o.Overlaps(p) {
			return false
		}
	}
	for o, d := range s.reserved {
		if d != duid && o.Overlaps(p) {
			return false
		}
	}
	return true
}

// appropriate reports whether pool p may delegate prefix to the client.
func (s *dh6PDState) appropriate(p *DHCP6IfaceConf, prefix netip.Prefix, duid string) bool {
	for _, r := range p.PDStatic {
		if pfx, err := netip.ParsePrefix(r.Prefix); err == nil && r.DUID == duid && pfx.Masked() == prefix {
			return true
		}
	}
	if s.reserved[prefix] != "" && s.reserved[prefix] != duid {
		return false
	}
	lp, ok := s.local[p.PDPool]
	return ok && p.PDPool != "" && lp.holds(prefix)
}

// allocate picks a prefix for a client: its reservation, a free hint, or the first
// free prefix of the pool's local pool.
func (s *dh6PDState) allocate(p *DHCP6IfaceConf, duid string, hints []netip.Prefix) netip.Prefix {
	for _, r := range p.PDStatic {
		if r.DUID == duid {
			if pfx, err := netip.ParsePrefix(r.Prefix); err == nil && s.free(pfx.Masked(), duid) {
				return pfx.Masked()
			}
		}
	}
	lp, ok := s.local[p.PDPool]
	if !ok || p.PDPool == "" {
		return netip.Prefix{}
	}
	for _, h := range hints {
		if !h.Addr().IsUnspecified() && lp.holds(h) && s.free(h, duid) {
			return h
		}
	}
	limit := min(lp.size(), 1<<20)
	for i := uint64(0); i < limit; i++ {
		if c := lp.nth(i); s.free(c, duid) {
			return c
		}
	}
	return netip.Prefix{}
}

// dh6Peer is where the requesting router is reached: the next hop of its routes.
type dh6Peer struct {
	addr   netip.Addr
	ifname string
}

// assignPD answers one IA_PD of a client message.
func (p *dh6Pool) assignPD(typ uint8, duid string, req dh6IAPDReq, now time.Time, peer dh6Peer) []byte {
	s := p.pd
	status := func(grants []dh6PDGrant, code int) []byte { return encodeDH6IAPD(req.id, 0, 0, grants, code) }
	if s == nil || !p.cfg.delegates() {
		return status(nil, dh6StNoPrefixAvail)
	}
	cur, ok := s.find(p.cfg.Name, duid, req.id)
	switch typ {
	case dh6Release, dh6Decline:
		if !ok || cur.State != "bound" || len(req.hints) > 0 && !slices.Contains(req.hints, cur.Prefix) {
			return status(nil, dh6StNoBinding)
		}
		if typ == dh6Decline {
			s.remove(cur.Prefix, "pd-declined")
			cur.State, cur.Expires, cur.Via = "declined", now.Add(10*time.Minute), netip.Addr{}
			s.binds[cur.Prefix] = cur
		} else {
			s.remove(cur.Prefix, "pd-released")
		}
		return status(nil, dh6StSuccess)
	}
	var withdraw []dh6PDGrant
	if ok && !s.appropriate(&p.cfg, cur.Prefix, duid) {
		withdraw = append(withdraw, dh6PDGrant{prefix: cur.Prefix})
		s.remove(cur.Prefix, "pd-withdrawn")
		ok = false
	}
	bound := ok && cur.State == "bound"
	if typ == dh6Renew && !bound && withdraw == nil {
		return status(nil, dh6StNoBinding)
	}
	prefix := cur.Prefix
	if !ok {
		prefix = s.allocate(&p.cfg, duid, req.hints)
	}
	if !prefix.IsValid() {
		s.count("pd-no-prefix")
		return status(withdraw, dh6StNoPrefixAvail)
	}
	valid, pref := p.cfg.pdLifetimes()
	if typ != dh6Solicit || !bound {
		state, hold := "bound", valid
		if typ == dh6Solicit {
			state, hold = "offered", min(valid, 60)
		}
		if state == "bound" && !bound {
			s.count("pd-delegated")
		}
		s.put(dh6Binding{Interface: peer.ifname, Pool: p.cfg.Name, Prefix: prefix, Via: peer.addr, DUID: duid, IAID: req.id,
			State: state, Expires: now.Add(time.Duration(hold) * time.Second), VRF: p.vrf})
	}
	grants := append(withdraw, dh6PDGrant{prefix, pref, valid})
	if typ == dh6Renew || typ == dh6Rebind {
		for _, h := range req.hints {
			if h != prefix && !h.Addr().IsUnspecified() && !slices.ContainsFunc(grants, func(g dh6PDGrant) bool { return g.prefix == h }) {
				grants = append(grants, dh6PDGrant{prefix: h})
			}
		}
	}
	return encodeDH6IAPD(req.id, pref/2, pref*4/5, grants, -1)
}

// restorePD takes the delegations of pending (from the lease file or the previous
// run) that the configuration still allows, and leaves the rest of pending.
func (d *dh6Server) restorePD(now time.Time) {
	keep := d.pending[:0]
	for _, l := range d.pending {
		if !l.Prefix.IsValid() {
			keep = append(keep, l)
			continue
		}
		p := d.pools[l.Pool]
		if p == nil || !l.Expires.After(now) || (l.State != "bound" && l.State != "declined") || !d.pd.appropriate(&p.cfg, l.Prefix, l.DUID) || !d.pd.free(l.Prefix, l.DUID) {
			continue
		}
		l.VRF = p.vrf
		d.pd.put(l)
	}
	d.pending = keep
}

// recheckPD drops the delegations a new configuration no longer allows, and moves
// the routes of the others to their pool's VRF.
func (d *dh6Server) recheckPD() {
	for pfx, b := range d.pd.binds {
		p := d.pools[b.Pool]
		if p == nil || !d.pd.appropriate(&p.cfg, pfx, b.DUID) {
			d.pd.remove(pfx, "pd-withdrawn")
			continue
		}
		if b.VRF != p.vrf {
			b.VRF = p.vrf
			d.pd.put(b)
		}
	}
}

// applyRoutes hands the queued route changes to the RIB. Called with d.mu held.
func (d *dh6Server) applyRoutes() {
	ops := d.pd.ops
	d.pd.ops = nil
	for _, op := range ops {
		if d.env.route != nil {
			d.env.route(op.b, op.add)
		}
	}
}

// dh6PoolDUID is the server DUID of a pool for relayed requests: a DUID-UUID (type
// 4) derived from the pool's name, so that it stays the same across restarts.
func dh6PoolDUID(name string) []byte {
	h := sha256.Sum256([]byte("bgprouter dhcpv6 pool " + name))
	return append([]byte{0, 4}, h[:16]...)
}

// dh6OnLink names the interface ifindex when a is on one of its networks (or is
// link-local): a delegated prefix can then be routed through a.
func dh6OnLink(ifindex int, a netip.Addr) (string, bool) {
	ifc, err := net.InterfaceByIndex(ifindex)
	if err != nil {
		return "", false
	}
	if a.IsLinkLocalUnicast() {
		return ifc.Name, true
	}
	addrs, _ := ifc.Addrs()
	for _, x := range addrs {
		if n, ok := x.(*net.IPNet); ok && n.Contains(a.AsSlice()) {
			return ifc.Name, true
		}
	}
	return "", false
}

// LocalPoolStatus is one row of "show ipv6 local pool".
type LocalPoolStatus struct {
	Name     string `json:"name"`
	Prefix   string `json:"prefix"`
	Assigned int    `json:"assigned_length"`
	Size     uint64 `json:"size"`
	InUse    int    `json:"in_use"`
	Free     uint64 `json:"free"`
}

func (d *dh6Server) localPools() []LocalPoolStatus {
	d.mu.Lock()
	defer d.mu.Unlock()
	out := []LocalPoolStatus{}
	for _, lp := range d.localCfg {
		l, ok := d.pd.local[lp.Name]
		if !ok {
			continue
		}
		st := LocalPoolStatus{Name: lp.Name, Prefix: lp.Prefix, Assigned: lp.Assigned, Size: l.size()}
		for pfx := range d.pd.binds {
			if l.holds(pfx) {
				st.InUse++
			}
		}
		st.Free = st.Size - uint64(st.InUse)
		out = append(out, st)
	}
	return out
}

// statistics is "show ipv6 dhcp statistics".
func (d *dh6Server) statistics() map[string]uint64 {
	d.mu.Lock()
	defer d.mu.Unlock()
	out := map[string]uint64{}
	for k, v := range d.pd.counters {
		out[k] = v
	}
	return out
}
