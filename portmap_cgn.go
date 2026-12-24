package main

// Port mapping where the outside address is not the router's alone.
//
// Carrier-grade NAT (cgnat.go): a host's connections leave from an address of a pool, by
// ports that are its own: a port block, or the range a deterministic statement computes. A
// mapping gets one of those ports, so that the log still tells who had it, and never one
// that belongs to another subscriber. This file finds the statement a host's traffic goes
// through (pmVia, in the order the kernel tries them), its address and ports (place), and
// keeps the ports of the mappings reserved in the allocator (hold).
//
// IPv4 through an IPv6-only provider (v6access.go): the provider translates, and there is
// no address a port could be opened on.
//
// The engine's op may be held when the allocator is called, but not its mu: the allocator
// has a lock of its own and talks to the kernel under it.

import (
	"net/netip"
	"slices"
	"strings"
	"time"
)

// pmVia is a source NAT statement that hosts may go through.
type pmVia struct {
	vrf    string // "ip nat inside source ... vrf V"
	out    string // only on this outside interface; "": all
	takes  func(out string, host netip.Addr) pmTakes
	pool   string // carrier-grade: the pool; "": an ordinary statement
	blocks bool   // with port blocks
	det    *detMap
}

func (v *pmVia) cgn() bool { return v != nil && v.pool != "" }

// pmTakes tells whether a statement translates what a host sends.
type pmTakes int

const (
	pmNever pmTakes = iota
	pmSometimes
	pmAlways
)

// pmListTakes reads an access list for one host.
func pmListTakes(p *aclProg, host netip.Addr) pmTakes {
	some := pmNever
	if p == nil {
		return some
	}
	for _, r := range p.Rules {
		if r.Implicit || !r.Src.Contains(host) || r.SrcGroup != nil && !r.SrcGroup.Contains(host) {
			continue
		}
		all := r.Proto < 0 && r.Dst.Bits() == 0 && r.DstGroup == nil && r.Svc == nil && r.SPort == nil && r.DPort == nil && r.Time == nil &&
			r.ICMPType < 0 && r.DSCP < 0 && r.TTL == nil && r.Len == nil && !r.Established
		switch {
		case all && r.Permit:
			return pmAlways
		case all:
			return some
		case r.Permit:
			some = pmSometimes
		}
	}
	return some
}

// pmViasOf lists the statements in the order they are tried: ordinary NAT, whose chain
// comes first, then carrier-grade NAT; in each the statements of VRFs first.
func pmViasOf(c *Config) []pmVia {
	f := c.Firewall
	if f == nil {
		return nil
	}
	var plain, cgn []pmVia
	for _, s := range f.PortForwards {
		if a, ok := ipv4Addr(s.To); ok && s.Proto == "" {
			plain = append(plain, pmVia{vrf: s.VRF, takes: func(_ string, h netip.Addr) pmTakes {
				if h == a {
					return pmAlways
				}
				return pmNever
			}})
		}
	}
	for _, r := range bySeq(f.NATSourceRules, func(r NATSourceRule) int { return r.Rule }) {
		if r.Disable || r.SourcePort != "" || r.Destination != "" || r.DestinationPort != "" || r.Protocol != "" && r.Protocol != "all" {
			continue
		}
		src, not := strings.CutPrefix(r.Source, "!")
		p, err := netip.ParsePrefix(src)
		if a, aerr := netip.ParseAddr(src); aerr == nil {
			p, err = netip.PrefixFrom(a, a.BitLen()), nil
		}
		if src != "" && err != nil {
			continue
		}
		plain = append(plain, pmVia{out: r.OutboundInterface, takes: func(_ string, h netip.Addr) pmTakes {
			if src == "" || p.Contains(h) != not {
				return pmAlways
			}
			return pmNever
		}})
	}
	maps := natRouteMapsOf(c)
	list := func(name string) *aclProg {
		p, err := lookupACL(f, name, false)
		if err != nil {
			return nil
		}
		return p
	}
	for _, r := range f.SourceNAT {
		if r.Pool != "" && f.natPoolAddrs(r.Pool) == nil {
			continue
		}
		v := pmVia{vrf: r.VRF, out: r.Interface}
		if r.RouteMap == "" {
			p := list(r.List)
			v.takes = func(_ string, h netip.Addr) pmTakes { return pmListTakes(p, h) }
		} else {
			entries := bySeq(maps[r.RouteMap], func(e RouteMapEntry) int { return e.Seq })
			lists := make([][]*aclProg, len(entries))
			for i, e := range entries {
				for _, n := range e.Match.IPAddress {
					lists[i] = append(lists[i], list(n))
				}
			}
			v.takes = func(out string, h netip.Addr) pmTakes {
				some := pmNever
				for i, e := range entries {
					if len(e.Match.Interface) > 0 && !slices.Contains(e.Match.Interface, out) {
						continue
					}
					w := pmNever
					if len(lists[i]) == 0 {
						w = pmAlways
					}
					for _, p := range lists[i] {
						w = max(w, pmListTakes(p, h))
					}
					switch {
					case w == pmAlways && e.Action == "permit":
						return w
					case w == pmAlways:
						return some
					case e.Action == "permit":
						some = max(some, w)
					}
				}
				return some
			}
		}
		if f.cgnStatement(r) {
			v.pool, v.blocks = r.Pool, f.CGN.PAP.BPA
			cgn = append(cgn, v)
		} else {
			plain = append(plain, v)
		}
	}
	if f.CGN != nil {
		for _, d := range f.CGN.Deterministic {
			m, err := newDetMap(d, f.natPoolAddrs(d.Pool))
			if err != nil {
				continue
			}
			cgn = append(cgn, pmVia{vrf: d.VRF, pool: d.Pool, det: m, takes: func(_ string, h netip.Addr) pmTakes {
				if m.In.Contains(h) {
					return pmAlways
				}
				return pmNever
			}})
		}
	}
	for _, l := range [][]pmVia{plain, cgn} {
		slices.SortStableFunc(l, func(a, b pmVia) int {
			switch {
			case (a.vrf != "") == (b.vrf != ""):
				return 0
			case a.vrf != "":
				return -1
			}
			return 1
		})
	}
	return append(plain, cgn...)
}

// via is the carrier-grade statement of a host, or nil. When a list takes only some of what
// the host sends, an ordinary statement does not count and a carrier-grade one does: a
// port of the host's own block is right for it in either case.
func (s *pmSettings) via(vrf, out string, host netip.Addr) *pmVia {
	for i := range s.vias {
		v := &s.vias[i]
		if v.vrf != "" && v.vrf != vrf || v.out != "" && v.out != out {
			continue
		}
		if w := v.takes(out, host); w == pmAlways || w == pmSometimes && v.cgn() {
			if !v.cgn() {
				return nil
			}
			return v
		}
	}
	return nil
}

// cgnUses names the carrier-grade pool that has the outside address, or "".
func (s *pmSettings) cgnUses(a netip.Addr) string {
	for _, p := range s.cgnPools {
		if !a.Less(p.first) && !p.last.Less(a) {
			return p.name
		}
	}
	return ""
}

// cgnIn tells whether hosts of a table can have outside addresses of their own.
func (s *pmSettings) cgnIn(vrf string) bool {
	return slices.ContainsFunc(s.vias, func(v pmVia) bool { return v.cgn() && (v.vrf == "" || v.vrf == vrf) })
}

// pmAt is where a host's ports are.
type pmAt struct {
	Iface  string // the outside interface when Addr is its address, else ""
	Addr   netip.Addr
	Pool   string // carrier-grade NAT: the pool
	Blocks bool   // the allocator of the pool has the ports
	Lo, Hi int    // deterministic: the host's ports
}

func pmKey(host netip.Addr) cgnKey { return cgnKey{0, addrToU32(host)} }

// place finds the outside address of a host, and why no port can be opened on it. A
// host of a pool with port blocks that has none gets one, as when it sends something. mu
// is not held.
func (e *pmEngine) place(p pmPeer) (pmAt, error) {
	e.mu.Lock()
	s := e.set
	var o pmOutside
	if x := e.out[p.VRF]; x != nil {
		o = *x
	}
	on := s != nil && e.out[p.VRF] != nil
	e.mu.Unlock()
	switch {
	case !on:
		return pmAt{}, errPMOff
	case p.Host.Is6():
		return pmAt{Addr: p.Host}, nil
	case o.Shared:
		return pmAt{}, errPMShared
	case !o.Addr.IsValid():
		return pmAt{}, errPMNoAddress
	}
	v := s.via(p.VRF, o.Iface, p.Host)
	if v == nil {
		at := pmAt{Iface: o.Iface, Addr: o.Addr}
		if s.poolUses(o.Addr) != "" {
			return at, errPMConflict
		}
		if s.cgnUses(o.Addr) != "" { // every port of it is a subscriber's
			return at, errPMBlocks
		}
		return at, nil
	}
	if v.vrf != "" || v.det == nil && !v.blocks {
		return pmAt{}, errPMBlocks
	}
	at := pmAt{Pool: v.pool, Blocks: v.blocks}
	if v.det != nil {
		at.Addr, at.Lo, at.Hi, _ = v.det.Outside(p.Host)
	} else if a, ok := e.cgn.hostAddress(v.pool, pmKey(p.Host)); ok {
		at.Addr = a
	} else {
		return pmAt{}, errPMNoBlock
	}
	if at.Addr == o.Addr {
		at.Iface = o.Iface
	}
	return at, nil
}

// hostOutside is the outside address to tell a host; invalid when it has none.
func (e *pmEngine) hostOutside(p pmPeer) netip.Addr {
	at, _ := e.place(p)
	return at.Addr
}

// misplaced tells whether a mapping is no longer where its host's ports are. mu is held,
// so the allocator is not asked: hold does that.
func (s *pmSettings) misplaced(m *pmMapping, o *pmOutside) bool {
	if m.v6() || o.Iface == "" {
		return false
	}
	v := s.via(m.VRF, o.Iface, m.Host)
	switch {
	case v == nil:
		return m.Pool != "" || o.last.IsValid() && s.cgnUses(o.last) != ""
	case v.pool != m.Pool || v.vrf != "" || v.det == nil && !v.blocks || v.blocks != m.Blocks:
		return true
	case v.det != nil:
		a, lo, hi, _ := v.det.Outside(m.Host)
		return a != m.Ext || int(m.Outside) < lo || int(m.Outside) > hi
	}
	return false
}

// hold reserves the ports of the mappings again after the allocator started from the
// beginning (a restart, a change of the pools), and drops the mappings whose port is not
// the host's any more. op is held.
func (e *pmEngine) hold() []*pmMapping {
	if !slices.ContainsFunc(e.maps, func(m *pmMapping) bool { return m.Blocks }) {
		return nil
	}
	gen := e.cgn.generation()
	kept, lost := map[*pmMapping]bool{}, map[*pmMapping]bool{}
	for _, m := range e.maps {
		if m.Blocks && m.held != gen {
			if g, ok := e.cgn.holdPort(m.Pool, pmKey(m.Host), int(m.Proto), netip.AddrPortFrom(m.Ext, m.Outside)); ok {
				kept[m], gen = true, g
			} else {
				lost[m] = true
			}
		}
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	for m := range kept {
		m.held = gen
	}
	gone := e.dropLocked(func(m *pmMapping) bool { return lost[m] })
	for _, m := range gone { // the clients' view of the table is wrong: a new epoch
		if o := e.out[m.VRF]; o != nil {
			o.Epoch = e.now()
		}
	}
	return gone
}

// holdNow does hold and tells about the losses. op is held.
func (e *pmEngine) holdNow() bool {
	gone := e.hold()
	told := map[string]bool{}
	for _, m := range gone {
		pmInfo("port mapping removed: the port is in no port block of the host any more", m)
		if !told[m.VRF] {
			told[m.VRF] = true
			e.notify(m.VRF, true)
		}
	}
	return len(gone) > 0
}

// release gives the ports of mappings that are gone back to their hosts' blocks. The rules
// are gone already; op is held, mu is not.
func (e *pmEngine) release(gone []*pmMapping) {
	for _, m := range gone {
		if m.Blocks {
			e.cgn.unholdPort(m.held, m.Pool, int(m.Proto), netip.AddrPortFrom(m.Ext, m.Outside))
		}
	}
}

// ---------------------------------------------------------------- the allocator's side

// hostAddress is the outside address of a subscriber, who gets a block when it has none.
func (g *cgnEngine) hostAddress(pool string, k cgnKey) (netip.Addr, bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	now := g.now()
	p := g.pools[pool]
	if p == nil || p.per == 0 || !p.assign(k, now) {
		return netip.Addr{}, false
	}
	g.flush(now)
	return p.plan.Addrs[p.subs[k].addr], true
}

func (g *cgnEngine) generation() uint64 {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.gen
}

// mapPort reserves a port of a subscriber's blocks, on the address hostAddress names, for
// which fits has no objection: one of want in that order, or, with others, any. held is for
// unholdPort.
func (g *cgnEngine) mapPort(pool string, k cgnKey, proto int, want []uint16, others bool, fits func(uint16) error) (port uint16, held uint64, err error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	now := g.now()
	p, i := g.pools[pool], cgnProtoIndex(proto)
	if p == nil || p.per == 0 || i < 0 || !p.assign(k, now) {
		return 0, 0, errPMNoBlock
	}
	defer g.flush(now)
	s := p.subs[k]
	err = errPMForeign
	try := func(port uint16) bool {
		b := p.blockAt(s.addr, port)
		if b == nil || b.sub != s || b.ports[uint32(i)<<16|uint32(port)] > 0 {
			return false
		}
		if why := fits(port); why != nil {
			err = why
			return false
		}
		_, ok := p.reservePort(k, proto, port, now)
		return ok
	}
	for _, w := range want {
		if w != 0 && try(w) {
			return w, g.gen, nil
		}
	}
	for _, b := range s.blocks {
		if lo, hi := p.ports(b); others && b.addr == s.addr {
			for n := lo; n <= hi; n++ {
				if try(uint16(n)) {
					return uint16(n), g.gen, nil
				}
			}
		}
	}
	return 0, 0, err
}

// holdPort reserves the port of a mapping that exists, also when connections use it.
func (g *cgnEngine) holdPort(pool string, k cgnKey, proto int, a netip.AddrPort) (held uint64, ok bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	now := g.now()
	p := g.pools[pool]
	if p == nil || !p.pinPort(k, proto, a, now) {
		return 0, false
	}
	g.flush(now)
	return g.gen, true
}

// unholdPort ends a reservation, unless the allocator started anew since.
func (g *cgnEngine) unholdPort(held uint64, pool string, proto int, a netip.AddrPort) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if p := g.pools[pool]; p != nil && held == g.gen {
		p.releasePort(a, proto, g.now())
	}
}

// pinPort is reservePort for a port that a mapping has already: running connections do not
// matter, and a free block becomes the subscriber's. It never takes another's block.
func (p *cgnPool) pinPort(k cgnKey, proto int, g netip.AddrPort, now time.Time) bool {
	i := cgnProtoIndex(proto)
	a, ok := p.index[addrToU32(g.Addr())]
	if !ok || i < 0 || i == 2 {
		return false
	}
	b := p.blockAt(a, g.Port())
	s := p.subs[k]
	switch {
	case b == nil || s != nil && s.addr != a:
		return false
	case b.sub == nil && b.available() && (s != nil && len(s.blocks) < p.plan.MaxSets || s == nil && p.nsubs[a] < p.plan.Limit):
		if s == nil {
			s = p.join(k, a, now)
		}
		p.take(s, b, now)
		if s.cur == nil {
			s.cur = b
			p.mark(s)
		}
	case s == nil || b.sub != s:
		return false
	}
	if b.ports == nil {
		b.ports = map[uint32]int32{}
	}
	key := uint32(i)<<16 | uint32(g.Port())
	if b.ports[key]++; b.ports[key] == 1 {
		b.distinct[i]++
	}
	b.pins++
	return true
}
