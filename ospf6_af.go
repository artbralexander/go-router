package main

// OSPFv3 address families (RFC 5838): the parts of the OSPFv3 engine that differ between
// an IPv6 instance and an IPv4 one. Each family of a routing table is an instance of its
// own (OSPF6 with v4 set or not) with its own neighbors, database and SPF; what separates
// them on a link is the Instance ID of the packet header. Packets travel over IPv6
// link-local addresses in both.
//
// The routes of both families are RIB protocol "ospf6": the prefix says which it is, and
// an instance only ever replaces the routes of its own family.

import (
	"log/slog"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
)

const (
	ospf6OptAF = 0x000100 // address family support (RFC 5838 section 2.2)
	ddM6       = 0x10     // DBD flag: the sender's IPv6 MTU differs from its family's MTU (2.7)

	ospf6InstIPv4 = 64           // the first Instance ID of IPv4 unicast, and its default
	ospf6IPv4     = "ospf6-ipv4" // names the IPv4 instance in units, graceful restart markers and kernel route selection
)

// ospf6InstanceAF names the address family RFC 5838 section 2.1 assigns to an Instance ID.
func ospf6InstanceAF(id int) string {
	switch {
	case id < 32:
		return "IPv6 unicast"
	case id < 64:
		return "IPv6 multicast"
	case id < 96:
		return "IPv4 unicast"
	case id < 128:
		return "IPv4 multicast"
	case id < 192:
		return "unassigned"
	}
	return "private use"
}

// instanceOf is the Instance ID of an interface's packets.
func (c *OSPF6Config) instanceOf(ic OSPF6IfaceConf) int {
	switch {
	case ic.InstanceID != 0:
		return ic.InstanceID
	case c.InstanceID != 0:
		return c.InstanceID
	case c.v4:
		return ospf6InstIPv4
	}
	return 0
}

// afCapable: an instance sets the AF-bit, unless it is an IPv6 one that uses an Instance
// ID RFC 5838 gives to something else. Such a configuration predates address families
// here: it goes on as plain RFC 5340, and nobody mistakes it for the other family.
func (c *OSPF6Config) afCapable() bool {
	return c == nil || c.v4 || !slices.ContainsFunc(c.Interfaces, func(ic OSPF6IfaceConf) bool { return c.instanceOf(ic) > 31 })
}

func (c *OSPF6Config) noteInstanceIDs(log *slog.Logger) {
	for _, ic := range c.Interfaces {
		if id := c.instanceOf(ic); !c.v4 && id > 31 {
			log.Info("the instance ID is outside 0-31, which RFC 5838 gives to IPv6 unicast: this interface runs IPv6 without the address family bit",
				"if", ic.Name, "instance", id, "assigned_to", ospf6InstanceAF(id))
		}
	}
}

func (c *OSPF6Config) logName() string {
	if c.v4 {
		return ospf6IPv4
	}
	return "ospf6"
}

// name is what the instance is called where the two families must be told apart.
func (o *OSPF6) name() string { return o.cfg.logName() }

func (o *OSPF6) familyName() string { return familyWord(o.v4) }

func familyWord(v4 bool) string {
	if v4 {
		return "ipv4"
	}
	return "ipv6"
}

// instance is the Instance ID of the instance's first interface, or its default.
func (o *OSPF6) instance() int {
	if len(o.cfg.Interfaces) > 0 {
		return o.cfg.instanceOf(o.cfg.Interfaces[0])
	}
	return o.cfg.instanceOf(OSPF6IfaceConf{})
}

// ---- interfaces

// withFamily makes an interface lookup of OSPFv3 return the addresses of the instance's
// family: for IPv4, Addr6 holds the interface's IPv4 addresses, and MTU stays the MTU for
// IPv4 while MTU6 is the one OSPFv3's own packets have to fit.
func (o *OSPF6) withFamily(f func(string) (*ifaceInfo, error)) func(string) (*ifaceInfo, error) {
	if !o.v4 {
		return f
	}
	return func(name string) (*ifaceInfo, error) {
		info, err := f(name)
		if err != nil {
			return nil, err
		}
		info.Addr6, info.MTU6 = ipv4AddrsOf(info.Name), ipv6MTU(info.Name)
		return info, nil
	}
}

func ipv4AddrsOf(name string) []netip.Prefix {
	ifc, err := net.InterfaceByName(name)
	if err != nil {
		return nil
	}
	as, _ := ifc.Addrs()
	var out []netip.Prefix
	for _, a := range as {
		p, err := netip.ParsePrefix(a.String())
		if err == nil && p.Addr().Is4() && !p.Addr().IsLoopback() && !p.Addr().IsLinkLocalUnicast() {
			out = append(out, p)
		}
	}
	return out
}

// ipv6MTU is the kernel's IPv6 MTU of an interface, 0 when unknown.
func ipv6MTU(name string) int {
	b, err := os.ReadFile(filepath.Join("/proc/sys/net/ipv6/conf", name, "mtu"))
	if err != nil {
		return 0
	}
	n, _ := strconv.Atoi(strings.TrimSpace(string(b)))
	return n
}

// packetMTU is what an OSPFv3 packet must fit in: they are IPv6 packets in every family.
func (i *ospf6Iface) packetMTU() int {
	if i.ifc.MTU6 > 0 && (i.ifc.MTU <= 0 || i.ifc.MTU6 < i.ifc.MTU) {
		return i.ifc.MTU6
	}
	return i.ifc.MTU
}

// ddFlags are the family's flags in our database description packets.
func (i *ospf6Iface) ddFlags() uint8 {
	if i.ifc.MTU6 > 0 && i.ifc.MTU6 != i.ifc.MTU && !i.cfg.MTUIgnore {
		return ddM6
	}
	return 0
}

// mtuMismatch applies RFC 5838 section 2.7 to the MTU of a neighbor's database
// description packet: against our MTU for the family and, unless the M6-bit says that the
// neighbor's IPv6 MTU is another one, also against our IPv6 MTU.
func (i *ospf6Iface) mtuMismatch(theirs int, flags uint8) bool {
	return ospfMTUMismatch(theirs, i.ifc.MTU, i.cfg.MTUIgnore) ||
		i.ifc.MTU6 > 0 && flags&ddM6 == 0 && ospfMTUMismatch(theirs, i.ifc.MTU6, i.cfg.MTUIgnore)
}

// ---- options

// familyOptions are the V6-bit and the AF-bit of the instance. The V6-bit speaks of IPv6
// forwarding, so an IPv4 instance does not set it (and ignores it in others, 2.2).
func (o *OSPF6) familyOptions() uint32 {
	switch {
	case o.v4:
		return ospf6OptAF
	case o.cfg.afCapable():
		return ospf6OptV6 | ospf6OptAF
	}
	return ospf6OptV6
}

// acceptsHello: an instance of a family other than IPv6 unicast talks only to neighbors
// that set the AF-bit (RFC 5838 section 2.4). IPv6 accepts neighbors with and without it.
func (o *OSPF6) acceptsHello(opts uint32) bool {
	if o.v4 {
		return opts&ospf6OptAF != 0
	}
	return opts&ospf6OptV6 != 0
}

// ---- addresses and prefixes on the wire

// afAddr16 is an address in a 16-byte field: an IPv4 one takes the first four bytes, the
// rest is zero (RFC 5838 section 2.5).
func afAddr16(a netip.Addr) (out [16]byte) {
	if a.Is4() {
		copy(out[:], a.AsSlice())
		return out
	}
	if a.IsValid() {
		out = a.As16()
	}
	return out
}

// familyAddr reads such a field.
func (o *OSPF6) familyAddr(a netip.Addr) netip.Addr {
	if !o.v4 || !a.Is6() {
		return a
	}
	b := a.As16()
	return netip.AddrFrom4([4]byte(b[:4]))
}

// familyPfx is a prefix of an LSA in the instance's family. A prefix that cannot be one
// of the family (longer than 32 bits in an IPv4 instance) is not used (2.6).
func (o *OSPF6) familyPfx(p netip.Prefix) (netip.Prefix, bool) {
	if !o.v4 {
		return p, true
	}
	if !p.IsValid() || p.Bits() > 32 {
		return p, false
	}
	return netip.PrefixFrom(o.familyAddr(p.Addr()), p.Bits()).Masked(), true
}

func (o *OSPF6) familyPfxs(ps []pfx6) []pfx6 {
	if !o.v4 {
		return ps
	}
	out := ps[:0]
	for _, p := range ps {
		if q, ok := o.familyPfx(p.Prefix); ok {
			p.Prefix = q
			out = append(out, p)
		}
	}
	return out
}

func (o *OSPF6) decodeExt(b []byte) (external6, bool) {
	e, ok := decodeExt6(b) // ospf6_interop.go
	if !ok || !o.v4 {
		return e, ok
	}
	e.Prefix, ok = o.familyPfx(e.Prefix)
	if e.Fwd.IsValid() {
		e.Fwd = o.familyAddr(e.Fwd)
	}
	return e, ok
}

func (o *OSPF6) defaultPfx() netip.Prefix {
	if o.v4 {
		return netip.PrefixFrom(netip.IPv4Unspecified(), 0)
	}
	return netip.PrefixFrom(netip.IPv6Unspecified(), 0)
}

func (o *OSPF6) hasFamily(p netip.Prefix) bool { return p.Addr().Is4() == o.v4 }

// hostOnLink: an IPv4 /32 on a link (an unnumbered interface with a borrowed address) is
// this router's address, not a prefix of the link. It goes into the router's own prefix
// LSA instead of the link LSA, from which a designated router would make it the link's.
func (o *OSPF6) hostOnLink(i *ospf6Iface, a netip.Prefix) bool {
	return o.v4 && !i.ifc.Loop && a.Bits() == 32
}

func (o *OSPF6) linkPrefixes(i *ospf6Iface) []netip.Prefix {
	if o.suppressed(i) {
		return nil // the designated router must not announce them either (RFC 6860)
	}
	return slices.DeleteFunc(globalPrefixes(i), func(p netip.Prefix) bool { return o.hostOnLink(i, p) })
}

// uniquePfx drops repeated prefixes of a prefix LSA, keeping the cheapest: an unnumbered
// link repeats the address of the loopback it borrows.
func uniquePfx(ps []pfx6) []pfx6 {
	at := map[netip.Prefix]int{}
	out := ps[:0]
	for _, p := range ps {
		if i, ok := at[p.Prefix]; ok {
			out[i].Metric, out[i].Opts = min(out[i].Metric, p.Metric), out[i].Opts|p.Opts&ospf6PfxLA
			continue
		}
		at[p.Prefix] = len(out)
		out = append(out, p)
	}
	return out
}

// ---- next hops

// linkAddr is the address our link LSA tells the neighbors to send to: the link-local
// address or, for IPv4, the interface's first IPv4 address (2.5; 0.0.0.0 without one).
func (o *OSPF6) linkAddr(i *ospf6Iface) netip.Addr {
	if !o.v4 {
		return i.ifc.LL
	}
	if len(i.ifc.Addr6) > 0 {
		return i.ifc.Addr6[0].Addr()
	}
	return netip.IPv4Unspecified()
}

// nextHopOf is the next hop of routes through neighbor n. For IPv4 it comes from the
// neighbor's link LSA and need not be in one of our subnets. A neighbor without an IPv4
// address on the link is reached through its IPv6 link-local address, which Linux and VPP
// can use as the next hop of an IPv4 route.
func (o *OSPF6) nextHopOf(n *ospf6Nbr) netip.Addr {
	if !o.v4 {
		return n.addr
	}
	if l := o.view()[lsa6Key{lsa6Link, n.ifID, n.rid, n.ifc.id}]; l != nil {
		if a := o.linkLSAAddr(l); a.IsValid() {
			return a
		}
	}
	return n.addr
}

// linkLSAAddr is the address of the instance's family that a link LSA gives its router, or
// the zero address.
func (o *OSPF6) linkLSAAddr(l *lsa6) netip.Addr {
	if l.Age() == ospf6MaxLSAAge {
		return netip.Addr{}
	}
	ll, _ := decodeLink6LSA(l.body())
	if a := o.familyAddr(ll); a.IsValid() && a.Is4() == o.v4 && !a.IsUnspecified() {
		return a
	}
	return netip.Addr{}
}

// silentNextHop is the next hop to a router on a transit link that is not our neighbor: two
// routers with priority 0 on a non-broadcast link never send each other hellos. Its address
// is in its link LSA, which the DR floods (RFC 5340 section 4.8.2).
func (o *OSPF6) silentNextHop(i *ospf6Iface, rid uint32) (nh ospf6NH, ok bool) {
	var best *lsa6
	for k, l := range o.view() {
		if k.Type == lsa6Link && k.Adv == rid && k.Scope == i.id && (best == nil || k.ID < best.ID) && o.linkLSAAddr(l).IsValid() {
			best = l
		}
	}
	if best == nil {
		return ospf6NH{}, false
	}
	return ospf6NH{o.linkLSAAddr(best), i}, true
}

// onlink reports whether the kernel needs telling that IPv4 next hop a is on the link,
// because none of the interface's subnets holds it.
func (o *OSPF6) onlink(i *ospf6Iface, a netip.Addr) bool {
	if !o.v4 || !a.Is4() {
		return false
	}
	return !slices.ContainsFunc(i.ifc.Addr6, func(p netip.Prefix) bool { return p.Bits() < 32 && p.Contains(a) })
}

// otherInstance reports whether a packet belongs to another instance on the link. It is
// asked before the packet is authenticated: the instances share keys but not sequence
// numbers, so the other one's packets must not count as this one's.
func (i *ospf6Iface) otherInstance(pkt []byte) bool {
	return len(pkt) >= 16 && pkt[0] == ospf6Version && pkt[14] != i.inst
}

// ---- RIB

// ReplaceFamily is Replace for the routes of one address family.
func (m *MainRIB) ReplaceFamily(proto string, v4 bool, routes map[netip.Prefix]*Route) {
	m.replace(proto, routes, func(p netip.Prefix) bool { return p.Addr().Is4() == v4 })
}

// FlushFamily withdraws the routes proto has in one address family.
func (m *MainRIB) FlushFamily(proto string, v4 bool) {
	m.SetAttachedFamily(proto, v4, nil)
	m.ReplaceFamily(proto, v4, nil)
}

// SetAttachedFamily is SetAttached for the networks of one address family.
func (m *MainRIB) SetAttachedFamily(proto string, v4 bool, routes map[netip.Prefix]*Route) {
	m.setAttached(proto, routes, func(p netip.Prefix) bool { return p.Addr().Is4() == v4 })
}

// secondary routes lose to every other protocol's at the same distance: OSPFv3's IPv4
// routes. OSPFv2 and OSPFv3 both have distance 110, and their metrics do not compare: a
// router that runs both, as during a migration, keeps using OSPFv2 for what OSPFv2 knows.
func (r *Route) secondary() bool { return r.Proto == "ospf6" && r.Prefix.Addr().Is4() }

// grProto is the name graceful restart uses for the instance a route came from.
func (r *Route) grProto() string {
	if r.secondary() {
		return ospf6IPv4
	}
	return r.Proto
}
