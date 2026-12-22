package main

// ============================================================================
// Object groups, as on IOS XE: named sets of addresses ("object-group network"),
// of services ("object-group service") and, as extensions where IOS has none, of
// MAC addresses ("object-group mac") and interfaces ("object-group interface").
// Groups nest with "group-object NAME"; a cycle is an error.
//
// They are configured once, at the top level of the configuration
// (Config.ObjectGroups, JSON "object_groups"), and used by the firewall's access
// lists and zone policies, NAT and policy routing.
//
// API for other subsystems. Resolve the groups of a configuration once:
//
//	ogs, err := c.objGroups()            // *ogSet; validates every group
//
// then, for a group NAME:
//
//	ogs.Network(name)                    // *ogNetwork: Contains(addr), Prefixes(v6)
//	ogs.Service(name)                    // *ogService: Match(proto, sport, dport, icmpType)
//	ogs.Interfaces(name), ogs.MACs(name) // flattened members
//	ogs.NftAddrMatch(name, "saddr", v6)  // "ip saddr @og4_NAME" (or ip6 / og6_)
//	ogs.NftServiceMatches(name, v6)      // alternatives, one nft rule each
//	ogs.NftIfaceMatch(name, "iifname")   // "iifname @ogif_NAME"
//	ogs.NftMACMatch(name)                // "ether saddr @ogmac_NAME"
//	ogs.NftDecls(w, names, family)       // the "set" declarations for a table
//
// A table that uses a match must declare the sets it names with NftDecls, in the
// same nft script: named sets belong to a table. family is the table's family
// ("inet", "ip" or "ip6"); a set of the other family is left out of ip and ip6
// tables.
// ============================================================================

import (
	"fmt"
	"net"
	"net/netip"
	"slices"
	"sort"
	"strconv"
	"strings"
)

// ObjectGroup is one "object-group TYPE NAME" block.
type ObjectGroup struct {
	Name        string     `json:"name"`
	Type        string     `json:"type"` // network | service | mac | interface
	Description string     `json:"description,omitempty"`
	Entries     []ObjEntry `json:"entries,omitempty"`
}

// ObjEntry is one line of a group. Exactly one kind of member is set, and it must
// suit the group's type.
type ObjEntry struct {
	Group string `json:"group,omitempty"` // group-object NAME (any type)
	// network
	Address string `json:"address,omitempty"` // a host or a prefix, IPv4 or IPv6
	Range   string `json:"range,omitempty"`   // "A-B", both of one family
	// service
	Protocol   string `json:"protocol,omitempty"`    // tcp, udp, tcp-udp, icmp, icmpv6, a name or 0-255
	SourcePort string `json:"source_port,omitempty"` // "eq 80", "range 1 2", ... (tcp, udp, tcp-udp)
	Port       string `json:"port,omitempty"`        // destination port, same forms
	ICMPType   *int   `json:"icmp_type,omitempty"`   // icmp / icmpv6
	// mac
	MAC string `json:"mac,omitempty"`
	// interface
	Interface string `json:"interface,omitempty"`
	// network: a DNS name, resolved at run time (fw_fqdn.go); FQDNFamily "v4" or "v6"
	// keeps one family ("" both)
	FQDN       string `json:"fqdn,omitempty"`
	FQDNFamily string `json:"fqdn_family,omitempty"`
	// network: an address list from a URL (addrlist.go)
	List string `json:"address_list,omitempty"`
}

// objGroups resolves the configuration's object groups.
func (c *Config) objGroups() (*ogSet, error) {
	return buildObjectGroups(c.ObjectGroups)
}

// ---------------------------------------------------------------------------
// resolved form

type addrRange struct{ Lo, Hi netip.Addr }

func (r addrRange) contains(a netip.Addr) bool {
	return r.Lo.BitLen() == a.BitLen() && r.Lo.Compare(a) <= 0 && a.Compare(r.Hi) <= 0
}

// ogNetwork is a network group, flattened.
type ogNetwork struct {
	Prefixes4, Prefixes6 []netip.Prefix
	Ranges4, Ranges6     []addrRange
	// FQDNs are the DNS names among the members (fw_fqdn.go): their addresses
	// come from the resolver at run time
	FQDNs []fqdnRef
	// Lists are the address lists among the members (addrlist.go)
	Lists []string
	// Learned: a dynamic group (fw_dyngroup.go), filled by add-to-group entries
	// at run time; its members are only in the kernel's sets
	Learned bool
}

// Contains tells whether an address is in the group.
func (g *ogNetwork) Contains(a netip.Addr) bool {
	a = a.Unmap()
	ps, rs := g.Prefixes4, g.Ranges4
	if a.Is6() {
		ps, rs = g.Prefixes6, g.Ranges6
	}
	for _, p := range ps {
		if p.Contains(a) {
			return true
		}
	}
	for _, r := range rs {
		if r.contains(a) {
			return true
		}
	}
	for _, l := range g.Lists {
		if addrLists.get(l).contains(a) {
			return true
		}
	}
	return slices.Contains(g.fqdnAddrs(a.Is6()), a)
}

// Has tells whether the group has members of a family.
func (g *ogNetwork) Has(v6 bool) bool {
	for _, l := range g.Lists {
		if len(addrLists.get(l).spans(v6)) > 0 {
			return true
		}
	}
	if v6 {
		return len(g.Prefixes6)+len(g.Ranges6)+len(g.fqdnAddrs(true)) > 0
	}
	return len(g.Prefixes4)+len(g.Ranges4)+len(g.fqdnAddrs(false)) > 0
}

// Prefixes returns the group's members of a family as prefixes (ranges split into
// the prefixes that cover them exactly). Those of address lists are not among them.
func (g *ogNetwork) Prefixes(v6 bool) []netip.Prefix {
	ps, rs := g.Prefixes4, g.Ranges4
	if v6 {
		ps, rs = g.Prefixes6, g.Ranges6
	}
	out := slices.Clone(ps)
	for _, r := range rs {
		out = append(out, rangePrefixes(r.Lo, r.Hi)...)
	}
	for _, a := range g.fqdnAddrs(v6) {
		out = append(out, netip.PrefixFrom(a, a.BitLen()))
	}
	return out
}

// nftElements is the group's elements of a family, for an interval set. A group with
// address lists has its elements written by nftset.go.
func (g *ogNetwork) nftElements(v6 bool) []string {
	ps, rs := g.Prefixes4, g.Ranges4
	if v6 {
		ps, rs = g.Prefixes6, g.Ranges6
	}
	var out []string
	for _, p := range ps {
		if p.IsSingleIP() {
			out = append(out, p.Addr().String())
		} else {
			out = append(out, p.String())
		}
	}
	for _, r := range rs {
		out = append(out, r.Lo.String()+"-"+r.Hi.String())
	}
	return append(out, g.fqdnElements(v6)...)
}

// rangePrefixes splits [lo, hi] into prefixes.
func rangePrefixes(lo, hi netip.Addr) []netip.Prefix {
	var out []netip.Prefix
	for lo.Compare(hi) <= 0 {
		bits := lo.BitLen()
		// the largest prefix starting at lo that ends at or before hi
		for bits > 0 {
			p := netip.PrefixFrom(lo, bits-1).Masked()
			if p.Addr() != lo || lastAddr(p).Compare(hi) > 0 {
				break
			}
			bits--
		}
		p := netip.PrefixFrom(lo, bits)
		out = append(out, p)
		last := lastAddr(p)
		if last == hi || !last.Next().IsValid() {
			break
		}
		lo = last.Next()
	}
	return out
}

func lastAddr(p netip.Prefix) netip.Addr {
	b := p.Addr().AsSlice()
	for i := p.Bits(); i < len(b)*8; i++ {
		b[i/8] |= 0x80 >> (i % 8)
	}
	a, _ := netip.AddrFromSlice(b)
	return a
}

// ogSvc is one service member. Proto is a protocol number; for "tcp-udp" there
// are two members.
type ogSvc struct {
	Proto       int
	SPort       []portRange // nil: any
	DPort       []portRange
	SPortSpec   string // as configured, for nftables
	DPortSpec   string
	ICMPType    int // -1: any
	V4, V6      bool
	Description string // the entry as configured
}

// ogService is a service group, flattened.
type ogService struct {
	Members []ogSvc
}

// Match tells whether a packet's protocol, ports (-1 when it has none) and ICMP
// type (-1 when not ICMP) are in the group.
func (g *ogService) Match(v6 bool, proto, sport, dport, icmpType int) bool {
	for _, m := range g.Members {
		if m.matches(v6, proto, sport, dport, icmpType) {
			return true
		}
	}
	return false
}

func (m *ogSvc) matches(v6 bool, proto, sport, dport, icmpType int) bool {
	if (v6 && !m.V6) || (!v6 && !m.V4) || m.Proto != proto {
		return false
	}
	if m.SPort != nil && (sport < 0 || !inRanges(sport, m.SPort)) {
		return false
	}
	if m.DPort != nil && (dport < 0 || !inRanges(dport, m.DPort)) {
		return false
	}
	if m.ICMPType >= 0 && m.ICMPType != icmpType {
		return false
	}
	return true
}

// ogSet is the resolved object groups of a configuration.
type ogSet struct {
	types    map[string]string // name -> type
	networks map[string]*ogNetwork
	services map[string]*ogService
	macs     map[string][]net.HardwareAddr
	ifaces   map[string][]string
}

func (s *ogSet) lookup(name, typ string) error {
	if s == nil {
		return fmt.Errorf("object-group %s is not configured", name)
	}
	t, ok := s.types[name]
	if !ok {
		return fmt.Errorf("object-group %s is not configured", name)
	}
	if t != typ {
		return fmt.Errorf("object-group %s is a %s group, not a %s group", name, t, typ)
	}
	return nil
}

// Network returns a network group.
func (s *ogSet) Network(name string) (*ogNetwork, error) {
	if s != nil && s.types[name] == "dynamic" {
		return s.networks[name], nil
	}
	if err := s.lookup(name, "network"); err != nil {
		return nil, err
	}
	return s.networks[name], nil
}

// Service returns a service group.
func (s *ogSet) Service(name string) (*ogService, error) {
	if err := s.lookup(name, "service"); err != nil {
		return nil, err
	}
	return s.services[name], nil
}

// MACs returns a MAC group's addresses.
func (s *ogSet) MACs(name string) ([]net.HardwareAddr, error) {
	if err := s.lookup(name, "mac"); err != nil {
		return nil, err
	}
	return s.macs[name], nil
}

// Interfaces returns an interface group's members.
func (s *ogSet) Interfaces(name string) ([]string, error) {
	if err := s.lookup(name, "interface"); err != nil {
		return nil, err
	}
	return s.ifaces[name], nil
}

// Names lists the groups, sorted.
func (s *ogSet) Names() []string {
	if s == nil {
		return nil
	}
	out := make([]string, 0, len(s.types))
	for n := range s.types {
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}

// ---------------------------------------------------------------------------
// building

// validObjName accepts names that are safe everywhere a group name goes.
func validObjName(s string) error {
	if s == "" || len(s) > 64 {
		return fmt.Errorf("bad object-group name %q", s)
	}
	for _, c := range []byte(s) {
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9', c == '-', c == '_', c == '.':
		default:
			return fmt.Errorf("bad object-group name %q", s)
		}
	}
	return nil
}

var ogTypes = []string{"network", "service", "mac", "interface", "dynamic"}

// buildObjectGroups validates and flattens the groups.
func buildObjectGroups(gs []ObjectGroup) (*ogSet, error) {
	s := &ogSet{types: map[string]string{}, networks: map[string]*ogNetwork{}, services: map[string]*ogService{},
		macs: map[string][]net.HardwareAddr{}, ifaces: map[string][]string{}}
	byName := map[string]*ObjectGroup{}
	for i := range gs {
		g := &gs[i]
		if err := validObjName(g.Name); err != nil {
			return nil, err
		}
		if !slices.Contains(ogTypes, g.Type) {
			return nil, fmt.Errorf("object-group %s: bad type %q", g.Name, g.Type)
		}
		if _, dup := byName[g.Name]; dup {
			return nil, fmt.Errorf("object-group %s is configured twice", g.Name)
		}
		byName[g.Name] = g
		s.types[g.Name] = g.Type
	}
	// flatten each group, following group-object depth first
	state := map[string]int{} // 1 visiting, 2 done
	var visit func(name string, path []string) error
	visit = func(name string, path []string) error {
		switch state[name] {
		case 1:
			return fmt.Errorf("object-group %s: group-object loop %s", path[0], strings.Join(append(path, name), " -> "))
		case 2:
			return nil
		}
		state[name] = 1
		g := byName[name]
		path = append(path, name)
		net4 := &ogNetwork{}
		svc := &ogService{}
		var macs []net.HardwareAddr
		var ifs []string
		if g.Type == "dynamic" && len(g.Entries) > 0 {
			return fmt.Errorf("object-group dynamic %s: its members are added by access-list entries (add-to-group), not configured", g.Name)
		}
		for _, e := range g.Entries {
			if err := e.check(g.Type); err != nil {
				return fmt.Errorf("object-group %s %s: %w", g.Type, g.Name, err)
			}
			if e.Group != "" {
				sub, ok := byName[e.Group]
				if !ok {
					return fmt.Errorf("object-group %s: group-object %s is not configured", g.Name, e.Group)
				}
				if sub.Type != g.Type {
					return fmt.Errorf("object-group %s: group-object %s is a %s group", g.Name, e.Group, sub.Type)
				}
				if err := visit(e.Group, path); err != nil {
					return err
				}
				switch g.Type {
				case "network":
					n := s.networks[e.Group]
					net4.Prefixes4 = append(net4.Prefixes4, n.Prefixes4...)
					net4.Prefixes6 = append(net4.Prefixes6, n.Prefixes6...)
					net4.Ranges4 = append(net4.Ranges4, n.Ranges4...)
					net4.Ranges6 = append(net4.Ranges6, n.Ranges6...)
					net4.FQDNs = append(net4.FQDNs, n.FQDNs...)
					net4.Lists = append(net4.Lists, n.Lists...)
				case "service":
					svc.Members = append(svc.Members, s.services[e.Group].Members...)
				case "mac":
					macs = append(macs, s.macs[e.Group]...)
				case "interface":
					ifs = append(ifs, s.ifaces[e.Group]...)
				}
				continue
			}
			switch g.Type {
			case "network":
				if e.List != "" {
					net4.Lists = append(net4.Lists, e.List)
				} else if e.FQDN != "" {
					net4.FQDNs = append(net4.FQDNs, fqdnRef{Name: strings.ToLower(e.FQDN), V4: e.FQDNFamily != "v6", V6: e.FQDNFamily != "v4"})
				} else if e.Address != "" {
					p, _ := ogPrefix(e.Address)
					if p.Addr().Is4() {
						net4.Prefixes4 = append(net4.Prefixes4, p)
					} else {
						net4.Prefixes6 = append(net4.Prefixes6, p)
					}
				} else {
					r, _ := ogRange(e.Range)
					if r.Lo.Is4() {
						net4.Ranges4 = append(net4.Ranges4, r)
					} else {
						net4.Ranges6 = append(net4.Ranges6, r)
					}
				}
			case "service":
				ms, _ := e.services()
				svc.Members = append(svc.Members, ms...)
			case "mac":
				m, _ := net.ParseMAC(e.MAC)
				macs = append(macs, m)
			case "interface":
				ifs = append(ifs, e.Interface)
			}
		}
		switch g.Type {
		case "dynamic":
			s.networks[name] = &ogNetwork{Learned: true}
		case "network":
			s.networks[name] = net4.dedup()
		case "service":
			s.services[name] = svc
		case "mac":
			s.macs[name] = slices.CompactFunc(sortedMACs(macs), func(a, b net.HardwareAddr) bool { return a.String() == b.String() })
		case "interface":
			slices.Sort(ifs)
			s.ifaces[name] = slices.Compact(ifs)
		}
		state[name] = 2
		return nil
	}
	for i := range gs {
		if err := visit(gs[i].Name, nil); err != nil {
			return nil, err
		}
	}
	return s, nil
}

func sortedMACs(m []net.HardwareAddr) []net.HardwareAddr {
	slices.SortFunc(m, func(a, b net.HardwareAddr) int { return strings.Compare(a.String(), b.String()) })
	return m
}

// dedup sorts the members and drops repeats; nested groups often share them.
func (g *ogNetwork) dedup() *ogNetwork {
	cmpP := func(a, b netip.Prefix) int {
		if c := a.Addr().Compare(b.Addr()); c != 0 {
			return c
		}
		return a.Bits() - b.Bits()
	}
	cmpR := func(a, b addrRange) int {
		if c := a.Lo.Compare(b.Lo); c != 0 {
			return c
		}
		return a.Hi.Compare(b.Hi)
	}
	for _, ps := range []*[]netip.Prefix{&g.Prefixes4, &g.Prefixes6} {
		slices.SortFunc(*ps, cmpP)
		*ps = slices.Compact(*ps)
	}
	for _, rs := range []*[]addrRange{&g.Ranges4, &g.Ranges6} {
		slices.SortFunc(*rs, cmpR)
		*rs = slices.Compact(*rs)
	}
	g.FQDNs = dedupFQDNs(g.FQDNs)
	slices.Sort(g.Lists)
	g.Lists = slices.Compact(g.Lists)
	return g
}

// ogPrefix reads a host or a prefix.
func ogPrefix(s string) (netip.Prefix, error) {
	p, err := netip.ParsePrefix(s)
	if err != nil {
		a, err2 := netip.ParseAddr(s)
		if err2 != nil || a.Zone() != "" {
			return p, fmt.Errorf("bad address %q", s)
		}
		p = netip.PrefixFrom(a, a.BitLen())
	}
	if p.Addr().Is4In6() {
		return p, fmt.Errorf("bad address %q: an IPv4-mapped address", s)
	}
	return p.Masked(), nil
}

// ogRange reads "A-B".
func ogRange(s string) (addrRange, error) {
	a, b, ok := strings.Cut(s, "-")
	lo, err1 := netip.ParseAddr(strings.TrimSpace(a))
	hi, err2 := netip.ParseAddr(strings.TrimSpace(b))
	if !ok || err1 != nil || err2 != nil || lo.Zone() != "" || hi.Zone() != "" {
		return addrRange{}, fmt.Errorf("bad range %q", s)
	}
	if lo.Is4() != hi.Is4() || lo.Is4In6() || hi.Is4In6() {
		return addrRange{}, fmt.Errorf("range %s mixes address families", s)
	}
	if hi.Less(lo) {
		return addrRange{}, fmt.Errorf("range %s ends before it starts", s)
	}
	return addrRange{lo, hi}, nil
}

// check validates an entry for a group type.
func (e ObjEntry) check(typ string) error {
	kinds := 0
	for _, v := range []bool{e.Group != "", e.Address != "", e.Range != "", e.Protocol != "", e.MAC != "", e.Interface != "", e.FQDN != "", e.List != ""} {
		if v {
			kinds++
		}
	}
	if kinds != 1 {
		return fmt.Errorf("an entry needs exactly one of group, address, range, fqdn, address list, protocol, mac or interface")
	}
	if e.FQDNFamily != "" && e.FQDN == "" {
		return fmt.Errorf("an address family needs fqdn")
	}
	if e.Protocol == "" && (e.SourcePort != "" || e.Port != "" || e.ICMPType != nil) {
		return fmt.Errorf("ports and ICMP types need a protocol")
	}
	wrong := func(what string) error { return fmt.Errorf("a %s group cannot hold %s", typ, what) }
	switch {
	case e.Group != "":
		return validObjName(e.Group)
	case e.List != "":
		if typ != "network" {
			return wrong("address lists")
		}
		return validObjName(e.List)
	case e.FQDN != "":
		if typ != "network" {
			return wrong("DNS names")
		}
		return checkFQDN(e.FQDN, e.FQDNFamily)
	case e.Address != "", e.Range != "":
		if typ != "network" {
			return wrong("addresses")
		}
		if e.Address != "" {
			_, err := ogPrefix(e.Address)
			return err
		}
		_, err := ogRange(e.Range)
		return err
	case e.Protocol != "":
		if typ != "service" {
			return wrong("services")
		}
		_, err := e.services()
		return err
	case e.MAC != "":
		if typ != "mac" {
			return wrong("MAC addresses")
		}
		if m, err := net.ParseMAC(e.MAC); err != nil || len(m) != 6 {
			return fmt.Errorf("bad MAC address %q", e.MAC)
		}
	case e.Interface != "":
		if typ != "interface" {
			return wrong("interfaces")
		}
		return validIfname(e.Interface)
	}
	return nil
}

// services expands a service entry.
func (e ObjEntry) services() ([]ogSvc, error) {
	icmp := -1
	if e.ICMPType != nil {
		if *e.ICMPType < 0 || *e.ICMPType > 255 {
			return nil, fmt.Errorf("bad ICMP type %d", *e.ICMPType)
		}
		icmp = *e.ICMPType
	}
	ports := func(protos ...int) ([]ogSvc, error) {
		sp, err := parsePortSpec(e.SourcePort)
		if err != nil {
			return nil, err
		}
		dp, err := parsePortSpec(e.Port)
		if err != nil {
			return nil, err
		}
		var out []ogSvc
		for _, p := range protos {
			out = append(out, ogSvc{Proto: p, SPort: sp, DPort: dp, SPortSpec: e.SourcePort, DPortSpec: e.Port, ICMPType: -1, V4: true, V6: true, Description: e.text()})
		}
		return out, nil
	}
	noPorts := func() error {
		if e.SourcePort != "" || e.Port != "" {
			return fmt.Errorf("%s has no ports", e.Protocol)
		}
		return nil
	}
	switch e.Protocol {
	case "tcp":
		if e.ICMPType != nil {
			return nil, fmt.Errorf("an ICMP type needs icmp or icmpv6")
		}
		return ports(6)
	case "udp":
		if e.ICMPType != nil {
			return nil, fmt.Errorf("an ICMP type needs icmp or icmpv6")
		}
		return ports(17)
	case "tcp-udp":
		if e.ICMPType != nil {
			return nil, fmt.Errorf("an ICMP type needs icmp or icmpv6")
		}
		return ports(6, 17)
	case "icmp":
		if err := noPorts(); err != nil {
			return nil, err
		}
		return []ogSvc{{Proto: 1, ICMPType: icmp, V4: true, Description: e.text()}}, nil
	case "icmpv6":
		if err := noPorts(); err != nil {
			return nil, err
		}
		return []ogSvc{{Proto: 58, ICMPType: icmp, V6: true, Description: e.text()}}, nil
	}
	if err := noPorts(); err != nil {
		return nil, err
	}
	if e.ICMPType != nil {
		return nil, fmt.Errorf("an ICMP type needs icmp or icmpv6")
	}
	n, err := aclProtoNum(e.Protocol, false)
	if err != nil || n < 0 {
		return nil, fmt.Errorf("bad protocol %q", e.Protocol)
	}
	return []ogSvc{{Proto: n, ICMPType: -1, V4: true, V6: true, Description: e.text()}}, nil
}

// text is the IOS spelling of an entry inside its group (ios_objgroup.go reads it).
func (e ObjEntry) text() string {
	switch {
	case e.Group != "":
		return "group-object " + e.Group
	case e.List != "":
		return "address-list " + e.List
	case e.FQDN != "":
		if e.FQDNFamily != "" {
			return "fqdn " + e.FQDNFamily + " " + e.FQDN
		}
		return "fqdn " + e.FQDN
	case e.Address != "":
		p, err := ogPrefix(e.Address)
		if err != nil {
			return e.Address
		}
		if p.IsSingleIP() {
			return "host " + p.Addr().String()
		}
		if p.Addr().Is4() {
			m := net.CIDRMask(p.Bits(), 32)
			return p.Addr().String() + " " + net.IP(m).String()
		}
		return p.String()
	case e.Range != "":
		lo, hi, _ := strings.Cut(e.Range, "-")
		return "range " + strings.TrimSpace(lo) + " " + strings.TrimSpace(hi)
	case e.Protocol != "":
		parts := []string{e.Protocol}
		if e.SourcePort != "" {
			parts = append(parts, "source", e.SourcePort)
		}
		if e.Port != "" {
			parts = append(parts, e.Port)
		}
		if e.ICMPType != nil {
			name := strconv.Itoa(*e.ICMPType)
			for n, v := range icmpNames(e.Protocol == "icmpv6") {
				if v == *e.ICMPType {
					name = n
				}
			}
			parts = append(parts, name)
		}
		return strings.Join(parts, " ")
	case e.MAC != "":
		return ciscoMAC(e.MAC)
	case e.Interface != "":
		return "interface " + e.Interface
	}
	return ""
}

// ---------------------------------------------------------------------------
// nftables

// ogIdent turns a group name into an nftables identifier: letters and digits stay,
// anything else is written as _XX.
func ogIdent(name string) string {
	var b strings.Builder
	for _, c := range []byte(name) {
		if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' {
			b.WriteByte(c)
		} else {
			fmt.Fprintf(&b, "_%02x", c)
		}
	}
	return b.String()
}

func ogSetName(kind, name string) string { return "og" + kind + "_" + ogIdent(name) }

// NftAddrMatch is the match of a network group in one direction ("saddr" or
// "daddr") for one family. A group with no member of that family matches nothing:
// the set is still declared, empty.
func (s *ogSet) NftAddrMatch(name, dir string, v6 bool) (string, error) {
	if _, err := s.Network(name); err != nil {
		return "", err
	}
	if v6 {
		return "ip6 " + dir + " @" + ogSetName("6", name), nil
	}
	return "ip " + dir + " @" + ogSetName("4", name), nil
}

// NftIfaceMatch matches an interface group by name; key is iifname or oifname.
func (s *ogSet) NftIfaceMatch(name, key string) (string, error) {
	if _, err := s.Interfaces(name); err != nil {
		return "", err
	}
	return key + " @" + ogSetName("if", name), nil
}

// NftMACMatch matches a MAC group against the source MAC address.
func (s *ogSet) NftMACMatch(name string) (string, error) {
	if _, err := s.MACs(name); err != nil {
		return "", err
	}
	return "ether saddr @" + ogSetName("mac", name), nil
}

// NftServiceMatches returns the alternatives that together match a service group
// for one family; a rule using the group is written once per alternative. Members
// of the other family are left out, so the list can be empty: then nothing matches.
func (s *ogSet) NftServiceMatches(name string, v6 bool) ([]string, error) {
	g, err := s.Service(name)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, m := range g.Members {
		if (v6 && !m.V6) || (!v6 && !m.V4) {
			continue
		}
		out = append(out, m.nft(v6))
	}
	return slices.Compact(out), nil
}

func (m ogSvc) nft(v6 bool) string {
	switch {
	case m.Proto == 6 || m.Proto == 17:
		name := map[int]string{6: "tcp", 17: "udp"}[m.Proto]
		var parts []string
		if m.SPortSpec != "" {
			parts = append(parts, name+" sport "+nftPorts(m.SPortSpec))
		}
		if m.DPortSpec != "" {
			parts = append(parts, name+" dport "+nftPorts(m.DPortSpec))
		}
		if len(parts) == 0 {
			return "meta l4proto " + name
		}
		return strings.Join(parts, " ")
	case m.Proto == 1 || m.Proto == 58:
		icmp := "icmp"
		if v6 {
			icmp = "icmpv6"
		}
		if m.ICMPType >= 0 {
			return fmt.Sprintf("%s type %d", icmp, m.ICMPType)
		}
		return "meta l4proto " + map[bool]string{false: "icmp", true: "icmpv6"}[v6]
	}
	return "meta l4proto " + strconv.Itoa(m.Proto)
}

// NftDecls writes the declarations of the named sets the given groups need, for a
// table of the given family ("inet", "ip", "ip6", "bridge" or "netdev"). Unknown
// names are skipped: the caller has resolved them already. Service groups need no
// set.
func (s *ogSet) NftDecls(w func(string, ...any), names []string, family string) {
	if s == nil {
		return
	}
	names = slices.Clone(names)
	sort.Strings(names)
	names = slices.Compact(names)
	set := func(id, typ string, flags string, elems []string) {
		w("  set %s {", id)
		w("    type %s;", typ)
		if flags != "" {
			w("    flags %s;", flags)
		}
		if strings.Contains(flags, "interval") {
			w("    auto-merge;")
		}
		if len(elems) > 0 {
			w("    elements = { %s }", strings.Join(elems, ", "))
		}
		w("  }")
	}
	for _, n := range names {
		switch s.types[n] {
		case "network":
			g := s.networks[n]
			if len(g.Lists) > 0 {
				if family != "ip6" {
					g.nftListSetDecl(w, ogSetName("4", n), false)
				}
				if family != "ip" {
					g.nftListSetDecl(w, ogSetName("6", n), true)
				}
				continue
			}
			if family != "ip6" {
				set(ogSetName("4", n), "ipv4_addr", "interval", g.nftElements(false))
			}
			if family != "ip" {
				set(ogSetName("6", n), "ipv6_addr", "interval", g.nftElements(true))
			}
		case "dynamic":
			// no interval flag: the packet path cannot update interval sets
			for _, v6 := range []bool{false, true} {
				if family == map[bool]string{false: "ip6", true: "ip"}[v6] {
					continue
				}
				w("  set %s {", ogSetName(map[bool]string{false: "4", true: "6"}[v6], n))
				w("    type %s;", map[bool]string{false: "ipv4_addr", true: "ipv6_addr"}[v6])
				w("    flags dynamic,timeout;")
				w("    size %d;", dynGroupSize)
				w("  }")
			}
		case "mac":
			var e []string
			for _, m := range s.macs[n] {
				e = append(e, m.String())
			}
			set(ogSetName("mac", n), "ether_addr", "", e)
		case "interface":
			var e []string
			for _, i := range s.ifaces[n] {
				e = append(e, nftQuote(i))
			}
			set(ogSetName("if", n), "ifname", "", e)
		}
	}
}
