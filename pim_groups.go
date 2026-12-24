package main

import (
	"fmt"
	"io"
	"net/netip"
	"slices"
	"time"
)

// What the operator says about groups, for both address families: groups an interface has
// without a host asking (static-group), groups the router itself is a member of
// (join-group), which groups hosts may join (access-group) and how many (limit), and which
// sources may register with this RP (accept-register).

// PIMMember is a static or joined group, from any source or from one.
type PIMMember struct {
	Group  string `json:"group"`
	Source string `json:"source,omitempty"`
}

func (m PIMMember) key() sgKey {
	var k sgKey
	k.G, _ = netip.ParseAddr(m.Group)
	if m.Source != "" {
		k.S, _ = netip.ParseAddr(m.Source)
	}
	return k
}

func (m PIMMember) validate(v6 bool) error {
	k := m.key()
	if !k.G.IsValid() || k.G.Is6() != v6 || !groupOK(k.G) {
		return fmt.Errorf("bad group %q", m.Group)
	}
	if m.Source != "" && (!k.S.IsValid() || k.S.Is6() != v6 || k.S.IsMulticast() || k.S.IsUnspecified()) {
		return fmt.Errorf("bad source %q", m.Source)
	}
	return nil
}

// mcastRule is one line of an access list about sources and groups; an invalid prefix
// stands for any.
type mcastRule struct {
	Deny bool         `json:"deny,omitempty"`
	Src  netip.Prefix `json:"src"`
	Grp  netip.Prefix `json:"grp"`
}

// mcastList is an access list that filters memberships or Registers. nil permits all: no
// list is configured, or, as on IOS, the list does not exist.
type mcastList struct {
	Name  string      `json:"name"`
	Rules []mcastRule `json:"rules"`
}

// permits looks up a source and group; s is invalid for a member that wants any source,
// which only lines without a source answer.
func (l *mcastList) permits(s, g netip.Addr) bool {
	if l == nil {
		return true
	}
	for _, r := range l.Rules {
		if r.Grp.IsValid() && !r.Grp.Contains(g) {
			continue
		}
		if r.Src.IsValid() && r.Src.Bits() > 0 && !(s.IsValid() && r.Src.Contains(s)) {
			continue
		}
		return !r.Deny
	}
	return false
}

func (l *mcastList) equal(o *mcastList) bool {
	if l == nil || o == nil {
		return l == o
	}
	return l.Name == o.Name && slices.Equal(l.Rules, o.Rules)
}

// mcastFilter reads an access list as a filter. A standard list has groups when it filters
// memberships, and sources when it filters Registers.
func (c *Config) mcastFilter(name string, v6, stdIsSource bool) *mcastList {
	if name == "" || c.Firewall == nil {
		return nil
	}
	l := &mcastList{Name: name}
	pfx := func(s string) (netip.Prefix, bool) {
		if s == "any" {
			return netip.Prefix{}, true
		}
		if p, err := netip.ParsePrefix(s); err == nil {
			return p.Masked(), true
		}
		a, err := netip.ParseAddr(s)
		if err != nil {
			return netip.Prefix{}, false // an object group: not supported here, matches nothing
		}
		return netip.PrefixFrom(a, a.BitLen()), true
	}
	aces := func(es []ACE) *mcastList {
		for _, e := range es {
			s, ok1 := pfx(e.Source)
			g, ok2 := pfx(e.Destination)
			if ok1 && ok2 && !e.Inactive && (e.Action == "permit" || e.Action == "deny") {
				l.Rules = append(l.Rules, mcastRule{e.Action == "deny", s, g})
			}
		}
		return l
	}
	fw := c.Firewall
	if v6 {
		for _, x := range fw.IPv6AccessLists {
			if x.Name == name {
				return aces(x.Entries)
			}
		}
		return nil
	}
	for _, x := range fw.AccessLists {
		if x.Name != name {
			continue
		}
		for _, e := range x.Entries {
			if p, ok := pfx(e.Source); ok && stdIsSource {
				l.Rules = append(l.Rules, mcastRule{Deny: e.Action == "deny", Src: p})
			} else if ok {
				l.Rules = append(l.Rules, mcastRule{Deny: e.Action == "deny", Grp: p})
			}
		}
		return l
	}
	for _, x := range fw.ExtAccessLists {
		if x.Name == name {
			return aces(x.Entries)
		}
	}
	return nil
}

// resolveFilters reads the access lists that c names into its own copy of the settings.
func (c *Config) resolveFilters(pc *PIMConfig, v6 bool) {
	pc.acceptRegister = c.mcastFilter(pc.AcceptRegister, v6, true)
	if pc.MSDP != nil {
		m := *pc.MSDP
		m.Peers = slices.Clone(m.Peers)
		for i := range m.Peers {
			x := &m.Peers[i]
			x.in, x.out = c.mcastFilter(x.FilterIn, false, true), c.mcastFilter(x.FilterOut, false, true)
		}
		pc.MSDP = &m
	}
	pc.Interfaces = slices.Clone(pc.Interfaces)
	for i := range pc.Interfaces {
		ic := &pc.Interfaces[i]
		ic.access, ic.except = c.mcastFilter(ic.AccessGroup, v6, false), c.mcastFilter(ic.LimitExcept, v6, false)
	}
}

// filters lists what resolveFilters read, for the unit to notice a changed list.
func (c *PIMConfig) filters() (out []*mcastList) {
	add := func(l *mcastList) {
		if l != nil && !slices.ContainsFunc(out, func(o *mcastList) bool { return o.Name == l.Name }) {
			out = append(out, l)
		}
	}
	add(c.acceptRegister)
	for i := range c.Interfaces {
		add(c.Interfaces[i].access)
		add(c.Interfaces[i].except)
	}
	if c.MSDP != nil {
		for i := range c.MSDP.Peers {
			add(c.MSDP.Peers[i].in)
			add(c.MSDP.Peers[i].out)
		}
	}
	return out
}

func (c *PIMConfig) validateGroups(v6 bool) error {
	for _, i := range c.Interfaces {
		for _, m := range append(slices.Clone(i.Static), i.Join...) {
			if err := m.validate(v6); err != nil {
				return fmt.Errorf("pim interface %s: %w", ifLabel(i.Name, i.Address), err)
			}
		}
		if i.GroupLimit < 0 {
			return fmt.Errorf("pim interface %s: bad group limit", ifLabel(i.Name, i.Address))
		}
	}
	if c.GroupLimit < 0 {
		return fmt.Errorf("pim: bad group limit")
	}
	return nil
}

// ---- static and joined groups

// member: the configuration makes the interface a member of (s,g); an invalid s asks for
// any source.
func (i *pimIface) member(s, g netip.Addr) bool {
	k := sgKey{s, g}
	return slices.ContainsFunc(i.members, func(m sgKey) bool { return m == k })
}

// followMembers takes over the configured groups of an interface: the router joins and
// leaves its own on the link, where the kernel then answers queries for them.
func (p *PIM) followMembers(i *pimIface) {
	i.members = nil
	join := map[sgKey]bool{}
	for _, m := range i.cfg.Static {
		i.members = append(i.members, m.key())
	}
	for _, m := range i.cfg.Join {
		i.members = append(i.members, m.key())
		join[m.key()] = true
	}
	for k, c := range i.joined {
		if !join[k] {
			c.Close()
			delete(i.joined, k)
		}
	}
	for k := range join {
		if i.joined[k] != nil {
			continue
		}
		c, err := p.joinGroup(i.ifc, k.G, k.S)
		if err != nil {
			p.log.Warn("join-group", "if", i.ifc.Name, "group", k.G, "err", err)
			continue
		}
		if i.joined == nil {
			i.joined = map[sgKey]io.Closer{}
		}
		i.joined[k] = c
	}
}

func (i *pimIface) leaveGroups() {
	for k, c := range i.joined {
		c.Close()
		delete(i.joined, k)
	}
	for k, c := range i.proxied {
		c.Close()
		delete(i.proxied, k)
	}
}

// memberStatus lists the configured groups no host asked for as well.
func (p *PIM) memberStatus(i *pimIface) (out []IGMPGroupStatus) {
	row := func(m PIMMember, how string) {
		if i.igmp.groups[m.key().G] != nil {
			return
		}
		g := IGMPGroupStatus{Interface: i.ifc.Name, Group: m.key().G.String(), Mode: how, Version: p.hostVersion(i.igmp.version)}
		if m.Source != "" {
			g.Sources = []string{m.key().S.String()}
		}
		out = append(out, g)
	}
	for _, m := range i.cfg.Static {
		row(m, "STATIC")
	}
	for _, m := range i.cfg.Join {
		row(m, "JOINED")
	}
	return out
}

// ---- which groups hosts may join, and how many

// states counts what the hosts of an interface asked for: a group from any source is one,
// and so is every source of a group asked for by source.
func (i *pimIface) states() (n int) {
	for g, grp := range i.igmp.groups {
		if i.cfg.LimitExcept != "" && i.cfg.except != nil && i.cfg.except.permits(netip.Addr{}, g) {
			continue
		}
		if grp.exclude {
			n++
		} else {
			n += len(grp.srcs)
		}
	}
	return n
}

// room is how many more states hosts on the interface may create for a group.
func (p *PIM) room(i *pimIface, g netip.Addr) int {
	n := igmpMaxGroups
	if l := i.cfg.GroupLimit; l > 0 && !(i.cfg.LimitExcept != "" && i.cfg.except != nil && i.cfg.except.permits(netip.Addr{}, g)) {
		n = min(n, l-i.states())
	}
	if l := p.cfg.GroupLimit; l > 0 {
		for _, x := range p.ifaces {
			l -= x.states()
		}
		n = min(n, l)
	}
	return n
}

// admit reduces a membership record to what the interface's access list and the limits
// allow. ok false: nothing is left of it.
func (p *PIM) admit(i *pimIface, rec igmpRecord, now time.Time) (igmpRecord, bool) {
	grp := i.igmp.groups[rec.Group]
	any := rec.Type == igmpIsExclude || rec.Type == igmpToExclude
	grow := any || rec.Type == igmpIsInclude || rec.Type == igmpToInclude || rec.Type == igmpAllowNew
	if !grow {
		return rec, true
	}
	if i.cfg.access != nil {
		if any && !i.cfg.access.permits(netip.Addr{}, rec.Group) {
			i.refused++
			return rec, false
		}
		if !any {
			n := len(rec.Sources)
			rec.Sources = slices.DeleteFunc(slices.Clone(rec.Sources), func(s netip.Addr) bool { return !i.cfg.access.permits(s, rec.Group) })
			if n > 0 && len(rec.Sources) == 0 && grp == nil {
				i.refused++
				return rec, false
			}
		}
	}
	if i.cfg.GroupLimit == 0 && p.cfg.GroupLimit == 0 {
		return rec, true
	}
	if any {
		if grp == nil && p.room(i, rec.Group) < 1 {
			p.limited(i, rec.Group, now)
			return rec, false
		}
		return rec, true
	}
	if grp != nil && grp.exclude {
		return rec, true
	}
	left, had := p.room(i, rec.Group), len(rec.Sources)
	rec.Sources = slices.DeleteFunc(slices.Clone(rec.Sources), func(s netip.Addr) bool {
		if grp != nil {
			if _, ok := grp.srcs[s]; ok {
				return false
			}
		}
		left--
		return left < 0
	})
	if len(rec.Sources) < had {
		p.limited(i, rec.Group, now)
		return rec, len(rec.Sources) > 0 || grp != nil
	}
	return rec, true
}

func (p *PIM) limited(i *pimIface, g netip.Addr, now time.Time) {
	i.refused++
	if now.After(i.igmp.fullNote) {
		i.igmp.fullNote = now.Add(time.Minute)
		p.log.Warn("group limit reached: a membership was refused", "if", i.ifc.Name, "group", g)
	}
}

// ---- which sources may register

// registerOK: this RP takes Registers for the source and group.
func (p *PIM) registerOK(s, g netip.Addr) bool { return p.cfg.acceptRegister.permits(s, g) }

// refuseRegister keeps a source that may not register out of the shared tree. The kernel
// takes Registers apart by itself, so it needs an entry that says so.
func (p *PIM) refuseRegister(s, g netip.Addr, now time.Time) {
	sg := p.getSG(s, g)
	if sg == nil {
		return
	}
	if !sg.refused {
		p.log.Info("source refused by accept-register", "src", s, "group", g)
	}
	sg.refused, sg.keep = true, now.Add(p.keepalive())
	p.recompute()
}

// recheckRegisters applies a changed accept-register list to the sources known.
func (p *PIM) recheckRegisters() {
	for _, sg := range p.sgs {
		if ok := p.registerOK(sg.s, sg.g); ok {
			sg.refused = false
		} else if sg.regFrom.IsValid() && !sg.sptBit {
			sg.refused = true
		}
	}
}
