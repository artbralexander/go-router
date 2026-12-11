package main

import (
	"net/netip"
	"sort"
	"time"
)

// IGMP router side (RFC 2236 and a practical subset of RFC 3376): querier
// election, general and group-specific queries, and the membership table that
// feeds PIM.

type igmpGroup struct {
	exclude bool                     // EXCLUDE mode (a v1/v2 member is always EXCLUDE)
	timer   time.Time                // group timer: membership in EXCLUDE mode
	srcs    map[netip.Addr]time.Time // INCLUDE sources and their timers
	v2      bool
	lastQ   int // group-specific queries still to send
	nextQ   time.Time
}

type igmpIface struct {
	version  int
	qi       time.Duration
	querier  bool       // this router is the querier
	other    netip.Addr // the other querier, when not us
	otherExp time.Time
	nextQ    time.Time
	startup  int
	groups   map[netip.Addr]*igmpGroup
}

func newIGMPIface(ic PIMIfaceConf) *igmpIface {
	g := &igmpIface{version: 3, qi: igmpQueryEvery, querier: true, groups: map[netip.Addr]*igmpGroup{}}
	if ic.IGMPVersion == 2 {
		g.version = 2
	}
	if ic.QueryInterval > 0 {
		g.qi = time.Duration(ic.QueryInterval) * time.Second
	}
	g.startup = igmpRobustness
	return g
}

func (g *igmpIface) querierAddr(self netip.Addr) netip.Addr {
	if g.querier {
		return self
	}
	return g.other
}

// membership interval: how long a report keeps a group alive
func (g *igmpIface) membership() time.Duration {
	return time.Duration(igmpRobustness)*g.qi + igmpMaxResp
}

func (p *PIM) sendQuery(i *pimIface, group netip.Addr, sources []netip.Addr) {
	var m []byte
	maxResp := int(igmpMaxResp / (100 * time.Millisecond))
	if group.IsValid() {
		maxResp = int(igmpLastMember / (100 * time.Millisecond))
	}
	if i.igmp.version == 3 {
		qqic := byte(i.igmp.qi.Seconds())
		m = encodeIGMPQuery(group, maxResp, true, byte(igmpRobustness), qqic, sources)
	} else {
		m = encodeIGMPQuery(group, maxResp, false, 0, 0, nil)
	}
	dst := allHostsGroup
	if group.IsValid() {
		dst = group
	}
	_ = i.iconn.Send(dst, m)
}

func (p *PIM) igmpTimers(i *pimIface, now time.Time) {
	g := i.igmp
	if !g.querier && now.After(g.otherExp) {
		g.querier, g.other = true, netip.Addr{}
		g.nextQ = now
		p.log.Info("igmp querier", "if", i.ifc.Name, "querier", "self")
	}
	if g.querier && !now.Before(g.nextQ) {
		p.sendQuery(i, netip.Addr{}, nil)
		if g.startup > 0 {
			g.startup--
			g.nextQ = now.Add(g.qi / 4)
		} else {
			g.nextQ = now.Add(g.qi)
		}
	}
	changed := false
	for a, grp := range g.groups {
		for s, t := range grp.srcs {
			if now.After(t) {
				delete(grp.srcs, s)
				changed = true
			}
		}
		if grp.exclude && now.After(grp.timer) {
			// group timer expired: EXCLUDE mode falls back to INCLUDE of the sources still running
			grp.exclude = false
			changed = true
		}
		if grp.lastQ > 0 && g.querier && !now.Before(grp.nextQ) {
			p.sendQuery(i, a, nil)
			grp.lastQ--
			grp.nextQ = now.Add(igmpLastMember)
		}
		if !grp.exclude && len(grp.srcs) == 0 {
			delete(g.groups, a)
			changed = true
		}
	}
	if changed {
		p.recompute()
	}
}

func (p *PIM) igmpReceive(r pimRx) {
	i := r.ifc
	g := i.igmp
	if !i.ifc.Prefix.Contains(r.src) || r.src == i.ifc.Addr {
		return
	}
	m, err := parseIGMP(r.data)
	if err != nil {
		return
	}
	now := time.Now()
	switch m.Type {
	case igmpQuery:
		// querier election: the lowest address wins
		if r.src.Compare(i.ifc.Addr) < 0 {
			if g.querier {
				p.log.Info("igmp querier", "if", i.ifc.Name, "querier", r.src)
			}
			g.querier, g.other = false, r.src
			g.otherExp = now.Add(time.Duration(igmpRobustness)*g.qi + igmpMaxResp/2)
		}
	case igmpReportV1, igmpReportV2:
		if m.Group.IsMulticast() && !m.Group.IsLinkLocalMulticast() {
			grp := g.group(m.Group)
			grp.exclude, grp.v2 = true, true
			grp.timer = now.Add(g.membership())
			grp.lastQ = 0
			p.recompute()
		}
	case igmpLeave:
		if grp := g.groups[m.Group]; grp != nil && grp.exclude && g.querier {
			// last-member query: expire unless a report arrives
			grp.timer = now.Add(2 * igmpLastMember)
			grp.lastQ, grp.nextQ = 2, now
		}
	case igmpReportV3:
		for _, rec := range m.Records {
			if !rec.Group.IsMulticast() || rec.Group.IsLinkLocalMulticast() {
				continue
			}
			p.igmpRecord(i, rec, now)
		}
		p.recompute()
	}
}

func (g *igmpIface) group(a netip.Addr) *igmpGroup {
	grp := g.groups[a]
	if grp == nil {
		grp = &igmpGroup{srcs: map[netip.Addr]time.Time{}}
		g.groups[a] = grp
	}
	return grp
}

func (p *PIM) igmpRecord(i *pimIface, rec igmpRecord, now time.Time) {
	g := i.igmp
	exp := now.Add(g.membership())
	grp := g.group(rec.Group)
	grp.v2 = false
	switch rec.Type {
	case igmpIsInclude, igmpToInclude, igmpAllowNew:
		if rec.Type != igmpAllowNew {
			// the new include list replaces the old one
			grp.srcs = map[netip.Addr]time.Time{}
			if len(rec.Sources) == 0 && grp.exclude {
				grp.exclude = false
			}
		}
		if grp.exclude && rec.Type == igmpAllowNew {
			return // sources are already forwarded in EXCLUDE mode
		}
		for _, s := range rec.Sources {
			grp.srcs[s] = exp
		}
		if rec.Type == igmpToInclude && len(rec.Sources) == 0 && !grp.exclude {
			delete(g.groups, rec.Group)
		}
	case igmpIsExclude, igmpToExclude:
		grp.exclude, grp.timer = true, exp
		grp.srcs = map[netip.Addr]time.Time{}
	case igmpBlockOld:
		for _, s := range rec.Sources {
			delete(grp.srcs, s)
		}
	}
	if !grp.exclude && len(grp.srcs) == 0 {
		delete(g.groups, rec.Group)
	}
}

// localStar reports whether a host on the interface wants the group from any source.
func (i *pimIface) localStar(g netip.Addr) bool {
	grp := i.igmp.groups[g]
	return grp != nil && grp.exclude
}

// localSources lists the sources hosts on the interface asked for (INCLUDE mode).
func (i *pimIface) localSources(g netip.Addr) []netip.Addr {
	grp := i.igmp.groups[g]
	if grp == nil || grp.exclude {
		return nil
	}
	out := make([]netip.Addr, 0, len(grp.srcs))
	for s := range grp.srcs {
		out = append(out, s)
	}
	return out
}

func (i *pimIface) localSource(g, s netip.Addr) bool {
	grp := i.igmp.groups[g]
	if grp == nil {
		return false
	}
	if _, ok := grp.srcs[s]; ok && !grp.exclude {
		return true
	}
	return false
}

type IGMPGroupStatus struct {
	Interface string   `json:"interface"`
	Group     string   `json:"group"`
	Mode      string   `json:"mode"`
	Version   int      `json:"version"`
	Expires   string   `json:"expires"`
	Sources   []string `json:"sources,omitempty"`
}

func (g *igmpIface) status(name string, now time.Time) []IGMPGroupStatus {
	var out []IGMPGroupStatus
	for a, grp := range g.groups {
		s := IGMPGroupStatus{Interface: name, Group: a.String(), Mode: "INCLUDE", Version: 3}
		if grp.exclude {
			s.Mode = "EXCLUDE"
			s.Expires = grp.timer.Sub(now).Round(time.Second).String()
		}
		if grp.v2 {
			s.Version = 2
		}
		var latest time.Time
		for src, t := range grp.srcs {
			s.Sources = append(s.Sources, src.String())
			if t.After(latest) {
				latest = t
			}
		}
		sort.Strings(s.Sources)
		if !grp.exclude {
			s.Expires = latest.Sub(now).Round(time.Second).String()
		}
		out = append(out, s)
	}
	sort.Slice(out, func(a, b int) bool { return out[a].Group < out[b].Group })
	return out
}
