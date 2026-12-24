package main

import (
	"net/netip"
	"sort"
	"time"
)

// IGMP router side (RFC 2236, RFC 3376): querier election, general, group and
// group-and-source specific queries, and the membership table that feeds PIM. MLD
// (RFC 2710, RFC 3810) is the same protocol with other packets: mld_pkt.go translates
// them, and everything here serves both.

// igmpGroup is the membership of one group on one interface, in the terms of RFC 3376
// section 6.2.1.
type igmpGroup struct {
	exclude bool      // EXCLUDE mode (a v1/v2 member is always EXCLUDE)
	timer   time.Time // group timer: membership in EXCLUDE mode
	// srcs are the sources somebody asked for, with their timers: the whole list in
	// INCLUDE mode, the "requested list" X in EXCLUDE mode.
	srcs map[netip.Addr]time.Time
	// blocked are the sources nobody wants in EXCLUDE mode (Y).
	blocked map[netip.Addr]bool
	v2      time.Time // until then an IGMPv2 host is around, whose reports have no sources
	since   time.Time
	last    netip.Addr // the last host that reported

	lastQ int // group-specific queries still to send
	nextQ time.Time
	srcQ  map[netip.Addr]int // group-and-source-specific queries still to send
	srcQN time.Time
}

type igmpIface struct {
	version  int
	qi       time.Duration
	maxResp  time.Duration
	robust   int
	querier  bool       // this router is the querier
	other    netip.Addr // the other querier, when not us
	otherExp time.Time
	nextQ    time.Time
	startup  int
	groups   map[netip.Addr]*igmpGroup
	fullNote time.Time
}

func newIGMPIface(ic PIMIfaceConf) *igmpIface {
	g := &igmpIface{querier: true, robust: igmpRobustness, groups: map[netip.Addr]*igmpGroup{}}
	g.configure(ic)
	g.startup = igmpRobustness
	return g
}

// configure applies the interface's settings; the membership table stays.
func (g *igmpIface) configure(ic PIMIfaceConf) {
	g.version, g.qi, g.maxResp = 3, igmpQueryEvery, igmpMaxResp
	if ic.IGMPVersion != 0 {
		g.version = ic.IGMPVersion
	}
	if ic.QueryInterval > 0 {
		g.qi = time.Duration(ic.QueryInterval) * time.Second
	}
	if ic.MaxResponse > 0 {
		g.maxResp = time.Duration(ic.MaxResponse) * time.Second
	}
	if next := time.Now().Add(g.qi); g.nextQ.After(next) {
		g.nextQ = next
	}
}

func (g *igmpIface) querierAddr(self netip.Addr) netip.Addr {
	if g.querier {
		return self
	}
	return g.other
}

// membership interval: how long a report keeps a group alive
func (g *igmpIface) membership() time.Duration {
	return time.Duration(g.robust)*g.qi + g.maxResp
}

// lmqt is the Last Member Query Time: how long a member has to answer a specific query.
func (g *igmpIface) lmqt() time.Duration { return time.Duration(g.robust) * igmpLastMember }

func (p *PIM) sendQuery(i *pimIface, group netip.Addr, sources []netip.Addr, suppress bool) {
	resp := i.igmp.maxResp
	if group.IsValid() {
		resp = igmpLastMember
	}
	dst, m := p.encodeQuery(i.igmp, group, resp, sources, suppress)
	_ = i.iconn.Send(dst, m)
}

// encodeQuery builds a query in the interface's version of IGMP or MLD.
func (p *PIM) encodeQuery(g *igmpIface, group netip.Addr, resp time.Duration, sources []netip.Addr, suppress bool) (netip.Addr, []byte) {
	qrv := byte(g.robust)
	if suppress {
		qrv |= 8
	}
	if p.v6 {
		return g.encodeMLD(group, resp, sources, qrv)
	}
	dst := allHostsGroup
	if group.IsValid() {
		dst = group
	}
	tenths := int(resp / (100 * time.Millisecond))
	if g.version < 3 {
		return dst, encodeIGMPQuery(group, min(tenths, 255), false, 0, 0, nil)
	}
	return dst, encodeIGMPQuery(group, tenths, true, qrv, igmpFloatCode(int(g.qi.Seconds())), sources)
}

func (p *PIM) igmpTimers(i *pimIface, now time.Time) {
	g := i.igmp
	if i.cfg.ProxyService {
		return // a host there, not a router
	}
	if !g.querier && now.After(g.otherExp) {
		g.querier, g.other = true, netip.Addr{}
		g.robust = igmpRobustness
		g.nextQ = now
		p.log.Info(p.mproto()+" querier", "if", i.ifc.Name, "querier", "self")
	}
	if g.querier && !now.Before(g.nextQ) {
		p.sendQuery(i, netip.Addr{}, nil, false)
		if g.startup > 0 {
			g.startup--
			g.nextQ = now.Add(g.qi / 4)
		} else {
			g.nextQ = now.Add(g.qi)
		}
	}
	for a, grp := range g.groups {
		p.specificQueries(i, a, grp, now)
		for s, t := range grp.srcs {
			if now.After(t) {
				delete(grp.srcs, s)
				if grp.exclude {
					grp.blocked[s] = true // nobody asks for it any more
				}
				p.recompute()
			}
		}
		if grp.exclude && now.After(grp.timer) {
			// EXCLUDE mode falls back to INCLUDE of the sources still running
			grp.exclude, grp.blocked = false, map[netip.Addr]bool{}
			p.recompute()
		}
		if !grp.exclude && len(grp.srcs) == 0 {
			delete(g.groups, a)
			p.recompute()
		}
	}
}

// specificQueries sends the queries owed to a group after somebody left.
func (p *PIM) specificQueries(i *pimIface, a netip.Addr, grp *igmpGroup, now time.Time) {
	g := i.igmp
	if !g.querier {
		grp.lastQ, grp.srcQ = 0, nil
		return
	}
	if grp.lastQ > 0 && !now.Before(grp.nextQ) {
		// a group timer above the last member time means somebody answered
		p.sendQuery(i, a, nil, grp.timer.After(now.Add(g.lmqt())))
		grp.lastQ--
		grp.nextQ = now.Add(igmpLastMember)
	}
	if len(grp.srcQ) > 0 && !now.Before(grp.srcQN) {
		var ask, answered []netip.Addr
		for s, n := range grp.srcQ {
			if grp.srcs[s].After(now.Add(g.lmqt())) {
				answered = append(answered, s)
			} else {
				ask = append(ask, s)
			}
			if n <= 1 {
				delete(grp.srcQ, s)
			} else {
				grp.srcQ[s] = n - 1
			}
		}
		for k, list := range [][]netip.Addr{ask, answered} {
			for len(list) > 0 {
				n := min(len(list), 60)
				p.sendQuery(i, a, list[:n], k == 1)
				list = list[n:]
			}
		}
		grp.srcQN = now.Add(igmpLastMember)
	}
	if grp.lastQ > 0 {
		p.wakeIGMP(grp.nextQ)
	}
	if len(grp.srcQ) > 0 {
		p.wakeIGMP(grp.srcQN)
	}
}

// wakeIGMP keeps short last-member intervals on time; the tick does the rest.
func (p *PIM) wakeIGMP(t time.Time) {
	if igmpLastMember < pimTick {
		p.wakeAt(t)
	}
}

// askGroup starts a group-specific query: the group goes unless a member answers.
func (p *PIM) askGroup(i *pimIface, a netip.Addr, grp *igmpGroup, now time.Time) {
	if !i.igmp.querier {
		return
	}
	if t := now.Add(i.igmp.lmqt()); grp.timer.After(t) {
		grp.timer = t
	}
	grp.lastQ, grp.nextQ = i.igmp.robust, now
	p.specificQueries(i, a, grp, now)
}

// askSources does the same for single sources.
func (p *PIM) askSources(i *pimIface, a netip.Addr, grp *igmpGroup, list []netip.Addr, now time.Time) {
	if !i.igmp.querier || len(list) == 0 {
		return
	}
	if grp.srcQ == nil {
		grp.srcQ = map[netip.Addr]int{}
	}
	t := now.Add(i.igmp.lmqt())
	for _, s := range list {
		if grp.srcs[s].After(t) {
			grp.srcs[s] = t
		}
		grp.srcQ[s] = i.igmp.robust
	}
	grp.srcQN = now
	p.specificQueries(i, a, grp, now)
}

// igmpFromKernel handles an IGMP message the kernel gave to the multicast routing
// socket: a report to a group this router has not joined itself.
func (p *PIM) igmpFromKernel(e mrEvent) {
	if len(e.Pkt) < 20 {
		return
	}
	hl := int(e.Pkt[0]&15) * 4
	if len(e.Pkt) < hl {
		return
	}
	src, dst := addr4(e.Pkt[12:16]), addr4(e.Pkt[16:20])
	for _, i := range p.ifaces {
		if e.Ifindex == i.ifc.Index {
			p.igmpReceive(pimRx{ifc: i, igmp: true, data: e.Pkt[hl:], src: src, dst: dst})
			return
		}
	}
}

func (p *PIM) igmpReceive(r pimRx) {
	i := r.ifc
	g := i.igmp
	if i.owns(r.src) || i.cfg.ProxyService || !p.igmpSourceOK(i, r.src) {
		return
	}
	m, err := p.parseMembership(r.data)
	if err != nil {
		return
	}
	now := time.Now()
	switch m.Type {
	case igmpQuery:
		p.recvQuery(i, r.src, m, now)
	case igmpReportV1, igmpReportV2:
		grp := g.groups[m.Group]
		if grp == nil {
			grp = p.newGroup(i, m.Group, now)
		}
		if grp != nil {
			// a report without sources is IS_EX({}) (RFC 3376 7.3.2)
			grp.v2 = now.Add(g.membership())
			grp.last = r.src
			p.igmpRecord(i, igmpRecord{Type: igmpIsExclude, Group: m.Group}, r.src, now)
		}
	case igmpLeave:
		if grp := g.groups[m.Group]; grp != nil && grp.exclude {
			p.igmpRecord(i, igmpRecord{Type: igmpToInclude, Group: m.Group}, r.src, now)
		}
	case igmpReportV3:
		for _, rec := range m.Records {
			p.igmpRecord(i, rec, r.src, now)
		}
	}
	p.recompute()
}

// igmpSourceOK: membership messages come from hosts on the link; a host without an
// address yet reports from 0.0.0.0. MLD uses link-local addresses only.
func (p *PIM) igmpSourceOK(i *pimIface, src netip.Addr) bool {
	if p.v6 {
		return src.IsLinkLocalUnicast() || src.IsUnspecified()
	}
	return src.IsUnspecified() || i.attached(src)
}

func (p *PIM) parseMembership(b []byte) (*igmpMsg, error) {
	if p.v6 {
		return parseMLD(b)
	}
	return parseIGMP(b)
}

// hostVersion is the version to show: MLDv2 is what IGMPv3 is for IPv4.
func (p *PIM) hostVersion(v int) int {
	if p.v6 {
		return v - 1
	}
	return v
}

func (p *PIM) mproto() string {
	if p.v6 {
		return "mld"
	}
	return "igmp"
}

// recvQuery handles the query of another router: the lowest address is the querier, and
// the others follow its timers.
func (p *PIM) recvQuery(i *pimIface, src netip.Addr, m *igmpMsg, now time.Time) {
	g := i.igmp
	if src.IsUnspecified() {
		return // a switch asking on behalf of nobody (RFC 4541)
	}
	if src.Compare(i.addr()) < 0 && (g.querier || src.Compare(g.other) <= 0) {
		if g.querier || g.other != src {
			p.log.Info(p.mproto()+" querier", "if", i.ifc.Name, "querier", src)
		}
		g.querier, g.other = false, src
		g.robust = igmpRobustness
		if m.V3 && m.QRV >= 2 {
			g.robust = int(m.QRV)
		}
		g.otherExp = now.Add(time.Duration(g.robust)*g.qi + g.maxResp/2)
	}
	// the querier asks for the last members: our timers must run out with its own
	grp := g.groups[m.Group]
	if g.querier || src != g.other || grp == nil || m.Suppress {
		return
	}
	t := now.Add(g.lmqt())
	if len(m.Sources) == 0 && grp.exclude && grp.timer.After(t) {
		grp.timer = t
	}
	for _, s := range m.Sources {
		if grp.srcs[s].After(t) {
			grp.srcs[s] = t
		}
	}
}

func groupOK(a netip.Addr) bool {
	return a.IsMulticast() && !a.IsLinkLocalMulticast() && !a.IsInterfaceLocalMulticast()
}

func (p *PIM) newGroup(i *pimIface, a netip.Addr, now time.Time) *igmpGroup {
	g := i.igmp
	if !groupOK(a) {
		return nil
	}
	if len(g.groups) >= igmpMaxGroups {
		if now.After(g.fullNote) {
			g.fullNote = now.Add(time.Minute)
			p.log.Warn("too many groups on the interface: new ones are ignored", "if", i.ifc.Name, "groups", len(g.groups))
		}
		return nil
	}
	grp := &igmpGroup{srcs: map[netip.Addr]time.Time{}, blocked: map[netip.Addr]bool{}, since: now}
	g.groups[a] = grp
	return grp
}

// igmpRecord is the state change table of RFC 3376 section 6.4.
func (p *PIM) igmpRecord(i *pimIface, rec igmpRecord, from netip.Addr, now time.Time) {
	g := i.igmp
	rec, ok := p.admit(i, rec, now)
	if !ok {
		return
	}
	grp := g.groups[rec.Group]
	if grp == nil {
		if rec.Type == igmpBlockOld || rec.Type == igmpToInclude && len(rec.Sources) == 0 || rec.Type == igmpIsInclude && len(rec.Sources) == 0 {
			return
		}
		if grp = p.newGroup(i, rec.Group, now); grp == nil {
			return
		}
	}
	grp.last = from
	gmi := now.Add(g.membership())
	list := rec.Sources
	if len(list)+len(grp.srcs)+len(grp.blocked) > igmpMaxGroups {
		return
	}
	if grp.v2.After(now) {
		// an IGMPv2 host cannot say which sources it wants: all of them are
		switch rec.Type {
		case igmpBlockOld:
			return
		case igmpToExclude:
			list = nil
		}
	}
	listed := map[netip.Addr]bool{}
	for _, s := range list {
		listed[s] = true
	}
	switch rec.Type {
	case igmpIsInclude, igmpToInclude, igmpAllowNew:
		if rec.Type == igmpToInclude {
			// what is not in the list has lost a member, and maybe its last
			var ask []netip.Addr
			for s := range grp.srcs {
				if !listed[s] {
					ask = append(ask, s)
				}
			}
			p.askSources(i, rec.Group, grp, ask, now)
		}
		for _, s := range list {
			grp.srcs[s] = gmi
			delete(grp.blocked, s)
		}
		if rec.Type == igmpToInclude && grp.exclude {
			p.askGroup(i, rec.Group, grp, now)
		}
	case igmpBlockOld:
		var ask []netip.Addr
		for _, s := range list {
			_, wanted := grp.srcs[s]
			if grp.exclude && !wanted && !grp.blocked[s] {
				grp.srcs[s], wanted = grp.timer, true
			}
			if wanted {
				ask = append(ask, s)
			}
		}
		p.askSources(i, rec.Group, grp, ask, now)
	case igmpIsExclude, igmpToExclude:
		was := grp.exclude
		old := now.Add(0)
		if was {
			old = grp.timer
		}
		srcs, blocked := map[netip.Addr]time.Time{}, map[netip.Addr]bool{}
		var ask []netip.Addr
		for _, s := range list {
			t, wanted := grp.srcs[s]
			switch {
			case wanted:
				srcs[s] = t
			case !was || grp.blocked[s]:
				blocked[s] = true
				continue
			case rec.Type == igmpIsExclude:
				srcs[s] = gmi
			default:
				srcs[s] = old
			}
			ask = append(ask, s)
		}
		grp.exclude, grp.timer, grp.srcs, grp.blocked = true, gmi, srcs, blocked
		grp.lastQ = 0
		if rec.Type == igmpToExclude {
			p.askSources(i, rec.Group, grp, ask, now)
		}
	}
	if !grp.exclude && len(grp.srcs) == 0 {
		delete(g.groups, rec.Group)
	}
}

// localStar reports whether a host on the interface wants the group from any source.
func (i *pimIface) localStar(g netip.Addr) bool {
	grp := i.igmp.groups[g]
	return grp != nil && grp.exclude || i.member(netip.Addr{}, g)
}

// localSource: hosts on the interface asked for this source (INCLUDE mode).
func (i *pimIface) localSource(g, s netip.Addr) bool {
	grp := i.igmp.groups[g]
	if i.member(s, g) {
		return true
	}
	if grp == nil || grp.exclude {
		return false
	}
	_, ok := grp.srcs[s]
	return ok
}

// localExclude: hosts want the group, but none of them this source.
func (i *pimIface) localExclude(g, s netip.Addr) bool {
	grp := i.igmp.groups[g]
	return grp != nil && grp.exclude && grp.blocked[s] && !i.member(netip.Addr{}, g)
}

type IGMPGroupStatus struct {
	Interface string   `json:"interface"`
	Group     string   `json:"group"`
	Mode      string   `json:"mode"`
	Version   int      `json:"version"`
	Uptime    string   `json:"uptime,omitempty"`
	Expires   string   `json:"expires"`
	Sources   []string `json:"sources,omitempty"`
	Excluded  []string `json:"excluded,omitempty"`
	Reporter  string   `json:"last_reporter,omitempty"`
}

func (g *igmpIface) status(name string, now time.Time) []IGMPGroupStatus {
	var out []IGMPGroupStatus
	for a, grp := range g.groups {
		s := IGMPGroupStatus{Interface: name, Group: a.String(), Mode: "INCLUDE", Version: g.version, Uptime: now.Sub(grp.since).Round(time.Second).String()}
		if grp.last.IsValid() {
			s.Reporter = grp.last.String()
		}
		if grp.exclude {
			s.Mode = "EXCLUDE"
			s.Expires = grp.timer.Sub(now).Round(time.Second).String()
		}
		if grp.v2.After(now) {
			s.Version--
		}
		var latest time.Time
		for src, t := range grp.srcs {
			s.Sources = append(s.Sources, src.String())
			if t.After(latest) {
				latest = t
			}
		}
		for src := range grp.blocked {
			s.Excluded = append(s.Excluded, src.String())
		}
		sort.Strings(s.Sources)
		sort.Strings(s.Excluded)
		if !grp.exclude {
			s.Expires = latest.Sub(now).Round(time.Second).String()
		}
		out = append(out, s)
	}
	sort.Slice(out, func(a, b int) bool { return out[a].Group < out[b].Group })
	return out
}
