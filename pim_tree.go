package main

import (
	"encoding/binary"
	"net/netip"
	"sort"
	"time"
)

type sgKey struct{ S, G netip.Addr }

// rpfInfo is the reverse path toward an address.
type rpfInfo struct {
	ifc       *pimIface
	nbr       netip.Addr // upstream PIM neighbor (invalid when none is known)
	connected bool       // the address is on an attached subnet
}

func (r rpfInfo) same(o rpfInfo) bool {
	return r.ifc == o.ifc && r.nbr == o.nbr && r.connected == o.connected
}

// pimStar is (*,G) state.
type pimStar struct {
	g, rp netip.Addr
	isRP  bool                    // we are the RP
	down  map[*pimIface]time.Time // downstream joins
	rpf   rpfInfo                 // toward the RP
}

// pimSG is (S,G) state. It also stands for a kernel forwarding entry that
// follows the shared tree (spt false).
type pimSG struct {
	s, g     netip.Addr
	down     map[*pimIface]time.Time // (S,G) joins
	rptPrune map[*pimIface]time.Time // (S,G,rpt) prunes
	sptBit   bool
	spt      bool // we want to receive this source on the shortest-path tree
	local    bool // the source is on a directly attached subnet
	fhr      bool // we are the first-hop router: register toward the RP
	rpf      rpfInfo
	keep     time.Time
	created  time.Time
	pkts     uint64
	negative bool // drop entry: stops repeated upcalls for traffic we will not forward

	regStop   time.Time // register suppression: zero means registering
	probeSent bool
	regFrom   netip.Addr // RP side: the first-hop router that registered the source
	sentStop  time.Time
}

type mfcEntry struct {
	iif  int
	oifs []int
}

func (a mfcEntry) equal(b mfcEntry) bool {
	if a.iif != b.iif || len(a.oifs) != len(b.oifs) {
		return false
	}
	for k := range a.oifs {
		if a.oifs[k] != b.oifs[k] {
			return false
		}
	}
	return true
}

// ---------------------------------------------------------------- RPF

func (p *PIM) rpfFor(a netip.Addr) (rpfInfo, bool) {
	for _, i := range p.ifaces {
		if i.ifc.Prefix.Contains(a) && a != i.ifc.Addr {
			r := rpfInfo{ifc: i, connected: true}
			if n := i.nbrFor(a); n != nil {
				r.nbr = n.addr
			}
			return r, true
		}
	}
	rt, ok := p.lookup(a)
	if !ok {
		return rpfInfo{}, false
	}
	var ifc *pimIface
	for _, i := range p.ifaces {
		if rt.Ifindex != 0 && i.ifc.Index == rt.Ifindex {
			ifc = i
		}
	}
	if ifc == nil && rt.NextHop.IsValid() {
		for _, i := range p.ifaces {
			if i.ifc.Prefix.Contains(rt.NextHop) {
				ifc = i
			}
		}
	}
	if ifc == nil {
		return rpfInfo{}, false
	}
	r := rpfInfo{ifc: ifc}
	if rt.NextHop.IsValid() && !rt.NextHop.IsUnspecified() {
		if n := ifc.nbrFor(rt.NextHop); n != nil {
			r.nbr = n.addr
		}
	}
	return r, true
}

// ---------------------------------------------------------------- olists

// localMember reports a receiver for (*,G) that this router is responsible for.
func (p *PIM) starOlist(g netip.Addr, now time.Time) []*pimIface {
	var out []*pimIface
	for _, i := range p.ifaces {
		on := false
		if s := p.stars[g]; s != nil {
			if t, ok := s.down[i]; ok && t.After(now) {
				on = true
			}
		}
		if !on && i.isDR() && i.localStar(g) && !p.isSSM(g) {
			on = true
		}
		if on {
			out = append(out, i)
		}
	}
	return out
}

func (p *PIM) immediateOlist(sg *pimSG, now time.Time) []*pimIface {
	var out []*pimIface
	for _, i := range p.ifaces {
		on := false
		if t, ok := sg.down[i]; ok && t.After(now) {
			on = true
		}
		if !on && i.isDR() && i.localSource(sg.g, sg.s) {
			on = true
		}
		if on {
			out = append(out, i)
		}
	}
	return out
}

func (p *PIM) inheritedOlist(sg *pimSG, now time.Time) []*pimIface {
	var out []*pimIface
	if p.isSSM(sg.g) {
		return nil
	}
	for _, i := range p.starOlist(sg.g, now) {
		if t, ok := sg.rptPrune[i]; ok && t.After(now) {
			continue
		}
		out = append(out, i)
	}
	return out
}

// iifVif is the VIF the kernel should expect this source on. Before the
// shortest-path tree is up, a router on the shared tree expects it from the RP,
// and the RP expects it decapsulated from Registers (the register VIF).
func (p *PIM) iifVif(sg *pimSG, star *pimStar) int {
	switch {
	case sg.local || sg.sptBit || star == nil:
		if sg.rpf.ifc != nil {
			return sg.rpf.ifc.vif
		}
	case star.isRP:
		if p.regVif >= 0 {
			return p.regVif
		}
	case star.rpf.ifc != nil:
		return star.rpf.ifc.vif
	}
	return -1
}

// ---------------------------------------------------------------- state lookup

func (p *PIM) getStar(g, rp netip.Addr) *pimStar {
	s := p.stars[g]
	if s == nil {
		s = &pimStar{g: g, rp: rp, down: map[*pimIface]time.Time{}}
		p.stars[g] = s
	}
	s.isRP = p.isLocal(rp)
	return s
}

func (p *PIM) getSG(s, g netip.Addr) *pimSG {
	k := sgKey{s, g}
	sg := p.sgs[k]
	if sg == nil {
		sg = &pimSG{s: s, g: g, down: map[*pimIface]time.Time{}, rptPrune: map[*pimIface]time.Time{}, created: time.Now()}
		sg.keep = sg.created.Add(p.keepalive())
		p.sgs[k] = sg
	}
	return sg
}

// ---------------------------------------------------------------- recompute

// recompute re-derives RPFs and forwarding entries after any change. It
// requests a triggered join/prune when an upstream changed.
func (p *PIM) recompute() {
	if p.mr == nil {
		return
	}
	now := time.Now()
	// local receivers create (*,G) state; the RP comes from configuration
	for _, i := range p.ifaces {
		if !i.isDR() {
			continue
		}
		for g, grp := range i.igmp.groups {
			if grp.exclude && !p.isSSM(g) {
				if rp, ok := p.rpFor(g); ok {
					p.getStar(g, rp)
				}
			}
			for s := range grp.srcs {
				if !grp.exclude {
					sg := p.getSG(s, g)
					sg.spt = true
				}
			}
		}
	}
	for _, s := range p.stars {
		old := s.rpf
		s.isRP = p.isLocal(s.rp)
		s.rpf = rpfInfo{}
		if !s.isRP {
			if r, ok := p.rpfFor(s.rp); ok {
				s.rpf = r
			}
		}
		if !old.same(s.rpf) {
			p.pend = true
		}
	}
	for _, sg := range p.sgs {
		old := sg.rpf
		sg.rpf = rpfInfo{}
		sg.local = false
		if r, ok := p.rpfFor(sg.s); ok {
			sg.rpf = r
			sg.local = r.connected
		}
		if !old.same(sg.rpf) {
			p.pend = true
		}
		// no shared-tree detour when both trees use the same upstream
		if star := p.stars[sg.g]; star != nil && !star.isRP && sg.rpf.ifc != nil && sg.rpf.ifc == star.rpf.ifc && sg.rpf.nbr == star.rpf.nbr {
			sg.sptBit = true
		}
		sg.fhr = false
		if sg.local && sg.rpf.ifc != nil && sg.rpf.ifc.isDR() && !p.isSSM(sg.g) {
			if rp, ok := p.rpFor(sg.g); ok && !p.isLocal(rp) {
				sg.fhr = true
			}
		}
		if sg.local {
			sg.sptBit = true
		}
	}
	p.syncMFC(now)
}

func (p *PIM) wantEntry(sg *pimSG, now time.Time) (mfcEntry, bool) {
	if sg.negative {
		if sg.rpf.ifc == nil {
			return mfcEntry{}, false
		}
		return mfcEntry{iif: sg.rpf.ifc.vif}, true
	}
	star := p.stars[sg.g]
	iif := p.iifVif(sg, star)
	if iif < 0 {
		return mfcEntry{}, false
	}
	set := map[int]bool{}
	for _, i := range p.immediateOlist(sg, now) {
		set[i.vif] = true
	}
	for _, i := range p.inheritedOlist(sg, now) {
		set[i.vif] = true
	}
	delete(set, iif)
	if sg.fhr && p.regVif >= 0 && (sg.regStop.IsZero() || now.After(sg.regStop)) {
		set[p.regVif] = true
	}
	var oifs []int
	for v := range set {
		oifs = append(oifs, v)
	}
	sort.Ints(oifs)
	return mfcEntry{iif: iif, oifs: oifs}, true
}

func (p *PIM) syncMFC(now time.Time) {
	want := map[sgKey]mfcEntry{}
	for k, sg := range p.sgs {
		if e, ok := p.wantEntry(sg, now); ok {
			want[k] = e
		}
	}
	for k, e := range want {
		if old, ok := p.mfc[k]; ok && old.equal(e) {
			continue
		}
		if err := p.mr.SetMFC(k.S, k.G, e.iif, e.oifs); err != nil {
			p.log.Warn("mfc set failed", "src", k.S, "group", k.G, "err", err)
			continue
		}
		p.mfc[k] = e
	}
	for k := range p.mfc {
		if _, ok := want[k]; !ok {
			_ = p.mr.DelMFC(k.S, k.G)
			delete(p.mfc, k)
		}
	}
}

// ---------------------------------------------------------------- joins and prunes

type jpKey struct {
	ifc *pimIface
	nbr netip.Addr
}

// sendJoinPrune sends the current upstream state: periodic refreshes, or a
// triggered update after a change.
func (p *PIM) sendJoinPrune(periodic bool) {
	now := time.Now()
	msgs := map[jpKey]map[netip.Addr]*pimJPGroup{}
	add := func(r rpfInfo, g netip.Addr) *pimJPGroup {
		if r.ifc == nil || !r.nbr.IsValid() {
			return nil
		}
		k := jpKey{r.ifc, r.nbr}
		m := msgs[k]
		if m == nil {
			m = map[netip.Addr]*pimJPGroup{}
			msgs[k] = m
		}
		if m[g] == nil {
			m[g] = &pimJPGroup{Group: g}
		}
		return m[g]
	}
	joinStar := map[netip.Addr]bool{}
	for g, s := range p.stars {
		if s.isRP || p.isSSM(g) || len(p.starOlist(g, now)) == 0 {
			continue
		}
		joinStar[g] = true
		if jg := add(s.rpf, g); jg != nil {
			jg.Joins = append(jg.Joins, pimSrc{Addr: s.rp, Wildcard: true})
		}
	}
	for _, sg := range p.sgs {
		if sg.negative || sg.local {
			continue
		}
		imm := len(p.immediateOlist(sg, now)) > 0
		inh := sg.spt && len(p.inheritedOlist(sg, now)) > 0
		if imm || inh {
			if jg := add(sg.rpf, sg.g); jg != nil {
				jg.Joins = append(jg.Joins, pimSrc{Addr: sg.s})
			}
		}
		// stop the shared tree from also delivering this source
		if star := p.stars[sg.g]; star != nil && joinStar[sg.g] && sg.sptBit && !star.isRP &&
			(sg.rpf.ifc != star.rpf.ifc || sg.rpf.nbr != star.rpf.nbr) {
			if jg := add(star.rpf, sg.g); jg != nil {
				jg.Prunes = append(jg.Prunes, pimSrc{Addr: sg.s, RPT: true})
			}
		}
	}
	keys := make([]jpKey, 0, len(msgs))
	for k := range msgs {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(a, b int) bool {
		if keys[a].ifc.vif != keys[b].ifc.vif {
			return keys[a].ifc.vif < keys[b].ifc.vif
		}
		return keys[a].nbr.Less(keys[b].nbr)
	})
	for _, k := range keys {
		m := msgs[k]
		gs := make([]netip.Addr, 0, len(m))
		for g := range m {
			gs = append(gs, g)
		}
		sort.Slice(gs, func(a, b int) bool { return gs[a].Less(gs[b]) })
		msg := &pimJoinPruneMsg{Upstream: k.nbr, Holdtime: pimHoldFor(p.jpEvery())}
		count := 0
		flush := func() {
			if len(msg.Groups) > 0 {
				_ = k.ifc.conn.Send(allPIMRouters, msg.encode())
				k.ifc.jpTx++
			}
			msg.Groups, count = nil, 0
		}
		for _, g := range gs {
			jg := m[g]
			if count+len(jg.Joins)+len(jg.Prunes) > 100 {
				flush()
			}
			msg.Groups = append(msg.Groups, *jg)
			count += len(jg.Joins) + len(jg.Prunes) + 1
		}
		flush()
	}
}

func (p *PIM) recvJoinPrune(i *pimIface, src netip.Addr, m *pimJoinPruneMsg) {
	now := time.Now()
	hold := time.Duration(m.Holdtime) * time.Second
	if m.Upstream != i.ifc.Addr {
		p.overrideCheck(i, m)
		return
	}
	changed := false
	prune := func(down map[*pimIface]time.Time) {
		if len(i.nbrs) > 1 {
			if t, ok := down[i]; ok && t.After(now.Add(pimPruneDelay)) {
				down[i] = now.Add(pimPruneDelay) // wait for another router to override
			}
		} else {
			delete(down, i)
		}
	}
	for _, g := range m.Groups {
		if !g.Group.IsMulticast() {
			continue
		}
		for _, s := range g.Joins {
			switch {
			case s.Wildcard:
				rp, ok := p.rpFor(g.Group)
				if p.isSSM(g.Group) || !ok || rp != s.Addr {
					continue
				}
				p.getStar(g.Group, rp).down[i] = now.Add(hold)
				changed = true
			case s.RPT:
				if sg := p.sgs[sgKey{s.Addr, g.Group}]; sg != nil {
					delete(sg.rptPrune, i)
					changed = true
				}
			default:
				sg := p.getSG(s.Addr, g.Group)
				sg.down[i] = now.Add(hold)
				changed = true
			}
		}
		for _, s := range g.Prunes {
			switch {
			case s.Wildcard:
				if st := p.stars[g.Group]; st != nil {
					prune(st.down)
					changed = true
				}
			case s.RPT:
				if _, ok := p.rpFor(g.Group); !ok || p.isSSM(g.Group) {
					continue
				}
				sg := p.getSG(s.Addr, g.Group)
				sg.rptPrune[i] = now.Add(hold)
				changed = true
			default:
				if sg := p.sgs[sgKey{s.Addr, g.Group}]; sg != nil {
					prune(sg.down)
					changed = true
				}
			}
		}
	}
	if changed {
		p.recompute()
	}
}

// overrideCheck handles a prune another router sent to our upstream: if we
// still need the traffic, we re-join before the upstream stops forwarding.
func (p *PIM) overrideCheck(i *pimIface, m *pimJoinPruneMsg) {
	now := time.Now()
	for _, g := range m.Groups {
		for _, s := range g.Prunes {
			need := false
			switch {
			case s.Wildcard:
				if st := p.stars[g.Group]; st != nil && !st.isRP && st.rpf.ifc == i && st.rpf.nbr == m.Upstream && len(p.starOlist(g.Group, now)) > 0 {
					need = true
				}
			case !s.RPT:
				if sg := p.sgs[sgKey{s.Addr, g.Group}]; sg != nil && sg.rpf.ifc == i && sg.rpf.nbr == m.Upstream &&
					(len(p.immediateOlist(sg, now)) > 0 || sg.spt && len(p.inheritedOlist(sg, now)) > 0) {
					need = true
				}
			}
			if need {
				d := time.Duration(p.rnd.Int63n(int64(pimOverrideDelay)))
				if p.pendAt.IsZero() || now.Add(d).Before(p.pendAt) {
					p.pendAt = now.Add(d)
				}
			}
		}
	}
}

// ---------------------------------------------------------------- timers

func (p *PIM) treeTimers(now time.Time) {
	changed := false
	for g, s := range p.stars {
		for i, t := range s.down {
			if now.After(t) {
				delete(s.down, i)
				changed = true
			}
		}
		if len(s.down) == 0 && !p.starWanted(g) {
			delete(p.stars, g)
			changed = true
		}
	}
	for k, sg := range p.sgs {
		for i, t := range sg.down {
			if now.After(t) {
				delete(sg.down, i)
				changed = true
			}
		}
		for i, t := range sg.rptPrune {
			if now.After(t) {
				delete(sg.rptPrune, i)
				changed = true
			}
		}
		// data keepalive from the forwarding counters
		if _, ok := p.mfc[k]; ok {
			if n, err := p.mr.Packets(k.S, k.G); err == nil && n > sg.pkts {
				sg.keep = now.Add(p.keepalive())
				sg.pkts = n
			}
		}
		p.registerTimers(sg, now)
		wanted := len(p.immediateOlist(sg, now)) > 0 || sg.spt && sg.local == false && len(p.inheritedOlist(sg, now)) > 0
		if now.After(sg.keep) && !wanted {
			delete(p.sgs, k)
			changed = true
		}
	}
	if p.mr != nil && len(p.mfc) > 0 {
		changed = true // olists depend on expiry times
	}
	if changed {
		p.recompute()
	}
	if !p.pendAt.IsZero() && !now.Before(p.pendAt) {
		p.pendAt = time.Time{}
		p.pend = true
	}
}

// starWanted: (*,G) state stays while a local receiver exists.
func (p *PIM) starWanted(g netip.Addr) bool {
	for _, i := range p.ifaces {
		if i.localStar(g) {
			return true
		}
	}
	return false
}

// ---------------------------------------------------------------- kernel upcalls

func (p *PIM) upcall(e mrEvent) {
	now := time.Now()
	if e.Grp.IsLinkLocalMulticast() {
		return
	}
	switch e.Kind {
	case mrNoCache:
		i := p.byVif[e.Vif]
		if i == nil {
			return
		}
		k := sgKey{e.Src, e.Grp}
		if sg := p.sgs[k]; sg != nil && !sg.negative {
			sg.keep = now.Add(p.keepalive())
			p.recompute()
			return
		}
		sg := p.getSG(e.Src, e.Grp)
		sg.keep = now.Add(p.keepalive())
		r, ok := p.rpfFor(e.Src)
		if ok {
			sg.rpf, sg.local = r, r.connected
		}
		star := p.stars[e.Grp]
		switch {
		case !ok:
			sg.negative = true
		case sg.local && r.ifc == i:
			// first-hop router for a directly connected source
			sg.negative = !i.isDR()
		case p.isSSM(e.Grp):
			sg.negative = r.ifc != i
		case star != nil && !star.isRP && star.rpf.ifc == i:
			// traffic on the shared tree: a last-hop router switches to the shortest-path tree
			for _, x := range p.ifaces {
				if x.isDR() && x.localStar(e.Grp) {
					sg.spt = true
				}
			}
		case star != nil && star.isRP && r.ifc == i:
			// the RP receives the source natively
		default:
			sg.negative = true
		}
		sg.negative = sg.negative && sg.rpf.ifc != nil
		if sg.negative {
			sg.keep = now.Add(p.keepalive() / 3)
		}
		p.recompute()
		p.pend = true
	case mrWrongVIF:
		sg := p.sgs[sgKey{e.Src, e.Grp}]
		i := p.byVif[e.Vif]
		if sg == nil || i == nil || sg.negative || sg.sptBit || sg.rpf.ifc != i {
			return
		}
		if star := p.stars[sg.g]; star != nil && star.isRP && sg.regFrom.IsValid() {
			// native traffic reached the RP: the first-hop router can stop registering
			sg.sptBit = true
			p.sendStop(sg.regFrom, sg.g, sg.s)
			p.log.Info("spt at rp", "src", sg.s, "group", sg.g)
			p.recompute()
			p.pend = true
			return
		}
		if sg.spt || len(p.immediateOlist(sg, now)) > 0 {
			sg.sptBit = true
			sg.keep = now.Add(p.keepalive())
			p.log.Info("spt", "src", sg.s, "group", sg.g)
			p.recompute()
			p.pend = true
		}
	case mrWholePkt:
		sg := p.sgs[sgKey{e.Src, e.Grp}]
		if sg == nil || !sg.fhr || len(e.Pkt) < 20 {
			return
		}
		if !sg.regStop.IsZero() && now.Before(sg.regStop) {
			return
		}
		rp, ok := p.rpFor(sg.g)
		if !ok {
			return
		}
		p.sendRegister(rp, &pimRegisterMsg{Packet: e.Pkt})
	}
}

// ---------------------------------------------------------------- Register

func (p *PIM) sendRegister(rp netip.Addr, m *pimRegisterMsg) {
	data := m.encode()
	if p.sendRaw != nil {
		_ = p.sendRaw(rp, data)
		return
	}
	if p.rawUni == nil {
		c, err := openPIMUnicast()
		if err != nil {
			p.log.Warn("register socket", "err", err)
			return
		}
		p.rawUni = c
	}
	_ = p.rawUni.Send(rp, data)
}

// registerTimers runs the first-hop router's register-stop and probe cycle.
func (p *PIM) registerTimers(sg *pimSG, now time.Time) {
	if !sg.fhr || sg.regStop.IsZero() {
		return
	}
	switch {
	case now.After(sg.regStop):
		sg.regStop, sg.probeSent = time.Time{}, false // resume registering
	case !sg.probeSent && now.After(sg.regStop.Add(-pimRegProbe)):
		if rp, ok := p.rpFor(sg.g); ok {
			p.sendRegister(rp, &pimRegisterMsg{Null: true, Packet: nullRegisterPacket(sg.s, sg.g)})
		}
		sg.probeSent = true
	}
}

// nullRegisterPacket is the dummy IP header a null-register carries.
func nullRegisterPacket(s, g netip.Addr) []byte {
	b := make([]byte, 20)
	b[0] = 0x45
	binary.BigEndian.PutUint16(b[2:], 20)
	b[8] = 1
	b[9] = 0
	sa, ga := s.As4(), g.As4()
	copy(b[12:], sa[:])
	copy(b[16:], ga[:])
	binary.BigEndian.PutUint16(b[10:], ipChecksum(b))
	return b
}

func (p *PIM) recvRegisterStop(g, s netip.Addr) {
	sg := p.sgs[sgKey{s, g}]
	if sg == nil || !sg.fhr {
		return
	}
	sg.regStop = time.Now().Add(pimRegSuppress)
	sg.probeSent = false
	p.recompute()
}

func (p *PIM) recvRegister(i *pimIface, src, dst netip.Addr, m *pimRegisterMsg) {
	if len(m.Packet) < 20 || m.Packet[0]>>4 != 4 {
		return
	}
	s, g := addr4(m.Packet[12:16]), addr4(m.Packet[16:20])
	if !g.IsMulticast() || p.isSSM(g) {
		return
	}
	rp, ok := p.rpFor(g)
	if !ok || !p.isLocal(rp) || !p.isLocal(dst) {
		return
	}
	now := time.Now()
	star := p.stars[g]
	if star == nil || len(p.starOlist(g, now)) == 0 {
		// no receivers: tell the first-hop router to stop
		p.sendStop(src, g, s)
		return
	}
	sg := p.getSG(s, g)
	sg.spt = true
	sg.regFrom = src
	sg.keep = now.Add(p.keepalive())
	if r, ok := p.rpfFor(s); ok {
		sg.rpf, sg.local = r, r.connected
	}
	if sg.sptBit {
		p.sendStop(src, g, s) // native traffic already flows
	}
	p.recompute()
	p.pend = true
}

func (p *PIM) sendStop(to, g, s netip.Addr) {
	data := encodePIMRegisterStop(g, s)
	if p.sendRaw != nil {
		_ = p.sendRaw(to, data)
		return
	}
	if p.rawUni == nil {
		c, err := openPIMUnicast()
		if err != nil {
			return
		}
		p.rawUni = c
	}
	_ = p.rawUni.Send(to, data)
}

// ---------------------------------------------------------------- status

type MrouteStatus struct {
	Source   string   `json:"source"`
	Group    string   `json:"group"`
	Incoming string   `json:"incoming"`
	Outgoing []string `json:"outgoing"`
	Flags    string   `json:"flags"`
	Packets  uint64   `json:"packets"`
	RP       string   `json:"rp,omitempty"`
	Upstream string   `json:"upstream,omitempty"`
	Age      string   `json:"age"`
}

func (p *PIM) mrouteStatus(now time.Time) []MrouteStatus {
	var out []MrouteStatus
	vifName := func(v int) string {
		if i := p.byVif[v]; i != nil {
			return i.ifc.Name
		}
		if v == p.regVif {
			return "pimreg"
		}
		return "?"
	}
	for g, s := range p.stars {
		m := MrouteStatus{Source: "*", Group: g.String(), RP: s.rp.String(), Flags: "S"}
		if s.rpf.ifc != nil {
			m.Incoming = s.rpf.ifc.ifc.Name
			m.Upstream = s.rpf.nbr.String()
		} else if s.isRP {
			m.Incoming, m.Flags = "Register", "SR"
		}
		for _, i := range p.starOlist(g, now) {
			m.Outgoing = append(m.Outgoing, i.ifc.Name)
		}
		out = append(out, m)
	}
	for k, sg := range p.sgs {
		e, ok := p.mfc[k]
		m := MrouteStatus{Source: k.S.String(), Group: k.G.String(), Flags: "", Packets: sg.pkts, Age: now.Sub(sg.created).Round(time.Second).String()}
		if sg.sptBit {
			m.Flags += "T"
		}
		if sg.fhr {
			m.Flags += "F"
		}
		if sg.negative {
			m.Flags += "N"
		}
		if m.Flags == "" {
			m.Flags = "-"
		}
		if ok {
			m.Incoming = vifName(e.iif)
			for _, v := range e.oifs {
				m.Outgoing = append(m.Outgoing, vifName(v))
			}
		}
		if sg.rpf.ifc != nil {
			m.Upstream = sg.rpf.nbr.String()
		}
		out = append(out, m)
	}
	sort.Slice(out, func(a, b int) bool {
		if out[a].Group != out[b].Group {
			return out[a].Group < out[b].Group
		}
		return out[a].Source < out[b].Source
	})
	return out
}
