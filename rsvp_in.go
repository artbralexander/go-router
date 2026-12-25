package main

import (
	"cmp"
	"maps"
	"net/netip"
	"slices"
	"time"
)

// What the RSVP engine (rsvp.go) does with received messages and with time.

// Input handles a packet that arrived on an interface. ttl is the IP header's.
func (e *rsvpEngine) Input(now time.Time, ifname string, src netip.Addr, ttl uint8, data []byte) {
	i := e.ifs[ifname]
	if i == nil {
		e.count.Dropped++
		return
	}
	ms, err := decodeRSVP(data)
	if err != nil {
		e.count.Malformed++
		e.log.Debug("message dropped", "if", ifname, "from", src, "err", err)
		return
	}
	for _, m := range ms {
		e.count.In[m.Type]++
		e.log.Debug("received", "type", rsvpTypeName(m.Type), "from", src, "if", ifname, "session", m.Session, "sender", m.Sender)
		nbr := src
		if m.Hop != nil {
			nbr = m.Hop.Addr
		}
		if m.Type == rsvpPathErr || m.Type == rsvpResvErr && m.Hop == nil {
			nbr = src
		}
		n := e.neighbor(now, nbr, ifname, i)
		if n != nil {
			n.Reduction = m.Flags&rsvpFlagReduction != 0
			for _, a := range m.Acks {
				e.acked(now, a)
			}
			if m.ID != nil && m.ID.Flags&rsvpAckDesired != 0 && len(n.acks) < rsvpMaxList {
				n.acks = append(n.acks, rsvpMsgID{Epoch: m.ID.Epoch, ID: m.ID.ID})
			}
		}
		if len(ms) == 1 {
			m.TTL = ttl
		}
		switch m.Type {
		case rsvpPath:
			e.inPath(now, i, m)
		case rsvpPathTear:
			e.inPathTear(now, m)
		case rsvpPathErr:
			e.inPathErr(m)
		case rsvpResv:
			e.inResv(now, i, m)
		case rsvpResvTear:
			e.inResvTear(now, m)
		case rsvpResvErr:
			e.inResvErr(m)
		case rsvpSrefresh:
			e.inSrefresh(now, src, n, m)
		case rsvpHello:
			e.inHello(now, src, i, n, m)
		}
	}
}

// neighbor finds or adds the state of a neighbor. Only routers on the link get any,
// besides those that repair a path (their address is somewhere else).
func (e *rsvpEngine) neighbor(now time.Time, a netip.Addr, ifname string, i *rsvpIface) *rsvpNbr {
	n := e.nbrs[a]
	if n == nil {
		if !a.IsValid() || a == i.addr() || !i.Prefix.Masked().Contains(a) || len(e.nbrs) >= rsvpMaxPerPeer {
			return nil
		}
		n = &rsvpNbr{Addr: a, Iface: ifname}
		e.nbrs[a] = n
	}
	n.seen = now
	return n
}

// older reports whether a message is one that was overtaken by a newer one.
func (id *rsvpMsgID) older(than *rsvpMsgID) bool {
	return id != nil && than != nil && id.Epoch == than.Epoch && int32(id.ID-than.ID) < 0
}

func (e *rsvpEngine) local(p netip.Prefix) bool {
	if p.IsSingleIP() {
		return e.env.Local(p.Addr())
	}
	for _, i := range e.ifs { // an abstract node: any address of ours in it
		if p.IsValid() && p.Contains(i.addr()) {
			return true
		}
	}
	return false
}

func (e *rsvpEngine) perPeer(a netip.Addr) int {
	n := 0
	for _, m := range e.lsps {
		for _, l := range m {
			if l.Prev == a {
				n++
			}
		}
	}
	return n
}

func (e *rsvpEngine) inPath(now time.Time, i *rsvpIface, m *rsvpMsg) {
	if !m.HasSession || m.Hop == nil || m.Sender == nil || !m.HasRate || m.RefreshMS == 0 || !m.Session.Dst.IsGlobalUnicast() ||
		!m.Sender.Addr.IsGlobalUnicast() || m.TTL == 0 {
		e.count.Malformed++
		return
	}
	l := e.lsps[m.Session][*m.Sender]
	moved := false
	if l == nil {
		l, moved = e.repaired(m), true // te_frr.go
	}
	if l == nil && !i.Prefix.Masked().Contains(m.Hop.Addr) {
		e.count.Dropped++ // a previous hop that is not on this link
		return
	}
	isNew := l == nil
	if isNew {
		l = &rsvpLSP{Session: m.Session, Sender: *m.Sender, Prev: m.Hop.Addr, InIface: i.Name, Since: now}
		moved = false
	}
	if l.Head {
		e.toNeighbor(m.Hop.Addr, i.Name, &rsvpMsg{Type: rsvpPathErr, Session: m.Session, HasSession: true, Sender: m.Sender, Rate: m.Rate, HasRate: true,
			Err: &rsvpError{Node: i.addr(), Code: rsvpErrRouting, Value: rsvpValLoop}})
		return
	}
	if m.ID.older(l.pathIn) {
		return
	}
	attr := rsvpAttr{Setup: 7, Hold: 7}
	if m.Attr != nil {
		attr = *m.Attr
	}
	oldPrev := l.Prev
	change := isNew || l.Prev != m.Hop.Addr || l.PrevLIH != m.Hop.LIH || !moved && l.InIface != i.Name
	ero := isNew || !slices.Equal(l.eroIn, m.ERO) || l.hasERO != m.HasERO
	down := l.Attr != attr || l.Rate != m.Rate || !slices.Equal(l.rroIn, m.RRO) || l.record != m.HasRRO || l.fastRR != m.FastRR
	if moved && !change {
		moved = false // its refresh
	}
	if l.upSender != nil && *l.upSender != *m.Sender && l.Sender != *m.Sender {
		return
	}
	if l.upSender != nil && l.Sender == *m.Sender {
		l.upSender = nil // the previous hop uses the link again
	}
	l.Prev, l.PrevLIH, l.hasERO = m.Hop.Addr, m.Hop.LIH, m.HasERO
	if !moved && l.upSender == nil {
		l.InIface = i.Name
		l.eroIn = m.ERO
		l.Attr, l.Rate, l.rroIn, l.record, l.fastRR, l.unknown, l.ads = attr, m.Rate, m.RRO, m.HasRRO, m.FastRR, m.Unknown, m.Ads
	} else {
		ero, down = false, false // what follows is the same path
		snd := *m.Sender
		l.upSender = &snd
	}
	l.ttl = m.TTL - 1
	l.pathEnd = now.Add(e.lifetime(min(time.Duration(m.RefreshMS)*time.Millisecond, time.Hour)))
	if isNew {
		if e.n >= rsvpMaxLSPs || e.perPeer(l.Prev) >= rsvpMaxPerPeer {
			e.count.Refused++
			e.pathErr(l, rsvpError{Node: i.addr(), Code: rsvpErrAdmission, Value: rsvpValBandwidth})
			return
		}
	}
	if err := e.refuse(m, i, l); err != nil {
		err.Node = i.addr()
		e.pathErr(l, *err)
		if !isNew {
			e.drop(now, l, true, true)
		}
		return
	}
	if isNew {
		e.add(l)
	}
	if l.pathIn != nil && (m.ID == nil || *l.pathIn != *m.ID) {
		delete(e.in, rsvpInKey{oldPrev, l.pathIn.Epoch, l.pathIn.ID})
	}
	if l.pathIn = m.ID; m.ID != nil {
		e.in[rsvpInKey{l.Prev, m.ID.Epoch, m.ID.ID}] = rsvpInRef{s: l.Session, snd: l.Sender}
	}
	if oldPrev != l.Prev {
		old := rsvpGroupKey{l.Session, oldPrev}
		if t := e.groups[old]; t != nil {
			if rm, _ := e.resvMsg(old, rsvpResv, nil); len(rm.Flows) == 0 {
				e.disarm(t)
				delete(e.groups, old)
			}
		}
	}
	if ero || !l.Tail && !e.usable(l) {
		if err := e.route(l); err != nil {
			err.Node = i.addr()
			e.pathErr(l, *err)
			e.drop(now, l, true, true)
			return
		}
		down = true
	}
	if l.Tail {
		if change || ero || down {
			e.triggerResv(now, l)
		}
		return
	}
	if l.Resv && down && !e.book(now, l) || !l.Resv && !e.ifs[l.OutIface].fits(l) {
		e.fail(now, l, rsvpError{Node: i.addr(), Code: rsvpErrAdmission, Value: rsvpValBandwidth})
		return
	}
	if down && !l.Repair {
		e.triggerPath(now, l)
	}
	if change && l.Resv {
		e.triggerResv(now, l)
	}
}

func (e *rsvpEngine) usable(l *rsvpLSP) bool {
	i := e.ifs[l.OutIface]
	return l.Repair || i != nil && i.Up
}

// refuse finds what this router cannot do about a Path.
func (e *rsvpEngine) refuse(m *rsvpMsg, i *rsvpIface, l *rsvpLSP) *rsvpError {
	switch {
	case m.BadClass != 0:
		return &rsvpError{Code: rsvpErrUnknownObj, Value: m.BadClass}
	case m.LabelReq != rsvpEtherIPv4:
		return &rsvpError{Code: rsvpErrRouting, Value: rsvpValBadL3PID}
	case l.upSender == nil && slices.ContainsFunc(m.RRO, func(r rsvpRR) bool { return !r.IsLab && e.env.Local(r.Addr) }):
		return &rsvpError{Code: rsvpErrRouting, Value: rsvpValLoop}
	case l.Attr.Hold > l.Attr.Setup:
		return &rsvpError{Code: rsvpErrPolicy}
	}
	return nil
}

// route decides where a path goes on: RFC 3209 section 4.3.4.1.
func (e *rsvpEngine) route(l *rsvpLSP) *rsvpError {
	bad := func(v uint16) *rsvpError { return &rsvpError{Code: rsvpErrRouting, Value: v} }
	ero := slices.Clone(l.eroIn)
	if len(ero) > 0 {
		switch {
		case !ero[0].Prefix.IsValid():
			return bad(rsvpValBadERO)
		case !e.local(ero[0].Prefix) && !ero[0].Loose:
			return bad(rsvpValBadInitial)
		}
	}
	for len(ero) > 0 && e.local(ero[0].Prefix) {
		ero = ero[1:]
	}
	out, next, tail := "", netip.Addr{}, false
	switch {
	case e.env.Local(l.Session.Dst):
		tail = true
	case len(ero) == 0:
		steps, err := e.env.Route(l.Session.Dst, l)
		if err != nil || len(steps) == 0 {
			return bad(rsvpValNoRoute)
		}
		out, next, ero = e.ifaceOf(steps[0].Out), steps[0].In, teERO(steps)
	case !ero[0].Prefix.IsValid():
		return bad(rsvpValBadERO)
	default:
		h := ero[0]
		if i := e.connected(h.Prefix); i != nil {
			out, next = i.Name, h.Prefix.Addr()
			ero[0].Loose = false
			break
		}
		no := uint16(rsvpValBadStrict)
		if h.Loose {
			no = rsvpValBadLoose
		}
		steps, err := e.env.Route(h.Prefix.Addr(), l)
		if err != nil || len(steps) == 0 || !h.Loose && len(steps) > 1 {
			return bad(no)
		}
		out, next, ero = e.ifaceOf(steps[0].Out), steps[0].In, append(teERO(steps), ero[1:]...)
	}
	if !tail && (out == "" || len(ero) > rsvpMaxNodes) {
		return bad(rsvpValNoRoute)
	}
	if !l.Tail && (tail || out != l.OutIface || next != l.Next) && l.pathSent {
		if i := e.ifs[l.OutIface]; i != nil { // it leaves the old next hop
			m, p := e.pathMsg(l, rsvpPathTear)
			e.emit(m, p)
		}
		e.unreserve(l)
	}
	l.Tail, l.OutIface, l.Next, l.EROOut = tail, out, next, ero
	return nil
}

func (e *rsvpEngine) ifaceOf(a netip.Addr) string {
	for _, i := range e.ifs {
		if i.Up && i.addr() == a {
			return i.Name
		}
	}
	return ""
}

func (e *rsvpEngine) connected(p netip.Prefix) *rsvpIface {
	if !p.IsSingleIP() {
		return nil
	}
	for _, i := range e.ifs {
		if i.Up && i.Prefix.Masked().Contains(p.Addr()) {
			return i
		}
	}
	return nil
}

func (e *rsvpEngine) inPathTear(now time.Time, m *rsvpMsg) {
	if !m.HasSession || m.Sender == nil || m.Hop == nil {
		return
	}
	for _, l := range e.lsps[m.Session] {
		if !l.Head && l.Prev == m.Hop.Addr && (l.Sender == *m.Sender || l.upSender != nil && *l.upSender == *m.Sender) {
			e.drop(now, l, false, true)
			return
		}
	}
}

func (e *rsvpEngine) inPathErr(m *rsvpMsg) {
	if !m.HasSession || m.Sender == nil || m.Err == nil {
		return
	}
	if l := e.mine(m.Session, *m.Sender); l != nil && !l.Tail {
		e.pathErr(l, *m.Err)
	}
}

// mine finds a path by what the next hop calls it, which for a repaired path is by the
// sender this router gave it then.
func (e *rsvpEngine) mine(s rsvpSession, snd rsvpSender) *rsvpLSP {
	if l := e.lsps[s][snd]; l != nil {
		return l
	}
	for _, l := range e.lsps[s] {
		if l.Repair && l.Sender.LSP == snd.LSP && e.env.Local(snd.Addr) {
			return l
		}
	}
	return nil
}

func (e *rsvpEngine) inResv(now time.Time, i *rsvpIface, m *rsvpMsg) {
	if !m.HasSession || m.Hop == nil || !m.HasRate || m.RefreshMS == 0 {
		e.count.Malformed++
		return
	}
	for _, f := range m.Flows {
		l := e.mine(m.Session, f.Sender)
		if l == nil || l.Tail || l.Next != m.Hop.Addr && !l.Repair || l.OutIface != i.Name && !l.Repair {
			continue // from a next hop that is none any more
		}
		if m.ID.older(l.resvIn) {
			continue
		}
		if f.Label == 1 || f.Label == 2 || f.Label > 3 && f.Label < mplsLabelMin || f.Label > mplsLabelMax {
			e.toNeighbor(m.Hop.Addr, i.Name, &rsvpMsg{Type: rsvpResvErr, Session: m.Session, HasSession: true, Hop: &rsvpHop{i.addr(), m.Hop.LIH},
				Err: &rsvpError{Node: i.addr(), Code: rsvpErrRouting, Value: 6}, Style: m.Style, Rate: m.Rate, HasRate: true, Flows: []rsvpFlow{f}})
			continue
		}
		if l.resvIn != nil && (m.ID == nil || *l.resvIn != *m.ID) {
			delete(e.in, rsvpInKey{m.Hop.Addr, l.resvIn.Epoch, l.resvIn.ID})
		}
		if l.resvIn = m.ID; m.ID != nil {
			e.in[rsvpInKey{m.Hop.Addr, m.ID.Epoch, m.ID.ID}] = rsvpInRef{resv: true, s: l.Session}
		}
		l.resvEnd = now.Add(e.lifetime(min(time.Duration(m.RefreshMS)*time.Millisecond, time.Hour)))
		if !l.Repair && !e.book(now, l) {
			e.toNeighbor(m.Hop.Addr, i.Name, &rsvpMsg{Type: rsvpResvErr, Session: m.Session, HasSession: true, Hop: &rsvpHop{i.addr(), m.Hop.LIH},
				Err: &rsvpError{Node: i.addr(), Code: rsvpErrAdmission, Value: rsvpValBandwidth}, Style: m.Style, Rate: m.Rate, HasRate: true, Flows: []rsvpFlow{f}})
			e.fail(now, l, rsvpError{Node: i.addr(), Code: rsvpErrAdmission, Value: rsvpValBandwidth})
			continue
		}
		if !e.live(l) {
			continue
		}
		first := !l.Resv
		label := first || l.OutLabel != f.Label
		if !label && slices.Equal(l.RRODown, f.RRO) {
			continue // a refresh
		}
		l.Resv, l.OutLabel, l.RRODown = true, f.Label, f.RRO
		if l.Head {
			if e.protect(l); first { // te_frr.go
				e.env.Event(l, rsvpEvent{Kind: "up"})
			} else {
				e.env.Event(l, rsvpEvent{Kind: "changed"})
			}
			continue
		}
		if l.InLabel == 0 {
			v, ok := e.env.AllocLabel()
			if !ok {
				e.fail(now, l, rsvpError{Node: i.addr(), Code: rsvpErrRouting, Value: rsvpValNoLabel})
				continue
			}
			l.InLabel = v
		}
		e.protect(l)
		if label {
			e.env.Program(l.InLabel, e.Forward(l))
		}
		e.triggerResv(now, l)
	}
}

// Forward is where the packets of a path go now.
func (e *rsvpEngine) Forward(l *rsvpLSP) *lfibPath {
	if l.Repair {
		return l.Backup.path(l.OutLabel)
	}
	i := e.ifs[l.OutIface]
	if i == nil || !l.Resv {
		return nil
	}
	p := &lfibPath{NextHop: l.Next, Ifindex: i.Index}
	if l.OutLabel != ldpImplicitNull {
		p.Out = []uint32{l.OutLabel}
	}
	return p
}

func (e *rsvpEngine) inResvTear(now time.Time, m *rsvpMsg) {
	if !m.HasSession || m.Hop == nil {
		return
	}
	for _, f := range m.Flows {
		if l := e.mine(m.Session, f.Sender); l != nil && !l.Tail && (l.Next == m.Hop.Addr || l.Repair) {
			e.lostResv(now, l, nil)
		}
	}
}

// inResvErr passes the error on to the tail, which made the reservation.
func (e *rsvpEngine) inResvErr(m *rsvpMsg) {
	if !m.HasSession || m.Err == nil {
		return
	}
	for _, f := range m.Flows {
		l := e.lsps[m.Session][f.Sender]
		if l == nil || l.Tail || l.Head || e.ifs[l.OutIface] == nil {
			continue
		}
		i := e.ifs[l.OutIface]
		e.toNeighbor(l.Next, l.OutIface, &rsvpMsg{Type: rsvpResvErr, Session: m.Session, HasSession: true, Hop: &rsvpHop{i.addr(), uint32(i.Index)},
			Err: m.Err, Style: m.Style, Rate: m.Rate, HasRate: true, Flows: []rsvpFlow{f}})
	}
}

// ---------------------------------------------------------------- refresh reduction

func (e *rsvpEngine) timerOf(r rsvpOutRef) *rsvpTimer {
	if r.lsp != nil {
		return &r.lsp.pathOut
	}
	return e.groups[r.group]
}

func (e *rsvpEngine) acked(now time.Time, a rsvpMsgID) {
	r, ok := e.out[a.ID]
	if !ok || a.Epoch != e.epoch {
		return
	}
	t := e.timerOf(r)
	if t == nil || t.id == nil || t.id.ID != a.ID {
		return
	}
	if a.Flags&rsvpNack == 0 {
		if !t.acked {
			t.acked, t.retry = true, time.Time{}
			t.gap = e.conf.Refresh / 2 // no more early repeats
			e.again(now, t)
		}
		return
	}
	// the neighbor does not know the state: say it all again
	t.acked, t.tries, t.retry = false, 0, now.Add(rsvpRetryFirst)
	e.resend(r)
}

func (e *rsvpEngine) resend(r rsvpOutRef) {
	if r.lsp != nil {
		e.sendPath(r.lsp)
	} else {
		e.sendResv(r.group)
	}
}

func (e *rsvpEngine) inSrefresh(now time.Time, src netip.Addr, n *rsvpNbr, m *rsvpMsg) {
	if n == nil {
		return
	}
	end := now.Add(e.lifetime(e.conf.Refresh))
	for _, id := range m.List {
		r, ok := e.in[rsvpInKey{src, id.Epoch, id.ID}]
		if !ok {
			if len(n.acks) < rsvpMaxList {
				n.acks = append(n.acks, rsvpMsgID{Flags: rsvpNack, Epoch: id.Epoch, ID: id.ID})
			}
			continue
		}
		if !r.resv {
			if l := e.lsps[r.s][r.snd]; l != nil {
				l.pathEnd = end
			}
			continue
		}
		for _, l := range e.lsps[r.s] {
			if l.resvIn != nil && l.resvIn.ID == id.ID && l.resvIn.Epoch == id.Epoch {
				l.resvEnd = end
			}
		}
	}
}

// ---------------------------------------------------------------- hellos

func (e *rsvpEngine) inHello(now time.Time, src netip.Addr, i *rsvpIface, n *rsvpNbr, m *rsvpMsg) {
	if n == nil || m.Hello == nil || m.Hello.Src == 0 {
		return
	}
	h := m.Hello
	restarted := n.theirs != 0 && n.theirs != h.Src
	n.theirs, n.heard = h.Src, now
	if n.lost {
		n.lost = false
		e.log.Info("neighbor answers again", "neighbor", src)
	}
	if !h.Ack {
		e.toNeighbor(src, i.Name, &rsvpMsg{Type: rsvpHello, Hello: &rsvpHelloObj{Ack: true, Src: e.hello, Dst: h.Src}})
	}
	if restarted {
		e.log.Warn("neighbor restarted: its reservations are gone", "neighbor", src)
		e.nbrFailed(now, src)
	}
}

func (e *rsvpEngine) nbrFailed(now time.Time, a netip.Addr) {
	for _, l := range e.all() {
		if e.live(l) && !l.Tail && l.Next == a {
			e.hopFailed(now, l)
		}
	}
}

// ---------------------------------------------------------------- time

// Tick does what is due. Calling it every 200 ms is enough.
func (e *rsvpEngine) Tick(now time.Time) {
	busy := map[netip.Addr]bool{} // neighbors with paths
	for _, l := range e.all() {
		if !e.live(l) {
			continue
		}
		if !l.Head && now.After(l.pathEnd) {
			e.log.Info("path state timed out", "tunnel", l.Session.Tunnel, "from", l.Sender.Addr, "to", l.Session.Dst)
			e.drop(now, l, true, true)
			continue
		}
		if !l.Head {
			busy[l.Prev] = true
		}
		if l.Tail {
			continue
		}
		busy[l.Next] = true
		if l.Resv && now.After(l.resvEnd) {
			e.log.Info("reservation timed out", "tunnel", l.Session.Tunnel, "from", l.Sender.Addr, "to", l.Session.Dst)
			e.lostResv(now, l, nil)
			if !e.live(l) {
				continue
			}
		}
		e.due(now, &l.pathOut, l.Next, rsvpOutRef{lsp: l})
	}
	var ks []rsvpGroupKey // in a fixed order
	for k, t := range e.groups {
		if t.due(now) {
			ks = append(ks, k)
		}
	}
	slices.SortFunc(ks, func(a, b rsvpGroupKey) int {
		return cmp.Or(a.s.compare(b.s), a.prev.Compare(b.prev))
	})
	for _, k := range ks {
		if t := e.groups[k]; t != nil {
			e.due(now, t, k.prev, rsvpOutRef{group: k})
		}
	}
	for _, a := range slices.SortedFunc(maps.Keys(e.nbrs), netip.Addr.Compare) {
		n := e.nbrs[a]
		if !busy[a] && now.Sub(n.seen) > e.lifetime(e.conf.Refresh) {
			delete(e.nbrs, a)
			continue
		}
		for len(n.list) > 0 {
			k := min(len(n.list), rsvpListPerMsg)
			e.toNeighbor(a, n.Iface, &rsvpMsg{Type: rsvpSrefresh, List: n.list[:k]})
			n.list = n.list[k:]
		}
		for len(n.acks) > 0 {
			before := len(n.acks)
			e.toNeighbor(a, n.Iface, &rsvpMsg{Type: rsvpAck})
			if len(n.acks) == before {
				n.acks = nil // the interface is gone
			}
		}
		if e.conf.Hello && busy[a] && !now.Before(n.helloAt) {
			n.helloAt = now.Add(rsvpHelloEvery)
			e.toNeighbor(a, n.Iface, &rsvpMsg{Type: rsvpHello, Hello: &rsvpHelloObj{Src: e.hello, Dst: n.theirs}})
		}
		// a neighbor that never answered a hello does not do them
		if e.conf.Hello && busy[a] && n.theirs != 0 && !n.lost && now.Sub(n.heard) > rsvpHelloMisses*rsvpHelloEvery {
			n.lost = true
			e.log.Warn("neighbor lost: no answer to hellos", "neighbor", a)
			e.nbrFailed(now, a)
		}
		if !busy[a] {
			n.theirs, n.lost = 0, false
		}
	}
}

func (t *rsvpTimer) retryDue(now time.Time) bool {
	return t.id != nil && !t.acked && !t.retry.IsZero() && !now.Before(t.retry)
}

func (t *rsvpTimer) due(now time.Time) bool {
	return t.retryDue(now) || !t.next.IsZero() && !now.Before(t.next)
}

func (e *rsvpEngine) due(now time.Time, t *rsvpTimer, to netip.Addr, ref rsvpOutRef) {
	if t.retryDue(now) {
		if t.tries++; t.tries > rsvpRetryMax {
			t.retry = time.Time{} // the ordinary refresh goes on
		} else {
			t.retry = now.Add(rsvpRetryFirst << t.tries)
			e.count.Retransmitted++
			e.resend(ref)
			return
		}
	}
	if t.next.IsZero() || now.Before(t.next) {
		return
	}
	e.again(now, t)
	if n := e.nbrs[to]; t.acked && n != nil && n.Reduction {
		n.list = append(n.list, rsvpMsgID{Epoch: t.id.Epoch, ID: t.id.ID})
		return
	}
	if t.id == nil && (ref.lsp == nil || !ref.lsp.Repair) && e.reduces(to) { // it told so after the first message
		e.identify(now, t, ref)
	}
	e.resend(ref)
}
