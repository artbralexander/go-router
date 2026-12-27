package main

import (
	"maps"
	"net/netip"
	"slices"
	"time"
)

// Link protection: facility backup (RFC 4090). A backup tunnel ends at the router behind
// a link; "mpls traffic-eng backup-path" says which link. When the link fails, this router
// (the point of local repair) sends the protected paths' packets through that tunnel, with
// the label the router behind the link (the merge point) expects under it, and signals the
// paths through it too, until their heads have moved them.

// rsvpBackup is a backup tunnel that is up.
type rsvpBackup struct {
	Name    string
	Tail    netip.Addr
	Src     netip.Addr              // this router's address in messages that go through it
	Ends    func(a netip.Addr) bool // whether an address is the router's it ends at
	NextHop netip.Addr
	Ifindex int
	Iface   string
	Labels  []uint32
	view    *teView // what Ends looks in
}

// serves says whether the backup is one for the path. When the link between them fails, the
// next hop's address leaves the topology, often before the head has moved the path, or before
// this router notices the failure: a tunnel that was found to end at the next hop still does.
func (b *rsvpBackup) serves(l *rsvpLSP, old *rsvpBackup) bool {
	return b.Ends(l.Next) || old != nil && old.Name == b.Name && old.Tail == b.Tail && l.backedUp == l.Next
}

// path is where packets go that the merge point expects with a label.
func (b *rsvpBackup) path(label uint32) *lfibPath {
	p := &lfibPath{NextHop: b.NextHop, Ifindex: b.Ifindex, Out: append([]uint32(nil), b.Labels...)}
	if label != ldpImplicitNull {
		p.Out = append(p.Out, label)
	}
	return p
}

// SetBackup says which tunnel protects an interface now (nil: none).
func (e *rsvpEngine) SetBackup(now time.Time, ifname string, b *rsvpBackup) {
	if b == nil {
		delete(e.backups, ifname)
	} else {
		e.backups[ifname] = b
	}
	for _, l := range e.all() {
		if !e.live(l) || l.OutIface != ifname {
			continue
		}
		if l.Repair { // the backup in use moved, or is gone
			if b == nil || !b.serves(l, l.Backup) {
				e.fail(now, l, rsvpError{Code: rsvpErrRouting, Value: rsvpValNoRoute})
				continue
			}
			l.Backup = b
			if !l.Head {
				e.env.Program(l.InLabel, e.Forward(l))
			}
			e.sendRepairPath(l)
		} else {
			had := l.Backup != nil
			if e.protect(l); had != (l.Backup != nil) && l.Resv && !l.Head && l.record {
				e.sendResv(rsvpGroupKey{l.Session, l.Prev}) // the flags of its record route
			}
		}
	}
}

// protect gives a path that asked for it the backup of its link, if that ends at the
// next hop.
func (e *rsvpEngine) protect(l *rsvpLSP) {
	if l.Repair {
		return
	}
	old := l.Backup
	l.Backup = nil
	b := e.backups[l.OutIface]
	if b != nil && l.Resv && l.Attr.Flags&rsvpAttrProtect != 0 && b.Iface != l.OutIface && b.serves(l, old) {
		l.Backup, l.backedUp = b, l.Next
	}
}

// repair moves a path to its backup.
func (e *rsvpEngine) repair(now time.Time, l *rsvpLSP) bool {
	if l.Backup == nil || !l.Resv {
		return false
	}
	l.Repair = true
	if l.Head {
		e.env.Event(l, rsvpEvent{Kind: "changed"})
	} else {
		e.env.Program(l.InLabel, e.Forward(l))
	}
	err := rsvpError{Node: e.node(l.OutIface), Code: rsvpErrNotify, Value: rsvpValRepaired}
	e.pathErr(l, err)
	l.resvEnd = now.Add(e.lifetime(e.conf.Refresh))
	e.disarm(&l.pathOut)
	l.pathOut.gap, l.pathOut.next = time.Second, now.Add(time.Second)
	e.sendRepairPath(l)
	if !l.Head && l.record {
		e.sendResv(rsvpGroupKey{l.Session, l.Prev})
	}
	return true
}

// repairPacket addresses a message of a repaired path: from this router, whose name the
// path has now, through the backup tunnel.
func (e *rsvpEngine) repairPacket(l *rsvpLSP, m *rsvpMsg) rsvpPacket {
	b := l.Backup
	m.Hop = &rsvpHop{b.Src, 0}
	m.Sender = &rsvpSender{b.Src, l.Sender.LSP}
	return rsvpPacket{Src: b.Src, Dst: l.Session.Dst, Alert: true, Iface: b.Iface, NextHop: b.NextHop, Labels: b.Labels, TTL: l.ttl}
}

func (e *rsvpEngine) sendRepairPath(l *rsvpLSP) {
	if l.Backup == nil {
		return
	}
	a := l.Attr
	m := &rsvpMsg{Type: rsvpPath, Session: l.Session, HasSession: true, RefreshMS: uint32(e.conf.Refresh / time.Millisecond), LabelReq: rsvpEtherIPv4,
		HasERO: true, ERO: l.EROOut, Attr: &a, FastRR: l.fastRR, Rate: l.Rate, HasRate: true, Unknown: l.unknown}
	m.Ads = l.ads.through(e.ifs[l.Backup.Iface])
	if l.record {
		m.HasRRO, m.RRO = true, append([]rsvpRR{{Addr: l.Backup.Src}}, l.rroIn...)
	}
	e.emit(m, e.repairPacket(l, m))
}

func (e *rsvpEngine) repairTear(l *rsvpLSP, m *rsvpMsg) {
	if l.Backup != nil {
		e.emit(m, e.repairPacket(l, m))
	}
}

// repaired finds the path that a Path message from another sender goes on with: the
// previous hop repaired it, and its messages come through the backup tunnel.
func (e *rsvpEngine) repaired(m *rsvpMsg) *rsvpLSP {
	for _, l := range e.lsps[m.Session] {
		if !l.Head && l.Sender.LSP == m.Sender.LSP && l.Attr.Flags&rsvpAttrProtect != 0 && m.Attr != nil && m.Attr.Name == l.Attr.Name &&
			m.Sender.Addr == m.Hop.Addr {
			return l
		}
	}
	return nil
}

// syncBackups gives the engine the backup tunnels that are up. Caller holds mu.
func (t *TE) syncBackups(now time.Time) {
	want := map[string]*rsvpBackup{}
	if t.conf != nil {
		for _, i := range t.conf.Ifaces {
			for _, n := range i.Backup {
				if b := t.backup(i.Name, n); b != nil {
					want[i.Name] = b
					break
				}
			}
		}
	}
	for n := range t.eng.backups {
		if want[n] == nil {
			t.eng.SetBackup(now, n, nil)
		}
	}
	for _, n := range slices.Sorted(maps.Keys(want)) {
		b := want[n]
		if o := t.eng.backups[n]; o == nil || o.Name != b.Name || o.Tail != b.Tail || o.Src != b.Src || o.NextHop != b.NextHop || o.Ifindex != b.Ifindex || o.view != b.view || !slices.Equal(o.Labels, b.Labels) {
			t.eng.SetBackup(now, n, b)
		}
	}
}

func (t *TE) backup(ifname, tunnel string) *rsvpBackup {
	x := t.tunnels[tunnel]
	if x == nil || x.cur == nil || x.cur.lsp.OutIface == ifname {
		return nil
	}
	p := t.eng.Forward(x.cur.lsp)
	if p == nil || x.cur.lsp.Repair {
		return nil
	}
	v := x.cur.view
	for _, y := range t.topology() { // the present one
		if y.Proto == v.Proto && y.Area == v.Area {
			v = y
		}
	}
	tail := x.conf.Tail
	return &rsvpBackup{Name: tunnel, Tail: tail, Src: t.eng.node(x.cur.lsp.OutIface), NextHop: p.NextHop, Ifindex: p.Ifindex, Iface: x.cur.lsp.OutIface, Labels: p.Out, view: v,
		Ends: func(a netip.Addr) bool { return a == tail || v.find(a) != "" && v.find(a) == v.find(tail) }}
}
