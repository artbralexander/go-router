package main

import (
	"net"
	"net/netip"
	"slices"
	"strings"
	"time"
)

// Single-active Ethernet segments of VNIs and bridge domains (RFC 7432 section 14.1.1): the
// site is connected to several VTEPs by links that do not form one bundle, and only the
// designated forwarder of a VNI forwards for it, in both directions.
//
//   - The others block the VNI on their port (saProgram), learn nothing there, and
//     reach the hosts of the segment through the designated forwarder like any other VTEP.
//   - Two forwarders at once would be a bridging loop through the site. So a VTEP that joins
//     waits (df-election wait-time) while the one in charge knows of it and stops; whoever
//     wins the role from a VTEP that is still there takes it a moment later than the other
//     gives it up. When the forwarder is lost there is nobody to wait for.
//   - The port of the forwarder has a classifier too, which closes it when the daemon dies
//     or stands still (evpn_lease.go).
//   - The new forwarder puts the MACs it knows of the segment on its port and advertises
//     them, and sends a frame from every MAC behind the tunnels to the site, so that the
//     site's switch finds the new way at once and not after its next broadcast.
//   - With VXLAN only the forwarder sends the Ethernet A-D route of the VNI. A VTEP that
//     does not know single-active segments (FRR) balances over all that send it.

const (
	mhGainMargin  = 250 * time.Millisecond
	mhClaimMax    = 2 * time.Second // longer, while the other one says that it forwards
	mhLatelyFor   = 10 * time.Second
	mhAnnounceMax = 2000
)

// mhBlock is a port on which a VNI is blocked, or open for as long as the daemon lives
// (evpn_lease.go). The tags in Pass belong to subinterfaces of the port, which have their
// own state.
type mhBlock struct {
	Port string
	Pass []uint16
	Open bool
}

// mhLately is a MAC of a segment whose route has just been withdrawn.
type mhLately struct {
	seq uint32
	at  time.Time
}

// forwards: this VTEP forwards unicast frames for the segment in a VNI.
func (s *mhSeg) forwards(vni uint32) bool { return !s.Single || s.df[vni].DF }

// stage gives the candidates a single-active segment's election may count with: the others
// that are known for the wait time, and (in) whether this VTEP is one itself.
func (m *evpnMH) stage(s *mhSeg, cands []dfCandidate, now time.Time, soon func(time.Time) bool) (staged []dfCandidate, in bool) {
	if !s.Single || !s.up {
		s.met = nil
		return cands, s.up
	}
	// without any wait two VTEPs that come up together both forward until they have heard of
	// each other
	wait := time.Duration(max(s.Wait, 1)) * time.Second
	// it counts from when the others can hear of this VTEP: non-revertive ones that start
	// together say nothing at first
	in = s.stood && soon(s.stoodAt.Add(wait))
	cur := map[netip.Addr]bool{}
	for _, c := range cands {
		cur[c.Addr] = true
	}
	if s.met == nil || !in { // they were there first
		s.met, s.newcomer = cur, time.Time{}
		return cands, in
	}
	fresh := false
	for a := range s.met {
		if !cur[a] {
			delete(s.met, a)
		}
	}
	for a := range cur {
		fresh = fresh || !s.met[a]
	}
	switch {
	case !fresh:
		s.newcomer = time.Time{}
	case s.newcomer.IsZero():
		s.newcomer = now
	}
	if fresh && soon(s.newcomer.Add(wait)) {
		s.met, s.newcomer = cur, time.Time{}
	}
	for _, c := range cands {
		if s.met[c.Addr] {
			staged = append(staged, c)
		}
	}
	return staged, in
}

// blocks lists the ports of single-active segments and whether they forward now.
func (m *evpnMH) blocks() (out []mhBlock) {
	for _, s := range m.segs {
		if !s.Single {
			continue
		}
		for vni, port := range s.Access {
			if m.e.vnis[vni] == nil {
				continue
			}
			b := mhBlock{Port: port, Open: s.up && s.df[vni].DF}
			if port == s.Port {
				b.Pass = s.SubVLANs
			}
			out = append(out, b)
		}
	}
	slices.SortFunc(out, func(a, b mhBlock) int { return strings.Compare(a.Port, b.Port) })
	return out
}

// syncBlocks is called on every run: the dataplane does what is new, also on a port that
// was made again.
func (m *evpnMH) syncBlocks() {
	if m.dp == nil {
		return
	}
	b := m.blocks()
	if len(b) == 0 && !m.blocked {
		return
	}
	err := m.dp.SetBlocked(b)
	if m.blocked = len(b) > 0 || err != nil; err == nil {
		m.blockErr = ""
	} else if m.blockErr != err.Error() {
		m.blockErr = err.Error()
		m.e.log.Error("single-active ethernet segment not blocked: frames can loop through the site", "err", err)
	}
}

// flipped moves the MACs of segments whose role changed here. The port is blocked, or open,
// already.
func (m *evpnMH) flipped(ks []mhKey) {
	for _, k := range ks {
		s, v := m.byESI[k.esi], m.e.vnis[k.vni]
		if s == nil || v == nil {
			continue
		}
		if !s.df[k.vni].DF {
			m.leaveMACs(s, v)
			continue
		}
		now := m.e.now()
		for mac, l := range v.lately[k.esi] {
			if v.local[mac] == nil && now.Sub(l.at) < mhLatelyFor && m.e.bestRoute(v, mac) == nil {
				v.local[mac] = &evpnLocal{esi: k.esi, port: s.Access[k.vni], seq: l.seq}
				hw, _ := net.ParseMAC(mac)
				m.known(s.Access[k.vni], hw, true)
				m.e.selectMAC(v, mac)
			}
		}
		delete(v.lately, k.esi)
		var far []net.HardwareAddr
		if p := m.e.irb.vni(v); p.Gateway {
			if hw, err := net.ParseMAC(m.e.irb.plan.MAC); err == nil {
				far = append(far, hw)
			}
		}
		for mac, rs := range v.routes {
			for _, r := range rs {
				if r.esi == k.esi {
					m.e.selectMAC(v, mac)
					break
				}
			}
			if f := v.fdb[mac]; (f.kind == fdbVTEP || f.kind == fdbGroup) && len(far) < mhAnnounceMax {
				hw, _ := net.ParseMAC(mac)
				far = append(far, hw)
			}
		}
		if m.dp != nil && len(far) > 0 {
			slices.SortFunc(far, func(a, b net.HardwareAddr) int { return slices.Compare(a, b) })
			m.e.warn("announce the hosts behind the tunnels to an ethernet segment", m.dp.AnnounceMACs(s.Access[k.vni], far))
		}
	}
}

// leaveMACs gives up what this VTEP has of a segment in a VNI.
func (m *evpnMH) leaveMACs(s *mhSeg, v *evpnVNI) {
	for mac, l := range v.local {
		if l.esi == s.ESI {
			m.e.dropLocal(v, mac)
			m.e.selectMAC(v, mac)
		}
	}
	for mac, rs := range v.routes {
		for _, r := range rs {
			if r.esi == s.ESI {
				m.e.selectMAC(v, mac)
				break
			}
		}
	}
}

// withdrawn remembers a MAC of a single-active segment of this VTEP. The forwarder that is
// lost withdraws its MACs together with its segment, in any order; whoever takes over still
// needs to know them.
func (m *evpnMH) withdrawn(v *evpnVNI, mac string, r *evpnProg) {
	s := m.byESI[r.esi]
	if s == nil || !s.Single || !s.up || s.df[v.vni].DF || s.Access[v.vni] == "" {
		return
	}
	now := m.e.now()
	if v.lately == nil {
		v.lately = map[esiID]map[string]mhLately{}
	}
	ms := v.lately[r.esi]
	if ms == nil {
		ms = map[string]mhLately{}
		v.lately[r.esi] = ms
	}
	ms[mac] = mhLately{r.seq, now}
}

// forgetLately drops what is too old to be used.
func (m *evpnMH) forgetLately(v *evpnVNI) {
	now := m.e.now()
	for esi, ms := range v.lately {
		for mac, l := range ms {
			if now.Sub(l.at) >= mhLatelyFor {
				delete(ms, mac)
			}
		}
		if len(ms) == 0 {
			delete(v.lately, esi)
		}
	}
}

// vtepChanged: a VTEP has joined or left a VNI, which counts for the segments it is on.
func (m *evpnMH) vtepChanged(a netip.Addr) {
	for _, r := range m.routes {
		if r.vtep == a && r.single {
			m.dirty[r.esi] = true
		}
	}
	for _, s := range m.segs {
		if _, was := s.gone[a]; was {
			m.dirty[s.ESI] = true // sharers
		}
	}
}

// ---------------------------------------------------------------- the filter

const (
	saProgName = "bgpr_evpn_sa"
	saOpenName = "bgpr_evpn_open" // an open port's, which closes with the daemon
	saTCPrio   = 6                // before the filter of all-active segments
)

// saProgram drops every frame, except those with the VLAN tag of a subinterface. It runs on
// both directions of a blocked port. LACP frames do not pass here: they belong to the
// member links.
func saProgram(pass []uint16) *bpfAsm { return saPortProgram(pass, nil) }

// saOpenProgram is that of an open port: everything passes the gate.
func saOpenProgram(pass []uint16, lease, progs int) *bpfAsm {
	return saPortProgram(pass, func(a *bpfAsm) { evGate(a, lease, progs) })
}

func saPortProgram(pass []uint16, gate func(*bpfAsm)) *bpfAsm {
	a := newBPFAsm()
	a.movX(r6, r1)
	if len(pass) > 0 {
		a.ldx(bpfW, r2, r1, 20) // vlan_present
		a.jK(bpfJEQ, r2, 0, "drop")
		a.ldx(bpfW, r2, r1, 24) // vlan_tci
		a.andK(r2, 0xfff)
		for _, vid := range pass {
			a.jK(bpfJEQ, r2, int32(vid), "pass")
		}
		a.label("drop")
	}
	if gate != nil {
		gate(a)
	}
	a.movK(r0, tcActShot)
	a.exit()
	if len(pass) > 0 {
		a.label("pass")
		a.movK(r0, tcActUnspec)
		a.exit()
	}
	return a
}

// macMoveFrame is what a host would send after it has moved: a RARP request, which only
// switches look at (as hypervisors do after a live migration).
func macMoveFrame(mac net.HardwareAddr) []byte {
	b := append([]byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}, mac...)
	b = append(b, 0x80, 0x35, 0, 1, 8, 0, 6, 4, 0, 3)
	b = append(append(b, mac...), 0, 0, 0, 0)
	b = append(append(b, mac...), 0, 0, 0, 0)
	return append(b, make([]byte, 60-len(b))...)
}
