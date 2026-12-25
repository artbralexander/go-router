package main

import (
	"fmt"
	"net/netip"
	"slices"
)

// Traffic engineering in IS-IS (RFC 5305): the sub-TLVs of this router's links, next to
// segment routing's in the one entry per neighbor (adjSubTLVs in sr_isis.go), its router
// address, and the view of each level for the TE manager (te.go).

// teOn returns the parameters while a level has traffic engineering. Narrow metrics have
// no room for attributes.
func (s *ISIS) teOn(level int) *teParams {
	if !s.cfg.TE.on() || s.vrf != "" || s.style == "narrow" || level != 0 && !slices.Contains(s.cfg.TE.Levels, level) {
		return nil
	}
	return s.te.current()
}

func (s *ISIS) teRouterTLV(level int) [][]byte {
	ps := s.teOn(level)
	if ps == nil {
		return nil
	}
	return [][]byte{appendTLV(nil, tlvTERouterID, ps.router("isis", s.routerID).AsSlice())}
}

// teSubTLVs describe the link to adjs; mt is the topology of the entry.
func (s *ISIS) teSubTLVs(level int, c *isisCircuit, adjs []*isisAdj, mt uint16) [][]byte {
	ps := s.teOn(level)
	if ps == nil || mt != 0 || !c.ifc.Addr.IsValid() || c.ifc.Prefix.IsSingleIP() {
		return nil
	}
	at, ok := ps.Links[c.ifc.Name]
	if !ok {
		return nil
	}
	at.Local = c.ifc.Addr
	if !c.lan && len(adjs) > 0 && len(adjs[0].ipv4) > 0 {
		at.Remote = adjs[0].ipv4[0]
	}
	if !at.HasMetric {
		at.Metric = s.circMetric(c)
	}
	return encodeISISTE(at)
}

func (s *ISIS) tePublish() {
	if s.te == nil {
		return
	}
	if s.teOn(0) == nil {
		s.te.publish("isis", nil)
		return
	}
	out := []*teView{}
	s.eachLevel(func(lv *isisLevel) {
		if s.teOn(lv.n) != nil {
			out = append(out, s.teView(lv))
		}
	})
	s.te.publish("isis", out)
}

func (s *ISIS) teView(lv *isisLevel) *teView {
	v := &teView{Proto: "isis", Area: fmt.Sprintf("level-%d", lv.n), Self: s.sys.String(), Nodes: map[string]*teNode{}}
	for _, id := range s.sortedIDs(lv) {
		l := lv.lsdb[id]
		if id[6] != 0 || l.remaining() == 0 {
			continue
		}
		name := sysOfLSP(id).String()
		n := v.Nodes[name]
		if n == nil {
			n = &teNode{ID: name}
			v.Nodes[name] = n
		}
		if id[7] == 0 && l.raw[26]&0x04 != 0 { // OL, in the first fragment
			n.NoTransit = true
		}
		for _, t := range l.tlvs() {
			n.readISIS(t)
		}
	}
	for id, n := range v.Nodes {
		if !n.Addr.IsValid() { // without a router address no tunnel can end there
			delete(v.Nodes, id)
		}
	}
	return v
}

// readISIS collects a TLV of the router. It comes from the network: lengths are checked.
func (n *teNode) readISIS(t tlv) {
	defer recoverInput("isis traffic engineering", nil)
	switch t.t {
	case tlvTERouterID:
		if len(t.v) == 4 && !n.Addr.IsValid() {
			n.Addr = netip.AddrFrom4([4]byte(t.v))
		}
	case tlvExtISReach:
		for v := t.v; len(v) >= 11 && len(v) >= 11+int(v[10]); v = v[11+int(v[10]):] {
			to := isisNode(v[:7])
			at := decodeISISTE(v[11 : 11+int(v[10])])
			if at.HasBW {
				n.Links = append(n.Links, teLink{To: isisNodeName(to), LAN: to[6] != 0, IGP: srGet3(v[7:]), teAttrs: at})
			}
		}
	}
}

// teAttach follows the configuration of the instance. Caller holds s.mu.
func (s *ISIS) teAttach() {
	if s.cfg.TE.on() {
		s.te.attach("isis", s.teChanged)
	} else {
		s.te.detach("isis")
	}
}

// teChanged is called by the TE manager when a link's attributes or a tunnel for
// autoroute changed.
func (s *ISIS) teChanged(spf bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.markDirty()
	if spf || s.teOn(0) == nil {
		s.markSPF()
	}
}
