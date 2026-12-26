package main

import (
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"net/netip"
	"sort"
	"strings"
	"time"
)

type ISISAdjStatus struct {
	System    string `json:"system"`
	Interface string `json:"interface"`
	State     string `json:"state"`
	Holdtime  string `json:"holdtime"`
	Uptime    string `json:"uptime,omitempty"`
	IPv4      string `json:"ipv4,omitempty"`
	IPv6      string `json:"ipv6,omitempty"`
	SNPA      string `json:"snpa"`
	Level     string `json:"level,omitempty"` // L1, L2 or L1L2
	Type      string `json:"type,omitempty"`  // p2p or lan
	Priority  int    `json:"priority,omitempty"`
	Area      string `json:"area,omitempty"`
	Topology  string `json:"topologies,omitempty"` // with multi-topology
	Helping   bool   `json:"graceful_restart_helper,omitempty"`
}

type ISISLSPStatus struct {
	ID       string   `json:"id"`
	Seq      string   `json:"seq"`
	Checksum string   `json:"checksum"`
	Lifetime int      `json:"lifetime"`
	Self     bool     `json:"self"`
	Level    int      `json:"level,omitempty"`
	Length   int      `json:"length,omitempty"`
	Flags    string   `json:"flags,omitempty"` // ATT/P/OL
	Detail   []string `json:"detail,omitempty"`
}

type ISISCircuitStatus struct {
	Name     string `json:"name"`
	State    string `json:"state"` // Up, Passive
	Type     string `json:"type"`  // p2p or lan
	Levels   string `json:"levels"`
	Metric   uint32 `json:"metric"`
	Hello    int    `json:"hello_interval"`
	Mult     int    `json:"hello_multiplier"`
	Priority int    `json:"priority"`
	ID       int    `json:"circuit_id"`
	Auth     string `json:"auth,omitempty"`
	Adjs     int    `json:"adjacencies"`
	DIS      string `json:"dis,omitempty"` // "L1: r1.01 (self), L2: ..."
	Address  string `json:"address,omitempty"`
	Metric6  uint32 `json:"ipv6_metric,omitempty"` // with multi-topology, on interfaces with IPv6
	LDPSync  string `json:"ldp_sync,omitempty"`
}

type ISISLevelStatus struct {
	Level    int    `json:"level"`
	LSPs     int    `json:"lsps"`
	SPFRuns  int    `json:"spf_runs"`
	LastSPF  string `json:"last_spf,omitempty"`
	Routes   int    `json:"routes"`
	Attached bool   `json:"attached"`
	Auth     string `json:"auth,omitempty"`
	SPFState string `json:"spf_state,omitempty"`
}

type ISISTopoStatus struct {
	Level     int    `json:"level"`
	Node      string `json:"node"`
	Metric    uint32 `json:"metric"`
	NextHop   string `json:"next_hop,omitempty"`
	Interface string `json:"interface,omitempty"`
	Parent    string `json:"parent,omitempty"`
	Topology  string `json:"topology,omitempty"` // ipv6-unicast, "" for the standard one
}

type ISISRouteStatus struct {
	Route
	Level int `json:"level"`
}

type ISISStatus struct {
	SystemID    string              `json:"system_id"`
	Hostname    string              `json:"hostname"`
	Area        string              `json:"area"`
	IsType      string              `json:"is_type"`
	MetricStyle string              `json:"metric_style"`
	Overload    bool                `json:"overload"`
	Uptime      string              `json:"uptime,omitempty"`
	Levels      []ISISLevelStatus   `json:"levels"`
	Circuits    []ISISCircuitStatus `json:"circuits"`
	Adjacency   []ISISAdjStatus     `json:"adjacencies"`
	LSDB        []ISISLSPStatus     `json:"lsdb"`
	Topology    []ISISTopoStatus    `json:"topology"`
	Routes      []Route             `json:"routes"`
	LevelRoutes []ISISRouteStatus   `json:"level_routes,omitempty"`
	Hostnames   map[string]string   `json:"hostnames,omitempty"`
	ISISOptStatus
}

func levelName(mask uint8) string {
	switch mask {
	case 1:
		return "L1"
	case 2:
		return "L2"
	}
	return "L1L2"
}

func authName(a *ISISAuth) string {
	if a == nil {
		return ""
	}
	return a.Type
}

func isLevelName(m uint8) string {
	switch m {
	case 1:
		return "level-1"
	case 3:
		return "level-1-2"
	}
	return "level-2-only"
}

func (s *ISIS) Status() ISISStatus {
	s.mu.Lock()
	defer s.mu.Unlock()
	st := ISISStatus{SystemID: s.sys.String(), Hostname: s.hostname, Area: hex.EncodeToString(s.area),
		IsType: isLevelName(s.rmask), MetricStyle: s.style, Overload: s.overloaded(), Hostnames: map[string]string{},
		ISISOptStatus: s.optStatus()}
	if !s.started.IsZero() {
		st.Uptime = time.Since(s.started).Round(time.Second).String()
	}
	for id, n := range s.names {
		st.Hostnames[id.String()] = n
	}
	for _, c := range s.circuits {
		cs := ISISCircuitStatus{Name: c.ifc.Name, State: "Up", Type: "p2p", Levels: levelName(c.levels), Metric: s.circMetric(c),
			Hello: int(c.helloInt / time.Second), Mult: c.mult, Priority: int(c.prio), ID: int(c.id), Auth: authName(c.auth),
			Adjs: len(c.adjs), Address: c.ifc.Prefix.String()}
		if c.passive {
			cs.State = "Passive"
		}
		if s.mtOn() && c.v6() {
			cs.Metric6 = c.metric6
		}
		_, cs.LDPSync = s.ldpSyncWanted(c, time.Now())
		if c.lan {
			cs.Type = "lan"
			var parts []string
			for n := 1; n <= 2; n++ {
				if cl := c.ls[n]; c.hasLevel(n) && cl.lanID != ([7]byte{}) {
					who := s.name(isisNode(cl.lanID).sys()) + fmt.Sprintf(".%02x", cl.lanID[6])
					if cl.dis {
						who += " (self)"
					}
					parts = append(parts, fmt.Sprintf("L%d: %s", n, who))
				}
			}
			cs.DIS = strings.Join(parts, ", ")
		}
		st.Circuits = append(st.Circuits, cs)
		for _, a := range c.adjs {
			as := ISISAdjStatus{System: s.name(a.sys), Interface: c.ifc.Name, State: adjStateNm[a.state],
				Holdtime: (a.hold - time.Since(a.last)).Round(time.Second).String(), SNPA: a.mac.String(),
				Level: levelName(a.mask), Type: cs.Type, Helping: a.helping}
			if s.mtOn() {
				as.Topology = mtName(0)
				if a.mt6 && c.v6() {
					as.Topology += ", " + mtName(mtIPv6)
				}
			}
			if a.state == adjUp {
				as.Uptime = time.Since(a.since).Round(time.Second).String()
			}
			if len(a.ipv4) > 0 {
				as.IPv4 = a.ipv4[0].String()
			}
			if len(a.ipv6) > 0 {
				as.IPv6 = a.ipv6[0].String()
			}
			if c.lan {
				as.Priority = int(a.prio)
			}
			if len(a.areas) > 0 {
				as.Area = hex.EncodeToString(a.areas[0])
			}
			st.Adjacency = append(st.Adjacency, as)
		}
	}
	st.Circuits = append(st.Circuits, s.downCircuits()...) // igp_linkdown.go
	for n := 1; n <= 2; n++ {
		lv := s.lv[n]
		if lv == nil {
			continue
		}
		ls := ISISLevelStatus{Level: n, LSPs: len(lv.lsdb), SPFRuns: lv.spfRuns, Routes: len(lv.routes), Attached: lv.attached, Auth: authName(lv.auth), SPFState: s.spfState(lv)}
		if !lv.spfAt.IsZero() {
			ls.LastSPF = lv.spfAt.Format(time.RFC3339)
		}
		st.Levels = append(st.Levels, ls)
		for _, id := range s.sortedIDs(lv) {
			l := lv.lsdb[id]
			sid := sysOfLSP(id)
			name := fmt.Sprintf("%s.%02x-%02x", s.name(sid), id[6], id[7])
			fl := fmt.Sprintf("%d/0/%d", btoi(l.flags()&0x78 != 0), btoi(l.flags()&0x04 != 0))
			st.LSDB = append(st.LSDB, ISISLSPStatus{ID: name, Seq: fmt.Sprintf("0x%08x", l.seq),
				Checksum: fmt.Sprintf("0x%04x", l.checksum), Lifetime: l.remaining(), Self: sid == s.sys, Level: n,
				Length: len(l.raw), Flags: fl, Detail: s.describeLSP(l)})
		}
		st.Topology = append(st.Topology, s.treeStatus(n, lv.tree, 0)...)
		st.Topology = append(st.Topology, s.treeStatus(n, lv.tree6, mtIPv6)...)
		for _, p := range sortedPrefixes(lv.routes) {
			st.LevelRoutes = append(st.LevelRoutes, ISISRouteStatus{Route: *lv.routes[p], Level: n})
		}
	}
	merged := map[netip.Prefix]*Route{}
	for n := 2; n >= 1; n-- {
		if lv := s.lv[n]; lv != nil {
			for p, r := range lv.routes {
				if _, ok := merged[p]; !ok || n == 1 && !lv.down[p] {
					merged[p] = r
				}
			}
		}
	}
	for _, p := range sortedPrefixes(merged) {
		st.Routes = append(st.Routes, *merged[p])
	}
	return st
}

// treeStatus lists the shortest path tree of one topology, nearest first.
func (s *ISIS) treeStatus(level int, tree map[isisNode]*isisVertex, mt uint16) (out []ISISTopoStatus) {
	var nodes []isisNode
	for node := range tree {
		nodes = append(nodes, node)
	}
	sort.Slice(nodes, func(a, b int) bool {
		va, vb := tree[nodes[a]], tree[nodes[b]]
		if va.dist != vb.dist {
			return va.dist < vb.dist
		}
		return lessNode(nodes[a], nodes[b])
	})
	for _, node := range nodes {
		v := tree[node]
		if !v.done {
			continue
		}
		t := ISISTopoStatus{Level: level, Node: s.name(node.sys()), Metric: v.dist}
		if mt != 0 {
			t.Topology = mtName(mt)
		}
		var ifs, nhs []string
		for _, nh := range v.nhs {
			ifs = append(ifs, nh.ifname)
			a := nh.v4
			if mt == mtIPv6 {
				a = nh.v6
			}
			if a.IsValid() {
				nhs = append(nhs, a.String())
			}
		}
		t.Interface, t.NextHop = strings.Join(ifs, ","), strings.Join(nhs, ",")
		if node[6] != 0 {
			t.Node += fmt.Sprintf(".%02x", node[6])
		}
		if node != nodeOf(s.sys, 0) {
			t.Parent = s.name(v.parent.sys())
		}
		out = append(out, t)
	}
	return out
}

func btoi(b bool) int {
	if b {
		return 1
	}
	return 0
}

// describeLSP renders the TLVs of an LSP as "show isis database detail" lines.
func (s *ISIS) describeLSP(l *isisLSP) []string {
	var out []string
	for _, t := range l.tlvs() {
		switch t.t {
		case tlvAreaAddr:
			for v := t.v; len(v) >= 1 && len(v) >= 1+int(v[0]); v = v[1+int(v[0]):] {
				out = append(out, "Area Address: "+hex.EncodeToString(v[1:1+int(v[0])]))
			}
		case tlvHostname:
			out = append(out, "Hostname: "+string(t.v))
		case tlvProtocols:
			var ps []string
			for _, b := range t.v {
				switch b {
				case 0xcc:
					ps = append(ps, "IPv4")
				case 0x8e:
					ps = append(ps, "IPv6")
				default:
					ps = append(ps, fmt.Sprintf("0x%02x", b))
				}
			}
			out = append(out, "Protocols Supported: "+strings.Join(ps, ", "))
		case tlvIPIfAddr:
			for i := 0; i+4 <= len(t.v); i += 4 {
				out = append(out, "IPv4 Interface Address: "+addr4(t.v[i:]).String())
			}
		case tlvExtISReach:
			for v := t.v; len(v) >= 11; {
				m := uint32(v[7])<<16 | uint32(v[8])<<8 | uint32(v[9])
				out = append(out, fmt.Sprintf("Extended Reachability: %s (Metric: %d)", s.nodeName(isisNode(v[0:7])), m))
				if len(v) < 11+int(v[10]) {
					break
				}
				out = append(out, s.describeSRv6(tlv{tlvExtISReach, v[:11+int(v[10])]})...) // srv6_isis.go
				v = v[11+int(v[10]):]
			}
		case tlvISReachOld:
			if len(t.v) > 1 {
				for v := t.v[1:]; len(v) >= 11; v = v[11:] {
					out = append(out, fmt.Sprintf("IS Reachability: %s (Metric: %d)", s.nodeName(isisNode(v[4:11])), v[0]&0x3f))
				}
			}
		case tlvExtIPReach:
			for v := t.v; len(v) >= 5; {
				m := binary.BigEndian.Uint32(v[0:4])
				nbits := int(v[4] & 0x3f)
				nb := (nbits + 7) / 8
				if nbits > 32 || len(v) < 5+nb {
					break
				}
				var a [4]byte
				copy(a[:], v[5:5+nb])
				x := fmt.Sprintf("Extended IP Reachability: %s (Metric: %d)", netip.PrefixFrom(netip.AddrFrom4(a), nbits), m)
				if v[4]&0x80 != 0 {
					x += " [down]"
				}
				out = append(out, x)
				off := 5 + nb
				if v[4]&0x40 != 0 && len(v) > off {
					off += 1 + int(v[off])
				}
				if len(v) < off {
					break
				}
				v = v[off:]
			}
		case tlvIPIntReach, tlvIPExtReach:
			for v := t.v; len(v) >= 12; v = v[12:] {
				ones := 0
				for _, b := range v[8:12] {
					for ; b&0x80 != 0; b <<= 1 {
						ones++
					}
				}
				x := fmt.Sprintf("IP Reachability: %s (Metric: %d)", netip.PrefixFrom(netip.AddrFrom4([4]byte(v[4:8])), ones), v[0]&0x3f)
				if v[0]&0x80 != 0 {
					x += " [down]"
				}
				out = append(out, x)
			}
		case tlvIPv6Reach:
			for v := t.v; len(v) >= 6; {
				m := binary.BigEndian.Uint32(v[0:4])
				nbits := int(v[5])
				nb := (nbits + 7) / 8
				if nbits > 128 || len(v) < 6+nb {
					break
				}
				var a [16]byte
				copy(a[:], v[6:6+nb])
				x := fmt.Sprintf("IPv6 Reachability: %s (Metric: %d)", netip.PrefixFrom(netip.AddrFrom16(a), nbits), m)
				if v[4]&0x80 != 0 {
					x += " [down]"
				}
				out = append(out, x)
				off := 6 + nb
				if v[4]&0x20 != 0 && len(v) > off {
					off += 1 + int(v[off])
				}
				if len(v) < off {
					break
				}
				v = v[off:]
			}
		case tlvRouterCap, tlvSRv6Locator: // srv6_isis.go
			out = append(out, s.describeSRv6(t)...)
		case tlvAuth:
			out = append(out, "Authentication: present")
		default:
			out = append(out, s.describeOpt(l, t)...) // isis_opts.go
		}
	}
	return out
}

func (s *ISIS) nodeName(n isisNode) string {
	name := s.name(n.sys())
	if n[6] != 0 {
		return fmt.Sprintf("%s.%02x", name, n[6])
	}
	return name
}
