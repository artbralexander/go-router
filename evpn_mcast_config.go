package main

import (
	"fmt"
	"maps"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"time"
)

// Configuration, status and show commands of selective multicast in the VNIs
// (evpn_mcast.go). "multicast advertise enable" is IOS XE's command (there it belongs to
// "l2vpn evpn instance" and to profiles; here a VNI is its own instance). The other lines
// are ours.

// EVPNMulticast is the "multicast ..." lines of a VNI.
type EVPNMulticast struct {
	Advertise  string   `json:"advertise,omitempty"`         // "enable", "disable"; "" is disable
	Routers    []string `json:"router_interfaces,omitempty"` // access ports with a multicast router
	LeaveDelay *int     `json:"leave_sync_delay,omitempty"`  // seconds
	GroupLimit int      `json:"group_limit,omitempty"`
}

func (m *EVPNMulticast) on() bool { return m != nil && m.Advertise == "enable" }

func (m *EVPNMulticast) empty() bool {
	return m == nil || m.Advertise == "" && len(m.Routers) == 0 && m.LeaveDelay == nil && m.GroupLimit == 0
}

func (c *Config) hasEVPNMcast() bool {
	return c.EVPN != nil && slices.ContainsFunc(c.EVPN.VNIs, func(v EVPNVNIConf) bool { return v.Multicast.on() })
}

// planMcast leaves out the VNIs in bridge domains (evpn_multisite.go): receivers behind the
// pseudowires and the PEs are not known here, so everything is flooded.
func planMcast(c *Config) mcPlan {
	p := mcPlan{}
	if c.EVPN == nil || c.BGP == nil {
		return p
	}
	for _, v := range c.EVPN.VNIs {
		if m := v.Multicast; m.on() && c.bridgeOfVNI(v.VNI) == nil {
			q := mcVNIPlan{Routers: m.Routers, Delay: mcDelayDef, Limit: mcLimitDef}
			if m.LeaveDelay != nil {
				q.Delay = *m.LeaveDelay
			}
			if m.GroupLimit > 0 {
				q.Limit = m.GroupLimit
			}
			p[v.VNI] = q
		}
	}
	return p
}

const (
	mcDelayMax = 20 // with the queries it must fit the 25.5 s of a leave synch route
	mcLimitMax = 65535
)

func (c *Config) validateEVPNMcast() error {
	if c.EVPN == nil {
		return nil
	}
	for _, v := range c.EVPN.VNIs {
		m := v.Multicast
		if m == nil {
			continue
		}
		switch {
		case m.Advertise != "" && m.Advertise != "enable" && m.Advertise != "disable":
			return fmt.Errorf("evpn vni %d: multicast advertise is enable or disable", v.VNI)
		case m.LeaveDelay != nil && (*m.LeaveDelay < 0 || *m.LeaveDelay > mcDelayMax):
			return fmt.Errorf("evpn vni %d: multicast leave-sync-delay is 0 to %d seconds", v.VNI, mcDelayMax)
		case m.GroupLimit < 0 || m.GroupLimit > mcLimitMax:
			return fmt.Errorf("evpn vni %d: multicast group-limit is 1 to %d", v.VNI, mcLimitMax)
		}
	}
	return nil
}

func evpnMcastNode() *cliNode {
	set := func(f func(m *EVPNMulticast, t []string)) func(b *iosB, t []string) error {
		return func(b *iosB, t []string) error {
			v := b.evpnVNI()
			if v.Multicast == nil {
				v.Multicast = &EVPNMulticast{}
			}
			f(v.Multicast, t)
			return nil
		}
	}
	return kw("multicast", "Multicast in the VNI: IGMP and MLD proxy",
		kw("advertise", "Announce the groups of the hosts, so that VTEPs without receivers do not get them (IGMP and MLD snooping in the VNI)",
			kw("enable", "Snoop, announce, and send groups only where they are wanted").set(set(func(m *EVPNMulticast, _ []string) { m.Advertise = "enable" })).key(2),
			kw("disable", "Flood multicast in the VNI (default)").set(set(func(m *EVPNMulticast, _ []string) { m.Advertise = "disable" })).key(2)),
		kw("router", "Multicast routers",
			kw("interface", "Access port with a multicast router: it gets every group. Needed on every VTEP of an Ethernet segment, others are found by themselves",
				interfaceParam("Interface name").set(set(func(m *EVPNMulticast, t []string) {
					name, _ := ifRef(t[3])
					m.Routers = appendUnique(m.Routers, name)
				})).many())),
		kw("leave-sync-delay", "Time a route may take to the other VTEPs of an Ethernet segment when a host leaves a group",
			param(fmt.Sprintf("<0-%d>", mcDelayMax), "Seconds (default 2)").set(set(func(m *EVPNMulticast, t []string) { n := atoi(t[2]); m.LeaveDelay = &n }))),
		kw("group-limit", "Groups and sources per access port; a port with more gets every group",
			param(fmt.Sprintf("<1-%d>", mcLimitMax), "Groups (default 4096)").set(set(func(m *EVPNMulticast, t []string) { m.GroupLimit = atoi(t[2]) }))),
	)
}

func mcastVNILines(m *EVPNMulticast) (out []string) {
	if m == nil {
		return nil
	}
	if m.Advertise != "" {
		out = append(out, "multicast advertise "+m.Advertise)
	}
	for _, p := range m.Routers {
		out = append(out, "multicast router interface "+ifLabel(p, ""))
	}
	if m.LeaveDelay != nil {
		out = append(out, fmt.Sprintf("multicast leave-sync-delay %d", *m.LeaveDelay))
	}
	if m.GroupLimit != 0 {
		out = append(out, fmt.Sprintf("multicast group-limit %d", m.GroupLimit))
	}
	return out
}

// ---------------------------------------------------------------- the router's own PIM

// mcToPIM gives the multicast routing on a VNI's interface the reports for the other VTEPs.
func (r *Router) mcToPIM(bridge string, v6 bool, payload []byte) {
	for _, p := range r.mvPIMs.all() {
		if p.v6 == v6 {
			p.hearProxy(bridge, payload)
		}
	}
}

func (p *PIM) hearProxy(ifname string, payload []byte) {
	p.mu.Lock()
	i := p.byName[ifname]
	p.mu.Unlock()
	if i == nil || i.igmp == nil {
		return
	}
	src, dst := netip.IPv4Unspecified(), igmpV3ReportDest
	if p.v6 {
		src, dst = netip.IPv6Unspecified(), mldV2ReportDest
	}
	select {
	case p.rx <- pimRx{ifc: i, igmp: true, data: payload, src: src, dst: dst}:
	default: // it answers the next query again
	}
}

// ---------------------------------------------------------------- status

// mcastFlooding adds the VNIs that have the feature but cannot use it.
func (c *Config) mcastFlooding(st EVPNMcastStatus) EVPNMcastStatus {
	if c == nil || c.EVPN == nil {
		return st
	}
	for _, v := range c.EVPN.VNIs {
		if b := c.bridgeOfVNI(v.VNI); b != nil && v.Multicast.on() {
			st.VNIs = append(st.VNIs, EVPNMcastVNIStat{VNI: v.VNI, Bridge: l2BridgeName(b.ID), State: "flooding",
				Reason: fmt.Sprintf("a member of bridge-domain %d", b.ID)})
		}
	}
	return st
}

// EVPNMcastStatus is /api/evpn/multicast.
type EVPNMcastStatus struct {
	VTEP string             `json:"vtep"`
	VNIs []EVPNMcastVNIStat `json:"vnis"`
}

type EVPNMcastVNIStat struct {
	VNI       uint32 `json:"vni"`
	Bridge    string `json:"bridge"`
	State     string `json:"state"` // "learning", "selective", "flooding", "stopping"
	Reason    string `json:"reason,omitempty"`
	Announced bool   `json:"proxy_announced"`
	// frames toward the tunnels
	Sent    uint64              `json:"sent"`
	Dropped uint64              `json:"dropped"`
	Flooded uint64              `json:"flooded"`
	Ports   []EVPNMcastPortStat `json:"ports"`
	VTEPs   []EVPNMcastVTEPStat `json:"vteps"`
	Groups  []EVPNMcastGroup    `json:"groups"`
}

type EVPNMcastPortStat struct {
	Port    string `json:"port"` // "" is this router
	Segment string `json:"ethernet_segment,omitempty"`
	DF      bool   `json:"df,omitempty"`
	Router  bool   `json:"router,omitempty"`
	Groups  int    `json:"groups"`
	Over    bool   `json:"over_limit,omitempty"`
}

type EVPNMcastVTEPStat struct {
	VTEP string `json:"vtep"`
	IGMP bool   `json:"igmp_proxy"`
	MLD  bool   `json:"mld_proxy"`
	All  bool   `json:"wants_all,omitempty"`
}

type EVPNMcastGroup struct {
	Group  string   `json:"group"`
	Source string   `json:"source,omitempty"`
	Ports  []string `json:"ports,omitempty"`  // here
	Synced []string `json:"synced,omitempty"` // ports of segments, from the reports of other VTEPs
	VTEPs  []string `json:"vteps,omitempty"`
	// Exclude: every source but those; of a source: not from it
	Exclude bool `json:"exclude,omitempty"`
}

func (x *evpnMcast) status() EVPNMcastStatus {
	x.mu.Lock()
	defer x.mu.Unlock()
	out := EVPNMcastStatus{VTEP: x.e.vtep.String(), VNIs: []EVPNMcastVNIStat{}}
	now := x.e.now()
	for _, v := range x.sorted() {
		s := EVPNMcastVNIStat{VNI: v.VNI, Bridge: v.Bridge, Announced: v.flags, Ports: []EVPNMcastPortStat{}, VTEPs: []EVPNMcastVTEPStat{}, Groups: []EVPNMcastGroup{}}
		switch {
		case !v.off.IsZero():
			s.State = "stopping"
		case v.err != "":
			s.State, s.Reason = "flooding", v.err
		case !v.flags:
			s.State, s.Reason = "learning", fmt.Sprintf("the hosts are asked for their groups for another %d s", int(max(x.learn-now.Sub(v.since), 0)/time.Second))
		case v.over:
			s.State, s.Reason = "flooding", "the other VTEPs have more groups than the limit"
		case now.Before(x.still):
			s.State, s.Reason = "flooding", "this router stood still"
		case !v.last.Selective:
			s.State, s.Reason = "flooding", "no BGP session has delivered the EVPN routes yet"
		default:
			s.State = "selective"
		}
		if d, ok := x.dp.(interface {
			McCounters(uint32) (uint64, uint64, uint64)
		}); ok {
			s.Sent, s.Dropped, s.Flooded = d.McCounters(v.VNI)
		}
		type row struct {
			ports, synced, vteps []string
			excl                 bool
		}
		rows := map[mcKey]*row{}
		at := func(set mcSet, g netip.Addr, f func(r *row)) {
			ks := map[mcKey]uint8{}
			set.routes(g, ks)
			for k, fl := range ks {
				if rows[k] == nil {
					rows[k] = &row{excl: k.Src.IsValid() && fl&mcExclude != 0}
				}
				f(rows[k])
			}
		}
		for _, name := range slices.Sorted(maps.Keys(v.ports)) {
			p := v.ports[name]
			rt := v.routerOn(p, now)
			ps := EVPNMcastPortStat{Port: p.name, Router: rt[0] || rt[1], Groups: len(p.groups), Over: p.over}
			if seg, ok := v.segs[name]; ok {
				ps.Segment, ps.DF = seg.ESI.String(), seg.DF
				for g, set := range v.syncedAll(p) {
					at(set, g, func(r *row) { r.synced = append(r.synced, name) })
				}
			}
			for g, m := range p.groups {
				at(m.wants(g, now), g, func(r *row) { r.ports = append(r.ports, orStr(name, "this router")) })
			}
			s.Ports = append(s.Ports, ps)
		}
		peers := v.others()
		for _, a := range slices.SortedFunc(maps.Keys(peers), netip.Addr.Compare) {
			p := peers[a]
			s.VTEPs = append(s.VTEPs, EVPNMcastVTEPStat{a.String(), p.proxy[0], p.proxy[1], p.all})
			for g, set := range p.sets {
				at(*set, g, func(r *row) { r.vteps = append(r.vteps, a.String()) })
			}
		}
		for _, k := range slices.SortedFunc(maps.Keys(rows), mcCompare) {
			r := rows[k]
			g := EVPNMcastGroup{Group: k.Grp.String(), Ports: r.ports, Synced: r.synced, VTEPs: r.vteps, Exclude: r.excl}
			if k.Src.IsValid() {
				g.Source = k.Src.String()
			}
			s.Groups = append(s.Groups, g)
		}
		out.VNIs = append(out.VNIs, s)
	}
	return out
}

// clear forgets the groups of the hosts of a VNI (0: of all) and asks for them again. Until
// they have answered the VNI floods.
func (x *evpnMcast) clear(vni uint32) (n int) {
	x.mu.Lock()
	defer x.mu.Unlock()
	for _, v := range x.vnis {
		if vni != 0 && v.VNI != vni {
			continue
		}
		for _, p := range v.ports {
			n += len(p.groups)
			clear(p.groups)
			clear(p.linger)
		}
		v.since, v.query, v.dirty = x.e.now(), time.Time{}, true
	}
	x.poke()
	return n
}

func (r *Router) registerEVPNMcastAPI(mux *apiMux) {
	mux.HandleFunc("GET /api/evpn/multicast", func(w http.ResponseWriter, _ *http.Request) {
		if r.evpn == nil {
			http.Error(w, "evpn not configured", 404)
			return
		}
		apiJSON(w, r.config().mcastFlooding(r.evpn.mcast.status()))
	})
	mux.HandleFunc("POST /api/evpn/multicast/clear", func(w http.ResponseWriter, q *http.Request) {
		if r.evpn == nil {
			http.Error(w, "evpn not configured", 404)
			return
		}
		vni, err := strconv.ParseUint(orStr(q.URL.Query().Get("vni"), "0"), 10, 24)
		if err != nil {
			http.Error(w, "bad vni", 400)
			return
		}
		apiJSON(w, map[string]int{"cleared": r.evpn.mcast.clear(uint32(vni))})
	})
}
