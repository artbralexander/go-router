package main

import (
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

// ============================================================================
// Sham links (RFC 4577 section 4.2.7; OSPFv3: RFC 6565 section 5).
//
// Two sites of one VPN in the same OSPF area that also have a link of their own (a
// "backdoor") prefer that link: routes through the VPN are inter-area at best. A sham link
// is an unnumbered point-to-point link of the area between the two PEs, over the VPN, that
// makes the paths through the VPN intra-area ones; the costs then decide.
//
//   - It runs between two addresses in the VRF. Packets are unicast, across the VPN.
//   - It is up only while the VRF has a VPN route to the far address (MainRIB.shamDown):
//     reached any other way it would run over the backdoor, and route into itself.
//   - A route whose next hop is over a sham link is in OSPF's table but not in the RIB: the
//     BGP route for the prefix forwards, with its label or tunnel, and OSPF has nothing to
//     give back to BGP. What BGP has for such a prefix is not redistributed into OSPF.
//
// This file has what OSPFv2 and OSPFv3 share, and OSPFv2; ospf6_sham.go has OSPFv3.
// ============================================================================

const (
	shamIndexBase = 1 << 30 // interface indexes of sham links in LSAs: no kernel interface has them
	shamMTU       = 1400    // OSPF packets leave room for the VPN's encapsulation
	shamMTU6      = 1280
	shamTTL       = 255
)

// OSPFShamConf is "area ID sham-link SOURCE DESTINATION ...".
type OSPFShamConf struct {
	Source      string `json:"source"`
	Destination string `json:"destination"`
	Cost        int    `json:"cost,omitempty"` // default 1
	// TTLHops is "ttl-security hops N": packets must have crossed at most N routers (0: off).
	TTLHops int  `json:"ttl_security_hops,omitempty"`
	BFD     bool `json:"bfd,omitempty"`
	// timers and, for OSPFv2, the authentication, as on a virtual link
	OSPFVLinkConf
	Auth6 *OSPF6Auth `json:"auth_trailer,omitempty"` // OSPFv3
}

type shamKey struct {
	area     uint32
	src, dst netip.Addr
}

// shamLink is one configured sham link. Guarded by the instance's lock.
type shamLink struct {
	shamKey
	conf    OSPFShamConf
	name    string
	index   int
	why     string // why it is down; "" while it is up
	since   time.Time
	changes int
	v4      *ospfIface // while it is up
	v6      *ospf6Iface
	ttl     atomic.Int32 // conf.minTTL, read by the receive loop
}

func (l *shamLink) minTTL() int { return int(l.ttl.Load()) }

// shamLinks are the sham links of an instance, guarded by its lock.
type shamLinks struct {
	links []*shamLink
	next  int
	// via are the prefixes whose best path leads over a sham link: BGP's route forwards
	via map[netip.Prefix]bool
	// own are the interfaces the instance runs on: a sham link packet that arrives on one
	// of them came from the site, not from the VPN. Read by the receive loops.
	own  atomic.Pointer[map[int]bool]
	open func(vrf string, k shamKey, minTTL func() int, fromSite func(ifindex int) bool) (pktConn, error)
}

func (s *shamLinks) fromSite(ifindex int) bool {
	m := s.own.Load()
	return m != nil && (*m)[ifindex]
}

func (s *shamLinks) setOwn(m map[int]bool) { s.own.Store(&m) }

// minTTL is the lowest TTL a packet of the link may arrive with.
func (c *OSPFShamConf) minTTL() int {
	if c.TTLHops == 0 {
		return 0
	}
	return shamTTL - c.TTLHops
}

func (c *OSPFShamConf) cost() uint16 { return uint16(max(c.Cost, 1)) }

// shamCircuit is what a running link cannot change without starting over.
func shamCircuit(c OSPFShamConf) string {
	c.Cost, c.BFD, c.TTLHops, c.OSPFVLinkConf = 0, false, 0, OSPFVLinkConf{}
	return marshal(c)
}

// configure takes over the configured links, by area; reset stops one that is removed or
// must start over. It reports whether there are any.
func (s *shamLinks) configure(areas map[uint32][]OSPFShamConf, reset func(*shamLink)) bool {
	var links []*shamLink
	for _, area := range slices.Sorted(maps.Keys(areas)) {
		for _, c := range areas[area] {
			src, err1 := netip.ParseAddr(c.Source)
			dst, err2 := netip.ParseAddr(c.Destination)
			if err1 != nil || err2 != nil {
				continue // validated
			}
			k := shamKey{area, src, dst}
			var l *shamLink
			if i := slices.IndexFunc(s.links, func(x *shamLink) bool { return x.shamKey == k }); i >= 0 {
				l = s.links[i]
				if shamCircuit(l.conf) != shamCircuit(c) {
					reset(l)
				}
			} else {
				l = &shamLink{shamKey: k, name: fmt.Sprintf("OSPF_SL%d", s.next), index: shamIndexBase + s.next, why: "starting", since: time.Now()}
				s.next++
			}
			l.conf = c
			l.ttl.Store(int32(c.minTTL()))
			links = append(links, l)
		}
	}
	for _, l := range s.links {
		if !slices.Contains(links, l) {
			reset(l)
		}
	}
	slices.SortFunc(links, func(a, b *shamLink) int { return a.index - b.index })
	s.links = links
	return len(links) > 0
}

// setWhy notes a change of state.
func (l *shamLink) setWhy(why string) {
	if (why == "") != (l.why == "") {
		l.since, l.changes = time.Now(), l.changes+1
	}
	l.why = why
}

// blocked says why no sham link of the instance can run, "" if they can.
func (p *ospfPE) blocked(vrf string) string {
	switch {
	case vrf == "":
		return "sham links need an instance in a VRF"
	case !p.on:
		return "capability vrf-lite is set: this instance is not a PE"
	}
	return ""
}

// exclude drops from the routes to redistribute into OSPF the addresses of the sham links,
// which OSPF must not advertise, and what OSPF reaches over a sham link itself.
func (s *shamLinks) exclude(set map[netip.Prefix]Route) {
	for _, l := range s.links {
		delete(set, netip.PrefixFrom(l.src, l.src.BitLen()))
		delete(set, netip.PrefixFrom(l.dst, l.dst.BitLen()))
	}
	for p := range s.via {
		if r, ok := set[p]; ok && r.Proto == "bgp" {
			delete(set, p)
		}
	}
}

// shamDown says why packets from src to dst would not cross the VPN, "" if they do. Both
// are host addresses: src of this VRF, dst with a route from the VPN that the kernel has.
func (m *MainRIB) shamDown(src, dst netip.Addr) string {
	m.mu.Lock()
	defer m.mu.Unlock()
	host := func(a netip.Addr) *ribEntry { return m.table[netip.PrefixFrom(a, a.BitLen())] }
	if e := host(src); e == nil || e.sel == nil || e.sel.Proto != "connected" {
		return fmt.Sprintf("%s is not the address of an interface in the VRF with prefix length %d", src, src.BitLen())
	}
	switch e := host(dst); {
	case e == nil || e.sel == nil:
		return fmt.Sprintf("no route to %s/%d", dst, dst.BitLen())
	case !e.sel.fromVPN():
		return fmt.Sprintf("the route to %s is from %s, not from the VPN", dst, e.sel.Proto)
	case m.fib != nil && e.inst == nil:
		return fmt.Sprintf("the VPN route to %s is not in the forwarding table", dst)
	}
	return ""
}

// SetAttached tells which connected networks belong to proto. They are redistributed into
// BGP as routes of proto where the connected route is the selected one, as on IOS; a PE
// needs it, because the other end of a sham link expects a VPN route for all it sees in LSAs.
func (m *MainRIB) SetAttached(proto string, routes map[netip.Prefix]*Route) {
	m.setAttached(proto, routes, func(netip.Prefix) bool { return true })
}

// setAttached is SetAttached among the prefixes mine accepts.
func (m *MainRIB) setAttached(proto string, routes map[netip.Prefix]*Route, mine func(netip.Prefix) bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	old := m.attached[proto]
	routes = maps.Clone(routes)
	for p, r := range old {
		if !mine(p) {
			if routes == nil {
				routes = map[netip.Prefix]*Route{}
			}
			routes[p] = r
		}
	}
	same := len(old) == len(routes)
	for p, r := range routes {
		same = same && r.same(old[p])
	}
	if same {
		return
	}
	if m.attached == nil {
		m.attached = map[string]map[netip.Prefix]*Route{}
	}
	m.attached[proto] = routes
	m.notify()
}

// addAttached completes RedistSet for BGP. Caller holds mu.
func (m *MainRIB) addAttached(out map[netip.Prefix]Route, protos []string) {
	for _, proto := range protos {
		for p, r := range m.attached[proto] {
			if _, ok := out[p]; !ok && m.selSet["connected"][p] != nil {
				out[p] = *r
			}
		}
	}
}

// ---- configuration

// shams lists the links of the instance by area.
func (c *OSPFConfig) shams() map[uint32][]OSPFShamConf {
	out := map[uint32][]OSPFShamConf{}
	for _, a := range c.Areas {
		if id, err := netip.ParseAddr(a.ID); err == nil && len(a.ShamLinks) > 0 {
			out[addrToU32(id)] = a.ShamLinks
		}
	}
	return out
}

// peActive reports whether the instance, in a VRF, acts as a PE.
func (c *OSPFConfig) peActive() bool {
	return c.PE.active() || len(c.shams()) > 0 && (c.PE == nil || !c.PE.VRFLite)
}

// validateShams checks the links of one area; seen holds the pairs of the whole instance.
func validateShams(where string, links []OSPFShamConf, v6 bool, seen map[[2]string]bool) error {
	for _, l := range links {
		w := fmt.Sprintf("%s sham-link %s %s", where, l.Source, l.Destination)
		for _, s := range []string{l.Source, l.Destination} {
			if a, err := netip.ParseAddr(s); err != nil || a.Is6() != v6 || a.IsUnspecified() || a.IsMulticast() || a.IsLinkLocalUnicast() || a.Zone() != "" {
				return fmt.Errorf("%s: %q is not a usable address", w, s)
			}
		}
		k := [2]string{l.Source, l.Destination}
		if l.Source == l.Destination {
			return fmt.Errorf("%s: both ends have the same address", w)
		}
		if seen[k] {
			return fmt.Errorf("%s: configured twice", w)
		}
		seen[k] = true
		if l.Cost < 0 || l.Cost > 65535 {
			return fmt.Errorf("%s: cost must be 1-65535", w)
		}
		if l.TTLHops < 0 || l.TTLHops > 254 {
			return fmt.Errorf("%s: ttl-security hops must be 1-254", w)
		}
		if err := l.OSPFVLinkConf.validate(w); err != nil {
			return err
		}
		if l.Auth6 != nil {
			if err := l.Auth6.validate(w); err != nil {
				return err
			}
		}
	}
	return nil
}

// eachSham calls f for every sham link of the configuration's VRF instances.
func (c *Config) eachSham(f func(vrf string, l OSPFShamConf)) {
	for _, in := range c.igpInstances() {
		if in.VRF == "" {
			continue
		}
		if in.OSPF != nil {
			for _, a := range in.OSPF.Areas {
				for _, l := range a.ShamLinks {
					f(in.VRF, l)
				}
			}
		}
		if in.OSPF6 != nil {
			for _, a := range in.OSPF6.Areas {
				for _, l := range a.ShamLinks {
					f(in.VRF, l)
				}
			}
		}
	}
}

func (c *Config) shamBFD() (yes bool) {
	c.eachSham(func(_ string, l OSPFShamConf) { yes = yes || l.BFD })
	return yes
}

// warnPEInDefault logs what an instance in the default table ignores.
func warnPEInDefault(proto string, pe *OSPFPEConf, shams bool) {
	if pe != nil || shams {
		slog.Warn("domain-id, domain-tag, capability vrf-lite and sham links have no effect outside a VRF", "proto", proto)
	}
}

// ---- grammar

// shamOf finds or creates the link SOURCE DESTINATION (t[3], t[4]).
func shamOf(links *[]OSPFShamConf, t []string) *OSPFShamConf {
	src, dst := canonAddr(t[3]), canonAddr(t[4])
	for i := range *links {
		if l := &(*links)[i]; l.Source == src && l.Destination == dst {
			return l
		}
	}
	*links = append(*links, OSPFShamConf{Source: src, Destination: dst})
	return &(*links)[len(*links)-1]
}

func canonAddr(s string) string {
	if a, err := netip.ParseAddr(s); err == nil {
		return a.String()
	}
	return s // refused by the validation
}

func ospf6AreaOf(b *iosB, id string) *OSPF6AreaConf {
	if v, err := strconv.ParseUint(id, 10, 32); err == nil {
		id = u32ToAddr(uint32(v)).String()
	}
	o := b.ospf6()
	for i := range o.Areas {
		if o.Areas[i].ID == id {
			return &o.Areas[i]
		}
	}
	o.Areas = append(o.Areas, OSPF6AreaConf{ID: id})
	return &o.Areas[len(o.Areas)-1]
}

// shamLine applies "area ID sham-link SOURCE DESTINATION OPTIONS"; lines add up.
func shamLine(of func(b *iosB, area string) *[]OSPFShamConf) func(b *iosB, t []string) error {
	return func(b *iosB, t []string) error {
		l := shamOf(of(b, t[1]), t)
		for i := 5; i < len(t); {
			switch t[i] {
			case "cost":
				l.Cost = atoi(t[i+1])
				i += 2
			case "ttl-security":
				l.TTLHops = atoi(t[i+2])
				i += 3
			case "bfd":
				l.BFD = true
				i++
			default:
				if t[i] == "authentication" && i+6 < len(t) && t[i+1] == "key-id" { // OSPFv3
					l.Auth6 = &OSPF6Auth{KeyID: atoi(t[i+2]), Algorithm: t[i+4], Key: t[i+6]}
					i += 7
					continue
				}
				n := l.OSPFVLinkConf.option(t[i:])
				if n == 0 {
					return fmt.Errorf("sham-link: unknown option %q", t[i])
				}
				i += n
			}
		}
		return nil
	}
}

func shamGrammar(v6 bool) *cliNode {
	set := shamLine(func(b *iosB, area string) *[]OSPFShamConf { return &ospfAreaOf(b, area).ShamLinks })
	form := "A.B.C.D"
	if v6 {
		set, form = shamLine(func(b *iosB, area string) *[]OSPFShamConf { return &ospf6AreaOf(b, area).ShamLinks }), "X:X::X"
	}
	end := func(n *cliNode, k int) *cliNode { return n.set(set).many().key(k) }
	cost := end(param("<1-65535>", "Cost"), 6)
	hops := end(param("<1-254>", "Maximum number of hops allowed"), 6)
	bfd := end(kw("bfd", "Watch the far end with multihop BFD"), 6)
	opts := []*cliNode{
		kw("cost", "Associate a cost with the sham-link", cost),
		kw("ttl-security", "Configure ttl-security for sham-link", kw("hops", "Maximum number of hops allowed", hops)),
		bfd,
	}
	ends := []*cliNode{cost, hops, bfd}
	if v6 {
		for _, w := range []struct{ word, help string }{{"hello-interval", "Time between HELLO packets"}, {"dead-interval", "Interval after which a neighbor is declared dead"}} {
			v := end(param("<1-65535>", "Seconds"), 6)
			opts, ends = append(opts, kw(w.word, w.help, v)), append(ends, v)
		}
		opts = append(opts, kw("authentication", "Authentication trailer (RFC 7166)", kw("key-id", "Security association id",
			param("<1-65535>", "Key id", kw("hash-algo", "Cryptographic algorithm",
				param("hmac-sha-1|hmac-sha-256|hmac-sha-384|hmac-sha-512", "Algorithm", kw("key", "Authentication key",
					end(param("WORD", "Key string"), 6))))))))
	} else {
		o, e := linkOptions(set, 5)
		opts, ends = append(opts, o...), append(ends, e...)
	}
	for _, e := range ends {
		e.children = append(e.children, opts...)
	}
	return kw("sham-link", "Define a sham link and its parameters (VPN)",
		param(form, "IP address associated with the sham-link source",
			end(param(form, "IP address associated with the sham-link destination", opts...), 0)))
}

func addShamGrammar(g map[string]*cliNode) {
	for mode, v6 := range map[string]bool{modeOSPF: false, modeOSPF6: true} {
		for _, p := range childNamed(g[mode], "area").children {
			p.children = append(p.children, shamGrammar(v6))
		}
	}
}

// shamLineTexts renders the links of area id.
func shamLineTexts(id string, links []OSPFShamConf) (out []string) {
	for _, l := range links {
		s := fmt.Sprintf("area %s sham-link %s %s", id, l.Source, l.Destination)
		add := func(f string, a ...any) { out = append(out, s+fmt.Sprintf(f, a...)) }
		add("")
		if l.Cost > 0 {
			add(" cost %d", l.Cost)
		}
		if l.TTLHops > 0 {
			add(" ttl-security hops %d", l.TTLHops)
		}
		if l.BFD {
			add(" bfd")
		}
		for _, o := range l.OSPFVLinkConf.lines() {
			add(" %s", o)
		}
		if a := l.Auth6; a != nil {
			add(" authentication key-id %d hash-algo %s key %s", a.KeyID, a.Algorithm, a.Key)
		}
	}
	return out
}

// ---- status

// OSPFShamStatus is one configured sham link.
type OSPFShamStatus struct {
	Name        string `json:"name"`
	Area        string `json:"area"`
	Source      string `json:"source"`
	Destination string `json:"destination"`
	Up          bool   `json:"up"`
	Reason      string `json:"reason,omitempty"` // why it is down
	Since       string `json:"since"`
	Changes     int    `json:"state_changes"`
	Cost        uint16 `json:"cost"`
	TTLHops     int    `json:"ttl_security_hops,omitempty"`
	BFD         bool   `json:"bfd,omitempty"`
	Hello       string `json:"hello"`
	Dead        string `json:"dead"`
	Neighbor    string `json:"neighbor,omitempty"` // router ID
	State       string `json:"neighbor_state,omitempty"`
	Auth        string `json:"auth,omitempty"`
}

// OSPFShamRoutes counts what OSPF reaches over sham links.
type OSPFShamRoutes struct {
	Prefixes int      `json:"prefixes"`
	NoVPN    []string `json:"without_vpn_route,omitempty"` // traffic to these has no route: BGP does not have them
}

func (l *shamLink) status() OSPFShamStatus {
	return OSPFShamStatus{Name: l.name, Area: u32ToAddr(l.area).String(), Source: l.src.String(), Destination: l.dst.String(), Up: l.why == "", Reason: l.why,
		Since: time.Since(l.since).Round(time.Second).String(), Changes: l.changes, Cost: l.conf.cost(), TTLHops: l.conf.TTLHops, BFD: l.conf.BFD}
}

func (s *shamLinks) routes(m *MainRIB) *OSPFShamRoutes {
	if len(s.links) == 0 {
		return nil
	}
	st := &OSPFShamRoutes{Prefixes: len(s.via)}
	for p := range s.via {
		if _, ok := m.selectedExact(p); !ok {
			st.NoVPN = append(st.NoVPN, p.String())
		}
	}
	slices.Sort(st.NoVPN)
	return st
}

func writeShamLinks(w io.Writer, links []OSPFShamStatus, rs *OSPFShamRoutes) {
	for _, l := range links {
		state := "up"
		if !l.Up {
			state = "down: " + l.Reason
		}
		fmt.Fprintf(w, "Sham Link %s to address %s is %s\n", l.Name, l.Destination, state)
		fmt.Fprintf(w, "  Area %s, source address %s, %s for %s, %d state changes\n", l.Area, l.Source, strings.SplitN(state, ":", 2)[0], l.Since, l.Changes)
		fmt.Fprintf(w, "  Cost of using %d, State POINT_TO_POINT", l.Cost)
		if l.TTLHops > 0 {
			fmt.Fprintf(w, ", ttl-security hops %d", l.TTLHops)
		}
		if l.BFD {
			fmt.Fprint(w, ", BFD enabled")
		}
		fmt.Fprintf(w, "\n  Timer intervals configured, Hello %s, Dead %s\n", l.Hello, l.Dead)
		if l.Auth != "" {
			fmt.Fprintf(w, "  %s\n", l.Auth)
		}
		if l.Up {
			if l.Neighbor == "" {
				fmt.Fprintln(w, "  No neighbor: is the sham link configured, and up, at the other end?")
			} else {
				fmt.Fprintf(w, "  Neighbor %s, Adjacency State %s\n", l.Neighbor, strings.ToUpper(l.State))
			}
		}
	}
	if rs != nil {
		fmt.Fprintf(w, "%d prefixes are reached over sham links; their VPN routes forward\n", rs.Prefixes)
		for _, p := range rs.NoVPN {
			fmt.Fprintf(w, "  %s has no VPN route: traffic to it is dropped. Does the other PE redistribute it into BGP?\n", p)
		}
	}
}

// ---- OSPFv2

// virtual reports an interface that is not a device of the kernel.
func (i *ospfIface) virtual() bool { return i.virt != nil || i.sham != nil }

// applyPE takes over the PE and sham link settings of the configuration. Caller holds o.mu.
func (o *OSPF) applyPE() {
	o.pe.configure(o.vrf, o.cfg.PE)
	links := o.sham.configure(o.cfg.shams(), func(l *shamLink) {
		if l.v4 != nil {
			o.detach(l.v4)
		}
	})
	if links && o.vrf != "" && o.cfg.peActive() {
		o.pe.on = true
	}
	for _, l := range o.sham.links {
		if i := l.v4; i != nil {
			i.cfg, i.cost = l.ifaceConf(), l.conf.cost()
			for _, n := range i.nbrs {
				if !i.cfg.BFD && n.bfdStop != nil {
					n.bfdStop()
					n.bfdStop = nil
				}
				o.bfdSync(n)
			}
		}
	}
}

func (l *shamLink) ifaceConf() OSPFIfaceConf {
	v := l.conf.OSPFVLinkConf
	return OSPFIfaceConf{Name: l.name, Network: "point-to-point", MTUIgnore: true, BFD: l.conf.BFD, HelloInterval: v.HelloInterval, DeadInterval: v.DeadInterval,
		RetransmitInterval: v.RetransmitInterval, TransmitDelay: v.TransmitDelay, Auth: v.Auth}
}

// refreshShams starts and stops the sham links as the VRF gets and loses the VPN routes to
// their far ends. Caller holds o.mu.
func (o *OSPF) refreshShams() {
	if len(o.sham.links) == 0 || o.ctx == nil {
		return
	}
	own := map[int]bool{}
	for _, i := range o.ifaces {
		if !i.virtual() {
			own[i.ifc.Index] = true
		}
	}
	o.sham.setOwn(own)
	for _, l := range o.sham.links {
		why := o.pe.blocked(o.vrf)
		if why == "" {
			why = o.mrib.shamDown(l.src, l.dst)
		}
		if why != "" {
			if l.v4 != nil {
				o.log.Warn("sham link down", "link", l.name, "to", l.dst, "reason", why)
				o.detach(l.v4)
			}
			l.setWhy(why)
			continue
		}
		if l.v4 != nil {
			continue
		}
		conn, err := o.sham.open(o.vrf, l.shamKey, l.minTTL, o.sham.fromSite)
		if err != nil {
			l.setWhy(err.Error()) // tried again at the next tick
			continue
		}
		i := &ospfIface{cfg: l.ifaceConf(), sham: l, conn: conn, p2p: true, unnum: true, cost: l.conf.cost(), prio: 1, state: "Point-To-Point",
			nbrs: map[netip.Addr]*ospfNbr{}, authSeq: map[uint32]uint32{},
			ifc: &ifaceInfo{Name: l.name, Index: l.index, MTU: shamMTU, Addr: l.src, Prefix: netip.PrefixFrom(l.src, 32), Bits: 32}}
		l.v4 = i
		l.setWhy("")
		o.attach(i, l.area)
		o.dirty = true
		o.log.Info("sham link up", "link", l.name, "to", l.dst, "area", u32ToAddr(l.area), "cost", i.cost)
		go o.recvLoop(o.ctx, i)
	}
}

// viaSham reports whether a route's best paths include a sham link. One as good as a path
// through the site wins, so that a route is either OSPF's or the VPN's.
func viaSham(nhs []ospfNH) bool {
	return slices.ContainsFunc(nhs, func(n ospfNH) bool { return n.ifc != nil && n.ifc.sham != nil && n.addr.IsValid() })
}

// usable reports whether traffic can follow these next hops: a path in the kernel, or a
// sham link.
func usable(nhs []ospfNH) bool { return viaSham(nhs) || len(nhPaths(nhs)) > 0 }

func (o *OSPF) shamStatus(st *OSPFStatus) {
	for _, l := range o.sham.links {
		i := l.v4
		if i == nil {
			i = &ospfIface{cfg: l.ifaceConf(), ar: o.areaFor(l.area)}
		}
		s := l.status()
		s.Hello, s.Dead, s.Auth = o.helloFor(i).String(), o.deadFor(i).String(), ospfAuthText(i.auth(), time.Now().UTC())
		for _, n := range i.nbrs {
			s.Neighbor, s.State = u32ToAddr(n.rid).String(), nbrStateNames[n.state]
		}
		st.ShamLinks = append(st.ShamLinks, s)
	}
	st.ShamRoutes = o.sham.routes(o.mrib)
}

func (c *cliCtx) showOSPFShamLinks() error {
	var st OSPFStatus
	if err := c.get("/api/ospf", &st); err != nil {
		return err
	}
	writeShamLinks(c.out, st.ShamLinks, st.ShamRoutes)
	return nil
}
