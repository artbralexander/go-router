package main

// The SRv6 runtime: which SIDs this router has, and keeping the kernel in step.
//
// What the kernel holds:
//
//	table 1000320                      the local SIDs, "seg6local" routes
//	ip -6 rule pref 960 iif IF         that table, for packets from interfaces of the domain
//	device srv6 (ip6tnl external)      encapsulation: VPN routes in the VRFs point at it
//	nftables inet bgprouter_srv6       the border (srv6_guard.go)
//	net.vrf.strict_mode=1              one VRF per table, which End.DT4 and End.DT46 need
//
// The order is always the guard first: without it nothing else is set up, and it is the
// last to go. One goroutine compares what should be there with what is there and writes the
// difference, on every change and every few seconds, since the kernel drops routes with
// their devices. Others learn of the result through state(): BGP advertises a SID only
// once the kernel has it.
//
// The locators themselves are "unreachable" routes of the main table (protocol "srv6"), so
// that a packet to a SID that does not exist is not sent back to where a default route
// points, and so that routing protocols can announce them.

import (
	"context"
	"fmt"
	"log/slog"
	"maps"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"sync/atomic"
	"time"
)

const (
	srv6Table    = 1000320
	srv6RulePref = 960
	srv6Device   = "srv6"
	srv6Proto    = "srv6"
	srv6Overhead = 40
	srv6Every    = 5 * time.Second
)

// srv6SID is a local SID.
type srv6SID struct {
	SID      netip.Addr   `json:"sid"`
	Match    netip.Prefix `json:"match"` // the destinations that select it
	Behavior uint16       `json:"behavior"`
	Name     string       `json:"behavior_name"`
	Locator  string       `json:"locator"`
	Owner    string       `json:"owner"`
	VRF      string       `json:"vrf,omitempty"`
	Iface    string       `json:"interface,omitempty"`
	Neighbor netip.Addr   `json:"neighbor,omitzero"`
	Level    int          `json:"-"`
	Block    int          `json:"block_len"`
	Node     int          `json:"node_len"`
	Func     int          `json:"func_len"`
	Arg      int          `json:"arg_len"`
	ArgVal   uint32       `json:"argument,omitempty"`  // of an ethernet segment (End.DT2M)
	Policy   string       `json:"policy,omitempty"`    // a binding SID (srv6_policy.go)
	Algo     uint8        `json:"algorithm,omitempty"` // the flexible algorithm of its locator

	Installed bool   `json:"installed"`
	Why       string `json:"reason,omitempty"` // why it is not
	Packets   uint64 `json:"packets"`
	Bytes     uint64 `json:"bytes"`
	Errors    uint64 `json:"errors"`

	table uint32
	lists string // the segment lists of a policy
}

func (s srv6SID) service() srv6Service {
	return srv6Service{SID: s.SID, Behavior: s.Behavior, Block: s.Block, Node: s.Node, Func: s.Func, Arg: s.Arg}
}

// srv6Adj is an adjacency that wants an End.X SID.
type srv6Adj struct {
	Iface    string
	Neighbor netip.Addr // link-local
	Key      string     // names the neighbor, stable across restarts (its system ID)
}

// srv6L2 is a SID of a layer 2 service (evpn_srv6.go): the frames come out of a device.
type srv6L2 struct {
	Loc, Owner string
	Behavior   uint16
	Iface      string
	ArgLen     int
	Arg        uint32 // not 0: the SID with this argument, of the SID the same owner has
}

// srv6VRFWant is a VRF with a locator per address family ("" is none).
type srv6VRFWant struct {
	Name     string
	Table    uint32
	IP4, IP6 string
}

// srv6Want is what the configuration asks for.
type srv6Want struct {
	Locators []srv6Loc
	Source   netip.Addr
	Domain   []string
	VRFPorts []string // the VRF devices and their interfaces
	Ports    []string // the interfaces alone
	VRFs     []srv6VRFWant
	Notes    []string // lines that have no effect
	Links    flexLinks
}

// srv6WantOf reads it from a configuration.
func srv6WantOf(c *Config) srv6Want {
	w := srv6Want{Locators: c.srv6Locators(), Source: c.srv6Source(), Domain: c.srv6Domain(), Links: c.flexLinks()}
	for i := range c.VRFs {
		v := &c.VRFs[i]
		w.VRFPorts = append(w.VRFPorts, v.Name)
		if v.ISIS != nil && len(v.ISIS.SRv6Locators) > 0 {
			w.Notes = append(w.Notes, "router isis in vrf "+v.Name+": locators are announced by the default instance only")
		}
		if v.BGP == nil {
			continue
		}
		if a, b := v.BGP.SRv6["ipv4"].Locator, v.BGP.SRv6["ipv6"].Locator; a != "" || b != "" {
			w.VRFs = append(w.VRFs, srv6VRFWant{Name: v.Name, Table: v.tableID(), IP4: a, IP6: b})
		}
	}
	w.Notes = append(w.Notes, c.srv6OSPF6Notes()...) // srv6_ospf6.go
	if c.srMPLS() == nil {                           // else "show segment-routing mpls state" says so
		w.Notes = append(w.Notes, c.flexUnmapped()...)
	}
	for _, i := range c.Interfaces {
		if i.VRF != "" {
			w.VRFPorts = append(w.VRFPorts, i.Name)
			if i.SRv6 {
				w.Notes = append(w.Notes, fmt.Sprintf("interface %s is in vrf %s: it cannot belong to the SR domain", i.Name, i.VRF))
			}
		}
	}
	for _, p := range c.PPPoE {
		if p.VRF != "" {
			w.VRFPorts = append(w.VRFPorts, p.Device)
		}
	}
	slices.Sort(w.VRFPorts)
	w.VRFPorts = slices.Compact(w.VRFPorts)
	for _, n := range w.VRFPorts {
		if !slices.ContainsFunc(c.VRFs, func(v VRFConfig) bool { return v.Name == n }) {
			w.Ports = append(w.Ports, n)
		}
	}
	return w
}

type srv6Link struct {
	Index, MTU int
	Up         bool
}

// srv6Route is a route of the SID table.
type srv6Route struct {
	Dst     netip.Prefix
	Oif     int
	Gateway netip.Addr // an adjacency's address (srv6NeighMsg), else a SID
	Act     srv6Action
}

// srv6Dataplane is the kernel, or a test's.
type srv6Dataplane interface {
	Guard(script string) error
	Device(mtu int) (ifindex int, err error)
	StrictMode(on bool) error
	PathMTU(to []netip.Prefix) int                 // srv6_mtu.go
	TooBig(ports []string, devs map[int]int) error // srv6_mtu.go: devices with their MTUs; no ports: none any more
	Links() map[string]srv6Link
	// Routes are the destinations in the SID table with their counters.
	Routes() (map[netip.Prefix][3]uint64, error)
	SetRoute(r srv6Route) error
	DelRoute(p netip.Prefix) error
	Rules() ([]string, error)
	SetRule(iface string, on bool) error
	RemoveDevice() error
	Close() error
}

// srv6State is the result others read. It is never changed in place.
type srv6State struct {
	Ready    bool   // encapsulation works
	Why      string // why it does not
	Ifindex  int    // device srv6
	MTU      int
	PathMTU  int // learned on the way to SIDs; 0 when it does not limit the MTU
	Source   netip.Addr
	Domain   map[int]string // interfaces of the domain by index
	Locators []srv6Loc
	SIDs     []srv6SID
	Border   []netip.Prefix
	Problems []string
	Links    flexLinks // for flexible algorithms without segment routing with MPLS

	Policies      map[srteKey]srv6PolicyState // that routes may use (srv6_policy.go)
	PolicyIfindex int                         // device srv6pol
	PolicyMTU     int
	PolicyWhy     string // why there can be none
}

// service is the SID of a VRF for one address family.
func (st *srv6State) service(vrf string, v6 bool) (srv6Service, bool) {
	if st == nil {
		return srv6Service{}, false
	}
	for _, s := range st.SIDs {
		if s.Installed && s.VRF == vrf && sidFor(s.Behavior, v6) {
			return s.service(), true
		}
	}
	return srv6Service{}, false
}

type srv6Node struct {
	dp    srv6Dataplane
	alloc *srv6Alloc
	log   *slog.Logger

	mu      sync.Mutex
	want    srv6Want
	adjs    map[string][]srv6Adj                 // by who has them ("isis", "ospf6")
	adjLoc  map[string][]string                  // the locators they get SIDs in
	l2      map[string][]srv6L2                  // layer 2 services, by who has them
	remote  map[string]map[netip.Prefix]struct{} // SIDs elsewhere in the domain, by who knows them
	subs    map[int]func()
	nsub    int
	stopped bool

	pols    []srv6PolicyWant           // srv6_policy.go
	polTold bool                       // SR.Run has said something
	polHeld map[srteKey]srv6PolicyWant // of the previous process
	polIGPs []string                   // the IGPs it had the domain from
	polBack time.Time                  // since when all of them are back
	topo    map[string][]srv6TopoNode  // srte_srv6.go
	onTopo  func()                     // topo has changed; must not block

	kick chan struct{}
	st   atomic.Pointer[srv6State]

	// owned by the goroutine
	guard   string
	strict  bool
	written map[netip.Prefix]srv6Route
	owners  map[srv6AllocKey]bool
	noted   map[string]bool
	pmtu    int // srv6_mtu.go
	pmtuAt  time.Time
	now     func() time.Time

	openPolicies func() (srv6PolicyDP, error)
	pdp          srv6PolicyDP // while there are policies
	polIDs       map[srteKey]*srv6PolEntry
	polNow       []srv6PolicyWant // as the last pass had them
	polBind      bool             // the source address of binding SIDs is set
	polLeft      bool             // an earlier process may have left the device
	onPolicies   func()           // the policies that routes may use have changed

	restart  time.Time // when what the previous process knew is forgotten (srv6_gr.go)
	handover string    // file for the next process
	handed   []byte    // what is in it
}

func newSRv6(dp srv6Dataplane, alloc *srv6Alloc) *srv6Node {
	return &srv6Node{dp: dp, alloc: alloc, log: slog.With("proto", "srv6"), kick: make(chan struct{}, 1),
		l2: map[string][]srv6L2{}, adjs: map[string][]srv6Adj{}, adjLoc: map[string][]string{}, remote: map[string]map[netip.Prefix]struct{}{},
		subs: map[int]func(){}, written: map[netip.Prefix]srv6Route{}, owners: map[srv6AllocKey]bool{}, noted: map[string]bool{}, now: time.Now,
		topo: map[string][]srv6TopoNode{}, polHeld: map[srteKey]srv6PolicyWant{}, polIDs: map[srteKey]*srv6PolEntry{}, openPolicies: openSRv6PolicyDP}
}

func (s *srv6Node) wake() {
	select {
	case s.kick <- struct{}{}:
	default:
	}
}

// state is what is in place now; nil without SRv6.
func (s *srv6Node) state() *srv6State {
	if s == nil {
		return nil
	}
	return s.st.Load()
}

func (s *srv6Node) configure(w srv6Want) {
	s.mu.Lock()
	s.want = w
	s.mu.Unlock()
	s.wake()
}

// setAdjacencies replaces the adjacencies of one protocol, which get an End.X SID in each
// of the locators. It never blocks on the kernel.
func (s *srv6Node) setAdjacencies(who string, locators []string, l []srv6Adj) {
	if s == nil || grExiting.Load() { // the neighbors go on using the SIDs (srv6_gr.go)
		return
	}
	s.mu.Lock()
	same := slices.Equal(s.adjs[who], l) && slices.Equal(s.adjLoc[who], locators)
	s.adjs[who], s.adjLoc[who] = slices.Clone(l), slices.Clone(locators)
	s.mu.Unlock()
	if !same {
		s.wake()
	}
}

// setL2 replaces the SIDs of layer 2 services that who has. It never blocks on the kernel.
func (s *srv6Node) setL2(who string, l []srv6L2) {
	if s == nil || grExiting.Load() {
		return
	}
	s.mu.Lock()
	same := slices.Equal(s.l2[who], l)
	s.l2[who] = l
	s.mu.Unlock()
	if !same {
		s.wake()
	}
}

// srv6RemoteMax limits what one protocol can add to the border.
const srv6RemoteMax = 16384

// setRemote replaces the prefixes of SIDs elsewhere in the domain that who knows of.
func (s *srv6Node) setRemote(who string, ps []netip.Prefix) {
	if s == nil || grExiting.Load() { // kept routes need the border (srv6_gr.go)
		return
	}
	m := map[netip.Prefix]struct{}{}
	for _, p := range ps {
		// A prefix so short is no locator: it would cut the outside off from half the net.
		if p.Bits() >= 16 && sidAddr(p.Addr()) && len(m) < srv6RemoteMax {
			m[p.Masked()] = struct{}{}
		}
	}
	s.mu.Lock()
	same := maps.Equal(s.remote[who], m)
	s.remote[who] = m
	s.mu.Unlock()
	if !same {
		s.wake()
	}
}

// subscribe calls f after every change of the state, from the runtime's goroutine.
func (s *srv6Node) subscribe(f func()) (cancel func()) {
	if s == nil {
		return func() {}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.nsub++
	id := s.nsub
	s.subs[id] = f
	return func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		delete(s.subs, id)
	}
}

func (s *srv6Node) Run(ctx context.Context) error {
	t := time.NewTicker(srv6Every)
	defer t.Stop()
	for {
		s.sync()
		s.saveHandover()
		select {
		case <-ctx.Done():
			return nil
		case <-s.kick:
		case <-t.C:
		}
	}
}

// plan works out the local SIDs.
func (s *srv6Node) plan(w srv6Want, adjs map[string][]srv6Adj, adjLoc map[string][]string, l2 map[string][]srv6L2, pols []srv6PolicyWant) (out []srv6SID, problems []string) {
	owners := map[srv6AllocKey]bool{}
	missing := map[string]bool{}
	loc := func(name, who string) (srv6Loc, bool) {
		l, ok := srv6FindLoc(w.Locators, name)
		if !ok && !missing[name+who] {
			missing[name+who] = true
			problems = append(problems, fmt.Sprintf("%s: locator %s is not defined or has no prefix", who, name))
		}
		return l, ok
	}
	add := func(l srv6Loc, owner string, behavior uint16, x srv6SID) {
		var a netip.Addr
		if owner == "end" {
			a, behavior = l.end()
		} else if x.SID.IsValid() { // set by hand
			a = x.SID
		} else {
			var err error
			if a, err = s.alloc.get(l, owner); err != nil {
				problems = append(problems, err.Error())
				return
			}
			owners[srv6AllocKey{l.Name, owner}] = true
			behavior = l.behavior(behavior)
		}
		x.SID, x.Behavior, x.Name, x.Locator, x.Owner = a, behavior, sidBehaviorName(behavior), l.Name, owner
		x.Block, x.Node, x.Func, x.Algo = l.Block, l.Node, l.Func, l.Algo
		x.Match = netip.PrefixFrom(a, 128)
		switch behavior { // the rest of a micro-SID address is the way on
		case sidUN:
			x.Match, x.Func = l.Prefix, 0
		case sidUA:
			x.Match, _ = a.Prefix(l.Prefix.Bits() + l.Func)
		}
		if x.ArgVal != 0 {
			x.SID = sidPutBits(a, l.Prefix.Bits()+l.Func, x.Arg, x.ArgVal)
			x.Match = netip.PrefixFrom(x.SID, 128)
		}
		out = append(out, x)
	}
	for _, l := range w.Locators {
		add(l, "end", sidEnd, srv6SID{})
	}
	for _, v := range w.VRFs {
		l4, ok4 := srv6Loc{}, false
		if v.IP4 != "" {
			l4, ok4 = loc(v.IP4, "vrf "+v.Name)
		}
		l6, ok6 := srv6Loc{}, false
		if v.IP6 != "" {
			l6, ok6 = loc(v.IP6, "vrf "+v.Name)
		}
		x := srv6SID{VRF: v.Name, table: v.Table}
		if ok4 && ok6 && l4.Name == l6.Name {
			add(l4, "vrf:"+v.Name, sidEndDT46, x)
			continue
		}
		if ok4 {
			add(l4, "vrf:"+v.Name+":ipv4", sidEndDT4, x)
		}
		if ok6 {
			add(l6, "vrf:"+v.Name+":ipv6", sidEndDT6, x)
		}
	}
	for _, who := range sortedKeys(adjs) {
		for _, name := range adjLoc[who] {
			l, ok := loc(name, who)
			if !ok {
				continue
			}
			for _, a := range adjs[who] {
				if !slices.Contains(w.Domain, a.Iface) {
					continue // End.X would send packets of the domain out of it
				}
				add(l, "adj:"+a.Iface+":"+a.Key, sidEndX, srv6SID{Iface: a.Iface, Neighbor: a.Neighbor})
			}
		}
	}
	for _, who := range sortedKeys(l2) {
		for _, x := range l2[who] {
			if l, ok := loc(x.Loc, who); ok {
				add(l, x.Owner, x.Behavior, srv6SID{Iface: x.Iface, Arg: x.ArgLen, ArgVal: x.Arg})
			}
		}
	}
	s.bindingSIDs(pols, loc, w.Locators, add)
	for k := range s.owners {
		if !owners[k] {
			s.alloc.release(k.loc, k.owner)
		}
	}
	s.owners = owners
	return out, problems
}

// endXVia is the made-up address of an adjacency (srv6NeighMsg): the SID with its lowest
// bit set, which no function or argument of ours uses.
func (s srv6SID) endXVia() netip.Addr { return sidPutBits(s.SID, 127, 1, 1) }

// routes are the kernel routes of a SID.
func (s srv6SID) routes(links map[string]srv6Link, dev int) ([]srv6Route, error) {
	r := srv6Route{Dst: s.Match, Oif: dev}
	switch s.Behavior {
	case sidEnd:
		r.Act.Action = seg6ActEnd
	case sidUN:
		r.Act = srv6Action{Action: seg6ActEnd, Block: s.Block, NodeFn: s.Node}
	case sidEndX, sidUA:
		l, ok := links[s.Iface]
		if !ok || !l.Up {
			return nil, fmt.Errorf("interface %s is down", s.Iface)
		}
		r.Oif = l.Index
		r.Act = srv6Action{Action: seg6ActEndX, NextHop: s.endXVia()}
		if s.Behavior == sidUA {
			r.Act.Block, r.Act.NodeFn = s.Block, s.Node+s.Func
		}
		return []srv6Route{{Dst: netip.PrefixFrom(s.endXVia(), 128), Oif: l.Index, Gateway: s.Neighbor}, r}, nil
	case sidEndB6:
		r.Act = srv6Action{Action: seg6ActEndB6Encap, Lists: s.lists}
	case sidEndDX2, sidEndDT2U, sidEndDT2M, sidUDX2, sidUDT2U, sidUDT2M:
		// Out of a device whose other end is the bridge or the customer's port. One that is
		// down drops the frames.
		l, ok := links[s.Iface]
		if !ok {
			return nil, fmt.Errorf("device %s does not exist", s.Iface)
		}
		r.Act = srv6Action{Action: seg6ActEndDX2, OutIf: l.Index}
	default:
		l, ok := links[s.VRF]
		if !ok || !l.Up {
			return nil, fmt.Errorf("the device of vrf %s is not up", s.VRF)
		}
		// through the VRF's device, so that the kernel drops the route with it: the SID
		// remembers the device by its index
		r.Oif, r.Act.VRFTable = l.Index, s.table
		switch s.Behavior {
		case sidEndDT4, sidUDT4:
			r.Act.Action = seg6ActEndDT4
		case sidEndDT6, sidUDT6:
			r.Act.Action = seg6ActEndDT6
		default:
			r.Act.Action = seg6ActEndDT46
		}
	}
	return []srv6Route{r}, nil
}

// sync brings the kernel in line and publishes the result.
func (s *srv6Node) sync() {
	s.mu.Lock()
	if s.stopped {
		s.mu.Unlock()
		return
	}
	s.endRestart()
	w := s.want
	adjs, adjLoc, l2 := maps.Clone(s.adjs), maps.Clone(s.adjLoc), maps.Clone(s.l2)
	pols := s.policiesNow()
	var border []netip.Prefix
	for _, m := range s.remote {
		border = slices.AppendSeq(border, maps.Keys(m))
	}
	s.mu.Unlock()

	links := s.dp.Links()
	st := &srv6State{Source: w.Source, Locators: w.Locators, Domain: map[int]string{}, Links: w.Links}
	st.SIDs, st.Problems = s.plan(w, adjs, adjLoc, l2, pols)
	st.Problems = append(slices.Clone(w.Notes), st.Problems...)
	mtu := 0
	for _, n := range w.Domain {
		if l, ok := links[n]; ok {
			st.Domain[l.Index] = n
			if l.Up && (mtu == 0 || l.MTU < mtu) {
				mtu = l.MTU
			}
		}
	}
	if mtu == 0 {
		mtu = ethMTU
	}
	for _, l := range w.Locators {
		border = append(border, l.Prefix)
		if l.Explicit {
			if p, err := l.Prefix.Addr().Prefix(l.Block); err == nil && l.Block >= 16 {
				border = append(border, p)
			}
		}
	}
	for _, p := range pols {
		for _, l := range p.Lists {
			for _, a := range l.Segs {
				border = append(border, netip.PrefixFrom(a, 128))
			}
		}
	}
	st.Border = coverPrefixes(border)
	if p := s.pathMTU(st.Border); p > 0 && p < mtu {
		mtu, st.PathMTU = p, p
	}
	st.MTU = max(mtu-srv6Overhead, ip6MinMTU)
	s.apply(w, st, links, pols, mtu)
	s.publish(st)
}

func (s *srv6Node) apply(w srv6Want, st *srv6State, links map[string]srv6Link, pols []srv6PolicyWant, mtu int) {
	fail := func(what string, err error) {
		st.Why = fmt.Sprintf("%s: %v", what, err)
		st.Problems = append(st.Problems, st.Why)
		for i := range st.SIDs {
			if !st.SIDs[i].Installed && st.SIDs[i].Why == "" {
				st.SIDs[i].Why = what
			}
		}
	}
	domain := w.Domain
	if s.usesPolicies(pols) {
		// the packets the policies' device has given their headers arrive on it
		domain = append(slices.Clone(domain), srv6PolicyDevice)
	}
	script := srv6Border{Domain: domain, VRFPorts: w.VRFPorts, SIDs: st.Border}.script()
	if script != s.guard {
		if err := s.dp.Guard(script); err != nil {
			// The old table, if there is one, does not know the new interfaces or SIDs:
			// add nothing. Without any, take the way in away.
			fail("the border of the SR domain (nftables)", err)
			if s.guard == "" {
				s.closeSIDs(nil)
			} else {
				s.closeSIDs(domain)
			}
			return
		}
		s.guard = script
	}
	dev, err := s.dp.Device(st.MTU)
	if err != nil {
		fail("device "+srv6Device, err)
		return
	}
	st.Ifindex = dev
	needStrict := slices.ContainsFunc(st.SIDs, func(x srv6SID) bool { return x.VRF != "" })
	if needStrict != s.strict {
		if err := s.dp.StrictMode(needStrict); err != nil {
			st.Problems = append(st.Problems, fmt.Sprintf("net.vrf.strict_mode: %v", err))
		} else {
			s.strict = needStrict
		}
	}
	have, err := s.dp.Routes()
	if err != nil {
		fail("reading the SID table", err)
		return
	}
	want := map[netip.Prefix]bool{}
	for i := range st.SIDs {
		x := &st.SIDs[i]
		rs, err := x.routes(links, dev)
		for _, r := range rs {
			want[r.Dst] = true
			_, there := have[r.Dst]
			if old, ok := s.written[r.Dst]; ok && there && old == r {
				continue
			}
			if err = s.dp.SetRoute(r); err != nil {
				delete(s.written, r.Dst)
				break
			}
			s.written[r.Dst] = r
		}
		if err != nil {
			x.Why = err.Error()
			continue
		}
		x.Installed = true
		c := have[x.Match]
		x.Packets, x.Bytes, x.Errors = c[0], c[1], c[2]
	}
	for p := range have {
		if !want[p] {
			if err := s.dp.DelRoute(p); err != nil {
				st.Problems = append(st.Problems, fmt.Sprintf("SID %s is not removed: %v", p, err))
			}
			delete(s.written, p)
		}
	}
	rules, err := s.dp.Rules()
	if err != nil {
		fail("reading the ip rules", err)
		return
	}
	for _, n := range rules {
		if !slices.Contains(domain, n) {
			if err := s.dp.SetRule(n, false); err != nil {
				st.Problems = append(st.Problems, fmt.Sprintf("interface %s still accepts SIDs: %v", n, err))
			}
		}
	}
	for _, n := range domain {
		if !slices.Contains(rules, n) {
			if err := s.dp.SetRule(n, true); err != nil {
				st.Problems = append(st.Problems, fmt.Sprintf("interface %s does not accept SIDs: %v", n, err))
			}
		}
	}
	switch {
	case !w.Source.IsValid():
		st.Why = "no source address: configure \"encapsulation source-address\" or an IPv6 address on a loopback interface"
		st.Problems = append(st.Problems, st.Why)
	case len(w.Domain) == 0:
		st.Why = "no interface is in the SR domain (\"segment-routing srv6\" on the interface)"
		st.Problems = append(st.Problems, st.Why)
	default:
		st.Ready = true
		s.syncPolicies(st, pols, mtu)
	}
	var ports []string
	if st.Ready {
		ports = w.Ports
	}
	devs := map[int]int{dev: st.MTU}
	if st.PolicyIfindex != 0 {
		devs[st.PolicyIfindex] = st.PolicyMTU
	}
	if err := s.dp.TooBig(ports, devs); err != nil {
		st.Problems = append(st.Problems, fmt.Sprintf("IPv6 senders are not told about packets that are too big: %v", err))
	}
}

// closeSIDs takes the rules away, but for the interfaces in keep: no packet finds a SID.
func (s *srv6Node) closeSIDs(keep []string) {
	rules, err := s.dp.Rules()
	if err != nil {
		return
	}
	for _, n := range rules {
		if slices.Contains(keep, n) {
			continue
		}
		if err := s.dp.SetRule(n, false); err != nil {
			s.log.Error("an interface still accepts SIDs", "interface", n, "err", err)
		}
	}
}

// publish stores the state and tells the others if something they use has changed.
func (s *srv6Node) publish(st *srv6State) {
	old := s.st.Swap(st)
	now := map[string]bool{}
	for _, p := range st.Problems {
		if now[p] = true; !s.noted[p] {
			s.log.Warn("srv6: " + p)
		}
	}
	s.noted = now
	if s.onPolicies != nil && !st.samePolicies(old) {
		defer s.onPolicies()
	}
	if old != nil && st.samePolicies(old) && old.PolicyWhy == st.PolicyWhy && old.Ready == st.Ready && old.Ifindex == st.Ifindex && old.Source == st.Source && maps.Equal(old.Domain, st.Domain) && old.Links.equal(st.Links) &&
		slices.Equal(old.Locators, st.Locators) && slices.EqualFunc(old.SIDs, st.SIDs, func(a, b srv6SID) bool {
		a.Packets, a.Bytes, a.Errors, b.Packets, b.Bytes, b.Errors = 0, 0, 0, 0, 0, 0
		return a == b
	}) {
		return
	}
	s.mu.Lock()
	fs := slices.Collect(maps.Values(s.subs))
	s.mu.Unlock()
	for _, f := range fs {
		f()
	}
}

// stop takes everything back, the way in first and the border last. keep leaves it for the
// next process (a graceful restart).
func (s *srv6Node) stop(keep bool) {
	s.mu.Lock()
	s.stopped = true
	s.mu.Unlock()
	s.st.Store(nil)
	_ = s.dp.TooBig(nil, nil)
	if keep {
		s.saveHandover()
		if s.pdp != nil {
			_ = s.pdp.Close() // the filter on the device keeps the program and the maps
		}
	} else {
		s.closePolicies()
		if s.handover != "" {
			_ = os.Remove(s.handover)
		}
		s.closeSIDs(nil)
		if have, err := s.dp.Routes(); err == nil {
			for p := range have {
				_ = s.dp.DelRoute(p)
			}
		}
		if err := s.dp.RemoveDevice(); err != nil {
			s.log.Warn("the encapsulation device is not removed", "err", err)
		}
		if s.strict {
			if err := s.dp.StrictMode(false); err != nil {
				s.log.Warn("net.vrf.strict_mode is not restored", "err", err)
			}
		}
		if err := s.dp.Guard(srv6GuardClear); err != nil {
			s.log.Warn("the nftables table is not removed", "err", err)
		}
	}
	_ = s.dp.Close()
}

// ---------------------------------------------------------------- unit

// srv6Spec is the part of the configuration the unit depends on.
func srv6Spec(c *Config) any {
	if c.SRv6 == nil {
		return nil
	}
	return srv6WantOf(c)
}

// srv6Unit runs SRv6. Everything changes in place: a new locator must not take the SIDs of
// the others away.
func (r *Router) srv6Unit(deps []string) *unit {
	return &unit{name: "srv6", class: classResource, deps: deps, resync: true, spec: srv6Spec,
		start: func(c *Config) error {
			dp, err := openSRv6Dataplane()
			if err != nil {
				return fmt.Errorf("segment-routing srv6: %w", err)
			}
			path := ""
			if r.cfgPath != "" {
				path = filepath.Join(filepath.Dir(r.cfgPath), "srv6-sids.json")
			}
			s := newSRv6(dp, newSRv6Alloc(path))
			s.configure(srv6WantOf(c))
			s.resume(c.API+".srv6-domain", c)
			s.polLeft = srv6PolicyLeft() != nil
			s.onTopo, s.onPolicies = r.sr.kick, r.mrib.Relabel
			s.sync() // the SIDs are there when BGP and IS-IS start
			s.subscribe(r.srv6Changed)
			r.srv6.Store(s)
			r.sr.srv6.Store(s) // policies (srv6_policy.go)
			r.srv6Locators(nil, s.want.Locators)
			r.srv6Changed()
			r.onStop("srv6", func() {
				r.srv6.Store(nil)
				r.sr.srv6.Store(nil)
				if !grExiting.Load() {
					r.mrib.Relabel() // no route uses a policy any more
				}
				r.srv6Changed() // the VRFs withdraw the SIDs and routes over them
				if !grExiting.Load() {
					r.srv6Locators(s.want.Locators, nil)
				}
				s.stop(grExiting.Load())
			})
			r.launch("srv6", "srv6", s.Run)
			return nil
		},
		update: func(_, c *Config) error {
			s := r.srv6.Load()
			if s == nil {
				return fmt.Errorf("segment-routing srv6 is not running")
			}
			s.mu.Lock()
			old := s.want.Locators
			s.mu.Unlock()
			w := srv6WantOf(c)
			s.configure(w)
			r.srv6Locators(old, w.Locators)
			return nil
		},
		stop: func() { r.stopUnit("srv6") }}
}

// srv6Changed tells those who use SIDs. It runs in the runtime's goroutine, which a
// configuration change may be waiting for: nothing here may take stateMu.
func (r *Router) srv6Changed() {
	if m := r.srv6VRFs.Load(); m != nil {
		m.srv6Follow()
	}
	if s := r.srv6ISIS.Load(); s != nil {
		s.srv6Changed()
	}
	if o := r.srv6OSPF6.Load(); o != nil {
		o.srv6Changed()
	}
	r.srv6EVPN.Load().wake()
	r.sr.kick()
}

// srv6Locators keeps the locators' own routes in the main table.
func (r *Router) srv6Locators(old, now []srv6Loc) {
	if r.mrib == nil {
		return
	}
	for _, l := range old {
		if !slices.ContainsFunc(now, func(x srv6Loc) bool { return x.Prefix == l.Prefix }) {
			r.mrib.Delete(srv6Proto, l.Prefix)
		}
	}
	for _, l := range now {
		r.mrib.Set(&Route{Prefix: l.Prefix, Proto: srv6Proto, Distance: 1, Type: "unreachable"})
	}
}
