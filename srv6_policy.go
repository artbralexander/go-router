package main

// Policies over SRv6 in the runtime (srv6.go): the device "srv6pol", what its program knows
// (srv6_policy_bpf.go), the binding SIDs, and which routes may use a policy.
//
// SR.Run decides which segment lists a policy has now (srte_srv6.go) and hands them over
// with setPolicies. The runtime's goroutine gives each policy a number, writes its lists
// into the program's map and publishes the numbers in srv6State. Routes point at the device
// with the number, and are written by the RIBs like any others: srv6_vrf.go for VPN routes,
// rib_resolve.go for those of the default table. So a policy that changes its path is one
// write to the map and no route changes. When it goes down, its number leads to the service
// SIDs without segments until the routes have changed, and is forgotten later.

import (
	"cmp"
	"encoding/binary"
	"fmt"
	"maps"
	"net/netip"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"time"
)

const (
	// srv6PolicyLinger is how long the number of a policy that is down still leads to the
	// service SIDs: the routes that have it are being written again.
	srv6PolicyLinger = time.Minute
	// srv6PolicyHold is how long a policy of the previous process counts that nobody has
	// told this one about: BGP learns its policies again after a restart.
	srv6PolicyHold = 5 * time.Minute
	// srv6PolicySettle is how long after the last IGP has come back a policy of the previous
	// process stays that looks down now: the IGP tells of the routers first, then its routes
	// reach the RIB, then SR.Run computes.
	srv6PolicySettle = 10 * time.Second
)

// srv6PolicyWant is a policy as SR.Run hands it over.
type srv6PolicyWant struct {
	srteKey
	Name  string      `json:"name,omitempty"`
	Lists []srv6Encap `json:"lists,omitempty"` // none: it is down
	Plain bool        `json:"plain,omitempty"` // for packets without a service SID too
	Bind  srte6Bind   `json:"bind"`
	Off   bool        `json:"-"` // shut down
}

// srv6PolicyState is a policy as the kernel has it.
type srv6PolicyState struct {
	ID    uint32
	Plain bool
	Count [3]uint64 // packets, octets, dropped
}

// srv6PolEntry is a number that is in use.
type srv6PolEntry struct {
	id             uint32
	service, plain []byte
	gone           time.Time
}

// srv6PolicyOwner names a policy's binding SID in the allocator.
func srv6PolicyOwner(k srteKey) string { return fmt.Sprintf("policy:%d:%s", k.Color, k.Endpoint) }

// choose tries a candidate path of a policy over SRv6: what the loop of srteCompute does for
// one of labels.
func (w *srv6PolicyWant) choose(n *srte6Net, p *srtePolicyIn, c *srteCand, cs *SRCandidateStatus, s *SRPolicyStatus, why string, taken map[netip.Addr]srteKey) {
	w.Off = p.Down != ""
	if n == nil {
		return
	}
	var r *srte6Result
	if r, cs.Lists, cs.Problem = n.evaluate(p.Endpoint, c); r == nil || why != "" {
		return
	}
	if s.Up {
		cs.Valid = true
		return
	}
	b := c.Bind6
	if !b.wanted() && c.Origin == srteFromConfig {
		b = p.Want6
	}
	if b.wanted() {
		var bad string
		if b, bad = n.bind(p.srteKey, b, taken); bad == "" && r.Plain != "" {
			// what comes with it is wrapped whole, and has to get out again at the end
			bad = "no binding SID: " + r.Plain
		}
		if bad != "" && c.NeedID {
			cs.Problem = bad + ", and the path must not be used without it"
			return
		}
		if s.BindingProblem = bad; bad == "" {
			w.Bind = b
		}
	}
	if p.WantID != 0 && !b.wanted() {
		s.BindingProblem = "binding-sid mpls: the policy is one of SRv6"
	}
	s.Up, cs.Valid, cs.Active = true, true, true
	w.Lists, w.Plain = r.Lists, r.Plain == ""
	s.SRv6 = &SRv6PolicyStatus{Plain: r.Plain}
	for _, l := range r.Lists {
		s.SRv6.Lists = append(s.SRv6.Lists, SRSegmentListStatus{Weight: l.Weight, SIDs: l.Segs})
	}
}

// srv6PolicyHeld is a policy for the next process.
type srv6PolicyHeld struct {
	srv6PolicyWant
	ID uint32 `json:"id"`
}

func (s *srv6Node) policiesHeld() (out []srv6PolicyHeld) {
	for _, p := range s.polNow {
		if e := s.polIDs[p.srteKey]; e != nil && len(p.Lists) > 0 {
			out = append(out, srv6PolicyHeld{p, e.id})
		}
	}
	return out
}

// resumePolicies takes over the policies of the previous process, so that its routes, which
// have the numbers, go on working. Caller holds mu.
func (s *srv6Node) resumePolicies(ps []srv6PolicyHeld, igps []string) {
	s.polIGPs = igps
	used := map[uint32]bool{}
	for _, p := range ps {
		if p.ID == 0 || p.ID >= srv6PolEntries/2 || used[p.ID] || len(p.Lists) == 0 {
			continue
		}
		used[p.ID] = true
		s.polHeld[p.srteKey] = p.srv6PolicyWant
		s.polIDs[p.srteKey] = &srv6PolEntry{id: p.ID}
	}
}

// setPolicies takes the policies. It never blocks on the kernel.
func (s *srv6Node) setPolicies(ps []srv6PolicyWant) {
	if s == nil || grExiting.Load() { // the kept routes go on using them (srv6_gr.go)
		return
	}
	s.mu.Lock()
	same := s.polTold && reflect.DeepEqual(s.pols, ps)
	s.pols, s.polTold = ps, true
	s.mu.Unlock()
	if !same {
		s.wake()
	}
}

// policiesNow are the policies to work with: those of SR.Run, and those of the previous
// process while nothing better is known. Caller holds mu.
func (s *srv6Node) policiesNow() []srv6PolicyWant {
	out := slices.Clone(s.pols)
	now := s.now()
	for k, h := range s.polHeld {
		i := slices.IndexFunc(out, func(p srv6PolicyWant) bool { return p.srteKey == k })
		switch {
		case i >= 0 && (len(out[i].Lists) > 0 || out[i].Off || s.igpsBack()),
			i < 0 && s.polTold && now.After(s.restart.Add(srv6PolicyHold-srv6RestartHold)):
			delete(s.polHeld, k)
		case i >= 0:
			out[i] = h
		default:
			out = append(out, h)
		}
	}
	slices.SortFunc(out, func(a, b srv6PolicyWant) int { return a.srteKey.compare(b.srteKey) })
	return out
}

// igpsBack reports whether every IGP that described the domain to the previous process has
// done so again, and what follows from it has had its time. Caller holds mu.
func (s *srv6Node) igpsBack() bool {
	for _, who := range s.polIGPs {
		if _, ok := s.topo[who]; !ok {
			s.polBack = time.Time{}
			return false
		}
	}
	if s.polBack.IsZero() {
		s.polBack = s.now()
	}
	return s.now().Sub(s.polBack) >= srv6PolicySettle
}

// bindingSIDs adds the policies' binding SIDs to the plan.
func (s *srv6Node) bindingSIDs(ps []srv6PolicyWant, loc func(name, who string) (srv6Loc, bool), locs []srv6Loc, add func(l srv6Loc, owner string, behavior uint16, x srv6SID)) {
	for _, p := range ps {
		if len(p.Lists) == 0 || !p.Bind.wanted() {
			continue
		}
		x := srv6SID{Policy: cmp.Or(p.Name, srv6PolicyOwner(p.srteKey)), lists: srv6ListsText(p.Lists)}
		if p.Bind.SID.IsValid() {
			i := slices.IndexFunc(locs, func(l srv6Loc) bool { return l.Prefix.Contains(p.Bind.SID) })
			if i >= 0 {
				x.SID = p.Bind.SID
				add(locs[i], srv6PolicyOwner(p.srteKey), sidEndB6, x)
			}
		} else if l, ok := loc(p.Bind.Locator, "policy "+p.Name); ok {
			add(l, srv6PolicyOwner(p.srteKey), sidEndB6, x)
		}
	}
}

// srv6ListsText keeps segment lists in a form that == compares.
func srv6ListsText(ls []srv6Encap) string {
	var out []string
	for _, l := range ls {
		t := strconv.Itoa(int(l.Weight))
		for _, a := range l.Segs {
			t += " " + a.String()
		}
		out = append(out, t)
	}
	return strings.Join(out, ";")
}

func srv6ListsOf(text string) (out []srv6Encap) {
	for _, t := range strings.Split(text, ";") {
		f := strings.Fields(t)
		if len(f) < 2 {
			continue
		}
		w, _ := strconv.Atoi(f[0])
		l := srv6Encap{Weight: uint32(w)}
		for _, a := range f[1:] {
			if a, err := netip.ParseAddr(a); err == nil {
				l.Segs = append(l.Segs, a)
			}
		}
		out = append(out, l)
	}
	return out
}

// seg6B6Attrs are the attributes of the route of a binding SID, after its table: one
// End.B6.Encaps, or a multipath route with one for each segment list. The kernel only makes
// a multipath route of paths with gateways, and its action does not look at them.
func seg6B6Attrs(ls []srv6Encap, oif int) []byte {
	encap := func(b []byte, l srv6Encap) []byte {
		b = rtattr(b, rtaEncapType, binary.NativeEndian.AppendUint16(nil, lwtunnelEncapSeg6Local))
		return rtattr(b, rtaEncap|nlaFNested, seg6LocalEncap(srv6Action{Action: seg6ActEndB6Encap, SRH: string(srhBytes(l.Segs))}))
	}
	if len(ls) == 1 {
		return encap(rtattr(nil, rtaOif, nlU32(uint32(oif))), ls[0])
	}
	most := uint32(1)
	for _, l := range ls {
		most = max(most, l.Weight)
	}
	var hops []byte
	for _, l := range ls {
		w := l.Weight
		if most > 255 {
			w = max(1, uint32(uint64(w)*255/uint64(most)))
		}
		a := encap(rtattr(nil, rtaGateway, srv6GW.AsSlice()), l)
		h := binary.NativeEndian.AppendUint16(nil, uint16(8+len(a)))
		h = append(h, 0, byte(max(w, 1)-1))
		h = binary.NativeEndian.AppendUint32(h, uint32(oif))
		hops = append(append(hops, h...), a...)
	}
	return rtattr(nil, rtaMultipath, hops)
}

// srv6PolicyMTU is the MTU of the policies' device on links with the MTU given.
func srv6PolicyMTU(link int, ps []srv6PolicyWant) int {
	most := 0
	for _, p := range ps {
		for _, l := range p.Lists {
			hdr, _ := srv6PolHeaders(netip.IPv6Unspecified(), l.Segs, true)
			most = max(most, len(hdr))
		}
	}
	return max(link-most, ip6MinMTU)
}

// syncPolicies brings the device and its program in line and fills in the state. link is the
// MTU of the domain.
func (s *srv6Node) syncPolicies(st *srv6State, ps []srv6PolicyWant, link int) {
	fail := func(err error) {
		st.PolicyWhy = fmt.Sprintf("policies over SRv6: %v", err)
		st.Problems = append(st.Problems, st.PolicyWhy)
	}
	s.polNow = ps
	up := slices.DeleteFunc(slices.Clone(ps), func(p srv6PolicyWant) bool { return len(p.Lists) == 0 })
	if len(up) == 0 && len(s.polIDs) == 0 && s.pdp == nil && !s.polLeft {
		return
	}
	if s.pdp == nil {
		dp, err := s.openPolicies()
		if err != nil {
			fail(err)
			return
		}
		s.pdp = dp
	}
	if len(up) == 0 && len(s.polIDs) == 0 {
		s.closePolicies()
		return
	}
	put := func(id uint32, have *[]byte, val []byte) error {
		if slices.Equal(*have, val) {
			return nil
		}
		if val == nil {
			*have = nil
			return s.pdp.Del(id)
		}
		if err := s.pdp.Put(id, val); err != nil {
			return err
		}
		*have = val
		return nil
	}
	now := s.now()
	seen, done := map[srteKey]bool{}, map[srteKey]srv6PolicyState{}
	var bad error
	bind := false
	for _, p := range up {
		seen[p.srteKey] = true
		e := s.polIDs[p.srteKey]
		if e == nil {
			if len(s.polIDs) >= srv6PolEntries/2-1 {
				bad = fmt.Errorf("more than %d of them", srv6PolEntries/2-1)
				continue
			}
			e = &srv6PolEntry{id: s.freePolicyID()}
			s.polIDs[p.srteKey] = e
		}
		e.gone = time.Time{}
		var plain []byte
		if p.Plain {
			plain = srv6PolBytes(st.Source, p.Lists, false)
		}
		err := put(srv6PolKey(e.id, true), &e.service, srv6PolBytes(st.Source, p.Lists, true))
		if err == nil {
			err = put(srv6PolKey(e.id, false), &e.plain, plain)
		}
		if err != nil {
			bad = err
			continue
		}
		c := s.pdp.Stats(srv6PolKey(e.id, true))
		for i, v := range s.pdp.Stats(srv6PolKey(e.id, false)) {
			c[i] += v
		}
		done[p.srteKey] = srv6PolicyState{ID: e.id, Plain: p.Plain, Count: c}
		bind = bind || p.Bind.wanted()
	}
	for k, e := range s.polIDs {
		switch {
		case seen[k]:
		case e.gone.IsZero():
			e.gone = now
			_ = put(srv6PolKey(e.id, true), &e.service, srv6PolBytes(st.Source, []srv6Encap{{Weight: 1}}, true))
			_ = put(srv6PolKey(e.id, false), &e.plain, nil)
		case now.Sub(e.gone) > srv6PolicyLinger:
			_ = put(srv6PolKey(e.id, true), &e.service, nil)
			delete(s.polIDs, k)
		}
	}
	if bad != nil {
		fail(bad)
	}
	st.PolicyMTU = srv6PolicyMTU(link, up)
	idx, err := s.pdp.Device(st.PolicyMTU)
	if err != nil {
		fail(fmt.Errorf("device %s: %w", srv6PolicyDevice, err))
		return
	}
	if bind != s.polBind {
		src := st.Source
		if !bind {
			src = netip.Addr{}
		}
		if err := s.pdp.Source(src); err != nil {
			st.Problems = append(st.Problems, fmt.Sprintf("the source address of packets to a binding SID: %v", err))
		}
		s.polBind = bind
	}
	st.PolicyIfindex, st.Policies = idx, done
}

// usesPolicies reports whether the device of the policies is there or about to be.
func (s *srv6Node) usesPolicies(ps []srv6PolicyWant) bool {
	return s.pdp != nil || slices.ContainsFunc(ps, func(p srv6PolicyWant) bool { return len(p.Lists) > 0 })
}

func (s *srv6Node) freePolicyID() uint32 {
	used := map[uint32]bool{}
	for _, e := range s.polIDs {
		used[e.id] = true
	}
	for id := uint32(1); ; id++ {
		if !used[id] {
			return id
		}
	}
}

// closePolicies removes the device: no policy has been up for a while, or SRv6 stops.
func (s *srv6Node) closePolicies() {
	if s.pdp == nil {
		return
	}
	if s.polBind || s.polLeft {
		_ = s.pdp.Source(netip.Addr{})
	}
	if err := s.pdp.RemoveDevice(); err != nil {
		s.log.Warn("the device of the policies is not removed", "err", err)
	}
	_ = s.pdp.Close()
	s.pdp, s.polLeft, s.polBind = nil, false, false
}

// policy is the path of a route with a colour: through the policy to its next hop, with the
// service SID as the last segment if there is one. ok is false without such a policy.
func (st *srv6State) policy(color uint32, end, service netip.Addr) (h PathNH, ok bool) {
	if st == nil || !st.Ready || color == 0 || len(st.Policies) == 0 {
		return h, false
	}
	p, ok := st.Policies[srteKey{color, end.Unmap()}]
	if !ok || !service.IsValid() && !p.Plain {
		return h, false
	}
	return PathNH{Ifindex: st.PolicyIfindex, SID: service, pol: srv6PolKey(p.ID, service.IsValid())}, true
}

// samePolicies reports whether routes would use the policies of both states alike.
func (st *srv6State) samePolicies(o *srv6State) bool {
	if st == nil || o == nil {
		return st == o || (st == nil || len(st.Policies) == 0) && (o == nil || len(o.Policies) == 0)
	}
	return st.PolicyIfindex == o.PolicyIfindex && maps.EqualFunc(st.Policies, o.Policies, func(a, b srv6PolicyState) bool { return a.ID == b.ID && a.Plain == b.Plain })
}

// ownLocator is the locator of this router that an address is in.
func (st *srv6State) ownLocator(a netip.Addr) (string, bool) {
	for _, l := range st.Locators {
		if l.Prefix.Contains(a) {
			return l.Name, true
		}
	}
	return "", false
}

// srv6PolicyForwardRule is for the forward chain: a packet that has got its headers comes in
// on the device of the policies, and was allowed to go there before it had them. The border
// (srv6_guard.go) and the encapsulation see to it that nothing else does.
const srv6PolicyForwardRule = `iifname "` + srv6PolicyDevice + `" accept comment "srv6: on the way through a policy"`

// ---------------------------------------------------------------- SR's side

// policy6 is the policy over SRv6 for a route to p with a colour (srte_rib.go). Routes to
// the segments themselves never take one: the packets would go round in circles.
func (s *SR) policy6(p netip.Prefix, color uint32, end netip.Addr) (PathNH, bool) {
	h, ok := s.srv6.Load().state().policy(color, end, netip.Addr{})
	if first := s.first6.Load(); ok && first != nil {
		for a := range *first {
			if p.Contains(a) {
				return PathNH{}, false
			}
		}
	}
	return h, ok
}

// srte6On reports whether segment routing policies may exist over SRv6: the unit of segment
// routing then runs without MPLS too.
func (c *Config) srte6On() bool {
	if c.SRv6 == nil {
		return false
	}
	if t := c.srTE(); t != nil && len(t.Policies) > 0 {
		return true
	}
	if c.BGP == nil {
		return false
	}
	has := func(fs []string) bool {
		return slices.Contains(fs, "ipv4-sr-policy") || slices.Contains(fs, "ipv6-sr-policy")
	}
	for _, n := range c.BGP.Neighbors {
		if has(c.BGP.effective(n).Families) {
			return true
		}
	}
	return false
}

// net6 is what the policies need to know of SRv6 now; nil without it. It looks the first
// segments up in the RIB, so the caller must not hold mu.
func (s *SR) net6() *srte6Net {
	node := s.srv6.Load()
	if node == nil {
		s.has6.Store(false)
		return nil
	}
	n := &srte6Net{st: node.state()}
	switch {
	case n.st == nil:
		n.st, n.off = &srv6State{}, "SRv6 is starting"
	case !n.st.Ready:
		n.off = "SRv6: " + n.st.Why
	case n.st.PolicyWhy != "":
		n.off = n.st.PolicyWhy
	}
	s.mu.Lock()
	in := s.policies()
	s.mu.Unlock()
	in = slices.DeleteFunc(in, func(p srtePolicyIn) bool {
		slices.SortStableFunc(p.Cands, func(a, b srteCand) int { return srteBetter(&a, &b) })
		return p.dataplane() != "srv6"
	})
	s.has6.Store(len(in) > 0)
	if len(in) == 0 {
		return n
	}
	n.nodes = node.topology()
	first := map[netip.Addr]string{}
	n.reach = func(a netip.Addr) string { first[a] = ""; return "" }
	for i := range in {
		for j := range in[i].Cands {
			n.evaluate(in[i].Endpoint, &in[i].Cands[j])
		}
	}
	for a := range first {
		first[a] = srv6Reach(s.mrib, n.st, a)
	}
	s.first6.Store(&first)
	n.reach = func(a netip.Addr) string {
		if why, ok := first[a]; ok {
			return why
		}
		return "it is being looked up"
	}
	return n
}

// moved6 reports whether a change of the RIB matters to the policies over SRv6.
func (s *SR) moved6() bool {
	st, first := s.srv6.Load().state(), s.first6.Load()
	if !s.has6.Load() || st == nil || first == nil {
		return false
	}
	for a, why := range *first {
		if srv6Reach(s.mrib, st, a) != why {
			return true
		}
	}
	return false
}

// ---------------------------------------------------------------- status

// SRv6PolicyStatus is what a policy over SRv6 does.
type SRv6PolicyStatus struct {
	Lists      []SRSegmentListStatus `json:"segment_lists,omitempty"` // in use
	Plain      string                `json:"service_sid_needed,omitempty"`
	BindingSID netip.Addr            `json:"binding_sid,omitzero"`
	Installed  bool                  `json:"installed"`
	Problem    string                `json:"problem,omitempty"`
	Packets    uint64                `json:"packets"`
	Bytes      uint64                `json:"bytes"`
	Dropped    uint64                `json:"dropped"`
}

// addPolicies fills in what the kernel has of the policies.
func (st *srv6State) addPolicies(ps []SRPolicyStatus) {
	for i := range ps {
		p := &ps[i]
		if p.SRv6 == nil {
			continue
		}
		x := *p.SRv6
		p.SRv6 = &x
		if st == nil {
			x.Problem = "SRv6 is not running"
			continue
		}
		k, ok := st.Policies[p.srteKey]
		if x.Installed = ok; ok {
			x.Packets, x.Bytes, x.Dropped = k.Count[0], k.Count[1], k.Count[2]
		} else {
			x.Problem = cmp.Or(st.PolicyWhy, st.Why, "the kernel does not have it yet")
		}
		for _, s := range st.SIDs {
			if s.Owner == srv6PolicyOwner(p.srteKey) {
				if s.Installed {
					x.BindingSID = s.SID
				} else {
					p.BindingProblem = cmp.Or(p.BindingProblem, s.Why)
				}
			}
		}
	}
}
