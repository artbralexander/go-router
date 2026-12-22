package main

// AS path validation with ASPA records (Autonomous System Provider Authorization),
// draft-ietf-sidrops-aspa-verification-34. The records come from the RPKI caches over RTR
// version 2 (rpki_rtr.go): for a customer AS, the ASes that may be its providers.
//
// A path must climb from customer to provider, cross at most one lateral hop, and
// descend. From a customer, a peer, an RS client or a route server only the climb is
// allowed ("upstream" procedure); from a provider the whole hill ("downstream"). Which
// of the two applies follows from our role toward the neighbor ("neighbor X local-role",
// bgp_role.go); without a role a route is not checked. Neither are iBGP and
// confederation sessions, nor families other than IPv4 and IPv6 unicast.
//
// The path checked is the one received (after AS4_PATH was merged, for a neighbor with
// 2-byte AS numbers), before local-as is prepended to it.

import (
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"sort"
	"strconv"
	"strings"
)

const (
	aspaValid   = "valid"
	aspaInvalid = "invalid"
	aspaUnknown = "unknown"
)

// aspaTable maps a customer AS to its providers, sorted. Tables in use are never changed.
type aspaTable map[uint32][]uint32

// What the records say about one hop.
type aspaAuth uint8

const (
	authNone     aspaAuth = iota // the customer has no record
	authProvider                 // the record lists the other AS
	authNot                      // it does not
)

func (t aspaTable) authorized(customer, provider uint32) aspaAuth {
	ps, ok := t[customer]
	if !ok {
		return authNone
	}
	if _, found := slices.BinarySearch(ps, provider); found && provider != 0 { // AS 0 stands for "no provider"
		return authProvider
	}
	return authNot
}

// aspaUnion merges the records of caches of one preference: the union of the providers,
// without AS 0 when any cache lists a real one (8210bis section 10).
func aspaUnion(tables []aspaTable) aspaTable {
	switch len(tables) {
	case 0:
		return nil
	case 1:
		return tables[0]
	}
	out := maps.Clone(tables[0])
	for _, t := range tables[1:] {
		for c, ps := range t {
			have, ok := out[c]
			if !ok || slices.Equal(have, ps) {
				out[c] = ps
				continue
			}
			all := append(slices.Clone(have), ps...)
			slices.Sort(all)
			if all = slices.Compact(all); len(all) > 1 && all[0] == 0 {
				all = all[1:]
			}
			out[c] = all
		}
	}
	return out
}

// aspaVerdict is the outcome for one path. The ramps are those of section 5.4, counted in
// ASes of the path without repetitions (Length); the down-ramps are 0 for the upstream
// procedure.
type aspaVerdict struct {
	State                          string
	Reason                         string // set when the path is refused before looking at records
	Length                         int
	MaxUp, MinUp, MaxDown, MinDown int
}

// aspaPath appends the path to buf without consecutive repetitions, nearest AS first.
func aspaPath(buf []uint32, segs []asSegment) (path []uint32, problem string) {
	for _, sg := range segs {
		switch sg.Type {
		case asSequence:
			for _, x := range sg.ASNs {
				if len(buf) == 0 || buf[len(buf)-1] != x {
					buf = append(buf, x)
				}
			}
		case asSet:
			problem = "the AS path contains an AS_SET"
		default:
			problem = "the AS path contains confederation segments"
		}
	}
	return buf, problem
}

// verify runs the upstream or downstream procedure (sections 5.5 and 5.6) for a path
// received from neighbor on a session where our role is role.
func (t aspaTable) verify(segs []asSegment, neighbor uint32, role string) aspaVerdict {
	var buf [32]uint32
	p, problem := aspaPath(buf[:0], segs)
	n := len(p)
	v := aspaVerdict{State: aspaInvalid, Length: n}
	switch {
	case len(segs) == 0 || n == 0 && problem == "":
		v.Reason = "the AS path is empty"
	case problem == "" && role != roleRSClient && p[0] != neighbor:
		v.Reason = "the first AS of the path is not the neighbor's"
	default:
		v.Reason = problem
	}
	if v.Reason != "" {
		return v
	}
	// AS(1) is the origin, p[n-1]; AS(n) the neighbor, p[0]
	v.MaxUp, v.MinUp = n, n
	for i := 1; i < n; i++ {
		if auth := t.authorized(p[n-i], p[n-i-1]); auth != authProvider {
			v.MinUp = min(v.MinUp, i)
			if auth == authNot {
				v.MaxUp = i
				break
			}
		}
	}
	if role == roleCustomer {
		v.MaxDown, v.MinDown = n, n
		for i := 1; i < n; i++ { // i ASes down the slope so far
			if auth := t.authorized(p[i-1], p[i]); auth != authProvider {
				v.MinDown = min(v.MinDown, i)
				if auth == authNot {
					v.MaxDown = i
					break
				}
			}
		}
	}
	switch {
	case v.MaxUp+v.MaxDown < n:
	case v.MinUp+v.MinDown < n:
		v.State = aspaUnknown
	default:
		v.State = aspaValid
	}
	return v
}

// ---------------------------------------------------------------- BGP

// pathValidation is what RPKI data says about a route, for route-maps.
type pathValidation struct{ rpki, aspa string }

func (p *bgpPath) valid() pathValidation { return pathValidation{p.validation, p.aspa} }

func (bg *BGPConfig) aspaOn() bool { return bg.ASPAValidate || bg.ASPARejectInvalid }

// aspaState validates a route received from s; "" when it is not subject to it. Caller
// holds mu.
func (b *BGP) aspaState(s *session, n nlri, a *pathAttrs) string {
	if !b.cfg.aspaOn() || !isUnicast(n.Fam) {
		return ""
	}
	role := s.peer.role()
	if role == "" || !isUnicast(s.wireFamily(n.Fam)) {
		return ""
	}
	return b.aspas.verify(a.ASPath, s.peer.remoteAS(), role).State
}

// reimport evaluates every neighbor's routes again after validation was turned on or off:
// from the stored routes, or by asking for them again. No session is reset; a neighbor
// that can do neither keeps its routes as they are until it is cleared.
func (b *BGP) reimport() {
	b.mu.Lock()
	defer b.mu.Unlock()
	for s := range b.sessions {
		if s.peer.cfg.discovery() {
			continue
		}
		if err := b.softIn(s); err != nil {
			b.log.Warn("RPKI validation changed, but the routes this neighbor sent before are not validated until \"clear ip bgp\"", "peer", s.peer.name(), "err", err)
		}
	}
}

// ---------------------------------------------------------------- configuration

func aspaGrammar() *cliNode {
	return kw("aspa", "AS path validation with ASPA records (needs neighbor local-role)",
		kw("validate", "Validate the paths of neighbors that have a local role").set(func(b *iosB, _ []string) error { b.c.BGP.ASPAValidate = true; return nil }),
		kw("reject-invalid", "Validate, and do not use routes with an invalid path").set(func(b *iosB, _ []string) error { b.c.BGP.ASPARejectInvalid = true; return nil }))
}

func renderASPA(bg *BGPConfig) (out []string) {
	if bg.ASPAValidate {
		out = append(out, "bgp rpki aspa validate")
	}
	if bg.ASPARejectInvalid {
		out = append(out, "bgp rpki aspa reject-invalid")
	}
	return out
}

func (m RouteMapMatch) checkValidation() error {
	if m.RPKI != "" && m.RPKI != "valid" && m.RPKI != "invalid" && m.RPKI != "not-found" {
		return errors.New("match rpki must be valid, invalid or not-found")
	}
	if m.ASPA != "" && m.ASPA != aspaValid && m.ASPA != aspaInvalid && m.ASPA != aspaUnknown {
		return errors.New("match aspa must be valid, invalid or unknown")
	}
	return nil
}

func matchValidationNodes(rm func(func(e *RouteMapEntry, t []string) error) func(b *iosB, t []string) error) []*cliNode {
	node := func(word, help string, f func(m *RouteMapMatch, v string), states ...string) *cliNode {
		n := kw(word, help)
		for _, st := range states {
			n.children = append(n.children, kw(st, "State "+st).set(rm(func(e *RouteMapEntry, t []string) error { f(&e.Match, t[2]); return nil })).key(2))
		}
		return n
	}
	return []*cliNode{
		node("rpki", "Match the RPKI origin validation state", func(m *RouteMapMatch, v string) { m.RPKI = v }, "valid", "invalid", "not-found"),
		node("aspa", "Match the ASPA path validation state", func(m *RouteMapMatch, v string) { m.ASPA = v }, aspaValid, aspaInvalid, aspaUnknown),
	}
}

// ---------------------------------------------------------------- explanation and API

// ASPAHop is one pair of neighboring ASes on a path.
type ASPAHop struct {
	Customer  uint32 `json:"customer"` // the AS whose record was consulted
	Provider  uint32 `json:"provider"`
	Direction string `json:"direction"` // up (toward the neighbor) or down (toward the origin)
	Result    string `json:"result"`    // provider, not-provider or no-record
	Stops     bool   `json:"stops"`     // the slope certainly ends here
}

// ASPARoute explains the validation of one path.
type ASPARoute struct {
	Prefix     string    `json:"prefix,omitempty"`
	Neighbor   string    `json:"neighbor,omitempty"`
	NeighborAS uint32    `json:"neighbor_as,omitempty"`
	LocalRole  string    `json:"local_role,omitempty"`
	ASPath     string    `json:"as_path"`
	Procedure  string    `json:"procedure,omitempty"` // upstream or downstream
	State      string    `json:"state,omitempty"`     // empty: not validated, Reason says why
	Reason     string    `json:"reason"`
	Used       bool      `json:"used"` // the route takes part in best path selection
	OTC        uint32    `json:"only_to_customer,omitempty"`
	Length     int       `json:"length,omitempty"`
	MaxUp      int       `json:"max_up_ramp,omitempty"`
	MinUp      int       `json:"min_up_ramp,omitempty"`
	MaxDown    int       `json:"max_down_ramp,omitempty"`
	MinDown    int       `json:"min_down_ramp,omitempty"`
	Hops       []ASPAHop `json:"hops,omitempty"`
}

// ASPARecord is one ASPA record in use.
type ASPARecord struct {
	Customer  uint32   `json:"customer"`
	Providers []uint32 `json:"providers"` // [0]: it declares to have none
}

// ASPAStatus is GET /api/bgp/aspa.
type ASPAStatus struct {
	Enabled       bool           `json:"enabled"`
	RejectInvalid bool           `json:"reject_invalid"`
	Count         int            `json:"count"`             // records in use
	Paths         map[string]int `json:"paths"`             // received paths by state
	NoRole        []string       `json:"no_role,omitempty"` // established external neighbors without a role: not validated
	Records       []ASPARecord   `json:"records,omitempty"`
	Routes        []ASPARoute    `json:"routes,omitempty"`
}

// explain is verify with its reasons.
func (t aspaTable) explain(segs []asSegment, neighbor uint32, role string) ASPARoute {
	v := t.verify(segs, neighbor, role)
	r := ASPARoute{NeighborAS: neighbor, LocalRole: role, ASPath: (&pathAttrs{ASPath: segs}).asPathString(), Procedure: "upstream",
		State: v.State, Reason: v.Reason, Length: v.Length, MaxUp: v.MaxUp, MinUp: v.MinUp, MaxDown: v.MaxDown, MinDown: v.MinDown}
	down := role == roleCustomer
	if down {
		r.Procedure = "downstream"
	}
	if v.Reason != "" {
		return r
	}
	p, _ := aspaPath(nil, segs)
	n := len(p)
	hop := func(c, pr uint32, dir string) aspaAuth {
		auth := t.authorized(c, pr)
		r.Hops = append(r.Hops, ASPAHop{c, pr, dir, [...]string{"no-record", "provider", "not-provider"}[auth], auth == authNot})
		return auth
	}
	var missing []uint32 // customers without a record that kept a slope from being certain
	for i := 1; i < n; i++ {
		if auth := hop(p[n-i], p[n-i-1], "up"); auth == authNot {
			break
		} else if auth == authNone {
			missing = append(missing, p[n-i])
		}
	}
	if down {
		for i := 1; i < n; i++ {
			if auth := hop(p[i-1], p[i], "down"); auth == authNot {
				break
			} else if auth == authNone {
				missing = append(missing, p[i-1])
			}
		}
	}
	switch {
	case v.State == aspaValid && n == 1:
		r.Reason = "the neighbor originates the route"
	case v.State == aspaValid && !down:
		r.Reason = "every hop goes from a customer to a provider it authorized"
	case v.State == aspaValid:
		r.Reason = "the authorized climb and descent meet: no AS passed on a route it should have kept"
	case v.State == aspaUnknown:
		slices.Sort(missing)
		names := []string{}
		for _, x := range slices.Compact(missing) {
			names = append(names, strconv.FormatUint(uint64(x), 10))
		}
		r.Reason = "nothing is wrong, but these ASes have no ASPA record: " + strings.Join(names, ", ")
	case !down:
		a, b := p[n-v.MaxUp], p[n-v.MaxUp-1]
		r.Reason = fmt.Sprintf("AS %d does not list AS %d as a provider, so AS %d did not get the route from a customer and must not pass it to a provider or peer", a, b, b)
	default:
		a, b := p[n-v.MaxUp], p[n-v.MaxUp-1]
		c, d := p[v.MaxDown-1], p[v.MaxDown]
		r.Reason = fmt.Sprintf("the climb from the origin ends at AS %d (AS %d is not its provider) and the descent to us starts at AS %d (AS %d is not its provider): an AS between them leaked the route", a, b, c, d)
	}
	return r
}

// explainRoute explains a route received from s. Caller holds mu.
func (b *BGP) explainRoute(s *session, k pathKey, a *pathAttrs) ASPARoute {
	role := s.peer.role()
	r := ASPARoute{ASPath: a.asPathString()}
	switch {
	case !b.cfg.aspaOn():
		r.Reason = "ASPA validation is off (bgp rpki aspa validate)"
	case s.peer.ibgp || s.peer.confed:
		r.Reason = "not validated: only external neighbors are"
	case role == "":
		r.Reason = "not validated: the neighbor has no local-role"
	case !isUnicast(s.wireFamily(k.n.Fam)):
		r.Reason = "not validated: only unicast routes are"
	default:
		r = b.aspas.explain(a.ASPath, s.peer.remoteAS(), role)
	}
	r.Prefix, r.Neighbor, r.NeighborAS, r.LocalRole, r.OTC = k.n.Prefix.String(), s.peer.name(), s.peer.remoteAS(), role, a.OTC
	if d := b.dests[k.n]; d != nil {
		r.Used = slices.ContainsFunc(d.paths, func(x *bgpPath) bool { return x.src == s && x.rid == k.id })
	}
	if _, leak := s.leaks[k]; leak {
		r.Reason = fmt.Sprintf("refused as a route leak: it carries Only to Customer %d and our role is %s; ASPA: %s", a.OTC, role, r.Reason)
	}
	return r
}

// received calls f with every route of s we know: accepted ones and refused ones that are
// kept (validation, soft reconfiguration). Caller holds mu.
func (b *BGP) received(s *session, keep func(nlri) bool, f func(k pathKey, a *pathAttrs)) {
	all := map[pathKey]*pathAttrs{}
	for n, d := range b.dests {
		if !isUnicast(n.Fam) || !keep(n) {
			continue
		}
		for _, x := range d.paths {
			if x.src == s {
				all[pathKey{n, x.rid}] = x.Attrs
			}
		}
	}
	for _, m := range []map[pathKey]adjInRoute{s.adjIn, s.leaks} { // as received: before policy
		for k, v := range m {
			if isUnicast(k.n.Fam) && keep(k.n) {
				all[k] = v.attrs
			}
		}
	}
	for k, v := range s.rovIn {
		if keep(k.n) {
			all[k] = v.attrs
		}
	}
	for _, k := range sortedPathKeys(all, nil) {
		f(k, all[k])
	}
}

func (b *BGP) sortedSessions() []*session {
	ss := slices.Collect(maps.Keys(b.sessions))
	sort.Slice(ss, func(i, j int) bool { return ss[i].peer.name() < ss[j].peer.name() })
	return ss
}

// ASPAStatus answers GET /api/bgp/aspa: records=all, customer=ASN, prefix=P, or path=ASNs
// with role=ROLE.
func (b *BGP) ASPAStatus(q url.Values) (ASPAStatus, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	st := ASPAStatus{Enabled: b.cfg.aspaOn(), RejectInvalid: b.cfg.ASPARejectInvalid, Count: len(b.aspas),
		Paths: map[string]int{aspaValid: 0, aspaInvalid: 0, aspaUnknown: 0}}
	for _, s := range b.sortedSessions() {
		for _, v := range s.rovIn {
			if v.aspa != "" {
				st.Paths[v.aspa]++
			}
		}
		if !s.peer.ibgp && !s.peer.confed && s.peer.role() == "" && (s.families[famIPv4] || s.families[famIPv6]) {
			st.NoRole = append(st.NoRole, s.peer.name())
		}
	}
	if q.Get("records") != "" {
		for _, c := range slices.Sorted(maps.Keys(b.aspas)) {
			st.Records = append(st.Records, ASPARecord{c, b.aspas[c]})
		}
	}
	if v := q.Get("customer"); v != "" {
		c, err := strconv.ParseUint(v, 10, 32)
		if err != nil {
			return st, fmt.Errorf("bad AS number %q", v)
		}
		if ps, ok := b.aspas[uint32(c)]; ok {
			st.Records = append(st.Records, ASPARecord{uint32(c), ps})
		}
	}
	if v := q.Get("prefix"); v != "" {
		p, err := netip.ParsePrefix(v)
		if err != nil {
			return st, fmt.Errorf("bad prefix %q", v)
		}
		p = p.Masked()
		for _, s := range b.sortedSessions() {
			b.received(s, func(n nlri) bool { return n.Prefix == p }, func(k pathKey, a *pathAttrs) {
				st.Routes = append(st.Routes, b.explainRoute(s, k, a))
			})
		}
	}
	if v := q.Get("path"); v != "" {
		role := q.Get("role")
		if !slices.Contains(bgpRoles, role) {
			return st, errors.New("role must be provider, customer, peer, rs-server or rs-client")
		}
		seg := asSegment{Type: asSequence}
		for _, f := range strings.FieldsFunc(v, func(r rune) bool { return r == ' ' || r == ',' }) {
			x, err := strconv.ParseUint(f, 10, 32)
			if err != nil {
				return st, fmt.Errorf("bad AS number %q", f)
			}
			seg.ASNs = append(seg.ASNs, uint32(x))
		}
		if len(seg.ASNs) == 0 {
			return st, errors.New("the path is empty")
		}
		st.Routes = append(st.Routes, b.aspas.explain([]asSegment{seg}, seg.ASNs[0], role))
	}
	return st, nil
}

// Leaks answers GET /api/bgp/leaks: received routes the OTC attribute or ASPA validation
// marks as leaked, used or not.
func (b *BGP) Leaks() []ASPARoute {
	b.mu.Lock()
	defer b.mu.Unlock()
	out := []ASPARoute{}
	for _, s := range b.sortedSessions() {
		bad := map[pathKey]*pathAttrs{}
		for k, v := range s.leaks {
			bad[k] = v.attrs
		}
		for k, v := range s.rovIn {
			if v.aspa == aspaInvalid {
				bad[k] = v.attrs
			}
		}
		for _, k := range sortedPathKeys(bad, nil) {
			out = append(out, b.explainRoute(s, k, bad[k]))
		}
	}
	return out
}

func registerASPAAPI(mux *http.ServeMux, bgpFor func(http.ResponseWriter, *http.Request) *BGP, js func(http.ResponseWriter, any)) {
	mux.HandleFunc("/api/bgp/aspa", func(w http.ResponseWriter, req *http.Request) {
		if b := bgpFor(w, req); b != nil {
			st, err := b.ASPAStatus(req.URL.Query())
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			js(w, st)
		}
	})
	mux.HandleFunc("/api/bgp/leaks", func(w http.ResponseWriter, req *http.Request) {
		if b := bgpFor(w, req); b != nil {
			js(w, b.Leaks())
		}
	})
}

// ---------------------------------------------------------------- CLI

func aspaShowNode() *cliNode {
	get := func(c *cliCtx, q url.Values) (st ASPAStatus, err error) {
		u := "/api/bgp/aspa"
		if len(q) > 0 {
			u += "?" + q.Encode()
		}
		return st, c.get(u, &st)
	}
	records := func(q func(a []string) url.Values) func(c *cliCtx, a []string) error {
		return func(c *cliCtx, a []string) error {
			st, err := get(c, q(a))
			if err != nil {
				return err
			}
			if len(st.Records) == 0 {
				fmt.Fprintln(c.out, "% No ASPA record")
				return nil
			}
			fmt.Fprintf(c.out, "%-12s %s\n", "Customer AS", "Provider ASes")
			for _, r := range st.Records {
				ps := make([]string, len(r.Providers))
				for i, p := range r.Providers {
					ps[i] = strconv.FormatUint(uint64(p), 10)
				}
				l := strings.Join(ps, " ")
				if l == "0" {
					l = "none (AS 0)"
				}
				fmt.Fprintf(c.out, "%-12d %s\n", r.Customer, l)
			}
			return nil
		}
	}
	route := func(c *cliCtx, a []string) error {
		st, err := get(c, url.Values{"prefix": {a[0]}})
		if err != nil {
			return err
		}
		if len(st.Routes) == 0 {
			fmt.Fprintln(c.out, "% No neighbor sent this prefix")
		}
		c.showASPARoutes(st.Routes)
		return nil
	}
	path := kw("path", "Validate an AS path by hand")
	for _, role := range bgpRoles {
		path.children = append(path.children, kw(role, "As if received where our role is "+role,
			param("LINE", "AS path, nearest AS first").do(func(c *cliCtx, a []string) error {
				st, err := get(c, url.Values{"path": {a[0]}, "role": {role}})
				if err != nil {
					return err
				}
				c.showASPARoutes(st.Routes)
				return nil
			})))
	}
	return kw("aspa", "AS path validation: state and paths by result",
		kw("records", "Every ASPA record in use").do(records(func([]string) url.Values { return url.Values{"records": {"all"}} })),
		kw("customer", "The record of one customer AS", param("<1-4294967295>", "AS number").do(records(func(a []string) url.Values { return url.Values{"customer": {a[0]}} }))),
		kw("route", "Explain the result of a received prefix", param("A.B.C.D/M", "Prefix").do(route), param("X:X::X/M", "Prefix").do(route)),
		path,
	).do(func(c *cliCtx, _ []string) error {
		st, err := get(c, nil)
		if err != nil {
			return err
		}
		switch {
		case !st.Enabled:
			fmt.Fprintln(c.out, "ASPA path validation is off")
			return nil
		case st.RejectInvalid:
			fmt.Fprintln(c.out, "ASPA path validation is on, invalid paths are not used")
		default:
			fmt.Fprintln(c.out, "ASPA path validation is on, invalid paths are only marked")
		}
		fmt.Fprintf(c.out, "ASPA records in use: %d\n", st.Count)
		fmt.Fprintf(c.out, "Received paths: %d valid, %d invalid, %d unknown\n", st.Paths[aspaValid], st.Paths[aspaInvalid], st.Paths[aspaUnknown])
		if len(st.NoRole) > 0 {
			fmt.Fprintf(c.out, "Not validated, no local-role: %s\n", strings.Join(st.NoRole, ", "))
		}
		return nil
	})
}

func bgpLeaksShowNode() *cliNode {
	return kw("leaks", "Received routes that are route leaks (Only to Customer attribute, ASPA)").do(func(c *cliCtx, _ []string) error {
		var rs []ASPARoute
		if err := c.get("/api/bgp/leaks", &rs); err != nil {
			return err
		}
		if len(rs) == 0 {
			fmt.Fprintln(c.out, "No route leaks")
		}
		c.showASPARoutes(rs)
		return nil
	})
}

func (c *cliCtx) showASPARoutes(rs []ASPARoute) {
	for i, r := range rs {
		if i > 0 {
			fmt.Fprintln(c.out)
		}
		if r.Prefix != "" {
			use := "not used"
			if r.Used {
				use = "used"
			}
			fmt.Fprintf(c.out, "%s from %s (AS %d), %s\n", r.Prefix, r.Neighbor, r.NeighborAS, use)
		}
		fmt.Fprintf(c.out, "  AS path: %s\n", orStr(r.ASPath, "(empty)"))
		if r.State != "" {
			fmt.Fprintf(c.out, "  ASPA: %s (%s procedure, our role: %s)\n", r.State, r.Procedure, r.LocalRole)
		}
		fmt.Fprintf(c.out, "  Reason: %s\n", r.Reason)
		for _, h := range r.Hops {
			mark := map[string]string{"provider": "authorized provider", "not-provider": "NOT an authorized provider", "no-record": "no ASPA record"}[h.Result]
			fmt.Fprintf(c.out, "    %-4s AS %d -> AS %d: %s\n", h.Direction, h.Customer, h.Provider, mark)
		}
		if r.Length > 0 && len(r.Hops) > 0 {
			fmt.Fprintf(c.out, "    path length %d, up-ramp %d to %d", r.Length, r.MinUp, r.MaxUp)
			if r.Procedure == "downstream" {
				fmt.Fprintf(c.out, ", down-ramp %d to %d", r.MinDown, r.MaxDown)
			}
			fmt.Fprintln(c.out)
		}
	}
}
