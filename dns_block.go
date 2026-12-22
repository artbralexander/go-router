package main

// ============================================================================
// DNS blocklists: the forwarder answers the names of a list itself instead of asking
// for them (advertising, tracking, malware).
//
//	ip dns blocklist ADS
//	 url https://lists.example.com/ads.txt
//	 refresh 86400
//	ip dns blocklist GOOD
//	 domain shop.example.com
//	ip dns filter HOME
//	 block ADS
//	 allow GOOD
//
// Where in an answer's way (answer in dns.go): after the local zones, so that a list
// never hides a DHCP client or an "ip host" name; before the cache and the upstream
// servers, so that nothing is asked about a blocked name and DNSSEC validation never
// sees it; and once more on the answer, for the names it is an alias of (CNAME, DNAME,
// SVCB, HTTPS). The cache holds what the servers said: whether a client may see it is
// decided for each query.
//
// The allow lists win over every blocklist, for the name asked and for its aliases. An
// allowed name is answered whatever it is an alias of.
//
// The router's own lookups are not filtered unless "router-lookups" says so, and never
// for the servers the lists come from. A list that was never loaded blocks nothing.
// ============================================================================

import (
	"context"
	"encoding/binary"
	"fmt"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// EDNS error codes of blocked names (RFC 8914).
const (
	edeForged  = 4  // an address that is not the name's
	edeBlocked = 15 // no answer, because of a list of the operator
)

const (
	dnsTypeSVCB  = 64
	dnsTypeHTTPS = 65
)

// blockList is a list as a filter uses it: the names in the configuration; those from
// the URL are looked up when they are needed (blockLists).
type blockList struct {
	name string
	own  *blockSet
}

func (l *blockList) sets() [2]*blockSet { return [2]*blockSet{l.own, blockLists.get(l.name)} }

// names returns where the entry that covers a begins, or -1; excepted says whether an
// exception of the list does.
func (l *blockList) names(a *asked) int {
	for _, s := range l.sets() {
		if i := s.matchNames(a); i >= 0 {
			return i
		}
	}
	return -1
}

func (l *blockList) excepted(a *asked) int {
	for _, s := range l.sets() {
		if i := s.matchExcept(a); i >= 0 {
			return i
		}
	}
	return -1
}

// dnsFilter is a compiled "ip dns filter".
type dnsFilter struct {
	cfg          *DNSFilter
	block, allow []blockList
	acl          *dnsACL
	a4, a6       []byte // the answer's addresses; both nil: NXDOMAIN
	ttl          uint32
}

func (p *dnsPlan) compileFilters(c *Config) {
	d := p.cfg
	if len(d.Filters) == 0 {
		return
	}
	own := map[string]*blockSet{}
	for i := range d.Blocklists {
		own[d.Blocklists[i].Name] = d.Blocklists[i].configured()
	}
	lists := func(names []string) (out []blockList) {
		for _, n := range names {
			out = append(out, blockList{n, own[n]})
		}
		return out
	}
	for i := range d.Filters {
		x := &d.Filters[i]
		f := &dnsFilter{cfg: x, block: lists(x.Block), allow: lists(x.Allow), ttl: uint32(orInt(x.TTL, blockDefTTL))}
		if x.SourceACL != "" {
			f.acl = p.acl(x.SourceACL)
		}
		switch x.Answer {
		case "null":
			f.a4, f.a6 = netip.IPv4Unspecified().AsSlice(), netip.IPv6Unspecified().AsSlice()
		case "address":
			for _, s := range x.Addresses {
				if a, err := netip.ParseAddr(s); err == nil && a.Is4() {
					f.a4 = a.AsSlice()
				} else if err == nil {
					f.a6 = a.AsSlice()
				}
			}
		}
		p.filters = append(p.filters, f)
	}
	sort.SliceStable(p.filters, func(i, j int) bool {
		return orInt(p.filters[i].cfg.Order, blockDefOrder) < orInt(p.filters[j].cfg.Order, blockDefOrder)
	})
	if slices.ContainsFunc(d.Filters, func(f DNSFilter) bool { return f.RouterLookups }) {
		// a list must not be able to cut off the server it comes from
		p.listHosts = map[string]bool{}
		add := func(s ListSource) {
			if u, err := url.Parse(s.URL); err == nil && u.Hostname() != "" {
				p.listHosts[strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")] = true
			}
		}
		for _, l := range d.Blocklists {
			add(l.ListSource)
		}
		for _, l := range c.AddressLists {
			add(l.ListSource)
		}
	}
}

// serves reports whether the filter is for a query.
func (f *dnsFilter) serves(cl dnsClient, v viewSel) bool {
	x := f.cfg
	if len(x.SourceVRFs) > 0 && !slices.Contains(x.SourceVRFs, orStr(cl.VRF, svcVRFDefault)) {
		return false
	}
	if x.SourceACL != "" && !f.acl.permits(cl.Addr) {
		return false
	}
	return len(x.Views) == 0 || slices.Contains(x.Views, DNSFilterView{VRF: v.vrf, Name: v.name})
}

// fromRouter reports a query of the router itself.
func (d *DNSServer) fromRouter(a netip.Addr) bool {
	a = a.Unmap()
	if !a.IsValid() || a.IsLoopback() {
		return true
	}
	own := d.ownSnap.Load()
	return own != nil && (*own)[a]
}

// filterFor returns the filter for a query, or nil.
func (d *DNSServer) filterFor(p *dnsPlan, cl dnsClient, v viewSel, qname []byte) *dnsFilter {
	if len(p.filters) == 0 {
		return nil
	}
	router := d.fromRouter(cl.Addr)
	if router && (len(p.listHosts) == 0 || p.listHosts[nameKey(qname)]) {
		return nil
	}
	for _, f := range p.filters {
		if router && !f.cfg.RouterLookups || !f.serves(cl, v) {
			continue
		}
		d.block.count(blockCounter{"filter", f.cfg.Name, "queries"})
		if d.block.pausedUntil(f.cfg.Name, d.now()).IsZero() {
			return f
		}
		return nil
	}
	return nil
}

// blockVerdict is what the lists say about a name.
type blockVerdict struct {
	List, Entry string // the list and the entry that block the name
	Allow       string // the allow list that lets it through all the same
	AllowEntry  string
}

func (v blockVerdict) blocked() bool { return v.List != "" && v.Allow == "" }

// check holds a name against the lists. origin is the name asked when a is one of its
// aliases, else nil: what lets the origin through lets the alias through.
func (f *dnsFilter) check(a, origin *asked) (v blockVerdict) {
	for i := range f.block {
		l := &f.block[i]
		n := l.names(a)
		if n < 0 || l.excepted(a) >= 0 || origin != nil && l.excepted(origin) >= 0 {
			continue
		}
		v.List, v.Entry = l.name, a.suffix(n)
		break
	}
	if v.List == "" {
		return v
	}
	for i := range f.allow {
		l := &f.allow[i]
		for _, x := range []*asked{a, origin} {
			if x == nil {
				continue
			}
			// an exception in an allow list allows too
			n := l.names(x)
			if n < 0 {
				n = l.excepted(x)
			}
			if n >= 0 {
				v.Allow, v.AllowEntry = l.name, x.suffix(n)
				return v
			}
		}
	}
	return v
}

var askedPool = sync.Pool{New: func() any { return new([2]asked) }}

// blocked returns the answer to a blocked name, or nil. Without m it judges the name
// asked; with m, the names that m says it is an alias of.
func (d *DNSServer) blocked(f *dnsFilter, qname []byte, qtype uint16, m *dnsMsg) (*dnsMsg, string) {
	if m != nil && !slices.ContainsFunc(m.Answer, func(rr dnsRR) bool { return blockAlias(rr) != nil }) {
		return nil, ""
	}
	as := askedPool.Get().(*[2]asked)
	defer askedPool.Put(as)
	q := &as[0]
	q.prepare(qname)
	var v blockVerdict
	if m == nil {
		if v = f.check(q, nil); v.Allow != "" {
			d.block.count(blockCounter{"filter", f.cfg.Name, "allowed"})
		}
	} else {
		for _, rr := range m.Answer {
			if t := blockAlias(rr); t != nil {
				as[1].prepare(t)
				if v = f.check(&as[1], q); v.blocked() {
					break
				}
			}
		}
	}
	if !v.blocked() {
		return nil, ""
	}
	d.block.hit(f.cfg.Name, v.List, q.suffix0())
	if f.cfg.Logging {
		d.log.Info("name blocked", "name", q.suffix0(), "type", dnsTypeString(qtype), "list", v.List, "entry", v.Entry, "alias", m != nil, "filter", f.cfg.Name)
	}
	return f.reply(qname, qtype, v), "blocked by " + v.List
}

// suffix0 is the whole name.
func (a *asked) suffix0() string { return string(a.buf[:a.n]) }

// blockAlias is the name a record sends the client to, or nil.
func blockAlias(rr dnsRR) []byte {
	switch rr.Type {
	case dnsTypeCNAME, dnsTypeDNAME:
		return rr.Data
	case dnsTypeSVCB, dnsTypeHTTPS:
		if len(rr.Data) > 3 && rr.Data[2] != 0 { // priority, then the name; the root: the owner itself
			if n, _, err := readWireName(rr.Data, 2); err == nil {
				return n
			}
		}
	}
	return nil
}

// reply builds the answer to a blocked name. It never carries AA or AD, and says with an
// extended error why (reply in dns.go adds it for clients with EDNS).
func (f *dnsFilter) reply(qname []byte, qtype uint16, v blockVerdict) *dnsMsg {
	m := &dnsMsg{ede: edeBlocked, why: "blocked by list " + v.List}
	if f.a4 == nil && f.a6 == nil {
		m.setRcode(rcodeNXDomain)
	} else {
		m.ede = edeForged
		for _, x := range []struct {
			t uint16
			a []byte
		}{{dnsTypeA, f.a4}, {dnsTypeAAAA, f.a6}} {
			if x.a != nil && (qtype == x.t || qtype == dnsTypeANY) {
				m.Answer = append(m.Answer, dnsRR{Name: qname, Type: x.t, Class: dnsClassIN, TTL: f.ttl, Data: x.a})
			}
		}
	}
	if len(m.Answer) == 0 { // how long the client may keep it (RFC 2308)
		soa := append(mustNameWire("localhost"), mustNameWire("nobody.invalid")...)
		for _, n := range []uint32{1, 3600, 600, 86400, f.ttl} {
			soa = binary.BigEndian.AppendUint32(soa, n)
		}
		m.Auth = []dnsRR{{Name: mustNameWire(v.Entry), Type: dnsTypeSOA, Class: dnsClassIN, TTL: f.ttl, Data: soa}}
	}
	return m
}

// ---------------------------------------------------------------------------
// counters and pauses

type blockCounter struct{ kind, name, what string }

// blockTopMax bounds the names counted; when it is reached the least blocked go.
const blockTopMax = 4096

// dnsBlockState is what the filter remembers across configuration changes.
type dnsBlockState struct {
	total atomic.Uint64
	ctr   sync.Map // blockCounter -> *atomic.Uint64
	mu    sync.Mutex
	top   map[string]uint64
	pause map[string]time.Time // filter ("": every one) -> until
	any   atomic.Bool          // pause is not empty
}

func (s *dnsBlockState) count(k blockCounter) {
	c, ok := s.ctr.Load(k)
	if !ok {
		c, _ = s.ctr.LoadOrStore(k, new(atomic.Uint64))
	}
	c.(*atomic.Uint64).Add(1)
}

func (s *dnsBlockState) value(k blockCounter) uint64 {
	if c, ok := s.ctr.Load(k); ok {
		return c.(*atomic.Uint64).Load()
	}
	return 0
}

func (s *dnsBlockState) hit(filter, list, name string) {
	s.total.Add(1)
	s.count(blockCounter{"filter", filter, "blocked"})
	s.count(blockCounter{"list", list, "blocked"})
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.top == nil {
		s.top = map[string]uint64{}
	}
	if _, ok := s.top[name]; !ok {
		for t := uint64(1); len(s.top) >= blockTopMax || t > 1 && len(s.top) > blockTopMax/2; t *= 2 {
			for k, n := range s.top {
				if n <= t {
					delete(s.top, k)
				}
			}
		}
	}
	s.top[name]++
}

// clear zeroes the counters.
func (s *dnsBlockState) clear() {
	s.ctr.Clear()
	s.total.Store(0)
	s.mu.Lock()
	s.top = nil
	s.mu.Unlock()
}

// prune forgets filters and lists that are gone.
func (s *dnsBlockState) prune(p *dnsPlan) {
	s.ctr.Range(func(k, _ any) bool {
		c := k.(blockCounter)
		if c.kind == "list" && p.cfg.blocklist(c.name) == nil || c.kind == "filter" && p.cfg.filter(c.name) == nil {
			s.ctr.Delete(k)
		}
		return true
	})
	s.mu.Lock()
	defer s.mu.Unlock()
	for n := range s.pause {
		if n != "" && p.cfg.filter(n) == nil {
			delete(s.pause, n)
		}
	}
	s.any.Store(len(s.pause) > 0)
}

// pausedUntil is when a filter works again, zero when it works.
func (s *dnsBlockState) pausedUntil(filter string, now time.Time) (until time.Time) {
	if !s.any.Load() {
		return until
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, k := range []string{"", filter} {
		if t := s.pause[k]; t.After(now) && t.After(until) {
			until = t
		}
	}
	return until
}

// setPause stops a filter ("": every one) until a time; a zero time ends its pauses.
func (s *dnsBlockState) setPause(filter string, until time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	switch {
	case !until.IsZero():
		if s.pause == nil {
			s.pause = map[string]time.Time{}
		}
		s.pause[filter] = until
	case filter == "":
		s.pause = nil
	default:
		delete(s.pause, filter)
	}
	s.any.Store(len(s.pause) > 0)
}

// ---------------------------------------------------------------------------
// the lists from URLs

type blockStore struct {
	mu sync.Mutex
	m  atomic.Pointer[map[string]*blockSet]
}

var blockLists = func() *blockStore {
	s := &blockStore{}
	s.m.Store(&map[string]*blockSet{})
	return s
}()

// get returns a list as it was fetched, nil when it was never loaded.
func (s *blockStore) get(name string) *blockSet { return (*s.m.Load())[name] }

func (s *blockStore) change(f func(map[string]*blockSet)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := map[string]*blockSet{}
	for k, v := range *s.m.Load() {
		n[k] = v
	}
	f(n)
	s.m.Store(&n)
}

var blockEngine = newListEngine("dns", "dns blocklist")

func dnsBlocklists(c *Config) []DNSBlocklist {
	if c == nil || c.DNS == nil {
		return nil
	}
	return c.DNS.Blocklists
}

func configureBlocklists(c *Config) {
	var jobs []listJob
	names := []string{}
	for _, l := range dnsBlocklists(c) {
		if l.URL == "" {
			continue
		}
		vrf := l.VRF
		if vrf == "" && l.SourceIface != "" {
			vrf = c.interfaceVRF(l.SourceIface)
		}
		names = append(names, l.Name)
		jobs = append(jobs, listJob{Name: l.Name, Src: l.ListSource, VRF: vrf, Key: fmt.Sprintf("%s/%s/%d", l.Format, l.Match, l.maxEntries()),
			parse: func(b []byte) (listContent, error) { return parseBlocklist(&l, b) },
			apply: func(name string, lc listContent) {
				blockLists.change(func(m map[string]*blockSet) { m[name] = lc.Data.(*blockSet) })
			}})
	}
	blockEngine.configure(jobs)
	blockLists.change(func(m map[string]*blockSet) {
		for n := range m {
			if !slices.Contains(names, n) {
				delete(m, n)
			}
		}
	})
}

// blocklistSpec is the unit's slice of the configuration: nil without lists from URLs.
func blocklistSpec(c *Config) any {
	type spec struct {
		L   DNSBlocklist
		VRF string
	}
	var out []spec
	for _, l := range dnsBlocklists(c) {
		if l.URL != "" {
			l.Domains, l.Hosts, l.Description = nil, nil, "" // the forwarder's own part (dnsSpec)
			s := spec{L: l}
			if l.SourceIface != "" {
				s.VRF = c.interfaceVRF(l.SourceIface)
			}
			out = append(out, s)
		}
	}
	if out == nil {
		return nil
	}
	return out
}

func (r *Router) startBlocklists(c *Config) error {
	var names []string
	for _, l := range dnsBlocklists(c) {
		names = append(names, l.Name)
	}
	cleanListFiles("dns", names)
	configureBlocklists(c)
	r.launch("dns-blocklists", "dns-blocklists", func(ctx context.Context) error { return blockEngine.run(ctx) })
	r.onStop("dns-blocklists", func() {
		blockEngine.stop()
		blockLists.change(func(m map[string]*blockSet) { clear(m) })
	})
	return nil
}

func (r *Router) blocklistUnit() *unit {
	return &unit{name: "dns-blocklists", class: classResource, spec: blocklistSpec, start: r.startBlocklists,
		update: func(_, c *Config) error { configureBlocklists(c); return nil }}
}

// ---------------------------------------------------------------------------
// status

// DNSBlocklistStatus is one list in "show ip dns blocklist".
type DNSBlocklistStatus struct {
	ListStatus
	Description string   `json:"description,omitempty"`
	Format      string   `json:"format,omitempty"`
	Names       int      `json:"names"`      // different names in use
	Exceptions  int      `json:"exceptions"` // of them
	Configured  int      `json:"configured"` // written in the configuration
	Blocked     uint64   `json:"blocked"`    // queries
	BlockIn     []string `json:"block_in"`   // filters
	AllowIn     []string `json:"allow_in"`
}

// DNSFilterStatus is one filter in "show ip dns filter".
type DNSFilterStatus struct {
	Name          string   `json:"name"`
	Description   string   `json:"description,omitempty"`
	Order         int      `json:"order"`
	Block         []string `json:"block"`
	Allow         []string `json:"allow"`
	Answer        string   `json:"answer"`
	TTL           int      `json:"ttl"`
	For           string   `json:"for"`
	RouterLookups bool     `json:"router_lookups,omitempty"`
	Logging       bool     `json:"logging,omitempty"`
	Queries       uint64   `json:"queries"`
	Blocked       uint64   `json:"blocked"`
	Allowed       uint64   `json:"allowed"`
	PausedFor     int      `json:"paused_seconds,omitempty"`
}

// DNSBlockTop is a blocked name and how often it was asked for.
type DNSBlockTop struct {
	Name  string `json:"name"`
	Count uint64 `json:"count"`
}

// DNSBlockStatus is GET /api/dns/blocklists.
type DNSBlockStatus struct {
	Lists   []DNSBlocklistStatus `json:"lists"`
	Filters []DNSFilterStatus    `json:"filters"`
	Blocked uint64               `json:"blocked"`
	Top     []DNSBlockTop        `json:"top"`
}

// blockStatus reports the lists and filters; d is nil while the forwarder does not run.
func blockStatus(c *Config, d *DNSServer, top int) DNSBlockStatus {
	out := DNSBlockStatus{Lists: []DNSBlocklistStatus{}, Filters: []DNSFilterStatus{}, Top: []DNSBlockTop{}}
	if c.DNS == nil {
		return out
	}
	if d == nil {
		d = &DNSServer{now: time.Now}
	}
	for i := range c.DNS.Blocklists {
		l := &c.DNS.Blocklists[i]
		st := DNSBlocklistStatus{ListStatus: ListStatus{Name: l.Name, State: "no url"}, Description: l.Description, Format: l.Format,
			Configured: l.configured().size(), Blocked: d.block.value(blockCounter{"list", l.Name, "blocked"}), BlockIn: []string{}, AllowIn: []string{}}
		if l.URL != "" {
			st.ListStatus = blockEngine.status(l.Name)
			st.URL = listURLText(l.URL)
		}
		st.Names = st.Configured
		if s := blockLists.get(l.Name); s != nil {
			st.Format, st.Exceptions = s.Format, len(s.Except)
			st.Names += len(s.Names)
		}
		for _, f := range c.DNS.Filters {
			if slices.Contains(f.Block, l.Name) {
				st.BlockIn = append(st.BlockIn, f.Name)
			}
			if slices.Contains(f.Allow, l.Name) {
				st.AllowIn = append(st.AllowIn, f.Name)
			}
		}
		out.Lists = append(out.Lists, st)
	}
	now := d.now()
	for _, f := range c.DNS.Filters {
		k := func(what string) uint64 { return d.block.value(blockCounter{"filter", f.Name, what}) }
		st := DNSFilterStatus{Name: f.Name, Description: f.Description, Order: orInt(f.Order, blockDefOrder), Block: append([]string{}, f.Block...),
			Allow: append([]string{}, f.Allow...), Answer: f.answerText(), TTL: orInt(f.TTL, blockDefTTL), For: f.forText(),
			RouterLookups: f.RouterLookups, Logging: f.Logging, Queries: k("queries"), Blocked: k("blocked"), Allowed: k("allowed")}
		if u := d.block.pausedUntil(f.Name, now); !u.IsZero() {
			st.PausedFor = int(u.Sub(now).Seconds()) + 1
		}
		out.Filters = append(out.Filters, st)
	}
	sort.SliceStable(out.Filters, func(i, j int) bool { return out.Filters[i].Order < out.Filters[j].Order })
	out.Blocked = d.block.total.Load()
	d.block.mu.Lock()
	for n, k := range d.block.top {
		out.Top = append(out.Top, DNSBlockTop{n, k})
	}
	d.block.mu.Unlock()
	sort.Slice(out.Top, func(i, j int) bool {
		if out.Top[i].Count != out.Top[j].Count {
			return out.Top[i].Count > out.Top[j].Count
		}
		return out.Top[i].Name < out.Top[j].Name
	})
	out.Top = out.Top[:min(len(out.Top), top)]
	return out
}

func (f *DNSFilter) answerText() string {
	switch f.Answer {
	case "null":
		return "null (0.0.0.0, ::)"
	case "address":
		return "address " + strings.Join(f.Addresses, " ")
	}
	return "nxdomain"
}

func (f *DNSFilter) forText() string {
	var s []string
	if f.SourceACL != "" {
		s = append(s, "access-group "+f.SourceACL)
	}
	if len(f.SourceVRFs) > 0 {
		s = append(s, "vrf "+strings.Join(f.SourceVRFs, ", "))
	}
	var vs []string
	for _, v := range f.Views {
		vs = append(vs, viewLabel(v.VRF, v.Name))
	}
	if len(vs) > 0 {
		s = append(s, "view "+strings.Join(vs, ", "))
	}
	if len(s) == 0 {
		return "every client"
	}
	return strings.Join(s, "; ")
}

// DNSBlockLookup is GET /api/dns/blocklists/lookup.
type DNSBlockLookup struct {
	Name    string              `json:"name"`
	Local   bool                `json:"local"` // the forwarder answers the name itself
	Lists   []DNSBlockListMatch `json:"lists"`
	Filters []DNSBlockDecision  `json:"filters"`
}

// DNSBlockListMatch is a list that holds the name.
type DNSBlockListMatch struct {
	List      string `json:"list"`
	Entry     string `json:"entry"`
	Exception bool   `json:"exception,omitempty"` // @@||name^
}

// DNSBlockDecision is what a filter does with the name.
type DNSBlockDecision struct {
	Filter string `json:"filter"`
	Result string `json:"result"` // blocked, allowed, not listed
	List   string `json:"list,omitempty"`
	Entry  string `json:"entry,omitempty"`
	Allow  string `json:"allowed_by,omitempty"`
	AEntry string `json:"allow_entry,omitempty"`
	Paused bool   `json:"paused,omitempty"`
}

// blockLookup holds a name against every list and filter.
func (d *DNSServer) blockLookup(name string) (DNSBlockLookup, error) {
	out := DNSBlockLookup{Lists: []DNSBlockListMatch{}, Filters: []DNSBlockDecision{}}
	w, err := nameWire(strings.ToLower(name))
	if err != nil || len(w) <= 1 {
		return out, fmt.Errorf("bad name %q", name)
	}
	p := d.plan.Load()
	out.Name = nameKey(w)
	out.Local = lookupLocal(d.zones(p), p.cfg.Domain, "", "default", w, dnsTypeA).auth
	a := &asked{}
	a.prepare(w)
	for i := range p.cfg.Blocklists {
		l := blockList{p.cfg.Blocklists[i].Name, p.cfg.Blocklists[i].configured()}
		if n := l.names(a); n >= 0 {
			out.Lists = append(out.Lists, DNSBlockListMatch{List: l.name, Entry: a.suffix(n)})
		}
		if n := l.excepted(a); n >= 0 {
			out.Lists = append(out.Lists, DNSBlockListMatch{List: l.name, Entry: a.suffix(n), Exception: true})
		}
	}
	for _, f := range p.filters {
		v := f.check(a, nil)
		x := DNSBlockDecision{Filter: f.cfg.Name, Result: "not listed", List: v.List, Entry: v.Entry, Allow: v.Allow, AEntry: v.AllowEntry,
			Paused: !d.block.pausedUntil(f.cfg.Name, d.now()).IsZero()}
		if v.blocked() {
			x.Result = "blocked"
		} else if v.Allow != "" {
			x.Result = "allowed"
		}
		out.Filters = append(out.Filters, x)
	}
	return out, nil
}

// blockMaxPause is the longest pause, in minutes.
const blockMaxPause = 1440

func (r *Router) dnsBlockAPI(mux *http.ServeMux) {
	need := func(f func(d *DNSServer, req *http.Request) (any, error)) http.HandlerFunc {
		return func(w http.ResponseWriter, req *http.Request) {
			d := r.dnsServer()
			if d == nil {
				http.Error(w, "dns not configured", http.StatusNotFound)
				return
			}
			v, err := f(d, req)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			dnsJSON(w, v)
		}
	}
	mux.HandleFunc("GET /api/dns/blocklists", need(func(d *DNSServer, req *http.Request) (any, error) {
		top := 20
		if n, err := strconv.Atoi(q(req, "top")); err == nil && n >= 0 {
			top = n
		}
		return blockStatus(r.config(), d, top), nil
	}))
	mux.HandleFunc("GET /api/dns/blocklists/lookup", need(func(d *DNSServer, req *http.Request) (any, error) {
		return d.blockLookup(q(req, "name"))
	}))
	// POST: name ("" for all), force=true
	mux.HandleFunc("POST /api/dns/blocklists/refresh", need(func(_ *DNSServer, req *http.Request) (any, error) {
		n, err := blockEngine.refresh(q(req, "name"), q(req, "force") == "true")
		return map[string]int{"fetching": n}, err
	}))
	// POST: filter ("" for all), minutes (0 ends the pause)
	mux.HandleFunc("POST /api/dns/blocklists/pause", need(func(d *DNSServer, req *http.Request) (any, error) {
		f := q(req, "filter")
		if f != "" && d.plan.Load().cfg.filter(f) == nil {
			return nil, fmt.Errorf("dns filter %s is not configured", f)
		}
		n, err := strconv.Atoi(q(req, "minutes"))
		if err != nil || n < 0 || n > blockMaxPause {
			return nil, fmt.Errorf("minutes: 0-%d", blockMaxPause)
		}
		var until time.Time
		if n > 0 {
			until = d.now().Add(time.Duration(n) * time.Minute)
			d.log.Info("blocklists paused", "filter", orStr(f, "all"), "minutes", n)
		} else {
			d.log.Info("blocklists resumed", "filter", orStr(f, "all"))
		}
		d.block.setPause(f, until)
		return map[string]int{"minutes": n}, nil
	}))
	mux.HandleFunc("POST /api/dns/blocklists/clear", need(func(d *DNSServer, _ *http.Request) (any, error) {
		d.block.clear()
		return map[string]int{"cleared": 1}, nil
	}))
}
