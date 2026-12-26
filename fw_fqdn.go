package main

// ============================================================================
// DNS names in network object groups (as the ASA's "fqdn" network objects):
//
//	object-group network PARTNERS
//	 fqdn api.example.com
//	 fqdn v4 vpn.example.net
//
// Each name is resolved through the router's own DNS forwarder when it runs
// (its local records, views and cache included), otherwise through the servers
// in /etc/resolv.conf. A and AAAA records are two questions with a state each
// (fqdnFamily). One is asked again when the shortest TTL of its answer runs out
// (at least every fqdnMinRefresh, at most every fqdnMaxRefresh). The answer
// replaces the name's addresses of that family; a failed lookup keeps them and
// is retried after fqdnRetry, and later and later while the other family gets
// answers: some servers always fail for AAAA. An answer without addresses holds
// for fqdnMaxNegative at most.
//
// Where the configuration has a forwarder, only the forwarder is asked: at startup
// the resolver runs before it, and the system's servers would answer that a local
// name does not exist. Names are looked up again as soon as the forwarder starts or
// changes (fqdnRecheck), also when that happens while a lookup is running: its result
// may be from before the change (fqdnStore.settle).
//
// The addresses become members of every nftables set the group is declared as
// (og4_NAME and og6_NAME, in the firewall's table and in any other bgprouter
// table that uses the group: NAT, policy routing). After each refresh the
// resolver rewrites those sets in place, "flush set" and "add element" in one
// nft transaction, without reloading any ruleset. A ruleset loaded later takes
// the current addresses from the same cache (ogNetwork.nftElements).
//
// The resolver is the "fqdn-groups" unit: it runs while some network group has a
// DNS name, and its stop forgets every address.
// ============================================================================

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	fqdnMaxRefresh  = time.Hour
	fqdnMaxNegative = 5 * time.Minute
	fqdnRetry       = 30 * time.Second
)

var fqdnMinRefresh = 5 * time.Second // variable for tests

// errFQDNNoForwarder: the router's own forwarder is configured but does not run (yet).
var errFQDNNoForwarder = errors.New("the DNS forwarder is not running")

// fqdnRef is one DNS name of a group and the families it contributes.
type fqdnRef struct {
	Name   string
	V4, V6 bool
}

func dedupFQDNs(fs []fqdnRef) []fqdnRef {
	slices.SortFunc(fs, func(a, b fqdnRef) int { return strings.Compare(fmt.Sprint(a), fmt.Sprint(b)) })
	return slices.Compact(fs)
}

// checkFQDN validates a DNS name and its family word.
func checkFQDN(name, family string) error {
	if family != "" && family != "v4" && family != "v6" {
		return fmt.Errorf("bad address family %q: v4 or v6", family)
	}
	n := strings.TrimSuffix(name, ".")
	if n == "" || len(n) > 253 {
		return fmt.Errorf("bad DNS name %q", name)
	}
	if _, err := netip.ParseAddr(n); err == nil {
		return fmt.Errorf("fqdn %s is an address: use host", name)
	}
	for _, l := range strings.Split(n, ".") {
		if l == "" || len(l) > 63 || l[0] == '-' || l[len(l)-1] == '-' {
			return fmt.Errorf("bad DNS name %q", name)
		}
		for _, c := range []byte(l) {
			if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
				return fmt.Errorf("bad DNS name %q", name)
			}
		}
	}
	return nil
}

// ---------------------------------------------------------------------------
// the cache

// fqdnFamily is what is known about a name's addresses of one family.
type fqdnFamily struct {
	Addrs     []netip.Addr // sorted
	Resolved  time.Time    // last successful answer
	TTL       uint32       // shortest TTL of that answer
	Next      time.Time    // next lookup
	Err       string       // last failure, "" after a success
	failSince time.Time    // the first failure since the last answer
	retry     time.Duration
}

// fqdnEntry is what is known about one name.
type fqdnEntry struct {
	fam      [2]fqdnFamily // A, AAAA
	Lookups  uint64
	Failures uint64
}

// fqdnQuestion is one lookup: a name's addresses of a family.
type fqdnQuestion struct {
	name string
	v6   bool
}

func (q fqdnQuestion) rrType() uint16 {
	if q.v6 {
		return dnsTypeAAAA
	}
	return dnsTypeA
}

// addrs are the addresses of both families.
func (e *fqdnEntry) addrs() []netip.Addr { return slices.Concat(e.fam[0].Addrs, e.fam[1].Addrs) }

// view sums up both families: the last answer, the shortest TTL of the addresses, the
// next lookup, and what fails.
func (e *fqdnEntry) view() (resolved time.Time, ttl uint32, next time.Time, err string) {
	a, b := &e.fam[0], &e.fam[1]
	resolved, next = a.Resolved, a.Next
	if b.Resolved.After(resolved) {
		resolved = b.Resolved
	}
	if b.Next.Before(next) {
		next = b.Next
	}
	switch {
	case len(a.Addrs) > 0 && len(b.Addrs) > 0, len(a.Addrs)+len(b.Addrs) == 0:
		ttl = min(a.TTL, b.TTL)
	case len(a.Addrs) > 0:
		ttl = a.TTL
	default:
		ttl = b.TTL
	}
	switch {
	case a.Err == b.Err:
		err = a.Err
	case b.Err == "":
		err = "A: " + a.Err
	case a.Err == "":
		err = "AAAA: " + b.Err
	default:
		err = "A: " + a.Err + "; AAAA: " + b.Err
	}
	return resolved, ttl, next, err
}

type fqdnStore struct {
	mu  sync.Mutex
	m   map[string]*fqdnEntry
	gen uint64 // counts recheck calls
}

var fqdnCache = &fqdnStore{m: map[string]*fqdnEntry{}}

// addrs returns a name's current addresses of a family.
func (s *fqdnStore) addrs(name string, v6 bool) []netip.Addr {
	s.mu.Lock()
	defer s.mu.Unlock()
	e := s.m[name]
	if e == nil {
		return nil
	}
	return slices.Clone(e.fam[b2i(v6)].Addrs)
}

func (s *fqdnStore) reset() {
	s.mu.Lock()
	s.m = map[string]*fqdnEntry{}
	s.mu.Unlock()
}

// answer records an answer; it reports whether the addresses changed.
func (s *fqdnStore) answer(q fqdnQuestion, addrs []netip.Addr, ttl uint32, now time.Time) bool {
	slices.SortFunc(addrs, func(a, b netip.Addr) int { return a.Compare(b) })
	addrs = slices.Compact(addrs)
	s.mu.Lock()
	defer s.mu.Unlock()
	e := s.entry(q.name)
	e.Lookups++
	f := &e.fam[b2i(q.v6)]
	changed := !slices.Equal(f.Addrs, addrs)
	hold := min(max(time.Duration(ttl)*time.Second, fqdnMinRefresh), fqdnMaxRefresh)
	if len(addrs) == 0 {
		if hold = min(hold, fqdnMaxNegative); ttl == 0 { // no SOA says how long
			hold = fqdnRetry
		}
	}
	*f = fqdnFamily{Addrs: addrs, Resolved: now, TTL: ttl, Next: now.Add(hold)}
	return changed
}

// fail records a failure: the addresses stay.
func (s *fqdnStore) fail(q fqdnQuestion, err error, now time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	e := s.entry(q.name)
	e.Lookups++
	e.Failures++
	f, other := &e.fam[b2i(q.v6)], &e.fam[b2i(!q.v6)]
	switch {
	case f.failSince.IsZero():
		f.failSince, f.retry = now, fqdnRetry
	case other.Err != "": // an outage: soon again, however long the wait was before
		f.retry = fqdnRetry
	case !other.Resolved.Before(f.failSince):
		// the servers are there and answer for the other family: it is this question they
		// do not like
		f.retry = min(2*f.retry, fqdnMaxRefresh)
	}
	f.Err, f.Next = err.Error(), now.Add(f.retry)
}

// recheck makes every name due, with the addresses kept until the answer.
func (s *fqdnStore) recheck() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.gen++
	for _, e := range s.m {
		for i := range e.fam {
			e.fam[i].Next, e.fam[i].failSince = time.Time{}, time.Time{}
		}
	}
}

// generation is taken before a name is looked up, for settle.
func (s *fqdnStore) generation() uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.gen
}

// settle is called after answer or fail with the generation from before the lookup. If
// recheck was called in between, that has overwritten what it did, with a result
// that may be from before the change: the name is due again.
func (s *fqdnStore) settle(q fqdnQuestion, gen uint64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if e := s.m[q.name]; e != nil && s.gen != gen {
		e.fam[b2i(q.v6)].Next = time.Time{}
	}
}

func (s *fqdnStore) entry(name string) *fqdnEntry {
	e := s.m[name]
	if e == nil {
		e = &fqdnEntry{}
		s.m[name] = e
	}
	return e
}

// due lists the lookups that are due, and when the next one is.
func (s *fqdnStore) due(names []string, now time.Time) (due []fqdnQuestion, next time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	next = now.Add(fqdnMaxRefresh)
	for _, n := range names {
		e := s.m[n]
		for _, v6 := range []bool{false, true} {
			if e == nil || !e.fam[b2i(v6)].Next.After(now) {
				due = append(due, fqdnQuestion{n, v6})
			} else if at := e.fam[b2i(v6)].Next; at.Before(next) {
				next = at
			}
		}
	}
	return due, next
}

// forget drops the names no group uses any more.
func (s *fqdnStore) forget(keep []string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for n := range s.m {
		if !slices.Contains(keep, n) {
			delete(s.m, n)
		}
	}
}

// dynamic tells whether some members are only known at run time: DNS names or address
// lists (addrlist.go).
func (g *ogNetwork) dynamic() bool { return g != nil && len(g.FQDNs)+len(g.Lists) > 0 }

// fqdnAddrs are the group's resolved addresses of a family.
func (g *ogNetwork) fqdnAddrs(v6 bool) []netip.Addr {
	var out []netip.Addr
	for _, f := range g.FQDNs {
		if v6 && f.V6 || !v6 && f.V4 {
			out = append(out, fqdnCache.addrs(f.Name, v6)...)
		}
	}
	slices.SortFunc(out, func(a, b netip.Addr) int { return a.Compare(b) })
	return slices.Compact(out)
}

// fqdnElements are the resolved addresses the static members do not already
// hold, as set elements (an interval set refuses overlapping elements).
func (g *ogNetwork) fqdnElements(v6 bool) []string {
	static := &ogNetwork{Prefixes4: g.Prefixes4, Prefixes6: g.Prefixes6, Ranges4: g.Ranges4, Ranges6: g.Ranges6}
	var out []string
	for _, a := range g.fqdnAddrs(v6) {
		if !static.Contains(a) {
			out = append(out, a.String())
		}
	}
	return out
}

// ---------------------------------------------------------------------------
// lookups

// fqdnNames lists the names the configuration's groups resolve.
func fqdnNames(c *Config) []string {
	var out []string
	for _, g := range c.ObjectGroups {
		for _, e := range g.Entries {
			if e.FQDN != "" {
				out = append(out, strings.ToLower(e.FQDN))
			}
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// fqdnLookup asks for a name's A or AAAA records. exchange sends one query and returns the
// answer. "No such name" and "no such record" are answers without addresses; everything
// else without an address is an error.
func fqdnLookup(ctx context.Context, fq fqdnQuestion, exchange func(context.Context, []byte) ([]byte, error)) (addrs []netip.Addr, ttl uint32, err error) {
	wire, err := nameWire(strings.TrimSuffix(fq.name, ".") + ".")
	if err != nil {
		return nil, 0, err
	}
	q := &dnsMsg{ID: uint16(rand.IntN(65536)), Flags: dnsFlagRD, QName: wire, QType: fq.rrType(), QClass: dnsClassIN, HasQ: true}
	b, err := exchange(ctx, q.pack(512))
	if err != nil {
		return nil, 0, err
	}
	m, err := parseDNSMsg(b)
	if err != nil || m.ID != q.ID {
		return nil, 0, fmt.Errorf("bad answer")
	}
	switch m.rcode() {
	case rcodeOK, rcodeNXDomain:
	default:
		return nil, 0, fmt.Errorf("server answered %s", dnsRcodeString(m.rcode()))
	}
	for _, rr := range m.Answer {
		if rr.Type != q.QType {
			continue
		}
		a, ok := netip.AddrFromSlice(rr.Data)
		if !ok || a.Is6() != fq.v6 {
			continue
		}
		if len(addrs) == 0 || rr.TTL < ttl {
			ttl = rr.TTL
		}
		addrs = append(addrs, a)
	}
	if len(addrs) == 0 {
		// a negative answer: ask again after the SOA's TTL, if any
		for _, rr := range m.Auth {
			if rr.Type == dnsTypeSOA && (ttl == 0 || rr.TTL < ttl) {
				ttl = rr.TTL
			}
		}
	}
	return addrs, ttl, nil
}

// systemExchange sends a query to the servers in /etc/resolv.conf over UDP.
func systemExchange(ctx context.Context, q []byte) ([]byte, error) {
	data, err := os.ReadFile("/etc/resolv.conf")
	if err != nil {
		return nil, fmt.Errorf("no DNS server: %w", err)
	}
	var servers []string
	for _, l := range strings.Split(string(data), "\n") {
		if f := strings.Fields(l); len(f) >= 2 && f[0] == "nameserver" {
			servers = append(servers, f[1])
		}
	}
	if len(servers) == 0 {
		return nil, fmt.Errorf("no nameserver in /etc/resolv.conf")
	}
	var last error
	for _, s := range servers {
		cctx, cancel := context.WithTimeout(ctx, 2*time.Second)
		b, err := udpExchange(cctx, net.JoinHostPort(s, "53"), q)
		cancel()
		if err == nil {
			return b, nil
		}
		last = err
	}
	return nil, last
}

func udpExchange(ctx context.Context, addr string, q []byte) ([]byte, error) {
	var d net.Dialer
	c, err := d.DialContext(ctx, "udp", addr)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	if dl, ok := ctx.Deadline(); ok {
		c.SetDeadline(dl)
	}
	if _, err := c.Write(q); err != nil {
		return nil, err
	}
	buf := make([]byte, 4096)
	for {
		n, err := c.Read(buf)
		if err != nil {
			return nil, err
		}
		if n >= 2 && buf[0] == q[0] && buf[1] == q[1] {
			return buf[:n], nil
		}
	}
}

// ---------------------------------------------------------------------------
// the resolver and the sets

type fqdnResolver struct {
	mu     sync.Mutex
	names  []string
	groups *ogSet
	wake   chan struct{}
	// forwarder: the configuration has "ip dns server"
	forwarder atomic.Bool
	// exchange resolves through the router's forwarder, or the system's servers
	exchange func(context.Context, []byte) ([]byte, error)
}

var fqdnRes struct {
	sync.Mutex
	r *fqdnResolver
}

func (f *fqdnResolver) configure(c *Config) {
	ogs, _ := c.objGroups() // validated already
	f.mu.Lock()
	f.names, f.groups = fqdnNames(c), ogs
	f.mu.Unlock()
	if on := c.DNS != nil; f.forwarder.Swap(on) != on {
		fqdnCache.recheck() // other servers are asked now
	}
	fqdnCache.forget(fqdnNames(c))
	f.poke()
}

func (f *fqdnResolver) poke() {
	select {
	case f.wake <- struct{}{}:
	default:
	}
}

func (f *fqdnResolver) run(ctx context.Context) error {
	for {
		f.mu.Lock()
		names := f.names
		f.mu.Unlock()
		due, next := fqdnCache.due(names, time.Now())
		if len(due) > 0 {
			for _, q := range due {
				gen := fqdnCache.generation()
				lctx, cancel := context.WithTimeout(ctx, 5*time.Second)
				addrs, ttl, err := fqdnLookup(lctx, q, f.exchange)
				cancel()
				if ctx.Err() != nil {
					return nil
				}
				if err != nil {
					fqdnCache.fail(q, err, time.Now())
					fqdnCache.settle(q, gen)
					if errors.Is(err, errFQDNNoForwarder) { // its start wakes the resolver
						slog.Debug("fqdn lookup waits", "name", q.name, "type", dnsTypeString(q.rrType()), "err", err)
						continue
					}
					slog.Warn("fqdn lookup failed; keeping the previous addresses", "name", q.name, "type", dnsTypeString(q.rrType()), "err", err)
					continue
				}
				changed := fqdnCache.answer(q, addrs, ttl, time.Now())
				fqdnCache.settle(q, gen)
				if changed {
					slog.Info("fqdn addresses changed", "name", q.name, "type", dnsTypeString(q.rrType()), "addresses", fmt.Sprint(addrs), "ttl", ttl)
				}
			}
			// rewrite the sets after every round: a table loaded meanwhile may hold
			// older addresses
			f.mu.Lock()
			groups := f.groups
			f.mu.Unlock()
			if err := fqdnPushSets(groups); err != nil {
				slog.Warn("fqdn: updating the object-group sets failed", "err", err)
			}
			continue
		}
		t := time.NewTimer(time.Until(next))
		select {
		case <-ctx.Done():
			t.Stop()
			return nil
		case <-f.wake:
			t.Stop()
		case <-t.C:
		}
	}
}

// nftListSets is replaced by tests: the kernel's sets as "family table name".
var nftListSets = func() ([]string, error) {
	out, err := exec.Command("nft", nftListArgs("-j", "list", "sets")...).Output()
	if err != nil {
		return nil, fmt.Errorf("nft list sets: %w", err)
	}
	var doc struct {
		Nftables []struct {
			Set *struct {
				Family, Table, Name string
			} `json:"set"`
		} `json:"nftables"`
	}
	if err := json.Unmarshal(out, &doc); err != nil {
		return nil, err
	}
	var sets []string
	for _, x := range doc.Nftables {
		if x.Set != nil {
			sets = append(sets, x.Set.Family+" "+x.Set.Table+" "+x.Set.Name)
		}
	}
	return sets, nil
}

// fqdnSetScript rewrites, in the given sets, the ones that belong to groups
// with DNS names: one transaction, so a packet sees the old or the new members.
func fqdnSetScript(groups *ogSet, sets []string) string {
	var b strings.Builder
	for _, s := range sets {
		f := strings.Fields(s)
		if len(f) != 3 || !strings.HasPrefix(f[1], "bgprouter") {
			continue
		}
		for _, name := range groups.Names() {
			g, err := groups.Network(name)
			if err != nil || len(g.FQDNs) == 0 || len(g.Lists) > 0 { // with lists: nftset.go
				continue
			}
			v6 := false
			switch f[2] {
			case ogSetName("4", name):
			case ogSetName("6", name):
				v6 = true
			default:
				continue
			}
			fmt.Fprintf(&b, "flush set %s %s %s\n", f[0], f[1], f[2])
			if e := g.nftElements(v6); len(e) > 0 {
				fmt.Fprintf(&b, "add element %s %s %s { %s }\n", f[0], f[1], f[2], strings.Join(e, ", "))
			}
		}
	}
	return b.String()
}

func fqdnPushSets(groups *ogSet) error {
	if groups == nil {
		return nil
	}
	if _, err := listSets.update(func(s *kernelListSet) bool { return len(s.members.FQDNs) > 0 }); err != nil {
		slog.Warn("fqdn: updating the sets with address lists failed", "err", err)
	}
	fwMu.Lock() // not while the firewall loads its ruleset
	defer fwMu.Unlock()
	sets, err := nftListSets()
	if err != nil {
		return err
	}
	if s := fqdnSetScript(groups, sets); s != "" {
		return runNft(s)
	}
	return nil
}

// fqdnExchange asks the router's forwarder; without one in the configuration, the system's servers.
func (r *Router) fqdnExchange(f *fqdnResolver) func(context.Context, []byte) ([]byte, error) {
	return func(ctx context.Context, q []byte) ([]byte, error) {
		if d := r.dnsServer(); d != nil {
			if b := d.Resolve(ctx, q, dnsClient{Addr: netip.MustParseAddr("127.0.0.1")}); b != nil {
				return b, nil
			}
		} else if f.forwarder.Load() {
			return nil, errFQDNNoForwarder
		}
		return systemExchange(ctx, q)
	}
}

// startFQDN starts the resolver (the fqdn-groups unit).
func (r *Router) startFQDN(c *Config) error {
	f := &fqdnResolver{wake: make(chan struct{}, 1)}
	f.exchange = r.fqdnExchange(f)
	f.configure(c)
	fqdnRes.Lock()
	fqdnRes.r = f
	fqdnRes.Unlock()
	r.launch("fqdn-groups", "fqdn-groups", f.run)
	r.onStop("fqdn-groups", func() {
		fqdnRes.Lock()
		fqdnRes.r = nil
		fqdnRes.Unlock()
		fqdnCache.reset()
	})
	return nil
}

func updateFQDN(c *Config) error {
	fqdnRes.Lock()
	f := fqdnRes.r
	fqdnRes.Unlock()
	if f != nil {
		f.configure(c)
	}
	return nil
}

// fqdnSpec is the unit's slice of the configuration: nil without DNS names.
func fqdnSpec(c *Config) any {
	if len(fqdnNames(c)) == 0 {
		return nil
	}
	return struct {
		Groups    any
		Forwarder bool
	}{c.ObjectGroups, c.DNS != nil}
}

// fqdnRecheck looks every name up again: the forwarder started, or its records changed.
func fqdnRecheck() {
	fqdnRes.Lock()
	f := fqdnRes.r
	fqdnRes.Unlock()
	if f != nil {
		fqdnCache.recheck()
		f.poke()
	}
}

// FQDNStatus is one name in "show object-group fqdn".
type FQDNStatus struct {
	Name      string   `json:"name"`
	Groups    []string `json:"groups"`
	Addresses []string `json:"addresses"`
	TTL       uint32   `json:"ttl"`
	Resolved  string   `json:"resolved,omitempty"`
	NextIn    int      `json:"next_in_seconds"`
	Error     string   `json:"error,omitempty"`
	Lookups   uint64   `json:"lookups"`
	Failures  uint64   `json:"failures"`
}

func fqdnStatus(c *Config) []FQDNStatus {
	out := []FQDNStatus{}
	now := time.Now()
	for _, n := range fqdnNames(c) {
		s := FQDNStatus{Name: n, Addresses: []string{}}
		for _, g := range c.ObjectGroups {
			if slices.ContainsFunc(g.Entries, func(e ObjEntry) bool { return strings.EqualFold(e.FQDN, n) }) {
				s.Groups = append(s.Groups, g.Name)
			}
		}
		fqdnCache.mu.Lock()
		if e := fqdnCache.m[n]; e != nil {
			for _, a := range e.addrs() {
				s.Addresses = append(s.Addresses, a.String())
			}
			resolved, ttl, next, err := e.view()
			s.TTL, s.Error, s.Lookups, s.Failures = ttl, err, e.Lookups, e.Failures
			if !resolved.IsZero() {
				s.Resolved = resolved.Format(time.RFC3339)
			}
			s.NextIn = max(0, int(next.Sub(now).Seconds()))
		}
		fqdnCache.mu.Unlock()
		out = append(out, s)
	}
	return out
}

// fqdnShowSuffix adds a DNS name's current addresses to its line in "show object-group".
func fqdnShowSuffix(e ObjEntry) string {
	if e.FQDN == "" {
		return ""
	}
	n := strings.ToLower(e.FQDN)
	fqdnCache.mu.Lock()
	defer fqdnCache.mu.Unlock()
	x := fqdnCache.m[n]
	if x == nil {
		return " (not resolved yet)"
	}
	resolved, ttl, _, lerr := x.view()
	if resolved.IsZero() {
		return " (lookup failed: " + lerr + ")"
	}
	var as []string
	for _, a := range x.addrs() {
		if a.Is4() && e.FQDNFamily != "v6" || a.Is6() && e.FQDNFamily != "v4" {
			as = append(as, a.String())
		}
	}
	if len(as) == 0 {
		as = []string{"no address"}
	}
	s := fmt.Sprintf(" (%s; ttl %d", strings.Join(as, ", "), ttl)
	if lerr != "" {
		s += "; last lookup failed: " + lerr
	}
	return s + ")"
}

// fqdnGrammar is "fqdn [v4|v6] NAME" in "object-group network".
func fqdnGrammar() *cliNode {
	set := func(b *iosB, t []string) error {
		e := ObjEntry{FQDN: t[len(t)-1]}
		if len(t) == 3 {
			e.FQDNFamily = t[1]
		}
		if err := e.check("network"); err != nil {
			return err
		}
		b.addObjEntry(e)
		return nil
	}
	name := func() *cliNode { return param("WORD", "DNS name, resolved by the router").set(set).many() }
	return kw("fqdn", "A DNS name: its addresses, as the router resolves them",
		kw("v4", "IPv4 addresses only", name()), kw("v6", "IPv6 addresses only", name()), name())
}
