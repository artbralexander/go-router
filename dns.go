package main

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// ============================================================================
// Caching DNS forwarder for the LAN (docs/dns.md): answers names of DHCP clients
// and local records (dns_local.go), and forwards everything else to upstream
// servers (dns_upstream.go) chosen by the client's view (IOS XE split DNS), over
// UDP, TCP, TLS or HTTPS, caching answers (dns_cache.go). Listeners, client access
// and rate limits are in dns_listen.go; the message codec is dns_msg.go.
// ============================================================================

type DNSConfig struct {
	Listen    []string          `json:"listen"`    // addresses ("10.50.0.1" or "10.50.0.1:53"); default: LAN interfaces + loopback
	Upstreams []string          `json:"upstreams"` // default: DNS servers learned on the WAN
	Domain    string            `json:"domain"`    // local domain for DHCP client names (default "lan")
	Hosts     map[string]string `json:"hosts"`     // static name -> addresses (space separated)
	CacheSize int               `json:"cache_size"`

	ListenInterfaces    []string            `json:"listen_interfaces,omitempty"`     // ip dns listen interface IF
	VRFs                []string            `json:"vrfs,omitempty"`                  // ip dns server vrf NAME: serve only these ("default": the global table; svc_vrf.go)
	AccessGroup         string              `json:"access_group,omitempty"`          // ip dns server access-group ACL
	ViewGroup           string              `json:"view_group,omitempty"`            // ip dns server view-group LIST
	InterfaceViewGroups map[string]string   `json:"interface_view_groups,omitempty"` // interface: ip dns view-group LIST
	VRFUpstreams        map[string][]string `json:"vrf_upstreams,omitempty"`         // ip name-server vrf V ...
	Search              []string            `json:"search,omitempty"`                // ip domain list
	Timeout             int                 `json:"timeout,omitempty"`               // ip domain timeout (seconds per try, default 2)
	Retry               int                 `json:"retry,omitempty"`                 // ip domain retry (extra rounds over the servers)
	SourceInterface     string              `json:"source_interface,omitempty"`      // ip domain lookup source-interface
	Records             []DNSRecord         `json:"records,omitempty"`
	HostsFiles          []string            `json:"hosts_files,omitempty"`
	NameLists           []DNSNameList       `json:"name_lists,omitempty"`
	Views               []DNSView           `json:"views,omitempty"`
	ViewLists           []DNSViewList       `json:"view_lists,omitempty"`
	MinTTL              int                 `json:"min_ttl,omitempty"`
	MaxTTL              int                 `json:"max_ttl,omitempty"`      // default 86400
	NegativeTTL         int                 `json:"negative_ttl,omitempty"` // default 3600
	ServeStale          bool                `json:"serve_stale,omitempty"`
	Logging             bool                `json:"logging,omitempty"`
	RateLimit           int                 `json:"rate_limit,omitempty"` // queries per second per client
	Rebind              bool                `json:"rebinding_protection,omitempty"`
	RebindAllow         []string            `json:"rebinding_allow,omitempty"`
	DNS64               []DNS64Config       `json:"dns64,omitempty"`
	PrivateReverse      bool                `json:"private_reverse_zones,omitempty"`
	DNSSEC              *DNSSECConfig       `json:"dnssec,omitempty"`     // ip dns dnssec (dns_dnssec_config.go)
	Blocklists          []DNSBlocklist      `json:"blocklists,omitempty"` // ip dns blocklist (dns_block_config.go)
	Filters             []DNSFilter         `json:"filters,omitempty"`    // ip dns filter
}

func dnsListenAddr(s string) (netip.AddrPort, error) {
	if ap, err := netip.ParseAddrPort(s); err == nil {
		return ap, nil
	}
	a, err := netip.ParseAddr(s)
	if err != nil {
		return netip.AddrPort{}, fmt.Errorf("bad listen address %q", s)
	}
	return netip.AddrPortFrom(a, 53), nil
}

func dnsUpstreamAddr(s string) (netip.AddrPort, error) {
	ap, err := dnsListenAddr(s)
	if err != nil || ap.Addr().Zone() != "" || ap.Port() == 0 {
		return ap, fmt.Errorf("bad upstream %q", s)
	}
	return ap, nil
}

const (
	dnsTypeA    = 1
	dnsTypePTR  = 12
	dnsTypeAAAA = 28
	dnsTypeOPT  = 41

	rcodeServFail = 2
	rcodeNXDomain = 3
)

type dnsQuestion struct {
	Name  string // lower case, no trailing dot
	Type  uint16
	Class uint16
	end   int // offset just past the question
}

// readName decodes a (possibly compressed) domain name starting at off.
// It returns the name and the offset just past it in the original stream.
func readName(b []byte, off int) (string, int, error) {
	labels, end, err := readLabels(b, off)
	return strings.Join(labels, "."), end, err
}

// readLabels is readName keeping the labels apart, as a label may hold a dot.
func readLabels(b []byte, off int) ([]string, int, error) {
	var labels []string
	end, jumps, size := -1, 0, 0
	for {
		if off >= len(b) {
			return nil, 0, errors.New("name out of range")
		}
		l := int(b[off])
		switch {
		case l == 0:
			if end < 0 {
				end = off + 1
			}
			return labels, end, nil
		case l&0xc0 == 0xc0:
			if off+1 >= len(b) || jumps > 20 {
				return nil, 0, errors.New("bad compression pointer")
			}
			if end < 0 {
				end = off + 2
			}
			off = int(binary.BigEndian.Uint16(b[off:]) & 0x3fff)
			jumps++
		default:
			if off+1+l > len(b) {
				return nil, 0, errors.New("label out of range")
			}
			labels = append(labels, string(b[off+1:off+1+l]))
			if size += 1 + l; size > 255 {
				return nil, 0, errors.New("name too long")
			}
			off += 1 + l
		}
	}
}

func parseQuestion(b []byte) (_ *dnsQuestion, err error) {
	defer recoverInput("dns question", &err)
	if len(b) < 12 || binary.BigEndian.Uint16(b[4:]) != 1 {
		return nil, errors.New("expected exactly one question")
	}
	name, off, err := readName(b, 12)
	if err != nil || off+4 > len(b) {
		return nil, errors.New("bad question")
	}
	return &dnsQuestion{Name: strings.ToLower(name), Type: binary.BigEndian.Uint16(b[off:]),
		Class: binary.BigEndian.Uint16(b[off+2:]), end: off + 4}, nil
}

func appendName(b []byte, name string) []byte {
	for _, l := range strings.Split(strings.Trim(name, "."), ".") {
		if l == "" {
			continue
		}
		b = append(b, byte(len(l)))
		b = append(b, l...)
	}
	return append(b, 0)
}

// dnsLabel sanitises a DHCP hostname into a single DNS label.
func dnsLabel(h string) string {
	h = strings.ToLower(h)
	if i := strings.IndexByte(h, '.'); i >= 0 {
		h = h[:i]
	}
	var sb strings.Builder
	for _, r := range h {
		if r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-' {
			sb.WriteRune(r)
		}
	}
	s := strings.Trim(sb.String(), "-")
	if len(s) > 63 {
		s = strings.TrimRight(s[:63], "-")
	}
	return s
}

// sortedKeys is a small helper for stable output.
func sortedKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// ---------------------------------------------------------------- the plan

// dnsPlan is the configuration compiled for the query path. It is replaced as a
// whole when the configuration changes.
type dnsPlan struct {
	cfg          *DNSConfig
	views        map[string]*DNSView // viewKey(vrf, name)
	lists        map[string][]DNSViewListEntry
	nameLists    map[int][]dnsNameRule
	acls         map[string]*dnsACL
	ifVRF        map[string]string       // interface -> VRF
	addrIfs      map[netip.Addr][]string // every interface with the address: VRFs may share one
	wan          map[string]bool
	wanVRF       string
	dns64        map[string]netip.Prefix
	defaultIfs   []string     // interfaces the default listeners use
	defaultAddrs []netip.Addr // DHCP pools given by address
	rebindAllow  []string
	timeout      time.Duration
	sec          *dnssecPlan  // nil: no DNSSEC validation
	filters      []*dnsFilter // blocklists (dns_block.go), in order
	listHosts    map[string]bool
}

type dnsNameRule struct {
	permit bool
	re     *regexp.Regexp
}

type dnsACL struct {
	rules []dnsACLRule
}

type dnsACLRule struct {
	permit bool
	v6     bool
	any    bool
	p      netip.Prefix
}

func (a *dnsACL) permits(x netip.Addr) bool {
	if a == nil {
		return false
	}
	x = x.Unmap()
	for _, r := range a.rules {
		if r.v6 != x.Is6() {
			continue
		}
		if r.any || r.p.Contains(x) {
			return r.permit
		}
	}
	return false
}

func dnsACLEntry(action, src string, v6 bool) (dnsACLRule, bool) {
	r := dnsACLRule{permit: action == "permit", v6: v6}
	if src == "any" || src == "" {
		r.any = true
		return r, true
	}
	if !strings.Contains(src, "/") {
		src += map[bool]string{false: "/32", true: "/128"}[v6]
	}
	p, err := netip.ParsePrefix(src)
	if err != nil || p.Addr().Is6() != v6 {
		return r, false
	}
	r.p = p.Masked()
	return r, true
}

// compileDNS builds the plan from a validated configuration.
func compileDNS(c *Config) (*dnsPlan, error) {
	d := c.DNS
	if d == nil {
		return nil, errors.New("dns is not configured")
	}
	p := &dnsPlan{cfg: d, views: map[string]*DNSView{}, lists: map[string][]DNSViewListEntry{}, nameLists: map[int][]dnsNameRule{},
		acls: map[string]*dnsACL{}, ifVRF: map[string]string{}, addrIfs: map[netip.Addr][]string{}, wan: map[string]bool{},
		dns64: map[string]netip.Prefix{}, rebindAllow: d.RebindAllow, timeout: time.Duration(max(d.Timeout, 1)) * time.Second,
		sec: compileDNSSEC(d.DNSSEC)}
	for i := range d.Views {
		v := &d.Views[i]
		p.views[viewKey(v.VRF, v.Name)] = v
	}
	for _, l := range d.ViewLists {
		es := slices.Clone(l.Entries)
		sort.Slice(es, func(i, j int) bool { return es[i].Order < es[j].Order })
		p.lists[l.Name] = es
	}
	for _, nl := range d.NameLists {
		for _, r := range nl.Rules {
			re, err := regexp.Compile("(?i)" + r.Pattern)
			if err != nil {
				return nil, fmt.Errorf("name-list %d: %w", nl.Number, err)
			}
			p.nameLists[nl.Number] = append(p.nameLists[nl.Number], dnsNameRule{permit: r.Action == "permit", re: re})
		}
	}
	if f := c.Firewall; f != nil {
		for _, l := range f.AccessLists {
			a := p.acl(l.Name)
			for _, e := range l.Entries {
				if r, ok := dnsACLEntry(e.Action, e.Source, false); ok {
					a.rules = append(a.rules, r)
				}
			}
		}
		for _, l := range f.IPv6AccessLists {
			a := p.acl(l.Name)
			for _, e := range l.Entries {
				if r, ok := dnsACLEntry(e.Action, e.Source, true); ok {
					a.rules = append(a.rules, r)
				}
			}
		}
		for _, n := range f.WAN {
			p.wan[n] = true
		}
	}
	if c.WAN != nil {
		p.wan[c.WAN.Interface] = true
		p.wanVRF = c.wanVRF()
	}
	for _, pp := range c.PPPoE {
		if pp.Device != "" {
			p.wan[pp.Device] = true
		}
	}
	for _, ic := range c.Interfaces {
		p.ifVRF[ic.Name] = c.vrfOf(ic.Name)
		for _, a := range ic.Addresses {
			if pfx, err := netip.ParsePrefix(a); err == nil {
				p.addrIfs[pfx.Addr()] = append(p.addrIfs[pfx.Addr()], ic.Name)
			}
		}
	}
	for _, pp := range c.PPPoE {
		p.ifVRF[pp.Device] = c.vrfOf(pp.Device)
	}
	for _, x := range d.DNS64 {
		pfx, ok := nat64PrefixFor(c, x.VRF)
		if x.Prefix != "" {
			pfx, ok = netip.MustParsePrefix(x.Prefix), true
		}
		if !ok {
			return nil, fmt.Errorf("dns64%s: no prefix", vrfSuffix(x.VRF))
		}
		p.dns64[x.VRF] = pfx
	}
	p.compileFilters(c)
	if c.DHCP != nil {
		for _, i := range c.DHCP.Interfaces {
			if i.Network != "" {
				continue // a network pool: its name is no interface (DHCP area)
			}
			if i.Name != "" {
				p.defaultIfs = appendUnique(p.defaultIfs, i.Name)
			} else if a, err := netip.ParseAddr(i.Address); err == nil {
				p.defaultAddrs = append(p.defaultAddrs, a)
			}
		}
	}
	if c.DHCP6 != nil {
		for _, i := range c.DHCP6.Interfaces {
			if !i.relayed() { // DHCP area: a pool for relayed requests has no interface
				p.defaultIfs = appendUnique(p.defaultIfs, i.Name)
			}
		}
	}
	if c.RA != nil {
		for _, i := range c.RA.Interfaces {
			if i.Name != "" {
				p.defaultIfs = appendUnique(p.defaultIfs, i.Name)
			}
		}
	}
	return p, nil
}

func (p *dnsPlan) acl(name string) *dnsACL {
	if p.acls[name] == nil {
		p.acls[name] = &dnsACL{}
	}
	return p.acls[name]
}

func (p *dnsPlan) nameMatch(list int, name string) bool {
	for _, r := range p.nameLists[list] {
		if r.re.MatchString(name) {
			return r.permit
		}
	}
	return false
}

// viewSel is the view a query is answered in.
type viewSel struct {
	key     string
	vrf     string
	name    string
	view    *DNSView   // nil: a default view with no "ip dns view" of its own
	builtin bool       // the default view
	filter  *dnsFilter // blocklists for this query (dns_block.go), nil: none
}

// selectView applies the view list of the client's interface, or the server's,
// as IOS XE does: the first view (in order) whose restrictions the query meets. An
// entry is for the clients of its view's VRF, or of those "restrict source vrf" names.
// Without a match the client's default view answers.
func (p *dnsPlan) selectView(cl dnsClient, name string) viewSel {
	list := p.cfg.InterfaceViewGroups[cl.Iface]
	if list == "" {
		list = p.cfg.ViewGroup
	}
	for _, e := range p.lists[list] {
		if !e.serves(cl.VRF) {
			continue
		}
		if e.SourceACL != "" && !p.acls[e.SourceACL].permits(cl.Addr) {
			continue
		}
		if e.NameGroup != 0 && !p.nameMatch(e.NameGroup, name) {
			continue
		}
		return p.viewSel(e.VRF, e.View)
	}
	return p.viewSel(cl.VRF, "default")
}

// skippedView finds the entry a query would have matched if its client were in the
// view's VRF. The query then goes to the client's default view, and perhaps to public
// servers: that is IOS's rule, but the operator must be able to see it.
func (p *dnsPlan) skippedView(cl dnsClient, name string) (list string, _ *DNSViewListEntry) {
	list = p.cfg.InterfaceViewGroups[cl.Iface]
	if list == "" {
		list = p.cfg.ViewGroup
	}
	for i, e := range p.lists[list] {
		if e.NameGroup != 0 && !e.serves(cl.VRF) && p.nameMatch(e.NameGroup, name) &&
			(e.SourceACL == "" || p.acls[e.SourceACL].permits(cl.Addr)) {
			return list, &p.lists[list][i]
		}
	}
	return "", nil
}

// viewListWarnings names the VRFs that are served by a view list without any entry for
// their clients: the list then does nothing there.
func (p *dnsPlan) viewListWarnings(vrfs []string) []string {
	var out []string
	check := func(list, vrf, where string) {
		es := p.lists[list]
		if len(es) == 0 || slices.ContainsFunc(es, func(e DNSViewListEntry) bool { return e.serves(vrf) }) {
			return
		}
		out = appendUnique(out, fmt.Sprintf("view-list %s has no view for clients in vrf %s%s: their queries use the default view of that vrf (add \"restrict source vrf %s\" to an entry, or a view of the vrf)",
			list, vrf, where, vrf))
	}
	for _, v := range vrfs {
		if v != "" {
			check(p.cfg.ViewGroup, v, "")
		}
	}
	for _, n := range sortedKeys(p.cfg.InterfaceViewGroups) {
		if v := p.ifVRF[n]; v != "" {
			check(p.cfg.InterfaceViewGroups[n], v, " (interface "+n+")")
		}
	}
	return out
}

func (p *dnsPlan) viewSel(vrf, name string) viewSel {
	k := viewKey(vrf, name)
	return viewSel{key: k, vrf: vrf, name: name, view: p.views[k], builtin: name == "default"}
}

// ---------------------------------------------------------------- server

// dnsClient is where a query came from.
type dnsClient struct {
	Addr  netip.Addr
	Iface string // interface of the listening address ("" for loopback or unknown)
	VRF   string
	TCP   bool
}

type dnsStats struct {
	queries, local, cacheHits, misses, forwarded, servfail, nxdomain, refused, formerr atomic.Uint64
	viewSkipped, rateLimited, rebindBlocked, dns64, stale, truncated, tcp, malformed   atomic.Uint64
}

type DNSServer struct {
	log  *slog.Logger
	now  func() time.Time
	plan atomic.Pointer[dnsPlan]

	cache *dnsCache
	stats dnsStats
	// busy counts queries that arrived with every upstream slot taken: answered from
	// the cache or local names, or with SERVFAIL (TCP: connection closed)
	busy atomic.Uint64

	block    dnsBlockState // dns_block.go
	sec      dnssecStats
	secZones secCache // the validator's zones and delegations

	mu         sync.Mutex
	learned    []netip.Addr // upstreams learned on the WAN
	ups        map[string]*dnsUpstream
	static     *dnsZone
	files      map[string][]hostsEntry
	fileState  map[string]string // path -> status for show
	fileStamp  map[string]time.Time
	leases     func() map[string][]netip.Addr // DHCP client hostname -> addresses
	leaseZone  *dnsZone
	leaseAt    time.Time
	leaseGen   uint64 // dhcpLeaseGen when the leases were read
	leaseSig   string
	limiter    *dnsLimiter
	lstate     map[string]*dnsListener
	lanSnap    atomic.Pointer[[]netip.Prefix]
	ownSnap    atomic.Pointer[map[netip.Addr]bool] // the router's addresses
	skipWarned map[string]time.Time                // view entries passed over for the client's VRF, last logged
	reconf     chan struct{}
	ifAddrs    func(name string) ([]netip.Prefix, error) // runtime interface addresses
	allIfAddrs func() (map[string][]netip.Prefix, error)
}

// newDNSServer builds a forwarder from a DNS configuration alone (tests and
// callers without a router configuration).
func newDNSServer(cfg *DNSConfig) *DNSServer {
	p, err := compileDNS(&Config{DNS: cfg})
	if err != nil {
		panic(err)
	}
	return newDNSServerPlan(p)
}

func newDNSServerPlan(p *dnsPlan) *DNSServer {
	d := &DNSServer{log: slog.With("svc", "dns"), now: time.Now, cache: newDNSCache(p.cfg.CacheSize), ups: map[string]*dnsUpstream{},
		files: map[string][]hostsEntry{}, fileState: map[string]string{}, fileStamp: map[string]time.Time{},
		lstate: map[string]*dnsListener{}, reconf: make(chan struct{}, 1), ifAddrs: runtimeIfAddrs, allIfAddrs: runtimeAllIfAddrs}
	d.plan.Store(p)
	d.static = buildStaticZone(p.cfg, d.files)
	d.limiter = newDNSLimiter(p.cfg.RateLimit)
	return d
}

// Reconfigure installs a new plan. The cache survives unless something that
// shaped the cached answers changed: a view's servers (that view's entries), or
// DNS64, rebinding protection or the TTL limits (everything).
func (d *DNSServer) Reconfigure(p *dnsPlan) {
	old := d.plan.Swap(p)
	oc, nc := old.cfg, p.cfg
	if oc.Rebind != nc.Rebind || !slices.Equal(oc.RebindAllow, nc.RebindAllow) || oc.MinTTL != nc.MinTTL || oc.MaxTTL != nc.MaxTTL ||
		oc.NegativeTTL != nc.NegativeTTL || fmt.Sprint(old.dns64) != fmt.Sprint(p.dns64) || dnssecSig(oc) != dnssecSig(nc) {
		d.cache.clear("", nil)
		d.secZones.clear()
	} else if changed := d.changedViews(old, p); changed["*"] {
		d.cache.clear("", nil) // the global servers: every view may fall back to them
		d.secZones.clear()
	} else if len(changed) > 0 {
		d.cache.clear("", func(k string) bool { return changed[k] || changed["*"+viewKeyVRF(k)] })
		d.secZones.clear()
	}
	d.cache.resize(nc.CacheSize)
	d.block.prune(p)
	d.mu.Lock()
	d.limiter = newDNSLimiter(nc.RateLimit)
	d.static = buildStaticZone(nc, d.files)
	d.leaseSig = "" // rebuild with the new domain
	d.pruneUpstreams(p)
	d.mu.Unlock()
	d.kick()
}

// changedViews names the views whose upstream servers differ. "*VRF" marks every
// view of a VRF (its default servers changed).
func (d *DNSServer) changedViews(old, p *dnsPlan) map[string]bool {
	out := map[string]bool{}
	keys := map[string]bool{}
	for k := range old.views {
		keys[k] = true
	}
	for k := range p.views {
		keys[k] = true
	}
	for k := range keys {
		if fmt.Sprint(old.views[k]) != fmt.Sprint(p.views[k]) {
			out[k] = true
		}
	}
	if !slices.Equal(old.cfg.Upstreams, p.cfg.Upstreams) || old.wanVRF != p.wanVRF || old.cfg.SourceInterface != p.cfg.SourceInterface {
		out["*"] = true
	}
	vrfs := map[string]bool{}
	for v := range old.cfg.VRFUpstreams {
		vrfs[v] = true
	}
	for v := range p.cfg.VRFUpstreams {
		vrfs[v] = true
	}
	for v := range vrfs {
		if !slices.Equal(old.cfg.VRFUpstreams[v], p.cfg.VRFUpstreams[v]) {
			out["*"+v] = true
		}
	}
	return out
}

func (d *DNSServer) kick() {
	select {
	case d.reconf <- struct{}{}:
	default:
	}
}

// SetUpstreams installs servers learned on the WAN; they are used by the default
// view when no "ip name-server" is configured.
func (d *DNSServer) SetUpstreams(servers []netip.Addr) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if slices.Equal(d.learned, servers) {
		return
	}
	d.learned = slices.Clone(servers)
	d.pruneUpstreams(d.plan.Load())
	if len(d.plan.Load().cfg.Upstreams) == 0 {
		d.log.Info("upstreams learned on the WAN", "servers", servers)
	}
}

// upstreamSpecs are the servers a view forwards to, with their source interface.
func (d *DNSServer) upstreamSpecs(p *dnsPlan, v viewSel) (specs []DNSForwarder, src string, learned bool) {
	src = p.cfg.SourceInterface
	if v.view != nil {
		specs = v.view.Forwarders
		if v.view.SourceInterface != "" {
			src = v.view.SourceInterface
		}
	}
	if len(specs) == 0 && !v.builtin {
		if dv := p.views[viewKey(v.vrf, "default")]; dv != nil {
			specs = dv.Forwarders
			if src == p.cfg.SourceInterface && dv.SourceInterface != "" {
				src = dv.SourceInterface
			}
		}
	}
	if len(specs) > 0 {
		return specs, src, false
	}
	fromStrings := func(list []string, vrf string) []DNSForwarder {
		var out []DNSForwarder
		for _, s := range list {
			ap, err := dnsUpstreamAddr(s)
			if err != nil {
				continue
			}
			f := DNSForwarder{Address: ap.Addr().String(), VRF: vrf}
			if ap.Port() != 53 {
				f.Port = int(ap.Port())
			}
			out = append(out, f)
		}
		return out
	}
	if ups := p.cfg.VRFUpstreams[v.vrf]; v.vrf != "" && len(ups) > 0 {
		return fromStrings(ups, v.vrf), src, false
	}
	if len(p.cfg.Upstreams) > 0 {
		return fromStrings(p.cfg.Upstreams, ""), src, false
	}
	for _, a := range d.learned {
		specs = append(specs, DNSForwarder{Address: a.String(), VRF: p.wanVRF})
	}
	return specs, src, true
}

// upstreamsFor returns the upstream objects of a view, creating them on first use.
func (d *DNSServer) upstreamsFor(p *dnsPlan, v viewSel) []*dnsUpstream {
	d.mu.Lock()
	defer d.mu.Unlock()
	specs, src, learned := d.upstreamSpecs(p, v)
	out := make([]*dnsUpstream, 0, len(specs))
	for _, f := range specs {
		k := upstreamKey(f, src)
		u := d.ups[k]
		if u == nil {
			u = newDNSUpstream(f, src)
			u.learned = learned
			d.ups[k] = u
		}
		out = append(out, u)
	}
	return out
}

// pruneUpstreams drops upstream objects no view uses any more (d.mu held).
func (d *DNSServer) pruneUpstreams(p *dnsPlan) {
	keep := map[string]bool{}
	for _, v := range d.allViews(p) {
		specs, src, _ := d.upstreamSpecs(p, v)
		for _, f := range specs {
			keep[upstreamKey(f, src)] = true
		}
	}
	for k, u := range d.ups {
		if !keep[k] {
			u.close()
			delete(d.ups, k)
		}
	}
}

// allViews lists every view a query can end up in.
func (d *DNSServer) allViews(p *dnsPlan) []viewSel {
	vrfs := map[string]bool{"": true}
	for v := range p.cfg.VRFUpstreams {
		vrfs[v] = true
	}
	for _, v := range p.ifVRF {
		vrfs[v] = true
	}
	var out []viewSel
	seen := map[string]bool{}
	for v := range vrfs {
		s := p.viewSel(v, "default")
		out = append(out, s)
		seen[s.key] = true
	}
	for _, v := range p.cfg.Views {
		if s := p.viewSel(v.VRF, v.Name); !seen[s.key] {
			out = append(out, s)
			seen[s.key] = true
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].key < out[j].key })
	return out
}

// zones returns the static zone and the DHCP clients' zone, rebuilding the latter
// when the leases changed: at once after a change by the DHCP server, else (leases that
// expire) looked at once a second at most.
func (d *DNSServer) zones(p *dnsPlan) []*dnsZone {
	d.mu.Lock()
	defer d.mu.Unlock()
	now, gen := d.now(), dhcpLeaseGen.Load()
	if d.leases != nil && (d.leaseZone == nil || gen != d.leaseGen || now.Sub(d.leaseAt) >= time.Second || now.Before(d.leaseAt)) {
		d.leaseAt, d.leaseGen = now, gen
		l := d.leases()
		sig := fmt.Sprint(l)
		if sig != d.leaseSig || d.leaseZone == nil {
			d.leaseSig = sig
			d.leaseZone = buildLeaseZone(l, p.cfg.Domain, d.static)
		}
	}
	if d.leaseZone == nil {
		return []*dnsZone{d.static}
	}
	return []*dnsZone{d.static, d.leaseZone}
}

// ---------------------------------------------------------------- resolution

// answeredLocally is an ended context: Resolve given it answers from local names and
// the cache, and with SERVFAIL anything that would need an upstream server.
var answeredLocally = func() context.Context {
	c, cancel := context.WithCancel(context.Background())
	cancel()
	return c
}()

// Resolve produces the response to one query message from a client, or nil when
// nothing must be sent (not a query, unparseable).
func (d *DNSServer) Resolve(ctx context.Context, req []byte, cl dnsClient) []byte {
	start := time.Now()
	q, err := parseDNSMsg(req)
	if err != nil {
		d.stats.malformed.Add(1)
		if len(req) >= 12 && req[2]&0x80 == 0 {
			d.stats.formerr.Add(1)
			b := append([]byte(nil), req[:12]...) // the header alone, counts zeroed
			b[2] = 0x80 | b[2]&0x79
			b[3] = 0x80 | rcodeFormErr
			clear(b[4:])
			return b
		}
		return nil
	}
	if q.flag(dnsFlagQR) {
		return nil // a response: never answer one (reflection loops)
	}
	d.stats.queries.Add(1)
	if cl.TCP {
		d.stats.tcp.Add(1)
	}
	p := d.plan.Load()
	res := &dnsMsg{}
	how := ""
	switch {
	case q.opcode() != dnsOpQuery:
		res.setRcode(rcodeNotImp)
	case !q.HasQ || q.QType == dnsTypeOPT || q.QType == dnsTypeTSIG:
		res.setRcode(rcodeFormErr)
	case q.EDNS != nil && q.EDNS.Version > 0:
		res.EDNS = &dnsEDNS{}
		res.setRcode(rcodeBadVers)
	case q.QType == dnsTypeAXFR || q.QType == dnsTypeIXFR || q.QClass != dnsClassIN && q.QClass != dnsClassANY:
		res.setRcode(rcodeRefused)
	case !d.allowed(p, cl):
		d.stats.refused.Add(1)
		res.setRcode(rcodeRefused)
		how = "refused"
	default:
		do := q.EDNS != nil && q.EDNS.DO
		v := p.selectView(cl, q.qkey())
		if v.builtin {
			if list, e := p.skippedView(cl, q.qkey()); e != nil {
				d.stats.viewSkipped.Add(1)
				d.warnSkipped(list, e, cl, v)
			}
		}
		v.filter = d.filterFor(p, cl, v, q.QName)
		res, how = d.answer(ctx, p, v, q.QName, q.QType, q.QClass, do, q.flag(dnsFlagCD), 0)
		if f := nbarDNS.Load(); f != nil {
			(*f)(cl.Addr, q, res) // policy routing by application (nbar_unit.go); never waits
		}
		if p.cfg.Logging {
			defer func() {
				d.log.Info("query", "client", cl.Addr, "view", v.key, "name", q.qkey(), "type", dnsTypeString(q.QType),
					"rcode", dnsRcodeString(res.rcode()), "from", how, "answers", len(res.Answer), "ms", time.Since(start).Milliseconds())
			}()
		}
	}
	switch res.rcode() {
	case rcodeServFail:
		d.stats.servfail.Add(1)
	case rcodeNXDomain:
		d.stats.nxdomain.Add(1)
	case rcodeFormErr:
		d.stats.formerr.Add(1)
	}
	return d.reply(q, res, cl)
}

// warnSkipped logs, at most once in ten minutes for an entry and a VRF, that a view's
// names are being answered elsewhere.
func (d *DNSServer) warnSkipped(list string, e *DNSViewListEntry, cl dnsClient, v viewSel) {
	key := fmt.Sprintf("%s|%d|%s", list, e.Order, cl.VRF)
	d.mu.Lock()
	now := d.now()
	last, seen := d.skipWarned[key]
	if seen && now.Sub(last) < 10*time.Minute {
		d.mu.Unlock()
		return
	}
	if d.skipWarned == nil {
		d.skipWarned = map[string]time.Time{}
	}
	d.skipWarned[key] = now
	d.mu.Unlock()
	d.log.Warn("a name of a split DNS view was asked from another vrf and is answered by the default view there",
		"view-list", list, "view", viewLabel(e.VRF, e.View), "client-vrf", orStr(cl.VRF, svcVRFDefault), "answered-by", v.key,
		"fix", "restrict source vrf "+orStr(cl.VRF, svcVRFDefault)+" under the view-list entry")
}

// reply builds the response for the client: its ID, question and flags, our EDNS
// record if it sent one, and truncation to its UDP limit.
func (d *DNSServer) reply(q, res *dnsMsg, cl dnsClient) []byte {
	m := &dnsMsg{ID: q.ID, QName: q.QName, QType: q.QType, QClass: q.QClass, HasQ: q.HasQ,
		Answer: res.Answer, Auth: res.Auth, Extra: res.Extra}
	m.Flags = dnsFlagQR | dnsFlagRA | q.Flags&(dnsFlagRD|dnsFlagCD) | uint16(q.opcode())<<11
	m.Flags |= res.Flags & dnsFlagAA
	if res.flag(dnsFlagAD) && (q.flag(dnsFlagAD) || q.EDNS != nil && q.EDNS.DO) {
		m.Flags |= dnsFlagAD // RFC 6840 5.8; validated here, or without validation the upstream's word
	}
	limit := 512
	if q.EDNS != nil {
		m.EDNS = &dnsEDNS{Size: dnsEDNSSize, DO: q.EDNS.DO}
		limit = int(min(max(q.EDNS.Size, 512), dnsMaxUDPSize))
		if res.ede != 0 {
			m.EDNS.Options = edeOption(res.ede, res.why) // RFC 8914
		}
	}
	m.setRcode(res.rcode())
	if cl.TCP {
		limit = 65535
	}
	b := m.pack(limit)
	if len(b) >= 4 && b[2]&0x02 != 0 {
		d.stats.truncated.Add(1)
	}
	return b
}

func rcodeMsg(rc int) *dnsMsg {
	m := &dnsMsg{}
	m.setRcode(rc)
	return m
}

// answer resolves a question in a view: local records, then the cache and the
// upstream servers, then DNS64. CNAMEs of local records are followed.
func (d *DNSServer) answer(ctx context.Context, p *dnsPlan, v viewSel, qname []byte, qtype, qclass uint16, do, cd bool, depth int) (*dnsMsg, string) {
	name := nameKey(qname)
	zones := d.zones(p)
	if lr := lookupLocal(zones, p.cfg.Domain, v.vrf, v.name, qname, qtype); lr.auth {
		d.stats.local.Add(1)
		m := &dnsMsg{Flags: dnsFlagAA, Answer: lr.answer}
		if lr.cname != nil && depth < 8 {
			sub, how := d.answer(ctx, p, v, lr.cname, qtype, qclass, do, cd, depth+1)
			m.Answer = append(m.Answer, sub.Answer...)
			m.Auth = sub.Auth
			m.setRcode(sub.rcode())
			if how != "local" {
				m.Flags &^= dnsFlagAA
			}
			return m, "local"
		}
		if len(lr.answer) == 0 {
			if !lr.exists {
				m.setRcode(rcodeNXDomain)
			}
			if nameUnder(name, p.cfg.Domain) {
				m.Auth = []dnsRR{localSOA(p.cfg.Domain)}
			}
		}
		return m, "local"
	}
	// a single label ("nas") is looked up under the local domain and the search list
	if !strings.Contains(name, ".") && name != "" && (qtype == dnsTypeA || qtype == dnsTypeAAAA || qtype == dnsTypeANY) {
		for _, suffix := range append([]string{p.cfg.Domain}, p.cfg.Search...) {
			full := append(slices.Clone(qname[:len(qname)-1]), mustNameWire(suffix)...)
			if lr := lookupLocal(zones, p.cfg.Domain, v.vrf, v.name, full, qtype); lr.exists {
				d.stats.local.Add(1)
				cn := dnsRR{Name: qname, Type: dnsTypeCNAME, Class: dnsClassIN, TTL: dnsLocalTTL, Data: full}
				return &dnsMsg{Flags: dnsFlagAA, Answer: append([]dnsRR{cn}, lr.answer...)}, "local"
			}
		}
	}
	if p.cfg.PrivateReverse && v.builtin {
		if z, ok := inRFC6303(name); ok {
			d.stats.local.Add(1)
			m := &dnsMsg{Flags: dnsFlagAA, Auth: []dnsRR{localSOA(z)}}
			m.setRcode(rcodeNXDomain)
			return m, "local"
		}
	}
	if pfx, ok := p.dns64[v.vrf]; ok && qtype == dnsTypePTR && depth == 0 {
		if a, ok := reverseAddr(name); ok && pfx.Contains(a) {
			if v4, ok := nat64Extract(pfx, a); ok {
				// RFC 6147 5.3.1: the PTR of a synthesized address is the IPv4 address's
				target := mustNameWire(reverseName(v4))
				sub, how := d.answer(ctx, p, v, target, dnsTypePTR, qclass, do, cd, depth+1)
				m := sub.clone()
				m.Answer = append([]dnsRR{{Name: qname, Type: dnsTypeCNAME, Class: dnsClassIN, TTL: 600, Data: target}}, sub.Answer...)
				m.Flags &^= dnsFlagAA
				return m, how
			}
		}
	}
	if v.filter != nil && depth == 0 { // names of the local zone, and what they are aliases of, are not filtered
		if m, how := d.blocked(v.filter, qname, qtype, nil); m != nil {
			return m, how
		}
		m, how := d.outside(ctx, p, v, qname, qtype, qclass, do, cd)
		if b, bhow := d.blocked(v.filter, qname, qtype, m); b != nil {
			return b, bhow
		}
		return m, how
	}
	return d.outside(ctx, p, v, qname, qtype, qclass, do, cd)
}

// outside answers from the cache or the upstream servers, with DNS64.
func (d *DNSServer) outside(ctx context.Context, p *dnsPlan, v viewSel, qname []byte, qtype, qclass uint16, do, cd bool) (*dnsMsg, string) {
	m, how := d.forwarded(ctx, p, v, qname, qtype, qclass, do, cd)
	if pfx, ok := p.dns64[v.vrf]; ok && qtype == dnsTypeAAAA && !(cd && do) && m.rcode() == rcodeOK && !hasRealAAAA(m) {
		if am, _ := d.forwarded(ctx, p, v, qname, dnsTypeA, qclass, do, cd); am.rcode() == rcodeOK {
			if syn := synthesizeDNS64(m, am, pfx); syn != nil {
				d.stats.dns64.Add(1)
				return syn, how + "+dns64"
			}
		}
	}
	return m, how
}

// hasRealAAAA reports AAAA records other than IPv4-mapped ones (RFC 6147 5.1.4).
func hasRealAAAA(m *dnsMsg) bool {
	for _, rr := range m.Answer {
		if rr.Type == dnsTypeAAAA {
			if a, ok := netip.AddrFromSlice(rr.Data); ok && !a.Is4In6() {
				return true
			}
		}
	}
	return false
}

// synthesizeDNS64 builds an AAAA answer from an A answer (RFC 6147 5.1): the A
// answer's CNAMEs, then each address embedded in the prefix. With the well-known
// prefix, private IPv4 addresses are not translated (RFC 6052 3.1).
func synthesizeDNS64(aaaa, a *dnsMsg, pfx netip.Prefix) *dnsMsg {
	wkp := pfx == netip.MustParsePrefix("64:ff9b::/96")
	negTTL := uint32(600)
	for _, rr := range aaaa.Auth {
		if rr.Type == dnsTypeSOA {
			if mn, ok := soaMinimum(rr); ok {
				negTTL = min(rr.TTL, mn)
			}
		}
	}
	out := &dnsMsg{Flags: a.Flags &^ (dnsFlagAA | dnsFlagAD)} // never AD on synthesized records (RFC 6147 5.5)
	n := 0
	for _, rr := range a.Answer {
		switch rr.Type {
		case dnsTypeCNAME, dnsTypeDNAME:
			out.Answer = append(out.Answer, rr)
		case dnsTypeA:
			v4, ok := netip.AddrFromSlice(rr.Data)
			if !ok || wkp && (v4.IsPrivate() || v4.IsLoopback() || v4.IsLinkLocalUnicast() || v4.IsUnspecified()) {
				continue
			}
			s := rr
			s.Type = dnsTypeAAAA
			s.TTL = min(rr.TTL, negTTL)
			s.Data = nat64Embed(pfx, v4).AsSlice()
			out.Answer = append(out.Answer, s)
			n++
		}
	}
	if n == 0 {
		return nil
	}
	return out
}

// forwarded answers from the cache or the upstream servers.
func (d *DNSServer) forwarded(ctx context.Context, p *dnsPlan, v viewSel, qname []byte, qtype, qclass uint16, do, cd bool) (*dnsMsg, string) {
	if p.dnssecApplies(cd) {
		return d.validatedForward(ctx, p, v, qname, qtype, qclass, do)
	}
	key := dnsCacheKey{View: v.key, Name: nameKey(qname), Type: qtype, Class: qclass, DO: do, CD: cd}
	now := d.now()
	if e := d.cache.get(key, now, false); e != nil {
		d.stats.cacheHits.Add(1)
		return e.agedCopy(now), "cache"
	}
	d.stats.misses.Add(1)
	ups := d.upstreamsFor(p, v)
	stale := func() (*dnsMsg, string) {
		if p.cfg.ServeStale {
			if e := d.cache.get(key, now, true); e != nil {
				d.stats.stale.Add(1)
				return e.agedCopy(now), "stale"
			}
		}
		return rcodeMsg(rcodeServFail), "servfail"
	}
	if len(ups) == 0 {
		return stale()
	}
	uq := &dnsMsg{ID: newQueryID(), Flags: dnsFlagRD, QName: qname, QType: qtype, QClass: qclass, HasQ: true,
		EDNS: &dnsEDNS{Size: dnsEDNSSize, DO: do}}
	if cd {
		uq.Flags |= dnsFlagCD
	}
	resp, from := d.ask(ctx, p, ups, uq)
	if resp == nil {
		return stale()
	}
	d.stats.forwarded.Add(1)
	rc := resp.rcode()
	resp.EDNS = nil
	resp.Extra = slices.DeleteFunc(resp.Extra, func(rr dnsRR) bool { return rr.Type == dnsTypeTSIG || rr.Type == dnsTypeOPT })
	if rc > 15 {
		rc = rcodeServFail
	}
	resp.setRcode(rc)
	if rc == rcodeServFail || rc == rcodeRefused {
		if m, how := stale(); how == "stale" {
			return m, how
		}
		return rcodeMsg(rcodeServFail), "servfail"
	}
	if p.cfg.Rebind && !d.rebindAllowed(p, nameKey(qname)) {
		if n := filterRebind(resp); n > 0 {
			d.stats.rebindBlocked.Add(uint64(n))
			d.log.Warn("possible DNS rebinding: private addresses removed from a public answer", "name", nameKey(qname), "server", from, "removed", n)
		}
	}
	clampTTLs(resp, uint32(p.cfg.MinTTL), uint32(p.cfg.MaxTTL), uint32(p.cfg.NegativeTTL))
	if ttl, neg, ok := cacheTTLs(resp, uint32(p.cfg.MinTTL), uint32(p.cfg.MaxTTL), uint32(p.cfg.NegativeTTL)); ok && ttl > 0 {
		d.cache.put(key, resp, now, time.Duration(ttl)*time.Second, neg)
	}
	if p.sec != nil {
		resp.setFlag(dnsFlagAD, false) // CD: passed on unvalidated; the client checks
	}
	return resp.clone(), "upstream " + from
}

// clampTTLs puts every record TTL within the cache limits; the SOA of a negative
// answer within the negative limit.
func clampTTLs(m *dnsMsg, lo, hi, neg uint32) {
	for _, s := range [][]dnsRR{m.Answer, m.Auth, m.Extra} {
		for i := range s {
			if s[i].Type == dnsTypeSOA && !hasAnswerFor(m) {
				// RFC 2308 section 5: the SOA of a negative answer lives min(TTL, MINIMUM)
				if mn, ok := soaMinimum(s[i]); ok {
					s[i].TTL = min(s[i].TTL, mn)
				}
				s[i].TTL = min(s[i].TTL, neg)
				continue
			}
			s[i].TTL = min(max(s[i].TTL, lo), hi)
		}
	}
}

// ask tries the servers in order, healthy ones first, for 1 + retry rounds. A
// SERVFAIL or REFUSED answer moves on to the next server; a server that answers
// FORMERR or NOTIMP to EDNS is asked again without it (RFC 6891 section 7).
func (d *DNSServer) ask(ctx context.Context, p *dnsPlan, ups []*dnsUpstream, q *dnsMsg) (*dnsMsg, string) {
	now := d.now()
	order := make([]*dnsUpstream, 0, len(ups))
	var down []*dnsUpstream
	for _, u := range ups {
		if u.usable(now) {
			order = append(order, u)
		} else {
			down = append(down, u)
		}
	}
	order = append(order, down...)
	var last *dnsMsg
	lastFrom := ""
	for round := 0; round <= p.cfg.Retry; round++ {
		for _, u := range order {
			if ctx.Err() != nil {
				return last, lastFrom
			}
			t0 := time.Now()
			r, err := u.exchange(ctx, q, p.timeout)
			if err == nil && (r.rcode() == rcodeFormErr || r.rcode() == rcodeNotImp) && q.EDNS != nil {
				plain := *q
				plain.EDNS = nil
				r, err = u.exchange(ctx, &plain, p.timeout)
			}
			u.result(d.now(), time.Since(t0), err)
			if err != nil {
				d.log.Debug("upstream failed", "server", u.addr, "err", err)
				continue
			}
			if rc := r.rcode(); rc == rcodeServFail || rc == rcodeRefused || rc == rcodeFormErr || rc == rcodeNotImp {
				last, lastFrom = r, u.addr.String()
				continue
			}
			return r, u.addr.String()
		}
	}
	return last, lastFrom
}

// rebindAllowed reports whether a name is under a domain exempt from rebinding
// protection, or under the local domain.
func (d *DNSServer) rebindAllowed(p *dnsPlan, name string) bool {
	if nameUnder(name, p.cfg.Domain) {
		return true
	}
	for _, a := range p.rebindAllow {
		if nameUnder(name, strings.Trim(strings.ToLower(a), ".")) {
			return true
		}
	}
	return false
}

// dnsPrivate are the addresses a public name must not resolve to (rebinding).
var dnsPrivate = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"), netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("127.0.0.0/8"), netip.MustParsePrefix("169.254.0.0/16"), netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.168.0.0/16"), netip.MustParsePrefix("::/127"), netip.MustParsePrefix("fc00::/7"),
	netip.MustParsePrefix("fe80::/10"),
}

func isPrivateDNSAddr(a netip.Addr) bool {
	a = a.Unmap()
	for _, p := range dnsPrivate {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// filterRebind removes A and AAAA records with private addresses from an answer
// and returns how many went.
func filterRebind(m *dnsMsg) int {
	n := 0
	for _, s := range []*[]dnsRR{&m.Answer, &m.Extra} {
		*s = slices.DeleteFunc(*s, func(rr dnsRR) bool {
			if rr.Type != dnsTypeA && rr.Type != dnsTypeAAAA {
				return false
			}
			a, ok := netip.AddrFromSlice(rr.Data)
			if ok && isPrivateDNSAddr(a) {
				n++
				return true
			}
			return false
		})
	}
	return n
}

// ---------------------------------------------------------------- status

type DNSStatus struct {
	VRFs        []string            `json:"vrfs,omitempty"`     // ip dns server vrf
	Warnings    []string            `json:"warnings,omitempty"` // view lists that do nothing in a VRF
	Listen      []string            `json:"listen"`
	Listeners   []DNSListenerStatus `json:"listeners"`
	Upstreams   []string            `json:"upstreams"`
	Servers     []DNSUpstreamStatus `json:"servers"`
	Views       []DNSViewStatus     `json:"views,omitempty"`
	Domain      string              `json:"domain"`
	Search      []string            `json:"search,omitempty"`
	Access      string              `json:"access"`
	Cached      int                 `json:"cached"`
	CacheSize   int                 `json:"cache_size"`
	Evicted     uint64              `json:"cache_evicted"`
	Hits        uint64              `json:"cache_hits"`
	Misses      uint64              `json:"cache_misses"`
	Busy        uint64              `json:"busy,omitempty"` // queries met with every upstream slot taken
	Stats       map[string]uint64   `json:"statistics"`
	Local       map[string]string   `json:"local_names"`
	HostsFiles  map[string]string   `json:"hosts_files,omitempty"`
	DNS64       map[string]string   `json:"dns64,omitempty"`
	Rebind      bool                `json:"rebinding_protection,omitempty"`
	ServeStale  bool                `json:"serve_stale,omitempty"`
	RateLimit   int                 `json:"rate_limit,omitempty"`
	QueryLogged bool                `json:"logging,omitempty"`
}

type DNSViewStatus struct {
	View    string   `json:"view"`
	Servers []string `json:"servers"`
	Learned bool     `json:"learned,omitempty"`
}

func (d *DNSServer) Status() DNSStatus {
	p := d.plan.Load()
	now := d.now()
	s := DNSStatus{VRFs: p.cfg.VRFs, Domain: p.cfg.Domain, Search: p.cfg.Search, Cached: d.cache.len(), CacheSize: p.cfg.CacheSize,
		Hits: d.stats.cacheHits.Load(), Misses: d.stats.misses.Load(), Busy: d.busy.Load(), Local: map[string]string{},
		Rebind: p.cfg.Rebind, ServeStale: p.cfg.ServeStale, RateLimit: p.cfg.RateLimit, QueryLogged: p.cfg.Logging}
	d.cache.mu.Lock()
	s.Evicted = d.cache.evict
	d.cache.mu.Unlock()
	s.Access = "clients on connected LAN subnets and the router itself"
	if p.cfg.AccessGroup != "" {
		s.Access = "access-group " + p.cfg.AccessGroup
	}
	st := &d.stats
	s.Stats = map[string]uint64{"queries": st.queries.Load(), "local": st.local.Load(), "cache_hits": st.cacheHits.Load(),
		"forwarded": st.forwarded.Load(), "servfail": st.servfail.Load(), "nxdomain": st.nxdomain.Load(), "refused": st.refused.Load(),
		"formerr": st.formerr.Load(), "rate_limited": st.rateLimited.Load(), "rebinding_blocked": st.rebindBlocked.Load(),
		"dns64_synthesized": st.dns64.Load(), "served_stale": st.stale.Load(), "truncated": st.truncated.Load(), "tcp": st.tcp.Load(),
		"malformed": st.malformed.Load(), "view_vrf_mismatch": st.viewSkipped.Load(),
		"blocked": d.block.total.Load()}
	for _, l := range d.listenerStatus() {
		s.Listeners = append(s.Listeners, l)
		if l.State == "listening" {
			s.Listen = append(s.Listen, l.Address)
		}
	}
	var vrfs []string
	for _, l := range s.Listeners {
		vrfs = appendUnique(vrfs, l.VRF)
	}
	s.Warnings = p.viewListWarnings(vrfs)
	for _, v := range d.allViews(p) {
		d.mu.Lock()
		specs, _, learned := d.upstreamSpecs(p, v)
		d.mu.Unlock()
		vs := DNSViewStatus{View: v.key, Learned: learned}
		for _, f := range specs {
			vs.Servers = append(vs.Servers, forwarderString(f))
		}
		s.Views = append(s.Views, vs)
		if v.key == "default" {
			s.Upstreams = vs.Servers
		}
	}
	d.mu.Lock()
	for _, k := range sortedKeys(d.ups) {
		s.Servers = append(s.Servers, d.ups[k].status(now))
	}
	if len(d.fileState) > 0 {
		s.HostsFiles = map[string]string{}
		for k, v := range d.fileState {
			s.HostsFiles[k] = v
		}
	}
	d.mu.Unlock()
	for _, z := range d.zones(p) {
		for _, e := range z.entries() {
			if (e.Type == "A" || e.Type == "AAAA") && e.VRF == "" && e.View == "" && !strings.HasPrefix(e.Name, "*") {
				if old := s.Local[e.Name]; old != "" {
					s.Local[e.Name] = old + " " + e.Data
				} else {
					s.Local[e.Name] = e.Data
				}
			}
		}
	}
	if len(p.dns64) > 0 {
		s.DNS64 = map[string]string{}
		for v, pfx := range p.dns64 {
			s.DNS64[viewKey(v, "default")] = pfx.String()
		}
	}
	return s
}

func forwarderString(f DNSForwarder) string {
	s := netip.AddrPortFrom(netip.MustParseAddr(f.Address), uint16(f.port())).String()
	switch {
	case f.TLS != "":
		s += " tls " + f.TLS
	case f.HTTPS != "":
		s += " https " + f.HTTPS
	}
	if f.VRF != "" {
		s += " vrf " + f.VRF
	}
	return s
}

// Hosts lists the local records (show hosts).
func (d *DNSServer) Hosts() []DNSHostEntry {
	var out []DNSHostEntry
	for _, z := range d.zones(d.plan.Load()) {
		out = append(out, z.entries()...)
	}
	sortHostEntries(out)
	return out
}

// CacheList and CacheClear serve "show dns cache" and "clear dns cache".
func (d *DNSServer) CacheList(name string, limit int) ([]DNSCacheEntry, int) {
	return d.cache.list(strings.Trim(strings.ToLower(name), "."), d.now(), limit)
}

func (d *DNSServer) CacheClear(name string) int {
	d.secZones.clear()
	return d.cache.clear(strings.Trim(strings.ToLower(name), "."), nil)
}
