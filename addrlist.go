package main

// ============================================================================
// Address lists: the members of a network object group that come from a URL (threat
// feeds, the ranges of cloud providers, the prefixes of a country).
//
//	address-list DROP
//	 url https://lists.example.com/drop.txt
//	 refresh 3600
//	 exclude private
//	object-group network BLOCKED
//	 address-list DROP
//
// (VyOS: "firewall group remote-group"; FortiOS: "external-resource". IOS has none.)
// listfetch.go fetches the document and decides whether it may replace the one in use;
// this file reads it (addrlist_parse.go), cuts out what is excluded, and keeps the result
// as merged ranges (iprange.go). nftset.go keeps the nftables sets of the groups that use
// a list equal to it, in place.
//
// A list that was never loaded matches nothing: a permit entry permits nobody, a deny
// entry denies nobody.
// ============================================================================

import (
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
)

// AddressList is one "address-list NAME" block.
type AddressList struct {
	Name        string `json:"name"`
	Description string `json:"description,omitempty"`
	ListSource
	Format     *AddrListFormat `json:"format,omitempty"`      // nil: text
	MaxEntries int             `json:"max_entries,omitempty"` // default 500000
	// Exclude cuts addresses out of the list: "private", "connected" or a prefix
	Exclude []string `json:"exclude,omitempty"`
}

const (
	addrListDefMax = 500000
	addrListMaxMax = 2000000
)

func (l *AddressList) maxEntries() int { return orInt(l.MaxEntries, addrListDefMax) }

func (l *AddressList) format() AddrListFormat {
	if l.Format == nil {
		return AddrListFormat{Type: "text"}
	}
	return *l.Format
}

func (c *Config) addressList(name string) *AddressList {
	for i := range c.AddressLists {
		if c.AddressLists[i].Name == name {
			return &c.AddressLists[i]
		}
	}
	return nil
}

func validateAddressLists(c *Config) error {
	seen := map[string]bool{}
	for i := range c.AddressLists {
		l := &c.AddressLists[i]
		if err := validObjName(l.Name); err != nil {
			return fmt.Errorf("address-list: bad name %q", l.Name)
		}
		if seen[l.Name] {
			return fmt.Errorf("address-list %s is configured twice", l.Name)
		}
		seen[l.Name] = true
		fail := func(err error) error { return fmt.Errorf("address-list %s: %w", l.Name, err) }
		if err := l.ListSource.validate(c); err != nil {
			return fail(err)
		}
		if l.Format != nil {
			if err := l.Format.validate(); err != nil {
				return fail(err)
			}
		}
		if l.MaxEntries < 0 || l.MaxEntries > addrListMaxMax {
			return fail(fmt.Errorf("max-entries %d: 1-%d", l.MaxEntries, addrListMaxMax))
		}
		for _, x := range l.Exclude {
			if x != "private" && x != "connected" {
				if _, err := ogPrefix(x); err != nil {
					return fail(fmt.Errorf("exclude %q: private, connected or a prefix", x))
				}
			}
		}
	}
	for _, g := range c.ObjectGroups {
		for _, e := range g.Entries {
			if e.List != "" && !seen[e.List] {
				return fmt.Errorf("object-group %s: address-list %s is not configured", g.Name, e.List)
			}
		}
	}
	return nil
}

// addrListPrivate is what "exclude private" cuts out: addresses that no list from the
// Internet can mean, because they are not unique (RFC 6890) or not unicast.
var addrListPrivate = func() *ipSet {
	s := &ipSet{}
	for _, p := range []string{"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12",
		"192.168.0.0/16", "224.0.0.0/3", "::/127", "fc00::/7", "fe80::/10", "ff00::/8"} {
		s.addPrefix(netip.MustParsePrefix(p))
	}
	s.merge()
	return s
}()

// routerNets are the networks on the router's interfaces, in every VRF; tests replace it.
var routerNets = func() []netip.Prefix {
	as, err := net.InterfaceAddrs()
	if err != nil {
		return nil
	}
	var out []netip.Prefix
	for _, a := range as {
		if p, err := netip.ParsePrefix(a.String()); err == nil && !p.Addr().IsLoopback() && !p.Addr().IsLinkLocalUnicast() {
			out = append(out, p)
		}
	}
	slices.SortFunc(out, func(a, b netip.Prefix) int { return strings.Compare(a.String(), b.String()) })
	return slices.Compact(out)
}

// ---------------------------------------------------------------------------
// the lists in use

type addrListStore struct {
	m atomic.Pointer[map[string]*ipSet]
}

var addrLists = func() *addrListStore {
	s := &addrListStore{}
	s.m.Store(&map[string]*ipSet{})
	return s
}()

// get returns a list's addresses, nil when it was never loaded.
func (s *addrListStore) get(name string) *ipSet { return (*s.m.Load())[name] }

var addrListWrite sync.Mutex

func (s *addrListStore) change(f func(map[string]*ipSet)) {
	addrListWrite.Lock()
	defer addrListWrite.Unlock()
	n := map[string]*ipSet{}
	for k, v := range *s.m.Load() {
		n[k] = v
	}
	f(n)
	s.m.Store(&n)
}

// readAddressList parses a document and cuts out what is excluded.
func readAddressList(l AddressList, own []netip.Prefix, body []byte) (listContent, error) {
	c := listContent{}
	set := &ipSet{}
	f := l.format()
	all := 0 // entries that mean every address
	err := f.parse(body, &c, func(s ipSpan, v6 bool) error {
		if s.lo == (ip128{}) && s.hi == ipLast(v6) {
			all++
			return nil
		}
		if c.Entries++; c.Entries > l.maxEntries() {
			return fmt.Errorf("more than max-entries %d entries", l.maxEntries())
		}
		set.add(s, v6)
		return nil
	})
	if err != nil {
		return c, err
	}
	set.merge()
	if all > 0 {
		c.Warnings = append(c.Warnings, "the list holds 0.0.0.0/0 or ::/0; ignored")
	}
	cut, connected := &ipSet{}, false
	for _, x := range l.Exclude {
		switch x {
		case "private":
			cut.v4, cut.v6 = append(cut.v4, addrListPrivate.v4...), append(cut.v6, addrListPrivate.v6...)
		case "connected":
			connected = true
			for _, p := range own {
				cut.addPrefix(p)
			}
		default:
			if p, err := ogPrefix(x); err == nil {
				cut.addPrefix(p)
			}
		}
	}
	cut.merge()
	set = &ipSet{subtractSpans(set.v4, cut.v4), subtractSpans(set.v6, cut.v6)}
	// what would hurt if the list is used to deny
	var hit []string
	if !connected {
		for _, p := range own {
			if set.contains(p.Addr()) {
				hit = append(hit, p.Addr().String())
			}
		}
	}
	if len(hit) > 0 {
		c.Warnings = append(c.Warnings, "the list holds addresses of this router ("+strings.Join(hit[:min(len(hit), 4)], ", ")+"); \"exclude connected\" leaves them out")
	}
	var priv []string
	for _, v6 := range []bool{false, true} {
		for _, s := range addrListPrivate.spans(v6) {
			if spansOverlap(set.spans(v6), s) {
				priv = append(priv, s.text(v6))
			}
		}
	}
	if len(priv) > 0 {
		c.Warnings = append(c.Warnings, "the list holds private or special addresses (in "+strings.Join(priv[:min(len(priv), 4)], ", ")+"); \"exclude private\" leaves them out")
	}
	if set.addresses4() > 1<<31 {
		c.Warnings = append(c.Warnings, "the list holds more than half of all IPv4 addresses")
	}
	c.Data = set
	return c, nil
}

// ---------------------------------------------------------------------------
// the unit

var addrListEngine = newListEngine("address", "address list")

// addrListRun is the configuration in use and the addresses it was applied with. Its
// lock keeps the watcher of the addresses from putting an older configuration back.
var addrListRun struct {
	sync.Mutex
	c   *Config
	own []netip.Prefix
}

func addrListJobs(c *Config, own []netip.Prefix) []listJob {
	var out []listJob
	for _, l := range c.AddressLists {
		vrf := l.VRF
		if vrf == "" && l.SourceIface != "" {
			vrf = c.interfaceVRF(l.SourceIface)
		}
		key := struct {
			F   AddrListFormat
			Max int
			X   []string
			Own []netip.Prefix
		}{l.format(), l.maxEntries(), l.Exclude, nil}
		if slices.Contains(l.Exclude, "connected") {
			key.Own = own
		}
		out = append(out, listJob{Name: l.Name, Src: l.ListSource, VRF: vrf, Key: jsonOf(key),
			parse: func(b []byte) (listContent, error) { return readAddressList(l, own, b) },
			apply: func(name string, lc listContent) {
				addrLists.change(func(m map[string]*ipSet) { m[name] = lc.Data.(*ipSet) })
				listSetsChanged(name)
			}})
	}
	return out
}

func configureAddrLists(c *Config) {
	addrListRun.Lock()
	defer addrListRun.Unlock()
	applyAddrLists(c, routerNets())
}

func addrListNames(c *Config) []string {
	var names []string
	for _, l := range c.AddressLists {
		names = append(names, l.Name)
	}
	return names
}

// applyAddrLists gives the engine the configured lists. addrListRun is locked.
func applyAddrLists(c *Config, own []netip.Prefix) {
	addrListRun.c, addrListRun.own = c, own
	names := addrListNames(c)
	addrListEngine.configure(addrListJobs(c, own))
	addrLists.change(func(m map[string]*ipSet) {
		for n := range m {
			if !slices.Contains(names, n) {
				delete(m, n)
			}
		}
	})
}

// followAddresses reads the lists with "exclude connected" again when the addresses on
// the interfaces changed.
func followAddresses() {
	own := routerNets()
	addrListRun.Lock()
	defer addrListRun.Unlock()
	c := addrListRun.c
	if c == nil || slices.Equal(own, addrListRun.own) {
		return
	}
	applyAddrLists(c, own) // only the lists whose key holds the addresses are read again
}

// addrListSpec is the unit's slice of the configuration: nil without lists.
func addrListSpec(c *Config) any {
	if len(c.AddressLists) == 0 {
		return nil
	}
	vrfs := map[string]string{}
	for _, l := range c.AddressLists {
		if l.SourceIface != "" {
			vrfs[l.SourceIface] = c.interfaceVRF(l.SourceIface)
		}
	}
	return struct {
		L []AddressList
		V map[string]string
	}{c.AddressLists, vrfs}
}

func (r *Router) startAddrLists(c *Config) error {
	cleanListFiles("address", addrListNames(c))
	addrListEngine.tick = func() {
		followAddresses()
		listSets.repair()
	}
	configureAddrLists(c)
	r.launch("address-lists", "address-lists", addrListEngine.run)
	r.onStop("address-lists", func() {
		addrListRun.Lock()
		defer addrListRun.Unlock()
		addrListRun.c = nil
		addrListEngine.stop()
		addrLists.change(func(m map[string]*ipSet) { clear(m) })
	})
	return nil
}

func (r *Router) addrListUnit() *unit {
	return &unit{name: "address-lists", class: classResource, spec: addrListSpec, start: r.startAddrLists,
		update: func(_, c *Config) error { configureAddrLists(c); return nil }}
}

// ---------------------------------------------------------------------------
// status

// AddressListStatus is one list in "show address-list".
type AddressListStatus struct {
	ListStatus
	Description string   `json:"description,omitempty"`
	Ranges4     int      `json:"ipv4_ranges"`
	Ranges6     int      `json:"ipv6_ranges"`
	Addresses4  uint64   `json:"ipv4_addresses"`
	Groups      []string `json:"groups"`
}

func addressListStatus(c *Config) []AddressListStatus {
	out := []AddressListStatus{}
	for _, l := range c.AddressLists {
		s := addrLists.get(l.Name)
		st := AddressListStatus{ListStatus: addrListEngine.status(l.Name), Description: l.Description, Ranges4: len(s.spans(false)),
			Ranges6: len(s.spans(true)), Addresses4: s.addresses4(), Groups: []string{}}
		if l.URL == "" {
			st.State = "no url"
		}
		for _, g := range c.ObjectGroups {
			if slices.ContainsFunc(g.Entries, func(e ObjEntry) bool { return e.List == l.Name }) {
				st.Groups = append(st.Groups, g.Name)
			}
		}
		out = append(out, st)
	}
	return out
}

// AddressListMatch says which range of a list holds an address.
type AddressListMatch struct {
	List  string `json:"list"`
	Range string `json:"range"`
}

func addressListLookup(c *Config, a netip.Addr) []AddressListMatch {
	out := []AddressListMatch{}
	a = a.Unmap()
	for _, l := range c.AddressLists {
		ss := addrLists.get(l.Name).spans(a.Is6())
		if i, ok := spansFind(ss, ipNum(a)); ok {
			out = append(out, AddressListMatch{l.Name, ss[i].text(a.Is6())})
		}
	}
	return out
}

func (r *Router) addrListAPI(mux *http.ServeMux, js func(http.ResponseWriter, any)) {
	mux.HandleFunc("GET /api/address-lists", func(w http.ResponseWriter, _ *http.Request) {
		js(w, addressListStatus(r.config()))
	})
	mux.HandleFunc("GET /api/address-lists/lookup", func(w http.ResponseWriter, req *http.Request) {
		a, err := netip.ParseAddr(q(req, "address"))
		if err != nil {
			http.Error(w, "address: an IPv4 or IPv6 address", 400)
			return
		}
		js(w, addressListLookup(r.config(), a))
	})
	// POST: name ("" for all), force=true
	mux.HandleFunc("POST /api/address-lists/refresh", func(w http.ResponseWriter, req *http.Request) {
		n, err := addrListEngine.refresh(q(req, "name"), q(req, "force") == "true")
		if err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		js(w, map[string]int{"fetching": n})
	})
}
