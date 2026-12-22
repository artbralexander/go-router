package main

// Model and validation of DNS blocklists ("ip dns blocklist NAME") and of the filters
// that apply them ("ip dns filter NAME"); see dns_block.go.

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"
)

// DNSBlocklist is a list of names, fetched from a URL, written here, or both.
type DNSBlocklist struct {
	Name        string `json:"name"`
	Description string `json:"description,omitempty"`
	ListSource
	Format     string   `json:"format,omitempty"`      // domains, hosts, adblock; "": found out from the document
	Match      string   `json:"match,omitempty"`       // exact, subdomains; "": what each entry says
	MaxEntries int      `json:"max_entries,omitempty"` // default 2000000
	Domains    []string `json:"domains,omitempty"`     // a name and everything below it; *.name: only below
	Hosts      []string `json:"hosts,omitempty"`       // a name alone
}

// DNSFilter says which clients' queries are held against which lists, and what a blocked
// name is answered with. A query meets the first filter, by Order, that is for its client.
type DNSFilter struct {
	Name          string          `json:"name"`
	Description   string          `json:"description,omitempty"`
	Order         int             `json:"order,omitempty"` // default 100
	Block         []string        `json:"block,omitempty"`
	Allow         []string        `json:"allow,omitempty"`     // lists whose names are never blocked
	Answer        string          `json:"answer,omitempty"`    // "" (NXDOMAIN), null, address
	Addresses     []string        `json:"addresses,omitempty"` // answer address: IPv4 and IPv6
	TTL           int             `json:"ttl,omitempty"`       // default 60
	SourceACL     string          `json:"source_acl,omitempty"`
	SourceVRFs    []string        `json:"source_vrfs,omitempty"`
	Views         []DNSFilterView `json:"views,omitempty"`
	RouterLookups bool            `json:"router_lookups,omitempty"` // the router's own lookups too
	Logging       bool            `json:"logging,omitempty"`
}

// DNSFilterView is a view whose queries a filter is for.
type DNSFilterView struct {
	VRF  string `json:"vrf,omitempty"`
	Name string `json:"name"`
}

const (
	blockDefMax   = 2000000
	blockMaxMax   = 5000000
	blockDefTTL   = 60
	blockDefOrder = 100
)

func (l *DNSBlocklist) maxEntries() int { return orInt(l.MaxEntries, blockDefMax) }

func (d *DNSConfig) blocklist(name string) *DNSBlocklist {
	for i := range d.Blocklists {
		if d.Blocklists[i].Name == name {
			return &d.Blocklists[i]
		}
	}
	return nil
}

func (d *DNSConfig) filter(name string) *DNSFilter {
	for i := range d.Filters {
		if d.Filters[i].Name == name {
			return &d.Filters[i]
		}
	}
	return nil
}

func validateDNSBlock(c *Config, d *DNSConfig) error {
	seen := map[string]bool{}
	for i := range d.Blocklists {
		l := &d.Blocklists[i]
		if validObjName(l.Name) != nil {
			return fmt.Errorf("dns: blocklist: bad name %q", l.Name)
		}
		if seen[l.Name] {
			return fmt.Errorf("dns: blocklist %s is configured twice", l.Name)
		}
		seen[l.Name] = true
		fail := func(f string, a ...any) error {
			return fmt.Errorf("dns: blocklist %s: %w", l.Name, fmt.Errorf(f, a...))
		}
		if err := l.ListSource.validate(c); err != nil {
			return fail("%w", err)
		}
		if !slices.Contains([]string{"", "domains", "hosts", "adblock"}, l.Format) {
			return fail("format %q: domains, hosts or adblock", l.Format)
		}
		if !slices.Contains([]string{"", "exact", "subdomains"}, l.Match) {
			return fail("match %q: exact or subdomains", l.Match)
		}
		if l.MaxEntries < 0 || l.MaxEntries > blockMaxMax {
			return fail("max-entries %d: 1-%d", l.MaxEntries, blockMaxMax)
		}
		var buf [256]byte
		for _, n := range l.Domains {
			if _, _, ok := blockEntry(&buf, []byte(n), true); !ok {
				return fail("bad domain %q", n)
			}
		}
		for _, n := range l.Hosts {
			if _, _, ok := blockEntry(&buf, []byte(n), true); !ok || strings.HasPrefix(n, "*") {
				return fail("bad host name %q", n)
			}
		}
	}
	seenF := map[string]bool{}
	for i := range d.Filters {
		f := &d.Filters[i]
		if validObjName(f.Name) != nil {
			return fmt.Errorf("dns: filter: bad name %q", f.Name)
		}
		if seenF[f.Name] {
			return fmt.Errorf("dns: filter %s is configured twice", f.Name)
		}
		seenF[f.Name] = true
		fail := func(s string, a ...any) error {
			return fmt.Errorf("dns: filter %s: %w", f.Name, fmt.Errorf(s, a...))
		}
		if f.Order < 0 || f.Order > 65535 {
			return fail("order %d: 1-65535", f.Order)
		}
		if f.TTL < 0 || f.TTL > 86400 {
			return fail("ttl %d: 1-86400", f.TTL)
		}
		for _, n := range slices.Concat(f.Block, f.Allow) {
			if !seen[n] {
				return fail("blocklist %s is not configured", n)
			}
		}
		switch f.Answer {
		case "", "null":
			if len(f.Addresses) > 0 {
				return fail("addresses need \"answer address\"")
			}
		case "address":
			var v4, v6 int
			for _, s := range f.Addresses {
				a, err := netip.ParseAddr(s)
				if err != nil || a.Zone() != "" || a.Is4In6() {
					return fail("answer address: bad address %q", s)
				}
				if a.Is4() {
					v4++
				} else {
					v6++
				}
			}
			if v4 > 1 || v6 > 1 || v4+v6 == 0 {
				return fail("answer address: one IPv4 address, one IPv6 address, or one of each")
			}
		default:
			return fail("answer %q: null or address, or none for NXDOMAIN", f.Answer)
		}
		if f.SourceACL != "" {
			if err := checkDNSACL(c, f.SourceACL); err != nil {
				return fail("%w", err)
			}
		}
		for _, v := range f.SourceVRFs {
			if err := validIfname(v); err != nil {
				return fail("restrict source vrf: %w", err)
			}
		}
		for _, v := range f.Views {
			if v.Name != "default" && !slices.ContainsFunc(d.Views, func(x DNSView) bool { return x.Name == v.Name && x.VRF == v.VRF }) {
				return fail("view %s is not defined", viewLabel(v.VRF, v.Name))
			}
		}
	}
	return nil
}
