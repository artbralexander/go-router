package main

// IOS-style grammar of DNS blocklists and filters (dns_block.go; IOS has none):
//
//	ip dns blocklist NAME
//	 description LINE
//	 url URL, refresh, max-size, shrink-limit, authentication, trustpoint, vrf, source-interface
//	 format domains | hosts | adblock
//	 match exact | subdomains
//	 max-entries N
//	 domain NAME
//	 host NAME
//	ip dns filter NAME
//	 description LINE
//	 order N
//	 block LIST
//	 allow LIST
//	 answer nxdomain | null | address A.B.C.D [X:X::X]
//	 ttl SECONDS
//	 restrict source access-group ACL | restrict source vrf NAME | restrict view [vrf NAME] VIEW
//	 router-lookups
//	 logging

import (
	"fmt"
	"slices"
	"strings"
)

const (
	modeDNSBlocklist = "config-dns-blocklist"
	modeDNSFilter    = "config-dns-filter"
)

func init() {
	modePrompt[modeDNSBlocklist] = "config-dns-blocklist"
	modePrompt[modeDNSFilter] = "config-dns-filter"
}

// dnsBlockNodes are "ip dns blocklist NAME" and "ip dns filter NAME".
func dnsBlockNodes() []*cliNode {
	return []*cliNode{
		kw("blocklist", "Names to block or allow, from a URL or written here",
			param("WORD", "List name").enter(modeDNSBlocklist).set(func(b *iosB, t []string) error {
				d := b.dnsUse("ip dns blocklist")
				if validObjName(t[3]) != nil {
					return fmt.Errorf("bad blocklist name %q", t[3])
				}
				if d.blocklist(t[3]) == nil {
					d.Blocklists = append(d.Blocklists, DNSBlocklist{Name: t[3]})
				}
				b.dns().block = t[3]
				return nil
			})),
		kw("filter", "Which clients' queries are held against which blocklists",
			param("WORD", "Filter name").enter(modeDNSFilter).set(func(b *iosB, t []string) error {
				d := b.dnsUse("ip dns filter")
				if validObjName(t[3]) != nil {
					return fmt.Errorf("bad filter name %q", t[3])
				}
				if d.filter(t[3]) == nil {
					d.Filters = append(d.Filters, DNSFilter{Name: t[3]})
				}
				b.dns().filter = t[3]
				return nil
			})),
	}
}

func addDNSBlockGrammar(g map[string]*cliNode) {
	list := func(f func(l *DNSBlocklist, t []string)) func(b *iosB, t []string) error {
		return func(b *iosB, t []string) error { f(b.dns().cfg.blocklist(b.dns().block), t); return nil }
	}
	name := func(s string) string { return strings.TrimSuffix(strings.ToLower(s), ".") }
	format := list(func(l *DNSBlocklist, t []string) { l.Format = t[1] })
	match := list(func(l *DNSBlocklist, t []string) { l.Match = t[1] })
	g[modeDNSBlocklist] = kw("", "", append([]*cliNode{
		kw("description", "Description of the list", param("LINE", "Text").set(list(func(l *DNSBlocklist, t []string) { l.Description = t[1] }))),
		kw("format", "Format of the document (default: found out from its first lines)",
			kw("domains", "One name per line").set(format),
			kw("hosts", "A hosts file: 0.0.0.0 NAME").set(format),
			kw("adblock", "Adblock rules ||NAME^ and @@||NAME^").set(format)).key(1),
		kw("match", "What an entry of the document covers (default: what its format says)",
			kw("exact", "The name alone").set(match),
			kw("subdomains", "The name and everything below it").set(match)).key(1),
		kw("max-entries", fmt.Sprintf("Refuse a list with more entries (default %d)", blockDefMax),
			param(fmt.Sprintf("<1-%d>", blockMaxMax), "Entries").set(list(func(l *DNSBlocklist, t []string) { l.MaxEntries = atoi(t[1]) }))),
		kw("domain", "A name and everything below it (*.NAME: only what is below)",
			param("WORD", "Domain name").set(list(func(l *DNSBlocklist, t []string) { l.Domains = appendUnique(l.Domains, name(t[1])) })).many()),
		kw("host", "A name alone, without the names below it",
			param("WORD", "Host name").set(list(func(l *DNSBlocklist, t []string) { l.Hosts = appendUnique(l.Hosts, name(t[1])) })).many()),
	}, listSourceNodes(func(b *iosB) *ListSource { return &b.dns().cfg.blocklist(b.dns().block).ListSource })...)...)

	filter := func(f func(x *DNSFilter, t []string)) func(b *iosB, t []string) error {
		return func(b *iosB, t []string) error { f(b.dns().cfg.filter(b.dns().filter), t); return nil }
	}
	addr := filter(func(x *DNSFilter, t []string) { x.Answer, x.Addresses = "address", slices.Clone(t[2:]) })
	view := filter(func(x *DNSFilter, t []string) {
		v := DNSFilterView{Name: t[len(t)-1], VRF: vrfArg(t, len(t)-1)}
		if !slices.Contains(x.Views, v) {
			x.Views = append(x.Views, v)
		}
	})
	g[modeDNSFilter] = kw("", "",
		kw("description", "Description of the filter", param("LINE", "Text").set(filter(func(x *DNSFilter, t []string) { x.Description = t[1] }))),
		kw("order", "A query meets the first filter that is for its client; lower is first (default 100)",
			param("<1-65535>", "Order").set(filter(func(x *DNSFilter, t []string) { x.Order = atoi(t[1]) }))),
		kw("block", "Block the names of a list",
			param("WORD", "Blocklist name").set(filter(func(x *DNSFilter, t []string) { x.Block = appendUnique(x.Block, t[1]) })).many()),
		kw("allow", "Never block the names of a list",
			param("WORD", "Blocklist name").set(filter(func(x *DNSFilter, t []string) { x.Allow = appendUnique(x.Allow, t[1]) })).many()),
		kw("answer", "What a blocked name is answered with (default nxdomain)",
			kw("nxdomain", "The name does not exist").set(filter(func(x *DNSFilter, _ []string) { x.Answer, x.Addresses = "", nil })),
			kw("null", "The addresses 0.0.0.0 and ::").set(filter(func(x *DNSFilter, _ []string) { x.Answer, x.Addresses = "null", nil })),
			kw("address", "An address of your own, for example of a page that explains",
				param("A.B.C.D", "IPv4 address", param("X:X::X", "IPv6 address").set(addr)).set(addr),
				param("X:X::X", "IPv6 address", param("A.B.C.D", "IPv4 address").set(addr)).set(addr))).key(1),
		kw("ttl", "How long clients keep the answer (default 60)",
			param("<1-86400>", "Seconds").set(filter(func(x *DNSFilter, t []string) { x.TTL = atoi(t[1]) }))),
		kw("restrict", "Use this filter only for some queries",
			kw("source", "Restrict by client",
				kw("access-group", "Access list of client addresses", param("WORD", "Standard or IPv6 access list").
					set(filter(func(x *DNSFilter, t []string) { x.SourceACL = t[3] }))),
				svcVRFNode("Clients of these VRFs (repeat for more)", func(b *iosB, v string) {
					x := b.dns().cfg.filter(b.dns().filter)
					x.SourceVRFs = appendUnique(x.SourceVRFs, v)
				})),
			kw("view", "Queries answered in this DNS view (repeat for more)",
				kw("vrf", "View of a VRF", param("WORD", "VRF name", param("WORD", "View name, or default").set(view).many())),
				param("WORD", "View name, or default").set(view).many())),
		kw("router-lookups", "Filter the router's own lookups too (never those of the lists' servers)").
			set(filter(func(x *DNSFilter, _ []string) { x.RouterLookups = true })),
		kw("logging", "Log every blocked query").set(filter(func(x *DNSFilter, _ []string) { x.Logging = true })))
}

func renderDNSBlock(w func(int, string, ...any), sep func(), d *DNSConfig) {
	for i := range d.Blocklists {
		l := &d.Blocklists[i]
		w(0, "ip dns blocklist %s", l.Name)
		if l.Description != "" {
			w(1, "description %s", l.Description)
		}
		renderListSource(w, 1, &l.ListSource)
		if l.Format != "" {
			w(1, "format %s", l.Format)
		}
		if l.Match != "" {
			w(1, "match %s", l.Match)
		}
		if l.MaxEntries != 0 {
			w(1, "max-entries %d", l.MaxEntries)
		}
		for _, n := range l.Domains {
			w(1, "domain %s", n)
		}
		for _, n := range l.Hosts {
			w(1, "host %s", n)
		}
		sep()
	}
	for _, f := range d.Filters {
		w(0, "ip dns filter %s", f.Name)
		if f.Description != "" {
			w(1, "description %s", f.Description)
		}
		if f.Order != 0 {
			w(1, "order %d", f.Order)
		}
		if f.SourceACL != "" {
			w(1, "restrict source access-group %s", f.SourceACL)
		}
		for _, v := range f.SourceVRFs {
			w(1, "restrict source vrf %s", v)
		}
		for _, v := range f.Views {
			w(1, "restrict view %s", viewLabel(v.VRF, v.Name))
		}
		for _, n := range f.Block {
			w(1, "block %s", n)
		}
		for _, n := range f.Allow {
			w(1, "allow %s", n)
		}
		switch f.Answer {
		case "null":
			w(1, "answer null")
		case "address":
			w(1, "answer address %s", strings.Join(f.Addresses, " "))
		}
		if f.TTL != 0 {
			w(1, "ttl %d", f.TTL)
		}
		if f.RouterLookups {
			w(1, "router-lookups")
		}
		if f.Logging {
			w(1, "logging")
		}
		sep()
	}
}
