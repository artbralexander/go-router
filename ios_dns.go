package main

// IOS grammar and rendering of the DNS forwarder ("ip dns ...", "ip host",
// "ip domain ...", "ip name-server", IOS XE split DNS views) and of the dynamic
// DNS client ("ip ddns update ...").

import (
	"fmt"
	"net/netip"
	"slices"
	"sort"
	"strconv"
	"strings"
)

const (
	modeDNSView       = "config-dns-view"
	modeDNSViewList   = "config-dns-view-list"
	modeDNSViewMember = "config-dns-view-list-member"
	modeDDNSMethod    = "DDNS-update-method"
	modeDDNSHTTP      = "DDNS-HTTP"
	modeDDNSUpdate    = "DDNS-update"
)

func init() {
	modePrompt[modeDNSView] = "cfg-dns-view"
	modePrompt[modeDNSViewList] = "cfg-dns-view-list"
	modePrompt[modeDNSViewMember] = "cfg-dns-view-list-member"
	modePrompt[modeDDNSMethod] = "DDNS-update-method"
	modePrompt[modeDDNSHTTP] = "DDNS-HTTP"
	modePrompt[modeDDNSUpdate] = "DDNS-update"
}

// dnsBuild collects the DNS lines while a configuration is parsed.
type dnsBuild struct {
	on      bool
	cfg     DNSConfig
	usedBy  string // the first line that needs "ip dns server"
	view    int    // current "ip dns view"
	list    int    // current "ip dns view-list"
	entry   int    // current "view" in it
	ddns    DDNSConfig
	method  int // current "ip ddns update method"
	hostSet map[string]bool
	block   string // current "ip dns blocklist" (ios_dns_block.go)
	filter  string // current "ip dns filter"
}

func (b *iosB) dns() *dnsBuild {
	if b.dnsb == nil {
		b.dnsb = &dnsBuild{}
	}
	return b.dnsb
}

// dnsUse marks a line that only works with the forwarder.
func (b *iosB) dnsUse(what string) *DNSConfig {
	d := b.dns()
	if d.usedBy == "" {
		d.usedBy = what
	}
	return &d.cfg
}

func (b *iosB) dnsView() *DNSView       { return &b.dns().cfg.Views[b.dns().view] }
func (b *iosB) ddnsMethod() *DDNSMethod { return &b.dns().ddns.Methods[b.dns().method] }

func (b *iosB) ddnsIf(name string) *DDNSInterface {
	d := &b.dns().ddns
	for i := range d.Interfaces {
		if d.Interfaces[i].Interface == name {
			return &d.Interfaces[i]
		}
	}
	d.Interfaces = append(d.Interfaces, DDNSInterface{Interface: name})
	return &d.Interfaces[len(d.Interfaces)-1]
}

// finishDNS moves the collected lines into the configuration.
func (b *iosB) finishDNS() error {
	c := b.c
	d := b.dnsb
	if d != nil && d.on {
		cfg := d.cfg
		cfg.Upstreams = b.nameServers
		c.DNS = &cfg
	} else {
		if d != nil && d.usedBy != "" {
			return fmt.Errorf("%q needs \"ip dns server\"", d.usedBy)
		}
		if len(b.nameServers) > 0 {
			if c.WAN == nil {
				return fmt.Errorf("ip name-server needs \"ip dns server\" or a WAN interface")
			}
			c.WAN.DNS = b.nameServers
		}
	}
	if d != nil && (len(d.ddns.Methods) > 0 || len(d.ddns.Interfaces) > 0) {
		dd := d.ddns
		sort.SliceStable(dd.Interfaces, func(i, j int) bool { return ifaceLess(dd.Interfaces[i].Interface, dd.Interfaces[j].Interface) })
		c.DDNS = &dd
	}
	return nil
}

// addrList is "ADDR [ADDR...]" of IPv4 and IPv6 addresses, applied once per line.
func addrList(help string, apply func(b *iosB, t []string) error) []*cliNode {
	a4 := param("A.B.C.D", help).set(apply).many()
	a6 := param("X:X::X", help).set(apply).many()
	a4.children = []*cliNode{a4, a6}
	a6.children = a4.children
	return []*cliNode{a4, a6}
}

// addrsFrom returns the address tokens of a line from position i.
func addrsFrom(t []string, i int) []string {
	var out []string
	for _, s := range t[i:] {
		if _, err := netip.ParseAddr(s); err == nil {
			out = appendUnique(out, s)
		}
	}
	return out
}

func addDNSGrammar(g map[string]*cliNode) {
	ip := childNamed(g[modeGlobal], "ip")
	ip.children = append(ip.children, dnsNameServerNode(), dnsDomainNode(), dnsNode(), dnsHostNode(), ddnsNode())
	ifIP := childNamed(g[modeIf], "ip")
	ifIP.children = append(ifIP.children,
		kw("dns", "DNS forwarder settings for clients on this interface",
			kw("view-group", "View list for queries arriving on this interface",
				param("WORD", "View list name").set(func(b *iosB, t []string) error {
					d := b.dnsUse("ip dns view-group")
					if d.InterfaceViewGroups == nil {
						d.InterfaceViewGroups = map[string]string{}
					}
					d.InterfaceViewGroups[b.iface] = t[3]
					return nil
				}))),
		kw("ddns", "Dynamic DNS",
			kw("update", "Publish this interface's address",
				kw("hostname", "Name to publish", param("WORD", "Fully qualified host name").set(func(b *iosB, t []string) error {
					b.ddnsIf(b.iface).Hostname = strings.TrimSuffix(t[4], ".")
					return nil
				})),
				param("WORD", "Update method name").set(func(b *iosB, t []string) error {
					x := b.ddnsIf(b.iface)
					x.Methods = appendUnique(x.Methods, t[3])
					return nil
				}).many())))
	g[modeDNSView] = dnsViewMode()
	addDNSBlockGrammar(g) // blocklists and filters (ios_dns_block.go)
	g[modeDNSViewList] = kw("", "", kw("view", "Add a view to the list",
		append([]*cliNode{kw("vrf", "View of a VRF", param("WORD", "VRF name", dnsViewListEntry()))}, dnsViewListEntry())...))
	g[modeDNSViewMember] = kw("", "", kw("restrict", "Use this view only for some queries",
		kw("source", "Restrict by client address",
			kw("access-group", "Access list of client addresses", param("WORD", "Standard or IPv6 access list").set(func(b *iosB, t []string) error {
				b.dnsViewEntry().SourceACL = t[3]
				return nil
			})),
			// "any" is a value, not a keyword: as one, a VRF called "a" would abbreviate it
			svcVRFNode("Clients of these VRFs (or \"any\") instead of the view's own (repeat for more)", func(b *iosB, v string) {
				b.dnsViewEntry().SourceVRFs = appendUnique(b.dnsViewEntry().SourceVRFs, v)
			})),
		kw("name-group", "Restrict by the name asked for", param("<1-500>", "DNS name list").set(func(b *iosB, t []string) error {
			b.dnsViewEntry().NameGroup = atoi(t[2])
			return nil
		}))))
	interval := func(which string) *cliNode {
		return kw(which, which+" time between updates", param("<0-365>", "Days", param("<0-23>", "Hours", param("<0-59>", "Minutes",
			param("<0-59>", "Seconds").set(func(b *iosB, t []string) error {
				s := ((atoi(t[2])*24+atoi(t[3]))*60+atoi(t[4]))*60 + atoi(t[5])
				if which == "maximum" {
					b.ddnsMethod().IntervalMax = s
				} else {
					b.ddnsMethod().IntervalMin = s
				}
				return nil
			})))))
	}
	g[modeDDNSMethod] = kw("", "",
		kw("HTTP", "Update over HTTP (dyndns2 and similar)").enter(modeDDNSHTTP).set(func(b *iosB, _ []string) error {
			if b.ddnsMethod().HTTP == nil {
				b.ddnsMethod().HTTP = []string{}
			}
			return nil
		}),
		kw("DDNS", "Update with RFC 2136 DNS UPDATE messages").enter(modeDDNSUpdate).set(func(b *iosB, _ []string) error {
			if b.ddnsMethod().DDNS == nil {
				b.ddnsMethod().DDNS = &DDNSUpdate{}
			}
			return nil
		}),
		kw("interval", "Update intervals", interval("maximum"), interval("minimum")))
	g[modeDDNSHTTP] = kw("", "", kw("add", "URL that publishes the address",
		param("WORD", "URL: <h> host name, <a> IPv4 address, <a6> IPv6 address (Ctrl-V before '?')").set(func(b *iosB, t []string) error {
			m := b.ddnsMethod()
			m.HTTP = appendUnique(m.HTTP, t[1])
			return nil
		}).many()))
	up := func(f func(u *DDNSUpdate, t []string)) func(b *iosB, t []string) error {
		return func(b *iosB, t []string) error {
			m := b.ddnsMethod()
			if m.DDNS == nil {
				m.DDNS = &DDNSUpdate{}
			}
			f(m.DDNS, t)
			return nil
		}
	}
	server := func(word string) *cliNode {
		return param(word, "Primary server of the zone", kw("port", "Server port", param("<1-65535>", "Port").set(up(func(u *DDNSUpdate, t []string) {
			u.Server, u.Port = t[1], atoi(t[3])
		})))).set(up(func(u *DDNSUpdate, t []string) { u.Server, u.Port = t[1], 0 }))
	}
	key := func(alg string) *cliNode {
		return kw(alg, "TSIG algorithm", param("WORD", "Secret (base64)").set(up(func(u *DDNSUpdate, t []string) {
			u.KeyName, u.Algorithm, u.Secret = strings.TrimSuffix(t[1], "."), t[2], t[3]
		})))
	}
	g[modeDDNSUpdate] = kw("", "",
		kw("server", "Server the updates are sent to", server("A.B.C.D"), server("X:X::X")),
		kw("zone", "Zone the host name is in", param("WORD", "Zone").set(up(func(u *DDNSUpdate, t []string) { u.Zone = strings.TrimSuffix(t[1], ".") }))),
		kw("ttl", "TTL of the published records", param("<1-86400>", "Seconds").set(up(func(u *DDNSUpdate, t []string) { u.TTL = atoi(t[1]) }))),
		kw("key", "TSIG key", param("WORD", "Key name", key("hmac-sha256"), key("hmac-sha512"))))
}

func (b *iosB) dnsViewEntry() *DNSViewListEntry {
	d := b.dns()
	return &d.cfg.ViewLists[d.list].Entries[d.entry]
}

// dnsViewListEntry is "view [vrf V] NAME ORDER" after the optional VRF.
func dnsViewListEntry() *cliNode {
	return param("WORD", "View name (default: the VRF's default view)",
		param("<1-2147483647>", "Order: lower is tried first").enter(modeDNSViewMember).set(func(b *iosB, t []string) error {
			d := b.dns()
			e := DNSViewListEntry{View: t[len(t)-2], Order: atoi(t[len(t)-1]), VRF: vrfArg(t, len(t)-2)}
			l := &d.cfg.ViewLists[d.list]
			for i := range l.Entries {
				if l.Entries[i].View == e.View && l.Entries[i].VRF == e.VRF {
					l.Entries[i].Order = e.Order
					d.entry = i
					return nil
				}
			}
			l.Entries = append(l.Entries, e)
			d.entry = len(l.Entries) - 1
			return nil
		}))
}

func dnsNameServerNode() *cliNode {
	apply := func(b *iosB, t []string) error {
		if t[2] == "vrf" {
			d := b.dnsUse("ip name-server vrf")
			if d.VRFUpstreams == nil {
				d.VRFUpstreams = map[string][]string{}
			}
			for _, a := range addrsFrom(t, 4) {
				d.VRFUpstreams[t[3]] = appendUnique(d.VRFUpstreams[t[3]], a)
			}
			return nil
		}
		for _, a := range addrsFrom(t, 2) {
			b.nameServers = appendUnique(b.nameServers, a)
		}
		return nil
	}
	return kw("name-server", "Specify address of name server to use",
		append(addrList("Domain server address", apply),
			kw("vrf", "Name servers of a VRF", param("WORD", "VRF name", addrList("Domain server address", apply)...)))...)
}

func dnsDomainNode() *cliNode {
	return kw("domain", "IP DNS Resolver",
		kw("name", "Define the default domain name",
			param("WORD", "Default domain name").set(func(b *iosB, t []string) error {
				b.dnsUse("ip domain name").Domain = t[3]
				return nil
			})),
		kw("list", "Domain names to complete unqualified host names",
			param("WORD", "A domain name").set(func(b *iosB, t []string) error {
				d := b.dnsUse("ip domain list")
				d.Search = appendUnique(d.Search, strings.Trim(strings.ToLower(t[3]), "."))
				return nil
			}).many()),
		kw("timeout", "Seconds to wait for an upstream answer",
			param("<1-60>", "Seconds (default 2)").set(func(b *iosB, t []string) error { b.dnsUse("ip domain timeout").Timeout = atoi(t[3]); return nil })),
		kw("retry", "Extra rounds over the upstream servers",
			param("<0-10>", "Rounds (default 0)").set(func(b *iosB, t []string) error { b.dnsUse("ip domain retry").Retry = atoi(t[3]); return nil })),
		kw("lookup", "Upstream lookups",
			kw("source-interface", "Send upstream queries from this interface's address",
				interfaceNameParam("Interface").set(func(b *iosB, t []string) error {
					b.dnsUse("ip domain lookup source-interface").SourceInterface = t[4]
					return nil
				}))))
}

func dnsNode() *cliNode {
	set := func(what string, f func(d *DNSConfig, t []string)) func(b *iosB, t []string) error {
		return func(b *iosB, t []string) error { f(b.dnsUse(what), t); return nil }
	}
	dns64 := func(b *iosB, t []string) error {
		d := b.dnsUse("ip dns dns64")
		x := DNS64Config{}
		for i := 3; i+1 < len(t); i++ {
			switch t[i] {
			case "vrf":
				x.VRF = t[i+1]
			case "prefix":
				x.Prefix = netip.MustParsePrefix(t[i+1]).Masked().String()
			}
		}
		d.DNS64 = append(slices.DeleteFunc(d.DNS64, func(y DNS64Config) bool { return y.VRF == x.VRF }), x)
		return nil
	}
	prefix := kw("prefix", "IPv6 prefix to synthesize with (default: the VRF's NAT64 prefix)", param("X:X::X/M", "RFC 6052 prefix").set(dns64).many())
	nameRule := func(action string) *cliNode {
		return kw(action, action+" names matching the pattern", param("WORD", "Regular expression (RE2)").set(func(b *iosB, t []string) error {
			d := b.dnsUse("ip dns name-list")
			n := atoi(t[3])
			i := slices.IndexFunc(d.NameLists, func(l DNSNameList) bool { return l.Number == n })
			if i < 0 {
				d.NameLists = append(d.NameLists, DNSNameList{Number: n})
				i = len(d.NameLists) - 1
			}
			d.NameLists[i].Rules = append(d.NameLists[i].Rules, DNSNameRule{Action: action, Pattern: t[5]})
			return nil
		}).many())
	}
	view := func(b *iosB, t []string) error {
		d := b.dnsUse("ip dns view")
		v := DNSView{Name: t[len(t)-1], VRF: vrfArg(t, len(t)-1)}
		i := slices.IndexFunc(d.Views, func(x DNSView) bool { return x.Name == v.Name && x.VRF == v.VRF })
		if i < 0 {
			d.Views = append(d.Views, v)
			i = len(d.Views) - 1
		}
		b.dns().view = i
		return nil
	}
	return kw("dns", "Configure DNS server for a zone",
		kw("server", "Enable the DNS forwarder",
			kw("access-group", "Clients allowed to use the forwarder (default: connected LAN subnets)",
				param("WORD", "Standard or IPv6 access list").set(set("ip dns server access-group", func(d *DNSConfig, t []string) { d.AccessGroup = t[4] }))),
			kw("view-group", "View list for every query (unless the interface has its own)",
				param("WORD", "View list name").set(set("ip dns server view-group", func(d *DNSConfig, t []string) { d.ViewGroup = t[4] }))),
			svcVRFNode("Answer only in this VRF (repeat for more)", func(b *iosB, v string) {
				d := b.dnsUse("ip dns server vrf")
				d.VRFs = appendUnique(d.VRFs, v)
			})).
			set(func(b *iosB, _ []string) error { b.dns().on = true; return nil }).many(),
		kw("listen", "Address to answer on",
			kw("interface", "Answer on every address of an interface",
				interfaceNameParam("Interface").set(set("ip dns listen", func(d *DNSConfig, t []string) {
					d.ListenInterfaces = appendUnique(d.ListenInterfaces, t[4])
				})).many()),
			param("WORD", "address[:port]").set(set("ip dns listen", func(d *DNSConfig, t []string) { d.Listen = appendUnique(d.Listen, t[3]) })).many()),
		kw("cache-size", "Number of cached answers",
			param("<1-1000000>", "Entries (default 2000)").set(set("ip dns cache-size", func(d *DNSConfig, t []string) { d.CacheSize = atoi(t[3]) }))),
		kw("cache", "Answer cache",
			kw("min-ttl", "Keep answers at least this long", param("<0-86400>", "Seconds (default 0)").set(set("ip dns cache min-ttl", func(d *DNSConfig, t []string) { d.MinTTL = atoi(t[4]) }))),
			kw("max-ttl", "Keep answers at most this long", param("<1-604800>", "Seconds (default 86400)").set(set("ip dns cache max-ttl", func(d *DNSConfig, t []string) { d.MaxTTL = atoi(t[4]) }))),
			kw("negative-ttl", "Keep NXDOMAIN and NODATA answers at most this long", param("<1-86400>", "Seconds (default 3600)").set(set("ip dns cache negative-ttl", func(d *DNSConfig, t []string) { d.NegativeTTL = atoi(t[4]) }))),
			kw("serve-stale", "Answer from expired entries when every upstream fails (RFC 8767)").set(set("ip dns cache serve-stale", func(d *DNSConfig, _ []string) { d.ServeStale = true }))),
		kw("logging", "Log every query").set(set("ip dns logging", func(d *DNSConfig, _ []string) { d.Logging = true })),
		kw("rate-limit", "Queries per second per client (IPv6: per /64)",
			param("<1-100000>", "Queries per second").set(set("ip dns rate-limit", func(d *DNSConfig, t []string) { d.RateLimit = atoi(t[3]) }))),
		kw("rebinding-protection", "Drop private addresses from public answers",
			kw("allow", "A domain whose answers may hold private addresses",
				param("WORD", "Domain").set(set("ip dns rebinding-protection allow", func(d *DNSConfig, t []string) {
					d.RebindAllow = appendUnique(d.RebindAllow, strings.Trim(strings.ToLower(t[4]), "."))
				})).many())).
			set(set("ip dns rebinding-protection", func(d *DNSConfig, _ []string) { d.Rebind = true })).many(),
		kw("dns64", "Synthesize AAAA records for IPv4-only names (RFC 6147)",
			prefix, kw("vrf", "For clients of a VRF", param("WORD", "VRF name", prefix).set(dns64).many())).set(dns64).many(),
		kw("hosts-file", "Answer the names of a hosts file",
			param("WORD", "Absolute path").set(set("ip dns hosts-file", func(d *DNSConfig, t []string) { d.HostsFiles = appendUnique(d.HostsFiles, t[3]) })).many()),
		kw("private-reverse-zones", "Answer reverse lookups of private addresses locally (RFC 6303)").
			set(set("ip dns private-reverse-zones", func(d *DNSConfig, _ []string) { d.PrivateReverse = true })),
		dnssecNode(set),
		kw("name-list", "Name list for view restrictions", param("<1-500>", "Name list number", nameRule("permit"), nameRule("deny"))),
		kw("view", "DNS view: the servers that answer a group of queries",
			kw("vrf", "View of a VRF", param("WORD", "VRF name", param("WORD", "View name, or default").enter(modeDNSView).set(view))),
			param("WORD", "View name, or default").enter(modeDNSView).set(view)),
		kw("view-list", "Ordered views and their restrictions",
			param("WORD", "View list name").enter(modeDNSViewList).set(func(b *iosB, t []string) error {
				d := b.dnsUse("ip dns view-list")
				i := slices.IndexFunc(d.ViewLists, func(l DNSViewList) bool { return l.Name == t[3] })
				if i < 0 {
					d.ViewLists = append(d.ViewLists, DNSViewList{Name: t[3]})
					i = len(d.ViewLists) - 1
				}
				b.dns().list = i
				return nil
			}))).with(dnsBlockNodes()...)
}

func dnsViewMode() *cliNode {
	fwd := func(b *iosB, t []string) error {
		// dns forwarder [vrf V] ADDR [port N] [tls NAME | https URL]
		f := DNSForwarder{}
		for i := 2; i < len(t); i++ {
			switch {
			case t[i] == "vrf" && i+1 < len(t) && f.Address == "":
				f.VRF = t[i+1]
				i++
			case t[i] == "port" && i+1 < len(t):
				f.Port = atoi(t[i+1])
				i++
			case t[i] == "tls" && i+1 < len(t):
				f.TLS = strings.TrimSuffix(t[i+1], ".")
				i++
			case t[i] == "https" && i+1 < len(t):
				f.HTTPS = t[i+1]
				i++
			default:
				f.Address = t[i]
			}
		}
		v := b.dnsView()
		v.Forwarders = append(slices.DeleteFunc(v.Forwarders, func(x DNSForwarder) bool {
			return x.Address == f.Address && x.VRF == f.VRF && x.Port == f.Port
		}), f)
		return nil
	}
	transport := func() []*cliNode {
		return []*cliNode{
			kw("tls", "DNS over TLS (RFC 7858)", param("WORD", "Name the server's certificate must carry").set(fwd).many()),
			kw("https", "DNS over HTTPS (RFC 8484)", param("WORD", "URL, for example https://dns.example/dns-query").set(fwd).many()),
		}
	}
	addr := func(word string) *cliNode {
		return param(word, "Server address", append(transport(),
			kw("port", "Server port", param("<1-65535>", "Port", transport()...).set(fwd).many()))...).set(fwd).many()
	}
	return kw("", "",
		kw("dns", "DNS forwarding",
			kw("forwarder", "Upstream server of this view",
				addr("A.B.C.D"), addr("X:X::X"),
				kw("vrf", "Reach the server through a VRF", param("WORD", "VRF name", addr("A.B.C.D"), addr("X:X::X")))),
			kw("forwarding", "Forwarding settings",
				kw("source-interface", "Send queries from this interface's address",
					interfaceNameParam("Interface").set(func(b *iosB, t []string) error { b.dnsView().SourceInterface = t[3]; return nil }))),
			kw("dnssec", "DNSSEC validation of this view's answers",
				kw("insecure", "Do not validate: pass the answers on as insecure (no AD, never SERVFAIL)").
					set(func(b *iosB, _ []string) error { b.dnsView().DNSSECInsecure = true; return nil }))))
}

func dnsHostNode() *cliNode {
	// ip host [vrf V] [view W] NAME ...: the record tail starts after NAME
	rec := func(b *iosB, t []string, f func(r *DNSRecord, rest []string)) error {
		i := 2
		r := DNSRecord{}
		for i+1 < len(t) && (t[i] == "vrf" || t[i] == "view") {
			if t[i] == "vrf" {
				r.VRF = t[i+1]
			} else {
				r.View = t[i+1]
			}
			i += 2
		}
		r.Name = t[i] // a trailing dot: fully qualified, not under the local domain
		f(&r, t[i+1:])
		d := b.dnsUse("ip host")
		if r.Type == "address" && r.VRF == "" && r.View == "" {
			if d.Hosts == nil {
				d.Hosts = map[string]string{}
			}
			d.Hosts[r.Name] = strings.Join(r.Addresses, " ")
			return nil
		}
		if r.Type == "address" {
			d.Records = slices.DeleteFunc(d.Records, func(x DNSRecord) bool {
				return x.Type == "address" && x.Name == r.Name && x.VRF == r.VRF && x.View == r.View
			})
		} else if slices.ContainsFunc(d.Records, func(x DNSRecord) bool { return fmt.Sprint(x) == fmt.Sprint(r) }) {
			return nil
		}
		d.Records = append(d.Records, r)
		return nil
	}
	tail := func() []*cliNode {
		set := func(f func(r *DNSRecord, rest []string)) func(b *iosB, t []string) error {
			return func(b *iosB, t []string) error { return rec(b, t, f) }
		}
		return append(addrList("Host address (up to 8, IPv4 and IPv6)", set(func(r *DNSRecord, rest []string) {
			r.Type, r.Addresses = "address", addrsFrom(rest, 0)
		})),
			kw("mx", "Mail exchanger", param("<0-65535>", "Preference", param("WORD", "Mail host").set(set(func(r *DNSRecord, rest []string) {
				r.Type, r.Preference, r.Target = "mx", atoi(rest[1]), rest[2]
			})).many())),
			kw("ns", "Name server", param("WORD", "Name server host").set(set(func(r *DNSRecord, rest []string) {
				r.Type, r.Target = "ns", rest[1]
			})).many()),
			kw("srv", "Service location", param("<0-65535>", "Priority", param("<0-65535>", "Weight", param("<0-65535>", "Port",
				param("WORD", "Target host").set(set(func(r *DNSRecord, rest []string) {
					r.Type, r.Priority, r.Weight, r.Port, r.Target = "srv", atoi(rest[1]), atoi(rest[2]), atoi(rest[3]), rest[4]
				})).many())))),
			kw("cname", "Alias of another name", param("WORD", "Canonical name").set(set(func(r *DNSRecord, rest []string) {
				r.Type, r.Target = "cname", rest[1]
			}))),
			kw("txt", "Text record", param("LINE", "Text").set(set(func(r *DNSRecord, rest []string) {
				r.Type, r.Text = "txt", strings.Join(rest[1:], " ")
			})).many()),
			kw("ptr", "Pointer (a name under in-addr.arpa or ip6.arpa)", param("WORD", "Host name").set(set(func(r *DNSRecord, rest []string) {
				r.Type, r.Target = "ptr", rest[1]
			})).many()))
	}
	name := func() *cliNode { return param("WORD", "Name of host (*.name for a wildcard)", tail()...) }
	view := kw("view", "Only for clients in a view", param("WORD", "View name", name()))
	return kw("host", "Add an entry to the ip hostname table",
		kw("vrf", "Only for clients in a VRF", param("WORD", "VRF name", view, name())),
		view, name())
}

func ddnsNode() *cliNode {
	return kw("ddns", "Dynamic DNS",
		kw("update", "Dynamic DNS updates",
			kw("method", "Define an update method",
				param("WORD", "Method name").enter(modeDDNSMethod).set(func(b *iosB, t []string) error {
					d := b.dns()
					i := slices.IndexFunc(d.ddns.Methods, func(m DDNSMethod) bool { return m.Name == t[4] })
					if i < 0 {
						d.ddns.Methods = append(d.ddns.Methods, DDNSMethod{Name: t[4]})
						i = len(d.ddns.Methods) - 1
					}
					d.method = i
					return nil
				}))))
}

// ---------------------------------------------------------------- rendering

func renderDNS(w func(int, string, ...any), sep func(), c *Config) {
	d := c.DNS
	if d == nil {
		if c.WAN != nil && len(c.WAN.DNS) > 0 {
			for _, s := range c.WAN.DNS {
				w(0, "ip name-server %s", s)
			}
			sep()
		}
		renderDDNS(w, sep, c.DDNS)
		return
	}
	w(0, "ip dns server")
	if d.AccessGroup != "" {
		w(0, "ip dns server access-group %s", d.AccessGroup)
	}
	if d.ViewGroup != "" {
		w(0, "ip dns server view-group %s", d.ViewGroup)
	}
	for _, v := range d.VRFs {
		w(0, "ip dns server vrf %s", v)
	}
	for _, l := range d.Listen {
		w(0, "ip dns listen %s", l)
	}
	for _, l := range d.ListenInterfaces {
		w(0, "ip dns listen interface %s", l)
	}
	if d.CacheSize != 0 && d.CacheSize != 2000 {
		w(0, "ip dns cache-size %d", d.CacheSize)
	}
	if d.MinTTL != 0 {
		w(0, "ip dns cache min-ttl %d", d.MinTTL)
	}
	if d.MaxTTL != 0 && d.MaxTTL != 86400 {
		w(0, "ip dns cache max-ttl %d", d.MaxTTL)
	}
	if d.NegativeTTL != 0 && d.NegativeTTL != 3600 {
		w(0, "ip dns cache negative-ttl %d", d.NegativeTTL)
	}
	if d.ServeStale {
		w(0, "ip dns cache serve-stale")
	}
	if d.Logging {
		w(0, "ip dns logging")
	}
	if d.RateLimit != 0 {
		w(0, "ip dns rate-limit %d", d.RateLimit)
	}
	if d.Rebind {
		w(0, "ip dns rebinding-protection")
	}
	for _, a := range d.RebindAllow {
		w(0, "ip dns rebinding-protection allow %s", a)
	}
	for _, x := range d.DNS64 {
		line := "ip dns dns64"
		if x.VRF != "" {
			line += " vrf " + x.VRF
		}
		if x.Prefix != "" {
			line += " prefix " + x.Prefix
		}
		w(0, "%s", line)
	}
	if d.PrivateReverse {
		w(0, "ip dns private-reverse-zones")
	}
	renderDNSSEC(w, d.DNSSEC)
	for _, f := range d.HostsFiles {
		w(0, "ip dns hosts-file %s", f)
	}
	if d.Domain != "" && d.Domain != "lan" {
		w(0, "ip domain name %s", d.Domain)
	}
	for _, s := range d.Search {
		w(0, "ip domain list %s", s)
	}
	if d.Timeout != 0 && d.Timeout != 2 {
		w(0, "ip domain timeout %d", d.Timeout)
	}
	if d.Retry != 0 {
		w(0, "ip domain retry %d", d.Retry)
	}
	if d.SourceInterface != "" {
		w(0, "ip domain lookup source-interface %s", d.SourceInterface)
	}
	for _, s := range d.Upstreams {
		w(0, "ip name-server %s", s)
	}
	for _, v := range sortedKeys(d.VRFUpstreams) {
		for _, s := range d.VRFUpstreams[v] {
			w(0, "ip name-server vrf %s %s", v, s)
		}
	}
	for _, h := range sortedKeys(d.Hosts) {
		w(0, "ip host %s %s", h, d.Hosts[h])
	}
	for _, r := range d.Records {
		w(0, "%s", recordLine(r))
	}
	for _, nl := range d.NameLists {
		for _, r := range nl.Rules {
			w(0, "ip dns name-list %d %s %s", nl.Number, r.Action, r.Pattern)
		}
	}
	sep()
	for _, v := range d.Views {
		if v.VRF != "" {
			w(0, "ip dns view vrf %s %s", v.VRF, v.Name)
		} else {
			w(0, "ip dns view %s", v.Name)
		}
		for _, f := range v.Forwarders {
			line := "dns forwarder"
			if f.VRF != "" {
				line += " vrf " + f.VRF
			}
			line += " " + f.Address
			if f.Port != 0 {
				line += " port " + strconv.Itoa(f.Port)
			}
			if f.TLS != "" {
				line += " tls " + f.TLS
			}
			if f.HTTPS != "" {
				line += " https " + f.HTTPS
			}
			w(1, "%s", line)
		}
		if v.SourceInterface != "" {
			w(1, "dns forwarding source-interface %s", v.SourceInterface)
		}
		if v.DNSSECInsecure {
			w(1, "dns dnssec insecure")
		}
		sep()
	}
	for _, l := range d.ViewLists {
		w(0, "ip dns view-list %s", l.Name)
		for _, e := range l.Entries {
			if e.VRF != "" {
				w(1, "view vrf %s %s %d", e.VRF, e.View, e.Order)
			} else {
				w(1, "view %s %d", e.View, e.Order)
			}
			if e.SourceACL != "" {
				w(2, "restrict source access-group %s", e.SourceACL)
			}
			for _, v := range e.SourceVRFs {
				w(2, "restrict source vrf %s", v)
			}
			if e.NameGroup != 0 {
				w(2, "restrict name-group %d", e.NameGroup)
			}
		}
		sep()
	}
	renderDNSBlock(w, sep, d)
	renderDDNS(w, sep, c.DDNS)
}

func recordLine(r DNSRecord) string {
	line := "ip host"
	if r.VRF != "" {
		line += " vrf " + r.VRF
	}
	if r.View != "" {
		line += " view " + r.View
	}
	line += " " + r.Name
	switch r.Type {
	case "address":
		line += " " + strings.Join(r.Addresses, " ")
	case "mx":
		line += fmt.Sprintf(" mx %d %s", r.Preference, r.Target)
	case "srv":
		line += fmt.Sprintf(" srv %d %d %d %s", r.Priority, r.Weight, r.Port, r.Target)
	case "txt":
		line += " txt " + r.Text
	default:
		line += " " + r.Type + " " + r.Target
	}
	return line
}

func renderDDNS(w func(int, string, ...any), sep func(), d *DDNSConfig) {
	if d == nil {
		return
	}
	dhms := func(s int) string { return fmt.Sprintf("%d %d %d %d", s/86400, s/3600%24, s/60%60, s%60) }
	for _, m := range d.Methods {
		w(0, "ip ddns update method %s", m.Name)
		if m.HTTP != nil {
			w(1, "HTTP")
			for _, u := range m.HTTP {
				w(2, "add %s", u)
			}
		}
		if u := m.DDNS; u != nil {
			w(1, "DDNS")
			if u.Server != "" {
				if u.Port != 0 {
					w(2, "server %s port %d", u.Server, u.Port)
				} else {
					w(2, "server %s", u.Server)
				}
			}
			if u.Zone != "" {
				w(2, "zone %s", u.Zone)
			}
			if u.TTL != 0 {
				w(2, "ttl %d", u.TTL)
			}
			if u.KeyName != "" {
				alg := u.Algorithm
				if alg == "" {
					alg = "hmac-sha256"
				}
				w(2, "key %s %s %s", u.KeyName, alg, u.Secret)
			}
		}
		if m.IntervalMax != 0 {
			w(1, "interval maximum %s", dhms(m.IntervalMax))
		}
		if m.IntervalMin != 0 {
			w(1, "interval minimum %s", dhms(m.IntervalMin))
		}
		sep()
	}
}

// dnsInterfaceLines are the per-interface DNS lines: [interface, line].
func dnsInterfaceLines(c *Config) [][2]string {
	var out [][2]string
	if d := c.DNS; d != nil {
		for _, n := range sortedKeys(d.InterfaceViewGroups) {
			out = append(out, [2]string{n, "ip dns view-group " + d.InterfaceViewGroups[n]})
		}
	}
	if d := c.DDNS; d != nil {
		for _, b := range d.Interfaces {
			if b.Hostname != "" {
				out = append(out, [2]string{b.Interface, "ip ddns update hostname " + b.Hostname})
			}
			for _, m := range b.Methods {
				out = append(out, [2]string{b.Interface, "ip ddns update " + m})
			}
		}
	}
	return out
}
