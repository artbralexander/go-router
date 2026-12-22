package main

// IOS-style grammar of address lists (addrlist.go) and of what every list fetched from a
// URL has in common (listfetch.go):
//
//	address-list NAME
//	 description LINE
//	 url URL
//	 format text | csv column N [to N] [where N VALUE] [delimiter semicolon|tab|pipe] | json PATH...
//	 refresh SECONDS
//	 max-size MEGABYTES
//	 max-entries N
//	 shrink-limit PERCENT
//	 exclude private | connected | PREFIX
//	 authentication bearer TOKEN | basic USER PASSWORD | header NAME VALUE | query NAME VALUE
//	 trustpoint NAME
//	 vrf NAME
//	 source-interface IFACE

import (
	"fmt"
	"net/netip"
	"slices"
	"strconv"
)

const modeAddrList = "config-address-list"

func init() { modePrompt[modeAddrList] = "config-address-list" }

func (b *iosB) addrListCur() *AddressList { return b.c.addressList(b.addrList) }

// listSourceNodes are the commands for fetching a list, in the list's mode.
func listSourceNodes(src func(b *iosB) *ListSource) []*cliNode {
	set := func(f func(s *ListSource, t []string)) func(b *iosB, t []string) error {
		return func(b *iosB, t []string) error { f(src(b), t); return nil }
	}
	num := func(word, help, rng, unit string, f func(s *ListSource, n int)) *cliNode {
		return kw(word, help, param(rng, unit).set(set(func(s *ListSource, t []string) { f(s, atoi(t[1])) })))
	}
	auth := func(typ string) func(b *iosB, t []string) error {
		return set(func(s *ListSource, t []string) {
			s.Auth = &ListAuth{Type: typ, Secret: t[len(t)-1]}
			if len(t) > 3 {
				s.Auth.Name = t[2]
			}
		})
	}
	vrf := param("WORD", "VRF name").set(set(func(s *ListSource, t []string) { s.VRF = t[1] }))
	vrf.vrfArg = true
	return []*cliNode{
		kw("url", "Where the list is fetched from",
			param("WORD", "http:// or https:// URL (Ctrl-V before '?')").set(set(func(s *ListSource, t []string) { s.URL = t[1] }))),
		num("refresh", "Seconds between fetches (default 21600)", fmt.Sprintf("<%d-%d>", listMinRefresh, listMaxRefresh), "Seconds",
			func(s *ListSource, n int) { s.Refresh = n }),
		num("max-size", "Largest document accepted, uncompressed (default 32)", fmt.Sprintf("<1-%d>", listMaxMaxSize), "Megabytes",
			func(s *ListSource, n int) { s.MaxSize = n }),
		num("shrink-limit", "Refuse a list with fewer than this percentage of the entries in use (default 50; 0: accept any)", "<0-100>", "Percent",
			func(s *ListSource, n int) { s.ShrinkLimit = &n }),
		kw("authentication", "What the server asks for",
			kw("bearer", "Authorization: Bearer", param("WORD", "Token").set(auth("bearer"))),
			kw("basic", "User and password", param("WORD", "User name", param("WORD", "Password").set(auth("basic")))),
			kw("header", "A request header", param("WORD", "Header name", param("LINE", "Header value").set(auth("header")))),
			kw("query", "A parameter added to the URL", param("WORD", "Parameter name", param("WORD", "Value").set(auth("query")))),
		).key(1),
		kw("trustpoint", "Verify the server with the CA certificates of a trustpoint instead of the system's",
			param("WORD", "Trustpoint name").set(set(func(s *ListSource, t []string) { s.TrustPoint = t[1] }))),
		kw("vrf", "Fetch through a VRF", vrf),
		kw("source-interface", "Interface whose address is the source",
			interfaceParam("Interface name").set(set(func(s *ListSource, t []string) { s.SourceIface = t[1] }))),
	}
}

// renderListSource writes them.
func renderListSource(w func(int, string, ...any), depth int, s *ListSource) {
	if s.URL != "" {
		w(depth, "url %s", s.URL)
	}
	if s.Refresh != 0 {
		w(depth, "refresh %d", s.Refresh)
	}
	if s.MaxSize != 0 {
		w(depth, "max-size %d", s.MaxSize)
	}
	if s.ShrinkLimit != nil {
		w(depth, "shrink-limit %d", *s.ShrinkLimit)
	}
	if a := s.Auth; a != nil {
		if a.Type == "bearer" {
			w(depth, "authentication bearer %s", a.Secret)
		} else {
			w(depth, "authentication %s %s %s", a.Type, a.Name, a.Secret)
		}
	}
	if s.TrustPoint != "" {
		w(depth, "trustpoint %s", s.TrustPoint)
	}
	if s.VRF != "" {
		w(depth, "vrf %s", s.VRF)
	}
	if s.SourceIface != "" {
		w(depth, "source-interface %s", s.SourceIface)
	}
}

func addAddrListGrammar(g map[string]*cliNode) {
	g[modeGlobal].children = append(g[modeGlobal].children,
		kw("address-list", "Addresses fetched from a URL, for network object groups",
			param("WORD", "Address list name").enter(modeAddrList).set(func(b *iosB, t []string) error {
				if err := validObjName(t[1]); err != nil {
					return fmt.Errorf("bad address-list name %q", t[1])
				}
				b.addrList = t[1]
				if b.addrListCur() == nil {
					b.c.AddressLists = append(b.c.AddressLists, AddressList{Name: t[1]})
				}
				return nil
			})))

	csv := func(b *iosB, t []string) error {
		f := &AddrListFormat{Type: "csv", Column: atoi(t[3])}
		for i := 4; i+1 < len(t); i += 2 {
			switch t[i] {
			case "to":
				f.EndColumn = atoi(t[i+1])
			case "where":
				if i+2 >= len(t) {
					return fmt.Errorf("format csv: where COLUMN VALUE")
				}
				f.Where, f.Equals = atoi(t[i+1]), t[i+2]
				i++
			case "delimiter":
				if f.Delimiter = t[i+1]; f.Delimiter == "comma" {
					f.Delimiter = ""
				}
			}
		}
		b.addrListCur().Format = f
		return f.validate()
	}
	col := func(help string, next ...*cliNode) *cliNode {
		return param(fmt.Sprintf("<1-%d>", csvMaxColumn), help, next...)
	}
	delim := func() *cliNode {
		n := kw("delimiter", "What separates the columns (default comma)")
		for _, d := range []string{"comma", "semicolon", "tab", "pipe"} {
			n.children = append(n.children, kw(d, "Columns are separated by "+d+"s").set(csv))
		}
		return n
	}
	where := func() *cliNode {
		return kw("where", "Only rows with a value in another column",
			col("Column to compare", param("WORD", "Value, for example a country code", delim()).set(csv)))
	}
	path := param("WORD", "Field names separated by dots, * for any, for example prefixes.ipv4Prefix").set(func(b *iosB, t []string) error {
		b.addrListCur().Format = &AddrListFormat{Type: "json", Paths: slices.Clone(t[2:])}
		return nil
	})
	path.repeat()
	exclude := func(b *iosB, t []string) error {
		l, x := b.addrListCur(), t[1]
		if p, err := ogPrefix(x); err == nil {
			x = p.String()
		}
		l.Exclude = appendUnique(l.Exclude, x)
		return nil
	}
	nodes := []*cliNode{
		kw("description", "Description of the list", param("LINE", "Text").set(func(b *iosB, t []string) error {
			b.addrListCur().Description = t[1]
			return nil
		})),
		kw("format", "Format of the document (default text)",
			kw("text", "One address, prefix or range per line").set(func(b *iosB, t []string) error {
				b.addrListCur().Format = &AddrListFormat{Type: "text"}
				return nil
			}),
			kw("csv", "Columns",
				kw("column", "The column with the address, prefix or range",
					col("Column number, from 1",
						kw("to", "The last address of a range is in another column", col("Column number", where(), delim()).set(csv)),
						where(), delim()).set(csv))),
			kw("json", "The strings at one or more paths", path),
		).key(1),
		kw("max-entries", fmt.Sprintf("Refuse a list with more entries (default %d)", addrListDefMax),
			param(fmt.Sprintf("<1-%d>", addrListMaxMax), "Entries").set(func(b *iosB, t []string) error {
				n, err := strconv.Atoi(t[1])
				b.addrListCur().MaxEntries = n
				return err
			})),
		kw("exclude", "Leave addresses out of the list",
			kw("private", "Private, loopback, link-local, multicast and other special addresses").set(exclude).many(),
			kw("connected", "The networks on the router's interfaces").set(exclude).many(),
			param("A.B.C.D/M", "IPv4 prefix").set(exclude).many(),
			param("X:X::X/M", "IPv6 prefix").set(exclude).many()),
	}
	g[modeAddrList] = kw("", "", append(nodes, listSourceNodes(func(b *iosB) *ListSource { return &b.addrListCur().ListSource })...)...)
}

func renderAddressLists(c *Config, w func(int, string, ...any), sep func()) {
	for i := range c.AddressLists {
		l := &c.AddressLists[i]
		w(0, "address-list %s", l.Name)
		if l.Description != "" {
			w(1, "description %s", l.Description)
		}
		if l.Format != nil {
			w(1, "format %s", l.Format.text())
		}
		renderListSource(w, 1, &l.ListSource)
		if l.MaxEntries != 0 {
			w(1, "max-entries %d", l.MaxEntries)
		}
		for _, x := range l.Exclude {
			if p, err := netip.ParsePrefix(x); err == nil {
				x = p.String()
			} else if a, err := netip.ParseAddr(x); err == nil {
				x = netip.PrefixFrom(a, a.BitLen()).String()
			}
			w(1, "exclude %s", x)
		}
	}
	if len(c.AddressLists) > 0 {
		sep()
	}
}
