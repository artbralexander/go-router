package main

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"slices"
	"strconv"
	"time"
)

// ============================================================================
// Router advertisement options beyond the basics in ra.go: prefix lifetimes and
// flags, router preference (RFC 4191), route information (RFC 4191), DNS search
// lists (RFC 8106), the minimum interval and suppression. Grammar and rendering
// of the matching "ipv6 nd" commands are here too.
// ============================================================================

// RAPrefixConf is a prefix advertised with its own lifetimes or flags
// ("ipv6 nd prefix P [VALID PREFERRED] [off-link] [no-autoconfig]").
type RAPrefixConf struct {
	Prefix       string  `json:"prefix"`
	Valid        *uint32 `json:"valid,omitempty"`     // seconds; 4294967295 is infinite; default 2592000
	Preferred    *uint32 `json:"preferred,omitempty"` // default 604800
	OffLink      bool    `json:"off_link,omitempty"`  // clear the L flag
	NoAutoconfig bool    `json:"no_autoconfig,omitempty"`
}

// RARouteConf is a more-specific route advertised to hosts (RFC 4191 route information).
type RARouteConf struct {
	Prefix     string  `json:"prefix"`
	Lifetime   *uint32 `json:"lifetime,omitempty"`   // default: three times the maximum interval
	Preference string  `json:"preference,omitempty"` // high, medium (default) or low
}

const (
	raValidDefault = 2592000
	raPrefDefault  = 604800
	raInfinite     = 0xffffffff
)

// raPrf is the two-bit preference of RFC 4191 2.1.
func raPrf(s string) byte {
	switch s {
	case "high":
		return 1
	case "low":
		return 3
	}
	return 0
}

func validPreference(s string) bool { return s == "" || s == "high" || s == "medium" || s == "low" }

// validate checks the RA settings of one interface.
func (r *RAIfaceConf) validate() error {
	seen := map[netip.Prefix]bool{}
	for _, s := range r.Prefixes {
		p, err := netip.ParsePrefix(s)
		if err != nil || !p.Addr().Is6() {
			return fmt.Errorf("bad prefix %q", s)
		}
		seen[p.Masked()] = true
	}
	for _, o := range r.PrefixOpts {
		p, err := netip.ParsePrefix(o.Prefix)
		if err != nil || !p.Addr().Is6() {
			return fmt.Errorf("bad prefix %q", o.Prefix)
		}
		if seen[p.Masked()] {
			return fmt.Errorf("prefix %s configured twice", p.Masked())
		}
		seen[p.Masked()] = true
		if (o.Valid == nil) != (o.Preferred == nil) {
			return fmt.Errorf("prefix %s: give both the valid and the preferred lifetime", o.Prefix)
		}
		if o.Valid != nil && *o.Preferred > *o.Valid {
			return fmt.Errorf("prefix %s: preferred lifetime longer than the valid lifetime", o.Prefix)
		}
		if !o.NoAutoconfig && p.Bits() != 64 {
			// RFC 4862 5.5.3: hosts ignore it for SLAAC; say so rather than advertise a dead prefix
			return fmt.Errorf("prefix %s: autoconfiguration needs a /64 (add no-autoconfig)", o.Prefix)
		}
	}
	max := r.Interval
	if max == 0 {
		max = 200
	}
	if r.MinInterval != 0 && (r.MinInterval < 3 || r.MinInterval*4 > max*3) {
		return fmt.Errorf("minimum interval %d: must be 3 to 0.75 times the maximum (%d)", r.MinInterval, max)
	}
	if !validPreference(r.Preference) {
		return fmt.Errorf("router preference %q: high, medium or low", r.Preference)
	}
	switch r.Suppress {
	case "", "periodic", "all":
	default:
		return fmt.Errorf("suppress %q: periodic or all", r.Suppress)
	}
	if len(r.DNSSL) > 0 {
		if _, err := encodeSearchList(r.DNSSL); err != nil {
			return fmt.Errorf("dns search-list: %w", err)
		}
	}
	routes := map[netip.Prefix]bool{}
	for _, rt := range r.Routes {
		p, err := netip.ParsePrefix(rt.Prefix)
		if err != nil || !p.Addr().Is6() {
			return fmt.Errorf("bad route %q", rt.Prefix)
		}
		if routes[p.Masked()] {
			return fmt.Errorf("route %s configured twice", p.Masked())
		}
		routes[p.Masked()] = true
		if !validPreference(rt.Preference) {
			return fmt.Errorf("route %s: preference %q: high, medium or low", rt.Prefix, rt.Preference)
		}
	}
	if len(r.Routes) > 16 {
		return errors.New("at most 16 routes")
	}
	return nil
}

// validateRA checks every interface's RA settings.
func (c *RAConfig) validate() error {
	if c == nil {
		return nil
	}
	for i := range c.Interfaces {
		if err := c.Interfaces[i].validate(); err != nil {
			return fmt.Errorf("%s: %w", ifLabel(c.Interfaces[i].Name, c.Interfaces[i].Address), err)
		}
	}
	return nil
}

// raPrefix is an advertised prefix with what goes in its option.
type raPrefix struct {
	p            netip.Prefix
	valid, pref  uint32
	onLink, auto bool
}

func appendPrefixOpt(b []byte, x raPrefix) []byte {
	var f byte
	if x.onLink {
		f |= 0x80
	}
	if x.auto {
		f |= 0x40
	}
	b = append(b, 3, 4, byte(x.p.Bits()), f)
	b = binary.BigEndian.AppendUint32(b, x.valid)
	b = binary.BigEndian.AppendUint32(b, x.pref)
	b = binary.BigEndian.AppendUint32(b, 0)
	a := x.p.Masked().Addr().As16()
	return append(b, a[:]...)
}

// raRoute is a parsed route information entry.
type raRoute struct {
	p        netip.Prefix
	lifetime uint32
	prf      byte
}

// appendRouteInfo adds a Route Information option (RFC 4191 2.3): the prefix is cut to
// 0, 8 or 16 bytes depending on its length.
func appendRouteInfo(b []byte, r raRoute) []byte {
	n := 0
	switch {
	case r.p.Bits() > 64:
		n = 16
	case r.p.Bits() > 0:
		n = 8
	}
	b = append(b, 24, byte(1+n/8), byte(r.p.Bits()), r.prf<<3)
	b = binary.BigEndian.AppendUint32(b, r.lifetime)
	a := r.p.Masked().Addr().As16()
	return append(b, a[:n]...)
}

// appendDNSSL adds a DNS Search List option (RFC 8106 5.2), padded to 8 bytes.
func appendDNSSL(b []byte, names []byte, lifetime uint32) []byte {
	l := 8 + len(names)
	pad := (8 - l%8) % 8
	b = append(b, 31, byte((l+pad)/8), 0, 0)
	b = binary.BigEndian.AppendUint32(b, lifetime)
	b = append(b, names...)
	return append(b, make([]byte, pad)...)
}

// raOptions turns the configured extras into what buildRA sends.
func (r *raIface) loadOptions(c RAIfaceConf) error {
	for _, o := range c.PrefixOpts {
		p, err := netip.ParsePrefix(o.Prefix)
		if err != nil || !p.Addr().Is6() {
			return fmt.Errorf("bad prefix %q", o.Prefix)
		}
		x := raPrefix{p: p.Masked(), valid: raValidDefault, pref: raPrefDefault, onLink: !o.OffLink, auto: !o.NoAutoconfig}
		if o.Valid != nil && o.Preferred != nil {
			x.valid, x.pref = *o.Valid, *o.Preferred
		}
		r.static = append(r.static, x)
	}
	for _, rt := range c.Routes {
		p, err := netip.ParsePrefix(rt.Prefix)
		if err != nil || !p.Addr().Is6() {
			return fmt.Errorf("bad route %q", rt.Prefix)
		}
		x := raRoute{p: p.Masked(), lifetime: uint32(3 * r.interval / time.Second), prf: raPrf(rt.Preference)}
		if rt.Lifetime != nil {
			x.lifetime = *rt.Lifetime
		}
		r.routes = append(r.routes, x)
	}
	if len(c.DNSSL) > 0 {
		b, err := encodeSearchList(c.DNSSL)
		if err != nil {
			return fmt.Errorf("dns search-list: %w", err)
		}
		r.dnssl = b
	}
	r.minInterval = time.Duration(c.MinInterval) * time.Second
	return nil
}

// nextWait is the time to the next unsolicited RA: uniform between the minimum and the
// maximum interval (RFC 4861 6.2.4), the minimum defaulting to a third of the maximum.
func (r *raIface) nextWait(rnd func(int64) int64) time.Duration {
	lo := r.minInterval
	if lo == 0 {
		lo = r.interval / 3
	}
	if span := r.interval - lo; span > 0 {
		return lo + time.Duration(rnd(int64(span)))
	}
	return lo
}

// ---------------------------------------------------------------- grammar

// lifetimeArg reads a lifetime token: seconds or "infinite".
func lifetimeArg(s string) (uint32, bool) {
	if s == "infinite" {
		return raInfinite, true
	}
	v, err := strconv.ParseUint(s, 10, 32)
	return uint32(v), err == nil
}

func lifetimeText(v uint32) string {
	if v == raInfinite {
		return "infinite"
	}
	return strconv.FormatUint(uint64(v), 10)
}

func upsert[T any](list []T, key func(T) string, k string, v T) []T {
	for i := range list {
		if key(list[i]) == k {
			list[i] = v
			return list
		}
	}
	return append(list, v)
}

// addRAGrammar extends "ipv6 nd" in interface mode.
func addRAGrammar(g map[string]*cliNode) {
	raSet := func(f func(r *RAIfaceConf, t []string) error) func(b *iosB, t []string) error {
		return func(b *iosB, t []string) error { return f(b.raIf(b.iface), t) }
	}
	nd := childKW(childKW(g[modeIf], "ipv6"), "nd")
	ra := childKW(nd, "ra")

	// ipv6 nd prefix P [VALID|infinite PREFERRED|infinite] [off-link] [no-autoconfig]
	prefix := raSet(func(r *RAIfaceConf, t []string) error {
		p := netip.MustParsePrefix(t[3]).Masked().String()
		r.Prefixes = slices.DeleteFunc(r.Prefixes, func(x string) bool { return x == p })
		r.PrefixOpts = slices.DeleteFunc(r.PrefixOpts, func(o RAPrefixConf) bool { return o.Prefix == p })
		o := RAPrefixConf{Prefix: p}
		rest := t[4:]
		if len(rest) >= 2 {
			if v, ok := lifetimeArg(rest[0]); ok {
				pr, _ := lifetimeArg(rest[1])
				o.Valid, o.Preferred, rest = &v, &pr, rest[2:]
			}
		}
		for _, w := range rest {
			o.OffLink = o.OffLink || w == "off-link"
			o.NoAutoconfig = o.NoAutoconfig || w == "no-autoconfig"
		}
		if o.Valid == nil && !o.OffLink && !o.NoAutoconfig {
			r.Prefixes = append(r.Prefixes, p)
		} else {
			r.PrefixOpts = append(r.PrefixOpts, o)
		}
		return nil
	})
	flags := func() []*cliNode {
		return []*cliNode{
			kw("off-link", "Not on-link: hosts send traffic for it to the router",
				kw("no-autoconfig", "Hosts do not form addresses from it").set(prefix).many().key(4)).set(prefix).many().key(4),
			kw("no-autoconfig", "Hosts do not form addresses from it",
				kw("off-link", "Not on-link: hosts send traffic for it to the router").set(prefix).many().key(4)).set(prefix).many().key(4),
		}
	}
	lifetimes := func() []*cliNode {
		var out []*cliNode
		pref := func() []*cliNode {
			return []*cliNode{
				param("<0-4294967295>", "Preferred lifetime in seconds", flags()...).set(prefix).many().key(4),
				kw("infinite", "Preferred for ever", flags()...).set(prefix).many().key(4),
			}
		}
		out = append(out, param("<0-4294967295>", "Valid lifetime in seconds", pref()...),
			kw("infinite", "Valid for ever", pref()...))
		return append(out, flags()...)
	}
	for i, c := range nd.children {
		if !c.param && c.word == "prefix" {
			nd.children[i] = kw("prefix", "Advertise an on-link prefix",
				param("X:X::X/M", "IPv6 prefix", lifetimes()...).set(prefix).many().key(4))
		}
	}

	// ipv6 nd router-preference high|medium|low
	pref := func(b *iosB, t []string) error { b.raIf(b.iface).Preference = t[3]; return nil }
	nd.children = append(nd.children, kw("router-preference", "Default router preference (RFC 4191)",
		kw("high", "Preferred over other routers").set(pref).key(3),
		kw("medium", "The default").set(pref).key(3),
		kw("low", "Used when no other router is").set(pref).key(3)))

	// ipv6 nd ra interval MAX [MIN]
	if iv := childKW(ra, "interval"); iv != nil && len(iv.children) == 1 {
		iv.children[0].children = append(iv.children[0].children,
			param("<3-1350>", "Minimum interval in seconds").set(raSet(func(r *RAIfaceConf, t []string) error {
				r.Interval, r.MinInterval = atoi(t[4]), atoi(t[5])
				return nil
			})))
		// the one-argument form clears a minimum given before
		max := iv.children[0].apply
		iv.children[0].apply = func(b *iosB, t []string) error {
			b.raIf(b.iface).MinInterval = 0
			return max(b, t)
		}
	}
	dns := childKW(ra, "dns")
	dns.children = append(dns.children, kw("search-list", "DNS search list (DNSSL, RFC 8106)",
		param("WORD", "Domain name").set(raSet(func(r *RAIfaceConf, t []string) error {
			r.DNSSL = appendUnique(r.DNSSL, t[5])
			return nil
		})).many()))

	// ipv6 nd ra route P [preference high|medium|low] [lifetime N|infinite]
	route := raSet(func(r *RAIfaceConf, t []string) error {
		p := netip.MustParsePrefix(t[4]).Masked().String()
		rt := RARouteConf{Prefix: p}
		for i := 5; i+1 < len(t); i += 2 {
			switch t[i] {
			case "preference":
				rt.Preference = t[i+1]
			case "lifetime":
				v, _ := lifetimeArg(t[i+1])
				rt.Lifetime = &v
			}
		}
		r.Routes = upsert(r.Routes, func(x RARouteConf) string { return x.Prefix }, p, rt)
		return nil
	})
	lifeNodes := func(children ...*cliNode) *cliNode {
		return kw("lifetime", "Route lifetime",
			param("<0-4294967295>", "Seconds", children...).set(route).many().key(5),
			kw("infinite", "For ever", children...).set(route).many().key(5))
	}
	prefNodes := func(children ...*cliNode) *cliNode {
		n := kw("preference", "Route preference")
		for _, w := range []string{"high", "medium", "low"} {
			n.children = append(n.children, kw(w, w+" preference", children...).set(route).many().key(5))
		}
		return n
	}
	ra.children = append(ra.children,
		kw("route", "Advertise a route to hosts (RFC 4191 route information)",
			param("X:X::X/M", "IPv6 prefix", prefNodes(lifeNodes()), lifeNodes(prefNodes())).set(route).many().key(5)),
		kw("suppress", "Send no periodic advertisements; answer solicitations",
			kw("all", "Send no advertisements at all").set(raSet(func(r *RAIfaceConf, _ []string) error { r.Suppress = "all"; return nil })).key(4)).
			set(raSet(func(r *RAIfaceConf, _ []string) error { r.Suppress = "periodic"; return nil })).key(4))
}

// raExtraLines renders what addRAGrammar parses.
func raExtraLines(r RAIfaceConf) []string {
	var out []string
	for _, o := range r.PrefixOpts {
		l := "ipv6 nd prefix " + o.Prefix
		if o.Valid != nil && o.Preferred != nil {
			l += " " + lifetimeText(*o.Valid) + " " + lifetimeText(*o.Preferred)
		}
		if o.OffLink {
			l += " off-link"
		}
		if o.NoAutoconfig {
			l += " no-autoconfig"
		}
		out = append(out, l)
	}
	if r.Preference != "" {
		out = append(out, "ipv6 nd router-preference "+r.Preference)
	}
	for _, d := range r.DNSSL {
		out = append(out, "ipv6 nd ra dns search-list "+d)
	}
	for _, rt := range r.Routes {
		l := "ipv6 nd ra route " + rt.Prefix
		if rt.Preference != "" {
			l += " preference " + rt.Preference
		}
		if rt.Lifetime != nil {
			l += " lifetime " + lifetimeText(*rt.Lifetime)
		}
		out = append(out, l)
	}
	switch r.Suppress {
	case "periodic":
		out = append(out, "ipv6 nd ra suppress")
	case "all":
		out = append(out, "ipv6 nd ra suppress all")
	}
	return out
}

// showRAExtra prints the settings of ra_opts.go in "show ipv6 nd ra".
func showRAExtra(w io.Writer, r RAStatus) {
	if r.MinInterval != "" {
		fmt.Fprintf(w, "  minimum interval %s\n", r.MinInterval)
	}
	if r.Preference != "" {
		fmt.Fprintf(w, "  router preference %s\n", r.Preference)
	}
	switch r.Suppress {
	case "periodic":
		fmt.Fprintln(w, "  periodic advertisements suppressed: answering solicitations only")
	case "all":
		fmt.Fprintln(w, "  all advertisements suppressed")
	}
	for _, d := range r.DNSSL {
		fmt.Fprintf(w, "  dns search-list %s\n", d)
	}
	for _, rt := range r.Routes {
		fmt.Fprintf(w, "  route %s\n", rt)
	}
}
