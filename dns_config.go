package main

// Configuration model of the DNS forwarder (DNSConfig, in dns.go) and of the
// dynamic DNS client (DDNSConfig), and their validation.

import (
	"encoding/base64"
	"fmt"
	"net/netip"
	"net/url"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

// DNSForwarder is an upstream server: "dns forwarder" in an "ip dns view".
type DNSForwarder struct {
	Address string `json:"address"`
	Port    int    `json:"port,omitempty"`  // default 53, 853 with TLS, 443 with HTTPS
	VRF     string `json:"vrf,omitempty"`   // reached through this VRF
	TLS     string `json:"tls,omitempty"`   // DNS over TLS (RFC 7858): the name its certificate must carry
	HTTPS   string `json:"https,omitempty"` // DNS over HTTPS (RFC 8484): the URL; Address is where it is reached
}

// DNSView is "ip dns view [vrf V] NAME|default" (IOS XE split DNS).
type DNSView struct {
	Name            string         `json:"name"`
	VRF             string         `json:"vrf,omitempty"`
	Forwarders      []DNSForwarder `json:"forwarders,omitempty"`
	SourceInterface string         `json:"source_interface,omitempty"` // dns forwarding source-interface
	DNSSECInsecure  bool           `json:"dnssec_insecure,omitempty"`  // dns dnssec insecure: answers of this view are not validated
}

// DNSViewList is "ip dns view-list NAME": views tried in order for each query.
type DNSViewList struct {
	Name    string             `json:"name"`
	Entries []DNSViewListEntry `json:"entries"`
}

type DNSViewListEntry struct {
	View      string `json:"view"`
	VRF       string `json:"vrf,omitempty"`
	Order     int    `json:"order"`
	SourceACL string `json:"source_acl,omitempty"` // restrict source access-group
	// SourceVRFs is "restrict source vrf NAME|default|any": the VRFs whose clients the
	// entry serves. Without it, as on IOS, only those of the view's own VRF.
	SourceVRFs []string `json:"source_vrfs,omitempty"`
	NameGroup  int      `json:"name_group,omitempty"` // restrict name-group
}

// DNSNameList is "ip dns name-list N permit|deny REGEX".
type DNSNameList struct {
	Number int           `json:"number"`
	Rules  []DNSNameRule `json:"rules"`
}

type DNSNameRule struct {
	Action  string `json:"action"` // permit | deny
	Pattern string `json:"pattern"`
}

// DNSRecord is an "ip host" line with a VRF, a view or a record type.
type DNSRecord struct {
	Name       string   `json:"name"`
	VRF        string   `json:"vrf,omitempty"`
	View       string   `json:"view,omitempty"`
	Type       string   `json:"type"` // address, mx, ns, srv, cname, txt, ptr
	Addresses  []string `json:"addresses,omitempty"`
	Target     string   `json:"target,omitempty"`
	Preference int      `json:"preference,omitempty"` // mx
	Priority   int      `json:"priority,omitempty"`   // srv
	Weight     int      `json:"weight,omitempty"`     // srv
	Port       int      `json:"port,omitempty"`       // srv
	Text       string   `json:"text,omitempty"`       // txt
}

// DNS64Config is "ip dns dns64 [vrf V] [prefix P]".
type DNS64Config struct {
	VRF    string `json:"vrf,omitempty"`
	Prefix string `json:"prefix,omitempty"` // default: the VRF's "nat64 prefix stateful"
}

// DDNSConfig is the dynamic DNS client: "ip ddns update method" and the
// interface's "ip ddns update" lines.
type DDNSConfig struct {
	Methods    []DDNSMethod    `json:"methods,omitempty"`
	Interfaces []DDNSInterface `json:"interfaces,omitempty"`
}

type DDNSMethod struct {
	Name string `json:"name"`
	// HTTP: "add URL" lines (dyndns2 and similar). <h> is replaced by the host name,
	// <a> by the IPv4 address and <a6> by the IPv6 address.
	HTTP []string `json:"http,omitempty"`
	// DDNS: RFC 2136 updates signed with TSIG.
	DDNS        *DDNSUpdate `json:"ddns,omitempty"`
	IntervalMax int         `json:"interval_max,omitempty"` // seconds: update at least this often (0: only on change)
	IntervalMin int         `json:"interval_min,omitempty"` // seconds: never more often (default 60)
}

type DDNSUpdate struct {
	Server    string `json:"server"`
	Port      int    `json:"port,omitempty"`
	Zone      string `json:"zone"`
	TTL       int    `json:"ttl,omitempty"` // default 300
	KeyName   string `json:"key_name,omitempty"`
	Algorithm string `json:"key_algorithm,omitempty"` // hmac-sha256 (default), hmac-sha512
	Secret    string `json:"key_secret,omitempty"`    // base64
}

type DDNSInterface struct {
	Interface string   `json:"interface"`
	Hostname  string   `json:"hostname"`
	Methods   []string `json:"methods"`
}

func (c *DNSConfig) validate() error {
	if c.Domain == "" {
		c.Domain = "lan"
	}
	c.Domain = strings.Trim(strings.ToLower(c.Domain), ".")
	if _, err := nameWire(c.Domain); err != nil {
		return fmt.Errorf("domain: %w", err)
	}
	if c.CacheSize == 0 {
		c.CacheSize = 2000
	}
	if err := c.DNSSEC.validate(); err != nil {
		return fmt.Errorf("dnssec: %w", err)
	}
	if c.CacheSize < 0 || c.CacheSize > 1000000 {
		return fmt.Errorf("cache size %d out of range 1-1000000", c.CacheSize)
	}
	if err := settleVRFList("ip dns server", &c.VRFs); err != nil {
		return err
	}
	for _, l := range c.Listen {
		if _, err := dnsListenAddr(l); err != nil {
			return err
		}
	}
	for _, n := range c.ListenInterfaces {
		if err := validIfname(n); err != nil {
			return fmt.Errorf("listen interface: %w", err)
		}
	}
	for _, u := range c.Upstreams {
		if _, err := dnsUpstreamAddr(u); err != nil {
			return err
		}
	}
	for v, ups := range c.VRFUpstreams {
		if v == "" || len(ups) == 0 {
			return fmt.Errorf("name-server vrf %q: no servers", v)
		}
		for _, u := range ups {
			if _, err := dnsUpstreamAddr(u); err != nil {
				return fmt.Errorf("name-server vrf %s: %w", v, err)
			}
		}
	}
	for n, a := range c.Hosts {
		if err := checkHostName(n); err != nil {
			return fmt.Errorf("host %s: %w", n, err)
		}
		if _, err := hostAddrs(a); err != nil {
			return fmt.Errorf("hosts[%s]: %w", n, err)
		}
	}
	for _, s := range c.Search {
		if _, err := nameWire(s); err != nil || strings.Contains(s, "*") {
			return fmt.Errorf("domain list: bad domain %q", s)
		}
	}
	if c.Timeout == 0 {
		c.Timeout = 2
	}
	if c.Timeout < 1 || c.Timeout > 60 {
		return fmt.Errorf("domain timeout %d out of range 1-60", c.Timeout)
	}
	if c.Retry < 0 || c.Retry > 10 {
		return fmt.Errorf("domain retry %d out of range 0-10", c.Retry)
	}
	if c.SourceInterface != "" {
		if err := validIfname(c.SourceInterface); err != nil {
			return fmt.Errorf("source-interface: %w", err)
		}
	}
	for i := range c.Records {
		if err := c.Records[i].validate(); err != nil {
			return err
		}
	}
	for _, f := range c.HostsFiles {
		if !strings.HasPrefix(filepath.ToSlash(f), "/") {
			return fmt.Errorf("hosts-file %q: need an absolute path", f)
		}
	}
	seenNL := map[int]bool{}
	for _, nl := range c.NameLists {
		if nl.Number < 1 || nl.Number > 500 || seenNL[nl.Number] {
			return fmt.Errorf("name-list %d: number out of range 1-500 or defined twice", nl.Number)
		}
		seenNL[nl.Number] = true
		for _, r := range nl.Rules {
			if r.Action != "permit" && r.Action != "deny" {
				return fmt.Errorf("name-list %d: bad action %q", nl.Number, r.Action)
			}
			if _, err := regexp.Compile(r.Pattern); err != nil {
				return fmt.Errorf("name-list %d: %w", nl.Number, err)
			}
		}
	}
	seenView := map[string]bool{}
	for _, v := range c.Views {
		key := v.VRF + "/" + v.Name
		if v.Name == "" || seenView[key] {
			return fmt.Errorf("view %q: empty or defined twice", v.Name)
		}
		seenView[key] = true
		for _, f := range v.Forwarders {
			if err := f.validate(); err != nil {
				return fmt.Errorf("view %s: %w", v.Name, err)
			}
		}
		if v.SourceInterface != "" {
			if err := validIfname(v.SourceInterface); err != nil {
				return fmt.Errorf("view %s: source-interface: %w", v.Name, err)
			}
		}
	}
	seenList := map[string]bool{}
	for _, l := range c.ViewLists {
		if l.Name == "" || seenList[l.Name] {
			return fmt.Errorf("view-list %q: empty or defined twice", l.Name)
		}
		seenList[l.Name] = true
		orders := map[int]bool{}
		for _, e := range l.Entries {
			if !seenView[e.VRF+"/"+e.View] && e.View != "default" {
				return fmt.Errorf("view-list %s: view %s is not defined", l.Name, viewLabel(e.VRF, e.View))
			}
			if e.Order < 1 || e.Order > 2147483647 || orders[e.Order] {
				return fmt.Errorf("view-list %s: order %d out of range or used twice", l.Name, e.Order)
			}
			orders[e.Order] = true
			for _, v := range e.SourceVRFs {
				if err := validIfname(v); err != nil {
					return fmt.Errorf("view-list %s: restrict source vrf: %w", l.Name, err)
				}
			}
			if e.NameGroup != 0 && !seenNL[e.NameGroup] {
				return fmt.Errorf("view-list %s: name-list %d is not defined", l.Name, e.NameGroup)
			}
		}
	}
	if c.ViewGroup != "" && !seenList[c.ViewGroup] {
		return fmt.Errorf("server view-group %s: view-list not defined", c.ViewGroup)
	}
	for ifn, l := range c.InterfaceViewGroups {
		if !seenList[l] {
			return fmt.Errorf("interface %s: view-group %s: view-list not defined", ifn, l)
		}
	}
	if c.MaxTTL == 0 {
		c.MaxTTL = 86400
	}
	if c.MinTTL < 0 || c.MinTTL > 86400 || c.MaxTTL < 1 || c.MaxTTL > 604800 || c.MinTTL > c.MaxTTL {
		return fmt.Errorf("cache ttl: minimum %d and maximum %d out of range (0-86400, 1-604800, minimum <= maximum)", c.MinTTL, c.MaxTTL)
	}
	if c.NegativeTTL == 0 {
		c.NegativeTTL = 3600
	}
	if c.NegativeTTL < 1 || c.NegativeTTL > 86400 {
		return fmt.Errorf("cache negative-ttl %d out of range 1-86400", c.NegativeTTL)
	}
	if c.RateLimit < 0 || c.RateLimit > 100000 {
		return fmt.Errorf("rate-limit %d out of range 1-100000", c.RateLimit)
	}
	for _, d := range c.RebindAllow {
		if _, err := nameWire(d); err != nil {
			return fmt.Errorf("rebinding-protection allow: %w", err)
		}
	}
	if len(c.RebindAllow) > 0 && !c.Rebind {
		return fmt.Errorf("rebinding-protection allow needs \"ip dns rebinding-protection\"")
	}
	seen64 := map[string]bool{}
	for _, d := range c.DNS64 {
		if seen64[d.VRF] {
			return fmt.Errorf("dns64: VRF %q configured twice", d.VRF)
		}
		seen64[d.VRF] = true
		if d.Prefix != "" {
			p, err := netip.ParsePrefix(d.Prefix)
			if err != nil || !p.Addr().Is6() || p.Addr().Is4In6() || !nat64PrefixLen(p.Bits()) || p.Masked() != p {
				return fmt.Errorf("dns64 prefix %s: need an IPv6 prefix of length 32, 40, 48, 56, 64 or 96", d.Prefix)
			}
		}
	}
	return nil
}

// serves reports whether the entry is for clients of a VRF ("": the global table).
func (e DNSViewListEntry) serves(vrf string) bool {
	if len(e.SourceVRFs) == 0 {
		return e.VRF == vrf
	}
	return slices.Contains(e.SourceVRFs, dnsAnyVRF) || slices.Contains(e.SourceVRFs, orStr(vrf, svcVRFDefault))
}

const dnsAnyVRF = "any"

func viewLabel(vrf, name string) string {
	if vrf != "" {
		return "vrf " + vrf + " " + name
	}
	return name
}

// checkHostName accepts a host name, or a wildcard "*.name".
func checkHostName(n string) error {
	base := strings.TrimPrefix(n, "*.")
	if strings.Contains(base, "*") {
		return fmt.Errorf("a wildcard must be the first label (*.example.com)")
	}
	w, err := nameWire(strings.ToLower(base))
	if err != nil || len(w) <= 1 {
		return fmt.Errorf("bad name %q", n)
	}
	return nil
}

// hostAddrs splits the addresses of an "ip host" entry (space separated).
func hostAddrs(s string) ([]netip.Addr, error) {
	var out []netip.Addr
	for _, f := range strings.Fields(s) {
		a, err := netip.ParseAddr(f)
		if err != nil || a.Zone() != "" {
			return nil, fmt.Errorf("bad address %q", f)
		}
		out = append(out, a)
	}
	if len(out) == 0 || len(out) > 8 {
		return nil, fmt.Errorf("need 1 to 8 addresses, have %d", len(out))
	}
	return out, nil
}

func (r *DNSRecord) validate() error {
	where := "host " + r.Name
	if err := checkHostName(r.Name); err != nil {
		return fmt.Errorf("%s: %w", where, err)
	}
	target := func() error {
		if _, err := nameWire(r.Target); err != nil || r.Target == "" || strings.Contains(r.Target, "*") {
			return fmt.Errorf("%s: bad target %q", where, r.Target)
		}
		return nil
	}
	switch r.Type {
	case "address":
		if _, err := hostAddrs(strings.Join(r.Addresses, " ")); err != nil {
			return fmt.Errorf("%s: %w", where, err)
		}
	case "mx":
		if r.Preference < 0 || r.Preference > 65535 {
			return fmt.Errorf("%s: mx preference out of range", where)
		}
		return target()
	case "srv":
		if r.Priority < 0 || r.Priority > 65535 || r.Weight < 0 || r.Weight > 65535 || r.Port < 0 || r.Port > 65535 {
			return fmt.Errorf("%s: srv priority, weight or port out of range", where)
		}
		return target()
	case "ns", "cname":
		return target()
	case "ptr":
		if !strings.HasSuffix(strings.ToLower(r.Name), ".in-addr.arpa") && !strings.HasSuffix(strings.ToLower(r.Name), ".ip6.arpa") {
			return fmt.Errorf("%s: a ptr record needs a name under in-addr.arpa or ip6.arpa", where)
		}
		return target()
	case "txt":
		if r.Text == "" || len(r.Text) > 2048 {
			return fmt.Errorf("%s: txt needs 1 to 2048 characters", where)
		}
	default:
		return fmt.Errorf("%s: unknown record type %q", where, r.Type)
	}
	return nil
}

func (f *DNSForwarder) validate() error {
	a, err := netip.ParseAddr(f.Address)
	if err != nil || a.Zone() != "" {
		return fmt.Errorf("forwarder: bad address %q", f.Address)
	}
	if f.Port < 0 || f.Port > 65535 {
		return fmt.Errorf("forwarder %s: port out of range", f.Address)
	}
	if f.TLS != "" && f.HTTPS != "" {
		return fmt.Errorf("forwarder %s: tls and https exclude each other", f.Address)
	}
	if f.TLS != "" {
		if _, err := nameWire(f.TLS); err != nil || strings.Contains(f.TLS, "*") {
			return fmt.Errorf("forwarder %s: bad tls name %q", f.Address, f.TLS)
		}
	}
	if f.HTTPS != "" {
		u, err := url.Parse(f.HTTPS)
		if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil {
			return fmt.Errorf("forwarder %s: https needs an https:// URL without credentials", f.Address)
		}
	}
	return nil
}

// port is the forwarder's port, with the transport's default.
func (f DNSForwarder) port() int {
	switch {
	case f.Port != 0:
		return f.Port
	case f.TLS != "":
		return 853
	case f.HTTPS != "":
		if u, err := url.Parse(f.HTTPS); err == nil && u.Port() != "" {
			return atoi(u.Port())
		}
		return 443
	}
	return 53
}

// validateDNS checks what the DNS and DDNS settings refer to elsewhere in the
// configuration: VRFs, interfaces, access lists and NAT64 prefixes.
func validateDNS(c *Config) error {
	vrfOK := func(v string) bool {
		return v == "" || slices.ContainsFunc(c.VRFs, func(x VRFConfig) bool { return x.Name == v })
	}
	if d := c.DNS; d != nil {
		for v := range d.VRFUpstreams {
			if !vrfOK(v) {
				return fmt.Errorf("dns: name-server vrf %s: VRF not defined", v)
			}
		}
		for _, r := range d.Records {
			if !vrfOK(r.VRF) {
				return fmt.Errorf("dns: host %s: VRF %s not defined", r.Name, r.VRF)
			}
			if r.View != "" && !slices.ContainsFunc(d.Views, func(v DNSView) bool { return v.Name == r.View && v.VRF == r.VRF }) {
				return fmt.Errorf("dns: host %s: view %s not defined", r.Name, viewLabel(r.VRF, r.View))
			}
		}
		for _, v := range d.Views {
			if !vrfOK(v.VRF) {
				return fmt.Errorf("dns: view %s: VRF %s not defined", v.Name, v.VRF)
			}
			for _, f := range v.Forwarders {
				if !vrfOK(f.VRF) {
					return fmt.Errorf("dns: view %s: forwarder %s: VRF %s not defined", v.Name, f.Address, f.VRF)
				}
			}
		}
		if d.AccessGroup != "" {
			if err := checkDNSACL(c, d.AccessGroup); err != nil {
				return fmt.Errorf("dns: server access-group: %w", err)
			}
		}
		for _, l := range d.ViewLists {
			for _, e := range l.Entries {
				if e.SourceACL != "" {
					if err := checkDNSACL(c, e.SourceACL); err != nil {
						return fmt.Errorf("dns: view-list %s: %w", l.Name, err)
					}
				}
			}
		}
		for _, d64 := range d.DNS64 {
			if !vrfOK(d64.VRF) {
				return fmt.Errorf("dns: dns64: VRF %s not defined", d64.VRF)
			}
			if d64.Prefix == "" {
				if _, ok := nat64PrefixFor(c, d64.VRF); !ok {
					return fmt.Errorf("dns: dns64%s: no prefix given and no \"nat64 prefix stateful\" for this VRF", vrfSuffix(d64.VRF))
				}
			}
		}
	}
	if c.DNS != nil {
		if err := validateDNSBlock(c, c.DNS); err != nil {
			return err
		}
	}
	if dd := c.DDNS; dd != nil {
		if err := dd.validate(); err != nil {
			return fmt.Errorf("ddns: %w", err)
		}
		// an interface need not appear in the configuration (a bare physical port, a
		// device made elsewhere): until it has an address, show ip ddns update says so
	}
	return nil
}

func vrfSuffix(v string) string {
	if v == "" {
		return ""
	}
	return " vrf " + v
}

// nat64PrefixFor is the stateful NAT64 prefix of a VRF, if one is configured.
func nat64PrefixFor(c *Config, vrf string) (netip.Prefix, bool) {
	if c.Firewall == nil || c.Firewall.NAT64 == nil {
		return netip.Prefix{}, false
	}
	for _, p := range c.Firewall.NAT64.Prefixes {
		if p.VRF == vrf {
			if pfx, err := netip.ParsePrefix(p.Prefix); err == nil {
				return pfx, true
			}
		}
	}
	return netip.Prefix{}, false
}

// checkDNSACL accepts the name of a standard access list (IPv4 clients) or of an
// IPv6 access list (IPv6 clients) whose entries match on the source only.
func checkDNSACL(c *Config, name string) error {
	if c.Firewall == nil {
		return fmt.Errorf("access list %s is not defined", name)
	}
	found := false
	for _, l := range c.Firewall.AccessLists {
		if l.Name == name {
			found = true
		}
	}
	for _, l := range c.Firewall.IPv6AccessLists {
		if l.Name != name {
			continue
		}
		found = true
		for _, e := range l.Entries {
			if e.Protocol != "" || e.SourcePort != "" || e.DestPort != "" || (e.Destination != "" && e.Destination != "any") || e.ICMPType != nil || e.Established {
				return fmt.Errorf("ipv6 access list %s: only the source address can be matched for DNS clients", name)
			}
		}
	}
	if !found {
		return fmt.Errorf("access list %s is not defined (a standard list for IPv4, an ipv6 access-list for IPv6)", name)
	}
	return nil
}

func (d *DDNSConfig) validate() error {
	names := map[string]bool{}
	for _, m := range d.Methods {
		if m.Name == "" || names[m.Name] {
			return fmt.Errorf("method %q: empty or defined twice", m.Name)
		}
		names[m.Name] = true
		if len(m.HTTP) == 0 && m.DDNS == nil {
			return fmt.Errorf("method %s: neither HTTP nor DDNS is configured", m.Name)
		}
		if len(m.HTTP) > 0 && m.DDNS != nil {
			return fmt.Errorf("method %s: HTTP and DDNS exclude each other", m.Name)
		}
		for _, raw := range m.HTTP {
			u, err := url.Parse(raw)
			if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
				return fmt.Errorf("method %s: bad URL %q", m.Name, raw)
			}
			if !strings.Contains(raw, "<a>") && !strings.Contains(raw, "<a6>") {
				return fmt.Errorf("method %s: the URL needs <a> (IPv4 address) or <a6> (IPv6 address)", m.Name)
			}
		}
		if u := m.DDNS; u != nil {
			if a, err := netip.ParseAddr(u.Server); err != nil || a.Zone() != "" {
				return fmt.Errorf("method %s: DDNS needs a server address", m.Name)
			}
			if u.Port < 0 || u.Port > 65535 {
				return fmt.Errorf("method %s: port out of range", m.Name)
			}
			if _, err := nameWire(u.Zone); err != nil || u.Zone == "" {
				return fmt.Errorf("method %s: DDNS needs a zone", m.Name)
			}
			if u.TTL < 0 || u.TTL > 86400 {
				return fmt.Errorf("method %s: ttl out of range 1-86400", m.Name)
			}
			if u.KeyName != "" {
				if _, err := nameWire(u.KeyName); err != nil {
					return fmt.Errorf("method %s: bad key name", m.Name)
				}
				if tsigHash(u.Algorithm) == nil {
					return fmt.Errorf("method %s: key algorithm %q: use hmac-sha256 or hmac-sha512", m.Name, u.Algorithm)
				}
				if k, err := base64.StdEncoding.DecodeString(u.Secret); err != nil || len(k) < 16 {
					return fmt.Errorf("method %s: the key secret must be base64, at least 16 bytes", m.Name)
				}
			}
		}
		if m.IntervalMax < 0 || m.IntervalMin < 0 || (m.IntervalMax != 0 && m.IntervalMax < m.IntervalMin) {
			return fmt.Errorf("method %s: bad interval", m.Name)
		}
	}
	seen := map[string]bool{}
	for _, b := range d.Interfaces {
		if err := validIfname(b.Interface); err != nil {
			return err
		}
		if seen[b.Interface] {
			return fmt.Errorf("interface %s listed twice", b.Interface)
		}
		seen[b.Interface] = true
		if b.Hostname == "" {
			return fmt.Errorf("interface %s: \"ip ddns update hostname\" is missing", b.Interface)
		}
		if err := checkHostName(b.Hostname); err != nil || strings.HasPrefix(b.Hostname, "*") {
			return fmt.Errorf("interface %s: bad hostname %q", b.Interface, b.Hostname)
		}
		if len(b.Methods) == 0 {
			return fmt.Errorf("interface %s: no \"ip ddns update METHOD\"", b.Interface)
		}
		for _, m := range b.Methods {
			if !names[m] {
				return fmt.Errorf("interface %s: method %s is not defined", b.Interface, m)
			}
		}
	}
	return nil
}
