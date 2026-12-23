package main

// Multi-WAN: several uplinks, each with its own default route and health,
// traffic balanced by weight over the healthy uplinks of the best metric, and
// every connection kept on the uplink it started on.
//
// The model is IOS-like but IOS has no such command; see docs/multi-wan.md.
//
//	wan uplink ISP1
//	 interface eth1
//	 ip next-hop dhcp
//	 track 1
//	 weight 3
//	wan uplink ISP2
//	 interface eth2
//	 ip next-hop 198.51.100.1
//	 ipv6 next-hop fe80::1
//	 track 2
//	 flush-connections
//
// How it works (all of it in the uplinks' table, "main" or a VRF's):
//   - Each uplink has a number v (1-7, by name), a packet and connection mark
//     v<<24 under mask 0x07000000 (bits 24-26), and a routing table
//     mwanTableBase+v with its default route(s), kept while the uplink is down
//     so that its probes still leave through it.
//   - nftables table inet bgprouter_mwan: a new connection from the inside gets
//     an uplink by weight (numgen, or a hash of its source address) and keeps it
//     in its conntrack mark; one opened from an uplink keeps that uplink (replies
//     to port forwards leave where they came in). Every packet of a marked
//     connection gets the packet mark back.
//   - ip rules 600-647: a marked packet uses the uplink's table for whatever the
//     main table only covers with its default route; a socket bound to the uplink
//     (an "ip sla" probe with source-interface) or sending from its address uses
//     the uplink's table.
//   - The main table gets one default route (protocol "wan"), multipath over the
//     active uplinks with their weights, for the router's own traffic.

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

type MultiWANConfig struct {
	Uplinks []WANUplink `json:"uplinks"`
	// Hash chooses the uplink of a new connection: "" picks by weight at random,
	// "source" by a hash of the source address (a client keeps its uplink).
	Hash string `json:"hash,omitempty"`
	// Distance of the default route in the routing table (default 1).
	Distance int `json:"distance,omitempty"`
}

// WANUplink is one "wan uplink NAME".
type WANUplink struct {
	Name        string `json:"name"`
	Description string `json:"description,omitempty"`
	Interface   string `json:"interface"`
	// NextHop is the IPv4 gateway: an address, "dhcp" (learned by the
	// interface's DHCP client) or "interface" (a point-to-point link); "" means
	// the uplink carries no IPv4.
	NextHop string `json:"next_hop,omitempty"`
	// NextHop6 is the IPv6 gateway: an address, "autoconfig" (from router
	// advertisements) or "interface"; "" means no IPv6.
	NextHop6 string `json:"next_hop6,omitempty"`
	Track    int    `json:"track,omitempty"`  // up while the object is up
	Weight   int    `json:"weight,omitempty"` // share among active uplinks (default 1)
	// Metric orders the uplinks: the healthy ones with the lowest metric carry
	// the traffic, the others stand by (default 1).
	Metric int `json:"metric,omitempty"`
	// Flush deletes the uplink's connections when it goes down, so that they
	// start again on another uplink.
	Flush    bool `json:"flush_connections,omitempty"`
	Shutdown bool `json:"shutdown,omitempty"`
}

const (
	mwanMarkMask  = 0x07000000
	mwanMarkShift = 24
	mwanMaxUp     = 7
	mwanRewrite   = 30 // evaluations (seconds) between rewrites of the uplinks' tables
	mwanTableBase = 1000300
	mwanNftTable  = "bgprouter_mwan"
	mwanPrioFrom  = 600 // + v: from ADDR (IPv4) or PREFIX (delegated IPv6) lookup main suppress_prefixlength 0
	mwanPrioFromT = 610 // + v: from ADDR or PREFIX lookup T
	mwanPrioMark  = 620 // + v: fwmark lookup main suppress_prefixlength 0
	mwanPrioMarkT = 630 // + v: fwmark lookup T
	mwanPrioOif   = 640 // + v: oif DEV lookup T
)

func (u *WANUplink) weight() int {
	if u.Weight == 0 {
		return 1
	}
	return u.Weight
}

func (u *WANUplink) metric() int {
	if u.Metric == 0 {
		return 1
	}
	return u.Metric
}

func (m *MultiWANConfig) distance() uint8 {
	if m.Distance == 0 {
		return 1
	}
	return uint8(m.Distance)
}

// uplinks returns the uplinks sorted by name with their numbers (1-7).
func (m *MultiWANConfig) numbered() []WANUplink {
	us := slices.Clone(m.Uplinks)
	slices.SortFunc(us, func(a, b WANUplink) int { return strings.Compare(a.Name, b.Name) })
	return us
}

// wanClients lists the configured DHCP WAN clients: the first and the others.
func (c *Config) wanClients() []*WANConfig {
	var out []*WANConfig
	if c.WAN != nil {
		out = append(out, c.WAN)
	}
	return append(out, c.WANExtra...)
}

func (c *Config) wanClient(iface string) *WANConfig {
	for _, w := range c.wanClients() {
		if w.Interface == iface {
			return w
		}
	}
	return nil
}

// mwanVRF is the VRF of the uplinks ("" for the global table).
func (c *Config) mwanVRF() string {
	if c.MultiWAN == nil || len(c.MultiWAN.Uplinks) == 0 {
		return ""
	}
	return c.interfaceVRF(c.MultiWAN.Uplinks[0].Interface)
}

// validateHA checks VRRP, conntrack synchronisation and multi-WAN.
func validateHA(c *Config) error {
	if err := validateVRRP(c); err != nil {
		return err
	}
	if err := validateHSRP(c); err != nil {
		return err
	}
	if err := validateCTSync(c); err != nil {
		return err
	}
	if err := validateCfgSync(c); err != nil { // HA: configuration sync (cfgsync.go)
		return err
	}
	return validateMWAN(c)
}

func validateMWAN(c *Config) error {
	if err := normalizeWANClients(c); err != nil {
		return err
	}
	// the DHCP clients of further WAN interfaces exist for multi-WAN uplinks
	dhcpUplink := map[string]bool{}
	if m := c.MultiWAN; m != nil {
		for _, u := range m.Uplinks {
			if u.NextHop == "dhcp" {
				dhcpUplink[u.Interface] = true
			}
		}
	}
	seenClient := map[string]bool{}
	if c.WAN != nil {
		seenClient[c.WAN.Interface] = true
	}
	for _, w := range c.WANExtra {
		if w == nil {
			return fmt.Errorf("wan_extra: empty entry")
		}
		if err := validIfname(w.Interface); err != nil {
			return fmt.Errorf("wan_extra: %w", err)
		}
		if seenClient[w.Interface] {
			return fmt.Errorf("interface %s: one DHCP client per interface", w.Interface)
		}
		seenClient[w.Interface] = true
		if w.Mode == "" {
			w.Mode = "dhcp"
		}
		if w.Mode != "dhcp" || w.Address != "" || w.Gateway != "" {
			return fmt.Errorf("interface %s: a further WAN interface takes \"ip address dhcp\" and \"ipv6 dhcp client pd\" only (static addressing belongs to the first)", w.Interface)
		}
		if !w.DHCPv6PD && len(w.PDLAN) > 0 {
			return fmt.Errorf("interface %s: LAN subnets without prefix delegation", w.Interface)
		}
		if w.Classless || w.Distance != 0 {
			return fmt.Errorf("interface %s: classless routes and the default-router distance apply to the first WAN interface only", w.Interface)
		}
		if !dhcpUplink[w.Interface] {
			return fmt.Errorf("interface %s: only one WAN interface without multi-WAN; add \"wan uplink NAME\" with \"interface %s\" and \"ip next-hop dhcp\"", w.Interface, w.Interface)
		}
		if err := w.validate(); err != nil {
			return fmt.Errorf("interface %s: %w", w.Interface, err)
		}
	}
	m := c.MultiWAN
	if m == nil {
		return nil
	}
	if len(m.Uplinks) == 0 {
		return fmt.Errorf("multi-wan: no uplink")
	}
	if len(m.Uplinks) > mwanMaxUp {
		return fmt.Errorf("multi-wan: at most %d uplinks", mwanMaxUp)
	}
	switch m.Hash {
	case "", "source":
	default:
		return fmt.Errorf("multi-wan: hash must be source or empty")
	}
	if m.Distance < 0 || m.Distance > 255 {
		return fmt.Errorf("multi-wan: distance must be 1-255")
	}
	if c.VPP != nil {
		return fmt.Errorf("multi-wan: needs the kernel dataplane (VPP forwards without the connection marks and rules it uses)")
	}
	tracks := map[int]bool{}
	for _, t := range c.Tracks {
		tracks[t.ID] = true
	}
	names, ifs := map[string]bool{}, map[string]bool{}
	vrf := c.mwanVRF()
	for _, u := range m.Uplinks {
		where := "wan uplink " + u.Name
		if err := validName(u.Name); err != nil {
			return fmt.Errorf("wan uplink: %w", err)
		}
		if names[u.Name] {
			return fmt.Errorf("%s: configured twice", where)
		}
		names[u.Name] = true
		if u.Interface == "" {
			return fmt.Errorf("%s: no interface", where)
		}
		if err := validIfname(u.Interface); err != nil {
			return fmt.Errorf("%s: %w", where, err)
		}
		if ifs[u.Interface] {
			return fmt.Errorf("%s: interface %s is used by another uplink", where, u.Interface)
		}
		ifs[u.Interface] = true
		if c.interfaceVRF(u.Interface) != vrf {
			return fmt.Errorf("%s: every uplink must be in the same VRF", where)
		}
		if len(u.Description) > 80 || strings.ContainsAny(u.Description, "\r\n") {
			return fmt.Errorf("%s: description must be one line of at most 80 characters", where)
		}
		switch u.NextHop {
		case "", "interface":
		case "dhcp":
			w := c.wanClient(u.Interface)
			if w == nil || w.Mode != "dhcp" {
				return fmt.Errorf("%s: ip next-hop dhcp needs \"ip address dhcp\" on %s", where, u.Interface)
			}
			if w.Distance != 0 {
				return fmt.Errorf("%s: the uplink installs the default route; remove \"ip dhcp client default-router distance\" from %s", where, u.Interface)
			}
		default:
			a, err := netip.ParseAddr(u.NextHop)
			if err != nil || !a.Is4() || !a.IsGlobalUnicast() {
				return fmt.Errorf("%s: bad ip next-hop %q", where, u.NextHop)
			}
		}
		switch u.NextHop6 {
		case "", "autoconfig", "interface":
		default:
			a, err := netip.ParseAddr(u.NextHop6)
			if err != nil || !a.Is6() || a.Is4In6() || a.Zone() != "" || !(a.IsGlobalUnicast() || a.IsLinkLocalUnicast()) {
				return fmt.Errorf("%s: bad ipv6 next-hop %q", where, u.NextHop6)
			}
		}
		if u.NextHop == "" && u.NextHop6 == "" {
			return fmt.Errorf("%s: give an ip next-hop or an ipv6 next-hop", where)
		}
		if w := c.wanClient(u.Interface); w != nil && w.Mode == "static" {
			return fmt.Errorf("%s: the static WAN mode installs its own default route; give the interface an address and the uplink \"ip next-hop\"", where)
		}
		if u.Track != 0 && !tracks[u.Track] {
			return fmt.Errorf("%s: track %d is not configured", where, u.Track)
		}
		if u.Weight < 0 || u.Weight > 255 || u.Metric < 0 || u.Metric > 255 {
			return fmt.Errorf("%s: weight and metric must be 1-255", where)
		}
	}
	return nil
}

// ---------------------------------------------------------------- planning

// mwanUp is the runtime state of one uplink that planning works from.
type mwanUp struct {
	WANUplink
	N       int        // 1-7
	Healthy bool       // carries traffic if its metric is the best
	GW4     netip.Addr // IPv4 gateway (invalid: none known)
	Dev4    bool       // IPv4 out of the interface (point-to-point)
	GW6     netip.Addr
	Dev6    bool
	Addr4   netip.Addr   // the uplink's IPv4 address
	PD6     netip.Prefix // the prefix delegated through the uplink (mwan_pd.go)
	Ifindex int
	LinkUp  bool // the kernel drops the uplink's routes while its link is down
}

func (u *mwanUp) mark() uint32  { return uint32(u.N) << mwanMarkShift }
func (u *mwanUp) table() uint32 { return mwanTableBase + uint32(u.N) }
func (u *mwanUp) has4() bool    { return u.GW4.IsValid() || u.Dev4 }
func (u *mwanUp) has6() bool    { return u.GW6.IsValid() || u.Dev6 }

// mwanActive returns the uplinks that carry the family's traffic: the healthy
// ones of the lowest metric.
func mwanActive(ups []mwanUp, v6 bool) []mwanUp {
	best := 0
	var out []mwanUp
	for _, u := range ups {
		if !u.Healthy || v6 && !u.has6() || !v6 && !u.has4() {
			continue
		}
		switch {
		case best == 0 || u.metric() < best:
			best, out = u.metric(), []mwanUp{u}
		case u.metric() == best:
			out = append(out, u)
		}
	}
	return out
}

// mwanRule is one ip rule.
type mwanRule struct {
	V6       bool
	Prio     int
	From     netip.Prefix
	Oif      string
	Mark     uint32 // under mwanMarkMask
	Table    uint32
	Suppress bool
}

func (r mwanRule) args() []string {
	a := []string{"priority", strconv.Itoa(r.Prio)}
	if r.From.IsValid() {
		f := r.From.String()
		if r.From.IsSingleIP() {
			f = r.From.Addr().String()
		}
		a = append(a, "from", f)
	}
	if r.Oif != "" {
		a = append(a, "oif", r.Oif)
	}
	if r.Mark != 0 {
		a = append(a, "fwmark", fmt.Sprintf("%#x/%#x", r.Mark, mwanMarkMask))
	}
	a = append(a, "lookup", strconv.FormatUint(uint64(r.Table), 10))
	if r.Suppress {
		a = append(a, "suppress_prefixlength", "0")
	}
	return a
}

// mwanRules are the rules for the uplinks; main is the table of the uplinks' VRF.
func mwanRules(ups []mwanUp, main uint32) []mwanRule {
	var out []mwanRule
	for _, u := range ups {
		for _, v6 := range []bool{false, true} {
			if v6 && !u.has6() && u.NextHop6 == "" || !v6 && !u.has4() && u.NextHop == "" {
				continue
			}
			out = append(out,
				mwanRule{V6: v6, Prio: mwanPrioMark + u.N, Mark: u.mark(), Table: main, Suppress: true},
				mwanRule{V6: v6, Prio: mwanPrioMarkT + u.N, Mark: u.mark(), Table: u.table()},
				mwanRule{V6: v6, Prio: mwanPrioOif + u.N, Oif: u.Interface, Table: u.table()})
		}
		if u.Addr4.IsValid() {
			a := netip.PrefixFrom(u.Addr4, 32)
			out = append(out,
				mwanRule{Prio: mwanPrioFrom + u.N, From: a, Table: main, Suppress: true},
				mwanRule{Prio: mwanPrioFromT + u.N, From: a, Table: u.table()})
		}
		out = append(out, mwanPDRules(u, main)...) // mwan_pd.go
	}
	slices.SortFunc(out, func(a, b mwanRule) int {
		if a.Prio != b.Prio {
			return a.Prio - b.Prio
		}
		if a.V6 != b.V6 {
			if a.V6 {
				return 1
			}
			return -1
		}
		return 0
	})
	return out
}

// mwanScript is the nftables table. inside lists the interfaces whose new
// connections are balanced ("" with exclude: every interface but those).
func mwanScript(ups []mwanUp, hash string, exclude []string) string {
	var b strings.Builder
	w := func(f string, a ...any) { fmt.Fprintf(&b, f+"\n", a...) }
	w("table inet %s {}", mwanNftTable)
	w("flush table inet %s", mwanNftTable)
	w("table inet %s {", mwanNftTable)
	clear := fmt.Sprintf("%#08x", uint32(^uint32(mwanMarkMask)))
	for _, u := range ups {
		w("\tchain restore%d {", u.N)
		w("\t\tmeta mark set meta mark and %s or %#x", clear, u.mark())
		w("\t}")
		w("\tchain conn%d {", u.N)
		w("\t\tct mark set ct mark and %s or %#x", clear, u.mark())
		w("\t\tmeta mark set meta mark and %s or %#x", clear, u.mark())
		w("\t\tcounter")
		w("\t}")
		w("\tchain inbound%d {", u.N)
		w("\t\tct mark set ct mark and %s or %#x", clear, u.mark())
		w("\t\tcounter")
		w("\t}")
	}
	var restore []string
	for _, u := range ups {
		restore = append(restore, fmt.Sprintf("%#x : goto restore%d", u.mark(), u.N))
	}
	pre := func(name, hook string) {
		w("\tchain %s {", name)
		w("\t\ttype %s hook %s priority mangle + 5; policy accept;", map[bool]string{true: "route", false: "filter"}[hook == "output"], hook)
		if len(restore) > 0 {
			w("\t\tct mark and %#x vmap { %s }", mwanMarkMask, strings.Join(restore, ", "))
		}
	}
	pre("prerouting", "prerouting")
	var wans []string
	for _, u := range ups {
		wans = append(wans, strconv.Quote(u.Interface))
		w("\t\tiifname %q ct state new goto inbound%d", u.Interface, u.N)
	}
	skip := append(slices.Clone(wans), quoteAll(exclude)...)
	for _, fam := range []string{"ipv4", "ipv6"} {
		act := mwanActive(ups, fam == "ipv6")
		if len(act) == 0 {
			continue
		}
		total := 0
		var arms []string
		for _, u := range act {
			wt := u.weight()
			if total+wt-1 == total {
				arms = append(arms, fmt.Sprintf("%d : goto conn%d", total, u.N))
			} else {
				arms = append(arms, fmt.Sprintf("%d-%d : goto conn%d", total, total+wt-1, u.N))
			}
			total += wt
		}
		pick := fmt.Sprintf("numgen random mod %d", total)
		if hash == "source" {
			saddr := "ip saddr"
			if fam == "ipv6" {
				saddr = "ip6 saddr"
			}
			pick = fmt.Sprintf("jhash %s mod %d", saddr, total)
		}
		w("\t\tmeta nfproto %s ct state new iifname != { %s } %s vmap { %s }", fam, strings.Join(skip, ", "), pick, strings.Join(arms, ", "))
	}
	w("\t}")
	pre("output", "output")
	w("\t}")
	w("}")
	return b.String()
}

func quoteAll(ss []string) []string {
	out := make([]string, len(ss))
	for i, s := range ss {
		out[i] = strconv.Quote(s)
	}
	return out
}

// mwanDefault is the routing table's default route over the active uplinks of
// a family, or nil.
func mwanDefault(ups []mwanUp, v6 bool, distance uint8) *Route {
	act := mwanActive(ups, v6)
	if len(act) == 0 {
		return nil
	}
	p := netip.MustParsePrefix("0.0.0.0/0")
	if v6 {
		p = netip.MustParsePrefix("::/0")
	}
	var paths []PathNH
	for _, u := range act {
		h := PathNH{Ifindex: u.Ifindex, Weight: uint8(u.weight())}
		if v6 {
			h.Addr = u.GW6
		} else {
			h.Addr = u.GW4
		}
		if !h.Addr.IsValid() && h.Ifindex == 0 {
			continue
		}
		if h.Addr.IsValid() && !h.Addr.IsLinkLocalUnicast() {
			h.Ifindex = 0 // resolved through the connected route
		}
		paths = append(paths, h)
	}
	if len(paths) == 0 {
		return nil
	}
	r := &Route{Prefix: p, Proto: "wan", Distance: distance}
	r.NextHop, r.Ifindex, r.Weight = paths[0].Addr, paths[0].Ifindex, paths[0].Weight
	r.Alt = paths[1:]
	if len(paths) == 1 {
		r.Weight = 0
	}
	return r
}

// parseMWANRules picks multi-WAN's rules (priorities 600-649) out of "ip -j rule show".
func parseMWANRules(s string, v6 bool) ([]mwanRule, error) {
	var raw []map[string]any
	if err := json.Unmarshal([]byte(s), &raw); err != nil {
		return nil, fmt.Errorf("ip rule: %w", err)
	}
	num := func(v any) (uint64, bool) {
		switch x := v.(type) {
		case float64:
			return uint64(x), true
		case string:
			switch x {
			case "main":
				return 254, true
			case "local":
				return 255, true
			case "default":
				return 253, true
			}
			n, err := strconv.ParseUint(x, 0, 32)
			return n, err == nil
		}
		return 0, false
	}
	var out []mwanRule
	for _, m := range raw {
		prio, ok := num(m["priority"])
		if !ok || prio < mwanPrioFrom || prio >= mwanPrioOif+10 {
			continue
		}
		r := mwanRule{V6: v6, Prio: int(prio)}
		if src, ok := m["src"].(string); ok && src != "all" {
			a, err := netip.ParseAddr(src)
			if err != nil {
				continue
			}
			bits := a.BitLen()
			if l, ok := num(m["srclen"]); ok {
				bits = int(l)
			}
			if r.From, err = a.Prefix(bits); err != nil {
				continue
			}
		}
		// iproute2 prints "oif" and "suppress_prefixlen" ("oifname" and
		// "suppress_prefixlength" are accepted too)
		for _, k := range []string{"oif", "oifname"} {
			if oif, ok := m[k].(string); ok {
				r.Oif = oif
			}
		}
		if _, ok := m["fwmark"]; ok {
			mark, _ := num(m["fwmark"])
			r.Mark = uint32(mark)
		}
		t, _ := num(m["table"])
		r.Table = uint32(t)
		_, s1 := m["suppress_prefixlen"]
		_, s2 := m["suppress_prefixlength"]
		r.Suppress = s1 || s2
		out = append(out, r)
	}
	return out, nil
}

// mwanExclude lists the interfaces (and VRF devices) of the other VRFs: their
// new connections are not balanced.
func mwanExclude(c *Config) []string {
	vrf := c.mwanVRF()
	var out []string
	for _, ic := range c.Interfaces {
		if c.interfaceVRF(ic.Name) != vrf {
			out = append(out, ic.Name)
		}
	}
	for _, v := range c.VRFs {
		if v.Name != vrf {
			out = append(out, v.Name)
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

var mwanCounterRe = regexp.MustCompile(`chain conn(\d+) \{[^}]*counter packets (\d+)`)

func parseMWANCounters(s string) map[int]uint64 {
	out := map[int]uint64{}
	for _, m := range mwanCounterRe.FindAllStringSubmatch(s, -1) {
		n, _ := strconv.Atoi(m[1])
		v, _ := strconv.ParseUint(m[2], 10, 64)
		out[n] = v
	}
	return out
}

// parseRAGateway picks the gateway of a default route learned from router
// advertisements out of "ip -j -6 route show default dev X".
func parseRAGateway(s string) netip.Addr {
	var raw []map[string]any
	if json.Unmarshal([]byte(s), &raw) != nil {
		return netip.Addr{}
	}
	for _, r := range raw {
		if p, _ := r["protocol"].(string); p != "ra" {
			continue
		}
		if g, ok := r["gateway"].(string); ok {
			if a, err := netip.ParseAddr(g); err == nil {
				return a
			}
		}
	}
	return netip.Addr{}
}
