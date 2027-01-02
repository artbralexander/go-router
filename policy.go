package main

import (
	"cmp"
	"fmt"
	"math"
	"net/netip"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
)

// ============================================================================
// Routing policy, FRR style: prefix-lists, community lists (standard,
// expanded; for standard, large and extended communities), AS-path access
// lists and route-maps with match/set clauses, on-match next/goto and call.
// Applied per BGP neighbor (in/out), and to network/redistribute origination.
//
// Communities: RFC 1997 standard (AA:NN and the well-known names), RFC 4360
// extended (route target, site of origin, link bandwidth) and RFC 8092 large
// (GA:LD1:LD2). NO_EXPORT, NO_ADVERTISE, LOCAL_AS and GRACEFUL_SHUTDOWN are
// honoured as FRR does.
// ============================================================================

// ---------------------------------------------------------------- communities

const (
	commGracefulShutdown = 0xFFFF0000
	commBlackhole        = 0xFFFF029A
	commNoExport         = 0xFFFFFF01
	commNoAdvertise      = 0xFFFFFF02
	commLocalAS          = 0xFFFFFF03 // NO_EXPORT_SUBCONFED
	commNoPeer           = 0xFFFFFF04
)

var wellKnownComm = map[string]uint32{
	"internet":                   0,
	"graceful-shutdown":          commGracefulShutdown,
	"accept-own":                 0xFFFF0001,
	"route-filter-translated-v4": 0xFFFF0002,
	"route-filter-v4":            0xFFFF0003,
	"route-filter-translated-v6": 0xFFFF0004,
	"route-filter-v6":            0xFFFF0005,
	"llgr-stale":                 0xFFFF0006,
	"no-llgr":                    0xFFFF0007,
	"accept-own-nexthop":         0xFFFF0008,
	"blackhole":                  commBlackhole,
	"no-export":                  commNoExport,
	"no-advertise":               commNoAdvertise,
	"local-AS":                   commLocalAS,
	"no-peer":                    commNoPeer,
}

var wellKnownName = func() map[uint32]string {
	m := map[uint32]string{}
	for k, v := range wellKnownComm {
		m[v] = k
	}
	return m
}()

// parseCommunity accepts AA:NN, a well-known name or a 32-bit number.
func parseCommunity(s string) (uint32, error) {
	if v, ok := wellKnownComm[s]; ok {
		return v, nil
	}
	if s == "no-export-subconfed" {
		return commLocalAS, nil
	}
	if a, n, ok := strings.Cut(s, ":"); ok {
		hi, err1 := strconv.ParseUint(a, 10, 16)
		lo, err2 := strconv.ParseUint(n, 10, 16)
		if err1 != nil || err2 != nil {
			return 0, fmt.Errorf("bad community %q (want AA:NN, 0-65535 each)", s)
		}
		return uint32(hi)<<16 | uint32(lo), nil
	}
	v, err := strconv.ParseUint(s, 10, 32)
	if err != nil {
		return 0, fmt.Errorf("bad community %q", s)
	}
	return uint32(v), nil
}

func communityString(c uint32) string {
	if n, ok := wellKnownName[c]; ok && c != 0 {
		return n
	}
	return fmt.Sprintf("%d:%d", c>>16, c&0xffff)
}

func communitiesString(cs []uint32) string {
	parts := make([]string, len(cs))
	for i, c := range cs {
		parts[i] = communityString(c)
	}
	return strings.Join(parts, " ")
}

type largeComm [3]uint32

func parseLargeCommunity(s string) (largeComm, error) {
	p := strings.Split(s, ":")
	if len(p) != 3 {
		return largeComm{}, fmt.Errorf("bad large community %q (want GA:LD1:LD2)", s)
	}
	var lc largeComm
	for i := range p {
		v, err := strconv.ParseUint(p[i], 10, 32)
		if err != nil {
			return largeComm{}, fmt.Errorf("bad large community %q", s)
		}
		lc[i] = uint32(v)
	}
	return lc, nil
}

func (l largeComm) String() string { return fmt.Sprintf("%d:%d:%d", l[0], l[1], l[2]) }

func largeCommsString(ls []largeComm) string {
	parts := make([]string, len(ls))
	for i, l := range ls {
		parts[i] = l.String()
	}
	return strings.Join(parts, " ")
}

const (
	ecSubRT  = 0x02
	ecSubSoO = 0x03
)

// parseExtCommunity accepts "rt X", "soo X" (X = ASN:NN, ASN4:NN or A.B.C.D:NN).
func parseExtCommunity(kind, v string) (uint64, error) {
	sub := uint64(ecSubRT)
	switch kind {
	case "rt":
	case "soo":
		sub = ecSubSoO
	default:
		return 0, fmt.Errorf("bad extended community type %q", kind)
	}
	g, n, ok := strings.Cut(v, ":")
	if !ok {
		return 0, fmt.Errorf("bad extended community %q", v)
	}
	if a, err := netip.ParseAddr(g); err == nil && a.Is4() {
		nn, err := strconv.ParseUint(n, 10, 16)
		if err != nil {
			return 0, fmt.Errorf("bad extended community %q", v)
		}
		return 0x01<<56 | sub<<48 | uint64(addrToU32(a))<<16 | nn, nil
	}
	asn, err1 := strconv.ParseUint(g, 10, 32)
	nn, err2 := strconv.ParseUint(n, 10, 32)
	if err1 != nil || err2 != nil {
		return 0, fmt.Errorf("bad extended community %q", v)
	}
	if asn > 0xffff {
		if nn > 0xffff {
			return 0, fmt.Errorf("extended community %q out of range", v)
		}
		return 0x02<<56 | sub<<48 | asn<<16 | nn, nil
	}
	return sub<<48 | asn<<32 | nn, nil
}

func extSubtype(c uint64) uint8 { return uint8(c >> 48) }
func extType(c uint64) uint8    { return uint8(c >> 56) }

// linkBandwidth builds the link bandwidth extended community (Mbit/s).
func linkBandwidth(asn uint32, mbps uint32) uint64 {
	bytesPerSec := math.Float32bits(float32(mbps) * 1e6 / 8)
	return 0x40<<56 | 0x04<<48 | uint64(asn&0xffff)<<32 | uint64(bytesPerSec)
}

// extCommText renders any extended community (route target, SoO, LB, EVPN ones).
func extCommText(c uint64) string {
	t, st := extType(c)&0x3f, extSubtype(c)
	if st == ecSubSoO && t <= 2 {
		switch t {
		case 0:
			return fmt.Sprintf("SoO:%d:%d", uint16(c>>32), uint32(c))
		case 1:
			return fmt.Sprintf("SoO:%s:%d", u32ToAddr(uint32(c>>16)), uint16(c))
		case 2:
			return fmt.Sprintf("SoO:%d:%d", uint32(c>>16), uint16(c))
		}
	}
	if t == 0 && st == 0x04 {
		return fmt.Sprintf("LB:%d:%d (%.3f Mbps)", uint16(c>>32), uint32(c), math.Float32frombits(uint32(c))*8/1e6)
	}
	if c>>48 == ecColor {
		return colorText(c) // srte_rib.go
	}
	if s := mvExtCommText(c); s != "" {
		return s
	}
	return extCommString(c)
}

func extCommsText(cs []uint64) string {
	parts := make([]string, len(cs))
	for i, c := range cs {
		parts[i] = extCommText(c)
	}
	return strings.Join(parts, " ")
}

// ---------------------------------------------------------------- configuration

type PolicyConfig struct {
	PrefixLists    map[string][]PrefixListEntry `json:"prefix_lists,omitempty"`    // ip prefix-list
	PrefixLists6   map[string][]PrefixListEntry `json:"prefix_lists_v6,omitempty"` // ipv6 prefix-list
	CommunityLists map[string]*CommList         `json:"community_lists,omitempty"`
	LargeCommLists map[string]*CommList         `json:"large_community_lists,omitempty"`
	ExtCommLists   map[string]*CommList         `json:"extcommunity_lists,omitempty"`
	ASPathLists    map[string][]ASPathEntry     `json:"as_path_lists,omitempty"`
	RouteMaps      map[string][]RouteMapEntry   `json:"route_maps,omitempty"`
}

type PrefixListEntry struct {
	Seq    int    `json:"seq"`
	Action string `json:"action"` // permit | deny
	Prefix string `json:"prefix"`
	GE     int    `json:"ge,omitempty"`
	LE     int    `json:"le,omitempty"`
}

type CommList struct {
	Expanded bool            `json:"expanded,omitempty"`
	Entries  []CommListEntry `json:"entries"`
}

type CommListEntry struct {
	Seq    int      `json:"seq"`
	Action string   `json:"action"`
	Values []string `json:"values,omitempty"` // standard: all must be present ("rt X"/"soo X" for extended lists)
	Regex  string   `json:"regex,omitempty"`  // expanded
}

type ASPathEntry struct {
	Seq    int    `json:"seq"`
	Action string `json:"action"`
	Regex  string `json:"regex"`
}

type RouteMapEntry struct {
	Seq     int           `json:"seq"`
	Action  string        `json:"action"`
	Match   RouteMapMatch `json:"match,omitempty"`
	Set     RouteMapSet   `json:"set,omitempty"`
	OnMatch string        `json:"on_match,omitempty"` // "next" or "goto N"
	Call    string        `json:"call,omitempty"`
}

type RouteMapMatch struct {
	PrefixList     string  `json:"prefix_list,omitempty"`
	PrefixList6    string  `json:"prefix_list_v6,omitempty"`
	Community      string  `json:"community,omitempty"`
	CommunityExact bool    `json:"community_exact,omitempty"`
	LargeCommunity string  `json:"large_community,omitempty"`
	LargeExact     bool    `json:"large_community_exact,omitempty"`
	ExtCommunity   string  `json:"extcommunity,omitempty"`
	ASPath         string  `json:"as_path,omitempty"`
	Metric         *uint32 `json:"metric,omitempty"`
	LocalPref      *uint32 `json:"local_preference,omitempty"`
	Origin         string  `json:"origin,omitempty"`
	Peer           string  `json:"peer,omitempty"`
	EVPNRouteType  string  `json:"evpn_route_type,omitempty"` // macip | multicast | prefix
	EVPNVNI        uint32  `json:"evpn_vni,omitempty"`
	// policy routing only (pbr.go): access lists and the packet length
	IPAddress   []string `json:"ip_address,omitempty"`   // match ip address ACL...
	IPv6Address string   `json:"ipv6_address,omitempty"` // match ipv6 address ACL
	LengthMin   int      `json:"length_min,omitempty"`   // match length MIN MAX
	LengthMax   int      `json:"length_max,omitempty"`
	// match protocol APPLICATION...: policy routing only (nbar_config.go)
	Protocol []string `json:"protocol,omitempty"`
	// match interface NAME...: the packet's output interface (NAT route-maps);
	// policy routing and BGP reject it
	Interface []string `json:"interface,omitempty"`
	// protocols area (igp_policy.go): the protocol a redistributed route comes
	// from ("bgp" for paths learned from peers) and its tag
	SourceProtocol string  `json:"source_protocol,omitempty"`
	Tag            *uint32 `json:"tag,omitempty"`
	// the route's RPKI states: match rpki valid|invalid|not-found (origin) and match
	// aspa valid|invalid|unknown (path) (aspa.go)
	RPKI string `json:"rpki,omitempty"`
	ASPA string `json:"aspa,omitempty"`
}

type RouteMapSet struct {
	LocalPref *uint32 `json:"local_preference,omitempty"`
	Metric    string  `json:"metric,omitempty"` // N, +N or -N
	// EIGRPMetric is "set metric BANDWIDTH DELAY RELIABILITY LOAD MTU": what redistributed
	// routes get in EIGRP. Other protocols have no use for it.
	EIGRPMetric         *EIGRPMetric `json:"eigrp_metric,omitempty"`
	Weight              *uint32      `json:"weight,omitempty"`
	Origin              string       `json:"origin,omitempty"`
	ASPathPrepend       []uint32     `json:"as_path_prepend,omitempty"`
	PrependLastAS       int          `json:"as_path_prepend_last_as,omitempty"`
	ASPathExclude       []uint32     `json:"as_path_exclude,omitempty"`
	Community           []string     `json:"community,omitempty"`
	CommunityAdditive   bool         `json:"community_additive,omitempty"`
	CommunityNone       bool         `json:"community_none,omitempty"`
	CommListDelete      string       `json:"comm_list_delete,omitempty"`
	LargeCommunity      []string     `json:"large_community,omitempty"`
	LargeAdditive       bool         `json:"large_community_additive,omitempty"`
	LargeNone           bool         `json:"large_community_none,omitempty"`
	LargeCommListDelete string       `json:"large_comm_list_delete,omitempty"`
	ExtCommunityRT      []string     `json:"extcommunity_rt,omitempty"`
	ExtCommunitySoO     []string     `json:"extcommunity_soo,omitempty"`
	ExtCommunityColor   uint32       `json:"extcommunity_color,omitempty"`     // RFC 9012: which segment routing policy (srte.go)
	ExtBandwidth        uint32       `json:"extcommunity_bandwidth,omitempty"` // Mbit/s
	// instead of a number: "cumulative" or "num-multipaths" (bgp_linkbw.go)
	ExtBandwidthOf         string `json:"extcommunity_bandwidth_of,omitempty"`
	ExtBandwidthTransitive bool   `json:"extcommunity_bandwidth_transitive,omitempty"`
	// AIGP is "set aigp-metric": a number or igp-metric (bgp_aigp.go)
	AIGP             string `json:"aigp_metric,omitempty"`
	ExtCommunityNone bool   `json:"extcommunity_none,omitempty"`
	NextHop          string `json:"next_hop,omitempty"` // A.B.C.D | peer-address | unchanged
	NextHop6         string `json:"next_hop_v6,omitempty"`
	// MPLSLabel is "set mpls-label": the route is advertised to labeled unicast
	// neighbors (bgp_labels.go)
	MPLSLabel bool `json:"mpls_label,omitempty"`
	// LabelIndex is "set label-index": the route's BGP prefix SID (bgp_prefixsid.go)
	LabelIndex *uint32 `json:"label_index,omitempty"`
	// protocols area: the tag and external metric type of routes redistributed into OSPF
	Tag        *uint32 `json:"tag,omitempty"`
	MetricType string  `json:"metric_type,omitempty"` // type-1 | type-2
	// policy routing only (pbr.go)
	NextHopVerify   []PBRVerifyHop `json:"next_hop_verify,omitempty"` // set ip next-hop verify-availability
	DefaultNextHop  string         `json:"default_next_hop,omitempty"`
	DefaultNextHop6 string         `json:"default_next_hop_v6,omitempty"`
	Interface       string         `json:"interface,omitempty"`
	VRF             string         `json:"vrf,omitempty"`
	Table           uint32         `json:"table,omitempty"`
}

// ---------------------------------------------------------------- compiled policy

type plEntry struct {
	permit bool
	prefix netip.Prefix
	ge, le int
}

type clEntry struct {
	permit bool
	std    []uint32
	large  []largeComm
	ext    []uint64
	re     *regexp.Regexp
}

type apEntry struct {
	permit bool
	re     *regexp.Regexp
}

type rmEntry struct {
	RouteMapEntry
	permit   bool
	metric   uint32
	metricOp byte // 0 set, '+', '-'
	comm     []uint32
	large    []largeComm
	rt, soo  []uint64
	nh       netip.Addr
	nh6      netip.Addr
	peer     netip.Addr
	gotoSeq  int
}

type routePolicy struct {
	pl, pl6     map[string][]plEntry
	cl, lcl, ec map[string][]clEntry
	ap          map[string][]apEntry
	rm          map[string][]*rmEntry
	localAS     uint32
}

func bySeq[T any](xs []T, seq func(T) int) []T {
	out := append([]T(nil), xs...)
	sort.SliceStable(out, func(i, j int) bool { return seq(out[i]) < seq(out[j]) })
	return out
}

func permitOf(action string) (bool, error) {
	switch action {
	case "permit":
		return true, nil
	case "deny":
		return false, nil
	}
	return false, fmt.Errorf("action must be permit or deny, got %q", action)
}

// asPathRegexp converts FRR/Cisco AS-path regexps: "_" matches a delimiter.
func asPathRegexp(s string) (*regexp.Regexp, error) {
	return regexp.Compile(strings.ReplaceAll(s, "_", `(^|[ ,{}()]|$)`))
}

// compilePolicy validates the policy configuration and prepares it for use.
func compilePolicy(c *PolicyConfig, localAS uint32) (*routePolicy, error) {
	p := &routePolicy{pl: map[string][]plEntry{}, pl6: map[string][]plEntry{}, cl: map[string][]clEntry{},
		lcl: map[string][]clEntry{}, ec: map[string][]clEntry{}, ap: map[string][]apEntry{}, rm: map[string][]*rmEntry{}, localAS: localAS}
	if c == nil {
		return p, nil
	}
	for v6, lists := range map[bool]map[string][]PrefixListEntry{false: c.PrefixLists, true: c.PrefixLists6} {
		for name, es := range lists {
			for _, e := range bySeq(es, func(e PrefixListEntry) int { return e.Seq }) {
				permit, err := permitOf(e.Action)
				if err != nil {
					return nil, fmt.Errorf("prefix-list %s seq %d: %w", name, e.Seq, err)
				}
				pfx, err := netip.ParsePrefix(e.Prefix)
				if err != nil || pfx.Addr().Is6() != v6 {
					return nil, fmt.Errorf("prefix-list %s seq %d: bad prefix %q", name, e.Seq, e.Prefix)
				}
				maxLen := pfx.Addr().BitLen()
				if e.GE != 0 && (e.GE <= pfx.Bits() || e.GE > maxLen) || e.LE != 0 && (e.LE < max(pfx.Bits(), e.GE) || e.LE > maxLen) {
					return nil, fmt.Errorf("prefix-list %s seq %d: invalid ge/le for %s", name, e.Seq, pfx)
				}
				pe := plEntry{permit: permit, prefix: pfx.Masked(), ge: e.GE, le: e.LE}
				if v6 {
					p.pl6[name] = append(p.pl6[name], pe)
				} else {
					p.pl[name] = append(p.pl[name], pe)
				}
			}
		}
	}
	kinds := []struct {
		name  string
		lists map[string]*CommList
		out   map[string][]clEntry
	}{{"community-list", c.CommunityLists, p.cl}, {"large-community-list", c.LargeCommLists, p.lcl}, {"extcommunity-list", c.ExtCommLists, p.ec}}
	for _, k := range kinds {
		for name, l := range k.lists {
			for _, e := range bySeq(l.Entries, func(e CommListEntry) int { return e.Seq }) {
				permit, err := permitOf(e.Action)
				if err != nil {
					return nil, fmt.Errorf("%s %s: %w", k.name, name, err)
				}
				ce := clEntry{permit: permit}
				if l.Expanded {
					if ce.re, err = regexp.Compile(e.Regex); err != nil {
						return nil, fmt.Errorf("%s %s: bad regexp: %w", k.name, name, err)
					}
				} else {
					if len(e.Values) == 0 {
						return nil, fmt.Errorf("%s %s seq %d: no values", k.name, name, e.Seq)
					}
					for i := 0; i < len(e.Values); i++ {
						v := e.Values[i]
						switch k.name {
						case "community-list":
							x, err := parseCommunity(v)
							if err != nil {
								return nil, fmt.Errorf("%s %s: %w", k.name, name, err)
							}
							ce.std = append(ce.std, x)
						case "large-community-list":
							x, err := parseLargeCommunity(v)
							if err != nil {
								return nil, fmt.Errorf("%s %s: %w", k.name, name, err)
							}
							ce.large = append(ce.large, x)
						default:
							kind, val, _ := strings.Cut(v, " ")
							x, err := parseExtCommunity(kind, strings.TrimSpace(val))
							if err != nil {
								return nil, fmt.Errorf("%s %s: %w", k.name, name, err)
							}
							ce.ext = append(ce.ext, x)
						}
					}
				}
				k.out[name] = append(k.out[name], ce)
			}
		}
	}
	for name, es := range c.ASPathLists {
		for _, e := range bySeq(es, func(e ASPathEntry) int { return e.Seq }) {
			permit, err := permitOf(e.Action)
			if err != nil {
				return nil, fmt.Errorf("as-path access-list %s: %w", name, err)
			}
			re, err := asPathRegexp(e.Regex)
			if err != nil {
				return nil, fmt.Errorf("as-path access-list %s: bad regexp: %w", name, err)
			}
			p.ap[name] = append(p.ap[name], apEntry{permit, re})
		}
	}
	for name, es := range c.RouteMaps {
		seen := map[int]bool{}
		for _, e := range bySeq(es, func(e RouteMapEntry) int { return e.Seq }) {
			if seen[e.Seq] {
				return nil, fmt.Errorf("route-map %s: duplicate sequence %d", name, e.Seq)
			}
			seen[e.Seq] = true
			re, err := p.compileEntry(name, e)
			if err != nil {
				return nil, err
			}
			p.rm[name] = append(p.rm[name], re)
		}
	}
	// references must resolve (an undefined list would silently change behaviour)
	for name, es := range p.rm {
		for _, e := range es {
			if err := p.checkRefs(name, e); err != nil {
				return nil, err
			}
		}
	}
	return p, nil
}

func (p *routePolicy) compileEntry(name string, e RouteMapEntry) (*rmEntry, error) {
	fail := func(f string, a ...any) (*rmEntry, error) {
		return nil, fmt.Errorf("route-map %s %s %d: %s", name, e.Action, e.Seq, fmt.Sprintf(f, a...))
	}
	permit, err := permitOf(e.Action)
	if err != nil {
		return fail("%v", err)
	}
	if e.Seq < 1 || e.Seq > 65535 {
		return fail("sequence must be 1-65535")
	}
	r := &rmEntry{RouteMapEntry: e, permit: permit}
	m, s := e.Match, e.Set
	if m.Origin != "" && originCode(m.Origin) < 0 || s.Origin != "" && originCode(s.Origin) < 0 {
		return fail("origin must be igp, egp or incomplete")
	}
	if m.Peer != "" {
		if r.peer, err = netip.ParseAddr(m.Peer); err != nil {
			return fail("bad peer %q", m.Peer)
		}
	}
	if m.SourceProtocol != "" && !slices.Contains(routeSourceProtocols, m.SourceProtocol) {
		return fail("match source-protocol must be one of %s", strings.Join(routeSourceProtocols, ", "))
	}
	if s.MetricType != "" && s.MetricType != "type-1" && s.MetricType != "type-2" {
		return fail("set metric-type must be type-1 or type-2")
	}
	if err := m.checkValidation(); err != nil { // aspa.go
		return fail("%v", err)
	}
	switch m.EVPNRouteType {
	case "", "macip", "multicast", "prefix", "ead", "es":
	default:
		return fail("evpn route-type must be ead, macip, multicast, es or prefix")
	}
	if err := s.EIGRPMetric.validate(); err != nil {
		return fail("set metric: %v", err)
	}
	if s.EIGRPMetric != nil && s.Metric != "" {
		return fail("set metric has one value or five, not both")
	}
	if s.Metric != "" {
		v := s.Metric
		if v[0] == '+' || v[0] == '-' {
			r.metricOp, v = v[0], v[1:]
		}
		x, err := strconv.ParseUint(v, 10, 32)
		if err != nil {
			return fail("bad metric %q", s.Metric)
		}
		r.metric = uint32(x)
	}
	for _, c := range s.Community {
		x, err := parseCommunity(c)
		if err != nil {
			return fail("%v", err)
		}
		r.comm = append(r.comm, x)
	}
	for _, c := range s.LargeCommunity {
		x, err := parseLargeCommunity(c)
		if err != nil {
			return fail("%v", err)
		}
		r.large = append(r.large, x)
	}
	for _, c := range s.ExtCommunityRT {
		x, err := parseExtCommunity("rt", c)
		if err != nil {
			return fail("%v", err)
		}
		r.rt = append(r.rt, x)
	}
	for _, c := range s.ExtCommunitySoO {
		x, err := parseExtCommunity("soo", c)
		if err != nil {
			return fail("%v", err)
		}
		r.soo = append(r.soo, x)
	}
	switch s.NextHop {
	case "", "peer-address", "unchanged":
	default:
		if r.nh, err = netip.ParseAddr(s.NextHop); err != nil || !r.nh.Is4() {
			return fail("bad next-hop %q", s.NextHop)
		}
	}
	if s.NextHop6 != "" {
		if r.nh6, err = netip.ParseAddr(s.NextHop6); err != nil || !r.nh6.Is6() {
			return fail("bad ipv6 next-hop %q", s.NextHop6)
		}
	}
	if s.PrependLastAS < 0 || s.PrependLastAS > 10 {
		return fail("prepend last-as must be 1-10")
	}
	switch {
	case e.OnMatch == "" || e.OnMatch == "next":
	case strings.HasPrefix(e.OnMatch, "goto "):
		r.gotoSeq, err = strconv.Atoi(strings.TrimPrefix(e.OnMatch, "goto "))
		if err != nil || r.gotoSeq <= e.Seq {
			return fail("on-match goto must jump forward")
		}
	default:
		return fail("bad on-match %q", e.OnMatch)
	}
	return r, nil
}

func (p *routePolicy) checkRefs(name string, e *rmEntry) error {
	ref := func(kind, list string, ok bool) error {
		if list != "" && !ok {
			return fmt.Errorf("route-map %s seq %d references undefined %s %q", name, e.Seq, kind, list)
		}
		return nil
	}
	m, s := e.Match, e.Set
	_, a := p.pl[m.PrefixList]
	_, b := p.pl6[m.PrefixList6]
	_, c := p.cl[m.Community]
	_, d := p.lcl[m.LargeCommunity]
	_, f := p.ec[m.ExtCommunity]
	_, g := p.ap[m.ASPath]
	_, h := p.cl[s.CommListDelete]
	_, i := p.lcl[s.LargeCommListDelete]
	_, j := p.rm[e.Call]
	for _, err := range []error{ref("prefix-list", m.PrefixList, a), ref("ipv6 prefix-list", m.PrefixList6, b),
		ref("community-list", m.Community, c), ref("large-community-list", m.LargeCommunity, d),
		ref("extcommunity-list", m.ExtCommunity, f), ref("as-path access-list", m.ASPath, g),
		ref("community-list", s.CommListDelete, h), ref("large-community-list", s.LargeCommListDelete, i),
		ref("route-map", e.Call, j)} {
		if err != nil {
			return err
		}
	}
	return nil
}

func originCode(s string) int {
	switch s {
	case "igp":
		return originIGP
	case "egp":
		return originEGP
	case "incomplete":
		return originIncomplete
	}
	return -1
}

// ---------------------------------------------------------------- evaluation

func (p *routePolicy) prefixListMatch(lists map[string][]plEntry, name string, pfx netip.Prefix) bool {
	for _, e := range lists[name] {
		if !e.prefix.Contains(pfx.Addr()) || pfx.Bits() < e.prefix.Bits() || e.prefix.Addr().Is4() != pfx.Addr().Is4() {
			continue
		}
		lo, hi := e.prefix.Bits(), e.prefix.Bits()
		if e.ge != 0 || e.le != 0 {
			lo, hi = e.prefix.Bits(), pfx.Addr().BitLen()
			if e.ge != 0 {
				lo = e.ge
			}
			if e.le != 0 {
				hi = e.le
			}
		}
		if pfx.Bits() >= lo && pfx.Bits() <= hi {
			return e.permit
		}
	}
	return false
}

// PrefixListPermits evaluates a prefix-list for a prefix (unknown list: deny).
func (p *routePolicy) PrefixListPermits(name string, pfx netip.Prefix) bool {
	if p == nil {
		return false
	}
	if pfx.Addr().Is6() {
		return p.prefixListMatch(p.pl6, name, pfx)
	}
	return p.prefixListMatch(p.pl, name, pfx)
}

func hasAllComm(have []uint32, want []uint32) bool {
	for _, w := range want {
		found := false
		for _, h := range have {
			if h == w {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	return true
}

func sameSet[T comparable](a, b []T) bool {
	if len(a) != len(b) {
		return false
	}
	m := map[T]int{}
	for _, x := range a {
		m[x]++
	}
	for _, x := range b {
		if m[x]--; m[x] < 0 {
			return false
		}
	}
	return true
}

func (p *routePolicy) commListMatch(name string, a *pathAttrs, exact bool) bool {
	text := communitiesString(a.Communities)
	for _, e := range p.cl[name] {
		var ok bool
		switch {
		case e.re != nil:
			ok = e.re.MatchString(text)
		case exact:
			ok = sameSet(e.std, a.Communities)
		default:
			ok = hasAllComm(a.Communities, e.std)
		}
		if ok {
			return e.permit
		}
	}
	return false
}

func (p *routePolicy) largeListMatch(name string, a *pathAttrs, exact bool) bool {
	text := largeCommsString(a.LargeCommunities)
	for _, e := range p.lcl[name] {
		var ok bool
		switch {
		case e.re != nil:
			ok = e.re.MatchString(text)
		case exact:
			ok = sameSet(e.large, a.LargeCommunities)
		default:
			ok = true
			for _, w := range e.large {
				found := false
				for _, h := range a.LargeCommunities {
					found = found || h == w
				}
				ok = ok && found
			}
		}
		if ok {
			return e.permit
		}
	}
	return false
}

func (p *routePolicy) extListMatch(name string, a *pathAttrs) bool {
	text := extCommsText(a.ExtCommunities)
	for _, e := range p.ec[name] {
		ok := false
		if e.re != nil {
			ok = e.re.MatchString(text)
		} else {
			ok = true
			for _, w := range e.ext {
				found := false
				for _, h := range a.ExtCommunities {
					found = found || h == w
				}
				ok = ok && found
			}
		}
		if ok {
			return e.permit
		}
	}
	return false
}

func (p *routePolicy) asPathMatch(name string, a *pathAttrs) bool {
	s := a.asPathString()
	for _, e := range p.ap[name] {
		if e.re.MatchString(s) {
			return e.permit
		}
	}
	return false
}

// polRoute is the route a route-map is evaluated against; sets modify it.
type polRoute struct {
	n           nlri
	a           *pathAttrs // a private copy
	peer        netip.Addr
	weight      uint32
	nhPeer      bool // set ip next-hop peer-address
	nhUnchanged bool // set ip next-hop unchanged
	ebgpOut     bool // outbound to an eBGP peer: our AS is already first in the path

	proto      string       // source protocol of a redistributed route ("" = bgp)
	tag        uint32       // route tag (match tag, set tag)
	metricType string       // set metric-type
	eigrp      *EIGRPMetric // set metric with five values
	valid      pathValidation
	// for the outbound "set extcommunity bandwidth cumulative|num-multipaths" and "set
	// aigp-metric igp-metric"
	bwSum   float64
	bwPaths int
	igp     uint32
}

func (p *routePolicy) matches(e *rmEntry, r *polRoute) bool {
	m := e.Match
	isPrefix := r.n.Fam.isPrefix() || isVPN(r.n.Fam)
	if m.PrefixList != "" && (!isPrefix || !r.n.Prefix.Addr().Is4() || !p.prefixListMatch(p.pl, m.PrefixList, r.n.Prefix)) {
		return false
	}
	if m.PrefixList6 != "" && (!isPrefix || !r.n.Prefix.Addr().Is6() || !p.prefixListMatch(p.pl6, m.PrefixList6, r.n.Prefix)) {
		return false
	}
	if m.Community != "" && !p.commListMatch(m.Community, r.a, m.CommunityExact) {
		return false
	}
	if m.LargeCommunity != "" && !p.largeListMatch(m.LargeCommunity, r.a, m.LargeExact) {
		return false
	}
	if m.ExtCommunity != "" && !p.extListMatch(m.ExtCommunity, r.a) {
		return false
	}
	if m.ASPath != "" && !p.asPathMatch(m.ASPath, r.a) {
		return false
	}
	if m.Metric != nil && (!r.a.HasMED || r.a.MED != *m.Metric) {
		return false
	}
	if m.LocalPref != nil {
		lp := uint32(100)
		if r.a.HasLocalPref {
			lp = r.a.LocalPref
		}
		if lp != *m.LocalPref {
			return false
		}
	}
	if m.Origin != "" && int(r.a.Origin) != originCode(m.Origin) {
		return false
	}
	if m.Peer != "" && r.peer != e.peer {
		return false
	}
	if m.SourceProtocol != "" && m.SourceProtocol != cmp.Or(r.proto, "bgp") {
		return false
	}
	if m.Tag != nil && r.tag != *m.Tag {
		return false
	}
	if m.RPKI != "" && m.RPKI != r.valid.rpki || m.ASPA != "" && m.ASPA != r.valid.aspa {
		return false
	}
	if m.EVPNRouteType != "" || m.EVPNVNI != 0 {
		if r.n.Fam != famEVPN {
			return false
		}
		er, err := evpnFromKey(r.n.EVPN, nil)
		if err != nil {
			return false
		}
		want := map[string]uint8{"macip": 2, "multicast": 3, "prefix": 5, "ead": evpnEthAD, "es": evpnES}[m.EVPNRouteType]
		if m.EVPNRouteType != "" && er.Type != want {
			return false
		}
		if m.EVPNVNI != 0 {
			vni := uint32(0)
			if len(er.Labels) > 0 {
				vni = er.Labels[0]
			}
			if er.Type == 3 && er.EthTag != 0 {
				vni = er.EthTag
			}
			if vni != m.EVPNVNI && er.EthTag != m.EVPNVNI {
				return false
			}
		}
	}
	return true
}

func (p *routePolicy) applySets(e *rmEntry, r *polRoute) {
	s, a := e.Set, r.a
	if s.LocalPref != nil {
		a.LocalPref, a.HasLocalPref = *s.LocalPref, true
	}
	if s.Metric != "" {
		switch e.metricOp {
		case '+':
			a.MED = uint32(min(uint64(a.MED)+uint64(e.metric), math.MaxUint32))
		case '-':
			a.MED -= min(a.MED, e.metric)
		default:
			a.MED = e.metric
		}
		a.HasMED = true
	}
	if s.EIGRPMetric != nil {
		r.eigrp = s.EIGRPMetric
	}
	if s.Weight != nil {
		r.weight = *s.Weight
	}
	if s.Tag != nil {
		r.tag = *s.Tag
	}
	if s.MetricType != "" {
		r.metricType = s.MetricType
	}
	if s.Origin != "" {
		a.Origin = uint8(originCode(s.Origin))
	}
	if len(s.ASPathExclude) > 0 {
		for i := range a.ASPath {
			var keep []uint32
			for _, x := range a.ASPath[i].ASNs {
				if !containsU32(s.ASPathExclude, x) {
					keep = append(keep, x)
				}
			}
			a.ASPath[i].ASNs = keep
		}
		var segs []asSegment
		for _, sg := range a.ASPath {
			if len(sg.ASNs) > 0 {
				segs = append(segs, sg)
			}
		}
		a.ASPath = segs
	}
	prepend := append([]uint32(nil), s.ASPathPrepend...)
	if s.PrependLastAS > 0 {
		last := a.neighborAS()
		if r.ebgpOut && len(a.ASPath) > 0 && len(a.ASPath[0].ASNs) > 1 {
			last = a.ASPath[0].ASNs[1]
		}
		if last == 0 {
			last = p.localAS
		}
		for i := 0; i < s.PrependLastAS; i++ {
			prepend = append(prepend, last)
		}
	}
	if len(prepend) > 0 {
		first := []uint32{}
		if r.ebgpOut && len(a.ASPath) > 0 && a.ASPath[0].Type == asSequence && len(a.ASPath[0].ASNs) > 0 {
			// our own AS was already prepended for the eBGP peer: keep it leftmost
			first = []uint32{a.ASPath[0].ASNs[0]}
			a.ASPath[0].ASNs = a.ASPath[0].ASNs[1:]
		}
		for i := len(prepend) - 1; i >= 0; i-- {
			a.prepend(prepend[i])
		}
		for i := len(first) - 1; i >= 0; i-- {
			a.prepend(first[i])
		}
	}
	switch {
	case s.CommunityNone:
		a.Communities = nil
	case len(e.comm) > 0:
		if s.CommunityAdditive {
			for _, c := range e.comm {
				if !containsU32(a.Communities, c) {
					a.Communities = append(a.Communities, c)
				}
			}
		} else {
			a.Communities = append([]uint32(nil), e.comm...)
		}
	}
	if s.CommListDelete != "" {
		var keep []uint32
		for _, c := range a.Communities {
			probe := &pathAttrs{Communities: []uint32{c}}
			if !p.commListMatch(s.CommListDelete, probe, false) {
				keep = append(keep, c)
			}
		}
		a.Communities = keep
	}
	switch {
	case s.LargeNone:
		a.LargeCommunities = nil
	case len(e.large) > 0:
		if s.LargeAdditive {
			for _, c := range e.large {
				found := false
				for _, h := range a.LargeCommunities {
					found = found || h == c
				}
				if !found {
					a.LargeCommunities = append(a.LargeCommunities, c)
				}
			}
		} else {
			a.LargeCommunities = append([]largeComm(nil), e.large...)
		}
	}
	if s.LargeCommListDelete != "" {
		var keep []largeComm
		for _, c := range a.LargeCommunities {
			if !p.largeListMatch(s.LargeCommListDelete, &pathAttrs{LargeCommunities: []largeComm{c}}, false) {
				keep = append(keep, c)
			}
		}
		a.LargeCommunities = keep
	}
	if s.ExtCommunityNone {
		a.ExtCommunities = nil
	}
	replaceSub := func(sub uint8, vals []uint64) {
		if len(vals) == 0 {
			return
		}
		var keep []uint64
		for _, c := range a.ExtCommunities {
			if !(extSubtype(c) == sub && extType(c)&0x3f <= 2) {
				keep = append(keep, c)
			}
		}
		a.ExtCommunities = append(keep, vals...)
	}
	replaceSub(ecSubRT, e.rt)
	replaceSub(ecSubSoO, e.soo)
	setColor(a, s.ExtCommunityColor) // srte_rib.go
	s.setBandwidth(a, r, p.localAS)  // bgp_linkbw.go
	s.setAIGP(a, r)                  // bgp_aigp.go
	if s.MPLSLabel {
		a.mplsLabel = true // bgp_labels.go
	}
	if s.LabelIndex != nil {
		a.setLabelIndex(*s.LabelIndex) // bgp_prefixsid.go
	}
	switch s.NextHop {
	case "peer-address":
		r.nhPeer = true
	case "unchanged":
		r.nhUnchanged = true
	case "":
	default:
		if !r.n.Fam.is6p() {
			a.NextHop = e.nh
		}
	}
	if e.nh6.IsValid() && r.n.Fam.is6p() {
		a.NextHop, a.LinkLocal = e.nh6, netip.Addr{}
	}
}

func containsU32(xs []uint32, v uint32) bool {
	for _, x := range xs {
		if x == v {
			return true
		}
	}
	return false
}

// Apply evaluates route-map name against r, applying its sets. It returns
// false when the route is denied. An empty name permits everything.
func (p *routePolicy) Apply(name string, r *polRoute) bool {
	if name == "" {
		return true
	}
	if p == nil {
		return false // a route-map is referenced but no policy is loaded
	}
	return p.apply(name, r, 0)
}

func (p *routePolicy) apply(name string, r *polRoute, depth int) bool {
	es, ok := p.rm[name]
	if !ok || depth > 10 {
		return false
	}
	matched := false
	for i := 0; i < len(es); i++ {
		e := es[i]
		if !p.matches(e, r) {
			continue
		}
		if !e.permit {
			return false
		}
		matched = true
		p.applySets(e, r)
		if e.Call != "" && !p.apply(e.Call, r, depth+1) {
			return false
		}
		switch {
		case e.OnMatch == "next":
			continue
		case e.gotoSeq > 0:
			j := i + 1
			for j < len(es) && es[j].Seq < e.gotoSeq {
				j++
			}
			i = j - 1
			continue
		}
		return true
	}
	return matched // on-match next past the last entry permits; nothing matched denies
}

// ---------------------------------------------------------------- BGP integration

// importPolicy applies graceful-shutdown handling, the neighbor's inbound
// prefix-list and route-map. It returns the (possibly copied) attributes, the
// path weight, and false when the route is denied. Caller holds b.mu.
func (b *BGP) importPolicy(s *session, n nlri, a *pathAttrs) (*pathAttrs, uint32, bool) {
	return b.importPolicyFor(s, n, a, pathValidation{})
}

// importPolicyFor is importPolicy for a route whose RPKI states are known (aspa.go).
func (b *BGP) importPolicyFor(s *session, n nlri, a *pathAttrs, valid pathValidation) (*pathAttrs, uint32, bool) {
	if n.Fam == famEVPN && !s.fabricTakes(n, b.fabricHosts) && !b.siteTakes(n) { // evpn_border.go, evpn_sites.go
		return nil, 0, false
	}
	cfg := s.peer.cfg.familyPolicy(n.Fam) // the filters of this address family (bgp_afpolicy.go)
	if b.cfg.RequirePolicy && !s.peer.ibgp && !s.peer.confed && cfg.RouteMapIn == "" && !(n.Fam.isPrefix() && cfg.PrefixListIn != "") {
		return nil, 0, false
	}
	weight := s.peer.cfg.Weight
	if containsU32(a.Communities, commGracefulShutdown) {
		a = a.clone()
		a.LocalPref, a.HasLocalPref = 0, true // RFC 8326
	}
	if cfg.PrefixListIn != "" && n.Fam.isPrefix() && !b.pol.PrefixListPermits(cfg.PrefixListIn, n.Prefix) {
		return nil, 0, false
	}
	if !b.pol.filterListPermits(cfg.FilterListIn, a) { // bgp_filterlist.go
		return nil, 0, false
	}
	if cfg.RouteMapIn == "" {
		return b.gshutIn(s, a), weight, true // "bgp graceful-shutdown" (bgp_gshut.go)
	}
	r := &polRoute{n: n, a: a.clone(), peer: s.peer.addr, weight: weight, valid: valid}
	if !b.pol.Apply(cfg.RouteMapIn, r) {
		return nil, 0, false
	}
	if r.nhPeer && s.peer.unnum == nil && s.peer.addr.Is4() == !n.Fam.is6p() {
		r.a.NextHop = s.peer.addr
	}
	if r.nhPeer && s.peer.unnum != nil && (n.Fam == famIPv4 || n.Fam == famIPv6) {
		r.a.NextHop, r.a.LinkLocal = netip.Addr{}, s.remoteAddr.WithZone("")
	}
	return b.gshutIn(s, r.a), r.weight, true
}

// exportPolicy applies the neighbor's outbound prefix-list, route-map and
// send-community settings to attributes already prepared for the peer.
func (b *BGP) exportPolicy(s *session, best *bgpPath, a *pathAttrs) *pathAttrs {
	n := best.NLRI
	cfg := s.peer.cfg.familyPolicy(n.Fam) // the filters of this address family (bgp_afpolicy.go)
	if b.cfg.RequirePolicy && !s.peer.ibgp && !s.peer.confed && cfg.RouteMapOut == "" && !(n.Fam.isPrefix() && cfg.PrefixListOut != "") {
		return nil
	}
	if cfg.PrefixListOut != "" && n.Fam.isPrefix() && !b.pol.PrefixListPermits(cfg.PrefixListOut, n.Prefix) {
		return nil
	}
	if !b.pol.filterListPermits(cfg.FilterListOut, a) { // bgp_filterlist.go
		return nil
	}
	if cfg.RouteMapOut != "" {
		r := &polRoute{n: n, a: a, peer: s.peer.addr, ebgpOut: !s.peer.ibgp, valid: best.valid(), igp: best.igp}
		r.bwSum, r.bwPaths, _ = b.multiBW(best) // bgp_linkbw.go
		if !b.pol.Apply(cfg.RouteMapOut, r) {
			return nil
		}
		switch {
		case r.nhPeer: // outbound "peer-address" means our own address on the session
			if n.Fam.is4p() && s.local4.IsValid() {
				a.NextHop = s.local4
			} else if n.Fam.is6p() && s.local6.IsValid() {
				a.NextHop, a.LinkLocal = s.local6, s.local6LL
			} else if s.peer.unnum != nil && (n.Fam == famIPv6 || n.Fam == famIPv4 && s.extNH) {
				a.NextHop, a.LinkLocal = s.linkLocalOnly()
			}
		case r.nhUnchanged:
			if nh := best.Attrs.NextHop; best.src != nil && !s.sameLink(best.src) { // bgp_link.go
				if nh.IsValid() && !nh.IsLinkLocalUnicast() {
					a.NextHop, a.LinkLocal = nh, netip.Addr{}
				}
				break // a link-local address alone means nothing there: ours stays
			}
			a.NextHop, a.LinkLocal = best.Attrs.NextHop, best.Attrs.LinkLocal
			if n.Fam.is6p() && !a.NextHop.IsValid() {
				a.NextHop, a.LinkLocal = a.LinkLocal, netip.Addr{}
			}
		}
	}
	b.gshutOut(s, a) // "bgp graceful-shutdown" (bgp_gshut.go)
	for _, t := range s.peer.cfg.NoSendCommunity {
		switch t {
		case "standard":
			a.Communities = nil
		case "extended":
			if n.Fam != famEVPN && n.Fam != famVPLS && !isMVPN(n.Fam) && !isSRPolicy(n.Fam) { // these need their route targets and Layer2 Info
				a.ExtCommunities = nil
			}
		case "large":
			a.LargeCommunities = nil
		}
	}
	return a
}

// originate installs a locally originated path after applying route-map rm
// (network/redistribute route-map). A deny withdraws it. Caller holds b.mu.
// setsMPLSLabel reports whether a route-map has a "set mpls-label" clause.
func (p *routePolicy) setsMPLSLabel(name string) bool {
	if p == nil || name == "" {
		return false
	}
	for _, e := range p.rm[name] {
		if e.Set.MPLSLabel {
			return true
		}
	}
	return false
}

func (b *BGP) originate(n nlri, a *pathAttrs, rm string) {
	if rm == "" {
		b.setLocal(n, a, nil)
		return
	}
	r := &polRoute{n: n, a: a, weight: weightLocal}
	if !b.pol.Apply(rm, r) {
		b.removePath(n, nil)
		return
	}
	b.setLocalWeight(n, r.a, nil, r.weight)
}
