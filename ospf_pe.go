package main

import (
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"
)

// ============================================================================
// OSPF and OSPFv3 as the PE-CE protocol of a VPN (RFC 4577, RFC 4576, RFC 6565).
//
// The provider's backbone is a "superbackbone" above area 0. A PE gives BGP what OSPF
// knows about a route (domain, route type, area, router ID) in extended communities, and
// the PE at the other end advertises it to its CE as an inter-area route when both sites
// belong to one OSPF domain, as an external one otherwise. What a PE advertises from the
// VPN carries the DN bit (and, in externals of OSPFv2, a tag) so that another PE of the
// same site does not take it back into the VPN.
//
// All of it is off until an instance in a VRF configures domain-id, domain-tag or a sham
// link: without them an instance does exactly what it did before this file existed.
//
//	BGP <- OSPF   Route.ospf (spf) -> pathAttrs.ospf (originateRedist) -> communities on
//	              the VPN and type 5 routes only (VRFs.exportRoute)
//	BGP -> OSPF   communities -> Route.ospf (pathRoute) -> ospfPE.fromVPN (updateRedist)
// ============================================================================

const (
	optDN     = 0x80 // DN bit of the LSA options (RFC 4576)
	ospf6OpDN = 0x10 // DN bit of an OSPFv3 prefix's options (RFC 5340 A.4.1.1)

	ecOSPFRouteType  = 0x0306
	ecOSPFRouteType8 = 0x8000 // the same before the types were assigned
	ecOSPFRouterID   = 0x0107
	ecOSPFRouterID8  = 0x8001
	ecOSPFDomain8    = 0x8005 // the same as 0x0005

	ospfDomainMask = 1<<48 - 1
)

// OSPFPEConf holds the PE-CE settings of an OSPF or OSPFv3 instance in a VRF.
type OSPFPEConf struct {
	// DomainID and Secondary: "A.B.C.D", "null" (the primary only) or "type TTTT value HEX".
	DomainID  string   `json:"domain_id,omitempty"`
	Secondary []string `json:"domain_id_secondary,omitempty"`
	// DomainTag is the VPN route tag of externals (0: from the BGP AS number).
	DomainTag uint32 `json:"domain_tag,omitempty"`
	// VRFLite is "capability vrf-lite": the instance is not a PE, whatever else is set.
	VRFLite bool `json:"vrf_lite,omitempty"`
}

// active reports whether the settings ask for PE behaviour.
func (c *OSPFPEConf) active() bool {
	return c != nil && !c.VRFLite && (c.DomainID != "" || len(c.Secondary) > 0 || c.DomainTag != 0)
}

func ospfDomainType(t uint64) bool {
	return t == 0x0005 || t == 0x0105 || t == 0x0205 || t == ecOSPFDomain8
}

// parseOSPFDomain reads a domain ID as an 8-byte extended community; 0 is the NULL ID.
func parseOSPFDomain(s string) (uint64, error) {
	bad := fmt.Errorf("bad domain-id %q (want A.B.C.D, null, or type 0005|0105|0205|8005 value and 12 hexadecimal digits)", s)
	if s == "null" {
		return 0, nil
	}
	if a, err := netip.ParseAddr(s); err == nil && a.Is4() {
		return 0x0005<<48 | uint64(addrToU32(a))<<16 | 0x0200, nil // as IOS
	}
	f := strings.Fields(s)
	if len(f) != 4 || f[0] != "type" || f[2] != "value" || len(f[1]) != 4 || len(f[3]) != 12 {
		return 0, bad
	}
	t, err1 := strconv.ParseUint(f[1], 16, 16)
	v, err2 := strconv.ParseUint(f[3], 16, 48)
	if err1 != nil || err2 != nil || !ospfDomainType(t) {
		return 0, bad
	}
	return t<<48 | v, nil
}

// sameOSPFDomain compares two domain IDs (RFC 4577 4.1.1): all zeros is NULL whatever the
// type says, and 8005 is another way to write 0005.
func sameOSPFDomain(a, b uint64) bool {
	norm := func(d uint64) uint64 {
		if d&ospfDomainMask == 0 {
			return 0
		}
		if d>>48 == ecOSPFDomain8 {
			return 0x0005<<48 | d&ospfDomainMask
		}
		return d
	}
	return norm(a) == norm(b)
}

func (o *IGPOptions) validatePE(proto string) error {
	c := o.PE
	if c == nil {
		return nil
	}
	if c.DomainID != "" {
		if _, err := parseOSPFDomain(c.DomainID); err != nil {
			return fmt.Errorf("%s: %w", proto, err)
		}
	}
	for _, s := range c.Secondary {
		if d, err := parseOSPFDomain(s); err != nil {
			return fmt.Errorf("%s: %w", proto, err)
		} else if d&ospfDomainMask == 0 {
			return fmt.Errorf("%s: a secondary domain-id cannot be null", proto)
		}
	}
	return nil
}

// ospfRouteInfo is what BGP says about an OSPF route: the communities of RFC 4577 4.2.6.
type ospfRouteInfo struct {
	Type     uint8  // 1 or 2 intra-area, 3 inter-area, 5 external, 7 NSSA external
	Area     uint32 // 0 for externals
	E2       bool   // external with a type 2 metric
	RouterID uint32
	Domain   uint64 // 0: NULL
}

// type1 reports an external with a type 1 metric.
func (r *ospfRouteInfo) type1() bool { return r != nil && !r.internal() && !r.E2 }

func (r *ospfRouteInfo) internal() bool { return r.Type >= 1 && r.Type <= 3 }

func sameOSPFInfo(a, b *ospfRouteInfo) bool { return a == b || a != nil && b != nil && *a == *b }

// communities are the extended communities of the route.
func (r *ospfRouteInfo) communities() []uint64 {
	var out []uint64
	if r.Domain&ospfDomainMask != 0 { // no attribute stands for the NULL domain
		out = append(out, r.Domain)
	}
	opts := uint64(0)
	if r.E2 {
		opts = 1
	}
	return append(out, ecOSPFRouteType<<48|uint64(r.Area)<<16|uint64(r.Type)<<8|opts, ecOSPFRouterID<<48|uint64(r.RouterID)<<16)
}

// isOSPFCommunity reports the communities this file sends.
func isOSPFCommunity(c uint64) bool {
	switch t := c >> 48; t {
	case ecOSPFRouteType, ecOSPFRouteType8, ecOSPFRouterID, ecOSPFRouterID8:
		return true
	default:
		return ospfDomainType(t)
	}
}

// ospfInfoFrom reads the communities of a VPN route; nil if it did not come from OSPF.
func ospfInfoFrom(cs []uint64) *ospfRouteInfo {
	var r ospfRouteInfo
	domain := false
	for _, c := range cs {
		switch t := c >> 48; {
		case t == ecOSPFRouteType || t == ecOSPFRouteType8:
			r.Area, r.Type, r.E2 = uint32(c>>16), uint8(c>>8), c&1 != 0
		case t == ecOSPFRouterID || t == ecOSPFRouterID8:
			r.RouterID = uint32(c >> 16)
		case ospfDomainType(t) && !domain:
			r.Domain, domain = c, true
		}
	}
	switch r.Type {
	case 1, 2, 3:
		r.E2 = false
	case 5, 7:
	default:
		return nil
	}
	return &r
}

// withOSPFInfo replaces the OSPF communities of a VPN route by those of the OSPF route it
// was redistributed from.
func withOSPFInfo(a *pathAttrs) {
	if a.ospf == nil {
		return
	}
	cs := slices.DeleteFunc(slices.Clone(a.ExtCommunities), isOSPFCommunity)
	a.ExtCommunities = append(cs, a.ospf.communities()...)
}

// ospfCommString names the OSPF communities as IOS does.
func ospfCommString(c uint64) (string, bool) {
	switch t := c >> 48; {
	case t == ecOSPFRouteType || t == ecOSPFRouteType8:
		return fmt.Sprintf("OSPF RT:%s:%d:%d", u32ToAddr(uint32(c>>16)), uint8(c>>8), uint8(c)), true
	case t == ecOSPFRouterID || t == ecOSPFRouterID8:
		return fmt.Sprintf("OSPF ROUTER ID:%s:%d", u32ToAddr(uint32(c>>16)), uint16(c)), true
	case ospfDomainType(t):
		return fmt.Sprintf("OSPF DOMAIN ID:0x%04X:0x%012X", t, c&ospfDomainMask), true
	}
	return "", false
}

// fromVPN reports a route BGP imported from the VPN backbone (not one from a CE, or from
// another VRF of this router).
func (r *Route) fromVPN() bool { return r.Proto == "bgp" && r.Encap != "" }

// ospfPE is the PE side of an OSPF or OSPFv3 instance, guarded by the instance's lock.
type ospfPE struct {
	on      bool
	domain  uint64
	more    []uint64 // secondary domain IDs
	confTag uint32
	asn     uint32
	// inter are the VPN routes advertised as inter-area ones, with their metric
	inter map[netip.Prefix]uint32
	// xlatDN are the type 5 LSAs translated from type 7 ones with the DN bit
	xlatDN map[lsaKey]bool
}

// configure takes over the settings of an instance in VRF vrf.
func (p *ospfPE) configure(vrf string, c *OSPFPEConf) {
	asn := p.asn
	*p = ospfPE{asn: asn, inter: p.inter, xlatDN: p.xlatDN}
	if vrf == "" || !c.active() {
		return
	}
	p.on, p.confTag = true, c.DomainTag
	p.domain, _ = parseOSPFDomain(c.DomainID) // validated; "" is NULL
	if p.domain&ospfDomainMask == 0 {
		return // secondary IDs need a primary one (RFC 4577 4.1.1)
	}
	for _, s := range c.Secondary {
		if d, err := parseOSPFDomain(s); err == nil {
			p.more = append(p.more, d)
		}
	}
}

// tag is the VPN route tag of our externals, 0 for none: the default exists only for an
// AS number of two bytes (RFC 4577 4.2.5.2).
func (p *ospfPE) tag() uint32 {
	switch {
	case p.confTag != 0:
		return p.confTag
	case p.asn > 0 && p.asn <= 0xffff:
		return 0xd0000000 | p.asn
	}
	return 0
}

// ours reports whether domain d is one of this instance's.
func (p *ospfPE) ours(d uint64) bool {
	return sameOSPFDomain(d, p.domain) || slices.ContainsFunc(p.more, func(x uint64) bool { return sameOSPFDomain(d, x) })
}

// looped reports an external that some PE advertised from the VPN: it takes no part in
// the route calculation (RFC 4577 4.2.5). OSPFv3 passes no tag (RFC 6565).
func (p *ospfPE) looped(dn bool, tag uint32) bool {
	return p.on && (dn || tag != 0 && tag == p.tag())
}

// info is what a route of this instance tells BGP, nil when it is no PE.
func (p *ospfPE) info(rid uint32, typ uint8, area uint32, e2 bool) *ospfRouteInfo {
	if !p.on {
		return nil
	}
	if typ >= 5 {
		area = 0
	}
	return &ospfRouteInfo{Type: typ, Area: area, E2: e2, RouterID: rid, Domain: p.domain}
}

// prepare drops from the routes to redistribute what only a PE looks at.
func (p *ospfPE) prepare(set map[netip.Prefix]Route) {
	for k, r := range set {
		if r.ospf != nil && (!p.on || !r.fromVPN()) {
			r.ospf = nil
			set[k] = r
		}
	}
}

// fromVPN sorts the redistributed VPN routes: routes of our own domain that were inside
// OSPF at the other end leave ext for the inter-area routes, everything else stays external
// and is marked. It reports whether the inter-area routes changed.
func (p *ospfPE) fromVPN(ext map[netip.Prefix]igpExternal, tagged bool) bool {
	inter := map[netip.Prefix]uint32{}
	if p.on {
		for k, x := range ext {
			if !x.fromVPN() {
				continue
			}
			if x.ospf != nil && x.ospf.internal() && p.ours(x.ospf.Domain) {
				inter[k] = min(x.Metric, 0xfffffe)
				delete(ext, k)
				continue
			}
			x.dn = true
			if tagged && x.Tag == 0 {
				x.Tag = p.tag()
			}
			ext[k] = x
		}
	}
	changed := !maps.Equal(inter, p.inter)
	p.inter = inter
	return changed
}

// ospfTagAS is the AS number an OSPF configuration's default VPN route tag comes from, 0
// when it does not need one. It is part of the unit's spec: a new AS updates the instance.
func ospfTagAS(c *Config, conf any) uint32 {
	o, ok := conf.(*OSPFConfig)
	if !ok || o == nil || !o.peActive() || o.PE != nil && o.PE.DomainTag != 0 || c.BGP == nil {
		return 0
	}
	return c.BGP.ASN
}

// setTagAS hands an instance that wants it the AS number of ospfTagAS.
func setTagAS(p any, c *Config, conf any) {
	if x, ok := p.(interface{ setAS(uint32) }); ok {
		x.setAS(ospfTagAS(c, conf))
	}
}

func (o *OSPF) setAS(asn uint32) {
	o.mu.Lock()
	o.pe.asn = asn
	o.mu.Unlock()
}

// ---- OSPFv2

// peExternals applies fromVPN to what this instance redistributes. Caller holds o.mu.
func (o *OSPF) peExternals(ext map[netip.Prefix]igpExternal) {
	if o.pe.fromVPN(ext, true) {
		o.thr.wantSummaries(time.Now())
	}
}

// peSummaries adds the VPN routes of our domain to the type 3 LSAs of area t, except those
// OSPF has a better route for: the area's own, and what another area already gives.
func (o *OSPF) peSummaries(t *ospfArea, tbl map[netip.Prefix]*areaRoute, sums map[netip.Prefix]uint32) {
	for p, m := range o.pe.inter {
		if r := tbl[p]; r != nil && r.kind <= routeInter && r.area == t.id {
			continue
		}
		if _, set := sums[p]; !set && o.ospfSummaryAllowed(p, nil, t) {
			sums[p] = m
		}
	}
}

// dnFor reports whether the LSA k we originate carries the DN bit: every type 3 LSA of a
// PE does, a type 5 or 7 one when its route came from the VPN. Caller holds o.mu.
func (o *OSPF) dnFor(k lsaKey, body []byte) bool {
	switch k.Type {
	case lsaSummary:
		return o.pe.on
	case lsaExternal, lsaNSSA:
		if k.Type == lsaExternal && o.xlat[k] {
			return o.pe.xlatDN[k]
		}
		if e, ok := decodeExternalLSA(body); ok {
			return o.redist[netip.PrefixFrom(u32ToAddr(k.ID&e.Mask), maskBits(u32ToAddr(e.Mask)))].dn
		}
	}
	return false
}

// hasExternalArea reports whether an attached area carries type 5 LSAs.
func (o *OSPF) hasExternalArea() bool {
	for _, a := range o.areas {
		if len(a.ifaces) > 0 && a.external() {
			return true
		}
	}
	return false
}

// vpnType is the route type of a routing table entry in BGP.
func (r *areaRoute) vpnType(nssa bool) uint8 {
	switch {
	case r.kind == routeIntra && r.net:
		return 2
	case r.kind == routeIntra:
		return 1
	case r.kind == routeInter:
		return 3
	case nssa:
		return 7
	}
	return 5
}

// ---- status

// OSPFPEStatus is the PE state "show ip ospf" and "show ipv6 ospf" print.
type OSPFPEStatus struct {
	VRF       string   `json:"vrf"`
	DomainID  string   `json:"domain_id"`
	Secondary []string `json:"domain_id_secondary,omitempty"`
	Tag       uint32   `json:"domain_tag,omitempty"`
	Inter     int      `json:"inter_area_routes"` // VPN routes advertised as inter-area ones
}

func ospfDomainText(d uint64) string {
	if d&ospfDomainMask == 0 {
		return "null"
	}
	return fmt.Sprintf("type 0x%04X, value 0x%012X", d>>48, d&ospfDomainMask)
}

func (p *ospfPE) status(vrf string, tagged bool) *OSPFPEStatus {
	if !p.on {
		return nil
	}
	s := &OSPFPEStatus{VRF: vrf, DomainID: ospfDomainText(p.domain), Inter: len(p.inter)}
	for _, d := range p.more {
		s.Secondary = append(s.Secondary, ospfDomainText(d))
	}
	if tagged {
		s.Tag = p.tag()
	}
	return s
}

func ospfPELines(c *cliCtx, st *OSPFPEStatus) {
	if st == nil {
		return
	}
	fmt.Fprintf(c.out, " Connected to MPLS VPN Superbackbone, VRF %s\n", st.VRF)
	fmt.Fprintf(c.out, " Domain ID %s\n", st.DomainID)
	for _, s := range st.Secondary {
		fmt.Fprintf(c.out, " Secondary domain ID %s\n", s)
	}
	if st.Tag != 0 {
		fmt.Fprintf(c.out, " Domain tag %d\n", st.Tag)
	}
	fmt.Fprintf(c.out, " %d VPN routes advertised as inter-area routes\n", st.Inter)
}

// ---- grammar

// ospfPEGrammar are the domain-id, domain-tag (OSPFv2) and capability lines.
func ospfPEGrammar(opts func(b *iosB) *IGPOptions, v2 bool) []*cliNode {
	pe := func(b *iosB) *OSPFPEConf {
		o := opts(b)
		if o.PE == nil {
			o.PE = &OSPFPEConf{}
		}
		return o.PE
	}
	id := func(b *iosB, t []string) error {
		t = slices.Clone(t[1:])
		sec := t[len(t)-1] == "secondary"
		if sec {
			t = t[:len(t)-1]
		}
		if len(t) == 4 {
			t[3] = strings.ToUpper(strings.TrimPrefix(strings.ToLower(t[3]), "0x"))
		}
		s := strings.Join(t, " ")
		if _, err := parseOSPFDomain(s); err != nil {
			return err
		}
		c := pe(b)
		if !sec {
			c.DomainID = s
		} else if !slices.Contains(c.Secondary, s) {
			c.Secondary = append(c.Secondary, s)
		}
		return nil
	}
	sec := func(k int) *cliNode {
		return kw("secondary", "Secondary domain ID").set(id).many().key(k)
	}
	var types []*cliNode
	for _, t := range []string{"0005", "0105", "0205", "8005"} {
		types = append(types, kw(t, "Domain ID type "+t, kw("value", "Domain ID value",
			param("HEX", "6 bytes in hexadecimal", sec(6)).set(id).key(1))))
	}
	out := []*cliNode{
		kw("domain-id", "OSPF domain ID (VPN)",
			param("A.B.C.D", "Domain ID in IP address format", sec(3)).set(id).key(1),
			kw("null", "Null domain ID").set(id).key(1),
			kw("type", "Domain ID type in hexadecimal", types...)),
		kw("capability", "Enable specific OSPF feature",
			kw("vrf-lite", "Do not perform PE specific checks").set(func(b *iosB, _ []string) error { pe(b).VRFLite = true; return nil })),
	}
	if v2 {
		out = append(out, kw("domain-tag", "OSPF domain tag of externals from the VPN",
			param("<1-4294967295>", "OSPF domain tag, 32-bit value").set(func(b *iosB, t []string) error {
				v, err := strconv.ParseUint(t[1], 10, 32)
				if err != nil || v == 0 {
					return fmt.Errorf("domain-tag: 1-4294967295")
				}
				pe(b).DomainTag = uint32(v)
				return nil
			})))
	}
	return out
}

func renderOSPFPE(w func(depth int, f string, a ...any), c *OSPFPEConf) {
	if c == nil {
		return
	}
	if c.DomainID != "" {
		w(1, "domain-id %s", c.DomainID)
	}
	for _, s := range c.Secondary {
		w(1, "domain-id %s secondary", s)
	}
	if c.DomainTag != 0 {
		w(1, "domain-tag %d", c.DomainTag)
	}
	if c.VRFLite {
		w(1, "capability vrf-lite")
	}
}

// ospfOrigin is what a route redistributed into BGP takes along: only OSPF's own routes
// have it, not copies of them under another protocol.
func (r *Route) ospfOrigin() *ospfRouteInfo {
	if r.Proto == "ospf" || r.Proto == "ospf6" {
		return r.ospf
	}
	return nil
}
