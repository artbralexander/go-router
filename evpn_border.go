package main

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"
)

// Border gateways: a VRF that joins two routing domains, such as two VXLAN fabrics, or a
// VXLAN fabric and an MPLS VPN (RFC 10039, "gateway PE").
//
// A VRF takes routes from EVPN and from the VPN families, and normally gives neither of
// them back: it is the end of the network, not a way through it. A gateway sends the routes
// that it took from one domain to the other as its own, with its next hop, RD, VNI and
// router MAC or label. So each domain sees only the gateway, and needs no way to the
// tunnel ends of the other one. The packets are routed in the VRF between two tunnels.
//
//   - "import l2vpn evpn re-originate" in address family vpnv4 or vpnv6: EVPN to MPLS VPN;
//   - "import vpnv4|vpnv6 unicast re-originate" in l2vpn evpn: MPLS VPN to EVPN;
//   - "neighbor X peer-type fabric-external" in l2vpn evpn: X belongs to another fabric.
//     EVPN routes are not passed on between a neighbor of our fabric and one of another,
//     only sent again as type 5 routes of the VRFs. Bridging ends here: X gets no other
//     route type and none is taken from it.
//
// Two gateways between the same domains hear each other's routes from the far side, and
// would send them back to where they came from. The D-PATH attribute lists the domains a
// route has left. A gateway adds the one it took the route from, and does not send on a
// route that has one of its own in the list. A shorter list is preferred in a VRF, so the
// original wins over its echo. Both need "domain identifier".

const attrDPath = 36

// what a domain in D-PATH was left through (ISF_SAFI_TYPE)
const (
	isfLocal = 0
	isfEVPN  = 70
	isfVPN   = 128
)

// peerFabricExternal is NeighborAFOptions.PeerType.
const peerFabricExternal = "fabric-external"

// pathAttrs.fabric: which EVPN neighbors get a type 5 route of a VRF
const (
	fabricAny      = iota
	fabricExternal // it came from ours: only those of other fabrics
	fabricInternal
)

// ---------------------------------------------------------------- D-PATH

type domainID [6]byte

// parseDomainID reads ASN:NN or A.B.C.D:NN: four octets and two.
func parseDomainID(s string) (id domainID, err error) {
	adm, num, ok := strings.Cut(s, ":")
	n, err := strconv.ParseUint(num, 10, 16)
	if !ok || err != nil {
		return id, fmt.Errorf("domain identifier %q: want ASN:NN or A.B.C.D:NN", s)
	}
	binary.BigEndian.PutUint16(id[4:], uint16(n))
	if a, err := netip.ParseAddr(adm); err == nil && a.Is4() {
		copy(id[:], a.AsSlice())
	} else if v, err := strconv.ParseUint(adm, 10, 32); err == nil {
		binary.BigEndian.PutUint32(id[:], uint32(v))
	} else {
		return id, fmt.Errorf("domain identifier %q: want ASN:NN or A.B.C.D:NN", s)
	}
	if id == (domainID{}) {
		return id, errors.New("domain identifier 0:0 is reserved")
	}
	return id, nil
}

func (d domainID) String() string {
	return fmt.Sprintf("%d:%d", binary.BigEndian.Uint32(d[:]), binary.BigEndian.Uint16(d[4:]))
}

// validDPath: segments of a length and that many domains of seven octets.
func validDPath(v []byte) bool {
	if len(v) < 8 {
		return false
	}
	for len(v) > 0 {
		n := int(v[0]) * 7
		if n == 0 || len(v) < 1+n {
			return false
		}
		v = v[1+n:]
	}
	return true
}

type dpathDomain struct {
	ID  domainID
	ISF uint8
}

// dpathDomains lists the domains of a valid attribute, the last one left first.
func dpathDomains(v []byte) (out []dpathDomain) {
	for len(v) > 0 {
		n := int(v[0])
		for i := range n {
			d := v[1+7*i:]
			out = append(out, dpathDomain{domainID(d[:6]), d[6]})
		}
		v = v[1+7*n:]
	}
	return out
}

func dpathLen(v []byte) (n int) {
	for len(v) > 0 {
		n += int(v[0])
		v = v[1+7*int(v[0]):]
	}
	return n
}

// dpathPrepend returns a new attribute with a domain in front.
func dpathPrepend(v []byte, d dpathDomain) []byte {
	x := append(d.ID[:], d.ISF)
	if len(v) == 0 || v[0] == 255 {
		return slices.Concat([]byte{1}, x, v)
	}
	return slices.Concat([]byte{v[0] + 1}, x, v[1:])
}

func dpathString(v []byte) string {
	var out []string
	for _, d := range dpathDomains(v) {
		s := d.ID.String()
		switch d.ISF {
		case isfLocal:
			s += " (local)"
		case isfEVPN:
			s += " (EVPN)"
		case isfVPN:
			s += " (VPN)"
		default:
			s += fmt.Sprintf(" (%d)", d.ISF)
		}
		out = append(out, s)
	}
	return strings.Join(out, ", ")
}

// dpathFamily: the attribute belongs to VPN and EVPN routes. With others the routes are
// treated as withdrawn, and it is never sent with them.
func dpathFamily(f afiSafi) bool { return f == famEVPN || f == famVPNv4 || f == famVPNv6 }

func appendDPath(b []byte, a *pathAttrs) []byte {
	if len(a.DPath) == 0 {
		return b
	}
	f := uint8(flagOptional | flagTransitive)
	if a.DPathPartial {
		f |= flagPartial
	}
	return appendAttr(b, f, attrDPath, a.DPath)
}

// compareDPath prefers the path that has crossed fewer domains, among the paths of a VRF.
func (b *BGP) compareDPath(x, y *bgpPath) int {
	if b.vrf == "" || len(x.Attrs.DPath) == 0 && len(y.Attrs.DPath) == 0 {
		return 0
	}
	return dpathLen(x.Attrs.DPath) - dpathLen(y.Attrs.DPath)
}

// ---------------------------------------------------------------- what is configured

// borderPlan is what the VRFs send from one domain to another.
type borderPlan struct {
	FromEVPN  [2]bool  // to VPNv4, VPNv6
	FromVPN   [2]bool  // VPNv4, VPNv6 to EVPN
	Fabrics   bool     // a neighbor of another fabric is configured
	External  []string // which: a change of them sends the routes again
	EVPN      domainID // our fabric
	EVPNOther domainID // the other fabrics
	VPN       [2]domainID
}

func (n NeighborConfig) fabricExternal() bool {
	return len(n.AFOptions) > 0 && n.AFOptions["evpn"].PeerType == peerFabricExternal
}

func (c *Config) borderPlan() (p borderPlan) {
	if c.BGP == nil {
		return p
	}
	ev := c.BGP.AFOptions["evpn"]
	p.FromVPN = [2]bool{ev.ImportVPNv4, ev.ImportVPNv6}
	p.EVPN, _ = parseDomainID(ev.Domain)
	p.EVPNOther, _ = parseDomainID(ev.DomainRemote)
	for i, fam := range []string{"ipv4-vpn", "ipv6-vpn"} {
		o := c.BGP.AFOptions[fam]
		p.FromEVPN[i] = o.ImportEVPN
		p.VPN[i], _ = parseDomainID(o.Domain)
	}
	for _, n := range c.BGP.Neighbors {
		if c.BGP.effective(n).fabricExternal() {
			p.External = append(p.External, n.Address)
		}
	}
	for name, g := range c.BGP.PeerGroups { // of neighbors that connect to a listen range
		if g.fabricExternal() {
			p.External = append(p.External, "peer-group "+name)
		}
	}
	slices.Sort(p.External)
	p.Fabrics = len(p.External) > 0
	return p
}

// own reports whether a route has left a domain of this gateway before.
func (p *borderPlan) own(dpath []byte) bool {
	ids := []domainID{p.EVPN, p.EVPNOther, p.VPN[0], p.VPN[1]}
	return slices.ContainsFunc(dpathDomains(dpath), func(d dpathDomain) bool { return d.ID != domainID{} && slices.Contains(ids, d.ID) })
}

// ---------------------------------------------------------------- sending routes on

// onward decides what becomes of a route the VRF imported: whether it is sent on as a VPN
// route and as a type 5 route, and with which attributes. VRFs.mu is held.
func (v *VRF) onward(n nlri, best *bgpPath) (vpn, evpn bool, a *pathAttrs) {
	from, p := best.vpn, &v.border
	if from == nil || from.WireGuard || from.SrcVRF != "" || p.own(best.Attrs.DPath) {
		return false, false, nil
	}
	i := 0
	if n.Prefix.Addr().Is6() {
		i = 1
	}
	a = best.Attrs.clone()
	a.fabric = fabricAny
	var left dpathDomain
	switch {
	case from.Fam != famEVPN:
		evpn = p.FromVPN[i]
		left = dpathDomain{p.VPN[i], isfVPN}
	case from.External:
		vpn, evpn = p.FromEVPN[i], p.Fabrics
		a.fabric = fabricInternal
		left = dpathDomain{p.EVPNOther, isfEVPN}
	default:
		vpn, evpn = p.FromEVPN[i], p.Fabrics
		a.fabric = fabricExternal
		left = dpathDomain{p.EVPN, isfEVPN}
	}
	if !vpn && !evpn {
		return false, false, nil
	}
	if left.ID != (domainID{}) {
		a.DPath = dpathPrepend(a.DPath, left)
	}
	// what belongs to the old route's domain: the way it was reflected there, its tunnel,
	// and EVPN's own communities (mobility, segments)
	a.OriginatorID, a.ClusterList, a.PMSI, a.TunnelEncap = netip.Addr{}, nil, nil, nil
	a.ExtCommunities = slices.DeleteFunc(a.ExtCommunities, func(c uint64) bool { return c>>56 == 0x06 })
	return vpn, evpn, a
}

// fabricSends reports whether an EVPN route may go to a neighbor: routes learned from one
// fabric stay in it, and other fabrics get prefix routes only. Caller holds b.mu.
func (s *session) fabricSends(best *bgpPath) bool {
	to := s.peer.cfg.fabricExternal()
	if best.src != nil {
		return best.src.peer.cfg.fabricExternal() == to && (!to || isType5(best.NLRI))
	}
	if to {
		return isType5(best.NLRI) && best.Attrs.fabric != fabricInternal
	}
	return best.Attrs.fabric != fabricExternal
}

// fabricTakes reports whether an EVPN route is accepted from a neighbor. hosts: a VRF uses
// the hosts of other fabrics (evpn_fabricvni.go).
func (s *session) fabricTakes(n nlri, hosts bool) bool {
	return !s.peer.cfg.fabricExternal() || isType5(n) || hosts && isHostRoute(n)
}

func isType5(n nlri) bool { return len(n.EVPN) > 0 && n.EVPN[0] == evpnIPPrefix }

// externalFabric is fabricExternal for callers without b.mu.
func (p *Peer) externalFabric() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.cfg.fabricExternal()
}

// ---------------------------------------------------------------- configuration

// checkBorder checks the options of this file for a family of the default instance; where
// they do not belong they are an error.
func (o BGPAFOptions) checkBorder(where, fam string, vrf bool) error {
	evpn, vpn := !vrf && fam == "evpn", !vrf && strings.HasSuffix(fam, "-vpn")
	switch {
	case (o.ImportVPNv4 || o.ImportVPNv6 || o.DomainRemote != "") && !evpn:
		return fmt.Errorf("%saf_options: import_vpnv4, import_vpnv6 and domain_identifier_remote belong to address family l2vpn evpn", where)
	case o.ImportEVPN && !vpn:
		return fmt.Errorf("%saf_options: import_l2vpn_evpn belongs to address families vpnv4 and vpnv6", where)
	case o.Domain != "" && !evpn && !vpn:
		return fmt.Errorf("%saf_options: domain_identifier belongs to address families l2vpn evpn, vpnv4 and vpnv6", where)
	}
	for _, s := range []string{o.Domain, o.DomainRemote} {
		if _, err := parseDomainID(s); s != "" && err != nil {
			return fmt.Errorf("%s%w", where, err)
		}
	}
	return nil
}

// withoutBorder is o without the options of this file.
func (o BGPAFOptions) withoutBorder() BGPAFOptions {
	o.ImportEVPN, o.ImportVPNv4, o.ImportVPNv6, o.Domain, o.DomainRemote = false, false, false, "", ""
	return o
}

// checkDomains: two domains with one identifier would make every route between them look
// like a loop. The VPN families may share theirs, they are one network.
func (bg *BGPConfig) checkDomains() error {
	id := func(s string) (d domainID) { d, _ = parseDomainID(s); return d }
	ev := bg.AFOptions["evpn"]
	l := []domainID{id(ev.Domain), id(ev.DomainRemote)}
	for i, d := range l {
		for _, fam := range []string{"ipv4-vpn", "ipv6-vpn"} {
			if d != (domainID{}) && d == id(bg.AFOptions[fam].Domain) {
				return fmt.Errorf("bgp: domain identifier %s is that of address families l2vpn evpn and %s: each domain needs its own", d, fam)
			}
		}
		if i == 1 && d != (domainID{}) && d == l[0] {
			return fmt.Errorf("bgp: domain identifier %s is that of our fabric and of the remote ones: each domain needs its own", d)
		}
	}
	return nil
}

func addBorderGrammar(g map[string]*cliNode, opt func(func(*BGPAFOptions, []string)) func(*iosB, []string) error, nopt func(func(*NeighborAFOptions, []string)) func(*iosB, []string) error) {
	domain := func(change func(o *BGPAFOptions, s string)) func(*iosB, []string) error {
		set := opt(func(o *BGPAFOptions, t []string) { change(o, t[2]) })
		return func(b *iosB, t []string) error {
			if _, err := parseDomainID(t[2]); err != nil {
				return err
			}
			return set(b, t)
		}
	}
	unicast := func(what string, change func(o *BGPAFOptions)) *cliNode {
		return kw(what, "VPN routes from an MPLS network",
			kw("unicast", "Unicast routes",
				kw("re-originate", "Send them into the EVPN fabric as prefix routes of this router").set(opt(func(o *BGPAFOptions, _ []string) { change(o) }))))
	}
	mergeNodes(g[modeBGPAF], []*cliNode{
		kw("import", "Send the routes that the VRFs took from another address family on in this one",
			kw("l2vpn", "Layer 2 VPN",
				kw("evpn", "EVPN prefix and host routes",
					kw("re-originate", "Send them as VPN routes of this router").set(opt(func(o *BGPAFOptions, _ []string) { o.ImportEVPN = true })))),
			unicast("vpnv4", func(o *BGPAFOptions) { o.ImportVPNv4 = true }),
			unicast("vpnv6", func(o *BGPAFOptions) { o.ImportVPNv6 = true })),
		kw("domain", "The routing domain of this address family, for routes that cross gateways (D-PATH)",
			kw("identifier", "Its identifier: the same on every gateway of the domain",
				param("DOMAIN-ID", "Identifier (ASN:NN or A.B.C.D:NN)").set(domain(func(o *BGPAFOptions, s string) { o.Domain = s })).
					with(kw("remote", "That of the fabrics behind the fabric-external neighbors").set(domain(func(o *BGPAFOptions, s string) { o.DomainRemote = s })))))})
	for _, p := range childNamed(g[modeBGPAF], "neighbor").children {
		mergeNodes(p, []*cliNode{kw("peer-type", "Where the neighbor is",
			kw(peerFabricExternal, "In another fabric: it gets the VRFs' routes as prefix routes of this router, and nothing else").
				set(nopt(func(o *NeighborAFOptions, _ []string) { o.PeerType = peerFabricExternal })))})
	}
}

func renderBorder(o BGPAFOptions) (out []string) {
	for _, l := range []struct {
		on   bool
		text string
	}{{o.ImportEVPN, "import l2vpn evpn re-originate"}, {o.ImportVPNv4, "import vpnv4 unicast re-originate"},
		{o.ImportVPNv6, "import vpnv6 unicast re-originate"}, {o.Domain != "", "domain identifier " + o.Domain},
		{o.DomainRemote != "", "domain identifier " + o.DomainRemote + " remote"}} {
		if l.on {
			out = append(out, l.text)
		}
	}
	return out
}

func sameDPath(a, b *pathAttrs) bool {
	return a.fabric == b.fabric && a.DPathPartial == b.DPathPartial && bytes.Equal(a.DPath, b.DPath)
}
