package main

// BGP options that belong to one address family, with their grammar, rendering and
// validation. What they do is in the file of each feature:
//
//	bgp additional-paths install | select backup        bgp_pic.go
//	bgp additional-paths select best-external,
//	neighbor X advertise best-external                  bgp_bestext.go
//	bgp dmzlink-bw, neighbor X dmzlink-bw               bgp_linkbw.go
//	table-map NAME [filter], network ... backdoor,
//	neighbor X unsuppress-map NAME                      bgp_ribpolicy.go
//	neighbor X aigp [send med]                          bgp_aigp.go
//	neighbor X capability orf prefix-list ...           bgp_orf.go
//
// They are typed inside "address-family ..." and stored per family: BGPConfig.AFOptions
// and NeighborConfig.AFOptions, keyed by the family's configuration name. All of them
// are off unless configured.

import (
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strings"
)

// BGPAFOptions is what "address-family ..." sets for the speaker.
type BGPAFOptions struct {
	Install            bool   `json:"additional_paths_install,omitempty"`
	SelectBackup       bool   `json:"select_backup,omitempty"`
	SelectBestExternal bool   `json:"select_best_external,omitempty"`
	DMZLinkBW          bool   `json:"dmzlink_bw,omitempty"`
	TableMap           string `json:"table_map,omitempty"`
	TableMapFilter     bool   `json:"table_map_filter,omitempty"`
	// multipath limits, in a VRF only: the default instance has one pair for all families
	MaximumPathsEBGP int `json:"maximum_paths_ebgp,omitempty"`
	MaximumPathsIBGP int `json:"maximum_paths_ibgp,omitempty"`
	// in a VRF only: exchange its routes as EVPN type 5 routes with an MPLS label (evpn_mpls_l3.go)
	AdvertiseEVPN bool `json:"advertise_l2vpn_evpn,omitempty"`
	// in a VRF only: name the gateway in its type 5 routes (evpn_gwip.go)
	ExportGatewayIP bool `json:"export_gateway_ip,omitempty"`
	// of address family l2vpn evpn only: use the gateway of received type 5 routes
	ResolveOverlayIndex bool `json:"resolve_overlay_index,omitempty"`
	// a gateway between domains (evpn_border.go): what the VRFs took from one family is
	// sent on in this one, and the domains' identifiers for D-PATH
	ImportEVPN   bool   `json:"import_l2vpn_evpn,omitempty"` // of vpnv4 and vpnv6
	ImportVPNv4  bool   `json:"import_vpnv4,omitempty"`      // of l2vpn evpn
	ImportVPNv6  bool   `json:"import_vpnv6,omitempty"`
	Domain       string `json:"domain_identifier,omitempty"`
	DomainRemote string `json:"domain_identifier_remote,omitempty"` // of l2vpn evpn
	// of ipv4 and ipv6 of the default instance: labels by prefix SID (bgp_prefixsid.go)
	SegmentRoutingMPLS bool `json:"segment_routing_mpls,omitempty"`
}

// NeighborAFOptions is what "address-family ..." sets for a neighbor or peer group.
type NeighborAFOptions struct {
	ORF           string `json:"orf_prefix_list,omitempty"` // send, receive or both
	AIGP          bool   `json:"aigp,omitempty"`
	AIGPSendMED   bool   `json:"aigp_send_med,omitempty"`
	BestExternal  bool   `json:"advertise_best_external,omitempty"`
	DMZLinkBW     bool   `json:"dmzlink_bw,omitempty"`
	UnsuppressMap string `json:"unsuppress_map,omitempty"`
	SRv6          bool   `json:"encapsulation_srv6,omitempty"` // encapsulation-type srv6 (srv6_bgp.go)
	PeerType      string `json:"peer_type,omitempty"`          // of l2vpn evpn: fabric-external (evpn_border.go)
	// PrefixSID is whether labeled unicast prefix SIDs are exchanged with it: "enable",
	// "disable", or "" for the default, with internal neighbors only (bgp_prefixsid.go)
	PrefixSID string `json:"prefix_sid,omitempty"`
}

func (o NeighborAFOptions) empty() bool { return o == NeighborAFOptions{} }

// merge fills what o leaves unset from the peer group's g.
func (o NeighborAFOptions) merge(g NeighborAFOptions) NeighborAFOptions {
	if o.ORF == "" {
		o.ORF = g.ORF
	}
	if o.UnsuppressMap == "" {
		o.UnsuppressMap = g.UnsuppressMap
	}
	if o.PeerType == "" {
		o.PeerType = g.PeerType
	}
	if o.PrefixSID == "" {
		o.PrefixSID = g.PrefixSID
	}
	o.AIGP = o.AIGP || g.AIGP
	o.AIGPSendMED = o.AIGPSendMED || g.AIGPSendMED
	o.BestExternal = o.BestExternal || g.BestExternal
	o.DMZLinkBW = o.DMZLinkBW || g.DMZLinkBW
	o.SRv6 = o.SRv6 || g.SRv6
	return o
}

func mergeAFOptions(n, g map[string]NeighborAFOptions) map[string]NeighborAFOptions {
	if len(g) == 0 {
		return n
	}
	out := maps.Clone(n)
	if out == nil {
		out = map[string]NeighborAFOptions{}
	}
	for fam, o := range g {
		out[fam] = out[fam].merge(o)
	}
	return out
}

// afOptions is the speaker's options for the routes of family f.
func (bg *BGPConfig) afOptions(f afiSafi) BGPAFOptions {
	if bg == nil || len(bg.AFOptions) == 0 {
		return BGPAFOptions{}
	}
	return bg.AFOptions[afConfName[f.ribFamily()]]
}

// afOptions is the neighbor's options for the routes of family f.
func (n *NeighborConfig) afOptions(f afiSafi) NeighborAFOptions {
	if len(n.AFOptions) == 0 {
		return NeighborAFOptions{}
	}
	return n.AFOptions[afConfName[f.ribFamily()]]
}

func (n *NeighborConfig) setAFOptions(fam string, change func(o *NeighborAFOptions)) {
	fam = canonFamily(fam)
	m := maps.Clone(n.AFOptions) // NeighborConfig values share their maps
	if m == nil {
		m = map[string]NeighborAFOptions{}
	}
	o := m[fam]
	change(&o)
	m[fam] = o
	n.AFOptions = m
}

func (bg *BGPConfig) setAFOptions(fam string, change func(o *BGPAFOptions)) {
	if bg.AFOptions == nil {
		bg.AFOptions = map[string]BGPAFOptions{}
	}
	o := bg.AFOptions[canonFamily(fam)]
	change(&o)
	bg.AFOptions[canonFamily(fam)] = o
}

// orfOnly keeps the part of the options that is negotiated in the OPEN.
func orfOnly(m map[string]NeighborAFOptions) map[string]NeighborAFOptions {
	var out map[string]NeighborAFOptions
	for fam, o := range m {
		if o.ORF != "" || o.SRv6 { // SRv6: IPv6 next hops for VPNv4 (srv6_bgp.go)
			if out == nil {
				out = map[string]NeighborAFOptions{}
			}
			out[fam] = NeighborAFOptions{ORF: o.ORF, SRv6: o.SRv6}
		}
	}
	return out
}

// outOnly is m without the options that only change what is sent to the neighbor, which
// are taken from src instead.
func outOnlyAFOptions(m, src map[string]NeighborAFOptions) map[string]NeighborAFOptions {
	out := map[string]NeighborAFOptions{}
	for fam, o := range m {
		o.BestExternal, o.UnsuppressMap, o.AIGPSendMED = false, "", false
		out[fam] = o
	}
	for fam, s := range src {
		o := out[fam]
		o.BestExternal, o.UnsuppressMap, o.AIGPSendMED = s.BestExternal, s.UnsuppressMap, s.AIGPSendMED
		out[fam] = o
	}
	return dropEmpty(out)
}

func dropEmpty[V comparable](m map[string]V) map[string]V {
	var zero V
	maps.DeleteFunc(m, func(_ string, v V) bool { return v == zero })
	if len(m) == 0 {
		return nil
	}
	return m
}

// ---------------------------------------------------------------- validation

var (
	afoPathFams  = []string{"ipv4", "ipv6", "ipv4-vpn", "ipv6-vpn"}
	afoRouteFams = []string{"ipv4", "ipv6"}
)

// settleBGPAFOptions checks the options per address family and drops empty entries.
func (c *Config) settleBGPAFOptions() error {
	settle := func(where string, m map[string]BGPAFOptions, vrf bool) (map[string]BGPAFOptions, error) {
		out := map[string]BGPAFOptions{}
		for k, o := range m {
			fam := canonFamily(k)
			if err := o.checkBorder(where, fam, vrf); err != nil {
				return nil, err
			}
			if !vrf && fam == "evpn" {
				if o.withoutBorder() != (BGPAFOptions{ResolveOverlayIndex: o.ResolveOverlayIndex}) {
					return nil, fmt.Errorf("%saf_options: evpn has resolve_overlay_index and the options of a border gateway only", where)
				}
				out[fam] = o
				continue
			}
			if o.ResolveOverlayIndex {
				return nil, fmt.Errorf("%saf_options: resolve_overlay_index belongs to address family l2vpn evpn", where)
			}
			if !slices.Contains(afoPathFams, fam) || vrf && !slices.Contains(afoRouteFams, fam) {
				return nil, fmt.Errorf("%saf_options: no options for address family %q", where, k)
			}
			if !slices.Contains(afoRouteFams, fam) && (o.DMZLinkBW || o.TableMap != "") {
				return nil, fmt.Errorf("%sdmzlink-bw and table-map apply to IPv4 and IPv6 unicast", where)
			}
			if !vrf && (o.MaximumPathsEBGP != 0 || o.MaximumPathsIBGP != 0) {
				return nil, fmt.Errorf("%saf_options: maximum_paths_ebgp and maximum_paths_ibgp are per address family only in a VRF", where)
			}
			if o.MaximumPathsEBGP < 0 || o.MaximumPathsEBGP > 64 || o.MaximumPathsIBGP < 0 || o.MaximumPathsIBGP > 64 {
				return nil, fmt.Errorf("%smaximum-paths must be 1-64", where)
			}
			if o.SegmentRoutingMPLS && (vrf || !slices.Contains(afoRouteFams, fam)) {
				return nil, fmt.Errorf("%saf_options: segment_routing_mpls belongs to address families ipv4 and ipv6 of the default instance", where)
			}
			if !vrf && (o.AdvertiseEVPN || o.ExportGatewayIP) {
				return nil, fmt.Errorf("%saf_options: advertise_l2vpn_evpn and export_gateway_ip belong to the address families of a VRF", where)
			}
			if o.TableMap == "" {
				o.TableMapFilter = false
			}
			out[fam] = o
		}
		return dropEmpty(out), nil
	}
	neighbor := func(where string, n *NeighborConfig, vrf bool) error {
		out := map[string]NeighborAFOptions{}
		for k, o := range n.AFOptions {
			fam := canonFamily(k)
			if fam == "evpn" && !vrf {
				if o != (NeighborAFOptions{PeerType: o.PeerType, SRv6: o.SRv6}) || o.PeerType != "" && o.PeerType != peerFabricExternal {
					return fmt.Errorf("%s: af_options: evpn has encapsulation_srv6 and peer_type only, which is %s", where, peerFabricExternal)
				}
				out[fam] = o
				continue
			}
			if o.PeerType != "" {
				return fmt.Errorf("%s: peer-type belongs to address family l2vpn evpn", where)
			}
			if !slices.Contains(afoPathFams, fam) || vrf && !slices.Contains(afoRouteFams, fam) {
				return fmt.Errorf("%s: af_options: no options for address family %q", where, k)
			}
			switch o.ORF {
			case "", "send", "receive", "both":
			default:
				return fmt.Errorf("%s: orf_prefix_list must be send, receive or both", where)
			}
			if !slices.Contains(afoRouteFams, fam) && (o.ORF != "" || o.DMZLinkBW || o.UnsuppressMap != "") {
				return fmt.Errorf("%s: capability orf, dmzlink-bw and unsuppress-map apply to IPv4 and IPv6 unicast", where)
			}
			switch o.PrefixSID {
			case "", "enable", "disable":
			default:
				return fmt.Errorf("%s: prefix_sid must be enable or disable", where)
			}
			if o.PrefixSID != "" && (vrf || !slices.Contains(afoRouteFams, fam)) {
				return fmt.Errorf("%s: prefix-sid applies to IPv4 and IPv6 of the default instance", where)
			}
			if o.SRv6 && slices.Contains(afoRouteFams, fam) {
				return fmt.Errorf("%s: encapsulation-type srv6 applies to VPNv4, VPNv6 and EVPN", where)
			}
			out[fam] = o
		}
		n.AFOptions = dropEmpty(out)
		return n.SlowPeer.validate(where) // bgp_slowpeer.go
	}
	backdoor := func(where string, l []string) error {
		for i, s := range l {
			p, err := netip.ParsePrefix(s)
			if err != nil {
				return fmt.Errorf("%sbackdoor %q: bad prefix", where, s)
			}
			l[i] = p.Masked().String()
		}
		return nil
	}
	var err error
	if bg := c.BGP; bg != nil {
		if bg.AFOptions, err = settle("bgp: ", bg.AFOptions, false); err != nil {
			return err
		}
		if err := bg.checkDomains(); err != nil {
			return err
		}
		if err := backdoor("bgp: ", bg.Backdoor); err != nil {
			return err
		}
		if err := bg.SlowPeer.validate("bgp"); err != nil {
			return err
		}
		for i := range bg.Neighbors {
			if err := neighbor("neighbor "+bg.Neighbors[i].Address, &bg.Neighbors[i], false); err != nil {
				return err
			}
		}
		for name, g := range bg.PeerGroups {
			if err := neighbor("peer-group "+name, &g, false); err != nil {
				return err
			}
			bg.PeerGroups[name] = g
		}
	}
	for vi := range c.VRFs {
		vb, where := c.VRFs[vi].BGP, "vrf "+c.VRFs[vi].Name+" "
		if vb == nil {
			continue
		}
		if vb.AFOptions, err = settle(where, vb.AFOptions, true); err != nil {
			return err
		}
		if err := backdoor(where, vb.Backdoor); err != nil {
			return err
		}
		each := func(who string, n *NeighborConfig) error {
			if err := neighbor(where+who, n, true); err != nil {
				return err
			}
			// a family the neighbor has no block for has no line to stand on
			if fams := vrfBlockFamilies(*n); len(n.AFOptions) > 0 {
				maps.DeleteFunc(n.AFOptions, func(fam string, _ NeighborAFOptions) bool { return !slices.Contains(fams, fam) })
				n.AFOptions = dropEmpty(n.AFOptions)
			}
			return nil
		}
		for i := range vb.Neighbors {
			if err := each("neighbor "+vb.Neighbors[i].Address, &vb.Neighbors[i]); err != nil {
				return err
			}
		}
		for name, g := range vb.PeerGroups { // bgp_vrfgroup.go
			if err := each("peer-group "+name, &g); err != nil {
				return err
			}
			vb.PeerGroups[name] = g
		}
	}
	return nil
}

// checkAFOptionMaps checks that the route-maps the options name exist (validatePolicy).
func (c *Config) checkAFOptionMaps(rm func(where, name string) error) error {
	speaker := func(where string, m map[string]BGPAFOptions) error {
		for _, fam := range sortedKeys(m) {
			if err := rm(where+"address-family "+fam+" table-map", m[fam].TableMap); err != nil {
				return err
			}
		}
		return nil
	}
	neighbor := func(where string, n NeighborConfig) error {
		for _, fam := range sortedKeys(n.AFOptions) {
			if err := rm(where+" address-family "+fam+" unsuppress-map", n.AFOptions[fam].UnsuppressMap); err != nil {
				return err
			}
		}
		return nil
	}
	if bg := c.BGP; bg != nil {
		if err := speaker("", bg.AFOptions); err != nil {
			return err
		}
		for _, n := range bg.Neighbors {
			if err := neighbor("neighbor "+n.Address, n); err != nil {
				return err
			}
		}
		for _, name := range sortedKeys(bg.PeerGroups) {
			if err := neighbor("peer-group "+name, bg.PeerGroups[name]); err != nil {
				return err
			}
		}
	}
	for _, v := range c.VRFs {
		if v.BGP == nil {
			continue
		}
		if err := speaker("vrf "+v.Name+" ", v.BGP.AFOptions); err != nil {
			return err
		}
		for _, n := range v.BGP.Neighbors {
			if err := neighbor("vrf "+v.Name+" neighbor "+n.Address, n); err != nil {
				return err
			}
		}
		for _, name := range sortedKeys(v.BGP.PeerGroups) {
			if err := neighbor("vrf "+v.Name+" peer-group "+name, v.BGP.PeerGroups[name]); err != nil {
				return err
			}
		}
	}
	return nil
}

// vrfAFOptions is the options of a VRF's instance: its own, and those of the VPN family,
// which hold for every VRF, as on IOS.
func (c *Config) vrfAFOptions(own map[string]BGPAFOptions) map[string]BGPAFOptions {
	out := map[string]BGPAFOptions{}
	for _, fam := range afoRouteFams {
		o, g := own[fam], c.BGP.AFOptions[fam+"-vpn"]
		o.Install = o.Install || g.Install
		o.SelectBackup = o.SelectBackup || g.SelectBackup
		o.SelectBestExternal = o.SelectBestExternal || g.SelectBestExternal
		out[fam] = o
	}
	return dropEmpty(out)
}

// ---------------------------------------------------------------- grammar

func bgpAFOptionsGrammar(g map[string]*cliNode) {
	fam := func(b *iosB) string {
		if b.bgpAF == "" {
			return "ipv4"
		}
		return b.bgpAF
	}
	opt := func(f func(o *BGPAFOptions, t []string)) func(b *iosB, t []string) error {
		return func(b *iosB, t []string) error {
			b.c.BGP.setAFOptions(fam(b), func(o *BGPAFOptions) { f(o, t) })
			return nil
		}
	}
	// "neighbor X ..." of an address family
	nopt := func(f func(o *NeighborAFOptions, t []string)) func(b *iosB, t []string) error {
		return func(b *iosB, t []string) error {
			b.neighbor(t[1]).setAFOptions(fam(b), func(o *NeighborAFOptions) { f(o, t) })
			return nil
		}
	}
	speaker := func() []*cliNode {
		return []*cliNode{
			kw("bgp", "BGP specific commands",
				kw("additional-paths", "Paths beside the best one",
					kw("install", "Install a backup path with the best one (prefix independent convergence)").set(opt(func(o *BGPAFOptions, _ []string) { o.Install = true })),
					kw("select", "Paths to choose beside the best one",
						kw("backup", "The best path with another next hop").set(opt(func(o *BGPAFOptions, _ []string) { o.SelectBackup = true })),
						kw("best-external", "The best external path: advertised to iBGP neighbors when the best path is internal").set(opt(func(o *BGPAFOptions, _ []string) { o.SelectBestExternal = true })))),
				kw("dmzlink-bw", "Share traffic over multiple paths in proportion to their link bandwidth community").set(opt(func(o *BGPAFOptions, _ []string) { o.DMZLinkBW = true }))),
			kw("table-map", "Route-map applied to BGP routes on their way to the routing table",
				param("WORD", "Route-map name").set(opt(func(o *BGPAFOptions, t []string) { o.TableMap, o.TableMapFilter = t[1], false })).key(1).
					with(kw("filter", "Do not install the routes the route-map denies").set(opt(func(o *BGPAFOptions, t []string) { o.TableMap, o.TableMapFilter = t[1], true })).key(1))),
		}
	}
	neighbor := func() []*cliNode {
		orf := nopt(func(o *NeighborAFOptions, t []string) { o.ORF = t[5] })
		dirs := func() []*cliNode {
			return []*cliNode{
				kw("send", "Send this router's inbound prefix-list to the neighbor").set(orf).key(5),
				kw("receive", "Filter what the neighbor gets with the prefix-list it sends").set(orf).key(5),
				kw("both", "Send and receive").set(orf).key(5),
			}
		}
		return []*cliNode{
			kw("capability", "Advertise capability to the peer",
				kw("orf", "Outbound route filtering (RFC 5291)",
					kw("prefix-list", "Prefix-list ORF (RFC 5292)", dirs()...))),
			kw("advertise", "Advertise other paths than the best one",
				kw("best-external", "The best external path when the best path is internal").set(nopt(func(o *NeighborAFOptions, _ []string) { o.BestExternal = true }))),
			kw("aigp", "Exchange the accumulated IGP metric (RFC 7311) with this neighbor",
				kw("send", "Neighbors that do not understand it",
					kw("med", "Send the accumulated metric as MED").set(nopt(func(o *NeighborAFOptions, _ []string) { o.AIGPSendMED = true })))).
				set(nopt(func(o *NeighborAFOptions, _ []string) { o.AIGP = true })),
			kw("dmzlink-bw", "Give the routes of this directly connected neighbor the bandwidth of the link").set(nopt(func(o *NeighborAFOptions, _ []string) { o.DMZLinkBW = true })),
			kw("unsuppress-map", "Advertise routes that a summary-only aggregate suppresses",
				param("WORD", "Route-map of the routes to advertise").set(nopt(func(o *NeighborAFOptions, t []string) { o.UnsuppressMap = t[3] }))),
		}
	}
	for _, mode := range []string{modeBGPAF, modeBGPVRF} {
		mergeNodes(g[mode], speaker())
		for _, p := range childNamed(g[mode], "neighbor").children {
			mergeNodes(p, neighbor())
		}
	}
	addBorderGrammar(g, opt, nopt) // evpn_border.go
	mergeNodes(g[modeBGPAF], []*cliNode{kw("segment-routing", "Segment routing",
		kw("mpls", "Give labeled unicast routes the label of their prefix SID (RFC 8669)").set(opt(func(o *BGPAFOptions, _ []string) { o.SegmentRoutingMPLS = true })))})
	for _, p := range childNamed(g[modeBGPAF], "neighbor").children {
		mergeNodes(p, []*cliNode{kw("prefix-sid", "Exchange BGP prefix SIDs of labeled unicast routes with an external neighbor",
			kw("disable", "Do not exchange them, not with an internal neighbor either").set(nopt(func(o *NeighborAFOptions, _ []string) { o.PrefixSID = "disable" })).key(2)).
			set(nopt(func(o *NeighborAFOptions, _ []string) { o.PrefixSID = "enable" })).key(2)})
	}
	// a VRF's multipath limits; the default instance has them under router bgp
	mergeNodes(g[modeBGPVRF], []*cliNode{kw("maximum-paths", "Forward packets over multiple paths",
		param("<1-64>", "Number of paths").set(opt(func(o *BGPAFOptions, t []string) { o.MaximumPathsEBGP = atoi(t[1]) })),
		kw("ibgp", "Paths from internal neighbors and other PEs", param("<1-64>", "Number of paths").set(opt(func(o *BGPAFOptions, t []string) { o.MaximumPathsIBGP = atoi(t[2]) })))),
		kw("advertise", "Exchange the routes of the VRF in another address family too",
			kw("l2vpn", "Layer 2 VPN", kw("evpn", "EVPN prefix routes (type 5) with the VRF's MPLS label").set(opt(func(o *BGPAFOptions, _ []string) { o.AdvertiseEVPN = true })))),
		kw("export-gateway-ip", "Name the gateway of a route in its EVPN prefix route (type 5), so that others follow it when it moves").set(opt(func(o *BGPAFOptions, _ []string) { o.ExportGatewayIP = true }))})
	mergeNodes(g[modeBGPAF], []*cliNode{kw("enable-resolve-overlay-index", "Route to the gateway named in an EVPN prefix route (type 5), wherever it is, not to the VTEP that sent it").set(opt(func(o *BGPAFOptions, _ []string) { o.ResolveOverlayIndex = true }))})

	for _, mode := range []string{modeBGP, modeBGPAF, modeBGPVRF} {
		for _, p := range childNamed(g[mode], "network").children {
			switch p.word {
			case "A.B.C.D":
				mergeNodes(childNamed(p, "mask").children[0], []*cliNode{backdoorNode()})
			default:
				mergeNodes(p, []*cliNode{backdoorNode()})
			}
		}
	}
	bg := childNamed(g[modeBGP], "bgp")
	mergeNodes(bg, append(slowPeerNodes(1, func(b *iosB, _ []string) *BGPSlowPeer { // bgp_slowpeer.go
		if b.c.BGP.SlowPeer == nil {
			b.c.BGP.SlowPeer = &BGPSlowPeer{}
		}
		return b.c.BGP.SlowPeer
	}),
		kw("suppress-fib-pending", "Advertise a learned route only once it is installed in the forwarding table").set(func(b *iosB, _ []string) error {
			b.c.BGP.SuppressFIBPending = true
			return nil
		}),
		kw("bestpath", "Change the default bestpath selection",
			kw("aigp", "Accumulated IGP metric (RFC 7311)",
				kw("ignore", "Do not compare it").set(func(b *iosB, _ []string) error { b.c.BGP.AIGPIgnore = true; return nil })))))
	for _, mode := range []string{modeBGP, modeBGPVRF} {
		for _, p := range childNamed(g[mode], "neighbor").children {
			mergeNodes(p, slowPeerNodes(2, func(b *iosB, t []string) *BGPSlowPeer {
				n := b.neighbor(t[1])
				if n.SlowPeer == nil {
					n.SlowPeer = &BGPSlowPeer{}
				}
				return n.SlowPeer
			}))
		}
	}
}

// mergeNodes adds nodes to n's children, into an existing keyword of the same name.
func mergeNodes(n *cliNode, nodes []*cliNode) {
	for _, x := range nodes {
		if old := childNamed(n, x.word); old != nil {
			mergeNodes(old, x.children)
			continue
		}
		n.children = append(n.children, x)
	}
}

func backdoorNode() *cliNode {
	return kw("backdoor", "Prefer an IGP route: give an eBGP route for the network the local distance (200)").set(func(b *iosB, t []string) error {
		p, err := networkArg(t[1 : len(t)-1])
		if err != nil {
			return err
		}
		b.c.BGP.Backdoor = appendUnique(b.c.BGP.Backdoor, p.String())
		return nil
	}).many()
}

// networkArg is the prefix of "A.B.C.D mask M" or "PREFIX".
func networkArg(t []string) (netip.Prefix, error) {
	if len(t) == 3 {
		bits, err := maskToBits(t[2])
		if err != nil {
			return netip.Prefix{}, err
		}
		a, err := netip.ParseAddr(t[0])
		if err != nil {
			return netip.Prefix{}, err
		}
		return netip.PrefixFrom(a, bits).Masked(), nil
	}
	p, err := netip.ParsePrefix(t[0])
	return p.Masked(), err
}

// ---------------------------------------------------------------- rendering

func renderBGPAFOptions(o BGPAFOptions) []string {
	var out []string
	for _, l := range []struct {
		on   bool
		text string
	}{{o.SelectBackup, "bgp additional-paths select backup"}, {o.SelectBestExternal, "bgp additional-paths select best-external"},
		{o.Install, "bgp additional-paths install"}, {o.DMZLinkBW, "bgp dmzlink-bw"},
		{o.AdvertiseEVPN, "advertise l2vpn evpn"}, {o.ExportGatewayIP, "export-gateway-ip"},
		{o.ResolveOverlayIndex, "enable-resolve-overlay-index"}, {o.SegmentRoutingMPLS, "segment-routing mpls"}} {
		if l.on {
			out = append(out, l.text)
		}
	}
	if o.TableMap != "" {
		l := "table-map " + o.TableMap
		if o.TableMapFilter {
			l += " filter"
		}
		out = append(out, l)
	}
	if o.MaximumPathsEBGP > 0 {
		out = append(out, fmt.Sprintf("maximum-paths %d", o.MaximumPathsEBGP))
	}
	if o.MaximumPathsIBGP > 0 {
		out = append(out, fmt.Sprintf("maximum-paths ibgp %d", o.MaximumPathsIBGP))
	}
	return append(out, renderBorder(o)...)
}

func renderNeighborAFOptions(name string, o NeighborAFOptions) []string {
	var out []string
	add := func(on bool, l string) {
		if on {
			out = append(out, "neighbor "+name+" "+l)
		}
	}
	add(o.ORF != "", "capability orf prefix-list "+o.ORF)
	add(o.BestExternal, "advertise best-external")
	add(o.AIGP, "aigp")
	add(o.AIGPSendMED, "aigp send med")
	add(o.DMZLinkBW, "dmzlink-bw")
	add(o.PeerType != "", "peer-type "+o.PeerType)
	add(o.UnsuppressMap != "", "unsuppress-map "+o.UnsuppressMap)
	add(o.SRv6, "encapsulation-type srv6")
	add(o.PrefixSID == "enable", "prefix-sid")
	add(o.PrefixSID == "disable", "prefix-sid disable")
	return out
}

// renderBackdoor lists the backdoor networks of one family ("ipv4" or "ipv6").
func renderBackdoor(l []string, fam string) []string {
	var out []string
	for _, s := range l {
		p, err := netip.ParsePrefix(s)
		switch {
		case err != nil:
		case fam == "ipv4" && p.Addr().Is4():
			out = append(out, fmt.Sprintf("network %s mask %s backdoor", p.Addr(), maskString(p.Bits())))
		case fam == "ipv6" && p.Addr().Is6():
			out = append(out, "network "+p.String()+" backdoor")
		}
	}
	return out
}

// renderBGPExtras is the new lines directly under router bgp.
func renderBGPExtras(bg *BGPConfig) []string {
	var out []string
	if bg.AIGPIgnore {
		out = append(out, "bgp bestpath aigp ignore")
	}
	if bg.SuppressFIBPending {
		out = append(out, "bgp suppress-fib-pending")
	}
	for _, l := range bg.SlowPeer.lines() {
		out = append(out, "bgp "+l)
	}
	return out
}

// afOptionsText names what is on, for "show".
func afOptionsText(o BGPAFOptions) string { return strings.Join(renderBGPAFOptions(o), ", ") }

// extrasChanged brings the routes in line with changed options of this file. Caller
// holds mu.
func (b *BGP) extrasChanged(old, cfg *BGPConfig) {
	b.fabricsChanged(old, cfg) // evpn_sites.go
	externals := func(c *BGPConfig) (out []string) {
		for _, n := range c.Neighbors {
			for f, o := range c.effective(n).AFOptions {
				if o.BestExternal {
					out = append(out, n.Address+" "+f)
				}
			}
		}
		slices.Sort(out)
		return
	}
	if jsonEqual(old.AFOptions, cfg.AFOptions) && slices.Equal(old.Backdoor, cfg.Backdoor) && old.AIGPIgnore == cfg.AIGPIgnore &&
		old.SuppressFIBPending == cfg.SuppressFIBPending && slices.Equal(externals(old), externals(cfg)) {
		return
	}
	if b.mrib != nil {
		b.mrib.TrackFIB(cfg.SuppressFIBPending) // bgp_fibpending.go
	}
	for _, n := range slices.Collect(maps.Keys(b.dests)) {
		d := b.dests[n]
		if d == nil {
			continue
		}
		was := d.fib
		b.recompute(n)
		if n.Fam == famIPv4 || n.Fam == famIPv6 {
			b.syncMainRIB(n.Prefix, d.best, d.multi)
			if b.fibFollow(n, d); d.fib != was && d.best != nil {
				b.notifyBest(n, d)
				for s := range b.sessions {
					b.exportTo(s, n, d.best)
				}
			}
		}
		b.offerVPNBackup(n, d) // bgp_pic.go
	}
	if old.afOptions(famIPv4).SegmentRoutingMPLS != cfg.afOptions(famIPv4).SegmentRoutingMPLS || old.afOptions(famIPv6).SegmentRoutingMPLS != cfg.afOptions(famIPv6).SegmentRoutingMPLS {
		b.sidScan() // bgp_prefixsid.go
	}
	for f := range b.families(old, cfg) {
		if old.afOptions(f).DMZLinkBW != cfg.afOptions(f).DMZLinkBW { // the sum of the bandwidths is sent
			for s := range b.sessions {
				b.resendFamily(s, f)
			}
		}
	}
}

func (b *BGP) families(cs ...*BGPConfig) map[afiSafi]bool {
	out := map[afiSafi]bool{}
	for _, f := range []afiSafi{famIPv4, famIPv6, famVPNv4, famVPNv6} {
		for _, c := range cs {
			out[f] = out[f] || c.afOptions(f) != BGPAFOptions{}
		}
	}
	return out
}
