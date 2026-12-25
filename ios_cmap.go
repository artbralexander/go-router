package main

// IOS grammar and rendering of crypto maps (cmap_config.go):
//
//	crypto dynamic-map ROAMING 10
//	 match address TO-BRANCHES
//	 set ikev2-profile BRANCHES
//	crypto map VPN local-address Loopback0
//	crypto map VPN 10 ipsec-isakmp
//	 match address TO-PARTNER
//	 set peer 198.51.100.1 default
//	 set peer 203.0.113.1
//	 set transform-set GCM
//	 set ikev2-profile PARTNER
//	 reverse-route static
//	crypto map VPN 65000 ipsec-isakmp dynamic ROAMING
//	interface GigabitEthernet0/0
//	 crypto map VPN

import (
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
)

const modeCryptoMap = "config-crypto-map"

// iosCMap is the parser's position: the entry whose lines are being read.
type iosCMap struct {
	dynamic    bool
	idx, entry int
}

func (b *iosB) mapEntry() *CryptoMapEntry {
	p := b.ipsec.cmap
	if p.dynamic {
		return &b.crypto().DynamicMaps[p.idx].Entries[p.entry]
	}
	return &b.crypto().CryptoMaps[p.idx].Entries[p.entry]
}

func (b *iosB) cryptoMapAt(name string, v6 bool) int {
	l := &b.crypto().CryptoMaps
	i := slices.IndexFunc(*l, func(m CryptoMap) bool { return m.Name == name && m.IPv6 == v6 })
	if i < 0 {
		*l = append(*l, CryptoMap{Name: name, IPv6: v6})
		i = len(*l) - 1
	}
	return i
}

func (m *CryptoMap) entryAt(seq int) int {
	i := slices.IndexFunc(m.Entries, func(e CryptoMapEntry) bool { return e.Seq >= seq })
	if i < 0 {
		i = len(m.Entries)
	}
	if i == len(m.Entries) || m.Entries[i].Seq != seq {
		m.Entries = slices.Insert(m.Entries, i, CryptoMapEntry{Seq: seq})
	}
	return i
}

// ipsecParamNodes are the "set" commands that an IPsec profile and a crypto map share.
func ipsecParamNodes(get func(b *iosB) *IPsecParams, lifetime ...*cliNode) []*cliNode {
	set := func(f func(p *IPsecParams, t []string)) func(*iosB, []string) error {
		return func(b *iosB, t []string) error { f(get(b), t); return nil }
	}
	var groups []*cliNode
	for _, n := range ikeGroupNumbers() {
		groups = append(groups, kw(fmt.Sprintf("group%d", n), ikeGroups[uint16(n)].name).set(set(func(p *IPsecParams, _ []string) { p.PFS = n })).key(2))
	}
	return []*cliNode{
		kw("transform-set", "Transform sets, the preferred first", param("WORD", "crypto ipsec transform-set name").
			set(set(func(p *IPsecParams, t []string) { p.TransformSets = slices.Clone(t[2:]) })).key(2).repeat()),
		kw("ikev2-profile", "Who the peer is", param("WORD", "crypto ikev2 profile name").set(set(func(p *IPsecParams, t []string) { p.IKEProfile = t[2] }))),
		kw("pfs", "A key exchange of its own for every rekeyed SA", groups...),
		kw("security-association", "Security associations", append([]*cliNode{
			kw("lifetime", "When to rekey",
				kw("seconds", "By time", param("<120-2592000>", "Seconds (3600)").set(set(func(p *IPsecParams, t []string) { p.Lifetime = atoi(t[4]) }))),
				kw("kilobytes", "By volume (no limit by default)", param("<2560-4294967295>", "Kilobytes").set(set(func(p *IPsecParams, t []string) {
					p.Kilobytes, _ = strconv.ParseInt(t[4], 10, 64)
				})))),
			kw("replay", "Replay protection",
				kw("window-size", "How far packets may be out of order", param("<32-4096>", "Packets (1024)").set(set(func(p *IPsecParams, t []string) {
					n := atoi(t[4])
					p.Replay = &n
				})).key(3)),
				kw("disable", "Accept replayed packets").set(set(func(p *IPsecParams, _ []string) { p.Replay = new(int) })).key(3))}, lifetime...)...)}
}

func addCryptoMapGrammar(g map[string]*cliNode, crypto *cliNode) {
	modePrompt[modeCryptoMap] = modeCryptoMap
	// at is the index of the map's name: one further after "ipv6"
	family := func(at int, v6 bool) *cliNode {
		entry := func(dynamic bool) func(b *iosB, t []string) error {
			return func(b *iosB, t []string) error {
				i := b.cryptoMapAt(t[at], v6)
				m := &b.crypto().CryptoMaps[i]
				b.ipsec.cmap = iosCMap{idx: i, entry: m.entryAt(atoi(t[at+1]))}
				if dynamic {
					*b.mapEntry() = CryptoMapEntry{Seq: atoi(t[at+1]), Dynamic: t[at+4]}
				} else {
					b.mapEntry().Dynamic = ""
				}
				return nil
			}
		}
		return param("WORD", "Crypto map name",
			param("<1-65535>", "Sequence: the entry with the lowest that matches is used",
				kw("ipsec-isakmp", "IPsec with IKEv2 (there is no IKEv1)",
					kw("dynamic", "Peers with unknown addresses", param("WORD", "crypto dynamic-map name").set(entry(true)).key(at+2)),
				).enter(modeCryptoMap).set(entry(false)).key(at+2),
				gkmMapNode(at, v6)),
			gkmFailCloseNode(at, v6),
			kw("local-address", "The address of another interface, for IKE and ESP", interfaceParam("Interface").set(func(b *iosB, t []string) error {
				b.crypto().CryptoMaps[b.cryptoMapAt(t[at], v6)].LocalAddress = t[at+2]
				return nil
			})))
	}
	crypto.children = append(crypto.children,
		kw("map", "IPsec for what leaves an interface", kw("ipv6", "For IPv6 traffic", family(3, true)), family(2, false)),
		kw("dynamic-map", "Entries for peers with unknown addresses", param("WORD", "Dynamic map name",
			param("<1-65535>", "Sequence").enter(modeCryptoMap).set(func(b *iosB, t []string) error {
				i := enterNamed(&b.crypto().DynamicMaps, t[2], func(m CryptoMap) string { return m.Name }, func(n string) CryptoMap { return CryptoMap{Name: n} })
				b.ipsec.cmap = iosCMap{dynamic: true, idx: i, entry: b.crypto().DynamicMaps[i].entryAt(atoi(t[3]))}
				return nil
			}))))

	set := func(f func(e *CryptoMapEntry, t []string)) func(*iosB, []string) error {
		return func(b *iosB, t []string) error { f(b.mapEntry(), t); return nil }
	}
	peer := func(b *iosB, t []string) error {
		e := b.mapEntry()
		if b.ipsec.cmap.dynamic {
			return errors.New("a dynamic map has no peers: the ikev2 profile says who may connect")
		}
		if !slices.Contains(e.Peers, t[2]) {
			e.Peers = append(e.Peers, t[2])
		}
		if len(t) > 3 {
			if e.DefaultPeer != "" && e.DefaultPeer != t[2] {
				return fmt.Errorf("%s is the default peer already", e.DefaultPeer)
			}
			e.DefaultPeer = t[2]
		}
		return nil
	}
	peers := addrParam("Address of the peer", peer, kw("default", "Try this peer first").set(peer).key(3))
	for _, p := range peers {
		p.key(3)
	}
	route := func(b *iosB, t []string) error {
		e := b.mapEntry()
		e.ReverseRoute, e.RouteGateway = "yes", ""
		if t[len(t)-1] == "static" {
			e.ReverseRoute = "static"
		}
		if len(t) > 2 && t[1] == "remote-peer" {
			e.RouteGateway = t[2]
		}
		return nil
	}
	static := func() *cliNode {
		return kw("static", "Also while there are no SAs").set(route).key(1)
	}
	gateways := addrParam("Next hop to reach the peer", route, static())
	for _, p := range gateways {
		p.key(1)
	}
	g[modeCryptoMap] = kw("", "",
		kw("description", "Description of the entry", param("LINE", "Text").set(set(func(e *CryptoMapEntry, t []string) { e.Description = t[1] }))),
		kw("match", "Which traffic", kw("address", "Protect what an access list permits", param("WORD", "Extended access list").
			set(set(func(e *CryptoMapEntry, t []string) { e.List = t[2] })))),
		kw("responder-only", "Never start a negotiation").set(set(func(e *CryptoMapEntry, _ []string) { e.ResponderOnly = true })),
		kw("reverse-route", "Routes to the networks behind the peer", static(), kw("remote-peer", "Another next hop than the peer", gateways...)).set(route).key(1),
		kw("set", "Set values", append(ipsecParamNodes(func(b *iosB) *IPsecParams { return &b.mapEntry().IPsecParams },
			kw("idle-time", "Delete SAs that carry nothing", param("<60-86400>", "Seconds").set(set(func(e *CryptoMapEntry, t []string) { e.IdleTime = atoi(t[3]) })))),
			kw("peer", "The other end; the next one is tried when one does not answer", peers...),
			kw("reverse-route", "Values of the routes",
				kw("distance", "Administrative distance", param("<1-255>", "Distance (1)").set(set(func(e *CryptoMapEntry, t []string) { e.RouteDistance = atoi(t[3]) }))),
				kw("tag", "Route tag", param("<1-4294967295>", "Tag").set(set(func(e *CryptoMapEntry, t []string) { e.RouteTag = atoi(t[3]) })))))...))

	bind := func(v6 bool) *cliNode {
		at := 2
		if v6 {
			at = 3
		}
		return kw("crypto", "Encryption", kw("map", "Protect what leaves here, as a crypto map says", param("WORD", "Crypto map name").set(func(b *iosB, t []string) error {
			l := &b.crypto().MapBindings
			*l = slices.DeleteFunc(*l, func(x CryptoMapBinding) bool { return x.Interface == b.iface && x.IPv6 == v6 })
			*l = append(*l, CryptoMapBinding{Interface: b.iface, Map: t[at], IPv6: v6})
			return nil
		})))
	}
	iface := g[modeIf]
	iface.children = append(iface.children, bind(false))
	six := childNamed(iface, "ipv6")
	six.children = append(six.children, bind(true))
}

func renderCryptoMaps(c *IPsecConfig, w func(int, string, ...any), sep func()) {
	renderGKM(c, w, sep) // ios_gkm.go
	entry := func(e CryptoMapEntry) {
		if e.Description != "" {
			w(1, "description %s", e.Description)
		}
		if e.List != "" {
			w(1, "match address %s", e.List)
		}
		for _, p := range e.Peers {
			w(1, "set peer %s%s", p, map[bool]string{true: " default"}[p == e.DefaultPeer])
		}
		renderIPsecParams(e.IPsecParams, w)
		if e.IdleTime != 0 {
			w(1, "set security-association idle-time %d", e.IdleTime)
		}
		if e.RouteDistance != 0 {
			w(1, "set reverse-route distance %d", e.RouteDistance)
		}
		if e.RouteTag != 0 {
			w(1, "set reverse-route tag %d", e.RouteTag)
		}
		if e.ReverseRoute != "" {
			s := "reverse-route"
			if e.RouteGateway != "" {
				s += " remote-peer " + e.RouteGateway
			}
			w(1, "%s%s", s, map[bool]string{true: " static"}[e.ReverseRoute == "static"])
		}
		sep()
	}
	for _, m := range c.DynamicMaps {
		for _, e := range m.Entries {
			w(0, "crypto dynamic-map %s %d", m.Name, e.Seq)
			entry(e)
		}
	}
	for _, m := range c.CryptoMaps {
		if m.LocalAddress != "" {
			w(0, "%s local-address %s", m.words(), m.LocalAddress)
			sep()
		}
		renderGKMFailClose(m, w, sep)
		for _, e := range m.Entries {
			if e.GKM {
				renderGKMEntry(m, e, w, sep)
				continue
			}
			if e.Dynamic != "" {
				w(0, "%s %d ipsec-isakmp dynamic %s", m.words(), e.Seq, e.Dynamic)
				sep()
				continue
			}
			w(0, "%s %d ipsec-isakmp", m.words(), e.Seq)
			entry(e)
		}
	}
}

func renderIPsecParams(p IPsecParams, w func(int, string, ...any)) {
	if len(p.TransformSets) > 0 {
		w(1, "set transform-set %s", strings.Join(p.TransformSets, " "))
	}
	if p.IKEProfile != "" {
		w(1, "set ikev2-profile %s", p.IKEProfile)
	}
	if p.PFS != 0 {
		w(1, "set pfs group%d", p.PFS)
	}
	if p.Lifetime != 0 {
		w(1, "set security-association lifetime seconds %d", p.Lifetime)
	}
	if p.Kilobytes != 0 {
		w(1, "set security-association lifetime kilobytes %d", p.Kilobytes)
	}
	if r := p.Replay; r != nil {
		if *r == 0 {
			w(1, "set security-association replay disable")
		} else {
			w(1, "set security-association replay window-size %d", *r)
		}
	}
	if p.ResponderOnly {
		w(1, "responder-only")
	}
}

// renderCMapInterface adds the interface lines.
func renderCMapInterface(c *IPsecConfig, add func(iface, line string)) {
	if c == nil {
		return
	}
	for _, b := range c.MapBindings {
		add(b.Interface, map[bool]string{true: "ipv6 "}[b.IPv6]+"crypto map "+b.Map)
	}
}
