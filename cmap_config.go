package main

// Crypto maps: IPsec that is chosen by an access list on the interface traffic leaves by,
// instead of by a route into a tunnel interface. See docs/ipsec.md, "Crypto maps". This
// file has the model and turns the maps bound to interfaces into what the IKE engine
// (ike_cmap.go) and the kernel (xfrm_cmap.go) need. Only IKEv2 exists here.

import (
	"cmp"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"
)

// CryptoMap is "crypto map [ipv6] NAME", or "crypto dynamic-map NAME".
type CryptoMap struct {
	Name         string           `json:"name"`
	IPv6         bool             `json:"ipv6,omitempty"`
	LocalAddress string           `json:"local_address,omitempty"` // interface
	Entries      []CryptoMapEntry `json:"entries,omitempty"`
	FailClose    *GKMFailClose    `json:"gkm_fail_close,omitempty"` // of a map for a GETVPN group
}

type CryptoMapEntry struct {
	Seq         int      `json:"sequence"`
	Dynamic     string   `json:"dynamic,omitempty"` // the dynamic map that this entry stands for
	Description string   `json:"description,omitempty"`
	List        string   `json:"match_address,omitempty"`
	Peers       []string `json:"peers,omitempty"`
	DefaultPeer string   `json:"default_peer,omitempty"` // one of Peers: tried first
	IPsecParams
	IdleTime      int    `json:"idle_time,omitempty"`     // seconds, 0: never
	ReverseRoute  string `json:"reverse_route,omitempty"` // "", yes, static
	RouteTag      int    `json:"reverse_route_tag,omitempty"`
	RouteDistance int    `json:"reverse_route_distance,omitempty"` // 0: 1
	RouteGateway  string `json:"reverse_route_gateway,omitempty"`  // "": the peer

	GKM   bool   `json:"gkm,omitempty"` // the traffic of a GETVPN group (gkm_config.go)
	Group string `json:"gkm_group,omitempty"`
}

// CryptoMapBinding is "[ipv6] crypto map NAME" on an interface.
type CryptoMapBinding struct {
	Interface string `json:"interface"`
	Map       string `json:"map"`
	IPv6      bool   `json:"ipv6,omitempty"`
}

const cmapNoIKEv1 = "only IKEv2 is supported, there is no IKEv1 (\"crypto isakmp\")"

// noIKEv1 is the answer to "crypto isakmp" and "show crypto isakmp".
func noIKEv1(before []string, tok string) error {
	if len(before) == 0 || before[len(before)-1] != "crypto" || len(tok) < 3 || !strings.HasPrefix("isakmp", tok) {
		return nil
	}
	return &cliError{"% " + cmapNoIKEv1 + ": use \"crypto ikev2\"", -1}
}

// incomplete says what an entry of a crypto map lacks. A map is typed line by line, while
// it is in use too: as long as an entry is incomplete, what its list permits is dropped.
func (e CryptoMapEntry) incomplete(dynamic bool) string {
	switch {
	case e.Dynamic != "" || e.GKM:
		return ""
	case e.List == "":
		return "match address is missing: it protects nothing"
	case e.IKEProfile == "":
		return "set ikev2-profile is missing (" + cmapNoIKEv1 + "): its traffic is dropped"
	case len(e.Peers) == 0 && !dynamic:
		return "set peer is missing: its traffic is dropped"
	}
	return ""
}

// cryptoMapWarnings names the incomplete entries of the maps that are in use.
func (c *IPsecConfig) cryptoMapWarnings() (out []string) {
	for _, m := range c.CryptoMaps {
		if !slices.ContainsFunc(c.MapBindings, func(b CryptoMapBinding) bool { return b.Map == m.Name && b.IPv6 == m.IPv6 }) {
			continue
		}
		for _, e := range m.Entries {
			if why := e.incomplete(false); why != "" {
				out = append(out, fmt.Sprintf("%s %d: %s", m.words(), e.Seq, why))
			}
			if d := c.dynamicMap(e.Dynamic); e.Dynamic != "" && d != nil {
				for _, x := range d.Entries {
					if why := x.incomplete(true); why != "" {
						out = append(out, fmt.Sprintf("crypto dynamic-map %s %d: %s", d.Name, x.Seq, why))
					}
				}
			}
		}
	}
	return out
}

func (m CryptoMap) words() string {
	if m.IPv6 {
		return "crypto map ipv6 " + m.Name
	}
	return "crypto map " + m.Name
}

func (c *IPsecConfig) cryptoMap(name string, v6 bool) *CryptoMap {
	if c == nil {
		return nil
	}
	for i := range c.CryptoMaps {
		if m := &c.CryptoMaps[i]; m.Name == name && m.IPv6 == v6 {
			return m
		}
	}
	return nil
}

func (c *IPsecConfig) dynamicMap(name string) *CryptoMap {
	for i := range c.DynamicMaps {
		if m := &c.DynamicMaps[i]; m.Name == name {
			return m
		}
	}
	return nil
}

// sortMaps puts entries and bindings in one order, whatever wrote the configuration.
func (c *IPsecConfig) sortMaps() {
	if c == nil {
		return
	}
	for _, l := range [][]CryptoMap{c.CryptoMaps, c.DynamicMaps} {
		for _, m := range l {
			slices.SortStableFunc(m.Entries, func(a, b CryptoMapEntry) int { return a.Seq - b.Seq })
		}
	}
	slices.SortStableFunc(c.MapBindings, func(a, b CryptoMapBinding) int {
		if n := strings.Compare(a.Interface, b.Interface); n != 0 || a.IPv6 == b.IPv6 {
			return n
		}
		return map[bool]int{false: -1, true: 1}[a.IPv6]
	})
}

// checkMaps checks what is wrong whether a map is used or not.
func (c *IPsecConfig) checkMaps(name func(kind, s string) error) error {
	check := func(m CryptoMap, words string, dynamic bool) error {
		if err := name(strings.TrimSuffix(words, " "+m.Name), m.Name); err != nil {
			return err
		}
		seqs := map[int]bool{}
		for _, e := range m.Entries {
			who := fmt.Sprintf("%s %d", words, e.Seq)
			if e.Seq < 1 || e.Seq > 65535 {
				return fmt.Errorf("%s: the sequence number must be 1-65535", who)
			}
			if seqs[e.Seq] {
				return fmt.Errorf("%s is there twice", who)
			}
			seqs[e.Seq] = true
			if err := cmp.Or(e.checkGKM(who, m.IPv6, dynamic), e.check(who, m.IPv6, dynamic)); err != nil {
				return err
			}
			if e.GKM != m.Entries[0].GKM || m.FailClose != nil && !e.GKM {
				return fmt.Errorf("%s: a crypto map is for a group (gkm) or for peers (ipsec-isakmp), not both", who)
			}
		}
		return nil
	}
	seen := map[string]bool{}
	for _, m := range c.CryptoMaps {
		if seen[m.words()] {
			return fmt.Errorf("%s is there twice", m.words())
		}
		seen[m.words()] = true
		if err := check(m, m.words(), false); err != nil {
			return err
		}
	}
	for _, m := range c.DynamicMaps {
		words := "crypto dynamic-map " + m.Name
		if seen[words] {
			return fmt.Errorf("%s is there twice", words)
		}
		seen[words] = true
		if m.IPv6 || m.LocalAddress != "" {
			return fmt.Errorf("%s: a dynamic map has no address family or local-address: the crypto map that uses it has", words)
		}
		if err := check(m, words, true); err != nil {
			return err
		}
	}
	bound := map[CryptoMapBinding]bool{}
	for _, b := range c.MapBindings {
		k := CryptoMapBinding{Interface: b.Interface, IPv6: b.IPv6}
		if bound[k] {
			return fmt.Errorf("interface %s has two crypto maps for %s", b.Interface, ipVersion(b.IPv6))
		}
		bound[k] = true
	}
	return nil
}

func (e CryptoMapEntry) check(who string, v6, dynamic bool) error {
	if err := e.IPsecParams.check(who); err != nil {
		return err
	}
	if e.Dynamic != "" {
		x := e
		x.Seq, x.Dynamic, x.Description = 0, "", ""
		if dynamic {
			return fmt.Errorf("%s: a dynamic map cannot use another", who)
		}
		if x.List != "" || x.Peers != nil || x.IKEProfile != "" || x.TransformSets != nil || x.PFS != 0 || x.Lifetime != 0 ||
			x.Kilobytes != 0 || x.Replay != nil || x.IdleTime != 0 || x.ReverseRoute != "" || x.ResponderOnly {
			return fmt.Errorf("%s: its settings are those of crypto dynamic-map %s", who, e.Dynamic)
		}
	}
	if dynamic && len(e.Peers) > 0 {
		return fmt.Errorf("%s: a dynamic map has no peers: the ikev2 profile says who may connect", who)
	}
	seen := map[netip.Addr]bool{}
	for _, s := range e.Peers {
		a, err := netip.ParseAddr(s)
		if err != nil || a.Zone() != "" || a.IsUnspecified() || a.IsMulticast() || a.IsLinkLocalUnicast() {
			return fmt.Errorf("%s: set peer %s: not the address of a peer", who, s)
		}
		if a.Is4() == v6 {
			return fmt.Errorf("%s: set peer %s: the map is for %s", who, s, ipVersion(v6))
		}
		if seen[a] {
			return fmt.Errorf("%s: peer %s is there twice", who, s)
		}
		seen[a] = true
	}
	if e.DefaultPeer != "" && !slices.Contains(e.Peers, e.DefaultPeer) {
		return fmt.Errorf("%s: the default peer %s is not one of its peers", who, e.DefaultPeer)
	}
	if e.IdleTime != 0 && (e.IdleTime < 60 || e.IdleTime > 86400) {
		return fmt.Errorf("%s: idle-time must be 60-86400", who)
	}
	if !slices.Contains([]string{"", "yes", "static"}, e.ReverseRoute) {
		return fmt.Errorf("%s: reverse_route must be yes or static", who)
	}
	if e.ReverseRoute == "static" && dynamic {
		return fmt.Errorf("%s: reverse-route static needs a known peer, which a dynamic map does not have", who)
	}
	if e.RouteDistance < 0 || e.RouteDistance > 255 || e.RouteTag < 0 || e.RouteTag > 1<<32-1 {
		return fmt.Errorf("%s: reverse-route distance must be 1-255 and tag 1-4294967295", who)
	}
	if e.RouteGateway != "" {
		if a, err := netip.ParseAddr(e.RouteGateway); err != nil || a.Zone() != "" || !a.IsGlobalUnicast() {
			return fmt.Errorf("%s: reverse-route remote-peer %s: not an address", who, e.RouteGateway)
		} else if !dynamic && a.Is4() == v6 {
			return fmt.Errorf("%s: reverse-route remote-peer %s: the map is for %s", who, e.RouteGateway, ipVersion(v6))
		}
	}
	return nil
}

// ---------------------------------------------------------------- compiled

// cmapESP are the settings of an entry's ESP SAs.
type cmapESP struct {
	ESP                      []ikePropConf
	PFS                      uint16
	Replay                   int
	Transport, NeedTransport bool
	Life                     time.Duration
	Bytes                    uint64
}

type cmapRoute struct {
	On, Static bool
	Tag        uint32
	Distance   int
	Gateway    netip.Addr // invalid: the peer
}

type cmapEntryConf struct {
	Seq, DynSeq int // DynSeq: of the dynamic map's entry, else 0
	List        string
	Profile     string
	Conns       []string // the connections to its peers by preference, or the template; none: incomplete
	ESP         cmapESP
	Passive     bool
	Idle        time.Duration
	Route       cmapRoute
}

func (e cmapEntryConf) dynamic() bool { return e.DynSeq != 0 }

// cmapConf is a map as it works on an interface, or on several that share a
// "local-address".
type cmapConf struct {
	Name    string // "VPN@eth0"
	Map     string
	V6      bool
	VRF     string
	Source  string // interface with the local address
	Ifaces  []string
	Entries []cmapEntryConf
	Flows   []cmapFlowConf
	Items   []cmapItem
}

// cmapIfaceProblem says why an interface cannot have a crypto map.
func cmapIfaceProblem(c *Config, name string) string {
	switch {
	case isLoopback(name):
		return "a loopback sends nothing: bind the map to the interface that traffic leaves by, and name the loopback with \"crypto map NAME local-address\""
	case isVTemplate(name):
		return "a virtual-template has its own IPsec"
	}
	for _, ic := range c.Interfaces {
		if ic.Name == name && ic.GRE.protected() {
			return "the tunnel already has IPsec (tunnel protection)"
		}
	}
	return ""
}

// cryptoMaps compiles the maps that are bound to interfaces, with one connection for
// each peer. An error names the map.
func cryptoMaps(c *Config) (maps []cmapConf, conns []ikeConnConf, err error) {
	if c.IPsec == nil {
		return nil, nil, nil
	}
	for _, b := range c.IPsec.MapBindings {
		fail := func(err error) ([]cmapConf, []ikeConnConf, error) {
			return nil, nil, fmt.Errorf("interface %s: %s: %w", b.Interface, CryptoMap{Name: b.Map, IPv6: b.IPv6}.words(), err)
		}
		if why := cmapIfaceProblem(c, b.Interface); why != "" {
			return fail(errors.New(why))
		}
		m := c.IPsec.cryptoMap(b.Map, b.IPv6)
		if m == nil || len(m.Entries) == 0 {
			if m != nil && m.gkm() {
				continue // planGKM says what it lacks
			}
			return fail(errors.New("there is no such map, or it has no entries"))
		}
		if m.gkm() {
			continue // gkm_config.go
		}
		src := orStr(m.LocalAddress, b.Interface)
		vrf := c.vrfOf(b.Interface)
		if c.vrfOf(src) != vrf {
			return fail(fmt.Errorf("local-address %s is not in the VRF of the interface", src))
		}
		name := m.Name + "@" + src
		if m.IPv6 {
			name = "ipv6 " + name
		}
		if i := slices.IndexFunc(maps, func(x cmapConf) bool { return x.Name == name }); i >= 0 {
			maps[i].Ifaces = append(maps[i].Ifaces, b.Interface) // "local-address": they share the SAs
			continue
		}
		x := cmapConf{Name: name, Map: m.Name, V6: m.IPv6, VRF: vrf, Source: src, Ifaces: []string{b.Interface}}
		cc, err := x.compile(c, m)
		if err != nil {
			return fail(err)
		}
		maps, conns = append(maps, x), append(conns, cc...)
	}
	return maps, conns, nil
}

func (x *cmapConf) compile(c *Config, m *CryptoMap) (conns []ikeConnConf, err error) {
	type step struct {
		e   CryptoMapEntry
		dyn int
	}
	var steps []step
	entries := slices.Clone(m.Entries)
	bySeq := func(a, b CryptoMapEntry) int { return a.Seq - b.Seq }
	slices.SortFunc(entries, bySeq)
	for _, e := range entries {
		if e.Dynamic == "" {
			steps = append(steps, step{e, 0})
			continue
		}
		d := c.IPsec.dynamicMap(e.Dynamic)
		if d == nil || len(d.Entries) == 0 {
			return nil, fmt.Errorf("entry %d: no crypto dynamic-map %s, or it has no entries", e.Seq, e.Dynamic)
		}
		list := slices.Clone(d.Entries)
		slices.SortFunc(list, bySeq)
		for _, de := range list {
			n := de.Seq
			de.Seq = e.Seq
			steps = append(steps, step{de, n})
		}
	}
	src, _ := tunnelSourceFamily(c.Interfaces, x.Source, x.V6)
	shut := slices.ContainsFunc(c.Interfaces, func(ic InterfaceConf) bool { return ic.Name == x.Source && ic.Shutdown })
	var lists [][]cmapRule
	profile := map[string]string{}
	for _, s := range steps {
		who := fmt.Sprintf("entry %d", s.e.Seq)
		if s.dyn != 0 {
			who += fmt.Sprintf(" (dynamic map entry %d)", s.dyn)
		}
		fail := func(format string, a ...any) ([]ikeConnConf, error) {
			return nil, fmt.Errorf(who+": "+format, a...)
		}
		if s.e.List == "" {
			continue // incomplete: nothing is said about any traffic
		}
		rules, err := cmapRules(c.Firewall, s.e.List, x.V6)
		if err != nil {
			return fail("%w", err)
		}
		lists = append(lists, rules)
		if s.e.incomplete(s.dyn != 0) != "" { // without connections: blocked
			x.Entries = append(x.Entries, cmapEntryConf{Seq: s.e.Seq, DynSeq: s.dyn, List: s.e.List, Passive: true})
			continue
		}
		k, ok := c.IPsec.ikeProfile(s.e.IKEProfile)
		if !ok {
			return fail("no crypto ikev2 profile %s", s.e.IKEProfile)
		}
		e := cmapEntryConf{Seq: s.e.Seq, DynSeq: s.dyn, List: s.e.List, Profile: k.Name, Passive: s.e.ResponderOnly || s.dyn != 0,
			Idle: time.Duration(s.e.IdleTime) * time.Second}
		if s.e.ReverseRoute != "" {
			e.Route = cmapRoute{On: true, Static: s.e.ReverseRoute == "static", Tag: uint32(s.e.RouteTag), Distance: max(s.e.RouteDistance, 1)}
			e.Route.Gateway, _ = netip.ParseAddr(s.e.RouteGateway)
			if e.Route.Gateway.IsValid() && e.Route.Gateway.Is4() == x.V6 {
				return fail("reverse-route remote-peer %s: the map is for %s", s.e.RouteGateway, ipVersion(x.V6))
			}
		}
		base := ikeConnConf{VRF: x.VRF, Source: x.Source, Disabled: shut, CMap: x.Name, V4: !x.V6, V6: x.V6, Outer6: x.V6}
		if err := base.espParams(c.IPsec, s.e.IPsecParams); err != nil {
			return fail("%w", err)
		}
		e.ESP = cmapESP{base.ESP, base.PFS, base.Replay, base.Transport, base.NeedTransport, base.Life.Child, base.Life.ChildBytes}
		// what differs between entries is not the connection's
		base.ESP, base.PFS, base.Replay, base.Transport, base.NeedTransport, base.Passive = nil, 0, 0, false, false, false
		base.Life.Child, base.Life.ChildBytes = time.Hour, 0
		peers := slices.Clone(s.e.Peers)
		if i := slices.Index(peers, s.e.DefaultPeer); i > 0 {
			peers = slices.Insert(slices.Delete(peers, i, i+1), 0, s.e.DefaultPeer)
		}
		if s.dyn != 0 {
			peers = []string{""}
		}
		for _, p := range peers {
			cc := base
			cc.Name = x.Name + " dynamic"
			if cc.Dynamic = p == ""; !cc.Dynamic {
				cc.Remote = netip.MustParseAddr(p) // checked in checkMaps
				cc.Name = x.Name + " " + cc.Remote.String()
			}
			e.Conns = append(e.Conns, cc.Name)
			if old, ok := profile[cc.Name]; ok {
				if old != k.Name {
					return fail("another entry uses ikev2 profile %s with the same peers: one IKE SA serves both, so they need the same profile", old)
				}
				continue
			}
			profile[cc.Name] = k.Name
			if err := cc.ikeParams(c, k, src, false); err != nil {
				return fail("%w", err)
			}
			conns = append(conns, cc)
		}
		x.Entries = append(x.Entries, e)
	}
	x.Flows, x.Items, err = cmapCompile(lists)
	return conns, err
}

// validateCryptoMaps refuses maps whose peers another part of the configuration has
// too: an IKE message could not be told whose it is.
func validateCryptoMaps(c *Config, conns []ikeConnConf) error {
	local := func(x ikeConnConf) string {
		if a, err := tunnelSourceFamily(c.Interfaces, x.Source, x.Outer6 || x.Remote.Is6()); err == nil {
			return a
		}
		return x.Source
	}
	for i, a := range conns {
		for _, b := range conns[:i] {
			if a.CMap == "" && b.CMap == "" || a.VRF != b.VRF || a.Dynamic != b.Dynamic || local(a) != local(b) {
				continue
			}
			if a.Dynamic && a.Outer6 == b.Outer6 {
				return fmt.Errorf("%s and %s both accept peers with unknown addresses on the same local address: only one can", b.label(), a.label())
			}
			if !a.Dynamic && a.Remote == b.Remote {
				return fmt.Errorf("%s and %s are IPsec connections between the same addresses: only one can be", b.label(), a.label())
			}
		}
	}
	return nil
}

func (x ikeConnConf) label() string {
	if x.CMap != "" {
		return "crypto map " + x.Name
	}
	if g, ok := strings.CutPrefix(x.Name, "vpdn:"); ok {
		return "vpdn-group " + g
	}
	return "interface " + x.Name
}

// cryptoMapOn is the map bound to an interface.
func (c *Config) cryptoMapOn(iface string, v6 bool) string {
	if c.IPsec != nil {
		for _, b := range c.IPsec.MapBindings {
			if b.Interface == iface && b.IPv6 == v6 {
				return b.Map
			}
		}
	}
	return ""
}

// hasCryptoMap says whether traffic that leaves by the interface may be for IPsec.
func (c *Config) hasCryptoMap(iface string) bool {
	return c.cryptoMapOn(iface, false) != "" || c.cryptoMapOn(iface, true) != ""
}

// cryptoMaps lets the peers of the maps in: IKE and ESP.
func (a *allowList) cryptoMaps() {
	_, conns, err := cryptoMaps(a.c)
	if err != nil {
		return // validateIPsec says so
	}
	for _, x := range conns {
		m, ok := fromPeer(x.Remote.String())
		if x.Dynamic { // from anywhere, to the address of the map
			src, err := tunnelSourceFamily(a.c.Interfaces, x.Source, x.Outer6)
			if err == nil {
				m, err = nftPrefixMatch("daddr", src)
				m += " "
			}
			ok = err == nil
		}
		if ok && !x.Disabled {
			a.add("ipsec ikev2", "%sudp dport { 500, 4500 }", m)
			a.add("ipsec esp", "%smeta l4proto 50", m)
		}
	}
}
