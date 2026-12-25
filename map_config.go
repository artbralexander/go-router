package main

// MAP domains and the tunnel interfaces that use them: model, validation, grammar and
// rendering. "nat64 map-t domain N" and its rules are IOS XE's; map-e, the forwarding
// rules, ea-bits and psid, and the tunnel lines are our own, for IOS XE is a border relay
// for MAP-T only.

import (
	"errors"
	"fmt"
	"math/bits"
	"net/netip"
	"slices"
	"strings"
)

const (
	modeMAPT = "map-t"
	modeMAPE = "map-e"

	modeMAPDomT = "config-nat64-mapt"
	modeMAPDomE = "config-nat64-mape"
	modeMAPRule = "config-nat64-map-rule"
)

func init() {
	modePrompt[modeMAPDomT], modePrompt[modeMAPDomE], modePrompt[modeMAPRule] = modeMAPDomT, modeMAPDomE, modeMAPRule
}

// MAPDomain is "nat64 map-t domain N" or "nat64 map-e domain N".
type MAPDomain struct {
	Mode        string        `json:"mode"` // map-t, map-e
	ID          int           `json:"id"`
	DMR         string        `json:"default_mapping_rule,omitempty"` // MAP-T
	BorderRelay string        `json:"border_relay,omitempty"`         // MAP-E
	Basic       *MAPRuleConf  `json:"basic_mapping_rule,omitempty"`
	Forward     []MAPRuleConf `json:"forwarding_mapping_rules,omitempty"` // by ID
}

// MAPRuleConf is a mapping rule. EABits is computed when it is not given: the rest of the
// IPv4 address and the port set identifier.
type MAPRuleConf struct {
	ID         int    `json:"id,omitempty"` // forwarding rules
	IPv6       string `json:"ipv6_prefix,omitempty"`
	IPv4       string `json:"ipv4_prefix,omitempty"`
	ShareRatio int    `json:"share_ratio,omitempty"` // 0 is 1: whole addresses
	StartPort  *int   `json:"start_port,omitempty"`  // nil is 1024
	EABits     *int   `json:"ea_bits,omitempty"`
	PSID       *int   `json:"psid,omitempty"`
}

// MAPTunnel is what "tunnel map ..." says.
type MAPTunnel struct {
	Domain    int    `json:"domain,omitempty"` // 0 with DHCP, or when missing
	DHCP      bool   `json:"dhcp,omitempty"`   // the rules come from DHCPv6
	Relay     bool   `json:"border_relay,omitempty"`
	Hub       bool   `json:"hub_and_spoke,omitempty"` // no direct traffic between customers
	EndPrefix string `json:"end_user_prefix,omitempty"`
}

func (g *GREConfig) mapTunnel() MAPTunnel {
	if g.MAP == nil {
		return MAPTunnel{}
	}
	return *g.MAP
}

func (g *GREConfig) isMAP() bool { return g.Mode == modeMAPT || g.Mode == modeMAPE }

func (c *Config) mapDomain(mode string, id int) *MAPDomain {
	for i := range c.MAPDomains {
		if d := &c.MAPDomains[i]; d.Mode == mode && d.ID == id {
			return d
		}
	}
	return nil
}

func (r *MAPRuleConf) startPort() int {
	if r.StartPort == nil {
		return 1024
	}
	return *r.StartPort
}

// mapIncomplete is what a rule lacks whose other lines are there already. Lines are typed
// one by one, so it is no error of the configuration: the rule is inactive until then.
// Lines that contradict each other are one.
type mapIncomplete string

func (e mapIncomplete) Error() string { return string(e) }

func isMAPIncomplete(err error) bool {
	var e mapIncomplete
	return errors.As(err, &e)
}

// rule is the rule the lines describe.
func (r *MAPRuleConf) rule() (mapRule, error) {
	var m mapRule
	if r.IPv6 == "" || r.IPv4 == "" {
		return m, mapIncomplete("needs an ipv6-prefix and an ipv4-prefix")
	}
	var err1, err2 error
	m.V6, err1 = netip.ParsePrefix(r.IPv6)
	m.V4, err2 = netip.ParsePrefix(r.IPv4)
	if err := errors.Join(err1, err2); err != nil {
		return m, err
	}
	ratio, start := max(1, r.ShareRatio), r.startPort()
	if ratio&(ratio-1) != 0 || ratio > 1<<16 {
		return m, fmt.Errorf("share-ratio %d is no power of two", ratio)
	}
	if start != 0 && (start&(start-1) != 0 || start > 1<<15) {
		return m, fmt.Errorf("start-port %d is neither 0 nor a power of two", start)
	}
	k := bits.TrailingZeros(uint(ratio))
	if start != 0 {
		m.Offset = 16 - bits.TrailingZeros(uint(start))
	}
	if ratio == 1 {
		m.Offset = 0
	}
	switch {
	case r.EABits != nil:
		m.EA = *r.EABits
	case r.PSID == nil:
		m.EA = 32 - m.V4.Bits() + k
	}
	if m.EA == 0 {
		m.PSIDLen = k
		if r.PSID != nil {
			m.PSID = uint16(*r.PSID)
		} else if k > 0 {
			return m, mapIncomplete(fmt.Sprintf("ea-bits 0 and share-ratio %d need a psid", ratio))
		}
		if m.PSID != 0 && r.ShareRatio == 0 {
			return m, mapIncomplete(fmt.Sprintf("psid %d needs port-parameters", m.PSID))
		}
		if m.V4.Bits() != 32 && k > 0 {
			return m, errors.New("ea-bits 0 with shared ports needs an ipv4-prefix of length 32")
		}
	} else if r.PSID != nil {
		return m, errors.New("psid is for a rule without embedded address bits: the IPv6 prefix says it otherwise")
	}
	out, err := newMapRule(m)
	if err == nil && out.PSIDLen != k && r.ShareRatio == 0 {
		return out, mapIncomplete(fmt.Sprintf("ea-bits %d and the ipv4-prefix need port-parameters share-ratio %d", m.EA, 1<<out.PSIDLen))
	}
	if err == nil && out.PSIDLen != k {
		err = fmt.Errorf("ea-bits %d and the ipv4-prefix leave %d bits for the port set, share-ratio %d needs %d", m.EA, out.PSIDLen, ratio, k)
	}
	return out, err
}

func (d *MAPDomain) name() string { return fmt.Sprintf("nat64 %s domain %d", d.Mode, d.ID) }

func validateMAPDomains(c *Config) error {
	type key struct {
		mode string
		id   int
	}
	seen := map[key]bool{}
	for i := range c.MAPDomains {
		d := &c.MAPDomains[i]
		if d.Mode != modeMAPT && d.Mode != modeMAPE || d.ID < 1 || d.ID > 128 {
			return fmt.Errorf("MAP domain %s %d: the mode is map-t or map-e, the number 1-128", d.Mode, d.ID)
		}
		if k := (key{d.Mode, d.ID}); seen[k] {
			return fmt.Errorf("duplicate %s", d.name())
		} else {
			seen[k] = true
		}
		if d.DMR != "" {
			p, err := netip.ParsePrefix(d.DMR)
			if err != nil || p.Masked() != p {
				return fmt.Errorf("%s: default-mapping-rule %s: need an IPv6 prefix without host bits", d.name(), d.DMR)
			}
			if err := usableDMR(p); err != nil {
				return fmt.Errorf("%s: %w", d.name(), err)
			}
			if d.Mode == modeMAPE {
				return fmt.Errorf("%s: MAP-E has a border-relay, no default-mapping-rule", d.name())
			}
		}
		if d.BorderRelay != "" {
			if a, err := netip.ParseAddr(d.BorderRelay); err != nil || !usableAFTR(a) || d.Mode == modeMAPT {
				return fmt.Errorf("%s: border-relay %s: need a global IPv6 address, for MAP-E", d.name(), d.BorderRelay)
			}
		}
		check := func(what string, r *MAPRuleConf) error {
			if r.PSID != nil && (*r.PSID < 0 || *r.PSID > 0xffff) {
				return fmt.Errorf("%s: %s: psid must be 0-65535", d.name(), what)
			}
			if _, err := r.rule(); err != nil && !isMAPIncomplete(err) {
				return fmt.Errorf("%s: %s: %w", d.name(), what, err)
			}
			return nil
		}
		if d.Basic != nil {
			if err := check("basic-mapping-rule", d.Basic); err != nil {
				return err
			}
		}
		ids := map[int]bool{}
		for j := range d.Forward {
			r := &d.Forward[j]
			if r.ID < 1 || r.ID > 256 || ids[r.ID] {
				return fmt.Errorf("%s: forwarding-mapping-rule numbers are 1-256, each once", d.name())
			}
			ids[r.ID] = true
			if err := check(fmt.Sprintf("forwarding-mapping-rule %d", r.ID), r); err != nil {
				return err
			}
		}
	}
	return nil
}

// mapInactive is a rule that lacks something, for GET /api/nat64/map.
type mapInactive struct {
	Mode   string `json:"mode"`
	Domain int    `json:"domain"`
	Rule   int    `json:"rule"` // 0: the basic-mapping-rule
	Reason string `json:"reason"`
}

func (d *MAPDomain) inactive() (out []mapInactive) {
	add := func(id int, r *MAPRuleConf) {
		if _, err := r.rule(); err != nil {
			out = append(out, mapInactive{d.Mode, d.ID, id, err.Error()})
		}
	}
	if d.Basic != nil {
		add(0, d.Basic)
	}
	for i := range d.Forward {
		add(d.Forward[i].ID, &d.Forward[i])
	}
	return out
}

// params is a domain as the tunnels use it.
func (d *MAPDomain) params() (mapParams, error) {
	p := mapParams{Encap: d.Mode == modeMAPE}
	if d.Basic == nil {
		return p, errors.New("it has no basic-mapping-rule")
	}
	r, err := d.Basic.rule()
	if err != nil {
		return p, fmt.Errorf("basic-mapping-rule: %w", err)
	}
	p.Basic = []mapRule{r}
	for i := range d.Forward {
		f, err := d.Forward[i].rule()
		if isMAPIncomplete(err) {
			continue // its customers are reached through the border relay
		}
		if err != nil {
			return p, fmt.Errorf("forwarding-mapping-rule %d: %w", d.Forward[i].ID, err)
		}
		p.Forward = append(p.Forward, f)
	}
	if p.Encap {
		a, err := netip.ParseAddr(d.BorderRelay)
		if err != nil {
			return p, errors.New("it has no border-relay")
		}
		p.BRs = []netip.Addr{a}
	} else if p.DMR, err = netip.ParsePrefix(d.DMR); err != nil {
		return p, errors.New("it has no default-mapping-rule")
	}
	p.finish()
	return p, nil
}

// validateMAP checks the tunnel's own lines.
func (g *GREConfig) validateMAP() error {
	m := g.mapTunnel()
	if m.EndPrefix != "" {
		p, err := netip.ParsePrefix(m.EndPrefix)
		if err != nil || p.Masked() != p || !p.Addr().Is6() || p.Addr().Is4In6() || !p.Addr().IsGlobalUnicast() || p.Bits() > 64 {
			return fmt.Errorf("tunnel map end-user-prefix %s: need an IPv6 prefix of at most 64 bits", m.EndPrefix)
		}
	}
	switch {
	case m.Domain < 0 || m.Domain > 128 || m.DHCP && m.Domain != 0:
		return errors.New("tunnel map domain takes a number 1-128, or dhcp")
	case m.Relay && (m.DHCP || m.Hub || m.EndPrefix != ""):
		return errors.New("tunnel map border-relay: a border relay has a configured domain, and neither hub-and-spoke nor an end-user-prefix")
	}
	return nil
}

// mapKernelDevice reports whether a MAP-E interface can be one of Linux's own tunnel
// devices, which knows a single far end: a customer edge that sends everything to the
// border relay. The others have a TUN device and the router moves the packets.
func (g *GREConfig) mapKernelDevice(c *Config) bool {
	m := g.mapTunnel()
	if g.Mode != modeMAPE || m.Relay {
		return false
	}
	if m.Hub {
		return true
	}
	d := c.mapDomain(modeMAPE, m.Domain)
	return !m.DHCP && (d == nil || len(d.Forward) == 0)
}

// ---------------------------------------------------------------------------
// grammar

type iosMAP struct {
	dom  int // index of the current domain
	rule int // 0: the basic rule, else the number of a forwarding rule
}

func (b *iosB) mapDom() *MAPDomain { return &b.c.MAPDomains[b.mapst.dom] }

func (b *iosB) mapRule() *MAPRuleConf {
	d := b.mapDom()
	if b.mapst.rule == 0 {
		return d.Basic
	}
	return &d.Forward[slices.IndexFunc(d.Forward, func(r MAPRuleConf) bool { return r.ID == b.mapst.rule })]
}

// mapDomainNodes are "map-t" and "map-e" under the global "nat64".
func mapDomainNodes() []*cliNode {
	node := func(mode, sub, help string) *cliNode {
		return kw(mode, help, kw("domain", "Define a MAP domain",
			param("<1-128>", "Domain number").enter(sub).set(func(b *iosB, t []string) error {
				id := atoi(t[3])
				if b.mapst.dom = slices.IndexFunc(b.c.MAPDomains, func(d MAPDomain) bool { return d.Mode == mode && d.ID == id }); b.mapst.dom < 0 {
					b.c.MAPDomains = append(b.c.MAPDomains, MAPDomain{Mode: mode, ID: id})
					b.mapst.dom = len(b.c.MAPDomains) - 1
				}
				return nil
			}).many()))
	}
	return []*cliNode{node(modeMAPT, modeMAPDomT, "Mapping of address and port using translation"),
		node(modeMAPE, modeMAPDomE, "Mapping of address and port with encapsulation")}
}

func addMAPGrammar(g map[string]*cliNode) {
	rules := func() []*cliNode {
		return []*cliNode{
			kw("basic-mapping-rule", "The rule of the domain's customers").enter(modeMAPRule).set(func(b *iosB, _ []string) error {
				if b.mapst.rule = 0; b.mapDom().Basic == nil {
					b.mapDom().Basic = &MAPRuleConf{}
				}
				return nil
			}),
			kw("forwarding-mapping-rule", "Customers that traffic goes to directly",
				param("<1-256>", "Rule number").enter(modeMAPRule).set(func(b *iosB, t []string) error {
					d := b.mapDom()
					if b.mapst.rule = atoi(t[1]); !slices.ContainsFunc(d.Forward, func(r MAPRuleConf) bool { return r.ID == b.mapst.rule }) {
						d.Forward = append(d.Forward, MAPRuleConf{ID: b.mapst.rule})
						slices.SortFunc(d.Forward, func(x, y MAPRuleConf) int { return x.ID - y.ID })
					}
					return nil
				}).many()),
		}
	}
	g[modeMAPDomT] = kw("", "", append(rules(),
		kw("default-mapping-rule", "The IPv6 prefix the border relay stands for the IPv4 Internet with",
			param("X:X::X/M", "Prefix of length 32, 40, 48, 56, 64 or 96").set(func(b *iosB, t []string) error {
				b.mapDom().DMR = netip.MustParsePrefix(t[1]).Masked().String()
				return nil
			})))...)
	g[modeMAPDomE] = kw("", "", append(rules(),
		kw("border-relay", "The provider's border relay",
			param("X:X::X", "IPv6 address").set(func(b *iosB, t []string) error {
				b.mapDom().BorderRelay = netip.MustParseAddr(t[1]).String()
				return nil
			})))...)
	params := func(b *iosB, t []string) error {
		r := b.mapRule()
		r.ShareRatio, r.StartPort = atoi(t[2]), nil
		if len(t) > 4 {
			s := atoi(t[4])
			r.StartPort = &s
		}
		if r.startPort() == 1024 {
			r.StartPort = nil
		}
		return nil
	}
	g[modeMAPRule] = kw("", "",
		kw("ipv6-prefix", "Rule IPv6 prefix", param("X:X::X/M", "The part all customers of the rule share").set(func(b *iosB, t []string) error {
			b.mapRule().IPv6 = netip.MustParsePrefix(t[1]).Masked().String()
			return nil
		})),
		kw("ipv4-prefix", "Rule IPv4 prefix", param("A.B.C.D/M", "The addresses the customers share").set(func(b *iosB, t []string) error {
			b.mapRule().IPv4 = netip.MustParsePrefix(t[1]).Masked().String()
			return nil
		})),
		kw("port-parameters", "How customers share an address",
			kw("share-ratio", "Customers per address", param("<1-65536>", "A power of two",
				kw("start-port", "First port that is given out", param("<0-32768>", "0 or a power of two, 1024 if absent").set(params).key(1))).set(params).key(1))),
		kw("ea-bits", "Bits of the customer's prefix that say its address and ports; computed if absent",
			param("<0-48>", "Number of bits").set(func(b *iosB, t []string) error {
				n := atoi(t[1])
				b.mapRule().EABits = &n
				return nil
			})),
		kw("psid", "Port set, for a rule without embedded bits",
			param("<0-65535>", "Port set identifier").set(func(b *iosB, t []string) error {
				n := atoi(t[1])
				b.mapRule().PSID = &n
				return nil
			})))
}

func renderMAPDomains(c *Config, w func(int, string, ...any), sep func()) {
	rule := func(r *MAPRuleConf) {
		if r.IPv6 != "" {
			w(2, "ipv6-prefix %s", r.IPv6)
		}
		if r.IPv4 != "" {
			w(2, "ipv4-prefix %s", r.IPv4)
		}
		if r.ShareRatio != 0 || r.StartPort != nil {
			w(2, "port-parameters share-ratio %d start-port %d", max(1, r.ShareRatio), r.startPort())
		}
		if r.EABits != nil {
			w(2, "ea-bits %d", *r.EABits)
		}
		if r.PSID != nil {
			w(2, "psid %d", *r.PSID)
		}
	}
	for _, g := range c.GeneralPrefixes { // sixrd.go
		w(0, "ipv6 general-prefix %s 6rd %s", g.Name, g.Tunnel)
	}
	if len(c.GeneralPrefixes) > 0 {
		sep()
	}
	for i := range c.MAPDomains {
		d := &c.MAPDomains[i]
		w(0, "%s", d.name())
		if d.DMR != "" {
			w(1, "default-mapping-rule %s", d.DMR)
		}
		if d.BorderRelay != "" {
			w(1, "border-relay %s", d.BorderRelay)
		}
		if d.Basic != nil {
			w(1, "basic-mapping-rule")
			rule(d.Basic)
		}
		for j := range d.Forward {
			w(1, "forwarding-mapping-rule %d", d.Forward[j].ID)
			rule(&d.Forward[j])
		}
		sep()
	}
}

// mapTunnelNode is "tunnel map ..." in interface configuration.
func mapTunnelNode(apply func(func(*GREConfig, string)) func(*iosB, []string) error) *cliNode {
	set := func(f func(m *MAPTunnel, t []string)) func(b *iosB, t []string) error {
		return func(b *iosB, t []string) error {
			return apply(func(g *GREConfig, _ string) {
				if g.MAP == nil {
					g.MAP = &MAPTunnel{}
				}
				f(g.MAP, t)
			})(b, t)
		}
	}
	return kw("map", "Shared IPv4 address (tunnel mode map-e or nat64 map-t)",
		kw("domain", "The mapping rules",
			kw("dhcp", "From the DHCPv6 server of the tunnel source (RFC 7598)").set(set(func(m *MAPTunnel, _ []string) { m.Domain, m.DHCP = 0, true })).key(3),
			param("<1-128>", `A "nat64 map-t domain" or "nat64 map-e domain"`).set(set(func(m *MAPTunnel, t []string) { m.Domain, m.DHCP = atoi(t[3]), false })).key(3)),
		kw("border-relay", "Be the provider's border relay, not a customer").set(set(func(m *MAPTunnel, _ []string) { m.Relay = true })),
		kw("hub-and-spoke", "Send traffic for other customers through the border relay too").set(set(func(m *MAPTunnel, _ []string) { m.Hub = true })),
		kw("end-user-prefix", "This customer's IPv6 prefix, when it is neither delegated nor on the tunnel source",
			param("X:X::X/M", "Prefix").set(func(b *iosB, t []string) error {
				p := netip.MustParsePrefix(t[3]).Masked().String()
				return set(func(m *MAPTunnel, _ []string) { m.EndPrefix = p })(b, t)
			})))
}

func (m *MAPTunnel) lines() []string {
	if m == nil {
		return nil
	}
	var out []string
	if m.DHCP {
		out = append(out, "tunnel map domain dhcp")
	} else if m.Domain != 0 {
		out = append(out, fmt.Sprintf("tunnel map domain %d", m.Domain))
	}
	if m.Relay {
		out = append(out, "tunnel map border-relay")
	}
	if m.Hub {
		out = append(out, "tunnel map hub-and-spoke")
	}
	if m.EndPrefix != "" {
		out = append(out, "tunnel map end-user-prefix "+m.EndPrefix)
	}
	return out
}

func mapShowNode(mode, help string) *cliNode {
	return kw(mode, help, kw("domain", "One domain", param("<1-128>", "Domain number").do(func(c *cliCtx, a []string) error {
		return c.showMAPDomains(mode, atoi(a[0]))
	}))).do(func(c *cliCtx, _ []string) error { return c.showMAPDomains(mode, 0) })
}

// showMAPDomains is "show nat64 map-t [domain N]", as IOS XE prints it, and the interfaces.
func (c *cliCtx) showMAPDomains(mode string, id int) error {
	var rep mapReport
	if err := c.get("/api/nat64/map", &rep); err != nil {
		return err
	}
	n := 0
	for i := range rep.Domains {
		d := &rep.Domains[i]
		if d.Mode != mode || id != 0 && d.ID != id {
			continue
		}
		n++
		name := strings.ToUpper(mode)
		fmt.Fprintf(c.out, "%s Domain %d\n   Mode %s\n", name, d.ID, name)
		if d.DMR != "" {
			fmt.Fprintf(c.out, "   Default-mapping-rule\n      Ip-v6-prefix %s\n", d.DMR)
		}
		if d.BorderRelay != "" {
			fmt.Fprintf(c.out, "   Border-relay\n      Ip-v6-address %s\n", d.BorderRelay)
		}
		rule := func(title string, r *MAPRuleConf) {
			fmt.Fprintf(c.out, "   %s\n      Ip-v6-prefix %s\n      Ip-v4-prefix %s\n", title, orStr(r.IPv6, "-"), orStr(r.IPv4, "-"))
			m, err := r.rule()
			if err != nil {
				fmt.Fprintf(c.out, "      Inactive: %v\n", err)
				return
			}
			fmt.Fprintf(c.out, "      Port-parameters\n         Share-ratio %d   Contiguous-ports %d   Start-port %d\n", 1<<m.PSIDLen, 1<<(16-m.Offset-m.PSIDLen), (1<<(16-m.Offset))&0xffff)
			fmt.Fprintf(c.out, "         Share-ratio-bits %d   Contiguous-ports-bits %d   Port-offset-bits %d\n", m.PSIDLen, 16-m.Offset-m.PSIDLen, m.Offset)
			fmt.Fprintf(c.out, "      Embedded-address-bits %d   Customer-prefix-length %d\n", m.EA, m.V6.Bits()+m.EA)
		}
		if d.Basic != nil {
			rule("Basic-mapping-rule", d.Basic)
		}
		for j := range d.Forward {
			rule(fmt.Sprintf("Forwarding-mapping-rule %d", d.Forward[j].ID), &d.Forward[j])
		}
	}
	for _, t := range rep.Interfaces {
		if t.Mode != mode || id != 0 && t.Domain != id {
			continue
		}
		n++
		fmt.Fprintf(c.out, "%s\n", displayName(t.Name, c.cisco))
		for _, l := range t.Status.lines() {
			fmt.Fprintf(c.out, "   %s\n", l)
		}
	}
	if n == 0 {
		fmt.Fprintf(c.out, "No %s domain\n", strings.ToUpper(mode))
	}
	return nil
}
