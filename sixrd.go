package main

// ============================================================================
// 6rd, IPv6 rapid deployment (RFC 5969): "tunnel mode ipv6ip 6rd". IPv6 over the
// provider's IPv4 network, where a customer's IPv6 prefix is the provider's 6rd prefix
// followed by the customer's IPv4 address. A Linux sit device works out the IPv4 address
// of other customers; everything else goes to the border relay, which sixrdRoute puts
// into the routes. v6access.go runs the interface: it follows the uplink's IPv4 address
// and DHCPv4 option 212. "ipv6 general-prefix NAME 6rd TunnelN" numbers the LANs.
// ============================================================================

import (
	"encoding/binary"
	"errors"
	"fmt"
	"hash/fnv"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	mode6RD = "ipv6ip-6rd"
	opt6RD  = 212 // DHCPv4 (RFC 5969 section 7.1.1)
)

// SixRDTunnel is what "tunnel 6rd ..." says.
type SixRDTunnel struct {
	Prefix    string `json:"prefix,omitempty"`
	V4Len     int    `json:"ipv4_prefix_length,omitempty"` // bits all customers' addresses share
	BR        string `json:"border_relay,omitempty"`
	FromLease bool   `json:"dhcp,omitempty"`
}

func (g *GREConfig) sixRD() SixRDTunnel {
	if g.SixRD == nil {
		return SixRDTunnel{}
	}
	return *g.SixRD
}

// sixrdParams describe a 6rd domain; they may come from the network.
type sixrdParams struct {
	Prefix netip.Prefix
	V4Len  int
	BRs    []netip.Addr
}

func (p *sixrdParams) check() error {
	a := p.Prefix.Addr()
	switch {
	case !p.Prefix.IsValid() || !a.Is6() || a.Is4In6() || !a.IsGlobalUnicast() || p.Prefix.Bits() < 8:
		return fmt.Errorf("%s is no unicast IPv6 prefix", p.Prefix)
	case p.V4Len < 0 || p.V4Len > 32:
		return errors.New("the IPv4 prefix length must be 0-32")
	case p.Prefix.Bits()+32-p.V4Len > 64:
		return fmt.Errorf("the 6rd prefix %s and %d bits of the IPv4 address are longer than a /64", p.Prefix, 32-p.V4Len)
	}
	for _, b := range p.BRs {
		if !b.Is4() || !hostUnicast4(b) {
			return fmt.Errorf("%s cannot be a border relay", b)
		}
	}
	return nil
}

// delegated is the prefix of the customer with an IPv4 address.
func (p *sixrdParams) delegated(v4 netip.Addr) netip.Prefix {
	n := p.Prefix.Bits() + 32 - p.V4Len
	host := uint64(be4(v4)) & (1<<(32-p.V4Len) - 1)
	var b [16]byte
	binary.BigEndian.PutUint64(b[:], hi6(p.Prefix.Addr())|host<<(64-n))
	return netip.PrefixFrom(netip.AddrFrom16(b), n)
}

// embedded is the reverse: the IPv4 address in an address under the 6rd prefix. common
// is any IPv4 address of the domain.
func (p *sixrdParams) embedded(a, common netip.Addr) (netip.Addr, bool) {
	if !p.Prefix.Contains(a) {
		return netip.Addr{}, false
	}
	mask := uint32(1<<(32-p.V4Len) - 1)
	host := uint32(hi6(a) >> (64 - p.Prefix.Bits() - 32 + p.V4Len))
	return v4Of(be4(common)&^mask | host&mask), true
}

// parse6RDOption reads DHCPv4 option 212.
func parse6RDOption(b []byte) (sixrdParams, error) {
	var p sixrdParams
	if len(b) < 22 || (len(b)-18)%4 != 0 || b[0] > 32 || b[1] > 64 {
		return p, errors.New("malformed 6rd option")
	}
	p.V4Len, p.Prefix = int(b[0]), netip.PrefixFrom(netip.AddrFrom16([16]byte(b[2:18])), int(b[1])).Masked()
	for b = b[18:]; len(b) > 0 && len(p.BRs) < 8; b = b[4:] {
		p.BRs = append(p.BRs, netip.AddrFrom4([4]byte(b[:4])))
	}
	return p, p.check()
}

// params are the configured ones.
func (s *SixRDTunnel) params() (sixrdParams, error) {
	p := sixrdParams{V4Len: s.V4Len}
	if s.Prefix == "" {
		return p, errors.New("no tunnel 6rd prefix is configured")
	}
	var err error
	if p.Prefix, err = netip.ParsePrefix(s.Prefix); err != nil {
		return p, err
	}
	if s.BR != "" {
		a, err := netip.ParseAddr(s.BR)
		if err != nil {
			return p, err
		}
		p.BRs = []netip.Addr{a}
	}
	return p, p.check()
}

func (g *GREConfig) validate6RD(ic InterfaceConf) error {
	s := g.sixRD()
	a, err := netip.ParseAddr(g.Source)
	switch {
	case g.Source == "":
		return errors.New("tunnel mode ipv6ip 6rd needs a tunnel source")
	case g.Source == ic.Name:
		return errors.New("tunnel mode ipv6ip 6rd: the interface cannot be its own source")
	case err == nil && (!a.Is4() || !hostUnicast4(a)):
		return errors.New("tunnel mode ipv6ip 6rd: the source must be an interface or an IPv4 address")
	case err == nil && s.FromLease:
		return errors.New("tunnel 6rd dhcp needs an interface as the tunnel source")
	case g.Destination != "":
		return errors.New("tunnel mode ipv6ip 6rd has no tunnel destination: \"tunnel 6rd br\" is the border relay")
	case g.Key != nil || g.Keepalive != nil || g.NHRP != nil || g.VNI != 0 || g.Protection != "" || g.NoPMTUDisc:
		return errors.New("tunnel mode ipv6ip 6rd has no key, keepalive, NHRP, VNI or protection, and always does path MTU discovery")
	case g.MTU != 0 && (g.MTU < 1280 || g.MTU > 65000):
		return errors.New("tunnel mode ipv6ip 6rd: tunnel MTU must be 1280-65000")
	case g.TTL < 0 || g.TTL > 255 || g.TOS < 0 || g.TOS > 255 || g.TOS&1 != 0:
		return errors.New("invalid tunnel ttl or tos")
	case s.FromLease && (s.Prefix != "" || s.BR != "" || s.V4Len != 0):
		return errors.New("tunnel 6rd dhcp takes the place of the other tunnel 6rd lines")
	}
	for _, x := range ic.Addresses {
		if !strings.Contains(x, ":") {
			return fmt.Errorf("tunnel mode ipv6ip 6rd carries IPv6 only: remove \"ip address %s\"", x)
		}
	}
	if s.V4Len < 0 || s.V4Len > 32 {
		return errors.New("tunnel 6rd ipv4 prefix-len must be 0-32")
	}
	if s.Prefix != "" { // V4Len may still be typed: the interface says when it does not fit
		p, err := netip.ParsePrefix(s.Prefix)
		if err != nil || p.Masked() != p {
			return fmt.Errorf("tunnel 6rd prefix %s: need an IPv6 prefix without host bits", s.Prefix)
		}
		if err := (&sixrdParams{Prefix: p, V4Len: 32}).check(); err != nil {
			return fmt.Errorf("tunnel 6rd prefix: %w", err)
		}
	}
	if s.BR != "" {
		if b, err := netip.ParseAddr(s.BR); err != nil || !b.Is4() || !hostUnicast4(b) {
			return fmt.Errorf("tunnel 6rd br %s: need a unicast IPv4 address", s.BR)
		}
	}
	return nil
}

func sixrdNode(apply func(func(*GREConfig, string)) func(*iosB, []string) error) *cliNode {
	set := func(f func(s *SixRDTunnel, t []string) error) func(b *iosB, t []string) error {
		return func(b *iosB, t []string) error {
			var err error
			_ = apply(func(g *GREConfig, _ string) {
				if g.SixRD == nil {
					g.SixRD = &SixRDTunnel{}
				}
				err = f(g.SixRD, t)
			})(b, t)
			return err
		}
	}
	v4 := func(s *SixRDTunnel, t []string) error {
		if s.V4Len = atoi(t[4]); len(t) > 6 && atoi(t[6]) != 0 {
			return errors.New("tunnel 6rd ipv4 suffix-len: only 0 is possible, the kernel's 6rd device knows no common suffix")
		}
		return nil
	}
	return kw("6rd", "6rd domain (tunnel mode ipv6ip 6rd)",
		kw("prefix", "The provider's 6rd prefix", param("X:X::X/M", "IPv6 prefix").set(set(func(s *SixRDTunnel, t []string) error {
			s.Prefix = netip.MustParsePrefix(t[3]).Masked().String()
			return nil
		}))),
		kw("ipv4", "IPv4 bits that are not in the IPv6 prefixes",
			kw("prefix-len", "Leading bits that all customers' IPv4 addresses share", param("<0-32>", "Number of bits, 0 if absent",
				kw("suffix-len", "Trailing common bits", param("<0-32>", "Only 0").set(set(v4)).key(3))).set(set(v4)).key(3))),
		kw("br", "Border relay", param("A.B.C.D", "IPv4 address").set(set(func(s *SixRDTunnel, t []string) error { s.BR = t[3]; return nil }))),
		kw("dhcp", "Take all of it from DHCP option 212 on the tunnel source").set(set(func(s *SixRDTunnel, _ []string) error { s.FromLease = true; return nil })))
}

func (s *SixRDTunnel) lines() []string {
	if s == nil {
		return nil
	}
	var out []string
	if s.Prefix != "" {
		out = append(out, "tunnel 6rd prefix "+s.Prefix)
	}
	if s.V4Len != 0 {
		out = append(out, fmt.Sprintf("tunnel 6rd ipv4 prefix-len %d", s.V4Len))
	}
	if s.BR != "" {
		out = append(out, "tunnel 6rd br "+s.BR)
	}
	if s.FromLease {
		out = append(out, "tunnel 6rd dhcp")
	}
	return out
}

// ---------------------------------------------------------------------------
// general prefixes

// GeneralPrefix is "ipv6 general-prefix NAME 6rd TunnelN": the prefix a 6rd tunnel gives.
type GeneralPrefix struct {
	Name   string `json:"name"`
	Tunnel string `json:"tunnel"`
}

// GeneralAddr is "ipv6 address NAME ::1:0:0:0:1/64" on an interface.
type GeneralAddr struct {
	Prefix  string `json:"prefix"`
	Address string `json:"address"` // the bits after the general prefix
}

func (a GeneralAddr) String() string { return a.Prefix + " " + a.Address }

// under puts the bits after the general prefix under it.
func (a GeneralAddr) under(p netip.Prefix) (netip.Prefix, bool) {
	s, err := netip.ParsePrefix(a.Address)
	if err != nil || !p.IsValid() || s.Bits() < p.Bits() {
		return netip.Prefix{}, false
	}
	hi, lo := p.Masked().Addr().As16(), s.Addr().As16()
	for i := range lo {
		switch n := p.Bits() - 8*i; {
		case n >= 8:
			lo[i] = hi[i]
		case n > 0:
			lo[i] = hi[i] | lo[i]&(0xff>>n)
		}
	}
	return netip.PrefixFrom(netip.AddrFrom16(lo), s.Bits()), true
}

func generalPrefixNode() *cliNode {
	return kw("general-prefix", "Name for a prefix that is learned",
		param("PREFIX-NAME", "Name", kw("6rd", "The prefix of a 6rd tunnel",
			interfaceNameParam("Tunnel interface").set(func(b *iosB, t []string) error {
				b.c.GeneralPrefixes = append(slices.DeleteFunc(b.c.GeneralPrefixes, func(g GeneralPrefix) bool { return g.Name == t[2] }), GeneralPrefix{t[2], t[4]})
				return nil
			}).key(3))))
}

func generalAddrNode() *cliNode {
	return param("PREFIX-NAME", "Name of a general prefix",
		param("X:X::X/M", "The subnet and host bits after it, such as ::1:0:0:0:1/64").set(func(b *iosB, t []string) error {
			a := GeneralAddr{t[2], netip.MustParsePrefix(t[3]).String()}
			if ic := b.ifConf(b.iface); !slices.Contains(ic.GeneralAddrs, a) {
				ic.GeneralAddrs = append(ic.GeneralAddrs, a)
			}
			return nil
		}).many())
}

func validateGeneralPrefixes(c *Config) error {
	seen := map[string]bool{}
	for _, g := range c.GeneralPrefixes {
		if g.Name == "" || strings.ContainsAny(g.Name, " \t\r\n/:") || seen[g.Name] {
			return fmt.Errorf("ipv6 general-prefix %q: need one word, used once, without / and :", g.Name)
		}
		if l := strings.ToLower(g.Name); strings.HasPrefix("autoconfig", l) || strings.HasPrefix("dhcp-pd", l) {
			return fmt.Errorf("ipv6 general-prefix %s: \"ipv6 address %s\" already means something else", g.Name, g.Name)
		}
		if seen[g.Name] = true; validIfname(g.Tunnel) != nil {
			return fmt.Errorf("ipv6 general-prefix %s: %w", g.Name, validIfname(g.Tunnel))
		}
	}
	for _, ic := range c.Interfaces {
		for _, a := range ic.GeneralAddrs {
			if p, err := netip.ParsePrefix(a.Address); err != nil || !p.Addr().Is6() || p.Addr().Is4In6() || a.Prefix == "" || strings.ContainsAny(a.Prefix, " \t\r\n/:") {
				return fmt.Errorf("interface %s: ipv6 address %s: need a general prefix's name and an IPv6 address with its length", ic.Name, a)
			}
		}
	}
	return nil
}

// generalAddrs are the addresses that hang on a tunnel's prefix, "interface address".
func (c *Config) generalAddrs(tunnel string, p netip.Prefix) map[sixrdLAN]bool {
	out := map[sixrdLAN]bool{}
	for _, g := range c.GeneralPrefixes {
		if g.Tunnel != tunnel {
			continue
		}
		for _, ic := range c.Interfaces {
			for _, a := range ic.GeneralAddrs {
				if a.Prefix != g.Name {
					continue
				}
				if x, ok := a.under(p); ok {
					out[sixrdLAN{ic.Name, x}] = true
				}
			}
		}
	}
	return out
}

type sixrdLAN struct {
	Iface string
	Addr  netip.Prefix
}

// The LANs' addresses and advertisements live for as long as a DHCP lease may be gone
// before anybody notices; they are renewed while the tunnel works.
const (
	sixrdValid   = 2 * time.Hour
	sixrdPref    = 30 * time.Minute
	sixrdRefresh = 10 * time.Minute
)

// ---------------------------------------------------------------------------
// the runner's part

// sixrdPlan is what the interface has.
type sixrdPlan struct {
	P         sixrdParams
	Own       netip.Addr
	Delegated netip.Prefix
	MTU       int
}

func (p *sixrdPlan) key() string { return fmt.Sprint(*p) }

func plan6RD(g *GREConfig, up accessUplink, opt []byte) (p sixrdPlan, from string, err error) {
	from = "configuration"
	if !up.Up {
		return p, from, fmt.Errorf("the uplink %s is down", up.Name)
	}
	s := g.sixRD()
	if s.FromLease {
		if from = "DHCP"; opt == nil {
			return p, from, fmt.Errorf("the DHCP server on %s has not sent the 6rd option (212)", up.Name)
		}
		p.P, err = parse6RDOption(opt)
	} else {
		p.P, err = s.params()
	}
	if err != nil {
		return p, from, err
	}
	if a, err := netip.ParseAddr(g.Source); err == nil {
		p.Own = a
	} else if len(up.Addrs4) == 0 {
		return p, from, fmt.Errorf("the tunnel source %s has no IPv4 address yet", g.Source)
	} else {
		p.Own = up.Addrs4[0]
	}
	p.P.BRs = slices.DeleteFunc(p.P.BRs, func(b netip.Addr) bool { return b == p.Own }) // the relay itself
	p.Delegated = p.P.delegated(p.Own)
	if p.MTU = g.MTU; p.MTU == 0 {
		p.MTU = max(1280, up.MTU-20)
	}
	return p, from, nil
}

// guard6RD is the check the kernel's device leaves out: it compares the IPv4 source with
// the IPv6 source under the 6rd prefix, but takes any other IPv6 source from anybody.
// Those come from the border relay only (RFC 5969 section 12).
func (p *sixrdPlan) guard(name string) string {
	t := guard6RDTable(name)
	n := p.P.Prefix.Bits()
	brs := ""
	if len(p.P.BRs) > 0 {
		var w []string
		for _, b := range p.P.BRs {
			w = append(w, b.String())
		}
		brs = "ip saddr != { " + strings.Join(w, ", ") + " } "
	}
	mask := ^uint64(0) << (64 - n)
	return fmt.Sprintf("table ip %[1]s {}\ndelete table ip %[1]s\ntable ip %[1]s {\n chain input {\n  type filter hook input priority filter - 5; policy accept;\n"+
		"  ip daddr %[2]s ip protocol 41 %[3]s@th,64,64 & 0x%016[4]x != 0x%016[5]x counter drop\n }\n}\n",
		t, p.Own, brs, mask, hi6(p.P.Prefix.Addr()))
}

func guard6RDTable(name string) string { return "bgprouter_6rd_" + name }

func dropTable(name string) string {
	return fmt.Sprintf("table ip %[1]s {}\ndelete table ip %[1]s\n", name)
}

// create6RD makes the device, down and with an address that leads nowhere until the runner
// knows the real one. The address is the interface's own: the kernel tells devices of this
// kind apart by it.
func (g *GREConfig) create6RD(name string, run l2Runner) error {
	h := fnv.New32a()
	h.Write([]byte(name))
	args := []string{"add", "name", name, "type", "sit", "mode", "ip6ip", "local", v4Of(127<<24 | h.Sum32()>>8).String()}
	if g.VRF != "" {
		args = append(args, "dev", g.VRF)
	}
	if g.TTL != 0 {
		args = append(args, "ttl", strconv.Itoa(g.TTL))
	}
	if g.TOS != 0 {
		args = append(args, "tos", fmt.Sprintf("0x%02x", g.TOS))
	}
	if err := greLink(run, args...); err != nil {
		return err
	}
	if err := greLink(run, "set", "dev", name, "alias", greAlias); err != nil {
		_ = greLink(run, "delete", "dev", name)
		return err
	}
	return nil
}

func (t *accessTunnel) step6RD(ic InterfaceConf, up accessUplink, index int, now time.Time) string {
	g := ic.GRE
	if g.MTU == 0 && ic.MTU != 0 {
		c := *g
		c.MTU, g = ic.MTU, &c
	}
	var opt []byte
	if g.sixRD().FromLease {
		opt = t.env.option(dhcp4Key(up.Name), opt6RD)
	}
	p, from, err := plan6RD(g, up, opt)
	t.st.LearnedFrom = from
	if err != nil {
		t.undo6RD()
		return err.Error()
	}
	if t.cur6 == nil || t.cur6.key() != p.key() || t.index != index {
		t.undo6RD()
		if err := t.ops.nft(p.guard(t.name)); err != nil {
			return "the check of tunnel sources is not in place: " + err.Error()
		}
		t.cur6, t.index = &p, index
		args := []string{"link", "set", "dev", t.name, "mtu", fmt.Sprint(p.MTU), "type", "sit", "local", p.Own.String(),
			"6rd-prefix", p.P.Prefix.String(), "6rd-relay_prefix", netip.PrefixFrom(p.Own, p.P.V4Len).Masked().String()}
		if err := t.ops.ip(args...); err != nil {
			t.undo6RD()
			return err.Error()
		}
		sixrdLinks.set(index, &p)
		t.bounce = true // the routes through it have the old relay
		t.log.Info("6rd", "prefix", p.Delegated, "from", from, "source", p.Own, "br", p.P.BRs, "mtu", p.MTU)
	}
	t.want = []accessBack{{VRF: ic.VRF, Prefix: p.P.Prefix, Index: index}}
	if p.Delegated.Bits() < 64 { // subnets that no LAN has must not go round in the tunnel
		t.want = append(t.want, accessBack{VRF: ic.VRF, Prefix: p.Delegated, Type: "unreachable"})
	}
	t.syncLANs(t.env.general(t.name, p.Delegated), now)
	t.st.Local, t.st.MTU, t.st.Delegated = p.Own.String(), p.MTU, p.Delegated.String()
	t.st.Remote = ""
	if len(p.P.BRs) > 0 {
		t.st.Remote = p.P.BRs[0].String()
	}
	t.st.SixRD = &sixrdStatus{Prefix: p.P.Prefix.String(), V4Len: p.P.V4Len, Source: p.Own.String()}
	for _, b := range p.P.BRs {
		t.st.SixRD.BRs = append(t.st.SixRD.BRs, b.String())
	}
	return ""
}

func (t *accessTunnel) undo6RD() {
	t.st.Local, t.st.Remote, t.st.MTU, t.st.Delegated, t.st.SixRD = "", "", 0, "", nil
	t.want = nil
	t.syncLANs(nil, time.Time{})
	if t.cur6 == nil {
		return
	}
	t.cur6 = nil
	sixrdLinks.set(t.index, nil)
	if err := t.ops.nft(dropTable(guard6RDTable(t.name))); err != nil {
		t.log.Warn("6rd: cleanup", "err", err)
	}
}

// syncLANs numbers the interfaces that use the general prefix and has them advertised.
func (t *accessTunnel) syncLANs(want map[sixrdLAN]bool, now time.Time) {
	for l := range t.lans {
		if !want[l] {
			t.env.number(l.Iface, l.Addr, 0, 0)
			delete(t.lans, l)
		}
	}
	for l := range want {
		if at, ok := t.lans[l]; ok && now.Sub(at) < sixrdRefresh {
			continue
		}
		if err := t.env.number(l.Iface, l.Addr, sixrdValid, sixrdPref); err != nil {
			t.log.Debug("6rd: address", "if", l.Iface, "address", l.Addr, "err", err) // the interface may come later
			continue
		}
		if t.lans == nil {
			t.lans = map[sixrdLAN]time.Time{}
		}
		t.lans[l] = now
	}
}

// number sets or removes (valid 0) an address of a general prefix.
func (r *Router) numberLAN(tunnel, iface string, a netip.Prefix, valid, pref time.Duration) error {
	pd := r.delegatedFrom("6rd "+tunnel, r.config().WAN == nil || !r.config().WAN.DHCPv6PD)
	if valid == 0 {
		err := r.learned.remove(iface, a)
		if a.Bits() == 64 {
			pd(iface, a.Masked(), 0, 0)
		}
		return err
	}
	if err := r.learned.replace(iface, a, uint32(valid/time.Second), uint32(pref/time.Second)); err != nil {
		return err
	}
	if a.Bits() == 64 && iface != tunnel {
		pd(iface, a.Masked(), valid, pref)
	}
	return nil
}

// ---------------------------------------------------------------------------
// routes: the kernel's device wants to hear where the border relay is

// sixrdTable are the 6rd devices by interface index.
type sixrdTable struct {
	mu sync.RWMutex
	m  map[int]*sixrdPlan
}

var sixrdLinks sixrdTable

func (s *sixrdTable) set(index int, p *sixrdPlan) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if p == nil {
		delete(s.m, index)
		return
	}
	if s.m == nil {
		s.m = map[int]*sixrdPlan{}
	}
	s.m[index] = p
}

// route is r as the kernel must get it. A sit device finds the IPv4 address in the
// destination when that is under the 6rd prefix, else in a next hop of the form ::A.B.C.D.
// So a route to the interface leads to the border relay, and one through another
// customer's IPv6 address to that customer.
func (s *sixrdTable) route(r *Route) *Route {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if len(s.m) == 0 || !r.Prefix.Addr().Is6() || r.Type != "" {
		return r
	}
	hop := func(index int, gw netip.Addr) (netip.Addr, bool) {
		p := s.m[index]
		if p == nil || p.P.Prefix.Overlaps(r.Prefix) && r.Prefix.Bits() >= p.P.Prefix.Bits() {
			return gw, false
		}
		v4, ok := p.P.embedded(gw, p.Own)
		if !ok {
			if gw.IsValid() && !gw.IsLinkLocalUnicast() || len(p.P.BRs) == 0 {
				return gw, false
			}
			v4 = p.P.BRs[0]
		}
		var b [16]byte
		a4 := v4.As4()
		copy(b[12:], a4[:])
		return netip.AddrFrom16(b), true
	}
	changed := false
	c := *r
	if gw, ok := hop(r.Ifindex, r.NextHop); ok {
		c.NextHop, c.Onlink, changed = gw, true, true
	}
	c.Alt = slices.Clone(r.Alt)
	for i := range c.Alt {
		if gw, ok := hop(c.Alt[i].Ifindex, c.Alt[i].Addr); ok {
			c.Alt[i].Addr, c.Onlink, changed = gw, true, true
		}
	}
	if !changed {
		return r
	}
	return &c
}

// ---------------------------------------------------------------------------
// show

type sixrdStatus struct {
	Prefix string   `json:"prefix"`
	V4Len  int      `json:"ipv4_prefix_length"`
	Source string   `json:"source"`
	BRs    []string `json:"border_relays,omitempty"`
}

func (s *sixrdStatus) params() (p sixrdParams, own netip.Addr) {
	p.Prefix, _ = netip.ParsePrefix(s.Prefix)
	p.V4Len = s.V4Len
	own, _ = netip.ParseAddr(s.Source)
	return p, own
}

func sixrdShowNode() *cliNode {
	arg := func(what, help string, p, ph string) *cliNode {
		return kw(what, help, param(p, ph,
			interfaceParam("Tunnel interface").do(func(c *cliCtx, a []string) error { return c.show6RD(what, a[0], a[1]) }),
		).do(func(c *cliCtx, a []string) error { return c.show6RD(what, a[0], "") }))
	}
	return kw("6rd", "6rd tunnels and their domain",
		arg("destination", "The IPv4 address packets for an IPv6 address or prefix are sent to", "X:X::X/M", "IPv6 prefix"),
		arg("prefix", "The IPv6 prefix of the customer with an IPv4 address", "A.B.C.D", "IPv4 address"),
		interfaceParam("Tunnel interface").do(func(c *cliCtx, a []string) error { return c.show6RD("", "", a[0]) }),
	).do(func(c *cliCtx, _ []string) error { return c.show6RD("", "", "") })
}

// show6RD is "show tunnel 6rd [IF]", "show tunnel 6rd destination PREFIX [IF]" and
// "show tunnel 6rd prefix ADDRESS [IF]".
func (c *cliCtx) show6RD(what, arg, iface string) error {
	var rep tunnelsReport
	if err := c.get("/api/tunnels", &rep); err != nil {
		return err
	}
	n := 0
	for _, t := range rep.Tunnels {
		if t.Mode != tunnelModes[mode6RD].words || iface != "" && t.Interface != iface || t.Access == nil {
			continue
		}
		n++
		name := displayName(t.Interface, c.cisco)
		s := t.Access.SixRD
		if s == nil {
			fmt.Fprintf(c.out, "Interface %s:\n  6RD: Not operational: %s\n", name, orStr(t.Access.Problem, "starting"))
			continue
		}
		p, own := s.params()
		switch what {
		case "destination":
			a, err := netip.ParseAddr(strings.SplitN(arg, "/", 2)[0])
			if err != nil {
				return err
			}
			v4, ok := p.embedded(a, own)
			if !ok {
				if len(s.BRs) == 0 {
					fmt.Fprintf(c.out, "Interface %s:\n  %s is outside the 6rd prefix, and there is no border relay\n", name, arg)
					continue
				}
				v4, _ = netip.ParseAddr(s.BRs[0])
			}
			fmt.Fprintf(c.out, "Interface %s:\n  6RD Prefix: %s\n  Destination: %s\n", name, arg, v4)
			continue
		case "prefix":
			v4, err := netip.ParseAddr(arg)
			if err != nil || !v4.Is4() {
				return fmt.Errorf("%s is no IPv4 address", arg)
			}
			fmt.Fprintf(c.out, "Interface %s:\n  Destination: %s\n  6RD Prefix: %s\n", name, arg, p.delegated(v4))
			continue
		}
		fmt.Fprintf(c.out, "Interface %s:\n  Tunnel Source: %s\n  6RD: Operational, V6 Prefix: %s\n", name, s.Source, s.Prefix)
		fmt.Fprintf(c.out, "       V4 Common Prefix Length: %d, Value: %s\n", s.V4Len, netip.PrefixFrom(own, s.V4Len).Masked().Addr())
		fmt.Fprintf(c.out, "       V4 Common Suffix Length: 0, Value: 0.0.0.0\n")
		fmt.Fprintf(c.out, "       Border Relay address: %s\n", orStr(strings.Join(s.BRs, ", "), "none"))
		fmt.Fprintf(c.out, "       General Prefix: %s\n", t.Access.Delegated)
		if t.Access.Problem != "" {
			fmt.Fprintf(c.out, "  Line protocol down: %s\n", t.Access.Problem)
		}
	}
	if n == 0 {
		fmt.Fprintln(c.out, "No 6rd tunnel")
	}
	return nil
}
