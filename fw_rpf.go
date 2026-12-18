package main

// Reverse-path filtering (IOS "ip verify unicast source reachable-via rx|any
// allow-default", and its IPv6 form) and bogon filtering (extension:
// "firewall drop-bogons" under an interface), as nftables rules in a prerouting
// chain that runs before the inbound access lists. The kernel's FIB decides, with
// the fib expression: rx needs the route back to the source to leave through the
// interface the packet came in on, any needs a route back at all. For an
// interface in a VRF the kernel looks up the VRF's table.

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"
)

// VerifyUnicast is one interface's reverse-path check for one family.
type VerifyUnicast struct {
	Interface    string `json:"interface"`
	IPv6         bool   `json:"ipv6,omitempty"`
	Mode         string `json:"mode"` // rx (strict) | any (loose)
	AllowDefault bool   `json:"allow_default"`
}

// bogons are source prefixes no packet from the internet may carry (RFC 6890 and
// RFC 5735 special-use, private, documentation and multicast space). IPv6
// link-local is not among them: neighbor discovery uses it.
var bogons4 = []string{"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12",
	"192.0.0.0/24", "192.0.2.0/24", "192.168.0.0/16", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/4", "240.0.0.0/4"}
var bogons6 = []string{"::1/128", "::ffff:0:0/96", "100::/64", "2001:db8::/32", "3ffe::/16", "fc00::/7", "fec0::/10", "ff00::/8"}

func (f *FirewallConfig) checkRPF() error {
	seen := map[string]bool{}
	for _, v := range f.VerifyUnicast {
		if err := validIfname(v.Interface); err != nil {
			return err
		}
		if v.Mode != "rx" && v.Mode != "any" {
			return fmt.Errorf("interface %s: verify unicast source reachable-via %q (rx or any)", v.Interface, v.Mode)
		}
		if !v.AllowDefault {
			return fmt.Errorf("interface %s: verify unicast without allow-default is not supported: the kernel's reverse-path lookup always uses the default route; add allow-default", v.Interface)
		}
		k := fmt.Sprint(v.Interface, v.IPv6)
		if seen[k] {
			return fmt.Errorf("interface %s: verify unicast configured twice", v.Interface)
		}
		seen[k] = true
	}
	for _, i := range f.DropBogons {
		if err := validIfname(i); err != nil {
			return err
		}
	}
	return nil
}

// nftRPFChain writes the reverse-path and bogon chain.
func nftRPFChain(f *FirewallConfig, w func(string, ...any)) error {
	if len(f.VerifyUnicast)+len(f.DropBogons) == 0 {
		return nil
	}
	if err := f.checkRPF(); err != nil {
		return err
	}
	w("  chain rpf {")
	w("    type filter hook prerouting priority raw - 10; policy accept;")
	for _, i := range f.DropBogons {
		w("    iifname %s ip saddr { %s } counter drop comment %s", nftQuote(i), strings.Join(bogons4, ", "), nftQuote("bogon "+i))
		w("    iifname %s ip6 saddr { %s } counter drop comment %s", nftQuote(i), strings.Join(bogons6, ", "), nftQuote("bogon "+i))
	}
	for _, v := range f.VerifyUnicast {
		fam, unspec := "ip", "0.0.0.0"
		if v.IPv6 {
			fam, unspec = "ip6", "::"
		}
		lookup := "fib saddr oif missing"
		if v.Mode == "rx" {
			lookup = "fib saddr . iif oif missing"
		}
		// DHCP and duplicate address detection send from the unspecified address
		w("    iifname %s %s saddr != %s %s counter drop comment %s", nftQuote(v.Interface), fam, unspec, lookup,
			nftQuote(fmt.Sprintf("verify unicast %s %s", map[bool]string{false: "ip", true: "ipv6"}[v.IPv6], v.Interface)))
	}
	w("  }")
	return nil
}

// rpfRoute is the RIB lookup "show firewall explain" uses for reverse-path checks:
// the interface the route to an address leaves through, or "" for no route, and
// whether it is a default route. Set by the router; nil in tests that give none.
var rpfRoute func(vrf string, a netip.Addr) (iface string, isDefault bool, ok bool)

// rpfExplain evaluates the bogon and reverse-path rules for a packet.
func rpfExplain(c *Config, k FWPacket) (verdict, rule string) {
	f := c.Firewall
	if slices.Contains(f.DropBogons, k.In) {
		list := bogons4
		if k.v6() {
			list = bogons6
		}
		for _, b := range list {
			if netip.MustParsePrefix(b).Contains(k.Src.Unmap()) {
				return "drop", fmt.Sprintf("drop-bogons: source in %s", b)
			}
		}
	}
	for _, v := range f.VerifyUnicast {
		if v.Interface != k.In || v.IPv6 != k.v6() || k.Src.Unmap().IsUnspecified() {
			continue
		}
		if rpfRoute == nil {
			return "continue", "verify unicast " + v.Mode + ": no routing table to check against"
		}
		iface, _, ok := rpfRoute(c.vrfOf(k.In), k.Src.Unmap())
		switch {
		case !ok:
			return "drop", fmt.Sprintf("verify unicast %s: no route back to %s", v.Mode, k.Src)
		case v.Mode == "rx" && iface != k.In:
			return "drop", fmt.Sprintf("verify unicast rx: the route back to %s leaves through %s, not %s", k.Src, iface, k.In)
		}
		return "continue", fmt.Sprintf("verify unicast %s: route back to %s through %s", v.Mode, k.Src, iface)
	}
	return "", ""
}
