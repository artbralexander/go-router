package main

import (
	"fmt"
	"net/netip"
	"strings"
)

type DHCP6Config struct {
	Interfaces []DHCP6IfaceConf `json:"interfaces"`
	LeasesFile string           `json:"leases_file,omitempty"`

	LocalPools []IPv6LocalPool `json:"local_pools,omitempty"` // ipv6 local pool (dhcp6_pd.go)
}
type DHCP6IfaceConf struct {
	Name       string   `json:"name"`
	RangeStart string   `json:"range_start"`
	RangeEnd   string   `json:"range_end"`
	Delegated  bool     `json:"delegated,omitempty"`
	DNS        []string `json:"dns,omitempty"`
	Domain     string   `json:"domain,omitempty"`
	LeaseTime  int      `json:"lease_time,omitempty"`

	Static []DHCP6StaticConf `json:"static,omitempty"` // reservations by DUID (DHCP area)

	// prefix delegation and relayed requests (dhcp6_pd.go)
	PDPool      string          `json:"pd_pool,omitempty"`               // prefix-delegation pool NAME
	PDValid     int             `json:"pd_valid_lifetime,omitempty"`     // ... lifetime VALID PREFERRED
	PDPreferred int             `json:"pd_preferred_lifetime,omitempty"` //
	PDStatic    []DHCP6PDStatic `json:"pd_static,omitempty"`             // prefix-delegation PREFIX DUID
	LinkAddress string          `json:"link_address,omitempty"`          // a pool for relayed requests from this link
	VRF         string          `json:"vrf,omitempty"`                   // the VRF relayed requests arrive in
}

func dh6Address(s string) netip.Addr {
	a, err := netip.ParseAddr(s)
	if err != nil || !a.Is6() || a.Is4In6() || a.Zone() != "" {
		return netip.Addr{}
	}
	return a
}

func (d *DHCP6Config) validate(c *Config) error {
	if len(d.Interfaces) == 0 && d.LeasesFile == "" && len(d.LocalPools) == 0 {
		return fmt.Errorf("at least one LAN pool is required")
	}
	if d.LeasesFile != "" && (strings.ContainsAny(d.LeasesFile, " \t\r\n") || c.DHCP != nil && d.LeasesFile == c.DHCP.LeasesFile) {
		return fmt.Errorf("use a separate DHCPv6 lease database path")
	}
	seen := map[string]bool{}
	for _, p := range d.Interfaces {
		if validIfname(p.Name) != nil || seen[p.Name] || strings.ContainsAny(p.Name, "\r\n\t") {
			return fmt.Errorf("invalid or duplicate interface %q", p.Name)
		}
		seen[p.Name] = true
		if !p.hasRange() && (p.delegates() || p.relayed()) {
			if p.Delegated || len(p.Static) > 0 {
				return fmt.Errorf("%s: address reservations need an address range", p.Name)
			}
			if !p.delegates() {
				return fmt.Errorf("%s: a pool with a link-address needs an address range or prefix delegation", p.Name)
			}
		} else if err := p.validateRange(c); err != nil {
			return err
		}
		if p.LeaseTime != 0 && (p.LeaseTime < 60 || p.LeaseTime > 31536000) {
			return fmt.Errorf("%s: lease must be 60-31536000 seconds", p.Name)
		}
		if err := p.validateStatic(); err != nil {
			return fmt.Errorf("%s: %w", p.Name, err)
		}
		if len(p.DNS) > 8 {
			return fmt.Errorf("%s: too many DNS servers", p.Name)
		}
		for _, name := range p.DNS {
			if !dh6Address(name).IsGlobalUnicast() {
				return fmt.Errorf("%s: invalid DNS address %q", p.Name, name)
			}
		}
		if p.Domain != "" {
			if len(p.Domain) > 253 {
				return fmt.Errorf("domain too long")
			}
			for _, label := range strings.Split(p.Domain, ".") {
				if label == "" || len(label) > 63 || dnsLabel(label) != strings.ToLower(label) {
					return fmt.Errorf("invalid domain %q", p.Domain)
				}
			}
		}
	}
	return d.validatePD(c)
}

func (p *DHCP6IfaceConf) validateRange(c *Config) error {
	start, end := dh6Address(p.RangeStart), dh6Address(p.RangeEnd)
	if !start.IsValid() || !end.IsValid() || start.Compare(end) > 0 || !netip.PrefixFrom(start, 64).Contains(end) {
		return fmt.Errorf("%s: expected an ordered IPv6 range within one /64", p.Name)
	}
	if p.Delegated {
		found := false
		if c.WAN != nil && c.WAN.DHCPv6PD {
			for _, lan := range c.WAN.PDLAN {
				if lan.Interface == p.Name {
					found = true
				}
			}
		}
		if !found || !netip.MustParsePrefix("::/64").Contains(start) || start.Compare(netip.IPv6Loopback()) <= 0 {
			return fmt.Errorf("%s: delegated range requires a PD LAN and host IDs above ::1", p.Name)
		}
	} else if !start.IsGlobalUnicast() || !end.IsGlobalUnicast() || netip.MustParsePrefix("::/64").Contains(start) || start == netip.PrefixFrom(start, 64).Masked().Addr() {
		return fmt.Errorf("%s: invalid unicast address range", p.Name)
	}
	return nil
}

const modeDHCP6Pool = "dhcp6-config"

func (b *iosB) dhcp6() *DHCP6Config {
	if b.c.DHCP6 == nil {
		b.c.DHCP6 = &DHCP6Config{}
	}
	return b.c.DHCP6
}
func (b *iosB) dhcp6Pool() *DHCP6IfaceConf { return &b.c.DHCP6.Interfaces[b.pool] }

func dhcp6Global() *cliNode {
	return kw("dhcp", "DHCPv6 server",
		kw("database", "Persist DHCPv6 leases", param("WORD", "Lease database file").set(func(b *iosB, t []string) error { b.dhcp6().LeasesFile = t[3]; return nil })),
		kw("pool", "Configure a DHCPv6 LAN pool", interfaceParam("LAN interface").enter(modeDHCP6Pool).set(func(b *iosB, t []string) error {
			d := b.dhcp6()
			for i, p := range d.Interfaces {
				if p.Name == t[3] {
					b.pool = i
					return nil
				}
			}
			b.pool = len(d.Interfaces)
			d.Interfaces = append(d.Interfaces, DHCP6IfaceConf{Name: t[3]})
			return nil
		})))
}
func dhcp6PoolMode() *cliNode {
	addr := func() *cliNode {
		return param("X:X::X", "First IPv6 address", param("X:X::X", "Last IPv6 address").set(func(b *iosB, t []string) error {
			p := b.dhcp6Pool()
			p.Delegated = t[1] == "delegated"
			p.RangeStart, p.RangeEnd = t[2], t[3]
			return nil
		}).key(1))
	}
	return kw("", "",
		kw("address", "Dynamic addresses", kw("range", "Full IPv6 addresses", addr()), kw("delegated", "Host IDs within delegated LAN /64", addr()),
			dhcp6StaticGrammar()),
		kw("dns-server", "Recursive DNS servers", param("X:X::X", "IPv6 address").set(func(b *iosB, t []string) error { b.dhcp6Pool().DNS = t[1:]; return nil }).repeat()),
		kw("domain-name", "DNS search domain", param("WORD", "Domain").set(func(b *iosB, t []string) error { b.dhcp6Pool().Domain = t[1]; return nil })),
		kw("lease", "Valid lifetime", param("<60-31536000>", "Seconds").set(func(b *iosB, t []string) error { b.dhcp6Pool().LeaseTime = atoi(t[1]); return nil }))).
		with(dhcp6PDPoolGrammar()...) // prefix delegation, relayed requests (ios_dhcp6pd.go)
}

func renderDHCP6(w func(int, string, ...any), sep func(), d *DHCP6Config) {
	if d == nil {
		return
	}
	if d.LeasesFile != "" {
		w(0, "ipv6 dhcp database %s", d.LeasesFile)
	}
	renderDHCP6Local(w, d)
	for _, p := range d.Interfaces {
		w(0, "ipv6 dhcp pool %s", p.Name)
		renderDHCP6PoolPD(w, &p)
		kind := "range"
		if p.Delegated {
			kind = "delegated"
		}
		if p.hasRange() {
			w(1, "address %s %s %s", kind, p.RangeStart, p.RangeEnd)
		}
		if len(p.DNS) > 0 {
			w(1, "dns-server %s", strings.Join(p.DNS, " "))
		}
		if p.Domain != "" {
			w(1, "domain-name %s", p.Domain)
		}
		if p.LeaseTime > 0 {
			w(1, "lease %d", p.LeaseTime)
		}
		for _, r := range p.Static {
			w(1, "address %s client-id %s", r.Address, r.DUID)
		}
		sep()
	}
}
