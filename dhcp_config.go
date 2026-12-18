package main

import (
	"fmt"
	"net"
	"net/netip"
	"strings"
)

// ============================================================================
// Validation of the DHCPv4 server and relay configuration.
// ============================================================================

func dhcpAddr4(what, s string) (netip.Addr, error) {
	a, err := netip.ParseAddr(s)
	if err != nil || !a.Is4() {
		return netip.Addr{}, fmt.Errorf("bad %s %q: expected an IPv4 address", what, s)
	}
	return a, nil
}

// dhcpText checks a value sent to clients as text.
func dhcpText(what, s string, maxLen int) error {
	if s == "" || len(s) > maxLen || strings.IndexFunc(s, func(r rune) bool { return r <= ' ' || r > '~' }) >= 0 {
		return fmt.Errorf("bad %s %q: 1-%d printable characters without spaces", what, s, maxLen)
	}
	return nil
}

const dhcpMaxLease = 365*86400 + 23*3600 + 59*60

func (d *DHCPConfig) validate(c *Config) error {
	if d.LeasesFile != "" && strings.ContainsAny(d.LeasesFile, " \t\r\n") {
		return fmt.Errorf("bad lease database path %q", d.LeasesFile)
	}
	names := map[string]bool{}
	type net4 struct {
		name, vrf string
		p         netip.Prefix
	}
	var networks []net4
	for i, p := range d.Interfaces {
		label := p.Name
		if label == "" {
			label = p.Address
		}
		if label == "" {
			return fmt.Errorf("interfaces[%d]: name or address required", i)
		}
		if names[label] {
			return fmt.Errorf("pool %s is configured twice", label)
		}
		names[label] = true
		if err := p.validate(c); err != nil {
			return fmt.Errorf("pool %s: %w", label, err)
		}
		if p.Network != "" {
			n := netip.MustParsePrefix(p.Network)
			for _, o := range networks {
				if o.vrf == p.VRF && o.p.Overlaps(n) {
					return fmt.Errorf("pools %s and %s have overlapping networks %s and %s", o.name, label, o.p, n)
				}
			}
			networks = append(networks, net4{label, p.VRF, n})
		}
	}
	// an interface pool serves the interface's primary subnet: no network pool may too
	for _, p := range d.Interfaces {
		if p.Network != "" || p.Name == "" {
			continue
		}
		vrf := c.interfaceVRF(p.Name)
		for _, a := range ifConfAddrs(c, p.Name)[:min(1, len(ifConfAddrs(c, p.Name)))] {
			for _, n := range networks {
				if n.vrf == vrf && n.p.Contains(a.Addr()) {
					return fmt.Errorf("interface %s is served by pool %s and by pool %s (network %s)", p.Name, p.Name, n.name, n.p)
				}
			}
		}
	}
	for _, x := range d.Excluded {
		s, err := dhcpAddr4("excluded address", x.Start)
		if err != nil {
			return err
		}
		if x.End != "" {
			e, err := dhcpAddr4("excluded address", x.End)
			if err != nil {
				return err
			}
			if e.Less(s) {
				return fmt.Errorf("excluded range %s %s is reversed", x.Start, x.End)
			}
		}
		if x.VRF != "" && !c.hasVRF(x.VRF) {
			return fmt.Errorf("excluded address: vrf %s is not defined", x.VRF)
		}
	}
	return nil
}

// ifConfAddrs is an interface's configured IPv4 addresses.
func ifConfAddrs(c *Config, name string) []netip.Prefix {
	var out []netip.Prefix
	for _, ic := range c.Interfaces {
		if ic.Name != name {
			continue
		}
		for _, s := range ic.Addresses {
			if p, err := netip.ParsePrefix(s); err == nil && p.Addr().Is4() {
				out = append(out, p)
			}
		}
	}
	return out
}

func (p *DHCPIfaceConf) validate(c *Config) error {
	var network netip.Prefix
	if p.Network != "" {
		var err error
		network, err = netip.ParsePrefix(p.Network)
		if err != nil || !network.Addr().Is4() || network.Masked() != network || network.Bits() > 30 || network.Bits() < 8 {
			return fmt.Errorf("bad network %q: an IPv4 subnet of length 8-30, without host bits", p.Network)
		}
		if p.Address != "" {
			return fmt.Errorf("a network pool has no interface address")
		}
		if err := dhcpText("pool name", p.Name, 64); err != nil {
			return err
		}
		if p.VRF != "" && !c.hasVRF(p.VRF) {
			return fmt.Errorf("vrf %s is not defined", p.VRF)
		}
	} else {
		if p.VRF != "" {
			return fmt.Errorf("an interface pool takes the VRF of its interface; vrf needs a network")
		}
		if p.Name != "" {
			if err := validIfname(p.Name); err != nil {
				return err
			}
		}
		if p.Address != "" {
			if _, err := dhcpAddr4("interface address", p.Address); err != nil {
				return err
			}
		}
	}
	ranges := p.Ranges
	if p.RangeStart != "" || p.RangeEnd != "" {
		ranges = append([]DHCPRangeConf{{p.RangeStart, p.RangeEnd}}, ranges...)
	}
	for _, r := range ranges {
		s, err := dhcpAddr4("range start", r.Start)
		if err != nil {
			return err
		}
		e, err := dhcpAddr4("range end", r.End)
		if err != nil {
			return err
		}
		if e.Less(s) {
			return fmt.Errorf("range %s %s is reversed", r.Start, r.End)
		}
		if network.IsValid() && (!network.Contains(s) || !network.Contains(e)) {
			return fmt.Errorf("range %s %s is outside network %s", r.Start, r.End, network)
		}
	}
	lists := []struct {
		what string
		l    []string
	}{{"default router", append(nonEmpty(p.Router), p.Routers...)}, {"DNS server", p.DNS}}
	for _, l := range lists {
		if len(l.l) > 8 {
			return fmt.Errorf("at most 8 %ss", l.what)
		}
		for _, s := range l.l {
			if _, err := dhcpAddr4(l.what, s); err != nil {
				return err
			}
		}
	}
	if p.Domain != "" {
		if err := checkDomainName(p.Domain); err != nil {
			return err
		}
	}
	if len(p.DomainSearch) > 0 {
		b, err := encodeSearchList(p.DomainSearch)
		if err != nil {
			return err
		}
		if len(b) > 1024 {
			return fmt.Errorf("the domain search list is too long")
		}
	}
	if p.LeaseTime < -1 || p.LeaseTime > dhcpMaxLease || p.LeaseTime > 0 && p.LeaseTime < 60 {
		return fmt.Errorf("lease time %d: 60 s to 365 days, or infinite", p.LeaseTime)
	}
	if _, err := encodeClassless(p.Routes); err != nil {
		return err
	}
	if len(p.Routes) > 32 {
		return fmt.Errorf("at most 32 classless static routes")
	}
	if p.NextServer != "" {
		if _, err := dhcpAddr4("next server", p.NextServer); err != nil {
			return err
		}
	}
	if p.Bootfile != "" {
		if err := dhcpText("boot file", p.Bootfile, 127); err != nil {
			return err
		}
	}
	arch := map[int]bool{}
	for _, ab := range p.ArchBootfile {
		if ab.Arch < 0 || ab.Arch > 65535 || arch[ab.Arch] {
			return fmt.Errorf("bad or repeated client architecture %d", ab.Arch)
		}
		arch[ab.Arch] = true
		if err := dhcpText("boot file", ab.Bootfile, 127); err != nil {
			return err
		}
	}
	codes := map[int]bool{}
	for _, o := range p.Options {
		if _, err := o.encode(); err != nil {
			return err
		}
		if codes[o.Code] {
			return fmt.Errorf("option %d is configured twice", o.Code)
		}
		codes[o.Code] = true
	}
	ips, clients := map[netip.Addr]bool{}, map[string]bool{}
	for _, st := range p.Static {
		a, err := dhcpAddr4("reserved address", st.IP)
		if err != nil {
			return err
		}
		if network.IsValid() && !network.Contains(a) {
			return fmt.Errorf("reserved address %s is outside network %s", a, network)
		}
		if ips[a] {
			return fmt.Errorf("address %s is reserved twice", a)
		}
		ips[a] = true
		if st.MAC == "" && st.ClientID == "" {
			return fmt.Errorf("reservation %s needs a hardware address or client identifier", a)
		}
		if st.MAC != "" {
			m, err := net.ParseMAC(st.MAC)
			if err != nil || len(m) != 6 {
				return fmt.Errorf("bad hardware address %q", st.MAC)
			}
			if clients["mac "+m.String()] {
				return fmt.Errorf("hardware address %s has two reservations", m)
			}
			clients["mac "+m.String()] = true
		}
		if st.ClientID != "" {
			id, err := normClientID(st.ClientID)
			if err != nil {
				return err
			}
			if clients["id "+id] {
				return fmt.Errorf("client identifier %s has two reservations", id)
			}
			clients["id "+id] = true
		}
	}
	return nil
}

func nonEmpty(s string) []string {
	if s == "" {
		return nil
	}
	return []string{s}
}

func (r *DHCPRelayConfig) validate(c *Config) error {
	switch r.Policy {
	case "", "replace", "keep", "drop":
	default:
		return fmt.Errorf("information policy must be replace, keep or drop")
	}
	served := map[string]string{} // interfaces with a DHCP pool
	if c.DHCP != nil {
		for _, p := range c.DHCP.Interfaces {
			if p.Network == "" && p.Name != "" {
				served[p.Name] = "pool " + p.Name
				continue
			}
			if n, err := netip.ParsePrefix(p.Network); err == nil {
				for _, ic := range c.Interfaces {
					for _, a := range ifConfAddrs(c, ic.Name) {
						if c.interfaceVRF(ic.Name) == p.VRF && n.Contains(a.Addr()) {
							served[ic.Name] = "pool " + p.Name
						}
					}
				}
			}
		}
	}
	checkServer := func(s DHCPRelayServer, v6 bool) error {
		a, err := netip.ParseAddr(s.Address)
		if err != nil || a.Is4() == v6 || a.Zone() != "" {
			return fmt.Errorf("bad server address %q", s.Address)
		}
		if a.IsUnspecified() || !v6 && (a.IsMulticast() || a == netip.AddrFrom4([4]byte{255, 255, 255, 255})) {
			return fmt.Errorf("bad server address %q", s.Address)
		}
		if s.VRF != "" && s.Global {
			return fmt.Errorf("server %s: vrf and global exclude each other", s.Address)
		}
		if s.VRF != "" && !c.hasVRF(s.VRF) {
			return fmt.Errorf("server %s: vrf %s is not defined", s.Address, s.VRF)
		}
		if s.Interface != "" {
			if !v6 {
				return fmt.Errorf("server %s: an outgoing interface is for DHCPv6 only", s.Address)
			}
			if err := validIfname(s.Interface); err != nil {
				return err
			}
		} else if v6 && (a.IsLinkLocalUnicast() || a.IsLinkLocalMulticast()) {
			return fmt.Errorf("server %s: a link-local destination needs an outgoing interface", s.Address)
		}
		return nil
	}
	seen := map[string]bool{}
	for _, ri := range r.Interfaces {
		if err := validIfname(ri.Name); err != nil {
			return err
		}
		if seen[ri.Name] {
			return fmt.Errorf("interface %s is listed twice", ri.Name)
		}
		seen[ri.Name] = true
		if why, ok := served[ri.Name]; ok {
			return fmt.Errorf("interface %s has a DHCP server (%s) and a helper address", ri.Name, why)
		}
		if c.WAN != nil && c.WAN.Interface == ri.Name && c.WAN.Mode == "dhcp" {
			return fmt.Errorf("interface %s is a DHCP client and cannot relay", ri.Name)
		}
		if len(ri.Servers) == 0 || len(ri.Servers) > 16 {
			return fmt.Errorf("interface %s: 1 to 16 helper addresses", ri.Name)
		}
		for _, s := range ri.Servers {
			if err := checkServer(s, false); err != nil {
				return fmt.Errorf("interface %s: %w", ri.Name, err)
			}
		}
	}
	seen = map[string]bool{}
	for _, ri := range r.Interfaces6 {
		if err := validIfname(ri.Name); err != nil {
			return err
		}
		if seen[ri.Name] {
			return fmt.Errorf("interface %s is listed twice", ri.Name)
		}
		seen[ri.Name] = true
		if c.DHCP6 != nil {
			for _, p := range c.DHCP6.Interfaces {
				if p.Name == ri.Name {
					return fmt.Errorf("interface %s has a DHCPv6 server and a relay destination", ri.Name)
				}
			}
		}
		if len(ri.Servers) == 0 || len(ri.Servers) > 16 {
			return fmt.Errorf("interface %s: 1 to 16 relay destinations", ri.Name)
		}
		for _, s := range ri.Servers {
			if err := checkServer(s, true); err != nil {
				return fmt.Errorf("interface %s: %w", ri.Name, err)
			}
		}
	}
	return nil
}
