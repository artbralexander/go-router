package main

import (
	"fmt"
	"log/slog"
	"net/netip"
	"regexp"
	"runtime"
	"strconv"
	"strings"
)

// GREConfig describes the IPv4 underlay. InterfaceConf carries the inner addresses.
type GREConfig struct {
	VRF         string  `json:"vrf,omitempty"`
	Source      string  `json:"source"`
	Destination string  `json:"destination"`
	Key         *uint32 `json:"key,omitempty"`
	TTL         int     `json:"ttl,omitempty"`
	MTU         int     `json:"mtu,omitempty"`
}

var greName = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_-]*$`)

func validateGRE(c *Config) error {
	names := map[string]bool{}
	type tunnel struct {
		local, remote string
		key           uint32
	}
	seen := map[tunnel]string{}
	for _, ic := range c.Interfaces {
		g := ic.GRE
		if old, ok := names[ic.Name]; ok && (old || g != nil) {
			return fmt.Errorf("duplicate GRE interface %s", ic.Name)
		}
		names[ic.Name] = g != nil
		if g == nil {
			continue
		}
		if !greName.MatchString(ic.Name) || managedRE.MatchString(ic.Name) || ic.Name == "gre0" || c.L2.port(ic.Name) != nil {
			return fmt.Errorf("interface %s: GRE needs a dedicated routed interface name", ic.Name)
		}
		source, err := tunnelSource(c.Interfaces, g.Source)
		if err != nil {
			return fmt.Errorf("interface %s: %w", ic.Name, err)
		}
		for _, s := range []string{source, g.Destination} {
			a, err := netip.ParseAddr(s)
			if err != nil || !a.Is4() || !a.IsGlobalUnicast() && !a.IsLinkLocalUnicast() {
				return fmt.Errorf("interface %s: expected unicast GRE IPv4 endpoint, got %q", ic.Name, s)
			}
		}
		if source == g.Destination {
			return fmt.Errorf("interface %s: GRE endpoints must differ", ic.Name)
		}
		if g.TTL < 0 || g.TTL > 255 {
			return fmt.Errorf("interface %s: invalid GRE TTL", ic.Name)
		}
		id := tunnel{local: source, remote: g.Destination}
		maxMTU := 65535 - 24
		if g.Key != nil {
			id.key = *g.Key
			maxMTU -= 4
		}
		if other := seen[id]; other != "" {
			return fmt.Errorf("interfaces %s and %s share GRE endpoints and key", other, ic.Name)
		}
		seen[id] = ic.Name
		minMTU := 68
		for _, s := range ic.Addresses {
			if strings.Contains(s, ":") {
				minMTU = 1280
			}
		}
		if g.MTU != 0 && (g.MTU < minMTU || g.MTU > maxMTU) {
			return fmt.Errorf("interface %s: GRE MTU must be %d-%d", ic.Name, minMTU, maxMTU)
		}
	}
	return nil
}

func greGrammar() *cliNode {
	apply := func(f func(*GREConfig, string)) func(*iosB, []string) error {
		return func(b *iosB, t []string) error {
			ic := b.ifConf(b.iface)
			if ic.GRE == nil {
				ic.GRE = &GREConfig{}
			}
			f(ic.GRE, t[2])
			return nil
		}
	}
	return kw("tunnel", "Point-to-point tunnel",
		kw("mode", "Encapsulation", kw("gre", "Generic Routing Encapsulation", kw("ip", "IPv4 transport").set(apply(func(*GREConfig, string) {})))),
		kw("vrf", "Outer routing table", param("WORD", "Transport VRF").set(apply(func(g *GREConfig, s string) { g.VRF = s }))),
		kw("source", "Outer source", param("A.B.C.D", "Local address").set(apply(func(g *GREConfig, s string) { g.Source = s })),
			interfaceNameParam("Interface whose address is used").set(apply(func(g *GREConfig, s string) { g.Source = s }))),
		kw("destination", "Outer destination", param("A.B.C.D", "Remote address").set(apply(func(g *GREConfig, s string) { g.Destination = s }))),
		kw("ttl", "Outer TTL", param("<1-255>", "Hop limit").set(apply(func(g *GREConfig, s string) { g.TTL = atoi(s) }))),
		kw("mtu", "Tunnel MTU", param("<68-65511>", "Inner packet bytes").set(apply(func(g *GREConfig, s string) { g.MTU = atoi(s) }))),
		kw("key", "Symmetric GRE key", param("<0-4294967295>", "Key").set(apply(func(g *GREConfig, s string) { v, _ := strconv.ParseUint(s, 10, 32); k := uint32(v); g.Key = &k }))))
}

func (g *GREConfig) lines() []string {
	lines := []string{"tunnel mode gre ip", "tunnel source " + g.Source, "tunnel destination " + g.Destination}
	if g.VRF != "" {
		lines = append(lines, "tunnel vrf "+g.VRF)
	}
	if g.Key != nil {
		lines = append(lines, fmt.Sprintf("tunnel key %d", *g.Key))
	}
	if g.TTL != 0 {
		lines = append(lines, "tunnel ttl "+strconv.Itoa(g.TTL))
	}
	if g.MTU != 0 {
		lines = append(lines, "tunnel mtu "+strconv.Itoa(g.MTU))
	}
	return lines
}

const greAlias = "bgprouter:gre"

// Only delete GRE devices marked by this daemon, including leftovers after a crash.
func cleanGRE(run l2Runner) error {
	out, err := run("ip", "-j", "-d", "link", "show", "type", "gre")
	if err != nil {
		return fmt.Errorf("list GRE links: %w: %s", err, out)
	}
	links, err := parseIPLinks(out)
	if err != nil {
		return err
	}
	for name, link := range links {
		if link.Kind == "gre" && link.Alias == greAlias {
			if err := greLink(run, "delete", "dev", name); err != nil {
				return err
			}
		}
	}
	return nil
}

func greLink(run l2Runner, args ...string) error {
	out, err := run(append([]string{"ip", "link"}, args...)...)
	if err != nil {
		return fmt.Errorf("ip link %s: %w: %s", strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}

func startGRE(interfaces []InterfaceConf, run l2Runner) (func(), error) {
	var tunnels []InterfaceConf
	for _, ic := range interfaces {
		if ic.GRE != nil {
			tunnels = append(tunnels, ic)
		}
	}
	if runtime.GOOS != "linux" && len(tunnels) == 0 {
		return func() {}, nil
	}
	err := cleanGRE(run)
	if len(tunnels) == 0 {
		return func() {}, nil
	}
	if err != nil {
		return nil, err
	}
	stop := func() {
		if err := cleanGRE(run); err != nil {
			slog.Warn("GRE cleanup", "err", err)
		}
	}
	for _, ic := range tunnels {
		g := *ic.GRE
		if g.Source, err = tunnelSource(interfaces, g.Source); err != nil {
			stop()
			return nil, err
		}
		if g.MTU == 0 {
			g.MTU = ic.MTU
		}
		if err := g.create(ic.Name, run); err != nil {
			stop()
			return nil, err
		}
	}
	return stop, nil
}

func (g *GREConfig) create(name string, run l2Runner) error {
	args := []string{"add", "name", name, "type", "gre", "local", g.Source, "remote", g.Destination}
	if g.VRF != "" {
		args = append(args, "dev", g.VRF)
	}
	if g.Key != nil {
		args = append(args, "key", strconv.FormatUint(uint64(*g.Key), 10))
	}
	if g.TTL != 0 {
		args = append(args, "ttl", strconv.Itoa(g.TTL))
	}
	if err := greLink(run, args...); err != nil {
		return err
	}
	args = []string{"set", "dev", name, "alias", greAlias, "up"}
	if g.MTU != 0 {
		args = append(args, "mtu", strconv.Itoa(g.MTU))
	}
	if err := greLink(run, args...); err != nil {
		if delErr := greLink(run, "delete", "dev", name); delErr != nil {
			slog.Warn("GRE rollback", "err", delErr)
		}
		return err
	}
	return nil
}
