package main

// Static routes between VRFs (docs/vrf-vpn.md#local-route-leaking). On IOS route targets
// act on the VRF's BGP table, so a static route reaches another VRF only when it is
// redistributed there. Here the routing table is the source, and a static default of one
// VRF once took the place of another VRF's own. So a static route is passed on only when it
// is in the VRF's BGP table, or with "export static" in its definition, which also works
// without BGP.
//
// Releases up to 0.12.0 passed on every static route. What an older router saved has
// neither "export static" nor "no export static" for a VRF where that matters, while a
// saved configuration of this release always has one of them (settleStaticLeaks): files
// without it get "export static" (oldStaticLeaks) and work as before.

import (
	"encoding/json"
	"log/slog"
	"net/netip"
	"slices"
	"strings"
)

// staticsHeldBack reports whether v has static routes that its BGP does not originate for
// certain, so that "export static" makes a difference.
func staticsHeldBack(c *Config, v *VRFConfig) bool {
	if c.Firewall != nil && slices.ContainsFunc(c.Firewall.OutsideNAT, func(o OutsideNAT) bool { return o.VRF == v.Name && o.AddRoute }) {
		return true
	}
	for _, sr := range v.StaticRoutes {
		p, err := netip.ParsePrefix(sr.Prefix)
		if err != nil {
			continue
		}
		if b := v.BGP; c.BGP != nil && b != nil {
			if slices.Contains(b.Redistribute, "static") && b.RedistRouteMap["static"] == "" {
				continue
			}
			if slices.ContainsFunc(b.Networks, func(n string) bool { x, err := netip.ParsePrefix(n); return err == nil && x.Masked() == p.Masked() }) {
				continue
			}
		}
		return true
	}
	return false
}

// staticLeakSources are the VRFs for which it matters: others on this router import them.
func staticLeakSources(c *Config) []*VRFConfig {
	from := map[string]bool{}
	for _, p := range leakPairs(c) {
		from[p.Src] = true
	}
	var out []*VRFConfig
	for i := range c.VRFs {
		if v := &c.VRFs[i]; from[v.Name] && staticsHeldBack(c, v) {
			out = append(out, v)
		}
	}
	return out
}

// settleStaticLeaks gives ExportStatic its one form: true as configured, false where it
// matters and is not configured, else nothing.
func (c *Config) settleStaticLeaks() {
	for i := range c.VRFs {
		if s := c.VRFs[i].ExportStatic; s != nil && !*s {
			c.VRFs[i].ExportStatic = nil
		}
	}
	for _, v := range staticLeakSources(c) {
		if v.ExportStatic == nil {
			v.ExportStatic = new(bool)
		}
	}
}

// oldStaticLeaks writes "export static" into a configuration from before, and names the
// VRFs that got it.
func oldStaticLeaks(c *Config) (names []string) {
	for _, v := range staticLeakSources(c) {
		if v.ExportStatic == nil {
			on := true
			v.ExportStatic = &on
			names = append(names, v.Name)
		}
	}
	return names
}

// configFromFile parses a configuration that was stored, perhaps by an older release, in
// either format.
func configFromFile(data []byte) (*Config, error) {
	var c *Config
	var err error
	if isJSONConfig(data) {
		if cfg, err := parseConfig(data); err != nil {
			return cfg, err
		}
		c = &Config{}
		err = json.Unmarshal(data, c)
	} else {
		c, err = iosToConfig(string(data))
	}
	if err != nil {
		return nil, err
	}
	if names := oldStaticLeaks(c); len(names) > 0 {
		slog.Info("configuration of an older release: static routes go on leaking to other VRFs (\"export static\"); \"no export static\" keeps them in their VRF",
			"vrfs", strings.Join(names, " "))
	}
	if data, err = json.Marshal(c); err != nil {
		return nil, err
	}
	return parseConfig(data)
}
