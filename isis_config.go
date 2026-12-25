package main

import "fmt"

var isisAuthTypes = map[string]bool{"clear": true, "md5": true, "hmac-sha-1": true, "hmac-sha-256": true, "hmac-sha-384": true, "hmac-sha-512": true}

func (a *ISISAuth) validate(what string) error {
	if a == nil {
		return nil
	}
	if !isisAuthTypes[a.Type] {
		return fmt.Errorf("isis %s: unknown authentication type %q", what, a.Type)
	}
	if a.Key == "" {
		return fmt.Errorf("isis %s: authentication key is empty", what)
	}
	if a.Type == "clear" && len(a.Key) > 254 {
		return fmt.Errorf("isis %s: clear-text password too long", what)
	}
	if a.KeyID < 0 || a.KeyID > 65535 {
		return fmt.Errorf("isis %s: key id out of range", what)
	}
	return nil
}

// levelMask converts level-1 / level-1-2 / level-2-only to a bit mask (1 = L1, 2 = L2).
func levelMask(t string) (uint8, error) {
	switch t {
	case "level-1":
		return 1, nil
	case "level-1-2":
		return 3, nil
	case "", "level-2-only", "level-2":
		return 2, nil
	}
	return 0, fmt.Errorf("unknown level %q (level-1, level-1-2, level-2-only)", t)
}

func (c *Config) validateISIS() error {
	i := c.ISIS
	if i == nil {
		return nil
	}
	// "router isis" without a NET is accepted and stays idle until one is set
	if i.NET != "" {
		if _, _, err := parseNET(i.NET); err != nil {
			return fmt.Errorf("isis: %w", err)
		}
	}
	rmask, err := levelMask(i.IsType)
	if err != nil {
		return fmt.Errorf("isis is-type: %w", err)
	}
	switch i.MetricStyle {
	case "", "wide", "narrow", "transition":
	default:
		return fmt.Errorf("isis metric-style %q: want wide, narrow or transition", i.MetricStyle)
	}
	rng := func(name string, v, lo, hi int) error {
		if v != 0 && (v < lo || v > hi) {
			return fmt.Errorf("isis %s %d out of range %d-%d", name, v, lo, hi)
		}
		return nil
	}
	for _, e := range []struct {
		n         string
		v, lo, hi int
	}{
		{"lsp-mtu", i.LSPMTU, 128, 9000}, {"lsp-refresh-interval", i.LSPRefresh, 1, 65535},
		{"max-lsp-lifetime", i.LSPLife, 350, 65535}, {"lsp-gen-interval", i.LSPGen, 1, 120}, {"maximum-paths", i.MaxPaths, 1, 64},
		{"spf-interval", i.SPFInt, 1, 120}, {"set-overload-bit on-startup", i.OverloadOnStartup, 1, 86400},
	} {
		if err := rng(e.n, e.v, e.lo, e.hi); err != nil {
			return err
		}
	}
	if i.LSPRefresh != 0 {
		life := i.LSPLife
		if life == 0 {
			life = isisLSPLife
		}
		if i.LSPRefresh >= life {
			return fmt.Errorf("isis lsp-refresh-interval %d must be below max-lsp-lifetime %d", i.LSPRefresh, life)
		}
	}
	if err := i.AreaAuth.validate("area-password"); err != nil {
		return err
	}
	if err := i.DomainAuth.validate("domain-password"); err != nil {
		return err
	}
	if err := i.validateOptions(); err != nil { // isis_opts.go
		return err
	}
	for _, ic := range i.Interfaces {
		if err := rng("ipv6 metric", ic.Metric6, 1, 16777214); err != nil {
			return err
		}
		m, err := levelMask(ic.CircuitType)
		if err != nil {
			return fmt.Errorf("isis interface %s circuit-type: %w", ic.Name, err)
		}
		if m&rmask == 0 && ic.CircuitType != "" {
			return fmt.Errorf("isis interface %s: circuit-type %s does not overlap is-type %s", ic.Name, ic.CircuitType, orStr(i.IsType, "level-2-only"))
		}
		switch ic.Network {
		case "", "point-to-point", "broadcast":
		default:
			return fmt.Errorf("isis interface %s: network %q (point-to-point or broadcast)", ic.Name, ic.Network)
		}
		if err := rng("hello-interval", ic.HelloInterval, 1, 600); err != nil {
			return err
		}
		if err := rng("hello-multiplier", ic.HelloMultiplier, 2, 100); err != nil {
			return err
		}
		if err := rng("csnp-interval", ic.CSNPInterval, 1, 600); err != nil {
			return err
		}
		if ic.Priority != nil && (*ic.Priority < 0 || *ic.Priority > 127) {
			return fmt.Errorf("isis interface %s: priority %d out of range 0-127", ic.Name, *ic.Priority)
		}
		if ic.Metric < 0 || ic.Metric > 16777215 {
			return fmt.Errorf("isis interface %s: metric %d out of range", ic.Name, ic.Metric)
		}
		if err := ic.Auth.validate("interface " + ic.Name + " password"); err != nil {
			return err
		}
	}
	return nil
}

func orStr(s, d string) string {
	if s == "" {
		return d
	}
	return s
}
