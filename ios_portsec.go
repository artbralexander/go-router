package main

// IOS grammar of port security (portsec.go): "switchport port-security ..." in
// interface configuration mode.

import (
	"fmt"
	"net"
	"slices"
)

func (b *iosB) portSec() *PortSecurityConf {
	for i := range b.c.PortSecurity {
		if b.c.PortSecurity[i].Interface == b.iface {
			return &b.c.PortSecurity[i]
		}
	}
	b.c.PortSecurity = append(b.c.PortSecurity, PortSecurityConf{Interface: b.iface})
	return &b.c.PortSecurity[len(b.c.PortSecurity)-1]
}

func portSecGrammar() *cliNode {
	ps := func(f func(p *PortSecurityConf, t []string) error) func(b *iosB, t []string) error {
		return func(b *iosB, t []string) error { return f(b.portSec(), t) }
	}
	violation := func(word, help string) *cliNode {
		return kw(word, help).set(ps(func(p *PortSecurityConf, _ []string) error {
			p.Violation = word
			if word == "shutdown" {
				p.Violation = ""
			}
			return nil
		}))
	}
	return kw("port-security", "Security related command",
		kw("maximum", "Max secure addresses",
			param("<1-4096>", "Maximum addresses").set(ps(func(p *PortSecurityConf, t []string) error {
				p.Maximum = atoi(t[len(t)-1])
				if p.Maximum == 1 {
					p.Maximum = 0
				}
				return nil
			}))),
		kw("violation", "Security violation mode",
			violation("protect", "Security violation protect mode"),
			violation("restrict", "Security violation restrict mode"),
			violation("shutdown", "Security violation shutdown mode")),
		kw("mac-address", "Secure mac address",
			param("H.H.H", "48 bit mac address").set(ps(func(p *PortSecurityConf, t []string) error {
				hw, err := net.ParseMAC(t[len(t)-1])
				if err != nil || len(hw) != 6 {
					return fmt.Errorf("bad MAC address %q", t[len(t)-1])
				}
				if m := ciscoMAC(hw.String()); !slices.Contains(p.MACs, m) {
					p.MACs = append(p.MACs, m)
				}
				return nil
			})).many().key(4)),
	).set(ps(func(p *PortSecurityConf, _ []string) error { p.Enabled = true; return nil })).many() // beside its parameters, not instead of them
}

// addPortSecGrammar puts "port-security" under the interface mode's "switchport".
func addPortSecGrammar(g map[string]*cliNode) {
	for _, n := range g[modeIf].children {
		if n.word == "switchport" {
			n.children = append(n.children, portSecGrammar())
			return
		}
	}
}

// portSecInterfaceLines renders the lines in each interface's block.
func portSecInterfaceLines(c *Config, add func(ref, line string)) {
	for _, p := range c.PortSecurity {
		if p.Maximum != 0 {
			add(p.Interface, fmt.Sprintf("switchport port-security maximum %d", p.Maximum))
		}
		if p.Violation != "" {
			add(p.Interface, "switchport port-security violation "+p.Violation)
		}
		for _, m := range p.MACs {
			add(p.Interface, "switchport port-security mac-address "+m)
		}
		if p.Enabled {
			add(p.Interface, "switchport port-security")
		}
	}
}
