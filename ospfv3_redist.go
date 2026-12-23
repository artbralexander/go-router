package main

// "redistribute ospfv3 N", as on IOS XE, wherever "redistribute ospf6" is accepted.
//
// It is another spelling of "redistribute ospf6", and that is the form shown and saved: a
// routing table has one OSPFv3 process per address family, so the number selects nothing,
// RIB protocol "ospf6" holds the routes of both families, and older releases can read the
// saved line. The number is only checked: with another process running in that table the
// line would redistribute that one's routes.

import (
	"fmt"
	"slices"
	"strconv"
	"strings"
)

// ospfv3Redist is one "redistribute ospfv3 N" of the text being read.
type ospfv3Redist struct {
	mode, vrf string
	process   int
}

// addOSPFv3Redist adds it beside every "redistribute ospf6", once those have their options.
func addOSPFv3Redist(g map[string]*cliNode) {
	for _, mode := range []string{modeBGP, modeBGPAF, modeBGPVRF, modeOSPF, modeISIS} {
		red := childNamed(g[mode], "redistribute")
		if red == nil {
			continue
		}
		old := childNamed(red, "ospf6")
		if old == nil {
			continue
		}
		seen := map[*cliNode]*cliNode{}
		id := cloneNodes([]*cliNode{old}, seen)[0]
		for _, c := range seen {
			if apply := c.apply; apply != nil {
				c.set(func(b *iosB, t []string) error {
					vrf := ""
					switch mode {
					case modeBGPVRF:
						vrf = b.bgpVRF
					case modeOSPF, modeISIS:
						vrf = b.igpVRF
					}
					b.v3.redist = append(b.v3.redist, ospfv3Redist{mode, vrf, atoi(t[2])})
					return apply(b, asRedistOSPF6(t))
				})
			}
			if c.keyLen > 0 {
				c.keyLen++
			}
		}
		id.word, id.param, id.help = "<1-65535>", true, "Process ID"
		red.children = append(red.children, kw("ospfv3", "Redistribute OSPFv3 routes, of both address families", id))
	}
}

// asRedistOSPF6 turns "redistribute ospfv3 N ..." into "redistribute ospf6 ...".
func asRedistOSPF6(t []string) []string {
	return slices.Concat([]string{"redistribute", "ospf6"}, t[min(3, len(t)):])
}

// check compares the process with those that run in the table the line reads from.
func (r ospfv3Redist) check(c *Config) error {
	var have []string
	add := func(process int) {
		have = appendUnique(have, strconv.Itoa(process))
	}
	if r.mode != modeOSPF { // OSPFv2 takes IPv4 routes only
		var o *OSPF6Config
		if r.vrf == "" {
			o = c.OSPF6
		} else if v := c.vrfConf(r.vrf); v != nil {
			o = v.OSPF6
		}
		if o != nil {
			if o.Process == 0 {
				return nil // "ipv6 router ospf N" does not keep its number in the default table
			}
			add(o.Process)
		}
	}
	if o := c.OSPFv3; o != nil {
		for _, p := range o.Processes {
			for _, a := range p.AddressFamilies {
				if a.VRF == r.vrf && (r.mode != modeOSPF || a.Family == "ipv4") {
					add(p.Process)
				}
			}
		}
		for _, i := range o.Interfaces { // these create the process and the family
			if vrf, _ := c.ifaceRefVRF(i.Name, ""); i.Area != "" && vrf == r.vrf && (r.mode != modeOSPF || i.Family == "ipv4") {
				add(i.Process)
			}
		}
	}
	if len(have) == 0 || slices.Contains(have, strconv.Itoa(r.process)) {
		return nil
	}
	return fmt.Errorf("redistribute ospfv3 %d%s: the OSPFv3 process there is %s", r.process, vrfNote(r.vrf), have[0])
}

// redistOSPFv3 checks a typed "redistribute ospfv3 N" of the mode at depth against the
// candidate configuration, before resolve turns it into the form that is shown.
func (s *cfgSession) redistOSPFv3(depth int, t []string) error {
	if len(t) < 3 || t[0] != "redistribute" || t[1] != "ospfv3" {
		return nil
	}
	c, err := iosToConfig(renderCfgTree(s.tree))
	if err != nil {
		return nil // reported when the change is applied
	}
	return ospfv3Redist{s.modes[depth], tokenVRF(strings.Fields(s.stack[depth-1].text)), atoi(t[2])}.check(c)
}
