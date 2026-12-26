package main

// Access lists a RADIUS server gives to a host: Filter-Id names lists of this router,
// ip:inacl#N and ipv6:inacl#N carry the entries. They become table netdev
// bgprouter_dot1x with one chain per port on its ingress, so that they work on switch
// ports and routed ports alike; the chain runs after the programs of dot1x_bpf.go, on
// frames of admitted hosts only.
//
// A list filters its own family. As with an access group, ARP and the other family
// pass; a host for which the server names an IPv4 list only is not filtered in IPv6.

import (
	"cmp"
	"errors"
	"fmt"
	"slices"
	"strings"
)

const (
	dot1xTable = "bgprouter_dot1x"
	// dot1xHook is the chains' priority on the port's ingress hook. All tables there have
	// different ones, so that their order does not depend on which was loaded first:
	// subscribers -160, sessions -150, this one, the queues for received packets
	// (qosIFBHook), the flowtable 0. The last two take packets away from the hook, so
	// whatever filters must be before them (TestIngressHookOrder).
	dot1xHook = -10
)

// dot1xACLProgs compiles the lists of a grant; nil for a family without one. A list
// that does not exist or has no entries is an error: it must never mean "everything".
func dot1xACLProgs(c *Config, g dot1xGrant) (progs [2]*aclProg, err error) {
	if g.Filter != "" && len(g.ACL4)+len(g.ACL6) > 0 {
		return progs, errors.New("Filter-Id and inacl entries together")
	}
	f := c.Firewall
	if f == nil {
		f = &FirewallConfig{}
	}
	name := g.Filter
	if name == "" {
		if f, err = dot1xInlineACL(g); err != nil {
			return progs, err
		}
		name = "RADIUS"
	}
	for i := range progs {
		p, err := lookupACL(f, name, i == 1)
		if err != nil {
			return progs, err
		}
		if err := checkFirewallOnly(p, "port access control"); err != nil {
			return progs, err
		}
		progs[i] = p
	}
	if progs[0] == nil && progs[1] == nil {
		return progs, fmt.Errorf("access list %q does not exist here or is empty", name)
	}
	return progs, nil
}

// dot1xInlineACL reads the entries through the configuration grammar, which checks them
// as if an operator had typed them.
func dot1xInlineACL(g dot1xGrant) (_ *FirewallConfig, err error) {
	defer recoverInput("inacl", &err)
	var b strings.Builder
	for i, list := range [][]string{g.ACL4, g.ACL6} {
		if len(list) == 0 {
			continue
		}
		b.WriteString([]string{"ip access-list extended RADIUS\n", "ipv6 access-list RADIUS\n"}[i])
		for _, e := range list {
			w := strings.Fields(e)
			if len(w) > 0 && w[0] == "remark" { // servers send the comments of a list too
				continue
			}
			if strings.ContainsFunc(e, func(r rune) bool { return r < ' ' || r > '~' }) || len(w) == 0 || w[0] != "permit" && w[0] != "deny" {
				return nil, fmt.Errorf("inacl entry %q: permit or deny expected", e)
			}
			b.WriteString(" " + strings.Join(w, " ") + "\n")
		}
	}
	c, err := iosToConfig(b.String())
	if err == nil {
		err = bindObjectGroups(c)
	}
	if err != nil {
		return nil, fmt.Errorf("inacl: %w", err)
	}
	if c.Firewall == nil {
		return nil, errors.New("inacl: no entries")
	}
	return c.Firewall, nil
}

type dot1xACLHost struct {
	Port  string
	MAC   [6]byte
	Progs [2]*aclProg
}

// dot1xACLScript writes the table; "" without hosts.
func dot1xACLScript(hosts []dot1xACLHost, groups *ogSet) string {
	if len(hosts) == 0 {
		return ""
	}
	slices.SortFunc(hosts, func(a, b dot1xACLHost) int {
		return cmp.Or(strings.Compare(a.Port, b.Port), slices.Compare(a.MAC[:], b.MAC[:]))
	})
	var b strings.Builder
	w := func(f string, a ...any) { fmt.Fprintf(&b, f+"\n", a...) }
	w("table netdev %s {}", dot1xTable)
	w("delete table netdev %s", dot1xTable)
	w("table netdev %s {", dot1xTable)
	var names []string
	for _, h := range hosts {
		for _, p := range h.Progs {
			if p != nil {
				names = append(names, p.groupNames()...)
			}
		}
	}
	groups.NftDecls(w, names, "netdev")
	var ports []string
	jumps := map[string][]string{}
	for i, h := range hosts {
		if jumps[h.Port] == nil {
			ports = append(ports, h.Port)
		}
		mac := guardHWText(h.MAC)
		// an inner VLAN tag would hide the packet from the list
		jumps[h.Port] = append(jumps[h.Port], fmt.Sprintf("ether saddr %s ether type { 0x8100, 0x88a8 } counter drop", mac))
		for v6, p := range h.Progs {
			if p == nil {
				continue
			}
			chain := fmt.Sprintf("h%d_%d", i, 4+2*v6)
			w("  chain %s {", chain)
			for j := range p.Rules {
				for _, l := range nftACLRuleAs(p, j, "accept", "drop", "dot1x ") {
					w("    %s", l)
				}
			}
			w("    counter drop comment %s", nftQuote(p.Name+" implicit deny"))
			w("  }")
			jumps[h.Port] = append(jumps[h.Port], fmt.Sprintf("ether saddr %s ether type %s jump %s", mac, []string{"ip", "ip6"}[v6], chain))
		}
	}
	for i, port := range ports {
		w("  chain port%d {", i)
		w("    type filter hook ingress device %s priority %d; policy accept;", nftQuote(port), dot1xHook)
		for _, j := range jumps[port] {
			w("    %s", j)
		}
		w("  }")
	}
	w("}")
	return b.String()
}

func guardHWText(m [6]byte) string {
	return fmt.Sprintf("%02x:%02x:%02x:%02x:%02x:%02x", m[0], m[1], m[2], m[3], m[4], m[5])
}
