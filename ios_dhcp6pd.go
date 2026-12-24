package main

import (
	"fmt"
	"strconv"
)

// ============================================================================
// IOS grammar of DHCPv6 prefix delegation and relayed requests:
//
//	ipv6 local pool NAME X:X::X/M ASSIGNED-LEN
//	ipv6 dhcp pool NAME
//	 prefix-delegation pool LOCAL-POOL [lifetime VALID PREFERRED]
//	 prefix-delegation X:X::X/M DUID
//	 link-address X:X::X/M
//	 vrf NAME
//	ipv6 dhcp-relay option remote-id
// ============================================================================

func dhcp6PDPoolGrammar() []*cliNode {
	setPool := func(b *iosB, t []string) error {
		p := b.dhcp6Pool()
		p.PDPool, p.PDValid, p.PDPreferred = t[2], 0, 0
		if len(t) == 6 {
			v, _ := strconv.ParseUint(t[4], 10, 32)
			pr, _ := strconv.ParseUint(t[5], 10, 32)
			p.PDValid, p.PDPreferred = int(v), int(pr)
		}
		return nil
	}
	return []*cliNode{
		kw("prefix-delegation", "Delegate prefixes to requesting routers (IA_PD)",
			kw("pool", "Delegate prefixes from an IPv6 local pool",
				param("WORD", "ipv6 local pool name",
					kw("lifetime", "Lifetimes of the delegated prefixes",
						param("<60-4294967295>", "Valid lifetime in seconds",
							param("<60-4294967295>", "Preferred lifetime in seconds").set(setPool).key(2)))).set(setPool).key(2)),
			param("X:X::X/M", "Prefix reserved for one client",
				param("WORD", "The client's DUID in hex, e.g. 0003.0001.0211.2233.4455").set(func(b *iosB, t []string) error {
					d, err := normClientID(t[2])
					if err != nil {
						d = t[2] // validation reports it
					}
					p := b.dhcp6Pool()
					for i := range p.PDStatic {
						if p.PDStatic[i].Prefix == t[1] {
							p.PDStatic[i].DUID = d
							return nil
						}
					}
					p.PDStatic = append(p.PDStatic, DHCP6PDStatic{Prefix: t[1], DUID: d})
					return nil
				}).many().key(2))),
		kw("link-address", "Serve requests relayed from this link",
			param("X:X::X/M", "The link's prefix (the relay agent's link address is in it)").set(func(b *iosB, t []string) error {
				b.dhcp6Pool().LinkAddress = t[1]
				return nil
			})),
		kw("vrf", "Receive relayed requests in a VRF",
			param("WORD", "VRF name").set(func(b *iosB, t []string) error { b.dhcp6Pool().VRF = t[1]; return nil })),
	}
}

// addDHCP6PDGrammar adds "ipv6 local pool" and "ipv6 dhcp-relay". Called after the
// routing area, whose "ipv6 local policy" owns the "local" keyword.
func addDHCP6PDGrammar(g map[string]*cliNode) {
	glob := childNamed(g[modeGlobal], "ipv6")
	local := childNamed(glob, "local")
	if local == nil {
		local = kw("local", "Specify local options")
		glob.children = append(glob.children, local)
	}
	local.children = append(local.children,
		kw("pool", "IPv6 local prefix pool (for prefix delegation)",
			param("WORD", "Pool name",
				param("X:X::X/M", "Prefix of the pool",
					param("<8-128>", "Length of each delegated prefix (8-64), or 128: single addresses for VPN clients").set(func(b *iosB, t []string) error {
						d := b.dhcp6()
						n, _ := strconv.Atoi(t[5])
						for i := range d.LocalPools {
							if d.LocalPools[i].Name == t[3] {
								d.LocalPools[i].Prefix, d.LocalPools[i].Assigned = t[4], n
								return nil
							}
						}
						d.LocalPools = append(d.LocalPools, IPv6LocalPool{Name: t[3], Prefix: t[4], Assigned: n})
						return nil
					}).many().key(4)))))
	glob.children = append(glob.children,
		kw("dhcp-relay", "DHCPv6 relay agent options",
			kw("option", "Options the relay agent inserts",
				kw("remote-id", "Insert the Remote-Id option (RFC 4649): the router's host name").set(func(b *iosB, _ []string) error {
					b.relay().RemoteID6 = true
					return nil
				}))))
}

// renderDHCP6PD writes the local pools (before the DHCPv6 pools that use them).
func renderDHCP6Local(w func(int, string, ...any), d *DHCP6Config) {
	if d == nil {
		return
	}
	for _, lp := range d.LocalPools {
		w(0, "ipv6 local pool %s %s %d", lp.Name, lp.Prefix, lp.Assigned)
	}
}

// renderDHCP6PoolPD writes a pool's prefix delegation and relay settings.
func renderDHCP6PoolPD(w func(int, string, ...any), p *DHCP6IfaceConf) {
	if p.LinkAddress != "" {
		w(1, "link-address %s", p.LinkAddress)
	}
	if p.VRF != "" {
		w(1, "vrf %s", p.VRF)
	}
	if p.PDPool != "" {
		life := ""
		if p.PDValid > 0 {
			life = fmt.Sprintf(" lifetime %d %d", p.PDValid, p.PDPreferred)
		}
		w(1, "prefix-delegation pool %s%s", p.PDPool, life)
	}
	for _, s := range p.PDStatic {
		w(1, "prefix-delegation %s %s", s.Prefix, s.DUID)
	}
}
