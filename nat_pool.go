package main

// Address allocation options of a NAT pool (an extension: IOS has none; VyOS has
// "translation options address-mapping persistent" and "port-mapping random|
// fully-random"):
//
//	ip nat pool NAME START END prefix-length N [persistent] [random|fully-random]
//
// persistent gives a client the same pool address for every connection (nftables
// "persistent"); random randomises the source port the kernel picks (seeded by
// the connection, "random"); fully-random uses a fully random port for each
// connection ("fully-random"). Without them the kernel keeps the original port
// when it is free and spreads clients over the pool by a hash of the addresses.

import (
	"fmt"
	"strings"
)

// poolFlagGrammar is what may follow the pool's prefix length or netmask.
func poolFlagGrammar(set func(*iosB, []string) error) []*cliNode {
	rnd := func() []*cliNode {
		return []*cliNode{
			kw("random", "Randomise the translated source port").set(set).key(4),
			kw("fully-random", "Use a fully random source port for each connection").set(set).key(4),
		}
	}
	return append([]*cliNode{kw("persistent", "Give a client the same pool address for every connection", rnd()...).set(set).key(4)}, rnd()...)
}

// parsePoolFlags reads the options after the prefix length.
func parsePoolFlags(p *NATPool, t []string) error {
	for _, w := range t {
		switch w {
		case "persistent":
			p.Persistent = true
		case "random", "fully-random":
			if p.Random != "" {
				return fmt.Errorf("give random or fully-random, not both")
			}
			p.Random = w
		default:
			return fmt.Errorf("bad pool option %q", w)
		}
	}
	return nil
}

func validPoolFlags(p NATPool) error {
	if p.Random != "" && p.Random != "random" && p.Random != "fully-random" {
		return fmt.Errorf("nat pool %s: bad port option %q: random or fully-random", p.Name, p.Random)
	}
	return nil
}

func poolFlagText(p NATPool) string {
	s := ""
	if p.Persistent {
		s += " persistent"
	}
	if p.Random != "" {
		s += " " + p.Random
	}
	return s
}

// poolFlags is the nftables flags of the named pool's snat statement.
func poolFlags(pools []NATPool, name string) string {
	for _, p := range pools {
		if p.Name != name {
			continue
		}
		var f []string
		if p.Persistent {
			f = append(f, "persistent")
		}
		if p.Random != "" {
			f = append(f, p.Random)
		}
		if len(f) > 0 {
			return " " + strings.Join(f, ",")
		}
	}
	return ""
}
