package main

import (
	"fmt"
	"strings"
)

// Show output for BGP interface neighbors (bgp_unnum.go).

// ifaceNeighbor makes a parameter complete interface names.
func ifaceNeighbor(n *cliNode) *cliNode { n.interfaceArg = true; return n }

// sameNeighbor compares a neighbor from the API with the one typed: interface names have
// several spellings.
func sameNeighbor(have, typed string) bool {
	return have == typed || linuxName(have) == linuxName(typed)
}

func (c *cliCtx) showUnnumbered(u *UnnumberedStatus) {
	if u == nil {
		return
	}
	fmt.Fprintf(c.out, "  Interface neighbor (unnumbered): local address %s\n", orStr(u.Local, "none"))
	if len(u.Routers) > 0 {
		fmt.Fprintf(c.out, "    Routers heard on the link: %s\n", strings.Join(u.Routers, ", "))
	}
	if u.OwnRA {
		fmt.Fprintln(c.out, "    Router advertisements: sent for BGP, router lifetime 0")
	} else {
		fmt.Fprintln(c.out, "    Router advertisements: as configured with \"ipv6 nd\" on the interface")
	}
	if u.Problem != "" {
		fmt.Fprintf(c.out, "    %s\n", u.Problem)
	}
	if u.NoKeyedIn {
		fmt.Fprintln(c.out, "    Incoming connections are refused: another neighbor with this address has a different key")
	}
	if u.Local != "" {
		if u.ExtendNH {
			fmt.Fprintln(c.out, "    Extended next hop (IPv4 over IPv6): negotiated")
		} else {
			fmt.Fprintln(c.out, "    Extended next hop (IPv4 over IPv6): not offered by the neighbor")
		}
	}
}
