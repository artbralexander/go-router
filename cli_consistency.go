package main

import "fmt"

// Exec commands that make the CLI match IOS habits without belonging to one feature area
// (CLI and web UI consistency).

// consistencyShowNodes are extra "show" commands.
func consistencyShowNodes() []*cliNode {
	return []*cliNode{
		kw("privilege", "Show current privilege level").do(func(c *cliCtx, _ []string) error { return c.showPrivilege() }),
	}
}

// ipVRFShowNode is "show ip vrf", the older IOS spelling of "show vrf".
func ipVRFShowNode() *cliNode {
	return kw("vrf", "VPN Routing/Forwarding instance information",
		kw("detail", "Detailed VRF information").do(func(c *cliCtx, _ []string) error { return c.showVRF(true) }),
		vrfLeaksShowNode(), // protocols area (cli_vrfleak.go)
	).do(func(c *cliCtx, _ []string) error { return c.showVRF(false) })
}

// showPrivilege prints the session's privilege level as IOS does. The daemon decides it
// (local socket: the SSH user's level; web: the login's), so the CLI asks.
func (c *cliCtx) showPrivilege() error {
	var s SessionInfo
	if err := c.get("/api/system/session", &s); err != nil {
		return err
	}
	lvl := s.Privilege
	if lvl == 0 {
		lvl = privAdmin
	}
	fmt.Fprintf(c.out, "Current privilege level is %d\n", lvl)
	return nil
}
