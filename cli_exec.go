package main

import (
	"os"
	"os/exec"
)

// runLocal runs a diagnostic tool (ping, traceroute) on the router itself.
func (c *cliCtx) runLocal(name string, args ...string) error {
	cmd := exec.Command(name, args...)
	cmd.Stdout, cmd.Stderr, cmd.Stdin = c.out, c.out, os.Stdin
	return cmd.Run()
}
