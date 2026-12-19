package main

import (
	"fmt"
	"strings"
	"time"
)

// system2ShowNodes are the show commands of the system area's wave B settings.
func system2ShowNodes() []*cliNode {
	return []*cliNode{
		kw("watchdog", "Watchdog device and the daemon's health checks").do(func(c *cliCtx, _ []string) error { return c.showWatchdog() }),
	}
}

func (c *cliCtx) showWatchdog() error {
	var s WatchdogStatus
	if err := c.get("/api/system/watchdog", &s); err != nil {
		return err
	}
	if !s.Configured {
		fmt.Fprintln(c.out, "Watchdog is not configured.")
		return nil
	}
	state := "armed"
	if !s.Armed {
		state = "NOT armed"
	}
	fmt.Fprintf(c.out, "Watchdog %s: %s", s.Device, state)
	if s.Identity != "" {
		fmt.Fprintf(c.out, " (%s)", s.Identity)
	}
	fmt.Fprintln(c.out)
	if s.Timeout > 0 {
		fmt.Fprintf(c.out, "  Timeout: %d seconds, keep-alive every %d seconds\n", s.Timeout, max(s.Timeout/3, 1))
	}
	last := "never"
	if !s.LastKick.IsZero() {
		last = fmt.Sprintf("%s ago", time.Since(s.LastKick).Round(time.Second))
	}
	fmt.Fprintf(c.out, "  Keep-alives: %d, last %s\n", s.Kicks, last)
	fmt.Fprintf(c.out, "  Health checks: %s\n", orStr(strings.Join(s.Checks, ", "), "none"))
	switch {
	case !s.Armed:
	case s.Healthy:
		fmt.Fprintln(c.out, "  Health: OK")
	case len(s.Failing) > 0:
		fmt.Fprintf(c.out, "  Health: FAILING, keep-alives stopped: the system resets when the timeout runs out\n")
		for _, f := range s.Failing {
			fmt.Fprintf(c.out, "    %s\n", f)
		}
	}
	if s.Error != "" {
		fmt.Fprintf(c.out, "  Error: %s\n", s.Error)
	}
	return nil
}
