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
		kw("system", "The router as a whole",
			kw("mode", "Normal or maintenance mode").do(func(c *cliCtx, _ []string) error { return c.showSystemMode() })),
		kw("login", "Login policy: block-for, failed-login blocks, password length").do(func(c *cliCtx, _ []string) error { return c.showLogin() }),
		kw("kron", "Command scheduler",
			kw("schedule", "Occurrences, their next run and last result",
				kw("detail", "With the output of the last run").do(func(c *cliCtx, _ []string) error { return c.showKron(true) }),
			).do(func(c *cliCtx, _ []string) error { return c.showKron(false) })),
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

func (c *cliCtx) showKron(detail bool) error {
	var st []KronStatus
	if err := c.get("/api/system/kron", &st); err != nil {
		return err
	}
	if len(st) == 0 {
		fmt.Fprintln(c.out, "No kron occurrences are scheduled.")
		return nil
	}
	fmt.Fprintln(c.out, "Kron Occurrence Schedule")
	for _, s := range st {
		switch {
		case s.Done:
			fmt.Fprintf(c.out, "%s inactive, ran once (%s)\n", s.Name, s.Schedule)
		case !s.Next.IsZero():
			d := time.Until(s.Next).Round(time.Second)
			fmt.Fprintf(c.out, "%s inactive, will run again in %d days %02d:%02d:%02d at %s (%s)\n", s.Name,
				int(d.Hours())/24, int(d.Hours())%24, int(d.Minutes())%60, int(d.Seconds())%60, s.Next.Local().Format("15:04 Mon Jan 2"), s.Schedule)
		default:
			fmt.Fprintf(c.out, "%s (%s)\n", s.Name, s.Schedule)
		}
		if s.Runs > 0 {
			fmt.Fprintf(c.out, "  runs %d, failures %d, last %s: %s\n", s.Runs, s.Failures, s.LastRun.Local().Format("2006-01-02 15:04:05"), s.LastResult)
		}
		if detail && s.LastOutput != "" {
			for _, l := range strings.Split(strings.TrimRight(s.LastOutput, "\n"), "\n") {
				fmt.Fprintf(c.out, "    %s\n", l)
			}
		}
	}
	return nil
}

func (c *cliCtx) showLogin() error {
	var s LoginStatus
	if err := c.get("/api/system/login", &s); err != nil {
		return err
	}
	b := s.Block
	if s.Configured {
		fmt.Fprintf(c.out, "Web UI logins: a source is blocked for %d seconds after %d failures within %d seconds (login block-for).\n", b.BlockFor, b.Attempts, b.Within)
	} else {
		fmt.Fprintf(c.out, "No login block-for: the web UI blocks a source for %d seconds after %d failures within %d seconds.\n", b.BlockFor, b.Attempts, b.Within)
	}
	if s.MinLength > 0 {
		fmt.Fprintf(c.out, "New secrets need at least %d characters (security passwords min-length).\n", s.MinLength)
	}
	if len(s.Blocked) == 0 {
		fmt.Fprintln(c.out, "No source is blocked.")
	}
	for _, x := range s.Blocked {
		fmt.Fprintf(c.out, "Blocked: %s\n", x)
	}
	return nil
}
