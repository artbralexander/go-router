package main

// Event manager commands (eem.go): show event manager policy registered | history
// events, event manager run NAME.

import (
	"fmt"
	"net/url"
	"strings"
	"time"
)

func eemShowNodes() []*cliNode {
	return []*cliNode{
		kw("event", "Event manager",
			kw("manager", "Event manager",
				kw("policy", "Applets",
					kw("registered", "The applets, their events and last runs").do(func(c *cliCtx, _ []string) error { return c.showEEM() })),
				kw("history", "Recent runs",
					kw("events", "The last 32 runs of applets",
						kw("detail", "With the output of each run").do(func(c *cliCtx, _ []string) error { return c.showEEMHistory(true) }),
					).do(func(c *cliCtx, _ []string) error { return c.showEEMHistory(false) })))),
	}
}

func eemExecNodes() []*cliNode {
	return []*cliNode{
		kw("event", "Event manager",
			kw("manager", "Event manager",
				kw("run", "Run an applet with event none",
					param("WORD", "Applet name").do(func(c *cliCtx, a []string) error {
						return c.post("/api/event-manager/run?" + url.Values{"name": {a[0]}}.Encode())
					})))),
	}
}

func (c *cliCtx) showEEM() error {
	var st []EEMStatus
	if err := c.get("/api/event-manager", &st); err != nil {
		return err
	}
	if len(st) == 0 {
		fmt.Fprintln(c.out, "No applets are registered.")
		return nil
	}
	w := c.tab()
	fmt.Fprintln(w, "Applet\tEvent\tRuns\tFailed\tSkipped\tLast run")
	for _, s := range st {
		last := "never"
		if !s.LastRun.IsZero() {
			last = s.LastRun.Local().Format("2006-01-02 15:04:05") + " " + s.LastResult
		}
		if s.Running {
			last = "running"
		}
		fmt.Fprintf(w, "%s\t%s\t%d\t%d\t%d\t%s\n", s.Name, s.Event, s.Runs, s.Failures, s.Skipped, last)
	}
	return w.Flush()
}

func (c *cliCtx) showEEMHistory(detail bool) error {
	var h []EEMRun
	if err := c.get("/api/event-manager/history", &h); err != nil {
		return err
	}
	if len(h) == 0 {
		fmt.Fprintln(c.out, "No applet has run.")
		return nil
	}
	w := c.tab()
	fmt.Fprintln(w, "Time\tApplet\tTrigger\tDuration\tResult")
	for i := len(h) - 1; i >= 0; i-- {
		r := h[i]
		trig := r.Trigger
		if len(trig) > 60 && !detail {
			trig = trig[:57] + "..."
		}
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\n", r.Time.Local().Format("2006-01-02 15:04:05"), r.Applet, trig,
			(time.Duration(r.Duration * float64(time.Second))).Round(time.Millisecond), r.Result)
		if detail && r.Output != "" {
			for _, l := range strings.Split(strings.TrimRight(r.Output, "\n"), "\n") {
				fmt.Fprintf(w, "    %s\n", l)
			}
		}
	}
	return w.Flush()
}
