package main

import (
	"fmt"
	"time"
)

// showProcesses lists the supervised components and whether they work.
func (c *cliCtx) showProcesses() error {
	var st processStatus
	if err := c.get("/api/processes", &st); err != nil {
		return err
	}
	w := c.tab()
	fmt.Fprintln(w, "Process\tState\tRestarts\tSince\tLast error")
	for _, p := range st.Components {
		last := p.LastError
		if last == "" {
			last = "-"
		}
		fmt.Fprintf(w, "%s\t%s\t%d\t%s\t%s\n", p.Name, p.State, p.Restarts, c.now().Sub(p.Since).Round(time.Second), last)
	}
	if err := w.Flush(); err != nil {
		return err
	}
	fmt.Fprintf(c.out, "\nRecovered from internal errors in input handling: %d\nGoroutines: %d\n", st.RecoveredPanics, st.Goroutines)
	return nil
}
