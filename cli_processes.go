package main

import (
	"fmt"
	"os"
	"strconv"
	"strings"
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
	if st.OpenFDs > 0 {
		fmt.Fprintf(c.out, "Open file descriptors: %d\n", st.OpenFDs)
	}
	if st.RSSBytes > 0 {
		fmt.Fprintf(c.out, "Resident memory: %d KiB\n", st.RSSBytes/1024)
	}
	return nil
}

// selfResources reads the daemon's open descriptors and resident set size from
// /proc (zero where there is no /proc): what a leak shows up in first.
func selfResources() (fds int, rss uint64) {
	if ents, err := os.ReadDir("/proc/self/fd"); err == nil {
		fds = len(ents) - 1 // the directory read itself holds one
	}
	if b, err := os.ReadFile("/proc/self/status"); err == nil {
		rss = parseVmRSS(string(b))
	}
	return fds, rss
}

// parseVmRSS returns the VmRSS line of /proc/PID/status in bytes.
func parseVmRSS(status string) uint64 {
	for _, l := range strings.Split(status, "\n") {
		if f := strings.Fields(l); len(f) >= 2 && f[0] == "VmRSS:" {
			n, _ := strconv.ParseUint(f[1], 10, 64)
			return n * 1024
		}
	}
	return 0
}
