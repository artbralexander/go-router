package main

import (
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

// System area exec commands: clock, NTP, logging, scheduled reload, resources,
// platform and sessions (privilege, exec banner, exec-timeout).

// systemShowNodes are added under "show".
func systemShowNodes() []*cliNode {
	return append(system2ShowNodes(), // wave B: watchdog, kron (cli_system2.go)
		kw("ntp", "Network time protocol",
			kw("associations", "NTP associations",
				kw("detail", "Show detail").do(func(c *cliCtx, _ []string) error { return c.showNTPAssociations(true) }),
			).do(func(c *cliCtx, _ []string) error { return c.showNTPAssociations(false) }),
			kw("status", "NTP status").do(func(c *cliCtx, _ []string) error { return c.showNTPStatus() }),
		),
		kw("reload", "Scheduled reload information",
			kw("live", "The last live upgrade").do(func(c *cliCtx, _ []string) error { return c.showLive() })).do(func(c *cliCtx, _ []string) error { return c.showReload() }),
		kw("platform", "Hardware platform information").do(func(c *cliCtx, _ []string) error { return c.showPlatform() }),
		kw("inventory", "Hardware inventory").do(func(c *cliCtx, _ []string) error { return c.showInventory() }),
		kw("environment", "Environmental monitor",
			kw("all", "All sensors").do(func(c *cliCtx, _ []string) error { return c.showEnvironment("") }),
			kw("temperature", "Temperature sensors").do(func(c *cliCtx, _ []string) error { return c.showEnvironment("temperature") }),
		).do(func(c *cliCtx, _ []string) error { return c.showEnvironment("") }),
		kw("file", "Show filesystem information",
			kw("systems", "List filesystems").do(func(c *cliCtx, _ []string) error { return c.showFileSystems() })),
	)
}

// processNodes extend "show processes".
func processNodes() []*cliNode {
	return []*cliNode{
		kw("cpu", "CPU use per process",
			kw("sorted", "Sort by CPU use").do(func(c *cliCtx, _ []string) error { return c.showProcessesCPU(true) }),
			kw("history", "Graphs of the CPU use").do(func(c *cliCtx, _ []string) error { return c.showCPUHistory() }), // cli_history.go
		).do(func(c *cliCtx, _ []string) error { return c.showProcessesCPU(false) }),
		kw("memory", "Memory use").do(func(c *cliCtx, _ []string) error { return c.showProcessesMemory() }),
	}
}

// loggingShowNodes extend "show logging".
func loggingShowNodes() []*cliNode {
	return []*cliNode{
		kw("persistent", "Messages in the persistent log files").do(func(c *cliCtx, _ []string) error { return c.showLoggingPersistent() }),
	}
}

// clockExecNode is "clock set HH:MM:SS DAY MONTH YEAR".
func clockExecNode() *cliNode {
	set := func(c *cliCtx, a []string) error {
		t, err := parseClockSet(a, sysZoneCLI())
		if err != nil {
			return err
		}
		return c.systemPost("/api/system/clock", url.Values{"time": {t.Format(time.RFC3339)}})
	}
	return kw("clock", "Manage the system clock",
		kw("set", "Set the time and date",
			param("WORD", "Current time (hh:mm:ss)",
				param("<1-31>", "Day of the month",
					param("WORD", "Month of the year",
						param("<1993-2035>", "Year").do(set)))),
		))
}

// sysZoneCLI is the zone "clock set" reads the time in: the CLI runs on the router, whose
// /etc/localtime the clock unit keeps in step with "clock timezone".
func sysZoneCLI() *time.Location { return time.Local }

// parseClockSet reads "HH:MM:SS DAY MONTH YEAR".
func parseClockSet(a []string, loc *time.Location) (time.Time, error) {
	if len(a) != 4 {
		return time.Time{}, errors.New("usage: clock set hh:mm:ss day month year")
	}
	var h, m, s int
	if n, err := fmt.Sscanf(a[0], "%d:%d:%d", &h, &m, &s); n != 3 || err != nil || h > 23 || m > 59 || s > 59 || h < 0 || m < 0 || s < 0 {
		return time.Time{}, fmt.Errorf("invalid time %q: want hh:mm:ss", a[0])
	}
	day, _ := strconv.Atoi(a[1])
	year, _ := strconv.Atoi(a[3])
	mon, ok := monthByName(a[2])
	if !ok {
		return time.Time{}, fmt.Errorf("invalid month %q", a[2])
	}
	t := time.Date(year, mon, day, h, m, s, 0, loc)
	if t.Day() != day {
		return time.Time{}, fmt.Errorf("%s has no day %d", mon, day)
	}
	return t, nil
}

func monthByName(s string) (time.Month, bool) {
	s = strings.ToLower(s)
	if len(s) < 3 {
		return 0, false
	}
	for m := time.January; m <= time.December; m++ {
		if strings.HasPrefix(strings.ToLower(m.String()), s) {
			return m, true
		}
	}
	return 0, false
}

// reloadNodes extend "reload": in, at, cancel.
func reloadNodes() []*cliNode {
	in := func(c *cliCtx, a []string) error {
		q := url.Values{"in": {a[0]}}
		if len(a) > 1 {
			q.Set("reason", a[1])
		}
		return c.scheduleReload(q)
	}
	at := func(c *cliCtx, a []string) error {
		q := url.Values{"at": {a[0]}}
		rest := a[1:]
		if len(rest) >= 2 {
			q.Set("date", rest[0]+" "+rest[1])
			rest = rest[2:]
		}
		if len(rest) > 0 {
			q.Set("reason", rest[0])
		}
		return c.scheduleReload(q)
	}
	return []*cliNode{
		kw("in", "Reload after a time interval",
			param("WORD", "Delay as mmm or hhh:mm",
				param("LINE", "Reason for the reload").do(in)).do(in)),
		kw("at", "Reload at a specific time and date",
			param("WORD", "Time as hh:mm",
				param("<1-31>", "Day of the month",
					param("WORD", "Month of the year",
						param("LINE", "Reason for the reload").do(at)).do(at))).do(at)),
		kw("cancel", "Cancel a pending reload").do(func(c *cliCtx, _ []string) error {
			if err := c.systemPost("/api/system/reload/cancel", nil); err != nil {
				return err
			}
			fmt.Fprintln(c.out, "\n***\n*** --- SHUTDOWN ABORTED ---\n***")
			return nil
		}),
	}
}

// scheduleReload asks to save, schedules and shows when the reload will happen.
func (c *cliCtx) scheduleReload(q url.Values) error {
	var sess SessionInfo
	if c.get("/api/system/session", &sess) == nil && sess.ConfirmedCommitOpen {
		fmt.Fprintln(c.out, "Note: a confirmed commit is on trial; confirm it before the reload, or the reload undoes it.")
	}
	run, e1 := c.getText("/api/config/ios")
	saved, e2 := c.getText("/api/config/startup")
	if e1 == nil && e2 == nil && configuredText(run) != configuredText(saved) {
		a, ok := c.ask("System configuration has been modified. Save? [yes/no]: ")
		switch {
		case ok && strings.HasPrefix(a, "y"):
			if err := c.writeMemory(); err != nil {
				return err
			}
		case !ok || !strings.HasPrefix(a, "n"):
			return errReloadCancelled
		}
	}
	if err := c.systemPost("/api/system/reload/schedule", q); err != nil {
		return err
	}
	return c.showReload()
}

func (c *cliCtx) showReload() error {
	var st ReloadStatus
	if err := c.get("/api/system/reload/schedule", &st); err != nil {
		return err
	}
	if st.Scheduled == nil {
		fmt.Fprintln(c.out, "No reload is scheduled.")
		return nil
	}
	in := time.Duration(st.InSeconds) * time.Second
	fmt.Fprintf(c.out, "Reload scheduled for %s (in %s)", st.Scheduled.At.In(time.Local).Format("15:04:05 MST Mon Jan 2 2006"), fmtHM(in))
	if st.Scheduled.By != "" {
		fmt.Fprintf(c.out, " by %s", st.Scheduled.By)
	}
	fmt.Fprintln(c.out)
	if st.Scheduled.Reason != "" {
		fmt.Fprintf(c.out, "Reload reason: %s\n", st.Scheduled.Reason)
	}
	if st.Note != "" {
		fmt.Fprintln(c.out, st.Note)
	}
	return nil
}

func fmtHM(d time.Duration) string {
	m := int(d.Round(time.Minute) / time.Minute)
	return fmt.Sprintf("%d:%02d", m/60, m%60)
}

// ---------------------------------------------------------------- clock and NTP

func (c *cliCtx) showClock(detail bool) error {
	var st ClockStatus
	if err := c.get("/api/system/clock", &st); err != nil {
		fmt.Fprintln(c.out, c.now().Format("15:04:05.000 MST Mon Jan 2 2006"))
		return nil
	}
	t, err := time.Parse(time.RFC3339Nano, st.Time)
	if err != nil {
		return err
	}
	mark := "*" // IOS: the time is not authoritative
	if st.Synchronized {
		mark = ""
	}
	fmt.Fprintf(c.out, "%s%s %s %s\n", mark, t.Format("15:04:05.000"), st.Zone, t.Format("Mon Jan 2 2006"))
	if detail {
		switch st.Source {
		case "ntp":
			fmt.Fprintln(c.out, "Time source is NTP")
		case "ptp":
			fmt.Fprintln(c.out, "Time source is PTP")
		case "kernel":
			fmt.Fprintln(c.out, "Time source is an NTP client outside the router (kernel clock synchronised)")
		default:
			fmt.Fprintln(c.out, "No time source")
		}
	}
	return nil
}

func (c *cliCtx) showNTPAssociations(detail bool) error {
	var st NTPStatus
	if err := c.get("/api/ntp", &st); err != nil {
		return err
	}
	if detail {
		for _, a := range st.Associations {
			role := "candidate"
			switch a.State {
			case "*":
				role = "sys.peer"
			case "x":
				role = "falseticker"
			case " ":
				role = "reject"
			}
			fmt.Fprintf(c.out, "%s (%s) configured, %s, stratum %d", a.Server, orDash(a.Address), role, a.Stratum)
			if a.Prefer {
				fmt.Fprint(c.out, ", preferred")
			}
			fmt.Fprintln(c.out)
			if a.VRF != "" || a.Source != "" {
				fmt.Fprintf(c.out, "  vrf %s, source %s\n", orDash(a.VRF), orDash(a.Source))
			}
			fmt.Fprintf(c.out, "  ref ID %s, version %d, poll %d, reach %s, sent %d, received %d\n", orDash(a.RefID), a.Version, a.PollSec, a.Reach, a.Sent, a.Received)
			fmt.Fprintf(c.out, "  delay %.2f msec, offset %.4f msec, dispersion/jitter %.2f msec\n", a.DelayMS, a.OffsetMS, a.JitterMS)
			fmt.Fprintf(c.out, "  root delay %.2f msec, root dispersion %.2f msec\n", a.RootDelay, a.RootDisp)
			if a.Key != 0 {
				fmt.Fprintf(c.out, "  authentication key %d: %s\n", a.Key, orDash(a.Auth))
			}
			if a.Error != "" {
				fmt.Fprintf(c.out, "  last error: %s\n", a.Error)
			}
			fmt.Fprintln(c.out)
		}
		return nil
	}
	w := c.tab()
	fmt.Fprintln(w, "  address\tref clock\tst\twhen\tpoll\treach\tdelay\toffset\tdisp")
	for _, a := range st.Associations {
		when := "-"
		if a.WhenSec >= 0 {
			when = strconv.Itoa(a.WhenSec)
		}
		fmt.Fprintf(w, "%s~%s\t%s\t%d\t%s\t%d\t%s\t%.2f\t%.3f\t%.2f\n", a.State, a.Server, orDash(a.RefID), a.Stratum, when, a.PollSec, a.Reach, a.DelayMS, a.OffsetMS, a.JitterMS)
	}
	if err := w.Flush(); err != nil {
		return err
	}
	fmt.Fprintln(c.out, " * sys.peer, + candidate, x falseticker, ~ configured")
	return nil
}

func (c *cliCtx) showNTPStatus() error {
	var st NTPStatus
	if err := c.get("/api/ntp", &st); err != nil {
		return err
	}
	if st.Synchronized {
		fmt.Fprintf(c.out, "Clock is synchronized, stratum %d, reference is %s\n", st.Stratum, st.Reference)
	} else {
		fmt.Fprintf(c.out, "Clock is unsynchronized, stratum %d, no reference clock\n", st.Stratum)
	}
	fmt.Fprintf(c.out, "clock offset is %.4f msec, root delay is %.2f msec, root dispersion is %.2f msec\n", st.OffsetMS, st.RootDelayMS, st.RootDispMS)
	if st.LastUpdate != "" {
		fmt.Fprintf(c.out, "last update %s\n", st.LastUpdate)
	}
	if st.ClockOwner == "ptp" {
		fmt.Fprintln(c.out, "PTP sets the system clock (show ptp clock running): NTP only measures")
		if st.Disagrees {
			fmt.Fprintln(c.out, "the time of the NTP servers is not that of PTP")
		}
	}
	if !st.ClockUpdate {
		fmt.Fprintln(c.out, "ntp update-clock is off: the system clock is not changed")
	}
	fmt.Fprintf(c.out, "clock steps %d, slews %d\n", st.Steps, st.Slews)
	if st.ClockError != "" {
		fmt.Fprintf(c.out, "clock error: %s\n", st.ClockError)
	}
	if st.KernelSynced != nil {
		fmt.Fprintf(c.out, "kernel clock synchronised: %t, kernel offset %d usec\n", *st.KernelSynced, st.KernelOffsetU)
	}
	if st.Authenticate {
		fmt.Fprintln(c.out, "authentication is required")
	}
	switch {
	case st.Serving:
		fmt.Fprintf(c.out, "serving time: %d replies, %d refused", st.Served, st.Refused)
		if st.Master > 0 {
			fmt.Fprintf(c.out, ", master stratum %d", st.Master)
		}
		fmt.Fprintln(c.out)
		if len(st.Listeners) > 0 {
			fmt.Fprintf(c.out, "answering in: %s\n", svcListenText(st.Listeners))
		}
	case st.ServeError != "":
		fmt.Fprintf(c.out, "serving time failed: %s\n", st.ServeError)
	}
	return nil
}

// ---------------------------------------------------------------- logging

// showLoggingFull prints the IOS header, then the buffer.
func (c *cliCtx) showLoggingFull(n int) error {
	var st LoggingStatus
	if c.get("/api/logging", &st) != nil {
		return c.showLogging(n) // an older router
	}
	var ls []string
	if err := c.get("/api/logs?n="+strconv.Itoa(n), &ls); err != nil {
		return err
	}
	fmt.Fprintln(c.out, "Syslog logging: enabled")
	fmt.Fprintf(c.out, "    Console logging: level %s, %d messages logged\n", st.Console, st.ConsoleLogged)
	fmt.Fprintf(c.out, "    Buffer logging:  level %s, %d messages logged\n", st.Buffered, st.BufferedLogged)
	fmt.Fprintf(c.out, "    Trap logging: level %s, facility %s, %d message lines logged\n", st.Trap, st.Facility, st.TrapLogged)
	for _, h := range st.Hosts {
		state := "connected"
		if !h.Connected {
			state = "not connected"
		}
		fmt.Fprintf(c.out, "        Logging to %s (%s port %d", h.Host, orStrDef(h.Transport, "udp"), h.Port)
		if h.VRF != "" {
			fmt.Fprintf(c.out, ", vrf %s", h.VRF)
		}
		fmt.Fprintf(c.out, ", %s), %d message lines logged, %d dropped, %d errors\n", state, h.Sent, h.Dropped, h.Errors)
		if h.LastError != "" {
			fmt.Fprintf(c.out, "          last error: %s\n", h.LastError)
		}
	}
	if p := st.Persistent; p != nil {
		fmt.Fprintf(c.out, "    Persistent logging: %s, size %d bytes, file size %d bytes, %d messages logged\n", p.Directory, p.Size, p.FileSize, p.Logged)
		if p.Error != "" {
			fmt.Fprintf(c.out, "      error: %s\n", p.Error)
		}
	}
	if len(st.Subsystems) > 0 {
		names := make([]string, 0, len(st.Subsystems))
		for k := range st.Subsystems {
			names = append(names, k)
		}
		sort.Strings(names)
		fmt.Fprint(c.out, "    Subsystem levels:")
		for _, k := range names {
			fmt.Fprintf(c.out, " %s=%s", k, st.Subsystems[k])
		}
		fmt.Fprintln(c.out)
	}
	fmt.Fprintf(c.out, "\n    Log Buffer (%d bytes):\n\n", st.BufferSize)
	for _, l := range ls {
		fmt.Fprintln(c.out, l)
	}
	return nil
}

func orStrDef(s, def string) string {
	if s == "" {
		return def
	}
	return s
}

func (c *cliCtx) showLoggingPersistent() error {
	var ls []string
	if err := c.get("/api/logs/persistent?n=500", &ls); err != nil {
		return err
	}
	for _, l := range ls {
		fmt.Fprintln(c.out, l)
	}
	return nil
}

func loggingClearNode() *cliNode {
	return kw("logging", "Clear logging buffer").do(func(c *cliCtx, _ []string) error {
		a, ok := c.ask("Clear logging buffer [confirm]")
		fmt.Fprintln(c.out)
		if ok && a != "" && !strings.HasPrefix(a, "y") {
			return nil
		}
		return c.post("/api/logs/clear")
	})
}

// ---------------------------------------------------------------- resources

func (c *cliCtx) resources(top int) (SystemResources, error) {
	var r SystemResources
	err := c.get("/api/system/resources?top="+strconv.Itoa(top), &r)
	return r, err
}

func (c *cliCtx) showProcessesCPU(sorted bool) error {
	r, err := c.resources(50)
	if err != nil {
		return err
	}
	fmt.Fprintf(c.out, "CPU utilization for five seconds: %.0f%%; one minute: %.0f%%; five minutes: %.0f%%\n", r.CPU5s, r.CPU1m, r.CPU5m)
	fmt.Fprintf(c.out, "Load average: %.2f %.2f %.2f, %d CPUs\n", r.Load[0], r.Load[1], r.Load[2], r.CPUs)
	ps := r.Processes
	if !sorted {
		sort.Slice(ps, func(i, j int) bool { return ps[i].PID < ps[j].PID })
	}
	w := c.tab()
	fmt.Fprintln(w, " PID\t5Sec\tRSS\tProcess")
	for _, p := range ps {
		fmt.Fprintf(w, " %d\t%.2f%%\t%s\t%s\n", p.PID, p.CPU5s, sizeStr(p.RSS), p.Name)
	}
	return w.Flush()
}

func (c *cliCtx) showProcessesMemory() error {
	r, err := c.resources(0)
	if err != nil {
		return err
	}
	m := r.Memory
	used := m.Total - m.Available
	fmt.Fprintf(c.out, "System memory: %s total, %s used, %s free, %s available\n", sizeStr(m.Total), sizeStr(used), sizeStr(m.Free), sizeStr(m.Available))
	fmt.Fprintf(c.out, "Buffers %s, cached %s\n", sizeStr(m.Buffers), sizeStr(m.Cached))
	if m.SwapTotal > 0 {
		fmt.Fprintf(c.out, "Swap: %s total, %s free\n", sizeStr(m.SwapTotal), sizeStr(m.SwapFree))
	}
	fmt.Fprintf(c.out, "Router process: heap %s, from the OS %s, %d goroutines\n", sizeStr(m.RouterHeap), sizeStr(m.RouterSys), m.Goroutines)
	return nil
}

func sizeStr(b uint64) string {
	switch {
	case b >= 1<<30:
		return fmt.Sprintf("%.1fG", float64(b)/(1<<30))
	case b >= 1<<20:
		return fmt.Sprintf("%.1fM", float64(b)/(1<<20))
	case b >= 1<<10:
		return fmt.Sprintf("%.0fK", float64(b)/(1<<10))
	}
	return fmt.Sprintf("%dB", b)
}

func (c *cliCtx) showPlatform() error {
	r, err := c.resources(0)
	if err != nil {
		return err
	}
	p := r.Platform
	fmt.Fprintf(c.out, "Chassis type: %s %s %s\n", orDash(p.Vendor), orDash(p.Product), p.Version)
	if p.Board != "" {
		fmt.Fprintf(c.out, "Board: %s %s\n", p.BoardVendor, p.Board)
	}
	if p.BIOSVersion != "" {
		fmt.Fprintf(c.out, "BIOS: %s %s (%s)\n", p.BIOSVendor, p.BIOSVersion, p.BIOSDate)
	}
	fmt.Fprintf(c.out, "Processor: %s, %d CPUs, %s\n", orDash(p.CPUModel), p.CPUs, p.Arch)
	fmt.Fprintf(c.out, "Memory: %s\n", sizeStr(p.Memory))
	if p.Kernel != "" {
		fmt.Fprintf(c.out, "Kernel: %s\n", p.Kernel)
	}
	return nil
}

func (c *cliCtx) showInventory() error {
	r, err := c.resources(0)
	if err != nil {
		return err
	}
	p := r.Platform
	fmt.Fprintf(c.out, "NAME: \"Chassis\", DESCR: \"%s %s\"\nPID: %s, VID: %s, SN: %s\n\n", orDash(p.Vendor), orDash(p.Product), orDash(p.Product), orDash(p.Version), orDash(p.Serial))
	for _, n := range p.NICs {
		descr := n.Driver
		if n.SpeedMbps > 0 {
			descr += fmt.Sprintf(" %d Mb/s", n.SpeedMbps)
		}
		fmt.Fprintf(c.out, "NAME: \"%s\", DESCR: \"%s\"\nPID: %s, MAC: %s\n\n", n.Name, descr, orDash(n.PCIID), n.MAC)
	}
	for _, d := range p.Disks {
		kind := "SSD"
		if d.Rotational {
			kind = "HDD"
		}
		fmt.Fprintf(c.out, "NAME: \"%s\", DESCR: \"%s %s %s\"\n\n", d.Name, kind, sizeStr(d.Size), d.Model)
	}
	return nil
}

func (c *cliCtx) showEnvironment(only string) error {
	r, err := c.resources(0)
	if err != nil {
		return err
	}
	w := c.tab()
	fmt.Fprintln(w, "Sensor\tType\tReading\tThresholds (high/critical)\tState")
	n := 0
	for _, s := range r.Sensors {
		if only != "" && s.Type != only {
			continue
		}
		n++
		name := s.Chip + "/" + s.Name
		if s.Label != "" {
			name = s.Chip + "/" + s.Label
		}
		th := "-"
		if s.High != 0 || s.Critical != 0 {
			th = fmt.Sprintf("%g/%g", s.High, s.Critical)
		}
		fmt.Fprintf(w, "%s\t%s\t%g %s\t%s\t%s\n", name, s.Type, s.Value, s.Unit, th, s.State)
	}
	if err := w.Flush(); err != nil {
		return err
	}
	if n == 0 {
		fmt.Fprintln(c.out, "No sensors: the platform exposes none (a virtual machine usually has none).")
	}
	return nil
}

func (c *cliCtx) showFileSystems() error {
	r, err := c.resources(0)
	if err != nil {
		return err
	}
	w := c.tab()
	fmt.Fprintln(w, "      Size(b)\tFree(b)\tUse\tType\tFlags\tPrefixes")
	for _, f := range r.FileSystems {
		fl := "rw"
		if f.RO {
			fl = "ro"
		}
		fmt.Fprintf(w, "%13d\t%d\t%d%%\t%s\t%s\t%s (%s)\n", f.Size, f.Free, f.Percent, f.Type, fl, f.Mount, f.Device)
	}
	return w.Flush()
}

// showVersionSystem adds uptime, CPU and memory to "show version".
func (c *cliCtx) showVersionSystem() {
	r, err := c.resources(0)
	if err != nil {
		return
	}
	p := r.Platform
	fmt.Fprintf(c.out, "System uptime is %s\n", fmtUptime(time.Duration(r.Uptime*float64(time.Second))))
	if p.Kernel != "" {
		fmt.Fprintf(c.out, "Kernel %s\n", p.Kernel)
	}
	fmt.Fprintf(c.out, "%s %s with %s of memory, %d CPUs (%s)\n", orDash(p.Vendor), orDash(p.Product), sizeStr(r.Memory.Total), r.CPUs, orDash(p.CPUModel))
	if p.Serial != "" {
		fmt.Fprintf(c.out, "Processor board ID %s\n", p.Serial)
	}
}

// ---------------------------------------------------------------- sessions

// startSession reads the session's privilege and settings, prints the exec banner and
// returns the idle timeout of this line (0: none).
func (c *cliCtx) startSession() time.Duration {
	var s SessionInfo
	if c.get("/api/system/session", &s) != nil {
		return 0
	}
	c.priv = s.Privilege
	if s.ExecBanner != "" {
		fmt.Fprintln(c.out, s.ExecBanner)
	}
	if s.ReloadScheduledAt != "" {
		fmt.Fprintf(c.out, "Note: a reload is scheduled for %s (show reload)\n", s.ReloadScheduledAt)
	}
	sec := s.ExecTimeoutConsole
	if os.Getenv("SSH_CONNECTION") != "" {
		sec = s.ExecTimeoutVTY
	}
	return time.Duration(sec) * time.Second
}

// promptChar is "#" for privilege 15 and ">" below it, as on IOS.
func (c *cliCtx) promptChar() string {
	if c.priv > 0 && c.priv < privAdmin {
		return ">"
	}
	return "#"
}

// errNotPrivileged refuses configuration commands at privilege 1.
var errNotPrivileged = errors.New("% Privilege level 15 is required to configure the router")

// activityReader notes when input last arrived, for the exec-timeout.
type activityReader struct {
	r    io.Reader
	last *atomic.Int64
}

func (a activityReader) Read(p []byte) (int, error) {
	n, err := a.r.Read(p)
	if n > 0 {
		a.last.Store(sinceStart(time.Now()))
	}
	return n, err
}

// idleWatch ends the session after timeout without input: it restores the terminal
// and exits, as IOS's exec-timeout closes the line.
func idleWatch(last *atomic.Int64, timeout time.Duration, out io.Writer, restore func()) {
	if timeout <= 0 {
		return
	}
	go func() {
		for {
			idle := time.Duration(sinceStart(time.Now()) - last.Load())
			if idle >= timeout {
				if restore != nil {
					restore()
				}
				fmt.Fprintln(out, "\r\n% Session idle timeout expired")
				os.Exit(0)
			}
			time.Sleep(min(timeout-idle, time.Second) + 10*time.Millisecond)
		}
	}()
}
