package main

// Commands of intrusion detection (docs/intrusion-detection.md#show-commands).

import (
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"time"
)

func utdShowNode() *cliNode {
	do := func(f func(c *cliCtx) error) func(*cliCtx, []string) error {
		return func(c *cliCtx, _ []string) error { return f(c) }
	}
	sigs := func(key string) func(*cliCtx, []string) error {
		return func(c *cliCtx, a []string) error { return c.showUTDSignatures(key, a[0]) }
	}
	return kw("utd", "Unified threat defense: intrusion detection and prevention", kw("engine", "The engine", kw("standard", "Suricata",
		kw("status", "Whether traffic is inspected, and the health of the engine").do(do((*cliCtx).showUTDStatus)),
		kw("config", "What the configuration comes to, with the defaults").do(do((*cliCtx).showUTDConfig)),
		kw("statistics", "Traffic that was inspected, alerts and drops").do(do((*cliCtx).showUTDStatistics)),
		kw("logging", "Alerts", kw("events", "The last alerts, newest first",
			param("<1-1000>", "How many").do(func(c *cliCtx, a []string) error { return c.showUTDEvents(atoi(a[0])) }),
		).do(func(c *cliCtx, _ []string) error { return c.showUTDEvents(0) })),
		kw("signatures", "Signatures in use",
			kw("id", "One signature", param("<1-4294967295>", "Signature ID (sid)").do(sigs("id"))),
			kw("class", "Signatures of a class", param("WORD", "Class, such as trojan-activity").do(sigs("class"))),
			kw("contains", "Signatures whose message contains a word", param("WORD", "Word").do(sigs("contains"))),
		).do(func(c *cliCtx, _ []string) error { return c.showUTDSignatures("", "") }),
		kw("signature", "Signature sets", kw("update", "Where signatures come from",
			kw("status", "State of each set").do(do((*cliCtx).showUTDUpdates)))))))
}

func utdClearNode() *cliNode {
	return kw("utd", "Intrusion detection", kw("engine", "The engine", kw("standard", "Suricata",
		kw("logging", "Alerts", kw("events", "Forget the alerts").do(func(c *cliCtx, _ []string) error { return c.post("/api/utd/clear?what=events") })),
		kw("statistics", "Count from zero").do(func(c *cliCtx, _ []string) error { return c.post("/api/utd/clear?what=statistics") }))))
}

func utdExecNode() *cliNode {
	run := func(c *cliCtx, name string, force bool) error {
		v := url.Values{"name": {name}}
		if force {
			v.Set("force", "true")
		}
		var res map[string]int
		if err := c.postJSON("/api/utd/update?"+v.Encode(), "", &res); err != nil {
			return err
		}
		fmt.Fprintf(c.out, "Reading %d signature set%s; see \"show utd engine standard signature update status\".\n", res["reading"],
			map[bool]string{true: "", false: "s"}[res["reading"] == 1])
		return nil
	}
	return kw("utd", "Intrusion detection", kw("signature", "Signatures", kw("update", "Read the signature sets now",
		param("WORD", "Name of the set",
			kw("force", "Take it however small it is, and stop the engine for the check where the memory is short").do(func(c *cliCtx, a []string) error { return run(c, a[0], true) }),
		).do(func(c *cliCtx, a []string) error { return run(c, a[0], false) }),
	).do(func(c *cliCtx, _ []string) error { return run(c, "", false) })))
}

func (c *cliCtx) utdStatus() (UTDStatus, error) {
	var st UTDStatus
	err := c.get("/api/utd", &st)
	return st, err
}

func (c *cliCtx) utdInterfaces(st UTDStatus) string {
	var out []string
	for _, i := range st.Interfaces {
		out = append(out, displayName(i, c.cisco))
	}
	return orStr(strings.Join(out, ", "), "none")
}

func (c *cliCtx) showUTDStatus() error {
	st, err := c.utdStatus()
	if err != nil {
		return err
	}
	w := func(f string, a ...any) { fmt.Fprintf(c.out, f+"\n", a...) }
	w("Intrusion detection: %s", st.State)
	if st.Reason != "" {
		w("  Reason: %s", st.Reason)
	}
	for _, x := range st.Warnings {
		w("%% %s", x)
	}
	if st.State == "off" || st.Mode == "" {
		return nil
	}
	if st.Effect != "" {
		w("  Now: %s", st.Effect)
	}
	what := "detection (the engine sees copies and only reports)"
	if st.Mode == utdProtection {
		what = "protection (the engine sees every packet before it goes on)"
	}
	w("Threat %s, policy %s", what, st.Policy)
	w("Interfaces: %s", c.utdInterfaces(st))
	if st.Mode == utdProtection {
		w("When the engine does not run or keep up: %s", map[bool]string{true: "drop (fail close)", false: "let through (fail open)"}[st.FailClose])
	}
	e := st.Engine
	w("Engine: %s", orStr(e.Version, "version unknown"))
	if e.PID != 0 {
		since := "not ready yet"
		if e.Since != "" {
			since = "inspects since " + listTime(e.Since)
		}
		w("  Process %d, %s, %d threads", e.PID, since, e.Threads)
	}
	w("  Memory: %d MB used, limit %d MB; the machine has %d MB, %d MB available", e.MemoryMB, e.MemoryLimitMB, e.MachineMB, e.AvailableMB)
	w("  Ended by itself: %d times", e.Restarts)
	if e.LastExit != "" {
		w("  Last end: %s, %s", listTime(e.LastExitTime), e.LastExit)
	}
	if e.NextStartIn > 0 {
		w("  Started again in %d s", e.NextStartIn)
	}
	s := st.Signatures
	w("Signatures: %d in use, %d of them drop; they need about %d MB", s.InUse, s.Drop, s.NeedMB)
	if s.Since != "" {
		w("  Checked %s, %d refused by the engine", listTime(s.Since), s.Refused)
	}
	if s.Checking {
		w("  The engine checks new signatures")
	}
	if s.Loading {
		w("  The engine loads new signatures")
	}
	if s.Problem != "" {
		w("  Newer ones are not used: %s", s.Problem)
	}
	w("Alerts: %d, dropped %d", st.Events.Alerts, st.Events.Dropped)
	return nil
}

func (c *cliCtx) showUTDConfig() error {
	st, err := c.utdStatus()
	if err != nil {
		return err
	}
	w := func(f string, a ...any) { fmt.Fprintf(c.out, f+"\n", a...) }
	if st.Mode == "" {
		w("Intrusion detection is %s: %s", st.State, st.Reason)
		return nil
	}
	w("Threat: %s", st.Mode)
	w("Policy: %s", st.Policy)
	w("Interfaces: %s", c.utdInterfaces(st))
	w("Fail: %s", map[bool]string{true: "close", false: "open"}[st.FailClose])
	w("CPU threads: %d", st.Engine.Threads)
	w("Memory limit: %d MB", st.Engine.MemoryLimitMB)
	w("Signature sets: %d", len(st.Sets))
	for _, s := range st.Sets {
		w("  %s: %s", s.Name, orStr(orStr(s.File, s.URL), "no url or file"))
	}
	for _, x := range st.Warnings {
		w("%% %s", x)
	}
	return nil
}

func (c *cliCtx) showUTDStatistics() error {
	st, err := c.utdStatus()
	if err != nil {
		return err
	}
	w := func(f string, a ...any) { fmt.Fprintf(c.out, f+"\n", a...) }
	if st.Mode == "" {
		w("Intrusion detection is %s: %s", st.State, st.Reason)
		return nil
	}
	t := st.Traffic
	w("Traffic of the inspected interfaces: %d packets, %d bytes", t.Packets, t.Bytes)
	w("  Read by the engine: %d bytes", t.InspectedBytes)
	w("  Not read although it ran: at least %d bytes", t.MissedBytes)
	w("  Seconds with a full queue: %d", t.OverloadSeconds)
	e := st.Events
	w("Alerts: %d, dropped %d", e.Alerts, e.Dropped)
	w("  Priority 1: %d, 2: %d, 3: %d, 4: %d, other: %d", e.ByPriority[1], e.ByPriority[2], e.ByPriority[3], e.ByPriority[4], e.ByPriority[0])
	if e.Skipped+e.Unreadable > 0 {
		w("  Events not stored: %d over %d a second, %d unreadable", e.Skipped, utdEventRate, e.Unreadable)
	}
	if len(t.Engine) > 0 {
		w("Counters of the engine:")
		for _, n := range sortedKeys(t.Engine) {
			w("  %-28s %d", n, t.Engine[n])
		}
	}
	return nil
}

func (c *cliCtx) showUTDEvents(n int) error {
	p := "/api/utd/events"
	if n > 0 {
		p += "?limit=" + strconv.Itoa(n)
	}
	var es []UTDEvent
	if err := c.get(p, &es); err != nil {
		return err
	}
	if len(es) == 0 {
		fmt.Fprintln(c.out, "No alerts.")
		return nil
	}
	for _, e := range es {
		times := ""
		if e.Count > 1 {
			times = fmt.Sprintf(" (%d times until %s)", e.Count, e.Last.Local().Format("15:04:05"))
		}
		fmt.Fprintf(c.out, "%s %-5s [%d:%d:%d] %s%s\n", e.Time.Local().Format("2006-01-02 15:04:05"), e.Action, e.Generator, e.ID, e.Revision, e.Message, times)
		fmt.Fprintf(c.out, "    priority %d, class %s, %s %s -> %s\n", e.Priority, orStr(e.Class, "none"), strings.TrimSpace(e.Protocol+" "+e.App),
			utdEndpoint(e.Src, e.SrcPort), utdEndpoint(e.Dst, e.DstPort))
	}
	return nil
}

func (c *cliCtx) showUTDSignatures(key, val string) error {
	p := "/api/utd/signatures"
	if key != "" {
		p += "?" + key + "=" + url.QueryEscape(val)
	}
	var s UTDSignatures
	if err := c.get(p, &s); err != nil {
		return err
	}
	if len(s.Signatures) == 0 {
		fmt.Fprintln(c.out, "No such signature is in use.")
		return nil
	}
	fmt.Fprintf(c.out, "%-14s %-6s %-28s %s\n", "Signature", "Action", "Class", "Message")
	for _, x := range s.Signatures {
		act := x.Action
		if !x.Alerts {
			act = "mark"
		}
		fmt.Fprintf(c.out, "%-14s %-6s %-28s %s\n", fmt.Sprintf("%d:%d", x.Generator, x.ID), act, orStr(x.Class, "-"), x.Message)
	}
	if s.More {
		fmt.Fprintf(c.out, "There are more than %d: choose with id, class or contains.\n", utdMaxShown)
	}
	return nil
}

func (c *cliCtx) showUTDUpdates() error {
	st, err := c.utdStatus()
	if err != nil {
		return err
	}
	if len(st.Sets) == 0 {
		fmt.Fprintln(c.out, "No signature sets: nothing is configured, or intrusion detection is off.")
		return nil
	}
	for _, s := range st.Sets {
		fmt.Fprintf(c.out, "Signature set %s\n", s.Name)
		if s.File == "" {
			c.showListStatus(s.ListStatus)
		} else {
			fmt.Fprintf(c.out, "  File: %s\n  State: %s\n", s.File, s.State)
			if s.LastChange != "" {
				fmt.Fprintf(c.out, "  Signatures: %d, file of %s\n", s.Entries, listTime(s.LastChange))
			}
			if s.Skipped > 0 {
				fmt.Fprintf(c.out, "  Lines that are no signature that can be used: %d, first %q\n", s.Skipped, s.BadLine)
			}
			if s.Error != "" {
				fmt.Fprintf(c.out, "  Last error: %s\n", s.Error)
			}
		}
		fmt.Fprintf(c.out, "  Chosen: %d signatures, %d of them drop, %d only set marks that others need\n", s.Chosen, s.Drop, s.Helpers)
	}
	if s := st.Signatures; s.InUse > 0 {
		at, _ := time.Parse(time.RFC3339, s.Since)
		fmt.Fprintf(c.out, "In use: %d signatures of all sets, checked %s\n", s.InUse, at.Local().Format("2006-01-02 15:04:05"))
	}
	if p := st.Signatures.Problem; p != "" {
		fmt.Fprintf(c.out, "%% Newer signatures are not used: %s\n", p)
	}
	return nil
}
