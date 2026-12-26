package main

// "show ptp ..." as on IOS XE, and the exec command "ptp clock step".

import (
	"cmp"
	"errors"
	"fmt"
	"math"
	"slices"
	"strings"
	"text/tabwriter"
)

func ptpShowNode() *cliNode {
	return kw("ptp", "Precision Time Protocol",
		kw("clock", "The PTP clock",
			kw("running", "State of the clock, its ports and its master",
				kw("domain", "Only this domain", param("<0-127>", "Domain number").do(func(c *cliCtx, a []string) error { return c.showPTPRunning(atoi(a[0])) }))).
				do(func(c *cliCtx, _ []string) error { return c.showPTPRunning(-1) }),
			kw("dataset", "Data sets of the clock",
				kw("default", "The clock itself").do(func(c *cliCtx, _ []string) error { return c.showPTPDefault() }),
				kw("current", "Offset and delay").do(func(c *cliCtx, _ []string) error { return c.showPTPCurrent() }),
				kw("parent", "The master and the grandmaster").do(func(c *cliCtx, _ []string) error { return c.showPTPParent() }),
				kw("time-properties", "What is told about the time").do(func(c *cliCtx, _ []string) error { return c.showPTPTime() }))),
		kw("port", "The clock ports",
			kw("dataset", "Data sets of the ports",
				kw("port", "The ports").do(func(c *cliCtx, _ []string) error { return c.showPTPPorts() }),
				kw("foreign-master", "Masters that the ports hear").do(func(c *cliCtx, _ []string) error { return c.showPTPForeign() })),
			kw("counters", "Messages by type").do(func(c *cliCtx, _ []string) error { return c.showPTPCounters() })))
}

func ptpExecNode() *cliNode {
	return kw("ptp", "Precision Time Protocol",
		kw("clock", "The PTP clock",
			kw("step", "Accept the time of a master that is refused because it is too far away").do(func(c *cliCtx, _ []string) error {
				if err := c.systemPost("/api/ptp/step", nil); err != nil {
					return err
				}
				fmt.Fprintln(c.out, "The master's time is accepted once, within the next minute.")
				return nil
			})))
}

func (c *cliCtx) ptpStatus() (st PTPStatus, err error) {
	err = c.get("/api/ptp", &st)
	return st, err
}

func (st PTPStatus) kind() string {
	if st.Boundary {
		return "Boundary"
	}
	return "Ordinary"
}

func ptpSum(m map[string]uint64) (n uint64) {
	for _, v := range m {
		n += v
	}
	return n
}

func ptpNS(v float64) string {
	if a := math.Abs(v); a >= 1e6 {
		s := ptpDuration(v)
		if v < 0 {
			return "-" + s
		}
		return s
	}
	return fmt.Sprintf("%.0f ns", v)
}

func (p PTPPortStatus) role() string {
	switch p.State {
	case "Master", "Pre-Master":
		return "Master"
	case "Slave", "Uncalibrated":
		return "Slave"
	}
	return map[string]string{"master": "Master", "slave": "Slave"}[p.Role]
}

func (c *cliCtx) showPTPRunning(domain int) error {
	st, err := c.ptpStatus()
	if err != nil {
		return err
	}
	if domain >= 0 && domain != st.Domain {
		return fmt.Errorf("there is no PTP clock in domain %d", domain)
	}
	var in, out uint64
	for _, p := range st.Ports {
		in, out = in+ptpSum(p.In), out+ptpSum(p.Out)
	}
	fmt.Fprintf(c.out, "\n                      PTP %s Clock [Domain %d]\n\n", st.kind(), st.Domain)
	w := tabwriter.NewWriter(c.out, 0, 8, 2, ' ', 0)
	fmt.Fprintln(w, "State\tPorts\tPkts sent\tPkts rcvd\tRedundancy Mode")
	fmt.Fprintf(w, "%s\t%d\t%d\t%d\tNone\n", st.State, len(st.Ports), out, in)
	w.Flush()
	if st.Why != "" {
		fmt.Fprintf(c.out, "  %s\n", st.Why)
	}
	switch {
	case st.SetsClock:
		fmt.Fprintln(c.out, "System clock: set by PTP")
	default:
		fmt.Fprintf(c.out, "System clock: %s\n", st.ClockNote)
	}
	if st.Parent != nil {
		fmt.Fprintf(c.out, "Offset from master: %s, mean path delay: %s\n", ptpNS(st.OffsetNS), ptpNS(st.DelayNS))
	}
	fmt.Fprint(c.out, "\n                               PORT SUMMARY\n\n")
	w = tabwriter.NewWriter(c.out, 0, 8, 2, ' ', 0)
	fmt.Fprintln(w, "Name\tTx Mode\tRole\tTransport\tState\tTime stamps\tInterface\tPTP Master\tPort Addr")
	for _, p := range st.Ports {
		mode := "mcast"
		if p.Unicast {
			mode = "unicast"
		}
		master, addr := "-", "-"
		if st.Parent != nil && st.Parent.Port == p.Name {
			master, addr = strings.SplitN(st.Parent.PortID, "-", 2)[0], dashIf(st.Parent.Address)
		}
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n", p.Name, mode, dashIf(strings.ToLower(p.role())), dashIf(p.Transport), p.State,
			dashIf(p.Stamps), dashIf(p.Interface), master, addr)
	}
	w.Flush()
	for _, p := range st.Ports {
		for _, note := range []string{p.Why, p.SendError, map[bool]string{true: "several neighbors answer: the peer delay is not used"}[p.TwoPeers],
			map[bool]string{true: "no hardware time stamps: " + p.StampsNote}[p.StampsNote != ""]} {
			if note != "" {
				fmt.Fprintf(c.out, "  %s: %s\n", p.Name, note)
			}
		}
	}
	fmt.Fprint(c.out, "\n                             SESSION INFORMATION\n")
	for _, p := range st.Ports {
		if p.State == "Disabled" {
			continue
		}
		fmt.Fprintf(c.out, "\n%s [%s] [Interface %s]\n", orStr(strings.ToUpper(p.role()), "LISTENING"), p.Name, p.Interface)
		w = tabwriter.NewWriter(c.out, 0, 8, 2, ' ', 0)
		fmt.Fprintln(w, "Peer addr\tPkts in\tPkts out\tIn Errs\tOut Errs")
		peer := "multicast"
		if p.Unicast {
			peer = strings.Join(p.Peers, " ")
		}
		fmt.Fprintf(w, "%s\t%d\t%d\t%d\t%d\n", peer, ptpSum(p.In), ptpSum(p.Out), p.Bad+p.Limited, p.SendErrors)
		w.Flush()
	}
	fmt.Fprint(c.out, "\n                                 CLOCKS\n\n")
	w = tabwriter.NewWriter(c.out, 0, 8, 2, ' ', 0)
	fmt.Fprintln(w, "Clock\tState\tOffset\tFrequency\tSteps\tRefused")
	for _, k := range st.Clocks {
		name := k.Name
		if k.Leads {
			name += " *"
		}
		fmt.Fprintf(w, "%s\t%s\t%s\t%+.3f ppm\t%d\t%d\n", name, k.State, ptpNS(k.OffsetNS), k.FreqPPB/1000, k.Steps, k.Refused)
	}
	w.Flush()
	for _, k := range st.Clocks {
		if k.Error != "" {
			fmt.Fprintf(c.out, "  %s: %s\n", k.Name, k.Error)
		}
		if k.Why != "" && k.Why != st.Why && !strings.HasSuffix(st.ClockNote, k.Why) {
			fmt.Fprintf(c.out, "  %s: %s\n", k.Name, k.Why)
		}
	}
	return nil
}

func (c *cliCtx) showPTPDefault() error {
	st, err := c.ptpStatus()
	if err != nil {
		return err
	}
	fmt.Fprintf(c.out, "CLOCK [%s Clock, domain %d]\n\n", st.kind(), st.Domain)
	fmt.Fprintf(c.out, "  Two Step Flag: Yes\n  Clock Identity: %s\n  Number Of Ports: %d\n  Priority1: %d\n  Priority2: %d\n  Local Priority: %d\n  Domain Number: %d\n",
		st.ClockID, len(st.Ports), st.Priority1, st.Priority2, st.LocalPrio, st.Domain)
	class := ptpClassSlave
	for _, p := range st.Ports {
		if p.Role != "slave" {
			class = ptpClassOwn
		}
	}
	fmt.Fprintf(c.out, "  Slave Only: %s\n  Clock Quality:\n    Class: %d\n    Accuracy: Unknown\n    Offset (log variance): 65535\n",
		map[bool]string{true: "Yes", false: "No"}[class == ptpClassSlave], class)
	return nil
}

func (c *cliCtx) showPTPCurrent() error {
	st, err := c.ptpStatus()
	if err != nil {
		return err
	}
	fmt.Fprintf(c.out, "CLOCK [%s Clock, domain %d]\n\n  Steps Removed: %d\n  Offset From Master: %.0f ns\n  Mean Path Delay: %.0f ns\n",
		st.kind(), st.Domain, st.Steps, st.OffsetNS, st.DelayNS)
	return nil
}

func (c *cliCtx) showPTPParent() error {
	st, err := c.ptpStatus()
	if err != nil {
		return err
	}
	fmt.Fprintf(c.out, "CLOCK [%s Clock, domain %d]\n\n", st.kind(), st.Domain)
	p := st.Parent
	if p == nil {
		fmt.Fprintf(c.out, "  There is no master: the grandmaster is this clock, %s\n", st.ClockID)
		return nil
	}
	fmt.Fprintf(c.out, "  Parent Port Identity: %s\n  Heard on: %s\n", p.PortID, p.Port)
	if p.Address != "" {
		fmt.Fprintf(c.out, "  Parent Address: %s\n", p.Address)
	}
	fmt.Fprintf(c.out, "  Grandmaster Clock:\n    Identity: %s\n    Priority1: %d\n    Priority2: %d\n    Clock Quality:\n      Class: %d\n      Accuracy: %s\n      Offset (log variance): %d\n",
		p.GM, p.Priority1, p.Priority2, p.Class, p.Accuracy, p.Variance)
	fmt.Fprintf(c.out, "  Changes of the master: %d\n", st.Changes)
	return nil
}

func (c *cliCtx) showPTPTime() error {
	st, err := c.ptpStatus()
	if err != nil {
		return err
	}
	b := func(v bool) string { return map[bool]string{true: "TRUE", false: "FALSE"}[v] }
	t := st.Properties
	fmt.Fprintf(c.out, "CLOCK [%s Clock, domain %d]\n\n  Current UTC Offset Valid: %s\n  Current UTC Offset: %d\n  Leap 59: %s\n  Leap 61: %s\n  Time Traceable: %s\n  Frequency Traceable: %s\n  PTP Timescale: %s\n  Time Source: %s\n  Persist: %d seconds\n",
		st.kind(), st.Domain, b(t.UTCValid), t.UTCOffset, b(t.Leap59), b(t.Leap61), b(t.TimeTraceable), b(t.FrequencyTraceable), b(t.PTPTimescale), t.Source, st.Persist)
	return nil
}

func (c *cliCtx) showPTPPorts() error {
	st, err := c.ptpStatus()
	if err != nil {
		return err
	}
	for _, p := range st.Ports {
		fmt.Fprintf(c.out, "PORT [%s]\n", p.Name)
		if p.Number != 0 {
			fmt.Fprintf(c.out, "  Port Identity: %s-%d\n", st.ClockID, p.Number)
		}
		fmt.Fprintf(c.out, "  Port State: %s\n", p.State)
		if p.Why != "" {
			fmt.Fprintf(c.out, "  Not running: %s\n", p.Why)
		}
		cast := map[bool]string{true: "unicast", false: "multicast"}[p.Unicast]
		if p.Transport != "" {
			fmt.Fprintf(c.out, "  Transport: %s %s, interface %s\n", p.Transport, cast, p.Interface)
		}
		if p.VRF != "" {
			fmt.Fprintf(c.out, "  VRF: %s\n", p.VRF)
		}
		if p.Stamps != "" {
			fmt.Fprintf(c.out, "  Time Stamps: %s\n", p.Stamps)
		}
		mech := "End to End"
		if p.PeerDelay {
			mech = "Peer to Peer"
		}
		fmt.Fprintf(c.out, "  Profile: %s\n  Min Delay Req Interval (log base 2): %d\n  Path Delay: %.0f ns\n  Announce Interval (log base 2): %d\n  Announce Receipt Timeout: %d\n  Sync Interval (log base 2): %d\n  Delay Mechanism: %s\n  Delay Asymmetry: %d ns\n  Local Priority: %d\n  Not-slave: %s\n",
			p.Profile, p.DelayReq, p.DelayNS, p.Announce, p.Timeout, p.Sync, mech, p.Asymmetry, p.LocalPrio, map[bool]string{true: "True", false: "False"}[p.Role == "master"])
	}
	return nil
}

func (c *cliCtx) showPTPForeign() error {
	st, err := c.ptpStatus()
	if err != nil {
		return err
	}
	for _, p := range st.Ports {
		fmt.Fprintf(c.out, "PORT [%s]\n", p.Name)
		if len(p.Foreign) == 0 {
			fmt.Fprintln(c.out, "  Empty")
			continue
		}
		w := tabwriter.NewWriter(c.out, 0, 8, 2, ' ', 0)
		fmt.Fprintln(w, "  Port Identity\tAddress\tGrandmaster\tPri1\tClass\tAccuracy\tPri2\tSteps\tQualified")
		for _, f := range p.Foreign {
			mark := " "
			if st.Parent != nil && st.Parent.PortID == f.PortID && st.Parent.Port == p.Name {
				mark = "*"
			}
			fmt.Fprintf(w, "%s %s\t%s\t%s\t%d\t%d\t%s\t%d\t%d\t%t\n", mark, f.PortID, dashIf(f.Address), f.GM, f.Priority1, f.Class, f.Accuracy, f.Priority2, f.Steps, f.Qualified)
		}
		w.Flush()
	}
	return nil
}

func (c *cliCtx) showPTPCounters() error {
	st, err := c.ptpStatus()
	if err != nil {
		return err
	}
	if len(st.Ports) == 0 {
		return errors.New("there are no clock ports")
	}
	for _, p := range st.Ports {
		fmt.Fprintf(c.out, "PORT [%s]\n", p.Name)
		w := tabwriter.NewWriter(c.out, 0, 8, 2, ' ', 0)
		fmt.Fprintln(w, "  Message\tReceived\tSent")
		names := map[string]bool{}
		for n := range p.In {
			names[n] = true
		}
		for n := range p.Out {
			names[n] = true
		}
		for _, n := range slices.SortedFunc(func(yield func(string) bool) {
			for n := range names {
				if !yield(n) {
					return
				}
			}
		}, cmp.Compare[string]) {
			fmt.Fprintf(w, "  %s\t%d\t%d\n", n, p.In[n], p.Out[n])
		}
		w.Flush()
		fmt.Fprintf(c.out, "  Ignored %d, malformed %d, over the rate limit %d, without a time stamp %d, not sent %d\n", p.Ignored, p.Bad, p.Limited, p.NoStamp, p.SendErrors)
	}
	return nil
}
