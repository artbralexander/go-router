package main

import (
	"fmt"
	"sort"
	"strings"
)

// show mpls forwarding backend|statistics and show mpls acceleration [errors]:
// the forwarding backend and its eBPF fast path (mpls_fwd.go).

func mplsFwdShowNodes() []*cliNode {
	return []*cliNode{
		kw("forwarding", "Forwarding backend",
			kw("backend", "Backend and how each interface forwards").do(func(c *cliCtx, _ []string) error { return c.showMPLSBackend() }),
			kw("statistics", "Packets per label in the fast path").do(func(c *cliCtx, _ []string) error { return c.showMPLSFwdStats() })),
		kw("acceleration", "The eBPF fast path",
			kw("errors", "Why traffic is not accelerated").do(func(c *cliCtx, _ []string) error { return c.showMPLSAccelErrors() }),
		).do(func(c *cliCtx, _ []string) error { return c.showMPLSAccel() }),
	}
}

func (c *cliCtx) withMPLSFwd(labels bool, f func(st MPLSAccelStatus)) error {
	var st MPLSAccelStatus
	path := "/api/mpls/forwarding"
	if labels {
		path += "?labels=1"
	}
	if err := c.get(path, &st); err != nil {
		return err
	}
	f(st)
	return nil
}

func (c *cliCtx) showMPLSBackend() error {
	return c.withMPLSFwd(false, func(st MPLSAccelStatus) {
		fmt.Fprintf(c.out, "Forwarding backend: %s\n", st.Backend)
		switch {
		case st.Backend == mplsBackendLinux && len(st.Interfaces) == 0:
			fmt.Fprintln(c.out, "  The kernel forwards every labelled packet")
		case !st.Active:
			fmt.Fprintf(c.out, "  Fast path not running: %s\n", st.Reason)
		default:
			fmt.Fprintln(c.out, "  Fast path running; the kernel's MPLS forwarding handles what it hands over")
		}
		if len(st.Interfaces) > 0 {
			w := c.tab()
			fmt.Fprintln(w, "Interface\tConfigured\tIn use\tProgram\tNote")
			for _, i := range st.Interfaces {
				id := "-"
				if i.ProgID != 0 {
					id = fmt.Sprint(i.ProgID)
				}
				fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\n", i.Name, i.Backend, i.Mode, id, i.Error)
			}
			w.Flush()
		}
		for _, x := range st.Excluded {
			fmt.Fprintf(c.out, "  %s: %s\n", x.Interface, x.Reason)
		}
	})
}

func (c *cliCtx) showMPLSFwdStats() error {
	return c.withMPLSFwd(true, func(st MPLSAccelStatus) {
		if len(st.LabelStats) == 0 {
			fmt.Fprintln(c.out, "% No labels in the forwarding table")
			return
		}
		w := c.tab()
		fmt.Fprintln(w, "Local Label\tVRF\tFast path\tPackets\tBytes\tTo kernel\tNote")
		for _, l := range st.LabelStats {
			fast := "no"
			if l.Fast {
				fast = "yes"
			}
			fmt.Fprintf(w, "%d\t%s\t%s\t%d\t%d\t%d\t%s\n", l.Label, orDash(l.VRF), fast, l.Packets, l.Bytes, l.Punted, l.Reason)
		}
		w.Flush()
	})
}

func (c *cliCtx) showMPLSAccel() error {
	return c.withMPLSFwd(false, func(st MPLSAccelStatus) {
		fmt.Fprintf(c.out, "MPLS forwarding backend %s, fast path %s\n", st.Backend, map[bool]string{true: "running", false: "not running"}[st.Active])
		if !st.Active {
			fmt.Fprintf(c.out, "  %s\n", st.Reason)
			return
		}
		fmt.Fprintf(c.out, "  TTL propagation: %v; VPN labels in the fast path: %v", st.PropagateTTL, st.VPNPop)
		if st.VPNPopReason != "" {
			fmt.Fprintf(c.out, " (%s)", st.VPNPopReason)
		}
		fmt.Fprintln(c.out)
		fmt.Fprintf(c.out, "  Labels: %d in the table, %d in the fast path (capacity %d), %d it cannot forward\n", st.Labels, st.Entries, st.Capacity, st.Ineligible)
		fmt.Fprintf(c.out, "  Map memory: %d KiB\n", st.MapMemory/1024)
		fmt.Fprintf(c.out, "  Packets: %d accelerated, %d handed to the kernel, %d errors\n", st.Accelerated, st.Punted, st.Errors)
		for _, p := range st.Programs {
			fmt.Fprintf(c.out, "  Program %s: %d instructions\n", p.Hook, p.Instructions)
		}
		w := c.tab()
		fmt.Fprintln(w, "\nInterface\tIn use\tProgram")
		for _, i := range st.Interfaces {
			id := "-"
			if i.ProgID != 0 {
				id = fmt.Sprint(i.ProgID)
			}
			fmt.Fprintf(w, "%s\t%s\t%s\n", i.Name, i.Mode, id)
		}
		w.Flush()
		names := make([]string, 0, len(st.Counters))
		for k := range st.Counters {
			names = append(names, k)
		}
		sort.Slice(names, func(i, j int) bool { return statOrder(names[i]) < statOrder(names[j]) })
		fmt.Fprintln(c.out, "\nCounters:")
		w = c.tab()
		for _, k := range names {
			fmt.Fprintf(w, "  %s\t%d\n", k, st.Counters[k])
		}
		w.Flush()
		if len(st.Egress) > 0 {
			fmt.Fprintln(c.out, "\nEgress devices:")
			w = c.tab()
			fmt.Fprintln(w, "  Interface\tRedirect\tNative XDP redirect\tRedirected")
			for _, e := range st.Egress {
				fmt.Fprintf(w, "  %s\t%v\t%v\t%d\n", e.Interface, e.TC, e.Native, e.Redirected)
			}
			w.Flush()
		}
	})
}

func statOrder(name string) int {
	for i, n := range mplsStatNames {
		if n == name {
			return i
		}
	}
	return len(mplsStatNames)
}

func (c *cliCtx) showMPLSAccelErrors() error {
	return c.withMPLSFwd(true, func(st MPLSAccelStatus) {
		n := 0
		if !st.Active && st.Reason != "" {
			fmt.Fprintf(c.out, "Fast path not running: %s\n", st.Reason)
			n++
		}
		for _, i := range st.Interfaces {
			if i.Error != "" {
				fmt.Fprintf(c.out, "%s: %s\n", i.Name, i.Error)
				n++
			}
		}
		for _, x := range st.Excluded {
			fmt.Fprintf(c.out, "%s: %s\n", x.Interface, x.Reason)
			n++
		}
		if st.Errors > 0 {
			fmt.Fprintf(c.out, "Forwarding errors (dropped after a rewrite): %d\n", st.Errors)
			n++
		}
		byReason := map[string][]string{}
		for _, l := range st.LabelStats {
			if !l.Fast && l.Reason != "" {
				byReason[l.Reason] = append(byReason[l.Reason], fmt.Sprint(l.Label))
			}
		}
		reasons := make([]string, 0, len(byReason))
		for r := range byReason {
			reasons = append(reasons, r)
		}
		sort.Strings(reasons)
		for _, r := range reasons {
			ls := byReason[r]
			more := ""
			if len(ls) > 10 {
				more = fmt.Sprintf(" and %d more", len(ls)-10)
				ls = ls[:10]
			}
			fmt.Fprintf(c.out, "Labels left to the kernel, %s: %s%s\n", r, strings.Join(ls, " "), more)
			n++
		}
		if len(st.Log) > 0 {
			fmt.Fprintln(c.out, "Recent events:")
			for _, e := range st.Log {
				fmt.Fprintf(c.out, "  %s  %s\n", e.Time, e.Message)
			}
			n++
		}
		if n == 0 {
			fmt.Fprintln(c.out, "% No errors")
		}
	})
}
