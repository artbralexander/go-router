package main

// "show firewall acceleration ..." commands.

import (
	"fmt"
	"slices"
	"strings"
)

func fwAccelShowNode() *cliNode {
	show := func(what string) func(c *cliCtx, _ []string) error {
		return func(c *cliCtx, _ []string) error { return c.showFWAccel(what) }
	}
	return kw("acceleration", "Firewall acceleration: backends, eligibility and counters",
		kw("statistics", "XDP and flowtable counters").do(show("statistics")),
		kw("interfaces", "Which backends each interface uses, and why not").do(show("interfaces")),
		kw("flows", "Connections the flowtable forwards").do(show("flows")),
		kw("programs", "Attached XDP programs",
			kw("detail", "With the disassembled instructions").do(show("programs detail"))).do(show("programs")),
		kw("errors", "Recent acceleration failures (verifier, attach, flowtable)").do(show("errors")),
	).do(show(""))
}

func (c *cliCtx) showFWAccel(what string) error {
	if what == "flows" {
		var flows []FlowEntry
		if err := c.get("/api/firewall/acceleration/flows", &flows); err != nil {
			return err
		}
		if len(flows) == 0 {
			fmt.Fprintln(c.out, "No offloaded connections")
			return nil
		}
		w := c.tab()
		fmt.Fprintln(w, "Proto\tOriginal\tReply\tOffload\tPackets\tBytes")
		for _, f := range flows {
			off := "software"
			if f.Hardware {
				off = "hardware"
			}
			fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%d\t%d\n", f.Proto, f.Original, f.Reply, off, f.Packets, f.Bytes)
		}
		return w.Flush()
	}
	path := "/api/firewall/acceleration"
	if what == "programs detail" {
		path += "?disasm=1"
	}
	var st FWAccelStatus
	if err := c.get(path, &st); err != nil {
		return err
	}
	switch what {
	case "":
		return c.fwAccelSummary(&st)
	case "interfaces":
		return c.fwAccelInterfaces(&st)
	case "statistics":
		return c.fwAccelStatistics(&st)
	case "programs", "programs detail":
		if len(st.Programs) == 0 {
			fmt.Fprintln(c.out, "No XDP programs attached")
		}
		for i, p := range st.Programs {
			if i > 0 {
				fmt.Fprintln(c.out)
			}
			fmt.Fprintf(c.out, "%s: %s XDP, program id %d, %d instructions, %d-word bitmaps (%d entries per family)\n",
				p.Interface, p.Mode, p.ProgID, p.Instructions, p.Words, p.Words*64)
			fmt.Fprintf(c.out, "  Maps: %s\n  Loaded %s\n", strings.Join(p.Maps, ", "), p.Loaded.Format("2006-01-02 15:04:05"))
			for _, l := range p.Disassembly {
				fmt.Fprintf(c.out, "  %s\n", l)
			}
		}
	case "errors":
		if len(st.Errors) == 0 {
			fmt.Fprintln(c.out, "No acceleration errors")
		}
		for _, e := range st.Errors {
			where := e.Area
			if e.Interface != "" {
				where += " " + e.Interface
			}
			fmt.Fprintf(c.out, "%s  %s: %s\n", e.Time.Format("2006-01-02 15:04:05"), where, e.Message)
		}
	}
	return nil
}

func onOff(b bool) string {
	if b {
		return "enabled"
	}
	return "disabled"
}

func (c *cliCtx) fwAccelSummary(st *FWAccelStatus) error {
	fmt.Fprintf(c.out, "Active backends: %s\n", strings.Join(st.Backends, ", "))
	ft := fmt.Sprintf("Flowtable: %s", onOff(st.Flowtable))
	if st.HardwareOffload {
		ft += ", hardware offload requested"
	}
	if len(st.FT.Devices) > 0 {
		ft += fmt.Sprintf("; devices %s", strings.Join(st.FT.Devices, " "))
		if st.FT.HardwareOffload {
			ft += " (hardware offload)"
		}
	}
	fmt.Fprintln(c.out, ft)
	if st.FT.Note != "" {
		fmt.Fprintf(c.out, "  %s\n", st.FT.Note)
	}
	fmt.Fprintf(c.out, "XDP: %s\n", onOff(st.XDP))
	var caps []string
	for _, k := range slices.Sorted(func(y func(string) bool) {
		for k := range st.Kernel {
			if !y(k) {
				return
			}
		}
	}) {
		caps = append(caps, k+" "+st.Kernel[k])
	}
	fmt.Fprintf(c.out, "Kernel: %s\n", strings.Join(caps, ", "))
	if len(st.Interfaces) > 0 {
		fmt.Fprintln(c.out)
		if err := c.fwAccelInterfaces(st); err != nil {
			return err
		}
	}
	var deferred []AccelRuleStatus
	for _, r := range st.Rules {
		if r.XDP != "enforced" {
			deferred = append(deferred, r)
		}
	}
	if len(deferred) > 0 {
		fmt.Fprintln(c.out, "\nEntries XDP leaves to nftables:")
		for _, r := range deferred {
			fmt.Fprintf(c.out, "  %s %s #%d %s: %s\n", r.Family, r.List, r.Seq, r.Text, strings.TrimPrefix(r.XDP, "deferred to nftables: "))
		}
	}
	for _, b := range st.Bindings {
		if b.Note != "" {
			fmt.Fprintf(c.out, "\n%s %s %s %s: %s\n", b.Interface, b.Family, b.Direction, b.List, b.Note)
		}
	}
	if n := len(st.Errors); n > 0 {
		fmt.Fprintf(c.out, "\n%d recent error(s); the last: %s (show firewall acceleration errors)\n", n, st.Errors[n-1].Message)
	}
	return nil
}

func (c *cliCtx) fwAccelInterfaces(st *FWAccelStatus) error {
	if len(st.Interfaces) == 0 {
		fmt.Fprintln(c.out, "No interface has access lists or acceleration configured")
		return nil
	}
	w := c.tab()
	fmt.Fprintln(w, "Interface\tFlowtable\tXDP\tIn IPv4\tIn IPv6\tReason")
	for _, i := range st.Interfaces {
		dash := func(s string) string {
			if s == "" {
				return "-"
			}
			return s
		}
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\n", i.Name, i.Flowtable, i.XDP, dash(i.InACL), dash(i.InACL6), i.Reason)
	}
	if err := w.Flush(); err != nil {
		return err
	}
	if len(st.Skips) > 0 {
		fmt.Fprintln(c.out, "\nNot offloaded between members of the flowtable:")
		for _, s := range st.Skips {
			fmt.Fprintf(c.out, "  %s\n", s)
		}
	}
	return nil
}

func (c *cliCtx) fwAccelStatistics(st *FWAccelStatus) error {
	if len(st.XDPStats) == 0 {
		fmt.Fprintln(c.out, "No XDP programs attached")
	}
	for i, x := range st.XDPStats {
		if i > 0 {
			fmt.Fprintln(c.out)
		}
		k := x.Counters
		var fallback uint64
		for name, v := range k {
			if strings.HasPrefix(name, "deferred_") {
				fallback += v
			}
		}
		fmt.Fprintf(c.out, "%s (%s XDP)\n", x.Interface, x.Mode)
		fmt.Fprintf(c.out, "  Dropped:  %d packets, %d bytes (%d by an entry, %d by the implicit deny)\n",
			k["denied"]+k["implicit_deny"], k["dropped_bytes"], k["denied"], k["implicit_deny"])
		fmt.Fprintf(c.out, "  Passed:   %d permitted, %d without a list for their family, %d not IP\n", k["permitted"], k["no_list"], k["not_ip"])
		fmt.Fprintf(c.out, "  Fallback: %d to nftables (entry %d, fragment %d, IPv6 extension header %d, malformed %d, VLAN %d, DHCP client %d, map miss %d)\n",
			fallback, k["deferred_rule"], k["deferred_fragment"], k["deferred_ipv6_ext_header"], k["deferred_malformed"],
			k["deferred_vlan"], k["deferred_dhcp_client"], k["deferred_map_miss"])
		w := c.tab()
		fmt.Fprintln(w, "  Family\tSeq\tEntry\tPackets\tBytes")
		for _, r := range x.Rules {
			seq := fmt.Sprint(r.Seq)
			if r.Seq == 0 {
				seq = "-"
			}
			fmt.Fprintf(w, "  %s\t%s\t%s\t%d\t%d\n", r.Family, seq, r.Text, r.Packets, r.Bytes)
		}
		if err := w.Flush(); err != nil {
			return err
		}
	}
	var flows []FlowEntry
	if err := c.get("/api/firewall/acceleration/flows", &flows); err == nil {
		var p, b uint64
		hw := 0
		for _, f := range flows {
			p, b = p+f.Packets, b+f.Bytes
			if f.Hardware {
				hw++
			}
		}
		fmt.Fprintf(c.out, "\nFlowtable: %d offloaded connection(s) (%d in hardware), %d packets, %d bytes\n", len(flows), hw, p, b)
	}
	return nil
}
