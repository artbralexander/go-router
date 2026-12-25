package main

import (
	"fmt"
	"maps"
	"slices"
	"strings"
)

// show dataplane [vpp WORD]: the VPP dataplane (vpp.go).

func vppShowNode() *cliNode {
	n := kw("vpp", "VPP's own view")
	for _, w := range slices.Sorted(maps.Keys(vppShow)) {
		cmd := vppShow[w]
		n.children = append(n.children, kw(w, "VPP: "+cmd).do(func(c *cliCtx, _ []string) error { return c.showVPPRaw(w) }))
	}
	n.children = append(n.children, kw("fib", "Routes the router wrote to VPP, against the RIB").do(func(c *cliCtx, _ []string) error { return c.showVPPFIB() }))
	return kw("dataplane", "Forwarding plane (dataplane vpp)", n).do(func(c *cliCtx, _ []string) error { return c.showDataplane() })
}

func (c *cliCtx) showDataplane() error {
	var st VPPStatus
	if err := c.get("/api/dataplane", &st); err != nil {
		return err
	}
	state := "not running"
	if st.Running {
		state = fmt.Sprintf("running, pid %d, since %s", st.PID, st.Since)
	}
	fmt.Fprintf(c.out, "Dataplane: VPP, %s\n", state)
	if st.Version != "" {
		fmt.Fprintf(c.out, "  Version: %s\n", st.Version)
	}
	fmt.Fprintf(c.out, "  Starts: %d\n", st.Starts)
	if st.LastError != "" {
		fmt.Fprintf(c.out, "  Last error: %s\n", st.LastError)
	}
	fmt.Fprintf(c.out, "  Startup file: %s\n  CLI socket: %s\n", st.Startup, st.CLISocket)
	if st.CoPP != "" {
		fmt.Fprintf(c.out, "  Control plane policy: %s\n", st.CoPP)
	}
	w := c.tab()
	fmt.Fprintln(w, "Port\tDriver\tDevice\tVPP interface\tMirror\tTable\tForwarding\tNote")
	for _, p := range st.Ports {
		mirror := "missing"
		if p.Mirror {
			mirror = fmt.Sprintf("ifindex %d, down", p.Ifindex)
			if p.LinkUp {
				mirror = fmt.Sprintf("ifindex %d, up", p.Ifindex)
			}
		}
		table := "main"
		if p.Table != 0 {
			table = fmt.Sprint(p.Table)
		}
		note := p.Error
		if note == "" && p.Kernel != "" {
			note = "kernel driver " + p.Kernel
		}
		fwd := "VPP"
		switch {
		case p.Mode != "":
			fwd = "kernel (" + p.Mode + ")"
		case p.Service != "":
			fwd = "VPP, " + p.Service
		case p.Bridge != 0:
			fwd = fmt.Sprintf("VPP, VNI %d bridge domain", p.Bridge)
		case p.Door:
			fwd = "VPP, door"
		}
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n", p.Name, p.Driver, p.Device, p.VPPName, mirror, table, fwd, note)
	}
	if err := w.Flush(); err != nil {
		return err
	}
	if len(st.Tunnels) > 0 {
		fmt.Fprintln(c.out)
		w = c.tab()
		fmt.Fprintln(w, "Tunnel\tKind\tForwarding\tVPP interface")
		for _, t := range st.Tunnels {
			fwd, sw := "VPP", t.VPP
			if t.Kernel != "" {
				fwd, sw = "kernel ("+t.Kernel+")", "-"
			}
			fmt.Fprintf(w, "%s\t%s\t%s\t%s\n", t.Name, t.Kind, fwd, sw)
		}
		if err := w.Flush(); err != nil {
			return err
		}
	}
	if err := c.showDataplaneEVPN(st); err != nil || st.FIB == nil || st.FIB.L2 == nil {
		return err
	}
	l := st.FIB.L2
	fmt.Fprintf(c.out, "\nEthernet over MPLS:\n  In VPP:      %d tunnels, %d labels, %d MAC addresses of other PEs\n  In the kernel: %d labels, handed over by VPP\n", l.Tunnels, l.Labels, l.MACs, l.KernelLabels)
	for _, k := range slices.Sorted(maps.Keys(l.Errors)) {
		fmt.Fprintf(c.out, "%% %s: %s\n", k, l.Errors[k])
	}
	return nil
}

// showDataplaneEVPN: whether VPP forwards EVPN, and each VNI's bridge domain.
func (c *cliCtx) showDataplaneEVPN(st VPPStatus) error {
	switch {
	case st.EVPNKernel != "":
		fmt.Fprintf(c.out, "\nEVPN: kernel (%s)\n", st.EVPNKernel)
		return nil
	case !st.EVPNInVPP:
		return nil
	}
	fmt.Fprintln(c.out, "\nEVPN: VPP")
	w := c.tab()
	fmt.Fprintln(w, "VNI\tKind\tTable\tBVI\tState\tRemote VTEPs\tFlood\tMACs")
	for _, e := range st.EVPN {
		kind, table, bvi := "L2", "-", "-"
		if e.L3 {
			kind, table = "L3", "main"
			if e.Table != 0 {
				table = fmt.Sprint(e.Table)
			}
		} else if e.Mirror != "" {
			bvi = e.Mirror
		}
		if e.BVI != 0 {
			bvi = strings.TrimPrefix(bvi+" ", "- ") + fmt.Sprintf("sw_if_index %d", e.BVI)
		}
		fmt.Fprintf(w, "%d\t%s\t%s\t%s\t%s\t%d\t%d\t%d\n", e.VNI, kind, table, bvi, e.State, len(e.Tunnels), e.Floods, e.MACs)
	}
	return w.Flush()
}

func (c *cliCtx) showVPPRaw(what string) error {
	var out struct {
		Command string `json:"command"`
		Output  string `json:"output"`
	}
	if err := c.get("/api/dataplane?show="+what, &out); err != nil {
		return err
	}
	fmt.Fprint(c.out, out.Output)
	return nil
}

func (c *cliCtx) showVPPFIB() error {
	var st VPPFIBStatus
	if err := c.get("/api/dataplane?show=fib", &st); err != nil {
		return err
	}
	conn := "not connected"
	if st.Connected {
		conn = "connected"
	}
	fmt.Fprintf(c.out, "VPP API: %s\n", conn)
	fmt.Fprintf(c.out, "  Routes from the RIBs:         %d\n", st.RIBRoutes)
	fmt.Fprintf(c.out, "    forwarded by VPP:           %d\n", st.Wanted)
	fmt.Fprintf(c.out, "    handed to the kernel:       %d\n", st.ToKernel)
	fmt.Fprintf(c.out, "    subnets of VPP ports:       %d (VPP's own)\n", st.PortOwn)
	fmt.Fprintf(c.out, "  Routes in VPP:                %d\n", st.InVPP)
	fmt.Fprintf(c.out, "  Pending:                      %d\n", st.Pending)
	fmt.Fprintf(c.out, "  Failed:                       %d\n", st.Failed)
	fmt.Fprintf(c.out, "  API writes: %d, errors: %d\n", st.Writes, st.WriteErrors)
	if st.LastError != "" {
		fmt.Fprintf(c.out, "  Last error: %s\n", st.LastError)
	}
	if st.LastReconcile != "" {
		fmt.Fprintf(c.out, "  Last reconcile: %s, %d ms: %d unchanged, %d added, %d removed\n",
			st.LastReconcile, st.ReconcileMs, st.Unchanged, st.Added, st.Removed)
	}
	return nil
}
