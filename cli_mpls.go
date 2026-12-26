package main

import (
	"fmt"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// show mpls ..., in the layout of Cisco IOS.

func mplsShowNodes() []*cliNode {
	return []*cliNode{
		kw("interfaces", "Interfaces running MPLS").do(func(c *cliCtx, _ []string) error { return c.showMPLSInterfaces() }),
		kw("forwarding-table", "Label forwarding table (LFIB)").do(func(c *cliCtx, _ []string) error { return c.showMPLSForwarding() }),
		kw("label", "Label information",
			kw("range", "Range of labels LDP allocates").do(func(c *cliCtx, _ []string) error {
				return c.withMPLS(func(st MPLSStatus) {
					fmt.Fprintf(c.out, "Downstream Generic label region: Min/Max label: %d/%d\n", st.LabelMin, st.LabelMax)
				})
			}),
			kw("table", "Every label held and its owner").do(func(c *cliCtx, _ []string) error { return c.showMPLSLabelTable() })),
		kw("ldp", "Label Distribution Protocol",
			kw("neighbor", "LDP sessions").do(func(c *cliCtx, _ []string) error { return c.showLDPNeighbors() }),
			kw("discovery", "Hello adjacencies").do(func(c *cliCtx, _ []string) error { return c.showLDPDiscovery() }),
			kw("bindings", "Label information base",
				param("A.B.C.D/M", "Prefix").do(func(c *cliCtx, a []string) error { return c.showLDPBindings(a[0]) }),
			).do(func(c *cliCtx, _ []string) error { return c.showLDPBindings("") })),
	}
}

// bgpLabelsNode is "labels" after a BGP address family.
func bgpLabelsNode(fam string) *cliNode {
	return kw("labels", "Labels this router advertises (In) and received (Out)").do(func(c *cliCtx, _ []string) error { return c.showBGPLabels(fam) })
}

// bgpVPNShow is "show bgp vpnv4|vpnv6 unicast all [labels]" (IOS spelling).
func bgpVPNShow(word, fam string, neighbors func(fam string) *cliNode) *cliNode {
	return kw(word, "VPN address family",
		kw("unicast", "Address Family modifier",
			kw("all", "Every route distinguisher", bgpLabelsNode(fam), neighbors(fam)).do(func(c *cliCtx, _ []string) error { return c.showBGP(fam, "") }),
		).do(func(c *cliCtx, _ []string) error { return c.showBGP(fam, "") }))
}

// withMPLS fetches the MPLS status and hands it to f.
func (c *cliCtx) withMPLS(f func(st MPLSStatus)) error {
	var st MPLSStatus
	if err := c.get("/api/mpls", &st); err != nil {
		return err
	}
	f(st)
	return nil
}

func labelName(v uint32) string {
	switch v {
	case ldpImplicitNull:
		return "imp-null"
	case ldpExplicitNull:
		return "exp-null"
	}
	return strconv.FormatUint(uint64(v), 10)
}

// kernelNote says why labelled packets are not forwarded.
func (c *cliCtx) kernelNote(st MPLSStatus) {
	if st.Kernel {
		return
	}
	why := st.KernelReason
	if why == "" {
		why = "kernel MPLS routing (CONFIG_MPLS_ROUTING) is not available"
	}
	fmt.Fprintf(c.out, "%% The kernel does not forward MPLS packets: %s\n", why)
}

func (c *cliCtx) showMPLSInterfaces() error {
	return c.withMPLS(func(st MPLSStatus) {
		c.kernelNote(st)
		w := c.tab()
		sr := false
		for _, i := range st.Interfaces {
			sr = sr || i.SR
		}
		if sr {
			defer fmt.Fprintln(c.out, "SR: segment routing takes labels from the interface")
		}
		fmt.Fprintln(w, "Interface\tIP\tTunnel\tBGP\tStatic\tOperational")
		yn := func(b bool) string {
			if b {
				return "Yes"
			}
			return "No"
		}
		for _, i := range st.Interfaces {
			ip := "No"
			if i.LDP || !i.BGP && !i.SR {
				ip = "Yes (ldp)"
			}
			if i.SR { // cli_sr.go
				ip = strings.Replace(strings.Replace(ip, "(ldp)", "(ldp, SR)", 1), "No", "Yes (SR)", 1)
			}
			fmt.Fprintf(w, "%s\t%s\tNo\t%s\tNo\t%s\n", i.Name, ip, yn(i.BGP), yn(i.Up))
		}
		w.Flush()
	})
}

func (c *cliCtx) showMPLSLabelTable() error {
	return c.withMPLS(func(st MPLSStatus) {
		w := c.tab()
		fmt.Fprintln(w, "Label\tOwner")
		for _, l := range st.Space {
			fmt.Fprintf(w, "%d\t%s\n", l.Label, l.Owner)
		}
		w.Flush()
		for _, b := range st.Blocks { // sr_block.go
			wait := ""
			if !b.Held {
				wait = " (waiting: labels in it are in use)"
			}
			fmt.Fprintf(c.out, "%d-%d is set aside for %s%s\n", b.Start, b.End, b.Owner, wait)
		}
	})
}

// nextHopText leaves out the next hop of a label that ends here.
func nextHopText(a netip.Addr) string {
	if !a.IsValid() {
		return "-"
	}
	return a.String()
}

func (c *cliCtx) showMPLSForwarding() error {
	return c.withMPLS(func(st MPLSStatus) {
		c.kernelNote(st)
		w := c.tab()
		fmt.Fprintln(w, "Local Label\tOutgoing Label\tPrefix or VRF\tOutgoing interface\tNext Hop")
		var notes []string
		for _, e := range st.Forwarding {
			if e.VRF != "" {
				fmt.Fprintf(w, "%d\tPop Label\tvrf %s\t-\t-\n", e.Label, e.VRF)
				continue
			}
			fec := e.FEC.String()
			if e.RD != "" {
				fec = e.RD + ":" + fec // a BGP VPN route, as IOS shows it
			}
			if e.Algo != 0 {
				fec += fmt.Sprintf(" algo %d", e.Algo) // a flexible algorithm's SID
			}
			if e.Reason != "" {
				notes = append(notes, fmt.Sprintf("%d (%s): not installed: %s", e.Label, fec, e.Reason))
			}
			for i, p := range e.Paths {
				local, pfx := strconv.FormatUint(uint64(e.Label), 10), fec
				if i > 0 {
					local, pfx = "", ""
				}
				out := "Pop Label"
				if p.Untagged {
					out = "No Label"
				}
				if len(p.Out) > 0 {
					out = labelsText(p.Out)
				}
				fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\n", local, out, pfx, orDash(p.Iface), nextHopText(p.NextHop))
			}
		}
		w.Flush()
		for _, n := range notes {
			fmt.Fprintf(c.out, "%% %s\n", n)
		}
	})
}

// showBGPLabels is "show bgp ipv4 unicast labels" and "show bgp vpnv4 unicast
// all labels": per best path, the label this router advertises it with (In)
// and the one it was received with (Out), as IOS prints them.
func (c *cliCtx) showBGPLabels(fam string) error {
	var rib []BGPRouteStatus
	if err := c.get("/api/bgp/rib", &rib); err != nil {
		return err
	}
	vrfOf := map[string]string{}
	if fam == "ipv4-vpn" || fam == "ipv6-vpn" {
		var vs []VRFStatus
		if err := c.get("/api/vrfs", &vs); err == nil {
			for _, v := range vs {
				if v.RD != "" {
					vrfOf[v.RD] = v.Name
				}
			}
		}
	}
	// RD lines break a tab writer's columns: the widths are worked out first
	type row struct{ rd, pfx, nh, labels string }
	var rows []row
	wp, wn := len("Network"), len("Next Hop")
	for _, r := range rib {
		if r.Family != fam || !r.Best {
			continue
		}
		in, out := orStr(r.InLabel, "nolabel"), "nolabel"
		local := r.From == "local" || r.From == ""
		if !local && r.Labels != "" {
			out = r.Labels
			if v, err := strconv.ParseUint(out, 10, 32); err == nil {
				out = labelName(uint32(v))
			}
		}
		nh := r.NextHop
		if v := vrfOf[r.RD]; local && v != "" {
			out = "nolabel(" + v + ")" // IOS marks a VRF's own routes so
		}
		if local {
			nh = "0.0.0.0"
			if strings.Contains(r.Prefix, ":") {
				nh = "::"
			}
		}
		rows = append(rows, row{r.RD, r.Prefix, nh, in + "/" + out})
		wp, wn = max(wp, len(r.Prefix)), max(wn, len(nh))
	}
	fmt.Fprintf(c.out, "   %-*s  %-*s  In label/Out label\n", wp, "Network", wn, "Next Hop")
	rd := "-"
	for _, r := range rows {
		if r.rd != rd && r.rd != "" {
			rd = r.rd
			name := ""
			if v := vrfOf[rd]; v != "" {
				name = " (" + v + ")"
			}
			fmt.Fprintf(c.out, "Route Distinguisher: %s%s\n", rd, name)
		}
		fmt.Fprintf(c.out, "   %-*s  %-*s  %s\n", wp, r.pfx, wn, r.nh, r.labels)
	}
	return nil
}

func (c *cliCtx) showLDPNeighbors() error {
	return c.withMPLS(func(st MPLSStatus) {
		if len(st.Neighbors) == 0 {
			fmt.Fprintln(c.out, "% No LDP neighbors")
			return
		}
		for _, n := range st.Neighbors {
			state := n.State
			switch state {
			case "operational":
				state = "Oper"
			case "openrec":
				state = "OpenRec"
			case "opensent":
				state = "OpenSent"
			}
			fmt.Fprintf(c.out, "    Peer LDP Ident: %s; Local LDP Ident %s\n", n.Peer, st.LSRID)
			role := "passive"
			if n.Active {
				role = "active"
			}
			md5 := ""
			if n.MD5 {
				md5 = ", MD5 on"
			}
			fmt.Fprintf(c.out, "\tTCP connection: %s, we are %s%s\n", n.Transport, role, md5)
			if n.TransportRoute != "" { // ldp_label.go
				fmt.Fprintf(c.out, "\tTransport address route: %s\n", n.TransportRoute)
			}
			fmt.Fprintf(c.out, "\tState: %s; Holdtime: %d sec; Labels received: %d\n", state, n.HoldSec, n.Received)
			if n.State == "operational" {
				fmt.Fprintf(c.out, "\tUp time: %s\n", time.Duration(n.UptimeSec)*time.Second)
			}
			fmt.Fprintf(c.out, "\tLDP discovery sources: %s\n", strings.Join(n.Sources, ", "))
			if n.Protection != "" { // ldp_protect.go
				fmt.Fprintf(c.out, "\tLDP Session Protection: %s\n", n.Protection)
			}
			if len(n.Addresses) > 0 {
				fmt.Fprintf(c.out, "\tAddresses bound to peer LDP Ident:\n\t  %s\n", strings.Join(n.Addresses, "  "))
			}
		}
	})
}

func (c *cliCtx) showLDPDiscovery() error {
	return c.withMPLS(func(st MPLSStatus) {
		fmt.Fprintf(c.out, " Local LDP Identifier:\n    %s\n    Discovery Sources:\n", st.LSRID)
		if st.Waiting != "" {
			fmt.Fprintf(c.out, "    %% LDP is not running: %s\n", st.Waiting)
			return
		}
		if len(st.Discovery) == 0 {
			fmt.Fprintln(c.out, "    % none")
			return
		}
		w := c.tab()
		fmt.Fprintln(w, "    Interface\tLDP Id\tSource\tTransport address\tHoldtime")
		for _, a := range st.Discovery {
			fmt.Fprintf(w, "    %s\t%s\t%s\t%s\t%d sec\n", a.Interface, a.Peer, a.Source, a.Transport, a.HoldSec)
		}
		w.Flush()
	})
}

func (c *cliCtx) showLDPBindings(prefix string) error {
	var want netip.Prefix
	path := "/api/mpls"
	if prefix != "" {
		p, err := netip.ParsePrefix(prefix)
		if err != nil {
			return fmt.Errorf("bad prefix %q", prefix)
		}
		want = p.Masked()
		path += "?prefix=" + url.QueryEscape(want.String())
	}
	var st MPLSStatus
	if err := c.get(path, &st); err != nil {
		return err
	}
	if a := st.Allocation; a != nil && !want.IsValid() {
		if a.PrefixList != "" {
			fmt.Fprintf(c.out, "  Label allocation: prefix-list %s\n", a.PrefixList)
		}
		if a.HostRoutes {
			fmt.Fprintln(c.out, "  Label allocation: host routes only")
		}
	}
	func() {
		found := false
		for _, b := range st.Bindings {
			if want.IsValid() && b.Prefix != want {
				continue
			}
			found = true
			fmt.Fprintf(c.out, "  lib entry: %s\n", b.Prefix)
			if b.Local != nil {
				fmt.Fprintf(c.out, "\tlocal binding:  label: %s\n", labelName(*b.Local))
			}
			for _, r := range b.Remote {
				used := ""
				if r.InUse {
					used = " (in use)"
				}
				fmt.Fprintf(c.out, "\tremote binding: lsr: %s, label: %s%s\n", r.Peer, labelName(r.Label), used)
			}
		}
		if !found {
			fmt.Fprintln(c.out, "% No matching bindings")
		}
		if x := st.Explain; x != nil && !x.Bound { // ldp_label.go
			proto := ""
			if x.Proto != "" {
				proto = " (" + x.Proto + ")"
			}
			fmt.Fprintf(c.out, "  %s%s: no local binding: %s\n", x.Prefix, proto, x.Reason)
		}
	}()
	return nil
}
