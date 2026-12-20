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
			})),
		kw("ldp", "Label Distribution Protocol",
			kw("neighbor", "LDP sessions").do(func(c *cliCtx, _ []string) error { return c.showLDPNeighbors() }),
			kw("discovery", "Hello adjacencies").do(func(c *cliCtx, _ []string) error { return c.showLDPDiscovery() }),
			kw("bindings", "Label information base",
				param("A.B.C.D/M", "Prefix").do(func(c *cliCtx, a []string) error { return c.showLDPBindings(a[0]) }),
			).do(func(c *cliCtx, _ []string) error { return c.showLDPBindings("") })),
	}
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

func (c *cliCtx) showMPLSInterfaces() error {
	return c.withMPLS(func(st MPLSStatus) {
		if !st.Kernel {
			fmt.Fprintln(c.out, "% The kernel cannot forward MPLS packets (CONFIG_MPLS_ROUTING)")
		}
		w := c.tab()
		fmt.Fprintln(w, "Interface\tIP (LDP)\tOperational")
		for _, i := range st.Interfaces {
			up := "No"
			if i.Up {
				up = "Yes"
			}
			fmt.Fprintf(w, "%s\tYes (ldp)\t%s\n", i.Name, up)
		}
		w.Flush()
	})
}

func (c *cliCtx) showMPLSForwarding() error {
	return c.withMPLS(func(st MPLSStatus) {
		w := c.tab()
		fmt.Fprintln(w, "Local Label\tOutgoing Label\tPrefix or VRF\tOutgoing interface\tNext Hop")
		for _, e := range st.Forwarding {
			if e.VRF != "" {
				fmt.Fprintf(w, "%d\tPop Label\tvrf %s\t-\t-\n", e.Label, e.VRF)
				continue
			}
			for i, p := range e.Paths {
				local, pfx := strconv.FormatUint(uint64(e.Label), 10), e.FEC.String()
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
				fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\n", local, out, pfx, orDash(p.Iface), p.NextHop)
			}
		}
		w.Flush()
	})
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
