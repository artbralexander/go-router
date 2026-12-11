package main

import (
	"fmt"
	"strings"
)

// show ip pim ..., show ip mroute, show ip igmp ...

func (c *cliCtx) pimStatus() (PIMStatus, error) {
	var st PIMStatus
	err := c.get("/api/pim", &st)
	return st, err
}

func (c *cliCtx) showPIMNeighbors() error {
	st, err := c.pimStatus()
	if err != nil {
		return err
	}
	w := c.tab()
	fmt.Fprintln(w, "Neighbor Address\tInterface\tUptime\tExpires\tDR Priority\tGen ID")
	for _, n := range st.Neighbors {
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%d\t%d\n", n.Address, n.Interface, n.Uptime, n.Expires, n.DRPrio, n.GenID)
	}
	return w.Flush()
}

func (c *cliCtx) showPIMInterfaces() error {
	st, err := c.pimStatus()
	if err != nil {
		return err
	}
	w := c.tab()
	fmt.Fprintln(w, "Interface\tAddress\tNbrs\tDR Priority\tDR Address\tIGMP\tHello Tx/Rx\tJoin/Prune Tx/Rx")
	for _, i := range st.Interfaces {
		fmt.Fprintf(w, "%s\t%s\t%d\t%d\t%s\tv%d\t%d/%d\t%d/%d\n", i.Name, i.Address, i.Neighbors, i.DRPriority, i.DR,
			i.IGMPVersion, i.HelloTx, i.HelloRx, i.JoinPruneTx, i.JoinPruneRx)
	}
	return w.Flush()
}

func (c *cliCtx) showPIMRP() error {
	st, err := c.pimStatus()
	if err != nil {
		return err
	}
	fmt.Fprintln(c.out, "PIM Group-to-RP Mappings (static)")
	for _, r := range st.RPs {
		fmt.Fprintf(c.out, "  RP %s, group range %s\n", r.RP, r.Group)
	}
	fmt.Fprintf(c.out, "  SSM range %s\n", st.SSMRange)
	return nil
}

func (c *cliCtx) showMroute() error {
	st, err := c.pimStatus()
	if err != nil {
		return err
	}
	fmt.Fprintln(c.out, "IP Multicast Routing Table")
	fmt.Fprintln(c.out, "Flags: S - Sparse, T - SPT-bit set, F - Register flag, N - not forwarded (RPF fail or no receivers), R - RP")
	for _, m := range st.Mroutes {
		fmt.Fprintf(c.out, "\n(%s, %s)", m.Source, m.Group)
		if m.Age != "" {
			fmt.Fprintf(c.out, ", %s", m.Age)
		}
		if m.RP != "" {
			fmt.Fprintf(c.out, ", RP %s", m.RP)
		}
		fmt.Fprintf(c.out, ", flags: %s", m.Flags)
		if m.Packets > 0 {
			fmt.Fprintf(c.out, ", %d packets", m.Packets)
		}
		fmt.Fprintln(c.out)
		in := m.Incoming
		if in == "" {
			in = "Null"
		}
		if m.Upstream != "" && m.Upstream != "invalid IP" {
			fmt.Fprintf(c.out, "  Incoming interface: %s, RPF nbr %s\n", in, m.Upstream)
		} else {
			fmt.Fprintf(c.out, "  Incoming interface: %s\n", in)
		}
		fmt.Fprintln(c.out, "  Outgoing interface list:")
		if len(m.Outgoing) == 0 {
			fmt.Fprintln(c.out, "    Null")
		}
		for _, o := range m.Outgoing {
			fmt.Fprintf(c.out, "    %s\n", o)
		}
	}
	return nil
}

func (c *cliCtx) showIGMPGroups() error {
	st, err := c.pimStatus()
	if err != nil {
		return err
	}
	w := c.tab()
	fmt.Fprintln(w, "Group Address\tInterface\tMode\tVersion\tExpires\tSources")
	for _, g := range st.Groups {
		fmt.Fprintf(w, "%s\t%s\t%s\tv%d\t%s\t%s\n", g.Group, g.Interface, g.Mode, g.Version, g.Expires, strings.Join(g.Sources, ","))
	}
	return w.Flush()
}

func (c *cliCtx) showIGMPInterfaces() error {
	st, err := c.pimStatus()
	if err != nil {
		return err
	}
	w := c.tab()
	fmt.Fprintln(w, "Interface\tAddress\tVersion\tQuerier")
	for _, i := range st.Interfaces {
		fmt.Fprintf(w, "%s\t%s\tv%d\t%s\n", i.Name, i.Address, i.IGMPVersion, i.Querier)
	}
	return w.Flush()
}

func pimShowNodes() []*cliNode {
	return []*cliNode{
		kw("pim", "PIM information",
			kw("neighbor", "PIM neighbor information").do(func(c *cliCtx, _ []string) error { return c.showPIMNeighbors() }),
			kw("interface", "PIM interface information").do(func(c *cliCtx, _ []string) error { return c.showPIMInterfaces() }),
			kw("rp", "PIM RP information",
				kw("mapping", "Group-to-RP mappings").do(func(c *cliCtx, _ []string) error { return c.showPIMRP() })),
		),
		kw("mroute", "IP multicast routing table").do(func(c *cliCtx, _ []string) error { return c.showMroute() }),
		kw("igmp", "IGMP information",
			kw("groups", "IGMP group membership").do(func(c *cliCtx, _ []string) error { return c.showIGMPGroups() }),
			kw("interface", "IGMP interface information").do(func(c *cliCtx, _ []string) error { return c.showIGMPInterfaces() }),
		),
	}
}
