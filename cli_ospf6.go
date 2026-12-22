package main

import (
	"cmp"
	"fmt"
	"strings"
)

// show ipv6 ospf ...

func (c *cliCtx) showOSPF6() error {
	var st OSPF6Status
	if err := c.get("/api/ospf6", &st); err != nil {
		return err
	}
	return c.ospf6Summary(st)
}

func (c *cliCtx) ospf6Summary(st OSPF6Status) error {
	fmt.Fprintf(c.out, " Routing Process \"ospfv3 %d\" with ID %s\n", cmp.Or(st.Process, 1), st.RouterID)
	switch {
	case st.ABR && st.ASBR:
		fmt.Fprintln(c.out, " It is an area border and autonomous system boundary router")
	case st.ABR:
		fmt.Fprintln(c.out, " It is an area border router")
	case st.ASBR:
		fmt.Fprintln(c.out, " It is an autonomous system boundary router")
	}
	ospfQoLLines(c.out, st.DefaultOriginate, st.MaxMetric) // protocols area (ios_protocols.go)
	igpGRLines(c.out, st.GR)                               // ios_igpgr.go
	ospfSPFLines(c, st.SPF)                                // ospf_throttle.go
	fmt.Fprintf(c.out, " %d neighbors, %d LSAs, %d routes\n", len(st.Neighbors), len(st.LSDB), len(st.Routes))
	for _, a := range st.Areas {
		fmt.Fprintf(c.out, "  Area %s: %d interfaces", a.ID, a.Interfaces)
		if a.Ranges > 0 {
			fmt.Fprintf(c.out, ", %d ranges", a.Ranges)
		}
		fmt.Fprintln(c.out)
	}
	return nil
}

func (c *cliCtx) showOSPF6Neighbors() error {
	var st OSPF6Status
	if err := c.get("/api/ospf6", &st); err != nil {
		return err
	}
	w := c.tab()
	fmt.Fprintln(w, "Neighbor ID\tPri\tState\tDead Time\tAddress\tInterface")
	for _, n := range st.Neighbors {
		fmt.Fprintf(w, "%s\t%d\t%s/%s\t%s\t%s\t%s\n", n.RouterID, n.Priority, strings.ToUpper(n.State), n.Role, n.DeadIn, n.Address, n.Interface)
	}
	return w.Flush()
}

func (c *cliCtx) showOSPF6Interfaces() error {
	var st OSPF6Status
	if err := c.get("/api/ospf6", &st); err != nil {
		return err
	}
	for _, i := range st.Interfaces {
		fmt.Fprintf(c.out, "%s is up, line protocol is up\n", i.Name)
		fmt.Fprintf(c.out, "  Link-local address %s, Area %s\n", i.Address, i.Area)
		fmt.Fprintf(c.out, "  Process ID %d, Instance ID %d, Router ID %s, Network Type %s, Cost: %d\n", cmp.Or(st.Process, 1), i.Instance, st.RouterID, strings.ToUpper(i.Type), i.Cost)
		fmt.Fprintf(c.out, "  State %s", i.State)
		if i.DR != "" {
			fmt.Fprintf(c.out, ", Designated Router %s", i.DR)
		}
		if i.BDR != "" {
			fmt.Fprintf(c.out, ", Backup Designated Router %s", i.BDR)
		}
		fmt.Fprintf(c.out, "\n  Neighbor Count is %d\n", i.Nbrs)
	}
	return nil
}

func (c *cliCtx) showOSPF6Database() error {
	var st OSPF6Status
	if err := c.get("/api/ospf6", &st); err != nil {
		return err
	}
	fmt.Fprintf(c.out, "\n            OSPFv3 Router with ID (%s)\n", st.RouterID)
	type group struct{ typ, scope string }
	var order []group
	groups := map[group][]OSPF6LSAStatus{}
	for _, l := range st.LSDB {
		g := group{l.Type, l.Scope}
		if _, ok := groups[g]; !ok {
			order = append(order, g)
		}
		groups[g] = append(groups[g], l)
	}
	for _, g := range order {
		title := g.typ + " Link States"
		if g.scope != "" {
			title += " (" + g.scope + ")"
		}
		fmt.Fprintf(c.out, "\n                %s\n\n", title)
		w := c.tab()
		fmt.Fprintln(w, "ADV Router\tAge\tSeq#\tLink ID\tCkSum")
		for _, l := range groups[g] {
			fmt.Fprintf(w, "%s\t%d\t0x%s\t%s\t0x%s\n", l.Adv, l.Age, l.Seq, l.ID, l.Checksum)
		}
		w.Flush()
	}
	return nil
}

// ospf6ShowNodes are the commands under "show ipv6 ospf [vrf NAME]".
func ospf6ShowNodes() []*cliNode {
	return []*cliNode{
		kw("neighbor", "Neighbor list").do(func(c *cliCtx, _ []string) error { return c.showOSPF6Neighbors() }),
		kw("interface", "Interface information").do(func(c *cliCtx, _ []string) error { return c.showOSPF6Interfaces() }),
		kw("database", "Database summary").do(func(c *cliCtx, _ []string) error { return c.showOSPF6Database() }),
		kw("route", "OSPFv3 routing table").do(func(c *cliCtx, _ []string) error { return c.showRoutes("ipv6", "ospf6") }),
	}
}

// ospfShowNodes are the commands under "show ip ospf [vrf NAME]".
func ospfShowNodes() []*cliNode {
	return []*cliNode{
		kw("neighbor", "Neighbor list").do(func(c *cliCtx, _ []string) error { return c.showOSPFNeighbors() }),
		kw("interface", "Interface information").do(func(c *cliCtx, _ []string) error { return c.showOSPFInterfaces() }),
		kw("database", "Database summary").do(func(c *cliCtx, _ []string) error { return c.showOSPFDatabase() }),
		kw("route", "OSPF routing table").do(func(c *cliCtx, _ []string) error { return c.showRoutes("ipv4", "ospf") }),
	}
}
