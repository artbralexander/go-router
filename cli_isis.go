package main

import (
	"fmt"
	"sort"
	"strings"
)

// "show isis ..." commands.

func isisShowNodes() []*cliNode {
	neighbor := func(name string) *cliNode {
		return kw(name, "IS-IS neighbor adjacencies",
			kw("detail", "Detailed neighbor information").do(func(c *cliCtx, _ []string) error { return c.showISISNeighbors(true) }),
		).do(func(c *cliCtx, _ []string) error { return c.showISISNeighbors(false) })
	}
	db := func(level int) []*cliNode {
		return []*cliNode{
			kw("detail", "Decoded LSP contents").do(func(c *cliCtx, _ []string) error { return c.showISISDatabase(level, true) }),
		}
	}
	return []*cliNode{
		kw("summary", "IS-IS process summary").do(func(c *cliCtx, _ []string) error { return c.showISISSummary() }),
		kw("interface", "IS-IS interfaces",
			kw("detail", "Detailed interface information").do(func(c *cliCtx, _ []string) error { return c.showISISInterfaces(true) }),
		).do(func(c *cliCtx, _ []string) error { return c.showISISInterfaces(false) }),
		neighbor("neighbors"),
		kw("database", "IS-IS link state database", append(db(0),
			kw("level-1", "Level-1 database", db(1)...).do(func(c *cliCtx, _ []string) error { return c.showISISDatabase(1, false) }),
			kw("level-2", "Level-2 database", db(2)...).do(func(c *cliCtx, _ []string) error { return c.showISISDatabase(2, false) }))...).
			do(func(c *cliCtx, _ []string) error { return c.showISISDatabase(0, false) }),
		kw("topology", "SPF tree of each level").do(func(c *cliCtx, _ []string) error { return c.showISISTopology() }),
		kw("hostname", "Dynamic hostname mappings").do(func(c *cliCtx, _ []string) error { return c.showISISHostnames() }),
		isisSRv6ShowNode(),                // cli_srv6.go
		frrShowNode(frrQuery("isis", "")), // igp_frr_show.go
		kw("route", "IS-IS routing table").do(func(c *cliCtx, _ []string) error { return c.showRoutes("ipv4", "isis") }),
	}
}

func (c *cliCtx) isisStatus() (ISISStatus, error) {
	var st ISISStatus
	err := c.get("/api/isis", &st)
	return st, err
}

func (c *cliCtx) showISISSummary() error {
	st, err := c.isisStatus()
	if err != nil {
		return err
	}
	fmt.Fprintf(c.out, "IS-IS Routing Process: hostname %s, system ID %s, area %s\n", st.Hostname, st.SystemID, st.Area)
	fmt.Fprintf(c.out, "  IS-type: %s, metric-style: %s, overload bit: %s\n", orStr(st.IsType, "level-2-only"), orStr(st.MetricStyle, "wide"),
		map[bool]string{true: "set", false: "clear"}[st.Overload])
	if st.Uptime != "" {
		fmt.Fprintf(c.out, "  Uptime: %s\n", st.Uptime)
	}
	for _, l := range st.Levels {
		att := ""
		if l.Attached {
			att = ", attached"
		}
		fmt.Fprintf(c.out, "  Level-%d: %d LSPs, %d SPF runs, %d routes%s", l.Level, l.LSPs, l.SPFRuns, l.Routes, att)
		if l.Auth != "" {
			fmt.Fprintf(c.out, ", authentication %s", l.Auth)
		}
		if l.SPFState != "" {
			fmt.Fprintf(c.out, ", SPF %s", l.SPFState)
		}
		fmt.Fprintln(c.out)
	}
	up := 0
	for _, a := range st.Adjacency {
		if a.State == "Up" {
			up++
		}
	}
	fmt.Fprintf(c.out, "  Circuits: %d, adjacencies up: %d\n", len(st.Circuits), up)
	isisOptSummary(c.out, st.ISISOptStatus) // isis_opts.go
	return nil
}

func (c *cliCtx) showISISInterfaces(detail bool) error {
	st, err := c.isisStatus()
	if err != nil {
		return err
	}
	if !detail {
		w := c.tab()
		fmt.Fprintln(w, "Interface\tCircId\tState\tType\tLevel\tMetric\tAdjs\tDIS")
		for _, i := range st.Circuits {
			fmt.Fprintf(w, "%s\t0x%02x\t%s\t%s\t%s\t%d\t%d\t%s\n", i.Name, i.ID, i.State, i.Type, i.Levels, i.Metric, i.Adjs, orDash(i.DIS))
		}
		return w.Flush()
	}
	for _, i := range st.Circuits {
		fmt.Fprintf(c.out, "Interface %s, state %s, circuit id 0x%02x\n", i.Name, i.State, i.ID)
		fmt.Fprintf(c.out, "  Type: %s, level: %s, metric: %d, address %s\n", i.Type, i.Levels, i.Metric, i.Address)
		if i.Metric6 != 0 {
			fmt.Fprintf(c.out, "  Metric in the ipv6-unicast topology: %d\n", i.Metric6)
		}
		if i.LDPSync != "" {
			fmt.Fprintf(c.out, "  %s\n", i.LDPSync)
		}
		fmt.Fprintf(c.out, "  Hello interval %ds, multiplier %d", i.Hello, i.Mult)
		if i.Type == "lan" {
			fmt.Fprintf(c.out, ", priority %d", i.Priority)
		}
		fmt.Fprintln(c.out)
		if i.Auth != "" {
			fmt.Fprintf(c.out, "  Authentication: %s\n", i.Auth)
		}
		if i.DIS != "" {
			fmt.Fprintf(c.out, "  DIS: %s\n", i.DIS)
		}
		fmt.Fprintf(c.out, "  Adjacencies: %d\n", i.Adjs)
	}
	return nil
}

func (c *cliCtx) showISISNeighbors(detail bool) error {
	st, err := c.isisStatus()
	if err != nil {
		return err
	}
	w := c.tab()
	fmt.Fprintln(w, "System Id\tType\tInterface\tIP Address\tState\tHoldtime\tCircuit Id")
	for _, a := range st.Adjacency {
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\t-\n", a.System, orStr(a.Level, "L2"), a.Interface, a.IPv4, strings.ToUpper(a.State), a.Holdtime)
	}
	if err := w.Flush(); err != nil || !detail {
		return err
	}
	for _, a := range st.Adjacency {
		fmt.Fprintf(c.out, "\n  %s, interface %s, state %s, level %s\n", a.System, a.Interface, a.State, orStr(a.Level, "L2"))
		fmt.Fprintf(c.out, "    SNPA %s, area %s, uptime %s\n", orDash(a.SNPA), orDash(a.Area), orDash(a.Uptime))
		fmt.Fprintf(c.out, "    IPv4 %s, IPv6 %s", orDash(a.IPv4), orDash(a.IPv6))
		if a.Type == "lan" {
			fmt.Fprintf(c.out, ", priority %d", a.Priority)
		}
		fmt.Fprintln(c.out)
		if a.Topology != "" {
			fmt.Fprintf(c.out, "    Topologies: %s\n", a.Topology)
		}
		if a.Helping {
			fmt.Fprintln(c.out, "    Graceful restart: helping this neighbor")
		}
	}
	return nil
}

func (c *cliCtx) showISISDatabase(level int, detail bool) error {
	st, err := c.isisStatus()
	if err != nil {
		return err
	}
	for n := 1; n <= 2; n++ {
		if level != 0 && level != n {
			continue
		}
		var ls []ISISLSPStatus
		for _, l := range st.LSDB {
			if l.Level == n || (l.Level == 0 && n == 2) {
				ls = append(ls, l)
			}
		}
		if len(ls) == 0 && level == 0 {
			continue
		}
		fmt.Fprintf(c.out, "\nIS-IS Level-%d Link State Database:\n", n)
		w := c.tab()
		fmt.Fprintln(w, "LSPID\tLSP Seq Num\tLSP Checksum\tLSP Holdtime\tATT/P/OL")
		for _, l := range ls {
			id := l.ID
			if l.Self {
				id += " *"
			}
			fmt.Fprintf(w, "%s\t%s\t%s\t%d\t%s\n", id, l.Seq, l.Checksum, l.Lifetime, orStr(l.Flags, "0/0/0"))
			if detail {
				for _, d := range l.Detail {
					fmt.Fprintf(w, "  %s\t\t\t\t\n", d)
				}
			}
		}
		if err := w.Flush(); err != nil {
			return err
		}
	}
	return nil
}

func (c *cliCtx) showISISTopology() error {
	st, err := c.isisStatus()
	if err != nil {
		return err
	}
	for i := 0; i < 4; i++ { // the standard topology of both levels, then IPv6's
		n, mt, speak := i%2+1, "", "IP"
		if i > 1 {
			mt, speak = mtName(mtIPv6), "IPv6 (multi-topology)"
		}
		var rows []ISISTopoStatus
		for _, t := range st.Topology {
			if t.Level == n && t.Topology == mt {
				rows = append(rows, t)
			}
		}
		if len(rows) == 0 {
			continue
		}
		fmt.Fprintf(c.out, "\nIS-IS paths to level-%d routers that speak %s\n", n, speak)
		w := c.tab()
		fmt.Fprintln(w, "Vertex\tMetric\tNext-Hop\tInterface\tParent")
		for _, t := range rows {
			fmt.Fprintf(w, "%s\t%d\t%s\t%s\t%s\n", t.Node, t.Metric, orDash(t.NextHop), orDash(t.Interface), orDash(t.Parent))
		}
		if err := w.Flush(); err != nil {
			return err
		}
	}
	return nil
}

func (c *cliCtx) showISISHostnames() error {
	st, err := c.isisStatus()
	if err != nil {
		return err
	}
	var ids []string
	for id := range st.Hostnames {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	w := c.tab()
	fmt.Fprintln(w, "System Id\tHostname")
	for _, id := range ids {
		self := ""
		if id == st.SystemID {
			self = " *"
		}
		fmt.Fprintf(w, "%s%s\t%s\n", id, self, st.Hostnames[id])
	}
	return w.Flush()
}
