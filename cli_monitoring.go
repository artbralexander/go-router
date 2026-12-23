package main

// Monitoring area exec commands: "show snmp", "show snmp engineID", "show flow
// monitor [NAME] [cache]", "show flow exporter [statistics]", "show flow
// interface".

import (
	"fmt"
	"strings"
	"time"
)

// monitoringShowNodes are added under "show".
func monitoringShowNodes() []*cliNode {
	flowMon := func(cache bool) func(c *cliCtx, args []string) error {
		return func(c *cliCtx, args []string) error {
			name := ""
			if len(args) > 0 {
				name = args[0]
			}
			return c.showFlowMonitor(name, cache)
		}
	}
	return []*cliNode{
		kw("snmp", "SNMP agent statistics",
			kw("engineID", "SNMP engine ID").do(func(c *cliCtx, _ []string) error { return c.showSNMP(true) }),
			kw("view", "SNMP views").do(func(c *cliCtx, _ []string) error { return c.showSNMPAccess("view") }),
			kw("group", "SNMPv3 groups and their views").do(func(c *cliCtx, _ []string) error { return c.showSNMPAccess("group") }),
			kw("community", "SNMP communities").do(func(c *cliCtx, _ []string) error { return c.showSNMPAccess("community") }),
			kw("user", "SNMPv3 users").do(func(c *cliCtx, _ []string) error { return c.showSNMPAccess("user") }),
			kw("context", "SNMP contexts and their VRFs").do(func(c *cliCtx, _ []string) error { return c.showSNMPAccess("context") }),
		).do(func(c *cliCtx, _ []string) error { return c.showSNMP(false) }),
		kw("flow", "Flexible NetFlow",
			kw("monitor", "Flow monitors",
				kw("cache", "Connections being followed").do(flowMon(true)),
				param("WORD", "Monitor name",
					kw("cache", "Connections being followed").do(flowMon(true))).do(flowMon(false)),
			).do(flowMon(false)),
			kw("exporter", "Flow exporters",
				kw("statistics", "Export statistics").do(func(c *cliCtx, _ []string) error { return c.showFlowExporter() }),
			).do(func(c *cliCtx, _ []string) error { return c.showFlowExporter() }),
			kw("interface", "Interfaces with flow monitors").do(func(c *cliCtx, _ []string) error { return c.showFlowInterface() }),
		),
	}
}

func (c *cliCtx) showSNMP(engine bool) error {
	var s SNMPStatus
	if err := c.get("/api/snmp", &s); err != nil {
		return err
	}
	if engine {
		fmt.Fprintf(c.out, "Local SNMP engineID: %s\nEngine boots: %d, engine time: %d\n", strings.ToUpper(s.EngineID), s.Boots, s.Uptime)
		return nil
	}
	k := s.Counters
	fmt.Fprintf(c.out, "SNMP agent enabled")
	fmt.Fprintf(c.out, ", up %s, %d communities, users: %s\n", fmtUptime(time.Duration(s.Uptime)*time.Second), s.Communities, orDash(strings.Join(s.Users, ", ")))
	if s.TrapsOnly {
		fmt.Fprintln(c.out, "Notifications only: without a community or user the agent answers no requests and its port is closed")
	}
	if len(s.Listeners) > 0 {
		fmt.Fprintf(c.out, "Answering in: %s\n", svcListenText(s.Listeners))
	}
	fmt.Fprintf(c.out, "%d SNMP packets input\n    %d Bad SNMP version errors\n    %d Unknown community name\n    %d Illegal operation for community name supplied\n    %d Unknown contexts\n    %d Encoding errors\n    %d Silently dropped\n",
		k.InPkts, k.BadVersions, k.BadCommunityNames, k.BadCommunityUses, k.UnknownContexts, k.ParseErrs, k.SilentDrops)
	fmt.Fprintf(c.out, "%d SNMP packets output\n", k.OutPkts)
	fmt.Fprintf(c.out, "USM: %d unknown users, %d unknown engine IDs, %d wrong digests, %d not in time window, %d decryption errors, %d unsupported security levels\n",
		k.UnknownUsers, k.UnknownEngineIDs, k.WrongDigests, k.NotInTimeWindows, k.DecryptionErrors, k.UnsupportedLevels)
	if len(s.Traps) > 0 {
		fmt.Fprintf(c.out, "Notifications enabled: %s\n", strings.Join(s.Traps, ", "))
	}
	for _, h := range s.Hosts {
		fmt.Fprintf(c.out, "Notification host: %s\n", h)
	}
	fmt.Fprintf(c.out, "%d traps sent, %d failed\n", k.OutTraps, k.TrapErrors)
	if i := s.Informs; i != nil {
		fmt.Fprintf(c.out, "%d informs sent, %d acknowledged, %d failed, %d retries, %d dropped, %d pending\n", i.Sent, i.Acked, i.Failed, i.Retries, i.Dropped, i.Pending)
	}
	if s.LastError != "" {
		fmt.Fprintf(c.out, "Last error: %s\n", s.LastError)
	}
	return nil
}

func (c *cliCtx) flowStatus(cache bool) (FlowStatus, error) {
	var s FlowStatus
	path := "/api/flow"
	if cache {
		path += "?cache=200"
	}
	err := c.get(path, &s)
	return s, err
}

func (c *cliCtx) showFlowMonitor(name string, cache bool) error {
	s, err := c.flowStatus(cache)
	if err != nil {
		return err
	}
	found := false
	for _, m := range s.Monitors {
		if name != "" && m.Name != name {
			continue
		}
		found = true
		fmt.Fprintf(c.out, "Flow Monitor %s:\n  Flow Record:      %s (template %d)\n  Flow Exporter:    %s\n  Active timeout:   %d secs\n  Interfaces:       %s\n  Records exported: %d\n",
			m.Name, m.Record, m.TemplateID, orDash(strings.Join(m.Exporters, ", ")), m.Active, orDash(strings.Join(m.Interfaces, ", ")), m.Records)
	}
	if name != "" && !found {
		return fmt.Errorf("%% flow monitor %s is not attached to an interface", name)
	}
	fmt.Fprintf(c.out, "Connections followed: %d (events %d, dumps %d, ended unseen %d); conntrack accounting %s\n",
		s.Tracked, s.Events, s.Dumps, s.Lost, map[bool]string{true: "on", false: "OFF: no byte or packet counts"}[s.Accounting])
	if s.Error != "" {
		fmt.Fprintf(c.out, "Error: %s\n", s.Error)
	}
	if cache {
		w := c.tab()
		fmt.Fprintln(w, "PROTO\tORIGINAL\tREPLY\tIN\tOUT\tBYTES\tPKTS\tAGE")
		for _, e := range s.Cache {
			fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%d\t%d\t%d\n", e.Proto, e.Original, e.Reply, orDash(e.Input), orDash(e.Output), e.Bytes, e.Packets, e.Age)
		}
		w.Flush()
	}
	return nil
}

func (c *cliCtx) showFlowExporter() error {
	s, err := c.flowStatus(false)
	if err != nil {
		return err
	}
	for _, x := range s.Exporters {
		vrf := ""
		if x.VRF != "" {
			vrf = " vrf " + x.VRF
		}
		fmt.Fprintf(c.out, "Flow Exporter %s:\n  Destination:  %s%s, UDP port %d, %s\n  Packets sent: %d, records sent: %d, send errors: %d\n",
			x.Name, x.Destination, vrf, x.Port, x.Protocol, x.Packets, x.Records, x.Errors)
		if x.LastError != "" {
			fmt.Fprintf(c.out, "  Last error:   %s\n", x.LastError)
		}
	}
	return nil
}

func (c *cliCtx) showFlowInterface() error {
	s, err := c.flowStatus(false)
	if err != nil {
		return err
	}
	for _, m := range s.Monitors {
		for _, i := range m.Interfaces {
			fmt.Fprintf(c.out, "Interface %s: monitor %s\n", i, m.Name)
		}
	}
	return nil
}

// showSNMPAccess is "show snmp view|group|community|user|context".
func (c *cliCtx) showSNMPAccess(what string) error {
	var s SNMPAccessStatus
	if err := c.get("/api/snmp/access", &s); err != nil {
		return err
	}
	acl := func(a, a6 string) string {
		var out []string
		if a != "" {
			out = append(out, a)
		}
		if a6 != "" {
			out = append(out, "ipv6 "+a6)
		}
		return orDash(strings.Join(out, ", "))
	}
	w := c.tab()
	defer w.Flush()
	switch what {
	case "view":
		fmt.Fprintln(w, "VIEW\tSUBTREE\tTYPE\tOID")
		for _, v := range s.Views {
			fmt.Fprintf(w, "%s\t%s\t%s\t%s\n", v.Name, v.OID, map[bool]string{false: "included", true: "excluded"}[v.Excluded], v.Numeric)
		}
		for _, n := range s.Missing {
			fmt.Fprintf(w, "%s\t-\tnot configured: it shows nothing\t-\n", n)
		}
	case "group":
		fmt.Fprintln(w, "GROUP\tLEVEL\tCONTEXT\tREAD\tWRITE\tNOTIFY\tACCESS")
		for _, g := range s.Groups {
			ctx := orDash(g.Context)
			if g.Prefix {
				ctx += "*"
			}
			fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\t%s\n", g.Name, g.Level, ctx, orStr(g.Read, "(everything)"), orStr(g.Write, "(nothing)"),
				orStr(g.Notify, "(everything)"), acl(g.ACL, g.ACL6))
		}
	case "community":
		fmt.Fprintln(w, "COMMUNITY\tMODE\tVIEW\tCONTEXT\tACCESS")
		for _, m := range s.Communities {
			fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\n", m.Community, map[bool]string{false: "ro", true: "rw"}[m.Write], orStr(m.View, "(everything)"), orDash(m.Context), acl(m.ACL, m.ACL6))
		}
	case "user":
		fmt.Fprintln(w, "USER\tGROUP\tAUTHENTICATION\tPRIVACY")
		for _, u := range s.Users {
			fmt.Fprintf(w, "%s\t%s\t%s\t%s\n", u.Name, u.Group, orStr(u.Auth, "none"), orStr(u.Priv, "none"))
		}
	case "context":
		fmt.Fprintln(w, "CONTEXT\tVRF")
		for _, x := range s.Contexts {
			fmt.Fprintf(w, "%s\t%s\n", x.Name, orStr(x.VRF, "(none: only the system group)"))
		}
	}
	return nil
}
