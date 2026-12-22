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
	if len(s.Listeners) > 0 {
		fmt.Fprintf(c.out, "Answering in: %s\n", svcListenText(s.Listeners))
	}
	fmt.Fprintf(c.out, "%d SNMP packets input\n    %d Bad SNMP version errors\n    %d Unknown community name\n    %d Encoding errors\n    %d Silently dropped\n",
		k.InPkts, k.BadVersions, k.BadCommunityNames, k.ParseErrs, k.SilentDrops)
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
