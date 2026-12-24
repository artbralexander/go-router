package main

// The exec commands of Ethernet CFM (cfm.go): show and clear ethernet cfm, ping ethernet
// and traceroute ethernet.

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strconv"
	"strings"
)

// oamShowNode is "show ethernet", oamClearNode "clear ethernet".
func oamShowNode() *cliNode {
	return kw("ethernet", "Ethernet operations, administration and maintenance", cfmShowNode(), linkOAMShowNode(), erpsShowNode())
}

func oamClearNode() *cliNode {
	return kw("ethernet", "Ethernet operations, administration and maintenance", cfmClearNode(), linkOAMClearNode(), erpsClearNode())
}

func cfmShowNode() *cliNode {
	show := func(f func(c *cliCtx, st *CFMStatus)) func(c *cliCtx, _ []string) error {
		return func(c *cliCtx, _ []string) error {
			var st CFMStatus
			if err := c.get("/api/cfm", &st); err != nil {
				return err
			}
			if !st.Enabled {
				fmt.Fprintln(c.out, "% Ethernet CFM is not enabled (configure: ethernet cfm global)")
				return nil
			}
			if st.Note != "" {
				fmt.Fprintf(c.out, "%% Ethernet CFM does not run: %s\n", st.Note)
			}
			f(c, &st)
			return nil
		}
	}
	return kw("cfm", "Connectivity fault management",
		kw("maintenance-points", "Maintenance points",
			kw("local", "Those of this router", kw("detail", "With their state").do(show((*cliCtx).cfmLocalDetail))).do(show((*cliCtx).cfmLocal)),
			kw("remote", "Remote MEPs", kw("detail", "With their state",
				kw("mpid", "One of them", param("<1-8191>", "MEP ID").do(func(c *cliCtx, a []string) error {
					return show(func(c *cliCtx, st *CFMStatus) { c.cfmRemoteDetail(st, atoi(a[0])) })(c, nil)
				})),
			).do(show(func(c *cliCtx, st *CFMStatus) { c.cfmRemoteDetail(st, 0) }))).do(show((*cliCtx).cfmRemote))),
		kw("domain", "Maintenance domains").do(show((*cliCtx).cfmDomains)),
		kw("errors", "Continuity check errors").do(show((*cliCtx).cfmErrors)),
		kw("statistics", "Frames per maintenance point").do(show((*cliCtx).cfmStatistics)),
		kw("traceroute-cache", "What traceroutes found").do(show(func(c *cliCtx, st *CFMStatus) {
			for _, t := range st.Traces {
				c.cfmTrace(t)
			}
		})),
	)
}

func cfmClearNode() *cliNode {
	do := func(what string) func(c *cliCtx, a []string) error {
		return func(c *cliCtx, a []string) error {
			p := "/api/cfm/clear?what=" + what
			if len(a) > 0 {
				p += "&domain=" + url.QueryEscape(a[0])
			}
			return c.post(p)
		}
	}
	dom := func(what string) *cliNode {
		return kw("domain", "Only of a domain", param("WORD", "Domain name").do(do(what)))
	}
	return kw("cfm", "Connectivity fault management",
		kw("errors", "Continuity check errors", dom("errors")).do(do("errors")),
		kw("maintenance-points", "Maintenance points", kw("remote", "Forget the remote MEPs", dom("remote")).do(do("remote"))),
		kw("statistics", "Counters").do(do("statistics")),
		kw("traceroute-cache", "What traceroutes found").do(do("traceroute-cache")),
	)
}

func (c *cliCtx) cfmLocal(st *CFMStatus) {
	w := c.tab()
	fmt.Fprintln(w, "MPID\tDomain\tService\tOn\tLevel\tType\tInterface\tMAC\tCC\tDefects")
	for _, p := range st.Points {
		id, cc := strconv.Itoa(p.MPID), "no"
		if p.MPID == 0 {
			id, cc = "-", "-"
		}
		if p.CC {
			cc = p.Interval
		}
		def := strings.Join(p.Defects, ",")
		if p.Idle != "" {
			def = "idle: " + p.Idle
		} else if def == "" {
			def = "none"
		}
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%d\t%s\t%s\t%s\t%s\t%s\n", id, orStr(p.Domain, "-"), orStr(p.Service, "-"), p.On, p.Level, p.Type, p.Interface, orStr(p.MAC, "-"), cc, def)
	}
	_ = w.Flush()
}

func (c *cliCtx) cfmLocalDetail(st *CFMStatus) {
	yes := map[bool]string{true: "Yes", false: "No"}
	for _, p := range st.Points {
		if p.MPID == 0 {
			how := "Manual"
			if p.Auto {
				how = "Auto"
			}
			fmt.Fprintf(c.out, "MIP on %s, %s\n  Level: %d\n  Configured: %s\n", p.Interface, p.On, p.Level, how)
		} else {
			fmt.Fprintf(c.out, "MEP %d on %s\n  Domain: %s\n  Level: %d\n  Service: %s, %s\n  Direction: %s\n", p.MPID, p.Interface, p.Domain, p.Level, p.Service, p.On, p.Type)
		}
		if p.Idle != "" {
			fmt.Fprintf(c.out, "  Not running: %s\n\n", p.Idle)
			continue
		}
		fmt.Fprintf(c.out, "  MAC address: %s\n", p.MAC)
		if p.MPID != 0 {
			fmt.Fprintf(c.out, "  Continuity check: %s\n  Interval: %s\n  Defects: %s\n  Sends RDI: %s\n  Fault alarm: %s\n", yes[p.CC], p.Interval,
				orStr(strings.Join(p.Defects, ", "), "none"), yes[p.RDI], orStr(p.Alarm, "none"))
		}
		fmt.Fprintln(c.out)
	}
}

func cfmAge(s int) string {
	if s >= 86400 {
		return fmt.Sprintf("%dd%02dh", s/86400, s/3600%24)
	}
	return hms(s)
}

func (c *cliCtx) cfmRemote(st *CFMStatus) {
	w := c.tab()
	fmt.Fprintln(w, "MPID\tDomain\tService\tOn\tLevel\tMAC\tIfSt\tPtSt\tRDI\tInterface\tState\tAge")
	for _, p := range st.Remote {
		rdi, age := "-", "-"
		if p.RDI {
			rdi = "RDI"
		}
		if p.MAC != "" {
			age = cfmAge(p.Age)
		}
		fmt.Fprintf(w, "%d\t%s\t%s\t%s\t%d\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n", p.MPID, p.Domain, p.Service, p.On, p.Level, orStr(p.MAC, "-"), orStr(p.Iface, "-"), orStr(p.Port, "-"), rdi, p.Interface, p.State, age)
	}
	_ = w.Flush()
	fmt.Fprintf(c.out, "\nTotal remote MEPs: %d\n", len(st.Remote))
}

func (c *cliCtx) cfmRemoteDetail(st *CFMStatus, only int) {
	for _, p := range st.Remote {
		if only != 0 && p.MPID != only {
			continue
		}
		rdi := "off"
		if p.RDI {
			rdi = "on"
		}
		fmt.Fprintf(c.out, "Remote MEP %d\n  MAC address: %s\n  Domain: %s, level %d\n  Service: %s, %s\n  Seen by: MEP %d on %s\n  State: %s, for %s\n", p.MPID, orStr(p.MAC, "unknown"),
			p.Domain, p.Level, p.Service, p.On, p.LocalMPID, p.Interface, p.State, cfmAge(p.Since))
		if p.MAC != "" {
			fmt.Fprintf(c.out, "  Last continuity check: %s ago\n  Port state: %s\n  Interface state: %s\n  RDI: %s\n  Received: %d, missing: %d\n", cfmAge(p.Age), orStr(p.Port, "not sent"), orStr(p.Iface, "not sent"), rdi, p.Received, p.Lost)
			if p.Sender != "" {
				fmt.Fprintf(c.out, "  Device: %s\n", p.Sender)
			}
		}
		fmt.Fprintln(c.out)
	}
}

func (c *cliCtx) cfmDomains(st *CFMStatus) {
	for _, d := range st.Domains {
		fmt.Fprintf(c.out, "Domain %s, level %d", d.Name, d.Level)
		if d.ID != "" {
			fmt.Fprintf(c.out, ", id %s", d.ID)
		}
		fmt.Fprintln(c.out)
		w := c.tab()
		if len(d.Services) > 0 {
			fmt.Fprintln(w, "  Service\tOn\tDirection\tCC\tInterval\tLoss\tMEPs here")
		}
		for i := range d.Services {
			s := &d.Services[i]
			dir, cc, n := "Down", "no", 0
			if s.up() {
				dir = "Up"
			}
			if s.CC {
				cc = "yes"
			}
			for _, p := range st.Points {
				if p.MPID != 0 && p.Domain == d.Name && p.Service == s.Name && p.Idle == "" {
					n++
				}
			}
			fmt.Fprintf(w, "  %s\t%s\t%s\t%s\t%s\t%d\t%d\n", s.Name, s.of(), dir, cc, orStr(s.Interval, "10s"), orInt(s.Loss, 3), n)
		}
		_ = w.Flush()
	}
}

func (c *cliCtx) cfmErrors(st *CFMStatus) {
	if len(st.Errors) == 0 {
		fmt.Fprintln(c.out, "No continuity check errors")
		return
	}
	w := c.tab()
	fmt.Fprintln(w, "MPID\tDomain\tService\tLevel\tMAC\tInterface\tLocal MPID\tAge\tReason")
	for _, e := range st.Errors {
		why := e.Reason
		if e.Detail != "" {
			why += " (" + e.Detail + ")"
		}
		fmt.Fprintf(w, "%d\t%s\t%s\t%d\t%s\t%s\t%d\t%s\t%s\n", e.MPID, e.Domain, e.Service, e.Level, orStr(e.MAC, "-"), e.Interface, e.LocalMPID, cfmAge(e.Age), why)
	}
	_ = w.Flush()
}

func (c *cliCtx) cfmStatistics(st *CFMStatus) {
	w := c.tab()
	fmt.Fprintln(w, "MPID\tDomain\tService\tInterface\tCCM sent\tCCM rcvd\tCCM wrong\tLBR\tLTR\tDMR\tSLR\tRefused\tLimited")
	for _, p := range st.Points {
		if p.Idle != "" {
			continue
		}
		id := "MIP"
		if p.MPID != 0 {
			id = strconv.Itoa(p.MPID)
		}
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%d\t%d\t%d\t%d\t%d\t%d\t%d\t%d\t%d\n", id, orStr(p.Domain, "-"), orStr(p.Service, "-"), p.Interface, p.CCMTx, p.CCMRx, p.CCMBad, p.LBRTx, p.LTRTx, p.DMRTx, p.SLRTx, p.Refused, p.Limited)
	}
	_ = w.Flush()
	fmt.Fprintf(c.out, "\nUnreadable frames: %d\n", st.Bad)
}

func (c *cliCtx) cfmTrace(t CFMTrace) {
	to := t.Target
	if t.MPID != 0 {
		to = fmt.Sprintf("MEP %d, %s", t.MPID, t.Target)
	}
	fmt.Fprintf(c.out, "Traceroute to %s, domain %s, level %d, service %s, %s, ttl %d, %s ago\n", to, t.Domain, t.Level, t.Service, t.On, t.TTL, cfmAge(t.Age))
	w := c.tab()
	fmt.Fprintln(w, "Hop\tHost\tMAC\tIngress\tIngr Action\tEgress\tEgr Action\tRelay\tForwarded")
	for _, h := range t.Hops {
		fwd := "Not FWD"
		if h.Forwarded {
			fwd = "FWD"
		}
		fmt.Fprintf(w, "%d\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n", h.Hop, orStr(h.Host, "-"), h.MAC, orStr(h.Ingress, "-"), orStr(h.InAction, "-"), orStr(h.Egress, "-"), orStr(h.OutAction, "-"), h.Relay, fwd)
	}
	_ = w.Flush()
	if !t.Reached {
		fmt.Fprintln(c.out, "The target did not answer")
	}
	fmt.Fprintln(c.out)
}

// ---------------------------------------------------------------- ping, traceroute

var cfmPingOpts = []diagOpt{
	{"source", "MEP the frames come from (default: the one with the lowest ID)", param("<1-8191>", "MEP ID")},
	{"repeat", "Number of messages", param("<1-100000>", "Repeat count (default 5)")},
	{"size", "Octets of data", param("<0-8192>", "Octets (default 0)")},
	{"timeout", "Time to wait for each answer", param("<0-60>", "Seconds (default 5)")},
	{"interval", "Time between messages", param("<0-3600000>", "Milliseconds")},
}

var cfmTraceOpts = []diagOpt{
	{"source", "MEP the message comes from (default: the one with the lowest ID)", param("<1-8191>", "MEP ID")},
	{"ttl", "Bridges it passes at most", param("<1-255>", "TTL (default 64)")},
	{"timeout", "Time to wait for answers", param("<0-60>", "Seconds (default 5)")},
}

// cfmAskNode builds "ethernet TARGET domain NAME ON [options]" for ping and traceroute.
func cfmAskNode(word string, opts []diagOpt, all bool, run func(c *cliCtx, q cfmAskReq) error) *cliNode {
	h := func(c *cliCtx, _ []string) error {
		_, canon, _, err := parseCanon(cliTree(), c.line, false)
		if err != nil {
			return err
		}
		q, err := cfmAskOf(canon[slices.Index(canon, word)+2:])
		if err != nil {
			return err
		}
		return run(c, q)
	}
	tail := func(n *cliNode) *cliNode { return n.with(diagOptions(len(opts), opts, h)...).do(h) }
	domain := func() *cliNode {
		return kw("domain", "Maintenance domain", param("WORD", "Domain name",
			kw("vlan", "The service on a VLAN", tail(param("<1-4094>", "VLAN ID"))),
			tail(kw("port", "The service on a port")),
			kw("service", "A service by its name", cfmServiceNames(func(n *cliNode, _ int) *cliNode { return tail(n) })...)))
	}
	n := kw("ethernet", "Ethernet "+map[string]string{"ping": "loopback", "traceroute": "linktrace"}[word]+" (CFM)",
		kw("mpid", "A remote MEP that sends continuity checks", param("<1-8191>", "MEP ID", domain())),
		param("H.H.H", "MAC address of a maintenance point", domain()))
	if all {
		n.with(kw("multicast", "Every MEP of the service", domain()))
	}
	return n
}

// cfmAskOf reads the canonical words behind "ethernet".
func cfmAskOf(w []string) (q cfmAskReq, err error) {
	switch w[0] {
	case "mpid":
		q.MPID, w = atoi(w[1]), w[2:]
	case "multicast":
		w = w[1:]
	default:
		q.MAC, w = w[0], w[1:]
	}
	q.Domain, w = w[1], w[2:]
	switch w[0] {
	case "vlan":
		q.VLAN, w = atoi(w[1]), w[2:]
	case "port":
		q.Port, w = true, w[1:]
	default: // service
		n := cfmServiceWords(w[1])
		q.Service, w = strings.Join(w[1:1+n], " "), w[1+n:]
	}
	timeout := -1
	err = diagOptValues(w, nil, map[string]*int{"source": &q.Source, "repeat": &q.Repeat, "size": &q.Size, "timeout": &timeout, "interval": &q.Interval, "ttl": &q.TTL}, nil)
	if timeout >= 0 {
		q.Timeout = &timeout
	}
	return q, err
}

func cfmPingNode() *cliNode {
	return cfmAskNode("ping", cfmPingOpts, true, func(c *cliCtx, q cfmAskReq) error {
		col := 0
		err := c.diagCall("/api/cfm/ping", q, func(b []byte) error {
			var ev cfmPingEvent
			if err := json.Unmarshal(b, &ev); err != nil {
				return err
			}
			switch ev.Type {
			case "start":
				fmt.Fprintf(c.out, "Type escape sequence to abort.\nSending %d Ethernet CFM loopback messages to %s, from %s:\n", ev.Sent, ev.MAC, ev.Source)
			case "probe":
				if col == 70 {
					fmt.Fprintln(c.out)
					col = 0
				}
				fmt.Fprint(c.out, ev.Code)
				col++
			case "error":
				return errors.New(ev.Error)
			case "done":
				fmt.Fprintf(c.out, "\n%s\n", pingSummary(ev.pingEvent))
				if len(ev.Who) > 1 || q.MPID == 0 && q.MAC == "" && len(ev.Who) > 0 {
					fmt.Fprintf(c.out, "Answered: %s\n", strings.Join(ev.Who, ", "))
				}
			}
			return nil
		})
		if errors.Is(err, errDiagAborted) {
			fmt.Fprintln(c.out)
			return nil
		}
		return err
	})
}

func cfmTraceNode() *cliNode {
	return cfmAskNode("traceroute", cfmTraceOpts, false, func(c *cliCtx, q cfmAskReq) error {
		fmt.Fprintln(c.out, "Type escape sequence to abort.")
		err := c.diagCall("/api/cfm/traceroute", q, func(b []byte) error {
			var t CFMTrace
			if err := json.Unmarshal(b, &t); err != nil {
				return err
			}
			c.cfmTrace(t)
			return nil
		})
		if errors.Is(err, errDiagAborted) {
			return nil
		}
		return err
	})
}
