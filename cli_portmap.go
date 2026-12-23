package main

// "show ip nat port-mapping [statistics]" and "clear ip nat port-mapping".

import (
	"fmt"
	"net/url"
	"strings"
)

func portMapShowNode() *cliNode {
	return kw("port-mapping", "Ports that inside hosts opened with UPnP, NAT-PMP or PCP",
		kw("statistics", "Settings, interfaces and counters").do(func(c *cliCtx, _ []string) error { return c.showPortMap(true) }),
	).do(func(c *cliCtx, _ []string) error { return c.showPortMap(false) })
}

func portMapClearNode() *cliNode {
	run := func(q url.Values) func(c *cliCtx, a []string) error {
		return func(c *cliCtx, _ []string) error { return c.clearPortMap(q) }
	}
	proto := func(p string) *cliNode {
		return kw(p, "Mappings of a "+strings.ToUpper(p)+" port",
			param("<1-65535>", "Outside port").do(func(c *cliCtx, a []string) error {
				return c.clearPortMap(url.Values{"proto": {p}, "port": {a[len(a)-1]}})
			}))
	}
	return kw("port-mapping", "Close ports that inside hosts opened, and their connections",
		param("*", "Every mapping").do(run(url.Values{"all": {"1"}})),
		kw("host", "Mappings of one host", param("ADDRESS", "Inside IPv4 or IPv6 address").do(func(c *cliCtx, a []string) error {
			return c.clearPortMap(url.Values{"host": {a[len(a)-1]}})
		})),
		proto("tcp"), proto("udp"),
		kw("vrf", "Mappings of one VRF", param("WORD", "VRF name, or default").do(func(c *cliCtx, a []string) error {
			return c.clearPortMap(url.Values{"vrf": {a[len(a)-1]}})
		})))
}

func (c *cliCtx) clearPortMap(q url.Values) error {
	var r ctClearResult
	if err := c.natPost(withQuery("/api/nat/port-mapping/clear", q), &r); err != nil {
		return err
	}
	fmt.Fprintf(c.out, "%d port mappings cleared\n", r.Deleted)
	return nil
}

func (c *cliCtx) showPortMap(stats bool) error {
	var st PortMapStatus
	if err := c.get("/api/nat/port-mapping", &st); err != nil {
		return err
	}
	if !st.Enabled {
		fmt.Fprintln(c.out, "Port mapping is not enabled")
		return nil
	}
	if stats {
		c.printPortMapStats(st)
		return nil
	}
	for _, o := range st.Outside {
		if o.Reason != "" {
			fmt.Fprintf(c.out, "%% %s: %s\n", vrfLabel(o.VRF), o.Reason)
		}
	}
	const f = "%-4s %-22s %-27s %-8s %-9s %s\n"
	fmt.Fprintf(c.out, f, "Pro", "Outside", "Inside", "By", "Expires", "Description")
	now := c.now()
	for _, m := range st.Mappings {
		out := orStr(m.Outside, "-")
		if strings.Contains(m.Outside, ":") { // an opened IPv6 port: from whom
			out = orStr(m.Remote, "any")
		} else {
			out = fmt.Sprintf("%s:%d", out, m.OutsidePort)
		}
		in := fmt.Sprintf("%s:%d", m.Host, m.Port)
		if strings.Contains(m.Host, ":") {
			in = fmt.Sprintf("[%s]:%d", m.Host, m.Port)
		}
		d := m.Description
		if m.VRF != "" {
			d = strings.TrimSpace("vrf " + m.VRF + "  " + d)
		}
		fmt.Fprintf(c.out, f, m.Protocol, out, in, m.Source, fmtAge(now, m.Expires), d)
	}
	fmt.Fprintf(c.out, "\nTotal number of port mappings: %d\n", len(st.Mappings))
	return nil
}

func vrfLabel(v string) string {
	if v == "" {
		return "default table"
	}
	return "VRF " + v
}

func (c *cliCtx) printPortMapStats(st PortMapStatus) {
	w := func(f string, a ...any) { fmt.Fprintf(c.out, f+"\n", a...) }
	w("Protocols: %s", strings.Join(st.Protocols, ", "))
	w("Outside ports %d-%d, lease up to %d seconds, up to %d mappings per host and %d in total", st.FirstPort, st.LastPort, st.MaxLease, st.HostLimit, st.TotalLimit)
	w("UPnP: InternetGatewayDevice:%d on TCP port %d; IPv6 pinholes %s", st.UPnPVersion, st.UPnPPort, map[bool]string{true: "on", false: "off"}[st.Pinholes])
	if st.AccessList != "" {
		w("Access list: %s", st.AccessList)
		if st.AccessListError != "" {
			w("  permits nobody: %s", st.AccessListError)
		}
	}
	w("Inside interfaces:")
	for _, i := range st.Interfaces {
		s := "listening"
		if !i.Listening {
			s = "not listening: " + orStr(i.Reason, "starting")
		}
		if i.VRF != "" {
			s = "vrf " + i.VRF + ", " + s
		}
		w("  %-16s %s", i.Interface, s)
	}
	w("Outside:")
	for _, o := range st.Outside {
		if o.Address == "" {
			w("  %s: %s", vrfLabel(o.VRF), o.Reason)
			continue
		}
		w("  %s: %s on %s, epoch %d", vrfLabel(o.VRF), o.Address, o.Interface, o.Epoch)
		if o.Reason != "" {
			w("    %s", o.Reason)
		}
		if o.Note != "" {
			w("    %s", o.Note)
		}
	}
	x, q := st.Counters, st.Requests
	w("Mappings: %d active, %d opened, %d renewed, %d refused, %d expired, %d closed by their host", len(st.Mappings), x.Granted, x.Renewed, x.Refused, x.Expired, x.Deleted)
	w("Requests: %d NAT-PMP, %d PCP, %d UPnP searches, %d UPnP HTTP; %d event subscriptions", q.NATPMP, q.PCP, q.Searches, q.HTTP, st.Subscriptions)
	w("Dropped: %d not from a host of the interface's subnets, %d over the rate limit, %d UPnP with a wrong Host or an Origin", q.OffLink, q.Limited, q.HTTPRefused)
}
