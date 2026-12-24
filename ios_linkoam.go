package main

// IOS XE grammar and the exec commands of link OAM (linkoam.go):
//
//	interface eth1
//	 ethernet oam
//	 ethernet oam mode active|passive
//	 ethernet oam max-rate N | min-rate SECONDS | timeout SECONDS
//	 no ethernet oam link-monitor on
//	 ethernet oam link-monitor frame|frame-period|frame-seconds|receive-crc window N
//	 ethernet oam link-monitor KIND threshold low N | high N|none
//	 ethernet oam link-monitor high-threshold action error-disable-interface
//	 ethernet oam remote-failure critical-event|dying-gasp|link-fault action error-disable-interface
//	 ethernet oam remote-loopback supported | timeout SECONDS

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
)

func linkOAMGrammar() *cliNode {
	set := func(f func(p *LinkOAMPort, t []string)) func(b *iosB, t []string) error {
		return func(b *iosB, t []string) error {
			if b.c.LinkOAM == nil {
				b.c.LinkOAM = &LinkOAMConfig{}
			}
			p := b.c.LinkOAM.port(b.iface)
			if p == nil {
				b.c.LinkOAM.Ports = append(b.c.LinkOAM.Ports, LinkOAMPort{Interface: b.iface})
				p = b.c.LinkOAM.port(b.iface)
			}
			f(p, t)
			return nil
		}
	}
	num := func(rng, help string, f func(p *LinkOAMPort, n int)) *cliNode {
		return param(rng, help).set(set(func(p *LinkOAMPort, t []string) { f(p, atoi(t[len(t)-1])) }))
	}
	disable := func(f func(p *LinkOAMPort, t []string), key int) *cliNode {
		return kw("action", "What to do then", kw("error-disable-interface", "Shut the port down (errdisable)").set(set(f)).key(key))
	}

	monitor := []*cliNode{
		kw("on", "Watch the errors of the port (default)").negatable().set(set(func(p *LinkOAMPort, t []string) { p.NoMonitor = t[0] == "no" })),
		kw("high-threshold", "When a high threshold is reached", disable(func(p *LinkOAMPort, _ []string) { p.HighDisable = true }, 6)),
	}
	for i, m := range lkMonitors {
		monitor = append(monitor, kw(m.name, m.help,
			kw("window", "How long to count", num(fmt.Sprintf("<%d-%d>", m.minWin, m.maxWin), m.windowHelp, func(p *LinkOAMPort, n int) { p.monitor(i).Window = n })),
			kw("threshold", "How many are too many",
				kw("low", "Log an event, and tell the other end", num("<1-65535>", fmt.Sprintf("Number (default %d)", m.defLow), func(p *LinkOAMPort, n int) { p.monitor(i).Low = n })),
				kw("high", "Take the action of high-threshold",
					kw("none", "Never (default)").set(set(func(p *LinkOAMPort, _ []string) { p.monitor(i).High = 0 })).key(6),
					num("<1-65535>", "Number", func(p *LinkOAMPort, n int) { p.monitor(i).High = n }).key(6)))))
	}
	var failures []*cliNode
	for _, f := range lkFaults {
		failures = append(failures, kw(f.name, f.help, disable(func(p *LinkOAMPort, t []string) {
			if !slices.Contains(p.RemoteDisable, t[3]) {
				p.RemoteDisable = append(p.RemoteDisable, t[3])
			}
		}, 6)))
	}
	return kw("oam", "Link OAM (IEEE 802.3ah)",
		kw("mode", "Who begins",
			kw("active", "This end does (default)").set(set(func(p *LinkOAMPort, _ []string) { p.Passive = false })).key(3),
			kw("passive", "The other end does; this one only answers").set(set(func(p *LinkOAMPort, _ []string) { p.Passive = true })).key(3)),
		kw("max-rate", "At most so many OAMPDUs", num("<1-10>", "A second (default 10)", func(p *LinkOAMPort, n int) { p.MaxRate = n })),
		kw("min-rate", "At least one OAMPDU in so many seconds", num("<1-10>", "Seconds (default 1)", func(p *LinkOAMPort, n int) { p.MinRate = n })),
		kw("timeout", "Silence that ends the session", num("<2-30>", "Seconds (default 5)", func(p *LinkOAMPort, n int) { p.Timeout = n })),
		kw("link-monitor", "Watch the errors of the port", monitor...),
		kw("remote-failure", "When the other end reports a failure", failures...),
		kw("remote-loopback", "Send everything back when the other end asks for it, or ask it to do so",
			kw("supported", "Allow it").set(set(func(p *LinkOAMPort, _ []string) { p.Loopback = true })).key(4),
			kw("timeout", "How long to wait for the other end to begin", num("<1-10>", "Seconds (default 2)", func(p *LinkOAMPort, n int) { p.LoopbackTimeout = n }))),
	).set(set(func(p *LinkOAMPort, _ []string) { p.Enabled = true })).key(2)
}

func linkOAMLines(c *LinkOAMConfig, add func(ref, line string)) {
	if c == nil {
		return
	}
	for i := range c.Ports {
		p := &c.Ports[i]
		line := func(on bool, f string, a ...any) {
			if on {
				add(p.Interface, strings.TrimSpace("ethernet oam "+fmt.Sprintf(f, a...)))
			}
		}
		line(p.Enabled, "")
		line(p.Passive, "mode passive")
		line(p.MaxRate != 0, "max-rate %d", p.MaxRate)
		line(p.MinRate != 0, "min-rate %d", p.MinRate)
		line(p.Timeout != 0, "timeout %d", p.Timeout)
		if p.NoMonitor {
			add(p.Interface, "no ethernet oam link-monitor on")
		}
		for j, m := range lkMonitors {
			w := p.monitor(j)
			line(w.Window != 0, "link-monitor %s window %d", m.name, w.Window)
			line(w.Low != 0, "link-monitor %s threshold low %d", m.name, w.Low)
			line(w.High != 0, "link-monitor %s threshold high %d", m.name, w.High)
		}
		line(p.HighDisable, "link-monitor high-threshold action error-disable-interface")
		for _, k := range p.RemoteDisable {
			line(true, "remote-failure %s action error-disable-interface", k)
		}
		line(p.Loopback, "remote-loopback supported")
		line(p.LoopbackTimeout != 0, "remote-loopback timeout %d", p.LoopbackTimeout)
	}
}

// ---------------------------------------------------------------- exec commands

// linkOAMExecNode is the exec command "ethernet".
func linkOAMExecNode() *cliNode {
	post := func(c *cliCtx, q linkOAMLoopReq) (res LinkOAMTest, err error) {
		b, err := json.Marshal(q)
		if err == nil {
			err = c.postJSON("/api/link-oam/loopback", string(b), &res)
		}
		return res, err
	}
	test := func(c *cliCtx, a []string) error {
		q := linkOAMLoopReq{Interface: a[0], Action: "test"}
		if len(a) > 1 {
			q.Count = atoi(a[1])
		}
		if len(a) > 2 {
			q.Size = atoi(a[2])
		}
		res, err := post(c, q)
		if err != nil {
			return err
		}
		fmt.Fprintf(c.out, "%d frames sent, %d came back (%d percent), %d damaged\n", res.Sent, res.Received, 100*res.Received/max(res.Sent, 1), res.Bad)
		return nil
	}
	return kw("ethernet", "Ethernet operations, administration and maintenance", erpsExecNode(),
		kw("oam", "Link OAM (IEEE 802.3ah)", kw("remote-loopback", "Let the other end of a link send everything back",
			kw("start", "Begin. The link carries no traffic until \"stop\"", kw("interface", "On a port", interfaceParam("Interface name").do(func(c *cliCtx, a []string) error {
				ans, ok := c.ask("This link carries no traffic while it is in loopback. Do you want to start remote loopback? [confirm]")
				fmt.Fprintln(c.out)
				if c.readLine != nil && (!ok || ans != "" && !strings.HasPrefix(ans, "y")) {
					return nil
				}
				_, err := post(c, linkOAMLoopReq{Interface: a[0], Action: "start"})
				return err
			}))),
			kw("stop", "End it", kw("interface", "On a port", interfaceParam("Interface name").do(func(c *cliCtx, a []string) error {
				_, err := post(c, linkOAMLoopReq{Interface: a[0], Action: "stop"})
				return err
			}))),
			kw("test", "Send frames, and count those that come back", kw("interface", "On a port in loopback", interfaceParam("Interface name",
				kw("count", "How many", param("<1-10000>", "Frames (default 100)", kw("size", "How large", param("<60-1514>", "Octets (default 64)").do(test))).do(test))).do(test))))))
}

func linkOAMClearNode() *cliNode {
	return kw("oam", "Link OAM", kw("statistics", "Counters and events",
		kw("interface", "Of one port", interfaceParam("Interface name").do(func(c *cliCtx, a []string) error {
			return c.post("/api/link-oam/clear?interface=" + a[0])
		}))).do(func(c *cliCtx, _ []string) error { return c.post("/api/link-oam/clear") }))
}

func linkOAMShowNode() *cliNode {
	show := func(f func(c *cliCtx, p *LinkOAMPortStatus)) func(c *cliCtx, a []string) error {
		return func(c *cliCtx, a []string) error {
			var st LinkOAMStatus
			if err := c.get("/api/link-oam", &st); err != nil {
				return err
			}
			n := 0
			for i := range st.Ports {
				if p := &st.Ports[i]; len(a) == 0 || a[0] == p.Interface {
					if n++; n > 1 {
						fmt.Fprintln(c.out)
					}
					fmt.Fprintln(c.out, p.Interface)
					if p.Note != "" {
						fmt.Fprintf(c.out, "%% %s\n", p.Note)
					}
					f(c, p)
				}
			}
			if n == 0 {
				fmt.Fprintln(c.out, "% Link OAM runs on no such port (configure: ethernet oam on an interface)")
			}
			return nil
		}
	}
	node := func(name, help string, f func(c *cliCtx, p *LinkOAMPortStatus)) *cliNode {
		return kw(name, help, kw("interface", "One port", interfaceParam("Interface name").do(show(f)))).do(show(f))
	}
	return kw("oam", "Link OAM (IEEE 802.3ah)",
		node("discovery", "The two ends of the link", (*cliCtx).linkOAMDiscovery),
		node("statistics", "Counters and events", (*cliCtx).linkOAMStatistics),
		node("status", "Settings", (*cliCtx).linkOAMSettings),
		kw("summary", "One line per session").do(func(c *cliCtx, _ []string) error {
			var st LinkOAMStatus
			if err := c.get("/api/link-oam", &st); err != nil {
				return err
			}
			fmt.Fprint(c.out, "Capability codes:    L - Link Monitor,  R - Remote Loopback\n                     U - Unidirection, V - Variable Retrieval\n\n")
			w := c.tab()
			fmt.Fprintln(w, "Local Interface\tMAC Address\tOUI\tMode\tCapability\tState")
			for _, p := range st.Ports {
				if p.Remote == nil {
					fmt.Fprintf(w, "%s\t-\t-\t-\t-\t%s\n", p.Interface, p.State)
					continue
				}
				caps := ""
				for _, x := range []struct {
					on bool
					l  string
				}{{p.Remote.Events, "L"}, {p.Remote.Loopback, "R"}, {p.Remote.Unidir, "U"}, {p.Remote.Vars, "V"}} {
					if x.on {
						caps += " " + x.l
					}
				}
				fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\n", p.Interface, ciscoMAC(p.Remote.MAC), p.Remote.OUI, p.Remote.Mode, strings.TrimSpace(caps), p.State)
			}
			return w.Flush()
		}))
}

func (c *cliCtx) linkOAMDiscovery(p *LinkOAMPortStatus) {
	yes := map[bool]string{true: "supported", false: "not supported"}
	end := func(e *LinkOAMEnd) {
		fmt.Fprintf(c.out, "  MAC address:        %s\n  Vendor (OUI):       %s\n", ciscoMAC(e.MAC), e.OUI)
		fmt.Fprintf(c.out, "  Mode:               %s\n  Unidirection:       %s\n  Link monitor:       %s\n  Remote loopback:    %s\n  MIB retrieval:      %s\n  Mtu size:           %d\n",
			e.Mode, yes[e.Unidir], yes[e.Events], yes[e.Loopback], yes[e.Vars], e.MaxPDU)
	}
	fmt.Fprintf(c.out, "Local client\n------------\n  Link:               %s\n  PDU revision:       %d\n", map[bool]string{true: "up", false: "down"}[p.State != string(lkDown)], p.Local.Revision)
	end(&p.Local)
	fmt.Fprintf(c.out, "  Loopback status:    %s\n", map[string]string{"none": "no loopback", "local": "this port sends back what it receives", "remote": "the other end sends back what it receives"}[p.Loopback])
	if p.LoopNote != "" {
		fmt.Fprintf(c.out, "  Last change:        %s\n", p.LoopNote)
	}
	fmt.Fprintln(c.out, "\nRemote client\n-------------")
	if p.Remote == nil {
		fmt.Fprintln(c.out, "  nobody was heard")
		return
	}
	end(p.Remote)
	fmt.Fprintf(c.out, "  Last heard:         %d ms ago\n", p.Heard)
	if len(p.Failures) > 0 {
		fmt.Fprintf(c.out, "  Reports:            %s\n", strings.Join(p.Failures, ", "))
	}
	fmt.Fprintf(c.out, "  Session:            %s (%s)\n", map[bool]string{true: "up", false: "down"}[p.Up], p.State)
}

func (c *cliCtx) linkOAMStatistics(p *LinkOAMPortStatus) {
	x := &p.Counters
	fmt.Fprintf(c.out, "Counters:\n---------\n")
	for _, l := range []struct {
		what string
		n    uint64
	}{{"Information OAMPDU Tx", x.TxInfo}, {"Information OAMPDU Rx", x.RxInfo}, {"Event Notification OAMPDU Tx", x.TxEvent}, {"Event Notification OAMPDU Rx", x.RxEvent},
		{"Loopback Control OAMPDU Tx", x.TxLoop}, {"Loopback Control OAMPDU Rx", x.RxLoop}, {"Unsupported OAMPDU Rx", x.RxOther}, {"Malformed OAMPDU Rx", x.Malformed},
		{"Own OAMPDU Rx (the link is looped)", x.Looped}, {"OAMPDU Rx dropped (rate, or a second device)", x.Dropped}, {"Sessions", x.Sessions},
		{"Frames sent in loopback", x.LoopFrames}, {"Frames dropped in loopback", x.LoopDropped}} {
		fmt.Fprintf(c.out, "  %-45s: %d\n", l.what, l.n)
	}
	fmt.Fprintln(c.out, "\nEvents:\n-------")
	for _, e := range p.Events {
		fmt.Fprintf(c.out, "  %s  %-6s  %s\n", e.Time, map[bool]string{true: "remote", false: "local"}[e.Remote], e.Text)
	}
	if len(p.Events) == 0 {
		fmt.Fprintln(c.out, "  none")
	}
}

func (c *cliCtx) linkOAMSettings(p *LinkOAMPortStatus) {
	fmt.Fprintf(c.out, "General\n-------\n  Mode:                  %s\n  PDU max rate:          %d packets per second\n  PDU min rate:          1 packet per %d second(s)\n  Link timeout:          %d seconds\n",
		p.Mode, p.MaxRate, p.MinRate, p.Timeout)
	if len(p.Monitors) == 0 {
		fmt.Fprintln(c.out, "\nLink Monitoring\n---------------\n  off")
		return
	}
	fmt.Fprintln(c.out, "\nLink Monitoring\n---------------")
	w := c.tab()
	fmt.Fprintln(w, "  Errors\tWindow\tLow\tHigh\tEvents")
	for _, m := range p.Monitors {
		high := "none"
		if m.High != 0 {
			high = fmt.Sprint(m.High)
		}
		fmt.Fprintf(w, "  %s\t%d x %s\t%d\t%s\t%d\n", m.Kind, m.Window, m.Unit, m.Low, high, m.Events)
	}
	w.Flush()
}
