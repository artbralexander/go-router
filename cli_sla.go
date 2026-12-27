package main

// show ip sla statistics details|aggregated, history, configuration,
// reaction-configuration, reaction-trigger, responder

import (
	"fmt"
	"strconv"
	"strings"
)

// slaNumber is an operation number as the last word of a show command.
func slaNumber(show func(c *cliCtx, id int) error, more ...*cliNode) *cliNode {
	return param("<1-2147483647>", "Operation number", more...).do(func(c *cliCtx, a []string) error { return show(c, atoi(a[0])) })
}

func slaShowNodes() []*cliNode {
	node := func(word, help string, show func(c *cliCtx, id int) error) *cliNode {
		return kw(word, help, slaNumber(show)).do(func(c *cliCtx, _ []string) error { return show(c, 0) })
	}
	return append(twampShowNodes(), []*cliNode{
		node("history", "Kept results (history lives-kept)", (*cliCtx).showIPSLAHistory),
		node("configuration", "Configuration of the operations, defaults included", (*cliCtx).showIPSLAConfig),
		node("reaction-configuration", "Reactions and their state", (*cliCtx).showIPSLAReactions),
		node("reaction-trigger", "Operations that others start", (*cliCtx).showIPSLATriggers),
		kw("responder", "The IP SLA responder").do(func(c *cliCtx, _ []string) error { return c.showIPSLAResponder() }),
	}...)
}

// slaMs prints microseconds as milliseconds.
func slaMs(us int64) string {
	if us%1000 == 0 || us >= 1000000 {
		return strconv.FormatInt(us/1000, 10)
	}
	return strconv.FormatFloat(float64(us)/1000, 'f', 3, 64)
}

func slaMinAvgMax(a SLAAgg) string {
	return slaMs(a.Min) + "/" + slaMs(a.avg()) + "/" + slaMs(a.Max)
}

func (c *cliCtx) slaJitterText(j *SLAJitter, details bool) {
	if j == nil {
		return
	}
	p := func(f string, a ...any) { fmt.Fprintf(c.out, f+"\n", a...) }
	p("RTT Values:")
	p("        Number Of RTT: %d               RTT Min/Avg/Max: %s milliseconds", j.RTT.N, slaMinAvgMax(j.RTT))
	if j.OneWaySD.N > 0 {
		p("Latency one-way time:")
		p("        Source to Destination Latency one way Min/Avg/Max: %s milliseconds", slaMinAvgMax(j.OneWaySD))
		p("        Destination to Source Latency one way Min/Avg/Max: %s milliseconds", slaMinAvgMax(j.OneWayDS))
	} else if details && j.PosSD.N+j.NegSD.N > 0 {
		p("Latency one-way time: not available (both clocks must be synchronised, and tell so)")
	}
	switch {
	case j.PosSD.N+j.NegSD.N+j.PosDS.N+j.NegDS.N > 0:
		p("Jitter Time:")
		both := func(a, b SLAAgg) SLAAgg { a.merge(b); return a }
		p("        Source to Destination Jitter Min/Avg/Max: %s milliseconds", slaMinAvgMax(both(j.PosSD, j.NegSD)))
		p("        Destination to Source Jitter Min/Avg/Max: %s milliseconds", slaMinAvgMax(both(j.PosDS, j.NegDS)))
		if details {
			for _, x := range []struct {
				name string
				a    SLAAgg
			}{{"MinPositiveSD/Avg/Max", j.PosSD}, {"MinNegativeSD/Avg/Max", j.NegSD}, {"MinPositiveDS/Avg/Max", j.PosDS}, {"MinNegativeDS/Avg/Max", j.NegDS}} {
				p("        %s: %s (%d values)", x.name, slaMinAvgMax(x.a), x.a.N)
			}
		}
		if j.Resolution >= 1000 {
			p("        (the destination's time stamps are whole milliseconds)")
		}
	case j.RTJitter.N > 0:
		p("Jitter Time:")
		p("        Round trip Jitter Min/Avg/Max: %s milliseconds (the directions cannot be told apart)", slaMinAvgMax(j.RTJitter))
	}
	p("Packet Loss Values:")
	p("        Sent: %d       Received: %d       Late: %d", j.Sent, j.Received, j.Late)
	p("        Loss Source to Destination: %d       Loss Destination to Source: %d       Direction unknown: %d", j.LossSD, j.LossDS, j.MIA)
	p("        Out Of Sequence: %d there, %d back       Longest run of lost packets: %d", j.SeqSD, j.SeqDS, j.MaxBurst)
	if j.MOS.N > 0 {
		p("Voice Score Values:")
		p("        Calculated Planning Impairment Factor (ICPIF): %d", j.ICPIF.avg())
		p("        MOS score: %.2f", float64(j.MOS.avg())/100)
	}
}

func (c *cliCtx) slaPathText(path []SLAHop) {
	if len(path) == 0 {
		return
	}
	fmt.Fprintln(c.out, "Path:")
	for _, h := range path {
		if h.Addr == "" {
			fmt.Fprintf(c.out, "        Hop %d: no answer\n", h.TTL)
		} else {
			fmt.Fprintf(c.out, "        Hop %d: %s  %s ms\n", h.TTL, h.Addr, slaMs(h.RTT))
		}
	}
}

func (c *cliCtx) showIPSLAAggregated(only int) error {
	var st []SLAAggregated
	if err := c.get("/api/ip-sla/aggregated", &st); err != nil {
		return err
	}
	fmt.Fprint(c.out, "IPSLAs aggregated statistics\n\n")
	for _, s := range st {
		if only != 0 && s.ID != only {
			continue
		}
		fmt.Fprintf(c.out, "IPSLA operation id: %d (%s %s)\n", s.ID, s.Type, s.Target)
		for _, h := range s.Hours {
			fmt.Fprintf(c.out, "Start Time Index: %s\n", h.Start.Local().Format("15:04:05 MST Mon Jan 2 2006"))
			fmt.Fprintf(c.out, "Number of successful operations: %d (over the threshold: %d)\n", h.Successes, h.OverThreshold)
			fmt.Fprintf(c.out, "Number of failed operations: %d (timeout %d, no connection %d, other %d)\n",
				h.Operations-h.Successes, h.Timeouts, h.NoConnection, h.Errors)
			if h.Jitter != nil {
				c.slaJitterText(h.Jitter, true)
				c.slaLossText(s.Type, h.Jitter)
			} else if h.RTT.N > 0 {
				fmt.Fprintf(c.out, "RTT Min/Avg/Max: %s milliseconds\n", slaMinAvgMax(h.RTT))
			}
		}
		fmt.Fprintln(c.out)
	}
	return nil
}

func (c *cliCtx) showIPSLAHistory(only int) error {
	var st []SLAHistory
	if err := c.get("/api/ip-sla/history", &st); err != nil {
		return err
	}
	tw := c.tab()
	fmt.Fprintln(tw, "ID\tStart\tRTT(ms)\tReturn Code\tDetail")
	for _, s := range st {
		if only != 0 && s.ID != only {
			continue
		}
		for _, e := range s.Entries {
			rtt := "-"
			if e.Code == slaOK || e.Code == slaOverThreshold {
				rtt = slaMs(e.RTT)
			}
			d := e.Detail
			if len(e.Path) > 0 {
				var hops []string
				for _, h := range e.Path {
					hops = append(hops, orStr(h.Addr, "*"))
				}
				d = strings.TrimSpace("path " + strings.Join(hops, " ") + " " + d)
			}
			fmt.Fprintf(tw, "%d\t%s\t%s\t%s\t%s\n", s.ID, e.Start.Local().Format("2006-01-02 15:04:05"), rtt, e.Code, d)
		}
	}
	return tw.Flush()
}

func (c *cliCtx) showIPSLAConfig(only int) error {
	cfg, err := c.runningConfig()
	if err != nil {
		return err
	}
	if cfg.SLAKeyChain != "" {
		fmt.Fprintf(c.out, "Key chain of the control protocol: %s\n", cfg.SLAKeyChain)
	}
	for _, s := range cfg.IPSLA {
		if only != 0 && s.ID != only {
			continue
		}
		p := func(k string, v any) { fmt.Fprintf(c.out, "%s: %v\n", k, v) }
		p("Entry number", s.ID)
		p("Tag", s.Tag)
		p("Type of operation to perform", s.Type)
		dst := s.Target
		if s.Type == "twamp" {
			dst += " control port " + strconv.Itoa(orInt(s.Port, twampPort))
		} else if s.Port != 0 {
			dst += " port " + strconv.Itoa(s.Port)
		}
		if e := s.Ethernet; e != nil {
			p("Target", s.target())
			p("Frame size (octets)", orInt(e.Size, slaEthFrame))
			p("Clocks synchronised", map[bool]string{true: "yes", false: "no"}[e.ClockSync])
		} else {
			p("Target address/Source address", dst+"/"+orStr(orStr(s.SourceIP, s.SourceInterface), "chosen by routing"))
		}
		if s.NameServer != "" {
			p("Name server", s.NameServer)
		}
		if s.isUDP() {
			p("Control packets", map[bool]string{false: "enabled", true: "disabled"}[s.NoControl])
		}
		if s.isJitter() {
			p("Packet interval (milliseconds)/Number of packets", fmt.Sprintf("%d/%d", s.interval().Milliseconds(), s.packets()))
		}
		if s.Codec != "" {
			p("Codec/Advantage factor", fmt.Sprintf("%s/%d", s.Codec, s.AdvantageFactor))
		}
		if s.Type == "twamp-light" {
			p("Reflector", map[bool]string{false: "stateful", true: "stateless"}[s.Stateless])
		}
		if s.isUDP() || s.isTWAMP() || s.Type == "icmp-echo" || s.Type == "path-echo" {
			p("Request size (data)", s.size())
		}
		p("Type Of Service parameter", fmt.Sprintf("0x%X", s.TOS))
		p("Vrf Name", s.VRF)
		p("Operation frequency (seconds)", int(s.frequency().Seconds()))
		p("Operation timeout (milliseconds)", s.timeout().Milliseconds())
		p("Threshold (milliseconds)", s.threshold().Milliseconds())
		sched := "not scheduled"
		if x := s.Schedule; x != nil {
			life := "forever"
			if x.Life != 0 {
				life = strconv.Itoa(x.Life) + " seconds"
			}
			sched = "start " + orStr(x.Start, "pending") + ", life " + life
		}
		p("Schedule", sched)
		p("Hours of statistics kept", s.hours())
		p("History", fmt.Sprintf("lives %d, buckets %d, filter %s", s.LivesKept, s.buckets(), orStr(s.HistoryFilter, "none")))
		fmt.Fprintln(c.out)
	}
	return nil
}

func (c *cliCtx) showIPSLAReactions(only int) error {
	var st []SLAReactionStatus
	if err := c.get("/api/ip-sla/reactions", &st); err != nil {
		return err
	}
	tw := c.tab()
	fmt.Fprintln(tw, "ID\tReaction\tThresholds\tType\tAction\tValue\tState\tOccurred\tLast change")
	for _, s := range st {
		if only != 0 && s.SLA != only {
			continue
		}
		th, val := fmt.Sprintf("%d/%d", s.ShownUpper, s.ShownLower), "-"
		if slaElements[s.Element].event {
			th = "-"
		}
		if s.Read {
			val = strconv.Itoa(s.Value)
		}
		fmt.Fprintf(tw, "%d\t%s\t%s\t%s\t%s\t%s\t%s\t%d\t%s\n", s.SLA, s.Element, th, s.typeText(), orStr(s.Action, "none"), val,
			map[bool]string{true: "occurred", false: "clear"}[s.Occurred], s.Count, c.sinceString(s.Changed))
	}
	return tw.Flush()
}

func (c *cliCtx) showIPSLATriggers(only int) error {
	cfg, err := c.runningConfig()
	if err != nil {
		return err
	}
	var st []SLAStatus
	if err := c.get("/api/ip-sla", &st); err != nil {
		return err
	}
	tw := c.tab()
	fmt.Fprintln(tw, "ID\tStarts\tState of that operation")
	for _, t := range cfg.SLATriggers {
		if only != 0 && t.SLA != only {
			continue
		}
		state := "-"
		for _, s := range st {
			if s.ID == t.Target {
				state = s.State
			}
		}
		fmt.Fprintf(tw, "%d\t%d\t%s\n", t.SLA, t.Target, state)
	}
	return tw.Flush()
}

func (c *cliCtx) showIPSLAResponder() error {
	var st SLAResponderStatus
	if err := c.get("/api/ip-sla/responder", &st); err != nil {
		return err
	}
	p := func(f string, a ...any) { fmt.Fprintf(c.out, f+"\n", a...) }
	if !st.Enabled {
		p("IP SLA responder is: Disabled")
	} else {
		p("IP SLA responder is: Enabled (UDP port %d, in %s)", slaControlPort, svcListenText(st.Listeners))
		if st.KeyChain != "" {
			p("Control messages must be signed with key chain %s", st.KeyChain)
		}
		p("Number of control messages received: %d, refused: %d, authentication failures: %d", st.Requests, st.Refused, st.AuthFailures)
	}
	if !st.Enabled && len(st.Ports) == 0 {
		return nil
	}
	p("Measurement packets answered: %d, dropped: %d", st.Packets, st.Dropped)
	if len(st.Ports) > 0 {
		p("Permanent ports:")
		for _, x := range st.Ports {
			p("        %s %s port %d vrf %s: %s", x.Type, orStr(x.Address, "every address"), x.Port, orStr(x.VRF, svcVRFDefault), x.State)
		}
	}
	if len(st.Senders) > 0 {
		p("Senders:")
		tw := c.tab()
		fmt.Fprintln(tw, "Source\tLocal\tVRF\tPackets\tOpen for")
		for _, s := range st.Senders {
			fmt.Fprintf(tw, "%s\t%s\t%s\t%d\t%ds\n", s.Source, s.Local, orStr(s.VRF, svcVRFDefault), s.Packets, max(0, int(s.Until.Sub(c.now()).Seconds())))
		}
		return tw.Flush()
	}
	return nil
}

func (c *cliCtx) runningConfig() (*Config, error) {
	var cfg Config
	if err := c.get("/api/config", &cfg); err != nil {
		return nil, err
	}
	return &cfg, nil
}
