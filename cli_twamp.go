package main

// show ip sla twamp connection requests|detail, show ip sla twamp session,
// show ip sla twamp-light session

import "fmt"

func twampShowNodes() []*cliNode {
	return []*cliNode{
		kw("twamp", "TWAMP server and reflector",
			kw("connection", "Control connections",
				kw("requests", "List of the connections").do(func(c *cliCtx, _ []string) error { return c.showTWAMPConnections(false) }),
				kw("detail", "Connections in detail").do(func(c *cliCtx, _ []string) error { return c.showTWAMPConnections(true) })),
			kw("session", "Test sessions of the clients",
				kw("source-ip", "One sender in detail",
					twampSource("A.B.C.D"), twampSource("X:X::X"))).do(func(c *cliCtx, _ []string) error { return c.showTWAMPSessions("", 0) })),
		kw("twamp-light", "Sessions without a control protocol (TWAMP Light, STAMP)",
			kw("session", "Test sessions").do(func(c *cliCtx, _ []string) error { return c.showTWAMPLight() })),
	}
}

func twampSource(word string) *cliNode {
	return param(word, "Sender address", kw("source-port", "Sender port", param("<1-65535>", "UDP port").
		do(func(c *cliCtx, a []string) error { return c.showTWAMPSessions(a[0], atoi(a[1])) }))).
		do(func(c *cliCtx, a []string) error { return c.showTWAMPSessions(a[0], 0) })
}

func (c *cliCtx) twampStatus() (st TWAMPStatus, err error) {
	return st, c.get("/api/ip-sla/twamp", &st)
}

func (c *cliCtx) twampHead(st TWAMPStatus) {
	if !st.Enabled {
		fmt.Fprintln(c.out, "IP SLAs Server TWAMP is: Disabled")
		if st.Why != "" {
			fmt.Fprintf(c.out, "Reason: %s\n", st.Why)
		}
		return
	}
	fmt.Fprintf(c.out, "IP SLAs Server TWAMP is: Enabled (TCP port %d, in %s)\n", st.Port, svcListenText(st.Listeners))
	if st.Why != "" {
		fmt.Fprintf(c.out, "Warning: %s\n", st.Why)
	}
	if st.Refused > 0 {
		fmt.Fprintf(c.out, "Connections refused: %d\n", st.Refused)
	}
}

func (c *cliCtx) showTWAMPConnections(detail bool) error {
	st, err := c.twampStatus()
	if err != nil {
		return err
	}
	c.twampHead(st)
	if detail {
		for _, x := range st.Connections {
			p := func(k string, v any) { fmt.Fprintf(c.out, "    %-31s%v\n", k+":", v) }
			fmt.Fprintf(c.out, "\nConnection Id: %d\n", x.ID)
			p("Client IP Address", x.Client)
			p("Client Port", x.Port)
			p("Client VRF", orStr(x.VRF, svcVRFDefault))
			p("Mode", x.Mode)
			p("Connection State", x.State)
			p("Control State", map[bool]string{true: "Active", false: "None"}[x.Active])
			p("Number of Test Requests", x.Requests)
			p("Connected for", c.sinceString(x.Since))
		}
		return nil
	}
	tw := c.tab()
	fmt.Fprintln(tw, "Connection-Id\tClient Address\tClient Port\tClient VRF")
	for _, x := range st.Connections {
		fmt.Fprintf(tw, "%d\t%s\t%d\t%s\n", x.ID, x.Client, x.Port, orStr(x.VRF, svcVRFDefault))
	}
	if err := tw.Flush(); err != nil {
		return err
	}
	fmt.Fprintf(c.out, "Total number of current connections: %d\n", len(st.Connections))
	return nil
}

func (c *cliCtx) showTWAMPSessions(src string, port int) error {
	st, err := c.twampStatus()
	if err != nil {
		return err
	}
	if st.Enabled {
		fmt.Fprintf(c.out, "IP SLAs Responder TWAMP is: Enabled (UDP port %d: %s)\n", twampPort, st.Reflector)
	} else {
		fmt.Fprintln(c.out, "IP SLAs Responder TWAMP is: Disabled")
		if st.Why != "" {
			fmt.Fprintf(c.out, "Reason: %s\n", st.Why)
		}
	}
	fmt.Fprintf(c.out, "Test packets dropped: %d\n", st.Dropped)
	for _, x := range st.Sessions {
		if src != "" && (x.SendAddr != src || port != 0 && x.SendPort != port) {
			continue
		}
		p := func(k string, v any) { fmt.Fprintf(c.out, "%s: %v\n", k, v) }
		fmt.Fprintln(c.out)
		p("Recvr Addr", x.RecvAddr)
		p("Recvr Port", x.RecvPort)
		p("Sender Addr", x.SendAddr)
		p("Sender Port", x.SendPort)
		p("Sender VRF", orStr(x.VRF, svcVRFDefault))
		p("Session Id", x.SID)
		p("Connection Id", x.Connection)
		p("State", x.State)
		if src != "" {
			p("Mode", "Unauthenticated")
			p("DSCP", x.DSCP)
			p("Pad Length", x.Padding)
		}
		p("Number of Packets Received", x.Received)
		p("Number of Packets Sent", x.Sent)
	}
	return nil
}

func (c *cliCtx) showTWAMPLight() error {
	st, err := c.twampStatus()
	if err != nil {
		return err
	}
	for _, x := range st.Light {
		p := func(k string, v any) { fmt.Fprintf(c.out, "%s: %v\n", k, v) }
		p("Session ID", x.ID)
		p("Status", x.State)
		p("Mode", "Unauthenticated")
		p("Local Addr", x.LocalIP)
		p("Local Port", x.LocalPort)
		p("Remote Addr", x.RemoteIP)
		rp := "any"
		if x.RemotePort != 0 {
			rp = fmt.Sprint(x.RemotePort)
		}
		p("Remote Port", rp)
		p("VRF", orStr(x.VRF, svcVRFDefault))
		p("Test packet received", x.Received)
		p("Test packet sent", x.Sent)
		if x.Senders > 0 {
			p("Senders heard of", x.Senders)
			p("Last packet", c.sinceString(x.Last)+" ago")
		}
		fmt.Fprintln(c.out)
	}
	fmt.Fprintf(c.out, "Test packets dropped: %d\n", st.Dropped)
	return nil
}
