package main

import (
	"fmt"
	"slices"
	"strconv"
	"strings"
)

// "show vpc", as on NX-OS.

func vpcShowNode() *cliNode {
	show := func(f func(c *cliCtx, st *VPCStatus) error) func(c *cliCtx, a []string) error {
		return func(c *cliCtx, _ []string) error {
			var st VPCStatus
			if err := c.get("/api/vpc", &st); err != nil {
				return err
			}
			return f(c, &st)
		}
	}
	one := func(c *cliCtx, a []string) error {
		var st VPCStatus
		if err := c.get("/api/vpc", &st); err != nil {
			return err
		}
		st.Legs = slices.DeleteFunc(st.Legs, func(l VPCLeg) bool { return strconv.Itoa(l.ID) != a[0] })
		if len(st.Legs) == 0 {
			return fmt.Errorf("vpc %s is not configured", a[0])
		}
		return c.vpcLegs(&st)
	}
	return kw("vpc", "Multichassis port-channels (vPC)",
		param("<1-1023>", "vPC number").do(one),
		kw("brief", "State of the domain and its vPCs").do(show((*cliCtx).showVPC)),
		kw("role", "Role of this router and the other one").do(show((*cliCtx).showVPCRole)),
		kw("peer-keepalive", "The two paths to the other router").do(show((*cliCtx).showVPCPaths)),
		kw("orphan-ports", "Ports that lead to this router only").do(show(func(c *cliCtx, st *VPCStatus) error {
			for _, p := range st.Orphans {
				note := ""
				if slices.Contains(st.Shut, p) {
					note = "  shut while the peer link is lost"
				}
				fmt.Fprintf(c.out, "%s%s\n", p, note)
			}
			return nil
		})),
		kw("history", "What happened lately").do(show(func(c *cliCtx, st *VPCStatus) error {
			for _, e := range st.Events {
				fmt.Fprintf(c.out, "%s  %s\n", e.Time.Local().Format("2006-01-02 15:04:05.000"), e.Text)
			}
			return nil
		})),
	).do(show((*cliCtx).showVPC))
}

func (p VPCPath) text() string {
	s := "down"
	if p.Up {
		s = "alive"
	}
	if p.Heard != nil {
		s += fmt.Sprintf(", last heard %.1f s ago", float64(*p.Heard)/1000)
	}
	if p.Error != "" {
		s += " (" + p.Error + ")"
	}
	return s
}

func (c *cliCtx) showVPC(st *VPCStatus) error {
	line := func(k, f string, a ...any) { fmt.Fprintf(c.out, "%-28s: %s\n", k, fmt.Sprintf(f, a...)) }
	line("vPC domain", "%d", st.Domain)
	state := st.State
	if st.Reason != "" {
		state += ": " + st.Reason
	}
	line("State", "%s", state)
	line("Role", "%s", st.Role)
	line("Peer-link", "%s", strings.TrimSpace(st.PeerLink.Interface+" "+st.PeerLink.text()))
	if st.Cut {
		line("", "closed for frames until both routers agree again")
	}
	line("Peer-keepalive", "%s", st.Keepalive.text())
	session := "down"
	if st.Session {
		session = "up"
	} else if st.SessionError != "" {
		session += " (" + st.SessionError + ")"
	}
	line("Session", "%s", session)
	line("LACP system MAC", "%s", st.SystemMAC)
	line("MAC addresses", "%d heard here, %d from the other router", st.Local, st.Remote)
	if len(st.Shut) > 0 {
		line("Shut by vPC", "%s", strings.Join(st.Shut, ", "))
	}
	for _, w := range st.Warnings {
		fmt.Fprintf(c.out, "%% %s\n", w)
	}
	if len(st.Legs) == 0 {
		fmt.Fprintln(c.out, "\nNo interface has \"vpc N\"")
		return nil
	}
	fmt.Fprintln(c.out)
	return c.vpcLegs(st)
}

func (c *cliCtx) vpcLegs(st *VPCStatus) error {
	w := c.tab()
	fmt.Fprintln(w, "vPC\tPort\tState\tPeer\tMembers\tReason")
	fmt.Fprintln(w, "---\t----\t-----\t----\t-------\t------")
	for _, l := range st.Legs {
		fmt.Fprintf(w, "%d\t%s\t%s\t%s\t%s\t%s\n", l.ID, l.Interface, l.State, l.Peer, orStr(strings.Join(l.Members, ","), "-"), orStr(l.Reason, "-"))
	}
	return w.Flush()
}

func (c *cliCtx) showVPCRole(st *VPCStatus) error {
	w := c.tab()
	fmt.Fprintln(w, "\tThis router\tOther router")
	fmt.Fprintf(w, "Role\t%s\t%s\n", st.Role, orStr(st.PeerRole, "-"))
	fmt.Fprintf(w, "Role priority\t%d\t%s\n", st.Priority, orStr(strings.TrimPrefix(strconv.Itoa(st.PeerPriority), "0"), "-"))
	fmt.Fprintf(w, "MAC address\t%s\t%s\n", orStr(st.MAC, "-"), orStr(st.PeerMAC, "-"))
	fmt.Fprintf(w, "LACP system\t%s\t\n", st.SystemMAC)
	return w.Flush()
}

func (c *cliCtx) showVPCPaths(st *VPCStatus) error {
	w := c.tab()
	fmt.Fprintf(w, "Peer-keepalive\t%s\n", st.Keepalive.text())
	fmt.Fprintf(w, "  Source\t%s\n", orStr(st.Keepalive.Source, "-"))
	fmt.Fprintf(w, "  Destination\t%s\n", orStr(st.Keepalive.Destination, "-"))
	fmt.Fprintf(w, "  VRF\t%s\n", orStr(st.Keepalive.VRF, "default"))
	fmt.Fprintf(w, "Peer link\t%s\n", st.PeerLink.text())
	fmt.Fprintf(w, "  Interface\t%s, control VLAN %d\n", orStr(st.PeerLink.Interface, "-"), st.ControlVLAN)
	fmt.Fprintf(w, "  Address of the peer\t%s\n", orStr(st.PeerLink.Destination, "-"))
	if st.PeerLink.Interval > 0 {
		fmt.Fprintf(w, "Interval\t%d ms, timeout %d ms\n", st.PeerLink.Interval, st.PeerLink.Timeout)
	}
	return w.Flush()
}
