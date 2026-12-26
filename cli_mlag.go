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
	params := func(which func(st *VPCStatus, a string) (int, error)) func(c *cliCtx, a []string) error {
		return func(c *cliCtx, a []string) error {
			return show(func(c *cliCtx, st *VPCStatus) error {
				id, err := which(st, strings.Join(a, ""))
				if err != nil {
					return err
				}
				if id != 0 && !slices.ContainsFunc(st.Legs, func(l VPCLeg) bool { return l.ID == id }) {
					return fmt.Errorf("vpc %d is not configured", id)
				}
				return c.vpcParams(st, id)
			})(c, a)
		}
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
		kw("consistency-parameters", "Settings that must be alike on both routers",
			kw("global", "Those of the domain").do(params(func(*VPCStatus, string) (int, error) { return 0, nil })),
			kw("vpc", "Those of a vPC", param("<1-1023>", "vPC number").do(params(func(_ *VPCStatus, a string) (int, error) { return atoi(a), nil }))),
			kw("interface", "Those of a port-channel", interfaceParam("Port-channel").do(params(func(st *VPCStatus, a string) (int, error) {
				for _, l := range st.Legs {
					if l.Interface == linuxName(a) {
						return l.ID, nil
					}
				}
				return 0, fmt.Errorf("%s is not a vpc", a)
			}))),
		),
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
	if st.STP != "" {
		s := st.STP
		if st.PeerSwitch {
			s += ", peer-switch"
		} else if st.Role != "none" {
			s += ", the vPCs' is the primary's"
		}
		line("Spanning tree", "%s", s)
	}
	line("LACP system MAC", "%s", st.SystemMAC)
	line("MAC addresses", "%d heard here, %d from the other router", st.Local, st.Remote)
	var all []string
	for _, l := range st.Legs {
		if l.Flood {
			all = append(all, strconv.Itoa(l.ID))
		}
	}
	if !st.Snooping {
		line("Multicast", "to every port (no ip igmp snooping)")
	} else if len(all) > 0 && len(all) == len(st.Legs) {
		line("Multicast", "all of it goes to every vPC until both routers know the receivers")
	} else if len(all) > 0 {
		line("Multicast", "all of it goes to vPC %s", strings.Join(all, ", "))
	} else if len(st.Legs) > 0 {
		line("Multicast", "to the receivers both routers know (IGMP and MLD snooping)")
	}
	if n := st.PeerGateway; n != nil && *n > 0 {
		line("Peer-gateway", "routes for %d MAC addresses of the other router", *n)
	} else if n != nil {
		line("Peer-gateway", "waits for the other router's addresses (it needs peer-gateway too)")
	}
	if t := st.Track; t != nil {
		s := fmt.Sprintf("%d %s", t.ID, strings.ToLower(upDown(t.Up)))
		if st.Session {
			s += ", other router's " + strings.ToLower(upDown(t.Peer))
		}
		line("Track", "%s", s)
	}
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

// vpcParams prints the values of the domain (id 0) or of a vPC side by side.
func (c *cliCtx) vpcParams(st *VPCStatus, id int) error {
	if !st.Compared {
		fmt.Fprintln(c.out, "Nothing to compare: the other router has not sent its values yet")
		return nil
	}
	w := c.tab()
	fmt.Fprintln(w, "Name\tType\tThis router\tOther router\t")
	fmt.Fprintln(w, "----\t----\t-----------\t------------\t")
	n := 0
	for _, p := range st.Consistency {
		if p.VPC != id {
			continue
		}
		n++
		note := ""
		if !p.OK {
			note = "differs"
		}
		fmt.Fprintf(w, "%s\t%d\t%s\t%s\t%s\n", p.Name, p.Type, orStr(p.Local, "-"), orStr(p.Peer, "-"), note)
	}
	if n == 0 {
		fmt.Fprintf(c.out, "The other router has no vpc %d\n", id)
		return nil
	}
	if err := w.Flush(); err != nil {
		return err
	}
	who := "the secondary closes the vPCs"
	if !st.Graceful {
		who = "both routers close the vPCs"
	}
	fmt.Fprintf(c.out, "\nType 1: where it differs %s concerned. Type 2: only a warning.\n", who)
	return nil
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
