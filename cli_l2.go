package main

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
)

// Cisco-style layer 2 show commands: show vlan, show spanning-tree, show mac
// address-table, show interfaces switchport, show etherchannel summary, show bridge.

func (c *cliCtx) l2Status() (L2Status, error) {
	var st L2Status
	err := c.get("/api/l2", &st)
	return st, err
}

// shortPort abbreviates a list of port names to fit a column.
func joinPorts(ps []string) string { return strings.Join(ps, ", ") }

func (c *cliCtx) showVLAN(brief bool, only int) error {
	st, err := c.l2Status()
	if err != nil {
		return err
	}
	w := c.tab()
	fmt.Fprintln(w, "VLAN\tName\tStatus\tPorts")
	for _, v := range st.VLANs {
		if only != 0 && v.ID != only {
			continue
		}
		fmt.Fprintf(w, "%d\t%s\tactive\t%s\n", v.ID, v.Name, joinPorts(v.Ports))
	}
	return w.Flush()
}

// fmtBID turns sysfs "8000.aabbccddeeff" into "32768 aabb.ccdd.eeff".
func fmtBID(id string) (prio int, addr string) {
	p, a, ok := strings.Cut(id, ".")
	if !ok || len(a) != 12 {
		return 0, id
	}
	n, _ := strconv.ParseInt(p, 16, 32)
	return int(n), a[0:4] + "." + a[4:8] + "." + a[8:12]
}

var stateAbbrev = map[string]string{"forwarding": "FWD", "blocking": "BLK", "listening": "LIS", "learning": "LRN", "disabled": "DIS"}
var roleName = map[string]string{"root": "Root", "designated": "Desg", "alternate": "Altn", "backup": "Back", "disabled": "Dis"}

func (c *cliCtx) showSpanningTree(only string) error {
	st, err := c.l2Status()
	if err != nil {
		return err
	}
	shown := 0
	for _, b := range st.Bridges {
		if only != "" && b.Name != only {
			continue
		}
		if b.Protocol == "mst" || b.Protocol == "rapid-pvst" { // several trees (cli_stp.go)
			s, err := c.stpStatus()
			if err != nil {
				return err
			}
			stpShow(c.out, s.Mode, s.pick(func(i stpInstanceStatus) bool {
				return strings.HasPrefix(i.Name, "MST") || strings.HasPrefix(i.Name, "VLAN")
			}))
			shown++
			continue
		}
		shown++
		title := b.Name
		if b.Kind == "bridge-group" {
			title = "bridge group " + strings.TrimPrefix(b.Name, "bg") + " (" + b.Name + ")"
		}
		fmt.Fprintf(c.out, "%s\n", title)
		if !b.STP {
			fmt.Fprintln(c.out, "  Spanning tree disabled")
			fmt.Fprintln(c.out)
			continue
		}
		fmt.Fprintf(c.out, "  Spanning tree enabled protocol %s\n", b.Protocol)
		rp, ra := fmtBID(b.RootID)
		bp, ba := fmtBID(b.BridgeID)
		fmt.Fprintf(c.out, "  Root ID    Priority    %d\n", rp)
		fmt.Fprintf(c.out, "             Address     %s\n", ra)
		if b.RootID == b.BridgeID {
			fmt.Fprintln(c.out, "             This bridge is the root")
		} else {
			fmt.Fprintf(c.out, "             Cost        %d\n", b.RootCost)
			for _, p := range st.Ports {
				if p.Bridge == b.Name && p.PortID == b.RootPort && b.RootPort != 0 {
					fmt.Fprintf(c.out, "             Port        %s (%d)\n", p.Name, p.PortID)
				}
			}
		}
		fmt.Fprintf(c.out, "             Hello Time  %d sec  Max Age %d sec  Forward Delay %d sec\n", b.HelloTime, b.MaxAge, b.ForwardDelay)
		fmt.Fprintf(c.out, "  Bridge ID  Priority    %d\n", bp)
		fmt.Fprintf(c.out, "             Address     %s\n", ba)
		fmt.Fprintf(c.out, "             Aging Time  %d sec\n\n", b.Aging)
		w := c.tab()
		rstp := b.Protocol == "rstp"
		if rstp {
			fmt.Fprintln(w, "Interface\tRole\tSts\tCost\tPrio.Nbr\tType")
		} else {
			fmt.Fprintln(w, "Interface\tRole\tSts\tCost\tPrio.Nbr")
		}
		for _, p := range st.Ports {
			if p.Bridge != b.Name || p.Ring {
				continue
			}
			fmt.Fprintf(w, "%s\t%s\t%s\t%d\t%d.%d", p.Name, roleName[p.Role], stateAbbrev[p.State], p.Cost, p.Priority, p.PortID)
			if rstp {
				fmt.Fprintf(w, "\t%s", rstpPortType(p))
			}
			fmt.Fprintln(w)
		}
		w.Flush()
		fmt.Fprintln(c.out)
	}
	if shown == 0 {
		fmt.Fprintln(c.out, "No spanning tree instances exist.")
	}
	return nil
}

func (c *cliCtx) showMACTable(vlan int, port, kind string) error {
	st, err := c.l2Status()
	if err != nil {
		return err
	}
	w := c.tab()
	fmt.Fprintln(w, "Vlan\tMac Address\tType\tPorts")
	n := 0
	for _, m := range st.MACs {
		if vlan != 0 && m.VLAN != vlan || port != "" && m.Port != port {
			continue
		}
		typ := "DYNAMIC"
		if m.Static {
			typ = "STATIC"
		}
		if kind != "" && !strings.EqualFold(kind, typ) {
			continue
		}
		v := strconv.Itoa(m.VLAN)
		if m.VLAN == 0 {
			v = "-"
		}
		_, a := fmtBID("0." + strings.ReplaceAll(m.MAC, ":", ""))
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\n", v, a, typ, m.Port)
		n++
	}
	w.Flush()
	fmt.Fprintf(c.out, "Total Mac Addresses: %d\n", n)
	return nil
}

func (c *cliCtx) showSwitchport(name string) error {
	st, err := c.l2Status()
	if err != nil {
		return err
	}
	var cfg Config
	_ = c.get("/api/config", &cfg)
	found := false
	for _, p := range st.Ports {
		if name != "" && p.Name != name {
			continue
		}
		if p.Bridge != switchBridge {
			continue
		}
		found = true
		fmt.Fprintf(c.out, "Name: %s\n", p.Name)
		fmt.Fprintln(c.out, "Switchport: Enabled")
		mode := "static access"
		if p.Mode == "trunk" {
			mode = "trunk"
		}
		if kind, ok := strings.CutPrefix(p.Mode, "pvlan-"); ok {
			mode = "private-vlan " + kind
		}
		fmt.Fprintf(c.out, "Administrative Mode: %s\n", mode)
		oper := "static access"
		if p.Mode != "access" {
			oper = mode
		}
		if !p.Up {
			oper = "down"
		}
		fmt.Fprintf(c.out, "Operational Mode: %s\n", oper)
		if p.Mode == "trunk" {
			fmt.Fprintf(c.out, "Trunking Native Mode VLAN: %d\n", p.Native)
			fmt.Fprintf(c.out, "Trunking VLANs Enabled: %s\n", strings.ToUpper(p.VLANs))
		} else {
			fmt.Fprintf(c.out, "Access Mode VLAN: %d\n", p.Access)
		}
		fmt.Fprintf(c.out, "Protected: %v\n\n", p.Protected)
	}
	if name != "" && !found {
		return fmt.Errorf("Invalid interface %q or not a switch port", name)
	}
	return nil
}

func (c *cliCtx) showEtherchannel() error {
	st, err := c.l2Status()
	if err != nil {
		return err
	}
	fmt.Fprintln(c.out, "Flags:  D - down        P - bundled in port-channel")
	fmt.Fprintln(c.out, "        I - stand-alone S - Layer2")
	fmt.Fprintln(c.out, "        U - in use")
	fmt.Fprintf(c.out, "\nNumber of channel-groups in use: %d\n\n", len(st.Channels))
	w := c.tab()
	fmt.Fprintln(w, "Group\tPort-channel\tProtocol\tPorts")
	for _, ch := range st.Channels {
		flag := "SD"
		if ch.Up {
			flag = "SU"
		}
		var ms []string
		for _, m := range ch.Members {
			f := "D"
			switch {
			case m.Bundled:
				f = "P"
			case m.Link == "up":
				f = "I"
			}
			ms = append(ms, fmt.Sprintf("%s(%s)", m.Name, f))
		}
		fmt.Fprintf(w, "%d\t%s(%s)\t%s\t%s\n", ch.ID, ch.Dev, flag, ch.Protocol, strings.Join(ms, "  "))
	}
	return w.Flush()
}

// showEtherchannelDetail is "show etherchannel detail": mode, link monitoring and per
// member state, from /proc/net/bonding.
func (c *cliCtx) showEtherchannelDetail() error {
	st, err := c.l2Status()
	if err != nil {
		return err
	}
	for i, ch := range st.Channels {
		if i > 0 {
			fmt.Fprintln(c.out)
		}
		state := "down"
		if ch.Up {
			state = "up"
		}
		fmt.Fprintf(c.out, "Group: %d  Port-channel: %s (%s)  Protocol: %s\n", ch.ID, ch.Dev, state, ch.Protocol)
		fmt.Fprintf(c.out, "  Mode: %s\n", orStr(ch.Mode, "unknown"))
		switch {
		case ch.ARPInterval != 0:
			fmt.Fprintf(c.out, "  Link monitoring: ARP every %d ms to %s\n", ch.ARPInterval, ch.ARPTargets)
		case ch.MIIMon != 0:
			fmt.Fprintf(c.out, "  Link monitoring: MII every %d ms\n", ch.MIIMon)
		}
		if ch.LACPRate != "" {
			fmt.Fprintf(c.out, "  LACP rate: %s  System priority: %d\n", ch.LACPRate, ch.SysPrio)
		}
		if ch.MinLinks != 0 {
			fmt.Fprintf(c.out, "  Min links: %d\n", ch.MinLinks)
		}
		if ch.Primary != "" {
			fmt.Fprintf(c.out, "  Primary: %s\n", ch.Primary)
		}
		if ch.Active != "" {
			fmt.Fprintf(c.out, "  Active member: %s\n", ch.Active)
		}
		w := c.tab()
		fmt.Fprintln(w, "  Port\tLink\tBundled\tSpeed\tDuplex\tFailures\tPartner")
		for _, m := range ch.Members {
			b := "no"
			if m.Bundled {
				b = "yes"
			}
			fmt.Fprintf(w, "  %s\t%s\t%s\t%s\t%s\t%d\t%s\n", m.Name, m.Link, b, orStr(m.Speed, "-"), orStr(m.Duplex, "-"), m.Failures, orStr(m.Partner, "-"))
		}
		if err := w.Flush(); err != nil {
			return err
		}
	}
	return nil
}

func (c *cliCtx) showBridge() error {
	st, err := c.l2Status()
	if err != nil {
		return err
	}
	n := 0
	for _, b := range st.Bridges {
		if b.Kind != "bridge-group" {
			continue
		}
		n++
		stp := "no spanning tree"
		if b.STP {
			stp = "IEEE spanning tree"
		}
		fmt.Fprintf(c.out, "Bridge group %s: %s, aging time %d sec\n", strings.TrimPrefix(b.Name, "bg"), stp, b.Aging)
		ms := append([]string(nil), b.Members...)
		sort.Strings(ms)
		fmt.Fprintf(c.out, "  Interfaces: %s\n", strings.Join(ms, ", "))
	}
	if n == 0 {
		fmt.Fprintln(c.out, "No bridge groups configured.")
	}
	return nil
}

func (c *cliCtx) showLLDPNeighbors(detail bool, port string) error {
	var st LLDPStatus
	if err := c.get("/api/lldp", &st); err != nil {
		return err
	}
	if !st.Enabled {
		fmt.Fprintln(c.out, "% LLDP is not enabled (configure: lldp run)")
		return nil
	}
	return writeLLDPNeighbors(c, st, detail, port)
}

func writeLLDPNeighbors(c *cliCtx, st LLDPStatus, detail bool, port string) error {
	n := 0
	for _, nb := range st.Neighbors {
		if port != "" && nb.LocalPort != port {
			continue
		}
		n++
	}
	if !detail {
		fmt.Fprintln(c.out, "Capability codes:")
		fmt.Fprintln(c.out, "    (R) Router, (B) Bridge, (T) Telephone, (W) WLAN Access Point, (S) Station, (O) Other")
		fmt.Fprintln(c.out)
		w := c.tab()
		fmt.Fprintln(w, "Device ID\tLocal Intf\tHold-time\tCapability\tPort ID")
		for _, nb := range st.Neighbors {
			if port != "" && nb.LocalPort != port {
				continue
			}
			id := orStr(nb.SysName, nb.ChassisID)
			fmt.Fprintf(w, "%s\t%s\t%d\t%s\t%s\n", id, nb.LocalPort, nb.HoldTime, capLetters(nb.Capabilities), nb.PortID)
		}
		w.Flush()
		fmt.Fprintf(c.out, "\nTotal entries displayed: %d\n", n)
		return nil
	}
	for _, nb := range st.Neighbors {
		if port != "" && nb.LocalPort != port {
			continue
		}
		fmt.Fprintln(c.out, "------------------------------------------------")
		fmt.Fprintf(c.out, "Local Intf: %s\n", nb.LocalPort)
		fmt.Fprintf(c.out, "Chassis id: %s\n", nb.ChassisID)
		fmt.Fprintf(c.out, "Port id: %s\n", nb.PortID)
		fmt.Fprintf(c.out, "Port Description: %s\n", orStr(nb.PortDesc, "-"))
		fmt.Fprintf(c.out, "System Name: %s\n", orStr(nb.SysName, "-"))
		if nb.SysDesc != "" {
			fmt.Fprintf(c.out, "System Description:\n%s\n", nb.SysDesc)
		}
		fmt.Fprintf(c.out, "Time remaining: %d seconds\n", nb.HoldTime)
		fmt.Fprintf(c.out, "System Capabilities: %s\n", strings.Join(nb.Capabilities, ","))
		if nb.MgmtAddr != "" {
			fmt.Fprintf(c.out, "Management Addresses:\n    IP: %s\n", nb.MgmtAddr)
		}
		if m := nb.MED; m != nil {
			fmt.Fprintf(c.out, "MED Information:\n    Device type: %s\n", orStr(medClasses[m.Class], fmt.Sprintf("class %d", m.Class)))
			for _, p := range m.Policies {
				fmt.Fprintf(c.out, "    Network policy: %s\n", p.text())
			}
		}
		fmt.Fprintln(c.out)
	}
	fmt.Fprintf(c.out, "Total entries displayed: %d\n", n)
	return nil
}

func capLetters(caps []string) string {
	var s []string
	for _, c := range caps {
		switch c {
		case "router":
			s = append(s, "R")
		case "bridge":
			s = append(s, "B")
		case "telephone":
			s = append(s, "T")
		case "wlan":
			s = append(s, "W")
		case "station":
			s = append(s, "S")
		default:
			s = append(s, "O")
		}
	}
	return strings.Join(s, ",")
}

func (c *cliCtx) showLLDP() error {
	var st LLDPStatus
	if err := c.get("/api/lldp", &st); err != nil {
		return err
	}
	if !st.Enabled {
		fmt.Fprintln(c.out, "% LLDP is not enabled (configure: lldp run)")
		return nil
	}
	fmt.Fprintf(c.out, "Global LLDP Information:\n    Status: ACTIVE\n    LLDP advertisements are sent every %d seconds\n    LLDP hold time advertised is %d seconds\n    Chassis ID: %s\n\n", st.Interval, st.Holdtime, st.Chassis)
	w := c.tab()
	fmt.Fprintln(w, "Interface\tTx\tRx\tDiscarded")
	for _, p := range st.Ports {
		fmt.Fprintf(w, "%s\t%d\t%d\t%d\n", p.Name, p.Tx, p.Rx, p.Bad)
	}
	return w.Flush()
}

// rstpPortType is the Type column of show spanning-tree, as on Cisco switches.
func rstpPortType(p L2PortStatus) string {
	switch {
	case p.ErrDis:
		return "*ERR_DISABLED"
	case p.RootInc:
		return "*ROOT_INCONSISTENT"
	case p.Inconsistent == "loop":
		return "*LOOP_INCONSISTENT"
	}
	t := "Shr"
	if p.P2P {
		t = "P2p"
	}
	if p.Edge {
		t += " Edge"
	}
	if p.Legacy {
		t += " Peer(STP)"
	}
	return t
}
