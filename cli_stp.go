package main

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"text/tabwriter"
)

// The spanning tree's endpoints and "show spanning-tree ..." of every mode. Plain "show
// spanning-tree" of modes stp and rstp, and of bridge groups, is in cli_l2.go.

// mstRegionOf is the region a configuration makes this switch part of.
func mstRegionOf(m *MSTConf) *mstRegionStatus {
	if m == nil {
		m = &MSTConf{}
	}
	vm := m.vlanMap()
	st := &mstRegionStatus{Name: m.Name, Revision: m.Revision, Digest: fmt.Sprintf("%x", vm.digest()), MaxHops: orInt(m.MaxHops, 20),
		Instances: []MSTInstance{{VLANs: vm.vlans(0)}}}
	for _, i := range m.Instances {
		if i.ID != 0 && i.VLANs != "" {
			st.Instances = append(st.Instances, MSTInstance{ID: i.ID, VLANs: vm.vlans(i.ID)})
		}
	}
	return st
}

// spanningTree is the status of the switch bridge's trees, followed by the bridges whose
// 802.1D runs in the kernel.
func (r *Router) spanningTree(l2 func() L2Status) stpStatus {
	st := stpStatus{Bridge: switchBridge, Instances: []stpInstanceStatus{}}
	if s := r.rstp; s != nil {
		st = s.STP()
	}
	c := r.config().L2
	if c == nil {
		return st
	}
	if st.Defaults = c.STP; c.STP != nil && st.Mode == "" {
		st.Mode = "stp" // also when the kernel keeps the spanning tree to itself
	}
	if c.STP != nil && len(st.Instances) > 0 && !slices.ContainsFunc(c.Bridges, func(b BridgeConf) bool { return b.STP }) {
		return st
	}
	l := l2()
	for _, b := range l.Bridges {
		if b.STP && !(b.Name == switchBridge && len(st.Instances) > 0) {
			st.Instances = append(st.Instances, kernelInstance(&l, b))
		}
	}
	return st
}

// kernelInstance puts what the kernel says of its own 802.1D into the common form.
func kernelInstance(l *L2Status, b BridgeStatus) stpInstanceStatus {
	st := stpInstanceStatus{Name: b.Name, BridgeID: b.BridgeID, RootID: b.RootID, RootCost: b.RootCost, RootPortNo: b.RootPort,
		Hello: b.HelloTime, MaxAge: b.MaxAge, ForwardDelay: b.ForwardDelay,
		RootHello: b.HelloTime, RootMaxAge: b.MaxAge, RootForwardDelay: b.ForwardDelay, TCActive: b.TCN, Ports: []stpPortStatus{}}
	for _, p := range l.Ports {
		if p.Bridge != b.Name || p.Ring {
			continue
		}
		if p.PortID == b.RootPort && b.RootPort != 0 {
			st.RootPort = p.Name
		}
		st.Ports = append(st.Ports, stpPortStatus{Name: p.Name, No: p.PortID, Priority: p.Priority, Cost: p.Cost, Role: p.Role, State: p.State, P2P: true, Legacy: true})
	}
	return st
}

func (r *Router) registerSTPAPI(mux *apiMux) {
	js := func(w http.ResponseWriter, v any) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(v)
	}
	mux.HandleFunc("GET /api/spanning-tree", func(w http.ResponseWriter, _ *http.Request) {
		js(w, r.spanningTree(func() L2Status { return collectL2(r.config(), realL2Source()) }))
	})
	mux.Handle("POST /api/spanning-tree/detect-protocols", localOnly(func(w http.ResponseWriter, req *http.Request) {
		s, port := r.rstp, req.URL.Query().Get("interface")
		if s == nil {
			http.Error(w, "bgprouter does not run a spanning tree (spanning-tree mode rstp, rapid-pvst or mst)", http.StatusConflict)
			return
		}
		if c := r.config().L2; port != "" && c.port(port) == nil {
			http.Error(w, port+" is not a switch port", http.StatusBadRequest)
			return
		}
		s.DetectProtocols(port)
		js(w, "ok")
	}))
}

// overlaySTP puts the engine's view of trees per VLAN into the layer 2 status: the first
// tree's root, and for each port the most open of its states.
func overlaySTP(st *L2Status, s stpStatus) {
	if len(s.Instances) == 0 {
		return
	}
	first := s.Instances[0]
	for i := range st.Bridges {
		if b := &st.Bridges[i]; b.Name == switchBridge {
			b.STP, b.Protocol = true, s.Mode
			b.BridgeID, b.RootID, b.RootPort, b.RootCost = first.BridgeID, first.RootID, first.RootPortNo, first.RootCost
			b.HelloTime, b.MaxAge, b.ForwardDelay = first.RootHello, first.RootMaxAge, first.RootForwardDelay
			b.Priority, _ = fmtBID(first.BridgeID)
			b.TCN = slices.ContainsFunc(s.Instances, func(t stpInstanceStatus) bool { return t.TCActive })
		}
	}
	rank := map[string]int{"disabled": 1, "blocking": 2, "learning": 3, "forwarding": 4}
	for i := range st.Ports {
		p := &st.Ports[i]
		if p.Bridge != switchBridge {
			continue
		}
		best := 0
		for _, t := range s.Instances {
			for _, q := range t.Ports {
				if q.Name != p.Name {
					continue
				}
				if rank[q.State] > best {
					best = rank[q.State]
					p.State, p.Role, p.PortID, p.Priority, p.Cost = q.State, q.Role, q.No, q.Priority, q.Cost
				}
				p.Edge, p.P2P, p.Legacy, p.ErrDis = q.Edge, q.P2P, q.Legacy, q.ErrDisabled
				p.RootInc = p.RootInc || q.Inconsistent == "root"
				if q.Inconsistent != "" {
					p.Inconsistent = q.Inconsistent
				}
			}
		}
	}
}

// ---------------------------------------------------------------- show

func (c *cliCtx) stpStatus() (stpStatus, error) {
	var st stpStatus
	err := c.get("/api/spanning-tree", &st)
	return st, err
}

// pick keeps the instances f accepts.
func (st *stpStatus) pick(f func(stpInstanceStatus) bool) []stpInstanceStatus {
	var out []stpInstanceStatus
	for _, i := range st.Instances {
		if f(i) {
			out = append(out, i)
		}
	}
	return out
}

// ofVLAN is the tree a VLAN belongs to.
func (st *stpStatus) ofVLAN(vlan int) []stpInstanceStatus {
	return st.pick(func(i stpInstanceStatus) bool {
		switch st.Mode {
		case "rapid-pvst":
			return i.ID == vlan
		case "mst":
			ids, _ := stpVLANList(i.VLANs)
			return slices.Contains(ids, vlan)
		}
		return i.Name == st.Bridge
	})
}

func stpNone(out io.Writer) { fmt.Fprintln(out, "No spanning tree instances exist.") }

var stpProtocolName = map[string]string{"rapid-pvst": "rstp", "mst": "mstp", "rstp": "rstp", "stp": "ieee"}

func stpPortType(p stpPortStatus) string {
	switch {
	case p.ErrDisabled:
		return "*ERR_DISABLED"
	case p.Inconsistent != "":
		return map[string]string{"root": "*ROOT_Inc", "loop": "*LOOP_Inc", "pvid": "*PVID_Inc", "type": "*TYPE_Inc"}[p.Inconsistent]
	}
	t := "Shr"
	if p.P2P {
		t = "P2p"
	}
	if p.Edge {
		t += " Edge"
	}
	if p.Boundary != "" {
		return t + " Bound(" + p.Boundary + ")"
	}
	if p.Legacy {
		t += " Peer(STP)"
	}
	return t
}

func stpRole(p stpPortStatus) string {
	if p.Role == "master" {
		return "Mstr"
	}
	return roleName[p.Role]
}

func stpPortTable(out io.Writer, ports []stpPortStatus) {
	w := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
	fmt.Fprintln(w, "Interface\tRole\tSts\tCost\tPrio.Nbr\tType")
	for _, p := range ports {
		fmt.Fprintf(w, "%s\t%s\t%s\t%d\t%d.%d\t%s\n", p.Name, stpRole(p), stateAbbrev[p.State], p.Cost, p.Priority, p.No, stpPortType(p))
	}
	w.Flush()
}

func stpInstance(out io.Writer, mode string, i stpInstanceStatus) {
	fmt.Fprintf(out, "%s\n  Spanning tree enabled protocol %s\n", i.Name, stpProtocolName[mode])
	rp, ra := fmtBID(i.RootID)
	bp, ba := fmtBID(i.BridgeID)
	fmt.Fprintf(out, "  Root ID    Priority    %d\n             Address     %s\n", rp, ra)
	if i.RootID == i.BridgeID {
		fmt.Fprintln(out, "             This bridge is the root")
	} else {
		fmt.Fprintf(out, "             Cost        %d\n", i.RootCost)
		if p := orStr(i.RootPort, i.MasterPort); p != "" {
			fmt.Fprintf(out, "             Port        %s\n", p)
		}
	}
	fmt.Fprintf(out, "             Hello Time  %d sec  Max Age %d sec  Forward Delay %d sec\n", i.RootHello, i.RootMaxAge, i.RootForwardDelay)
	fmt.Fprintf(out, "  Bridge ID  Priority    %d  (priority %d sys-id-ext %d)\n             Address     %s\n", bp, bp&0xf000, bp&0xfff, ba)
	fmt.Fprintf(out, "             Hello Time  %d sec  Max Age %d sec  Forward Delay %d sec\n\n", i.Hello, i.MaxAge, i.ForwardDelay)
	stpPortTable(out, i.Ports)
	fmt.Fprintln(out)
}

func stpShow(out io.Writer, mode string, l []stpInstanceStatus) {
	if len(l) == 0 {
		stpNone(out)
	}
	for _, i := range l {
		stpInstance(out, mode, i)
	}
}

func stpDetail(out io.Writer, st *stpStatus, l []stpInstanceStatus) {
	if len(l) == 0 {
		stpNone(out)
	}
	hold := 6
	if st.Defaults != nil {
		hold = orInt(st.Defaults.TxHold, hold)
	}
	for _, i := range l {
		bp, ba := fmtBID(i.BridgeID)
		rp, ra := fmtBID(i.RootID)
		fmt.Fprintf(out, " %s is executing the %s compatible Spanning Tree protocol\n", i.Name, stpProtocolName[st.Mode])
		fmt.Fprintf(out, "  Bridge Identifier has priority %d, sysid %d, address %s\n", bp&0xf000, bp&0xfff, ba)
		fmt.Fprintf(out, "  Configured hello time %d, max age %d, forward delay %d, transmit hold-count %d\n", i.Hello, i.MaxAge, i.ForwardDelay, hold)
		if i.RootID == i.BridgeID {
			fmt.Fprintln(out, "  We are the root of the spanning tree")
		} else {
			fmt.Fprintf(out, "  Current root has priority %d, address %s\n", rp, ra)
			if i.MasterPort != "" {
				fmt.Fprintf(out, "  Master port is %s\n", i.MasterPort)
			} else {
				fmt.Fprintf(out, "  Root port is %d (%s), cost of root path is %d\n", i.RootPortNo, i.RootPort, i.RootCost)
			}
		}
		flag := "not set"
		if i.TCActive {
			flag = "set"
		}
		fmt.Fprintf(out, "  Topology change flag %s\n  Number of topology changes %d", flag, i.TopoChanges)
		if i.TCPort != "" {
			fmt.Fprintf(out, " last change occurred %s ago\n          from %s", hms(i.TCAgo), i.TCPort)
		}
		fmt.Fprint(out, "\n\n")
		for _, p := range i.Ports {
			stpPortDetail(out, i.Name, p)
		}
	}
}

func stpPortDetail(out io.Writer, inst string, p stpPortStatus) {
	w := func(f string, a ...any) { fmt.Fprintf(out, f+"\n", a...) }
	state := p.State
	switch {
	case p.ErrDisabled:
		state = "error-disabled (BPDU guard)"
	case p.Inconsistent != "":
		state = "broken  (" + stpInconsistency[p.Inconsistent] + ")"
	}
	w(" Port %d (%s) of %s is %s %s", p.No, p.Name, inst, p.Role, state)
	w("   Port path cost %d, Port priority %d, Port Identifier %d.%d.", p.Cost, p.Priority, p.Priority, p.No)
	if p.Role != "disabled" && p.DesignRoot != "" {
		rp, ra := fmtBID(p.DesignRoot)
		bp, ba := fmtBID(p.DesignBr)
		w("   Designated root has priority %d, address %s", rp, ra)
		w("   Designated bridge has priority %d, address %s", bp, ba)
		w("   Designated port id is %d.%d, designated path cost %d", p.DesignPort>>8, p.DesignPort&0xff, p.DesignCost)
	}
	w("   Timers: message age %d, forward delay %d", p.AgeTimer, p.FwdTimer)
	w("   Number of transitions to forwarding state: %d", p.FwdTransitions)
	if p.Edge {
		w("   The port is in the portfast mode")
	}
	w("   Link type is %s", map[bool]string{true: "point-to-point", false: "shared"}[p.P2P])
	switch {
	case p.Boundary != "":
		w("   Boundary of the region: the neighbor speaks %s", p.Boundary)
	case p.Legacy:
		w("   The neighbor speaks 802.1D (STP)")
	}
	for _, x := range []struct {
		on   bool
		name string
	}{{p.BPDUGuard, "Bpdu guard"}, {p.Filter, "Bpdu filter"}, {p.RootGuard, "Root guard"}, {p.LoopGuard, "Loop guard"}} {
		if x.on {
			w("   %s is enabled", x.name)
		}
	}
	w("   BPDU: sent %d, received %d\n", p.TxBPDU, p.RxBPDU)
}

var stpInconsistency = map[string]string{"root": "Root Inconsistent", "loop": "Loop Inconsistent", "pvid": "Port VLAN ID Mismatch", "type": "Port Type Inconsistent"}

func stpMSTShow(out io.Writer, st *stpStatus, l []stpInstanceStatus) {
	if len(l) == 0 {
		stpNone(out)
	}
	id := func(s string) string {
		p, a := fmtBID(s)
		return fmt.Sprintf("address %s  priority %d (%d sysid %d)", a, p, p&0xf000, p&0xfff)
	}
	hold := 6
	if st.Defaults != nil {
		hold = orInt(st.Defaults.TxHold, hold)
	}
	for _, i := range l {
		fmt.Fprintf(out, "##### %s    vlans mapped:   %s\n", i.Name, i.VLANs)
		fmt.Fprintf(out, "Bridge        %s\n", id(i.BridgeID))
		port := func(cost string) string {
			if p := orStr(i.RootPort, i.MasterPort); p != "" {
				return fmt.Sprintf("              port    %s  %s\n", p, cost)
			}
			return ""
		}
		if i.RootID == i.BridgeID {
			fmt.Fprintf(out, "Root          this switch for %s\n", map[bool]string{true: "the CIST", false: i.Name}[i.ID == 0])
		} else {
			fmt.Fprintf(out, "Root          %s\n", id(i.RootID))
			if i.ID == 0 {
				fmt.Fprint(out, port(fmt.Sprintf("path cost %d", i.RootCost)))
			} else {
				fmt.Fprint(out, port(fmt.Sprintf("cost %d  rem hops %d", i.RootCost, i.RemainingHops)))
			}
		}
		if i.ID == 0 {
			if i.RegionalRoot == i.BridgeID {
				fmt.Fprintln(out, "Regional Root this switch")
			} else {
				fmt.Fprintf(out, "Regional Root %s\n              internal cost %d  rem hops %d\n", id(i.RegionalRoot), i.InternalCost, i.RemainingHops)
			}
			hops := 20
			if st.Region != nil {
				hops = st.Region.MaxHops
			}
			fmt.Fprintf(out, "Operational   hello time %d, forward delay %d, max age %d, txholdcount %d\n", i.RootHello, i.RootForwardDelay, i.RootMaxAge, hold)
			fmt.Fprintf(out, "Configured    hello time %d, forward delay %d, max age %d, max hops %d\n", i.Hello, i.ForwardDelay, i.MaxAge, hops)
		}
		fmt.Fprintln(out)
		stpPortTable(out, i.Ports)
		fmt.Fprintln(out)
	}
}

func stpRegion(out io.Writer, r *mstRegionStatus, digest bool) {
	fmt.Fprintf(out, "Name      [%s]\nRevision  %d     Instances configured %d\n", r.Name, r.Revision, len(r.Instances))
	if digest {
		fmt.Fprintf(out, "Digest          0x%s\n", strings.ToUpper(r.Digest))
	}
	fmt.Fprintf(out, "\nInstance  Vlans mapped\n--------  %s\n", strings.Repeat("-", 69))
	for _, i := range r.Instances {
		fmt.Fprintf(out, "%-9d %s\n", i.ID, i.VLANs)
	}
	fmt.Fprintln(out, strings.Repeat("-", 79))
}

func stpSummary(out io.Writer, st *stpStatus) {
	s := st.Defaults
	if s == nil {
		s = &STPConf{}
	}
	if st.Mode == "" {
		fmt.Fprintln(out, "Spanning tree is not configured (spanning-tree mode ...)")
	} else {
		fmt.Fprintf(out, "Switch is in %s mode\n", st.Mode)
	}
	var root []string
	for _, i := range st.Instances {
		if i.RootID == i.BridgeID {
			root = append(root, i.Name)
		}
	}
	fmt.Fprintf(out, "Root bridge for: %s\n", orStr(strings.Join(root, ", "), "none"))
	onOff := func(b bool) string {
		if b {
			return "enabled"
		}
		return "disabled"
	}
	for _, x := range []struct {
		name string
		on   bool
	}{{"Extended system ID", st.Mode == "rapid-pvst" || st.Mode == "mst"}, {"Portfast Default", s.PortFastDefault}, {"Portfast BPDU Guard Default", s.BPDUGuardDefault},
		{"Portfast BPDU Filter Default", s.BPDUFilterDefault}, {"Loopguard Default", s.LoopGuardDefault}} {
		fmt.Fprintf(out, "%-29s is %s\n", x.name, onOff(x.on))
	}
	cost := "long"
	if s.ShortCost {
		cost = "short"
	}
	fmt.Fprintf(out, "%-29s is %s\n", "Configured Pathcost method", cost)
	if st.NoTree != "" {
		fmt.Fprintf(out, "%-29s %s\n", "VLANs without a spanning tree", st.NoTree)
	}
	fmt.Fprintln(out)
	w := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
	fmt.Fprintln(w, "Name\tBlocking\tListening\tLearning\tForwarding\tSTP Active")
	var sum [5]int
	for _, i := range st.Instances {
		var n [5]int
		for _, p := range i.Ports {
			k := slices.Index([]string{"blocking", "listening", "learning", "forwarding"}, p.State)
			if k < 0 {
				continue
			}
			n[k]++
			n[4]++
		}
		for k := range n {
			sum[k] += n[k]
		}
		fmt.Fprintf(w, "%s\t%d\t%d\t%d\t%d\t%d\n", i.Name, n[0], n[1], n[2], n[3], n[4])
	}
	fmt.Fprintf(w, "%d trees\t%d\t%d\t%d\t%d\t%d\n", len(st.Instances), sum[0], sum[1], sum[2], sum[3], sum[4])
	w.Flush()
}

func stpInconsistentPorts(out io.Writer, st *stpStatus) {
	w, n := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0), 0
	fmt.Fprintln(w, "Name\tInterface\tInconsistency")
	for _, i := range st.Instances {
		for _, p := range i.Ports {
			if p.Inconsistent != "" {
				n++
				fmt.Fprintf(w, "%s\t%s\t%s\n", i.Name, p.Name, stpInconsistency[p.Inconsistent])
			}
		}
	}
	w.Flush()
	fmt.Fprintf(out, "\nNumber of inconsistent ports (segments) in the system : %d\n", n)
}

func stpBlockedPorts(out io.Writer, st *stpStatus) {
	w, n := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0), 0
	fmt.Fprintln(w, "Name\tBlocked Interfaces List")
	for _, i := range st.Instances {
		var l []string
		for _, p := range i.Ports {
			if p.State == "blocking" {
				l = append(l, p.Name)
			}
		}
		if n += len(l); len(l) > 0 {
			fmt.Fprintf(w, "%s\t%s\n", i.Name, joinPorts(l))
		}
	}
	w.Flush()
	fmt.Fprintf(out, "\nNumber of blocked ports (segments) in the system : %d\n", n)
}

func stpRoots(out io.Writer, st *stpStatus) {
	w := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
	fmt.Fprintln(w, "Name\tRoot ID\tRoot Cost\tHello Time\tMax Age\tFwd Dly\tRoot Port")
	for _, i := range st.Instances {
		p, a := fmtBID(i.RootID)
		fmt.Fprintf(w, "%s\t%d %s\t%d\t%d\t%d\t%d\t%s\n", i.Name, p, a, i.RootCost, i.RootHello, i.RootMaxAge, i.RootForwardDelay, orStr(i.RootPort, i.MasterPort))
	}
	w.Flush()
}

func stpInterface(out io.Writer, st *stpStatus, port string, detail bool) {
	w, n := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0), 0
	for _, i := range st.Instances {
		for _, p := range i.Ports {
			if linuxName(p.Name) != linuxName(port) {
				continue
			}
			if detail {
				stpPortDetail(out, i.Name, p)
			} else {
				if n == 0 {
					fmt.Fprintln(w, "Name\tRole\tSts\tCost\tPrio.Nbr\tType")
				}
				fmt.Fprintf(w, "%s\t%s\t%s\t%d\t%d.%d\t%s\n", i.Name, stpRole(p), stateAbbrev[p.State], p.Cost, p.Priority, p.No, stpPortType(p))
			}
			n++
		}
	}
	w.Flush()
	if n == 0 {
		fmt.Fprintf(out, "no spanning tree info available for %s\n", port)
	}
}

func stpShowNode() *cliNode {
	run := func(f func(c *cliCtx, st *stpStatus, a []string) error) func(*cliCtx, []string) error {
		return func(c *cliCtx, a []string) error {
			st, err := c.stpStatus()
			if err != nil {
				return err
			}
			return f(c, &st, a)
		}
	}
	all := func(stpInstanceStatus) bool { return true }
	noMST := func(c *cliCtx, st *stpStatus) bool {
		if st.Region == nil {
			fmt.Fprintln(c.out, "Switch is not in mst mode")
		}
		return st.Region == nil
	}
	mst := func(detail bool) func(*cliCtx, []string) error {
		return run(func(c *cliCtx, st *stpStatus, a []string) error {
			if noMST(c, st) {
				return nil
			}
			l := st.pick(func(i stpInstanceStatus) bool { return len(a) == 0 || strconv.Itoa(i.ID) == a[0] })
			if detail {
				stpDetail(c.out, st, l)
			} else {
				stpMSTShow(c.out, st, l)
			}
			return nil
		})
	}
	region := func(digest bool) func(*cliCtx, []string) error {
		return run(func(c *cliCtx, st *stpStatus, _ []string) error {
			if !noMST(c, st) {
				stpRegion(c.out, st.Region, digest)
			}
			return nil
		})
	}
	vlan := func(detail bool) func(*cliCtx, []string) error {
		return run(func(c *cliCtx, st *stpStatus, a []string) error {
			if l := st.ofVLAN(atoi(a[0])); detail {
				stpDetail(c.out, st, l)
			} else {
				stpShow(c.out, st.Mode, l)
			}
			return nil
		})
	}
	iface := func(detail bool) func(*cliCtx, []string) error {
		return run(func(c *cliCtx, st *stpStatus, a []string) error {
			stpInterface(c.out, st, a[0], detail)
			return nil
		})
	}
	table := func(f func(io.Writer, *stpStatus)) func(*cliCtx, []string) error {
		return run(func(c *cliCtx, st *stpStatus, _ []string) error { f(c.out, st); return nil })
	}
	return kw("spanning-tree", "Spanning tree topology",
		kw("vlan", "The spanning tree of a VLAN", param("<1-4094>", "VLAN id",
			kw("detail", "Detailed information").do(vlan(true))).do(vlan(false))),
		kw("mst", "Multiple spanning trees",
			kw("configuration", "The region: name, revision and the VLANs of each instance",
				kw("digest", "With the digest of the VLAN mapping").do(region(true))).do(region(false)),
			kw("detail", "Detailed information of every instance").do(mst(true)),
			param("<0-4094>", "Instance",
				kw("detail", "Detailed information").do(mst(true))).do(mst(false)),
		).do(mst(false)),
		kw("interface", "A port in every tree", interfaceParam("Interface name",
			kw("detail", "Detailed information").do(iface(true))).do(iface(false))),
		kw("detail", "Detailed information").do(run(func(c *cliCtx, st *stpStatus, _ []string) error { stpDetail(c.out, st, st.pick(all)); return nil })),
		kw("summary", "Mode, defaults and port states").do(table(stpSummary)),
		kw("inconsistentports", "Ports held back by a guard or a VLAN mismatch").do(table(stpInconsistentPorts)),
		kw("blockedports", "Blocked ports").do(table(stpBlockedPorts)),
		kw("root", "The root of every tree").do(table(stpRoots)),
	).do(func(c *cliCtx, _ []string) error { return c.showSpanningTree("") })
}

func stpClearNode() *cliNode {
	clr := func(c *cliCtx, a []string) error {
		path := "/api/spanning-tree/detect-protocols"
		if len(a) > 0 {
			path += "?interface=" + url.QueryEscape(linuxName(a[0]))
		}
		return c.post(path)
	}
	return kw("spanning-tree", "Spanning tree",
		kw("detected-protocols", "Speak RSTP or MSTP again on ports that fell back to 802.1D",
			kw("interface", "On one port", interfaceParam("Interface name").do(clr))).do(clr))
}
