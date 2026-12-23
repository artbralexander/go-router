package main

import (
	"fmt"
	"log/slog"
	"maps"
	"slices"
	"strconv"
	"strings"
	"sync"
)

// The IOS grammar of the spanning tree: "spanning-tree ..." in global, interface and MST
// configuration mode, its rendering, and what "configure terminal" does with VLAN and
// instance lists.

const modeMST = "config-mst"

func init() { modePrompt[modeMST] = "config-mst" }

func (b *iosB) mst() *MSTConf {
	s := b.stp()
	if s.MST == nil {
		s.MST = &MSTConf{}
	}
	return s.MST
}

func (b *iosB) mstInst(id int) *MSTInstance {
	m := b.mst()
	for i := range m.Instances {
		if m.Instances[i].ID == id {
			return &m.Instances[i]
		}
	}
	m.Instances = append(m.Instances, MSTInstance{ID: id})
	return &m.Instances[len(m.Instances)-1]
}

func (b *iosB) stpVLAN(id int) *STPVLANConf {
	s := b.stp()
	for i := range s.VLANs {
		if s.VLANs[i].ID == id {
			return &s.VLANs[i]
		}
	}
	s.VLANs = append(s.VLANs, STPVLANConf{ID: id})
	return &s.VLANs[len(s.VLANs)-1]
}

// stpIDs reads "10,20,30-40"; lo is the smallest number allowed.
func stpIDs(s string, lo int) ([]int, error) {
	seen := map[int]bool{}
	for _, part := range strings.Split(s, ",") {
		from, to, isRange := strings.Cut(part, "-")
		a, err := strconv.Atoi(from)
		z := a
		if err == nil && isRange {
			z, err = strconv.Atoi(to)
		}
		if err != nil || a < lo || z > 4094 || a > z {
			return nil, fmt.Errorf("bad list %q: numbers and ranges from %d to 4094, as in 10,20,30-40", s, lo)
		}
		for v := a; v <= z; v++ {
			seen[v] = true
		}
	}
	return slices.Sorted(maps.Keys(seen)), nil
}

var stpWarnAlias sync.Once

// settleSTP reads "spanning-tree mode rapid-pvst" as the version that wrote the text meant
// it. Until there were trees per VLAN it was another name of rstp; text that means a tree
// per VLAN has "spanning-tree extend system-id" too, as every Cisco switch writes it.
func (b *iosB) settleSTP() {
	if b.c.L2 == nil || b.c.L2.STP == nil {
		return
	}
	if s := b.c.L2.STP; s.Mode == "rapid-pvst" && !s.ExtendSystemID {
		s.Mode = "rstp"
		stpWarnAlias.Do(func() {
			slog.Warn("\"spanning-tree mode rapid-pvst\" without \"spanning-tree extend system-id\" is read as in earlier versions: mode rstp, one tree for all VLANs; add that line for a tree per VLAN", "proto", "stp")
		})
	}
}

// stpGlobalNodes are the commands after "spanning-tree" in global configuration mode,
// besides mode, priority and the timers (ios_l2.go).
func stpGlobalNodes() []*cliNode {
	flag := func(f func(s *STPConf)) func(*iosB, []string) error {
		return func(b *iosB, _ []string) error { f(b.stp()); return nil }
	}
	vlan := func(f func(v *STPVLANConf, t []string)) func(*iosB, []string) error {
		return func(b *iosB, t []string) error {
			ids, err := stpIDs(t[2], 1)
			for _, id := range ids {
				f(b.stpVLAN(id), t)
			}
			return err
		}
	}
	inst := func(f func(i *MSTInstance, t []string)) func(*iosB, []string) error {
		return func(b *iosB, t []string) error {
			ids, err := stpIDs(t[2], 0)
			for _, id := range ids {
				f(b.mstInst(id), t)
			}
			return err
		}
	}
	mst := func(f func(m *MSTConf, v int)) func(*iosB, []string) error {
		return func(b *iosB, t []string) error { f(b.mst(), atoi(t[3])); return nil }
	}
	num := func(t []string) *int { v := atoi(t[4]); return &v }
	portfast := func() []*cliNode {
		return []*cliNode{
			kw("default", "Enable portfast on every access port").set(flag(func(s *STPConf) { s.PortFastDefault = true })),
			kw("bpduguard", "Portfast BPDU guard",
				kw("default", "Enable BPDU guard on every portfast port").set(flag(func(s *STPConf) { s.BPDUGuardDefault = true }))),
			kw("bpdufilter", "Portfast BPDU filter",
				kw("default", "Send no BPDUs from portfast ports that hear none").set(flag(func(s *STPConf) { s.BPDUFilterDefault = true }))),
		}
	}
	return []*cliNode{
		kw("extend", "Spanning tree 802.1t extensions",
			kw("system-id", "Bridge priorities carry the VLAN or instance; with mode rapid-pvst: one tree per VLAN").set(flag(func(s *STPConf) { s.ExtendSystemID = true }))),
		kw("portfast", "Spanning tree portfast options",
			append(portfast(), kw("edge", "Portfast edge options (IOS XE; the same as without the word)", portfast()...))...),
		kw("loopguard", "Spanning tree loopguard options",
			kw("default", "Enable loop guard on every port without another guard").set(flag(func(s *STPConf) { s.LoopGuardDefault = true }))),
		kw("pathcost", "Spanning tree path cost options",
			kw("method", "How path costs follow from link speeds",
				kw("long", "32 bit costs (the default)").set(flag(func(s *STPConf) { s.ShortCost = false })),
				kw("short", "16 bit costs (802.1D-1998), for modes rstp and rapid-pvst").set(flag(func(s *STPConf) { s.ShortCost = true })))),
		kw("transmit", "Spanning tree transmit parameters",
			kw("hold-count", "BPDUs a port may send per second",
				param("<1-20>", "BPDUs (default 6)").set(func(b *iosB, t []string) error { b.stp().TxHold = atoi(t[3]); return nil }))),
		kw("vlan", "Spanning tree of VLANs (mode rapid-pvst)",
			param("WORD", "VLAN IDs, e.g. 10,20,30-40",
				kw("priority", "Bridge priority in the VLANs",
					param("<0-61440>", "Priority, a multiple of 4096").set(vlan(func(v *STPVLANConf, t []string) { v.Priority, v.Root = num(t), "" }))),
				kw("root", "Make this switch the root of the VLANs",
					kw("primary", "Priority 24576").set(vlan(func(v *STPVLANConf, t []string) { v.Priority, v.Root = nil, t[4] })),
					kw("secondary", "Priority 28672, to take over from the primary root").set(vlan(func(v *STPVLANConf, t []string) { v.Priority, v.Root = nil, t[4] }))),
				kw("forward-time", "Forward delay in seconds",
					param("<4-30>", "Seconds").set(vlan(func(v *STPVLANConf, t []string) { v.ForwardTime = atoi(t[4]) }))),
				kw("hello-time", "Hello interval in seconds",
					param("<1-10>", "Seconds").set(vlan(func(v *STPVLANConf, t []string) { v.HelloTime = atoi(t[4]) }))),
				kw("max-age", "Maximum age in seconds",
					param("<6-40>", "Seconds").set(vlan(func(v *STPVLANConf, t []string) { v.MaxAge = atoi(t[4]) }))),
			).negatable().set(func(b *iosB, t []string) error {
				ids, err := stpIDs(t[len(t)-1], 1)
				for _, id := range ids {
					b.stpVLAN(id).Off = t[0] == "no"
				}
				return err
			})),
		kw("mst", "Multiple spanning tree (mode mst)",
			kw("configuration", "Enter MST configuration mode").enter(modeMST).set(func(b *iosB, _ []string) error { b.mst(); return nil }),
			kw("forward-time", "Forward delay in seconds",
				param("<4-30>", "Seconds").set(mst(func(m *MSTConf, v int) { m.ForwardTime = v }))),
			kw("hello-time", "Hello interval in seconds",
				param("<1-10>", "Seconds").set(mst(func(m *MSTConf, v int) { m.HelloTime = v }))),
			kw("max-age", "Maximum age in seconds",
				param("<6-40>", "Seconds").set(mst(func(m *MSTConf, v int) { m.MaxAge = v }))),
			kw("max-hops", "Bridges a BPDU passes in the region before it expires",
				param("<1-255>", "Hops (default 20)").set(mst(func(m *MSTConf, v int) { m.MaxHops = v }))),
			param("WORD", "Instances, e.g. 0,2-4",
				kw("priority", "Bridge priority in the instances",
					param("<0-61440>", "Priority, a multiple of 4096").set(inst(func(i *MSTInstance, t []string) { i.Priority, i.Root = num(t), "" }))),
				kw("root", "Make this switch the root of the instances",
					kw("primary", "Priority 24576").set(inst(func(i *MSTInstance, t []string) { i.Priority, i.Root = nil, t[4] })),
					kw("secondary", "Priority 28672, to take over from the primary root").set(inst(func(i *MSTInstance, t []string) { i.Priority, i.Root = nil, t[4] }))))),
	}
}

// mstMode is the grammar of "spanning-tree mst configuration".
func mstMode() *cliNode {
	return kw("", "",
		kw("name", "Name of the region",
			param("WORD", "At most 32 characters, the same on every switch of the region").set(func(b *iosB, t []string) error { b.mst().Name = t[1]; return nil })),
		kw("revision", "Revision number of the region's configuration",
			param("<0-65535>", "The same on every switch of the region").set(func(b *iosB, t []string) error { b.mst().Revision = atoi(t[1]); return nil })),
		kw("instance", "Map VLANs to an MST instance",
			param("<1-4094>", "MST instance",
				kw("vlan", "VLANs of the instance",
					param("WORD", "VLAN IDs, e.g. 10,20,30-40").set(func(b *iosB, t []string) error {
						ids, err := stpIDs(t[3], 1)
						if err != nil {
							return err
						}
						m := b.mst()
						b.mstInst(atoi(t[1]))
						for i := range m.Instances { // a VLAN is in one instance: the last line has it
							x := &m.Instances[i]
							var have []int
							if x.VLANs != "" {
								have, _ = stpVLANList(x.VLANs)
							}
							have = slices.DeleteFunc(have, func(v int) bool { return slices.Contains(ids, v) })
							if x.ID == atoi(t[1]) {
								have = append(have, ids...)
								slices.Sort(have)
							}
							x.VLANs = ""
							if len(have) > 0 {
								x.VLANs = stpVLANText(have)
							}
						}
						return nil
					})))),
	)
}

// stpIfNodes are the commands after "spanning-tree" in interface configuration mode,
// besides cost and port-priority (ios_l2.go).
func stpIfNodes() []*cliNode {
	port := func(f func(p *L2Port)) func(*iosB, []string) error {
		return func(b *iosB, _ []string) error { f(b.l2Port(b.iface)); return nil }
	}
	guard := func(root, loop, none bool) func(*iosB, []string) error {
		return port(func(p *L2Port) { p.RootGuard, p.LoopGuard, p.GuardNone = root, loop, none })
	}
	trees := func(help string, lo int, list func(p *L2Port) *[]STPPortTree) *cliNode {
		set := func(f func(x *STPPortTree, v int)) func(*iosB, []string) error {
			return func(b *iosB, t []string) error {
				ids, err := stpIDs(t[2], lo)
				l := list(b.l2Port(b.iface))
				for _, id := range ids {
					i := slices.IndexFunc(*l, func(x STPPortTree) bool { return x.ID == id })
					if i < 0 {
						*l, i = append(*l, STPPortTree{ID: id}), len(*l)
					}
					f(&(*l)[i], atoi(t[4]))
				}
				return err
			}
		}
		return param("WORD", help,
			kw("cost", "Path cost of the port", param("<1-200000000>", "Path cost").set(set(func(x *STPPortTree, v int) { x.Cost = v }))),
			kw("port-priority", "Priority of the port", param("<0-240>", "Priority in steps of 16").set(set(func(x *STPPortTree, v int) { x.Priority = &v }))))
	}
	return []*cliNode{
		kw("portfast", "Enable an interface to move directly to forwarding on link up",
			kw("disable", "Disable portfast for this interface").set(port(func(p *L2Port) { p.PortFast, p.PortFastOff = false, true })).key(2),
			kw("edge", "Enable portfast (IOS XE; the same as portfast)",
				kw("trunk", "Enable portfast on a trunk (the same as portfast)").set(port(func(p *L2Port) { p.PortFast, p.PortFastOff = true, false })).key(2),
			).set(port(func(p *L2Port) { p.PortFast, p.PortFastOff = true, false })).key(2),
			kw("trunk", "Enable portfast on a trunk (the same as portfast)").set(port(func(p *L2Port) { p.PortFast, p.PortFastOff = true, false })).key(2),
		).set(port(func(p *L2Port) { p.PortFast, p.PortFastOff = true, false })).key(2),
		kw("bpduguard", "Don't accept BPDUs on this interface",
			kw("enable", "Enable BPDU guard").set(port(func(p *L2Port) { p.BPDUGuard, p.BPDUGuardOff = true, false })),
			kw("disable", "Disable BPDU guard, whatever the default is").set(port(func(p *L2Port) { p.BPDUGuard, p.BPDUGuardOff = false, true }))),
		kw("bpdufilter", "Don't send or receive BPDUs on this interface",
			kw("enable", "Enable BPDU filtering: no spanning tree on this port").set(port(func(p *L2Port) { p.BPDUFilter, p.BPDUFilterOff = true, false })),
			kw("disable", "Disable BPDU filtering, whatever the default is").set(port(func(p *L2Port) { p.BPDUFilter, p.BPDUFilterOff = false, true }))),
		kw("guard", "Change an interface's spanning tree guard mode",
			kw("root", "Disable root-port role (root guard)").set(guard(true, false, false)),
			kw("loop", "Block the port when it stops hearing BPDUs (loop guard)").set(guard(false, true, false)),
			kw("none", "No guard, whatever the default is").set(guard(false, false, true))),
		kw("link-type", "Specify a link type for spanning tree protocol use",
			kw("point-to-point", "Consider the interface as point-to-point").set(port(func(p *L2Port) { p.STPLink = "point-to-point" })),
			kw("shared", "Consider the interface as shared").set(port(func(p *L2Port) { p.STPLink = "shared" }))),
		kw("vlan", "Cost and priority in VLANs (mode rapid-pvst)", trees("VLAN IDs, e.g. 10,20,30-40", 1, func(p *L2Port) *[]STPPortTree { return &p.STPVLANs })),
		kw("mst", "Cost and priority in MST instances (mode mst)", trees("Instances, e.g. 0,2-4", 0, func(p *L2Port) *[]STPPortTree { return &p.STPMST })),
	}
}

// ---------------------------------------------------------------- rendering

// stpGrouped returns one line per value: "HEAD LIST PARAM VALUE" for the numbers that have it.
func stpGrouped(head string, ids []int, tail func(id int) string) []string {
	by := map[string][]int{}
	var order []string
	for _, id := range ids {
		if t := tail(id); t != "" {
			if by[t] == nil {
				order = append(order, t)
			}
			by[t] = append(by[t], id)
		}
	}
	var out []string
	for _, t := range order {
		out = append(out, head+" "+strings.Join(vlanRanges(by[t]), ",")+" "+t)
	}
	return out
}

func stpPrioText(p *int, root string) string {
	switch {
	case p != nil:
		return "priority " + strconv.Itoa(*p)
	case root != "":
		return "root " + root
	}
	return ""
}

func stpNumText(word string, v int) string {
	if v == 0 {
		return ""
	}
	return word + " " + strconv.Itoa(v)
}

// renderSTPMore writes the global lines after mode, priority and the timers.
func renderSTPMore(w func(int, string, ...any), s *STPConf) {
	for _, x := range []struct {
		on   bool
		line string
	}{{s.ExtendSystemID || s.Mode == "rapid-pvst", "extend system-id"}, {s.PortFastDefault, "portfast default"}, {s.BPDUGuardDefault, "portfast bpduguard default"},
		{s.BPDUFilterDefault, "portfast bpdufilter default"}, {s.LoopGuardDefault, "loopguard default"}, {s.ShortCost, "pathcost method short"}} {
		if x.on {
			w(0, "spanning-tree %s", x.line)
		}
	}
	if s.TxHold != 0 {
		w(0, "spanning-tree transmit hold-count %d", s.TxHold)
	}
	lines := func(l []string) {
		for _, x := range l {
			w(0, "%s", x)
		}
	}
	if off := s.offVLANs(); len(off) > 0 {
		w(0, "no spanning-tree vlan %s", stpVLANText(off))
	}
	vlans := map[int]STPVLANConf{}
	for _, v := range s.VLANs {
		vlans[v.ID] = v
	}
	ids := slices.Sorted(maps.Keys(vlans))
	for _, tail := range []func(v STPVLANConf) string{
		func(v STPVLANConf) string { return stpPrioText(v.Priority, v.Root) },
		func(v STPVLANConf) string { return stpNumText("forward-time", v.ForwardTime) },
		func(v STPVLANConf) string { return stpNumText("hello-time", v.HelloTime) },
		func(v STPVLANConf) string { return stpNumText("max-age", v.MaxAge) },
	} {
		lines(stpGrouped("spanning-tree vlan", ids, func(id int) string { return tail(vlans[id]) }))
	}
	m := s.MST
	if m == nil {
		return
	}
	insts := map[int]MSTInstance{}
	mapped := false
	for _, i := range m.Instances {
		insts[i.ID] = i
		mapped = mapped || i.VLANs != ""
	}
	ids = slices.Sorted(maps.Keys(insts))
	if m.Name != "" || m.Revision != 0 || mapped {
		w(0, "spanning-tree mst configuration")
		if m.Name != "" {
			w(1, "name %s", m.Name)
		}
		if m.Revision != 0 {
			w(1, "revision %d", m.Revision)
		}
		for _, id := range ids {
			if v := insts[id].VLANs; v != "" {
				w(1, "instance %d vlan %s", id, v)
			}
		}
	}
	for _, x := range []string{stpNumText("forward-time", m.ForwardTime), stpNumText("hello-time", m.HelloTime), stpNumText("max-age", m.MaxAge), stpNumText("max-hops", m.MaxHops)} {
		if x != "" {
			w(0, "spanning-tree mst %s", x)
		}
	}
	lines(stpGrouped("spanning-tree mst", ids, func(id int) string { return stpPrioText(insts[id].Priority, insts[id].Root) }))
}

// stpInterfaceLines are the port's lines beside portfast, bpduguard enable, guard root,
// cost and port-priority.
func stpInterfaceLines(p L2Port) []string {
	var out []string
	for _, x := range []struct {
		on   bool
		line string
	}{{p.PortFastOff, "portfast disable"}, {p.BPDUGuardOff, "bpduguard disable"}, {p.BPDUFilter, "bpdufilter enable"}, {p.BPDUFilterOff, "bpdufilter disable"},
		{p.LoopGuard, "guard loop"}, {p.GuardNone, "guard none"}, {p.STPLink != "", "link-type " + p.STPLink}} {
		if x.on {
			out = append(out, "spanning-tree "+x.line)
		}
	}
	for _, l := range []struct {
		head  string
		trees []STPPortTree
	}{{"spanning-tree vlan", p.STPVLANs}, {"spanning-tree mst", p.STPMST}} {
		by := map[int]STPPortTree{}
		for _, t := range l.trees {
			by[t.ID] = t
		}
		ids := slices.Sorted(maps.Keys(by))
		out = append(out, stpGrouped(l.head, ids, func(id int) string { return stpNumText("cost", by[id].Cost) })...)
		out = append(out, stpGrouped(l.head, ids, func(id int) string {
			if v := by[id].Priority; v != nil {
				return "port-priority " + strconv.Itoa(*v)
			}
			return ""
		})...)
	}
	return out
}

// ---------------------------------------------------------------- lists in a session

// stpListLine takes a line with a list apart: "spanning-tree vlan 10,20 priority 4096" is
// head "spanning-tree vlan", the numbers, param "priority" and value "4096".
type stpListLine struct {
	head  string
	ids   []int
	param string // "" for "no spanning-tree vlan LIST"
	value string
}

func parseSTPListLine(mode string, t []string) (l stpListLine, ok bool, err error) {
	switch {
	case (mode == modeGlobal || mode == modeIf) && len(t) >= 3 && t[0] == "spanning-tree" && (t[1] == "vlan" || t[1] == "mst"):
		if t[2] == "" || t[2][0] < '0' || t[2][0] > '9' {
			return l, false, nil // mst configuration, hello-time ...
		}
		lo := 1
		if t[1] == "mst" {
			lo = 0
		}
		l.head = t[0] + " " + t[1]
		l.ids, err = stpIDs(t[2], lo)
		if len(t) > 3 {
			l.param = t[3]
		}
		if len(t) > 4 {
			l.value = t[4]
		}
		return l, true, err
	case mode == modeMST && len(t) >= 2 && t[0] == "instance":
		l.head, l.param = "instance", "vlan"
		if l.value = t[1]; len(t) > 3 {
			l.ids, err = stpIDs(t[3], 1)
		}
		return l, true, err
	}
	return l, false, nil
}

func (l stpListLine) text() string {
	ids := strings.Join(vlanRanges(l.ids), ",")
	if l.head == "instance" {
		return "instance " + l.value + " vlan " + ids
	}
	return strings.TrimRight(l.head+" "+ids+" "+l.param+" "+l.value, " ")
}

// group is what one number can have only once: a priority or a root role.
func (l stpListLine) group() string {
	if l.param == "root" {
		return "priority"
	}
	return l.param
}

// stpEdit keeps the lines with VLAN or instance lists of the session in order: a typed line
// takes its numbers out of the lines that say something else about them, "no" takes
// them out only. It also adds what makes "mode rapid-pvst" mean a tree per VLAN (settleSTP).
func (s *cfgSession) stpEdit(canon []string, no bool) (handled bool, removed int, err error) {
	const marker = "spanning-tree extend system-id"
	list := s.container()
	if !no && s.mode() == modeGlobal && strings.Join(canon, " ") == "spanning-tree mode rapid-pvst" {
		if !slices.ContainsFunc(*list, func(l *cfgLine) bool { return l.text == marker }) {
			*list = append(*list, &cfgLine{text: marker})
		}
		return false, 0, nil
	}
	want, ok, err := parseSTPListLine(s.mode(), canon)
	if !ok || err != nil {
		return ok, 0, err
	}
	off := want.param == "" && want.head == "spanning-tree vlan" && s.mode() == modeGlobal
	if want.param == "" && !off && !no {
		return false, 0, nil
	}
	const offHead = "no spanning-tree vlan"
	merged := slices.Clone(want.ids)
	*list = slices.DeleteFunc(*list, func(l *cfgLine) bool {
		if off {
			// "no spanning-tree vlan LIST" is the setting, "spanning-tree vlan LIST" ends it
			v, ok := strings.CutPrefix(l.text, offHead+" ")
			if !ok {
				return false
			}
			ids, _ := stpIDs(v, 1)
			if no {
				merged = append(merged, ids...)
				return true
			}
			left := slices.DeleteFunc(ids, func(v int) bool { return slices.Contains(want.ids, v) })
			l.text = offHead + " " + strings.Join(vlanRanges(left), ",")
			return len(left) == 0
		}
		have, ok, err := parseSTPListLine(s.mode(), strings.Fields(l.text))
		if !ok || err != nil || have.head != want.head || want.param != "" && have.group() != want.group() {
			return false
		}
		if no && want.head == "instance" {
			if have.value != want.value {
				return false // "no instance 2 vlan 10" leaves instance 1 alone
			}
			if want.ids == nil { // "no instance 2"
				removed += len(have.ids)
				return true
			}
		}
		if !no && have.param == want.param && have.value == want.value {
			merged = append(merged, have.ids...)
			return true
		}
		left := slices.DeleteFunc(slices.Clone(have.ids), func(v int) bool { return slices.Contains(want.ids, v) })
		removed += len(have.ids) - len(left)
		have.ids = left
		if len(left) > 0 {
			l.text = have.text()
		}
		return len(left) == 0
	})
	slices.Sort(merged)
	merged = slices.Compact(merged)
	switch {
	case off && no:
		*list = append(*list, &cfgLine{text: offHead + " " + strings.Join(vlanRanges(merged), ",")})
		return true, len(merged), nil
	case !off && !no:
		want.ids = merged
		*list = append(*list, &cfgLine{text: want.text()})
	}
	return true, removed, nil
}

// stpSpelling gives "portfast edge [trunk]", "portfast trunk" and the global "portfast edge
// ... default" the form that is shown.
func stpSpelling(mode string, t []string) []string {
	if len(t) < 3 || t[0] != "spanning-tree" || t[1] != "portfast" || t[2] != "edge" && t[2] != "trunk" {
		return t
	}
	if mode == modeIf {
		return t[:2]
	}
	return append(slices.Clone(t[:2]), t[3:]...)
}
