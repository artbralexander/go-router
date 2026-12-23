package main

import (
	"fmt"
	"reflect"
	"slices"
	"strings"
)

// Spanning tree settings beside the first ones in l2_config.go: MST regions, per-VLAN
// trees, global defaults and the guards of a port. See docs/layer2.md, "Spanning tree".

// stpMaxTrees limits the trees of mode rapid-pvst: every VLAN sends its own BPDUs on
// every trunk every two seconds.
const stpMaxTrees = 512

type stpMore struct {
	// ExtendSystemID is "spanning-tree extend system-id", which Cisco switches write into
	// every configuration. In IOS text it also marks a configuration whose "mode
	// rapid-pvst" means a tree per VLAN: before that mode existed the word was accepted as
	// another name of rstp, and text without this line still reads that way (settleSTP).
	ExtendSystemID    bool          `json:"extend_system_id,omitempty"`
	TxHold            int           `json:"transmit_hold_count,omitempty"` // BPDUs per second (default 6)
	ShortCost         bool          `json:"pathcost_short,omitempty"`      // 16 bit path costs (rstp, rapid-pvst)
	PortFastDefault   bool          `json:"portfast_default,omitempty"`    // on access ports
	BPDUGuardDefault  bool          `json:"bpduguard_default,omitempty"`   // on portfast ports
	BPDUFilterDefault bool          `json:"bpdufilter_default,omitempty"`  // on portfast ports
	LoopGuardDefault  bool          `json:"loopguard_default,omitempty"`
	VLANs             []STPVLANConf `json:"vlans,omitempty"`
	MST               *MSTConf      `json:"mst,omitempty"`
}

// STPVLANConf holds "spanning-tree vlan N ..." (mode rapid-pvst).
type STPVLANConf struct {
	ID          int    `json:"id"`
	Off         bool   `json:"off,omitempty"` // "no spanning-tree vlan N"
	Priority    *int   `json:"priority,omitempty"`
	Root        string `json:"root,omitempty"` // primary or secondary
	ForwardTime int    `json:"forward_time,omitempty"`
	HelloTime   int    `json:"hello_time,omitempty"`
	MaxAge      int    `json:"max_age,omitempty"`
}

func (v STPVLANConf) empty() bool {
	return !v.Off && v.Priority == nil && v.Root == "" && v.ForwardTime == 0 && v.HelloTime == 0 && v.MaxAge == 0
}

// MSTConf is the region ("spanning-tree mst configuration") and "spanning-tree mst ...".
type MSTConf struct {
	Name      string        `json:"name,omitempty"`
	Revision  int           `json:"revision,omitempty"`
	Instances []MSTInstance `json:"instances,omitempty"`
	MaxHops   int           `json:"max_hops,omitempty"`
	// timers of mode mst; 0 takes the ones of every mode
	ForwardTime int `json:"forward_time,omitempty"`
	HelloTime   int `json:"hello_time,omitempty"`
	MaxAge      int `json:"max_age,omitempty"`
}

// MSTInstance maps VLANs to an instance and holds this bridge's priority in it. Instance 0
// (the CIST) has every VLAN that no other instance names; its list stays empty.
type MSTInstance struct {
	ID       int    `json:"id"`
	VLANs    string `json:"vlans,omitempty"`
	Priority *int   `json:"priority,omitempty"`
	Root     string `json:"root,omitempty"`
}

// stpPortMore are the settings of a port beside portfast, bpduguard, guard root, cost and
// port-priority.
type stpPortMore struct {
	PortFastOff   bool          `json:"portfast_disable,omitempty"`
	BPDUGuardOff  bool          `json:"bpdu_guard_disable,omitempty"`
	BPDUFilter    bool          `json:"bpdu_filter,omitempty"`
	BPDUFilterOff bool          `json:"bpdu_filter_disable,omitempty"`
	LoopGuard     bool          `json:"loop_guard,omitempty"`
	GuardNone     bool          `json:"guard_none,omitempty"`
	STPLink       string        `json:"stp_link_type,omitempty"` // point-to-point or shared
	STPVLANs      []STPPortTree `json:"stp_vlans,omitempty"`     // mode rapid-pvst
	STPMST        []STPPortTree `json:"stp_mst,omitempty"`       // mode mst
}

// STPPortTree is a port's cost and priority in one VLAN or MST instance.
type STPPortTree struct {
	ID       int  `json:"id"`
	Cost     int  `json:"cost,omitempty"`
	Priority *int `json:"priority,omitempty"`
}

var stpRootPriority = map[string]int{"primary": 24576, "secondary": 28672}

func validSTPPriority(p *int, root string) error {
	if p != nil && (*p < 0 || *p > 61440 || *p%4096 != 0) {
		return fmt.Errorf("priority must be a multiple of 4096 up to 61440")
	}
	if root != "" && stpRootPriority[root] == 0 {
		return fmt.Errorf("root must be primary or secondary")
	}
	if p != nil && root != "" {
		return fmt.Errorf("priority and root exclude each other")
	}
	return nil
}

func validSTPTimers(fwd, hello, age int) error {
	if fwd != 0 && (fwd < 4 || fwd > 30) || hello != 0 && (hello < 1 || hello > 10) || age != 0 && (age < 6 || age > 40) {
		return fmt.Errorf("timers: forward-time 4-30, hello-time 1-10, max-age 6-40")
	}
	return nil
}

// validateMore checks the settings and brings them into their one form.
func (s *STPConf) validateMore(cfg *Config) error {
	if s.Mode == "rapid-pvst" {
		s.ExtendSystemID = true
	}
	if s.TxHold < 0 || s.TxHold > 20 {
		return fmt.Errorf("spanning-tree transmit hold-count must be 1-20")
	}
	slices.SortFunc(s.VLANs, func(a, b STPVLANConf) int { return a.ID - b.ID })
	s.VLANs = slices.DeleteFunc(s.VLANs, STPVLANConf.empty)
	for i, v := range s.VLANs {
		if v.ID < 1 || v.ID > 4094 || i > 0 && s.VLANs[i-1].ID == v.ID {
			return fmt.Errorf("spanning-tree vlan %d is outside 1-4094 or named twice", v.ID)
		}
		if err := validSTPPriority(v.Priority, v.Root); err != nil {
			return fmt.Errorf("spanning-tree vlan %d: %w", v.ID, err)
		}
		if err := validSTPTimers(v.ForwardTime, v.HelloTime, v.MaxAge); err != nil {
			return fmt.Errorf("spanning-tree vlan %d: %w", v.ID, err)
		}
	}
	if len(s.VLANs) == 0 {
		s.VLANs = nil
	}
	if err := s.MST.validate(); err != nil {
		return fmt.Errorf("spanning-tree mst: %w", err)
	}
	if s.MST != nil && reflect.DeepEqual(*s.MST, MSTConf{}) {
		s.MST = nil // "spanning-tree mst configuration" with nothing in it
	}
	if s.Mode == "rapid-pvst" {
		if n := len(stpVLANs(cfg)); n > stpMaxTrees {
			return fmt.Errorf("spanning-tree mode rapid-pvst: %d VLANs, at most %d can have a tree (mode mst has no such limit, \"no spanning-tree vlan LIST\" takes VLANs out)", n, stpMaxTrees)
		}
	}
	return nil
}

func (m *MSTConf) validate() error {
	if m == nil {
		return nil
	}
	if len(m.Name) > 32 || strings.ContainsAny(m.Name, " \t\r\n") {
		return fmt.Errorf("name must be one word of at most 32 characters")
	}
	if m.Revision < 0 || m.Revision > 65535 || m.MaxHops < 0 || m.MaxHops > 255 {
		return fmt.Errorf("revision 0-65535, max-hops 1-255")
	}
	if err := validSTPTimers(m.ForwardTime, m.HelloTime, m.MaxAge); err != nil {
		return err
	}
	slices.SortFunc(m.Instances, func(a, b MSTInstance) int { return a.ID - b.ID })
	m.Instances = slices.DeleteFunc(m.Instances, func(i MSTInstance) bool { return i.VLANs == "" && i.Priority == nil && i.Root == "" })
	if len(m.Instances) == 0 {
		m.Instances = nil
	}
	seen, active := map[int]int{}, 0
	for i := range m.Instances {
		x := &m.Instances[i]
		if x.ID < 0 || x.ID > 4094 || i > 0 && m.Instances[i-1].ID == x.ID {
			return fmt.Errorf("instance %d is outside 0-4094 or defined twice", x.ID)
		}
		if err := validSTPPriority(x.Priority, x.Root); err != nil {
			return fmt.Errorf("instance %d: %w", x.ID, err)
		}
		if x.VLANs == "" {
			continue
		}
		if x.ID == 0 {
			return fmt.Errorf("instance 0 has the VLANs that no other instance names: they are not listed")
		}
		ids, err := stpVLANList(x.VLANs)
		if err != nil {
			return fmt.Errorf("instance %d: %w", x.ID, err)
		}
		x.VLANs = stpVLANText(ids)
		for _, v := range ids {
			if o, dup := seen[v]; dup {
				return fmt.Errorf("vlan %d is in instances %d and %d", v, o, x.ID)
			}
			seen[v] = x.ID
		}
		if active++; active > mstMaxInstances {
			return fmt.Errorf("at most %d instances besides instance 0", mstMaxInstances)
		}
	}
	return nil
}

// validateSTP checks a port's settings; the older ones are checked in L2Config.validate.
func (p *L2Port) validateSTP() error {
	switch p.STPLink {
	case "", "point-to-point", "shared":
	default:
		return fmt.Errorf("spanning-tree link-type must be point-to-point or shared")
	}
	n := 0
	for _, on := range []bool{p.RootGuard, p.LoopGuard, p.GuardNone} {
		if on {
			n++
		}
	}
	if n > 1 || p.PortFast && p.PortFastOff || p.BPDUGuard && p.BPDUGuardOff || p.BPDUFilter && p.BPDUFilterOff {
		return fmt.Errorf("contradicting spanning-tree settings")
	}
	for _, l := range []*[]STPPortTree{&p.STPVLANs, &p.STPMST} {
		lo := 1
		if l == &p.STPMST {
			lo = 0
		}
		slices.SortFunc(*l, func(a, b STPPortTree) int { return a.ID - b.ID })
		*l = slices.DeleteFunc(*l, func(t STPPortTree) bool { return t.Cost == 0 && t.Priority == nil })
		for i, t := range *l {
			if t.ID < lo || t.ID > 4094 || i > 0 && (*l)[i-1].ID == t.ID {
				return fmt.Errorf("spanning-tree instance or VLAN %d is out of range or named twice", t.ID)
			}
			if t.Cost < 0 || t.Cost > 200000000 || t.Priority != nil && (*t.Priority < 0 || *t.Priority > 240 || *t.Priority%16 != 0) {
				return fmt.Errorf("spanning-tree cost 1-200000000, port-priority 0-240 in steps of 16")
			}
		}
		if len(*l) == 0 {
			*l = nil
		}
	}
	return nil
}

// stpVLANList reads a VLAN list that names VLANs ("all" and "none" are not lists here).
func stpVLANList(s string) ([]int, error) {
	if s = strings.TrimSpace(s); s == "" || s == "all" || s == "none" {
		return nil, fmt.Errorf("bad VLAN list %q", s)
	}
	return parseVLANList(s)
}

func stpVLANText(ids []int) string {
	if len(ids) == 4094 {
		return "1-4094"
	}
	return formatVLANList(ids)
}

// ---------------------------------------------------------------- settings for the engines

// engineSTP reports whether bgprouter runs the spanning tree of the switch bridge itself.
func (l *L2Config) engineSTP() bool {
	return l != nil && l.STP != nil && l.STP.Mode != "stp"
}

// perVLANSTP reports whether the mode has port states per VLAN.
func (l *L2Config) perVLANSTP() bool {
	return l != nil && l.STP != nil && (l.STP.Mode == "mst" || l.STP.Mode == "rapid-pvst")
}

// stpVLANs are the VLANs that get a tree in mode rapid-pvst: those that exist on this
// switch (vlan N, access and native VLANs, SVIs, VLAN 1), without "no spanning-tree vlan".
func stpVLANs(cfg *Config) []int {
	l := cfg.L2
	have := map[int]bool{1: true}
	for _, v := range l.VLANs {
		have[v.ID] = true
	}
	for i := range l.Ports {
		switch p := &l.Ports[i]; {
		case p.Mode == "trunk":
			have[p.native()] = true
		case p.isSwitchport():
			have[p.access()] = true
		}
	}
	for _, ic := range cfg.Interfaces {
		if m := sviRE.FindStringSubmatch(ic.Name); m != nil {
			have[atoi(m[1])] = true
		}
	}
	if l.STP != nil {
		for _, v := range l.STP.VLANs {
			if v.Off {
				delete(have, v.ID)
			}
		}
	}
	out := make([]int, 0, len(have))
	for v := range have {
		out = append(out, v)
	}
	slices.Sort(out)
	return out
}

func (s *STPConf) offVLANs() []int {
	var out []int
	for _, v := range s.VLANs {
		if v.Off {
			out = append(out, v.ID)
		}
	}
	return out
}

func stpPrio(p *int, root string, def int) uint16 {
	if p != nil {
		return uint16(*p)
	}
	if root != "" {
		return uint16(stpRootPriority[root])
	}
	return uint16(orInt(def, 32768))
}

func pvstConfFrom(cfg *Config) pvstConf {
	s := cfg.L2.STP
	out := pvstConf{VLANs: map[int]rstpConf{}}
	own := map[int]STPVLANConf{}
	for _, v := range s.VLANs {
		own[v.ID] = v
	}
	for _, id := range stpVLANs(cfg) {
		v := own[id]
		c := rstpConf{Priority: stpPrio(v.Priority, v.Root, s.Priority) + uint16(id), TxHold: s.TxHold, ShortCost: s.ShortCost,
			Hello: orInt(v.HelloTime, s.HelloTime), Fwd: orInt(v.ForwardTime, s.ForwardTime), MaxAge: orInt(v.MaxAge, s.MaxAge)}
		c.defaults()
		out.VLANs[id] = c
	}
	return out
}

func (m *MSTConf) vlanMap() (vm mstVLANMap) {
	if m == nil {
		return vm
	}
	for _, i := range m.Instances {
		if i.VLANs == "" {
			continue
		}
		ids, _ := stpVLANList(i.VLANs)
		for _, v := range ids {
			vm[v] = uint16(i.ID)
		}
	}
	return vm
}

func mstpConfFrom(l *L2Config) mstpConf {
	s := l.STP
	m := s.MST
	if m == nil {
		m = &MSTConf{}
	}
	c := mstpConf{Name: m.Name, Revision: uint16(m.Revision), VLANs: m.vlanMap(), MaxHops: m.MaxHops, TxHold: s.TxHold,
		Hello: orInt(m.HelloTime, s.HelloTime), Fwd: orInt(m.ForwardTime, s.ForwardTime), MaxAge: orInt(m.MaxAge, s.MaxAge)}
	c.Instances = []mstpInstConf{{ID: 0, Priority: stpPrio(nil, "", s.Priority)}}
	for _, i := range m.Instances {
		switch {
		case i.ID == 0:
			c.Instances[0].Priority = stpPrio(i.Priority, i.Root, s.Priority)
		case i.VLANs != "":
			c.Instances = append(c.Instances, mstpInstConf{ID: i.ID, Priority: stpPrio(i.Priority, i.Root, s.Priority)})
		}
	}
	c.defaults()
	return c
}

// stpPortDefaults fills in what the global defaults and the newer port settings give.
func (l *L2Config) stpPortDefaults(pc *rstpPortConf, cp *L2Port) {
	s := l.STP
	if s == nil {
		return
	}
	access := cp != nil && cp.isSwitchport() && cp.Mode != "trunk"
	var p L2Port
	if cp != nil {
		p = *cp
	}
	pc.AdminEdge = pc.AdminEdge || s.PortFastDefault && access && !p.PortFastOff
	pc.GuardAnyPort = pc.BPDUGuard && s.Mode != "rstp"
	pc.BPDUGuard = pc.BPDUGuard || s.BPDUGuardDefault && pc.AdminEdge && !p.BPDUGuardOff
	pc.Filter = p.BPDUFilter
	pc.FilterEdge = s.BPDUFilterDefault && pc.AdminEdge && !p.BPDUFilterOff
	pc.LoopGuard = p.LoopGuard || s.LoopGuardDefault && !p.RootGuard && !p.GuardNone
	pc.LinkType = p.STPLink
}

func portTrees(l []STPPortTree) (cost, prio map[int]int) {
	cost, prio = map[int]int{}, map[int]int{}
	for _, t := range l {
		if t.Cost > 0 {
			cost[t.ID] = t.Cost
		}
		if t.Priority != nil {
			prio[t.ID] = *t.Priority
		}
	}
	return cost, prio
}

func mstpPortConfFrom(l *L2Config, p rstpPortInfo) mstpPortConf {
	pc := mstpPortConf{rstpPortConf: rstpPortConfFrom(l, p)}
	if cp := l.port(p.Name); cp != nil {
		pc.TreeCost, pc.TreePrio = portTrees(cp.STPMST)
	}
	return pc
}

func pvstPortConfFrom(cfg *Config, p rstpPortInfo) pvstPortConf {
	l := cfg.L2
	pc := pvstPortConf{rstpPortConf: rstpPortConfFrom(l, p), Native: 1}
	cp := l.port(p.Name)
	if cp == nil {
		return pc
	}
	pc.VLANCost, pc.VLANPrio = portTrees(cp.STPVLANs)
	if cp.Mode != "trunk" {
		pc.Native, pc.VLANs = cp.access(), []int{cp.access()}
		return pc
	}
	pc.Trunk, pc.Native = true, cp.native()
	want, _ := desiredVLANs(cp)
	for v := range want {
		pc.VLANs = append(pc.VLANs, v)
	}
	slices.Sort(pc.VLANs)
	return pc
}
