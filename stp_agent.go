package main

import (
	"cmp"
	"context"
	"log/slog"
	"maps"
	"slices"
	"sync"
	"sync/atomic"
	"time"
)

// The part of the spanning tree agent (rstp_agent.go) for trees per VLAN: which engine a
// configuration runs, changing its settings in place, SSTP sockets, and the port states per
// VLAN.
//
// With one tree the kernel's port state is the tree's. With several, a port that is up
// always forwards as far as the port state is concerned, and the state of each VLAN on it
// decides. Both are compared with the kernel once a second, because the kernel changes
// them by itself: a port whose link bounced is blocking, and a VLAN that was just added to
// a port forwards.

// stpEngine is what rstpBridge, pvstBridge and mstpBridge have in common.
type stpEngine interface {
	RemovePort(port string)
	LinkChange(port string, up bool, speed int, full bool)
	Receive(port string, bpdu []byte)
	Recover(port string)
	DetectProtocols(port string)
	Tick()
}

// stpVLANHost is a host that can give a port a state per VLAN.
type stpVLANHost interface {
	PortVLANs() (map[string][]vlanState, error)
	SetVLANState(port string, s vlanState) error
	FlushVLANs(port string, vlans []int) error
	OpenSSTP(p rstpPortInfo) (sstpConn, error)
	// DropSSTP keeps the bridge from forwarding other switches' SSTP frames.
	DropSSTP(on bool) error
}

type sstpConn interface {
	Send(tag, vlan int, bpdu []byte) error
	Recv() (tag, vlan int, bpdu []byte, err error)
	Close() error
}

const (
	stpVLANFree   = -1 // no tree: always forwards ("no spanning-tree vlan N")
	stpVLANAbsent = -2 // not a VLAN of this switch: never forwards
)

// vlanStates holds what the engine decided and keeps the kernel's port and VLAN states so.
type vlanStates struct {
	host stpVLANHost
	port func(port string, state int) error

	mu    sync.Mutex // held while the kernel is written, so that states arrive in order
	tree  func(vlan int) int
	ports map[string]map[int]int // state by tree
	vids  map[string][]int       // the VLANs each port carries, as last read
	warn  map[string]bool        // ports whose states could not be set, reported once
}

func newVLANStates(h stpVLANHost, port func(string, int) error, tree func(int) int) *vlanStates {
	return &vlanStates{host: h, port: port, tree: tree, ports: map[string]map[int]int{}, vids: map[string][]int{}, warn: map[string]bool{}}
}

// runningVLANStates are those of the switch while a spanning tree per VLAN runs.
var runningVLANStates atomic.Pointer[vlanStates]

// stpVLANBlocked says whether spanning tree keeps one VLAN from passing a port that
// forwards others.
func stpVLANBlocked(port string, vlan int) bool {
	s := runningVLANStates.Load()
	if s == nil {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.ports[port]) > 0 && s.vlanWant(port, vlan) != kForwarding
}

func (s *vlanStates) vlanWant(port string, vlan int) int {
	switch t := s.tree(vlan); t {
	case stpVLANFree:
		return kForwarding
	case stpVLANAbsent:
		return kBlocking
	default:
		if st, ok := s.ports[port][t]; ok && st != kDisabled {
			return st
		}
		return kBlocking
	}
}

func (s *vlanStates) portWant(port string) int {
	trees := s.ports[port]
	for _, st := range trees {
		if st != kDisabled {
			return kForwarding
		}
	}
	if len(trees) > 0 {
		return kDisabled
	}
	return kForwarding
}

func (s *vlanStates) failed(port string, err error) {
	if err != nil && !s.warn[port] {
		slog.Warn("spanning tree: could not set the state of a port in its VLANs", "proto", "stp", "port", port, "err", err)
	}
	s.warn[port] = err != nil
}

// push writes the states of the given VLANs.
func (s *vlanStates) push(port string, vlans []int) {
	var bad error
	for _, r := range stateRanges(vlans, func(v int) int { return s.vlanWant(port, v) }) {
		if err := s.host.SetVLANState(port, r); err != nil {
			bad = err
		}
	}
	if len(vlans) > 0 {
		s.failed(port, bad)
	}
}

func (s *vlanStates) read() (map[string][]vlanState, bool) {
	have, err := s.host.PortVLANs()
	if err != nil {
		slog.Debug("spanning tree: cannot read the VLANs of the ports", "proto", "stp", "err", err)
		return nil, false
	}
	for p := range s.vids {
		if have[p] == nil {
			delete(s.vids, p)
		}
	}
	for p, l := range have {
		var ids []int
		for _, r := range l {
			ids = append(ids, seqInts(r.From, r.To)...)
		}
		slices.Sort(ids)
		s.vids[p] = ids
	}
	return have, true
}

// open prepares a port the engine is about to run: every VLAN with a tree blocks before
// the port itself may forward.
func (s *vlanStates) open(port string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.ports[port] = map[int]int{}
	s.read()
	s.push(port, s.vids[port])
	if err := s.port(port, kForwarding); err != nil {
		slog.Debug("spanning tree: port state", "proto", "stp", "port", port, "err", err)
	}
}

// adopt takes a port over as it is: the states the kernel has stay until the engine, or
// the other router of a vPC domain, decides.
func (s *vlanStates) adopt(port string) map[int]int {
	s.mu.Lock()
	defer s.mu.Unlock()
	have, _ := s.read()
	m := map[int]int{}
	for _, r := range have[port] {
		for v := r.From; v <= r.To; v++ {
			if t := s.tree(v); t >= 0 {
				if st, ok := m[t]; !ok || st == kForwarding {
					m[t] = r.State
				}
			}
		}
	}
	s.ports[port] = maps.Clone(m)
	return m
}

func (s *vlanStates) close(port string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.ports, port)
	delete(s.warn, port)
}

func (s *vlanStates) of(port string, tree int) []int {
	var out []int
	for _, v := range s.vids[port] {
		if s.tree(v) == tree {
			out = append(out, v)
		}
	}
	return out
}

func (s *vlanStates) SetState(port string, tree, state int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ports[port] == nil {
		return // on its way out
	}
	before := s.portWant(port)
	s.ports[port][tree] = state
	want := s.portWant(port)
	if want == kDisabled && before != want {
		_ = s.port(port, want)
	}
	s.push(port, s.of(port, tree))
	if want != kDisabled && before != want {
		_ = s.port(port, want)
	}
}

func (s *vlanStates) Flush(port string, tree int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if v := s.of(port, tree); len(v) > 0 {
		_ = s.host.FlushVLANs(port, v)
	}
}

// remap follows a change of the VLANs' trees.
func (s *vlanStates) remap(tree func(int) int) {
	s.mu.Lock()
	s.tree = tree
	s.mu.Unlock()
	s.reconcile(nil)
}

// reconcile corrects what differs in the kernel. up holds the kernel's state of the ports
// that have a carrier.
func (s *vlanStates) reconcile(up map[string]int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	have, ok := s.read()
	if !ok {
		return
	}
	for _, port := range slices.Sorted(maps.Keys(s.ports)) {
		var wrong []int
		for _, r := range have[port] {
			for v := r.From; v <= r.To; v++ {
				if s.vlanWant(port, v) != r.State {
					wrong = append(wrong, v)
				}
			}
		}
		slices.Sort(wrong)
		s.push(port, wrong)
		if k, ok := up[port]; ok && k != s.portWant(port) {
			_ = s.port(port, s.portWant(port))
		}
	}
}

// ---------------------------------------------------------------- the agent's engines

// treeIO is the way out of the engines with several trees.
type treeIO struct {
	rstpAgentIO
}

func (io treeIO) SetState(port string, tree, state int) {
	if t := io.r.pair(); t != nil {
		t.setState(port, tree, state)
		return
	}
	io.r.vs.SetState(port, tree, state)
}

func (io treeIO) Flush(port string, tree int) {
	if t := io.r.pair(); t != nil {
		t.flush(port, tree)
		return
	}
	io.r.vs.Flush(port, tree)
}

func (io treeIO) SendSSTP(port string, tag, vlan int, bpdu []byte) {
	if t := io.r.pair(); t != nil && t.send(port, vpcBPDU{SSTP: true, Tag: tag, VLAN: vlan, Data: bpdu}) {
		return
	}
	io.r.sendSSTPOn(port, tag, vlan, bpdu)
}

func (r *RSTP) sendSSTPOn(port string, tag, vlan int, bpdu []byte) {
	io := treeIO{rstpAgentIO{r}}
	io.r.mu.Lock()
	pc := io.r.conns[port]
	io.r.mu.Unlock()
	if pc != nil && pc.sstp != nil {
		stpTrace("sent", port, vlan, bpdu)
		if err := pc.sstp.Send(tag, vlan, bpdu); err != nil {
			slog.Debug("spanning tree: send failed", "proto", "stp", "port", port, "vlan", vlan, "err", err)
		}
	}
}

// vlanTree says which tree each VLAN belongs to.
func vlanTree(cfg *Config) func(int) int {
	if cfg.L2.STP.Mode == "mst" {
		m := cfg.L2.STP.MST.vlanMap()
		return func(v int) int { return int(m[v&0xfff]) }
	}
	have := map[int]bool{}
	for _, v := range stpVLANs(cfg) {
		have[v] = true
	}
	off := cfg.L2.STP.offVLANs()
	return func(v int) int {
		switch {
		case slices.Contains(off, v):
			return stpVLANFree
		case !have[v]:
			return stpVLANAbsent
		}
		return v
	}
}

// newEngine creates the engine the configuration asks for.
func (r *RSTP) newEngine(cfg *Config, mac [6]byte) stpEngine {
	switch cfg.L2.STP.Mode {
	case "mst":
		return newMSTPBridge(switchBridge, mstpConfFrom(cfg.L2), mac, treeIO{rstpAgentIO{r}})
	case "rapid-pvst":
		return newPVSTBridge(pvstConfFrom(cfg), mac, treeIO{rstpAgentIO{r}})
	}
	return newRSTPBridge(switchBridge, rstpConfFrom(cfg.L2), mac, rstpAgentIO{r})
}

// configurePort starts a port in the engine or gives it the settings of the configuration.
func (r *RSTP) configurePort(cfg *Config, e stpEngine, p rstpPortInfo) {
	r.pair().dress(&p)
	switch e := e.(type) {
	case *rstpBridge:
		e.AddPort(p.Name, rstpPortConfFrom(cfg.L2, p))
	case *pvstBridge:
		e.AddPort(p.Name, pvstPortConfFrom(cfg, p))
	case *mstpBridge:
		e.AddPort(p.Name, mstpPortConfFrom(cfg.L2, p))
	}
}

// reconfigure takes new settings without starting the trees again. The mode must be the
// one the agent runs.
func (r *RSTP) reconfigure(ctx context.Context, cfg *Config) {
	r.syncMu.Lock()
	defer r.syncMu.Unlock()
	r.mu.Lock()
	r.cfg = cfg
	r.mu.Unlock()
	e := r.engine()
	if e == nil {
		return
	}
	switch e := e.(type) {
	case *rstpBridge:
		e.SetConf(rstpConfFrom(cfg.L2))
	case *pvstBridge:
		r.vs.remap(vlanTree(cfg)) // VLANs the switch no longer has block, new ones wait for their tree
		e.SetConf(pvstConfFrom(cfg))
	case *mstpBridge:
		e.SetConf(mstpConfFrom(cfg.L2)) // a new mapping starts every tree again: they block first
		r.vs.remap(vlanTree(cfg))
	}
	r.mu.Lock()
	ports := slices.SortedFunc(maps.Values(r.conns), func(a, b *rstpPortConn) int { return cmp.Compare(a.info.No, b.info.No) })
	r.mu.Unlock()
	r.pairChange(cfg, e)
	for _, pc := range ports {
		if !r.pair().owns(pc.info.Name) {
			r.configurePort(cfg, e, pc.info)
		}
	}
	r.syncLocked(ctx, e)
	releaseBPDUGuard(cfg)
}

// stpTrace is "debug spanning-tree bpdu".
func stpTrace(what, port string, vlan int, bpdu []byte) {
	if !debugging("stp-bpdu") {
		return
	}
	a := []any{"proto", "stp-bpdu", "port", port}
	if vlan != 0 {
		a = append(a, "vlan", vlan)
	}
	slog.Debug("spanning tree: BPDU "+what, append(a, "bpdu", bpduText(bpdu))...)
}

func (r *RSTP) engine() stpEngine {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.br
}

// rxSSTP reads a port's SSTP frames.
func (r *RSTP) rxSSTP(ctx context.Context, e *pvstBridge, port string, conn sstpConn) {
	for {
		tag, vlan, bpdu, err := conn.Recv()
		if err != nil {
			r.mu.Lock()
			cur := r.conns[port]
			r.mu.Unlock()
			if ctx.Err() != nil || cur == nil || cur.sstp != conn {
				return
			}
			time.Sleep(200 * time.Millisecond)
			continue
		}
		stpTrace("received", port, vlan, bpdu)
		if !r.pair().received(port, vpcBPDU{SSTP: true, Tag: tag, VLAN: vlan, Data: bpdu}) {
			e.ReceiveSSTP(port, tag, vlan, bpdu)
		}
	}
}

// noteErrDisabled hands ports that BPDU guard blocks to the err-disable registry
// (errdisable.go), which takes their links down and brings them back: the engine forgets
// its own block when the link goes.
func (r *RSTP) noteErrDisabled() {
	st := r.engineStatus()
	for _, p := range st.errDisabled() {
		if errDisabled.has(p, errBPDU) {
			continue
		}
		if err := errDisabled.disable(p, errBPDU, "a BPDU on a port with BPDU guard"); err != nil {
			slog.Warn("spanning tree: the link of an err-disabled port stays up; the port is blocked", "proto", "stp", "port", p, "err", err)
		}
	}
}

// releaseBPDUGuard brings back the ports whose BPDU guard is no longer configured; cfg is
// nil when the spanning tree stops.
func releaseBPDUGuard(cfg *Config) {
	for p := range errDisabled.held() {
		if cfg != nil && cfg.L2.port(p) != nil && rstpPortConfFrom(cfg.L2, rstpPortInfo{Name: p}).BPDUGuard {
			continue
		}
		if err := errDisabled.clear(p, errBPDU); err != nil {
			slog.Warn("err-disabled port does not come up", "interface", p, "err", err)
		}
	}
}

// Recover brings back a port that BPDU guard took down.
func (r *RSTP) Recover(port string) {
	if e := r.engine(); e != nil {
		e.Recover(port)
	}
}

// DetectProtocols makes ports ("" is all) speak RSTP or MSTP again until they hear 802.1D.
func (r *RSTP) DetectProtocols(port string) {
	e := r.engine()
	if e == nil {
		return
	}
	r.mu.Lock()
	names := slices.Sorted(maps.Keys(r.conns))
	r.mu.Unlock()
	for _, n := range names {
		if port == "" || port == n {
			e.DetectProtocols(n)
		}
	}
}

// STP is the status of every tree; Mode is empty when no engine runs.
func (r *RSTP) STP() stpStatus {
	st := r.engineStatus()
	for i := range st.Instances {
		for k := range st.Instances[i].Ports {
			p := &st.Instances[i].Ports[k]
			p.ErrDisabled = p.ErrDisabled || errDisabled.has(p.Name, errBPDU)
		}
	}
	return st
}

func (r *RSTP) engineStatus() stpStatus {
	r.mu.Lock()
	e, cfg := r.br, r.cfg
	r.mu.Unlock()
	st := stpStatus{Bridge: switchBridge, Instances: []stpInstanceStatus{}}
	if e == nil || cfg == nil || cfg.L2 == nil || cfg.L2.STP == nil {
		return st
	}
	s := cfg.L2.STP
	st.Mode, st.Defaults = s.Mode, s
	switch e := e.(type) {
	case *rstpBridge:
		st.Instances = append(st.Instances, e.Instance())
	case *pvstBridge:
		st.Instances = e.Status()
		if off := s.offVLANs(); len(off) > 0 {
			st.NoTree = stpVLANText(off)
		}
	case *mstpBridge:
		st.Instances = e.Status()
		st.Region = mstRegionOf(s.MST)
	}
	return st
}

// stpSpec is what the agent takes from the configuration: the settings, and those of every
// port with the VLANs it carries.
func stpSpec(c *Config) any {
	type port struct {
		Name string
		Conf any
	}
	s := struct {
		STP   STPConf
		VLANs []int
		Ports []port
		Rings map[string]bool
		VPC   any
	}{STP: *c.L2.STP, Rings: c.ERPS.ports(), VPC: vpcTreesSpec(c)}
	if s.STP.Mode == "rapid-pvst" {
		s.VLANs = stpVLANs(c)
	}
	for i := range c.L2.Ports {
		p := &c.L2.Ports[i]
		if !p.isSwitchport() {
			continue
		}
		info := rstpPortInfo{Name: p.Name}
		switch s.STP.Mode {
		case "mst":
			s.Ports = append(s.Ports, port{p.Name, mstpPortConfFrom(c.L2, info)})
		case "rapid-pvst":
			s.Ports = append(s.Ports, port{p.Name, pvstPortConfFrom(c, info)})
		default:
			s.Ports = append(s.Ports, port{p.Name, rstpPortConfFrom(c.L2, info)})
		}
	}
	return s
}
