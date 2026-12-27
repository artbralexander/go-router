package main

import (
	"log/slog"
	"maps"
	"slices"
	"sync"
)

// Rapid PVST+: one RSTP engine (rstp.go) per VLAN, as on Cisco switches. This file joins
// them: which port runs which VLAN's tree, in which frame a VLAN's BPDUs travel, and what
// concerns a port as a whole (BPDU guard, edge state, error-disable).
//
// On an access port the BPDUs are ordinary untagged ones and belong to the access VLAN. On
// a trunk each VLAN's BPDUs are SSTP frames with the VLAN's tag (without one in the native
// VLAN) and name the VLAN they come from; VLAN 1's are sent a second time as ordinary
// BPDUs, which is how a switch with one common tree takes part in VLAN 1's.
//
// A BPDU whose named VLAN is not the one it arrived in means that the native VLANs of the
// two ends differ; both VLANs are held back ("inconsistent peer VLAN"). An SSTP frame on
// an access port means a trunk at the other end ("inconsistent port type").

type pvstPortConf struct {
	rstpPortConf
	Trunk    bool
	Native   int   // the access VLAN on an access port
	VLANs    []int // sorted
	VLANCost map[int]int
	VLANPrio map[int]int
}

type pvstConf struct {
	VLANs map[int]rstpConf // the trees; Priority already holds the VLAN (extended system ID)
}

// pvstIO is the engine's way out. A tag of 0 sends the frame untagged.
type pvstIO interface {
	stpTreeIO
	SendSSTP(port string, tag, vlan int, bpdu []byte)
}

type pvstPort struct {
	conf        pvstPortConf
	up          bool
	speed       int
	full        bool
	errDisabled bool
	adopt       *stpAdopt // states to start with, until the link is known
	frozen      bool
}

type pvstBridge struct {
	mu    sync.Mutex
	mac   [6]byte
	io    pvstIO
	trees map[int]*rstpBridge
	ports map[string]*pvstPort
	adopt map[string]stpAdopt
}

func newPVSTBridge(conf pvstConf, mac [6]byte, io pvstIO) *pvstBridge {
	b := &pvstBridge{mac: mac, io: io, trees: map[int]*rstpBridge{}, ports: map[string]*pvstPort{}}
	b.SetConf(conf)
	return b
}

// pvstTreeIO carries one tree's actions. It runs with the bridge's lock held: the trees
// are only entered through the bridge.
type pvstTreeIO struct {
	b    *pvstBridge
	vlan int
}

func (io pvstTreeIO) Send(port string, bpdu []byte) {
	p := io.b.ports[port]
	if p == nil {
		return
	}
	if !p.conf.Trunk {
		io.b.io.Send(port, bpdu)
		return
	}
	if io.vlan == 1 {
		io.b.io.Send(port, bpdu)
	}
	tag := io.vlan
	if tag == p.conf.Native {
		tag = 0
	}
	io.b.io.SendSSTP(port, tag, io.vlan, bpdu)
}

func (io pvstTreeIO) SetState(port string, state int) { io.b.io.SetState(port, io.vlan, state) }
func (io pvstTreeIO) Flush(port string)               { io.b.io.Flush(port, io.vlan) }

// SetConf adds and removes trees and changes the settings of the others in place.
func (b *pvstBridge) SetConf(conf pvstConf) {
	b.mu.Lock()
	defer b.mu.Unlock()
	for v := range b.trees {
		if _, ok := conf.VLANs[v]; !ok {
			delete(b.trees, v)
		}
	}
	for _, v := range slices.Sorted(maps.Keys(conf.VLANs)) {
		if t := b.trees[v]; t != nil {
			t.SetConf(conf.VLANs[v])
			continue
		}
		b.trees[v] = newRSTPBridge(stpInstName("pvst", v), conf.VLANs[v], b.mac, pvstTreeIO{b, v})
		for _, n := range slices.Sorted(maps.Keys(b.ports)) {
			b.join(n, v)
		}
	}
}

func (p *pvstPort) treeConf(vlan int) rstpPortConf {
	c := p.conf.rstpPortConf
	c.BPDUGuard = false // for the whole port: Receive
	if v := p.conf.VLANCost[vlan]; v > 0 {
		c.Cost = v
	}
	if v, ok := p.conf.VLANPrio[vlan]; ok {
		c.Priority = v
		if v == 0 {
			c.Priority = -1
		}
	}
	return c
}

// join puts a port into a VLAN's tree if it carries the VLAN.
func (b *pvstBridge) join(name string, vlan int) {
	p, t := b.ports[name], b.trees[vlan]
	if t == nil || !slices.Contains(p.conf.VLANs, vlan) {
		return
	}
	if p.adopt != nil {
		t.Adopt(name, map[int]int{0: p.adopt.states[vlan]}, p.adopt.edge)
	}
	t.AddPort(name, p.treeConf(vlan))
	t.Freeze(name, p.frozen)
	if p.adopt != nil {
		return
	}
	t.LinkChange(name, p.up && !p.errDisabled, p.speed, p.full)
}

// AddPort starts a port or changes its settings.
func (b *pvstBridge) AddPort(name string, conf pvstPortConf) {
	b.mu.Lock()
	defer b.mu.Unlock()
	p := b.ports[name]
	if p == nil {
		p = &pvstPort{full: true}
		b.ports[name] = p
		if a, ok := b.adopt[name]; ok {
			p.adopt = &a
			delete(b.adopt, name)
		}
	}
	p.conf = conf
	for _, v := range slices.Sorted(maps.Keys(b.trees)) {
		if slices.Contains(conf.VLANs, v) {
			b.join(name, v)
		} else {
			b.trees[v].RemovePort(name)
		}
	}
}

func (b *pvstBridge) RemovePort(name string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	delete(b.ports, name)
	for _, t := range b.trees {
		t.RemovePort(name)
	}
}

func (b *pvstBridge) LinkChange(name string, up bool, speed int, full bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	p := b.ports[name]
	if p == nil || p.up == up && p.speed == speed && p.full == full && p.adopt == nil {
		return
	}
	p.adopt = nil
	p.up, p.speed, p.full = up, speed, full
	if !up {
		p.errDisabled = false // a bounce clears an error-disabled port
	}
	b.link(name, p)
}

func (b *pvstBridge) link(name string, p *pvstPort) {
	for _, v := range p.conf.VLANs {
		if t := b.trees[v]; t != nil {
			t.LinkChange(name, p.up && !p.errDisabled, p.speed, p.full)
		}
	}
}

func (b *pvstBridge) Recover(name string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if p := b.ports[name]; p != nil && p.errDisabled {
		p.errDisabled = false
		b.link(name, p)
	}
}

func (b *pvstBridge) DetectProtocols(name string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	for n := range b.ports {
		if name == "" || n == name {
			for _, t := range b.trees {
				t.DetectProtocols(n)
			}
		}
	}
}

func (b *pvstBridge) Tick() {
	b.mu.Lock()
	defer b.mu.Unlock()
	for _, v := range slices.Sorted(maps.Keys(b.trees)) {
		b.trees[v].Tick()
	}
}

// admit does what a BPDU means for the whole port and reports whether to go on with it.
func (b *pvstBridge) admit(name string, bpdu []byte) (*pvstPort, bool) {
	p := b.ports[name]
	if p == nil || !p.up || p.errDisabled || p.conf.Filter {
		return nil, false
	}
	if _, err := DecodeBPDU(bpdu); err != nil {
		return nil, false
	}
	edge := false
	for _, v := range p.conf.VLANs {
		if t := b.trees[v]; t != nil && t.edge(name) {
			edge = true
		}
	}
	if p.conf.guarded(edge) {
		stpGuardLog(name)
		p.errDisabled = true
		b.link(name, p)
		return nil, false
	}
	if edge { // no host behind it: in any VLAN
		for _, v := range p.conf.VLANs {
			if t := b.trees[v]; t != nil {
				t.with(name, func(q *rstpPort) { q.operEdge = false })
			}
		}
	}
	return p, true
}

func (b *rstpBridge) edge(port string) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	p := b.ports[port]
	return p != nil && p.operEdge
}

// Receive handles an ordinary (untagged IEEE) BPDU: the access VLAN's, or VLAN 1's on a trunk.
func (b *pvstBridge) Receive(name string, bpdu []byte) {
	b.mu.Lock()
	defer b.mu.Unlock()
	p, ok := b.admit(name, bpdu)
	if !ok {
		return
	}
	v := p.conf.Native
	if p.conf.Trunk {
		v = 1
	}
	if t := b.trees[v]; t != nil {
		t.Receive(name, bpdu)
	}
}

// ReceiveSSTP handles a Cisco BPDU that arrived with a tag (0: none) and names the VLAN it
// comes from (0: it does not).
func (b *pvstBridge) ReceiveSSTP(name string, tag, vlan int, bpdu []byte) {
	b.mu.Lock()
	defer b.mu.Unlock()
	p, ok := b.admit(name, bpdu)
	if !ok {
		return
	}
	if !p.conf.Trunk {
		if t := b.trees[p.conf.Native]; t != nil {
			t.Inconsistent(name, "type")
		}
		return
	}
	in := tag
	if in == 0 {
		in = p.conf.Native
	}
	if vlan == 0 {
		vlan = in
	}
	if vlan != in {
		slog.Debug("spanning tree: BPDU of another VLAN", "proto", "stp", "port", name, "received_in", in, "vlan", vlan)
		for _, v := range []int{in, vlan} {
			if t := b.trees[v]; t != nil {
				t.Inconsistent(name, "pvid")
			}
		}
		return
	}
	if vlan == 1 {
		return // the copy of an ordinary BPDU
	}
	if t := b.trees[vlan]; t != nil {
		t.Receive(name, bpdu)
	}
}

func (b *pvstBridge) Status() []stpInstanceStatus {
	b.mu.Lock()
	defer b.mu.Unlock()
	out := []stpInstanceStatus{}
	for _, v := range slices.Sorted(maps.Keys(b.trees)) {
		st := b.trees[v].Instance()
		st.ID = v
		for i := range st.Ports {
			p := b.ports[st.Ports[i].Name]
			st.Ports[i].ErrDisabled = p.errDisabled
			st.Ports[i].BPDUGuard = p.conf.BPDUGuard
		}
		out = append(out, st)
	}
	return out
}
