package main

// Ethernet over MPLS in VPP ("dataplane vpp" with "mpls forwarding backend vpp"):
// pseudowires, VPLS, EVPN over MPLS and EVPN-VPWS. This file is what vppDP wants and has;
// vpp_l2_dp.go decides which service runs here and is the dataplane its engine sees.
//
//   - Sending is a layer 2 MPLS tunnel interface per PE and label, whose paths carry the
//     transport labels and the service label. A path must have a label: VPP crashes over
//     one without. A tunnel without a path to the PE has one that drops.
//   - Receiving is an entry in the MPLS FIB for the end-of-stack label: the frame goes on
//     as if an interface had received it. Several labels can name one interface, so an
//     EVPN instance has an interface for its unicast label and one for its flood label.
//     Both are tunnels that are down, so that nothing leaves through them.
//   - A bridge domain has the attachment circuits (vppIfWant.Bridge), the receiving
//     interfaces and one tunnel per PE that is flooded to, all of those in split-horizon
//     group 1: what comes from the core does not go back there. A point-to-point service
//     is a domain of two members that learns nothing.
//   - Tunnels for known unicast are members of a domain of their own (vppL2Parking), where
//     no frame gets, and MAC entries name them. The entries are not static: VPP would drop
//     the frames of a host that moved from the other PE to a port here.
//   - A service that stays in the kernel has its label here too: VPP hands the packet to
//     the kernel through the main table's door, and the eBPF program there takes it.
//
// Everything is wanted state that survives a VPP restart, written in stages by the
// writer of vpp_fib.go. An object that VPP refuses stays out, with the reason, until it
// is set again: the engines do that every few seconds.

import (
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"time"
)

const (
	vppL2BDBase   = 16_700_000 // + the number of a bridge-domain (1-16384)
	vppL2WireBase = 16_720_000 // + the place of the port in "dataplane vpp"
	vppL2Parking  = 16_730_000 // the tunnels for known unicast
	vppL2SHG      = 1          // split-horizon group of everything toward the core
)

// vppL2Port is a tunnel interface as it should be.
type vppL2Port struct {
	BD    uint32 // 0: in no bridge domain
	SHG   uint8
	Learn bool
	Up    bool
	Path  *vppPathWant // a fixed path, or
	NHs   []uint32     // the next hops and groups that flows are spread over
}

type vppL2Label struct {
	Port   string // the interface that receives; "": the kernel does
	CW     bool   // take the control word off
	Kernel bool
}

type vppL2MAC struct {
	BD  uint32
	MAC [6]byte
}

// vppL2PortState is a tunnel VPP has.
type vppL2PortState struct {
	sw    uint32
	paths []vppPath
	bd    uint32
	up    bool
	learn bool
}

type vppL2State struct {
	dirty bool
	// wanted
	ports  map[string]*vppL2Port
	labels map[uint32]vppL2Label
	macs   map[vppL2MAC]uint32 // to a next hop or group
	refs   map[uint32]int      // MACs per next hop or group
	nhs    map[uint32]vppPathWant
	groups map[uint32][]uint32
	core   map[string]bool
	// in VPP
	table     bool
	st        map[string]*vppL2PortState
	labelHave map[uint32][]*vppMPLSRoute
	macHave   map[vppL2MAC]uint32 // the interface
	again     map[vppL2MAC]bool   // to be written although VPP should have it
	coreHave  map[string]uint32
	errs      map[string]string // "port NAME", "path NAME", "label N", "mac BD MAC", "core NAME"
	order     []string          // the ports, as configured
	// moved is told, in its own goroutine, that the main table's door is another port
	moved func()
	// cli runs a VPP command, for the counters
	cli    func(string) (string, error)
	readAt time.Time
	counts map[uint32]l2PWCounters // by interface, as VPP says now
}

func (s *vppL2State) init() {
	*s = vppL2State{ports: map[string]*vppL2Port{}, labels: map[uint32]vppL2Label{}, macs: map[vppL2MAC]uint32{}, refs: map[uint32]int{},
		nhs: map[uint32]vppPathWant{}, groups: map[uint32][]uint32{}, core: map[string]bool{}}
	s.forget()
}

// forget drops what VPP had: it is gone.
func (s *vppL2State) forget() {
	s.dirty, s.table = true, false
	s.st, s.labelHave, s.macHave = map[string]*vppL2PortState{}, map[uint32][]*vppMPLSRoute{}, map[vppL2MAC]uint32{}
	s.again = map[vppL2MAC]bool{}
	s.coreHave, s.errs = map[string]uint32{}, map[string]string{}
	s.counts = map[uint32]l2PWCounters{}
}

func (s *vppL2State) used() bool { return len(s.ports)+len(s.labels)+len(s.core) > 0 }

func (m vppL2MAC) String() string { return fmt.Sprintf("%d %s", m.BD, net.HardwareAddr(m.MAC[:])) }

// ---------------------------------------------------------------- wanted state

// l2Set changes the wanted state and starts the writer.
func (d *vppDP) l2Set(f func(s *vppL2State)) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.l2Change(f)
}

func (d *vppDP) l2Change(f func(s *vppL2State)) {
	f(&d.l2)
	d.l2.dirty = true
	d.gen++
	d.poke()
}

// l2SetPort sets or (nil) removes a tunnel and waits until VPP has it, or says why not.
// It does not wait for its bridge domain.
func (d *vppDP) l2SetPort(name string, p *vppL2Port) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	key := "port " + name
	d.l2Change(func(s *vppL2State) {
		if p == nil {
			delete(s.ports, name)
		} else {
			s.ports[name] = p
		}
		delete(s.errs, key)
		if p == nil {
			delete(s.errs, "path "+name)
		}
	})
	deadline := time.AfterFunc(vppCallTimeout, func() { d.mu.Lock(); d.cond.Broadcast(); d.mu.Unlock() })
	defer deadline.Stop()
	start := time.Now()
	for d.api != nil && d.l2.errs[key] == "" && time.Since(start) < vppCallTimeout {
		st := d.l2.st[name]
		if p == nil && st == nil || p != nil && st != nil && slices.EqualFunc(st.paths, d.l2Paths(p), vppL2PathEqual) {
			break
		}
		d.cond.Wait()
	}
	if e := d.l2.errs[key]; e != "" {
		return errors.New("vpp: " + e)
	}
	if p != nil && p.Path != nil {
		if err := d.l2PathError(p.Path); err != nil {
			return fmt.Errorf("vpp: %w", err)
		}
	}
	return nil
}

// l2Join moves a tunnel to a bridge domain (0: none).
func (d *vppDP) l2Join(name string, bd uint32) {
	d.l2Set(func(s *vppL2State) {
		if p := s.ports[name]; p != nil {
			q := *p
			q.BD = bd
			s.ports[name] = &q
			delete(s.errs, "port "+name)
		}
	})
}

// l2Wire is the domain of a point-to-point service on a port, 0 if VPP has no such port.
func (d *vppDP) l2Wire(ac string) uint32 {
	d.mu.Lock()
	defer d.mu.Unlock()
	if i := slices.Index(d.l2.order, ac); i >= 0 {
		return vppL2WireBase + uint32(i)
	}
	return 0
}

// l2Core picks the core interfaces VPP forwards for, and the door to the kernel.
func (d *vppDP) l2Core(ifaces []string) (in []string, door string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	for _, n := range ifaces {
		if d.vppPort(n) {
			in = append(in, n)
		}
	}
	return in, d.doors[0]
}

func (d *vppDP) portName(ifindex int) string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.name(ifindex)
}

func (d *vppDP) l2SetLabel(label uint32, l *vppL2Label) {
	d.l2Set(func(s *vppL2State) {
		delete(s.errs, fmt.Sprintf("label %d", label))
		if l == nil {
			delete(s.labels, label)
		} else {
			s.labels[label] = *l
		}
	})
}

func vppL2NHPort(id uint32) string { return fmt.Sprintf("nh%d", id) }

// l2SetMAC puts a MAC address behind a next hop or group; the tunnel for it is there as
// long as a MAC needs it.
func (d *vppDP) l2SetMAC(bd uint32, mac []byte, id uint32) {
	k := vppL2MAC{bd, [6]byte(mac)}
	d.l2Set(func(s *vppL2State) {
		old, had := s.macs[k]
		s.macs[k] = id
		s.refs[id]++
		if s.ports[vppL2NHPort(id)] == nil {
			s.ports[vppL2NHPort(id)] = &vppL2Port{BD: vppL2Parking, SHG: vppL2SHG, Up: true, NHs: []uint32{id}}
			d.l2Park()
		}
		if had {
			d.l2Unref(old)
		}
		// written again also when it is the same: the host may have been here meanwhile
		s.again[k] = true
		delete(s.errs, "mac "+k.String())
	})
}

func (d *vppDP) l2DelMAC(bd uint32, mac []byte) {
	k := vppL2MAC{bd, [6]byte(mac)}
	d.l2Set(func(s *vppL2State) {
		if id, had := s.macs[k]; had {
			delete(s.macs, k)
			delete(s.again, k)
			delete(s.errs, "mac "+k.String())
			d.l2Unref(id)
		}
	})
}

func (d *vppDP) l2DelMACs(bd uint32) {
	d.l2Set(func(s *vppL2State) {
		for k, id := range s.macs {
			if k.BD == bd {
				delete(s.macs, k)
				delete(s.again, k)
				delete(s.errs, "mac "+k.String())
				d.l2Unref(id)
			}
		}
	})
}

func (d *vppDP) l2Unref(id uint32) {
	if d.l2.refs[id]--; d.l2.refs[id] <= 0 {
		delete(d.l2.refs, id)
		delete(d.l2.ports, vppL2NHPort(id))
		delete(d.l2.errs, "port "+vppL2NHPort(id))
		d.l2Park()
	}
}

// l2Park has the domain of the unicast tunnels while there are any. Caller holds mu.
func (d *vppDP) l2Park() {
	switch need := len(d.l2.refs) > 0; {
	case need && d.bds[vppL2Parking] == nil:
		d.bds[vppL2Parking] = &vppBDWant{cfg: vppBD{MPLS: true, NoLearn: true}, floods: map[netip.Addr]bool{}, macs: map[[6]byte]netip.Addr{}, nbrs: map[netip.Addr][6]byte{}}
		delete(d.bdErr, vppL2Parking)
	case !need:
		delete(d.bds, vppL2Parking)
	}
}

func (d *vppDP) l2SetNH(id uint32, p *vppPathWant) {
	d.l2Set(func(s *vppL2State) {
		if p == nil {
			delete(s.nhs, id)
		} else {
			s.nhs[id] = *p
		}
		for n := range s.ports { // a path that VPP refused may be right now
			delete(s.errs, "port "+n)
		}
	})
}

func (d *vppDP) l2SetGroup(id uint32, members []uint32) {
	d.l2Set(func(s *vppL2State) {
		if members == nil {
			delete(s.groups, id)
		} else {
			s.groups[id] = slices.Clone(members)
		}
		delete(s.errs, "port "+vppL2NHPort(id))
	})
}

func (d *vppDP) l2SetCore(ifaces []string) {
	d.l2Set(func(s *vppL2State) {
		s.core = map[string]bool{}
		for _, n := range ifaces {
			s.core[n] = true
			delete(s.errs, "core "+n)
		}
	})
}

// l2SetHost has VPP know a host behind another PE, so that it need not ask the core.
func (d *vppDP) l2SetHost(bd uint32, a netip.Addr, mac net.HardwareAddr) {
	d.bdChange(bd, func(w *vppBDWant) {
		if mac == nil {
			delete(w.nbrs, a)
		} else {
			w.nbrs[a] = [6]byte(mac)
		}
	})
}

// ---------------------------------------------------------------- the writer

// vppL2NoPath is the path of a tunnel that has none. Its weight is not that of the real
// paths on purpose: VPP 26.10 takes a path that drops for the same as any other path of its
// weight when it looks up the labels, and crashes when both are in one tunnel.
func vppL2NoPath() vppPath {
	return vppPath{SwIfIndex: vppNoIf, Weight: 2, Type: vppPathDrop, Proto: vppNHIP4, NextHop: netip.IPv4Unspecified(), Labels: []uint32{mplsLabelMin}}
}

func vppL2PathEqual(a, b vppPath) bool {
	return vppL2PathSame(a, b) && slices.Equal(a.Labels, b.Labels)
}

// vppL2PathSame reports whether two paths are one for VPP, which does not look at labels: a
// tunnel has one path per next hop.
func vppL2PathSame(a, b vppPath) bool {
	return a.SwIfIndex == b.SwIfIndex && a.Type == b.Type && a.NextHop == b.NextHop
}

// vppL2PathStep adds one path to a tunnel or removes one.
type vppL2PathStep struct {
	Add  bool
	Path vppPath
}

// vppL2PathSteps leads a tunnel from the paths it has to those it should have. New paths
// come first, so that the tunnel stays (VPP deletes one without paths) and keeps sending. A
// path whose labels change has to go before it returns: VPP 26.10 frees the tunnel's path
// list when it is given a path it has, and crashes at the next change.
func vppL2PathSteps(have, want []vppPath) (steps []vppL2PathStep) {
	find := func(l []vppPath, p vppPath) int {
		return slices.IndexFunc(l, func(o vppPath) bool { return vppL2PathSame(o, p) })
	}
	do := func(add bool, p vppPath) { steps = append(steps, vppL2PathStep{add, p}) }
	n := len(have)
	for _, p := range want {
		if find(have, p) < 0 {
			do(true, p)
			n++
		}
	}
	for _, p := range want {
		i := find(have, p)
		if i < 0 || vppL2PathEqual(have[i], p) {
			continue
		}
		if n == 1 {
			do(true, vppL2NoPath())
		}
		do(false, have[i])
		do(true, p)
		if n == 1 {
			do(false, vppL2NoPath())
		}
	}
	for _, p := range have {
		if find(want, p) < 0 {
			do(false, p)
		}
	}
	return steps
}

// l2Paths are the paths of a tunnel as VPP gets them. A path out of a port that VPP does
// not forward for is left out (l2PathError says so), and so is a second PE behind the same
// next hop: VPP cannot tell them apart in one tunnel. Caller holds mu.
func (d *vppDP) l2Paths(p *vppL2Port) (out []vppPath) {
	add := func(w vppPathWant) {
		if !d.vppPort(w.Port) {
			return
		}
		v := vppPath{SwIfIndex: d.swIf[w.Port], Type: vppPathNormal, Proto: vppNHIP4, NextHop: w.NextHop, Labels: w.Labels}
		if len(v.Labels) > 0 && !slices.ContainsFunc(out, func(o vppPath) bool { return vppL2PathSame(o, v) }) {
			out = append(out, v)
		}
	}
	if p.Path != nil {
		add(*p.Path)
	}
	for _, id := range p.NHs {
		ids := []uint32{id}
		if g, ok := d.l2.groups[id]; ok {
			ids = g
		}
		for _, id := range ids {
			if w, ok := d.l2.nhs[id]; ok {
				add(w)
			}
		}
	}
	if len(out) == 0 {
		out = []vppPath{vppL2NoPath()}
	}
	return out
}

// l2PathError: VPP cannot send into a port the kernel forwards for. Caller holds mu.
func (d *vppDP) l2PathError(w *vppPathWant) error {
	if d.vppPort(w.Port) {
		return nil
	}
	name := orStr(w.Port, "an interface that is gone")
	if why := d.ifs[w.Port].Kernel; why != "" {
		return fmt.Errorf("the path to the PE is through %s, which is in kernel mode (%s)", name, why)
	}
	return fmt.Errorf("the path to the PE is through %s, which is not a port of VPP", name)
}

// l2Ops queues the next step of everything that is not as wanted, and reports whether
// another round is needed. Caller holds mu.
func (d *vppDP) l2Ops(ops []vppOp, after []func(error)) ([]vppOp, []func(error), bool) {
	s := &d.l2
	if !s.dirty {
		return ops, after, false
	}
	s.dirty = false
	n := len(ops)
	add := func(desc, msg, reply string, b func(id uint16, c, ctx uint32) []byte, f func(error)) {
		ops = append(ops, vppOp{Desc: desc, Msg: msg, Reply: reply, Build: b})
		after = append(after, f)
	}
	ignore := func(error) {}
	failed := func(key string) func(error) {
		return func(err error) {
			if err != nil {
				d.writeErrs++
				s.errs[key] = err.Error()
				d.lastErr = key + ": " + err.Error()
				slog.Warn("vpp ethernet over mpls", "proto", "vpp", "what", key, "err", err)
			}
		}
	}
	if !s.table && s.used() {
		s.table = true
		add("mpls table add 0", vppMsgMPLSTableAddDel, vppMsgMPLSTableReply,
			func(id uint16, c, ctx uint32) []byte { return vppMPLSTableMsg(id, c, ctx, true, 0) }, failed("mpls table"))
	}

	// ports that take labelled packets; VPP counts who enabled MPLS on them (vpp_mpls.go)
	for _, name := range slices.Sorted(maps.Keys(s.coreHave)) {
		if sw := s.coreHave[name]; !s.core[name] || sw != d.swIf[name] {
			delete(s.coreHave, name)
			op := mplsEnableOp(name, sw, false)
			add(op.Desc, op.Msg, op.Reply, op.Build, ignore)
		}
	}
	for _, name := range slices.Sorted(maps.Keys(s.core)) {
		sw, ok := d.swIf[name]
		if _, on := s.coreHave[name]; on || !ok || !d.ports[name] || s.errs["core "+name] != "" {
			continue
		}
		s.coreHave[name] = sw
		op := mplsEnableOp(name, sw, true)
		add(op.Desc, op.Msg, op.Reply, op.Build, func(err error) {
			if err != nil {
				delete(s.coreHave, name)
			}
			failed("core " + name)(err)
		})
	}

	// what goes: MACs and labels before the tunnels they name
	delMAC := func(k vppL2MAC) {
		sw := s.macHave[k]
		delete(s.macHave, k)
		// VPP refuses when the host has been learned elsewhere since: right so
		add("l2fib del "+k.String(), vppMsgL2FIBAddDel, vppMsgL2FIBAddDelRply,
			func(id uint16, c, ctx uint32) []byte {
				return vppL2FIBEntryMsg(id, c, ctx, false, k.MAC, k.BD, sw, false)
			}, ignore)
	}
	macKeys := func(m map[vppL2MAC]uint32) []vppL2MAC {
		return slices.SortedFunc(maps.Keys(m), func(a, b vppL2MAC) int {
			if a.BD != b.BD {
				return int(a.BD) - int(b.BD)
			}
			return slices.Compare(a.MAC[:], b.MAC[:])
		})
	}
	for _, k := range macKeys(s.macHave) {
		if _, want := s.macs[k]; !want || !d.bdCreated(k.BD) {
			delMAC(k)
		}
	}
	for _, l := range slices.Sorted(maps.Keys(s.labelHave)) {
		w, want := s.labels[l]
		if want && (w.Kernel || s.ports[w.Port] != nil) {
			continue
		}
		for _, r := range s.labelHave[l] {
			op := mplsRouteOp(false, r)
			add(op.Desc, op.Msg, op.Reply, op.Build, ignore)
		}
		delete(s.labelHave, l)
	}
	inUse := map[uint32]bool{}
	for _, sw := range s.macHave {
		inUse[sw] = true
	}
	for _, name := range slices.Sorted(maps.Keys(s.st)) {
		st := s.st[name]
		if s.ports[name] != nil || inUse[st.sw] {
			continue
		}
		d.l2Leave(name, st, add)
		add("mpls tunnel del "+name, vppMsgMPLSTunnel, vppMsgMPLSTunnelReply,
			func(id uint16, c, ctx uint32) []byte {
				return vppMPLSTunnelMsg(id, c, ctx, false, st.sw, name, st.paths)
			}, failed("removal of "+name))
		delete(s.st, name)
		delete(s.counts, st.sw)
	}

	for _, name := range slices.Sorted(maps.Keys(s.ports)) {
		key := "port " + name
		if s.errs[key] != "" {
			continue
		}
		p, st := s.ports[name], s.st[name]
		paths := d.l2Paths(p)
		why := error(nil)
		if p.Path != nil {
			why = d.l2PathError(p.Path)
		}
		if k := "path " + name; why == nil {
			delete(s.errs, k)
		} else if s.errs[k] != why.Error() {
			failed(k)(why)
		}
		if st == nil {
			var sw uint32
			ops = append(ops, vppOp{Desc: "mpls tunnel add " + name, Msg: vppMsgMPLSTunnel, Reply: vppMsgMPLSTunnelReply,
				Build: func(id uint16, c, ctx uint32) []byte { return vppMPLSTunnelMsg(id, c, ctx, true, vppNoIf, name, paths) },
				Done:  func(b []byte) { sw = (&vppDec{b: b}).u32() }})
			after = append(after, func(err error) {
				if err != nil {
					failed(key)(err)
					return
				}
				s.st[name] = &vppL2PortState{sw: sw, paths: paths, learn: true}
			})
			continue
		}
		for _, step := range vppL2PathSteps(st.paths, paths) {
			what := "del "
			if step.Add {
				what = "add "
			}
			add("mpls tunnel path "+what+name, vppMsgMPLSTunnel, vppMsgMPLSTunnelReply,
				func(id uint16, c, ctx uint32) []byte {
					return vppMPLSTunnelMsg(id, c, ctx, step.Add, st.sw, name, []vppPath{step.Path})
				}, failed(key))
		}
		st.paths = paths
		if st.bd != 0 && (st.bd != p.BD || !d.bdCreated(st.bd)) {
			d.l2Leave(name, st, add)
		}
		if st.up != p.Up {
			up := p.Up
			st.up = up
			add(fmt.Sprintf("mpls tunnel %s up=%v", name, up), vppMsgSetFlags, vppMsgSetFlagsReply,
				func(id uint16, c, ctx uint32) []byte { return vppIfFlagsMsg(id, c, ctx, st.sw, up) }, failed(key))
			if !up && p.Learn {
				add("l2fib flush "+name, vppMsgL2FIBFlushIf, vppMsgL2FIBFlushIfRply,
					func(id uint16, c, ctx uint32) []byte { return vppSwIfMsg(id, c, ctx, st.sw) }, ignore)
			}
		}
		if p.BD != 0 && st.bd == 0 && d.bdCreated(p.BD) {
			st.bd, st.learn = p.BD, true
			add(fmt.Sprintf("mpls tunnel join %s %d", name, p.BD), vppMsgL2Bridge, vppMsgL2BridgeReply,
				func(id uint16, c, ctx uint32) []byte {
					return vppL2BridgeMsg(id, c, ctx, st.sw, p.BD, vppL2PortNormal, p.SHG, true)
				}, func(err error) {
					if err != nil {
						st.bd = 0
					}
					failed(key)(err)
				})
		}
		if st.bd != 0 && st.learn != p.Learn {
			st.learn = p.Learn
			add(fmt.Sprintf("mpls tunnel learn %s %v", name, p.Learn), vppMsgL2FeatFlags, vppMsgL2FeatFlagsRply,
				func(id uint16, c, ctx uint32) []byte { return vppL2FeatMsg(id, c, ctx, st.sw, p.Learn, vppL2FeatLearn) }, failed(key))
		}
	}

	for _, l := range slices.Sorted(maps.Keys(s.labels)) {
		key, w := fmt.Sprintf("label %d", l), s.labels[l]
		if s.errs[key] != "" {
			continue
		}
		var rs []*vppMPLSRoute
		if w.Kernel {
			var err error
			rs, err = vppBuildMPLS(l, vppKernelLabel, d.swIf, func() (vppPath, bool) { return d.door(0, false) })
			if err != nil {
				if len(s.labelHave[l]) == 0 {
					continue // there will be a door: ifOps marks this
				}
			}
		} else {
			st := s.st[w.Port]
			if st == nil {
				continue // the next round
			}
			var flags uint32
			if w.CW {
				flags = vppPathPopCW
			}
			rs = []*vppMPLSRoute{{Label: l, EOS: true, EOSProto: vppNHEthernet,
				Paths: []vppPath{{SwIfIndex: st.sw, Type: vppPathIfRx, Proto: vppNHEthernet, Flags: flags}}}}
		}
		have := s.labelHave[l]
		if reflect.DeepEqual(rs, have) {
			continue
		}
		s.labelHave[l] = rs
		for _, old := range have {
			if !slices.ContainsFunc(rs, func(r *vppMPLSRoute) bool { return r.EOS == old.EOS }) {
				op := mplsRouteOp(false, old)
				add(op.Desc, op.Msg, op.Reply, op.Build, ignore)
			}
		}
		for _, r := range rs {
			op := mplsRouteOp(true, r)
			add(op.Desc, op.Msg, op.Reply, op.Build, func(err error) {
				if err != nil {
					delete(s.labelHave, l)
				}
				failed(key)(err)
			})
		}
	}

	for _, k := range macKeys(s.macs) {
		st := s.st[vppL2NHPort(s.macs[k])]
		if st == nil || st.bd == 0 || !d.bdCreated(k.BD) || s.errs["mac "+k.String()] != "" {
			continue
		}
		old, had := s.macHave[k]
		if had && old == st.sw && !s.again[k] {
			continue
		}
		delete(s.again, k)
		s.macHave[k] = st.sw
		add("l2fib add "+k.String(), vppMsgL2FIBAddDel, vppMsgL2FIBAddDelRply,
			func(id uint16, c, ctx uint32) []byte {
				return vppL2FIBEntryMsg(id, c, ctx, true, k.MAC, k.BD, st.sw, false)
			},
			func(err error) {
				if err != nil {
					if delete(s.macHave, k); had {
						s.macHave[k] = old // and its tunnel has to stay
					}
				}
				failed("mac " + k.String())(err)
			})
	}
	s.dirty = len(ops) > n // look again: what was made now can be used
	return ops, after, s.dirty
}

// l2Leave takes a tunnel out of its bridge domain. Caller holds mu.
func (d *vppDP) l2Leave(name string, st *vppL2PortState, add func(string, string, string, func(uint16, uint32, uint32) []byte, func(error))) {
	if st.bd == 0 {
		return
	}
	sw, bd := st.sw, st.bd
	st.bd = 0
	add(fmt.Sprintf("mpls tunnel leave %s %d", name, bd), vppMsgL2Bridge, vppMsgL2BridgeReply,
		func(id uint16, c, ctx uint32) []byte {
			return vppL2BridgeMsg(id, c, ctx, sw, bd, vppL2PortNormal, 0, false)
		}, func(error) {})
}

// ---------------------------------------------------------------- reading VPP

// l2Names are the names of a domain's members, by interface. Caller holds mu.
func (d *vppDP) l2Names(bd uint32) (ports, tunnels map[uint32]string) {
	ports, tunnels = map[uint32]string{}, map[uint32]string{}
	for n, h := range d.ifsHave {
		if h.Bridge == bd {
			ports[d.swIf[n]] = n
		}
	}
	for n, st := range d.l2.st {
		if st.bd == bd {
			tunnels[st.sw] = n
		}
	}
	return
}

// l2Learned are the MAC addresses a domain learned: on its ports, and on tunnels.
func (d *vppDP) l2Learned(bd uint32) (ports, tunnels map[[6]byte]string, err error) {
	d.mu.Lock()
	api := d.api
	pn, tn := d.l2Names(bd)
	d.mu.Unlock()
	if api == nil {
		return nil, nil, errVPPDown
	}
	es, err := api.L2FIB(bd)
	if err != nil {
		return nil, nil, err
	}
	ports, tunnels = map[[6]byte]string{}, map[[6]byte]string{}
	for _, e := range es {
		if e.Static || e.BVI {
			continue
		}
		if n, ok := pn[e.SwIf]; ok {
			ports[e.MAC] = n
		} else if n, ok := tn[e.SwIf]; ok {
			tunnels[e.MAC] = n
		}
	}
	return ports, tunnels, nil
}

// l2Forget removes learned addresses of a domain.
func (d *vppDP) l2Forget(bd uint32, which func(mac [6]byte, port string) bool) error {
	d.mu.Lock()
	api := d.api
	pn, tn := d.l2Names(bd)
	d.mu.Unlock()
	if api == nil {
		return nil // nothing learned
	}
	es, err := api.L2FIB(bd)
	if err != nil {
		return err
	}
	maps.Copy(pn, tn)
	var ops []vppOp
	for _, e := range es {
		if n, ok := pn[e.SwIf]; ok && !e.Static && !e.BVI && which(e.MAC, n) {
			ops = append(ops, vppOp{Desc: fmt.Sprintf("l2fib forget %d %x", bd, e.MAC), Msg: vppMsgL2FIBAddDel, Reply: vppMsgL2FIBAddDelRply,
				Build: func(id uint16, c, ctx uint32) []byte {
					return vppL2FIBEntryMsg(id, c, ctx, false, e.MAC, bd, e.SwIf, false)
				}})
		}
	}
	api.Batch(ops) // one that has moved or aged meanwhile is not an error
	return nil
}

// l2Neighbors are the hosts VPP has heard on the BVI of a domain.
func (d *vppDP) l2Neighbors(bd uint32) ([]vppNeigh, error) {
	d.mu.Lock()
	api, st := d.api, d.bdSt[bd]
	var sw uint32
	ok := st != nil && st.ready && st.hasBVI
	if ok {
		sw = st.bvi
	}
	d.mu.Unlock()
	if api == nil || !ok {
		return nil, errVPPDown
	}
	return api.Neighbors(sw)
}

// ---------------------------------------------------------------- counters

const vppL2CountAge = time.Second

// l2Count gives a tunnel's counters: received is what came in as if from it. VPP counts
// nothing of what a layer 2 MPLS tunnel sends: it hands the frame to the path's labels
// without the interface's output node, and load-balance objects count for layer 3 only.
func (d *vppDP) l2Count(name string) l2PWCounters {
	d.mu.Lock()
	cli, at := d.l2.cli, d.l2.readAt
	d.mu.Unlock()
	if cli != nil && time.Since(at) > vppL2CountAge {
		if ifs, err := cli("show interface"); err == nil {
			d.mu.Lock()
			d.l2.readAt, d.l2.counts = time.Now(), parseVPPL2Counters(ifs)
			d.mu.Unlock()
		}
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	c := l2PWCounters{}
	if st := d.l2.st[name]; st != nil {
		c = d.l2.counts[st.sw]
		c.NoTx = true
	}
	return c
}

func (d *vppDP) l2SetCLI(f func(string) (string, error)) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.l2.cli = f
}

// parseVPPL2Counters reads the tunnels in "show interface", by sw_if_index.
func parseVPPL2Counters(ifs string) map[uint32]l2PWCounters {
	out := map[uint32]l2PWCounters{}
	byName := parseVPPInterfaces(ifs)
	for _, line := range strings.Split(ifs, "\n") {
		f := strings.Fields(line)
		if len(f) < 3 || line[0] == ' ' || !strings.HasPrefix(f[0], "mpls-tunnel") {
			continue
		}
		c := byName[f[0]]
		out[uint32(atoi(f[1]))] = l2PWCounters{RxPackets: c.RxPackets, RxBytes: c.RxBytes, TxDropped: c.Drops}
	}
	return out
}

// l2Status is what of Ethernet over MPLS VPP has, for show dataplane; nil: nothing is
// wanted of it. Caller holds mu.
func (d *vppDP) l2Status() *VPPL2Status {
	if !d.l2.used() {
		return nil
	}
	st := &VPPL2Status{Tunnels: len(d.l2.st), MACs: len(d.l2.macHave), Errors: maps.Clone(d.l2.errs)}
	for l, rs := range d.l2.labelHave {
		switch w := d.l2.labels[l]; {
		case len(rs) == 0:
		case w.Kernel:
			st.KernelLabels++
		default:
			st.Labels++
		}
	}
	return st
}

// VPPL2Status sums up Ethernet over MPLS in VPP.
type VPPL2Status struct {
	Tunnels      int               `json:"tunnels"`
	Labels       int               `json:"labels"`        // VPP decapsulates
	KernelLabels int               `json:"kernel_labels"` // handed to the kernel
	MACs         int               `json:"macs"`
	Errors       map[string]string `json:"errors,omitempty"`
}
