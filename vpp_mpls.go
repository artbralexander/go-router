package main

// The MPLS forwarding backend "vpp": mplsFwd writes every label to the kernel
// first, as for the other backends, and then to VPP's MPLS FIB through this
// fast path, over the binary API (mpls_route_add_del without multipath, which
// replaces an entry in one step). Unlike the eBPF programs, VPP has no kernel
// to hand a packet to: a labelled packet arriving on a VPP port is forwarded by
// VPP or dropped, so a label VPP cannot take is reported (show mpls forwarding
// statistics) rather than left to Linux. Labelled packets the router sends
// itself still leave through the kernel and the TAP mirror.

import (
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"sync"
	"time"
)

// vppMPLSWant is one entry of a label: end of stack or not.
type vppMPLSWant struct {
	EOS      bool
	EOSProto uint8
	Paths    []vppPathWant
	Deag     uint32 // pop and look up in this IP table (a VPN label)
	// Kernel: hand the packet, label and all, to the kernel through the main
	// table's door; its label table, written first, has the same entry.
	Kernel bool
	Next   bool // pop, and look up the label under it in the MPLS table
}

// vppOwnLabel is a label that ends in this router, such as its own SID: what is under it
// is another label, for VPP to forward by, or a packet, which the kernel routes.
var vppOwnLabel = []vppMPLSWant{{EOS: true, EOSProto: vppNHIP4, Kernel: true}, {EOS: false, Next: true}}

// vppKernelLabel: both entries of a label go to the kernel.
var vppKernelLabel = []vppMPLSWant{{EOS: true, EOSProto: vppNHIP4, Kernel: true}, {EOS: false, Kernel: true}}

// vppLabelRoutes returns the VPP entries of a label, or why VPP cannot take
// it. port gives the VPP-forwarded port of a kernel ifindex. What VPP cannot
// forward itself goes to the kernel: a VPN label (one label serves IPv4 and
// IPv6, and VPP's end-of-stack entry has one payload protocol), and a next hop
// that is not through a VPP-forwarded port.
func vppLabelRoutes(e *mplsFwdEntry, port func(int) (string, bool)) ([]vppMPLSWant, string) {
	if e.VRF != "" {
		return vppKernelLabel, ""
	}
	if len(e.Paths) == 0 {
		return nil, "no next hop"
	}
	if p := e.Paths[0]; len(e.Paths) == 1 && !p.NextHop.IsValid() && len(p.Out) == 0 {
		if name, _ := port(p.Ifindex); name == "lo" {
			return vppOwnLabel, ""
		}
	}
	var eos, neos []vppPathWant
	proto := uint8(vppNHIP4)
	for _, p := range e.Paths {
		name, ok := port(p.Ifindex)
		if !ok {
			return vppKernelLabel, ""
		}
		var out []uint32
		for _, l := range p.Out {
			if l == ldpImplicitNull {
				continue
			}
			if l > mplsLabelMax {
				return nil, fmt.Sprintf("outgoing label %d", l)
			}
			out = append(out, l)
		}
		nh := p.NextHop.Unmap()
		if nh.Is6() {
			proto = vppNHIP6
		}
		eos = append(eos, vppPathWant{Port: name, NextHop: nh, Labels: out})
		// below the top label there is another one: a pop (PHP) must say so,
		// with the implicit null label, or VPP would forward the rest as IP
		nl := out
		if len(nl) == 0 {
			nl = []uint32{ldpImplicitNull}
		}
		neos = append(neos, vppPathWant{Port: name, NextHop: nh, Labels: nl})
	}
	return []vppMPLSWant{{EOS: true, EOSProto: proto, Paths: eos}, {EOS: false, Paths: neos}}, ""
}

// vppMPLS is the running "vpp" backend.
type vppMPLS struct {
	dp *vppDP

	mu      sync.Mutex
	enabled map[string]uint32 // ports with MPLS on
	labels  map[uint32][]*vppMPLSRoute
	log     []MPLSAccelError
}

func newVPPMPLS(p *mplsAccelPlan, dp *vppDP) (*vppMPLS, error) {
	api, _ := dp.client()
	if api == nil {
		return nil, errVPPDown
	}
	errs := api.Batch([]vppOp{{Desc: "mpls table add 0", Msg: vppMsgMPLSTableAddDel, Reply: vppMsgMPLSTableReply,
		Build: func(id uint16, c, ctx uint32) []byte { return vppMPLSTableMsg(id, c, ctx, true, 0) }}})
	if errs[0] != nil {
		return nil, fmt.Errorf("vpp: mpls table: %w", errs[0])
	}
	a := &vppMPLS{dp: dp, enabled: map[string]uint32{}, labels: map[uint32][]*vppMPLSRoute{}}
	a.Apply(p)
	return a, nil
}

func (a *vppMPLS) errorf(format string, args ...any) {
	a.log = append(a.log, MPLSAccelError{Time: time.Now().UTC().Format(time.RFC3339), Message: fmt.Sprintf(format, args...)})
	if len(a.log) > 50 {
		a.log = a.log[len(a.log)-50:]
	}
}

func mplsEnableOp(name string, sw uint32, on bool) vppOp {
	return vppOp{Desc: fmt.Sprintf("mpls enable %s %v", name, on), Msg: vppMsgMPLSEnable, Reply: vppMsgMPLSEnableReply,
		Build: func(id uint16, c, ctx uint32) []byte { return vppIfEnableMsg(id, c, ctx, sw, on) }}
}

func (a *vppMPLS) Apply(p *mplsAccelPlan) {
	a.mu.Lock()
	defer a.mu.Unlock()
	api, swIf := a.dp.client()
	if api == nil {
		a.errorf("apply: %v", errVPPDown)
		return
	}
	want := map[string]uint32{}
	for _, i := range p.Ifaces {
		if sw, ok := swIf[i.Iface]; ok && i.Backend == mplsBackendVPP {
			want[i.Iface] = sw
		} else if i.Backend == mplsBackendVPP {
			a.errorf("%s: no VPP interface", i.Iface)
		}
	}
	var ops []vppOp
	var names []string
	var on []bool
	for _, n := range slices.Sorted(maps.Keys(a.enabled)) {
		if sw, ok := want[n]; !ok || sw != a.enabled[n] {
			ops, names, on = append(ops, mplsEnableOp(n, a.enabled[n], false)), append(names, n), append(on, false)
		}
	}
	for _, n := range slices.Sorted(maps.Keys(want)) {
		if sw, ok := a.enabled[n]; !ok || sw != want[n] {
			ops, names, on = append(ops, mplsEnableOp(n, want[n], true)), append(names, n), append(on, true)
		}
	}
	for i, err := range api.Batch(ops) {
		switch {
		case err != nil:
			a.errorf("%s: %v", ops[i].Desc, err)
		case on[i]:
			a.enabled[names[i]] = want[names[i]]
		default:
			delete(a.enabled, names[i])
		}
	}
}

// build gives the API form of a label's entries.
func vppBuildMPLS(label uint32, ws []vppMPLSWant, swIf map[string]uint32, door func() (vppPath, bool)) ([]*vppMPLSRoute, error) {
	var out []*vppMPLSRoute
	for _, w := range ws {
		r := &vppMPLSRoute{Label: label, EOS: w.EOS, EOSProto: w.EOSProto}
		if w.Kernel {
			p, ok := door()
			if !ok {
				return nil, fmt.Errorf("no VPP-forwarded port in the main table to hand it to the kernel")
			}
			p.TableID, p.Labels = 0, []uint32{label} // the same label: the kernel's entry
			r.Paths = []vppPath{p}
		}
		if w.Next {
			r.Paths = []vppPath{{SwIfIndex: vppNoIf, Proto: vppNHMPLS, NextHop: netip.IPv4Unspecified()}}
		}
		if w.Deag != 0 {
			r.Paths = []vppPath{{SwIfIndex: vppNoIf, TableID: w.Deag, Proto: vppNHIP4, NextHop: netip.IPv4Unspecified()}}
		}
		for _, p := range w.Paths {
			sw, ok := swIf[p.Port]
			if !ok {
				return nil, fmt.Errorf("port %s has no VPP interface", p.Port)
			}
			proto := uint32(vppNHIP4)
			if p.NextHop.Is6() {
				proto = vppNHIP6
			}
			r.Paths = append(r.Paths, vppPath{SwIfIndex: sw, Proto: proto, NextHop: p.NextHop, Labels: p.Labels})
		}
		out = append(out, r)
	}
	return out, nil
}

func mplsRouteOp(add bool, r *vppMPLSRoute) vppOp {
	verb := "del"
	if add {
		verb = "add"
	}
	return vppOp{Desc: fmt.Sprintf("mpls %s %d eos=%v", verb, r.Label, r.EOS), Msg: vppMsgMPLSRouteAddDel, Reply: vppMsgMPLSRouteReply,
		Build: func(id uint16, c, ctx uint32) []byte { return vppMPLSRouteMsg(id, c, ctx, add, r) }}
}

// SetEntry replaces a label in one step per entry; an entry the label no
// longer has (a transit label that became a VPN label) is deleted.
func (a *vppMPLS) SetEntry(e *mplsFwdEntry) (string, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	api, swIf := a.dp.client()
	if api == nil {
		return "", errVPPDown
	}
	ws, why := vppLabelRoutes(e, a.dp.portOf)
	var rs []*vppMPLSRoute
	if why == "" {
		var err error
		if rs, err = vppBuildMPLS(e.Label, ws, swIf, a.dp.mainDoor); err != nil {
			why = err.Error()
		}
	}
	var ops []vppOp
	for _, old := range a.labels[e.Label] {
		if !slices.ContainsFunc(rs, func(r *vppMPLSRoute) bool { return r.EOS == old.EOS }) {
			ops = append(ops, mplsRouteOp(false, old))
		}
	}
	for _, r := range rs {
		ops = append(ops, mplsRouteOp(true, r))
	}
	errs := api.Batch(ops)
	if err := errors.Join(errs...); err != nil {
		// leave nothing half-written: take the label out
		var del []vppOp
		for _, r := range rs {
			del = append(del, mplsRouteOp(false, r))
		}
		api.Batch(del)
		delete(a.labels, e.Label)
		return "", err
	}
	if why != "" {
		delete(a.labels, e.Label)
		return why, nil
	}
	a.labels[e.Label] = rs
	return "", nil
}

func (a *vppMPLS) Set(label uint32, _ []byte) error {
	return fmt.Errorf("label %d: the VPP backend takes entries, not map values", label)
}

func (a *vppMPLS) Delete(label uint32) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	api, _ := a.dp.client()
	if api == nil {
		delete(a.labels, label)
		return nil
	}
	var ops []vppOp
	for _, r := range a.labels[label] {
		ops = append(ops, mplsRouteOp(false, r))
	}
	delete(a.labels, label)
	for i, err := range api.Batch(ops) {
		if err != nil {
			a.errorf("%s: %v", ops[i].Desc, err)
		}
	}
	return nil
}

func (a *vppMPLS) ZeroSlot(uint32) {}

func (a *vppMPLS) Status(_ map[uint32]uint32, _ bool) MPLSAccelStatus {
	a.mu.Lock()
	defer a.mu.Unlock()
	st := MPLSAccelStatus{Log: slices.Clone(a.log)}
	for _, name := range slices.Sorted(maps.Keys(a.enabled)) {
		st.Interfaces = append(st.Interfaces, MPLSAccelIf{Name: name, Backend: mplsBackendVPP, Mode: fmt.Sprintf("vpp sw_if_index %d", a.enabled[name])})
	}
	st.Kernel = map[string]string{"vpp_labels": fmt.Sprint(len(a.labels))}
	return st
}

// Close takes the labels and the interfaces out of VPP. When VPP itself is
// going away the operations fail, which does not matter.
func (a *vppMPLS) Close() {
	a.mu.Lock()
	defer a.mu.Unlock()
	if api, _ := a.dp.client(); api != nil {
		var ops []vppOp
		for _, l := range slices.Sorted(maps.Keys(a.labels)) {
			for _, r := range a.labels[l] {
				ops = append(ops, mplsRouteOp(false, r))
			}
		}
		for _, n := range slices.Sorted(maps.Keys(a.enabled)) {
			ops = append(ops, mplsEnableOp(n, a.enabled[n], false))
		}
		api.Batch(ops)
	}
	a.labels, a.enabled = map[uint32][]*vppMPLSRoute{}, map[string]uint32{}
}

// client returns the connected API and the port map, or nil.
func (d *vppDP) client() (vppClient, map[string]uint32) {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.api, maps.Clone(d.swIf)
}

// portOf gives the VPP-forwarded port behind a kernel ifindex.
func (d *vppDP) portOf(ifindex int) (string, bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	n := d.name(ifindex)
	return n, d.vppPort(n)
}

// mainDoor is the main table's door, for labels the kernel forwards.
func (d *vppDP) mainDoor() (vppPath, bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.door(0, false)
}
