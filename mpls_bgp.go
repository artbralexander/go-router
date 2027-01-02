package main

// MPLS without LDP. BGP distributes labels itself (VPNv4/VPNv6 routes, labeled
// unicast), so the kernel must forward labelled packets whenever BGP uses
// labels, as IOS does with "mpls bgp forwarding". This file is the router's
// side of that:
//
//   - the "mpls-kernel" unit loads the kernel's MPLS modules and opens the label
//     table whenever LDP or BGP needs it (mplsKernelWanted), and hands it to the
//     single LFIB writer (mpls_fwd.go). LDP no longer owns it.
//   - interfaces accept labelled packets (net.mpls.conf.IF.input) when they have
//     "mpls bgp forwarding", or lead to a directly connected BGP neighbor in a
//     VPN family or with send-label (IOS turns that on by itself for eBGP; this
//     router also does it for directly connected iBGP neighbors).
//   - VRFs follow the kernel's MPLS state without a restart: their VPN labels
//     are added and their VPN routes programmed when MPLS comes up.
//   - BGP's own labels (bgp_labels.go) become swap entries: local label to the
//     received label toward the next hop it was learned from, resolved through
//     MainRIB.Transport (connected, LDP or a BGP labeled unicast route).

import (
	"context"
	"fmt"
	"log/slog"
	"maps"
	"net"
	"net/netip"
	"slices"
	"sort"
	"time"
)

// ---------------------------------------------------------------- configuration

// labelNeighbor reports whether a neighbor exchanges labelled routes.
func labelNeighbor(n NeighborConfig) bool {
	return n.SendLabel["ipv4"] != "" || n.SendLabel["ipv6"] != "" ||
		slices.Contains(n.Families, "ipv4-vpn") || slices.Contains(n.Families, "ipv6-vpn")
}

// bgpMPLS reports whether BGP uses labels: a VRF exchanged as VPN routes, or a
// neighbor in a VPN family or with send-label.
func (c *Config) bgpMPLS() bool {
	if c.BGP == nil {
		return false
	}
	for _, v := range c.VRFs {
		if v.RD != "" {
			return true
		}
	}
	for _, n := range c.BGP.Neighbors {
		if labelNeighbor(c.BGP.effective(n)) {
			return true
		}
	}
	for _, g := range c.BGP.PeerGroups {
		if labelNeighbor(g) {
			return true
		}
	}
	return false
}

// mplsKernelWanted reports whether the kernel must forward labelled packets.
func (c *Config) mplsKernelWanted() bool {
	return (c.InstallRoutes == nil || *c.InstallRoutes) && (c.MPLS != nil || len(c.MPLSBGPForwarding) > 0 || c.bgpMPLS() || c.srWanted() || c.teOn())
}

// mplsLabelRange is the range dynamic labels come from.
func (c *Config) mplsLabelRange() (uint32, uint32) {
	if c.MPLS != nil {
		return c.MPLS.labelRange()
	}
	return mplsLabelMin, mplsLabelMax
}

// mplsBGPNeighbors lists the addresses of the BGP neighbors that exchange
// labelled routes and may be directly connected (no ebgp-multihop above 1).
func (c *Config) mplsBGPNeighbors() []netip.Addr {
	if c.BGP == nil {
		return nil
	}
	var out []netip.Addr
	l3 := c.evpnMPLSRouting() // evpn_mpls_l3.go
	for _, n := range c.BGP.Neighbors {
		e := c.BGP.effective(n)
		if !labelNeighbor(e) && !(l3 && slices.Contains(e.Families, "evpn")) || e.EBGPMultihop > 1 {
			continue
		}
		if a, err := netip.ParseAddr(e.Address); err == nil {
			out = append(out, a.Unmap())
		}
	}
	return out
}

// mplsBGPIfaces lists the interfaces that accept labelled packets for BGP as
// far as the configuration tells: "mpls bgp forwarding", and the interfaces
// whose configured subnet holds a labelled BGP neighbor. The kernel watcher
// also finds neighbors on interfaces addressed by DHCP (mplsInputLoop).
func (c *Config) mplsBGPIfaces() []string {
	set := map[string]bool{}
	for _, n := range c.MPLSBGPForwarding {
		set[n] = true
	}
	nbrs := c.mplsBGPNeighbors()
	for _, ic := range c.Interfaces {
		if ic.VRF != "" {
			continue
		}
		for _, s := range ic.Addresses {
			p, err := netip.ParsePrefix(s)
			if err != nil {
				continue
			}
			for _, a := range nbrs {
				if p.Masked().Contains(a) {
					set[ic.Name] = true
				}
			}
		}
	}
	return slices.Sorted(func(yield func(string) bool) {
		for n := range set {
			if !yield(n) {
				return
			}
		}
	})
}

func validateMPLSBGP(c *Config) error {
	seen := map[string]bool{}
	for _, n := range c.MPLSBGPForwarding {
		if err := validIfname(n); err != nil {
			return fmt.Errorf("mpls bgp forwarding: %w", err)
		}
		if seen[n] {
			return fmt.Errorf("interface %s: mpls bgp forwarding is set twice", n)
		}
		seen[n] = true
		if i := slices.IndexFunc(c.Interfaces, func(ic InterfaceConf) bool { return ic.Name == n }); i >= 0 && c.Interfaces[i].VRF != "" {
			return fmt.Errorf("interface %s: mpls bgp forwarding needs an interface in the default table", n)
		}
	}
	return nil
}

// ---------------------------------------------------------------- the kernel unit

func (r *Router) mplsKernelUnit() *unit {
	return &unit{name: "mpls-kernel", class: classResource,
		spec: func(c *Config) any {
			if !c.mplsKernelWanted() {
				return nil
			}
			return struct{ On bool }{true}
		},
		start: r.startMPLSKernel}
}

// startMPLSKernel opens the kernel's label table for LDP, BGP and the VRFs.
func (r *Router) startMPLSKernel(c *Config) error {
	r.labels.SetRange(c.mplsLabelRange())
	if !enableMPLS() {
		r.mplsWhy.Store("kernel MPLS routing (CONFIG_MPLS_ROUTING) is not available")
		slog.Warn("kernel MPLS routing not available (CONFIG_MPLS_ROUTING): labels are distributed but nothing is forwarded", "proto", "mpls")
		return nil
	}
	dp, err := newMPLSDataplane()
	if err != nil {
		r.mplsWhy.Store("label table: " + err.Error())
		slog.Warn("kernel MPLS label table", "proto", "mpls", "err", err)
		return nil
	}
	r.mfwd.setLinux(dp)
	r.adoptLabels(c)
	r.mplsWhy.Store("")
	r.mplsOn.Store(true)
	r.vrfMPLS(true)
	r.kickBGPLabels()
	r.onStop("mpls-kernel", func() {
		r.mplsOn.Store(false)
		r.vrfMPLS(false)
		if !grExiting.Load() {
			r.mfwd.sweep()
		}
		r.mfwd.setLinux(nil)
		r.mplsWhy.Store("MPLS is not configured")
	})
	r.launch("mpls-kernel", "mpls input interfaces", r.mplsInputLoop)
	return nil
}

// adoptLabels finds the labels that a crashed process left in the kernel's table and
// deletes them after a while, if nobody has written them again. Those of the segment
// routing global block have their own sweep (sr.go).
func (r *Router) adoptLabels(c *Config) {
	all, err := mplsKernelLabels(SRBlock{16, 1<<20 - 1})
	if err != nil {
		slog.Debug("kernel label table", "proto", "mpls", "err", err)
		return
	}
	if sr := c.srMPLS(); sr != nil {
		b := sr.global()
		all = slices.DeleteFunc(all, func(l uint32) bool { return l >= b.Lo && l <= b.Hi })
	}
	if len(all) == 0 {
		return
	}
	r.mfwd.adopt(all)
	r.launch("mpls-kernel", "mpls label sweep", func(ctx context.Context) error {
		select {
		case <-ctx.Done():
		case <-time.After(c.labelsKept()):
			if n := r.mfwd.sweep(); n > 0 {
				slog.Info("labels of an earlier process deleted", "proto", "mpls", "labels", n)
			}
			<-ctx.Done()
		}
		return nil
	})
}

// mplsInputLoop keeps net.mpls.conf.IF.input on for the interfaces BGP's
// labelled packets arrive on: explicit ones, and those toward directly connected
// labelled neighbors, found in the RIB's connected routes.
func (r *Router) mplsInputLoop(ctx context.Context) error {
	changed := r.mrib.Subscribe()
	defer r.mrib.Unsubscribe(changed)
	tick := time.NewTicker(10 * time.Second)
	defer tick.Stop()
	on := map[string]bool{}
	defer func() {
		c := r.config()
		if grExiting.Load() {
			on = nil // segment routing's labels stay in the kernel and must keep working (sr.go)
		}
		for n := range on {
			if c.MPLS == nil || !slices.Contains(c.MPLS.Interfaces, n) {
				_ = writeSysctl("net/mpls/conf/"+n+"/input", "0")
			}
		}
		r.mplsBGPIfs.Store(nil)
	}()
	for {
		c := r.config()
		want := map[string]bool{}
		for _, n := range c.mplsBGPIfaces() {
			want[n] = true
		}
		for _, a := range c.mplsBGPNeighbors() {
			if idx, ok := r.mrib.ConnectedIfindex(a); ok {
				if ifc, err := net.InterfaceByIndex(idx); err == nil {
					want[ifc.Name] = true
				}
			}
		}
		bgp := maps.Clone(want)
		for _, n := range r.sr.ifaces() { // segment routing's interfaces (sr.go)
			want[n] = true
		}
		for _, n := range c.teIfaces() { // traffic engineering's (te_config.go)
			want[n] = true
		}
		for n := range want {
			if !on[n] {
				if err := writeSysctl("net/mpls/conf/"+n+"/input", "1"); err == nil {
					on[n] = true
				}
			}
		}
		for n := range on {
			if !want[n] {
				if c.MPLS == nil || !slices.Contains(c.MPLS.Interfaces, n) {
					_ = writeSysctl("net/mpls/conf/"+n+"/input", "0")
				}
				delete(on, n)
			}
		}
		list := make([]string, 0, len(on))
		for n := range on {
			if bgp[n] {
				list = append(list, n)
			}
		}
		sort.Strings(list)
		r.mplsBGPIfs.Store(&list)
		select {
		case <-ctx.Done():
			return nil
		case <-changed:
		case <-tick.C:
		}
	}
}

// ---------------------------------------------------------------- VRFs

// vrfMPLS adds (on) or removes the VPN labels of the running VRFs and has
// their MPLS VPN routes programmed again, when the kernel's MPLS comes or goes.
func (r *Router) vrfMPLS(on bool) {
	if r.vrfs == nil {
		return
	}
	for _, v := range r.vrfs.list() {
		if on && v.p.vpn {
			r.addVPNPop(v.name, v.p.label, v.idx, v.p.table)
		}
		if !on {
			r.delVPNPop(v.name)
		}
		if v.mrib != nil {
			v.mrib.ResyncMPLS()
		}
	}
}

type vpnPop struct {
	label, table uint32
	idx          int
}

// addVPNPop installs a VRF's VPN label: pop and look up in the VRF.
func (r *Router) addVPNPop(vrf string, label uint32, idx int, table uint32) {
	r.popMu.Lock()
	defer r.popMu.Unlock()
	if _, ok := r.vpnPops[vrf]; ok {
		return
	}
	if err := r.mfwd.popToVRF(label, idx, table, vrf, true); err != nil {
		slog.Warn("mpls label", "proto", "vrf", "vrf", vrf, "label", label, "err", err)
		return
	}
	if r.vpnPops == nil {
		r.vpnPops = map[string]vpnPop{}
	}
	r.vpnPops[vrf] = vpnPop{label, table, idx}
}

func (r *Router) delVPNPop(vrf string) {
	r.popMu.Lock()
	defer r.popMu.Unlock()
	p, ok := r.vpnPops[vrf]
	if !ok {
		return
	}
	delete(r.vpnPops, vrf)
	_ = r.mfwd.popToVRF(p.label, p.idx, p.table, vrf, false)
}

// ---------------------------------------------------------------- BGP's label table

// bgpLFIB turns BGP's label bindings into label table entries. It is used by
// one goroutine at a time.
type bgpLFIB struct {
	rib interface {
		TransportColor(netip.Addr, uint32) []PathNH
	}
	dp   mplsDataplane
	sr   *SR           // writes the labels of the global block (bgp_prefixsid.go); nil in a test
	mu   chan struct{} // guards state for Status
	have map[uint32]*bgpLFIBState
}

// bgpLFIBState is one binding and what was made of it.
type bgpLFIBState struct {
	b       bgpLocalLabel
	paths   []lfibPath
	written bool   // the kernel (and the fast path) has it
	reason  string // why not
}

func newBGPLFIB(rib interface {
	TransportColor(netip.Addr, uint32) []PathNH
}, dp mplsDataplane) *bgpLFIB {
	f := &bgpLFIB{rib: rib, dp: dp, mu: make(chan struct{}, 1), have: map[uint32]*bgpLFIBState{}}
	return f
}

func (f *bgpLFIB) lock()   { f.mu <- struct{}{} }
func (f *bgpLFIB) unlock() { <-f.mu }

// swapPaths resolves a binding: one path per way to its next hop, pushing the
// transport labels toward it and then the label the route came with.
func swapPaths(rib interface {
	TransportColor(netip.Addr, uint32) []PathNH
}, b bgpLocalLabel) []lfibPath {
	var out []lfibPath
	for _, p := range rib.TransportColor(b.NH, b.Color) {
		lp := lfibPath{NextHop: p.Addr, Ifindex: p.Ifindex}
		lp.Out = append(slices.Clone(p.Labels), b.Out...)
		out = append(out, lp)
	}
	return out
}

func samePaths(a, b []lfibPath) bool {
	return slices.EqualFunc(a, b, func(x, y lfibPath) bool {
		return x.NextHop == y.NextHop && x.Ifindex == y.Ifindex && slices.Equal(x.Out, y.Out)
	})
}

// sync brings the label table in line with the bindings.
func (f *bgpLFIB) sync(bindings []bgpLocalLabel) {
	f.lock()
	defer f.unlock()
	want := map[uint32]bool{}
	sids := map[uint32]lfibEntry{}
	for _, b := range bindings {
		if b.SID {
			if f.sr != nil {
				if e, ok := sidEntry(f.rib, b, f.sr.lo()); ok {
					sids[b.Label] = e
				}
			}
			continue
		}
		want[b.Label] = true
		paths := swapPaths(f.rib, b)
		st := f.have[b.Label]
		if st == nil {
			st = &bgpLFIBState{}
			f.have[b.Label] = st
		}
		st.b = b
		if st.written && samePaths(st.paths, paths) {
			continue
		}
		st.paths = paths
		if len(paths) == 0 {
			if st.written {
				_ = f.dp.Delete(b.Label)
			}
			st.written, st.reason = false, fmt.Sprintf("no path to next hop %s", b.NH)
			continue
		}
		if err := f.dp.Replace(b.Label, paths); err != nil {
			st.written, st.reason = false, err.Error()
			continue
		}
		st.written, st.reason = true, ""
	}
	for l, st := range f.have {
		if !want[l] {
			if st.written {
				_ = f.dp.Delete(l)
			}
			delete(f.have, l)
		}
	}
	if f.sr != nil {
		f.sr.setBGP(sids)
	}
}

// clear removes every entry, when BGP stops.
func (f *bgpLFIB) clear() { f.sync(nil) }

// entries returns the table as the MPLS status shows it.
func (f *bgpLFIB) entries() []lfibEntry {
	f.lock()
	defer f.unlock()
	out := make([]lfibEntry, 0, len(f.have))
	for l, st := range f.have {
		e := lfibEntry{Label: l, FEC: st.b.N.Prefix, Paths: slices.Clone(st.paths), Proto: "bgp", Reason: st.reason}
		if isVPN(st.b.N.Fam) {
			e.RD = st.b.N.RD.String()
		}
		if len(e.Paths) == 0 {
			e.Paths = []lfibPath{{NextHop: st.b.NH, Out: slices.Clone(st.b.Out)}}
		}
		out = append(out, e)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Label < out[j].Label })
	return out
}

// runBGPLabels programs BGP's bindings until ctx ends: when they change, when
// the routes to their next hops change, and when the kernel's MPLS comes up.
func (r *Router) runBGPLabels(ctx context.Context, b *BGP, f *bgpLFIB) error {
	changed := r.mrib.Subscribe()
	defer r.mrib.Unsubscribe(changed)
	kick := b.LabelKick()
	defer f.clear()
	for {
		f.sync(b.LabelBindings())
		select {
		case <-ctx.Done():
			return nil
		case <-kick:
		case <-changed:
		case <-r.bgpLabelKick:
		}
	}
}

// kickBGPLabels has BGP's bindings written again (the kernel table came up).
func (r *Router) kickBGPLabels() {
	select {
	case r.bgpLabelKick <- struct{}{}:
	default:
	}
}

// ---------------------------------------------------------------- status

// MPLSBGPIfStatus is an interface BGP's labelled packets may arrive on.
func (r *Router) mplsInputIfaces() []string {
	if p := r.mplsBGPIfs.Load(); p != nil {
		return *p
	}
	return nil
}

// mplsConfigured reports whether /api/mpls has anything to say.
func (r *Router) mplsConfigured() bool {
	c := r.config()
	return r.ldp != nil || c.MPLS != nil || len(c.MPLSBGPForwarding) > 0 || c.bgpMPLS() || c.srMPLS() != nil
}

// mplsStatus is LDP's status (when it runs) with the VPN labels of the VRFs and
// BGP's labels added.
func (r *Router) mplsStatus() MPLSStatus {
	var st MPLSStatus
	if r.ldp != nil {
		st = r.ldp.Status()
		for i := range st.Forwarding {
			st.Forwarding[i].Proto = "ldp"
		}
	} else {
		lo, hi := r.labels.Range()
		st = MPLSStatus{Waiting: "LDP is not configured", LabelMin: lo, LabelMax: hi,
			Interfaces: []MPLSIfStatus{}, Discovery: []LDPAdjStatus{}, Neighbors: []LDPNbrStatus{}, Bindings: []LDPBindStatus{}, Forwarding: []lfibEntry{}}
	}
	st.Kernel = r.mplsOn.Load()
	if w, _ := r.mplsWhy.Load().(string); w != "" && !st.Kernel {
		st.KernelReason = w
	}
	st.TTLReplies = r.ttlReplies.Load()
	for _, n := range r.mplsInputIfaces() {
		i := slices.IndexFunc(st.Interfaces, func(x MPLSIfStatus) bool { return x.Name == n })
		if i < 0 {
			st.Interfaces = append(st.Interfaces, MPLSIfStatus{Name: n, Up: true, BGP: true})
			continue
		}
		st.Interfaces[i].BGP = true
	}
	sort.Slice(st.Interfaces, func(i, j int) bool { return st.Interfaces[i].Name < st.Interfaces[j].Name })
	if r.vrfs != nil {
		for _, v := range r.vrfs.Status(r.config().Interfaces) {
			if v.Label != 0 && v.RD != "" {
				st.Forwarding = append(st.Forwarding, lfibEntry{Label: v.Label, VRF: v.Name, Proto: "vrf"})
			}
		}
	}
	if f := r.bgpLFIBRef.Load(); f != nil {
		st.Forwarding = append(st.Forwarding, f.entries()...)
	}
	sort.SliceStable(st.Forwarding, func(i, j int) bool { return st.Forwarding[i].Label < st.Forwarding[j].Label })
	r.sr.addMPLSStatus(&st) // sr_unit.go
	r.te.addMPLSStatus(&st) // te_unit.go
	st.Space = r.labels.Snapshot()
	st.Blocks = r.labels.Blocks()
	return st
}
