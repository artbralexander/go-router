package main

// MPLS forwarding backends. The label table has one owner: LDP computes the
// transit entries and the VRFs add their VPN labels. Both program it through
// mplsFwd, which keeps a copy (the mirror), always programs the kernel's MPLS
// table, and, when a backend other than "linux" is configured, also writes the
// entries the eBPF fast path can forward into its maps (mpls_bpf.go). The kernel
// table is therefore complete whatever the backend: it is the fallback for every
// packet the fast path hands over, and the only path when the backend is
// switched off. Changing the backend only attaches or detaches programs and
// refills the maps from the mirror; LDP, BGP and the VRFs never notice.
//
// Ordering keeps the two tables safe while they change: an entry is written to
// the kernel before the maps, and removed from the maps before the kernel, so a
// packet the fast path hands over always finds an entry at least as new.

import (
	"fmt"
	"maps"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"
)

// MPLS forwarding backends ("mpls forwarding backend ...").
const (
	mplsBackendLinux  = "linux"
	mplsBackendTC     = "ebpf-tc"
	mplsBackendXDP    = "ebpf-xdp"
	mplsBackendHybrid = "hybrid"
	// VPP forwards labelled packets arriving on its ports (vpp_mpls.go)
	mplsBackendVPP = "vpp"

	mplsDefaultEntries = 16384
	mplsMaxEntries     = 1 << 20
)

var mplsBackends = []string{mplsBackendLinux, mplsBackendTC, mplsBackendXDP, mplsBackendHybrid, mplsBackendVPP}

// MPLSIfBackend overrides the backend for packets arriving on one interface.
type MPLSIfBackend struct {
	Name    string `json:"name"`
	Backend string `json:"backend"`
}

func validateMPLSForwarding(c *MPLSConfig) error {
	if c.Backend != "" && !slices.Contains(mplsBackends, c.Backend) {
		return fmt.Errorf("mpls forwarding backend %q: use one of %s", c.Backend, strings.Join(mplsBackends, ", "))
	}
	switch c.XDPMode {
	case "", "auto", "native", "generic":
	default:
		return fmt.Errorf("mpls forwarding xdp-mode %q: use auto, native or generic", c.XDPMode)
	}
	if c.AccelEntries != 0 && (c.AccelEntries < 1024 || c.AccelEntries > mplsMaxEntries) {
		return fmt.Errorf("mpls forwarding entries must be 1024-%d", mplsMaxEntries)
	}
	seen := map[string]bool{}
	for _, b := range c.IfBackends {
		if !slices.Contains(mplsBackends, b.Backend) {
			return fmt.Errorf("interface %s: mpls forwarding backend %q: use one of %s", b.Name, b.Backend, strings.Join(mplsBackends, ", "))
		}
		if !slices.Contains(c.Interfaces, b.Name) {
			return fmt.Errorf("interface %s: mpls forwarding backend needs mpls ip on the interface", b.Name)
		}
		if seen[b.Name] {
			return fmt.Errorf("interface %s: mpls forwarding backend is set twice", b.Name)
		}
		seen[b.Name] = true
	}
	return nil
}

func (c *MPLSConfig) backend() string {
	if c.Backend == "" {
		return mplsBackendLinux
	}
	return c.Backend
}

func (c *MPLSConfig) ifBackend(name string) string {
	for _, b := range c.IfBackends {
		if b.Name == name {
			return b.Backend
		}
	}
	return c.backend()
}

func (c *MPLSConfig) entries() int {
	if c.AccelEntries == 0 {
		return mplsDefaultEntries
	}
	return c.AccelEntries
}

// ldpOnly is the configuration without the forwarding backend, which LDP does not
// depend on: changing the backend must not restart it.
func (c *MPLSConfig) ldpOnly() *MPLSConfig {
	cp := *c
	cp.Backend, cp.XDPMode, cp.AccelEntries, cp.IfBackends = "", "", 0, nil
	cp.IGPSyncOff, cp.IGPSyncHolddown = nil, 0 // the IGP's side (ldp_igp_sync.go)
	cp.SessionProtection = nil                 // changed in place (ldp_protect.go)
	return &cp
}

// ---------------------------------------------------------------- the plan

// mplsIfPlan is how packets arriving on one interface are forwarded.
type mplsIfPlan struct {
	Iface   string
	Backend string // the configured one: ebpf-tc, ebpf-xdp, hybrid, vpp
	XDPMode string // auto, native, generic
	VPPName string // the port's interface in VPP (backend vpp)
}

// mplsAccelPlan is what the fast path needs from the configuration.
type mplsAccelPlan struct {
	Ifaces       []mplsIfPlan
	PropagateTTL bool
	VRFPop       bool   // VPN labels may be popped in the fast path
	VRFPopWhy    string // why not
	Entries      int
	Excluded     []AccelExclusion
	// VPP: the labels go to VPP's MPLS FIB, not to the eBPF maps
	VPP bool
}

// planMPLSAccel returns nil when no interface uses a fast path.
func planMPLSAccel(c *Config) *mplsAccelPlan {
	m := c.MPLS
	if m == nil {
		return nil
	}
	p := &mplsAccelPlan{PropagateTTL: !m.NoPropagateTTL, Entries: m.entries(), VRFPop: true}
	if c.Firewall != nil {
		// The kernel pops a VPN label by sending the packet out of the VRF device,
		// which takes it through netfilter's output and postrouting hooks; the fast
		// path would skip the firewall and NAT there.
		p.VRFPop, p.VRFPopWhy = false, "the firewall is configured: VPN traffic must pass netfilter in the VRF"
	}
	fwXDP := map[string]bool{}
	if f := c.Firewall; f != nil && f.Acceleration != nil && f.Acceleration.XDP {
		for _, i := range f.AccelInterfaces {
			if i.XDP != "" {
				fwXDP[i.Name] = true
			}
		}
	}
	// XDP sends past the classifiers that encrypt, and sees what arrives before it is
	// decrypted; tc does neither
	macsec := len(macsecPorts(c)) > 0
	mode := m.XDPMode
	if mode == "" {
		mode = "auto"
	}
	ifaces := slices.Clone(m.Interfaces)
	for _, n := range c.mplsBGPIfaces() { // labelled packets from BGP neighbors (mpls_bgp.go)
		if !slices.Contains(ifaces, n) {
			ifaces = append(ifaces, n)
		}
	}
	for _, n := range c.srIfaces() { // segment routing's (sr_config.go)
		if !slices.Contains(ifaces, n) {
			ifaces = append(ifaces, n)
		}
	}
	for _, n := range c.teIfaces() { // traffic engineering's (te_config.go)
		if !slices.Contains(ifaces, n) {
			ifaces = append(ifaces, n)
		}
	}
	for _, name := range ifaces {
		b := m.ifBackend(name)
		if b == mplsBackendLinux {
			continue
		}
		if b == mplsBackendVPP {
			// the global "vpp" leaves interfaces VPP does not own to the kernel
			if pt, ok := c.VPP.port(name); ok {
				p.VPP = true
				p.Ifaces = append(p.Ifaces, mplsIfPlan{Iface: name, Backend: b, VPPName: pt.vppName()})
			}
			continue
		}
		if (macsec || fwXDP[name]) && b != mplsBackendTC {
			why := "firewall acceleration uses XDP on this interface"
			if macsec {
				why = "XDP does not go through MACsec, which is configured"
			}
			if b == mplsBackendXDP {
				p.Excluded = append(p.Excluded, AccelExclusion{Interface: name, Backend: b, Reason: why + ": Linux forwards its MPLS packets"})
				continue
			}
			p.Excluded = append(p.Excluded, AccelExclusion{Interface: name, Backend: b, Reason: why + ": tc is used instead"})
			b = mplsBackendTC
		}
		p.Ifaces = append(p.Ifaces, mplsIfPlan{Iface: name, Backend: b, XDPMode: mode})
	}
	if len(p.Ifaces) == 0 && len(p.Excluded) == 0 {
		return nil
	}
	return p
}

// ---------------------------------------------------------------- entries

// mplsFwdEntry is one label of the mirror.
type mplsFwdEntry struct {
	Label    uint32
	Paths    []lfibPath
	VRF      string
	VRFIndex int
	VRFTable uint32 // the VRF's kernel table (VPP looks the payload up there)

	slot    uint32
	hasSlot bool
	inMap   bool
	reason  string // why the fast path does not have it
}

// mplsEncodeEntry builds the map value of an entry, or says why the fast path
// cannot forward it.
func mplsEncodeEntry(e *mplsFwdEntry, slot uint32, vrfPop bool) ([]byte, string) {
	v := make([]byte, mplsEntrySize)
	ne := func(b []byte, x uint32) { b[0], b[1], b[2], b[3] = byte(x), byte(x>>8), byte(x>>16), byte(x>>24) }
	ne(v[4:], slot)
	if e.VRF != "" {
		if !vrfPop {
			return nil, "VPN label: the firewall is configured"
		}
		if e.VRFIndex <= 0 {
			return nil, "VPN label: no VRF device"
		}
		v[0], v[1] = mplsOpVRF, 1
		ne(v[8:], uint32(e.VRFIndex))
		return v, ""
	}
	switch {
	case len(e.Paths) == 0:
		return nil, "no next hop"
	case len(e.Paths) > mplsMaxPaths:
		return nil, fmt.Sprintf("%d paths (the fast path takes %d)", len(e.Paths), mplsMaxPaths)
	}
	v[0], v[1] = mplsOpIP, byte(len(e.Paths))
	for i, p := range e.Paths {
		b := v[16+i*mplsPathSize:]
		switch {
		case !p.NextHop.IsValid():
			return nil, "the label ends at this router: the kernel pops it"
		case !p.NextHop.Unmap().Is4():
			return nil, "IPv6 next hop"
		case p.Ifindex <= 0:
			return nil, "no outgoing interface"
		case len(p.Out) > mplsMaxOut:
			return nil, fmt.Sprintf("%d labels pushed (the fast path takes %d)", len(p.Out), mplsMaxOut)
		}
		ne(b[0:], uint32(p.Ifindex))
		nh := p.NextHop.Unmap().As4()
		copy(b[4:8], nh[:])
		b[8] = byte(len(p.Out))
		for j, l := range p.Out {
			if l > mplsLabelMax || l == ldpImplicitNull {
				return nil, fmt.Sprintf("outgoing label %d", l)
			}
			ne(b[12+4*j:], l<<12)
		}
	}
	return v, ""
}

// ---------------------------------------------------------------- runtime

// mplsAccel is a running fast path (mpls_bpf_linux.go).
type mplsAccel interface {
	// Apply attaches and detaches programs for a plan. Entries and plan.Entries
	// stay as they were created.
	Apply(p *mplsAccelPlan)
	Set(label uint32, value []byte) error
	Delete(label uint32) error
	ZeroSlot(slot uint32)
	Status(slots map[uint32]uint32, withLabels bool) MPLSAccelStatus
	Close()
}

// mplsEntryAccel is a fast path that takes entries rather than map values (VPP).
// SetEntry replaces the label; why says why it cannot take it.
type mplsEntryAccel interface {
	SetEntry(e *mplsFwdEntry) (why string, err error)
}

// mplsFwd is the single owner of the kernel label table and of the fast path's
// maps.
type mplsFwd struct {
	mu       sync.Mutex
	linux    mplsDataplane // the kernel's table; nil until LDP starts
	entries  map[uint32]*mplsFwdEntry
	free     []uint32
	next     uint32
	accel    mplsAccel
	plan     *mplsAccelPlan
	backend  string
	why      string // why the fast path is not running
	newAccel func(*mplsAccelPlan) (mplsAccel, error)
	// newVPP makes the VPP backend; nil while no VPP runs
	newVPP func(*mplsAccelPlan) (mplsAccel, error)
	popVRF func(label uint32, vrfIdx int, add bool) error // the kernel's VPN label
	errs   []MPLSAccelError
	// old are the labels a crashed process left in the kernel, until they are written
	// again or swept
	old map[uint32]bool
}

// mplsOldKept is how long the labels of a crashed process stay: neighbors that keep its
// routes (graceful restart helpers) still send them.
const mplsOldKept = 3 * time.Minute

// labelsKept is mplsOldKept, or longer where BGP waits longer for the paths of its routes:
// a label BGP gave out cannot be written again before its path is known (bgp_grhold.go).
func (c *Config) labelsKept() time.Duration {
	if c.BGP == nil {
		return mplsOldKept
	}
	return max(mplsOldKept, grSelectDefer(c.BGP)+10*time.Second)
}

// adopt remembers what an earlier process left in the kernel's table.
func (f *mplsFwd) adopt(labels []uint32) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.old = map[uint32]bool{}
	for _, l := range labels {
		if f.entries[l] == nil {
			f.old[l] = true
		}
	}
}

// sweep deletes the labels of an earlier process that nobody wrote again.
func (f *mplsFwd) sweep() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := 0
	for _, l := range slices.Sorted(maps.Keys(f.old)) {
		if f.linux != nil && f.linux.Delete(l) == nil {
			n++
		}
	}
	f.old = nil
	return n
}

func newMPLSFwd() *mplsFwd {
	return &mplsFwd{entries: map[uint32]*mplsFwdEntry{}, newAccel: newMPLSAccel, popVRF: mplsPopToVRF}
}

// setLinux sets the kernel table LDP programs, and returns what LDP must use.
func (f *mplsFwd) setLinux(dp mplsDataplane) mplsDataplane {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.linux = dp
	if dp == nil {
		return nil
	}
	return mplsFwdLDP{f}
}

type mplsFwdLDP struct{ f *mplsFwd }

func (d mplsFwdLDP) Replace(label uint32, paths []lfibPath) error { return d.f.replace(label, paths) }
func (d mplsFwdLDP) Delete(label uint32) error                    { return d.f.delete(label, nil) }
func (d mplsFwdLDP) DeleteIf(label uint32, ours func() bool) error {
	return d.f.delete(label, ours)
}

// labelDeleter deletes a label if ours says so, asked when the table can be written: who
// gets the label after that cannot have written it yet.
type labelDeleter interface {
	DeleteIf(label uint32, ours func() bool) error
}

func (f *mplsFwd) replace(label uint32, paths []lfibPath) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.linux == nil {
		return fmt.Errorf("no kernel MPLS table")
	}
	delete(f.old, label)
	e := f.entries[label]
	if err := f.linux.Replace(label, paths); err != nil {
		// the kernel may still hold the old entry; the fast path must not
		// forward differently from it
		if e != nil {
			f.unmap(e)
			delete(f.entries, label)
		}
		return err
	}
	if e == nil {
		e = &mplsFwdEntry{Label: label}
		f.entries[label] = e
	}
	e.Paths = slices.Clone(paths)
	f.program(e)
	return nil
}

func (f *mplsFwd) delete(label uint32, ours func() bool) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if ours != nil && !ours() {
		return nil
	}
	delete(f.old, label)
	if e := f.entries[label]; e != nil {
		f.unmap(e)
		delete(f.entries, label)
	}
	if f.linux == nil {
		return nil
	}
	return f.linux.Delete(label)
}

// popToVRF adds or removes a VPN label, in the kernel and in the fast path.
func (f *mplsFwd) popToVRF(label uint32, vrfIdx int, table uint32, vrf string, add bool) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if !add {
		if e := f.entries[label]; e != nil {
			f.unmap(e)
			delete(f.entries, label)
		}
		return f.popVRF(label, vrfIdx, false)
	}
	if err := f.popVRF(label, vrfIdx, true); err != nil {
		return err
	}
	e := f.entries[label]
	if e == nil {
		e = &mplsFwdEntry{Label: label}
		f.entries[label] = e
	}
	e.Paths, e.VRF, e.VRFIndex, e.VRFTable = nil, vrf, vrfIdx, table
	f.program(e)
	return nil
}

// program writes an entry to the maps, or takes it out when the fast path
// cannot forward it. Caller holds mu.
func (f *mplsFwd) program(e *mplsFwdEntry) {
	if f.accel == nil {
		e.inMap, e.reason = false, ""
		return
	}
	if ea, ok := f.accel.(mplsEntryAccel); ok {
		// VPP takes the entry itself: no map slots
		why, err := ea.SetEntry(e)
		switch {
		case err != nil:
			f.unmap(e)
			e.reason = "not programmed: " + err.Error()
			f.errorf("label %d: %v", e.Label, err)
		case why != "":
			f.unmap(e)
			e.reason = why
		default:
			e.inMap, e.reason = true, ""
		}
		return
	}
	if !e.hasSlot {
		if len(f.free) == 0 && int(f.next) >= f.plan.Entries {
			e.reason = fmt.Sprintf("the fast path's table is full (%d entries)", f.plan.Entries)
			return
		}
		e.slot, e.hasSlot = f.alloc(), true
		f.accel.ZeroSlot(e.slot)
	}
	v, why := mplsEncodeEntry(e, e.slot, f.plan.VRFPop)
	if why != "" {
		f.unmap(e)
		e.reason = why
		return
	}
	if err := f.accel.Set(e.Label, v); err != nil {
		f.unmap(e)
		e.reason = "map update failed: " + err.Error()
		f.errorf("label %d: map update: %v", e.Label, err)
		return
	}
	e.inMap, e.reason = true, ""
}

// unmap removes an entry from the maps. Caller holds mu.
func (f *mplsFwd) unmap(e *mplsFwdEntry) {
	if e.inMap && f.accel != nil {
		if err := f.accel.Delete(e.Label); err != nil {
			f.errorf("label %d: map delete: %v", e.Label, err)
		}
	}
	if e.hasSlot {
		f.free = append(f.free, e.slot)
	}
	e.inMap, e.slot, e.hasSlot = false, 0, false
}

func (f *mplsFwd) alloc() uint32 {
	if n := len(f.free); n > 0 {
		s := f.free[n-1]
		f.free = f.free[:n-1]
		return s
	}
	f.next++
	return f.next - 1
}

func (f *mplsFwd) errorf(format string, a ...any) {
	f.errs = append(f.errs, MPLSAccelError{Time: time.Now().UTC().Format(time.RFC3339), Message: fmt.Sprintf(format, a...)})
	if len(f.errs) > 50 {
		f.errs = f.errs[len(f.errs)-50:]
	}
}

// configure applies the forwarding part of the configuration: nil turns the
// fast path off. It never touches the kernel's table.
func (f *mplsFwd) configure(backend string, p *mplsAccelPlan) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.configureLocked(backend, p)
}

func (f *mplsFwd) configureLocked(backend string, p *mplsAccelPlan) {
	f.backend = backend
	if p == nil || len(p.Ifaces) == 0 {
		f.stopAccel()
		f.plan, f.why = p, ""
		if p != nil {
			f.why = "no interface can use a fast path"
		}
		return
	}
	rebuild := f.accel == nil || f.plan == nil || f.plan.Entries != p.Entries || f.plan.VPP != p.VPP
	refill := rebuild || f.plan.VRFPop != p.VRFPop
	if rebuild {
		f.stopAccel()
		mk := f.newAccel
		if p.VPP {
			mk = f.newVPP
			if mk == nil {
				mk = func(*mplsAccelPlan) (mplsAccel, error) { return nil, fmt.Errorf("VPP is not running") }
			}
		}
		a, err := mk(p)
		if err != nil {
			f.plan, f.why = p, err.Error()
			f.errorf("fast path not started: %v", err)
			return
		}
		f.accel = a
	}
	f.plan, f.why = p, ""
	f.accel.Apply(p)
	if refill {
		for _, l := range slices.Sorted(maps.Keys(f.entries)) {
			f.program(f.entries[l])
		}
	}
}

// setVPP gives the forwarding table a running VPP (nil: none), and programs it
// from the mirror again: a VPP that has just started has an empty MPLS FIB.
func (f *mplsFwd) setVPP(mk func(*mplsAccelPlan) (mplsAccel, error)) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.newVPP = mk
	if f.plan == nil || !f.plan.VPP {
		return
	}
	f.stopAccel()
	f.configureLocked(f.backend, f.plan)
}

func (f *mplsFwd) stopAccel() {
	if f.accel == nil {
		return
	}
	f.accel.Close()
	f.accel = nil
	for _, e := range f.entries {
		e.inMap, e.slot, e.hasSlot, e.reason = false, 0, false, ""
	}
	f.free, f.next = nil, 0
}

// ---------------------------------------------------------------- status

type MPLSAccelStatus struct {
	Backend      string            `json:"backend"`
	Active       bool              `json:"active"`
	Reason       string            `json:"reason,omitempty"`
	PropagateTTL bool              `json:"propagate_ttl"`
	VPNPop       bool              `json:"vpn_pop"`
	VPNPopReason string            `json:"vpn_pop_reason,omitempty"`
	Interfaces   []MPLSAccelIf     `json:"interfaces"`
	Labels       int               `json:"labels"`      // in the label table
	Entries      int               `json:"entries"`     // of them in the fast path's map
	Capacity     int               `json:"capacity"`    // of the map
	MapMemory    uint64            `json:"map_memory"`  // bytes, from the kernel
	Ineligible   int               `json:"ineligible"`  // labels the fast path cannot take
	Accelerated  uint64            `json:"accelerated"` // packets forwarded by the fast path
	Punted       uint64            `json:"punted"`      // handed to the kernel
	Errors       uint64            `json:"errors"`
	Counters     map[string]uint64 `json:"counters,omitempty"`
	Programs     []MPLSAccelProg   `json:"programs,omitempty"`
	Egress       []MPLSAccelEgress `json:"egress,omitempty"`
	Excluded     []AccelExclusion  `json:"excluded,omitempty"`
	Log          []MPLSAccelError  `json:"log,omitempty"`
	LabelStats   []MPLSAccelLabel  `json:"label_stats,omitempty"`
	Kernel       map[string]string `json:"kernel,omitempty"`
}

type MPLSAccelIf struct {
	Name    string `json:"name"`
	Backend string `json:"backend"` // configured
	Mode    string `json:"mode"`    // xdp-native, xdp-generic, tc, linux
	ProgID  uint32 `json:"prog_id,omitempty"`
	Error   string `json:"error,omitempty"` // why it is not attached
}

type MPLSAccelProg struct {
	Hook         string `json:"hook"` // xdp-native, xdp-generic, tc
	Instructions int    `json:"instructions"`
}

type MPLSAccelEgress struct {
	Interface  string `json:"interface"`
	Ifindex    int    `json:"ifindex"`
	TC         bool   `json:"redirect"`        // tc and generic XDP may redirect to it
	Native     bool   `json:"native_redirect"` // native XDP may redirect to it
	Redirected uint64 `json:"redirected"`
}

func sortEgress(e []MPLSAccelEgress) {
	sort.Slice(e, func(i, j int) bool { return e[i].Ifindex < e[j].Ifindex })
}

type MPLSAccelLabel struct {
	Label   uint32 `json:"label"`
	VRF     string `json:"vrf,omitempty"`
	Fast    bool   `json:"fast_path"`
	Reason  string `json:"reason,omitempty"`
	Packets uint64 `json:"packets"`
	Bytes   uint64 `json:"bytes"`
	Punted  uint64 `json:"punted"`
}

type MPLSAccelError struct {
	Time    string `json:"time"`
	Message string `json:"message"`
}

// Status reports the backend; withLabels adds per-label counters.
func (f *mplsFwd) Status(withLabels bool) MPLSAccelStatus {
	f.mu.Lock()
	defer f.mu.Unlock()
	st := MPLSAccelStatus{Backend: f.backend, Labels: len(f.entries), Interfaces: []MPLSAccelIf{}}
	if st.Backend == "" {
		st.Backend = mplsBackendLinux
	}
	if f.plan != nil {
		st.PropagateTTL, st.VPNPop, st.VPNPopReason, st.Capacity = f.plan.PropagateTTL, f.plan.VRFPop, f.plan.VRFPopWhy, f.plan.Entries
		st.Excluded = f.plan.Excluded
	}
	slots := map[uint32]uint32{}
	for _, e := range f.entries {
		if e.inMap {
			st.Entries++
			slots[e.slot] = e.Label
		} else if e.reason != "" {
			st.Ineligible++
		}
	}
	if f.accel != nil {
		rt := f.accel.Status(slots, withLabels)
		st.Active = true
		st.Interfaces, st.MapMemory, st.Counters, st.Programs, st.Egress, st.Kernel = rt.Interfaces, rt.MapMemory, rt.Counters, rt.Programs, rt.Egress, rt.Kernel
		st.Log = append(st.Log, rt.Log...)
		for k, v := range rt.Counters {
			switch {
			case strings.HasPrefix(k, "forwarded_") && k != "forwarded_bytes":
				st.Accelerated += v
			case strings.HasPrefix(k, "punt_"):
				st.Punted += v
			case k == "errors":
				st.Errors += v
			}
		}
		byLabel := map[uint32]MPLSAccelLabel{}
		for _, l := range rt.LabelStats {
			byLabel[l.Label] = l
		}
		if withLabels {
			for _, e := range f.entries {
				l := byLabel[e.Label]
				l.Label, l.VRF, l.Fast, l.Reason = e.Label, e.VRF, e.inMap, e.reason
				st.LabelStats = append(st.LabelStats, l)
			}
		}
	} else {
		st.Reason = f.why
		if f.plan == nil {
			st.Reason = "the backend is linux: the kernel forwards every labelled packet"
		}
		if f.plan != nil {
			for _, i := range f.plan.Ifaces {
				st.Interfaces = append(st.Interfaces, MPLSAccelIf{Name: i.Iface, Backend: i.Backend, Mode: "linux", Error: f.why})
			}
		}
	}
	if withLabels && f.accel == nil {
		for _, e := range f.entries {
			st.LabelStats = append(st.LabelStats, MPLSAccelLabel{Label: e.Label, VRF: e.VRF, Reason: e.reason})
		}
	}
	sort.Slice(st.LabelStats, func(i, j int) bool { return st.LabelStats[i].Label < st.LabelStats[j].Label })
	st.Log = append(slices.Clone(f.errs), st.Log...)
	sort.SliceStable(st.Log, func(i, j int) bool { return st.Log[i].Time < st.Log[j].Time })
	return st
}
