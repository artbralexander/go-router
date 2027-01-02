package main

// ============================================================================
// Firewall acceleration. nftables stays the authoritative firewall; two optional
// backends speed it up without changing what it decides:
//
//   flowtable  established TCP and UDP connections between member interfaces
//              are forwarded by the kernel's flowtable (nf_flow_table) from the
//              ingress hook, skipping the rest of the stack; NAT included. Only
//              interfaces the eligibility analysis accepts are members.
//   xdp        an interface's inbound access lists are also compiled into an
//              XDP program (xdp_acl.go) that drops denied packets in the driver.
//              It never accepts anything: what it does not drop continues to
//              the stack and to nftables.
//
// The plan (planAccel) is part of the shared policy (fwPolicy); the runtime
// (fwAccelRT) applies it, records why something is not accelerated, and falls
// back to plain nftables whenever acceleration cannot be set up.
// ============================================================================

import (
	"encoding/json"
	"fmt"
	"log/slog"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"
)

// FWAcceleration is "acceleration flowtable|xdp" under "firewall": the backends
// that may be used. Interfaces opt in with FWAccelInterface.
type FWAcceleration struct {
	Flowtable       bool `json:"flowtable,omitempty"`
	HardwareOffload bool `json:"hardware_offload,omitempty"`
	XDP             bool `json:"xdp,omitempty"`
}

// FWAccelInterface is "firewall acceleration ..." under an interface.
type FWAccelInterface struct {
	Name      string `json:"name"`
	Flowtable bool   `json:"flowtable,omitempty"`
	XDP       string `json:"xdp,omitempty"` // "" (off), auto, native, generic
}

// accelPlan is what the configuration asks for after the eligibility analysis.
type accelPlan struct {
	nbar      bool // connections wait for application recognition before they are offloaded
	Flowtable bool // the global switches
	HWOffload bool
	XDP       bool
	FTMembers []string // interfaces that may join the flowtable
	XDPIfaces []xdpIfPlan
	Excluded  []AccelExclusion
	Skips     []AccelSkip // connections between members that are not offloaded (fw_ftskip.go)
}

type xdpIfPlan struct {
	Iface    string
	Mode     string // auto, native, generic
	In4, In6 *aclProg
}

// AccelExclusion says why an interface does not use a backend it asked for.
type AccelExclusion struct {
	Interface string `json:"interface"`
	Backend   string `json:"backend"`
	Reason    string `json:"reason"`
}

func (f *FirewallConfig) accelIf(name string) *FWAccelInterface {
	for i := range f.AccelInterfaces {
		if f.AccelInterfaces[i].Name == name {
			return &f.AccelInterfaces[i]
		}
	}
	return nil
}

// planAccel is the eligibility analysis. A backend is used for an interface
// only when doing so cannot change what the authoritative ruleset decides.
func planAccel(f *FirewallConfig, p *fwPolicy, vrfOf func(string) string) (accelPlan, error) {
	plan := accelPlan{nbar: f.nbar}
	if a := f.Acceleration; a != nil {
		plan.Flowtable, plan.HWOffload, plan.XDP = a.Flowtable, a.HardwareOffload && a.Flowtable, a.XDP
	}
	exclude := func(iface, backend, why string) {
		plan.Excluded = append(plan.Excluded, AccelExclusion{iface, backend, why})
	}
	if plan.HWOffload && len(f.OutsideNAT) > 0 && len(f.WAN) > 0 {
		plan.HWOffload = false
		for _, w := range f.WAN {
			exclude(w, "hardware offload", "\"ip nat outside source\" translates in the kernel, which offloaded packets pass by")
		}
	}
	if plan.HWOffload && len(f.subAll) > 0 {
		plan.HWOffload = false
		for _, n := range f.subAll {
			exclude(n, "hardware offload", "ip subscriber: the kernel must see each packet of a session")
		}
	}
	seen := map[string]bool{}
	for _, ai := range f.AccelInterfaces {
		if err := validIfname(ai.Name); err != nil {
			return plan, err
		}
		if seen[ai.Name] {
			return plan, fmt.Errorf("interface %s: acceleration configured twice", ai.Name)
		}
		seen[ai.Name] = true
		switch ai.XDP {
		case "", "auto", "native", "generic":
		default:
			return plan, fmt.Errorf("interface %s: bad XDP mode %q", ai.Name, ai.XDP)
		}
		if ai.Flowtable {
			why := ftIneligible(ai.Name, p, vrfOf, plan.Flowtable)
			if why == "" && slices.Contains(f.cryptoMapIfs, ai.Name) {
				why = "crypto map: offloaded packets would not be encrypted" // cmap_config.go
			}
			if why == "" {
				why = f.qosIfs[ai.Name] // qos_offload.go
			}
			if why == "" && slices.Contains(f.subIfs, ai.Name) {
				why = "ip subscriber: offloaded packets would pass by the programs of a VLAN's interface" // subscriber_config.go
			}
			if why == "" {
				why = f.nbarIfs[ai.Name] // nbar_config.go
			}
			if why == "" {
				why = f.utdIfs[ai.Name] // utd_config.go
			}
			if why != "" {
				exclude(ai.Name, "flowtable", why)
			} else {
				plan.FTMembers = append(plan.FTMembers, ai.Name)
			}
		}
		if ai.XDP != "" {
			in4, in6 := p.binding(ai.Name, false, false), p.binding(ai.Name, false, true)
			x := xdpIfPlan{Iface: ai.Name, Mode: ai.XDP}
			if in4 != nil {
				x.In4 = in4.Prog
			}
			if in6 != nil {
				x.In6 = in6.Prog
			}
			n := 0
			for _, q := range []*aclProg{x.In4, x.In6} {
				if q != nil {
					n = max(n, len(q.Rules))
				}
			}
			switch {
			case !plan.XDP:
				exclude(ai.Name, "xdp", "\"acceleration xdp\" is not enabled under firewall")
			case slices.Contains(f.MACsec, ai.Name):
				exclude(ai.Name, "xdp", "MACsec decrypts after XDP: the lists would see encrypted frames")
			case x.In4 == nil && x.In6 == nil:
				exclude(ai.Name, "xdp", "no inbound access list with entries: nothing for XDP to drop")
			case x.In6 != nil && nptOutside(f, ai.Name):
				exclude(ai.Name, "xdp", "checksum-neutral NPTv6 translates after XDP: the IPv6 list would see the outside prefix")
			case x.In4 != nil && len(f.OutsideNAT) > 0 && slices.Contains(f.WAN, ai.Name):
				exclude(ai.Name, "xdp", "\"ip nat outside source\" translates after XDP: the IPv4 list would see the outside global address")
			case n > xdpMaxWords*64:
				exclude(ai.Name, "xdp", fmt.Sprintf("%d entries: XDP takes at most %d per family", n, xdpMaxWords*64))
			default:
				plan.XDPIfaces = append(plan.XDPIfaces, x)
			}
		}
	}
	return plan, nil
}

// ftIneligible says why an interface cannot join the flowtable ("" if it can).
func ftIneligible(iface string, p *fwPolicy, vrfOf func(string) string, enabled bool) string {
	if !enabled {
		return "\"acceleration flowtable\" is not enabled under firewall"
	}
	if vrfOf != nil {
		if v := vrfOf(iface); v != "" {
			return "in vrf " + v + ": routed packets show the VRF device, which a flowtable cannot hold, so VRF traffic is never offloaded"
		}
	}
	for _, b := range p.Bindings {
		if b.Iface != iface || b.Prog == nil {
			continue
		}
		if b.Out {
			// The outbound list runs in postrouting, after the forward hook where
			// connections are offloaded. Once a change flushes the flowtable, the next
			// packet of a connection would be offloaded in forward and only then denied
			// by the new list, and its successors would skip the list.
			return fmt.Sprintf("outbound access list %s: it runs after the point where connections are offloaded, so a changed list could be bypassed", b.List)
		}
		for _, r := range b.Prog.Rules {
			switch {
			case r.perPacket() != "":
				return fmt.Sprintf("access list %s %s (%s); offloaded packets would not be checked", b.List, r.perPacket(), r.Text)
			case r.Log:
				return fmt.Sprintf("access list %s logs packets (%s); offloaded packets would not be logged", b.List, r.Text)
			case r.Established:
				return fmt.Sprintf("access list %s matches TCP flags (%s); offloaded packets would not be checked", b.List, r.Text)
			}
		}
	}
	return ""
}

// fwCompileOpts are the fallbacks the loader tries when the kernel refuses part
// of the acceleration.
type fwCompileOpts struct {
	NoFlowtable bool
	NoHWOffload bool
	NoCounter   bool
	// NoSynProxy: the kernel has no nft synproxy; synproxy entries permit
	// without it (fw_synproxy.go)
	NoSynProxy bool
	Forward    []string // rules before the zones' in the forward chain (v6access.go)
}

// fwLinkPresent tells whether a device exists; a flowtable cannot name a
// missing one. Replaced on Linux and by tests.
var fwLinkPresent = func(string) bool { return true }

// ftDevices is the flowtable's device list for this load.
func ftDevices(plan *accelPlan, opts fwCompileOpts) []string {
	if !plan.Flowtable || opts.NoFlowtable {
		return nil
	}
	var out []string
	for _, m := range plan.FTMembers {
		if fwLinkPresent(m) {
			out = append(out, m)
		}
	}
	return out
}

// nftFlowtable writes the flowtable declaration into table inet bgprouter.
func nftFlowtable(devs []string, plan *accelPlan, opts fwCompileOpts, w func(string, ...any)) error {
	if len(devs) == 0 {
		return nil
	}
	set, err := nftIfset(devs)
	if err != nil {
		return err
	}
	w("  flowtable ft {")
	w("    hook ingress priority filter;")
	w("    devices = %s;", set)
	if plan.HWOffload && !opts.NoHWOffload {
		w("    flags offload;")
	}
	if !opts.NoCounter {
		w("    counter")
	}
	w("  }")
	return nil
}

// nftOffloadChain writes the chain that offloads connections to the flowtable.
//
// It is a base chain of its own on the forward hook, after the filter chain
// (priority filter + 10): it sees only packets the forward chain accepted, so a
// connection is offloaded only by a packet that has just passed the whole
// current policy. Only packets of the original direction offload: the forward
// chain accepts replies of established connections without the policy, and a
// reply must not offload a connection whose original direction the policy no
// longer allows.
//
// Offloaded packets skip the prerouting hook too, where the inbound access lists
// run. The packet that offloads has passed its own interface's list, but the
// replies would skip the list of the interface they arrive on (the original
// packet's output interface). So, where that interface has an inbound list, the
// connection is offloaded only when its reply tuple passes the list (ftchk_*),
// evaluated now, under the policy just loaded.
//
// Every ruleset load replaces the table, and with it the flowtable: offloaded
// connections fall back to the normal path and are offloaded again only through
// this chain, under the new policy. Members have no outbound list (ftIneligible),
// and their inbound lists decide on addresses, protocol and ports alone, which do
// not change within a connection.
func nftOffloadChain(devs []string, pol *fwPolicy, w func(string, ...any)) error {
	if len(devs) == 0 {
		return nil
	}
	set, err := nftIfset(devs)
	if err != nil {
		return err
	}
	var targets []string
	for _, d := range devs {
		b := pol.binding(d, false, false)
		b6 := pol.binding(d, false, true)
		if (b == nil || b.Prog == nil) && (b6 == nil || b6.Prog == nil) {
			targets = append(targets, nftQuote(d)+" : goto ft_add")
			continue
		}
		name := "ftchk_" + ogIdent(d)
		targets = append(targets, nftQuote(d)+" : goto "+name)
		w("  chain %s {", name)
		for _, bb := range []*aclBinding{b, b6} {
			fam := "ipv4"
			if bb == b6 {
				fam = "ipv6"
			}
			if bb == nil || bb.Prog == nil {
				w("    meta nfproto %s goto ft_add", fam)
				continue
			}
			for i := range bb.Prog.Rules {
				for _, l := range ctReplyRule(bb.Prog, i) {
					w("    meta nfproto %s %s", fam, l)
				}
			}
			w("    meta nfproto %s return comment %s", fam, nftQuote("implicit deny: not offloaded"))
		}
		w("  }")
	}
	w("  chain ft_add {")
	w("    flow add @ft")
	w("  }")
	w("  chain ft_offload {")
	w("    type filter hook forward priority filter + 10; policy accept;")
	if pol.Accel.nbar { // not before the application is known or the connection is given up (nbar_config.go)
		w("    ct packets 1-%d ct label & (%s) == (%s) return", nbarLook, nbarNft(255, 0), nbarNft(0, 0))
	}
	for _, s := range pol.Accel.Skips {
		rule, err := s.nft()
		if err != nil {
			return err
		}
		w("    %s", rule)
	}
	w("    ct direction original ct state established meta l4proto { tcp, udp } iifname %s oifname vmap { %s }", set, strings.Join(targets, ", "))
	w("  }")
	return nil
}

// ctReplyRule is an inbound access-list entry applied to a connection's reply
// tuple: a permit offloads (goto ft_add), a deny does not (return). Entries that
// cannot match TCP or UDP are left out.
func ctReplyRule(p *aclProg, i int) []string {
	r := p.Rules[i]
	verdict := "return"
	if r.Permit {
		verdict = "goto ft_add"
	}
	fam := "ip"
	if p.V6 {
		fam = "ip6"
	}
	var parts []string
	pfx := func(x netip.Prefix) string {
		if x.IsSingleIP() {
			return x.Addr().String()
		}
		return x.String()
	}
	if r.Src.Bits() > 0 {
		parts = append(parts, "ct reply "+fam+" saddr "+pfx(r.Src))
	}
	if r.Dst.Bits() > 0 {
		parts = append(parts, "ct reply "+fam+" daddr "+pfx(r.Dst))
	}
	sfx := map[bool]string{false: "4", true: "6"}[p.V6]
	if r.SrcName != "" {
		parts = append(parts, "ct reply "+fam+" saddr @"+ogSetName(sfx, r.SrcName))
	}
	if r.DstName != "" {
		parts = append(parts, "ct reply "+fam+" daddr @"+ogSetName(sfx, r.DstName))
	}
	type svc struct {
		proto      int
		sport, dpt string
	}
	var svcs []svc
	switch {
	case r.Svc != nil:
		for _, m := range r.Svc.Members {
			if (m.Proto == 6 || m.Proto == 17) && ((p.V6 && m.V6) || (!p.V6 && m.V4)) {
				svcs = append(svcs, svc{m.Proto, m.SPortSpec, m.DPortSpec})
			}
		}
		if len(svcs) == 0 {
			return nil
		}
	case r.Proto == 6 || r.Proto == 17:
		svcs = []svc{{r.Proto, r.SPortSpec, r.DPortSpec}}
	case r.Proto >= 0 || r.ICMPType >= 0:
		return nil // not TCP or UDP: never a flowtable connection
	default:
		svcs = []svc{{-1, "", ""}}
	}
	var out []string
	for _, s := range svcs {
		line := slices.Clone(parts)
		if s.proto >= 0 {
			line = append(line, fmt.Sprintf("ct reply protocol %d", s.proto))
		}
		if s.sport != "" {
			line = append(line, "ct reply proto-src "+nftPorts(s.sport))
		}
		if s.dpt != "" {
			line = append(line, "ct reply proto-dst "+nftPorts(s.dpt))
		}
		out = append(out, strings.Join(append(line, verdict), " "))
	}
	return out
}

// ---------------------------------------------------------------------------
// runtime

// xdpAttachment is an attached classifier (xdp_linux.go).
type xdpAttachment interface {
	Ifindex() int
	Mode() string // native | generic
	Info() XDPProgram
	Counters() (stats map[string]uint64, rules []uint64PairCount)
	Close() // detach (if still ours) and release the maps
}

// uint64PairCount is a rule counter: packets and bytes.
type uint64PairCount struct{ Packets, Bytes uint64 }

// kernel hooks, replaced by tests; the defaults (sys_other.go, xdp_linux.go)
// refuse on other systems.
var (
	xdpAttachFn  = xdpAttachACL
	xdpLinkIndex = linkIndexByName
	xdpDeviceFn  = xdpDeviceCheck
	xdpCleanupFn = xdpDetachStale
	ctFlowsFn    = conntrackOffloaded
)

type xdpIfState struct {
	plan    xdpIfPlan
	hash    string
	att     xdpAttachment
	ifindex int
	err     string
	devErr  bool // err is about the device (xdpDeviceFn), which can change
	since   time.Time
}

// AccelError is one recorded failure.
type AccelError struct {
	Time      time.Time `json:"time"`
	Area      string    `json:"area"` // flowtable | xdp | verifier | kernel
	Interface string    `json:"interface,omitempty"`
	Message   string    `json:"message"`
}

type fwAccelRT struct {
	mu        sync.Mutex
	cfg       *Config
	pol       *fwPolicy
	ftDevs    []string // in the loaded ruleset
	ftIdx     []int    // their interface indexes when it was loaded
	ftOpts    fwCompileOpts
	ftNote    string
	xdp       map[string]*xdpIfState
	errs      []AccelError
	cleaned   bool
	watchOnce sync.Once
	resync    func() // reloads the firewall (set by syncFirewall)
}

var fwAccel = &fwAccelRT{xdp: map[string]*xdpIfState{}}

func (rt *fwAccelRT) recordErr(area, iface, msg string) {
	rt.errs = append(rt.errs, AccelError{time.Now(), area, iface, msg})
	if len(rt.errs) > 64 {
		rt.errs = rt.errs[len(rt.errs)-64:]
	}
	slog.Warn("firewall acceleration: falling back to nftables", "area", area, "interface", iface, "err", msg)
}

// loaded records what the ruleset that was just loaded contains.
func (rt *fwAccelRT) loaded(c *Config, pol *fwPolicy, devs []string, opts fwCompileOpts, failures []string) {
	rt.mu.Lock()
	defer rt.mu.Unlock()
	rt.cfg, rt.pol, rt.ftDevs, rt.ftOpts = c, pol, devs, opts
	rt.ftIdx = ftIndexes(devs)
	rt.ftNote = ""
	for _, f := range failures {
		rt.recordErr("flowtable", "", f)
	}
	switch {
	case pol.Accel.Flowtable && len(pol.Accel.FTMembers) > 0 && opts.NoFlowtable:
		rt.ftNote = "the kernel refused the flowtable; connections take the normal path"
	case pol.Accel.HWOffload && opts.NoHWOffload && len(devs) > 0:
		rt.ftNote = "hardware offload refused by the devices; software flowtable in use"
	}
}

func (rt *fwAccelRT) current() *Config {
	rt.mu.Lock()
	defer rt.mu.Unlock()
	return rt.cfg
}

// specHash identifies what a classifier enforces, to skip reloading it.
func specHash(x xdpIfPlan) string {
	b, _ := json.Marshal([]any{x.Mode, x.In4, x.In6})
	return string(b)
}

// applyXDP makes the attached classifiers match the plan. A classifier that
// cannot be updated is detached: the interface falls back to nftables alone and
// is never left enforcing an older list.
func (rt *fwAccelRT) applyXDP(plans []xdpIfPlan) {
	rt.mu.Lock()
	defer rt.mu.Unlock()
	rt.applyXDPLocked(plans)
}

func (rt *fwAccelRT) applyXDPLocked(plans []xdpIfPlan) {
	want := map[string]bool{}
	for _, p := range plans {
		want[p.Iface] = true
	}
	if !rt.cleaned {
		// programs a previous run left attached (after a crash) to interfaces
		// that no longer ask for one
		rt.cleaned = true
		xdpCleanupFn(want)
	}
	for name, st := range rt.xdp {
		if !want[name] {
			if st.att != nil {
				st.att.Close()
			}
			delete(rt.xdp, name)
		}
	}
	for _, p := range plans {
		h := specHash(p)
		st := rt.xdp[p.Iface]
		if st == nil {
			st = &xdpIfState{}
			rt.xdp[p.Iface] = st
		}
		idx, err := xdpLinkIndex(p.Iface)
		if err != nil {
			if st.att != nil {
				st.att.Close()
			}
			*st = xdpIfState{plan: p, hash: h, err: "device not present; attached when it appears"}
			continue
		}
		// checked on every pass: an upper device (a VLAN) can appear on an
		// interface that already runs a program
		devErr := xdpDeviceFn(p.Iface, idx)
		same := st.hash == h && (st.att != nil && st.att.Ifindex() == idx || st.att == nil && st.ifindex == idx)
		switch {
		case same && st.att != nil && devErr == nil:
			continue // unchanged: keep the program and its counters
		case same && st.att == nil && st.err != "" && devErr != nil:
			// still unsuitable: report a new problem once
			if devErr.Error() != st.err {
				rt.recordErr("xdp", p.Iface, devErr.Error())
				st.err, st.devErr = devErr.Error(), true
			}
			continue
		case same && st.att == nil && st.err != "" && !st.devErr && time.Since(st.since) < xdpRetryAfter:
			// failed to load or attach: tried again now and then, not on every pass
			continue
		}
		if devErr != nil {
			// nftables enforces the list alone; a program kept on an unsuitable
			// device would also judge the upper device's traffic
			if st.att != nil {
				st.att.Close()
			}
			rt.recordErr("xdp", p.Iface, devErr.Error())
			*st = xdpIfState{plan: p, hash: h, ifindex: idx, err: devErr.Error(), devErr: true}
			continue
		}
		old := st.att
		if old != nil && old.Ifindex() != idx {
			old.Close() // the device was recreated
			old = nil
		}
		att, err := xdpAttachFn(p, old)
		if err != nil {
			if old != nil {
				old.Close()
			}
			if !same || err.Error() != st.err { // a retry that fails alike is not news
				rt.recordErr(xdpErrArea(err), p.Iface, err.Error())
			}
			*st = xdpIfState{plan: p, hash: h, ifindex: idx, err: err.Error(), since: time.Now()}
			continue
		}
		*st = xdpIfState{plan: p, hash: h, att: att, ifindex: idx, since: time.Now()}
	}
}

// xdpRetryAfter is how long the watcher waits before it tries again to load or
// attach a classifier that failed (a transient kernel error, memory).
var xdpRetryAfter = 30 * time.Second

func xdpErrArea(err error) string {
	if strings.Contains(err.Error(), "verifier") || strings.Contains(err.Error(), "program load") {
		return "verifier"
	}
	return "xdp"
}

// reset detaches everything (no firewall configured).
func (rt *fwAccelRT) reset() {
	rt.mu.Lock()
	defer rt.mu.Unlock()
	for name, st := range rt.xdp {
		if st.att != nil {
			st.att.Close()
		}
		delete(rt.xdp, name)
	}
	if !rt.cleaned {
		rt.cleaned = true
		xdpCleanupFn(nil)
	}
	rt.cfg, rt.pol, rt.ftDevs = nil, nil, nil
}

// check is run by the watcher: interfaces that appeared, vanished or were
// recreated get their classifier again, and a change in which flowtable members
// exist reloads the ruleset.
func (rt *fwAccelRT) check() {
	rt.mu.Lock()
	pol := rt.pol
	if pol == nil {
		rt.mu.Unlock()
		return
	}
	rt.applyXDPLocked(pol.Accel.XDPIfaces)
	reload := false
	if pol.Accel.Flowtable && !rt.ftOpts.NoFlowtable {
		// a member that appeared, vanished, or was created again (the kernel drops a
		// deleted device from the flowtable, and never adds its successor)
		devs := ftDevices(&pol.Accel, rt.ftOpts)
		reload = !slices.Equal(devs, rt.ftDevs) || !slices.Equal(ftIndexes(devs), rt.ftIdx)
	}
	resync := rt.resync
	rt.mu.Unlock()
	// resync takes fwMu then rt.mu; this goroutine holds neither now
	if reload && resync != nil {
		resync()
	}
}

func ftIndexes(devs []string) []int {
	out := make([]int, len(devs))
	for i, d := range devs {
		out[i], _ = xdpLinkIndex(d)
	}
	return out
}

func (rt *fwAccelRT) startWatcher() {
	rt.watchOnce.Do(func() {
		go func() {
			for range time.Tick(3 * time.Second) {
				rt.check()
			}
		}()
	})
}

// used reports whether the configuration asks for any acceleration.
func (p *accelPlan) used() bool { return len(p.FTMembers) > 0 || len(p.XDPIfaces) > 0 }

// ---------------------------------------------------------------------------
// status, for "show firewall acceleration" and /api/firewall/acceleration

type FWAccelStatus struct {
	Flowtable       bool                `json:"flowtable"`
	HardwareOffload bool                `json:"hardware_offload"`
	XDP             bool                `json:"xdp"`
	Backends        []string            `json:"backends"`
	FT              FlowtableStatus     `json:"flowtable_status"`
	Interfaces      []AccelIfaceStatus  `json:"interfaces"`
	Rules           []AccelRuleStatus   `json:"rules"`
	Excluded        []AccelExclusion    `json:"excluded"`
	Skips           []AccelSkip         `json:"not_offloaded,omitempty"` // between members of the flowtable
	Errors          []AccelError        `json:"errors"`
	Kernel          map[string]string   `json:"kernel"`
	XDPStats        []XDPIfaceCounters  `json:"xdp_statistics"`
	Programs        []XDPProgram        `json:"programs"`
	Bindings        []AccelBindingState `json:"bindings"`
}

type FlowtableStatus struct {
	Devices         []string `json:"devices"`
	HardwareOffload bool     `json:"hardware_offload"`
	Counter         bool     `json:"counter"`
	Note            string   `json:"note,omitempty"`
}

type AccelIfaceStatus struct {
	Name      string `json:"name"`
	Flowtable string `json:"flowtable"` // member | excluded | not configured | device missing
	XDP       string `json:"xdp"`       // native | generic | excluded | failed | ...
	InACL     string `json:"in_acl,omitempty"`
	InACL6    string `json:"in_acl6,omitempty"`
	Reason    string `json:"reason,omitempty"`
}

type AccelRuleStatus struct {
	List   string `json:"list"`
	Family string `json:"family"`
	Seq    int    `json:"seq"`
	Text   string `json:"text"`
	XDP    string `json:"xdp"` // "enforced" or why not
}

type AccelBindingState struct {
	Interface string `json:"interface"`
	Direction string `json:"direction"`
	Family    string `json:"family"`
	List      string `json:"list"`
	Note      string `json:"note,omitempty"`
}

type XDPIfaceCounters struct {
	Interface string            `json:"interface"`
	Mode      string            `json:"mode"`
	Counters  map[string]uint64 `json:"counters"`
	Rules     []XDPRuleCounter  `json:"rules"`
}

type XDPRuleCounter struct {
	Family  string `json:"family"`
	Seq     int    `json:"seq"` // 0 for the implicit deny
	Text    string `json:"text"`
	Packets uint64 `json:"packets"`
	Bytes   uint64 `json:"bytes"`
}

type XDPProgram struct {
	Interface    string    `json:"interface"`
	Mode         string    `json:"mode"`
	ProgID       uint32    `json:"prog_id"`
	Instructions int       `json:"instructions"`
	Words        int       `json:"bitmap_words"`
	Maps         []string  `json:"maps"`
	Loaded       time.Time `json:"loaded"`
	Disassembly  []string  `json:"disassembly,omitempty"`
}

// FlowEntry is an offloaded connection.
type FlowEntry struct {
	Proto    string `json:"proto"`
	Original string `json:"original"` // "src:port -> dst:port" as the originator sent it
	Reply    string `json:"reply"`    // the reply direction, after NAT
	Hardware bool   `json:"hardware"`
	Packets  uint64 `json:"packets"`
	Bytes    uint64 `json:"bytes"`
}

var kernelCapsFn = kernelAccelCaps

// status builds the operator's view; disasm adds the programs' instructions.
func (rt *fwAccelRT) status(disasm bool) FWAccelStatus {
	rt.mu.Lock()
	defer rt.mu.Unlock()
	st := FWAccelStatus{Backends: []string{"nftables"}, Kernel: kernelCapsFn()}
	st.Errors = slices.Clone(rt.errs)
	if rt.pol == nil {
		return st
	}
	plan := rt.pol.Accel
	st.Flowtable, st.HardwareOffload, st.XDP = plan.Flowtable, plan.HWOffload, plan.XDP
	st.Excluded, st.Skips = plan.Excluded, plan.Skips
	if len(rt.ftDevs) > 0 {
		kind := "software"
		if plan.HWOffload && !rt.ftOpts.NoHWOffload {
			kind = "hardware offload"
		}
		st.Backends = append(st.Backends, "flowtable ("+kind+")")
	}
	st.FT = FlowtableStatus{Devices: rt.ftDevs, HardwareOffload: plan.HWOffload && !rt.ftOpts.NoHWOffload && len(rt.ftDevs) > 0,
		Counter: !rt.ftOpts.NoCounter && len(rt.ftDevs) > 0, Note: rt.ftNote}
	attached := 0
	for _, s := range rt.xdp {
		if s.att != nil {
			attached++
		}
	}
	if attached > 0 {
		st.Backends = append(st.Backends, fmt.Sprintf("xdp (%d interface(s))", attached))
	}
	// interfaces
	names := map[string]bool{}
	if rt.cfg != nil && rt.cfg.Firewall != nil {
		for _, ai := range rt.cfg.Firewall.AccelInterfaces {
			names[ai.Name] = true
		}
	}
	for _, b := range rt.pol.Bindings {
		names[b.Iface] = true
	}
	for _, n := range slices.Sorted(func(y func(string) bool) {
		for k := range names {
			if !y(k) {
				return
			}
		}
	}) {
		is := AccelIfaceStatus{Name: n, Flowtable: "-", XDP: "-"}
		if b := rt.pol.binding(n, false, false); b != nil {
			is.InACL = b.List
		}
		if b := rt.pol.binding(n, false, true); b != nil {
			is.InACL6 = b.List
		}
		var reasons []string
		for _, e := range plan.Excluded {
			if e.Interface == n {
				reasons = append(reasons, e.Backend+": "+e.Reason)
				if e.Backend == "flowtable" {
					is.Flowtable = "excluded"
				} else {
					is.XDP = "excluded"
				}
			}
		}
		if slices.Contains(plan.FTMembers, n) {
			is.Flowtable = "member"
			if !slices.Contains(rt.ftDevs, n) {
				is.Flowtable = "inactive"
				if !rt.ftOpts.NoFlowtable {
					reasons = append(reasons, "flowtable: device not present")
				}
			}
		}
		if s := rt.xdp[n]; s != nil {
			if s.att != nil {
				is.XDP = s.att.Mode()
			} else {
				is.XDP = "fallback"
				reasons = append(reasons, "xdp: "+s.err)
			}
		}
		is.Reason = strings.Join(reasons, "; ")
		st.Interfaces = append(st.Interfaces, is)
	}
	// rules of the lists bound inbound where XDP is asked for, and every binding
	seenProg := map[*aclProg]bool{}
	for _, b := range rt.pol.Bindings {
		bs := AccelBindingState{Interface: b.Iface, Direction: map[bool]string{false: "in", true: "out"}[b.Out],
			Family: map[bool]string{false: "ipv4", true: "ipv6"}[b.V6], List: b.List}
		if b.Prog == nil {
			bs.Note = "list missing or empty: everything is permitted, as on IOS"
		}
		st.Bindings = append(st.Bindings, bs)
		if b.Prog == nil || seenProg[b.Prog] {
			continue
		}
		seenProg[b.Prog] = true
		for i, r := range b.Prog.Rules {
			x := "enforced"
			if r.XDPDefer != "" {
				x = "deferred to nftables: " + r.XDPDefer
			}
			st.Rules = append(st.Rules, AccelRuleStatus{List: b.List, Family: b.Prog.family(), Seq: i + 1, Text: r.Text, XDP: x})
		}
	}
	for _, n := range slices.Sorted(func(y func(string) bool) {
		for k := range rt.xdp {
			if !y(k) {
				return
			}
		}
	}) {
		s := rt.xdp[n]
		if s.att == nil {
			continue
		}
		stats, rules := s.att.Counters()
		c := XDPIfaceCounters{Interface: n, Mode: s.att.Mode(), Counters: stats}
		idx := 0
		for _, p := range []*aclProg{s.plan.In4, s.plan.In6} {
			if p == nil {
				continue
			}
			for i := 0; i <= len(p.Rules); i++ {
				rc := XDPRuleCounter{Family: p.family(), Seq: i + 1}
				if i == len(p.Rules) {
					rc.Seq, rc.Text = 0, "implicit deny"
				} else {
					rc.Text = p.Rules[i].Text
				}
				if idx < len(rules) {
					rc.Packets, rc.Bytes = rules[idx].Packets, rules[idx].Bytes
				}
				idx++
				c.Rules = append(c.Rules, rc)
			}
		}
		st.XDPStats = append(st.XDPStats, c)
		info := s.att.Info()
		info.Interface, info.Mode = n, s.att.Mode()
		info.Loaded = s.since
		if !disasm {
			info.Disassembly = nil
		}
		st.Programs = append(st.Programs, info)
	}
	return st
}
