package main

import (
	"encoding/binary"
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Graceful restart of the IGPs, restarting side: OSPFv2 (RFC 3623, ospf_gr.go) and
// OSPFv3 (RFC 5187, ospf6_gr.go). It reuses the mechanism of BGP's
// (bgp_grrestart.go): a planned stop (SIGTERM without the init script's full-stop
// request) keeps the protocol's routes in the kernel and leaves a marker file next to
// the API socket; the next process finds the marker and the kernel routes, re-forms
// its adjacencies without disturbing the neighbours, and then writes its routes again
// and deletes the kernel routes it did not write (the sweep).
//
// Before the stop the protocol floods a grace LSA on each interface, so the neighbours
// (helpers) keep announcing the adjacency while the router is away. The marker holds the
// time of the stop and the grace period: a process that starts after the period has run
// out starts normally, because the helpers have given up by then.
//
// IS-IS (RFC 8706, isis_gr.go) says it in its hellos instead. FRR's isisd has no support
// for it either way: it only keeps the adjacency for the hold time of the last hello.

// OSPFGRConfig is graceful restart for OSPFv2 or OSPFv3 ("nsf ietf" or
// "graceful-restart" under the router).
type OSPFGRConfig struct {
	// Restart: a planned stop is graceful (grace LSAs, kernel routes kept).
	Restart bool `json:"restart,omitempty"`
	// GracePeriod is the grace period announced in the grace LSAs, in seconds
	// ("restart-interval" on IOS, "grace-period" on FRR). 0 means 120.
	GracePeriod int `json:"grace_period,omitempty"`
	// HelperStrict ends helper mode when an LSA that would be flooded to the
	// restarting neighbour changes (RFC 3623 section 3.2, "strict-lsa-checking").
	HelperStrict bool `json:"helper_strict_lsa_checking,omitempty"`
	// HelperFor lists the router IDs still helped while the helper is disabled (FRR's
	// "graceful-restart helper enable A.B.C.D").
	HelperFor []string `json:"helper_for,omitempty"`
	// HelperPlannedOnly helps only a restart announced as a software restart or upgrade.
	HelperPlannedOnly bool `json:"helper_planned_only,omitempty"`
	// HelperMaxGrace is the longest grace period to accept, in seconds (0: any).
	HelperMaxGrace int `json:"helper_supported_grace_time,omitempty"`
}

// helps reports whether to help router rid restart, given its grace LSA.
func (g *OSPFGRConfig) helps(disabled bool, rid uint32, reason uint8, period uint32) bool {
	if g == nil {
		return !disabled
	}
	return (!disabled || slices.Contains(g.HelperFor, u32ToAddr(rid).String())) &&
		(!g.HelperPlannedOnly || reason == 1 || reason == 2) &&
		(g.HelperMaxGrace == 0 || period <= uint32(g.HelperMaxGrace))
}

const igpGracePeriodDefault = 120

func (g *OSPFGRConfig) restart() bool { return g != nil && g.Restart }
func (g *OSPFGRConfig) strict() bool  { return g != nil && g.HelperStrict }

// period is the grace period to announce.
func (g *OSPFGRConfig) period() time.Duration {
	if g == nil || g.GracePeriod == 0 {
		return igpGracePeriodDefault * time.Second
	}
	return time.Duration(g.GracePeriod) * time.Second
}

func (g *OSPFGRConfig) validate(proto string) error {
	if g != nil && (g.GracePeriod < 0 || g.GracePeriod > 1800) {
		return fmt.Errorf("%s: graceful restart grace period must be 1-1800 seconds, got %d", proto, g.GracePeriod)
	}
	if g == nil {
		return nil
	}
	if g.HelperMaxGrace != 0 && (g.HelperMaxGrace < 10 || g.HelperMaxGrace > 1800) {
		return fmt.Errorf("%s: graceful-restart helper supported-grace-time must be 10-1800 seconds", proto)
	}
	for _, r := range g.HelperFor {
		if a, err := netip.ParseAddr(r); err != nil || !a.Is4() {
			return fmt.Errorf("%s: graceful-restart helper enable: %q is not a router ID", proto, r)
		}
	}
	return nil
}

func validateIGPGR(c *Config) error {
	if c.OSPF != nil {
		if err := c.OSPF.GR.validate("ospf"); err != nil {
			return err
		}
	}
	if c.OSPF6 != nil {
		if err := c.OSPF6.GR.validate("ospf6"); err != nil {
			return err
		}
	}
	return nil
}

// igpGRConfigured reports whether any IGP restarts gracefully.
func igpGRConfigured(c *Config) bool {
	return (c.OSPF != nil && c.OSPF.GR.restart()) || (c.ISIS != nil && c.ISIS.GR.restart()) || slices.ContainsFunc(c.igpInstances()[0].ospf6s(), func(o *OSPF6Config) bool { return o.GR.restart() })
}

// ---- which kernel routes a graceful stop keeps

// grKeptProtos holds the RIB protocols whose kernel routes a graceful stop leaves
// in place. Unset, only BGP's are (what bgp_grrestart.go set up first).
var grKeptProtos atomic.Pointer[map[string]bool]

// grKeepsProto reports whether a graceful stop keeps routes of protocol proto
// (Route.grProto: OSPFv3's IPv4 routes count apart from its IPv6 ones).
func grKeepsProto(proto string) bool {
	m := grKeptProtos.Load()
	if m == nil {
		return proto == "bgp"
	}
	return (*m)[proto]
}

// grKeep sets the protocols a graceful stop keeps.
func grKeep(c *Config) {
	m := map[string]bool{"bgp": grConfigured(c)}
	if c.OSPF != nil && c.OSPF.GR.restart() {
		m["ospf"] = true
	}
	if c.ISIS != nil && c.ISIS.GR.restart() {
		m["isis"] = true
	}
	for _, o := range c.igpInstances()[0].ospf6s() {
		if o.GR.restart() {
			m[o.logName()] = true
		}
	}
	grKeptProtos.Store(&m)
}

// ---- marker files

func igpGRMarkerPath(api, proto string) string { return api + ".gr-" + proto }

// igpGRWriteMarker records a graceful stop of proto with the grace period it announced.
func igpGRWriteMarker(api, proto string, period time.Duration, now time.Time) error {
	s := fmt.Sprintf("%d %d\n", now.Unix(), int(period/time.Second))
	return os.WriteFile(igpGRMarkerPath(api, proto), []byte(s), 0o600)
}

// igpGRTakeMarker reads and removes the marker of proto. It returns when the grace
// period the previous process announced ends, and false without a marker, or when that
// time has passed.
func igpGRTakeMarker(api, proto string, now time.Time) (time.Time, bool) {
	b, err := os.ReadFile(igpGRMarkerPath(api, proto))
	if err != nil {
		return time.Time{}, false
	}
	_ = os.Remove(igpGRMarkerPath(api, proto))
	return parseIGPGRMarker(string(b), now)
}

func parseIGPGRMarker(s string, now time.Time) (time.Time, bool) {
	f := strings.Fields(s)
	if len(f) != 2 {
		return time.Time{}, false
	}
	at, err1 := strconv.ParseInt(f[0], 10, 64)
	period, err2 := strconv.Atoi(f[1])
	if err1 != nil || err2 != nil || period <= 0 || period > 1800 {
		return time.Time{}, false
	}
	until := time.Unix(at, 0).Add(time.Duration(period) * time.Second)
	if !until.After(now) || time.Unix(at, 0).After(now.Add(time.Minute)) {
		return time.Time{}, false
	}
	return until, true
}

// ---- kernel routes of a restarting IGP

// igpKernelProto is the kernel protocol number and address family of an IGP's routes
// (IS-IS and Babel have both families: 0).
func igpKernelProto(proto string) (uint8, byte) {
	switch proto {
	case "ospf6", "eigrp6", "ripng":
		return routeProto(proto), afINET6
	case "isis", "babel":
		return routeProto(proto), 0
	}
	return routeProto(proto), afINET
}

// parseIGPRoute reads a route of a RTM_NEWROUTE dump: an IGP's route (protocol
// number, family) in the given table.
func parseIGPRoute(d []byte, proto uint8, family byte, table uint32) (grKey, bool) {
	if len(d) < 12 || family != 0 && d[0] != family || d[5] != proto {
		return grKey{}, false
	}
	c := slices.Clone(d)
	c[5] = rtprotBGPNum // the rest of the checks are BGP's (bgp_grrestart.go)
	return parseGRRoute(c, []uint32{table})
}

// igpDeleteMsg deletes the kernel route k of an IGP, whatever its type, and only if
// it still belongs to that protocol.
func igpDeleteMsg(proto string, k grKey) []byte {
	m := routeMsg(rtmDelRoute, &Route{Prefix: k.Prefix, Proto: proto}, k.Table)
	m[7] = 0 // RTN_UNSPEC
	return m
}

// igpSweep is the set of kernel routes an IGP's previous process left that this one
// has not written yet.
type igpSweep struct {
	mu     sync.Mutex
	proto  string
	users  int // instances that must have finished: OSPFv2 and OSPFv3 share IPv4's protocol number
	stale  map[grKey]bool
	del    func(grKey) error
	done   bool
	swept  int
	failed int
}

var (
	igpSweepsMu sync.Mutex
	igpSweeps   []*igpSweep
)

func newIGPSweep(proto string, kernel []grKey, del func(grKey) error) *igpSweep {
	s := &igpSweep{proto: proto, users: 1, stale: map[grKey]bool{}, del: del}
	for _, k := range kernel {
		s.stale[k] = true
	}
	igpSweepsMu.Lock()
	igpSweeps = append(igpSweeps, s)
	igpSweepsMu.Unlock()
	return s
}

// igpNoteWrite is noteKernelWrite's part for the IGPs: a route this process wrote
// (or deleted) itself is not stale.
func igpNoteWrite(table uint32, p netip.Prefix) {
	igpSweepsMu.Lock()
	ss := slices.Clone(igpSweeps)
	igpSweepsMu.Unlock()
	for _, s := range ss {
		s.mu.Lock()
		delete(s.stale, grKey{table, p})
		s.mu.Unlock()
	}
}

// run deletes the stale routes left and ends the sweep.
func (s *igpSweep) run() (swept, failed int) {
	if s == nil {
		return 0, 0
	}
	igpSweepsMu.Lock()
	if s.users--; s.users > 0 { // the last one sweeps
		igpSweepsMu.Unlock()
		return 0, 0
	}
	igpSweeps = slices.DeleteFunc(igpSweeps, func(x *igpSweep) bool { return x == s })
	igpSweepsMu.Unlock()
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.done {
		return s.swept, s.failed
	}
	s.done = true
	keys := make([]grKey, 0, len(s.stale))
	for k := range s.stale {
		keys = append(keys, k)
	}
	slices.SortFunc(keys, func(a, b grKey) int { return a.Prefix.Addr().Compare(b.Prefix.Addr()) })
	for _, k := range keys {
		if s.del != nil {
			if err := s.del(k); err != nil {
				s.failed++
				slog.Debug("graceful restart: stale route not deleted", "proto", s.proto, "prefix", k.Prefix, "err", err)
				continue
			}
		}
		s.swept++
	}
	s.stale = nil
	return s.swept, s.failed
}

func (s *igpSweep) pending() int {
	if s == nil {
		return 0
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.stale)
}

// ---- restarts waiting to be picked up by the protocol instances

// igpBoot is what a starting process found for one IGP: the end of the grace period
// and the kernel routes to sweep.
type igpBoot struct {
	until time.Time
	kept  int
	sweep *igpSweep
	shams []netip.Addr // far ends of the sham links to wait for (igp_live.go)
}

// igpMark is what the previous process said about its graceful stop.
type igpMark struct {
	until time.Time
	late  bool // the grace period is over
	shams []netip.Addr
}

// igpBootKey names the instance of proto in VRF vrf.
func igpBootKey(proto, vrf string) string {
	if vrf == "" {
		return proto
	}
	return proto + " vrf " + vrf
}

var (
	igpBootsMu sync.Mutex
	igpBoots   = map[string]*igpBoot{}
)

// igpGRPrepare looks for the markers of a graceful stop when the router starts.
// kernel lists an IGP's routes; del deletes one. Linux only (startRouter).
func igpGRPrepare(api string, kernel func(proto string) ([]grKey, error), del func(proto string) func(grKey) error) {
	now := time.Now()
	igpBootsMu.Lock()
	defer igpBootsMu.Unlock()
	clear(igpBoots)
	marks := map[string]igpMark{}
	for _, proto := range igpGRProtos {
		_, err := os.Stat(igpGRMarkerPath(api, proto))
		left := err == nil
		if until, ok := igpGRTakeMarker(api, proto, now); left {
			marks[proto] = igpMark{until: until, late: !ok}
		}
	}
	igpBootsFor("", marks, kernel, del)
}

var igpGRProtos = []string{"ospf", "ospf6", ospf6IPv4, "isis"}

// igpBootsFor makes the restarts of one table's protocols ready. Caller holds igpBootsMu.
func igpBootsFor(vrf string, marks map[string]igpMark, kernel func(proto string) ([]grKey, error), del func(proto string) func(grKey) error) {
	late := map[string][]grKey{} // stopped gracefully, but the grace period is over
	v2, v3 := igpBootKey("ospf", vrf), igpBootKey(ospf6IPv4, vrf)
	for _, proto := range igpGRProtos {
		mark, left := marks[proto]
		if !left {
			continue
		}
		key := igpBootKey(proto, vrf)
		ks, err := kernel(proto)
		if err != nil {
			slog.Warn("graceful restart: cannot read the kernel routes", "proto", key, "err", err)
		}
		if mark.late {
			late[proto] = ks
			continue
		}
		if b := igpBoots[v2]; proto == ospf6IPv4 && b != nil {
			// both protocols' routes look alike in the kernel: one sweep, after both are back
			b.sweep.users++
			igpBoots[key] = &igpBoot{until: mark.until, kept: len(ks), sweep: b.sweep, shams: mark.shams}
			continue
		}
		igpBoots[key] = &igpBoot{until: mark.until, kept: len(ks), sweep: newIGPSweep(proto, ks, del(proto)), shams: mark.shams}
	}
	if late["ospf"] != nil || igpBoots[v2] != nil {
		delete(late, ospf6IPv4) // the same kernel routes
	}
	if igpBoots[v3] != nil {
		delete(late, "ospf")
	}
	for proto, ks := range late {
		// a normal start: without the routes the last process kept for a graceful one
		swept, failed := newIGPSweep(proto, ks, del(proto)).run()
		slog.Info("graceful restart: too late, starting normally", "proto", igpBootKey(proto, vrf), "stale_routes_deleted", swept, "not_deleted", failed)
	}
}

// igpGRRelease ends the restarts no instance will finish, because the protocol or
// address family was removed from the configuration between the stop and this start:
// their kernel routes are swept now, or with the last instance that shares the sweep.
func igpGRRelease(c *Config) {
	runs := map[string]bool{}
	for _, in := range c.igpInstances() {
		for proto, on := range map[string]bool{"ospf": in.OSPF != nil, "ospf6": in.OSPF6 != nil, ospf6IPv4: in.OSPF6v4 != nil, "isis": in.ISIS != nil && in.ISIS.NET != ""} {
			runs[igpBootKey(proto, in.VRF)] = on
		}
	}
	igpBootsMu.Lock()
	var left []string
	var sweeps []*igpSweep
	for proto, b := range igpBoots {
		if !runs[proto] {
			left, sweeps = append(left, proto), append(sweeps, b.sweep)
			delete(igpBoots, proto)
		}
	}
	igpBootsMu.Unlock()
	for i, s := range sweeps {
		swept, failed := s.run()
		slog.Info("graceful restart: no longer configured", "proto", left[i], "stale_routes_deleted", swept, "not_deleted", failed)
	}
}

// igpGRTakeBoot hands a starting instance the restart found for it (igpBootKey), once.
func igpGRTakeBoot(key string) *igpBoot {
	igpBootsMu.Lock()
	defer igpBootsMu.Unlock()
	b := igpBoots[key]
	delete(igpBoots, key)
	return b
}

// ---- BGP waits for the IGPs

var (
	igpRestartsMu sync.Mutex
	igpRestarts   int      // IGP instances still restarting
	igpAfterAll   []func() // run once none is
)

// igpBGPSettle is how long BGP waits after the last IGP finished, so that its next
// hops resolve through the IGP routes again before it sweeps its own.
var igpBGPSettle = 2 * time.Second

func igpRestartBegin() {
	igpRestartsMu.Lock()
	igpRestarts++
	igpRestartsMu.Unlock()
}

func igpRestartEnd() {
	igpRestartsMu.Lock()
	igpRestarts--
	var run []func()
	if igpRestarts <= 0 {
		igpRestarts, run, igpAfterAll = 0, igpAfterAll, nil
	}
	igpRestartsMu.Unlock()
	for _, f := range run {
		time.AfterFunc(igpBGPSettle, f)
	}
}

// igpGRDefer runs f once no IGP is restarting any more, and reports whether it had
// to wait. BGP's sweep uses it: during an IGP restart the IGP routes are not in the
// RIB, so BGP routes whose next hops resolve through them are not written yet.
func igpGRDefer(f func()) bool {
	igpRestartsMu.Lock()
	defer igpRestartsMu.Unlock()
	if igpRestarts == 0 {
		return false
	}
	igpAfterAll = append(igpAfterAll, f)
	return true
}

// igpRestarting reports whether an IGP is restarting.
func igpRestarting() bool {
	igpRestartsMu.Lock()
	defer igpRestartsMu.Unlock()
	return igpRestarts > 0
}

// ---- grace LSA bodies (RFC 3623 appendix A; RFC 5187 uses the same TLVs)

const (
	graceTLVReason = 2
	graceTLVAddr   = 3

	graceReasonUnknown = 0
	graceReasonRestart = 1 // software restart
	graceReasonReload  = 2 // software reload or upgrade
)

// graceBody builds a grace LSA body: grace period, restart reason and, for OSPFv2 on a
// broadcast network, the interface address.
func graceBody(period time.Duration, reason uint8, addr netip.Addr) []byte {
	b := binary.BigEndian.AppendUint16(nil, graceTLVPeriod)
	b = binary.BigEndian.AppendUint16(b, 4)
	b = binary.BigEndian.AppendUint32(b, uint32(period/time.Second))
	b = binary.BigEndian.AppendUint16(b, graceTLVReason)
	b = binary.BigEndian.AppendUint16(b, 1)
	b = append(b, reason, 0, 0, 0)
	if addr.Is4() {
		b = binary.BigEndian.AppendUint16(b, graceTLVAddr)
		b = binary.BigEndian.AppendUint16(b, 4)
		b = append(b, addr.AsSlice()...)
	}
	return b
}

// graceInfo is a decoded grace LSA body.
type graceInfo struct {
	Period uint32
	Reason uint8
	Addr   netip.Addr
}

// parseGrace decodes a grace LSA body; the period is required.
func parseGrace(body []byte) (gi graceInfo, err error) {
	defer recoverInput("grace lsa", &err)
	seen := false
	for len(body) > 0 {
		if len(body) < 4 {
			return gi, fmt.Errorf("grace LSA: truncated TLV header")
		}
		t, l := binary.BigEndian.Uint16(body), int(binary.BigEndian.Uint16(body[2:]))
		if 4+l > len(body) {
			return gi, fmt.Errorf("grace LSA: TLV %d longer than the LSA", t)
		}
		v := body[4 : 4+l]
		switch t {
		case graceTLVPeriod:
			if l != 4 {
				return gi, fmt.Errorf("grace LSA: period TLV of %d bytes", l)
			}
			gi.Period, seen = binary.BigEndian.Uint32(v), true
		case graceTLVReason:
			if l != 1 {
				return gi, fmt.Errorf("grace LSA: reason TLV of %d bytes", l)
			}
			gi.Reason = v[0]
		case graceTLVAddr:
			if l != 4 {
				return gi, fmt.Errorf("grace LSA: address TLV of %d bytes", l)
			}
			gi.Addr = netip.AddrFrom4([4]byte(v))
		}
		next := 4 + (l+3)&^3
		if next > len(body) {
			next = len(body)
		}
		body = body[next:]
	}
	if !seen {
		return gi, fmt.Errorf("grace LSA: no grace period")
	}
	return gi, nil
}

func graceReasonName(r uint8) string {
	switch r {
	case graceReasonUnknown:
		return "unknown"
	case graceReasonRestart:
		return "software restart"
	case graceReasonReload:
		return "software reload or upgrade"
	case 3:
		return "switch to redundant control processor"
	}
	return strconv.Itoa(int(r))
}

// ---- status

// IGPGRStatus is the graceful restart part of "show ip ospf" and "show ipv6 ospf".
type IGPGRStatus struct {
	Configured     bool   `json:"configured"`   // a planned stop is graceful
	GracePeriod    int    `json:"grace_period"` // seconds
	HelperDisabled bool   `json:"helper_disabled,omitempty"`
	HelperStrict   bool   `json:"helper_strict_lsa_checking,omitempty"`
	Restarting     bool   `json:"restarting,omitempty"` // this process is still restarting
	GraceLeft      string `json:"grace_left,omitempty"` // while restarting
	Restarted      bool   `json:"restarted,omitempty"`  // this process came from a graceful stop
	KernelKept     int    `json:"kernel_routes_kept,omitempty"`
	ExitReason     string `json:"exit_reason,omitempty"` // how the restart ended
	Took           string `json:"took,omitempty"`
	StaleSwept     int    `json:"stale_routes_deleted,omitempty"`
	StaleFailed    int    `json:"stale_routes_not_deleted,omitempty"`
	Helping        int    `json:"neighbors_helped,omitempty"` // neighbours in helper mode
}

// igpGR is the restarting-side state of one IGP instance; its owner's lock guards it.
type igpGR struct {
	restarting bool
	stopping   bool // grace LSAs sent for a graceful stop: originate nothing more
	restarted  bool
	until      time.Time
	started    time.Time
	finished   time.Time
	reason     string
	kept       int
	sweep      *igpSweep
	counted    bool         // holds BGP's sweep back (igpRestartBegin)
	shams      []netip.Addr // see igpBoot
}

// frozen: the instance originates no LSAs and runs no SPF.
func (g *igpGR) frozen() bool { return g.restarting || g.stopping }

// begin starts a restart picked up from igpGRTakeBoot.
func (g *igpGR) begin(b *igpBoot, log *slog.Logger) {
	if b == nil {
		return
	}
	*g = igpGR{restarting: true, restarted: true, until: b.until, started: time.Now(), kept: b.kept, sweep: b.sweep, counted: true, shams: b.shams}
	igpRestartBegin()
	log.Info("graceful restart: restarting", "kernel_routes_kept", b.kept, "grace_left", time.Until(b.until).Round(time.Second))
}

// end finishes the restart; the caller has written its routes already. The sweep runs
// in the background.
func (g *igpGR) end(reason string, log *slog.Logger) {
	if !g.restarting {
		return
	}
	g.restarting, g.reason, g.finished = false, reason, time.Now()
	sw, counted := g.sweep, g.counted
	g.counted = false
	took := g.finished.Sub(g.started).Round(time.Millisecond)
	go func() {
		swept, failed := sw.run()
		log.Info("graceful restart: done", "reason", reason, "after", took, "stale_routes_deleted", swept, "not_deleted", failed)
		if counted {
			igpRestartEnd()
		}
	}()
}

// abandon ends a restart of an instance that stops before it finished.
func (g *igpGR) abandon() {
	if g.restarting {
		g.restarting = false
		g.sweep.run()
		if g.counted {
			g.counted = false
			igpRestartEnd()
		}
	}
}

func (g *igpGR) status(cfg *OSPFGRConfig, helperDisabled bool, helping int) *IGPGRStatus {
	st := &IGPGRStatus{Configured: cfg.restart(), GracePeriod: int(cfg.period() / time.Second), HelperDisabled: helperDisabled,
		HelperStrict: cfg.strict(), Restarting: g.restarting, Restarted: g.restarted, KernelKept: g.kept, ExitReason: g.reason,
		Helping: helping}
	if g.restarting {
		st.GraceLeft = time.Until(g.until).Round(time.Second).String()
	}
	if !g.finished.IsZero() {
		st.Took = g.finished.Sub(g.started).Round(time.Millisecond).String()
	}
	if g.sweep != nil {
		g.sweep.mu.Lock()
		st.StaleSwept, st.StaleFailed = g.sweep.swept, g.sweep.failed
		g.sweep.mu.Unlock()
	}
	return st
}

// igpGracefulStop floods the grace LSAs of each IGP that restarts gracefully and
// writes its marker, before the router is taken down (main.go). For a live upgrade all do,
// and it returns those in VRFs, which have no marker (igp_live.go).
func (r *Router) igpGracefulStop(c *Config, api string, liveStop bool) (inVRFs []liveGrace) {
	reason := uint8(graceReasonRestart)
	now := time.Now()
	var wg sync.WaitGroup
	stop := func(proto string, gr *OSPFGRConfig, send func(time.Duration, uint8, time.Duration) int) {
		if !gr.restart() && !liveStop || send == nil {
			return
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			send(gr.period(), reason, time.Second)
			if err := igpGRWriteMarker(api, proto, gr.period(), now); err != nil {
				slog.Warn("graceful restart: cannot write the marker", "proto", proto, "err", err)
			}
		}()
	}
	if c.OSPF != nil && r.ospf != nil {
		stop("ospf", c.OSPF.GR, r.ospf.graceStop)
	}
	for v4, o := range map[bool]*OSPF6{false: r.ospf6, true: r.ospf6v4} {
		if cfg := c.ospf6In("", v4); cfg != nil && o != nil {
			stop(o.name(), cfg.GR, o.graceStop)
		}
	}
	if c.ISIS != nil && r.isis != nil {
		stop("isis", c.ISIS.GR, r.isis.graceStop)
	}
	if liveStop {
		var mu sync.Mutex
		r.eachVRFGrace(c, func(vrf, proto string, gr *OSPFGRConfig, send func(time.Duration, uint8, time.Duration) int) {
			wg.Add(1)
			go func() {
				defer wg.Done()
				g := liveGrace{Proto: proto, VRF: vrf, At: now.Unix(), For: int(gr.period() / time.Second), Shams: r.upShams(vrf, proto)}
				send(gr.period(), reason, time.Second)
				mu.Lock()
				defer mu.Unlock()
				inVRFs = append(inVRFs, g)
			}()
		})
	}
	wg.Wait()
	slog.Info("graceful stop: IGP routes stay in the kernel", "ospf", c.OSPF != nil && c.OSPF.GR.restart(),
		"ospf6", c.OSPF6 != nil && c.OSPF6.GR.restart(), "isis", c.ISIS != nil && c.ISIS.GR.restart(), "in_vrfs", len(inVRFs))
	return inVRFs
}
