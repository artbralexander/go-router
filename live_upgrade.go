package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

// ============================================================================
// Live upgrade ("reload live"): another version of the daemon takes over while the kernel
// goes on forwarding. See docs/live-upgrade.md.
//
// The process replaces itself (execve): same process ID, same parent, same children, so
// the supervisor sees nothing. Before that it hands over what the neighbors would miss
// (BGP and BFD sessions; the IGPs restart gracefully) and then takes nothing down: routes,
// devices, rules and programs stay in the kernel, as after a crash, and the new process
// brings them in line with the configuration.
//
// The new version runs from a file beside the installed one. Only when it has proved
// healthy does it take the installed one's place, so whatever goes wrong before, a crash
// included, starts the old version again: the supervisor knows no other.
// ============================================================================

// liveFormat is the version of the handover file. A version that cannot read this one is
// refused before anything is stopped.
const liveFormat = 1

// liveParts are additions to the handover of which the other version must know, because it
// would harm somebody not to: inherited connections that nobody serves. What the other one
// does not know is not handed over and starts again. Everything else may simply be added.
var liveParts = []string{livePartLDP, liveTakesIPsec, livePartIGP}

// livePartIGP is that of igp_live.go. It is handed over in any case: a version that does not
// know it starts those protocols again, which the command says.
const livePartIGP = "igp"

// liveEnv names the handover file for the new process.
const liveEnv = "BGPROUTER_LIVE"

// liveHandover is what one process leaves for the next.
type liveHandover struct {
	Format   int              `json:"format"`
	From     string           `json:"from"` // version
	Stopped  time.Time        `json:"stopped"`
	Config   string           `json:"config,omitempty"` // the running configuration, when it is not saved
	Previous string           `json:"previous"`         // the program to return to
	Target   string           `json:"target"`           // where the program belongs once it has proved healthy
	Back     string           `json:"back,omitempty"`   // this is the return from a version that failed, and why
	BGP      []liveSession    `json:"bgp,omitempty"`
	BFD      []liveBFDSession `json:"bfd,omitempty"`
	// Tunnels: device -> the commands that made it (live_adopt.go)
	Tunnels map[string]string `json:"tunnels,omitempty"`
	// live_hold.go
	Gateways []liveGateway `json:"gateways,omitempty"`
	PPP      []livePPP     `json:"ppp,omitempty"`
	LDP      *liveLDP      `json:"ldp,omitempty"`    // ldp_live.go
	Labels   *liveLabels   `json:"labels,omitempty"` // label_live.go
	// Parts are the additions that the previous version understands, for the way back
	Parts []string `json:"parts,omitempty"`
	// Troubled are the components that did not work before: no reason to go back
	Troubled []string `json:"troubled,omitempty"`
	// IGPs is what the other routing protocols go on with (igp_live.go).
	IGPs  *liveIGPs  `json:"igps,omitempty"`
	IPsec *liveIPsec `json:"ipsec,omitempty"` // ipsec_live.go
	NHRP  []liveNHRP `json:"nhrp,omitempty"`
}

// liveRequest asks run() to hand over to another program.
type liveRequest struct {
	program string
	target  string
	back    string
	parts   []string // what the program understands of liveParts
}

var liveRequests = make(chan liveRequest, 1)

// LiveStatus is GET /api/system/live.
type LiveStatus struct {
	Version  string    `json:"version"`
	From     string    `json:"from,omitempty"` // the version that handed over
	At       time.Time `json:"at,omitzero"`
	TookMs   int64     `json:"took_ms,omitempty"` // from the old process's end to the new one's start being complete
	State    string    `json:"state"`             // "", "on trial", "accepted", "returned"
	Reason   string    `json:"reason,omitempty"`  // why it returned
	Sessions int       `json:"bgp_sessions,omitempty"`
}

var live struct {
	sync.Mutex
	st   LiveStatus
	from *liveHandover
	path string  // of the handover file, which is gone
	cfg  *Config // what this process starts or runs
	ran  bool    // the router has run in this process
}

// livePings ask the main loop for a sign of life.
var livePings = make(chan struct{})

func liveStatus() LiveStatus {
	live.Lock()
	defer live.Unlock()
	st := live.st
	st.Version = version
	return st
}

// takeLiveHandover reads what the previous process left, when this one was started by a
// live upgrade. The file goes at once: it holds the configuration, and must not be used
// by another start.
func takeLiveHandover() *liveHandover {
	path := os.Getenv(liveEnv)
	if path == "" {
		return nil
	}
	_ = os.Unsetenv(liveEnv) // not for programs that the router starts
	fds := takeLiveFDs()
	b, err := os.ReadFile(path)
	_ = os.Remove(path)
	h := &liveHandover{}
	if err == nil {
		err = json.Unmarshal(b, h)
	}
	if err == nil && h.Format != liveFormat {
		err = fmt.Errorf("format %d", h.Format)
	}
	if err != nil {
		slog.Error("live upgrade: the handover is not readable, starting as after a crash", "err", err)
		for _, fd := range fds {
			liveCloseFD(fd)
		}
		liveAdoptChildren(nil)
		return nil
	}
	var bgp []liveSession
	for _, l := range h.BGP {
		if l.conn, err = liveConnOf(l.FD); err != nil {
			slog.Warn("live upgrade: a session was lost", "peer", l.Peer, "err", err)
			continue
		}
		bgp = append(bgp, l)
	}
	setLiveBGP(bgp)
	setLiveBFD(h.BFD)
	setLiveIPsec(h.IPsec, h.NHRP)
	setLiveKept(h.Gateways, h.PPP)
	setLiveIGPs(h.IGPs)
	setLiveLDP(h.LDP)
	liveLabelsLeft.Store(h.Labels)
	kept := map[int]bool{}
	for _, p := range h.PPP {
		kept[p.PID] = true
	}
	liveAdoptChildren(kept)
	live.Lock()
	live.from, live.path, live.cfg, live.ran = h, path, nil, false
	live.st = LiveStatus{From: h.From, At: h.Stopped, State: "on trial", Sessions: len(bgp)}
	if h.Back != "" {
		live.st.State, live.st.Reason = "returned", h.Back
	}
	live.Unlock()
	slog.Info("live upgrade: taking over", "from", h.From, "to", version, "bgp_sessions", len(bgp), "bfd_sessions", len(h.BFD))
	if h.Back == "" { // from here on, whatever hangs
		a := &liveAlarm{}
		a.begin()
		curAlarm.Store(a)
		go a.run(time.Tick(liveTick), func(why string) { liveReturn(h, why) })
	}
	return h
}

// liveFDEnv lists the descriptors that the next process inherits, so that it can close them
// when it cannot read the handover: a neighbor would see a session that nobody serves.
const liveFDEnv = "BGPROUTER_LIVE_FDS"

func liveEnviron(path string, keep map[int]bool) []string {
	var fds []string
	for _, fd := range slices.Sorted(maps.Keys(keep)) {
		if fd > 2 {
			fds = append(fds, strconv.Itoa(fd))
		}
	}
	return append(os.Environ(), liveEnv+"="+path, liveFDEnv+"="+strings.Join(fds, ","))
}

// takeLiveFDs reads them. They must not reach the programs that the router starts.
func takeLiveFDs() []int {
	s := os.Getenv(liveFDEnv)
	_ = os.Unsetenv(liveFDEnv)
	var out []int
	for _, f := range strings.Split(s, ",") {
		if fd, err := strconv.Atoi(f); err == nil && fd > 2 {
			liveCloseOnExec(fd)
			out = append(out, fd)
		}
	}
	return out
}

// liveConfig is the configuration that the previous process ran without having saved it.
func (h *liveHandover) liveConfig() *Config {
	if h == nil || h.Config == "" {
		return nil
	}
	c, err := configFromFile([]byte(h.Config))
	if err != nil {
		slog.Error("live upgrade: the unsaved configuration is not usable, the saved one runs", "err", err)
		return nil
	}
	return c
}

// liveSwitch ends this process by becoming req.program. It returns only when that failed
// before anything was stopped.
func (r *Router) liveSwitch(req liveRequest) error {
	c := r.config()
	h := liveHandover{Format: liveFormat, From: version, Target: req.target, Previous: liveSelf(), Back: req.back, Tunnels: tunnelsToHandOver(c),
		Parts: liveParts}
	if r.super != nil {
		h.Troubled = r.super.troubled()
	}
	if takePending() != nil {
		h.Config = renderIOS(c)
	}
	dir := filepath.Dir(c.API)
	path := filepath.Join(dir, "live-handover.json")
	if err := os.WriteFile(path, nil, 0o600); err != nil { // a full disk is found now
		return fmt.Errorf("live upgrade: %w", err)
	}
	slog.Info("live upgrade: handing over", "program", req.program)
	r.bfd.liveSlow() // the neighbors' patience; liveLosses has said who has none
	r.ipsecHold(c)
	if c.BGP != nil {
		if err := grWriteMarker(c.API); err != nil {
			slog.Warn("live upgrade: cannot write the marker", "err", err)
		}
	}
	h.IGPs = r.igpHandOver(r.igpGracefulStop(c, c.API, true)) // igp_live.go
	for _, m := range r.ribs() {
		m.flushFIB()
	}
	grExiting.Store(true)
	h.Stopped = time.Now()
	for _, b := range r.allBGP() {
		h.BGP = append(h.BGP, b.handOver()...)
	}
	if r.bfd != nil {
		h.BFD = r.bfd.handOver()
	}
	keep := map[int]bool{}
	if slices.Contains(req.parts, livePartLDP) {
		r.handOverLDP(&h, keep) // after BGP, whose neighbors may take seconds
	}
	h.Labels = r.labels.handOver()
	h.Gateways, h.PPP = liveHeld()
	for _, g := range h.Gateways {
		keep[g.FD] = true
	}
	r.handOverIPsec(&h, req.parts, keep)
	for i := range h.BGP {
		fd, err := liveFDOf(h.BGP[i].conn)
		if err != nil {
			slog.Warn("live upgrade: a session is lost", "peer", h.BGP[i].Peer, "err", err)
			fd = -1
		}
		h.BGP[i].FD, keep[fd] = fd, true
	}
	b, err := json.Marshal(h)
	if err == nil {
		err = os.WriteFile(path, b, 0o600)
	}
	if err != nil {
		slog.Error("live upgrade: the handover is incomplete", "err", err)
		_ = os.Remove(path)
	}
	logs.flush(100 * time.Millisecond)
	env := liveEnviron(path, keep)
	err = liveExec(req.program, os.Args, env, keep)
	// nothing runs any more: this program is known to start
	slog.Error("live upgrade: the new version did not start, starting this one again", "err", err)
	err = liveExec(h.Previous, os.Args, env, keep)
	slog.Error("fatal", "err", err)
	logs.exit(1) // the supervisor starts the router
	return err
}

// allBGP are the BGP instances: the default one and those of the VRFs.
func (r *Router) allBGP() []*BGP {
	var out []*BGP
	if r.bgp != nil {
		out = append(out, r.bgp)
	}
	if r.vrfs != nil {
		for _, v := range r.vrfs.list() {
			if v.bgp != nil {
				out = append(out, v.bgp)
			}
		}
	}
	return out
}

// ---- before: is the program one that can take over?

// liveProbe is what "bgprouter system live-check" prints.
type liveProbe struct {
	Live    int      `json:"live"`
	Version string   `json:"version"`
	Parts   []string `json:"parts,omitempty"`
}

// checkLiveProgram asks the program whether it understands this version's handover and
// the configuration.
func checkLiveProgram(ctx context.Context, program, config string) (liveProbe, error) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, program, "system", "live-check")
	cmd.Stdin = strings.NewReader(config)
	var errs strings.Builder
	cmd.Stderr = &errs
	out, err := cmd.Output()
	var p liveProbe
	if e := json.Unmarshal(out, &p); e != nil || p.Live == 0 {
		return p, fmt.Errorf("the version cannot take over from a running one: use \"reload\" (%s)", liveLine(errs.String()))
	}
	if p.Live != liveFormat {
		return p, fmt.Errorf("version %s has another form of the handover: use \"reload\"", p.Version)
	}
	if err != nil {
		return p, fmt.Errorf("version %s refuses the running configuration: %s", p.Version, liveLine(errs.String()))
	}
	return p, nil
}

func liveLine(s string) string {
	s, _, _ = strings.Cut(strings.TrimSpace(s), "\n")
	return orStr(s, "no answer")
}

// runLiveCheck is the other side: the configuration is on in.
func runLiveCheck(in io.Reader, out io.Writer) error {
	if err := json.NewEncoder(out).Encode(liveProbe{Live: liveFormat, Version: version, Parts: liveParts}); err != nil {
		return err
	}
	b, err := io.ReadAll(in)
	if err != nil {
		return err
	}
	_, err = configFromFile(b)
	return err
}

// ---- the request

var errLiveBusy = errors.New("another live upgrade is on trial: wait until it is accepted (show reload live)")

// liveReload prepares the switch and starts it a moment later, so that the answer still
// reaches the client.
func (r *Router) liveReload(ctx context.Context, u *upgrader, out io.Writer) error {
	if liveStatus().State == "on trial" {
		return errLiveBusy
	}
	if len(cfgMgr(r.cfgPath).protected()) > 0 {
		return errors.New("a confirmed commit is on trial: confirm it (configure confirm) first")
	}
	self := liveSelf()
	next := self
	// only a version that "install" has checked: this program runs as root
	if found, err := u.installedProgram(self + ".next"); err != nil {
		return err
	} else if found {
		next = self + ".next"
	} else if fileExists(self + ".back") { // "install previous" after a live upgrade
		next = self + ".next"
		if err := copyProgram(self+".back", next); err != nil {
			return err
		}
	}
	p, err := checkLiveProgram(ctx, next, renderIOS(r.config()))
	if err != nil {
		if next != self {
			_ = os.Remove(next)
		}
		return err
	}
	for _, l := range append(r.liveLosses(), partLosses(r.config(), p.Parts)...) {
		fmt.Fprintf(out, "Warning: %s\n", l)
	}
	fmt.Fprintf(out, "Version %s takes over from %s. Forwarding goes on; this session ends.\n", printable(p.Version), version)
	time.AfterFunc(500*time.Millisecond, func() { liveRequests <- liveRequest{program: next, target: self, parts: p.Parts} })
	return nil
}

// installedProgram copies the router of the version that waits in the other slot to dst.
// false: none waits.
func (u *upgrader) installedProgram(dst string) (bool, error) {
	run, err := u.running()
	if err != nil {
		return false, nil // no slots: this version starts again
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	slot, _ := u.trial()
	if slot == "" || slot == run.Slot {
		return false, nil
	}
	return true, u.withSlot(run.partition(slot), "ro", func(mnt string) error {
		return copyProgram(filepath.Join(mnt, "usr/local/bin/bgprouter"), dst)
	})
}

func copyProgram(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	_ = os.Remove(dst) // it may be running
	w, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0o755)
	if err != nil {
		return err
	}
	_, err = io.Copy(w, in)
	if e := w.Sync(); err == nil {
		err = e
	}
	if e := w.Close(); err == nil {
		err = e
	}
	if err != nil {
		_ = os.Remove(dst)
	}
	return err
}

// ---- afterwards: keep it or go back

// How long a new version may take to become healthy, and must stay so.
var (
	liveTrial = 2 * time.Minute
	livePause = 5 * time.Second
	liveGood  = 6
)

// liveStarting is called before each start of the router in this process.
func liveStarting(c *Config) {
	live.Lock()
	live.cfg = c
	live.Unlock()
	curAlarm.Load().begin()
}

// liveNotStarted goes back when the new version could not even start the router. Its
// configuration worked a moment ago, so it is not the one to blame, and must not be
// replaced by an older one. A configuration applied later is.
func liveNotStarted(err error) {
	live.Lock()
	h, trial := live.from, live.st.State == "on trial" && !live.ran
	live.Unlock()
	if trial {
		liveReturn(h, "it did not start: "+err.Error())
	}
}

// liveStarted is called when the router runs: after the takeover, and again when a change
// of the configuration has restarted all of it. The trial then begins anew.
func (r *Router) liveStarted() {
	live.Lock()
	h, first, trial := live.from, !live.ran, live.st.State == "on trial"
	live.ran = true
	if h != nil && first {
		live.st.TookMs = time.Since(h.Stopped).Milliseconds()
	}
	took := live.st.TookMs
	live.Unlock()
	if h == nil {
		return
	}
	if first {
		slog.Info("live upgrade: running", "version", version, "from", h.From, "took_ms", took)
		time.AfterFunc(time.Minute, dropLiveBGP)
		go r.liveRedistEnd() // igp_live.go
		dropLiveStates()
		time.AfterFunc(time.Minute, dropLiveLDP)
		if h.Back != "" {
			slog.Error("live upgrade: back on this version", "reason", h.Back)
			_ = os.Remove(h.Target + ".next")
			_ = os.Remove(h.Target + ".back")
		}
	}
	if !trial {
		return
	}
	alarm := curAlarm.Load()
	alarm.running()
	healthy := func() error { return r.healthSince(h.Troubled) }
	go func() {
		if err := liveWatch(r.ctx, healthy, liveTrial, livePause, liveGood); err != nil {
			if r.ctx.Err() != nil {
				return // the next run goes on with the trial
			}
			slog.Error("live upgrade: the new version is not healthy, going back", "err", err)
			liveRequests <- liveRequest{program: h.Previous, target: h.Target, back: "version " + version + ": " + err.Error(), parts: h.Parts}
			return
		}
		select {
		case livePings <- struct{}{}: // the main loop answers; if not, the alarm goes off
		case <-r.ctx.Done():
			return
		}
		if !alarm.end() {
			return
		}
		if h.Target != "" && liveSelf() != h.Target {
			system.keepImage()
		}
		if err := acceptLive(liveSelf(), h.Target); err != nil {
			slog.Error("live upgrade: cannot keep the new version for the next start", "err", err)
		} else if h.Target != "" {
			_ = os.Remove(h.Target + ".back")
		}
		live.Lock()
		live.st.State = "accepted"
		live.Unlock()
		slog.Info("live upgrade: accepted", "version", version)
	}()
}

// liveWatch returns nil once healthy has succeeded good times in a row, and healthy's last
// error when that has not happened within trial.
func liveWatch(ctx context.Context, healthy func() error, trial, pause time.Duration, good int) error {
	end := time.Now().Add(trial)
	for n := 0; ; {
		err := healthy()
		if n++; err != nil {
			n = 0
			if time.Now().After(end) {
				return err
			}
		}
		if n >= good {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(pause):
		}
	}
}

func (r *Router) liveHealth() error { return r.healthSince(nil) }

// healthSince is the router's health, apart from components that had trouble before.
func (r *Router) healthSince(before []string) error {
	if e := lastApplyError(); e != "" {
		return errors.New(e)
	}
	d := slices.DeleteFunc(r.degraded(), func(n string) bool { return slices.Contains(before, n) })
	if len(d) > 0 {
		return fmt.Errorf("components not working: %s", strings.Join(d, ", "))
	}
	return nil
}

// acceptLive puts the running program in the installed one's place, which stays as .prev.
func acceptLive(self, target string) error {
	if self == target || target == "" {
		return nil
	}
	_ = os.Remove(target + ".prev")
	if err := os.Link(target, target+".prev"); err != nil {
		slog.Warn("live upgrade: the previous version is not kept", "err", err)
	}
	return os.Rename(self, target)
}

// partLosses are the losses only because the other version understands just parts.
func partLosses(c *Config, parts []string) (out []string) {
	lost := func(part string, on bool, what string) {
		if on && !slices.Contains(parts, part) {
			out = append(out, what+": that version cannot take over from this one; its neighbors see a restart")
		}
	}
	lost(livePartLDP, c.MPLS != nil && len(c.MPLS.Interfaces) > 0, "LDP")
	lost(livePartIGP, maintainOther(c), "RIP, EIGRP or Babel")
	lost(livePartIGP, slices.ContainsFunc(c.igpInstances(), func(i igpInstance) bool {
		return i.VRF != "" && (i.OSPF != nil || i.OSPF6 != nil || i.OSPF6v4 != nil || i.ISIS != nil)
	}), "OSPF or IS-IS in a VRF")
	return append(out, ipsecLosses(c, parts)...) // ipsec_live.go
}

// liveLosses says what of the running configuration does not go on without a gap.
func (r *Router) liveLosses() []string {
	c := r.config()
	var out []string
	if c.VPP != nil {
		out = append(out, "VPP restarts with the router: ports it forwards lose traffic until it is back")
	}
	starts := func(on bool, what string) {
		if on {
			out = append(out, what+" starts again: its neighbors use other paths until it is back, or drop the traffic")
		}
	}
	out = append(out, r.ldp.liveRisks()...) // ldp_live.go
	starts(c.TE != nil, "RSVP-TE")
	if c.utdOn() {
		out = append(out, "the intrusion detection engine starts again: until it has loaded its signatures, "+
			map[bool]string{true: "the traffic of inspected interfaces is dropped (fail close)", false: "traffic is not inspected"}[c.UTD.FailClose && c.UTD.threat().protects()])
	}
	stops := func(on bool, what string) {
		if on {
			out = append(out, what+" starts again: its traffic stops until it is back")
		}
	}
	stops(c.L2VPN != nil, "L2VPN (pseudowires and VPLS)")
	stops(c.EVPN != nil && len(c.EVPN.Instances) > 0, "EVPN over MPLS or SRv6")
	stops(c.EVPN != nil && len(c.EVPN.Segments) > 0, "EVPN multihoming")
	stops(c.VPC != nil, "the vPC domain")
	stops(len(macsecPorts(c)) > 0, "MACsec")
	stops(c.LISP != nil && !c.LISP.Shutdown, "LISP")
	stops(c.SRv6 != nil && slices.ContainsFunc(c.igpInstances()[0].ospf6s(), func(o *OSPF6Config) bool { return len(o.SRv6Locators) > 0 }),
		"segment routing over IPv6 with OSPFv3") // with IS-IS it is kept (srv6_gr.go); this is not measured
	stops(c.L2 != nil && c.L2.STP != nil, "spanning tree")
	stops(c.ERPS != nil, "ring protection")
	stops(c.Dot1x != nil, "port access control")
	stops(len(subPorts(c)) > 0, "subscriber sessions")
	stops(c.PIM != nil || c.PIM6 != nil, "multicast routing")
	stops(slices.ContainsFunc(c.Interfaces, func(ic InterfaceConf) bool { return ic.GRE.access() }), "464XLAT, MAP, DS-Lite or 6rd")
	if ps, _ := planNAT64(c); len(ps) > 0 {
		out = append(out, "NAT64 starts again: its traffic stops until it is back, and its connections must be opened again")
	}
	if ps, _ := c.pppSessions(); slices.ContainsFunc(ps, func(p PPPoEConfig) bool { return p.Role == "server" && p.aaa }) {
		out = append(out, "PPPoE server with AAA method lists: its users are disconnected and dial again")
	}
	if p := planGKM(c); len(p.Servers)+len(p.Members) > 0 {
		out = append(out, "GETVPN: members register again, and a key server makes new keys; traffic is held meanwhile")
	}
	if c.VPDN != nil {
		out = append(out, "L2TP sessions of users are dialed again")
	}
	out = append(out, r.bfd.liveSlow()...)
	for _, b := range r.allBGP() {
		for _, p := range b.peerMap() {
			p.mu.Lock()
			s := p.est
			p.mu.Unlock()
			if s == nil {
				continue
			}
			if why := s.liveAble(); why != "" {
				out = append(out, fmt.Sprintf("BGP neighbor %s: the session starts again (%s)", p.name(), why))
			}
		}
	}
	return out
}
