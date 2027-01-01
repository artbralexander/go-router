package main

// IPsec across "reload live" (docs/ipsec.md, "Live upgrade"). The engine's SAs are in
// ike_live.go; here is what surrounds them:
//
//   - the process that ends freezes NHRP, the engine and the accounting, in the order in
//     which they call each other, and adds them and the IKE sockets to the handover;
//   - the one that begins keeps the kernel's SAs and policies that the handover names,
//     when it cleans up (ipsecStartup), and the devices of protected tunnels, each with
//     its shield: so at no moment is a device there without the policies that close it;
//   - the "ipsec" unit takes the sockets and the SAs; NHRP waits for it.
//
// A handover that cannot be used, at whatever point that shows, is dropped: the SAs and
// policies go, the shields stay, and everything is negotiated again, as after a crash.
// A target that does not say that it takes this over gets nothing of it.

import (
	"context"
	"log/slog"
	"maps"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"time"
)

// liveTakes says what a version takes over beyond the handover's common form: another
// number for another form of it.
var liveTakes = []string{liveTakesIPsec}

const (
	liveTakesIPsec = "ipsec-1"
	liveLockWait   = 5 * time.Second  // for somebody who waits for the kernel
	liveIPsecWait  = 15 * time.Second // NHRP for the ipsec unit
)

type liveIPsec struct {
	IKE   *liveIKE        `json:"ike"`
	Socks []liveIPsecSock `json:"sockets,omitempty"`
	Acct  []vpnRecord     `json:"accounting,omitempty"` // not sent yet
	Sent  uint64          `json:"accounting_sent,omitempty"`
	Lost  uint64          `json:"accounting_lost,omitempty"`
}

type liveIPsecSock struct {
	Dev  string `json:"dev,omitempty"`
	Port uint16 `json:"port"`
	V6   bool   `json:"v6,omitempty"`
	FD   int    `json:"fd"`

	conn net.PacketConn
}

// ---------------------------------------------------------------- the process that ends

// lockWithin takes a lock for good, unless its holder is stuck.
func lockWithin(mu *sync.Mutex, d time.Duration) bool {
	for end := time.Now().Add(d); !mu.TryLock(); time.Sleep(time.Millisecond) {
		if time.Now().After(end) {
			return false
		}
	}
	return true
}

// handOverIPsec adds IPsec and NHRP to the handover. Both stand still from here on.
func (r *Router) handOverIPsec(h *liveHandover, takes []string, keep map[int]bool) {
	if !slices.Contains(takes, liveTakesIPsec) {
		return
	}
	nhrp := liveNHRPs()
	c := r.config()
	h.IPsec = r.ipsecHandOver(keep)
	if h.IPsec != nil {
		maps.Copy(h.Tunnels, tunnelsMade(c, (*GREConfig).greProtected))
	}
	for _, n := range nhrp {
		if h.IPsec != nil || !slices.Contains(ipsecProtected(c), n.Name) {
			h.NHRP = append(h.NHRP, n)
		}
	}
}

func (r *Router) ipsecHandOver(keep map[int]bool) *liveIPsec {
	x := r.st.ipsec.Load()
	if x == nil {
		return nil
	}
	if !lockWithin(&x.engine.mu, liveLockWait) {
		slog.Error("live upgrade: ipsec is stuck, its tunnels are negotiated again")
		return nil
	}
	if x.engine.leaving {
		return nil
	}
	l := &liveIPsec{IKE: x.engine.handOver()}
	x.mu.Lock()
	defer x.mu.Unlock()
	for k, pc := range x.socks {
		fd, err := liveUDPFDOf(pc)
		if err != nil {
			slog.Warn("live upgrade: a socket of ike is not handed over", "vrf", k.dev, "port", k.port, "err", err)
			continue
		}
		keep[fd] = true
		l.Socks = append(l.Socks, liveIPsecSock{Dev: k.dev, Port: k.port, V6: k.v6, FD: fd})
	}
	l.Acct, l.Sent, l.Lost = x.acct.handOver()
	return l
}

// handOver gives the records that no server has confirmed. One may be on its way: the
// server tells from its session and time that it has it twice.
func (a *vpnAcct) handOver() (out []vpnRecord, sent, lost uint64) {
	if !lockWithin(&a.mu, liveLockWait) {
		return nil, 0, 0
	}
	for _, name := range sortedKeys(a.queues) {
		for _, it := range a.queues[name].list {
			out = append(out, it.r)
		}
	}
	return out, a.sent, a.lost
}

func (a *vpnAcct) takeOver(l *liveIPsec) {
	a.mu.Lock()
	a.sent, a.lost = l.Sent, l.Lost
	a.mu.Unlock()
	for _, r := range l.Acct {
		a.Account(r)
	}
}

// ---------------------------------------------------------------- the process that begins

// ipsecLive is the handover until the ipsec unit has taken it.
var ipsecLive struct {
	sync.Mutex
	h       *liveIPsec
	started bool          // ipsecStartup has kept what h names
	settled chan struct{} // closed when h is taken or dropped
	nhrp    map[string]liveNHRP
}

// setLiveIPsec notes what the previous process left.
func setLiveIPsec(h *liveIPsec, nhrp []liveNHRP) {
	l := &ipsecLive
	l.Lock()
	defer l.Unlock()
	l.h, l.started, l.settled, l.nhrp = nil, false, nil, map[string]liveNHRP{}
	for _, n := range nhrp {
		l.nhrp[n.Name] = n
	}
	if h == nil || h.IKE == nil {
		return
	}
	for i := range h.Socks {
		s := &h.Socks[i]
		var err error
		if s.conn, err = liveUDPOf(s.FD, s.V6, s.Dev); err != nil {
			slog.Warn("live upgrade: a socket of ike was lost", "vrf", s.Dev, "port", s.Port, "err", err)
			liveCloseFD(s.FD)
		}
	}
	l.h, l.settled = h, make(chan struct{})
}

func ipsecLiveOn() bool {
	ipsecLive.Lock()
	defer ipsecLive.Unlock()
	return ipsecLive.h != nil
}

// drop closes the sockets that nobody took.
func (h *liveIPsec) drop() {
	for i := range h.Socks {
		if s := &h.Socks[i]; s.conn != nil {
			s.conn.Close()
			s.conn = nil
		}
	}
}

// ipsecLiveSettle ends the handover: what was not taken goes.
func ipsecLiveSettle() {
	l := &ipsecLive
	l.Lock()
	defer l.Unlock()
	if l.h == nil {
		return
	}
	l.h.drop()
	l.h = nil
	close(l.settled)
}

// ipsecLiveWait waits until the ipsec unit has the SAs of the previous process, or there
// are none.
func ipsecLiveWait(ctx context.Context) {
	ipsecLive.Lock()
	ch := ipsecLive.settled
	ipsecLive.Unlock()
	if ch == nil {
		return
	}
	select {
	case <-ch:
	case <-ctx.Done():
	case <-time.After(liveIPsecWait):
	}
}

// xfrmKept is what the cleanup at a start leaves in the kernel; nil: nothing.
type xfrmKept struct {
	sas      map[espID]bool
	policies map[string]bool // bodies of DELPOLICY
	maps     bool            // all policies of crypto maps: SetCryptoMaps removes what is stale
}

func (k *xfrmKept) sa(dst netip.Addr, spi uint32) bool { return k != nil && k.sas[espID{dst, spi}] }
func (k *xfrmKept) policy(id []byte) bool              { return k != nil && k.policies[string(id)] }

func (k *xfrmKept) shield(s ipsecShield) {
	for _, dir := range []uint8{xfrmPolicyIn, xfrmPolicyOut} {
		k.policies[string(xfrmPolicySel(shieldSelector(s, dir), dir))] = true
	}
}

// keptXFRM is what the handover accounts for.
func (h *liveIKE) keptXFRM() *xfrmKept {
	k := &xfrmKept{sas: h.kernelSAs(), policies: map[string]bool{}, maps: len(h.Maps) > 0}
	for _, c := range h.Conns {
		p := c.Policies
		switch {
		case p == nil:
		case p.GRE:
			for _, key := range p.Keys {
				for _, dir := range []uint8{xfrmPolicyIn, xfrmPolicyOut} {
					k.policies[string(xfrmPolicySel(greDirSelector(p.Local, p.Host, key, p.Port, dir), dir))] = true
				}
			}
		default:
			for _, dir := range []uint8{xfrmPolicyIn, xfrmPolicyFwd, xfrmPolicyOut} {
				for _, sel := range xfrmSelectors(*p, dir) {
					k.policies[string(xfrmPolicyID(p.IfID, dir, sel))] = true
				}
			}
		}
	}
	return k
}

// protectedAsCreated is a protected GRE tunnel as its unit creates it.
func protectedAsCreated(c *Config, ic InterfaceConf) (g GREConfig, err error) {
	g = *ic.GRE
	if g.MTU == 0 {
		g.MTU = ic.MTU
	}
	if err = g.prepare(c); err == nil && g.MTU == 0 {
		g.MTU, err = protectedMTU(c, ic)
	}
	return g, err
}

// ipsecLiveStart decides at the start of the router whether the handover is used, and
// what of the kernel stays with it. Devices whose shield would not be the one they had
// are made anew: they must go while the old one is there.
func ipsecLiveStart(c *Config) *xfrmKept {
	if c.API != "" { // of a process that was killed before it could read it: it has keys
		_ = os.Remove(filepath.Join(filepath.Dir(c.API), "live-handover.json"))
	}
	l := &ipsecLive
	l.Lock()
	h, again := l.h, l.started
	l.started = true
	l.Unlock()
	use := h != nil && !again && (len(ipsecProtected(c)) > 0 || c.IPsec != nil && len(c.IPsec.MapBindings) > 0)
	var k *xfrmKept
	if use {
		k = h.IKE.keptXFRM()
	}
	for _, ic := range c.Interfaces {
		if !ic.GRE.greProtected() {
			continue
		}
		g, err := protectedAsCreated(c, ic)
		if use && err == nil && liveTunnelIs(ic.Name, g.tunnelCommands(ic.Name)) && g.shield().Local.IsValid() {
			k.shield(g.shield())
		} else {
			dropLiveTunnel(ic.Name)
		}
	}
	if !use {
		ipsecLiveSettle()
	}
	return k
}

// ipsecLiveFailed: the unit did not start, so nobody has the SAs. Only the shields stay.
func ipsecLiveFailed(c *Config) {
	k := &xfrmKept{policies: map[string]bool{}}
	for _, ic := range c.Interfaces {
		if ic.GRE.greProtected() {
			if g, err := protectedAsCreated(c, ic); err == nil {
				k.shield(g.shield())
			}
		}
	}
	slog.Error("live upgrade: ipsec does not go on, its tunnels are negotiated again")
	if runtime.GOOS == "linux" {
		if _, err := cleanXFRMBut(k); err != nil {
			slog.Warn("ipsec cleanup", "err", err)
		}
	}
	ipsecLiveSettle()
}

// ipsecLiveAddrs are the addresses that IKE and ESP use now: the first shield of the
// crypto maps lets them through.
func ipsecLiveAddrs() (out []netip.Addr) {
	ipsecLive.Lock()
	defer ipsecLive.Unlock()
	if ipsecLive.h != nil {
		for _, c := range ipsecLive.h.IKE.Conns {
			if c.Local.IsValid() && !slices.Contains(out, c.Local) {
				out = append(out, c.Local)
			}
		}
	}
	return out
}

// xfrmMapSeeder is a kernel that can find the policies of crypto maps it already has.
type xfrmMapSeeder interface{ seedCryptoMaps() error }

// takeLive prepares the runner for going on with the SAs of the previous process, which
// its first configure does.
func (x *ipsecRunner) takeLive() {
	ipsecLive.Lock()
	h := ipsecLive.h
	ipsecLive.Unlock()
	if h == nil {
		return
	}
	if k, ok := x.engine.env.Kernel.(xfrmMapSeeder); ok && len(h.IKE.Maps) > 0 {
		if err := k.seedCryptoMaps(); err != nil {
			slog.Warn("ipsec: old policies of crypto maps not listed", "err", err)
		}
	}
	x.live = h
	listen := x.listen
	x.listen = func(at netip.AddrPort, dev string, encap bool) (net.PacketConn, error) {
		ipsecLive.Lock()
		defer ipsecLive.Unlock()
		for i := range h.Socks {
			if s := &h.Socks[i]; s.conn != nil && s.Dev == dev && s.Port == at.Port() && s.V6 == at.Addr().Is6() {
				pc := s.conn
				s.conn = nil
				return pc, nil
			}
		}
		return listen(at, dev, encap)
	}
}

// resume is the first configure. The engine is locked before its sockets are open: what
// they have received meanwhile waits for the SAs.
func (x *ipsecRunner) resume(conns []ikeConnConf, g ikeGlobals, maps []cmapConf) (change func()) {
	h := x.live
	x.live = nil
	x.engine.mu.Lock()
	return func() {
		defer x.engine.mu.Unlock()
		x.acct.takeOver(h)
		on, ended := x.engine.takeOver(h.IKE, conns, g, maps)
		slog.Info("live upgrade: ipsec goes on", "ike_sas", on, "ended", ended)
	}
}

// ---------------------------------------------------------------- NHRP

// liveNHRP is what a tunnel's NHRP has learned.
type liveNHRP struct {
	Name      string               `json:"name"`
	Key       []byte               `json:"key"` // of its settings
	At        time.Time            `json:"at"`
	Entries   []liveNHRPEntry      `json:"entries,omitempty"`
	Shortcuts []liveNHRPCut        `json:"shortcuts,omitempty"`
	NHS       []liveNHS            `json:"nhs,omitempty"`
	Waits     []liveNHRPWait       `json:"waits,omitempty"`
	Pending   []liveNHRPPending    `json:"pending,omitempty"`
	Asked     map[netip.Addr]liveT `json:"asked,omitempty"`
	NextID    uint32               `json:"next_id"`
	Mapped    netip.Addr           `json:"mapped"`
	Stats     map[string]uint64    `json:"stats,omitempty"`
}

type (
	liveNHRPEntry struct {
		Addr, NBMA       netip.Addr
		Type             string
		Expires, Created liveT
		Behind           bool
	}
	liveNHRPCut struct {
		Prefix           netip.Prefix
		Via              netip.Addr
		Expires, Created liveT
	}
	liveNHS struct {
		Addr, NBMA           netip.Addr
		Up, Waiting, Secured bool
		Since, Next          liveT
		ReqID                uint32
		Misses               int
	}
	liveNHRPWait struct {
		Addr, NBMA, Target netip.Addr
		Initiate           bool
		Since, Expires     liveT
		Shortcuts          []liveNHRPCut
	}
	liveNHRPPending struct {
		ID       uint32
		Target   netip.Addr
		Shortcut bool
		Sent     liveT
	}
)

// liveNHRPs stops every tunnel's NHRP and describes it. One that is stuck begins anew.
func liveNHRPs() (out []liveNHRP) {
	nhrpEngines.Lock()
	defer nhrpEngines.Unlock()
	for _, name := range sortedKeys(nhrpEngines.m) {
		if e := nhrpEngines.m[name]; lockWithin(&e.mu, liveLockWait) {
			out = append(out, e.handOver(time.Now()))
		}
	}
	return out
}

func (e *nhrpEngine) liveKey() []byte {
	return liveKey(struct {
		Cfg        NHRPConfig
		Self       netip.Prefix
		NBMA       netip.Addr
		Multipoint bool
	}{e.cfg, e.self, e.nbma, e.multipoint})
}

// handOver is called with e.mu, which nobody gets any more.
func (e *nhrpEngine) handOver(now time.Time) liveNHRP {
	k := liveClock{now}
	l := liveNHRP{Name: e.name, Key: e.liveKey(), At: now, NextID: e.nextID, Mapped: e.mapped, Stats: e.stats, Asked: map[netip.Addr]liveT{}}
	for a, n := range e.entries {
		l.Entries = append(l.Entries, liveNHRPEntry{a, n.NBMA, n.Type, k.out(n.Expires), k.out(n.Created), n.Behind})
	}
	for p, s := range e.shortcuts {
		l.Shortcuts = append(l.Shortcuts, liveNHRPCut{p, s.Via, k.out(s.Expires), k.out(s.Created)})
	}
	for _, s := range e.nhs {
		l.NHS = append(l.NHS, liveNHS{s.addr, s.nbma, s.up, s.waiting, s.secured, k.out(s.since), k.out(s.next), s.reqID, s.misses})
	}
	for a, w := range e.waits { // an answer that waits for the SA is asked for again
		x := liveNHRPWait{Addr: a, NBMA: w.nbma, Target: w.target, Initiate: w.initiate, Since: k.out(w.since), Expires: k.out(w.expires)}
		for p, end := range w.shortcuts {
			x.Shortcuts = append(x.Shortcuts, liveNHRPCut{Prefix: p, Expires: k.out(end)})
		}
		l.Waits = append(l.Waits, x)
	}
	for id, p := range e.pending {
		l.Pending = append(l.Pending, liveNHRPPending{id, p.target, p.shortcut, k.out(p.sent)})
	}
	for a, t := range e.asked {
		l.Asked[a] = k.out(t)
	}
	return l
}

// takeOver goes on with what another process has learned, when the settings are the same.
// The engine is new and not running yet.
func (e *nhrpEngine) takeOver(l liveNHRP, now time.Time) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	if string(l.Key) != string(e.liveKey()) {
		return false
	}
	k := liveClockSince(l.At, now)
	e.nextID, e.mapped = l.NextID, l.Mapped
	for s, n := range l.Stats {
		e.stats[s] = n
	}
	for _, n := range l.Entries {
		e.setEntry(n.Addr, n.NBMA, n.Type, k.in(n.Expires), now)
		if en := e.entries[n.Addr]; en != nil && en.Type == n.Type {
			en.Created, en.Behind = k.in(n.Created), n.Behind
		}
	}
	for _, s := range l.Shortcuts {
		e.env.routeSet(s.Prefix, s.Via)
		e.shortcuts[s.Prefix] = &nhrpShortcut{Via: s.Via, Created: k.in(s.Created), Expires: k.in(s.Expires)}
	}
	for _, s := range l.NHS {
		for _, o := range e.nhs {
			if o.addr == s.Addr && o.nbma == s.NBMA {
				o.up, o.waiting, o.secured, o.since, o.next, o.reqID, o.misses = s.Up, s.Waiting, s.Secured, k.in(s.Since), k.in(s.Next), s.ReqID, s.Misses
			}
		}
	}
	for _, w := range l.Waits {
		x := &nhrpWait{nbma: w.NBMA, initiate: w.Initiate, since: k.in(w.Since), expires: k.in(w.Expires), target: w.Target, shortcuts: map[netip.Prefix]time.Time{}}
		for _, s := range w.Shortcuts {
			x.shortcuts[s.Prefix] = k.in(s.Expires)
		}
		e.waits[w.Addr] = x
	}
	for _, p := range l.Pending {
		e.pending[p.ID] = &nhrpPending{p.Target, p.Shortcut, k.in(p.Sent)}
	}
	for a, t := range l.Asked {
		e.asked[a] = k.in(t)
	}
	return true
}

// resumeNHRP gives a tunnel's new NHRP what the previous process knew, once.
func (e *nhrpEngine) resumeNHRP(ctx context.Context) {
	if e.sec != nil {
		ipsecLiveWait(ctx)
	}
	ipsecLive.Lock()
	l, ok := ipsecLive.nhrp[e.name]
	delete(ipsecLive.nhrp, e.name)
	ipsecLive.Unlock()
	if ok && e.takeOver(l, time.Now()) {
		slog.Info("live upgrade: nhrp goes on", "if", e.name, "mappings", len(l.Entries), "shortcuts", len(l.Shortcuts))
	}
}

// ipsecLosses is what "reload live" warns about.
func ipsecLosses(c *Config, takes []string) (out []string) {
	if len(ipsecProtected(c)) > 0 || c.IPsec != nil && len(c.IPsec.MapBindings) > 0 {
		if !slices.Contains(takes, liveTakesIPsec) {
			out = append(out, "IPsec: that version cannot take over the tunnels: they are negotiated again; their traffic is held meanwhile, not sent in clear")
		} else if slices.ContainsFunc(c.Interfaces, func(ic InterfaceConf) bool { return strings.HasPrefix(ic.Name, "vtemplate") }) {
			out = append(out, "IPsec: VPN clients that are logging in at that moment must try again")
		}
	}
	return out
}
