package main

// An IGP sees an interface without link (carrier lost, shut down, deleted) as one that is
// not there: its neighbors go down, it leaves the router LSA or LSP, and routes through it
// go, without waiting for the dead interval or the hold time (RFC 2328 9.3, InterfaceDown).
//
// Every instance looks its interfaces up again every two seconds (watchIfaces) and takes
// down what is missing. Two things are added here:
//   - followLinks makes that lookup fail for an interface without link, so an interface that
//     starts without one, or an event that got lost, is handled as well;
//   - linkEvent, called with the reports of the link monitor (portLinkChanged,
//     bgp_fallover.go: kernel and VPP), makes the instance look at once.
//
// Order of events: the RIB hears about a link first (it switches to the repair paths), then
// the IGPs, whose neighbors' BFD sessions end with the neighbors. LDP publishes its state on
// its own; an interface that returns gets the metric LDP's snapshot asks for (ldpSyncTick)
// before the first router LSA with the link in it.
//
// A link that fails does not wait for a configuration change in progress (linkTargetsNow).
//
// Storms: SPF after a link event runs at once only when the back-off allows it: the one of
// "timers throttle spf", else linkBackoff. Otherwise it waits for that, or for the instance's
// own tick when that comes first.

import (
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"slices"
	"time"
)

// linkBackoff spaces the SPF runs that link events start at once, when "timers throttle
// spf" is not configured: IOS XE's hold time and maximum.
var linkBackoff = OSPFThrottleTimers{Start: 0, Hold: 200, Max: 5000}

// grLinkWait is how long a gracefully restarting router waits for a link that went away
// during the restart: one that only flaps must not end it, one that stays away must not
// keep the routing frozen for the grace period.
var grLinkWait = 10 * time.Second

// igpLinks is what an instance knows about the links of its interfaces; guarded by the
// instance's lock.
type igpLinks struct {
	away   map[string]bool   // interfaces, by their key in lateIfaces, known to have no link
	names  map[string]string // interfaces that ran, by the same key
	failed int               // the interface whose link just went, during linkEvent
	back   backoff
	timer  *time.Timer          // runs the pending work when the back-off allows it
	lost   map[uint32]time.Time // attached interfaces lost, by their link data in the router LSA
}

var errNoLink = errors.New("has no link")

// missLevel is the log level for a missing interface: a link that is down is no fault of the
// configuration, and the link monitor reports it as well.
func missLevel(err error) slog.Level {
	if errors.Is(err, errNoLink) {
		return slog.LevelInfo
	}
	return notReadyLevel(err) // late_iface.go
}

func noLink(i *ifaceInfo) error { return fmt.Errorf("%s %w", i.Name, errNoLink) }

// withLink turns a found interface without link into a missing one. It runs where the lookup
// runs: in a goroutine that does not have the instance's lock (late.go).
func withLink(up func(index int) bool, i *ifaceInfo, err error) (*ifaceInfo, error) {
	if err == nil && i.Index > 0 && !up(i.Index) {
		return nil, noLink(i)
	}
	return i, err
}

// fails reports whether interface index is the one whose link just went.
func (l *igpLinks) fails(index int) bool { return index > 0 && index == l.failed }

// unanswered reports whether err leaves open what is with interface k. A gracefully
// restarting router waits for such an interface as long as it takes (grTick), but not for one
// that is known to have lost its link: the kernel may be just as slow about that one, and
// grLinkWait is its limit.
func (l *igpLinks) unanswered(k string, err error) bool {
	if errors.Is(err, errNoLink) {
		l.setAway(k)
	}
	return err == errNotYet && !l.away[k]
}

func (l *igpLinks) setAway(k string) {
	if l.away == nil {
		l.away = map[string]bool{}
	}
	l.away[k] = true
}

// lookAttached looks at an interface that runs. The one whose link just went is gone without a
// question: a kernel that takes its time would give the last answer, from before.
func lookAttached[C any](l *igpLinks, i *ifaceInfo, late *lateIfaces[string, C], k string, resolve func() (*ifaceInfo, error)) (*ifaceInfo, error) {
	delete(l.away, k) // it runs
	if l.names == nil {
		l.names = map[string]string{}
	}
	l.names[k] = i.Name
	var err error
	if l.fails(i.Index) {
		i, err = nil, noLink(i)
	} else {
		i, err = late.look(k, resolve)
	}
	if errors.Is(err, errNoLink) {
		l.setAway(k)
	}
	return i, err
}

// ready reports whether SPF may run at once for a link event, and counts the run. If not,
// later is called when it may, without the instance's lock.
func (l *igpLinks) ready(now time.Time, later func()) bool {
	if d := l.back.delay(&linkBackoff, now); d > 0 {
		if l.timer == nil && later != nil {
			l.timer = time.AfterFunc(d, later)
		}
		return false
	}
	l.back.ran(&linkBackoff, now)
	return true
}

func (l *igpLinks) lose(key uint32) {
	if l.lost == nil {
		l.lost = map[uint32]time.Time{}
	}
	l.lost[key] = time.Now()
}

// gone reports that the link with this key was lost, and whether it may still return.
func (l *igpLinks) gone(key uint32, now time.Time) (lost, wait bool) {
	t, ok := l.lost[key]
	return ok, ok && now.Sub(t) < grLinkWait
}

func (o *OSPF) followLinks(up func(index int) bool) {
	o.mu.Lock()
	defer o.mu.Unlock()
	find := o.resolve
	o.resolve = func(name, addr string) (*ifaceInfo, error) {
		i, err := find(name, addr)
		return withLink(up, i, err)
	}
}

func (o *OSPF6) followLinks(up func(index int) bool) {
	o.mu.Lock()
	defer o.mu.Unlock()
	find := o.resolve
	o.resolve = func(name string) (*ifaceInfo, error) {
		i, err := find(name)
		return withLink(up, i, err)
	}
}

func (s *ISIS) followLinks(up func(index int) bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	find := s.resolve
	s.resolve = func(name, addr string) (*ifaceInfo, error) {
		i, err := find(name, addr)
		return withLink(up, i, err)
	}
}

// linkEvent handles a report about the link of interface index, called name.
func (o *OSPF) linkEvent(index int, name string, up bool) {
	o.mu.Lock()
	defer o.mu.Unlock()
	hit := false
	if up {
		for _, ic := range o.pending {
			if pendingIface(ic.Name, ic.Address, name) {
				hit = true
				delete(o.carrier.away, ospfKey(ic))
			}
		}
	} else {
		for _, i := range o.ifaces {
			if i.virtual() || i.ifc.Index != index {
				continue
			}
			hit = true
		}
	}
	if !hit || o.ctx == nil {
		return
	}
	now := time.Now()
	if !up {
		o.carrier.failed = index // although the link may be back by now: the neighbors saw it go
	}
	o.lastWatch = time.Time{}
	o.watchIfaces()
	o.carrier.failed = 0
	for _, i := range o.ifaces {
		if !i.passive && i.helloAt.IsZero() {
			o.helloTimers(i, now)
		}
	}
	o.ldpSyncTick(now)
	if o.cfg.SPFThrottle != nil || o.carrier.ready(now, o.linkWake) {
		o.runPending()
	}
}

// linkLost is for an interface that watchIfaces takes down because it is missing or has no
// link. That may be before the link monitor's report: watchIfaces looks by itself as well.
func (o *OSPF) linkLost(i *ospfIface) {
	if !i.passive {
		o.carrier.lose(i.linkData())
	}
	for _, x := range i.multis { // ospf_multiarea.go
		for _, n := range x.nbrs {
			o.carrier.lose(x.p2pData(n))
			o.exitHelper(n, "interface down")
		}
	}
	delete(o.ldps.since, i.ifc.Name) // the LDP holddown starts again with the link
	for _, n := range i.nbrs {
		o.exitHelper(n, "interface down")
	}
	o.spfDirty = true // its routes go even while the router LSA is rate limited
}

// linkWake runs what link events left pending.
func (o *OSPF) linkWake() {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.carrier.timer = nil
	if now := time.Now(); o.ctx.Err() == nil && (o.dirty || o.spfDirty) && o.carrier.ready(now, o.linkWake) {
		o.runPending()
	}
}

func (o *OSPF6) linkEvent(index int, name string, up bool) {
	o.mu.Lock()
	defer o.mu.Unlock()
	hit := false
	if up {
		for _, ic := range o.pending {
			if pendingIface(ic.Name, "", name) {
				hit = true
				delete(o.carrier.away, ic.Name)
			}
		}
	} else {
		for _, i := range o.ifaces {
			if i.virtual() || i.ifc.Index != index {
				continue
			}
			hit = true
		}
	}
	if !hit || o.ctx == nil {
		return
	}
	now := time.Now()
	if !up {
		o.carrier.failed = index
	}
	o.lastWatch = time.Time{}
	o.watchIfaces()
	o.carrier.failed = 0
	for _, i := range o.ifaces {
		if !i.passive && i.helloAt.IsZero() {
			o.sendHello(i)
			i.helloAt = now.Add(o.helloFor(i))
		}
	}
	if o.cfg.SPFThrottle != nil || o.carrier.ready(now, o.linkWake) {
		o.runPending()
	}
}

// linkLost is OSPFv2's.
func (o *OSPF6) linkLost(i *ospf6Iface) {
	if !i.passive {
		o.carrier.lose(i.id)
	}
	for _, n := range i.nbrs {
		o.exitHelper6(n, "interface down")
	}
	o.spfDirty = true
}

func (o *OSPF6) linkWake() {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.carrier.timer = nil
	if now := time.Now(); o.ctx.Err() == nil && (o.dirty || o.spfDirty) && o.carrier.ready(now, o.linkWake) {
		o.runPending()
	}
}

func (s *ISIS) linkEvent(index int, name string, up bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	hit := false
	if up {
		for _, p := range s.pending {
			if pendingIface(p.cfg.Name, p.cfg.Address, name) {
				hit = true
				delete(s.carrier.away, isisKey(p.cfg))
			}
		}
	} else {
		for _, c := range s.circuits {
			if c.ifc.Index != index {
				continue
			}
			hit = true
		}
	}
	if !hit || s.ctx == nil {
		return
	}
	now := time.Now()
	if !up {
		s.carrier.failed = index
	}
	s.lastWatch = time.Time{}
	s.watchIfaces()
	s.carrier.failed = 0
	for _, c := range s.circuits {
		if !c.passive {
			s.helloTimers(c, now) // sends only what is due: the first hello of a new circuit
		}
	}
	s.ldpSyncTick(now)
	if s.delaysSPF() || s.carrier.ready(now, s.linkWake) { // one back-off: the configured one, or linkBackoff
		s.runLinkEvent()
	}
}

// linkLost is OSPFv2's.
func (s *ISIS) linkLost(c *isisCircuit) {
	s.carrier.lose(uint32(c.id))
	delete(s.ldps.since, c.ifc.Name) // the LDP holddown starts again with the link
	for _, a := range c.adjs {
		if a.helping { // helper mode is part of the adjacency and ends with it
			s.log.Info("graceful restart: no longer helping, interface down", "if", c.ifc.Name, "nbr", s.name(a.sys))
		}
	}
}

func (s *ISIS) runLinkEvent() {
	s.timers() // originates the LSP and runs SPF,
	s.timers() // and floods what the first pass originated
}

func (s *ISIS) linkWake() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.carrier.timer = nil
	pending := false
	s.eachLevel(func(lv *isisLevel) { pending = pending || lv.dirty || lv.spfDirty })
	if now := time.Now(); s.ctx.Err() == nil && pending && s.carrier.ready(now, s.linkWake) {
		s.runLinkEvent()
	}
}

// pendingIface reports whether an interface that an instance waits for can be name: one
// given by address can be any.
func pendingIface(conf, addr, name string) bool {
	if conf == "" {
		return addr != ""
	}
	_, err := netip.ParseAddr(conf)
	return conf == name || err == nil
}

// linkData is what names this interface in the links of the router LSA (areaLinks).
func (i *ospfIface) linkData() uint32 {
	if i.unnum {
		return uint32(i.ifc.Index)
	}
	return addrToU32(i.ifc.Addr)
}

// grLinkGone tells a restarting router about a link of its old router LSA whose interface
// was lost during the restart: gone means that there is nothing to wait for any more.
func (o *OSPF) grLinkGone(data uint32, now time.Time) (lost, wait bool) {
	if slices.ContainsFunc(o.ifaces, func(i *ospfIface) bool {
		if i.parent != nil { // a multi-area adjacency is back with its neighbor
			for _, n := range i.nbrs {
				if i.p2pData(n) == data {
					return true
				}
			}
			return false
		}
		return !i.virtual() && i.linkData() == data
	}) {
		return false, false
	}
	return o.carrier.gone(data, now)
}

// grLinkWaits reports whether a restarting router waits for a lost link. It is not asked per
// link of the old router LSA only: the lost link may be the last one of its area, or go before
// a neighbor has given that LSA back.
func (o *OSPF) grLinkWaits(now time.Time) bool {
	for k := range o.carrier.lost {
		if _, wait := o.grLinkGone(k, now); wait {
			return true
		}
	}
	return false
}

func (o *OSPF6) grLinkWaits(now time.Time) bool {
	for k := range o.carrier.lost {
		if _, wait := o.grLinkGone(k, now); wait {
			return true
		}
	}
	return false
}

func (o *OSPF6) grLinkGone(id uint32, now time.Time) (lost, wait bool) {
	if o.ifaceByID(id) != nil {
		return false, false
	}
	return o.carrier.gone(id, now)
}

// grLinkLost tells a restarting router about circuits that it lost during the restart and
// that are still away: wait means that one of them may return, lost that one will not.
func (s *ISIS) grLinkLost(now time.Time) (lost, wait bool) {
	for _, p := range s.pending {
		l, w := s.carrier.gone(uint32(p.id), now)
		lost, wait = lost || l && !w, wait || w
	}
	return lost, wait
}

// grBehindLost reports whether the neighbor nb of the old LSP can only have been on a lost
// circuit: every circuit that is left has its neighbors, and nb is not the pseudonode there.
func (s *ISIS) grBehindLost(active []*isisCircuit, lv *isisLevel, nb isisNode) bool {
	return !slices.ContainsFunc(active, func(c *isisCircuit) bool {
		return len(c.upAdjs(lv.n)) == 0 || c.lan && c.ls[lv.n].lanID == [7]byte(nb)
	})
}

// downIfaces are the interfaces that the instance runs on and that are missing or have no
// link, for show.
func (o *OSPF) downIfaces() []OSPFIfaceStatus {
	var out []OSPFIfaceStatus
	for _, ic := range o.pending {
		out = append(out, OSPFIfaceStatus{Name: orStr(ic.Name, ic.Address), Address: orStr(ic.Address, "-"), State: "Down",
			Area: orStr(ic.Area, u32ToAddr(o.area).String()), Cost: ospfIfCost(ic.Cost, ic.Name, o.cfg.RefBandwidth)})
	}
	return out
}

func (o *OSPF6) downIfaces() []OSPF6IfaceStatus {
	var out []OSPF6IfaceStatus
	for _, ic := range o.pending {
		out = append(out, OSPF6IfaceStatus{OSPFIfaceStatus: OSPFIfaceStatus{Name: ic.Name, Address: "-", State: "Down",
			Area: orStr(ic.Area, u32ToAddr(o.area).String()), Cost: ospfIfCost(ic.Cost, ic.Name, o.cfg.RefBandwidth)},
			Instance: o.cfg.instanceOf(ic)})
	}
	return out
}

// ospfDownIface prints an interface of downIfaces as IOS does, and reports whether it is one.
func (c *cliCtx) ospfDownIface(i OSPFIfaceStatus, area string) bool {
	if i.State != "Down" {
		return false
	}
	fmt.Fprintf(c.out, "%s is down, line protocol is down\n  Area %s, Cost: %d, State DOWN\n", i.Name, area, i.Cost)
	return true
}

func (s *ISIS) downCircuits() []ISISCircuitStatus {
	var out []ISISCircuitStatus
	for _, p := range s.pending {
		out = append(out, ISISCircuitStatus{Name: orStr(p.cfg.Name, p.cfg.Address), State: "Down", Type: "-", Levels: "-", ID: int(p.id), Address: "-"})
	}
	return out
}

// ---- the router's side

// linkFollower is an IGP instance as the link monitor sees it.
type linkFollower interface {
	followLinks(up func(index int) bool)
	linkEvent(index int, name string, up bool)
}

// linkIsUp reports whether interface index can carry traffic: up, with carrier, and on VPP
// with the port's link, which the mirror does not show (vpp_link.go).
func (r *Router) linkIsUp(index int) bool {
	if rt := r.vpp.Load(); rt != nil && rt.links.isDown(index) {
		return false
	}
	return deviceUp(index)
}

// linkTargets are the parts of the router that hear about links.
type linkTargets struct {
	ribs []*MainRIB // the default table first: the VRFs' tunnels stand on it
	igps []linkFollower
	bgps []*BGP
}

// linkTargetsNow lists them. A configuration change holds stateMu for as long as it takes,
// which can be seconds, and a link that fails meanwhile must not wait for it: then the list
// as it was before the change is used (noteLinkTargets). An instance that the change starts
// looks at its links itself.
func (r *Router) linkTargetsNow() *linkTargets {
	if !r.stateMu.TryRLock() {
		if t := r.linkTo.Load(); t != nil {
			return t
		}
		r.stateMu.RLock() // the first configuration is being applied
	}
	defer r.stateMu.RUnlock()
	return r.listLinkTargets()
}

// noteLinkTargets keeps the list for the next configuration change. The caller holds stateMu.
func (r *Router) noteLinkTargets() { r.linkTo.Store(r.listLinkTargets()) }

func (r *Router) listLinkTargets() *linkTargets {
	t := &linkTargets{ribs: []*MainRIB{r.mrib}, bgps: []*BGP{r.bgp}, igps: r.igps()}
	for _, v := range r.vrfs.list() {
		t.ribs, t.bgps = append(t.ribs, v.mrib), append(t.bgps, v.bgp)
	}
	return t
}

// igps lists the running IGP instances, those in VRFs included. The caller holds stateMu.
func (r *Router) igps() []linkFollower {
	var out []linkFollower
	add := func(o *OSPF, s *ISIS, v3 ...*OSPF6) {
		if o != nil {
			out = append(out, o)
		}
		for _, x := range v3 {
			if x != nil {
				out = append(out, x)
			}
		}
		if s != nil {
			out = append(out, s)
		}
	}
	if r.babel != nil {
		out = append(out, r.babel) // babel_late.go
	}
	out = append(out, r.dvIGP.linkFollowers()...) // rip_config.go
	add(r.ospf, r.isis, r.ospf6, r.ospf6v4)
	for _, h := range r.vrfIGPs {
		add(h.ospf, h.isis, h.ospf6, h.ospf6v4)
		if h.babel != nil {
			out = append(out, h.babel)
		}
		out = append(out, h.dv.linkFollowers()...)
	}
	return out
}

// igpLinkChanged tells the IGPs about a link. An interface that is gone has no name; its
// index is enough to take it down.
func igpLinkChanged(igps []linkFollower, index int, up bool) {
	name := ""
	if i, err := net.InterfaceByIndex(index); err == nil {
		name = i.Name
	}
	for _, p := range igps {
		p.linkEvent(index, name, up)
	}
}
