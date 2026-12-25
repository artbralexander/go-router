package main

import (
	"cmp"
	"context"
	"log/slog"
	"maps"
	"math/rand/v2"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"time"
)

// TE is the traffic engineering manager. It gives the IGPs the attributes of this router's
// links, takes their views of the topology, runs RSVP (rsvp.go) and the tunnels that start
// here (te_head.go), and publishes where each tunnel's packets go for the RIB (te_rib.go).
// It always exists; without "mpls traffic-eng tunnels" it does nothing.
//
// Locks: an IGP calls publish and current with its own lock held, and the RIB reads
// snapshots, so nothing here may call an IGP or the RIB while t.mu is held. Run does that.
type TE struct {
	labels *labelSpace
	dp     mplsDataplane // through the mirror (mpls_fwd.go)
	log    *slog.Logger
	kicked chan struct{}

	params atomic.Pointer[teParams]
	auto   atomic.Pointer[[]teAuto]
	fwd    atomic.Pointer[map[int]teForward]
	noPush atomic.Bool // the kernel has no MPLS

	mu      sync.Mutex
	conf    *teConf
	clients map[string]func(spf bool)
	views   map[string][]*teView
	eng     *rsvpEngine
	tunnels map[string]*teTunnel
	lspID   uint16 // the last one given out
	links   map[string]teLinkState
	locals  map[netip.Addr]bool
	lfib    map[uint32]lfibEntry
	failed  map[uint32]string
	untold  bool // the IGPs have to advertise the new parameters
	booked  bool // what is free changed: advertise it
	paramAt time.Time
	polled  time.Time

	// the outside, replaced by tests
	link    func(name string) teLinkState
	own     func() []netip.Addr // every address of this router
	send    func(p rsvpPacket) error
	changed func() // the RIB has to write routes through tunnels again
	devices func(up map[string]bool)
	sendErr string // the last failure, for show
	clock   func() time.Time
}

// teParams is what an IGP advertises. It never changes once stored.
type teParams struct {
	RID   map[string]netip.Addr // by protocol, from "mpls traffic-eng router-id"
	Links map[string]teAttrs    // by interface
}

func (p *teParams) router(proto string, def netip.Addr) netip.Addr {
	if a := p.RID[proto]; a.IsValid() {
		return a
	}
	return def
}

// teLinkState is what the kernel says about an interface.
type teLinkState struct {
	Index  int
	Prefix netip.Prefix // the primary address with its length
	Up     bool
	Mbps   int // 0: not known
	MTU    int
}

// teConf is the configuration as the manager needs it (compileTE).
type teConf struct {
	RSVP    rsvpConf
	Reopt   time.Duration // 0: never
	Router  netip.Addr
	RID     map[string]netip.Addr
	Ifaces  []TEIface
	Paths   map[string][]TEHop
	Tunnels []teTunConf
}

// teTunConf is one tunnel interface.
type teTunConf struct {
	Name    string
	ID      uint16
	Tail    netip.Addr
	Problem string // why it cannot come up; "" if it can
	TETunnel
}

// teForward is where the packets of a tunnel go, by the ifindex of its interface.
type teForward struct {
	Name string
	Tail netip.Addr
	Path lfibPath // without a valid NextHop the tunnel is down
}

const (
	labelOwnerTE    = "rsvp-te"
	teUnknownSpeed  = 1000 // Mb/s of a link that does not say
	teFloodInterval = time.Second
)

func newTE(labels *labelSpace, dp mplsDataplane) *TE {
	t := &TE{labels: labels, dp: dp, log: slog.With("proto", "te"), kicked: make(chan struct{}, 1), clients: map[string]func(bool){},
		views: map[string][]*teView{}, tunnels: map[string]*teTunnel{}, links: map[string]teLinkState{}, locals: map[netip.Addr]bool{},
		lfib: map[uint32]lfibEntry{}, failed: map[uint32]string{}, link: teKernelLink, clock: time.Now, own: teOwnAddrs,
		send: func(rsvpPacket) error { return nil }, changed: func() {}, devices: func(map[string]bool) {}}
	t.auto.Store(&[]teAuto{})
	t.fwd.Store(&map[int]teForward{})
	t.eng = newRSVPEngine((*teEnv)(t), rand.Float64)
	return t
}

func (t *TE) kick() {
	if t == nil {
		return
	}
	select {
	case t.kicked <- struct{}{}:
	default:
	}
}

// current returns the parameters in force, or nil while traffic engineering is off. A nil
// *TE (an IGP in a VRF, or in a test) has none.
func (t *TE) current() *teParams {
	if t == nil {
		return nil
	}
	return t.params.Load()
}

// attach registers an IGP; changed is called, without any lock held, when it has to
// advertise something else, or with spf when tunnels its routes may take changed.
func (t *TE) attach(proto string, changed func(spf bool)) {
	if t == nil {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	t.clients[proto] = changed
}

func (t *TE) detach(proto string) {
	if t == nil {
		return
	}
	t.mu.Lock()
	delete(t.clients, proto)
	delete(t.views, proto)
	t.mu.Unlock()
	t.kick()
}

// publish stores an IGP's topology.
func (t *TE) publish(proto string, vs []*teView) {
	if t == nil {
		return
	}
	t.mu.Lock()
	if len(vs) == 0 {
		delete(t.views, proto)
	} else {
		t.views[proto] = vs
	}
	t.topologyChanged()
	t.mu.Unlock()
	t.kick()
}

// topology lists the views in the order the path calculation tries them. Caller holds mu.
func (t *TE) topology() []*teView {
	var out []*teView
	for _, p := range []string{"ospf", "isis"} {
		out = append(out, t.views[p]...)
	}
	return out
}

// cspf tries every area. Caller holds mu.
func (t *TE) cspf(r teRequest) (*teView, []teStep, tePathCost, error) {
	var first error
	var cost tePathCost
	for _, v := range t.topology() {
		p, c, err := v.cspf(r)
		if err == nil {
			return v, p, c, nil
		}
		if first == nil || v.find(r.To) != "" {
			first, cost = err, c
		}
	}
	if first == nil {
		first = errTENoTopology
	}
	return nil, nil, cost, first
}

// configure sets the configuration (nil: none).
func (t *TE) configure(now time.Time, c *teConf) {
	t.mu.Lock()
	pathsNew := c != nil && t.conf != nil && !jsonEqual(c.Paths, t.conf.Paths)
	t.conf = c
	if c != nil {
		t.eng.conf = c.RSVP
	}
	t.polled = time.Time{}
	t.pollLinks(now)
	t.syncTunnels(now, pathsNew)
	t.untold = t.advertise(now, true) || t.untold
	t.mu.Unlock()
	t.kick()
}

// pollLinks reads the state of the interfaces. Caller holds mu.
func (t *TE) pollLinks(now time.Time) {
	if !t.polled.IsZero() && now.Sub(t.polled) < time.Second {
		return
	}
	t.polled = now
	links := map[string]teLinkState{}
	var ifs []rsvpIface
	clear(t.locals)
	if t.conf != nil {
		for _, i := range t.conf.Ifaces {
			if !i.Tunnels {
				continue
			}
			s := t.link(i.Name)
			links[i.Name] = s
			if !s.Prefix.IsValid() || !s.Prefix.Addr().Is4() || s.Prefix.IsSingleIP() {
				continue // unnumbered: an explicit route cannot name it
			}
			ifs = append(ifs, rsvpIface{Name: i.Name, Index: s.Index, Prefix: s.Prefix, Up: s.Up, Bytes: i.reservable(s), FlowMax: uint64(i.FlowMax) * 125, MTU: s.MTU})
		}
		for _, x := range t.conf.Tunnels {
			links[x.Name] = t.link(x.Name)
		}
		for _, a := range t.own() {
			t.locals[a] = true
		}
		t.locals[t.conf.Router] = true
		for _, a := range t.conf.RID {
			t.locals[a] = true
		}
	}
	if !maps.Equal(links, t.links) {
		t.links, t.booked = links, true
	}
	t.eng.SetIfaces(now, ifs)
}

// reservable is "ip rsvp bandwidth" in bytes per second.
func (i *TEIface) reservable(s teLinkState) uint64 {
	switch {
	case !i.RSVP:
		return 0
	case i.Kbps != 0:
		return uint64(i.Kbps) * 125
	}
	return teLinkBytes(s) / 4 * 3
}

func teLinkBytes(s teLinkState) uint64 {
	return uint64(cmp.Or(s.Mbps, teUnknownSpeed)) * 125000
}

// advertise renews what the IGPs advertise. Changes of bandwidth wait until a second has
// passed since the last ones. It reports whether something changed. Caller holds mu.
func (t *TE) advertise(now time.Time, force bool) bool {
	if !force && (!t.booked || now.Sub(t.paramAt) < teFloodInterval) {
		return false
	}
	t.booked = false
	var p *teParams
	if t.conf != nil {
		p = &teParams{RID: t.conf.RID, Links: map[string]teAttrs{}}
		for _, i := range t.conf.Ifaces {
			s, ok := t.links[i.Name]
			if !ok || !i.Tunnels {
				continue
			}
			a := teAttrs{Flags: i.Flags, Reservable: i.reservable(s), HasBW: true}
			a.Max = max(teLinkBytes(s), a.Reservable)
			if i.Weight != nil {
				a.Metric, a.HasMetric = *i.Weight, true
			}
			if e := t.eng.ifs[i.Name]; e != nil {
				a.Free = e.free()
			}
			p.Links[i.Name] = a
		}
	}
	old := t.params.Load()
	if old == nil && p == nil || old != nil && p != nil && maps.Equal(old.RID, p.RID) && maps.Equal(old.Links, p.Links) {
		return false
	}
	t.paramAt = now
	t.params.Store(p)
	return true
}

// linkEvent is called by the link monitor.
func (t *TE) linkEvent(index int, up bool) {
	if t == nil {
		return
	}
	t.mu.Lock()
	for n, l := range t.links {
		if l.Index == index && !up {
			t.eng.LinkDown(t.clock(), n)
		}
	}
	t.polled = time.Time{}
	t.mu.Unlock()
	t.step(t.clock())() // now: the RIB moves to backups next
}

// step does everything that is due, under the lock, and returns what must be done without.
func (t *TE) step(now time.Time) (work func()) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.pollLinks(now)
	t.eng.Tick(now)
	t.headTick(now)
	t.syncBackups(now) // te_frr.go
	adv := t.advertise(now, false) || t.untold
	t.untold = false
	routes, auto := t.publishForwarding()
	var tell []func(bool)
	if adv || auto {
		tell = slices.Collect(maps.Values(t.clients))
	}
	return func() {
		if routes {
			t.changed()
		}
		for _, f := range tell {
			f(auto)
		}
	}
}

// publishForwarding renews the snapshots of the RIB and of the IGPs. Caller holds mu.
func (t *TE) publishForwarding() (routes, auto bool) {
	fwd, as, up := map[int]teForward{}, []teAuto{}, map[string]bool{}
	for _, n := range slices.Sorted(maps.Keys(t.tunnels)) {
		x := t.tunnels[n]
		idx := t.links[n].Index
		if idx == 0 {
			continue
		}
		f := teForward{Name: n, Tail: x.conf.Tail}
		if x.cur != nil && !t.noPush.Load() {
			if p := t.eng.Forward(x.cur.lsp); p != nil {
				f.Path = *p
				up[n] = true
				if x.conf.Autoroute {
					v := x.cur.view
					as = append(as, teAuto{x.conf.Tail, idx, n, x.conf.ARMetric, v.Proto, v.Area, v.find(x.conf.Tail)})
				}
			}
		} else {
			up[n] = false
		}
		fwd[idx] = f
	}
	for idx, f := range *t.fwd.Load() { // of a tunnel that is gone: down until its routes are too
		if _, ok := fwd[idx]; !ok {
			fwd[idx] = teForward{Name: f.Name, Tail: f.Tail}
		}
	}
	if old := *t.fwd.Load(); !maps.EqualFunc(old, fwd, func(a, b teForward) bool {
		return a.Name == b.Name && a.Tail == b.Tail && a.Path.NextHop == b.Path.NextHop && a.Path.Ifindex == b.Path.Ifindex && slices.Equal(a.Path.Out, b.Path.Out)
	}) {
		t.fwd.Store(&fwd)
		routes = true
		t.devices(up)
	}
	if old := *t.auto.Load(); !jsonEqual(old, as) {
		t.auto.Store(&as)
		auto = true
	}
	return routes, auto
}

func (t *TE) Run(ctx context.Context) error {
	tick := time.NewTicker(200 * time.Millisecond)
	defer tick.Stop()
	for {
		t.step(t.clock())()
		select {
		case <-ctx.Done():
			return nil
		case <-t.kicked:
		case <-tick.C:
		}
	}
}

// Input is called by the socket.
func (t *TE) Input(ifname string, src netip.Addr, ttl uint8, data []byte) {
	t.mu.Lock()
	if t.conf != nil {
		t.eng.Input(t.clock(), ifname, src, ttl, data)
	}
	t.mu.Unlock()
	t.kick()
}

// shut ends everything when the unit stops: neighbors and IGPs are told.
func (t *TE) shut() {
	now := t.clock()
	t.mu.Lock()
	t.eng.Stop(now)
	t.mu.Unlock()
	t.configure(now, nil)
	t.step(now)()
	t.mu.Lock()
	tell := slices.Collect(maps.Values(t.clients))
	t.mu.Unlock()
	for _, f := range tell {
		f(true)
	}
}

// installed returns the entry of a label in the kernel's table.
func (t *TE) installed(label uint32) (lfibEntry, bool) {
	if t == nil {
		return lfibEntry{}, false
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	e, ok := t.lfib[label]
	return e, ok
}

// ---------------------------------------------------------------- the engine's environment

// teEnv is the TE manager as the RSVP engine sees it, always with mu held.
type teEnv TE

func (e *teEnv) Send(p rsvpPacket) {
	if err := e.send(p); err != nil {
		if e.sendErr != err.Error() {
			e.log.Warn("message not sent", "to", p.Dst, "if", p.Iface, "err", err)
		}
		e.sendErr = err.Error()
	}
}

func (e *teEnv) Local(a netip.Addr) bool { return e.locals[a] }

func (e *teEnv) Route(to netip.Addr, l *rsvpLSP) ([]teStep, error) {
	r := teRequest{To: to, Bytes: l.Rate, Setup: l.Attr.Setup}
	if l.Attr.HasAffinity {
		// "include any" of several flags is more than an affinity can say: all of them
		r.Affinity = TEAffinity{Value: l.Attr.InclAny | l.Attr.InclAll, Mask: l.Attr.InclAny | l.Attr.InclAll | l.Attr.ExclAny}
	}
	if l.Resv { // what it holds already
		r.Own = map[netip.Addr]uint64{e.eng.node(l.OutIface): l.Rate}
	}
	for _, h := range l.rroIn { // never back to where it came from
		if !h.IsLab {
			if r.Avoid == nil {
				r.Avoid = map[netip.Addr]bool{}
			}
			r.Avoid[h.Addr] = true
		}
	}
	_, p, _, err := (*TE)(e).cspf(r)
	return p, err
}

func (e *teEnv) AllocLabel() (uint32, bool) { return e.labels.Alloc(labelOwnerTE) }
func (e *teEnv) FreeLabel(l uint32)         { e.labels.Free(labelOwnerTE, l) }
func (e *teEnv) Booked()                    { e.booked = true }

func (e *teEnv) Program(label uint32, p *lfibPath) {
	if p == nil {
		if _, ok := e.lfib[label]; ok && e.dp != nil {
			if err := e.dp.Delete(label); err != nil {
				e.log.Warn("label delete", "label", label, "err", err)
			}
		}
		delete(e.lfib, label)
		delete(e.failed, label)
		return
	}
	x := lfibEntry{Label: label, Paths: []lfibPath{*p}, Proto: labelOwnerTE}
	if e.dp != nil {
		if err := e.dp.Replace(label, x.Paths); err != nil {
			if e.failed[label] != err.Error() {
				e.log.Warn("label not installed", "label", label, "err", err)
			}
			e.failed[label] = err.Error()
			return
		}
	}
	delete(e.failed, label)
	e.lfib[label] = x
}

func (e *teEnv) Event(l *rsvpLSP, ev rsvpEvent) { (*TE)(e).headEvent(l, ev) }
