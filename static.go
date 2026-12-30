package main

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"
)

// ============================================================================
// Static routes. One manager per RIB (the default table and each VRF) owns the
// "static" candidate of every prefix that has static lines. For each prefix it
// takes the lines that can forward now:
//
//   - a line with "track N" only while track object N is up;
//   - a line with "bfd" only while its BFD session is up;
//   - a line naming an interface only while the device exists and is up (and is
//     in the "nexthop-vrf", if given); "permanent" ignores the link state;
//   - a line through a next hop only while that next hop resolves, in this
//     table, or in the "nexthop-vrf" table when one is named ("permanent" does
//     not wait for this table's resolution);
//   - a discard line (Null0, unreachable, prohibit) always.
//
// Among them the lowest distance wins; the lines with that distance become one
// route with a path each (ECMP, with weights). The others are floating backups:
// they take over when the better lines cannot forward. The RIB then compares the
// static route with the other protocols by distance.
//
// The manager runs again when its configuration changes, when a track object or
// BFD session it follows changes, when the RIB's selection changes (a next hop
// may have become reachable), and every two seconds for the links: the kernel
// drops a route through a link that goes down without telling for IPv4.
// ============================================================================

// staticDiscard maps the discard types to the keyword of the configuration.
var staticDiscard = map[string]string{"blackhole": "Null0", "unreachable": "unreachable", "prohibit": "prohibit"}

// check validates one static route on its own.
func (sr StaticRoute) check() error {
	p, err := netip.ParsePrefix(sr.Prefix)
	if err != nil {
		return fmt.Errorf("bad prefix %q", sr.Prefix)
	}
	if sr.Type != "" {
		if _, ok := staticDiscard[sr.Type]; !ok {
			return fmt.Errorf("type must be blackhole, unreachable or prohibit, not %q", sr.Type)
		}
		if sr.NextHop != "" || sr.Interface != "" || sr.NextHopVRF != "" || sr.BFD || sr.Weight != 0 {
			return fmt.Errorf("a %s route has no next hop, interface, nexthop-vrf, bfd or weight", staticDiscard[sr.Type])
		}
	} else if sr.NextHop != "" || sr.Interface == "" {
		nh, err := netip.ParseAddr(sr.NextHop)
		if err != nil || nh.Is4() != p.Addr().Is4() || nh.IsUnspecified() || nh.IsMulticast() || nh.Zone() != "" {
			return fmt.Errorf("bad next_hop %q", sr.NextHop)
		}
		if nh.IsLinkLocalUnicast() && sr.Interface == "" && sr.NextHopVRF != "" {
			return fmt.Errorf("a link-local next hop in another VRF needs an interface")
		}
		if sr.BFD && sr.BFDSource != "" {
			if sa, err := netip.ParseAddr(sr.BFDSource); err != nil || sa.Is4() != nh.Is4() {
				return fmt.Errorf("bad bfd_source %q", sr.BFDSource)
			}
		}
	}
	if sr.Interface != "" {
		if err := validIfname(sr.Interface); err != nil {
			return fmt.Errorf("interface: %w", err)
		}
		if strings.EqualFold(sr.Interface, "null0") {
			return fmt.Errorf("Null0 is a discard route: use type blackhole")
		}
		if sr.BFD {
			return fmt.Errorf("bfd needs a next hop without an interface")
		}
	}
	if sr.BFD && sr.BFDMultihop && sr.BFDSource == "" {
		return fmt.Errorf("a multihop BFD session needs bfd_source")
	}
	if sr.Distance < 0 || sr.Distance > 255 {
		return fmt.Errorf("distance must be 0-255")
	}
	if sr.Weight < 0 || sr.Weight > 255 {
		return fmt.Errorf("weight must be 1-255")
	}
	if sr.Track < 0 || sr.Track > 1000 {
		return fmt.Errorf("track must be 1-1000")
	}
	if sr.Permanent && (sr.Track != 0 || sr.BFD) {
		return fmt.Errorf("a permanent route cannot also follow a track object or BFD")
	}
	if len(sr.Name) > 64 || strings.ContainsAny(sr.Name, " \t\r\n") {
		return fmt.Errorf("name must be one word of at most 64 characters")
	}
	return nil
}

// validateStatic checks what static routes name elsewhere: VRFs and track objects.
// Next to an interface, nexthop-vrf only says which table that interface must be in. It
// may then name a VRF the configuration does not define (the operating system created it)
// or the route's own table: older releases loaded both, and refusing them stops the boot.
// "show ip static route" says when the interface is not there.
func validateStatic(c *Config) error {
	vrfs := map[string]bool{"default": true}
	for _, v := range c.VRFs {
		vrfs[v.Name] = true
	}
	tracks := map[int]bool{}
	for _, t := range c.Tracks {
		tracks[t.ID] = true
	}
	check := func(where, own string, routes []StaticRoute) error {
		for _, sr := range routes {
			if sr.NextHopVRF != "" && sr.Interface == "" {
				if !vrfs[sr.NextHopVRF] {
					return fmt.Errorf("%s %s: nexthop-vrf %s is not defined", where, sr.Prefix, sr.NextHopVRF)
				}
				if sr.NextHopVRF == own {
					return fmt.Errorf("%s %s: nexthop-vrf names the route's own table", where, sr.Prefix)
				}
			}
			if sr.Track != 0 && !tracks[sr.Track] {
				return fmt.Errorf("%s %s: track %d is not configured", where, sr.Prefix, sr.Track)
			}
		}
		return nil
	}
	if err := check("static route", "default", c.StaticRoutes); err != nil {
		return err
	}
	for _, v := range c.VRFs {
		if err := check("vrf "+v.Name+" static route", v.Name, v.StaticRoutes); err != nil {
			return err
		}
	}
	return nil
}

// leaksToVRF reports whether a route sends traffic into another VRF.
func leaksToVRF(routes []StaticRoute) bool {
	return slices.ContainsFunc(routes, func(sr StaticRoute) bool { return sr.NextHopVRF != "" && sr.NextHopVRF != "default" })
}

func (sr StaticRoute) distance() uint8 {
	if sr.Distance == 0 {
		return distStatic
	}
	return uint8(sr.Distance)
}

// linkLookup reports an interface's index, whether it is up, and its master device.
type linkLookup func(name string) (index int, up bool, master string)

func kernelLink(name string) (int, bool, string) {
	ifc, err := net.InterfaceByName(name)
	if err != nil {
		return 0, false, ""
	}
	return ifc.Index, ifc.Flags&net.FlagUp != 0, ifaceMaster(name)
}

// staticBFDKey identifies the BFD session of a line.
type staticBFDKey struct {
	nh, src  netip.Addr
	multihop bool
	profile  string
}

func (sr StaticRoute) bfdKey() staticBFDKey {
	nh, _ := netip.ParseAddr(sr.NextHop)
	src, _ := netip.ParseAddr(sr.BFDSource)
	return staticBFDKey{nh, src, sr.BFDMultihop, sr.BFDProfile}
}

// staticLinks is the static route manager of one RIB.
type staticLinks struct {
	mu       sync.Mutex
	mrib     *MainRIB
	vrf      string // "" for the default table
	routes   []StaticRoute
	lookup   linkLookup
	wrongVRF map[string]bool             // already logged
	inRIB    map[netip.Prefix]*Route     // what the manager gave the RIB
	lines    map[netip.Prefix][]lineView // for show: each line and whether it is used

	// what the lines follow; nil when not available
	tracker func() *Tracker
	bfd     func() *BFD
	ribOf   func(vrf string) *MainRIB
	extra   func() []StaticRoute // routes of other components, treated like lines (nat_outside.go)

	trackSubs map[int]func()
	bfdUp     map[staticBFDKey]bool
	bfdCancel map[staticBFDKey]func()

	kick chan struct{}
}

func newStaticLinks(m *MainRIB, lookup linkLookup) *staticLinks {
	return &staticLinks{mrib: m, lookup: lookup, wrongVRF: map[string]bool{}, inRIB: map[netip.Prefix]*Route{},
		lines: map[netip.Prefix][]lineView{}, trackSubs: map[int]func(){}, bfdUp: map[staticBFDKey]bool{},
		bfdCancel: map[staticBFDKey]func(){}, kick: make(chan struct{}, 1)}
}

// set replaces the configured routes; only the prefixes whose result changes are touched.
func (s *staticLinks) set(routes []StaticRoute) {
	s.mu.Lock()
	s.routes = slices.Clone(routes)
	// follow the track objects and BFD sessions the lines name, and no others
	tracks := map[int]bool{}
	bfds := map[staticBFDKey]bool{}
	for _, sr := range routes {
		if sr.Track != 0 {
			tracks[sr.Track] = true
		}
		if sr.BFD {
			bfds[sr.bfdKey()] = true
		}
	}
	var cancels []func()
	for id, c := range s.trackSubs {
		if !tracks[id] {
			cancels = append(cancels, c)
			delete(s.trackSubs, id)
		}
	}
	for k, c := range s.bfdCancel {
		if !bfds[k] {
			cancels = append(cancels, c)
			delete(s.bfdCancel, k)
			delete(s.bfdUp, k)
		}
	}
	var tr *Tracker
	if s.tracker != nil && len(tracks) > 0 {
		tr = s.tracker()
	}
	for id := range tracks {
		if s.trackSubs[id] == nil && tr != nil {
			s.trackSubs[id] = tr.Subscribe(id, s.who(id), func(bool) { s.poke() })
		}
	}
	var b *BFD
	if s.bfd != nil && len(bfds) > 0 {
		b = s.bfd()
	}
	var watch []staticBFDKey
	for k := range bfds {
		if s.bfdCancel[k] == nil && b != nil {
			watch = append(watch, k)
			s.bfdCancel[k] = func() {} // until Watch returns
		}
	}
	s.mu.Unlock()
	for _, c := range cancels {
		c()
	}
	for _, k := range watch {
		// in a VRF the session's socket is bound to the VRF device, so that its
		// packets are routed in the VRF's table
		cancel, up := b.watch(k.nh, k.src, s.vrf, k.multihop, k.profile, func(up bool) {
			s.mu.Lock()
			if _, ok := s.bfdCancel[k]; ok {
				s.bfdUp[k] = up
			}
			s.mu.Unlock()
			s.sync()
		})
		s.mu.Lock()
		_, still := s.bfdCancel[k]
		if still {
			s.bfdCancel[k] = cancel
			if _, told := s.bfdUp[k]; !told {
				s.bfdUp[k] = up
			}
		}
		s.mu.Unlock()
		if !still {
			cancel()
		}
	}
	s.sync()
	s.poke() // the follower may have other tables to watch now
}

func (s *staticLinks) who(track int) string {
	if s.vrf != "" {
		return fmt.Sprintf("static routes, vrf %s", s.vrf)
	}
	return "static routes"
}

// poke asks the follower to sync soon; for callbacks that must not block.
func (s *staticLinks) poke() {
	select {
	case s.kick <- struct{}{}:
	default:
	}
}

// crossTable lets one table at a time look into another and change its own routes.
// Two tables whose routes could each use the other's would otherwise both switch, see
// that they now lead back to themselves, and both switch back, for ever.
var crossTable sync.Mutex

// sync works out every prefix again and changes the RIB where the result differs.
func (s *staticLinks) sync() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.syncLocked()
}

// all is the configured lines and those of other components. s.mu is held.
func (s *staticLinks) all() []StaticRoute {
	if s.extra == nil {
		return s.routes
	}
	return slices.Concat(s.routes, s.extra())
}

func (s *staticLinks) syncLocked() {
	routes := s.all()
	if slices.ContainsFunc(routes, func(sr StaticRoute) bool { return sr.NextHopVRF != "" }) {
		crossTable.Lock()
		defer crossTable.Unlock()
	}
	byPrefix := map[netip.Prefix][]StaticRoute{}
	var order []netip.Prefix
	for _, sr := range routes {
		p := netip.MustParsePrefix(sr.Prefix).Masked()
		if byPrefix[p] == nil {
			order = append(order, p)
		}
		byPrefix[p] = append(byPrefix[p], sr)
	}
	for p := range s.inRIB {
		if byPrefix[p] == nil {
			s.mrib.Delete("static", p)
			delete(s.inRIB, p)
		}
	}
	s.lines = map[netip.Prefix][]lineView{}
	for _, p := range order {
		best := s.best(p, byPrefix[p])
		old := s.inRIB[p]
		switch {
		case best == nil && old != nil:
			s.mrib.Delete("static", p)
			delete(s.inRIB, p)
		case best != nil && !best.same(old):
			s.mrib.Set(best)
			s.inRIB[p] = best
		case best != nil && best.Ifindex != 0:
			s.mrib.Reassert(p)
		}
	}
}

// lineView is one configured line and what the manager made of it.
type lineView struct {
	Line   StaticRoute `json:"line"`
	Active bool        `json:"active"`         // one of the paths of the route given to the RIB
	Reason string      `json:"down,omitempty"` // why the line cannot forward now
}

// eligible returns the paths of one line that can forward now, whether they are
// on-link gateways, and otherwise why the line cannot forward.
func (s *staticLinks) eligible(p netip.Prefix, sr StaticRoute) (paths []PathNH, onlink bool, via []ribKey, why string) {
	if sr.Track != 0 {
		var tr *Tracker
		if s.tracker != nil {
			tr = s.tracker()
		}
		if !tr.Up(sr.Track) {
			return nil, false, nil, fmt.Sprintf("track %d is down", sr.Track)
		}
	}
	if sr.BFD && !s.bfdUp[sr.bfdKey()] {
		return nil, false, nil, "BFD session down"
	}
	if sr.Type != "" {
		return nil, false, nil, ""
	}
	nh, _ := netip.ParseAddr(sr.NextHop)
	w := uint8(sr.Weight)
	if sr.Interface != "" {
		idx, up, master := s.lookup(sr.Interface)
		if idx == 0 {
			return nil, false, nil, "interface " + sr.Interface + " does not exist"
		}
		if !up && !sr.Permanent {
			return nil, false, nil, "interface " + sr.Interface + " is down"
		}
		// the VRF device itself counts as in its VRF: a route out of it is looked up
		// again in that VRF's table
		if v := sr.NextHopVRF; v != "" && master != v && sr.Interface != v && !(v == "default" && master == "") {
			if key := p.String() + " " + sr.Interface; !s.wrongVRF[key] {
				s.wrongVRF[key] = true
				slog.Warn("static route not installed: the interface is not in the next-hop vrf",
					"prefix", p, "if", sr.Interface, "nexthop_vrf", v)
			}
			return nil, false, nil, "interface " + sr.Interface + " is not in vrf " + v
		}
		return []PathNH{{Addr: nh, Ifindex: idx, Weight: w}}, nh.IsValid(), nil, ""
	}
	if sr.NextHopVRF != "" {
		// the next hop is looked up in the other table: the route leaves through the
		// gateway and interface found there
		var other *MainRIB
		if s.ribOf != nil {
			other = s.ribOf(sr.NextHopVRF)
		}
		if other == nil {
			return nil, false, nil, "vrf " + sr.NextHopVRF + " is not running"
		}
		// never through this route itself, by way of a route there that leads back
		gws, via := other.Gateways(nh, ribKey{s.mrib.name, p})
		if len(gws) == 0 {
			return nil, false, nil, "next hop unreachable in vrf " + sr.NextHopVRF
		}
		for i := range gws {
			gws[i].Weight = w
		}
		return gws, true, via, ""
	}
	if !sr.Permanent && !nh.IsLinkLocalUnicast() {
		if !s.mrib.Usable(&Route{Prefix: p, Proto: "static", Distance: sr.distance(), NextHop: nh}) {
			return nil, false, nil, "next hop unreachable"
		}
	}
	return []PathNH{{Addr: nh, Weight: w}}, false, nil, ""
}

// best builds the route for p from its lines, or nil when none can forward. It
// records each line's state for show.
func (s *staticLinks) best(p netip.Prefix, lines []StaticRoute) *Route {
	var r *Route
	var paths []PathNH
	var used []int // lines making up r
	var via []ribKey
	allOnlink := true
	views := make([]lineView, len(lines))
	for i, sr := range lines {
		views[i].Line = sr
		ps, onlink, on, why := s.eligible(p, sr)
		if why != "" {
			views[i].Reason = why
			continue
		}
		d := sr.distance()
		switch {
		case r != nil && d > r.Distance:
			views[i].Reason = fmt.Sprintf("backup: distance %d", d)
			continue
		case r == nil || d < r.Distance:
			for _, j := range used {
				views[j].Reason = fmt.Sprintf("backup: distance %d", r.Distance)
			}
			r = &Route{Prefix: p, Proto: "static", Distance: d, Type: sr.Type, Tag: sr.Tag, Name: sr.Name}
			paths, used, via, allOnlink = nil, nil, nil, true
		case r.Type != "" || sr.Type != "":
			// at the same distance the first discard line, or the first lines that
			// forward, win
			views[i].Reason = "a line of the same distance comes first"
			continue
		}
		used = append(used, i)
		via = append(via, on...)
		if r.Tag == 0 {
			r.Tag = sr.Tag
		}
		if r.Name == "" {
			r.Name = sr.Name
		}
		for _, pa := range ps {
			if !onlink {
				allOnlink = false
			}
			if !slices.ContainsFunc(paths, func(x PathNH) bool { return x.Addr == pa.Addr && x.Ifindex == pa.Ifindex }) && len(paths) < 16 {
				paths = append(paths, pa)
			}
		}
	}
	for _, j := range used {
		views[j].Active = true
	}
	s.lines[p] = views
	if r == nil || r.Type != "" {
		return r
	}
	if len(paths) == 0 {
		return nil
	}
	r.NextHop, r.Ifindex, r.Labels, r.Weight, r.via = paths[0].Addr, paths[0].Ifindex, paths[0].Labels, paths[0].Weight, via
	if len(paths) > 1 {
		r.Alt = paths[1:]
	} else {
		r.Weight = 0 // a weight means nothing on a single path
	}
	r.Onlink = allOnlink && slices.ContainsFunc(paths, func(x PathNH) bool { return x.Addr.IsValid() })
	return r
}

// forget makes the manager program p again on its next sync.
func (s *staticLinks) forget(p netip.Prefix) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.inRIB, p)
}

// status returns every configured line with its state, sorted by prefix.
func (s *staticLinks) status() []lineView {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []lineView
	for _, sr := range s.all() {
		p := netip.MustParsePrefix(sr.Prefix).Masked()
		for _, v := range s.lines[p] {
			if v.Line == sr {
				out = append(out, v)
				break
			}
		}
	}
	return out
}

// watchTables follows the tables the "nexthop-vrf" lines look into, so that a change
// there is taken up at once: subs is brought in line with the lines and the tables
// that exist now.
func (s *staticLinks) watchTables(subs map[*MainRIB]func()) {
	want := map[*MainRIB]bool{}
	s.mu.Lock()
	for _, sr := range s.all() {
		if sr.NextHopVRF != "" && sr.Interface == "" && s.ribOf != nil {
			if m := s.ribOf(sr.NextHopVRF); m != nil {
				want[m] = true
			}
		}
	}
	s.mu.Unlock()
	for m, stop := range subs {
		if !want[m] {
			stop()
			delete(subs, m)
		}
	}
	for m := range want {
		if subs[m] != nil {
			continue
		}
		ch, quit := m.Subscribe(), make(chan struct{})
		go func() {
			for {
				select {
				case <-quit:
					return
				case <-ch:
					s.poke()
				}
			}
		}()
		subs[m] = func() { close(quit); m.Unsubscribe(ch) }
	}
}

// follow keeps the routes in step with their links, track objects, BFD sessions
// and next hops; the returned function stops it and removes the routes.
func (s *staticLinks) follow(ctx context.Context) (stop func()) {
	ctx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	ribChanged := s.mrib.Subscribe()
	go func() {
		defer close(done)
		tables := map[*MainRIB]func(){}
		defer func() {
			for _, stop := range tables {
				stop()
			}
		}()
		t := time.NewTicker(2 * time.Second)
		defer t.Stop()
		for {
			s.watchTables(tables) // before the sync, which then sees every earlier change
			s.sync()
			select {
			case <-ctx.Done():
				return
			case <-t.C:
			case <-s.kick:
			case <-ribChanged:
			}
		}
	}()
	return func() {
		cancel()
		<-done
		s.mrib.Unsubscribe(ribChanged)
		s.mu.Lock()
		s.extra = nil
		s.mu.Unlock()
		s.set(nil)
	}
}

// startStaticRoutes installs routes into m and returns a function that stops
// following them and removes them; call it before closing m.
func startStaticRoutes(ctx context.Context, m *MainRIB, routes []StaticRoute, lookup linkLookup) func() {
	s := newStaticLinks(m, lookup)
	s.set(routes)
	return s.follow(ctx)
}

// vrfStaticBFD reports whether a static route in a VRF follows a BFD session.
func vrfStaticBFD(c *Config) bool {
	for _, v := range c.VRFs {
		for _, sr := range v.StaticRoutes {
			if sr.BFD {
				return true
			}
		}
	}
	return false
}

// vrfStaticBFD gives a VRF's static route manager the BFD engine. Its sessions
// send from sockets bound to the VRF device; the engine's one listener is in no VRF,
// so it needs udp_l3mdev_accept to receive the answers (bfd_vrf.go, l3mdev.go).
func (r *Router) vrfStaticBFD(s *staticLinks, c *Config) {
	s.bfd = func() *BFD { r.ensureBFD(c); return r.bfd }
}
