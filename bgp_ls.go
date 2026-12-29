package main

// BGP link state (RFC 9552): "distribute link-state" under the IGPs, the producer that
// turns their databases into routes, and what the BGP table does differently for the
// family. The wire format is in bgp_ls_msg.go, the translation of the databases in
// bgp_ls_db.go and the files it names.
//
// The producer looks at each database once a second. A change is advertised at once when
// the last one was longer ago than the throttle interval, and otherwise when the interval
// is over, so a flapping link costs one update per interval and not one per flap.
//
// Locks: the producer has its own (lsProducer.mu). It takes an IGP's lock only inside
// linkState, to copy, and BGP's only inside SetLocal and RemoveLocal, never both. Nothing
// calls the producer with either lock held.

import (
	"bytes"
	"context"
	"fmt"
	"log/slog"
	"maps"
	"net/netip"
	"slices"
	"strconv"
	"sync"
	"time"
)

const (
	lsThrottleDefault = 5 // seconds
	lsThrottleMax     = 3600
)

// LSDistribute is "distribute link-state [instance-id N] [throttle N]" of an IGP.
type LSDistribute struct {
	// InstanceID is the identifier in every NLRI: the same one on all routers that report
	// this IGP domain, another one for every other domain (section 5.2). A string in
	// JSON, whose numbers do not hold 64 bits everywhere.
	InstanceID uint64 `json:"instance_id,omitempty,string"`
	Throttle   int    `json:"throttle,omitempty"` // seconds between two updates; 0 means 5
}

func (d *LSDistribute) line() string {
	s := "distribute link-state"
	if d.InstanceID != 0 {
		s += " instance-id " + strconv.FormatUint(d.InstanceID, 10)
	}
	if d.Throttle != 0 {
		s += " throttle " + strconv.Itoa(d.Throttle)
	}
	return s
}

func (d *LSDistribute) throttle() time.Duration {
	if d.Throttle > 0 {
		return time.Duration(d.Throttle) * time.Second
	}
	return lsThrottleDefault * time.Second
}

// lsDistributeNode is the grammar of the line; the options come in any order.
func lsDistributeNode(at func(b *iosB) **LSDistribute) *cliNode {
	set := func(b *iosB, t []string) error {
		d := &LSDistribute{}
		for i := 2; i+1 < len(t); i += 2 {
			v, err := strconv.ParseUint(t[i+1], 10, 64)
			if err != nil {
				return fmt.Errorf("bad %s %q", t[i], t[i+1])
			}
			if t[i] == "instance-id" {
				d.InstanceID = v
			} else {
				d.Throttle = int(min(v, 1<<30))
			}
		}
		*at(b) = d
		return nil
	}
	id := param("<0-18446744073709551615>", "Identifier of this IGP domain, the same on every router that distributes it").set(set).key(2)
	th := param("<1-3600>", "Seconds (default 5)").set(set).key(2)
	idKW := kw("instance-id", "Set the identifier of the routes", id)
	thKW := kw("throttle", "Least time between two updates", th)
	id.children, th.children = []*cliNode{thKW}, []*cliNode{idKW}
	return kw("distribute", "Distribute routing information",
		kw("link-state", "Distribute the link-state database to BGP (RFC 9552)", idKW, thKW).set(set).key(2))
}

// validateLinkState checks the distribute lines of the resolved configuration.
func validateLinkState(c *Config) error {
	check := func(what string, d *LSDistribute) error {
		if d != nil && (d.Throttle < 0 || d.Throttle > lsThrottleMax) {
			return fmt.Errorf("%s: distribute link-state: throttle must be 1-%d seconds", what, lsThrottleMax)
		}
		return nil
	}
	if o := c.OSPF; o != nil {
		if err := check("ospf", o.LinkState); err != nil {
			return err
		}
	}
	if s := c.ISIS; s != nil {
		if err := check("isis", s.LinkState); err != nil {
			return err
		}
	}
	v6, v4 := c.ospf6In("", false), c.ospf6In("", true)
	for _, o := range []*OSPF6Config{v6, v4} {
		if o != nil {
			if err := check("ospfv3", o.LinkState); err != nil {
				return err
			}
		}
	}
	if v6 != nil && v4 != nil && v6.LinkState != nil && v4.LinkState != nil && v6.LinkState.InstanceID == v4.LinkState.InstanceID {
		return fmt.Errorf("ospfv3: distribute link-state: the IPv4 and the IPv6 address family are two instances and need different instance-ids")
	}
	return nil
}

var errLSVRF = fmt.Errorf("distribute link-state works in the default instance only")

// ---- the producer

// lsFeed is one database that is distributed.
type lsFeed struct {
	proto   uint8
	family  string // which OSPFv3 instance, when it matters
	conf    LSDistribute
	read    func() lsDB
	sent    map[nlri][]byte
	mark    uint64
	ran     bool
	at      time.Time // the last update
	waiting bool
	running bool
	entries int
	count   [lsSID + 1]int
	adv, wd uint64
}

func (f *lsFeed) key() string { return fmt.Sprint(f.proto, f.family) }

type lsProducer struct {
	mu    sync.Mutex
	bgp   *BGP
	as    uint32
	feeds []*lsFeed
	log   *slog.Logger
}

// lsSpec is the part of the configuration the producer depends on.
type lsSpec struct {
	AS    uint32
	Feeds map[string]LSDistribute
}

func linkStateSpec(c *Config) any {
	if c.BGP == nil {
		return nil
	}
	s := lsSpec{c.BGP.ASN, map[string]LSDistribute{}}
	add := func(name string, d *LSDistribute) {
		if d != nil {
			s.Feeds[name] = *d
		}
	}
	if c.OSPF != nil {
		add("ospf", c.OSPF.LinkState)
	}
	if c.ISIS != nil {
		add("isis", c.ISIS.LinkState)
	}
	if o := c.ospf6In("", false); o != nil {
		add("ospf6", o.LinkState)
	}
	if o := c.ospf6In("", true); o != nil {
		add(ospf6IPv4, o.LinkState)
	}
	if len(s.Feeds) == 0 {
		return nil
	}
	return s
}

// linkStateUnit runs the producer. It is resynchronised when BGP or an IGP it reads
// was restarted, so that it reads the ones that run now.
func (r *Router) linkStateUnit() *unit {
	set := func(c *Config) error {
		r.lsProd.configure(r, linkStateSpec(c).(lsSpec))
		return nil
	}
	return &unit{name: "bgp-link-state", class: classUpdate, deps: []string{"bgp", "ospf", "ospf6", ospf6IPv4, "isis"}, resync: true,
		spec: linkStateSpec,
		start: func(c *Config) error {
			r.onStop("bgp-link-state", r.lsProd.stop)
			r.launch("bgp-link-state", "bgp link state", r.lsProd.run)
			return set(c)
		},
		update: func(_, c *Config) error { return set(c) }}
}

// configure gives the producer the instances and settings of now. What a feed sent stays
// until its next run finds out what is different.
func (p *lsProducer) configure(r *Router, s lsSpec) {
	var feeds []*lsFeed
	add := func(name, family string, proto uint8, read func() lsDB) {
		if d, ok := s.Feeds[name]; ok {
			feeds = append(feeds, &lsFeed{proto: proto, family: family, conf: d, read: read})
		}
	}
	ospf, o6, o4, is := r.ospf, r.ospf6, r.ospf6v4, r.isis
	add("ospf", "", lsProtoOSPF, func() lsDB {
		if ospf == nil {
			return nil
		}
		return ospf.linkState()
	})
	for _, x := range []struct {
		name, family string
		o            *OSPF6
	}{{"ospf6", "ipv6", o6}, {ospf6IPv4, "ipv4", o4}} {
		add(x.name, x.family, lsProtoOSPF6, func() lsDB {
			if x.o == nil {
				return nil
			}
			return x.o.linkState()
		})
	}
	for level := 1; level <= 2; level++ {
		add("isis", "", uint8(lsProtoISIS1+level-1), func() lsDB {
			if is == nil {
				return nil
			}
			return is.linkState(level)
		})
	}
	p.set(r.bgp, s.AS, feeds)
}

func (p *lsProducer) set(b *BGP, as uint32, feeds []*lsFeed) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.log == nil {
		p.log = slog.Default().With("proto", "bgp-ls")
	}
	old := map[string]*lsFeed{}
	for _, f := range p.feeds {
		old[f.key()] = f
	}
	for _, f := range feeds {
		o := old[f.key()]
		if o == nil {
			continue
		}
		delete(old, f.key())
		f.adv, f.wd = o.adv, o.wd
		if b == p.bgp {
			f.sent, f.at, f.count, f.entries = o.sent, o.at, o.count, o.entries
			if f.conf.InstanceID != o.conf.InstanceID || as != p.as {
				f.at = time.Time{} // other NLRI: now, whatever the throttle says
			}
		}
	}
	if b == p.bgp {
		for _, f := range old { // no longer distributed
			p.withdraw(f)
		}
	}
	p.bgp, p.as, p.feeds = b, as, feeds
}

func (p *lsProducer) withdraw(f *lsFeed) {
	if p.bgp != nil {
		for _, n := range slices.SortedFunc(maps.Keys(f.sent), nlriCompare) {
			p.bgp.RemoveLocal(n)
		}
	}
	f.sent = nil
}

func nlriCompare(a, b nlri) int {
	switch {
	case nlriLess(a, b):
		return -1
	case nlriLess(b, a):
		return 1
	}
	return 0
}

// stop takes the routes back. During a graceful stop they stay: the neighbors keep them
// until this router is back.
func (p *lsProducer) stop() {
	p.mu.Lock()
	defer p.mu.Unlock()
	if !grExiting.Load() {
		for _, f := range p.feeds {
			p.withdraw(f)
		}
	}
	p.feeds, p.bgp = nil, nil
}

func (p *lsProducer) run(ctx context.Context) error {
	t := time.NewTicker(time.Second)
	defer t.Stop()
	for {
		p.tick(time.Now())
		select {
		case <-ctx.Done():
			return nil
		case <-t.C:
		}
	}
}

// tick brings the BGP table up to date with every database.
func (p *lsProducer) tick(now time.Time) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.bgp == nil {
		return
	}
	for _, f := range p.feeds {
		db := f.read()
		f.running = db != nil
		var mark uint64
		f.entries = 0
		if db != nil {
			mark, f.entries = db.mark(), db.size()
		}
		if f.ran && mark == f.mark {
			f.waiting = false
			continue
		}
		if f.waiting = !f.at.IsZero() && now.Sub(f.at) < f.conf.throttle() && now.After(f.at); f.waiting {
			continue
		}
		want := map[nlri][]byte{}
		if db != nil {
			want = db.objects(lsOrigin{Proto: f.proto, Instance: f.conf.InstanceID, AS: p.as})
		}
		adv, wd := p.publish(f, want)
		f.ran, f.mark = true, mark
		if adv+wd > 0 { // refreshes that change nothing do not count for the throttle
			f.at = now
			f.adv, f.wd = f.adv+uint64(adv), f.wd+uint64(wd)
			p.log.Debug("link state distributed", "protocol", lsProtoName(f.proto), "instance", f.conf.InstanceID, "advertised", adv, "withdrawn", wd, "routes", len(want))
		}
	}
}

func (p *lsProducer) publish(f *lsFeed, want map[nlri][]byte) (adv, wd int) {
	for _, n := range slices.SortedFunc(maps.Keys(f.sent), nlriCompare) {
		if _, ok := want[n]; !ok {
			p.bgp.RemoveLocal(n)
			wd++
		}
	}
	f.count = [lsSID + 1]int{}
	for _, n := range slices.SortedFunc(maps.Keys(want), nlriCompare) {
		typ, _ := lsKeyParts(n)
		f.count[typ]++
		if old, ok := f.sent[n]; ok && bytes.Equal(old, want[n]) {
			continue
		}
		p.bgp.SetLocal(n, &pathAttrs{Origin: originIGP, LinkState: want[n]}, nil)
		adv++
	}
	f.sent = want
	return adv, wd
}

// LSSource is the state of one "distribute link-state".
type LSSource struct {
	Protocol   string `json:"protocol"`
	InstanceID uint64 `json:"instance_id,string"`
	Throttle   int    `json:"throttle"` // seconds
	Running    bool   `json:"running"`
	Entries    int    `json:"database_entries"` // LSAs or LSPs
	Nodes      int    `json:"nodes"`
	Links      int    `json:"links"`
	Prefixes4  int    `json:"ipv4_prefixes"`
	Prefixes6  int    `json:"ipv6_prefixes"`
	SIDs       int    `json:"srv6_sids"`
	Advertised uint64 `json:"advertised"` // since the source was configured
	Withdrawn  uint64 `json:"withdrawn"`
	LastRun    string `json:"last_update,omitempty"` // how long ago
	Waiting    bool   `json:"waiting,omitempty"`     // a change waits for the throttle timer
}

func (p *lsProducer) status(now time.Time) []LSSource {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := []LSSource{}
	for _, f := range p.feeds {
		if f.proto <= lsProtoISIS2 && !f.running {
			continue // a level this router does not run
		}
		s := LSSource{Protocol: lsProtoName(f.proto), InstanceID: f.conf.InstanceID, Throttle: int(f.conf.throttle() / time.Second), Running: f.running, Entries: f.entries,
			Nodes: f.count[lsNode], Links: f.count[lsLink], Prefixes4: f.count[lsPrefix4], Prefixes6: f.count[lsPrefix6], SIDs: f.count[lsSID], Advertised: f.adv, Withdrawn: f.wd, Waiting: f.waiting}
		if f.family == "ipv4" {
			s.Protocol += " address-family ipv4"
		}
		if !f.at.IsZero() {
			s.LastRun = now.Sub(f.at).Round(time.Second).String() + " ago"
		}
		out = append(out, s)
	}
	return out
}

// ---- the BGP table

// lsReceived does the error handling of section 8.2.2 that needs the session: it counts
// and logs NLRI that were left out, and gives the family up for the rest of the session
// when its NLRI could not be taken apart. Caller holds mu.
func (b *BGP) lsReceived(s *session, u *bgpUpdateMsg) {
	var bad lsSkipped
	if r := u.MPReach; r != nil && r.skipped.n > 0 {
		bad = r.skipped
	}
	if r := u.MPUnreach; r != nil && r.skipped.n > 0 {
		bad.add(r.skipped.n, r.skipped.why)
	}
	if bad.n > 0 {
		s.peer.lsBad.Add(uint64(bad.n))
		if now := time.Now(); now.Sub(s.lsLog) >= time.Minute {
			s.lsLog = now
			b.log.Warn("malformed link-state nlri ignored, session kept", "peer", s.peer.name(), "reason", bad.why, "count", bad.n, "total", s.peer.lsBad.Load())
		}
	}
	if u.LSDisable && !s.lsOff {
		s.lsOff = true
		b.log.Warn("link-state nlri cannot be parsed: the address family is ignored until the session is reset", "peer", s.peer.name())
		type gone struct {
			n  nlri
			id uint32
		}
		var all []gone
		for n, d := range b.dests {
			if n.Fam != famLS {
				continue
			}
			for _, x := range d.paths {
				if x.src != nil && (x.src == s || x.staleOf(s)) {
					all = append(all, gone{n, x.rid})
				}
			}
		}
		for _, g := range all {
			b.withdrawPathID(s, g.n, g.id)
		}
		for k := range s.adjIn {
			if k.n.Fam == famLS {
				delete(s.adjIn, k)
			}
		}
		b.endOfRIB(s.peer, famLS) // nothing more is coming
		b.grEOR(s, famLS)
	}
	if !s.lsOff {
		return
	}
	if r := u.MPReach; r != nil && r.Fam == famLS {
		r.NLRI, r.IDs = nil, nil
	}
	if r := u.MPUnreach; r != nil && r.Fam == famLS {
		r.NLRI, r.IDs = nil, nil
		r.skipped.n = max(r.skipped.n, 1) // so that it is not taken for an End-of-RIB marker
	}
}

// lsNextHop is this router's address on the session. RFC 9552 section 5.5 leaves the
// choice to the session, whatever family the objects are about.
func (s *session) lsNextHop() (nh, ll netip.Addr) {
	a := s.localAddr.Unmap()
	if a.IsValid() && !a.IsLinkLocalUnicast() {
		return a.WithZone(""), netip.Addr{}
	}
	for _, x := range []netip.Addr{s.local6, s.local4} {
		if x.IsValid() {
			return x, netip.Addr{}
		}
	}
	return s.linkLocalOnly()
}

// lsShrink drops the link-state attribute of a route that is too large for a message: a
// consumer that gets the object without it knows that something was lost, which is better
// than losing the object (section 8.2.2).
func (b *BGP) lsShrink(s *session, n nlri, a *pathAttrs) {
	a.LinkState = nil
	s.peer.oversize.Add(1)
	if now := time.Now(); now.Sub(s.oversizeLog) >= time.Minute {
		s.oversizeLog = now
		b.log.Warn("link-state attribute not advertised: it does not fit in a BGP message", "peer", s.peer.name(), "nlri", n.String(), "total", s.peer.oversize.Load())
	}
}
