package main

// The LAN guard's runtime: it puts the plan (languard_config.go) into the kernel
// program's maps, keeps the program attached to the ports, reads the DHCP and
// neighbor discovery messages the bindings are learned from (languard_bind.go), and
// collects counters and refused frames for show commands and the log.

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net"
	"net/http"
	"net/netip"
	"os"
	"slices"
	"strings"
	"sync"
	"time"
)

var guardStateFile = "/var/lib/bgprouter/lan-guard-bindings.json"

// guardKV is an entry of a map.
type guardKV struct{ Key, Val []byte }

// guardFDBKey is a learned MAC address of a bridge.
type guardFDBKey struct {
	Domain guardDomain
	MAC    [6]byte
}

// guardBackend is the kernel side (languard_linux.go); tests run the program in the
// interpreter instead.
type guardBackend interface {
	// Load creates the maps (once) and the program for the filters
	Load(filters []guardFilter) error
	// Index is the port's interface index, 0 when it does not exist
	Index(port string) int
	// Attach makes the program loaded last the one on a port; Attached tells whether
	// it (still) is there
	Attach(port string) error
	Attached(port string) bool
	Detach(port string)
	// Sweep removes programs of an earlier run from the ports not in keep
	Sweep(keep map[string]bool)
	Put(m int, key, val []byte) error
	Del(m int, key []byte) error
	Dump(m int) ([]guardKV, error)
	// Listen passes the DHCP and ND frames a port receives (own: the ones the bridge
	// device sends) to fn until closed
	Listen(port string, own bool, fn func(tagged bool, tci uint16, frame []byte)) (io.Closer, error)
	FDB() (map[guardFDBKey]string, error)
	Up(port string) bool
	Addrs(iface string) []netip.Addr
	Close()
}

type guardPortTag struct {
	port string
	tag  uint32
}

type guardOwn struct {
	domain guardDomain
	addr   netip.Addr
}

type guardStatKey struct {
	port   string
	domain guardDomain
	reason uint32
}

// guardSeen is one kind of refused frame, for "show first-hop-security violations".
type guardSeen struct {
	ev          guardEvent
	port        string
	frames      uint64
	first, last time.Time
	logged      time.Time
	unlogged    uint64
	monitor     bool
}

type guardSeenKey struct {
	port string
	ev   guardEvent
}

type lanGuard struct {
	mu sync.Mutex
	// private VLANs: the packet sockets see a trunk's frames before pvlan.go's program
	// gives them the tag of the primary VLAN; the guard's own program comes after it
	private map[int][2]int
	be      guardBackend
	open    func() (guardBackend, error)
	file    string
	now     func() time.Time
	// leases of the router's own DHCP server
	leases func() []DHCPLeaseStatus

	cfg       *Config // as given to configure
	conf      *LANGuardConfig
	plan      *guardPlan
	ctx       map[guardPortTag]*guardCtx
	byIface   map[string]guardDomain
	snooped   guardScope
	own       map[guardOwn]bool // the router's IPv6 addresses
	verifyOff bool
	index     map[string]int               // port -> ifindex, 0 while absent
	put       map[string]map[string][]byte // port -> context keys written
	rates     map[string][]byte
	socks     map[string]io.Closer
	filters   []guardFilter
	loaded    bool
	err       string

	binds   map[guardKey]*guardBinding
	dirty   bool
	saving  chan struct{}                           // closed when the running write of the file is done; nil without one
	write   func(string, []byte, os.FileMode) error // atomicWriteFile; the tests replace it
	pending map[guardXID]guardPending
	perPort map[string]int

	fdb   map[guardFDBKey]string
	fdbAt time.Time

	stats   map[guardStatKey]uint64 // as the kernel counts
	cleared map[guardStatKey]uint64
	seen    map[guardSeenKey]*guardSeen
	warned  map[string]time.Time
	budget  int // log lines left in this second

	ticks      int
	stop, done chan struct{}
}

func newLANGuard(open func() (guardBackend, error)) *lanGuard {
	g := &lanGuard{open: open, file: guardStateFile, now: time.Now, leases: func() []DHCPLeaseStatus { return nil }}
	g.reset()
	return g
}

func (g *lanGuard) reset() {
	g.cfg, g.conf, g.plan, g.be, g.loaded, g.filters, g.err = nil, nil, &guardPlan{}, nil, false, nil, ""
	g.ctx, g.byIface, g.snooped, g.own = map[guardPortTag]*guardCtx{}, map[string]guardDomain{}, guardScope{}, map[guardOwn]bool{}
	g.index, g.put, g.rates, g.socks = map[string]int{}, map[string]map[string][]byte{}, map[string][]byte{}, map[string]io.Closer{}
	g.binds, g.dirty, g.pending, g.perPort = map[guardKey]*guardBinding{}, false, map[guardXID]guardPending{}, map[string]int{}
	g.fdb, g.fdbAt = nil, time.Time{}
	g.stats, g.cleared, g.seen, g.warned = map[guardStatKey]uint64{}, map[guardStatKey]uint64{}, map[guardSeenKey]*guardSeen{}, map[string]time.Time{}
}

// warn logs a condition once a minute.
func (g *lanGuard) warn(key, msg string, args ...any) {
	if now := g.now(); now.Sub(g.warned[key]) >= time.Minute || g.warned[key].IsZero() {
		if len(g.warned) > 1000 {
			clear(g.warned)
		}
		g.warned[key] = now
		slog.Warn(msg, args...)
	}
}

// configure applies a configuration, changing only what differs: bindings, counters
// and the attached programs of the other ports stay.
func (g *lanGuard) configure(c *Config) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.configureLocked(c)
}

// reapply follows a change of a port's VLAN by port access control (dot1x_ports.go).
func (g *lanGuard) reapply() {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.cfg == nil || g.be == nil {
		return
	}
	if err := g.configureLocked(g.cfg); err != nil {
		slog.Warn("lan guard not enforced", "err", err)
	}
}

func (g *lanGuard) configureLocked(c *Config) error {
	g.cfg = c
	c = dot1xOverlay(c)
	g.private = planPVLAN(c).VLANs
	pl := planGuard(c)
	g.conf, g.plan = c.LANGuard, pl
	g.verifyOff = c.LANGuard != nil && c.LANGuard.NoVerifyMAC
	g.ctx, g.byIface, g.snooped = map[guardPortTag]*guardCtx{}, map[string]guardDomain{}, guardScope{}
	for i := range pl.Ctxs {
		x := &pl.Ctxs[i]
		for _, t := range x.Tags {
			g.ctx[guardPortTag{x.Port, t}] = x
		}
		g.byIface[x.Domain.iface()] = x.Domain
		if x.Flags&gfSnoop != 0 {
			g.snooped[x.Domain] = true
		}
	}
	if len(pl.Ctxs) == 0 {
		g.err = ""
		g.clearKernel()
		return nil
	}
	if g.be == nil {
		be, err := g.open()
		if err != nil {
			g.err = err.Error()
			return fmt.Errorf("lan guard: %w", err)
		}
		g.be = be
	}
	fresh := !g.loaded
	if fresh || !slices.EqualFunc(g.filters, pl.Filters, func(a, b guardFilter) bool {
		return a.List == b.List && slices.Equal(a.Entries, b.Entries)
	}) {
		if err := g.be.Load(pl.Filters); err != nil {
			g.err = err.Error()
			return fmt.Errorf("lan guard: %w", err)
		}
		g.loaded, g.filters = true, pl.Filters
		if fresh {
			g.restore()
			for _, b := range g.binds {
				g.index[b.Port] = g.be.Index(b.Port)
				g.putBinding(b)
			}
		} else {
			for p, idx := range g.index {
				if idx != 0 && g.put[p] != nil {
					if err := g.be.Attach(p); err != nil {
						g.err = err.Error()
						return fmt.Errorf("lan guard: %s: %w", p, err)
					}
				}
			}
		}
	}
	g.err = ""
	// static bindings; learned ones only where something still learns
	static := map[guardKey]bool{}
	for _, b := range pl.Static {
		static[b.guardKey] = true
		if _, ok := g.index[b.Port]; !ok {
			g.index[b.Port] = g.be.Index(b.Port)
		}
		g.bind(b)
	}
	learn6 := guardScope{}
	for i := range pl.Ctxs {
		if pl.Ctxs[i].Learn6 {
			learn6[pl.Ctxs[i].Domain] = true
		}
	}
	for k, b := range g.binds {
		v6 := k.Addr.Addr().Is6()
		if b.Source == guardSrcStatic && !static[k] || b.Source != guardSrcStatic && (v6 && !learn6[k.Domain] || !v6 && !g.snooped[k.Domain]) {
			g.unbind(k)
		}
	}
	err := g.sync(true)
	if fresh {
		keep := map[string]bool{}
		for p := range g.put {
			keep[p] = true
		}
		g.be.Sweep(keep)
	}
	return err
}

// sync brings ports, contexts, rates and sockets in step with the plan and with the
// interfaces that exist.
func (g *lanGuard) sync(full bool) error {
	if g.be == nil || !g.loaded {
		return nil
	}
	var errs []error
	enforced := map[string]bool{}
	for _, p := range g.plan.enforced() {
		enforced[p] = true
	}
	want := map[string]bool{}
	for p := range enforced {
		want[p] = true
	}
	for _, p := range slices.Concat(g.plan.Listen, g.plan.Bridges) {
		want[p] = true
	}
	for _, b := range g.binds {
		want[b.Port] = true
	}
	for p := range want {
		idx := g.be.Index(p)
		if old, known := g.index[p]; known && old == idx {
			continue
		}
		g.index[p] = idx
		// a recreated interface: its keys carry the old index
		g.dropPort(p)
		for _, b := range g.binds {
			if b.Port == p {
				g.putBinding(b)
			}
		}
	}
	for p := range g.index {
		if !want[p] {
			g.dropPort(p)
			delete(g.index, p)
		}
	}
	// contexts first, then the program: a port is never judged by half a plan
	ctxs := map[string]map[string][]byte{}
	for i := range g.plan.Ctxs {
		x := &g.plan.Ctxs[i]
		idx := g.index[x.Port]
		if x.Flags&^gfMonitor == 0 || idx == 0 {
			continue
		}
		if ctxs[x.Port] == nil {
			ctxs[x.Port] = map[string][]byte{}
		}
		for _, t := range x.Tags {
			ctxs[x.Port][string(guardCtxKey(idx, t))] = guardCtxVal(x)
		}
	}
	rates := map[string][]byte{}
	for _, r := range g.plan.Rates {
		if idx := g.index[r.Port]; idx != 0 && enforced[r.Port] {
			rates[string(guardCtxKey(idx, r.Kind))] = guardRateVal(r)
		}
	}
	for k, v := range rates {
		if old, ok := g.rates[k]; !ok || string(old) != string(v) {
			errs = append(errs, g.be.Put(gmRate, []byte(k), v))
		}
	}
	for k := range g.rates {
		if rates[k] == nil {
			_ = g.be.Del(gmRate, []byte(k))
		}
	}
	g.rates = rates
	for p, m := range ctxs {
		had := g.put[p]
		for k, v := range m {
			if string(had[k]) != string(v) {
				errs = append(errs, g.be.Put(gmCtx, []byte(k), v))
			}
		}
		for k := range had {
			if m[k] == nil {
				_ = g.be.Del(gmCtx, []byte(k))
			}
		}
		g.put[p] = m
		if had == nil || full && !g.be.Attached(p) {
			if err := g.be.Attach(p); err != nil {
				errs = append(errs, fmt.Errorf("%s: %w", p, err))
				g.put[p] = nil
				delete(g.put, p)
			}
		}
	}
	for p := range g.put {
		if ctxs[p] == nil {
			g.dropPort(p)
		}
	}
	// the sockets
	socks := map[string]bool{}
	open := func(p string, own bool) {
		socks[p] = true
		if g.socks[p] != nil || g.be.Index(p) == 0 {
			return
		}
		s, err := g.be.Listen(p, own, func(tagged bool, tci uint16, f []byte) { g.frame(p, tagged, tci, own, f) })
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", p, err))
			return
		}
		g.socks[p] = s
	}
	for _, p := range g.plan.Listen {
		open(p, false)
	}
	for _, b := range g.plan.Bridges {
		open(b, true)
	}
	for p, s := range g.socks {
		if !socks[p] {
			_ = s.Close()
			delete(g.socks, p)
		}
	}
	own := map[guardOwn]bool{}
	for i, d := range g.byIface {
		for _, a := range g.be.Addrs(i) {
			own[guardOwn{d, a.WithZone("")}] = true
		}
	}
	g.own = own
	err := errors.Join(errs...)
	if err != nil {
		g.err = err.Error()
		return fmt.Errorf("lan guard: %w", err)
	}
	g.err = ""
	return nil
}

// dropPort takes everything about a port out of the kernel but its bindings.
func (g *lanGuard) dropPort(p string) {
	if m := g.put[p]; m != nil {
		g.be.Detach(p)
		for k := range m {
			_ = g.be.Del(gmCtx, []byte(k))
		}
		delete(g.put, p)
	}
	if s := g.socks[p]; s != nil {
		_ = s.Close()
		delete(g.socks, p)
	}
}

func (g *lanGuard) clearKernel() {
	if g.be == nil {
		return
	}
	for p := range g.put {
		g.dropPort(p)
	}
	for p, s := range g.socks {
		_ = s.Close()
		delete(g.socks, p)
	}
	g.be.Close()
	g.be, g.loaded, g.filters = nil, false, nil
	g.index, g.rates = map[string]int{}, map[string][]byte{}
	clear(g.binds)
	clear(g.pending)
	clear(g.perPort)
}

func (g *lanGuard) portUp(p string) bool { return g.be != nil && g.index[p] != 0 && g.be.Up(p) }

// portOf looks a MAC address up in the bridge's table: a guarded, untrusted port.
func (g *lanGuard) portOf(d guardDomain, mac [6]byte) string {
	if g.be == nil {
		return ""
	}
	if now := g.now(); g.fdb == nil || now.Sub(g.fdbAt) > time.Second {
		f, err := g.be.FDB()
		if err != nil {
			g.warn("fdb", "lan guard: reading the MAC table failed", "err", err)
			f = map[guardFDBKey]string{}
		}
		g.fdb, g.fdbAt = f, now
	}
	p := g.fdb[guardFDBKey{d, mac}]
	for i := range g.plan.Ctxs {
		if x := &g.plan.Ctxs[i]; x.Port == p && x.Domain == d {
			return p
		}
	}
	return ""
}

// ---------------------------------------------------------------- the loop

func (g *lanGuard) start() {
	g.stop, g.done = make(chan struct{}), make(chan struct{})
	go func(stop, done chan struct{}) {
		defer close(done)
		t := time.NewTicker(time.Second)
		defer t.Stop()
		for {
			select {
			case <-stop:
				return
			case <-t.C:
				g.tick()
			}
		}
	}(g.stop, g.done)
}

// shutdown stops the guard. The saved bindings stay for the next start, which may be
// the rollback of the change that removed the guard; attached leaves the program on the
// ports as well (a restart of the router).
func (g *lanGuard) shutdown(attached bool) {
	if g.stop != nil {
		close(g.stop)
		<-g.done
		g.stop = nil
	}
	g.mu.Lock()
	saving := g.saving
	g.mu.Unlock()
	if saving != nil {
		<-saving // an older table must not replace the one written below
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.be != nil {
		g.dirty = true
		g.save()
		if attached {
			for _, s := range g.socks {
				_ = s.Close()
			}
			g.be.Close()
			g.be = nil
		} else {
			g.clearKernel()
		}
	}
	g.reset()
}

func (g *lanGuard) tick() {
	g.mu.Lock()
	seed, get := g.ticks%5 == 0, g.leases
	g.mu.Unlock()
	var leases []DHCPLeaseStatus
	if seed {
		leases = get() // takes the DHCP server's locks: not under ours
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.be == nil {
		return
	}
	now := g.now()
	g.budget = 10
	g.ticks++
	if err := g.sync(g.ticks%5 == 0); err != nil {
		g.warn("sync", "lan guard not fully in effect", "err", err)
	}
	g.expire(now)
	g.seedLeases(leases)
	g.collect(now)
	g.saveBehind()
}

// collect reads the counters and the refused frames.
func (g *lanGuard) collect(now time.Time) {
	names := map[int]string{}
	for p, i := range g.index {
		if i != 0 {
			names[i] = p
		}
	}
	if kvs, err := g.be.Dump(gmStats); err == nil {
		for _, kv := range kvs {
			e, ok := parseGuardEvent(kv.Key)
			p := names[e.Ifindex]
			if !ok || p == "" || len(kv.Val) != 8 {
				if ok {
					_ = g.be.Del(gmStats, kv.Key) // an interface that is gone
				}
				continue
			}
			g.stats[guardStatKey{p, e.Domain, e.Reason}] = binary.NativeEndian.Uint64(kv.Val)
		}
	}
	kvs, err := g.be.Dump(gmEvents)
	if err != nil {
		return
	}
	for _, kv := range kvs {
		_ = g.be.Del(gmEvents, kv.Key)
		e, ok := parseGuardEvent(kv.Key)
		p := names[e.Ifindex]
		if !ok || p == "" || len(kv.Val) != 8 {
			continue
		}
		n := binary.NativeEndian.Uint64(kv.Val)
		e.Ifindex = 0
		k := guardSeenKey{p, e}
		s := g.seen[k]
		if s == nil {
			if len(g.seen) >= 1000 {
				g.forgetOldest()
			}
			s = &guardSeen{ev: e, port: p, first: now}
			g.seen[k] = s
		}
		s.frames, s.last, s.unlogged = s.frames+n, now, s.unlogged+n
		s.monitor = false
		for i := range g.plan.Ctxs {
			if x := &g.plan.Ctxs[i]; x.Port == p && x.Domain == e.Domain {
				s.monitor = x.Flags&gfMonitor != 0
			}
		}
		if now.Sub(s.logged) >= time.Minute && g.budget > 0 {
			g.budget--
			msg := "lan guard: frame dropped"
			if s.monitor {
				msg = "lan guard: frame would be dropped (monitoring)"
			}
			slog.Warn(msg, "reason", guardReasonText[e.Reason], "interface", p, "domain", e.Domain,
				"mac", guardMACText(e.MAC), "address", guardAddrText(e.IP), "frames", s.unlogged)
			s.logged, s.unlogged = now, 0
		}
	}
}

func guardMACText(m [6]byte) string { return ciscoMAC(net.HardwareAddr(m[:]).String()) }

func guardAddrText(a netip.Addr) string {
	if !a.IsValid() {
		return "-"
	}
	return a.String()
}

func (g *lanGuard) forgetOldest() {
	var k guardSeenKey
	var at time.Time
	for x, s := range g.seen {
		if at.IsZero() || s.last.Before(at) {
			k, at = x, s.last
		}
	}
	delete(g.seen, k)
}

// ---------------------------------------------------------------- status

// LANGuardStatus is /api/lan-guard.
type LANGuardStatus struct {
	Configured bool              `json:"configured"`
	Error      string            `json:"error,omitempty"` // why it is not enforced
	Ports      []LANGuardPort    `json:"ports"`
	Bindings   []LANGuardBinding `json:"bindings"`
	Violations []LANGuardSeen    `json:"violations"`
	Config     *LANGuardConfig   `json:"config,omitempty"`
	File       string            `json:"bindings_file,omitempty"`
}

// LANGuardPort is one port in one VLAN or bridge group.
type LANGuardPort struct {
	Interface string            `json:"interface"`
	VLAN      int               `json:"vlan,omitempty"`
	Bridge    int               `json:"bridge,omitempty"`
	Active    bool              `json:"active"` // the program is on the port
	Monitor   bool              `json:"monitor,omitempty"`
	Guards    []string          `json:"guards,omitempty"`
	DHCPTrust bool              `json:"dhcp_trusted,omitempty"`
	Verify    string            `json:"verify_source,omitempty"`
	Inactive  string            `json:"verify_source_inactive,omitempty"`
	Counters  map[string]uint64 `json:"counters,omitempty"` // by reason
}

type LANGuardBinding struct {
	Address   string `json:"address"`
	MAC       string `json:"mac"`
	VLAN      int    `json:"vlan,omitempty"`
	Bridge    int    `json:"bridge,omitempty"`
	Interface string `json:"interface"`
	Source    string `json:"source"`
	Lease     int64  `json:"lease_seconds,omitempty"` // left; absent: infinite
}

type LANGuardSeen struct {
	Interface string `json:"interface"`
	VLAN      int    `json:"vlan,omitempty"`
	Bridge    int    `json:"bridge,omitempty"`
	Reason    string `json:"reason"`
	MAC       string `json:"mac"`
	Address   string `json:"address,omitempty"`
	Frames    uint64 `json:"frames"`
	Monitor   bool   `json:"monitor,omitempty"`
	First     string `json:"first"`
	Last      string `json:"last"`
}

// guardFlagNames are the guards of show commands.
var guardFlagNames = []struct {
	flag uint32
	name string
}{
	{gfSnoop, "dhcp-snooping"}, {gfARP, "arp-inspection"}, {gfSource, "verify-source"},
	{gfRA, "ra-guard"}, {gfDHCP6, "dhcpv6-guard"}, {gfND, "nd-inspection"}, {gfSource6, "ipv6-source-guard"},
}

func (g *lanGuard) status() LANGuardStatus {
	g.mu.Lock()
	defer g.mu.Unlock()
	st := LANGuardStatus{Configured: g.conf != nil, Error: g.err, Ports: []LANGuardPort{}, Bindings: []LANGuardBinding{}, Violations: []LANGuardSeen{}, Config: g.conf, File: g.file}
	for i := range g.plan.Ctxs {
		x := &g.plan.Ctxs[i]
		p := LANGuardPort{Interface: x.Port, Active: g.put[x.Port] != nil, Monitor: x.Flags&gfMonitor != 0, DHCPTrust: x.Trust4, Verify: x.Verify, Inactive: x.Inactive, Counters: map[string]uint64{}}
		p.VLAN, p.Bridge = x.Domain.split()
		for _, f := range guardFlagNames {
			if x.Flags&f.flag != 0 {
				p.Guards = append(p.Guards, f.name)
			}
		}
		for r, text := range guardReasonText {
			k := guardStatKey{x.Port, x.Domain, r}
			if n := g.stats[k] - min(g.cleared[k], g.stats[k]); n != 0 {
				p.Counters[text] = n
			}
		}
		st.Ports = append(st.Ports, p)
	}
	for _, b := range g.sorted() {
		if b.Offered {
			continue
		}
		e := LANGuardBinding{Address: b.text(), MAC: b.mac(), Interface: b.Port, Source: b.Source}
		e.VLAN, e.Bridge = b.Domain.split()
		if !b.Expiry.IsZero() {
			e.Lease = max(1, int64(b.Expiry.Sub(g.now())/time.Second))
		}
		st.Bindings = append(st.Bindings, e)
	}
	seen := slices.SortedFunc(maps.Values(g.seen), func(a, b *guardSeen) int { return b.last.Compare(a.last) })
	for _, s := range seen {
		v := LANGuardSeen{Interface: s.port, Reason: guardReasonText[s.ev.Reason], MAC: guardMACText(s.ev.MAC),
			Frames: s.frames, Monitor: s.monitor, First: s.first.UTC().Format(time.RFC3339), Last: s.last.UTC().Format(time.RFC3339)}
		v.VLAN, v.Bridge = s.ev.Domain.split()
		if s.ev.IP.IsValid() {
			v.Address = s.ev.IP.String()
		}
		st.Violations = append(st.Violations, v)
	}
	return st
}

// clear forgets learned bindings (family "4" or "6", one address, one interface; empty
// for all) or, with what "counters", the counters and refused frames.
func (g *lanGuard) clear(what, family, addr, iface string) (int, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	switch what {
	case "counters":
		g.cleared = maps.Clone(g.stats)
		clear(g.seen)
		return 0, nil
	case "bindings":
	default:
		return 0, fmt.Errorf("clear what: bindings or counters")
	}
	n := 0
	for k, b := range g.binds {
		if b.Source == guardSrcStatic || b.Offered || family != "" && (family == "6") != k.Addr.Addr().Is6() ||
			addr != "" && !strings.EqualFold(addr, b.text()) || iface != "" && iface != b.Port {
			continue
		}
		g.unbind(k)
		n++
	}
	if n == 0 && (addr != "" || iface != "") {
		return 0, fmt.Errorf("no learned binding matches")
	}
	return n, nil
}

var lanGuardRT = newLANGuard(openGuardBackend)

func (r *Router) lanGuardUnit() *unit {
	u := &unit{name: "lan-guard", class: classUpdate, deps: []string{"layer2"},
		spec: func(c *Config) any {
			if c.LANGuard == nil {
				return nil
			}
			return struct {
				G *LANGuardConfig
				P map[string]*L2Port
				V map[int][2]int
			}{c.LANGuard, guardL2Ports(c), planPVLAN(c).VLANs}
		},
		start: func(c *Config) error {
			lanGuardRT.mu.Lock()
			lanGuardRT.leases = func() []DHCPLeaseStatus {
				if d := r.dhcpServer(); d != nil {
					return d.Leases()
				}
				return nil
			}
			lanGuardRT.mu.Unlock()
			// a kernel that cannot enforce it must not stop the router: the error is
			// logged and shown by the show commands
			if err := lanGuardRT.configure(c); err != nil {
				slog.Warn("lan guard not enforced", "err", err)
			}
			lanGuardRT.start()
			r.onStop("lan-guard", func() { lanGuardRT.shutdown(restarting.Load()) })
			return nil
		}}
	u.update = func(_, c *Config) error {
		if err := lanGuardRT.configure(c); err != nil {
			slog.Warn("lan guard not enforced", "err", err)
		}
		return nil
	}
	return u
}

func registerLANGuardAPI(mux *apiMux) {
	mux.HandleFunc("GET /api/lan-guard", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(lanGuardRT.status())
	})
	mux.Handle("POST /api/lan-guard/clear", localOnly(func(w http.ResponseWriter, req *http.Request) {
		q := req.URL.Query()
		n, err := lanGuardRT.clear(q.Get("what"), q.Get("family"), q.Get("address"), q.Get("interface"))
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]int{"cleared": n})
	}))
}
