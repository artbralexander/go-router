package main

// The multi-WAN runtime: one goroutine evaluates the uplinks every second and
// at once when a track object or a DHCP lease changes, and brings the kernel
// (nftables table, ip rules, per-uplink tables) and the routing table in line.

import (
	"context"
	"fmt"
	"log/slog"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"time"
)

// mwanBackend is the kernel; the fake in mwan_test.go records the calls.
type mwanBackend interface {
	Load(script string) error
	DeleteTable() error
	Rules() ([]mwanRule, error) // the rules in mwan's priority range
	AddRule(r mwanRule) error
	DelRule(r mwanRule) error
	SetRoute(v6 bool, table uint32, gw netip.Addr, dev string) error
	FlushTable(v6 bool, table uint32) error
	Link(dev string) (index int, up bool, addr4 netip.Addr)
	RAGateway(dev string) netip.Addr
	FlushConns(mark uint32, addr netip.Addr) (int, error)
}

// MWANUplinkStatus is one uplink as "show wan uplinks" reports it.
type MWANUplinkStatus struct {
	Name        string    `json:"name"`
	Description string    `json:"description,omitempty"`
	Interface   string    `json:"interface"`
	State       string    `json:"state"` // active, standby, down, shutdown
	Reason      string    `json:"reason,omitempty"`
	Gateway     string    `json:"gateway,omitempty"`
	Gateway6    string    `json:"gateway6,omitempty"`
	Address     string    `json:"address,omitempty"`
	Track       int       `json:"track,omitempty"`
	TrackUp     bool      `json:"track_up,omitempty"`
	Weight      int       `json:"weight"`
	Metric      int       `json:"metric"`
	Share4      float64   `json:"share_ipv4"` // percent of new IPv4 connections
	Share6      float64   `json:"share_ipv6"`
	Mark        string    `json:"mark"`
	Table       uint32    `json:"table"`
	Flush       bool      `json:"flush_connections"`
	LastChange  time.Time `json:"last_change"`
	Changes     int       `json:"changes"`
	Flushed     int       `json:"connections_flushed,omitempty"`
	NewConns    uint64    `json:"new_connections,omitempty"`
	Prefix6     string    `json:"delegated_prefix,omitempty"`  // DHCPv6-PD through this uplink
	Deprecated  bool      `json:"prefix_deprecated,omitempty"` // its LAN prefixes are advertised deprecated
}

// MWANStatus is the whole of /api/multi-wan.
type MWANStatus struct {
	Configured bool               `json:"configured"`
	VRF        string             `json:"vrf,omitempty"`
	Hash       string             `json:"hash"`
	Uplinks    []MWANUplinkStatus `json:"uplinks"`
	Error      string             `json:"error,omitempty"`
}

type mwanHist struct {
	healthy bool
	reason  string
	since   time.Time
	changes int
	flushed int
	seen    bool
}

type mwanManager struct {
	be      mwanBackend
	trackUp func(int) bool
	sub     func(id int, cb func(bool)) func()
	// watch follows link state changes (watchLinks): a link that comes back gets its
	// table routes at once, not at the next tick, or the uplink's own probe, sent
	// in between, leaves on-link, fails, and takes the uplink down again
	watch   func(func(name string, up bool)) func()
	unwatch func()
	tick    time.Duration                 // between evaluations; 0 is a second
	dhcpGW  func(iface string) netip.Addr // the gateway of the interface's DHCP lease
	rib     func(vrf string) *MainRIB
	counter func() map[int]uint64 // new connections per uplink (nft counters)
	// prefix delegation per uplink (mwan_pd.go): the prefix delegated through an
	// interface, and who deprecates the LAN prefixes of uplinks that are down
	pdPrefix func(iface string) netip.Prefix
	onPDDown func(down map[string]bool)
	pdDown   map[string]bool

	kick chan struct{}

	mu      sync.Mutex
	cfg     *MultiWANConfig
	vrf     string
	main    uint32
	exclude []string
	ups     []mwanUp
	hist    map[string]*mwanHist
	script  string
	routes  map[mwanRouteKey]mwanRouteVal
	lost    atomic.Bool // the kernel may have dropped routes: write them again
	passes  int         // evaluations, for the periodic rewrite of the tables
	def     [2]*Route
	cancels []func()
	err     string
	ctx     context.Context
	stopFn  context.CancelFunc
	done    chan struct{}
}

type mwanRouteKey struct {
	v6    bool
	table uint32
}

type mwanRouteVal struct {
	gw  netip.Addr
	dev string
}

func newMWANManager(be mwanBackend) *mwanManager {
	return &mwanManager{be: be, kick: make(chan struct{}, 1), hist: map[string]*mwanHist{}, routes: map[mwanRouteKey]mwanRouteVal{}}
}

// configure takes a new configuration (start or update) and evaluates it.
func (m *mwanManager) configure(ctx context.Context, c *Config) error {
	m.mu.Lock()
	first := m.done == nil
	m.cfg = c.MultiWAN
	m.vrf = c.mwanVRF()
	m.main = pbrVRFTable(c, m.vrf)
	// new connections from interfaces of other VRFs are not balanced
	m.exclude = mwanExclude(c)
	for _, cancel := range m.cancels {
		cancel()
	}
	m.cancels = nil
	if m.sub != nil {
		for _, u := range m.cfg.Uplinks {
			if u.Track != 0 {
				m.cancels = append(m.cancels, m.sub(u.Track, func(bool) { m.poke() }))
			}
		}
	}
	if first {
		m.ctx, m.stopFn = context.WithCancel(ctx)
		m.done = make(chan struct{})
		if m.watch != nil {
			m.unwatch = m.watch(func(string, bool) { m.poke() })
		}
	}
	m.mu.Unlock()
	m.evaluate()
	if first {
		go m.loop()
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.err != "" {
		return fmt.Errorf("multi-wan: %s", m.err)
	}
	return nil
}

func (m *mwanManager) poke() {
	select {
	case m.kick <- struct{}{}:
	default:
	}
}

func (m *mwanManager) loop() {
	defer close(m.done)
	every := m.tick
	if every == 0 {
		every = time.Second
	}
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-m.ctx.Done():
			return
		case <-t.C:
		case <-m.kick:
		}
		m.evaluate()
	}
}

// stop takes everything back.
func (m *mwanManager) stop() {
	m.mu.Lock()
	for _, cancel := range m.cancels {
		cancel()
	}
	m.cancels = nil
	if m.unwatch != nil {
		m.unwatch()
		m.unwatch = nil
	}
	stop, done := m.stopFn, m.done
	m.mu.Unlock()
	if stop != nil {
		stop()
		<-done
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.be.DeleteTable(); err != nil {
		slog.Warn("multi-wan: remove nftables table", "err", err)
	}
	if rules, err := m.be.Rules(); err == nil {
		for _, r := range rules {
			_ = m.be.DelRule(r)
		}
	}
	for k := range m.routes {
		_ = m.be.FlushTable(k.v6, k.table)
	}
	m.routes = map[mwanRouteKey]mwanRouteVal{}
	if rib := m.ribOf(); rib != nil {
		rib.Delete("wan", netip.MustParsePrefix("0.0.0.0/0"))
		rib.Delete("wan", netip.MustParsePrefix("::/0"))
	}
	m.def = [2]*Route{}
	m.script = ""
}

func (m *mwanManager) ribOf() *MainRIB {
	if m.rib == nil {
		return nil
	}
	return m.rib(m.vrf)
}

// observe builds the uplinks' runtime state.
func (m *mwanManager) observe(cfg *MultiWANConfig) []mwanUp {
	var ups []mwanUp
	for i, u := range cfg.numbered() {
		s := mwanUp{WANUplink: u, N: i + 1}
		idx, up, addr := m.be.Link(u.Interface)
		s.Ifindex, s.Addr4, s.LinkUp = idx, addr, up
		if m.pdPrefix != nil {
			s.PD6 = m.pdPrefix(u.Interface)
		}
		switch u.NextHop {
		case "interface":
			s.Dev4 = idx != 0
		case "dhcp":
			if m.dhcpGW != nil {
				s.GW4 = m.dhcpGW(u.Interface)
			}
		case "":
		default:
			s.GW4 = netip.MustParseAddr(u.NextHop)
		}
		switch u.NextHop6 {
		case "interface":
			s.Dev6 = idx != 0
		case "autoconfig":
			s.GW6 = m.be.RAGateway(u.Interface)
		case "":
		default:
			s.GW6 = netip.MustParseAddr(u.NextHop6)
		}
		reason := ""
		switch {
		case u.Shutdown:
			reason = "shutdown"
		case idx == 0:
			reason = "interface missing"
		case !up:
			reason = "link down"
		case !s.has4() && !s.has6():
			reason = "no gateway"
			if u.NextHop == "dhcp" {
				reason = "no DHCP lease"
			}
		case u.Track != 0 && m.trackUp != nil && !m.trackUp(u.Track):
			reason = fmt.Sprintf("track %d down", u.Track)
		}
		s.Healthy = reason == ""
		h := m.hist[u.Name]
		if h == nil {
			h = &mwanHist{since: time.Now()}
			m.hist[u.Name] = h
		}
		h.reason = reason
		ups = append(ups, s)
	}
	return ups
}

// evaluate brings everything in line with the uplinks' state.
func (m *mwanManager) evaluate() {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.cfg == nil {
		return
	}
	ups := m.observe(m.cfg)
	var errs []string
	// transitions: log, and flush the connections of an uplink that went down
	now := time.Now()
	for _, u := range ups {
		h := m.hist[u.Name]
		if h.seen && h.healthy == u.Healthy {
			continue
		}
		was := h.healthy
		first := !h.seen
		h.seen, h.healthy, h.since = true, u.Healthy, now
		if first {
			slog.Info("multi-wan uplink", "uplink", u.Name, "interface", u.Interface, "healthy", u.Healthy, "reason", h.reason)
			continue
		}
		h.changes++
		if u.Healthy {
			slog.Info("multi-wan uplink up", "uplink", u.Name, "interface", u.Interface)
		} else {
			slog.Warn("multi-wan uplink down", "uplink", u.Name, "interface", u.Interface, "reason", h.reason)
		}
		if was && !u.Healthy && u.Flush {
			n, err := m.be.FlushConns(u.mark(), u.Addr4)
			h.flushed += n
			slog.Info("multi-wan: connections of a failed uplink flushed", "uplink", u.Name, "connections", n, "err", err)
		}
	}
	m.ups = ups

	// the tables: a default route per uplink and family while a gateway is
	// known and the link is up. The kernel deletes routes through a link that
	// goes down or loses its address without telling, so they are written again
	// when the link returns, and now and then in any case.
	m.passes++
	force := m.lost.Swap(false) || m.passes%mwanRewrite == 0
	want := map[mwanRouteKey]mwanRouteVal{}
	for _, u := range ups {
		if u.Ifindex == 0 || !u.LinkUp {
			continue
		}
		if u.has4() {
			want[mwanRouteKey{false, u.table()}] = mwanRouteVal{gw: u.GW4, dev: u.Interface}
		}
		if u.has6() {
			want[mwanRouteKey{true, u.table()}] = mwanRouteVal{gw: u.GW6, dev: u.Interface}
		}
	}
	for k, v := range want {
		if old, ok := m.routes[k]; ok && old == v && !force {
			continue
		}
		if err := m.be.SetRoute(k.v6, k.table, v.gw, v.dev); err != nil {
			errs = append(errs, err.Error())
			delete(m.routes, k)
			continue
		}
		m.routes[k] = v
	}
	for k := range m.routes {
		if _, ok := want[k]; !ok {
			if err := m.be.FlushTable(k.v6, k.table); err != nil {
				errs = append(errs, err.Error())
			}
			delete(m.routes, k)
		}
	}

	// the rules
	if have, err := m.be.Rules(); err != nil {
		errs = append(errs, err.Error())
	} else {
		wantRules := mwanRules(ups, m.main)
		for _, r := range have {
			if !slices.Contains(wantRules, r) {
				if err := m.be.DelRule(r); err != nil {
					errs = append(errs, err.Error())
				}
			}
		}
		for _, r := range wantRules {
			if !slices.Contains(have, r) {
				if err := m.be.AddRule(r); err != nil {
					errs = append(errs, err.Error())
				}
			}
		}
	}

	m.pdDeprecate(ups) // mwan_pd.go

	// the marking table, replaced only when it changes (its counters keep counting)
	if s := mwanScript(ups, m.cfg.Hash, m.exclude); s != m.script {
		if err := m.be.Load(s); err != nil {
			errs = append(errs, err.Error())
		} else {
			m.script = s
		}
	}

	// the routing table's default routes
	if rib := m.ribOf(); rib != nil {
		for i, p := range []string{"0.0.0.0/0", "::/0"} {
			r := mwanDefault(ups, i == 1, m.cfg.distance())
			switch {
			case r == nil && m.def[i] != nil:
				rib.Delete("wan", netip.MustParsePrefix(p))
			case r != nil && (m.def[i] == nil || !r.same(m.def[i])):
				rib.Set(r)
			}
			m.def[i] = r
		}
	}
	m.err = ""
	if len(errs) > 0 {
		m.err = errs[0]
		slog.Warn("multi-wan: kernel update", "err", errs[0], "more", len(errs)-1)
	}
}

// status reports the uplinks.
func (m *mwanManager) status() MWANStatus {
	if m == nil {
		return MWANStatus{Uplinks: []MWANUplinkStatus{}}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	st := MWANStatus{Configured: m.cfg != nil, VRF: m.vrf, Hash: "per-connection", Uplinks: []MWANUplinkStatus{}, Error: m.err}
	if m.cfg == nil {
		return st
	}
	if m.cfg.Hash == "source" {
		st.Hash = "source-address"
	}
	var counts map[int]uint64
	if m.counter != nil {
		counts = m.counter()
	}
	share := func(v6 bool) map[int]float64 {
		act := mwanActive(m.ups, v6)
		total := 0
		for _, u := range act {
			total += u.weight()
		}
		out := map[int]float64{}
		for _, u := range act {
			out[u.N] = float64(u.weight()) * 100 / float64(total)
		}
		return out
	}
	s4, s6 := share(false), share(true)
	for _, u := range m.ups {
		h := m.hist[u.Name]
		s := MWANUplinkStatus{Name: u.Name, Description: u.Description, Interface: u.Interface, Reason: h.reason,
			Track: u.Track, Weight: u.weight(), Metric: u.metric(), Share4: s4[u.N], Share6: s6[u.N],
			Mark: fmt.Sprintf("%#x/%#x", u.mark(), mwanMarkMask), Table: u.table(), Flush: u.Flush,
			LastChange: h.since, Changes: h.changes, Flushed: h.flushed, NewConns: counts[u.N]}
		if u.PD6.IsValid() {
			s.Prefix6, s.Deprecated = u.PD6.String(), m.pdDown[u.Interface]
		}
		if u.Track != 0 && m.trackUp != nil {
			s.TrackUp = m.trackUp(u.Track)
		}
		switch {
		case u.GW4.IsValid():
			s.Gateway = u.GW4.String()
		case u.Dev4:
			s.Gateway = "point-to-point"
		}
		switch {
		case u.GW6.IsValid():
			s.Gateway6 = u.GW6.String()
		case u.Dev6:
			s.Gateway6 = "point-to-point"
		}
		if u.Addr4.IsValid() {
			s.Address = u.Addr4.String()
		}
		switch {
		case u.Shutdown:
			s.State = "shutdown"
		case !u.Healthy:
			s.State = "down"
		case s4[u.N] > 0 || s6[u.N] > 0:
			s.State = "active"
		default:
			s.State = "standby"
		}
		st.Uplinks = append(st.Uplinks, s)
	}
	return st
}
