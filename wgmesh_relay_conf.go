package main

// "relay" in the "wireguard mesh" block of an anchor, and the unit that runs the relay
// (wgmesh_relay.go). It needs nothing of a router but the mesh: no VRF and no other service.
// The worker of the mesh says who may use it (relayPass in wgmesh_nat_mesh.go).

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"reflect"
	"sync"
	"syscall"
	"time"
)

// WGRelayConf is "relay" and the lines that begin with it. Zeros are the defaults.
// Only "relay" itself turns the relay on: the other lines are kept for when it is there.
type WGRelayConf struct {
	Enabled        bool `json:"enabled,omitempty"`
	RendezvousOnly bool `json:"rendezvous_only,omitempty"` // helps to punch, forwards nothing
	Port           int  `json:"port,omitempty"`            // the first one, default 52000
	Count          int  `json:"count,omitempty"`           // of ports, default 64
	TotalKbps      int  `json:"total_kbps,omitempty"`
	SiteKbps       int  `json:"site_kbps,omitempty"`
	PairKbps       int  `json:"pair_kbps,omitempty"`
	MaxPairs       int  `json:"maximum_pairs,omitempty"`
	MaxSitePairs   int  `json:"maximum_site_pairs,omitempty"`
}

func (m *WGMeshConfig) relay() *WGRelayConf {
	if m.Relay == nil {
		m.Relay = &WGRelayConf{}
	}
	return m.Relay
}

func (r *WGRelayConf) ports() (first, count int) {
	first, count = defaultRelayPort, defaultRelayPorts
	if r.Port != 0 {
		first = r.Port
	}
	if r.Count != 0 {
		count = r.Count
	}
	return first, count
}

// limits are the defaults, and what is configured in their place. The packet limits follow
// from the rates, for packets of 625 octets on average.
func (r *WGRelayConf) limits() mnLimits {
	l := defaultRelayLimits()
	for _, x := range []struct {
		kbps           int
		bytes, packets *float64
	}{{r.TotalKbps, &l.TotalBytes, &l.TotalPackets}, {r.SiteKbps, &l.SiteBytes, &l.SitePackets}, {r.PairKbps, &l.PairBytes, &l.PairPackets}} {
		if x.kbps != 0 {
			*x.bytes, *x.packets = float64(x.kbps)*125, float64(x.kbps)/5
		}
	}
	if r.MaxPairs != 0 {
		l.Pairs = r.MaxPairs
	}
	if r.MaxSitePairs != 0 {
		l.SitePairs = r.MaxSitePairs
	}
	return l
}

func (r *WGRelayConf) validate() error {
	if r == nil {
		return nil
	}
	first, count := r.ports()
	switch {
	case first < 1 || count < 2 || count > 1024 || first+count > 65536:
		return errors.New("relay port: the ports must be within 1-65535, and 2 to 1024 of them")
	case r.TotalKbps < 0 || r.SiteKbps < 0 || r.PairKbps < 0:
		return errors.New("relay rate-limit must be positive")
	case r.MaxPairs < 0 || r.MaxSitePairs < 0:
		return errors.New("relay maximum-pairs must be positive")
	}
	return nil
}

// relayOffer is what the anchor's advertisement says about its relay, nil without one.
func (m *WGMeshConfig) relayOffer() *wgRelay {
	if m.Relay == nil || !m.Relay.Enabled || m.role() != wgRoleAnchor {
		return nil
	}
	first, count := m.Relay.ports()
	o := &wgRelay{Port: uint16(first), First: uint16(first), Count: uint16(count)}
	if !m.Relay.RendezvousOnly {
		o.Flags = wgRelayForwards
	}
	return o
}

// wgRelayProblem says why "relay" has no effect. It is no error: the block is entered line by
// line, and the rest of the mesh works.
func (c *Config) wgRelayProblem() string {
	m := c.WGMesh
	if m == nil || m.Relay == nil {
		return ""
	}
	if !m.Relay.Enabled {
		return "the relay is off: its settings have no effect without the line \"relay\""
	}
	if m.role() != wgRoleAnchor {
		return "\"relay\" has no effect: only an anchor can be a relay"
	}
	first, count := m.Relay.ports()
	for p := first; p < first+count; p++ {
		by := c.udpPortUsed(p)
		if by == "" && p == m.enrollPort() {
			by = "the enrollment"
		}
		if by != "" {
			return fmt.Sprintf("the relay does not run: its port %d is used by %s. Choose others with \"relay port\"", p, by)
		}
	}
	return ""
}

func relayNode() *cliNode {
	set := func(f func(r *WGRelayConf, t []string)) func(b *iosB, t []string) error {
		return meshSet(func(m *WGMeshConfig, t []string) error { f(m.relay(), t); return nil })
	}
	rate := func(name, help string, f func(r *WGRelayConf, n int)) *cliNode {
		return kw(name, help, param("<64-100000000>", "Kilobits per second").set(set(func(r *WGRelayConf, t []string) { f(r, atoi(t[3])) })))
	}
	pairs := func(name, help string, f func(r *WGRelayConf, n int)) *cliNode {
		return kw(name, help, param("<1-1000000>", "Number").set(set(func(r *WGRelayConf, t []string) { f(r, atoi(t[3])) })))
	}
	ports := set(func(r *WGRelayConf, t []string) {
		if r.Port, r.Count = atoi(t[2]), 0; len(t) > 4 {
			r.Count = atoi(t[4])
		}
	})
	return kw("relay", "An anchor connects sites that are both behind NAT, and helps them to punch holes",
		kw("rendezvous-only", "Help to punch holes, and forward nothing").set(set(func(r *WGRelayConf, _ []string) { r.RendezvousOnly = true })),
		kw("port", "UDP ports: the sites register at the first one",
			param("<1-65535>", "First port (default 52000)",
				kw("count", "How many: the most peers that one WireGuard device of a site can have here",
					param("<2-1024>", "Number (default 64)").set(ports)),
			).set(ports)),
		kw("rate-limit", "Forwarded traffic; what is above is dropped",
			rate("total", "Of all sites (default 400000)", func(r *WGRelayConf, n int) { r.TotalKbps = n }),
			rate("site", "That one site sends (default 200000)", func(r *WGRelayConf, n int) { r.SiteKbps = n }),
			rate("pair", "Between two devices, both directions (default 100000)", func(r *WGRelayConf, n int) { r.PairKbps = n })),
		kw("maximum-pairs", "Pairs of WireGuard devices that are registered",
			pairs("total", "Of all sites (default 4096)", func(r *WGRelayConf, n int) { r.MaxPairs = n }),
			pairs("site", "Of one site (default 256)", func(r *WGRelayConf, n int) { r.MaxSitePairs = n })),
	).set(set(func(r *WGRelayConf, _ []string) { r.Enabled = true })).many()
}

func (r *WGRelayConf) render(w func(depth int, f string, a ...any)) {
	if r == nil {
		return
	}
	if r.Enabled {
		w(1, "relay")
	}
	if r.RendezvousOnly {
		w(1, "relay rendezvous-only")
	}
	switch first, _ := r.ports(); {
	case r.Count != 0:
		w(1, "relay port %d count %d", first, r.Count)
	case r.Port != 0:
		w(1, "relay port %d", r.Port)
	}
	for _, x := range []struct {
		what string
		n    int
	}{{"rate-limit total", r.TotalKbps}, {"rate-limit site", r.SiteKbps}, {"rate-limit pair", r.PairKbps}, {"maximum-pairs total", r.MaxPairs}, {"maximum-pairs site", r.MaxSitePairs}} {
		if x.n != 0 {
			w(1, "relay %s %d", x.what, x.n)
		}
	}
}

// ---------------------------------------------------------------- unit

func (r *Router) relayUnit() *unit {
	u := &unit{name: "wireguard-relay", class: classProtocol, deps: []string{"wireguard-mesh"},
		spec: func(c *Config) any {
			if c.WGMesh == nil || c.BGP == nil || c.WGMesh.Relay == nil || c.wgRelayProblem() != "" {
				return nil
			}
			return struct{ On bool }{true} // the rest comes with the sites, from the mesh's worker
		}}
	u.start = func(*Config) error {
		ctx, cancel := context.WithCancel(r.ctx)
		done := make(chan struct{})
		run := &relayRunner{mesh: r.bgp.meshNow}
		go func() {
			defer close(done)
			run.run(ctx)
		}()
		r.onStop("wireguard-relay", func() {
			cancel()
			<-done
		})
		return nil
	}
	u.stop = func() { r.stopUnit("wireguard-relay") }
	return u
}

// relayRunner keeps the relay's sockets as the mesh wants them. Its goroutine keeps no
// neighbor: the sockets have their own.
type relayRunner struct {
	mesh func() *wgMesh

	mu  sync.Mutex
	srv *mnRelayServer
	err string

	conf   *mnRelayConf // what srv has
	opened mnRelayShape
	next   time.Time
}

// mnRelayShape is what another set of sockets is needed for.
type mnRelayShape struct {
	first  uint16
	count  int
	vrf    string
	device int
	addrs  string
}

func (c *mnRelayConf) shape() (s mnRelayShape) {
	s = mnRelayShape{first: c.FirstPort, count: c.Ports, vrf: c.VRF, addrs: fmt.Sprint(c.Addrs)}
	if c.VRF != "" {
		s.device = vrfDeviceIndex(c.VRF)
	}
	return s
}

func (r *relayRunner) run(ctx context.Context) {
	var m *wgMesh
	defer func() {
		if m != nil {
			m.relayRun.CompareAndSwap(r, nil)
		}
		r.close()
	}()
	t := time.NewTicker(200 * time.Millisecond)
	defer t.Stop()
	for {
		if m = r.mesh(); m != nil {
			m.relayRun.Store(r)
			r.follow(m.relayConf.Load(), time.Now())
		} else {
			r.follow(nil, time.Now())
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

func (r *relayRunner) follow(c *mnRelayConf, now time.Time) {
	if c == nil {
		r.close()
		r.mu.Lock()
		r.err = ""
		r.mu.Unlock()
		return
	}
	if c == r.conf && now.Before(r.next) {
		return
	}
	s := c.shape() // a VRF device may have been made again
	if r.srv != nil && s == r.opened {
		if c != r.conf {
			r.srv.r.configure(c)
		}
		r.conf, r.next = c, now.Add(2*time.Second)
		return
	}
	if r.srv == nil && s == r.opened && now.Before(r.next) {
		return
	}
	r.close()
	r.opened, r.next = s, now.Add(2*time.Second)
	srv, err := openMNRelay(c, s)
	r.mu.Lock()
	defer r.mu.Unlock()
	if err != nil {
		if r.err != err.Error() {
			slog.Warn("wireguard mesh: the relay does not run", "err", err)
		}
		r.err = err.Error()
		return
	}
	r.srv, r.conf, r.err = srv, c, ""
	slog.Info("wireguard mesh: relay for sites behind NAT", "ports", fmt.Sprintf("%d-%d", c.FirstPort, int(c.FirstPort)+c.Ports-1), "forwards", c.Forward)
}

func (r *relayRunner) close() {
	r.mu.Lock()
	srv := r.srv
	r.srv, r.conf, r.opened = nil, nil, mnRelayShape{}
	r.mu.Unlock()
	if srv != nil {
		srv.Close()
	}
}

func openMNRelay(c *mnRelayConf, s mnRelayShape) (*mnRelayServer, error) {
	lc := net.ListenConfig{}
	if c.VRF != "" {
		if s.device == 0 {
			return nil, fmt.Errorf("vrf %s does not exist", c.VRF)
		}
		lc.Control = bindToDevice(c.VRF)
	}
	srv, err := startMNRelay(lc, c, c.Addrs)
	if errors.Is(err, syscall.EADDRNOTAVAIL) {
		// a server whose public address is translated to its own by the provider
		any := []netip.Addr{}
		for _, a := range c.Addrs {
			if a.Is4() {
				any = append(any, netip.IPv4Unspecified())
			} else {
				any = append(any, netip.IPv6Unspecified())
			}
		}
		srv, err = startMNRelay(lc, c, any)
	}
	return srv, err
}

// wgRelayStatus is GET /api/wgmesh/relay.
type wgRelayStatus struct {
	Configured bool
	Running    bool
	Problem    string `json:",omitempty"`
	FirstPort  int    `json:",omitempty"`
	Ports      int    `json:",omitempty"`
	Limits     *mnLimits
	relayStatus
}

func (r *Router) relayStatus() wgRelayStatus {
	c := r.config()
	var st wgRelayStatus
	if c.WGMesh == nil || c.WGMesh.Relay == nil {
		return st
	}
	st.Configured, st.Problem = true, c.wgRelayProblem()
	st.FirstPort, st.Ports = c.WGMesh.Relay.ports()
	l := c.WGMesh.Relay.limits()
	st.Limits = &l
	if m := r.mesh(); m != nil {
		if s, problem := m.relayStatus(); s != nil {
			st.Running, st.relayStatus = true, *s
		} else if st.Problem == "" {
			st.Problem = problem
		}
	} else if st.Problem == "" {
		st.Problem = "the mesh does not run"
	}
	return st
}

// relayStatus is nil, with the reason, while the relay does not run.
func (m *wgMesh) relayStatus() (*relayStatus, string) {
	run := m.relayRun.Load()
	if run == nil {
		return nil, "it is starting"
	}
	run.mu.Lock()
	srv, problem := run.srv, run.err
	run.mu.Unlock()
	if srv == nil {
		if problem == "" {
			problem = "the mesh is idle: see \"show wireguard mesh\""
		}
		return nil, problem
	}
	s := srv.r.status4show()
	return &s, ""
}

// setRelay hands the relay what it works with; nil: nobody may use it.
func (m *wgMesh) setRelay(c *mnRelayConf) {
	if old := m.relayConf.Load(); !reflect.DeepEqual(old, c) {
		m.relayConf.Store(c)
	}
}
