package main

// GETVPN in the running router (docs/getvpn.md): an IKE engine of its own on UDP port 848,
// which holds groups and no IPsec tunnels, and the loop that has the data path (gkm_dp.go)
// follow the keys it gets. Two units: "gkm-shield" closes the interfaces before they come
// up, "gkm" does the rest.

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"
)

const (
	gkmDataTick = 2 * time.Second
	gkmMaxOwn   = 64
)

// gkmNoKernel is the engine's dataplane: it negotiates no SAs of two ends.
type gkmNoKernel struct{}

var errGKMNoKernel = errors.New("no IPsec tunnels here")

func (gkmNoKernel) AddSA(espSA) error                      { return errGKMNoKernel }
func (gkmNoKernel) UpdateSA(espSA) error                   { return errGKMNoKernel }
func (gkmNoKernel) DelSA(netip.Addr, uint32) error         { return nil }
func (gkmNoKernel) MoveSA(netip.Addr, uint32, espSA) error { return errGKMNoKernel }
func (gkmNoKernel) SetPolicies(ipsecPolicies) error        { return errGKMNoKernel }
func (gkmNoKernel) DelPolicies(ipsecPolicies) error        { return nil }
func (gkmNoKernel) SetCryptoMaps([]cmapTable) error        { return nil }
func (gkmNoKernel) Usage(netip.Addr, uint32) (espUsage, error) {
	return espUsage{}, errGKMNoKernel
}

type gkmRunner struct {
	engine *ikeEngine
	binder *vrfBinder
	dp     *gkmDP // nil: no data path in this system
	dirty  chan struct{}

	mu      sync.Mutex
	plan    gkmPlan
	socks   map[string]net.PacketConn // by VRF device
	locals  late[ipsecLocalKey, ipsecLocal]
	vrfIdxs late[string, int]
	problem string
	// replaced in tests
	listen func(at netip.AddrPort, dev string, encap bool) (net.PacketConn, error)
	own    func(iface string) []netip.Addr
}

func newGKMRunner(dp *gkmDP) *gkmRunner {
	x := &gkmRunner{dp: dp, dirty: make(chan struct{}, 1), socks: map[string]net.PacketConn{}, listen: listenIPsec, own: gkmOwnAddrs}
	x.engine = newIKEEngine(ikeEnv{Now: time.Now, Rand: rand.Reader, Send: x.send, Local: x.local, Kernel: gkmNoKernel{},
		Changed: func(string) { x.touch() }, Log: slog.With("proto", "gkm")})
	return x
}

func (x *gkmRunner) touch() {
	select {
	case x.dirty <- struct{}{}:
	default:
	}
}

func (x *gkmRunner) configure(p gkmPlan) {
	x.mu.Lock()
	old := x.plan.VRFs
	x.plan = p
	x.mu.Unlock()
	change := func() {
		x.engine.ConfigureGKM(p.Servers, p.Members)
		x.engine.Configure(p.Conns, p.Glob)
	}
	if x.binder == nil {
		change()
	} else { // the peers in a VRF that is left are told, too
		both := slices.Clone(p.VRFs)
		for _, v := range old {
			both = appendUnique(both, v)
		}
		x.binder.set(both)
		change()
		x.binder.set(p.VRFs)
	}
	x.data() // what the new configuration closes is closed when the change is done
}

func (x *gkmRunner) local(c *ikeConnConf) (netip.Addr, error) {
	conf := *c
	l, ok := x.locals.ask(ipsecLocalKey{c.Source, true}, func() (l ipsecLocal) {
		l.a, l.err = ipsecLocalNow(&conf)
		return l
	})
	if !ok {
		return netip.Addr{}, errNotYet
	}
	return l.a, l.err
}

func (x *gkmRunner) open(dev string, failed func(error)) (func(), error) {
	pc, err := x.listen(netip.AddrPortFrom(netip.IPv4Unspecified(), gkmUDPPort), dev, false)
	if err != nil {
		return nil, fmt.Errorf("udp port %d: %w", gkmUDPPort, err)
	}
	x.mu.Lock()
	x.socks[dev] = pc
	x.mu.Unlock()
	go x.read(pc, dev, failed)
	return func() {
		x.mu.Lock()
		if x.socks[dev] == pc {
			delete(x.socks, dev)
		}
		x.mu.Unlock()
		pc.Close()
	}, nil
}

func (x *gkmRunner) read(pc net.PacketConn, dev string, failed func(error)) {
	buf := make([]byte, 65536)
	for {
		n, from, err := pc.ReadFrom(buf)
		if err != nil {
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() || strings.Contains(err.Error(), "connection refused") || strings.Contains(err.Error(), "unreachable") {
				continue // an ICMP error for something sent earlier
			}
			failed(err)
			return
		}
		a, ok := from.(*svcAddr)
		if !ok || !a.local.IsValid() {
			continue
		}
		src := a.UDPAddr.AddrPort()
		x.engine.Input(ikePacket{VRF: a.vrf, Local: netip.AddrPortFrom(a.local.Unmap(), gkmUDPPort),
			Remote: netip.AddrPortFrom(src.Addr().Unmap(), src.Port()), Data: slices.Clone(buf[:n])})
	}
}

// send is called with the engine's lock held: it must not block or call back.
func (x *gkmRunner) send(p ikePacket) {
	if p.Keepalive {
		return // for a NAT: a group does not work through one
	}
	to := &svcAddr{UDPAddr: net.UDPAddrFromAddrPort(p.Remote), local: p.Local.Addr(), vrf: p.VRF}
	x.mu.Lock()
	pc := x.socks[p.VRF]
	all := pc == nil
	if all { // the socket of all tables
		pc = x.socks[""]
	}
	x.mu.Unlock()
	if all && pc != nil && p.VRF != "" {
		if to.ifindex, _ = x.vrfIdxs.ask(p.VRF, func() int { return vrfDeviceIndex(p.VRF) }); to.ifindex == 0 {
			pc = nil
		}
	}
	if pc == nil {
		slog.Debug("no socket", "proto", "gkm", "vrf", p.VRF)
		return
	}
	if _, err := pc.WriteTo(p.Data, to); err != nil {
		slog.Debug("send failed", "proto", "gkm", "to", p.Remote, "err", err)
	}
}

func (x *gkmRunner) loop(ctx context.Context) error {
	t := time.NewTicker(ipsecTick)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-t.C:
		}
		x.engine.Tick()
	}
}

// dataLoop has the kernel follow the engine: at once when keys change, and now and then to
// mend what others changed.
func (x *gkmRunner) dataLoop(ctx context.Context) error {
	t := time.NewTicker(gkmDataTick)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-x.dirty:
		case <-t.C:
		}
		x.data()
	}
}

func (x *gkmRunner) data() {
	if x.dp == nil {
		return
	}
	x.mu.Lock()
	ports := x.plan.Ports
	x.mu.Unlock()
	want := map[string]gkmPortConf{}
	for _, p := range ports {
		if !p.Shut {
			want[p.Iface] = p.conf(x.engine.GKMPort(p.Group), x.own(p.Iface))
		}
	}
	err := x.dp.set(want)
	x.mu.Lock()
	defer x.mu.Unlock()
	if x.problem = ""; err != nil {
		x.problem = err.Error()
	}
}

// conf is what an interface does with the keys there are.
func (p gkmPlanPort) conf(k gkmKeys, own []netip.Addr) gkmPortConf {
	c := gkmPortConf{Open: p.Open, Own: own, Keys: k.Keys, Flows: k.Flows}
	if p.Problem != "" || !k.Known {
		c.Items, c.Default = gkmEarlier(append(slices.Clone(p.Exempt), p.Except...)), gkmDrop
		c.Keys, c.Flows = nil, nil
		if p.Open {
			c.Default = gkmPass
		}
		return c
	}
	for _, b := range p.Exempt {
		c.Items = append(c.Items, gkmItem{Box: b, Act: gkmPass})
	}
	c.Items = append(c.Items, k.Items...)
	return c
}

// gkmOwnAddrs are the router's IPv4 addresses, those of the interface first.
func gkmOwnAddrs(iface string) (out []netip.Addr) {
	add := func(a netip.Addr) {
		if a = a.Unmap(); a.Is4() && !a.IsLoopback() && !gkmNet.Contains(a) && !slices.Contains(out, a) && len(out) < gkmMaxOwn {
			out = append(out, a)
		}
	}
	if l, err := interfaceAddrs(iface); err == nil {
		for _, a := range l {
			add(a)
		}
	}
	l, _ := net.InterfaceAddrs()
	for _, s := range l {
		if p, err := netip.ParsePrefix(s.String()); err == nil {
			add(p.Addr())
		}
	}
	return out
}

func (x *gkmRunner) goodbye() {
	x.engine.Leave()
	for end := time.Now().Add(ipsecGoodbye); time.Now().Before(end) && !x.engine.Left(); time.Sleep(20 * time.Millisecond) {
		x.engine.Tick()
	}
}

// ---------------------------------------------------------------- units

// closed are the interfaces that let nothing pass by themselves.
func (p gkmPlan) closed() (out []string) {
	for _, x := range p.Ports {
		if !x.Open {
			out = append(out, x.Iface)
		}
	}
	slices.Sort(out)
	return out
}

func (r *Router) gkmShieldUnit() *unit {
	u := &unit{name: "gkm-shield", class: classResource, spec: func(c *Config) any {
		if p := planGKM(c); len(p.Ports) > 0 {
			return gkmShieldScript(true, p.closed(), nil)
		}
		return nil
	}}
	u.start = func(c *Config) error {
		s := &gkmShield{load: runNft}
		if err := s.set(planGKM(c).closed(), true); err != nil {
			return r.optional("getvpn", err)
		}
		r.st.gkmShield.Store(s)
		r.onStop(u.name, func() {
			r.st.gkmShield.Store(nil)
			if ipsecKept.Load() == nil { // else it stays until the router is back
				if err := s.load(gkmNftClear); err != nil {
					slog.Warn("getvpn: nftables table not removed", "err", err)
				}
			}
		})
		return nil
	}
	u.update = func(_, c *Config) error {
		s := r.st.gkmShield.Load()
		if s == nil {
			return u.start(c)
		}
		return s.set(planGKM(c).closed(), true)
	}
	return u
}

func (r *Router) gkmUnit() *unit {
	u := &unit{name: "gkm", class: classUpdate, deps: []string{"gkm-shield"}, spec: func(c *Config) any {
		p := planGKM(c)
		if p.empty() && len(p.Problems) == 0 {
			return nil
		}
		return p
	}}
	configure := func(x *gkmRunner, c *Config) {
		p := planGKM(c)
		for _, w := range gkmWarnings(p) {
			slog.Warn(w, "proto", "gkm")
		}
		x.configure(p)
	}
	u.start = func(c *Config) error {
		var dp *gkmDP
		if len(planGKM(c).Ports) > 0 {
			var err error
			if dp, err = r.openGKMDP(); err != nil {
				return r.optional("getvpn", err)
			}
		}
		x := newGKMRunner(dp)
		x.binder = newVRFBinder("getvpn", nil, x.open)
		x.binder.want = nil
		configure(x, c)
		r.st.gkm.Store(x)
		err := r.startBinder("gkm", x.binder)
		r.onStop("gkm", func() {
			r.st.gkm.Store(nil)
			x.goodbye()
			if x.dp != nil {
				x.dp.stop(ipsecKept.Load() != nil)
			}
			x.engine.Shutdown()
		})
		if err != nil {
			return err
		}
		r.launch("gkm", "gkm", x.loop)
		r.launch("gkm", "gkm-data", x.dataLoop)
		return nil
	}
	u.update = func(_, c *Config) error {
		x := r.st.gkm.Load()
		if x == nil {
			return u.start(c)
		}
		if x.dp == nil && len(planGKM(c).Ports) > 0 {
			dp, err := r.openGKMDP()
			if err != nil {
				return err
			}
			x.setDP(dp)
		}
		configure(x, c)
		return nil
	}
	return u
}

func (x *gkmRunner) setDP(dp *gkmDP) {
	x.mu.Lock()
	defer x.mu.Unlock()
	x.dp = dp
}

func (r *Router) openGKMDP() (*gkmDP, error) {
	s := r.st.gkmShield.Load()
	if s == nil {
		return nil, errors.New("the nftables table that closes the interfaces is missing")
	}
	be, err := openTCBackend()
	if err != nil {
		return nil, err
	}
	ops, err := openGKMOps()
	if err != nil {
		be.Close()
		return nil, err
	}
	return newGKMDP(ops, be, s, time.Now), nil
}

// gkmStartup removes what an earlier run left.
func gkmStartup(c *Config) {
	keep := map[string]bool{}
	for _, p := range planGKM(c).Ports {
		keep[p.Iface] = true
	}
	gkmCleanup(keep)
}

// ---------------------------------------------------------------- state

type GKMStatus struct {
	Problem   string                `json:"problem,omitempty"`
	Servers   []gkmServerStatus     `json:"key_servers"`
	Members   []gkmMembershipStatus `json:"memberships"`
	Listeners []SvcListener         `json:"listeners,omitempty"`
}

func (x *gkmRunner) status(c *Config) GKMStatus {
	st := GKMStatus{Servers: []gkmServerStatus{}, Members: []gkmMembershipStatus{}}
	plan := planGKM(c)
	if x != nil {
		s, m := x.engine.GKMStatus()
		st.Servers, st.Members = append(st.Servers, s...), append(st.Members, m...)
		x.mu.Lock()
		st.Problem = x.problem
		plan = x.plan
		x.mu.Unlock()
		if x.binder != nil {
			st.Listeners = x.binder.listeners(plan.VRFs)
		}
	}
	if c.IPsec == nil {
		return st
	}
	for _, g := range c.IPsec.GKMGroups { // with those that do not work
		if g.Server != nil {
			if !slices.ContainsFunc(st.Servers, func(s gkmServerStatus) bool { return s.Group == g.Name }) {
				st.Servers = append(st.Servers, gkmServerStatus{Group: g.Name, Identity: g.identityText(), Address: g.Server.Address, Problem: plan.Problems[g.Name],
					Members: []gkmMemberStatus{}, Keys: []gkmKeyStatus{}, Policy: []string{}})
			}
			continue
		}
		if !slices.ContainsFunc(st.Members, func(s gkmMembershipStatus) bool { return s.Group == g.Name }) {
			m := gkmMembershipStatus{Group: g.Name, Identity: g.identityText(), State: "inactive", Servers: g.Servers, Problem: plan.Problems[g.Name],
				Keys: []gkmKeyStatus{}, Policy: []string{}, Interfaces: []gkmInterfaceStatus{}}
			if m.Problem == "" && !slices.ContainsFunc(plan.Ports, func(p gkmPlanPort) bool { return p.Group == g.Name }) {
				m.Problem = "no interface has a crypto map with this group"
			}
			st.Members = append(st.Members, m)
		}
	}
	for _, p := range plan.Ports {
		s := gkmInterfaceStatus{Interface: p.Iface, Map: p.Map, FailOpen: p.Open, Problem: p.Problem, Exempt: gkmBoxTexts(p.Exempt)}
		if x != nil && x.dp != nil && !p.Shut {
			n, dev, err := x.dp.counters(p.Iface)
			s.Device = dev
			if err != nil && s.Problem == "" {
				s.Problem = err.Error()
			}
			s.Counters = gkmCounterNames(n)
		}
		i := slices.IndexFunc(st.Members, func(m gkmMembershipStatus) bool { return m.Group == p.Group })
		if i < 0 { // an interface whose map names no group that is there
			st.Members = append(st.Members, gkmMembershipStatus{Group: p.Group, State: "inactive", Servers: []string{},
				Keys: []gkmKeyStatus{}, Policy: []string{}, Interfaces: []gkmInterfaceStatus{}})
			i = len(st.Members) - 1
		}
		st.Members[i].Interfaces = append(st.Members[i].Interfaces, s)
	}
	return st
}

type GKMCounters struct {
	Encrypted    uint64 `json:"encrypted"`
	Decrypted    uint64 `json:"decrypted"`
	NoKey        uint64 `json:"dropped_no_key"`
	Policy       uint64 `json:"dropped_no_policy"`
	Multicast    uint64 `json:"dropped_multicast"`
	ClearIn      uint64 `json:"dropped_received_in_clear"`
	UnknownSPI   uint64 `json:"dropped_unknown_spi"`
	Selector     uint64 `json:"dropped_not_in_policy"`
	OuterAddress uint64 `json:"dropped_other_addresses"`
	NotESP       uint64 `json:"dropped_not_encrypted"`
}

func gkmCounterNames(n [gkmStatCount]uint64) *GKMCounters {
	return &GKMCounters{Encrypted: n[gkmStatEncrypt], Decrypted: n[gkmStatDecrypt], NoKey: n[gkmStatNoKey], Policy: n[gkmStatPolicy],
		Multicast: n[gkmStatMulticast], ClearIn: n[gkmStatClearIn], UnknownSPI: n[gkmStatUnknownSPI], Selector: n[gkmStatSelectorIn],
		OuterAddress: n[gkmStatOuter], NotESP: n[gkmStatNotESP]}
}

func (r *Router) registerGKMAPI(mux *apiMux) {
	mux.HandleFunc("GET /api/crypto/gkm", func(w http.ResponseWriter, _ *http.Request) {
		var x *gkmRunner
		if r.st != nil {
			x = r.st.gkm.Load()
		}
		_ = json.NewEncoder(w).Encode(x.status(r.config()))
	})
	mux.HandleFunc("POST /api/crypto/gkm/clear", func(w http.ResponseWriter, req *http.Request) {
		x := r.st.gkm.Load()
		group := req.URL.Query().Get("group")
		err := errors.New("no GETVPN group works on this router")
		if x != nil {
			switch what := req.URL.Query().Get("what"); what {
			case "", "members":
				err1, err2 := x.engine.ClearGKMMember(group), x.engine.ClearGKMServer(group, false)
				if err = nil; err1 != nil && err2 != nil {
					err = fmt.Errorf("no such group")
				}
			case "rekey":
				err = x.engine.ClearGKMServer(group, true)
			default:
				http.Error(w, "what: members or rekey", http.StatusBadRequest)
				return
			}
		}
		if err != nil {
			http.Error(w, err.Error(), http.StatusNotFound)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]bool{"cleared": true})
	})
}
