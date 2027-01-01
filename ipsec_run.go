package main

// IPsec at run time (docs/ipsec.md): the XFRM interfaces of the tunnels, the sockets of
// IKE, the unit that keeps the engine (ike_sa.go) in step with the configuration, and
// what keeps protected traffic from leaving in clear.
//
// A tunnel is an XFRM interface: the kernel encrypts whatever is routed into it with the
// SA of its interface ID, and drops it when there is none. So while the interface exists
// nothing goes out in clear. The two cases without it are covered by keeping it when the
// daemon stops for a restart, and by guard routes (ipsec_status.go) when it is replaced.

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
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	ipsecAlias    = "bgprouter:ipsec"
	ipsecTick     = 200 * time.Millisecond
	ipsecMTUCheck = 5 * time.Second
	ipsecOuterMTU = 1500 // a larger outer MTU is seldom that of the whole path
)

// ---------------------------------------------------------------- interfaces

type xfrmLink struct {
	Alias string
	IfID  uint32
	Link  string
	MTU   int
}

// parseXfrmLinks reads "ip -j -d link show type xfrm".
func parseXfrmLinks(b []byte) (map[string]xfrmLink, error) {
	var raw []struct {
		Name  string `json:"ifname"`
		Alias string `json:"ifalias"`
		Link  string `json:"link"`
		MTU   int    `json:"mtu"`
		Info  struct {
			Kind string `json:"info_kind"`
			Data struct {
				IfID any `json:"if_id"`
			} `json:"info_data"`
		} `json:"linkinfo"`
	}
	if len(strings.TrimSpace(string(b))) == 0 {
		return nil, nil
	}
	if err := json.Unmarshal(b, &raw); err != nil {
		return nil, fmt.Errorf("ip link output: %w", err)
	}
	out := map[string]xfrmLink{}
	for _, r := range raw {
		if r.Info.Kind != "xfrm" {
			continue
		}
		l := xfrmLink{Alias: r.Alias, Link: r.Link, MTU: r.MTU}
		switch v := r.Info.Data.IfID.(type) {
		case string:
			n, _ := strconv.ParseUint(v, 0, 32)
			l.IfID = uint32(n)
		case float64:
			l.IfID = uint32(v)
		}
		out[r.Name] = l
	}
	return out, nil
}

func xfrmLinks(run l2Runner) (map[string]xfrmLink, error) {
	out, err := run("ip", "-j", "-d", "link", "show", "type", "xfrm")
	if err != nil {
		return nil, fmt.Errorf("list ipsec interfaces: %w: %s", err, strings.TrimSpace(string(out)))
	}
	return parseXfrmLinks(out)
}

// ensureXfrmLink creates a tunnel's interface, or takes over the one an earlier run left.
func ensureXfrmLink(name string, ifID uint32, fvrf string, mtu int, run l2Runner) error {
	links, _ := xfrmLinks(run)
	if l, ok := links[name]; ok {
		if l.Alias == ipsecAlias && l.IfID == ifID && l.Link == fvrf {
			return greLink(run, "set", "dev", name, "mtu", strconv.Itoa(mtu), "up")
		}
		if l.Alias != ipsecAlias {
			return fmt.Errorf("interface %s exists and is not the router's", name)
		}
		if err := greLink(run, "delete", "dev", name); err != nil {
			return err
		}
	}
	args := []string{"add", "name", name, "type", "xfrm"}
	if fvrf != "" {
		args = append(args, "dev", fvrf)
	}
	if err := greLink(run, append(args, "if_id", strconv.FormatUint(uint64(ifID), 10))...); err != nil {
		if strings.Contains(err.Error(), "Unknown device type") || strings.Contains(err.Error(), "not supported") {
			err = fmt.Errorf("%w (the kernel needs CONFIG_XFRM_INTERFACE)", err)
		}
		return err
	}
	if err := greLink(run, "set", "dev", name, "alias", ipsecAlias, "mtu", strconv.Itoa(mtu), "up"); err != nil {
		_ = greLink(run, "delete", "dev", name)
		return err
	}
	return nil
}

func ipsecTunnels(c *Config) []string {
	var out []string
	for _, ic := range c.Interfaces {
		if ic.GRE != nil && isIPsecMode(ic.GRE.Mode) {
			out = append(out, ic.Name)
		}
	}
	return out
}

// ipsecFixedMTU is the configured MTU of a tunnel, 0 when it follows the outer one.
func ipsecFixedMTU(ic InterfaceConf) int {
	if ic.GRE.MTU != 0 {
		return ic.GRE.MTU
	}
	return ic.MTU
}

// startIPsecLink is the per-tunnel unit's start (units.go).
func (r *Router) startIPsecLink(uname string, c *Config, ic *InterfaceConf) error {
	name := ic.Name
	mtu := ipsecFixedMTU(*ic)
	if mtu == 0 {
		x, err := ipsecConn(c, *ic, 0)
		if err != nil {
			return err
		}
		mtu = ipsecMTU(ipsecOuterMTU, x.Remote.Is6() || x.Outer6, x.ESP)
		// of an earlier run, which knew the outer interface: syncMTU looks again
		if links, _ := xfrmLinks(execRunner); links[name].Alias == ipsecAlias && links[name].MTU >= 576 {
			mtu = min(mtu, links[name].MTU)
		}
	}
	if err := ensureXfrmLink(name, ipsecIfIDs(c)[name], ic.GRE.VRF, mtu, execRunner); err != nil {
		return fmt.Errorf("ipsec: %w", err)
	}
	r.onStop(uname, func() {
		if ipsecHeld(name) {
			return
		}
		if t := r.target; t != nil && slices.Contains(ipsecTunnels(t), name) {
			// about to be made again, with another transport VRF
			r.ipsecGuard([]string{name})
		}
		if err := greLink(execRunner, "delete", "dev", name); err != nil {
			slog.Warn("ipsec cleanup", "if", name, "err", err)
		}
	})
	return nil
}

// ---------------------------------------------------------------- stop and start

// ipsecKept are the interfaces that outlive the daemon: the protected tunnels and the
// VRFs they are in. Set while it stops for a restart.
var ipsecKept atomic.Pointer[map[string]bool]

func ipsecHeld(name string) bool {
	m := ipsecKept.Load()
	return m != nil && (*m)[name]
}

// ipsecHold prepares a stop that is not final: the interfaces stay, without SAs and so
// dropping everything, and guards stand in for the routes that go with the daemon.
func (r *Router) ipsecHold(c *Config) {
	names := ipsecProtected(c)
	maps := c.IPsec != nil && len(c.IPsec.MapBindings) > 0
	if len(names) == 0 && !maps || runtime.GOOS != "linux" {
		return
	}
	keep := map[string]bool{}
	for _, n := range ipsecTunnels(c) {
		keep[n] = true
	}
	for _, ic := range c.Interfaces {
		if keep[ic.Name] && ic.VRF != "" {
			keep[ic.VRF] = true
		}
	}
	if maps {
		if err := ipsecSetGuards(r.staticMapGuards(c), true); err != nil {
			slog.Error("ipsec: guard routes of the crypto maps not installed", "err", err)
		}
	}
	r.ipsecGuard(names)
	ipsecKept.Store(&keep)
	slog.Info("ipsec: what is routed to protected tunnels is dropped until the router is back", "tunnels", len(names))
}

// ipsecGuard installs guards for everything routed through tunnels now.
func (r *Router) ipsecGuard(names []string) {
	via := map[int]bool{}
	for _, n := range names {
		if i, err := net.InterfaceByName(n); err == nil {
			via[i.Index] = true
		}
	}
	if len(via) == 0 {
		return
	}
	list, err := ipsecGuardRoutes(via)
	if err == nil {
		err = ipsecSetGuards(list, true)
	}
	if err != nil {
		slog.Error("ipsec: guard routes not installed: until its routes are back, traffic of the tunnels may follow other routes, unencrypted", "err", err)
		return
	}
	now := time.Now()
	ipsecGuardsAt.Store(&now)
}

// ipsecGuardsAt is when guards were last installed or found, nil without any.
var ipsecGuardsAt atomic.Pointer[time.Time] // with its monotonic reading: NTP may step the clock

// ipsecLiftGuards removes the guards, except those of tunnels that are shut down.
func ipsecLiftGuards() {
	ipsecGuardsAt.Store(nil)
	list, err := ipsecGuardsLeft()
	if keep := ipsecGuarded.Load(); keep != nil {
		list = slices.DeleteFunc(list, func(g ipsecGuard) bool { return slices.Contains(keep.Shut, g) })
	}
	if err == nil {
		err = ipsecSetGuards(list, false)
	}
	if err != nil {
		slog.Warn("ipsec: guard routes not removed", "err", err)
	} else if len(list) > 0 {
		slog.Info("ipsec: guard routes removed", "routes", len(list))
	}
}

// ipsecGuarded are the guards of the running configuration. They are not in the unit,
// which is made anew for every change.
var ipsecGuarded atomic.Pointer[ipsecGuardSets]

// ipsecWriteGuards writes the guards of shut tunnels to the kernel; tests replace it.
var ipsecWriteGuards = func(list []ipsecGuard, add bool) error {
	if runtime.GOOS != "linux" {
		return nil
	}
	return ipsecSetGuards(list, add)
}

// ipsecShutGuards lists them: a tunnel's own networks and the static routes through it,
// which the kernel forgets when the interface goes down. Routes learned from a routing
// protocol are not known here.
func ipsecShutGuards(c *Config, table func(vrf string) uint32) []ipsecGuard {
	var out []ipsecGuard
	for _, ic := range c.Interfaces {
		if !ic.GRE.protected() || !ic.Shutdown {
			continue
		}
		t := uint32(rtTableMain)
		if ic.VRF != "" {
			t = table(ic.VRF)
		}
		var nets []netip.Prefix
		for _, a := range ic.Addresses {
			if p, err := netip.ParsePrefix(a); err == nil && !p.Addr().IsLinkLocalUnicast() {
				nets = append(nets, p.Masked())
			}
		}
		nets = append(nets, ipsecPoolRoutes(c, ic)...)
		add := func(p netip.Prefix) {
			if g := (ipsecGuard{t, p}); t != 0 && !slices.Contains(out, g) {
				out = append(out, g)
			}
		}
		for _, p := range nets {
			add(p)
		}
		statics := c.StaticRoutes
		if i := slices.IndexFunc(c.VRFs, func(v VRFConfig) bool { return v.Name == ic.VRF }); ic.VRF != "" && i >= 0 {
			statics = c.VRFs[i].StaticRoutes
		}
		for _, r := range statics {
			nh, _ := netip.ParseAddr(r.NextHop)
			p, err := netip.ParsePrefix(r.Prefix)
			if err == nil && r.Type == "" && (r.Interface == ic.Name || slices.ContainsFunc(nets, func(n netip.Prefix) bool { return n.Contains(nh) })) {
				add(p.Masked())
			}
		}
	}
	return out
}

// ipsecGuardSets are the guards of a configuration: those of the tunnels that are shut
// down, and those that its tunnels would have if all were.
type ipsecGuardSets struct{ Shut, All []ipsecGuard }

func ipsecGuardsOf(c *Config, table func(vrf string) uint32) ipsecGuardSets {
	all := *c
	all.Interfaces = slices.Clone(c.Interfaces)
	for i := range all.Interfaces {
		all.Interfaces[i].Shutdown = true
	}
	return ipsecGuardSets{ipsecShutGuards(c, table), ipsecShutGuards(&all, table)}
}

// gone are the guards to remove when the configuration changes from s to now. Those of a
// tunnel or route that is no longer configured go at once, also when they are left from an
// earlier shutdown or a restart. Those of a tunnel that is not shut any more go later, when
// its routes have had time to come back.
func (s ipsecGuardSets) gone(now ipsecGuardSets) (atOnce []ipsecGuard, later bool) {
	for _, g := range s.All {
		if !slices.Contains(now.All, g) {
			atOnce = append(atOnce, g)
		} else if slices.Contains(s.Shut, g) && !slices.Contains(now.Shut, g) {
			later = true
		}
	}
	return atOnce, later
}

// ipsecGuardUnit keeps the guards of tunnels that are shut down. It comes before the unit
// that shuts the interface.
func (r *Router) ipsecGuardUnit() *unit {
	list := func(c *Config) ipsecGuardSets {
		return ipsecGuardsOf(c, c.vrfTable)
	}
	apply := func(now ipsecGuardSets) {
		var old ipsecGuardSets
		if p := ipsecGuarded.Swap(&now); p != nil {
			old = *p
		}
		if err := ipsecWriteGuards(now.Shut, true); err != nil {
			slog.Error("ipsec: guard routes of a shut tunnel not installed: its traffic may follow other routes, unencrypted", "err", err)
		}
		atOnce, later := old.gone(now)
		if later {
			at := time.Now()
			ipsecGuardsAt.Store(&at)
		}
		if err := ipsecWriteGuards(atOnce, false); err != nil {
			slog.Warn("ipsec: guard routes not removed", "err", err)
		}
	}
	return &unit{name: "ipsec-guards", class: classUpdate,
		spec: func(c *Config) any {
			if l := list(c); len(l.All) > 0 {
				return l
			}
			return nil
		},
		start: func(c *Config) error {
			r.onStop("ipsec-guards", func() {
				if ipsecKept.Load() == nil { // else the router stops for a restart
					apply(ipsecGuardSets{})
				}
				ipsecGuarded.Store(nil)
			})
			apply(list(c))
			return nil
		},
		update: func(_, c *Config) error { apply(list(c)); return nil }}
}

// ipsecStartup removes what an earlier run left and this configuration does not use.
func ipsecStartup(c *Config) {
	ipsecKept.Store(nil)
	ipsecGuardsAt.Store(nil)
	want, all := ipsecTunnels(c), ipsecProtected(c)
	maps := c.IPsec != nil && len(c.IPsec.MapBindings) > 0
	if !xfrmInUse() && len(all) == 0 && !maps {
		return
	}
	if !maps {
		if err := runNft(cmapNftClear); err != nil {
			slog.Debug("crypto map cleanup", "err", err)
		}
	}
	// GRE devices that a crash left are protected by policies only: they go first, with
	// guards for what is routed through them
	keep := ipsecLiveStart(c) // of a live upgrade: these stay, with their policies
	r0 := &Router{}
	r0.ipsecGuard(all)
	if err := cleanGRE(execRunner); err != nil {
		slog.Warn("GRE cleanup", "err", err)
	}
	if n, err := cleanXFRMBut(keep); err != nil {
		slog.Warn("ipsec cleanup", "err", err)
	} else if n > 0 {
		slog.Info("ipsec: removed the SAs and policies of an earlier run", "entries", n)
	}
	links, err := xfrmLinks(execRunner)
	if err != nil {
		slog.Debug("ipsec cleanup", "err", err)
	}
	for name, l := range links {
		if l.Alias == ipsecAlias && !slices.Contains(want, name) {
			if err := greLink(execRunner, "delete", "dev", name); err != nil {
				slog.Warn("ipsec cleanup", "if", name, "err", err)
			}
		}
	}
	if len(all) == 0 && !maps {
		ipsecLiftGuards()
	} else {
		now := time.Now()
		ipsecGuardsAt.Store(&now)
	}
}

// ---------------------------------------------------------------- the running daemon

type ipsecSockKey struct {
	dev  string
	port uint16
	v6   bool
}

// ipsecTun is what the runner keeps of a protected tunnel for its MTU.
type ipsecTun struct {
	Name  string
	Fixed int // configured, 0: follow the outer interface
	Room  int // GRE's own headers
	Conn  ikeConnConf
}

type ipsecRunner struct {
	engine *ikeEngine
	binder *vrfBinder
	close  func()

	mu    sync.Mutex
	socks map[ipsecSockKey]net.PacketConn
	vrfs  svcVRFs
	conns []ikeConnConf
	tuns  []ipsecTun
	// crypto maps (cmap_run.go)
	routes cmapRoutes
	shield func() *cmapShield
	info   map[string][2]string // profile, inside VRF
	pools  accessRoutes         // to the clients of Virtual-Templates (ipsec_access.go)
	wake   chan struct{}
	acct   *vpnAcct // records of VPN clients (vpn_acct.go)
	mtu    map[string]int
	// what the kernel is asked with the engine's lock held (late.go)
	locals  late[ipsecLocalKey, ipsecLocal]
	vrfIdxs late[string, int]
	// guards that may go early (ipsec_guard.go)
	tables   map[uint32]string // routing table -> VRF
	guardRIB func(vrf string) *MainRIB
	guards   ipsecGuardList
	live     *liveIPsec // the SAs of the previous process, for the first configure (ipsec_live.go)
	// replaced in tests
	listen func(at netip.AddrPort, dev string, encap bool) (net.PacketConn, error)
	run    l2Runner
}

func newIPsecRunner(k ipsecKernel, closeKernel func()) *ipsecRunner {
	x := &ipsecRunner{close: closeKernel, socks: map[ipsecSockKey]net.PacketConn{}, mtu: map[string]int{}, listen: listenIPsec, run: execRunner,
		wake: make(chan struct{}, 1), pools: accessRoutes{ifindex: ifindexOf}}
	x.engine = newIKEEngine(ikeEnv{Now: time.Now, Rand: rand.Reader, Send: x.send, Local: x.local, Kernel: k, Changed: nhrpWake,
		Log: slog.With("proto", "ikev2")})
	x.acct = newVPNAcct("ikev2", func() *aaaEngine { return aaaRT.engine() })
	x.engine.env.Account, x.engine.env.Hosts = x.acct.Account, x.pools.setHosts
	return x
}

// configure takes over a configuration.
func (x *ipsecRunner) configure(c *Config) error {
	conns, err := ipsecConns(c)
	if err != nil {
		return err
	}
	maps, _, err := cryptoMaps(c)
	if err != nil {
		return err
	}
	x.mu.Lock()
	x.conns, x.tuns, x.info = conns, nil, map[string][2]string{}
	old := x.vrfs
	x.vrfs = ikeVRFs(c)
	for _, ic := range c.vpdnProtected() {
		x.info[ic.Name] = [2]string{ic.GRE.Protection, ""}
	}
	for _, ic := range c.Interfaces {
		if ic.GRE.protected() {
			t := ipsecTun{Name: ic.Name, Fixed: ipsecFixedMTU(ic)}
			if ic.GRE.greProtected() {
				t.Room = ic.GRE.greRoom()
			}
			for _, k := range conns {
				if slices.Contains(k.tunnels(), ic.Name) {
					t.Conn = k
				}
			}
			x.tuns = append(x.tuns, t)
			x.info[ic.Name] = [2]string{ic.GRE.Protection, ic.VRF}
		}
	}
	vrfs := x.vrfs
	x.mu.Unlock()
	change := func() {
		x.engine.Configure(conns, ikeGlobals{}.of(c.IPsec))
		x.engine.ConfigureMaps(maps)
	}
	if x.live != nil {
		change = x.resume(conns, ikeGlobals{}.of(c.IPsec), maps)
	}
	x.moveSockets(old, vrfs, change)
	x.mapTick()
	x.syncMTU()
	x.pools.set(c, conns)
	return nil
}

// tickSoon has the engine look at once at what it waits for. It never blocks.
func (x *ipsecRunner) tickSoon() {
	select {
	case x.wake <- struct{}{}:
	default:
	}
}

// ipsecLocalKey is what the address of a tunnel source depends on.
type ipsecLocalKey struct {
	source string
	v4     bool
}

type ipsecLocal struct {
	a   netip.Addr
	err error
}

// local finds the address of a tunnel source now. The engine asks with its lock held, and the
// peers' DPD must be answered while the kernel is slow: then this is the last known address, or
// errNotYet.
func (x *ipsecRunner) local(c *ikeConnConf) (netip.Addr, error) {
	k := ipsecLocalKey{c.Source, c.Dynamic && !c.Outer6 || c.Remote.Is4()}
	conf := *c
	l, ok := x.locals.ask(k, func() (l ipsecLocal) {
		l.a, l.err = ipsecLocalNow(&conf)
		return l
	})
	if !ok {
		return netip.Addr{}, errNotYet
	}
	return l.a, l.err
}

func ipsecLocalNow(c *ikeConnConf) (netip.Addr, error) {
	if a, err := netip.ParseAddr(c.Source); err == nil {
		if ifaceOfAddr(a) == "" {
			return netip.Addr{}, fmt.Errorf("%s is not an address of the router", a)
		}
		return a, nil
	}
	list, err := interfaceAddrs(c.Source)
	if err != nil {
		return netip.Addr{}, err
	}
	for _, a := range list {
		if a.Is4() == (c.Dynamic && !c.Outer6 || c.Remote.Is4()) && a.IsGlobalUnicast() {
			return a, nil
		}
	}
	return netip.Addr{}, fmt.Errorf("%s has no address for a tunnel to %s", c.Source, c.Remote)
}

// ifaceOfAddr names the interface that has an address, "" if none has; tests replace it.
var ifaceOfAddr = func(a netip.Addr) string {
	list, err := net.Interfaces()
	if err != nil {
		return ""
	}
	for _, i := range list {
		as, err := i.Addrs()
		if err != nil {
			continue
		}
		for _, s := range as {
			if p, err := netip.ParsePrefix(s.String()); err == nil && p.Addr().Unmap() == a {
				return i.Name
			}
		}
	}
	return ""
}

// open is the binder's: the sockets of one device, both ports and both IP versions.
func (x *ipsecRunner) open(dev string, failed func(error)) (func(), error) {
	var opened []net.PacketConn
	var keys []ipsecSockKey
	closeAll := func() {
		x.mu.Lock()
		for i, k := range keys {
			if x.socks[k] == opened[i] {
				delete(x.socks, k)
			}
		}
		x.mu.Unlock()
		for _, c := range opened {
			c.Close()
		}
	}
	for _, k := range []ipsecSockKey{{dev, ikePort, false}, {dev, ikeNATTPort, false}, {dev, ikePort, true}, {dev, ikeNATTPort, true}} {
		all := netip.IPv4Unspecified()
		if k.v6 {
			all = netip.IPv6Unspecified()
		}
		pc, err := x.listen(netip.AddrPortFrom(all, k.port), dev, k.port == ikeNATTPort)
		if err != nil {
			if k.v6 && !x.needs6() {
				slog.Debug("ipsec: no IPv6 socket", "port", k.port, "err", err)
				continue
			}
			closeAll()
			return nil, fmt.Errorf("udp port %d: %w", k.port, err)
		}
		opened, keys = append(opened, pc), append(keys, k)
	}
	x.mu.Lock()
	for i, k := range keys {
		x.socks[k] = opened[i]
	}
	x.mu.Unlock()
	for i, k := range keys {
		go x.read(opened[i], k, failed)
	}
	return closeAll, nil
}

func (x *ipsecRunner) needs6() bool {
	x.mu.Lock()
	defer x.mu.Unlock()
	return slices.ContainsFunc(x.conns, func(c ikeConnConf) bool { return c.Remote.Is6() || c.Outer6 })
}

func (x *ipsecRunner) read(pc net.PacketConn, k ipsecSockKey, failed func(error)) {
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
		p := ikePacket{VRF: k.dev, Data: buf[:n]}
		switch a := from.(type) {
		case *svcAddr:
			src := a.UDPAddr.AddrPort()
			p.Remote, p.Local, p.VRF = netip.AddrPortFrom(src.Addr().Unmap(), src.Port()), netip.AddrPortFrom(a.local.Unmap(), k.port), a.vrf
		case *net.UDPAddr: // tests
			p.Remote, p.Local = a.AddrPort(), netip.AddrPortFrom(netip.IPv4Unspecified(), k.port)
		}
		if !p.Local.Addr().IsValid() {
			continue
		}
		if k.port == ikeNATTPort {
			if n < 4 || buf[0]|buf[1]|buf[2]|buf[3] != 0 {
				continue // a keepalive, or ESP the kernel did not want
			}
			p.Data = buf[4:n]
		}
		p.Data = slices.Clone(p.Data)
		x.engine.Input(p)
	}
}

// send is called with the engine's lock held: it must not block or call back.
func (x *ipsecRunner) send(p ikePacket) {
	k := ipsecSockKey{p.VRF, p.Local.Port(), p.Local.Addr().Is6()}
	to := &svcAddr{UDPAddr: net.UDPAddrFromAddrPort(p.Remote), local: p.Local.Addr(), vrf: p.VRF}
	x.mu.Lock()
	pc := x.socks[k]
	all := pc == nil
	if all { // the socket of all tables
		k.dev = ""
		pc = x.socks[k]
	}
	x.mu.Unlock()
	if all && pc != nil && p.VRF != "" {
		if to.ifindex, _ = x.vrfIdxs.ask(p.VRF, func() int { return vrfDeviceIndex(p.VRF) }); to.ifindex == 0 {
			pc = nil
		}
	}
	if pc == nil {
		slog.Debug("ipsec: no socket", "vrf", p.VRF, "port", p.Local.Port())
		return
	}
	data := p.Data
	switch {
	case p.Keepalive:
		data = []byte{0xff}
	case p.Local.Port() == ikeNATTPort:
		data = append(make([]byte, 4, 4+len(p.Data)), p.Data...)
	}
	if _, err := pc.WriteTo(data, to); err != nil {
		slog.Debug("ipsec: send failed", "to", p.Remote, "err", err)
	}
}

// syncMTU gives the tunnels that have no configured MTU the one that fits their outer
// interface, which may change (PPPoE).
func (x *ipsecRunner) syncMTU() {
	if runtime.GOOS != "linux" {
		return
	}
	x.mu.Lock()
	tuns := x.tuns
	x.mu.Unlock()
	for _, t := range tuns {
		c, mtu := t.Conn, t.Fixed
		if mtu == 0 {
			outer := ipsecOuterMTU
			if a, err := x.local(&c); err == nil {
				if i, err := net.InterfaceByName(ifaceOfAddr(a)); err == nil && i.MTU >= 576 {
					outer = min(outer, i.MTU)
				}
			}
			mtu = ipsecMTU(outer, c.Remote.Is6() || c.Outer6, c.ESP) - t.Room
		}
		i, err := net.InterfaceByName(t.Name)
		if err != nil {
			continue
		}
		x.mu.Lock()
		x.mtu[t.Name] = mtu
		x.mu.Unlock()
		if i.MTU != mtu {
			if err := greLink(x.run, "set", "dev", t.Name, "mtu", strconv.Itoa(mtu)); err != nil {
				slog.Warn("ipsec: mtu not set", "if", t.Name, "mtu", mtu, "err", err)
			}
		}
	}
}

func (x *ipsecRunner) loop(ctx context.Context) error {
	t := time.NewTicker(ipsecTick)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-x.wake:
		case <-t.C:
		}
		x.engine.Tick()
	}
}

// chores does what the engine does not wait for: routes, guards and MTUs, for which the kernel
// may take its time.
func (x *ipsecRunner) chores(ctx context.Context) error {
	t := time.NewTicker(ipsecTick)
	defer t.Stop()
	next, routes := time.Now().Add(ipsecMTUCheck), time.Now()
	for {
		select {
		case <-ctx.Done():
			return nil
		case now := <-t.C:
			if now.Sub(routes) > time.Second {
				routes = now
				x.pools.sync()
				x.mapTick()
			}
			x.spareGuards(now)
			if now.Before(next) {
				continue
			}
			next = now.Add(ipsecMTUCheck)
			x.syncMTU()
			if at := ipsecGuardsAt.Load(); at != nil && time.Since(*at) > ipsecGuardTime {
				ipsecLiftGuards()
			}
		}
	}
}

func (x *ipsecRunner) status() IPsecStatus {
	st := IPsecStatus{}
	st.Tunnels, st.Stats = x.engine.Status()
	if a := x.acct.status(); a != (VPNAcctStatus{}) {
		st.Accounting = &a
	}
	if x.binder != nil {
		x.mu.Lock()
		vrfs := x.vrfs
		x.mu.Unlock()
		st.Listeners = x.binder.listeners(vrfs)
	}
	x.mu.Lock()
	defer x.mu.Unlock()
	for i := range st.Tunnels {
		t := &st.Tunnels[i]
		if t.Map != "" {
			t.IVRF = t.FVRF
			continue
		}
		t.Profile, t.IVRF, t.MTU = x.info[t.Name][0], x.info[t.Name][1], x.mtu[t.Name]
	}
	return st
}

// ipsecUnit runs IKE. It does not depend on the tunnels' units: the SAs refer to an
// interface by its ID, so they outlive a tunnel device that is made again.
func (r *Router) ipsecUnit() *unit {
	u := &unit{name: "ipsec", class: classUpdate,
		spec: func(c *Config) any {
			l2tp := c.vpdnProtected()
			maps, conns, _ := cryptoMaps(c) // with what they take from access lists
			if len(ipsecProtected(c)) == 0 && len(l2tp) == 0 && len(maps) == 0 {
				return nil
			}
			ident := make([]string, len(conns))
			for i, x := range conns {
				ident[i] = connKey(x)
			}
			type tun struct {
				Name, IVRF string
				MTU        int
				Shut       bool
				G          GREConfig
				Src        string
				V4, V6     bool
			}
			var list []tun
			for _, ic := range c.Interfaces {
				if ic.GRE.protected() {
					t := tun{Name: ic.Name, IVRF: ic.VRF, MTU: ic.MTU, Shut: ic.Shutdown, G: *ic.GRE}
					t.Src, _ = ic.GRE.resolveSource(c.Interfaces)
					if x, err := ipsecConn(c, ic, 0); err == nil {
						t.V4, t.V6 = x.V4, x.V6
					}
					list = append(list, t)
				}
			}
			return struct {
				IPsec   *IPsecConfig
				Tunnels []tun
				Access  any
				L2TP    []InterfaceConf
				Maps    []cmapConf
				Peers   []string
			}{c.IPsec, list, ipsecAccessSpec(c), l2tp, maps, ident}
		}}
	u.start = func(c *Config) error {
		for _, w := range ipsecWarnings(c) {
			slog.Warn(w, "proto", "ipsec")
		}
		defer func() {
			if ipsecLiveOn() && r.st.ipsec.Load() == nil {
				ipsecLiveFailed(c)
			}
			ipsecLiveSettle()
		}()
		k, closeKernel, err := newIPsecKernel()
		if err != nil {
			r.st.ipsecProblem.Store(err.Error())
			return r.optional("ipsec", err)
		}
		x := newIPsecRunner(k, closeKernel)
		x.binder = newVRFBinder("ipsec", nil, x.open)
		x.binder.want = nil
		x.pools.rib, x.guardRIB, x.tables = r.ribOf, r.ribOf, r.guardTables(c)
		x.engine.env.EAP = r.eapBackend(x.tickSoon)
		x.shield = r.st.cmapShield.Load
		warnAccess(c)
		x.takeLive()
		if err := x.configure(c); err != nil {
			closeKernel()
			return err
		}
		r.st.ipsecProblem.Store("")
		if err := r.openIPsec(x, closeKernel); err != nil {
			return err
		}
		r.launch("ipsec", "ipsec", x.loop)
		r.launch("ipsec", "ipsec-chores", x.chores)
		r.launch("ipsec", "ipsec-acquire", func(ctx context.Context) error { return ipsecAcquires(ctx, x.engine.Acquire) })
		return nil
	}
	u.update = func(_, c *Config) error {
		x := r.st.ipsec.Load()
		if x == nil {
			return u.start(c)
		}
		for _, w := range ipsecWarnings(c) {
			slog.Warn(w, "proto", "ipsec")
		}
		x.mu.Lock()
		x.tables = r.guardTables(c)
		x.mu.Unlock()
		return x.configure(c)
	}
	return u
}

// ---------------------------------------------------------------- API

func (r *Router) registerIPsecAPI(mux *apiMux) {
	mux.HandleFunc("GET /api/crypto/ipsec", func(w http.ResponseWriter, _ *http.Request) {
		st := IPsecStatus{Tunnels: []IPsecTunnelStatus{}}
		if x := r.st.ipsec.Load(); x != nil {
			st = x.status()
		} else if p, _ := r.st.ipsecProblem.Load().(string); p != "" {
			st.Problem = p
		}
		_ = json.NewEncoder(w).Encode(st)
	})
	mux.HandleFunc("POST /api/crypto/ipsec/clear", func(w http.ResponseWriter, req *http.Request) {
		x := r.st.ipsec.Load()
		if user := req.URL.Query().Get("user"); user != "" {
			if x == nil || !x.engine.ClearUser(user) {
				http.Error(w, "no such VPN client", http.StatusNotFound)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]bool{"cleared": true})
			return
		}
		if m, p := req.URL.Query().Get("map"), req.URL.Query().Get("peer"); m != "" || p != "" {
			a, err := netip.ParseAddr(p)
			if p != "" && err != nil {
				http.Error(w, "peer: not an address", http.StatusBadRequest)
				return
			}
			if x == nil || !x.engine.ClearMap(m, a) {
				http.Error(w, "no such crypto map or peer", http.StatusNotFound)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]bool{"cleared": true})
			return
		}
		name := req.URL.Query().Get("interface")
		if x == nil || !x.engine.Clear(name, req.URL.Query().Get("what") == "sa") {
			http.Error(w, "no such IPsec tunnel", http.StatusNotFound)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]bool{"cleared": true})
	})
}

// ikeVRFs are the front-door VRFs of the protected tunnels: where IKE listens.
func ikeVRFs(c *Config) (vrfs svcVRFs) {
	for _, ic := range c.protectedIfaces() {
		if ic.GRE.protected() {
			vrfs = appendUnique(vrfs, orStr(ic.GRE.VRF, svcVRFDefault))
		}
	}
	if c.IPsec != nil {
		for _, b := range c.IPsec.MapBindings {
			vrfs = appendUnique(vrfs, orStr(c.vrfOf(b.Interface), svcVRFDefault))
		}
	}
	return vrfs
}
