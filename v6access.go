package main

// ============================================================================
// IPv4 through an IPv6-only provider: what the tunnel modes for it share. Their two
// ends are not in the configuration but follow the uplink: its address, the prefix
// delegated through it, its MTU, and what the provider announces in DHCPv6, DNS and
// router advertisements. So each such interface has a runner that compares the state of
// the uplink with what it last applied, every two seconds and when something changes.
// While an end is unknown the interface is down, which withdraws the routes through it
// and tells "track" objects and multi-WAN; show tunnel says what is missing.
//
//   tunnel mode nat64 clat   464XLAT customer side (clat.go)
//   tunnel mode ds-lite      DS-Lite B4 (dslite.go)
//   tunnel mode nat64 map-t  MAP-T, tunnel mode map-e  MAP-E (map_run.go)
//   tunnel mode ipv6ip 6rd   the other way round, IPv6 through an IPv4 network (sixrd.go)
// ============================================================================

import (
	"cmp"
	"context"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	modeCLAT   = "nat64-clat"
	modeDSLite = "ds-lite"

	accessStep   = 2 * time.Second
	accessLookup = 30 * time.Minute // between lookups of ipv4only.arpa that succeed
	accessRetry  = 5 * time.Second  // after a failure, doubled up to accessLookupMax
)

const accessLookupMax = 5 * time.Minute

// protoAccess is the RIB protocol of the routes that bring translated packets back, and of
// the 6rd prefixes.
const protoAccess = "nat64"

// access reports a mode whose ends follow the uplink.
func (g *GREConfig) access() bool {
	return g != nil && (g.Mode == modeCLAT || g.Mode == modeDSLite || g.Mode == mode6RD || g.isMAP())
}

// accessTUN reports whether the router itself moves the packets, over a TUN device.
func (g *GREConfig) accessTUN(c *Config) bool {
	return g.Mode == modeCLAT || g.isMAP() && !g.mapKernelDevice(c)
}

// accessUplink is the state of the interface a tunnel stands on.
type accessUplink struct {
	Name      string // the interface that faces the provider: its DHCPv6 client and RAs
	Index     int
	Up        bool
	MTU       int
	MAC       net.HardwareAddr
	Addrs     []netip.Prefix // global IPv6 addresses of the tunnel source, the configured first
	Addrs4    []netip.Addr   // its IPv4 addresses
	Delegated netip.Prefix
}

// accessUplinkName is the interface that faces the provider: the tunnel source, or when
// that is a LAN numbered from a delegated prefix, the interface with the DHCPv6 client.
func accessUplinkName(c *Config, source string) string {
	for _, w := range c.wanClients() {
		if w.DHCPv6PD && w.Interface != source &&
			slices.ContainsFunc(w.PDLAN, func(l PDLANConf) bool { return l.Interface == source }) {
			return w.Interface
		}
	}
	return source
}

// accessRAClient is the WAN client of an uplink that has only "ipv6 address autoconfig",
// such as a mobile network's. Other interfaces with that line alone stay as they were
// before these tunnels existed: the line does nothing without a DHCP client.
func accessRAClient(c *Config, autocfg map[string]bool) *WANConfig {
	for _, ic := range c.Interfaces {
		if g := ic.GRE; g.access() && g.Mode != mode6RD && autocfg[g.Source] {
			return &WANConfig{Interface: g.Source, Mode: "none"}
		}
	}
	return nil
}

// validateAccess checks a tunnel of these modes; validateGRE has checked the name.
func (g *GREConfig) validateAccess(c *Config, ic InterfaceConf) error {
	words := g.mode().words
	if g.Mode == mode6RD {
		return g.validate6RD(ic)
	}
	isAddr := false
	if a, err := netip.ParseAddr(g.Source); err == nil {
		isAddr = true
		if !a.Is6() || a.Is4In6() || !a.IsGlobalUnicast() {
			return fmt.Errorf("tunnel mode %s: the source must be an interface or a global IPv6 address", words)
		}
	}
	switch {
	case g.Source == "":
		return fmt.Errorf("tunnel mode %s needs a tunnel source", words)
	case g.Source == ic.Name:
		return fmt.Errorf("tunnel mode %s: the interface cannot be its own source", words)
	case g.Key != nil:
		return fmt.Errorf("tunnel mode %s has no key", words)
	case g.NoPMTUDisc:
		return fmt.Errorf("tunnel mode %s always does path MTU discovery", words)
	case g.Keepalive != nil || g.NHRP != nil || g.VNI != 0 || len(g.Peers) > 0 || g.Group != "" || g.Port != 0:
		return fmt.Errorf("tunnel mode %s has no keepalive, NHRP or VNI", words)
	case g.Mode != modeDSLite && ic.MTU != 0:
		return fmt.Errorf("tunnel mode %s: use \"tunnel mtu\" instead of \"mtu\"", words)
	case g.Protection != "":
		return fmt.Errorf("tunnel mode %s has no tunnel protection", words)
	case g.MTU != 0 && (g.MTU < 1260 || g.MTU > 65000):
		return fmt.Errorf("tunnel mode %s: tunnel MTU must be 1260-65000", words)
	case g.TTL < 0 || g.TTL > 255:
		return errors.New("invalid tunnel TTL")
	case g.TOS < 0 || g.TOS > 255 || g.TOS&1 != 0:
		return errors.New("tunnel tos must be an even value 0-254")
	}
	for _, s := range ic.Addresses {
		if strings.Contains(s, ":") {
			return fmt.Errorf("tunnel mode %s carries IPv4 only: remove \"ipv6 address %s\"", words, s)
		}
	}
	if g.Mode == modeCLAT {
		switch {
		case isAddr:
			return fmt.Errorf("tunnel mode %s: the source is the uplink interface; the address is \"tunnel clat source\"", words)
		case g.Destination != "":
			return fmt.Errorf("tunnel mode %s has no tunnel destination: \"tunnel nat64 prefix\" is the far end", words)
		case g.VRF != "" && g.VRF != ic.VRF || c.interfaceVRF(g.Source) != ic.VRF:
			return fmt.Errorf("tunnel mode %s: the interface and its source must be in the same VRF", words)
		case g.TTL != 0 || g.TOS != 0:
			return fmt.Errorf("tunnel mode %s translates the headers: tunnel ttl and tunnel tos do not apply", words)
		}
		return g.validateCLAT()
	}
	if g.isMAP() {
		switch {
		case isAddr:
			return fmt.Errorf("tunnel mode %s: the source is the uplink interface; the address follows from the mapping rule", words)
		case g.Destination != "":
			return fmt.Errorf("tunnel mode %s has no tunnel destination: the mapping domain names the far end", words)
		case g.VRF != "" && g.VRF != ic.VRF || c.interfaceVRF(g.Source) != ic.VRF:
			return fmt.Errorf("tunnel mode %s: the interface and its source must be in the same VRF", words)
		case g.TTL != 0 || g.TOS != 0:
			return fmt.Errorf("tunnel mode %s copies TTL and TOS: tunnel ttl and tunnel tos do not apply", words)
		case len(ic.Addresses) > 0:
			return fmt.Errorf("tunnel mode %s: the mapping rule gives the IPv4 address: remove \"ip address\"", words)
		}
		return g.validateMAP()
	}
	return g.validateDSLite(isAddr)
}

// ---------------------------------------------------------------------------
// what DHCPv6 tells: which options the tunnels want from the client on an interface,
// and the last answer

type accessDHCP struct {
	mu   sync.Mutex
	want map[string]map[string][]uint16 // interface -> tunnel -> option codes
	opts map[string]map[uint16][]byte   // interface -> options of the last reply
	subs map[string]chan struct{}       // tunnel -> wake-up
}

// require says that a tunnel needs options from the interface's server.
func (a *accessDHCP) require(tunnel, iface string, codes []uint16, wake chan struct{}) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.want == nil {
		a.want, a.opts, a.subs = map[string]map[string][]uint16{}, map[string]map[uint16][]byte{}, map[string]chan struct{}{}
	}
	if a.want[iface] == nil {
		a.want[iface] = map[string][]uint16{}
	}
	a.want[iface][tunnel] = codes
	a.subs[tunnel] = wake
}

func (a *accessDHCP) release(tunnel string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	delete(a.subs, tunnel)
	for iface, m := range a.want {
		if delete(m, tunnel); len(m) == 0 {
			delete(a.want, iface)
			delete(a.opts, iface)
		}
	}
}

// codes are the options to ask for on an interface, in order.
func (a *accessDHCP) codes(iface string) []uint16 {
	a.mu.Lock()
	defer a.mu.Unlock()
	set := map[uint16]bool{}
	for _, cs := range a.want[iface] {
		for _, c := range cs {
			set[c] = true
		}
	}
	return slices.Sorted(maps.Keys(set))
}

// learned stores the wanted options of a reply; nil forgets them (the client stopped).
func (a *accessDHCP) learned(iface string, m *dh6Msg) {
	codes := a.codes(iface)
	if len(codes) == 0 {
		return
	}
	got := map[uint16][]byte{}
	if m != nil {
		for _, c := range append(codes, o6DNS) {
			n := 0
			for _, o := range m.Opts {
				if o.Code == c && (c == o6S46ContMAPE || c == o6S46ContMAPT) {
					// one per domain (RFC 7598 section 4): kept as options
					if got[c] = appendDH6Opts(got[c], []dh6Opt{o}); len(got[c]) > 1<<14 {
						delete(got, c)
						break
					}
				} else if o.Code == c {
					got[c] = slices.Clone(o.Data)
					n++
				}
			}
			if n > 1 { // each of them may appear once (RFC 6334 section 5)
				delete(got, c)
			}
		}
	}
	a.store(iface, got)
}

// dhcp4Key is an interface's place in accessDHCP for the options of DHCPv4.
func dhcp4Key(iface string) string { return "4:" + iface }

// learned4 is learned for a DHCPv4 lease; nil when it is gone.
func (a *accessDHCP) learned4(iface string, opts map[byte][]byte) {
	key := dhcp4Key(iface)
	codes := a.codes(key)
	if len(codes) == 0 {
		return
	}
	got := map[uint16][]byte{}
	for _, c := range codes {
		if v := opts[byte(c)]; v != nil {
			got[c] = slices.Clone(v)
		}
	}
	a.store(key, got)
}

func (a *accessDHCP) store(iface string, got map[uint16][]byte) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.want[iface] == nil {
		return // released meanwhile
	}
	a.opts[iface] = got
	for _, ch := range a.subs {
		select {
		case ch <- struct{}{}:
		default:
		}
	}
}

// option is an option of the last reply, nil when there is none.
func (a *accessDHCP) option(iface string, code uint16) []byte {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.opts[iface][code]
}

const (
	o6InfoRefresh = 32
	o6AFTR        = 64
)

// infoRequest is an Information-request for options (RFC 8415 section 18.2.6).
func infoRequest(duid []byte, codes []uint16, elapsed time.Duration) *dh6Msg {
	m := &dh6Msg{Type: dh6InfoRequest, XID: randXID() & 0xffffff}
	m.add(o6ClientID, duid)
	m.add(o6Elapsed, binary.BigEndian.AppendUint16(nil, uint16(min(elapsed/(10*time.Millisecond), 0xffff))))
	var oro []byte
	for _, c := range append(slices.Clone(codes), o6DNS, o6InfoRefresh) {
		oro = binary.BigEndian.AppendUint16(oro, c)
	}
	m.add(o6ORO, oro)
	return m
}

// infoReply accepts the server's answer to m.
func infoReply(b []byte, m *dh6Msg) (*dh6Msg, bool) {
	r, err := parseDH6(b)
	if err != nil || r.Type != dh6Reply || r.XID != m.XID || len(r.get(o6ServerID)) == 0 ||
		r.get(o6ClientID) != nil && !bytesEqual(r.get(o6ClientID), m.get(o6ClientID)) {
		return nil, false
	}
	return r, true
}

// infoRefresh is when to ask again: the server's time within 10 minutes and a day.
func infoRefresh(r *dh6Msg) time.Duration {
	d := 24 * time.Hour
	if v := r.get(o6InfoRefresh); len(v) == 4 {
		d = min(d, max(600*time.Second, time.Duration(binary.BigEndian.Uint32(v))*time.Second))
	}
	return d
}

// runInfoClient asks for the options where no prefix delegation client runs, whose
// replies carry them otherwise.
func (r *Router) runInfoClient(ctx context.Context, iface string) {
	backoff, start := time.Second, time.Now()
	for ctx.Err() == nil {
		wait := backoff
		if w := r.wanOf(iface); w != nil && w.cfg.DHCPv6PD {
			wait = 10 * time.Second // it owns the port
		} else if rep, err := r.askInfo(ctx, iface, start); err == nil {
			r.access.learned(iface, rep)
			wait, backoff, start = infoRefresh(rep), time.Second, time.Now().Add(infoRefresh(rep))
		} else {
			slog.Debug("dhcpv6 information-request", "if", iface, "err", err)
			backoff = min(2*backoff, 2*time.Minute)
		}
		if !sleepCtx(ctx, wait) {
			return
		}
	}
}

func (r *Router) askInfo(ctx context.Context, iface string, start time.Time) (*dh6Msg, error) {
	ifc, err := net.InterfaceByName(iface)
	if err != nil {
		return nil, err
	}
	conn, err := listenUDP6Device(iface, 546)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	defer context.AfterFunc(ctx, func() { conn.Close() })()
	m := infoRequest(duidLL(ifc.HardwareAddr), r.access.codes(iface), max(0, time.Since(start)))
	if _, err := conn.WriteTo(m.encode(), &net.UDPAddr{IP: allDHCPServers.AsSlice(), Port: 547, Zone: iface}); err != nil {
		return nil, err
	}
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 2048)
	for {
		n, _, err := conn.ReadFrom(buf)
		if err != nil {
			return nil, err
		}
		if rep, ok := infoReply(buf[:n], m); ok {
			return rep, nil
		}
	}
}

// ---------------------------------------------------------------------------
// the runner

// accessOps is the kernel's side; tests replace it.
type accessOps interface {
	uplink(name string) (accessUplink, bool)
	isUp(name string) (up bool, index int)
	setUp(name string, up bool) error
	ip(args ...string) error
	sysctl(key, val string) (old string, err error)
	newCLATFast(index int, s clatSnap) (clatFast, error)
	nft(script string) error
	flushNAT(a netip.Addr) // connections translated to an address
}

// clatFast is the eBPF program of a CLAT device.
type clatFast interface {
	load(s clatSnap) error
	counters() (v6to4, v4to6 uint64)
	close()
}

// accessEnv is what a runner asks the rest of the router.
type accessEnv struct {
	conf      func() (InterfaceConf, bool)                                 // the interface as configured now
	uplink    func(source string) string                                   // accessUplinkName
	delegated func(iface string) netip.Prefix                              // the prefix of the DHCPv6 client
	option    func(iface string, code uint16) []byte                       // DHCPv6
	lookup    func(ctx context.Context, host string) ([]netip.Addr, error) // AAAA records
	rib       func(vrf string) *MainRIB
	config    func() *Config
	general   func(tunnel string, p netip.Prefix) map[sixrdLAN]bool // sixrd.go
	number    func(iface string, a netip.Prefix, valid, pref time.Duration) error
}

// accessTunnel runs one interface.
type accessTunnel struct {
	name string
	env  accessEnv
	ops  accessOps
	wake chan struct{}
	log  *slog.Logger

	x    *clatXlat // CLAT
	fast clatFast

	mu       sync.Mutex
	st       accessStatus
	ras      pref64Table
	dnsPLAT  netip.Prefix
	resolved map[string]netip.Addr // the far end by name

	cur     clatPlan // applied
	curDS   dsPlan
	curMAP  *mapPlan
	cur6    *sixrdPlan
	lans    map[sixrdLAN]time.Time // 6rd: when numbered
	bounce  bool                   // set the device down and up: its routes have changed
	index   int
	routes  []accessBack // in the RIB
	want    []accessBack
	proxied accessProxy
	noFast  string
}

type accessBack struct {
	VRF    string
	Prefix netip.Prefix
	Index  int
	Type   string // as Route.Type
}

type accessProxy struct {
	Addr  netip.Addr
	Iface string
	Old   string // proxy_ndp before
}

// accessStatus is what show tunnel and /api/tunnels report.
type accessStatus struct {
	Uplink      string            `json:"uplink,omitempty"`
	Problem     string            `json:"problem,omitempty"` // why the interface is down
	Local       string            `json:"local,omitempty"`   // DS-Lite: the B4's address; CLAT: its prefix or address
	Remote      string            `json:"remote,omitempty"`  // DS-Lite: the AFTR; CLAT: the NAT64 prefix
	LearnedFrom string            `json:"learned_from,omitempty"`
	RemoteName  string            `json:"remote_name,omitempty"`
	MTU         int               `json:"ipv4_mtu,omitempty"`
	FastPath    string            `json:"fast_path,omitempty"`
	LookupError string            `json:"lookup_error,omitempty"`
	IPv4        string            `json:"ipv4,omitempty"`      // MAP: the address, shared or not, or prefix
	Ports       string            `json:"ports,omitempty"`     // MAP: the port set
	Delegated   string            `json:"delegated,omitempty"` // MAP: the prefix the rule was read with; 6rd: the customer's prefix
	SixRD       *sixrdStatus      `json:"six_rd,omitempty"`
	Counters    map[string]uint64 `json:"counters,omitempty"`
}

var accessTunnels = struct {
	sync.Mutex
	m map[string]*accessTunnel
}{m: map[string]*accessTunnel{}}

func accessStatusOf(name string) *accessStatus {
	accessTunnels.Lock()
	t := accessTunnels.m[name]
	accessTunnels.Unlock()
	if t == nil {
		return nil
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	st := t.st
	if x := t.x; x != nil {
		c := &x.stats
		st.Counters = map[string]uint64{"ipv4_in": c.in4.Load(), "ipv6_out": c.out6.Load(), "ipv6_in": c.in6.Load(), "ipv4_out": c.out4.Load(),
			"dropped": c.dropped.Load(), "too_big": c.tooBig.Load(), "fragmented": c.fragmented.Load()}
		if t.fast != nil {
			st.Counters["fast_ipv6_to_ipv4"], st.Counters["fast_ipv4_to_ipv6"] = t.fast.counters()
		}
	}
	return &st
}

func newAccessTunnel(name string, env accessEnv, ops accessOps) *accessTunnel {
	return &accessTunnel{name: name, env: env, ops: ops, wake: make(chan struct{}, 1), resolved: map[string]netip.Addr{}, log: slog.With("if", name)}
}

func (t *accessTunnel) poke() {
	select {
	case t.wake <- struct{}{}:
	default:
	}
}

// step compares the state of the uplink with what is applied.
func (t *accessTunnel) step(now time.Time) {
	ic, ok := t.env.conf()
	if !ok || !ic.GRE.access() {
		return
	}
	g := ic.GRE
	name := g.Source
	if g.Mode != mode6RD { // which stands on the IPv4 side
		name = t.env.uplink(g.Source)
	}
	up, ok := t.ops.uplink(name)
	if !ok {
		up.Name = name
	}
	if src := g.Source; ok && src != name { // numbered from the delegated prefix
		s, sok := t.ops.uplink(src)
		if up.Addrs = s.Addrs; !sok {
			up.Addrs = nil
		}
	}
	up.Up = up.Up && ok
	up.Delegated = t.env.delegated(name)
	t.mu.Lock()
	defer t.mu.Unlock()
	t.st.Uplink = up.Name
	problem := ""
	isUp, index := t.ops.isUp(t.name)
	if index == 0 {
		t.st.Problem = "the device is missing"
		return
	}
	switch {
	case g.Mode == modeCLAT:
		problem = t.stepCLAT(ic, up, index, now)
	case g.isMAP():
		problem = t.stepMAP(ic, up, index)
	case g.Mode == mode6RD:
		problem = t.step6RD(ic, up, index, now)
	default:
		problem = t.stepDSLite(ic, up)
	}
	if problem != t.st.Problem {
		if problem != "" {
			t.log.Warn("tunnel line protocol down", "mode", g.mode().words, "reason", problem)
		} else {
			t.log.Info("tunnel line protocol up", "mode", g.mode().words, "local", t.st.Local, "remote", t.st.Remote)
		}
	}
	t.st.Problem = problem
	want := problem == "" && !ic.Shutdown
	if !want {
		t.syncRoutes(nil)
	}
	if want && isUp && t.bounce {
		if err := t.ops.setUp(t.name, false); err == nil {
			isUp = false
		}
	}
	t.bounce = false
	if want != isUp {
		if err := t.ops.setUp(t.name, want); err != nil {
			t.log.Warn("tunnel line protocol", "err", err)
		}
	}
	if want { // the kernel takes the route only when the device is up
		t.syncRoutes(t.want)
	}
}

func firstIPv4(ic InterfaceConf) netip.Addr {
	for _, s := range ic.Addresses {
		if p, err := netip.ParsePrefix(s); err == nil && p.Addr().Is4() {
			return p.Addr()
		}
	}
	return netip.Addr{}
}

func (t *accessTunnel) stepCLAT(ic InterfaceConf, up accessUplink, index int, now time.Time) string {
	var plat netip.Prefix
	t.st.LearnedFrom = "configuration"
	if ic.GRE.NAT64Prefix == "" { // RFC 8781 section 5.1: advertisements win over DNS
		t.st.LearnedFrom = "router advertisement"
		if plat = t.ras.best(t.cur.Snap.plat, now); !plat.IsValid() {
			if plat = t.dnsPLAT; plat.IsValid() {
				t.st.LearnedFrom = "DNS (" + ipv4onlyName + ")"
			} else {
				t.st.LearnedFrom = ""
			}
		}
	}
	p := planCLAT(t.name, ic.GRE, firstIPv4(ic), up, plat)
	t.want = []accessBack{{VRF: ic.VRF, Prefix: p.Snap.own, Index: index}}
	t.syncProxy(p.ProxyND, up.Name)
	if p.Problem != "" {
		t.x.snap.Store(nil)
		t.cur = p
		t.st.Local, t.st.Remote, t.st.MTU = "", "", 0
		return p.Problem
	}
	if p != t.cur || index != t.index {
		if t.cur.Snap.mtu6 != p.Snap.mtu6 || index != t.index {
			if err := t.ops.ip("link", "set", "dev", t.name, "mtu", fmt.Sprint(p.Snap.mtu6)); err != nil {
				return err.Error()
			}
		}
		s := p.Snap
		t.x.snap.Store(&s)
		t.loadFast(index, s)
		t.cur, t.index = p, index
		t.log.Info("464XLAT", "nat64-prefix", s.plat, "from", t.st.LearnedFrom, "source", s.own, "ipv4-mtu", s.mtu4())
	}
	t.st.Local, t.st.Remote, t.st.MTU = p.Snap.own.String(), p.Snap.plat.String(), p.Snap.mtu4()
	if p.Snap.own.Bits() == 128 {
		t.st.Local = p.Snap.own.Addr().String()
	}
	t.st.FastPath = "ebpf"
	if t.fast == nil {
		t.st.FastPath = "none: " + t.noFast
	}
	return ""
}

// loadFast puts the eBPF program for s in front of the translator. The old one must not
// stay when it cannot be replaced: it translates with the old addresses.
func (t *accessTunnel) loadFast(index int, s clatSnap) {
	if t.fast != nil && index == t.index {
		if err := t.fast.load(s); err == nil {
			return
		} else {
			t.log.Warn("cannot reload the eBPF fast path", "err", err)
		}
	}
	if t.fast != nil {
		t.fast.close()
		t.fast = nil
	}
	f, err := t.ops.newCLATFast(index, s)
	if err != nil {
		if t.noFast != err.Error() {
			t.log.Warn("no eBPF fast path, translating every packet in user space", "err", err)
		}
		t.noFast = err.Error()
		return
	}
	t.fast, t.noFast = f, ""
}

// syncRoutes keeps the routes into the interface, and those it needs otherwise.
func (t *accessTunnel) syncRoutes(want []accessBack) {
	keep := t.routes[:0:0]
	for _, o := range t.routes {
		if slices.Contains(want, o) {
			keep = append(keep, o)
		} else if m := t.env.rib(o.VRF); m != nil {
			m.Delete(protoAccess, o.Prefix)
		}
	}
	for _, w := range want {
		if slices.Contains(keep, w) || slices.ContainsFunc(keep, func(o accessBack) bool { return o.VRF == w.VRF && o.Prefix == w.Prefix }) {
			continue
		}
		if m := t.env.rib(w.VRF); m != nil {
			m.Set(&Route{Prefix: w.Prefix, Ifindex: w.Index, Proto: protoAccess, Distance: 1, Type: w.Type})
			keep = append(keep, w)
		}
	}
	t.routes = keep
}

// syncProxy answers neighbor discovery for an address in the uplink's own /64.
func (t *accessTunnel) syncProxy(a netip.Addr, iface string) {
	if a == t.proxied.Addr && (iface == t.proxied.Iface || !a.IsValid()) {
		return
	}
	if o := t.proxied; o.Addr.IsValid() {
		_ = t.ops.ip("-6", "neigh", "del", "proxy", o.Addr.String(), "dev", o.Iface)
		if o.Old == "0" {
			_, _ = t.ops.sysctl("net/ipv6/conf/"+o.Iface+"/proxy_ndp", "0")
		}
		t.proxied = accessProxy{}
	}
	if !a.IsValid() {
		return
	}
	old, err := t.ops.sysctl("net/ipv6/conf/"+iface+"/proxy_ndp", "1")
	if err == nil {
		err = t.ops.ip("-6", "neigh", "replace", "proxy", a.String(), "dev", iface)
	}
	if err != nil {
		t.log.Warn("the uplink does not answer for the tunnel's address", "address", a, "err", err)
		return
	}
	t.proxied = accessProxy{a, iface, old}
}

// wantsLookup is the name to look up now: ipv4only.arpa, or the far end's.
func (t *accessTunnel) wantsLookup() (host string, every time.Duration) {
	ic, ok := t.env.conf()
	if !ok || !ic.GRE.access() {
		return "", 0
	}
	if ic.GRE.isMAP() || ic.GRE.Mode == mode6RD {
		return "", 0
	}
	if ic.GRE.Mode == modeCLAT {
		if ic.GRE.NAT64Prefix != "" {
			return "", 0
		}
		return ipv4onlyName, accessLookup
	}
	host, _ = t.aftrName(ic.GRE)
	return host, tunnelResolveEvery
}

// lookedUp takes the answer to a lookup.
func (t *accessTunnel) lookedUp(host string, as []netip.Addr, err error) (ok bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if err == nil && host == ipv4onlyName {
		p, found := prefixFromIPv4Only(as)
		if t.dnsPLAT = p; !found {
			err = errors.New("the answer for " + ipv4onlyName + " holds no NAT64 prefix: the provider's DNS has no DNS64")
		}
	} else if err == nil {
		err = fmt.Errorf("%s has no usable IPv6 address", host)
		// keep the address in use while the name still has it
		if i := slices.Index(as, t.resolved[host]); i >= 0 {
			err = nil
		} else if i := slices.IndexFunc(as, usableAFTR); i >= 0 {
			t.resolved, err = map[string]netip.Addr{host: as[i]}, nil
		}
	}
	t.st.LookupError = ""
	if err != nil { // the last good answer stays in use
		t.st.LookupError = err.Error()
	}
	return err == nil
}

// run drives the interface until ctx ends.
func (t *accessTunnel) run(ctx context.Context) error {
	accessTunnels.Lock()
	accessTunnels.m[t.name] = t
	accessTunnels.Unlock()
	defer func() {
		accessTunnels.Lock()
		if accessTunnels.m[t.name] == t {
			delete(accessTunnels.m, t.name)
		}
		accessTunnels.Unlock()
		t.mu.Lock()
		defer t.mu.Unlock()
		t.syncRoutes(nil)
		t.syncProxy(netip.Addr{}, "")
		t.undoMAP()
		t.undo6RD()
	}()
	var done sync.WaitGroup
	defer done.Wait()
	ctx, stop := context.WithCancel(ctx)
	defer stop()
	done.Add(1)
	go func() { defer done.Done(); t.runLookups(ctx) }()
	tick := time.NewTicker(accessStep)
	defer tick.Stop()
	for {
		t.step(time.Now())
		select {
		case <-ctx.Done():
			return nil
		case <-tick.C:
		case <-t.wake:
		}
	}
}

func (t *accessTunnel) runLookups(ctx context.Context) {
	last, next, retry := "", time.Time{}, accessRetry
	for sleepCtx(ctx, 500*time.Millisecond) {
		host, every := t.wantsLookup()
		if host != last {
			last, next, retry = host, time.Time{}, accessRetry
		}
		if host == "" || time.Now().Before(next) {
			continue
		}
		lctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		as, err := t.env.lookup(lctx, host)
		cancel()
		if ctx.Err() != nil {
			return
		}
		if t.lookedUp(host, as, err) {
			next, retry = time.Now().Add(every), accessRetry
		} else {
			next, retry = time.Now().Add(retry), min(2*retry, accessLookupMax)
		}
		t.poke()
	}
}

// hearRA takes a router advertisement received on the uplink.
func (t *accessTunnel) hearRA(pkt []byte, now time.Time) {
	advs, err := parsePREF64Options(pkt)
	if err != nil || len(advs) == 0 {
		return
	}
	t.mu.Lock()
	t.ras.heard(advs, now)
	t.mu.Unlock()
	t.poke()
}

// listenRAs hears the uplink's router advertisements while the prefix is discovered.
func (t *accessTunnel) listenRAs(ctx context.Context, nd ndBackend) {
	for ; ctx.Err() == nil; sleepCtx(ctx, accessStep) {
		ic, ok := t.env.conf()
		if !ok || ic.GRE.NAT64Prefix != "" {
			continue
		}
		name := t.env.uplink(ic.GRE.Source)
		link, ok := nd.Link(name)
		if !ok || !link.Up {
			continue
		}
		conn, err := nd.Open(name, link.Index)
		if err != nil {
			t.log.Debug("464XLAT: router discovery", "uplink", name, "err", err)
			continue
		}
		t.listenOn(ctx, nd, conn, name, link)
	}
}

func (t *accessTunnel) listenOn(ctx context.Context, nd ndBackend, conn ndConn, name string, link ndLink) {
	var heard atomic.Bool
	gone := make(chan struct{})
	go func() {
		defer close(gone)
		buf := make([]byte, 2048)
		for {
			n, src, hops, err := conn.Recv(buf)
			if err != nil {
				return
			}
			if kind, ok := raFrom(buf[:n], src, hops); ok && kind == 134 {
				heard.Store(true)
				t.hearRA(buf[:n], time.Now())
			}
		}
	}()
	defer func() { conn.Close(); <-gone }()
	for i := 0; ; i++ {
		if !heard.Load() && i%4 == 0 && i < 12 && len(link.LL) > 0 { // RFC 4861 6.3.7: three, 4 s apart
			_ = conn.Send(link.LL[0], allRoutersLL, routerSolicit(link.MAC))
		}
		select {
		case <-ctx.Done():
			return
		case <-gone:
			return
		case <-time.After(time.Second):
		}
		l, ok := nd.Link(name)
		ic, cok := t.env.conf()
		if !ok || l.Index != link.Index || !cok || ic.GRE.NAT64Prefix != "" || t.env.uplink(ic.GRE.Source) != name {
			t.mu.Lock()
			t.ras = pref64Table{} // another link: its routers say something else
			t.mu.Unlock()
			return
		}
		if !l.Up {
			i = -1 // solicit again when it is back
			heard.Store(false)
		}
		link = l
	}
}

// lines are what show tunnel says below its table.
func (s *accessStatus) lines() []string {
	var out []string
	if s.Problem != "" {
		out = append(out, "line protocol down: "+s.Problem)
	} else {
		what, mtu := "IPv6 source", "IPv4 MTU"
		if s.SixRD != nil {
			what, mtu = "IPv4 source", "IPv6 MTU"
		}
		l := fmt.Sprintf("uplink %s, %s %s, far end %s", s.Uplink, what, s.Local, orStr(s.Remote, "none"))
		if s.RemoteName != "" {
			l += " (" + s.RemoteName + ")"
		}
		if s.LearnedFrom != "" {
			l += " from " + s.LearnedFrom
		}
		out = append(out, l+fmt.Sprintf(", %s %d", mtu, s.MTU))
	}
	if s.IPv4 != "" {
		out = append(out, strings.TrimSuffix(fmt.Sprintf("IPv4 %s from the prefix %s, %s", s.IPv4, s.Delegated, s.Ports), ", "))
	} else if s.Delegated != "" {
		out = append(out, "delegated prefix "+s.Delegated)
	}
	if s.LookupError != "" {
		out = append(out, "last lookup: "+s.LookupError)
	}
	if c := s.Counters; c != nil {
		out = append(out, fmt.Sprintf("translated in user space: %d to IPv6, %d to IPv4, %d dropped, %d fragmented, %d too big",
			c["ipv6_out"], c["ipv4_out"], c["dropped"], c["fragmented"], c["too_big"]))
	}
	if s.FastPath == "ebpf" {
		out = append(out, fmt.Sprintf("translated by eBPF: %d to IPv6, %d to IPv4", s.Counters["fast_ipv4_to_ipv6"], s.Counters["fast_ipv6_to_ipv4"]))
	} else if s.FastPath != "" {
		out = append(out, "eBPF fast path: "+s.FastPath)
	}
	return out
}

// ---------------------------------------------------------------------------
// the unit's part

// accessSpec is what the device has to be made anew for.
func (g *GREConfig) accessSpec(c *Config) any {
	type spec struct {
		Mode, VRF, DHCP string
		TTL, TOS        int
		Kernel, Relay   bool // MAP
	}
	s := spec{Mode: g.Mode, VRF: g.VRF, TTL: g.TTL, TOS: g.TOS}
	if g.Mode == modeDSLite && g.Destination == aftrFromDHCP {
		s.DHCP = accessUplinkName(c, g.Source)
	}
	if g.isMAP() {
		m := g.mapTunnel()
		if s.Kernel, s.Relay = g.mapKernelDevice(c), m.Relay; m.DHCP {
			s.DHCP = accessUplinkName(c, g.Source)
		}
	}
	if g.Mode == mode6RD && g.sixRD().FromLease {
		s.DHCP = g.Source
	}
	return s
}

// follow makes a DHCPv6 client ask for the options the tunnels need.
func (w *WAN) follow(a *accessDHCP) {
	iface := w.cfg.Interface
	w.codes6 = func() []uint16 { return a.codes(iface) }
	w.onReply6 = func(m *dh6Msg) { a.learned(iface, m) }
	w.renewNow = make(chan struct{}, 1)
	w.codes4 = func() []uint16 { return a.codes(dhcp4Key(iface)) }
	w.onLease4 = func(opts map[byte][]byte) { a.learned4(iface, opts) }
	w.renewNow4 = make(chan struct{}, 1)
}

// askAgain renews a running delegation now.
func (w *WAN) askAgain() {
	select {
	case w.renewNow <- struct{}{}:
	default:
	}
}

// askAgain4 renews a running DHCPv4 lease now.
func (w *WAN) askAgain4() {
	select {
	case w.renewNow4 <- struct{}{}:
	default:
	}
}

// accessTunnel opens the input policy for a tunnel: IPv4 in IPv6 from the AFTR (its
// address is in the "gre tunnel" rule when it is configured as one), and the answers to
// the DHCPv6 client that asks for its name.
func (a *allowList) accessTunnel(ic InterfaceConf) {
	g := ic.GRE
	if g.Mode == mode6RD { // from other customers and the relay, whom the kernel and guard6RD check
		in := ""
		if src, err := netip.ParseAddr(g.Source); err == nil {
			if in, err = nftPrefixMatch("daddr", src.String()); err != nil {
				return
			}
			in += " "
		} else {
			in = a.ifaces([]string{g.Source})
		}
		a.add("6rd", "%smeta nfproto ipv4 meta l4proto 41", in)
		return
	}
	learned := g.Destination == aftrFromDHCP || g.isMAP() && g.mapTunnel().DHCP
	if g.isMAP() {
		up := a.ifaces([]string{accessUplinkName(a.c, g.Source)})
		if g.mapKernelDevice(a.c) {
			a.add("map-e, the border relay", "%smeta nfproto ipv6 meta l4proto 4", up)
		}
		if learned {
			a.add("dhcpv6 client", "%sudp dport 546", up)
		}
		return
	}
	if g.Mode != modeDSLite || !g.hostDestination() {
		return
	}
	up := accessUplinkName(a.c, g.Source)
	in := ""
	if _, err := netip.ParseAddr(up); err == nil {
		if in, err = nftPrefixMatch("daddr", up); err != nil {
			return
		}
		in += " "
	} else if validIfname(up) == nil {
		in = a.ifaces([]string{up})
	}
	a.add("ds-lite, the AFTR given by name", "%smeta nfproto ipv6 meta l4proto 4", in)
	if learned {
		a.add("dhcpv6 client", "%sudp dport 546", in)
	}
}

// accessTUN creates a CLAT's device; tests replace it.
var accessTUN = openTUNDevice

// startAccess creates the interface of a tunnel in these modes and starts its runner.
func (r *Router) startAccess(uname, name string, g GREConfig) error {
	vrf := func() string {
		c := r.config()
		return c.vrfOf(name)
	}
	env := accessEnv{
		conf: func() (InterfaceConf, bool) {
			if ic := r.config().ifaceByName(name); ic != nil && ic.GRE != nil {
				return *ic, true
			}
			return InterfaceConf{}, false
		},
		uplink:    func(source string) string { return accessUplinkName(r.config(), source) },
		delegated: r.pdPrefixOf,
		option:    r.access.option,
		rib:       r.ribOf,
		config:    r.config,
		general:   func(tunnel string, p netip.Prefix) map[sixrdLAN]bool { return r.config().generalAddrs(tunnel, p) },
		number: func(iface string, a netip.Prefix, valid, pref time.Duration) error {
			return r.numberLAN(name, iface, a, valid, pref)
		},
	}
	env.lookup = func(ctx context.Context, host string) ([]netip.Addr, error) {
		c := r.config()
		in := vrf()
		ic := c.ifaceByName(name)
		if ic == nil || ic.GRE == nil {
			return nil, errors.New("interface removed")
		}
		if ic.GRE.Mode == modeDSLite {
			in = ic.GRE.VRF
		}
		return r.accessLookup(ctx, in, accessUplinkName(c, ic.GRE.Source), host)
	}
	t := newAccessTunnel(name, env, kernelAccess{})
	var dev io.ReadWriteCloser
	if g.accessTUN(r.target) {
		var err error
		if dev, err = accessTUN(name); err != nil {
			return err
		}
		t.x = newCLATXlat()
		if err := greLink(execRunner, "set", "dev", name, "alias", greAlias); err != nil {
			dev.Close()
			return err
		}
	} else if g.Mode == mode6RD {
		if err := g.create6RD(name, execRunner); err != nil {
			return err
		}
		// LAN prefixes hang on the device: its addresses stay when the uplink goes
		_ = writeSysctl("net/ipv6/conf/"+name+"/keep_addr_on_down", "1")
	} else if err := g.createDSLite(name, execRunner); err != nil {
		return err
	}
	r.onStop(uname, func() {
		if dev != nil {
			dev.Close() // the device goes with it
			t.mu.Lock()
			defer t.mu.Unlock()
			if t.fast != nil {
				t.fast.close()
				t.fast = nil
			}
			return
		}
		if err := greLink(execRunner, "delete", "dev", name); err != nil {
			slog.Warn("tunnel cleanup", "if", name, "err", err)
		}
	})
	if dev != nil {
		go pumpCLAT(t.x, dev, t.log)
	}
	if g.Mode == modeCLAT {
		r.launch(uname, "464xlat discovery "+name, func(ctx context.Context) error {
			t.listenRAs(ctx, realND)
			return nil
		})
	}
	if g.Mode == mode6RD && g.sixRD().FromLease {
		r.access.require(name, dhcp4Key(g.Source), []uint16{opt6RD}, t.wake)
		r.onStop(uname, func() { r.access.release(name) })
		if w := r.wanOf(g.Source); w != nil {
			w.askAgain4()
		}
	}
	if m := g.isMAP() && g.mapTunnel().DHCP; m || g.Mode == modeDSLite && g.Destination == aftrFromDHCP {
		iface, code := accessUplinkName(r.target, g.Source), uint16(o6AFTR)
		if m {
			code = mapContainer(g.Mode)
		}
		r.access.require(name, iface, []uint16{code}, t.wake)
		r.onStop(uname, func() { r.access.release(name) })
		if w := r.wanOf(iface); w != nil {
			w.askAgain() // the client runs already and did not ask for the option
		}
		r.launch(uname, "dhcpv6 options "+name, func(ctx context.Context) error {
			r.runInfoClient(ctx, iface)
			return nil
		})
	}
	r.launch(uname, "tunnel "+name, t.run)
	return nil
}

// pumpCLAT moves packets between the device and the translator until it is closed.
func pumpCLAT(x *clatXlat, dev io.ReadWriter, log *slog.Logger) {
	buf, out := make([]byte, 65536), make([]byte, 65536+64)
	for {
		n, err := dev.Read(buf)
		if err != nil {
			return
		}
		x.handle(buf[:n], out, func(p []byte) {
			if _, err := dev.Write(p); err != nil {
				log.Debug("tunnel: write", "err", err)
			}
		})
	}
}

// accessLookup finds the IPv6 addresses of a name the provider gave or defined: with the
// router's DNS forwarder (without its own DNS64), then with the servers the uplink's
// DHCPv6 named, then with the system's resolver.
func (r *Router) accessLookup(ctx context.Context, vrf, uplink, host string) ([]netip.Addr, error) {
	if d := r.dnsServer(); d != nil {
		if as, err := d.lookupAAAA(ctx, vrf, host); err == nil {
			return as, nil
		}
	}
	var servers []netip.Addr
	if w := r.wanOf(uplink); w != nil {
		servers = w.upstreamDNS()
	}
	if len(servers) == 0 {
		servers = dnsFromDH6(&dh6Msg{Opts: []dh6Opt{{o6DNS, r.access.option(uplink, o6DNS)}}})
	}
	res := &net.Resolver{PreferGo: true}
	var d net.Dialer
	if vrf != "" {
		d.Control = bindToDevice(vrf)
	}
	var next atomic.Uint32
	res.Dial = func(ctx context.Context, network, address string) (net.Conn, error) {
		if len(servers) > 0 {
			address = net.JoinHostPort(servers[int(next.Add(1)-1)%len(servers)].String(), "53")
		}
		return d.DialContext(ctx, network, address)
	}
	as, err := res.LookupNetIP(ctx, "ip6", strings.TrimSuffix(host, ".")+".")
	var de *net.DNSError
	if errors.As(err, &de) && len(servers) > 0 { // it names the system's server otherwise
		err = fmt.Errorf("%s: no answer from %v: %s", host, servers, de.Err)
	}
	return as, err
}

// lookupAAAA asks the forwarder's upstream servers, or its cache, for a VRF's default
// view. The forwarder's own DNS64 and local zones take no part.
func (d *DNSServer) lookupAAAA(ctx context.Context, vrf, host string) ([]netip.Addr, error) {
	p := d.plan.Load()
	q, err := nameWire(host)
	if err != nil {
		return nil, err
	}
	m, _ := d.forwarded(ctx, p, p.viewSel(vrf, "default"), q, dnsTypeAAAA, dnsClassIN, false, true)
	if m.rcode() != rcodeOK {
		return nil, fmt.Errorf("%s: DNS error %d", host, m.rcode())
	}
	var out []netip.Addr
	for _, rr := range m.Answer {
		if a, ok := netip.AddrFromSlice(rr.Data); ok && rr.Type == dnsTypeAAAA && a.Is6() {
			out = append(out, a)
		}
	}
	return out, nil
}

// accessForwardRules let the IPv6 side of a CLAT or MAP interface, which the router
// translates or encapsulates itself, through the forward chain: the policy sees the IPv4 side, as traffic of the tunnel interface. The translator refuses what is
// not between the router's own and the NAT64 prefix.
func accessForwardRules(c *Config) []string {
	var out []string
	for _, ic := range c.Interfaces {
		if ic.GRE == nil || !ic.GRE.accessTUN(c) {
			continue
		}
		what := "464xlat"
		if ic.GRE.isMAP() {
			what = ic.GRE.Mode
		}
		in, dev := "iifname", nftQuote(ic.Name)
		if ic.VRF != "" {
			in = "meta sdifname" // past routing, iifname is the VRF device
		}
		out = append(out, fmt.Sprintf("oifname %s meta nfproto ipv6 counter accept comment %q", dev, what),
			fmt.Sprintf("%s %s meta nfproto ipv6 counter accept comment %q", in, dev, what))
	}
	return out
}

// upstreamAddrs reads /proc/net/if_inet6: an interface's usable global addresses, in an
// order that stays the same: configured before autoconfigured, unique local ones last.
func upstreamAddrs(s, name string) []netip.Prefix {
	const temporary, dadFailed, deprecated, tentative, permanent = 0x01, 0x08, 0x20, 0x40, 0x80
	type addr struct {
		p    netip.Prefix
		rank int
	}
	var as []addr
	for _, l := range strings.Split(s, "\n") {
		f := strings.Fields(l)
		if len(f) != 6 || f[5] != name || f[3] != "00" {
			continue
		}
		b, err := hex.DecodeString(f[0])
		bits, err2 := strconv.ParseUint(f[2], 16, 8)
		flags, err3 := strconv.ParseUint(f[4], 16, 32)
		a, ok := netip.AddrFromSlice(b)
		if err != nil || err2 != nil || err3 != nil || !ok || bits > 128 || flags&(temporary|dadFailed|deprecated|tentative) != 0 {
			continue
		}
		rank := 0
		if flags&permanent == 0 {
			rank = 1
		}
		if a.IsPrivate() {
			rank += 2
		}
		as = append(as, addr{netip.PrefixFrom(a, int(bits)), rank})
	}
	slices.SortFunc(as, func(x, y addr) int { return cmp.Or(x.rank-y.rank, x.p.Addr().Compare(y.p.Addr())) })
	var out []netip.Prefix
	for _, a := range as {
		out = append(out, a.p)
	}
	return out
}
