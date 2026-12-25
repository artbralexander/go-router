package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"log/slog"
	"math/rand"
	"net"
	"net/netip"
	"slices"
	"sort"
	"sync"
	"time"
)

// ============================================================================
// IPv6 Router Advertisement daemon (RFC 4861, RFC 4862 SLAAC, RFC 8106 RDNSS):
// periodic unsolicited RAs to ff02::1 plus solicited RAs in reply to RS.
// ============================================================================

type RAConfig struct {
	Interfaces []RAIfaceConf `json:"interfaces"`
}

type RAIfaceConf struct {
	Name      string   `json:"name"`
	Address   string   `json:"address"`
	Prefixes  []string `json:"prefixes"` // on-link + autonomous (SLAAC) prefixes; default: the interface's /64s
	RDNSS     []string `json:"rdnss"`
	Interval  int      `json:"interval"` // max seconds between unsolicited RAs (default 200)
	Lifetime  int      `json:"router_lifetime"`
	MTU       int      `json:"mtu"`
	Managed   bool     `json:"managed"` // M flag (DHCPv6 for addresses)
	Other     bool     `json:"other"`   // O flag (DHCPv6 for other config)
	NoDefault bool     `json:"no_default_route"`
	RDNSSSelf bool     `json:"rdnss_self"` // advertise the router's own address as DNS server
	// NAT64Prefix is sent in a PREF64 option (RFC 8781), so hosts can synthesize
	// IPv6 addresses for IPv4 ones without DNS64.
	NAT64Prefix string `json:"nat64_prefix,omitempty"`

	PrefixOpts  []RAPrefixConf `json:"prefix_options,omitempty"` // prefixes with their own lifetimes or flags
	MinInterval int            `json:"min_interval,omitempty"`   // seconds; default a third of Interval
	Preference  string         `json:"router_preference,omitempty"`
	Suppress    string         `json:"suppress,omitempty"` // "periodic" (answer solicitations only) or "all"
	DNSSL       []string       `json:"dnssl,omitempty"`
	Routes      []RARouteConf  `json:"routes,omitempty"`
}

// pref64Codes maps a NAT64 prefix length to its PREF64 prefix length code.
var pref64Codes = map[int]uint16{96: 0, 64: 1, 56: 2, 48: 3, 40: 4, 32: 5}

// appendPREF64 adds a PREF64 option (RFC 8781). The lifetime is in seconds; it is
// sent in units of 8 seconds, rounded up, at most 65528.
func appendPREF64(b []byte, p netip.Prefix, lifetime time.Duration) []byte {
	scaled := min((uint32(lifetime/time.Second)+7)/8, 8191)
	b = append(b, 38, 2)
	b = binary.BigEndian.AppendUint16(b, uint16(scaled)<<3|pref64Codes[p.Bits()])
	a := p.Masked().Addr().As16()
	return append(b, a[:12]...)
}

// icmp6Conn is a per-interface raw ICMPv6 socket.
type icmp6Conn interface {
	Send(dst netip.Addr, pkt []byte) error
	Recv(buf []byte) ([]byte, netip.Addr, error)
	Close() error
}

var allNodes = netip.MustParseAddr("ff02::1")

type raIface struct {
	name     string // fixed; ifc is replaced once the interface is usable
	cfg      RAIfaceConf
	ifc      *ifaceInfo
	prefixes []netip.Prefix
	rdnss    []netip.Addr
	pref64   netip.Prefix
	interval time.Duration
	lifetime uint16
	mtu      uint32

	static      []raPrefix // prefixes with their own lifetimes or flags
	routes      []raRoute
	dnssl       []byte // encoded search list
	minInterval time.Duration

	mu      sync.Mutex
	dynamic map[netip.Prefix]*raDynPrefix // learned from DHCPv6-PD
	kick    chan struct{}
}

type raDynPrefix struct {
	valid, pref time.Time // absolute expiry; zero valid = withdrawn (advertise lifetime 0)
	withdrawn   int       // RAs left to send with lifetime 0
}

// setDynamic adds, refreshes or (valid == 0) deprecates a delegated prefix.
func (r *raIface) setDynamic(p netip.Prefix, valid, pref time.Duration, now time.Time) {
	r.mu.Lock()
	if r.dynamic == nil {
		r.dynamic = map[netip.Prefix]*raDynPrefix{}
	}
	if valid <= 0 {
		if d := r.dynamic[p]; d != nil {
			d.valid, d.pref, d.withdrawn = time.Time{}, time.Time{}, 3
		}
	} else {
		r.dynamic[p] = &raDynPrefix{valid: now.Add(valid), pref: now.Add(pref)}
	}
	r.mu.Unlock()
	if r.kick != nil {
		select {
		case r.kick <- struct{}{}:
		default:
		}
	}
}

func appendPrefixInfo(b []byte, p netip.Prefix, valid, pref uint32) []byte {
	b = append(b, 3, 4, byte(p.Bits()), 0xc0) // L + A flags
	b = binary.BigEndian.AppendUint32(b, valid)
	b = binary.BigEndian.AppendUint32(b, pref)
	b = binary.BigEndian.AppendUint32(b, 0)
	a := p.Masked().Addr().As16()
	return append(b, a[:]...)
}

// buildRA assembles a Router Advertisement (checksum is filled in by the kernel).
func (r *raIface) buildRA() []byte { return r.buildRAAt(time.Now()) }

func (r *raIface) buildRAAt(now time.Time) []byte {
	lifetime := r.lifetime
	b := []byte{134, 0, 0, 0, 64, 0}
	if r.cfg.Managed {
		b[5] |= 0x80
	}
	if r.cfg.Other {
		b[5] |= 0x40
	}
	if lifetime != 0 {
		b[5] |= raPrf(r.cfg.Preference) << 3 // RFC 4191 2.2: 0 when not a default router
	}
	b = binary.BigEndian.AppendUint16(b, lifetime)
	b = binary.BigEndian.AppendUint32(b, 0) // reachable time
	b = binary.BigEndian.AppendUint32(b, 0) // retrans timer
	if len(r.ifc.MAC) == 6 {
		b = append(b, 1, 1) // source link-layer address
		b = append(b, r.ifc.MAC...)
	}
	if r.mtu > 0 {
		b = append(b, 5, 1, 0, 0)
		b = binary.BigEndian.AppendUint32(b, r.mtu)
	}
	rdnss := append(slices.Clone(r.rdnss), r.selfDNS(now)...)
	for _, p := range r.prefixes {
		b = appendPrefixInfo(b, p, 2592000, 604800)
	}
	for _, x := range r.static {
		b = appendPrefixOpt(b, x)
	}
	r.mu.Lock()
	dyn := make([]netip.Prefix, 0, len(r.dynamic))
	for p := range r.dynamic {
		dyn = append(dyn, p)
	}
	sort.Slice(dyn, func(i, j int) bool { return dyn[i].Addr().Less(dyn[j].Addr()) })
	for _, p := range dyn {
		d := r.dynamic[p]
		if d.valid.IsZero() || !now.Before(d.valid) {
			b = appendPrefixInfo(b, p, 0, 0)
			if d.withdrawn--; d.withdrawn <= 0 {
				delete(r.dynamic, p)
			}
			continue
		}
		secs := func(t time.Time) uint32 { return uint32(max(t.Sub(now), 0) / time.Second) }
		b = appendPrefixInfo(b, p, secs(d.valid), secs(d.pref))
	}
	r.mu.Unlock()
	if r.pref64.IsValid() {
		// RFC 8781: at least three times the longest interval between advertisements
		b = appendPREF64(b, r.pref64, 3*r.interval)
	}
	if len(rdnss) > 0 {
		b = append(b, 25, byte(1+2*len(rdnss)), 0, 0)
		b = binary.BigEndian.AppendUint32(b, uint32(r.interval/time.Second)*3)
		for _, d := range rdnss {
			a := d.As16()
			b = append(b, a[:]...)
		}
	}
	if len(r.dnssl) > 0 {
		b = appendDNSSL(b, r.dnssl, uint32(r.interval/time.Second)*3)
	}
	for _, rt := range r.routes {
		b = appendRouteInfo(b, rt)
	}
	return b
}

type RADaemon struct {
	ifaces   []*raIface
	now      func() time.Time
	log      *slog.Logger
	openSock func(*ifaceInfo) (icmp6Conn, error)
	resolve  func(name string) (*ifaceInfo, error)
	retry    time.Duration
	stale    func(*ifaceInfo) bool // the socket's device or address is not there any more

	OnDNSChange func() // DNSAddrs changed (a delegated prefix came or went)
}

func newRADaemon(cfg *RAConfig) (*RADaemon, error) {
	d := &RADaemon{log: slog.With("svc", "ra"), openSock: openICMPv6Socket, now: time.Now,
		resolve: resolveIface6, retry: 500 * time.Millisecond, stale: raStale}
	for _, c := range cfg.Interfaces {
		info, err := resolveIface(c.Name, c.Address)
		// A LAN numbered by PD may have only a link-local address at startup.
		if err != nil && c.Address == "" && c.Name != "" {
			info, err = pendingIface6(c.Name)
		}
		if err != nil {
			return nil, fmt.Errorf("ra: %w", err)
		}
		r := &raIface{cfg: c, name: info.Name, ifc: info, interval: time.Duration(c.Interval) * time.Second, mtu: uint32(c.MTU),
			kick: make(chan struct{}, 1)}
		if r.interval == 0 {
			r.interval = 200 * time.Second
		}
		r.lifetime = uint16(c.Lifetime)
		if r.lifetime == 0 {
			r.lifetime = uint16(min(9000, 3*int(r.interval/time.Second)))
		}
		if c.NoDefault {
			r.lifetime = 0
		}
		for _, s := range c.Prefixes {
			p, err := netip.ParsePrefix(s)
			if err != nil || !p.Addr().Is6() {
				return nil, fmt.Errorf("ra %s: bad prefix %q", c.Name, s)
			}
			r.prefixes = append(r.prefixes, p.Masked())
		}
		if err := r.loadOptions(c); err != nil {
			return nil, fmt.Errorf("ra %s: %w", c.Name, err)
		}
		if len(c.Prefixes) == 0 && len(c.PrefixOpts) == 0 {
			for _, p := range info.Addr6 {
				if p.Bits() == 64 && !p.Addr().IsLinkLocalUnicast() {
					r.prefixes = append(r.prefixes, p.Masked())
				}
			}
		}
		for _, s := range c.RDNSS {
			a, err := netip.ParseAddr(s)
			if err != nil || !a.Is6() {
				return nil, fmt.Errorf("ra %s: bad rdnss %q", c.Name, s)
			}
			r.rdnss = append(r.rdnss, a)
		}
		if c.NAT64Prefix != "" {
			p, err := parsePREF64(c.NAT64Prefix)
			if err != nil {
				return nil, fmt.Errorf("ra %s: %w", c.Name, err)
			}
			r.pref64 = p
		}
		d.ifaces = append(d.ifaces, r)
	}
	return d, nil
}

func (d *RADaemon) Run(ctx context.Context) error {
	for _, r := range d.ifaces {
		go d.serve(ctx, r)
	}
	<-ctx.Done()
	return nil
}

// open makes the socket for one interface, looking the interface up again if it had no
// link-local address before, or again is set.
func (d *RADaemon) open(r *raIface, again bool) (icmp6Conn, error) {
	info := r.ifc
	if again || !info.LL.IsValid() {
		var err error
		if info, err = d.resolve(r.name); err != nil {
			return nil, err
		}
		r.mu.Lock()
		r.ifc = info
		r.mu.Unlock()
	}
	return d.openSock(info)
}

// serve advertises on one interface. It waits for the interface to be usable rather than
// failing: a link-local address cannot be bound while the kernel still checks it for
// duplicates, and a port without a cable has none.
func (d *RADaemon) serve(ctx context.Context, r *raIface) {
	for again := false; ctx.Err() == nil; again = true {
		d.serveOnce(ctx, r, again)
	}
}

// raStale reports whether an interface was made again since info was read, or lost the
// link-local address the socket sends from ("mac-address" moves it).
func raStale(info *ifaceInfo) bool {
	i, err := net.InterfaceByName(info.Name)
	if err != nil {
		return false // it may come back
	}
	return i.Index != info.Index || !bytes.Equal(i.HardwareAddr, info.MAC) || !slices.ContainsFunc(linkLocalAddrs(info.Name), func(p netip.Prefix) bool { return p.Addr() == info.LL.WithZone("") })
}

// watch ends ctx when the socket has to be made again.
func (d *RADaemon) watch(ctx context.Context, end func(), r *raIface) {
	if d.stale == nil {
		return
	}
	t := time.NewTicker(4 * d.retry)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		if d.stale(r.ifc) {
			d.log.Info("the interface is a new one or has another address", "if", r.name)
			end()
			return
		}
	}
}

// serveOnce is serve until the interface is another one.
func (d *RADaemon) serveOnce(ctx context.Context, r *raIface, again bool) {
	ctx, end := context.WithCancel(ctx)
	defer end()
	var conn icmp6Conn
	for waiting := false; ; waiting = true {
		var err error
		if conn, err = d.open(r, again); err == nil {
			break
		}
		if !waiting {
			d.log.Info("waiting for the interface", "if", r.name, "err", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(d.retry):
		}
	}
	d.log.Info("advertising", "if", r.name, "prefixes", r.prefixes, "interval", r.interval)
	go d.listen(conn, r)
	go d.watch(ctx, end, r)
	d.periodic(ctx, conn, r)
	// No final advertisement with lifetime 0: the unit restarts on any change of its
	// settings, and hosts would drop their default route each time.
	conn.Close()
}

func (d *RADaemon) periodic(ctx context.Context, conn icmp6Conn, r *raIface) {
	// RFC 4861 6.2.4: the first few advertisements are sent faster
	initial := 3
	for {
		if r.cfg.Suppress == "" {
			if err := conn.Send(allNodes, r.buildRA()); err != nil {
				d.log.Warn("send", "if", r.name, "err", err)
			}
		}
		wait := r.nextWait(rand.Int63n)
		if initial > 0 {
			initial--
			wait = min(wait, 16*time.Second)
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		case <-r.kick: // prefixes changed: advertise now
		}
	}
}

func (d *RADaemon) listen(conn icmp6Conn, r *raIface) {
	buf := make([]byte, 1500)
	for {
		pkt, src, err := conn.Recv(buf)
		if err != nil {
			return
		}
		if len(pkt) < 8 || pkt[0] != 133 || r.cfg.Suppress == "all" { // Router Solicitation
			continue
		}
		dst := allNodes
		if src.IsValid() && !src.IsUnspecified() {
			dst = src
		}
		d.log.Info("router solicitation", "if", r.name, "from", src)
		if err := conn.Send(dst, r.buildRA()); err != nil {
			d.log.Warn("send", "if", r.name, "err", err)
		}
	}
}

// selfDNS is the router's own addresses the RA names as DNS servers (RDNSSSelf): on
// each advertised on-link prefix the interface's address in it, and <prefix>::1 on
// each delegated prefix, which the PD client assigns.
func (r *raIface) selfDNS(now time.Time) []netip.Addr {
	if !r.cfg.RDNSSSelf {
		return nil
	}
	var out []netip.Addr
	r.mu.Lock()
	defer r.mu.Unlock()
	own := func(p netip.Prefix) {
		for _, a := range r.ifc.Addr6 {
			if p.Contains(a.Addr()) {
				out = append(out, a.Addr())
				return
			}
		}
	}
	for _, p := range r.prefixes {
		own(p)
	}
	for _, x := range r.static {
		if x.onLink {
			own(x.p)
		}
	}
	dyn := make([]netip.Prefix, 0, len(r.dynamic))
	for p, d := range r.dynamic {
		if !d.valid.IsZero() && now.Before(d.valid) {
			dyn = append(dyn, p)
		}
	}
	slices.SortFunc(dyn, func(a, b netip.Prefix) int { return a.Addr().Compare(b.Addr()) })
	for _, p := range dyn {
		out = append(out, p.Addr().Next())
	}
	return out
}

// DNSAddrs is, per interface, the router's own addresses its RAs give hosts as DNS
// servers: where the DNS forwarder must listen. It changes with delegated prefixes;
// OnDNSChange (set before Run) is called after each such change.
func (d *RADaemon) DNSAddrs() map[string][]netip.Addr {
	out := map[string][]netip.Addr{}
	now := d.now()
	for _, r := range d.ifaces {
		if a := r.selfDNS(now); len(a) > 0 {
			out[r.name] = a
		}
	}
	return out
}

// SetPrefix is the DHCPv6-PD hook: advertise p on ifname (valid == 0 withdraws it).
func (d *RADaemon) SetPrefix(ifname string, p netip.Prefix, valid, pref time.Duration) {
	for _, r := range d.ifaces {
		if r.name == ifname {
			r.setDynamic(p, valid, pref, d.now())
			if d.OnDNSChange != nil && r.cfg.RDNSSSelf {
				d.OnDNSChange()
			}
			return
		}
	}
	d.log.Warn("delegated prefix for an interface without RA configured", "if", ifname, "prefix", p)
}

type RAStatus struct {
	Interface string   `json:"interface"`
	Prefixes  []string `json:"prefixes"`
	RDNSS     []string `json:"rdnss,omitempty"`
	NAT64     string   `json:"nat64_prefix,omitempty"`
	Interval  string   `json:"interval"`
	Lifetime  int      `json:"router_lifetime"`

	MinInterval string   `json:"min_interval,omitempty"`
	Preference  string   `json:"router_preference,omitempty"`
	Suppress    string   `json:"suppress,omitempty"`
	DNSSL       []string `json:"dnssl,omitempty"`
	Routes      []string `json:"routes,omitempty"`
	Managed     bool     `json:"managed,omitempty"` // M flag
	Other       bool     `json:"other,omitempty"`   // O flag
}

func (d *RADaemon) Status() []RAStatus {
	var out []RAStatus
	for _, r := range d.ifaces {
		s := RAStatus{Interface: r.name, Interval: r.interval.String(), Lifetime: int(r.lifetime)}
		if r.pref64.IsValid() {
			s.NAT64 = r.pref64.String()
		}
		for _, p := range r.prefixes {
			s.Prefixes = append(s.Prefixes, p.String())
		}
		for _, x := range r.static {
			t := fmt.Sprintf("%s valid %s preferred %s", x.p, lifetimeText(x.valid), lifetimeText(x.pref))
			if !x.onLink {
				t += " off-link"
			}
			if !x.auto {
				t += " no-autoconfig"
			}
			s.Prefixes = append(s.Prefixes, t)
		}
		if r.minInterval > 0 {
			s.MinInterval = r.minInterval.String()
		}
		s.Preference, s.Suppress, s.DNSSL = r.cfg.Preference, r.cfg.Suppress, r.cfg.DNSSL
		s.Managed, s.Other = r.cfg.Managed, r.cfg.Other
		for _, rt := range r.routes {
			s.Routes = append(s.Routes, fmt.Sprintf("%s preference %s lifetime %s", rt.p, map[byte]string{0: "medium", 1: "high", 3: "low"}[rt.prf], lifetimeText(rt.lifetime)))
		}
		r.mu.Lock()
		for p, dp := range r.dynamic {
			if !dp.valid.IsZero() {
				s.Prefixes = append(s.Prefixes, p.String()+" (delegated)")
			}
		}
		r.mu.Unlock()
		for _, a := range r.rdnss {
			s.RDNSS = append(s.RDNSS, a.String())
		}
		out = append(out, s)
	}
	return out
}

// parsePREF64 checks a prefix for the PREF64 option: an RFC 6052 length.
func parsePREF64(s string) (netip.Prefix, error) {
	p, err := netip.ParsePrefix(s)
	if _, ok := pref64Codes[p.Bits()]; err != nil || !p.Addr().Is6() || p.Addr().Is4In6() || !ok {
		return p, fmt.Errorf("nat64-prefix %s: need an IPv6 prefix of length 32, 40, 48, 56, 64 or 96", s)
	}
	return p.Masked(), nil
}
