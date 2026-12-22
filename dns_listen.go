package main

// Listening sockets of the forwarder, who may use it, and how fast.
//
// Listeners follow the configuration and the interfaces' addresses: "ip dns
// listen ADDR" binds that address, "ip dns listen interface IF" every address of
// IF, and with neither the forwarder listens on loopback and on the interfaces
// that DHCP, DHCPv6 and router advertisements serve (it is the DNS server they
// hand out). A listener in a VRF is bound to the VRF device. Every few seconds the
// addresses are read again, so delegated prefixes and late interfaces are picked
// up, and a listener that could not bind is tried again. "ip dns server vrf NAME"
// limits the forwarder to some VRFs (boundAddrs, boundIfs).
//
// Without "ip dns server access-group" only clients on a connected subnet of an
// interface that is not a WAN interface, and the router itself, get answers:
// everyone else gets REFUSED, so the router is never an open resolver.

import (
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"os"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"
)

// dnsMaxInFlight bounds the queries waiting for an upstream answer, per listener.
var dnsMaxInFlight = 256

// dnsRescan is how often listeners, LAN subnets and hosts files are looked at again.
var dnsRescan = 5 * time.Second

type dnsListener struct {
	addr   netip.AddrPort
	iface  string
	vrf    string
	state  string
	since  time.Time
	vrfIdx int
	cancel context.CancelFunc
	pc     net.PacketConn
	ln     net.Listener
}

// device is what the sockets are bound to: the VRF of an interface in one, else
// the interface itself, so that a listener on one LAN's address does not answer
// queries arriving on another LAN (a guest network reaching the trusted LAN's
// address). Listeners on a loopback ("lo" or "interface LoopbackN") are bound to
// their VRF only: queries to a loopback address arrive on the other interfaces,
// never on the loopback device, so a socket bound to it would get none.
func (l *dnsListener) device() string {
	if l.vrf != "" {
		return l.vrf
	}
	if isLoopback(l.iface) {
		return ""
	}
	return l.iface
}

func (l *dnsListener) key() string { return l.addr.String() + "%" + l.vrf }

func (l *dnsListener) close() {
	if l.cancel != nil {
		l.cancel()
	}
	if l.pc != nil {
		l.pc.Close()
	}
	if l.ln != nil {
		l.ln.Close()
	}
	l.pc, l.ln, l.cancel = nil, nil, nil
}

// DNSListenerStatus is a listener in "show dns".
type DNSListenerStatus struct {
	Address   string `json:"address"`
	Interface string `json:"interface,omitempty"`
	VRF       string `json:"vrf,omitempty"`
	State     string `json:"state"` // listening, or why not
}

func (d *DNSServer) listenerStatus() []DNSListenerStatus {
	d.mu.Lock()
	defer d.mu.Unlock()
	var out []DNSListenerStatus
	for _, l := range d.lstate {
		out = append(out, DNSListenerStatus{Address: l.addr.String(), Interface: l.iface, VRF: l.vrf, State: l.state})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Address < out[j].Address })
	return out
}

func runtimeIfAddrs(name string) ([]netip.Prefix, error) {
	ifc, err := net.InterfaceByName(name)
	if err != nil {
		return nil, err
	}
	return ifcPrefixes(ifc)
}

func ifcPrefixes(ifc *net.Interface) ([]netip.Prefix, error) {
	addrs, err := ifc.Addrs()
	if err != nil {
		return nil, err
	}
	var out []netip.Prefix
	for _, a := range addrs {
		if p, err := netip.ParsePrefix(a.String()); err == nil {
			out = append(out, p)
		}
	}
	return out, nil
}

func runtimeAllIfAddrs() (map[string][]netip.Prefix, error) {
	ifs, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	out := map[string][]netip.Prefix{}
	for i := range ifs {
		if ifs[i].Flags&net.FlagUp == 0 {
			continue
		}
		if ps, err := ifcPrefixes(&ifs[i]); err == nil {
			out[ifs[i].Name] = ps
		}
	}
	return out, nil
}

// desiredListeners works out the addresses to listen on now.
func (d *DNSServer) desiredListeners(p *dnsPlan) []*dnsListener {
	var out []*dnsListener
	seen := map[string]bool{}
	add := func(ap netip.AddrPort, iface, vrf string) {
		l := &dnsListener{addr: ap, iface: iface, vrf: vrf}
		if !seen[l.key()] {
			seen[l.key()] = true
			out = append(out, l)
		}
	}
	ifaceAddrs := func(name string) {
		ps, err := d.ifAddrs(name)
		if err != nil {
			return
		}
		for _, pfx := range ps {
			a := pfx.Addr()
			if a.IsLinkLocalUnicast() || a.IsLoopback() || a.IsMulticast() {
				continue
			}
			add(netip.AddrPortFrom(a, 53), name, p.ifVRF[name])
		}
	}
	if len(p.cfg.VRFs) > 0 {
		for _, l := range p.boundAddrs() {
			add(l.addr, l.iface, l.vrf)
		}
		for _, n := range p.boundIfs() {
			ifaceAddrs(n)
		}
		return out
	}
	for _, s := range p.cfg.Listen {
		ap, _ := dnsListenAddr(s)
		for _, n := range p.ifacesOf(ap.Addr()) { // each table's copy of the address
			add(ap, n, p.ifVRF[n])
		}
	}
	for _, n := range p.cfg.ListenInterfaces {
		ifaceAddrs(n)
	}
	if len(p.cfg.Listen) == 0 && len(p.cfg.ListenInterfaces) == 0 {
		add(netip.MustParseAddrPort("127.0.0.1:53"), "", "")
		add(netip.MustParseAddrPort("[::1]:53"), "", "")
		for _, n := range p.defaultIfs {
			ifaceAddrs(n)
		}
		for _, a := range p.defaultAddrs {
			for _, n := range p.ifacesOf(a) {
				add(netip.AddrPortFrom(a, 53), n, p.ifVRF[n])
			}
		}
	}
	return out
}

// With "ip dns server vrf NAME" lines the forwarder answers only in those VRFs: on the
// "ip dns listen" addresses and interfaces that are in them, and in a VRF that has
// none on every address of the configured interfaces that are not WAN interfaces. On
// loopback, for the router itself, as without the lines.

// ifacesOf are the interfaces that have an address: VRFs may use the same one. An
// address the configuration does not know is taken to be in the global table.
func (p *dnsPlan) ifacesOf(a netip.Addr) []string {
	if ifs := p.addrIfs[a]; len(ifs) > 0 {
		return ifs
	}
	return []string{""}
}

// boundAddrs are the explicit addresses in the chosen VRFs, and loopback.
func (p *dnsPlan) boundAddrs() []dnsListener {
	var out []dnsListener
	if len(p.cfg.Listen) == 0 && len(p.cfg.ListenInterfaces) == 0 {
		out = append(out, dnsListener{addr: netip.MustParseAddrPort("127.0.0.1:53")}, dnsListener{addr: netip.MustParseAddrPort("[::1]:53")})
	}
	b := p.cfg.bind()
	for _, s := range p.cfg.Listen {
		ap, _ := dnsListenAddr(s)
		if ap.Addr().IsLoopback() {
			out = append(out, dnsListener{addr: ap})
			continue
		}
		for _, n := range p.ifacesOf(ap.Addr()) {
			if b.has(p.ifVRF[n]) {
				out = append(out, dnsListener{addr: ap, iface: n, vrf: p.ifVRF[n]})
			}
		}
	}
	return out
}

// boundIfs are the interfaces whose addresses are served in the chosen VRFs.
func (p *dnsPlan) boundIfs() []string {
	b := p.cfg.bind()
	var out []string
	explicit := map[string]bool{}
	for _, l := range p.boundAddrs() {
		if !l.addr.Addr().IsLoopback() {
			explicit[l.vrf] = true
		}
	}
	for _, n := range p.cfg.ListenInterfaces {
		if b.has(p.ifVRF[n]) {
			explicit[p.ifVRF[n]] = true
			out = append(out, n)
		}
	}
	for _, n := range sortedKeys(p.ifVRF) {
		if n != "" && !p.wan[n] && b.has(p.ifVRF[n]) && !explicit[p.ifVRF[n]] {
			out = append(out, n)
		}
	}
	return out
}

// dnsServesVRF reports whether the forwarder may answer in the VRF of an interface: a
// DHCP pool there hands out the router's address as DNS server only then.
func dnsServesVRF(c *Config, iface string) bool {
	return c.DNS != nil && c.DNS.bind().has(c.vrfOf(iface))
}

// Serve runs the listeners until ctx ends.
func (d *DNSServer) Serve(ctx context.Context) error {
	d.log.Info("dns forwarder started", "domain", d.plan.Load().cfg.Domain)
	t := time.NewTicker(dnsRescan)
	defer t.Stop()
	defer func() {
		d.mu.Lock()
		for k, l := range d.lstate {
			l.close()
			delete(d.lstate, k)
		}
		d.mu.Unlock()
	}()
	for {
		d.refresh(ctx)
		select {
		case <-ctx.Done():
			return nil
		case <-t.C:
		case <-d.reconf:
		}
	}
}

// refresh brings listeners, the LAN subnets and the hosts files up to date.
func (d *DNSServer) refresh(ctx context.Context) {
	p := d.plan.Load()
	d.reloadHostsFiles(p)
	d.refreshLAN(p)
	want := d.desiredListeners(p)
	d.mu.Lock()
	defer d.mu.Unlock()
	keep := map[string]bool{}
	for _, w := range want {
		keep[w.key()] = true
		l := d.lstate[w.key()]
		if l != nil && l.pc != nil && l.iface == w.iface {
			// a VRF device that was created again leaves the socket on the old one
			if w.device() == "" || vrfIndex(w.device()) == l.vrfIdx {
				continue
			}
		}
		if l != nil {
			l.close()
		}
		l = w
		d.lstate[w.key()] = l
		if err := d.bind(ctx, l); err != nil {
			state := "not bound: " + err.Error()
			if l.state != state {
				d.log.Warn("dns listener", "address", l.addr, "vrf", l.vrf, "err", err)
			}
			l.state = state
			continue
		}
		l.state, l.since = "listening", time.Now()
		d.log.Info("dns listening", "address", l.addr, "interface", l.iface, "vrf", l.vrf)
	}
	for k, l := range d.lstate {
		if !keep[k] {
			l.close()
			delete(d.lstate, k)
			d.log.Info("dns listener closed", "address", l.addr, "vrf", l.vrf)
		}
	}
}

func vrfIndex(name string) int {
	ifc, err := net.InterfaceByName(name)
	if err != nil {
		return -1
	}
	return ifc.Index
}

func (d *DNSServer) bind(ctx context.Context, l *dnsListener) error {
	// shared: the same address may be served in other VRFs, each by its own listener
	lc := net.ListenConfig{Control: reusePort(l.device())}
	if dev := l.device(); dev != "" {
		l.vrfIdx = vrfIndex(dev)
	}
	pc, err := listenSvcUDP(l.addr, l.device(), true)
	if err != nil {
		return err
	}
	ln, err := lc.Listen(ctx, "tcp", l.addr.String())
	if err != nil {
		pc.Close()
		return err
	}
	lctx, cancel := context.WithCancel(ctx)
	l.pc, l.ln, l.cancel = pc, ln, cancel
	go d.serveUDP(lctx, pc, l.iface, l.vrf, l.device() == "")
	go d.serveTCP(lctx, ln, l.iface, l.vrf, l.device() == "")
	return nil
}

// refreshLAN records the subnets of every interface that is up and not a WAN.
func (d *DNSServer) refreshLAN(p *dnsPlan) {
	all, err := d.allIfAddrs()
	if err != nil {
		return
	}
	own := map[netip.Addr]bool{}
	for _, ps := range all {
		for _, pfx := range ps {
			own[pfx.Addr().Unmap()] = true
		}
	}
	d.ownSnap.Store(&own)
	var lan []netip.Prefix
	for name, ps := range all {
		if p.wan[name] {
			continue
		}
		for _, pfx := range ps {
			if pfx.Addr().IsLinkLocalUnicast() || pfx.Addr().IsLoopback() || pfx.Bits() == 0 {
				continue
			}
			lan = append(lan, pfx.Masked())
		}
	}
	d.lanSnap.Store(&lan)
}

// allowed applies "ip dns server access-group", or the default policy: loopback,
// and the subnets of the interfaces that are not WAN interfaces.
func (d *DNSServer) allowed(p *dnsPlan, cl dnsClient) bool {
	a := cl.Addr.Unmap()
	if !a.IsValid() || a.IsLoopback() {
		return true // the router itself (and in-process callers)
	}
	if p.cfg.AccessGroup != "" {
		return p.acls[p.cfg.AccessGroup].permits(a)
	}
	if lan := d.lanSnap.Load(); lan != nil {
		for _, pfx := range *lan {
			if pfx.Contains(a) {
				return true
			}
		}
	}
	return false
}

func (d *DNSServer) reloadHostsFiles(p *dnsPlan) {
	changed := false
	d.mu.Lock()
	defer d.mu.Unlock()
	want := map[string]bool{}
	for _, path := range p.cfg.HostsFiles {
		want[path] = true
		st, err := os.Stat(path)
		if err != nil {
			if d.fileState[path] != "error: "+err.Error() {
				d.fileState[path] = "error: " + err.Error()
				d.log.Warn("hosts file", "path", path, "err", err)
				if d.files[path] != nil {
					delete(d.files, path)
					changed = true
				}
			}
			continue
		}
		if st.ModTime().Equal(d.fileStamp[path]) && d.files[path] != nil {
			continue
		}
		es, bad, err := readHostsFile(path)
		if err != nil {
			d.fileState[path] = "error: " + err.Error()
			continue
		}
		d.fileStamp[path] = st.ModTime()
		d.files[path] = es
		d.fileState[path] = fmt.Sprintf("%d names, %d bad entries, read %s", len(es), bad, time.Now().Format(time.RFC3339))
		changed = true
	}
	for path := range d.files {
		if !want[path] {
			delete(d.files, path)
			delete(d.fileState, path)
			delete(d.fileStamp, path)
			changed = true
		}
	}
	for path := range d.fileState {
		if !want[path] {
			delete(d.fileState, path)
		}
	}
	if changed {
		d.static = buildStaticZone(p.cfg, d.files)
		d.leaseSig = ""
	}
}

// ---------------------------------------------------------------- serving

// ingressVRF is the VRF of a client that reached a listener of the global table from a
// VRF. Without "ip dns server vrf" lines it counts as a client of the global table, as
// it always has: a split-DNS view list written for it must not stop matching.
func (d *DNSServer) ingressVRF(vrf string) string {
	if len(d.plan.Load().cfg.VRFs) == 0 {
		return ""
	}
	return vrf
}

func (d *DNSServer) serveUDP(ctx context.Context, pc net.PacketConn, iface, vrf string, unbound bool) {
	sem := make(chan struct{}, dnsMaxInFlight)
	for {
		buf := make([]byte, 4096)
		n, from, err := pc.ReadFrom(buf)
		if err != nil {
			return
		}
		ua, ok := udpSource(from)
		if !ok {
			continue
		}
		cl := dnsClient{Addr: ua.AddrPort().Addr().Unmap(), Iface: iface, VRF: vrf}
		if a, ok := from.(*svcAddr); ok && unbound {
			cl.VRF = d.ingressVRF(a.vrf)
		}
		if !d.limit(cl.Addr) {
			continue // dropped: answering would be the amplification the limit prevents
		}
		select {
		case sem <- struct{}{}:
		default:
			// Every slot waits on a slow or dead upstream. Blocking here would stop
			// the cache and local names from answering too; answer what needs no
			// upstream, and SERVFAIL the rest so the client tries its other server.
			d.busy.Add(1)
			if resp := d.Resolve(answeredLocally, buf[:n], cl); resp != nil {
				_, _ = pc.WriteTo(resp, from)
			}
			continue
		}
		go func() {
			defer func() { <-sem }()
			if resp := d.Resolve(ctx, buf[:n], cl); resp != nil {
				_, _ = pc.WriteTo(resp, from)
			}
		}()
	}
}

func (d *DNSServer) serveTCP(ctx context.Context, ln net.Listener, iface, vrf string, unbound bool) {
	sem := make(chan struct{}, dnsMaxInFlight/4) // TCP clients are few: stub resolvers retrying
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		select {
		case sem <- struct{}{}:
		default:
			d.busy.Add(1)
			c.Close()
			continue
		}
		go func() {
			defer func() { <-sem }()
			defer c.Close()
			stop := context.AfterFunc(ctx, func() { c.Close() })
			defer stop()
			ta, _ := c.RemoteAddr().(*net.TCPAddr)
			cl := dnsClient{TCP: true, Iface: iface, VRF: vrf}
			if unbound {
				cl.VRF = d.ingressVRF(connVRF(c))
			}
			if ta != nil {
				cl.Addr = ta.AddrPort().Addr().Unmap()
			}
			for {
				_ = c.SetDeadline(time.Now().Add(10 * time.Second))
				req, err := readTCPMsg(c)
				if err != nil || !d.limit(cl.Addr) {
					return
				}
				resp := d.Resolve(ctx, req, cl)
				if resp == nil {
					return
				}
				if _, err := c.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(resp))), resp...)); err != nil {
					return
				}
			}
		}()
	}
}

func (d *DNSServer) limit(a netip.Addr) bool {
	d.mu.Lock()
	l := d.limiter
	d.mu.Unlock()
	if l.allow(a, time.Now()) {
		return true
	}
	d.stats.rateLimited.Add(1)
	return false
}

// dnsLimiter is a token bucket per client (per /64 for IPv6): rate queries a
// second, bursts of twice that.
type dnsLimiter struct {
	rate float64
	mu   sync.Mutex
	m    map[netip.Addr]*dnsBucket
}

type dnsBucket struct {
	tokens float64
	last   time.Time
}

func newDNSLimiter(rate int) *dnsLimiter {
	if rate <= 0 {
		return nil
	}
	return &dnsLimiter{rate: float64(rate), m: map[netip.Addr]*dnsBucket{}}
}

func (l *dnsLimiter) allow(a netip.Addr, now time.Time) bool {
	if l == nil || a.IsLoopback() {
		return true
	}
	if a.Is6() {
		a = netip.PrefixFrom(a, 64).Masked().Addr()
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.m) > 10000 {
		for k, b := range l.m {
			if now.Sub(b.last) > 10*time.Second {
				delete(l.m, k)
			}
		}
		if len(l.m) > 10000 {
			clear(l.m)
		}
	}
	b := l.m[a]
	if b == nil {
		b = &dnsBucket{tokens: 2 * l.rate, last: now}
		l.m[a] = b
	}
	b.tokens = min(2*l.rate, b.tokens+now.Sub(b.last).Seconds()*l.rate)
	b.last = now
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}

// listenerAddrs is for the firewall: the addresses the forwarder is configured
// to listen on, and the interfaces whose addresses it listens on.
func dnsListenScope(c *Config) (addrs []netip.Addr, ifaces []string) {
	d := c.DNS
	if d == nil {
		return nil, nil
	}
	if len(d.VRFs) > 0 {
		p, err := compileDNS(c)
		if err != nil {
			return nil, nil
		}
		for _, l := range p.boundAddrs() {
			if !l.addr.Addr().IsLoopback() {
				addrs = append(addrs, l.addr.Addr())
			}
		}
		for _, n := range p.boundIfs() {
			if isLoopback(n) {
				addrs = append(addrs, loopbackAddrs(c, n)...)
			} else {
				ifaces = append(ifaces, n)
			}
		}
		return addrs, ifaces
	}
	for _, s := range d.Listen {
		if ap, err := dnsListenAddr(s); err == nil && !ap.Addr().IsLoopback() {
			addrs = append(addrs, ap.Addr())
		}
	}
	for _, n := range d.ListenInterfaces {
		// a loopback's addresses are reached through the other interfaces: open
		// them by address, as an explicit listen address is
		if n = strings.TrimSpace(n); isLoopback(n) {
			addrs = append(addrs, loopbackAddrs(c, n)...)
			continue
		}
		ifaces = append(ifaces, n)
	}
	if len(d.Listen) == 0 && len(d.ListenInterfaces) == 0 {
		if p, err := compileDNS(c); err == nil {
			ifaces = append(ifaces, p.defaultIfs...)
			addrs = append(addrs, p.defaultAddrs...)
		}
	}
	for i, n := range ifaces {
		ifaces[i] = strings.TrimSpace(n)
	}
	return addrs, ifaces
}

func loopbackAddrs(c *Config, name string) (out []netip.Addr) {
	for _, ic := range c.Interfaces {
		if ic.Name != name {
			continue
		}
		for _, cidr := range ic.Addresses {
			if pfx, err := netip.ParsePrefix(cidr); err == nil && !pfx.Addr().IsLinkLocalUnicast() {
				out = append(out, pfx.Addr())
			}
		}
	}
	return out
}

// dnsRDNSSInterfaces are the RA interfaces on which the router may announce its
// own address as DNS server (RDNSS, RFC 8106): those whose addresses the
// forwarder listens on. That is every RA interface with the default listeners,
// and with explicit ones only the interfaces named in "ip dns listen interface".
// The RA daemon announces an address of the interface inside an advertised
// prefix, or <delegated prefix>::1; both are interface addresses the listeners
// pick up at their next rescan, without a restart.
func dnsRDNSSInterfaces(c *Config) []string {
	if c.DNS == nil || c.RA == nil {
		return nil
	}
	var out []string
	if len(c.DNS.VRFs) > 0 {
		p, err := compileDNS(c)
		if err != nil {
			return nil
		}
		served := p.boundIfs()
		for _, i := range c.RA.Interfaces {
			if slices.Contains(served, i.Name) {
				out = append(out, i.Name)
			}
		}
		return out
	}
	for _, i := range c.RA.Interfaces {
		if len(c.DNS.Listen) == 0 && len(c.DNS.ListenInterfaces) == 0 || slices.Contains(c.DNS.ListenInterfaces, i.Name) {
			out = append(out, i.Name)
		}
	}
	return out
}
