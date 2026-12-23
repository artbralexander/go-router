package main

// The LAN guard's binding table: which address belongs to which MAC address on which
// port. It is learned from DHCP and DHCPv6 answers of trusted servers (and of the
// router itself), from the leases of the router's own DHCP server, and for IPv6 from
// neighbor discovery, first come first served as in RFC 6620. Learning runs in the
// daemon; the kernel program (languard_bpf.go) only looks the table up, so the hosts
// that are bound keep working while the daemon is away.
//
// The table is kept in a file. Entries whose lease ran out are removed by the daemon,
// never by the kernel, and after a restart every entry gets at least half a lease:
// a client that renewed while nobody listened renews again within that time.

import (
	"encoding/binary"
	"encoding/json"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

const (
	guardMaxBindings    = 65536
	guardMaxPerPort     = 4096
	guardDefaultPerPort = 256
	guardMaxPending     = 256 // DHCP exchanges followed per port

	guardOfferTime = 30 * time.Second // an offered address, until the ACK
	guardNDTime    = 24 * time.Hour   // an ND binding after the last message
	guardXIDTime   = 60 * time.Second
)

// Sources of a binding, as show commands print them.
const (
	guardSrcStatic = "static"
	guardSrcDHCP   = "dhcp-snooping"
	guardSrcLease  = "dhcp-server" // a lease of the router's own server
	guardSrcDHCP6  = "dhcpv6"
	guardSrcPD     = "dhcpv6-pd"
	guardSrcND     = "nd"
)

// guardKey is an address (or a delegated prefix) in a domain.
type guardKey struct {
	Domain guardDomain
	Addr   netip.Prefix
}

type guardBinding struct {
	guardKey
	MAC     [6]byte
	Port    string
	Source  string
	Lease   time.Duration // 0: infinite
	Expiry  time.Time     // zero: never
	Offered bool          // from an OFFER
	Trusted bool          // ND seen on a trusted port
}

func (b *guardBinding) mac() string { return guardMACText(b.MAC) }

// guardXID identifies a DHCP exchange of a client.
type guardXID struct {
	domain guardDomain
	v6     bool
	xid    uint32
	mac    [6]byte // DHCPv4: the client's hardware address
}

type guardPending struct {
	port string
	mac  [6]byte
	at   time.Time
}

// ---------------------------------------------------------------- the table

// bind enters a binding and tells the kernel. Static bindings are never replaced.
// The caller holds g.mu, as in everything below.
func (g *lanGuard) bind(b guardBinding) {
	old := g.binds[b.guardKey]
	if old != nil && old.Source == guardSrcStatic && b.Source != guardSrcStatic {
		return
	}
	if old == nil && len(g.binds) >= guardMaxBindings {
		g.warn("table", "lan guard: the binding table is full", "bindings", len(g.binds))
		return
	}
	same := old != nil && old.MAC == b.MAC && old.Port == b.Port
	nb := b
	g.binds[b.guardKey] = &nb
	if !same {
		g.putBinding(&nb)
	}
	if !b.Offered && (!same || old.Offered || old.Source != b.Source) {
		slog.Debug("lan guard: binding", "address", b.text(), "mac", b.mac(), "interface", b.Port, "domain", b.Domain, "source", b.Source)
	}
	g.dirty = g.dirty || !b.Offered
}

func (b *guardBinding) text() string {
	if b.Addr.IsSingleIP() {
		return b.Addr.Addr().String()
	}
	return b.Addr.String()
}

func (g *lanGuard) putBinding(b *guardBinding) {
	idx := g.index[b.Port]
	m, key, val := guardBindKV(b.guardKey, b.MAC, idx)
	if idx == 0 { // the port is not there (yet): the kernel must not take 0 for any port
		_ = g.be.Del(m, key)
		return
	}
	if err := g.be.Put(m, key, val); err != nil {
		g.warn("put", "lan guard: writing a binding failed", "address", b.text(), "err", err)
	}
}

func (g *lanGuard) unbind(k guardKey) {
	b := g.binds[k]
	if b == nil {
		return
	}
	delete(g.binds, k)
	m, key, _ := guardBindKV(k, b.MAC, 0)
	_ = g.be.Del(m, key)
	g.dirty = true
}

// expire drops what ran out.
func (g *lanGuard) expire(now time.Time) {
	for k, b := range g.binds {
		if !b.Expiry.IsZero() && now.After(b.Expiry) {
			g.unbind(k)
		}
	}
	for x, p := range g.pending {
		if now.Sub(p.at) > guardXIDTime {
			g.dropPending(x)
		}
	}
}

func (g *lanGuard) dropPending(x guardXID) {
	if p, ok := g.pending[x]; ok {
		delete(g.pending, x)
		if g.perPort[p.port]--; g.perPort[p.port] <= 0 {
			delete(g.perPort, p.port)
		}
	}
}

// follow remembers which port a client's DHCP message came from. A port that floods
// messages can only crowd out its own.
func (g *lanGuard) follow(x guardXID, port string, mac [6]byte) {
	g.dropPending(x)
	if g.perPort[port] >= guardMaxPending {
		var oldest guardXID
		var at time.Time
		for k, p := range g.pending {
			if p.port == port && (at.IsZero() || p.at.Before(at)) {
				oldest, at = k, p.at
			}
		}
		g.dropPending(oldest)
	}
	g.pending[x] = guardPending{port, mac, g.now()}
	g.perPort[port]++
}

// ---------------------------------------------------------------- frames

// guardFrameInfo is what the learner needs of a frame.
type guardFrameInfo struct {
	src   [6]byte
	ip    netip.Addr // the source address
	udp   []byte     // DHCP and DHCPv6: the message
	dport uint16
	icmp  []byte // ICMPv6
	v6    bool
}

// parseGuardFrame reads the frames the socket filter lets through; anything else, or
// anything truncated, is an error.
func parseGuardFrame(f []byte) (r guardFrameInfo, err error) {
	defer recoverInput("lan guard frame", &err)
	bad := fmt.Errorf("not a DHCP or ND frame")
	if len(f) < 34 {
		return r, bad
	}
	r.src = [6]byte(f[6:12])
	var l4 []byte
	var proto byte
	switch binary.BigEndian.Uint16(f[12:]) {
	case 0x0800:
		ip := f[14:]
		ihl, tot := int(ip[0]&0xf)*4, int(binary.BigEndian.Uint16(ip[2:]))
		if ip[0]>>4 != 4 || ihl < 20 || tot < ihl || len(ip) < tot || binary.BigEndian.Uint16(ip[6:])&0x3fff != 0 {
			return r, bad
		}
		r.ip, proto, l4 = netip.AddrFrom4([4]byte(ip[12:16])), ip[9], ip[ihl:tot]
		if proto != 17 {
			return r, bad
		}
	case 0x86dd:
		if len(f) < 54 || f[14]>>4 != 6 {
			return r, bad
		}
		ip := f[14:]
		n := int(binary.BigEndian.Uint16(ip[4:]))
		if len(ip) < 40+n {
			return r, bad
		}
		r.v6, r.ip, proto, l4 = true, netip.AddrFrom16([16]byte(ip[8:24])), ip[6], ip[40:40+n]
		if proto == 58 && ip[7] != 255 {
			return r, bad // not from this link
		}
	default:
		return r, bad
	}
	switch proto {
	case 17:
		if len(l4) < 8 {
			return r, bad
		}
		n := int(binary.BigEndian.Uint16(l4[4:]))
		if n < 8 || n > len(l4) {
			return r, bad
		}
		r.dport, r.udp = binary.BigEndian.Uint16(l4[2:]), l4[8:n]
	case 58:
		if len(l4) < 8 {
			return r, bad
		}
		r.icmp = l4
	default:
		return r, bad
	}
	return r, nil
}

// guardFilterProg is the classic BPF filter of the learning sockets, on a frame from its
// Ethernet header (the VLAN tag is not in it): DHCP, DHCPv6 and neighbor discovery.
// Each row is code, jt, jf, k.
var guardFilterProg = [][4]uint32{
	{0x28, 0, 0, 12},      // 0 ldh [12]
	{0x15, 0, 7, 0x0800},  // 1 jeq IPv4, else 9
	{0x30, 0, 0, 23},      // 2 ldb protocol
	{0x15, 0, 14, 17},     // 3 jeq UDP, else drop (18)
	{0x28, 0, 0, 20},      // 4 ldh fragment
	{0x45, 12, 0, 0x3fff}, // 5 jset -> drop (18)
	{0xb1, 0, 0, 14},      // 6 ldxb 4*([14]&0xf)
	{0x48, 0, 0, 16},      // 7 ldh [x+16] destination port
	{0x35, 7, 9, 67},      // 8 jge 67 -> 16, else drop
	{0x15, 0, 8, 0x86dd},  // 9 jeq IPv6, else drop
	{0x30, 0, 0, 20},      // 10 ldb next header
	{0x15, 0, 3, 17},      // 11 jeq UDP, else 15
	{0x28, 0, 0, 56},      // 12 ldh destination port
	{0x35, 0, 4, 546},     // 13 jge 546, else drop
	{0x25, 3, 4, 547},     // 14 jgt 547 -> drop, else accept (19)
	{0x15, 5, 2, 58},      // 15 jeq ICMPv6 -> 21, else drop
	{0x25, 1, 2, 68},      // 16 jgt 68 -> drop, else accept (19)
	{0x06, 0, 0, 0},       // 17 drop
	{0x06, 0, 0, 0},       // 18 drop
	{0x06, 0, 0, 0x40000}, // 19 accept
	{0x06, 0, 0, 0},       // 20 drop
	{0x30, 0, 0, 54},      // 21 ldb ICMPv6 type
	{0x35, 0, 2, 133},     // 22 jge 133, else drop
	{0x25, 1, 0, 136},     // 23 jgt 136 -> drop
	{0x06, 0, 0, 0x40000}, // 24 accept
	{0x06, 0, 0, 0},       // 25 drop
}

// frame learns from a frame seen on a port (the bridge device for the router's own).
func (g *lanGuard) frame(port string, tagged bool, tci uint16, own bool, data []byte) {
	f, err := parseGuardFrame(data)
	if err != nil {
		return
	}
	if !own && !dot1xAdmits(port, f.src) {
		return // the frame of a host that is not authorized goes nowhere
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	tag := uint32(guardUntagged)
	if tagged && tci&0xfff != 0 {
		tag = uint32(tci & 0xfff)
		if p := g.private[int(tag)]; p[0] != 0 && !own {
			tag = uint32(p[0]) // a trunk's tag of a secondary VLAN (pvlan.go)
		}
	}
	var x *guardCtx
	if own { // sent by the router into a bridge
		d := guardDomain(tag)
		if n, ok := strings.CutPrefix(port, "bg"); ok {
			d = guardDomainOf(0, atoi(n))
		}
		x = &guardCtx{Port: port, Domain: d, Trust4: true, Trust6: true}
	} else if x = g.ctx[guardPortTag{port, tag}]; x == nil {
		return
	}
	switch {
	case f.icmp != nil:
		if !own && x.Learn6 {
			g.learnND(x, &f)
		}
	case f.v6:
		if own || x.Learn6 {
			g.learnDHCP6(x, &f, own)
		}
	default:
		g.learnDHCP(x, &f, own)
	}
}

func (g *lanGuard) learnDHCP(x *guardCtx, f *guardFrameInfo, own bool) {
	p, err := parseDHCP(f.udp)
	if err != nil || len(p.CHAddr) != 6 {
		return
	}
	mac := [6]byte(p.CHAddr)
	id := guardXID{domain: x.Domain, xid: p.XID, mac: mac}
	if p.Op == 1 {
		if own || f.dport != 67 || p.relayed() || !g.verifyOff && mac != f.src {
			return // the kernel refuses it too
		}
		switch p.msgType() {
		case dhcpRelease, dhcpDecline:
			a := p.CIAddr
			if p.msgType() == dhcpDecline {
				a = p.optAddr(optRequested)
			}
			if !a.IsValid() {
				return
			}
			k := guardKey{x.Domain, netip.PrefixFrom(a, a.BitLen())}
			if b := g.binds[k]; b != nil && b.MAC == mac && b.Port == x.Port && b.Source != guardSrcStatic {
				g.unbind(k)
			}
		default:
			if q, ok := g.pending[id]; ok && q.port != x.Port {
				return // somebody repeats a client's broadcast: the client was first
			}
			g.follow(id, x.Port, mac)
		}
		return
	}
	// a server's answer: only a trusted port's, or the router's own
	if !x.Trust4 || !p.YIAddr.Is4() || p.YIAddr.IsUnspecified() {
		return
	}
	typ := p.msgType()
	if typ != dhcpOffer && typ != dhcpAck {
		return
	}
	port := ""
	if q, ok := g.pending[id]; ok {
		port = q.port
	} else if port = g.portOf(x.Domain, mac); port == "" {
		return
	}
	if !own && port == x.Port {
		return // an exchange beyond a trusted port
	}
	b := guardBinding{guardKey: guardKey{x.Domain, netip.PrefixFrom(p.YIAddr, 32)}, MAC: mac, Port: port, Source: guardSrcDHCP}
	if typ == dhcpOffer {
		// the address works from the first packet after the ACK, however late the
		// daemon reads that
		if g.binds[b.guardKey] != nil {
			return
		}
		b.Offered, b.Expiry = true, g.now().Add(guardOfferTime)
		g.bind(b)
		return
	}
	if v := p.Options[optLeaseTime]; len(v) == 4 && binary.BigEndian.Uint32(v) != 0xffffffff {
		b.Lease = time.Duration(binary.BigEndian.Uint32(v)) * time.Second
		b.Expiry = g.now().Add(b.Lease)
	}
	g.dropPending(id)
	g.bind(b)
}

const o6IATA = 4

func (g *lanGuard) learnDHCP6(x *guardCtx, f *guardFrameInfo, own bool) {
	if len(f.udp) < 4 {
		return
	}
	typ, xid := f.udp[0], binary.BigEndian.Uint32(f.udp)&0xffffff
	id := guardXID{domain: x.Domain, v6: true, xid: xid}
	if f.dport == 547 {
		if own || typ >= 12 || typ == 2 || typ == dh6Reply || typ == 10 {
			return
		}
		if f.ip.IsLinkLocalUnicast() {
			g.claimND(x, f.ip, f.src)
		}
		if q, ok := g.pending[id]; ok && q.port != x.Port {
			return // another client's exchange: the first one keeps it
		}
		g.follow(id, x.Port, f.src)
		return
	}
	q, ok := g.pending[id]
	if f.dport != 546 || typ != dh6Reply || !x.Trust6 && !own || !ok || !own && q.port == x.Port {
		return
	}
	g.dropPending(id)
	opts, err := parseDH6Opts(f.udp[4:])
	if err != nil {
		return
	}
	set := func(p netip.Prefix, src string, valid uint32) {
		k := guardKey{x.Domain, p}
		if valid == 0 {
			if b := g.binds[k]; b != nil && b.MAC == q.mac && b.Source == src {
				g.unbind(k)
			}
			return
		}
		b := guardBinding{guardKey: k, MAC: q.mac, Port: q.port, Source: src}
		if valid != 0xffffffff {
			b.Lease = time.Duration(valid) * time.Second
			b.Expiry = g.now().Add(b.Lease)
		}
		g.bind(b)
	}
	n := 0
	for _, o := range opts {
		switch o.Code {
		case o6IANA, o6IATA:
			skip := 12
			if o.Code == o6IATA {
				skip = 4
			}
			if len(o.Data) < skip {
				continue
			}
			in, err := parseDH6Opts(o.Data[skip:])
			if err != nil {
				continue
			}
			for _, i := range in {
				if n++; i.Code != o6IAAddr || len(i.Data) < 24 || n > 64 {
					continue
				}
				a := netip.AddrFrom16([16]byte(i.Data[:16]))
				if a.IsGlobalUnicast() && !a.Is4In6() {
					set(netip.PrefixFrom(a, 128), guardSrcDHCP6, binary.BigEndian.Uint32(i.Data[20:]))
				}
			}
		case o6IAPD:
			grants, err := dh6PDGrants(o.Data)
			if err != nil {
				continue
			}
			for _, p := range grants {
				if n++; n <= 64 {
					set(p.prefix, guardSrcPD, p.valid)
				}
			}
		}
	}
}

func (g *lanGuard) learnND(x *guardCtx, f *guardFrameInfo) {
	a := f.ip
	opts := 8
	switch f.icmp[0] {
	case 133:
		if a.IsUnspecified() {
			return
		}
	case 135, 136:
		if len(f.icmp) < 24 {
			return
		}
		opts = 24
		if f.icmp[0] == 136 || a.IsUnspecified() {
			a = netip.AddrFrom16([16]byte(f.icmp[8:24]))
		}
	case 134:
		opts = 16
	default:
		return
	}
	// a link-layer address that is not the sender's: not a claim of its own
	for o := f.icmp[min(opts, len(f.icmp)):]; len(o) >= 8; {
		n := int(o[1]) * 8
		if n == 0 || n > len(o) || (o[0] == 1 || o[0] == 2) && [6]byte(o[2:8]) != f.src {
			return
		}
		o = o[n:]
	}
	g.claimND(x, a, f.src)
}

// claimND is first come, first served: an address belongs to the MAC address that used
// it first, until that has been silent for a day or its port lost its link.
func (g *lanGuard) claimND(x *guardCtx, a netip.Addr, mac [6]byte) {
	if !x.Learn6 || !a.Is6() || a.Is4In6() || a.IsUnspecified() || a.IsMulticast() || a.IsLoopback() || mac[0]&1 != 0 {
		return
	}
	a = a.WithZone("")
	if g.own[guardOwn{x.Domain, a}] {
		g.warn("own"+x.Port, "lan guard: a host claims an address of this router", "interface", x.Port, "address", a, "mac", guardMACText(mac))
		return
	}
	k := guardKey{x.Domain, netip.PrefixFrom(a, 128)}
	b := guardBinding{guardKey: k, MAC: mac, Port: x.Port, Source: guardSrcND, Lease: guardNDTime, Expiry: g.now().Add(guardNDTime), Trusted: x.Trust6}
	old := g.binds[k]
	switch {
	case old == nil:
		if !x.Trust6 && g.countND(x.Port) >= x.MaxAddrs {
			g.warn("max"+x.Port, "lan guard: the port holds as many IPv6 addresses as it may", "interface", x.Port, "limit", x.MaxAddrs)
			return
		}
	case old.Source != guardSrcND:
		return // DHCPv6 and the configuration know better
	case old.MAC == mac:
		if old.Trusted && !x.Trust6 {
			return
		}
	case x.Trust6 && !old.Trusted:
	case !g.portUp(old.Port):
	default:
		return
	}
	if old != nil && old.MAC == mac && old.Port == x.Port && old.Trusted == b.Trusted {
		old.Expiry = b.Expiry // heard again; not worth writing the file for
		return
	}
	g.bind(b)
}

func (g *lanGuard) countND(port string) int {
	n := 0
	for _, b := range g.binds {
		if b.Port == port && b.Source == guardSrcND {
			n++
		}
	}
	return n
}

// seedLeases binds the clients of the router's own DHCP server that got their address
// before snooping was on: the bridge's MAC table tells their port.
func (g *lanGuard) seedLeases(leases []DHCPLeaseStatus) {
	for _, l := range leases {
		if l.State != "active" {
			continue
		}
		d, ok := g.byIface[l.Interface]
		if !ok || !g.snooped[d] {
			continue
		}
		a, err := netip.ParseAddr(l.IP)
		mac, err2 := guardMAC(l.MAC)
		if err != nil || err2 != nil {
			continue
		}
		k := guardKey{d, netip.PrefixFrom(a, 32)}
		if b := g.binds[k]; b != nil && !(b.Offered && b.MAC == mac) {
			continue
		}
		port := g.portOf(d, mac)
		if port == "" {
			continue
		}
		b := guardBinding{guardKey: k, MAC: mac, Port: port, Source: guardSrcLease}
		if at, err := time.Parse(time.RFC3339, l.ExpiresAt); err == nil && l.Expires != "infinite" {
			b.Lease = time.Until(at)
			b.Expiry = g.now().Add(b.Lease)
		}
		g.bind(b)
	}
}

// ---------------------------------------------------------------- the file

type savedGuardBinding struct {
	VLAN    int       `json:"vlan,omitempty"`
	Bridge  int       `json:"bridge,omitempty"`
	Address string    `json:"address"` // an address, or a delegated prefix
	MAC     string    `json:"mac"`
	Port    string    `json:"interface"`
	Source  string    `json:"source"`
	Lease   int64     `json:"lease_seconds,omitempty"`
	Expires time.Time `json:"expires,omitzero"`
}

type savedGuard struct {
	Saved    time.Time           `json:"saved"`
	Bindings []savedGuardBinding `json:"bindings"`
}

func (g *lanGuard) encodeBindings() []byte {
	now := g.now()
	s := savedGuard{Saved: now.UTC(), Bindings: []savedGuardBinding{}}
	for _, b := range g.sorted() {
		if b.Offered || b.Source == guardSrcStatic {
			continue
		}
		v, br := b.Domain.split()
		e := savedGuardBinding{VLAN: v, Bridge: br, Address: b.text(), MAC: net.HardwareAddr(b.MAC[:]).String(), Port: b.Port, Source: b.Source, Lease: int64(b.Lease / time.Second)}
		if !b.Expiry.IsZero() {
			e.Expires = b.Expiry.UTC().Round(time.Second)
		}
		s.Bindings = append(s.Bindings, e)
	}
	out, _ := json.MarshalIndent(s, "", " ")
	return append(out, '\n')
}

// decodeGuardBindings reads a saved table. Lifetimes count from now or, when the clock is
// behind the file (a machine without a clock, before NTP), from when it was saved.
func decodeGuardBindings(data []byte, now time.Time) (_ []guardBinding, err error) {
	defer recoverInput("lan guard bindings", &err)
	var s savedGuard
	if err := json.Unmarshal(data, &s); err != nil {
		return nil, err
	}
	ref := now
	if s.Saved.After(ref) {
		ref = s.Saved
	}
	var out []guardBinding
	for _, e := range s.Bindings {
		mac, err := guardMAC(e.MAC)
		if err != nil {
			continue
		}
		p, err := netip.ParsePrefix(e.Address)
		if err != nil {
			a, err := netip.ParseAddr(e.Address)
			if err != nil {
				continue
			}
			p = netip.PrefixFrom(a, a.BitLen())
		}
		if (e.VLAN == 0) == (e.Bridge == 0) || e.Port == "" || p.Addr().Is4() && !p.IsSingleIP() || e.Source == guardSrcStatic {
			continue
		}
		// away for longer than the lease and a day: nothing is known about the host
		if e.Lease != 0 && now.Sub(s.Saved) > max(24*time.Hour, time.Duration(e.Lease)*time.Second) {
			continue
		}
		b := guardBinding{guardKey: guardKey{guardDomainOf(e.VLAN, e.Bridge), p.Masked()}, MAC: mac, Port: e.Port, Source: e.Source, Lease: time.Duration(e.Lease) * time.Second}
		if !e.Expires.IsZero() {
			b.Expiry = now.Add(max(e.Expires.Sub(ref), b.Lease/2, time.Minute))
		}
		if len(out) < guardMaxBindings {
			out = append(out, b)
		}
	}
	return out, nil
}

func (g *lanGuard) restore() {
	data, err := os.ReadFile(g.file)
	if err != nil {
		return
	}
	bs, err := decodeGuardBindings(data, g.now())
	if err != nil {
		slog.Warn("lan guard: the saved bindings cannot be read; hosts are bound again when they renew", "file", g.file, "err", err)
		return
	}
	for _, b := range bs {
		nb := b
		g.binds[b.guardKey] = &nb
	}
	slog.Info("lan guard: bindings restored", "bindings", len(bs))
}

func (g *lanGuard) save() {
	if !g.dirty || g.file == "" {
		return
	}
	g.saved(g.writeFile(g.encodeBindings()))
}

func (g *lanGuard) writeFile(data []byte) error {
	_ = os.MkdirAll(filepath.Dir(g.file), 0o755) // a failure shows in the write
	if g.write != nil {
		return g.write(g.file, data, 0o600)
	}
	return atomicWriteFile(g.file, data, 0o600)
}

func (g *lanGuard) saved(err error) {
	g.dirty = err != nil
	if err != nil {
		g.warn("save", "lan guard: saving the bindings failed", "file", g.file, "err", err)
	}
}

// saveBehind is save without waiting for the disk, which can take seconds when it is slow
// or busy. The caller holds the lock, and a host gets its binding, and with it its
// network, only when frame can take it.
func (g *lanGuard) saveBehind() {
	if !g.dirty || g.file == "" || g.saving != nil {
		return
	}
	data, done := g.encodeBindings(), make(chan struct{})
	g.dirty, g.saving = false, done // what changes from here on is for the next write
	go func() {
		defer close(done)
		err := g.writeFile(data)
		g.mu.Lock()
		defer g.mu.Unlock()
		g.saving = nil
		if err != nil {
			g.saved(err)
		}
	}()
}

func (g *lanGuard) sorted() []*guardBinding {
	out := make([]*guardBinding, 0, len(g.binds))
	for _, b := range g.binds {
		out = append(out, b)
	}
	slices.SortFunc(out, func(a, b *guardBinding) int {
		if a.Domain != b.Domain {
			return int(a.Domain) - int(b.Domain)
		}
		if c := a.Addr.Addr().Compare(b.Addr.Addr()); c != 0 {
			return c
		}
		return a.Addr.Bits() - b.Addr.Bits()
	})
	return out
}

// guardFDB turns the bridge tool's list into MAC address -> port, learned entries only.
func guardFDB(es []fdbEntry) map[guardFDBKey]string {
	out := map[guardFDBKey]string{}
	for _, e := range es {
		mac, err := guardMAC(e.MAC)
		if err != nil || e.State != "" || slices.Contains(e.Flags, "self") || e.Dev == e.Master {
			continue
		}
		switch n, ok := strings.CutPrefix(e.Master, "bg"); {
		case ok:
			out[guardFDBKey{guardDomainOf(0, atoi(n)), mac}] = e.Dev
		case e.Master == switchBridge && e.VLAN != 0:
			out[guardFDBKey{guardDomainOf(e.VLAN, 0), mac}] = e.Dev
		}
	}
	return out
}
