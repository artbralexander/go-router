package main

// ============================================================================
// NAT64 translator core: RFC 6052 address embedding and RFC 7915 (SIIT) header
// translation, with a table that binds each IPv6 host to an address of an internal
// IPv4 range. The kernel then translates that range to the outside address
// (conntrack NAT44 with overload), which makes the whole stateful (RFC 6146).
// Nothing here touches the OS: nat64.go feeds it packets from a TUN device.
// ============================================================================

import (
	"encoding/binary"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"
)

const (
	nat64MTU = 1500 // MTU of the TUN device
	// IPv4 routes into the device get a smaller MTU, so a translated packet, which
	// grows by 20 bytes and by 8 more when it needs a fragment header, still fits.
	nat64V4MTU = nat64MTU - 28
	// TCP MSS the translator writes into SYNs from IPv6 hosts: a full IPv4 segment
	// then fits the IPv4 route MTU into the device.
	nat64MSS = nat64V4MTU - 40
	// A binding that carried no packet for this long is removed (RFC 6146's
	// established TCP session lifetime, the longest of its timers).
	nat64Idle = 2*time.Hour + 4*time.Minute
)

var (
	// nat64Range is the internal IPv4 range: one address per IPv6 host, translated
	// again by the kernel on the way out. It never leaves the router.
	nat64Range = netip.MustParsePrefix("198.18.0.0/16")
	nat64WKP   = netip.MustParsePrefix("64:ff9b::/96")
)

// nat64PrefixLen reports whether RFC 6052 defines this prefix length.
func nat64PrefixLen(bits int) bool {
	switch bits {
	case 32, 40, 48, 56, 64, 96:
		return true
	}
	return false
}

// nat64Embed is the IPv6 address that represents v4 under prefix p (RFC 6052 2.2):
// bits 64-71 stay zero.
func nat64Embed(p netip.Prefix, v4 netip.Addr) netip.Addr {
	b := p.Masked().Addr().As16()
	a := v4.As4()
	for i, j := p.Bits()/8, 0; j < 4; i++ {
		if i == 8 {
			continue
		}
		b[i] = a[j]
		j++
	}
	return netip.AddrFrom16(b)
}

// nat64Extract is the inverse of nat64Embed.
func nat64Extract(p netip.Prefix, v6 netip.Addr) (netip.Addr, bool) {
	if !p.Contains(v6) {
		return netip.Addr{}, false
	}
	b := v6.As16()
	var a [4]byte
	for i, j := p.Bits()/8, 0; j < 4; i++ {
		if i == 8 {
			continue
		}
		a[j] = b[i]
		j++
	}
	return netip.AddrFrom4(a), true
}

var nonGlobal4 = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"), netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"), netip.MustParsePrefix("127.0.0.0/8"),
	netip.MustParsePrefix("169.254.0.0/16"), netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.0.0.0/24"), netip.MustParsePrefix("192.168.0.0/16"),
	netip.MustParsePrefix("198.18.0.0/15"), netip.MustParsePrefix("224.0.0.0/3"),
}

func global4(a netip.Addr) bool {
	for _, p := range nonGlobal4 {
		if p.Contains(a) {
			return false
		}
	}
	return true
}

// unicast4 rejects what can never be a translated peer: multicast, broadcast,
// loopback, "this network" and the internal range.
func unicast4(a netip.Addr) bool {
	b := a.As4()
	return a.Is4() && b[0] != 0 && b[0] != 127 && b[0] < 224 && !nat64Range.Contains(a)
}

// nat64ACE is one parsed IPv6 access list entry.
type nat64ACE struct {
	permit   bool
	src, dst netip.Prefix
}

// nat64Snap is the configuration a translator works with; it is replaced whole.
type nat64Snap struct {
	prefix  netip.Prefix
	dynamic bool       // a v6v4 list statement is active
	acl     []nat64ACE // which sources (and destinations) it translates
	static6 map[netip.Addr]netip.Addr
	static4 map[netip.Addr]netip.Addr
}

func (s *nat64Snap) permits(src, dst netip.Addr) bool {
	for _, e := range s.acl {
		if e.src.Contains(src) && e.dst.Contains(dst) {
			return e.permit
		}
	}
	return false
}

// remoteTo4 maps an address under the prefix to the IPv4 peer it stands for.
func (s *nat64Snap) remoteTo4(a netip.Addr) (netip.Addr, bool) {
	v4, ok := nat64Extract(s.prefix, a)
	if !ok || !unicast4(v4) || s.static4[v4].IsValid() || s.prefix == nat64WKP && !global4(v4) {
		return netip.Addr{}, false
	}
	return v4, true
}

// remoteTo6 maps an IPv4 peer to its address under the prefix.
func (s *nat64Snap) remoteTo6(a netip.Addr) (netip.Addr, bool) {
	if !unicast4(a) || s.static4[a].IsValid() || s.prefix == nat64WKP && !global4(a) {
		return netip.Addr{}, false
	}
	return nat64Embed(s.prefix, a), true
}

// nat64Binding ties an IPv6 host to its internal IPv4 address.
type nat64Binding struct {
	v6, v4  netip.Addr
	created time.Time
	used    atomic.Int64 // unix nanoseconds
}

// nat64Counters are the translator's statistics.
type nat64Counters struct {
	in6, out4, in4, out6 atomic.Uint64
	denied               atomic.Uint64 // IPv6 source not permitted by the access list
	noBinding            atomic.Uint64 // IPv4 packet for an internal address no host holds
	exhausted            atomic.Uint64 // no free internal address
	dropped              atomic.Uint64 // every packet not translated, including the three above
}

type nat64Xlat struct {
	snap atomic.Pointer[nat64Snap]
	now  func() time.Time

	mu   sync.Mutex
	fast nat64Fast // the kernel fast path, nil without one
	by6  map[netip.Addr]*nat64Binding
	by4  map[netip.Addr]*nat64Binding
	next uint32 // offset in nat64Range of the next address to try
	size uint32 // addresses in nat64Range; tests make it smaller

	stats nat64Counters
	siit
}

func newNAT64Xlat(s *nat64Snap) *nat64Xlat {
	x := &nat64Xlat{now: time.Now, by6: map[netip.Addr]*nat64Binding{}, by4: map[netip.Addr]*nat64Binding{}, next: 2,
		size: 1 << (32 - nat64Range.Bits())}
	x.siit.m = x
	x.snap.Store(s)
	return x
}

func rangeAddr(off uint32) netip.Addr {
	b := nat64Range.Addr().As4()
	v := binary.BigEndian.Uint32(b[:]) + off
	binary.BigEndian.PutUint32(b[:], v)
	return netip.AddrFrom4(b)
}

// hostTo4 is the IPv4 address of an IPv6 host: its static one, or its binding,
// created when alloc is set and the access list permits the packet.
func (x *nat64Xlat) hostTo4(s *nat64Snap, a, dst netip.Addr, alloc bool) (netip.Addr, bool) {
	if v4, ok := s.static6[a]; ok {
		return v4, true
	}
	now := sinceStart(x.now())
	x.mu.Lock()
	defer x.mu.Unlock()
	if b := x.by6[a]; b != nil {
		b.used.Store(now)
		return b.v4, true
	}
	if !alloc {
		return netip.Addr{}, false
	}
	if !s.dynamic || !s.permits(a, dst) {
		x.stats.denied.Add(1)
		return netip.Addr{}, false
	}
	size := x.size
	for range size {
		off := x.next
		if x.next++; x.next >= size-1 {
			x.next = 2 // .0.0 is the network, .0.1 kept free, the last is broadcast
		}
		v4 := rangeAddr(off)
		if old := x.by4[v4]; old != nil {
			if time.Duration(now-x.lastUsed(old)) < nat64Idle {
				continue
			}
			x.unbind(old)
		}
		b := &nat64Binding{v6: a, v4: v4, created: processStart.Add(time.Duration(now))}
		b.used.Store(now)
		x.by6[a], x.by4[v4] = b, b
		if x.fast != nil {
			x.fast.bind(a, v4)
		}
		return v4, true
	}
	x.stats.exhausted.Add(1)
	return netip.Addr{}, false
}

// hostTo6 is the IPv6 host behind an internal or static IPv4 address.
func (x *nat64Xlat) hostTo6(s *nat64Snap, a netip.Addr) (netip.Addr, bool) {
	if v6, ok := s.static4[a]; ok {
		return v6, true
	}
	x.mu.Lock()
	defer x.mu.Unlock()
	if b := x.by4[a]; b != nil {
		b.used.Store(sinceStart(x.now()))
		return b.v6, true
	}
	return netip.Addr{}, false
}

// lastUsed is when a binding last carried a packet (sinceStart), in either path. x.mu is held.
func (x *nat64Xlat) lastUsed(b *nat64Binding) int64 {
	u := b.used.Load()
	if x.fast != nil {
		u = max(u, x.fast.used(b.v6, b.v4))
	}
	return u
}

// unbind removes a binding. x.mu is held.
func (x *nat64Xlat) unbind(b *nat64Binding) {
	delete(x.by4, b.v4)
	delete(x.by6, b.v6)
	if x.fast != nil {
		x.fast.unbind(b.v6, b.v4)
	}
}

// expire removes bindings idle for longer than nat64Idle.
func (x *nat64Xlat) expire() {
	now := sinceStart(x.now())
	x.mu.Lock()
	defer x.mu.Unlock()
	for _, b := range x.by4 {
		if time.Duration(now-b.used.Load()) >= nat64Idle && time.Duration(now-x.lastUsed(b)) >= nat64Idle {
			x.unbind(b)
		}
	}
}

// setSnap replaces the configuration, and the static mappings in the fast path.
func (x *nat64Xlat) setSnap(s *nat64Snap) {
	x.mu.Lock()
	defer x.mu.Unlock()
	old := x.snap.Swap(s)
	if x.fast == nil {
		return
	}
	for v6, v4 := range old.static6 {
		if s.static6[v6] != v4 {
			x.fast.unbind(v6, v4)
			if b := x.by4[v4]; b != nil { // a dynamic binding that the static one hid
				x.fast.bind(b.v6, v4)
			}
		}
	}
	for v6, v4 := range s.static6 {
		x.fast.bind(v6, v4)
	}
}

// setFast attaches the kernel fast path and gives it every binding.
func (x *nat64Xlat) setFast(f nat64Fast) {
	x.mu.Lock()
	defer x.mu.Unlock()
	x.fast = f
	if f == nil {
		return
	}
	for _, b := range x.by4 {
		f.bind(b.v6, b.v4)
	}
	for v6, v4 := range x.snap.Load().static6 {
		f.bind(v6, v4)
	}
}

// ---------------------------------------------------------------------------
// checksums

func sum16(b []byte) uint32 {
	var s uint32
	for ; len(b) >= 2; b = b[2:] {
		s += uint32(b[0])<<8 | uint32(b[1])
	}
	if len(b) == 1 {
		s += uint32(b[0]) << 8
	}
	return s
}

func fold(s uint32) uint16 {
	for s>>16 != 0 {
		s = s&0xffff + s>>16
	}
	return uint16(s)
}

// csumAdjust updates a checksum for data whose sum went from old to new (RFC 1624).
func csumAdjust(ck uint16, old, new uint32) uint16 {
	return ^fold(uint32(^ck) + uint32(^fold(old)) + uint32(fold(new)))
}

func addrSum(a ...netip.Addr) uint32 {
	var s uint32
	for _, x := range a {
		s += sum16(x.AsSlice())
	}
	return s
}

// pseudo6 is the sum of the IPv6 pseudo-header.
func pseudo6(src, dst netip.Addr, length int, proto byte) uint32 {
	return addrSum(src, dst) + uint32(length>>16) + uint32(length&0xffff) + uint32(proto)
}

// fixL4 adjusts the TCP or UDP checksum of a first fragment for new addresses.
// A UDP checksum of zero means none was computed; the caller handles it.
func fixL4(proto byte, l4 []byte, old, new uint32) {
	at := 16
	switch proto {
	case 6:
	case 17:
		at = 6
	default:
		return
	}
	if len(l4) < at+2 {
		return
	}
	ck := binary.BigEndian.Uint16(l4[at:])
	if proto == 17 && ck == 0 {
		return
	}
	ck = csumAdjust(ck, old, new)
	if proto == 17 && ck == 0 {
		ck = 0xffff
	}
	binary.BigEndian.PutUint16(l4[at:], ck)
}

// clampMSS lowers the MSS option of a TCP SYN, adjusting the checksum.
func clampMSS(tcp []byte, mss uint16) {
	if len(tcp) < 20 || tcp[13]&0x02 == 0 {
		return
	}
	hl := int(tcp[12]>>4) * 4
	if hl < 20 || hl > len(tcp) {
		return
	}
	for o := tcp[20:hl]; len(o) > 0; {
		switch o[0] {
		case 0:
			return
		case 1:
			o = o[1:]
			continue
		}
		if len(o) < 2 || o[1] < 2 || int(o[1]) > len(o) {
			return
		}
		if o[0] == 2 && o[1] == 4 {
			if v := binary.BigEndian.Uint16(o[2:]); v > mss {
				ck := binary.BigEndian.Uint16(tcp[16:])
				binary.BigEndian.PutUint16(tcp[16:], csumAdjust(ck, uint32(v), uint32(mss)))
				binary.BigEndian.PutUint16(o[2:], mss)
			}
			return
		}
		o = o[o[1]:]
	}
}

// ---------------------------------------------------------------------------
// the header translation, for any mapping of addresses

// siit translates packets as RFC 7915 describes; its mapper supplies the addresses.
// Stateful NAT64 (nat64Xlat) and the customer side of 464XLAT (clat.go) use it.
type siit struct {
	m    xlatMapper
	ipID atomic.Uint32
}

// xlatMapper translates the addresses of a packet, or refuses it.
type xlatMapper interface {
	map64(src, dst netip.Addr, m xlatMsg) (src4, dst4 netip.Addr, ok bool)
	map46(src, dst netip.Addr, m xlatMsg) (src6, dst6 netip.Addr, ok bool)
	// maxMSS is the largest TCP MSS a translated SYN may carry, 0 for no limit.
	maxMSS(from6 bool) uint16
}

// xlatMsg is what a mapper may need to know about a packet besides its addresses.
type xlatMsg struct {
	inner   bool   // the packet quoted in an ICMP error: it travelled the other way
	icmpErr bool   // an ICMP error, which any router on the way may have sent
	proto   byte   // upper-layer protocol, as this family numbers it
	l4      []byte // the upper layer from its header, nil in a later fragment
	frag    bool   // a fragment, of the packet with this identification
	fragID  uint32
}

func (x *nat64Xlat) maxMSS(from6 bool) uint16 {
	if from6 {
		return nat64MSS
	}
	return 0
}

func (x *nat64Xlat) map64(src, dst netip.Addr, m xlatMsg) (src4, dst4 netip.Addr, ok bool) {
	s := x.snap.Load()
	if m.inner {
		if src4, ok = s.remoteTo4(src); ok {
			dst4, ok = x.hostTo4(s, dst, src, false)
		}
		return src4, dst4, ok
	}
	if dst4, ok = s.remoteTo4(dst); ok {
		src4, ok = x.hostTo4(s, src, dst, true)
	}
	return src4, dst4, ok
}

func (x *nat64Xlat) map46(src, dst netip.Addr, m xlatMsg) (src6, dst6 netip.Addr, ok bool) {
	s := x.snap.Load()
	if m.inner {
		if src6, ok = x.hostTo6(s, src); ok {
			dst6, ok = s.remoteTo6(dst)
		}
		return src6, dst6, ok
	}
	if dst6, ok = x.hostTo6(s, dst); !ok {
		if !s.static4[dst].IsValid() {
			x.stats.noBinding.Add(1)
		}
		return src6, dst6, false
	}
	if src6, ok = s.remoteTo6(src); !ok && m.icmpErr && unicast4(src) && !s.static4[src].IsValid() {
		// An error from a router with a private address (often the router
		// itself: "fragmentation needed" on a narrow uplink). RFC 6791 leaves
		// its IPv6 source to the operator; embedding it, even under the
		// well-known prefix, keeps path MTU discovery and traceroute working.
		src6, ok = nat64Embed(s.prefix, src), true
	}
	return src6, dst6, ok
}

// ---------------------------------------------------------------------------
// IPv6 -> IPv4

// from6 translates a packet read from the device that the kernel routed to the
// prefix. It returns the IPv4 packet, written into out, or nil to drop it.
func (x *nat64Xlat) from6(p, out []byte) []byte {
	// the kernel's own neighbor discovery and MLD on the device: not traffic
	if len(p) >= 40 && (p[24] == 0xff || p[8] == 0xfe && p[9]&0xc0 == 0x80) {
		return nil
	}
	x.stats.in6.Add(1)
	r := x.xlat6(p, out, false)
	if r == nil {
		x.stats.dropped.Add(1)
		return nil
	}
	x.stats.out4.Add(1)
	return r
}

// xlat6 translates an IPv6 packet; inner is set for the packet quoted in an ICMPv6
// error, whose source is the remote end and which may be truncated.
func (x *siit) xlat6(p, out []byte, inner bool) []byte {
	if len(p) < 40 || p[0]>>4 != 6 || len(out) < len(p) {
		return nil
	}
	plen := int(binary.BigEndian.Uint16(p[4:]))
	if !inner {
		if 40+plen > len(p) {
			return nil
		}
		p = p[:40+plen]
	}
	src := netip.AddrFrom16([16]byte(p[8:24]))
	dst := netip.AddrFrom16([16]byte(p[24:40]))
	nh, off := p[6], 40
	frag, fragOff, mf, fragID := false, 0, false, uint32(0)
walk:
	for !frag || fragOff == 0 {
		switch nh {
		case 0, 43, 60: // hop-by-hop, routing, destination options
			if off+8 > len(p) || nh == 43 && p[off+3] != 0 {
				return nil
			}
			nh, off = p[off], off+(int(p[off+1])+1)*8
		case 44:
			if off+8 > len(p) || frag {
				return nil
			}
			v := binary.BigEndian.Uint16(p[off+2:])
			frag, fragOff, mf, fragID = true, int(v&0xfff8), v&1 == 1, binary.BigEndian.Uint32(p[off+4:])
			nh, off = p[off], off+8
		default:
			break walk
		}
	}
	if off > len(p) || nh == 51 || nh == 50 && inner {
		return nil
	}
	msg := xlatMsg{inner: inner, proto: nh, frag: frag, fragID: fragID}
	if fragOff == 0 {
		msg.l4 = p[off:]
		msg.icmpErr = nh == 58 && !frag && len(p) > off && p[off] < 128
	}
	src4, dst4, ok := x.m.map64(src, dst, msg)
	if !ok {
		return nil
	}
	proto := nh
	if proto == 58 {
		proto = 1
	}
	payload := p[off:]
	ulen := plen - (off - 40) // upper-layer length, as the header states it
	h := out[:20]
	h[0], h[1] = 0x45, p[0]<<4|p[1]>>4
	total := 20 + ulen
	if total > 0xffff || ulen < 0 {
		return nil
	}
	binary.BigEndian.PutUint16(h[2:], uint16(total))
	var flags uint16
	id := uint16(x.ipID.Add(1))
	switch {
	case frag:
		id = uint16(fragID)
		flags = uint16(fragOff >> 3)
		if mf {
			flags |= 0x2000
		}
	case total > 1260:
		flags = 0x4000 // DF
	}
	binary.BigEndian.PutUint16(h[4:], id)
	binary.BigEndian.PutUint16(h[6:], flags)
	h[8], h[9] = p[7], proto
	h[10], h[11] = 0, 0
	copy(h[12:16], src4.AsSlice())
	copy(h[16:20], dst4.AsSlice())
	n := 20
	if proto == 1 {
		if frag {
			return nil
		}
		m := x.icmp6to4(payload, out[20:], inner)
		if m < 0 {
			return nil
		}
		n += m
		if !inner {
			total = n
		}
		binary.BigEndian.PutUint16(h[2:], uint16(total))
	} else {
		n += copy(out[20:], payload)
		if fragOff == 0 {
			l4 := out[20:n]
			fixL4(proto, l4, addrSum(src, dst), addrSum(src4, dst4))
			if mss := x.m.maxMSS(true); proto == 6 && !inner && mss != 0 {
				clampMSS(l4, mss)
			}
		}
	}
	binary.BigEndian.PutUint16(h[10:], ^fold(sum16(h)))
	return out[:n]
}

// icmp6to4 translates an ICMPv6 message into out; it returns the length, or -1 to drop.
func (x *siit) icmp6to4(m, out []byte, inner bool) int {
	if len(m) < 8 {
		return -1
	}
	typ, code := m[0], m[1]
	n := 8
	copy(out[4:8], m[4:8])
	errMsg := false
	switch typ {
	case 128, 129:
		typ, code = 8+(typ-128)*248, 0 // 128 -> 8, 129 -> 0
		n += copy(out[8:], m[8:])
	case 1:
		if code > 4 {
			return -1
		}
		typ, code, errMsg = 3, [5]byte{1, 10, 1, 1, 3}[code], true
		clear(out[4:8])
	case 2:
		mtu := binary.BigEndian.Uint32(m[4:]) - 20
		if mtu > 0xffff {
			mtu = 0xffff
		}
		typ, code, errMsg = 3, 4, true
		binary.BigEndian.PutUint32(out[4:], mtu)
	case 3:
		typ, errMsg = 11, true
		clear(out[4:8])
	case 4:
		if code != 1 {
			return -1
		}
		typ, code, errMsg = 3, 2, true
		clear(out[4:8])
	default:
		return -1
	}
	if errMsg {
		if inner {
			return -1 // an error about an error
		}
		q := x.xlat6(m[8:], out[8:], true)
		if q == nil {
			return -1
		}
		n += len(q)
	}
	out[0], out[1], out[2], out[3] = typ, code, 0, 0
	binary.BigEndian.PutUint16(out[2:], ^fold(sum16(out[:n])))
	return n
}

// ---------------------------------------------------------------------------
// IPv4 -> IPv6

// from4 translates an IPv4 packet the kernel routed to the internal range or to a
// static address. It returns the IPv6 packet, written into out, or nil to drop it.
func (x *nat64Xlat) from4(p, out []byte) []byte {
	x.stats.in4.Add(1)
	r := x.xlat4(p, out, false)
	if r == nil {
		x.stats.dropped.Add(1)
		return nil
	}
	x.stats.out6.Add(1)
	return r
}

// icmp4Error reports whether p (IPv4, header length ihl) is an unfragmented ICMP
// error message: destination unreachable, time exceeded or parameter problem.
func icmp4Error(p []byte, ihl int) bool {
	if p[9] != 1 || binary.BigEndian.Uint16(p[6:])&0x3fff != 0 || len(p) <= ihl {
		return false
	}
	t := p[ihl]
	return t == 3 || t == 11 || t == 12
}

func (x *siit) xlat4(p, out []byte, inner bool) []byte {
	if len(p) < 20 || p[0]>>4 != 4 {
		return nil
	}
	ihl := int(p[0]&0x0f) * 4
	total := int(binary.BigEndian.Uint16(p[2:]))
	if ihl < 20 || ihl > len(p) || total < ihl || !inner && total > len(p) {
		return nil
	}
	if !inner {
		p = p[:total]
	}
	if len(out) < len(p)+48 {
		return nil
	}
	fl := binary.BigEndian.Uint16(p[6:])
	fragOff, mf := int(fl&0x1fff)*8, fl&0x2000 != 0
	frag := mf || fragOff != 0
	proto := p[9]
	src := netip.AddrFrom4([4]byte(p[12:16]))
	dst := netip.AddrFrom4([4]byte(p[16:20]))
	msg := xlatMsg{inner: inner, proto: proto, icmpErr: icmp4Error(p, ihl), frag: frag, fragID: uint32(binary.BigEndian.Uint16(p[4:]))}
	if fragOff == 0 {
		msg.l4 = p[ihl:]
	}
	src6, dst6, ok := x.m.map46(src, dst, msg)
	if !ok {
		return nil
	}
	nh := proto
	if nh == 1 {
		nh = 58
	}
	payload := p[ihl:]
	ulen := total - ihl
	h := out[:40]
	h[0], h[1], h[2], h[3] = 0x60|p[1]>>4, p[1]<<4, 0, 0
	h[7] = p[8]
	copy(h[8:24], src6.AsSlice())
	copy(h[24:40], dst6.AsSlice())
	n := 40
	if frag {
		h[6] = 44
		f := out[40:48]
		f[0], f[1] = nh, 0
		v := uint16(fragOff)
		if mf {
			v |= 1
		}
		binary.BigEndian.PutUint16(f[2:], v)
		binary.BigEndian.PutUint32(f[4:], uint32(binary.BigEndian.Uint16(p[4:])))
		n = 48
	} else {
		h[6] = nh
	}
	plen := ulen + n - 40
	if proto == 1 {
		if frag {
			return nil
		}
		m := x.icmp4to6(payload, out[n:], inner, src6, dst6)
		if m < 0 {
			return nil
		}
		if !inner {
			plen = m
		}
		n += m
	} else {
		start := n
		n += copy(out[n:], payload)
		if fragOff == 0 {
			l4 := out[start:n]
			if proto == 17 && !frag && !inner && len(l4) >= 8 && binary.BigEndian.Uint16(l4[6:]) == 0 {
				// IPv6 requires the UDP checksum IPv4 may leave out
				ck := ^fold(pseudo6(src6, dst6, len(l4), 17) + sum16(l4))
				if ck == 0 {
					ck = 0xffff
				}
				binary.BigEndian.PutUint16(l4[6:], ck)
			} else if proto == 17 && frag && len(l4) >= 8 && binary.BigEndian.Uint16(l4[6:]) == 0 {
				return nil
			} else {
				fixL4(proto, l4, addrSum(src, dst), addrSum(src6, dst6))
			}
			if mss := x.m.maxMSS(false); proto == 6 && !inner && mss != 0 {
				clampMSS(l4, mss)
			}
		}
	}
	if plen > 0xffff {
		return nil
	}
	binary.BigEndian.PutUint16(h[4:], uint16(plen))
	return out[:n]
}

// icmp4to6 translates an ICMPv4 message into out; it returns the length, or -1.
func (x *siit) icmp4to6(m, out []byte, inner bool, src6, dst6 netip.Addr) int {
	if len(m) < 8 {
		return -1
	}
	typ, code := m[0], m[1]
	n := 8
	copy(out[4:8], m[4:8])
	errMsg := false
	switch typ {
	case 8, 0:
		typ, code = 129-typ/8, 0 // 8 -> 128, 0 -> 129
		n += copy(out[8:], m[8:])
	case 3:
		errMsg = true
		clear(out[4:8])
		switch code {
		case 0, 1, 5, 6, 7, 8, 11, 12:
			typ, code = 1, 0
		case 9, 10, 13, 15:
			typ, code = 1, 1
		case 3:
			typ, code = 1, 4
		case 2:
			typ, code = 4, 1
			binary.BigEndian.PutUint32(out[4:], 6) // points at the next header field
		case 4:
			mtu := uint32(binary.BigEndian.Uint16(m[6:])) + 20
			if mtu < 1280 {
				mtu = 1280
			}
			typ, code = 2, 0
			binary.BigEndian.PutUint32(out[4:], mtu)
		default:
			return -1
		}
	case 11:
		typ, errMsg = 3, true
		clear(out[4:8])
	default:
		return -1
	}
	if errMsg {
		if inner {
			return -1
		}
		q := x.xlat4(m[8:], out[8:], true)
		if q == nil {
			return -1
		}
		n += len(q)
		if max := 1280 - 40; n > max { // an ICMPv6 error must fit the minimum MTU
			n = max
		}
	}
	out[0], out[1], out[2], out[3] = typ, code, 0, 0
	// for a quoted echo this covers only what is quoted; nobody checks that one
	binary.BigEndian.PutUint16(out[2:], ^fold(pseudo6(src6, dst6, n, 58)+sum16(out[:n])))
	return n
}
