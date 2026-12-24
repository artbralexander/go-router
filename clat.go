package main

// ============================================================================
// 464XLAT, customer side (RFC 6877): "tunnel mode nat64 clat". IPv4 packets routed
// into the interface leave the router as IPv6 (RFC 7915, stateless), addressed to the
// provider's NAT64, which turns them back into IPv4. The interface is a TUN device;
// the translator is NAT64's (siit in nat64_xlat.go), with the eBPF program of
// nat64_bpf.go in front of it. This file: the address mapping, the packets that need
// more than a translation, what to do for a configuration and the state of the uplink
// (planCLAT), and how the provider's prefix is discovered (RFC 7050, RFC 8781).
// v6access.go runs it.
// ============================================================================

import (
	"encoding/binary"
	"errors"
	"fmt"
	"hash/fnv"
	"net/netip"
	"slices"
	"sync/atomic"
	"time"
)

// clatIID are the first 32 bits of the interface identifier under which IPv4 hosts
// appear in a /64 of the delegated prefix: PREFIX:64:464:<IPv4>. Routers and hosts
// numbered ::1, ::2 in the same /64 stay reachable.
var clatIID = [4]byte{0x00, 0x64, 0x04, 0x64}

// xlatDummy is the source of what IPv6-only routers say about a translated packet: they
// have no IPv4 address (RFC 7600 section 4.9).
var xlatDummy = netip.MustParseAddr("192.0.0.8")

// clatSnap is what the translator works with; it is replaced whole.
type clatSnap struct {
	plat netip.Prefix // the provider's NAT64 prefix
	own  netip.Prefix // IPv4 hosts appear under it; a /128 is the one address of own4
	own4 netip.Addr
	mtu6 int        // of the uplink: the longest IPv6 packet
	mapd *mapDomain // MAP (mapxlat.go), whose rules say more than plat and own; nil: 464XLAT
}

func (s *clatSnap) mtu4() int { return s.mtu6 - 20 }

// hostUnicast4 reports an address a host can have; NAT64's internal range is one here.
func hostUnicast4(a netip.Addr) bool {
	b := a.As4()
	return b[0] != 0 && b[0] != 127 && b[0] < 224
}

func (s *clatSnap) ownTo6(a netip.Addr) (netip.Addr, bool) {
	if s.own.Bits() == 128 {
		return s.own.Addr(), a == s.own4
	}
	return nat64Embed(s.own, a), hostUnicast4(a)
}

func (s *clatSnap) ownTo4(a netip.Addr) (netip.Addr, bool) {
	if s.own.Bits() == 128 {
		return s.own4, a == s.own.Addr()
	}
	v4, ok := nat64Extract(s.own, a)
	return v4, ok && hostUnicast4(v4)
}

func (s *clatSnap) platTo6(a netip.Addr) (netip.Addr, bool) {
	return nat64Embed(s.plat, a), hostUnicast4(a) && (s.plat != nat64WKP || global4(a))
}

func (s *clatSnap) platTo4(a netip.Addr) (netip.Addr, bool) {
	v4, ok := nat64Extract(s.plat, a)
	return v4, ok && hostUnicast4(v4) && (s.plat != nat64WKP || global4(v4))
}

type clatCounters struct {
	in4, out6, in6, out4 atomic.Uint64
	dropped              atomic.Uint64
	tooBig               atomic.Uint64 // answered with "fragmentation needed"
	fragmented           atomic.Uint64
}

// clatXlat translates the packets of one interface.
type clatXlat struct {
	siit
	snap  atomic.Pointer[clatSnap] // nil while the uplink is not usable
	stats clatCounters

	errSec, errN atomic.Int64 // ICMP errors this second
}

func newCLATXlat() *clatXlat {
	x := &clatXlat{}
	x.siit.m = x
	return x
}

func (x *clatXlat) maxMSS(bool) uint16 {
	if s := x.snap.Load(); s != nil {
		return uint16(min(s.mtu4()-40, 0xffff))
	}
	return 0
}

func (x *clatXlat) map64(src, dst netip.Addr, m xlatMsg) (src4, dst4 netip.Addr, ok bool) {
	s := x.snap.Load()
	if s == nil {
		return src4, dst4, false
	}
	if s.mapd != nil {
		return s.mapd.map64(src, dst, m)
	}
	if m.inner { // the packet we sent
		if src4, ok = s.ownTo4(src); ok {
			dst4, ok = s.platTo4(dst)
		}
		return src4, dst4, ok
	}
	if dst4, ok = s.ownTo4(dst); !ok {
		return src4, dst4, false
	}
	if src4, ok = s.platTo4(src); !ok && m.icmpErr && !s.plat.Contains(src) {
		src4, ok = xlatDummy, true
	}
	return src4, dst4, ok
}

func (x *clatXlat) map46(src, dst netip.Addr, m xlatMsg) (src6, dst6 netip.Addr, ok bool) {
	s := x.snap.Load()
	if s == nil {
		return src6, dst6, false
	}
	if s.mapd != nil {
		return s.mapd.map46(src, dst, m)
	}
	if m.inner { // the packet we delivered
		if dst6, ok = s.ownTo6(dst); ok {
			src6, ok = s.platTo6(src)
		}
		return src6, dst6, ok
	}
	if dst6, ok = s.platTo6(dst); !ok {
		return src6, dst6, false
	}
	if src6, ok = s.ownTo6(src); !ok && m.icmpErr && s.own.Bits() == 128 {
		src6, ok = s.own.Addr(), true // from a router behind the one address
	}
	return src6, dst6, ok
}

// handle translates a packet read from the device and calls write with what to send,
// which is valid only during the call.
func (x *clatXlat) handle(p, out []byte, write func([]byte)) {
	s := x.snap.Load()
	switch {
	case len(p) < 20:
		return
	case s != nil && s.mapd != nil && s.mapd.encap:
		x.handleEncap(s, p, out, write)
		return
	case p[0]>>4 == 6:
		// the kernel's own neighbor discovery and MLD on the device: not traffic
		if len(p) < 40 || p[24] == 0xff || p[8] == 0xfe && p[9]&0xc0 == 0x80 {
			return
		}
		x.stats.in6.Add(1)
		if r := x.xlat6(p, out, false); r != nil {
			x.stats.out4.Add(1)
			write(r)
			return
		}
	case p[0]>>4 == 4 && s != nil:
		if p[16]&0xf0 == 0xe0 || [4]byte(p[16:20]) == [4]byte{255, 255, 255, 255} {
			return // multicast of the router's own protocols
		}
		x.stats.in4.Add(1)
		fl := binary.BigEndian.Uint16(p[6:])
		limit := s.mtu4()
		if fl&0x3fff != 0 {
			limit -= 8 // a fragment header
		}
		if len(p) <= limit {
			if r := x.xlat4(p, out, false); r != nil {
				x.stats.out6.Add(1)
				write(r)
				return
			}
			break
		}
		if fl&0x4000 != 0 {
			x.stats.tooBig.Add(1)
			if x.mayError() {
				if e := icmp4TooBig(p, limit); e != nil {
					write(e)
				}
			}
			break
		}
		x.stats.fragmented.Add(1)
		sent := false
		for _, f := range fragment4(p, s.mtu4()-8) {
			if r := x.xlat4(f, out, false); r != nil {
				write(r)
				sent = true
			}
		}
		if sent {
			x.stats.out6.Add(1)
			return
		}
	}
	x.stats.dropped.Add(1)
}

// mayError limits the ICMP errors to 500 a second.
func (x *clatXlat) mayError() bool {
	if now := time.Now().Unix(); x.errSec.Swap(now) != now {
		x.errN.Store(0)
	}
	return x.errN.Add(1) <= 500
}

// icmp4TooBig is the "fragmentation needed" for a packet, or nil when there must be none.
// It comes from the packet's destination. This router's own address would do as well for
// the sender, but the kernel receives the error on the tunnel, and with rp_filter (2 by
// default on Debian) it drops a source that has no route through there. The destination
// has one: the packet took it.
func icmp4TooBig(p []byte, mtu int) []byte {
	ihl := int(p[0]&0x0f) * 4
	if ihl < 20 || len(p) < ihl+8 || binary.BigEndian.Uint16(p[6:])&0x1fff != 0 || icmp4Error(p, ihl) {
		return nil
	}
	q := p[:min(len(p), ihl+8, 576-28)]
	b := make([]byte, 28+len(q))
	b[0], b[8], b[9] = 0x45, 64, 1
	binary.BigEndian.PutUint16(b[2:], uint16(len(b)))
	copy(b[12:16], p[16:20])
	copy(b[16:20], p[12:16])
	binary.BigEndian.PutUint16(b[10:], ^fold(sum16(b[:20])))
	b[20], b[21] = 3, 4
	binary.BigEndian.PutUint16(b[26:], uint16(mtu))
	copy(b[28:], q)
	binary.BigEndian.PutUint16(b[22:], ^fold(sum16(b[20:])))
	return b
}

// fragment4 cuts an IPv4 packet, which may be a fragment itself, into fragments of at
// most mtu bytes. Options are left out of all but the first.
func fragment4(p []byte, mtu int) [][]byte {
	if len(p) < 20 {
		return nil
	}
	ihl, total := int(p[0]&0x0f)*4, int(binary.BigEndian.Uint16(p[2:]))
	if ihl < 20 || total < ihl || total > len(p) || mtu < ihl+8 {
		return nil
	}
	fl := binary.BigEndian.Uint16(p[6:])
	off, last := int(fl&0x1fff)*8, fl&0x2000 == 0
	var out [][]byte
	for data := p[ihl:total]; len(data) > 0; {
		n := min(len(data), (mtu-ihl)&^7)
		h := p[:ihl]
		if len(out) > 0 {
			h = p[:20]
		}
		f := append(slices.Clone(h), data[:n]...)
		f[0] = 0x40 | byte(len(h)/4)
		data = data[n:]
		v := uint16(off / 8)
		if len(data) > 0 || !last {
			v |= 0x2000
		}
		off += n
		binary.BigEndian.PutUint16(f[2:], uint16(len(f)))
		binary.BigEndian.PutUint16(f[6:], v)
		f[10], f[11] = 0, 0
		binary.BigEndian.PutUint16(f[10:], ^fold(sum16(f[:len(h)])))
		out = append(out, f)
	}
	return out
}

// ---------------------------------------------------------------------------
// configuration and planning

const (
	clatFromPD       = "dhcp-pd"    // a /64 of the prefix delegated to the uplink
	clatFromAutoconf = "autoconfig" // an address in the uplink's own /64
)

func clatSourceNode(apply func(func(*GREConfig, string)) func(*iosB, []string) error) *cliNode {
	set := func(src string) func(b *iosB, t []string) error {
		return func(b *iosB, t []string) error {
			return apply(func(g *GREConfig, _ string) {
				if g.CLATSource, g.CLATSubnet = src, 0; len(t) > 5 {
					g.CLATSubnet = uint32(atoi(t[5]))
				}
			})(b, t)
		}
	}
	return kw("source", "The IPv6 addresses IPv4 hosts appear under",
		kw("dhcp-pd", "A /64 of the prefix delegated to the tunnel source",
			kw("subnet-id", "Which /64", param("<0-4294967295>", "Subnet number, 0 if absent").set(set(clatFromPD)).key(3))).set(set(clatFromPD)).key(3),
		kw("autoconfig", "One address in the /64 of the tunnel source, for the interface's IPv4 address").set(set(clatFromAutoconf)).key(3),
		param("X:X::X/M", "Prefix of length 32, 40, 48, 56, 64 or 96, or one address (/128)").set(func(b *iosB, t []string) error {
			p, err := netip.ParsePrefix(t[3])
			if err != nil {
				return err
			}
			return set(p.Masked().String())(b, t[:4])
		}).key(3))
}

// validateCLAT checks the lines of the mode. What is only missing is no error: the
// interface stays down and says why.
func (g *GREConfig) validateCLAT() error {
	if g.NAT64Prefix != "" {
		p, err := netip.ParsePrefix(g.NAT64Prefix)
		if err != nil || p.Masked() != p {
			return fmt.Errorf("tunnel nat64 prefix %s: need an IPv6 prefix without host bits", g.NAT64Prefix)
		}
		if err := usablePLAT(p); err != nil {
			return fmt.Errorf("tunnel nat64 prefix: %w", err)
		}
	}
	switch g.CLATSource {
	case "", clatFromPD, clatFromAutoconf:
	default:
		p, err := netip.ParsePrefix(g.CLATSource)
		if err != nil || !p.Addr().Is6() || p.Addr().Is4In6() || p.Masked() != p || p.Bits() != 128 && !nat64PrefixLen(p.Bits()) || !p.Addr().IsGlobalUnicast() {
			return fmt.Errorf("tunnel clat source %s: need a unicast IPv6 prefix of length 32, 40, 48, 56, 64 or 96, or one address (/128)", g.CLATSource)
		}
		if n, err := netip.ParsePrefix(g.NAT64Prefix); err == nil && n.Overlaps(p) {
			return errors.New("tunnel clat source and tunnel nat64 prefix overlap")
		}
	}
	if g.CLATSource != clatFromPD && g.CLATSubnet != 0 {
		return errors.New("subnet-id belongs to tunnel clat source dhcp-pd")
	}
	return nil
}

// usablePLAT checks a NAT64 prefix, which may come from the network.
func usablePLAT(p netip.Prefix) error {
	a := p.Addr()
	if !p.IsValid() || !a.Is6() || a.Is4In6() || !nat64PrefixLen(p.Bits()) {
		return fmt.Errorf("%s is no IPv6 prefix of length 32, 40, 48, 56, 64 or 96", p)
	}
	if !a.IsGlobalUnicast() || a.As16()[8] != 0 {
		return fmt.Errorf("%s cannot be a NAT64 prefix", p)
	}
	return nil
}

// clatPlan is what the interface does now; Problem says why it does nothing.
type clatPlan struct {
	Snap    clatSnap
	ProxyND netip.Addr // answered for on the uplink
	Problem string
}

// planCLAT works out the addresses. plat is the discovered prefix, used when none is
// configured.
func planCLAT(name string, g *GREConfig, own4 netip.Addr, up accessUplink, plat netip.Prefix) clatPlan {
	fail := func(f string, a ...any) clatPlan { return clatPlan{Problem: fmt.Sprintf(f, a...)} }
	if !up.Up {
		return fail("the uplink %s is down", g.Source)
	}
	s := clatSnap{own4: own4, mtu6: up.MTU}
	if g.MTU != 0 {
		s.mtu6 = min(s.mtu6, g.MTU+20)
	}
	if s.mtu6 < 1280 {
		return fail("the MTU of %s is below 1280, the least IPv6 needs", g.Source)
	}
	if g.NAT64Prefix != "" {
		plat, _ = netip.ParsePrefix(g.NAT64Prefix)
	}
	if !plat.IsValid() {
		return fail("no NAT64 prefix: none is configured or was discovered yet")
	}
	s.plat = plat
	var proxy netip.Addr
	switch g.CLATSource {
	case "":
		return fail("no tunnel clat source is configured")
	case clatFromPD:
		if !up.Delegated.IsValid() {
			return fail("no prefix is delegated to %s yet", up.Name)
		}
		sub, err := subPrefix(up.Delegated, g.CLATSubnet)
		if err != nil {
			return fail("%v", err)
		}
		a := sub.Addr().As16()
		copy(a[8:], clatIID[:])
		s.own = netip.PrefixFrom(netip.AddrFrom16(a), 96)
	case clatFromAutoconf:
		i := slices.IndexFunc(up.Addrs, func(p netip.Prefix) bool { return p.Bits() == 64 && !p.Addr().IsPrivate() })
		if i < 0 {
			return fail("%s has no address in a /64 yet", up.Name)
		}
		h := fnv.New64a()
		h.Write(append([]byte(name+" "), up.MAC...))
		a := up.Addrs[i].Masked().Addr().As16()
		binary.BigEndian.PutUint64(a[8:], h.Sum64()&^(3<<56)) // neither universal nor a group
		proxy = netip.AddrFrom16(a)
		s.own = netip.PrefixFrom(proxy, 128)
	default:
		s.own, _ = netip.ParsePrefix(g.CLATSource)
	}
	if s.own.Bits() == 128 && !own4.IsValid() {
		return fail("the interface needs an \"ip address\": a single IPv6 address stands for it")
	}
	if s.own.Overlaps(plat) {
		return fail("the NAT64 prefix %s overlaps the router's own %s", plat, s.own)
	}
	return clatPlan{Snap: s, ProxyND: proxy}
}

// ---------------------------------------------------------------------------
// discovery of the NAT64 prefix; all of it comes from outside

const maxPref64 = 8

// pref64Adv is one PREF64 option; Lifetime 0 withdraws the prefix.
type pref64Adv struct {
	Prefix   netip.Prefix
	Lifetime time.Duration
}

// parsePREF64Options reads the PREF64 options of a router advertisement (RFC 8781).
func parsePREF64Options(ra []byte) (_ []pref64Adv, err error) {
	defer recoverInput("router advertisement", &err)
	if len(ra) < 16 || ra[0] != 134 {
		return nil, errors.New("not a router advertisement")
	}
	var out []pref64Adv
	for o := ra[16:]; len(o) > 0; {
		if len(o) < 2 || o[1] == 0 || int(o[1])*8 > len(o) {
			return nil, errors.New("malformed option")
		}
		n := int(o[1]) * 8
		if o[0] == 38 && n == 16 && len(out) < maxPref64 {
			v := binary.BigEndian.Uint16(o[2:])
			var a [16]byte
			copy(a[:], o[4:16])
			for bits, code := range pref64Codes {
				p := netip.PrefixFrom(netip.AddrFrom16(a), bits).Masked()
				if code == v&7 && usablePLAT(p) == nil {
					out = append(out, pref64Adv{p, time.Duration(v>>3) * 8 * time.Second})
				}
			}
		}
		o = o[n:]
	}
	return out, nil
}

// pref64Table holds the advertised prefixes until their lifetimes end.
type pref64Table struct{ until map[netip.Prefix]time.Time }

func (t *pref64Table) heard(advs []pref64Adv, now time.Time) {
	for _, a := range advs {
		if a.Lifetime == 0 {
			delete(t.until, a.Prefix)
			continue
		}
		if t.until == nil {
			t.until = map[netip.Prefix]time.Time{}
		}
		if _, known := t.until[a.Prefix]; known || len(t.until) < maxPref64 {
			t.until[a.Prefix] = now.Add(a.Lifetime)
		}
	}
}

// best keeps cur while it is advertised, else takes the lowest prefix.
func (t *pref64Table) best(cur netip.Prefix, now time.Time) netip.Prefix {
	var b netip.Prefix
	for p, u := range t.until {
		switch {
		case !now.Before(u):
			delete(t.until, p)
		case p == cur:
			b = p
		case !(cur.IsValid() && b == cur) && (!b.IsValid() || p.Addr().Less(b.Addr()) || p.Addr() == b.Addr() && p.Bits() < b.Bits()):
			b = p
		}
	}
	return b
}

const ipv4onlyName = "ipv4only.arpa"

// prefixFromIPv4Only finds the NAT64 prefix in the AAAA records of ipv4only.arpa (RFC
// 7050): the well-known addresses 192.0.0.170 and .171 where RFC 6052 puts them. The rest of
// the address must be zero, so only one length fits.
func prefixFromIPv4Only(aaaa []netip.Addr) (netip.Prefix, bool) {
	for _, a := range aaaa {
		if !a.Is6() || a.Is4In6() {
			continue
		}
		for _, bits := range []int{96, 64, 56, 48, 40, 32} {
			p := netip.PrefixFrom(a.WithZone(""), bits).Masked()
			v4, ok := nat64Extract(p, a)
			if b := v4.As4(); ok && b[0] == 192 && b[1] == 0 && b[2] == 0 && b[3]&^1 == 170 &&
				nat64Embed(p, v4) == a && usablePLAT(p) == nil {
				return p, true
			}
		}
	}
	return netip.Prefix{}, false
}
