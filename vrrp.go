package main

// VRRPv3 (RFC 9568) for IPv4 and IPv6: the configuration model and its
// validation, the advertisement codec and the election state machine. The
// state machine is pure (it is given the time and the packets), so tests drive
// several of them against each other; vrrp_run.go runs one per group and
// vrrp_linux.go owns the sockets and the addresses.
//
// Ported from the unmerged "vrrp" branch (IPv4 and IPv6 elections per interface
// VRF, virtual MAC on a macvlan), then completed: several addresses per group,
// advertisement interval, preemption delay, object tracking with priority
// decrement, sync groups, shutdown, description, and the virtual address on the
// interface itself as the default.

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"
)

// VRRPGroup is one "vrrp N address-family ipv4|ipv6" block of an interface.
type VRRPGroup struct {
	Interface string `json:"interface"`
	ID        int    `json:"id"`     // virtual router ID, 1-255
	Family    string `json:"family"` // ipv4 or ipv6
	// Addresses are the virtual addresses, the primary first. An IPv6 group
	// without a link-local address gets one derived from the virtual MAC.
	Addresses    []string `json:"addresses"`
	Priority     int      `json:"priority,omitempty"`      // 1-254, default 100
	NoPreempt    bool     `json:"no_preempt,omitempty"`    // "no preempt"
	PreemptDelay int      `json:"preempt_delay,omitempty"` // seconds: "preempt delay minimum N"
	// AdvertiseMS is the advertisement interval in milliseconds (default 1000,
	// 10-40950, a multiple of 10: the field counts centiseconds).
	AdvertiseMS int         `json:"advertise_ms,omitempty"`
	Tracks      []VRRPTrack `json:"tracks,omitempty"`
	Description string      `json:"description,omitempty"`
	Shutdown    bool        `json:"shutdown,omitempty"`
	// VirtualMAC answers for the addresses with the RFC's virtual MAC
	// (00:00:5e:00:01|02:ID) on a macvlan device; without it the addresses go on
	// the interface itself with its own MAC, and gratuitous ARP or unsolicited
	// neighbour advertisements move the hosts at a takeover.
	VirtualMAC bool `json:"virtual_mac,omitempty"`
	// SyncGroup names a group of VRRP groups that fail over together.
	SyncGroup string `json:"sync_group,omitempty"`

	primarySet bool // parser: the primary IPv4 address was given
}

// VRRPTrack is "track N decrement D".
type VRRPTrack struct {
	Track     int `json:"track"`
	Decrement int `json:"decrement"`
}

const (
	vrrpDefaultPriority = 100
	vrrpDefaultAdvert   = 1000
)

func (g *VRRPGroup) key() string {
	return fmt.Sprintf("%s/%d/%s", g.Interface, g.ID, g.Family)
}

func (g *VRRPGroup) priority() int {
	if g.Priority == 0 {
		return vrrpDefaultPriority
	}
	return g.Priority
}

func (g *VRRPGroup) advertInterval() time.Duration {
	if g.AdvertiseMS == 0 {
		return vrrpDefaultAdvert * time.Millisecond
	}
	return time.Duration(g.AdvertiseMS) * time.Millisecond
}

func (g *VRRPGroup) v6() bool { return g.Family == "ipv6" }

// vmac is the RFC's virtual MAC: 00:00:5e:00:01:ID (IPv4) or 00:00:5e:00:02:ID.
func (g *VRRPGroup) vmac() [6]byte {
	f := byte(1)
	if g.v6() {
		f = 2
	}
	return [6]byte{0, 0, 0x5e, 0, f, byte(g.ID)}
}

// virtual lists the addresses the group owns and advertises, in order. IPv6
// starts with the link-local address (RFC 9568 7.2.3).
func (g *VRRPGroup) virtual() []netip.Addr {
	var out []netip.Addr
	var ll netip.Addr
	for _, s := range g.Addresses {
		a, err := netip.ParseAddr(s)
		if err != nil {
			continue
		}
		if g.v6() && a.IsLinkLocalUnicast() && !ll.IsValid() {
			ll = a
			continue
		}
		out = append(out, a)
	}
	if g.v6() {
		if !ll.IsValid() {
			m := g.vmac()
			ll = netip.AddrFrom16([16]byte{0xfe, 0x80, 8: m[0] ^ 2, m[1], m[2], 0xff, 0xfe, m[3], m[4], m[5]})
		}
		out = append([]netip.Addr{ll}, out...)
	}
	return out
}

// primary4 is the interface's first IPv4 subnet (the advertisements' source).
func primary4(c *Config, iface string) netip.Prefix {
	for _, ic := range c.Interfaces {
		if ic.Name != iface {
			continue
		}
		for _, s := range ic.Addresses {
			if p, err := netip.ParsePrefix(s); err == nil && p.Addr().Is4() {
				return p
			}
		}
	}
	return netip.Prefix{}
}

// validateVRRP checks every group and sync group.
func validateVRRP(c *Config) error {
	if len(c.VRRP) == 0 {
		return nil
	}
	ifs := map[string]*InterfaceConf{}
	for i := range c.Interfaces {
		ifs[c.Interfaces[i].Name] = &c.Interfaces[i]
	}
	tracks := map[int]bool{}
	for _, t := range c.Tracks {
		tracks[t.ID] = true
	}
	// addresses are scoped by routing table, link-local ones by link
	type scoped struct {
		vrf, link string
		a         netip.Addr
	}
	scope := func(ic *InterfaceConf, a netip.Addr) scoped {
		k := scoped{vrf: ic.VRF, a: a}
		if a.IsLinkLocalUnicast() {
			k.link = ic.Name
		}
		return k
	}
	used := map[scoped]string{}
	for i := range c.Interfaces {
		ic := &c.Interfaces[i]
		for _, s := range ic.Addresses {
			if p, err := netip.ParsePrefix(s); err == nil {
				used[scope(ic, p.Addr())] = "interface " + ic.Name
			}
		}
	}
	seen := map[string]bool{}
	syncVRF := map[string]string{}
	for i := range c.VRRP {
		g := &c.VRRP[i]
		where := fmt.Sprintf("interface %s vrrp %d address-family %s", g.Interface, g.ID, g.Family)
		if err := validIfname(g.Interface); err != nil {
			return fmt.Errorf("vrrp: %w", err)
		}
		if g.ID < 1 || g.ID > 255 {
			return fmt.Errorf("%s: group must be 1-255", where)
		}
		if g.Family != "ipv4" && g.Family != "ipv6" {
			return fmt.Errorf("%s: address family must be ipv4 or ipv6", where)
		}
		if seen[g.key()] {
			return fmt.Errorf("%s: configured twice", where)
		}
		seen[g.key()] = true
		ic := ifs[g.Interface]
		if ic == nil || ic.GRE != nil {
			return fmt.Errorf("%s: VRRP needs a routed Ethernet interface with an address", where)
		}
		if g.Priority != 0 && (g.Priority < 1 || g.Priority > 254) {
			return fmt.Errorf("%s: priority must be 1-254", where)
		}
		if g.PreemptDelay < 0 || g.PreemptDelay > 3600 {
			return fmt.Errorf("%s: preempt delay must be 0-3600 seconds", where)
		}
		if g.NoPreempt && g.PreemptDelay != 0 {
			return fmt.Errorf("%s: a preempt delay needs preemption", where)
		}
		if g.AdvertiseMS != 0 && (g.AdvertiseMS < 10 || g.AdvertiseMS > 40950 || g.AdvertiseMS%10 != 0) {
			return fmt.Errorf("%s: timers advertise must be 10-40950 ms in steps of 10", where)
		}
		if len(g.Description) > 80 || strings.ContainsAny(g.Description, "\r\n") {
			return fmt.Errorf("%s: description must be one line of at most 80 characters", where)
		}
		if g.SyncGroup != "" {
			if err := validName(g.SyncGroup); err != nil {
				return fmt.Errorf("%s: sync-group: %w", where, err)
			}
			if v, ok := syncVRF[g.SyncGroup]; ok && v != ic.VRF {
				return fmt.Errorf("%s: sync group %s spans VRFs", where, g.SyncGroup)
			}
			syncVRF[g.SyncGroup] = ic.VRF
		}
		dup := map[int]bool{}
		for _, t := range g.Tracks {
			if !tracks[t.Track] {
				return fmt.Errorf("%s: track %d is not configured", where, t.Track)
			}
			if dup[t.Track] {
				return fmt.Errorf("%s: track %d listed twice", where, t.Track)
			}
			dup[t.Track] = true
			if t.Decrement < 1 || t.Decrement > 255 {
				return fmt.Errorf("%s: track %d decrement must be 1-255", where, t.Track)
			}
		}
		if len(g.Addresses) == 0 {
			return fmt.Errorf("%s: no virtual address", where)
		}
		if len(g.Addresses) > 16 {
			return fmt.Errorf("%s: at most 16 virtual addresses", where)
		}
		p4 := primary4(c, g.Interface)
		lls := 0
		for j, s := range g.Addresses {
			a, err := netip.ParseAddr(s)
			if err != nil || a.Zone() != "" || a.Is4In6() {
				return fmt.Errorf("%s: bad address %q", where, s)
			}
			if g.Family == "ipv4" {
				if !a.Is4() || !a.IsGlobalUnicast() {
					return fmt.Errorf("%s: %s is not a unicast IPv4 address", where, a)
				}
				if !p4.IsValid() {
					return fmt.Errorf("%s: the interface needs an IPv4 address", where)
				}
				if j == 0 && (!p4.Contains(a) || p4.Bits() > 30 || a == p4.Masked().Addr() || isBroadcast4(a, p4)) {
					return fmt.Errorf("%s: primary address %s must be a host address of %s", where, a, p4.Masked())
				}
			} else {
				if !a.Is6() || !(a.IsGlobalUnicast() || a.IsLinkLocalUnicast()) {
					return fmt.Errorf("%s: %s is not a unicast IPv6 address", where, a)
				}
				if a.IsLinkLocalUnicast() {
					if !g.VirtualMAC {
						return fmt.Errorf("%s: a link-local virtual address needs virtual-mac (a second link-local address on the interface would be taken for its own)", where)
					}
					lls++
					if lls > 1 {
						return fmt.Errorf("%s: one link-local address only", where)
					}
				}
			}
			g.Addresses[j] = a.String()
		}
		for _, a := range g.virtual() {
			k := scope(ic, a)
			if other, ok := used[k]; ok {
				return fmt.Errorf("%s: address %s is already used by %s", where, a, other)
			}
			used[k] = where
		}
	}
	return nil
}

func isBroadcast4(a netip.Addr, p netip.Prefix) bool {
	v := binary.BigEndian.Uint32(a.AsSlice())
	return v|^(^uint32(0)<<(32-p.Bits())) == v
}

// validName accepts the names of sync groups and multi-WAN uplinks.
func validName(s string) error {
	if s == "" || len(s) > 32 {
		return fmt.Errorf("name must be 1-32 characters")
	}
	for _, r := range s {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '_' || r == '.') {
			return fmt.Errorf("name %q: use letters, digits, '-', '_' and '.'", s)
		}
	}
	return nil
}

// ---------------------------------------------------------------- codec

var (
	vrrp4Group = netip.MustParseAddr("224.0.0.18")
	vrrp6Group = netip.MustParseAddr("ff02::12")
)

// vrrpBody is the VRRPv3 message (RFC 9568 5.1) without its checksum.
func vrrpBody(id, prio int, interval time.Duration, addrs []netip.Addr) []byte {
	cs := min(int(interval/(10*time.Millisecond)), 4095)
	b := []byte{0x31, byte(id), byte(prio), byte(len(addrs)), byte(cs >> 8 & 0x0f), byte(cs), 0, 0}
	for _, a := range addrs {
		b = append(b, a.AsSlice()...)
	}
	return b
}

// advert4 is an IPv4 advertisement with its IP header (TTL 255, protocol 112).
// The VRRPv3 checksum includes the pseudo-header (RFC 9568 5.2.8).
func advert4(src netip.Addr, id, prio int, interval time.Duration, addrs []netip.Addr) []byte {
	body := vrrpBody(id, prio, interval, addrs)
	binary.BigEndian.PutUint16(body[6:], pseudoChecksum4(src, vrrp4Group, 112, body))
	pkt := make([]byte, 20, 20+len(body))
	pkt[0], pkt[8], pkt[9] = 0x45, 255, 112
	copy(pkt[12:], src.AsSlice())
	copy(pkt[16:], vrrp4Group.AsSlice())
	pkt = append(pkt, body...)
	binary.BigEndian.PutUint16(pkt[2:], uint16(len(pkt)))
	binary.BigEndian.PutUint16(pkt[10:], ipChecksum(pkt[:20]))
	return pkt
}

func pseudoChecksum4(src, dst netip.Addr, proto byte, body []byte) uint16 {
	p := make([]byte, 12+len(body))
	copy(p, src.AsSlice())
	copy(p[4:], dst.AsSlice())
	p[9] = proto
	binary.BigEndian.PutUint16(p[10:], uint16(len(body)))
	copy(p[12:], body)
	return ipChecksum(p)
}

// vrrpAdvert is a received advertisement.
type vrrpAdvert struct {
	source   netip.Addr
	priority int
	interval time.Duration
	addrs    []netip.Addr
}

// decodeVRRP4 parses an IPv4 packet (from the IP header) for group id.
func decodeVRRP4(pkt []byte, id int) (a vrrpAdvert, ok bool) {
	defer func() {
		if recover() != nil {
			ok = false
		}
	}()
	if len(pkt) < 28 || pkt[0]>>4 != 4 || pkt[8] != 255 || pkt[9] != 112 {
		return a, false
	}
	n := int(pkt[0]&15) * 4
	total := int(binary.BigEndian.Uint16(pkt[2:]))
	if n < 20 || total > len(pkt) || total < n+8 || binary.BigEndian.Uint16(pkt[6:])&0x3fff != 0 || ipChecksum(pkt[:n]) != 0 {
		return a, false
	}
	if netip.AddrFrom4([4]byte(pkt[16:20])) != vrrp4Group {
		return a, false
	}
	a.source = netip.AddrFrom4([4]byte(pkt[12:16]))
	return parseVRRPBody(pkt[n:total], a.source, vrrp4Group, id, 4, pseudoChecksum4)
}

// decodeVRRP6 parses an IPv6 packet (from the IPv6 header) for group id.
func decodeVRRP6(pkt []byte, id int) (a vrrpAdvert, ok bool) {
	defer func() {
		if recover() != nil {
			ok = false
		}
	}()
	if len(pkt) < 48 || pkt[0]>>4 != 6 || pkt[6] != 112 || pkt[7] != 255 {
		return a, false
	}
	n := int(binary.BigEndian.Uint16(pkt[4:]))
	if 40+n > len(pkt) {
		return a, false
	}
	src := netip.AddrFrom16([16]byte(pkt[8:24]))
	dst := netip.AddrFrom16([16]byte(pkt[24:40]))
	if dst != vrrp6Group || !src.IsLinkLocalUnicast() {
		return a, false
	}
	return parseVRRPBody(pkt[40:40+n], src, dst, id, 16, vrrp6Checksum)
}

func parseVRRPBody(b []byte, src, dst netip.Addr, id, alen int, sum func(src, dst netip.Addr, proto byte, body []byte) uint16) (vrrpAdvert, bool) {
	a := vrrpAdvert{source: src}
	if len(b) < 8 || b[0] != 0x31 || int(b[1]) != id {
		return a, false
	}
	count := int(b[3])
	if len(b) != 8+count*alen || sum(src, dst, 112, b) != 0 {
		return a, false
	}
	a.priority = int(b[2])
	a.interval = time.Duration(binary.BigEndian.Uint16(b[4:])&0x0fff) * 10 * time.Millisecond
	for i := 0; i < count; i++ {
		x := b[8+i*alen : 8+(i+1)*alen]
		if alen == 4 {
			a.addrs = append(a.addrs, netip.AddrFrom4([4]byte(x)))
		} else {
			a.addrs = append(a.addrs, netip.AddrFrom16([16]byte(x)))
		}
	}
	return a, a.interval > 0
}

// vrrp6Checksum is the checksum over the IPv6 pseudo-header and body (ICMPv6, VRRP).
func vrrp6Checksum(src, dst netip.Addr, proto byte, body []byte) uint16 {
	pseudo := make([]byte, 40+len(body))
	copy(pseudo, src.AsSlice())
	copy(pseudo[16:], dst.AsSlice())
	binary.BigEndian.PutUint32(pseudo[32:], uint32(len(body)))
	pseudo[39] = proto
	copy(pseudo[40:], body)
	return ipChecksum(pseudo)
}

// vrrp6Packet wraps body in an IPv6 header (hop limit 255) and fills in the
// checksum at offset.
func vrrp6Packet(src, dst netip.Addr, proto byte, body []byte, offset int) []byte {
	pkt := make([]byte, 40+len(body))
	pkt[0], pkt[6], pkt[7] = 0x60, proto, 255
	binary.BigEndian.PutUint16(pkt[4:], uint16(len(body)))
	copy(pkt[8:], src.AsSlice())
	copy(pkt[24:], dst.AsSlice())
	copy(pkt[40:], body)
	binary.BigEndian.PutUint16(pkt[40+offset:], vrrp6Checksum(src, dst, proto, body))
	return pkt
}

func advert6(src netip.Addr, id, prio int, interval time.Duration, addrs []netip.Addr) []byte {
	return vrrp6Packet(src, vrrp6Group, 112, vrrpBody(id, prio, interval, addrs), 6)
}

// vrrp6Neighbor is an unsolicited neighbour advertisement to all nodes, Router
// and Override set, with the MAC in a target link-layer address option.
func vrrp6Neighbor(target netip.Addr, mac []byte) []byte {
	b := make([]byte, 32)
	b[0], b[4] = 136, 0xa0
	copy(b[8:], target.AsSlice())
	b[24], b[25] = 2, 1
	copy(b[26:], mac)
	return vrrp6Packet(target, netip.MustParseAddr("ff02::1"), 58, b, 2)
}

// garp is a gratuitous ARP request for a, from mac.
func garp(a netip.Addr, mac []byte) []byte {
	b := make([]byte, 28)
	copy(b, []byte{0, 1, 8, 0, 6, 4, 0, 1})
	copy(b[8:], mac)
	copy(b[14:], a.AsSlice())
	copy(b[24:], a.AsSlice())
	return b
}

// ---------------------------------------------------------------- election

// vrrpElection is the state machine of one group (RFC 9568 6.4).
type vrrpElection struct {
	local    netip.Addr    // the address the advertisements come from
	prio     int           // effective priority, 1-254
	preempt  bool          // take over from a lower priority master
	delay    time.Duration // preempt delay
	interval time.Duration // our advertisement interval
	inhibit  bool          // a member of the sync group is in fault: never become master

	master     bool
	masterAddr netip.Addr    // the master we hear (backup)
	masterInt  time.Duration // its advertisement interval
	downAt     time.Time     // master down timer (backup)
	advAt      time.Time     // next advertisement (master)
	lowerSince time.Time     // backup: when a lower priority master was first heard
}

func (e *vrrpElection) skew() time.Duration {
	return e.masterInt * time.Duration(256-e.prio) / 256
}

func (e *vrrpElection) masterDown() time.Duration { return 3*e.masterInt + e.skew() }

// begin starts as backup.
func (e *vrrpElection) begin(now time.Time) {
	e.master = false
	e.masterAddr = netip.Addr{}
	e.masterInt = e.interval
	e.downAt = now.Add(e.masterDown())
	e.lowerSince = time.Time{}
}

// receive handles an advertisement. It reports whether this router stopped
// being master.
func (e *vrrpElection) receive(now time.Time, a vrrpAdvert) (resigned bool) {
	if e.master {
		switch {
		case a.priority == 0:
			e.advAt = now // the other side resigned: answer at once
		case a.priority > e.prio || a.priority == e.prio && a.source.Compare(e.local) > 0:
			e.master = false
			e.masterAddr, e.masterInt = a.source, a.interval
			e.downAt = now.Add(e.masterDown())
			e.lowerSince = time.Time{}
			return true
		}
		return false
	}
	if a.priority == 0 {
		e.downAt = now.Add(e.skew())
		return false
	}
	lower := e.preempt && a.priority < e.prio
	if lower && e.delay > 0 {
		if e.lowerSince.IsZero() {
			e.lowerSince = now
		}
		lower = !now.Before(e.lowerSince.Add(e.delay))
	} else if !lower {
		e.lowerSince = time.Time{}
	}
	if lower {
		return false // let the master down timer run out: preempt
	}
	e.masterAddr, e.masterInt = a.source, a.interval
	e.downAt = now.Add(e.masterDown())
	return false
}

// tick reports whether this router became master and whether it must send an
// advertisement now.
func (e *vrrpElection) tick(now time.Time) (became, send bool) {
	if !e.master {
		if e.inhibit || now.Before(e.downAt) {
			return false, false
		}
		e.master, e.masterAddr = true, e.local
		became = true
		e.advAt = now
	}
	if !now.Before(e.advAt) {
		e.advAt = now.Add(e.interval)
		return became, true
	}
	return became, false
}

// setPriority changes the effective priority; a master tells the others at once.
func (e *vrrpElection) setPriority(now time.Time, p int) {
	if p == e.prio {
		return
	}
	e.prio = p
	if e.master {
		e.advAt = now
	}
}

// effectivePriority is the configured priority less the decrements of the
// tracked objects that are down, at least 1.
func effectivePriority(base int, tracks []VRRPTrack, up func(int) bool) int {
	p := base
	for _, t := range tracks {
		if !up(t.Track) {
			p -= t.Decrement
		}
	}
	return max(p, 1)
}

// sortVRRP orders groups by interface, ID and family (show output, rendering).
func sortVRRP(gs []VRRPGroup) {
	slices.SortStableFunc(gs, func(a, b VRRPGroup) int {
		if c := strings.Compare(a.Interface, b.Interface); c != 0 {
			return c
		}
		if a.ID != b.ID {
			return a.ID - b.ID
		}
		return strings.Compare(a.Family, b.Family)
	})
}
