package main

// HSRP versions 1 (RFC 2281) and 2 for IPv4, version 2 for IPv6: the configuration
// model and its validation, the message codec and the state machine. As with VRRP the
// state machine is pure (hsrp_test.go drives several against each other); hsrp_run.go
// runs one per group, hsrp_linux.go owns the sockets, fhrp_linux.go the addresses.
//
// Version 1 and the state machine follow RFC 2281. Cisco has not published version 2
// or the MD5 authentication; their layout is the one that Wireshark's dissector
// documents (epan/dissectors/packet-hsrp.c), and the digest the one that John the
// Ripper verifies against captured packets (src/hsrp_fmt_plug.c), whose test packets
// hsrp_test.go checks.

import (
	"bytes"
	"crypto/md5"
	"crypto/subtle"
	"encoding/binary"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"
)

// HSRPGroup is the "standby N ..." lines of an interface.
type HSRPGroup struct {
	Interface string `json:"interface"`
	ID        int    `json:"id"` // 0-255, with version 2 0-4095
	// Family is ipv4 ("standby N ip") or ipv6 ("standby N ipv6"); "" while the group has
	// no address line: it does not run.
	Family string `json:"family,omitempty"`
	// Address is the primary virtual IPv4 address, empty when it is learned from the
	// active router; for ipv6 the link-local one, empty for the one derived from the
	// virtual MAC ("autoconfig").
	Address     string      `json:"address,omitempty"`
	Secondary   []string    `json:"secondary,omitempty"` // further IPv4 addresses, or global IPv6 ones
	Priority    *int        `json:"priority,omitempty"`  // 0-255, default 100
	Preempt     bool        `json:"preempt,omitempty"`
	DelayMin    int         `json:"preempt_delay_minimum,omitempty"` // seconds
	DelayReload int         `json:"preempt_delay_reload,omitempty"`
	DelaySync   int         `json:"preempt_delay_sync,omitempty"`
	HelloMS     int         `json:"hello_ms,omitempty"` // 0 both: learned from the active router, or 3 s and 10 s
	HoldMS      int         `json:"hold_ms,omitempty"`
	Tracks      []HSRPTrack `json:"tracks,omitempty"`
	AuthText    string      `json:"auth_text,omitempty"` // default "cisco"
	AuthKey     string      `json:"auth_key,omitempty"`  // MD5 key string
	// AuthTimeout: seconds for which the key before a change is still accepted.
	AuthTimeout int    `json:"auth_timeout,omitempty"`
	AuthChain   string `json:"auth_key_chain,omitempty"` // MD5 with a key chain (keychain.go)
	Name        string `json:"name,omitempty"`           // default hsrp-INTERFACE-N
	MAC         string `json:"mac,omitempty"`            // instead of the well-known virtual MAC
	Follow      string `json:"follow,omitempty"`         // has the state of the group of this name
}

// HSRPTrack is "standby N track OBJECT [decrement D | shutdown]".
type HSRPTrack struct {
	Track     int  `json:"track"`
	Decrement int  `json:"decrement,omitempty"` // default 10
	Shutdown  bool `json:"shutdown,omitempty"`
}

// HSRPInterface is what "standby" sets for all groups of an interface.
type HSRPInterface struct {
	Interface string     `json:"interface"`
	Version   int        `json:"version,omitempty"` // 2, or 0 for 1
	UseBIA    bool       `json:"use_bia,omitempty"` // the interface's own MAC
	Delay     *HSRPDelay `json:"delay,omitempty"`
}

// HSRPDelay is "standby delay minimum M reload R".
type HSRPDelay struct {
	Minimum int `json:"minimum"`
	Reload  int `json:"reload"`
}

const (
	hsrpDefaultPriority  = 100
	hsrpDefaultDecrement = 10
	hsrpDefaultHello     = 3 * time.Second
	hsrpDefaultHold      = 10 * time.Second
	hsrpDefaultText      = "cisco"
)

// hsrpDefaultDelay is what IOS uses without "standby delay".
var hsrpDefaultDelay = HSRPDelay{Minimum: 1, Reload: 5}

func (g *HSRPGroup) key() string { return fmt.Sprintf("%s/%d", g.Interface, g.ID) }

func (g *HSRPGroup) v6() bool { return g.Family == "ipv6" }

func (g *HSRPGroup) priority() int {
	if g.Priority == nil {
		return hsrpDefaultPriority
	}
	return *g.Priority
}

// name is the group's name: configured, or the default.
func (g *HSRPGroup) name() string {
	if g.Name != "" {
		return g.Name
	}
	return fmt.Sprintf("hsrp-%s-%d", g.Interface, g.ID)
}

// syncName is the name conntrack and configuration synchronisation know the group by.
func (g *HSRPGroup) syncName() string {
	if g.Follow != "" {
		return g.Follow
	}
	return g.name()
}

func (t HSRPTrack) decrement() int {
	if t.Decrement == 0 {
		return hsrpDefaultDecrement
	}
	return t.Decrement
}

// vmac is the group's virtual MAC: 0000.0c07.acXX (version 1), 0000.0c9f.fXXX (2) or
// 0005.73a0.0XXX (IPv6).
func (g *HSRPGroup) vmac(v2 bool) [6]byte {
	if g.MAC != "" {
		var m [6]byte
		if s, err := parseMACAddr(g.MAC); err == nil {
			fmt.Sscanf(s, "%02x:%02x:%02x:%02x:%02x:%02x", &m[0], &m[1], &m[2], &m[3], &m[4], &m[5])
		}
		return m
	}
	hi, lo := byte(g.ID>>8&0x0f), byte(g.ID)
	switch {
	case g.v6():
		return [6]byte{0, 0x05, 0x73, 0xa0, hi, lo}
	case v2:
		return [6]byte{0, 0, 0x0c, 0x9f, 0xf0 | hi, lo}
	}
	return [6]byte{0, 0, 0x0c, 0x07, 0xac, lo}
}

// primary is the address in the hellos: invalid while it must be learned. The IPv6
// one is derived from the virtual MAC as IOS does, without inverting the
// universal/local bit: fe80::5:73ff:fea0:N.
func (g *HSRPGroup) primary(v2 bool) netip.Addr {
	if a, err := netip.ParseAddr(g.Address); err == nil {
		return a
	}
	if g.v6() {
		m := g.vmac(v2)
		return netip.AddrFrom16([16]byte{0xfe, 0x80, 8: m[0], m[1], m[2], 0xff, 0xfe, m[3], m[4], m[5]})
	}
	return netip.Addr{}
}

// virtual lists every configured virtual address, the primary first.
func (g *HSRPGroup) virtual(v2 bool) []netip.Addr {
	var out []netip.Addr
	if g.Family == "" {
		return nil
	}
	if a := g.primary(v2); a.IsValid() {
		out = append(out, a)
	}
	for _, s := range g.Secondary {
		if a, err := netip.ParseAddr(s); err == nil {
			out = append(out, a)
		}
	}
	return out
}

func (c *Config) hsrpIface(iface string) HSRPInterface {
	for _, i := range c.HSRPInterfaces {
		if i.Interface == iface {
			return i
		}
	}
	return HSRPInterface{Interface: iface}
}

func (c *Config) hsrpV2(iface string) bool { return c.hsrpIface(iface).Version == 2 }

func (i HSRPInterface) delay() HSRPDelay {
	if i.Delay == nil {
		return hsrpDefaultDelay
	}
	return *i.Delay
}

// validateHSRP checks every group. What only keeps a group from running (no address
// in the virtual address's subnet, a name to follow that nobody has) is not an error,
// as on IOS: "show standby" says it.
func validateHSRP(c *Config) error {
	if len(c.HSRP) == 0 && len(c.HSRPInterfaces) == 0 {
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
	seen := map[string]bool{}
	for _, i := range c.HSRPInterfaces {
		where := "interface " + i.Interface + " standby"
		if ifs[i.Interface] == nil {
			return fmt.Errorf("%s: the interface is not configured", where)
		}
		if seen[i.Interface] {
			return fmt.Errorf("%s: configured twice", where)
		}
		seen[i.Interface] = true
		if i.Version < 0 || i.Version > 2 {
			return fmt.Errorf("%s: the version must be 1 or 2", where)
		}
		if d := i.Delay; d != nil && (d.Minimum < 0 || d.Minimum > 10000 || d.Reload < 0 || d.Reload > 10000) {
			return fmt.Errorf("%s: delays are 0-10000 seconds", where)
		}
	}
	used := newFHRPAddrs(c)
	for i := range c.VRRP {
		g := &c.VRRP[i]
		for _, a := range g.virtual() {
			used.claim(g.Interface, a, fmt.Sprintf("interface %s vrrp %d", g.Interface, g.ID))
		}
	}
	macs, names := map[string]string{}, map[string]string{}
	for i := range c.HSRP {
		g := &c.HSRP[i]
		where := fmt.Sprintf("interface %s standby %d", g.Interface, g.ID)
		if err := validIfname(g.Interface); err != nil {
			return fmt.Errorf("standby: %w", err)
		}
		ic := ifs[g.Interface]
		if ic == nil || ic.GRE != nil {
			return fmt.Errorf("%s: HSRP needs a routed Ethernet interface", where)
		}
		v2 := c.hsrpV2(g.Interface)
		if g.ID < 0 || g.ID > 4095 {
			return fmt.Errorf("%s: group must be 0-4095", where)
		}
		if g.ID > 255 && !v2 {
			return fmt.Errorf("%s: groups above 255 need \"standby version 2\"", where)
		}
		if seen[g.key()] {
			return fmt.Errorf("%s: configured twice", where)
		}
		seen[g.key()] = true
		switch {
		case g.Family != "" && g.Family != "ipv4" && g.Family != "ipv6":
			return fmt.Errorf("%s: family must be ipv4 or ipv6", where)
		case g.v6() && !v2:
			return fmt.Errorf("%s: HSRP for IPv6 needs \"standby version 2\"", where)
		case g.Family == "" && (g.Address != "" || len(g.Secondary) > 0):
			return fmt.Errorf("%s: addresses need a family", where)
		}
		if len(g.Secondary) > 16 {
			return fmt.Errorf("%s: at most 16 secondary virtual addresses", where)
		}
		check := func(s *string, linkLocal bool) error {
			a, err := netip.ParseAddr(*s)
			if err != nil || a.Zone() != "" || a.Is4In6() || a.Is4() == g.v6() {
				return fmt.Errorf("%s: bad address %q", where, *s)
			}
			if linkLocal && !a.IsLinkLocalUnicast() || !linkLocal && (!a.IsGlobalUnicast() || a.IsLinkLocalUnicast()) {
				return fmt.Errorf("%s: %s cannot be a virtual address here", where, a)
			}
			*s = a.String()
			return nil
		}
		if g.Address != "" {
			if err := check(&g.Address, g.v6()); err != nil {
				return err
			}
		}
		for j := range g.Secondary {
			if err := check(&g.Secondary[j], false); err != nil {
				return err
			}
		}
		for _, a := range g.virtual(v2) {
			if other := used.claim(g.Interface, a, where); other != "" {
				return fmt.Errorf("%s: address %s is already used by %s", where, a, other)
			}
		}
		if p := g.priority(); p < 0 || p > 255 {
			return fmt.Errorf("%s: priority must be 0-255", where)
		}
		for _, d := range []int{g.DelayMin, g.DelayReload, g.DelaySync} {
			if d < 0 || d > 3600 {
				return fmt.Errorf("%s: preempt delays are 0-3600 seconds", where)
			}
		}
		if (g.DelayMin != 0 || g.DelayReload != 0 || g.DelaySync != 0) && !g.Preempt {
			return fmt.Errorf("%s: a preempt delay needs preempt", where)
		}
		if g.HelloMS != 0 || g.HoldMS != 0 {
			if g.HelloMS < 15 || g.HelloMS > 254000 || g.HoldMS > 255000 || g.HoldMS <= g.HelloMS {
				return fmt.Errorf("%s: timers: hello must be 15 ms - 254 s, hold longer than hello and at most 255 s", where)
			}
		}
		dup := map[int]bool{}
		for _, t := range g.Tracks {
			switch {
			case !tracks[t.Track]:
				return fmt.Errorf("%s: track %d is not configured", where, t.Track)
			case dup[t.Track]:
				return fmt.Errorf("%s: track %d listed twice", where, t.Track)
			case t.Decrement < 0 || t.Decrement > 255 || t.Shutdown && t.Decrement != 0:
				return fmt.Errorf("%s: track %d: decrement 1-255, or shutdown", where, t.Track)
			}
			dup[t.Track] = true
		}
		n := 0
		for _, s := range []string{g.AuthText, g.AuthKey, g.AuthChain} {
			if s != "" {
				n++
			}
		}
		switch {
		case n > 1:
			return fmt.Errorf("%s: one kind of authentication only", where)
		case len(g.AuthText) > 8 || strings.ContainsAny(g.AuthText, " \t\r\n"):
			return fmt.Errorf("%s: the authentication text is at most 8 characters without spaces", where)
		case len(g.AuthKey) > 64 || strings.ContainsAny(g.AuthKey, " \t\r\n"):
			return fmt.Errorf("%s: the key string is at most 64 characters without spaces", where)
		case g.AuthTimeout < 0 || g.AuthTimeout > 32767 || g.AuthTimeout != 0 && g.AuthKey == "":
			return fmt.Errorf("%s: the key timeout is 0-32767 seconds and needs a key string", where)
		}
		if g.Name != "" {
			if err := validName(g.Name); err != nil {
				return fmt.Errorf("%s: name: %w", where, err)
			}
			if other := names[g.Name]; other != "" {
				return fmt.Errorf("%s: name %s is already used by %s", where, g.Name, other)
			}
			names[g.Name] = where
		}
		if g.Follow != "" {
			if err := validName(g.Follow); err != nil {
				return fmt.Errorf("%s: follow: %w", where, err)
			}
			if g.Follow == g.name() {
				return fmt.Errorf("%s: a group cannot follow itself", where)
			}
		}
		if g.MAC != "" {
			m, err := parseMACAddr(g.MAC)
			if err != nil {
				return fmt.Errorf("%s: %w", where, err)
			}
			if err := unicastMAC(m); err != nil {
				return fmt.Errorf("%s: %w", where, err)
			}
			g.MAC = m
		}
		if g.Family != "" && !c.hsrpIface(g.Interface).UseBIA {
			k := fmt.Sprintf("%s %x", g.Interface, g.vmac(v2))
			if other := macs[k]; other != "" {
				return fmt.Errorf("%s: the virtual MAC is already used by %s", where, other)
			}
			macs[k] = where
		}
	}
	return nil
}

// ---------------------------------------------------------------- codec

var (
	hsrp1Group = netip.MustParseAddr("224.0.0.2")
	hsrp2Group = netip.MustParseAddr("224.0.0.102")
	hsrp6Group = netip.MustParseAddr("ff02::66")
)

const (
	hsrpPort  = 1985
	hsrpPort6 = 2029

	hsrpHello  = 0
	hsrpCoup   = 1
	hsrpResign = 2
)

// The states, with the numbers version 2 sends. Version 1 sends 0, 1, 2, 4, 8, 16.
const (
	hsrpInit = iota + 1
	hsrpLearn
	hsrpListen
	hsrpSpeak
	hsrpStandby
	hsrpActive
)

var hsrpStateNames = [...]string{"Disabled", "Init", "Learn", "Listen", "Speak", "Standby", "Active"}

var hsrp1States = [...]byte{0, 0, 1, 2, 4, 8, 16} // by state

// hsrpMsg is a message of either version.
type hsrpMsg struct {
	v2    bool
	op    int
	state int
	group int
	prio  int
	hello time.Duration // 0: not given (version 1 cannot carry milliseconds)
	hold  time.Duration
	vip   netip.Addr
	ident [6]byte    // version 2: the sender's MAC
	src   netip.Addr // from the IP header

	text   string // authentication data without trailing zeros
	hasTxt bool
	md5    bool
	keyID  uint32
	digest [16]byte
	mdAt   int // offset of the digest in the message
}

// hsrpSigner is how a message is authenticated: a text, or MD5 with a key.
type hsrpSigner struct {
	text  string
	md5   bool
	keyID uint32
	key   string
}

// encode is the UDP payload of m.
func (m *hsrpMsg) encode(s hsrpSigner) []byte {
	var text [8]byte
	if !s.md5 {
		copy(text[:], s.text)
	}
	var b []byte
	if m.v2 {
		b = append(b, 1, 40, 2, byte(m.op), byte(m.state))
		ver := byte(4)
		if m.vip.Is6() {
			ver = 6
		}
		b = append(b, ver)
		b = binary.BigEndian.AppendUint16(b, uint16(m.group))
		b = append(b, m.ident[:]...)
		b = binary.BigEndian.AppendUint32(b, uint32(m.prio))
		b = binary.BigEndian.AppendUint32(b, uint32(m.hello/time.Millisecond))
		b = binary.BigEndian.AppendUint32(b, uint32(m.hold/time.Millisecond))
		var vip [16]byte
		copy(vip[:], m.vip.AsSlice())
		b = append(b, vip[:]...)
		if !s.md5 {
			b = append(append(b, 3, 8), text[:]...)
		}
	} else {
		// whole seconds or nothing: a receiver then uses its own timers
		var hello, hold byte
		if m.hello%time.Second == 0 && m.hold%time.Second == 0 {
			hello, hold = byte(m.hello/time.Second), byte(m.hold/time.Second)
		}
		b = append(b, 0, byte(m.op), hsrp1States[m.state], hello, hold, byte(m.prio), byte(m.group), 0)
		b = append(b, text[:]...)
		vip := [4]byte{}
		copy(vip[:], m.vip.AsSlice())
		b = append(b, vip[:]...)
	}
	if s.md5 {
		b = append(b, 4, 28, 1, 0, 0, 0)
		var ip [4]byte // the sender's address; none for IPv6
		if m.src.Is4() {
			ip = m.src.As4()
		}
		b = append(b, ip[:]...)
		b = binary.BigEndian.AppendUint32(b, s.keyID)
		at := len(b)
		b = append(b, make([]byte, 16)...)
		d := hsrpDigest(b, s.key)
		copy(b[at:], d[:])
	}
	return b
}

// hsrpDigest is keyed MD5 as in RFC 1828: the key filled up to a block the way MD5
// pads a message, the message with a zero digest, and the key again.
func hsrpDigest(b []byte, key string) [16]byte {
	k := append([]byte(key), 0x80)
	for len(k)%64 != 56 {
		k = append(k, 0)
	}
	k = binary.LittleEndian.AppendUint64(k, uint64(len(key))*8)
	return md5.Sum(slices.Concat(k, b, []byte(key)))
}

// decodeHSRP parses a UDP payload. Unknown TLVs are skipped.
func decodeHSRP(b []byte, v2 bool) (m hsrpMsg, ok bool) {
	m.v2 = v2
	text := func(t []byte) {
		m.text, m.hasTxt = string(bytes.TrimRight(t, "\x00")), true
	}
	if !v2 {
		if len(b) < 20 || b[0] != 0 || b[1] > hsrpResign {
			return m, false
		}
		st := slices.Index(hsrp1States[1:], b[2])
		if st < 0 {
			return m, false
		}
		m.op, m.state, m.group, m.prio = int(b[1]), st+1, int(b[6]), int(b[5])
		m.hello, m.hold = time.Duration(b[3])*time.Second, time.Duration(b[4])*time.Second
		text(b[8:16])
		m.vip = netip.AddrFrom4([4]byte(b[16:20]))
	}
	at, group := 0, !v2
	if !v2 {
		at = 20
	}
	for at+2 <= len(b) {
		typ, n := b[at], int(b[at+1])
		v := b[at+2:]
		if len(v) < n {
			return m, false
		}
		v = v[:n]
		switch {
		case typ == 1 && v2 && !group:
			if n != 40 || v[0] != 2 || v[1] > hsrpResign || v[2] > hsrpActive {
				return m, false
			}
			group = true
			m.op, m.state = int(v[1]), max(int(v[2]), hsrpInit)
			m.group = int(binary.BigEndian.Uint16(v[4:]))
			m.ident = [6]byte(v[6:12])
			prio := binary.BigEndian.Uint32(v[12:])
			hello, hold := binary.BigEndian.Uint32(v[16:]), binary.BigEndian.Uint32(v[20:])
			if prio > 255 || hello > 255000 || hold > 255000 {
				return m, false
			}
			m.prio, m.hello, m.hold = int(prio), time.Duration(hello)*time.Millisecond, time.Duration(hold)*time.Millisecond
			switch v[3] {
			case 4:
				m.vip = netip.AddrFrom4([4]byte(v[24:28]))
			case 6:
				m.vip = netip.AddrFrom16([16]byte(v[24:40]))
			default:
				return m, false
			}
		case typ == 3 && v2 && n == 8:
			text(v)
		case typ == 4 && n == 28 && !m.md5:
			if v[0] != 1 {
				return m, false
			}
			m.md5, m.keyID, m.digest, m.mdAt = true, binary.BigEndian.Uint32(v[8:]), [16]byte(v[12:28]), at+14
		}
		at += 2 + n
	}
	return m, group
}

// signedWith tells whether the digest of m, the decoded form of b, was made with key.
func (m *hsrpMsg) signedWith(b []byte, key string) bool {
	if !m.md5 || m.mdAt+16 > len(b) {
		return false
	}
	z := slices.Clone(b)
	clear(z[m.mdAt : m.mdAt+16])
	d := hsrpDigest(z, key)
	return subtle.ConstantTimeCompare(d[:], m.digest[:]) == 1
}

// hsrpPacket wraps a payload in UDP and IP.
func hsrpPacket(src netip.Addr, v2 bool, payload []byte) []byte {
	port, dst := uint16(hsrpPort), hsrp1Group
	if v2 {
		dst = hsrp2Group
	}
	if src.Is6() {
		port, dst = hsrpPort6, hsrp6Group
	}
	b := make([]byte, 8, 8+len(payload))
	binary.BigEndian.PutUint16(b, port)
	binary.BigEndian.PutUint16(b[2:], port)
	binary.BigEndian.PutUint16(b[4:], uint16(8+len(payload)))
	b = append(b, payload...)
	if src.Is6() {
		pkt := vrrp6Packet(src, dst, 17, b, 6)
		if pkt[46]|pkt[47] == 0 { // zero means "no checksum"
			pkt[46], pkt[47] = 0xff, 0xff
		}
		return pkt
	}
	sum := pseudoChecksum4(src, dst, 17, b)
	if sum == 0 {
		sum = 0xffff
	}
	binary.BigEndian.PutUint16(b[6:], sum)
	return ip4Packet(src, dst, 0xc0, 1, 17, b) // precedence internetwork control, as IOS
}

// hsrpPayload checks an IP packet and returns its sender and UDP payload. The UDP
// checksum is not verified: a packet socket sees packets of a virtual link before
// their checksum is filled in.
func hsrpPayload(pkt []byte, v2, v6 bool) (src netip.Addr, payload []byte, ok bool) {
	var dst netip.Addr
	port := uint16(hsrpPort)
	if v6 {
		if len(pkt) < 48 || pkt[0]>>4 != 6 || pkt[6] != 17 {
			return src, nil, false
		}
		n := int(binary.BigEndian.Uint16(pkt[4:]))
		if n < 8 || 40+n > len(pkt) {
			return src, nil, false
		}
		src, dst, port = netip.AddrFrom16([16]byte(pkt[8:24])), netip.AddrFrom16([16]byte(pkt[24:40])), hsrpPort6
		pkt = pkt[40 : 40+n]
	} else {
		if len(pkt) < 28 || pkt[0]>>4 != 4 || pkt[9] != 17 {
			return src, nil, false
		}
		h, total := int(pkt[0]&15)*4, int(binary.BigEndian.Uint16(pkt[2:]))
		if h < 20 || total > len(pkt) || total < h+8 || binary.BigEndian.Uint16(pkt[6:])&0x3fff != 0 || ipChecksum(pkt[:h]) != 0 {
			return src, nil, false
		}
		src, dst = netip.AddrFrom4([4]byte(pkt[12:16])), netip.AddrFrom4([4]byte(pkt[16:20]))
		pkt = pkt[h:total]
	}
	want := hsrp1Group
	switch {
	case v6:
		want = hsrp6Group
	case v2:
		want = hsrp2Group
	}
	n := int(binary.BigEndian.Uint16(pkt[4:]))
	if dst != want || binary.BigEndian.Uint16(pkt[2:]) != port || n < 8 || n > len(pkt) || v6 && !src.IsLinkLocalUnicast() {
		return src, nil, false
	}
	return src, pkt[8:n], true
}

// ---------------------------------------------------------------- state machine

// hsrpPeer is the active or the standby router as heard.
type hsrpPeer struct {
	addr  netip.Addr // invalid: unknown
	prio  int
	until time.Time // the Active or Standby timer
}

// hsrpOut is a message to send.
type hsrpOut struct{ op, state int }

// hsrpElection is the state machine of one group (RFC 2281 5.7; the letters in the
// comments are the RFC's events).
type hsrpElection struct {
	local   netip.Addr
	prio    int
	preempt bool
	delay   time.Duration // preempt delay
	syncing func() bool   // conntrack sync is still filling: do not preempt yet
	syncMax time.Duration // ...for at most this long
	// hello and hold are the configured timers, 0 to learn them
	hello, hold time.Duration
	jitter      func() float64 // 0 to 1; nil: none

	state      int
	vip        netip.Addr // configured or learned
	learnVIP   bool
	lHello     time.Duration // learned
	lHold      time.Duration
	active     hsrpPeer
	standby    hsrpPeer
	helloAt    time.Time
	lowerSince time.Time // when an active router of lower priority was first heard
	out        []hsrpOut
}

func (e *hsrpElection) timers() (hello, hold time.Duration) {
	switch {
	case e.hello > 0:
		return e.hello, e.hold
	case e.lHello > 0:
		return e.lHello, e.lHold
	}
	return hsrpDefaultHello, hsrpDefaultHold
}

func (e *hsrpElection) holdTime() time.Duration {
	_, h := e.timers()
	return h
}

func (e *hsrpElection) send(op int) { e.out = append(e.out, hsrpOut{op, e.state}) }

// take returns the messages to send.
func (e *hsrpElection) take() []hsrpOut {
	o := e.out
	e.out = nil
	return o
}

// begin starts the group (event a).
func (e *hsrpElection) begin(now time.Time) {
	e.state = hsrpListen
	if e.learnVIP {
		e.vip = netip.Addr{}
		e.state = hsrpLearn
	}
	e.lHello, e.lHold, e.lowerSince = 0, 0, time.Time{}
	e.active = hsrpPeer{until: now.Add(e.holdTime())}
	e.standby = e.active
}

// end stops it (event b): an active router resigns.
func (e *hsrpElection) end() {
	if e.state == hsrpActive {
		e.send(hsrpResign)
	}
	e.state = hsrpInit
	e.active, e.standby = hsrpPeer{}, hsrpPeer{}
}

func (e *hsrpElection) toSpeak(now time.Time) {
	e.state, e.helloAt = hsrpSpeak, now
}

func (e *hsrpElection) toActive(now time.Time, coup bool) {
	if coup {
		e.send(hsrpCoup)
	}
	e.state, e.helloAt = hsrpActive, now
	e.active = hsrpPeer{addr: e.local, prio: e.prio}
	if e.standby.addr == e.local {
		e.standby = hsrpPeer{}
	}
	if e.standby.until.Before(now) {
		e.standby.until = now.Add(e.holdTime())
	}
	e.lowerSince = time.Time{}
}

// higher tells whether the sender of m wins against this router.
func (e *hsrpElection) higher(m *hsrpMsg) bool {
	return m.prio > e.prio || m.prio == e.prio && m.src.Compare(e.local) > 0
}

// mayPreempt applies the preempt delays to an active router of lower priority. An
// equal priority never preempts, whatever the addresses.
func (e *hsrpElection) mayPreempt(now time.Time, m *hsrpMsg) bool {
	if !e.preempt || m.prio >= e.prio {
		e.lowerSince = time.Time{}
		return false
	}
	if e.lowerSince.IsZero() {
		e.lowerSince = now
	}
	if now.Before(e.lowerSince.Add(e.delay)) {
		return false
	}
	return e.syncMax == 0 || e.syncing == nil || !e.syncing() || !now.Before(e.lowerSince.Add(e.syncMax))
}

// receive handles an authenticated message of the group from another router.
func (e *hsrpElection) receive(now time.Time, m *hsrpMsg) {
	if e.state < hsrpLearn {
		return
	}
	hold := m.hold
	if hold == 0 {
		hold = e.holdTime()
	}
	from := hsrpPeer{addr: m.src, prio: m.prio, until: now.Add(hold)}
	switch m.op {
	case hsrpCoup: // j
		if e.state == hsrpActive && e.higher(m) {
			from.until = now.Add(e.holdTime())
			e.active = from
			e.standby = hsrpPeer{until: now.Add(e.holdTime())}
			e.toSpeak(now)
			e.send(hsrpResign)
		}
		return
	case hsrpResign: // i
		if e.active.addr != m.src {
			return
		}
		switch e.state {
		case hsrpListen:
			e.active = hsrpPeer{until: now.Add(e.holdTime())}
			e.standby.until = now.Add(e.holdTime())
			e.toSpeak(now)
		case hsrpSpeak:
			e.active = hsrpPeer{until: now.Add(e.holdTime())}
		case hsrpStandby:
			e.toActive(now, false)
		}
		return
	}
	switch m.state {
	case hsrpActive:
		if e.state == hsrpActive {
			if !e.higher(m) { // h
				e.send(hsrpCoup)
				return
			}
			e.active = from // g
			e.standby = hsrpPeer{until: now.Add(e.holdTime())}
			e.toSpeak(now)
			return
		}
		if m.hello > 0 && m.hold > m.hello {
			e.lHello, e.lHold = m.hello, m.hold
		}
		if e.learnVIP && m.vip.IsValid() && !m.vip.IsUnspecified() {
			e.vip = m.vip
		}
		if e.state == hsrpLearn {
			if !e.vip.IsValid() {
				return
			}
			e.state = hsrpListen
		}
		if e.standby.addr == m.src {
			e.standby = hsrpPeer{until: now.Add(e.holdTime())}
		}
		if e.mayPreempt(now, m) { // h
			e.toActive(now, true)
			return
		}
		e.active = from // g, h
	case hsrpStandby:
		if e.state == hsrpLearn {
			return
		}
		if e.higher(m) { // k
			e.standby = from
			if e.state == hsrpSpeak || e.state == hsrpStandby {
				e.state = hsrpListen
			}
			return
		}
		switch e.state { // l
		case hsrpListen:
			e.standby = from
			e.toSpeak(now)
		case hsrpSpeak:
			e.toStandby(now)
		case hsrpActive:
			e.standby = from
		}
	case hsrpSpeak: // f
		if e.higher(m) && (e.state == hsrpSpeak || e.state == hsrpStandby) {
			e.state = hsrpListen
			e.standby = hsrpPeer{until: now.Add(e.holdTime())}
		}
	}
}

func (e *hsrpElection) toStandby(now time.Time) {
	e.state, e.helloAt = hsrpStandby, now
	e.standby = hsrpPeer{addr: e.local, prio: e.prio}
}

// tick runs the timers.
func (e *hsrpElection) tick(now time.Time) {
	expired := func(p hsrpPeer) bool { return !now.Before(p.until) }
	if e.state == hsrpListen && expired(e.active) { // c
		e.active = hsrpPeer{until: now.Add(e.holdTime())}
		e.standby.until = now.Add(e.holdTime())
		e.toSpeak(now)
	}
	if (e.state == hsrpListen || e.state == hsrpSpeak || e.state == hsrpActive) && expired(e.standby) { // d
		switch e.state {
		case hsrpListen:
			e.standby = hsrpPeer{until: now.Add(e.holdTime())}
			e.toSpeak(now)
		case hsrpSpeak:
			e.toStandby(now)
		case hsrpActive:
			e.standby.addr = netip.Addr{}
		}
	}
	if e.state == hsrpSpeak && expired(e.active) {
		e.active.addr = netip.Addr{}
	}
	if e.state == hsrpStandby && expired(e.active) { // c
		e.toActive(now, false)
	}
	if e.state >= hsrpSpeak && !now.Before(e.helloAt) { // e
		e.send(hsrpHello)
		h, _ := e.timers()
		if e.jitter != nil {
			h -= time.Duration(float64(h) * 0.2 * e.jitter())
		}
		e.helloAt = now.Add(h)
	}
}

// setPriority changes the priority in effect; the others hear of it at once.
func (e *hsrpElection) setPriority(now time.Time, p int) {
	if p == e.prio {
		return
	}
	e.prio = p
	if e.state >= hsrpSpeak {
		e.helloAt = now
	}
}

// hsrpPriority is the configured priority less the decrements of the tracked objects
// that are down, and the object that shuts the group down, or 0.
func hsrpPriority(base int, tracks []HSRPTrack, up func(int) bool) (prio, shutBy int) {
	for _, t := range tracks {
		if up(t.Track) {
			continue
		}
		if t.Shutdown {
			shutBy = t.Track
			continue
		}
		base -= t.decrement()
	}
	return max(base, 0), shutBy
}
