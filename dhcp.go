package main

import (
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// ============================================================================
// DHCPv4 server (RFC 2131 / RFC 2132): DISCOVER/OFFER/REQUEST/ACK/NAK,
// RELEASE, DECLINE, INFORM; dynamic ranges, exclusions and reservations per
// pool; pools per interface or per network, the latter also for clients behind
// a relay agent (giaddr, RFC 3046 relay agent information). The server and its
// sockets are in dhcp_server.go, the options in dhcp_opts.go.
// ============================================================================

type DHCPConfig struct {
	Interfaces []DHCPIfaceConf `json:"interfaces"`
	LeasesFile string          `json:"leases_file"` // persist leases across restarts
	// Excluded addresses are never handed out dynamically (ip dhcp excluded-address).
	Excluded []DHCPExcludeConf `json:"excluded,omitempty"`
}

// DHCPIfaceConf is one pool. Without Network it serves the LAN interface Name (or the
// interface that has Address) and its subnet. With Network it is a named pool for that
// subnet: it serves the interfaces with an address in it, in the pool's VRF, and
// clients behind relay agents whose giaddr is in it.
type DHCPIfaceConf struct {
	Name       string           `json:"name"`
	Address    string           `json:"address"`
	Network    string           `json:"network,omitempty"` // 10.1.0.0/24
	VRF        string           `json:"vrf,omitempty"`     // network pools: the VRF of their clients
	RangeStart string           `json:"range_start"`
	RangeEnd   string           `json:"range_end"`
	Ranges     []DHCPRangeConf  `json:"ranges,omitempty"` // further dynamic ranges
	Router     string           `json:"router"`
	Routers    []string         `json:"routers,omitempty"` // further default routers, after Router
	DNS        []string         `json:"dns"`
	Domain     string           `json:"domain"`
	LeaseTime  int              `json:"lease_time"` // seconds; 0: one hour; -1: infinite
	Static     []DHCPStaticConf `json:"static"`

	DomainSearch []string         `json:"domain_search,omitempty"` // option 119
	Routes       []DHCPRouteConf  `json:"routes,omitempty"`        // option 121 (RFC 3442)
	NextServer   string           `json:"next_server,omitempty"`   // siaddr (TFTP server)
	Bootfile     string           `json:"bootfile,omitempty"`      // file field and option 67
	ArchBootfile []DHCPArchBoot   `json:"arch_bootfiles,omitempty"`
	Options      []DHCPOptionConf `json:"options,omitempty"`
}

type DHCPRangeConf struct {
	Start string `json:"start"`
	End   string `json:"end"`
}

type DHCPExcludeConf struct {
	Start string `json:"start"`
	End   string `json:"end,omitempty"`
	VRF   string `json:"vrf,omitempty"`
}

// DHCPStaticConf reserves an address for a client, by MAC address or client identifier.
type DHCPStaticConf struct {
	MAC      string `json:"mac,omitempty"`
	ClientID string `json:"client_id,omitempty"` // hex, as sent in option 61
	IP       string `json:"ip"`
}

type DHCPRouteConf struct {
	Prefix  string `json:"prefix"`
	Gateway string `json:"gateway"`
}

// DHCPArchBoot is the boot file for one client architecture (option 93, RFC 4578).
type DHCPArchBoot struct {
	Arch     int    `json:"arch"`
	Bootfile string `json:"bootfile"`
}

// DHCPOptionConf is an option sent as configured: exactly one of IP, Hex, ASCII.
type DHCPOptionConf struct {
	Code  int      `json:"code"`
	IP    []string `json:"ip,omitempty"`
	Hex   string   `json:"hex,omitempty"`
	ASCII string   `json:"ascii,omitempty"`
}

const (
	dhcpDiscover = 1
	dhcpOffer    = 2
	dhcpRequest  = 3
	dhcpDecline  = 4
	dhcpAck      = 5
	dhcpNak      = 6
	dhcpRelease  = 7
	dhcpInform   = 8

	optSubnetMask = 1
	optRouter     = 3
	optDNS        = 6
	optHostname   = 12
	optDomain     = 15
	optNTP        = 42
	optRequested  = 50
	optLeaseTime  = 51
	optMsgType    = 53
	optServerID   = 54
	optParamList  = 55
	optMaxSize    = 57
	optT1         = 58
	optT2         = 59
	optClientID   = 61
	optTFTPServer = 66
	optBootfile   = 67
	optRelayInfo  = 82
	optClientArch = 93
	optSearch     = 119
	optClassless  = 121
	optEnd        = 255
)

var dhcpMagic = []byte{99, 130, 83, 99}

var dhcpTypeNames = map[uint8]string{1: "DISCOVER", 2: "OFFER", 3: "REQUEST", 4: "DECLINE", 5: "ACK", 6: "NAK", 7: "RELEASE", 8: "INFORM"}

type dhcpPacket struct {
	Op      uint8
	Hops    uint8
	XID     uint32
	Secs    uint16
	Flags   uint16
	CIAddr  netip.Addr
	YIAddr  netip.Addr
	SIAddr  netip.Addr
	GIAddr  netip.Addr
	CHAddr  net.HardwareAddr
	File    string // boot file name (BOOTP header)
	Options map[uint8][]byte
	order   []uint8
}

func (p *dhcpPacket) msgType() uint8 {
	if v := p.Options[optMsgType]; len(v) == 1 {
		return v[0]
	}
	return 0
}

func (p *dhcpPacket) setOpt(code uint8, v []byte) {
	if p.Options == nil {
		p.Options = map[uint8][]byte{}
	}
	if _, ok := p.Options[code]; !ok {
		p.order = append(p.order, code)
	}
	p.Options[code] = v
}

func (p *dhcpPacket) delOpt(codes ...uint8) {
	for _, c := range codes {
		delete(p.Options, c)
	}
	p.order = removeCode(p.order, codes...)
}

func (p *dhcpPacket) optAddr(code uint8) netip.Addr {
	if v := p.Options[code]; len(v) == 4 {
		return addr4(v)
	}
	return netip.Addr{}
}

// clientID is option 61 in hex, "" without one.
func (p *dhcpPacket) clientID() string {
	if v := p.Options[optClientID]; len(v) > 0 {
		return hex.EncodeToString(v)
	}
	return ""
}

func parseDHCP(b []byte) (_ *dhcpPacket, err error) {
	defer recoverInput("dhcp packet", &err)
	if len(b) < 240 || !bytesEqual(b[236:240], dhcpMagic) {
		return nil, errors.New("not a DHCP packet")
	}
	if b[1] != 1 || b[2] != 6 {
		return nil, errors.New("unsupported hardware type")
	}
	p := &dhcpPacket{
		Op: b[0], Hops: b[3], XID: binary.BigEndian.Uint32(b[4:8]), Secs: binary.BigEndian.Uint16(b[8:10]),
		Flags: binary.BigEndian.Uint16(b[10:12]), CIAddr: addr4(b[12:16]), YIAddr: addr4(b[16:20]),
		SIAddr: addr4(b[20:24]), GIAddr: addr4(b[24:28]), CHAddr: net.HardwareAddr(append([]byte(nil), b[28:34]...)),
		Options: map[uint8][]byte{},
	}
	if f := b[108:236]; f[0] != 0 {
		if i := strings.IndexByte(string(f), 0); i >= 0 {
			f = f[:i]
		}
		p.File = string(f)
	}
	o := b[240:]
	for len(o) > 0 {
		code := o[0]
		if code == 0 {
			o = o[1:]
			continue
		}
		if code == optEnd {
			break
		}
		if len(o) < 2 || len(o) < 2+int(o[1]) {
			return nil, errors.New("truncated option")
		}
		if _, ok := p.Options[code]; !ok {
			p.order = append(p.order, code)
		}
		p.Options[code] = append(p.Options[code], o[2:2+int(o[1])]...) // RFC 3396 concatenation
		o = o[2+int(o[1]):]
	}
	return p, nil
}

func bytesEqual(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func (p *dhcpPacket) encode() []byte {
	b := make([]byte, 240, 548)
	b[0], b[1], b[2], b[3] = p.Op, 1, 6, p.Hops
	binary.BigEndian.PutUint32(b[4:], p.XID)
	binary.BigEndian.PutUint16(b[8:], p.Secs)
	binary.BigEndian.PutUint16(b[10:], p.Flags)
	put := func(off int, a netip.Addr) {
		if a.IsValid() {
			x := a.As4()
			copy(b[off:], x[:])
		}
	}
	put(12, p.CIAddr)
	put(16, p.YIAddr)
	put(20, p.SIAddr)
	put(24, p.GIAddr)
	copy(b[28:44], p.CHAddr)
	copy(b[108:235], p.File)
	copy(b[236:], dhcpMagic)
	for _, code := range p.order {
		v, ok := p.Options[code]
		if !ok {
			continue
		}
		for len(v) > 255 {
			b = append(b, code, 255)
			b = append(b, v[:255]...)
			v = v[255:]
		}
		b = append(b, code, byte(len(v)))
		b = append(b, v...)
	}
	b = append(b, optEnd)
	for len(b) < 300 { // BOOTP minimum size, some clients insist
		b = append(b, 0)
	}
	return b
}

func removeCode(order []uint8, codes ...uint8) []uint8 {
	var out []uint8
outer:
	for _, c := range order {
		for _, x := range codes {
			if c == x {
				continue outer
			}
		}
		out = append(out, c)
	}
	return out
}

// relayed reports a message that came through a DHCP relay agent.
func (p *dhcpPacket) relayed() bool { return p.GIAddr.IsValid() && !p.GIAddr.IsUnspecified() }

// ---------------------------------------------------------------- lease pool

const dhcpDeclined = "declined" // MAC of a quarantined address

type dhcpLease struct {
	IP       netip.Addr
	MAC      string
	ClientID string // option 61 in hex, "" if the client sent none
	Hostname string
	Expiry   time.Time
	Offered  bool // tentative (OFFER sent, no REQUEST yet)
	Static   bool
}

// mine reports whether the lease belongs to the client with this identifier and MAC: by
// client identifier when both have one (RFC 2131 4.2), by MAC otherwise.
func (l *dhcpLease) mine(id, mac string) bool {
	if l.MAC == dhcpDeclined {
		return false
	}
	if l.ClientID != "" && id != "" {
		return l.ClientID == id
	}
	return l.MAC == mac
}

type dhcpRange struct{ start, end uint32 }

func (r dhcpRange) has(v uint32) bool { return v >= r.start && v <= r.end }

type dhcpReservation struct {
	mac, id string
	ip      netip.Addr
}

type dhcpPool struct {
	mu        sync.Mutex
	name      string     // the pool's name: the interface of an interface pool
	ifname    string     // interface pools: the LAN interface
	vrf       string     // "" for the default VRF
	serverIP  netip.Addr // the router's address on the subnet ("" for a pool behind relays only)
	prefix    netip.Prefix
	ranges    []dhcpRange
	excluded  []dhcpRange
	leaseTime time.Duration
	infinite  bool
	router    []netip.Addr
	dns       []netip.Addr
	domain    string
	opts      []dhcpOpt // further options, in the order they are sent
	nextSrv   netip.Addr
	bootfile  string
	archBoot  map[uint16]string
	reserved  []dhcpReservation
	leases    map[netip.Addr]*dhcpLease
	now       func() time.Time
	changed   func() // called (with mu held) when a binding is committed or released
	exhausted time.Time
}

type dhcpOpt struct {
	code uint8
	data []byte
}

// newDHCPPool builds a pool for prefix; serverIP is the router's address on it (invalid
// for a pool that only serves clients behind relays).
func newDHCPPool(c DHCPIfaceConf, serverIP netip.Addr, prefix netip.Prefix) (*dhcpPool, error) {
	name := c.Name
	if name == "" {
		name = c.Address
	}
	p := &dhcpPool{name: name, ifname: c.Name, vrf: c.VRF, serverIP: serverIP, prefix: prefix.Masked(), domain: c.Domain,
		leaseTime: time.Duration(c.LeaseTime) * time.Second, leases: map[netip.Addr]*dhcpLease{}, now: time.Now}
	if c.Network != "" {
		p.ifname = ""
	}
	if !p.prefix.Addr().Is4() || p.prefix.Bits() > 30 {
		return nil, fmt.Errorf("dhcp %s: subnet %s cannot hold clients", name, prefix)
	}
	switch {
	case c.LeaseTime < 0:
		p.infinite, p.leaseTime = true, 0
	case c.LeaseTime == 0:
		p.leaseTime = time.Hour
	}
	ranges := c.Ranges
	if c.RangeStart != "" || c.RangeEnd != "" {
		ranges = append([]DHCPRangeConf{{c.RangeStart, c.RangeEnd}}, ranges...)
	}
	for _, r := range ranges {
		s, err1 := netip.ParseAddr(r.Start)
		e, err2 := netip.ParseAddr(r.End)
		if err1 != nil || err2 != nil || !s.Is4() || !e.Is4() || addrToU32(s) > addrToU32(e) {
			return nil, fmt.Errorf("dhcp %s: bad range %s-%s", name, r.Start, r.End)
		}
		if !p.prefix.Contains(s) || !p.prefix.Contains(e) {
			return nil, fmt.Errorf("dhcp %s: range %s-%s outside subnet %s", name, s, e, p.prefix)
		}
		p.ranges = append(p.ranges, dhcpRange{addrToU32(s), addrToU32(e)})
	}
	if len(ranges) == 0 {
		// as on IOS: the whole subnet, without its network and broadcast addresses
		lo := addrToU32(p.prefix.Addr())
		p.ranges = []dhcpRange{{lo + 1, lo + uint32(1)<<(32-p.prefix.Bits()) - 2}}
	}
	parseList := func(what string, in []string) ([]netip.Addr, error) {
		var out []netip.Addr
		for _, s := range in {
			a, err := netip.ParseAddr(s)
			if err != nil || !a.Is4() {
				return nil, fmt.Errorf("dhcp %s: bad %s %q", name, what, s)
			}
			out = append(out, a)
		}
		return out, nil
	}
	var err error
	routers := c.Routers
	if c.Router != "" {
		routers = append([]string{c.Router}, routers...)
	}
	if p.router, err = parseList("router", routers); err != nil {
		return nil, err
	}
	if len(routers) == 0 && serverIP.IsValid() && c.Network == "" {
		p.router = []netip.Addr{serverIP}
	}
	if p.dns, err = parseList("dns", c.DNS); err != nil {
		return nil, err
	}
	if c.NextServer != "" {
		if p.nextSrv, err = netip.ParseAddr(c.NextServer); err != nil || !p.nextSrv.Is4() {
			return nil, fmt.Errorf("dhcp %s: bad next-server %q", name, c.NextServer)
		}
	}
	p.bootfile = c.Bootfile
	for _, ab := range c.ArchBootfile {
		if p.archBoot == nil {
			p.archBoot = map[uint16]string{}
		}
		p.archBoot[uint16(ab.Arch)] = ab.Bootfile
	}
	if p.opts, err = dhcpPoolOptions(c); err != nil {
		return nil, fmt.Errorf("dhcp %s: %w", name, err)
	}
	for _, st := range c.Static {
		a, err := netip.ParseAddr(st.IP)
		if err != nil || !p.prefix.Contains(a) {
			return nil, fmt.Errorf("dhcp %s: reserved address %q outside %s", name, st.IP, p.prefix)
		}
		r := dhcpReservation{ip: a}
		if st.MAC != "" {
			mac, err := net.ParseMAC(st.MAC)
			if err != nil {
				return nil, fmt.Errorf("dhcp %s: bad MAC %q", name, st.MAC)
			}
			r.mac = mac.String()
		}
		if st.ClientID != "" {
			if r.id, err = normClientID(st.ClientID); err != nil {
				return nil, fmt.Errorf("dhcp %s: %w", name, err)
			}
		}
		if r.mac == "" && r.id == "" {
			return nil, fmt.Errorf("dhcp %s: reservation %s needs a MAC address or client identifier", name, a)
		}
		p.reserved = append(p.reserved, r)
	}
	return p, nil
}

// normClientID accepts a client identifier in hex, with or without dots, colons or
// dashes (0100.5e00.0001, 01:00:5e:00:00:01), and returns it in plain lowercase hex.
func normClientID(s string) (string, error) {
	h := strings.ToLower(strings.NewReplacer(".", "", ":", "", "-", "").Replace(s))
	b, err := hex.DecodeString(h)
	if err != nil || len(b) < 2 || len(b) > 255 {
		return "", fmt.Errorf("bad client identifier %q: expected 2 to 255 bytes in hex", s)
	}
	return h, nil
}

// reservation is the address reserved for a client, by identifier or MAC.
func (p *dhcpPool) reservation(id, mac string) (netip.Addr, bool) {
	if a, ok := subscriberRT.fixed(p.vrf, p.prefix, mac); ok { // from RADIUS (subscriber.go)
		return a, true
	}
	for _, r := range p.reserved {
		if r.id != "" && r.id == id {
			return r.ip, true
		}
	}
	for _, r := range p.reserved {
		if r.mac != "" && r.mac == mac && (r.id == "" || id == "") {
			return r.ip, true
		}
	}
	return netip.Addr{}, false
}

func (p *dhcpPool) reservedFor(a netip.Addr) (dhcpReservation, bool) {
	for _, r := range p.reserved {
		if r.ip == a {
			return r, true
		}
	}
	return dhcpReservation{}, false
}

// dynamic reports whether a may be handed out from the pool's ranges.
func (p *dhcpPool) dynamic(a netip.Addr) bool {
	if !a.Is4() || a == p.serverIP || !p.prefix.Contains(a) || slices.Contains(p.router, a) {
		return false // nor the clients' default routers: no ping check finds them
	}
	v := addrToU32(a)
	lo := addrToU32(p.prefix.Addr())
	if v == lo || v == lo+uint32(1)<<(32-p.prefix.Bits())-1 {
		return false
	}
	for _, r := range p.excluded {
		if r.has(v) {
			return false
		}
	}
	for _, r := range p.ranges {
		if r.has(v) {
			return true
		}
	}
	return false
}

// inRange is kept for callers that ask about the dynamic ranges.
func (p *dhcpPool) inRange(a netip.Addr) bool { return p.dynamic(a) }

// free reports whether a can go to the client: no one else holds or reserves it.
func (p *dhcpPool) free(a netip.Addr, id, mac string) bool {
	if a == p.serverIP || !p.prefix.Contains(a) || subscriberRT.taken(p.vrf, a, mac) {
		return false
	}
	if r, ok := p.reservedFor(a); ok {
		if (r.id == "" || r.id != id) && (r.mac == "" || r.mac != mac) {
			return false
		}
	}
	l := p.leases[a]
	return l == nil || l.mine(id, mac) || p.now().After(l.Expiry)
}

// pick chooses an address for a client: its reservation, its current lease, the address it
// asks for, an address never leased, and last the one whose lease expired longest ago.
func (p *dhcpPool) pick(id, mac string, requested netip.Addr) (netip.Addr, bool) {
	if a, ok := p.reservation(id, mac); ok {
		if l := p.leases[a]; l != nil && !l.mine(id, mac) && l.MAC == dhcpDeclined && p.now().Before(l.Expiry) {
			return netip.Addr{}, false // in use by someone else: quarantined
		}
		return a, true
	}
	var expired netip.Addr
	for a, l := range p.leases {
		if l.mine(id, mac) && !l.Static && p.dynamic(a) {
			if !p.now().After(l.Expiry) {
				return a, true
			}
			expired = a
		}
	}
	if expired.IsValid() && p.free(expired, id, mac) {
		return expired, true
	}
	if requested.IsValid() && p.dynamic(requested) && p.free(requested, id, mac) {
		return requested, true
	}
	var oldest netip.Addr
	var oldestT time.Time
	for _, r := range p.ranges {
		for v := r.start; v <= r.end && v >= r.start; v++ {
			a := u32ToAddr(v)
			if !p.dynamic(a) || !p.free(a, id, mac) {
				continue
			}
			l := p.leases[a]
			if l == nil {
				return a, true
			}
			if !oldest.IsValid() || l.Expiry.Before(oldestT) {
				oldest, oldestT = a, l.Expiry
			}
		}
	}
	return oldest, oldest.IsValid()
}

func (p *dhcpPool) bound(id, mac string) bool {
	if _, ok := p.reservation(id, mac); ok {
		return true
	}
	for _, l := range p.leases {
		if l.mine(id, mac) && !p.now().After(l.Expiry) {
			return true
		}
	}
	return false
}

// dhcpLeaseGen counts the changes to leases of any pool; the DNS forwarder reads the client
// names again when it moved (zones in dns.go).
var dhcpLeaseGen atomic.Uint64

func (p *dhcpPool) touch() {
	dhcpLeaseGen.Add(1)
	if p.changed != nil {
		p.changed()
	}
}

// expiry is when a lease given now ends.
func (p *dhcpPool) expiry() time.Time {
	if p.infinite {
		return p.now().AddDate(100, 0, 0)
	}
	return p.now().Add(p.leaseTime)
}

// handle processes one client message and returns the reply (nil = no reply). The
// server has chosen the pool; sid is the router's address the client talks to.
func (p *dhcpPool) handle(req *dhcpPacket) *dhcpPacket { return p.handleAt(req, p.serverIP) }

func (p *dhcpPool) handleAt(req *dhcpPacket, sid netip.Addr) *dhcpPacket {
	if req.Op != 1 {
		return nil
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	mac := req.CHAddr.String()
	id := req.clientID()
	host := dhcpHostname(req.Options[optHostname])
	switch req.msgType() {
	case dhcpDiscover:
		a, ok := p.pick(id, mac, req.optAddr(optRequested))
		if !ok {
			return nil // pool exhausted
		}
		_, static := p.reservation(id, mac)
		l := p.leases[a]
		if l == nil || !l.mine(id, mac) || p.now().After(l.Expiry) {
			p.leases[a] = &dhcpLease{IP: a, MAC: mac, ClientID: id, Hostname: host, Expiry: p.now().Add(time.Minute), Offered: true, Static: static}
		}
		return p.reply(req, dhcpOffer, a, sid)
	case dhcpRequest:
		if s := req.optAddr(optServerID); s.IsValid() && s != sid {
			// client picked another server: drop our tentative offer
			p.dropOffers(id, mac)
			return nil
		}
		want := req.optAddr(optRequested)
		if !want.IsValid() {
			want = req.CIAddr // RENEWING / REBINDING
		}
		res, static := p.reservation(id, mac)
		allowed := want.IsValid() && ((static && res == want) || (!static && p.dynamic(want) && p.free(want, id, mac)))
		if !allowed {
			return p.reply(req, dhcpNak, netip.Addr{}, sid)
		}
		for a, l := range p.leases { // one binding per client
			if l.mine(id, mac) && a != want {
				delete(p.leases, a)
			}
		}
		p.leases[want] = &dhcpLease{IP: want, MAC: mac, ClientID: id, Hostname: host, Expiry: p.expiry(), Static: static}
		p.touch()
		return p.reply(req, dhcpAck, want, sid)
	case dhcpRelease:
		if l := p.leases[req.CIAddr]; l != nil && l.mine(id, mac) {
			delete(p.leases, req.CIAddr)
			p.touch()
		}
	case dhcpDecline:
		// The client found its address in use by someone else: quarantine it. Only the
		// client the address was offered or leased to may decline it, and only to this
		// server (RFC 2131 section 4.3.3); otherwise any host could take other clients'
		// leases away, or fill the pool with quarantined addresses.
		a := req.optAddr(optRequested)
		if s := req.optAddr(optServerID); s.IsValid() && s != sid {
			return nil
		}
		if l := p.leases[a]; a.IsValid() && l != nil && l.mine(id, mac) && !l.Static {
			p.leases[a] = &dhcpLease{IP: a, MAC: dhcpDeclined, Hostname: mac, Expiry: p.now().Add(10 * time.Minute)}
			p.touch()
		}
	case dhcpInform:
		r := p.reply(req, dhcpAck, netip.Addr{}, sid)
		r.delOpt(optLeaseTime, optT1, optT2)
		return r
	}
	return nil
}

func (p *dhcpPool) dropOffers(id, mac string) {
	for a, l := range p.leases {
		if l.mine(id, mac) && l.Offered {
			delete(p.leases, a)
		}
	}
}

// dhcpHostname keeps a client's host name only if it is printable.
func dhcpHostname(b []byte) string {
	s := strings.TrimRight(string(b), "\x00")
	if len(s) > 63 || strings.IndexFunc(s, func(r rune) bool { return r <= ' ' || r > '~' }) >= 0 {
		return ""
	}
	return s
}

func (p *dhcpPool) reply(req *dhcpPacket, typ uint8, yi, sid netip.Addr) *dhcpPacket {
	r := &dhcpPacket{Op: 2, XID: req.XID, Flags: req.Flags, GIAddr: req.GIAddr, CHAddr: req.CHAddr, YIAddr: yi, CIAddr: req.CIAddr}
	r.setOpt(optMsgType, []byte{typ})
	s := sid.As4()
	r.setOpt(optServerID, s[:])
	if typ == dhcpNak {
		r.YIAddr, r.CIAddr = netip.Addr{}, netip.Addr{}
		if req.relayed() {
			r.Flags |= 0x8000 // RFC 2131 4.3.2: the relay broadcasts a NAK
		}
		p.echoRelayInfo(req, r)
		return r
	}
	r.SIAddr = sid
	if p.nextSrv.IsValid() {
		r.SIAddr = p.nextSrv
	}
	if p.infinite {
		r.setOpt(optLeaseTime, []byte{0xff, 0xff, 0xff, 0xff})
	} else {
		lt := uint32(p.leaseTime / time.Second)
		r.setOpt(optLeaseTime, binary.BigEndian.AppendUint32(nil, lt))
		r.setOpt(optT1, binary.BigEndian.AppendUint32(nil, lt/2))
		r.setOpt(optT2, binary.BigEndian.AppendUint32(nil, lt*7/8))
	}
	m := maskOf(p.prefix.Bits()).As4()
	r.setOpt(optSubnetMask, m[:])
	if v := appendAddrs(nil, p.router); len(v) > 0 {
		r.setOpt(optRouter, v)
	}
	if v := appendAddrs(nil, p.dns); len(v) > 0 {
		r.setOpt(optDNS, v)
	}
	if p.domain != "" {
		r.setOpt(optDomain, []byte(p.domain))
	}
	r.File = p.bootfile
	if v := req.Options[optClientArch]; len(v) >= 2 && p.archBoot != nil {
		if f, ok := p.archBoot[binary.BigEndian.Uint16(v)]; ok {
			r.File = f
		}
	}
	for _, o := range p.opts {
		r.setOpt(o.code, o.data)
	}
	if r.File != "" && wantsOpt(req, optBootfile) {
		if _, set := r.Options[optBootfile]; !set {
			r.setOpt(optBootfile, []byte(r.File))
		}
	}
	p.echoRelayInfo(req, r)
	fitReply(req, r)
	return r
}

// echoRelayInfo copies the relay agent information into the reply (RFC 3046 2.2).
func (p *dhcpPool) echoRelayInfo(req, r *dhcpPacket) {
	if v, ok := req.Options[optRelayInfo]; ok && req.relayed() {
		r.setOpt(optRelayInfo, v)
	}
}

func appendAddrs(b []byte, as []netip.Addr) []byte {
	for _, a := range as {
		x := a.As4()
		b = append(b, x[:]...)
	}
	return b
}

// wantsOpt reports whether the client listed code in its parameter request list.
func wantsOpt(req *dhcpPacket, code uint8) bool {
	for _, c := range req.Options[optParamList] {
		if c == code {
			return true
		}
	}
	return false
}

// fitReply drops options the client did not ask for while the reply is larger than the
// client accepts (option 57; 576 bytes without it, RFC 2131 2).
func fitReply(req, r *dhcpPacket) {
	limit := 576
	if v := req.Options[optMaxSize]; len(v) == 2 {
		limit = max(576, int(binary.BigEndian.Uint16(v)))
	}
	limit -= 28 // IP and UDP headers
	keep := map[uint8]bool{optMsgType: true, optServerID: true, optLeaseTime: true, optT1: true, optT2: true,
		optSubnetMask: true, optRelayInfo: true}
	for i := len(r.order) - 1; i >= 0 && len(r.encode()) > limit; i-- {
		if c := r.order[i]; !keep[c] && !wantsOpt(req, c) {
			r.delOpt(c)
		}
	}
	if len(r.encode()) > limit && r.File != "" {
		r.File = ""
	}
}

// ---------------------------------------------------------------- pool status

// DHCPPoolStatus is one pool's utilisation, for "show ip dhcp pool".
type DHCPPoolStatus struct {
	Name      string            `json:"name"`
	Interface string            `json:"interface,omitempty"`
	VRF       string            `json:"vrf,omitempty"`
	Network   string            `json:"network"`
	Server    string            `json:"server,omitempty"`
	Ranges    []DHCPRangeStatus `json:"ranges"`
	Total     int               `json:"total"`
	Leased    int               `json:"leased"`
	Offered   int               `json:"offered"`
	Reserved  int               `json:"reserved"`
	Declined  int               `json:"declined"`
	Excluded  int               `json:"excluded"`
	Lease     string            `json:"lease"`
	Exhausted bool              `json:"exhausted"`
}

type DHCPRangeStatus struct {
	Start  string `json:"start"`
	End    string `json:"end"`
	Total  int    `json:"total"`
	Leased int    `json:"leased"`
}

func (p *dhcpPool) status() DHCPPoolStatus {
	p.mu.Lock()
	defer p.mu.Unlock()
	now := p.now()
	s := DHCPPoolStatus{Name: p.name, Interface: p.ifname, VRF: p.vrf, Network: p.prefix.String(), Reserved: len(p.reserved)}
	if p.serverIP.IsValid() {
		s.Server = p.serverIP.String()
	}
	s.Lease = p.leaseTime.String()
	if p.infinite {
		s.Lease = "infinite"
	}
	for _, r := range p.ranges {
		rs := DHCPRangeStatus{Start: u32ToAddr(r.start).String(), End: u32ToAddr(r.end).String()}
		for v := r.start; v <= r.end && v >= r.start; v++ {
			a := u32ToAddr(v)
			if !p.dynamic(a) {
				if a != p.serverIP {
					s.Excluded++
				}
				continue
			}
			rs.Total++
			if l := p.leases[a]; l != nil && now.Before(l.Expiry) {
				rs.Leased++
			}
		}
		s.Ranges = append(s.Ranges, rs)
		s.Total += rs.Total
	}
	for _, l := range p.leases {
		if !now.Before(l.Expiry) {
			continue
		}
		switch {
		case l.MAC == dhcpDeclined:
			s.Declined++
		case l.Offered:
			s.Offered++
		default:
			s.Leased++
		}
	}
	free := 0
	for _, r := range s.Ranges {
		free += r.Total - r.Leased
	}
	s.Exhausted = s.Total > 0 && free == 0
	return s
}

// sortPools orders pool statuses by name.
func sortPools(ps []DHCPPoolStatus) {
	sort.Slice(ps, func(i, j int) bool { return ps[i].Name < ps[j].Name })
}
