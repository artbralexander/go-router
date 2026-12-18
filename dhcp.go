package main

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"
)

// ============================================================================
// DHCPv4 server (RFC 2131 / RFC 2132): DISCOVER/OFFER/REQUEST/ACK/NAK,
// RELEASE, DECLINE, INFORM; dynamic pools and static bindings per interface.
// ============================================================================

type DHCPConfig struct {
	Interfaces []DHCPIfaceConf `json:"interfaces"`
	LeasesFile string          `json:"leases_file"` // persist leases across restarts
}

type DHCPIfaceConf struct {
	Name       string           `json:"name"`
	Address    string           `json:"address"`
	RangeStart string           `json:"range_start"`
	RangeEnd   string           `json:"range_end"`
	Router     string           `json:"router"`
	DNS        []string         `json:"dns"`
	Domain     string           `json:"domain"`
	LeaseTime  int              `json:"lease_time"`
	Static     []DHCPStaticConf `json:"static"`
}

type DHCPStaticConf struct {
	MAC string `json:"mac"`
	IP  string `json:"ip"`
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
	optRequested  = 50
	optLeaseTime  = 51
	optMsgType    = 53
	optServerID   = 54
	optParamList  = 55
	optT1         = 58
	optT2         = 59
	optClientID   = 61
	optEnd        = 255
)

var dhcpMagic = []byte{99, 130, 83, 99}

type dhcpPacket struct {
	Op      uint8
	XID     uint32
	Secs    uint16
	Flags   uint16
	CIAddr  netip.Addr
	YIAddr  netip.Addr
	SIAddr  netip.Addr
	GIAddr  netip.Addr
	CHAddr  net.HardwareAddr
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

func (p *dhcpPacket) optAddr(code uint8) netip.Addr {
	if v := p.Options[code]; len(v) == 4 {
		return addr4(v)
	}
	return netip.Addr{}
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
		Op: b[0], XID: binary.BigEndian.Uint32(b[4:8]), Secs: binary.BigEndian.Uint16(b[8:10]),
		Flags: binary.BigEndian.Uint16(b[10:12]), CIAddr: addr4(b[12:16]), YIAddr: addr4(b[16:20]),
		SIAddr: addr4(b[20:24]), GIAddr: addr4(b[24:28]), CHAddr: net.HardwareAddr(append([]byte(nil), b[28:34]...)),
		Options: map[uint8][]byte{},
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
	b[0], b[1], b[2] = p.Op, 1, 6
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
	copy(b[28:], p.CHAddr)
	copy(b[236:], dhcpMagic)
	for _, code := range p.order {
		v := p.Options[code]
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

// ---------------------------------------------------------------- lease pool

type dhcpLease struct {
	IP       netip.Addr
	MAC      string
	Hostname string
	Expiry   time.Time
	Offered  bool // tentative (OFFER sent, no REQUEST yet)
	Static   bool
}

type dhcpPool struct {
	mu        sync.Mutex
	ifname    string
	serverIP  netip.Addr
	prefix    netip.Prefix
	start     uint32
	end       uint32
	router    netip.Addr
	dns       []netip.Addr
	domain    string
	leaseTime time.Duration
	static    map[string]netip.Addr // mac -> ip
	leases    map[netip.Addr]*dhcpLease
	now       func() time.Time
	changed   func() // called (with mu held) when a binding is committed or released
}

func newDHCPPool(c DHCPIfaceConf, serverIP netip.Addr, prefix netip.Prefix) (*dhcpPool, error) {
	s, err1 := netip.ParseAddr(c.RangeStart)
	e, err2 := netip.ParseAddr(c.RangeEnd)
	if err1 != nil || err2 != nil || !s.Is4() || !e.Is4() || addrToU32(s) > addrToU32(e) {
		return nil, fmt.Errorf("dhcp %s: bad range %s-%s", c.Name, c.RangeStart, c.RangeEnd)
	}
	if !prefix.Contains(s) || !prefix.Contains(e) {
		return nil, fmt.Errorf("dhcp %s: range %s-%s outside interface subnet %s", c.Name, s, e, prefix)
	}
	p := &dhcpPool{ifname: c.Name, serverIP: serverIP, prefix: prefix, start: addrToU32(s), end: addrToU32(e),
		router: serverIP, domain: c.Domain, leaseTime: time.Duration(c.LeaseTime) * time.Second,
		static: map[string]netip.Addr{}, leases: map[netip.Addr]*dhcpLease{}, now: time.Now}
	if p.leaseTime == 0 {
		p.leaseTime = time.Hour
	}
	if c.Router != "" {
		if p.router, err1 = netip.ParseAddr(c.Router); err1 != nil {
			return nil, fmt.Errorf("dhcp %s: bad router", c.Name)
		}
	}
	for _, d := range c.DNS {
		a, err := netip.ParseAddr(d)
		if err != nil {
			return nil, fmt.Errorf("dhcp %s: bad dns %q", c.Name, d)
		}
		p.dns = append(p.dns, a)
	}
	for _, st := range c.Static {
		mac, err := net.ParseMAC(st.MAC)
		a, err2 := netip.ParseAddr(st.IP)
		if err != nil || err2 != nil {
			return nil, fmt.Errorf("dhcp %s: bad static binding %v", c.Name, st)
		}
		p.static[mac.String()] = a
	}
	return p, nil
}

func (p *dhcpPool) free(a netip.Addr, mac string) bool {
	if a == p.serverIP || !p.prefix.Contains(a) {
		return false
	}
	for m, s := range p.static {
		if s == a && m != mac {
			return false
		}
	}
	l := p.leases[a]
	return l == nil || l.MAC == mac || p.now().After(l.Expiry)
}

func (p *dhcpPool) inRange(a netip.Addr) bool {
	v := addrToU32(a)
	return a.Is4() && v >= p.start && v <= p.end
}

// pick chooses an address for mac: static binding, existing lease, requested, or first free.
func (p *dhcpPool) pick(mac string, requested netip.Addr) (netip.Addr, bool) {
	if a, ok := p.static[mac]; ok {
		return a, true
	}
	for a, l := range p.leases {
		if l.MAC == mac && !p.now().After(l.Expiry) {
			return a, true
		}
	}
	if requested.IsValid() && p.inRange(requested) && p.free(requested, mac) {
		return requested, true
	}
	for v := p.start; v <= p.end; v++ {
		if a := u32ToAddr(v); p.free(a, mac) {
			return a, true
		}
	}
	return netip.Addr{}, false
}

// handle processes one client message and returns the reply (nil = no reply).
// relayed reports a message that came through a DHCP relay agent.
func (r *dhcpPacket) relayed() bool { return r.GIAddr.IsValid() && !r.GIAddr.IsUnspecified() }

func (p *dhcpPool) handle(req *dhcpPacket) *dhcpPacket {
	// A relayed message is not answered: this server has no relay support, its pools
	// are the subnets of its own interfaces. Answering would hand out an address of the
	// wrong subnet and send the reply to whatever address the packet names.
	if req.Op != 1 || req.relayed() {
		return nil
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	mac := req.CHAddr.String()
	host := string(req.Options[optHostname])
	switch req.msgType() {
	case dhcpDiscover:
		a, ok := p.pick(mac, req.optAddr(optRequested))
		if !ok {
			return nil // pool exhausted
		}
		_, static := p.static[mac]
		l := p.leases[a]
		if l == nil || l.MAC != mac || p.now().After(l.Expiry) {
			p.leases[a] = &dhcpLease{IP: a, MAC: mac, Hostname: host, Expiry: p.now().Add(time.Minute), Offered: true, Static: static}
		}
		return p.reply(req, dhcpOffer, a)
	case dhcpRequest:
		sid := req.optAddr(optServerID)
		if sid.IsValid() && sid != p.serverIP {
			// client picked another server: drop our tentative offer
			for a, l := range p.leases {
				if l.MAC == mac && l.Offered {
					delete(p.leases, a)
				}
			}
			return nil
		}
		want := req.optAddr(optRequested)
		if !want.IsValid() {
			want = req.CIAddr // RENEWING / REBINDING
		}
		allowed := want.IsValid() && (p.static[mac] == want || (p.inRange(want) && p.free(want, mac)))
		if s, ok := p.static[mac]; ok && s != want {
			allowed = false
		}
		if !allowed {
			return p.reply(req, dhcpNak, netip.Addr{})
		}
		_, static := p.static[mac]
		for a, l := range p.leases { // one binding per client
			if l.MAC == mac && a != want {
				delete(p.leases, a)
			}
		}
		p.leases[want] = &dhcpLease{IP: want, MAC: mac, Hostname: host, Expiry: p.now().Add(p.leaseTime), Static: static}
		if p.changed != nil {
			p.changed()
		}
		return p.reply(req, dhcpAck, want)
	case dhcpRelease:
		if l := p.leases[req.CIAddr]; l != nil && l.MAC == mac {
			delete(p.leases, req.CIAddr)
			if p.changed != nil {
				p.changed()
			}
		}
	case dhcpDecline:
		// The client found its address in use by someone else: quarantine it. Only the
		// client the address was offered or leased to may decline it, and only to this
		// server (RFC 2131 section 4.3.3); otherwise any host could take other clients'
		// leases away, or fill the pool with quarantined addresses.
		a := req.optAddr(optRequested)
		if sid := req.optAddr(optServerID); sid.IsValid() && sid != p.serverIP {
			return nil
		}
		if l := p.leases[a]; a.IsValid() && l != nil && l.MAC == mac && !l.Static {
			p.leases[a] = &dhcpLease{IP: a, MAC: "declined", Expiry: p.now().Add(10 * time.Minute)}
			if p.changed != nil {
				p.changed()
			}
		}
	case dhcpInform:
		r := p.reply(req, dhcpAck, netip.Addr{})
		delete(r.Options, optLeaseTime)
		r.order = removeCode(r.order, optLeaseTime, optT1, optT2)
		return r
	}
	return nil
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

func (p *dhcpPool) reply(req *dhcpPacket, typ uint8, yi netip.Addr) *dhcpPacket {
	r := &dhcpPacket{Op: 2, XID: req.XID, Flags: req.Flags, GIAddr: req.GIAddr, CHAddr: req.CHAddr, YIAddr: yi, CIAddr: req.CIAddr}
	r.setOpt(optMsgType, []byte{typ})
	sid := p.serverIP.As4()
	r.setOpt(optServerID, sid[:])
	if typ == dhcpNak {
		r.YIAddr, r.CIAddr = netip.Addr{}, netip.Addr{}
		return r
	}
	r.SIAddr = p.serverIP
	lt := uint32(p.leaseTime / time.Second)
	r.setOpt(optLeaseTime, binary.BigEndian.AppendUint32(nil, lt))
	r.setOpt(optT1, binary.BigEndian.AppendUint32(nil, lt/2))
	r.setOpt(optT2, binary.BigEndian.AppendUint32(nil, lt*7/8))
	m := maskOf(p.prefix.Bits()).As4()
	r.setOpt(optSubnetMask, m[:])
	if p.router.IsValid() {
		x := p.router.As4()
		r.setOpt(optRouter, x[:])
	}
	if len(p.dns) > 0 {
		var v []byte
		for _, d := range p.dns {
			x := d.As4()
			v = append(v, x[:]...)
		}
		r.setOpt(optDNS, v)
	}
	if p.domain != "" {
		r.setOpt(optDomain, []byte(p.domain))
	}
	return r
}

// ---------------------------------------------------------------- server

type DHCPServer struct {
	cfg   *DHCPConfig
	pools []*dhcpPool
	log   *slog.Logger
	dirty chan struct{}
}

type DHCPLeaseStatus struct {
	Interface string `json:"interface"`
	IP        string `json:"ip"`
	MAC       string `json:"mac"`
	Hostname  string `json:"hostname"`
	Expires   string `json:"expires"`
	State     string `json:"state"`
}

// newDHCPServer builds the pools. With routerDNS, interfaces without explicit
// DNS servers hand out the router's own address (the local DNS forwarder).
func newDHCPServer(cfg *DHCPConfig, routerDNS bool) (*DHCPServer, error) {
	d := &DHCPServer{cfg: cfg, log: slog.With("svc", "dhcp"), dirty: make(chan struct{}, 1)}
	for _, c := range cfg.Interfaces {
		info, err := resolveIface(c.Name, c.Address)
		if err != nil {
			return nil, fmt.Errorf("dhcp: %w", err)
		}
		c.Name = info.Name
		p, err := newDHCPPool(c, info.Addr, info.Prefix)
		if err != nil {
			return nil, err
		}
		if routerDNS && len(p.dns) == 0 {
			p.dns = []netip.Addr{info.Addr}
		}
		d.pools = append(d.pools, p)
	}
	d.attach()
	if cfg.LeasesFile != "" {
		if n, err := d.load(cfg.LeasesFile); err != nil && !errors.Is(err, os.ErrNotExist) {
			d.log.Warn("lease file", "err", err)
		} else if n > 0 {
			d.log.Info("restored leases", "count", n)
		}
	}
	return d, nil
}

func (d *DHCPServer) attach() {
	for _, p := range d.pools {
		p.changed = func() {
			select {
			case d.dirty <- struct{}{}:
			default:
			}
		}
	}
}

type savedLease struct {
	Interface string    `json:"interface"`
	IP        string    `json:"ip"`
	MAC       string    `json:"mac"`
	Hostname  string    `json:"hostname,omitempty"`
	Expiry    time.Time `json:"expiry"`
}

func (d *DHCPServer) snapshot() []savedLease {
	var out []savedLease
	for _, p := range d.pools {
		p.mu.Lock()
		for _, l := range p.leases {
			if !l.Offered && l.MAC != "declined" && p.now().Before(l.Expiry) {
				out = append(out, savedLease{p.ifname, l.IP.String(), l.MAC, l.Hostname, l.Expiry})
			}
		}
		p.mu.Unlock()
	}
	sort.Slice(out, func(i, j int) bool { return out[i].IP < out[j].IP })
	return out
}

// save writes the lease database atomically.
func (d *DHCPServer) save(path string) error {
	b, err := json.MarshalIndent(d.snapshot(), "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func (d *DHCPServer) load(path string) (int, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return 0, err
	}
	var ls []savedLease
	if err := json.Unmarshal(b, &ls); err != nil {
		return 0, err
	}
	n := 0
	for _, sl := range ls {
		a, err := netip.ParseAddr(sl.IP)
		if err != nil {
			continue
		}
		for _, p := range d.pools {
			if p.ifname != sl.Interface || !p.prefix.Contains(a) || !p.now().Before(sl.Expiry) {
				continue
			}
			p.mu.Lock()
			_, static := p.static[sl.MAC]
			p.leases[a] = &dhcpLease{IP: a, MAC: sl.MAC, Hostname: sl.Hostname, Expiry: sl.Expiry, Static: static}
			p.mu.Unlock()
			n++
		}
	}
	return n, nil
}

// Hosts maps client hostnames to their leased addresses (for local DNS).
func (d *DHCPServer) Hosts() map[string]netip.Addr {
	out := map[string]netip.Addr{}
	for _, p := range d.pools {
		p.mu.Lock()
		for _, l := range p.leases {
			if l.Hostname != "" && !l.Offered && p.now().Before(l.Expiry) {
				out[l.Hostname] = l.IP
			}
		}
		p.mu.Unlock()
	}
	return out
}

func (d *DHCPServer) Run(ctx context.Context) error {
	for _, p := range d.pools {
		conn, err := listenUDPDevice(p.ifname, 67)
		if err != nil {
			return fmt.Errorf("dhcp %s: %w", p.ifname, err)
		}
		d.log.Info("serving", "if", p.ifname, "range", fmt.Sprintf("%s-%s", u32ToAddr(p.start), u32ToAddr(p.end)), "router", p.router)
		// closed before Run returns, so a restarted server finds the port free
		defer conn.Close()
		go d.serve(conn, p)
	}
	for {
		select {
		case <-ctx.Done():
			if d.cfg.LeasesFile != "" {
				_ = d.save(d.cfg.LeasesFile)
			}
			return nil
		case <-d.dirty:
			if d.cfg.LeasesFile != "" {
				if err := d.save(d.cfg.LeasesFile); err != nil {
					d.log.Warn("saving leases", "err", err)
				}
			}
		}
	}
}

func (d *DHCPServer) serve(conn net.PacketConn, p *dhcpPool) {
	buf := make([]byte, 1500)
	names := map[uint8]string{1: "DISCOVER", 2: "OFFER", 3: "REQUEST", 4: "DECLINE", 5: "ACK", 6: "NAK", 7: "RELEASE", 8: "INFORM"}
	for {
		n, from, err := conn.ReadFrom(buf)
		if err != nil {
			return
		}
		req, err := parseDHCP(buf[:n])
		if err != nil {
			continue
		}
		if req.relayed() {
			d.log.Debug("relayed request ignored: no relay support", "if", p.ifname, "giaddr", req.GIAddr, "mac", req.CHAddr)
		}
		rep := p.handle(req)
		d.log.Info("request", "if", p.ifname, "type", names[req.msgType()], "mac", req.CHAddr)
		if rep == nil {
			continue
		}
		dst := replyDest(req, rep, p.prefix)
		_ = from
		if _, err := conn.WriteTo(rep.encode(), dst); err != nil {
			d.log.Warn("send", "if", p.ifname, "err", err)
			continue
		}
		d.log.Info("reply", "if", p.ifname, "type", names[rep.msgType()], "mac", req.CHAddr, "ip", rep.YIAddr)
	}
}

// replyDest is where a reply goes: unicast to a client that has an address on the
// interface's subnet (renewing, INFORM), broadcast otherwise. A ciaddr from elsewhere is
// not trusted: the router would send the reply to any address a packet names.
func replyDest(req, rep *dhcpPacket, subnet netip.Prefix) *net.UDPAddr {
	if c := req.CIAddr; c.IsValid() && !c.IsUnspecified() && subnet.Contains(c) && rep.msgType() != dhcpNak {
		return &net.UDPAddr{IP: c.AsSlice(), Port: 68}
	}
	return &net.UDPAddr{IP: net.IPv4bcast, Port: 68}
}

func (d *DHCPServer) Leases() []DHCPLeaseStatus {
	var out []DHCPLeaseStatus
	for _, p := range d.pools {
		p.mu.Lock()
		for _, l := range p.leases {
			st := "active"
			if l.Offered {
				st = "offered"
			}
			if l.Static {
				st += " (static)"
			}
			if time.Now().After(l.Expiry) {
				st = "expired"
			}
			out = append(out, DHCPLeaseStatus{Interface: p.ifname, IP: l.IP.String(), MAC: l.MAC, Hostname: l.Hostname,
				Expires: time.Until(l.Expiry).Round(time.Second).String(), State: st})
		}
		p.mu.Unlock()
	}
	sort.Slice(out, func(i, j int) bool { return out[i].IP < out[j].IP })
	return out
}
