package main

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// ============================================================================
// WAN uplink: static addressing or a DHCPv4 client (RFC 2131 client state
// machine: INIT -> SELECTING -> REQUESTING -> BOUND -> RENEWING -> REBINDING),
// plus a DHCPv6 prefix-delegation client (RFC 8415 IA_PD) that numbers the LAN
// interfaces from the delegated prefix and hands the /64s to the RA daemon.
// ============================================================================

type WANConfig struct {
	rejectDNS bool
	pppParent string      // Ethernet device used for DUID-LL on a MAC-less PPP link
	Interface string      `json:"interface"`
	Mode      string      `json:"mode"`    // dhcp (default) | static | pppoe | none (IPv6 prefix delegation only)
	Address   string      `json:"address"` // static: 203.0.113.2/24
	Gateway   string      `json:"gateway"` // static: 203.0.113.1
	DNS       []string    `json:"dns"`     // overrides DNS servers learned by DHCP
	Hostname  string      `json:"hostname"`
	DHCPv6PD  bool        `json:"dhcpv6_pd"`
	PDLength  int         `json:"pd_length"` // prefix length hint, e.g. 56
	PDLAN     []PDLANConf `json:"pd_lan"`
	AcceptRA  *bool       `json:"accept_ra"` // learn the IPv6 default route from the ISP (default true)

	// DHCPv4 client options (DHCP area, wan_dhcp.go)
	ClientID    *DHCPClientID `json:"client_id,omitempty"`        // option 61 (default: 01 and the MAC)
	VendorClass string        `json:"vendor_class,omitempty"`     // option 60
	Distance    int           `json:"dhcp_distance,omitempty"`    // of the default route (default 254)
	Classless   bool          `json:"classless_routes,omitempty"` // install option 121 routes
}

type PDLANConf struct {
	Interface string `json:"interface"`
	SubnetID  uint32 `json:"subnet_id"`
}

func (w *WANConfig) validate() error {
	if err := validIfname(w.Interface); err != nil {
		return err
	}
	switch w.Mode {
	case "", "dhcp":
		w.Mode = "dhcp"
	case "none": // no IPv4 from the WAN service; what IOS text without "ip address dhcp" means
		if err := w.validateDHCPClient(); err != nil {
			return err
		}
		if !w.DHCPv6PD && (w.AcceptRA == nil || !*w.AcceptRA) || w.Address != "" || w.Gateway != "" || w.Hostname != "" {
			return fmt.Errorf("mode none requires dhcpv6_pd or accept_ra and takes no address, gateway or hostname")
		}
	case "pppoe":
		if w.pppParent == "" || !w.DHCPv6PD || w.Address != "" || w.Gateway != "" || w.Hostname != "" {
			return fmt.Errorf("pppoe mode requires an IPv6 PPPoE client with DHCPv6 PD")
		}
	case "static":
		p, err := netip.ParsePrefix(w.Address)
		if err != nil || !p.Addr().Is4() {
			return fmt.Errorf("static mode needs address like 203.0.113.2/24, got %q", w.Address)
		}
		gw, err := netip.ParseAddr(w.Gateway)
		if err != nil || !p.Masked().Contains(gw) {
			return fmt.Errorf("gateway %q must be inside %s", w.Gateway, p.Masked())
		}
	default:
		return fmt.Errorf("mode must be dhcp, pppoe, static or none")
	}
	for _, d := range w.DNS {
		if _, err := netip.ParseAddr(d); err != nil {
			return fmt.Errorf("bad dns %q", d)
		}
	}
	if w.PDLength != 0 && (w.PDLength < 32 || w.PDLength > 64) {
		return fmt.Errorf("pd_length must be 32-64")
	}
	seenSubnets := map[uint32]bool{}
	for _, l := range w.PDLAN {
		if w.Mode == "pppoe" && seenSubnets[l.SubnetID] {
			return fmt.Errorf("pd_lan: duplicate PPPoE subnet ID %d", l.SubnetID)
		}
		seenSubnets[l.SubnetID] = true
		if w.Mode == "pppoe" && (l.Interface == w.Interface || l.Interface == w.pppParent || w.PDLength > 0 && uint64(l.SubnetID) >= uint64(1)<<(64-w.PDLength)) {
			return fmt.Errorf("pd_lan: invalid LAN or subnet ID for PPPoE")
		}
		if err := validIfname(l.Interface); err != nil {
			return fmt.Errorf("pd_lan: %w", err)
		}
	}
	if len(w.PDLAN) > 0 && !w.DHCPv6PD {
		return fmt.Errorf("pd_lan requires dhcpv6_pd")
	}
	return w.validateDHCPClient()
}

// WANStatus is what the API and web UI show about the uplink.
type WANStatus struct {
	Interface    string   `json:"interface"`
	Mode         string   `json:"mode"`
	State        string   `json:"state"`
	Address      string   `json:"address,omitempty"`
	Gateway      string   `json:"gateway,omitempty"`
	DNS          []string `json:"dns,omitempty"`
	Server       string   `json:"server,omitempty"`
	LeaseExpires string   `json:"lease_expires,omitempty"`
	PDState      string   `json:"pd_state,omitempty"`
	Delegated    string   `json:"delegated_prefix,omitempty"`
	PDExpires    string   `json:"pd_expires,omitempty"`
	LANPrefixes  []string `json:"lan_prefixes,omitempty"`

	// DHCPv4 client details (DHCP area)
	LeaseObtained string   `json:"lease_obtained,omitempty"`
	RenewAt       string   `json:"renew_at,omitempty"`
	RebindAt      string   `json:"rebind_at,omitempty"`
	Distance      int      `json:"dhcp_distance,omitempty"`
	Routes        []string `json:"dhcp_routes,omitempty"` // classless static routes installed
	Domain        string   `json:"domain,omitempty"`
}

type WAN struct {
	cfg  *WANConfig
	mrib *MainRIB
	log  *slog.Logger

	// hooks (replaced in tests)
	open4     func(ifname string) (net.PacketConn, error)
	open6     func(ifname string) (net.PacketConn, error)
	setAddr   func(ifname string, p netip.Prefix, valid, pref uint32) error
	delAddr   func(ifname string, p netip.Prefix) error
	mac       func(ifname string) (net.HardwareAddr, error)
	now       func() time.Time
	retryMax  time.Duration
	pdDiscard netip.Prefix // owned route for unused portions of the current PPP delegation

	onDNS func(servers []netip.Addr)                                     // DNS forwarder upstreams
	onPD  func(ifname string, p netip.Prefix, valid, pref time.Duration) // RA daemon prefixes

	mu    sync.Mutex
	st    WANStatus
	dns4  []netip.Addr
	dns6  []netip.Addr
	lease *dhcpcLease

	// DHCP client (DHCP area): routes it installed, and whether a stop of the client
	// releases the lease (not when the whole router stops: the address stays usable)
	dhcpRoutes []netip.Prefix
	release    func() bool
	ifindex    func(string) int

	// multi-WAN (mwan.go): the uplink installs the default route instead of the
	// client, and learns of lease changes at once
	noDefault atomic.Bool
	onLease   func()

	// tunnels that need DHCPv6 options (v6access.go): which, where the replies go, and
	// a request to ask again now
	codes6   func() []uint16
	onReply6 func(*dh6Msg)
	renewNow chan struct{}
	// the same for DHCPv4; onLease4 gets nil when the lease is gone
	codes4    func() []uint16
	onLease4  func(map[byte][]byte)
	renewNow4 chan struct{}
}

func (r *Router) newRouterWAN(c *Config) *WAN {
	name := c.interfaceVRF(c.WAN.Interface)
	for _, p := range c.PPPoE {
		if p.Device == c.WAN.Interface && p.VRF != "" {
			name = p.VRF
		}
	}
	if name != "" {
		return newWAN(c.WAN, r.vrfs.lookup(name).mrib)
	}
	return newWAN(c.WAN, r.mrib)
}

func newWAN(cfg *WANConfig, mrib *MainRIB) *WAN {
	return &WAN{cfg: cfg, mrib: mrib, log: slog.With("svc", "wan"),
		open4:   listenDHCPClient4,
		open6:   func(n string) (net.PacketConn, error) { return listenUDP6Device(n, 546) },
		setAddr: addrReplace, delAddr: addrDelete, now: time.Now, retryMax: 30 * time.Second,
		mac: func(n string) (net.HardwareAddr, error) {
			ifc, err := net.InterfaceByName(n)
			if err != nil {
				return nil, err
			}
			return ifc.HardwareAddr, nil
		},
		st: WANStatus{Interface: cfg.Interface, Mode: cfg.Mode, State: "init"}}
}

func (w *WAN) Status() WANStatus {
	w.mu.Lock()
	defer w.mu.Unlock()
	s := w.st
	s.DNS = nil
	for _, d := range w.servers() {
		s.DNS = append(s.DNS, d.String())
	}
	return s
}

// servers returns the effective upstream DNS servers (w.mu held).
func (w *WAN) servers() []netip.Addr {
	if len(w.cfg.DNS) > 0 {
		var out []netip.Addr
		for _, d := range w.cfg.DNS {
			out = append(out, netip.MustParseAddr(d))
		}
		return out
	}
	return append(append([]netip.Addr{}, w.dns4...), w.dns6...)
}

func (w *WAN) publishDNS() {
	w.mu.Lock()
	s := w.servers()
	w.mu.Unlock()
	if w.onDNS != nil {
		w.onDNS(s)
	}
}

func (w *WAN) Run(ctx context.Context) error {
	if w.cfg.Mode == "pppoe" {
		w.publishDNS()
		w.runPDOverPPP(ctx)
		return nil
	}
	if w.cfg.AcceptRA == nil || *w.cfg.AcceptRA {
		// with forwarding on, the kernel only honours RAs when accept_ra=2
		key := "net/ipv6/conf/" + w.cfg.Interface + "/accept_ra"
		if old, err := os.ReadFile("/proc/sys/" + key); err == nil {
			defer func() {
				// put the interface back when the WAN is removed, not at shutdown,
				// like the lease (release); otherwise accept_ra=2 outlives the WAN
				if w.release != nil && w.release() {
					_ = writeSysctl(key, strings.TrimSpace(string(old)))
				}
			}()
		}
		_ = writeSysctl(key, "2")
	}
	w.publishDNS()
	if w.cfg.DHCPv6PD {
		// wait for it to let go of its port before Run returns
		pdCtx, stop := context.WithCancel(ctx)
		done := make(chan struct{})
		go func() {
			defer close(done)
			w.runPD(pdCtx)
		}()
		defer func() {
			stop()
			<-done
		}()
	}
	if w.cfg.Mode == "none" {
		w.setState("ipv6-only")
		<-ctx.Done()
		return nil
	}
	if w.cfg.Mode == "static" {
		p := netip.MustParsePrefix(w.cfg.Address)
		gw := netip.MustParseAddr(w.cfg.Gateway)
		if err := w.setAddr(w.cfg.Interface, p, 0, 0); err != nil {
			return fmt.Errorf("wan address: %w", err)
		}
		w.mrib.Set(&Route{Prefix: netip.MustParsePrefix("0.0.0.0/0"), NextHop: gw, Proto: "static", Distance: 1})
		w.mu.Lock()
		w.st.State, w.st.Address, w.st.Gateway = "static", p.String(), gw.String()
		w.mu.Unlock()
		w.log.Info("static uplink", "if", w.cfg.Interface, "address", p, "gateway", gw)
		<-ctx.Done()
		return nil
	}
	return w.runDHCP4(ctx)
}

func writeSysctl(path, val string) error {
	if cur, err := os.ReadFile("/proc/sys/" + path); err == nil && strings.TrimSpace(string(cur)) == val {
		return nil // already set (e.g. by the container runtime, where /proc/sys is read-only)
	}
	return os.WriteFile("/proc/sys/"+path, []byte(val), 0o644)
}

// ---------------------------------------------------------------- DHCPv4 client

type dhcpcLease struct {
	IP       netip.Prefix
	Router   netip.Addr
	DNS      []netip.Addr
	Server   netip.Addr
	Obtained time.Time
	T1, T2   time.Duration
	Lease    time.Duration
	Routes   []classlessRoute // option 121, when the client accepts it
	Domain   string
}

func (l *dhcpcLease) expiry() time.Time { return l.Obtained.Add(l.Lease) }

type dhcpClient struct {
	conn      net.PacketConn
	mac       net.HardwareAddr
	hostname  string
	now       func() time.Time
	clientID  []byte          // option 61
	vendor    string          // option 60
	classless bool            // ask for and accept option 121
	codes     func() []uint16 // more options to ask for
	onAck     func(map[byte][]byte)
}

func randXID() uint32 {
	var b [4]byte
	_, _ = rand.Read(b[:])
	return binary.BigEndian.Uint32(b[:])
}

func (c *dhcpClient) request(typ uint8, xid uint32) *dhcpPacket {
	p := &dhcpPacket{Op: 1, XID: xid, CHAddr: c.mac, Flags: 0x8000}
	p.setOpt(optMsgType, []byte{typ})
	id := c.clientID
	if len(id) == 0 {
		id = append([]byte{1}, c.mac...)
	}
	p.setOpt(optClientID, id)
	if c.hostname != "" {
		p.setOpt(optHostname, []byte(c.hostname))
	}
	if c.vendor != "" {
		p.setOpt(60, []byte(c.vendor))
	}
	params := []byte{optSubnetMask, optRouter, optDNS, optDomain, optLeaseTime, optT1, optT2}
	if c.classless {
		params = append([]byte{optClassless}, params...)
	}
	if c.codes != nil {
		for _, x := range c.codes() {
			params = append(params, byte(x))
		}
	}
	p.setOpt(optParamList, params)
	return p
}

var errNak = errors.New("DHCPNAK")

// exchange sends pkt and waits for a reply of one of the wanted types with a
// matching XID. A NAK is returned as errNak.
func (c *dhcpClient) exchange(ctx context.Context, pkt *dhcpPacket, dst netip.Addr, timeout time.Duration, want ...uint8) (*dhcpPacket, error) {
	to := &net.UDPAddr{IP: dst.AsSlice(), Port: 67}
	if _, err := c.conn.WriteTo(pkt.encode(), to); err != nil {
		return nil, err
	}
	deadline := time.Now().Add(timeout)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	_ = c.conn.SetReadDeadline(deadline)
	defer c.conn.SetReadDeadline(time.Time{})
	buf := make([]byte, 1500)
	for {
		n, _, err := c.conn.ReadFrom(buf)
		if err != nil {
			return nil, err
		}
		rep, err := parseDHCP(buf[:n])
		if err != nil || rep.Op != 2 || rep.XID != pkt.XID || !bytesEqual(rep.CHAddr, c.mac) {
			continue
		}
		if rep.msgType() == dhcpNak {
			return nil, errNak
		}
		for _, t := range want {
			if rep.msgType() == t {
				return rep, nil
			}
		}
	}
}

func (c *dhcpClient) leaseFrom(ack *dhcpPacket) (*dhcpcLease, error) {
	mask := ack.Options[optSubnetMask]
	if !ack.YIAddr.IsValid() || ack.YIAddr.IsUnspecified() || len(mask) != 4 {
		return nil, errors.New("ACK without address or subnet mask")
	}
	l := &dhcpcLease{IP: netip.PrefixFrom(ack.YIAddr, maskBits(addr4(mask))), Server: ack.optAddr(optServerID),
		Router: ack.optAddr(optRouter), Obtained: c.now(), Lease: time.Hour}
	if v := ack.Options[optRouter]; len(v) >= 4 {
		l.Router = addr4(v[:4])
	}
	for v := ack.Options[optDNS]; len(v) >= 4; v = v[4:] {
		l.DNS = append(l.DNS, addr4(v[:4]))
	}
	if v := ack.Options[optLeaseTime]; len(v) == 4 {
		l.Lease = time.Duration(binary.BigEndian.Uint32(v)) * time.Second
	}
	if v := ack.Options[optDomain]; len(v) > 0 && checkDomainName(string(v)) == nil {
		l.Domain = string(v)
	}
	if v, ok := ack.Options[optClassless]; ok && c.classless {
		if rs, err := decodeClassless(v); err == nil {
			l.Routes = rs
		}
	}
	l.T1, l.T2 = l.Lease/2, l.Lease*7/8
	if v := ack.Options[optT1]; len(v) == 4 {
		l.T1 = time.Duration(binary.BigEndian.Uint32(v)) * time.Second
	}
	if v := ack.Options[optT2]; len(v) == 4 {
		l.T2 = time.Duration(binary.BigEndian.Uint32(v)) * time.Second
	}
	l.T1, l.T2 = sanitizeT1T2(l.Lease, l.T1, l.T2)
	if c.onAck != nil {
		c.onAck(ack.Options)
	}
	return l, nil
}

// acquire runs DISCOVER/OFFER/REQUEST/ACK once. prev is a hint (INIT-REBOOT style).
func (c *dhcpClient) acquire(ctx context.Context, prev netip.Addr) (*dhcpcLease, error) {
	xid := randXID()
	disc := c.request(dhcpDiscover, xid)
	if prev.IsValid() {
		x := prev.As4()
		disc.setOpt(optRequested, x[:])
	}
	offer, err := c.exchange(ctx, disc, broadcast4, 4*time.Second, dhcpOffer)
	if err != nil {
		return nil, fmt.Errorf("discover: %w", err)
	}
	req := c.request(dhcpRequest, xid)
	yi := offer.YIAddr.As4()
	req.setOpt(optRequested, yi[:])
	sid := offer.optAddr(optServerID).As4()
	req.setOpt(optServerID, sid[:])
	ack, err := c.exchange(ctx, req, broadcast4, 4*time.Second, dhcpAck)
	if err != nil {
		return nil, fmt.Errorf("request: %w", err)
	}
	return c.leaseFrom(ack)
}

var broadcast4 = netip.AddrFrom4([4]byte{255, 255, 255, 255})

// renew sends a RENEWING (unicast to the server) or REBINDING (broadcast) request.
func (c *dhcpClient) renew(ctx context.Context, l *dhcpcLease, rebind bool) (*dhcpcLease, error) {
	req := c.request(dhcpRequest, randXID())
	req.Flags = 0
	req.CIAddr = l.IP.Addr()
	dst := l.Server
	if rebind || !dst.IsValid() {
		dst = broadcast4
	}
	ack, err := c.exchange(ctx, req, dst, 4*time.Second, dhcpAck)
	if err != nil {
		return nil, err
	}
	return c.leaseFrom(ack)
}

func (w *WAN) runDHCP4(ctx context.Context) error {
	conn, err := w.open4(w.cfg.Interface)
	if err != nil {
		return fmt.Errorf("wan dhcp: %w", err)
	}
	go func() { <-ctx.Done(); conn.Close() }()
	defer conn.Close()
	mac, err := w.mac(w.cfg.Interface)
	if err != nil {
		return fmt.Errorf("wan dhcp: %w", err)
	}
	host := w.cfg.Hostname
	if host == "" {
		host, _ = os.Hostname()
	}
	c := &dhcpClient{conn: conn, mac: mac, hostname: host, now: w.now, vendor: w.cfg.VendorClass, classless: w.cfg.Classless,
		clientID: w.cfg.clientIDBytes(mac, w.mac), codes: w.codes4, onAck: w.onLease4}
	backoff := 4 * time.Second
	prev := w.previousAddr() // INIT-REBOOT after a restart: ask for the address we had
	defer func() {
		w.mu.Lock()
		l := w.lease
		w.mu.Unlock()
		if l != nil && w.release != nil && w.release() {
			w.releaseLease(c, l)
		}
	}()
	for ctx.Err() == nil {
		w.setState("selecting")
		l, err := c.acquire(ctx, prev)
		if err != nil {
			if ctx.Err() != nil {
				break
			}
			w.log.Warn("no lease", "if", w.cfg.Interface, "err", err, "retry", backoff)
			if !sleepCtx(ctx, backoff) {
				break
			}
			backoff = min(backoff*2, w.retryMax)
			continue
		}
		backoff = 4 * time.Second
		w.bind(l)
		prev = l.IP.Addr()
		w.maintain(ctx, c, l)
	}
	return nil
}

// maintain keeps a lease alive through RENEWING and REBINDING until it is
// lost (NAK or expiry) or ctx ends. On loss the address is removed.
func (w *WAN) maintain(ctx context.Context, c *dhcpClient, l *dhcpcLease) {
	for {
		now := w.now()
		t1, t2, exp := l.Obtained.Add(l.T1), l.Obtained.Add(l.T2), l.expiry()
		var wait time.Duration
		rebind := false
		switch {
		case now.Before(t1):
			wait = t1.Sub(now)
		case now.Before(t2):
			wait = max(t2.Sub(now)/2, 10*time.Second) // RFC 2131 4.4.5
			w.setState("renewing")
		case now.Before(exp):
			rebind = true
			wait = max(exp.Sub(now)/2, 10*time.Second)
			w.setState("rebinding")
		default:
			w.log.Warn("lease expired", "ip", l.IP)
			w.unbind(l)
			return
		}
		if !now.Before(t1) {
			nl, err := c.renew(ctx, l, rebind)
			switch {
			case err == nil:
				if nl.IP != l.IP {
					w.unbind(l)
				}
				l = nl
				w.bind(l)
				continue
			case errors.Is(err, errNak):
				w.log.Warn("lease refused by server", "ip", l.IP)
				w.unbind(l)
				return
			}
		}
		timer := time.NewTimer(min(wait, exp.Sub(now)))
		select {
		case <-ctx.Done():
		case <-timer.C:
		case <-w.renewNow4: // before its time
			x := *l
			x.T1 = 0
			l = &x
		}
		if timer.Stop(); ctx.Err() != nil {
			return
		}
	}
}

func sleepCtx(ctx context.Context, d time.Duration) bool {
	if d <= 0 {
		return ctx.Err() == nil
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

func (w *WAN) setState(s string) {
	w.mu.Lock()
	w.st.State = s
	w.mu.Unlock()
}

func (w *WAN) bind(l *dhcpcLease) {
	secs := uint32(l.Lease / time.Second)
	if err := w.setAddr(w.cfg.Interface, l.IP, secs, secs); err != nil {
		w.log.Warn("set address", "err", err)
	}
	routes := w.dhcpRouteSet(l)
	w.mu.Lock()
	old := w.dhcpRoutes
	w.mu.Unlock()
	var installed []netip.Prefix
	for _, r := range routes {
		w.mrib.Set(r)
		installed = append(installed, r.Prefix)
	}
	for _, p := range old {
		if !slices.Contains(installed, p) {
			w.mrib.Delete("dhcp", p)
		}
	}
	w.mu.Lock()
	w.lease = l
	w.dns4 = l.DNS
	w.dhcpRoutes = installed
	w.st.State, w.st.Address, w.st.Server = "bound", l.IP.String(), l.Server.String()
	w.st.Gateway = ""
	if l.Router.IsValid() && len(l.Routes) == 0 {
		w.st.Gateway = l.Router.String()
	}
	w.st.LeaseExpires = l.expiry().Format(time.RFC3339)
	w.st.LeaseObtained = l.Obtained.Format(time.RFC3339)
	w.st.RenewAt = l.Obtained.Add(l.T1).Format(time.RFC3339)
	w.st.RebindAt = l.Obtained.Add(l.T2).Format(time.RFC3339)
	w.st.Distance = int(w.cfg.distance())
	w.st.Domain = l.Domain
	w.st.Routes = nil
	for _, r := range l.Routes {
		w.st.Routes = append(w.st.Routes, r.Prefix.String()+" via "+r.Gateway.String())
	}
	w.mu.Unlock()
	w.publishDNS()
	if w.onLease != nil {
		w.onLease()
	}
	w.log.Info("lease bound", "if", w.cfg.Interface, "ip", l.IP, "router", l.Router, "dns", l.DNS, "lease", l.Lease)
}

func (w *WAN) unbind(l *dhcpcLease) {
	if w.onLease4 != nil {
		w.onLease4(nil)
	}
	_ = w.delAddr(w.cfg.Interface, l.IP)
	w.mu.Lock()
	old := w.dhcpRoutes
	w.lease, w.dns4, w.dhcpRoutes = nil, nil, nil
	w.st.State, w.st.Address, w.st.Gateway, w.st.LeaseExpires = "init", "", "", ""
	w.st.LeaseObtained, w.st.RenewAt, w.st.RebindAt, w.st.Routes, w.st.Domain = "", "", "", nil, ""
	w.mu.Unlock()
	if !w.noDefault.Load() {
		w.mrib.Delete("dhcp", netip.MustParsePrefix("0.0.0.0/0"))
	}
	for _, p := range old {
		w.mrib.Delete("dhcp", p)
	}
	w.publishDNS()
	if w.onLease != nil {
		w.onLease()
	}
}

// ---------------------------------------------------------------- DHCPv6 prefix delegation

const (
	dh6Solicit   = 1
	dh6Advertise = 2
	dh6Request   = 3
	dh6Renew     = 5
	dh6Rebind    = 6
	dh6Reply     = 7

	o6ClientID = 1
	o6ServerID = 2
	o6ORO      = 6
	o6Elapsed  = 8
	o6Status   = 13
	o6DNS      = 23
	o6IAPD     = 25
	o6IAPrefix = 26
)

var allDHCPServers = netip.MustParseAddr("ff02::1:2")

type dh6Opt struct {
	Code uint16
	Data []byte
}

type dh6Msg struct {
	Type uint8
	XID  uint32 // 24 bits
	Opts []dh6Opt
}

func (m *dh6Msg) get(code uint16) []byte {
	for _, o := range m.Opts {
		if o.Code == code {
			return o.Data
		}
	}
	return nil
}

func (m *dh6Msg) add(code uint16, data []byte) { m.Opts = append(m.Opts, dh6Opt{code, data}) }

func (m *dh6Msg) encode() []byte {
	b := []byte{m.Type, byte(m.XID >> 16), byte(m.XID >> 8), byte(m.XID)}
	return appendDH6Opts(b, m.Opts)
}

func appendDH6Opts(b []byte, opts []dh6Opt) []byte {
	for _, o := range opts {
		b = binary.BigEndian.AppendUint16(b, o.Code)
		b = binary.BigEndian.AppendUint16(b, uint16(len(o.Data)))
		b = append(b, o.Data...)
	}
	return b
}

func parseDH6Opts(b []byte) ([]dh6Opt, error) {
	var out []dh6Opt
	for len(b) > 0 {
		if len(b) < 4 {
			return nil, errors.New("truncated dhcpv6 option")
		}
		code, n := binary.BigEndian.Uint16(b), int(binary.BigEndian.Uint16(b[2:]))
		if len(b) < 4+n {
			return nil, errors.New("truncated dhcpv6 option")
		}
		out = append(out, dh6Opt{code, b[4 : 4+n]})
		b = b[4+n:]
	}
	return out, nil
}

func parseDH6(b []byte) (_ *dh6Msg, err error) {
	defer recoverInput("dhcpv6 message", &err)
	if len(b) < 4 {
		return nil, errors.New("short dhcpv6 message")
	}
	opts, err := parseDH6Opts(b[4:])
	if err != nil {
		return nil, err
	}
	return &dh6Msg{Type: b[0], XID: uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3]), Opts: opts}, nil
}

// iaPD is one delegated prefix with its timers.
type iaPD struct {
	IAID      uint32
	T1, T2    time.Duration
	Prefix    netip.Prefix
	Preferred time.Duration
	Valid     time.Duration
}

func encodeIAPD(iaid uint32, hint *iaPD, hintLen int) []byte {
	b := binary.BigEndian.AppendUint32(nil, iaid)
	b = binary.BigEndian.AppendUint32(b, 0)
	b = binary.BigEndian.AppendUint32(b, 0)
	var p []byte
	switch {
	case hint != nil:
		p = binary.BigEndian.AppendUint32(nil, uint32(hint.Preferred/time.Second))
		p = binary.BigEndian.AppendUint32(p, uint32(hint.Valid/time.Second))
		p = append(p, byte(hint.Prefix.Bits()))
		a := hint.Prefix.Addr().As16()
		p = append(p, a[:]...)
	case hintLen > 0:
		p = make([]byte, 25)
		p[8] = byte(hintLen)
	}
	if p != nil {
		b = appendDH6Opts(b, []dh6Opt{{o6IAPrefix, p}})
	}
	return b
}

// parseIAPD returns the first usable delegated prefix, or the server's status error.
var errDH6NoBinding = errors.New("server has no binding for the IA (NoBinding)")

func parseIAPD(data []byte) (_ *iaPD, err error) {
	defer recoverInput("dhcpv6 prefix delegation", &err)
	if len(data) < 12 {
		return nil, errors.New("short IA_PD")
	}
	ia := &iaPD{IAID: binary.BigEndian.Uint32(data),
		T1: time.Duration(binary.BigEndian.Uint32(data[4:])) * time.Second,
		T2: time.Duration(binary.BigEndian.Uint32(data[8:])) * time.Second}
	opts, err := parseDH6Opts(data[12:])
	if err != nil {
		return nil, err
	}
	for _, o := range opts {
		switch o.Code {
		case o6Status:
			if len(o.Data) >= 2 && binary.BigEndian.Uint16(o.Data) == 3 {
				return nil, errDH6NoBinding
			}
			if len(o.Data) >= 2 && binary.BigEndian.Uint16(o.Data) != 0 {
				return nil, fmt.Errorf("server status %d: %s", binary.BigEndian.Uint16(o.Data), o.Data[2:])
			}
		case o6IAPrefix:
			if len(o.Data) < 25 {
				continue
			}
			valid := time.Duration(binary.BigEndian.Uint32(o.Data[4:])) * time.Second
			p := netip.PrefixFrom(netip.AddrFrom16([16]byte(o.Data[9:25])), int(o.Data[8]))
			if valid == 0 || !p.IsValid() || p.Bits() > 64 || binary.BigEndian.Uint32(o.Data) > binary.BigEndian.Uint32(o.Data[4:]) || p.Addr().Is4In6() || !p.Addr().IsGlobalUnicast() {
				continue
			}
			ia.Prefix, ia.Valid = p.Masked(), valid
			ia.Preferred = time.Duration(binary.BigEndian.Uint32(o.Data)) * time.Second
		}
	}
	if !ia.Prefix.IsValid() {
		return nil, errors.New("no prefix delegated")
	}
	if ia.T1 == 0 {
		ia.T1 = ia.Preferred / 2
		if ia.T1 == 0 {
			ia.T1 = ia.Valid / 2
		}
	}
	if ia.T2 == 0 {
		ia.T2 = ia.Preferred * 4 / 5
		if ia.T2 == 0 {
			ia.T2 = ia.Valid * 4 / 5
		}
	}
	if ia.T1 > ia.T2 {
		return nil, errors.New("IA_PD T1 exceeds T2")
	}
	return ia, nil
}

// subPrefix carves the /64 number id out of a delegated prefix.
func subPrefix(p netip.Prefix, id uint32) (netip.Prefix, error) {
	if p.Bits() > 64 || (p.Bits() < 64 && uint64(id) >= 1<<(64-p.Bits())) || (p.Bits() == 64 && id != 0) {
		return netip.Prefix{}, fmt.Errorf("subnet id %d does not fit in %s", id, p)
	}
	a := p.Masked().Addr().As16()
	hi := binary.BigEndian.Uint64(a[:8]) | uint64(id)
	binary.BigEndian.PutUint64(a[:8], hi)
	return netip.PrefixFrom(netip.AddrFrom16(a), 64), nil
}

type dhcp6Client struct {
	rejectDNS bool
	conn      net.PacketConn
	ifname    string
	duid      []byte
	iaid      uint32
	hint      int
	start     time.Time
	codes     func() []uint16 // further options to ask for
	onReply   func(*dh6Msg)
}

func duidLL(mac net.HardwareAddr) []byte {
	return append([]byte{0, 3, 0, 1}, mac...)
}

func (c *dhcp6Client) msg(typ uint8, server []byte, ia *iaPD) *dh6Msg {
	m := &dh6Msg{Type: typ, XID: randXID() & 0xffffff}
	m.add(o6ClientID, c.duid)
	if server != nil {
		m.add(o6ServerID, server)
	}
	el := min(time.Since(c.start)/(10*time.Millisecond), 0xffff)
	m.add(o6Elapsed, binary.BigEndian.AppendUint16(nil, uint16(el)))
	var oro []byte
	if !c.rejectDNS {
		oro = binary.BigEndian.AppendUint16(nil, o6DNS)
	}
	if c.codes != nil {
		for _, o := range c.codes() {
			oro = binary.BigEndian.AppendUint16(oro, o)
		}
	}
	if len(oro) > 0 {
		m.add(o6ORO, oro)
	}
	m.add(o6IAPD, encodeIAPD(c.iaid, ia, c.hint))
	return m
}

func (c *dhcp6Client) exchange(ctx context.Context, m *dh6Msg, timeout time.Duration, want uint8) (*dh6Msg, error) {
	c.start = time.Now()
	dst := &net.UDPAddr{IP: allDHCPServers.AsSlice(), Port: 547, Zone: c.ifname}
	if _, err := c.conn.WriteTo(m.encode(), dst); err != nil {
		return nil, err
	}
	deadline := time.Now().Add(timeout)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	_ = c.conn.SetReadDeadline(deadline)
	defer c.conn.SetReadDeadline(time.Time{})
	buf := make([]byte, 1500)
	for {
		n, _, err := c.conn.ReadFrom(buf)
		if err != nil {
			return nil, err
		}
		r, err := parseDH6(buf[:n])
		if err != nil || r.XID != m.XID || r.Type != want || !bytesEqual(r.get(o6ClientID), c.duid) {
			continue
		}
		sid := r.get(o6ServerID)
		if len(sid) == 0 || m.get(o6ServerID) != nil && !bytesEqual(sid, m.get(o6ServerID)) {
			continue
		}
		if data := r.get(o6IAPD); len(data) < 12 || binary.BigEndian.Uint32(data) != c.iaid {
			continue
		}
		if c.onReply != nil && r.Type == dh6Reply && m.Type != dh6Release {
			c.onReply(r)
		}
		return r, nil
	}
}

func dnsFromDH6(r *dh6Msg) []netip.Addr {
	var out []netip.Addr
	for v := r.get(o6DNS); len(v) >= 16; v = v[16:] {
		out = append(out, netip.AddrFrom16([16]byte(v[:16])))
	}
	return out
}

func (w *WAN) setPD(state string, ia *iaPD, lans []string) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.cfg.Mode == "pppoe" {
		w.st.State = "up"
		if state == "waiting for IPv6CP" {
			w.st.State = "waiting"
		}
	}
	w.st.PDState, w.st.Delegated, w.st.PDExpires, w.st.LANPrefixes = state, "", "", lans
	if ia != nil {
		w.st.Delegated = ia.Prefix.String()
		w.st.PDExpires = w.now().Add(ia.Valid).Format(time.RFC3339)
	}
}

// applyPD numbers each configured LAN interface from the delegated prefix.
func (w *WAN) applyPD(ia *iaPD, remove bool) []string {
	// More specific connected LAN routes win. Unassigned subnets must not
	// follow the PPP default route back to the delegating router.
	ownsRoute := w.pdDiscard == ia.Prefix
	if w.cfg.Mode == "pppoe" && ia.Prefix.Bits() < 64 && ((remove && ownsRoute) || (!remove && !ownsRoute)) {
		if err := pppPDDiscard(ia.Prefix, !remove, w.mrib.name); err != nil {
			w.log.Warn("PD aggregate route", "prefix", ia.Prefix, "err", err)
		} else if remove {
			w.pdDiscard = netip.Prefix{}
		} else {
			w.pdDiscard = ia.Prefix
		}
	}
	var lans []string
	for _, l := range w.cfg.PDLAN {
		sub, err := subPrefix(ia.Prefix, l.SubnetID)
		if err != nil {
			w.log.Warn("prefix delegation", "if", l.Interface, "err", err)
			continue
		}
		addr := netip.PrefixFrom(sub.Addr().Next(), 64) // <prefix>::1/64
		if remove {
			_ = w.delAddr(l.Interface, addr)
			if w.onPD != nil {
				w.onPD(l.Interface, sub, 0, 0)
			}
			continue
		}
		if err := w.setAddr(l.Interface, addr, uint32(ia.Valid/time.Second), uint32(ia.Preferred/time.Second)); err != nil {
			w.log.Warn("lan address", "if", l.Interface, "err", err)
			continue
		}
		if w.onPD != nil {
			w.onPD(l.Interface, sub, ia.Valid, ia.Preferred)
		}
		lans = append(lans, l.Interface+" "+sub.String())
	}
	return lans
}

// Each redial creates a different kernel interface even when its name stays
// the same. Close the old socket and withdraw LAN addresses before rebinding.
func (w *WAN) runPDOverPPP(ctx context.Context) {
	for ctx.Err() == nil {
		w.setPD("waiting for IPv6CP", nil, nil)
		info, err := resolveIface6(w.cfg.Interface)
		if err != nil || !info.LL.IsValid() || ifaceMaster(w.cfg.Interface) != w.mrib.name {
			sleepCtx(ctx, time.Second)
			continue
		}
		link, cancel := context.WithCancel(ctx)
		done := make(chan struct{})
		go func() { defer close(done); w.runPDOn(link, fmt.Sprint(info.Index)) }()
	monitor:
		for sleepCtx(ctx, time.Second) {
			current, err := resolveIface6(w.cfg.Interface)
			if err != nil || current.Index != info.Index || current.LL != info.LL {
				break
			}
			select {
			case <-done:
				break monitor
			default:
			}
		}
		cancel()
		<-done
		w.mu.Lock()
		w.dns6 = nil
		w.mu.Unlock()
		w.publishDNS()
	}
}

func (w *WAN) runPD(ctx context.Context) { w.runPDOn(ctx, w.cfg.Interface) }

// A numeric scope avoids a cached name-to-index mapping on PPP redial.
func (w *WAN) runPDOn(ctx context.Context, zone string) {
	conn, err := w.open6(w.cfg.Interface)
	if err != nil {
		w.log.Warn("dhcpv6-pd disabled", "err", err)
		w.setPD("error: "+err.Error(), nil, nil)
		return
	}
	// wake a pending read when stopped, but keep the socket for the Release (DHCP area)
	stopRead := context.AfterFunc(ctx, func() { _ = conn.SetReadDeadline(time.Now()) })
	defer stopRead()
	defer conn.Close()
	device := w.cfg.Interface
	if w.cfg.pppParent != "" {
		device = w.cfg.pppParent
	}
	mac, err := w.mac(device)
	if err != nil {
		w.setPD("error: "+err.Error(), nil, nil)
		return
	}
	c := &dhcp6Client{conn: conn, ifname: zone, duid: duidLL(mac), iaid: 1, rejectDNS: w.cfg.rejectDNS, hint: w.cfg.PDLength,
		codes: w.codes6, onReply: w.onReply6}
	backoff := time.Second
	var last *iaPD // the delegation before a new Solicit
	for ctx.Err() == nil {
		w.setPD("soliciting", nil, nil)
		ia, server, dns, err := c.obtain(ctx)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			w.log.Warn("prefix delegation failed", "err", err, "retry", backoff)
			if !sleepCtx(ctx, backoff) {
				return
			}
			backoff = min(backoff*2, w.retryMax)
			continue
		}
		backoff = time.Second
		if last != nil && last.Prefix != ia.Prefix {
			w.applyPD(last, true) // renumbered: deprecate the old prefix on the LANs
		}
		w.bindPD(ia, dns)
		last = ia
		w.maintainPD(ctx, c, ia, server)
	}
}

func (w *WAN) bindPD(ia *iaPD, dns []netip.Addr) {
	lans := w.applyPD(ia, false)
	w.mu.Lock()
	if w.cfg.rejectDNS {
		dns = nil
	}
	w.dns6 = dns
	w.mu.Unlock()
	w.setPD("bound", ia, lans)
	w.publishDNS()
	w.log.Info("prefix delegated", "prefix", ia.Prefix, "valid", ia.Valid, "lans", lans)
}

func (c *dhcp6Client) obtain(ctx context.Context) (*iaPD, []byte, []netip.Addr, error) {
	adv, err := c.exchange(ctx, c.msg(dh6Solicit, nil, nil), 2*time.Second, dh6Advertise)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("solicit: %w", err)
	}
	offered, err := parseIAPD(adv.get(o6IAPD))
	if err != nil {
		return nil, nil, nil, fmt.Errorf("advertise: %w", err)
	}
	server := adv.get(o6ServerID)
	rep, err := c.exchange(ctx, c.msg(dh6Request, server, offered), 2*time.Second, dh6Reply)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("request: %w", err)
	}
	ia, err := parseIAPD(rep.get(o6IAPD))
	if err != nil {
		return nil, nil, nil, fmt.Errorf("reply: %w", err)
	}
	return ia, server, dnsFromDH6(rep), nil
}

func (w *WAN) maintainPD(ctx context.Context, c *dhcp6Client, ia *iaPD, server []byte) {
	// PPPoE: the prefix goes with the session. Ethernet: when the client is removed
	// while the router runs (w.release), the LANs must not keep numbering from it.
	defer func() {
		if ctx.Err() != nil && (w.cfg.Mode == "pppoe" || w.release != nil && w.release()) {
			if w.cfg.Mode != "pppoe" && c != nil && c.conn != nil { // DHCP area: give the prefix back (RFC 8415 18.2.7)
				if _, err := c.exchange(context.Background(), c.msg(dh6Release, server, ia), time.Second, dh6Reply); err != nil {
					w.log.Info("prefix release not confirmed", "prefix", ia.Prefix, "err", err)
				}
			}
			w.applyPD(ia, true)
		}
	}()
	got, asked := w.now(), false
	for {
		now := w.now()
		t1, t2, exp := got.Add(ia.T1), got.Add(ia.T2), got.Add(ia.Valid)
		if asked { // renew before its time
			t1 = now
		}
		if !now.Before(exp) {
			w.log.Warn("delegated prefix expired", "prefix", ia.Prefix)
			w.applyPD(ia, true)
			w.setPD("expired", nil, nil)
			return
		}
		if now.Before(t1) {
			timer := time.NewTimer(t1.Sub(now))
			select {
			case <-ctx.Done():
			case <-timer.C:
			case <-w.renewNow:
				asked = true
			}
			if timer.Stop(); ctx.Err() != nil {
				return
			}
			continue
		}
		typ, srv := uint8(dh6Renew), server
		if !now.Before(t2) {
			typ, srv = dh6Rebind, nil
		}
		rep, err := c.exchange(ctx, c.msg(typ, srv, ia), 2*time.Second, dh6Reply)
		if err == nil {
			nia, err := parseIAPD(rep.get(o6IAPD))
			if errors.Is(err, errDH6NoBinding) {
				// the server forgot the delegation (RFC 8415 18.2.10.1): ask again; the
				// caller withdraws this prefix if the new one differs
				w.log.Warn("delegated prefix unknown to the server; soliciting again", "prefix", ia.Prefix)
				return
			}
			if err == nil {
				if nia.Prefix != ia.Prefix {
					w.applyPD(ia, true)
				}
				server = rep.get(o6ServerID)
				ia, got, asked = nia, w.now(), false
				w.bindPD(ia, dnsFromDH6(rep))
				continue
			}
		}
		until := exp
		if now.Before(t2) {
			until = t2
		}
		remaining := until.Sub(w.now())
		retry := min(max(remaining/2, time.Second), time.Minute, remaining)
		if !sleepCtx(ctx, retry) {
			return
		}
	}
}
