package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"sort"
	"sync"
	"time"
)

// ============================================================================
// The DHCPv4 server: which pool answers which packet, its sockets, the lease
// database, and what show and clear commands use.
//
// Pool choice:
//   - A client on a LAN (no giaddr) is served by the pools of the interface it
//     arrived on: the interface pool, then the network pools whose network holds
//     one of the interface's addresses, in configuration order. A DISCOVER goes to
//     the pool where the client has its reservation or lease, else to the first
//     pool with a free address; other messages go to the pool holding the address
//     they name.
//   - A relayed message (giaddr set) is served by the pool whose network holds
//     the giaddr, or the link selection address of RFC 3527, in the VRF it arrived
//     in. The reply goes to the relay agent, port 67.
// ============================================================================

// dhcpLink is a pool on an interface, with the router's address in the pool's subnet.
type dhcpLink struct {
	pool *dhcpPool
	sid  netip.Addr
}

type DHCPServer struct {
	cfg    *DHCPConfig
	pools  []*dhcpPool // pools on the router's own interfaces (serverIP set)
	remote []*dhcpPool // pools reached only through relay agents
	byIf   map[string][]dhcpLink
	ifVRF  map[string]string // VRF of each served interface
	vrfs   []string          // VRFs that need a socket for relayed requests
	local  map[netip.Addr]bool
	log    *slog.Logger
	dirty  chan struct{}

	statsMu sync.Mutex
	stats   DHCPStats

	connMu  sync.Mutex
	vrfConn map[string]dhcpConn // sockets for relayed requests, by VRF

	// setMu guards cfg and the pool fields above against reconfigure, which swaps
	// them while the sockets stay open. Received packets are handled under it.
	setMu sync.RWMutex
}

// DHCPStats counts the server's messages, for "show ip dhcp server statistics".
type DHCPStats struct {
	Received  map[string]uint64 `json:"received"`
	Sent      map[string]uint64 `json:"sent"`
	Relayed   uint64            `json:"relayed_requests"`
	Dropped   uint64            `json:"dropped"`
	Malformed uint64            `json:"malformed"`
	Exhausted uint64            `json:"pool_exhausted"`
}

type DHCPLeaseStatus struct {
	Interface string `json:"interface"`
	Pool      string `json:"pool"`
	VRF       string `json:"vrf,omitempty"`
	IP        string `json:"ip"`
	MAC       string `json:"mac"`
	ClientID  string `json:"client_id,omitempty"`
	Hostname  string `json:"hostname"`
	Domain    string `json:"domain,omitempty"`
	Expires   string `json:"expires"`    // time left
	ExpiresAt string `json:"expires_at"` // RFC 3339
	State     string `json:"state"`      // active, offered, expired
	Type      string `json:"type"`       // automatic or manual (reserved)
}

// dhcpEnv is what the server needs from the rest of the configuration.
type dhcpEnv struct {
	routerDNS func(iface string) bool // hand out the router's address when a pool names no DNS server
	vrfOf     func(string) string     // the VRF of an interface
	addrs     map[string][]string     // configured addresses of every interface (network pools)
	resolve   func(name, addr string) (*ifaceInfo, error)
}

func dhcpEnvFrom(c *Config) dhcpEnv {
	e := dhcpEnv{routerDNS: func(n string) bool { return dnsServesVRF(c, n) }, vrfOf: c.interfaceVRF, addrs: map[string][]string{}, resolve: resolveIface}
	for _, ic := range c.Interfaces {
		e.addrs[ic.Name] = ic.Addresses
	}
	return e
}

// dhcpServedAddrs is the part of the interface configuration a server depends on: the
// addresses of the interfaces its pools serve.
func dhcpServedAddrs(c *Config) map[string][]string {
	out := map[string][]string{}
	if c.DHCP == nil {
		return out
	}
	for _, ic := range c.Interfaces {
		for _, p := range c.DHCP.Interfaces {
			if p.Network == "" && p.Name == ic.Name {
				out[ic.Name] = ic.Addresses
			}
			if p.Network == "" {
				continue
			}
			net, err := netip.ParsePrefix(p.Network)
			if err != nil {
				continue
			}
			for _, a := range ic.Addresses {
				if q, err := netip.ParsePrefix(a); err == nil && net.Contains(q.Addr()) {
					out[ic.Name] = ic.Addresses
				}
			}
		}
	}
	return out
}

func newDHCPServer(cfg *DHCPConfig, env dhcpEnv) (*DHCPServer, error) {
	if env.vrfOf == nil {
		env.vrfOf = func(string) string { return "" }
	}
	if env.resolve == nil {
		env.resolve = resolveIface
	}
	d := &DHCPServer{cfg: cfg, log: slog.With("svc", "dhcp"), dirty: make(chan struct{}, 1),
		byIf: map[string][]dhcpLink{}, ifVRF: map[string]string{}, local: map[netip.Addr]bool{}}
	d.stats = DHCPStats{Received: map[string]uint64{}, Sent: map[string]uint64{}}
	vrfs := map[string]bool{}
	for _, c := range cfg.Interfaces {
		if c.Network == "" {
			info, err := env.resolve(c.Name, c.Address)
			if err != nil {
				return nil, fmt.Errorf("dhcp: %w", err)
			}
			c.Name = info.Name
			c.VRF = env.vrfOf(info.Name)
			p, err := newDHCPPool(c, info.Addr, info.Prefix)
			if err != nil {
				return nil, err
			}
			if len(p.dns) == 0 && env.routerDNS != nil && env.routerDNS(info.Name) {
				p.dns = []netip.Addr{info.Addr}
			}
			d.pools = append(d.pools, p)
			d.serve(info.Name, p.vrf, dhcpLink{p, info.Addr})
			continue
		}
		network := netip.MustParsePrefix(c.Network)
		p, err := newDHCPPool(c, netip.Addr{}, network)
		if err != nil {
			return nil, err
		}
		var serving []string
		for _, name := range sortedKeys(env.addrs) {
			if env.vrfOf(name) != c.VRF {
				continue
			}
			for _, s := range env.addrs[name] {
				if a, err := netip.ParsePrefix(s); err == nil && network.Contains(a.Addr()) {
					if !p.serverIP.IsValid() {
						p.serverIP = a.Addr()
					}
					d.serve(name, c.VRF, dhcpLink{p, a.Addr()})
					serving = append(serving, name)
					break
				}
			}
		}
		if p.serverIP.IsValid() {
			if len(p.dns) == 0 && env.routerDNS != nil && len(serving) > 0 && env.routerDNS(serving[0]) {
				p.dns = []netip.Addr{p.serverIP}
			}
			d.pools = append(d.pools, p)
		} else {
			d.remote = append(d.remote, p)
		}
		vrfs[c.VRF] = true
	}
	d.vrfs = sortedKeys(vrfs)
	for _, p := range d.all() {
		for _, x := range cfg.Excluded {
			if x.VRF != p.vrf {
				continue
			}
			s, _ := netip.ParseAddr(x.Start)
			e := s
			if x.End != "" {
				e, _ = netip.ParseAddr(x.End)
			}
			p.excluded = append(p.excluded, dhcpRange{addrToU32(s), addrToU32(e)})
		}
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

func (d *DHCPServer) serve(ifname, vrf string, l dhcpLink) {
	d.byIf[ifname] = append(d.byIf[ifname], l)
	d.ifVRF[ifname] = vrf
	d.local[l.sid] = true
}

// all lists every pool.
func (d *DHCPServer) all() []*dhcpPool { return append(slices.Clone(d.pools), d.remote...) }

// poolList is all() for callers outside packet handling.
func (d *DHCPServer) poolList() []*dhcpPool {
	d.setMu.RLock()
	defer d.setMu.RUnlock()
	return d.all()
}

// dhcpSocketKeys is what decides the server's sockets: the interface pools'
// interfaces and the network pools' networks and VRFs. Another range, option or
// reservation leaves them alone, and the running server takes it in place.
func dhcpSocketKeys(c *DHCPConfig) []string {
	var out []string
	for _, p := range c.Interfaces {
		if p.Network == "" {
			out = append(out, "if|"+p.Name+"|"+p.Address)
		} else {
			out = append(out, "net|"+p.Network+"|"+p.VRF)
		}
	}
	slices.Sort(out)
	return out
}

// dhcpNoRouterDNS names the pools' interfaces in VRFs the DNS forwarder does not answer
// in (ip dns server vrf): the router is not handed out as DNS server there.
func dhcpNoRouterDNS(c *Config) []string {
	if c.DNS == nil || len(c.DNS.VRFs) == 0 {
		return nil
	}
	var out []string
	for _, n := range sortedKeys(dhcpVRFs(c)) {
		if !dnsServesVRF(c, n) {
			out = append(out, n)
		}
	}
	return out
}

// dhcpRestartReason says why the dhcp unit must restart rather than reconfigure.
func dhcpRestartReason(old, c *Config) string {
	if old.DHCP == nil || c.DHCP == nil || old.DHCP.LeasesFile != c.DHCP.LeasesFile || !slices.Equal(dhcpNoRouterDNS(old), dhcpNoRouterDNS(c)) || (old.DNS != nil) != (c.DNS != nil) ||
		!reflect.DeepEqual(dhcpServedAddrs(old), dhcpServedAddrs(c)) || !reflect.DeepEqual(dhcpVRFs(old), dhcpVRFs(c)) ||
		!slices.Equal(dhcpSocketKeys(old.DHCP), dhcpSocketKeys(c.DHCP)) {
		return "pools on other interfaces or networks, the lease file or DNS changed"
	}
	return ""
}

// reconfigure takes n's pools, with the leases this server holds, and keeps the
// sockets. Only for configurations with the same dhcpSocketKeys and lease file.
func (d *DHCPServer) reconfigure(n *DHCPServer) {
	n.adopt(d)
	d.setMu.Lock()
	d.cfg, d.pools, d.remote, d.byIf, d.ifVRF, d.local = n.cfg, n.pools, n.remote, n.byIf, n.ifVRF, n.local
	d.attach()
	d.setMu.Unlock()
	d.log.Info("pools updated in place")
	select {
	case d.dirty <- struct{}{}:
	default:
	}
}

func (d *DHCPServer) attach() {
	for _, p := range d.all() {
		p.changed = func() {
			select {
			case d.dirty <- struct{}{}:
			default:
			}
		}
	}
}

func (d *DHCPServer) count(f func(s *DHCPStats)) {
	d.statsMu.Lock()
	f(&d.stats)
	d.statsMu.Unlock()
}

// dhcpIn says where a packet arrived.
type dhcpIn struct {
	ifname string     // the served interface whose socket received it ("" for a VRF socket)
	vrf    string     // its VRF
	dst    netip.Addr // its destination address, when known
}

// process answers one packet. to is where the reply goes; relay says it goes to a relay
// agent (sent from the VRF's socket).
func (d *DHCPServer) process(req *dhcpPacket, in dhcpIn) (rep *dhcpPacket, to netip.AddrPort, relay bool) {
	if req.Op != 1 {
		return nil, to, false
	}
	typ := req.msgType()
	if typ < dhcpDiscover || typ > dhcpInform {
		d.count(func(s *DHCPStats) { s.Dropped++ })
		return nil, to, false
	}
	d.count(func(s *DHCPStats) { s.Received[dhcpTypeNames[typ]]++ })
	var links []dhcpLink
	switch {
	case req.relayed():
		if req.Hops > 16 {
			d.count(func(s *DHCPStats) { s.Dropped++ })
			return nil, to, false
		}
		link, sid := req.GIAddr, in.dst
		if ri := parseRelayInfo(req.Options[optRelayInfo]); ri != nil {
			if a := ri.addr(relaySubLinkSelection); a.IsValid() {
				link = a
			}
			if a := ri.addr(relaySubServerOverride); a.IsValid() {
				sid = a
			}
		}
		if !sid.IsValid() || sid.IsMulticast() || sid == netip.AddrFrom4([4]byte{255, 255, 255, 255}) {
			// the address the relay agent sent to: it is our address for its clients
			sid = netip.Addr{}
		}
		for _, p := range d.all() {
			if p.vrf == in.vrf && p.prefix.Contains(link) {
				s := sid
				if !s.IsValid() {
					s = p.serverIP
				}
				if s.IsValid() {
					links = append(links, dhcpLink{p, s})
				}
				break
			}
		}
		if len(links) == 0 {
			d.log.Debug("relayed request for a network without a pool", "giaddr", req.GIAddr, "vrf", in.vrf)
			d.count(func(s *DHCPStats) { s.Dropped++ })
			return nil, to, false
		}
		d.count(func(s *DHCPStats) { s.Relayed++ })
	case in.ifname != "":
		links = d.byIf[in.ifname]
	default:
		// A VRF socket also sees broadcasts from the LANs: those are served by the
		// interfaces' sockets. Only clients behind relays renew to it by unicast.
		ci := req.CIAddr
		if !in.dst.IsValid() || !d.local[in.dst] && !d.remoteDst(in.dst) || !ci.IsValid() || ci.IsUnspecified() {
			return nil, to, false
		}
		for _, p := range d.remote {
			if p.vrf == in.vrf && p.prefix.Contains(ci) {
				links = append(links, dhcpLink{p, in.dst})
			}
		}
	}
	if len(links) == 0 {
		return nil, to, false
	}
	mac, id := req.CHAddr.String(), req.clientID()
	var chosen []dhcpLink
	switch typ {
	case dhcpDiscover:
		for _, l := range links {
			l.pool.mu.Lock()
			bound := l.pool.bound(id, mac)
			l.pool.mu.Unlock()
			if bound {
				chosen = []dhcpLink{l}
				break
			}
		}
		if chosen == nil {
			chosen = links
		}
	default:
		if s := req.optAddr(optServerID); typ == dhcpRequest && s.IsValid() && !d.ours(s, links) {
			for _, l := range links { // the client chose another server
				l.pool.mu.Lock()
				l.pool.dropOffers(id, mac)
				l.pool.mu.Unlock()
			}
			return nil, to, false
		}
		a := req.optAddr(optRequested)
		if !a.IsValid() || typ == dhcpRelease || typ == dhcpInform || a.IsUnspecified() {
			a = req.CIAddr
		}
		for _, l := range links {
			if l.pool.prefix.Contains(a) {
				chosen = []dhcpLink{l}
				break
			}
		}
		if chosen == nil {
			chosen = links[:1]
		}
	}
	for _, l := range chosen {
		if rep = l.pool.handleAt(req, l.sid); rep != nil {
			if rep.msgType() == dhcpAck && typ == dhcpRequest {
				d.unbindElsewhere(links, l.pool, id, mac)
			}
			break
		}
	}
	if rep == nil {
		if typ == dhcpDiscover {
			d.exhausted(chosen)
		}
		return nil, to, false
	}
	d.count(func(s *DHCPStats) { s.Sent[dhcpTypeNames[rep.msgType()]]++ })
	if req.relayed() {
		return rep, netip.AddrPortFrom(req.GIAddr, 67), true
	}
	return rep, d.replyTo(req, rep, chosen[0].pool.prefix), false
}

// ours reports whether s is the server identifier of one of the links.
func (d *DHCPServer) ours(s netip.Addr, links []dhcpLink) bool {
	for _, l := range links {
		if l.sid == s {
			return true
		}
	}
	return d.local[s]
}

// remoteDst reports whether dst may be the server identifier of a relayed pool: any
// unicast address, as the router's own addresses are not all known here.
func (d *DHCPServer) remoteDst(dst netip.Addr) bool {
	return dst.Is4() && !dst.IsMulticast() && dst != netip.AddrFrom4([4]byte{255, 255, 255, 255}) && len(d.remote) > 0
}

// unbindElsewhere keeps one binding per client on a link: an ACK from one pool ends the
// client's bindings in the link's other pools.
func (d *DHCPServer) unbindElsewhere(links []dhcpLink, keep *dhcpPool, id, mac string) {
	for _, l := range links {
		if l.pool == keep {
			continue
		}
		l.pool.mu.Lock()
		for a, ls := range l.pool.leases {
			if ls.mine(id, mac) && !ls.Static {
				delete(l.pool.leases, a)
				l.pool.touch()
			}
		}
		l.pool.mu.Unlock()
	}
}

func (d *DHCPServer) exhausted(links []dhcpLink) {
	d.count(func(s *DHCPStats) { s.Exhausted++ })
	for _, l := range links {
		p := l.pool
		p.mu.Lock()
		quiet := p.now().Sub(p.exhausted) < time.Minute
		if !quiet {
			p.exhausted = p.now()
		}
		p.mu.Unlock()
		if !quiet {
			d.log.Warn("pool exhausted: no address to offer", "pool", p.name, "network", p.prefix)
		}
	}
}

// replyTo is where a reply to a client on a LAN goes: unicast to a client that has an
// address on the subnet (renewing, INFORM), broadcast otherwise. A ciaddr from elsewhere
// is not trusted: the router would send the reply to any address a packet names.
func (d *DHCPServer) replyTo(req, rep *dhcpPacket, subnet netip.Prefix) netip.AddrPort {
	u := replyDest(req, rep, subnet)
	a, _ := netip.AddrFromSlice(u.IP)
	return netip.AddrPortFrom(a.Unmap(), uint16(u.Port))
}

// ---------------------------------------------------------------- sockets

func (d *DHCPServer) Run(ctx context.Context) error {
	d.setMu.RLock()
	vrfs, names, file := d.vrfs, sortedKeys(d.byIf), d.cfg.LeasesFile
	d.setMu.RUnlock()
	var releases []func()
	defer func() {
		for _, r := range releases {
			r()
		}
	}()
	for _, v := range vrfs {
		v := v
		conn, release, err := shareDHCPSock(false, v, 67, func(p dhcpPkt) { d.receive(p, dhcpIn{vrf: v, dst: p.dst}) })
		if err != nil {
			return fmt.Errorf("dhcp vrf %q: %w", v, err)
		}
		d.connMu.Lock()
		if d.vrfConn == nil {
			d.vrfConn = map[string]dhcpConn{}
		}
		d.vrfConn[v] = conn
		d.connMu.Unlock()
		releases = append(releases, release)
	}
	for _, name := range names {
		name := name
		_, release, err := shareDHCPSock(false, name, 67, func(p dhcpPkt) {
			d.receive(p, dhcpIn{ifname: name, dst: p.dst}) // receive fills in the VRF
		})
		if err != nil {
			return fmt.Errorf("dhcp %s: %w", name, err)
		}
		releases = append(releases, release)
		d.setMu.RLock()
		var ranges []string
		for _, l := range d.byIf[name] {
			ranges = append(ranges, l.pool.name+" "+l.pool.prefix.String())
		}
		d.setMu.RUnlock()
		d.log.Info("serving", "if", name, "pools", ranges)
	}
	for _, p := range d.poolList() {
		if !p.serverIP.IsValid() {
			d.log.Info("serving relayed clients", "pool", p.name, "network", p.prefix, "vrf", p.vrf)
		}
	}
	for {
		select {
		case <-ctx.Done():
			if file != "" {
				_ = d.save(file)
			}
			return nil
		case <-d.dirty:
			if file != "" {
				if err := d.save(file); err != nil {
					d.log.Warn("saving leases", "err", err)
				}
			}
		}
	}
}

func (d *DHCPServer) receive(p dhcpPkt, in dhcpIn) {
	d.setMu.RLock()
	defer d.setMu.RUnlock()
	if in.ifname != "" {
		in.vrf = d.ifVRF[in.ifname]
	}
	req, err := parseDHCP(p.b)
	if err != nil {
		d.count(func(s *DHCPStats) { s.Malformed++ })
		return
	}
	if req.Op != 1 {
		return // a reply: for a relay agent
	}
	// a host without a session gets no answer; it is served when it has one (subscriber.go)
	if in.ifname != "" && !subscriberRT.gate(in.ifname, req, func() { d.receive(p, in) }) {
		return
	}
	rep, to, relay := d.process(req, in)
	if in.ifname != "" {
		switch typ := req.msgType(); {
		case typ == dhcpRequest && rep != nil && rep.msgType() == dhcpAck:
			if !subscriberRT.bound(in.ifname, req.CHAddr, rep.YIAddr, dhcpLeaseOf(rep)) {
				return
			}
		case typ == dhcpRelease:
			subscriberRT.released(in.ifname, req.CHAddr, req.CIAddr)
		case typ == dhcpDecline:
			subscriberRT.released(in.ifname, req.CHAddr, req.optAddr(optRequested))
		}
	}
	d.log.Debug("request", "if", in.ifname, "vrf", in.vrf, "type", dhcpTypeNames[req.msgType()], "mac", req.CHAddr.String(), "giaddr", req.GIAddr)
	if rep == nil {
		return
	}
	conn := p.conn
	if relay {
		d.connMu.Lock()
		if c := d.vrfConn[in.vrf]; c != nil {
			conn = c
		}
		d.connMu.Unlock()
	}
	if err := conn.send(rep.encode(), to, p.ifindex); err != nil {
		d.log.Warn("send", "if", in.ifname, "to", to, "err", err)
		return
	}
	d.log.Info("reply", "if", in.ifname, "type", dhcpTypeNames[rep.msgType()], "mac", req.CHAddr.String(), "ip", rep.YIAddr, "to", to)
}

// replyDest is where a reply goes: unicast to a client that has an address on the
// interface's subnet (renewing, INFORM), broadcast otherwise.
func replyDest(req, rep *dhcpPacket, subnet netip.Prefix) *net.UDPAddr {
	if c := req.CIAddr; c.IsValid() && !c.IsUnspecified() && subnet.Contains(c) && rep.msgType() != dhcpNak {
		return &net.UDPAddr{IP: c.AsSlice(), Port: 68}
	}
	return &net.UDPAddr{IP: net.IPv4bcast, Port: 68}
}

// ---------------------------------------------------------------- lease database

type savedLease struct {
	Interface string    `json:"interface"` // the pool's name
	IP        string    `json:"ip"`
	MAC       string    `json:"mac"`
	ClientID  string    `json:"client_id,omitempty"`
	Hostname  string    `json:"hostname,omitempty"`
	Expiry    time.Time `json:"expiry"`
}

func (d *DHCPServer) snapshot() []savedLease {
	out := []savedLease{}
	for _, p := range d.poolList() {
		p.mu.Lock()
		for _, l := range p.leases {
			if !l.Offered && l.MAC != dhcpDeclined && p.now().Before(l.Expiry) {
				out = append(out, savedLease{p.name, l.IP.String(), l.MAC, l.ClientID, l.Hostname, l.Expiry})
			}
		}
		p.mu.Unlock()
	}
	sort.Slice(out, func(i, j int) bool { return out[i].IP < out[j].IP })
	return out
}

// save writes the lease database so that a crash leaves the old or the new one: a
// temporary file, synced, renamed over the old, and the directory synced.
func (d *DHCPServer) save(path string) error {
	b, err := json.MarshalIndent(d.snapshot(), "", "  ")
	if err != nil {
		return err
	}
	return dhcpWriteFile(path, b, 0o600) // MACs and host names
}

func dhcpWriteFile(path string, b []byte, mode os.FileMode) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, "."+filepath.Base(path)+"-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, err = f.Write(b)
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Chmod(f.Name(), mode)
	}
	if err != nil {
		return err
	}
	if err := os.Rename(f.Name(), path); err != nil {
		return err
	}
	if df, err := os.Open(dir); err == nil {
		_ = df.Sync() // not supported everywhere (Windows): best effort
		df.Close()
	}
	return nil
}

func (d *DHCPServer) load(path string) (int, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return 0, err
	}
	var ls []savedLease
	if err := json.Unmarshal(b, &ls); err != nil {
		return 0, fmt.Errorf("%s: %w", path, err)
	}
	n := 0
	for _, sl := range ls {
		a, err := netip.ParseAddr(sl.IP)
		if err != nil {
			continue
		}
		for _, p := range d.all() {
			if p.name != sl.Interface || !p.prefix.Contains(a) || !p.now().Before(sl.Expiry) {
				continue
			}
			p.mu.Lock()
			_, static := p.reservation(sl.ClientID, sl.MAC)
			p.leases[a] = &dhcpLease{IP: a, MAC: sl.MAC, ClientID: sl.ClientID, Hostname: sl.Hostname, Expiry: sl.Expiry, Static: static}
			p.mu.Unlock()
			n++
		}
	}
	return n, nil
}

// ---------------------------------------------------------------- inspection

// Hosts maps client hostnames to their leased addresses (for local DNS).
func (d *DHCPServer) Hosts() map[string]netip.Addr {
	out := map[string]netip.Addr{}
	for _, l := range d.Leases() {
		if l.Hostname != "" && l.State == "active" {
			out[l.Hostname] = netip.MustParseAddr(l.IP)
		}
	}
	return out
}

// Leases lists every binding: active, offered and expired ones. The DNS service reads
// active ones with a hostname to answer for DHCP clients.
func (d *DHCPServer) Leases() []DHCPLeaseStatus {
	out := []DHCPLeaseStatus{}
	for _, p := range d.poolList() {
		p.mu.Lock()
		now := p.now()
		for _, l := range p.leases {
			if l.MAC == dhcpDeclined {
				continue
			}
			st := "active"
			if l.Offered {
				st = "offered"
			}
			if now.After(l.Expiry) {
				st = "expired"
			}
			typ := "automatic"
			if l.Static {
				typ = "manual"
			}
			exp := time.Until(l.Expiry).Round(time.Second).String()
			if p.infinite && !l.Offered {
				exp = "infinite"
			}
			out = append(out, DHCPLeaseStatus{Interface: p.ifname, Pool: p.name, VRF: p.vrf, IP: l.IP.String(), MAC: l.MAC,
				ClientID: l.ClientID, Hostname: l.Hostname, Domain: p.domain, Expires: exp,
				ExpiresAt: l.Expiry.UTC().Format(time.RFC3339), State: st, Type: typ})
		}
		p.mu.Unlock()
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := netip.MustParseAddr(out[i].IP), netip.MustParseAddr(out[j].IP)
		if out[i].VRF != out[j].VRF {
			return out[i].VRF < out[j].VRF
		}
		return a.Less(b)
	})
	return out
}

// DHCPConflict is an address a client found in use (DECLINE): it is not handed out until
// the quarantine ends.
type DHCPConflict struct {
	Pool     string `json:"pool"`
	VRF      string `json:"vrf,omitempty"`
	IP       string `json:"ip"`
	Reporter string `json:"reported_by"`
	Until    string `json:"until"`
	Method   string `json:"method"`
}

func (d *DHCPServer) Conflicts() []DHCPConflict {
	out := []DHCPConflict{}
	for _, p := range d.poolList() {
		p.mu.Lock()
		for _, l := range p.leases {
			if l.MAC == dhcpDeclined && p.now().Before(l.Expiry) {
				out = append(out, DHCPConflict{p.name, p.vrf, l.IP.String(), l.Hostname, l.Expiry.UTC().Format(time.RFC3339), "decline"})
			}
		}
		p.mu.Unlock()
	}
	sort.Slice(out, func(i, j int) bool { return out[i].IP < out[j].IP })
	return out
}

func (d *DHCPServer) Pools() []DHCPPoolStatus {
	out := []DHCPPoolStatus{}
	for _, p := range d.poolList() {
		out = append(out, p.status())
	}
	sortPools(out)
	return out
}

func (d *DHCPServer) Stats() DHCPStats {
	d.statsMu.Lock()
	defer d.statsMu.Unlock()
	s := d.stats
	s.Received, s.Sent = map[string]uint64{}, map[string]uint64{}
	for k, v := range d.stats.Received {
		s.Received[k] = v
	}
	for k, v := range d.stats.Sent {
		s.Sent[k] = v
	}
	return s
}

// Clear removes bindings ("clear ip dhcp binding"): addr "*" or one address; pool and vrf
// narrow it. With conflicts it removes quarantined addresses instead. Reservations stay:
// their clients get the same address again.
func (d *DHCPServer) Clear(addr, pool, vrf string, conflicts bool) (int, error) {
	var want netip.Addr
	if addr != "*" {
		var err error
		if want, err = netip.ParseAddr(addr); err != nil || !want.Is4() {
			return 0, fmt.Errorf("bad address %q", addr)
		}
	}
	n := 0
	for _, p := range d.poolList() {
		if pool != "" && p.name != pool || vrf != "" && p.vrf != vrf {
			continue
		}
		p.mu.Lock()
		for a, l := range p.leases {
			if (l.MAC == dhcpDeclined) != conflicts || want.IsValid() && a != want {
				continue
			}
			delete(p.leases, a)
			n++
		}
		if n > 0 {
			p.touch()
		}
		p.mu.Unlock()
	}
	return n, nil
}

// dhcpVRFs is the VRF of each interface a pool names, part of what the server depends on.
func dhcpVRFs(c *Config) map[string]string {
	out := map[string]string{}
	if c.DHCP != nil {
		for _, p := range c.DHCP.Interfaces {
			if p.Name != "" && p.Network == "" {
				out[p.Name] = c.interfaceVRF(p.Name)
			}
		}
	}
	return out
}
