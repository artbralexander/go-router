package main

import (
	"bytes"
	"context"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"sync"
	"time"
)

// ============================================================================
// DHCP relay agents.
//
// DHCPv4 (RFC 1542, RFC 3046): "ip helper-address [vrf NAME|global] ADDR" on an
// interface forwards its clients' broadcasts to the servers, with giaddr set to
// the interface's address and, with "ip dhcp relay information option", the
// relay agent information option (circuit ID: the interface name; remote ID:
// the router's host name). The servers answer to giaddr, port 67; the agent
// checks and removes its option and broadcasts the reply on the interface.
//
// DHCPv6 (RFC 8415 section 19): "ipv6 dhcp relay destination ADDR [IFNAME]"
// wraps each client message in a Relay-forward message with the interface's
// global address as link address and its name as interface ID, and unwraps the
// servers' Relay-reply messages towards the client.
// ============================================================================

type DHCPRelayConfig struct {
	Interfaces  []DHCPRelayIface  `json:"interfaces,omitempty"`         // ip helper-address
	Information bool              `json:"information,omitempty"`        // ip dhcp relay information option
	Policy      string            `json:"information_policy,omitempty"` // replace (default), keep, drop
	NoCheck     bool              `json:"no_check,omitempty"`           // no ip dhcp relay information check
	Interfaces6 []DHCP6RelayIface `json:"interfaces6,omitempty"`        // ipv6 dhcp relay destination
	RemoteID6   bool              `json:"remote_id6,omitempty"`         // ipv6 dhcp-relay option remote-id
}

type DHCPRelayIface struct {
	Name    string            `json:"name"`
	Servers []DHCPRelayServer `json:"servers"`
}

// DHCPRelayServer is a server to relay to: in the interface's VRF, in VRF, or in the
// default VRF (Global).
type DHCPRelayServer struct {
	Address   string `json:"address"`
	VRF       string `json:"vrf,omitempty"`
	Global    bool   `json:"global,omitempty"`
	Interface string `json:"interface,omitempty"` // DHCPv6: outgoing interface for link-local or multicast
}

type DHCP6RelayIface struct {
	Name    string            `json:"name"`
	Servers []DHCPRelayServer `json:"servers"`
}

const (
	relaySubCircuitID      = 1
	relaySubRemoteID       = 2
	relaySubLinkSelection  = 5
	relaySubServerOverride = 11

	dh6RelayForw = 12
	dh6RelayRepl = 13
	o6RelayMsg   = 9
	o6IfaceID    = 18
)

// relayInfo is a parsed option 82.
type relayInfo map[uint8][]byte

func parseRelayInfo(b []byte) relayInfo {
	if len(b) == 0 {
		return nil
	}
	ri := relayInfo{}
	for len(b) > 0 {
		if len(b) < 2 || len(b) < 2+int(b[1]) {
			return nil
		}
		ri[b[0]] = b[2 : 2+int(b[1])]
		b = b[2+int(b[1]):]
	}
	return ri
}

func (ri relayInfo) addr(sub uint8) netip.Addr {
	if v := ri[sub]; len(v) == 4 {
		return addr4(v)
	}
	return netip.Addr{}
}

func encodeRelayInfo(circuit, remote string) []byte {
	b := []byte{relaySubCircuitID, byte(len(circuit))}
	b = append(b, circuit...)
	b = append(b, relaySubRemoteID, byte(len(remote)))
	return append(b, remote...)
}

// RelayStatus is what "show ip dhcp relay" shows.
type RelayStatus struct {
	Interfaces  []RelayIfaceStatus `json:"interfaces"`
	Information bool               `json:"information"`
	Policy      string             `json:"information_policy"`
	Counters    map[string]uint64  `json:"counters"`
	PD          []RelayPDBinding   `json:"pd,omitempty"` // delegated prefixes routed by the agent
}

type RelayIfaceStatus struct {
	Interface string   `json:"interface"`
	Family    string   `json:"family"`
	Address   string   `json:"address,omitempty"`
	Servers   []string `json:"servers"`
	VRF       string   `json:"vrf,omitempty"`
}

type dhcpRelay struct {
	cfg      *DHCPRelayConfig
	remoteID string
	vrfOf    func(string) string
	log      *slog.Logger

	// replaced in tests
	addr4 func(ifname string) (netip.Addr, int, error) // primary IPv4 address and index
	addr6 func(ifname string) (netip.Addr, int, error) // first global IPv6 address and index
	// upstream source of a Relay-forward (dhcp6_relay_src.go)
	upSrc6 func(dst netip.Addr, vrf, oif string) netip.Addr

	mu       sync.Mutex
	ifConn   map[string]dhcpConn // client side, by interface
	ifConn6  map[string]dhcpConn
	upConn   map[string]dhcpConn // server side, by VRF
	upConn6  map[string]dhcpConn
	counters map[string]uint64

	// prefixes delegated through the agent and their routes (dhcp6_relay_pd.go)
	route func(vrf string, p netip.Prefix, via netip.Addr, ifname string, add bool)
	pd    map[netip.Prefix]RelayPDBinding
}

func newDHCPRelay(cfg *DHCPRelayConfig, remoteID string, vrfOf func(string) string) *dhcpRelay {
	if vrfOf == nil {
		vrfOf = func(string) string { return "" }
	}
	return &dhcpRelay{cfg: cfg, remoteID: remoteID, vrfOf: vrfOf, log: slog.With("svc", "dhcp-relay"),
		addr4: ifaceAddr4, addr6: ifaceAddr6, upSrc6: relayUpSource6,
		ifConn: map[string]dhcpConn{}, ifConn6: map[string]dhcpConn{}, upConn: map[string]dhcpConn{}, upConn6: map[string]dhcpConn{},
		counters: map[string]uint64{}, pd: map[netip.Prefix]RelayPDBinding{}}
}

func (r *dhcpRelay) count(k string) {
	r.mu.Lock()
	r.counters[k]++
	r.mu.Unlock()
}

// serverVRF is the VRF a server is reached in.
func (r *dhcpRelay) serverVRF(ifname string, s DHCPRelayServer) string {
	switch {
	case s.Global:
		return ""
	case s.VRF != "":
		return s.VRF
	}
	return r.vrfOf(ifname)
}

func (r *dhcpRelay) Run(ctx context.Context) error {
	var releases []func()
	defer func() {
		for _, f := range releases {
			f()
		}
	}()
	open := func(v6 bool, dev string, port int, h dhcpHandler) (dhcpConn, error) {
		conn, release, err := shareDHCPSock(v6, dev, port, h)
		if err != nil {
			return nil, err
		}
		releases = append(releases, release)
		return conn, nil
	}
	for _, ri := range r.cfg.Interfaces {
		name := ri.Name
		conn, err := open(false, name, 67, func(p dhcpPkt) { r.fromClient4(name, p) })
		if err != nil {
			return fmt.Errorf("dhcp relay %s: %w", name, err)
		}
		r.mu.Lock()
		r.ifConn[name] = conn
		r.mu.Unlock()
		for _, s := range ri.Servers {
			v := r.serverVRF(name, s)
			r.mu.Lock()
			have := r.upConn[v] != nil
			r.mu.Unlock()
			if have {
				continue
			}
			c, err := open(false, v, 67, func(p dhcpPkt) { r.fromServer4(p) })
			if err != nil {
				return fmt.Errorf("dhcp relay vrf %q: %w", v, err)
			}
			r.mu.Lock()
			r.upConn[v] = c
			r.mu.Unlock()
		}
		r.log.Info("relaying", "if", name, "servers", ri.Servers)
	}
	for _, ri := range r.cfg.Interfaces6 {
		name := ri.Name
		conn, err := open(true, name, 547, func(p dhcpPkt) { r.fromClient6(name, p) })
		if err != nil {
			return fmt.Errorf("dhcpv6 relay %s: %w", name, err)
		}
		r.mu.Lock()
		r.ifConn6[name] = conn
		r.mu.Unlock()
		for _, s := range ri.Servers {
			v := r.serverVRF(name, s)
			r.mu.Lock()
			have := r.upConn6[v] != nil
			r.mu.Unlock()
			if have {
				continue
			}
			c, err := open(true, v, 547, func(p dhcpPkt) { r.fromServer6(p) })
			if err != nil {
				return fmt.Errorf("dhcpv6 relay vrf %q: %w", v, err)
			}
			r.mu.Lock()
			r.upConn6[v] = c
			r.mu.Unlock()
		}
		r.log.Info("relaying DHCPv6", "if", name, "servers", ri.Servers)
	}
	defer r.dropAllPD()
	r.expirePDLoop(ctx)
	return nil
}

// ---------------------------------------------------------------- DHCPv4

func (r *dhcpRelay) iface4(name string) *DHCPRelayIface {
	for i := range r.cfg.Interfaces {
		if r.cfg.Interfaces[i].Name == name {
			return &r.cfg.Interfaces[i]
		}
	}
	return nil
}

func (r *dhcpRelay) fromClient4(ifname string, p dhcpPkt) {
	req, err := parseDHCP(p.b)
	if err != nil {
		r.count("malformed")
		return
	}
	if req.Op == 2 {
		r.fromServer4(p) // a server on the client side
		return
	}
	// a host without a session gets no answer; it is served when it has one (subscriber.go)
	if !subscriberRT.gate(ifname, req, func() { r.fromClient4(ifname, p) }) {
		return
	}
	switch req.msgType() {
	case dhcpRelease:
		defer subscriberRT.released(ifname, req.CHAddr, req.CIAddr)
	case dhcpDecline:
		defer subscriberRT.released(ifname, req.CHAddr, req.optAddr(optRequested))
	}
	out, err := r.forward4(ifname, req)
	if err != nil {
		r.log.Debug("not relayed", "if", ifname, "mac", req.CHAddr.String(), "err", err)
		r.count("dropped")
		return
	}
	ri := r.iface4(ifname)
	b := out.encode()
	for _, s := range ri.Servers {
		v := r.serverVRF(ifname, s)
		r.mu.Lock()
		conn := r.upConn[v]
		r.mu.Unlock()
		if conn == nil {
			continue
		}
		if err := conn.send(b, netip.AddrPortFrom(netip.MustParseAddr(s.Address), 67), 0); err != nil {
			r.log.Warn("relay to server", "server", s.Address, "vrf", v, "err", err)
			continue
		}
		r.count("to-server")
	}
}

// forward4 prepares a client's message for the servers.
func (r *dhcpRelay) forward4(ifname string, req *dhcpPacket) (*dhcpPacket, error) {
	if req.Hops >= 16 {
		return nil, fmt.Errorf("hop count %d", req.Hops)
	}
	req.Hops++
	if req.relayed() {
		return req, nil // from a relay agent further down: pass it on
	}
	gi, _, err := r.addr4(ifname)
	if err != nil {
		return nil, err
	}
	req.GIAddr = gi
	if !r.cfg.Information {
		return req, nil
	}
	if _, has := req.Options[optRelayInfo]; has {
		switch r.cfg.Policy {
		case "drop":
			return nil, fmt.Errorf("relay agent information from the client")
		case "keep":
			return req, nil
		}
	}
	req.delOpt(optRelayInfo)
	req.setOpt(optRelayInfo, encodeRelayInfo(ifname, r.remoteID))
	return req, nil
}

func (r *dhcpRelay) fromServer4(p dhcpPkt) {
	rep, err := parseDHCP(p.b)
	if err != nil || rep.Op != 2 {
		return
	}
	ifname, out, err := r.reply4(rep)
	if err != nil {
		r.log.Debug("reply not relayed", "giaddr", rep.GIAddr, "err", err)
		r.count("dropped")
		return
	}
	if out.msgType() == dhcpAck && out.YIAddr.IsValid() && !out.YIAddr.IsUnspecified() && !subscriberRT.bound(ifname, out.CHAddr, out.YIAddr, dhcpLeaseOf(out)) {
		return
	}
	r.mu.Lock()
	conn := r.ifConn[ifname]
	r.mu.Unlock()
	if conn == nil {
		return
	}
	to := netip.AddrPortFrom(netip.AddrFrom4([4]byte{255, 255, 255, 255}), 68)
	if c := out.CIAddr; c.IsValid() && !c.IsUnspecified() && out.Flags&0x8000 == 0 {
		to = netip.AddrPortFrom(c, 68)
	}
	if err := conn.send(out.encode(), to, 0); err != nil {
		r.log.Warn("relay to client", "if", ifname, "err", err)
		return
	}
	r.count("to-client")
}

// reply4 finds the interface a server's reply is for and prepares it for the client.
func (r *dhcpRelay) reply4(rep *dhcpPacket) (string, *dhcpPacket, error) {
	for _, ri := range r.cfg.Interfaces {
		gi, _, err := r.addr4(ri.Name)
		if err != nil || gi != rep.GIAddr {
			continue
		}
		if r.cfg.Information && r.cfg.Policy != "keep" {
			mine := encodeRelayInfo(ri.Name, r.remoteID)
			got, has := rep.Options[optRelayInfo]
			if !r.cfg.NoCheck && (!has || !bytes.Equal(got, mine)) {
				return "", nil, fmt.Errorf("relay agent information missing or changed")
			}
			rep.delOpt(optRelayInfo)
		}
		return ri.Name, rep, nil
	}
	return "", nil, fmt.Errorf("giaddr %s is not a relay interface", rep.GIAddr)
}

// ---------------------------------------------------------------- DHCPv6

func (r *dhcpRelay) iface6(name string) *DHCP6RelayIface {
	for i := range r.cfg.Interfaces6 {
		if r.cfg.Interfaces6[i].Name == name {
			return &r.cfg.Interfaces6[i]
		}
	}
	return nil
}

var allDHCPRelayServers = netip.MustParseAddr("ff05::1:3")

func (r *dhcpRelay) fromClient6(ifname string, p dhcpPkt) {
	if len(p.b) < 4 || p.b[0] == dh6RelayRepl || p.b[0] == dh6Advertise || p.b[0] == dh6Reply {
		if len(p.b) > 0 && p.b[0] == dh6RelayRepl {
			r.fromServer6(p)
		}
		return
	}
	if p.src.Port() != 546 && p.b[0] != dh6RelayForw {
		return
	}
	if p.b[0] == dh6Release || p.b[0] == dh6Decline {
		r.releasedPD(p.b, p.src.Addr())
	}
	fwd, err := r.forward6(ifname, p.b, p.src.Addr())
	if err != nil {
		r.log.Debug("not relayed", "if", ifname, "err", err)
		r.count("dropped6")
		return
	}
	for _, s := range r.iface6(ifname).Servers {
		v := r.serverVRF(ifname, s)
		r.mu.Lock()
		conn := r.upConn6[v]
		r.mu.Unlock()
		if conn == nil {
			continue
		}
		dst := netip.MustParseAddr(s.Address)
		idx := 0
		if s.Interface != "" {
			if ifc, err := net.InterfaceByName(s.Interface); err == nil {
				idx = ifc.Index
			}
		}
		if err := r.sendUp6(conn, fwd, netip.AddrPortFrom(dst, 547), idx, v, s.Interface); err != nil {
			r.log.Warn("relay to DHCPv6 server", "server", dst, "err", err)
			continue
		}
		r.count("to-server6")
	}
}

// forward6 wraps a message from a client (or a relay agent further down) in a
// Relay-forward message.
func (r *dhcpRelay) forward6(ifname string, msg []byte, peer netip.Addr) ([]byte, error) {
	hops := byte(0)
	if msg[0] == dh6RelayForw {
		if len(msg) < 34 {
			return nil, fmt.Errorf("short relay-forward")
		}
		if msg[1] >= dh6HopLimit { // HOP_COUNT_LIMIT, RFC 8415 section 7.6
			r.count("hop-limit6")
			return nil, fmt.Errorf("hop count %d", msg[1])
		}
		hops = msg[1] + 1
	} else if _, err := parseDH6(msg); err != nil {
		return nil, err
	}
	link := netip.IPv6Unspecified()
	if hops == 0 {
		if a, _, err := r.addr6(ifname); err == nil {
			link = a
		}
	}
	b := []byte{dh6RelayForw, hops}
	l, pa := link.As16(), peer.As16()
	b = append(b, l[:]...)
	b = append(b, pa[:]...)
	opts := []dh6Opt{{o6IfaceID, []byte(ifname)}}
	if r.cfg.RemoteID6 && r.remoteID != "" {
		opts = append(opts, dh6Opt{o6RemoteID, encodeDH6RemoteID(0, r.remoteID)})
	}
	return appendDH6Opts(b, append(opts, dh6Opt{o6RelayMsg, msg})), nil
}

func (r *dhcpRelay) fromServer6(p dhcpPkt) {
	if len(p.b) == 0 || p.b[0] != dh6RelayRepl {
		return // for the DHCPv6 server sharing the socket
	}
	ifname, peer, inner, err := r.reply6(p.b)
	if err != nil {
		r.log.Debug("DHCPv6 reply not relayed", "err", err)
		r.count("dropped6")
		return
	}
	r.mu.Lock()
	conn := r.ifConn6[ifname]
	r.mu.Unlock()
	if conn == nil {
		return
	}
	_, idx, err := r.addr6(ifname)
	if err != nil {
		if ifc, e := net.InterfaceByName(ifname); e == nil {
			idx = ifc.Index
		}
	}
	port := uint16(546)
	if inner[0] == dh6RelayRepl {
		port = 547
	}
	if err := conn.send(inner, netip.AddrPortFrom(peer, port), idx); err != nil {
		r.log.Warn("relay to DHCPv6 client", "if", ifname, "err", err)
		return
	}
	r.count("to-client6")
	r.learnPD(ifname, peer, inner, time.Now())
}

// reply6 unwraps a Relay-reply: the interface, the peer and the message for it.
func (r *dhcpRelay) reply6(b []byte) (string, netip.Addr, []byte, error) {
	if len(b) < 34 || b[0] != dh6RelayRepl {
		return "", netip.Addr{}, nil, fmt.Errorf("not a relay-reply")
	}
	opts, err := parseDH6Opts(b[34:])
	if err != nil {
		return "", netip.Addr{}, nil, err
	}
	link := netip.AddrFrom16([16]byte(b[2:18]))
	peer := netip.AddrFrom16([16]byte(b[18:34]))
	var ifname string
	var inner []byte
	for _, o := range opts {
		switch o.Code {
		case o6IfaceID:
			ifname = string(o.Data)
		case o6RelayMsg:
			inner = o.Data
		}
	}
	if len(inner) < 4 {
		return "", netip.Addr{}, nil, fmt.Errorf("no relay message")
	}
	if ifname == "" { // a server that does not echo the interface ID: by link address
		for _, ri := range r.cfg.Interfaces6 {
			if a, _, err := r.addr6(ri.Name); err == nil && a == link {
				ifname = ri.Name
			}
		}
	}
	if r.iface6(ifname) == nil {
		return "", netip.Addr{}, nil, fmt.Errorf("interface ID %q is not a relay interface", ifname)
	}
	return ifname, peer, inner, nil
}

// ---------------------------------------------------------------- status

func (r *dhcpRelay) Status() RelayStatus {
	s := RelayStatus{Information: r.cfg.Information, Policy: r.cfg.Policy, Counters: map[string]uint64{}}
	if s.Policy == "" {
		s.Policy = "replace"
	}
	for _, ri := range r.cfg.Interfaces {
		st := RelayIfaceStatus{Interface: ri.Name, Family: "ipv4", VRF: r.vrfOf(ri.Name)}
		if a, _, err := r.addr4(ri.Name); err == nil {
			st.Address = a.String()
		}
		for _, sv := range ri.Servers {
			st.Servers = append(st.Servers, relayServerLabel(sv, r.serverVRF(ri.Name, sv)))
		}
		s.Interfaces = append(s.Interfaces, st)
	}
	for _, ri := range r.cfg.Interfaces6 {
		st := RelayIfaceStatus{Interface: ri.Name, Family: "ipv6", VRF: r.vrfOf(ri.Name)}
		if a, _, err := r.addr6(ri.Name); err == nil {
			st.Address = a.String()
		}
		for _, sv := range ri.Servers {
			st.Servers = append(st.Servers, relayServerLabel(sv, r.serverVRF(ri.Name, sv)))
		}
		s.Interfaces = append(s.Interfaces, st)
	}
	r.mu.Lock()
	for k, v := range r.counters {
		s.Counters[k] = v
	}
	r.mu.Unlock()
	s.PD = r.pdBindings()
	return s
}

func relayServerLabel(s DHCPRelayServer, vrf string) string {
	l := s.Address
	if s.Interface != "" {
		l += "%" + s.Interface
	}
	if vrf != "" {
		l += " (vrf " + vrf + ")"
	}
	return l
}

// ifaceAddr4 is an interface's primary IPv4 address.
func ifaceAddr4(name string) (netip.Addr, int, error) {
	info, err := resolveIface(name, "")
	if err != nil {
		return netip.Addr{}, 0, err
	}
	return info.Addr, info.Index, nil
}

// ifaceAddr6 is an interface's first global IPv6 address.
func ifaceAddr6(name string) (netip.Addr, int, error) {
	info, err := pendingIface6(name)
	if err != nil {
		return netip.Addr{}, 0, err
	}
	for _, p := range info.Addr6 {
		if p.Addr().IsGlobalUnicast() {
			return p.Addr(), info.Index, nil
		}
	}
	return netip.Addr{}, info.Index, fmt.Errorf("%s has no global IPv6 address", name)
}

// dhcpRelaySpec is what the relay unit depends on.
func dhcpRelaySpec(c *Config) any {
	r := c.DHCPRelay
	if r == nil || len(r.Interfaces)+len(r.Interfaces6) == 0 {
		return nil
	}
	vrfs := map[string]string{}
	for _, i := range r.Interfaces {
		vrfs[i.Name] = c.interfaceVRF(i.Name)
	}
	for _, i := range r.Interfaces6 {
		vrfs[i.Name] = c.interfaceVRF(i.Name)
	}
	return struct {
		R    *DHCPRelayConfig
		ID   string
		VRFs map[string]string
	}{r, dhcpRemoteID(c), vrfs}
}

// dhcpRemoteID is the remote ID the relay agent inserts: the host name, else the
// router ID.
func dhcpRemoteID(c *Config) string {
	if c.Hostname != "" {
		return c.Hostname
	}
	return c.RouterID
}
