package main

// What the IPsec engine tells the show commands (/api/crypto/ipsec). It never holds a
// key: suites, SPIs, identities and counters only.

import (
	"cmp"
	"encoding/binary"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"
)

type IPsecStatus struct {
	Problem   string              `json:"problem,omitempty"` // why nothing works
	Listeners []SvcListener       `json:"listeners,omitempty"`
	Tunnels   []IPsecTunnelStatus `json:"tunnels"`
	Stats     ikeStats            `json:"statistics"`
	// records of VPN clients (vpn_acct.go)
	Accounting *VPNAcctStatus `json:"accounting,omitempty"`
}

type IPsecTunnelStatus struct {
	Name    string `json:"interface"`
	Profile string `json:"profile,omitempty"`
	FVRF    string `json:"fvrf,omitempty"`
	IVRF    string `json:"ivrf,omitempty"`
	Local   string `json:"local,omitempty"`
	Remote  string `json:"remote"`
	IfID    uint32 `json:"if_id"`
	State   string `json:"state"` // UP, UP-NO-IKE, UP-IDLE, DOWN-NEGOTIATING, DOWN, ADMIN-DOWN, LISTENING
	// GRE tunnels: the tunnel's mode, further tunnels that share the profile, and the
	// peer's address in the GRE packets when it is not Remote (behind a NAT)
	Protects string   `json:"protects,omitempty"`
	Shared   []string `json:"shared_with,omitempty"`
	Host     string   `json:"gre_address,omitempty"`
	// a peer of a crypto map (ike_cmap.go)
	Map       string   `json:"crypto_map,omitempty"`
	MapIfaces []string `json:"crypto_map_interfaces,omitempty"`
	// a client of a Virtual-Template (ike_access.go)
	User     string        `json:"user,omitempty"`
	Assigned []string      `json:"assigned_addresses,omitempty"`
	Until    time.Time     `json:"session_ends,omitzero"`
	Idle     int           `json:"idle_timeout,omitempty"`       // seconds
	Session  string        `json:"accounting_session,omitempty"` // Acct-Session-Id
	Up       bool          `json:"up"`
	Since    time.Time     `json:"since,omitzero"` // up since
	Sessions int           `json:"times_up"`
	Error    string        `json:"last_error,omitempty"`
	ErrorAt  time.Time     `json:"last_error_at,omitzero"`
	MTU      int           `json:"mtu,omitempty"`
	IKE      []IKESAStatus `json:"ike_sas,omitempty"`
}

type IKESAStatus struct {
	State      string          `json:"state"`
	Initiator  bool            `json:"initiator"`
	SPILocal   string          `json:"spi_local"`
	SPIRemote  string          `json:"spi_remote"`
	Local      string          `json:"local"`
	Remote     string          `json:"remote"`
	NAT        string          `json:"nat,omitempty"`
	Suite      string          `json:"suite,omitempty"`
	RemoteID   string          `json:"remote_identity,omitempty"`
	RemoteAuth string          `json:"remote_authentication,omitempty"`
	LocalAuth  string          `json:"local_authentication,omitempty"`
	Fragments  bool            `json:"fragmentation"`
	Mobike     bool            `json:"mobike,omitempty"`
	Moves      int             `json:"moves,omitempty"` // to another address
	Testing    string          `json:"testing_address,omitempty"`
	Created    time.Time       `json:"created"`
	Rekey      time.Time       `json:"rekey_at,omitzero"`
	Expires    time.Time       `json:"expires_at,omitzero"`
	Heard      time.Time       `json:"last_heard,omitzero"`
	Children   []ChildSAStatus `json:"children,omitempty"`
}

type ChildSAStatus struct {
	SPIIn      uint32    `json:"spi_in"`
	SPIOut     uint32    `json:"spi_out,omitempty"` // 0: not used for sending
	Suite      string    `json:"suite"`
	Encap      string    `json:"encapsulation"`
	Carries    string    `json:"carries"`
	Mode       string    `json:"mode"` // tunnel, transport
	Replay     int       `json:"replay_window"`
	Created    time.Time `json:"created"`
	Rekey      time.Time `json:"rekey_at"`
	Expires    time.Time `json:"expires_at"`
	Replaced   bool      `json:"replaced,omitempty"`
	InPackets  uint64    `json:"packets_in"`
	InBytes    uint64    `json:"bytes_in"`
	OutPackets uint64    `json:"packets_out"`
	OutBytes   uint64    `json:"bytes_out"`
	// of a crypto map: the traffic selectors, and the sequence number of the entry
	LocalIdent  string `json:"local_ident,omitempty"`
	RemoteIdent string `json:"remote_ident,omitempty"`
	Entry       int    `json:"crypto_map_entry,omitempty"`
}

func (e *ikeEngine) Status() ([]IPsecTunnelStatus, ikeStats) {
	e.mu.Lock()
	defer e.mu.Unlock()
	out := []IPsecTunnelStatus{}
	peers := map[*ikeConn]int{}
	for _, c := range e.conns {
		if c.tmpl != nil {
			peers[c.tmpl]++
		}
	}
	for _, c := range e.conns {
		if c.conf.Dynamic && peers[c] > 0 && c.lastErr == "" {
			continue // its peers are listed
		}
		s := IPsecTunnelStatus{Name: c.conf.Name, FVRF: c.conf.VRF, Remote: c.conf.Remote.String(), IfID: c.conf.IfID, Sessions: c.upCount,
			Error: c.lastErr, ErrorAt: c.errAt}
		if c.local.IsValid() {
			s.Local = c.local.String()
		} else if c.localErr != "" {
			s.Error, s.ErrorAt = c.localErr, c.checked
		}
		if c.conf.GRE {
			s.Protects, s.Shared = "GRE", c.conf.Also
			if c.host.IsValid() && c.host != c.conf.Remote {
				s.Host = c.host.String()
			}
		}
		if c.conf.Dynamic {
			s.Protects, s.Remote = "multipoint GRE", "any"
		}
		if c.conf.Port != 0 {
			s.Protects = "L2TP"
		}
		if m := c.cmap; m != nil {
			s.Name, s.Protects, s.Map, s.MapIfaces = m.conf.Name, "crypto map", m.conf.Map, m.conf.Ifaces
			i := slices.IndexFunc(m.conf.Entries, func(x cmapEntryConf) bool {
				return c.tmpl != nil && x.dynamic() || slices.Contains(x.Conns, c.conf.Name)
			})
			if i >= 0 {
				s.Profile = m.conf.Entries[i].Profile
			}
		}
		if c.conf.Access != nil {
			s.Protects = "remote access"
		}
		if c.client != nil {
			s.User, s.Until, s.Idle, s.Session = c.client.User, c.client.Until, int(c.client.Idle/time.Second), c.client.acct.ID
			for _, h := range c.client.Hosts {
				s.Assigned = append(s.Assigned, h.String())
			}
		}
		ike, esp := false, false
		for _, sa := range c.sas {
			s.IKE = append(s.IKE, sa.status())
			ike = ike || sa.state == saUp
			for _, ch := range sa.children {
				if ch.hasIn && ch.hasOut {
					esp = true
				}
			}
			if sa.state == saUp && (s.Since.IsZero() || sa.created.Before(s.Since)) {
				s.Since = sa.created
			}
		}
		slices.SortFunc(s.IKE, func(a, b IKESAStatus) int { return a.Created.Compare(b.Created) })
		s.Up = esp
		switch {
		case c.conf.Disabled:
			s.State = "ADMIN-DOWN"
		case c.conf.Dynamic:
			s.State = "LISTENING"
		case esp && ike:
			s.State = "UP"
		case esp:
			s.State = "UP-NO-IKE"
		case ike:
			s.State = "UP-IDLE" // authenticated, and no ESP SA
		case len(c.sas) > 0:
			s.State = "DOWN-NEGOTIATING"
		default:
			s.State = "DOWN"
		}
		if !ike {
			s.Since = time.Time{}
		}
		out = append(out, s)
	}
	slices.SortFunc(out, func(a, b IPsecTunnelStatus) int {
		return cmp.Or(strings.Compare(a.Name, b.Name), strings.Compare(a.Remote, b.Remote), strings.Compare(a.Host, b.Host))
	})
	return out, e.stats
}

func (sa *ikeSA) status() IKESAStatus {
	s := IKESAStatus{State: saStateNames[sa.state], Initiator: sa.initiator, Local: sa.local.String(), Remote: sa.remote.String(),
		Fragments: sa.frag, Mobike: sa.mobike, Moves: sa.moves, Created: sa.created, Heard: sa.heard, RemoteID: sa.peerID.String(), RemoteAuth: sa.peerAuth}
	if sa.trying != nil {
		s.Testing = sa.trying.remote.String()
	}
	li, ri := sa.spiI, sa.spiR
	if !sa.initiator {
		li, ri = ri, li
	}
	s.SPILocal, s.SPIRemote = fmt.Sprintf("%x", li[:]), fmt.Sprintf("%x", ri[:])
	switch {
	case sa.natLocal && sa.natRemote:
		s.NAT = "both ends"
	case sa.natLocal:
		s.NAT = "this router"
	case sa.natRemote:
		s.NAT = "the peer"
	}
	if sa.suite.PRF != 0 {
		s.Suite = sa.suite.String()
	}
	if sa.state == saUp {
		s.Rekey, s.Expires, s.LocalAuth = sa.rekeyAt, sa.expireAt, sa.conn.conf.AuthLocal
	}
	for _, ch := range sa.children {
		ch.poll(sa.e.env.Now())
		x := ChildSAStatus{SPIIn: ch.spiIn, Suite: ch.suite.String(), Encap: "ESP", Replay: sa.conn.conf.Replay, Created: ch.created, Rekey: ch.rekeyAt,
			Expires: ch.expireAt, Replaced: ch.replaced, InPackets: ch.in.Packets, InBytes: ch.in.Bytes, OutPackets: ch.out.Packets, OutBytes: ch.out.Bytes}
		if ch.hasOut {
			x.SPIOut = ch.spiOut
		}
		if sa.natLocal || sa.natRemote {
			x.Encap = "ESP in UDP"
		}
		x.Mode = "tunnel"
		if ch.transport {
			x.Mode = "transport"
		}
		switch {
		case ch.flow != nil:
			x.Carries, x.Replay = ch.box.String(), ch.flow.conf().ESP.Replay
			x.LocalIdent, x.RemoteIdent, x.Entry = ch.box.side(true), ch.box.side(false), ch.flow.conf().Seq
		case sa.conn.conf.GRE:
			x.Carries = "GRE"
			if sa.conn.conf.Port != 0 {
				x.Carries = "L2TP"
			}
		case ch.v4 && ch.v6:
			x.Carries = "IPv4 and IPv6"
		case ch.v4:
			x.Carries = "IPv4"
		default:
			x.Carries = "IPv6"
		}
		s.Children = append(s.Children, x)
	}
	return s
}

// ---------------------------------------------------------------- guard routes

// ipsecGuard is a route that refuses packets for a destination that a protected tunnel
// carries. It stands right behind the router's own route for the same prefix, so it
// takes effect the moment that route goes: while the daemon is stopped or restarts, or a
// tunnel device is made anew, the packets do not follow a default route in clear.
type ipsecGuard struct {
	Table  uint32
	Prefix netip.Prefix
}

const (
	rtprotIPsecGuard = 171
	ipsecGuardTime   = 3 * time.Minute // after a start: BGP and OSPF are back by then
)

func ipsecGuardMsg(g ipsecGuard) []byte {
	family, metric := uint8(afINET), uint32(1) // the router's own routes: 0, and 1024 for IPv6
	if g.Prefix.Addr().Is6() {
		family, metric = afINET6, 1025
	}
	body := []byte{family, uint8(g.Prefix.Bits()), 0, 0, 0, rtprotIPsecGuard, rtScopeUniverse, rtnUnreachable, 0, 0, 0, 0}
	body = rtattr(body, rtaDst, g.Prefix.Addr().AsSlice())
	body = rtattr(body, rtaTable, nlU32(g.Table))
	return rtattr(body, rtaPriority, nlU32(metric))
}

// ipsecRouteVia reads a route of a RTM_NEWROUTE dump: the prefix and table of a unicast
// route, or of a guard, and the interfaces it goes through.
func ipsecRouteVia(d []byte) (g ipsecGuard, guard bool, via []int, ok bool) {
	const rtmFCloned, tableLocal = 0x200, 255
	if len(d) < 12 || d[0] != afINET && d[0] != afINET6 || binary.NativeEndian.Uint32(d[8:12])&rtmFCloned != 0 {
		return g, false, nil, false
	}
	guard = d[5] == rtprotIPsecGuard && d[7] == rtnUnreachable
	if d[7] != rtnUnicast && !guard {
		return g, false, nil, false
	}
	attrs := parseAttrs(d[12:])
	g.Table = uint32(d[4])
	if v := attrs[rtaTable]; len(v) == 4 {
		g.Table = binary.NativeEndian.Uint32(v)
	}
	addr := netip.IPv4Unspecified()
	if d[0] == afINET6 {
		addr = netip.IPv6Unspecified()
	}
	if v := attrs[rtaDst]; len(v) > 0 {
		if addr, ok = netip.AddrFromSlice(v); !ok {
			return g, false, nil, false
		}
	}
	p, err := addr.Prefix(int(d[1]))
	if err != nil || g.Table == tableLocal || addr.IsMulticast() || addr.IsLinkLocalUnicast() {
		return g, false, nil, false
	}
	g.Prefix = p
	if v := attrs[rtaOif]; len(v) == 4 {
		via = append(via, int(binary.NativeEndian.Uint32(v)))
	}
	for nh := attrs[rtaMultipath]; len(nh) >= 8; { // struct rtnexthop: len, flags, hops, ifindex
		l := int(binary.NativeEndian.Uint16(nh))
		if l < 8 || l > len(nh) {
			break
		}
		via = append(via, int(int32(binary.NativeEndian.Uint32(nh[4:]))))
		nh = nh[min((l+3)&^3, len(nh)):]
	}
	return g, guard, via, true
}
