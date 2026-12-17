package main

// VPP binary API codec: the socket transport's framing and the messages the
// VPP dataplane uses, encoded by hand from VPP's .api.json definitions (VPP
// 26.10). Every integer is big-endian; a request starts with the message ID,
// the client index and a context, a reply with the message ID, the context and
// usually a return value. Message IDs are not fixed: the client looks them up
// by "name_crc" in the table VPP sends when the socket client connects, so a
// VPP whose message layout changed (a different CRC) is refused rather than
// misread. See vppapi.go for the client and docs/vpp.md for the design.

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strings"
)

// The messages, by name and CRC.
const (
	vppMsgSockclntCreate      = "sockclnt_create_455fb9c4"
	vppMsgSockclntCreateReply = "sockclnt_create_reply_35166268"
	vppMsgSockclntDelete      = "sockclnt_delete_8ac76db6"
	vppMsgSockclntDeleteReply = "sockclnt_delete_reply_8f38b1ee"
	vppMsgControlPing         = "control_ping_51077d14"
	vppMsgControlPingReply    = "control_ping_reply_f6b0b8ca"
	vppMsgSetFlags            = "sw_interface_set_flags_f5aec1b8"
	vppMsgSetFlagsReply       = "sw_interface_set_flags_reply_e8d4e804"
	vppMsgAddDelAddress       = "sw_interface_add_del_address_5463d73b"
	vppMsgAddDelAddressReply  = "sw_interface_add_del_address_reply_e8d4e804"
	vppMsgSetTable            = "sw_interface_set_table_df42a577"
	vppMsgSetTableReply       = "sw_interface_set_table_reply_e8d4e804"
	vppMsgSetMTU              = "sw_interface_set_mtu_5cbe85e5"
	vppMsgSetMTUReply         = "sw_interface_set_mtu_reply_e8d4e804"
	vppMsgIP6Enable           = "sw_interface_ip6_enable_disable_ae6cfcfb"
	vppMsgIP6EnableReply      = "sw_interface_ip6_enable_disable_reply_e8d4e804"
	vppMsgIPTableAddDel       = "ip_table_add_del_0ffdaec0"
	vppMsgIPTableAddDelReply  = "ip_table_add_del_reply_e8d4e804"
	vppMsgIPRouteAddDel       = "ip_route_add_del_b8ecfe0d"
	vppMsgIPRouteAddDelReply  = "ip_route_add_del_reply_1992deab"
	vppMsgIPRouteDump         = "ip_route_dump_b9d2e09e"
	vppMsgIPRouteDetails      = "ip_route_details_bda8f315"
	vppMsgMPLSTableAddDel     = "mpls_table_add_del_57817512"
	vppMsgMPLSTableReply      = "mpls_table_add_del_reply_e8d4e804"
	vppMsgMPLSRouteAddDel     = "mpls_route_add_del_8e1d1e07"
	vppMsgMPLSRouteReply      = "mpls_route_add_del_reply_1992deab"
	vppMsgMPLSRouteDump       = "mpls_route_dump_935fdefa"
	vppMsgMPLSRouteDetails    = "mpls_route_details_9b5043dc"
	vppMsgMPLSEnable          = "sw_interface_set_mpls_enable_ae6cfcfb"
	vppMsgMPLSEnableReply     = "sw_interface_set_mpls_enable_reply_e8d4e804"
	vppMsgIPMrouteAddDel      = "ip_mroute_add_del_0dd7e790"
	vppMsgIPMrouteReply       = "ip_mroute_add_del_reply_1992deab"
	vppMsgL2Xconnect          = "sw_interface_set_l2_xconnect_4fa28a85"
	vppMsgL2XconnectReply     = "sw_interface_set_l2_xconnect_reply_e8d4e804"
	vppMsgNeighbor            = "ip_neighbor_add_del_0607c257"
	vppMsgNeighborReply       = "ip_neighbor_add_del_reply_1992deab"
	vppMsgSetPunt             = "set_punt_47d0e347"
	vppMsgSetPuntReply        = "set_punt_reply_e8d4e804"
	vppMsgRAConfig            = "sw_interface_ip6nd_ra_config_3eb00b1c"
	vppMsgRAConfigReply       = "sw_interface_ip6nd_ra_config_reply_e8d4e804"
	vppMsgLCPEthertype        = "lcp_ethertype_enable_f893dae1"
	vppMsgLCPEthertypeReply   = "lcp_ethertype_enable_reply_e8d4e804"
	vppMsgLCPPairGet          = "lcp_itf_pair_get_f75ba505"
	vppMsgLCPPairGetReply     = "lcp_itf_pair_get_reply_53b48f5d"
	vppMsgLCPPairDetails      = "lcp_itf_pair_details_8b5481af"

	// tunnels and sessions, from plugins loaded only when the configuration
	// needs them (vppOptionalMessages)
	vppMsgLCPPairAddDel     = "lcp_itf_pair_add_del_v2_40482b80"
	vppMsgLCPPairAddDelRply = "lcp_itf_pair_add_del_v2_reply_39452f52"
	vppMsgGREAddDel         = "gre_tunnel_add_del_v2_7d9576de"
	vppMsgGREAddDelReply    = "gre_tunnel_add_del_v2_reply_5383d31f"
	vppMsgWGCreate          = "wireguard_interface_create_a530137e"
	vppMsgWGCreateReply     = "wireguard_interface_create_reply_5383d31f"
	vppMsgWGDelete          = "wireguard_interface_delete_f9e6675e"
	vppMsgWGDeleteReply     = "wireguard_interface_delete_reply_e8d4e804"
	vppMsgWGPeerAdd         = "wireguard_peer_add_v2_4a07ba90"
	vppMsgWGPeerAddReply    = "wireguard_peer_add_v2_reply_084a0cd3"
	vppMsgWGPeerRemove      = "wireguard_peer_remove_3b74607a"
	vppMsgWGPeerRemoveReply = "wireguard_peer_remove_reply_e8d4e804"
	vppMsgWGPeersDump       = "wireguard_peers_v2_dump_3b74607a"
	vppMsgWGPeersDetails    = "wireguard_peers_v2_details_f5b86f42"
	vppMsgPPPoESession      = "pppoe_add_del_session_f6fd759e"
	vppMsgPPPoESessionReply = "pppoe_add_del_session_reply_5383d31f"
	vppMsgPPPoECP           = "pppoe_add_del_cp_eacd9aaa"
	vppMsgPPPoECPReply      = "pppoe_add_del_cp_reply_e8d4e804"
)

// vppOptionalMessages belong to the gre, wireguard and pppoe plugins, which
// VPP loads only when the configuration has a tunnel or a session for them: a
// VPP without them is not refused, and an operation that needs one fails.
var vppOptionalMessages = []string{
	vppMsgLCPPairAddDel, vppMsgLCPPairAddDelRply, vppMsgGREAddDel, vppMsgGREAddDelReply,
	vppMsgWGCreate, vppMsgWGCreateReply, vppMsgWGDelete, vppMsgWGDeleteReply,
	vppMsgWGPeerAdd, vppMsgWGPeerAddReply, vppMsgWGPeerRemove, vppMsgWGPeerRemoveReply,
	vppMsgWGPeersDump, vppMsgWGPeersDetails, vppMsgPPPoESession, vppMsgPPPoESessionReply,
	vppMsgPPPoECP, vppMsgPPPoECPReply,
}

// vppSockclntCreateID is the one message ID a client must know before it has
// the table: VPP registers its socket client messages first.
const vppSockclntCreateID = 15

// vppMessages are the messages the client needs; a VPP without one is refused.
var vppMessages = []string{
	vppMsgSockclntDelete, vppMsgSockclntDeleteReply, vppMsgControlPing, vppMsgControlPingReply,
	vppMsgSetFlags, vppMsgSetFlagsReply, vppMsgAddDelAddress, vppMsgAddDelAddressReply,
	vppMsgSetTable, vppMsgSetTableReply, vppMsgSetMTU, vppMsgSetMTUReply, vppMsgIP6Enable, vppMsgIP6EnableReply,
	vppMsgIPTableAddDel, vppMsgIPTableAddDelReply, vppMsgIPRouteAddDel, vppMsgIPRouteAddDelReply,
	vppMsgIPRouteDump, vppMsgIPRouteDetails, vppMsgMPLSTableAddDel, vppMsgMPLSTableReply,
	vppMsgMPLSRouteAddDel, vppMsgMPLSRouteReply, vppMsgMPLSRouteDump, vppMsgMPLSRouteDetails,
	vppMsgMPLSEnable, vppMsgMPLSEnableReply, vppMsgIPMrouteAddDel, vppMsgIPMrouteReply,
	vppMsgL2Xconnect, vppMsgL2XconnectReply, vppMsgNeighbor, vppMsgNeighborReply, vppMsgSetPunt, vppMsgSetPuntReply,
	vppMsgRAConfig, vppMsgRAConfigReply, vppMsgLCPEthertype, vppMsgLCPEthertypeReply, vppMsgLCPPairGet, vppMsgLCPPairGetReply, vppMsgLCPPairDetails,
}

// ---------------------------------------------------------------- framing

// A frame is a 16-byte header (8 bytes unused, the length big-endian, 4
// unused) and the message.
const vppFrameHeader = 16

func vppWriteFrame(w io.Writer, msg []byte) error {
	b := make([]byte, vppFrameHeader+len(msg))
	binary.BigEndian.PutUint32(b[8:12], uint32(len(msg)))
	copy(b[vppFrameHeader:], msg)
	_, err := w.Write(b)
	return err
}

const vppMaxFrame = 64 << 20

func vppReadFrame(r io.Reader) ([]byte, error) {
	var h [vppFrameHeader]byte
	if _, err := io.ReadFull(r, h[:]); err != nil {
		return nil, err
	}
	n := binary.BigEndian.Uint32(h[8:12])
	if n < 2 || n > vppMaxFrame {
		return nil, fmt.Errorf("vpp api: frame of %d bytes", n)
	}
	b := make([]byte, n)
	if _, err := io.ReadFull(r, b); err != nil {
		return nil, err
	}
	return b, nil
}

// ---------------------------------------------------------------- encoding

type vppEnc struct{ b []byte }

func (e *vppEnc) u8(v uint8)   { e.b = append(e.b, v) }
func (e *vppEnc) u16(v uint16) { e.b = binary.BigEndian.AppendUint16(e.b, v) }
func (e *vppEnc) u32(v uint32) { e.b = binary.BigEndian.AppendUint32(e.b, v) }
func (e *vppEnc) bool(v bool) {
	if v {
		e.u8(1)
	} else {
		e.u8(0)
	}
}

// str is a fixed-size string field: n bytes, NUL padded.
func (e *vppEnc) str(s string, n int) {
	b := make([]byte, n)
	copy(b[:n-1], s)
	e.b = append(e.b, b...)
}

// request starts a request: message ID, client index, context.
func vppRequest(id uint16, client, ctx uint32) *vppEnc {
	e := &vppEnc{b: make([]byte, 0, 64)}
	e.u16(id)
	e.u32(client)
	e.u32(ctx)
	return e
}

// addressUnion: 16 bytes, IPv4 in the first four.
func (e *vppEnc) addrUnion(a netip.Addr) {
	var u [16]byte
	switch {
	case a.Is4():
		v := a.As4()
		copy(u[:], v[:])
	case a.Is6():
		u = a.As16()
	}
	e.b = append(e.b, u[:]...)
}

// prefix: address family (u8), the union, the length.
func (e *vppEnc) prefix(p netip.Prefix) {
	if p.Addr().Is6() {
		e.u8(1)
	} else {
		e.u8(0)
	}
	e.addrUnion(p.Addr())
	e.u8(uint8(p.Bits()))
}

// Path types and next-hop protocols (fib_types.api).
const (
	vppPathNormal = 0
	vppPathLocal  = 1
	vppPathDrop   = 2

	vppNHIP4  = 0
	vppNHIP6  = 1
	vppNHMPLS = 2

	vppNoIf    = 0xffffffff
	vppMaxLbls = 16
	vppPathLen = 167 // the size of vl_api_fib_path_t
)

// vppPath is one fib_path.
type vppPath struct {
	SwIfIndex uint32 // vppNoIf: resolve the next hop recursively
	TableID   uint32 // for a recursive next hop, or the table to look up in
	Weight    uint8
	Type      uint32
	Proto     uint32
	NextHop   netip.Addr
	Labels    []uint32
}

func (e *vppEnc) path(p vppPath) {
	start := len(e.b)
	e.u32(p.SwIfIndex)
	e.u32(p.TableID)
	e.u32(0) // rpf_id
	w := p.Weight
	if w == 0 {
		w = 1
	}
	e.u8(w)
	e.u8(0) // preference
	e.u32(p.Type)
	e.u32(0) // flags
	e.u32(p.Proto)
	e.addrUnion(p.NextHop)
	e.u32(0) // via_label
	e.u32(0) // obj_id
	e.u32(0) // classify_table_index
	e.u8(uint8(len(p.Labels)))
	for i := 0; i < vppMaxLbls; i++ {
		var l uint32
		if i < len(p.Labels) {
			l = p.Labels[i]
		}
		e.u8(0) // is_uniform: pipe model, as the kernel's default
		e.u32(l)
		e.u8(0) // ttl: VPP's default
		e.u8(0) // exp
	}
	if len(e.b)-start != vppPathLen {
		panic("vpp fib_path size")
	}
}

// ---------------------------------------------------------------- decoding

type vppDec struct {
	b   []byte
	err error
}

func (d *vppDec) take(n int) []byte {
	if d.err != nil || len(d.b) < n {
		d.err = errors.New("vpp api: short message")
		return make([]byte, n)
	}
	v := d.b[:n]
	d.b = d.b[n:]
	return v
}
func (d *vppDec) u8() uint8   { return d.take(1)[0] }
func (d *vppDec) u16() uint16 { return binary.BigEndian.Uint16(d.take(2)) }
func (d *vppDec) u32() uint32 { return binary.BigEndian.Uint32(d.take(4)) }
func (d *vppDec) i32() int32  { return int32(d.u32()) }
func (d *vppDec) str(n int) string {
	b := d.take(n)
	if i := strings.IndexByte(string(b), 0); i >= 0 {
		b = b[:i]
	}
	return string(b)
}

func (d *vppDec) addrUnion(v6 bool) netip.Addr {
	u := d.take(16)
	if v6 {
		return netip.AddrFrom16([16]byte(u))
	}
	return netip.AddrFrom4([4]byte(u[:4]))
}

func (d *vppDec) prefix() netip.Prefix {
	v6 := d.u8() == 1
	a := d.addrUnion(v6)
	return netip.PrefixFrom(a, int(d.u8()))
}

func (d *vppDec) path() vppPath {
	var p vppPath
	p.SwIfIndex = d.u32()
	p.TableID = d.u32()
	d.u32() // rpf_id
	p.Weight = d.u8()
	d.u8() // preference
	p.Type = d.u32()
	d.u32() // flags
	p.Proto = d.u32()
	p.NextHop = d.addrUnion(p.Proto == vppNHIP6)
	d.take(12) // via_label, obj_id, classify_table_index
	n := int(d.u8())
	for i := 0; i < vppMaxLbls; i++ {
		d.u8()
		l := d.u32()
		d.take(2)
		if i < n {
			p.Labels = append(p.Labels, l)
		}
	}
	return p
}

// vppHeader reads a reply's message ID and context.
func vppHeader(msg []byte) (id uint16, ctx uint32, rest []byte, err error) {
	if len(msg) < 6 {
		return 0, 0, nil, errors.New("vpp api: short message")
	}
	return binary.BigEndian.Uint16(msg), binary.BigEndian.Uint32(msg[2:6]), msg[6:], nil
}

// vppRetval reads a reply's return value: 0 is success, the rest VPP's error
// numbers (vnet/api_errno.h).
func vppRetval(rest []byte) error {
	if len(rest) < 4 {
		return errors.New("vpp api: short reply")
	}
	if rv := int32(binary.BigEndian.Uint32(rest)); rv != 0 {
		return vppErrno(rv)
	}
	return nil
}

type vppErrno int32

func (e vppErrno) Error() string {
	if s, ok := vppErrnos[int32(e)]; ok {
		return fmt.Sprintf("vpp error %d (%s)", int32(e), s)
	}
	return fmt.Sprintf("vpp error %d", int32(e))
}

// The errors VPP returns for the messages used here.
var vppErrnos = map[int32]string{
	-1: "unspecified", -2: "invalid value", -3: "invalid value", -7: "invalid next hop", -8: "unknown",
	-53: "no such table", -54: "no such table", -60: "no such entry", -68: "invalid interface",
	-81: "address in use", -86: "already exists", -102: "no such fib",
}

// ---------------------------------------------------------------- messages

// vppSockclntCreate is the first message, before the client has an index.
func vppSockclntCreate(name string, ctx uint32) []byte {
	e := &vppEnc{}
	e.u16(vppSockclntCreateID)
	e.u32(ctx)
	e.str(name, 64)
	return e.b
}

// vppParseSockclntCreateReply returns the client index and the message table.
func vppParseSockclntCreateReply(msg []byte) (uint32, map[string]uint16, error) {
	d := &vppDec{b: msg}
	d.u16() // message ID
	d.u32() // client_index: not ours; VPP echoes the request's
	d.u32() // context
	resp := d.i32()
	client := d.u32() // index: what every request must carry as client_index
	n := int(d.u16())
	table := make(map[string]uint16, n)
	for i := 0; i < n && d.err == nil; i++ {
		id := d.u16()
		table[d.str(64)] = id
	}
	if d.err != nil {
		return 0, nil, d.err
	}
	if resp != 0 {
		return 0, nil, fmt.Errorf("vpp api: sockclnt_create: %w", vppErrno(resp))
	}
	return client, table, nil
}

func vppIfFlagsMsg(id uint16, client, ctx, swIf uint32, up bool) []byte {
	e := vppRequest(id, client, ctx)
	e.u32(swIf)
	if up {
		e.u32(1) // IF_STATUS_API_FLAG_ADMIN_UP
	} else {
		e.u32(0)
	}
	return e.b
}

func vppAddressMsg(id uint16, client, ctx, swIf uint32, add, delAll bool, p netip.Prefix) []byte {
	e := vppRequest(id, client, ctx)
	e.u32(swIf)
	e.bool(add)
	e.bool(delAll)
	e.prefix(p)
	return e.b
}

func vppSetTableMsg(id uint16, client, ctx, swIf uint32, v6 bool, table uint32) []byte {
	e := vppRequest(id, client, ctx)
	e.u32(swIf)
	e.bool(v6)
	e.u32(table)
	return e.b
}

// vppSetMTUMsg sets the L3, IPv4, IPv6 and MPLS MTU of an interface.
func vppSetMTUMsg(id uint16, client, ctx, swIf uint32, mtu uint32) []byte {
	e := vppRequest(id, client, ctx)
	e.u32(swIf)
	for i := 0; i < 4; i++ {
		e.u32(mtu)
	}
	return e.b
}

func vppIfEnableMsg(id uint16, client, ctx, swIf uint32, on bool) []byte {
	e := vppRequest(id, client, ctx)
	e.u32(swIf)
	e.bool(on)
	return e.b
}

func vppIPTableMsg(id uint16, client, ctx uint32, add, v6 bool, table uint32) []byte {
	e := vppRequest(id, client, ctx)
	e.bool(add)
	e.u32(table)
	e.bool(v6)
	e.str(fmt.Sprintf("bgprouter-%d", table), 64)
	return e.b
}

// vppXconnectMsg sends what arrives on rx out of tx at layer 2 (enable), or
// puts rx back into layer 3.
func vppXconnectMsg(id uint16, client, ctx, rx, tx uint32, enable bool) []byte {
	e := vppRequest(id, client, ctx)
	e.u32(rx)
	e.u32(tx)
	e.bool(enable)
	return e.b
}

// vppNeighborMsg adds or removes a static neighbour that puts no host route in
// the FIB.
func vppNeighborMsg(id uint16, client, ctx uint32, add bool, sw uint32, mac net.HardwareAddr, ip netip.Addr) []byte {
	e := vppRequest(id, client, ctx)
	e.bool(add)
	e.u32(sw)
	e.u8(1 | 2) // STATIC | NO_FIB_ENTRY
	var m [6]byte
	copy(m[:], mac)
	e.b = append(e.b, m[:]...)
	if ip.Is6() {
		e.u8(1)
	} else {
		e.u8(0)
	}
	e.addrUnion(ip)
	return e.b
}

// IP protocols for set_punt.
const (
	vppProtoICMP = 1
	vppProtoUDP  = 17
)

// vppPuntL4Msg makes VPP hand UDP to a port (all: 0xffff, the ports nothing
// in VPP claims) to the host, where linux-cp passes it to the mirror.
func vppPuntL4Msg(id uint16, client, ctx uint32, v6 bool, proto uint8, port uint16) []byte {
	e := vppRequest(id, client, ctx)
	e.bool(true)
	e.u32(0) // PUNT_API_TYPE_L4
	e.bool(v6)
	e.u8(proto)
	e.u16(port)
	return e.b
}

// vppPuntProtoMsg hands every packet of an IP protocol addressed to VPP to the host.
func vppPuntProtoMsg(id uint16, client, ctx uint32, v6 bool, proto uint8) []byte {
	e := vppRequest(id, client, ctx)
	e.bool(true)
	e.u32(1) // PUNT_API_TYPE_IP_PROTO
	e.bool(v6)
	e.u8(proto)
	e.u16(0) // the union is as long as its longest member (l4)
	return e.b
}

// vppRASuppressMsg stops VPP's own router advertisements on an interface:
// Linux sends the router's, from the mirror.
func vppRASuppressMsg(id uint16, client, ctx, sw uint32) []byte {
	e := vppRequest(id, client, ctx)
	e.u32(sw)
	e.u8(1)                          // suppress
	e.b = append(e.b, 0, 0, 0, 0, 0) // managed, other, ll_option, send_unicast, cease
	e.bool(false)                    // is_no
	e.u8(0)                          // default_router
	for range 5 {
		e.u32(0) // intervals, lifetime, initial count and interval: unchanged
	}
	return e.b
}

func vppEthertypeMsg(id uint16, client, ctx uint32, et uint16) []byte {
	e := vppRequest(id, client, ctx)
	e.u16(et)
	return e.b
}

// mFIB interface flags (mfib_types.api).
const (
	vppMfibAccept  = 2
	vppMfibForward = 4
)

// vppMrouteMsg adds or removes one path of the (*, G) entry grp in a table:
// is_multipath, so that the entry's other paths stay. path.Type
// vppPathLocal with no interface is "forward to this host".
func vppMrouteMsg(id uint16, client, ctx uint32, add bool, table uint32, grp netip.Prefix, itfFlags uint32, path vppPath) []byte {
	e := vppRequest(id, client, ctx)
	e.bool(add)
	e.bool(true) // is_multipath
	e.u32(table)
	e.u32(0) // entry_flags
	e.u32(0) // rpf_id
	if grp.Addr().Is6() {
		e.u8(1)
	} else {
		e.u8(0)
	}
	e.u16(uint16(grp.Bits()))
	e.addrUnion(grp.Addr())
	e.addrUnion(netip.Addr{}) // source: any
	e.u8(1)
	e.u32(itfFlags)
	e.path(path)
	return e.b
}

// vppRoute is an IP route as VPP holds it.
type vppRoute struct {
	Table  uint32
	Prefix netip.Prefix
	Paths  []vppPath
}

// vppIPRouteMsg adds (replacing every path) or deletes a route.
func vppIPRouteMsg(id uint16, client, ctx uint32, add bool, r *vppRoute) []byte {
	e := vppRequest(id, client, ctx)
	e.bool(add)
	e.bool(false) // is_multipath: the paths replace the route's
	e.u32(r.Table)
	e.u32(0) // stats_index
	e.prefix(r.Prefix)
	e.u8(uint8(len(r.Paths)))
	for _, p := range r.Paths {
		e.path(p)
	}
	return e.b
}

func vppIPRouteDumpMsg(id uint16, client, ctx uint32, table uint32, v6 bool) []byte {
	e := vppRequest(id, client, ctx)
	e.u32(table)
	e.bool(v6)
	e.str("", 64)
	return e.b
}

func vppParseIPRouteDetails(rest []byte) (*vppRoute, error) {
	d := &vppDec{b: rest}
	r := &vppRoute{Table: d.u32()}
	d.u32() // stats_index
	r.Prefix = d.prefix()
	n := int(d.u8())
	for i := 0; i < n && d.err == nil; i++ {
		r.Paths = append(r.Paths, d.path())
	}
	return r, d.err
}

func vppMPLSTableMsg(id uint16, client, ctx uint32, add bool, table uint32) []byte {
	e := vppRequest(id, client, ctx)
	e.bool(add)
	e.u32(table)
	e.str("", 64)
	return e.b
}

// vppMPLSRoute is one entry of VPP's MPLS FIB: a label and its end-of-stack bit.
type vppMPLSRoute struct {
	Label    uint32
	EOS      bool
	EOSProto uint8 // the payload's protocol after the pop, for an EOS entry (vppNH*)
	Paths    []vppPath
}

func vppMPLSRouteMsg(id uint16, client, ctx uint32, add bool, r *vppMPLSRoute) []byte {
	e := vppRequest(id, client, ctx)
	e.bool(add)
	e.bool(false) // the paths replace the entry's
	e.u32(0)      // table 0
	e.u32(r.Label)
	e.bool(r.EOS)
	e.u8(r.EOSProto)
	e.bool(false) // multicast
	e.u8(uint8(len(r.Paths)))
	for _, p := range r.Paths {
		e.path(p)
	}
	return e.b
}

func vppMPLSRouteDumpMsg(id uint16, client, ctx uint32) []byte {
	e := vppRequest(id, client, ctx)
	e.u32(0)
	e.str("", 64)
	return e.b
}

func vppParseMPLSRouteDetails(rest []byte) (*vppMPLSRoute, error) {
	d := &vppDec{b: rest}
	d.u32() // table
	r := &vppMPLSRoute{Label: d.u32()}
	r.EOS = d.u8() == 1
	r.EOSProto = d.u8()
	d.u8() // multicast
	n := int(d.u8())
	for i := 0; i < n && d.err == nil; i++ {
		r.Paths = append(r.Paths, d.path())
	}
	return r, d.err
}

func vppLCPPairGetMsg(id uint16, client, ctx, cursor uint32) []byte {
	e := vppRequest(id, client, ctx)
	e.u32(cursor)
	return e.b
}

// vppLCPPair is a linux-cp pair: the VPP interface and its Linux mirror.
type vppLCPPair struct {
	Phy, Host uint32
	HostName  string
}

func vppParseLCPPairDetails(rest []byte) (vppLCPPair, error) {
	d := &vppDec{b: rest}
	p := vppLCPPair{Phy: d.u32(), Host: d.u32()}
	d.u32() // vif_index
	p.HostName = d.str(16)
	return p, d.err
}

// vppParseLCPPairGetReply returns the cursor of the next page (~0: done).
func vppParseLCPPairGetReply(rest []byte) (uint32, error) {
	d := &vppDec{b: rest}
	if rv := d.i32(); rv != 0 {
		return 0, vppErrno(rv)
	}
	c := d.u32()
	return c, d.err
}

// ---------------------------------------------------------------- tunnels

// address: the family (u8) and the union.
func (e *vppEnc) addr(a netip.Addr) {
	if a.Is6() {
		e.u8(1)
	} else {
		e.u8(0)
	}
	e.addrUnion(a)
}

func (d *vppDec) addr() netip.Addr { return d.addrUnion(d.u8() == 1) }

// linux-cp host interface types
const (
	vppHostTap = 0
	vppHostTun = 1
)

// vppLCPPairMsg pairs a VPP interface with a new Linux mirror (a TUN for a
// tunnel), or removes the pair and the mirror. The reply carries the VPP side
// of the mirror.
func vppLCPPairMsg(id uint16, client, ctx uint32, add bool, sw uint32, host string, typ uint8) []byte {
	e := vppRequest(id, client, ctx)
	e.bool(add)
	e.u32(sw)
	e.str(host, 16)
	e.u8(typ)
	e.str("", 32) // netns: the router's
	return e.b
}

// GRE tunnel encap/decap flags (tunnel_types.api).
const vppTunnelCopyHopLimit = 64

// vppGREMsg creates or deletes a point-to-point layer 3 GRE tunnel. The outer
// TTL is copied from the inner packet, as Linux does by default.
func vppGREMsg(id uint16, client, ctx uint32, add bool, t *vppTunnel) []byte {
	e := vppRequest(id, client, ctx)
	e.bool(add)
	e.u8(0) // type L3
	e.u8(0) // mode P2P
	e.u8(vppTunnelCopyHopLimit)
	e.u16(0)          // session_id (ERSPAN)
	e.u32(0xffffffff) // instance: VPP picks
	e.u32(t.OuterTable)
	e.u32(vppNoIf)
	e.addr(t.Src)
	e.addr(t.Dst)
	e.u32(t.Key)
	return e.b
}

// vppWGCreateMsg creates a WireGuard interface with the router's key, its UDP
// port and the address its packets leave from.
func vppWGCreateMsg(id uint16, client, ctx uint32, t *vppTunnel) []byte {
	e := vppRequest(id, client, ctx)
	e.u32(0xffffffff) // user_instance
	e.u32(vppNoIf)
	e.b = append(e.b, t.PrivateKey[:]...)
	e.b = append(e.b, make([]byte, 32)...) // public key: VPP derives it
	e.u16(t.Port)
	e.addr(t.Src)
	e.bool(false) // generate_key
	return e.b
}

func vppSwIfMsg(id uint16, client, ctx, sw uint32) []byte {
	e := vppRequest(id, client, ctx)
	e.u32(sw)
	return e.b
}

func vppU32Msg(id uint16, client, ctx, v uint32) []byte { return vppSwIfMsg(id, client, ctx, v) }

// vppWGPeerMsg adds a peer to a WireGuard interface.
func vppWGPeerMsg(id uint16, client, ctx, sw uint32, p *vppWGPeer) []byte {
	e := vppRequest(id, client, ctx)
	e.u32(0) // peer_index: VPP assigns it
	e.b = append(e.b, p.PSK[:]...)
	e.bool(p.HasPSK)
	e.b = append(e.b, p.PublicKey[:]...)
	e.u16(p.Endpoint.Port())
	e.u16(p.Keepalive)
	e.u32(0) // table of the endpoint
	e.addr(p.Endpoint.Addr())
	e.u32(sw)
	e.u8(0) // flags
	e.u8(uint8(len(p.AllowedIPs)))
	for _, a := range p.AllowedIPs {
		e.prefix(a)
	}
	return e.b
}

// vppWGPeerState is a peer as VPP reports it.
type vppWGPeerState struct {
	Index       uint32
	PublicKey   [32]byte
	Endpoint    netip.AddrPort
	Keepalive   uint16
	SwIfIndex   uint32
	Established bool
	AllowedIPs  []netip.Prefix
}

func vppParseWGPeer(rest []byte) (vppWGPeerState, error) {
	d := &vppDec{b: rest}
	var p vppWGPeerState
	p.Index = d.u32()
	d.take(33) // preshared key and whether it is set: never reported
	copy(p.PublicKey[:], d.take(32))
	port := d.u16()
	p.Keepalive = d.u16()
	d.u32() // table
	p.Endpoint = netip.AddrPortFrom(d.addr(), port)
	p.SwIfIndex = d.u32()
	p.Established = d.u8()&2 != 0
	n := int(d.u8())
	for i := 0; i < n && d.err == nil; i++ {
		p.AllowedIPs = append(p.AllowedIPs, d.prefix())
	}
	return p, d.err
}

func vppWGPeersDumpMsg(id uint16, client, ctx uint32) []byte {
	return vppU32Msg(id, client, ctx, 0xffffffff)
}

// vppPPPoESessionMsg adds or removes a PPPoE session: VPP then carries its IP
// traffic, and hands the rest (LCP, IPCP, discovery) to the control interface.
func vppPPPoESessionMsg(id uint16, client, ctx uint32, add bool, s *vppPPPoESession) []byte {
	e := vppRequest(id, client, ctx)
	e.bool(add)
	e.u16(s.ID)
	e.addr(s.Peer)
	e.u32(s.Table)
	var m [6]byte
	copy(m[:], s.MAC)
	e.b = append(e.b, m[:]...)
	return e.b
}

// vppPPPoECPMsg names the interface that gets the PPPoE frames VPP does not
// carry itself: the tap of the port's mirror, where pppd runs.
func vppPPPoECPMsg(id uint16, client, ctx, sw uint32, add bool) []byte {
	e := vppRequest(id, client, ctx)
	e.u32(sw)
	e.bool(add)
	return e.b
}
