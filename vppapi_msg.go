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
	"math"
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
	vppMsgSetPromisc          = "sw_interface_set_promisc_d40860d4"
	vppMsgSetPromiscReply     = "sw_interface_set_promisc_reply_e8d4e804"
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
	vppMsgPuntRedirect        = "add_del_ip_punt_redirect_v2_9e804227"
	vppMsgPuntRedirectReply   = "add_del_ip_punt_redirect_v2_reply_e8d4e804"
	vppMsgRAConfig            = "sw_interface_ip6nd_ra_config_3eb00b1c"
	vppMsgRAConfigReply       = "sw_interface_ip6nd_ra_config_reply_e8d4e804"
	vppMsgLCPEthertype        = "lcp_ethertype_enable_f893dae1"
	vppMsgLCPEthertypeReply   = "lcp_ethertype_enable_reply_e8d4e804"
	vppMsgLCPPairGet          = "lcp_itf_pair_get_f75ba505"
	vppMsgLCPPairGetReply     = "lcp_itf_pair_get_reply_53b48f5d"
	vppMsgLCPPairDetails      = "lcp_itf_pair_details_8b5481af"

	// tunnels, from plugins loaded only when the configuration
	// needs them (vppOptionalMessages)
	vppMsgLCPOSIProto       = "lcp_osi_proto_enable_bdd70c87"
	vppMsgLCPOSIProtoReply  = "lcp_osi_proto_enable_reply_e8d4e804"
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

	// EVPN (vpp_evpn.go): bridge domains (l2.api), VXLAN tunnels (the vxlan
	// plugin), IPv4 on an interface without an address (ip.api)
	vppMsgBDAddDel        = "bridge_domain_add_del_v2_600b7170"
	vppMsgBDAddDelReply   = "bridge_domain_add_del_v2_reply_fcb1e980"
	vppMsgL2Bridge        = "sw_interface_set_l2_bridge_d0678b13"
	vppMsgL2BridgeReply   = "sw_interface_set_l2_bridge_reply_e8d4e804"
	vppMsgL2FIBAddDel     = "l2fib_add_del_eddda487"
	vppMsgL2FIBAddDelRply = "l2fib_add_del_reply_e8d4e804"
	vppMsgL2FIBDump       = "l2_fib_table_dump_c25fdce6"
	vppMsgL2FIBDetails    = "l2_fib_table_details_a44ef6b8"
	vppMsgL2FeatFlags     = "l2_interface_feat_flags_set_c4e2865c"
	vppMsgL2FeatFlagsRply = "l2_interface_feat_flags_set_reply_e8d4e804"
	vppMsgBVICreate       = "bvi_create_f5398559"
	vppMsgBVICreateReply  = "bvi_create_reply_5383d31f"
	vppMsgBVIDelete       = "bvi_delete_f9e6675e"
	vppMsgBVIDeleteReply  = "bvi_delete_reply_e8d4e804"
	vppMsgIP4Enable       = "sw_interface_ip4_enable_disable_ae6cfcfb"
	vppMsgIP4EnableReply  = "sw_interface_ip4_enable_disable_reply_e8d4e804"
	vppMsgVXLANAddDel     = "vxlan_add_del_tunnel_v3_0072b037"
	vppMsgVXLANAddDelRply = "vxlan_add_del_tunnel_v3_reply_5383d31f"

	// Ethernet over MPLS (vpp_l2.go)
	vppMsgMPLSTunnel       = "mpls_tunnel_add_del_44350ac1"
	vppMsgMPLSTunnelReply  = "mpls_tunnel_add_del_reply_afb01472"
	vppMsgL2FIBFlushIf     = "l2fib_flush_int_f9e6675e"
	vppMsgL2FIBFlushIfRply = "l2fib_flush_int_reply_e8d4e804"
	vppMsgNeighborDump     = "ip_neighbor_dump_d817a484"
	vppMsgNeighborDetails  = "ip_neighbor_details_e29d79f0"
)

// vppOptionalMessages belong to plugins VPP loads only when the configuration
// needs them (gre, wireguard, osi, vxlan), or serve one feature (EVPN's bridge
// domains): a VPP without them is not refused, and an operation that needs one
// fails.
var vppOptionalMessages = []string{
	vppMsgLCPOSIProto, vppMsgLCPOSIProtoReply,
	vppMsgLCPPairAddDel, vppMsgLCPPairAddDelRply, vppMsgGREAddDel, vppMsgGREAddDelReply,
	vppMsgWGCreate, vppMsgWGCreateReply, vppMsgWGDelete, vppMsgWGDeleteReply,
	vppMsgWGPeerAdd, vppMsgWGPeerAddReply, vppMsgWGPeerRemove, vppMsgWGPeerRemoveReply,
	vppMsgWGPeersDump, vppMsgWGPeersDetails,
	vppMsgBDAddDel, vppMsgBDAddDelReply, vppMsgL2Bridge, vppMsgL2BridgeReply,
	vppMsgL2FIBAddDel, vppMsgL2FIBAddDelRply, vppMsgL2FIBDump, vppMsgL2FIBDetails,
	vppMsgL2FeatFlags, vppMsgL2FeatFlagsRply, vppMsgBVICreate, vppMsgBVICreateReply,
	vppMsgBVIDelete, vppMsgBVIDeleteReply, vppMsgIP4Enable, vppMsgIP4EnableReply,
	vppMsgVXLANAddDel, vppMsgVXLANAddDelRply,
	vppMsgMPLSTunnel, vppMsgMPLSTunnelReply, vppMsgL2FIBFlushIf, vppMsgL2FIBFlushIfRply,
	vppMsgNeighborDump, vppMsgNeighborDetails,
}

// vppSockclntCreateID is the one message ID a client must know before it has
// the table: VPP registers its socket client messages first.
const vppSockclntCreateID = 15

// vppMessages are the messages the client needs; a VPP without one is refused.
var vppMessages = []string{
	vppMsgSockclntDelete, vppMsgSockclntDeleteReply, vppMsgControlPing, vppMsgControlPingReply,
	vppMsgSetFlags, vppMsgSetFlagsReply, vppMsgSetPromisc, vppMsgSetPromiscReply, vppMsgAddDelAddress, vppMsgAddDelAddressReply,
	vppMsgSetTable, vppMsgSetTableReply, vppMsgSetMTU, vppMsgSetMTUReply, vppMsgIP6Enable, vppMsgIP6EnableReply,
	vppMsgIPTableAddDel, vppMsgIPTableAddDelReply, vppMsgIPRouteAddDel, vppMsgIPRouteAddDelReply,
	vppMsgIPRouteDump, vppMsgIPRouteDetails, vppMsgMPLSTableAddDel, vppMsgMPLSTableReply,
	vppMsgMPLSRouteAddDel, vppMsgMPLSRouteReply, vppMsgMPLSRouteDump, vppMsgMPLSRouteDetails,
	vppMsgMPLSEnable, vppMsgMPLSEnableReply, vppMsgIPMrouteAddDel, vppMsgIPMrouteReply,
	vppMsgL2Xconnect, vppMsgL2XconnectReply, vppMsgNeighbor, vppMsgNeighborReply, vppMsgSetPunt, vppMsgSetPuntReply, vppMsgPuntRedirect, vppMsgPuntRedirectReply,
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
	// FIB_API_PATH_TYPE_ICMP_UNREACH and _PROHIBIT: drop and answer with ICMP
	vppPathUnreach  = 5
	vppPathProhibit = 6
	// FIB_API_PATH_TYPE_DVR: out of the interface with the Ethernet header it came with
	vppPathDVR = 8
	// FIB_API_PATH_TYPE_INTERFACE_RX: as if the packet had come in on the interface
	vppPathIfRx = 9

	vppNHIP4      = 0
	vppNHIP6      = 1
	vppNHMPLS     = 2
	vppNHEthernet = 3

	// FIB_API_PATH_FLAG_POP_PW_CW: take the control word off as well
	vppPathPopCW = 4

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
	Flags     uint32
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
	e.u32(p.Flags)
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
	p.Flags = d.u32()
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

// vppIP4On is the flag of sw_interface_ip4_enable_disable that turns IPv4 on.
// VPP 26.10's handler passes the flag to the ip4-not-enabled feature itself,
// so 1 adds that drop feature and 0 removes it (checked against VPP 26.10 in
// the lab: a fresh BVI holds one reference, 0 clears it, and 0 again is a
// no-op). Like the ethertype of lcp_ethertype_enable, recheck it when the
// message's CRC changes.
const vppIP4On = false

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
// vppPromiscMsg sets an interface's promiscuous mode (accept frames for any
// destination MAC).
func vppPromiscMsg(id uint16, client, ctx, swIf uint32, on bool) []byte {
	e := vppRequest(id, client, ctx)
	e.u32(swIf)
	e.bool(on)
	return e.b
}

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

// vppPuntRedirectMsg sends the IPv4 packets from rx that VPP would punt out of tx, as they
// came.
func vppPuntRedirectMsg(id uint16, client, ctx, rx, tx uint32) []byte {
	e := vppRequest(id, client, ctx)
	e.bool(true)
	e.u32(rx)
	e.u8(0) // IPv4
	e.u32(1)
	e.path(vppPath{SwIfIndex: tx, Type: vppPathDVR, Proto: vppNHIP4})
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

// vppEthertypeMsg hands frames of an ethertype to the mirrors (and the
// mirrors' to the ports). VPP 26.10's handler applies htons to the field after
// the API has already turned it to host order, so the field travels
// byte-swapped for the lookup to find the ethertype.
func vppEthertypeMsg(id uint16, client, ctx uint32, et uint16) []byte {
	e := vppRequest(id, client, ctx)
	e.u16(et<<8 | et>>8)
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

const (
	vppCursorEnd = ^uint32(0)     // a paged reply's cursor after the last page
	vppEAGAIN    = vppErrno(-165) // VNET_API_ERROR_EAGAIN: more pages follow
)

// vppParseLCPPairGetReply returns the cursor of the next page (vppCursorEnd: done).
func vppParseLCPPairGetReply(rest []byte) (uint32, error) {
	d := &vppDec{b: rest}
	rv := vppErrno(d.i32())
	c := d.u32()
	if d.err != nil {
		return vppCursorEnd, d.err
	}
	switch rv {
	case 0:
		return vppCursorEnd, nil
	case vppEAGAIN:
		return c, nil
	}
	return vppCursorEnd, rv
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

// vppGREMsg creates or deletes a point-to-point layer 3 GRE tunnel. It sets no
// encap flags, so the outer TTL is VPP's own (254). The flag that copies the inner
// TTL must stay off: with a key, VPP 26.10 reads that TTL without allowing for
// the key's 4 bytes and takes the high byte of the inner IP ID, so that packets with
// ID 0 (Linux's SYN-ACKs) or up to 511 are dropped; and without a key, OSPF's
// packets would leave with TTL 1 and expire at the first router on the way.
func vppGREMsg(id uint16, client, ctx uint32, add bool, t *vppTunnel) []byte {
	e := vppRequest(id, client, ctx)
	e.bool(add)
	e.u8(0)           // type L3
	e.u8(0)           // mode P2P
	e.u8(0)           // encap flags: none, see above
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
	e.u32(p.Table) // table of the endpoint: the underlay VRF's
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
	Table       uint32 // where the endpoint is reached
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
	p.Table = d.u32()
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

// vppOSIProtoMsg hands OSI frames of a protocol (IS-IS: 0x83) to the mirrors.
func vppOSIProtoMsg(id uint16, client, ctx uint32, proto uint8) []byte {
	e := vppRequest(id, client, ctx)
	e.u8(proto)
	return e.b
}

// ---------------------------------------------------------------- EVPN

// vppBDMsg creates or deletes a bridge domain. An L2 VNI learns MACs and
// floods; an L3 VNI's domain only carries routed frames between its BVI and
// the tunnels, so it neither learns nor floods.
func vppBDMsg(id uint16, client, ctx uint32, add bool, bd uint32, l2 bool) []byte {
	var age uint8
	if l2 {
		age = vppMACAge
	}
	return vppBDFlagsMsg(id, client, ctx, add, bd, l2, l2, age, fmt.Sprintf("bgprouter-vni-%d", bd))
}

// vppBDFlagsMsg is vppBDMsg with every choice; age is in minutes.
func vppBDFlagsMsg(id uint16, client, ctx uint32, add bool, bd uint32, flood, learn bool, age uint8, tag string) []byte {
	e := vppRequest(id, client, ctx)
	e.u32(bd)
	e.bool(flood) // flood
	e.bool(flood) // uu_flood
	e.bool(true)  // forward
	e.bool(learn)
	e.bool(false)
	e.bool(false) // arp_term, arp_ufwd
	e.u8(age)
	e.str(tag, 64)
	e.bool(add)
	return e.b
}

// vppMACAge is how long, in minutes, VPP keeps a MAC it learned and no longer
// sees (the Linux bridge's default is 5).
const vppMACAge = 5

// l2_port_type (l2.api)
const (
	vppL2PortNormal = 0
	vppL2PortBVI    = 1
)

// vppL2BridgeMsg puts an interface into a bridge domain (enable) or takes it
// out. shg is its split-horizon group: frames from a tunnel never go back
// into another tunnel.
func vppL2BridgeMsg(id uint16, client, ctx, sw, bd, portType uint32, shg uint8, enable bool) []byte {
	e := vppRequest(id, client, ctx)
	e.u32(sw)
	e.u32(bd)
	e.u32(portType)
	e.u8(shg)
	e.bool(enable)
	return e.b
}

// vppL2FIBMsg adds or removes a static MAC entry.
func vppL2FIBMsg(id uint16, client, ctx uint32, add bool, mac [6]byte, bd, sw uint32) []byte {
	return vppL2FIBEntryMsg(id, client, ctx, add, mac, bd, sw, true)
}

// vppL2FIBEntryMsg: an entry that is not static does not age either, but a frame from the
// address on a port that learns moves it there. Frames from a static one are dropped.
func vppL2FIBEntryMsg(id uint16, client, ctx uint32, add bool, mac [6]byte, bd, sw uint32, static bool) []byte {
	e := vppRequest(id, client, ctx)
	e.b = append(e.b, mac[:]...)
	e.u32(bd)
	e.u32(sw)
	e.bool(add)
	e.bool(static)
	e.bool(false) // filter_mac
	e.bool(false) // bvi_mac
	return e.b
}

func vppL2FIBDumpMsg(id uint16, client, ctx, bd uint32) []byte {
	return vppU32Msg(id, client, ctx, bd)
}

// vppL2FIBEntry is a MAC in a bridge domain's table.
type vppL2FIBEntry struct {
	BD     uint32
	MAC    [6]byte
	SwIf   uint32
	Static bool
	BVI    bool
}

func vppParseL2FIBDetails(rest []byte) (vppL2FIBEntry, error) {
	var e vppL2FIBEntry
	d := &vppDec{b: rest}
	e.BD = d.u32()
	copy(e.MAC[:], d.take(6))
	e.SwIf = d.u32()
	e.Static = d.u8() != 0
	d.u8() // filter_mac
	e.BVI = d.u8() != 0
	return e, d.err
}

// l2_intf_feat_flags (l2.api)
const vppL2FeatLearn = 1

// vppL2FeatMsg turns layer 2 features of a bridge port on or off.
func vppL2FeatMsg(id uint16, client, ctx, sw uint32, set bool, flags uint32) []byte {
	e := vppRequest(id, client, ctx)
	e.u32(sw)
	e.bool(set)
	e.u32(flags)
	return e.b
}

// vppBVICreateMsg creates a bridge virtual interface with a MAC address.
func vppBVICreateMsg(id uint16, client, ctx uint32, mac [6]byte) []byte {
	e := vppRequest(id, client, ctx)
	e.b = append(e.b, mac[:]...)
	e.u32(0xffffffff) // user_instance: VPP picks
	return e.b
}

// The UDP port of VXLAN (RFC 7348), at both ends.
const vppVXLANPort = 4789

// vppVXLANMsg creates or deletes a layer 2 VXLAN tunnel from the local VTEP to
// a remote one; the outer packets are routed in the global table.
// decap_next_index ~0 hands the inner frames to l2-input.
func vppVXLANMsg(id uint16, client, ctx uint32, add bool, src, dst netip.Addr, vni uint32) []byte {
	e := vppRequest(id, client, ctx)
	e.bool(add)
	e.u32(0xffffffff) // instance: VPP picks
	e.addr(src)
	e.addr(dst)
	e.u16(vppVXLANPort)
	e.u16(vppVXLANPort)
	e.u32(vppNoIf) // mcast_sw_if_index
	e.u32(0)       // encap_vrf_id
	e.u32(0xffffffff)
	e.u32(vni)
	e.bool(false) // is_l3: VPP's L3 mode sends no inner Ethernet header
	return e.b
}

// ---------------------------------------------------------------- Ethernet over MPLS

// vppMPLSTunnelMsg creates a layer 2 MPLS tunnel (sw vppNoIf), adds paths to one, or
// removes them; without paths left the tunnel goes. Every path needs a label: VPP crashes
// over one without (26.10, mpls_tunnel_collect_forwarding).
func vppMPLSTunnelMsg(id uint16, client, ctx uint32, add bool, sw uint32, tag string, paths []vppPath) []byte {
	e := vppRequest(id, client, ctx)
	e.bool(add)
	e.u32(sw)
	e.u32(0)      // tunnel index: in replies
	e.bool(true)  // l2_only
	e.bool(false) // multicast
	e.str(tag, 64)
	e.u8(uint8(len(paths)))
	for _, p := range paths {
		if len(p.Labels) == 0 {
			panic("vpp mpls tunnel: path without a label")
		}
		e.path(p)
	}
	return e.b
}

// vppNeighborDumpMsg asks for the neighbours VPP knows on an interface.
func vppNeighborDumpMsg(id uint16, client, ctx, sw uint32, v6 bool) []byte {
	e := vppRequest(id, client, ctx)
	e.u32(sw)
	e.bool(v6)
	return e.b
}

// vppNeigh is an entry of VPP's neighbour table.
type vppNeigh struct {
	SwIf   uint32
	Age    float64 // seconds since it was heard last
	Static bool
	MAC    [6]byte
	IP     netip.Addr
}

func vppParseNeighbor(rest []byte) (vppNeigh, error) {
	var n vppNeigh
	d := &vppDec{b: rest}
	n.Age = math.Float64frombits(binary.BigEndian.Uint64(append(make([]byte, 0, 8), d.take(8)...)))
	n.SwIf = d.u32()
	n.Static = d.u8()&1 != 0
	copy(n.MAC[:], d.take(6))
	n.IP = d.addr()
	return n, d.err
}
