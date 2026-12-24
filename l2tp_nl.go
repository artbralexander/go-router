package main

// Messages of the kernel's "l2tp" generic netlink family (linux/l2tp.h), and the small
// tc programs that add and remove the tag of a VLAN pseudowire. Portable, so that the
// bytes are tested everywhere; l2tp_linux.go uses them.

const (
	l2tpGenlName = "l2tp"

	l2tpCmdTunnelCreate  = 1
	l2tpCmdTunnelDelete  = 2
	l2tpCmdSessionCreate = 5
	l2tpCmdSessionDelete = 6

	l2tpAttrPWType        = 1
	l2tpAttrEncapType     = 2
	l2tpAttrL2SpecType    = 5
	l2tpAttrProtoVersion  = 7
	l2tpAttrIfname        = 8
	l2tpAttrConnID        = 9
	l2tpAttrPeerConnID    = 10
	l2tpAttrSessionID     = 11
	l2tpAttrPeerSessionID = 12
	l2tpAttrCookie        = 15 // sent: the one the peer assigned
	l2tpAttrPeerCookie    = 16 // expected: ours
	l2tpAttrRecvSeq       = 18
	l2tpAttrSendSeq       = 19
	l2tpAttrFD            = 23

	l2tpEncapIP     = 1
	l2tpKernelPWEth = 5

	pwVLANPushName = "bgpr_pw_vpush"
	pwVLANPopName  = "bgpr_pw_vpop"

	fnSkbVLANPush = 18
	fnSkbVLANPop  = 19
)

// l2tpTunnelBody creates a version 3 tunnel over IP on an open, connected L2TP socket.
// The tunnel lives as long as the socket.
func l2tpTunnelBody(id uint32, fd int) []byte {
	b := genlHeader(l2tpCmdTunnelCreate, 1)
	b = rtattr(b, l2tpAttrConnID, nlU32(id))
	b = rtattr(b, l2tpAttrPeerConnID, nlU32(id))
	b = rtattr(b, l2tpAttrProtoVersion, []byte{3})
	b = rtattr(b, l2tpAttrEncapType, nlU16(l2tpEncapIP))
	return rtattr(b, l2tpAttrFD, nlU32(uint32(fd)))
}

// l2tpSessionBody creates an Ethernet session with its network device.
func l2tpSessionBody(tunnel uint32, dev string, p *l2tpDPPlan) []byte {
	flag := func(v bool) []byte {
		if v {
			return []byte{1}
		}
		return []byte{0}
	}
	b := genlHeader(l2tpCmdSessionCreate, 1)
	b = rtattr(b, l2tpAttrConnID, nlU32(tunnel))
	b = rtattr(b, l2tpAttrSessionID, nlU32(p.LocalSID))
	b = rtattr(b, l2tpAttrPeerSessionID, nlU32(p.RemoteSID))
	b = rtattr(b, l2tpAttrPWType, nlU16(l2tpKernelPWEth))
	b = rtattr(b, l2tpAttrIfname, append([]byte(dev), 0))
	b = rtattr(b, l2tpAttrL2SpecType, flag(p.Sublayer))
	if p.RemoteCookie != "" {
		b = rtattr(b, l2tpAttrCookie, []byte(p.RemoteCookie))
	}
	if p.LocalCookie != "" {
		b = rtattr(b, l2tpAttrPeerCookie, []byte(p.LocalCookie))
	}
	b = rtattr(b, l2tpAttrSendSeq, flag(p.SeqTx))
	return rtattr(b, l2tpAttrRecvSeq, flag(p.SeqRx))
}

// l2tpDeleteBody deletes a session, or with session 0 the tunnel.
func l2tpDeleteBody(tunnel, session uint32) []byte {
	if session == 0 {
		return rtattr(genlHeader(l2tpCmdTunnelDelete, 1), l2tpAttrConnID, nlU32(tunnel))
	}
	b := rtattr(genlHeader(l2tpCmdSessionDelete, 1), l2tpAttrConnID, nlU32(tunnel))
	return rtattr(b, l2tpAttrSessionID, nlU32(session))
}

// l2tpSockaddr is a struct sockaddr_l2tpip, for bind and connect.
func l2tpSockaddr(addr [4]byte, conn uint32) []byte {
	b := make([]byte, 0, 16)
	b = append(b, nlU16(2)...) // AF_INET
	b = append(b, 0, 0)
	b = append(b, addr[:]...)
	b = append(b, nlU32(conn)...)
	return append(b, 0, 0, 0, 0)
}

// pwVLANPushProgram tags every frame sent into a VLAN pseudowire (tc egress).
func pwVLANPushProgram(tci uint16) *bpfAsm {
	a := newBPFAsm()
	a.movK(r2, le16(0x8100))
	a.movK(r3, int32(tci))
	a.call(fnSkbVLANPush)
	a.jK(bpfJNE, r0, 0, "drop")
	a.movK(r0, tcActUnspec)
	a.exit()
	a.label("drop")
	a.movK(r0, tcActShot)
	a.exit()
	return a
}

// pwVLANPopProgram takes the outer tag off a frame received from a VLAN pseudowire (tc
// ingress, before the cross-connect).
func pwVLANPopProgram() *bpfAsm {
	a := newBPFAsm()
	a.call(fnSkbVLANPop)
	a.movK(r0, tcActUnspec)
	a.exit()
	return a
}

// l2tpCtlFilter is a socket filter that passes control messages only: the four octets
// after the IP header are zero. The kernel would otherwise copy every data packet to
// the raw socket.
var l2tpCtlFilter = [][4]uint32{
	{0xb1, 0, 0, 0},      // ldxb 4*([0]&0xf)
	{0x40, 0, 0, 0},      // ld [x+0]
	{0x15, 0, 1, 0},      // jeq #0
	{0x06, 0, 0, 0xffff}, // ret #65535
	{0x06, 0, 0, 0},      // ret #0
}
