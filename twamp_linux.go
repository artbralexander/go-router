package main

import (
	"encoding/binary"
	"net"
	"net/netip"
	"syscall"
	"time"
)

// twampSock is a socket for test packets: the kernel tells when a packet arrived, its TTL
// and its TOS, and an answer's TOS is set for each. TTL 255 on what it sends, as RFC 5357
// section 4.2.1 wants, so that the other side can count the routers.
type twampSock struct {
	*svcConn
	oob []byte
}

func listenTWAMP(dev string, at netip.AddrPort) (twampConn, error) {
	pc, err := listenSvcUDP(at, dev, true) // a light session's VRF may share the port
	if err != nil {
		return nil, err
	}
	c := pc.(*svcConn)
	if err := twampSockOpts(c.UDPConn, c.v6); err != nil {
		c.Close()
		return nil, err
	}
	return &twampSock{c, make([]byte, 256)}, nil
}

// twampSockOpts asks for the time stamps, TTL and TOS of what arrives, and sends with TTL 255.
func twampSockOpts(c *net.UDPConn, v6 bool) error {
	rc, err := c.SyscallConn()
	if err != nil {
		return err
	}
	var serr error
	err = rc.Control(func(fd uintptr) {
		set := func(level, opt, v int) {
			if e := syscall.SetsockoptInt(int(fd), level, opt, v); serr == nil {
				serr = e
			}
		}
		set(syscall.SOL_SOCKET, syscall.SO_TIMESTAMPNS, 1)
		if v6 {
			set(syscall.IPPROTO_IPV6, syscall.IPV6_RECVHOPLIMIT, 1)
			set(syscall.IPPROTO_IPV6, syscall.IPV6_RECVTCLASS, 1)
			set(syscall.IPPROTO_IPV6, syscall.IPV6_UNICAST_HOPS, 255)
		} else {
			set(syscall.IPPROTO_IP, syscall.IP_RECVTTL, 1)
			set(syscall.IPPROTO_IP, syscall.IP_RECVTOS, 1)
			set(syscall.IPPROTO_IP, syscall.IP_TTL, 255)
		}
	})
	if err != nil {
		return err
	}
	return serr
}

// twampMetaOf reads the control messages of a test packet.
func twampMetaOf(msgs []syscall.SocketControlMessage) (m twampMeta) {
	num := func(d []byte) int {
		if len(d) >= 4 {
			return int(int32(binary.NativeEndian.Uint32(d)))
		}
		if len(d) >= 1 { // IP_TOS is a single octet
			return int(d[0])
		}
		return 0
	}
	for _, x := range msgs {
		switch h := x.Header; {
		case h.Level == syscall.SOL_SOCKET && h.Type == syscall.SO_TIMESTAMPNS && len(x.Data) >= 16:
			m.at = time.Unix(int64(binary.NativeEndian.Uint64(x.Data)), int64(binary.NativeEndian.Uint64(x.Data[8:])))
		case h.Level == syscall.SOL_SOCKET && h.Type == syscall.SO_TIMESTAMPNS && len(x.Data) >= 8: // 32 bit
			m.at = time.Unix(int64(int32(binary.NativeEndian.Uint32(x.Data))), int64(binary.NativeEndian.Uint32(x.Data[4:])))
		case h.Level == syscall.IPPROTO_IP && h.Type == syscall.IP_TTL, h.Level == syscall.IPPROTO_IPV6 && h.Type == syscall.IPV6_HOPLIMIT:
			m.ttl = num(x.Data)
		case h.Level == syscall.IPPROTO_IP && h.Type == syscall.IP_TOS, h.Level == syscall.IPPROTO_IPV6 && h.Type == syscall.IPV6_TCLASS:
			m.tos = num(x.Data)
		}
	}
	return m
}

func (c *twampSock) read(b []byte) (int, twampMeta, error) {
	n, oobn, _, src, err := c.UDPConn.ReadMsgUDP(b, c.oob)
	if err != nil {
		return 0, twampMeta{}, err
	}
	msgs, _ := syscall.ParseSocketControlMessage(c.oob[:oobn])
	m := twampMetaOf(msgs)
	m.from = c.source(src, msgs)
	return n, m, nil
}

func (c *twampSock) write(b []byte, to net.Addr, tos int) error {
	a, ok := to.(*svcAddr)
	if !ok {
		_, err := c.UDPConn.WriteTo(b, to)
		return err
	}
	_, _, err := c.UDPConn.WriteMsgUDP(b, append(c.replyInfo(a), twampTOSInfo(c.v6, tos)...), a.UDPAddr)
	return err
}

// twampTOSInfo is the control message that sets the TOS of one packet.
func twampTOSInfo(v6 bool, tos int) []byte {
	level, typ := syscall.IPPROTO_IP, syscall.IP_TOS
	if v6 {
		level, typ = syscall.IPPROTO_IPV6, syscall.IPV6_TCLASS
	}
	b := make([]byte, syscall.CmsgSpace(4))
	h := b[:syscall.SizeofCmsghdr]
	ne := binary.NativeEndian
	if syscall.SizeofCmsghdr == 16 { // the length is a word
		ne.PutUint64(h, uint64(syscall.CmsgLen(4)))
	} else {
		ne.PutUint32(h, uint32(syscall.CmsgLen(4)))
	}
	ne.PutUint32(h[len(h)-8:], uint32(level))
	ne.PutUint32(h[len(h)-4:], uint32(typ))
	ne.PutUint32(b[syscall.CmsgLen(0):], uint32(tos))
	return b
}

// twampPrepare readies a sender's connected socket.
func twampPrepare(c net.Conn, v6 bool) {
	if u, ok := c.(*net.UDPConn); ok {
		_ = twampSockOpts(u, v6)
	}
}

// twampRecv reads an answer and when the kernel got it (zero: unknown).
func twampRecv(c net.Conn, b, oob []byte) (int, time.Time, error) {
	u, ok := c.(*net.UDPConn)
	if !ok {
		n, err := c.Read(b)
		return n, time.Time{}, err
	}
	n, oobn, _, _, err := u.ReadMsgUDP(b, oob)
	if err != nil {
		return 0, time.Time{}, err
	}
	msgs, _ := syscall.ParseSocketControlMessage(oob[:oobn])
	return n, twampMetaOf(msgs).at, nil
}
