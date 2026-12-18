//go:build linux

package main

import (
	"fmt"
	"net"
	"net/netip"
	"syscall"
	"time"
	"unsafe"
)

const packetAuxdata = 8 // PACKET_AUXDATA, linux/if_packet.h

// rawDHCPConn is the WAN DHCPv4 client's socket: broadcasts leave through a packet
// socket with the source the client chose (0.0.0.0 before it has an address), and every
// reply is read there too, unaffected by rp_filter and by whether the uplink has an
// address. Unicast (renewal, release) goes through an ordinary UDP socket, as the
// client then has an address the kernel routes for.
type rawDHCPConn struct {
	sock    *sockFD
	ifindex int
	udp     net.PacketConn
}

func listenDHCPClient4(ifname string) (net.PacketConn, error) {
	ifc, err := net.InterfaceByName(ifname)
	if err != nil {
		return nil, err
	}
	fd, err := syscall.Socket(syscall.AF_PACKET, syscall.SOCK_DGRAM|syscall.SOCK_CLOEXEC, int(htons(syscall.ETH_P_IP)))
	if err != nil {
		return nil, fmt.Errorf("packet socket: %w", err)
	}
	filter := make([]syscall.SockFilter, len(dhcpClientFilter))
	for i, f := range dhcpClientFilter {
		filter[i] = syscall.SockFilter{Code: uint16(f[0]), Jt: uint8(f[1]), Jf: uint8(f[2]), K: f[3]}
	}
	prog := syscall.SockFprog{Len: uint16(len(filter)), Filter: &filter[0]}
	if _, _, e := syscall.Syscall6(syscall.SYS_SETSOCKOPT, uintptr(fd), syscall.SOL_SOCKET, syscall.SO_ATTACH_FILTER,
		uintptr(unsafe.Pointer(&prog)), unsafe.Sizeof(prog), 0); e != 0 {
		syscall.Close(fd)
		return nil, fmt.Errorf("packet socket filter: %w", e)
	}
	// PACKET_AUXDATA: whether a packet's checksum is still to be filled in
	if err := syscall.SetsockoptInt(fd, syscall.SOL_PACKET, packetAuxdata, 1); err != nil {
		syscall.Close(fd)
		return nil, fmt.Errorf("packet socket auxdata: %w", err)
	}
	if err := syscall.Bind(fd, &syscall.SockaddrLinklayer{Protocol: htons(syscall.ETH_P_IP), Ifindex: ifc.Index}); err != nil {
		syscall.Close(fd)
		return nil, fmt.Errorf("packet socket bind: %w", err)
	}
	sock, err := newSockFD(fd)
	if err != nil {
		return nil, err
	}
	udp, err := listenUDPDevice(ifname, 68)
	if err != nil {
		sock.Close()
		return nil, err
	}
	return &rawDHCPConn{sock: sock, ifindex: ifc.Index, udp: udp}, nil
}

func (c *rawDHCPConn) WriteTo(b []byte, addr net.Addr) (int, error) {
	ua, ok := addr.(*net.UDPAddr)
	if !ok {
		return 0, fmt.Errorf("dhcp client: address %v", addr)
	}
	if !ua.IP.Equal(net.IPv4bcast) {
		return c.udp.WriteTo(b, addr)
	}
	src := netip.IPv4Unspecified()
	if len(b) >= 16 {
		src = netip.AddrFrom4([4]byte(b[12:16])) // ciaddr: set when rebinding
	}
	pkt := buildUDP4(src, netip.AddrFrom4([4]byte{255, 255, 255, 255}), 68, uint16(ua.Port), b)
	to := &syscall.SockaddrLinklayer{Protocol: htons(syscall.ETH_P_IP), Ifindex: c.ifindex, Halen: 6,
		Addr: [8]byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}}
	err := c.sock.write(func(fd int) error { return syscall.Sendto(fd, pkt, 0, to) })
	if err != nil {
		return 0, err
	}
	return len(b), nil
}

func (c *rawDHCPConn) ReadFrom(b []byte) (int, net.Addr, error) {
	buf, oob := make([]byte, 2048), make([]byte, 128)
	for {
		var n, oobn int
		err := c.sock.read(func(fd int) error {
			var e error
			n, oobn, _, _, e = syscall.Recvmsg(fd, buf, oob, 0)
			return e
		})
		if err != nil {
			return 0, nil, err
		}
		check := true
		if cms, err := syscall.ParseSocketControlMessage(oob[:oobn]); err == nil {
			for _, m := range cms {
				const tpStatusCsumNotReady = 1 << 3
				if m.Header.Level == syscall.SOL_PACKET && m.Header.Type == packetAuxdata && len(m.Data) >= 4 &&
					*(*uint32)(unsafe.Pointer(&m.Data[0]))&tpStatusCsumNotReady != 0 {
					check = false
				}
			}
		}
		src, dst, payload, ok := parseUDP4(buf[:n], check)
		if !ok || dst.Port() != 68 {
			continue
		}
		return copy(b, payload), net.UDPAddrFromAddrPort(src), nil
	}
}

func (c *rawDHCPConn) Close() error {
	c.udp.Close()
	return c.sock.Close()
}

func (c *rawDHCPConn) LocalAddr() net.Addr                { return c.udp.LocalAddr() }
func (c *rawDHCPConn) SetDeadline(t time.Time) error      { return c.sock.f.SetDeadline(t) }
func (c *rawDHCPConn) SetReadDeadline(t time.Time) error  { return c.sock.f.SetReadDeadline(t) }
func (c *rawDHCPConn) SetWriteDeadline(t time.Time) error { return c.sock.f.SetWriteDeadline(t) }
