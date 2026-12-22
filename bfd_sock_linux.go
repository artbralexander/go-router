//go:build linux

package main

import (
	"net/netip"
	"syscall"
	"unsafe"
)

// bfdControl sets TTL/hop limit 255 (RFC 5881 5), reuse and the device binding.
func bfdControl(iface string) func(network, address string, c syscall.RawConn) error {
	return func(_, _ string, c syscall.RawConn) error {
		var serr error
		err := c.Control(func(fd uintptr) {
			f := int(fd)
			_ = syscall.SetsockoptInt(f, syscall.IPPROTO_IP, syscall.IP_TTL, 255)
			_ = syscall.SetsockoptInt(f, syscall.IPPROTO_IPV6, syscall.IPV6_UNICAST_HOPS, 255)
			_ = syscall.SetsockoptInt(f, syscall.SOL_SOCKET, syscall.SO_REUSEADDR, 1)
			if iface != "" {
				serr = syscall.BindToDevice(f, iface)
			}
		})
		if err != nil {
			return err
		}
		return serr
	}
}

// bfdListenControl asks the kernel for the received TTL / hop limit (RFC 5881 5).
func bfdListenControl(network, address string, c syscall.RawConn) error {
	var serr error
	err := c.Control(func(fd uintptr) {
		f := int(fd)
		_ = syscall.SetsockoptInt(f, syscall.IPPROTO_IP, syscall.IP_RECVTTL, 1)
		_ = syscall.SetsockoptInt(f, syscall.IPPROTO_IPV6, 51, 1) // IPV6_RECVHOPLIMIT
		_ = syscall.SetsockoptInt(f, syscall.IPPROTO_IP, syscall.IP_PKTINFO, 1)
		_ = syscall.SetsockoptInt(f, syscall.IPPROTO_IPV6, 49, 1) // IPV6_RECVPKTINFO
		serr = syscall.SetsockoptInt(f, syscall.SOL_SOCKET, syscall.SO_REUSEADDR, 1)
	})
	if err != nil {
		return err
	}
	return serr
}

// bfdArrivedAt is the interface a packet arrived on and its destination address. For a
// packet in a VRF the interface is the VRF's member, or the VRF device for a packet of the
// router itself.
func bfdArrivedAt(oob []byte) bfdTo {
	msgs, err := syscall.ParseSocketControlMessage(oob)
	if err != nil {
		return bfdTo{}
	}
	for _, m := range msgs {
		switch {
		case m.Header.Level == syscall.IPPROTO_IPV6 && m.Header.Type == 50 && len(m.Data) >= 20: // IPV6_PKTINFO
			return bfdTo{int(*(*int32)(unsafe.Pointer(&m.Data[16]))), netip.AddrFrom16([16]byte(m.Data[:16])).Unmap()}
		case m.Header.Level == syscall.IPPROTO_IP && m.Header.Type == syscall.IP_PKTINFO && len(m.Data) >= 12: // ifindex, spec_dst, destination
			return bfdTo{int(*(*int32)(unsafe.Pointer(&m.Data[0]))), netip.AddrFrom4([4]byte(m.Data[8:12]))}
		}
	}
	return bfdTo{}
}

// bfdTTL extracts the TTL or hop limit from the ancillary data, -1 when absent.
func bfdTTL(oob []byte) int {
	msgs, err := syscall.ParseSocketControlMessage(oob)
	if err != nil {
		return -1
	}
	for _, m := range msgs {
		switch {
		case m.Header.Level == syscall.IPPROTO_IP && m.Header.Type == syscall.IP_TTL && len(m.Data) >= 1:
			return int(m.Data[0])
		case m.Header.Level == syscall.IPPROTO_IPV6 && m.Header.Type == 52 && len(m.Data) >= 4: // IPV6_HOPLIMIT
			return int(*(*int32)(unsafe.Pointer(&m.Data[0])))
		}
	}
	return -1
}
