package main

import (
	"context"
	"encoding/binary"
	"net"
	"net/netip"
	"slices"
	"sync"
	"syscall"
	"time"
	"unsafe"
)

// svcConn is a UDP socket on every address that answers from the address a client
// asked and in the VRF it asked in (IP_PKTINFO, IPV6_RECVPKTINFO). ReadFrom returns a
// *svcAddr, which WriteTo takes back.
type svcConn struct {
	*net.UDPConn
	v6  bool
	dev string
}

// reusePort lets listeners of the forwarder for one address in several tables coexist:
// the kernel refuses an unbound socket and one bound to a VRF on the same address and
// port without it, and with it prefers the bound one for packets of that VRF.
func reusePort(dev string) func(network, address string, c syscall.RawConn) error {
	return func(_, _ string, c syscall.RawConn) error {
		var serr error
		err := c.Control(func(fd uintptr) {
			if serr = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, soReusePort, 1); serr == nil && dev != "" {
				serr = syscall.BindToDevice(int(fd), dev)
			}
		})
		if err != nil {
			return err
		}
		return serr
	}
}

// listenSvcUDP opens a socket on an address, or on every address of a family. share
// allows other listeners on the same address (reusePort).
func listenSvcUDP(at netip.AddrPort, dev string, share bool) (net.PacketConn, error) {
	v6 := at.Addr().Is6()
	lc := net.ListenConfig{Control: func(_, _ string, c syscall.RawConn) error {
		var serr error
		err := c.Control(func(fd uintptr) {
			if v6 {
				serr = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IPV6, syscall.IPV6_RECVPKTINFO, 1)
			} else {
				serr = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IP, syscall.IP_PKTINFO, 1)
			}
			if serr == nil && share {
				serr = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, soReusePort, 1)
			}
			if serr == nil && dev != "" {
				serr = syscall.BindToDevice(int(fd), dev)
			}
		})
		if err != nil {
			return err
		}
		return serr
	}}
	network := "udp4"
	if v6 {
		network = "udp6"
	}
	pc, err := lc.ListenPacket(context.Background(), network, at.String())
	if err != nil {
		return nil, err
	}
	return &svcConn{UDPConn: pc.(*net.UDPConn), v6: v6, dev: dev}, nil
}

func (c *svcConn) ReadFrom(buf []byte) (int, net.Addr, error) {
	oob := make([]byte, 128)
	n, oobn, _, src, err := c.UDPConn.ReadMsgUDP(buf, oob)
	if err != nil {
		return 0, nil, err
	}
	msgs, _ := syscall.ParseSocketControlMessage(oob[:oobn])
	return n, c.source(src, msgs), nil
}

// source is a datagram's sender with the address and VRF it asked, from its control messages.
func (c *svcConn) source(src *net.UDPAddr, msgs []syscall.SocketControlMessage) *svcAddr {
	a := &svcAddr{UDPAddr: src, vrf: c.dev}
	in := 0
	for _, m := range msgs {
		switch {
		case !c.v6 && m.Header.Level == syscall.IPPROTO_IP && m.Header.Type == syscall.IP_PKTINFO && len(m.Data) >= syscall.SizeofInet4Pktinfo:
			pi := (*syscall.Inet4Pktinfo)(unsafe.Pointer(&m.Data[0]))
			// Spec_dst: the address asked, or ours on the link when that was a broadcast
			a.local, in = netip.AddrFrom4(pi.Spec_dst), int(pi.Ifindex)
		case c.v6 && m.Header.Level == syscall.IPPROTO_IPV6 && m.Header.Type == syscall.IPV6_PKTINFO && len(m.Data) >= syscall.SizeofInet6Pktinfo:
			pi := (*syscall.Inet6Pktinfo)(unsafe.Pointer(&m.Data[0]))
			a.local, in = netip.AddrFrom16(pi.Addr), int(pi.Ifindex)
		}
	}
	if a.local.IsUnspecified() || a.local.IsMulticast() {
		a.local = netip.Addr{}
	}
	if src.IP.IsLinkLocalUnicast() && c.v6 {
		return a // the zone of the client's address names the link
	}
	if c.dev == "" && in != 0 {
		// bound to no device: the answer is routed in the VRF the question came from
		a.ifindex, a.vrf = svcMasters.vrfOf(in)
	}
	return a
}

func (c *svcConn) WriteTo(b []byte, to net.Addr) (int, error) {
	a, ok := to.(*svcAddr)
	if !ok {
		return c.UDPConn.WriteTo(b, to)
	}
	n, _, err := c.UDPConn.WriteMsgUDP(b, c.replyInfo(a), a.UDPAddr)
	return n, err
}

// replyInfo is the control message that sends an answer from the address asked, in its VRF.
func (c *svcConn) replyInfo(a *svcAddr) []byte {
	var cm []byte
	if a.local.IsValid() || a.ifindex != 0 {
		size, level, typ := syscall.SizeofInet4Pktinfo, syscall.IPPROTO_IP, syscall.IP_PKTINFO
		if c.v6 {
			size, level, typ = syscall.SizeofInet6Pktinfo, syscall.IPPROTO_IPV6, syscall.IPV6_PKTINFO
		}
		cm = make([]byte, syscall.CmsgSpace(size))
		h := (*syscall.Cmsghdr)(unsafe.Pointer(&cm[0]))
		h.Level, h.Type = int32(level), int32(typ)
		h.SetLen(syscall.CmsgLen(size))
		if c.v6 {
			pi := (*syscall.Inet6Pktinfo)(unsafe.Pointer(&cm[syscall.CmsgLen(0)]))
			pi.Ifindex = uint32(a.ifindex)
			if a.local.IsValid() {
				pi.Addr = a.local.As16()
			}
		} else {
			pi := (*syscall.Inet4Pktinfo)(unsafe.Pointer(&cm[syscall.CmsgLen(0)]))
			pi.Ifindex = int32(a.ifindex)
			if a.local.IsValid() {
				pi.Spec_dst = a.local.As4()
			}
		}
	}
	return cm
}

// vrfMasterCache maps an interface to the VRF it is in. Datagrams on unbound sockets
// ask it, so the kernel's link list is read at most once a second, and again after
// five seconds.
type vrfMasterCache struct {
	mu   sync.Mutex
	at   time.Time
	vrf  map[int]int    // ifindex -> ifindex of its VRF device (itself, for the device)
	name map[int]string // VRF devices
	seen map[int]bool
}

var svcMasters vrfMasterCache

func (c *vrfMasterCache) vrfOf(ifindex int) (int, string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if age := time.Since(c.at); age > 5*time.Second || age > time.Second && !c.seen[ifindex] {
		c.read()
	}
	v := c.vrf[ifindex]
	return v, c.name[v]
}

// devices are the names of the VRF devices the kernel has, as of at most a second ago.
func (c *vrfMasterCache) devices() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	if time.Since(c.at) > time.Second {
		c.read()
	}
	var out []string
	for idx, n := range c.name {
		if c.vrf[idx] == idx && n != "" {
			out = append(out, n)
		}
	}
	slices.Sort(out)
	return out
}

func vrfDeviceNames() []string { return svcMasters.devices() }

func (c *vrfMasterCache) read() {
	data, err := syscall.NetlinkRIB(syscall.RTM_GETLINK, syscall.AF_UNSPEC)
	if err != nil {
		return
	}
	msgs, err := syscall.ParseNetlinkMessage(data)
	if err != nil {
		return
	}
	c.at, c.vrf, c.name, c.seen = time.Now(), map[int]int{}, map[int]string{}, map[int]bool{}
	master := map[int]int{}
	for i := range msgs {
		m := &msgs[i]
		if m.Header.Type != syscall.RTM_NEWLINK || len(m.Data) < syscall.SizeofIfInfomsg {
			continue
		}
		idx := int(int32(binary.NativeEndian.Uint32(m.Data[4:])))
		c.seen[idx] = true
		attrs, err := syscall.ParseNetlinkRouteAttr(m)
		if err != nil {
			continue
		}
		name := ""
		for _, a := range attrs {
			switch {
			case a.Attr.Type == syscall.IFLA_IFNAME:
				name = string(a.Value[:max(len(a.Value)-1, 0)])
			case a.Attr.Type == syscall.IFLA_MASTER && len(a.Value) >= 4:
				master[idx] = int(binary.NativeEndian.Uint32(a.Value))
			}
		}
		if linkKind(m.Data[syscall.SizeofIfInfomsg:]) == "vrf" {
			c.vrf[idx], c.name[idx] = idx, name
		}
	}
	for idx, m := range master {
		if c.name[m] != "" {
			c.vrf[idx] = m
		}
	}
}
