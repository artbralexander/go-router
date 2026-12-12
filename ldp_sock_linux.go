package main

import (
	"context"
	"net"
	"net/netip"
	"sort"
	"syscall"
	"time"
)

// LDP's sockets: UDP 646 per interface for link hellos, one more on the
// transport address for targeted hellos, and TCP 646 for sessions.

type linuxLDPNet struct{}

func newLDPNet() ldpNet { return linuxLDPNet{} }

type linuxHello struct{ c *net.UDPConn }

func (h linuxHello) Send(dst netip.Addr, b []byte) error {
	_, err := h.c.WriteToUDPAddrPort(b, netip.AddrPortFrom(dst, ldpPort))
	return err
}

func (h linuxHello) Recv(b []byte) (int, netip.Addr, error) {
	n, from, err := h.c.ReadFromUDPAddrPort(b)
	return n, from.Addr().Unmap(), err
}

func (h linuxHello) Close() error { return h.c.Close() }

func (linuxLDPNet) OpenHello(ifname string, local netip.Addr) (ldpHelloConn, error) {
	var ifc *net.Interface
	if ifname != "" {
		var err error
		if ifc, err = net.InterfaceByName(ifname); err != nil {
			return nil, err
		}
		// accept labelled packets here; the interface may have been created late
		if err := writeSysctl("net/mpls/conf/"+ifname+"/input", "1"); err != nil {
			return nil, err
		}
	}
	lc := net.ListenConfig{Control: func(_, _ string, c syscall.RawConn) error {
		var serr error
		err := c.Control(func(fd uintptr) {
			f := int(fd)
			if serr = syscall.SetsockoptInt(f, syscall.SOL_SOCKET, syscall.SO_REUSEADDR, 1); serr != nil {
				return
			}
			_ = syscall.SetsockoptInt(f, syscall.IPPROTO_IP, syscall.IP_TOS, 0xc0)
			if ifc != nil {
				serr = syscall.BindToDevice(f, ifname)
			}
		})
		if err != nil {
			return err
		}
		return serr
	}}
	bind := netip.IPv4Unspecified()
	if ifc == nil {
		bind = local
	}
	pc, err := lc.ListenPacket(context.Background(), "udp4", netip.AddrPortFrom(bind, ldpPort).String())
	if err != nil {
		return nil, err
	}
	u := pc.(*net.UDPConn)
	if ifc != nil {
		rc, err := u.SyscallConn()
		if err != nil {
			u.Close()
			return nil, err
		}
		var serr error
		err = rc.Control(func(fd uintptr) {
			f := int(fd)
			mreq := &syscall.IPMreqn{Multiaddr: ldpAllRouters.As4(), Ifindex: int32(ifc.Index)}
			if serr = syscall.SetsockoptIPMreqn(f, syscall.IPPROTO_IP, syscall.IP_ADD_MEMBERSHIP, mreq); serr != nil {
				return
			}
			out := &syscall.IPMreqn{Address: local.As4(), Ifindex: int32(ifc.Index)}
			if serr = syscall.SetsockoptIPMreqn(f, syscall.IPPROTO_IP, syscall.IP_MULTICAST_IF, out); serr != nil {
				return
			}
			_ = syscall.SetsockoptInt(f, syscall.IPPROTO_IP, syscall.IP_MULTICAST_TTL, 1)
			_ = syscall.SetsockoptInt(f, syscall.IPPROTO_IP, syscall.IP_MULTICAST_LOOP, 0)
		})
		if err == nil {
			err = serr
		}
		if err != nil {
			u.Close()
			return nil, err
		}
	}
	return linuxHello{u}, nil
}

// Listen accepts sessions on any address: the transport address may be added
// to its interface after the router starts.
func (linuxLDPNet) Listen(netip.Addr) (net.Listener, error) {
	var lc net.ListenConfig
	lc.SetMultipathTCP(false) // MPTCP sockets reject TCP MD5 keys
	return lc.Listen(context.Background(), "tcp4", "0.0.0.0:646")
}

func (linuxLDPNet) Dial(ctx context.Context, local, remote netip.Addr, password string) (net.Conn, error) {
	d := net.Dialer{Timeout: 8 * time.Second, LocalAddr: &net.TCPAddr{IP: local.AsSlice()},
		Control: bgpDialControl("", remote, password, 0, 0)}
	return d.DialContext(ctx, "tcp4", netip.AddrPortFrom(remote, ldpPort).String())
}

func (linuxLDPNet) SetMD5(ln net.Listener, peer netip.Addr, password string) error {
	return listenerMD5(ln, peer, password)
}

func (linuxLDPNet) Interface(name string) (int, bool, []netip.Addr) {
	ifc, err := net.InterfaceByName(name)
	if err != nil {
		return 0, false, nil
	}
	up := ifc.Flags&net.FlagUp != 0 && ifc.Flags&net.FlagRunning != 0
	return ifc.Index, up, ipv4Addrs([]net.Interface{*ifc})
}

func (linuxLDPNet) Addresses() []netip.Addr {
	ifs, err := net.Interfaces()
	if err != nil {
		return nil
	}
	return ipv4Addrs(ifs)
}

func ipv4Addrs(ifs []net.Interface) []netip.Addr {
	var out []netip.Addr
	for _, i := range ifs {
		if i.Flags&net.FlagUp == 0 {
			continue
		}
		addrs, _ := i.Addrs()
		for _, a := range addrs {
			if n, ok := a.(*net.IPNet); ok {
				if ip, ok := netip.AddrFromSlice(n.IP.To4()); ok && !ip.IsLoopback() {
					out = append(out, ip)
				}
			}
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Less(out[j]) })
	return out
}
