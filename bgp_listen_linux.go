package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"syscall"
)

const (
	soReusePort       = 15 // SO_REUSEPORT
	ipv6FreeBind      = 78 // IPV6_FREEBIND, Linux 4.15
	tcpMD5SigExtOpt   = 32 // TCP_MD5SIG_EXT, Linux 4.13
	netlinkSockDiag   = 4  // NETLINK_SOCK_DIAG
	sockDiagByFamily  = 20 // SOCK_DIAG_BY_FAMILY
	bindToDeviceLimit = 16 // IFNAMSIZ
)

// listenBGP opens a listening socket. device binds it to a VRF; share lets it use a port
// that one of the router's own sockets has (openSockets). keys gets the setter for the
// socket's keys before the socket listens. early allows an address that the host does not have
// yet: the small anchor's site ID comes with its tunnel (wg_anchor.go).
func listenBGP(ctx context.Context, addr, device string, share, early bool, keys func(keySetter)) (net.Listener, error) {
	lc := net.ListenConfig{Control: func(network, _ string, c syscall.RawConn) error {
		var serr error
		err := c.Control(func(fd uintptr) {
			if device != "" {
				if serr = syscall.BindToDevice(int(fd), device); serr != nil {
					return
				}
			}
			if share {
				if serr = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, soReusePort, 1); serr != nil {
					return
				}
			}
			if early {
				level, opt := syscall.IPPROTO_IP, syscall.IP_FREEBIND
				if network == "tcp6" {
					level, opt = syscall.IPPROTO_IPV6, ipv6FreeBind
				}
				if serr = syscall.SetsockoptInt(int(fd), level, opt, 1); serr != nil {
					return
				}
			}
			if keys != nil {
				keys(func(p netip.Prefix, k lnKey, remove bool) error {
					return setTCPKey(int(fd), network == "tcp6", p, k, remove)
				})
			}
		})
		return errors.Join(err, serr)
	}}
	lc.SetMultipathTCP(false) // MPTCP sockets reject TCP MD5 keys
	return lc.Listen(ctx, "tcp", addr)
}

// setTCPKey puts the key for an address or range on a socket or removes it.
func setTCPKey(fd int, v6 bool, p netip.Prefix, k lnKey, remove bool) error {
	if k.isAO() {
		return setTCPAO(fd, p, &k.AO, v6, remove)
	}
	pw := k.Password
	if remove {
		pw = ""
	} else if pw == "" {
		return errors.New("tcp md5 key must be 1-80 bytes")
	}
	b, err := tcpMD5Prefix(p, pw, v6)
	if err != nil {
		return err
	}
	opt := tcpMD5SigOpt
	if !p.IsSingleIP() {
		opt = tcpMD5SigExtOpt
	}
	err = setsockoptBytes(fd, syscall.IPPROTO_TCP, opt, b)
	if remove && errors.Is(err, syscall.ENOENT) {
		return nil
	}
	return err
}

// listenerKeySetter sets keys on a socket that is listening.
func listenerKeySetter(ln net.Listener) keySetter {
	return func(p netip.Prefix, k lnKey, remove bool) error {
		tl, ok := ln.(*net.TCPListener)
		if !ok {
			return errors.New("not a TCP listener")
		}
		v6 := tl.Addr().(*net.TCPAddr).IP.To4() == nil
		return onListener(ln, func(fd int) error { return setTCPKey(fd, v6, p, k, remove) })
	}
}

func onListener(ln net.Listener, f func(fd int) error) error {
	tl, ok := ln.(*net.TCPListener)
	if !ok {
		return errors.New("not a TCP listener")
	}
	rc, err := tl.SyscallConn()
	if err != nil {
		return err
	}
	var serr error
	if err := rc.Control(func(fd uintptr) { serr = f(int(fd)) }); err != nil {
		return err
	}
	return serr
}

func setReusePort(ln net.Listener, on bool) error {
	v := 0
	if on {
		v = 1
	}
	return onListener(ln, func(fd int) error { return syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, soReusePort, v) })
}

// connDevice is the device a connection is bound to: with tcp_l3mdev_accept the VRF it
// arrived in, the interface when its addresses are link-local, else none.
func connDevice(c net.Conn) string {
	t, ok := c.(*net.TCPConn)
	if !ok {
		return ""
	}
	rc, err := t.SyscallConn()
	if err != nil {
		return ""
	}
	name := ""
	_ = rc.Control(func(fd uintptr) {
		b := make([]byte, bindToDeviceLimit)
		if n, err := getsockoptBytes(int(fd), syscall.SOL_SOCKET, syscall.SO_BINDTODEVICE, b); err == nil {
			name = string(bytes.TrimRight(b[:n], "\x00"))
		}
	})
	return name
}

// deviceIndex is the index of a network device, 0 when it does not exist.
func deviceIndex(name string) int {
	if b, err := os.ReadFile("/sys/class/net/" + name + "/ifindex"); err == nil {
		if i, err := strconv.Atoi(strings.TrimSpace(string(b))); err == nil {
			return i
		}
	}
	if ifc, err := net.InterfaceByName(name); err == nil {
		return ifc.Index
	}
	return 0
}

// checkMD5Conn asks the kernel (sock_diag) which MD5 key a connection has: an accepted one
// has a key only when its handshake was signed with it.
func checkMD5Conn(c net.Conn, password string) error {
	la, ok1 := c.LocalAddr().(*net.TCPAddr)
	ra, ok2 := c.RemoteAddr().(*net.TCPAddr)
	if !ok1 || !ok2 {
		return errors.New("not a TCP connection")
	}
	idx := 0
	if d := connDevice(c); d != "" {
		if idx = deviceIndex(d); idx == 0 {
			return fmt.Errorf("its device %s is gone", d)
		}
	}
	s, err := newNLSockProto(netlinkSockDiag)
	if err != nil {
		return errKeyUnknown
	}
	defer s.Close()
	b, err := s.query(sockDiagByFamily, inetDiagConnReq(la.AddrPort(), ra.AddrPort(), idx))
	if errors.Is(err, syscall.ENOENT) && !connAlive(c) {
		return errors.New("it was closed")
	}
	if err != nil {
		return errKeyUnknown
	}
	keys, listening, ok := parseDiagMD5(b)
	if !ok {
		return errKeyUnknown
	}
	if listening {
		return errors.New("it was closed") // the kernel fell back to the listener
	}
	for _, k := range keys {
		if k == password {
			return nil
		}
	}
	return errors.New("it is not signed with the neighbor's key")
}

func connAlive(c net.Conn) bool {
	rc, err := c.(*net.TCPConn).SyscallConn()
	if err != nil {
		return false
	}
	state := byte(0)
	_ = rc.Control(func(fd uintptr) {
		b := make([]byte, 8)
		if _, err := getsockoptBytes(int(fd), syscall.IPPROTO_TCP, syscall.TCP_INFO, b); err == nil {
			state = b[0]
		}
	})
	return state == 1 || state == 8 // ESTABLISHED, CLOSE_WAIT
}
