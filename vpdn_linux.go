package main

// The kernel's part of L2TP version 2 (docs/l2tp.md): a connected UDP socket per tunnel,
// which the kernel's l2tp code takes the data packets from, PPPoX sockets for the tunnel
// and its sessions, pppd with its pppol2tp plugin at an LNS, and at a LAC a bridge
// between the PPP channels of PPPoE and L2TP (Linux 5.11 and later).

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"sync"
	"syscall"
	"time"
	"unsafe"
)

const (
	afPPPOX       = 24
	pxProtoOE     = 0
	pxProtoOL2TP  = 1
	solPPPOL2TP   = 273
	pppol2tpRxSeq = 2
	pppol2tpTxSeq = 3
	pppol2tpLNS   = 4

	pppiocBridgeChan   = 0x40047435
	pppiocUnbridgeChan = 0x7436
	pppiocGetChan      = 0x80047437
	pppiocAttachChan   = 0x40047438
)

type linuxVPDN struct{}

func newVPDNKernel() vpdnKernel { return linuxVPDN{} }

type linuxVPDNListener struct{ net.PacketConn }

func (linuxVPDN) Listen(vrf string, recv func(l2tp2Path, []byte), failed func(error)) (vpdnListener, error) {
	c, err := listenSvcUDP(netip.AddrPortFrom(netip.IPv4Unspecified(), l2tpPort), vrf, true)
	if err != nil {
		return nil, err
	}
	go func() {
		buf := make([]byte, 65536)
		for {
			n, from, err := c.ReadFrom(buf)
			if err != nil {
				if !errors.Is(err, net.ErrClosed) {
					failed(err)
				}
				return
			}
			a, ok := from.(*svcAddr)
			if !ok || a.vrf != vrf || !a.local.IsValid() { // of a VRF that no group is in
				continue
			}
			ap := a.AddrPort()
			recv(l2tp2Path{VRF: vrf, Local: a.local, Remote: netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())}, buf[:n])
		}
	}()
	return linuxVPDNListener{c}, nil
}

func (l linuxVPDNListener) Send(p l2tp2Path, b []byte) error {
	_, err := l.WriteTo(b, &svcAddr{UDPAddr: net.UDPAddrFromAddrPort(p.Remote), local: p.Local})
	return err
}

func (l linuxVPDNListener) Close() { _ = l.PacketConn.Close() }

func (linuxVPDN) Source(vrf string, to netip.Addr) (netip.Addr, error) {
	d := net.Dialer{Control: func(_, _ string, c syscall.RawConn) (err error) {
		if vrf != "" {
			cerr := c.Control(func(fd uintptr) { err = syscall.BindToDevice(int(fd), vrf) })
			err = errors.Join(err, cerr)
		}
		return err
	}}
	c, err := d.Dial("udp4", netip.AddrPortFrom(to, l2tpPort).String())
	if err != nil {
		return netip.Addr{}, fmt.Errorf("no route to %s: %w", to, err)
	}
	defer c.Close()
	return c.LocalAddr().(*net.UDPAddr).AddrPort().Addr().Unmap(), nil
}

type linuxVPDNTunnel struct {
	info l2tp2TunInfo
	sock *sockFD
	mgmt int
}

func l2tpSetsockopt(fd, level, opt, v int) error { return syscall.SetsockoptInt(fd, level, opt, v) }

// connectPPPOX makes a PPPoX socket and connects it.
func connectPPPOX(typ, proto int, sa []byte) (int, error) {
	fd, err := syscall.Socket(afPPPOX, typ|syscall.SOCK_CLOEXEC, proto)
	if err != nil {
		return -1, err
	}
	if _, _, e := syscall.Syscall(syscall.SYS_CONNECT, uintptr(fd), uintptr(unsafe.Pointer(&sa[0])), uintptr(len(sa))); e != 0 {
		syscall.Close(fd)
		return -1, e
	}
	return fd, nil
}

// pppol2tpAddr is a struct sockaddr_pppol2tp. Session 0 stands for the tunnel.
func pppol2tpAddr(fd int, peer netip.AddrPort, tunnel, session, peerTunnel, peerSession uint16) []byte {
	b := binary.NativeEndian.AppendUint16(nil, afPPPOX)
	b = binary.NativeEndian.AppendUint32(b, pxProtoOL2TP)
	b = binary.NativeEndian.AppendUint32(b, 0) // pid: unused
	b = binary.NativeEndian.AppendUint32(b, uint32(fd))
	b = binary.NativeEndian.AppendUint16(b, syscall.AF_INET)
	b = binary.BigEndian.AppendUint16(b, peer.Port())
	b = append(b, peer.Addr().AsSlice()...)
	b = append(b, make([]byte, 8)...)
	for _, v := range []uint16{tunnel, session, peerTunnel, peerSession} {
		b = binary.NativeEndian.AppendUint16(b, v)
	}
	return b
}

func (linuxVPDN) Tunnel(t l2tp2TunInfo, recv func(l2tp2Path, []byte)) (vpdnTunnel, error) {
	fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_DGRAM|syscall.SOCK_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	err = func() error {
		if err := l2tpSetsockopt(fd, syscall.SOL_SOCKET, soReusePort, 1); err != nil {
			return err
		}
		if t.Path.VRF != "" {
			if err := syscall.BindToDevice(fd, t.Path.VRF); err != nil {
				return err
			}
		}
		if err := syscall.Bind(fd, &syscall.SockaddrInet4{Port: l2tpPort, Addr: t.Path.Local.As4()}); err != nil {
			return fmt.Errorf("bind to %s: %w", t.Path.Local, err)
		}
		return syscall.Connect(fd, &syscall.SockaddrInet4{Port: int(t.Path.Remote.Port()), Addr: t.Path.Remote.Addr().As4()})
	}()
	if err != nil {
		syscall.Close(fd)
		return nil, err
	}
	sa := pppol2tpAddr(fd, t.Path.Remote, t.ID, 0, t.PeerID, 0)
	mgmt, err := connectPPPOX(syscall.SOCK_DGRAM, pxProtoOL2TP, sa)
	if err != nil {
		_ = exec.Command("modprobe", "l2tp_ppp").Run()
		mgmt, err = connectPPPOX(syscall.SOCK_DGRAM, pxProtoOL2TP, sa)
	}
	if err != nil {
		syscall.Close(fd)
		return nil, fmt.Errorf("the kernel has no PPP over L2TP (module l2tp_ppp): %w", err)
	}
	s, err := newSockFD(fd)
	if err != nil {
		syscall.Close(mgmt)
		return nil, err
	}
	go func() {
		buf := make([]byte, 65536)
		for {
			n, from, err := s.recvfrom(buf)
			if err != nil {
				if errors.Is(err, os.ErrClosed) || errors.Is(err, syscall.EBADF) {
					return
				}
				time.Sleep(10 * time.Millisecond) // an ICMP error of the peer
				continue
			}
			p := t.Path
			if a, ok := from.(*syscall.SockaddrInet4); ok {
				p.Remote = netip.AddrPortFrom(netip.AddrFrom4(a.Addr), uint16(a.Port))
			}
			recv(p, buf[:n])
		}
	}()
	return &linuxVPDNTunnel{t, s, mgmt}, nil
}

func (t *linuxVPDNTunnel) Send(b []byte) error {
	return t.sock.write(func(fd int) error { _, err := syscall.Write(fd, b); return err })
}

func (t *linuxVPDNTunnel) Close() {
	syscall.Close(t.mgmt)
	_ = t.sock.Close() // the tunnel ends with it
}

// session connects the socket of one session.
func (t *linuxVPDNTunnel) session(s l2tp2SessInfo) (fd int, err error) {
	err = t.sock.control(func(tfd int) (e error) {
		fd, e = connectPPPOX(syscall.SOCK_DGRAM, pxProtoOL2TP, pppol2tpAddr(tfd, t.info.Path.Remote, s.Tunnel, s.Session, s.PeerTunnel, s.PeerSession))
		return e
	})
	if err != nil {
		return -1, fmt.Errorf("the kernel's session: %w", err)
	}
	set := func(opt int) {
		if err == nil {
			err = l2tpSetsockopt(fd, solPPPOL2TP, opt, 1)
		}
	}
	if s.Accept {
		set(pppol2tpLNS)
	}
	if s.Seq {
		set(pppol2tpTxSeq)
	}
	if err != nil {
		syscall.Close(fd)
		return -1, fmt.Errorf("the kernel's session: %w", err)
	}
	return fd, nil
}

func (t *linuxVPDNTunnel) PPP(s l2tp2SessInfo, args []string, done func(error)) (func(), error) {
	pppd, err := exec.LookPath("pppd")
	if err != nil {
		return nil, err
	}
	fd, err := t.session(s)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), "pppol2tp")
	defer f.Close() // pppd has its own copy
	args = append([]string{"nodetach", "plugin", "pppol2tp.so", "pppol2tp", "3"}, args...)
	cmd := exec.Command(pppd, args...)
	cmd.ExtraFiles = []*os.File{f}
	cmd.Stdout, cmd.Stderr = os.Stderr, os.Stderr
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	ended := make(chan struct{})
	go func() {
		err := cmd.Wait()
		close(ended)
		done(err)
	}()
	var once sync.Once
	return func() {
		once.Do(func() {
			_ = cmd.Process.Signal(syscall.SIGTERM)
			go func() {
				select {
				case <-ended:
				case <-time.After(5 * time.Second):
					_ = cmd.Process.Kill()
				}
			}()
		})
	}, nil
}

func pppIoctl(fd int, req uintptr, v *int32) error {
	if _, _, e := syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), req, uintptr(unsafe.Pointer(v))); e != 0 {
		return e
	}
	return nil
}

func (t *linuxVPDNTunnel) Bridge(s l2tp2SessInfo, p vpdnCall) (func(), error) {
	var fds []int
	closeAll := func() {
		for _, fd := range fds {
			syscall.Close(fd)
		}
	}
	fail := func(what string, err error) (func(), error) {
		closeAll()
		return nil, fmt.Errorf("%s: %w", what, err)
	}
	// struct sockaddr_pppox for PPPoE: the session number in network order
	sa := binary.NativeEndian.AppendUint16(nil, afPPPOX)
	sa = binary.NativeEndian.AppendUint32(sa, pxProtoOE)
	sa = binary.BigEndian.AppendUint16(sa, p.SID)
	sa = append(sa, p.MAC...)
	sa = append(sa, append([]byte(p.Iface), make([]byte, 16-len(p.Iface))...)...)
	oe, err := connectPPPOX(syscall.SOCK_STREAM, pxProtoOE, sa)
	if err != nil {
		return fail("the kernel's PPPoE session", err)
	}
	fds = append(fds, oe)
	l2, err := t.session(s)
	if err != nil {
		return fail("l2tp", err)
	}
	fds = append(fds, l2)
	var chans [2]int32
	for i, fd := range []int{oe, l2} {
		if err := pppIoctl(fd, pppiocGetChan, &chans[i]); err != nil {
			return fail("PPP channel", err)
		}
	}
	ppp, err := syscall.Open("/dev/ppp", syscall.O_RDWR|syscall.O_CLOEXEC, 0)
	if err != nil {
		return fail("/dev/ppp", err)
	}
	fds = append([]int{ppp}, fds...)
	if err := pppIoctl(ppp, pppiocAttachChan, &chans[0]); err != nil {
		return fail("PPP channel", err)
	}
	if err := pppIoctl(ppp, pppiocBridgeChan, &chans[1]); err != nil {
		return fail("bridging PPP channels needs Linux 5.11 or later", err)
	}
	var once sync.Once
	return func() {
		once.Do(func() {
			_ = pppIoctl(ppp, pppiocUnbridgeChan, nil)
			closeAll()
		})
	}, nil
}

// pppPeers are the IPv4 addresses at the far ends of point-to-point devices, by ifindex.
// net.Interface.Addrs omits them.
func pppPeers() map[int]netip.Addr {
	data, err := syscall.NetlinkRIB(syscall.RTM_GETADDR, syscall.AF_INET)
	if err != nil {
		return nil
	}
	msgs, err := syscall.ParseNetlinkMessage(data)
	if err != nil {
		return nil
	}
	out := map[int]netip.Addr{}
	for _, m := range msgs {
		if m.Header.Type != syscall.RTM_NEWADDR || len(m.Data) < syscall.SizeofIfAddrmsg || m.Data[0] != syscall.AF_INET {
			continue
		}
		attrs, _ := syscall.ParseNetlinkRouteAttr(&m)
		for _, a := range attrs {
			if a.Attr.Type == syscall.IFA_ADDRESS {
				if peer, ok := netip.AddrFromSlice(a.Value); ok {
					out[int(binary.NativeEndian.Uint32(m.Data[4:8]))] = peer
				}
			}
		}
	}
	return out
}

func (linuxVPDN) Prepare(p PPPoEConfig, base string) (string, error) {
	if _, err := os.Stat("/dev/ppp"); err != nil {
		return "", err
	}
	if _, err := exec.LookPath("pppd"); err != nil {
		return "", err
	}
	return p.writeOptions(base)
}

func (linuxVPDN) IPv6(ctx context.Context, p PPPoEConfig) {
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	next, servers := map[int]time.Time{}, map[int]func(){}
	defer func() {
		for _, stop := range servers {
			stop()
		}
	}()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-tick.C:
			p.refreshIPv6(next, servers, now)
		}
	}
}
