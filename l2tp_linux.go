//go:build linux

package main

import (
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unsafe"
)

// L2TPv3 on Linux: the raw socket of the control protocol, and the data path, which is
// the kernel's own (l2tp_ip and l2tp_eth). Each pseudowire has a kernel tunnel of its
// own with one session, so that its ToS and TTL are its own; the tunnel's socket is
// ours, so the kernel removes both when the router dies. The session's device is
// <pw>t, cross-connected to the outer end of the pseudowire's veth pair (l2vpn_linux.go),
// so everything beyond it is as with MPLS.

const (
	l2tpSessMTU   = 9216       // never the limit; the outer packet is fragmented
	pwVLANPopPrio = 0xc0f0     // before the cross-connect
	tcEgressAt    = 0xfffffff3 // clsact egress
	l2tpDevWait   = 2 * time.Second
)

// ---------------------------------------------------------------- control socket

type l2tpRawSock struct {
	s *sockFD
}

// openL2TPSocket opens the control socket of a path: bound to the local address and
// connected to the peer, so that the kernel passes on nothing from anybody else.
func openL2TPSocket(path l2tpPath, recv func([]byte)) (l2tpSock, error) {
	s, err := l2tpRawSocket(path, l2tpCtlFilter)
	if err != nil {
		return nil, err
	}
	go func() {
		buf := make([]byte, 65536)
		for {
			n, _, ifindex, _, _, err := shamRecv(s, buf)
			if errors.Is(err, os.ErrClosed) {
				return
			}
			if err != nil { // an ICMP error of the peer
				time.Sleep(20 * time.Millisecond)
				continue
			}
			if n < 24 || path.VRF == "" && ifindex > 0 && l2linkMaster(ifindex) != 0 {
				continue // a socket outside VRFs hears them too
			}
			if ihl := int(buf[0]&0xf) * 4; ihl >= 20 && n >= ihl+4 {
				recv(buf[ihl+4 : n])
			}
		}
	}()
	return &l2tpRawSock{s}, nil
}

func l2tpRawSocket(path l2tpPath, filter [][4]uint32) (*sockFD, error) {
	fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_RAW|syscall.SOCK_CLOEXEC, ipprotoL2TP)
	if err != nil {
		return nil, fmt.Errorf("raw socket: %w", err)
	}
	var prog []syscall.SockFilter
	for _, f := range filter {
		prog = append(prog, syscall.SockFilter{Code: uint16(f[0]), Jt: uint8(f[1]), Jf: uint8(f[2]), K: f[3]})
	}
	err = func() error {
		if err := syscall.AttachLsf(fd, prog); err != nil {
			return fmt.Errorf("socket filter: %w", err)
		}
		if path.VRF != "" {
			if err := syscall.BindToDevice(fd, path.VRF); err != nil {
				return fmt.Errorf("bind to vrf %s: %w", path.VRF, err)
			}
		}
		for _, o := range [][2]int{{syscall.IP_TOS, 0xc0}, {syscall.IP_PKTINFO, 1}} {
			if err := syscall.SetsockoptInt(fd, syscall.IPPROTO_IP, o[0], o[1]); err != nil {
				return fmt.Errorf("setsockopt %d: %w", o[0], err)
			}
		}
		if err := syscall.Bind(fd, &syscall.SockaddrInet4{Addr: path.Local.As4()}); err != nil {
			return fmt.Errorf("bind to %s: %w", path.Local, err)
		}
		if err := syscall.Connect(fd, &syscall.SockaddrInet4{Addr: path.Remote.As4()}); err != nil {
			return fmt.Errorf("no route to %s: %w", path.Remote, err)
		}
		return nil
	}()
	if err != nil {
		syscall.Close(fd)
		return nil, err
	}
	return newSockFD(fd)
}

func (r *l2tpRawSock) Send(b []byte) error {
	p := append(make([]byte, 4, 4+len(b)), b...)
	return r.s.control(func(fd int) error { // does not wait: a lost message is repeated
		_, err := syscall.Write(fd, p)
		return err
	})
}

func (r *l2tpRawSock) Close() error { return r.s.Close() }

// ---------------------------------------------------------------- data path

// l2tpKernel is a pseudowire's session in the kernel.
type l2tpKernel struct {
	plan   l2tpDPPlan // as configured, also while it is down (the packet filter)
	up     bool
	tunnel uint32
	fd     int // the tunnel's socket
	pmtu   *sockFD
	dev    int // ifindex of <pw>t
	saved  l2PWCounters
}

// l2tpGenl opens the kernel's l2tp family, loading the modules when needed.
func (d *linuxL2DP) l2tpGenl() error {
	if d.gen != nil {
		return nil
	}
	gen, err := newNLSockProto(syscall.NETLINK_GENERIC)
	if err != nil {
		return err
	}
	for try := 0; ; try++ {
		reply, err := gen.query(genlIDCtrl, genlGetFamilyBody(l2tpGenlName))
		if err == nil {
			if d.l2tpFam, err = genlFamilyID(reply); err == nil {
				d.gen = gen
				return nil
			}
		}
		if try > 0 {
			gen.Close()
			return fmt.Errorf("l2vpn: the kernel has no L2TPv3 (modules l2tp_netlink, l2tp_eth and l2tp_ip): %w", err)
		}
		for _, m := range []string{"l2tp_netlink", "l2tp_eth", "l2tp_ip"} {
			_ = exec.Command("modprobe", m).Run()
		}
	}
}

// setL2TP brings the kernel's session of a pseudowire in line with its plan.
func (d *linuxL2DP) setL2TP(st *l2pwState, p l2PWPlan, outer int) error {
	k := st.l2tp
	if k == nil { // it may have been an MPLS pseudowire before
		if st.rxLabel != 0 {
			_ = bpfMapOp(bpfMapDelete, d.rx, l2key(st.rxLabel), nil)
			st.rxLabel = 0
		}
		_ = bpfMapOp(bpfMapDelete, d.tx, l2key(uint32(outer)), nil)
		_ = l2tcDetach(d.nl, outer, pwEncName)
		k = &l2tpKernel{fd: -1}
		st.l2tp = k
	}
	dev := p.Name + "t"
	idx, derr := ifIndex(dev)
	same := k.up && k.plan == *p.L2TP && derr == nil && idx == k.dev
	if k.up && (!p.Up || !same) {
		d.stopL2TP(p.Name, st)
	}
	k.plan = *p.L2TP
	if err := d.l2tpGuard(); err != nil {
		return err
	}
	if !p.Up || k.up {
		return d.l2tpPatch(k, outer)
	}
	if err := d.startL2TP(k, dev); err != nil {
		d.stopL2TP(p.Name, st)
		return fmt.Errorf("l2vpn: %s: %w", p.Name, err)
	}
	return d.l2tpPatch(k, outer)
}

// l2tpPatch joins the session's device and the pseudowire's outer end.
func (d *linuxL2DP) l2tpPatch(k *l2tpKernel, outer int) error {
	if !k.up {
		return nil
	}
	if err := bpfMapOp(bpfMapUpdate, d.xc, l2key(uint32(outer)), l2key(uint32(k.dev))); err != nil {
		return fmt.Errorf("l2vpn: l2tp cross-connect: %w", err)
	}
	if err := bpfMapOp(bpfMapUpdate, d.xc, l2key(uint32(k.dev)), l2key(uint32(outer))); err != nil {
		return fmt.Errorf("l2vpn: l2tp cross-connect: %w", err)
	}
	for _, i := range []int{outer, k.dev} {
		if err := tcAttachIngress(d.nl, i, d.xcp, pwXCName); err != nil {
			return fmt.Errorf("l2vpn: l2tp cross-connect: %w", err)
		}
	}
	return nil
}

func (d *linuxL2DP) startL2TP(k *l2tpKernel, dev string) error {
	if err := d.l2tpGenl(); err != nil {
		return err
	}
	if _, err := ifIndex(dev); err == nil {
		return fmt.Errorf("an interface %s exists already", dev)
	}
	d.l2tpNext++
	if d.l2tpNext == 0 {
		d.l2tpNext = 1
	}
	k.tunnel = d.l2tpNext
	fd, err := l2tpTunnelSocket(&k.plan, k.tunnel)
	if err != nil {
		return err
	}
	k.fd, k.up = fd, true
	if k.plan.DF { // the kernel learns the path MTU through a raw socket of the protocol
		if k.pmtu, err = l2tpRawSocket(k.plan.Path, [][4]uint32{{0x06, 0, 0, 0}}); err != nil {
			return err
		}
	}
	if err := d.gen.request(d.l2tpFam, 0, l2tpTunnelBody(k.tunnel, fd)); err != nil {
		return fmt.Errorf("l2tp tunnel: %w", err)
	}
	// a session that was deleted a moment ago can still hold its ID
	for end := time.Now().Add(l2tpDevWait); ; time.Sleep(20 * time.Millisecond) {
		err = d.gen.request(d.l2tpFam, 0, l2tpSessionBody(k.tunnel, dev, &k.plan))
		if !errors.Is(err, syscall.EEXIST) || time.Now().After(end) {
			break
		}
	}
	if err != nil {
		return fmt.Errorf("l2tp session %d: %w", k.plan.LocalSID, err)
	}
	if k.dev, err = ifIndex(dev); err != nil {
		return err
	}
	if err := d.nl.request(syscall.RTM_NEWLINK, 0, linkAliasBody(k.dev, l2vpnAlias)); err != nil {
		return fmt.Errorf("mark %s: %w", dev, err)
	}
	if err := l2nlSetMTU(d.nl, k.dev, l2tpSessMTU); err != nil {
		return fmt.Errorf("%s mtu: %w", dev, err)
	}
	l2NoIPv6(d.nl, k.dev)
	if tci := k.plan.PushVLAN; tci != 0 {
		if err := d.l2tpVLAN(k.dev, tci); err != nil {
			return err
		}
	}
	return l2nlSetUp(d.nl, k.dev, true)
}

// l2tpVLAN attaches the tag programs of a VLAN pseudowire. The filters keep them loaded.
func (d *linuxL2DP) l2tpVLAN(dev int, tci uint16) error {
	for _, x := range []struct {
		asm    *bpfAsm
		name   string
		parent uint32
		prio   uint16
	}{{pwVLANPushProgram(tci), pwVLANPushName, tcEgressAt, l2vpnTCPrio}, {pwVLANPopProgram(), pwVLANPopName, tcIngressParent, pwVLANPopPrio}} {
		code, err := x.asm.assemble()
		if err != nil {
			return err
		}
		fd, err := bpfProgNew(bpfProgSchedCl, code, x.name)
		if err != nil {
			return fmt.Errorf("%s: %w", x.name, err)
		}
		err = l2tcAttachAt(d.nl, dev, x.parent, fd, x.name, x.prio, syscall.ETH_P_ALL)
		syscall.Close(fd)
		if err != nil {
			return fmt.Errorf("%s: %w", x.name, err)
		}
	}
	return nil
}

// stopL2TP removes the kernel's session and tunnel, and waits until the device is gone:
// the kernel deletes it later, and the next session needs its name.
func (d *linuxL2DP) stopL2TP(name string, st *l2pwState) {
	k := st.l2tp
	if k == nil || !k.up {
		return
	}
	k.saved = d.l2tpCounters(name, k)
	_ = bpfMapOp(bpfMapDelete, d.xc, l2key(uint32(st.outer)), nil)
	if k.dev != 0 {
		_ = bpfMapOp(bpfMapDelete, d.xc, l2key(uint32(k.dev)), nil)
	}
	_ = l2tcDetach(d.nl, st.outer, pwXCName)
	if d.gen != nil {
		_ = d.gen.request(d.l2tpFam, 0, l2tpDeleteBody(k.tunnel, k.plan.LocalSID))
		_ = d.gen.request(d.l2tpFam, 0, l2tpDeleteBody(k.tunnel, 0))
	}
	if k.fd >= 0 {
		syscall.Close(k.fd)
	}
	if k.pmtu != nil {
		k.pmtu.Close()
	}
	if k.dev != 0 {
		for end := time.Now().Add(l2tpDevWait); time.Now().Before(end); time.Sleep(5 * time.Millisecond) {
			if i, err := ifIndex(name + "t"); err != nil || i != k.dev {
				break
			}
		}
	}
	k.up, k.fd, k.pmtu, k.dev = false, -1, nil, 0
}

// dropL2TP is stopL2TP for a pseudowire that goes away or becomes one over MPLS.
func (d *linuxL2DP) dropL2TP(name string, st *l2pwState) {
	if st == nil || st.l2tp == nil {
		return
	}
	d.stopL2TP(name, st)
	st.l2tp = nil
	if i, err := ifIndex(name + "o"); err == nil && i == st.outer {
		_ = l2tcDetach(d.nl, i, pwXCName)
	}
	if err := d.l2tpGuard(); err != nil {
		d.l2tpNFT = "" // try again at the next change
	}
}

// l2tpGuard loads what goes with the sessions: the packet filter (l2tpNFT) and the
// program that sets the DF bit.
func (d *linuxL2DP) l2tpGuard() error {
	var plans []l2tpDPPlan
	for _, st := range d.pws {
		if st.l2tp != nil {
			plans = append(plans, st.l2tp.plan)
		}
	}
	script := l2tpNFT(plans)
	if script == d.l2tpNFT || d.l2tpNFT == "" && len(plans) == 0 {
		d.l2tpDFSync()
		return nil
	}
	if err := nftRun(script); err != nil {
		return fmt.Errorf("l2vpn: packet filter of the L2TPv3 peers: %w", err)
	}
	d.l2tpNFT = script
	d.l2tpDFSync()
	return nil
}

func (d *linuxL2DP) l2tpCounters(name string, k *l2tpKernel) l2PWCounters {
	c := k.saved
	if !k.up || k.dev == 0 {
		return c
	}
	read := func(f string) uint64 {
		b, _ := os.ReadFile("/sys/class/net/" + name + "t/statistics/" + f)
		n, _ := strconv.ParseUint(strings.TrimSpace(string(b)), 10, 64)
		return n
	}
	c.TxPackets += read("tx_packets")
	c.TxBytes += read("tx_bytes")
	c.TxDropped += read("tx_dropped") + read("tx_errors")
	c.RxPackets += read("rx_packets")
	c.RxBytes += read("rx_bytes")
	c.RxDropped += read("rx_dropped") + read("rx_errors")
	return c
}

// l2tpTunnelSocket opens the socket the kernel's tunnel sends from.
func l2tpTunnelSocket(p *l2tpDPPlan, id uint32) (int, error) {
	fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_DGRAM|syscall.SOCK_CLOEXEC, ipprotoL2TP)
	if err != nil {
		return -1, fmt.Errorf("l2tp socket (module l2tp_ip): %w", err)
	}
	call := func(trap uintptr, sa []byte) error {
		if _, _, e := syscall.Syscall(trap, uintptr(fd), uintptr(unsafe.Pointer(&sa[0])), uintptr(len(sa))); e != 0 {
			return e
		}
		return nil
	}
	err = func() error {
		local := p.Path.Local.As4()
		if p.Path.VRF != "" {
			if err := syscall.BindToDevice(fd, p.Path.VRF); err != nil {
				return fmt.Errorf("bind to vrf %s: %w", p.Path.VRF, err)
			}
			// the kernel looks for the address outside VRFs only: leave the choice to
			// the route, and check it below
			local = [4]byte{}
		}
		if p.TOS != 0 {
			if err := syscall.SetsockoptInt(fd, syscall.IPPROTO_IP, syscall.IP_TOS, p.TOS); err != nil {
				return fmt.Errorf("ip tos: %w", err)
			}
		}
		if p.TTL != 0 {
			if err := syscall.SetsockoptInt(fd, syscall.IPPROTO_IP, syscall.IP_TTL, p.TTL); err != nil {
				return fmt.Errorf("ip ttl: %w", err)
			}
		}
		if err := call(syscall.SYS_BIND, l2tpSockaddr(local, id)); err != nil {
			return fmt.Errorf("bind to %s: %w", p.Path.Local, err)
		}
		if err := call(syscall.SYS_CONNECT, l2tpSockaddr(p.Path.Remote.As4(), id)); err != nil {
			return fmt.Errorf("no route to %s: %w", p.Path.Remote, err)
		}
		if p.Path.VRF != "" {
			var sa [16]byte
			n := uint32(len(sa))
			if _, _, e := syscall.Syscall(syscall.SYS_GETSOCKNAME, uintptr(fd), uintptr(unsafe.Pointer(&sa[0])), uintptr(unsafe.Pointer(&n))); e != 0 {
				return e
			}
			if got := net.IP(sa[4:8]).String(); got != p.Path.Local.String() {
				return fmt.Errorf("in a VRF the kernel sends from %s, the address of the interface toward the peer: use that one as ip local interface", got)
			}
		}
		return nil
	}()
	if err != nil {
		syscall.Close(fd)
		return -1, err
	}
	return fd, nil
}
