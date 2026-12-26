package main

// Port access control's kernel side: the maps and programs of dot1x_bpf.go over bpf(2)
// and their place on the ports, the EAPOL sockets, links, and a port's VLAN.

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"time"
	"unsafe"
)

type dot1xKernel struct {
	fds  [dmMaps]int
	prog [2]int // ingress, egress
	nl   *nlSock
	out  *sockFD
}

var dot1xHooks = [2]struct {
	name   string
	parent uint32
	make   func([dmMaps]int) *bpfAsm
}{{dot1xProgIn, tcIngressParent, dot1xIngress}, {dot1xProgOut, tcEgressParent, dot1xEgress}}

func openDot1xBackend() (dot1xBackend, error) {
	nl, err := newNLSock()
	if err != nil {
		return nil, err
	}
	k := &dot1xKernel{prog: [2]int{-1, -1}, nl: nl}
	for i := range k.fds {
		k.fds[i] = -1
	}
	return k, nil
}

func (k *dot1xKernel) Load() (err error) {
	defer func() {
		if err != nil {
			k.Close()
		}
	}()
	fd, err := syscall.Socket(syscall.AF_PACKET, syscall.SOCK_RAW|syscall.SOCK_CLOEXEC, 0)
	if err != nil {
		return fmt.Errorf("packet socket: %w", err)
	}
	if k.out, err = newSockFD(fd); err != nil {
		return err
	}
	for i, d := range dot1xMapDefs {
		if k.fds[i], err = bpfMapNewNamed(d.typ, d.key, d.value, d.entries, d.flags, d.name); err != nil {
			k.fds[i] = -1
			return err
		}
	}
	for i, h := range dot1xHooks {
		a := h.make(k.fds)
		a.prune()
		code, err := a.assemble()
		if err != nil {
			return err
		}
		if k.prog[i], err = bpfProgNew(bpfProgSchedCl, code, h.name); err != nil {
			k.prog[i] = -1
			return err
		}
	}
	return nil
}

func (k *dot1xKernel) Index(port string) int { return sysfsIfindex(port) }

func (k *dot1xKernel) Attach(port string) error {
	idx := k.Index(port)
	if idx == 0 {
		return errors.New("no such interface")
	}
	for i, h := range dot1xHooks {
		if err := l2tcAttachAt(k.nl, idx, h.parent, k.prog[i], h.name, dot1xTCPrio, syscall.ETH_P_ALL); err != nil {
			return err
		}
	}
	return nil
}

func (k *dot1xKernel) Attached(port string) bool {
	idx := k.Index(port)
	for _, h := range dot1xHooks {
		if idx == 0 || !l2tcHasAt(k.nl, idx, h.parent, h.name) {
			return false
		}
	}
	return true
}

func (k *dot1xKernel) Detach(port string) {
	if idx := k.Index(port); idx != 0 {
		dot1xDetach(k.nl, port, idx)
	}
}

func dot1xDetach(nl *nlSock, port string, idx int) {
	for _, h := range dot1xHooks {
		if err := l2tcDetachAt(nl, idx, h.parent, h.name); err != nil && !errors.Is(err, syscall.ENODEV) {
			slog.Warn("dot1x: removing the classifier failed", "interface", port, "err", err)
		}
	}
}

func (k *dot1xKernel) Sweep(keep map[string]bool) { dot1xCleanup(k.nl, keep) }

// dot1xCleanupStale opens the ports an earlier run closed, for a router without port
// access control.
func dot1xCleanupStale() {
	nl, err := newNLSock()
	if err != nil {
		return
	}
	defer nl.Close()
	if dot1xCleanup(nl, nil) {
		_ = dot1xRemoveACLs()
		_ = os.Remove(dot1xStateFile)
	}
}

func dot1xCleanup(nl *nlSock, keep map[string]bool) (found bool) {
	ifs, err := net.Interfaces()
	if err != nil {
		return false
	}
	for _, i := range ifs {
		if keep[i.Name] {
			continue
		}
		for _, h := range dot1xHooks {
			if l2tcHasAt(nl, i.Index, h.parent, h.name) {
				dot1xDetach(nl, i.Name, i.Index)
				found = true
				break
			}
		}
	}
	return found
}

func (k *dot1xKernel) Put(m int, key, val []byte) error {
	return bpfMapOp(bpfMapUpdate, k.fds[m], key, val)
}

func (k *dot1xKernel) Get(m int, key []byte) []byte {
	v := make([]byte, dot1xMapDefs[m].value)
	if bpfMapOp(bpfMapLookup, k.fds[m], key, v) != nil {
		return nil
	}
	return v
}

func (k *dot1xKernel) Del(m int, key []byte) error {
	return bpfMapOp(bpfMapDelete, k.fds[m], key, nil)
}

func (k *dot1xKernel) Dump(m int) (out []guardKV, err error) {
	d := dot1xMapDefs[m]
	var prev []byte
	for n := uint32(0); n < 2*d.entries; n++ {
		next := make([]byte, d.key)
		if err := bpfMapOp(bpfMapGetNextKey, k.fds[m], prev, next); err != nil {
			if errors.Is(err, syscall.ENOENT) {
				return out, nil
			}
			return out, err
		}
		if v := k.Get(m, next); v != nil {
			out = append(out, guardKV{next, v})
		}
		prev = next
	}
	return out, nil
}

func (k *dot1xKernel) Now() uint64 { return uint64(monotonicNS()) }

func (k *dot1xKernel) Boot() string {
	b, _ := os.ReadFile("/proc/sys/kernel/random/boot_id")
	return strings.TrimSpace(string(b))
}

func (k *dot1xKernel) Link(port string) (l dot1xLink) {
	read := func(f string) string {
		b, err := os.ReadFile("/sys/class/net/" + port + "/" + f)
		if err != nil {
			return "" // "carrier" of a port that is down
		}
		return strings.TrimSpace(string(b))
	}
	l.Up = read("carrier") == "1"
	_, _ = fmt.Sscan(read("carrier_changes"), &l.Changes)
	l.MAC = sysfsMAC(port)
	return l
}

// sysfsMAC is a port's address. Unlike the carrier it is read without the kernel's lock.
func sysfsMAC(port string) (mac [6]byte) {
	b, _ := os.ReadFile("/sys/class/net/" + port + "/address")
	if hw, err := net.ParseMAC(strings.TrimSpace(string(b))); err == nil && len(hw) == 6 {
		mac = [6]byte(hw)
	}
	return mac
}

// SetVLAN changes the untagged VLAN of a port of the switch and forgets the addresses
// the bridge learned on it. A port that is not in the switch yet gets it from the layer
// 2 unit (dot1xOverlay).
func (k *dot1xKernel) SetVLAN(port string, vlan, voice int) error {
	if _, err := os.Stat("/sys/class/net/" + port + "/brport"); err != nil {
		return nil
	}
	if _, err := execRunner("bridge", "vlan", "add", "dev", port, "vid", fmt.Sprint(vlan), "pvid", "untagged"); err != nil {
		return fmt.Errorf("bridge vlan: %w", err)
	}
	out, err := execRunner("bridge", "-j", "vlan", "show", "dev", port)
	if err != nil {
		return fmt.Errorf("bridge vlan: %w", err)
	}
	var st []struct {
		VLANs []struct{ VLAN, VLANEnd int } `json:"vlans"`
	}
	if err := json.Unmarshal(out, &st); err != nil {
		return fmt.Errorf("bridge vlan: %w", err)
	}
	for _, s := range st {
		for _, v := range s.VLANs {
			for id := v.VLAN; id <= max(v.VLAN, v.VLANEnd); id++ {
				if id == vlan || id == voice {
					continue
				}
				if _, err := execRunner("bridge", "vlan", "del", "dev", port, "vid", fmt.Sprint(id)); err != nil {
					return fmt.Errorf("bridge vlan: %w", err)
				}
			}
		}
	}
	if out, err := exec.Command("ip", "link", "set", "dev", port, "type", "bridge_slave", "fdb_flush").CombinedOutput(); err != nil {
		slog.Warn("dot1x: flushing the port's MAC table failed", "interface", port, "err", strings.TrimSpace(string(out)))
	}
	return nil
}

func dot1xRemoveACLs() error {
	out, err := exec.Command("nft", "delete", "table", "netdev", dot1xTable).CombinedOutput()
	if err != nil && !strings.Contains(string(out), "No such file") {
		return fmt.Errorf("nft: %s", strings.TrimSpace(string(out)))
	}
	return nil
}

func (k *dot1xKernel) LoadACLs(script string) error {
	if script == "" {
		return dot1xRemoveACLs()
	}
	return applyFirewall(script)
}

func (k *dot1xKernel) OwnLists(hosts [2][]string) error { return dot1xOwn.set(hosts) }

func (k *dot1xKernel) Close() {
	for _, fd := range append(k.fds[:], k.prog[:]...) {
		if fd >= 0 {
			syscall.Close(fd)
		}
	}
	for i := range k.fds {
		k.fds[i] = -1
	}
	k.prog = [2]int{-1, -1}
	if k.out != nil {
		_ = k.out.Close()
		k.out = nil
	}
	k.nl.Close()
}

// ---------------------------------------------------------------- EAPOL

// Listen reads the EAPOL frames a port receives. The socket is on every protocol: one
// for EAPOL only is served after the tc program, which has dropped the frame, and not at
// all on a bridge port.
func (k *dot1xKernel) Listen(port string, fn func(src [6]byte, pdu []byte)) (io.Closer, error) {
	return eapolListen(port, func(_, src [6]byte, pdu []byte) { fn(src, pdu) })
}

// eapolListen passes on what is sent to the port itself or to the group address.
func eapolListen(port string, fn func(dst, src [6]byte, pdu []byte)) (io.Closer, error) {
	idx := sysfsIfindex(port)
	if idx == 0 {
		return nil, errors.New("no such interface")
	}
	fd, err := syscall.Socket(syscall.AF_PACKET, syscall.SOCK_RAW|syscall.SOCK_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("packet socket: %w", err)
	}
	filter := []syscall.SockFilter{
		{Code: 0x28, K: 0xfffff000},         // ldh protocol
		{Code: 0x15, Jf: 1, K: ethPPAE},     // jeq
		{Code: 0x06, K: 0x40000}, {Code: 6}, // accept, drop
	}
	prog := syscall.SockFprog{Len: uint16(len(filter)), Filter: &filter[0]}
	if _, _, e := syscall.Syscall6(syscall.SYS_SETSOCKOPT, uintptr(fd), syscall.SOL_SOCKET, syscall.SO_ATTACH_FILTER,
		uintptr(unsafe.Pointer(&prog)), unsafe.Sizeof(prog), 0); e != 0 {
		syscall.Close(fd)
		return nil, fmt.Errorf("packet socket filter: %w", e)
	}
	// struct packet_mreq, PACKET_MR_MULTICAST
	var mr [16]byte
	binary.NativeEndian.PutUint32(mr[0:], uint32(idx))
	binary.NativeEndian.PutUint16(mr[6:], 6)
	copy(mr[8:], paeGroup[:])
	if err := syscall.SetsockoptString(fd, syscall.SOL_PACKET, syscall.PACKET_ADD_MEMBERSHIP, string(mr[:])); err != nil {
		syscall.Close(fd)
		return nil, fmt.Errorf("PACKET_ADD_MEMBERSHIP: %w", err)
	}
	if err := syscall.Bind(fd, &syscall.SockaddrLinklayer{Protocol: htons(syscall.ETH_P_ALL), Ifindex: idx}); err != nil {
		syscall.Close(fd)
		return nil, err
	}
	s, err := newSockFD(fd)
	if err != nil {
		return nil, err
	}
	mac := (&dot1xKernel{}).Link(port).MAC
	go func() {
		buf := make([]byte, 65536)
		for {
			n, from, err := s.recvfrom(buf)
			if errors.Is(err, syscall.ENETDOWN) || errors.Is(err, syscall.ENOBUFS) || errors.Is(err, syscall.EINTR) {
				time.Sleep(50 * time.Millisecond)
				continue
			}
			if err != nil {
				return
			}
			if ll, ok := from.(*syscall.SockaddrLinklayer); !ok || ll.Pkttype == syscall.PACKET_OUTGOING || n < 14 {
				continue
			}
			dst := [6]byte(buf[:6])
			if dst != paeGroup && dst != mac {
				continue
			}
			fn(dst, [6]byte(buf[6:12]), append([]byte(nil), buf[14:n]...))
		}
	}()
	return s, nil
}

func (k *dot1xKernel) Send(port string, dst [6]byte, pdu []byte) error {
	return eapolSend(k.out, port, k.Link(port).MAC, dst, pdu)
}

func eapolSend(out *sockFD, port string, mac, dst [6]byte, pdu []byte) error {
	idx := sysfsIfindex(port)
	if idx == 0 {
		return errors.New("no such interface")
	}
	f := append(append(append([]byte(nil), dst[:]...), mac[:]...), ethPPAE>>8, ethPPAE&0xff)
	f = append(f, pdu...)
	for len(f) < 60 {
		f = append(f, 0)
	}
	to := &syscall.SockaddrLinklayer{Protocol: htons(ethPPAE), Ifindex: idx, Halen: 6}
	copy(to.Addr[:], dst[:])
	err := out.write(func(fd int) error { return syscall.Sendto(fd, f, syscall.MSG_DONTWAIT, to) })
	return err
}
