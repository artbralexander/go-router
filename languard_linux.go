package main

// The LAN guard's kernel side: maps and the program (languard_bpf.go) over bpf(2), its
// attachment to the ports' tc ingress, the packet sockets that read DHCP and neighbor
// discovery, and the bridges' MAC tables.

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"strings"
	"syscall"
	"time"
	"unsafe"
)

const bpfMapGetNextKey = 4

type guardKernel struct {
	fds  [gmCount]int
	prog int
	open bool
	nl   *nlSock
}

func openGuardBackend() (guardBackend, error) {
	nl, err := newNLSock()
	if err != nil {
		return nil, err
	}
	k := &guardKernel{prog: -1, nl: nl}
	for i := range k.fds {
		k.fds[i] = -1
	}
	return k, nil
}

func (k *guardKernel) Load(filters []guardFilter) error {
	if !k.open {
		for i, d := range guardMaps {
			fd, err := bpfMapNewNamed(d.typ, d.key, d.value, d.entries, d.flags, d.name)
			if err != nil {
				return err
			}
			k.fds[i] = fd
		}
		k.open = true
	}
	a := guardProgram(filters, k.fds)
	a.prune()
	code, err := a.assemble()
	if err != nil {
		return err
	}
	fd, err := bpfProgNew(bpfProgSchedCl, code, guardProgName)
	if err != nil {
		return err
	}
	if k.prog >= 0 {
		syscall.Close(k.prog)
	}
	k.prog = fd
	return nil
}

func (k *guardKernel) Index(port string) int {
	b, err := os.ReadFile("/sys/class/net/" + port + "/ifindex")
	if err != nil {
		return 0
	}
	return atoi(strings.TrimSpace(string(b)))
}

func (k *guardKernel) Attach(port string) error {
	idx := k.Index(port)
	if idx == 0 {
		return errors.New("no such interface")
	}
	return l2tcAttach(k.nl, idx, k.prog, guardProgName, guardTCPrio, syscall.ETH_P_ALL)
}

func (k *guardKernel) Attached(port string) bool {
	idx := k.Index(port)
	return idx != 0 && l2tcHas(k.nl, idx, guardProgName)
}

func (k *guardKernel) Detach(port string) {
	if idx := k.Index(port); idx != 0 {
		if err := l2tcDetach(k.nl, idx, guardProgName); err != nil && !errors.Is(err, syscall.ENODEV) {
			slog.Warn("lan guard: removing the classifier failed", "interface", port, "err", err)
		}
	}
}

// Sweep takes the program of an earlier run off the ports that are no longer guarded:
// nothing keeps its bindings up to date, so hosts would lose their connection one by one.
func (k *guardKernel) Sweep(keep map[string]bool) { guardCleanup(k.nl, keep) }

// guardCleanupStale does the same for a router that has no LAN guard configured.
func guardCleanupStale() {
	nl, err := newNLSock()
	if err != nil {
		return
	}
	defer nl.Close()
	guardCleanup(nl, nil)
}

func guardCleanup(nl *nlSock, keep map[string]bool) {
	ifs, err := net.Interfaces()
	if err != nil {
		return
	}
	for _, i := range ifs {
		if !keep[i.Name] && l2tcHas(nl, i.Index, guardProgName) {
			_ = l2tcDetach(nl, i.Index, guardProgName)
		}
	}
}

func (k *guardKernel) Put(m int, key, val []byte) error {
	return bpfMapOp(bpfMapUpdate, k.fds[m], key, val)
}
func (k *guardKernel) Del(m int, key []byte) error {
	return bpfMapOp(bpfMapDelete, k.fds[m], key, nil)
}

func (k *guardKernel) Dump(m int) ([]guardKV, error) {
	d := guardMaps[m]
	var out []guardKV
	var prev []byte
	for n := uint32(0); n < 2*d.entries; n++ {
		next := make([]byte, d.key)
		if err := bpfMapOp(bpfMapGetNextKey, k.fds[m], prev, next); err != nil {
			if errors.Is(err, syscall.ENOENT) {
				return out, nil
			}
			return out, err
		}
		val := make([]byte, d.value)
		if bpfMapOp(bpfMapLookup, k.fds[m], next, val) == nil {
			out = append(out, guardKV{next, val})
		}
		prev = next
	}
	return out, nil
}

func (k *guardKernel) Up(port string) bool {
	b, err := os.ReadFile("/sys/class/net/" + port + "/carrier")
	return err == nil && strings.TrimSpace(string(b)) == "1"
}

func (k *guardKernel) Addrs(iface string) []netip.Addr {
	ifc, err := net.InterfaceByName(iface)
	if err != nil {
		return nil
	}
	as, _ := ifc.Addrs()
	var out []netip.Addr
	for _, a := range as {
		if n, ok := a.(*net.IPNet); ok {
			if x, ok := netip.AddrFromSlice(n.IP); ok && x.Unmap().Is6() {
				out = append(out, x)
			}
		}
	}
	return out
}

// FDB maps the learned MAC addresses of the switch and the bridge groups to ports.
func (k *guardKernel) FDB() (map[guardFDBKey]string, error) {
	out, err := execRunner("bridge", "-j", "fdb", "show")
	if err != nil {
		return nil, fmt.Errorf("bridge fdb: %w", err)
	}
	es, err := parseFDB(out)
	if err != nil {
		return nil, err
	}
	return guardFDB(es), nil
}

func (k *guardKernel) Close() {
	for _, fd := range append(k.fds[:], k.prog) {
		if fd >= 0 {
			syscall.Close(fd)
		}
	}
	k.nl.Close()
}

// ---------------------------------------------------------------- packet sockets

type guardSock struct{ s *sockFD }

func (k *guardKernel) Listen(port string, own bool, fn func(tagged bool, tci uint16, frame []byte)) (io.Closer, error) {
	return listenFrames(port, guardFilterProg, own, fn)
}

// listenFrames passes the frames a port receives (own: sends) and the filter accepts to fn
// until closed.
func listenFrames(port string, rows [][4]uint32, own bool, fn func(tagged bool, tci uint16, frame []byte)) (io.Closer, error) {
	ifc, err := net.InterfaceByName(port)
	if err != nil {
		return nil, err
	}
	fd, err := syscall.Socket(syscall.AF_PACKET, syscall.SOCK_RAW|syscall.SOCK_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("packet socket: %w", err)
	}
	filter := make([]syscall.SockFilter, len(rows))
	for i, x := range rows {
		filter[i] = syscall.SockFilter{Code: uint16(x[0]), Jt: uint8(x[1]), Jf: uint8(x[2]), K: x[3]}
	}
	prog := syscall.SockFprog{Len: uint16(len(filter)), Filter: &filter[0]}
	if _, _, e := syscall.Syscall6(syscall.SYS_SETSOCKOPT, uintptr(fd), syscall.SOL_SOCKET, syscall.SO_ATTACH_FILTER,
		uintptr(unsafe.Pointer(&prog)), unsafe.Sizeof(prog), 0); e != 0 {
		syscall.Close(fd)
		return nil, fmt.Errorf("packet socket filter: %w", e)
	}
	if err := syscall.SetsockoptInt(fd, syscall.SOL_PACKET, packetAuxdata, 1); err != nil {
		syscall.Close(fd)
		return nil, fmt.Errorf("PACKET_AUXDATA: %w", err)
	}
	if err := syscall.Bind(fd, &syscall.SockaddrLinklayer{Protocol: htons(syscall.ETH_P_ALL), Ifindex: ifc.Index}); err != nil {
		syscall.Close(fd)
		return nil, err
	}
	s, err := newSockFD(fd)
	if err != nil {
		return nil, err
	}
	s.onPort(port)
	go guardRead(s, own, fn)
	return &guardSock{s}, nil
}

func (s *guardSock) Close() error { return s.s.Close() }

func guardRead(s *sockFD, own bool, fn func(tagged bool, tci uint16, frame []byte)) {
	buf, oob := make([]byte, 65536), make([]byte, 128)
	for {
		var n, oobn int
		var from syscall.Sockaddr
		err := s.read(func(fd int) (e error) {
			n, oobn, _, from, e = syscall.Recvmsg(fd, buf, oob, 0)
			return e
		})
		if errors.Is(err, syscall.ENETDOWN) || errors.Is(err, syscall.ENOBUFS) || errors.Is(err, syscall.EINTR) {
			time.Sleep(50 * time.Millisecond) // reported once when the link goes down
			continue
		}
		if err != nil {
			return
		}
		ll, ok := from.(*syscall.SockaddrLinklayer)
		if !ok || (ll.Pkttype == syscall.PACKET_OUTGOING) != own {
			continue
		}
		if s.port != "" && portRefuses(s.port, oob[:oobn]) {
			continue
		}
		tagged, tci := false, uint16(0)
		if msgs, err := syscall.ParseSocketControlMessage(oob[:oobn]); err == nil {
			for _, m := range msgs {
				// struct tpacket_auxdata: status u32, len u32, snaplen u32, mac u16,
				// net u16, vlan_tci u16, vlan_tpid u16
				if m.Header.Level == syscall.SOL_PACKET && m.Header.Type == packetAuxdata && len(m.Data) >= 18 {
					const vlanValid = 1 << 4 // TP_STATUS_VLAN_VALID
					tagged = binary.NativeEndian.Uint32(m.Data)&vlanValid != 0
					tci = binary.NativeEndian.Uint16(m.Data[16:])
				}
			}
		}
		fn(tagged, tci, buf[:n])
	}
}
