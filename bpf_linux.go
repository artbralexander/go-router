package main

// The bpf(2) system call and tc attachment, written by hand: maps, program load
// with the verifier's log on failure, test runs, and a direct-action classifier
// on a device's egress (clsact) over rtnetlink.

import (
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"
)

const (
	bpfMapCreate  = 0
	bpfMapLookup  = 1
	bpfMapUpdate  = 2
	bpfMapDelete  = 3
	bpfProgLoad   = 5
	bpfProgTestRn = 10

	bpfMapHash  = 1
	bpfMapArray = 2
)

// sysBPF is the bpf(2) system call number, which package syscall does not define.
var sysBPF = map[string]uintptr{"amd64": 321, "arm64": 280, "riscv64": 280, "loong64": 280, "386": 357, "arm": 386}[runtime.GOARCH]

func bpfSys(cmd int, attr []byte) (int, error) {
	if sysBPF == 0 {
		return -1, errors.New("bpf: unknown system call number on " + runtime.GOARCH)
	}
	r, _, e := syscall.Syscall(sysBPF, uintptr(cmd), uintptr(unsafe.Pointer(&attr[0])), uintptr(len(attr)))
	runtime.KeepAlive(attr)
	if e != 0 {
		return -1, e
	}
	return int(r), nil
}

func ptr(b []byte) uint64 {
	if len(b) == 0 {
		return 0
	}
	return uint64(uintptr(unsafe.Pointer(&b[0])))
}

var memlockOnce sync.Once

func bpfMapNew(typ, key, value, entries uint32) (int, error) {
	memlockOnce.Do(func() { // kernels before 5.11 charge maps to RLIMIT_MEMLOCK
		inf := ^uint64(0)
		_ = syscall.Setrlimit(8 /* RLIMIT_MEMLOCK */, &syscall.Rlimit{Cur: inf, Max: inf})
	})
	attr := make([]byte, 128)
	binary.NativeEndian.PutUint32(attr[0:], typ)
	binary.NativeEndian.PutUint32(attr[4:], key)
	binary.NativeEndian.PutUint32(attr[8:], value)
	binary.NativeEndian.PutUint32(attr[12:], entries)
	fd, err := bpfSys(bpfMapCreate, attr)
	if err != nil {
		return -1, fmt.Errorf("bpf map create: %w", err)
	}
	return fd, nil
}

func bpfMapOp(cmd, fd int, key, value []byte) error {
	attr := make([]byte, 128)
	binary.NativeEndian.PutUint32(attr[0:], uint32(fd))
	binary.NativeEndian.PutUint64(attr[8:], ptr(key))
	binary.NativeEndian.PutUint64(attr[16:], ptr(value))
	_, err := bpfSys(cmd, attr)
	runtime.KeepAlive(key)
	runtime.KeepAlive(value)
	return err
}

// bpfProgNew loads a program; on failure the error ends with the verifier's log.
func bpfProgNew(typ uint32, insns []byte, name string) (int, error) {
	if binary.NativeEndian.Uint16([]byte{1, 0}) != 1 {
		return -1, errors.New("eBPF programs are generated for little-endian CPUs")
	}
	license := []byte("Dual BSD/GPL\x00")
	log := make([]byte, 1<<20)
	attr := make([]byte, 128)
	binary.NativeEndian.PutUint32(attr[0:], typ)
	binary.NativeEndian.PutUint32(attr[4:], uint32(len(insns)/8))
	binary.NativeEndian.PutUint64(attr[8:], ptr(insns))
	binary.NativeEndian.PutUint64(attr[16:], ptr(license))
	binary.NativeEndian.PutUint32(attr[24:], 1)
	binary.NativeEndian.PutUint32(attr[28:], uint32(len(log)))
	binary.NativeEndian.PutUint64(attr[32:], ptr(log))
	copy(attr[48:63], name)
	// The verifier gives up with EAGAIN when a signal is pending, and the Go runtime
	// sends them all the time (goroutine preemption): try again, as libbpf does.
	var fd int
	var err error
	for try := 0; try < 10; try++ {
		clear(log)
		if fd, err = bpfSys(bpfProgLoad, attr); !errors.Is(err, syscall.EAGAIN) {
			break
		}
	}
	runtime.KeepAlive(insns)
	runtime.KeepAlive(license)
	runtime.KeepAlive(log)
	if err != nil {
		l := strings.TrimRight(string(log[:max(0, strings.IndexByte(string(log), 0))]), "\n")
		if i := len(l) - 2000; i > 0 {
			l = "..." + l[i:]
		}
		return -1, fmt.Errorf("bpf program load: %w: %s", err, l)
	}
	return fd, nil
}

// bpfTestRun runs a program once on a packet, as BPF_PROG_TEST_RUN does.
func bpfTestRun(fd int, data []byte) (uint32, []byte, error) {
	out := make([]byte, len(data)+256)
	attr := make([]byte, 128)
	binary.NativeEndian.PutUint32(attr[0:], uint32(fd))
	binary.NativeEndian.PutUint32(attr[8:], uint32(len(data)))
	binary.NativeEndian.PutUint32(attr[12:], uint32(len(out)))
	binary.NativeEndian.PutUint64(attr[16:], ptr(data))
	binary.NativeEndian.PutUint64(attr[24:], ptr(out))
	binary.NativeEndian.PutUint32(attr[32:], 1)
	_, err := bpfSys(bpfProgTestRn, attr)
	runtime.KeepAlive(data)
	runtime.KeepAlive(out)
	if err != nil {
		return 0, nil, err
	}
	return binary.NativeEndian.Uint32(attr[4:]), out[:binary.NativeEndian.Uint32(attr[12:])], nil
}

func tcMsg(ifindex int, handle, parent, info uint32) []byte {
	b := make([]byte, 20)
	binary.NativeEndian.PutUint32(b[4:], uint32(ifindex))
	binary.NativeEndian.PutUint32(b[8:], handle)
	binary.NativeEndian.PutUint32(b[12:], parent)
	binary.NativeEndian.PutUint32(b[16:], info)
	return b
}

// tcAttachEgress makes prog the direct-action classifier on the device's egress,
// replacing the one there.
func tcAttachEgress(ifindex, prog int, name string) error {
	s, err := newNLSock()
	if err != nil {
		return err
	}
	defer s.Close()
	q := rtattr(tcMsg(ifindex, 0xffff0000, 0xfffffff1, 0), 1, []byte("clsact\x00"))
	if err := s.request(syscall.RTM_NEWQDISC, syscall.NLM_F_CREATE|syscall.NLM_F_EXCL, q); err != nil && !errors.Is(err, syscall.EEXIST) {
		return fmt.Errorf("clsact qdisc: %w", err)
	}
	var opts []byte
	opts = rtattr(opts, 6, nlU32(uint32(prog)))   // TCA_BPF_FD
	opts = rtattr(opts, 7, []byte(name+"\x00"))   // TCA_BPF_NAME
	opts = rtattr(opts, 8, nlU32(1))              // TCA_BPF_FLAGS: direct action
	info := uint32(1)<<16 | uint32(htons(0x0003)) // priority 1, ETH_P_ALL
	f := tcMsg(ifindex, 1, 0xfffffff3, info)      // egress
	f = rtattr(f, 1, []byte("bpf\x00"))
	f = rtattr(f, 2|0x8000, opts)
	if err := s.request(syscall.RTM_NEWTFILTER, syscall.NLM_F_CREATE|syscall.NLM_F_REPLACE, f); err != nil {
		return fmt.Errorf("tc bpf filter: %w", err)
	}
	return nil
}

func monotonicNS() int64 {
	var ts syscall.Timespec
	syscall.Syscall(syscall.SYS_CLOCK_GETTIME, 1 /* CLOCK_MONOTONIC */, uintptr(unsafe.Pointer(&ts)), 0)
	return ts.Nano()
}

// ---------------------------------------------------------------------------
// the NAT64 fast path

type bpfNAT64 struct {
	map6, map4, stats, prog int
	ifindex                 int
	dev                     string
	prefix                  netip.Prefix
}

// newNAT64Maps creates the maps of the fast path.
func newNAT64Maps() (*bpfNAT64, error) {
	b := &bpfNAT64{map6: -1, map4: -1, stats: -1, prog: -1}
	var err error
	if b.map6, err = bpfMapNew(bpfMapHash, 16, nat64Map6Value, nat64MapSize); err == nil {
		if b.map4, err = bpfMapNew(bpfMapHash, 4, nat64Map4Value, nat64MapSize); err == nil {
			b.stats, err = bpfMapNew(bpfMapArray, 4, 8, 2)
		}
	}
	if err != nil {
		b.close()
		return nil, err
	}
	return b, nil
}

// newNAT64Fast loads the program for a plan and attaches it to the device.
func newNAT64Fast(p *nat64Plan) (nat64Fast, error) {
	if p.Prefix.Bits() != 96 {
		return nil, fmt.Errorf("the kernel fast path takes /96 prefixes only, not /%d", p.Prefix.Bits())
	}
	ifc, err := net.InterfaceByName(p.Device)
	if err != nil {
		return nil, err
	}
	b, err := newNAT64Maps()
	if err != nil {
		return nil, err
	}
	b.ifindex, b.dev = ifc.Index, p.Device
	if err := b.load(p); err != nil {
		b.close()
		return nil, err
	}
	return b, nil
}

func (b *bpfNAT64) program(l3 int16, p *nat64Plan) (int, error) {
	code, err := nat64Program(nat64ProgSpec{l3: l3, prefix: p.Prefix, ifindex: int32(b.ifindex),
		map6: b.map6, map4: b.map4, stats: b.stats}).assemble()
	if err != nil {
		return -1, err
	}
	return bpfProgNew(bpfProgSchedCl, code, "nat64")
}

// load generates the program again when the prefix changed.
func (b *bpfNAT64) load(p *nat64Plan) error {
	if b.prog >= 0 && b.prefix == p.Prefix {
		return nil
	}
	if p.Prefix.Bits() != 96 {
		return fmt.Errorf("the kernel fast path takes /96 prefixes only, not /%d", p.Prefix.Bits())
	}
	fd, err := b.program(0, p)
	if err != nil {
		return err
	}
	if err := tcAttachEgress(b.ifindex, fd, "nat64"); err != nil {
		syscall.Close(fd)
		return err
	}
	if b.prog >= 0 {
		syscall.Close(b.prog)
	}
	b.prog, b.prefix = fd, p.Prefix
	return nil
}

func (b *bpfNAT64) bind(v6, v4 netip.Addr) {
	k6, k4 := v6.As16(), v4.As4()
	val6 := make([]byte, nat64Map6Value)
	copy(val6, k4[:])
	val4 := make([]byte, nat64Map4Value)
	copy(val4, k6[:])
	err := errors.Join(bpfMapOp(bpfMapUpdate, b.map6, k6[:], val6), bpfMapOp(bpfMapUpdate, b.map4, k4[:], val4))
	if err != nil {
		warnOnce("nat64-bind", "nat64: cannot add a binding to the eBPF maps; its packets take the slow path", "err", err)
	}
}

func (b *bpfNAT64) unbind(v6, v4 netip.Addr) {
	k6, k4 := v6.As16(), v4.As4()
	_ = bpfMapOp(bpfMapDelete, b.map6, k6[:], nil)
	_ = bpfMapOp(bpfMapDelete, b.map4, k4[:], nil)
}

// used is when the fast path last translated a packet from or to the host (sinceStart).
func (b *bpfNAT64) used(v6, v4 netip.Addr) int64 {
	var last uint64
	k6, k4 := v6.As16(), v4.As4()
	v := make([]byte, nat64Map4Value)
	if bpfMapOp(bpfMapLookup, b.map6, k6[:], v[:nat64Map6Value]) == nil {
		last = binary.NativeEndian.Uint64(v[8:])
	}
	if bpfMapOp(bpfMapLookup, b.map4, k4[:], v) == nil {
		last = max(last, binary.NativeEndian.Uint64(v[16:]))
	}
	if last == 0 {
		return 0
	}
	return sinceStart(time.Now()) - (monotonicNS() - int64(last))
}

func (b *bpfNAT64) counters() (out4, out6 uint64) {
	var r [2]uint64
	for i := range r {
		k, v := make([]byte, 4), make([]byte, 8)
		binary.NativeEndian.PutUint32(k, uint32(i))
		if bpfMapOp(bpfMapLookup, b.stats, k, v) == nil {
			r[i] = binary.NativeEndian.Uint64(v)
		}
	}
	return r[0], r[1]
}

func (b *bpfNAT64) close() {
	for _, fd := range []int{b.prog, b.map6, b.map4, b.stats} {
		if fd >= 0 {
			syscall.Close(fd)
		}
	}
}

var warned sync.Map

func warnOnce(key, msg string, args ...any) {
	if _, dup := warned.LoadOrStore(key, true); !dup {
		slog.Warn(msg, args...)
	}
}
