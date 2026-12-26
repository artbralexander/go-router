package main

import (
	"encoding/binary"
	"fmt"
	"log/slog"
	"maps"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"unsafe"
)

// l2Decided is the hook chosen for a core interface. It stays until the device, the mode or
// the reason for tc changes: a port never goes back and forth.
type l2Decided struct {
	L2CoreHook
	idx int
}

// SetXDPMode chooses again for every port.
func (d *linuxL2DP) SetXDPMode(mode string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if mode == d.xdpMode {
		return nil
	}
	was := d.native()
	d.xdpMode, d.noNative = mode, ""
	clear(d.hooks)
	err := d.setCore(d.coreWant)
	if was && !d.native() {
		d.collect(false)
	}
	return err
}

func (d *linuxL2DP) CoreHooks() (out []L2CoreHook) {
	d.mu.Lock()
	defer d.mu.Unlock()
	for _, n := range slices.Sorted(maps.Keys(d.hooks)) {
		if _, xdp := d.core[n]; xdp || d.coreTC[n] != 0 {
			out = append(out, d.hooks[n].L2CoreHook)
		}
	}
	return out
}

// hookOf is the hook for a core interface, chosen once.
func (d *linuxL2DP) hookOf(name string, idx int, tagged, secured bool) string {
	old, ok := d.hooks[name]
	if tc := tagged || secured; ok && old.idx == idx && tc == (old.Hook == l2HookTC) {
		return old.Hook
	}
	p := l2CorePort{tagged: tagged, secured: secured, ends: d.noNative}
	if l, err := os.Readlink("/sys/class/net/" + name + "/device/driver"); err == nil {
		p.driver = filepath.Base(l)
	}
	_, p.known = d.xdpFeatures(idx)
	h := l2Decided{idx: idx}
	h.Interface, h.Driver = name, p.driver
	h.Hook, h.Reason = l2ChooseHook(d.xdpMode, p)
	if h.Hook == l2HookNative { // first the devices that will get the frames
		if err := d.nativeEnds(); err != nil {
			d.noNative = err.Error()
			h.Hook, h.Reason = l2HookGeneric, d.noNative
		}
	}
	d.hooks[name] = h
	return h.Hook
}

// attachDec puts the XDP program on a core interface, in the generic hook if the driver
// refuses it.
func (d *linuxL2DP) attachDec(name string, idx int, hook string) error {
	if hook == l2HookNative {
		err := xdpSet(idx, d.dec, xdpFlagsDrv)
		if err == nil {
			slog.Info("l2vpn: decapsulation in the driver", "interface", name, "driver", d.hooks[name].Driver)
			return nil
		}
		h := d.hooks[name]
		h.Hook, h.Reason = l2HookGeneric, fmt.Sprintf("the driver refused it: %v", err)
		d.hooks[name] = h
		if d.xdpMode == "native" {
			slog.Warn("l2vpn: the driver does not take the decapsulation, the generic hook has it", "interface", name, "err", err)
		}
		if !d.native() {
			d.collect(false)
		}
	}
	return xdpSet(idx, d.dec, xdpFlagsSKB)
}

func l2XDPFlags(hook string) uint32 {
	if hook == l2HookNative {
		return xdpFlagsDrv
	}
	return xdpFlagsSKB
}

// native: some core interface decapsulates in its driver.
func (d *linuxL2DP) native() bool {
	for _, h := range d.hooks {
		if h.Hook == l2HookNative {
			return true
		}
	}
	return false
}

// ---------------------------------------------------------------- the devices behind

// A driver's hook hands bare frames to a pseudowire's pair, which takes them only while the
// inner end polls (GRO on), and on as many queues as CPUs send: with one queue all of them
// would meet on one CPU. The generic hook needs none of it, and is slower with it.

// pairs are the devices the decapsulation hands frames to: those of pseudowires and EVPN, and
// those of VRFs with multicast over MPLS (mvpn_dp_linux.go).
func (d *linuxL2DP) pairs() []*l2pwState {
	out := slices.Collect(maps.Values(d.pws))
	if d.mv != nil {
		for _, dev := range d.mv.devs {
			out = append(out, &l2pwState{outer: dev.outer, inner: dev.inner})
		}
	}
	return out
}

// nativeEnds prepares every pair.
func (d *linuxL2DP) nativeEnds() error {
	for _, st := range d.pairs() {
		if err := d.nativeEnd(st); err != nil {
			return err
		}
	}
	return nil
}

func (d *linuxL2DP) nativeEnd(st *l2pwState) error {
	if st.l2tp != nil {
		return nil
	}
	inner := ifnameOf(st.inner)
	if inner == "" {
		return nil // gone; it is made again
	}
	if err := l2RxQueues(inner, runtime.NumCPU()); err != nil {
		slog.Warn("l2vpn: one receive queue for all CPUs", "interface", inner, "err", err)
	}
	if !l2IsUp(inner) {
		_, err := l2EthtoolCall(inner, l2EthtoolSGRO, 1)
		return err // the kernel says more when it is up
	}
	for range 2 {
		if _, err := l2EthtoolCall(inner, l2EthtoolSGRO, 1); err != nil {
			return fmt.Errorf("%s cannot collect frames: %w", inner, err)
		}
		f, known := d.xdpFeatures(st.outer)
		if !known || f&netdevXDPActNdoXmit != 0 {
			return nil
		}
		_, _ = l2EthtoolCall(inner, l2EthtoolSGRO, 0) // on again: a change is what the kernel looks at
	}
	return fmt.Errorf("the pair of %s takes no frames from a driver", inner)
}

// afterPW prepares a pair that was made or changed while a driver decapsulates. If it cannot
// be, every port goes to the generic hook: the pseudowire would receive nothing.
func (d *linuxL2DP) afterPW(st *l2pwState) error {
	if !d.native() {
		return nil
	}
	err := d.nativeEnd(st)
	if err == nil {
		return nil
	}
	slog.Warn("l2vpn: decapsulation moves to the generic hook", "err", err)
	d.noNative = err.Error()
	clear(d.hooks)
	d.collect(false)
	return d.setCore(d.coreWant)
}

// collect turns GRO of all inner ends on or off.
func (d *linuxL2DP) collect(on bool) {
	for _, st := range d.pairs() {
		if n := ifnameOf(st.inner); n != "" && st.l2tp == nil {
			_, _ = l2EthtoolCall(n, l2EthtoolSGRO, uint32(b2i(on)))
		}
	}
}

// watchRedirects warns when frames are decapsulated in a driver and do not arrive: the kernel
// drops a failed redirect without a trace for the program.
func (d *linuxL2DP) watchRedirects() {
	if !d.native() {
		return
	}
	for name, st := range d.pws {
		var v []byte
		if st.rxLabel != 0 {
			v = d.lookup(d.rx, st.rxLabel, pwRxValueLen)
		}
		if v == nil {
			continue
		}
		p, _, _ := pwRxCounters(v)
		b, err := os.ReadFile("/sys/class/net/" + ifnameOf(st.inner) + "/statistics/rx_packets")
		if err != nil {
			continue
		}
		in, _ := strconv.ParseUint(strings.TrimSpace(string(b)), 10, 64)
		if st.watched && p >= st.decaps+20 && in == st.arrived && !st.warned {
			st.warned = true
			slog.Warn("l2vpn: frames decapsulated in the driver do not arrive; try \"l2vpn xdp-mode generic\"", "device", name, "frames", p-st.decaps)
		}
		st.watched, st.decaps, st.arrived = true, p, in
	}
}

const l2EthtoolSGRO = 0x2c

func l2IsUp(dev string) bool {
	b, err := os.ReadFile("/sys/class/net/" + dev + "/flags")
	if err != nil {
		return false
	}
	f, _ := strconv.ParseUint(strings.TrimSpace(string(b)), 0, 32)
	return f&syscall.IFF_UP != 0
}

// l2RxQueues gives a device n receive queues, or as many as it can have.
func l2RxQueues(dev string, n int) error {
	fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_DGRAM, 0)
	if err != nil {
		return err
	}
	defer syscall.Close(fd)
	// struct ethtool_channels: cmd, max rx, tx, other, combined, then the counts
	ch := [9]uint32{0: 0x3c}
	call := func() error {
		var ifr struct {
			name [16]byte
			data unsafe.Pointer
			_    [16]byte
		}
		copy(ifr.name[:15], dev)
		ifr.data = unsafe.Pointer(&ch)
		_, _, e := syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), 0x8946 /* SIOCETHTOOL */, uintptr(unsafe.Pointer(&ifr)))
		runtime.KeepAlive(&ch)
		if e != 0 {
			return e
		}
		return nil
	}
	if err := call(); err != nil {
		return err
	}
	want := min(uint32(n), ch[1])
	if ch[5] >= want {
		return nil
	}
	ch[0], ch[5] = 0x3d, want
	return call()
}

// xdpFeatures are a device's XDP features; known is false on a kernel that does not tell
// (before Linux 6.3).
func (d *linuxL2DP) xdpFeatures(idx int) (f uint64, known bool) {
	if d.netdev == nil && !d.netdevTried {
		d.netdevTried = true
		if gen, err := newNLSockProto(syscall.NETLINK_GENERIC); err == nil {
			if reply, err := gen.query(genlIDCtrl, genlGetFamilyBody("netdev")); err == nil {
				if id, err := genlFamilyID(reply); err == nil {
					d.netdev, d.netdevID = gen, id
				}
			}
			if d.netdev == nil {
				gen.Close()
			}
		}
	}
	if d.netdev == nil {
		return 0, false
	}
	msgs, err := d.netdev.dump(d.netdevID, genlHeader(netdevCmdDevGet, 1))
	if err != nil {
		return 0, false
	}
	for _, m := range msgs {
		if len(m.Data) < 4 {
			continue
		}
		a := parseAttrs(m.Data[4:])
		if i, x := a[netdevAttrIfindex], a[netdevAttrXDPFeat]; len(i) >= 4 && len(x) >= 8 && int(binary.NativeEndian.Uint32(i)) == idx {
			return binary.NativeEndian.Uint64(x), true
		}
	}
	return 0, false
}
