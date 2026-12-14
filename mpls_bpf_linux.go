package main

// The eBPF MPLS fast path on Linux: its maps, the programs (mpls_bpf.go) and their
// attachment to the receiving interfaces as XDP programs or tc ingress
// classifiers. A loop keeps the attachments and the egress map in step with the
// interfaces: it attaches to devices that appear, re-attaches when one comes back
// with a new index, and marks the devices a program may redirect to.

import (
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

const (
	mplsTCPrio = 0xc000 // late: tc filters of others run first, and their verdict stands

	netdevCmdDevGet     = 1
	netdevAttrIfindex   = 1
	netdevAttrXDPFeat   = 3
	netdevXDPActNdoXmit = 1 << 2
)

type mplsIfRT struct {
	plan    mplsIfPlan
	index   int
	mode    string // xdp-native, xdp-generic, tc; "" when not attached
	progID  uint32
	ttl     bool
	err     string
	retryAt time.Time
}

type bpfMPLS struct {
	mu                              sync.Mutex
	lfib, stats, lcnt, egress, ecnt int
	entries                         int
	plan                            *mplsAccelPlan
	progs                           map[mplsProgKey]int
	insns                           map[string]int
	ifs                             map[string]*mplsIfRT
	eslot                           map[int]uint32 // egress ifindex -> counter slot
	ewritten                        map[int][2]uint32
	kinds                           map[int]string
	netdev                          *nlSock
	netdevID                        uint16
	log                             []MPLSAccelError
	stop, done                      chan struct{}
}

func bpfMapNewNamed(typ, key, value, entries, flags uint32, name string) (int, error) {
	memlockOnce.Do(func() {
		inf := ^uint64(0)
		_ = syscall.Setrlimit(8, &syscall.Rlimit{Cur: inf, Max: inf})
	})
	attr := make([]byte, 128)
	binary.NativeEndian.PutUint32(attr[0:], typ)
	binary.NativeEndian.PutUint32(attr[4:], key)
	binary.NativeEndian.PutUint32(attr[8:], value)
	binary.NativeEndian.PutUint32(attr[12:], entries)
	binary.NativeEndian.PutUint32(attr[16:], flags)
	copy(attr[28:43], name)
	fd, err := bpfSys(bpfMapCreate, attr)
	if err != nil {
		return -1, fmt.Errorf("bpf map %s: %w", name, err)
	}
	return fd, nil
}

// newMPLSAccel creates the maps and starts the attachment loop.
// mplsAccelNeedsKernel is false only in benchmarks on kernels without MPLS, which
// measure the fast path alone.
var mplsAccelNeedsKernel = true

func newMPLSAccel(p *mplsAccelPlan) (mplsAccel, error) {
	if mplsAccelNeedsKernel && !mplsAvailable() {
		return nil, errors.New("the kernel has no MPLS forwarding (CONFIG_MPLS_ROUTING), which the fast path needs as its fallback")
	}
	b, err := newBPFMPLSMaps(p.Entries)
	if err != nil {
		return nil, err
	}
	if gen, err := newNLSockProto(syscall.NETLINK_GENERIC); err == nil {
		if reply, err := gen.query(genlIDCtrl, genlGetFamilyBody("netdev")); err == nil {
			if id, err := genlFamilyID(reply); err == nil {
				b.netdev, b.netdevID = gen, id
			}
		}
		if b.netdev == nil {
			gen.Close()
		}
	}
	b.plan = p
	go b.loop()
	return b, nil
}

// newBPFMPLSMaps creates the maps; programs are loaded when first attached.
func newBPFMPLSMaps(entries int) (*bpfMPLS, error) {
	p := &mplsAccelPlan{Entries: entries}
	b := &bpfMPLS{lfib: -1, stats: -1, lcnt: -1, egress: -1, ecnt: -1, entries: p.Entries,
		progs: map[mplsProgKey]int{}, insns: map[string]int{}, ifs: map[string]*mplsIfRT{},
		eslot: map[int]uint32{}, ewritten: map[int][2]uint32{}, kinds: map[int]string{},
		stop: make(chan struct{}), done: make(chan struct{})}
	maps := []struct {
		fd                      *int
		typ, key, val, n, flags uint32
		name                    string
	}{
		{&b.lfib, bpfMapHash, 4, mplsEntrySize, uint32(p.Entries), bpfFNoPrealloc, "bgpr_mpls_lfib"},
		{&b.stats, bpfMapPerCPUArray, 4, 8, mplsStatCount, 0, "bgpr_mpls_stat"},
		{&b.lcnt, bpfMapPerCPUArray, 4, mplsLCntSize, uint32(p.Entries), 0, "bgpr_mpls_lcnt"},
		{&b.egress, bpfMapHash, 4, 8, mplsEgressSlots, 0, "bgpr_mpls_egr"},
		{&b.ecnt, bpfMapPerCPUArray, 4, 8, mplsEgressSlots, 0, "bgpr_mpls_ecnt"},
	}
	for _, m := range maps {
		fd, err := bpfMapNewNamed(m.typ, m.key, m.val, m.n, m.flags, m.name)
		if err != nil {
			b.closeFDs()
			return nil, err
		}
		*m.fd = fd
	}
	return b, nil
}

func (b *bpfMPLS) logf(format string, a ...any) {
	msg := fmt.Sprintf(format, a...)
	slog.Warn("mpls fast path: "+msg, "proto", "mpls")
	b.log = append(b.log, MPLSAccelError{Time: time.Now().UTC().Format(time.RFC3339), Message: msg})
	if len(b.log) > 50 {
		b.log = b.log[len(b.log)-50:]
	}
}

func (b *bpfMPLS) loop() {
	defer close(b.done)
	t := time.NewTicker(250 * time.Millisecond)
	defer t.Stop()
	for {
		select {
		case <-b.stop:
			return
		case <-t.C:
			b.mu.Lock()
			b.reconcile()
			b.mu.Unlock()
		}
	}
}

func (b *bpfMPLS) Apply(p *mplsAccelPlan) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.plan != nil && b.plan.PropagateTTL != p.PropagateTTL {
		for _, st := range b.ifs {
			st.retryAt = time.Time{}
		}
	}
	b.plan = p
	b.reconcile()
}

// program returns the program for a hook, loading it the first time.
func (b *bpfMPLS) program(hook string, ttl bool) (int, error) {
	k := mplsProgKey{hook, ttl}
	if fd, ok := b.progs[k]; ok {
		return fd, nil
	}
	s := mplsProgSpec{tc: hook == "tc", egressBit: mplsEgressAny, propagateTTL: ttl,
		lfib: b.lfib, stats: b.stats, lcnt: b.lcnt, egress: b.egress, ecnt: b.ecnt}
	if hook == "xdp-native" {
		s.egressBit = mplsEgressNative
	}
	a := mplsProgram(s)
	if err := a.validate(); err != nil {
		return -1, err
	}
	code, err := a.assemble()
	if err != nil {
		return -1, err
	}
	typ := uint32(bpfProgXDP)
	if s.tc {
		typ = bpfProgSchedCl
	}
	fd, err := bpfProgNew(typ, code, mplsProgName)
	if err != nil {
		return -1, err
	}
	b.progs[k] = fd
	b.insns[hook] = len(code) / 8
	return fd, nil
}

// reconcile brings the attachments and the egress map in step. Caller holds mu.
func (b *bpfMPLS) reconcile() {
	want := map[string]mplsIfPlan{}
	for _, p := range b.plan.Ifaces {
		want[p.Iface] = p
	}
	for name, st := range b.ifs {
		if _, ok := want[name]; !ok {
			b.detach(st)
			delete(b.ifs, name)
		}
	}
	now := time.Now()
	for _, p := range b.plan.Ifaces {
		st := b.ifs[p.Iface]
		if st == nil {
			st = &mplsIfRT{}
			b.ifs[p.Iface] = st
		}
		idx, err := linkIndexByName(p.Iface)
		if err != nil {
			if st.mode != "" {
				st.mode, st.progID = "", 0 // the device and its program are gone
			}
			st.index, st.err = 0, "waiting for the device"
			continue
		}
		if st.mode != "" && (st.index != idx || st.plan != p || st.ttl != b.plan.PropagateTTL) {
			if st.index == idx {
				b.detach(st)
			}
			st.mode, st.progID, st.retryAt = "", 0, time.Time{}
		}
		st.plan, st.index = p, idx
		if st.mode == "" && !now.Before(st.retryAt) {
			if err := b.attach(st); err != nil {
				if st.err != err.Error() {
					b.logf("%s: %v", p.Iface, err)
				}
				st.err, st.retryAt = err.Error(), now.Add(5*time.Second)
			} else {
				st.err = ""
			}
		}
	}
	b.syncEgress()
}

func ifType(name string) string {
	t, _ := os.ReadFile("/sys/class/net/" + name + "/type")
	return strings.TrimSpace(string(t))
}

func (b *bpfMPLS) attach(st *mplsIfRT) error {
	if t := ifType(st.plan.Iface); t != "1" {
		return fmt.Errorf("not an Ethernet device (type %s): Linux forwards its MPLS packets", t)
	}
	ttl := b.plan.PropagateTTL
	// A veth peer hands over packets whose checksum is left to offload
	// (CHECKSUM_PARTIAL). Native XDP turns them into bare frames and a redirect
	// loses that state, so TCP through the router would arrive with bad checksums.
	// Physical NICs never receive such packets.
	veth := false
	if a, err := linkAttrs(st.index); err == nil {
		veth = attrKind(a) == "veth"
	}
	var modes []string
	switch st.plan.Backend {
	case mplsBackendTC:
		modes = []string{"tc"}
	case mplsBackendHybrid:
		modes = []string{"xdp-native", "tc"}
		if veth {
			modes = []string{"tc"}
		}
	default:
		switch st.plan.XDPMode {
		case "native":
			modes = []string{"xdp-native"}
			if veth && st.mode != "xdp-native" {
				b.logf("%s: native XDP on veth: packets the peer sends with checksum offload leave with bad checksums; turn off its tx checksumming (ethtool -K PEER tx off) or use xdp-mode auto", st.plan.Iface)
			}
		case "generic":
			modes = []string{"xdp-generic"}
		default:
			modes = []string{"xdp-native", "xdp-generic"}
			if veth {
				modes = []string{"xdp-generic"}
			}
		}
	}
	var errs []error
	for _, m := range modes {
		fd, err := b.program(m, ttl)
		if err != nil {
			return fmt.Errorf("%s program: %w", m, err)
		}
		if m == "tc" {
			if err := tcAttachIngressMPLS(st.index, fd); err != nil {
				errs = append(errs, fmt.Errorf("tc: %w", err))
				continue
			}
			st.mode, st.progID, st.ttl = m, 0, ttl
			b.detachXDP(st.index) // ours, if the mode changed from XDP
			return nil
		}
		cur, curFlags, err := xdpAttached(st.index)
		if err != nil {
			return err
		}
		if cur != 0 {
			if name, err := bpfProgNameByID(cur); err != nil || name != mplsProgName {
				errs = append(errs, fmt.Errorf("another XDP program (id %d, %q) is attached", cur, name))
				continue
			}
		}
		flags := uint32(xdpFlagsDrv)
		if m == "xdp-generic" {
			flags = xdpFlagsSKB
		}
		if cur != 0 && curFlags != flags {
			_ = xdpSet(st.index, -1, curFlags)
		}
		if err := xdpSet(st.index, fd, flags); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", m, err))
			continue
		}
		id, _, _ := bpfProgInfo(fd)
		st.mode, st.progID, st.ttl = m, id, ttl
		_ = tcDetachIngressMPLS(st.index)
		return nil
	}
	return errors.Join(errs...)
}

// detachXDP removes our XDP program from a device, if it has it.
func (b *bpfMPLS) detachXDP(index int) {
	id, flags, err := xdpAttached(index)
	if err != nil || id == 0 {
		return
	}
	if name, err := bpfProgNameByID(id); err == nil && name == mplsProgName {
		_ = xdpSet(index, -1, flags)
	}
}

func (b *bpfMPLS) detach(st *mplsIfRT) {
	switch st.mode {
	case "tc":
		if err := tcDetachIngressMPLS(st.index); err != nil {
			b.logf("%s: tc detach: %v", st.plan.Iface, err)
		}
	case "xdp-native", "xdp-generic":
		if id, flags, err := xdpAttached(st.index); err == nil && id == st.progID {
			if err := xdpSet(st.index, -1, flags); err != nil {
				b.logf("%s: XDP detach: %v", st.plan.Iface, err)
			}
		}
	}
	st.mode, st.progID = "", 0
}

// xdpFeatures returns each device's XDP features, from the netdev generic netlink
// family (Linux 6.3 and later); nil when the kernel has no such family.
func (b *bpfMPLS) xdpFeatures() map[int]uint64 {
	if b.netdev == nil {
		return nil
	}
	msgs, err := b.netdev.dump(b.netdevID, genlHeader(netdevCmdDevGet, 1))
	if err != nil {
		return nil
	}
	out := map[int]uint64{}
	for _, m := range msgs {
		if len(m.Data) < 4 {
			continue
		}
		a := parseAttrs(m.Data[4:])
		idx, ok := a[netdevAttrIfindex]
		f, ok2 := a[netdevAttrXDPFeat]
		if ok && ok2 && len(idx) >= 4 && len(f) >= 8 {
			out[int(binary.NativeEndian.Uint32(idx))] = binary.NativeEndian.Uint64(f)
		}
	}
	return out
}

// syncEgress writes the devices programs may redirect to: up Ethernet devices
// with carrier, and for native XDP only those whose driver takes redirected
// frames (a veth only while its peer can receive them).
func (b *bpfMPLS) syncEgress() {
	ifs, err := net.Interfaces()
	if err != nil {
		return
	}
	feats := b.xdpFeatures()
	nativeHere := map[int]bool{}
	for _, st := range b.ifs {
		if st.mode == "xdp-native" {
			nativeHere[st.index] = true
		}
	}
	seen := map[int]bool{}
	for _, ifc := range ifs {
		if ifc.Flags&net.FlagUp == 0 || ifc.Flags&net.FlagLoopback != 0 || ifType(ifc.Name) != "1" {
			continue
		}
		if c, err := os.ReadFile("/sys/class/net/" + ifc.Name + "/carrier"); err != nil || strings.TrimSpace(string(c)) != "1" {
			continue
		}
		kind, ok := b.kinds[ifc.Index]
		if !ok {
			if a, err := linkAttrs(ifc.Index); err == nil {
				kind = attrKind(a)
			}
			b.kinds[ifc.Index] = kind
		}
		if kind == "vrf" {
			continue
		}
		flags := uint32(mplsEgressAny)
		if feats != nil {
			if feats[ifc.Index]&netdevXDPActNdoXmit != 0 {
				flags |= mplsEgressNative
			}
		} else if nativeHere[ifc.Index] && kind != "veth" {
			flags |= mplsEgressNative
		}
		slot, ok := b.eslot[ifc.Index]
		if !ok {
			if len(b.eslot) >= mplsEgressSlots {
				continue
			}
			slot = uint32(len(b.eslot))
			b.eslot[ifc.Index] = slot
		}
		seen[ifc.Index] = true
		v := [2]uint32{flags, slot}
		if b.ewritten[ifc.Index] == v {
			continue
		}
		k, val := make([]byte, 4), make([]byte, 8)
		binary.NativeEndian.PutUint32(k, uint32(ifc.Index))
		binary.NativeEndian.PutUint32(val, flags)
		binary.NativeEndian.PutUint32(val[4:], slot)
		if err := bpfMapOp(bpfMapUpdate, b.egress, k, val); err != nil {
			b.logf("egress map: %v", err)
			continue
		}
		b.ewritten[ifc.Index] = v
	}
	for idx := range b.ewritten {
		if !seen[idx] {
			k := make([]byte, 4)
			binary.NativeEndian.PutUint32(k, uint32(idx))
			_ = bpfMapOp(bpfMapDelete, b.egress, k, nil)
			delete(b.ewritten, idx)
			delete(b.kinds, idx) // the index may come back as another device
		}
	}
}

func (b *bpfMPLS) Set(label uint32, value []byte) error {
	k := make([]byte, 4)
	binary.NativeEndian.PutUint32(k, label)
	return bpfMapOp(bpfMapUpdate, b.lfib, k, value)
}

func (b *bpfMPLS) Delete(label uint32) error {
	k := make([]byte, 4)
	binary.NativeEndian.PutUint32(k, label)
	err := bpfMapOp(bpfMapDelete, b.lfib, k, nil)
	if errors.Is(err, syscall.ENOENT) {
		return nil
	}
	return err
}

func (b *bpfMPLS) ZeroSlot(slot uint32) {
	k := make([]byte, 4)
	binary.NativeEndian.PutUint32(k, slot)
	_ = bpfMapOp(bpfMapUpdate, b.lcnt, k, make([]byte, mplsLCntSize*possibleCPUs()))
}

// percpu sums a per-CPU array entry of words 64-bit counters.
func percpuSum(fd int, key uint32, words int) []uint64 {
	n := possibleCPUs()
	v := make([]byte, 8*words*n)
	k := make([]byte, 4)
	binary.NativeEndian.PutUint32(k, key)
	out := make([]uint64, words)
	if bpfMapOp(bpfMapLookup, fd, k, v) != nil {
		return out
	}
	for c := range n {
		for i := range out {
			out[i] += binary.NativeEndian.Uint64(v[(c*words+i)*8:])
		}
	}
	return out
}

// fdMemlock is the memory the kernel charges for a map.
func fdMemlock(fd int) uint64 {
	b, err := os.ReadFile("/proc/self/fdinfo/" + strconv.Itoa(fd))
	if err != nil {
		return 0
	}
	for _, l := range strings.Split(string(b), "\n") {
		if v, ok := strings.CutPrefix(l, "memlock:"); ok {
			n, _ := strconv.ParseUint(strings.TrimSpace(v), 10, 64)
			return n
		}
	}
	return 0
}

func (b *bpfMPLS) Status(slots map[uint32]uint32, withLabels bool) MPLSAccelStatus {
	b.mu.Lock()
	defer b.mu.Unlock()
	st := MPLSAccelStatus{Counters: map[string]uint64{}, Kernel: map[string]string{}}
	for i, name := range mplsStatNames {
		st.Counters[name] = percpuSum(b.stats, uint32(i), 1)[0]
	}
	for _, fd := range []int{b.lfib, b.stats, b.lcnt, b.egress, b.ecnt} {
		st.MapMemory += fdMemlock(fd)
	}
	for _, p := range b.plan.Ifaces {
		s := b.ifs[p.Iface]
		i := MPLSAccelIf{Name: p.Iface, Backend: p.Backend, Mode: "linux"}
		if s != nil {
			if s.mode != "" {
				i.Mode, i.ProgID = s.mode, s.progID
			}
			i.Error = s.err
		}
		st.Interfaces = append(st.Interfaces, i)
	}
	for _, hook := range []string{"xdp-native", "xdp-generic", "tc"} {
		if n, ok := b.insns[hook]; ok {
			st.Programs = append(st.Programs, MPLSAccelProg{Hook: hook, Instructions: n})
		}
	}
	for idx, v := range b.ewritten {
		name := strconv.Itoa(idx)
		if ifc, err := net.InterfaceByIndex(idx); err == nil {
			name = ifc.Name
		}
		st.Egress = append(st.Egress, MPLSAccelEgress{Interface: name, Ifindex: idx, TC: v[0]&mplsEgressAny != 0,
			Native: v[0]&mplsEgressNative != 0, Redirected: percpuSum(b.ecnt, v[1], 1)[0]})
	}
	sortEgress(st.Egress)
	if withLabels {
		for slot, label := range slots {
			c := percpuSum(b.lcnt, slot, 3)
			st.LabelStats = append(st.LabelStats, MPLSAccelLabel{Label: label, Packets: c[0], Bytes: c[1], Punted: c[2]})
		}
	}
	st.Log = append(st.Log, b.log...)
	for k, v := range kernelAccelCaps() {
		st.Kernel[k] = v
	}
	st.Kernel["netdev_xdp_features"] = "yes"
	if b.netdev == nil {
		st.Kernel["netdev_xdp_features"] = "no: native XDP redirects only to devices with this program, not veth"
	}
	return st
}

func (b *bpfMPLS) closeFDs() {
	for _, fd := range b.progs {
		syscall.Close(fd)
	}
	for _, fd := range []int{b.lfib, b.stats, b.lcnt, b.egress, b.ecnt} {
		if fd >= 0 {
			syscall.Close(fd)
		}
	}
	if b.netdev != nil {
		b.netdev.Close()
	}
}

func (b *bpfMPLS) Close() {
	close(b.stop)
	<-b.done
	b.mu.Lock()
	defer b.mu.Unlock()
	for _, st := range b.ifs {
		b.detach(st)
	}
	b.closeFDs()
}

// ---------------------------------------------------------------- tc ingress

func tcMPLSFilter(ifindex int) []byte {
	info := uint32(mplsTCPrio)<<16 | uint32(htons(0x8847))
	return tcMsg(ifindex, 1, 0xfffffff2, info) // ingress of clsact
}

// tcAttachIngressMPLS makes prog the direct-action classifier for MPLS packets on
// the device's ingress, at our priority, replacing the one there.
func tcAttachIngressMPLS(ifindex, prog int) error {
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
	opts = rtattr(opts, 6, nlU32(uint32(prog)))
	opts = rtattr(opts, 7, []byte(mplsProgName+"\x00"))
	opts = rtattr(opts, 8, nlU32(1)) // direct action
	f := tcMPLSFilter(ifindex)
	f = rtattr(f, 1, []byte("bpf\x00"))
	f = rtattr(f, 2|0x8000, opts)
	if err := s.request(syscall.RTM_NEWTFILTER, syscall.NLM_F_CREATE|syscall.NLM_F_REPLACE, f); err != nil {
		return fmt.Errorf("tc bpf filter: %w", err)
	}
	return nil
}

// tcDetachIngressMPLS removes our classifier; none there is not an error.
func tcDetachIngressMPLS(ifindex int) error {
	s, err := newNLSock()
	if err != nil {
		return err
	}
	defer s.Close()
	m := tcMPLSFilter(ifindex)
	binary.NativeEndian.PutUint32(m[8:], 0) // every handle at our priority
	err = s.request(syscall.RTM_DELTFILTER, 0, m)
	if err == nil || errors.Is(err, syscall.ENOENT) || errors.Is(err, syscall.EINVAL) || errors.Is(err, syscall.ENODEV) {
		return nil
	}
	return err
}

// mplsAccelCleanup removes fast paths from devices not in keep: what an earlier
// run of the router left after a crash.
func mplsAccelCleanup(keep map[string]bool) {
	ifs, err := net.Interfaces()
	if err != nil {
		return
	}
	for _, ifc := range ifs {
		if keep[ifc.Name] {
			continue
		}
		if id, flags, err := xdpAttached(ifc.Index); err == nil && id != 0 {
			if name, err := bpfProgNameByID(id); err == nil && name == mplsProgName {
				if xdpSet(ifc.Index, -1, flags) == nil {
					slog.Info("mpls: removed an XDP fast path left by an earlier run", "interface", ifc.Name)
				}
			}
		}
		_ = tcDetachIngressMPLS(ifc.Index)
	}
}
