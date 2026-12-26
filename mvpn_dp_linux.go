package main

import (
	"encoding/binary"
	"errors"
	"fmt"
	"syscall"
)

// The kernel side of multicast VPNs: the maps and programs of mvpn_bpf.go and the device
// pair of each VRF, next to the pseudowires in linuxL2DP, whose decapsulation programs
// the labels share.

const (
	mvMapFlows = 1 << 15
	mvMapNH    = 1 << 12
)

type linuxMV struct {
	nh, tx, rx int
	txp, rxp   int
	devs       map[uint32]mvLinuxDev
	labels     map[uint32]bool
}

type mvLinuxDev struct{ outer, inner int }

func (d *linuxL2DP) mvLoad() (_ *linuxMV, err error) {
	if d.mv != nil {
		return d.mv, nil
	}
	x := &linuxMV{nh: -1, tx: -1, rx: -1, txp: -1, rxp: -1, devs: map[uint32]mvLinuxDev{}, labels: map[uint32]bool{}}
	defer func() {
		if err != nil {
			x.close()
		}
	}()
	for _, m := range []struct {
		fd            *int
		key, val, max uint32
		flags         uint32
		name          string
	}{
		{&x.nh, 4, pwTxValueLen, mvMapNH, 0, "bgpr_mv_nh"},
		{&x.tx, mvKeyLen, mvTxValueLen, mvMapFlows, bpfFNoPrealloc, "bgpr_mv_tx"},
		{&x.rx, mvKeyLen, mvRxValueLen, mvMapFlows, bpfFNoPrealloc, "bgpr_mv_rx"},
	} {
		if *m.fd, err = bpfMapNewNamed(bpfMapHash, m.key, m.val, m.max, m.flags, m.name); err != nil {
			return nil, err
		}
	}
	for _, p := range []struct {
		fd   *int
		prog *bpfAsm
		name string
	}{
		{&x.txp, mvTxProgram(x.tx, x.nh), mvTxName},
		{&x.rxp, mvRxProgram(x.rx), mvRxName},
	} {
		code, err := p.prog.assemble()
		if err != nil {
			return nil, fmt.Errorf("%s: %w", p.name, err)
		}
		if *p.fd, err = bpfProgNew(bpfProgSchedCl, code, p.name); err != nil {
			return nil, fmt.Errorf("%s: %w", p.name, err)
		}
	}
	d.mv = x
	return x, nil
}

func (x *linuxMV) close() {
	for _, fd := range []*int{&x.txp, &x.rxp, &x.nh, &x.tx, &x.rx} {
		if *fd >= 0 {
			syscall.Close(*fd)
			*fd = -1
		}
	}
}

// SetVRF makes a VRF's device pair, or puts right what changed.
func (d *linuxL2DP) SetVRF(p mvDevPlan) (inner int, err error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	x, err := d.mvLoad()
	if err != nil {
		return 0, fmt.Errorf("mvpn: %w", err)
	}
	out, in := mvOuterName(p.Table), mvInnerName(p.Table)
	for _, n := range []string{out, in} {
		if _, err := ifIndex(n); err == nil && !ownedDevice(n, l2vpnAlias) {
			return 0, fmt.Errorf("mvpn: an interface %s exists and is not managed by the router", n)
		}
	}
	if _, err := ifIndex(out); err != nil {
		if i, err := ifIndex(in); err == nil { // half a pair: start again
			_ = d.nl.request(syscall.RTM_DELLINK, 0, ifInfoMsg(i, 0, 0))
		}
		if err := l2nlVethAdd(d.nl, out, in, p.MTU); err != nil {
			return 0, fmt.Errorf("mvpn: create %s: %w", out, err)
		}
	}
	dev := mvLinuxDev{}
	if dev.outer, err = ifIndex(out); err != nil {
		return 0, err
	}
	if dev.inner, err = ifIndex(in); err != nil {
		return 0, err
	}
	for _, n := range []string{in, out} {
		l2TxOffloadsOff(n)
	}
	for _, i := range []int{dev.outer, dev.inner} {
		if err := d.nl.request(syscall.RTM_NEWLINK, 0, linkAliasBody(i, l2vpnAlias)); err != nil {
			return 0, fmt.Errorf("mvpn: mark %s: %w", out, err)
		}
		if err := l2nlSetMTU(d.nl, i, p.MTU); err != nil {
			return 0, fmt.Errorf("mvpn: %s mtu %d: %w", in, p.MTU, err)
		}
	}
	l2NoIPv6(d.nl, dev.outer)
	if err := l2nlNoIPv6(d.nl, dev.inner); err != nil { // no address, but IPv6 packets come in
		return 0, fmt.Errorf("mvpn: %s: %w", in, err)
	}
	vrf, err := ifIndex(p.VRF)
	if err != nil {
		return 0, fmt.Errorf("mvpn: vrf %s: %w", p.VRF, err)
	}
	if l2linkMaster(dev.inner) != vrf {
		if err := l2nlSetMaster(d.nl, dev.inner, vrf); err != nil {
			return 0, fmt.Errorf("mvpn: %s into vrf %s: %w", in, p.VRF, err)
		}
	}
	// The sources are never behind this device for the kernel. The filter of the program
	// is stricter than the kernel's: by label and flow.
	if err := writeSysctl("net/ipv4/conf/"+in+"/rp_filter", "0"); err != nil {
		return 0, fmt.Errorf("mvpn: %s: %w", in, err)
	}
	_ = writeSysctl("net/ipv6/conf/"+in+"/accept_ra", "0")
	if dev != x.devs[p.Table] {
		if err := bpfMapOp(bpfMapUpdate, x.rx, mvOtherKey(uint32(dev.inner)), mvRxValue(0, 0)); err != nil {
			return 0, fmt.Errorf("mvpn: %w", err)
		}
	}
	// the filter first: nothing may come in without it
	if err := tcAttachIngress(d.nl, dev.inner, x.rxp, mvRxName); err != nil {
		return 0, fmt.Errorf("mvpn: %s: %w", in, err)
	}
	if err := tcAttachIngress(d.nl, dev.outer, x.txp, mvTxName); err != nil {
		return 0, fmt.Errorf("mvpn: %s: %w", out, err)
	}
	for _, i := range []int{dev.outer, dev.inner} {
		if err := l2nlSetUp(d.nl, i, true); err != nil {
			return 0, fmt.Errorf("mvpn: %s up: %w", in, err)
		}
	}
	made := x.devs[p.Table] != dev
	x.devs[p.Table] = dev
	if made { // a driver may be decapsulating
		if err := d.afterPW(&l2pwState{outer: dev.outer, inner: dev.inner}); err != nil {
			return 0, fmt.Errorf("mvpn: %s: %w", in, err)
		}
	}
	return dev.inner, nil
}

func (d *linuxL2DP) VRFReady(p mvDevPlan) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.mv == nil {
		return false
	}
	in, err := ifIndex(mvInnerName(p.Table))
	vrf, err2 := ifIndex(p.VRF)
	return err == nil && err2 == nil && d.mv.devs[p.Table].inner == in && l2linkMaster(in) == vrf
}

// DelVRF removes a VRF's pair. Its labels and flows are taken away by the caller first.
func (d *linuxL2DP) DelVRF(table uint32) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.mv == nil {
		return nil
	}
	if dev, ok := d.mv.devs[table]; ok {
		_ = bpfMapOp(bpfMapDelete, d.mv.rx, mvOtherKey(uint32(dev.inner)), nil)
		delete(d.mv.devs, table)
	}
	return l2DeleteOwned(d.nl, mvOuterName(table))
}

// SetLabel lets packets with a label into a VRF, marked with the sender's number.
func (d *linuxL2DP) SetLabel(label, table, sender uint32) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.mv == nil || d.mv.devs[table].outer == 0 {
		return fmt.Errorf("mvpn: table %d has no device", table)
	}
	v := (&pwRxValue{Ifindex: uint32(d.mv.devs[table].outer), IP: true, Sender: sender}).bytes()
	if old := d.lookup(d.rx, label, pwRxValueLen); old != nil && d.mv.labels[label] {
		copy(v[pwRxPackets:], old[pwRxPackets:])
	}
	if err := bpfMapOp(bpfMapUpdate, d.rx, l2key(label), v); err != nil {
		return fmt.Errorf("mvpn: label %d: %w", label, err)
	}
	d.mv.labels[label] = true
	return nil
}

func (d *linuxL2DP) DelLabel(label uint32) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.mv != nil && d.mv.labels[label] {
		delete(d.mv.labels, label)
		_ = bpfMapOp(bpfMapDelete, d.rx, l2key(label), nil)
	}
}

func (d *linuxL2DP) LabelCounters(label uint32) (c l2PWCounters) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.mv != nil && d.mv.labels[label] {
		c.RxPackets, c.RxBytes, c.RxDropped = pwRxCounters(d.lookup(d.rx, label, pwRxValueLen))
	}
	return c
}

// SetCopy programs the encapsulation toward one PE; nil removes it.
func (d *linuxL2DP) SetCopy(id uint32, v *pwTxValue) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	x, err := d.mvLoad()
	if err != nil {
		return err
	}
	if v == nil {
		if err := bpfMapOp(bpfMapDelete, x.nh, l2key(id), nil); err != nil && !errors.Is(err, syscall.ENOENT) {
			return err
		}
		return nil
	}
	b := v.bytes()
	if old := d.lookup(x.nh, id, pwTxValueLen); old != nil {
		copy(b[pwTxPackets:], old[pwTxPackets:])
	}
	return bpfMapOp(bpfMapUpdate, x.nh, l2key(id), b)
}

func (d *linuxL2DP) CopyCounters(id uint32) (c l2PWCounters) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.mv != nil {
		c.TxPackets, c.TxBytes, c.TxNoNeigh, c.TxDropped = pwTxCounters(d.lookup(d.mv.nh, id, pwTxValueLen))
	}
	return c
}

func (x *linuxMV) flow(fd int, key []byte, size int) []byte {
	v := make([]byte, size)
	if bpfMapOp(bpfMapLookup, fd, key, v) != nil {
		return nil
	}
	return v
}

// SetSend sets the copies of a flow that leaves the VRF for other PEs; nil: none.
func (d *linuxL2DP) SetSend(table uint32, f sgKey, copies []uint32) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.mv == nil || d.mv.devs[table].outer == 0 {
		return fmt.Errorf("mvpn: table %d has no device", table)
	}
	k := mvFlowKey(uint32(d.mv.devs[table].outer), f.S, f.G)
	if copies == nil {
		_ = bpfMapOp(bpfMapDelete, d.mv.tx, k, nil)
		return nil
	}
	v := mvTxValue(copies)
	if old := d.mv.flow(d.mv.tx, k, mvTxValueLen); old != nil {
		copy(v[:mvTxCount], old[:mvTxCount])
	}
	return bpfMapOp(bpfMapUpdate, d.mv.tx, k, v)
}

// SetTake says from which senders a flow is taken; nil: from nobody.
func (d *linuxL2DP) SetTake(table uint32, f sgKey, t *mvTake) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.mv == nil || d.mv.devs[table].inner == 0 {
		return fmt.Errorf("mvpn: table %d has no device", table)
	}
	k := mvFlowKey(uint32(d.mv.devs[table].inner), f.S, f.G)
	if t == nil {
		_ = bpfMapOp(bpfMapDelete, d.mv.rx, k, nil)
		return nil
	}
	v := mvRxValue(t.From, t.From2)
	if old := d.mv.flow(d.mv.rx, k, mvRxValueLen); old != nil {
		copy(v[mvRxPackets:], old[mvRxPackets:])
	}
	return bpfMapOp(bpfMapUpdate, d.mv.rx, k, v)
}

func (d *linuxL2DP) FlowCounters(table uint32, f sgKey) (c mvFlowCounters) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.mv == nil {
		return c
	}
	dev := d.mv.devs[table]
	if v := d.mv.flow(d.mv.tx, mvFlowKey(uint32(dev.outer), f.S, f.G), mvTxValueLen); v != nil {
		c.TxPackets, c.TxBytes = binary.NativeEndian.Uint64(v[mvTxPackets:]), binary.NativeEndian.Uint64(v[mvTxBytes:])
	}
	if v := d.mv.flow(d.mv.rx, mvFlowKey(uint32(dev.inner), f.S, f.G), mvRxValueLen); v != nil {
		c.RxPackets, c.WrongPE = binary.NativeEndian.Uint64(v[mvRxPackets:]), binary.NativeEndian.Uint64(v[mvRxOther:])
	}
	return c
}

// Unjoined counts the packets that came for flows nobody joined.
func (d *linuxL2DP) Unjoined(table uint32) uint64 {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.mv == nil {
		return 0
	}
	if v := d.mv.flow(d.mv.rx, mvOtherKey(uint32(d.mv.devs[table].inner)), mvRxValueLen); v != nil {
		return binary.NativeEndian.Uint64(v[mvRxOther:])
	}
	return 0
}

// CloseMVPN removes everything of multicast VPNs; pseudowires and EVPN go on.
func (d *linuxL2DP) CloseMVPN() {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.mvClose()
}

func (d *linuxL2DP) mvClose() {
	x := d.mv
	if x == nil {
		return
	}
	for l := range x.labels {
		_ = bpfMapOp(bpfMapDelete, d.rx, l2key(l), nil)
	}
	for t := range x.devs {
		_ = l2DeleteOwned(d.nl, mvOuterName(t))
	}
	x.close()
	d.mv = nil
}

var _ mvDataplane = (*linuxL2DP)(nil)
