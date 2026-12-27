//go:build linux

package main

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"slices"
	"strings"
	"syscall"
)

// EVPN over MPLS in the Linux kernel: the maps and programs of evpn_mpls_bpf.go on the
// devices that linuxL2DP makes, the MACs of other PEs in the bridge, and the ports of
// Ethernet segments.

const (
	evMapMACs = 1 << 18
	evMapNH   = 1 << 14

	iflaBrportUnicastFlood = 9
	iflaBrportMcastFlood   = 27
	iflaBrportBcastFlood   = 30
)

type linuxEV struct {
	fdb, group, nh, esitx, src, split int
	uni, bum, srcp, splitp, wire      int
	groups                            map[uint32][]uint32
	ports                             map[string]evLinuxPort
	gw                                map[uint32]int // the gateway filter of an instance
}

type evLinuxPort struct {
	evESPort
	idx, block, flood int
}

// evpnLoad makes the maps and programs when the first instance needs them.
func (d *linuxL2DP) evpnLoad() (_ *linuxEV, err error) {
	if d.ev != nil {
		return d.ev, nil
	}
	if err := d.evGate.open(); err != nil {
		return nil, err
	}
	x := &linuxEV{fdb: -1, group: -1, nh: -1, esitx: -1, src: -1, split: -1, uni: -1, bum: -1, srcp: -1, splitp: -1, wire: -1,
		groups: map[uint32][]uint32{}, ports: map[string]evLinuxPort{}, gw: map[uint32]int{}}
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
		{&x.fdb, mhKnownKeyLen, 4, evMapMACs, bpfFNoPrealloc, "bgpr_ev_fdb"},
		{&x.group, 8, 4, evMapNH * evBuckets, bpfFNoPrealloc, "bgpr_ev_grp"},
		{&x.nh, 4, pwTxValueLen, evMapNH, 0, "bgpr_ev_nh"},
		{&x.esitx, 8, pwTxValueLen, evMapNH, 0, "bgpr_ev_esi"},
		{&x.src, 4, 4, l2vpnMapSize, 0, "bgpr_ev_src"},
		{&x.split, 8, 8, l2vpnMapSize, 0, "bgpr_ev_split"},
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
		{&x.uni, evUniProgram(x.fdb, x.group, x.nh), evUniName},
		{&x.bum, evFloodProgram(d.tx, x.esitx), evFloodProg},
		{&x.srcp, evSrcProgram(x.src), evSrcName},
		{&x.splitp, evSplitProgram(x.split, d.evGate.lease, d.evGate.progs), evSplitName},
		{&x.wire, evWireProgram(x.group, x.nh), evWireName},
	} {
		code, err := p.prog.assemble()
		if err != nil {
			return nil, fmt.Errorf("%s: %w", p.name, err)
		}
		if *p.fd, err = bpfProgNew(bpfProgSchedCl, code, p.name); err != nil {
			return nil, fmt.Errorf("%s: %w", p.name, err)
		}
	}
	d.ev = x
	return x, nil
}

func (x *linuxEV) close() {
	for _, fd := range x.gw {
		syscall.Close(fd)
	}
	for _, fd := range []*int{&x.uni, &x.bum, &x.srcp, &x.splitp, &x.wire, &x.fdb, &x.group, &x.nh, &x.esitx, &x.src, &x.split} {
		if *fd >= 0 {
			syscall.Close(*fd)
			*fd = -1
		}
	}
}

// evProgram is the encapsulation program of a device.
func (d *linuxL2DP) evProgram(p *l2PWPlan) (int, string, error) {
	if p.EV == evNone || p.EV == evFlood { // nothing goes into an evFlood device
		return d.enc, pwEncName, nil
	}
	x, err := d.evpnLoad()
	if err != nil {
		return 0, "", err
	}
	if p.EV == evMain {
		return x.uni, evUniName, nil
	}
	if p.EV == evWirePort {
		return x.wire, evWireName, nil
	}
	return x.bum, evFloodProg, nil
}

// evDevice sets what is special about a device of an instance: the bridge neither learns
// on it nor floods to it, but to those toward the PEs, and what goes there is marked with
// the segment it came from.
func (d *linuxL2DP) evDevice(st *l2pwState, p *l2PWPlan) error {
	if p.EV == evNone {
		return nil
	}
	if p.EV == evWirePort {
		if st.wire != 0 && st.wire != st.outer {
			_ = d.setGroup(uint32(st.wire), nil)
		}
		st.wire = st.outer
		return d.setGroup(uint32(st.outer), p.NHs)
	}
	if err := l2nlBrport(d.nl, st.inner, false, p.EV == evFloodTx); err != nil {
		return fmt.Errorf("l2vpn: %s: %w", p.Name, err)
	}
	st.evi = p.EVI
	if d.ev != nil && d.ev.gw[p.EVI] != 0 {
		if err := d.gatewayFilter(st, d.ev.gw[p.EVI]); err != nil {
			return fmt.Errorf("l2vpn: %s: %w", p.Name, err)
		}
	}
	if p.EV != evFloodTx {
		return nil
	}
	x, err := d.evpnLoad()
	if err != nil {
		return err
	}
	if err := l2tcAttachAt(d.nl, st.inner, tcEgressParent, x.srcp, evSrcName, l2vpnTCPrio, 0x0003); err != nil {
		return fmt.Errorf("l2vpn: %s: %w", p.Name, err)
	}
	for seg, tx := range p.ESITx {
		k, v := evPairKey(uint32(st.outer), seg), tx.bytes()
		if old := d.lookupKey(x.esitx, k, pwTxValueLen); old != nil {
			copy(v[pwTxPackets:], old[pwTxPackets:])
		}
		if err := bpfMapOp(bpfMapUpdate, x.esitx, k, v); err != nil {
			return fmt.Errorf("l2vpn: %s segment %d: %w", p.Name, seg, err)
		}
	}
	for _, seg := range st.esi {
		if _, ok := p.ESITx[seg]; !ok {
			_ = bpfMapOp(bpfMapDelete, x.esitx, evPairKey(uint32(st.outer), seg), nil)
		}
	}
	st.esi = st.esi[:0]
	for seg := range p.ESITx {
		st.esi = append(st.esi, seg)
	}
	return nil
}

func (d *linuxL2DP) lookupKey(fd int, key []byte, size int) []byte {
	v := make([]byte, size)
	if bpfMapOp(bpfMapLookup, fd, key, v) != nil {
		return nil
	}
	return v
}

// setRx2 points a pair of labels, an instance's floods over a segment, at a device.
func (d *linuxL2DP) setRx2(st *l2pwState, p l2PWPlan, outer int) error {
	k := [2]uint32{p.RxLabel, p.RxESI}
	rx := p.Rx
	rx.Ifindex = uint32(outer)
	v := rx.bytes()
	if old := d.lookupKey(d.rx2, evPairKey(st.rx2[0], st.rx2[1]), pwRxValueLen); old != nil {
		copy(v[pwRxPackets:], old[pwRxPackets:])
	}
	if err := bpfMapOp(bpfMapUpdate, d.rx2, evPairKey(k[0], k[1]), v); err != nil {
		return fmt.Errorf("l2vpn: %s rx labels %v: %w", p.Name, k, err)
	}
	if st.rx2 != k && st.rx2 != [2]uint32{} {
		_ = bpfMapOp(bpfMapDelete, d.rx2, evPairKey(st.rx2[0], st.rx2[1]), nil)
	}
	st.rx2 = k
	return nil
}

// evForget removes the map entries of a device that goes away.
func (d *linuxL2DP) evForget(st *l2pwState) {
	if st.wire != 0 {
		_ = d.setGroup(uint32(st.wire), nil)
	}
	if st.rx2 != [2]uint32{} {
		_ = bpfMapOp(bpfMapDelete, d.rx2, evPairKey(st.rx2[0], st.rx2[1]), nil)
	}
	for _, seg := range st.esi {
		_ = bpfMapOp(bpfMapDelete, d.ev.esitx, evPairKey(uint32(st.outer), seg), nil)
	}
}

// evCounters adds the counters of the segments' encapsulations.
func (d *linuxL2DP) evCounters(st *l2pwState, c *l2PWCounters) {
	for _, seg := range st.esi {
		p, b, n, x := pwTxCounters(d.lookupKey(d.ev.esitx, evPairKey(uint32(st.outer), seg), pwTxValueLen))
		c.TxPackets, c.TxBytes, c.TxNoNeigh, c.TxDropped = c.TxPackets+p, c.TxBytes+b, c.TxNoNeigh+n, c.TxDropped+x
	}
	if st.rx2 != [2]uint32{} {
		c.RxPackets, c.RxBytes, c.RxDropped = pwRxCounters(d.lookupKey(d.rx2, evPairKey(st.rx2[0], st.rx2[1]), pwRxValueLen))
	}
}

// l2nlBrport sets whether a bridge port learns and whether frames are flooded to it.
func l2nlBrport(nl *nlSock, idx int, learn, flood bool) error {
	b := ifInfoMsg(idx, 0, 0)
	b[0] = syscall.AF_BRIDGE
	bit := func(on bool) []byte { return []byte{byte(b2i(on))} }
	var a []byte
	a = rtattr(a, iflaBrportLearn, bit(learn))
	a = rtattr(a, iflaBrportUnicastFlood, bit(flood))
	a = rtattr(a, iflaBrportMcastFlood, bit(flood))
	a = rtattr(a, iflaBrportBcastFlood, bit(flood))
	return nl.request(syscall.RTM_SETLINK, 0, rtattr(b, iflaProtinfo|nlaFNested, a))
}

// ---------------------------------------------------------------- next hops and MACs

func (d *linuxL2DP) SetNexthop(id uint32, v *pwTxValue) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	x, err := d.evpnLoad()
	if err != nil {
		return err
	}
	if v == nil {
		return bpfMapOp(bpfMapDelete, x.nh, evU32(id), nil)
	}
	b := v.bytes()
	if old := d.lookup(x.nh, id, pwTxValueLen); old != nil {
		copy(b[pwTxPackets:], old[pwTxPackets:])
	}
	return bpfMapOp(bpfMapUpdate, x.nh, evU32(id), b)
}

func (d *linuxL2DP) NexthopCounters(id uint32) (c l2PWCounters) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.ev != nil {
		c.TxPackets, c.TxBytes, c.TxNoNeigh, c.TxDropped = pwTxCounters(d.lookup(d.ev.nh, id, pwTxValueLen))
	}
	return c
}

func (d *linuxL2DP) SetNHGroup(id uint32, members []uint32) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.setGroup(id, members)
}

func (d *linuxL2DP) setGroup(id uint32, members []uint32) error {
	x, err := d.evpnLoad()
	if err != nil {
		return err
	}
	var errs []error
	for i := uint32(0); i < evBuckets; i++ {
		if len(members) == 0 {
			_ = bpfMapOp(bpfMapDelete, x.group, evPairKey(id, i), nil)
			continue
		}
		errs = append(errs, bpfMapOp(bpfMapUpdate, x.group, evPairKey(id, i), evU32(members[int(i)%len(members)])))
	}
	return errors.Join(errs...)
}

func (d *linuxL2DP) evMainPort(evi uint32) (*l2pwState, error) {
	st := d.pws[evMainName(evi)]
	if st == nil || d.ev == nil {
		return nil, fmt.Errorf("evpn instance %d has no devices", evi)
	}
	return st, nil
}

func (d *linuxL2DP) SetMAC(evi uint32, mac []byte, id uint32) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	st, err := d.evMainPort(evi)
	if err != nil {
		return err
	}
	if err := bpfMapOp(bpfMapUpdate, d.ev.fdb, mhKnownKey(uint32(st.outer), mac), evU32(id)); err != nil {
		return err
	}
	return d.nl.request(syscall.RTM_NEWNEIGH, syscall.NLM_F_CREATE|syscall.NLM_F_REPLACE,
		rtattr(ndmsg(st.inner, nudReachable, ntfMaster|ntfExtLearned), ndaLLAddr, mac))
}

func (d *linuxL2DP) DelMAC(evi uint32, mac []byte) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	st, err := d.evMainPort(evi)
	if err != nil {
		return nil // went with the devices
	}
	// not there when the MAC has moved to a local port: the bridge changed the entry
	err = d.nl.request(syscall.RTM_DELNEIGH, 0, rtattr(ndmsg(st.inner, 0, ntfMaster), ndaLLAddr, mac))
	_ = bpfMapOp(bpfMapDelete, d.ev.fdb, mhKnownKey(uint32(st.outer), mac), nil)
	return err
}

// ---------------------------------------------------------------- routing

// SetGateway puts the filter of an anycast gateway (gwFilterProgram) on every device of
// the instance, and on those that come later.
func (d *linuxL2DP) SetGateway(evi uint32, mac net.HardwareAddr, addrs []netip.Addr) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	x, err := d.evpnLoad()
	if err != nil {
		return err
	}
	prog := 0
	if len(addrs) > 0 {
		a, err := gwFilterProgram(mac, addrs)
		if err != nil {
			return err
		}
		code, err := a.assemble()
		if err != nil {
			return err
		}
		if prog, err = bpfProgNew(bpfProgSchedCl, code, gwProgName); err != nil {
			return err
		}
	}
	if old := x.gw[evi]; old != 0 {
		syscall.Close(old)
		delete(x.gw, evi)
	}
	if prog != 0 {
		x.gw[evi] = prog
	}
	var errs []error
	for _, st := range d.pws {
		if st.evi == evi {
			errs = append(errs, d.gatewayFilter(st, prog))
		}
	}
	return errors.Join(errs...)
}

func (d *linuxL2DP) gatewayFilter(st *l2pwState, prog int) error {
	var errs []error
	for _, parent := range []uint32{tcIngressParent, tcEgressParent} {
		if prog == 0 {
			_ = d.nl.request(syscall.RTM_DELTFILTER, 0, tcMsg(st.inner, 1, parent, gwTCInfo()))
			continue
		}
		errs = append(errs, l2tcAttachAt(d.nl, st.inner, parent, prog, gwProgName, gwTCPrio, 0x0003))
	}
	return errors.Join(errs...)
}

// routedBridge gives the bridge of a bridge domain with an interface IPv6 and a MAC
// address that does not follow its ports: mac if there is one and nobody has set another
// (NET_ADDR_SET); without an interface, IPv6 goes.
func routedBridge(nl *nlSock, idx int, on bool, mac [6]byte) error {
	ifc, err := net.InterfaceByIndex(idx)
	if err != nil {
		return err
	}
	if !on {
		l2NoIPv6(nl, idx)
		return nil
	}
	addr := ifc.HardwareAddr
	if b, err := os.ReadFile("/sys/class/net/" + ifc.Name + "/addr_assign_type"); mac != [6]byte{} && err == nil && strings.TrimSpace(string(b)) != "3" {
		addr = mac[:]
	}
	_ = writeSysctl("net/ipv6/conf/"+ifc.Name+"/disable_ipv6", "0")
	in6 := rtattr(nil, iflaInet6AddrGenMode, []byte{0})
	_ = nl.request(syscall.RTM_NEWLINK, 0, rtattr(ifInfoMsg(idx, 0, 0), iflaAfSpec|nlaFNested, rtattr(nil, afINET6|nlaFNested, in6)))
	return nl.request(syscall.RTM_NEWLINK, 0, rtattr(ifInfoMsg(idx, 0, 0), iflaAddress, addr))
}

// ---------------------------------------------------------------- Ethernet segments

// SetSegments is called often: it only does what is not done yet.
func (d *linuxL2DP) SetSegments(ports []evESPort) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if len(ports) == 0 && (d.ev == nil || len(d.ev.ports) == 0) {
		return nil
	}
	x, err := d.evpnLoad()
	if err != nil {
		return err
	}
	var errs []error
	want := map[string]bool{}
	// ports that stop flooding come before those that start
	ports = slices.Clone(ports)
	slices.SortStableFunc(ports, func(a, b evESPort) int { return int(b2i(a.Flood) - b2i(b.Flood)) })
	for _, p := range ports {
		want[p.Port] = true
		idx, err := ifIndex(p.Port)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		block, err := ifIndex(p.Block)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		flood, err := ifIndex(p.Flooded)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		now := evLinuxPort{p, idx, block, flood}
		old, had := x.ports[p.Port]
		if had && old == now {
			continue
		}
		if had && (old.idx != idx || old.block != block || old.flood != flood) {
			d.forgetSegmentPort(old)
		}
		var es []error
		if d.lookupKey(x.split, evPairKey(uint32(idx), uint32(block)), 8) == nil {
			es = append(es, bpfMapOp(bpfMapUpdate, x.split, evPairKey(uint32(idx), uint32(block)), make([]byte, 8)))
		}
		es = append(es, bpfMapOp(bpfMapUpdate, x.split, evPairKey(uint32(idx), uint32(flood)|evGated), make([]byte, 8)),
			bpfMapOp(bpfMapUpdate, x.src, evU32(uint32(idx)), evU32(p.Source)),
			l2tcAttachAt(d.nl, idx, tcEgressParent, x.splitp, evSplitName, mhTCPrio, 0x0003),
			l2nlBrport(d.nl, idx, true, p.Flood))
		if err := errors.Join(es...); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", p.Port, err))
			delete(x.ports, p.Port)
			continue
		}
		x.ports[p.Port] = now
	}
	for n, p := range x.ports {
		if !want[n] {
			d.forgetSegmentPort(p)
			delete(x.ports, n)
			if idx, err := ifIndex(n); err == nil && idx == p.idx && l2linkMaster(idx) != 0 {
				_ = l2nlBrport(d.nl, idx, true, true)
			}
		}
	}
	return errors.Join(errs...)
}

func (d *linuxL2DP) forgetSegmentPort(p evLinuxPort) {
	_ = d.nl.request(syscall.RTM_DELTFILTER, 0, tcMsg(p.idx, 1, tcEgressParent, mhTCInfo()))
	_ = bpfMapOp(bpfMapDelete, d.ev.src, evU32(uint32(p.idx)), nil)
	_ = bpfMapOp(bpfMapDelete, d.ev.split, evPairKey(uint32(p.idx), uint32(p.block)), nil)
	_ = bpfMapOp(bpfMapDelete, d.ev.split, evPairKey(uint32(p.idx), uint32(p.flood)|evGated), nil)
}

func (d *linuxL2DP) SplitDrops(port string) uint64 {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.ev == nil {
		return 0
	}
	p := d.ev.ports[port]
	if v := d.lookupKey(d.ev.split, evPairKey(uint32(p.idx), uint32(p.block)), 8); v != nil {
		return binary.NativeEndian.Uint64(v)
	}
	return 0
}

// evClose takes the programs off the segments' ports, which are not ours.
func (d *linuxL2DP) evClose() {
	if d.ev == nil {
		return
	}
	for n, p := range d.ev.ports {
		if idx, err := ifIndex(n); err == nil && idx == p.idx {
			d.forgetSegmentPort(p)
			if l2linkMaster(idx) != 0 {
				_ = l2nlBrport(d.nl, idx, true, true)
			}
		}
	}
	d.ev.close()
	d.evGate.close()
	d.ev = nil
}

// ---------------------------------------------------------------- the engine's dataplane

// evpnMPLSKernel is the part the engine shares with VXLAN: reading the bridge, entries on
// a segment's port, and the member links. The bridge and its core ports are linuxL2DP's.
type evpnMPLSKernel struct {
	*linuxEVPNDataplane
	ev  *evL2
	vpp vppEVI
}

func newEVPNMPLSKernel(ev *evL2, d *vppDP) (evpnDataplane, error) {
	nl, err := newNLSock()
	if err != nil {
		return nil, err
	}
	return &evpnMPLSKernel{&linuxEVPNDataplane{nl: nl, saMPLS: true, ports: newPortWatch("EVPN attachment circuit")}, ev, vppEVI{d}}, nil
}

// EnsureVNI, for an instance in VPP, finds the mirror of its BVI, if the router has an
// interface there.
func (k *evpnMPLSKernel) EnsureVNI(v *evpnVNI, _ netip.Addr) (err error) {
	if v.mpls.plan.VPP {
		v.brIdx, v.vxIdx = 0, 0
		if v.mpls.plan.Routed {
			v.brIdx, err = ifIndex(v.bridge)
		}
		return err
	}
	if v.brIdx, err = ifIndex(v.bridge); err != nil {
		return err
	}
	if v.vxIdx, err = ifIndex(v.vxlan); err != nil {
		return err
	}
	for _, p := range v.ports {
		if idx, err := ifIndex(p); err == nil && l2linkMaster(idx) == v.brIdx {
			k.ports.done(p, idx)
		}
	}
	return nil
}

func (k *evpnMPLSKernel) LocalFDB(v *evpnVNI) ([]localMAC, error) {
	if v.mpls.plan.VPP {
		return k.vpp.localFDB(v)
	}
	return k.linuxEVPNDataplane.LocalFDB(v)
}

func (k *evpnMPLSKernel) KeepPorts(vnis []*evpnVNI) {
	k.linuxEVPNDataplane.KeepPorts(slices.DeleteFunc(slices.Clone(vnis), func(v *evpnVNI) bool { return v.mpls.plan.VPP }))
}

func (k *evpnMPLSKernel) Listen(v *evpnVNI, heard func(arpHeard)) func() {
	if v.mpls.plan.VPP {
		return k.vpp.listen(v, heard)
	}
	return k.linuxEVPNDataplane.Listen(v, heard)
}

// vppHost has VPP know (or ask for, mac nil) a host as the kernel does. The mirror may be
// a new device since VPP started again.
func (k *evpnMPLSKernel) vppHost(v *evpnVNI, a netip.Addr, mac net.HardwareAddr) {
	if v.mpls.plan.VPP {
		if idx, err := ifIndex(v.bridge); err == nil {
			v.brIdx = idx
		}
		k.vpp.d.l2SetHost(k.vpp.domain(v), a, mac)
	}
}

func (k *evpnMPLSKernel) AddHost(v *evpnVNI, a netip.Addr, mac net.HardwareAddr, router bool) error {
	k.vppHost(v, a, mac)
	return k.linuxEVPNDataplane.AddHost(v, a, mac, router)
}

func (k *evpnMPLSKernel) LearnHost(v *evpnVNI, a netip.Addr, mac net.HardwareAddr, router bool) error {
	k.vppHost(v, a, nil)
	return k.linuxEVPNDataplane.LearnHost(v, a, mac, router)
}

func (k *evpnMPLSKernel) ProbeHost(v *evpnVNI, a netip.Addr, mac net.HardwareAddr, router bool) error {
	k.vppHost(v, a, nil)
	return k.linuxEVPNDataplane.ProbeHost(v, a, mac, router)
}

func (k *evpnMPLSKernel) DelHost(v *evpnVNI, a netip.Addr) error {
	k.vppHost(v, a, nil)
	return k.linuxEVPNDataplane.DelHost(v, a)
}

func (k *evpnMPLSKernel) Gateway(v *evpnVNI, mac net.HardwareAddr, addrs []netip.Addr) error {
	return k.ev.SetGateway(v.vni, mac, addrs)
}
func (k *evpnMPLSKernel) StartMH([]string) error                                { return nil }
func (k *evpnMPLSKernel) StopMH()                                               {}
func (k *evpnMPLSKernel) SetLearning(*evpnVNI, bool) error                      { return nil }
func (k *evpnMPLSKernel) SetKnown(string, net.HardwareAddr, bool) error         { return nil }
func (k *evpnMPLSKernel) SetFilter([]mhFilterPort, map[netip.Addr]uint32) error { return nil }
func (k *evpnMPLSKernel) FilterDrops(port string) (uint64, uint64)              { return 0, k.ev.SplitDrops(port) }
func (k *evpnMPLSKernel) DeleteVNI(*evpnVNI) error                              { return nil }

// KeepNeighbors asks for an entry of each neighbor as a packet would do. Nothing waits for
// the answer.
func (d *linuxL2DP) KeepNeighbors(l []evNear) {
	d.mu.Lock()
	defer d.mu.Unlock()
	const ntfUse = 1
	for _, h := range l {
		_ = d.nl.request(syscall.RTM_NEWNEIGH, syscall.NLM_F_CREATE,
			rtattr(ndmsgFamily(syscall.AF_INET6, h.Ifindex, 0, ntfUse), ndaDst, h.Addr.WithZone("").AsSlice()))
	}
}
