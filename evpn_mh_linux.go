//go:build linux

package main

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os/exec"
	"slices"
	"strings"
	"syscall"
	"time"
)

// Ethernet segments in the Linux kernel: FDB next hop groups for the MACs of a segment,
// entries on the port-channel for MACs heard by another VTEP, and the filter of
// evpn_mh_bpf.go. linuxEVPNDataplane implements mhDataplane.

const (
	ndaCacheInfo     = 3
	tcEgressParent   = 0xfffffff3
	iflaProtInfo     = 12
	iflaBrportLearn  = 8
	mhMaxPorts       = 4096
	mhMaxKnown       = 1 << 17
	clockTicksPerSec = 100 // USER_HZ
)

// linuxMH is the state of the filter, created when the first segment needs it.
type linuxMH struct {
	ports, peers, known, prog int
	on                        map[string]mhLinuxPort
	nexthops                  map[netip.Addr]uint32
	groups                    map[uint32][]netip.Addr
	nextNH, baseNH            uint32
	marks                     string
}

type mhLinuxPort struct {
	idx   int
	df    bool
	vx    int
	peers []uint32
	mute  time.Time
}

func newLinuxMH() *linuxMH {
	return &linuxMH{baseNH: mhGroupBase | 0x800000, ports: -1, peers: -1, known: -1, prog: -1, on: map[string]mhLinuxPort{},
		nexthops: map[netip.Addr]uint32{}, groups: map[uint32][]netip.Addr{}}
}

func (d *linuxEVPNDataplane) StartMH(ports []string) error {
	d.mh = newLinuxMH()
	for _, p := range ports {
		if idx, err := ifIndex(p); err == nil {
			d.detachFilter(idx)
		}
	}
	for _, fam := range []string{"ip", "ip6"} { // fails when there is no such table, as nearly always
		_ = exec.Command("nft", "delete", "table", fam, mhNFTTable).Run()
	}
	sweepFar(d)
	// next hops of a run that did not end cleanly; their FDB entries go with them
	msgs, err := d.nl.dump(rtmGetNexthop, make([]byte, 8))
	if err != nil {
		return nil // no next hop objects in this kernel: SetGroup will say so
	}
	for _, m := range msgs {
		if m.Header.Type != rtmNewNexthop || len(m.Data) < 8 || m.Data[2] != rtprotEVPNMH {
			continue
		}
		if id := parseAttrs(m.Data[8:])[nhaID]; len(id) == 4 {
			_ = d.delNexthop(binary.NativeEndian.Uint32(id))
		}
	}
	return nil
}

// delNexthop removes a next hop or a group. The kernel wants an empty header here.
func (d *linuxEVPNDataplane) delNexthop(id uint32) error {
	return d.nl.request(rtmDelNexthop, 0, rtattr(make([]byte, 8), nhaID, nlU32(id)))
}

func (d *linuxEVPNDataplane) StopMH() {
	saBlocked.Lock()
	d.saStopped = true // its open ports close with the gate, until the next engine
	saBlocked.Unlock()
	defer d.gate.close()
	if d.mh == nil {
		return
	}
	_ = d.SetFilter(nil, nil)
	for _, fd := range []int{d.mh.prog, d.mh.ports, d.mh.peers, d.mh.known} {
		if fd >= 0 {
			syscall.Close(fd)
		}
	}
	for a, id := range d.mh.nexthops {
		_ = d.delNexthop(id)
		delete(d.mh.nexthops, a)
	}
	d.mh = newLinuxMH()
}

// ---------------------------------------------------------------- MACs

func (d *linuxEVPNDataplane) LocalFDB(v *evpnVNI) ([]localMAC, error) {
	msgs, err := d.nl.dump(syscall.RTM_GETNEIGH, ndmsg(0, 0, 0))
	if err != nil {
		return nil, err
	}
	ports := map[int]string{}
	for _, p := range v.ports {
		if idx, err := ifIndex(p); err == nil {
			ports[idx] = p
		}
	}
	var out []localMAC
	there := map[string]bool{}
	for _, m := range msgs {
		if m.Header.Type != syscall.RTM_NEWNEIGH || len(m.Data) < 12 || m.Data[0] != syscall.AF_BRIDGE {
			continue
		}
		idx := int(binary.NativeEndian.Uint32(m.Data[4:8]))
		state := binary.NativeEndian.Uint16(m.Data[8:10])
		attrs := parseAttrs(m.Data[12:])
		mac, master := attrs[ndaLLAddr], attrs[ndaMaster]
		if len(mac) != 6 || len(master) != 4 || int(binary.NativeEndian.Uint32(master)) != v.brIdx {
			continue
		}
		there[net.HardwareAddr(mac).String()] = true
		if idx == v.vxIdx || idx == v.brIdx || state&(nudPermanent|nudNoARP) != 0 {
			continue
		}
		if _, known := ports[idx]; !known { // a pseudowire in the same bridge domain
			if i, err := net.InterfaceByIndex(idx); err == nil && isPWPort(i.Name) {
				ports[idx] = i.Name
			} else {
				ports[idx] = ""
			}
		}
		l := localMAC{MAC: net.HardwareAddr(slices.Clone(mac)), Port: ports[idx], Ext: m.Data[10]&ntfExtLearned != 0}
		if ci := attrs[ndaCacheInfo]; len(ci) >= 12 { // confirmed, used, updated
			l.Age = time.Duration(binary.NativeEndian.Uint32(ci[8:])) * time.Second / clockTicksPerSec
		}
		out = append(out, l)
	}
	return append(out, lostFDB(v, there)...), nil
}

func (d *linuxEVPNDataplane) AddSegmentMAC(_ *evpnVNI, port string, mac net.HardwareAddr) error {
	idx, err := ifIndex(port)
	if err != nil {
		return err
	}
	return d.neigh(syscall.RTM_NEWNEIGH, syscall.NLM_F_CREATE|syscall.NLM_F_REPLACE, idx,
		nudReachable, ntfMaster|ntfExtLearned, mac, netip.Addr{})
}

func (d *linuxEVPNDataplane) DelSegmentMAC(_ *evpnVNI, port string, mac net.HardwareAddr) error {
	idx, err := ifIndex(port)
	if err != nil {
		return nil // the entry went with the port
	}
	return d.neigh(syscall.RTM_DELNEIGH, 0, idx, 0, ntfMaster, mac, netip.Addr{})
}

func (d *linuxEVPNDataplane) SetLearning(v *evpnVNI, on bool) error {
	b := ifinfomsg(v.vxIdx, 0, 0)
	b[0] = syscall.AF_BRIDGE
	val := []byte{0}
	if on {
		val[0] = 1
	}
	b = rtattr(b, iflaProtInfo|nlaFNested, rtattr(nil, iflaBrportLearn, val))
	return d.nl.request(syscall.RTM_SETLINK, 0, b)
}

// ---------------------------------------------------------------- next hop groups

func (d *linuxEVPNDataplane) SetGroup(id uint32, vteps []netip.Addr) error {
	const replace = syscall.NLM_F_CREATE | syscall.NLM_F_REPLACE
	var ids []uint32
	for _, a := range vteps {
		nh := d.mh.nexthops[a]
		if nh == 0 {
			d.mh.nextNH++
			nh = d.mh.baseNH | d.mh.nextNH
			if err := d.nl.request(rtmNewNexthop, replace, fdbNexthopMsg(nh, a)); err != nil {
				return fmt.Errorf("next hop %s: %w", a, err)
			}
			d.mh.nexthops[a] = nh
		}
		ids = append(ids, nh)
	}
	if err := d.nl.request(rtmNewNexthop, replace, fdbGroupMsg(id, ids)); err != nil {
		return err
	}
	d.mh.groups[id] = slices.Clone(vteps)
	d.dropNexthops()
	return nil
}

func (d *linuxEVPNDataplane) DelGroup(id uint32) error {
	delete(d.mh.groups, id)
	err := d.delNexthop(id)
	d.dropNexthops()
	return err
}

// dropNexthops removes the next hops no group uses.
func (d *linuxEVPNDataplane) dropNexthops() {
	used := map[netip.Addr]bool{}
	for _, g := range d.mh.groups {
		for _, a := range g {
			used[a] = true
		}
	}
	for a, id := range d.mh.nexthops {
		if !used[a] {
			_ = d.delNexthop(id)
			delete(d.mh.nexthops, a)
		}
	}
}

func (d *linuxEVPNDataplane) AddGroupMAC(v *evpnVNI, mac net.HardwareAddr, id uint32) error {
	body := rtattr(ndmsg(v.vxIdx, nudPermanent|nudNoARP, ntfSelf), ndaLLAddr, mac)
	body = rtattr(body, ndaNHID, nlU32(id))
	if err := d.nl.request(syscall.RTM_NEWNEIGH, syscall.NLM_F_CREATE|syscall.NLM_F_REPLACE, body); err != nil {
		return err
	}
	return d.neigh(syscall.RTM_NEWNEIGH, syscall.NLM_F_CREATE|syscall.NLM_F_REPLACE, v.vxIdx,
		nudReachable, ntfMaster|ntfExtLearned, mac, netip.Addr{})
}

func (d *linuxEVPNDataplane) DelGroupMAC(v *evpnVNI, mac net.HardwareAddr) error {
	return d.DelRemoteMAC(v, mac, netip.Addr{})
}

// ---------------------------------------------------------------- the filter

func (d *linuxEVPNDataplane) loadFilter() (err error) {
	m := d.mh
	if m.prog >= 0 {
		return nil
	}
	if m.ports < 0 {
		if m.ports, err = bpfMapNew(bpfMapHash, 4, mhPortLen, mhMaxPorts); err != nil {
			return err
		}
	}
	if m.peers < 0 {
		if m.peers, err = bpfMapNew(bpfMapHash, mhPeerKeyLen, 4, mhMaxPorts*16); err != nil {
			return err
		}
	}
	if m.known < 0 {
		if m.known, err = bpfMapNew(bpfMapHash, mhKnownKeyLen, 4, mhMaxKnown); err != nil {
			return err
		}
	}
	if err := d.gate.open(); err != nil {
		return err
	}
	code, err := mhFilterProgram(m.ports, m.peers, m.known, d.gate.lease, d.gate.progs).assemble()
	if err != nil {
		return err
	}
	m.prog, err = bpfProgNew(bpfProgSchedCl, code, mhProgName)
	return err
}

// SetFilter makes the filters those of ports. New ports and lost roles come before the
// marks and the roles gained, so that nothing is let through twice on the way.
func (d *linuxEVPNDataplane) SetFilter(ports []mhFilterPort, peers map[netip.Addr]uint32) error {
	m := d.mh
	if len(ports) > 0 {
		if err := d.loadFilter(); err != nil {
			return err
		}
	}
	var errs []error
	script := ""
	if len(peers) > 0 || m.marks != "" {
		script = mhRules(peers)
	}
	if script != m.marks && script != "" {
		if err := applyFirewall(script); err != nil {
			errs = append(errs, err)
		} else if m.marks = script; len(peers) == 0 {
			m.marks = ""
		}
	}
	want := map[string]bool{}
	for _, p := range ports {
		want[p.Port] = true
		idx, err := ifIndex(p.Port)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		vx, err := ifIndex(p.VXLAN)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		old, had := m.on[p.Port]
		if had && old.idx != idx { // the port was created again
			d.forgetPort(p.Port, old)
			had = false
		}
		for _, mk := range p.Peers {
			if !had || !slices.Contains(old.peers, mk) {
				errs = append(errs, bpfMapOp(bpfMapUpdate, m.peers, mhPeerKey(uint32(idx), mk), []byte{1, 0, 0, 0}))
			}
		}
		if !had || old.df != p.DF || old.vx != vx || !old.mute.Equal(p.Mute) {
			var mute uint64
			if left := time.Until(p.Mute); !p.Mute.IsZero() && left > 0 {
				mute = uint64(monotonicNS() + int64(left))
			}
			val := mhPortValue(uint32(vx), p.DF, mute)
			if cur := d.portValue(idx); had && cur != nil {
				copy(val[mhPortNotDF:mhPortMute], cur[mhPortNotDF:mhPortMute]) // keep the counters
			}
			errs = append(errs, bpfMapOp(bpfMapUpdate, m.ports, nlU32(uint32(idx)), val))
		}
		if !had {
			errs = append(errs, d.attachFilter(idx))
		}
		for _, mk := range old.peers {
			if had && !slices.Contains(p.Peers, mk) {
				_ = bpfMapOp(bpfMapDelete, m.peers, mhPeerKey(uint32(idx), mk), nil)
			}
		}
		m.on[p.Port] = mhLinuxPort{idx, p.DF, vx, slices.Clone(p.Peers), p.Mute}
	}
	for name, p := range m.on {
		if !want[name] {
			d.detachFilter(p.idx)
			d.forgetPort(name, p)
		}
	}
	err := errors.Join(errs...)
	if err != nil {
		clear(m.on) // try all of it again
	}
	return err
}

func (d *linuxEVPNDataplane) forgetPort(name string, p mhLinuxPort) {
	m := d.mh
	_ = bpfMapOp(bpfMapDelete, m.ports, nlU32(uint32(p.idx)), nil)
	for _, mk := range p.peers {
		_ = bpfMapOp(bpfMapDelete, m.peers, mhPeerKey(uint32(p.idx), mk), nil)
	}
	delete(m.on, name)
}

func (d *linuxEVPNDataplane) attachFilter(idx int) error {
	q := rtattr(tcMsg(idx, 0xffff0000, 0xfffffff1, 0), 1, []byte("clsact\x00"))
	if err := d.nl.request(syscall.RTM_NEWQDISC, syscall.NLM_F_CREATE|syscall.NLM_F_EXCL, q); err != nil && !errors.Is(err, syscall.EEXIST) {
		return fmt.Errorf("clsact qdisc: %w", err)
	}
	opts := rtattr(nil, 6, nlU32(uint32(d.mh.prog)))
	opts = rtattr(opts, tcaBPFName, []byte(mhProgName+"\x00"))
	opts = rtattr(opts, 8, nlU32(1)) // direct action
	f := tcMsg(idx, 1, tcEgressParent, mhTCInfo())
	f = rtattr(f, tcaKind, []byte("bpf\x00"))
	f = rtattr(f, tcaOptions|nlaFNested, opts)
	if err := d.nl.request(syscall.RTM_NEWTFILTER, syscall.NLM_F_CREATE|syscall.NLM_F_REPLACE, f); err != nil {
		return fmt.Errorf("tc bpf filter: %w", err)
	}
	return nil
}

func mhTCInfo() uint32 { return mhTCPrio<<16 | uint32(htons(0x0003)) }

func (d *linuxEVPNDataplane) detachFilter(idx int) {
	_ = d.nl.request(syscall.RTM_DELTFILTER, 0, tcMsg(idx, 1, tcEgressParent, mhTCInfo()))
}

func (d *linuxEVPNDataplane) SetKnown(port string, mac net.HardwareAddr, known bool) error {
	if err := d.loadFilter(); err != nil {
		return nil // SetFilter reports it
	}
	idx, err := ifIndex(port)
	if err != nil {
		return nil
	}
	if !known {
		return bpfMapOp(bpfMapDelete, d.mh.known, mhKnownKey(uint32(idx), mac), nil)
	}
	return bpfMapOp(bpfMapUpdate, d.mh.known, mhKnownKey(uint32(idx), mac), []byte{1, 0, 0, 0})
}

func (d *linuxEVPNDataplane) portValue(idx int) []byte {
	val := make([]byte, mhPortLen)
	if d.mh == nil || d.mh.ports < 0 || bpfMapOp(bpfMapLookup, d.mh.ports, nlU32(uint32(idx)), val) != nil {
		return nil
	}
	return val
}

func (d *linuxEVPNDataplane) FilterDrops(port string) (notDF, horizon uint64) {
	if d.mh == nil {
		return 0, 0
	}
	if b := d.portValue(d.mh.on[port].idx); b != nil {
		return binary.NativeEndian.Uint64(b[mhPortNotDF:]), binary.NativeEndian.Uint64(b[mhPortHorizon:])
	}
	return 0, 0
}

func (d *linuxEVPNDataplane) SetLinks(names []string, up bool) error {
	state := map[bool]string{true: "up", false: "down"}[up]
	var errs []error
	for _, n := range names {
		if out, err := exec.Command("ip", "link", "set", n, state).CombinedOutput(); err != nil {
			errs = append(errs, fmt.Errorf("%s %s: %w: %s", n, state, err, strings.TrimSpace(string(out))))
		}
	}
	return errors.Join(errs...)
}
