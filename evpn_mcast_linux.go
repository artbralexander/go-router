//go:build linux

package main

import (
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net"
	"net/netip"
	"slices"
	"sync"
	"syscall"
	"time"
	"unsafe"
)

// The kernel's side of selective multicast: the settings of the VNI's bridge (IGMP and MLD
// snooping with a querier), the multicast entries of the VXLAN device, the classifier of
// evpn_mcast_bpf.go, and the packet sockets on the access ports.
//
// McApply and what it calls run in the engine's writer, one at a time (mu). The sockets have
// a lock of their own: they do not wait for the kernel's RTNL.

type linuxMcast struct {
	mu     sync.Mutex
	closed bool
	nl     *nlSock
	ports  int // maps and programs; prog is 0 when not loaded
	groups int
	lease  int
	progs  int
	prog   int
	vnis   map[uint32]*linuxMcVNI
	segs   map[string]bool // ports of segments in VNIs without the feature, set to get every group

	smu   sync.Mutex
	socks map[string]*mcSock
}

// linuxMcVNI is what the kernel has.
type linuxMcVNI struct {
	bridge, vxlan int
	snoop         string // the settings made
	mdb           map[mcKey]map[netip.Addr]bool
	at            map[string]int             // devices with the classifier, by name
	groups        map[string]map[string]byte // device, key of the map: value
	flags         map[string]uint32
}

type mcSock struct {
	s   *sockFD
	idx int
	mac net.HardwareAddr
}

var errNoVXLANMDB = errors.New("the kernel has no multicast entries for VXLAN devices (Linux 6.4 has them): every group is flooded")

func (d *linuxEVPNDataplane) mcast() *linuxMcast {
	d.mcOnce.Do(func() {
		d.mc = &linuxMcast{vnis: map[uint32]*linuxMcVNI{}, segs: map[string]bool{}, socks: map[string]*mcSock{}}
	})
	return d.mc
}

func (d *linuxEVPNDataplane) McLease(until time.Time) error {
	m := d.mcast()
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.prog == 0 {
		return nil
	}
	ns := monotonicNS() + int64(time.Until(until))
	return bpfMapOp(bpfMapUpdate, m.lease, nlU32(0), binary.NativeEndian.AppendUint64(nil, uint64(max(ns, 0))))
}

func (d *linuxEVPNDataplane) McStop() {
	m := d.mcast()
	m.mu.Lock()
	defer m.mu.Unlock()
	m.closed = true
	if m.nl != nil {
		m.nl.Close()
	}
	m.unload()
}

func (m *linuxMcast) unload() {
	for _, fd := range []*int{&m.prog, &m.progs, &m.lease, &m.groups, &m.ports} {
		if *fd > 0 {
			syscall.Close(*fd)
		}
		*fd = 0
	}
}

func (m *linuxMcast) load() (err error) {
	if m.prog > 0 {
		return nil
	}
	defer func() {
		if err != nil {
			m.unload()
		}
	}()
	for _, x := range []struct {
		fd                      *int
		typ, key, val, n, flags uint32
		name                    string
	}{
		{&m.ports, bpfMapHash, 4, mcPortLen, 4096, 0, "bgpr_mc_ports"},
		{&m.groups, bpfMapHash, mcGroupLen, 4, 1 << 18, 1, "bgpr_mc_groups"}, // not allocated in advance
		{&m.lease, bpfMapArray, 4, 8, 1, 0, "bgpr_mc_lease"},
		{&m.progs, bpfMapProgs, 4, 4, 2, 0, "bgpr_mc_alive"}, // never pin it (evpn_lease_linux.go)
	} {
		if *x.fd, err = bpfMapNewNamed(x.typ, x.key, x.val, x.n, x.flags, x.name); err != nil {
			*x.fd = 0
			return err
		}
	}
	for slot, verdict := range map[uint32]int32{mcSlotPass: tcActUnspec, mcSlotDrop: tcActShot} {
		code, err := mcVerdict(verdict).assemble()
		if err != nil {
			return err
		}
		fd, err := bpfProgNew(bpfProgSchedCl, code, "bgpr_mc_verdict")
		if err != nil {
			return err
		}
		err = bpfMapOp(bpfMapUpdate, m.progs, nlU32(slot), nlU32(uint32(fd)))
		syscall.Close(fd)
		if err != nil {
			return err
		}
	}
	code, err := mcProgram(m.ports, m.groups, m.lease, m.progs).assemble()
	if err != nil {
		return err
	}
	fd, err := bpfProgNew(bpfProgSchedCl, code, mcProgName)
	if err != nil {
		return err
	}
	m.prog = fd
	return nil
}

func (d *linuxEVPNDataplane) McApply(st mcState) error {
	m := d.mcast()
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return nil
	}
	if m.nl == nil {
		nl, err := newNLSock()
		if err != nil {
			return err
		}
		m.nl = nl
	}
	br, err := ifIndex(st.Bridge)
	vx, err2 := ifIndex(st.VXLAN)
	v := m.vnis[st.VNI]
	if !st.On {
		// nothing is touched where this feature never was
		var errs []error
		left := v != nil
		if !left && err2 == nil {
			fs, err := l2tcFiltersAt(m.nl, vx, tcEgressParent)
			// what cannot be listed may be there
			left = err != nil || slices.ContainsFunc(fs, func(f l2tcFilter) bool { return f.Name == mcProgName })
		}
		if left {
			errs = append(errs, m.clean(st, v))
		}
		for _, p := range st.Ports {
			switch had := m.segs[p]; {
			case slices.Contains(st.Segs, p):
				m.segs[p] = true
				errs = append(errs, m.portRouter(p, brMcRouterPermanent))
			case had:
				delete(m.segs, p)
				errs = append(errs, m.portRouter(p, brMcRouterAuto))
			}
		}
		return errors.Join(errs...)
	}
	if err := errors.Join(err, err2); err != nil {
		delete(m.vnis, st.VNI) // made again: from the start
		return err
	}
	if v == nil || v.bridge != br || v.vxlan != vx {
		v = &linuxMcVNI{bridge: br, vxlan: vx, at: map[string]int{}, groups: map[string]map[string]byte{}, flags: map[string]uint32{}}
		m.vnis[st.VNI] = v
	}
	if err := m.load(); err != nil {
		return fmt.Errorf("%w: every group is flooded", err)
	}
	if err := m.apply(v, st); err != nil {
		// whatever is in the lists: flood, and start again with what the kernel says it has
		_ = m.port(v, st.VXLAN, 0)
		v.mdb = nil
		v.snoop = ""
		return err
	}
	return nil
}

func (m *linuxMcast) apply(v *linuxMcVNI, st mcState) error {
	// the segments' ports first: they are to get every group from the bridge
	names := []string{st.VXLAN}
	for port := range st.Joined {
		names = append(names, port)
	}
	for name := range v.at {
		if !slices.Contains(names, name) {
			m.detach(v, name)
		}
	}
	var errs []error
	for _, port := range names[1:] {
		f := uint32(mcFHosts | mcFSelective)
		if !st.Snoop || slices.Contains(st.All, port) {
			f |= mcFRest4 | mcFRest6
		}
		want := map[string]byte{}
		idx, err := ifIndex(port)
		if err != nil {
			continue // it comes back with its settings, and the engine says so every 10 s
		}
		for _, k := range st.Joined[port] {
			want[string(mcGroupKey(idx, k))] = 1
		}
		errs = append(errs, m.setGroups(v, port, want, true), m.port(v, port, f), m.setGroups(v, port, want, false), m.attach(v, port, idx))
	}
	if err := errors.Join(errs...); err != nil {
		return err
	}
	if err := m.port(v, st.VXLAN, v.flags[st.VXLAN]); err != nil {
		return err
	}
	if err := m.attach(v, st.VXLAN, v.vxlan); err != nil {
		return err
	}
	if !st.Selective { // the frames go past the lists
		if err := m.port(v, st.VXLAN, 0); err != nil {
			return err
		}
	}
	if err := m.snooping(v, st); err != nil {
		return err
	}
	if !st.Selective {
		return nil
	}
	return m.selective(v, st)
}

// selective brings the lists of receivers in line. The kernel changes them one receiver at a
// time, so a list that is made or goes with several is changed while the group is flooded;
// for the list of the groups without an entry of their own, that is every group.
func (m *linuxMcast) selective(v *linuxMcVNI, st mcState) error {
	if v.mdb == nil {
		v.mdb = map[mcKey]map[netip.Addr]bool{}
		msgs, err := m.nl.dump(rtmGetMDB, append([]byte{7}, make([]byte, brPortMsgLen-1)...))
		if err != nil {
			v.mdb = nil
			return fmt.Errorf("multicast entries: %w", err)
		}
		for _, x := range msgs {
			mdbParse(x.Data, v.vxlan, func(_ int, e mdbEntry) {
				k := mcKeyOfMDB(e)
				if v.mdb[k] == nil {
					v.mdb[k] = map[netip.Addr]bool{}
				}
				v.mdb[k][e.Dst] = true
			})
		}
	}
	want := map[mcKey][]netip.Addr{}
	verdicts := map[string]byte{}
	for k, l := range st.Entries {
		if len(l) > 0 {
			want[k] = l
			verdicts[string(mcGroupKey(v.vxlan, k))] = 1
		} else {
			verdicts[string(mcGroupKey(v.vxlan, k))] = 0
		}
	}
	for fam, l := range st.Rest {
		if len(l) > 0 {
			want[mcKey{Grp: mcAnyOf(fam)}] = l
		}
	}
	type change struct {
		k   mcKey
		dst netip.Addr
	}
	var add, del []change
	flood := false
	turning := map[string]byte{}
	turn := func(k mcKey) {
		if k.Grp == mcAnyOf(0) || k.Grp == mcAnyOf(1) {
			flood = true
		} else if key := string(mcGroupKey(v.vxlan, k)); verdicts[key] == mcGroupPass || want[k] == nil {
			turning[key] = mcGroupFlood
		}
	}
	for k, l := range want {
		have := v.mdb[k]
		n := len(add)
		for _, a := range l {
			if !have[a] {
				add = append(add, change{k, a})
			}
		}
		for a := range have {
			if !slices.Contains(l, a) {
				del = append(del, change{k, a})
			}
		}
		if len(have) == 0 && len(add)-n > 1 {
			turn(k)
		}
	}
	for k, have := range v.mdb {
		if _, ok := want[k]; !ok {
			for a := range have {
				del = append(del, change{k, a})
			}
			if _, empty := verdicts[string(mcGroupKey(v.vxlan, k))]; len(have) > 1 && !empty {
				turn(k)
			}
		}
	}
	flags := st.mcFlagsOf()
	// a group whose list becomes empty is dropped before the list goes
	if err := m.setGroups(v, st.VXLAN, onlyValue(verdicts, 0), true); err != nil {
		return err
	}
	if err := m.setGroups(v, st.VXLAN, turning, true); err != nil {
		return err
	}
	if flood {
		if err := m.port(v, st.VXLAN, 0); err != nil {
			return err
		}
	}
	for _, c := range add {
		// without NLM_F_EXCL and with NLM_F_APPEND: one more receiver of an entry
		err := m.nl.request(rtmNewMDB, syscall.NLM_F_CREATE|syscall.NLM_F_APPEND, mdbMsg(v.vxlan, v.vxlan, mdbEntryOf(c.k, c.dst)))
		if errors.Is(err, syscall.EOPNOTSUPP) {
			return errNoVXLANMDB
		}
		if err != nil && !errors.Is(err, syscall.EEXIST) {
			return fmt.Errorf("multicast entry %s to %s: %w", c.k, c.dst, err)
		}
		if v.mdb[c.k] == nil {
			v.mdb[c.k] = map[netip.Addr]bool{}
		}
		v.mdb[c.k][c.dst] = true
	}
	if err := errors.Join(m.setGroups(v, st.VXLAN, verdicts, true), m.port(v, st.VXLAN, map[bool]uint32{false: flags, true: 0}[flood]),
		m.setGroups(v, st.VXLAN, bothOf(verdicts, turning), false)); err != nil {
		return err
	}
	for _, c := range del {
		err := m.nl.request(rtmDelMDB, 0, mdbMsg(v.vxlan, v.vxlan, mdbEntryOf(c.k, c.dst)))
		if err != nil && !errors.Is(err, syscall.ENOENT) {
			return fmt.Errorf("multicast entry %s to %s: %w", c.k, c.dst, err)
		}
		if delete(v.mdb[c.k], c.dst); len(v.mdb[c.k]) == 0 {
			delete(v.mdb, c.k)
		}
	}
	return errors.Join(m.setGroups(v, st.VXLAN, verdicts, false), m.port(v, st.VXLAN, flags))
}

func bothOf(a, b map[string]byte) map[string]byte {
	out := maps.Clone(a)
	maps.Copy(out, b)
	return out
}

func onlyValue(m map[string]byte, v byte) map[string]byte {
	out := map[string]byte{}
	for k, x := range m {
		if x == v {
			out[k] = x
		}
	}
	return out
}

func mdbEntryOf(k mcKey, dst netip.Addr) mdbEntry { return mdbEntry{Grp: k.Grp, Src: k.Src, Dst: dst} }
func mcKeyOfMDB(e mdbEntry) mcKey                 { return mcKey{Grp: e.Grp, Src: e.Src} }

// setGroups writes the entries of a device: with add those that are new or differ, otherwise
// it removes those not wanted.
func (m *linuxMcast) setGroups(v *linuxMcVNI, dev string, want map[string]byte, add bool) error {
	have := v.groups[dev]
	if have == nil {
		have = map[string]byte{}
		v.groups[dev] = have
	}
	if add {
		for k, x := range want {
			if old, ok := have[k]; ok && old == x {
				continue
			}
			if err := bpfMapOp(bpfMapUpdate, m.groups, []byte(k), []byte{x, 0, 0, 0}); err != nil {
				return fmt.Errorf("multicast groups: %w", err)
			}
			have[k] = x
		}
		return nil
	}
	for k := range have {
		if _, ok := want[k]; !ok {
			_ = bpfMapOp(bpfMapDelete, m.groups, []byte(k), nil)
			delete(have, k)
		}
	}
	return nil
}

// port sets the flags of a device, and keeps its counters.
func (m *linuxMcast) port(v *linuxMcVNI, dev string, flags uint32) error {
	idx := v.at[dev]
	if idx == 0 {
		var err error
		if idx, err = ifIndex(dev); err != nil {
			return err
		}
	} else if v.flags[dev] == flags {
		return nil
	}
	val := mcPortValue(flags)
	old := make([]byte, mcPortLen)
	if bpfMapOp(bpfMapLookup, m.ports, nlU32(uint32(idx)), old) == nil {
		copy(val[4:], old[4:])
	}
	if err := bpfMapOp(bpfMapUpdate, m.ports, nlU32(uint32(idx)), val); err != nil {
		return err
	}
	v.flags[dev] = flags
	return nil
}

func (m *linuxMcast) attach(v *linuxMcVNI, dev string, idx int) error {
	if v.at[dev] == idx {
		return nil
	}
	if old := v.at[dev]; old != 0 { // the device was made again
		_ = bpfMapOp(bpfMapDelete, m.ports, nlU32(uint32(old)), nil)
	}
	if err := l2tcAttachAt(m.nl, idx, tcEgressParent, m.prog, mcProgName, mcTCPrio, syscall.ETH_P_ALL); err != nil {
		return err
	}
	v.at[dev] = idx
	return nil
}

func (m *linuxMcast) detach(v *linuxMcVNI, dev string) {
	if idx := v.at[dev]; idx != 0 {
		_ = l2tcDetachAt(m.nl, idx, tcEgressParent, mcProgName)
		_ = bpfMapOp(bpfMapDelete, m.ports, nlU32(uint32(idx)), nil)
	}
	for k := range v.groups[dev] {
		_ = bpfMapOp(bpfMapDelete, m.groups, []byte(k), nil)
	}
	delete(v.at, dev)
	delete(v.groups, dev)
	delete(v.flags, dev)
}

func bridgeSet(bridge int, attrs map[uint16][]byte) []byte {
	var data []byte
	for _, t := range slices.Sorted(maps.Keys(attrs)) {
		data = rtattr(data, t, attrs[t])
	}
	info := rtattr(nil, iflaInfoKind, []byte("bridge\x00"))
	info = rtattr(info, iflaInfoData|nlaFNested, data)
	return rtattr(ifInfoMsg(bridge, 0, 0), 18|nlaFNested, info) // IFLA_LINKINFO
}

// bridgePortRouter says whether a port of a bridge gets every group (IFLA_PROTINFO).
func (m *linuxMcast) portRouter(port string, how byte) error {
	idx, err := ifIndex(port)
	if err != nil {
		return nil
	}
	b := ifInfoMsg(idx, 0, 0)
	b[0] = 7 // AF_BRIDGE
	b = rtattr(b, 12|nlaFNested, rtattr(nil, iflaBrportMcRouter, []byte{how}))
	if err := m.nl.request(syscall.RTM_SETLINK, 0, b); err != nil && !errors.Is(err, syscall.ENODEV) {
		return fmt.Errorf("bridge port %s: %w", port, err)
	}
	return nil
}

func (m *linuxMcast) snooping(v *linuxMcVNI, st mcState) error {
	// While the hosts' groups are not all known, every port gets everything. Snooping cannot
	// just be off then: the bridge would hear no reports for the time after.
	all := map[string]bool{st.VXLAN: true}
	if !st.Snoop {
		for _, p := range st.Ports {
			all[p] = true
		}
	} else {
		for _, p := range st.All {
			all[p] = true
		}
		for p := range st.Joined {
			all[p] = true
		}
	}
	sig := fmt.Sprint(st.Snoop, slices.Sorted(maps.Keys(all)))
	for _, p := range st.Ports {
		idx, _ := ifIndex(p)
		sig += fmt.Sprint(" ", idx)
	}
	if v.snoop == sig {
		return nil
	}
	for _, p := range append([]string{st.VXLAN}, st.Ports...) {
		how := byte(brMcRouterAuto)
		if all[p] {
			how = brMcRouterPermanent
		}
		if err := m.portRouter(p, how); err != nil {
			return err
		}
	}
	if err := m.querier(v.bridge, st.Snoop); err != nil {
		return err
	}
	v.snoop = sig
	return nil
}

// querier makes the bridge keep groups from ports without receivers, which it does only
// while there is a querier; without one it floods.
func (m *linuxMcast) querier(bridge int, on bool) error {
	a := map[uint16][]byte{iflaBrMcastQuerier: {0}, iflaBrMcastSnooping: {1}, iflaBrMcastIGMPVer: {2}, iflaBrMcastMLDVer: {1}}
	if on {
		a = map[uint16][]byte{iflaBrMcastQuerier: {1}, iflaBrMcastSnooping: {1}, iflaBrMcastIGMPVer: {3}, iflaBrMcastMLDVer: {2}}
	}
	if err := m.nl.request(syscall.RTM_NEWLINK, 0, bridgeSet(bridge, a)); err != nil {
		return fmt.Errorf("multicast snooping of the bridge: %w", err)
	}
	return nil
}

// clean takes everything back.
func (m *linuxMcast) clean(st mcState, v *linuxMcVNI) error {
	var errs []error
	br, err := ifIndex(st.Bridge)
	if err == nil {
		errs = append(errs, m.querier(br, false))
	}
	for _, p := range append([]string{st.VXLAN}, st.Ports...) {
		errs = append(errs, m.portRouter(p, brMcRouterAuto))
	}
	if vx, err := ifIndex(st.VXLAN); err == nil {
		msgs, err := m.nl.dump(rtmGetMDB, append([]byte{7}, make([]byte, brPortMsgLen-1)...))
		if err != nil && !errors.Is(err, syscall.EOPNOTSUPP) {
			errs = append(errs, err)
		}
		for _, x := range msgs {
			mdbParse(x.Data, vx, func(_ int, e mdbEntry) {
				if err := m.nl.request(rtmDelMDB, 0, mdbMsg(vx, vx, e)); err != nil && !errors.Is(err, syscall.ENOENT) {
					errs = append(errs, err)
				}
			})
		}
	}
	if v != nil {
		for name := range v.at {
			m.detach(v, name)
		}
	}
	for _, p := range append(slices.Clone(st.Ports), st.VXLAN) { // the VXLAN device last: it tells a later start that there is something to clean
		if idx, err := ifIndex(p); err == nil {
			if p == st.VXLAN && errors.Join(errs...) != nil {
				break // tried again, also by a later start
			}
			errs = append(errs, l2tcDetachAt(m.nl, idx, tcEgressParent, mcProgName))
		}
	}
	err = errors.Join(errs...)
	if err != nil {
		m.vnis[st.VNI] = &linuxMcVNI{at: map[string]int{}, groups: map[string]map[string]byte{}, flags: map[string]uint32{}} // something is left
	} else {
		delete(m.vnis, st.VNI)
	}
	return err
}

// McCounters are the classifier's, of the VXLAN device: frames sent by the lists, dropped, and
// flooded.
func (d *linuxEVPNDataplane) McCounters(vni uint32) (sent, dropped, flooded uint64) {
	m := d.mcast()
	if !m.mu.TryLock() {
		return 0, 0, 0
	}
	defer m.mu.Unlock()
	v := m.vnis[vni]
	val := make([]byte, mcPortLen)
	if v == nil || m.prog == 0 || bpfMapOp(bpfMapLookup, m.ports, nlU32(uint32(v.vxlan)), val) != nil {
		return 0, 0, 0
	}
	return binary.NativeEndian.Uint64(val[mcPortSent:]), binary.NativeEndian.Uint64(val[mcPortDrops:]), binary.NativeEndian.Uint64(val[mcPortFloods:])
}

// ---------------------------------------------------------------- sockets

func (d *linuxEVPNDataplane) McListen(v mcDev, heard func(port string, h mcHeard)) func() {
	done := make(chan struct{})
	var wg sync.WaitGroup
	for _, p := range append([]string{""}, v.Ports...) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			d.mcast().listen(p, orStr(p, v.Bridge), done, heard)
		}()
	}
	return func() { close(done); wg.Wait() }
}

// listen reads what hosts and routers say on a port, or (port "") what this router's own
// stack sends out of its interface in the VNI.
func (m *linuxMcast) listen(port, dev string, done <-chan struct{}, heard func(string, mcHeard)) {
	logged := false
	for {
		s, err := openMcSock(dev)
		if err == nil {
			logged = false
			if port != "" {
				m.smu.Lock()
				m.socks[port] = s
				m.smu.Unlock()
			}
			stop := make(chan struct{})
			go func() {
				select {
				case <-done:
				case <-stop:
				}
				s.s.Close()
			}()
			buf := make([]byte, 65536)
			for {
				n, from, rerr := s.s.recvfrom(buf)
				if rerr != nil {
					break
				}
				ll, _ := from.(*syscall.SockaddrLinklayer)
				if ll == nil || (ll.Pkttype == packetOutgoing) != (port == "") {
					continue
				}
				if h, ok := mcParseFrame(buf[:n]); ok && (port == "" || dot1xAdmitsFrame(port, buf[:n])) {
					heard(port, h)
				}
			}
			close(stop)
			if port != "" {
				m.smu.Lock()
				if m.socks[port] == s {
					delete(m.socks, port)
				}
				m.smu.Unlock()
			}
		} else if !logged && !errors.Is(err, syscall.ENODEV) {
			logged = true
			slog.Warn("multicast proxy: the reports of hosts cannot be read", "proto", "evpn", "if", dev, "err", err)
		}
		select {
		case <-done:
			return
		case <-time.After(time.Second):
		}
	}
}

func openMcSock(dev string) (*mcSock, error) {
	i, err := net.InterfaceByName(dev)
	if err != nil {
		return nil, syscall.ENODEV
	}
	fd, err := syscall.Socket(syscall.AF_PACKET, syscall.SOCK_RAW|syscall.SOCK_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("packet socket: %w", err)
	}
	var filter []syscall.SockFilter
	for _, x := range mcFilter() {
		filter = append(filter, syscall.SockFilter{Code: uint16(x[0]), Jt: uint8(x[1]), Jf: uint8(x[2]), K: x[3]})
	}
	prog := syscall.SockFprog{Len: uint16(len(filter)), Filter: &filter[0]}
	if _, _, e := syscall.Syscall6(syscall.SYS_SETSOCKOPT, uintptr(fd), syscall.SOL_SOCKET, syscall.SO_ATTACH_FILTER,
		uintptr(unsafe.Pointer(&prog)), unsafe.Sizeof(prog), 0); e != 0 {
		syscall.Close(fd)
		return nil, fmt.Errorf("packet socket filter: %w", e)
	}
	if err := syscall.Bind(fd, &syscall.SockaddrLinklayer{Protocol: htons(syscall.ETH_P_ALL), Ifindex: i.Index}); err != nil {
		syscall.Close(fd)
		return nil, err
	}
	s, err := newSockFD(fd)
	if err != nil {
		return nil, err
	}
	s.onPort(dev)
	return &mcSock{s, i.Index, i.HardwareAddr}, nil
}

func (d *linuxEVPNDataplane) McSend(v mcDev, port string, dst netip.Addr, body []byte) error {
	m := d.mcast()
	m.smu.Lock()
	s := m.socks[port]
	m.smu.Unlock()
	if s == nil || len(s.mac) != 6 {
		return errNoIface
	}
	return s.s.sendto(mcFrame(s.mac, dst, body), &syscall.SockaddrLinklayer{Ifindex: s.idx, Halen: 6})
}

var _ mcastDataplane = (*linuxEVPNDataplane)(nil)
