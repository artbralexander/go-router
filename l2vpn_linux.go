package main

// The L2VPN dataplane on Linux (see l2vpn_dp.go for the devices and l2vpn_bpf.go
// for the programs): the eBPF maps and programs, the pseudowires' veth pairs, the
// bridge domains, the cross-connects and the bridges' MAC tables, all over
// rtnetlink, and the ethtool ioctl for receive offloads.

import (
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net"
	"os"
	"runtime"
	"slices"
	"strings"
	"sync"
	"syscall"
	"unsafe"
)

const (
	l2vpnAlias  = "bgprouter:l2vpn" // owner mark of the devices this dataplane creates
	l2vpnTCPrio = 0xc100            // late, after the classifiers of others
	// l2vpnDecTCPrio is before the MPLS fast path (0xc000): the decapsulation
	// program leaves what is not a pseudowire's to it (TC_ACT_UNSPEC)
	l2vpnDecTCPrio = 0xbf00
	l2vpnMapSize   = 4096

	iflaProtinfo         = 12
	iflaAfSpec           = 26
	iflaInet6AddrGenMode = 8
	iflaBrAgeingTime     = 4
	iflaBrSTPState       = 5
	iflaBrMcastSnooping  = 23
	iflaBrportIsolated   = 33
	iflaVethInfoPeer     = 1
	ndaVLAN              = 5
	ndaCacheinfo         = 3
	nudNoARPOrPerm       = nudNoARP | nudPermanent
	rtmGetTFilter        = 46
	tcaKind              = 1
	tcaOptions           = 2
	tcaBPFName           = 7
	tcIngressParent      = 0xfffffff2
)

type l2pwState struct {
	outer, inner int
	rxLabel      uint32
	local        bool      // a pw-ether pair: not ours to delete
	rx2          [2]uint32 // EVPN: the flood label and a segment's (evpn_mpls_linux.go)
	evi          uint32
	esi          []uint32    // EVPN: the segments with an encapsulation of their own
	txSaved      []byte      // the tx counters while the pseudowire is down
	rxSaved      []byte      // the rx counters while it has no label
	wire         int         // evWirePort: the group in the map
	bridge       int         // the bridge domain it is in
	l2tp         *l2tpKernel // an L2TPv3 pseudowire (l2tp_linux.go)
	// watchRedirects: the counters at the last look
	watched, warned bool
	decaps, arrived uint64
}

type l2xcState struct {
	pw          string
	ac, inner   int
	promiscuous bool
}

type linuxL2DP struct {
	mu            sync.Mutex
	nl            *nlSock
	tx, rx, xc    int
	rx2           int      // two labels: EVPN and Ethernet segments
	ev            *linuxEV // maps and programs of EVPN (evpn_mpls_linux.go)
	mv            *linuxMV // those of multicast VPNs (mvpn_dp_linux.go)
	evGate        evGateMaps
	enc, dec, xcp int
	dtc           int // the tc decapsulation program
	decID         uint32
	core          map[string]int // where our decapsulation program is attached
	coreTC        map[string]int // core interfaces with VLAN subinterfaces: tc, not XDP
	// l2vpn_xdp_linux.go: the hooks
	xdpMode     string // configured; "" is auto
	hooks       map[string]l2Decided
	noNative    string // why no driver may decapsulate
	coreWant    []string
	netdev      *nlSock
	netdevID    uint16
	netdevTried bool
	pws         map[string]*l2pwState
	bridges     map[int]bool
	routed      map[int]bool // bridge domains with an interface
	xcs         map[string]*l2xcState
	// L2TPv3 (l2tp_linux.go): the kernel's netlink family, the last tunnel ID given
	// out, the packet filter in place
	gen      *nlSock
	l2tpFam  uint16
	l2tpNext uint32
	l2tpNFT  string
	df       *l2tpDFState // l2tp_df_linux.go; nil while no pseudowire wants the DF bit
	dfErr    string       // the last warning about it
}

// newL2Dataplane loads the programs, creates the maps, and removes what an
// earlier run left behind.
func newL2Dataplane() (l2Dataplane, error) {
	l2vpnCleanupStale()
	d := &linuxL2DP{rx2: -1, tx: -1, rx: -1, xc: -1, enc: -1, dec: -1, xcp: -1, dtc: -1,
		hooks: map[string]l2Decided{}, core: map[string]int{}, coreTC: map[string]int{}, pws: map[string]*l2pwState{}, bridges: map[int]bool{}, routed: map[int]bool{}, xcs: map[string]*l2xcState{},
		l2tpNext: l2tpRandomID()}
	err := d.init()
	if err != nil {
		d.closeFDs()
		return nil, err
	}
	return d, nil
}

func (d *linuxL2DP) init() error {
	var err error
	if d.nl, err = newNLSock(); err != nil {
		return err
	}
	if d.tx, err = bpfMapNewNamed(bpfMapHash, 4, pwTxValueLen, l2vpnMapSize, 0, "bgpr_pw_tx"); err != nil {
		return err
	}
	if d.rx, err = bpfMapNewNamed(bpfMapHash, 4, pwRxValueLen, l2vpnMapSize, 0, "bgpr_pw_rx"); err != nil {
		return err
	}
	if d.rx2, err = bpfMapNewNamed(bpfMapHash, 8, pwRxValueLen, l2vpnMapSize, 0, "bgpr_pw_rx2"); err != nil {
		return err
	}
	if d.xc, err = bpfMapNewNamed(bpfMapHash, 4, 4, l2vpnMapSize, 0, "bgpr_pw_xc"); err != nil {
		return err
	}
	load := func(typ uint32, a *bpfAsm, name string) (int, error) {
		code, err := a.assemble()
		if err != nil {
			return -1, fmt.Errorf("%s: %w", name, err)
		}
		fd, err := bpfProgNew(typ, code, name)
		if err != nil {
			return -1, fmt.Errorf("%s: %w", name, err)
		}
		return fd, nil
	}
	if d.enc, err = load(bpfProgSchedCl, pwEncProgram(d.tx), pwEncName); err != nil {
		return err
	}
	if d.dec, err = load(bpfProgXDP, pwDecProgram(d.rx, d.rx2), pwDecName); err != nil {
		return err
	}
	if d.xcp, err = load(bpfProgSchedCl, pwXCProgram(d.xc), pwXCName); err != nil {
		return err
	}
	if d.dtc, err = load(bpfProgSchedCl, pwDecTCProgram(d.rx, d.rx2), pwDecTCName); err != nil {
		return err
	}
	if d.decID, _, err = bpfProgInfo(d.dec); err != nil {
		return fmt.Errorf("%s: %w", pwDecName, err)
	}
	return nil
}

func (d *linuxL2DP) closeFDs() {
	d.l2tpDFClose()
	for _, fd := range []*int{&d.enc, &d.dec, &d.xcp, &d.dtc, &d.tx, &d.rx, &d.rx2, &d.xc} {
		if *fd >= 0 {
			syscall.Close(*fd)
			*fd = -1
		}
	}
	if d.gen != nil {
		d.gen.Close()
		d.gen = nil
	}
	if d.netdev != nil {
		d.netdev.Close()
		d.netdev = nil
	}
	if d.nl != nil {
		d.nl.Close()
		d.nl = nil
	}
}

// ---------------------------------------------------------------- core

// SetCore is idempotent and cheap (one link dump and one query per interface):
// it may be called on every pass of the manager, and then also follows VLAN
// subinterfaces that appear or go away.
//
// Generic XDP runs before VLAN demultiplexing and cannot see a tag the NIC moved
// into the skb's metadata, so on an interface with VLAN subinterfaces it would
// take their frames as its own. There the decapsulation runs on tc ingress
// instead, which sees the tag and leaves tagged frames to the subinterface.
func (d *linuxL2DP) SetCore(ifaces []string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.coreWant = slices.Clone(ifaces)
	d.watchRedirects()
	return d.setCore(ifaces)
}

func (d *linuxL2DP) setCore(ifaces []string) error {
	var errs []error
	wasNative := d.native()
	want := map[string]bool{}
	parents := l2vlanParents(d.nl)
	secured := macsecRT.view.Load().ports // XDP would see the packets encrypted
	for _, name := range ifaces {
		want[name] = true
		idx, err := ifIndex(name)
		if err != nil {
			delete(d.core, name)
			delete(d.coreTC, name)
			errs = append(errs, fmt.Errorf("l2vpn: core interface %s: %w", name, err))
			continue
		}
		_, sec := secured[name]
		hook := d.hookOf(name, idx, parents[idx], sec)
		if hook == l2HookTC {
			if i, ok := d.core[name]; ok { // XDP before: a VLAN subinterface appeared
				d.detachDec(i)
				delete(d.core, name)
			}
			if d.coreTC[name] == idx && l2tcHas(d.nl, idx, pwDecTCName) {
				continue
			}
			if err := l2tcAttach(d.nl, idx, d.dtc, pwDecTCName, l2vpnDecTCPrio, 0x8847); err != nil {
				errs = append(errs, fmt.Errorf("l2vpn: attach %s to %s: %w", pwDecTCName, name, err))
				delete(d.coreTC, name)
				continue
			}
			d.coreTC[name] = idx
			continue
		}
		if i, ok := d.coreTC[name]; ok { // tc before: its VLAN subinterfaces went away
			_ = l2tcDetach(d.nl, i, pwDecTCName)
			delete(d.coreTC, name)
		}
		id, flags, err := xdpAttached(idx)
		if err != nil {
			errs = append(errs, fmt.Errorf("l2vpn: core interface %s: %w", name, err))
			continue
		}
		if id == d.decID && flags == l2XDPFlags(hook) {
			d.core[name] = idx
			continue
		}
		if id == d.decID { // another hook now; the kernel allows one at a time
			_ = xdpSet(idx, -1, flags)
		} else if id != 0 {
			other, _ := bpfProgNameByID(id)
			if other != pwDecName {
				if other == "" {
					other = fmt.Sprintf("id %d", id)
				}
				errs = append(errs, fmt.Errorf("l2vpn: core interface %s has another XDP program (%s, perhaps the MPLS XDP fast path): pseudowire packets cannot be received there", name, other))
				delete(d.core, name)
				continue
			}
			if flags != l2XDPFlags(hook) { // a stale one of ours in another mode
				_ = xdpSet(idx, -1, flags)
			}
		}
		if err := d.attachDec(name, idx, hook); err != nil {
			errs = append(errs, fmt.Errorf("l2vpn: attach %s to %s: %w", pwDecName, name, err))
			delete(d.core, name)
			continue
		}
		d.core[name] = idx
	}
	for name, idx := range d.core {
		if !want[name] {
			d.detachDec(idx)
			delete(d.core, name)
		}
	}
	for name, idx := range d.coreTC {
		if !want[name] {
			_ = l2tcDetach(d.nl, idx, pwDecTCName)
			delete(d.coreTC, name)
		}
	}
	maps.DeleteFunc(d.hooks, func(name string, _ l2Decided) bool { return !want[name] })
	if wasNative && !d.native() {
		d.collect(false)
	}
	return errors.Join(errs...)
}

// l2vlanParents returns the interfaces that have 802.1Q or 802.1ad devices on
// top of them.
func l2vlanParents(nl *nlSock) map[int]bool {
	out := map[int]bool{}
	msgs, err := nl.dump(syscall.RTM_GETLINK, ifInfoMsg(0, 0, 0))
	if err != nil {
		return out
	}
	for _, m := range msgs {
		if m.Header.Type != syscall.RTM_NEWLINK || len(m.Data) < 16 {
			continue
		}
		a := parseAttrs(m.Data[16:])
		if attrKind(a) != "vlan" {
			continue
		}
		if v, ok := a[syscall.IFLA_LINK]; ok && len(v) >= 4 {
			out[int(binary.NativeEndian.Uint32(v))] = true
		}
	}
	return out
}

// detachDec removes our program from a device, if it is still there.
func (d *linuxL2DP) detachDec(idx int) {
	if id, flags, err := xdpAttached(idx); err == nil && id == d.decID {
		_ = xdpSet(idx, -1, flags)
	}
}

// ---------------------------------------------------------------- pseudowires

func (d *linuxL2DP) SetPW(p l2PWPlan) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	outerName, innerName := p.Name+"o", p.Name+"i"
	if p.Local {
		return d.setLocalPW(p)
	}
	mtu := p.MTU
	if mtu <= 0 {
		mtu = 1500
	}
	mtu += 14 + 4 + 4 // the frame's header and up to two tags
	for _, n := range []string{outerName, innerName} {
		if _, err := ifIndex(n); err == nil && !ownedDevice(n, l2vpnAlias) {
			return fmt.Errorf("l2vpn: an interface %s exists and is not managed by the router", n)
		}
	}
	if _, err := ifIndex(outerName); err != nil {
		if i, err := ifIndex(innerName); err == nil { // half a pair: start again
			_ = d.nl.request(syscall.RTM_DELLINK, 0, ifInfoMsg(i, 0, 0))
		}
		if err := l2nlVethAdd(d.nl, outerName, innerName, mtu); err != nil {
			return fmt.Errorf("l2vpn: create %s: %w", outerName, err)
		}
	}
	outer, err := ifIndex(outerName)
	if err != nil {
		return err
	}
	inner, err := ifIndex(innerName)
	if err != nil {
		return err
	}
	st := d.pws[p.Name]
	if st == nil {
		st = &l2pwState{}
		d.pws[p.Name] = st
	}
	if st.outer != 0 && st.outer != outer { // the pair was recreated
		d.saveTx(st)
		_ = bpfMapOp(bpfMapDelete, d.tx, l2key(uint32(st.outer)), nil)
	}
	st.outer, st.inner, st.bridge = outer, inner, p.Bridge
	l2TxOffloadsOff(innerName)
	l2TxOffloadsOff(outerName)
	for _, i := range []int{outer, inner} {
		if err := d.nl.request(syscall.RTM_NEWLINK, 0, linkAliasBody(i, l2vpnAlias)); err != nil {
			return fmt.Errorf("l2vpn: mark %s: %w", p.Name, err)
		}
		if err := l2nlSetMTU(d.nl, i, mtu); err != nil {
			return fmt.Errorf("l2vpn: %s mtu %d: %w", p.Name, mtu, err)
		}
		l2NoIPv6(d.nl, i)
	}

	// where the inner end goes
	master := 0
	if p.Bridge != 0 {
		if master, err = d.ensureBridge(p.Bridge, 0); err != nil {
			return err
		}
	}
	if cur := l2linkMaster(inner); cur != master {
		if err := l2nlSetMaster(d.nl, inner, master); err != nil {
			return fmt.Errorf("l2vpn: %s master: %w", innerName, err)
		}
	}
	if master != 0 {
		if err := l2nlBrportIsolated(d.nl, inner, true); err != nil {
			return fmt.Errorf("l2vpn: %s isolated: %w", innerName, err)
		}
	}
	// encapsulation, and the link state: a pseudowire that is down is down for the
	// bridge too, which forgets the MACs behind it and stops flooding to it
	if err := d.setEncap(st, p, outer); err != nil {
		return err
	}
	if err := l2nlSetUp(d.nl, outer, true); err != nil {
		return fmt.Errorf("l2vpn: %s up: %w", outerName, err)
	}
	if err := l2nlSetUp(d.nl, inner, p.Up); err != nil {
		return fmt.Errorf("l2vpn: %s: %w", innerName, err)
	}
	return d.afterPW(st)
}

// setEncap programs the outer end: MPLS with the eBPF programs (a pseudowire, or a
// device of an EVPN instance), or L2TPv3.
func (d *linuxL2DP) setEncap(st *l2pwState, p l2PWPlan, outer int) error {
	if p.L2TP != nil {
		return d.setL2TP(st, p, outer)
	}
	d.dropL2TP(p.Name, st)
	prog, name, err := d.evProgram(&p) // for a pseudowire: d.enc
	if err != nil {
		return fmt.Errorf("l2vpn: %s: %w", p.Name, err)
	}
	if err := d.evDevice(st, &p); err != nil {
		return err
	}
	if err := tcAttachIngress(d.nl, outer, prog, name); err != nil {
		return fmt.Errorf("l2vpn: %s: %w", p.Name, err)
	}
	if err := d.setRx(st, p, outer); err != nil {
		return err
	}
	return d.setTx(st, p, outer)
}

// setRx points the pseudowire's label at its outer end (decapsulation).
func (d *linuxL2DP) setRx(st *l2pwState, p l2PWPlan, outer int) error {
	if p.RxESI != 0 {
		return d.setRx2(st, p, outer)
	}
	if st.rxLabel != 0 && st.rxLabel != p.RxLabel {
		st.rxSaved = d.lookup(d.rx, st.rxLabel, pwRxValueLen)
		_ = bpfMapOp(bpfMapDelete, d.rx, l2key(st.rxLabel), nil)
		st.rxLabel = 0
	}
	if p.RxLabel != 0 {
		rx := p.Rx
		rx.Ifindex = uint32(outer)
		v := rx.bytes()
		old := d.lookup(d.rx, p.RxLabel, pwRxValueLen)
		if old == nil {
			old = st.rxSaved
		}
		if old != nil {
			copy(v[pwRxPackets:], old[pwRxPackets:])
		}
		if err := bpfMapOp(bpfMapUpdate, d.rx, l2key(p.RxLabel), v); err != nil {
			return fmt.Errorf("l2vpn: %s rx label %d: %w", p.Name, p.RxLabel, err)
		}
		st.rxLabel, st.rxSaved = p.RxLabel, nil
	}
	return nil
}

// setTx installs the encapsulation, or removes it while the pseudowire is down
// (keeping its counters).
func (d *linuxL2DP) setTx(st *l2pwState, p l2PWPlan, outer int) error {
	if p.EV == evMain || p.EV == evFlood || p.EV == evWirePort {
		return nil // its next hops are per MAC; it has none
	}
	if p.Up {
		v := p.Tx.bytes()
		old := d.lookup(d.tx, uint32(outer), pwTxValueLen)
		if old == nil {
			old = st.txSaved
		}
		if old != nil {
			copy(v[pwTxPackets:], old[pwTxPackets:])
		}
		if err := bpfMapOp(bpfMapUpdate, d.tx, l2key(uint32(outer)), v); err != nil {
			return fmt.Errorf("l2vpn: %s tx: %w", p.Name, err)
		}
		st.txSaved = nil
	} else {
		d.saveTx(st)
		_ = bpfMapOp(bpfMapDelete, d.tx, l2key(uint32(outer)), nil)
	}
	return nil
}

// setLocalPW programs a pseudowire that ends in the router, on the pair the
// pw-ether unit made: pw-etherN (the interface, left as it is) and pw-etherNo.
// The outer end is up exactly when the pseudowire is, so the interface has a
// carrier only then.
func (d *linuxL2DP) setLocalPW(p l2PWPlan) error {
	outerName := pwEtherOuter(p.Name)
	for _, n := range []string{p.Name, outerName} {
		if _, err := ifIndex(n); err != nil {
			return fmt.Errorf("l2vpn: interface %s does not exist", n)
		}
		if !ownedDevice(n, pwEtherAlias) {
			return fmt.Errorf("l2vpn: interface %s is not managed by the router", n)
		}
	}
	outer, _ := ifIndex(outerName)
	inner, _ := ifIndex(p.Name)
	st := d.pws[p.Name]
	if st == nil {
		st = &l2pwState{local: true}
		d.pws[p.Name] = st
	}
	if st.outer != 0 && st.outer != outer { // the pair was recreated
		d.saveTx(st)
		_ = bpfMapOp(bpfMapDelete, d.tx, l2key(uint32(st.outer)), nil)
	}
	st.outer, st.inner = outer, inner
	// locally sent TCP would leave with partial checksums and as GSO frames
	l2TxOffloadsOff(p.Name)
	l2TxOffloadsOff(outerName)
	l2NoIPv6(d.nl, outer)
	if err := d.setEncap(st, p, outer); err != nil {
		return err
	}
	if err := l2nlSetUp(d.nl, outer, p.Up); err != nil {
		return fmt.Errorf("l2vpn: %s: %w", outerName, err)
	}
	return d.afterPW(st)
}

// saveTx keeps the tx counters of a pseudowire whose map entry goes away.
func (d *linuxL2DP) saveTx(st *l2pwState) {
	if v := d.lookup(d.tx, uint32(st.outer), pwTxValueLen); v != nil {
		st.txSaved = v
	}
}

func (d *linuxL2DP) lookup(fd int, key uint32, size int) []byte {
	v := make([]byte, size)
	if bpfMapOp(bpfMapLookup, fd, l2key(key), v) != nil {
		return nil
	}
	return v
}

func l2key(v uint32) []byte {
	k := make([]byte, 4)
	binary.NativeEndian.PutUint32(k, v)
	return k
}

func (d *linuxL2DP) DelPW(name string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if st := d.pws[name]; st != nil {
		if st.rxLabel != 0 {
			_ = bpfMapOp(bpfMapDelete, d.rx, l2key(st.rxLabel), nil)
		}
		_ = bpfMapOp(bpfMapDelete, d.tx, l2key(uint32(st.outer)), nil)
		_ = bpfMapOp(bpfMapDelete, d.xc, l2key(uint32(st.inner)), nil)
		d.evForget(st)
		delete(d.pws, name)
		d.dropL2TP(name, st)
	}
	if isPWEther(name) {
		// the pair belongs to the pw-ether unit: unprogram it, take the carrier away
		if outer, err := ifIndex(pwEtherOuter(name)); err == nil && ownedDevice(pwEtherOuter(name), pwEtherAlias) {
			_ = l2tcDetach(d.nl, outer, pwEncName)
			_ = l2nlSetUp(d.nl, outer, false)
		}
		return nil
	}
	return l2DeleteOwned(d.nl, name+"o")
}

// l2DeleteOwned deletes a device of ours; one that is gone is not an error.
func l2DeleteOwned(nl *nlSock, name string) error {
	idx, err := ifIndex(name)
	if err != nil {
		return nil
	}
	if !ownedDevice(name, l2vpnAlias) {
		return fmt.Errorf("l2vpn: interface %s is not managed by the router", name)
	}
	if err := nl.request(syscall.RTM_DELLINK, 0, ifInfoMsg(idx, 0, 0)); err != nil && !errors.Is(err, syscall.ENODEV) {
		return fmt.Errorf("l2vpn: delete %s: %w", name, err)
	}
	return nil
}

func (d *linuxL2DP) Counters(pw string) (l2PWCounters, bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	st := d.pws[pw]
	if st == nil {
		return l2PWCounters{}, false
	}
	if st.l2tp != nil {
		return d.l2tpCounters(pw, st.l2tp), true
	}
	var c l2PWCounters
	tx := d.lookup(d.tx, uint32(st.outer), pwTxValueLen)
	if tx == nil {
		tx = st.txSaved
	}
	c.TxPackets, c.TxBytes, c.TxNoNeigh, c.TxDropped = pwTxCounters(tx)
	var rx []byte
	if st.rxLabel != 0 {
		rx = d.lookup(d.rx, st.rxLabel, pwRxValueLen)
	}
	if rx == nil {
		rx = st.rxSaved
	}
	c.RxPackets, c.RxBytes, c.RxDropped = pwRxCounters(rx)
	d.evCounters(st, &c)
	return c, true
}

// ---------------------------------------------------------------- bridge domains

// ensureBridge creates a bridge domain's bridge, or updates it; aging 0 leaves
// the ageing time as it is.
func (d *linuxL2DP) ensureBridge(id, aging int) (int, error) {
	name := l2BridgeName(id)
	idx, err := ifIndex(name)
	if err == nil && !ownedDevice(name, l2vpnAlias) {
		return 0, fmt.Errorf("l2vpn: an interface %s exists and is not managed by the router", name)
	}
	if err != nil {
		if err := l2nlBridgeAdd(d.nl, name, max(aging, 0)); err != nil {
			return 0, fmt.Errorf("l2vpn: create %s: %w", name, err)
		}
		if idx, err = ifIndex(name); err != nil {
			return 0, err
		}
		if err := d.nl.request(syscall.RTM_NEWLINK, 0, linkAliasBody(idx, l2vpnAlias)); err != nil {
			_ = d.nl.request(syscall.RTM_DELLINK, 0, ifInfoMsg(idx, 0, 0))
			return 0, fmt.Errorf("l2vpn: mark %s: %w", name, err)
		}
		l2NoIPv6(d.nl, idx)
	} else if aging > 0 {
		if err := l2nlBridgeSet(d.nl, idx, aging); err != nil {
			return 0, fmt.Errorf("l2vpn: %s ageing: %w", name, err)
		}
	}
	d.bridges[id] = true
	if err := l2nlSetUp(d.nl, idx, true); err != nil {
		return 0, fmt.Errorf("l2vpn: %s up: %w", name, err)
	}
	return idx, nil
}

func (d *linuxL2DP) SetBridge(b l2BridgePlan) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	aging := b.Aging
	if aging <= 0 {
		aging = 300
	}
	br, err := d.ensureBridge(b.ID, aging)
	if err != nil {
		return err
	}
	if b.Routed != d.routed[b.ID] { // evpn_mpls_linux.go
		if err := routedBridge(d.nl, br, b.Routed, b.MAC); err != nil {
			return fmt.Errorf("l2vpn: bridge-domain %d: %w", b.ID, err)
		}
		d.routed[b.ID] = b.Routed
	}
	want := map[string]bool{}
	var errs []error
	for _, st := range d.pws { // devices that another user of the bridge made, before it was made again
		if st.bridge == b.ID && !st.local && st.inner != 0 && l2linkMaster(st.inner) != br {
			errs = append(errs, l2nlSetMaster(d.nl, st.inner, br), l2nlBrportIsolated(d.nl, st.inner, true))
		}
	}
	for _, ac := range b.Interfaces {
		want[ac] = true
		idx, err := ifIndex(ac)
		if err != nil {
			errs = append(errs, fmt.Errorf("l2vpn: attachment circuit %s of bridge-domain %d: %w (a subinterface must be configured as an interface)", ac, b.ID, err))
			continue
		}
		l2OffloadsOff(ac)
		if l2linkMaster(idx) != br {
			if err := l2nlSetMaster(d.nl, idx, br); err != nil {
				errs = append(errs, fmt.Errorf("l2vpn: add %s to bridge-domain %d: %w", ac, b.ID, err))
				continue
			}
		}
		if err := l2nlSetUp(d.nl, idx, true); err != nil {
			errs = append(errs, fmt.Errorf("l2vpn: %s up: %w", ac, err))
		}
	}
	// ports no longer listed leave; the pseudowires' inner ends are ours and stay
	for _, port := range l2bridgePorts(d.nl, br) {
		// a VNI's device too (evpn_multisite_linux.go)
		if want[port.name] || ownedDevice(port.name, l2vpnAlias) || ownedDevice(port.name, evpnBridgeAlias) {
			continue
		}
		if err := l2nlSetMaster(d.nl, port.index, 0); err != nil {
			errs = append(errs, fmt.Errorf("l2vpn: remove %s from bridge-domain %d: %w", port.name, b.ID, err))
		}
	}
	return errors.Join(errs...)
}

func (d *linuxL2DP) DelBridge(id int) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	delete(d.bridges, id)
	delete(d.routed, id)
	return l2DeleteOwned(d.nl, l2BridgeName(id))
}

type l2port struct {
	name  string
	index int
}

// l2bridgePorts lists a bridge's ports.
func l2bridgePorts(nl *nlSock, br int) []l2port {
	msgs, err := nl.dump(syscall.RTM_GETLINK, ifInfoMsg(0, 0, 0))
	if err != nil {
		return nil
	}
	var out []l2port
	for _, m := range msgs {
		if m.Header.Type != syscall.RTM_NEWLINK || len(m.Data) < 16 {
			continue
		}
		a := parseAttrs(m.Data[16:])
		if v, ok := a[iflaMaster]; !ok || len(v) < 4 || int(binary.NativeEndian.Uint32(v)) != br {
			continue
		}
		out = append(out, l2port{strings.TrimRight(string(a[iflaIfname]), "\x00"), int(binary.NativeEndian.Uint32(m.Data[4:8]))})
	}
	return out
}

func l2linkMaster(idx int) int {
	a, err := linkAttrs(idx)
	if err != nil {
		return 0
	}
	if v, ok := a[iflaMaster]; ok && len(v) >= 4 {
		return int(binary.NativeEndian.Uint32(v))
	}
	return 0
}

// ---------------------------------------------------------------- cross-connects

func (d *linuxL2DP) SetXconnect(ac, pw string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	acIdx, err := ifIndex(ac)
	if err != nil {
		return fmt.Errorf("l2vpn: attachment circuit %s: %w (a subinterface must be configured as an interface)", ac, err)
	}
	inner, err := ifIndex(pw + "i")
	if err != nil {
		return fmt.Errorf("l2vpn: pseudowire %s has no devices: %w", pw, err)
	}
	if l2linkMaster(acIdx) != 0 {
		return fmt.Errorf("l2vpn: attachment circuit %s is a port of another device", ac)
	}
	if old := d.xcs[ac]; old != nil && (old.ac != acIdx || old.inner != inner) {
		_ = bpfMapOp(bpfMapDelete, d.xc, l2key(uint32(old.ac)), nil)
		_ = bpfMapOp(bpfMapDelete, d.xc, l2key(uint32(old.inner)), nil)
		old.promiscuous = old.promiscuous && old.ac == acIdx // a port made again is not
	}
	st := d.xcs[ac]
	if st == nil {
		st = &l2xcState{}
		d.xcs[ac] = st
	}
	st.pw, st.ac, st.inner = pw, acIdx, inner
	if err := bpfMapOp(bpfMapUpdate, d.xc, l2key(uint32(acIdx)), l2key(uint32(inner))); err != nil {
		return fmt.Errorf("l2vpn: xconnect %s: %w", ac, err)
	}
	if err := bpfMapOp(bpfMapUpdate, d.xc, l2key(uint32(inner)), l2key(uint32(acIdx))); err != nil {
		return fmt.Errorf("l2vpn: xconnect %s: %w", ac, err)
	}
	l2OffloadsOff(ac)
	if !st.promiscuous {
		if err := l2nlSetPromisc(d.nl, acIdx, true); err != nil {
			return fmt.Errorf("l2vpn: %s promiscuous: %w", ac, err)
		}
		st.promiscuous = true
	}
	if err := l2nlSetUp(d.nl, acIdx, true); err != nil {
		return fmt.Errorf("l2vpn: %s up: %w", ac, err)
	}
	for _, i := range []int{acIdx, inner} {
		if err := tcAttachIngress(d.nl, i, d.xcp, pwXCName); err != nil {
			return fmt.Errorf("l2vpn: xconnect %s: %w", ac, err)
		}
	}
	return nil
}

func (d *linuxL2DP) DelXconnect(ac string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.delXconnect(ac)
}

func (d *linuxL2DP) delXconnect(ac string) error {
	st := d.xcs[ac]
	if st == nil {
		return nil
	}
	delete(d.xcs, ac)
	_ = bpfMapOp(bpfMapDelete, d.xc, l2key(uint32(st.ac)), nil)
	_ = bpfMapOp(bpfMapDelete, d.xc, l2key(uint32(st.inner)), nil)
	var errs []error
	if idx, err := ifIndex(ac); err == nil && idx == st.ac {
		errs = append(errs, l2tcDetach(d.nl, idx, pwXCName))
		if st.promiscuous {
			errs = append(errs, l2nlSetPromisc(d.nl, idx, false))
		}
	}
	if idx, err := ifIndex(st.pw + "i"); err == nil && idx == st.inner {
		errs = append(errs, l2tcDetach(d.nl, idx, pwXCName))
	}
	return errors.Join(errs...)
}

// ---------------------------------------------------------------- MAC tables

func (d *linuxL2DP) FlushMACs(bridge int, keep string, macs []net.HardwareAddr) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	br, err := ifIndex(l2BridgeName(bridge))
	if err != nil {
		return nil // no bridge, nothing learned
	}
	keepIdx := -1
	if keep != "" {
		if i, err := ifIndex(keep); err == nil {
			keepIdx = i
		}
	}
	only := map[string]bool{}
	for _, m := range macs {
		only[m.String()] = true
	}
	entries, err := l2fdb(d.nl, br)
	if err != nil {
		return err
	}
	var errs []error
	for _, e := range entries {
		if e.port == keepIdx || len(only) > 0 && !only[e.mac.String()] {
			continue
		}
		b := ndmsg(e.port, 0, ntfMaster)
		b = rtattr(b, ndaLLAddr, e.mac)
		if e.vlan != 0 {
			b = rtattr(b, ndaVLAN, binary.NativeEndian.AppendUint16(nil, uint16(e.vlan)))
		}
		if err := d.nl.request(syscall.RTM_DELNEIGH, 0, b); err != nil && !errors.Is(err, syscall.ENOENT) {
			errs = append(errs, fmt.Errorf("l2vpn: flush %s: %w", e.mac, err))
		}
	}
	return errors.Join(errs...)
}

func (d *linuxL2DP) MACs(bridge int) ([]L2VPNMAC, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	br, err := ifIndex(l2BridgeName(bridge))
	if err != nil {
		return nil, nil
	}
	entries, err := l2fdb(d.nl, br)
	if err != nil {
		return nil, err
	}
	names := map[int]string{}
	var out []L2VPNMAC
	for _, e := range entries {
		n, ok := names[e.port]
		if !ok {
			if ifc, err := net.InterfaceByIndex(e.port); err == nil {
				n = ifc.Name
			}
			names[e.port] = n
		}
		out = append(out, L2VPNMAC{MAC: e.mac.String(), Port: n, VLAN: e.vlan, Age: e.age})
	}
	return out, nil
}

type l2fdbEntry struct {
	mac  net.HardwareAddr
	port int
	vlan int
	age  int
}

// l2fdb lists a bridge's learned (dynamic) entries.
func l2fdb(nl *nlSock, br int) ([]l2fdbEntry, error) {
	msgs, err := nl.dump(syscall.RTM_GETNEIGH, ndmsg(0, 0, 0))
	if err != nil {
		return nil, fmt.Errorf("l2vpn: read the MAC table: %w", err)
	}
	var out []l2fdbEntry
	for _, m := range msgs {
		if m.Header.Type != syscall.RTM_NEWNEIGH || len(m.Data) < 12 || m.Data[0] != syscall.AF_BRIDGE {
			continue
		}
		idx := int(binary.NativeEndian.Uint32(m.Data[4:8]))
		state := binary.NativeEndian.Uint16(m.Data[8:10])
		flags := m.Data[10]
		a := parseAttrs(m.Data[12:])
		mac, master := a[ndaLLAddr], a[ndaMaster]
		if len(mac) != 6 || len(master) != 4 || int(binary.NativeEndian.Uint32(master)) != br || idx == br {
			continue
		}
		if state&nudNoARPOrPerm != 0 || flags&(ntfSelf|ntfExtLearned) != 0 {
			continue // local, static, or not learned by the bridge
		}
		e := l2fdbEntry{mac: net.HardwareAddr(append([]byte(nil), mac...)), port: idx}
		if v := a[ndaVLAN]; len(v) >= 2 {
			e.vlan = int(binary.NativeEndian.Uint16(v))
		}
		if ci := a[ndaCacheinfo]; len(ci) >= 12 {
			e.age = int(binary.NativeEndian.Uint32(ci[8:])) / 100 // updated, in USER_HZ
		}
		out = append(out, e)
	}
	return out, nil
}

func (d *linuxL2DP) ACIndex(ifname string) int {
	i, _ := ifIndex(ifname)
	return i
}

func (d *linuxL2DP) ACUp(ifname string) bool {
	if isPWEther(ifname) {
		// its carrier is the pseudowire's: only the administrative state counts
		ifc, err := net.InterfaceByName(ifname)
		return err == nil && ifc.Flags&net.FlagUp != 0
	}
	if b, err := os.ReadFile("/sys/class/net/" + ifname + "/operstate"); err == nil {
		switch strings.TrimSpace(string(b)) {
		case "up":
			return true
		case "unknown": // devices without carrier reporting
		default:
			return false
		}
	}
	ifc, err := net.InterfaceByName(ifname)
	return err == nil && ifc.Flags&net.FlagUp != 0 && ifc.Flags&net.FlagRunning != 0
}

// ---------------------------------------------------------------- close and cleanup

func (d *linuxL2DP) Close() {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.nl == nil {
		return
	}
	for ac := range d.xcs {
		_ = d.delXconnect(ac)
	}
	d.evClose()
	d.mvClose()
	for name, idx := range d.core {
		d.detachDec(idx)
		delete(d.core, name)
	}
	for name, idx := range d.coreTC {
		_ = l2tcDetach(d.nl, idx, pwDecTCName)
		delete(d.coreTC, name)
	}
	for name, st := range d.pws {
		d.dropL2TP(name, st)
		if st.local {
			if ownedDevice(pwEtherOuter(name), pwEtherAlias) {
				_ = l2tcDetach(d.nl, st.outer, pwEncName)
				_ = l2nlSetUp(d.nl, st.outer, false)
			}
		} else {
			_ = l2DeleteOwned(d.nl, name+"o")
		}
		delete(d.pws, name)
	}
	for id := range d.bridges {
		_ = l2DeleteOwned(d.nl, l2BridgeName(id))
		delete(d.bridges, id)
	}
	d.closeFDs()
}

// l2vpnCleanupStale removes what an earlier run left after a crash: the devices
// with our alias, our decapsulation programs and our cross-connect classifiers.
func l2vpnCleanupStale() {
	ifs, err := net.Interfaces()
	if err != nil {
		return
	}
	nl, err := newNLSock()
	if err != nil {
		return
	}
	defer nl.Close()
	_ = nftRun(l2tpNFT(nil))
	for _, ifc := range ifs {
		if ownedDevice(ifc.Name, l2vpnAlias) {
			if err := nl.request(syscall.RTM_DELLINK, 0, ifInfoMsg(ifc.Index, 0, 0)); err == nil {
				slog.Info("l2vpn: removed a device left by an earlier run", "interface", ifc.Name)
			}
		}
	}
	// Only then the programs: one on a port may be what keeps a forwarder that died from
	// forwarding (evpn_lease.go), as long as the bridge is there.
	for _, ifc := range ifs {
		if id, flags, err := xdpAttached(ifc.Index); err == nil && id != 0 {
			if name, err := bpfProgNameByID(id); err == nil && name == pwDecName {
				if xdpSet(ifc.Index, -1, flags) == nil {
					slog.Info("l2vpn: removed a decapsulation program left by an earlier run", "interface", ifc.Name)
				}
			}
		}
		_ = l2tcDetach(nl, ifc.Index, pwXCName)
		_ = l2tcDetach(nl, ifc.Index, pwDecTCName)
		_ = l2tcDetachAt(nl, ifc.Index, tcEgressParent, l2tpDFName)
		if l2tcHasAt(nl, ifc.Index, tcEgressParent, evSplitName) { // evpn_mpls_linux.go
			_ = nl.request(syscall.RTM_DELTFILTER, 0, tcMsg(ifc.Index, 1, tcEgressParent, mhTCInfo()))
		}
	}
}

// ---------------------------------------------------------------- netlink

func l2nlSetUp(nl *nlSock, idx int, up bool) error {
	var f uint32
	if up {
		f = syscall.IFF_UP
	}
	return nl.request(syscall.RTM_NEWLINK, 0, ifInfoMsg(idx, f, syscall.IFF_UP))
}

func l2nlSetPromisc(nl *nlSock, idx int, on bool) error {
	var f uint32
	if on {
		f = syscall.IFF_PROMISC
	}
	return nl.request(syscall.RTM_NEWLINK, 0, ifInfoMsg(idx, f, syscall.IFF_PROMISC))
}

func l2nlSetMaster(nl *nlSock, idx, master int) error {
	return nl.request(syscall.RTM_NEWLINK, 0, rtattr(ifInfoMsg(idx, 0, 0), iflaMaster, nlU32(uint32(master))))
}

func l2nlSetMTU(nl *nlSock, idx, mtu int) error {
	if ifc, err := net.InterfaceByIndex(idx); err == nil && ifc.MTU == mtu {
		return nil
	}
	return nl.request(syscall.RTM_NEWLINK, 0, rtattr(ifInfoMsg(idx, 0, 0), iflaMTU, nlU32(uint32(mtu))))
}

// l2nlVethAdd creates a veth pair, both ends with the MTU.
func l2nlVethAdd(nl *nlSock, a, b string, mtu int) error {
	peer := ifInfoMsg(0, 0, 0)
	peer = rtattr(peer, iflaIfname, append([]byte(b), 0))
	peer = rtattr(peer, iflaMTU, nlU32(uint32(mtu)))
	info := rtattr(nil, iflaInfoKind, []byte("veth"))
	info = rtattr(info, iflaInfoData|nlaFNested, rtattr(nil, iflaVethInfoPeer, peer))
	body := ifInfoMsg(0, 0, 0)
	body = rtattr(body, iflaIfname, append([]byte(a), 0))
	body = rtattr(body, iflaMTU, nlU32(uint32(mtu)))
	body = rtattr(body, iflaLinkinfo|nlaFNested, info)
	return nl.request(syscall.RTM_NEWLINK, syscall.NLM_F_CREATE|syscall.NLM_F_EXCL, body)
}

func l2bridgeData(aging int, create bool) []byte {
	var data []byte
	if aging > 0 {
		data = rtattr(data, iflaBrAgeingTime, nlU32(uint32(aging*100)))
	}
	if create {
		data = rtattr(data, iflaBrSTPState, nlU32(0))
		// multicast is flooded like broadcast: the far side has the listeners
		data = rtattr(data, iflaBrMcastSnooping, []byte{0})
	}
	return data
}

// l2nlBridgeAdd creates a bridge without STP or multicast snooping.
func l2nlBridgeAdd(nl *nlSock, name string, aging int) error {
	info := rtattr(nil, iflaInfoKind, []byte("bridge"))
	info = rtattr(info, iflaInfoData|nlaFNested, l2bridgeData(aging, true))
	body := ifInfoMsg(0, 0, 0)
	body = rtattr(body, iflaIfname, append([]byte(name), 0))
	body = rtattr(body, iflaLinkinfo|nlaFNested, info)
	return nl.request(syscall.RTM_NEWLINK, syscall.NLM_F_CREATE|syscall.NLM_F_EXCL, body)
}

func l2nlBridgeSet(nl *nlSock, idx, aging int) error {
	info := rtattr(nil, iflaInfoKind, []byte("bridge"))
	info = rtattr(info, iflaInfoData|nlaFNested, l2bridgeData(aging, false))
	return nl.request(syscall.RTM_NEWLINK, 0, rtattr(ifInfoMsg(idx, 0, 0), iflaLinkinfo|nlaFNested, info))
}

// l2nlBrportIsolated sets a bridge port's isolated flag: isolated ports do not
// forward to each other (split horizon between pseudowires).
func l2nlBrportIsolated(nl *nlSock, idx int, on bool) error {
	b := ifInfoMsg(idx, 0, 0)
	b[0] = syscall.AF_BRIDGE
	v := byte(0)
	if on {
		v = 1
	}
	b = rtattr(b, iflaProtinfo|nlaFNested, rtattr(nil, iflaBrportIsolated, []byte{v}))
	return nl.request(syscall.RTM_SETLINK, 0, b)
}

// l2nlNoIPv6 stops the kernel from giving a device an IPv6 link-local address,
// so that it sends no neighbour discovery or MLD of its own.
func l2nlNoIPv6(nl *nlSock, idx int) error {
	in6 := rtattr(nil, iflaInet6AddrGenMode, []byte{1}) // IN6_ADDR_GEN_MODE_NONE
	spec := rtattr(nil, afINET6|nlaFNested, in6)
	return nl.request(syscall.RTM_NEWLINK, 0, rtattr(ifInfoMsg(idx, 0, 0), iflaAfSpec|nlaFNested, spec))
}

// l2NoIPv6 turns IPv6 off on one of our devices, as far as the system lets it.
func l2NoIPv6(nl *nlSock, idx int) {
	_ = l2nlNoIPv6(nl, idx)
	if ifc, err := net.InterfaceByIndex(idx); err == nil {
		_ = writeSysctl("net/ipv6/conf/"+ifc.Name+"/disable_ipv6", "1")
	}
}

// ---------------------------------------------------------------- tc

// tcAttachIngress makes prog the direct-action classifier for every frame on
// the device's ingress, at our priority, replacing the one there.
func tcAttachIngress(nl *nlSock, ifindex, prog int, name string) error {
	return l2tcAttach(nl, ifindex, prog, name, l2vpnTCPrio, 0x0003)
}

// l2tcAttach makes prog the direct-action classifier for a protocol on the
// device's ingress, at a priority, replacing the one there.
func l2tcAttach(nl *nlSock, ifindex, prog int, name string, prio uint16, proto uint16) error {
	return l2tcAttachAt(nl, ifindex, tcIngressParent, prog, name, prio, proto)
}

// l2tcAttachAt does it on the device's ingress or egress (tcIngressParent, tcEgressParent).
func l2tcAttachAt(nl *nlSock, ifindex int, parent uint32, prog int, name string, prio uint16, proto uint16) error {
	q := rtattr(tcMsg(ifindex, 0xffff0000, 0xfffffff1, 0), 1, []byte("clsact\x00"))
	if err := nl.request(syscall.RTM_NEWQDISC, syscall.NLM_F_CREATE|syscall.NLM_F_EXCL, q); err != nil && !errors.Is(err, syscall.EEXIST) {
		return fmt.Errorf("clsact qdisc: %w", err)
	}
	var opts []byte
	opts = rtattr(opts, 6, nlU32(uint32(prog)))
	opts = rtattr(opts, tcaBPFName, []byte(name+"\x00"))
	opts = rtattr(opts, 8, nlU32(1)) // direct action
	f := tcMsg(ifindex, 1, parent, uint32(prio)<<16|uint32(htons(proto)))
	f = rtattr(f, tcaKind, []byte("bpf\x00"))
	f = rtattr(f, tcaOptions|nlaFNested, opts)
	if err := nl.request(syscall.RTM_NEWTFILTER, syscall.NLM_F_CREATE|syscall.NLM_F_REPLACE, f); err != nil {
		return fmt.Errorf("tc bpf filter: %w", err)
	}
	return nil
}

// l2tcHas reports whether a classifier of that name is on the device's ingress.
func l2tcHas(nl *nlSock, ifindex int, name string) bool {
	return l2tcHasAt(nl, ifindex, tcIngressParent, name)
}

func l2tcHasAt(nl *nlSock, ifindex int, parent uint32, name string) bool {
	fs, _ := l2tcFiltersAt(nl, ifindex, parent)
	for _, f := range fs {
		if f.Name == name {
			return true
		}
	}
	return false
}

type l2tcFilter struct {
	Handle, Info uint32
	Name         string
}

// l2tcIngressFilters lists the bpf classifiers on a device's ingress.
func l2tcIngressFilters(ifindex int) ([]l2tcFilter, error) {
	nl, err := newNLSock()
	if err != nil {
		return nil, err
	}
	defer nl.Close()
	return l2tcFilters(nl, ifindex)
}

func l2tcFilters(nl *nlSock, ifindex int) ([]l2tcFilter, error) {
	return l2tcFiltersAt(nl, ifindex, tcIngressParent)
}

func l2tcFiltersAt(nl *nlSock, ifindex int, parent uint32) ([]l2tcFilter, error) {
	msgs, err := nl.dump(rtmGetTFilter, tcMsg(ifindex, 0, parent, 0))
	if err != nil {
		if errors.Is(err, syscall.EINVAL) || errors.Is(err, syscall.ENOENT) {
			return nil, nil // no clsact
		}
		return nil, err
	}
	var out []l2tcFilter
	for _, m := range msgs {
		if m.Header.Type != syscall.RTM_NEWTFILTER || len(m.Data) < 20 {
			continue
		}
		a := parseAttrs(m.Data[20:])
		if strings.TrimRight(string(a[tcaKind]), "\x00") != "bpf" {
			continue
		}
		name := strings.TrimRight(string(parseAttrs(a[tcaOptions])[tcaBPFName]), "\x00")
		h := binary.NativeEndian.Uint32(m.Data[8:])
		if h == 0 {
			continue // the chain itself, not a filter
		}
		out = append(out, l2tcFilter{Handle: h, Info: binary.NativeEndian.Uint32(m.Data[16:]), Name: name})
	}
	return out, nil
}

// l2tcDetach removes the classifiers with the name from a device's ingress.
func l2tcDetach(nl *nlSock, ifindex int, name string) error {
	return l2tcDetachAt(nl, ifindex, tcIngressParent, name)
}

func l2tcDetachAt(nl *nlSock, ifindex int, parent uint32, name string) error {
	fs, err := l2tcFiltersAt(nl, ifindex, parent)
	if err != nil {
		return err
	}
	var errs []error
	for _, f := range fs {
		if f.Name != name {
			continue
		}
		err := nl.request(syscall.RTM_DELTFILTER, 0, tcMsg(ifindex, f.Handle, parent, f.Info))
		if err != nil && !errors.Is(err, syscall.ENOENT) {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// ---------------------------------------------------------------- offloads

// l2EthtoolCall runs one ethtool get or set command (struct ethtool_value) on a device.
func l2EthtoolCall(dev string, cmd, data uint32) (uint32, error) {
	fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_DGRAM, 0)
	if err != nil {
		return 0, err
	}
	defer syscall.Close(fd)
	val := [2]uint32{cmd, data}
	var ifr struct { // struct ifreq with ifr_data
		name [16]byte
		data unsafe.Pointer
		_    [16]byte
	}
	copy(ifr.name[:15], dev)
	ifr.data = unsafe.Pointer(&val)
	_, _, e := syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), 0x8946 /* SIOCETHTOOL */, uintptr(unsafe.Pointer(&ifr)))
	runtime.KeepAlive(&val)
	if e != 0 {
		return 0, e
	}
	return val[1], nil
}

// l2TxOffloadsOff turns off transmit checksum offload (and with it TSO) on a
// pseudowire's veth ends. A frame from a local sender (a veth or tap CE) may
// carry CHECKSUM_PARTIAL or be a GSO packet; without the offloads the kernel
// completes the checksum and segments it in software before the frame reaches
// the encapsulation program, since the core NIC cannot do either under labels.
func l2TxOffloadsOff(dev string) {
	const ethtoolSTxCsum, ethtoolSTSO = 0x17, 0x1f
	if _, err := l2EthtoolCall(dev, ethtoolSTxCsum, 0); err != nil && !errors.Is(err, syscall.EOPNOTSUPP) {
		slog.Warn("l2vpn: cannot turn transmit checksum offload off; locally sent TCP/UDP may arrive with bad checksums", "interface", dev, "err", err)
	}
	_, _ = l2EthtoolCall(dev, ethtoolSTSO, 0)
}

// l2OffloadsOff turns off GRO and LRO on an attachment circuit: the
// encapsulation program drops aggregated packets. A device without them is fine.
func l2OffloadsOff(dev string) {
	const siocEthtool, ethtoolSGRO, ethtoolGFlags, ethtoolSFlags, ethFlagLRO = 0x8946, 0x2c, 0x25, 0x26, 1 << 15
	fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_DGRAM, 0)
	if err != nil {
		return
	}
	defer syscall.Close(fd)
	call := func(cmd, data uint32) (uint32, error) {
		val := [2]uint32{cmd, data}
		var ifr struct { // struct ifreq with ifr_data
			name [16]byte
			data unsafe.Pointer
			_    [16]byte
		}
		copy(ifr.name[:15], dev)
		ifr.data = unsafe.Pointer(&val)
		_, _, e := syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), siocEthtool, uintptr(unsafe.Pointer(&ifr)))
		runtime.KeepAlive(&val)
		if e != 0 {
			return 0, e
		}
		return val[1], nil
	}
	if _, err := call(ethtoolSGRO, 0); err != nil && !errors.Is(err, syscall.EOPNOTSUPP) {
		slog.Warn("l2vpn: cannot turn GRO off; aggregated frames will be dropped", "interface", dev, "err", err)
	}
	if flags, err := call(ethtoolGFlags, 0); err == nil && flags&ethFlagLRO != 0 {
		if _, err := call(ethtoolSFlags, flags&^ethFlagLRO); err != nil {
			slog.Warn("l2vpn: cannot turn LRO off; aggregated frames will be dropped", "interface", dev, "err", err)
		}
	}
}
