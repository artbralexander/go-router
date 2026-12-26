package main

import (
	"fmt"
	"net"
	"regexp"
	"slices"
	"sort"
	"sync"
)

// The L2VPN dataplane: what the manager (l2vpn.go) asks of the kernel. The Linux
// implementation is in l2vpn_linux.go; fakeL2DP records the calls for tests.
//
// Devices, all with the alias "bgprouter:l2vpn" so that stale ones can be found
// and removed after a crash:
//
//	l2bd<ID>        the Linux bridge of bridge-domain ID
//	<pw>o / <pw>i   a pseudowire's veth pair (pw is l2pw<N>): the outer end
//	                carries the encapsulation program on tc ingress and is the
//	                target of the decapsulation redirect; the inner end is a
//	                bridge port (isolated: split horizon) or cross-connected to
//	                an attachment circuit.
//	<pw>t           an L2TPv3 pseudowire's kernel session, cross-connected to the
//	                outer end, which then carries no encapsulation program.
type l2Dataplane interface {
	// SetCore attaches the decapsulation program to the interfaces that accept
	// labelled packets ("mpls ip"), and detaches it from the others.
	SetCore(ifaces []string) error
	// SetPW creates or updates a pseudowire's devices and map entries.
	SetPW(p l2PWPlan) error
	DelPW(name string) error
	// SetBridge creates or updates a bridge domain with its attachment circuits
	// (pseudowires join it through SetPW).
	SetBridge(b l2BridgePlan) error
	DelBridge(id int) error
	// SetXconnect patches an attachment circuit to a pseudowire's inner end.
	SetXconnect(ac, pw string) error
	DelXconnect(ac string) error
	// Counters returns a pseudowire's counters.
	Counters(pw string) (l2PWCounters, bool)
	// FlushMACs removes learned MAC addresses from a bridge domain: all of them
	// (macs empty) or the listed ones, except those learned on the port keep.
	FlushMACs(bridge int, keep string, macs []net.HardwareAddr) error
	// MACs lists a bridge domain's learned MAC addresses.
	MACs(bridge int) ([]L2VPNMAC, error)
	// ACUp reports whether an attachment circuit's link is up.
	ACUp(ifname string) bool
	// ACIndex is an attachment circuit's interface index, 0 when there is no such device.
	ACIndex(ifname string) int
	// Close removes every device and program the dataplane created.
	Close()
}

// l2PWPlan is one pseudowire's forwarding state.
type l2PWPlan struct {
	VPP  bool   // VPP carries it (vpp_l2_dp.go)
	Name string // l2pw<N>, or the pw-ether interface when Local
	// Local: the pseudowire ends in the router. Name is a pw-ether interface, the
	// inner end of a pair made by the pw-ether unit; Name+"o" is the outer end.
	// Only the outer end's state is set (down: no carrier on the interface).
	Local  bool
	Bridge int // bridge-domain ID, 0 for a cross-connect
	MTU    int
	// Rx: our label and how to decapsulate; RxLabel 0 means none.
	RxLabel uint32
	Rx      pwRxValue
	// Tx: the encapsulation; Up false removes it so frames are dropped.
	Up bool
	Tx pwTxValue
	// L2TP: an L2TPv3 pseudowire (l2tp_linux.go); the label fields are not used.
	L2TP *l2tpDPPlan
	// A device of an EVPN instance (evpn_mpls.go): what it is for, the segment's label
	// under RxLabel, and the encapsulation of frames from each local segment
	EV    evPort
	EVI   uint32
	RxESI uint32
	ESITx map[uint32]pwTxValue
	NHs   []uint32 // evWirePort: the next hops flows are spread over
}

type l2BridgePlan struct {
	VPP        bool // VPP has it
	Routed     bool // the router has an interface on it (evpn_mpls_l3.go)
	ID         int
	Interfaces []string
	Aging      int     // seconds
	MAC        [6]byte // of the interface, unless it has one; zero: any
}

// l2PWCounters are a pseudowire's packet counters, from the eBPF maps.
type l2PWCounters struct {
	TxPackets, TxBytes, TxNoNeigh, TxDropped uint64
	RxPackets, RxBytes, RxDropped            uint64
	// NoTx: VPP forwards it, which does not count what it sends into a pseudowire
	NoTx bool `json:"tx_not_counted,omitempty"`
}

// sent is a counter of what was sent, as text.
func (c *l2PWCounters) sent(n uint64) string {
	if c.NoTx {
		return "(not counted by VPP)"
	}
	return fmt.Sprint(n)
}

// L2VPNMAC is a learned MAC address of a bridge domain.
type L2VPNMAC struct {
	MAC   string `json:"mac"`
	Port  string `json:"port"` // attachment circuit or pseudowire (shown by its peer)
	VLAN  int    `json:"vlan,omitempty"`
	Local bool   `json:"local,omitempty"`
	Age   int    `json:"age,omitempty"` // seconds since last seen
}

func l2BridgeName(id int) string { return fmt.Sprintf("l2bd%d", id) }

// l2vpnDeviceRE matches the internal devices of L2VPN: the two ends of a
// pseudowire's veth pair, those of a VRF's multicast VPN, a bridge domain's bridge, and the hidden outer end of a
// pw-ether interface.
var l2vpnDeviceRE = regexp.MustCompile(`^(l2pw[0-9]+[iot]|l2e[vbtsw][0-9]+[io]|mv[0-9]+[io]|l2bd[0-9]+|pw-ether[0-9]+o)$`)

// isL2VPNDevice reports whether name is one of the L2VPN dataplane's own devices.
// They are internal, like a VRF's devices: never listed as interfaces, so never
// written into the configuration.
func isL2VPNDevice(name string) bool { return l2vpnDeviceRE.MatchString(name) }

// hiddenL2VPN leaves out the bridge of a bridge domain that the router has an interface on.
func (c *Config) hiddenL2VPN(name string) bool {
	return isL2VPNDevice(name) && c.ifaceByName(name) == nil
}

// fakeL2DP is an in-memory dataplane for tests.
type fakeL2DP struct {
	mu       sync.Mutex
	core     []string
	pws      map[string]l2PWPlan
	bridges  map[int]l2BridgePlan
	xc       map[string]string
	macs     map[int][]L2VPNMAC
	flushes  []string
	down     map[string]bool
	index    map[string]int
	failPW   error
	counters map[string]l2PWCounters
}

func newFakeL2DP() *fakeL2DP {
	return &fakeL2DP{pws: map[string]l2PWPlan{}, bridges: map[int]l2BridgePlan{}, xc: map[string]string{},
		macs: map[int][]L2VPNMAC{}, down: map[string]bool{}, counters: map[string]l2PWCounters{}}
}

func (f *fakeL2DP) SetCore(ifaces []string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.core = slices.Clone(ifaces)
	return nil
}

func (f *fakeL2DP) SetPW(p l2PWPlan) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.failPW != nil {
		return f.failPW
	}
	f.pws[p.Name] = p
	return nil
}

func (f *fakeL2DP) DelPW(name string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.pws, name)
	return nil
}

func (f *fakeL2DP) SetBridge(b l2BridgePlan) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.bridges[b.ID] = b
	return nil
}

func (f *fakeL2DP) DelBridge(id int) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.bridges, id)
	return nil
}

func (f *fakeL2DP) SetXconnect(ac, pw string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.xc[ac] = pw
	return nil
}

func (f *fakeL2DP) DelXconnect(ac string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.xc, ac)
	return nil
}

func (f *fakeL2DP) Counters(pw string) (l2PWCounters, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	c, ok := f.counters[pw]
	if _, exists := f.pws[pw]; exists {
		ok = true
	}
	return c, ok
}

func (f *fakeL2DP) FlushMACs(bridge int, keep string, macs []net.HardwareAddr) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	var s []string
	for _, m := range macs {
		s = append(s, m.String())
	}
	sort.Strings(s)
	f.flushes = append(f.flushes, fmt.Sprintf("bd%d keep=%s %v", bridge, keep, s))
	return nil
}

func (f *fakeL2DP) MACs(bridge int) ([]L2VPNMAC, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.macs[bridge]), nil
}

func (f *fakeL2DP) ACIndex(ifname string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.index[ifname]
}

func (f *fakeL2DP) ACUp(ifname string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return !f.down[ifname]
}

func (f *fakeL2DP) Close() {
	f.mu.Lock()
	defer f.mu.Unlock()
	clear(f.pws)
	clear(f.bridges)
	clear(f.xc)
	f.core = nil
}
