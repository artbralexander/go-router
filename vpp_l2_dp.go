package main

// Which Ethernet over MPLS services VPP carries, and the dataplane their engines see
// (l2vpn.go, evpn_mpls.go): splitL2DP gives each plan to VPP (vpp_l2.go) or to the kernel's
// eBPF programs (l2vpn_linux.go), by the plan's VPP field, which comes from vppL2Homes.
//
// VPP needs "mpls forwarding backend vpp" on ports of its own toward the core. A service
// then stays in the kernel only when it uses something VPP cannot do, and only its own
// attachment circuits run in kernel mode for it. The core stays in VPP, which hands the
// labels of such a service to the kernel through the main table's door.

import (
	"fmt"
	"maps"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"
)

// vppL2Homes says for each bridge domain and attachment circuit why the kernel has it; "":
// VPP does. nil without "dataplane vpp" or without a service.
type vppL2Homes struct {
	Core string // why no service can run in VPP
	BD   map[int]string
	AC   map[string]string
}

func (h *vppL2Homes) bd(id int) bool    { why, ok := h.get(id); return ok && why == "" }
func (h *vppL2Homes) ac(n string) bool  { return h != nil && h.has(n) }
func (h *vppL2Homes) has(n string) bool { why, ok := h.AC[n]; return ok && why == "" }
func (h *vppL2Homes) get(id int) (string, bool) {
	if h == nil {
		return "", false
	}
	why, ok := h.BD[id]
	return why, ok
}

const (
	vppNoCWAdd  = "a control word, which VPP can remove but not add"
	vppNoL2TP   = "L2TPv3, which VPP has over IPv6 only"
	vppNoEVSRv6 = "EVPN over SRv6: the kernel has the SIDs"
	vppPeerCWEr = "the PE asks for a control word, which VPP cannot add: with control-word on this instance the kernel forwards it"
)

func (c *Config) vppL2Homes() *vppL2Homes {
	if c.VPP == nil {
		return nil
	}
	l := c.L2VPN
	if l == nil {
		l = &L2VPNConfig{}
	}
	ev, _ := planEVPNMPLS(c)
	if ev == nil && len(l.Xconnects)+len(l.VFIs)+len(l.BridgeDomains) == 0 {
		return nil
	}
	reasons := vppModeReasons(c)
	h := &vppL2Homes{Core: c.vppL2Core(ev != nil && !ev.SRv6, reasons), BD: map[int]string{}, AC: map[string]string{}}
	port := func(n string) string {
		_, ok := c.VPP.port(n)
		_, _, sub := subInterface(n)
		switch {
		case h.Core != "":
			return h.Core
		case sub:
			return "VLAN subinterface " + n
		case !ok:
			return n + " is not a VPP port"
		case reasons[n] != "":
			return n + ": " + reasons[n]
		}
		return ""
	}
	segment := map[uint32]string{} // of an instance or point-to-point service
	if ev != nil {
		for _, s := range planMHMPLS(c).Segs {
			for id := range s.Access {
				segment[id] = fmt.Sprintf("ethernet segment %d (its split horizon needs a second label and the election)", s.ID)
			}
		}
	}
	for _, b := range l.BridgeDomains {
		why := orStr(c.manySides(&b), h.Core)
		if ev != nil {
			for _, x := range ev.EVIs {
				if x.Bridge != b.ID {
					continue
				}
				if ev.SRv6 {
					why = vppNoEVSRv6
				}
				if x.CW {
					why = orStr(why, vppNoCWAdd)
				}
				why = orStr(why, segment[x.ID])
				if x.Routed {
					n := l2BridgeName(b.ID)
					why = orStr(why, reasons[n])
					if gw, _ := c.anycastGateway(*c.ifaceByName(n)); gw {
						why = orStr(why, "the anycast gateway is kept to each PE by a filter of the kernel")
					}
				}
			}
		}
		if i := slices.IndexFunc(l.VFIs, func(v VFIConfig) bool { return v.Name == b.VFI }); b.VFI != "" && i >= 0 {
			v := &l.VFIs[i]
			if slices.ContainsFunc(v.Members, func(m VFIMember) bool { return m.Encap == "l2tpv3" }) {
				why = vppNoL2TP // whatever the MPLS core is
			}
			cw := v.ControlWord == "include"
			for _, m := range v.Members {
				cw = cw || l.class(m.Class).ControlWord == "include"
			}
			if cw {
				why = orStr(why, vppNoCWAdd)
			}
		}
		for _, n := range b.Interfaces {
			why = orStr(why, port(n))
		}
		h.BD[b.ID] = why
		for _, n := range b.Interfaces {
			h.AC[n] = why
		}
	}
	for _, x := range l.Xconnects {
		why := port(x.Interface)
		if x.Encap == "l2tpv3" {
			why = vppNoL2TP
		}
		if l.class(x.Class).ControlWord == "include" {
			why = orStr(why, vppNoCWAdd)
		}
		h.AC[x.Interface] = why
	}
	if ev != nil {
		for _, w := range ev.Wires {
			why := orStr(port(w.AC), segment[w.ID])
			if w.CW {
				why = orStr(why, vppNoCWAdd)
			}
			if ev.SRv6 {
				why = vppNoEVSRv6
			}
			h.AC[w.AC] = why
		}
	}
	return h
}

// vppL2Core says why the core cannot be VPP's: labelled frames must arrive in VPP and
// leave through it, whatever port they take.
func (c *Config) vppL2Core(evpn bool, reasons map[string]string) string {
	var core []string
	if c.MPLS != nil {
		core = slices.Clone(c.MPLS.Interfaces)
	}
	if evpn {
		for _, n := range c.evpnMPLSCore() {
			core = appendUnique(core, n)
		}
	}
	if len(core) == 0 {
		return "no core interface with MPLS"
	}
	for _, n := range core {
		if _, ok := c.VPP.port(n); !ok {
			return "core interface " + n + " is not a VPP port"
		}
		if why := reasons[n]; why != "" {
			return "core interface " + n + ": " + why
		}
		if c.MPLS == nil || c.MPLS.ifBackend(n) != mplsBackendVPP {
			return "core interface " + n + ": mpls forwarding backend is not vpp"
		}
		if ic := c.ifaceByName(n); ic != nil && ic.VRF != "" {
			return "core interface " + n + " is in vrf " + ic.VRF
		}
	}
	vnis := []uint32{}
	if c.EVPN != nil {
		for _, v := range c.EVPN.VNIs {
			vnis = append(vnis, v.VNI)
		}
	}
	for _, v := range c.VRFs {
		vnis = append(vnis, v.VNI)
	}
	for _, v := range vnis {
		if v >= vppL2BDBase {
			return fmt.Sprintf("vni %d has the number of a bridge domain that VPP would use", v)
		}
	}
	return ""
}

// vppL2Modes puts the attachment circuits of the services that the kernel has, and the
// core where VPP cannot have it, in kernel mode.
func vppL2Modes(c *Config, set func(name, why string)) {
	h := c.vppL2Homes()
	if h == nil {
		return
	}
	for _, n := range slices.Sorted(maps.Keys(h.AC)) {
		if why := h.AC[n]; why != "" {
			if parent, _, sub := subInterface(n); sub {
				n = parent
			}
			set(n, "L2VPN attachment circuit ("+why+")")
		}
	}
	if h.Core == "" {
		return
	}
	if l := c.L2VPN; l != nil && l.usesMPLS() && c.MPLS != nil {
		for _, n := range c.MPLS.Interfaces {
			set(n, "L2VPN pseudowire core (decapsulation in the kernel: "+h.Core+")")
		}
	}
	if c.BGP != nil && len(c.evpnMPLSPorts()) > 0 {
		for _, n := range c.evpnMPLSCore() {
			set(n, "EVPN over MPLS core (decapsulation in the kernel: "+h.Core+")")
		}
	}
}

// vppL2Access maps the attachment circuits VPP has to their bridge domains.
func vppL2Access(c *Config) map[string]uint32 {
	out := map[string]uint32{}
	h := c.vppL2Homes()
	if h == nil {
		return out
	}
	for i, p := range c.VPP.Ports {
		if h.ac(p.Name) {
			out[p.Name] = vppL2WireBase + uint32(i)
		}
	}
	if c.L2VPN != nil {
		for _, b := range c.L2VPN.BridgeDomains {
			for _, n := range b.Interfaces {
				if h.bd(b.ID) {
					out[n] = vppL2BDBase + uint32(b.ID)
				}
			}
		}
	}
	return out
}

// vppL2Mirrors are the interfaces of bridge domains in VPP: mirrors of their BVIs.
func vppL2Mirrors(c *Config) (out []string) {
	h := c.vppL2Homes()
	if p, _ := planEVPNMPLS(c); p != nil && h != nil {
		for _, x := range p.EVIs {
			if x.Routed && h.bd(x.Bridge) {
				out = append(out, l2BridgeName(x.Bridge))
			}
		}
	}
	return out
}

// runPlanEVPNMPLS is planEVPNMPLS with where each service runs.
func runPlanEVPNMPLS(c *Config) *evMPLSPlan {
	p, _ := planEVPNMPLS(c)
	if h := c.vppL2Homes(); p != nil && h != nil {
		for i := range p.EVIs {
			p.EVIs[i].VPP = h.bd(p.EVIs[i].Bridge)
		}
		for i := range p.Wires {
			p.Wires[i].VPP = h.ac(p.Wires[i].AC)
		}
	}
	return p
}

// ---------------------------------------------------------------- the dataplane

type splitL2DP struct {
	k   l2Dataplane // the kernel's
	kev evOps       // the same, nil if it cannot do EVPN
	d   *vppDP
	mac func() [6]byte // of the BVIs

	mu      sync.Mutex
	pws     map[string]l2PWPlan
	bridges map[int]l2BridgePlan
	xcs     map[string]string // attachment circuit -> device
	core    []string
	coreVPP bool            // some core interface is VPP's
	hand    map[uint32]bool // labels VPP hands to the kernel
	mvpn    map[uint32]bool // those of multicast VPNs, which are always the kernel's (vpp_mvpn.go)
}

func newSplitL2DP(k l2Dataplane, d *vppDP, mac func() [6]byte) *splitL2DP {
	s := &splitL2DP{k: k, d: d, mac: mac, pws: map[string]l2PWPlan{}, bridges: map[int]l2BridgePlan{}, xcs: map[string]string{},
		hand: map[uint32]bool{}}
	s.kev, _ = k.(evOps)
	d.mu.Lock()
	d.l2.moved = s.recore
	d.mu.Unlock()
	return s
}

// SetCore: VPP takes the labelled packets of its ports, the kernel those of the others and
// what VPP hands it.
func (s *splitL2DP) SetCore(ifaces []string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.core = slices.Clone(ifaces)
	return s.setCore()
}

// recore follows the ports' modes and the door.
func (s *splitL2DP) recore() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.core) > 0 {
		_ = s.setCore() // the engines set it again and report the error
	}
}

func (s *splitL2DP) setCore() error {
	in, door := s.d.l2Core(s.core)
	s.coreVPP = len(in) > 0
	s.d.l2SetCore(in)
	s.handOver()
	kernel := slices.DeleteFunc(slices.Clone(s.core), func(n string) bool { return slices.Contains(in, n) })
	if len(s.hand) > 0 && door != "" {
		kernel = appendUnique(kernel, door)
	}
	return s.k.SetCore(kernel)
}

// handOver has VPP pass the labels of the kernel's services on.
func (s *splitL2DP) handOver() (changed bool) {
	want := map[uint32]bool{}
	if s.coreVPP {
		for _, p := range s.pws {
			if !p.VPP && p.RxLabel != 0 {
				want[p.RxLabel] = true
			}
		}
		for l := range s.mvpn {
			want[l] = true
		}
	}
	for l := range s.hand {
		if !want[l] {
			delete(s.hand, l)
			changed = true
			if !s.labelInVPP(l) {
				s.d.l2SetLabel(l, nil)
			}
		}
	}
	for l := range want {
		if !s.hand[l] {
			s.hand[l] = true
			changed = true
			s.d.l2SetLabel(l, &vppL2Label{Kernel: true})
		}
	}
	return changed
}

func (s *splitL2DP) labelInVPP(l uint32) bool {
	for _, p := range s.pws {
		if p.VPP && p.RxLabel == l {
			return true
		}
	}
	return false
}

// handed brings the hand-over in line after a change of the kernel's devices.
func (s *splitL2DP) handed() {
	had := len(s.hand) > 0
	if s.handOver() && had != (len(s.hand) > 0) {
		_ = s.setCore()
	}
}

func (s *splitL2DP) SetPW(p l2PWPlan) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	old, had := s.pws[p.Name]
	moved := had && old.VPP != p.VPP
	if moved {
		for ac, pw := range s.xcs {
			if pw == p.Name {
				s.disconnect(ac, old.VPP)
			}
		}
		s.del(old)
	}
	s.pws[p.Name] = p
	if !p.VPP {
		err := s.k.SetPW(p)
		s.handed()
		if err == nil && moved {
			err = s.reconnect(p.Name)
		}
		return err
	}
	s.handed()
	if had && !moved && old.RxLabel != p.RxLabel && old.RxLabel != 0 && !s.hand[old.RxLabel] {
		s.d.l2SetLabel(old.RxLabel, nil)
	}
	if p.Up && p.Tx.CW {
		return fmt.Errorf("vpp: %s", vppPeerCWEr)
	}
	port := vppL2Port{SHG: vppL2SHG, Up: p.Up}
	switch {
	case p.EV == evMain || p.EV == evFlood:
		port.Up = false // only receives
	case p.EV == evWirePort:
		port.NHs = slices.Clone(p.NHs)
	case p.Up:
		port.Path = &vppPathWant{Port: s.d.portName(int(p.Tx.OutIf)), NextHop: p.Tx.NextHop, Labels: slices.Clone(p.Tx.Labels)}
	}
	if p.Bridge != 0 {
		port.BD, port.Learn = vppL2BDBase+uint32(p.Bridge), p.EV == evNone
	} else {
		port.SHG = 0
		for ac, pw := range s.xcs {
			if pw == p.Name {
				port.BD = s.d.l2Wire(ac)
			}
		}
	}
	err := s.d.l2SetPort(p.Name, &port)
	if p.RxLabel != 0 {
		s.d.l2SetLabel(p.RxLabel, &vppL2Label{Port: p.Name, CW: p.Rx.CW})
	}
	if moved {
		if e := s.reconnect(p.Name); err == nil {
			err = e
		}
	}
	return err
}

// del removes a device from where it is.
func (s *splitL2DP) del(p l2PWPlan) error {
	delete(s.pws, p.Name)
	if !p.VPP {
		err := s.k.DelPW(p.Name)
		s.handed()
		return err
	}
	if p.RxLabel != 0 && !s.hand[p.RxLabel] {
		s.d.l2SetLabel(p.RxLabel, nil)
	}
	if p.EV == evMain { // the engine may remove what was behind it later, or not at all
		s.d.l2DelMACs(vppL2BDBase + uint32(p.Bridge))
	}
	return s.d.l2SetPort(p.Name, nil)
}

func (s *splitL2DP) DelPW(name string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if p, ok := s.pws[name]; ok {
		return s.del(p)
	}
	return s.k.DelPW(name)
}

func (s *splitL2DP) SetBridge(b l2BridgePlan) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if old, had := s.bridges[b.ID]; had && old.VPP != b.VPP {
		if err := s.delBridge(old); err != nil {
			return err
		}
	}
	s.bridges[b.ID] = b
	if !b.VPP {
		if b.Routed { // the hosts keep the router's address when the instance moves
			b.MAC = s.mac()
		}
		return s.k.SetBridge(b)
	}
	bd := vppBD{MPLS: true, Aging: uint8(min(max((b.Aging+59)/60, 1), 255))}
	if b.Routed {
		bd.Mirror, bd.MAC = l2BridgeName(b.ID), s.mac()
	}
	return s.d.setBD(vppL2BDBase+uint32(b.ID), &bd)
}

func (s *splitL2DP) delBridge(b l2BridgePlan) error {
	delete(s.bridges, b.ID)
	if b.VPP {
		return s.d.setBD(vppL2BDBase+uint32(b.ID), nil)
	}
	return s.k.DelBridge(b.ID)
}

func (s *splitL2DP) DelBridge(id int) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if b, ok := s.bridges[id]; ok {
		return s.delBridge(b)
	}
	return s.k.DelBridge(id)
}

func (s *splitL2DP) SetXconnect(ac, pw string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if old := s.xcs[ac]; old != "" && old != pw {
		s.disconnect(ac, s.pws[old].VPP)
	}
	s.xcs[ac] = pw
	return s.connect(ac, pw)
}

func (s *splitL2DP) connect(ac, pw string) error {
	if !s.pws[pw].VPP {
		return s.k.SetXconnect(ac, pw)
	}
	bd := s.d.l2Wire(ac)
	if bd == 0 {
		return fmt.Errorf("vpp: %s is not a port of VPP", ac)
	}
	s.d.l2Join(pw, bd)
	return s.d.setBD(bd, &vppBD{MPLS: true, NoLearn: true})
}

func (s *splitL2DP) reconnect(pw string) error {
	for ac, x := range s.xcs {
		if x == pw {
			return s.connect(ac, pw)
		}
	}
	return nil
}

func (s *splitL2DP) disconnect(ac string, vpp bool) error {
	if !vpp {
		return s.k.DelXconnect(ac)
	}
	s.d.l2Join(s.xcs[ac], 0)
	if bd := s.d.l2Wire(ac); bd != 0 {
		return s.d.setBD(bd, nil)
	}
	return nil
}

func (s *splitL2DP) DelXconnect(ac string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	pw, ok := s.xcs[ac]
	if !ok {
		return s.k.DelXconnect(ac)
	}
	err := s.disconnect(ac, s.pws[pw].VPP)
	delete(s.xcs, ac)
	return err
}

func (s *splitL2DP) Counters(pw string) (l2PWCounters, bool) {
	s.mu.Lock()
	p, ok := s.pws[pw]
	s.mu.Unlock()
	if !ok || !p.VPP {
		return s.k.Counters(pw)
	}
	c := s.d.l2Count(pw)
	if p.EV == evMain || p.EV == evFlood {
		c.TxDropped = 0 // it is down: what its domain floods to it is not lost
	}
	return c, true
}

func (s *splitL2DP) bridgeInVPP(id int) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.bridges[id].VPP
}

func (s *splitL2DP) FlushMACs(bridge int, keep string, macs []net.HardwareAddr) error {
	if !s.bridgeInVPP(bridge) {
		return s.k.FlushMACs(bridge, keep, macs)
	}
	keep = strings.TrimSuffix(keep, "i") // the bridge port of a device is its inner end
	return s.d.l2Forget(vppL2BDBase+uint32(bridge), func(mac [6]byte, port string) bool {
		if len(macs) == 0 {
			return port != keep
		}
		return slices.ContainsFunc(macs, func(m net.HardwareAddr) bool { return slices.Equal(m, mac[:]) })
	})
}

func (s *splitL2DP) MACs(bridge int) ([]L2VPNMAC, error) {
	if !s.bridgeInVPP(bridge) {
		return s.k.MACs(bridge)
	}
	ports, tunnels, err := s.d.l2Learned(vppL2BDBase + uint32(bridge))
	if err != nil {
		return nil, err
	}
	var out []L2VPNMAC
	for m, n := range ports {
		out = append(out, L2VPNMAC{MAC: net.HardwareAddr(m[:]).String(), Port: n})
	}
	for m, n := range tunnels {
		out = append(out, L2VPNMAC{MAC: net.HardwareAddr(m[:]).String(), Port: n + "i"})
	}
	slices.SortFunc(out, func(a, b L2VPNMAC) int { return strings.Compare(a.MAC, b.MAC) })
	return out, nil
}

func (s *splitL2DP) ACIndex(name string) int { return s.k.ACIndex(name) }

func (s *splitL2DP) ACUp(name string) bool { return s.k.ACUp(name) } // a VPP port's mirror

func (s *splitL2DP) Close() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.d.mu.Lock()
	s.d.l2.moved = nil
	s.d.mu.Unlock()
	for ac, pw := range s.xcs {
		if s.pws[pw].VPP {
			_ = s.disconnect(ac, true)
		}
	}
	for _, p := range s.pws {
		if p.VPP {
			_ = s.del(p)
		}
	}
	for _, b := range s.bridges {
		if b.VPP {
			_ = s.delBridge(b)
		}
	}
	for l := range s.hand {
		s.d.l2SetLabel(l, nil)
	}
	s.core = nil // a recore that is waiting has nothing to do any more
	s.d.l2SetCore(nil)
	s.k.Close()
}

// ---------------------------------------------------------------- EVPN

// openEVPN asks at run time whether the dataplane can do it, so the compiler has to be told.
var _ evOps = (*splitL2DP)(nil)

var errNoEVOps = fmt.Errorf("this dataplane cannot run EVPN over MPLS")

// The next hops are both dataplanes': instances of either can use them.

func (s *splitL2DP) SetNexthop(id uint32, v *pwTxValue) error {
	var p *vppPathWant
	if v != nil && !v.CW {
		p = &vppPathWant{Port: s.d.portName(int(v.OutIf)), NextHop: v.NextHop, Labels: slices.Clone(v.Labels)}
	}
	s.d.l2SetNH(id, p)
	if s.kev == nil {
		return errNoEVOps
	}
	return s.kev.SetNexthop(id, v)
}

func (s *splitL2DP) SetNHGroup(id uint32, members []uint32) error {
	s.d.l2SetGroup(id, members)
	if s.kev == nil {
		return errNoEVOps
	}
	return s.kev.SetNHGroup(id, members)
}

// NexthopCounters are the kernel's: VPP has none for what it sends.
func (s *splitL2DP) NexthopCounters(id uint32) l2PWCounters {
	if s.kev == nil {
		return l2PWCounters{}
	}
	return s.kev.NexthopCounters(id)
}

// domain is the VPP bridge domain of an instance; not ok: the kernel has it.
func (s *splitL2DP) domain(evi uint32) (uint32, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	p, ok := s.pws[evMainName(evi)]
	return vppL2BDBase + uint32(p.Bridge), ok && p.VPP
}

func (s *splitL2DP) SetMAC(evi uint32, mac []byte, id uint32) error {
	if bd, ok := s.domain(evi); ok {
		s.d.l2SetMAC(bd, mac, id)
		return nil
	}
	if s.kev == nil {
		return errNoEVOps
	}
	return s.kev.SetMAC(evi, mac, id)
}

func (s *splitL2DP) DelMAC(evi uint32, mac []byte) error {
	if bd, ok := s.domain(evi); ok {
		s.d.l2DelMAC(bd, mac)
		return nil
	}
	if s.kev == nil {
		return errNoEVOps
	}
	return s.kev.DelMAC(evi, mac)
}

func (s *splitL2DP) SetSegments(ports []evESPort) error {
	if s.kev == nil {
		return errNoEVOps
	}
	return s.kev.SetSegments(ports)
}

// SetLease: the segments' ports are the kernel's.
func (s *splitL2DP) SetLease(until time.Time) error {
	if s.kev == nil {
		return errNoEVOps
	}
	return s.kev.SetLease(until)
}

func (s *splitL2DP) SplitDrops(port string) uint64 {
	if s.kev == nil {
		return 0
	}
	return s.kev.SplitDrops(port)
}

func (s *splitL2DP) SetGateway(evi uint32, mac net.HardwareAddr, addrs []netip.Addr) error {
	if s.kev == nil {
		return errNoEVOps
	}
	return s.kev.SetGateway(evi, mac, addrs)
}

// ---------------------------------------------------------------- the engine's view

// vppEVI is the part of the engine's dataplane that differs for an instance in VPP.
type vppEVI struct{ d *vppDP }

func (x vppEVI) domain(v *evpnVNI) uint32 { return vppL2BDBase + uint32(v.mpls.plan.Bridge) }

func (x vppEVI) localFDB(v *evpnVNI) ([]localMAC, error) {
	ports, _, err := x.d.l2Learned(x.domain(v))
	if err == errVPPDown {
		// it starts again, and what it has learned is gone: keep what is known
		var out []localMAC
		for m, l := range v.local {
			if hw, err := net.ParseMAC(m); err == nil {
				out = append(out, localMAC{MAC: hw, Port: l.port})
			}
		}
		return out, nil
	}
	var out []localMAC
	for m, n := range ports {
		out = append(out, localMAC{MAC: net.HardwareAddr(slices.Clone(m[:])), Port: n})
	}
	return out, err
}

const vppHostPoll = time.Second

// listen reports the hosts VPP has heard on the instance's interface since the last look.
func (x vppEVI) listen(v *evpnVNI, heard func(arpHeard)) func() {
	bd, done, over := x.domain(v), make(chan struct{}), make(chan struct{})
	go func() {
		defer close(over)
		t := time.NewTicker(vppHostPoll)
		defer t.Stop()
		for {
			ns, _ := x.d.l2Neighbors(bd)
			for _, h := range vppHeard(ns) {
				heard(h)
			}
			select {
			case <-done:
				return
			case <-t.C:
			}
		}
	}()
	return func() { close(done); <-over }
}

// vppHeard picks the neighbours that spoke since the last poll.
func vppHeard(ns []vppNeigh) (out []arpHeard) {
	for _, n := range ns {
		if !n.Static && n.Age < 2*vppHostPoll.Seconds() && n.MAC != [6]byte{} {
			out = append(out, arpHeard{IP: n.IP, MAC: net.HardwareAddr(slices.Clone(n.MAC[:]))})
		}
	}
	return out
}

func (s *splitL2DP) KeepNeighbors(l []evNear) {
	if s.kev != nil {
		s.kev.KeepNeighbors(l)
	}
}
