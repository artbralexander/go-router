package main

// EVPN in VPP ("dataplane vpp" with "evpn"): VPP encapsulates and
// decapsulates the VXLAN traffic of every VNI itself. The control plane is
// unchanged (evpn.go for L2 VNIs, vrf.go for L3 VNIs); what it would program
// into the kernel's bridges and VXLAN devices goes to VPP instead:
//
//   - each VNI is a bridge domain (bd_id = VNI);
//   - each remote VTEP of a VNI is a layer 2 VXLAN tunnel from the local VTEP,
//     a member of the domain in split-horizon group 1 that learns no MACs;
//   - an L2 VNI's access ports are members too, and VPP learns their MACs;
//     EVPN reads them from VPP's L2 FIB and advertises them (type 2); remote
//     MACs (type 2) are static L2 FIB entries pointing at their VTEP's tunnel,
//     and the domain floods to every tunnel of a VTEP that sent an IMET route
//     (type 3, ingress replication);
//   - an L2 VNI's domain has a BVI with a Linux mirror named after the VNI's
//     bridge, so that the router is present on the segment as before;
//   - an L3 VNI's domain has a BVI with the router MAC in the VRF's table.
//     A type-5 route is a route in that table via the remote VTEP on the BVI;
//     a static neighbour (the VTEP, and for IPv6 routes its IPv4-mapped form)
//     gives VPP the remote router MAC as the inner destination, and a static
//     L2 FIB entry sends that MAC into the VTEP's tunnel. Frames to the
//     router MAC that arrive through a tunnel reach the BVI and are routed in
//     the VRF's table.
//
// VPP's own L3 VXLAN mode (is_l3) is not used: it sends IP packets without the
// inner Ethernet header that RFC 9135 symmetric IRB, FRR and Linux expect.
//
// VPP takes UDP port 4789 for all of its addresses as soon as it has a VXLAN
// tunnel, so EVPN runs in VPP entirely or not at all: vppEVPN decides, and
// names the reason when it stays in the kernel. Objects are created in stages
// like tunnels (vpp_tunnel.go), because members need the interfaces VPP
// returns. After a VPP restart everything is created again from the wanted
// state, which survives it. See docs/vpp.md#evpn.

import (
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net"
	"net/netip"
	"slices"
	"time"
)

// vppBD is a VNI's bridge domain as VPP should have it.
type vppBD struct {
	L3     bool
	Src    netip.Addr // the local VTEP
	Table  uint32     // L3: the VRF's table, where the BVI routes
	MAC    [6]byte    // the BVI's MAC: the router MAC for an L3 VNI
	Mirror string     // L2: the Linux name of the BVI's mirror (the VNI's bridge)
	// A domain of vpp_l2.go (L2VPN and EVPN over MPLS): no VXLAN, a BVI only with a
	// Mirror, no learning for a point-to-point service, and MACs kept for Aging minutes.
	MPLS    bool
	NoLearn bool
	Aging   uint8
}

func (b *vppBD) bvi() bool { return !b.MPLS || b.Mirror != "" }

func (b *vppBD) msg(id uint16, c, ctx uint32, add bool, bd uint32) []byte {
	if !b.MPLS {
		return vppBDMsg(id, c, ctx, add, bd, !b.L3)
	}
	return vppBDFlagsMsg(id, c, ctx, add, bd, true, !b.NoLearn, b.Aging, "bgprouter-mpls")
}

// vppBDWant is a bridge domain and what the control plane put into it.
type vppBDWant struct {
	cfg    vppBD
	floods map[netip.Addr]bool    // L2: VTEPs that sent an IMET route
	macs   map[[6]byte]netip.Addr // remote MACs (L2) or router MACs (L3) -> VTEP
	nbrs   map[netip.Addr][6]byte // L3: VTEP -> its router MAC; MPLS: hosts behind other PEs
	// L2: MACs configured on access ports (evpn_mobility.go)
	statics map[[6]byte]string
}

// tunnels: every VTEP the domain needs a tunnel to.
func (w *vppBDWant) tunnels() map[netip.Addr]bool {
	out := maps.Clone(w.floods)
	for _, v := range w.macs {
		out[v] = true
	}
	if !w.cfg.MPLS {
		for v := range w.nbrs {
			out[v] = true
		}
	}
	return out
}

// vppBDState is a bridge domain VPP has.
type vppBDState struct {
	cfg     vppBD // as created
	created bool
	bvi     uint32
	hasBVI  bool
	ready   bool // the BVI is in its table and the domain (L3), or mirrored (L2)
	host    uint32
	tuns    map[netip.Addr]uint32
	joined  map[netip.Addr]bool
	macs    map[[6]byte]netip.Addr // static entries written
	nbrs    map[netip.Addr][6]byte // neighbours written
	statics map[[6]byte]uint32     // static MACs of access ports written -> interface
}

func newVPPBDState(cfg vppBD) *vppBDState {
	return &vppBDState{cfg: cfg, tuns: map[netip.Addr]uint32{}, joined: map[netip.Addr]bool{},
		macs: map[[6]byte]netip.Addr{}, nbrs: map[netip.Addr][6]byte{}, statics: map[[6]byte]uint32{}}
}

// ---------------------------------------------------------------- config

// vppEVPN says whether EVPN runs in VPP and, if not, why it stays in the
// kernel. Both need "dataplane vpp" and "evpn".
func vppEVPN(c *Config) (bool, string) {
	if c.VPP == nil || !c.vxlanEVPN() {
		return false, ""
	}
	vtep, err := netip.ParseAddr(c.EVPN.VTEP)
	if err != nil {
		return false, "no VTEP address"
	}
	if c.hasSegments() {
		return false, "Ethernet segments (EVPN multihoming) need the kernel's bridge and bonding"
	}
	if c.hasIRB() {
		return false, "anycast gateways, ARP learning and suppression, and host routes need the kernel's bridge and neighbour table"
	}
	if slices.ContainsFunc(planGateways(c), func(p gwPlan) bool { return p.Far != 0 }) {
		return false, "a VNI that is joined to another VXLAN fabric (EVPN multi-site) needs the kernel's bridge, whose port closes when this daemon ends"
	}
	if len(planGateways(c)) > 0 {
		return false, "a VNI in a bridge domain (EVPN multi-site) needs the kernel's bridge"
	}
	if c.hasEVPNMcast() {
		return false, "selective multicast (multicast advertise enable) needs the kernel's IGMP and MLD snooping: VPP's bridge domains have none"
	}
	base := vppBaseModes(c)
	if !slices.ContainsFunc(vppPortAddrsIn(c, "", base), func(p netip.Prefix) bool { return p.Addr() == vtep }) {
		return false, "VTEP " + vtep.String() + " is not an address of a VPP-forwarded port"
	}
	for _, vn := range c.EVPN.VNIs {
		for _, p := range vn.Ports {
			if _, ok := c.VPP.port(p.Name); !ok {
				return false, fmt.Sprintf("VNI %d access port %s is not a VPP port", vn.VNI, p.Name)
			}
			if why := base[p.Name]; why != "" {
				return false, fmt.Sprintf("VNI %d access port %s: %s", vn.VNI, p.Name, why)
			}
		}
	}
	return true, ""
}

// vppEVPNAccess maps each EVPN access port to its VNI.
func vppEVPNAccess(c *Config) map[string]uint32 {
	out := map[string]uint32{}
	if c.EVPN != nil {
		for _, vn := range c.EVPN.VNIs {
			for _, p := range vn.Ports {
				out[p.Name] = vn.VNI
			}
		}
	}
	return out
}

// vppEVPNBridges lists the Linux names of the L2 VNIs' BVI mirrors (the
// names their kernel bridges would have).
func vppEVPNBridges(c *Config) []string {
	var out []string
	if c.EVPN != nil {
		for _, vn := range c.EVPN.VNIs {
			out = append(out, evpnBridgeName(vn))
		}
	}
	return out
}

func evpnBridgeName(vn EVPNVNIConf) string {
	if vn.Bridge != "" {
		return vn.Bridge
	}
	return fmt.Sprintf("br%d", vn.VNI)
}

// vppL2BVIMAC is the MAC of an L2 VNI's BVI: the router MAC with another
// second byte, the same in every VNI (each is its own segment).
func vppL2BVIMAC(routerID netip.Addr) [6]byte {
	var m [6]byte
	copy(m[:], routerMAC(routerID))
	m[1] = 0x01
	return m
}

// ---------------------------------------------------------------- wanted state

// setEVPN turns EVPN in VPP on or off (set when VPP starts: the vxlan plugin
// comes with it).
func (d *vppDP) setEVPN(on bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.evpn == on {
		return
	}
	d.evpn = on
	d.ifDirty = true
	d.relayout()
	d.gen++
	d.poke()
}

// setBD creates, changes or (cfg nil) removes a VNI's bridge domain, keeping
// what the control plane put into it, and waits until VPP has it (and an L2
// BVI's mirror exists). With VPP not connected it returns at once.
func (d *vppDP) setBD(vni uint32, cfg *vppBD) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	w := d.bds[vni]
	switch {
	case cfg == nil && w == nil:
		return nil
	case cfg == nil:
		delete(d.bds, vni)
	case w == nil:
		d.bds[vni] = &vppBDWant{cfg: *cfg, floods: map[netip.Addr]bool{}, macs: map[[6]byte]netip.Addr{}, nbrs: map[netip.Addr][6]byte{},
			statics: map[[6]byte]string{}}
	default:
		w.cfg = *cfg
	}
	delete(d.bdErr, vni)
	d.ifDirty = true
	d.relayout()
	d.gen++
	d.poke()
	if !d.evpn && (cfg == nil || !cfg.MPLS) && vni < vppL2BDBase {
		return nil
	}
	deadline := time.AfterFunc(vppCallTimeout, func() { d.mu.Lock(); d.cond.Broadcast(); d.mu.Unlock() })
	defer deadline.Stop()
	start := time.Now()
	for d.api != nil && d.bdPending(vni) && time.Since(start) < vppCallTimeout {
		d.cond.Wait()
	}
	if e := d.bdErr[vni]; e != "" {
		return fmt.Errorf("vpp vni %d: %s", vni, e)
	}
	return nil
}

// bdPending: the domain is not yet (or still) in VPP as wanted. Caller holds mu.
func (d *vppDP) bdPending(vni uint32) bool {
	if d.bdErr[vni] != "" {
		return false
	}
	w, st := d.bds[vni], d.bdSt[vni]
	if w == nil {
		return st != nil
	}
	return st == nil || st.cfg != w.cfg || !st.ready
}

// bdChange applies f to a wanted domain and queues the write. Caller must not hold mu.
func (d *vppDP) bdChange(vni uint32, f func(w *vppBDWant)) {
	d.mu.Lock()
	defer d.mu.Unlock()
	w := d.bds[vni]
	if w == nil {
		return
	}
	f(w)
	d.gen++
	d.poke()
}

func (d *vppDP) bdFlood(vni uint32, vtep netip.Addr, on bool) {
	d.bdChange(vni, func(w *vppBDWant) {
		if on {
			w.floods[vtep] = true
		} else {
			delete(w.floods, vtep)
		}
	})
}

// bdMAC adds a static MAC (on) or removes it if it still points at vtep.
func (d *vppDP) bdMAC(vni uint32, mac net.HardwareAddr, vtep netip.Addr, on bool) {
	var m [6]byte
	copy(m[:], mac)
	d.bdChange(vni, func(w *vppBDWant) {
		if on {
			w.macs[m] = vtep
		} else if w.macs[m] == vtep {
			delete(w.macs, m)
		}
	})
}

// bdRMAC makes a remote VTEP reachable as a router in an L3 VNI (on) or not.
func (d *vppDP) bdRMAC(vni uint32, vtep netip.Addr, mac net.HardwareAddr, on bool) {
	var m [6]byte
	copy(m[:], mac)
	d.bdChange(vni, func(w *vppBDWant) {
		if on {
			w.macs[m] = vtep
			w.nbrs[vtep] = m
			return
		}
		if w.macs[m] == vtep {
			delete(w.macs, m)
		}
		if w.nbrs[vtep] == m {
			delete(w.nbrs, vtep)
		}
	})
}

// bdStatic puts a static MAC on an access port, or removes it from there.
func (d *vppDP) bdStatic(vni uint32, port string, mac net.HardwareAddr, on bool) {
	var m [6]byte
	copy(m[:], mac)
	d.bdChange(vni, func(w *vppBDWant) {
		if on {
			w.statics[m] = port
		} else if w.statics[m] == port {
			delete(w.statics, m)
		}
	})
}

// bdPort is the interface of an access port that is in its domain. Caller holds mu.
func (d *vppDP) bdPort(vni uint32, port string) (uint32, bool) {
	h, ok := d.ifsHave[port]
	return d.swIf[port], ok && h.Bridge == vni && !h.Down
}

// localMACs reads the MACs VPP learned on a VNI's access ports.
func (d *vppDP) localMACs(vni uint32) ([]net.HardwareAddr, error) {
	d.mu.Lock()
	api := d.api
	ports := map[uint32]bool{}
	for n, h := range d.ifsHave {
		if h.Bridge == vni {
			ports[d.swIf[n]] = true
		}
	}
	d.mu.Unlock()
	if api == nil {
		return nil, errVPPDown
	}
	entries, err := api.L2FIB(vni)
	if err != nil {
		return nil, err
	}
	var out []net.HardwareAddr
	for _, e := range entries {
		if e.Static || e.BVI || !ports[e.SwIf] {
			continue
		}
		out = append(out, net.HardwareAddr(slices.Clone(e.MAC[:])))
	}
	return out, nil
}

// bdWanted: the domain VPP should have for vni, nil if none. Caller holds mu.
func (d *vppDP) bdWanted(vni uint32) *vppBDWant {
	if w := d.bds[vni]; w != nil && (d.evpn || w.cfg.MPLS) {
		return w
	}
	return nil
}

// bdReady: the BVI of an L3 VNI that routes can go through. Caller holds mu.
func (d *vppDP) bdBVI(vni uint32) (uint32, bool) {
	w, st := d.bdWanted(vni), d.bdSt[vni]
	if w == nil || !w.cfg.L3 || st == nil || st.cfg != w.cfg || !st.ready {
		return 0, false
	}
	return st.bvi, true
}

// bdCreated: ports may join the domain. Caller holds mu.
func (d *vppDP) bdCreated(vni uint32) bool {
	w, st := d.bdWanted(vni), d.bdSt[vni]
	return w != nil && st != nil && st.cfg == w.cfg && st.created
}

// ---------------------------------------------------------------- the writer

// evpnOps queues the next step of every bridge domain that is not as wanted,
// and reports whether another round is needed. Caller holds mu.
func (d *vppDP) evpnOps(ops []vppOp, after []func(error)) ([]vppOp, []func(error), bool) {
	more := false
	add := func(op vppOp, f func(error)) {
		ops = append(ops, op)
		after = append(after, f)
	}
	failed := func(vni uint32, what string) func(error) {
		return func(err error) {
			if err != nil {
				d.writeErrs++
				d.bdErr[vni] = what + ": " + err.Error()
				d.lastErr = fmt.Sprintf("vni %d: %s", vni, d.bdErr[vni])
				slog.Warn("vpp evpn", "proto", "vpp", "vni", vni, "op", what, "err", err)
			}
		}
	}
	ignore := func(error) {}
	op := func(desc, msg, reply string, b func(id uint16, c, ctx uint32) []byte) vppOp {
		return vppOp{Desc: desc, Msg: msg, Reply: reply, Build: b}
	}
	// delTunnel removes a tunnel and the static MACs that point into it.
	delTunnel := func(vni uint32, st *vppBDState, vtep netip.Addr) {
		sw := st.tuns[vtep]
		for _, m := range slices.SortedFunc(maps.Keys(st.macs), func(a, b [6]byte) int { return slices.Compare(a[:], b[:]) }) {
			if st.macs[m] != vtep {
				continue
			}
			add(op(fmt.Sprintf("l2fib del %d %x", vni, m), vppMsgL2FIBAddDel, vppMsgL2FIBAddDelRply,
				func(id uint16, c, ctx uint32) []byte { return vppL2FIBMsg(id, c, ctx, false, m, vni, sw) }), ignore)
			delete(st.macs, m)
		}
		src := st.cfg.Src
		add(op(fmt.Sprintf("vxlan del %d %s", vni, vtep), vppMsgVXLANAddDel, vppMsgVXLANAddDelRply,
			func(id uint16, c, ctx uint32) []byte { return vppVXLANMsg(id, c, ctx, false, src, vtep, vni) }), func(err error) {
			if err != nil && err != vppErrno(-60) {
				failed(vni, "tunnel delete")(err)
			}
			delete(st.tuns, vtep)
			delete(st.joined, vtep)
		})
	}

	for _, vni := range slices.Sorted(maps.Keys(d.bdSt)) {
		st, w := d.bdSt[vni], d.bdWanted(vni)
		if w != nil && st.cfg == w.cfg {
			continue
		}
		// gone or changed: taken down, then created again
		more = true
		for _, vtep := range slices.SortedFunc(maps.Keys(st.tuns), netip.Addr.Compare) {
			delTunnel(vni, st, vtep)
		}
		if st.hasBVI {
			bvi := st.bvi
			if m := st.cfg.Mirror; m != "" && st.ready {
				add(op("bvi mirror del "+m, vppMsgLCPPairAddDel, vppMsgLCPPairAddDelRply,
					func(id uint16, c, ctx uint32) []byte { return vppLCPPairMsg(id, c, ctx, false, bvi, m, vppHostTap) }), ignore)
			}
			add(op(fmt.Sprintf("bvi del %d", vni), vppMsgBVIDelete, vppMsgBVIDeleteReply,
				func(id uint16, c, ctx uint32) []byte { return vppSwIfMsg(id, c, ctx, bvi) }), func(err error) {
				if err != nil && err != vppErrno(-60) {
					failed(vni, "bvi delete")(err)
				}
				st.hasBVI, st.ready = false, false
				if m := st.cfg.Mirror; m != "" {
					delete(d.swIf, m)
					delete(d.tapIf, m)
					delete(d.ifsHave, m)
					delete(d.ports, m)
					delete(d.bviPorts, m)
				}
				d.relayout()
			})
		}
		d.l2.dirty = true
		// the domain goes once its access ports have left it
		if st.created && !d.bdMembers(vni) {
			add(op(fmt.Sprintf("bd del %d", vni), vppMsgBDAddDel, vppMsgBDAddDelReply,
				func(id uint16, c, ctx uint32) []byte { return st.cfg.msg(id, c, ctx, false, vni) }), func(err error) {
				if err != nil && err != vppErrno(-60) {
					failed(vni, "bridge domain delete")(err)
				}
				delete(d.bdSt, vni)
				d.ifDirty = true
			})
		} else if !st.created {
			delete(d.bdSt, vni)
		} else {
			d.ifDirty = true // the ports leave first
		}
	}

	for _, vni := range slices.Sorted(maps.Keys(d.bds)) {
		w := d.bdWanted(vni)
		if w == nil || d.bdErr[vni] != "" {
			continue
		}
		st := d.bdSt[vni]
		if st != nil && st.cfg != w.cfg {
			continue // still being taken down
		}
		if st == nil {
			st = newVPPBDState(w.cfg)
			d.bdSt[vni] = st
		}
		cfg := st.cfg
		// stage 1: the domain, its BVI and its tunnels
		if !st.created {
			more = true
			add(op(fmt.Sprintf("bd add %d", vni), vppMsgBDAddDel, vppMsgBDAddDelReply,
				func(id uint16, c, ctx uint32) []byte { return cfg.msg(id, c, ctx, true, vni) }), func(err error) {
				if err != nil {
					failed(vni, "bridge domain")(err)
					return
				}
				st.created = true
				st.ready = !cfg.bvi()
				d.ifDirty, d.l2.dirty = true, true // access ports can join
			})
		}
		if !st.hasBVI && cfg.bvi() {
			more = true
			var sw uint32
			o := op(fmt.Sprintf("bvi add %d", vni), vppMsgBVICreate, vppMsgBVICreateReply,
				func(id uint16, c, ctx uint32) []byte { return vppBVICreateMsg(id, c, ctx, cfg.MAC) })
			o.Done = func(b []byte) { sw = (&vppDec{b: b}).u32() }
			add(o, func(err error) {
				if err != nil {
					failed(vni, "bvi")(err)
					return
				}
				st.bvi, st.hasBVI = sw, true
			})
		}
		want := w.tunnels()
		for _, vtep := range slices.SortedFunc(maps.Keys(st.tuns), netip.Addr.Compare) {
			if !want[vtep] {
				more = true
				delTunnel(vni, st, vtep)
			}
		}
		for _, vtep := range slices.SortedFunc(maps.Keys(want), netip.Addr.Compare) {
			if _, ok := st.tuns[vtep]; ok {
				continue
			}
			more = true
			var sw uint32
			o := op(fmt.Sprintf("vxlan add %d %s", vni, vtep), vppMsgVXLANAddDel, vppMsgVXLANAddDelRply,
				func(id uint16, c, ctx uint32) []byte { return vppVXLANMsg(id, c, ctx, true, cfg.Src, vtep, vni) })
			o.Done = func(b []byte) { sw = (&vppDec{b: b}).u32() }
			add(o, func(err error) {
				if err != nil {
					failed(vni, "tunnel to "+vtep.String())(err)
					return
				}
				st.tuns[vtep] = sw
			})
		}
		if !st.created || !st.hasBVI && cfg.bvi() {
			continue
		}
		// stage 2: the BVI and the tunnels join the domain
		bvi := st.bvi
		if !st.ready {
			more = true
			ok := true
			step := func(what string) func(error) {
				return func(err error) {
					if err != nil {
						ok = false
						failed(vni, what)(err)
					}
				}
			}
			// the BVI joins, then gets its table and IP
			add(op(fmt.Sprintf("bvi join %d", vni), vppMsgL2Bridge, vppMsgL2BridgeReply,
				func(id uint16, c, ctx uint32) []byte {
					return vppL2BridgeMsg(id, c, ctx, bvi, vni, vppL2PortBVI, 0, true)
				}), step("bvi join"))
			if cfg.L3 {
				if cfg.Table != 0 && !d.tables[cfg.Table] {
					ops, after = d.tableOps(cfg.Table, ops, after)
				}
				for _, v6 := range []bool{false, true} {
					add(op(fmt.Sprintf("bvi table %d %d", vni, cfg.Table), vppMsgSetTable, vppMsgSetTableReply,
						func(id uint16, c, ctx uint32) []byte { return vppSetTableMsg(id, c, ctx, bvi, v6, cfg.Table) }), step("bvi table"))
				}
				// no address: IP is turned on explicitly, or VPP drops what
				// the BVI receives (ip4-not-enabled)
				add(op(fmt.Sprintf("bvi ip4 %d", vni), vppMsgIP4Enable, vppMsgIP4EnableReply,
					func(id uint16, c, ctx uint32) []byte { return vppIfEnableMsg(id, c, ctx, bvi, vppIP4On) }), step("bvi ip4 enable"))
				add(op(fmt.Sprintf("bvi ip6 %d", vni), vppMsgIP6Enable, vppMsgIP6EnableReply,
					func(id uint16, c, ctx uint32) []byte { return vppIfEnableMsg(id, c, ctx, bvi, true) }), step("bvi ip6 enable"))
			}
			add(op(fmt.Sprintf("bvi up %d", vni), vppMsgSetFlags, vppMsgSetFlagsReply,
				func(id uint16, c, ctx uint32) []byte { return vppIfFlagsMsg(id, c, ctx, bvi, true) }), step("bvi up"))
			if m := cfg.Mirror; m != "" {
				var host uint32
				o := op("bvi mirror add "+m, vppMsgLCPPairAddDel, vppMsgLCPPairAddDelRply,
					func(id uint16, c, ctx uint32) []byte { return vppLCPPairMsg(id, c, ctx, true, bvi, m, vppHostTap) })
				o.Done = func(b []byte) { host = (&vppDec{b: b}).u32() }
				add(o, func(err error) {
					if err != nil {
						step("bvi mirror")(err)
						return
					}
					st.host = host
					d.swIf[m], d.tapIf[m] = bvi, host
					d.ports[m], d.bviPorts[m] = true, true
					d.mirrorUp(m, 0)
					d.ifDirty = true
					go d.mirrorAdded(m)
				})
			}
			// the setup's last step decides
			last := len(after) - 1
			f := after[last]
			after[last] = func(err error) {
				f(err)
				if ok {
					st.ready = true
					d.relayout() // routes through the BVI
				}
			}
		}
		for _, vtep := range slices.SortedFunc(maps.Keys(st.tuns), netip.Addr.Compare) {
			if st.joined[vtep] || !want[vtep] {
				continue
			}
			more = true
			sw := st.tuns[vtep]
			add(op(fmt.Sprintf("vxlan join %d %s", vni, vtep), vppMsgL2Bridge, vppMsgL2BridgeReply,
				func(id uint16, c, ctx uint32) []byte {
					return vppL2BridgeMsg(id, c, ctx, sw, vni, vppL2PortNormal, 1, true)
				}), failed(vni, "tunnel join"))
			// MACs behind a VTEP come from EVPN, not from the frames
			add(op(fmt.Sprintf("vxlan nolearn %d %s", vni, vtep), vppMsgL2FeatFlags, vppMsgL2FeatFlagsRply,
				func(id uint16, c, ctx uint32) []byte { return vppL2FeatMsg(id, c, ctx, sw, false, vppL2FeatLearn) }), failed(vni, "tunnel learning off"))
			add(op(fmt.Sprintf("vxlan up %d %s", vni, vtep), vppMsgSetFlags, vppMsgSetFlagsReply,
				func(id uint16, c, ctx uint32) []byte { return vppIfFlagsMsg(id, c, ctx, sw, true) }), func(err error) {
				if err != nil {
					failed(vni, "tunnel up")(err)
					return
				}
				st.joined[vtep] = true
			})
		}
		// stage 3: static MACs and the remote routers' neighbours
		macOrder := func(a, b [6]byte) int { return slices.Compare(a[:], b[:]) }
		for _, m := range slices.SortedFunc(maps.Keys(st.macs), macOrder) {
			vtep := st.macs[m]
			if w.macs[m] == vtep {
				continue
			}
			more = true
			sw := st.tuns[vtep]
			add(op(fmt.Sprintf("l2fib del %d %x", vni, m), vppMsgL2FIBAddDel, vppMsgL2FIBAddDelRply,
				func(id uint16, c, ctx uint32) []byte { return vppL2FIBMsg(id, c, ctx, false, m, vni, sw) }), ignore)
			delete(st.macs, m)
		}
		for _, m := range slices.SortedFunc(maps.Keys(st.statics), macOrder) {
			sw := st.statics[m]
			if now, ok := d.bdPort(vni, w.statics[m]); ok && now == sw {
				continue
			}
			more = true
			add(op(fmt.Sprintf("l2fib del %d %x", vni, m), vppMsgL2FIBAddDel, vppMsgL2FIBAddDelRply,
				func(id uint16, c, ctx uint32) []byte { return vppL2FIBMsg(id, c, ctx, false, m, vni, sw) }), ignore)
			delete(st.statics, m)
		}
		for _, m := range slices.SortedFunc(maps.Keys(w.statics), macOrder) {
			sw, ok := d.bdPort(vni, w.statics[m])
			if _, have := st.statics[m]; have || !ok {
				continue // a port that joins later calls for another round (ifOps)
			}
			more = true
			add(op(fmt.Sprintf("l2fib add %d %x %s", vni, m, w.statics[m]), vppMsgL2FIBAddDel, vppMsgL2FIBAddDelRply,
				func(id uint16, c, ctx uint32) []byte { return vppL2FIBMsg(id, c, ctx, true, m, vni, sw) }), func(err error) {
				if err != nil {
					failed(vni, fmt.Sprintf("static mac %x", m))(err)
					return
				}
				st.statics[m] = sw
			})
		}
		for _, m := range slices.SortedFunc(maps.Keys(w.macs), macOrder) {
			vtep := w.macs[m]
			if _, ok := st.macs[m]; ok {
				continue
			}
			if !st.joined[vtep] {
				more = true // its tunnel is not ready yet
				continue
			}
			more = true
			sw := st.tuns[vtep]
			add(op(fmt.Sprintf("l2fib add %d %x %s", vni, m, vtep), vppMsgL2FIBAddDel, vppMsgL2FIBAddDelRply,
				func(id uint16, c, ctx uint32) []byte { return vppL2FIBMsg(id, c, ctx, true, m, vni, sw) }), func(err error) {
				if err != nil {
					failed(vni, fmt.Sprintf("mac %x", m))(err)
					return
				}
				st.macs[m] = vtep
			})
		}
		if !cfg.L3 && !st.hasBVI || !st.ready {
			continue
		}
		for vtep, m := range st.nbrs {
			if w.nbrs[vtep] == m {
				continue
			}
			more = true
			for _, ip := range cfg.neighborIPs(vtep) {
				add(op(fmt.Sprintf("neighbor del %d %s", vni, ip), vppMsgNeighbor, vppMsgNeighborReply,
					func(id uint16, c, ctx uint32) []byte { return vppNeighborMsg(id, c, ctx, false, bvi, m[:], ip) }), ignore)
			}
			delete(st.nbrs, vtep)
		}
		for _, vtep := range slices.SortedFunc(maps.Keys(w.nbrs), netip.Addr.Compare) {
			m := w.nbrs[vtep]
			if have, ok := st.nbrs[vtep]; ok && have == m {
				continue
			}
			more = true
			// IPv4 routes go via the VTEP, IPv6 routes via its IPv4-mapped form
			for _, ip := range cfg.neighborIPs(vtep) {
				add(op(fmt.Sprintf("neighbor add %d %s", vni, ip), vppMsgNeighbor, vppMsgNeighborReply,
					func(id uint16, c, ctx uint32) []byte { return vppNeighborMsg(id, c, ctx, true, bvi, m[:], ip) }), func(err error) {
					if err != nil {
						failed(vni, "neighbor "+ip.String())(err)
						return
					}
					st.nbrs[vtep] = m
				})
			}
		}
	}
	return ops, after, more
}

func (b *vppBD) neighborIPs(a netip.Addr) []netip.Addr {
	if b.MPLS {
		return []netip.Addr{a}
	}
	return vtepNextHops(a)
}

// bdMembers: an access port is still in the domain. Caller holds mu.
func (d *vppDP) bdMembers(vni uint32) bool {
	for _, st := range d.l2.st {
		if st.bd == vni {
			return true
		}
	}
	for _, h := range d.ifsHave {
		if h.Bridge == vni {
			return true
		}
	}
	return false
}

// evpnStatus: per VNI, its domain in VPP. Caller holds mu.
func (d *vppDP) evpnStatus() []VPPEVPNStatus {
	var out []VPPEVPNStatus
	for _, vni := range slices.Sorted(maps.Keys(d.bds)) {
		w, st := d.bds[vni], d.bdSt[vni]
		if w.cfg.MPLS {
			continue // vpp_l2.go
		}
		s := VPPEVPNStatus{VNI: vni, L3: w.cfg.L3, Table: w.cfg.Table, Mirror: w.cfg.Mirror, Source: w.cfg.Src.String(),
			Floods: len(w.floods), MACs: len(w.macs)}
		switch {
		case !d.evpn:
			s.State = "kernel"
		case d.bdErr[vni] != "":
			s.State = "failed: " + d.bdErr[vni]
		case st == nil || st.cfg != w.cfg || !st.ready:
			s.State = "pending"
		default:
			s.State = "ready"
			s.BVI = st.bvi
		}
		if st != nil {
			for _, v := range slices.SortedFunc(maps.Keys(st.tuns), netip.Addr.Compare) {
				s.Tunnels = append(s.Tunnels, fmt.Sprintf("%s sw_if_index %d", v, st.tuns[v]))
			}
		}
		out = append(out, s)
	}
	return out
}

// VPPEVPNStatus is a VNI's bridge domain in VPP (show dataplane).
type VPPEVPNStatus struct {
	VNI     uint32   `json:"vni"`
	L3      bool     `json:"l3"`
	Table   uint32   `json:"table,omitempty"`
	Mirror  string   `json:"mirror,omitempty"`
	Source  string   `json:"source"`
	State   string   `json:"state"`
	BVI     uint32   `json:"bvi,omitempty"`
	Tunnels []string `json:"tunnels,omitempty"`
	Floods  int      `json:"floods"`
	MACs    int      `json:"macs"`
}

// ---------------------------------------------------------------- dataplanes

// vppEVPNDataplane is the L2 EVPN dataplane in VPP (evpnDataplane).
type vppEVPNDataplane struct {
	d   *vppDP
	mac [6]byte // of the BVIs
}

func (x *vppEVPNDataplane) EnsureVNI(v *evpnVNI, vtep netip.Addr) error {
	return x.d.setBD(v.vni, &vppBD{Src: vtep, MAC: x.mac, Mirror: v.bridge})
}

func (x *vppEVPNDataplane) LocalMACs(v *evpnVNI) ([]net.HardwareAddr, error) {
	return x.d.localMACs(v.vni)
}

func (x *vppEVPNDataplane) AddRemoteMAC(v *evpnVNI, mac net.HardwareAddr, vtep netip.Addr) error {
	x.d.bdMAC(v.vni, mac, vtep, true)
	return nil
}

func (x *vppEVPNDataplane) DelRemoteMAC(v *evpnVNI, mac net.HardwareAddr, vtep netip.Addr) error {
	x.d.bdMAC(v.vni, mac, vtep, false)
	return nil
}

func (x *vppEVPNDataplane) AddFlood(v *evpnVNI, vtep netip.Addr) error {
	x.d.bdFlood(v.vni, vtep, true)
	return nil
}

func (x *vppEVPNDataplane) DelFlood(v *evpnVNI, vtep netip.Addr) error {
	x.d.bdFlood(v.vni, vtep, false)
	return nil
}

// Static MACs (evpnStaticDataplane)

func (x *vppEVPNDataplane) AccessPort(v *evpnVNI, port string) (int, bool) {
	x.d.mu.Lock()
	defer x.d.mu.Unlock()
	sw, ok := x.d.bdPort(v.vni, port)
	return int(sw), ok
}

func (x *vppEVPNDataplane) AddStaticMAC(v *evpnVNI, port string, mac net.HardwareAddr) error {
	x.d.bdStatic(v.vni, port, mac, true)
	return nil
}

func (x *vppEVPNDataplane) DelStaticMAC(v *evpnVNI, port string, mac net.HardwareAddr) error {
	x.d.bdStatic(v.vni, port, mac, false)
	return nil
}

func (x *vppEVPNDataplane) DeleteVNI(v *evpnVNI) error { return x.d.setBD(v.vni, nil) }

// vppVRFDataplane passes the VRF dataplane's work to the kernel, as without
// VPP (the router's own traffic in a VRF still leaves through the kernel's
// L3VNI devices), and records each L3VNI and remote router in VPP, which uses
// them while EVPN runs there.
type vppVRFDataplane struct {
	vrfDataplane
	d    *vppDP
	vnis map[int]uint32 // L3VNI bridge ifindex -> VNI
}

func (x *vppVRFDataplane) EnsureL3VNI(vrfIdx int, table, vni uint32, vtep netip.Addr, rmac net.HardwareAddr) (int, int, error) {
	br, vx, err := x.vrfDataplane.EnsureL3VNI(vrfIdx, table, vni, vtep, rmac)
	if err != nil {
		return br, vx, err
	}
	x.d.mu.Lock()
	x.vnis[br] = vni
	x.d.mu.Unlock()
	var m [6]byte
	copy(m[:], rmac)
	return br, vx, x.d.setBD(vni, &vppBD{L3: true, Src: vtep, Table: table, MAC: m})
}

func (x *vppVRFDataplane) DeleteL3VNI(vni uint32) error {
	err := x.d.setBD(vni, nil)
	return errors.Join(x.vrfDataplane.DeleteL3VNI(vni), err)
}

func (x *vppVRFDataplane) vni(brIdx int) (uint32, bool) {
	x.d.mu.Lock()
	defer x.d.mu.Unlock()
	v, ok := x.vnis[brIdx]
	return v, ok
}

func (x *vppVRFDataplane) AddRMAC(brIdx, vxIdx int, vtep netip.Addr, rmac net.HardwareAddr) error {
	if v, ok := x.vni(brIdx); ok {
		x.d.bdRMAC(v, vtep, rmac, true)
	}
	return x.vrfDataplane.AddRMAC(brIdx, vxIdx, vtep, rmac)
}

func (x *vppVRFDataplane) DelRMAC(brIdx, vxIdx int, vtep netip.Addr, rmac net.HardwareAddr) error {
	if v, ok := x.vni(brIdx); ok {
		x.d.bdRMAC(v, vtep, rmac, false)
	}
	return x.vrfDataplane.DelRMAC(brIdx, vxIdx, vtep, rmac)
}
