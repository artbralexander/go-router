package main

import (
	"encoding/binary"
	"fmt"
	"maps"
	"net"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
)

// fakeVPP is a VPP behind the vppClient interface: it decodes the request
// bytes with the codec and keeps the routes, addresses and labels they make.
type fakeVPP struct {
	mu      sync.Mutex
	ids     map[string]uint16
	routes  map[vppKey]*vppRoute
	mpls    map[string]*vppMPLSRoute // "label/eos"
	addrs   map[uint32][]netip.Prefix
	tables  map[uint32]uint32 // sw_if_index -> table
	mtu     map[uint32]uint32
	up      map[uint32]bool
	mplsOn  map[uint32]bool
	mfib    map[string]bool   // "table group accept|local sw"
	ip6In   map[uint32]uint32 // sw_if_index -> table it was in when IPv6 was enabled
	neigh   map[string]bool   // "sw ip mac" of static neighbours
	xc      map[uint32]uint32 // rx -> tx of layer 2 cross-connects
	punts   []string          // set_punt and ethertype requests, decoded
	raOff   map[uint32]bool
	promisc map[uint32]bool // sw_if_index -> promiscuous
	pairs   []vppLCPPair
	tunnels map[uint32]string         // sw_if_index -> "gre SRC>DST key K table T" or "wireguard SRC port P"
	mirrors map[uint32]string         // tunnel sw_if_index -> mirror name
	peers   map[uint32]vppWGPeerState // peer index -> peer
	nextSw  uint32
	// EVPN: bridge domains (bd -> "l2"/"l3"), members (bd -> sw -> "shg N"
	// or "bvi"), BVIs (sw -> MAC), VXLAN tunnels (sw -> "SRC>DST vni N"),
	// static MACs ("bd mac" -> sw), ports that learn nothing, IPv4 enabled
	// without an address, and what L2FIB returns besides the statics
	bds     map[uint32]string
	members map[uint32]map[uint32]string
	bvis    map[uint32]net.HardwareAddr
	vxlans  map[uint32]string
	l2fib   map[string]uint32
	noLearn map[uint32]bool
	ip4On   map[uint32]bool
	learned []vppL2FIBEntry
	heard   []vppNeigh
	mtuns   map[uint32]*fakeMPLSTunnel // layer 2 MPLS tunnels
	flushes []uint32                   // l2fib_flush_int
	statics map[string]bool            // of l2fib
	reply   []byte                     // what the last operation returned after its retval
	ops     []string                   // descriptions, in order
	fail    map[string]error           // Desc prefix -> error
	log     *[]string                  // shared with a fake kernel, for ordering
	closed  bool
}

type fakeMPLSTunnel struct {
	tag   string
	paths []vppPath
}

func newFakeVPP(pairs ...vppLCPPair) *fakeVPP {
	f := &fakeVPP{ids: map[string]uint16{}, routes: map[vppKey]*vppRoute{}, mpls: map[string]*vppMPLSRoute{},
		addrs: map[uint32][]netip.Prefix{}, tables: map[uint32]uint32{}, mtu: map[uint32]uint32{}, up: map[uint32]bool{},
		mplsOn: map[uint32]bool{}, mfib: map[string]bool{}, ip6In: map[uint32]uint32{}, neigh: map[string]bool{}, xc: map[uint32]uint32{}, raOff: map[uint32]bool{}, promisc: map[uint32]bool{}, pairs: pairs, fail: map[string]error{},
		tunnels: map[uint32]string{}, mirrors: map[uint32]string{}, peers: map[uint32]vppWGPeerState{}, nextSw: 100,
		bds: map[uint32]string{}, members: map[uint32]map[uint32]string{}, bvis: map[uint32]net.HardwareAddr{},
		mtuns: map[uint32]*fakeMPLSTunnel{}, statics: map[string]bool{}, vxlans: map[uint32]string{}, l2fib: map[string]uint32{}, noLearn: map[uint32]bool{}, ip4On: map[uint32]bool{}}
	for i, m := range append(append([]string{vppMsgSockclntCreate}, vppMessages...), vppOptionalMessages...) {
		f.ids[m] = uint16(100 + i)
	}
	return f
}

func (f *fakeVPP) Batch(ops []vppOp) []error {
	f.mu.Lock()
	defer f.mu.Unlock()
	errs := make([]error, len(ops))
	for i, op := range ops {
		f.ops = append(f.ops, op.Desc)
		if f.log != nil {
			logMu.Lock()
			*f.log = append(*f.log, "vpp "+op.Desc)
			logMu.Unlock()
		}
		if id, ok := f.ids[op.Msg]; !ok || id == 0 {
			errs[i] = fmt.Errorf("unknown message %s", op.Msg)
			continue
		}
		failed := false
		for p, err := range f.fail {
			if strings.HasPrefix(op.Desc, p) {
				errs[i], failed = err, true
			}
		}
		if failed {
			continue
		}
		b := op.Build(f.ids[op.Msg], 7, uint32(i+1))
		if got := uint16(b[0])<<8 | uint16(b[1]); got != f.ids[op.Msg] {
			errs[i] = fmt.Errorf("%s built with message ID %d", op.Desc, got)
			continue
		}
		f.reply = nil
		errs[i] = f.apply(op.Msg, b[10:])
		if errs[i] == nil && op.Done != nil {
			op.Done(f.reply)
		}
	}
	return errs
}

func (f *fakeVPP) apply(msg string, b []byte) error {
	d := &vppDec{b: b}
	switch msg {
	case vppMsgIPRouteAddDel:
		add := d.u8() == 1
		if d.u8() != 0 {
			return fmt.Errorf("multipath add")
		}
		r, err := vppParseIPRouteDetails(d.b)
		if err != nil {
			return err
		}
		k := vppKey{r.Table, r.Prefix}
		if !add {
			if f.routes[k] == nil {
				return vppErrno(-60)
			}
			delete(f.routes, k)
			return nil
		}
		f.routes[k] = r
	case vppMsgMPLSRouteAddDel:
		add := d.u8() == 1
		d.u8()
		r, err := vppParseMPLSRouteDetails(d.b)
		if err != nil {
			return err
		}
		k := fmt.Sprintf("%d/%v", r.Label, r.EOS)
		if add {
			f.mpls[k] = r
		} else {
			delete(f.mpls, k)
		}
	case vppMsgMPLSTunnel:
		add := d.u8() == 1
		sw := d.u32()
		d.u32()
		if d.u8() != 1 || d.u8() != 0 {
			return fmt.Errorf("mpls tunnel not l2-only")
		}
		tag := d.str(64)
		var paths []vppPath
		for range int(d.u8()) {
			p := d.path()
			if len(p.Labels) == 0 {
				panic("mpls tunnel path without a label: VPP crashes")
			}
			paths = append(paths, p)
		}
		if d.err != nil {
			return d.err
		}
		if sw == vppNoIf {
			f.nextSw++
			sw = f.nextSw
			f.mtuns[sw] = &fakeMPLSTunnel{tag: tag}
		}
		t := f.mtuns[sw]
		if t == nil {
			return vppErrno(-60)
		}
		f.reply = binary.BigEndian.AppendUint32(nil, sw)
		if add {
			for _, p := range paths {
				for _, o := range t.paths {
					if vppL2PathSame(o, p) {
						panic("mpls tunnel given a path it has: VPP crashes at the next change")
					}
					if o.Type != p.Type && o.Weight == p.Weight {
						panic("mpls tunnel with a dropping and a real path of one weight: VPP crashes")
					}
				}
				t.paths = append(t.paths, p)
			}
			return nil
		}
		if len(paths) > 1 && len(paths) < len(t.paths) {
			panic("several paths taken from a mpls tunnel at once: VPP keeps the labels of all but the first")
		}
		for _, p := range paths {
			i := slices.IndexFunc(t.paths, func(o vppPath) bool { return vppL2PathEqual(o, p) })
			if i < 0 {
				return fmt.Errorf("tunnel %s has no such path", t.tag)
			}
			t.paths = slices.Delete(t.paths, i, i+1)
		}
		if len(t.paths) > 0 {
			return nil
		}
		// what still names the tunnel would name whatever gets its number next
		for k, x := range f.l2fib {
			if x == sw {
				return fmt.Errorf("tunnel %s deleted under MAC %s", t.tag, k)
			}
		}
		for k, r := range f.mpls {
			if r.Paths[0].SwIfIndex == sw {
				return fmt.Errorf("tunnel %s deleted under label %s", t.tag, k)
			}
		}
		if bd := f.bdOf(sw); bd != 0 {
			return fmt.Errorf("tunnel %s deleted in domain %d", t.tag, bd)
		}
		delete(f.mtuns, sw)
		delete(f.up, sw)
		delete(f.noLearn, sw)
	case vppMsgL2FIBFlushIf:
		f.flushes = append(f.flushes, d.u32())
	case vppMsgAddDelAddress:
		sw := d.u32()
		add, all := d.u8() == 1, d.u8() == 1
		p := d.prefix()
		switch {
		case all:
			f.addrs[sw] = nil
		case add:
			f.addrs[sw] = append(f.addrs[sw], p)
		default:
			f.addrs[sw] = slices.DeleteFunc(f.addrs[sw], func(x netip.Prefix) bool { return x == p })
		}
	case vppMsgSetTable:
		sw := d.u32()
		d.u8()
		t := d.u32()
		if len(f.addrs[sw]) > 0 {
			return vppErrno(-81) // VPP refuses to move an interface with addresses
		}
		f.tables[sw] = t
	case vppMsgNeighbor:
		add := d.u8() == 1
		sw := d.u32()
		if d.u8() != 3 {
			return fmt.Errorf("neighbour not static without a FIB entry")
		}
		mac := net.HardwareAddr(d.take(6))
		ip := d.addrUnion(d.u8() == 1)
		key := fmt.Sprintf("%d %s %s", sw, ip, mac)
		if add {
			f.neigh[key] = true
		} else {
			delete(f.neigh, key)
		}
	case vppMsgL2Xconnect:
		rx, tx := d.u32(), d.u32()
		if d.u8() == 1 {
			f.xc[rx] = tx
		} else {
			delete(f.xc, rx)
		}
	case vppMsgSetPunt:
		d.u8()
		typ := d.u32()
		v6, proto, port := d.u8(), d.u8(), d.u16()
		f.punts = append(f.punts, fmt.Sprintf("type %d v6 %d proto %d port %d", typ, v6, proto, port))
	case vppMsgPuntRedirect:
		add, rx, af, n := d.u8() == 1, d.u32(), d.u8(), d.u32()
		p := d.path()
		if !add || af != 0 || n != 1 || p.Type != vppPathDVR {
			return fmt.Errorf("punt redirect: %v %d %d %+v", add, af, n, p)
		}
		f.punts = append(f.punts, fmt.Sprintf("options from %d to %d", rx, p.SwIfIndex))
	case vppMsgLCPOSIProto:
		f.punts = append(f.punts, fmt.Sprintf("osi %#02x", d.u8()))
	case vppMsgLCPEthertype:
		et := d.u16()
		f.punts = append(f.punts, fmt.Sprintf("ethertype %#04x", et<<8|et>>8)) // swapped on the wire
	case vppMsgRAConfig:
		sw := d.u32()
		f.raOff[sw] = d.u8() == 1
	case vppMsgIP6Enable:
		// like VPP: enabling IPv6 registers the port on the IPv6 multicast
		// entries of the table it is in at that moment
		sw := d.u32()
		if d.u8() == 1 {
			f.ip6In[sw] = f.tables[sw]
		} else {
			delete(f.ip6In, sw)
		}
	case vppMsgSetMTU:
		sw := d.u32()
		f.mtu[sw] = d.u32()
	case vppMsgSetFlags:
		sw := d.u32()
		f.up[sw] = d.u32() == 1
	case vppMsgSetPromisc:
		sw := d.u32()
		f.promisc[sw] = d.u8() == 1
	case vppMsgMPLSEnable:
		sw := d.u32()
		f.mplsOn[sw] = d.u8() == 1
	case vppMsgGREAddDel:
		add := d.u8() == 1
		d.take(3) // type, mode, flags
		d.u16()
		d.u32() // instance
		table := d.u32()
		d.u32()
		src, dst := d.addr(), d.addr()
		key := fmt.Sprintf("gre %s>%s key %d table %d", src, dst, d.u32(), table)
		if !add {
			for sw, t := range f.tunnels {
				if t == key {
					delete(f.tunnels, sw)
					return d.err
				}
			}
			return vppErrno(-60)
		}
		f.nextSw++
		f.tunnels[f.nextSw] = key
		f.reply = binary.BigEndian.AppendUint32(nil, f.nextSw)
	case vppMsgWGCreate:
		d.u32()
		d.u32()
		d.take(64) // keys
		port := d.u16()
		f.nextSw++
		f.tunnels[f.nextSw] = fmt.Sprintf("wireguard %s port %d", d.addr(), port)
		f.reply = binary.BigEndian.AppendUint32(nil, f.nextSw)
	case vppMsgWGDelete:
		sw := d.u32()
		if f.tunnels[sw] == "" {
			return vppErrno(-60)
		}
		delete(f.tunnels, sw)
	case vppMsgWGPeerAdd:
		d.u32()
		d.take(33)
		var p vppWGPeerState
		copy(p.PublicKey[:], d.take(32))
		port := d.u16()
		p.Keepalive = d.u16()
		d.u32()
		p.Endpoint = netip.AddrPortFrom(d.addr(), port)
		p.SwIfIndex = d.u32()
		d.u8()
		n := int(d.u8())
		for range n {
			p.AllowedIPs = append(p.AllowedIPs, d.prefix())
		}
		if f.tunnels[p.SwIfIndex] == "" {
			return vppErrno(-68)
		}
		p.Index = uint32(len(f.peers) + 1000)
		for f.peers[p.Index].SwIfIndex != 0 {
			p.Index++
		}
		f.peers[p.Index] = p
		f.reply = binary.BigEndian.AppendUint32(nil, p.Index)
	case vppMsgWGPeerRemove:
		idx := d.u32()
		if _, ok := f.peers[idx]; !ok {
			return vppErrno(-60)
		}
		delete(f.peers, idx)
	case vppMsgLCPPairAddDel:
		add := d.u8() == 1
		sw := d.u32()
		name := d.str(16)
		typ := d.u8()
		switch {
		case f.bvis[sw] != nil && typ != vppHostTap:
			return fmt.Errorf("bvi mirror not a TAP")
		case f.bvis[sw] == nil && typ != vppHostTun:
			return fmt.Errorf("tunnel mirror not a TUN")
		}
		if !add {
			delete(f.mirrors, sw)
			return d.err
		}
		if f.tunnels[sw] == "" && f.bvis[sw] == nil {
			return vppErrno(-68)
		}
		f.mirrors[sw] = name
		f.reply = binary.BigEndian.AppendUint32(nil, sw+1000) // the VPP side of the TUN
	case vppMsgBDAddDel:
		bd := d.u32()
		flood, uu, fwd, learn := d.u8(), d.u8(), d.u8(), d.u8()
		d.take(2)
		age := d.u8()
		d.str(64)
		add := d.u8() == 1
		if !add {
			if f.bds[bd] == "" {
				return vppErrno(-60)
			}
			if len(f.members[bd]) > 0 {
				return vppErrno(-121) // in use
			}
			delete(f.bds, bd)
			for k := range f.l2fib {
				if strings.HasPrefix(k, fmt.Sprintf("%d ", bd)) {
					delete(f.l2fib, k)
				}
			}
			return d.err
		}
		switch {
		case bd < vppL2BDBase && flood == 1 && uu == 1 && fwd == 1 && learn == 1 && age == vppMACAge:
			f.bds[bd] = "l2"
		case bd >= vppL2BDBase && flood == 1 && uu == 1 && fwd == 1:
			f.bds[bd] = fmt.Sprintf("mpls learn %d age %d", learn, age)
		case flood == 0 && uu == 0 && fwd == 1 && learn == 0 && age == 0:
			f.bds[bd] = "l3"
		default:
			return fmt.Errorf("bridge domain %d flags %d %d %d %d age %d", bd, flood, uu, fwd, learn, age)
		}
		f.members[bd] = map[uint32]string{}
	case vppMsgBVICreate:
		mac := net.HardwareAddr(slices.Clone(d.take(6)))
		d.u32()
		f.nextSw++
		f.bvis[f.nextSw] = mac
		f.reply = binary.BigEndian.AppendUint32(nil, f.nextSw)
	case vppMsgBVIDelete:
		sw := d.u32()
		if f.bvis[sw] == nil {
			return vppErrno(-60)
		}
		delete(f.bvis, sw)
		f.dropMember(sw)
		for k := range f.neigh {
			if strings.HasPrefix(k, fmt.Sprintf("%d ", sw)) {
				delete(f.neigh, k)
			}
		}
	case vppMsgVXLANAddDel:
		add := d.u8() == 1
		d.u32()
		src, dst := d.addr(), d.addr()
		sp, dp := d.u16(), d.u16()
		d.u32()
		vrf := d.u32()
		next := d.u32()
		vni := d.u32()
		l3 := d.u8()
		if sp != 4789 || dp != 4789 || vrf != 0 || next != 0xffffffff || l3 != 0 {
			return fmt.Errorf("vxlan ports %d %d vrf %d next %d l3 %d", sp, dp, vrf, next, l3)
		}
		key := fmt.Sprintf("%s>%s vni %d", src, dst, vni)
		for sw, t := range f.vxlans {
			if t == key {
				if add {
					return vppErrno(-6) // exists
				}
				delete(f.vxlans, sw)
				f.dropMember(sw)
				return d.err
			}
		}
		if !add {
			return vppErrno(-60)
		}
		f.nextSw++
		f.vxlans[f.nextSw] = key
		f.reply = binary.BigEndian.AppendUint32(nil, f.nextSw)
	case vppMsgL2Bridge:
		sw, bd, typ := d.u32(), d.u32(), d.u32()
		shg := d.u8()
		on := d.u8() == 1
		if !on {
			delete(f.members[bd], sw)
			return d.err
		}
		if f.bds[bd] == "" {
			return vppErrno(-69) // no such bridge domain
		}
		m := fmt.Sprintf("shg %d", shg)
		if typ == vppL2PortBVI {
			if f.bvis[sw] == nil {
				return fmt.Errorf("bvi port %d is not a BVI", sw)
			}
			m = "bvi"
		}
		f.members[bd][sw] = m
	case vppMsgL2FeatFlags:
		sw := d.u32()
		set := d.u8() == 1
		flags := d.u32()
		if f.bdOf(sw) == 0 {
			return vppErrno(-2) // not a bridge port
		}
		if flags == vppL2FeatLearn {
			f.noLearn[sw] = !set
		}
	case vppMsgL2FIBAddDel:
		var mac [6]byte
		copy(mac[:], d.take(6))
		bd, sw := d.u32(), d.u32()
		add, static := d.u8() == 1, d.u8() == 1
		key := fmt.Sprintf("%d %s", bd, net.HardwareAddr(mac[:]))
		if !add {
			if x, ok := f.l2fib[key]; ok && x != sw {
				return vppErrno(-1) // learned elsewhere
			}
			delete(f.l2fib, key)
			f.learned = slices.DeleteFunc(f.learned, func(e vppL2FIBEntry) bool { return e.BD == bd && e.MAC == mac && e.SwIf == sw })
			return d.err
		}
		if bd >= vppL2BDBase {
			if static || f.bds[bd] == "" || f.mtuns[sw] == nil || f.bdOf(sw) == 0 {
				return fmt.Errorf("l2fib %s: static %v, sw %d in domain %d", key, static, sw, f.bdOf(sw))
			}
			f.l2fib[key] = sw
			return nil
		}
		if !static || f.members[bd][sw] == "" {
			return fmt.Errorf("l2fib %s: static %v, sw %d not a member", key, static, sw)
		}
		f.l2fib[key] = sw
	case vppMsgIP4Enable:
		sw := d.u32()
		// VPP 26.10 inverts the flag (see vppIP4On): 0 removes the
		// ip4-not-enabled feature, 1 adds it
		f.ip4On[sw] = d.u8() == 0
	case vppMsgIPMrouteAddDel:
		add, multi := d.u8() == 1, d.u8() == 1
		table := d.u32()
		d.u32() // entry flags
		d.u32() // rpf_id
		af := d.u8()
		bits := d.u16()
		grp := d.take(16)
		d.take(16) // source
		if !multi || d.u8() != 1 {
			return fmt.Errorf("mroute: one path, multipath")
		}
		flags := d.u32()
		path := d.path()
		sw := path.SwIfIndex
		a := netip.AddrFrom16([16]byte(grp))
		if af == 0 {
			a = netip.AddrFrom4([4]byte(grp[:4]))
		}
		kind := map[uint32]string{vppMfibAccept: "accept", vppMfibForward: "local"}[flags]
		if kind == "local" && (sw != vppNoIf || path.Type != vppPathLocal) {
			return fmt.Errorf("mroute: forward that is not local")
		}
		key := fmt.Sprintf("%d %s %s %d", table, netip.PrefixFrom(a, int(bits)), kind, sw)
		if add {
			f.mfib[key] = true
		} else {
			delete(f.mfib, key)
		}
	}
	return d.err
}

func (f *fakeVPP) DumpRoutes(table uint32, v6 bool) ([]*vppRoute, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []*vppRoute
	for k, r := range f.routes {
		if k.Table == table && k.Prefix.Addr().Is6() == v6 {
			// what VPP sends back went through the codec
			e := &vppEnc{}
			e.u32(r.Table)
			e.u32(0)
			e.prefix(r.Prefix)
			e.u8(uint8(len(r.Paths)))
			for _, p := range r.Paths {
				e.path(p)
			}
			back, err := vppParseIPRouteDetails(e.b)
			if err != nil {
				return nil, err
			}
			out = append(out, back)
		}
	}
	return out, nil
}

func (f *fakeVPP) DumpMPLS() ([]*vppMPLSRoute, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Collect(maps.Values(f.mpls)), nil
}
func (f *fakeVPP) LCPPairs() ([]vppLCPPair, error) { return f.pairs, nil }
func (f *fakeVPP) WGPeers() ([]vppWGPeerState, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Collect(maps.Values(f.peers)), nil
}

// Neighbors answers with the static neighbours and those in heard.
func (f *fakeVPP) Neighbors(sw uint32) ([]vppNeigh, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []vppNeigh
	for _, n := range f.heard {
		if n.SwIf == sw {
			out = append(out, n)
		}
	}
	return out, nil
}
func (f *fakeVPP) Close() error { f.closed = true; return nil }

func (f *fakeVPP) L2FIB(bd uint32) ([]vppL2FIBEntry, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []vppL2FIBEntry
	for _, e := range f.learned {
		if e.BD == bd {
			out = append(out, e)
		}
	}
	for k, sw := range f.l2fib {
		var b uint32
		var m string
		fmt.Sscanf(k, "%d %s", &b, &m)
		if b == bd {
			hw, _ := net.ParseMAC(m)
			out = append(out, vppL2FIBEntry{BD: bd, MAC: [6]byte(hw), SwIf: sw, Static: bd < vppL2BDBase})
		}
	}
	return out, nil
}

// bdOf: the bridge domain an interface is a member of, 0 if none.
func (f *fakeVPP) bdOf(sw uint32) uint32 {
	for bd, m := range f.members {
		if m[sw] != "" {
			return bd
		}
	}
	return 0
}

// dropMember: a deleted interface leaves its domain, and its MACs go.
func (f *fakeVPP) dropMember(sw uint32) {
	for _, m := range f.members {
		delete(m, sw)
	}
	for k, s := range f.l2fib {
		if s == sw {
			delete(f.l2fib, k)
		}
	}
}

func (f *fakeVPP) take() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	o := f.ops
	f.ops = nil
	return o
}

func (f *fakeVPP) route(table uint32, p string) *vppRoute {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.routes[vppKey{table, netip.MustParsePrefix(p)}]
}

// logMu guards the shared order log: the kernel side appends from the caller's
// goroutine, the fake VPP from the dataplane's writer.
var logMu sync.Mutex

// orderFIB is a kernel FIB that logs into the same list as the fake VPP.
type orderFIB struct{ log *[]string }

func (o orderFIB) Replace(r *Route) error {
	logMu.Lock()
	defer logMu.Unlock()
	*o.log = append(*o.log, "kernel replace "+r.Prefix.String())
	return nil
}
func (o orderFIB) Delete(r *Route) error {
	logMu.Lock()
	defer logMu.Unlock()
	*o.log = append(*o.log, "kernel delete "+r.Prefix.String())
	return nil
}

// vppRig: ports eth1 (ifindex 5, sw 1) and eth2 (ifindex 6, sw 2); eth9
// (ifindex 9) is a kernel interface.
func vppRig(t *testing.T) (*vppDP, *fakeVPP, *[]string) {
	t.Helper()
	d := newVPPDP()
	d.ifName = func(i int) (string, error) {
		if n, ok := map[int]string{5: "eth1", 6: "eth2", 9: "eth9"}[i]; ok {
			return n, nil
		}
		return "", fmt.Errorf("no device %d", i)
	}
	d.macOf = func(n string) net.HardwareAddr {
		return map[string]net.HardwareAddr{"eth1": {2, 0, 0, 0, 0, 1}, "eth2": {2, 0, 0, 0, 0, 2}}[n]
	}
	d.configure([]string{"eth1", "eth2"})
	d.setOSI(true)
	f := newFakeVPP(vppLCPPair{Phy: 1, Host: 11, HostName: "eth1"}, vppLCPPair{Phy: 2, Host: 12, HostName: "eth2"})
	log := &[]string{}
	f.log = log
	t.Cleanup(d.disconnect)
	return d, f, log
}

func rt(p, nh string, ifindex int, alt ...PathNH) *Route {
	r := &Route{Prefix: netip.MustParsePrefix(p), Ifindex: ifindex, Alt: alt}
	if nh != "" {
		r.NextHop = netip.MustParseAddr(nh)
	}
	return r
}

func TestVPPFIBRoutes(t *testing.T) {
	d, f, log := vppRig(t)
	if err := d.connect(f); err != nil {
		t.Fatal(err)
	}
	tee := &vppTeeFIB{inner: orderFIB{log}, dp: d, table: 0}
	vrf := &vppTeeFIB{inner: orderFIB{log}, dp: d, table: 1001}
	_ = tee.Replace(rt("10.9.0.0/16", "10.1.0.2", 5))                                                            // through a port
	_ = tee.Replace(rt("10.8.0.0/16", "10.9.0.2", 9))                                                            // a kernel interface
	_ = tee.Replace(rt("10.7.0.0/16", "192.0.2.1", 0))                                                           // recursive
	_ = tee.Replace(rt("2001:db8:7::/48", "fe80::1", 6))                                                         // IPv6
	_ = tee.Replace(rt("10.6.0.0/16", "10.1.0.2", 5, PathNH{Addr: netip.MustParseAddr("10.2.0.2"), Ifindex: 6})) // ECMP
	_ = vrf.Replace(&Route{Prefix: netip.MustParsePrefix("172.16.0.0/24"), NextHop: netip.MustParseAddr("10.1.0.2"), Ifindex: 5, Labels: []uint32{300, 1000}})
	d.sync()
	if r := f.route(0, "10.9.0.0/16"); r == nil || len(r.Paths) != 1 || r.Paths[0].SwIfIndex != 1 || r.Paths[0].NextHop != netip.MustParseAddr("10.1.0.2") {
		t.Errorf("port route %+v", r)
	}
	// through a kernel interface: to the kernel, out of eth1's tap (11) to its mirror
	if r := f.route(0, "10.8.0.0/16"); r == nil || len(r.Paths) != 1 || r.Paths[0].SwIfIndex != 11 || r.Paths[0].NextHop != vppKernelNH4 {
		t.Errorf("kernel route %+v", r)
	}
	if !f.neigh["11 169.254.255.254 02:00:00:00:00:01"] || !f.neigh["11 fe80::ffff:ffff:ffff:fffe 02:00:00:00:00:01"] {
		t.Errorf("door neighbours %v", f.neigh)
	}
	if r := f.route(0, "10.7.0.0/16"); r == nil || r.Paths[0].SwIfIndex != vppNoIf {
		t.Errorf("recursive route %+v", r)
	}
	if r := f.route(0, "2001:db8:7::/48"); r == nil || r.Paths[0].Proto != vppNHIP6 || r.Paths[0].SwIfIndex != 2 {
		t.Errorf("IPv6 route %+v", r)
	}
	if r := f.route(0, "10.6.0.0/16"); r == nil || len(r.Paths) != 2 {
		t.Errorf("ECMP route %+v", r)
	}
	if r := f.route(1001, "172.16.0.0/24"); r == nil || !slices.Equal(r.Paths[0].Labels, []uint32{300, 1000}) {
		t.Errorf("labelled VRF route %+v", r)
	}
	if !slices.Contains(f.take(), "table add 1001 v6=false") {
		t.Error("VRF table not created before its routes")
	}
	st := d.Status()
	if st.RIBRoutes != 6 || st.Wanted != 5 || st.ToKernel != 1 || st.InVPP != 6 || st.Pending != 0 || st.Doors[0] != "eth1" {
		t.Errorf("status %+v", st)
	}

	// kernel first on the way in; VPP first, and done, on the way out
	*log = nil
	_ = tee.Replace(rt("10.5.0.0/16", "10.1.0.2", 5))
	d.sync()
	_ = tee.Delete(rt("10.5.0.0/16", "10.1.0.2", 5))
	want := []string{"kernel replace 10.5.0.0/16", "vpp route add 0 10.5.0.0/16", "vpp route del 0 10.5.0.0/16", "kernel delete 10.5.0.0/16"}
	if !reflect.DeepEqual(*log, want) {
		t.Errorf("order\n got %q\nwant %q", *log, want)
	}
	// an unchanged route is not written again
	f.take()
	_ = tee.Replace(rt("10.9.0.0/16", "10.1.0.2", 5))
	d.sync()
	if got := f.take(); len(got) != 0 {
		t.Errorf("rewrote an unchanged route: %q", got)
	}
	// a route that moves off the ports goes to the kernel
	_ = tee.Replace(rt("10.9.0.0/16", "10.9.0.9", 9))
	d.sync()
	if r := f.route(0, "10.9.0.0/16"); r == nil || r.Paths[0].SwIfIndex != 11 {
		t.Errorf("route moved to a kernel interface: %+v", r)
	}
	// a VRF route through a port of the main table (route leaking) stays in VPP,
	// across tables; one through a kernel interface in a table without VPP
	// ports cannot be handed to the kernel
	_ = vrf.Replace(rt("10.40.0.0/16", "10.1.0.2", 5))
	_ = vrf.Replace(rt("10.41.0.0/16", "10.9.0.2", 9))
	d.sync()
	if r := f.route(1001, "10.40.0.0/16"); r == nil || r.Paths[0].SwIfIndex != 1 {
		t.Errorf("leaked route %+v", r)
	}
	if f.route(1001, "10.41.0.0/16") != nil || !strings.Contains(d.Status().LastError+fmt.Sprint(d.failed), "no VPP-forwarded port in table 1001") {
		t.Errorf("doorless route: in VPP %v, failed %v", f.route(1001, "10.41.0.0/16"), d.failed)
	}
}

func TestVPPFIBFailures(t *testing.T) {
	d, f, _ := vppRig(t)
	tee := &vppTeeFIB{inner: orderFIB{&[]string{}}, dp: d}
	// without VPP, routes are kept and nothing waits
	_ = tee.Replace(rt("10.9.0.0/16", "10.1.0.2", 5))
	_ = tee.Delete(rt("10.9.0.0/16", "10.1.0.2", 5))
	_ = tee.Replace(rt("10.4.0.0/16", "10.1.0.2", 5))
	f.fail["route add 0 10.4.0.0/16"] = vppErrno(-7)
	if err := d.connect(f); err != nil {
		t.Fatal(err)
	}
	d.sync()
	st := d.Status()
	if st.Failed != 1 || st.InVPP != 0 || !strings.Contains(st.LastError, "invalid next hop") {
		t.Errorf("status %+v", st)
	}
	// the next change of the route tries again
	delete(f.fail, "route add 0 10.4.0.0/16")
	_ = tee.Replace(rt("10.4.0.0/16", "10.1.0.3", 5))
	d.sync()
	if st := d.Status(); st.Failed != 0 || st.InVPP != 1 {
		t.Errorf("after retry %+v", st)
	}
	// a port without a VPP interface: reported, not sent
	d.mu.Lock()
	delete(d.swIf, "eth2")
	d.mu.Unlock()
	_ = tee.Replace(rt("10.3.0.0/16", "10.2.0.2", 6))
	d.sync()
	d.mu.Lock()
	why := d.failed[vppKey{0, netip.MustParsePrefix("10.3.0.0/16")}]
	d.mu.Unlock()
	if !strings.Contains(why, "no VPP interface") {
		t.Errorf("failed %q", why)
	}
}

// A VPP that holds state (an earlier run, or one that restarted) is reconciled:
// what the router does not want goes, what is right stays, the rest is written.
func TestVPPFIBReconcile(t *testing.T) {
	d, f, _ := vppRig(t)
	nh := netip.MustParseAddr
	path := func(sw uint32, a string) []vppPath {
		return []vppPath{{SwIfIndex: sw, Type: vppPathNormal, Proto: vppNHIP4, NextHop: nh(a)}}
	}
	f.routes[vppKey{0, netip.MustParsePrefix("10.9.0.0/16")}] = &vppRoute{Prefix: netip.MustParsePrefix("10.9.0.0/16"), Paths: path(1, "10.1.0.2")} // right
	f.routes[vppKey{0, netip.MustParsePrefix("10.8.0.0/16")}] = &vppRoute{Prefix: netip.MustParsePrefix("10.8.0.0/16"), Paths: path(1, "10.1.0.2")} // stale
	f.routes[vppKey{0, netip.MustParsePrefix("10.7.0.0/16")}] = &vppRoute{Prefix: netip.MustParsePrefix("10.7.0.0/16"), Paths: path(1, "10.1.0.9")} // wrong
	// VPP's own: an attached prefix, a neighbour's host route, a local address
	f.routes[vppKey{0, netip.MustParsePrefix("10.1.0.0/24")}] = &vppRoute{Prefix: netip.MustParsePrefix("10.1.0.0/24"), Paths: []vppPath{{SwIfIndex: 1, Type: vppPathNormal, NextHop: netip.IPv4Unspecified()}}}
	f.routes[vppKey{0, netip.MustParsePrefix("10.1.0.2/32")}] = &vppRoute{Prefix: netip.MustParsePrefix("10.1.0.2/32"), Paths: path(1, "10.1.0.2")}
	f.routes[vppKey{0, netip.MustParsePrefix("10.1.0.1/32")}] = &vppRoute{Prefix: netip.MustParsePrefix("10.1.0.1/32"), Paths: []vppPath{{SwIfIndex: 1, Type: vppPathLocal}}}
	tee := &vppTeeFIB{inner: orderFIB{&[]string{}}, dp: d}
	for _, r := range []*Route{rt("10.9.0.0/16", "10.1.0.2", 5), rt("10.7.0.0/16", "10.1.0.2", 5), rt("10.6.0.0/16", "10.1.0.2", 5)} {
		_ = tee.Replace(r)
	}
	if err := d.connect(f); err != nil {
		t.Fatal(err)
	}
	d.sync()
	var got []string
	for k := range f.routes {
		got = append(got, k.Prefix.String())
	}
	slices.Sort(got)
	want := []string{"10.1.0.0/24", "10.1.0.1/32", "10.1.0.2/32", "10.6.0.0/16", "10.7.0.0/16", "10.9.0.0/16"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("VPP after reconcile %q, want %q", got, want)
	}
	if r := f.route(0, "10.7.0.0/16"); r.Paths[0].NextHop != nh("10.1.0.2") {
		t.Errorf("wrong route not corrected: %+v", r)
	}
	st := d.Status()
	if st.Unchanged != 1 || st.Removed != 1 || st.Added != 1 || st.InVPP != 3 {
		t.Errorf("reconcile %+v", st)
	}
	for _, op := range f.take() {
		if strings.Contains(op, "10.9.0.0/16") {
			t.Errorf("rewrote a route VPP had right: %s", op)
		}
	}

	// VPP restarts empty: everything comes back from the router's copy
	d.disconnect()
	if !f.closed {
		t.Error("API not closed")
	}
	g := newFakeVPP(f.pairs...)
	if err := d.connect(g); err != nil {
		t.Fatal(err)
	}
	d.sync()
	if len(g.routes) != 3 || d.Status().Added != 3 {
		t.Errorf("after restart %d routes, %+v", len(g.routes), d.Status())
	}
}

func TestVPPFIBInterfaces(t *testing.T) {
	d, f, _ := vppRig(t)
	p := netip.MustParsePrefix
	d.setIfaces(map[string]vppIfWant{"eth1": {Addrs: []netip.Prefix{p("10.1.0.1/24"), p("2001:db8:1::1/64")}, MTU: 9000}, "eth2": {Table: 1001, Addrs: []netip.Prefix{p("10.2.0.1/24")}}})
	if err := d.connect(f); err != nil {
		t.Fatal(err)
	}
	d.sync()
	if f.ip6In[1] != 0 || f.ip6In[2] != 1001 {
		t.Errorf("IPv6 enabled in tables %v, want the port's own", f.ip6In)
	}
	if !f.up[1] || !f.up[2] || f.tables[2] != 1001 || f.tables[1] != 0 || f.mtu[1] != 9000 || len(f.addrs[1]) != 2 || len(f.addrs[2]) != 1 {
		t.Fatalf("interfaces up %v tables %v mtu %v addrs %v", f.up, f.tables, f.mtu, f.addrs)
	}
	f.take()
	// an address change touches only that address
	d.setIfaces(map[string]vppIfWant{"eth1": {Addrs: []netip.Prefix{p("10.1.0.1/24"), p("10.1.1.1/24")}, MTU: 9000}, "eth2": {Table: 1001, Addrs: []netip.Prefix{p("10.2.0.1/24")}}})
	if got := f.take(); !reflect.DeepEqual(got, []string{"address del eth1 2001:db8:1::1/64", "address add eth1 10.1.1.1/24"}) {
		t.Errorf("address change %q", got)
	}
	// a VRF change clears the addresses, rebinds and adds them back
	d.setIfaces(map[string]vppIfWant{"eth1": {Addrs: []netip.Prefix{p("10.1.0.1/24"), p("10.1.1.1/24")}, MTU: 9000}, "eth2": {Table: 1002, Addrs: []netip.Prefix{p("10.2.0.1/24")}}})
	if f.tables[2] != 1002 || len(f.addrs[2]) != 1 || f.ip6In[2] != 1002 {
		t.Errorf("VRF change: table %d addrs %v IPv6 in %d ops %q", f.tables[2], f.addrs[2], f.ip6In[2], f.take())
	}
	// link-local multicast is accepted on each port in its table and handed to
	// the host (linux-cp punts it to the mirror); it follows a VRF change
	var got []string
	for k := range f.mfib {
		got = append(got, k)
	}
	slices.Sort(got)
	want := []string{
		"0 224.0.0.0/24 accept 1", "0 224.0.0.0/24 local 4294967295", "0 224.0.1.129/32 accept 1", "0 224.0.1.129/32 local 4294967295", "0 ff02::/16 accept 1", "0 ff02::/16 local 4294967295", "0 ff0e::181/128 accept 1", "0 ff0e::181/128 local 4294967295",
		"1001 224.0.0.0/24 local 4294967295", "1001 224.0.1.129/32 local 4294967295", "1001 ff02::/16 local 4294967295", "1001 ff0e::181/128 local 4294967295",
		"1002 224.0.0.0/24 accept 2", "1002 224.0.0.0/24 local 4294967295", "1002 224.0.1.129/32 accept 2", "1002 224.0.1.129/32 local 4294967295", "1002 ff02::/16 accept 2", "1002 ff02::/16 local 4294967295", "1002 ff0e::181/128 accept 2", "1002 ff0e::181/128 local 4294967295",
	}
	if !slices.Equal(got, want) {
		t.Errorf("mfib %q", got)
	}
}

func TestVPPLabelRoutes(t *testing.T) {
	port := func(i int) (string, bool) {
		n, ok := map[int]string{5: "eth1", 6: "eth2"}[i]
		return n, ok
	}
	nh := netip.MustParseAddr
	ws, why := vppLabelRoutes(&mplsFwdEntry{Label: 100, Paths: []lfibPath{{NextHop: nh("10.1.0.2"), Ifindex: 5, Out: []uint32{200}}}}, port)
	if why != "" || len(ws) != 2 || !ws[0].EOS || ws[1].EOS || !slices.Equal(ws[0].Paths[0].Labels, []uint32{200}) {
		t.Errorf("swap %+v %q", ws, why)
	}
	// PHP: the end-of-stack entry pops to IP, the other keeps the stack below
	ws, _ = vppLabelRoutes(&mplsFwdEntry{Label: 101, Paths: []lfibPath{{NextHop: nh("10.1.0.2"), Ifindex: 5, Out: []uint32{ldpImplicitNull}}}}, port)
	if len(ws[0].Paths[0].Labels) != 0 || !slices.Equal(ws[1].Paths[0].Labels, []uint32{ldpImplicitNull}) {
		t.Errorf("php %+v", ws)
	}
	// the kernel pops VPN labels (one label for IPv4 and IPv6) and forwards
	// what is not through a VPP port
	lo := func(int) (string, bool) { return "lo", false }
	if ws, _ = vppLabelRoutes(&mplsFwdEntry{Label: 16001, Paths: []lfibPath{{Ifindex: 1}}}, lo); !reflect.DeepEqual(ws, vppOwnLabel) {
		t.Errorf("the router's own SID: %+v", ws)
	}
	ws, _ = vppLabelRoutes(&mplsFwdEntry{Label: 1000, VRF: "red", VRFTable: 1001}, port)
	if !reflect.DeepEqual(ws, vppKernelLabel) {
		t.Errorf("vpn %+v", ws)
	}
	if ws, why := vppLabelRoutes(&mplsFwdEntry{Label: 102, Paths: []lfibPath{{NextHop: nh("10.9.0.2"), Ifindex: 9}}}, port); why != "" || !reflect.DeepEqual(ws, vppKernelLabel) {
		t.Errorf("kernel link: %+v %q", ws, why)
	}
}

// The label table programs VPP through the same mirror as the eBPF maps, and
// fills a VPP that has (re)started from it.
func TestMPLSFwdVPP(t *testing.T) {
	d, f, _ := vppRig(t)
	fw, log, _, dp := newFwdRig(t)
	mk := func(p *mplsAccelPlan) (mplsAccel, error) { return newVPPMPLS(p, d) }
	plan := &mplsAccelPlan{VPP: true, Entries: mplsDefaultEntries, Ifaces: []mplsIfPlan{{Iface: "eth1", Backend: "vpp", VPPName: "eth1"}}}
	fw.configure(mplsBackendVPP, plan)
	if st := fw.Status(false); st.Active || !strings.Contains(st.Reason, "VPP is not running") {
		t.Errorf("without VPP: %+v", st)
	}
	_ = dp.Replace(100, []lfibPath{{NextHop: netip.MustParseAddr("10.1.0.2"), Ifindex: 5, Out: []uint32{200}}})
	_ = dp.Replace(101, []lfibPath{{NextHop: netip.MustParseAddr("10.9.0.2"), Ifindex: 9, Out: []uint32{201}}})
	_ = fw.popToVRF(1000, 9, 1001, "red", true)
	if !slices.Contains(log.ops, "kernel set 100") {
		t.Errorf("kernel not programmed: %q", log.ops)
	}
	if err := d.connect(f); err != nil {
		t.Fatal(err)
	}
	fw.setVPP(mk)
	if !f.mplsOn[1] {
		t.Error("MPLS not enabled on eth1")
	}
	if r := f.mpls["100/true"]; r == nil || r.Paths[0].SwIfIndex != 1 || !slices.Equal(r.Paths[0].Labels, []uint32{200}) {
		t.Errorf("label 100 eos %+v", r)
	}
	if f.mpls["100/false"] == nil {
		t.Error("label 100 non-eos missing")
	}
	// to the kernel with the label kept, out of the main table's door
	if r := f.mpls["1000/true"]; r == nil || r.Paths[0].SwIfIndex != 11 || r.Paths[0].NextHop != vppKernelNH4 || !slices.Equal(r.Paths[0].Labels, []uint32{1000}) {
		t.Errorf("VPN label %+v", r)
	}
	if r := f.mpls["101/false"]; r == nil || r.Paths[0].SwIfIndex != 11 || !slices.Equal(r.Paths[0].Labels, []uint32{101}) {
		t.Errorf("label through a kernel link %+v", r)
	}
	st := fw.Status(true)
	if !st.Active || st.Entries != 3 || st.Ineligible != 0 {
		t.Errorf("status %+v", st)
	}
	// a change replaces in place: no delete first
	f.take()
	_ = dp.Replace(100, []lfibPath{{NextHop: netip.MustParseAddr("10.1.0.2"), Ifindex: 5, Out: []uint32{202}}})
	if got := f.take(); !reflect.DeepEqual(got, []string{"mpls add 100 eos=true", "mpls add 100 eos=false"}) {
		t.Errorf("replace %q", got)
	}
	// VPP reports an error: the label is taken out, not left half-written
	f.fail["mpls add 100 eos=false"] = vppErrno(-68)
	_ = dp.Replace(100, []lfibPath{{NextHop: netip.MustParseAddr("10.1.0.2"), Ifindex: 5, Out: []uint32{203}}})
	if f.mpls["100/true"] != nil {
		t.Error("half-written label left in VPP")
	}
	delete(f.fail, "mpls add 100 eos=false")
	// a VPP restart: the new one is programmed from the mirror
	g := newFakeVPP(f.pairs...)
	if err := d.connect(g); err != nil {
		t.Fatal(err)
	}
	fw.setVPP(mk)
	if g.mpls["1000/true"] == nil || !g.mplsOn[1] {
		t.Errorf("refill: %v", slices.Collect(maps.Keys(g.mpls)))
	}
	_ = dp.Delete(1000)
	_ = fw.popToVRF(1000, 9, 1001, "red", false)
	if g.mpls["1000/true"] != nil {
		t.Error("VPN label not deleted")
	}
}

// A port in kernel mode is cross-connected with its tap and has nothing else
// in VPP; routes through it go to the kernel through another port's mirror.
// Back in VPP mode, it gets its addresses again.
func TestVPPFIBKernelMode(t *testing.T) {
	d, f, _ := vppRig(t)
	p := netip.MustParsePrefix
	d.setIfaces(map[string]vppIfWant{"eth1": {Addrs: []netip.Prefix{p("10.1.0.1/24")}}, "eth2": {Kernel: "NAT", Addrs: []netip.Prefix{p("10.2.0.1/24")}}})
	if err := d.connect(f); err != nil {
		t.Fatal(err)
	}
	tee := &vppTeeFIB{inner: orderFIB{&[]string{}}, dp: d}
	_ = tee.Replace(rt("10.20.0.0/16", "10.2.0.2", 6)) // through the kernel-mode port
	_ = tee.Replace(rt("10.10.0.0/16", "10.1.0.2", 5))
	_ = tee.Replace(rt("10.30.0.0/16", "", 9)) // out of a device VPP does not have, as a VRF's
	d.sync()
	if r := f.route(0, "10.30.0.0/16"); r == nil || r.Paths[0].SwIfIndex != 11 || r.Paths[0].NextHop != vppKernelNH4 {
		t.Errorf("route through a kernel device %+v", r)
	}
	_ = tee.Delete(rt("10.30.0.0/16", "", 9))
	d.sync()
	if f.xc[2] != 12 || f.xc[12] != 2 || len(f.addrs[2]) != 0 || f.xc[1] != 0 {
		t.Errorf("kernel mode: xc %v addrs %v", f.xc, f.addrs)
	}
	if r := f.route(0, "10.20.0.0/16"); r == nil || r.Paths[0].SwIfIndex != 11 || r.Paths[0].NextHop != vppKernelNH4 {
		t.Errorf("route through a kernel-mode port %+v", r)
	}
	if r := f.route(0, "10.10.0.0/16"); r == nil || r.Paths[0].SwIfIndex != 1 {
		t.Errorf("VPP route %+v", r)
	}
	if st := d.Status(); st.Modes["eth2"] != "NAT" || st.ToKernel != 1 || st.Wanted != 1 {
		t.Errorf("status %+v", st)
	}
	// UDP, BFD's ports and IPv4 ICMP are punted, LLDP and LACP too; VPP's RAs are off; packets
	// with IP options from the mirror leave through the port
	for _, want := range []string{"type 0 v6 0 proto 17 port 65535", "type 0 v6 1 proto 17 port 65535", "type 0 v6 0 proto 17 port 3784", "ethertype 0x88cc", "ethertype 0x8809", "osi 0x83", "options from 11 to 1"} {
		if !slices.Contains(f.punts, want) {
			t.Errorf("punts %q lack %q", f.punts, want)
		}
	}
	if !f.raOff[1] {
		t.Error("VPP's router advertisements not suppressed")
	}
	// eth2 back to VPP: the cross-connect goes, the address and the VPP path come back
	d.setIfaces(map[string]vppIfWant{"eth1": {Addrs: []netip.Prefix{p("10.1.0.1/24")}}, "eth2": {Addrs: []netip.Prefix{p("10.2.0.1/24")}}})
	d.sync()
	if len(f.xc) != 0 || len(f.addrs[2]) != 1 {
		t.Errorf("back to VPP: xc %v addrs %v", f.xc, f.addrs)
	}
	// leaving L2 mode cleared the tap's accept-all flag in VPP, which dropped every
	// frame Linux sent through the mirror (lab/vpp/services.sh): it is set again
	if !f.promisc[12] {
		t.Errorf("back to VPP: eth2's tap not promiscuous again: %v", f.promisc)
	}
	if r := f.route(0, "10.20.0.0/16"); r == nil || r.Paths[0].SwIfIndex != 2 {
		t.Errorf("route rewritten after the mode change: %+v", r)
	}
	// the door moves when its port leaves VPP: eth2 takes over
	d.setIfaces(map[string]vppIfWant{"eth1": {Kernel: "PIM (multicast forwarding)"}, "eth2": {Addrs: []netip.Prefix{p("10.2.0.1/24")}}})
	d.sync()
	if r := f.route(0, "10.10.0.0/16"); r == nil || r.Paths[0].SwIfIndex != 12 {
		t.Errorf("door after eth1 left VPP: %+v", r)
	}
	if f.neigh["11 169.254.255.254 02:00:00:00:00:01"] || !f.neigh["12 169.254.255.254 02:00:00:00:00:02"] {
		t.Errorf("door neighbours %v", f.neigh)
	}
}

// A subnet leaked to another table (a static nexthop-vrf route, on-link) is a lookup in
// the port's table, never an attached path there: VPP copies unresolved neighbours
// for those, and crashes when the route goes.
func TestVPPFIBOnLinkLeak(t *testing.T) {
	d, f, log := vppRig(t)
	p := netip.MustParsePrefix
	if err := d.connect(f); err != nil {
		t.Fatal(err)
	}
	red := func(addrs ...netip.Prefix) {
		d.setIfaces(map[string]vppIfWant{"eth1": {Addrs: []netip.Prefix{p("10.1.0.1/24")}}, "eth2": {Table: 1001, Addrs: addrs}})
		d.sync()
	}
	red(p("10.2.0.1/24"), p("2001:db8:2::1/64"))
	main := &vppTeeFIB{inner: orderFIB{log}, dp: d}
	vrf := &vppTeeFIB{inner: orderFIB{log}, dp: d, table: 1001}
	for _, r := range []*Route{rt("10.2.0.0/24", "", 6), rt("10.2.0.7/32", "", 6), rt("2001:db8:2::/64", "", 6), rt("10.20.0.0/16", "", 6), rt("10.21.0.0/16", "10.2.0.9", 6)} {
		_ = main.Replace(r)
	}
	_ = vrf.Replace(rt("10.1.0.0/24", "", 5))  // the other way
	_ = vrf.Replace(rt("10.30.0.0/16", "", 6)) // on-link in its own table: a normal attached path
	d.sync()
	lookup := func(table uint32, prefix string, in uint32) {
		t.Helper()
		r := f.route(table, prefix)
		if r == nil || len(r.Paths) != 1 || r.Paths[0].SwIfIndex != vppNoIf || r.Paths[0].TableID != in || r.Paths[0].NextHop.IsValid() && !r.Paths[0].NextHop.IsUnspecified() {
			t.Errorf("table %d %s: %+v, want a lookup in table %d", table, prefix, r, in)
		}
	}
	lookup(0, "10.2.0.0/24", 1001)
	lookup(0, "10.2.0.7/32", 1001)
	lookup(0, "2001:db8:2::/64", 1001)
	lookup(1001, "10.1.0.0/24", 0)
	// not a subnet of the port: the VRF's table has no route for it, the kernel does it
	if r := f.route(0, "10.20.0.0/16"); r == nil || r.Paths[0].SwIfIndex != 11 {
		t.Errorf("on-link prefix outside the port's subnets: %+v", r)
	}
	if r := f.route(0, "10.21.0.0/16"); r == nil || r.Paths[0].SwIfIndex != 2 {
		t.Errorf("leak with a next hop: %+v", r)
	}
	if r := f.route(1001, "10.30.0.0/16"); r == nil || r.Paths[0].SwIfIndex != 2 {
		t.Errorf("on-link in the port's own table: %+v", r)
	}
	if st := d.Status(); st.ToKernel != 1 || st.Failed != 0 {
		t.Errorf("status %+v", st)
	}
	// the port's subnet changes: the routes follow
	red(p("10.20.0.1/16"))
	lookup(0, "10.20.0.0/16", 1001)
	if r := f.route(0, "10.2.0.0/24"); r == nil || r.Paths[0].SwIfIndex != 11 {
		t.Errorf("subnet gone from the port: %+v", r)
	}
}

// Subnets of interfaces reach VPP: those of kernel interfaces (a loopback, a
// tunnel) go to the kernel, those of VPP ports are VPP's own.
func TestVPPFIBConnected(t *testing.T) {
	d, f, _ := vppRig(t)
	if err := d.connect(f); err != nil {
		t.Fatal(err)
	}
	tee := &vppTeeFIB{inner: orderFIB{&[]string{}}, dp: d}
	var cf connectedFIB = tee
	cf.connected(&Route{Prefix: netip.MustParsePrefix("172.16.0.0/24"), Ifindex: 9, Proto: "connected"}, true)
	cf.connected(&Route{Prefix: netip.MustParsePrefix("10.1.0.0/24"), Ifindex: 5, Proto: "connected"}, true)
	d.sync()
	if r := f.route(0, "172.16.0.0/24"); r == nil || r.Paths[0].SwIfIndex != 11 {
		t.Errorf("loopback subnet %+v", r)
	}
	if f.route(0, "10.1.0.0/24") != nil {
		t.Error("a port's own subnet was written")
	}
	if st := d.Status(); st.PortOwn != 1 || st.ToKernel != 1 || st.InVPP != 1 {
		t.Errorf("status %+v", st)
	}
	// a route of another protocol replaces it; removing the subnet leaves it
	cf.connected(&Route{Prefix: netip.MustParsePrefix("172.16.0.0/24")}, false)
	d.sync()
	if f.route(0, "172.16.0.0/24") != nil {
		t.Error("withdrawn subnet stayed")
	}
	_ = tee.Replace(rt("10.30.0.0/16", "10.1.0.2", 5))
	cf.connected(&Route{Prefix: netip.MustParsePrefix("10.30.0.0/16")}, false) // not a subnet: no effect
	d.sync()
	if f.route(0, "10.30.0.0/16") == nil {
		t.Error("a non-connected route was removed")
	}
}

// While a port has no link, its subnet is a protocol's route through another port. When that
// route goes, the port's address is set again: VPP forgets the source of its ARP requests.
func TestVPPFIBSubnetResetsAddress(t *testing.T) {
	d, f, _ := vppRig(t)
	p := netip.MustParsePrefix
	d.setIfaces(map[string]vppIfWant{"eth1": {Addrs: []netip.Prefix{p("10.1.0.1/24"), p("10.1.9.1/24"), p("2001:db8:1::1/64")}}, "eth2": {Table: 1001, Addrs: []netip.Prefix{p("10.1.0.1/24")}}})
	if err := d.connect(f); err != nil {
		t.Fatal(err)
	}
	d.sync()
	for _, c := range []struct{ net, addr string }{{"10.1.0.0/24", "10.1.0.1/24"}, {"2001:db8:1::/64", "2001:db8:1::1/64"}} {
		k := vppKey{0, p(c.net)}
		d.mu.Lock()
		d.have[k] = &vppRouteWant{Paths: []vppPathWant{{Port: "eth1"}}}
		ops, after := d.routeOps(k, nil, nil)
		d.mu.Unlock()
		var got []string
		for _, o := range ops {
			got = append(got, o.Desc)
		}
		if len(got) != 3 || len(after) != 3 || got[1] != "address reset eth1 "+c.addr+" add=false" || got[2] != "address reset eth1 "+c.addr+" add=true" {
			t.Errorf("%s: %q", c.net, got)
		}
		d.mu.Lock()
		delete(d.have, k)
		d.mu.Unlock()
	}
	// any other route leaves the addresses alone
	tee := &vppTeeFIB{inner: orderFIB{&[]string{}}, dp: d}
	_ = tee.Replace(rt("10.30.0.0/16", "10.1.0.2", 5))
	d.sync()
	f.take()
	_ = tee.Delete(rt("10.30.0.0/16", "10.1.0.2", 5))
	d.sync()
	if got := f.take(); slices.ContainsFunc(got, func(s string) bool { return strings.HasPrefix(s, "address") }) {
		t.Errorf("addresses touched: %q", got)
	}
}

// A subnet the RIB learned before VPP's ports were configured (a loopback's,
// found while VPP was still starting) reaches VPP when the RIB reinstalls.
func TestVPPFIBConnectedBeforeStart(t *testing.T) {
	d, f, _ := vppRig(t)
	d.configure(nil)
	m := newMainRIB(&vppTeeFIB{inner: orderFIB{&[]string{}}, dp: d})
	m.Replace("connected", map[netip.Prefix]*Route{
		netip.MustParsePrefix("172.16.0.0/24"): {Prefix: netip.MustParsePrefix("172.16.0.0/24"), Proto: "connected", Ifindex: 9, Distance: distConnected},
	})
	d.configure([]string{"eth1", "eth2"})
	if err := d.connect(f); err != nil {
		t.Fatal(err)
	}
	d.sync()
	if f.route(0, "172.16.0.0/24") != nil {
		t.Fatal("VPP had the subnet before the replay")
	}
	m.Reinstall(func(*Route) bool { return true })
	d.sync()
	if r := f.route(0, "172.16.0.0/24"); r == nil || r.Paths[0].SwIfIndex != 11 {
		t.Errorf("loopback subnet after reinstall: %+v", r)
	}
}
