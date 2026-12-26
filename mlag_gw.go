package main

// "peer-gateway" of a vPC domain. A device sends a routed packet to the MAC address of the
// router it knows as its gateway, on whichever link its port-channel picks: half of them
// arrive at the other router, which would pass them on over the peer link. With
// peer-gateway that router routes them itself. A classifier on the ingress of the switch's
// ports writes this router's address of the VLAN in the place of the other one's.
//
// What is for the other router itself (its addresses, link-local ones, ARP) goes to it as before.
// The maps are filled from what the other router tells, and stay as they are when it is gone:
// hosts keep its address in their ARP tables for a while.

import (
	"cmp"
	"context"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"sync"
	"time"
)

const (
	vpcGwPrio  = 0x0c00 // after the LAN guard, which looks at the frame as it came
	vpcGwMACs  = 0
	vpcGwPVID  = 1
	vpcGwAddrs = 2

	vpcMaxGateways = 8192
	vpcMaxGwAddrs  = 8192
	vpcTrackWait   = time.Second // so that each has heard of the other one's when both fail
)

var vpcGwMaps = []guardMapDef{
	{"vpc_gw_mac", 1, 8, 8, vpcMaxGateways, 1},
	{"vpc_gw_pvid", 1, 4, 4, 4096, 1},
	{"vpc_gw_addr", 1, 16, 4, vpcMaxGwAddrs, 1},
}

// vpcGwPort is a port whose frames are looked at.
type vpcGwPort struct {
	Name string
	PVID int // the VLAN of a frame without a tag, 0: none
}

// vpcGateway is a MAC address a router routes for in a VLAN.
type vpcGateway struct {
	VLAN int    `json:"vlan"`
	MAC  string `json:"mac"`
	// Virtual: of VRRP or HSRP
	Virtual bool `json:"virtual,omitempty"`
}

type vpcGatewayMsg struct {
	Own   []vpcGateway `json:"own"`
	Addrs []netip.Addr `json:"addrs"` // its own addresses there
}

func (m *vpcGatewayMsg) check() error {
	if m == nil {
		return nil
	}
	if len(m.Own) > vpcMaxGateways || len(m.Addrs) > vpcMaxGwAddrs {
		return errors.New("too many gateway addresses")
	}
	for _, g := range m.Own {
		if hw, err := net.ParseMAC(g.MAC); err != nil || len(hw) != 6 || hw[0]&1 != 0 || g.VLAN < 1 || g.VLAN > 4094 {
			return errors.New("bad gateway address")
		}
	}
	return nil
}

// fhrpMACs are the virtual MAC addresses VRRP and HSRP hold now, by their interface.
var fhrpMACs struct {
	sync.Mutex
	m map[fhrpMAC][]netip.Addr
}

type fhrpMAC struct {
	Dev string
	MAC [6]byte
	V6  bool
}

func fhrpNoteMAC(dev string, mac net.HardwareAddr, v6 bool, addrs []netip.Addr, held bool) {
	if len(mac) != 6 {
		return
	}
	fhrpMACs.Lock()
	defer fhrpMACs.Unlock()
	k := fhrpMAC{dev, [6]byte(mac), v6}
	if !held {
		delete(fhrpMACs.m, k)
		return
	}
	if fhrpMACs.m == nil {
		fhrpMACs.m = map[fhrpMAC][]netip.Addr{}
	}
	fhrpMACs.m[k] = slices.Clone(addrs)
}

// vpcOwnMACs are the addresses this router routes for: of its VLAN interfaces that are up,
// by VLAN, then the virtual ones it holds. svis are the interfaces by their index, virtual
// the IP addresses of the latter.
func vpcOwnMACs() (out []vpcGateway, svis map[int]bool, virtual []netip.Addr) {
	up, seen := map[string]int{}, map[vpcGateway]bool{}
	svis = map[int]bool{}
	add := func(vlan int, mac net.HardwareAddr, virtual bool) {
		if k := (vpcGateway{VLAN: vlan, MAC: mac.String()}); !seen[k] {
			seen[k] = true
			k.Virtual = virtual
			out = append(out, k)
		}
	}
	ifs, _ := net.Interfaces()
	for _, i := range ifs {
		x := sviRE.FindStringSubmatch(i.Name)
		if x == nil || len(i.HardwareAddr) != 6 || i.Flags&net.FlagUp == 0 {
			continue
		}
		up[i.Name], svis[i.Index] = atoi(x[1]), true
		add(atoi(x[1]), i.HardwareAddr, false)
	}
	fhrpMACs.Lock()
	defer fhrpMACs.Unlock()
	for k, as := range fhrpMACs.m {
		if v := up[k.Dev]; v != 0 {
			add(v, k.MAC[:], true)
			virtual = append(virtual, as...)
		}
	}
	slices.SortFunc(out, func(a, b vpcGateway) int { return cmp.Or(cmp.Compare(a.VLAN, b.VLAN), strings.Compare(a.MAC, b.MAC)) })
	return out, svis, virtual
}

// vpcOwnGateways is what the other router is told.
func vpcOwnGateways() *vpcGatewayMsg {
	macs, svis, addrs := vpcOwnMACs()
	m := &vpcGatewayMsg{Own: append([]vpcGateway{}, macs...), Addrs: append([]netip.Addr{}, addrs...)}
	for i, as := range addrsByIndex() {
		if svis[i] {
			m.Addrs = append(m.Addrs, as...)
		}
	}
	slices.SortFunc(m.Addrs, netip.Addr.Compare)
	m.Addrs = slices.Compact(m.Addrs)
	m.Own, m.Addrs = m.Own[:min(len(m.Own), vpcMaxGateways)], m.Addrs[:min(len(m.Addrs), vpcMaxGwAddrs)]
	return m
}

// vpcGwTables are the contents of the maps: which address becomes which in a VLAN.
func vpcGwTables(own, peer *vpcGatewayMsg, ports []vpcGwPort, index func(string) int) [3]map[string][]byte {
	out := [3]map[string][]byte{{}, {}, {}}
	if own == nil || peer == nil {
		return out
	}
	mine, all := map[int]net.HardwareAddr{}, map[vpcGateway]bool{}
	for _, g := range own.Own {
		all[vpcGateway{VLAN: g.VLAN, MAC: g.MAC}] = true
		if hw, _ := net.ParseMAC(g.MAC); !g.Virtual { // a virtual one may leave
			mine[g.VLAN] = hw
		}
	}
	for _, g := range peer.Own {
		hw, _ := net.ParseMAC(g.MAC)
		if m := mine[g.VLAN]; m != nil && len(hw) == 6 && !all[vpcGateway{VLAN: g.VLAN, MAC: g.MAC}] {
			key := append(binary.NativeEndian.AppendUint16(nil, uint16(g.VLAN)), hw...)
			out[vpcGwMACs][string(key)] = append(slices.Clone([]byte(m)), 0, 0)
		}
	}
	for _, p := range ports {
		if i := index(p.Name); i != 0 && p.PVID != 0 {
			out[vpcGwPVID][string(binary.NativeEndian.AppendUint32(nil, uint32(i)))] = binary.NativeEndian.AppendUint32(nil, uint32(p.PVID))
		}
	}
	for _, a := range peer.Addrs {
		b := a.As16()
		out[vpcGwAddrs][string(b[:])] = []byte{1, 0, 0, 0}
	}
	return out
}

func vpcGwProgram(fds []int) *bpfAsm {
	const (
		eth = -16
		key = -24
		val = -32
		ip  = -48
		v32 = -56
	)
	a := newBPFAsm()
	load := func(off int32, buf int16, n int32) {
		a.movX(r1, r6)
		a.movK(r2, off)
		a.movX(r3, rFP)
		a.addK(r3, int32(buf))
		a.movK(r4, n)
		a.call(fnSkbLoadBytes)
		a.jK(bpfJNE, r0, 0, "pass")
	}
	lookup := func(m int, buf int16) {
		a.ldMapFD(r1, fds[m])
		a.movX(r2, rFP)
		a.addK(r2, int32(buf))
		a.call(fnMapLookup)
	}
	half := func(b ...byte) int32 { return int32(binary.NativeEndian.Uint16(b)) }
	a.movX(r6, r1)
	load(0, eth, 14)
	a.ldx(bpfH, r7, rFP, eth+12)
	a.jK(bpfJEQ, r7, half(0x08, 0), "ip")
	a.jK(bpfJNE, r7, half(0x86, 0xdd), "pass")
	a.label("ip")
	a.ldx(bpfW, r8, r6, skbVlanTCI)
	a.andK(r8, 0xfff)
	a.ldx(bpfW, r2, r6, skbVlanPresent)
	a.jK(bpfJEQ, r2, 0, "untagged")
	a.jK(bpfJNE, r8, 0, "vlan")
	a.label("untagged")
	a.ldx(bpfW, r2, r6, skbIfindex)
	a.stx(bpfW, rFP, v32, r2)
	lookup(vpcGwPVID, v32)
	a.jK(bpfJEQ, r0, 0, "pass")
	a.ldx(bpfW, r8, r0, 0)
	a.label("vlan")
	a.stx(bpfH, rFP, key, r8)
	for i := int16(0); i < 6; i += 2 {
		a.ldx(bpfH, r2, rFP, eth+i)
		a.stx(bpfH, rFP, key+2+i, r2)
	}
	lookup(vpcGwMACs, key)
	a.jK(bpfJEQ, r0, 0, "pass")
	a.ldx(bpfW, r2, r0, 0)
	a.stx(bpfW, rFP, val, r2)
	a.ldx(bpfW, r2, r0, 4)
	a.stx(bpfW, rFP, val+4, r2)
	a.jK(bpfJNE, r7, half(0x08, 0), "v6")
	a.st(bpfW, rFP, ip, 0)
	a.st(bpfW, rFP, ip+4, 0)
	a.st(bpfH, rFP, ip+8, 0)
	a.st(bpfH, rFP, ip+10, -1)
	load(14+16, ip+12, 4)
	a.ja("mine")
	a.label("v6")
	load(14+24, ip, 16)
	a.ldx(bpfB, r2, rFP, ip)
	a.jK(bpfJNE, r2, 0xfe, "mine")
	a.ldx(bpfB, r2, rFP, ip+1)
	a.andK(r2, 0xc0)
	a.jK(bpfJEQ, r2, 0x80, "pass") // link-local
	a.label("mine")
	lookup(vpcGwAddrs, ip)
	a.jK(bpfJNE, r0, 0, "pass")
	a.movX(r1, r6)
	a.movK(r2, 0)
	a.movX(r3, rFP)
	a.addK(r3, val)
	a.movK(r4, 6)
	a.movK(r5, 0)
	a.call(fnSkbStoreBytes)
	a.label("pass")
	a.movK(r0, tcActUnspec)
	a.exit()
	return a
}

func vpcGwPrograms() []tcProg {
	return []tcProg{{"bgpr_vpc_gw", false, vpcGwPrio, vpcGwProgram}}
}

// vpcGwPorts are the switch's ports, except the peer link and those where a frame's VLAN is
// not the configured one.
func vpcGwPorts(c *Config, link string) (out []vpcGwPort) {
	closed := dot1xEnforced(c)
	for i := range c.L2.Ports {
		p := &c.L2.Ports[i]
		if !p.isSwitchport() || p.pvlan() || p.Name == link || slices.Contains(closed, p.Name) {
			continue
		}
		v := p.access()
		if p.Mode == "trunk" {
			v = p.native()
		}
		out = append(out, vpcGwPort{p.Name, v})
	}
	return out
}

// ---------------------------------------------------------------- the worker

// vpcGwWorker is what the worker knows of the kernel, and what it told the other router.
type vpcGwWorker struct {
	be      tcBackend
	ports   tcPorts
	tables  [3]tcTable
	swept   bool // what a run before this one left is gone
	told    *vpcGatewayMsg
	session uint64
}

// gateways tells the other router this one's addresses, and keeps the classifier in place.
func (x *vpcRuntime) gateways(ctx context.Context) {
	w := vpcGwWorker{tables: [3]tcTable{{m: vpcGwMACs}, {m: vpcGwPVID}, {m: vpcGwAddrs}}}
	defer func() {
		if w.be != nil {
			w.be.Close() // the classifiers stay: vpcGwRemove takes them away
		}
	}()
	var warned time.Time
	for x.pause(ctx, vpcPokeGateway, time.Second) {
		if err := w.step(x); err != nil && time.Since(warned) > time.Minute {
			warned = time.Now()
			x.log.Warn("vpc: peer-gateway does not work on every port", "err", err)
		}
	}
}

func (w *vpcGwWorker) step(x *vpcRuntime) error {
	p := x.planNow()
	own := &vpcGatewayMsg{Own: []vpcGateway{}, Addrs: []netip.Addr{}}
	if p.PeerGateway {
		own = x.own()
	}
	if s := x.core.syncedIn(); s != w.session || s != 0 && !reflect.DeepEqual(own, w.told) {
		w.session, w.told = s, own
		x.core.sendGateways(own)
	}
	want := map[string]bool{}
	if p.PeerGateway {
		for _, g := range p.GwPorts {
			want[g.Name] = true
		}
	}
	if len(want) == 0 && w.swept && len(w.ports.index) == 0 {
		return nil
	}
	peer := x.core.peerGateways()
	if p.PeerGateway && peer == nil {
		return nil // what a run before this one left knows more
	}
	if w.be == nil {
		b, err := x.openTC()
		if err != nil {
			return err
		}
		if err := b.Load(vpcGwMaps, vpcGwPrograms()); err != nil {
			b.Close()
			return err
		}
		w.be = b
	}
	// before the ports: a program of a run before this one has maps of its own
	for i, t := range vpcGwTables(own, peer, p.GwPorts, w.be.Index) {
		if err := w.tables[i].sync(w.be, t); err != nil {
			return err
		}
	}
	if !w.swept {
		w.swept = true
		w.be.Sweep(0, want)
	}
	var errs []error
	for _, err := range w.ports.sync(w.be, want, true) {
		if !errors.Is(err, errNoIface) {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// vpcGwRemove takes the classifier off every port.
func (x *vpcRuntime) vpcGwRemove() {
	be, err := x.openTC()
	if err != nil {
		return
	}
	defer be.Close()
	if be.Load(vpcGwMaps, vpcGwPrograms()) == nil {
		be.Sweep(0, nil)
	}
}

func (c *vpcCore) sendGateways(m *vpcGatewayMsg) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.synced {
		c.out = append(c.out, vpcMsg{Gateway: m})
	}
}

// syncedIn is the number of the session in which both know each other's state, or 0.
func (c *vpcCore) syncedIn() uint64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.synced {
		return 0
	}
	return c.sessions
}

func (c *vpcCore) peerGateways() *vpcGatewayMsg {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.gateway
}

// setTrack takes the state of the domain's track object.
func (c *vpcCore) setTrack(down bool, now time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.trackDown == down {
		return
	}
	c.trackDown, c.trackAt = down, now
	if down {
		c.note(now, "track %d is down", c.plan.Track)
	} else {
		c.note(now, "the track object is up")
	}
	if c.sentFull {
		c.out = append(c.out, vpcMsg{Track: &down})
	}
}

// offTrack is why a leg is left to the other router: this one has lost what "track" stands
// for, and the other one has not.
func (c *vpcCore) offTrack(l *vpcLegState, now time.Time) string {
	if c.trackDown && !c.peerTrack && c.synced && l.peer == vpcOpen && now.Sub(c.trackAt) >= vpcTrackWait {
		return "track is down, and the other router carries it"
	}
	return ""
}
