package main

import (
	"bytes"
	"encoding/binary"
	"math/rand/v2"
	"net/netip"
	"strconv"
	"testing"
)

// The eBPF MPLS fast path run in the interpreter (bpf_interp_test.go) against a
// fake FIB, on every platform. mpls_bpf_linux_test.go runs the same program in
// the kernel.

const (
	vmLFIB = iota + 200
	vmMStats
	vmLCnt
	vmEgress
	vmECnt
)

var (
	macRouter = []byte{0x02, 0, 0, 0, 0, 0x01}
	macPeer   = []byte{0x02, 0, 0, 0, 0, 0x99}
)

func ifMAC(i int) []byte  { return []byte{0x02, 0, 0, 0, 1, byte(i)} }
func nbrMAC(i int) []byte { return []byte{0x02, 0, 0, 0, 2, byte(i)} }

// fakeFib is a FIB for bpf_fib_lookup: connected routes and neighbours per
// interface, VRF tables keyed by the VRF device.
type fakeFib struct {
	routes []fakeRoute
	nbrs   map[netip.Addr]int // address -> interface with a resolved neighbour
	mtu    map[int]int
	calls  int
}

type fakeRoute struct {
	table  int // 0 main, else the VRF device
	prefix netip.Prefix
	dev    int
	gw     netip.Addr
	local  bool
}

func (f *fakeFib) lookup(p []byte, flags int64) int64 {
	f.calls++
	ifindex := int(binary.NativeEndian.Uint32(p[8:]))
	var dst netip.Addr
	switch p[0] {
	case 2:
		dst = netip.AddrFrom4([4]byte(p[32:36]))
	case 10:
		dst = netip.AddrFrom16([16]byte(p[32:48]))
	default:
		return 4
	}
	table := 0
	if flags&bpfFibOutput == 0 {
		table = ifindex // input lookups here are always in a VRF's table
	}
	var best *fakeRoute
	for i := range f.routes {
		r := &f.routes[i]
		if r.table != table || !r.prefix.Contains(dst) || flags&bpfFibOutput != 0 && r.dev != ifindex {
			continue
		}
		if best == nil || r.prefix.Bits() > best.prefix.Bits() {
			best = r
		}
	}
	if best == nil {
		return 2 // unreachable
	}
	if best.local {
		return 4 // not forwarded
	}
	if tot := int(binary.NativeEndian.Uint16(p[6:])); tot > f.mtu[best.dev] {
		return fibFragNeeded
	}
	binary.NativeEndian.PutUint32(p[8:], uint32(best.dev))
	if best.gw.IsValid() {
		dst = best.gw
		copy(p[32:], dst.AsSlice())
	}
	if f.nbrs[dst] != best.dev {
		return fibNoNeigh
	}
	copy(p[52:58], ifMAC(best.dev))
	copy(p[58:64], nbrMAC(best.dev))
	return 0
}

// mplsVM is the program with its maps in the interpreter.
type mplsVM struct {
	t    *testing.T
	vm   *bpfVM
	fib  *fakeFib
	code map[mplsProgKey][]byte
}

func newMPLSVM(t *testing.T) *mplsVM {
	m := &mplsVM{t: t, code: map[mplsProgKey][]byte{}}
	m.fib = &fakeFib{nbrs: map[netip.Addr]int{}, mtu: map[int]int{}}
	m.vm = &bpfVM{maps: map[int]*vmMap{
		vmLFIB:   newVMHash(4, mplsEntrySize),
		vmMStats: newVMArray(mplsStatCount, 8),
		vmLCnt:   newVMArray(64, mplsLCntSize),
		vmEgress: newVMHash(4, 8),
		vmECnt:   newVMArray(mplsEgressSlots, 8),
	}, fib: m.fib.lookup}
	for _, fd := range []int{vmMStats, vmLCnt, vmECnt} {
		m.vm.maps[fd].typ = 6
	}
	// two core links and a customer link, all usable for redirects
	for _, i := range []int{2, 3, 7} {
		m.link(i, mplsEgressAny|mplsEgressNative)
		m.fib.mtu[i] = 1500
	}
	m.fib.routes = []fakeRoute{
		{prefix: netip.MustParsePrefix("10.1.1.0/24"), dev: 2},
		{prefix: netip.MustParsePrefix("10.1.2.0/24"), dev: 3},
		{prefix: netip.MustParsePrefix("10.9.0.0/16"), dev: 2, gw: netip.MustParseAddr("10.1.1.2")},
		{table: 50, prefix: netip.MustParsePrefix("192.168.1.0/24"), dev: 7},
		{table: 50, prefix: netip.MustParsePrefix("192.168.1.1/32"), dev: 7, local: true},
		{table: 50, prefix: netip.MustParsePrefix("fd00:1::/64"), dev: 7},
	}
	for _, a := range []string{"10.1.1.2", "10.1.2.2", "192.168.1.10", "fd00:1::10"} {
		ad := netip.MustParseAddr(a)
		for _, r := range m.fib.routes {
			if r.prefix.Contains(ad) && !r.local {
				m.fib.nbrs[ad] = r.dev
			}
		}
	}
	return m
}

func (m *mplsVM) link(ifindex int, flags uint32) {
	k, v := make([]byte, 4), make([]byte, 8)
	binary.NativeEndian.PutUint32(k, uint32(ifindex))
	binary.NativeEndian.PutUint32(v, flags)
	binary.NativeEndian.PutUint32(v[4:], uint32(ifindex))
	m.vm.maps[vmEgress].hash[string(k)] = v
}

func (m *mplsVM) set(e *mplsFwdEntry, slot uint32, vrfPop bool) {
	m.t.Helper()
	v, why := mplsEncodeEntry(e, slot, vrfPop)
	if why != "" {
		m.t.Fatalf("label %d: %s", e.Label, why)
	}
	k := make([]byte, 4)
	binary.NativeEndian.PutUint32(k, e.Label)
	m.vm.maps[vmLFIB].hash[string(k)] = v
}

func (m *mplsVM) run(frame []byte, hook string, ttl bool) vmResult {
	m.t.Helper()
	k := mplsProgKey{hook, ttl}
	code, ok := m.code[k]
	if !ok {
		s := mplsProgSpec{tc: hook == "tc", egressBit: mplsEgressAny, propagateTTL: ttl,
			lfib: vmLFIB, stats: vmMStats, lcnt: vmLCnt, egress: vmEgress, ecnt: vmECnt}
		if hook == "xdp-native" {
			s.egressBit = mplsEgressNative
		}
		a := mplsProgram(s)
		if err := a.validate(); err != nil {
			m.t.Fatal(err)
		}
		var err error
		if code, err = a.assemble(); err != nil {
			m.t.Fatal(err)
		}
		m.code[k] = code
	}
	res, err := m.vm.runProg(code, vmRun{frame: frame, tc: hook == "tc", ifindex: 4})
	if err != nil {
		m.t.Fatalf("%s: %v", hook, err)
	}
	return res
}

func (m *mplsVM) stat(i int) uint64 {
	return binary.NativeEndian.Uint64(m.vm.maps[vmMStats].arr[i])
}

func (m *mplsVM) lcnt(slot int) (pkts, bytes, punted uint64) {
	b := m.vm.maps[vmLCnt].arr[slot]
	return binary.NativeEndian.Uint64(b), binary.NativeEndian.Uint64(b[8:]), binary.NativeEndian.Uint64(b[16:])
}

// ---------------------------------------------------------------- frames

type lse struct {
	label   uint32
	tc, ttl uint8
}

func ipv4Packet(src, dst string, ttl uint8, payload int) []byte {
	p := make([]byte, 20+payload)
	p[0], p[8], p[9] = 0x45, ttl, 17
	binary.BigEndian.PutUint16(p[2:], uint16(len(p)))
	copy(p[12:], netip.MustParseAddr(src).AsSlice())
	copy(p[16:], netip.MustParseAddr(dst).AsSlice())
	binary.BigEndian.PutUint16(p[10:], hdrSum4(p[:20]))
	for i := 20; i < len(p); i++ {
		p[i] = byte(i)
	}
	return p
}

func ipv6Packet(src, dst string, hop uint8, payload int) []byte {
	p := make([]byte, 40+payload)
	p[0], p[6], p[7] = 0x60, 17, hop
	binary.BigEndian.PutUint16(p[4:], uint16(payload))
	copy(p[8:], netip.MustParseAddr(src).AsSlice())
	copy(p[24:], netip.MustParseAddr(dst).AsSlice())
	return p
}

func hdrSum4(h []byte) uint16 {
	var s uint32
	for i := 0; i+1 < len(h); i += 2 {
		if i == 10 {
			continue
		}
		s += uint32(binary.BigEndian.Uint16(h[i:]))
	}
	for s > 0xffff {
		s = s&0xffff + s>>16
	}
	return ^uint16(s)
}

func mplsFrame(stack []lse, payload []byte) []byte {
	f := append(append([]byte{}, macRouter...), macPeer...)
	f = append(f, 0x88, 0x47)
	for i, e := range stack {
		v := e.label<<12 | uint32(e.tc)<<9 | uint32(e.ttl)
		if i == len(stack)-1 {
			v |= 0x100
		}
		f = binary.BigEndian.AppendUint32(f, v)
	}
	return append(f, payload...)
}

func readStack(f []byte) (stack []lse, bos []bool, payload []byte) {
	off := 14
	for off+4 <= len(f) {
		v := binary.BigEndian.Uint32(f[off:])
		stack = append(stack, lse{v >> 12, uint8(v>>9) & 7, uint8(v)})
		bos = append(bos, v&0x100 != 0)
		off += 4
		if v&0x100 != 0 {
			break
		}
	}
	return stack, bos, f[off:]
}

func swapEntry(label uint32, paths ...lfibPath) *mplsFwdEntry {
	return &mplsFwdEntry{Label: label, Paths: paths}
}

func lpath(nh string, ifindex int, out ...uint32) lfibPath {
	return lfibPath{NextHop: netip.MustParseAddr(nh), Ifindex: ifindex, Out: out}
}

var allHooks = []string{"xdp-native", "xdp-generic", "tc"}

// ---------------------------------------------------------------- tests

func TestMPLSBPFSwap(t *testing.T) {
	for _, hook := range allHooks {
		t.Run(hook, func(t *testing.T) {
			m := newMPLSVM(t)
			m.set(swapEntry(100, lpath("10.1.1.2", 2, 200)), 1, true)
			pl := ipv4Packet("10.0.0.1", "10.0.0.2", 64, 30)
			in := mplsFrame([]lse{{100, 5, 64}}, pl)
			res := m.run(in, hook, true)
			want := uint64(xdpRedirect)
			if hook == "tc" {
				want = tcActRedirect
			}
			if res.verdict != want || res.redirect != 2 {
				t.Fatalf("verdict %d redirect %d", res.verdict, res.redirect)
			}
			if !bytes.Equal(res.frame[0:6], nbrMAC(2)) || !bytes.Equal(res.frame[6:12], ifMAC(2)) {
				t.Errorf("MACs % x", res.frame[:12])
			}
			st, bos, payload := readStack(res.frame)
			if len(st) != 1 || st[0] != (lse{200, 5, 63}) || !bos[0] {
				t.Errorf("stack %+v bos %v", st, bos)
			}
			if !bytes.Equal(payload, pl) {
				t.Error("payload changed")
			}
			if p, b, _ := m.lcnt(1); p != 1 || b != uint64(len(in)) {
				t.Errorf("label counters %d %d", p, b)
			}
			if m.stat(mplsStatSwap) != 1 || m.stat(mplsStatBytes) != uint64(len(in)) {
				t.Error("stats")
			}
		})
	}
}

func TestMPLSBPFSwapToStack(t *testing.T) {
	for _, hook := range allHooks {
		t.Run(hook, func(t *testing.T) {
			m := newMPLSVM(t)
			m.set(swapEntry(100, lpath("10.1.1.2", 2, 200, 300, 400)), 0, true)
			pl := ipv4Packet("10.0.0.1", "10.0.0.2", 64, 10)
			// a two-label stack in: the VPN label underneath is left alone
			res := m.run(mplsFrame([]lse{{100, 3, 9}, {2000, 1, 77}}, pl), hook, true)
			st, bos, payload := readStack(res.frame)
			want := []lse{{200, 3, 8}, {300, 3, 8}, {400, 3, 8}, {2000, 1, 77}}
			if len(st) != 4 || st[0] != want[0] || st[1] != want[1] || st[2] != want[2] || st[3] != want[3] {
				t.Fatalf("stack %+v", st)
			}
			if bos[0] || bos[1] || bos[2] || !bos[3] {
				t.Errorf("bottom of stack %v", bos)
			}
			if !bytes.Equal(payload, pl) || res.redirect != 2 {
				t.Error("payload or egress")
			}
		})
	}
}

func TestMPLSBPFPop(t *testing.T) {
	m := newMPLSVM(t)
	m.set(swapEntry(100, lpath("10.1.2.2", 3)), 0, true)
	for _, ttl := range []bool{true, false} {
		// IPv4 payload: TTL from the label, or the IP TTL - 1
		pl := ipv4Packet("10.0.0.1", "10.0.0.2", 64, 20)
		res := m.run(mplsFrame([]lse{{100, 0, 10}}, pl), "xdp-native", ttl)
		if res.verdict != xdpRedirect || res.redirect != 3 {
			t.Fatalf("verdict %d", res.verdict)
		}
		f := res.frame
		if binary.BigEndian.Uint16(f[12:]) != 0x0800 || len(f) != 14+len(pl) {
			t.Fatalf("not an IPv4 frame: % x", f[:16])
		}
		wantTTL := byte(9)
		if !ttl {
			wantTTL = 63
		}
		if f[14+8] != wantTTL {
			t.Errorf("propagate %v: TTL %d, want %d", ttl, f[14+8], wantTTL)
		}
		if got, want := binary.BigEndian.Uint16(f[14+10:]), hdrSum4(f[14:34]); got != want {
			t.Errorf("checksum %#x, want %#x", got, want)
		}
		if !bytes.Equal(f[14+20:], pl[20:]) {
			t.Error("payload changed")
		}
		// IPv6 payload
		pl6 := ipv6Packet("fd00::1", "fd00::2", 50, 8)
		res = m.run(mplsFrame([]lse{{100, 0, 7}}, pl6), "xdp-native", ttl)
		f = res.frame
		want6 := byte(6)
		if !ttl {
			want6 = 49
		}
		if res.verdict != xdpRedirect || binary.BigEndian.Uint16(f[12:]) != 0x86dd || f[14+7] != want6 {
			t.Errorf("IPv6 pop: verdict %d frame % x", res.verdict, f[:22])
		}
	}
	// IP TTL 0 without propagation stays 0, as the kernel leaves it
	pl := ipv4Packet("10.0.0.1", "10.0.0.2", 0, 0)
	if f := m.run(mplsFrame([]lse{{100, 0, 10}}, pl), "xdp-native", false).frame; f[14+8] != 0 {
		t.Errorf("TTL %d", f[14+8])
	}
	// not the bottom: the label underneath goes out as it is
	res := m.run(mplsFrame([]lse{{100, 0, 10}, {2000, 2, 30}}, pl), "xdp-native", true)
	st, bos, _ := readStack(res.frame)
	if binary.BigEndian.Uint16(res.frame[12:]) != 0x8847 || len(st) != 1 || st[0] != (lse{2000, 2, 30}) || !bos[0] {
		t.Errorf("pop above a label: %+v", st)
	}
}

func TestMPLSBPFVRF(t *testing.T) {
	m := newMPLSVM(t)
	m.set(&mplsFwdEntry{Label: 1000, VRF: "red", VRFIndex: 50}, 3, true)
	pl := ipv4Packet("10.0.0.1", "192.168.1.10", 64, 12)
	res := m.run(mplsFrame([]lse{{1000, 0, 20}}, pl), "xdp-native", true)
	if res.verdict != xdpRedirect || res.redirect != 7 || res.frame[14+8] != 19 || !bytes.Equal(res.frame[:6], nbrMAC(7)) {
		t.Fatalf("VPN pop: verdict %d to %d, TTL %d", res.verdict, res.redirect, res.frame[14+8])
	}
	res = m.run(mplsFrame([]lse{{1000, 0, 20}}, ipv6Packet("fd00:9::1", "fd00:1::10", 60, 4)), "xdp-native", false)
	if res.verdict != xdpRedirect || res.redirect != 7 || res.frame[14+7] != 59 {
		t.Fatalf("VPNv6 pop: verdict %d hop limit %d", res.verdict, res.frame[14+7])
	}
	// the router's own address in the VRF, and a destination the VRF has no
	// route for, are the kernel's
	for _, dst := range []string{"192.168.1.1", "172.16.0.1"} {
		in := mplsFrame([]lse{{1000, 0, 20}}, ipv4Packet("10.0.0.1", dst, 64, 0))
		if res := m.run(in, "xdp-native", true); res.verdict != xdpPass || !bytes.Equal(res.frame, in) {
			t.Errorf("%s: verdict %d", dst, res.verdict)
		}
	}
	// with the firewall configured the fast path does not get VPN labels
	if _, why := mplsEncodeEntry(&mplsFwdEntry{Label: 1000, VRF: "red", VRFIndex: 50}, 0, false); why == "" {
		t.Error("VPN label encoded with the firewall on")
	}
}

// Everything the fast path hands to the kernel must arrive exactly as it came in.
func TestMPLSBPFPuntUnchanged(t *testing.T) {
	pl := ipv4Packet("10.0.0.1", "10.0.0.2", 64, 20)
	vlan := mplsFrame([]lse{{100, 0, 64}}, pl)
	vlan = append(append(append([]byte{}, vlan[:12]...), 0x81, 0x00, 0x00, 0x05), vlan[12:]...)
	mcast := mplsFrame([]lse{{100, 0, 64}}, pl)
	mcast[13] = 0x48
	cases := []struct {
		name  string
		frame []byte
		stat  int
		setup func(m *mplsVM)
	}{
		{"explicit null", mplsFrame([]lse{{0, 0, 64}}, pl), mplsStatPuntReserved, nil},
		{"router alert", mplsFrame([]lse{{1, 0, 64}, {100, 0, 64}}, pl), mplsStatPuntReserved, nil},
		{"entropy label indicator", mplsFrame([]lse{{7, 0, 64}, {9999, 0, 64}}, pl), mplsStatPuntReserved, nil},
		{"unknown label", mplsFrame([]lse{{101, 0, 64}}, pl), mplsStatPuntNoEntry, nil},
		{"TTL 1", mplsFrame([]lse{{100, 0, 1}}, pl), mplsStatPuntTTL, nil},
		{"TTL 0", mplsFrame([]lse{{100, 0, 0}}, pl), mplsStatPuntTTL, nil},
		{"VLAN", vlan, mplsStatPuntVLAN, nil},
		{"multicast MPLS", mcast, mplsStatPuntMulticast, nil},
		{"no neighbour", mplsFrame([]lse{{110, 0, 64}}, pl), mplsStatPuntNoNeigh, nil},
		{"too big", mplsFrame([]lse{{100, 0, 64}}, ipv4Packet("10.0.0.1", "10.0.0.2", 64, 1500-20-3)), mplsStatPuntMTU, nil},
		{"next hop not on the path's interface", mplsFrame([]lse{{120, 0, 64}}, pl), mplsStatPuntFIB, nil},
		{"next hop behind a gateway", mplsFrame([]lse{{130, 0, 64}}, pl), mplsStatPuntFIB, nil},
		{"egress down", mplsFrame([]lse{{100, 0, 64}}, pl), mplsStatPuntEgress, func(m *mplsVM) {
			delete(m.vm.maps[vmEgress].hash, string([]byte{2, 0, 0, 0}))
		}},
		{"egress without native redirect", mplsFrame([]lse{{100, 0, 64}}, pl), mplsStatPuntEgress, func(m *mplsVM) { m.link(2, mplsEgressAny) }},
		{"pop of a non-IP payload", mplsFrame([]lse{{140, 0, 64}}, []byte{0x10, 1, 2, 3, 4, 5}), mplsStatPuntUnsupported, nil},
		{"pop of a truncated IPv4 header", mplsFrame([]lse{{140, 0, 64}}, pl[:12]), mplsStatPuntMalformed, nil},
		{"VPN label above another label", mplsFrame([]lse{{1000, 0, 64}, {100, 0, 64}}, pl), mplsStatPuntUnsupported, nil},
		{"truncated label", mplsFrame(nil, []byte{0, 0x06})[:16], -1, nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			m := newMPLSVM(t)
			m.set(swapEntry(100, lpath("10.1.1.2", 2, 200)), 0, true)
			m.set(swapEntry(110, lpath("10.1.1.3", 2, 200)), 1, true) // no neighbour entry
			m.set(swapEntry(120, lpath("10.1.2.2", 2, 200)), 2, true) // 10.1.2.2 is on 3
			m.set(swapEntry(130, lpath("10.9.0.1", 2, 200)), 3, true)
			m.set(swapEntry(140, lpath("10.1.2.2", 3)), 4, true)
			m.set(&mplsFwdEntry{Label: 1000, VRF: "red", VRFIndex: 50}, 5, true)
			if c.setup != nil {
				c.setup(m)
			}
			for _, hook := range []string{"xdp-native"} {
				in := bytes.Clone(c.frame)
				res := m.run(in, hook, true)
				if res.verdict != xdpPass || !bytes.Equal(res.frame, c.frame) {
					t.Fatalf("verdict %d, frame changed: %v", res.verdict, !bytes.Equal(res.frame, c.frame))
				}
				if c.stat >= 0 && m.stat(c.stat) != 1 {
					t.Errorf("%s not counted", mplsStatNames[c.stat])
				}
			}
		})
	}
}

func TestMPLSBPFTCLimits(t *testing.T) {
	m := newMPLSVM(t)
	m.set(swapEntry(140, lpath("10.1.2.2", 3)), 0, true)
	m.set(&mplsFwdEntry{Label: 1000, VRF: "red", VRFIndex: 50}, 1, true)
	m.set(swapEntry(100, lpath("10.1.1.2", 2, 200)), 2, true)
	pl := ipv4Packet("10.0.0.1", "192.168.1.10", 64, 20)
	for _, l := range []uint32{140, 1000} {
		in := mplsFrame([]lse{{l, 0, 64}}, pl)
		if res := m.run(in, "tc", true); res.verdict != uint64(1<<64-1) || !bytes.Equal(res.frame, in) {
			t.Errorf("label %d: tc verdict %d", l, res.verdict)
		}
	}
	if m.stat(mplsStatPuntTCPop) != 2 {
		t.Error("tc pops not counted")
	}
	if _, _, punted := m.lcnt(1); punted != 1 {
		t.Errorf("label 1000 punted %d", punted)
	}
	in := mplsFrame([]lse{{100, 0, 64}}, pl)
	res, err := m.vm.runProg(m.code[mplsProgKey{"tc", true}], vmRun{frame: in, tc: true, gso: true})
	if err != nil || res.verdict != uint64(1<<64-1) || m.stat(mplsStatPuntGSO) != 1 {
		t.Errorf("GSO packet: %v verdict %d", err, res.verdict)
	}
}

func TestMPLSBPFECMP(t *testing.T) {
	m := newMPLSVM(t)
	m.set(swapEntry(100, lpath("10.1.1.2", 2, 200), lpath("10.1.2.2", 3, 300)), 0, true)
	used := map[int]int{}
	for i := range 64 {
		pl := ipv4Packet("10.0.0.1", "10.2.0."+strconv.Itoa(i+1), 64, 8)
		res := m.run(mplsFrame([]lse{{100, 0, 64}}, pl), "xdp-native", true)
		used[res.redirect]++
		again := m.run(mplsFrame([]lse{{100, 0, 64}}, pl), "xdp-native", true)
		if again.redirect != res.redirect {
			t.Fatal("a flow changed paths")
		}
		st, _, _ := readStack(res.frame)
		if want := map[int]uint32{2: 200, 3: 300}[res.redirect]; st[0].label != want {
			t.Fatalf("path %d with label %d", res.redirect, st[0].label)
		}
	}
	if used[2] < 10 || used[3] < 10 {
		t.Errorf("flows per path %v", used)
	}
}

// refMPLS is the kernel's forwarding (net/mpls/af_mpls.c, mpls_forward and
// mpls_egress) for one entry with one path, written independently of the
// program: the label stack and payload the next hop receives, or ok false when
// the kernel would not forward it the way the fast path does. The traffic class
// is kept here, where the kernel clears it; mplsRefTC says how the kernel's
// output differs.
func refMPLS(in []byte, e *mplsFwdEntry, propagate bool) (out []byte, ok bool) {
	stack, bos, payload := readStack(in)
	if len(stack) == 0 || !bos[len(bos)-1] || stack[0].label < 16 || stack[0].ttl <= 1 {
		return nil, false
	}
	ttl := stack[0].ttl - 1
	p := e.Paths[0]
	var labels []uint32
	var tcs []uint8
	var ttls []uint8
	if len(p.Out) == 0 {
		rest := stack[1:]
		if len(rest) == 0 {
			// penultimate hop popping onto IP
			ip := bytes.Clone(payload)
			switch {
			case len(ip) >= 20 && ip[0]>>4 == 4:
				nt := ttl
				if !propagate {
					nt = 0
					if ip[8] > 0 {
						nt = ip[8] - 1
					}
				}
				// csum_replace2(&check, htons(ttl << 8), htons(new_ttl << 8))
				sum := binary.BigEndian.Uint16(ip[10:])
				binary.BigEndian.PutUint16(ip[10:], csumReplace2(sum, uint16(ip[8])<<8, uint16(nt)<<8))
				ip[8] = nt
				return append(ethHdr(0x0800), ip...), true
			case len(ip) >= 40 && ip[0]>>4 == 6:
				if propagate {
					ip[7] = ttl
				} else if ip[7] > 0 {
					ip[7]--
				}
				return append(ethHdr(0x86dd), ip...), true
			}
			return nil, false
		}
		for _, s := range rest {
			labels, tcs, ttls = append(labels, s.label), append(tcs, s.tc), append(ttls, s.ttl)
		}
	} else {
		for _, l := range p.Out {
			labels, tcs, ttls = append(labels, l), append(tcs, stack[0].tc), append(ttls, ttl)
		}
		for _, s := range stack[1:] {
			labels, tcs, ttls = append(labels, s.label), append(tcs, s.tc), append(ttls, s.ttl)
		}
	}
	f := ethHdr(0x8847)
	for i, l := range labels {
		v := l<<12 | uint32(tcs[i])<<9 | uint32(ttls[i])
		if i == len(labels)-1 {
			v |= 0x100
		}
		f = binary.BigEndian.AppendUint32(f, v)
	}
	return append(f, payload...), true
}

// csumReplace2 is the kernel's: ~csum16_add(csum16_sub(~sum, old), new).
func csumReplace2(sum, old, new uint16) uint16 {
	add := func(a, b uint16) uint16 {
		r := a + b
		if r < b {
			r++
		}
		return r
	}
	return ^add(add(^sum, ^old), new)
}

func ethHdr(etype uint16) []byte {
	h := append(append([]byte{}, nbrMAC(2)...), ifMAC(2)...)
	return binary.BigEndian.AppendUint16(h, etype)
}

// The program against the reference on random stacks, entries and payloads.
func TestMPLSBPFDifferential(t *testing.T) {
	rng := rand.New(rand.NewPCG(1, 2))
	m := newMPLSVM(t)
	forwarded := 0
	for i := range 3000 {
		var out []uint32
		for range rng.IntN(4) {
			out = append(out, 16+rng.Uint32N(1<<20-16))
		}
		e := swapEntry(100, lpath("10.1.1.2", 2, out...))
		m.set(e, 0, true)
		var stack []lse
		for j := range 1 + rng.IntN(4) {
			l := 16 + rng.Uint32N(1<<20-16)
			if j == 0 {
				l = 100
			}
			stack = append(stack, lse{l, uint8(rng.IntN(8)), uint8(rng.IntN(256))})
		}
		var pl []byte
		switch rng.IntN(4) {
		case 0:
			pl = ipv4Packet("10.0.0.1", "10.0.0.2", uint8(rng.IntN(256)), rng.IntN(100))
		case 1:
			pl = ipv6Packet("fd00::1", "fd00::2", uint8(rng.IntN(256)), rng.IntN(100))
		case 2:
			pl = make([]byte, rng.IntN(60))
			for k := range pl {
				pl[k] = byte(rng.IntN(256))
			}
		default:
			pl = ipv4Packet("10.0.0.1", "10.0.0.2", 64, 0)[:rng.IntN(20)]
		}
		in := mplsFrame(stack, pl)
		propagate := rng.IntN(2) == 0
		want, ok := refMPLS(in, e, propagate)
		res := m.run(bytes.Clone(in), "xdp-native", propagate)
		switch {
		case res.verdict == xdpRedirect:
			if !ok || !bytes.Equal(res.frame, want) {
				t.Fatalf("case %d: stack %+v out %v propagate %v\n got  % x\n want % x (forwardable %v)", i, stack, out, propagate, res.frame, want, ok)
			}
			forwarded++
		case res.verdict == xdpPass:
			if !bytes.Equal(res.frame, in) {
				t.Fatalf("case %d: punted packet changed", i)
			}
			// the program may leave more to the kernel than it must (non-IP
			// payloads under a pop, short IP headers), never less
			if ok && len(out) > 0 && stack[0].ttl > 1 {
				t.Fatalf("case %d: a swap was punted: stack %+v", i, stack)
			}
		default:
			t.Fatalf("case %d: verdict %d", i, res.verdict)
		}
	}
	if forwarded < 1000 {
		t.Errorf("only %d of 3000 forwarded", forwarded)
	}
}

// Random bytes behind an MPLS Ethernet type: the program never faults and never
// changes what it does not forward.
func TestMPLSBPFRandomFrames(t *testing.T) {
	rng := rand.New(rand.NewPCG(3, 4))
	m := newMPLSVM(t)
	m.set(swapEntry(100, lpath("10.1.1.2", 2, 200), lpath("10.1.2.2", 3)), 0, true)
	m.set(&mplsFwdEntry{Label: 1000, VRF: "red", VRFIndex: 50}, 1, true)
	for i := range 5000 {
		f := make([]byte, rng.IntN(120))
		for k := range f {
			f[k] = byte(rng.IntN(256))
		}
		if len(f) >= 14 {
			f[12], f[13] = 0x88, 0x47
		}
		if len(f) >= 17 && rng.IntN(2) == 0 {
			l := []uint32{100, 1000}[rng.IntN(2)]
			f[14], f[15], f[16] = byte(l>>12), byte(l>>4), byte(l<<4)|f[16]&0x0f
		}
		for _, hook := range allHooks {
			res := m.run(bytes.Clone(f), hook, i%2 == 0)
			switch res.verdict {
			case xdpRedirect, tcActRedirect:
			case xdpPass, uint64(1<<64 - 1):
				if !bytes.Equal(res.frame, f) {
					t.Fatalf("%s case %d: punted frame changed", hook, i)
				}
			default:
				t.Fatalf("%s case %d: verdict %d", hook, i, res.verdict)
			}
		}
	}
	if m.stat(mplsStatError) != 0 {
		t.Errorf("%d errors", m.stat(mplsStatError))
	}
}

func TestMPLSEncodeEntry(t *testing.T) {
	ok := swapEntry(100, lpath("10.1.1.2", 2, 200))
	if v, why := mplsEncodeEntry(ok, 9, true); why != "" || v[0] != mplsOpIP || v[1] != 1 || binary.NativeEndian.Uint32(v[4:]) != 9 ||
		binary.NativeEndian.Uint32(v[16:]) != 2 || !bytes.Equal(v[20:24], []byte{10, 1, 1, 2}) || v[24] != 1 || binary.NativeEndian.Uint32(v[28:]) != 200<<12 {
		t.Errorf("encoding % x (%s)", v[:32], why)
	}
	var many []lfibPath
	for range 9 {
		many = append(many, lpath("10.1.1.2", 2, 200))
	}
	for name, e := range map[string]*mplsFwdEntry{
		"too many paths":   swapEntry(100, many...),
		"IPv6 next hop":    swapEntry(100, lpath("fe80::1", 2, 200)),
		"no interface":     swapEntry(100, lpath("10.1.1.2", 0, 200)),
		"four labels":      swapEntry(100, lpath("10.1.1.2", 2, 1, 2, 3, 4)),
		"implicit null":    swapEntry(100, lpath("10.1.1.2", 2, 3)),
		"no paths":         swapEntry(100),
		"VRF without dev":  {Label: 5, VRF: "red"},
		"VRF with filters": {Label: 5, VRF: "red", VRFIndex: 9},
	} {
		if _, why := mplsEncodeEntry(e, 0, name != "VRF with filters"); why == "" {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestMPLSProgramSize(t *testing.T) {
	for _, tc := range []bool{false, true} {
		a := mplsProgram(mplsProgSpec{tc: tc, egressBit: 1, propagateTTL: true, lfib: 1, stats: 2, lcnt: 3, egress: 4, ecnt: 5})
		if err := a.validate(); err != nil {
			t.Fatal(err)
		}
		t.Logf("tc %v: %d instructions", tc, len(a.insns))
	}
}
