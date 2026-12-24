package main

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"math/rand"
	"net/netip"
	"testing"
)

var (
	pwTestDMAC = []byte{0xe8, 0xeb, 0x34, 0x71, 0x93, 0x80}
	pwTestSMAC = []byte{0x00, 0x15, 0x5d, 0x01, 0xa5, 0x12}
)

const (
	pwTestOutIf = 2
	pwTestVeth  = 9
)

// pwTestVM is an interpreter with the maps and a FIB that resolves the next
// hop 192.0.2.2 on interface 2 (or not, when neigh is false).
func pwTestVM(neigh bool) *bpfVM {
	vm := &bpfVM{maps: map[int]*vmMap{1: newVMHash(4, pwTxValueLen), 2: newVMHash(4, pwRxValueLen), 3: newVMHash(4, 4), 4: newVMHash(8, pwRxValueLen)}}
	vm.fib = func(p []byte, flags int64) int64 {
		if p[0] != afInet || flags != bpfFibDirect|bpfFibOutput || !bytes.Equal(p[32:36], []byte{192, 0, 2, 2}) {
			return 1
		}
		if binary.NativeEndian.Uint16(p[6:]) > 1500 {
			return fibFragNeeded
		}
		if !neigh {
			return fibNoNeigh
		}
		binary.NativeEndian.PutUint32(p[8:], pwTestOutIf)
		copy(p[52:], pwTestSMAC)
		copy(p[58:], pwTestDMAC)
		return 0
	}
	return vm
}

func pwKeyBytes(v uint32) string {
	k := make([]byte, 4)
	binary.NativeEndian.PutUint32(k, v)
	return string(k)
}

func assemblePW(t *testing.T, a *bpfAsm) []byte {
	t.Helper()
	code, err := a.assemble()
	if err != nil {
		t.Fatal(err)
	}
	return code
}

// pwRefEncap is what encapsulation must produce: the reference model.
func pwRefEncap(frame []byte, accel *[2]uint16, v *pwTxValue) []byte {
	inner := append([]byte(nil), frame[:12]...)
	if v.PushTCI != 0 {
		inner = binary.BigEndian.AppendUint16(inner, 0x8100)
		inner = binary.BigEndian.AppendUint16(inner, v.PushTCI)
	}
	if accel != nil {
		inner = binary.BigEndian.AppendUint16(inner, accel[0])
		inner = binary.BigEndian.AppendUint16(inner, accel[1])
	}
	inner = append(inner, frame[12:]...)
	out := append(append([]byte(nil), pwTestDMAC...), pwTestSMAC...)
	out = append(out, 0x88, 0x47)
	out = append(out, v.bytes()[pwTxLSE:pwTxLSE+4*len(v.Labels)]...)
	if v.CW {
		out = append(out, 0, 0, 0, 0)
	}
	return append(out, inner...)
}

func pwRandomFrame(r *rand.Rand, n int) []byte {
	f := make([]byte, n)
	r.Read(f)
	f[0] &^= 1 // unicast, so it is not mistaken for anything else
	binary.BigEndian.PutUint16(f[12:], uint16(0x0800+r.Intn(0x100)))
	return f
}

func TestPWEncap(t *testing.T) {
	enc := assemblePW(t, pwEncProgram(1))
	r := rand.New(rand.NewSource(1))
	for nl := 1; nl <= pwMaxLabels; nl++ {
		for _, cw := range []bool{false, true} {
			for _, push := range []bool{false, true} {
				for _, accel := range []bool{false, true} {
					name := fmt.Sprintf("labels=%d cw=%v push=%v accel=%v", nl, cw, push, accel)
					vm := pwTestVM(true)
					v := &pwTxValue{OutIf: pwTestOutIf, NextHop: netip.MustParseAddr("192.0.2.2"), CW: cw}
					for i := 0; i < nl; i++ {
						v.Labels = append(v.Labels, uint32(100+i*1000+r.Intn(500)))
					}
					if push {
						v.PushTCI = 0x2064 // priority 1, VLAN 100
					}
					vm.maps[1].hash[pwKeyBytes(pwTestVeth)] = v.bytes()
					frame := pwRandomFrame(r, 60+r.Intn(1000))
					in := vmRun{frame: frame, tc: true, ifindex: pwTestVeth}
					var tag *[2]uint16
					if accel {
						in.vlanPresent, in.vlanTCI, in.vlanProto = true, 0x0123, uint16(le16(0x8100))
						tag = &[2]uint16{0x8100, 0x0123}
					}
					res, err := vm.runProg(enc, in)
					if err != nil {
						t.Fatalf("%s: %v", name, err)
					}
					if res.verdict != tcActRedirect || res.redirect != pwTestOutIf {
						t.Fatalf("%s: verdict %d redirect %d", name, res.verdict, res.redirect)
					}
					if res.vlanPop != accel {
						t.Errorf("%s: vlan pop %v", name, res.vlanPop)
					}
					if want := pwRefEncap(frame, tag, v); !bytes.Equal(res.frame, want) {
						t.Fatalf("%s:\n got % x\nwant % x", name, res.frame[:40], want[:40])
					}
					c := vm.maps[1].hash[pwKeyBytes(pwTestVeth)]
					if p, b, _, _ := pwTxCounters(c); p != 1 || b != uint64(len(res.frame)) {
						t.Errorf("%s: counters %d %d", name, p, b)
					}
				}
			}
		}
	}
}

func TestPWEncapDrops(t *testing.T) {
	enc := assemblePW(t, pwEncProgram(1))
	v := &pwTxValue{OutIf: pwTestOutIf, NextHop: netip.MustParseAddr("192.0.2.2"), Labels: []uint32{16, 17}, CW: true}
	frame := pwRandomFrame(rand.New(rand.NewSource(2)), 100)
	run := func(vm *bpfVM, in vmRun) vmResult {
		t.Helper()
		res, err := vm.runProg(enc, in)
		if err != nil {
			t.Fatal(err)
		}
		return res
	}
	// not a pseudowire's device
	vm := pwTestVM(true)
	if res := run(vm, vmRun{frame: frame, tc: true, ifindex: 77}); res.verdict != tcActShot {
		t.Errorf("unknown device: %d", res.verdict)
	}
	// no neighbour entry for the next hop
	vm = pwTestVM(false)
	vm.maps[1].hash[pwKeyBytes(pwTestVeth)] = v.bytes()
	if res := run(vm, vmRun{frame: frame, tc: true, ifindex: pwTestVeth}); res.verdict != tcActShot {
		t.Errorf("no neighbour: %d", res.verdict)
	}
	if _, _, nn, _ := pwTxCounters(vm.maps[1].hash[pwKeyBytes(pwTestVeth)]); nn != 1 {
		t.Errorf("no-neighbour counter %d", nn)
	}
	// larger than the core MTU after encapsulation: dropped, not sent oversize
	vm = pwTestVM(true)
	vm.maps[1].hash[pwKeyBytes(pwTestVeth)] = v.bytes()
	big := pwRandomFrame(rand.New(rand.NewSource(3)), 1514)
	if res := run(vm, vmRun{frame: big, tc: true, ifindex: pwTestVeth}); res.verdict != tcActShot {
		t.Errorf("oversize: %d", res.verdict)
	}
	ok := pwRandomFrame(rand.New(rand.NewSource(3)), 1500-12) // two labels and the CW fill the rest of a 1500-byte core MTU
	if res := run(vm, vmRun{frame: ok, tc: true, ifindex: pwTestVeth}); res.verdict != tcActRedirect {
		t.Errorf("largest frame that fits: %d", res.verdict)
	}
	if _, _, _, d := pwTxCounters(vm.maps[1].hash[pwKeyBytes(pwTestVeth)]); d != 1 {
		t.Errorf("drop counter %d", d)
	}
	// GSO packets are dropped (GRO is turned off on attachment circuits)
	if res := run(vm, vmRun{frame: frame, tc: true, ifindex: pwTestVeth, gso: true}); res.verdict != tcActShot {
		t.Errorf("gso: %d", res.verdict)
	}
}

func TestPWDecap(t *testing.T) {
	dec := assemblePW(t, pwDecProgram(2, 4))
	r := rand.New(rand.NewSource(4))
	for _, cw := range []bool{false, true} {
		for _, pop := range []bool{false, true} {
			for _, null := range []bool{false, true} {
				for _, tagged := range []bool{false, true} {
					name := fmt.Sprintf("cw=%v pop=%v explicit-null=%v tagged=%v", cw, pop, null, tagged)
					vm := pwTestVM(true)
					label := uint32(16 + r.Intn(1<<19))
					vm.maps[2].hash[pwKeyBytes(label)] = (&pwRxValue{Ifindex: pwTestVeth, CW: cw, PopVLAN: pop}).bytes()
					inner := pwRandomFrame(r, 60+r.Intn(1400))
					if tagged {
						inner = append(append(append([]byte(nil), inner[:12]...), 0x81, 0x00, 0x00, 0x64), inner[12:]...)
					}
					tx := &pwTxValue{Labels: []uint32{label}, CW: cw}
					if null {
						tx.Labels = []uint32{0, label}
					}
					frame := append(append([]byte(nil), pwTestDMAC...), pwTestSMAC...)
					frame = append(frame, 0x88, 0x47)
					frame = append(frame, tx.bytes()[pwTxLSE:pwTxLSE+4*len(tx.Labels)]...)
					if cw {
						frame = append(frame, 0, 0, 0, 0)
					}
					frame = append(frame, inner...)
					res, err := vm.runProg(dec, vmRun{frame: frame, ifindex: pwTestOutIf})
					if err != nil {
						t.Fatalf("%s: %v", name, err)
					}
					want := inner
					if pop && tagged {
						want = append(append([]byte(nil), inner[:12]...), inner[16:]...)
					}
					if res.verdict != xdpRedirect || res.redirect != pwTestVeth || !bytes.Equal(res.frame, want) {
						t.Fatalf("%s: verdict %d redirect %d\n got % x\nwant % x", name, res.verdict, res.redirect, res.frame[:20], want[:20])
					}
					if p, b, _ := pwRxCounters(vm.maps[2].hash[pwKeyBytes(label)]); p != 1 || b != uint64(len(want)) {
						t.Errorf("%s: counters %d %d", name, p, b)
					}
				}
			}
		}
	}
}

func TestPWDecapPasses(t *testing.T) {
	dec := assemblePW(t, pwDecProgram(2, 4))
	vm := pwTestVM(true)
	vm.maps[2].hash[pwKeyBytes(500)] = (&pwRxValue{Ifindex: pwTestVeth, CW: true}).bytes()
	eth := append(append([]byte(nil), pwTestDMAC...), pwTestSMAC...)
	lse := func(label uint32, bos bool) []byte {
		v := label<<12 | 64
		if bos {
			v |= 0x100
		}
		return binary.BigEndian.AppendUint32(nil, v)
	}
	cat := func(parts ...[]byte) []byte { return bytes.Join(parts, nil) }
	payload := bytes.Repeat([]byte{0x45}, 60)
	for name, c := range map[string]struct {
		frame   []byte
		verdict uint64
	}{
		"IPv4":                {cat(eth, []byte{8, 0}, payload), xdpPass},
		"short":               {cat(eth, []byte{0x88, 0x47, 0}), xdpPass},
		"unknown label":       {cat(eth, []byte{0x88, 0x47}, lse(501, true), payload), xdpPass},
		"transport on top":    {cat(eth, []byte{0x88, 0x47}, lse(30, false), lse(500, true), payload), xdpPass},
		"reserved label":      {cat(eth, []byte{0x88, 0x47}, lse(7, true), payload), xdpPass},
		"explicit null alone": {cat(eth, []byte{0x88, 0x47}, lse(0, true), payload), xdpPass},
		"not bottom of stack": {cat(eth, []byte{0x88, 0x47}, lse(500, false), payload), xdpPass},
		"bad control word":    {cat(eth, []byte{0x88, 0x47}, lse(500, true), []byte{0x45, 0, 0, 0}, payload), xdpDrop},
		"truncated after CW":  {cat(eth, []byte{0x88, 0x47}, lse(500, true), []byte{0, 0, 0, 0}, payload[:10]), xdpDrop},
		"multicast MPLS":      {cat(eth, []byte{0x88, 0x48}, lse(500, true), payload), xdpPass},
	} {
		res, err := vm.runProg(dec, vmRun{frame: c.frame, ifindex: pwTestOutIf})
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if res.verdict != c.verdict {
			t.Errorf("%s: verdict %d, want %d", name, res.verdict, c.verdict)
		}
		if c.verdict == xdpPass && !bytes.Equal(res.frame, c.frame) {
			t.Errorf("%s: passed frame changed", name)
		}
	}
}

// Encapsulation on one PE and decapsulation on the other give back the frame.
func TestPWEncapDecapRoundTrip(t *testing.T) {
	enc := assemblePW(t, pwEncProgram(1))
	dec := assemblePW(t, pwDecProgram(2, 4))
	r := rand.New(rand.NewSource(5))
	for i := range 300 {
		vm := pwTestVM(true)
		label := uint32(16 + r.Intn(1<<19))
		cw := r.Intn(2) == 1
		tx := &pwTxValue{OutIf: pwTestOutIf, NextHop: netip.MustParseAddr("192.0.2.2"), Labels: []uint32{label}, CW: cw}
		if r.Intn(2) == 1 {
			tx.Labels = []uint32{0, label} // explicit null transport
		}
		vm.maps[1].hash[pwKeyBytes(pwTestVeth)] = tx.bytes()
		vm.maps[2].hash[pwKeyBytes(label)] = (&pwRxValue{Ifindex: 33, CW: cw}).bytes()
		frame := pwRandomFrame(r, 14+r.Intn(1500-14-12))
		res, err := vm.runProg(enc, vmRun{frame: frame, tc: true, ifindex: pwTestVeth})
		if err != nil || res.verdict != tcActRedirect {
			t.Fatalf("%d: encap %v %d", i, err, res.verdict)
		}
		back, err := vm.runProg(dec, vmRun{frame: res.frame, ifindex: pwTestOutIf})
		if err != nil || back.verdict != xdpRedirect || back.redirect != 33 || !bytes.Equal(back.frame, frame) {
			t.Fatalf("%d: decap %v %d %d", i, err, back.verdict, back.redirect)
		}
	}
}

func TestPWCrossConnect(t *testing.T) {
	xc := assemblePW(t, pwXCProgram(3))
	vm := pwTestVM(true)
	vm.maps[3].hash[pwKeyBytes(4)] = binary.NativeEndian.AppendUint32(nil, 9)
	frame := pwRandomFrame(rand.New(rand.NewSource(6)), 64)
	res, err := vm.runProg(xc, vmRun{frame: frame, tc: true, ifindex: 4})
	if err != nil || res.verdict != tcActRedirect || res.redirect != 9 || !bytes.Equal(res.frame, frame) {
		t.Fatalf("%v %d %d", err, res.verdict, res.redirect)
	}
	if res, _ := vm.runProg(xc, vmRun{frame: frame, tc: true, ifindex: 5}); res.verdict != tcActShot {
		t.Errorf("unknown device: %d", res.verdict)
	}
}

// The tc decapsulation program does what the XDP one does, frame for frame and
// counter for counter, and leaves frames with an accelerated VLAN tag alone.
func TestPWDecapTCMatchesXDP(t *testing.T) {
	xdp := assemblePW(t, pwDecProgram(2, 4))
	tc := assemblePW(t, pwDecTCProgram(2, 4))
	const unspec = uint64(1<<64 - 1)
	tcVerdict := map[uint64]uint64{xdpRedirect: tcActRedirect, xdpPass: unspec, xdpDrop: tcActShot}
	eth := append(append([]byte(nil), pwTestDMAC...), pwTestSMAC...)
	lse := func(label uint32, bos bool) []byte {
		v := label<<12 | 64
		if bos {
			v |= 0x100
		}
		return binary.BigEndian.AppendUint32(nil, v)
	}
	cat := func(parts ...[]byte) []byte { return bytes.Join(parts, nil) }
	r := rand.New(rand.NewSource(7))
	type tcase struct {
		name  string
		rx    pwRxValue
		frame []byte
	}
	var cases []tcase
	sizes := []int{14, 15, 17, 18, 60, 255, 256, 257, 511, 512, 1514, 4000, 8999, 9000, 9018, 9468}
	for _, cw := range []bool{false, true} {
		for _, pop := range []bool{false, true} {
			for _, null := range []bool{false, true} {
				for _, tagged := range []bool{false, true} {
					for _, size := range sizes {
						inner := pwRandomFrame(r, size)
						if tagged {
							inner = cat(inner[:12], []byte{0x81, 0, 0, 0x64}, inner[12:])
						}
						stack := lse(500, true)
						if null {
							stack = cat(lse(0, false), stack)
						}
						f := cat(eth, []byte{0x88, 0x47}, stack)
						if cw {
							f = cat(f, []byte{0, 0, 0, 0})
						}
						cases = append(cases, tcase{fmt.Sprintf("cw=%v pop=%v null=%v tagged=%v size=%d", cw, pop, null, tagged, size),
							pwRxValue{Ifindex: pwTestVeth, CW: cw, PopVLAN: pop}, cat(f, inner)})
					}
				}
			}
		}
	}
	payload := bytes.Repeat([]byte{0x45}, 60)
	for name, f := range map[string][]byte{
		"IPv4":                cat(eth, []byte{8, 0}, payload),
		"short":               cat(eth, []byte{0x88, 0x47, 0}),
		"unknown label":       cat(eth, []byte{0x88, 0x47}, lse(501, true), payload),
		"transport on top":    cat(eth, []byte{0x88, 0x47}, lse(30, false), lse(500, true), payload),
		"reserved label":      cat(eth, []byte{0x88, 0x47}, lse(7, true), payload),
		"explicit null alone": cat(eth, []byte{0x88, 0x47}, lse(0, true), payload),
		"not bottom of stack": cat(eth, []byte{0x88, 0x47}, lse(500, false), payload),
		"bad control word":    cat(eth, []byte{0x88, 0x47}, lse(500, true), []byte{0x45, 0, 0, 0}, payload),
		"truncated after CW":  cat(eth, []byte{0x88, 0x47}, lse(500, true), []byte{0, 0, 0, 0}, payload[:10]),
		"truncated tag":       cat(eth, []byte{0x88, 0x47}, lse(500, true), []byte{0, 0, 0, 0}, payload[:12], []byte{0x81, 0}, payload[:2]),
		"multicast MPLS":      cat(eth, []byte{0x88, 0x48}, lse(500, true), payload),
		"header only":         cat(eth, []byte{0x88, 0x47}, lse(500, true)),
	} {
		cases = append(cases, tcase{name, pwRxValue{Ifindex: pwTestVeth, CW: true, PopVLAN: true}, f})
	}
	for _, c := range cases {
		vx, vt := pwTestVM(true), pwTestVM(true)
		vx.maps[2].hash[pwKeyBytes(500)] = c.rx.bytes()
		vt.maps[2].hash[pwKeyBytes(500)] = c.rx.bytes()
		rx, err := vx.runProg(xdp, vmRun{frame: c.frame, ifindex: pwTestOutIf})
		if err != nil {
			t.Fatalf("%s: xdp: %v", c.name, err)
		}
		rt, err := vt.runProg(tc, vmRun{frame: c.frame, tc: true, ifindex: pwTestOutIf})
		if err != nil {
			t.Fatalf("%s: tc: %v", c.name, err)
		}
		if rt.verdict != tcVerdict[rx.verdict] || rt.redirect != rx.redirect {
			t.Errorf("%s: tc verdict %d redirect %d, xdp %d %d", c.name, int64(rt.verdict), rt.redirect, rx.verdict, rx.redirect)
			continue
		}
		if rx.verdict != xdpDrop && !bytes.Equal(rt.frame, rx.frame) {
			t.Errorf("%s: frames differ (tc %d bytes, xdp %d)", c.name, len(rt.frame), len(rx.frame))
		}
		if !bytes.Equal(vx.maps[2].hash[pwKeyBytes(500)], vt.maps[2].hash[pwKeyBytes(500)]) {
			t.Errorf("%s: counters differ\nxdp % x\n tc % x", c.name, vx.maps[2].hash[pwKeyBytes(500)], vt.maps[2].hash[pwKeyBytes(500)])
		}
	}
	// larger than the program can move: dropped and counted, not passed
	vm := pwTestVM(true)
	vm.maps[2].hash[pwKeyBytes(500)] = (&pwRxValue{Ifindex: pwTestVeth}).bytes()
	big := cat(eth, []byte{0x88, 0x47}, lse(500, true), pwRandomFrame(r, pwDecTCChunks*pwDecTCChunk+1))
	if res, err := vm.runProg(tc, vmRun{frame: big, tc: true, ifindex: pwTestOutIf}); err != nil || res.verdict != tcActShot {
		t.Errorf("oversize: %v %d", err, int64(res.verdict))
	}
	if _, _, d := pwRxCounters(vm.maps[2].hash[pwKeyBytes(500)]); d != 1 {
		t.Errorf("oversize drop counter %d", d)
	}

	// an accelerated VLAN tag: the frame belongs to a VLAN subinterface
	vm = pwTestVM(true)
	vm.maps[2].hash[pwKeyBytes(500)] = (&pwRxValue{Ifindex: pwTestVeth}).bytes()
	f := cat(eth, []byte{0x88, 0x47}, lse(500, true), payload)
	res, err := vm.runProg(tc, vmRun{frame: f, tc: true, ifindex: pwTestOutIf, vlanPresent: true, vlanTCI: 13, vlanProto: uint16(le16(0x8100))})
	if err != nil || res.verdict != unspec || !bytes.Equal(res.frame, f) {
		t.Errorf("vlan present: %v %d", err, int64(res.verdict))
	}
}
