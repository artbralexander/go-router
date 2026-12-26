package main

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"math/rand"
	"net/netip"
	"testing"
)

// evTestVM has the maps of the EVPN programs besides those of the pseudowires.
func evTestVM() *bpfVM {
	vm := pwTestVM(true)
	vm.maps[5] = newVMHash(mhKnownKeyLen, 4) // fdb
	vm.maps[6] = newVMHash(8, 4)             // group
	vm.maps[7] = newVMHash(4, pwTxValueLen)  // nh
	vm.maps[8] = newVMHash(8, pwTxValueLen)  // esitx
	vm.maps[9] = newVMHash(4, 4)             // src
	vm.maps[10] = newVMHash(8, 8)            // split
	return vm
}

func evTestTx(cw bool, labels ...uint32) *pwTxValue {
	return &pwTxValue{OutIf: pwTestOutIf, NextHop: netip.MustParseAddr("192.0.2.2"), Labels: labels, CW: cw}
}

func TestEVPNMPLSUnicastProgram(t *testing.T) {
	code := assemblePW(t, evUniProgram(5, 6, 7))
	r := rand.New(rand.NewSource(11))
	vm := evTestVM()
	frame := pwRandomFrame(r, 200)
	key := string(mhKnownKey(pwTestVeth, frame[:6]))
	for nl := 1; nl <= evMaxLabels; nl++ {
		for _, cw := range []bool{false, true} {
			for _, accel := range []bool{false, true} {
				v := evTestTx(cw, []uint32{100000, 200, 300, 400}[4-nl:]...)
				vm.maps[7].hash[string(evU32(3))] = v.bytes()
				vm.maps[5].hash[key] = evU32(3)
				in := vmRun{frame: frame, tc: true, ifindex: pwTestVeth}
				var tag *[2]uint16
				if accel {
					in.vlanPresent, in.vlanTCI, in.vlanProto, tag = true, 7, uint16(le16(0x8100)), &[2]uint16{0x8100, 7}
				}
				res, err := vm.runProg(code, in)
				if err != nil || res.verdict != tcActRedirect || !bytes.Equal(res.frame, pwRefEncap(frame, tag, v)) {
					t.Fatalf("%d labels, cw %v, tag %v: %v, verdict %d", nl, cw, accel, err, res.verdict)
				}
			}
		}
	}
	// flows spread over a group, and one flow stays on one next hop
	const group = mhGroupBase + 1
	a, b := evTestTx(false, 500), evTestTx(false, 600)
	vm.maps[7].hash[string(evU32(1))], vm.maps[7].hash[string(evU32(2))] = a.bytes(), b.bytes()
	vm.maps[5].hash[key] = evU32(group)
	for i := range uint32(evBuckets) {
		vm.maps[6].hash[string(evPairKey(group, i))] = evU32(1 + i%2)
	}
	for h := range uint32(64) {
		res, err := vm.runProg(code, vmRun{frame: frame, tc: true, ifindex: pwTestVeth, hash: h * 0x01000001})
		want := pwRefEncap(frame, nil, []*pwTxValue{a, b}[h%2])
		if err != nil || !bytes.Equal(res.frame, want) {
			t.Fatalf("hash %d: %v", h, err)
		}
	}
	// what has no way out is dropped, not sent somewhere
	drop := func(name string, in vmRun) {
		t.Helper()
		in.tc = true
		if res, err := vm.runProg(code, in); err != nil || res.verdict != tcActShot {
			t.Errorf("%s: %v, verdict %d", name, err, res.verdict)
		}
	}
	drop("another MAC", vmRun{frame: pwRandomFrame(r, 60), ifindex: pwTestVeth})
	drop("another instance", vmRun{frame: frame, ifindex: 33})
	clear(vm.maps[6].hash)
	drop("empty group", vmRun{frame: frame, ifindex: pwTestVeth})
	vm.maps[5].hash[key] = evU32(77)
	drop("next hop gone", vmRun{frame: frame, ifindex: pwTestVeth})
}

func TestEVPNMPLSFloodProgram(t *testing.T) {
	code := assemblePW(t, evFloodProgram(1, 8))
	vm := evTestVM()
	frame := pwRandomFrame(rand.New(rand.NewSource(12)), 90)
	plain, seg := evTestTx(true, 40, 500), evTestTx(true, 40, 500, 700)
	vm.maps[1].hash[pwKeyBytes(pwTestVeth)] = plain.bytes()
	vm.maps[8].hash[string(evPairKey(pwTestVeth, 2))] = seg.bytes()
	for mark, v := range map[uint32]*pwTxValue{0: plain, 2: seg, 3: plain} {
		res, err := vm.runProg(code, vmRun{frame: frame, tc: true, ifindex: pwTestVeth, mark: mark})
		if err != nil || res.verdict != tcActRedirect || !bytes.Equal(res.frame, pwRefEncap(frame, nil, v)) {
			t.Errorf("mark %d: %v, verdict %d", mark, err, res.verdict)
		}
		if res.mark != 0 {
			t.Errorf("mark %d: the frame leaves with mark %d", mark, res.mark)
		}
	}
	if res, _ := vm.runProg(code, vmRun{frame: frame, tc: true, ifindex: 33}); res.verdict != tcActShot {
		t.Errorf("another device: verdict %d", res.verdict)
	}
}

func TestEVPNMPLSSegmentPrograms(t *testing.T) {
	src, split := assemblePW(t, evSrcProgram(9)), assemblePW(t, evSplitProgram(10, 11, 12))
	vm := evTestVM()
	const port, block = 21, 22
	vm.maps[9].hash[pwKeyBytes(port)] = evU32(5)
	vm.maps[10].hash[string(evPairKey(port, block))] = make([]byte, 8)
	frame := pwRandomFrame(rand.New(rand.NewSource(13)), 60)
	for iif, want := range map[int]uint32{port: 5, 77: 0, 0: 0} {
		// the mark another program left is not taken for a segment
		res, err := vm.runProg(src, vmRun{frame: frame, tc: true, ifindex: 50, iif: iif, mark: 9})
		if err != nil || int32(res.verdict) != tcActUnspec || res.mark != want {
			t.Errorf("from %d: %v, verdict %d, mark %d", iif, err, int32(res.verdict), res.mark)
		}
	}
	for iif, verdict := range map[int]int32{block: tcActShot, 77: tcActUnspec} {
		res, err := vm.runProg(split, vmRun{frame: frame, tc: true, ifindex: port, iif: iif})
		if err != nil || int32(res.verdict) != verdict {
			t.Errorf("out of the segment's port from %d: %v, verdict %d", iif, err, int32(res.verdict))
		}
	}
	// what the others flood passes while the daemon lives
	vm.maps[10].hash[string(evPairKey(port, 23|evGated))] = make([]byte, 8)
	for _, x := range []struct {
		now   uint64
		alive bool
		want  int32
	}{{50, true, tcActUnspec}, {100, true, tcActShot}, {50, false, tcActShot}} {
		vm.now, vm.maps[11], vm.progs = x.now, gateLease(100), map[int]bool{12: x.alive}
		for iif, want := range map[int]int32{23: x.want, 77: tcActUnspec} {
			res, err := vm.runProg(split, vmRun{frame: frame, tc: true, ifindex: port, iif: iif})
			if err != nil || int32(res.verdict) != want {
				t.Errorf("at %d, alive %v, from %d: %v, verdict %d", x.now, x.alive, iif, err, int32(res.verdict))
			}
		}
	}
	if n := binary.NativeEndian.Uint64(vm.maps[10].hash[string(evPairKey(port, block))]); n != 1 {
		t.Errorf("%d drops counted", n)
	}
}

// What the flood program sends comes out of the right device of the other PE, by the
// flood label alone or with a segment's under it, on XDP and on tc.
func TestEVPNMPLSDecap(t *testing.T) {
	enc := assemblePW(t, evUniProgram(5, 6, 7))
	xdp, tc := assemblePW(t, pwDecProgram(2, 4)), assemblePW(t, pwDecTCProgram(2, 4))
	r := rand.New(rand.NewSource(14))
	for _, null := range []bool{false, true} {
		for _, cw := range []bool{false, true} {
			for _, esi := range []uint32{0, 900, 901, 902} {
				name := fmt.Sprintf("explicit-null %v, cw %v, segment label %d", null, cw, esi)
				vm := evTestVM()
				vm.maps[2].hash[pwKeyBytes(500)] = (&pwRxValue{Ifindex: 60, CW: cw}).bytes()
				vm.maps[2].hash[pwKeyBytes(902)] = (&pwRxValue{Ifindex: 63, CW: cw}).bytes()
				vm.maps[4].hash[string(evPairKey(500, 900))] = (&pwRxValue{Ifindex: 61, CW: cw}).bytes()
				vm.maps[4].hash[string(evPairKey(501, 901))] = (&pwRxValue{Ifindex: 62, CW: cw}).bytes()
				ls := []uint32{500}
				if null {
					ls = []uint32{0, 500}
				}
				if esi != 0 {
					ls = append(ls, esi)
				}
				frame := pwRandomFrame(r, 60+r.Intn(1300))
				vm.maps[5].hash[string(mhKnownKey(pwTestVeth, frame[:6]))] = evU32(1)
				vm.maps[7].hash[string(evU32(1))] = evTestTx(cw, ls...).bytes()
				res, err := vm.runProg(enc, vmRun{frame: frame, tc: true, ifindex: pwTestVeth})
				if err != nil {
					t.Fatal(err)
				}
				want := map[uint32]int{0: 60, 900: 61}[esi] // 901 is of another instance, 902 a service label
				x, err := vm.runProg(xdp, vmRun{frame: res.frame, ifindex: pwTestOutIf})
				if err != nil {
					t.Fatalf("%s: %v", name, err)
				}
				y, err := vm.runProg(tc, vmRun{frame: res.frame, tc: true, ifindex: pwTestOutIf})
				if err != nil {
					t.Fatalf("%s: tc: %v", name, err)
				}
				if want == 0 {
					if x.verdict != xdpPass || int32(y.verdict) != tcActUnspec || !bytes.Equal(x.frame, res.frame) || !bytes.Equal(y.frame, res.frame) {
						t.Errorf("%s: not left alone: %d %d", name, x.verdict, int32(y.verdict))
					}
					continue
				}
				if x.verdict != xdpRedirect || x.redirect != want || !bytes.Equal(x.frame, frame) {
					t.Errorf("%s: XDP verdict %d to %d", name, x.verdict, x.redirect)
				}
				if y.verdict != tcActRedirect || y.redirect != want || !bytes.Equal(y.frame, frame) {
					t.Errorf("%s: tc verdict %d to %d", name, y.verdict, y.redirect)
				}
			}
		}
	}
}
