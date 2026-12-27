package main

import (
	"bytes"
	"encoding/binary"
	"math/rand"
	"net/netip"
	"testing"
)

func evTestSID(sid string, outs ...uint32) *pwTxValue {
	return &pwTxValue{SID: netip.MustParseAddr(sid), Src: netip.MustParseAddr("2001:db8:ffff::1"), OutIfs: outs}
}

// evRefSRv6 is what the encapsulation must produce.
func evRefSRv6(frame []byte, accel *[2]uint16, v *pwTxValue, hash uint32) []byte {
	inner := bytes.Clone(frame[:12])
	if accel != nil {
		inner = binary.BigEndian.AppendUint16(binary.BigEndian.AppendUint16(inner, accel[0]), accel[1])
	}
	inner = append(inner, frame[12:]...)
	out := append(append(bytes.Clone(pwTestDMAC), pwTestSMAC...), 0x86, 0xdd)
	out = binary.BigEndian.AppendUint32(out, 6<<28|hash&0xfffff)
	out = binary.BigEndian.AppendUint16(out, uint16(len(inner)))
	out = append(append(append(out, 143, 64), v.Src.AsSlice()...), v.SID.AsSlice()...)
	return append(out, inner...)
}

func TestEVPNSRv6Programs(t *testing.T) {
	uni, flood, wire := assemblePW(t, evUniProgram(5, 6, 7)), assemblePW(t, evFloodProgram(1, 8)), assemblePW(t, evWireProgram(6, 7))
	r := rand.New(rand.NewSource(21))
	vm := evTestVM()
	routes, neigh := map[uint32]string{41: "fc00:0:2::/48", 42: "fc00:0:2::/48"}, true
	vm.fib = func(p []byte, flags int64) int64 {
		out := binary.NativeEndian.Uint32(p[8:])
		if p[0] != afInet6 || flags != bpfFibDirect|bpfFibOutput || routes[out] == "" || !pfx(routes[out]).Contains(netip.AddrFrom16([16]byte(p[32:48]))) {
			return 1
		}
		if binary.NativeEndian.Uint16(p[6:]) > 1500 {
			return fibFragNeeded
		}
		if !neigh {
			return fibNoNeigh
		}
		copy(p[52:], pwTestSMAC)
		copy(p[58:], pwTestDMAC)
		return 0
	}
	v := evTestSID("fc00:0:2:41::", 41, 42)
	put := func() {
		vm.maps[7].hash[string(evU32(1))] = v.bytes()
		vm.maps[1].hash[pwKeyBytes(pwTestVeth)] = v.bytes()
		for i := range uint32(evBuckets) {
			vm.maps[6].hash[string(evPairKey(pwTestVeth, i))] = evU32(1)
		}
	}
	put()
	seg := evTestSID("fc00:0:2:42:7::", 42)
	vm.maps[8].hash[string(evPairKey(pwTestVeth, 3))] = seg.bytes()
	used := map[int]int{}
	for i := range 400 {
		frame := pwRandomFrame(r, 14+r.Intn(1432))
		vm.maps[5].hash[string(mhKnownKey(pwTestVeth, frame[:6]))] = evU32(1)
		hash := r.Uint32()
		in := vmRun{frame: frame, tc: true, ifindex: pwTestVeth, hash: hash}
		var tag *[2]uint16
		if i%2 == 0 {
			in.vlanPresent, in.vlanTCI, in.vlanProto, tag = true, 7, uint16(le16(0x8100)), &[2]uint16{0x8100, 7}
		}
		for name, code := range map[string][]byte{"unicast": uni, "flood": flood, "wire": wire} {
			res, err := vm.runProg(code, in)
			if err != nil || res.verdict != tcActRedirect || !bytes.Equal(res.frame, evRefSRv6(frame, tag, v, hash)) {
				t.Fatalf("%s, %d octets, tag %v: %v, verdict %d\n%x", name, len(frame), tag, err, res.verdict, res.frame)
			}
			if want := []int{41, 42}[hash>>8&1]; res.redirect != want {
				t.Fatalf("%s: hash %x leaves by %d, want %d", name, hash, res.redirect, want)
			}
			used[res.redirect]++
		}
		in.mark = 3
		if res, err := vm.runProg(flood, in); err != nil || !bytes.Equal(res.frame, evRefSRv6(frame, tag, seg, hash)) || res.redirect != 42 || res.mark != 0 {
			t.Fatalf("from a segment: %v, to %d", err, res.redirect)
		}
	}
	if used[41] == 0 || used[42] == 0 {
		t.Errorf("flows per interface: %v", used)
	}
	// labels still work with the same programs
	frame := pwRandomFrame(r, 100)
	vm.maps[5].hash[string(mhKnownKey(pwTestVeth, frame[:6]))] = evU32(1)
	shot := func(name string, n int, counter int) {
		t.Helper()
		put()
		f := pwRandomFrame(r, n)
		copy(f, frame[:12])
		res, err := vm.runProg(uni, vmRun{frame: f, tc: true, ifindex: pwTestVeth})
		if err != nil || res.verdict != tcActShot {
			t.Errorf("%s: %v, verdict %d", name, err, res.verdict)
		}
		if c := binary.NativeEndian.Uint64(vm.maps[7].hash[string(evU32(1))][counter:]); c != 1 {
			t.Errorf("%s: counted %d times", name, c)
		}
	}
	shot("larger than the core link", 1461, pwTxDropped)
	neigh = false
	shot("no neighbor", 100, pwTxNoNeigh)
	neigh, routes = true, map[uint32]string{43: "fc00:0:2::/48"}
	shot("the route leaves by another interface now", 100, pwTxDropped)
}
