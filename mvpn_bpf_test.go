package main

import (
	"bytes"
	"encoding/binary"
	"math/rand"
	"net/netip"
	"testing"
)

const (
	mvTestOuter = 21
	mvTestInner = 22
)

func mvTestVM() *bpfVM {
	vm := pwTestVM(true)
	vm.maps[5] = newVMHash(4, pwTxValueLen)
	vm.maps[6] = newVMHash(mvKeyLen, mvTxValueLen)
	vm.maps[7] = newVMHash(mvKeyLen, mvRxValueLen)
	return vm
}

// mvTestPacket is an Ethernet frame with an IP packet of n octets of payload.
func mvTestPacket(r *rand.Rand, s, g netip.Addr, n int) []byte {
	f := []byte{1, 0, 0x5e, 1, 1, 1, 2, 0, 0, 0, 0, 1}
	if s.Is4() {
		f = append(f, 8, 0, 0x45, 0, 0, 0, 0, 0, 0, 0, 16, 17, 0, 0)
		binary.BigEndian.PutUint16(f[16:], uint16(20+n))
	} else {
		f = append(f, 0x86, 0xdd, 0x60, 0, 0, 0, 0, 0, 17, 16)
		binary.BigEndian.PutUint16(f[18:], uint16(n))
	}
	f = append(append(f, s.AsSlice()...), g.AsSlice()...)
	p := make([]byte, n)
	r.Read(p)
	return append(f, p...)
}

var mvTestFlows = [][2]netip.Addr{
	{netip.MustParseAddr("192.0.2.10"), netip.MustParseAddr("232.1.1.1")},
	{netip.MustParseAddr("2001:db8:1::10"), netip.MustParseAddr("ff3e::8000:1")},
}

// mvRefCopy is what a PE must be sent: the reference model of mvTxProgram.
func mvRefCopy(frame []byte, v *pwTxValue) []byte {
	out := append(append([]byte(nil), pwTestDMAC...), pwTestSMAC...)
	out = append(out, 0x88, 0x47)
	for i, l := range v.Labels {
		lse := l<<12 | 255
		if i == len(v.Labels)-1 {
			lse |= 0x100
		}
		out = binary.BigEndian.AppendUint32(out, lse)
	}
	return append(out, frame[14:]...)
}

func TestMVPNReplication(t *testing.T) {
	code := assemblePW(t, mvTxProgram(6, 5))
	r := rand.New(rand.NewSource(5))
	for round := range 300 {
		vm := mvTestVM()
		fl := mvTestFlows[round%2]
		// next hops with one to four labels; some have no path
		var ids []uint32
		var want [][]byte
		n := r.Intn(12)
		if round < 2 {
			n = mvMaxCopies
		}
		frame := mvTestPacket(r, fl[0], fl[1], r.Intn(1500-60)+1)
		for i := range n {
			id := uint32(100 + i)
			ids = append(ids, id)
			if r.Intn(6) == 0 {
				continue
			}
			v := &pwTxValue{OutIf: pwTestOutIf, NextHop: netip.MustParseAddr("192.0.2.2")}
			for range r.Intn(mvMaxLabels) + 1 {
				v.Labels = append(v.Labels, uint32(16+r.Intn(1<<20-16)))
			}
			if r.Intn(8) == 0 {
				v.NextHop = netip.MustParseAddr("192.0.2.3") // no route
			}
			vm.maps[5].hash[pwKeyBytes(id)] = v.bytes()
			if c := mvRefCopy(frame, v); v.NextHop == netip.MustParseAddr("192.0.2.2") && len(c)-14 <= 1500 {
				want = append(want, c)
			}
		}
		vm.maps[6].hash[string(mvFlowKey(mvTestOuter, fl[0], fl[1]))] = mvTxValue(ids)
		res, err := vm.runProg(code, vmRun{frame: frame, tc: true, ifindex: mvTestOuter})
		if err != nil {
			t.Fatal(err)
		}
		if res.verdict != tcActShot || len(res.clones) != len(want) {
			t.Fatalf("round %d: verdict %d, %d copies, want %d", round, res.verdict, len(res.clones), len(want))
		}
		for i, c := range res.clones {
			if c.ifindex != pwTestOutIf || !bytes.Equal(c.frame, want[i]) {
				t.Fatalf("round %d copy %d to %d:\n%x\nwant\n%x", round, i, c.ifindex, c.frame, want[i])
			}
		}
	}
}

func TestMVPNReplicationDrops(t *testing.T) {
	code := assemblePW(t, mvTxProgram(6, 5))
	r := rand.New(rand.NewSource(6))
	vm := mvTestVM()
	fl := mvTestFlows[0]
	vm.maps[5].hash[pwKeyBytes(1)] = evTestTx(false, 100).bytes()
	vm.maps[6].hash[string(mvFlowKey(mvTestOuter, fl[0], fl[1]))] = mvTxValue([]uint32{1})
	good := mvTestPacket(r, fl[0], fl[1], 100)
	arp := bytes.Clone(good)
	arp[13] = 6
	for name, in := range map[string]vmRun{
		"another group":  {frame: mvTestPacket(r, fl[0], netip.MustParseAddr("232.1.1.2"), 100), ifindex: mvTestOuter},
		"another source": {frame: mvTestPacket(r, netip.MustParseAddr("192.0.2.11"), fl[1], 100), ifindex: mvTestOuter},
		"another device": {frame: good, ifindex: mvTestOuter + 5},
		"not IP":         {frame: arp, ifindex: mvTestOuter},
		"cut":            {frame: good[:30], ifindex: mvTestOuter},
		"segments":       {frame: good, ifindex: mvTestOuter, gso: true},
	} {
		in.tc = true
		if res, err := vm.runProg(code, in); err != nil || res.verdict != tcActShot || len(res.clones) != 0 {
			t.Errorf("%s: %v %d, %d copies", name, err, res.verdict, len(res.clones))
		}
	}
}

// TestMVPNReceive runs both decapsulation programs and the filter one after the other,
// against the rule: a packet comes in if its label is this VRF's and its flow is joined
// at the PE the label was given to.
func TestMVPNReceive(t *testing.T) {
	xdp, tc, rx := assemblePW(t, pwDecProgram(2, 4)), assemblePW(t, pwDecTCProgram(2, 4)), assemblePW(t, mvRxProgram(7))
	r := rand.New(rand.NewSource(7))
	vm := mvTestVM()
	labels := map[uint32]uint32{2001: 1, 2002: 2, 2003: 0x123456, 2004: mvAnySender}
	for l, sender := range labels {
		vm.maps[2].hash[pwKeyBytes(l)] = (&pwRxValue{Ifindex: mvTestOuter, IP: true, Sender: sender}).bytes()
	}
	type want struct{ a, b uint32 }
	joined := map[int]want{0: {2, 0}, 1: {0x123456, mvAnySender}, 2: {0, 0}}
	flows := append([][2]netip.Addr{}, mvTestFlows...)
	flows = append(flows, [2]netip.Addr{netip.MustParseAddr("192.0.2.77"), mvTestFlows[0][1]}, [2]netip.Addr{mvTestFlows[1][0], netip.MustParseAddr("ff3e::8000:2")})
	for i, w := range joined {
		vm.maps[7].hash[string(mvFlowKey(mvTestInner, flows[i][0], flows[i][1]))] = mvRxValue(w.a, w.b)
	}
	vm.maps[7].hash[string(mvOtherKey(mvTestInner))] = mvRxValue(0, 0)
	took := 0
	for range 600 {
		i := r.Intn(len(flows))
		label := uint32(2001 + r.Intn(4))
		pkt := mvTestPacket(r, flows[i][0], flows[i][1], r.Intn(1400)+1)
		v := &pwTxValue{Labels: []uint32{label}}
		if r.Intn(2) == 0 {
			v.Labels = []uint32{0, label} // explicit null on top
		}
		frame := mvRefCopy(pkt, v)
		a, err := vm.runProg(xdp, vmRun{frame: frame, ifindex: pwTestOutIf})
		if err != nil || a.redirect != mvTestOuter {
			t.Fatalf("xdp: %v %+v", err, a)
		}
		b, err := vm.runProg(tc, vmRun{frame: frame, tc: true, ifindex: pwTestOutIf})
		if err != nil || b.redirect != mvTestOuter || !bytes.Equal(a.frame, b.frame) {
			t.Fatalf("tc: %v\n%x\nxdp\n%x", err, b.frame, a.frame)
		}
		if !bytes.Equal(a.frame[14:], pkt[14:]) || !bytes.Equal(a.frame[12:14], pkt[12:14]) || a.frame[0]&1 == 0 {
			t.Fatalf("decapsulated\n%x\nwant\n%x", a.frame, pkt)
		}
		res, err := vm.runProg(rx, vmRun{frame: a.frame, tc: true, ifindex: mvTestInner})
		if err != nil {
			t.Fatal(err)
		}
		w, ok := joined[i]
		s := labels[label]
		in := ok && (s == w.a || s == w.b)
		if in {
			took++
		}
		if in == (res.verdict == tcActShot) {
			t.Fatalf("flow %d with label %d: verdict %d, want in %v", i, label, res.verdict, in)
		}
	}
	if took == 0 {
		t.Error("nothing came in")
	}
	// what did not come from the decapsulation
	for i := range 2 {
		if res, err := vm.runProg(rx, vmRun{frame: mvTestPacket(r, flows[i][0], flows[i][1], 50), tc: true, ifindex: mvTestInner}); err != nil || res.verdict != tcActShot {
			t.Errorf("a packet without a label: %v %d", err, res.verdict)
		}
	}
	// a label with something else than IP under it
	bad := mvRefCopy(mvTestPacket(r, flows[0][0], flows[0][1], 50), &pwTxValue{Labels: []uint32{2001}})
	bad[18] = 0x15
	if res, err := vm.runProg(xdp, vmRun{frame: bad, ifindex: 2}); err != nil || res.verdict != xdpDrop {
		t.Errorf("xdp, not IP: %v %d", err, res.verdict)
	}
	if res, err := vm.runProg(tc, vmRun{frame: bad, tc: true, ifindex: 2}); err != nil || res.verdict != tcActShot {
		t.Errorf("tc, not IP: %v %d", err, res.verdict)
	}
}
