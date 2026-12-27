package main

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"net/netip"
	"slices"
	"testing"
	"time"
)

func snoopIP4(src byte, dst string, proto byte, pdu []byte) []byte {
	d := netip.MustParseAddr(dst).As4()
	b := []byte{1, 0, 0x5e, d[1] & 0x7f, d[2], d[3], 2, 0, 0, 0, 9, src, 8, 0}
	h := make([]byte, 24)
	h[0], h[8], h[9] = 0x46, 1, proto
	binary.BigEndian.PutUint16(h[2:], uint16(24+len(pdu)))
	copy(h[12:], []byte{192, 0, 2, src})
	copy(h[16:], d[:])
	copy(h[20:], []byte{0x94, 4, 0, 0})
	return slices.Concat(b, h, pdu)
}

func snoopIP6(src byte, typ byte) []byte {
	b := []byte{0x33, 0x33, 0, 0, 0, 0x16, 2, 0, 0, 0, 9, src, 0x86, 0xdd}
	h := make([]byte, 48)
	h[0], h[5], h[6], h[7] = 0x60, 36, 0, 1
	h[40], h[42] = 58, 5
	return slices.Concat(b, h, append([]byte{typ}, make([]byte, 27)...))
}

func TestVPCSnoopFrames(t *testing.T) {
	ga := netip.MustParseAddr("239.1.1.1")
	udp := snoopIP4(1, "239.1.1.1", 17, make([]byte, 8))
	frag := snoopIP4(1, "239.1.1.1", 2, encodeIGMPReportV2(ga))
	frag[14+6] = 0x20
	unicast := snoopIP4(1, "239.1.1.1", 2, encodeIGMPReportV2(ga))
	unicast[0] = 2
	short := snoopIP6(1, 143)[:14+45]
	for _, x := range []struct {
		name         string
		f            []byte
		want, filter bool
	}{
		{"IGMP report", snoopIP4(1, "239.1.1.1", 2, encodeIGMPReportV2(ga)), true, true},
		{"IGMP leave", snoopIP4(1, "224.0.0.2", 2, encodeIGMPLeave(ga)), true, true},
		{"PIM hello", snoopIP4(1, "224.0.0.13", 103, []byte{0x20, 0, 0, 0}), true, true},
		{"PIM to one router", snoopIP4(1, "239.1.1.1", 103, []byte{0x20, 0, 0, 0}), false, true},
		{"MLD report", snoopIP6(1, 143), true, true},
		{"MLD query", snoopIP6(1, 130), true, true},
		{"neighbor discovery", snoopIP6(1, 135), false, true},
		{"a short MLD frame", short, false, true},
		{"UDP", udp, false, false},
		{"a fragment", frag, false, true},
		{"to one host", unicast, false, true},
		{"ARP", testFrame("ff:ff:ff:ff:ff:ff", "02:00:00:00:00:02", 0x0806), false, false},
	} {
		if got := vpcSnooped(x.f); got != x.want {
			t.Errorf("%s: %v", x.name, got)
		}
		// the packet type is beside the frame: from there on
		rows := slices.Clone(vpcSnoopFilter[2:])
		if got := cbpfAccepts(t, rows, x.f); got != x.filter {
			t.Errorf("%s: the socket's filter says %v", x.name, got)
		}
	}
}

func TestVPCReplayProgram(t *testing.T) {
	f := vpcPorts(t, 4094)
	run := func(mark uint32, iif int) vmResult {
		t.Helper()
		res, err := f.vm.runProg(f.keep[vpcProgReplay].code, vmRun{frame: snoopIP6(1, 143), tc: true, ifindex: f.ifs["po1"], iif: iif, mark: mark})
		if err != nil {
			t.Fatal(err)
		}
		return res
	}
	if r := run(vpcReplayMark, 0); int32(r.verdict) != tcActRedirect || r.redirect != f.ifs["po1"] || !r.ingress || r.mark != 0 {
		t.Errorf("a frame to play back: %+v", r)
	}
	if r := run(0, 0); int32(r.verdict) != tcActUnspec {
		t.Errorf("another frame of the router: %+v", r)
	}
	if r := run(vpcReplayMark, f.ifs["eth9"]); int32(r.verdict) != tcActUnspec {
		t.Errorf("a forwarded frame that has the mark: %+v", r)
	}
}

// Two routers: what one hears the other plays back, once, and only then the legs stop
// getting everything.
func TestVPCSnoop(t *testing.T) {
	now := time.Unix(1e9, 0)
	var r [2]*vpcSnoop
	open := [2]bool{true, true}
	sess := uint64(1)
	var got [2][]vpcReplay
	var ports [2]map[string]bool
	run := func(d time.Duration) {
		for end := now.Add(d); now.Before(end); now = now.Add(200 * time.Millisecond) {
			for i := range r {
				v := vpcSnoopView{Session: sess, Legs: map[int]vpcSnoopLeg{1: {"po1", []string{"eth1"}, open[i]}, 2: {"po2", []string{"eth2"}, true}}}
				ports[i] = r[i].step(v, now)
			}
			for i := range r {
				out, in := r[i].take()
				got[i] = append(got[i], in...)
				if len(out) > 0 {
					if err := checkVPCSnoop(out); err != nil {
						t.Fatal(err)
					}
					r[1-i].told(out, now)
				}
			}
		}
	}
	clearGot := func() { got = [2][]vpcReplay{} }
	r[0], r[1] = newVPCSnoop(), newVPCSnoop()
	run(5 * time.Second)
	join, leave := snoopIP6(1, 131), snoopIP6(1, 132)
	r[0].heard(1, 10, join, now)
	r[0].heard(1, 10, testFrame("ff:ff:ff:ff:ff:ff", "02:00:00:00:00:02", 0x0806), now)
	run(time.Second)
	if len(got[0]) != 0 || len(got[1]) != 1 || got[1][0].Port != "po1" || got[1][0].VLAN != 10 || !bytes.Equal(got[1][0].Frame, join) {
		t.Fatalf("played back: %+v", got)
	}
	run(4 * time.Minute)
	if !ports[0]["po1"] || !ports[1]["po2"] {
		t.Fatal("a leg stopped getting everything before every receiver was heard")
	}
	r[0].heard(1, 10, join, now)
	run(time.Minute)
	if ports[0]["po1"] || ports[1]["po2"] {
		t.Fatal("the legs still get everything")
	}
	// a leg that returns hears what was said meanwhile, in order
	r[1].heard(1, 10, leave, now)
	run(time.Second)
	clearGot()
	open[0] = false
	run(5 * time.Second)
	if len(got[0]) != 0 {
		t.Fatalf("played back on a closed leg: %+v", got[0])
	}
	open[0] = true
	run(5 * time.Second)
	if len(got[0]) != 4 || !bytes.Equal(got[0][0].Frame, join) || !bytes.Equal(got[0][1].Frame, leave) || !bytes.Equal(got[0][2].Frame, join) {
		t.Fatalf("the leg that returned got %+v", got[0])
	}
	// the other router goes: everything again, and what it told is still known
	sess = 0
	run(time.Second)
	if !ports[0]["po1"] {
		t.Fatal("without a session the legs do not get everything")
	}
	sess = 2
	run(vpcSnoopWait + time.Second)
	if ports[0]["po1"] {
		t.Fatal("with a new session the legs get everything for ever")
	}
	// a flood of reports: nothing grows, and the leg gets everything
	for i := range 20000 {
		r[0].heard(2, 0, snoopIP4(1, "239.0.0.1", 2, []byte(fmt.Sprintf("%08d", i))), now)
	}
	if len(r[0].cache) > vpcSnoopMax {
		t.Errorf("%d frames are remembered", len(r[0].cache))
	}
	out, _ := r[0].take()
	if len(out) > vpcSnoopBurst {
		t.Errorf("%d frames are passed on", len(out))
	}
	run(time.Second)
	if !ports[0]["po2"] || ports[0]["po1"] {
		t.Errorf("after too many reports on vpc 2: %v", ports[0])
	}
}
