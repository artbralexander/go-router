package main

import "encoding/binary"

// The classifiers of Ethernet ring protection on the ring ports. The bridge itself always
// forwards there, and spanning tree does not run on them: these two programs are the only
// thing that blocks a ring port, per VLAN, in both directions.
//
// They are closed by default: a port without an entry, a VLAN without an entry and a state
// without an entry pass nothing. They stay on the ports, with the last state, when the
// daemon stops or crashes.
//
//	erps_port   ifindex        -> native VLAN, dropped frames
//	erps_vlan   ifindex, VLAN  -> which state counts; for the VLAN of an R-APS channel
//	                              where the messages go (oam_bpf.go)
//	erps_state  number         -> what passes: ordinary frames, R-APS messages
//
// One write to erps_state blocks or opens a port for all VLANs of an instance.

const (
	emPort = iota
	emVLAN
	emState

	erpsPassTraffic = 1
	erpsPassRAPS    = 2

	erpsPortLen  = 16
	erpsVLANLen  = 32
	erpsInPrio   = 0x05e0 // behind CFM: down MEPs of a blocked port go on working
	erpsOutPrio  = 0xb000 // the VLANs are those of the wire, as on ingress
	erpsAPSRate  = 500    // messages a second that go to the daemon
	erpsStateLen = 8
)

var (
	erpsMaps = []guardMapDef{
		emPort:  {"erps_port", 1, 4, erpsPortLen, 1024, 0},
		emVLAN:  {"erps_vlan", 1, 8, erpsVLANLen, 65536, 1},
		emState: {"erps_state", 1, 4, erpsStateLen, 1024, 0},
	}
	erpsProgs = []tcProg{
		{"bgpr_erps_in", false, erpsInPrio, func(fds []int) *bpfAsm { return erpsProgram(fds, false) }},
		{"bgpr_erps_out", true, erpsOutPrio, func(fds []int) *bpfAsm { return erpsProgram(fds, true) }},
	}
)

func erpsPortValue(native int) []byte {
	return append(ne32(uint32(native), 0), make([]byte, 8)...)
}

// erpsVLANValue: slot 0 is that no R-APS channel is there.
func erpsVLANValue(state, oamIndex int, slot uint16) []byte {
	b := ne32(uint32(state), uint32(oamIndex))
	b = binary.BigEndian.AppendUint16(b, slot)
	return append(b, make([]byte, erpsVLANLen-len(b))...)
}

func erpsStateValue(traffic, raps bool) []byte {
	return ne32(uint32(b2i(traffic)*erpsPassTraffic|b2i(raps)*erpsPassRAPS), 0)
}

func erpsProgram(fds []int, egress bool) *bpfAsm {
	const (
		kPort = -4
		kSt   = -8
		kVLAN = -16
		hdr   = -32
	)
	a := newBPFAsm()
	be16 := func(x, y byte) int32 { return int32(binary.NativeEndian.Uint16([]byte{x, y})) }
	a.movX(r6, r1)
	if egress { // what this router says on the link itself goes no further than the link
		a.ldx(bpfW, r1, r6, skbMark)
		a.jK(bpfJEQ, r1, oamMarkDown, "pass")
	}
	a.ldx(bpfW, r1, r6, skbIfindex)
	a.stx(bpfW, rFP, kPort, r1)
	a.stx(bpfW, rFP, kVLAN, r1)
	bpfLookup(a, fds[emPort], kPort)
	a.jK(bpfJEQ, r0, 0, "shot")
	a.movX(r9, r0)
	a.movX(r1, r6)
	a.movK(r2, 0)
	a.movX(r3, rFP)
	a.addK(r3, hdr)
	a.movK(r4, 16)
	a.call(fnSkbLoadBytes)
	a.jK(bpfJNE, r0, 0, "drop")
	// 01:80:c2:00:00:0X belongs to the link; spanning tree ends here
	a.ldx(bpfH, r1, rFP, hdr)
	a.jK(bpfJEQ, r1, be16(0x01, 0x00), "cisco")
	a.jK(bpfJNE, r1, be16(0x01, 0x80), "tag")
	a.ldx(bpfH, r1, rFP, hdr+2)
	a.jK(bpfJNE, r1, be16(0xc2, 0x00), "tag")
	a.ldx(bpfB, r1, rFP, hdr+4)
	a.jK(bpfJNE, r1, 0, "tag")
	a.ldx(bpfB, r1, rFP, hdr+5)
	a.jK(bpfJEQ, r1, 0, "drop")
	a.jK(bpfJLT, r1, 0x10, "pass")
	a.ja("tag")
	a.label("cisco") // 01:00:0c:cc:cc:cd, spanning tree of a VLAN
	a.ldx(bpfH, r1, rFP, hdr+2)
	a.jK(bpfJNE, r1, be16(0x0c, 0xcc), "tag")
	a.ldx(bpfH, r1, rFP, hdr+4)
	a.jK(bpfJEQ, r1, be16(0xcc, 0xcd), "drop")

	a.label("tag")
	a.ldx(bpfW, r1, r6, skbVlanPresent)
	a.jK(bpfJEQ, r1, 0, "native")
	a.ldx(bpfW, r1, r6, skbVlanProto)
	a.jK(bpfJNE, r1, int32(htons16(0x8100)), "native") // the bridge gives it the native VLAN as well
	a.ldx(bpfW, r7, r6, skbVlanTCI)
	a.andK(r7, 0xfff)
	a.jK(bpfJNE, r7, 0, "vlan")
	a.label("native")
	a.ldx(bpfW, r7, r9, 0)
	a.label("vlan")
	a.stx(bpfW, rFP, kVLAN+4, r7)
	bpfLookup(a, fds[emVLAN], kVLAN)
	a.jK(bpfJEQ, r0, 0, "drop")
	a.movX(r8, r0)
	a.ldx(bpfW, r1, r8, 0)
	a.stx(bpfW, rFP, kSt, r1)
	bpfLookup(a, fds[emState], kSt)
	a.jK(bpfJEQ, r0, 0, "drop")
	a.ldx(bpfW, r7, r0, 0)
	a.ldx(bpfH, r1, r8, 8)
	a.jK(bpfJEQ, r1, 0, "traffic")
	a.ldx(bpfH, r1, rFP, hdr+12)
	a.jK(bpfJNE, r1, be16(ethPCFM>>8, ethPCFM&0xff), "traffic")
	a.ldx(bpfB, r1, rFP, hdr+15)
	a.jK(bpfJNE, r1, oamAPS, "traffic")
	if !egress {
		a.call(fnKtimeGetNS)
		a.ldx(bpfDW, r1, r8, 16)
		a.movX(r2, r0)
		a.subX(r2, r1)
		a.jK(bpfJLT, r2, 1_000_000_000, "count")
		a.stx(bpfDW, r8, 16, r0)
		a.movK(r1, 0)
		a.stx(bpfDW, r8, 24, r1)
		a.label("count")
		a.ldx(bpfDW, r1, r8, 24)
		a.jK(bpfJGE, r1, erpsAPSRate, "raps")
		a.movK(r1, 1)
		a.xadd(r8, 24, r1)
		oamPunt(a, r8, 4, 8)
		// the frame itself goes on around the ring with its own type
		a.movK(r1, be16(ethPCFM>>8, ethPCFM&0xff))
		a.stx(bpfH, rFP, -40, r1)
		a.movX(r1, r6)
		a.movK(r2, 12)
		a.movX(r3, rFP)
		a.addK(r3, -40)
		a.movK(r4, 2)
		a.movK(r5, 0)
		a.call(fnSkbStoreBytes)
		a.jK(bpfJNE, r0, 0, "drop")
	}
	a.label("raps")
	a.jK(bpfJSET, r7, erpsPassRAPS, "pass")
	a.ja("drop")
	a.label("traffic")
	a.jK(bpfJSET, r7, erpsPassTraffic, "pass")
	a.label("drop")
	bpfCount(a, r9, 8, -1)
	a.label("shot")
	a.movK(r0, tcActShot)
	a.exit()
	a.label("pass")
	a.movK(r0, tcActUnspec)
	a.exit()
	return a
}
