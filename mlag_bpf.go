package main

import (
	"hash/fnv"
	"net"
	"slices"
	"strings"
)

// The classifiers of a vPC domain (mlag.go decides which is where). They have no maps:
// a program that is attached is the state, so it survives the daemon, and the next one can
// read it. Two programs with one priority replace each other in one step.
//
//	leg, egress      bgpr_vpc_block  drops what came in by the peer link
//	                 bgpr_vpc_pass   the other router's leg is down: lets it pass
//	                 bgpr_vpc_replay a frame the router plays back (mlag_mcast.go) goes in there
//	member links     bgpr_vpc_gate   a closed leg: drops everything, LACP too
//	                 bgpr_vpc_join   only LACP passes: the bundle forms, no frame is taken
//	                 bgpr_vpc_lacp   gives this router's LACP ports numbers of their own
//	peer link        bgpr_vpc_link   only the control VLAN passes
//
// A frame that came in by the peer link has been delivered to every leg that is up by the
// router it came from. That one rule keeps copies and loops away; it is checked on the way
// out because only then the bridge has decided where a frame goes.

const (
	vpcProgBlock = iota
	vpcProgPass
	vpcProgGateIn
	vpcProgGateOut
	vpcProgJoinIn
	vpcProgJoinOut
	vpcProgLinkIn
	vpcProgLinkOut
	vpcProgPortIn
	vpcProgPortOut
	vpcProgReplay

	vpcPrioPort = 2
	vpcPrioGate = 3
	vpcPrioLeg  = 8

	ethLACP       = 0x8809 // slow protocols
	lacpActorPort = 30     // from the start of the frame, first octet
	lacpPeerPort  = 50
)

// vpcPrograms are the programs for a peer link, a control VLAN and a port number space.
func vpcPrograms(peerLink, vlan int, space byte) []tcProg {
	drop := func([]int) *bpfAsm {
		a := newBPFAsm()
		a.movK(r0, tcActShot)
		a.exit()
		return a
	}
	pass := func([]int) *bpfAsm {
		a := newBPFAsm()
		a.movK(r0, tcActUnspec)
		a.exit()
		return a
	}
	verdicts := func(a *bpfAsm) *bpfAsm {
		a.label("drop")
		a.movK(r0, tcActShot)
		a.exit()
		a.label("pass")
		a.movK(r0, tcActUnspec)
		a.exit()
		return a
	}
	block := func([]int) *bpfAsm {
		a := newBPFAsm()
		a.ldx(bpfW, r2, r1, skbIngressIfindex)
		a.jK(bpfJNE, r2, int32(peerLink), "pass")
		return verdicts(a)
	}
	join := func([]int) *bpfAsm {
		a := newBPFAsm()
		a.ldx(bpfW, r2, r1, skbProtocol)
		a.jK(bpfJEQ, r2, int32(htons16(ethLACP)), "pass")
		return verdicts(a)
	}
	replay := func([]int) *bpfAsm { // no frame that is forwarded gets here with that mark
		a := newBPFAsm()
		a.ldx(bpfW, r2, r1, skbMark)
		a.jK(bpfJNE, r2, vpcReplayMark, "pass")
		a.ldx(bpfW, r2, r1, skbIngressIfindex)
		a.jK(bpfJNE, r2, 0, "pass")
		a.movK(r2, 0)
		a.stx(bpfW, r1, skbMark, r2)
		a.ldx(bpfW, r1, r1, skbIfindex)
		a.movK(r2, bpfFIngress)
		a.call(fnRedirect)
		a.exit()
		a.label("pass")
		a.movK(r0, tcActUnspec)
		a.exit()
		return a
	}
	link := func([]int) *bpfAsm {
		a := newBPFAsm()
		a.ldx(bpfW, r2, r1, skbVlanPresent)
		a.jK(bpfJEQ, r2, 0, "drop")
		a.ldx(bpfW, r2, r1, skbVlanTCI)
		a.andK(r2, 0xfff)
		a.jK(bpfJEQ, r2, int32(vlan), "pass")
		return verdicts(a)
	}
	return []tcProg{
		vpcProgBlock:   {"bgpr_vpc_block", true, vpcPrioLeg, block},
		vpcProgPass:    {"bgpr_vpc_pass", true, vpcPrioLeg, pass},
		vpcProgGateIn:  {"bgpr_vpc_gate", false, vpcPrioGate, drop},
		vpcProgGateOut: {"bgpr_vpc_gate", true, vpcPrioGate, drop},
		vpcProgJoinIn:  {"bgpr_vpc_join", false, vpcPrioGate, join},
		vpcProgJoinOut: {"bgpr_vpc_join", true, vpcPrioGate, join},
		vpcProgLinkIn:  {"bgpr_vpc_link", false, vpcPrioGate, link},
		vpcProgLinkOut: {"bgpr_vpc_link", true, vpcPrioGate, link},
		// what the partner says about our port is changed back, or the kernel would not know it
		vpcProgPortIn:  {"bgpr_vpc_lacp", false, vpcPrioPort, func([]int) *bpfAsm { return lacpPortProgram(lacpPeerPort, space, 0) }},
		vpcProgPortOut: {"bgpr_vpc_lacp", true, vpcPrioPort, func([]int) *bpfAsm { return lacpPortProgram(lacpActorPort, 0, space) }},
		vpcProgReplay:  {"bgpr_vpc_replay", true, vpcPrioGate, replay},
	}
}

// lacpPortProgram changes the first octet of a port number in LACP messages. Both routers
// number their ports from 1, but port numbers of one LACP system must differ, and some
// switches insist on it.
func lacpPortProgram(off int32, from, to byte) *bpfAsm {
	const buf = -8
	a := newBPFAsm()
	a.movX(r6, r1)
	a.ldx(bpfW, r2, r6, skbProtocol)
	a.jK(bpfJNE, r2, int32(htons16(ethLACP)), "pass")
	load := func(at int32) {
		a.movX(r1, r6)
		a.movK(r2, at)
		a.movX(r3, rFP)
		a.addK(r3, buf)
		a.movK(r4, 1)
		a.call(fnSkbLoadBytes)
		a.jK(bpfJNE, r0, 0, "pass")
		a.ldx(bpfB, r7, rFP, buf)
	}
	load(14)
	a.jK(bpfJNE, r7, 1, "pass") // not LACP (the marker protocol, OAM)
	load(off)
	a.jK(bpfJNE, r7, int32(from), "pass")
	a.st(bpfB, rFP, buf, int32(to))
	a.movX(r1, r6)
	a.movK(r2, off)
	a.movX(r3, rFP)
	a.addK(r3, buf)
	a.movK(r4, 1)
	a.movK(r5, 0)
	a.call(fnSkbStoreBytes)
	a.label("pass")
	a.movK(r0, tcActUnspec)
	a.exit()
	return a
}

// vpcOwnMAC is the address this router is known by in the domain. It must be the same after
// every start: the numbers of the LACP ports follow from it, and a partner that sees another
// number starts the bundle anew. A port-channel's own address is not, it is random until the
// first link has joined, and that link may come after the daemon. So the address is noted
// where the state of the kernel is: the alias of the control VLAN's device.
func vpcOwnMAC(p vpcPlan, file func(dev, file string) string) (mac [6]byte) {
	if s, ok := strings.CutPrefix(file(vpcDev, "ifalias"), vpcAlias+" "); ok {
		if hw, err := net.ParseMAC(s); err == nil && len(hw) == 6 {
			return [6]byte(hw)
		}
	}
	for _, dev := range slices.Concat(p.LinkPorts, []string{p.PeerLink, switchBridge}) {
		for _, f := range []string{"bonding_slave/perm_hwaddr", "address"} {
			if hw, err := net.ParseMAC(file(dev, f)); err == nil && len(hw) == 6 && [6]byte(hw) != mac {
				return [6]byte(hw)
			}
		}
	}
	return mac
}

// vpcPortSpace is the first octet of this router's LACP port numbers, from an address the
// other router does not have. If both get the same one, they are as they would be without.
func vpcPortSpace(mac string) byte {
	h := fnv.New32a()
	h.Write([]byte(mac))
	return byte(1 + h.Sum32()%254)
}
