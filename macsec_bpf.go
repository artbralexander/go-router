package main

// How a port's traffic gets through MACsec without the port changing its name. Linux
// does MACsec in a device of its own on top of the port, and everything that is configured
// on the port (addresses, VRF, switch port, access lists, QoS) would have to move there.
// Here the port stays what it is, and small tc programs take its frames through a MACsec
// device beside it, which sits on one end of a veth pair:
//
//	sending    port egress, last  -> ms-PORT (encrypts) -> mi-PORT ~ mo-PORT ingress -> port egress -> wire
//	receiving  wire -> port ingress, first -> mo-PORT ~ mi-PORT -> ms-PORT (decrypts) ingress -> port ingress
//
// The second time a frame is at the port it carries a mark that only these programs set.
// A frame from the wire has none, so one that came unencrypted is refused there, before
// port access control, the bridge, the firewall or any other classifier sees it. The
// pair is there because the MACsec device must be the only taker of a device's frames,
// which a port of a bridge or of a port-channel cannot offer.
//
// EAPOL (802.1X, MKA) is never encrypted: it is what the keys come from.
//
// Maps, in host byte order:
//
//	port   ifindex u32 -> {flags u32, crypt u32, outer u32}  for the port, and
//	                      {0, port u32, 0}                   for mo-PORT and ms-PORT
//	count  ifindex u32 -> {refused in u64, refused out u64}

import "encoding/binary"

const (
	msEtherType = 0x88e5
	msMark      = 0x4d534543 // "MSEC"

	msFlagMust = 1 << 0 // nothing passes unencrypted
	msFlagOpen = 1 << 1 // the link is secured

	skbMark     = 8
	skbPriority = 32
)

const (
	msMapPort = iota
	msMapCount
)

var macsecMaps = []guardMapDef{{"ms_port", 1, 4, 12, 1024, 1}, {"ms_count", 1, 4, 16, 1024, 1}}

// The programs, by index.
const (
	msProgIn   = iota // port ingress
	msProgPass        // port egress, first: what is encrypted already leaves
	msProgOut         // port egress, last
	msProgEnc         // mo-PORT ingress: encrypted, to the wire
	msProgDec         // ms-PORT ingress: decrypted, to the port
)

var macsecProgs = []tcProg{
	{name: "bgprouter_ms_in", prio: 4, build: macsecIngress},
	{name: "bgprouter_ms_ok", egress: true, prio: 4, build: macsecPass},
	{name: "bgprouter_ms_ou", egress: true, prio: 0xf200, build: macsecEgress},
	{name: "bgprouter_ms_en", prio: 3, build: macsecEncrypted},
	{name: "bgprouter_ms_de", prio: 2, build: macsecDecrypted},
}

func msPortVal(flags uint32, crypt, outer int) []byte {
	b := binary.NativeEndian.AppendUint32(nil, flags)
	b = binary.NativeEndian.AppendUint32(b, uint32(crypt))
	return binary.NativeEndian.AppendUint32(b, uint32(outer))
}

// msStart puts the context in r6 and the port's entry in r7; without one, to "none".
func msStart(fds []int, none string) *bpfAsm {
	a := newBPFAsm()
	a.movX(r6, r1)
	a.ldx(bpfW, r1, r6, skbIfindex)
	a.stx(bpfW, rFP, -4, r1)
	bpfLookup(a, fds[msMapPort], -4)
	a.jK(bpfJEQ, r0, 0, none)
	a.movX(r7, r0)
	return a
}

func msVerdict(a *bpfAsm, label string, v int32) {
	a.label(label)
	a.movK(r0, v)
	a.exit()
}

func msRedirect(a *bpfAsm, at int16, flags int32) {
	a.ldx(bpfW, r1, r7, at)
	a.movK(r2, flags)
	a.call(fnRedirect)
	a.exit()
}

// msRefuse counts a frame and drops it. A frame to the port is taken silently, as port
// access control does it.
func msRefuse(a *bpfAsm, fds []int, at int16, v int32) {
	a.label("refuse")
	bpfLookup(a, fds[msMapCount], -4)
	a.jK(bpfJEQ, r0, 0, "drop")
	bpfCount(a, r0, at, -1)
	msVerdict(a, "drop", v)
}

func macsecIngress(fds []int) *bpfAsm {
	a := msStart(fds, "drop")
	a.ldx(bpfW, r1, r6, skbMark)
	a.jK(bpfJEQ, r1, msMark, "ours")
	a.ldx(bpfW, r1, r6, skbVlanPresent)
	a.jK(bpfJNE, r1, 0, "plain")
	a.ldx(bpfW, r1, r6, skbProtocol)
	a.jK(bpfJEQ, r1, int32(htons16(ethPPAE)), "pass")
	a.jK(bpfJNE, r1, int32(htons16(msEtherType)), "plain")
	msRedirect(a, 8, 0) // to the wire side of the pair
	a.label("plain")
	a.ldx(bpfW, r1, r7, 0)
	a.jK(bpfJEQ, r1, 0, "pass") // should-secure, not secured
	msRefuse(a, fds, 0, tcActShot)
	a.label("ours")
	a.movK(r1, 0)
	a.stx(bpfW, r6, skbMark, r1)
	msVerdict(a, "pass", tcActUnspec)
	return a
}

func macsecPass(fds []int) *bpfAsm {
	a := newBPFAsm()
	a.ldx(bpfW, r2, r1, skbMark)
	a.jK(bpfJNE, r2, msMark, "pass")
	a.ldx(bpfW, r2, r1, skbProtocol)
	a.jK(bpfJNE, r2, int32(htons16(msEtherType)), "pass")
	// a veth in the same namespace keeps the mark: the other end would take the frame for
	// one that it decrypted itself
	a.movK(r2, 0)
	a.stx(bpfW, r1, skbMark, r2)
	msVerdict(a, "wire", tcActOK) // no other classifier: they have seen it unencrypted
	msVerdict(a, "pass", tcActUnspec)
	return a
}

func macsecEgress(fds []int) *bpfAsm {
	a := msStart(fds, "drop")
	a.ldx(bpfW, r1, r6, skbVlanPresent)
	a.jK(bpfJNE, r1, 0, "data")
	a.ldx(bpfW, r1, r6, skbProtocol)
	a.jK(bpfJEQ, r1, int32(htons16(ethPPAE)), "pass")
	a.label("data")
	a.ldx(bpfW, r1, r7, 0)
	a.jK(bpfJEQ, r1, 0, "pass")
	a.andK(r1, msFlagOpen)
	a.jK(bpfJEQ, r1, 0, "refuse")
	// the priority, by which the port's queues sort, does not survive the pair: the mark does
	a.ldx(bpfW, r1, r6, skbPriority)
	a.stx(bpfW, r6, skbMark, r1)
	msRedirect(a, 4, 0)
	msRefuse(a, fds, 8, tcActStolen)
	msVerdict(a, "pass", tcActUnspec)
	return a
}

func macsecEncrypted(fds []int) *bpfAsm {
	a := msStart(fds, "drop")
	a.ldx(bpfW, r1, r6, skbProtocol)
	a.jK(bpfJNE, r1, int32(htons16(msEtherType)), "drop")
	a.ldx(bpfW, r1, r6, skbMark)
	a.stx(bpfW, r6, skbPriority, r1)
	a.movK(r1, msMark)
	a.stx(bpfW, r6, skbMark, r1)
	msRedirect(a, 4, 0)
	msVerdict(a, "drop", tcActShot)
	return a
}

func macsecDecrypted(fds []int) *bpfAsm {
	a := msStart(fds, "drop")
	a.movK(r1, msMark)
	a.stx(bpfW, r6, skbMark, r1)
	msRedirect(a, 4, bpfFIngress)
	msVerdict(a, "drop", tcActShot)
	return a
}
