package main

import (
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"net"
	"net/netip"
	"strings"
)

// EVPN multihoming, the wire formats: Ethernet segment identifiers (RFC 7432
// section 5), the extended communities of Ethernet segments (ESI label, ES-import
// route target, DF election of RFC 8584 and RFC 9785, the ND flags whose proxy bit
// marks a MAC advertised for another VTEP), and the kernel's nexthop messages for
// VXLAN next hop groups. Portable, so tested on every platform.

type esiID [10]byte

func (e esiID) isZero() bool { return e == esiID{} }

func (e esiID) String() string {
	p := make([]string, len(e))
	for i, b := range e {
		p[i] = hex.EncodeToString([]byte{b})
	}
	return strings.Join(p, ":")
}

// parseESIValue reads the 9 octets after the type of a type 0 ESI, separated by
// dots or colons.
func parseESIValue(s string) (v [9]byte, err error) {
	f := strings.FieldsFunc(s, func(r rune) bool { return r == '.' || r == ':' })
	if len(f) != 9 {
		return v, fmt.Errorf("bad ESI value %q (want 9 octets: 00.11.22.33.44.55.66.77.88)", s)
	}
	for i, o := range f {
		b, err := hex.DecodeString(o)
		if err != nil || len(b) != 1 {
			return v, fmt.Errorf("bad octet %q in ESI value %q", o, s)
		}
		v[i] = b[0]
	}
	if v == [9]byte{} {
		return v, fmt.Errorf("an ESI of zeros means \"single-homed\"")
	}
	return v, nil
}

// esiType3 is the identifier made from a system MAC and a 24-bit discriminator.
func esiType3(mac net.HardwareAddr, disc uint32) (e esiID) {
	e[0] = 3
	copy(e[1:7], mac)
	e[7], e[8], e[9] = byte(disc>>16), byte(disc>>8), byte(disc)
	return e
}

const (
	ecESILabel   = 0x0601 // flags (bit 0: single-active), reserved, label
	ecESImport   = 0x0602 // the 6 octets after the ESI's type
	ecDFElection = 0x0606 // algorithm, capabilities, preference
	ecNDFlags    = 0x0608

	mmSticky     = 1 << 40 // MAC mobility: static MAC, never moves
	ndProxy      = 0x04    // ND flags: the advertising VTEP has not heard the MAC itself
	ndRouter     = 0x01    // ND flags: the host is a router (RFC 9047)
	esiSingleAct = 1 << 40

	// Default Gateway (RFC 7432 section 7.8): the MAC and address of a VTEP's own interface
	defaultGatewayEC = 0x030d << 48

	// Ethernet tag of an Ethernet A-D per ES route (MAX-ET)
	ethTagES = 0xffffffff
)

// DF election algorithms.
const (
	dfAlgModulo = 0 // RFC 7432 section 8.5
	dfAlgPref   = 2 // RFC 9785 (draft-ietf-bess-evpn-pref-df)

	dfPrefDefault = 32767
)

func esiLabelEC(singleActive bool) uint64 {
	c := uint64(ecESILabel) << 48
	if singleActive {
		c |= esiSingleAct
	}
	return c
}

func esImportRT(e esiID) uint64 {
	c := uint64(ecESImport)
	for _, b := range e[1:7] {
		c = c<<8 | uint64(b)
	}
	return c
}

func dfElectionEC(alg uint8, pref uint16) uint64 {
	return uint64(ecDFElection)<<48 | uint64(alg&0x1f)<<40 | uint64(pref)
}

// dfFromEC reads the algorithm and preference; alg is the default without the community.
func dfFromEC(cs []uint64) (alg uint8, pref uint16) {
	for _, c := range cs {
		if uint16(c>>48) == ecDFElection {
			return uint8(c>>40) & 0x1f, uint16(c)
		}
	}
	return dfAlgModulo, 0
}

func macMobilityEC(seq uint32, sticky bool) uint64 {
	c := uint64(ecMACMobility)<<48 | uint64(seq)
	if sticky {
		c |= mmSticky
	}
	return c
}

func mobilityFromEC(cs []uint64) (seq uint32, sticky bool) {
	for _, c := range cs {
		if uint16(c>>48) == ecMACMobility {
			return uint32(c), c&mmSticky != 0
		}
	}
	return 0, false
}

func ndProxyEC() uint64 { return ndFlagsEC(ndProxy) }

func ndFlagsEC(f uint8) uint64 { return uint64(ecNDFlags)<<48 | uint64(f)<<40 }

func ndFlagsFromEC(cs []uint64) uint8 {
	for _, c := range cs {
		if uint16(c>>48) == ecNDFlags {
			return uint8(c >> 40)
		}
	}
	return 0
}

func proxyFromEC(cs []uint64) bool { return ndFlagsFromEC(cs)&ndProxy != 0 }

func mhExtCommString(c uint64) string {
	switch uint16(c >> 48) {
	case ecESILabel:
		mode := "AA"
		if c&esiSingleAct != 0 {
			mode = "SA"
		}
		return "ESI-label-Rt:" + mode
	case ecESImport:
		m := make(net.HardwareAddr, 6)
		for i := range m {
			m[i] = byte(c >> (40 - 8*i))
		}
		return "ES-Import-Rt:" + m.String()
	case ecDFElection:
		alg, pref := dfFromEC([]uint64{c})
		if alg == dfAlgPref {
			return fmt.Sprintf("DF:(alg: %d, pref: %d)", alg, pref)
		}
		return fmt.Sprintf("DF:(alg: %d)", alg)
	}
	var f []string
	for _, x := range []struct {
		bit  uint8
		name string
	}{{1, "Router"}, {2, "Override"}, {ndProxy, "Proxy"}} {
		if uint8(c>>40)&x.bit != 0 {
			f = append(f, x.name)
		}
	}
	return "ND:" + strings.Join(f, "+")
}

// ---------------------------------------------------------------- kernel next hops

const (
	rtmNewNexthop = 104
	rtmDelNexthop = 105
	rtmGetNexthop = 106

	nhaID      = 1
	nhaGroup   = 2
	nhaGateway = 6
	nhaFDB     = 11
	ndaNHID    = 13

	// rtprotEVPNMH marks the router's VXLAN next hops, so that those of a crashed run
	// are found and removed
	rtprotEVPNMH = 0xb7
)

func nhmsg(family uint8) []byte { return []byte{family, 0, rtprotEVPNMH, 0, 0, 0, 0, 0} }

// fdbNexthopMsg is a next hop for VXLAN FDB entries: one remote VTEP.
func fdbNexthopMsg(id uint32, vtep netip.Addr) []byte {
	fam := uint8(2)
	if vtep.Is6() {
		fam = 10
	}
	b := rtattr(nhmsg(fam), nhaID, nlU32(id))
	b = rtattr(b, nhaGateway, vtep.AsSlice())
	return rtattr(b, nhaFDB, nil)
}

// fdbGroupMsg is a group of them, balanced by the hash of the inner packet.
func fdbGroupMsg(id uint32, members []uint32) []byte {
	b := rtattr(nhmsg(0), nhaID, nlU32(id))
	var g []byte
	for _, m := range members {
		g = binary.NativeEndian.AppendUint32(g, m)
		g = append(g, 0, 0, 0, 0) // weight 1
	}
	b = rtattr(b, nhaGroup, g)
	return rtattr(b, nhaFDB, nil)
}
