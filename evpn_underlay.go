package main

import (
	"encoding/binary"
	"fmt"
	"net/netip"
)

// The underlay of EVPN over VXLAN: this VTEP's address, IPv4 or IPv6, and what follows
// from its family.
//
// A VTEP has one address, so its tunnels are all of one family: a VXLAN device has one
// local address, the kernel refuses next hop groups of both families, and RFC 8365 gives
// a VTEP one address to be known by. Routes of VTEPs of the other family are therefore
// not used; the log says so once per VTEP.

const (
	vxlanPort = 4789

	iflaVxlanID       = 1
	iflaVxlanLoc      = 4
	iflaVxlanLrn      = 7
	iflaVxlanPort     = 15
	iflaVxlanLoc6     = 17
	iflaVxlanZeroCsRx = 20
)

// parseVTEP reads the address of "vtep source".
func parseVTEP(s string) (netip.Addr, error) {
	a, err := netip.ParseAddr(s)
	switch {
	case err != nil:
		return netip.Addr{}, fmt.Errorf("evpn.vtep_ip must be an IPv4 or IPv6 address, got %q", s)
	case a.Is4In6() || a.Zone() != "" || a.IsUnspecified() || a.IsMulticast() || a.IsLinkLocalUnicast():
		return netip.Addr{}, fmt.Errorf("evpn.vtep_ip must be a unicast address other VTEPs can route to, got %q", s)
	}
	return a, nil
}

// otherVTEP: a VTEP that this one cannot send to, because its address is of the other
// family. Without a VTEP address (EVPN over MPLS) the question does not arise.
func otherVTEP(self, a netip.Addr) bool { return self.IsValid() && a.Is4() != self.Is4() }

// foreign is otherVTEP for received routes, with a log line per VTEP.
func (e *EVPN) foreign(a netip.Addr) bool {
	if e.mpls != nil || !otherVTEP(e.vtep, a) {
		return false
	}
	if !e.others[a] {
		if e.others == nil {
			e.others = map[netip.Addr]bool{}
		}
		e.others[a] = true
		e.log.Warn("routes of a vtep not used: its address is not of this vtep's address family", "vtep", a, "self", e.vtep)
	}
	return true
}

// vtepNextHops are the addresses routes in a VRF use for a VTEP: IPv4 and IPv6 routes the
// VTEP itself, except that IPv6 routes cannot have an IPv4 gateway and use its
// IPv4-mapped form.
func vtepNextHops(vtep netip.Addr) []netip.Addr {
	if vtep.Is4() {
		return []netip.Addr{vtep, netip.AddrFrom16(vtep.As16())}
	}
	return []netip.Addr{vtep}
}

// pmsiEndpoint is the tunnel endpoint in an ingress replication PMSI attribute.
func pmsiEndpoint(p []byte) (netip.Addr, bool) {
	if len(p) != 5+4 && len(p) != 5+16 {
		return netip.Addr{}, false
	}
	a, ok := netip.AddrFromSlice(p[5:])
	return a.Unmap(), ok
}

// vxlanLinkData is IFLA_INFO_DATA of a VNI's device. With IPv6 a zero UDP checksum is
// accepted (RFC 7348 section 5: a VTEP must accept it), as hardware VTEPs send it; ours are filled in.
func vxlanLinkData(vni uint32, vtep netip.Addr) []byte {
	data := rtattr(nil, iflaVxlanID, nlU32(vni))
	if vtep.Is4() {
		data = rtattr(data, iflaVxlanLoc, vtep.AsSlice())
	} else {
		data = rtattr(data, iflaVxlanLoc6, vtep.AsSlice())
		data = rtattr(data, iflaVxlanZeroCsRx, []byte{1})
	}
	data = rtattr(data, iflaVxlanLrn, []byte{0})
	return rtattr(data, iflaVxlanPort, binary.BigEndian.AppendUint16(nil, vxlanPort))
}

// vxlanMoved: a device that is there already belongs to another VNI or VTEP address, as
// after a change of "vtep source". attrs are those of its link message. A device without
// a local address was made by somebody else and is left as it is.
func vxlanMoved(attrs []byte, vni uint32, vtep netip.Addr) bool {
	info := parseAttrs(parseAttrs(attrs)[18]) // IFLA_LINKINFO
	if string(trimNUL(info[1])) != "vxlan" {
		return false
	}
	d := parseAttrs(info[2])
	local, ok := netip.AddrFromSlice(d[iflaVxlanLoc])
	if !ok {
		local, ok = netip.AddrFromSlice(d[iflaVxlanLoc6])
	}
	id := d[iflaVxlanID]
	return ok && len(id) == 4 && (local != vtep || binary.NativeEndian.Uint32(id) != vni)
}

func trimNUL(b []byte) []byte {
	for len(b) > 0 && b[len(b)-1] == 0 {
		b = b[:len(b)-1]
	}
	return b
}
