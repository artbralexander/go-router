package main

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
)

// EVPN NLRI codec (RFC 7432, RFC 8365 for VXLAN, RFC 9136 for type 5).
//
// Routes are keyed (nlri.EVPN) by their RFC 7432 §7 key fields only:
// type 1: RD, ESI, Ethernet Tag;  type 2: RD, Ethernet Tag, MAC, IP;
// type 3: RD, Ethernet Tag, originator IP;  type 4: RD, ESI, originator IP;
// type 5: RD, Ethernet Tag, IP prefix; types 6 to 8: evpn_mcast_msg.go. The ESI of types 2 and 5, gateway and
// labels are "extra" bytes that travel next to the key.

const (
	evpnEthAD      = 1
	evpnMACIP      = 2
	evpnIMET       = 3
	evpnES         = 4
	evpnIPPrefix   = 5
	tunnelIngressR = 6 // PMSI tunnel type: ingress replication
)

type routeDist [8]byte

func (rd routeDist) String() string {
	switch binary.BigEndian.Uint16(rd[0:2]) {
	case 0:
		return fmt.Sprintf("%d:%d", binary.BigEndian.Uint16(rd[2:4]), binary.BigEndian.Uint32(rd[4:8]))
	case 1:
		return fmt.Sprintf("%s:%d", addr4(rd[2:6]), binary.BigEndian.Uint16(rd[6:8]))
	case 2:
		return fmt.Sprintf("%d:%d", binary.BigEndian.Uint32(rd[2:6]), binary.BigEndian.Uint16(rd[6:8]))
	}
	return fmt.Sprintf("%x", rd[:])
}

// rdIP builds a type-1 route distinguisher "ip:num".
func rdIP(a netip.Addr, n uint16) routeDist {
	var rd routeDist
	rd[1] = 1
	b := a.As4()
	copy(rd[2:6], b[:])
	binary.BigEndian.PutUint16(rd[6:], n)
	return rd
}

type evpnRoute struct {
	Type   uint8
	RD     routeDist
	ESI    [10]byte
	EthTag uint32
	MAC    net.HardwareAddr
	IP     netip.Addr   // type 2 (optional) / type 3 and 4 originator
	Prefix netip.Prefix // type 5
	GW     netip.Addr   // type 5 gateway
	Labels []uint32     // MPLS label fields; with VXLAN these carry the VNI (24 bits)
	raw    []byte       // value for types we do not interpret
	// types 6 to 8 (evpn_mcast_msg.go): the source and group, invalid for "any", and what
	// follows the key
	Src, Grp netip.Addr
	Tail     []byte
}

func (r *evpnRoute) String() string {
	switch r.Type {
	case evpnSMET, evpnJoinSync, evpnLeaveSync:
		return r.mcString()
	case evpnEthAD:
		return fmt.Sprintf("RD %s [1]:[%d]:[%s]", r.RD, r.EthTag, esiID(r.ESI))
	case evpnES:
		return fmt.Sprintf("RD %s [4]:[%s]:[%d]:[%s]", r.RD, esiID(r.ESI), r.IP.BitLen(), r.IP)
	case evpnMACIP:
		s := fmt.Sprintf("[2]:[%d]:[48]:[%s]", r.EthTag, r.MAC)
		if r.IP.IsValid() {
			s += fmt.Sprintf(":[%d]:[%s]", r.IP.BitLen(), r.IP)
		}
		return "RD " + r.RD.String() + " " + s
	case evpnIMET:
		return fmt.Sprintf("RD %s [3]:[%d]:[%d]:[%s]", r.RD, r.EthTag, r.IP.BitLen(), r.IP)
	case evpnIPPrefix:
		return fmt.Sprintf("RD %s [5]:[%d]:[%d]:[%s]", r.RD, r.EthTag, r.Prefix.Bits(), r.Prefix.Addr())
	}
	return fmt.Sprintf("RD %s [%d]", r.RD, r.Type)
}

// label is the first label field, 0 without one.
func (r *evpnRoute) label() uint32 {
	if len(r.Labels) == 0 {
		return 0
	}
	return r.Labels[0]
}

func appendLabel(b []byte, l uint32) []byte { return append(b, byte(l>>16), byte(l>>8), byte(l)) }
func readLabel(b []byte) uint32             { return uint32(b[0])<<16 | uint32(b[1])<<8 | uint32(b[2]) }

func appendIP(b []byte, a netip.Addr) []byte {
	if !a.IsValid() {
		return append(b, 0)
	}
	b = append(b, byte(a.BitLen()))
	return append(b, a.AsSlice()...)
}

// key returns the canonical key bytes and the extra (non-key) bytes.
func (r *evpnRoute) key() (string, []byte) {
	k := []byte{r.Type}
	var extra []byte
	switch r.Type {
	case evpnEthAD:
		k = append(k, r.RD[:]...)
		k = append(k, r.ESI[:]...)
		k = binary.BigEndian.AppendUint32(k, r.EthTag)
		extra = appendLabel(extra, r.label())
	case evpnES:
		k = append(k, r.RD[:]...)
		k = append(k, r.ESI[:]...)
		k = appendIP(k, r.IP)
	case evpnMACIP:
		k = append(k, r.RD[:]...)
		k = binary.BigEndian.AppendUint32(k, r.EthTag)
		mac := make([]byte, 6)
		copy(mac, r.MAC)
		k = append(k, mac...)
		k = appendIP(k, r.IP)
		extra = append(extra, r.ESI[:]...)
		for _, l := range r.Labels {
			extra = appendLabel(extra, l)
		}
	case evpnIMET:
		k = append(k, r.RD[:]...)
		k = binary.BigEndian.AppendUint32(k, r.EthTag)
		k = appendIP(k, r.IP)
	case evpnIPPrefix:
		k = append(k, r.RD[:]...)
		k = binary.BigEndian.AppendUint32(k, r.EthTag)
		k = append(k, byte(r.Prefix.Bits()))
		k = append(k, r.Prefix.Addr().AsSlice()...)
		extra = append(extra, r.ESI[:]...)
		gw := r.GW
		if !gw.IsValid() {
			if r.Prefix.Addr().Is4() {
				gw = netip.IPv4Unspecified()
			} else {
				gw = netip.IPv6Unspecified()
			}
		}
		extra = append(extra, gw.AsSlice()...)
		l := uint32(0)
		if len(r.Labels) > 0 {
			l = r.Labels[0]
		}
		extra = appendLabel(extra, l)
	case evpnSMET, evpnJoinSync, evpnLeaveSync:
		k, extra = append(k, r.mcKey()...), r.mcTailBytes()
	default:
		k = append(k, r.raw...)
	}
	return string(k), extra
}

func (r *evpnRoute) nlri() (nlri, []byte) {
	k, extra := r.key()
	return nlri{Fam: famEVPN, EVPN: k}, extra
}

var errEVPN = errors.New("malformed evpn route")

func readIP(b []byte) (netip.Addr, int, error) {
	if len(b) < 1 {
		return netip.Addr{}, 0, errEVPN
	}
	switch b[0] {
	case 0:
		return netip.Addr{}, 1, nil
	case 32:
		if len(b) < 5 {
			return netip.Addr{}, 0, errEVPN
		}
		return addr4(b[1:5]), 5, nil
	case 128:
		if len(b) < 17 {
			return netip.Addr{}, 0, errEVPN
		}
		return netip.AddrFrom16([16]byte(b[1:17])), 17, nil
	}
	return netip.Addr{}, 0, errEVPN
}

// parseEVPNRoute decodes one route value (after the type/length header).
func parseEVPNRoute(typ uint8, v []byte) (*evpnRoute, error) {
	r := &evpnRoute{Type: typ}
	switch typ {
	case evpnEthAD:
		if len(v) != 8+10+4+3 {
			return nil, errEVPN
		}
		copy(r.RD[:], v[0:8])
		copy(r.ESI[:], v[8:18])
		r.EthTag = binary.BigEndian.Uint32(v[18:22])
		r.Labels = []uint32{readLabel(v[22:])}
	case evpnES:
		if len(v) < 8+10+1 {
			return nil, errEVPN
		}
		copy(r.RD[:], v[0:8])
		copy(r.ESI[:], v[8:18])
		ip, n, err := readIP(v[18:])
		if err != nil {
			return nil, err
		}
		if !ip.IsValid() || len(v) != 18+n {
			return nil, errEVPN
		}
		r.IP = ip
	case evpnMACIP:
		if len(v) < 8+10+4+1+6+1+3 {
			return nil, errEVPN
		}
		copy(r.RD[:], v[0:8])
		copy(r.ESI[:], v[8:18])
		r.EthTag = binary.BigEndian.Uint32(v[18:22])
		if v[22] != 48 {
			return nil, errEVPN
		}
		r.MAC = net.HardwareAddr(append([]byte(nil), v[23:29]...))
		ip, n, err := readIP(v[29:])
		if err != nil {
			return nil, err
		}
		r.IP = ip
		rest := v[29+n:]
		for len(rest) >= 3 {
			r.Labels = append(r.Labels, readLabel(rest))
			rest = rest[3:]
		}
		if len(r.Labels) == 0 || len(rest) != 0 {
			return nil, errEVPN
		}
	case evpnIMET:
		if len(v) < 13 {
			return nil, errEVPN
		}
		copy(r.RD[:], v[0:8])
		r.EthTag = binary.BigEndian.Uint32(v[8:12])
		ip, _, err := readIP(v[12:])
		if err != nil {
			return nil, err
		}
		r.IP = ip
	case evpnIPPrefix:
		var alen int
		switch len(v) {
		case 34:
			alen = 4
		case 58:
			alen = 16
		default:
			return nil, errEVPN
		}
		copy(r.RD[:], v[0:8])
		copy(r.ESI[:], v[8:18])
		r.EthTag = binary.BigEndian.Uint32(v[18:22])
		bits := int(v[22])
		o := 23
		var a, g netip.Addr
		if alen == 4 {
			a, g = addr4(v[o:o+4]), addr4(v[o+4:o+8])
		} else {
			a, g = netip.AddrFrom16([16]byte(v[o:o+16])), netip.AddrFrom16([16]byte(v[o+16:o+32]))
		}
		if bits > a.BitLen() {
			return nil, errEVPN
		}
		r.Prefix = netip.PrefixFrom(a, bits).Masked()
		r.GW = g
		r.Labels = []uint32{readLabel(v[o+2*alen:])}
	case evpnSMET, evpnJoinSync, evpnLeaveSync:
		n := len(v) - mcTail(typ)
		if n < 0 {
			return nil, errEVPN
		}
		r.Tail = append([]byte(nil), v[n:]...)
		if err := r.mcParse(v[:n]); err != nil {
			return nil, err
		}
	default:
		if len(v) < 8 {
			return nil, errEVPN
		}
		copy(r.RD[:], v[0:8])
		r.raw = append([]byte(nil), v...)
	}
	return r, nil
}

func decodeEVPNNLRI(b []byte, extras map[nlri][]byte) ([]nlri, error) {
	var out []nlri
	for len(b) > 0 {
		if len(b) < 2 || len(b) < 2+int(b[1]) {
			return nil, errEVPN
		}
		r, err := parseEVPNRoute(b[0], b[2:2+int(b[1])])
		if err != nil {
			return nil, err
		}
		n, extra := r.nlri()
		if extras != nil {
			extras[n] = extra
		}
		out = append(out, n)
		b = b[2+int(b[1]):]
	}
	return out, nil
}

// decodeEVPNKey rebuilds a route (without extras) from its key.
func decodeEVPNKey(k string) (_ *evpnRoute, err error) {
	defer recoverInput("evpn route", &err)
	return evpnFromKey(k, nil)
}

func evpnFromKey(k string, extra []byte) (*evpnRoute, error) {
	b := []byte(k)
	if len(b) < 1 {
		return nil, errEVPN
	}
	r := &evpnRoute{Type: b[0]}
	b = b[1:]
	switch r.Type {
	case evpnEthAD:
		if len(b) != 22 {
			return nil, errEVPN
		}
		copy(r.RD[:], b[0:8])
		copy(r.ESI[:], b[8:18])
		r.EthTag = binary.BigEndian.Uint32(b[18:22])
		if len(extra) == 3 {
			r.Labels = []uint32{readLabel(extra)}
		}
	case evpnES:
		if len(b) < 19 {
			return nil, errEVPN
		}
		copy(r.RD[:], b[0:8])
		copy(r.ESI[:], b[8:18])
		ip, _, err := readIP(b[18:])
		if err != nil {
			return nil, err
		}
		r.IP = ip
	case evpnMACIP:
		if len(b) < 19 {
			return nil, errEVPN
		}
		copy(r.RD[:], b[0:8])
		r.EthTag = binary.BigEndian.Uint32(b[8:12])
		r.MAC = net.HardwareAddr(append([]byte(nil), b[12:18]...))
		ip, _, err := readIP(b[18:])
		if err != nil {
			return nil, err
		}
		r.IP = ip
		if len(extra) >= 10 {
			copy(r.ESI[:], extra[:10])
			for x := extra[10:]; len(x) >= 3; x = x[3:] {
				r.Labels = append(r.Labels, readLabel(x))
			}
		}
	case evpnIMET:
		if len(b) < 13 {
			return nil, errEVPN
		}
		copy(r.RD[:], b[0:8])
		r.EthTag = binary.BigEndian.Uint32(b[8:12])
		ip, _, err := readIP(b[12:])
		if err != nil {
			return nil, err
		}
		r.IP = ip
	case evpnIPPrefix:
		if len(b) < 17 {
			return nil, errEVPN
		}
		copy(r.RD[:], b[0:8])
		r.EthTag = binary.BigEndian.Uint32(b[8:12])
		bits := int(b[12])
		var a netip.Addr
		if len(b) == 17 {
			a = addr4(b[13:17])
		} else if len(b) == 29 {
			a = netip.AddrFrom16([16]byte(b[13:29]))
		} else {
			return nil, errEVPN
		}
		r.Prefix = netip.PrefixFrom(a, bits)
		al := len(a.AsSlice())
		if len(extra) == 10+al+3 {
			copy(r.ESI[:], extra[:10])
			if al == 4 {
				r.GW = addr4(extra[10:14])
			} else {
				r.GW = netip.AddrFrom16([16]byte(extra[10:26]))
			}
			r.Labels = []uint32{readLabel(extra[10+al:])}
		}
	case evpnSMET, evpnJoinSync, evpnLeaveSync:
		if err := r.mcParse(b); err != nil {
			return nil, err
		}
		if len(extra) == mcTail(r.Type) {
			r.Tail = extra
		}
	default:
		if len(b) < 8 {
			return nil, errEVPN
		}
		copy(r.RD[:], b[0:8])
		r.raw = b
	}
	return r, nil
}

// value encodes the route value (the bytes after type/length).
func (r *evpnRoute) value() []byte {
	var v []byte
	switch r.Type {
	case evpnEthAD:
		v = append(v, r.RD[:]...)
		v = append(v, r.ESI[:]...)
		v = binary.BigEndian.AppendUint32(v, r.EthTag)
		v = appendLabel(v, r.label())
	case evpnES:
		v = append(v, r.RD[:]...)
		v = append(v, r.ESI[:]...)
		v = appendIP(v, r.IP)
	case evpnMACIP:
		v = append(v, r.RD[:]...)
		v = append(v, r.ESI[:]...)
		v = binary.BigEndian.AppendUint32(v, r.EthTag)
		v = append(v, 48)
		mac := make([]byte, 6)
		copy(mac, r.MAC)
		v = append(v, mac...)
		v = appendIP(v, r.IP)
		labels := r.Labels
		if len(labels) == 0 {
			labels = []uint32{0}
		}
		for _, l := range labels {
			v = appendLabel(v, l)
		}
	case evpnIMET:
		v = append(v, r.RD[:]...)
		v = binary.BigEndian.AppendUint32(v, r.EthTag)
		v = appendIP(v, r.IP)
	case evpnIPPrefix:
		v = append(v, r.RD[:]...)
		v = append(v, r.ESI[:]...)
		v = binary.BigEndian.AppendUint32(v, r.EthTag)
		v = append(v, byte(r.Prefix.Bits()))
		v = append(v, r.Prefix.Addr().AsSlice()...)
		gw := r.GW
		if !gw.IsValid() {
			if r.Prefix.Addr().Is4() {
				gw = netip.IPv4Unspecified()
			} else {
				gw = netip.IPv6Unspecified()
			}
		}
		v = append(v, gw.AsSlice()...)
		l := uint32(0)
		if len(r.Labels) > 0 {
			l = r.Labels[0]
		}
		v = appendLabel(v, l)
	case evpnSMET, evpnJoinSync, evpnLeaveSync:
		v = append(r.mcKey(), r.mcTailBytes()...)
	default:
		v = append(v, r.raw...)
	}
	return v
}

func appendEVPNNLRI(b []byte, n nlri, extra []byte) []byte {
	r, err := evpnFromKey(n.EVPN, extra)
	if err != nil {
		return b
	}
	v := r.value()
	b = append(b, r.Type, byte(len(v)))
	return append(b, v...)
}

// ---------------------------------------------------------------- extended communities

const (
	ecTransAS2RT     = 0x0002 // type 0x00 subtype 0x02: 2-octet AS route target
	ecTransAS4RT     = 0x0202
	ecTransIPv4RT    = 0x0102
	ecEncapsulation  = 0x030c // opaque, subtype 0x0c
	ecMACMobility    = 0x0600
	ecRouterMAC      = 0x0603
	tunnelEncapVXLAN = 8
)

// routeTarget builds an AS2:NN route target extended community.
func routeTarget(asn uint16, n uint32) uint64 {
	return uint64(ecTransAS2RT)<<48 | uint64(asn)<<32 | uint64(n)
}

func encapVXLAN() uint64 { return uint64(ecEncapsulation)<<48 | tunnelEncapVXLAN }

func isRouteTarget(c uint64) bool {
	t := uint16(c >> 48)
	return t == ecTransAS2RT || t == ecTransAS4RT || t == ecTransIPv4RT
}

func parseRouteTarget(s string) (uint64, error) {
	var a, n uint64
	if _, err := fmt.Sscanf(s, "%d:%d", &a, &n); err != nil {
		return 0, fmt.Errorf("bad route-target %q (want ASN:NN)", s)
	}
	if a > 0xffff {
		if n > 0xffff {
			return 0, fmt.Errorf("route-target %q out of range", s)
		}
		return uint64(ecTransAS4RT)<<48 | a<<16 | n, nil
	}
	if n > 0xffffffff {
		return 0, fmt.Errorf("route-target %q out of range", s)
	}
	return routeTarget(uint16(a), uint32(n)), nil
}

func extCommString(c uint64) string {
	switch uint16(c >> 48) {
	case ecTransAS2RT:
		return fmt.Sprintf("RT:%d:%d", uint16(c>>32), uint32(c))
	case ecTransAS4RT:
		return fmt.Sprintf("RT:%d:%d", uint32(c>>16), uint16(c))
	case ecTransIPv4RT:
		return fmt.Sprintf("RT:%s:%d", u32ToAddr(uint32(c>>16)), uint16(c))
	case ecEncapsulation:
		if uint16(c) == tunnelEncapVXLAN {
			return "ET:8"
		}
		return fmt.Sprintf("ET:%d", uint16(c))
	case ecESILabel, ecESImport, ecDFElection, ecNDFlags:
		return mhExtCommString(c)
	case ecMcastFlags, ecEVIRT0, ecEVIRT1, ecEVIRT2, ecEVIRT3:
		return mcExtCommString(c)
	case defaultGatewayEC >> 48:
		return "Default Gateway"
	case ecMACMobility:
		if c&mmSticky != 0 {
			return fmt.Sprintf("MM:%d, sticky MAC", uint32(c))
		}
		return fmt.Sprintf("MM:%d", uint32(c))
	case ecRouterMAC:
		m := make(net.HardwareAddr, 6)
		for i := 0; i < 6; i++ {
			m[i] = byte(c >> (40 - 8*i))
		}
		return "Rmac:" + m.String()
	}
	if s, ok := ospfCommString(c); ok { // ospf_pe.go
		return s
	}
	return fmt.Sprintf("0x%016x", c)
}

func extCommsString(cs []uint64) string {
	var s []string
	for _, c := range cs {
		s = append(s, extCommString(c))
	}
	return strings.Join(s, " ")
}

// pmsiIngressReplication encodes a PMSI tunnel attribute for ingress replication (RFC 6514/8365).
func pmsiIngressReplication(vni uint32, endpoint netip.Addr) []byte {
	b := []byte{0, tunnelIngressR}
	b = appendLabel(b, vni)
	return append(b, endpoint.AsSlice()...)
}
