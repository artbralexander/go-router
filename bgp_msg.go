package main

import (
	"encoding/binary"
	"fmt"
	"io"
	"net/netip"
	"slices"
	"strconv"
	"strings"
)

// BGP-4 message encoding/decoding: RFC 4271, RFC 4760 (multiprotocol),
// RFC 6793 (4-octet AS), RFC 5492 (capabilities), RFC 4360 (ext communities).

const (
	bgpOpen         = 1
	bgpUpdate       = 2
	bgpNotification = 3
	bgpKeepalive    = 4
	bgpRouteRefresh = 5

	bgpHeaderLen = 19
	bgpMaxLen    = 4096
	asTrans      = 23456

	attrOrigin          = 1
	attrASPath          = 2
	attrNextHop         = 3
	attrMED             = 4
	attrLocalPref       = 5
	attrAtomicAggregate = 6
	attrAggregator      = 7
	attrCommunities     = 8
	attrMPReach         = 14
	attrMPUnreach       = 15
	attrExtCommunities  = 16
	attrLargeCommunity  = 32
	attrOriginatorID    = 9
	attrClusterList     = 10
	attrPMSITunnel      = 22
	attrOTC             = 35 // Only to Customer (RFC 9234, bgp_role.go)

	flagOptional   = 0x80
	flagTransitive = 0x40
	flagPartial    = 0x20
	flagExtLen     = 0x10

	asSet      = 1
	asSequence = 2

	originIGP        = 0
	originEGP        = 1
	originIncomplete = 2
)

// afiSafi identifies an address family (AFI << 8 | SAFI).
type afiSafi uint32

const (
	famLU4  = afiSafi(1<<8 | 4)
	famLU6  = afiSafi(2<<8 | 4)
	famIPv4 = afiSafi(1<<8 | 1)
	famIPv6 = afiSafi(2<<8 | 1)
	// SAFI 2: multicast RPF routes (RFC 4760). They live in the BGP table only and
	// are never installed in the FIB; PIM uses them to pick the RPF interface.
	famIPv4M = afiSafi(1<<8 | 2)
	famIPv6M = afiSafi(2<<8 | 2)
	famEVPN  = afiSafi(25<<8 | 70)
)

func mkFam(afi uint16, safi uint8) afiSafi { return afiSafi(uint32(afi)<<8 | uint32(safi)) }
func (f afiSafi) afi() uint16              { return uint16(f >> 8) }
func (f afiSafi) safi() uint8              { return uint8(f) }

// isPrefix reports a plain prefix family (unicast or multicast).
func (f afiSafi) isPrefix() bool {
	return f == famIPv4 || f == famIPv6 || f == famIPv4M || f == famIPv6M
}

// takesAddPath reports a family whose routes can carry path identifiers here: the prefix
// families, and link state, where RFC 9552 section 5.9 recommends them for consumers that
// want the view of every producer.
func (f afiSafi) takesAddPath() bool { return f.isPrefix() || f == famLS }
func (f afiSafi) isMcast() bool      { return f == famIPv4M || f == famIPv6M }

// is4p and is6p report an IPv4 or IPv6 prefix family, unicast or multicast.
func (f afiSafi) is4p() bool { return f == famIPv4 || f == famIPv4M }
func (f afiSafi) is6p() bool { return f == famIPv6 || f == famIPv6M }

func (f afiSafi) String() string {
	switch f {
	case famFlow4:
		return "ipv4-flowspec"
	case famFlow6:
		return "ipv6-flowspec"
	case famRTC:
		return "rtfilter"
	case famLU4:
		return "ipv4-labeled-unicast"
	case famLU6:
		return "ipv6-labeled-unicast"
	case famIPv4M:
		return "ipv4-multicast"
	case famIPv6M:
		return "ipv6-multicast"
	case famIPv4:
		return "ipv4-unicast"
	case famIPv6:
		return "ipv6-unicast"
	case famEVPN:
		return "l2vpn-evpn"
	case famVPLS:
		return "l2vpn-vpls"
	case famLS:
		return "link-state"
	case famVPNv4:
		return "ipv4-vpn"
	case famVPNv6:
		return "ipv6-vpn"
	case famMVPN4:
		return "ipv4-mvpn"
	case famMVPN6:
		return "ipv6-mvpn"
	case famSRPol4:
		return "ipv4-sr-policy"
	case famSRPol6:
		return "ipv6-sr-policy"
	}
	return fmt.Sprintf("afi%d/safi%d", f.afi(), f.safi())
}

func parseFamily(s string) (afiSafi, error) {
	switch strings.ToLower(s) {
	case "ipv4-flowspec":
		return famFlow4, nil
	case "ipv6-flowspec":
		return famFlow6, nil
	case "rtfilter":
		return famRTC, nil
	case "ipv4", "ipv4-unicast":
		return famIPv4, nil
	case "ipv6", "ipv6-unicast":
		return famIPv6, nil
	case "ipv4-multicast":
		return famIPv4M, nil
	case "ipv6-multicast":
		return famIPv6M, nil
	case "evpn", "l2vpn-evpn":
		return famEVPN, nil
	case "vpls", "l2vpn-vpls":
		return famVPLS, nil
	case "link-state":
		return famLS, nil
	case "ipv4-mvpn":
		return famMVPN4, nil
	case "ipv6-mvpn":
		return famMVPN6, nil
	case "ipv4-sr-policy":
		return famSRPol4, nil
	case "ipv6-sr-policy":
		return famSRPol6, nil
	case "vpnv4", "ipv4-vpn":
		return famVPNv4, nil
	case "vpnv6", "ipv6-vpn":
		return famVPNv6, nil
	}
	return 0, fmt.Errorf("unknown address family %q", s)
}

// nlri is a family-qualified route key. Prefix families use Prefix; EVPN uses EVPN
// (the canonical route encoding without the label-dependent fields).
type nlri struct {
	Flow   string
	Fam    afiSafi
	Prefix netip.Prefix
	EVPN   string
	RD     routeDist // VPN families (SAFI 128)
}

// mcastNLRI is the multicast-family key for a prefix.
func mcastNLRI(p netip.Prefix) nlri {
	if p.Addr().Is4() {
		return nlri{Fam: famIPv4M, Prefix: p}
	}
	return nlri{Fam: famIPv6M, Prefix: p}
}

func prefixNLRI(p netip.Prefix) nlri {
	if p.Addr().Is4() {
		return nlri{Fam: famIPv4, Prefix: p}
	}
	return nlri{Fam: famIPv6, Prefix: p}
}

func (n nlri) String() string {
	if n.Fam.flow() {
		if r, e := parseFlow(n); e == nil {
			return r.String()
		}
		return fmt.Sprintf("unsupported %x", n.Flow)
	}
	if n.Fam == famRTC {
		return rtcName(n.Prefix)
	}
	if n.Fam == famVPLS {
		return vplsKeyString(n.EVPN, nil)
	}
	if n.Fam == famLS {
		return lsKeyString(n) // bgp_ls_show.go
	}
	if isMVPN(n.Fam) {
		return mvKeyString(n)
	}
	if isSRPolicy(n.Fam) {
		return srPolicyKeyString(n) // bgp_srpolicy.go
	}
	if n.Fam == famEVPN {
		if r, err := decodeEVPNKey(n.EVPN); err == nil {
			return r.String()
		}
		return "evpn:" + fmt.Sprintf("%x", n.EVPN)
	}
	if isVPN(n.Fam) {
		return n.RD.String() + ":" + n.Prefix.String()
	}
	return n.Prefix.String()
}

func nlriLess(a, b nlri) bool {
	if a.Fam != b.Fam {
		return a.Fam < b.Fam
	}
	if a.Fam.flow() {
		return a.Flow < b.Flow
	}
	if a.Fam == famEVPN || a.Fam == famVPLS || a.Fam == famLS || isMVPN(a.Fam) || isSRPolicy(a.Fam) {
		return a.EVPN < b.EVPN
	}
	if a.RD != b.RD {
		return string(a.RD[:]) < string(b.RD[:])
	}
	return prefixLess(a.Prefix, b.Prefix)
}

// notifyError is an error that should be reported to the peer as a NOTIFICATION.
type notifyError struct {
	Code, Subcode uint8
	Data          []byte
}

var notifyCodes = map[uint8]string{1: "Message Header Error", 2: "OPEN Message Error", 3: "UPDATE Message Error",
	4: "Hold Timer Expired", 5: "FSM Error", 6: "Cease"}

func (e *notifyError) Error() string {
	name := notifyCodes[e.Code]
	if name == "" {
		name = "code " + strconv.Itoa(int(e.Code))
	}
	if e.Code == 2 && e.Subcode == roleMismatch {
		return fmt.Sprintf("%s: BGP role mismatch (subcode %d)", name, e.Subcode)
	}
	if t := shutdownText(e); t != "" { // RFC 8203 (bgp_shutdown_msg.go)
		return fmt.Sprintf("%s (subcode %d): %q", name, e.Subcode, t)
	}
	return fmt.Sprintf("%s (subcode %d)", name, e.Subcode)
}

func notif(code, sub uint8, data ...byte) *notifyError {
	return &notifyError{Code: code, Subcode: sub, Data: data}
}

// readBGPMessage reads one framed message and returns its type and body.
func readBGPMessage(r io.Reader) (uint8, []byte, error) {
	var hdr [bgpHeaderLen]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return 0, nil, err
	}
	for i := 0; i < 16; i++ {
		if hdr[i] != 0xff {
			return 0, nil, notif(1, 1)
		}
	}
	l := binary.BigEndian.Uint16(hdr[16:18])
	if l < bgpHeaderLen || l > bgpMaxLen {
		return 0, nil, notif(1, 2, hdr[16], hdr[17])
	}
	body := make([]byte, int(l)-bgpHeaderLen)
	if _, err := io.ReadFull(r, body); err != nil {
		return 0, nil, err
	}
	return hdr[18], body, nil
}

func bgpMessage(typ uint8, body []byte) []byte {
	m := make([]byte, bgpHeaderLen, bgpHeaderLen+len(body))
	for i := 0; i < 16; i++ {
		m[i] = 0xff
	}
	binary.BigEndian.PutUint16(m[16:], uint16(bgpHeaderLen+len(body)))
	m[18] = typ
	return append(m, body...)
}

// ---------------------------------------------------------------- OPEN

type bgpOpenMsg struct {
	ORF          map[afiSafi]uint8 // outbound route filtering offered (bgp_orf.go); decoded from Caps
	BFDStrict    bool
	MDNS         bool
	Version      uint8
	ASN          uint32 // effective ASN (4-octet capability if present)
	HoldTime     uint16
	RouterID     netip.Addr
	Families     []afiSafi
	FourByteAS   bool
	RouteRefresh bool
	sawMP        bool
	// graceful restart (RFC 4724): advertised restart time (0 = capability absent
	// when encoding), the peer's restart flag and its per-family forwarding bits
	// (encoding: GRRestarted sets the Restart State bit, GRFams the forwarding bits)
	GRTime      uint16
	GRRestarted bool
	GRFams      map[afiSafi]bool
	GRSeen      bool
	// GRNotify is the N bit of RFC 8538: graceful restart also after a NOTIFICATION
	// other than a Hard Reset.
	GRNotify bool
	// GRListed: every family the decoded capability lists, forwarding bit or not
	GRListed map[afiSafi]bool
	// LLGR is the long-lived graceful restart capability (RFC 9494, bgp_llgr.go); nil = absent
	LLGR map[afiSafi]llgrFam
	// AddPath is the ADD-PATH capability (RFC 7911): per family 1 = receive, 2 = send, 3 = both.
	AddPath map[afiSafi]uint8
	// MeshCode and MeshFams are the mesh-membership capability: when MeshCode is not 0,
	// encodeOpen sends it with the families we exchange. Caps keeps every capability this
	// decoder does not interpret, by code, for such private codes.
	MeshCode uint8
	MeshFams []afiSafi
	Caps     map[uint8][]byte
	// Roles is the BGP role capability (RFC 9234, bgp_role.go): empty when absent, more
	// than one when the neighbor contradicts itself.
	Roles []uint8
	// ExtNextHop offers IPv4 unicast with an IPv6 next hop (RFC 8950).
	ExtNextHop bool
	// ExtNextHopVPN offers the same for VPNv4 (srv6_bgp.go).
	ExtNextHopVPN bool
}

const capExtNextHop = 5

// offersExtNextHop reports whether the capability lists IPv4 unicast with an
// IPv6 next hop: entries of AFI (2), SAFI (2) and next hop AFI (2).
func offersExtNextHop(v []byte) bool {
	for ; len(v) >= 6; v = v[6:] {
		if binary.BigEndian.Uint16(v) == 1 && binary.BigEndian.Uint16(v[2:]) == 1 && binary.BigEndian.Uint16(v[4:]) == 2 {
			return true
		}
	}
	return false
}

// meshCapVersion is the first byte of the mesh-membership capability value.
const meshCapVersion = 1

// meshCapValue is the capability value: a version, then an (AFI, SAFI) per family.
func meshCapValue(fams []afiSafi) []byte {
	v := []byte{meshCapVersion}
	for _, f := range fams {
		v = binary.BigEndian.AppendUint16(v, f.afi())
		v = append(v, f.safi())
	}
	return v
}

// parseMeshCap decodes a mesh-membership capability value. A version this build does not
// know, or a malformed list, is not a membership claim it can honour.
func parseMeshCap(v []byte) ([]afiSafi, bool) {
	if len(v) == 0 || v[0] != meshCapVersion || (len(v)-1)%3 != 0 {
		return nil, false
	}
	var fams []afiSafi
	for t := v[1:]; len(t) >= 3; t = t[3:] {
		fams = append(fams, mkFam(binary.BigEndian.Uint16(t), t[2]))
	}
	return fams, true
}

func encodeOpen(o *bgpOpenMsg) []byte {
	my := uint16(asTrans)
	if o.ASN <= 0xffff {
		my = uint16(o.ASN)
	}
	var caps []byte
	for _, f := range o.Families {
		caps = append(caps, 1, 4)
		caps = binary.BigEndian.AppendUint16(caps, f.afi())
		caps = append(caps, 0, f.safi())
	}
	if o.BFDStrict {
		caps = append(caps, 74, 0)
	}
	caps = append(caps, 2, 0)        // route refresh
	caps = appendORFCap(caps, o.ORF) // bgp_orf.go
	caps = append(caps, 65, 4)
	caps = binary.BigEndian.AppendUint32(caps, o.ASN)
	if len(o.AddPath) > 0 {
		fs := make([]afiSafi, 0, len(o.AddPath))
		for f := range o.AddPath {
			fs = append(fs, f)
		}
		slices.Sort(fs)
		caps = append(caps, 69, byte(4*len(fs)))
		for _, f := range fs {
			caps = binary.BigEndian.AppendUint16(caps, f.afi())
			caps = append(caps, f.safi(), o.AddPath[f])
		}
	}
	if o.GRTime > 0 {
		caps = append(caps, 64, byte(2+4*len(o.Families)))
		flags := o.GRTime & 0xfff
		if o.GRRestarted {
			flags |= 0x8000
		}
		if o.GRNotify {
			flags |= 0x4000
		}
		caps = binary.BigEndian.AppendUint16(caps, flags)
		for _, f := range o.Families {
			var fwd byte
			if o.GRFams[f] {
				fwd = 0x80
			}
			caps = binary.BigEndian.AppendUint16(caps, f.afi())
			caps = append(caps, f.safi(), fwd)
		}
	}
	if o.LLGR != nil {
		caps = append(caps, encodeLLGRCap(o.Families, o.LLGR)...) // bgp_llgr.go
	}

	for _, r := range o.Roles {
		caps = append(caps, capRole, 1, r)
	}
	var ext []byte
	if o.ExtNextHop {
		ext = append(ext, 0, 1, 0, 1, 0, 2)
	}
	if o.ExtNextHopVPN {
		ext = append(ext, 0, 1, 0, 128, 0, 2)
	}
	if len(ext) > 0 {
		caps = append(append(caps, capExtNextHop, byte(len(ext))), ext...)
	}
	if o.MDNS {
		caps = append(caps, mdnsCap, byte(len(mdnsVersion)))
		caps = append(caps, mdnsVersion...)
	}
	if o.MeshCode != 0 {
		v := meshCapValue(o.MeshFams)
		caps = append(caps, o.MeshCode, byte(len(v)))
		caps = append(caps, v...)
	}

	b := []byte{4}
	b = binary.BigEndian.AppendUint16(b, my)
	b = binary.BigEndian.AppendUint16(b, o.HoldTime)
	id := o.RouterID.As4()
	b = append(b, id[:]...)
	return bgpMessage(bgpOpen, append(b, openParams(caps)...))
}

// openParams packs the capabilities into the OPEN's optional parameters. A parameter
// holds at most 255 bytes, so a long list goes into several, split between
// capabilities; and when all of them pass 255 bytes, the length of the whole field does
// not fit in its byte either, so the extended format of RFC 9072 is used.
func openParams(caps []byte) []byte {
	var params [][]byte
	for len(caps) > 0 {
		n := 0 // capabilities that fit in this parameter
		for n+2 <= len(caps) && n+2+int(caps[n+1]) <= 255 {
			n += 2 + int(caps[n+1])
		}
		if n == 0 {
			break // a malformed capability: should not happen, encode what fits
		}
		params, caps = append(params, caps[:n]), caps[n:]
	}
	total := 0
	for _, p := range params {
		total += 2 + len(p)
	}
	if total <= 255 {
		out := []byte{byte(total)}
		for _, p := range params {
			out = append(append(out, 2, byte(len(p))), p...)
		}
		return out
	}
	var ext []byte
	for _, p := range params {
		ext = append(ext, 2)
		ext = binary.BigEndian.AppendUint16(ext, uint16(len(p)))
		ext = append(ext, p...)
	}
	out := []byte{255, 255}
	out = binary.BigEndian.AppendUint16(out, uint16(len(ext)))
	return append(out, ext...)
}

func decodeOpen(b []byte) (_ *bgpOpenMsg, err error) {
	defer recoverInput("bgp open", &err)
	if len(b) < 10 {
		return nil, notif(1, 2)
	}
	o := &bgpOpenMsg{
		Version:  b[0],
		ASN:      uint32(binary.BigEndian.Uint16(b[1:3])),
		HoldTime: binary.BigEndian.Uint16(b[3:5]),
		RouterID: addr4(b[5:9]),
	}
	if o.Version != 4 {
		return nil, notif(2, 1, 0, 4)
	}
	optLen := int(b[9])
	params := b[10:]
	ext := false
	// RFC 9072 extended optional parameters length
	if optLen == 255 && len(params) >= 3 && params[0] == 255 {
		optLen = int(binary.BigEndian.Uint16(params[1:3]))
		params = params[3:]
		ext = true
	}
	if len(params) < optLen {
		return nil, notif(2, 0)
	}
	params = params[:optLen]
	for len(params) > 0 {
		var ptype uint8
		var plen int
		if ext {
			if len(params) < 3 {
				return nil, notif(2, 0)
			}
			ptype, plen = params[0], int(binary.BigEndian.Uint16(params[1:3]))
			params = params[3:]
		} else {
			if len(params) < 2 {
				return nil, notif(2, 0)
			}
			ptype, plen = params[0], int(params[1])
			params = params[2:]
		}
		if len(params) < plen {
			return nil, notif(2, 0)
		}
		val := params[:plen]
		params = params[plen:]
		if ptype != 2 {
			return nil, notif(2, 4) // unsupported optional parameter
		}
		for len(val) >= 2 {
			code, clen := val[0], int(val[1])
			if len(val) < 2+clen {
				return nil, notif(2, 0)
			}
			cv := val[2 : 2+clen]
			val = val[2+clen:]
			switch code {
			case 1:
				if clen == 4 {
					o.sawMP = true
					o.Families = append(o.Families, mkFam(binary.BigEndian.Uint16(cv), cv[3]))
				}
			case 2, 128:
				o.RouteRefresh = true
			case 64:
				if clen >= 2 {
					v := binary.BigEndian.Uint16(cv)
					o.GRSeen, o.GRRestarted, o.GRTime = true, v&0x8000 != 0, v&0xfff
					o.GRNotify = v&0x4000 != 0
					o.GRFams, o.GRListed = map[afiSafi]bool{}, map[afiSafi]bool{}
					for t := cv[2:]; len(t) >= 4; t = t[4:] {
						o.GRListed[mkFam(binary.BigEndian.Uint16(t), t[2])] = true
						if t[3]&0x80 != 0 {
							o.GRFams[mkFam(binary.BigEndian.Uint16(t), t[2])] = true
						}
					}
				}
			case capLLGR:
				o.LLGR = decodeLLGRCap(cv) // bgp_llgr.go
			case 69:
				for t := cv; len(t) >= 4; t = t[4:] {
					if o.AddPath == nil {
						o.AddPath = map[afiSafi]uint8{}
					}
					o.AddPath[mkFam(binary.BigEndian.Uint16(t), t[2])] = t[3] & 3
				}
			case capRole:
				if clen == 1 && !slices.Contains(o.Roles, cv[0]) {
					o.Roles = append(o.Roles, cv[0])
				}
			case 74:
				o.BFDStrict = clen == 0
			case 65:
				if clen == 4 {
					o.FourByteAS = true
					o.ASN = binary.BigEndian.Uint32(cv)
				}
			default:
				if o.Caps == nil {
					o.Caps = map[uint8][]byte{}
				}
				o.Caps[code] = slices.Clone(cv)
			}
		}
	}
	if !o.sawMP {
		o.Families = []afiSafi{famIPv4} // RFC 4760: no MP capability means IPv4 unicast only
	}
	return o, nil
}

// ---------------------------------------------------------------- path attributes

type asSegment struct {
	Type uint8
	ASNs []uint32
}

type rawAttr struct {
	Flags, Type uint8
	Value       []byte
}

// pathAttrs holds decoded path attributes. Treat as immutable once shared.
type pathAttrs struct {
	// mplsLabel: a route-map's "set mpls-label" chose the route for labeled
	// unicast (bgp_labels.go). Never on the wire.
	mplsLabel bool
	// ospf: redistributed from an OSPF instance of a PE; its communities go on the VPN
	// route only (ospf_pe.go). Never on the wire here, never changed in place.
	ospf             *ospfRouteInfo
	Origin           uint8
	ASPath           []asSegment
	NextHop          netip.Addr // NEXT_HOP, or the MP_REACH next hop for other families
	LinkLocal        netip.Addr // optional IPv6 link-local next hop (MP_REACH with 32-byte next hop)
	MED              uint32
	HasMED           bool
	LocalPref        uint32
	HasLocalPref     bool
	AtomicAggregate  bool
	AggregatorAS     uint32
	AggregatorAddr   netip.Addr
	Communities      []uint32
	ExtCommunities   []uint64
	LargeCommunities []largeComm
	OriginatorID     netip.Addr // route reflection (RFC 4456)
	ClusterList      []netip.Addr
	PMSI             []byte // PMSI tunnel attribute value (EVPN type-3)
	// TunnelEncap is the Tunnel Encapsulation attribute value (RFC 9012), kept raw so it
	// is re-sent byte for byte. It has passed decodeTunnelEncap; a malformed one is
	// discarded on receipt. TunnelEncapPartial keeps a received Partial bit.
	TunnelEncap        []byte
	TunnelEncapPartial bool
	// OTC is the Only to Customer attribute (RFC 9234, bgp_role.go).
	OTC        uint32
	HasOTC     bool
	OTCPartial bool // it came with the Partial bit
	// PrefixSID is the BGP Prefix-SID attribute (RFC 8669, 9252), kept raw (srv6_bgp.go).
	PrefixSID        []byte
	PrefixSIDPartial bool
	// AIGP is the accumulated IGP metric (bgp_aigp.go); aigpSet marks one a route-map set,
	// never on the wire.
	AIGP    uint64
	HasAIGP bool
	aigpSet bool
	// DPath is the D-PATH attribute (RFC 10039, evpn_border.go), checked and kept raw. fabric
	// says which EVPN neighbors get a local route, never on the wire.
	DPath        []byte
	DPathPartial bool
	fabric       uint8
	site         uint8 // likewise, of the layer 2 routes (evpn_sites.go)
	// LinkState is the BGP-LS attribute's value, kept as received (bgp_ls_msg.go). Only
	// link-state routes have one.
	LinkState []byte
	Unknown   []rawAttr // optional transitive attributes we pass through
}

func (a *pathAttrs) clone() *pathAttrs {
	c := *a
	c.ASPath = make([]asSegment, len(a.ASPath))
	for i, s := range a.ASPath {
		c.ASPath[i] = asSegment{Type: s.Type, ASNs: append([]uint32(nil), s.ASNs...)}
	}
	c.Communities = append([]uint32(nil), a.Communities...)
	c.ExtCommunities = append([]uint64(nil), a.ExtCommunities...)
	c.LargeCommunities = append([]largeComm(nil), a.LargeCommunities...)
	c.PMSI = append([]byte(nil), a.PMSI...)
	c.TunnelEncap = append([]byte(nil), a.TunnelEncap...)
	c.PrefixSID = append([]byte(nil), a.PrefixSID...)
	c.ClusterList = append([]netip.Addr(nil), a.ClusterList...)
	c.LinkState = append([]byte(nil), a.LinkState...)
	c.Unknown = append([]rawAttr(nil), a.Unknown...)
	return &c
}

func (a *pathAttrs) asPathLen() int {
	n := 0
	for _, s := range a.ASPath {
		if s.Type == asSet {
			n++
		} else if isConfedSeg(s.Type) {
			// confederation segments do not count (RFC 5065 section 5.3)
		} else {
			n += len(s.ASNs)
		}
	}
	return n
}

// firstAS is the leftmost AS of an AS_SEQUENCE that starts the path, or 0.
func (a *pathAttrs) firstAS() uint32 {
	if len(a.ASPath) == 0 || a.ASPath[0].Type != asSequence || len(a.ASPath[0].ASNs) == 0 {
		return 0
	}
	return a.ASPath[0].ASNs[0]
}

func (a *pathAttrs) hasAS(asn uint32) bool {
	for _, s := range a.ASPath {
		for _, x := range s.ASNs {
			if x == asn {
				return true
			}
		}
	}
	return false
}

// countAS counts how often asn appears in the path.
func (a *pathAttrs) countAS(asn uint32) int {
	n := 0
	for _, s := range a.ASPath {
		for _, x := range s.ASNs {
			if x == asn {
				n++
			}
		}
	}
	return n
}

func isPrivateAS(a uint32) bool {
	return a >= 64512 && a <= 65534 || a >= 4200000000 && a <= 4294967294
}

// mapAS rewrites every AS in the path; f returns the replacement and whether
// to keep it. The receiver must be a private copy.
func (a *pathAttrs) mapAS(f func(uint32) (uint32, bool)) {
	segs := make([]asSegment, 0, len(a.ASPath))
	for _, sg := range a.ASPath {
		var out []uint32
		for _, x := range sg.ASNs {
			if y, ok := f(x); ok {
				out = append(out, y)
			}
		}
		if len(out) > 0 {
			segs = append(segs, asSegment{sg.Type, out})
		}
	}
	a.ASPath = segs
}

// neighborAS is the leftmost AS in the path (0 if none).
func (a *pathAttrs) neighborAS() uint32 {
	for _, s := range a.ASPath {
		if isConfedSeg(s.Type) {
			continue
		}
		if s.Type == asSequence && len(s.ASNs) > 0 {
			return s.ASNs[0]
		}
		return 0
	}
	return 0
}

func (a *pathAttrs) prepend(asn uint32) {
	if len(a.ASPath) > 0 && a.ASPath[0].Type == asSequence && len(a.ASPath[0].ASNs) < 255 {
		a.ASPath[0].ASNs = append([]uint32{asn}, a.ASPath[0].ASNs...)
		return
	}
	a.ASPath = append([]asSegment{{Type: asSequence, ASNs: []uint32{asn}}}, a.ASPath...)
}

func (a *pathAttrs) asPathString() string {
	var parts []string
	for _, s := range a.ASPath {
		var xs []string
		for _, x := range s.ASNs {
			xs = append(xs, strconv.FormatUint(uint64(x), 10))
		}
		if s.Type == asSet {
			parts = append(parts, "{"+strings.Join(xs, ",")+"}")
		} else if s.Type == asConfedSet {
			parts = append(parts, "["+strings.Join(xs, ",")+"]")
		} else if s.Type == asConfedSequence {
			parts = append(parts, "("+strings.Join(xs, " ")+")")
		} else {
			parts = append(parts, strings.Join(xs, " "))
		}
	}
	return strings.Join(parts, " ")
}

// ---------------------------------------------------------------- UPDATE

type mpReach struct {
	Fam       afiSafi
	NextHop   netip.Addr
	LinkLocal netip.Addr
	NLRI      []nlri
	IDs       []uint32        // ADD-PATH identifiers, parallel to NLRI (nil without ADD-PATH)
	skipped   lsSkipped       // link state: malformed NLRI left out (RFC 9552 section 8.2.2)
	labels    map[nlri][]byte // per-route labels/ESI for EVPN (raw, as received)
}

type mpUnreach struct {
	Fam  afiSafi
	NLRI []nlri
	IDs  []uint32 // ADD-PATH identifiers, parallel to NLRI
	// skipped: as in mpReach. Such a message is not an End-of-RIB marker.
	skipped lsSkipped
}

type bgpUpdateMsg struct {
	Withdrawn []netip.Prefix // classic IPv4 withdrawals
	Attrs     *pathAttrs
	NLRI      []netip.Prefix // classic IPv4 NLRI
	// ADD-PATH (RFC 7911) path identifiers, parallel to Withdrawn and NLRI; nil
	// when the family has no ADD-PATH on this session.
	WithdrawnIDs, NLRIIDs []uint32
	MPReach               *mpReach
	MPUnreach             *mpUnreach
	// Malformed says why the routes this UPDATE announces must be treated as withdrawn
	// (RFC 7606); "" for a well-formed one. Withdrawals in the message still apply.
	Malformed string
	// Discarded lists the malformed attributes that were dropped while the routes
	// were kept (RFC 7606 "attribute discard").
	Discarded []uint8
	// LSDisable: the link-state NLRI could not be taken apart. The family is given up for
	// the rest of the session (RFC 7606 "AFI/SAFI disable", RFC 9552 section 8.2.2).
	LSDisable bool
}

// updateOpts is what the session negotiated, as far as decoding an UPDATE needs it.
type updateOpts struct {
	as4     bool
	addPath func(afiSafi) bool // families whose NLRI carry ADD-PATH identifiers (RFC 7911)
	// external: the neighbor is an eBGP one (not a confederation member), so
	// LOCAL_PREF, ORIGINATOR_ID and CLUSTER_LIST are discarded (RFC 7606 section 7).
	external bool
	// lsDisable: the session has other families than link state, so an error in the
	// framing of link-state NLRI costs that family only and not the session.
	lsDisable bool
}

// attrFlagsWant is the Optional and Transitive bits each attribute must carry. A
// mismatch is an attribute flags error: treat-as-withdraw (RFC 7606 section 3.c).
var attrFlagsWant = map[uint8]uint8{
	attrOrigin: flagTransitive, attrASPath: flagTransitive, attrNextHop: flagTransitive,
	attrLocalPref: flagTransitive, attrAtomicAggregate: flagTransitive,
	attrMED: flagOptional, attrOriginatorID: flagOptional, attrClusterList: flagOptional,
	attrAggregator: flagOptional | flagTransitive, attrCommunities: flagOptional | flagTransitive,
	attrExtCommunities: flagOptional | flagTransitive, attrLargeCommunity: flagOptional | flagTransitive,
	attrOTC: flagOptional | flagTransitive, attrDPath: flagOptional | flagTransitive,
}

var attrNames = map[uint8]string{
	attrOrigin: "ORIGIN", attrASPath: "AS_PATH", attrNextHop: "NEXT_HOP", attrMED: "MULTI_EXIT_DISC",
	attrLocalPref: "LOCAL_PREF", attrAtomicAggregate: "ATOMIC_AGGREGATE", attrAggregator: "AGGREGATOR",
	attrCommunities: "COMMUNITIES", attrOriginatorID: "ORIGINATOR_ID", attrClusterList: "CLUSTER_LIST",
	attrExtCommunities: "EXTENDED_COMMUNITIES", attrLargeCommunity: "LARGE_COMMUNITY",
	attrAS4Path: "AS4_PATH", attrAS4Aggregator: "AS4_AGGREGATOR",
	attrOTC: "ONLY_TO_CUSTOMER", attrAIGP: "AIGP", attrPrefixSID: "PREFIX_SID", attrLinkState: "BGP_LS", attrDPath: "D_PATH",
}

func attrName(t uint8) string {
	if n := attrNames[t]; n != "" {
		return n
	}
	return "attribute " + strconv.Itoa(int(t))
}

// decodePrefixesID decodes prefixes preceded by a 4-byte path identifier (RFC 7911).
func decodePrefixesID(b []byte, v6 bool) ([]netip.Prefix, []uint32, error) {
	var out []netip.Prefix
	var ids []uint32
	for len(b) > 0 {
		if len(b) < 5 {
			return nil, nil, fmt.Errorf("truncated path identifier")
		}
		id := binary.BigEndian.Uint32(b)
		b = b[4:]
		bits := int(b[0])
		n := (bits + 7) / 8
		if len(b) < 1+n {
			return nil, nil, fmt.Errorf("truncated prefix")
		}
		ps, err := decodePrefixes(b[:1+n], v6)
		if err != nil {
			return nil, nil, err
		}
		out, ids = append(out, ps[0]), append(ids, id)
		b = b[1+n:]
	}
	return out, ids, nil
}

func decodePrefixes(b []byte, v6 bool) ([]netip.Prefix, error) {
	max, alen := 32, 4
	if v6 {
		max, alen = 128, 16
	}
	var out []netip.Prefix
	for len(b) > 0 {
		bits := int(b[0])
		if bits > max {
			return nil, fmt.Errorf("prefix length %d", bits)
		}
		n := (bits + 7) / 8
		if len(b) < 1+n {
			return nil, fmt.Errorf("truncated prefix")
		}
		var a [16]byte
		copy(a[:alen], b[1:1+n])
		var addr netip.Addr
		if v6 {
			addr = netip.AddrFrom16(a)
		} else {
			addr = netip.AddrFrom4([4]byte(a[:4]))
		}
		out = append(out, netip.PrefixFrom(addr, bits).Masked())
		b = b[1+n:]
	}
	return out, nil
}

func appendPrefix(b []byte, p netip.Prefix) []byte {
	a := p.Addr().AsSlice()
	b = append(b, byte(p.Bits()))
	return append(b, a[:(p.Bits()+7)/8]...)
}

func decodeMPNLRI(fam afiSafi, b []byte, labels map[nlri][]byte) ([]nlri, error) {
	switch fam {
	case famIPv4, famIPv6, famIPv4M, famIPv6M:
		ps, err := decodePrefixes(b, fam.is6p())
		if err != nil {
			return nil, err
		}
		out := make([]nlri, len(ps))
		for i, p := range ps {
			out[i] = nlri{Fam: fam, Prefix: p}
		}
		return out, nil
	case famRTC:
		return decodeRTC(b)
	case famFlow4, famFlow6:
		return decodeFlows(fam, b)
	case famLU4, famLU6:
		return decodeLUNLRI(fam, b, labels)
	case famEVPN:
		return decodeEVPNNLRI(b, labels)
	case famVPLS:
		return decodeVPLSNLRI(b, labels)
	case famMVPN4, famMVPN6:
		return decodeMVPNNLRI(fam, b)
	case famSRPol4, famSRPol6:
		return decodeSRPolicyNLRI(fam, b)
	case famVPNv4, famVPNv6:
		return decodeVPNNLRI(fam, b, labels)
	}
	return nil, nil // unknown family: ignored
}

func decodeUpdate(b []byte, as4 bool) (*bgpUpdateMsg, error) { return decodeUpdateAP(b, as4, nil) }

// decodeUpdateAP decodes an UPDATE; addPath says which families carry ADD-PATH
// path identifiers (RFC 7911) in their NLRI.
func decodeUpdateAP(b []byte, as4 bool, addPath func(afiSafi) bool) (*bgpUpdateMsg, error) {
	return decodeUpdateOpts(b, updateOpts{as4: as4, addPath: addPath})
}

// decodeUpdateOpts decodes an UPDATE with the error handling of RFC 7606. An error is
// returned, and the session reset, only when the message cannot be taken apart: its
// framing, the NLRI fields, or MP_REACH_NLRI / MP_UNREACH_NLRI. A malformed attribute
// otherwise either marks the message (Malformed: its routes are treated as withdrawn)
// or is dropped (Discarded), and the session stays up.
func decodeUpdateOpts(b []byte, o updateOpts) (_ *bgpUpdateMsg, err error) {
	defer recoverInput("bgp update", &err)
	as4, addPath := o.as4, o.addPath
	ap := func(f afiSafi) bool { return addPath != nil && f.takesAddPath() && addPath(f) }
	if len(b) < 4 {
		return nil, notif(3, 1)
	}
	wl := int(binary.BigEndian.Uint16(b[0:2]))
	if len(b) < 2+wl+2 {
		return nil, notif(3, 1)
	}
	u := &bgpUpdateMsg{}
	if ap(famIPv4) {
		u.Withdrawn, u.WithdrawnIDs, err = decodePrefixesID(b[2:2+wl], false)
	} else {
		u.Withdrawn, err = decodePrefixes(b[2:2+wl], false)
	}
	if err != nil {
		return nil, notif(3, 1)
	}
	b = b[2+wl:]
	al := int(binary.BigEndian.Uint16(b[0:2]))
	if len(b) < 2+al {
		return nil, notif(3, 1)
	}
	attrBytes := b[2 : 2+al]
	if ap(famIPv4) {
		u.NLRI, u.NLRIIDs, err = decodePrefixesID(b[2+al:], false)
	} else {
		u.NLRI, err = decodePrefixes(b[2+al:], false)
	}
	if err != nil {
		return nil, notif(3, 10)
	}
	// withdraw marks the routes of the message as malformed: treat-as-withdraw. The
	// first reason is kept, and decoding goes on to find MP_REACH_NLRI, whose routes
	// are withdrawn too.
	withdraw := func(why string) {
		if u.Malformed == "" {
			u.Malformed = why
		}
	}
	if al == 0 {
		if len(u.NLRI) > 0 {
			withdraw("no path attributes")
		}
		return u, nil
	}
	a := &pathAttrs{}
	seen := map[uint8]bool{}
	var (
		as4Path  []asSegment // AS4_PATH and AS4_AGGREGATOR from an OLD neighbor
		havePath bool
		as4Agg   []byte
		badSID   error // PREFIX_SID: a malformed SRv6 service (srv6_bgp.go)
	)
	for len(attrBytes) > 0 {
		// An attribute that does not fit in the attributes field: what follows it
		// cannot be found, the NLRI field after the attributes still can (section 4).
		if len(attrBytes) < 3 {
			withdraw("truncated attribute header")
			break
		}
		flags, typ := attrBytes[0], attrBytes[1]
		var l, hl int
		if flags&flagExtLen != 0 {
			if len(attrBytes) < 4 {
				withdraw("truncated attribute header")
				break
			}
			l, hl = int(binary.BigEndian.Uint16(attrBytes[2:4])), 4
		} else {
			l, hl = int(attrBytes[2]), 3
		}
		if len(attrBytes) < hl+l {
			withdraw(attrName(typ) + " is longer than the path attributes")
			break
		}
		v := attrBytes[hl : hl+l]
		attrBytes = attrBytes[hl+l:]
		if seen[typ] {
			if typ == attrMPReach || typ == attrMPUnreach {
				return nil, notif(3, 1) // section 3.g: the only duplicates that reset the session
			}
			continue // any other attribute: all but the first are discarded
		}
		seen[typ] = true
		if want, ok := attrFlagsWant[typ]; ok && flags&(flagOptional|flagTransitive) != want {
			withdraw(attrName(typ) + " has wrong attribute flags")
			continue
		}
		badLen := func() { withdraw(attrName(typ) + " has a bad length") }
		discard := func() { u.Discarded = append(u.Discarded, typ) }
		switch typ {
		case attrOrigin:
			if l != 1 {
				badLen()
			} else if v[0] > 2 {
				withdraw("ORIGIN has an undefined value")
			} else {
				a.Origin = v[0]
			}
		case attrASPath:
			w := 2
			if as4 {
				w = 4
			}
			var segs []asSegment
			ok := true
			for len(v) > 0 {
				if len(v) < 2 {
					ok = false
					break
				}
				st, cnt := v[0], int(v[1])
				// section 7.2: unknown segment type, empty segment, or one that overruns
				if st < asSet || st > asConfedSet || cnt == 0 || len(v) < 2+cnt*w {
					ok = false
					break
				}
				seg := asSegment{Type: st}
				for i := 0; i < cnt; i++ {
					off := 2 + i*w
					if as4 {
						seg.ASNs = append(seg.ASNs, binary.BigEndian.Uint32(v[off:]))
					} else {
						seg.ASNs = append(seg.ASNs, uint32(binary.BigEndian.Uint16(v[off:])))
					}
				}
				segs = append(segs, seg)
				v = v[2+cnt*w:]
			}
			if !ok {
				withdraw("AS_PATH is malformed")
			} else {
				a.ASPath = segs
			}
		case attrNextHop:
			if l != 4 {
				badLen()
			} else {
				a.NextHop = addr4(v)
			}
		case attrMED:
			if l != 4 {
				badLen()
			} else {
				a.MED, a.HasMED = binary.BigEndian.Uint32(v), true
			}
		case attrLocalPref:
			if o.external {
				// from an external neighbor it is ignored, whatever it holds
			} else if l != 4 {
				badLen()
			} else {
				a.LocalPref, a.HasLocalPref = binary.BigEndian.Uint32(v), true
			}
		case attrAtomicAggregate:
			if l != 0 {
				discard()
			} else {
				a.AtomicAggregate = true
			}
		case attrAggregator:
			if as4 && l == 8 {
				a.AggregatorAS, a.AggregatorAddr = binary.BigEndian.Uint32(v), addr4(v[4:])
			} else if !as4 && l == 6 {
				a.AggregatorAS, a.AggregatorAddr = uint32(binary.BigEndian.Uint16(v)), addr4(v[2:])
			} else {
				discard()
			}
		case attrCommunities:
			if l == 0 || l%4 != 0 {
				badLen()
				break
			}
			for i := 0; i < l; i += 4 {
				a.Communities = append(a.Communities, binary.BigEndian.Uint32(v[i:]))
			}
		case attrExtCommunities:
			if l == 0 || l%8 != 0 {
				badLen()
				break
			}
			for i := 0; i < l; i += 8 {
				a.ExtCommunities = append(a.ExtCommunities, binary.BigEndian.Uint64(v[i:]))
			}
		case attrLargeCommunity:
			if l == 0 || l%12 != 0 {
				badLen()
				break
			}
			for i := 0; i < l; i += 12 {
				a.LargeCommunities = append(a.LargeCommunities, largeComm{binary.BigEndian.Uint32(v[i:]),
					binary.BigEndian.Uint32(v[i+4:]), binary.BigEndian.Uint32(v[i+8:])})
			}
		case attrOriginatorID:
			if o.external {
				// route reflection attributes mean nothing from an external neighbor
			} else if l != 4 {
				badLen()
			} else {
				a.OriginatorID = addr4(v)
			}
		case attrClusterList:
			if o.external {
				break
			}
			if l == 0 || l%4 != 0 {
				badLen()
				break
			}
			for i := 0; i < l; i += 4 {
				a.ClusterList = append(a.ClusterList, addr4(v[i:]))
			}
		case attrAS4Path:
			// from a NEW neighbor it must not be there and is dropped (RFC 6793 4.1)
			// an error in it means discarding it, not the routes (RFC 6793 section 6)
			if !as4 {
				if flags&(flagOptional|flagTransitive) != flagOptional|flagTransitive {
					discard()
				} else if as4Path, havePath = decodeAS4Path(v); !havePath {
					discard()
				}
			}
		case attrAS4Aggregator:
			if !as4 {
				if l == 8 && flags&(flagOptional|flagTransitive) == flagOptional|flagTransitive {
					as4Agg = v
				} else {
					discard()
				}
			}
		case attrOTC:
			if l != 4 {
				badLen()
			} else {
				a.OTC, a.HasOTC, a.OTCPartial = binary.BigEndian.Uint32(v), true, flags&flagPartial != 0
			}
		case attrAIGP:
			if v, has, ok := decodeAIGP(v); !ok || flags&(flagOptional|flagTransitive) != flagOptional {
				discard() // RFC 7606 section 7.13 (bgp_aigp.go)
			} else {
				a.AIGP, a.HasAIGP = v, has
			}
		case attrPrefixSID: // srv6_bgp.go
			if service, err := checkPrefixSID(v); flags&(flagOptional|flagTransitive) != flagOptional|flagTransitive || err != nil && !service {
				discard() // RFC 8669 section 6
			} else if err != nil {
				badSID = err
			} else {
				a.PrefixSID, a.PrefixSIDPartial = append([]byte(nil), v...), flags&flagPartial != 0
			}
		case attrDPath: // evpn_border.go
			if !validDPath(v) {
				withdraw("D_PATH is malformed")
			} else {
				a.DPath, a.DPathPartial = append([]byte(nil), v...), flags&flagPartial != 0
			}
		case attrLinkState:
			// RFC 9552 section 8.2.2: a malformed one is discarded as a whole, and the
			// routes without it tell the consumer that something was lost.
			if checkLSAttr(v) != nil || flags&(flagOptional|flagTransitive) != flagOptional {
				discard()
			} else {
				a.LinkState = append([]byte(nil), v...)
			}
		case attrPMSITunnel:
			a.PMSI = append([]byte(nil), v...)
		case attrTunnelEncap:
			// RFC 9012 section 13: a malformed attribute is discarded, the route and
			// the session are kept. So is one without the optional transitive flags.
			if flags&(flagOptional|flagTransitive) != flagOptional|flagTransitive {
				break
			}
			if _, err := decodeTunnelEncap(v); err == nil {
				a.TunnelEncap = append([]byte(nil), v...)
				a.TunnelEncapPartial = flags&flagPartial != 0
			}
		case attrMPReach:
			if l < 5 {
				return nil, notif(3, 9)
			}
			fam := mkFam(binary.BigEndian.Uint16(v[0:2]), v[2])
			nhl := int(v[3])
			if len(v) < 4+nhl+1 {
				return nil, notif(3, 9)
			}
			r := &mpReach{Fam: fam, labels: map[nlri][]byte{}}
			nh := v[4 : 4+nhl]
			if (fam == famLU4 && nhl != 4) || (fam == famLU6 && nhl != 16 && nhl != 32) {
				return nil, notif(3, 9)
			}
			switch {
			case isVPN(fam):
				r.NextHop, r.LinkLocal = decodeVPNNextHop(nh)
			default:
				switch nhl {
				case 4:
					r.NextHop = addr4(nh)
				case 16:
					r.NextHop = netip.AddrFrom16([16]byte(nh))
				case 32:
					r.NextHop = netip.AddrFrom16([16]byte(nh[:16]))
					r.LinkLocal = netip.AddrFrom16([16]byte(nh[16:]))
				}
			}
			if fam == famLS {
				if r.NLRI, r.IDs, r.skipped, err = decodeLSNLRI(v[4+nhl+1:], ap(fam)); err != nil && o.lsDisable {
					u.LSDisable, err = true, nil
				}
			} else if ap(fam) {
				var ps []netip.Prefix
				if ps, r.IDs, err = decodePrefixesID(v[4+nhl+1:], fam.is6p()); err == nil {
					for _, p := range ps {
						r.NLRI = append(r.NLRI, nlri{Fam: fam, Prefix: p})
					}
				}
			} else {
				r.NLRI, err = decodeMPNLRI(fam, v[4+nhl+1:], r.labels)
			}
			if err != nil {
				return nil, notif(3, 9)
			}
			u.MPReach = r
		case attrMPUnreach:
			if l < 3 {
				return nil, notif(3, 9)
			}
			fam := mkFam(binary.BigEndian.Uint16(v[0:2]), v[2])
			r := &mpUnreach{Fam: fam}
			if fam == famLS {
				if r.NLRI, r.IDs, r.skipped, err = decodeLSNLRI(v[3:], ap(fam)); err != nil && o.lsDisable {
					u.LSDisable, err = true, nil
				}
			} else if ap(fam) {
				var ps []netip.Prefix
				if ps, r.IDs, err = decodePrefixesID(v[3:], fam.is6p()); err == nil {
					for _, p := range ps {
						r.NLRI = append(r.NLRI, nlri{Fam: fam, Prefix: p})
					}
				}
			} else {
				r.NLRI, err = decodeMPNLRI(fam, v[3:], nil)
			}
			if err != nil {
				return nil, notif(3, 9)
			}
			u.MPUnreach = r
		default:
			if flags&flagOptional == 0 {
				return nil, notif(3, 2, typ) // unrecognized well-known
			}
			if flags&flagTransitive != 0 {
				a.Unknown = append(a.Unknown, rawAttr{Flags: flags | flagPartial, Type: typ, Value: append([]byte(nil), v...)})
			}
		}
	}
	if u.MPReach == nil || u.MPReach.Fam != famLS {
		a.LinkState = nil // it belongs to link-state routes only (RFC 9552 section 5.3)
	}
	if !as4 && seen[attrASPath] {
		as4Received(a, as4Path, havePath, as4Agg, seen[attrAggregator])
	}
	if badSID != nil {
		// RFC 9252 section 7: the route cannot be used without it. A route that has no use
		// for it, on the Internet say, only loses the attribute.
		if r := u.MPReach; r != nil && (isVPN(r.Fam) || r.Fam == famEVPN) {
			withdraw("PREFIX_SID: " + badSID.Error())
		} else {
			u.Discarded = append(u.Discarded, attrPrefixSID)
		}
	}
	if r := u.MPReach; r != nil && r.Fam.labeled() && len(a.PrefixSID) > 0 {
		// RFC 8669 section 6: only the attribute is lost, the route works without it
		if a.PrefixSID, err = luPrefixSID(a.PrefixSID); err != nil { // bgp_prefixsid.go
			u.Discarded, err = append(u.Discarded, attrPrefixSID), nil
		}
	}
	// a missing well-known mandatory attribute: treat-as-withdraw (section 3.d)
	if len(u.NLRI) > 0 || (u.MPReach != nil && len(u.MPReach.NLRI) > 0) {
		for _, t := range []uint8{attrOrigin, attrASPath} {
			if !seen[t] {
				withdraw(attrName(t) + " is missing")
			}
		}
	}
	if len(a.DPath) > 0 && (len(u.NLRI) > 0 || u.MPReach != nil && !dpathFamily(u.MPReach.Fam)) {
		withdraw("D_PATH does not belong to this address family")
	}
	if u.MPReach != nil && isSRPolicy(u.MPReach.Fam) && len(u.MPReach.NLRI) > 0 {
		if why := checkSRPolicy(a); why != "" { // bgp_srpolicy.go
			withdraw(why)
		}
	}
	if len(u.NLRI) > 0 && !seen[attrNextHop] {
		withdraw("NEXT_HOP is missing")
	}
	u.Attrs = a
	return u, nil
}

func appendAttr(b []byte, flags, typ uint8, v []byte) []byte {
	if len(v) > 255 {
		b = append(b, flags|flagExtLen, typ)
		b = binary.BigEndian.AppendUint16(b, uint16(len(v)))
	} else {
		b = append(b, flags&^flagExtLen, typ, byte(len(v)))
	}
	return append(b, v...)
}

// encodeAttrs encodes the path attributes; NEXT_HOP only when withNextHop.
func appendTunnelEncap(b []byte, a *pathAttrs) []byte {
	if len(a.TunnelEncap) == 0 {
		return b
	}
	f := uint8(flagOptional | flagTransitive)
	if a.TunnelEncapPartial {
		f |= flagPartial
	}
	return appendAttr(b, f, attrTunnelEncap, a.TunnelEncap)
}

func encodeAttrs(a *pathAttrs, as4, withNextHop bool) []byte {
	var b []byte
	b = appendAttr(b, flagTransitive, attrOrigin, []byte{a.Origin})
	var path []byte
	for _, s := range a.ASPath {
		for i := 0; i < len(s.ASNs); i += 255 {
			chunk := s.ASNs[i:min(i+255, len(s.ASNs))]
			path = append(path, s.Type, byte(len(chunk)))
			for _, x := range chunk {
				if as4 {
					path = binary.BigEndian.AppendUint32(path, x)
				} else if x > 0xffff {
					path = binary.BigEndian.AppendUint16(path, asTrans)
				} else {
					path = binary.BigEndian.AppendUint16(path, uint16(x))
				}
			}
		}
	}
	b = appendAttr(b, flagTransitive, attrASPath, path)
	if withNextHop {
		nh := a.NextHop.As4()
		b = appendAttr(b, flagTransitive, attrNextHop, nh[:])
	}
	if a.HasMED {
		b = appendAttr(b, flagOptional, attrMED, binary.BigEndian.AppendUint32(nil, a.MED))
	}
	if a.HasLocalPref {
		b = appendAttr(b, flagTransitive, attrLocalPref, binary.BigEndian.AppendUint32(nil, a.LocalPref))
	}
	if a.AtomicAggregate {
		b = appendAttr(b, flagTransitive, attrAtomicAggregate, nil)
	}
	if a.AggregatorAddr.IsValid() {
		var v []byte
		if as4 {
			v = binary.BigEndian.AppendUint32(v, a.AggregatorAS)
		} else if a.AggregatorAS > 0xffff {
			v = binary.BigEndian.AppendUint16(v, asTrans)
		} else {
			v = binary.BigEndian.AppendUint16(v, uint16(a.AggregatorAS))
		}
		ag := a.AggregatorAddr.As4()
		b = appendAttr(b, flagOptional|flagTransitive, attrAggregator, append(v, ag[:]...))
	}
	if !as4 {
		b = appendAS4(b, a)
	}
	if len(a.Communities) > 0 {
		var v []byte
		for _, c := range a.Communities {
			v = binary.BigEndian.AppendUint32(v, c)
		}
		b = appendAttr(b, flagOptional|flagTransitive, attrCommunities, v)
	}
	if len(a.ExtCommunities) > 0 {
		var v []byte
		for _, c := range a.ExtCommunities {
			v = binary.BigEndian.AppendUint64(v, c)
		}
		b = appendAttr(b, flagOptional|flagTransitive, attrExtCommunities, v)
	}
	if a.OriginatorID.IsValid() {
		o := a.OriginatorID.As4()
		b = appendAttr(b, flagOptional, attrOriginatorID, o[:])
	}
	if len(a.ClusterList) > 0 {
		var v []byte
		for _, c := range a.ClusterList {
			x := c.As4()
			v = append(v, x[:]...)
		}
		b = appendAttr(b, flagOptional, attrClusterList, v)
	}
	if len(a.PMSI) > 0 {
		b = appendAttr(b, flagOptional|flagTransitive, attrPMSITunnel, a.PMSI)
	}
	if len(a.LargeCommunities) > 0 {
		var v []byte
		for _, c := range a.LargeCommunities {
			v = binary.BigEndian.AppendUint32(v, c[0])
			v = binary.BigEndian.AppendUint32(v, c[1])
			v = binary.BigEndian.AppendUint32(v, c[2])
		}
		b = appendAttr(b, flagOptional|flagTransitive, attrLargeCommunity, v)
	}
	b = appendTunnelEncap(b, a)
	b = appendAIGP(b, a)      // bgp_aigp.go
	b = appendOTC(b, a)       // bgp_role.go
	b = appendPrefixSID(b, a) // srv6_bgp.go
	b = appendLinkState(b, a)
	b = appendDPath(b, a) // evpn_border.go
	for _, u := range a.Unknown {
		b = appendAttr(b, u.Flags, u.Type, u.Value)
	}
	return b
}

// encodeUpdate encodes a classic IPv4 UPDATE (NLRI/withdrawn in the base message).
func encodeUpdate(u *bgpUpdateMsg, as4 bool) []byte {
	var w []byte
	for i, p := range u.Withdrawn {
		if u.WithdrawnIDs != nil {
			w = binary.BigEndian.AppendUint32(w, u.WithdrawnIDs[i])
		}
		w = appendPrefix(w, p)
	}
	var attrs []byte
	if u.Attrs != nil && len(u.NLRI) > 0 {
		attrs = encodeAttrs(u.Attrs, as4, true)
	}
	b := binary.BigEndian.AppendUint16(nil, uint16(len(w)))
	b = append(b, w...)
	b = binary.BigEndian.AppendUint16(b, uint16(len(attrs)))
	b = append(b, attrs...)
	for i, p := range u.NLRI {
		if u.NLRIIDs != nil {
			b = binary.BigEndian.AppendUint32(b, u.NLRIIDs[i])
		}
		b = appendPrefix(b, p)
	}
	return bgpMessage(bgpUpdate, b)
}

func appendNLRI(b []byte, n nlri, label []byte) []byte {
	if n.Fam.flow() {
		return appendFlow(b, n)
	}
	if n.Fam.labeled() {
		return appendLUNLRI(b, n, label)
	}
	if n.Fam == famEVPN {
		return appendEVPNNLRI(b, n, label)
	}
	if n.Fam == famVPLS {
		return appendVPLSNLRI(b, n, label)
	}
	if n.Fam == famLS {
		return appendLSNLRI(b, n)
	}
	if isMVPN(n.Fam) {
		return append(b, n.EVPN...)
	}
	if isSRPolicy(n.Fam) {
		return appendSRPolicyNLRI(b, n)
	}
	if isVPN(n.Fam) {
		return appendVPNNLRI(b, n, label)
	}
	return appendPrefix(b, n.Prefix)
}

// encodeMPUpdate encodes an UPDATE for a non-classic family. reach/withdraw may be empty
// (both empty = End-of-RIB marker). label supplies per-route EVPN labels.
func encodeMPUpdate(fam afiSafi, a *pathAttrs, reach, withdraw []nlri, as4 bool, label func(nlri) []byte) []byte {
	return encodeMPUpdateAP(fam, a, reach, nil, withdraw, nil, as4, label)
}

// encodeMPUpdateAP is encodeMPUpdate with ADD-PATH identifiers for the reach and
// withdraw lists (nil = the family has no ADD-PATH).
func encodeMPUpdateAP(fam afiSafi, a *pathAttrs, reach []nlri, reachIDs []uint32, withdraw []nlri, withdrawIDs []uint32, as4 bool, label func(nlri) []byte) []byte {
	var attrs []byte
	if len(reach) > 0 && a != nil {
		// The Tunnel Encapsulation attribute goes after MP_REACH_NLRI, last in the
		// message: FRR's parser reads on past the end of the attribute and takes
		// whatever follows for more sub-TLVs (see docs/wg-mesh-internals.md).
		noTunnel := *a
		noTunnel.TunnelEncap = nil
		// IPv4 unicast in MP_REACH_NLRI also carries a NEXT_HOP attribute: FRR rejects the
		// update ("missing well-known attribute") without one, and RFC 4760 section 3 tells a
		// receiver to ignore it here.
		attrs = encodeAttrs(&noTunnel, as4, fam == famIPv4 && a.NextHop.Is4())
		v := binary.BigEndian.AppendUint16(nil, fam.afi())
		v = append(v, fam.safi())
		nh := a.NextHop.AsSlice()
		if fam.flow() {
			nh = nil
		}
		if !fam.flow() && a.LinkLocal.IsValid() && a.NextHop.Is6() {
			nh = append(nh, a.LinkLocal.AsSlice()...)
		}
		if isVPN(fam) {
			nh = encodeVPNNextHop(fam, a.NextHop, a.LinkLocal)
		}
		v = append(v, byte(len(nh)))
		v = append(v, nh...)
		v = append(v, 0)
		for i, n := range reach {
			var l []byte
			if label != nil {
				l = label(n)
			}
			if reachIDs != nil {
				v = binary.BigEndian.AppendUint32(v, reachIDs[i])
			}
			v = appendNLRI(v, n, l)
		}
		attrs = appendAttr(attrs, flagOptional, attrMPReach, v)
		attrs = appendTunnelEncap(attrs, a)
	}
	if len(withdraw) > 0 || len(reach) == 0 {
		v := binary.BigEndian.AppendUint16(nil, fam.afi())
		v = append(v, fam.safi())
		for i, n := range withdraw {
			var l []byte
			if label != nil {
				l = label(n)
			}
			if withdrawIDs != nil {
				v = binary.BigEndian.AppendUint32(v, withdrawIDs[i])
			}
			v = appendNLRI(v, n, l)
		}
		attrs = appendAttr(attrs, flagOptional, attrMPUnreach, v)
	}
	b := binary.BigEndian.AppendUint16(nil, 0)
	b = binary.BigEndian.AppendUint16(b, uint16(len(attrs)))
	return bgpMessage(bgpUpdate, append(b, attrs...))
}

// ---------------------------------------------------------------- misc

func encodeNotification(n *notifyError) []byte {
	return bgpMessage(bgpNotification, append([]byte{n.Code, n.Subcode}, n.Data...))
}

func decodeNotification(b []byte) *notifyError {
	if len(b) < 2 {
		return notif(0, 0)
	}
	return &notifyError{Code: b[0], Subcode: b[1], Data: b[2:]}
}

func encodeKeepalive() []byte { return bgpMessage(bgpKeepalive, nil) }

// encodeRouteRefresh builds a ROUTE-REFRESH message (RFC 2918) for one family.
func encodeRouteRefresh(f afiSafi) []byte {
	b := binary.BigEndian.AppendUint16(nil, f.afi())
	return bgpMessage(bgpRouteRefresh, append(b, 0, f.safi()))
}
