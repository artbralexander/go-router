package main

// WireGuard site advertisement, carried in the BGP Tunnel Encapsulation attribute on a
// site's site-ID route (docs/wg-mesh-design.md, sections 4.3 and 16.3).
//
// WireGuard has no IANA tunnel type, and the tunnel-type registry has no experimental
// range (all of it is First Come First Served), so the type code is configurable and
// defaults to 0xFF57, which is unassigned. The attribute carries one Tunnel TLV of that
// type holding one container sub-TLV: experimental code 253 or 254, both with a 2-octet
// length. The container has its own inner TLVs: type (1), length (2), value.
//
// Endpoints are records, not RFC 9012 Tunnel Egress Endpoint sub-TLVs, because a site
// may not know its own public address: it describes only what it knows (static,
// dynamic, behind NAT), and anchors add what they observe, signed by themselves.

import (
	"bytes"
	"crypto/ed25519"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"slices"
)

const (
	defaultWGTunnelType   = 0xFF57
	defaultWGContainerTLV = 253

	// inner TLVs of the container
	wgInPublicKey = 1
	wgInEpoch     = 2
	wgInVRF       = 3
	wgInNextKey   = 4
	wgInSignature = 5
	wgInSiteID    = 6
	wgInEndpoint  = 7
	wgInPort      = 8  // listen port of wg-ctl, the control tunnel
	wgInCert      = 9  // the site's certificate (wgmesh_cert.go)
	wgInNextCert  = 10 // certificate for the next key
	wgInDirect    = 11 // direct peering offer: families and a session limit hint
	wgInRelay     = 12 // an anchor's offer to connect sites that are both behind NAT

	// endpoint record flags
	wgEPStatic   = 0x01 // configured
	wgEPDynamic  = 0x02 // a public address on the site's own WAN interface
	wgEPNAT      = 0x04 // the site is behind NAT; the address may be absent
	wgEPObserved = 0x08 // seen by an anchor (Observer), signed by it
)

var errWGContainer = errors.New("malformed wireguard container")

// wgVRFEntry says that the site serves the VRF exporting route target RT, with its
// WireGuard listener for that VRF on Port. TunnelAddr is optional (BFD, ping).
type wgVRFEntry struct {
	RT         uint64
	Port       uint16
	TunnelAddr netip.Prefix
}

// wgEndpoint is one endpoint record. LocalPort names the device it describes by the
// site's listen port (wg0 or one wg-<vrf>): behind NAT every device has its own mapping.
type wgEndpoint struct {
	Flags     uint8
	LocalPort uint16
	Addr      netip.Addr // invalid when not known (NAT)
	Port      uint16
	Seq       uint64     // Unix time in milliseconds at the originator; newer wins
	Observer  netip.Addr // observed records: the anchor's site ID
	Signature []byte     // observed records: Ed25519 by the observer
}

func (e wgEndpoint) observed() bool { return e.Flags&wgEPObserved != 0 }

// body is the record without its signature.
func (e wgEndpoint) body() []byte {
	b := []byte{e.Flags}
	b = binary.BigEndian.AppendUint16(b, e.LocalPort)
	if e.Addr.IsValid() {
		ab := addrBytes(e.Addr)
		b = append(b, byte(len(ab)))
		b = append(b, ab...)
	} else {
		b = append(b, 0)
	}
	b = binary.BigEndian.AppendUint16(b, e.Port)
	b = binary.BigEndian.AppendUint64(b, e.Seq)
	if e.observed() {
		ob := addrBytes(e.Observer)
		b = append(b, byte(len(ob)))
		b = append(b, ob...)
	}
	return b
}

func (e wgEndpoint) bytes() []byte {
	if e.observed() {
		return append(e.body(), e.Signature...)
	}
	return e.body()
}

func parseWGEndpoint(x []byte) (_ wgEndpoint, err error) {
	defer recoverInput("wg-mesh endpoint", &err)
	var e wgEndpoint
	if len(x) < 4 {
		return e, errWGContainer
	}
	e.Flags, e.LocalPort = x[0], binary.BigEndian.Uint16(x[1:])
	al := int(x[3])
	x = x[4:]
	if al != 0 && al != 4 && al != 16 || len(x) < al+10 {
		return e, errWGContainer
	}
	if al > 0 {
		e.Addr, _ = netip.AddrFromSlice(x[:al])
	}
	e.Port, e.Seq = binary.BigEndian.Uint16(x[al:]), binary.BigEndian.Uint64(x[al+2:])
	x = x[al+10:]
	if !e.Addr.IsValid() && e.Port != 0 {
		return e, errWGContainer
	}
	if e.Flags&(wgEPStatic|wgEPDynamic|wgEPObserved) != 0 && !e.Addr.IsValid() {
		return e, errWGContainer // these kinds always name an address
	}
	if !e.observed() {
		if len(x) != 0 {
			return e, errWGContainer
		}
		return e, nil
	}
	if len(x) < 1 {
		return e, errWGContainer
	}
	ol := int(x[0])
	if ol != 4 && ol != 16 || len(x) != 1+ol+ed25519.SignatureSize {
		return e, errWGContainer
	}
	e.Observer, _ = netip.AddrFromSlice(x[1 : 1+ol])
	e.Signature = slices.Clone(x[1+ol:])
	return e, nil
}

// wgSiteAdvert is a site's WireGuard reachability: the content of the Tunnel
// Encapsulation attribute on its site-ID route.
type wgSiteAdvert struct {
	SiteID       netip.Addr
	Port         uint16 // wg-ctl listen port
	PublicKey    [32]byte
	Epoch        uint32
	NextKey      *[32]byte // announced ahead of a key rotation
	NextKeyEpoch uint32
	VRFs         []wgVRFEntry
	Endpoints    []wgEndpoint // the site's own records, then observed ones
	Cert         []byte       // root-signed certificate (wgmesh_cert.go), raw
	NextCert     []byte       // certificate for NextKey
	Signature    []byte       // the site's Ed25519 signature; empty when unsigned
	Direct       *wgDirect    // offers direct eBGP sessions (inner TLV 11)
	Relay        *wgRelay     // an anchor connects sites behind NAT (inner TLV 12)
	// Extra holds inner TLVs this build does not know, raw and in the order received. They
	// are re-encoded before the signature, so a site running a newer version keeps a
	// signature this one can check. Senders keep unknown TLVs sorted by type.
	Extra []byte
}

// wgDirect is the offer in an advertisement: which VPN families the site will exchange
// over a direct session (bit 0 ipv4-vpn, bit 1 ipv6-vpn) and how many direct sessions it
// intends to run, as a hint only.
type wgDirect struct {
	Families    uint8
	MaxSessions uint8
}

const (
	wgDirectIPv4VPN = 1
	wgDirectIPv6VPN = 2
)

func (d wgDirect) bytes() []byte { return []byte{d.Families, d.MaxSessions} }

// wgRelay is an anchor's offer: the port sites register at (wgmesh_relay.go), and the ports it
// forwards on. Flags has wgRelayForwards, or the anchor only helps to punch holes.
type wgRelay struct {
	Flags        uint8
	Port         uint16 // the rendezvous
	First, Count uint16
}

const wgRelayForwards = 1

func (o wgRelay) bytes() []byte {
	b := binary.BigEndian.AppendUint16([]byte{o.Flags}, o.Port)
	return binary.BigEndian.AppendUint16(binary.BigEndian.AppendUint16(b, o.First), o.Count)
}

func appendInner(b []byte, typ uint8, v []byte) []byte {
	b = append(b, typ)
	b = binary.BigEndian.AppendUint16(b, uint16(len(v)))
	return append(b, v...)
}

func addrBytes(a netip.Addr) []byte {
	if a.Is4() {
		x := a.As4()
		return x[:]
	}
	x := a.As16()
	return x[:]
}

func (e wgVRFEntry) bytes() []byte {
	v := binary.BigEndian.AppendUint64(nil, e.RT)
	v = binary.BigEndian.AppendUint16(v, e.Port)
	if e.TunnelAddr.IsValid() {
		v = append(v, byte(e.TunnelAddr.Bits()))
		v = append(v, addrBytes(e.TunnelAddr.Addr())...)
	}
	return v
}

// container encodes the container value. The site's signature covers the container
// without the signature and without observed records, which anchors add later.
func (s *wgSiteAdvert) container(withSig, withObserved bool) []byte {
	var b []byte
	b = appendInner(b, wgInSiteID, addrBytes(s.SiteID))
	b = appendInner(b, wgInPublicKey, s.PublicKey[:])
	b = appendInner(b, wgInEpoch, binary.BigEndian.AppendUint32(nil, s.Epoch))
	if s.Port != 0 {
		b = appendInner(b, wgInPort, binary.BigEndian.AppendUint16(nil, s.Port))
	}
	if s.NextKey != nil {
		b = appendInner(b, wgInNextKey, binary.BigEndian.AppendUint32(slices.Clone(s.NextKey[:]), s.NextKeyEpoch))
	}
	if len(s.Cert) > 0 {
		b = appendInner(b, wgInCert, s.Cert)
	}
	if len(s.NextCert) > 0 {
		b = appendInner(b, wgInNextCert, s.NextCert)
	}
	for _, e := range s.VRFs {
		b = appendInner(b, wgInVRF, e.bytes())
	}
	for _, e := range s.Endpoints {
		if withObserved || !e.observed() {
			b = appendInner(b, wgInEndpoint, e.bytes())
		}
	}
	if s.Direct != nil {
		b = appendInner(b, wgInDirect, s.Direct.bytes())
	}
	if s.Relay != nil {
		b = appendInner(b, wgInRelay, s.Relay.bytes())
	}
	b = append(b, s.Extra...)
	if withSig && len(s.Signature) > 0 {
		b = appendInner(b, wgInSignature, s.Signature)
	}
	return b
}

// pathPart is what of an advertisement may move a tunnel: not its number and certificates.
func (s *wgSiteAdvert) pathPart() []byte {
	c := *s
	c.Cert, c.NextCert, c.Extra, c.Endpoints = nil, nil, nil, slices.Clone(s.Endpoints)
	for i := range c.Endpoints {
		c.Endpoints[i].Seq = 0
	}
	return c.container(false, false)
}

func (s *wgSiteAdvert) signedBytes(tunnelType uint16) []byte {
	b := []byte("bgprouter-wgmesh-v1\x00")
	b = binary.BigEndian.AppendUint16(b, tunnelType)
	return append(b, s.container(false, false)...)
}

func (s *wgSiteAdvert) sign(key ed25519.PrivateKey, tunnelType uint16) {
	s.Signature = ed25519.Sign(key, s.signedBytes(tunnelType))
}

func (s *wgSiteAdvert) verify(pub ed25519.PublicKey, tunnelType uint16) bool {
	return len(s.Signature) == ed25519.SignatureSize && len(pub) == ed25519.PublicKeySize &&
		ed25519.Verify(pub, s.signedBytes(tunnelType), s.Signature)
}

func observedSignedBytes(tunnelType uint16, site netip.Addr, e wgEndpoint) []byte {
	b := []byte("bgprouter-wgmesh-obs-v1\x00")
	b = binary.BigEndian.AppendUint16(b, tunnelType)
	sb := addrBytes(site)
	b = append(b, byte(len(sb)))
	b = append(b, sb...)
	return append(b, e.body()...)
}

// addObserved is the anchor's side: it records where it sees the site's device with
// listen port e.LocalPort, signs the record, and replaces its own older record for the
// same device and address family.
func (s *wgSiteAdvert) addObserved(e wgEndpoint, observer netip.Addr, key ed25519.PrivateKey, tunnelType uint16) {
	e.Flags |= wgEPObserved
	e.Observer = observer
	e.Signature = ed25519.Sign(key, observedSignedBytes(tunnelType, s.SiteID, e))
	s.Endpoints = slices.DeleteFunc(s.Endpoints, func(o wgEndpoint) bool {
		return o.observed() && o.Observer == observer && o.LocalPort == e.LocalPort && o.Addr.Is4() == e.Addr.Is4()
	})
	s.Endpoints = append(s.Endpoints, e)
}

// verifyObserved checks an observed record against its observer's public key.
func (s *wgSiteAdvert) verifyObserved(e wgEndpoint, pub ed25519.PublicKey, tunnelType uint16) bool {
	return e.observed() && len(e.Signature) == ed25519.SignatureSize && len(pub) == ed25519.PublicKeySize &&
		ed25519.Verify(pub, observedSignedBytes(tunnelType, s.SiteID, e), e.Signature)
}

// tlvs builds the attribute's single Tunnel TLV.
func (s *wgSiteAdvert) tlvs(tunnelType uint16, containerCode uint8) []tunnelTLV {
	return []tunnelTLV{{Type: tunnelType, Sub: []tunnelSubTLV{{Type: containerCode, Value: s.container(true, true)}}}}
}

// attr returns the attribute value. It fails only when the advertisement does not fit
// in 64 KiB (thousands of VRFs).
func (s *wgSiteAdvert) attr(tunnelType uint16, containerCode uint8) ([]byte, error) {
	return encodeTunnelEncap(s.tlvs(tunnelType, containerCode))
}

// parseContainer decodes a container value into s.
func (s *wgSiteAdvert) parseContainer(v []byte) error {
	var haveKey, haveEpoch, havePort bool
	for len(v) > 0 {
		if len(v) < 3 {
			return errWGContainer
		}
		typ, l := v[0], int(binary.BigEndian.Uint16(v[1:]))
		if len(v) < 3+l {
			return errWGContainer
		}
		x := v[3 : 3+l]
		v = v[3+l:]
		switch typ {
		case wgInSiteID:
			a, ok := netip.AddrFromSlice(x)
			if !ok || s.SiteID.IsValid() {
				return errWGContainer
			}
			s.SiteID = a
		case wgInPublicKey:
			if l != 32 || haveKey {
				return errWGContainer
			}
			s.PublicKey, haveKey = [32]byte(x), true
		case wgInEpoch:
			if l != 4 || haveEpoch {
				return errWGContainer
			}
			s.Epoch, haveEpoch = binary.BigEndian.Uint32(x), true
		case wgInPort:
			if l != 2 || havePort {
				return errWGContainer
			}
			s.Port, havePort = binary.BigEndian.Uint16(x), true
		case wgInNextKey:
			if l != 36 || s.NextKey != nil {
				return errWGContainer
			}
			k := [32]byte(x)
			s.NextKey, s.NextKeyEpoch = &k, binary.BigEndian.Uint32(x[32:])
		case wgInVRF:
			// RT (8), port (2), then optionally prefix length (1) and an IPv4 or IPv6
			// address. The address keeps its host bits (100.64.1.1/24).
			if l != 10 && l != 15 && l != 27 {
				return errWGContainer
			}
			e := wgVRFEntry{RT: binary.BigEndian.Uint64(x), Port: binary.BigEndian.Uint16(x[8:])}
			if l > 10 {
				a, _ := netip.AddrFromSlice(x[11:])
				if int(x[10]) > a.BitLen() {
					return errWGContainer
				}
				e.TunnelAddr = netip.PrefixFrom(a, int(x[10]))
			}
			s.VRFs = append(s.VRFs, e)
		case wgInEndpoint:
			e, err := parseWGEndpoint(x)
			if err != nil {
				return err
			}
			s.Endpoints = append(s.Endpoints, e)
		case wgInCert, wgInNextCert:
			// kept raw; meshTrust.acceptSite parses and verifies it
			p := &s.Cert
			if typ == wgInNextCert {
				p = &s.NextCert
			}
			if l == 0 || *p != nil {
				return errWGContainer
			}
			*p = slices.Clone(x)
		case wgInSignature:
			if l != ed25519.SignatureSize || s.Signature != nil {
				return errWGContainer
			}
			s.Signature = slices.Clone(x)
		case wgInDirect:
			if s.Direct != nil {
				return errWGContainer
			}
			if l != 2 { // a longer form is a later version's: keep it raw, offer nothing
				s.Extra = appendInner(s.Extra, typ, x)
				break
			}
			s.Direct = &wgDirect{Families: x[0], MaxSessions: x[1]}
		case wgInRelay:
			if s.Relay != nil {
				return errWGContainer
			}
			if l != 7 { // a later version's
				s.Extra = appendInner(s.Extra, typ, x)
				break
			}
			s.Relay = &wgRelay{x[0], binary.BigEndian.Uint16(x[1:]), binary.BigEndian.Uint16(x[3:]), binary.BigEndian.Uint16(x[5:])}
		default:
			// unknown inner TLV: not interpreted, but kept so the signature still verifies
			s.Extra = appendInner(s.Extra, typ, x)
		}
	}
	if !haveKey || !haveEpoch || !s.SiteID.IsValid() {
		return errWGContainer
	}
	return nil
}

// parseWGSite extracts a WireGuard site advertisement from a decoded attribute. TLVs of
// other tunnel types are ignored, and so are TLVs that RFC 9012 says to disregard. If
// several WireGuard TLVs carry a container, the containers must be identical. It
// returns nil, nil when the attribute has no WireGuard container.
func parseWGSite(tlvs []tunnelTLV, tunnelType uint16, containerCode uint8) (*wgSiteAdvert, error) {
	var s *wgSiteAdvert
	var cont []byte
	for _, t := range tlvs {
		if t.Type != tunnelType || !validTunnelTLV(t) {
			continue
		}
		var c []byte
		var haveC bool
		for _, st := range t.Sub {
			if st.Type == containerCode {
				if haveC {
					return nil, fmt.Errorf("wireguard tunnel TLV: two containers")
				}
				c, haveC = st.Value, true
			}
		}
		switch {
		case !haveC:
		case s == nil:
			s = &wgSiteAdvert{}
			if err := s.parseContainer(c); err != nil {
				return nil, fmt.Errorf("wireguard container: %w", err)
			}
			cont = c
		case !bytes.Equal(c, cont):
			return nil, fmt.Errorf("wireguard tunnel TLVs disagree")
		}
	}
	return s, nil
}
