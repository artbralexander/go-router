package main

// Messages of NAT traversal in the WireGuard mesh (docs/wg-mesh-internals.md, "Sites behind
// NAT"). They travel between the listen port of a WireGuard device and an anchor's relay, or
// between the listen ports of two sites' devices, beside the WireGuard packets and through the
// same NAT mappings. The kernel's WireGuard drops them: their first 32 bits are none of its
// message types.
//
//	'b' 'w' 'n' version<<4|type | key ID (8) | nonce (12) | AES-256-GCM(plaintext) | tag (16)
//
// The keys come from the X25519 secret of the two ends' WireGuard keys, one per direction.
// Everything between a site and an anchor has one size, so an answer is never larger than
// its question; so have the two messages between sites.

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"net/netip"
)

const (
	mnBind      = 1 // site to anchor: I want to reach that device of that site
	mnChallenge = 2 // anchor to site: repeat it with this cookie, to prove your address
	mnStatus    = 3 // anchor to site: what I see of you and of the other site
	mnPing      = 4 // site to site
	mnPong      = 5

	mnHead     = 4 + 8 + 12
	mnRelayPad = 184 // plaintext between site and anchor
	mnPingPad  = 64  // between sites
	mnRelayLen = mnHead + mnRelayPad + 16
	mnPingLen  = mnHead + mnPingPad + 16

	mnMaxLocal = 3 // addresses on its own interfaces that a site names
	mnMaxCand  = 4 // addresses of the other site that an anchor names
	mnLabel    = "bgprouter-wgmesh-nat-v1\x00"
)

// flags of a Bind (what the site says of itself) and a Status (what it is told of the other)
const (
	mnWant   = 1 << 0 // Bind: start an attempt to punch
	mnVaries = 1 << 1 // its NAT gives another mapping per destination
	mnBound  = 1 << 2 // Status: the other site is bound too
	mnDirect = 1 << 3 // it uses the direct path
	mnNever  = 1 << 5 // it uses the relay only, and nobody is told its address
	mnProven = 1 << 4 // Ping and Pong: the direct path works in both directions for the sender
)

// refusals in a Status
const (
	mnOK         = 0
	mnNotAllowed = 1 // the two devices have nothing in common, or the other site is not enrolled
	mnFull       = 2 // a limit
	mnNoPort     = 3 // every relay port of this device has a peer already; punching goes on
	mnRelayOff   = 4 // the anchor does not relay; punching goes on
)

var errMeshNAT = errors.New("malformed mesh NAT message")

func mnKind(b []byte) byte {
	if len(b) < 4 || b[0] != 'b' || b[1] != 'w' || b[2] != 'n' || b[3]>>4 != 1 {
		return 0
	}
	return b[3] & 15
}

type mnKeyID [8]byte

// mnDir is one direction between two ends.
type mnDir struct {
	id   mnKeyID
	aead cipher.AEAD
}

// mnPairKeys derives the keys for sending to and receiving from another end.
func mnPairKeys(priv secretKey, own, other [32]byte) (send, recv mnDir, err error) {
	k, err := ecdh.X25519().NewPrivateKey(priv[:])
	if err != nil {
		return
	}
	p, err := ecdh.X25519().NewPublicKey(other[:])
	if err != nil {
		return
	}
	dh, err := k.ECDH(p) // an error for a key of small order
	if err != nil {
		return
	}
	if send, err = mnDirection(dh, own, other); err == nil {
		recv, err = mnDirection(dh, other, own)
	}
	return
}

func mnDirection(dh []byte, from, to [32]byte) (d mnDir, err error) {
	out, err := hkdf.Key(sha256.New, dh, nil, mnLabel+string(from[:])+string(to[:]), 40)
	if err != nil {
		return d, err
	}
	c, err := aes.NewCipher(out[:32])
	if err != nil {
		return d, err
	}
	d.id = mnKeyID(out[32:])
	d.aead, err = cipher.NewGCM(c)
	return d, err
}

func (d mnDir) seal(typ byte, plain []byte, size int) []byte {
	b := append(make([]byte, 0, mnHead+size+16), 'b', 'w', 'n', 1<<4|typ)
	b = append(b, d.id[:]...)
	var nonce [12]byte
	_, _ = rand.Read(nonce[:]) // never fails: crypto/rand
	b = append(b, nonce[:]...)
	return d.aead.Seal(b, nonce[:], append(plain, make([]byte, size-len(plain))...), b[:12])
}

func (d mnDir) open(b []byte) ([]byte, error) {
	if len(b) < mnHead+16 {
		return nil, errMeshNAT
	}
	out, err := d.aead.Open(nil, b[12:mnHead], b[mnHead:], b[:12])
	if err != nil {
		return nil, errMeshNAT
	}
	return out, nil
}

// mnReader reads fixed fields; after the first missing octet everything is zero and bad set.
type mnReader struct {
	b   []byte
	bad bool
}

func (r *mnReader) take(n int) []byte {
	if len(r.b) < n {
		r.bad, r.b = true, nil
		return make([]byte, n)
	}
	x := r.b[:n]
	r.b = r.b[n:]
	return x
}
func (r *mnReader) u8() byte    { return r.take(1)[0] }
func (r *mnReader) u16() uint16 { return binary.BigEndian.Uint16(r.take(2)) }
func (r *mnReader) u32() uint32 { return binary.BigEndian.Uint32(r.take(4)) }
func (r *mnReader) u64() uint64 { return binary.BigEndian.Uint64(r.take(8)) }

func mnAddr(b []byte, a netip.Addr) []byte {
	a = a.Unmap().WithZone("")
	var x [16]byte
	n := 0
	if a.IsValid() {
		n = copy(x[:], a.AsSlice())
	}
	return append(append(b, byte(n)), x[:]...)
}

func (r *mnReader) addr() netip.Addr {
	n, x := int(r.u8()), r.take(16)
	switch n {
	case 0:
		return netip.Addr{}
	case 4, 16:
		a, _ := netip.AddrFromSlice(x[:n])
		if a.Is4In6() || len(bytes.Trim(x[n:], "\x00")) != 0 {
			r.bad = true
		}
		return a
	}
	r.bad = true
	return netip.Addr{}
}

func mnAP(b []byte, a netip.AddrPort) []byte {
	return binary.BigEndian.AppendUint16(mnAddr(b, a.Addr()), a.Port())
}

func (r *mnReader) ap() netip.AddrPort {
	a := r.addr()
	p := r.u16()
	if a.IsValid() == (p == 0) {
		r.bad = true
	}
	return netip.AddrPortFrom(a, p)
}

func (r *mnReader) aps(most int) (out []netip.AddrPort) {
	n := int(r.u8())
	if n > most {
		r.bad = true
		return nil
	}
	for range n {
		a := r.ap()
		if !a.Addr().IsValid() {
			r.bad = true
		}
		out = append(out, a)
	}
	return out
}

func mnAPs(b []byte, as []netip.AddrPort, most int) []byte {
	as = as[:min(len(as), most)]
	b = append(b, byte(len(as)))
	for _, a := range as {
		b = mnAP(b, a)
	}
	return b
}

func (r *mnReader) err() error {
	if r.bad {
		return errMeshNAT
	}
	return nil // what follows is padding, or of a later version
}

// mnRequest is a Bind. The site repeats it; the relay forgets who does not.
type mnRequest struct {
	Txn      uint64
	Flags    byte
	Port     uint16 // listen port of the sender's device, which names the device
	Peer     netip.Addr
	PeerPort uint16
	Cookie   [16]byte
	Attempt  uint64           // the last attempt the site has taken up
	Local    []netip.AddrPort // told to a site behind the same public address only
}

func (m mnRequest) bytes() []byte {
	b := binary.BigEndian.AppendUint64(nil, m.Txn)
	b = append(b, m.Flags)
	b = binary.BigEndian.AppendUint16(b, m.Port)
	b = binary.BigEndian.AppendUint16(mnAddr(b, m.Peer), m.PeerPort)
	b = append(b, m.Cookie[:]...)
	b = binary.BigEndian.AppendUint64(b, m.Attempt)
	return mnAPs(b, m.Local, mnMaxLocal)
}

func parseMNRequest(b []byte) (m mnRequest, err error) {
	r := &mnReader{b: b}
	m.Txn, m.Flags, m.Port, m.Peer, m.PeerPort = r.u64(), r.u8(), r.u16(), r.addr(), r.u16()
	copy(m.Cookie[:], r.take(16))
	m.Attempt = r.u64()
	m.Local = r.aps(mnMaxLocal)
	r.bad = r.bad || m.Port == 0 || m.PeerPort == 0 || !m.Peer.IsValid()
	return m, r.err()
}

type mnCookie struct {
	Txn    uint64
	Cookie [16]byte
}

func (m mnCookie) bytes() []byte {
	return append(binary.BigEndian.AppendUint64(nil, m.Txn), m.Cookie[:]...)
}

func parseMNCookie(b []byte) (m mnCookie, err error) {
	r := &mnReader{b: b}
	m.Txn = r.u64()
	copy(m.Cookie[:], r.take(16))
	return m, r.err()
}

// mnState is a Status: the answer to a Bind (Txn is the request's), or sent on a change
// (Txn 0).
type mnState struct {
	Txn        uint64
	Flags      byte
	Refused    byte
	Port       uint16 // the receiver's device, as in its Bind
	Peer       netip.Addr
	PeerPort   uint16
	RelayPort  uint16         // the relay's port that means the other site's device; 0: none
	Seen       netip.AddrPort // where the Bind came from
	Attempt    uint64         // 0: none yet
	Age        uint32         // of the attempt, in milliseconds
	Candidates []netip.AddrPort
}

func (m mnState) bytes() []byte {
	b := binary.BigEndian.AppendUint64(nil, m.Txn)
	b = append(b, m.Flags, m.Refused)
	b = binary.BigEndian.AppendUint16(b, m.Port)
	b = binary.BigEndian.AppendUint16(mnAddr(b, m.Peer), m.PeerPort)
	b = binary.BigEndian.AppendUint16(b, m.RelayPort)
	b = mnAP(b, m.Seen)
	b = binary.BigEndian.AppendUint64(b, m.Attempt)
	b = binary.BigEndian.AppendUint32(b, m.Age)
	return mnAPs(b, m.Candidates, mnMaxCand)
}

func parseMNState(b []byte) (m mnState, err error) {
	r := &mnReader{b: b}
	m.Txn, m.Flags, m.Refused, m.Port, m.Peer, m.PeerPort = r.u64(), r.u8(), r.u8(), r.u16(), r.addr(), r.u16()
	m.RelayPort, m.Seen, m.Attempt, m.Age = r.u16(), r.ap(), r.u64(), r.u32()
	m.Candidates = r.aps(mnMaxCand)
	r.bad = r.bad || m.Port == 0 || m.PeerPort == 0 || !m.Peer.IsValid() || !m.Seen.Addr().IsValid()
	return m, r.err()
}

// mnProbe is a Ping, or the Pong that answers it. Attempt is a number that only the anchor
// and the two sites know: a probe recorded earlier is worth nothing in the next attempt.
type mnProbe struct {
	Attempt  uint64
	Txn      uint64
	Flags    byte
	Port     uint16 // the sender's device
	PeerPort uint16 // the receiver's
}

func (m mnProbe) bytes() []byte {
	b := binary.BigEndian.AppendUint64(nil, m.Attempt)
	b = binary.BigEndian.AppendUint64(b, m.Txn)
	b = append(b, m.Flags)
	b = binary.BigEndian.AppendUint16(b, m.Port)
	return binary.BigEndian.AppendUint16(b, m.PeerPort)
}

func parseMNProbe(b []byte) (m mnProbe, err error) {
	r := &mnReader{b: b}
	m.Attempt, m.Txn, m.Flags, m.Port, m.PeerPort = r.u64(), r.u64(), r.u8(), r.u16(), r.u16()
	r.bad = r.bad || m.Attempt == 0 || m.Port == 0 || m.PeerPort == 0
	return m, r.err()
}

// wgPacket tells whether b can be a WireGuard packet: the relay forwards nothing else.
func wgPacket(b []byte) bool {
	if len(b) < 32 || b[1]|b[2]|b[3] != 0 {
		return false
	}
	switch b[0] {
	case 1:
		return len(b) == 148
	case 2:
		return len(b) == 92
	case 3:
		return len(b) == 64
	case 4:
		return true // padded to 16 octets, but not beyond the tunnel's MTU
	}
	return false
}
