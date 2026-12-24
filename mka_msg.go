package main

// MACsec Key Agreement PDUs (IEEE 802.1X-2020 clause 11.11): the body of an EAPOL frame
// of type 5. A PDU is a list of parameter sets, padded to four octets, that ends with an
// integrity check value over the whole Ethernet frame. Portable, no I/O; the protocol is
// in mka.go.

import (
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
)

const (
	mkaVersion      = 1 // what older switches and wpa_supplicant accept
	mkaEAPOLVersion = 3
	mkaICVLen       = 16
	mkaMaxPeers     = 64
	mkaMaxCKN       = 32

	mkaSetLive     = 1
	mkaSetPotent   = 2
	mkaSetSAKUse   = 3
	mkaSetDistSAK  = 4
	mkaSetICV      = 255
	mkaBasicLen    = 28
	mkaMaxBody     = 1500 - 4
	mkaNeverServer = 255 // key server priority of a device that must not be one
)

var mkaAlgAgility = [4]byte{0x00, 0x80, 0xc2, 0x01}

// Cipher suites, as named in a distributed SAK and by the kernel.
const (
	macsecGCM128    = uint64(0x0080c20001000001)
	macsecGCM256    = uint64(0x0080c20001000002)
	macsecGCM128Old = uint64(0x0080020001000001) // 802.1AE-2006, still in use
)

// mkaMI is a member identifier, chosen at random by every participant.
type mkaMI [12]byte

// macsecSCI is a secure channel identifier: a MAC address and a port number.
type macsecSCI [8]byte

func (s macsecSCI) String() string {
	return fmt.Sprintf("%02x%02x.%02x%02x.%02x%02x/%02x%02x", s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7])
}

// mkaKI identifies a SAK: the key server that made it, and its number there.
type mkaKI struct {
	MI mkaMI
	KN uint32
}

func (k mkaKI) bytes() []byte {
	return binary.BigEndian.AppendUint32(append([]byte(nil), k.MI[:]...), k.KN)
}

type mkaPeerID struct {
	MI mkaMI
	MN uint32
}

// mkaSAKUse tells which SAKs a participant uses.
type mkaSAKUse struct {
	LatestAN, OldAN       byte
	LatestTX, LatestRX    bool
	OldTX, OldRX          bool
	PlainTX, PlainRX      bool
	DelayProtect          bool
	Latest, Old           mkaKI
	LatestLowPN, OldLowPN uint32
	Empty                 bool // no SAK at all: a parameter set without a body
}

// mkaDistSAK is a SAK on its way from the key server, encrypted with the KEK.
type mkaDistSAK struct {
	AN         byte
	ConfOffset byte // 0: integrity only, 1: offset 0, 2: 30, 3: 50
	KN         uint32
	Suite      uint64
	Wrapped    []byte
	Plain      bool // the key server says: no MACsec
}

type mkaPDU struct {
	Version       byte
	Priority      byte
	KeyServer     bool
	MACsecDesired bool
	Capability    byte
	SCI           macsecSCI
	MI            mkaMI
	MN            uint32
	CKN           []byte
	Live, Potent  []mkaPeerID
	Use           *mkaSAKUse
	Dist          *mkaDistSAK
	ICVIndicator  bool
}

func mkaSet(typ, b1, b2 byte, body []byte) []byte {
	n := len(body)
	out := append([]byte{typ, b1, b2<<4 | byte(n>>8), byte(n)}, body...)
	return append(out, make([]byte, (4-n%4)%4)...)
}

func mkaBit(b bool, n uint) byte {
	if b {
		return 1 << n
	}
	return 0
}

func (u *mkaSAKUse) marshal() []byte {
	if u.Empty {
		return mkaSet(mkaSetSAKUse, 0, mkaBit(u.PlainTX, 3)|mkaBit(u.PlainRX, 2), nil)
	}
	b := append([]byte(nil), u.Latest.bytes()...)
	b = binary.BigEndian.AppendUint32(b, u.LatestLowPN)
	b = append(b, u.Old.bytes()...)
	b = binary.BigEndian.AppendUint32(b, u.OldLowPN)
	return mkaSet(mkaSetSAKUse, u.LatestAN<<6|mkaBit(u.LatestTX, 5)|mkaBit(u.LatestRX, 4)|u.OldAN&3<<2|mkaBit(u.OldTX, 1)|mkaBit(u.OldRX, 0),
		mkaBit(u.PlainTX, 3)|mkaBit(u.PlainRX, 2)|mkaBit(u.DelayProtect, 0), b)
}

func (d *mkaDistSAK) marshal() []byte {
	if d.Plain {
		return mkaSet(mkaSetDistSAK, 0, 0, nil)
	}
	b := binary.BigEndian.AppendUint32(nil, d.KN)
	if d.Suite != macsecGCM128 { // the default suite is not named
		b = binary.BigEndian.AppendUint64(b, d.Suite)
	}
	return mkaSet(mkaSetDistSAK, d.AN<<6|d.ConfOffset&3<<4, 0, append(b, d.Wrapped...))
}

// marshal builds the EAPOL PDU. dst and src are the frame's addresses, which the
// integrity check covers with the rest.
func (p *mkaPDU) marshal(ick []byte, dst, src [6]byte) ([]byte, error) {
	b := append([]byte(nil), p.SCI[:]...)
	b = append(b, p.MI[:]...)
	b = binary.BigEndian.AppendUint32(b, p.MN)
	b = append(append(b, mkaAlgAgility[:]...), p.CKN...)
	out := mkaSet(p.Version, p.Priority, mkaBit(p.KeyServer, 3)|mkaBit(p.MACsecDesired, 2)|p.Capability&3, b)
	for _, l := range []struct {
		typ byte
		ids []mkaPeerID
	}{{mkaSetLive, p.Live}, {mkaSetPotent, p.Potent}} {
		if len(l.ids) == 0 {
			continue
		}
		b = nil
		for _, x := range l.ids {
			b = binary.BigEndian.AppendUint32(append(b, x.MI[:]...), x.MN)
		}
		out = append(out, mkaSet(l.typ, 0, 0, b)...)
	}
	if p.Use != nil {
		out = append(out, p.Use.marshal()...)
	}
	if p.Dist != nil {
		out = append(out, p.Dist.marshal()...)
	}
	if p.ICVIndicator {
		out = append(out, mkaSetICV, 0, 0, mkaICVLen)
	}
	if len(out)+mkaICVLen > mkaMaxBody {
		return nil, errors.New("MKPDU too long")
	}
	f := eapolFrame{Version: mkaEAPOLVersion, Type: eapolMKA, Body: append(out, make([]byte, mkaICVLen)...)}.marshal()
	icv, err := cmacAES(ick, dst[:], src[:], []byte{ethPPAE >> 8, ethPPAE & 0xff}, f[:len(f)-mkaICVLen])
	if err != nil {
		return nil, err
	}
	copy(f[len(f)-mkaICVLen:], icv[:])
	return f, nil
}

// mkaCheck verifies the integrity check value of a received EAPOL PDU.
func mkaCheck(ick, pdu []byte, dst, src [6]byte) bool {
	if len(pdu) < 4 {
		return false
	}
	n := 4 + int(binary.BigEndian.Uint16(pdu[2:]))
	if n > len(pdu) || n < 4+mkaICVLen {
		return false
	}
	icv, err := cmacAES(ick, dst[:], src[:], []byte{ethPPAE >> 8, ethPPAE & 0xff}, pdu[:n-mkaICVLen])
	return err == nil && subtle.ConstantTimeCompare(icv[:], pdu[n-mkaICVLen:n]) == 1
}

// parseMKPDU reads an EAPOL body. Nothing in the result is to be trusted before mkaCheck
// has passed with the key that belongs to its CKN.
func parseMKPDU(b []byte) (p *mkaPDU, err error) {
	defer recoverInput("mka", &err)
	if len(b) < 4+mkaBasicLen+mkaICVLen || len(b)%4 != 0 {
		return nil, errors.New("MKPDU: bad length")
	}
	b = b[:len(b)-mkaICVLen]
	set := func() (h [4]byte, body []byte, err error) {
		if len(b) < 4 {
			return h, nil, errors.New("MKPDU: truncated parameter set")
		}
		h = [4]byte(b)
		n := int(h[2]&0xf)<<8 | int(h[3])
		if h[0] == mkaSetICV && p != nil {
			n = 0 // the value itself is what was cut off
		}
		pad := (n + 3) &^ 3
		if 4+pad > len(b) {
			return h, nil, errors.New("MKPDU: a parameter set is longer than the PDU")
		}
		body, b = b[4:4+n], b[4+pad:]
		return h, body, nil
	}
	h, body, err := set()
	if err != nil {
		return nil, err
	}
	if len(body) <= mkaBasicLen || len(body) > mkaBasicLen+mkaMaxCKN {
		return nil, errors.New("MKPDU: a CKN has 1 to 32 octets")
	}
	if [4]byte(body[24:]) != mkaAlgAgility {
		return nil, errors.New("MKPDU: unknown algorithm agility")
	}
	if h[0] == 0 {
		return nil, errors.New("MKPDU: version 0")
	}
	p = &mkaPDU{Version: h[0], Priority: h[1], KeyServer: h[2]&0x80 != 0, MACsecDesired: h[2]&0x40 != 0, Capability: h[2] >> 4 & 3,
		SCI: macsecSCI(body), MI: mkaMI(body[8:]), MN: binary.BigEndian.Uint32(body[20:]), CKN: append([]byte(nil), body[28:]...)}
	for len(b) > 0 && !p.ICVIndicator {
		h, body, err := set()
		if err != nil {
			return nil, err
		}
		switch h[0] {
		case mkaSetLive, mkaSetPotent:
			if len(body)%16 != 0 || len(body)/16 > mkaMaxPeers {
				return nil, errors.New("MKPDU: bad peer list")
			}
			var l []mkaPeerID
			for ; len(body) > 0; body = body[16:] {
				l = append(l, mkaPeerID{mkaMI(body), binary.BigEndian.Uint32(body[12:])})
			}
			if h[0] == mkaSetLive {
				p.Live = l
			} else {
				p.Potent = l
			}
		case mkaSetSAKUse:
			u := &mkaSAKUse{PlainTX: h[2]&0x80 != 0, PlainRX: h[2]&0x40 != 0, DelayProtect: h[2]&0x10 != 0}
			switch len(body) {
			case 0:
				u.Empty = true
			case 40:
				u.LatestAN, u.LatestTX, u.LatestRX = h[1]>>6, h[1]&0x20 != 0, h[1]&0x10 != 0
				u.OldAN, u.OldTX, u.OldRX = h[1]>>2&3, h[1]&2 != 0, h[1]&1 != 0
				u.Latest = mkaKI{mkaMI(body), binary.BigEndian.Uint32(body[12:])}
				u.LatestLowPN = binary.BigEndian.Uint32(body[16:])
				u.Old = mkaKI{mkaMI(body[20:]), binary.BigEndian.Uint32(body[32:])}
				u.OldLowPN = binary.BigEndian.Uint32(body[36:])
			default:
				return nil, errors.New("MKPDU: bad SAK use")
			}
			p.Use = u
		case mkaSetDistSAK:
			d := &mkaDistSAK{AN: h[1] >> 6, ConfOffset: h[1] >> 4 & 3, Suite: macsecGCM128}
			switch len(body) {
			case 0:
				d.Plain = true
			case 28: // the default cipher suite
				d.KN, d.Wrapped = binary.BigEndian.Uint32(body), append([]byte(nil), body[4:]...)
			case 36, 52:
				d.KN, d.Suite, d.Wrapped = binary.BigEndian.Uint32(body), binary.BigEndian.Uint64(body[4:]), append([]byte(nil), body[12:]...)
				if d.Suite == macsecGCM128Old {
					d.Suite = macsecGCM128
				}
			default:
				return nil, errors.New("MKPDU: bad distributed SAK")
			}
			p.Dist = d
		case mkaSetICV:
			p.ICVIndicator = true
		}
		// others (announcements, XPN, distributed CAK) are skipped, as the standard wants
	}
	return p, nil
}
