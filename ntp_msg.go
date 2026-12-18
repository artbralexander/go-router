package main

// NTP packet codec (RFC 5905), portable and unit-tested on every platform: the
// 48-byte header, timestamps, and the symmetric key MAC (key ID and digest) that
// ntpd, chrony and IOS use: digest = H(key || packet) with MD5, SHA-1 or SHA-256.

import (
	"crypto/hmac"
	"crypto/md5"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"hash"
	"math"
	"time"
)

const (
	ntpHeaderLen   = 48
	ntpModeClient  = 3
	ntpModeServer  = 4
	ntpEpochOffset = 2208988800 // seconds from 1900-01-01 to 1970-01-01
	ntpLeapUnsync  = 3
	ntpMaxStratum  = 16
)

// ntpTime is a 64-bit NTP timestamp: seconds since 1900 (in the current era) and a
// binary fraction.
type ntpTime uint64

// toNTP converts a time; times after 2036 wrap into era 1, which fromNTP undoes.
func toNTP(t time.Time) ntpTime {
	if t.IsZero() {
		return 0
	}
	ns := t.UnixNano()
	sec := uint64(ns/1e9) + ntpEpochOffset
	frac := uint64(ns%1e9) << 32 / 1e9
	return ntpTime(sec<<32 | frac)
}

// fromNTP converts a timestamp to the time nearest to ref (era ambiguity, RFC 5905 6).
func fromNTP(v ntpTime, ref time.Time) time.Time {
	if v == 0 {
		return time.Time{}
	}
	sec := int64(v >> 32)
	frac := int64(uint64(v) & 0xffffffff)
	ns := frac * 1e9 >> 32
	base := sec - ntpEpochOffset // era 0
	// pick the era that brings the time closest to the reference
	const era = int64(1) << 32
	refSec := ref.Unix()
	for base+era/2 < refSec {
		base += era
	}
	return time.Unix(base, ns)
}

// ntpShort is the 32-bit 16.16 format of root delay and dispersion.
func ntpShortSeconds(v uint32) float64 { return float64(v) / 65536 }

func secondsToShort(s float64) uint32 {
	if s < 0 {
		s = 0
	}
	if s > 65535 {
		s = 65535
	}
	return uint32(s * 65536)
}

// ntpPacket is the header of an NTP message.
type ntpPacket struct {
	Leap      uint8
	Version   uint8
	Mode      uint8
	Stratum   uint8
	Poll      int8
	Precision int8
	RootDelay uint32 // 16.16 seconds
	RootDisp  uint32
	RefID     uint32
	RefTime   ntpTime
	Origin    ntpTime
	Receive   ntpTime
	Transmit  ntpTime
	// KeyID and MAC are the optional authenticator.
	KeyID uint32
	MAC   []byte
}

func (p *ntpPacket) marshalHeader() []byte {
	b := make([]byte, ntpHeaderLen)
	b[0] = p.Leap<<6 | (p.Version&7)<<3 | p.Mode&7
	b[1] = p.Stratum
	b[2] = byte(p.Poll)
	b[3] = byte(p.Precision)
	binary.BigEndian.PutUint32(b[4:], p.RootDelay)
	binary.BigEndian.PutUint32(b[8:], p.RootDisp)
	binary.BigEndian.PutUint32(b[12:], p.RefID)
	binary.BigEndian.PutUint64(b[16:], uint64(p.RefTime))
	binary.BigEndian.PutUint64(b[24:], uint64(p.Origin))
	binary.BigEndian.PutUint64(b[32:], uint64(p.Receive))
	binary.BigEndian.PutUint64(b[40:], uint64(p.Transmit))
	return b
}

// marshal encodes the packet, signed with key when it is not nil.
func (p *ntpPacket) marshal(key *ntpKey) []byte {
	b := p.marshalHeader()
	if key == nil {
		return b
	}
	b = binary.BigEndian.AppendUint32(b, uint32(key.id))
	return append(b, key.digest(b[:ntpHeaderLen])...)
}

var errNTPShort = errors.New("ntp: packet too short")

func parseNTP(b []byte) (*ntpPacket, error) {
	if len(b) < ntpHeaderLen {
		return nil, errNTPShort
	}
	p := &ntpPacket{
		Leap: b[0] >> 6, Version: b[0] >> 3 & 7, Mode: b[0] & 7,
		Stratum: b[1], Poll: int8(b[2]), Precision: int8(b[3]),
		RootDelay: binary.BigEndian.Uint32(b[4:]), RootDisp: binary.BigEndian.Uint32(b[8:]),
		RefID:   binary.BigEndian.Uint32(b[12:]),
		RefTime: ntpTime(binary.BigEndian.Uint64(b[16:])), Origin: ntpTime(binary.BigEndian.Uint64(b[24:])),
		Receive: ntpTime(binary.BigEndian.Uint64(b[32:])), Transmit: ntpTime(binary.BigEndian.Uint64(b[40:])),
	}
	if p.Version < 1 || p.Version > 4 {
		return nil, fmt.Errorf("ntp: version %d", p.Version)
	}
	rest := b[ntpHeaderLen:]
	// a MAC is a key ID and a 16-byte (MD5) or 20-byte (SHA-1) digest; SHA-256 MACs
	// are truncated to 20 bytes by ntpd, but whole by others: accept 4+16..4+32
	switch {
	case len(rest) == 0:
	case len(rest) >= 20 && len(rest) <= 36:
		p.KeyID = binary.BigEndian.Uint32(rest)
		p.MAC = rest[4:]
	case len(rest) == 4: // crypto-NAK: a key ID of 0 and no digest
		p.KeyID = binary.BigEndian.Uint32(rest)
	default:
		return nil, fmt.Errorf("ntp: %d bytes after the header (extension fields are not supported)", len(rest))
	}
	return p, nil
}

// ntpKey is one "ntp authentication-key".
type ntpKey struct {
	id     int
	typ    string // md5, sha1, sha256
	secret []byte
}

func (k *ntpKey) hash() hash.Hash {
	switch k.typ {
	case "sha1":
		return sha1.New()
	case "sha256":
		return sha256.New()
	}
	return md5.New()
}

func (k *ntpKey) digest(header []byte) []byte {
	h := k.hash()
	h.Write(k.secret)
	h.Write(header)
	sum := h.Sum(nil)
	if len(sum) > 20 {
		sum = sum[:20] // as ntpd sends SHA-256 MACs
	}
	return sum
}

// verify checks a received packet's MAC against the key.
func (k *ntpKey) verify(raw []byte, p *ntpPacket) bool {
	if p.MAC == nil || int(p.KeyID) != k.id || len(raw) < ntpHeaderLen {
		return false
	}
	want := k.digest(raw[:ntpHeaderLen])
	got := p.MAC
	if len(got) > len(want) {
		got = got[:len(want)] // a whole SHA-256 digest: compare what we send
	}
	return len(got) == len(want) && hmac.Equal(got, want)
}

// refIDString shows a reference ID: four letters for stratum 0 and 1, an address
// otherwise (IPv6 servers send the first four bytes of a hash).
func refIDString(stratum uint8, id uint32) string {
	b := []byte{byte(id >> 24), byte(id >> 16), byte(id >> 8), byte(id)}
	if stratum <= 1 {
		n := 0
		for n < 4 && b[n] >= 0x20 && b[n] < 0x7f {
			n++
		}
		return "." + string(b[:n]) + "."
	}
	return fmt.Sprintf("%d.%d.%d.%d", b[0], b[1], b[2], b[3])
}

// ntpSample is the result of one exchange (RFC 5905 8): offset and round-trip delay.
type ntpSample struct {
	at     time.Time
	offset float64 // seconds, server minus local
	delay  float64
	disp   float64
}

// ntpExchange computes offset and delay from the four timestamps.
func ntpExchange(t1, t2, t3, t4 time.Time) (offset, delay float64) {
	d := func(a, b time.Time) float64 { return a.Sub(b).Seconds() }
	offset = (d(t2, t1) + d(t3, t4)) / 2
	delay = d(t4, t1) - d(t3, t2)
	if delay < 0 {
		delay = 0 // the server's clock resolution can make it slightly negative
	}
	return
}

// log2 of a duration in seconds, for the poll field.
func pollExp(d time.Duration) int8 {
	if d <= time.Second {
		return 0
	}
	return int8(math.Round(math.Log2(d.Seconds())))
}
