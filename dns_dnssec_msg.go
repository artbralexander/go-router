package main

// DNSSEC record codecs and cryptography for the validator (dns_dnssec.go):
// DNSKEY, DS, RRSIG, NSEC and NSEC3 rdata (RFC 4034, RFC 5155), key tags,
// DS digests, canonical form and ordering (RFC 4034 section 6, RFC 6840 5.1),
// the signed data of an RRSIG, signature verification with the standard
// library (RSA/SHA-256 and SHA-512, ECDSA P-256 and P-384, Ed25519) and the
// NSEC3 hash. No build tags: everything here is unit-tested on every platform.

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base32"
	"encoding/binary"
	"errors"
	"math/big"
	"sort"
	"strings"
)

const (
	dnsTypeDNSKEY    = 48
	dnsTypeNSEC3PARM = 51

	dnskeyFlagZone   = 0x0100
	dnskeyFlagRevoke = 0x0080
	dnskeyFlagSEP    = 0x0001

	nsec3FlagOptOut = 1
)

// DNSSEC algorithm numbers (RFC 8624).
const (
	algRSASHA256       = 8
	algRSASHA512       = 10
	algECDSAP256SHA256 = 13
	algECDSAP384SHA384 = 14
	algED25519         = 15
)

// dnssecAlgSupported reports the algorithms the validator verifies. RSA/SHA-1
// (5, 7) is deliberately left out (RFC 9905 deprecates SHA-1 signatures); zones
// signed only with an unsupported algorithm are treated as insecure (RFC 4035
// 5.2, RFC 6840 5.2).
func dnssecAlgSupported(alg uint8) bool {
	switch alg {
	case algRSASHA256, algRSASHA512, algECDSAP256SHA256, algECDSAP384SHA384, algED25519:
		return true
	}
	return false
}

// dsDigestSupported: SHA-1 (1), SHA-256 (2), SHA-384 (4). SHA-1 is used only
// when a DS set has nothing better (RFC 4509 section 3).
func dsDigestSupported(t uint8) bool { return t == 1 || t == 2 || t == 4 }

var dnssecAlgNames = map[uint8]string{5: "RSASHA1", 7: "RSASHA1-NSEC3-SHA1", 8: "RSASHA256", 10: "RSASHA512",
	13: "ECDSAP256SHA256", 14: "ECDSAP384SHA384", 15: "ED25519", 16: "ED448"}

func dnssecAlgName(a uint8) string {
	if s, ok := dnssecAlgNames[a]; ok {
		return s
	}
	return "ALG" + itoaU(uint64(a))
}

func itoaU(v uint64) string {
	var b [20]byte
	i := len(b)
	for {
		i--
		b[i] = byte('0' + v%10)
		v /= 10
		if v == 0 {
			return string(b[i:])
		}
	}
}

// ---------------------------------------------------------------- records

type dnskeyRec struct {
	Flags uint16
	Proto uint8
	Alg   uint8
	Key   []byte
	Tag   uint16
	Data  []byte // the whole rdata
}

func (k dnskeyRec) zoneKey() bool {
	return k.Flags&dnskeyFlagZone != 0 && k.Flags&dnskeyFlagRevoke == 0 && k.Proto == 3
}

func parseDNSKEY(d []byte) (k dnskeyRec, err error) {
	defer recoverInput("dnskey", &err)
	if len(d) < 5 {
		return k, errors.New("short DNSKEY")
	}
	k = dnskeyRec{Flags: binary.BigEndian.Uint16(d), Proto: d[2], Alg: d[3], Key: d[4:], Data: d, Tag: keyTag(d)}
	return k, nil
}

// keyTag is RFC 4034 appendix B (algorithm 1 is not supported and not special-cased).
func keyTag(rdata []byte) uint16 {
	var ac uint32
	for i, b := range rdata {
		if i&1 == 0 {
			ac += uint32(b) << 8
		} else {
			ac += uint32(b)
		}
	}
	ac += ac >> 16 & 0xffff
	return uint16(ac)
}

type dsRec struct {
	Tag        uint16
	Alg        uint8
	DigestType uint8
	Digest     []byte
}

func parseDS(d []byte) (r dsRec, err error) {
	defer recoverInput("ds", &err)
	if len(d) < 5 {
		return r, errors.New("short DS")
	}
	return dsRec{Tag: binary.BigEndian.Uint16(d), Alg: d[2], DigestType: d[3], Digest: d[4:]}, nil
}

// dsDigest computes the digest of a DNSKEY (RFC 4034 5.1.4, RFC 6605 for SHA-384).
func dsDigest(owner []byte, key []byte, dt uint8) ([]byte, bool) {
	data := append(lowerWire(owner), key...)
	switch dt {
	case 1:
		h := sha1.Sum(data)
		return h[:], true
	case 2:
		h := sha256.Sum256(data)
		return h[:], true
	case 4:
		h := sha512.Sum384(data)
		return h[:], true
	}
	return nil, false
}

type rrsigRec struct {
	Covered uint16
	Alg     uint8
	Labels  uint8
	OrigTTL uint32
	Exp     uint32
	Inc     uint32
	Tag     uint16
	Signer  []byte // wire form
	Sig     []byte
	head    []byte // rdata up to the signature, signer name in lower case
}

func parseRRSIG(d []byte) (r rrsigRec, err error) {
	defer recoverInput("rrsig", &err)
	if len(d) < 19 {
		return r, errors.New("short RRSIG")
	}
	signer, end, err := readWireName(d, 18)
	if err != nil {
		return r, err
	}
	if end != 18+len(signer) { // the signer name is never compressed (RFC 4034 3.1.7)
		return r, errors.New("compressed signer name")
	}
	r = rrsigRec{Covered: binary.BigEndian.Uint16(d), Alg: d[2], Labels: d[3], OrigTTL: binary.BigEndian.Uint32(d[4:]),
		Exp: binary.BigEndian.Uint32(d[8:]), Inc: binary.BigEndian.Uint32(d[12:]), Tag: binary.BigEndian.Uint16(d[16:]),
		Signer: signer, Sig: d[end:]}
	r.head = append(append([]byte(nil), d[:18]...), lowerWire(signer)...)
	if len(r.Sig) == 0 {
		return r, errors.New("empty signature")
	}
	return r, nil
}

type nsecRec struct {
	Next  []byte
	Types []byte // type bitmap
}

func parseNSEC(d []byte) (r nsecRec, err error) {
	defer recoverInput("nsec", &err)
	next, end, err := readWireName(d, 0)
	if err != nil {
		return r, err
	}
	if end != len(next) {
		return r, errors.New("compressed next name")
	}
	if err := checkTypeBitmap(d[end:]); err != nil {
		return r, err
	}
	return nsecRec{Next: next, Types: d[end:]}, nil
}

type nsec3Rec struct {
	Hash  uint8
	Flags uint8
	Iter  uint16
	Salt  []byte
	Next  []byte // raw hash
	Types []byte
}

func parseNSEC3(d []byte) (r nsec3Rec, err error) {
	defer recoverInput("nsec3", &err)
	if len(d) < 5 {
		return r, errors.New("short NSEC3")
	}
	r = nsec3Rec{Hash: d[0], Flags: d[1], Iter: binary.BigEndian.Uint16(d[2:])}
	sl := int(d[4])
	p := 5
	if p+sl+1 > len(d) {
		return r, errors.New("short NSEC3 salt")
	}
	r.Salt = d[p : p+sl]
	p += sl
	hl := int(d[p])
	p++
	if hl == 0 || p+hl > len(d) {
		return r, errors.New("bad NSEC3 hash length")
	}
	r.Next = d[p : p+hl]
	p += hl
	if err := checkTypeBitmap(d[p:]); err != nil {
		return r, err
	}
	r.Types = d[p:]
	return r, nil
}

// checkTypeBitmap validates the windows of a type bitmap (RFC 4034 4.1.2).
func checkTypeBitmap(b []byte) error {
	last := -1
	for i := 0; i < len(b); {
		if i+2 > len(b) {
			return errors.New("short type bitmap")
		}
		w, l := int(b[i]), int(b[i+1])
		if w <= last || l == 0 || l > 32 || i+2+l > len(b) {
			return errors.New("bad type bitmap")
		}
		last = w
		i += 2 + l
	}
	return nil
}

func typeBitmapHas(b []byte, t uint16) bool {
	w, bit := int(t>>8), int(t&0xff)
	for i := 0; i+2 <= len(b); {
		win, l := int(b[i]), int(b[i+1])
		if i+2+l > len(b) {
			return false
		}
		if win == w {
			return bit/8 < l && b[i+2+bit/8]&(0x80>>(bit%8)) != 0
		}
		i += 2 + l
	}
	return false
}

// typeBitmap builds a bitmap from types (used to sign test zones and by tests).
func typeBitmap(types ...uint16) []byte {
	sort.Slice(types, func(i, j int) bool { return types[i] < types[j] })
	var out []byte
	for i := 0; i < len(types); {
		w := types[i] >> 8
		var bits [32]byte
		n := 0
		for ; i < len(types) && types[i]>>8 == w; i++ {
			b := types[i] & 0xff
			bits[b/8] |= 0x80 >> (b % 8)
			n = int(b/8) + 1
		}
		out = append(out, byte(w), byte(n))
		out = append(out, bits[:n]...)
	}
	return out
}

func typeBitmapString(b []byte) string {
	var s []string
	for i := 0; i+2 <= len(b); {
		w, l := int(b[i]), int(b[i+1])
		if i+2+l > len(b) {
			break
		}
		for j := 0; j < l*8; j++ {
			if b[i+2+j/8]&(0x80>>(j%8)) != 0 {
				s = append(s, dnsTypeString(uint16(w<<8|j)))
			}
		}
		i += 2 + l
	}
	return strings.Join(s, " ")
}

// ---------------------------------------------------------------- names

// lowerWire returns a wire name with ASCII letters in lower case.
func lowerWire(w []byte) []byte {
	out := make([]byte, len(w))
	for i := 0; i < len(w); {
		l := int(w[i])
		out[i] = w[i]
		for j := i + 1; j <= i+l && j < len(w); j++ {
			c := w[j]
			if 'A' <= c && c <= 'Z' {
				c += 'a' - 'A'
			}
			out[j] = c
		}
		if l == 0 {
			break
		}
		i += 1 + l
	}
	return out
}

// wireLabels splits a wire name into its labels (without the root).
func wireLabels(w []byte) [][]byte {
	var out [][]byte
	for i := 0; i < len(w) && w[i] != 0; i += 1 + int(w[i]) {
		if i+1+int(w[i]) > len(w) {
			break
		}
		out = append(out, w[i+1:i+1+int(w[i])])
	}
	return out
}

func nlabels(w []byte) int { return len(wireLabels(w)) }

// labelCount is the RRSIG labels value of a name: labels without the root and
// without a leading "*" (RFC 4034 3.1.3).
func labelCount(w []byte) int {
	ls := wireLabels(w)
	if len(ls) > 0 && string(ls[0]) == "*" {
		return len(ls) - 1
	}
	return len(ls)
}

// wireSuffix is the name made of the rightmost n labels.
func wireSuffix(w []byte, n int) []byte {
	ls := wireLabels(w)
	if n > len(ls) {
		n = len(ls)
	}
	var out []byte
	for _, l := range ls[len(ls)-n:] {
		out = append(out, byte(len(l)))
		out = append(out, l...)
	}
	return append(out, 0)
}

func wirePrepend(label string, w []byte) []byte {
	return append(append([]byte{byte(len(label))}, label...), w...)
}

// canonCompare orders names canonically (RFC 4034 6.1): by labels from the
// right, each compared as lower-case octets.
func canonCompare(a, b []byte) int {
	la, lb := wireLabels(lowerWire(a)), wireLabels(lowerWire(b))
	for i := 1; i <= len(la) && i <= len(lb); i++ {
		if c := bytes.Compare(la[len(la)-i], lb[len(lb)-i]); c != 0 {
			return c
		}
	}
	return len(la) - len(lb)
}

func nameEqual(a, b []byte) bool { return bytes.Equal(lowerWire(a), lowerWire(b)) }

// isSubdomain reports whether a is b or below it.
func isSubdomain(a, b []byte) bool { return nameUnder(nameKey(a), nameKey(b)) }

// commonAncestor is the longest name that both a and b are under.
func commonAncestor(a, b []byte) []byte {
	la, lb := wireLabels(lowerWire(a)), wireLabels(lowerWire(b))
	n := 0
	for n < len(la) && n < len(lb) && bytes.Equal(la[len(la)-1-n], lb[len(lb)-1-n]) {
		n++
	}
	return wireSuffix(a, n)
}

// ---------------------------------------------------------------- canonical form

// canonicalRdata lowers the case of the names in the rdata of the types listed
// in RFC 4034 6.2 (as amended by RFC 6840 5.1, which takes NSEC out). The names
// were expanded when the message was parsed (dnsRdataLayout).
func canonicalRdata(rr dnsRR) []byte {
	layout, ok := dnsRdataLayout[rr.Type]
	if !ok {
		return rr.Data
	}
	d := rr.Data
	out := make([]byte, 0, len(d))
	p := 0
	for _, f := range layout {
		switch {
		case f == 'n':
			nm, end, err := readWireName(d, p)
			if err != nil || end != p+len(nm) {
				return rr.Data
			}
			out = append(out, lowerWire(nm)...)
			p = end
		case f == 's':
			if p >= len(d) || p+1+int(d[p]) > len(d) {
				return rr.Data
			}
			out = append(out, d[p:p+1+int(d[p])]...)
			p += 1 + int(d[p])
		default:
			k := int(f - '0')
			if p+k > len(d) {
				return rr.Data
			}
			out = append(out, d[p:p+k]...)
			p += k
		}
	}
	return append(out, d[p:]...)
}

// signedData is what an RRSIG signs (RFC 4034 3.1.8.1): its rdata without the
// signature, then the RRset in canonical form and order, with the original TTL
// and, for a wildcard expansion, the owner "*.<the rightmost labels>".
func signedData(sig rrsigRec, rrs []dnsRR) []byte {
	if len(rrs) == 0 {
		return nil
	}
	owner := lowerWire(rrs[0].Name)
	if n := labelCount(owner); int(sig.Labels) < n {
		owner = wirePrepend("*", wireSuffix(owner, int(sig.Labels)))
	}
	rdatas := make([][]byte, 0, len(rrs))
	for _, rr := range rrs {
		rdatas = append(rdatas, canonicalRdata(rr))
	}
	sort.Slice(rdatas, func(i, j int) bool { return bytes.Compare(rdatas[i], rdatas[j]) < 0 })
	out := append([]byte(nil), sig.head...)
	var prev []byte
	for i, rd := range rdatas {
		if i > 0 && bytes.Equal(rd, prev) {
			continue // duplicates are removed (RFC 4034 6.3)
		}
		prev = rd
		out = append(out, owner...)
		out = binary.BigEndian.AppendUint16(out, rrs[0].Type)
		out = binary.BigEndian.AppendUint16(out, rrs[0].Class)
		out = binary.BigEndian.AppendUint32(out, sig.OrigTTL)
		out = binary.BigEndian.AppendUint16(out, uint16(len(rd)))
		out = append(out, rd...)
	}
	return out
}

// ---------------------------------------------------------------- crypto

var errDNSSECUnsupported = errors.New("unsupported algorithm or key")

// dnssecPublicKey decodes a DNSKEY's public key for its algorithm.
func dnssecPublicKey(k dnskeyRec) (crypto.PublicKey, error) {
	switch k.Alg {
	case algRSASHA256, algRSASHA512:
		b := k.Key
		if len(b) < 3 {
			return nil, errors.New("short RSA key")
		}
		el := int(b[0])
		b = b[1:]
		if el == 0 {
			el = int(binary.BigEndian.Uint16(b))
			b = b[2:]
		}
		if el == 0 || el > 4 || len(b) <= el { // exponents above 2^31 are not used in practice
			return nil, errDNSSECUnsupported
		}
		e := 0
		for _, c := range b[:el] {
			e = e<<8 | int(c)
		}
		n := new(big.Int).SetBytes(b[el:])
		if n.BitLen() < 1024 || n.BitLen() > 4096 || e < 3 || e&1 == 0 {
			return nil, errDNSSECUnsupported // the standard library refuses keys under 1024 bits
		}
		return &rsa.PublicKey{N: n, E: e}, nil
	case algECDSAP256SHA256, algECDSAP384SHA384:
		curve, size := elliptic.P256(), 32
		if k.Alg == algECDSAP384SHA384 {
			curve, size = elliptic.P384(), 48
		}
		if len(k.Key) != 2*size {
			return nil, errors.New("bad ECDSA key length")
		}
		x, y := new(big.Int).SetBytes(k.Key[:size]), new(big.Int).SetBytes(k.Key[size:])
		if !curve.IsOnCurve(x, y) {
			return nil, errors.New("ECDSA key not on the curve")
		}
		return &ecdsa.PublicKey{Curve: curve, X: x, Y: y}, nil
	case algED25519:
		if len(k.Key) != ed25519.PublicKeySize {
			return nil, errors.New("bad Ed25519 key length")
		}
		return ed25519.PublicKey(k.Key), nil
	}
	return nil, errDNSSECUnsupported
}

// verifyRRSIG checks a signature over data with a key. It does not look at the
// validity window.
func verifyRRSIG(k dnskeyRec, sig rrsigRec, data []byte) error {
	if k.Alg != sig.Alg {
		return errors.New("algorithm mismatch")
	}
	pub, err := dnssecPublicKey(k)
	if err != nil {
		return err
	}
	switch p := pub.(type) {
	case *rsa.PublicKey:
		var h []byte
		ch := crypto.SHA256
		if sig.Alg == algRSASHA512 {
			s := sha512.Sum512(data)
			h, ch = s[:], crypto.SHA512
		} else {
			s := sha256.Sum256(data)
			h = s[:]
		}
		return rsa.VerifyPKCS1v15(p, ch, h, sig.Sig)
	case *ecdsa.PublicKey:
		size := len(k.Key) / 2
		if len(sig.Sig) != 2*size {
			return errors.New("bad ECDSA signature length")
		}
		var h []byte
		if size == 32 {
			s := sha256.Sum256(data)
			h = s[:]
		} else {
			s := sha512.Sum384(data)
			h = s[:]
		}
		r, s := new(big.Int).SetBytes(sig.Sig[:size]), new(big.Int).SetBytes(sig.Sig[size:])
		if !ecdsa.Verify(p, h, r, s) {
			return errors.New("signature does not verify")
		}
		return nil
	case ed25519.PublicKey:
		if !ed25519.Verify(p, data, sig.Sig) {
			return errors.New("signature does not verify")
		}
		return nil
	}
	return errDNSSECUnsupported
}

// ---------------------------------------------------------------- NSEC3

var base32Hex = base32.HexEncoding.WithPadding(base32.NoPadding)

// nsec3Hash is the iterated SHA-1 hash of a name (RFC 5155 section 5).
func nsec3Hash(name, salt []byte, iter uint16) []byte {
	h := sha1.New()
	h.Write(lowerWire(name))
	h.Write(salt)
	sum := h.Sum(nil)
	for i := 0; i < int(iter); i++ {
		h.Reset()
		h.Write(sum)
		h.Write(salt)
		sum = h.Sum(sum[:0])
	}
	return sum
}

// nsec3OwnerHash decodes the first label of an NSEC3 owner name.
func nsec3OwnerHash(owner []byte) ([]byte, bool) {
	ls := wireLabels(owner)
	if len(ls) == 0 {
		return nil, false
	}
	h, err := base32Hex.DecodeString(strings.ToUpper(string(ls[0])))
	return h, err == nil && len(h) > 0
}

func nsec3Label(h []byte) string { return strings.ToLower(base32Hex.EncodeToString(h)) }

// ---------------------------------------------------------------- serial time

// serialLE reports a <= b in RFC 1982 serial arithmetic (RRSIG times, RFC 4034 3.1.5).
func serialLE(a, b uint32) bool { return int32(b-a) >= 0 }
