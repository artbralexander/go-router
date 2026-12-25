package main

// IKEv2 cryptography: the algorithms offered, key derivation (RFC 7296 2.13-2.18),
// Diffie-Hellman groups, and the encryption and fragmentation (RFC 7383) of messages.
//
// Only the standard library, and only algorithms without known weaknesses: AES-GCM and
// AES-CBC with HMAC-SHA2, SHA2 PRFs, MODP groups of 2048 bits and more, NIST curves and
// X25519. DES, 3DES, MD5 and SHA-1 are not implemented, so no configuration can choose
// them. (NAT detection hashes addresses with SHA-1 because RFC 7296 2.23 fixes it; it
// protects nothing.)
//
// Timing: AES, GCM, SHA2 and the elliptic curves of the standard library run in
// constant time on the processors this router supports (amd64 with AES-NI, arm64 with
// the crypto extensions). The MODP groups use math/big, whose exponentiation does not.
// Every exponent here is random, used for one key agreement and thrown away, so an
// attacker gets one measurement per secret; prefer groups 19, 20, 21 and 31 anyway.

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hmac"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
	"hash"
	"io"
	"log/slog"
	"math/big"
	"net/netip"
	"sync"
)

const (
	encrAESCBC = 12
	encrAESGCM = 20 // 16-byte ICV

	prfSHA256 = 5
	prfSHA384 = 6
	prfSHA512 = 7

	integNone   = 0
	integSHA256 = 12 // HMAC-SHA2-256-128
	integSHA384 = 13
	integSHA512 = 14

	groupMODP2048 = 14
	groupMODP3072 = 15
	groupMODP4096 = 16
	groupP256     = 19
	groupP384     = 20
	groupP521     = 21
	groupX25519   = 31
)

// secretBytes is key material. It never prints and never marshals.
type secretBytes []byte

func (secretBytes) String() string               { return redacted }
func (secretBytes) GoString() string             { return redacted }
func (secretBytes) LogValue() slog.Value         { return slog.StringValue(redacted) }
func (secretBytes) MarshalText() ([]byte, error) { return []byte(redacted), nil }

// ikeEncr is an encryption algorithm with its key length in bits.
type ikeEncr struct {
	ID   uint16
	Bits int
}

func (e ikeEncr) aead() bool { return e.ID == encrAESGCM }

// keyLen is the key material it takes, the GCM salt included.
func (e ikeEncr) keyLen() int {
	if e.aead() {
		return e.Bits/8 + 4
	}
	return e.Bits / 8
}

func (e ikeEncr) String() string {
	if e.ID == 0 {
		return "none"
	}
	if e.aead() {
		return fmt.Sprintf("aes-gcm-%d", e.Bits)
	}
	return fmt.Sprintf("aes-cbc-%d", e.Bits)
}

func hashOf(id uint16) func() hash.Hash {
	switch id {
	case prfSHA256, integSHA256:
		return sha256.New
	case prfSHA384, integSHA384:
		return sha512.New384
	case prfSHA512, integSHA512:
		return sha512.New
	}
	return nil
}

// integKeyLen is the length of an integrity algorithm's key; its ICV is half of it.
func integKeyLen(id uint16) int {
	if h := hashOf(id); h != nil {
		return h().Size()
	}
	return 0
}

func ikePRF(id uint16, key []byte, data ...[]byte) []byte {
	m := hmac.New(hashOf(id), key)
	for _, d := range data {
		m.Write(d)
	}
	return m.Sum(nil)
}

// ikePRFPlus is prf+ of RFC 7296 2.13.
func ikePRFPlus(id uint16, key []byte, n int, seed ...[]byte) []byte {
	var out, t []byte
	for i := byte(1); len(out) < n; i++ {
		parts := append([][]byte{t}, seed...)
		t = ikePRF(id, key, append(parts, []byte{i})...)
		out = append(out, t...)
	}
	return out[:n]
}

// ikeSuite is what one SA uses: Integ is 0 with AES-GCM, Group 0 in a child SA without
// PFS. PRF is unused in child SAs.
type ikeSuite struct {
	Encr  ikeEncr
	Integ uint16
	PRF   uint16
	Group uint16
	ESN   bool

	KeyWrap uint16 // of a group's keys (gkm_msg.go)
}

var ikeSHAName = map[uint16]string{prfSHA256: "sha256", prfSHA384: "sha384", prfSHA512: "sha512",
	integSHA256: "sha256", integSHA384: "sha384", integSHA512: "sha512"}

func (s ikeSuite) String() string {
	out := s.Encr.String()
	if s.Integ != 0 {
		out += "/" + ikeSHAName[s.Integ]
	}
	if s.PRF != 0 {
		out += "/prf-" + ikeSHAName[s.PRF]
	}
	if s.Group != 0 {
		out += fmt.Sprintf("/group%d", s.Group)
	}
	if s.ESN {
		out += "/esn"
	}
	return out
}

// ikeKeys are the seven secrets of an IKE SA.
type ikeKeys struct{ D, Ai, Ar, Ei, Er, Pi, Pr secretBytes }

func (k *ikeKeys) wipe() {
	for _, b := range []secretBytes{k.D, k.Ai, k.Ar, k.Ei, k.Er, k.Pi, k.Pr} {
		clear(b)
	}
}

// deriveIKEKeys computes the keys from SKEYSEED, which the caller made with prf(Ni|Nr,
// g^ir) for a new SA or prf(SK_d, g^ir|Ni|Nr) for a rekeyed one.
func deriveIKEKeys(s ikeSuite, skeyseed, ni, nr []byte, spiI, spiR ikeSPI) ikeKeys {
	p, a, e := hashOf(s.PRF)().Size(), integKeyLen(s.Integ), s.Encr.keyLen()
	b := ikePRFPlus(s.PRF, skeyseed, 3*p+2*a+2*e, ni, nr, spiI[:], spiR[:])
	take := func(n int) secretBytes { x := b[:n:n]; b = b[n:]; return secretBytes(x) }
	return ikeKeys{D: take(p), Ai: take(a), Ar: take(a), Ei: take(e), Er: take(e), Pi: take(p), Pr: take(p)}
}

// espKeys are the keys of a pair of ESP SAs, one per direction.
type espKeys struct{ EncrI, IntegI, EncrR, IntegR secretBytes }

func (k *espKeys) wipe() {
	for _, b := range []secretBytes{k.EncrI, k.IntegI, k.EncrR, k.IntegR} {
		clear(b)
	}
}

// deriveChildKeys is KEYMAT of RFC 7296 2.17; shared is nil without PFS. I and R are the
// initiator and responder of the exchange that made the child SA.
func deriveChildKeys(prf uint16, skd []byte, s ikeSuite, shared, ni, nr []byte) espKeys {
	e, a := s.Encr.keyLen(), integKeyLen(s.Integ)
	b := ikePRFPlus(prf, skd, 2*(e+a), shared, ni, nr)
	take := func(n int) secretBytes { x := b[:n:n]; b = b[n:]; return secretBytes(x) }
	return espKeys{EncrI: take(e), IntegI: take(a), EncrR: take(e), IntegR: take(a)}
}

// ---------------------------------------------------------------- Diffie-Hellman

// ikeDH is one ephemeral key pair, for one key agreement.
type ikeDH struct {
	Group  uint16
	Public []byte
	ec     *ecdh.PrivateKey
	x      *big.Int
}

func ecdhCurve(group uint16) ecdh.Curve {
	switch group {
	case groupP256:
		return ecdh.P256()
	case groupP384:
		return ecdh.P384()
	case groupP521:
		return ecdh.P521()
	case groupX25519:
		return ecdh.X25519()
	}
	return nil
}

func newIKEDH(group uint16, rnd io.Reader) (*ikeDH, error) {
	d := &ikeDH{Group: group}
	if c := ecdhCurve(group); c != nil {
		k, err := c.GenerateKey(rnd)
		if err != nil {
			return nil, err
		}
		d.ec, d.Public = k, k.PublicKey().Bytes()
		if group != groupX25519 {
			d.Public = d.Public[1:] // RFC 5903: x and y without the point format octet
		}
		return d, nil
	}
	p := modpPrime(group)
	if p == nil {
		return nil, fmt.Errorf("Diffie-Hellman group %d is not supported", group)
	}
	// the strength of the largest group is below 160 bits: 512 random bits are more than
	// twice that (RFC 7296 2.12) and far cheaper than a full-size exponent
	b := make([]byte, 64)
	if _, err := io.ReadFull(rnd, b); err != nil {
		return nil, err
	}
	b[0] |= 0x80
	d.x = new(big.Int).SetBytes(b)
	clear(b)
	d.Public = new(big.Int).Exp(big.NewInt(2), d.x, p).FillBytes(make([]byte, p.BitLen()/8))
	return d, nil
}

var errBadKE = errors.New("invalid Diffie-Hellman public value")

// Shared computes the shared secret from the peer's public value, which it validates.
func (d *ikeDH) Shared(pub []byte) ([]byte, error) {
	if d.ec != nil {
		if d.Group != groupX25519 {
			pub = append([]byte{4}, pub...)
		}
		k, err := d.ec.Curve().NewPublicKey(pub) // checks the length and that the point is on the curve
		if err != nil {
			return nil, errBadKE
		}
		s, err := d.ec.ECDH(k) // refuses X25519 low-order points
		if err != nil {
			return nil, errBadKE
		}
		return s, nil
	}
	p := modpPrime(d.Group)
	size := p.BitLen() / 8
	y := new(big.Int).SetBytes(pub)
	// The groups are safe primes: 0, 1 and p-1 are the only values of small order.
	if len(pub) != size || y.Cmp(big.NewInt(1)) <= 0 || y.Cmp(new(big.Int).Sub(p, big.NewInt(1))) >= 0 {
		return nil, errBadKE
	}
	return new(big.Int).Exp(y, d.x, p).FillBytes(make([]byte, size)), nil
}

func (d *ikeDH) wipe() {
	if d != nil && d.x != nil {
		clear(d.x.Bits())
	}
	if d != nil {
		d.ec, d.x = nil, nil
	}
}

// ikeGroups are the groups a configuration can name, with the constant that defines the
// MODP primes of RFC 3526: p = 2^n - 2^(n-64) - 1 + 2^64 * ([2^(n-130) pi] + c).
var ikeGroups = map[uint16]struct {
	name string
	bits int
	c    int64
}{
	groupMODP2048: {"2048-bit MODP", 2048, 124476},
	groupMODP3072: {"3072-bit MODP", 3072, 1690314},
	groupMODP4096: {"4096-bit MODP", 4096, 240904},
	groupP256:     {name: "256-bit ECP (P-256)"},
	groupP384:     {name: "384-bit ECP (P-384)"},
	groupP521:     {name: "521-bit ECP (P-521)"},
	groupX25519:   {name: "Curve25519"},
}

var modpPrimes sync.Map // group -> *big.Int

// modpPrime computes a prime from its RFC 3526 definition; ike_crypto_test.go compares
// the result with the published digits and checks that it is a safe prime.
func modpPrime(group uint16) *big.Int {
	g, ok := ikeGroups[group]
	if !ok || g.bits == 0 {
		return nil
	}
	if p, ok := modpPrimes.Load(group); ok {
		return p.(*big.Int)
	}
	one := big.NewInt(1)
	pow := func(n int) *big.Int { return new(big.Int).Lsh(one, uint(n)) }
	// pi * 2^(bits+64) by Machin's formula: 16 atan(1/5) - 4 atan(1/239)
	scale := pow(g.bits + 64)
	atanInv := func(x int64) *big.Int {
		sum, sq := new(big.Int), big.NewInt(x*x)
		term := new(big.Int).Quo(scale, big.NewInt(x))
		for n := int64(1); term.Sign() != 0; n += 2 {
			t := new(big.Int).Quo(term, big.NewInt(n))
			if n%4 == 1 {
				sum.Add(sum, t)
			} else {
				sum.Sub(sum, t)
			}
			term.Quo(term, sq)
		}
		return sum
	}
	pi := new(big.Int).Mul(atanInv(5), big.NewInt(16))
	pi.Sub(pi, new(big.Int).Mul(atanInv(239), big.NewInt(4)))
	pi.Rsh(pi, 64+130) // now [2^(n-130) pi]
	p := pow(g.bits)
	p.Sub(p, pow(g.bits-64)).Sub(p, one)
	p.Add(p, pi.Add(pi, big.NewInt(g.c)).Lsh(pi, 64))
	modpPrimes.Store(group, p)
	return p
}

// ---------------------------------------------------------------- the SK payload

// skCipher protects one direction of an IKE SA.
type skCipher struct {
	suite ikeSuite
	aead  cipher.AEAD
	salt  []byte
	block cipher.Block
	integ []byte
	seq   uint64 // GCM IV: a counter, so it never repeats under a key
}

func newSKCipher(s ikeSuite, encr, integ []byte) (*skCipher, error) {
	key := encr[:s.Encr.Bits/8]
	b, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	c := &skCipher{suite: s, block: b, integ: integ}
	if s.Encr.aead() {
		c.salt = encr[len(key):]
		if c.aead, err = cipher.NewGCM(b); err != nil {
			return nil, err
		}
	}
	return c, nil
}

func (c *skCipher) overhead() (iv, icv int) {
	if c.aead != nil {
		return 8, 16
	}
	return aes.BlockSize, integKeyLen(c.suite.Integ) / 2
}

// sealedLen is the length of IV, ciphertext and ICV for n bytes of payloads.
func (c *skCipher) sealedLen(n int) int {
	iv, icv := c.overhead()
	n++ // pad length
	if c.aead == nil {
		n = (n + aes.BlockSize - 1) / aes.BlockSize * aes.BlockSize
	}
	return iv + n + icv
}

// maxPlain is the most payload bytes whose sealed form fits in n bytes.
func (c *skCipher) maxPlain(n int) int {
	iv, icv := c.overhead()
	n -= iv + icv
	if c.aead == nil {
		n = n / aes.BlockSize * aes.BlockSize
	}
	return n - 1
}

// seal appends IV, ciphertext and ICV to aad, which is the message up to them.
func (c *skCipher) seal(aad, plain []byte, rnd io.Reader) ([]byte, error) {
	total := c.sealedLen(len(plain))
	iv, icv := c.overhead()
	padded := make([]byte, total-iv-icv)
	copy(padded, plain)
	padded[len(padded)-1] = byte(len(padded) - len(plain) - 1)
	if c.aead != nil {
		c.seq++
		n := make([]byte, 0, 12)
		n = binary.BigEndian.AppendUint64(append(n, c.salt...), c.seq)
		return c.aead.Seal(append(aad[:len(aad):len(aad)], n[4:]...), n, padded, aad), nil
	}
	ivb := make([]byte, iv)
	if _, err := io.ReadFull(rnd, ivb); err != nil {
		return nil, err
	}
	cipher.NewCBCEncrypter(c.block, ivb).CryptBlocks(padded, padded)
	out := append(append(aad[:len(aad):len(aad)], ivb...), padded...)
	return append(out, c.mac(out)...), nil
}

func (c *skCipher) mac(b []byte) []byte {
	m := hmac.New(hashOf(c.suite.Integ), c.integ)
	m.Write(b)
	return m.Sum(nil)[:integKeyLen(c.suite.Integ)/2]
}

var errIKEAuthTag = errors.New("integrity check failed")

// open authenticates, then decrypts. Nothing of the message may be used before.
func (c *skCipher) open(aad, body []byte) ([]byte, error) {
	iv, icv := c.overhead()
	if len(body) < iv+icv+1 {
		return nil, ikeBad("encrypted payload")
	}
	var plain []byte
	if c.aead != nil {
		n := append(append(make([]byte, 0, 12), c.salt...), body[:iv]...)
		var err error
		if plain, err = c.aead.Open(nil, n, body[iv:], aad); err != nil {
			return nil, errIKEAuthTag
		}
	} else {
		data := body[:len(body)-icv]
		signed := append(append(make([]byte, 0, len(aad)+len(data)), aad...), data...)
		if subtle.ConstantTimeCompare(c.mac(signed), body[len(data):]) != 1 {
			return nil, errIKEAuthTag
		}
		if ct := data[iv:]; len(ct)%aes.BlockSize == 0 {
			plain = make([]byte, len(ct))
			cipher.NewCBCDecrypter(c.block, data[:iv]).CryptBlocks(plain, ct)
		} else {
			return nil, ikeBad("encrypted payload")
		}
	}
	pad := int(plain[len(plain)-1])
	if pad+1 > len(plain) {
		return nil, ikeBad("padding")
	}
	return plain[:len(plain)-1-pad], nil
}

// ikeMaxFragments bounds what a peer can make us hold for one message.
const ikeMaxFragments = 64

// sealIKE encrypts a message. If it is larger than max (0: no limit) it is split into
// SKF fragments of at most that size.
func sealIKE(c *skCipher, h ikeHeader, ps []ikePayload, max int, rnd io.Reader) ([][]byte, error) {
	inner, plain := encodeIKEPayloads(ps)
	one := func(typ, inner uint8, extra, plain []byte) ([]byte, error) {
		pl := 4 + len(extra) + c.sealedLen(len(plain))
		if ikeHeaderLen+pl > ikeMaxMsg {
			return nil, errors.New("IKE message too large")
		}
		h.Next = typ
		b := h.append(nil, ikeHeaderLen+pl)
		b = append(b, inner, 0)
		b = binary.BigEndian.AppendUint16(b, uint16(pl))
		return c.seal(append(b, extra...), plain, rnd)
	}
	if max == 0 || ikeHeaderLen+4+c.sealedLen(len(plain)) <= max {
		b, err := one(ikePSK, inner, nil, plain)
		return [][]byte{b}, err
	}
	size := c.maxPlain(max - ikeHeaderLen - 8)
	if size < 64 {
		return nil, errors.New("IKE fragment size too small")
	}
	total := (len(plain) + size - 1) / size
	if total > ikeMaxFragments {
		return nil, errors.New("IKE message too large")
	}
	var out [][]byte
	for i := range total {
		extra := binary.BigEndian.AppendUint16(nil, uint16(i+1))
		extra = binary.BigEndian.AppendUint16(extra, uint16(total))
		b, err := one(ikePSKF, inner, extra, plain[i*size:min((i+1)*size, len(plain))])
		if err != nil {
			return nil, err
		}
		out = append(out, b)
		inner = 0 // only the first fragment names the payload type
	}
	return out, nil
}

// ---------------------------------------------------------------- authentication

// ikeSignedOctets is what a peer's AUTH payload covers: its first message, the other
// side's nonce and prf(SK_p, its ID payload).
func ikeSignedOctets(prf uint16, firstMsg, otherNonce, skp []byte, id ikeID) []byte {
	b := append([]byte(nil), firstMsg...)
	b = append(b, otherNonce...)
	return append(b, ikePRF(prf, skp, id.body())...)
}

func ikePSKAuth(prf uint16, psk, signed []byte) []byte {
	k := ikePRF(prf, psk, []byte("Key Pad for IKEv2"))
	defer clear(k)
	return ikePRF(prf, k, signed)
}

// ikeNATHash is the content of the NAT detection notifies.
func ikeNATHash(spiI, spiR ikeSPI, a netip.AddrPort) []byte {
	h := sha1.New() // fixed by RFC 7296 2.23, not a security function
	h.Write(spiI[:])
	h.Write(spiR[:])
	h.Write(a.Addr().Unmap().AsSlice())
	_ = binary.Write(h, binary.BigEndian, a.Port())
	return h.Sum(nil)
}
