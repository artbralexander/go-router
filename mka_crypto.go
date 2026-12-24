package main

// The cryptography of MACsec Key Agreement (IEEE 802.1X-2020 clauses 6.2 and 9.3) on the
// standard library: AES-CMAC (RFC 4493), the key derivation function of NIST SP 800-108
// in counter mode, and AES Key Wrap (RFC 3394).

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
)

// cmacAES is AES-CMAC with a key of 16 or 32 bytes.
func cmacAES(key []byte, parts ...[]byte) ([16]byte, error) {
	var x [16]byte
	c, err := aes.NewCipher(key)
	if err != nil {
		return x, err
	}
	msg := bytes.Join(parts, nil)
	double := func(b [16]byte) (o [16]byte) {
		hi, lo := binary.BigEndian.Uint64(b[:]), binary.BigEndian.Uint64(b[8:])
		binary.BigEndian.PutUint64(o[:], hi<<1|lo>>63)
		binary.BigEndian.PutUint64(o[8:], lo<<1)
		if hi>>63 == 1 {
			o[15] ^= 0x87
		}
		return o
	}
	var k [16]byte
	c.Encrypt(k[:], k[:])
	k = double(k)
	for len(msg) > 16 {
		subtle.XORBytes(x[:], x[:], msg[:16])
		c.Encrypt(x[:], x[:])
		msg = msg[16:]
	}
	var last [16]byte
	if copy(last[:], msg); len(msg) < 16 {
		last[len(msg)] = 0x80
		k = double(k)
	}
	subtle.XORBytes(x[:], x[:], last[:])
	subtle.XORBytes(x[:], x[:], k[:])
	c.Encrypt(x[:], x[:])
	return x, nil
}

// mkaKDF derives n bytes (16 or 32) from a key.
func mkaKDF(key []byte, label string, context []byte, n int) ([]byte, error) {
	var out []byte
	for i := byte(1); len(out) < n; i++ {
		t, err := cmacAES(key, []byte{i}, []byte(label), []byte{0}, context, binary.BigEndian.AppendUint16(nil, uint16(n*8)))
		if err != nil {
			return nil, err
		}
		out = append(out, t[:]...)
	}
	return out[:n], nil
}

// mkaKeys derives the key encrypting key and the integrity check key of a CAK. Both have
// the CAK's length; the CKN enters with its first 16 octets.
func mkaKeys(cak, ckn []byte) (kek, ick []byte, err error) {
	if len(cak) != 16 && len(cak) != 32 {
		return nil, nil, fmt.Errorf("a CAK has 16 or 32 bytes, not %d", len(cak))
	}
	var id [16]byte
	copy(id[:], ckn)
	if kek, err = mkaKDF(cak, "IEEE8021 KEK", id[:], len(cak)); err != nil {
		return nil, nil, err
	}
	ick, err = mkaKDF(cak, "IEEE8021 ICK", id[:], len(cak))
	return kek, ick, err
}

// mkaEAPKeys derives the CAK and the CKN of a session that authenticated with EAP
// (IEEE 802.1X-2020 clause 6.2.2) from its master session key and session ID.
func mkaEAPKeys(msk, sessionID []byte, a, b [6]byte, n int) (cak, ckn []byte, err error) {
	if len(msk) < n || len(sessionID) == 0 {
		return nil, nil, errors.New("the EAP method gives no key for MACsec")
	}
	if bytes.Compare(a[:], b[:]) > 0 {
		a, b = b, a
	}
	macs := append(append([]byte(nil), a[:]...), b[:]...)
	if cak, err = mkaKDF(msk[:n], "IEEE8021 EAP CAK", macs, n); err != nil {
		return nil, nil, err
	}
	ckn, err = mkaKDF(msk[:n], "IEEE8021 EAP CKN", append(append([]byte(nil), sessionID...), macs...), 16)
	return cak, ckn, err
}

var keyWrapIV = [8]byte{0xa6, 0xa6, 0xa6, 0xa6, 0xa6, 0xa6, 0xa6, 0xa6}

// aesKeyWrap encrypts a key; the result is 8 bytes longer.
func aesKeyWrap(kek, key []byte) ([]byte, error) {
	c, err := aes.NewCipher(kek)
	if err != nil {
		return nil, err
	}
	if len(key) < 16 || len(key)%8 != 0 {
		return nil, errors.New("key wrap: the key's length is not a multiple of 8 bytes")
	}
	out := append(append([]byte(nil), keyWrapIV[:]...), key...)
	n := len(key) / 8
	keyWrapRounds(out, func(b *[16]byte, r []byte, t uint64) {
		copy(b[:], out[:8])
		copy(b[8:], r)
		c.Encrypt(b[:], b[:])
		binary.BigEndian.PutUint64(out, binary.BigEndian.Uint64(b[:])^t)
		copy(r, b[8:])
	}, n, false)
	return out, nil
}

// aesKeyUnwrap is the inverse; a wrong key or a changed text gives an error.
func aesKeyUnwrap(kek, b []byte) ([]byte, error) {
	c, err := aes.NewCipher(kek)
	if err != nil {
		return nil, err
	}
	if len(b) < 24 || len(b)%8 != 0 {
		return nil, errors.New("key wrap: bad length")
	}
	buf := append([]byte(nil), b...)
	n := len(b)/8 - 1
	keyWrapRounds(buf, func(x *[16]byte, r []byte, t uint64) {
		binary.BigEndian.PutUint64(x[:], binary.BigEndian.Uint64(buf)^t)
		copy(x[8:], r)
		cipher.Block(c).Decrypt(x[:], x[:])
		copy(buf, x[:8])
		copy(r, x[8:])
	}, n, true)
	if subtle.ConstantTimeCompare(buf[:8], keyWrapIV[:]) != 1 {
		return nil, errors.New("key wrap: the integrity check failed")
	}
	return buf[8:], nil
}

// keyWrapRounds visits the blocks in the order of RFC 3394, or backwards.
func keyWrapRounds(buf []byte, step func(b *[16]byte, r []byte, t uint64), n int, back bool) {
	var b [16]byte
	for k := 0; k < 6*n; k++ {
		i := k
		if back {
			i = 6*n - 1 - k
		}
		step(&b, buf[8+8*(i%n):16+8*(i%n)], uint64(i+1))
	}
}
