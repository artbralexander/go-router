package main

import (
	"crypto/hmac"
	"crypto/md5"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"hash"
)

// IS-IS authentication (TLV 10): cleartext (RFC 1195, type 1), HMAC-MD5
// (RFC 5304, type 54) and HMAC-SHA (RFC 5310, type 3 with a key id).

const (
	tlvAuth      = 10
	authClear    = 1
	authHMACMD5  = 54
	authCryptoV3 = 3
)

func (a *ISISAuth) hash() func() hash.Hash {
	switch a.Type {
	case "md5":
		return md5.New
	case "hmac-sha-1":
		return sha1.New
	case "hmac-sha-256":
		return sha256.New
	case "hmac-sha-384":
		return sha512.New384
	case "hmac-sha-512":
		return sha512.New
	}
	return nil
}

// authTLVLen is the size of the whole TLV (header included) for a key.
func (a *ISISAuth) tlvLen() int {
	if a == nil {
		return 0
	}
	switch a.Type {
	case "clear":
		return 2 + 1 + len(a.Key)
	case "md5":
		return 2 + 1 + 16
	}
	return 2 + 3 + a.hash()().Size()
}

// appendAuth adds the authentication TLV with a zero digest; sealAuth fills it.
func appendAuth(b []byte, a *ISISAuth) []byte {
	if a == nil {
		return b
	}
	switch a.Type {
	case "clear":
		return appendTLV(b, tlvAuth, append([]byte{authClear}, a.Key...))
	case "md5":
		return appendTLV(b, tlvAuth, append([]byte{authHMACMD5}, make([]byte, 16)...))
	}
	v := []byte{authCryptoV3, byte(a.KeyID >> 8), byte(a.KeyID)}
	return appendTLV(b, tlvAuth, append(v, make([]byte, a.hash()().Size())...))
}

// digestSpan locates the digest bytes of the authentication TLV in a PDU
// (hdr is the fixed header length).
func digestSpan(pdu []byte, hdr int) (off, n int, typ byte, ok bool) {
	for p := hdr; p+2 <= len(pdu); {
		t, l := pdu[p], int(pdu[p+1])
		if p+2+l > len(pdu) {
			return 0, 0, 0, false
		}
		if t == tlvAuth && l >= 1 {
			switch pdu[p+2] {
			case authHMACMD5:
				return p + 3, l - 1, authHMACMD5, l == 17
			case authCryptoV3:
				return p + 5, l - 3, authCryptoV3, l >= 4
			case authClear:
				return p + 3, l - 1, authClear, true
			}
			return 0, 0, 0, false
		}
		p += 2 + l
	}
	return 0, 0, 0, false
}

// digest computes the HMAC of the PDU with the digest field and, for an LSP,
// the remaining lifetime and checksum zeroed.
func (a *ISISAuth) digest(pdu []byte, off, n int, lsp bool) []byte {
	b := append([]byte(nil), pdu...)
	clear(b[off : off+n])
	if lsp && len(b) >= 26 {
		binary.BigEndian.PutUint16(b[10:], 0)
		binary.BigEndian.PutUint16(b[24:], 0)
	}
	m := hmac.New(a.hash(), []byte(a.Key))
	m.Write(b)
	return m.Sum(nil)
}

// sealAuth fills in the digest of a PDU built with appendAuth. For an LSP it
// must run before the Fletcher checksum is computed.
func sealAuth(pdu []byte, hdr int, a *ISISAuth, lsp bool) {
	if a == nil || a.Type == "clear" {
		return
	}
	if off, n, _, ok := digestSpan(pdu, hdr); ok {
		copy(pdu[off:off+n], a.digest(pdu, off, n, lsp))
	}
}

// verifyAuth checks the authentication of a received PDU. Without a key
// configured everything is accepted; with one, a PDU lacking a matching TLV is
// rejected.
func verifyAuth(pdu []byte, hdr int, a *ISISAuth, lsp bool) bool {
	if a == nil {
		return true
	}
	off, n, typ, ok := digestSpan(pdu, hdr)
	if !ok {
		return false
	}
	switch a.Type {
	case "clear":
		return typ == authClear && string(pdu[off:off+n]) == a.Key
	case "md5":
		if typ != authHMACMD5 || n != 16 {
			return false
		}
	default:
		if typ != authCryptoV3 || n != a.hash()().Size() || int(binary.BigEndian.Uint16(pdu[off-2:])) != a.KeyID {
			return false
		}
	}
	return hmac.Equal(pdu[off:off+n], a.digest(pdu, off, n, lsp))
}
