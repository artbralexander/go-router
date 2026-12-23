package main

import (
	"crypto/hmac"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"errors"
	"fmt"
	"hash"
	"net/netip"
	"sync/atomic"
	"time"
)

// OSPFv3 authentication trailer (RFC 7166): HMAC-SHA-1/256/384/512 over the
// packet, the trailer and the sender's IPv6 address.

const (
	ospf6OptAT     = 0x000400 // authentication trailer present (Hello and DD options)
	ospf6ATType    = 1        // HMAC cryptographic authentication
	ospf6ATHeadLen = 16
)

// OSPF6Auth configures the authentication trailer of an interface.
type OSPF6Auth struct {
	Algorithm string `json:"algorithm"` // hmac-sha-1, hmac-sha-256, hmac-sha-384, hmac-sha-512
	KeyID     int    `json:"key_id"`    // security association id, 1-65535
	Key       string `json:"key"`
	// KeyChain names a key chain to use instead ("authentication key-chain NAME").
	KeyChain string `json:"key_chain,omitempty"`
}

// sendKey is the key to sign with now, nil when the key chain has none; acceptKey is the
// one that key id (security association ID) of a received packet names.
func (a *OSPF6Auth) sendKey(now time.Time) *OSPF6Auth {
	if a.KeyChain == "" {
		return a
	}
	c, _ := lookupKeyChain(a.KeyChain)
	k, ok := c.sendKey(now)
	return ospf6ChainKey(k, ok)
}

func (a *OSPF6Auth) acceptKey(id int, now time.Time) *OSPF6Auth {
	if a.KeyChain == "" {
		return a
	}
	c, _ := lookupKeyChain(a.KeyChain)
	k, ok := c.acceptKey(id, now)
	return ospf6ChainKey(k, ok)
}

func ospf6ChainKey(k KeyChainKey, ok bool) *OSPF6Auth {
	a := &OSPF6Auth{Algorithm: k.Algorithm, KeyID: k.ID, Key: k.KeyString}
	if !ok || a.hashFunc() == nil || k.ID < 1 || k.ID > 65535 {
		return nil // OSPFv3 has no md5 (RFC 7166), and its key ids are 16 bits
	}
	return a
}

func (a *OSPF6Auth) validate(where string) error {
	if a == nil {
		return nil
	}
	if a.KeyChain != "" {
		if a.Key != "" || a.KeyID != 0 || a.Algorithm != "" {
			return fmt.Errorf("%s: authentication takes a key chain or a key, not both", where)
		}
		return nil
	}
	if a.hashFunc() == nil {
		return fmt.Errorf("%s: authentication algorithm must be hmac-sha-1, hmac-sha-256, hmac-sha-384 or hmac-sha-512", where)
	}
	if a.KeyID < 1 || a.KeyID > 65535 {
		return fmt.Errorf("%s: authentication key id must be 1-65535", where)
	}
	if a.Key == "" || len(a.Key) > 255 {
		return fmt.Errorf("%s: authentication key must be 1-255 characters", where)
	}
	return nil
}

func (a *OSPF6Auth) hashFunc() func() hash.Hash {
	switch a.Algorithm {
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

func (a *OSPF6Auth) digestLen() int { return a.hashFunc()().Size() }

// trailerLen is the size of the trailer this key produces.
func (a *OSPF6Auth) trailerLen() int {
	if a == nil {
		return 0
	}
	if a.KeyChain != "" {
		return ospf6ATHeadLen + sha512.Size // whichever key is in use
	}
	return ospf6ATHeadLen + a.digestLen()
}

var ospf6CryptoSeq atomic.Uint64

func nextCryptoSeq6() uint64 {
	for {
		cur := ospf6CryptoSeq.Load()
		next := max(cur+1, uint64(time.Now().Unix())<<16)
		if ospf6CryptoSeq.CompareAndSwap(cur, next) {
			return next
		}
	}
}

// apad is the digest placeholder: the source address then 0x878FE1F3 repeated.
func apad(src netip.Addr, n int) []byte {
	b := make([]byte, 0, n)
	s := src.As16()
	b = append(b, s[:]...)
	for len(b) < n {
		b = append(b, 0x87, 0x8f, 0xe1, 0xf3)
	}
	return b[:n]
}

// ospf6CryptoProtoID is appended to the key (RFC 7166 section 4.5).
const ospf6CryptoProtoID = 1

// hmacKey derives Ko: the key plus the 2-byte cryptographic protocol ID, hashed when
// longer than the digest, then zero-padded to the hash block size.
func (a *OSPF6Auth) hmacKey() []byte {
	h := a.hashFunc()
	ks := append([]byte(a.Key), byte(ospf6CryptoProtoID>>8), byte(ospf6CryptoProtoID))
	if len(ks) > h().Size() {
		m := h()
		m.Write(ks)
		ks = m.Sum(nil)
	}
	ko := make([]byte, h().BlockSize())
	copy(ko, ks)
	return ko
}

// digest is HMAC(Ko, packet || trailer header || Apad), computed with the
// derived key directly rather than by hmac.New, which would re-hash keys longer
// than the block size differently.
func (a *OSPF6Auth) digest(pkt, trailerHead []byte, src netip.Addr) []byte {
	h := a.hashFunc()
	ko := a.hmacKey()
	ipad, opad := make([]byte, len(ko)), make([]byte, len(ko))
	for i, c := range ko {
		ipad[i], opad[i] = c^0x36, c^0x5c
	}
	in := h()
	in.Write(ipad)
	in.Write(pkt)
	in.Write(trailerHead)
	in.Write(apad(src, a.digestLen()))
	out := h()
	out.Write(opad)
	out.Write(in.Sum(nil))
	return out.Sum(nil)
}

// sealOSPF6 appends the authentication trailer to a built OSPFv3 packet. It returns nil
// when the key chain has no key valid for sending: the packet is not sent.
func sealOSPF6(pkt []byte, src netip.Addr, a *OSPF6Auth, seq uint64) []byte {
	if a == nil {
		return pkt
	}
	if a = a.sendKey(time.Now()); a == nil {
		return nil
	}
	head := make([]byte, ospf6ATHeadLen)
	binary.BigEndian.PutUint16(head[0:], ospf6ATType)
	binary.BigEndian.PutUint16(head[2:], uint16(a.trailerLen()))
	binary.BigEndian.PutUint16(head[6:], uint16(a.KeyID))
	binary.BigEndian.PutUint64(head[8:], seq)
	out := append(append([]byte(nil), pkt...), head...)
	return append(out, a.digest(pkt, head, src)...)
}

var errOSPF6Auth = errors.New("ospfv3 authentication failed")

// openOSPF6 verifies the trailer behind the OSPFv3 packet in data and returns the
// packet without it. last holds the highest sequence number seen per router.
func openOSPF6(data []byte, src netip.Addr, a *OSPF6Auth, last map[uint32]uint64) (_ []byte, err error) {
	defer recoverInput("ospfv3 authentication", &err)
	if len(data) < 16 {
		return nil, errOSPF6Auth
	}
	plen := int(binary.BigEndian.Uint16(data[2:4]))
	if plen < 16 || plen > len(data) {
		return nil, errOSPF6Auth
	}
	if a == nil {
		return data[:plen], nil
	}
	tr := data[plen:]
	if len(tr) < ospf6ATHeadLen {
		return nil, errOSPF6Auth
	}
	if a = a.acceptKey(int(binary.BigEndian.Uint16(tr[6:8])), time.Now()); a == nil {
		return nil, errOSPF6Auth
	}
	tl := a.trailerLen()
	if len(tr) < tl || binary.BigEndian.Uint16(tr[0:2]) != ospf6ATType || int(binary.BigEndian.Uint16(tr[2:4])) != tl ||
		int(binary.BigEndian.Uint16(tr[6:8])) != a.KeyID {
		return nil, errOSPF6Auth
	}
	pkt := data[:plen]
	if !hmac.Equal(tr[ospf6ATHeadLen:tl], a.digest(pkt, tr[:ospf6ATHeadLen], src)) {
		return nil, errOSPF6Auth
	}
	rid := binary.BigEndian.Uint32(pkt[4:8])
	seq := binary.BigEndian.Uint64(tr[8:16])
	if last != nil {
		if prev, ok := last[rid]; ok && seq <= prev {
			return nil, errOSPF6Auth // replay
		}
		last[rid] = seq
	}
	return pkt, nil
}
