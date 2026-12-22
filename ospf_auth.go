package main

import (
	"crypto/md5"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
	"sync/atomic"
	"time"
)

// OSPFAuth is the authentication of one OSPFv2 interface (RFC 2328 appendix D).
type OSPFAuth struct {
	Type  string `json:"type"`             // simple | md5 | key-chain | null (none, whatever the area says)
	Key   string `json:"key"`              // up to 8 bytes (simple) or 16 bytes (md5)
	KeyID int    `json:"key_id,omitempty"` // md5 key identifier, 0-255
	// KeyChain names the "key chain" of type key-chain (RFC 5709, ospf_keychain.go).
	KeyChain string `json:"key_chain,omitempty"`
	// MoreKeys are further MD5 keys, oldest first. The last one signs, every one is
	// accepted (ospf_ifopts.go).
	MoreKeys []OSPFMD5Key `json:"more_keys,omitempty"`

	digest bool // Key came from message-digest-key (while parsing IOS text)
}

func (a *OSPFAuth) validate(where string) error {
	if a == nil {
		return nil
	}
	switch a.Type {
	case "simple":
		if a.Key == "" || len(a.Key) > 8 {
			return fmt.Errorf("%s: a simple password is 1-8 characters", where)
		}
	case "md5":
		if a.Key == "" || len(a.Key) > 16 {
			return fmt.Errorf("%s: an md5 key is 1-16 characters", where)
		}
		if a.KeyID < 0 || a.KeyID > 255 {
			return fmt.Errorf("%s: md5 key id must be 0-255", where)
		}
		ids := map[int]bool{a.KeyID: true}
		for _, k := range a.MoreKeys {
			if k.Key == "" || len(k.Key) > 16 || k.KeyID < 0 || k.KeyID > 255 || ids[k.KeyID] {
				return fmt.Errorf("%s: md5 key %d: keys have 1-16 characters and distinct ids 0-255", where, k.KeyID)
			}
			ids[k.KeyID] = true
		}
	case "null":
		if a.Key != "" {
			return fmt.Errorf("%s: null authentication has no key", where)
		}
	case "key-chain": // ospf_keychain.go
		if a.KeyChain == "" || a.Key != "" {
			return fmt.Errorf("%s: key-chain authentication names a key chain and no key", where)
		}
	default:
		return fmt.Errorf("%s: authentication type must be simple, md5 or key-chain", where)
	}
	return nil
}

func (a *OSPFAuth) auType() uint16 {
	switch {
	case a == nil:
		return 0
	case a.Type == "simple":
		return 1
	case a.Type == "md5", a.Type == "key-chain":
		return 2
	}
	return 0
}

var ospfCryptoSeq atomic.Uint32

func nextCryptoSeq() uint32 {
	for {
		cur := ospfCryptoSeq.Load()
		next := max(cur+1, uint32(time.Now().Unix()))
		if ospfCryptoSeq.CompareAndSwap(cur, next) {
			return next
		}
	}
}

func padKey(k string, n int) []byte {
	b := make([]byte, n)
	copy(b, k)
	return b
}

// sealOSPF applies authentication to a packet built by buildOSPF.
func sealOSPF(pkt []byte, a *OSPFAuth, seq uint32) []byte {
	switch a.auType() {
	case 1:
		binary.BigEndian.PutUint16(pkt[12:], 0)
		binary.BigEndian.PutUint16(pkt[14:], 1)
		binary.BigEndian.PutUint16(pkt[12:], ipChecksum(pkt)) // the checksum covers AuType, not the password
		copy(pkt[16:24], padKey(a.Key, 8))
	case 2:
		if a.Type == "key-chain" { // ospf_keychain.go; nil when no key may sign now
			return sealKeyChain(pkt, a.KeyChain, seq, time.Now().UTC())
		}
		binary.BigEndian.PutUint16(pkt[12:], 0) // no checksum with cryptographic authentication
		binary.BigEndian.PutUint16(pkt[14:], 2)
		k := a.sendKey()
		pkt[16], pkt[17], pkt[18], pkt[19] = 0, 0, byte(k.KeyID), 16
		binary.BigEndian.PutUint32(pkt[20:], seq)
		sum := md5.Sum(append(append([]byte(nil), pkt...), padKey(k.Key, 16)...))
		pkt = append(pkt, sum[:]...)
	}
	return pkt
}

// openOSPF verifies a received packet against the interface's authentication
// and returns it without the trailing digest. last tracks the highest
// cryptographic sequence number seen per router id (replay protection).
func openOSPF(pkt []byte, a *OSPFAuth, last map[uint32]uint32) (_ []byte, err error) {
	defer recoverInput("ospf authentication", &err)
	if len(pkt) < 24 {
		return nil, errors.New("short ospf packet")
	}
	got := binary.BigEndian.Uint16(pkt[14:16])
	if got != a.auType() {
		return nil, fmt.Errorf("authentication type %d, want %d", got, a.auType())
	}
	switch got {
	case 1:
		if subtle.ConstantTimeCompare(pkt[16:24], padKey(a.Key, 8)) != 1 {
			return nil, errors.New("bad simple password")
		}
	case 2:
		n := int(binary.BigEndian.Uint16(pkt[2:4]))
		alen := int(pkt[19])
		if a.Type == "key-chain" { // ospf_keychain.go
			if n < 24 || n > len(pkt) {
				return nil, errors.New("bad ospf length")
			}
			if err := openKeyChain(pkt, n, a.KeyChain, time.Now().UTC()); err != nil {
				return nil, err
			}
		} else {
			if alen != 16 || n < 24 || len(pkt) < n+alen {
				return nil, errors.New("bad md5 authentication length")
			}
			k, ok := a.md5Key(int(pkt[18]))
			if !ok {
				return nil, fmt.Errorf("unknown md5 key id %d", pkt[18])
			}
			sum := md5.Sum(append(append([]byte(nil), pkt[:n]...), padKey(k.Key, 16)...))
			if subtle.ConstantTimeCompare(sum[:], pkt[n:n+16]) != 1 {
				return nil, errors.New("bad md5 digest")
			}
		}
		rid, seq := binary.BigEndian.Uint32(pkt[4:8]), binary.BigEndian.Uint32(pkt[20:24])
		if prev, ok := last[rid]; ok && seq < prev {
			return nil, errors.New("replayed cryptographic sequence number")
		}
		last[rid] = seq
		pkt = pkt[:n]
	}
	return pkt, nil
}
