package main

// OSPFv2 cryptographic authentication with a key chain (RFC 5709, IOS and FRR):
//
//	interface eth0
//	 ip ospf authentication key-chain NAME
//
// The chain's keys carry the algorithm: md5 is the keyed MD5 of RFC 2328 appendix D,
// hmac-sha-1/256/384/512 the HMAC-SHA of RFC 5709. The key id in the packet is the
// chain's key id (0-255 for OSPF). Packets are signed with the lowest-numbered key
// whose send lifetime holds; a received packet is checked with the key its key id
// names, if that key's accept lifetime holds, so keys roll over without dropping
// adjacencies when the lifetimes overlap.
//
// RFC 5709 digest: HMAC over the packet followed by Apad (0x878FE1F3 repeated, the
// digest length). For a key longer than the digest but not longer than the hash
// block, RFC 5709 hashes the key first while RFC 2104 HMAC (and FRR) uses it as it
// is; the router signs the RFC 2104 way, which FRR checks, and accepts both forms.

import (
	"crypto/hmac"
	"crypto/md5"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
	"hash"
	"maps"
	"slices"
	"strings"
	"time"
)

func keyChainHash(alg string) func() hash.Hash {
	switch alg {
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

// keyDigestLen is the size of the trailing digest key k produces.
func keyDigestLen(k KeyChainKey) int {
	if h := keyChainHash(k.Algorithm); h != nil {
		return h().Size()
	}
	return 16 // md5
}

// ospfAuthTrailer is the largest digest an interface's packets carry.
func (a *OSPFAuth) trailerLen() int {
	switch {
	case a == nil:
		return 0
	case a.Type == "md5":
		return 16
	case a.Type == "key-chain":
		return 64
	}
	return 0
}

// rfc5709Digest is HMAC(key, pkt || Apad); rfcKo hashes a key longer than the
// digest first, as RFC 5709 section 3.3 says.
func rfc5709Digest(h func() hash.Hash, key, pkt []byte, rfcKo bool) []byte {
	l := h().Size()
	if rfcKo && len(key) > l {
		m := h()
		m.Write(key)
		key = m.Sum(nil)
	}
	m := hmac.New(h, key)
	m.Write(pkt)
	ap := make([]byte, 0, l+4)
	for len(ap) < l {
		ap = append(ap, 0x87, 0x8f, 0xe1, 0xf3)
	}
	m.Write(ap[:l])
	return m.Sum(nil)
}

// keyChainDigest signs pkt (header filled in, digest not yet appended) with k.
func keyChainDigest(k KeyChainKey, pkt []byte) []byte {
	if h := keyChainHash(k.Algorithm); h != nil {
		return rfc5709Digest(h, []byte(k.KeyString), pkt, false)
	}
	sum := md5.Sum(append(append([]byte(nil), pkt...), padKey(k.KeyString, 16)...))
	return sum[:]
}

// sealKeyChain signs a packet with the chain's current send key. It returns nil
// when the chain has no key valid for sending: the packet is not sent.
func sealKeyChain(pkt []byte, chain string, seq uint32, now time.Time) []byte {
	c, ok := lookupKeyChain(chain)
	if !ok {
		return nil
	}
	k, ok := c.sendKey(now)
	if !ok || k.ID > 255 {
		return nil
	}
	binary.BigEndian.PutUint16(pkt[12:], 0) // no checksum with cryptographic authentication
	binary.BigEndian.PutUint16(pkt[14:], 2)
	pkt[16], pkt[17], pkt[18], pkt[19] = 0, 0, byte(k.ID), byte(keyDigestLen(k))
	binary.BigEndian.PutUint32(pkt[20:], seq)
	return append(pkt, keyChainDigest(k, pkt)...)
}

// openKeyChain verifies a cryptographically authenticated packet against the
// chain; n is the OSPF length (the digest follows it).
func openKeyChain(pkt []byte, n int, chain string, now time.Time) error {
	c, ok := lookupKeyChain(chain)
	if !ok {
		return fmt.Errorf("key chain %s is not defined", chain)
	}
	k, ok := c.acceptKey(int(pkt[18]), now)
	if !ok {
		return fmt.Errorf("key chain %s has no key %d valid for accepting", chain, pkt[18])
	}
	alen := int(pkt[19])
	if alen != keyDigestLen(k) || len(pkt) < n+alen {
		return fmt.Errorf("authentication length %d, key %d (%s) needs %d", alen, k.ID, orStr(k.Algorithm, "md5"), keyDigestLen(k))
	}
	got := pkt[n : n+alen]
	if subtle.ConstantTimeCompare(keyChainDigest(k, pkt[:n]), got) == 1 {
		return nil
	}
	if h := keyChainHash(k.Algorithm); h != nil && subtle.ConstantTimeCompare(rfc5709Digest(h, []byte(k.KeyString), pkt[:n], true), got) == 1 {
		return nil
	}
	return errors.New("bad digest")
}

// validateOSPFKeyChains checks that every chain OSPF interfaces name exists and
// that its keys suit OSPF.
func validateOSPFKeyChains(c *Config) error {
	if c.OSPF == nil {
		return nil
	}
	auths := map[string]*OSPFAuth{}
	for _, i := range c.OSPF.Interfaces {
		auths[strings.TrimSpace("ospf interface "+i.Name+" "+i.Address)] = i.Auth
	}
	for _, a := range c.OSPF.Areas {
		for p, v := range a.VirtualLinkOptions {
			auths["ospf area "+a.ID+" virtual-link "+p] = v.Auth
		}
		for _, s := range a.ShamLinks {
			auths["ospf area "+a.ID+" sham-link "+s.Source+" "+s.Destination] = s.Auth
		}
	}
	for _, where := range slices.Sorted(maps.Keys(auths)) {
		a := auths[where]
		if a == nil || a.Type != "key-chain" {
			continue
		}
		kc := keyChainOf(c.KeyChains, a.KeyChain)
		if kc == nil {
			return fmt.Errorf("%s: key chain %q is not defined", where, a.KeyChain)
		}
		for _, k := range kc.Keys {
			kw := fmt.Sprintf("%s: key chain %s key %d", where, kc.Name, k.ID)
			switch {
			case k.ID > 255:
				return fmt.Errorf("%s: OSPF key ids are 0-255", kw)
			case k.Algorithm == "":
				return fmt.Errorf("%s: needs a cryptographic-algorithm (md5 or hmac-sha-1/256/384/512)", kw)
			case k.Algorithm == "md5" && len(k.KeyString) > 16:
				return fmt.Errorf("%s: an md5 key is up to 16 characters", kw)
			}
		}
	}
	return nil
}

// ospfAuthText describes an interface's authentication for "show ip ospf interface".
func ospfAuthText(a *OSPFAuth, now time.Time) string {
	switch {
	case a == nil:
		return ""
	case a.Type == "simple":
		return "Simple password authentication enabled"
	case a.Type == "null":
		return "No authentication (ip ospf authentication null)"
	case a.Type == "md5":
		s := fmt.Sprintf("Cryptographic authentication enabled, MD5 key id %d", a.sendKey().KeyID)
		if len(a.MoreKeys) > 0 {
			s += fmt.Sprintf(" (youngest), %d older accepted", len(a.MoreKeys))
		}
		return s
	case a.Type == "key-chain":
		c, ok := lookupKeyChain(a.KeyChain)
		if !ok {
			return "Cryptographic authentication enabled, key chain " + a.KeyChain + " (not defined)"
		}
		if k, ok := c.sendKey(now); ok {
			return fmt.Sprintf("Cryptographic authentication enabled, key chain %s, sending with key id %d (%s)", a.KeyChain, k.ID, orStr(k.Algorithm, "md5"))
		}
		return "Cryptographic authentication enabled, key chain " + a.KeyChain + ", no key valid for sending (packets are not sent)"
	}
	return ""
}

// addOSPFKeyChainGrammar adds "ip ospf authentication key-chain NAME".
func addOSPFKeyChainGrammar(g map[string]*cliNode) {
	auth := childNamed(childNamed(childNamed(g[modeIf], "ip"), "ospf"), "authentication")
	auth.children = append(auth.children, kw("key-chain", "Use a key-chain for cryptographic authentication keys",
		param("WORD", "Key-chain name").set(func(b *iosB, t []string) error {
			b.ospfIf(b.iface).Auth = &OSPFAuth{Type: "key-chain", KeyChain: t[4]}
			return nil
		})))
}
