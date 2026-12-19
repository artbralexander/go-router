package main

// Known-good DNSSEC vectors from outside this code base: the examples of RFC 6605
// (ECDSA), RFC 8080 (Ed25519) and RFC 5702 (RSA/SHA-2), and the real root zone
// DNSKEY RRset and the org. DS RRset as a.root-servers.net served them on
// 2026-12-19, checked against the built-in IANA trust anchors.

import (
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"net/netip"
	"strconv"
	"strings"
	"testing"
	"time"
)

// parsePresentRR reads one record in presentation format (owner TTL IN TYPE
// rdata), for the types the vectors use.
func parsePresentRR(t *testing.T, line string) dnsRR {
	t.Helper()
	f := strings.Fields(strings.NewReplacer("(", " ", ")", " ").Replace(line))
	ttl, _ := strconv.Atoi(f[1])
	rr := dnsRR{Name: mustNameWire(f[0]), Class: dnsClassIN, TTL: uint32(ttl)}
	a := f[4:]
	num := func(s string) int {
		v, err := strconv.Atoi(s)
		if err != nil {
			t.Fatalf("%q: %v", s, err)
		}
		return v
	}
	b64 := func(ss []string) []byte {
		b, err := base64.StdEncoding.DecodeString(strings.Join(ss, ""))
		if err != nil {
			t.Fatalf("base64: %v", err)
		}
		return b
	}
	stamp := func(s string) uint32 {
		if len(s) == 14 {
			tm, err := time.Parse("20060102150405", s)
			if err != nil {
				t.Fatal(err)
			}
			return uint32(tm.Unix())
		}
		return uint32(num(s))
	}
	switch f[3] {
	case "A":
		rr.Type, rr.Data = dnsTypeA, netip.MustParseAddr(a[0]).AsSlice()
	case "MX":
		rr.Type = dnsTypeMX
		rr.Data = append(binary.BigEndian.AppendUint16(nil, uint16(num(a[0]))), mustNameWire(a[1])...)
	case "DNSKEY":
		rr.Type = dnsTypeDNSKEY
		rr.Data = append(binary.BigEndian.AppendUint16(nil, uint16(num(a[0]))), byte(num(a[1])), byte(num(a[2])))
		rr.Data = append(rr.Data, b64(a[3:])...)
	case "DS":
		rr.Type = dnsTypeDS
		d, err := hex.DecodeString(strings.Join(a[3:], ""))
		if err != nil {
			t.Fatal(err)
		}
		rr.Data = append(binary.BigEndian.AppendUint16(nil, uint16(num(a[0]))), byte(num(a[1])), byte(num(a[2])))
		rr.Data = append(rr.Data, d...)
	case "RRSIG":
		rr.Type = dnsTypeRRSIG
		cov := map[string]uint16{"A": dnsTypeA, "MX": dnsTypeMX, "DNSKEY": dnsTypeDNSKEY, "DS": dnsTypeDS}[a[0]]
		d := binary.BigEndian.AppendUint16(nil, cov)
		d = append(d, byte(num(a[1])), byte(num(a[2])))
		d = binary.BigEndian.AppendUint32(d, uint32(num(a[3])))
		d = binary.BigEndian.AppendUint32(d, stamp(a[4]))
		d = binary.BigEndian.AppendUint32(d, stamp(a[5]))
		d = binary.BigEndian.AppendUint16(d, uint16(num(a[6])))
		d = append(d, mustNameWire(a[7])...)
		rr.Data = append(d, b64(a[8:])...)
	default:
		t.Fatalf("type %s", f[3])
	}
	return rr
}

// checkVector verifies an RRset's signature with a DNSKEY, and the DNSKEY's tag
// and, if given, its DS digest.
func checkVector(t *testing.T, name, key, ds string, wantTag uint16, set []string, sig string) error {
	t.Helper()
	krr := parsePresentRR(t, key)
	k, err := parseDNSKEY(krr.Data)
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	if k.Tag != wantTag {
		t.Errorf("%s: key tag %d, want %d", name, k.Tag, wantTag)
	}
	if ds != "" {
		drr := parsePresentRR(t, ds)
		d, _ := parseDS(drr.Data)
		got, ok := dsDigest(krr.Name, k.Data, d.DigestType)
		if !ok || !strings.EqualFold(hex.EncodeToString(got), hex.EncodeToString(d.Digest)) || d.Tag != k.Tag {
			t.Errorf("%s: DS digest %x, want %x", name, got, d.Digest)
		}
	}
	var rrs []dnsRR
	for _, l := range set {
		rrs = append(rrs, parsePresentRR(t, l))
	}
	s, err := parseRRSIG(parsePresentRR(t, sig).Data)
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	if s.Tag != k.Tag {
		t.Errorf("%s: RRSIG key tag %d, key %d", name, s.Tag, k.Tag)
	}
	return verifyRRSIG(k, s, signedData(s, rrs))
}

func TestDNSSECVectorsRFC(t *testing.T) {
	cases := []struct {
		name, key, ds string
		tag           uint16
		set           []string
		sig           string
		unsupported   bool
	}{
		{"RFC 6605 P-256", `example.net. 3600 IN DNSKEY 257 3 13 ( GojIhhXUN/u4v54ZQqGSnyhWJwaubCvTmeexv7bR6edb krSqQpF64cYbcB7wNcP+e+MAnLr+Wi9xMWyQLc8NAA== )`,
			`example.net. 3600 IN DS 55648 13 2 ( b4c8c1fe2e7477127b27115656ad6256f424625bf5c1 e2770ce6d6e37df61d17 )`, 55648,
			[]string{`www.example.net. 3600 IN A 192.0.2.1`},
			`www.example.net. 3600 IN RRSIG A 13 3 3600 ( 20100909100439 20100812100439 55648 example.net. qx6wLYqmh+l9oCKTN6qIc+bw6ya+KJ8oMz0YP107epXA yGmt+3SNruPFKG7tZoLBLlUzGGus7ZwmwWep666VCw== )`, false},
		{"RFC 6605 P-384", `example.net. 3600 IN DNSKEY 257 3 14 ( xKYaNhWdGOfJ+nPrL8/arkwf2EY3MDJ+SErKivBVSum1 w/egsXvSADtNJhyem5RCOpgQ6K8X1DRSEkrbYQ+OB+v8 /uX45NBwY8rp65F6Glur8I/mlVNgF6W/qTI37m40 )`,
			`example.net. 3600 IN DS 10771 14 4 ( 72d7b62976ce06438e9c0bf319013cf801f09ecc84b8 d7e9495f27e305c6a9b0563a9b5f4d288405c3008a94 6df983d6 )`, 10771,
			[]string{`www.example.net. 3600 IN A 192.0.2.1`},
			`www.example.net. 3600 IN RRSIG A 14 3 3600 ( 20100909102025 20100812102025 10771 example.net. /L5hDKIvGDyI1fcARX3z65qrmPsVz73QD1Mr5CEqOiLP 95hxQouuroGCeZOvzFaxsT8Glr74hbavRKayJNuydCuz WTSSPdz7wnqXL5bdcJzusdnI0RSMROxxwGipWcJm )`, false},
		// RFC 8080 prints "RRSIG MX 3 3600": the algorithm is missing, and the
		// signatures were made with a labels field of 3 (example.com. has 2), which
		// re-signing with the RFC's private key confirms. The crypto check uses 3.
		{"RFC 8080 Ed25519 1", `example.com. 3600 IN DNSKEY 257 3 15 ( l02Woi0iS8Aa25FQkUd9RMzZHJpBoRQwAQEX1SxZJA4= )`,
			`example.com. 3600 IN DS 3613 15 2 ( 3aa5ab37efce57f737fc1627013fee07bdf241bd10f3b1964ab55c78e79 a304b )`, 3613,
			[]string{`example.com. 3600 IN MX 10 mail.example.com.`},
			`example.com. 3600 IN RRSIG MX 15 3 3600 ( 1440021600 1438207200 3613 example.com. ( Edk+IB9KNNWg0HAjm7FazXyrd5m3Rk8zNZbvNpAcM+eysqcUOMIjWoevFkj H5GaMWeG96GUVZu6ECKOQmemHDg== )`, false},
		{"RFC 8080 Ed25519 2", `example.com. 3600 IN DNSKEY 257 3 15 ( zPnZ/QwEe7S8C5SPz2OfS5RR40ATk2/rYnE9xHIEijs= )`,
			`example.com. 3600 IN DS 35217 15 2 ( 401781b934e392de492ec77ae2e15d70f6575a1c0bc59c5275c04ebe80c 6614c )`, 35217,
			[]string{`example.com. 3600 IN MX 10 mail.example.com.`},
			`example.com. 3600 IN RRSIG MX 15 3 3600 ( 1440021600 1438207200 35217 example.com. ( 5LL2obmzdqjWI+Xto5eP5adXt/T5tMhasWvwcyW4L3SzfcRawOle9bodhC+ oip9ayUGjY9T/rL4rN3bOuESGDA== )`, false},
		{"RFC 5702 RSA/SHA-512", `example.net. 3600 IN DNSKEY (256 3 10 AwEAAdHoNTOW+et86KuJOWRD p1pndvwb6Y83nSVXXyLA3DLroROUkN6X0O6pnWnjJQujX/AyhqFD xj13tOnD9u/1kTg7cV6rklMrZDtJCQ5PCl/D7QNPsgVsMu1J2Q8g pMpztNFLpPBz1bWXjDtaR7ZQBlZ3PFY12ZTSncorffcGmhOL )`, "", 3740,
			[]string{`www.example.net. 3600 IN A 192.0.2.91`},
			`www.example.net. 3600 IN RRSIG (A 10 3 3600 20300101000000 20000101000000 3740 example.net. tsb4wnjRUDnB1BUi+t 6TMTXThjVnG+eCkWqjvvjhzQL1d0YRoOe0CbxrVDYd0xDtsuJRa eUw1ep94PzEWzr0iGYgZBWm/zpq+9fOuagYJRfDqfReKBzMweOL DiNa8iP5g9vMhpuv6OPlvpXwm9Sa9ZXIbNl1MBGk0fthPgxdDLw =)`, false},
		// 512-bit RSA: the standard library refuses keys under 1024 bits, so the key
		// is unsupported (the zone would be treated as insecure, never as secure)
		{"RFC 5702 RSA/SHA-256 512 bit", `example.net. 3600 IN DNSKEY (256 3 8 AwEAAcFcGsaxxdgiuuGmCkVI my4h99CqT7jwY3pexPGcnUFtR2Fh36BponcwtkZ4cAgtvd4Qs8P kxUdp6p/DlUmObdk= )`, "", 9033,
			[]string{`www.example.net. 3600 IN A 192.0.2.91`},
			`www.example.net. 3600 IN RRSIG (A 8 3 3600 20300101000000 20000101000000 9033 example.net. kRCOH6u7l0QGy9qpC9 l1sLncJcOKFLJ7GhiUOibu4teYp5VE9RncriShZNz85mwlMgNEa cFYK/lPtPiVYP4bwg== )`, true},
	}
	for _, c := range cases {
		err := checkVector(t, c.name, c.key, c.ds, c.tag, c.set, c.sig)
		if c.unsupported {
			if !errors.Is(err, errDNSSECUnsupported) {
				t.Errorf("%s: %v, want unsupported", c.name, err)
			}
			continue
		}
		if err != nil {
			t.Errorf("%s: %v", c.name, err)
		}
		// one changed bit in the data must fail
		bad := strings.Replace(c.set[0], "192.0.2.", "192.0.3.", 1)
		bad = strings.Replace(bad, "MX 10", "MX 11", 1)
		if checkVector(t, c.name, c.key, c.ds, c.tag, []string{bad}, c.sig) == nil {
			t.Errorf("%s: a changed record still verifies", c.name)
		}
	}
}

const rootVector = `.   172800 IN DNSKEY 256 3 8 AwEAAcorNxNc9t0ue1ZenPjVMRujlQ2YLBJ0pR/4XMjHby9vr03cRxFS KnWpxeg5PL384D9VeqdS1bjrGyTsHtoagzI3NiXFd8sjHMOnZxu5pp/+ UBIg7tasYgVMMdUiM1Yu/c+t30d1Qw/v6NYLNnOnywTu6HuUh7Y1sZRq /GZcrxLENXHQoyKpOrOr8R3+qd6wK69IKB80ZBZtkX9rdEqKJk+yYXjE ZzZ0zkAFthmNgCreAoU9PVlU66dyOsaLjf3wKUlUm9SNOKs+tK6LuSmR bK6+1T/tPaRaMBSEuv2G6vXfnJ1uyMbGvtpRn/YDcvTjrp6DzE6XyF44 QdwJ3oKx4ek=
.   172800 IN DNSKEY 257 3 8 AwEAAaz/tAm8yTn4Mfeh5eyI96WSVexTBAvkMgJzkKTOiW1vkIbzxeF3 +/4RgWOq7HrxRixHlFlExOLAJr5emLvN7SWXgnLh4+B5xQlNVz8Og8kv ArMtNROxVQuCaSnIDdD5LKyWbRd2n9WGe2R8PzgCmr3EgVLrjyBxWezF 0jLHwVN8efS3rCj/EWgvIWgb9tarpVUDK/b58Da+sqqls3eNbuv7pr+e oZG+SrDK6nWeL3c6H5Apxz7LjVc1uTIdsIXxuOLYA4/ilBmSVIzuDWfd RUfhHdY6+cn8HFRm+2hM8AnXGXws9555KrUB5qihylGa8subX2Nn6UwN R1AkUTV74bU=
.   172800 IN DNSKEY 257 3 8 AwEAAa96jeuknZlaeSrvyAJj6ZHv28hhOKkx3rLGXVaC6rXTsDc449/c idltpkyGwCJNnOAlFNKF2jBosZBU5eeHspaQWOmOElZsjICMQMC3aeHb GiShvZsx4wMYSjH8e7Vrhbu6irwCzVBApESjbUdpWWmEnhathWu1jo+s iFUiRAAxm9qyJNg/wOZqqzL/dL/q8PkcRU5oUKEpUge71M3ej2/7CPqp dVwuMoTvoB+ZOT4YeGyxMvHmbrxlFzGOHOijtzN+u1TQNatX2XBuzZNQ 1K+s2CXkPIZo7s6JgZyvaBevYtxPvYLw4z9mR7K2vaF18UYH9Z9GNUUe ayffKC73PYc=
.   172800 IN RRSIG DNSKEY 8 0 172800 20261231000000 20261210000000 38696 . bCL8cezm7maLfBfCaX7cP4IbFJ6tkQjg9XGMtE7DN4yBHSBIx8o60YmL ZGNOctfL/8jGx1FVwQangHdevItdaa1aErT/JbfXIUfl75zcGXdSEKgg nbbGP8Or2FqTMoQZ93ZTZ9Fd1IpkaNHXYZNTW+/x6YlFykSe9kYTnwhX 3XX/J54zO5byPgNAxI0Sb6gC1QHhaxea+VbTHOXSKcUbZYoajyvxwbpR gBqBJJXFtNx4TWIgPtR0ON4rS5VMxg136GvBPQo5DnEhTSOUQtqT6gWY CpsdeUmDNB3Rf1mehzv5N2NyxKYlPEfG3c85Zsw/4TkiJPpS4JuxTkmj 44Qb4A==
org.   86400 IN DS 725 8 2 EB3881030D9D34BB7BC40DDC5A198E7C830804C03FB6AA982592946D EB27BEBE
org.   86400 IN RRSIG DS 8 1 86400 20261231220000 20261218210000 8763 . slx59Yk2rATxWm+D2Ufm32BXdCTYQjbcfSc0H6S92nmWRP4XBsfi4wYn 7fpIxX8AOA3gWQwqDViLUkQAttiE2elXuAUZ0GKnpR5r6kXgdwuG74eE eavStoCQShVQ+uigV7itm5V/P9bY7OWwbH5Sbl6DwgPGpenBhbb6TR3H cJDqxrkwqrhWnfCNhe6vheTu9rasXXc+3qfV2Zezx3CKfrKEr7Q1pQ5H smwudmjVi72vIGKfLkxwwDT9R1OB6w9xdI/ILqcJqZ9CC3E5dbZgieXN foyOyzpb4d4eEVVu9rTJlrRPCmkCP5wxh0QNHFd1SSuQrrSfn4a+CZRN QV1cLg==`

// The real root zone: the built-in trust anchors match its KSKs, KSK-2024 signs
// the DNSKEY RRset, and the ZSK signs the org. DS RRset.
func TestDNSSECVectorsRootZone(t *testing.T) {
	var keys, ds []dnsRR
	var keySig, dsSig dnsRR
	for _, l := range strings.Split(rootVector, "\n") {
		rr := parsePresentRR(t, l)
		switch {
		case rr.Type == dnsTypeDNSKEY:
			keys = append(keys, rr)
		case rr.Type == dnsTypeDS:
			ds = append(ds, rr)
		case rr.Type == dnsTypeRRSIG && nameKey(rr.Name) == "":
			keySig = rr
		default:
			dsSig = rr
		}
	}
	plan := compileDNSSEC(&DNSSECConfig{Validate: true})
	anchors := plan.anchors[""]
	if anchors == nil || len(anchors.ds) != 2 || !plan.builtin {
		t.Fatalf("built-in root anchors: %+v", plan)
	}
	matched := map[uint16]bool{}
	var zone []dnskeyRec
	for _, rr := range keys {
		k, _ := parseDNSKEY(rr.Data)
		zone = append(zone, k)
		for _, d := range anchors.ds {
			if dg, _ := dsDigest(rr.Name, k.Data, d.DigestType); d.Tag == k.Tag && string(dg) == string(d.Digest) {
				matched[k.Tag] = true
			}
		}
	}
	if !matched[20326] || !matched[38696] {
		t.Fatalf("built-in anchors match keys %v, want 20326 and 38696", matched)
	}
	s, _ := parseRRSIG(keySig.Data)
	for _, k := range zone {
		if k.Tag == s.Tag {
			if err := verifyRRSIG(k, s, signedData(s, keys)); err != nil {
				t.Fatalf("root DNSKEY RRSIG: %v", err)
			}
		}
	}
	s2, _ := parseRRSIG(dsSig.Data)
	ok := false
	for _, k := range zone {
		if k.Tag == s2.Tag && verifyRRSIG(k, s2, signedData(s2, ds)) == nil {
			ok = true
		}
	}
	if !ok {
		t.Fatal("org. DS RRSIG does not verify with the root ZSK")
	}
	// the full path through the validator: the anchors, then the DNSKEY lookup
	r := &secRun{p: &dnsPlan{sec: plan, cfg: &DNSConfig{}}, now: time.Date(2026, 12, 19, 0, 0, 0, 0, time.UTC), fresh: true}
	msg := &dnsMsg{QName: []byte{0}, QType: dnsTypeDNSKEY, HasQ: true, Answer: append(append([]dnsRR(nil), keys...), keySig)}
	r.d = &DNSServer{cache: newDNSCache(10)}
	r.d.cache.put(dnsCacheKey{Name: "", Type: dnsTypeDNSKEY, Class: dnsClassIN, DO: true, CD: true, Raw: true}, msg, r.now, time.Hour, false)
	r.fresh = false
	if z := r.anchorZone(anchors); z.state != secSecure || len(z.keys) != 3 {
		t.Fatalf("root zone with the built-in anchors: %v %s", z.state, z.why)
	}
	r.now = time.Date(2027, 2, 1, 0, 0, 0, 0, time.UTC) // after the signature expired
	r.d.secZones.clear()
	r.d.cache.put(dnsCacheKey{Name: "", Type: dnsTypeDNSKEY, Class: dnsClassIN, DO: true, CD: true, Raw: true}, msg, r.now, time.Hour, false)
	if z := r.anchorZone(anchors); z.state != secBogus || z.ede != edeSigExpired {
		t.Fatalf("expired root DNSKEY RRSIG: %v %s (ede %d)", z.state, z.why, z.ede)
	}
}
