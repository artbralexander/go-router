package main

// A self-contained signed DNS hierarchy for the DNSSEC validator's tests: keys
// generated here (ECDSA P-256 and P-384, Ed25519, RSA/SHA-256 and SHA-512),
// zones signed with NSEC or NSEC3 (opt-out, salt, iterations), wildcards, CNAME
// and DNAME, unsigned delegations, and zones broken on purpose. tHier answers
// queries the way a recursive resolver returns them, so it stands in for the
// forwarder's upstream server.

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"math/big"
	"sort"
	"strings"
	"testing"
	"time"
)

type tKey struct {
	alg   uint8
	flags uint16
	priv  any
	rdata []byte
	tag   uint16
}

func newTKey(t testing.TB, alg uint8, flags uint16) *tKey {
	k := &tKey{alg: alg, flags: flags}
	var pub []byte
	switch alg {
	case algECDSAP256SHA256, algECDSAP384SHA384:
		c, size := elliptic.P256(), 32
		if alg == algECDSAP384SHA384 {
			c, size = elliptic.P384(), 48
		}
		p, err := ecdsa.GenerateKey(c, rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		k.priv = p
		pub = append(p.X.FillBytes(make([]byte, size)), p.Y.FillBytes(make([]byte, size))...)
	case algED25519:
		pk, p, _ := ed25519.GenerateKey(rand.Reader)
		k.priv, pub = p, pk
	case algRSASHA256, algRSASHA512:
		p, err := rsa.GenerateKey(rand.Reader, 1024)
		if err != nil {
			t.Fatal(err)
		}
		k.priv = p
		e := big.NewInt(int64(p.E)).Bytes()
		pub = append([]byte{byte(len(e))}, e...)
		pub = append(pub, p.N.Bytes()...)
	default: // an algorithm the validator does not know: random bytes
		pub = make([]byte, 64)
		rand.Read(pub)
	}
	k.rdata = append(binary.BigEndian.AppendUint16(nil, flags), 3, alg)
	k.rdata = append(k.rdata, pub...)
	k.tag = keyTag(k.rdata)
	return k
}

func (k *tKey) sign(set []dnsRR, signer []byte, inc, exp uint32) dnsRR {
	head := binary.BigEndian.AppendUint16(nil, set[0].Type)
	head = append(head, k.alg, byte(labelCount(set[0].Name)))
	head = binary.BigEndian.AppendUint32(head, set[0].TTL)
	head = binary.BigEndian.AppendUint32(head, exp)
	head = binary.BigEndian.AppendUint32(head, inc)
	head = binary.BigEndian.AppendUint16(head, k.tag)
	head = append(head, lowerWire(signer)...)
	s, err := parseRRSIG(append(append([]byte(nil), head...), 0))
	if err != nil {
		panic(err)
	}
	data := signedData(s, set)
	var sig []byte
	switch p := k.priv.(type) {
	case *ecdsa.PrivateKey:
		size := (p.Curve.Params().BitSize + 7) / 8
		var h []byte
		if size == 32 {
			x := sha256.Sum256(data)
			h = x[:]
		} else {
			x := sha512.Sum384(data)
			h = x[:]
		}
		r, ss, _ := ecdsa.Sign(rand.Reader, p, h)
		sig = append(r.FillBytes(make([]byte, size)), ss.FillBytes(make([]byte, size))...)
	case ed25519.PrivateKey:
		sig = ed25519.Sign(p, data)
	case *rsa.PrivateKey:
		if k.alg == algRSASHA512 {
			x := sha512.Sum512(data)
			sig, _ = rsa.SignPKCS1v15(rand.Reader, p, crypto.SHA512, x[:])
		} else {
			x := sha256.Sum256(data)
			sig, _ = rsa.SignPKCS1v15(rand.Reader, p, crypto.SHA256, x[:])
		}
	default:
		sig = make([]byte, 64)
		rand.Read(sig)
	}
	return dnsRR{Name: set[0].Name, Type: dnsTypeRRSIG, Class: dnsClassIN, TTL: set[0].TTL, Data: append(head, sig...)}
}

type tZone struct {
	name    []byte
	ksk     *tKey
	zsk     *tKey
	signed  bool
	nsec3   bool
	optOut  bool
	iter    uint16
	salt    []byte
	inc     uint32
	exp     uint32
	rrs     []dnsRR
	sets    map[string][]dnsRR // name|type
	sigs    map[string][]dnsRR
	names   map[string]bool // every name in the zone, empty non-terminals too
	nsecs   []dnsRR         // NSEC or NSEC3 records, signed
	n3hash  map[string][]byte
	noProof bool // leave proofs out of answers (broken zone)
}

func skey(n []byte, t uint16) string { return nameKey(n) + "|" + dnsTypeString(t) }

func (z *tZone) add(owner string, typ uint16, ttl uint32, data []byte) {
	z.rrs = append(z.rrs, dnsRR{Name: lowerWire(mustNameWire(owner)), Type: typ, Class: dnsClassIN, TTL: ttl, Data: data})
}

// delegations are the zone's names with NS records below the apex.
func (z *tZone) isDelegation(n []byte) bool {
	return !nameEqual(n, z.name) && len(z.sets[skey(n, dnsTypeNS)]) > 0
}

func (z *tZone) finalize() {
	z.sets, z.sigs, z.names, z.n3hash = map[string][]dnsRR{}, map[string][]dnsRR{}, map[string]bool{}, map[string][]byte{}
	if z.signed {
		z.rrs = append(z.rrs, dnsRR{Name: z.name, Type: dnsTypeDNSKEY, Class: 1, TTL: 3600, Data: z.ksk.rdata},
			dnsRR{Name: z.name, Type: dnsTypeDNSKEY, Class: 1, TTL: 3600, Data: z.zsk.rdata})
	}
	var owners [][]byte
	for _, rr := range z.rrs {
		k := skey(rr.Name, rr.Type)
		if len(z.sets[k]) == 0 {
			owners = append(owners, rr.Name)
		}
		z.sets[k] = append(z.sets[k], rr)
	}
	for _, o := range owners {
		for n := nlabels(o); n >= nlabels(z.name); n-- {
			z.names[string(wireSuffix(o, n))] = true
		}
	}
	if !z.signed {
		return
	}
	typesAt := func(n []byte) []uint16 {
		var ts []uint16
		for k := range z.sets {
			if strings.HasPrefix(k, nameKey(n)+"|") {
				ts = append(ts, z.sets[k][0].Type)
			}
		}
		return ts
	}
	for k, set := range z.sets {
		n := set[0].Name
		if set[0].Type == dnsTypeNS && z.isDelegation(n) {
			continue // delegation NS records are not signed
		}
		key := z.zsk
		if set[0].Type == dnsTypeDNSKEY {
			key = z.ksk
		}
		z.sigs[k] = []dnsRR{key.sign(set, z.name, z.inc, z.exp)}
	}
	var names [][]byte
	for n := range z.names {
		names = append(names, []byte(n))
	}
	bitmap := func(n []byte, extra ...uint16) []byte {
		ts := typesAt(n)
		signedHere := false
		for _, t := range ts {
			if len(z.sigs[skey(n, t)]) > 0 {
				signedHere = true
			}
		}
		if signedHere || len(extra) > 0 && extra[0] == dnsTypeNSEC {
			ts = append(ts, dnsTypeRRSIG)
		}
		return typeBitmap(append(ts, extra...)...)
	}
	if !z.nsec3 {
		sort.Slice(names, func(i, j int) bool { return canonCompare(names[i], names[j]) < 0 })
		names = slicesDeleteFunc(names, func(n []byte) bool { return len(typesAt(n)) == 0 }) // no NSEC at empty non-terminals
		for i, n := range names {
			next := names[(i+1)%len(names)]
			set := []dnsRR{{Name: n, Type: dnsTypeNSEC, Class: 1, TTL: 600, Data: append(append([]byte(nil), next...), bitmap(n, dnsTypeNSEC)...)}}
			z.sets[skey(n, dnsTypeNSEC)] = set
			z.sigs[skey(n, dnsTypeNSEC)] = []dnsRR{z.zsk.sign(set, z.name, z.inc, z.exp)}
			z.nsecs = append(z.nsecs, set[0])
		}
		return
	}
	type hn struct {
		h []byte
		n []byte
	}
	var hs []hn
	for _, n := range names {
		if z.optOut && z.isDelegation(n) && len(z.sets[skey(n, dnsTypeDS)]) == 0 {
			continue // opt-out: insecure delegations get no NSEC3
		}
		h := nsec3Hash(n, z.salt, z.iter)
		z.n3hash[string(n)] = h
		hs = append(hs, hn{h, n})
	}
	sort.Slice(hs, func(i, j int) bool { return bytes.Compare(hs[i].h, hs[j].h) < 0 })
	flags := byte(0)
	if z.optOut {
		flags = nsec3FlagOptOut
	}
	for i, x := range hs {
		next := hs[(i+1)%len(hs)].h
		d := []byte{1, flags, byte(z.iter >> 8), byte(z.iter), byte(len(z.salt))}
		d = append(d, z.salt...)
		d = append(d, byte(len(next)))
		d = append(d, next...)
		d = append(d, bitmap(x.n)...)
		owner := wirePrepend(nsec3Label(x.h), z.name)
		set := []dnsRR{{Name: owner, Type: dnsTypeNSEC3, Class: 1, TTL: 600, Data: d}}
		z.sigs[skey(owner, dnsTypeNSEC3)] = []dnsRR{z.zsk.sign(set, z.name, z.inc, z.exp)}
		z.nsecs = append(z.nsecs, set[0])
	}
}

// tHier is the set of zones, answering like a recursive resolver.
type tHier struct {
	zones map[string]*tZone // by name key
	now   time.Time
}

func (h *tHier) zoneOf(n []byte, excludeApex bool) *tZone {
	var best *tZone
	for _, z := range h.zones {
		if !isSubdomain(n, z.name) || excludeApex && nameEqual(n, z.name) {
			continue
		}
		if best == nil || nlabels(z.name) > nlabels(best.name) {
			best = z
		}
	}
	return best
}

type tResp struct {
	m    *dnsMsg
	seen map[string]bool
}

func (r *tResp) put(sec *[]dnsRR, rrs ...dnsRR) {
	for _, rr := range rrs {
		k := nameKey(rr.Name) + "|" + dnsTypeString(rr.Type) + "|" + string(rr.Data)
		if !r.seen[k] {
			r.seen[k] = true
			*sec = append(*sec, rr)
		}
	}
}

func (h *tHier) answer(q *dnsMsg) *dnsMsg {
	r := &tResp{m: &dnsMsg{Flags: dnsFlagAA}, seen: map[string]bool{}}
	h.resolve(r, lowerWire(q.QName), q.QType, 0)
	return r.m
}

func (h *tHier) resolve(r *tResp, name []byte, qt uint16, depth int) {
	if depth > 8 {
		return
	}
	z := h.zoneOf(name, false)
	if qt == dnsTypeDS && z != nil && nameEqual(name, z.name) && nlabels(name) > 0 {
		z = h.zoneOf(name, true)
	}
	if z == nil {
		r.m.setRcode(rcodeRefused)
		return
	}
	m := r.m
	withSig := func(sec *[]dnsRR, n []byte, t uint16) bool {
		set := z.sets[skey(n, t)]
		if len(set) == 0 {
			return false
		}
		r.put(sec, set...)
		r.put(sec, z.sigs[skey(n, t)]...)
		return true
	}
	if withSig(&m.Answer, name, qt) {
		return
	}
	if qt != dnsTypeCNAME {
		if set := z.sets[skey(name, dnsTypeCNAME)]; len(set) > 0 {
			withSig(&m.Answer, name, dnsTypeCNAME)
			t, _, _ := readWireName(set[0].Data, 0)
			h.resolve(r, lowerWire(t), qt, depth+1)
			return
		}
	}
	for n := nlabels(name) - 1; n >= nlabels(z.name); n-- {
		a := wireSuffix(name, n)
		if set := z.sets[skey(a, dnsTypeDNAME)]; len(set) > 0 {
			withSig(&m.Answer, a, dnsTypeDNAME)
			to, _, _ := readWireName(set[0].Data, 0)
			target := append(append([]byte(nil), name[:len(name)-len(a)]...), to...)
			r.put(&m.Answer, dnsRR{Name: name, Type: dnsTypeCNAME, Class: 1, TTL: set[0].TTL, Data: target})
			h.resolve(r, target, qt, depth+1)
			return
		}
	}
	soa := func() { withSig(&m.Auth, z.name, dnsTypeSOA) }
	proof := func(rrs ...dnsRR) {
		if z.noProof {
			return
		}
		for _, rr := range rrs {
			r.put(&m.Auth, rr)
			r.put(&m.Auth, z.sigs[skey(rr.Name, rr.Type)]...)
		}
	}
	if !z.signed {
		proof = func(...dnsRR) {}
	}
	matchN := func(n []byte) []dnsRR {
		for _, rr := range z.nsecs {
			if rr.Type == dnsTypeNSEC && nameEqual(rr.Name, n) {
				return []dnsRR{rr}
			}
			if rr.Type == dnsTypeNSEC3 {
				if hsh, ok := z.n3hash[string(lowerWire(n))]; ok && nameEqual(rr.Name, wirePrepend(nsec3Label(hsh), z.name)) {
					return []dnsRR{rr}
				}
			}
		}
		return nil
	}
	coverN := func(n []byte) []dnsRR {
		for _, rr := range z.nsecs {
			if rr.Type == dnsTypeNSEC {
				x, _ := parseNSEC(rr.Data)
				if nsecCovers(rr.Name, x.Next, n) {
					return []dnsRR{rr}
				}
				continue
			}
			x, _ := parseNSEC3(rr.Data)
			o, _ := nsec3OwnerHash(rr.Name)
			hh := nsec3Hash(n, z.salt, z.iter)
			wrap := bytes.Compare(x.Next, o) <= 0
			if bytes.Compare(o, hh) < 0 && (bytes.Compare(hh, x.Next) < 0 || wrap) || wrap && bytes.Compare(hh, x.Next) < 0 {
				return []dnsRR{rr}
			}
		}
		return nil
	}
	ce := name
	for !z.names[string(ce)] {
		ce = wireSuffix(ce, nlabels(ce)-1)
	}
	next := wireSuffix(name, nlabels(ce)+1)
	if z.names[string(name)] { // NODATA (or a DS query at an opt-out delegation)
		soa()
		if mm := matchN(name); mm != nil {
			proof(mm...)
		} else if z.signed && !z.nsec3 { // an empty non-terminal: the covering NSEC
			proof(coverN(name)...)
		} else if z.signed { // opt-out: the closest encloser proof
			pce := wireSuffix(name, nlabels(name)-1)
			for !z.names[string(pce)] || matchN(pce) == nil {
				pce = wireSuffix(pce, nlabels(pce)-1)
			}
			proof(matchN(pce)...)
			proof(coverN(wireSuffix(name, nlabels(pce)+1))...)
		}
		return
	}
	wild := wirePrepend("*", ce)
	if z.names[string(wild)] {
		if set := z.sets[skey(wild, qt)]; len(set) > 0 {
			for _, rr := range set {
				rr.Name = name
				r.put(&m.Answer, rr)
			}
			for _, s := range z.sigs[skey(wild, qt)] {
				s.Name = name
				r.put(&m.Answer, s)
			}
			if z.nsec3 {
				proof(coverN(next)...)
			} else {
				proof(coverN(name)...)
			}
			return
		}
		soa()
		if z.nsec3 {
			proof(matchN(ce)...)
			proof(coverN(next)...)
		} else {
			proof(coverN(name)...)
		}
		proof(matchN(wild)...)
		return
	}
	m.setRcode(rcodeNXDomain)
	soa()
	if z.nsec3 {
		proof(matchN(ce)...)
		proof(coverN(next)...)
		proof(coverN(wild)...)
	} else {
		proof(coverN(name)...)
		proof(coverN(wild)...)
	}
}

func soaData(zone string) []byte {
	d := append(mustNameWire("ns."+zone), mustNameWire("host."+zone)...)
	for _, v := range []uint32{1, 3600, 600, 86400, 300} {
		d = binary.BigEndian.AppendUint32(d, v)
	}
	return d
}

func dsFor(z *tZone, dt uint8) []byte {
	d, _ := dsDigest(z.name, z.ksk.rdata, dt)
	out := binary.BigEndian.AppendUint16(nil, z.ksk.tag)
	out = append(out, z.ksk.alg, dt)
	return append(out, d...)
}

func a4(s string) []byte { return ipv4(s) }

func slicesDeleteFunc(s [][]byte, f func([]byte) bool) [][]byte {
	var out [][]byte
	for _, x := range s {
		if !f(x) {
			out = append(out, x)
		}
	}
	return out
}

func ipv4(s string) []byte {
	var out []byte
	for _, p := range strings.Split(s, ".") {
		v := 0
		for _, c := range p {
			v = v*10 + int(c-'0')
		}
		out = append(out, byte(v))
	}
	return out
}

// newTestHierarchy builds the zones, signed at now.
//
//	.             P-256, NSEC
//	test.         RSA/SHA-256, NSEC
//	sec.test.     P-256, NSEC: www, v4only, *.wild, cname -> www.n3.test., dname -> n3.test.,
//	              a.b.c (b.c is an empty non-terminal), mx, and broken records:
//	              nosig (no RRSIG), tampered (changed after signing), badtag (key tag)
//	n3.test.      Ed25519, NSEC3 opt-out, 2 iterations, salt: www, *.w; child (unsigned, opt-out)
//	rsa.test.     RSA/SHA-512, NSEC3 no opt-out
//	p384.test.    P-384, NSEC
//	insec.test.   unsigned (no DS in test.)
//	expired.test. / future.test.  signatures outside their validity
//	mismatch.test. DS digest wrong;  unsup.test. DS and key of an unknown algorithm
//	iter.test.    NSEC3 with 150 iterations;  nowild.test. wildcard without proofs
func newTestHierarchy(t testing.TB, now time.Time) *tHier {
	h := &tHier{zones: map[string]*tZone{}, now: now}
	inc, exp := uint32(now.Add(-time.Hour).Unix()), uint32(now.Add(30*24*time.Hour).Unix())
	mk := func(name string, alg uint8, signed bool) *tZone {
		z := &tZone{name: mustNameWire(name), signed: signed, inc: inc, exp: exp}
		if signed {
			z.ksk, z.zsk = newTKey(t, alg, 257), newTKey(t, alg, 256)
		}
		z.add(name, dnsTypeSOA, 300, soaData(strings.TrimSuffix(name, ".")))
		z.add(name, dnsTypeNS, 3600, mustNameWire("ns."+strings.TrimPrefix(name, ".")))
		h.zones[nameKey(z.name)] = z
		return z
	}
	root := mk(".", algECDSAP256SHA256, true)
	tld := mk("test.", algRSASHA256, true)
	sec := mk("sec.test.", algECDSAP256SHA256, true)
	n3 := mk("n3.test.", algED25519, true)
	n3.nsec3, n3.optOut, n3.iter, n3.salt = true, true, 2, []byte{0xab, 0xcd}
	rsaz := mk("rsa.test.", algRSASHA512, true)
	rsaz.nsec3 = true
	p384 := mk("p384.test.", algECDSAP384SHA384, true)
	insec := mk("insec.test.", 0, false)
	child := mk("child.n3.test.", 0, false)
	expired := mk("expired.test.", algECDSAP256SHA256, true)
	expired.inc, expired.exp = uint32(now.Add(-40*24*time.Hour).Unix()), uint32(now.Add(-10*24*time.Hour).Unix())
	future := mk("future.test.", algECDSAP256SHA256, true)
	future.inc, future.exp = uint32(now.Add(10*24*time.Hour).Unix()), uint32(now.Add(40*24*time.Hour).Unix())
	mismatch := mk("mismatch.test.", algECDSAP256SHA256, true)
	unsup := mk("unsup.test.", 253, true)
	iter := mk("iter.test.", algECDSAP256SHA256, true)
	iter.nsec3, iter.iter = true, 150
	nowild := mk("nowild.test.", algECDSAP256SHA256, true)
	nowild.noProof = true

	for _, z := range []*tZone{sec, n3, rsaz, p384, insec, expired, future, mismatch, unsup, iter, nowild, child} {
		parent := root
		if strings.HasSuffix(nameKey(z.name), ".n3.test") {
			parent = n3
		} else if nameKey(z.name) != "test" {
			parent = tld
		}
		parent.add(namePresent(z.name), dnsTypeNS, 3600, mustNameWire("ns."+namePresent(z.name)))
		switch {
		case !z.signed:
		case z == mismatch:
			d := dsFor(z, 2)
			d[len(d)-1] ^= 0xff
			parent.add(namePresent(z.name), dnsTypeDS, 3600, d)
		default:
			parent.add(namePresent(z.name), dnsTypeDS, 3600, dsFor(z, 2))
		}
	}
	root.add("test.", dnsTypeNS, 3600, mustNameWire("ns.test."))
	root.add("test.", dnsTypeDS, 3600, dsFor(tld, 2))
	for _, z := range []*tZone{sec, n3, rsaz, p384, insec, expired, future, mismatch, unsup, iter, nowild, child} {
		zn := namePresent(z.name)
		z.add("www."+zn, dnsTypeA, 300, a4("192.0.2.10"))
	}
	sec.add("www.sec.test.", dnsTypeAAAA, 300, []byte{0x20, 1, 0xd, 0xb8, 15: 0x10})
	sec.add("v4only.sec.test.", dnsTypeA, 300, a4("198.51.100.20"))
	sec.add("*.wild.sec.test.", dnsTypeA, 300, a4("192.0.2.77"))
	sec.add("cname.sec.test.", dnsTypeCNAME, 300, mustNameWire("www.n3.test."))
	sec.add("dname.sec.test.", dnsTypeDNAME, 300, mustNameWire("n3.test."))
	sec.add("a.b.c.sec.test.", dnsTypeA, 300, a4("192.0.2.30"))
	sec.add("mx.sec.test.", dnsTypeMX, 300, append([]byte{0, 10}, mustNameWire("www.sec.test.")...))
	sec.add("nosig.sec.test.", dnsTypeA, 300, a4("192.0.2.40"))
	sec.add("tampered.sec.test.", dnsTypeA, 300, a4("192.0.2.41"))
	sec.add("badtag.sec.test.", dnsTypeA, 300, a4("192.0.2.42"))
	for _, l := range []string{"a", "b", "c", "d", "e", "f", "g", "h"} {
		rsaz.add(l+".rsa.test.", dnsTypeTXT, 300, []byte("\x01x"))
	}
	n3.add("*.w.n3.test.", dnsTypeA, 300, a4("192.0.2.88"))
	iter.add("*.w.iter.test.", dnsTypeA, 300, a4("192.0.2.89"))
	nowild.add("*.w.nowild.test.", dnsTypeA, 300, a4("192.0.2.90"))
	for _, z := range h.zones {
		z.finalize()
	}
	// break records after signing
	delete(sec.sigs, skey(mustNameWire("nosig.sec.test."), dnsTypeA))
	k := skey(mustNameWire("tampered.sec.test."), dnsTypeA)
	sec.sets[k] = []dnsRR{{Name: sec.sets[k][0].Name, Type: dnsTypeA, Class: 1, TTL: 300, Data: a4("203.0.113.66")}}
	k = skey(mustNameWire("badtag.sec.test."), dnsTypeA)
	s := sec.sigs[k][0]
	s.Data = append([]byte(nil), s.Data...)
	s.Data[16] ^= 0x55
	sec.sigs[k] = []dnsRR{s}
	return h
}
