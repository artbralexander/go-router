package main

// DNSSEC validation in the DNS forwarder (RFC 4033, 4034, 4035, 5155, 6840,
// 8624, 9276). The forwarder asks its upstream servers with DO and CD set, and
// checks what comes back itself: the chain of DS and DNSKEY records from a
// trust anchor (the IANA root KSKs unless configured otherwise) down to the
// zone that signed each RRset, fetched through the same upstream servers; the
// RRSIGs, with their validity windows; and the NSEC or NSEC3 proofs of
// negative and wildcard answers. A result is secure (AD for clients that ask
// with DO or AD), insecure (an unsigned delegation, an unsupported algorithm,
// opt-out, a negative trust anchor), indeterminate (no trust anchor above the
// name) or bogus (SERVFAIL, with an extended error, RFC 8914). The codecs and
// cryptography are in dns_dnssec_msg.go; docs/dns.md#dnssec describes it.

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"
	"sync"
	"sync/atomic"
	"time"
)

type secState uint8

const (
	secNone secState = iota // not validated (validation off, CD, local answers)
	secSecure
	secInsecure
	secIndeterminate
	secBogus
)

func (s secState) String() string {
	return [...]string{"unvalidated", "secure", "insecure", "indeterminate", "bogus"}[s]
}

// Extended DNS error codes (RFC 8914 section 4).
const (
	edeUnsupportedAlg    = 1
	edeUnsupportedDigest = 2
	edeBogus             = 6
	edeSigExpired        = 7
	edeSigNotYetValid    = 8
	edeDNSKEYMissing     = 9
	edeRRSIGsMissing     = 10
	edeNSECMissing       = 12
	edeNoReachable       = 22
	edeNSEC3Iterations   = 27
	ednsOptionEDE        = 15
)

var (
	dnssecMaxFetches = 64               // DS and DNSKEY lookups for one answer
	dnssecMaxIter    = 100              // NSEC3 iterations above this: insecure (RFC 9276 3.2)
	dnssecBogusTTL   = 30 * time.Second // how long a bogus result is remembered
	dnssecMaxZoneTTL = time.Hour        // how long a zone's keys are trusted without a fresh look
	dnssecZoneCache  = 4096             // entries of the zone cache
)

type secResult struct {
	state secState
	why   string
	ede   uint16
	ttl   uint32 // cap for the records' TTLs; 0: none
}

// combine keeps the worst state: bogus, then insecure or indeterminate, then secure.
func (a secResult) combine(b secResult) secResult {
	out := a
	if b.state > a.state || a.state == secNone {
		out = b
	}
	switch {
	case a.ttl == 0:
		out.ttl = b.ttl
	case b.ttl == 0:
		out.ttl = a.ttl
	default:
		out.ttl = min(a.ttl, b.ttl)
	}
	return out
}

type dnssecStats struct {
	secure, insecure, indeterminate, bogus, fetches, fetchFailures, retries, cacheBogus atomic.Uint64
}

// secZone is what the validator knows about a zone or a name on the way to one.
type secZone struct {
	name  []byte // lower-case wire name of the zone
	state secState
	keys  []dnskeyRec // the zone's keys when secure
	why   string
	ede   uint16
	exp   time.Time
}

func (z *secZone) result() secResult { return secResult{state: z.state, why: z.why, ede: z.ede} }

// cut kinds: what the DS lookup for a name below a secure zone found.
const (
	cutSecure   = iota // a signed delegation: the child's keys are known
	cutNone            // no zone cut here: the name is in the parent zone
	cutInsecure        // an unsigned delegation, or unsupported algorithms
	cutBogus
	cutNX // the name does not exist
)

type secCut struct {
	kind int
	zone *secZone
	exp  time.Time
}

type secCache struct {
	mu sync.Mutex
	m  map[string]any // view|name -> *secZone (anchors) or secCut
}

func (c *secCache) get(k string, now time.Time) (any, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	v, ok := c.m[k]
	if !ok {
		return nil, false
	}
	var exp time.Time
	switch x := v.(type) {
	case *secZone:
		exp = x.exp
	case secCut:
		exp = x.exp
	}
	if !now.Before(exp) {
		delete(c.m, k)
		return nil, false
	}
	return v, true
}

func (c *secCache) put(k string, v any) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.m == nil || len(c.m) >= dnssecZoneCache {
		c.m = map[string]any{}
	}
	c.m[k] = v
}

func (c *secCache) clear() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	n := len(c.m)
	c.m = nil
	return n
}

func (c *secCache) len() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.m)
}

// secRun validates one answer: the fetches it makes and, for the test command,
// a trace of what it found.
type secRun struct {
	d       *DNSServer
	p       *dnsPlan
	v       viewSel
	ctx     context.Context
	ups     []*dnsUpstream
	now     time.Time
	fetches int
	fresh   bool // no caches (the test command)
	trace   *[]string
}

func (r *secRun) tracef(format string, a ...any) {
	if r.trace != nil {
		*r.trace = append(*r.trace, fmt.Sprintf(format, a...))
	}
}

func showName(w []byte) string { return namePresent(w) + "." }

// fetch asks the upstream servers for a record with DO and CD set, through the
// cache (raw answers, kept apart from the answers given to clients).
func (r *secRun) fetch(name []byte, qtype uint16) (*dnsMsg, error) {
	key := dnsCacheKey{View: r.v.key, Name: nameKey(name), Type: qtype, Class: dnsClassIN, DO: true, CD: true, Raw: true}
	if !r.fresh {
		if e := r.d.cache.get(key, r.now, false); e != nil {
			return e.agedCopy(r.now), nil
		}
	}
	r.fetches++
	if r.fetches > dnssecMaxFetches {
		return nil, errors.New("too many DNSSEC lookups for one answer")
	}
	r.d.sec.fetches.Add(1)
	q := &dnsMsg{ID: newQueryID(), Flags: dnsFlagRD | dnsFlagCD, QName: name, QType: qtype, QClass: dnsClassIN, HasQ: true,
		EDNS: &dnsEDNS{Size: dnsEDNSSize, DO: true}}
	if len(r.ups) == 0 {
		r.d.sec.fetchFailures.Add(1)
		return nil, errors.New("no upstream server")
	}
	resp, from := r.d.ask(r.ctx, r.p, r.ups, q)
	if resp == nil {
		r.d.sec.fetchFailures.Add(1)
		return nil, errors.New("no upstream server answered")
	}
	if rc := resp.rcode(); rc != rcodeOK && rc != rcodeNXDomain {
		r.d.sec.fetchFailures.Add(1)
		return nil, fmt.Errorf("%s answered %s", from, dnsRcodeString(rc))
	}
	resp.EDNS = nil
	resp.Extra = slices.DeleteFunc(resp.Extra, func(rr dnsRR) bool { return rr.Type == dnsTypeTSIG || rr.Type == dnsTypeOPT })
	r.tracef("  lookup %s %s from %s: %s, %d answer and %d authority records", showName(name), dnsTypeString(qtype), from,
		dnsRcodeString(resp.rcode()), len(resp.Answer), len(resp.Auth))
	c := r.p.cfg
	if ttl, neg, ok := cacheTTLs(resp, uint32(c.MinTTL), uint32(c.MaxTTL), uint32(c.NegativeTTL)); ok && ttl > 0 && !r.fresh {
		r.d.cache.put(key, resp, r.now, time.Duration(ttl)*time.Second, neg)
	}
	return resp.clone(), nil
}

// rrsetOf collects the records of a name and type.
func rrsetOf(rrs []dnsRR, name []byte, typ uint16) []dnsRR {
	var out []dnsRR
	for _, rr := range rrs {
		if rr.Type == typ && rr.Class == dnsClassIN && nameEqual(rr.Name, name) {
			out = append(out, rr)
		}
	}
	return out
}

// sigsFor are the parsed RRSIGs of a name that cover a type.
func sigsFor(rrs []dnsRR, name []byte, typ uint16) []rrsigRec {
	var out []rrsigRec
	for _, rr := range rrs {
		if rr.Type != dnsTypeRRSIG || !nameEqual(rr.Name, name) || len(rr.Data) < 2 || uint16(rr.Data[0])<<8|uint16(rr.Data[1]) != typ {
			continue
		}
		if s, err := parseRRSIG(rr.Data); err == nil {
			out = append(out, s)
		}
	}
	return out
}

// sigWindow checks an RRSIG's validity period, allowing a clock skew of a
// tenth of the period (at least a minute, at most an hour).
func (r *secRun) sigWindow(s rrsigRec) (uint32, string, uint16) {
	now := uint32(r.now.Unix())
	period := s.Exp - s.Inc
	skew := min(max(period/10, 60), 3600)
	if int32(period) < 0 {
		return 0, "signature expires before its inception", edeBogus
	}
	if !serialLE(s.Inc, now+skew) {
		return 0, fmt.Sprintf("signature not valid before %s", time.Unix(int64(s.Inc), 0).UTC().Format(time.RFC3339)), edeSigNotYetValid
	}
	if !serialLE(now-skew, s.Exp) {
		return 0, fmt.Sprintf("signature expired at %s", time.Unix(int64(s.Exp), 0).UTC().Format(time.RFC3339)), edeSigExpired
	}
	left := s.Exp - now
	if int32(left) < 0 {
		left = 0
	}
	return max(left, 1), "", 0
}

// verifySet checks an RRset against the RRSIGs made with the keys of a secure
// zone. It returns the labels field of the signature that verified.
func (r *secRun) verifySet(set []dnsRR, sigs []rrsigRec, z *secZone) (secResult, int) {
	what := showName(set[0].Name) + " " + dnsTypeString(set[0].Type)
	best := secResult{state: secBogus, why: "no RRSIG by " + showName(z.name) + " for " + what, ede: edeRRSIGsMissing}
	rank := 0
	fail := func(why string, ede uint16, rk int) {
		if rk > rank {
			rank, best = rk, secResult{state: secBogus, why: what + ": " + why, ede: ede}
		}
	}
	for _, s := range sigs {
		switch {
		case !nameEqual(s.Signer, z.name):
			fail("signed by "+showName(s.Signer)+", not by the zone "+showName(z.name), edeBogus, 1)
			continue
		case !dnssecAlgSupported(s.Alg):
			fail("signature algorithm "+dnssecAlgName(s.Alg)+" not supported", edeUnsupportedAlg, 1)
			continue
		case int(s.Labels) > labelCount(set[0].Name):
			fail("RRSIG labels field larger than the owner name", edeBogus, 2)
			continue
		}
		ttl, why, ede := r.sigWindow(s)
		if why != "" {
			fail(why, ede, 4)
			continue
		}
		var keyFound bool
		for _, k := range z.keys {
			if k.Tag != s.Tag || k.Alg != s.Alg {
				continue
			}
			keyFound = true
			if err := verifyRRSIG(k, s, signedData(s, set)); err != nil {
				fail(fmt.Sprintf("signature by key %d does not verify (%v)", s.Tag, err), edeBogus, 5)
				continue
			}
			ttl = min(ttl, s.OrigTTL)
			for _, rr := range set {
				ttl = min(ttl, rr.TTL)
			}
			r.tracef("  %s: RRSIG by %s key %d (%s) verified", what, showName(z.name), s.Tag, dnssecAlgName(s.Alg))
			return secResult{state: secSecure, ttl: max(ttl, 1)}, int(s.Labels)
		}
		if !keyFound {
			fail(fmt.Sprintf("no DNSKEY with tag %d and algorithm %s in %s", s.Tag, dnssecAlgName(s.Alg), showName(z.name)), edeDNSKEYMissing, 3)
		}
	}
	return best, 0
}

// ---------------------------------------------------------------- the chain of trust

func (r *secRun) cacheKey(kind string, name []byte) string {
	return kind + "|" + r.v.key + "|" + nameKey(name)
}

func (r *secRun) expiry(ttl uint32) time.Time {
	d := time.Duration(ttl) * time.Second
	return r.now.Add(min(max(d, 5*time.Second), dnssecMaxZoneTTL))
}

// zoneFor walks from the trust anchor above a name down to the zone that holds
// it, and returns that zone: secure with its keys, or why it is not.
func (r *secRun) zoneFor(target []byte) *secZone {
	tname := nameKey(target)
	if n, ok := r.p.sec.ntaFor(tname); ok {
		return &secZone{name: lowerWire(target), state: secInsecure, why: "under the negative trust anchor " + n}
	}
	a := r.p.sec.anchorFor(tname)
	if a == nil {
		return &secZone{name: lowerWire(target), state: secIndeterminate, why: "no trust anchor above " + showName(target)}
	}
	z := r.anchorZone(a)
	if z.state != secSecure {
		return z
	}
	ls := wireLabels(lowerWire(target))
	have := nlabels(a.zone)
	for n := have + 1; n <= len(ls); n++ {
		child := wireSuffix(lowerWire(target), n)
		c := r.delegation(z, child)
		switch c.kind {
		case cutSecure:
			z = c.zone
		case cutNone:
		case cutNX:
			return z
		default:
			return c.zone
		}
	}
	return z
}

// anchorZone is the trust anchor's zone with its keys.
func (r *secRun) anchorZone(a *dnssecAnchorSet) *secZone {
	k := r.cacheKey("anchor", a.zone)
	if !r.fresh {
		if v, ok := r.d.secZones.get(k, r.now); ok {
			return v.(*secZone)
		}
	}
	r.tracef("trust anchor %s: %d DS, %d DNSKEY", showName(a.zone), len(a.ds), len(a.keys))
	z := r.keysFromDS(a.zone, a.ds, a.keys)
	if z.state == secBogus && z.ede == edeNoReachable {
		return z // an upstream failure: ask again next time
	}
	if !r.fresh {
		r.d.secZones.put(k, z)
	}
	return z
}

// keysFromDS fetches a zone's DNSKEY RRset and checks that a key matching one of
// the DS records (or one of the trusted keys) signed it.
func (r *secRun) keysFromDS(zone []byte, ds []dsRec, trusted []dnskeyRec) *secZone {
	z := &secZone{name: lowerWire(zone), state: secBogus, ede: edeDNSKEYMissing, exp: r.now.Add(dnssecBogusTTL)}
	// RFC 4509 3: SHA-1 digests count only when nothing better is offered
	better := slices.ContainsFunc(ds, func(d dsRec) bool { return d.DigestType == 2 || d.DigestType == 4 })
	var usable []dsRec
	for _, d := range ds {
		if dnssecAlgSupported(d.Alg) && dsDigestSupported(d.DigestType) && !(better && d.DigestType == 1) {
			usable = append(usable, d)
		}
	}
	var usableKeys []dnskeyRec
	for _, k := range trusted {
		if dnssecAlgSupported(k.Alg) {
			usableKeys = append(usableKeys, k)
		}
	}
	if len(usable) == 0 && len(usableKeys) == 0 {
		z.state, z.exp = secInsecure, r.now.Add(dnssecMaxZoneTTL)
		z.why, z.ede = showName(zone)+": no DS record with a supported algorithm and digest", edeUnsupportedAlg
		if len(ds) > 0 && slices.ContainsFunc(ds, func(d dsRec) bool { return dnssecAlgSupported(d.Alg) }) {
			z.ede = edeUnsupportedDigest
		}
		r.tracef("  %s", z.why)
		return z
	}
	m, err := r.fetch(zone, dnsTypeDNSKEY)
	if err != nil {
		z.why, z.ede = fmt.Sprintf("DNSKEY lookup for %s failed: %v", showName(zone), err), edeNoReachable
		r.tracef("  %s", z.why)
		return z
	}
	set := rrsetOf(m.Answer, zone, dnsTypeDNSKEY)
	if len(set) == 0 {
		z.why = "no DNSKEY records for " + showName(zone)
		r.tracef("  %s", z.why)
		return z
	}
	var keys []dnskeyRec
	for _, rr := range set {
		if k, err := parseDNSKEY(rr.Data); err == nil {
			keys = append(keys, k)
		}
	}
	sigs := sigsFor(m.Answer, zone, dnsTypeDNSKEY)
	var entry []dnskeyRec // the keys the parent or the anchor vouches for
	for _, k := range keys {
		if !dnssecAlgSupported(k.Alg) || k.Flags&dnskeyFlagZone == 0 || k.Proto != 3 {
			continue
		}
		for _, d := range usable {
			if d.Tag == k.Tag && d.Alg == k.Alg {
				if dg, ok := dsDigest(zone, k.Data, d.DigestType); ok && bytes.Equal(dg, d.Digest) {
					entry = append(entry, k)
					break
				}
			}
		}
		for _, t := range usableKeys {
			if bytes.Equal(t.Data, k.Data) {
				entry = append(entry, k)
			}
		}
	}
	if len(entry) == 0 {
		z.why, z.ede = "no DNSKEY of "+showName(zone)+" matches its DS records or trust anchor (DS mismatch)", edeDNSKEYMissing
		r.tracef("  %s", z.why)
		return z
	}
	cand := &secZone{name: z.name, keys: entry}
	res, _ := r.verifySet(set, sigs, cand)
	if res.state != secSecure {
		z.why, z.ede = res.why, res.ede
		r.tracef("  DNSKEY of %s not trusted: %s", showName(zone), res.why)
		return z
	}
	z.state, z.why, z.ede = secSecure, "", 0
	for _, k := range keys {
		if k.zoneKey() {
			z.keys = append(z.keys, k)
		}
	}
	z.exp = r.expiry(res.ttl)
	tags := ""
	for _, k := range z.keys {
		tags += fmt.Sprintf(" %d/%s", k.Tag, dnssecAlgName(k.Alg))
	}
	r.tracef("zone %s secure, keys:%s", showName(zone), tags)
	return z
}

// delegation finds out whether child, a name one label below a name in the
// secure zone z, starts a zone of its own.
func (r *secRun) delegation(z *secZone, child []byte) secCut {
	k := r.cacheKey("cut", child)
	if !r.fresh {
		if v, ok := r.d.secZones.get(k, r.now); ok {
			return v.(secCut)
		}
	}
	c := r.findCut(z, child)
	if c.zone != nil && c.zone.ede == edeNoReachable {
		return c
	}
	if !r.fresh {
		r.d.secZones.put(k, c)
	}
	return c
}

func (r *secRun) findCut(z *secZone, child []byte) secCut {
	bogus := func(why string, ede uint16) secCut {
		r.tracef("  %s: %s", showName(child), why)
		return secCut{kind: cutBogus, zone: &secZone{name: child, state: secBogus, why: why, ede: ede}, exp: r.now.Add(dnssecBogusTTL)}
	}
	m, err := r.fetch(child, dnsTypeDS)
	if err != nil {
		return bogus("DS lookup failed: "+err.Error(), edeNoReachable)
	}
	if set := rrsetOf(m.Answer, child, dnsTypeDS); len(set) > 0 {
		res, _ := r.verifySet(set, sigsFor(m.Answer, child, dnsTypeDS), z)
		if res.state != secSecure {
			return bogus("DS RRset: "+res.why, res.ede)
		}
		var ds []dsRec
		for _, rr := range set {
			if d, err := parseDS(rr.Data); err == nil {
				ds = append(ds, d)
			}
		}
		cz := r.keysFromDS(child, ds, nil)
		exp := cz.exp
		if cz.state == secSecure {
			if dsExp := r.expiry(res.ttl); dsExp.Before(exp) {
				exp = dsExp
			}
			return secCut{kind: cutSecure, zone: cz, exp: exp}
		}
		if cz.state == secInsecure {
			return secCut{kind: cutInsecure, zone: cz, exp: exp}
		}
		return secCut{kind: cutBogus, zone: cz, exp: r.now.Add(dnssecBogusTTL)}
	}
	if len(rrsetOf(m.Answer, child, dnsTypeCNAME)) > 0 {
		return secCut{kind: cutNone, exp: r.expiry(300)}
	}
	den := r.denial(z, m, child, dnsTypeDS, m.rcode() == rcodeNXDomain)
	exp := r.expiry(den.ttl)
	switch den.kind {
	case denNoData:
		if den.hasNS {
			why := showName(child) + " is an unsigned delegation (no DS)"
			r.tracef("  %s", why)
			return secCut{kind: cutInsecure, zone: &secZone{name: child, state: secInsecure, why: why}, exp: exp}
		}
		r.tracef("  %s: no zone cut", showName(child))
		return secCut{kind: cutNone, exp: exp}
	case denNX:
		r.tracef("  %s does not exist", showName(child))
		return secCut{kind: cutNX, exp: exp}
	case denOptOut, denInsecure:
		why := showName(child) + ": " + den.why
		r.tracef("  %s", why)
		return secCut{kind: cutInsecure, zone: &secZone{name: child, state: secInsecure, why: why, ede: den.ede}, exp: exp}
	}
	return bogus("no proof that the DS record is absent: "+den.why, den.ede)
}

// ---------------------------------------------------------------- denial of existence

const (
	denBogus    = iota
	denNoData   // the name exists without the type
	denNX       // the name does not exist
	denOptOut   // an NSEC3 opt-out span: insecure
	denInsecure // NSEC3 with too many iterations
)

type secDenial struct {
	kind  int
	hasNS bool // NODATA at a delegation point (insecure delegation)
	why   string
	ede   uint16
	ttl   uint32
}

type nsecEntry struct {
	owner []byte
	rec   nsecRec
}

type nsec3Entry struct {
	hash []byte
	rec  nsec3Rec
}

// proofRecords collects the NSEC and NSEC3 records of the authority section that
// the zone z signed.
func (r *secRun) proofRecords(z *secZone, m *dnsMsg) (nsecs []nsecEntry, n3 []nsec3Entry, ttl uint32, why string) {
	seen := map[string]bool{}
	for _, rr := range m.Auth {
		if rr.Type != dnsTypeNSEC && rr.Type != dnsTypeNSEC3 {
			continue
		}
		k := nameKey(rr.Name) + "/" + dnsTypeString(rr.Type)
		if seen[k] {
			continue
		}
		seen[k] = true
		if !isSubdomain(rr.Name, z.name) {
			continue
		}
		set := rrsetOf(m.Auth, rr.Name, rr.Type)
		res, _ := r.verifySet(set, sigsFor(m.Auth, rr.Name, rr.Type), z)
		if res.state != secSecure {
			why = res.why
			continue
		}
		if ttl == 0 || res.ttl < ttl {
			ttl = res.ttl
		}
		if rr.Type == dnsTypeNSEC {
			if x, err := parseNSEC(set[0].Data); err == nil {
				nsecs = append(nsecs, nsecEntry{owner: lowerWire(rr.Name), rec: x})
			}
			continue
		}
		x, err := parseNSEC3(set[0].Data)
		h, ok := nsec3OwnerHash(rr.Name)
		parent := wireSuffix(rr.Name, nlabels(rr.Name)-1)
		if err != nil || !ok || x.Hash != 1 || x.Flags&^nsec3FlagOptOut != 0 || !nameEqual(parent, z.name) || len(h) != len(x.Next) {
			continue // RFC 5155 8.1, 8.2: unknown hash or flags: ignored
		}
		n3 = append(n3, nsec3Entry{hash: h, rec: x})
	}
	return
}

// denial checks the proof that name has no record of qtype (nx false) or does
// not exist (nx true), made by the secure zone z.
func (r *secRun) denial(z *secZone, m *dnsMsg, name []byte, qtype uint16, nx bool) secDenial {
	nsecs, n3, ttl, why := r.proofRecords(z, m)
	for _, rr := range m.Auth {
		if rr.Type == dnsTypeSOA && (ttl == 0 || rr.TTL < ttl) {
			ttl = rr.TTL
		}
	}
	var d secDenial
	switch {
	case len(nsecs) > 0:
		d = nsecDenial(z, nsecs, lowerWire(name), qtype, nx)
	case len(n3) > 0:
		for _, e := range n3 {
			if int(e.rec.Iter) > dnssecMaxIter {
				d = secDenial{kind: denInsecure, why: fmt.Sprintf("NSEC3 with %d iterations (more than %d, RFC 9276)", e.rec.Iter, dnssecMaxIter), ede: edeNSEC3Iterations}
				d.ttl = ttl
				return d
			}
		}
		d = nsec3Denial(z, n3, lowerWire(name), qtype, nx)
	default:
		if why == "" {
			why = "no NSEC or NSEC3 records"
		}
		return secDenial{kind: denBogus, why: why, ede: edeNSECMissing}
	}
	d.ttl = ttl
	if d.kind == denBogus && d.ede == 0 {
		d.ede = edeNSECMissing
	}
	what := map[int]string{denBogus: "no valid proof: " + d.why, denNoData: "no " + dnsTypeString(qtype) + " records (proven)",
		denNX: "does not exist (proven)", denOptOut: d.why, denInsecure: d.why}[d.kind]
	r.tracef("  %s %s: %s", showName(name), dnsTypeString(qtype), what)
	return d
}

// nsecCovers reports owner < name < next in canonical order (the last NSEC of
// a zone wraps around to the apex).
func nsecCovers(owner, next, name []byte) bool {
	if canonCompare(owner, name) >= 0 {
		return false
	}
	return canonCompare(name, next) < 0 || canonCompare(next, owner) <= 0
}

func nsecDenial(z *secZone, nsecs []nsecEntry, name []byte, qtype uint16, nx bool) secDenial {
	match := func(n []byte) *nsecEntry {
		for i := range nsecs {
			if nameEqual(nsecs[i].owner, n) {
				return &nsecs[i]
			}
		}
		return nil
	}
	cover := func(n []byte) *nsecEntry {
		for i := range nsecs {
			e := &nsecs[i]
			if !nsecCovers(e.owner, e.rec.Next, n) {
				continue
			}
			// a delegation or DNAME above the name proves nothing below it (RFC 6840 4.1)
			if isSubdomain(n, e.owner) && (typeBitmapHas(e.rec.Types, dnsTypeNS) && !typeBitmapHas(e.rec.Types, dnsTypeSOA) ||
				typeBitmapHas(e.rec.Types, dnsTypeDNAME)) {
				continue
			}
			return e
		}
		return nil
	}
	encloser := func(e *nsecEntry) []byte {
		a, b := commonAncestor(name, e.owner), commonAncestor(name, e.rec.Next)
		if labelCount(b) > labelCount(a) {
			a = b
		}
		return a
	}
	noType := func(e *nsecEntry) bool {
		return !typeBitmapHas(e.rec.Types, qtype) && !typeBitmapHas(e.rec.Types, dnsTypeCNAME)
	}
	if e := match(name); e != nil {
		if nx {
			return secDenial{why: "NXDOMAIN, but an NSEC record shows the name exists"}
		}
		if !noType(e) {
			return secDenial{why: "the NSEC record lists " + typeBitmapString(e.rec.Types)}
		}
		ns, soa := typeBitmapHas(e.rec.Types, dnsTypeNS), typeBitmapHas(e.rec.Types, dnsTypeSOA)
		if qtype == dnsTypeDS && soa {
			return secDenial{why: "the NSEC record for DS comes from the child zone"}
		}
		if qtype != dnsTypeDS && ns && !soa {
			return secDenial{why: "the NSEC record comes from the parent side of a delegation"}
		}
		return secDenial{kind: denNoData, hasNS: ns && !soa}
	}
	c := cover(name)
	if c == nil {
		return secDenial{why: "no NSEC record covers " + showName(name)}
	}
	if !nx && isSubdomain(c.rec.Next, name) && !nameEqual(c.rec.Next, name) {
		return secDenial{kind: denNoData} // an empty non-terminal
	}
	ce := encloser(c)
	wild := wirePrepend("*", ce)
	if nx {
		if match(wild) != nil {
			return secDenial{why: "NXDOMAIN, but the wildcard " + showName(wild) + " exists"}
		}
		if cover(wild) == nil {
			return secDenial{why: "no NSEC record proves the wildcard " + showName(wild) + " absent"}
		}
		return secDenial{kind: denNX}
	}
	if w := match(wild); w != nil && noType(w) {
		return secDenial{kind: denNoData} // wildcard NODATA (RFC 4035 3.1.3.4)
	}
	return secDenial{why: "no NSEC record proves NODATA for " + showName(name)}
}

type nsec3Set struct {
	zone []byte
	recs []nsec3Entry
	memo map[string][]byte
}

func (s *nsec3Set) hash(n []byte) []byte {
	k := string(lowerWire(n))
	if h, ok := s.memo[k]; ok {
		return h
	}
	r := s.recs[0].rec // every NSEC3 of a zone uses the zone's parameters
	h := nsec3Hash(n, r.Salt, r.Iter)
	s.memo[k] = h
	return h
}

func (s *nsec3Set) match(n []byte) *nsec3Entry {
	h := s.hash(n)
	for i := range s.recs {
		if bytes.Equal(s.recs[i].hash, h) {
			return &s.recs[i]
		}
	}
	return nil
}

func (s *nsec3Set) cover(n []byte) *nsec3Entry {
	h := s.hash(n)
	for i := range s.recs {
		e := &s.recs[i]
		o, nx := e.hash, e.rec.Next
		wrap := bytes.Compare(nx, o) <= 0 // the last NSEC3 of the zone
		if bytes.Compare(o, h) < 0 && (bytes.Compare(h, nx) < 0 || wrap) || wrap && bytes.Compare(h, nx) < 0 {
			return e
		}
	}
	return nil
}

// closestEncloser finds the closest provable encloser of name and the next
// closer name below it (RFC 5155 8.3).
func (s *nsec3Set) closestEncloser(name []byte) (ce, next []byte, ok bool) {
	n := nlabels(name)
	for k := n - 1; k >= nlabels(s.zone); k-- {
		a := wireSuffix(name, k)
		if e := s.match(a); e != nil {
			// a delegation's NSEC3 cannot be a closest encloser for names below it
			if typeBitmapHas(e.rec.Types, dnsTypeNS) && !typeBitmapHas(e.rec.Types, dnsTypeSOA) || typeBitmapHas(e.rec.Types, dnsTypeDNAME) {
				return nil, nil, false
			}
			return a, wireSuffix(name, k+1), true
		}
	}
	return nil, nil, false
}

func nsec3Denial(z *secZone, recs []nsec3Entry, name []byte, qtype uint16, nx bool) secDenial {
	s := &nsec3Set{zone: z.name, recs: recs, memo: map[string][]byte{}}
	noType := func(e *nsec3Entry) bool {
		return !typeBitmapHas(e.rec.Types, qtype) && !typeBitmapHas(e.rec.Types, dnsTypeCNAME)
	}
	if e := s.match(name); e != nil {
		if nx {
			return secDenial{why: "NXDOMAIN, but an NSEC3 record shows the name exists"}
		}
		if !noType(e) {
			return secDenial{why: "the NSEC3 record lists " + typeBitmapString(e.rec.Types)}
		}
		ns, soa := typeBitmapHas(e.rec.Types, dnsTypeNS), typeBitmapHas(e.rec.Types, dnsTypeSOA)
		if qtype != dnsTypeDS && ns && !soa {
			return secDenial{why: "the NSEC3 record comes from the parent side of a delegation"}
		}
		return secDenial{kind: denNoData, hasNS: ns && !soa}
	}
	ce, next, ok := s.closestEncloser(name)
	if !ok {
		return secDenial{why: "no closest encloser proof for " + showName(name)}
	}
	c := s.cover(next)
	if c == nil {
		return secDenial{why: "no NSEC3 record covers the next closer name " + showName(next)}
	}
	optOut := c.rec.Flags&nsec3FlagOptOut != 0
	wild := wirePrepend("*", ce)
	if nx {
		if s.match(wild) != nil {
			return secDenial{why: "NXDOMAIN, but the wildcard " + showName(wild) + " exists"}
		}
		if s.cover(wild) == nil {
			return secDenial{why: "no NSEC3 record proves the wildcard " + showName(wild) + " absent"}
		}
		if optOut {
			return secDenial{kind: denOptOut, why: "in an NSEC3 opt-out span (unsigned delegations possible)"}
		}
		return secDenial{kind: denNX}
	}
	if qtype == dnsTypeDS {
		if optOut {
			return secDenial{kind: denOptOut, why: "in an NSEC3 opt-out span: an unsigned delegation"}
		}
		return secDenial{why: "no NSEC3 record for " + showName(name) + " and no opt-out"}
	}
	if w := s.match(wild); w != nil && noType(w) {
		return secDenial{kind: denNoData}
	}
	return secDenial{why: "no NSEC3 record proves NODATA for " + showName(name)}
}

// wildcardProof checks that an answer expanded from the wildcard at ce was
// needed: the name itself does not exist (RFC 4035 5.3.4, RFC 5155 8.8).
func (r *secRun) wildcardProof(z *secZone, m *dnsMsg, name, ce []byte) bool {
	nsecs, n3, _, _ := r.proofRecords(z, m)
	name = lowerWire(name)
	for _, e := range nsecs {
		if nsecCovers(e.owner, e.rec.Next, name) {
			return true
		}
	}
	if len(n3) > 0 {
		s := &nsec3Set{zone: z.name, recs: n3, memo: map[string][]byte{}}
		next := wireSuffix(name, nlabels(ce)+1)
		return s.cover(next) != nil
	}
	return false
}

// ---------------------------------------------------------------- answers

// validate checks a response for qname/qtype and returns its state. It caps
// the records' TTLs at what the signatures allow.
func (r *secRun) validate(m *dnsMsg, qname []byte, qtype uint16) secResult {
	if n, ok := r.p.sec.ntaFor(nameKey(qname)); ok {
		return secResult{state: secInsecure, why: "under the negative trust anchor " + n}
	}
	if r.v.view != nil && r.v.view.DNSSECInsecure {
		return secResult{state: secInsecure, why: "view " + r.v.key + " is not validated (dns dnssec insecure)"}
	}
	res := secResult{}
	cur := lowerWire(qname)
	for hop := 0; ; hop++ {
		if hop > 16 {
			return secResult{state: secBogus, why: "CNAME chain too long", ede: edeBogus}
		}
		if qtype != dnsTypeDNAME {
			if o, target, ok := r.dnameStep(m, cur); ok {
				res = res.combine(r.answerSet(m, rrsetOf(m.Answer, o, dnsTypeDNAME), o))
				if target == nil {
					return res.combine(secResult{state: secBogus, why: "DNAME substitution too long", ede: edeBogus})
				}
				if cn := rrsetOf(m.Answer, cur, dnsTypeCNAME); len(cn) > 0 && !nameEqual(cn[0].Data, target) {
					return res.combine(secResult{state: secBogus, why: "CNAME does not match the DNAME", ede: edeBogus})
				}
				r.tracef("%s: DNAME at %s -> %s", showName(cur), showName(o), showName(target))
				cur = lowerWire(target)
				continue
			}
		}
		if qtype == dnsTypeANY {
			types := map[uint16]bool{}
			for _, rr := range m.Answer {
				if nameEqual(rr.Name, cur) && rr.Type != dnsTypeRRSIG {
					types[rr.Type] = true
				}
			}
			if len(types) > 0 {
				for t := range types {
					res = res.combine(r.answerSet(m, rrsetOf(m.Answer, cur, t), cur))
				}
				return res
			}
		} else if set := rrsetOf(m.Answer, cur, qtype); len(set) > 0 {
			return res.combine(r.answerSet(m, set, cur))
		}
		if qtype != dnsTypeCNAME {
			if set := rrsetOf(m.Answer, cur, dnsTypeCNAME); len(set) > 0 {
				res = res.combine(r.answerSet(m, set, cur))
				if res.state == secBogus {
					return res
				}
				target, _, err := readWireName(set[0].Data, 0)
				if err != nil {
					return res.combine(secResult{state: secBogus, why: "bad CNAME", ede: edeBogus})
				}
				r.tracef("%s: CNAME -> %s", showName(cur), showName(target))
				cur = lowerWire(target)
				continue
			}
		}
		return res.combine(r.negative(m, cur, qtype))
	}
}

// chase completes a CNAME chain that the upstream left unfinished (an
// authoritative server does not follow a CNAME into another zone): without the
// target's records or its denial proof the answer could not be validated.
func (r *secRun) chase(m *dnsMsg, qname []byte, qtype uint16) {
	if qtype == dnsTypeCNAME || qtype == dnsTypeANY {
		return
	}
	for i := 0; i < 8 && m.rcode() == rcodeOK && len(m.Auth) == 0; i++ {
		cur := lowerWire(qname)
		for hop := 0; hop < 16; hop++ {
			cn := rrsetOf(m.Answer, cur, dnsTypeCNAME)
			if len(cn) == 0 {
				break
			}
			t, _, err := readWireName(cn[0].Data, 0)
			if err != nil {
				return
			}
			cur = lowerWire(t)
		}
		if nameEqual(cur, qname) || len(rrsetOf(m.Answer, cur, qtype)) > 0 {
			return
		}
		more, err := r.fetch(cur, qtype)
		if err != nil {
			return
		}
		r.tracef("%s: CNAME target fetched separately", showName(cur))
		m.Answer = append(m.Answer, more.Answer...)
		m.Auth = more.Auth
		m.setRcode(more.rcode())
	}
}

// dnameStep finds a DNAME above cur in the answer and the name it maps cur to.
func (r *secRun) dnameStep(m *dnsMsg, cur []byte) (owner, target []byte, ok bool) {
	for _, rr := range m.Answer {
		if rr.Type != dnsTypeDNAME || !isSubdomain(cur, rr.Name) || nameEqual(cur, rr.Name) {
			continue
		}
		to, _, err := readWireName(rr.Data, 0)
		if err != nil {
			return lowerWire(rr.Name), nil, true
		}
		prefix := cur[:len(cur)-len(wireSuffix(cur, nlabels(rr.Name)))]
		t := append(append([]byte(nil), prefix...), to...)
		if len(t) > 255 {
			return lowerWire(rr.Name), nil, true
		}
		return lowerWire(rr.Name), t, true
	}
	return nil, nil, false
}

// answerSet validates one RRset of the answer section.
func (r *secRun) answerSet(m *dnsMsg, set []dnsRR, owner []byte) secResult {
	if len(set) == 0 {
		return secResult{state: secBogus, why: "empty RRset", ede: edeBogus}
	}
	sigs := sigsFor(m.Answer, owner, set[0].Type)
	what := showName(owner) + " " + dnsTypeString(set[0].Type)
	if len(sigs) == 0 {
		z := r.zoneFor(owner)
		if z.state == secSecure {
			return secResult{state: secBogus, why: what + ": no RRSIG, but " + showName(z.name) + " is signed", ede: edeRRSIGsMissing}
		}
		r.tracef("%s: unsigned, %s", what, z.why)
		return z.result()
	}
	signer := sigs[0].Signer
	for _, s := range sigs {
		if isSubdomain(owner, s.Signer) {
			signer = s.Signer
			break
		}
	}
	if !isSubdomain(owner, signer) {
		return secResult{state: secBogus, why: what + ": signer " + showName(signer) + " is not above the name", ede: edeBogus}
	}
	z := r.zoneFor(signer)
	if z.state != secSecure {
		r.tracef("%s: %s", what, z.why)
		return z.result()
	}
	if !nameEqual(z.name, signer) {
		return secResult{state: secBogus, why: what + ": signer " + showName(signer) + " is not a zone (the name is in " + showName(z.name) + ")", ede: edeBogus}
	}
	res, labels := r.verifySet(set, sigs, z)
	if res.state == secSecure && labels < labelCount(owner) {
		ce := wireSuffix(owner, labels)
		if !r.wildcardProof(z, m, owner, ce) {
			return secResult{state: secBogus, why: what + ": expanded from a wildcard without proof that the name does not exist", ede: edeNSECMissing}
		}
		r.tracef("%s: wildcard expansion of %s, proven", what, showName(wirePrepend("*", ce)))
	}
	return res
}

// negative validates the proof of a NODATA or NXDOMAIN answer for name.
func (r *secRun) negative(m *dnsMsg, name []byte, qtype uint16) secResult {
	nx := m.rcode() == rcodeNXDomain
	var signer []byte
	for _, rr := range m.Auth {
		if rr.Type != dnsTypeRRSIG {
			continue
		}
		if s, err := parseRRSIG(rr.Data); err == nil && (s.Covered == dnsTypeSOA || s.Covered == dnsTypeNSEC || s.Covered == dnsTypeNSEC3) {
			signer = s.Signer
			break
		}
	}
	what := showName(name) + " " + dnsTypeString(qtype)
	if signer == nil {
		z := r.zoneFor(name)
		if z.state == secSecure {
			return secResult{state: secBogus, why: what + ": unsigned negative answer, but " + showName(z.name) + " is signed", ede: edeNSECMissing}
		}
		r.tracef("%s: unsigned negative answer, %s", what, z.why)
		return z.result()
	}
	if !isSubdomain(name, signer) {
		return secResult{state: secBogus, why: what + ": proof signed by " + showName(signer) + ", which is not above the name", ede: edeBogus}
	}
	z := r.zoneFor(signer)
	if z.state != secSecure {
		return z.result()
	}
	if !nameEqual(z.name, signer) {
		return secResult{state: secBogus, why: what + ": signer " + showName(signer) + " is not a zone", ede: edeBogus}
	}
	res := secResult{state: secSecure}
	if soa := rrsetOf(m.Auth, signer, dnsTypeSOA); len(soa) > 0 {
		sr, _ := r.verifySet(soa, sigsFor(m.Auth, signer, dnsTypeSOA), z)
		if sr.state != secSecure {
			return sr
		}
		res = res.combine(sr)
	}
	d := r.denial(z, m, name, qtype, nx)
	switch d.kind {
	case denNX, denNoData:
		if d.ttl > 0 && (res.ttl == 0 || d.ttl < res.ttl) {
			res.ttl = d.ttl
		}
		return res
	case denOptOut, denInsecure:
		return secResult{state: secInsecure, why: what + ": " + d.why, ede: d.ede}
	}
	return secResult{state: secBogus, why: what + ": " + d.why, ede: d.ede}
}

// ---------------------------------------------------------------- the forwarder

// dnssecApplies reports whether answers of a view are validated for a client.
func (p *dnsPlan) dnssecApplies(cd bool) bool { return p.sec != nil && !cd }

// validatedForward answers from the cache or the upstream servers with DNSSEC
// validation. The cached answer keeps the DNSSEC records and the validation
// state; clients without DO get it without them.
func (d *DNSServer) validatedForward(ctx context.Context, p *dnsPlan, v viewSel, qname []byte, qtype, qclass uint16, do bool) (*dnsMsg, string) {
	key := dnsCacheKey{View: v.key, Name: nameKey(qname), Type: qtype, Class: qclass, DO: true, Val: true}
	now := d.now()
	if e := d.cache.get(key, now, false); e != nil {
		d.stats.cacheHits.Add(1)
		m := e.agedCopy(now)
		if m.sec == secBogus {
			d.sec.cacheBogus.Add(1)
		}
		return d.secFinish(m, qtype, do), "cache"
	}
	d.stats.misses.Add(1)
	ups := d.upstreamsFor(p, v)
	stale := func() (*dnsMsg, string) {
		if p.cfg.ServeStale {
			if e := d.cache.get(key, now, true); e != nil && e.msg.sec != secBogus {
				d.stats.stale.Add(1)
				return d.secFinish(e.agedCopy(now), qtype, do), "stale"
			}
		}
		return rcodeMsg(rcodeServFail), "servfail"
	}
	if len(ups) == 0 {
		return stale()
	}
	uq := &dnsMsg{ID: newQueryID(), Flags: dnsFlagRD | dnsFlagCD, QName: qname, QType: qtype, QClass: qclass, HasQ: true,
		EDNS: &dnsEDNS{Size: dnsEDNSSize, DO: true}}
	resp, from := d.ask(ctx, p, ups, uq)
	if resp == nil {
		return stale()
	}
	d.stats.forwarded.Add(1)
	if rc := resp.rcode(); rc != rcodeOK && rc != rcodeNXDomain {
		if m, how := stale(); how == "stale" {
			return m, how
		}
		return rcodeMsg(rcodeServFail), "servfail"
	}
	run := &secRun{d: d, p: p, v: v, ctx: ctx, ups: ups, now: now}
	clean := func(m *dnsMsg) {
		m.EDNS = nil
		m.Extra = slices.DeleteFunc(m.Extra, func(rr dnsRR) bool { return rr.Type == dnsTypeTSIG || rr.Type == dnsTypeOPT })
	}
	clean(resp)
	run.chase(resp, qname, qtype)
	res := run.validate(resp, qname, qtype)
	if res.state == secBogus {
		// another server may have a good copy (a broken or lying upstream)
		for _, u := range ups {
			if u.addr.String() == from || ctx.Err() != nil {
				continue
			}
			t0 := time.Now()
			alt, err := u.exchange(ctx, uq, p.timeout)
			u.result(d.now(), time.Since(t0), err)
			if err != nil || alt.rcode() != rcodeOK && alt.rcode() != rcodeNXDomain {
				continue
			}
			d.sec.retries.Add(1)
			clean(alt)
			if r2 := run.validate(alt, qname, qtype); r2.state != secBogus {
				resp, res, from = alt, r2, u.addr.String()
				break
			}
		}
	}
	d.countSec(res.state)
	if res.state == secBogus {
		d.log.Warn("DNSSEC validation failed", "name", nameKey(qname), "type", dnsTypeString(qtype), "view", v.key, "reason", res.why)
		m := rcodeMsg(rcodeServFail)
		m.sec, m.ede, m.why = secBogus, res.ede, res.why
		d.cache.put(key, m, now, dnssecBogusTTL, true)
		return m.clone(), "bogus"
	}
	resp.sec, resp.ede, resp.why = res.state, 0, res.why
	if res.state == secInsecure && (res.ede == edeUnsupportedAlg || res.ede == edeUnsupportedDigest || res.ede == edeNSEC3Iterations) {
		resp.ede = res.ede
	}
	if p.cfg.Rebind && !d.rebindAllowed(p, nameKey(qname)) {
		if n := filterRebind(resp); n > 0 {
			d.stats.rebindBlocked.Add(uint64(n))
			d.log.Warn("possible DNS rebinding: private addresses removed from a public answer", "name", nameKey(qname), "server", from, "removed", n)
			if resp.sec == secSecure {
				resp.sec, resp.why = secInsecure, "changed by rebinding protection"
			}
		}
	}
	if res.ttl > 0 {
		for _, s := range [][]dnsRR{resp.Answer, resp.Auth} {
			for i := range s {
				s[i].TTL = min(s[i].TTL, res.ttl)
			}
		}
	}
	clampTTLs(resp, uint32(p.cfg.MinTTL), uint32(p.cfg.MaxTTL), uint32(p.cfg.NegativeTTL))
	if ttl, neg, ok := cacheTTLs(resp, uint32(p.cfg.MinTTL), uint32(p.cfg.MaxTTL), uint32(p.cfg.NegativeTTL)); ok && ttl > 0 {
		if res.ttl > 0 && p.cfg.MinTTL == 0 {
			ttl = min(ttl, res.ttl)
		}
		d.cache.put(key, resp, now, time.Duration(ttl)*time.Second, neg)
	}
	return d.secFinish(resp.clone(), qtype, do), "upstream " + from + " (" + res.state.String() + ")"
}

func (d *DNSServer) countSec(s secState) {
	switch s {
	case secSecure:
		d.sec.secure.Add(1)
	case secInsecure:
		d.sec.insecure.Add(1)
	case secIndeterminate:
		d.sec.indeterminate.Add(1)
	case secBogus:
		d.sec.bogus.Add(1)
	}
}

// secFinish sets AD for a secure answer and, for a client without DO, removes
// the DNSSEC records it did not ask for (RFC 4035 3.2.1).
func (d *DNSServer) secFinish(m *dnsMsg, qtype uint16, do bool) *dnsMsg {
	m.setFlag(dnsFlagAD, m.sec == secSecure)
	if m.sec == secBogus {
		return m
	}
	if !do {
		strip := func(rrs []dnsRR, keepQ bool) []dnsRR {
			return slices.DeleteFunc(rrs, func(rr dnsRR) bool {
				switch rr.Type {
				case dnsTypeRRSIG, dnsTypeNSEC, dnsTypeNSEC3:
					return !(keepQ && rr.Type == qtype)
				}
				return false
			})
		}
		m.Answer = strip(m.Answer, true)
		m.Auth = strip(m.Auth, false)
		m.Extra = strip(m.Extra, false)
	}
	return m
}

// ---------------------------------------------------------------- status and test

type DNSSECAnchorStatus struct {
	Zone    string `json:"zone"`
	Type    string `json:"type"`
	KeyTag  int    `json:"key_tag"`
	Alg     string `json:"algorithm"`
	Digest  string `json:"digest,omitempty"`
	Builtin bool   `json:"builtin,omitempty"`
}

type DNSSECStatus struct {
	Validate        bool                 `json:"validate"`
	Anchors         []DNSSECAnchorStatus `json:"trust_anchors"`
	NegativeAnchors []string             `json:"negative_trust_anchors"`
	InsecureViews   []string             `json:"insecure_views,omitempty"`
	ZoneCache       int                  `json:"zone_cache"`
	Stats           map[string]uint64    `json:"stats"`
}

func (d *DNSServer) DNSSECStatus() DNSSECStatus {
	p := d.plan.Load()
	st := DNSSECStatus{Validate: p.sec != nil, Anchors: []DNSSECAnchorStatus{}, NegativeAnchors: []string{}, ZoneCache: d.secZones.len(),
		Stats: map[string]uint64{"secure": d.sec.secure.Load(), "insecure": d.sec.insecure.Load(), "indeterminate": d.sec.indeterminate.Load(),
			"bogus": d.sec.bogus.Load(), "lookups": d.sec.fetches.Load(), "lookup_failures": d.sec.fetchFailures.Load(),
			"retries": d.sec.retries.Load(), "bogus_from_cache": d.sec.cacheBogus.Load()}}
	if p.sec != nil {
		for _, k := range sortedKeys(p.sec.anchors) {
			for _, a := range p.sec.anchors[k].src {
				s := DNSSECAnchorStatus{Zone: dnssecZoneName(a.Zone), Type: a.Type, KeyTag: a.KeyTag, Alg: dnssecAlgName(uint8(a.Algorithm)),
					Digest: a.Digest, Builtin: p.sec.builtin && k == ""}
				if a.Type == "dnskey" {
					if s2, ok := anchorKeyTag(a); ok {
						s.KeyTag = s2
					}
				}
				st.Anchors = append(st.Anchors, s)
			}
		}
		for _, n := range p.sec.nta {
			if n == "" {
				n = "."
			}
			st.NegativeAnchors = append(st.NegativeAnchors, n)
		}
		for _, v := range p.cfg.Views {
			if v.DNSSECInsecure {
				st.InsecureViews = append(st.InsecureViews, viewKey(v.VRF, v.Name))
			}
		}
	}
	return st
}

func anchorKeyTag(a DNSSECAnchor) (int, bool) {
	s := compileDNSSEC(&DNSSECConfig{Validate: true, TrustAnchors: []DNSSECAnchor{a}})
	for _, set := range s.anchors {
		for _, k := range set.keys {
			return int(k.Tag), true
		}
	}
	return 0, false
}

// DNSSECTest is the result of "test ip dns dnssec NAME [TYPE]".
type DNSSECTest struct {
	Name   string   `json:"name"`
	Type   string   `json:"type"`
	View   string   `json:"view"`
	State  string   `json:"state"`
	Reason string   `json:"reason,omitempty"`
	EDE    int      `json:"ede,omitempty"`
	Rcode  string   `json:"rcode"`
	Answer []string `json:"answer"`
	Trace  []string `json:"trace"`
}

// ExplainDNSSEC validates a name from scratch (no caches) as the default view of a
// VRF sees it, and explains each step.
func (d *DNSServer) ExplainDNSSEC(ctx context.Context, name string, qtype uint16, vrf string) (DNSSECTest, error) {
	w, err := nameWire(name)
	if err != nil {
		return DNSSECTest{}, err
	}
	p := d.plan.Load()
	v := p.selectView(dnsClient{VRF: vrf}, nameKey(w))
	out := DNSSECTest{Name: showName(w), Type: dnsTypeString(qtype), View: v.key, Trace: []string{}, Answer: []string{}}
	if p.sec == nil {
		return out, errors.New("DNSSEC validation is off (ip dns dnssec validate)")
	}
	ups := d.upstreamsFor(p, v)
	run := &secRun{d: d, p: p, v: v, ctx: ctx, ups: ups, now: d.now(), fresh: true, trace: &out.Trace}
	run.fetches = -dnssecMaxFetches // the test may look further than a query
	uq := &dnsMsg{ID: newQueryID(), Flags: dnsFlagRD | dnsFlagCD, QName: w, QType: qtype, QClass: dnsClassIN, HasQ: true,
		EDNS: &dnsEDNS{Size: dnsEDNSSize, DO: true}}
	if len(ups) == 0 {
		return out, errors.New("no upstream server for view " + v.key)
	}
	resp, from := d.ask(ctx, p, ups, uq)
	if resp == nil {
		return out, errors.New("no upstream server answered")
	}
	out.Rcode = dnsRcodeString(resp.rcode())
	out.Trace = append(out.Trace, fmt.Sprintf("query %s %s to %s: %s, %d answer and %d authority records", out.Name, out.Type, from,
		out.Rcode, len(resp.Answer), len(resp.Auth)))
	for _, rr := range resp.Answer {
		out.Answer = append(out.Answer, fmt.Sprintf("%s %d %s %s", showName(rr.Name), rr.TTL, dnsTypeString(rr.Type), rr.rdataString()))
	}
	run.chase(resp, w, qtype)
	res := run.validate(resp, w, qtype)
	out.State, out.Reason, out.EDE = res.state.String(), res.why, int(res.ede)
	if res.state == secBogus {
		out.Rcode = "SERVFAIL"
	}
	return out, nil
}

// edeOption encodes an extended DNS error option (RFC 8914).
func edeOption(code uint16, text string) []byte {
	if len(text) > 200 {
		text = text[:200]
	}
	b := []byte{0, ednsOptionEDE, 0, 0, byte(code >> 8), byte(code)}
	b = append(b, text...)
	b[2], b[3] = byte((len(b)-4)>>8), byte(len(b)-4)
	return b
}
