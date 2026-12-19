package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/hex"
	mrand "math/rand"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

var (
	testHierOnce sync.Once
	testHier     *tHier
)

// sharedHierarchy is built once: key generation is the slow part. The fake
// clock of every test starts at the same time.
func sharedHierarchy(t testing.TB) *tHier {
	testHierOnce.Do(func() { testHier = newTestHierarchy(t, newClock().now()) })
	return testHier
}

func rootAnchor(h *tHier) DNSSECAnchor {
	root := h.zones[""]
	d, _ := dsDigest(root.name, root.ksk.rdata, 2)
	return DNSSECAnchor{Zone: ".", Type: "ds", KeyTag: int(root.ksk.tag), Algorithm: int(root.ksk.alg), DigestType: 2, Digest: hex.EncodeToString(d)}
}

func dnssecRig(t *testing.T, mod func(c *DNSConfig), h *tHier) (*DNSServer, *fakeClock, *atomic.Int32) {
	t.Helper()
	up, n := fakeDNS(t, func(q *dnsMsg, _ bool) *dnsMsg { return h.answer(q) })
	cfg := &DNSConfig{DNSSEC: &DNSSECConfig{Validate: true, TrustAnchors: []DNSSECAnchor{rootAnchor(h)}}}
	if mod != nil {
		mod(cfg)
	}
	d, clk := testDNSCfg(t, cfg, up)
	return d, clk, n
}

type secAns struct {
	dnsAnswer
	ad    bool
	ede   int
	sigs  int
	nsecs int
}

func secQuery(t *testing.T, d *DNSServer, name string, qtype uint16, do, cd, ad bool) secAns {
	t.Helper()
	q := dnsQueryEDNS(9, name, qtype, 1232, do)
	if cd {
		q[3] |= 0x10
	}
	if ad {
		q[3] |= 0x20
	}
	a := decodeAnswer(t, d.Resolve(context.Background(), q, lanClient))
	out := secAns{dnsAnswer: a, ad: a.msg.flag(dnsFlagAD), ede: -1}
	if e := a.msg.EDNS; e != nil && len(e.Options) >= 6 && binary.BigEndian.Uint16(e.Options) == ednsOptionEDE {
		out.ede = int(binary.BigEndian.Uint16(e.Options[4:]))
	}
	for _, s := range [][]dnsRR{a.msg.Answer, a.msg.Auth} {
		for _, rr := range s {
			switch rr.Type {
			case dnsTypeRRSIG:
				out.sigs++
			case dnsTypeNSEC, dnsTypeNSEC3:
				out.nsecs++
			}
		}
	}
	return out
}

func TestDNSSECValidation(t *testing.T) {
	h := sharedHierarchy(t)
	d, _, _ := dnssecRig(t, nil, h)
	cases := []struct {
		name   string
		qtype  uint16
		rcode  byte
		ad     bool
		ede    int    // -1: none
		answer string // first answer rendered, "" for none
	}{
		{"www.sec.test", dnsTypeA, 0, true, -1, "192.0.2.10"},
		{"www.sec.test", dnsTypeAAAA, 0, true, -1, "2001:db8::10"},
		{"mx.sec.test", dnsTypeMX, 0, true, -1, "10 www.sec.test."},
		{"nx.sec.test", dnsTypeA, 3, true, -1, ""},                  // NXDOMAIN, NSEC
		{"www.sec.test", dnsTypeTXT, 0, true, -1, ""},               // NODATA, NSEC
		{"b.c.sec.test", dnsTypeA, 0, true, -1, ""},                 // empty non-terminal
		{"x.wild.sec.test", dnsTypeA, 0, true, -1, "192.0.2.77"},    // wildcard, NSEC
		{"x.wild.sec.test", dnsTypeAAAA, 0, true, -1, ""},           // wildcard NODATA
		{"cname.sec.test", dnsTypeA, 0, true, -1, "www.n3.test"},    // CNAME into another zone
		{"www.dname.sec.test", dnsTypeA, 0, true, -1, "n3.test."},   // DNAME, CNAME synthesized
		{"www.n3.test", dnsTypeA, 0, true, -1, "192.0.2.10"},        // Ed25519
		{"www.n3.test", dnsTypeTXT, 0, true, -1, ""},                // NODATA, NSEC3
		{"x.w.n3.test", dnsTypeA, 0, true, -1, "192.0.2.88"},        // wildcard, NSEC3
		{"nx.n3.test", dnsTypeA, 3, false, -1, ""},                  // NXDOMAIN in an opt-out span: insecure
		{"www.child.n3.test", dnsTypeA, 0, false, -1, "192.0.2.10"}, // unsigned delegation via opt-out
		{"www.rsa.test", dnsTypeA, 0, true, -1, "192.0.2.10"},       // RSA/SHA-512
		{"nx.rsa.test", dnsTypeA, 3, true, -1, ""},                  // NXDOMAIN, NSEC3 without opt-out
		{"www.p384.test", dnsTypeA, 0, true, -1, "192.0.2.10"},      // ECDSA P-384
		{"www.insec.test", dnsTypeA, 0, false, -1, "192.0.2.10"},    // unsigned delegation (NSEC)
		{"www.unsup.test", dnsTypeA, 0, false, 1, "192.0.2.10"},     // unsupported algorithm: insecure
		{"www.iter.test", dnsTypeA, 0, true, -1, "192.0.2.10"},      // signatures fine
		{"nx.iter.test", dnsTypeA, 3, false, 27, ""},                // 150 NSEC3 iterations: insecure
		{"www.expired.test", dnsTypeA, 2, false, edeSigExpired, ""}, // bogus
		{"www.future.test", dnsTypeA, 2, false, edeSigNotYetValid, ""},
		{"www.mismatch.test", dnsTypeA, 2, false, edeDNSKEYMissing, ""}, // DS does not match
		{"nosig.sec.test", dnsTypeA, 2, false, edeRRSIGsMissing, ""},
		{"tampered.sec.test", dnsTypeA, 2, false, edeBogus, ""},
		{"badtag.sec.test", dnsTypeA, 2, false, edeDNSKEYMissing, ""},
		{"x.w.nowild.test", dnsTypeA, 2, false, edeNSECMissing, ""}, // wildcard without proof
		{"nx.nowild.test", dnsTypeA, 2, false, edeNSECMissing, ""},  // NXDOMAIN without proof
	}
	for _, c := range cases {
		a := secQuery(t, d, c.name, c.qtype, true, false, false)
		got := ""
		if len(a.answers) > 0 {
			got = a.answers[0]
		}
		if a.rcode != c.rcode || a.ad != c.ad || a.ede != c.ede || !strings.HasPrefix(got, c.answer) || c.answer == "" && got != "" && c.rcode != 0 {
			t.Errorf("%s %s: rcode %d AD %v EDE %d answer %q; want rcode %d AD %v EDE %d answer %q", c.name, dnsTypeString(c.qtype),
				a.rcode, a.ad, a.ede, got, c.rcode, c.ad, c.ede, c.answer)
		}
		if c.rcode != 2 && a.sigs == 0 && c.ad {
			t.Errorf("%s: a DO client gets no RRSIGs", c.name)
		}
	}
	st := d.DNSSECStatus()
	if st.Stats["secure"] == 0 || st.Stats["insecure"] == 0 || st.Stats["bogus"] == 0 || !st.Validate {
		t.Errorf("stats %v", st.Stats)
	}
}

// AD only for clients that ask (DO or AD); DNSSEC records only for DO; CD
// passes data unvalidated.
func TestDNSSECClientBits(t *testing.T) {
	h := sharedHierarchy(t)
	d, _, _ := dnssecRig(t, nil, h)
	if a := secQuery(t, d, "www.sec.test", dnsTypeA, false, false, false); a.ad || a.sigs != 0 || a.rcode != 0 {
		t.Errorf("plain client: AD %v, %d RRSIGs", a.ad, a.sigs)
	}
	if a := secQuery(t, d, "www.sec.test", dnsTypeA, false, false, true); !a.ad || a.sigs != 0 {
		t.Errorf("AD client: AD %v, %d RRSIGs", a.ad, a.sigs)
	}
	if a := secQuery(t, d, "nx.sec.test", dnsTypeA, false, false, true); !a.ad || a.nsecs != 0 || a.rcode != 3 {
		t.Errorf("AD client, NXDOMAIN: AD %v, %d NSEC", a.ad, a.nsecs)
	}
	if a := secQuery(t, d, "nx.sec.test", dnsTypeA, true, false, false); !a.ad || a.nsecs == 0 {
		t.Errorf("DO client, NXDOMAIN: AD %v, %d NSEC", a.ad, a.nsecs)
	}
	// CD: the bogus answer itself, without AD
	if a := secQuery(t, d, "tampered.sec.test", dnsTypeA, true, true, false); a.rcode != 0 || a.ad || len(a.answers) != 2 || a.answers[0] != "203.0.113.66" {
		t.Errorf("CD: rcode %d AD %v %v", a.rcode, a.ad, a.answers)
	}
	if a := secQuery(t, d, "www.sec.test", dnsTypeA, true, true, false); a.ad {
		t.Error("CD: AD set on unvalidated data")
	}
	// a plain client of a bogus name gets SERVFAIL
	if a := secQuery(t, d, "tampered.sec.test", dnsTypeA, false, false, false); a.rcode != 2 {
		t.Errorf("plain client, bogus: rcode %d", a.rcode)
	}
	// asking for the DNSSEC types themselves
	if a := secQuery(t, d, "sec.test", dnsTypeDNSKEY, false, false, true); !a.ad || len(a.answers) != 2 {
		t.Errorf("DNSKEY: AD %v, %d answers", a.ad, len(a.answers))
	}
	if a := secQuery(t, d, "sec.test", dnsTypeDS, true, false, false); !a.ad || len(a.answers) == 0 {
		t.Errorf("DS: AD %v, %v", a.ad, a.answers)
	}
}

func TestDNSSECCache(t *testing.T) {
	h := sharedHierarchy(t)
	d, clk, n := dnssecRig(t, nil, h)
	secQuery(t, d, "www.sec.test", dnsTypeA, true, false, false)
	before := n.Load()
	a := secQuery(t, d, "www.sec.test", dnsTypeA, false, false, true)
	if n.Load() != before || !a.ad || a.sigs != 0 {
		t.Errorf("cached secure answer: %d more queries, AD %v, %d RRSIGs", n.Load()-before, a.ad, a.sigs)
	}
	// another name of the same zone needs no DS or DNSKEY lookups again
	before = n.Load()
	secQuery(t, d, "v4only.sec.test", dnsTypeA, true, false, false)
	if n.Load()-before != 1 {
		t.Errorf("second name in a known zone: %d upstream queries, want 1", n.Load()-before)
	}
	// bogus is remembered briefly
	secQuery(t, d, "tampered.sec.test", dnsTypeA, true, false, false)
	before = n.Load()
	if a := secQuery(t, d, "tampered.sec.test", dnsTypeA, true, false, false); a.rcode != 2 || a.ede != edeBogus || n.Load() != before {
		t.Errorf("cached bogus: rcode %d EDE %d, %d queries", a.rcode, a.ede, n.Load()-before)
	}
	clk.add(dnssecBogusTTL + time.Second)
	secQuery(t, d, "tampered.sec.test", dnsTypeA, true, false, false)
	if n.Load() == before {
		t.Error("bogus answer kept longer than", dnssecBogusTTL)
	}
	// TTLs are capped by the signature's expiry (30 days after signing)
	d2, clk2, _ := dnssecRig(t, nil, h)
	clk2.add(30*24*time.Hour - 100*time.Second)
	if a := secQuery(t, d2, "www.sec.test", dnsTypeA, true, false, false); !a.ad || len(a.ttls) == 0 || a.ttls[0] > 100 {
		t.Errorf("near expiry: AD %v TTLs %v", a.ad, a.ttls)
	}
	// clearing the cache also forgets the zones
	if d.secZones.len() == 0 {
		t.Error("zone cache empty")
	}
	d.CacheClear("")
	if d.secZones.len() != 0 {
		t.Error("clear dns cache kept the zone cache")
	}
}

func TestDNSSECNegativeTrustAnchorAndViews(t *testing.T) {
	h := sharedHierarchy(t)
	d, _, _ := dnssecRig(t, func(c *DNSConfig) {
		c.DNSSEC.NegativeAnchors = []string{"sec.test", "Expired.Test."}
	}, h)
	if a := secQuery(t, d, "tampered.sec.test", dnsTypeA, true, false, false); a.rcode != 0 || a.ad || a.answers[0] != "203.0.113.66" {
		t.Errorf("negative trust anchor: rcode %d AD %v", a.rcode, a.ad)
	}
	if a := secQuery(t, d, "www.expired.test", dnsTypeA, true, false, false); a.rcode != 0 || a.ad {
		t.Errorf("negative trust anchor: rcode %d AD %v", a.rcode, a.ad)
	}
	if a := secQuery(t, d, "www.n3.test", dnsTypeA, true, false, false); !a.ad {
		t.Error("validation off outside the negative trust anchor")
	}
	// a view marked insecure: its answers are passed on without validation
	up, _ := fakeDNS(t, func(q *dnsMsg, _ bool) *dnsMsg { return h.answer(q) })
	d2, _, _ := dnssecRig(t, func(c *DNSConfig) {
		c.Views = []DNSView{{Name: "default", Forwarders: []DNSForwarder{{Address: up.Addr().String(), Port: int(up.Port())}}, DNSSECInsecure: true}}
	}, h)
	if a := secQuery(t, d2, "www.expired.test", dnsTypeA, true, false, false); a.rcode != 0 || a.ad {
		t.Errorf("insecure view: rcode %d AD %v", a.rcode, a.ad)
	}
}

// Trust anchors below the root, DNSKEY anchors, and names no anchor covers.
func TestDNSSECTrustAnchors(t *testing.T) {
	h := sharedHierarchy(t)
	root := h.zones[""]
	d, _, _ := dnssecRig(t, func(c *DNSConfig) {
		c.DNSSEC.TrustAnchors = []DNSSECAnchor{{Zone: ".", Type: "dnskey", Flags: 257, Protocol: 3, Algorithm: int(root.ksk.alg),
			PublicKey: b64(root.ksk.rdata[4:])}}
	}, h)
	if a := secQuery(t, d, "www.sec.test", dnsTypeA, true, false, false); !a.ad {
		t.Error("DNSKEY trust anchor: not secure")
	}
	sec := h.zones["sec.test"]
	ds, _ := dsDigest(sec.name, sec.ksk.rdata, 2)
	d2, _, _ := dnssecRig(t, func(c *DNSConfig) {
		c.DNSSEC.TrustAnchors = []DNSSECAnchor{{Zone: "sec.test", Type: "ds", KeyTag: int(sec.ksk.tag), Algorithm: int(sec.ksk.alg), DigestType: 2, Digest: hex.EncodeToString(ds)}}
	}, h)
	p := d2.plan.Load()
	delete(p.sec.anchors, "") // no root anchor: only sec.test is covered
	if a := secQuery(t, d2, "www.sec.test", dnsTypeA, true, false, false); !a.ad {
		t.Error("trust anchor at sec.test: not secure")
	}
	if a := secQuery(t, d2, "www.expired.test", dnsTypeA, true, false, false); a.rcode != 0 || a.ad {
		t.Errorf("no anchor (indeterminate): rcode %d AD %v", a.rcode, a.ad)
	}
	if d2.sec.indeterminate.Load() == 0 {
		t.Error("indeterminate not counted")
	}
	// the built-in root anchors do not match this hierarchy's root: everything bogus
	d3, _, _ := dnssecRig(t, func(c *DNSConfig) { c.DNSSEC.TrustAnchors = nil }, h)
	if a := secQuery(t, d3, "www.insec.test", dnsTypeA, true, false, false); a.rcode != 2 || a.ede != edeDNSKEYMissing {
		t.Errorf("wrong root anchor: rcode %d EDE %d", a.rcode, a.ede)
	}
}

func b64(b []byte) string {
	const enc = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
	var sb strings.Builder
	for i := 0; i < len(b); i += 3 {
		var v uint32
		n := min(3, len(b)-i)
		for j := 0; j < 3; j++ {
			v <<= 8
			if j < n {
				v |= uint32(b[i+j])
			}
		}
		for j := 0; j < 4; j++ {
			if j <= n {
				sb.WriteByte(enc[v>>(18-6*j)&63])
			} else {
				sb.WriteByte('=')
			}
		}
	}
	return sb.String()
}

// RFC 6147 5.5: no synthesis for DO+CD; never AD on synthesized records; bogus
// stays SERVFAIL.
func TestDNSSECWithDNS64(t *testing.T) {
	h := sharedHierarchy(t)
	d, _, _ := dnssecRig(t, func(c *DNSConfig) { c.DNS64 = []DNS64Config{{Prefix: "64:ff9b::/96"}} }, h)
	a := secQuery(t, d, "v4only.sec.test", dnsTypeAAAA, true, false, false)
	if len(a.answers) != 1 || a.answers[0] != "64:ff9b::c633:6414" || a.ad {
		t.Errorf("DO client: %v AD %v", a.answers, a.ad)
	}
	if a := secQuery(t, d, "v4only.sec.test", dnsTypeAAAA, false, false, true); len(a.answers) != 1 || a.ad {
		t.Errorf("AD client: %v AD %v", a.answers, a.ad)
	}
	if a := secQuery(t, d, "v4only.sec.test", dnsTypeAAAA, true, true, false); len(a.answers) != 0 || a.rcode != 0 {
		t.Errorf("DO+CD client: %v (no synthesis expected)", a.answers)
	}
	if a := secQuery(t, d, "www.sec.test", dnsTypeAAAA, true, false, false); !a.ad || a.answers[0] != "2001:db8::10" {
		t.Errorf("real AAAA: %v AD %v", a.answers, a.ad)
	}
	if a := secQuery(t, d, "www.expired.test", dnsTypeAAAA, false, false, false); a.rcode != 2 {
		t.Errorf("bogus name: rcode %d", a.rcode)
	}
}

// A lying upstream: the validator tries the next server; validation lookups
// move on from a server that fails.
func TestDNSSECUpstreamFailover(t *testing.T) {
	h := sharedHierarchy(t)
	liar, _ := fakeDNS(t, func(q *dnsMsg, _ bool) *dnsMsg {
		m := h.answer(q)
		for i, rr := range m.Answer {
			if rr.Type == dnsTypeA {
				m.Answer[i].Data = []byte{203, 0, 113, 99}
			}
		}
		return m
	})
	broken, _ := fakeDNS(t, func(q *dnsMsg, _ bool) *dnsMsg {
		if q.QType == dnsTypeDNSKEY || q.QType == dnsTypeDS {
			return rcodeMsg(rcodeServFail)
		}
		return h.answer(q)
	})
	good, _ := fakeDNS(t, func(q *dnsMsg, _ bool) *dnsMsg { return h.answer(q) })
	cfg := &DNSConfig{DNSSEC: &DNSSECConfig{Validate: true, TrustAnchors: []DNSSECAnchor{rootAnchor(h)}}}
	d, _ := testDNSCfg(t, cfg, liar, broken, good)
	a := secQuery(t, d, "www.sec.test", dnsTypeA, true, false, false)
	if a.rcode != 0 || !a.ad || a.answers[0] != "192.0.2.10" {
		t.Errorf("after a lying server: rcode %d AD %v %v", a.rcode, a.ad, a.answers)
	}
	if d.sec.retries.Load() == 0 {
		t.Error("no retry counted")
	}
}

func TestDNSSECTestCommand(t *testing.T) {
	h := sharedHierarchy(t)
	d, _, _ := dnssecRig(t, nil, h)
	r, err := d.ExplainDNSSEC(context.Background(), "tampered.sec.test", dnsTypeA, "")
	if err != nil || r.State != "bogus" || r.Rcode != "SERVFAIL" || !strings.Contains(r.Reason, "does not verify") || len(r.Trace) < 5 {
		t.Fatalf("%+v %v", r, err)
	}
	r, _ = d.ExplainDNSSEC(context.Background(), "www.insec.test", dnsTypeA, "")
	if r.State != "insecure" || !strings.Contains(r.Reason, "unsigned delegation") {
		t.Errorf("%+v", r)
	}
	r, _ = d.ExplainDNSSEC(context.Background(), "www.expired.test", dnsTypeA, "")
	if r.State != "bogus" || !strings.Contains(r.Reason, "expired") {
		t.Errorf("%+v", r)
	}
	t.Log(strings.Join(r.Trace, "\n"))
	d.Reconfigure(planWith(t, &DNSConfig{}))
	if _, err := d.ExplainDNSSEC(context.Background(), "www.sec.test", dnsTypeA, ""); err == nil {
		t.Error("test with validation off: no error")
	}
}

func planWith(t *testing.T, c *DNSConfig) *dnsPlan {
	if err := c.validate(); err != nil {
		t.Fatal(err)
	}
	p, err := compileDNS(&Config{DNS: c})
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// Turning validation on or changing anchors flushes the cache: answers cached
// without validation must not be served as validated, and the other way round.
func TestDNSSECReconfigure(t *testing.T) {
	h := sharedHierarchy(t)
	up, _ := fakeDNS(t, func(q *dnsMsg, _ bool) *dnsMsg { return h.answer(q) })
	d, _ := testDNSCfg(t, &DNSConfig{}, up)
	if a := secQuery(t, d, "tampered.sec.test", dnsTypeA, false, false, false); a.rcode != 0 {
		t.Fatalf("without validation: rcode %d", a.rcode)
	}
	on := &DNSConfig{Upstreams: []string{up.String()}, DNSSEC: &DNSSECConfig{Validate: true, TrustAnchors: []DNSSECAnchor{rootAnchor(h)}}}
	d.Reconfigure(planWith(t, on))
	if a := secQuery(t, d, "tampered.sec.test", dnsTypeA, false, false, false); a.rcode != 2 {
		t.Errorf("validation turned on: rcode %d", a.rcode)
	}
	off := &DNSConfig{Upstreams: []string{up.String()}, DNSSEC: &DNSSECConfig{Validate: true, TrustAnchors: []DNSSECAnchor{rootAnchor(h)},
		NegativeAnchors: []string{"sec.test"}}}
	d.Reconfigure(planWith(t, off))
	if a := secQuery(t, d, "tampered.sec.test", dnsTypeA, false, false, false); a.rcode != 0 {
		t.Errorf("negative trust anchor added: rcode %d", a.rcode)
	}
}

func TestDNSSECConfigValidation(t *testing.T) {
	good := DNSSECAnchor{Zone: "example.", Type: "ds", KeyTag: 1, Algorithm: 13, DigestType: 2, Digest: strings.Repeat("ab", 32)}
	for _, bad := range []DNSSECAnchor{
		{Zone: "example", Type: "ds", KeyTag: 1, Algorithm: 13, DigestType: 2, Digest: "abc"},
		{Zone: "example", Type: "ds", KeyTag: 1, Algorithm: 13, DigestType: 2, Digest: strings.Repeat("ab", 20)},
		{Zone: "example", Type: "ds", KeyTag: 1, Algorithm: 13, DigestType: 3, Digest: strings.Repeat("ab", 32)},
		{Zone: "example", Type: "ds", KeyTag: 70000, Algorithm: 13, DigestType: 2, Digest: strings.Repeat("ab", 32)},
		{Zone: "example", Type: "dnskey", Flags: 1, Protocol: 3, Algorithm: 13, PublicKey: "AAAA"},
		{Zone: "example", Type: "dnskey", Flags: 257, Protocol: 2, Algorithm: 13, PublicKey: "AAAA"},
		{Zone: "example", Type: "dnskey", Flags: 257, Protocol: 3, Algorithm: 13, PublicKey: "!!"},
		{Zone: "bad..name", Type: "ds", KeyTag: 1, Algorithm: 13, DigestType: 2, Digest: strings.Repeat("ab", 32)},
		{Zone: "example", Type: "cds"},
	} {
		c := &DNSSECConfig{Validate: true, TrustAnchors: []DNSSECAnchor{good, bad}}
		if c.validate() == nil {
			t.Errorf("accepted %+v", bad)
		}
	}
	if (&DNSSECConfig{NegativeAnchors: []string{"a..b"}}).validate() == nil {
		t.Error("accepted a bad negative trust anchor")
	}
	if err := (&DNSSECConfig{TrustAnchors: []DNSSECAnchor{good}}).validate(); err != nil {
		t.Error(err)
	}
	// a configured root anchor replaces the built-in ones; others add to them
	p := compileDNSSEC(&DNSSECConfig{Validate: true, TrustAnchors: []DNSSECAnchor{good}})
	if !p.builtin || len(p.anchors) != 2 || p.anchorFor("www.example") != p.anchors["example"] || p.anchorFor("org") != p.anchors[""] {
		t.Errorf("anchors %+v", p)
	}
	if compileDNSSEC(&DNSSECConfig{TrustAnchors: []DNSSECAnchor{good}}) != nil {
		t.Error("validation on without ip dns dnssec validate")
	}
}

// The codec helpers on their own: key tags, canonical order, bitmaps, NSEC3
// hashes (RFC 5155 appendix A).
func TestDNSSECCodecs(t *testing.T) {
	// RFC 5155 appendix A: H(example) with salt aabbccdd, 12 iterations
	h := nsec3Hash(mustNameWire("example."), []byte{0xaa, 0xbb, 0xcc, 0xdd}, 12)
	if nsec3Label(h) != "0p9mhaveqvm6t7vbl5lop2u3t2rp3tom" {
		t.Errorf("NSEC3 hash of example: %s", nsec3Label(h))
	}
	if h := nsec3Hash(mustNameWire("a.example."), []byte{0xaa, 0xbb, 0xcc, 0xdd}, 12); nsec3Label(h) != "35mthgpgcu1qg68fab165klnsnk3dpvl" {
		t.Errorf("NSEC3 hash of a.example: %s", nsec3Label(h))
	}
	// RFC 4034 6.1 canonical order
	order := []string{"example.", "a.example.", "yljkjljk.a.example.", "Z.a.example.", "zABC.a.EXAMPLE.", "z.example.", "\\001.z.example.", "*.z.example.", "\\200.z.example."}
	for i := 1; i < len(order); i++ {
		if canonCompare(mustNameWire(order[i-1]), mustNameWire(order[i])) >= 0 {
			t.Errorf("%s should sort before %s", order[i-1], order[i])
		}
	}
	bm := typeBitmap(dnsTypeA, dnsTypeMX, dnsTypeRRSIG, dnsTypeNSEC, 1234)
	for _, ty := range []uint16{dnsTypeA, dnsTypeMX, dnsTypeRRSIG, dnsTypeNSEC, 1234} {
		if !typeBitmapHas(bm, ty) {
			t.Errorf("bitmap lacks %d", ty)
		}
	}
	if typeBitmapHas(bm, dnsTypeAAAA) || typeBitmapHas(bm, 1235) || checkTypeBitmap(bm) != nil {
		t.Error("bitmap")
	}
	if typeBitmapString(typeBitmap(dnsTypeA, dnsTypeNS)) != "A NS" {
		t.Error(typeBitmapString(typeBitmap(dnsTypeA, dnsTypeNS)))
	}
	// RFC 4035 B.1 style wildcard owner reconstruction in the signed data
	s, _ := parseRRSIG(append([]byte{0, 1, 13, 2, 0, 0, 0, 1, 0, 0, 0, 2, 0, 0, 0, 1, 0, 1}, append(mustNameWire("example."), 1)...))
	data := signedData(s, []dnsRR{{Name: mustNameWire("a.b.Example."), Type: 1, Class: 1, TTL: 5, Data: []byte{1, 2, 3, 4}}})
	if !strings.Contains(string(data), "\x01*\x01b\x07example\x00") {
		t.Errorf("wildcard owner not in the signed data: %q", data)
	}
	if !serialLE(0xfffffff0, 0x10) || serialLE(0x10, 0xfffffff0) {
		t.Error("serial arithmetic")
	}
	if _, err := netip.ParseAddr("::"); err != nil {
		t.Fatal(err)
	}
}

// Every record of a denial proof is needed: dropping any one NSEC or NSEC3 RRset
// must leave the answer unproven. Proofs replayed for another name, and an NSEC
// that lists the type asked for, are bogus.
func TestDNSSECProofsNeedEveryRecord(t *testing.T) {
	h := sharedHierarchy(t)
	d, _, _ := dnssecRig(t, nil, h)
	p := d.plan.Load()
	run := func(m *dnsMsg, name string, qt uint16) secResult {
		v := p.selectView(dnsClient{}, name)
		r := &secRun{d: d, p: p, v: v, ctx: context.Background(), ups: d.upstreamsFor(p, v), now: d.now()}
		return r.validate(m, mustNameWire(name), qt)
	}
	q := func(name string, qt uint16) *dnsMsg {
		return h.answer(&dnsMsg{QName: mustNameWire(name), QType: qt, HasQ: true})
	}
	for _, c := range []struct {
		name string
		qt   uint16
	}{{"nx.sec.test", dnsTypeA}, {"zzz.sec.test", dnsTypeA}, {"nx.rsa.test", dnsTypeA}, {"b.c.sec.test", dnsTypeA},
		{"www.rsa.test", dnsTypeTXT}, {"x.wild.sec.test", dnsTypeA}, {"x.w.n3.test", dnsTypeA}, {"x.wild.sec.test", dnsTypeAAAA}} {
		m := q(c.name, c.qt)
		if r := run(m, c.name, c.qt); r.state != secSecure {
			t.Fatalf("%s: complete proof is %v: %s", c.name, r.state, r.why)
		}
		owners := map[string]bool{}
		for _, rr := range m.Auth {
			if rr.Type == dnsTypeNSEC || rr.Type == dnsTypeNSEC3 {
				owners[nameKey(rr.Name)] = true
			}
		}
		if len(owners) == 0 {
			t.Fatalf("%s: no proof records", c.name)
		}
		for o := range owners {
			cut := m.clone()
			cut.Auth = nil
			for _, rr := range m.Auth {
				if nameKey(rr.Name) != o {
					cut.Auth = append(cut.Auth, rr)
				}
			}
			if r := run(cut, c.name, c.qt); r.state == secSecure {
				t.Errorf("%s %s: still secure without the proof record at %s", c.name, dnsTypeString(c.qt), o)
			}
		}
	}
	// the NXDOMAIN proof of one name replayed for another
	m := q("nx.sec.test", dnsTypeA)
	for _, other := range []string{"www.sec.test", "nosig.sec.test", "a.b.c.sec.test"} {
		if r := run(m, other, dnsTypeA); r.state != secBogus {
			t.Errorf("replayed NXDOMAIN for %s: %v", other, r.state)
		}
	}
	m3 := q("nx.rsa.test", dnsTypeA)
	if r := run(m3, "www.rsa.test", dnsTypeA); r.state != secBogus {
		t.Errorf("replayed NSEC3 NXDOMAIN for an existing name: %v", r.state)
	}
	// NODATA for a type the NSEC lists
	nod := q("www.sec.test", dnsTypeTXT)
	if r := run(nod, "www.sec.test", dnsTypeA); r.state != secBogus {
		t.Errorf("NODATA for A with an NSEC listing A: %v", r.state)
	}
	// the wildcard answer signed for *.wild, offered for a name that exists
	w := q("x.wild.sec.test", dnsTypeA)
	for i := range w.Answer {
		w.Answer[i].Name = mustNameWire("www.sec.test")
	}
	if r := run(w, "www.sec.test", dnsTypeA); r.state != secBogus {
		t.Errorf("wildcard expansion over an existing name: %v", r.state)
	}
	// NXDOMAIN while a wildcard would have matched
	nx := q("nx.sec.test", dnsTypeA)
	if r := run(nx, "y.wild.sec.test", dnsTypeA); r.state != secBogus {
		t.Errorf("NXDOMAIN under a wildcard: %v", r.state)
	}
}

// NSEC3 NXDOMAIN: the next closer name covered, but no proof about the wildcard.
func TestDNSSECNSEC3WildcardProofNeeded(t *testing.T) {
	h := sharedHierarchy(t)
	d, _, _ := dnssecRig(t, nil, h)
	p := d.plan.Load()
	z := h.zones["rsa.test"]
	wild := nsec3Hash(mustNameWire("*.rsa.test."), z.salt, z.iter)
	cover := func(hh []byte) dnsRR {
		for _, rr := range z.nsecs {
			x, _ := parseNSEC3(rr.Data)
			o, _ := nsec3OwnerHash(rr.Name)
			wrap := bytes.Compare(x.Next, o) <= 0
			if bytes.Compare(o, hh) < 0 && (bytes.Compare(hh, x.Next) < 0 || wrap) || wrap && bytes.Compare(hh, x.Next) < 0 {
				return rr
			}
		}
		t.Fatal("no cover")
		return dnsRR{}
	}
	wc := cover(wild)
	apex := wirePrepend(nsec3Label(nsec3Hash(z.name, z.salt, z.iter)), z.name)
	for i := 0; i < 200; i++ {
		name := "nx" + itoa(i) + ".rsa.test."
		c := cover(nsec3Hash(mustNameWire(name), z.salt, z.iter))
		if nameEqual(c.Name, wc.Name) || nameEqual(c.Name, apex) || nameEqual(wc.Name, apex) {
			continue
		}
		m := &dnsMsg{QName: mustNameWire(name), QType: dnsTypeA, HasQ: true}
		m.setRcode(rcodeNXDomain)
		add := func(n []byte, ty uint16) {
			if ty == dnsTypeNSEC3 {
				for _, rr := range z.nsecs {
					if nameEqual(rr.Name, n) {
						m.Auth = append(m.Auth, rr)
					}
				}
			} else {
				m.Auth = append(m.Auth, z.sets[skey(n, ty)]...)
			}
			m.Auth = append(m.Auth, z.sigs[skey(n, ty)]...)
		}
		add(z.name, dnsTypeSOA)
		add(apex, dnsTypeNSEC3)
		add(c.Name, dnsTypeNSEC3)
		v := p.selectView(dnsClient{}, name)
		r := &secRun{d: d, p: p, v: v, ctx: context.Background(), ups: d.upstreamsFor(p, v), now: d.now()}
		if res := r.validate(m, mustNameWire(name), dnsTypeA); res.state != secBogus || !strings.Contains(res.why, "wildcard") {
			t.Errorf("%s without the wildcard proof: %v %s", name, res.state, res.why)
		}
		add(wc.Name, dnsTypeNSEC3)
		if res := r.validate(m, mustNameWire(name), dnsTypeA); res.state != secSecure {
			t.Errorf("%s with the wildcard proof: %v %s", name, res.state, res.why)
		}
		return
	}
	t.Skip("no suitable name found")
}

const dnssecIOS = `ip dns server
ip dns dnssec validate
ip dns dnssec trust-anchor . ds 20326 8 2 e06d44b80b8f1d39a95c0b0d7c65d08458e880409bbc683457104237c7f8ec8d
ip dns dnssec trust-anchor Corp.Example. dnskey 257 3 13 GojIhhXUN/u4v54ZQqGSnyhWJwaubCvTmeexv7bR6edbkrSqQpF64cYbcB7wNcP+e+MAnLr+Wi9xMWyQLc8NAA==
ip dns dnssec negative-trust-anchor broken.example.
ip dns dnssec negative-trust-anchor lan
ip name-server 9.9.9.9
ip dns view corp
 dns forwarder 10.1.1.53
 dns dnssec insecure
`

func TestDNSSECIOSRoundTrip(t *testing.T) {
	c, err := parseIOS("router-id 192.0.2.1\n" + dnssecIOS)
	if err != nil {
		t.Fatal(err)
	}
	s := c.DNS.DNSSEC
	if s == nil || !s.Validate || len(s.TrustAnchors) != 2 || s.TrustAnchors[1].Zone != "corp.example" || s.TrustAnchors[0].Digest != strings.ToUpper(s.TrustAnchors[0].Digest) ||
		len(s.NegativeAnchors) != 2 || s.NegativeAnchors[0] != "broken.example" || !c.DNS.Views[0].DNSSECInsecure {
		t.Fatalf("parsed %+v views %+v", s, c.DNS.Views)
	}
	text := renderIOS(c)
	for _, want := range []string{"ip dns dnssec validate\n", "ip dns dnssec trust-anchor . ds 20326 8 2 E06D44B8", "ip dns dnssec trust-anchor corp.example dnskey 257 3 13 GojI",
		"ip dns dnssec negative-trust-anchor broken.example\n", " dns dnssec insecure\n"} {
		if !strings.Contains(text, want) {
			t.Errorf("rendering lacks %q:\n%s", want, text)
		}
	}
	back, err := parseIOS(text)
	if err != nil {
		t.Fatal(err)
	}
	if again := renderIOS(back); again != text {
		t.Errorf("round trip differs\n%s\n---\n%s", text, again)
	}
	p, err := compileDNS(back)
	if err != nil || p.sec == nil || p.sec.builtin || p.sec.anchors["corp.example"] == nil {
		t.Errorf("compiled %+v %v", p.sec, err)
	}
	// anchors alone, validation off: kept in the configuration, nothing validated
	c2, err := parseIOS("router-id 192.0.2.1\nip dns server\nip dns dnssec negative-trust-anchor x.example\n")
	if err != nil || c2.DNS.DNSSEC == nil || c2.DNS.DNSSEC.Validate {
		t.Fatal(err)
	}
	if p, _ := compileDNS(c2); p.sec != nil {
		t.Error("validating without ip dns dnssec validate")
	}
	if _, err := parseIOS("router-id 192.0.2.1\nip dns server\nip dns dnssec trust-anchor x.example ds 1 13 2 abcd\n"); err == nil {
		t.Error("a short digest accepted")
	}
	if _, err := parseIOS("router-id 192.0.2.1\nip dns dnssec validate\n"); err == nil {
		t.Error("ip dns dnssec without ip dns server accepted")
	}
}

func TestCLIDNSSEC(t *testing.T) {
	h := sharedHierarchy(t)
	d, _, _ := dnssecRig(t, func(c *DNSConfig) { c.DNSSEC.NegativeAnchors = []string{"broken.example"} }, h)
	r := &Router{dns: d}
	mux := http.NewServeMux()
	mux.HandleFunc("/api/dns/dnssec", r.handleDNSSEC)
	mux.HandleFunc("/api/dns/dnssec/test", r.handleDNSSECTest)
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	out := &strings.Builder{}
	c := &cliCtx{api: strings.TrimPrefix(srv.URL, "http://"), out: out, host: "r1", clock: func() time.Time { return testNow }}
	secQuery(t, d, "www.sec.test", dnsTypeA, true, false, false)
	secQuery(t, d, "tampered.sec.test", dnsTypeA, true, false, false)
	got := cliRun(t, c, out, "show ip dns dnssec")
	wantLines(t, got, "DNSSEC validation: on", "Trust anchors: 1", "Negative trust anchors: broken.example", "1 secure", "1 bogus")
	got = cliRun(t, c, out, "show ip dns dnssec trust-anchors")
	wantLines(t, got, "Zone", ".", "DS", "ECDSAP256SHA256", "configured", "broken.example")
	got = cliRun(t, c, out, "show ip dns dnssec statistics")
	wantLines(t, got, "secure", "bogus", "lookups")
	got = cliRun(t, c, out, "test ip dns dnssec tampered.sec.test")
	wantLines(t, got, "tampered.sec.test. A", "bogus", "Reason:", "does not verify", "SERVFAIL", "Chain of trust:", "zone sec.test. secure")
	got = cliRun(t, c, out, "test ip dns dnssec www.insec.test aaaa")
	wantLines(t, got, "www.insec.test. AAAA", "insecure", "unsigned delegation")
	if _, ok := parseDNSType("TYPE65"); !ok {
		t.Error("TYPE65")
	}
	if _, ok := parseDNSType("NOPE"); ok {
		t.Error("NOPE accepted")
	}
}

// Mangled upstream answers must never crash the validator, and never come out
// secure when a signed record was changed.
func TestDNSSECMangledAnswers(t *testing.T) {
	h := sharedHierarchy(t)
	d, _, _ := dnssecRig(t, nil, h)
	p := d.plan.Load()
	rng := mrand.New(mrand.NewSource(7))
	names := []struct {
		n  string
		qt uint16
	}{{"www.sec.test", dnsTypeA}, {"nx.sec.test", dnsTypeA}, {"nx.rsa.test", dnsTypeA}, {"x.w.n3.test", dnsTypeA},
		{"www.dname.sec.test", dnsTypeA}, {"cname.sec.test", dnsTypeA}, {"b.c.sec.test", dnsTypeA}}
	for i := 0; i < 3000; i++ {
		c := names[rng.Intn(len(names))]
		m := h.answer(&dnsMsg{QName: mustNameWire(c.n), QType: c.qt, HasQ: true})
		secs := []*[]dnsRR{&m.Answer, &m.Auth}
		s := secs[rng.Intn(2)]
		if len(*s) == 0 {
			continue
		}
		j := rng.Intn(len(*s))
		rr := (*s)[j]
		orig := rr
		rr.Data = append([]byte(nil), rr.Data...)
		switch rng.Intn(4) {
		case 0:
			if len(rr.Data) > 0 {
				rr.Data[rng.Intn(len(rr.Data))] ^= byte(1 + rng.Intn(255))
			}
		case 1:
			rr.Data = rr.Data[:rng.Intn(len(rr.Data)+1)]
		case 2:
			rr.Name = mustNameWire("x" + itoa(rng.Intn(9)) + "." + c.n)
		default:
			rr.Type = uint16(rng.Intn(60))
		}
		(*s)[j] = rr
		v := p.selectView(dnsClient{}, c.n)
		r := &secRun{d: d, p: p, v: v, ctx: context.Background(), ups: d.upstreamsFor(p, v), now: d.now()}
		res := r.validate(m, mustNameWire(c.n), c.qt)
		changed := !bytes.Equal(orig.Data, rr.Data) || orig.Type != rr.Type
		if changed && res.state == secSecure && s == &m.Answer && rr.Type != dnsTypeRRSIG && j < len(m.Answer) && rr.Type == c.qt && nameEqual(rr.Name, mustNameWire(c.n)) {
			t.Errorf("%s: secure after changing %s", c.n, dnsTypeString(rr.Type))
		}
	}
}

// An upstream that stops at a CNAME into another zone (an authoritative server):
// the validator fetches the target itself.
func TestDNSSECChasesUnfinishedCNAME(t *testing.T) {
	h := sharedHierarchy(t)
	up, _ := fakeDNS(t, func(q *dnsMsg, _ bool) *dnsMsg {
		m := h.answer(q)
		if q.qkey() == "cname.sec.test" {
			m.Answer = slicesFilterRR(m.Answer, func(rr dnsRR) bool { return nameKey(rr.Name) == "cname.sec.test" })
		}
		return m
	})
	cfg := &DNSConfig{DNSSEC: &DNSSECConfig{Validate: true, TrustAnchors: []DNSSECAnchor{rootAnchor(h)}}}
	d, _ := testDNSCfg(t, cfg, up)
	a := secQuery(t, d, "cname.sec.test", dnsTypeA, false, false, true)
	if a.rcode != 0 || !a.ad || len(a.answers) != 2 || a.answers[1] != "192.0.2.10" {
		t.Errorf("unfinished CNAME chain: rcode %d AD %v %v", a.rcode, a.ad, a.answers)
	}
}

func slicesFilterRR(rrs []dnsRR, keep func(dnsRR) bool) []dnsRR {
	var out []dnsRR
	for _, rr := range rrs {
		if keep(rr) {
			out = append(out, rr)
		}
	}
	return out
}
