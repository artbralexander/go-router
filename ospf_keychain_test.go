package main

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func kcHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(strings.ReplaceAll(s, " ", ""))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// Hellos captured (tcpdump) from FRR 10.2.1 with "ip ospf authentication key-chain K",
// key 1 cryptographic-algorithm hmac-sha-256: once with key-string "abc" and once with a
// 40-character key, longer than the digest (RFC 2104 key handling, see ospf_keychain.go).
var frrHMACSHA256Hellos = []struct{ key, pkt string }{
	{"abc", "0201002cac120002000000000000000200000120 6b2613b7 ffff0000 00010201 00000004 00000000 00000000" +
		"862172aa22a682622cb5a8c71c75d554164a5f54b1f7479fc6529a84ecd83114"},
	{"0123456789012345678901234567890123456789", "0201002cac120002000000000000000200000120 6b2613f0 ffff0000 00010201 00000004 ac120002 00000000" +
		"5f05c988704214b4bafb427684f6233e3a78507b83ca3313c29732eeb2629bdf"},
}

func TestOSPFKeyChainFRRVectors(t *testing.T) {
	for _, v := range frrHMACSHA256Hellos {
		setKeyChains([]KeyChain{{Name: "K", Keys: []KeyChainKey{{ID: 1, KeyString: v.key, Algorithm: "hmac-sha-256"}}}})
		pkt := kcHex(t, v.pkt)
		a := &OSPFAuth{Type: "key-chain", KeyChain: "K"}
		body, err := openOSPF(pkt, a, map[uint32]uint32{})
		if err != nil {
			t.Fatalf("key %q: FRR's hello rejected: %v", v.key, err)
		}
		if len(body) != 44 {
			t.Fatalf("body %d bytes", len(body))
		}
		// we produce the same bytes
		plain := append([]byte(nil), pkt[:44]...)
		seq := binary.BigEndian.Uint32(pkt[20:24])
		if got := sealOSPF(plain, a, seq); !bytes.Equal(got, pkt) {
			t.Errorf("key %q: our hello\n%x\nFRR's\n%x", v.key, got, pkt)
		}
		// a changed byte, the wrong key, or an unknown key id fail
		bad := append([]byte(nil), pkt...)
		bad[30] ^= 1
		if _, err := openOSPF(bad, a, map[uint32]uint32{}); err == nil {
			t.Error("tampered packet accepted")
		}
		setKeyChains([]KeyChain{{Name: "K", Keys: []KeyChainKey{{ID: 1, KeyString: v.key + "x", Algorithm: "hmac-sha-256"}}}})
		if _, err := openOSPF(pkt, a, map[uint32]uint32{}); err == nil {
			t.Error("wrong key accepted")
		}
		setKeyChains([]KeyChain{{Name: "K", Keys: []KeyChainKey{{ID: 2, KeyString: v.key, Algorithm: "hmac-sha-256"}}}})
		if _, err := openOSPF(pkt, a, map[uint32]uint32{}); err == nil || !strings.Contains(err.Error(), "no key 1") {
			t.Errorf("unknown key id: %v", err)
		}
	}
	// the RFC 5709 key form (a long key hashed first) is accepted too
	key := strings.Repeat("k", 40)
	setKeyChains([]KeyChain{{Name: "K", Keys: []KeyChainKey{{ID: 1, KeyString: key, Algorithm: "hmac-sha-256"}}}})
	pkt := kcHex(t, frrHMACSHA256Hellos[0].pkt)[:44]
	pkt = append(pkt, rfc5709Digest(keyChainHash("hmac-sha-256"), []byte(key), pkt, true)...)
	if _, err := openOSPF(pkt, &OSPFAuth{Type: "key-chain", KeyChain: "K"}, map[uint32]uint32{}); err != nil {
		t.Errorf("RFC 5709 long-key form rejected: %v", err)
	}
}

func TestOSPFKeyChainAlgorithmsAndLifetimes(t *testing.T) {
	now := time.Now().UTC()
	past := &KeyLifetime{Start: now.Add(-2 * time.Hour).Format(time.RFC3339), End: now.Add(-time.Hour).Format(time.RFC3339)}
	future := &KeyLifetime{Start: now.Add(time.Hour).Format(time.RFC3339)}
	open := &KeyLifetime{Start: now.Add(-time.Hour).Format(time.RFC3339)}
	hello := func() []byte { return buildOSPF(1, 0x01010101, 0, make([]byte, 20)) }
	a := &OSPFAuth{Type: "key-chain", KeyChain: "C"}
	for _, alg := range keyChainAlgorithms {
		setKeyChains([]KeyChain{{Name: "C", Keys: []KeyChainKey{{ID: 9, KeyString: "s3cret", Algorithm: alg}}}})
		pkt := sealOSPF(hello(), a, 77)
		if int(pkt[19]) != keyDigestLen(KeyChainKey{Algorithm: alg}) || len(pkt) != 44+int(pkt[19]) || pkt[18] != 9 {
			t.Fatalf("%s: trailer %d bytes, key id %d", alg, pkt[19], pkt[18])
		}
		if _, err := openOSPF(pkt, a, map[uint32]uint32{}); err != nil {
			t.Errorf("%s: %v", alg, err)
		}
	}
	// sending: the lowest key valid now; keys out of their send lifetime are skipped
	setKeyChains([]KeyChain{{Name: "C", Keys: []KeyChainKey{
		{ID: 3, KeyString: "three", Algorithm: "hmac-sha-1", SendLifetime: open},
		{ID: 1, KeyString: "one", Algorithm: "hmac-sha-256", SendLifetime: past, AcceptLifetime: past},
		{ID: 2, KeyString: "two", Algorithm: "hmac-sha-512", SendLifetime: future},
	}}})
	pkt := sealOSPF(hello(), a, 78)
	if pkt[18] != 3 || pkt[19] != 20 {
		t.Fatalf("signed with key %d (%d bytes), want 3", pkt[18], pkt[19])
	}
	if _, err := openOSPF(pkt, a, map[uint32]uint32{}); err != nil {
		t.Error(err)
	}
	// accepting: key 1's accept lifetime is over, key 2 (no accept lifetime) still accepts
	setKeyChains([]KeyChain{{Name: "X", Keys: []KeyChainKey{{ID: 1, KeyString: "one", Algorithm: "hmac-sha-256"}, {ID: 2, KeyString: "two", Algorithm: "hmac-sha-512"}}}})
	p1 := sealOSPF(hello(), &OSPFAuth{Type: "key-chain", KeyChain: "X"}, 79)
	setKeyChains([]KeyChain{{Name: "X", Keys: []KeyChainKey{{ID: 2, KeyString: "two", Algorithm: "hmac-sha-512", SendLifetime: past}}}})
	p2 := sealOSPF(hello(), &OSPFAuth{Type: "key-chain", KeyChain: "X"}, 80)
	if p2 != nil {
		t.Fatal("signed although no key may send: the packet must not go out")
	}
	setKeyChains([]KeyChain{{Name: "X", Keys: []KeyChainKey{
		{ID: 1, KeyString: "one", Algorithm: "hmac-sha-256", AcceptLifetime: past},
		{ID: 2, KeyString: "two", Algorithm: "hmac-sha-512"}}}})
	if _, err := openOSPF(p1, &OSPFAuth{Type: "key-chain", KeyChain: "X"}, map[uint32]uint32{}); err == nil {
		t.Error("key 1 accepted after its accept lifetime")
	}
	// replayed sequence numbers are refused, as for MD5
	setKeyChains([]KeyChain{{Name: "C", Keys: []KeyChainKey{{ID: 1, KeyString: "k", Algorithm: "hmac-sha-256"}}}})
	last := map[uint32]uint32{}
	if _, err := openOSPF(sealOSPF(hello(), a, 100), a, last); err != nil {
		t.Fatal(err)
	}
	if _, err := openOSPF(sealOSPF(hello(), a, 99), a, last); err == nil {
		t.Error("older sequence number accepted")
	}
	// show ip ospf interface text
	if s := ospfAuthText(a, now); !strings.Contains(s, "key chain C, sending with key id 1 (hmac-sha-256)") {
		t.Error(s)
	}
	setKeyChains(nil)
}

const keyChainIOS = `router-id 1.1.1.1
interface eth1
 ip address 10.1.0.1 255.255.255.0
 ip ospf 1 area 0
 ip ospf authentication key-chain OSPF-KEYS
router ospf 1
key chain OSPF-KEYS
 key 1
  key-string firstsecret
  cryptographic-algorithm hmac-sha-256
  send-lifetime 00:00:00 Jan 1 2024 12:00:00 1 Jun 2030
  accept-lifetime 00:00:00 1 January 2024 infinite
 key 2
  key-string secondsecret
  cryptographic-algorithm hmac-sha-512
  send-lifetime 00:00:00 Jun 1 2030 duration 86400
`

func TestKeyChainIOS(t *testing.T) {
	c, err := parseIOS(keyChainIOS)
	if err != nil {
		t.Fatal(err)
	}
	if len(c.KeyChains) != 1 || len(c.KeyChains[0].Keys) != 2 {
		t.Fatalf("%+v", c.KeyChains)
	}
	k1, k2 := c.KeyChains[0].Keys[0], c.KeyChains[0].Keys[1]
	if k1.SendLifetime.Start != "2024-01-01T00:00:00Z" || k1.SendLifetime.End != "2030-06-01T12:00:00Z" || k1.AcceptLifetime.End != "" || k2.SendLifetime.End != "2030-06-02T00:00:00Z" {
		t.Errorf("lifetimes %+v %+v %+v", k1.SendLifetime, k1.AcceptLifetime, k2.SendLifetime)
	}
	if a := c.OSPF.Interfaces[0].Auth; a == nil || a.Type != "key-chain" || a.KeyChain != "OSPF-KEYS" {
		t.Fatalf("auth %+v", a)
	}
	out := renderIOS(c)
	wantLines(t, out, "key chain OSPF-KEYS", " key 1", "  key-string firstsecret", "  cryptographic-algorithm hmac-sha-256",
		"  send-lifetime 00:00:00 Jan 1 2024 12:00:00 Jun 1 2030", "  accept-lifetime 00:00:00 Jan 1 2024 infinite",
		"  send-lifetime 00:00:00 Jun 1 2030 00:00:00 Jun 2 2030", " ip ospf authentication key-chain OSPF-KEYS")
	back, err := parseIOS(out)
	if err != nil {
		t.Fatal(err)
	}
	if renderIOS(back) != out {
		t.Errorf("round trip differs\n%s\n---\n%s", out, renderIOS(back))
	}
	// the secrets are hidden, the key ids are not
	hidden := redactIOS(out)
	if strings.Contains(hidden, "firstsecret") || !strings.Contains(hidden, "\n key 1\n") || !strings.Contains(hidden, "\n key 2\n") {
		t.Errorf("redacted:\n%s", hidden)
	}
	if restored, err := restoreIOSSecrets(hidden, out); err != nil || restored != out {
		t.Errorf("restore: %v\n%s", err, restored)
	}
	if d := strings.Join(contextualDiff("", out, false), "\n"); strings.Contains(d, "firstsecret") || !strings.Contains(d, "+ key 1") {
		t.Errorf("diff:\n%s", d)
	}
	js, _ := json.Marshal(redactedConfig(c))
	if strings.Contains(string(js), "secondsecret") {
		t.Error("JSON shows the key string")
	}

	for name, text := range map[string]string{
		"undefined chain": strings.Replace(keyChainIOS, "key-chain OSPF-KEYS", "key-chain NOPE", 1),
		"no algorithm":    strings.Replace(keyChainIOS, "  cryptographic-algorithm hmac-sha-512\n", "", 1),
		"key id > 255":    strings.Replace(keyChainIOS, " key 2\n", " key 256\n", 1),
		"long md5 key":    strings.Replace(strings.Replace(keyChainIOS, "hmac-sha-256", "md5", 1), "firstsecret", "aaaaaaaaaaaaaaaaaaaa", 1),
		"bad date":        strings.Replace(keyChainIOS, "Jan 1 2024 12", "Feb 30 2024 12", 1),
		"end before":      strings.Replace(keyChainIOS, "12:00:00 1 Jun 2030", "12:00:00 1 Jun 2020", 1),
	} {
		if _, err := parseIOS(text); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// Not parallel: the key chain registry is global, and a parallel test that starts a
// router would replace it.
func TestOSPFKeyChainLab(t *testing.T) {
	// each router reads its own chain name; both are in the one registry
	setKeyChains([]KeyChain{
		{Name: "LAB-A", Keys: []KeyChainKey{{ID: 5, KeyString: "labsecret", Algorithm: "hmac-sha-384"}}},
		{Name: "LAB-B", Keys: []KeyChainKey{{ID: 5, KeyString: "labsecret", Algorithm: "hmac-sha-384"}}},
	})
	t.Cleanup(func() { setKeyChains(nil) })
	l := newOSPFLab(t)
	r1 := l.router("r1", "1.1.1.1", OSPFConfig{}, labIf{seg: "kc", addr: "10.0.12.1/24", cost: 10}, labIf{addr: "10.1.1.1/32", loop: true})
	r2 := l.router("r2", "2.2.2.2", OSPFConfig{}, labIf{seg: "kc", addr: "10.0.12.2/24", cost: 10})
	for _, o := range []*OSPF{r1, r2} {
		o.mu.Lock()
		c := *o.cfg
		c.Interfaces = append([]OSPFIfaceConf(nil), c.Interfaces...)
		c.Interfaces[0].Auth = &OSPFAuth{Type: "key-chain", KeyChain: map[*OSPF]string{r1: "LAB-A", r2: "LAB-B"}[o]}
		o.mu.Unlock()
		o.reconfigure(&c)
	}
	ospfWantRoute(t, r2, "10.1.1.1/32", 0)
	if st := r2.Status(); !strings.Contains(st.Interfaces[0].Auth, "key chain LAB-B") {
		t.Errorf("status %+v", st.Interfaces)
	}
}

func TestCLIShowKeyChain(t *testing.T) {
	mux := http.NewServeMux()
	now := time.Now().UTC()
	setKeyChains([]KeyChain{{Name: "K", Keys: []KeyChainKey{
		{ID: 1, KeyString: "x", Algorithm: "hmac-sha-256", SendLifetime: &KeyLifetime{Start: now.Add(-time.Hour).Format(time.RFC3339), End: now.Add(-time.Minute).Format(time.RFC3339)}},
		{ID: 2, KeyString: "y", Algorithm: "md5"}}}})
	defer setKeyChains(nil)
	registerKeyChainAPI(mux, func(w http.ResponseWriter, v any) { json.NewEncoder(w).Encode(v) })
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	out := &strings.Builder{}
	c := &cliCtx{api: strings.TrimPrefix(srv.URL, "http://"), out: out, host: "r1", clock: func() time.Time { return testNow }}
	got := cliRun(t, c, out, "show key chain K")
	wantLines(t, got, "Key-chain K:", "    key 1 -- text set, algorithm hmac-sha-256", "    key 2 -- text set, algorithm md5 (sending)", "        accept lifetime always valid [valid now]")
	if !strings.Contains(got, "[not valid now]") || strings.Contains(got, "x\n") {
		t.Errorf("show:\n%s", got)
	}
}
