package main

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"net/netip"
	"testing"
	"time"
)

func authCfg(alg string) *OSPF6Auth { return &OSPF6Auth{Algorithm: alg, KeyID: 7, Key: "s3cret"} }

func TestOSPF6AuthSealOpen(t *testing.T) {
	src := netip.MustParseAddr("fe80::1")
	pkt := buildOSPF6(ospfHello, 0x01010101, 0, 0, []byte{1, 2, 3, 4, 5, 6, 7, 8})
	for alg, dl := range map[string]int{"hmac-sha-1": 20, "hmac-sha-256": 32, "hmac-sha-384": 48, "hmac-sha-512": 64} {
		a := authCfg(alg)
		if a.digestLen() != dl || a.trailerLen() != 16+dl {
			t.Errorf("%s lengths %d %d", alg, a.digestLen(), a.trailerLen())
		}
		sealed := sealOSPF6(pkt, src, a, 100)
		if len(sealed) != len(pkt)+a.trailerLen() {
			t.Fatalf("%s: sealed length %d", alg, len(sealed))
		}
		// header of the trailer: type 1, length, reserved 0, key id, sequence
		tr := sealed[len(pkt):]
		if binary.BigEndian.Uint16(tr[0:]) != 1 || int(binary.BigEndian.Uint16(tr[2:])) != a.trailerLen() ||
			binary.BigEndian.Uint16(tr[4:]) != 0 || binary.BigEndian.Uint16(tr[6:]) != 7 || binary.BigEndian.Uint64(tr[8:]) != 100 {
			t.Errorf("%s: trailer header % x", alg, tr[:16])
		}
		got, err := openOSPF6(sealed, src, a, map[uint32]uint64{})
		if err != nil || !bytes.Equal(got, pkt) {
			t.Errorf("%s: open: %v", alg, err)
		}
	}
}

func TestOSPF6AuthRejects(t *testing.T) {
	src := netip.MustParseAddr("fe80::1")
	a := authCfg("hmac-sha-256")
	pkt := buildOSPF6(ospfHello, 1, 0, 0, []byte{9, 9, 9, 9})
	sealed := sealOSPF6(pkt, src, a, 5)
	open := func(d []byte, s netip.Addr, k *OSPF6Auth) error {
		_, err := openOSPF6(d, s, k, map[uint32]uint64{})
		return err
	}
	if open(sealed, src, a) != nil {
		t.Fatal("control")
	}
	if open(sealed, netip.MustParseAddr("fe80::2"), a) == nil {
		t.Error("a different source address must fail (it is part of the digest)")
	}
	bad := *a
	bad.Key = "wrong"
	if open(sealed, src, &bad) == nil {
		t.Error("wrong key accepted")
	}
	bad = *a
	bad.KeyID = 8
	if open(sealed, src, &bad) == nil {
		t.Error("wrong key id accepted")
	}
	if open(sealed, src, authCfg("hmac-sha-512")) == nil {
		t.Error("wrong algorithm accepted")
	}
	tampered := append([]byte(nil), sealed...)
	tampered[17] ^= 1 // flip a body bit
	if open(tampered, src, a) == nil {
		t.Error("modified packet accepted")
	}
	tampered = append([]byte(nil), sealed...)
	tampered[len(tampered)-1] ^= 1
	if open(tampered, src, a) == nil {
		t.Error("modified digest accepted")
	}
	if open(pkt, src, a) == nil {
		t.Error("a packet without trailer accepted when authentication is on")
	}
	if open(sealed[:len(sealed)-3], src, a) == nil {
		t.Error("truncated trailer accepted")
	}
	// without authentication configured the trailer is ignored
	if got, err := openOSPF6(sealed, src, nil, nil); err != nil || !bytes.Equal(got, pkt) {
		t.Errorf("no auth: %v", err)
	}
}

func TestOSPF6AuthReplay(t *testing.T) {
	src := netip.MustParseAddr("fe80::1")
	a := authCfg("hmac-sha-256")
	last := map[uint32]uint64{}
	mk := func(rid uint32, seq uint64) []byte {
		return sealOSPF6(buildOSPF6(ospfHello, rid, 0, 0, nil), src, a, seq)
	}
	if _, err := openOSPF6(mk(1, 10), src, a, last); err != nil {
		t.Fatal(err)
	}
	if _, err := openOSPF6(mk(1, 10), src, a, last); err == nil {
		t.Error("replayed sequence number accepted")
	}
	if _, err := openOSPF6(mk(1, 9), src, a, last); err == nil {
		t.Error("older sequence number accepted")
	}
	if _, err := openOSPF6(mk(1, 11), src, a, last); err != nil {
		t.Error("newer sequence number rejected")
	}
	if _, err := openOSPF6(mk(2, 3), src, a, last); err != nil {
		t.Error("sequence numbers are tracked per router")
	}
}

func TestOSPF6AuthSequenceMonotonic(t *testing.T) {
	prev := nextCryptoSeq6()
	for i := 0; i < 1000; i++ {
		n := nextCryptoSeq6()
		if n <= prev {
			t.Fatalf("not increasing: %d then %d", prev, n)
		}
		prev = n
	}
}

func TestOSPF6AuthApad(t *testing.T) {
	a := apad(netip.MustParseAddr("fe80::1"), 32)
	if len(a) != 32 || a[0] != 0xfe || a[15] != 1 || !bytes.Equal(a[16:20], []byte{0x87, 0x8f, 0xe1, 0xf3}) || !bytes.Equal(a[28:], []byte{0x87, 0x8f, 0xe1, 0xf3}) {
		t.Errorf("% x", a)
	}
	if len(apad(netip.MustParseAddr("fe80::1"), 20)) != 20 {
		t.Error("sha-1 length")
	}
}

func TestOSPF6AuthValidation(t *testing.T) {
	ok := &OSPF6Auth{Algorithm: "hmac-sha-256", KeyID: 1, Key: "k"}
	if ok.validate("x") != nil || (*OSPF6Auth)(nil).validate("x") != nil {
		t.Fatal("valid rejected")
	}
	for name, a := range map[string]*OSPF6Auth{
		"algorithm":  {Algorithm: "md5", KeyID: 1, Key: "k"},
		"key id 0":   {Algorithm: "hmac-sha-1", KeyID: 0, Key: "k"},
		"key id big": {Algorithm: "hmac-sha-1", KeyID: 70000, Key: "k"},
		"no key":     {Algorithm: "hmac-sha-1", KeyID: 1},
	} {
		if a.validate("x") == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

func TestOSPF6AuthIOSRoundTrip(t *testing.T) {
	text := "router-id 1.1.1.1\ninterface eth0\n ipv6 address 2001:db8:1::1/64\n ipv6 ospf 1 area 0\n ipv6 ospf authentication key-id 3 hash-algo hmac-sha-384 key topsecret\nipv6 router ospf 1\n"
	c, err := parseIOS(text)
	if err != nil {
		t.Fatal(err)
	}
	a := c.OSPF6.Interfaces[0].Auth
	if a == nil || a.KeyID != 3 || a.Algorithm != "hmac-sha-384" || a.Key != "topsecret" {
		t.Fatalf("%+v", a)
	}
	back, err := parseIOS(renderIOS(c))
	if err != nil || renderIOS(back) != renderIOS(c) {
		t.Fatalf("round trip: %v\n%s", err, renderIOS(c))
	}
	if _, err := parseIOS(text[:len(text)-len("ipv6 router ospf 1\n")] + "ipv6 router ospf 1\n"); err != nil {
		t.Fatal(err)
	}
	if _, err := parseIOS("router-id 1.1.1.1\ninterface eth0\n ipv6 address 2001:db8:1::1/64\n ipv6 ospf 1 area 0\n ipv6 ospf authentication key-id 3 hash-algo md5 key x\nipv6 router ospf 1\n"); err == nil {
		t.Error("bad algorithm accepted")
	}
}

// authNet: two routers, each side with its own authentication setting.
func authNet(t *testing.T, a1, a2 *OSPF6Auth) (r1, r2 *OSPF6) {
	l := newOSPF6Lab(t)
	mk := func(name, rid, addr, ll string, a *OSPF6Auth) *OSPF6 {
		return l.router(name, rid, OSPF6Config{}, labIf6{seg: "s", addr: addr, ll: ll, cost: 10, auth: a},
			labIf6{addr: "2001:db8:" + rid[:1] + "::1/128", loop: true})
	}
	return mk("r1", "1.1.1.1", "2001:db8:12::1/64", "fe80::1", a1), mk("r2", "2.2.2.2", "2001:db8:12::2/64", "fe80::2", a2)
}

func TestOSPF6AuthAdjacency(t *testing.T) {
	t.Parallel()
	a := authCfg("hmac-sha-256")
	r1, r2 := authNet(t, a, a)
	eventually(t, 30*time.Second, "full with authentication", func() bool { return ospf6Full(r1) == 1 && ospf6Full(r2) == 1 })
	ospf6WantRoute(t, r1, "2001:db8:2::1/128", 10)
}

func TestOSPF6AuthMismatchNoAdjacency(t *testing.T) {
	t.Parallel()
	good := authCfg("hmac-sha-256")
	wrong := &OSPF6Auth{Algorithm: "hmac-sha-256", KeyID: 7, Key: "other"}
	for name, pair := range map[string][2]*OSPF6Auth{"wrong key": {good, wrong}, "one side plain": {good, nil}} {
		r1, r2 := authNet(t, pair[0], pair[1])
		time.Sleep(3 * time.Second)
		if ospf6Full(r1) != 0 || ospf6Full(r2) != 0 {
			t.Errorf("%s: adjacency formed", name)
		}
	}
}

// A Hello captured from FRR 10.2.1 (ospf6d) with `authentication key-id 7 hash-algo
// hmac-sha-256 key labospf6`: our digest must reproduce FRR's byte for byte.
func TestOSPF6AuthFRRVector(t *testing.T) {
	const wire = "030100240a09000100000000000000000000000201000413000a00280a090001000000000001003000000007000000000000002a797972cb7651988a64485b136c5b03d08ea32b0279496d16db3bbe234569373d"
	data, _ := hex.DecodeString(wire)
	src := netip.MustParseAddr("fe80::cca1:a5ff:fe98:c8ca")
	a := &OSPF6Auth{Algorithm: "hmac-sha-256", KeyID: 7, Key: "labospf6"}
	pkt, err := openOSPF6(data, src, a, nil)
	if err != nil {
		t.Fatalf("FRR's packet does not verify: %v", err)
	}
	if len(pkt) != 36 {
		t.Errorf("packet length %d", len(pkt))
	}
	// and the reverse: sealing the same packet with the same sequence number gives FRR's bytes
	if got := sealOSPF6(pkt, src, a, 0x2a); !bytes.Equal(got, data) {
		t.Errorf("sealed packet differs from FRR's:\n%x\n%x", got, data)
	}
	// a key long enough to be hashed (key plus protocol id longer than the digest) works both ways
	long := &OSPF6Auth{Algorithm: "hmac-sha-1", KeyID: 1, Key: "a-rather-long-shared-secret-key"}
	s := sealOSPF6(pkt, src, long, 9)
	if _, err := openOSPF6(s, src, long, nil); err != nil {
		t.Error(err)
	}
}
