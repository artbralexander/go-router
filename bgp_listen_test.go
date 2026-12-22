package main

import (
	"encoding/binary"
	"errors"
	"maps"
	"math/rand"
	"net"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestTCPMD5Range(t *testing.T) {
	b, err := tcpMD5Prefix(pfx("10.1.0.0/16"), "k", true)
	if err != nil || b[128] != 1 || b[129] != 16 || string(b[18:24]) != "\xff\xff\x0a\x01\x00\x00" {
		t.Fatalf("%v % x", err, b[:140])
	}
	b, err = tcpMD5Prefix(pfx("2001:db8::/32"), "k", true)
	if err != nil || b[128] != 1 || b[129] != 32 {
		t.Fatalf("%v % x", err, b[:140])
	}
	// one address: the option every kernel has, without flags
	if b, err = tcpMD5Prefix(pfx("10.1.2.3/32"), "k", false); err != nil || b[128] != 0 || b[129] != 0 {
		t.Fatalf("%v % x", err, b[:140])
	}
	// removal: key length 0
	if b, err = tcpMD5Prefix(pfx("10.1.2.3/32"), "", false); err != nil || binary.LittleEndian.Uint16(b[130:]) != 0 {
		t.Fatalf("%v % x", err, b[:140])
	}
	if _, err = tcpMD5Prefix(pfx("2001:db8::/32"), "k", false); err == nil {
		t.Fatal("IPv6 range on an IPv4 socket")
	}
	k := &TCPAOConfig{"hmac-sha-1-96", 1, 2, "k"}
	if b, err = tcpAOPrefix(pfx("10.1.0.0/16"), k, true, false); err != nil || b[202] != 16 {
		t.Fatalf("%v", err)
	}
}

func TestDiagConnMD5(t *testing.T) {
	q := inetDiagConnReq(netip.MustParseAddrPort("[::ffff:192.0.2.1]:179"), netip.MustParseAddrPort("192.0.2.2:40000"), 7)
	if len(q) != 56 || q[0] != 2 || q[1] != 6 || q[2] != 2 || string(q[8:16]) != "\x00\xb3\x9c\x40\xc0\x00\x02\x01" || string(q[28:32]) != "\xc0\x00\x02\x02" ||
		binary.NativeEndian.Uint32(q[44:]) != 7 || string(q[48:]) != "\xff\xff\xff\xff\xff\xff\xff\xff" {
		t.Fatalf("% x", q)
	}
	if q = inetDiagConnReq(netip.MustParseAddrPort("[2001:db8::1]:179"), netip.MustParseAddrPort("[2001:db8::2]:4"), 0); q[0] != 10 || q[43] != 2 {
		t.Fatalf("% x", q)
	}
	msg := make([]byte, 72)
	msg[0], msg[1] = 2, 1
	attr := func(typ uint16, body []byte) {
		a := make([]byte, 4, 4+len(body))
		binary.NativeEndian.PutUint16(a, uint16(4+len(body)))
		binary.NativeEndian.PutUint16(a[2:], typ)
		msg = append(append(msg, a...), body...)
		for len(msg)%4 != 0 {
			msg = append(msg, 0)
		}
	}
	attr(8, []byte{0}) // INET_DIAG_SHUTDOWN
	key := make([]byte, 100)
	key[0], key[1] = 2, 32
	binary.NativeEndian.PutUint16(key[2:], 3)
	copy(key[20:], "abc")
	attr(18, key)
	keys, listening, ok := parseDiagMD5(msg)
	if !ok || listening || !slices.Equal(keys, []string{"abc"}) {
		t.Fatal(keys, listening, ok)
	}
	if keys, _, ok = parseDiagMD5(msg[:72]); !ok || len(keys) != 0 {
		t.Fatal("an unsigned connection has no key")
	}
	msg[1] = 10
	if _, listening, _ = parseDiagMD5(msg); !listening {
		t.Fatal("the listener is not a connection")
	}
	for i := range msg { // cut short anywhere: no panic
		parseDiagMD5(msg[:i])
	}
}

func TestSubtractPrefixes(t *testing.T) {
	got := subtractPrefixes(pfx("10.0.0.0/30"), []netip.Prefix{pfx("10.0.0.2/32")})
	if want := []netip.Prefix{pfx("10.0.0.0/31"), pfx("10.0.0.3/32")}; !slices.Equal(got, want) {
		t.Fatal(got)
	}
	if got = subtractPrefixes(pfx("10.0.0.0/30"), []netip.Prefix{pfx("10.0.0.0/8")}); len(got) != 0 {
		t.Fatal(got)
	}
	if got = subtractPrefixes(pfx("2001:db8::/32"), []netip.Prefix{pfx("10.0.0.0/8")}); len(got) != 1 {
		t.Fatal(got)
	}
	if got = subtractPrefixes(pfx("::/0"), []netip.Prefix{pfx("2001:db8::1/128")}); len(got) != 128 {
		t.Fatal(len(got))
	}
	r := rand.New(rand.NewSource(1))
	for range 200 { // every address is in exactly one of the parts, or cut out
		var cut []netip.Prefix
		for range r.Intn(4) {
			c, _ := netip.AddrFrom4([4]byte{10, 0, 0, byte(r.Intn(256))}).Prefix(24 + r.Intn(9))
			cut = append(cut, c)
		}
		parts := subtractPrefixes(pfx("10.0.0.0/24"), cut)
		for i := range 256 {
			a := netip.AddrFrom4([4]byte{10, 0, 0, byte(i)})
			in := func(l []netip.Prefix) (n int) {
				for _, p := range l {
					if p.Contains(a) {
						n++
					}
				}
				return n
			}
			if n := in(parts); n != 1 && in(cut) == 0 || n != 0 && in(cut) > 0 {
				t.Fatalf("%s is in %d of %v, cut %v", a, n, parts, cut)
			}
		}
	}
}

func md5Key(s string) lnKey { return lnKey{Password: s} }
func aoKey(s string) lnKey  { return lnKey{AO: TCPAOConfig{"hmac-sha-1-96", 1, 1, s}} }

func TestWantKeys(t *testing.T) {
	ao := aoKey("ao").AO
	c := &BGPConfig{ASN: 65001, Neighbors: []NeighborConfig{
		{Address: "10.0.0.1", RemoteAS: 1, Password: "one"},
		{Address: "10.0.0.2", RemoteAS: 1},
		{Address: "10.0.0.3", RemoteAS: 1, TCPAO: &ao},
		{Address: "2001:db8::1", RemoteAS: 1, Password: "six"},
		{Address: "fe80::9%eth1", RemoteAS: 1, Password: "a"}, {Address: "fe80::9%eth2", RemoteAS: 1, Password: "b"},
		{Address: "eth3", Interface: true, RemoteAS: 1, Password: "if"}},
		PeerGroups:   map[string]NeighborConfig{"G": {RemoteAS: 1, Password: "grp"}, "O": {RemoteAS: 1}, "A": {RemoteAS: 1, TCPAO: &ao}},
		ListenRanges: []ListenRange{{Prefix: "10.0.0.7/29", PeerGroup: "G"}, {Prefix: "10.0.0.4/31", PeerGroup: "O"}, {Prefix: "10.1.0.0/30", PeerGroup: "A"}}}
	b, err := newBGP(c, ip("192.0.2.1"), nil)
	if err != nil {
		t.Fatal(err)
	}
	b.peers[ip("10.0.0.6")] = &Peer{dynamic: "10.0.0.0/29", cfg: NeighborConfig{Password: "grp"}}
	want := map[netip.Prefix]lnKey{
		pfx("10.0.0.1/32"): md5Key("one"), pfx("10.0.0.3/32"): {AO: ao}, pfx("2001:db8::1/128"): md5Key("six"),
		pfx("fe80::9/128"): md5Key("a"),
		// the range, without the neighbors and the range that have no MD5 key
		pfx("10.0.0.0/31"): md5Key("grp"), pfx("10.0.0.6/31"): md5Key("grp"), pfx("10.1.0.0/30"): {AO: ao},
	}
	if got := b.wantKeys(); !maps.Equal(got, want) {
		t.Fatalf("got %v\nwant %v", got, want)
	}
	if b.rangeKey(ip("10.0.0.5")).isSet() || b.rangeKey(ip("10.0.0.6")) != md5Key("grp") || b.rangeKey(ip("10.9.0.6")).isSet() {
		t.Fatal("range keys")
	}

	// two neighbors with one link-local address: the second is told, not let in
	set := func(netip.Prefix, lnKey, bool) error { return nil }
	b.lis.ln, b.lis.set = fakeListener{}, set
	b.syncKeys()
	if why := b.inboundProblem(b.peerAt(ip("fe80::9%eth1"))); why != "" {
		t.Fatal(why)
	}
	if why := b.inboundProblem(b.peerAt(ip("fe80::9%eth2"))); !strings.Contains(why, "different key") {
		t.Fatal(why)
	}
	if b.inboundProblem(b.peerAt(ip("10.0.0.2"))) != "" || b.inboundProblem(b.peerAt(ip("10.0.0.1"))) != "" {
		t.Fatal("problem without a cause")
	}
	b.lis.close("not listening: x")
	if b.inboundProblem(b.peerAt(ip("10.0.0.2"))) != "" || b.inboundProblem(b.peerAt(ip("10.0.0.1"))) != "not listening: x" {
		t.Fatal("not listening")
	}
}

// fakeSock behaves as the kernel does: an MD5 key is replaced in place, a TCP-AO key is not.
type fakeSock struct {
	keys map[netip.Prefix]lnKey
	ops  []string
	fail map[netip.Prefix]error
}

func (f *fakeSock) set(p netip.Prefix, k lnKey, remove bool) error {
	if remove {
		f.ops = append(f.ops, "-"+p.String())
		if f.keys[p] != k {
			return errors.New("no such key")
		}
		delete(f.keys, p)
		return nil
	}
	f.ops = append(f.ops, "+"+p.String())
	if err := f.fail[p]; err != nil {
		return err
	}
	if h, ok := f.keys[p]; ok && (h.isAO() || k.isAO()) {
		return errors.New("key exists")
	}
	f.keys[p] = k
	return nil
}

func TestListenerKeysApply(t *testing.T) {
	f := &fakeSock{keys: map[netip.Prefix]lnKey{}, fail: map[netip.Prefix]error{}}
	l := &bgpListener{ln: fakeListener{}, set: f.set}
	a, b := pfx("10.0.0.1/32"), pfx("10.0.0.2/32")
	step := func(want map[netip.Prefix]lnKey, ops ...string) {
		t.Helper()
		f.ops = nil
		l.apply(want, time.Now(), discardLogger())
		if !reflect.DeepEqual(f.ops, ops) {
			t.Fatalf("operations %v, want %v", f.ops, ops)
		}
		if len(l.failed) == 0 && !maps.Equal(f.keys, want) {
			t.Fatalf("keys %v, want %v", f.keys, want)
		}
	}
	step(map[netip.Prefix]lnKey{a: md5Key("x"), b: aoKey("y")}, "+10.0.0.1/32", "+10.0.0.2/32")
	step(map[netip.Prefix]lnKey{a: md5Key("x"), b: aoKey("y")})
	step(map[netip.Prefix]lnKey{a: md5Key("x2"), b: aoKey("y2")}, "-10.0.0.2/32", "+10.0.0.1/32", "+10.0.0.2/32")
	if !l.held[b].replaced || !l.held[a].replaced {
		t.Fatal("a changed key is marked")
	}
	step(map[netip.Prefix]lnKey{a: aoKey("z")}, "-10.0.0.1/32", "-10.0.0.2/32", "+10.0.0.1/32")
	// changed by removing and adding the neighbor
	step(map[netip.Prefix]lnKey{}, "-10.0.0.1/32")
	step(map[netip.Prefix]lnKey{a: aoKey("z")}, "+10.0.0.1/32")
	if !l.held[a].replaced {
		t.Fatal("a key changed in two steps is not marked")
	}
	f.fail[b] = errors.New("refused")
	step(map[netip.Prefix]lnKey{a: aoKey("z"), b: md5Key("q")}, "+10.0.0.2/32")
	if l.failed[b] != "refused" {
		t.Fatal(l.failed)
	}
	f.fail[b] = nil
	step(map[netip.Prefix]lnKey{a: aoKey("z"), b: md5Key("q")}, "+10.0.0.2/32") // tried again
	f.fail[b] = errors.New("refused")
	step(map[netip.Prefix]lnKey{b: md5Key("q2")}, "-10.0.0.1/32", "+10.0.0.2/32", "-10.0.0.2/32")
	if _, ok := l.held[b]; ok || len(f.keys) != 0 {
		t.Fatal("the old key stays on the listener")
	}
}

type fakeListener struct{ net.Listener }

func (fakeListener) Close() error { return nil }

func TestListenerVerify(t *testing.T) {
	l := &bgpListener{held: map[netip.Prefix]heldKey{pfx("10.0.0.0/8"): {k: md5Key("range")}, pfx("10.0.0.1/32"): {k: md5Key("one")}}}
	now := time.Now()
	if err := l.verify(nil, ip("192.0.2.1"), lnKey{}, now); err != nil {
		t.Fatal("no key configured: ", err)
	}
	// refused before the kernel is asked: the listener does not have that key there
	for a, k := range map[string]string{"192.0.2.1": "x", "10.0.0.1": "range", "10.0.0.2": "one"} {
		if l.verify(nil, ip(a), md5Key(k), now) == nil {
			t.Errorf("%s with %s accepted", a, k)
		}
	}
}

func TestCLIShowInboundRefused(t *testing.T) {
	_, c, out := newFakeRouter(t)
	cliRun(t, c, out, "show bgp neighbors 10.91.4.3")
	wantLines(t, out.String(), "  Incoming connections are refused: not listening: x")
	out.Reset()
	cliRun(t, c, out, "show bgp neighbors 10.91.1.3")
	if strings.Contains(out.String(), "refused:") {
		t.Error(out.String())
	}
}

func TestVRFNeighborTCPAO(t *testing.T) {
	c, err := parseIOS(`router-id 192.0.2.1
vrf definition red
!
router bgp 65001
 address-family ipv4 vrf red
  neighbor 198.51.100.2 remote-as 65002
  neighbor 198.51.100.2 tcp-ao hmac-sha-1-96 5 9 example-only-key
  neighbor 198.51.100.2 activate
 exit-address-family
end
`)
	if err != nil {
		t.Fatal(err)
	}
	if k := c.VRFs[0].BGP.Neighbors[0].TCPAO; k == nil || k.SendID != 5 {
		t.Fatalf("%+v", c.VRFs[0].BGP.Neighbors[0])
	}
	d, err := parseIOS(renderIOS(c))
	if err != nil || !reflect.DeepEqual(c, d) {
		t.Fatal(renderIOS(c), err)
	}
}
