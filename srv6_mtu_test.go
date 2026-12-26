package main

import (
	"bytes"
	"encoding/binary"
	"math/rand"
	"net/netip"
	"testing"
	"time"
)

func TestSRv6PathMTUParse(t *testing.T) {
	out := `fc00:0:2:40:: via fe80::1 dev eth0 metric 1024 expires 594sec mtu 1400 pref medium
fcbb:bb00:3:e000:: from :: via fe80::1 dev eth0 metric 1024 mtu lock 1380 pref medium
2001:db8::9 via fe80::1 dev eth0 mtu 1300 pref medium
fc00:0:2:41:: via fe80::1 dev eth0 metric 1024
nonsense mtu
`
	all := []netip.Prefix{pfx("fc00::/32"), pfx("fcbb:bb00::/32")}
	for _, x := range []struct {
		to   []netip.Prefix
		want int
	}{{all, 1380}, {all[:1], 1400}, {nil, 0}, {[]netip.Prefix{pfx("fd00::/8")}, 0}} {
		if n := parseSRv6PMTU(out, x.to); n != x.want {
			t.Errorf("%v: %d, want %d", x.to, n, x.want)
		}
	}
}

func big6(size int, nh byte, body ...byte) []byte {
	p := make([]byte, size)
	p[0], p[6], p[7] = 0x60, nh, 64
	binary.BigEndian.PutUint16(p[4:], uint16(size-40))
	copy(p[8:], ip("fd01::2").AsSlice())
	copy(p[24:], ip("fd02::2").AsSlice())
	copy(p[40:], body)
	return p
}

func TestSRv6TooBig(t *testing.T) {
	p := big6(1488, 58, 128) // an echo request
	src, dst, m := srv6TooBig(p, 0, 1460)
	if src != ip("fd01::2") || dst != ip("fd02::2") || len(m) != 1240 || !bytes.Equal(m[:8], []byte{2, 0, 0, 0, 0, 0, 0x05, 0xb4}) || !bytes.Equal(m[8:], p[:1232]) {
		t.Errorf("%s %s %d % x", src, dst, len(m), m[:min(len(m), 8)])
	}
	if _, _, m := srv6TooBig(p[:100], 0, 1460); len(m) != 108 {
		t.Errorf("a cut-off packet: %d bytes", len(m))
	}
	ll, mc := big6(1488, 17), big6(1488, 17)
	copy(ll[8:], ip("fe80::1").AsSlice())
	copy(mc[24:], ip("ff0e::1").AsSlice())
	tcp := big6(20000, 6)
	tcp[52] = 8 << 4 // 32 bytes of header
	for _, x := range []struct {
		name string
		p    []byte
		gso  int
		want bool
	}{
		{"UDP", big6(1461, 17), 0, true},
		{"it fits", big6(1460, 17), 0, false},
		{"an ICMPv6 error", big6(1488, 58, 1), 0, false},
		{"an ICMPv6 error behind options", big6(1488, 60, 58, 0, 0, 0, 0, 0, 0, 0, 3), 0, false},
		{"an echo behind options", big6(1488, 60, 58, 0, 0, 0, 0, 0, 0, 0, 128), 0, true},
		{"options without end", big6(1488, 0, 0, 255), 0, false},
		{"a link-local source", ll, 0, false},
		{"multicast", mc, 0, false},
		{"segments that fit, put together", tcp, 1388, false},
		{"segments that do not", tcp, 1389, true},
		{"IPv4", append([]byte{0x45}, make([]byte, 1499)...), 0, false},
		{"short", big6(1488, 17)[:39], 0, false},
	} {
		if _, _, m := srv6TooBig(x.p, x.gso, 1460); (m != nil) != x.want {
			t.Errorf("%s: %v", x.name, m != nil)
		}
	}
	rnd := rand.New(rand.NewSource(1))
	for i := 0; i < 20000; i++ {
		b := make([]byte, rnd.Intn(200))
		rnd.Read(b)
		if len(b) > 0 {
			b[0] = 0x60 | b[0]&15
		}
		if _, _, m := srv6TooBig(b, rnd.Intn(3)*700, 1280); len(m) > 1240 {
			t.Fatalf("%d bytes", len(m))
		}
	}
}

func TestSRv6TooBigRate(t *testing.T) {
	l, now, n := tokens{n: 10}, time.Unix(100, 0), 0
	for i := 0; i < 50; i++ {
		if l.take(now) {
			n++
		}
	}
	now = now.Add(500 * time.Millisecond)
	for i := 0; i < 50; i++ {
		if l.take(now) {
			n++
		}
	}
	if n != 15 {
		t.Errorf("%d messages", n)
	}
}

// The device follows a smaller path MTU, keeps it when the kernel forgets it, and tries the
// larger one again later.
func TestSRv6FollowsPathMTU(t *testing.T) {
	f := newFakeSRv6()
	s := newSRv6(f, newSRv6Alloc(""))
	now := time.Unix(1000, 0)
	s.now = func() time.Time { return now }
	s.configure(srv6Want{Locators: []srv6Loc{testLoc("A", "fc00:0:1::/48", false)}, Source: ip("2001:db8::1"), Domain: []string{"eth0"},
		VRFPorts: []string{"eth1", "red"}, Ports: []string{"eth1"}})
	step := func(name string, pmtu int, after time.Duration, want int) {
		t.Helper()
		f.pmtu, now = pmtu, now.Add(after)
		s.sync()
		if st := s.state(); st.MTU != want || f.mtu != want || f.big != fmtBig(want) {
			t.Errorf("%s: MTU %d, device %d, %s; want %d", name, st.MTU, f.mtu, f.big, want)
		}
	}
	step("nothing learned", 0, 0, 1460)
	step("more than the interface", 1600, 0, 1460)
	step("learned", 1400, time.Second, 1360)
	step("forgotten by the kernel", 0, 11*time.Minute, 1360)
	step("a smaller one", 1350, time.Second, 1310)
	step("a larger one elsewhere", 1400, time.Second, 1310)
	step("below what IPv6 needs", 1290, time.Second, 1280)
	step("an hour later", 0, srv6PMTUHold+time.Second, 1460)
	s.configure(srv6Want{})
	s.sync()
	if f.big != "[] 20 1460" {
		t.Errorf("not ready, and still answering: %s", f.big)
	}
	s.stop(true)
	if f.big != "[] 0 0" {
		t.Errorf("after the stop: %s", f.big)
	}
}

func fmtBig(mtu int) string { return "[eth1] 20 " + itoa(mtu) }
