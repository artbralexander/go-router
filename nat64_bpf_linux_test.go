package main

// The eBPF fast path against a real kernel. Every packet runs through the
// program with BPF_PROG_TEST_RUN and through the user-space translator; the
// program must either leave the packet alone (TC_ACT_OK: the translator gets
// it) or produce exactly what the translator does. Needs root:
//   docker run --rm --privileged -v "$(pwd -W):/src" -w /src golang:1.24 go test -count=1 -run BPF .

import (
	"bytes"
	"encoding/binary"
	"errors"
	"math/rand"
	"net/netip"
	"os"
	"strings"
	"syscall"
	"testing"
)

type bpfRig struct {
	t    *testing.T
	b    *bpfNAT64
	prog int
	x    *nat64Xlat
}

var (
	bound4  = netip.MustParseAddr("198.18.0.2")
	bound4b = netip.MustParseAddr("198.18.0.3")
	stat6   = netip.MustParseAddr("2001:db8:1::80")
	stat4   = netip.MustParseAddr("203.0.113.80")
)

func newBPFRig(t *testing.T, prefix string) *bpfRig {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("needs root (run in a privileged container)")
	}
	b, err := newNAT64Maps()
	if err != nil {
		t.Skipf("no eBPF maps here: %v", err)
	}
	t.Cleanup(b.close)
	p := &nat64Plan{Prefix: netip.MustParsePrefix(prefix), Static: [][2]netip.Addr{{stat6, stat4}}}
	b.ifindex = 1
	fd, err := b.program(14, p)
	if err != nil {
		t.Fatal(err) // the verifier's log says which instruction it refused
	}
	t.Cleanup(func() { syscall.Close(fd) })
	x := newNAT64Xlat(p.snap())
	x.snap.Load().dynamic, x.snap.Load().acl = true, anyACL
	x.setFast(b)
	for _, m := range [][2]netip.Addr{{host6, bound4}, {host6b, bound4b}} {
		bnd := &nat64Binding{v6: m[0], v4: m[1]}
		x.by6[m[0]], x.by4[m[1]] = bnd, bnd
		b.bind(m[0], m[1])
	}
	return &bpfRig{t: t, b: b, prog: fd, x: x}
}

func ether(pkt []byte) []byte {
	e := make([]byte, 14, 14+len(pkt))
	copy(e, []byte{2, 0, 0, 0, 0, 1, 2, 0, 0, 0, 0, 2})
	if pkt[0]>>4 == 6 {
		binary.BigEndian.PutUint16(e[12:], 0x86dd)
	} else {
		binary.BigEndian.PutUint16(e[12:], 0x0800)
	}
	return append(e, pkt...)
}

// normal hides the IPv4 identification, which the program draws at random.
func normal(p []byte) []byte {
	p = append([]byte(nil), p...)
	if len(p) >= 20 && p[0]>>4 == 4 {
		p[4], p[5], p[10], p[11] = 0, 0, 0, 0
	}
	return p
}

// run sends a packet through both; it reports whether the program translated it.
func (r *bpfRig) run(pkt []byte) bool {
	r.t.Helper()
	ret, out, err := bpfTestRun(r.prog, ether(pkt))
	if err != nil {
		r.t.Fatalf("test run: %v", err)
	}
	switch ret {
	case tcActOK:
		if !bytes.Equal(out[14:], pkt) {
			r.t.Fatalf("passed on, but changed\n in % x\nout % x", pkt, out[14:])
		}
		return false
	case tcActRedirect:
	default:
		r.t.Fatalf("program returned %d for\n% x", ret, pkt)
	}
	got := out[14:]
	if _, err := checkPkt(got); err != nil {
		r.t.Fatalf("kernel translation invalid: %v\n in % x\nout % x", err, pkt, got)
	}
	var want []byte
	if pkt[0]>>4 == 6 {
		want = r.x.from6(pkt, make([]byte, 70000))
	} else {
		want = r.x.from4(pkt, make([]byte, 70000))
	}
	if want == nil {
		r.t.Fatalf("the kernel translated what user space drops\n% x", pkt)
	}
	if !bytes.Equal(normal(got), normal(want)) {
		r.t.Fatalf("kernel and user space differ\n  in % x\nkern % x\nuser % x", pkt, got, want)
	}
	return true
}

func (r *bpfRig) fast(name string, pkt []byte) {
	r.t.Helper()
	if !r.run(pkt) {
		r.t.Errorf("%s: left to user space, want the fast path", name)
	}
}

func (r *bpfRig) slow(name string, pkt []byte) {
	r.t.Helper()
	if r.run(pkt) {
		r.t.Errorf("%s: translated in the kernel, want user space", name)
	}
}

func TestBPFNAT64Loads(t *testing.T) {
	for _, p := range []string{"64:ff9b::/96", "2001:db8:64::/96", "2001:db8:64::/64", "2001:db8::/32"} {
		newBPFRig(t, p)
	}
}

func TestBPFNAT64FastPath(t *testing.T) {
	r := newBPFRig(t, "64:ff9b::/96")
	for _, n := range []int{0, 1, 2, 3, 100, 1219, 1220, 1221, 1300, 1400} {
		r.fast("tcp6", tcp6(host6, srv6, 0x10, nil, n))
		r.fast("tcp6 psh", tcp6(host6b, srv6, 0x18, nil, n))
		r.fast("udp6", udp6(host6, srv6, n))
		r.fast("echo request6", ping6(host6, srv6, 128, n))
		r.fast("echo reply6", ping6(host6, srv6, 129, n))
		r.fast("tcp4", tcp4(srv4, bound4, 0x10, n))
		r.fast("tcp4 syn-ack", tcp4(srv4, bound4, 0x12, n))
		r.fast("udp4", udp4(srv4, bound4, n))
		r.fast("echo reply4", ping4(srv4, bound4, 0, n))
		r.fast("echo request4", ping4(srv4, bound4b, 8, n))
	}
	r.fast("static out", udp6(stat6, srv6, 10))
	r.fast("static in", tcp4(netip.MustParseAddr("198.51.100.9"), stat4, 0x02, 0))
	for _, tos := range []byte{0, 0x10, 0xb8, 0xff} {
		r.fast("traffic class", mk6(host6, srv6, pUDP, 33, tos, l4(pUDP, host6, srv6, udpDgram(1, 2, payload(9)))))
		r.fast("tos", mk4(srv4, bound4, pUDP, 2, tos, 9, 0x4000, l4(pUDP, srv4, bound4, udpDgram(2, 1, payload(9)))))
	}
	var s [2]uint64
	s[0], s[1] = r.b.counters()
	if s[0] == 0 || s[1] == 0 {
		t.Errorf("counters %v", s)
	}
}

func TestBPFNAT64LeavesTheRestToUserSpace(t *testing.T) {
	r := newBPFRig(t, "64:ff9b::/96")
	unbound := netip.MustParseAddr("2001:db8:1::99")
	r.slow("unbound host", udp6(unbound, srv6, 10))
	r.slow("unbound internal address", udp4(srv4, netip.MustParseAddr("198.18.9.9"), 10))
	r.slow("SYN", tcp6(host6, srv6, 0x02, []byte{2, 4, 5, 0xa0}, 0))
	r.slow("SYN without options", tcp6(host6, srv6, 0x02, nil, 0))
	r.slow("private destination, well-known prefix", udp6(host6, nat64Embed(nat64WKP, netip.MustParseAddr("10.0.0.1")), 1))
	r.slow("private source, well-known prefix", udp4(netip.MustParseAddr("192.168.0.1"), bound4, 1))
	r.slow("loopback", udp6(host6, nat64Embed(nat64WKP, netip.MustParseAddr("127.0.0.1")), 1))
	r.slow("multicast", udp6(host6, nat64Embed(nat64WKP, netip.MustParseAddr("239.0.0.1")), 1))
	r.slow("internal range", udp6(host6, nat64Embed(nat64WKP, bound4b), 1))
	r.slow("hairpin to a static address", udp6(host6, nat64Embed(nat64WKP, stat4), 1))
	r.slow("static address as a source", udp4(stat4, bound4, 1))
	r.slow("outside the prefix", udp6(host6, netip.MustParseAddr("2001:db8:ffff::1"), 1))
	r.slow("ICMPv6 error", icmp6Err(host6, 1, 4, 0, udp6(srv6, host6, 20)))
	r.slow("packet too big", icmp6Err(host6, 2, 0, 1400, udp6(srv6, host6, 20)))
	r.slow("neighbor solicitation", ping6(host6, srv6, 135, 16))
	q := udp4(bound4, srv4, 30)
	r.slow("ICMP error", mk4(srv4, bound4, pICMP, 60, 0, 1, 0, l4(pICMP, srv4, bound4, icmpMsg(3, 4, 1400, q))))
	r.slow("ICMP timestamp", ping4(srv4, bound4, 13, 12))
	fh := []byte{pUDP, 0, 0, 1, 0, 0, 0, 7}
	r.slow("IPv6 fragment", mk6(host6, srv6, 44, 64, 0, append(fh, udpDgram(1, 2, payload(40))...)))
	r.slow("IPv6 hop-by-hop", mk6(host6, srv6, 0, 64, 0, append([]byte{pUDP, 0, 1, 4, 0, 0, 0, 0}, l4(pUDP, host6, srv6, udpDgram(1, 2, nil))...)))
	r.slow("IPv4 first fragment", mk4(srv4, bound4, pUDP, 64, 0, 9, 0x2000, l4(pUDP, srv4, bound4, udpDgram(1, 2, payload(40)))))
	r.slow("IPv4 last fragment", mk4(srv4, bound4, pUDP, 64, 0, 9, 0x0010, payload(40)))
	z := udp4(srv4, bound4, 20)
	z[26], z[27] = 0, 0
	r.slow("IPv4 UDP without checksum", z)
	long := append(udp6(host6, srv6, 10), 0, 0)
	r.slow("IPv6 trailing bytes", long)
	r.slow("IPv4 trailing bytes", append(udp4(srv4, bound4, 10), 1, 2, 3, 4))
	r.slow("GRE", mk6(host6, srv6, 47, 64, 0, []byte{0, 0, 8, 0, 1, 2, 3, 4}))
	opt := udp4(srv4, bound4, 10)
	r.slow("IPv4 options", append(append([]byte{0x46}, opt[1:20]...), append([]byte{1, 1, 1, 0}, opt[20:]...)...))
	short := []byte{0x60, 0, 0, 0}
	if _, _, err := bpfTestRun(r.prog, ether(short)); errors.Is(err, syscall.EINVAL) {
		t.Log("this kernel refuses to test frames without a whole IP header: the short packet is not tested")
		return
	}
	r.slow("short", short)
}

func TestBPFNAT64OtherPrefixLengthsUseUserSpace(t *testing.T) {
	for _, p := range []string{"2001:db8:64::/64", "2001:db8::/32"} {
		r := newBPFRig(t, p)
		pfx := netip.MustParsePrefix(p)
		r.slow(p+" v6", udp6(host6, nat64Embed(pfx, srv4), 10))
		r.slow(p+" v4", udp4(srv4, bound4, 10))
	}
}

func TestBPFNAT64NetworkSpecificPrefix(t *testing.T) {
	r := newBPFRig(t, "2001:db8:64::/96")
	pfx := netip.MustParsePrefix("2001:db8:64::/96")
	// private IPv4 peers are fine under a network-specific prefix
	for _, a := range []string{"10.1.2.3", "192.168.7.7", "172.20.0.1", "100.64.1.1"} {
		v4 := netip.MustParseAddr(a)
		r.fast(a+" out", tcp6(host6, nat64Embed(pfx, v4), 0x10, nil, 20))
		r.fast(a+" in", tcp4(v4, bound4, 0x10, 20))
	}
	r.slow("well-known prefix is not ours", udp6(host6, srv6, 1))
}

func TestBPFNAT64Unbind(t *testing.T) {
	r := newBPFRig(t, "64:ff9b::/96")
	r.fast("bound", udp6(host6, srv6, 1))
	r.b.unbind(host6, bound4)
	r.slow("unbound", udp6(host6, srv6, 1))
	r.slow("unbound reply", udp4(srv4, bound4, 1))
}

func TestBPFNAT64UpdatesLastUse(t *testing.T) {
	r := newBPFRig(t, "64:ff9b::/96")
	if r.b.used(host6, bound4) != 0 {
		t.Fatal("used before any packet")
	}
	r.fast("out", udp6(host6, srv6, 1))
	u := r.b.used(host6, bound4)
	if u == 0 {
		t.Fatal("last use not recorded")
	}
	b := r.x.by6[host6]
	if r.x.lastUsed(b) < u {
		t.Error("the translator does not see the kernel's last use")
	}
}

// TestBPFNAT64Differential throws thousands of random and mutated packets at both.
func TestBPFNAT64Differential(t *testing.T) {
	r := newBPFRig(t, "64:ff9b::/96")
	rng := rand.New(rand.NewSource(99))
	hosts := []netip.Addr{host6, host6b, stat6, netip.MustParseAddr("2001:db8:1::99")}
	insides := []netip.Addr{bound4, bound4b, stat4, netip.MustParseAddr("198.18.7.7")}
	fast := 0
	for i := range 6000 {
		var d [4]byte
		rng.Read(d[:])
		d[0] = byte(1 + rng.Intn(222))
		v4 := netip.AddrFrom4(d)
		n := rng.Intn(1440)
		h, in := hosts[rng.Intn(len(hosts))], insides[rng.Intn(len(insides))]
		var p []byte
		switch rng.Intn(8) {
		case 0:
			p = tcp6(h, nat64Embed(nat64WKP, v4), byte(rng.Intn(64)), nil, n)
		case 1:
			p = udp6(h, nat64Embed(nat64WKP, v4), n)
		case 2:
			p = ping6(h, nat64Embed(nat64WKP, v4), byte(127+rng.Intn(4)), n)
		case 3:
			p = tcp4(v4, in, byte(rng.Intn(64)), n)
		case 4:
			p = udp4(v4, in, n)
		case 5:
			p = ping4(v4, in, byte(rng.Intn(9)), n)
		case 6:
			p = mk6(h, nat64Embed(nat64WKP, v4), pUDP, byte(rng.Intn(256)), byte(rng.Intn(256)), l4(pUDP, h, nat64Embed(nat64WKP, v4), udpDgram(1, 2, payload(n))))
		default:
			p = mk4(v4, in, pTCP, byte(1+rng.Intn(255)), byte(rng.Intn(256)), uint16(rng.Intn(65536)), 0x4000*uint16(rng.Intn(2)), l4(pTCP, v4, in, tcpSeg(1, 2, 0x10, nil, payload(n))))
		}
		if i%3 == 0 { // and corrupt some
			for range 1 + rng.Intn(3) {
				p[rng.Intn(min(len(p), 60))] = byte(rng.Intn(256))
			}
			if _, err := checkPkt(p); err != nil {
				// a corrupted packet with bad checksums may be passed on or
				// translated with the error carried along, but never mangled
				ret, out, err := bpfTestRun(r.prog, ether(p))
				if err != nil {
					t.Fatal(err)
				}
				if ret == tcActOK && !bytes.Equal(out[14:], p) {
					t.Fatalf("passed on, but changed\n% x", p)
				}
				continue
			}
		}
		if r.run(p) {
			fast++
		}
	}
	t.Logf("%d of 6000 packets took the fast path", fast)
	if fast < 1000 {
		t.Errorf("only %d packets took the fast path", fast)
	}
}

func TestBPFProgramLoadErrorShowsVerifierLog(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	a := newBPFAsm()
	a.exit() // r0 never set

	code, _ := a.assemble()
	_, err := bpfProgNew(bpfProgSchedCl, code, "bad")
	if errors.Is(err, syscall.EPERM) {
		t.Skip("no permission to load eBPF programs here")
	}
	if err == nil || !strings.Contains(err.Error(), "R0 !read_ok") {
		t.Fatalf("err = %v", err)
	}
}
