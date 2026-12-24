package main

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

// fakeNet is a path of routers in front of a destination: a probe with a TTL below
// the path length is answered by that hop with "time exceeded", one that reaches the
// destination by an echo reply or "port unreachable".
type fakeNet struct {
	mu      sync.Mutex
	hops    []netip.Addr // routers, then the destination
	silent  map[int]bool // TTLs whose router never answers
	drop    map[int]bool // echo sequence numbers the destination ignores
	unreach bool         // the last router answers "host unreachable" instead of forwarding
	mtu     int          // packets larger than this (with DF) are refused locally
	queue   []fakePkt
	opened  []diagSockOpts
	closed  int
}

type fakePkt struct {
	b    []byte
	from netip.Addr
}

func newFakeNet(addrs ...string) *fakeNet {
	n := &fakeNet{silent: map[int]bool{}, drop: map[int]bool{}}
	for _, a := range addrs {
		n.hops = append(n.hops, netip.MustParseAddr(a))
	}
	return n
}

// install replaces the socket openers for one test.
func (n *fakeNet) install(t *testing.T) {
	oi, ou, or := openDiagICMP, openDiagUDP, reverseLookup
	t.Cleanup(func() { openDiagICMP, openDiagUDP, reverseLookup = oi, ou, or })
	openDiagICMP = func(_ context.Context, o diagSockOpts) (diagICMPConn, error) {
		n.mu.Lock()
		defer n.mu.Unlock()
		n.opened = append(n.opened, o)
		if o.Device == "nodev" {
			return nil, errors.New("no such VRF or interface in the kernel")
		}
		ttl := 64
		if o.TTL > 0 {
			ttl = o.TTL
		}
		return &fakeICMP{n: n, o: o, ttl: ttl}, nil
	}
	openDiagUDP = func(_ context.Context, o diagSockOpts) (diagUDPConn, error) {
		return &fakeUDP{n: n, o: o, ttl: 64}, nil
	}
	reverseLookup = func(_ context.Context, _ string, a netip.Addr) string {
		if a == n.hops[0] {
			return "gw.example"
		}
		return ""
	}
}

// quote builds the IP header and first bytes of a probe, as an ICMP error carries them.
func quote(v6 bool, dst netip.Addr, proto uint8, l4 []byte) []byte {
	if v6 {
		h := make([]byte, 40)
		h[0] = 6 << 4
		h[6] = proto
		copy(h[24:], dst.AsSlice())
		return append(h, l4[:8]...)
	}
	h := make([]byte, 20)
	h[0] = 0x45
	h[9] = proto
	copy(h[16:], dst.AsSlice())
	return append(h, l4[:8]...)
}

func icmpError(v6 bool, typ, code uint8, quoted []byte) []byte {
	b := make([]byte, 8)
	b[0], b[1] = typ, code
	return append(b, quoted...)
}

// deliver answers a probe with the given TTL.
func (n *fakeNet) deliver(v6 bool, ttl int, dst netip.Addr, proto uint8, l4 []byte) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if dst != n.hops[len(n.hops)-1] {
		return // nobody there
	}
	te, tc := uint8(11), uint8(0)
	if v6 {
		te = 3
	}
	if ttl < len(n.hops) {
		if n.silent[ttl] {
			return
		}
		n.queue = append(n.queue, fakePkt{icmpError(v6, te, tc, quote(v6, dst, proto, l4)), n.hops[ttl-1]})
		return
	}
	if n.unreach {
		typ, code := uint8(3), uint8(1)
		if v6 {
			typ, code = 1, 3
		}
		n.queue = append(n.queue, fakePkt{icmpError(v6, typ, code, quote(v6, dst, proto, l4)), n.hops[len(n.hops)-2]})
		return
	}
	switch proto {
	case 17:
		typ, code := uint8(3), uint8(3)
		if v6 {
			typ, code = 1, 4
		}
		n.queue = append(n.queue, fakePkt{icmpError(v6, typ, code, quote(v6, dst, proto, l4)), dst})
	default:
		if n.drop[int(binary.BigEndian.Uint16(l4[6:]))] {
			return
		}
		r := append([]byte(nil), l4...)
		r[0] = 0
		if v6 {
			r[0] = 129
		}
		n.queue = append(n.queue, fakePkt{r, dst})
	}
}

type fakeICMP struct {
	n   *fakeNet
	o   diagSockOpts
	ttl int
}

func (f *fakeICMP) WriteTo(b []byte, dst netip.Addr) error {
	if f.n.mtu > 0 && f.o.DF && len(b)+28 > f.n.mtu {
		return syscall.EMSGSIZE
	}
	proto := uint8(1)
	if f.o.V6 {
		proto = 58
	}
	f.n.deliver(f.o.V6, f.ttl, dst, proto, b)
	return nil
}

func (f *fakeICMP) ReadFrom(b []byte) (int, netip.Addr, error) {
	f.n.mu.Lock()
	defer f.n.mu.Unlock()
	if len(f.n.queue) == 0 {
		return 0, netip.Addr{}, os.ErrDeadlineExceeded
	}
	p := f.n.queue[0]
	f.n.queue = f.n.queue[1:]
	return copy(b, p.b), p.from, nil
}

func (f *fakeICMP) SetReadDeadline(time.Time) error { return nil }
func (f *fakeICMP) SetTTL(t int) error              { f.ttl = t; return nil }
func (f *fakeICMP) Close() error {
	f.n.mu.Lock()
	f.n.closed++
	f.n.mu.Unlock()
	return nil
}

type fakeUDP struct {
	n   *fakeNet
	o   diagSockOpts
	ttl int
}

func (f *fakeUDP) WriteTo(b []byte, dst netip.AddrPort) error {
	h := make([]byte, 8)
	binary.BigEndian.PutUint16(h[0:], f.LocalPort())
	binary.BigEndian.PutUint16(h[2:], dst.Port())
	f.n.deliver(f.o.V6, f.ttl, dst.Addr(), 17, h)
	return nil
}
func (f *fakeUDP) LocalPort() uint16  { return 40000 }
func (f *fakeUDP) SetTTL(t int) error { f.ttl = t; return nil }
func (f *fakeUDP) Close() error       { return nil }

func testDiagEnv() diagEnv {
	return diagEnv{
		vrfs: func() []string { return []string{"red"} },
		ifAddrs: func(name string) ([]netip.Prefix, error) {
			switch name {
			case "eth8":
				return []netip.Prefix{netip.MustParsePrefix("fe80::1/64"), netip.MustParsePrefix("10.255.0.1/32"), netip.MustParsePrefix("2001:db8::1/128")}, nil
			case "eth9":
				return []netip.Prefix{netip.MustParsePrefix("192.0.2.1/24")}, nil
			}
			return nil, fmt.Errorf("no interface %s", name)
		},
		lookup: func(_ context.Context, vrf, host string) ([]netip.Addr, error) {
			if host == "server.example" {
				return []netip.Addr{netip.MustParseAddr("198.51.100.7"), netip.MustParseAddr("2001:db8:7::7")}, nil
			}
			return nil, fmt.Errorf("Unrecognized host or address: %s", host)
		},
		ifExists: func(name string) bool { return name == "eth9" },
	}
}

func TestDiagResolve(t *testing.T) {
	e := testDiagEnv()
	ctx := context.Background()
	good := []struct {
		t        diagTarget
		dst, src string
		dev      string
	}{
		{diagTarget{Dest: "10.0.0.2"}, "10.0.0.2", "", ""},
		{diagTarget{Dest: "10.0.0.2", VRF: "red", Source: "eth8"}, "10.0.0.2", "10.255.0.1", "red"},
		{diagTarget{Dest: "2001:db8::2", Source: "eth8"}, "2001:db8::2", "2001:db8::1", ""},
		{diagTarget{Dest: "server.example"}, "198.51.100.7", "", ""},
		{diagTarget{Dest: "server.example", Family: "ipv6"}, "2001:db8:7::7", "", ""},
		{diagTarget{Dest: "fe80::2%eth9"}, "fe80::2", "", "eth9"},
		{diagTarget{Dest: "fe80::2%eth9", Source: "eth8"}, "fe80::2", "fe80::1", "eth9"},
		{diagTarget{Dest: "::ffff:10.0.0.2"}, "10.0.0.2", "", ""},
	}
	for _, g := range good {
		r, err := e.resolve(ctx, g.t)
		if err != nil {
			t.Errorf("%+v: %v", g.t, err)
			continue
		}
		src := ""
		if r.Src.IsValid() {
			src = r.Src.String()
		}
		if r.Dst.String() != g.dst || src != g.src || r.Device != g.dev {
			t.Errorf("%+v: got %s from %q dev %q", g.t, r.Dst, src, r.Device)
		}
	}
	bad := []struct {
		t    diagTarget
		want string
	}{
		{diagTarget{Dest: "10.0.0.2", VRF: "blue"}, "VRF blue does not exist"},
		{diagTarget{Dest: ""}, "destination missing"},
		{diagTarget{Dest: "10.0.0.2", Family: "ipv6"}, "not an IPv6 address"},
		{diagTarget{Dest: "2001:db8::2", Family: "ip"}, "not an IPv4 address"},
		{diagTarget{Dest: "10.0.0.2", Family: "ipx"}, "protocol must be"},
		{diagTarget{Dest: "nosuch.example"}, "Unrecognized host"},
		{diagTarget{Dest: "bad host!"}, "Unrecognized host"},
		{diagTarget{Dest: "1.2.3.4.5"}, "Unrecognized host"},
		{diagTarget{Dest: "224.0.0.5"}, "cannot send to"},
		{diagTarget{Dest: "0.0.0.0"}, "cannot send to"},
		{diagTarget{Dest: "fe80::2"}, "needs an interface"},
		{diagTarget{Dest: "fe80::2%eth7"}, "no interface eth7"},
		{diagTarget{Dest: "fe80::2%eth9", VRF: "red"}, "takes no VRF"},
		{diagTarget{Dest: "10.0.0.2", Source: "2001:db8::1"}, "not the same address family"},
		{diagTarget{Dest: "10.0.0.2", Source: "eth7"}, "no interface eth7"},
		{diagTarget{Dest: "2001:db8::2", Source: "eth9"}, "has no IPv6 address"},
	}
	for _, b := range bad {
		if _, err := e.resolve(ctx, b.t); err == nil || !strings.Contains(err.Error(), b.want) {
			t.Errorf("%+v: got %v, want %q", b.t, err, b.want)
		}
	}
}

func TestParseICMP(t *testing.T) {
	dst := netip.MustParseAddr("10.0.0.9")
	echo := icmpEchoPayload(false, 7, 9, 4, 0xabcd)
	if got := inetChecksum(echo); got != 0 {
		t.Errorf("echo checksum does not verify: %#x", got)
	}
	reply := append([]byte(nil), echo...)
	reply[0] = 0
	a, ok := parseICMP(reply, false)
	if !ok || a.Kind != icmpEchoReplyKind || a.ID != 7 || a.Seq != 9 || a.iosCode() != "!" {
		t.Errorf("reply %+v", a)
	}
	a, ok = parseICMP(icmpError(false, 11, 0, quote(false, dst, 1, echo)), false)
	if !ok || a.Kind != icmpTimeExceeded || a.OrigDst != dst || a.ID != 7 || a.Seq != 9 || a.iosCode() != "&" {
		t.Errorf("time exceeded %+v", a)
	}
	frag := icmpError(false, 3, 4, quote(false, dst, 1, echo))
	binary.BigEndian.PutUint16(frag[6:], 1400)
	if a, _ = parseICMP(frag, false); a.Kind != icmpTooBig || a.MTU != 1400 || a.iosCode() != "M" || a.traceMark(false) != "!F" {
		t.Errorf("frag needed %+v", a)
	}
	udp := []byte{0x9c, 0x40, 0x82, 0x9a, 0, 20, 0, 0}
	a, _ = parseICMP(icmpError(false, 3, 3, quote(false, dst, 17, udp)), false)
	if a.Proto != 17 || a.SrcPort != 40000 || a.DstPort != 33434 || a.traceMark(false) != "" {
		t.Errorf("port unreachable %+v", a)
	}
	for code, mark := range map[uint8]string{0: "!N", 1: "!H", 2: "!P", 13: "!A", 5: "!5"} {
		if a, _ = parseICMP(icmpError(false, 3, code, quote(false, dst, 17, udp)), false); a.traceMark(false) != mark || a.iosCode() != "U" {
			t.Errorf("code %d: %q %q", code, a.traceMark(false), a.iosCode())
		}
	}
	d6 := netip.MustParseAddr("2001:db8::9")
	e6 := icmpEchoPayload(true, 1, 2, 4, 0xabcd)
	a, ok = parseICMP(icmpError(true, 3, 0, quote(true, d6, 58, e6)), true)
	if !ok || a.Kind != icmpTimeExceeded || a.OrigDst != d6 || a.Seq != 2 {
		t.Errorf("v6 time exceeded %+v", a)
	}
	pt := icmpError(true, 2, 0, quote(true, d6, 58, e6))
	binary.BigEndian.PutUint32(pt[4:], 1280)
	if a, _ = parseICMP(pt, true); a.Kind != icmpTooBig || a.MTU != 1280 {
		t.Errorf("v6 packet too big %+v", a)
	}
	for code, mark := range map[uint8]string{0: "!N", 1: "!A", 3: "!H", 4: ""} {
		if a, _ = parseICMP(icmpError(true, 1, code, quote(true, d6, 17, udp)), true); a.traceMark(true) != mark {
			t.Errorf("v6 code %d: %q", code, a.traceMark(true))
		}
	}
	// truncated or nonsense input never panics and is not taken for an answer
	for _, b := range [][]byte{nil, {0}, {3, 3, 0, 0, 0, 0, 0, 0}, {3, 3, 0, 0, 0, 0, 0, 0, 0x45, 0}, {11, 0, 0, 0, 0, 0, 0, 0, 0x4f, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8}} {
		if a, ok := parseICMP(b, false); ok && a.Kind != icmpOther {
			t.Errorf("%v parsed as %+v", b, a)
		}
		parseICMP(b, true)
	}
}

func TestRunPing(t *testing.T) {
	n := newFakeNet("10.0.0.1", "10.0.0.9")
	n.install(t)
	n.drop[2] = true
	var evs []pingEvent
	err := runPing(context.Background(), testDiagEnv(), pingReq{diagTarget: diagTarget{Dest: "10.0.0.9", VRF: "red", Source: "eth8"}, Repeat: 4, Size: 200, DF: true, TTL: 9, TOS: 0xb8},
		func(e pingEvent) error { evs = append(evs, e); return nil })
	if err != nil {
		t.Fatal(err)
	}
	var codes string
	for _, e := range evs[1 : len(evs)-1] {
		codes += e.Code
	}
	if codes != "!!.!" {
		t.Errorf("codes %q", codes)
	}
	done := evs[len(evs)-1]
	if done.Type != "done" || done.Sent != 4 || done.Received != 3 || done.MinUs < 1 {
		t.Errorf("done %+v", done)
	}
	o := n.opened[0]
	if o.Device != "red" || o.Src.String() != "10.255.0.1" || !o.DF || o.TTL != 9 || o.TOS != 0xb8 || o.V6 {
		t.Errorf("socket %+v", o)
	}
	if n.closed != 1 {
		t.Errorf("socket not closed")
	}
	if got := pingSummary(done); !strings.HasPrefix(got, "Success rate is 75 percent (3/4), round-trip min/avg/max = ") {
		t.Errorf("summary %q", got)
	}
	if h := pingHeader(evs[0]); !strings.Contains(h, "Sending 4, 200-byte ICMP Echos to 10.0.0.9, timeout is 2 seconds:") ||
		!strings.Contains(h, "Packet sent with a source address of 10.255.0.1") {
		t.Errorf("header %q", h)
	}

	// TTL too small: time exceeded from the first router
	evs = nil
	_ = runPing(context.Background(), testDiagEnv(), pingReq{diagTarget: diagTarget{Dest: "10.0.0.9"}, Repeat: 1, TTL: 1},
		func(e pingEvent) error { evs = append(evs, e); return nil })
	if evs[1].Code != "&" || evs[1].From != "10.0.0.1" {
		t.Errorf("ttl 1: %+v", evs[1])
	}
	// DF and a packet larger than the MTU
	n.mtu = 1500
	evs = nil
	_ = runPing(context.Background(), testDiagEnv(), pingReq{diagTarget: diagTarget{Dest: "10.0.0.9"}, Repeat: 1, Size: 1600, DF: true},
		func(e pingEvent) error { evs = append(evs, e); return nil })
	if evs[1].Code != "M" {
		t.Errorf("df: %+v", evs[1])
	}
	// unreachable
	n.unreach = true
	evs = nil
	_ = runPing(context.Background(), testDiagEnv(), pingReq{diagTarget: diagTarget{Dest: "10.0.0.9"}, Repeat: 1},
		func(e pingEvent) error { evs = append(evs, e); return nil })
	if evs[1].Code != "U" || evs[1].From != "10.0.0.1" {
		t.Errorf("unreachable: %+v", evs[1])
	}
}

func TestRunPing6(t *testing.T) {
	n := newFakeNet("2001:db8:1::1", "2001:db8::9")
	n.install(t)
	var evs []pingEvent
	err := runPing(context.Background(), testDiagEnv(), pingReq{diagTarget: diagTarget{Dest: "2001:db8::9", Family: "ipv6"}, Repeat: 2},
		func(e pingEvent) error { evs = append(evs, e); return nil })
	if err != nil || evs[1].Code != "!" || evs[2].Code != "!" || !n.opened[0].V6 {
		t.Fatalf("%v %+v", err, evs)
	}
	if err := runPing(context.Background(), testDiagEnv(), pingReq{diagTarget: diagTarget{Dest: "2001:db8::9"}, Size: 40}, func(pingEvent) error { return nil }); err == nil {
		t.Error("an IPv6 ping of 40 bytes was accepted")
	}
}

func TestPingOptionChecks(t *testing.T) {
	neg := -1
	big := 3601
	for _, p := range []pingReq{{Repeat: -1}, {Size: 35}, {Size: 18025}, {Timeout: &neg}, {Timeout: &big}, {Interval: -1}, {TTL: 256}, {TOS: 256}, {Data: "xyz"}, {Data: "12345"}} {
		p.Dest = "10.0.0.1"
		if err := p.check(); err == nil {
			t.Errorf("%+v accepted", p)
		}
	}
	p := pingReq{}
	if err := p.check(); err != nil || p.Repeat != 5 || p.Size != 100 || *p.Timeout != 2 {
		t.Errorf("defaults %+v %v", p, err)
	}
	if v, err := pingPattern("0x0000"); err != nil || v != 0 {
		t.Errorf("pattern %v %v", v, err)
	}
}

func TestPingAbort(t *testing.T) {
	n := newFakeNet("10.0.0.9")
	n.install(t)
	ctx, cancel := context.WithCancel(context.Background())
	var evs []pingEvent
	err := runPing(ctx, testDiagEnv(), pingReq{diagTarget: diagTarget{Dest: "10.0.0.9"}, Repeat: 1000, Interval: 10},
		func(e pingEvent) error {
			evs = append(evs, e)
			if len(evs) == 4 {
				cancel()
			}
			return nil
		})
	if err != nil {
		t.Fatal(err)
	}
	if done := evs[len(evs)-1]; done.Type != "done" || done.Sent != 3 || done.Received != 3 {
		t.Errorf("after abort %+v", done)
	}
}

func TestRunTraceroute(t *testing.T) {
	for _, proto := range []string{"udp", "icmp"} {
		n := newFakeNet("10.0.0.1", "10.0.1.1", "10.0.2.1", "10.0.0.9")
		n.install(t)
		n.silent[2] = true
		var evs []traceEvent
		err := runTraceroute(context.Background(), testDiagEnv(), traceReq{diagTarget: diagTarget{Dest: "10.0.0.9"}, Probes: 2, Protocol: proto},
			func(e traceEvent) error { evs = append(evs, e); return nil })
		if err != nil {
			t.Fatal(err)
		}
		var l traceLine
		var sb strings.Builder
		for _, e := range evs {
			if e.Type == "probe" {
				sb.WriteString(l.probe(e))
			}
		}
		got := sb.String()
		lines := strings.Split(got, "\n")
		if len(lines) != 4 || !strings.HasPrefix(lines[0], "  1 gw.example (10.0.0.1) ") || lines[1] != "  2 * *" ||
			!strings.HasPrefix(lines[2], "  3 10.0.2.1 ") || !strings.HasPrefix(lines[3], "  4 10.0.0.9 ") {
			t.Errorf("%s:\n%s", proto, got)
		}
		if last := evs[len(evs)-1]; last.Type != "done" || !last.Reached {
			t.Errorf("%s: %+v", proto, last)
		}
	}
	// unreachable: the trace stops at the router that said so
	n := newFakeNet("10.0.0.1", "10.0.1.1", "10.0.0.9")
	n.install(t)
	n.unreach = true
	var evs []traceEvent
	_ = runTraceroute(context.Background(), testDiagEnv(), traceReq{diagTarget: diagTarget{Dest: "10.0.0.9"}, Probes: 1, Numeric: true},
		func(e traceEvent) error { evs = append(evs, e); return nil })
	last := evs[len(evs)-2]
	if last.TTL != 3 || last.Mark != "!H" || last.From != "10.0.1.1" || evs[len(evs)-1].Reached {
		t.Errorf("unreachable: %+v", evs)
	}
	for _, e := range evs {
		if e.Name != "" {
			t.Errorf("numeric looked up %+v", e)
		}
	}
	// IPv6 and a TTL range
	n = newFakeNet("2001:db8:1::1", "2001:db8:2::1", "2001:db8::9")
	n.install(t)
	evs = nil
	_ = runTraceroute(context.Background(), testDiagEnv(), traceReq{diagTarget: diagTarget{Dest: "2001:db8::9"}, Probes: 1, MinTTL: 2, MaxTTL: 5},
		func(e traceEvent) error { evs = append(evs, e); return nil })
	if len(evs) != 4 || evs[1].TTL != 2 || evs[2].From != "2001:db8::9" || !evs[3].Reached {
		t.Errorf("v6: %+v", evs)
	}
	for _, bad := range []traceReq{{Probes: 11}, {MinTTL: 5, MaxTTL: 2}, {MaxTTL: 256}, {Port: 70000}, {Timeout: -1}, {Protocol: "tcp"}} {
		bad.Dest = "10.0.0.9"
		if err := runTraceroute(context.Background(), testDiagEnv(), bad, func(traceEvent) error { return nil }); err == nil {
			t.Errorf("%+v accepted", bad)
		}
	}
}

func TestRunMTR(t *testing.T) {
	n := newFakeNet("10.0.0.1", "10.0.1.1", "10.0.0.9")
	n.install(t)
	n.silent[2] = true
	var evs []mtrEvent
	err := runMTR(context.Background(), testDiagEnv(), mtrReq{diagTarget: diagTarget{Dest: "10.0.0.9"}, Count: 3, Interval: 100, MaxTTL: 10},
		func(e mtrEvent) error { evs = append(evs, e); return nil })
	if err != nil {
		t.Fatal(err)
	}
	done := evs[len(evs)-1]
	if done.Type != "done" || !done.Reached || len(done.Hops) != 3 {
		t.Fatalf("%+v", done)
	}
	h := done.Hops
	if h[0].Sent != 3 || h[0].Recv != 3 || h[0].Addrs[0] != "10.0.0.1" || h[0].Names[0] != "gw.example" ||
		h[1].Recv != 0 || h[2].Recv != 3 || h[2].Addrs[0] != "10.0.0.9" {
		t.Errorf("hops %+v", h)
	}
	table := mtrTable(h)
	if !strings.Contains(table, "  1. gw.example (10.0.0.1)") || !strings.Contains(table, "  2. ???") || !strings.Contains(table, "100.0") {
		t.Errorf("table:\n%s", table)
	}
	for _, bad := range []mtrReq{{Count: -1}, {Interval: 50}, {MaxTTL: 300}, {Timeout: 61}, {Size: 20}} {
		bad.Dest = "10.0.0.9"
		if err := runMTR(context.Background(), testDiagEnv(), bad, func(mtrEvent) error { return nil }); err == nil {
			t.Errorf("%+v accepted", bad)
		}
	}
}

func TestMTRStats(t *testing.T) {
	var h mtrHop
	for _, ms := range []int{10, 20, 30} {
		h.add(time.Duration(ms) * time.Millisecond)
	}
	if h.BestUs != 10000 || h.WorstUs != 30000 || h.AvgUs != 20000 || h.StdUs != 10000 || h.LastUs != 30000 {
		t.Errorf("%+v", h)
	}
}

func TestTCPTest(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Skip(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.Write([]byte("SSH-2.0-test\x01\r\nmore"))
			c.Close()
		}
	}()
	port := ln.Addr().(*net.TCPAddr).Port
	od := dialTCPTest
	defer func() { dialTCPTest = od }()
	var got diagSockOpts
	dialTCPTest = func(ctx context.Context, o diagSockOpts, dst netip.AddrPort, timeout time.Duration) (net.Conn, error) {
		got = o
		var d net.Dialer
		return d.DialContext(ctx, "tcp", dst.String())
	}
	env := testDiagEnv()
	env.vrfs = func() []string { return []string{"red"} }
	res, err := runTCPTest(context.Background(), env, tcpTestReq{diagTarget: diagTarget{Dest: "127.0.0.1", VRF: "red", Source: "eth8"}, Port: port})
	if err != nil || !res.Connected || res.Result != "open" || res.Banner != "SSH-2.0-test." {
		t.Fatalf("%+v %v", res, err)
	}
	if got.Device != "red" || got.Src.String() != "10.255.0.1" {
		t.Errorf("socket %+v", got)
	}
	out := formatTCPTest(res)
	if !strings.Contains(out, "Trying 127.0.0.1, port") || !strings.Contains(out, "in VRF red") || !strings.Contains(out, "Banner: SSH-2.0-test.") {
		t.Errorf("%s", out)
	}
	dialTCPTest = func(context.Context, diagSockOpts, netip.AddrPort, time.Duration) (net.Conn, error) {
		return nil, &net.OpError{Op: "dial", Err: syscall.ECONNREFUSED}
	}
	res, _ = runTCPTest(context.Background(), env, tcpTestReq{diagTarget: diagTarget{Dest: "127.0.0.1"}, Port: 1})
	if res.Connected || res.Result != "refused" || !strings.Contains(formatTCPTest(res), "% Connection refused by remote host") {
		t.Errorf("refused %+v", res)
	}
	dialTCPTest = func(context.Context, diagSockOpts, netip.AddrPort, time.Duration) (net.Conn, error) {
		return nil, context.DeadlineExceeded
	}
	res, _ = runTCPTest(context.Background(), env, tcpTestReq{diagTarget: diagTarget{Dest: "127.0.0.1"}, Port: 1})
	if res.Result != "timeout" || !strings.Contains(formatTCPTest(res), "timed out") {
		t.Errorf("timeout %+v", res)
	}
	for _, bad := range []tcpTestReq{{Port: 0}, {Port: 70000}, {Port: 22, Timeout: 301}, {Port: 22, diagTarget: diagTarget{VRF: "blue"}}} {
		if bad.Dest == "" {
			bad.Dest = "127.0.0.1"
		}
		if _, err := runTCPTest(context.Background(), env, bad); err == nil {
			t.Errorf("%+v accepted", bad)
		}
	}
}

// diagTestRoutes adds endpoints of other areas that a diagnostics test needs.
var diagTestRoutes func(*apiMux)

// diagRig runs the diagnostics endpoints behind a server whose connections count as
// the local API socket, and a CLI that talks to it.
func diagRig(t *testing.T) (*cliCtx, *strings.Builder, *httptest.Server) {
	t.Helper()
	mux := newAPIMux()
	js := func(w http.ResponseWriter, v any) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(v)
	}
	diagHandlers(mux, testDiagEnv, js)
	if diagTestRoutes != nil {
		diagTestRoutes(mux)
	}
	srv := httptest.NewUnstartedServer(mux)
	srv.Config.ConnContext = markAPISocket
	srv.Start()
	t.Cleanup(srv.Close)
	out := &strings.Builder{}
	c := &cliCtx{api: strings.TrimPrefix(srv.URL, "http://"), out: out, host: "r1"}
	return c, out, srv
}

func TestCLIPing(t *testing.T) {
	n := newFakeNet("10.0.0.1", "10.0.0.9")
	n.install(t)
	c, out, _ := diagRig(t)
	got := cliRun(t, c, out, "ping vrf red 10.0.0.9 rep 3 size 64 source eth8 df-bit")
	wantLines(t, got, "Type escape sequence to abort.", "Sending 3, 64-byte ICMP Echos to 10.0.0.9, timeout is 2 seconds:",
		"Packet sent with a source address of 10.255.0.1", "!!!\n", "Success rate is 100 percent (3/3), round-trip min/avg/max = ")
	if o := n.opened[len(n.opened)-1]; o.Device != "red" || !o.DF {
		t.Errorf("socket %+v", o)
	}
	got = cliRun(t, c, out, "ping ipv6 10.0.0.9")
	wantLines(t, got, "% 10.0.0.9 is not an IPv6 address")
	got = cliRun(t, c, out, "ping vrf blue 10.0.0.9")
	wantLines(t, got, "% VRF blue does not exist")
	got = cliRun(t, c, out, "ping nosuch.example")
	wantLines(t, got, "% Unrecognized host or address: nosuch.example")
	got = cliRun(t, c, out, "ping 10.0.0.9 repeat 0")
	wantLines(t, got, "% Invalid input detected")
	got = cliRun(t, c, out, "ping 10.0.0.9 repeat 2 repeat 3")
	wantLines(t, got, "% repeat given twice")
	got = cliRun(t, c, out, "ping 10.0.0.9 data zz")
	wantLines(t, got, "data pattern must be a 16-bit hexadecimal number")
	got = cliRun(t, c, out, "ping 10.0.0.9 timeout 0 repeat 2")
	wantLines(t, got, "!!")
	// help and completion come from the grammar, at any position of the options
	wantLines(t, strings.Join(help(cliTree(), "ping 10.0.0.9 repeat 2 "), "\n"), "df-bit", "source", "size", "<cr>")
	wantLines(t, strings.Join(help(cliTree(), "ping vrf red "), "\n"), "ip", "ipv6", "WORD", "<cr>")
	if line, _ := complete(cliTree(), "ping 10.0.0.9 df"); line != "ping 10.0.0.9 df-bit " {
		t.Errorf("completion %q", line)
	}
}

func TestCLIExtendedPing(t *testing.T) {
	n := newFakeNet("10.0.0.9")
	n.install(t)
	c, out, _ := diagRig(t)
	answers := []string{"", "10.0.0.9", "2", "", "", "y", "eth8", "", "yes", "0x1234", ""}
	var prompts []string
	c.readLine = func(p string) (string, error) {
		prompts = append(prompts, p)
		if len(answers) == 0 {
			return "", errors.New("eof")
		}
		a := answers[0]
		answers = answers[1:]
		return a, nil
	}
	got := cliRun(t, c, out, "ping")
	wantLines(t, got, "Sending 2, 100-byte ICMP Echos to 10.0.0.9", "Packet sent with a source address of 10.255.0.1", "!!", "Success rate is 100 percent (2/2)")
	wantLines(t, strings.Join(prompts, "\n"), "Protocol [ip]: ", "Target IP address: ", "Repeat count [5]: ", "Datagram size [100]: ",
		"Timeout in seconds [2]: ", "Extended commands [n]: ", "Source address or interface: ", "Set DF bit in IP header? [no]: ", "Data pattern [0xABCD]: ")
	if o := n.opened[len(n.opened)-1]; !o.DF {
		t.Errorf("df not set: %+v", o)
	}
	answers = []string{"ipx"}
	wantLines(t, cliRun(t, c, out, "ping"), "Unknown protocol")
	answers = []string{"ip", "10.0.0.9", "zero"}
	wantLines(t, cliRun(t, c, out, "ping vrf red"), "Bad repeat count")
}

func TestCLITraceroute(t *testing.T) {
	n := newFakeNet("10.0.0.1", "10.0.1.1", "10.0.0.9")
	n.install(t)
	c, out, _ := diagRig(t)
	got := cliRun(t, c, out, "traceroute vrf red 10.0.0.9 probe 1 numeric ttl 1 5 port 40000 timeout 1 source eth8")
	wantLines(t, got, "Tracing the route to 10.0.0.9", "VRF info: (vrf in name/id, vrf out name/id) red", "  1 10.0.0.1 ", "  2 10.0.1.1 ", "  3 10.0.0.9 ")
	got = cliRun(t, c, out, "traceroute 10.0.0.9 ttl 4")
	wantLines(t, got, "% Incomplete command.")
	got = cliRun(t, c, out, "traceroute 10.0.0.9 protocol tcp")
	wantLines(t, got, "% protocol must be udp or icmp")
	got = cliRun(t, c, out, "traceroute ip 10.0.0.9 protocol icmp probe 2")
	wantLines(t, got, "  1 gw.example (10.0.0.1) ")
	got = cliRun(t, c, out, "mtr 10.0.0.9 count 2 interval 100 numeric")
	wantLines(t, got, "Tracing the route to 10.0.0.9, 2 rounds of ICMP echo:", "..", "Hop  Address", "  1. 10.0.0.1", "  3. 10.0.0.9")
	got = cliRun(t, c, out, "mtr 10.0.0.9 interval 10")
	wantLines(t, got, "% Invalid input detected")
}

func TestCLITestTCP(t *testing.T) {
	od := dialTCPTest
	defer func() { dialTCPTest = od }()
	dialTCPTest = func(context.Context, diagSockOpts, netip.AddrPort, time.Duration) (net.Conn, error) {
		return nil, &net.OpError{Op: "dial", Err: syscall.ECONNREFUSED}
	}
	c, out, _ := diagRig(t)
	got := cliRun(t, c, out, "test tcp 10.0.0.9 22 timeout 2")
	wantLines(t, got, "Trying 10.0.0.9, port 22 ...", "% Connection refused by remote host")
	got = cliRun(t, c, out, "test tcp vrf blue 10.0.0.9 22")
	wantLines(t, got, "% VRF blue does not exist")
	got = cliRun(t, c, out, "test tcp 10.0.0.9")
	wantLines(t, got, "% Incomplete command.")
}

func TestDiagEndpointsLocalOnly(t *testing.T) {
	mux := newAPIMux()
	diagHandlers(mux, testDiagEnv, func(http.ResponseWriter, any) {})
	srv := httptest.NewServer(mux) // not the API socket
	defer srv.Close()
	for _, p := range []string{"/api/diag/ping", "/api/diag/traceroute", "/api/diag/mtr", "/api/diag/tcp"} {
		req, _ := http.NewRequest(http.MethodPost, srv.URL+p, strings.NewReader(`{"dest":"10.0.0.9"}`))
		req.Header.Set("X-Requested-With", "bgprouter")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden {
			t.Errorf("%s from the network: %d", p, resp.StatusCode)
		}
	}
	// unknown fields and junk are refused before anything is sent
	c, _, rig := diagRig(t)
	_ = c
	for _, body := range []string{`{"dest":"10.0.0.9","bogus":1}`, `not json`, `{"dest":"10.0.0.9","repeat":"x"}`} {
		req, _ := http.NewRequest(http.MethodPost, rig.URL+"/api/diag/ping", strings.NewReader(body))
		req.Header.Set("X-Requested-With", "bgprouter")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusBadRequest {
			t.Errorf("%s: %d", body, resp.StatusCode)
		}
	}
}

// localhost is answered without a DNS server: here every lookup is over before it starts.
func TestDiagLocalhostNeedsNoDNS(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	for _, name := range []string{"localhost", "LocalHost."} {
		as, err := diagLookup(ctx, "", name)
		if err != nil || len(as) != 2 || !as[0].IsLoopback() || !as[1].IsLoopback() {
			t.Errorf("%s: %v %v", name, as, err)
		}
	}
}
