package main

import (
	"context"
	"encoding/binary"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func dnsQuery(id uint16, name string, qtype uint16) []byte {
	b := []byte{byte(id >> 8), byte(id), 0x01, 0, 0, 1, 0, 0, 0, 0, 0, 0}
	b = appendName(b, name)
	b = binary.BigEndian.AppendUint16(b, qtype)
	return binary.BigEndian.AppendUint16(b, 1)
}

type dnsAnswer struct {
	rcode   byte
	aa      bool
	answers []string // rdata rendered: addresses or PTR names
	ttls    []uint32
}

func decodeAnswer(t *testing.T, b []byte) dnsAnswer {
	t.Helper()
	if len(b) < 12 || b[2]&0x80 == 0 {
		t.Fatalf("not a response: %x", b)
	}
	a := dnsAnswer{rcode: b[3] & 0x0f, aa: b[2]&0x04 != 0}
	q, err := parseQuestion(b)
	if err != nil {
		t.Fatal(err)
	}
	off := q.end
	for i := 0; i < int(binary.BigEndian.Uint16(b[6:])); i++ {
		_, end, err := readName(b, off)
		if err != nil {
			t.Fatal(err)
		}
		typ, ttl, l := binary.BigEndian.Uint16(b[end:]), binary.BigEndian.Uint32(b[end+4:]), int(binary.BigEndian.Uint16(b[end+8:]))
		rd := b[end+10 : end+10+l]
		switch typ {
		case dnsTypeA, dnsTypeAAAA:
			ip, _ := netip.AddrFromSlice(rd)
			a.answers = append(a.answers, ip.String())
		case dnsTypePTR:
			n, _, _ := readName(b, end+10)
			a.answers = append(a.answers, n)
		}
		a.ttls = append(a.ttls, ttl)
		off = end + 10 + l
	}
	return a
}

// fakeUpstream answers every A query with 192.0.2.1 (TTL 300), counting queries.
func fakeUpstream(t *testing.T) (netip.AddrPort, *atomic.Int32) {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })
	var n atomic.Int32
	go func() {
		buf := make([]byte, 1500)
		for {
			l, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			n.Add(1)
			q, err := parseQuestion(buf[:l])
			if err != nil {
				continue
			}
			r := append([]byte(nil), buf[:q.end]...)
			r[2] |= 0x80
			r[3] = 0x80
			if q.Name == "nx.example" {
				r[3] |= rcodeNXDomain
			} else {
				binary.BigEndian.PutUint16(r[6:], 1)
				r = append(r, 0xc0, 12, 0, 1, 0, 1, 0, 0, 1, 44, 0, 4, 192, 0, 2, 1)
			}
			pc.WriteTo(r, from)
		}
	}()
	return netip.MustParseAddrPort(pc.LocalAddr().String()), &n
}

func testDNS(t *testing.T, upstream ...netip.AddrPort) (*DNSServer, *fakeClock) {
	cfg := &DNSConfig{Hosts: map[string]string{"nas": "10.50.0.5", "printer.lan": "fd00::9", "www.example.com": "10.0.0.80"}}
	if err := cfg.validate(); err != nil {
		t.Fatal(err)
	}
	d := newDNSServer(cfg)
	d.log = discardLogger()
	clk := newClock()
	d.now = clk.now
	d.upstreams = upstream
	d.leases = func() map[string]netip.Addr {
		return map[string]netip.Addr{"Laptop": netip.MustParseAddr("10.50.0.100"), "bad name!.x": netip.MustParseAddr("10.50.0.101")}
	}
	return d, clk
}

func TestDNSLocalNames(t *testing.T) {
	d, _ := testDNS(t)
	ctx := context.Background()
	cases := []struct {
		name  string
		qtype uint16
		rcode byte
		want  []string
	}{
		{"laptop.lan", dnsTypeA, 0, []string{"10.50.0.100"}},
		{"LAPTOP.LAN", dnsTypeA, 0, []string{"10.50.0.100"}},
		{"badname.lan", dnsTypeA, 0, []string{"10.50.0.101"}},
		{"nas.lan", dnsTypeA, 0, []string{"10.50.0.5"}},
		{"nas.lan", dnsTypeAAAA, 0, nil}, // exists, no AAAA: NODATA
		{"printer.lan", dnsTypeAAAA, 0, []string{"fd00::9"}},
		{"www.example.com", dnsTypeA, 0, []string{"10.0.0.80"}},
		{"ghost.lan", dnsTypeA, rcodeNXDomain, nil},
		{"100.0.50.10.in-addr.arpa", dnsTypePTR, 0, []string{"laptop.lan"}},
		{"9.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.d.f.ip6.arpa", dnsTypePTR, 0, []string{"printer.lan"}},
	}
	for _, tc := range cases {
		resp := d.Resolve(ctx, dnsQuery(0x1234, tc.name, tc.qtype), false)
		a := decodeAnswer(t, resp)
		if resp[0] != 0x12 || resp[1] != 0x34 || !a.aa || a.rcode != tc.rcode || len(a.answers) != len(tc.want) {
			t.Errorf("%s/%d: rcode %d aa %v answers %v, want rcode %d %v", tc.name, tc.qtype, a.rcode, a.aa, a.answers, tc.rcode, tc.want)
			continue
		}
		for i := range tc.want {
			if a.answers[i] != tc.want[i] {
				t.Errorf("%s: answer %s, want %s", tc.name, a.answers[i], tc.want[i])
			}
		}
	}
	// no upstreams: SERVFAIL for everything else
	if a := decodeAnswer(t, d.Resolve(ctx, dnsQuery(1, "example.org", dnsTypeA), false)); a.rcode != rcodeServFail {
		t.Fatalf("rcode %d without upstreams", a.rcode)
	}
	if d.Resolve(ctx, []byte{1, 2, 3}, false) != nil {
		t.Fatal("garbage got a reply")
	}
}

func TestDNSForwardAndCache(t *testing.T) {
	up, count := fakeUpstream(t)
	d, clk := testDNS(t, up)
	ctx := context.Background()
	a := decodeAnswer(t, d.Resolve(ctx, dnsQuery(1, "example.org", dnsTypeA), false))
	if a.rcode != 0 || len(a.answers) != 1 || a.answers[0] != "192.0.2.1" || a.ttls[0] != 300 || a.aa {
		t.Fatalf("forwarded answer %+v", a)
	}
	clk.add(100 * time.Second)
	resp := d.Resolve(ctx, dnsQuery(2, "Example.ORG", dnsTypeA), false)
	a = decodeAnswer(t, resp)
	if count.Load() != 1 || resp[1] != 2 || a.ttls[0] != 200 {
		t.Fatalf("cache miss or TTL not aged: queries %d, id %d, ttl %v", count.Load(), resp[1], a.ttls)
	}
	clk.add(201 * time.Second) // expired
	d.Resolve(ctx, dnsQuery(3, "example.org", dnsTypeA), false)
	if count.Load() != 2 {
		t.Fatalf("expired entry served from cache (%d upstream queries)", count.Load())
	}
	// negative answers are cached for 60s
	d.Resolve(ctx, dnsQuery(4, "nx.example", dnsTypeA), false)
	a = decodeAnswer(t, d.Resolve(ctx, dnsQuery(5, "nx.example", dnsTypeA), false))
	if a.rcode != rcodeNXDomain || count.Load() != 3 {
		t.Fatalf("negative caching: rcode %d queries %d", a.rcode, count.Load())
	}
	st := d.Status(nil)
	if st.Hits != 2 || st.Misses != 3 || st.Cached != 2 || st.Local["laptop.lan"] != "10.50.0.100" {
		t.Fatalf("status %+v", st)
	}
	// a dead upstream before a live one: failover
	d.upstreams = []netip.AddrPort{netip.MustParseAddrPort("127.0.0.1:9"), up}
	if a := decodeAnswer(t, d.Resolve(ctx, dnsQuery(6, "other.example", dnsTypeA), false)); a.rcode != 0 {
		t.Fatalf("failover rcode %d", a.rcode)
	}
	// dynamic upstreams are ignored when configured statically
	d.cfg.Upstreams = []string{"1.1.1.1"}
	d.SetUpstreams([]netip.Addr{netip.MustParseAddr("8.8.8.8")})
	if d.upstreams[1] != up {
		t.Fatal("static upstreams overridden")
	}
}

func TestDNSOverTCP(t *testing.T) {
	d, _ := testDNS(t)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	defer ln.Close()
	go d.serveTCP(ctx, ln)
	c, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	for i := 0; i < 2; i++ { // two queries on one connection
		q := dnsQuery(uint16(i), "nas.lan", dnsTypeA)
		c.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(q))), q...))
		resp, err := readTCPMsg(c)
		if err != nil {
			t.Fatal(err)
		}
		if a := decodeAnswer(t, resp); len(a.answers) != 1 || a.answers[0] != "10.50.0.5" {
			t.Fatalf("tcp answer %+v", a)
		}
	}
}

func TestDNSNameCompression(t *testing.T) {
	// "a.example" at 12, then "b" + pointer to "example"
	b := make([]byte, 12)
	b = appendName(b, "a.example")
	ptr := len(b)
	b = append(b, 1, 'b', 0xc0, 14)
	n, end, err := readName(b, ptr)
	if err != nil || n != "b.example" || end != ptr+4 {
		t.Fatalf("got %q end %d err %v", n, end, err)
	}
	loop := append(make([]byte, 12), 0xc0, 12)
	if _, _, err := readName(loop, 12); err == nil {
		t.Fatal("pointer loop accepted")
	}
	if dnsLabel("My Phone.home") != "myphone" || dnsLabel("--x--") != "x" {
		t.Fatal("dnsLabel")
	}
	cfg := &DNSConfig{Upstreams: []string{"not-an-ip"}}
	if cfg.validate() == nil {
		t.Fatal("bad upstream accepted")
	}
}

// trickyUpstream answers every query twice: first a forgery that carries the client's
// transaction ID (which an attacker could predict) and another address, then the real
// answer. It records the IDs it was sent.
func trickyUpstream(t *testing.T, clientID uint16) (netip.AddrPort, func() []uint16) {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })
	var mu sync.Mutex
	var ids []uint16
	go func() {
		buf := make([]byte, 1500)
		for {
			l, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			q, err := parseQuestion(buf[:l])
			if err != nil {
				continue
			}
			mu.Lock()
			ids = append(ids, binary.BigEndian.Uint16(buf))
			mu.Unlock()
			answer := func(id uint16, addr byte, name string) []byte {
				r := []byte{byte(id >> 8), byte(id), 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0}
				r = appendName(r, name)
				r = binary.BigEndian.AppendUint16(binary.BigEndian.AppendUint16(r, q.Type), 1)
				return append(r, 0xc0, 12, 0, 1, 0, 1, 0, 0, 1, 44, 0, 4, 192, 0, 2, addr)
			}
			pc.WriteTo(answer(clientID, 66, q.Name), from)                             // the client's ID
			pc.WriteTo(answer(binary.BigEndian.Uint16(buf), 77, "evil."+q.Name), from) // right ID, other question
			pc.WriteTo(answer(binary.BigEndian.Uint16(buf), 1, q.Name), from)
		}
	}()
	return netip.MustParseAddrPort(pc.LocalAddr().String()), func() []uint16 {
		mu.Lock()
		defer mu.Unlock()
		return append([]uint16(nil), ids...)
	}
}

func TestDNSUpstreamQueryHasItsOwnID(t *testing.T) {
	const clientID = 0x1234
	up, ids := trickyUpstream(t, clientID)
	d, _ := testDNS(t, up)
	for i, name := range []string{"a.example", "b.example", "c.example"} {
		resp := d.Resolve(context.Background(), dnsQuery(clientID, name, 1), false)
		a := decodeAnswer(t, resp)
		if binary.BigEndian.Uint16(resp) != clientID {
			t.Fatalf("%s: the client's ID was not restored", name)
		}
		if len(a.answers) != 1 || a.answers[0] != "192.0.2.1" {
			t.Fatalf("%s: answer %v: a forged reply was taken", name, a.answers)
		}
		if got := ids(); len(got) != i+1 {
			t.Fatalf("%d queries upstream", len(got))
		}
	}
	same := 0
	for _, id := range ids() {
		if id == clientID {
			same++
		}
	}
	if same == 3 {
		t.Fatal("the client's transaction ID is sent upstream")
	}
}

// With every upstream slot waiting on a dead server, local names and the cache still
// answer, and other queries get SERVFAIL at once instead of waiting.
func TestDNSBusyStillAnswersLocally(t *testing.T) {
	old := dnsMaxInFlight
	dnsMaxInFlight = 2
	defer func() { dnsMaxInFlight = old }()
	dead, err := net.ListenPacket("udp", "127.0.0.1:0") // reads, never answers
	if err != nil {
		t.Fatal(err)
	}
	defer dead.Close()
	d, _ := testDNS(t, netip.MustParseAddrPort(dead.LocalAddr().String()))
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go d.serveUDP(ctx, pc)
	c, err := net.Dial("udp", pc.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	for i := 0; i < 2; i++ {
		c.Write(dnsQuery(uint16(i), "slow.example", 1))
	}
	time.Sleep(100 * time.Millisecond)
	ask := func(name string) dnsAnswer {
		t.Helper()
		c.Write(dnsQuery(99, name, 1))
		_ = c.SetReadDeadline(time.Now().Add(time.Second))
		buf := make([]byte, 1500)
		for {
			n, err := c.Read(buf)
			if err != nil {
				t.Fatalf("%s: no answer while busy: %v", name, err)
			}
			if binary.BigEndian.Uint16(buf) == 99 {
				return decodeAnswer(t, buf[:n])
			}
		}
	}
	if a := ask("nas.lan"); len(a.answers) != 1 || a.answers[0] != "10.50.0.5" {
		t.Fatalf("local name while busy: %+v", a)
	}
	if a := ask("other.example"); a.rcode != rcodeServFail {
		t.Fatalf("upstream query while busy: %+v", a)
	}
	if d.busy.Load() != 2 {
		t.Fatalf("busy count %d", d.busy.Load())
	}
}
