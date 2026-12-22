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

// dnsQueryEDNS is a query with an OPT record: UDP size and the DO bit.
func dnsQueryEDNS(id uint16, name string, qtype, size uint16, do bool) []byte {
	b := dnsQuery(id, name, qtype)
	binary.BigEndian.PutUint16(b[10:], 1)
	ttl := uint32(0)
	if do {
		ttl = 0x8000
	}
	b = append(b, 0)
	b = binary.BigEndian.AppendUint16(b, dnsTypeOPT)
	b = binary.BigEndian.AppendUint16(b, size)
	b = binary.BigEndian.AppendUint32(b, ttl)
	return binary.BigEndian.AppendUint16(b, 0)
}

type dnsAnswer struct {
	rcode   byte
	aa      bool
	tc      bool
	answers []string // rdata rendered: addresses or PTR names
	types   []uint16
	ttls    []uint32
	msg     *dnsMsg
}

func decodeAnswer(t *testing.T, b []byte) dnsAnswer {
	t.Helper()
	if len(b) < 12 || b[2]&0x80 == 0 {
		t.Fatalf("not a response: %x", b)
	}
	m, err := parseDNSMsg(b)
	if err != nil {
		t.Fatalf("response does not parse: %v", err)
	}
	a := dnsAnswer{rcode: byte(m.rcode()), aa: m.flag(dnsFlagAA), tc: m.flag(dnsFlagTC), msg: m}
	for _, rr := range m.Answer {
		s := rr.rdataString()
		if rr.Type == dnsTypePTR || rr.Type == dnsTypeCNAME {
			s = s[:len(s)-1]
		}
		a.answers = append(a.answers, s)
		a.types = append(a.types, rr.Type)
		a.ttls = append(a.ttls, rr.TTL)
	}
	return a
}

// fakeDNS serves UDP and TCP on one port with a handler.
func fakeDNS(t *testing.T, h func(q *dnsMsg, tcp bool) *dnsMsg) (netip.AddrPort, *atomic.Int32) {
	t.Helper()
	var pc net.PacketConn
	var ln net.Listener
	for i := 0; ; i++ { // a port free for both: Windows reserves ranges per protocol
		var err error
		if pc, err = net.ListenPacket("udp", "127.0.0.1:0"); err != nil {
			t.Fatal(err)
		}
		if ln, err = net.Listen("tcp", pc.LocalAddr().String()); err == nil {
			break
		}
		pc.Close()
		if i > 50 {
			t.Skip("no port free for both TCP and UDP:", err)
		}
	}
	t.Cleanup(func() { pc.Close(); ln.Close() })
	var n atomic.Int32
	answer := func(b []byte, tcp bool) []byte {
		n.Add(1)
		q, err := parseDNSMsg(b)
		if err != nil {
			return nil
		}
		r := h(q, tcp)
		if r == nil {
			return nil
		}
		r.ID, r.QName, r.QType, r.QClass, r.HasQ = q.ID, q.QName, q.QType, q.QClass, true
		r.Flags |= dnsFlagQR | dnsFlagRA | dnsFlagRD
		return r.pack(0)
	}
	go func() {
		buf := make([]byte, 4096)
		for {
			l, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			if r := answer(buf[:l], false); r != nil {
				pc.WriteTo(r, from)
			}
		}
	}()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				for {
					b, err := readTCPMsg(c)
					if err != nil {
						return
					}
					if r := answer(b, true); r != nil {
						c.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(r))), r...))
					}
				}
			}()
		}
	}()
	return netip.MustParseAddrPort(pc.LocalAddr().String()), &n
}

func soaRR(zone string, ttl, minimum uint32) dnsRR {
	d := append(mustNameWire("ns."+zone), mustNameWire("host."+zone)...)
	for _, v := range []uint32{1, 3600, 600, 86400, minimum} {
		d = binary.BigEndian.AppendUint32(d, v)
	}
	return dnsRR{Name: mustNameWire(zone), Type: dnsTypeSOA, Class: 1, TTL: ttl, Data: d}
}

func aRR(name string, ttl uint32, addr string) dnsRR {
	a := netip.MustParseAddr(addr)
	t := uint16(dnsTypeA)
	if a.Is6() {
		t = dnsTypeAAAA
	}
	return dnsRR{Name: mustNameWire(name), Type: t, Class: 1, TTL: ttl, Data: a.AsSlice()}
}

// fakeUpstream answers A queries with 192.0.2.1 (TTL 300), nx.example with
// NXDOMAIN and an SOA, counting queries.
func fakeUpstream(t *testing.T) (netip.AddrPort, *atomic.Int32) {
	return fakeDNS(t, func(q *dnsMsg, _ bool) *dnsMsg {
		r := &dnsMsg{}
		switch {
		case q.qkey() == "nx.example":
			r.setRcode(rcodeNXDomain)
			r.Auth = []dnsRR{soaRR("example", 600, 120)}
		case q.QType == dnsTypeA:
			r.Answer = []dnsRR{aRR(q.qkey(), 300, "192.0.2.1")}
		default:
			r.Auth = []dnsRR{soaRR("example", 600, 120)}
		}
		return r
	})
}

var lanClient = dnsClient{Addr: netip.MustParseAddr("10.50.0.100"), Iface: "lan1"}

func testDNSCfg(t *testing.T, cfg *DNSConfig, upstream ...netip.AddrPort) (*DNSServer, *fakeClock) {
	t.Helper()
	for _, u := range upstream {
		cfg.Upstreams = append(cfg.Upstreams, u.String())
	}
	if err := cfg.validate(); err != nil {
		t.Fatal(err)
	}
	d := newDNSServer(cfg)
	d.log = discardLogger()
	clk := newClock()
	d.now = clk.now
	d.leases = func() map[string][]netip.Addr {
		return map[string][]netip.Addr{"Laptop": {netip.MustParseAddr("10.50.0.100")}, "bad name!.x": {netip.MustParseAddr("10.50.0.101")},
			"wpad": {netip.MustParseAddr("10.50.0.102")}, "nas": {netip.MustParseAddr("10.50.0.103")}}
	}
	lan := []netip.Prefix{netip.MustParsePrefix("10.50.0.0/24"), netip.MustParsePrefix("fd00::/64")}
	d.lanSnap.Store(&lan)
	return d, clk
}

func testDNS(t *testing.T, upstream ...netip.AddrPort) (*DNSServer, *fakeClock) {
	return testDNSCfg(t, &DNSConfig{Hosts: map[string]string{"nas": "10.50.0.5", "printer.lan": "fd00::9", "www.example.com": "10.0.0.80"}}, upstream...)
}

// TestDNSNewLeaseCountsAtOnce: a client that was looked up just before it got its lease, or
// in the same second as another name, is found right after it.
func TestDNSNewLeaseCountsAtOnce(t *testing.T) {
	d, _ := testDNS(t)
	leases := map[string][]netip.Addr{}
	d.leases = func() map[string][]netip.Addr { return leases }
	ask := func() dnsAnswer {
		return decodeAnswer(t, d.Resolve(context.Background(), dnsQuery(1, "tablet.lan", dnsTypeA), lanClient))
	}
	if a := ask(); a.rcode != rcodeNXDomain {
		t.Fatalf("before the lease: rcode %d", a.rcode)
	}
	leases = map[string][]netip.Addr{"tablet": {netip.MustParseAddr("10.50.0.120")}}
	(&dhcpPool{}).touch() // the clock stands still
	if a := ask(); a.rcode != 0 || len(a.answers) != 1 || a.answers[0] != "10.50.0.120" {
		t.Fatalf("after the lease: rcode %d %v", a.rcode, a.answers)
	}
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
		{"wpad.lan", dnsTypeA, rcodeNXDomain, nil},      // never taken from DHCP
		{"nas.lan", dnsTypeA, 0, []string{"10.50.0.5"}}, // static beats a DHCP client of the same name
		{"nas.lan", dnsTypeAAAA, 0, nil},                // exists, no AAAA: NODATA
		{"printer.lan", dnsTypeAAAA, 0, []string{"fd00::9"}},
		{"www.example.com", dnsTypeA, 0, []string{"10.0.0.80"}},
		{"ghost.lan", dnsTypeA, rcodeNXDomain, nil},
		{"100.0.50.10.in-addr.arpa", dnsTypePTR, 0, []string{"laptop.lan"}},
		{"9.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.d.f.ip6.arpa", dnsTypePTR, 0, []string{"printer.lan"}},
	}
	for _, tc := range cases {
		resp := d.Resolve(ctx, dnsQuery(0x1234, tc.name, tc.qtype), lanClient)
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
	// a negative answer under the local domain carries its SOA, for negative caching
	if a := decodeAnswer(t, d.Resolve(ctx, dnsQuery(1, "ghost.lan", dnsTypeA), lanClient)); len(a.msg.Auth) != 1 || a.msg.Auth[0].Type != dnsTypeSOA {
		t.Fatalf("no SOA in local NXDOMAIN: %+v", a.msg)
	}
	// no upstreams: SERVFAIL for everything else
	if a := decodeAnswer(t, d.Resolve(ctx, dnsQuery(1, "example.org", dnsTypeA), lanClient)); a.rcode != rcodeServFail {
		t.Fatalf("rcode %d without upstreams", a.rcode)
	}
	if d.Resolve(ctx, []byte{1, 2, 3}, lanClient) != nil {
		t.Fatal("garbage got a reply")
	}
}

func TestDNSForwardAndCache(t *testing.T) {
	up, count := fakeUpstream(t)
	d, clk := testDNS(t, up)
	ctx := context.Background()
	a := decodeAnswer(t, d.Resolve(ctx, dnsQuery(1, "example.org", dnsTypeA), lanClient))
	if a.rcode != 0 || len(a.answers) != 1 || a.answers[0] != "192.0.2.1" || a.ttls[0] != 300 || a.aa {
		t.Fatalf("forwarded answer %+v", a)
	}
	clk.add(100 * time.Second)
	resp := d.Resolve(ctx, dnsQuery(2, "Example.ORG", dnsTypeA), lanClient)
	a = decodeAnswer(t, resp)
	if count.Load() != 1 || resp[1] != 2 || a.ttls[0] != 200 {
		t.Fatalf("cache miss or TTL not aged: queries %d, id %d, ttl %v", count.Load(), resp[1], a.ttls)
	}
	clk.add(201 * time.Second) // expired
	d.Resolve(ctx, dnsQuery(3, "example.org", dnsTypeA), lanClient)
	if count.Load() != 2 {
		t.Fatalf("expired entry served from cache (%d upstream queries)", count.Load())
	}
	// negative answers are cached for min(SOA TTL, SOA minimum): 120 s (RFC 2308)
	d.Resolve(ctx, dnsQuery(4, "nx.example", dnsTypeA), lanClient)
	a = decodeAnswer(t, d.Resolve(ctx, dnsQuery(5, "nx.example", dnsTypeA), lanClient))
	if a.rcode != rcodeNXDomain || count.Load() != 3 || len(a.msg.Auth) != 1 || a.msg.Auth[0].TTL != 120 {
		t.Fatalf("negative caching: rcode %d queries %d auth %+v", a.rcode, count.Load(), a.msg.Auth)
	}
	clk.add(121 * time.Second)
	d.Resolve(ctx, dnsQuery(6, "nx.example", dnsTypeA), lanClient)
	if count.Load() != 4 {
		t.Fatalf("negative answer kept past its TTL")
	}
	st := d.Status()
	if st.Hits != 2 || st.Misses != 4 || st.Cached != 2 || st.Local["laptop.lan"] != "10.50.0.100" {
		t.Fatalf("status %+v", st)
	}
	// learned upstreams are not used while some are configured
	d.SetUpstreams([]netip.Addr{netip.MustParseAddr("8.8.8.8")})
	if specs, _, learned := d.upstreamSpecs(d.plan.Load(), d.plan.Load().viewSel("", "default")); learned || len(specs) != 1 {
		t.Fatalf("static upstreams overridden: %+v", specs)
	}
}

func TestDNSFailoverAndHealth(t *testing.T) {
	up, count := fakeUpstream(t)
	dead, err := net.ListenPacket("udp", "127.0.0.1:0") // reads, never answers
	if err != nil {
		t.Fatal(err)
	}
	defer dead.Close()
	cfg := &DNSConfig{Timeout: 1}
	d, _ := testDNSCfg(t, cfg, netip.MustParseAddrPort(dead.LocalAddr().String()), up)
	ctx := context.Background()
	for i := 0; i < dnsDownAfter; i++ {
		start := time.Now()
		a := decodeAnswer(t, d.Resolve(ctx, dnsQuery(uint16(i), "h"+string(rune('a'+i))+".example", dnsTypeA), lanClient))
		if a.rcode != 0 || len(a.answers) != 1 || time.Since(start) < 900*time.Millisecond {
			t.Fatalf("failover %d: %+v after %v", i, a, time.Since(start))
		}
	}
	// the dead server is now held down: the next query goes to the live one at once
	start := time.Now()
	if a := decodeAnswer(t, d.Resolve(ctx, dnsQuery(9, "fast.example", dnsTypeA), lanClient)); a.rcode != 0 || time.Since(start) > 500*time.Millisecond {
		t.Fatalf("held-down server still tried first: %+v %v", a, time.Since(start))
	}
	var down, upState string
	for _, s := range d.Status().Servers {
		if s.Server == dead.LocalAddr().String() {
			down = s.State
		} else {
			upState = s.State
		}
	}
	if down[:4] != "down" || upState != "up" || count.Load() != 4 {
		t.Fatalf("states %q %q, %d queries", down, upState, count.Load())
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
	go d.serveTCP(ctx, ln, "", "", false)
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
	w, end, err := readWireName(b, ptr)
	if err != nil || nameKey(w) != "b.example" || end != ptr+4 {
		t.Fatalf("wire name %q end %d err %v", nameKey(w), end, err)
	}
	loop := append(make([]byte, 12), 0xc0, 12)
	if _, _, err := readName(loop, 12); err == nil {
		t.Fatal("pointer loop accepted")
	}
	if _, _, err := readWireName(loop, 12); err == nil {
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

// trickyUpstream answers every query three times: first a forgery that carries the
// client's transaction ID (which an attacker could predict) and another address, then
// one with the right ID and another question, then the real answer. It records the
// IDs it was sent.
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
		resp := d.Resolve(context.Background(), dnsQuery(clientID, name, 1), lanClient)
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
	go d.serveUDP(ctx, pc, "", "", false)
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
