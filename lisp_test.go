package main

import (
	"context"
	"encoding/hex"
	"fmt"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// ---------------------------------------------------------------- codec

func lispTestRecord() lispRecord {
	return lispRecord{TTL: 1440, Auth: true, Version: 7, EID: lispEID{101, pfx("2001:db8:a::/48")}, Locators: []lispLocator{
		{Priority: 1, Weight: 50, MPriority: 255, Local: true, Reach: true, Addr: ip("192.0.2.1")},
		{Priority: 2, Weight: 100, Probed: true, Addr: ip("2001:db8::1")}}}
}

func lispSeeds() [][]byte {
	rec := lispTestRecord()
	req := &lispMapReq{Nonce: 5, Source: lispHost(101, ip("10.1.0.1")), ITRs: []netip.Addr{ip("192.0.2.1"), ip("2001:db8::1")}, EIDs: []lispEID{lispHost(101, ip("10.2.0.9"))}}
	reg := &lispRegister{Type: lispMapRegister, Nonce: 9, Alg: lispAlgSHA256, HasID: true, WantNotify: true, Records: []lispRecord{rec}}
	enc := func(src, dst string, b []byte) []byte {
		return (&lispEncap{Src: netip.AddrPortFrom(ip(src), 4342), Dst: netip.AddrPortFrom(ip(dst), 4342), Payload: b}).encode()
	}
	return [][]byte{req.encode(), (&lispReply{Nonce: 5, Probe: true, Records: []lispRecord{rec, {TTL: 15, Act: lispActNative, EID: lispEID{0, pfx("10.0.0.0/8")}}}}).encode(),
		reg.encode("k", false), reg.encode("k", true), (&lispRegister{Type: lispMapNotify, Nonce: 9, Alg: lispAlgSHA1, Records: []lispRecord{rec}}).encode("k", true),
		enc("192.0.2.1", "10.2.0.9", req.encode()), enc("2001:db8::1", "2001:db8:a::9", req.encode())}
}

var lispFuzzPlan = sync.OnceValue(func() *lispPlan { return planLISP(lispCfg(lispTextAll)) })

// lispFuzz gives any bytes to every parser and to an engine with all roles.
func lispFuzz(b []byte) {
	parseLISPMapRequest(b)
	parseLISPMapReply(b)
	if m, err := parseLISPRegister(b); err == nil {
		m.check("k")
	}
	if x, err := parseLISPEncap(b); err == nil {
		parseLISPMapRequest(x.Payload)
	}
	e := newLISPEngine(lispEnv{source: func(netip.Addr) netip.Addr { return ip("192.0.2.77") }})
	e.setAddrs(map[string][]lispIfAddr{"lo": {{ip("192.0.2.77"), true}}})
	e.configure(lispFuzzPlan())
	e.input(b, netip.MustParseAddrPort("192.0.2.200:4342"), ip("192.0.2.77"))
	e.tick()
}

func lispCfg(text string) *LISPConfig {
	c, err := parseIOS("router-id 10.255.0.1\nvrf definition red\nvrf definition under\n!\n" + text)
	if err != nil {
		panic(err)
	}
	return c.LISP
}

const lispTextAll = `vrf definition red
!
router lisp
 loc-reach-algorithm rloc-probing
 locator-set HERE
  192.0.2.77 priority 1 weight 50
  IPv6-interface eth0 priority 2 weight 100
  exit-locator-set
 !
 service ipv4
  map-cache-limit 500
  itr map-resolver 192.0.2.100
  itr
  etr map-server 192.0.2.100 key s3cret hash-function sha1
  etr map-server 192.0.2.100 proxy-reply
  etr map-server 2001:db8::100 key 0 other
  etr
  use-petr 192.0.2.200
  use-petr 2001:db8::200 priority 2 weight 40
  map-server
  map-resolver
  exit-service-ipv4
 !
 service ipv6
  proxy-etr
  proxy-itr 192.0.2.77 2001:db8::77
  map-server
 !
 instance-id 0
  service ipv4
   eid-table default
   database-mapping 10.77.0.0/16 locator-set HERE
   database-mapping 10.78.0.0/16 192.0.2.77 priority 1 weight 100
   database-mapping 10.78.0.0/16 192.0.2.78 priority 1 weight 100
   map-cache 10.9.0.0/16 native-forward
   map-cache 10.8.0.0/16 192.0.2.8 priority 1 weight 1
   exit-service-ipv4
  !
  exit-instance-id
 !
 instance-id 101
  service ipv4
   eid-table vrf red
   database-mapping 10.77.0.0/16 IPv4-interface eth0 priority 1 weight 100
   etr map-cache-ttl 5
 !
 site A
  description The first site
  authentication-key k
  nonce-check strict
  eid-record 10.1.0.0/16 accept-more-specifics
  eid-record instance-id 101 10.1.0.0/16
  eid-record 2001:db8:a::/48
  exit-site
 !
 site B
  authentication-key 0 kk hash-function sha2
 !
 exit-router-lisp
`

func TestLISPConfigRoundTrip(t *testing.T) {
	c, err := parseIOS("router-id 10.255.0.1\n" + lispTextAll)
	if err != nil {
		t.Fatal(err)
	}
	text := renderIOS(c)
	c2, err := parseIOS(text)
	if err != nil {
		t.Fatalf("%v\n%s", err, text)
	}
	if !reflect.DeepEqual(c.LISP, c2.LISP) {
		t.Fatalf("round trip:\n%s", text)
	}
	for _, l := range []string{"  etr map-server 192.0.2.100 key s3cret hash-function sha1", "  etr map-server 2001:db8::100 key other", "  use-petr 192.0.2.200",
		"   database-mapping 10.78.0.0/16 192.0.2.78 priority 1 weight 100", "   eid-table vrf red", "  eid-record instance-id 101 10.1.0.0/16", "  IPv6-interface eth0 priority 2 weight 100"} {
		if !strings.Contains(text, "\n"+l+"\n") {
			t.Errorf("no line %q in\n%s", l, text)
		}
	}
	if r := redactIOS(text); strings.Contains(r, "s3cret") || strings.Contains(r, "key other") || strings.Contains(r, "-key kk") {
		t.Errorf("keys shown:\n%s", r)
	}
	p := planLISP(c.LISP)
	in := p.Insts[lispKey{101, false}]
	if !in.S.ITR || in.Table != "red" || in.S.CacheLimit != 500 || in.S.TTL != 5 || len(in.S.Servers) != 2 || !p.MapServer[1] || p.MapResolver[1] {
		t.Errorf("plan %+v", in)
	}
}

func TestLISPConfigRefused(t *testing.T) {
	for _, l := range []string{
		" locator-table vrf nope",
		" service ipv4\n  itr map-resolver 127.0.0.1",
		" service ipv4\n  itr map-resolver 224.0.0.1",
		" instance-id 1\n  service ipv4\n   database-mapping 10.0.0.0/8 locator-set NONE",
		" instance-id 1\n  service ipv4\n   database-mapping 10.0.0.1/8 192.0.2.1 priority 1 weight 1",
		" instance-id 1\n  service ipv6\n   database-mapping 10.0.0.0/8 192.0.2.1 priority 1 weight 1",
		" instance-id 1\n  service ipv4\n   eid-table default\n instance-id 2\n  service ipv4\n   eid-table default",
		" site A\n  eid-record 10.0.0.0/8\n site B\n  eid-record 10.0.0.0/8",
		" service ipv4\n  proxy-itr 192.0.2.1 192.0.2.2",
	} {
		if _, err := parseIOS("router-id 10.255.0.1\nrouter lisp\n" + l + "\n"); err == nil {
			t.Errorf("accepted:\n%s", l)
		}
	}
}

// The layout is written out by hand from RFC 9301, so that a mistake made in both
// directions of the codec shows.
func TestLISPWireFormat(t *testing.T) {
	req := &lispMapReq{Probe: true, Invoked: true, Nonce: 0x0102030405060708, Source: lispHost(0, ip("10.1.0.1")),
		ITRs: []netip.Addr{ip("192.0.2.1"), ip("2001:db8::1")}, EIDs: []lispEID{lispHost(5, ip("10.2.0.9"))}}
	want := "12400101" + "0102030405060708" + "00010a010001" + "0001c0000201" + "000220010db8000000000000000000000001" +
		"0020" + "40030000" + "0200" + "000a" + "00000005" + "00010a020009"
	if got := hex.EncodeToString(req.encode()); got != want {
		t.Errorf("map-request\n got %s\nwant %s", got, want)
	}
	rep := &lispReply{Nonce: 1, Records: []lispRecord{{TTL: 15, Act: lispActNative, EID: lispEID{0, pfx("10.0.0.0/8")}},
		{TTL: 1440, Auth: true, EID: lispEID{0, pfx("10.2.0.0/16")}, Locators: []lispLocator{{Priority: 1, Weight: 100, MPriority: 255, Local: true, Reach: true, Addr: ip("192.0.2.2")}}}}}
	want = "20000002" + "0000000000000001" + "0000000f" + "00082000" + "0000" + "00010a000000" + "000005a0" + "01101000" + "0000" + "00010a020000" + "0164ff00" + "0005" + "0001c0000202"
	if got := hex.EncodeToString(rep.encode()); got != want {
		t.Errorf("map-reply\n got %s\nwant %s", got, want)
	}
	reg := &lispRegister{Type: lispMapRegister, ProxyReply: true, WantNotify: true, HasID: true, Nonce: 2, Alg: lispAlgSHA1, SiteID: 3}
	if got := hex.EncodeToString(reg.encode("k", false)); !strings.HasPrefix(got, "3a000100"+"0000000000000002"+"0001000c") || !strings.HasSuffix(got, strings.Repeat("00", 23)+"03") || len(got) != 2*(16+12+24) {
		t.Errorf("map-register %s", got)
	}
}

func TestLISPCodecRoundTrip(t *testing.T) {
	rec := lispTestRecord()
	r, err := parseLISPMapReply((&lispReply{Nonce: 5, Records: []lispRecord{rec}}).encode())
	if err != nil || !reflect.DeepEqual(r.Records, []lispRecord{rec}) {
		t.Fatalf("%v %+v", err, r)
	}
	for _, alg := range []uint8{lispAlgSHA1, lispAlgSHA256, lispAlgHKDF} {
		for _, full := range []bool{false, true} {
			for _, typ := range []uint8{lispMapRegister, lispMapNotify, lispMapNotifyAck} {
				b := (&lispRegister{Type: typ, Nonce: 77, Alg: alg, HasID: true, Records: []lispRecord{rec}}).encode("key", full)
				m, err := parseLISPRegister(b)
				if err != nil {
					t.Fatal(err)
				}
				if ok, _ := m.check("key"); !ok {
					t.Errorf("alg %d full %v type %d: not accepted", alg, full, typ)
				}
				if ok, _ := m.check("Key"); ok {
					t.Error("another key accepted")
				}
				for _, i := range []int{0, 7, 20, len(b) - 1} {
					b[i] ^= 1
					if m, err := parseLISPRegister(b); err == nil {
						if ok, _ := m.check("key"); ok {
							t.Errorf("alg %d: a change at octet %d is accepted", alg, i)
						}
					}
					b[i] ^= 1
				}
			}
		}
	}
	// a code over the records only, as the RFC has it: good, but the xTR-ID is not covered
	m := &lispRegister{Type: lispMapRegister, Nonce: 1, Alg: lispAlgSHA256, HasID: true, Records: []lispRecord{rec}}
	b := m.encode("key", false)
	b = b[:len(b)-24]
	copy(b[16:32], make([]byte, 16))
	copy(b[16:32], lispMAC(b, 16, lispAlgSHA256, "key"))
	p, err := parseLISPRegister(append(b, make([]byte, 24)...))
	if err != nil {
		t.Fatal(err)
	}
	if ok, id := p.check("key"); !ok || id {
		t.Errorf("records only: ok %v with id %v", ok, id)
	}
	// addresses that are not understood do not end the message
	b = []byte{0x20, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 9, 3, 8, 0x10, 0, 0, 0, 0, 1, 10, 0, 0, 0}
	b = append(b, 1, 1, 0, 0, 0, 1, 0x40, 3, 0, 0, 7, 0, 0, 3, 1, 2, 3)                               // NAT traversal
	b = append(b, 1, 1, 0, 0, 0, 1, 0x40, 3, 0, 0, 1, 0, 0, 10, 0, 17, 'x', 0, 0, 1, 198, 51, 100, 1) // a list: a name and an address
	b = append(b, 1, 1, 0, 0, 0, 1, 0, 1, 192, 0, 2, 9)
	r, err = parseLISPMapReply(b)
	if err != nil || len(r.Records) != 1 || len(r.Records[0].Locators) != 3 || r.Records[0].Locators[2].Addr != ip("192.0.2.9") || r.Records[0].Locators[0].Other == "" || r.Records[0].Locators[1].Addr != ip("198.51.100.1") {
		t.Errorf("%v %+v", err, r)
	}
}

func TestLISPHole(t *testing.T) {
	known := []lispEID{{0, pfx("10.1.0.0/16")}, {0, pfx("10.2.0.0/16")}, {0, pfx("192.0.2.0/24")}}
	var tab lispTable[bool]
	for _, k := range known {
		tab.set(k, true)
	}
	for a, want := range map[string]string{"10.0.0.1": "10.0.0.0/16", "10.3.0.1": "10.3.0.0/16", "10.4.0.1": "10.4.0.0/14", "8.8.8.8": "8.0.0.0/7", "172.16.0.1": "128.0.0.0/2"} {
		got := lispHole(lispHost(0, ip(a)), 0, func(p lispEID) bool { return len(tab.inside(p)) > 0 })
		if got.Prefix.String() != want {
			t.Errorf("hole around %s: %s, want %s", a, got.Prefix, want)
		}
	}
}

// ---------------------------------------------------------------- several routers

type lispNet struct {
	t     *testing.T
	now   time.Time
	at    map[netip.Addr]*lispEngine
	names map[*lispEngine]string
	mu    sync.Mutex
	queue []lispFlight
	drop  func(from *lispEngine, to netip.AddrPort, b []byte) bool
	log   []string
	got   map[*lispEngine][]string // packets released
}

type lispFlight struct {
	from *lispEngine
	lispSend
}

func newLISPNet(t *testing.T) *lispNet {
	return &lispNet{t: t, now: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC), at: map[netip.Addr]*lispEngine{}, names: map[*lispEngine]string{}, got: map[*lispEngine][]string{}}
}

func (n *lispNet) router(name, text string, addrs ...string) *lispEngine {
	var e *lispEngine
	ifs := map[string][]lispIfAddr{}
	for i, a := range addrs {
		ifn := fmt.Sprintf("eth%d", i/2)
		ifs[ifn] = append(ifs[ifn], lispIfAddr{ip(a), true})
	}
	e = newLISPEngine(lispEnv{
		send: func(q []lispSend) {
			n.mu.Lock() // the data plane's reader asks from its own goroutine
			defer n.mu.Unlock()
			for _, s := range q {
				n.queue = append(n.queue, lispFlight{e, s})
			}
		},
		source: func(to netip.Addr) netip.Addr {
			for _, a := range addrs {
				if x := ip(a); x.Is4() == to.Is4() {
					return x
				}
			}
			return netip.Addr{}
		},
		release: func(_ lispKey, p [][]byte) {
			for _, b := range p {
				n.got[e] = append(n.got[e], string(b))
			}
		},
	})
	e.now = func() time.Time { return n.now }
	for _, a := range addrs {
		n.at[ip(a)] = e
	}
	n.names[e] = name
	e.setAddrs(ifs)
	e.configure(planLISP(lispCfg(text)))
	return e
}

func (n *lispNet) sent() int {
	n.mu.Lock()
	defer n.mu.Unlock()
	return len(n.queue)
}

func (n *lispNet) deliver() {
	for i := 0; n.sent() > 0; i++ {
		if i > 10000 {
			n.t.Fatal("messages without end")
		}
		n.mu.Lock()
		f := n.queue[0]
		n.queue = n.queue[1:]
		n.mu.Unlock()
		n.log = append(n.log, fmt.Sprintf("%s>%s:%d", n.names[f.from], f.To, f.Data[0]>>4))
		if !f.Local.IsValid() || n.at[f.Local] != f.from {
			n.t.Errorf("%s sends type %d from %s", n.names[f.from], f.Data[0]>>4, f.Local)
		}
		if n.drop != nil && n.drop(f.from, f.To, f.Data) {
			continue
		}
		if to := n.at[f.To.Addr()]; to != nil && f.To.Port() == lispControlPort {
			to.input(f.Data, netip.AddrPortFrom(f.Local, lispControlPort), f.To.Addr())
		}
	}
}

func (n *lispNet) run(d time.Duration) {
	for end := n.now.Add(d); n.now.Before(end); {
		n.now = n.now.Add(time.Second)
		for e := range n.names {
			e.tick()
		}
		n.deliver()
	}
}

func (e *lispEngine) testEntry(iid uint32, a string) *lispEntry {
	e.mu.Lock()
	defer e.mu.Unlock()
	_, x, _ := e.cache.lookup(iid, ip(a))
	return x
}

func (n *lispNet) ask(e *lispEngine, iid uint32, a string) *lispEntry {
	n.t.Helper()
	e.miss(lispKey{iid, ip(a).Is6()}, ip(a), []byte("packet to "+a))
	n.deliver()
	return e.testEntry(iid, a)
}

func lispXTRText(loc, eid4, eid6, extra string) string {
	return fmt.Sprintf(`router lisp
 locator-set L
%s service ipv4
  itr map-resolver 192.0.2.100
  itr
  etr map-server 192.0.2.100 key k
  etr
 service ipv6
  itr map-resolver 192.0.2.100
  itr
  etr map-server 192.0.2.100 key k
  etr
 instance-id 0
  service ipv4
   eid-table default
   database-mapping %s locator-set L
%s  service ipv6
   eid-table default
   database-mapping %s locator-set L
`, loc, eid4, extra, eid6)
}

const lispMSText = `router lisp
 service ipv4
  map-server
  map-resolver
 service ipv6
  map-server
  map-resolver
 site A
  authentication-key k
  eid-record 10.1.0.0/16 accept-more-specifics
  eid-record 2001:db8:a::/48
 site B
  authentication-key k
  eid-record 10.2.0.0/16
  eid-record 10.6.0.0/16
  eid-record 2001:db8:b::/48
 site C
  authentication-key another
  eid-record 10.3.0.0/16
`

func lispThree(t *testing.T) (n *lispNet, a, b, ms *lispEngine) {
	n = newLISPNet(t)
	ms = n.router("ms", lispMSText, "192.0.2.100")
	a = n.router("a", lispXTRText("  192.0.2.1 priority 1 weight 100\n", "10.1.0.0/16", "2001:db8:a::/48", ""), "192.0.2.1")
	b = n.router("b", lispXTRText("  192.0.2.2 priority 1 weight 100\n  2001:db8::2 priority 2 weight 100\n", "10.2.0.0/16", "2001:db8:b::/48", ""), "192.0.2.2", "2001:db8::2")
	n.run(3 * time.Second)
	return
}

func TestLISPSitesFindEachOther(t *testing.T) {
	n, a, b, ms := lispThree(t)
	if ms.ms.count != 4 {
		t.Fatalf("%d registrations: %v", ms.ms.count, n.log)
	}
	for _, r := range a.insts[lispKey{0, false}].regs {
		if r.acked.IsZero() || len(r.outstanding) > 0 {
			t.Errorf("registration not acknowledged: %+v", r)
		}
	}
	x := n.ask(a, 0, "10.2.3.4")
	if x == nil || x.EID.Prefix != pfx("10.2.0.0/16") || len(x.Locs) != 2 || x.Locs[0].Addr != ip("192.0.2.2") || x.TTL != 24*time.Hour {
		t.Fatalf("%+v\n%v", x, n.log)
	}
	if got := n.got[a]; !slices.Equal(got, []string{"packet to 10.2.3.4"}) {
		t.Errorf("released %v", got)
	}
	if x := n.ask(a, 0, "2001:db8:b::9"); x == nil || x.EID.Prefix != pfx("2001:db8:b::/48") {
		t.Errorf("IPv6 EID over IPv4: %+v", x)
	}
	// not a LISP address: one answer for as much as possible
	x = n.ask(a, 0, "203.0.113.5")
	if x == nil || len(x.Locs) != 0 || x.Act != lispActNative || x.TTL != 15*time.Minute || x.EID.Prefix != pfx("128.0.0.0/1") {
		t.Errorf("hole: %+v", x)
	}
	// a site that is not there: ask again in a minute
	if x = n.ask(a, 0, "10.3.0.1"); x == nil || x.Act != lispActNative || x.TTL != time.Minute || x.EID.Prefix != pfx("10.3.0.0/16") {
		t.Errorf("unregistered: %+v", x)
	}
	// the site goes away
	b.stop()
	n.deliver()
	if ms.ms.count != 2 {
		t.Errorf("%d registrations after the withdrawal", ms.ms.count)
	}
}

func TestLISPRegistrationExpires(t *testing.T) {
	n, _, b, ms := lispThree(t)
	n.drop = func(from *lispEngine, _ netip.AddrPort, _ []byte) bool { return from == b }
	n.run(10 * time.Minute)
	if ms.ms.count != 2 {
		t.Errorf("%d registrations, want a's", ms.ms.count)
	}
	if r := b.insts[lispKey{0, false}].regs[ip("192.0.2.100")]; r.lastErr == "" || r.wait != time.Minute {
		t.Errorf("b does not see it: %+v", r)
	}
	n.drop = nil
	n.run(time.Minute + time.Second)
	if ms.ms.count != 4 {
		t.Errorf("%d registrations after it came back", ms.ms.count)
	}
}

func TestLISPProxyReply(t *testing.T) {
	n := newLISPNet(t)
	n.router("ms", lispMSText, "192.0.2.100")
	a := n.router("a", lispXTRText("  192.0.2.1 priority 1 weight 100\n", "10.2.0.0/16", "2001:db8:b::/48", ""), "192.0.2.1")
	b := n.router("b", strings.Replace(lispXTRText("  192.0.2.2 priority 1 weight 100\n", "10.1.0.0/16", "2001:db8:a::/48", "   database-mapping 10.1.5.0/24 locator-set L\n"),
		"  etr\n", "  etr map-server 192.0.2.100 proxy-reply\n  etr\n", 1), "192.0.2.2")
	n.run(2 * time.Second)
	b.mu.Lock()
	before := b.stats.RequestsIn
	b.mu.Unlock()
	x := n.ask(a, 0, "10.1.9.9")
	if x == nil || x.EID.Prefix != pfx("10.1.0.0/16") || b.stats.RequestsIn != before {
		t.Errorf("not answered by the map server: %+v", x)
	}
	if x := a.testEntry(0, "10.1.5.1"); x == nil || x.EID.Prefix != pfx("10.1.5.0/24") {
		t.Errorf("the more specific prefix is missing: %+v", x)
	}
}

func TestLISPMappingChange(t *testing.T) {
	n, a, b, _ := lispThree(t)
	n.ask(a, 0, "10.2.3.4")
	b.heard(ip("192.0.2.1"), lispKey{0, false}, ip("10.1.0.7"))
	b.configure(planLISP(lispCfg(lispXTRText("  192.0.2.2 priority 10 weight 100\n  2001:db8::2 priority 1 weight 100\n", "10.2.0.0/16", "2001:db8:b::/48", ""))))
	n.deliver()
	n.run(5 * time.Second)
	if x := a.testEntry(0, "10.2.3.4"); x == nil || len(x.Locs) != 2 || x.Locs[0].Priority != 10 {
		t.Errorf("a still has the old mapping: %+v\n%v", x, n.log)
	}
	if a.stats.SMRIn == 0 || b.stats.SMROut > 2*lispSMRRounds {
		t.Errorf("solicited %d, sent %d", a.stats.SMRIn, b.stats.SMROut)
	}
}

// A prefix goes and comes back. The other side asks in between and is told that nobody has
// it; it must hear of the return at once, not when that answer ends.
func TestLISPPrefixComesBack(t *testing.T) {
	n, a, b, _ := lispThree(t)
	n.ask(a, 0, "10.2.3.4")
	b.heard(ip("192.0.2.1"), lispKey{0, false}, ip("10.1.0.7"))
	const locs = "  192.0.2.2 priority 10 weight 100\n"
	b.configure(planLISP(lispCfg(lispXTRText(locs, "10.22.0.0/16", "2001:db8:b::/48", ""))))
	n.deliver()
	n.run(12 * time.Second)
	if x := a.testEntry(0, "10.2.3.4"); x == nil || len(x.Locs) != 0 {
		t.Fatalf("the prefix is gone, a has %+v", x)
	}
	sent := b.stats.SMROut
	b.configure(planLISP(lispCfg(lispXTRText(locs, "10.2.0.0/16", "2001:db8:b::/48", ""))))
	n.deliver()
	// two prefixes changed (10.22.0.0/16 went): 2 s for the map servers, then one request each,
	// lispSMRGap apart
	n.run(2*time.Second + lispSMRGap + time.Second)
	if x := a.testEntry(0, "10.2.3.4"); x == nil || len(x.Locs) != 1 {
		t.Errorf("a does not know that it is back: %+v\n%v", x, n.log)
	}
	n.run(20 * time.Second)
	if got := b.stats.SMROut - sent; got > 2*lispSMRRounds {
		t.Errorf("%d solicitations", got)
	}
}

func TestLISPProbing(t *testing.T) {
	n := newLISPNet(t)
	n.router("ms", lispMSText, "192.0.2.100")
	a := n.router("a", strings.Replace(lispXTRText("  192.0.2.1 priority 1 weight 100\n", "10.1.0.0/16", "2001:db8:a::/48", ""), "router lisp\n", "router lisp\n loc-reach-algorithm rloc-probing\n", 1), "192.0.2.1")
	n.router("b", lispXTRText("  192.0.2.2 priority 1 weight 100\n", "10.2.0.0/16", "2001:db8:b::/48", ""), "192.0.2.2")
	n.run(3 * time.Second)
	n.ask(a, 0, "10.2.3.4")
	n.run(2 * time.Minute)
	p := a.paths[ip("192.0.2.2")]
	if p == nil || !p.Up || a.stats.ProbesOut < 2 || a.stats.ProbesOut > 5 {
		t.Fatalf("%+v, %d probes", p, a.stats.ProbesOut)
	}
	n.drop = func(_ *lispEngine, to netip.AddrPort, _ []byte) bool { return to.Addr() == ip("192.0.2.2") }
	n.run(2 * time.Minute)
	if p.Up {
		t.Error("the locator is still up")
	}
	n.drop = nil
	n.run(time.Minute)
	if !p.Up {
		t.Error("the locator did not come back")
	}
	// without the authoritative bit an answer counts only when the locator itself sent it
	for from, want := range map[string]uint64{"192.0.2.100": 1, "192.0.2.2": 0} {
		p.nonce, p.fails, a.probes[77] = 77, 1, ip("192.0.2.2")
		bad := a.stats.BadReplies
		a.reply(&lispReply{Probe: true, Nonce: 77, Records: []lispRecord{{EID: lispEID{0, pfx("10.2.0.0/16")}}}}, ip(from))
		if got := a.stats.BadReplies - bad; got != want || (p.fails == 0) != (want == 0) {
			t.Errorf("answer from %s: refused %d, fails %d", from, got, p.fails)
		}
	}
}

func TestLISPNoAnswer(t *testing.T) {
	n, a, _, _ := lispThree(t)
	n.drop = func(_ *lispEngine, to netip.AddrPort, _ []byte) bool { return to.Addr() == ip("192.0.2.100") }
	sent := func() uint64 { return a.stats.RequestsOut }
	n.ask(a, 0, "10.2.3.4")
	n.run(5 * time.Second)
	for range 100 { // more packets do not cause more requests
		a.miss(lispKey{0, false}, ip("10.2.3.4"), []byte("x"))
	}
	if s := sent(); s != 6 {
		t.Errorf("%d requests in 5 seconds", s)
	}
	n.run(10 * time.Second)
	before := sent()
	a.miss(lispKey{0, false}, ip("10.2.3.4"), []byte("x"))
	n.run(15 * time.Second)
	if sent() != before || before != lispTries || a.waiting != 0 {
		t.Errorf("%d and %d requests, %d waiting", before, sent(), a.waiting)
	}
	n.drop = nil
	n.run(20 * time.Second)
	if x := n.ask(a, 0, "10.2.3.4"); len(x.Locs) == 0 {
		t.Errorf("no mapping after the map resolver came back: %+v", x)
	}
	// a scan of many addresses is bounded
	n.drop = func(*lispEngine, netip.AddrPort, []byte) bool { return true }
	before = sent()
	for i := range 5000 {
		a.miss(lispKey{0, false}, netip.AddrFrom4([4]byte{11, 0, byte(i >> 8), byte(i)}), []byte("x"))
	}
	if got := sent() - before; got > lispRequestRate || len(a.asked) > lispMaxPending || a.waiting > lispMaxWaiting {
		t.Errorf("a scan made %d requests, %d pending, %d packets", got, len(a.asked), a.waiting)
	}
}

func TestLISPForgedReplies(t *testing.T) {
	n, a, _, _ := lispThree(t)
	var nonce uint64
	n.drop = func(from *lispEngine, _ netip.AddrPort, b []byte) bool {
		if x, err := parseLISPEncap(b); err == nil && from == a {
			m, _ := parseLISPMapRequest(x.Payload)
			nonce = m.Nonce
			return true
		}
		return false
	}
	n.ask(a, 0, "10.2.3.4")
	rec := func(p string) lispRecord {
		return lispRecord{TTL: 10, Auth: true, EID: lispEID{0, pfx(p)}, Locators: []lispLocator{{Priority: 1, Weight: 1, Reach: true, Addr: ip("198.51.100.66")}}}
	}
	from := netip.MustParseAddrPort("198.51.100.66:4342")
	a.input((&lispReply{Nonce: nonce + 1, Records: []lispRecord{rec("10.2.0.0/16")}}).encode(), from, ip("192.0.2.1"))
	a.input((&lispReply{Nonce: nonce, Records: []lispRecord{rec("10.7.0.0/16")}}).encode(), from, ip("192.0.2.1"))
	if x := a.testEntry(0, "10.2.3.4"); !x.Static {
		t.Fatalf("forged mapping taken: %+v", x)
	}
	// a true answer cannot bring mappings of somebody else along
	a.input((&lispReply{Nonce: nonce, Records: []lispRecord{rec("10.2.0.0/16"), rec("10.7.0.0/16"), rec("10.2.3.0/24")}}).encode(), from, ip("192.0.2.1"))
	if x := a.testEntry(0, "10.7.0.1"); !x.Static {
		t.Errorf("a mapping nobody asked about: %+v", x)
	}
	if x := a.testEntry(0, "10.2.3.4"); x.EID.Prefix != pfx("10.2.3.0/24") {
		t.Errorf("%+v", x)
	}
	if a.stats.UnknownNonce != 1 || a.stats.BadReplies != 1 {
		t.Errorf("%+v", a.stats)
	}
}

func TestLISPRegistrationsRefused(t *testing.T) {
	n := newLISPNet(t)
	ms := n.router("ms", lispMSText+"  eid-record 10.4.0.0/16\n site S\n  authentication-key strict\n  nonce-check strict\n  eid-record 10.5.0.0/16\n", "192.0.2.100")
	send := func(key string, nonce uint64, id byte, prefixes ...string) {
		m := &lispRegister{Type: lispMapRegister, Nonce: nonce, Alg: lispAlgSHA256, HasID: true, XTRID: [16]byte{id}}
		for _, p := range prefixes {
			m.Records = append(m.Records, lispRecord{TTL: 10, EID: lispEID{0, pfx(p)}, Locators: []lispLocator{{Priority: 1, Weight: 1, Local: true, Reach: true, Addr: ip("192.0.2.9")}}})
		}
		ms.input(m.encode(key, false), netip.MustParseAddrPort("192.0.2.9:4342"), ip("192.0.2.100"))
	}
	count := func(want int, what string) {
		t.Helper()
		if ms.ms.count != want {
			t.Errorf("%s: %d registrations, want %d", what, ms.ms.count, want)
		}
	}
	send("wrong", 1, 1, "10.1.0.0/16")
	count(0, "wrong key")
	send("k", 2, 1, "10.9.0.0/16")
	count(0, "unknown prefix")
	send("k", 3, 1, "10.2.1.0/24")
	count(0, "more specific without accept-more-specifics")
	send("k", 4, 1, "10.1.1.0/24", "10.3.0.0/16")
	count(1, "a prefix of a site with another key")
	send("k", 40, 1, "10.1.1.0/24", "10.3.0.0/16")
	send("k", 4, 1, "10.1.1.0/24", "10.3.0.0/16")
	send("k", 4, 1, "10.1.2.0/24")
	count(1, "the same nonce again")
	send("k", 3000, 1, "10.2.0.0/16")
	send("k", 5, 2, "10.2.0.0/16")
	count(3, "a second router")
	send("strict", 100, 1, "10.5.0.0/16")
	n.now = n.now.Add(4 * time.Minute)
	ms.tick()
	count(0, "after three minutes")
	send("strict", 99, 1, "10.5.0.0/16")
	count(0, "an older nonce with nonce-check strict")
	send("strict", 101, 1, "10.5.0.0/16")
	count(1, "a newer nonce")
	if ms.stats.Replays != 3 {
		t.Errorf("%+v", ms.stats)
	}
}

func TestLISPCacheLimit(t *testing.T) {
	n, a, _, _ := lispThree(t)
	in := a.insts[lispKey{0, false}]
	in.plan.S.CacheLimit = 10
	add := func(i int) bool {
		return a.install(in, lispRecord{TTL: 10, Act: lispActNative, EID: lispHost(0, netip.AddrFrom4([4]byte{12, 0, 0, byte(i)}))}, n.now)
	}
	for i := range 20 {
		if ok := add(i); ok != (i < 10) {
			t.Errorf("entry %d: %v", i, ok)
		}
	}
	n.now = n.now.Add(2 * time.Minute)
	a.used([]lispEID{lispHost(0, ip("12.0.0.3"))})
	for i := 20; i < 29; i++ {
		if !add(i) {
			t.Errorf("entry %d refused although others are unused", i)
		}
	}
	if a.testEntry(0, "12.0.0.3").Static || a.counts[lispKey{0, false}] != 10 {
		t.Errorf("the entry in use is gone, or %d entries", a.counts[lispKey{0, false}])
	}
	n.run(11 * time.Minute)
	if len(a.cache.m) != 2 { // the implied entries of both families
		t.Errorf("left: %v", a.cache.keys())
	}
}

func TestLISPRefreshBeforeExpiry(t *testing.T) {
	n, a, b, _ := lispThree(t)
	b.insts[lispKey{0, false}].plan.S.TTL = 5
	n.ask(a, 0, "10.2.3.4")
	for range 20 {
		n.run(30 * time.Second)
		a.used([]lispEID{{0, pfx("10.2.0.0/16")}})
		if x := a.testEntry(0, "10.2.3.4"); x.Static {
			t.Fatal("the entry ended although it was used")
		}
	}
	n.run(6 * time.Minute)
	if x := a.testEntry(0, "10.2.3.4"); !x.Static {
		t.Errorf("unused, and still there: %+v", x)
	}
}

func TestLISPForwardLoopEnds(t *testing.T) {
	// two map servers that each believe the other has the prefix
	text := func(other string) string {
		return lispMSText + " service ipv4\n  etr map-server " + other + " key k\n"
	}
	n := newLISPNet(t)
	x := n.router("x", text("192.0.2.2"), "192.0.2.1")
	y := n.router("y", text("192.0.2.1"), "192.0.2.2")
	for e, other := range map[*lispEngine]string{x: "192.0.2.2", y: "192.0.2.1"} {
		m := &lispRegister{Type: lispMapRegister, Nonce: 1, Alg: lispAlgSHA1, Records: []lispRecord{{TTL: 10, EID: lispEID{0, pfx("10.2.0.0/16")},
			Locators: []lispLocator{{Priority: 1, Local: true, Reach: true, Addr: ip(other)}}}}}
		e.input(m.encode("k", true), netip.AddrPortFrom(ip(other), 4342), ip("192.0.2.1"))
	}
	req := &lispMapReq{Nonce: 5, ITRs: []netip.Addr{ip("192.0.2.9")}, EIDs: []lispEID{lispHost(0, ip("10.2.0.9"))}}
	x.input((&lispEncap{Src: netip.MustParseAddrPort("192.0.2.9:4342"), Dst: netip.MustParseAddrPort("10.2.0.9:4342"), Payload: req.encode()}).encode(),
		netip.MustParseAddrPort("192.0.2.9:4342"), ip("192.0.2.1"))
	n.deliver()
	if x.stats.Forwarded+y.stats.Forwarded > 5 {
		t.Errorf("forwarded %d times", x.stats.Forwarded+y.stats.Forwarded)
	}
}

func TestLISPLig(t *testing.T) {
	n, a, _, _ := lispThree(t)
	done := make(chan lispLig)
	go func() { done <- a.lig(context.Background(), lispKey{0, false}, ip("10.2.0.1"), netip.Addr{}) }()
	for {
		a.mu.Lock()
		k := len(a.pend)
		a.mu.Unlock()
		if k > 0 {
			break
		}
		time.Sleep(time.Millisecond)
	}
	time.Sleep(10 * time.Millisecond)
	n.deliver()
	if r := <-done; r.Err != nil || r.Record.EID.Prefix != pfx("10.2.0.0/16") || r.From != ip("192.0.2.2") {
		t.Errorf("%+v", r)
	}
	if x := a.testEntry(0, "10.2.0.1"); !x.Static {
		t.Error("lig changed the map cache")
	}
}

func TestLISPInstancesApart(t *testing.T) {
	n := newLISPNet(t)
	ms := n.router("ms", "router lisp\n service ipv4\n  map-server\n  map-resolver\n site A\n  authentication-key k\n  eid-record instance-id 7 10.2.0.0/16\n", "192.0.2.100")
	text := func(loc, eid string) string {
		return "vrf definition red\nrouter lisp\n service ipv4\n  itr\n  itr map-resolver 192.0.2.100\n  etr\n  etr map-server 192.0.2.100 key k hash-function hkdf\n instance-id 0\n  service ipv4\n   eid-table default\n" +
			" instance-id 7\n  service ipv4\n   eid-table vrf red\n   database-mapping " + eid + " " + loc + " priority 1 weight 1\n"
	}
	a := n.router("a", text("192.0.2.1", "10.1.0.0/16"), "192.0.2.1")
	n.router("b", text("192.0.2.2", "10.2.0.0/16"), "192.0.2.2")
	n.run(3 * time.Second)
	if ms.ms.count != 1 {
		t.Fatalf("%d registrations", ms.ms.count)
	}
	if x := n.ask(a, 7, "10.2.0.1"); len(x.Locs) != 1 {
		t.Errorf("instance 7: %+v", x)
	}
	if x := n.ask(a, 0, "10.2.0.1"); len(x.Locs) != 0 || x.Act != lispActNative {
		t.Errorf("instance 0 sees the prefix of instance 7: %+v", x)
	}
}

// Registrations of both families go to one map server, whose answers must each find the
// registration they confirm, for hours.
func TestLISPRegistersForHours(t *testing.T) {
	n, a, b, ms := lispThree(t)
	for range 60 {
		n.run(2 * time.Minute)
		for _, e := range []*lispEngine{a, b} {
			for k, in := range e.insts {
				for _, r := range in.regs {
					if n.now.Sub(r.acked) > 62*time.Second || r.lastErr != "" {
						t.Fatalf("%s %v: acknowledged %v ago, %q", n.names[e], k, n.now.Sub(r.acked), r.lastErr)
					}
				}
			}
		}
		if ms.ms.count != 4 {
			t.Fatalf("%d registrations", ms.ms.count)
		}
	}
	if ms.stats.Replays+ms.stats.AuthFailures+a.stats.UnknownNonce > 0 {
		t.Errorf("%+v", ms.stats)
	}
}

// Two routers of one site that count from the same number are no replay of each other.
func TestLISPSameNonces(t *testing.T) {
	n := newLISPNet(t)
	ms := n.router("ms", lispMSText, "192.0.2.100")
	for i := range 2 {
		at := fmt.Sprintf("192.0.2.%d", i+1)
		e := n.router(at, lispXTRText("  "+at+" priority 1 weight 100\n", "10.1.0.0/16", "2001:db8:a::/48", ""), at)
		e.nonce = 1000
	}
	n.run(5 * time.Second)
	if ms.ms.count != 4 || ms.stats.Replays != 0 {
		t.Errorf("%d registrations, %d replays", ms.ms.count, ms.stats.Replays)
	}
}

// lispers.net numbers its registrations from the same constant every minute. They are taken
// while nothing says that the router can do better.
func TestLISPConstantNonce(t *testing.T) {
	n := newLISPNet(t)
	ms := n.router("ms", lispMSText, "192.0.2.100")
	send := func(nonce uint64, prefix, rloc string, ttl uint32) {
		m := &lispRegister{Type: lispMapRegister, Nonce: nonce, Alg: lispAlgSHA256, HasID: true, XTRID: [16]byte{1}, Records: []lispRecord{{TTL: ttl, EID: lispEID{0, pfx(prefix)}}}}
		if ttl > 0 {
			m.Records[0].Locators = []lispLocator{{Priority: 1, Weight: 1, Local: true, Reach: true, Addr: ip(rloc)}}
		}
		ms.input(m.encode("k", true), netip.MustParseAddrPort("192.0.2.9:4342"), ip("192.0.2.100"))
	}
	at := func() string {
		m, _ := ms.ms.regs.get(lispEID{0, pfx("10.2.0.0/16")})
		for _, r := range m {
			return r.Record.Locators[0].Addr.String()
		}
		return "none"
	}
	for range 30 { // two messages, each with its own number
		send(1, "10.1.1.0/24", "192.0.2.9", 3)
		send(2, "10.2.0.0/16", "192.0.2.9", 3)
		n.now = n.now.Add(time.Minute)
		ms.tick()
	}
	if ms.ms.count != 2 || ms.stats.Replays != 0 {
		t.Fatalf("%d registrations, %d replays", ms.ms.count, ms.stats.Replays)
	}
	send(2, "10.2.0.0/16", "192.0.2.10", 3)
	if at() != "192.0.2.10" {
		t.Errorf("a new locator with the old number: %s", at())
	}
	// once it counts, an old message is a replay again
	send(3, "10.2.0.0/16", "192.0.2.11", 3)
	send(2, "10.2.0.0/16", "192.0.2.10", 3)
	send(3, "10.2.0.0/16", "192.0.2.10", 3)
	if at() != "192.0.2.11" || ms.stats.Replays != 2 {
		t.Errorf("after a replay: %s, %d replays", at(), ms.stats.Replays)
	}
	n.now = n.now.Add(lispNonceKeep + time.Minute)
	ms.tick()
	if len(ms.ms.senders)+len(ms.ms.seen) > 0 {
		t.Errorf("%d senders and %d nonces are kept", len(ms.ms.senders), len(ms.ms.seen))
	}
}
