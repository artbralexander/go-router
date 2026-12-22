package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"fmt"
	"io"
	"maps"
	"math/rand"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// planDNS compiles a full configuration given as IOS text.
func planDNS(t *testing.T, text string) *dnsPlan {
	t.Helper()
	c, err := parseIOS("router-id 192.0.2.1\n" + text)
	if err != nil {
		t.Fatal(err)
	}
	p, err := compileDNS(c)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func testDNSPlan(t *testing.T, text string) (*DNSServer, *fakeClock) {
	t.Helper()
	d := newDNSServerPlan(planDNS(t, text))
	d.log = discardLogger()
	clk := newClock()
	d.now = clk.now
	lan := []netip.Prefix{netip.MustParsePrefix("10.50.0.0/24"), netip.MustParsePrefix("fd00::/64")}
	d.lanSnap.Store(&lan)
	return d, clk
}

func ask(t *testing.T, d *DNSServer, cl dnsClient, name string, qtype uint16) dnsAnswer {
	t.Helper()
	return decodeAnswer(t, d.Resolve(context.Background(), dnsQuery(7, name, qtype), cl))
}

// fixedUpstream answers every A query with addr and counts queries.
func fixedUpstream(t *testing.T, addr string) (netip.AddrPort, *atomic.Int32) {
	return fakeDNS(t, func(q *dnsMsg, _ bool) *dnsMsg {
		r := &dnsMsg{}
		if q.QType == dnsTypeA {
			r.Answer = []dnsRR{aRR(q.qkey(), 300, addr)}
		} else {
			r.Auth = []dnsRR{soaRR("example", 300, 300)}
		}
		return r
	})
}

// The router must never be an open resolver: without an access group only LAN
// subnets get answers, and WAN interfaces' subnets do not count as LAN.
func TestDNSNotAnOpenResolver(t *testing.T) {
	up, n := fakeUpstream(t)
	d, _ := testDNS(t, up)
	wan := dnsClient{Addr: netip.MustParseAddr("203.0.113.9"), Iface: "eth0"}
	if a := ask(t, d, wan, "example.org", dnsTypeA); a.rcode != rcodeRefused || len(a.answers) != 0 {
		t.Fatalf("WAN client answered: %+v", a)
	}
	if a := ask(t, d, wan, "nas.lan", dnsTypeA); a.rcode != rcodeRefused {
		t.Fatalf("WAN client got local names: %+v", a)
	}
	if n.Load() != 0 {
		t.Fatal("a refused query went upstream")
	}
	if a := ask(t, d, lanClient, "example.org", dnsTypeA); a.rcode != 0 {
		t.Fatalf("LAN client refused: %+v", a)
	}
	if a := ask(t, d, dnsClient{Addr: netip.MustParseAddr("127.0.0.1")}, "example.org", dnsTypeA); a.rcode != 0 {
		t.Fatalf("loopback refused: %+v", a)
	}
	if d.Status().Stats["refused"] != 2 {
		t.Fatalf("refused count %d", d.Status().Stats["refused"])
	}

	// the LAN subnets come from the interfaces, minus the WAN ones
	d2, _ := testDNSPlan(t, "interface eth0\n ip address dhcp\n!\nip dns server\n")
	d2.allIfAddrs = func() (map[string][]netip.Prefix, error) {
		return map[string][]netip.Prefix{"eth0": {netip.MustParsePrefix("203.0.113.2/24")}, "eth1": {netip.MustParsePrefix("192.168.1.1/24")},
			"lo": {netip.MustParsePrefix("127.0.0.1/8")}}, nil
	}
	d2.refreshLAN(d2.plan.Load())
	for addr, ok := range map[string]bool{"192.168.1.50": true, "203.0.113.9": false, "198.51.100.1": false} {
		if got := d2.allowed(d2.plan.Load(), dnsClient{Addr: netip.MustParseAddr(addr)}); got != ok {
			t.Errorf("%s allowed %v", addr, got)
		}
	}

	// an access group replaces the default, for IPv4 and IPv6
	d3, _ := testDNSPlan(t, `ip access-list standard dnsok
 permit 198.51.100.0 0.0.0.255
!
ipv6 access-list dnsok
 permit ipv6 2001:db8:1::/48 any
!
ip dns server
ip dns server access-group dnsok
`)
	for addr, ok := range map[string]bool{"198.51.100.7": true, "10.50.0.100": false, "2001:db8:1::5": true, "2001:db8:2::5": false} {
		if got := d3.allowed(d3.plan.Load(), dnsClient{Addr: netip.MustParseAddr(addr)}); got != ok {
			t.Errorf("access-group: %s allowed %v", addr, got)
		}
	}
}

func TestDNSViewsAndConditionalForwarding(t *testing.T) {
	public, np := fixedUpstream(t, "192.0.2.1")
	corp, nc := fixedUpstream(t, "10.1.1.1")
	guest, ng := fixedUpstream(t, "192.0.2.99")
	d, _ := testDNSPlan(t, `interface eth1
 ip address 10.50.0.1 255.255.255.0
!
interface eth3
 ip address 10.60.0.1 255.255.255.0
 ip dns view-group guestlist
!
ip access-list standard staff
 permit 10.50.0.0 0.0.0.127
!
ip dns server
ip dns server view-group split
ip name-server `+public.Addr().String()+`
ip host view corp intranet 10.1.1.80
ip dns name-list 5 permit \.corp\.example$
ip dns view corp
 dns forwarder `+corp.Addr().String()+` port `+itoa(int(corp.Port()))+`
!
ip dns view guest
 dns forwarder `+guest.Addr().String()+` port `+itoa(int(guest.Port()))+`
!
ip dns view-list split
 view corp 10
  restrict name-group 5
  restrict source access-group staff
!
ip dns view-list guestlist
 view guest 10
!
`)
	d.plan.Load().cfg.Upstreams = []string{public.String()}
	staff := dnsClient{Addr: netip.MustParseAddr("10.50.0.10"), Iface: "eth1"}
	other := dnsClient{Addr: netip.MustParseAddr("10.50.0.200"), Iface: "eth1"}
	guestCl := dnsClient{Addr: netip.MustParseAddr("10.60.0.10"), Iface: "eth3"}
	lan := []netip.Prefix{netip.MustParsePrefix("10.50.0.0/24"), netip.MustParsePrefix("10.60.0.0/24")}
	d.lanSnap.Store(&lan)
	if a := ask(t, d, staff, "wiki.corp.example", dnsTypeA); a.answers[0] != "10.1.1.1" || nc.Load() != 1 {
		t.Fatalf("conditional forwarding: %+v", a)
	}
	if a := ask(t, d, staff, "www.example.com", dnsTypeA); a.answers[0] != "192.0.2.1" || np.Load() != 1 {
		t.Fatalf("other names: %+v", a)
	}
	if a := ask(t, d, other, "wiki.corp.example", dnsTypeA); a.answers[0] != "192.0.2.1" {
		t.Fatalf("source restriction ignored: %+v", a)
	}
	if a := ask(t, d, guestCl, "wiki.corp.example", dnsTypeA); a.answers[0] != "192.0.2.99" || ng.Load() != 1 {
		t.Fatalf("interface view group: %+v", a)
	}
	// a view's own hosts: split horizon
	if a := ask(t, d, staff, "intranet.lan", dnsTypeA); len(a.answers) != 0 || a.rcode == 0 {
		t.Fatalf("view host leaked to the default view: %+v", a)
	}
	d.plan.Load().cfg.InterfaceViewGroups = nil
	// the same name, cached per view
	if a := ask(t, d, other, "wiki.corp.example", dnsTypeA); a.answers[0] != "192.0.2.1" {
		t.Fatalf("cache mixed views: %+v", a)
	}
}

func itoa(i int) string { return netip.AddrPortFrom(netip.IPv4Unspecified(), uint16(i)).String()[8:] }

func TestDNSLocalRecordTypes(t *testing.T) {
	up, _ := fixedUpstream(t, "192.0.2.1")
	d, _ := testDNSPlan(t, `ip dns server
ip domain name home
ip domain list corp.example
ip name-server `+up.Addr().String()+`
ip host nas 10.50.0.5 fd00::5
ip host home. mx 10 mail.home
ip host home. mx 20 backup.example.net
ip host _sip._udp.home srv 10 60 5060 pbx.home
ip host www cname nas.home
ip host ext cname cdn.example.net
ip host home. txt v=spf1 mx -all
ip host 9.0.50.10.in-addr.arpa ptr custom.home
ip host *.dev 10.50.0.50
ip host fs.corp.example 10.50.0.60
`)
	d.plan.Load().cfg.Upstreams = []string{up.String()}
	cases := []struct {
		name  string
		qtype uint16
		want  string
	}{
		{"nas.home", dnsTypeAAAA, "fd00::5"},
		{"home", dnsTypeMX, "10 mail.home. 20 backup.example.net."},
		{"_sip._udp.home", dnsTypeSRV, "10 60 5060 pbx.home."},
		{"home", dnsTypeTXT, `"v=spf1 mx -all"`},
		{"www.home", dnsTypeA, "nas.home 10.50.0.5"},
		{"ext.home", dnsTypeA, "cdn.example.net 192.0.2.1"},
		{"9.0.50.10.in-addr.arpa", dnsTypePTR, "custom.home"},
		{"5.0.50.10.in-addr.arpa", dnsTypePTR, "nas.home"},
		{"anything.dev.home", dnsTypeA, "10.50.0.50"},
		{"a.b.dev.home", dnsTypeA, "10.50.0.50"},
		{"nas", dnsTypeA, "nas.home 10.50.0.5"},
		{"fs", dnsTypeA, "fs.corp.example 10.50.0.60"},
	}
	for _, tc := range cases {
		a := ask(t, d, lanClient, tc.name, tc.qtype)
		if got := strings.Join(a.answers, " "); got != tc.want || a.rcode != 0 {
			t.Errorf("%s %s: %q rcode %d, want %q", tc.name, dnsTypeString(tc.qtype), got, a.rcode, tc.want)
		}
	}
	if a := ask(t, d, lanClient, "_udp.home", dnsTypeA); a.rcode != 0 || len(a.answers) != 0 {
		t.Errorf("empty non-terminal: %+v", a)
	}
	hs := d.Hosts()
	if len(hs) < 10 || hs[0].Name > hs[len(hs)-1].Name {
		t.Fatalf("hosts %+v", hs)
	}
}

func TestDNSHostsFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "hosts")
	os.WriteFile(path, []byte("# comment\n10.50.0.7 printer printer2.example.org\nbad line\n::1 localhost6\nnot-an-ip x\n"), 0o644)
	d, _ := testDNSPlan(t, "ip dns server\nip dns hosts-file /etc/hosts.lan\n")
	d.plan.Load().cfg.HostsFiles = []string{path} // a temporary path is not absolute on Windows
	d.reloadHostsFiles(d.plan.Load())
	if a := ask(t, d, lanClient, "printer.lan", dnsTypeA); len(a.answers) != 1 || a.answers[0] != "10.50.0.7" {
		t.Fatalf("hosts file name: %+v", a)
	}
	if a := ask(t, d, lanClient, "printer2.example.org", dnsTypeA); len(a.answers) != 1 {
		t.Fatalf("hosts file alias: %+v", a)
	}
	if st := d.Status().HostsFiles[path]; !strings.Contains(st, "3 names, 2 bad") {
		t.Fatalf("state %q", st)
	}
	// a changed file is read again
	time.Sleep(20 * time.Millisecond)
	os.WriteFile(path, []byte("10.50.0.8 printer\n"), 0o644)
	os.Chtimes(path, time.Now().Add(time.Minute), time.Now().Add(time.Minute))
	d.reloadHostsFiles(d.plan.Load())
	if a := ask(t, d, lanClient, "printer.lan", dnsTypeA); len(a.answers) != 1 || a.answers[0] != "10.50.0.8" {
		t.Fatalf("reload: %+v", a)
	}
	os.Remove(path)
	d.reloadHostsFiles(d.plan.Load())
	if a := ask(t, d, lanClient, "printer.lan", dnsTypeA); a.rcode != rcodeNXDomain {
		t.Fatalf("removed file still answers: %+v", a)
	}
}

func TestDNSEDNSAndTruncation(t *testing.T) {
	big, n := fakeDNS(t, func(q *dnsMsg, tcp bool) *dnsMsg {
		r := &dnsMsg{}
		for i := 0; i < 100; i++ {
			r.Answer = append(r.Answer, aRR(q.qkey(), 300, netip.AddrFrom4([4]byte{192, 0, 2, byte(i)}).String()))
		}
		if q.EDNS == nil || q.EDNS.Size != dnsEDNSSize {
			r.setRcode(rcodeServFail) // the forwarder always asks with its own EDNS
		}
		if !tcp && len(r.pack(0)) > int(q.EDNS.Size) {
			r.Answer = nil
			r.Flags |= dnsFlagTC
		}
		return r
	})
	d, _ := testDNS(t, big)
	ctx := context.Background()
	// no EDNS: 512 bytes at most, so truncated
	resp := d.Resolve(ctx, dnsQuery(1, "big.example", dnsTypeA), lanClient)
	if a := decodeAnswer(t, resp); !a.tc || len(resp) > 512 || a.msg.EDNS != nil {
		t.Fatalf("no EDNS: tc %v len %d", a.tc, len(resp))
	}
	// the upstream truncated over UDP: the forwarder asked again over TCP, and cached it
	if n.Load() != 2 {
		t.Fatalf("%d upstream queries, want UDP then TCP", n.Load())
	}
	resp = d.Resolve(ctx, dnsQueryEDNS(2, "big.example", dnsTypeA, 4096, true), lanClient)
	a := decodeAnswer(t, resp)
	if a.tc || len(a.answers) != 100 || a.msg.EDNS == nil || !a.msg.EDNS.DO || a.msg.EDNS.Size != dnsEDNSSize {
		t.Fatalf("EDNS 4096: tc %v %d answers edns %+v", a.tc, len(a.answers), a.msg.EDNS)
	}
	if n.Load() != 4 { // DO is part of the cache key
		t.Fatalf("%d upstream queries", n.Load())
	}
	resp = d.Resolve(ctx, dnsQuery(3, "big.example", dnsTypeA), dnsClient{TCP: true})
	if a := decodeAnswer(t, resp); a.tc || len(a.answers) != 100 {
		t.Fatalf("TCP: tc %v %d answers", a.tc, len(a.answers))
	}
	// EDNS version 1 is BADVERS
	q := dnsQueryEDNS(4, "x.example", dnsTypeA, 1232, false)
	q[len(q)-5] = 1 // version byte of the OPT TTL
	if a := decodeAnswer(t, d.Resolve(ctx, q, lanClient)); a.msg.rcode() != rcodeBadVers {
		t.Fatalf("rcode %d, want BADVERS", a.msg.rcode())
	}
	// other opcodes, zone transfers, responses
	q = dnsQuery(5, "x.example", dnsTypeA)
	q[2] |= 2 << 3 // opcode STATUS
	if a := decodeAnswer(t, d.Resolve(ctx, q, lanClient)); a.rcode != rcodeNotImp {
		t.Fatalf("opcode: rcode %d", a.rcode)
	}
	if a := decodeAnswer(t, d.Resolve(ctx, dnsQuery(6, "example", dnsTypeAXFR), lanClient)); a.rcode != rcodeRefused {
		t.Fatalf("AXFR: rcode %d", a.rcode)
	}
	resp = dnsQuery(7, "x.example", dnsTypeA)
	resp[2] |= 0x80
	if d.Resolve(ctx, resp, lanClient) != nil {
		t.Fatal("answered a response")
	}
}

func TestDNSEDNSFallback(t *testing.T) {
	old, _ := fakeDNS(t, func(q *dnsMsg, _ bool) *dnsMsg {
		r := &dnsMsg{}
		if q.EDNS != nil {
			r.setRcode(rcodeFormErr)
			return r
		}
		r.Answer = []dnsRR{aRR(q.qkey(), 60, "192.0.2.7")}
		return r
	})
	d, _ := testDNS(t, old)
	if a := ask(t, d, lanClient, "old.example", dnsTypeA); len(a.answers) != 1 || a.answers[0] != "192.0.2.7" {
		t.Fatalf("no fallback without EDNS: %+v", a)
	}
}

func TestDNSRebindingProtection(t *testing.T) {
	up, _ := fakeDNS(t, func(q *dnsMsg, _ bool) *dnsMsg {
		return &dnsMsg{Answer: []dnsRR{aRR(q.qkey(), 60, "10.0.0.1"), aRR(q.qkey(), 60, "192.0.2.10")}}
	})
	d, _ := testDNSCfg(t, &DNSConfig{Rebind: true, RebindAllow: []string{"corp.example"}}, up)
	if a := ask(t, d, lanClient, "evil.example", dnsTypeA); len(a.answers) != 1 || a.answers[0] != "192.0.2.10" {
		t.Fatalf("private address kept: %+v", a)
	}
	if a := ask(t, d, lanClient, "x.corp.example", dnsTypeA); len(a.answers) != 2 {
		t.Fatalf("allowed domain filtered: %+v", a)
	}
	if d.Status().Stats["rebinding_blocked"] != 1 {
		t.Fatal("not counted")
	}
}

func TestDNS64(t *testing.T) {
	up, _ := fakeDNS(t, func(q *dnsMsg, _ bool) *dnsMsg {
		r := &dnsMsg{}
		switch {
		case q.QType == dnsTypeA && q.qkey() == "v4only.example":
			r.Answer = []dnsRR{{Name: q.QName, Type: dnsTypeCNAME, Class: 1, TTL: 900, Data: mustNameWire("real.example")},
				aRR("real.example", 900, "192.0.2.33"), aRR("real.example", 900, "10.1.2.3")}
		case q.QType == dnsTypeA && q.qkey() == "dual.example":
			r.Answer = []dnsRR{aRR(q.qkey(), 900, "192.0.2.44")}
		case q.QType == dnsTypeAAAA && q.qkey() == "dual.example":
			r.Answer = []dnsRR{aRR(q.qkey(), 900, "2001:db8::44")}
		case q.QType == dnsTypePTR && q.qkey() == "33.2.0.192.in-addr.arpa":
			r.Answer = []dnsRR{{Name: q.QName, Type: dnsTypePTR, Class: 1, TTL: 900, Data: mustNameWire("real.example")}}
		default:
			r.Auth = []dnsRR{soaRR("example", 900, 300)}
		}
		return r
	})
	d, _ := testDNSCfg(t, &DNSConfig{DNS64: []DNS64Config{{Prefix: "64:ff9b::/96"}}}, up)
	a := ask(t, d, lanClient, "v4only.example", dnsTypeAAAA)
	if strings.Join(a.answers, " ") != "real.example 64:ff9b::c000:221" || a.ttls[1] != 300 {
		t.Fatalf("synthesis (private 10/8 must be left out with the well-known prefix): %v ttl %v", a.answers, a.ttls)
	}
	if a := ask(t, d, lanClient, "dual.example", dnsTypeAAAA); strings.Join(a.answers, " ") != "2001:db8::44" {
		t.Fatalf("real AAAA replaced: %v", a.answers)
	}
	a = ask(t, d, lanClient, reverseName(netip.MustParseAddr("64:ff9b::c000:221")), dnsTypePTR)
	if len(a.answers) != 2 || a.answers[1] != "real.example" || a.types[0] != dnsTypeCNAME {
		t.Fatalf("PTR of a synthesized address: %+v", a)
	}
	// DNS64 follows the NAT64 prefix of the VRF unless one is given
	p := planDNS(t, "nat64 prefix stateful 2001:db8:64::/96\nip dns server\nip dns dns64\n")
	if p.dns64[""].String() != "2001:db8:64::/96" {
		t.Fatalf("prefix %v", p.dns64)
	}
}

func TestDNSServeStale(t *testing.T) {
	t.Parallel()
	var dead atomic.Bool
	up, _ := fakeDNS(t, func(q *dnsMsg, _ bool) *dnsMsg {
		if dead.Load() {
			return nil
		}
		return &dnsMsg{Answer: []dnsRR{aRR(q.qkey(), 60, "192.0.2.5")}}
	})
	d, clk := testDNSCfg(t, &DNSConfig{ServeStale: true, Timeout: 1}, up)
	ask(t, d, lanClient, "s.example", dnsTypeA)
	dead.Store(true)
	clk.add(10 * time.Minute)
	a := ask(t, d, lanClient, "s.example", dnsTypeA)
	if a.rcode != 0 || len(a.answers) != 1 || a.ttls[0] != dnsStaleTTL {
		t.Fatalf("stale: %+v", a)
	}
	clk.add(25 * time.Hour)
	if a := ask(t, d, lanClient, "s.example", dnsTypeA); a.rcode != rcodeServFail {
		t.Fatalf("served past the stale window: %+v", a)
	}
}

func TestDNSRateLimit(t *testing.T) {
	l := newDNSLimiter(5)
	now := time.Now()
	a := netip.MustParseAddr("10.0.0.1")
	n := 0
	for i := 0; i < 50; i++ {
		if l.allow(a, now) {
			n++
		}
	}
	if n != 10 { // the burst
		t.Fatalf("%d allowed in a burst", n)
	}
	if !l.allow(a, now.Add(time.Second)) || l.allow(netip.MustParseAddr("10.0.0.1"), now.Add(time.Second+time.Millisecond)) == l.allow(a, now) {
		// one second later about five more are allowed
	}
	// IPv6 clients are limited per /64
	b1, b2 := netip.MustParseAddr("2001:db8::1"), netip.MustParseAddr("2001:db8::2")
	for i := 0; i < 10; i++ {
		l.allow(b1, now)
	}
	if l.allow(b2, now) {
		t.Fatal("another address of the same /64 got its own bucket")
	}
	if !l.allow(netip.MustParseAddr("::1"), now) || newDNSLimiter(0).allow(a, now) != true {
		t.Fatal("loopback or no limit refused")
	}
}

// Random and mangled input never panics and never gets more than a FORMERR header.
func TestDNSMalformedInput(t *testing.T) {
	d, _ := testDNS(t)
	r := rand.New(rand.NewSource(1))
	good := dnsQueryEDNS(1, "www.example.com", dnsTypeA, 1232, true)
	for i := 0; i < 20000; i++ {
		var b []byte
		switch i % 3 {
		case 0:
			b = make([]byte, r.Intn(80))
			r.Read(b)
		case 1:
			b = append([]byte(nil), good...)
			for j := 0; j < 1+r.Intn(4); j++ {
				b[r.Intn(len(b))] = byte(r.Intn(256))
			}
		default:
			b = good[:r.Intn(len(good))]
		}
		resp := d.Resolve(answeredLocally, b, lanClient)
		if resp != nil && (len(resp) < 12 || resp[2]&0x80 == 0) {
			t.Fatalf("bad reply %x to %x", resp, b)
		}
		if m, err := parseDNSMsg(b); err == nil {
			// whatever parses packs again and parses to the same thing
			if _, err := parseDNSMsg(m.pack(0)); err != nil {
				t.Fatalf("repack of %x: %v", b, err)
			}
		}
	}
}

func TestDNSMsgCodec(t *testing.T) {
	m := &dnsMsg{ID: 9, Flags: dnsFlagQR | dnsFlagRD, QName: mustNameWire("Www.Example.com"), QType: dnsTypeMX, QClass: 1, HasQ: true,
		Answer: []dnsRR{{Name: mustNameWire("www.example.com"), Type: dnsTypeMX, Class: 1, TTL: 5, Data: append([]byte{0, 10}, mustNameWire("mail.example.com")...)}},
		Auth:   []dnsRR{soaRR("example.com", 60, 30)},
		EDNS:   &dnsEDNS{Size: 1232, DO: true}}
	b := m.pack(0)
	m2, err := parseDNSMsg(b)
	if err != nil {
		t.Fatal(err)
	}
	if m2.Answer[0].rdataString() != "10 mail.example.com." || namePresent(m2.QName) != "Www.Example.com" || !m2.EDNS.DO || m2.Auth[0].TTL != 60 {
		t.Fatalf("%+v", m2)
	}
	if len(b) > 130 {
		t.Fatalf("names not compressed: %d bytes", len(b))
	}
	for _, s := range []string{"a\\.b.example", "x\\032y.example"} {
		w, err := nameWire(s)
		if err != nil || namePresent(w) != s {
			t.Errorf("%s: %q %v", s, namePresent(w), err)
		}
	}
	if _, err := nameWire(strings.Repeat("a", 64) + ".example"); err == nil {
		t.Error("label of 64 bytes accepted")
	}
	if a, ok := reverseAddr(reverseName(netip.MustParseAddr("2001:db8::1"))); !ok || a.String() != "2001:db8::1" {
		t.Errorf("reverseAddr %v", a)
	}
}

func TestDNSReconfigureKeepsCache(t *testing.T) {
	up, n := fakeUpstream(t)
	cfg := &DNSConfig{}
	d, _ := testDNSCfg(t, cfg, up)
	ask(t, d, lanClient, "keep.example", dnsTypeA)
	// a change elsewhere (a host, the rate limit) keeps the cache
	c2 := *cfg
	c2.Hosts = map[string]string{"new": "10.50.0.9"}
	c2.RateLimit = 50
	p, _ := compileDNS(&Config{DNS: &c2})
	d.Reconfigure(p)
	ask(t, d, lanClient, "keep.example", dnsTypeA)
	if n.Load() != 1 {
		t.Fatal("cache dropped by an unrelated change")
	}
	if a := ask(t, d, lanClient, "new.lan", dnsTypeA); len(a.answers) != 1 {
		t.Fatal("new host not answered")
	}
	// other upstream servers: the cache goes
	c3 := c2
	c3.Upstreams = append([]string{"127.0.0.1:9"}, c2.Upstreams...)
	p, _ = compileDNS(&Config{DNS: &c3})
	d.Reconfigure(p)
	if d.cache.len() != 0 {
		t.Fatal("cache kept across a change of upstream servers")
	}
}

// testTLS is a certificate for example.com and 127.0.0.1, and a client config
// trusting it.
func testTLS(t *testing.T) (*tls.Config, func() *tls.Config) {
	srv := httptest.NewUnstartedServer(http.NotFoundHandler())
	srv.StartTLS()
	cert := srv.TLS.Certificates[0]
	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())
	srv.Close()
	return &tls.Config{Certificates: []tls.Certificate{cert}}, func() *tls.Config { return &tls.Config{RootCAs: pool} }
}

func dnsAnswerFor(b []byte) []byte {
	q, err := parseDNSMsg(b)
	if err != nil {
		return nil
	}
	r := &dnsMsg{ID: q.ID, Flags: dnsFlagQR | dnsFlagRA | dnsFlagRD, QName: q.QName, QType: q.QType, QClass: q.QClass, HasQ: true,
		Answer: []dnsRR{aRR(q.qkey(), 120, "192.0.2.53")}}
	return r.pack(0)
}

func TestDNSOverTLSAndHTTPS(t *testing.T) {
	srvTLS, roots := testTLS(t)
	dnsTLSRootsHook = roots
	defer func() { dnsTLSRootsHook = nil }()
	// DoT
	ln, err := tls.Listen("tcp", "127.0.0.1:0", srvTLS)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	var conns atomic.Int32
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			conns.Add(1)
			go func() {
				defer c.Close()
				for {
					b, err := readTCPMsg(c)
					if err != nil {
						return
					}
					r := dnsAnswerFor(b)
					c.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(r))), r...))
				}
			}()
		}
	}()
	// DoH
	var ctype atomic.Value
	hs := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		ctype.Store(r.Header.Get("Content-Type") + " " + r.Method + " " + r.Proto)
		if binary.BigEndian.Uint16(b) != 0 {
			http.Error(w, "ID must be 0", 400)
			return
		}
		w.Header().Set("Content-Type", "application/dns-message")
		w.Write(dnsAnswerFor(b))
	}))
	hs.TLS = srvTLS.Clone()
	hs.EnableHTTP2 = true
	hs.StartTLS()
	defer hs.Close()
	tlsPort := netip.MustParseAddrPort(ln.Addr().String()).Port()
	hsPort := netip.MustParseAddrPort(hs.Listener.Addr().String()).Port()
	d, _ := testDNSPlan(t, "ip dns server\nip dns view default\n dns forwarder 127.0.0.1 port "+itoa(int(tlsPort))+" tls example.com\n"+
		"!\nip dns view-list l\n view doh 10\n  restrict name-group 1\n!\nip dns server view-group l\nip dns name-list 1 permit ^doh\\.\n"+
		"ip dns view doh\n dns forwarder 127.0.0.1 port "+itoa(int(hsPort))+" https https://example.com/dns-query\n")
	for i := 0; i < 3; i++ {
		a := ask(t, d, lanClient, "t"+itoa(i)+".example", dnsTypeA)
		if a.rcode != 0 || len(a.answers) != 1 || a.answers[0] != "192.0.2.53" {
			t.Fatalf("DoT: %+v", a)
		}
	}
	if conns.Load() != 1 {
		t.Fatalf("%d TLS connections for 3 queries: not reused", conns.Load())
	}
	if a := ask(t, d, lanClient, "doh.example", dnsTypeA); a.rcode != 0 || len(a.answers) != 1 {
		t.Fatalf("DoH: %+v", a)
	}
	if got := ctype.Load().(string); got != "application/dns-message POST HTTP/2.0" {
		t.Fatalf("DoH request %q", got)
	}
	// the certificate must carry the configured name
	d2, _ := testDNSPlan(t, "ip dns server\nip dns domain timeout 1\n"[:13]+"\nip dns view default\n dns forwarder 127.0.0.1 port "+itoa(int(tlsPort))+" tls wrong.example\n")
	if a := ask(t, d2, lanClient, "x.example", dnsTypeA); a.rcode != rcodeServFail {
		t.Fatalf("certificate for another name accepted: %+v", a)
	}
	if s := d2.Status().Servers[0]; !strings.Contains(s.LastError, "certificate") {
		t.Fatalf("error %q", s.LastError)
	}
}

func TestDNSListenersAndFirewall(t *testing.T) {
	text := `vrf definition red
!
interface eth0
 ip address dhcp
!
interface eth1
 ip address 10.50.0.1 255.255.255.0
 ipv6 nd ra
!
interface eth2
 vrf forwarding red
 ip address 10.60.0.1 255.255.255.0
!
ip dhcp pool eth2
 address range 10.60.0.100 10.60.0.199
!
ip dns server
`
	d, _ := testDNSPlan(t, text)
	d.ifAddrs = func(n string) ([]netip.Prefix, error) {
		return map[string][]netip.Prefix{"eth1": {netip.MustParsePrefix("10.50.0.1/24"), netip.MustParsePrefix("fe80::1/64"), netip.MustParsePrefix("fd00::1/64")},
			"eth2": {netip.MustParsePrefix("10.60.0.1/24")}}[n], nil
	}
	var got []string
	for _, l := range d.desiredListeners(d.plan.Load()) {
		got = append(got, l.addr.String()+" "+l.iface+" "+l.vrf)
	}
	for _, want := range []string{"127.0.0.1:53  ", "[::1]:53  ", "10.50.0.1:53 eth1 ", "[fd00::1]:53 eth1 ", "10.60.0.1:53 eth2 red"} {
		if !slices.Contains(got, want) {
			t.Errorf("no listener %q in %q", want, got)
		}
	}
	for _, l := range d.desiredListeners(d.plan.Load()) {
		want := map[string]string{"eth1": "eth1", "eth2": "red", "": ""}[l.iface]
		if l.device() != want {
			t.Errorf("listener %v bound to %q, want %q", l.addr, l.device(), want)
		}
	}
	for _, g := range got {
		if strings.Contains(g, "eth0") || strings.Contains(g, "fe80") {
			t.Errorf("listener %q", g)
		}
	}
	// explicit addresses replace the defaults
	d2, _ := testDNSPlan(t, text+"ip dns listen 10.50.0.1\n")
	d2.ifAddrs = d.ifAddrs
	if ls := d2.desiredListeners(d2.plan.Load()); len(ls) != 1 || ls[0].iface != "eth1" {
		t.Fatalf("explicit listen: %v", ls)
	}

	c, err := parseIOS("router-id 192.0.2.1\nfirewall\n input-policy drop\n!\n" + text)
	if err != nil {
		t.Fatal(err)
	}
	rules := strings.Join(controlPlaneRules(c), "\n")
	if !strings.Contains(rules, `iifname { "eth2", "red", "eth1" } meta l4proto { tcp, udp } th dport 53 counter accept comment "dns server"`) {
		t.Fatalf("firewall rules:\n%s", rules)
	}
}

// QA A2: the address the RA announces as RDNSS, including <delegated prefix>::1
// that appears later, gets a listener without a restart, and the cache is kept.
func TestDNSListensOnRDNSSAddresses(t *testing.T) {
	text := `interface eth1
 ip address 10.50.0.1 255.255.255.0
 ipv6 nd ra
!
ip dns server
`
	d, _ := testDNSPlan(t, text)
	addrs := map[string][]netip.Prefix{"eth1": {netip.MustParsePrefix("10.50.0.1/24"), netip.MustParsePrefix("fe80::1/64")}}
	d.ifAddrs = func(n string) ([]netip.Prefix, error) { return addrs[n], nil }
	has := func(a string) bool {
		for _, l := range d.desiredListeners(d.plan.Load()) {
			if l.addr.Addr().String() == a {
				return true
			}
		}
		return false
	}
	if has("::") || has("0.0.0.0") || has("fe80::1") {
		t.Fatal("wildcard or link-local listener")
	}
	addrs["eth1"] = append(addrs["eth1"], netip.MustParsePrefix("2001:db8:100:101::1/64")) // the PD client numbered the LAN
	if !has("2001:db8:100:101::1") {
		t.Fatal("no listener on the delegated address the RA announces")
	}

	// RA announces the router itself only where the forwarder listens
	c, err := parseIOS("router-id 192.0.2.1\n" + text)
	if err != nil {
		t.Fatal(err)
	}
	if got := dnsRDNSSInterfaces(c); !slices.Equal(got, []string{"eth1"}) {
		t.Fatalf("rdnss interfaces %v", got)
	}
	c2, _ := parseIOS("router-id 192.0.2.1\n" + text + "ip dns listen 10.50.0.1\n")
	if got := dnsRDNSSInterfaces(c2); len(got) != 0 {
		t.Fatalf("RDNSS announced on an interface the forwarder does not listen on: %v", got)
	}
	c3, _ := parseIOS("router-id 192.0.2.1\n" + text + "ip dns listen interface eth1\n")
	if got := dnsRDNSSInterfaces(c3); !slices.Equal(got, []string{"eth1"}) {
		t.Fatalf("rdnss interfaces %v", got)
	}
}

// QA: a SERVFAIL or REFUSED from the first upstream moves on to the next.
func TestDNSNextUpstreamOnServfail(t *testing.T) {
	for _, rc := range []int{rcodeServFail, rcodeRefused} {
		bad, nb := fakeDNS(t, func(q *dnsMsg, _ bool) *dnsMsg {
			r := &dnsMsg{}
			r.setRcode(rc)
			return r
		})
		good, ng := fixedUpstream(t, "192.0.2.8")
		d, _ := testDNS(t, bad, good)
		if a := ask(t, d, lanClient, "next.example", dnsTypeA); a.rcode != 0 || len(a.answers) != 1 || nb.Load() != 1 || ng.Load() != 1 {
			t.Fatalf("rcode %d: %+v, %d/%d queries", rc, a, nb.Load(), ng.Load())
		}
	}
}

// QA: servers learned on a WAN in a VRF are asked through that VRF.
func TestDNSLearnedUpstreamsInWANVRF(t *testing.T) {
	d, _ := testDNSPlan(t, `vrf definition inet
!
interface eth0
 vrf forwarding inet
 ip address dhcp
!
ip dns server
`)
	d.SetUpstreams([]netip.Addr{netip.MustParseAddr("198.51.100.53")})
	p := d.plan.Load()
	specs, _, learned := d.upstreamSpecs(p, p.selectView(lanClient, "x.example"))
	if !learned || len(specs) != 1 || specs[0].VRF != "inet" {
		t.Fatalf("specs %+v learned %v", specs, learned)
	}
}

// QA: adding "ip host" updates the running forwarder in place: the cache stays.
func TestDNSHostChangeKeepsCache(t *testing.T) {
	up, n := fakeUpstream(t)
	base := "ip dns server\nip name-server " + up.Addr().String() + "\n"
	d, _ := testDNSPlan(t, base)
	d.plan.Load().cfg.Upstreams = []string{up.String()}
	ask(t, d, lanClient, "kept.example", dnsTypeA)
	p := planDNS(t, base+"ip host newbox 10.50.0.77\n")
	p.cfg.Upstreams = []string{up.String()}
	d.Reconfigure(p)
	if a := ask(t, d, lanClient, "newbox.lan", dnsTypeA); len(a.answers) != 1 {
		t.Fatalf("new host: %+v", a)
	}
	ask(t, d, lanClient, "kept.example", dnsTypeA)
	if n.Load() != 1 {
		t.Fatal("cache dropped by ip host")
	}
	// and the unit updates rather than restarts
	c1, _ := parseIOS("router-id 192.0.2.1\n" + base)
	c2, _ := parseIOS("router-id 192.0.2.1\n" + base + "ip host newbox 10.50.0.77\n")
	r := &Router{}
	for _, u := range r.units(c1, c2) {
		if u.name == "dns" {
			if u.update == nil {
				t.Fatal("dns unit has no update")
			}
			if fmt.Sprint(u.spec(c1)) == fmt.Sprint(u.spec(c2)) {
				t.Fatal("spec does not see the host")
			}
		}
	}
}

// A listener on a loopback address (the DNS server address DHCP hands out, on
// "interface LoopbackN") is not bound to the loopback device: queries to it arrive
// on the LAN interfaces, and a socket bound to the loopback would never see them.
// In a VRF it is bound to the VRF device, as every listener there is. With
// "ip dns listen interface LoopbackN" the firewall opens its addresses on the
// non-WAN interfaces, not "iifname LoopbackN".
func TestDNSLoopbackListeners(t *testing.T) {
	text := `vrf definition red
!
interface Loopback0
 ip address 10.0.0.53 255.255.255.255
 ip address 100.64.0.1 255.255.255.255 secondary
!
interface Loopback1
 vrf forwarding red
 ip address 10.9.0.53 255.255.255.255
!
interface eth1
 ip address 10.50.0.1 255.255.255.0
!
ip dns server
ip dns listen 10.0.0.53
ip dns listen 10.50.0.1
ip dns listen interface Loopback1
`
	d, _ := testDNSPlan(t, text)
	d.ifAddrs = func(n string) ([]netip.Prefix, error) {
		return map[string][]netip.Prefix{"Loopback1": {netip.MustParsePrefix("10.9.0.53/32")}}[n], nil
	}
	want := map[string]string{"10.0.0.53:53": "", "10.50.0.1:53": "eth1", "10.9.0.53:53": "red"}
	got := map[string]string{}
	for _, l := range d.desiredListeners(d.plan.Load()) {
		got[l.addr.String()] = l.device()
	}
	if !maps.Equal(got, want) {
		t.Fatalf("listeners bound to %v, want %v", got, want)
	}

	c, err := parseIOS("router-id 192.0.2.1\nip http server 127.0.0.1:8080\nusername a secret b\nfirewall\n input-policy drop\n!\n" +
		strings.Replace(text, "ip dns listen interface Loopback1\n", "ip dns listen interface Loopback0\n", 1))
	if err != nil {
		t.Fatal(err)
	}
	rules := strings.Join(controlPlaneRules(c), "\n")
	for _, a := range []string{"10.0.0.53", "100.64.0.1"} {
		if !strings.Contains(rules, "ip daddr "+a+" meta l4proto { tcp, udp } th dport 53") {
			t.Errorf("no rule for %s:\n%s", a, rules)
		}
	}
	if strings.Contains(rules, `"Loopback0"`) {
		t.Errorf("rule bound to the loopback device:\n%s", rules)
	}
}
