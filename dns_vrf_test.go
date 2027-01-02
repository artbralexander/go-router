package main

import (
	"context"
	"net/netip"
	"slices"
	"strings"
	"testing"
)

const dnsSplitText = `router-id 192.0.2.1
vrf definition A
vrf definition B
interface eth1
 vrf forwarding A
 ip address 198.51.100.1 255.255.255.0
interface eth2
 ip address 192.0.2.1 255.255.255.0
interface Loopback0
 ip address 203.0.113.53 255.255.255.255
interface Loopback1
 vrf forwarding A
 ip address 203.0.113.53 255.255.255.255
interface Loopback2
 vrf forwarding B
 ip address 203.0.113.53 255.255.255.255
ip dns server
ip name-server 192.0.2.4
ip dns name-list 1 permit corp\.example$
ip dns view CORP
 dns forwarder vrf A 198.51.100.4
ip dns view-list split
 view CORP 10
  restrict name-group 1
 view default 20
ip dns server view-group split
`

func dnsPlanOf(t *testing.T, text string) *dnsPlan {
	t.Helper()
	p, err := compileDNS(mustParse(t, text))
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// Every table that has the address asked for gets its own listener.
func TestDNSSameAddressInSeveralVRFs(t *testing.T) {
	for _, tc := range []struct{ lines, want string }{
		{"ip dns listen interface Loopback0\nip dns listen interface Loopback1\nip dns listen interface Loopback2\n", " A B"},
		{"ip dns listen 203.0.113.53\n", " A B"},
		{"ip dns listen 203.0.113.53\nip dns server vrf A\n", "A"},
		{"ip dns listen 203.0.113.53\nip dns server vrf default\nip dns server vrf B\n", " B"},
	} {
		p := dnsPlanOf(t, dnsSplitText+tc.lines)
		var got []string
		for _, l := range p.boundAddrs() {
			if l.addr.Addr() == netip.MustParseAddr("203.0.113.53") {
				got = append(got, l.vrf)
			}
		}
		for _, n := range p.boundIfs() {
			if slices.Contains(p.addrIfs[netip.MustParseAddr("203.0.113.53")], n) {
				got = appendUnique(got, p.ifVRF[n])
			}
		}
		slices.Sort(got)
		if s := strings.Join(got, " "); s != tc.want {
			t.Errorf("%s: tables %q, want %q", tc.lines, s, tc.want)
		}
	}
}

func TestDNSViewsForVRFClients(t *testing.T) {
	view := func(p *dnsPlan, vrf, name string) string {
		return p.selectView(dnsClient{Addr: netip.MustParseAddr("198.51.100.10"), VRF: vrf}, name).key
	}
	// as IOS: an entry serves the clients of its view's VRF
	p := dnsPlanOf(t, dnsSplitText)
	if g, a := view(p, "", "wiki.corp.example"), view(p, "A", "wiki.corp.example"); g != "CORP" || a != "A:default" {
		t.Errorf("global %s, A %s", g, a)
	}
	if list, e := p.skippedView(dnsClient{Addr: netip.MustParseAddr("198.51.100.10"), VRF: "A"}, "wiki.corp.example"); list != "split" || e == nil || e.View != "CORP" {
		t.Errorf("the skipped view is not reported: %q %+v", list, e)
	}
	if w := p.viewListWarnings([]string{"", "A"}); len(w) != 1 || !strings.Contains(w[0], "restrict source vrf A") {
		t.Errorf("warnings %q", w)
	}
	for _, tc := range []struct{ lines, a, b, global string }{
		{"  restrict source vrf any\n", "CORP", "CORP", "CORP"},
		{"  restrict source vrf A\n", "CORP", "B:default", "default"},
		{"  restrict source vrf A\n  restrict source vrf B\n", "CORP", "CORP", "default"},
		{"  restrict source vrf default\n  restrict source vrf B\n", "A:default", "CORP", "CORP"},
	} {
		text := strings.Replace(dnsSplitText, "  restrict name-group 1\n", "  restrict name-group 1\n"+tc.lines, 1)
		c := mustParse(t, text)
		if out := renderIOS(c); !strings.Contains(out, tc.lines) || renderIOS(mustParse(t, out)) != out {
			t.Errorf("round trip of %q:\n%s", tc.lines, out)
		}
		p := dnsPlanOf(t, text)
		if a, b, g := view(p, "A", "wiki.corp.example"), view(p, "B", "wiki.corp.example"), view(p, "", "wiki.corp.example"); a != tc.a || b != tc.b || g != tc.global {
			t.Errorf("%q: A %s, B %s, global %s", tc.lines, a, b, g)
		}
		if a := view(p, "A", "www.example.net"); a != "A:default" {
			t.Errorf("%q: other names in A use %s", tc.lines, a)
		}
	}
}

const dnsLabView = `router-id 192.0.2.1
vrf definition A
!
interface Loopback5
 vrf forwarding A
 ip address 192.0.2.53 255.255.255.255
!
ip access-list standard LAB
 permit 198.51.100.0 0.0.0.255
!
ip name-server 203.0.113.53
ip dns server
ip dns listen interface Loopback5
ip dns view LAB
 dns forwarder vrf A 192.0.2.54
!
ip dns view-list split
 view LAB 10
  restrict source access-group LAB
  restrict source vrf A
!
ip dns server view-group split
`

// The production case: a view for some clients (an access list), whose forwarder is in VRF A,
// and a listener on VRF A's loopback. The clients must go on getting the view, never the
// public servers.
func TestDNSViewByClientListOnVRFLoopback(t *testing.T) {
	p := dnsPlanOf(t, dnsLabView)
	for src, want := range map[string]string{"198.51.100.10": "LAB", "192.0.2.99": "A:default"} {
		if got := p.selectView(dnsClient{Addr: netip.MustParseAddr(src), VRF: "A"}, "www.example.net").key; got != want {
			t.Errorf("client %s: view %s, want %s", src, got, want)
		}
	}
	// without the VRF line the view serves the global table only, as on IOS, and says so
	p = dnsPlanOf(t, renderIOS(mustParse(t, strings.Replace(dnsLabView, "  restrict source vrf A\n", "", 1))))
	if w := p.viewListWarnings([]string{"", "A"}); len(w) != 1 || !strings.Contains(w[0], "restrict source vrf A") {
		t.Errorf("warnings %q", w)
	}
}

// A view whose forwarder does not answer must not send its names anywhere else.
func TestDNSViewFailureIsServfail(t *testing.T) {
	pub, asked := fakeUpstream(t)
	d, _ := testDNSCfg(t, &DNSConfig{
		Upstreams: []string{pub.String()},
		NameLists: []DNSNameList{{Number: 1, Rules: []DNSNameRule{{Action: "permit", Pattern: `corp\.example$`}}}},
		Views:     []DNSView{{Name: "CORP", Forwarders: []DNSForwarder{{Address: "127.0.0.1", Port: 9}}}},
		ViewLists: []DNSViewList{{Name: "split", Entries: []DNSViewListEntry{{View: "CORP", Order: 10, NameGroup: 1, SourceVRFs: []string{"any"}}}}},
		ViewGroup: "split", Timeout: 1,
	})
	for _, vrf := range []string{"", "A"} {
		cl := lanClient
		cl.VRF = vrf
		a := decodeAnswer(t, d.Resolve(context.Background(), dnsQuery(7, "wiki.corp.example", dnsTypeA), cl))
		if a.rcode != rcodeServFail || asked.Load() != 0 {
			t.Errorf("client in vrf %q: rcode %d, %d queries to the public server", vrf, a.rcode, asked.Load())
		}
	}
}

// DHCP must not offer the router as DNS server in a VRF it does not answer in.
func TestDNSNotOfferedWhereNotServed(t *testing.T) {
	c := mustParse(t, dnsSplitText+"ip dns server vrf A\n")
	if !dnsServesVRF(c, "eth1") || dnsServesVRF(c, "eth2") {
		t.Error("eth1 (A) is served, eth2 (global) is not")
	}
}

// An old configuration's VRF clients that reach the listener of the global table keep
// its views; with "ip dns server vrf" they are clients of their VRF.
func TestDNSClientsOfUnboundListener(t *testing.T) {
	for lines, want := range map[string]string{"": "", "ip dns server vrf default\nip dns server vrf A\n": "A"} {
		if got := newDNSServerPlan(dnsPlanOf(t, dnsSplitText+lines)).ingressVRF("A"); got != want {
			t.Errorf("%q: %q, want %q", lines, got, want)
		}
	}
}
