package main

import (
	"fmt"
	"net"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// dot1xIOSText uses every command of port access control; it is part of the corpus of
// the general grammar tests (cli_consistency_test.go).
const dot1xIOSText = `aaa new-model
radius server R1
 address ipv4 192.0.2.1
 key testing123
aaa authentication dot1x default group radius
aaa authorization network default group radius
aaa accounting dot1x default start-stop group radius
aaa accounting update newinfo periodic 15
aaa server radius dynamic-author
 client 192.0.2.1 server-key testing123
 client 192.0.2.1 vrf mgmt server-key other
 client 2001:db8::1
 server-key shared
 port 3799
vrf definition mgmt
vlan 10
vlan 20
vlan 30
interface eth1
 switchport mode access
 switchport access vlan 10
 switchport voice vlan 20
 authentication control-direction in
 authentication event fail retry 1 action authorize vlan 30
 authentication event server dead action authorize vlan 30
 authentication event server dead action authorize voice
 authentication event server dead action reinitialize vlan 30
 authentication event no-response action authorize vlan 30
 authentication event server alive action reinitialize
 authentication host-mode multi-domain
 authentication order mab dot1x
 authentication priority dot1x mab
 authentication port-control auto
 authentication periodic
 authentication timer reauthenticate server
 authentication timer restart 30
 authentication timer inactivity 600
 authentication violation restrict
 mab
 dot1x pae authenticator
 dot1x timeout tx-period 10
 dot1x timeout quiet-period 20
 dot1x timeout supp-timeout 15
 dot1x timeout server-timeout 25
 dot1x max-req 3
 dot1x max-reauth-req 1
interface eth2
 authentication open
 authentication port-control auto
 authentication timer inactivity server
 authentication timer reauthenticate 1800
 mab
interface eth3
 authentication event fail action next-method
 authentication event server dead action authorize
 authentication port-control force-unauthorized
dot1x system-auth-control
dot1x critical eapol
dot1x guest-vlan supplicant
authentication critical recovery delay 500
`

func TestIOSDot1xRoundTrip(t *testing.T) {
	c, err := parseIOS("router-id 192.0.2.254\n" + dot1xIOSText)
	if err != nil {
		t.Fatal(err)
	}
	text := renderIOS(c)
	for _, l := range strings.Split(dot1xIOSText, "\n") {
		if !strings.Contains(text, strings.TrimSpace(l)+"\n") {
			t.Errorf("%q is not in the rendered text", l)
		}
	}
	d, err := parseIOS(text)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(c.Dot1x, d.Dot1x) || !reflect.DeepEqual(c.AAA, d.AAA) || !reflect.DeepEqual(c.L2, d.L2) {
		t.Fatalf("the round trip changed it:\n%s\n%s", text, renderIOS(d))
	}
	if red := redactIOS(text); strings.Contains(red, "shared") || strings.Contains(red, "other") || strings.Contains(red, "testing123") {
		t.Fatalf("secrets left in\n%s", red)
	}
}

// Lines that state defaults leave nothing in the model.
func TestIOSDot1xDefaults(t *testing.T) {
	c, err := parseIOS("router-id 192.0.2.254\ninterface eth1\n authentication port-control force-authorized\n authentication host-mode single-host\n authentication violation shutdown\n authentication control-direction both\n")
	if err != nil || c.Dot1x != nil {
		t.Fatalf("%v %+v", err, c.Dot1x)
	}
}

func TestDot1xValidation(t *testing.T) {
	const auto = " authentication port-control auto\n"
	for text, want := range map[string]string{
		"interface eth1\n switchport mode trunk\n" + auto:                                            "trunk",
		"interface eth1\n channel-group 1 mode on\n" + auto:                                          "port-channel",
		"interface Port-channel1\n switchport mode access\n" + auto:                                  "physical port",
		"interface Loopback0\n" + auto:                                                               "physical port",
		"interface eth1\n authentication event no-response action authorize vlan 5\n" + auto:         "switchport mode access",
		"aaa new-model\naaa authentication dot1x default group tacacs+\n":                            "RADIUS",
		"aaa new-model\naaa server radius dynamic-author\n client 192.0.2.1\n":                       "no key",
		"aaa new-model\naaa server radius dynamic-author\n client 192.0.2.1 vrf nope server-key k\n": "not defined",
		"aaa authentication dot1x default group radius\n":                                            "new-model",
		"vlan 100\n private-vlan primary\n private-vlan association 101\nvlan 101\n private-vlan isolated\ninterface eth1\n switchport mode private-vlan host\n switchport private-vlan host-association 100 101\n authentication event no-response action authorize vlan 5\n" + auto: "private VLAN port",
		"interface eth1\n" + auto + "monitor session 1 destination interface eth1\n": "port-control",
	} {
		if _, err := parseIOS("router-id 192.0.2.254\n" + text); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: %v, want %q", text, err, want)
		}
	}
	// a trunk with lines that wait for port-control is no error
	if _, err := parseIOS("router-id 192.0.2.254\ninterface eth1\n switchport mode trunk\n mab\n"); err != nil {
		t.Fatal(err)
	}
}

func TestDot1xWarnings(t *testing.T) {
	w := func(text string) string {
		c, err := parseIOS("router-id 192.0.2.254\n" + text)
		if err != nil {
			t.Fatal(err)
		}
		return strings.Join(dot1xWarnings(c), ";")
	}
	if got := w("interface eth1\n authentication port-control auto\n dot1x pae authenticator\n"); !strings.Contains(got, "open, because 802.1X is off") {
		t.Fatal(got)
	}
	if got := w("dot1x system-auth-control\ninterface eth1\n authentication port-control auto\n"); !strings.Contains(got, "no method") {
		t.Fatal(got)
	}
	if got := w("interface eth1\n authentication port-control auto\n mab\n"); !strings.Contains(got, "aaa authentication dot1x default") {
		t.Fatal(got)
	}
	if got := w(dot1xIOSText); got != "" {
		t.Fatal(got)
	}
}

func TestDot1xFirewallAndVPP(t *testing.T) {
	c, err := parseIOS("router-id 192.0.2.254\n" + dot1xIOSText)
	if err != nil {
		t.Fatal(err)
	}
	rules := strings.Join(controlPlaneRules(c), "\n")
	for _, want := range []string{"ip saddr 192.0.2.1/32 udp dport 3799", `iifname { "mgmt" } ip saddr 192.0.2.1/32 udp dport 3799`, "ip6 saddr 2001:db8::1/128 udp dport 3799"} {
		if !strings.Contains(rules, want) {
			t.Errorf("%q is not in\n%s", want, rules)
		}
	}
	if !l3mdevNeeds(c).UDP {
		t.Error("the listener does not hear the VRF")
	}
	v, err := parseIOS("router-id 192.0.2.254\ndataplane vpp\n port eth5 af-packet veth5\n!\ninterface eth5\n authentication port-control force-unauthorized\n")
	if err != nil {
		t.Fatal(err)
	}
	if m := vppBaseModes(v); !strings.Contains(m["eth5"], "802.1X") {
		t.Errorf("%v", m)
	}
}

func TestEAPOLCodec(t *testing.T) {
	p := eapPacket{eapResponse, 7, eapIdentity, []byte("user")}
	b := eapolFrame{2, eapolEAP, p.encode()}.marshal()
	f, err := parseEAPOL(append(b, make([]byte, 30)...)) // Ethernet padding
	if err != nil {
		t.Fatal(err)
	}
	q, raw, err := parsePaddedEAP(f.Body)
	if err != nil || !reflect.DeepEqual(p, q) || string(raw) != string(p.encode()) {
		t.Fatalf("%+v %v", q, err)
	}
	for _, bad := range [][]byte{nil, {1, 1, 0}, {1, 1, 0, 9, 1}, {1, 1, 0, 4}, {3, 1, 0, 5, 1}, {9, 1, 0, 4}, {1, 1, 0, 3}} {
		if _, _, err := parsePaddedEAP(bad); err == nil {
			t.Errorf("%x accepted", bad)
		}
	}
	long := slices.Repeat([]byte{1}, 1000)
	var back []byte
	for _, x := range eapFragments(long) {
		if len(x) > 253 {
			t.Fatal(len(x))
		}
		back = append(back, x...)
	}
	if !slices.Equal(back, long) {
		t.Fatal("fragments")
	}
}

func TestDot1xParseGrant(t *testing.T) {
	u := func(b ...byte) []byte { return b }
	tun := func(tag byte, vlan string) []radiusAttr {
		return []radiusAttr{{radTunnelType, u(tag, 0, 0, 13)}, {radTunnelMedium, u(tag, 0, 0, 6)}, {radTunnelGroupID, append(u(tag), vlan...)}}
	}
	av := func(s string) radiusAttr { return radiusAttr{radVendorSpecific, radiusCiscoAVPair(s)} }
	for name, x := range map[string]struct {
		attrs []radiusAttr
		want  dot1xGrant
		err   string
	}{
		"plain":       {nil, dot1xGrant{}, ""},
		"vlan":        {tun(0, "20"), dot1xGrant{VLAN: "20"}, ""},
		"tagged":      {append(tun(2, "20"), tun(1, "30")...), dot1xGrant{VLAN: "20"}, ""},
		"no tag byte": {[]radiusAttr{{radTunnelType, u(0, 0, 0, 13)}, {radTunnelMedium, u(0, 0, 0, 6)}, {radTunnelGroupID, []byte("staff")}}, dot1xGrant{VLAN: "staff"}, ""},
		"mixed tags":  {[]radiusAttr{{radTunnelType, u(1, 0, 0, 13)}, {radTunnelMedium, u(1, 0, 0, 6)}, {radTunnelGroupID, []byte("20")}}, dot1xGrant{VLAN: "20"}, ""},
		"other type":  {[]radiusAttr{{radTunnelType, u(0, 0, 0, 3)}, {radTunnelGroupID, []byte("20")}}, dot1xGrant{}, "do not name a VLAN"},
		"filter":      {[]radiusAttr{{radFilterID, []byte("WEB.in")}}, dot1xGrant{Filter: "WEB"}, ""},
		"filter out":  {[]radiusAttr{{radFilterID, []byte("WEB.out")}}, dot1xGrant{}, "receives"},
		"acl": {[]radiusAttr{av("ip:inacl#20=deny ip any any"), av("ip:inacl#3=permit udp any any"), av("ipv6:inacl#1=permit ipv6 any any")},
			dot1xGrant{ACL4: []string{"permit udp any any", "deny ip any any"}, ACL6: []string{"permit ipv6 any any"}}, ""},
		"bad acl":       {[]radiusAttr{av("ip:inacl#x=deny ip any any")}, dot1xGrant{}, "bad attribute"},
		"out acl":       {[]radiusAttr{av("ip:outacl#1=deny ip any any")}, dot1xGrant{}, "only what the host sends"},
		"dacl":          {[]radiusAttr{av("ACS:CiscoSecure-Defined-ACL=#ACSACL#-IP-X-1")}, dot1xGrant{DACL: []string{"#ACSACL#-IP-X-1"}}, ""},
		"dacl and list": {[]radiusAttr{av("ACS:CiscoSecure-Defined-ACL=#ACSACL#-IP-X-1"), av("ip:inacl#1=permit ip any any")}, dot1xGrant{}, "together"},
		"three dacls":   {[]radiusAttr{av("ACS:CiscoSecure-Defined-ACL=a"), av("ipv6:CiscoSecure-Defined-ACL=b"), av("ACS:CiscoSecure-Defined-ACL=c")}, dot1xGrant{}, "3 downloadable"},
		"dacl no name":  {[]radiusAttr{av("ACS:CiscoSecure-Defined-ACL=")}, dot1xGrant{}, "bad attribute"},
		"voice":         {[]radiusAttr{av("device-traffic-class=voice")}, dot1xGrant{Voice: true}, ""},
		"timers":        {[]radiusAttr{{radSessionTimeout, u(0, 0, 1, 0)}, {radIdleTimeout, u(0, 0, 0, 9)}, {radTerminationAction, u(0, 0, 0, 1)}}, dot1xGrant{SessionTimeout: 256, IdleTimeout: 9, Reauth: true}, ""},
		"identity":      {[]radiusAttr{{radUserName, []byte("x")}, {radClass, []byte("c")}}, dot1xGrant{User: "x", Class: [][]byte{[]byte("c")}}, ""},
	} {
		g, err := dot1xParseGrant(&radiusPacket{Attrs: x.attrs})
		if x.err != "" {
			if err == nil || !strings.Contains(err.Error(), x.err) {
				t.Errorf("%s: %v, want %q", name, err, x.err)
			}
			continue
		}
		if err != nil || !reflect.DeepEqual(g, x.want) {
			t.Errorf("%s: %+v %v, want %+v", name, g, err, x.want)
		}
	}
}

// ---------------------------------------------------------------- the client on the wire

type dot1xWireServer struct {
	conn *net.UDPConn
	mu   sync.Mutex
	got  []*radiusPacket
	bad  []string
	mute bool
	// what it grants to a user, and the pages of its downloadable lists
	grants map[string][]string
	pages  map[string][]string // entries separated by newlines; "" as the last page never ends
}

func newDot1xWireServer(t *testing.T, key string) *dot1xWireServer {
	c, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	s := &dot1xWireServer{conn: c}
	t.Cleanup(func() { c.Close() })
	go func() {
		buf := make([]byte, 4096)
		for {
			n, from, err := c.ReadFromUDP(buf)
			if err != nil {
				return
			}
			p, err := parseRadius(buf[:n])
			s.mu.Lock()
			if err != nil {
				s.bad = append(s.bad, err.Error())
				s.mu.Unlock()
				continue
			}
			s.got = append(s.got, p)
			mute := s.mute
			if p.Code == radAccessRequest { // RFC 3579: EAP needs a correct Message-Authenticator
				off := radiusAttrOffset(buf[:n], radMessageAuth)
				if off < 0 || string(radiusMessageAuth(buf[:n], []byte(key), p.Auth[:], off)) != string(buf[off+2:off+18]) {
					s.bad = append(s.bad, "Message-Authenticator")
				}
			}
			s.mu.Unlock()
			if mute {
				continue
			}
			code, attrs := byte(radAccountingResponse), []radiusAttr(nil)
			if p.Code == radAccessRequest {
				code = radAccessAccept
				if e, ok := p.get(radEAPMessage); ok && e[4] == eapIdentity {
					code = radAccessChallenge
					big := eapPacket{eapRequest, 9, eapTypeMD5, make([]byte, 600)}.encode()
					for _, f := range eapFragments(big) {
						attrs = append(attrs, radiusAttr{radEAPMessage, f})
					}
					attrs = append(attrs, radiusAttr{radState, []byte("st")})
				}
				code, attrs = s.lists(p, code, attrs)
			}
			_, _ = c.WriteToUDP(radiusTestReplyRaw(code, p.ID, p.Auth, []byte(key), code != radAccountingResponse, attrs...), from)
		}
	}()
	return s
}

// lists answers for grants and pages.
func (s *dot1xWireServer) lists(p *radiusPacket, code byte, attrs []radiusAttr) (byte, []radiusAttr) {
	s.mu.Lock()
	defer s.mu.Unlock()
	u, _ := p.get(radUserName)
	av := func(v string) { attrs = append(attrs, radiusAttr{radVendorSpecific, radiusCiscoAVPair(v)}) }
	for _, g := range s.grants[string(u)] {
		av(g)
	}
	if !slices.Contains(ciscoAVPairs(p), "aaa:event=acl-download") {
		return code, attrs
	}
	pages := s.pages[string(u)]
	st, _ := p.get(radState)
	n := len(st)
	if n >= len(pages) {
		return 3, nil
	}
	if pages[n] == "" {
		n--
	}
	for _, e := range strings.Split(pages[n], "\n") {
		av(e)
	}
	if n+1 < len(pages) {
		return radAccessChallenge, append(attrs, radiusAttr{radState, make([]byte, n+1)})
	}
	return radAccessAccept, attrs
}

func (s *dot1xWireServer) port() int { return s.conn.LocalAddr().(*net.UDPAddr).Port }

func (s *dot1xWireServer) take() []*radiusPacket {
	s.mu.Lock()
	defer s.mu.Unlock()
	g := s.got
	s.got = nil
	return g
}

func TestDot1xRadiusClient(t *testing.T) {
	t.Parallel()
	a, b := newDot1xWireServer(t, "k1"), newDot1xWireServer(t, "k2")
	c, err := parseIOS(fmt.Sprintf(`router-id 192.0.2.254
aaa new-model
radius server A
 address ipv4 127.0.0.1 auth-port %d acct-port %[1]d
 key k1
 timeout 1
 retransmit 0
radius server B
 address ipv4 127.0.0.1 auth-port %d acct-port %[2]d
 key k2
 timeout 1
 retransmit 0
aaa group server radius G
 server name A
 server name B
aaa authentication dot1x default group G
aaa accounting dot1x default start-stop group G
`, a.port(), b.port()))
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	e := newAAAEngine(c, &mu, map[string]*aaaServerStats{}, map[string]*localFail{})
	cl := newDot1xClient(func() *aaaEngine { return e })
	if cl.Authorizes() {
		t.Fatal("authorizes without aaa authorization network")
	}
	q := dot1xAsk{User: "u", Port: "eth1", NASPort: 4, MAC: mac1x(1), PortMAC: mac1x(0), Session: "S", EAP: eapPacket{eapResponse, 1, eapIdentity, []byte("u")}.encode()}
	r := cl.ask(q)
	if r.Code != radAccessChallenge || r.Server != "G/A" || string(r.State) != "st" || len(r.EAP) != 605 {
		t.Fatalf("%+v", r)
	}
	p := a.take()[0]
	for typ, want := range map[byte]string{radUserName: "u", radCallingStation: "02-00-00-00-01-01", radCalledStation: "02-00-00-00-01-00", radNASPortID: "eth1"} {
		if v, _ := p.get(typ); string(v) != want {
			t.Errorf("attribute %d: %q", typ, v)
		}
	}
	// the conversation stays with its server, also when another one would answer
	a.mu.Lock()
	a.mute = true
	a.mu.Unlock()
	q2 := q
	q2.State, q2.Server, q2.EAP = r.State, r.Server, eapPacket{eapResponse, 9, eapTypeMD5, []byte("pw")}.encode()
	if r := cl.ask(q2); !r.Dead {
		t.Fatalf("%+v", r)
	}
	if n := len(b.take()); n != 0 {
		t.Fatal("the second server got the middle of a conversation")
	}
	// a new one goes to the server that lives, at once
	a.take()
	if r := cl.ask(q); r.Code != radAccessChallenge || r.Server != "G/B" {
		t.Fatalf("%+v", r)
	}
	if n := len(a.take()); n != 0 {
		t.Fatalf("the server that does not answer was asked first (%d requests)", n)
	}
	// MAB: Call-Check with the address as name and password
	q.EAP, q.User = nil, "020000000101"
	b.take()
	if r := cl.ask(q); r.Code != radAccessAccept {
		t.Fatalf("%+v", r)
	}
	p = b.take()[0]
	pw, _ := p.get(radUserPassword)
	if string(radiusRevealPassword(pw, []byte("k2"), p.Auth)) != q.User || radiusAttrUint(p, radServiceType) != radServiceCallCheck {
		t.Fatalf("%+v", p)
	}
	cl.Account(dot1xRecord{Status: radAcctStart, User: "u", AcctID: "1", At: time.Now()})
	cl.Account(dot1xRecord{Status: radAcctStop, User: "u", AcctID: "1", InBytes: 5<<32 + 7, Cause: radTermLostCarrier, At: time.Now()})
	var acct []*radiusPacket
	for end := time.Now().Add(20 * time.Second); len(acct) < 2 && time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
		acct = append(acct, b.take()...)
	}
	if len(acct) != 2 || radiusAttrUint(acct[0], radAcctStatusType) != radAcctStart || radiusAttrUint(acct[1], radAcctInputGiga) != 5 || radiusAttrUint(acct[1], radAcctInputOctets) != 7 {
		t.Fatalf("%+v", acct)
	}
	for _, s := range []*dot1xWireServer{a, b} {
		s.mu.Lock()
		if len(s.bad) > 0 {
			t.Error(s.bad)
		}
		s.mu.Unlock()
	}
}

// Downloadable lists over the wire: one in pages, kept by its name; what is incomplete or
// missing is a refusal.
func TestDot1xDownloadableACL(t *testing.T) {
	t.Parallel()
	s := newDot1xWireServer(t, "k1")
	text := fmt.Sprintf("router-id 192.0.2.254\naaa new-model\nradius server A\n address ipv4 127.0.0.1 auth-port %d\n key k1\n timeout 1\n retransmit 0\naaa authentication dot1x default group radius\n", s.port())
	client := func(text string) *dot1xClient {
		c, err := parseIOS(text)
		if err != nil {
			t.Fatal(err)
		}
		var mu sync.Mutex
		e := newAAAEngine(c, &mu, map[string]*aaaServerStats{}, map[string]*localFail{})
		return newDot1xClient(func() *aaaEngine { return e })
	}
	cl := client(text + "aaa authorization network default group radius\n")
	const long, v6, own = "#ACSACL#-IP-LONG-1", "#ACSACL#-IPV6-X-1", "NOVERSION"
	def := func(n string) string { return "ACS:CiscoSecure-Defined-ACL=" + n }
	s.mu.Lock()
	s.grants = map[string][]string{"long": {def(long), def(v6)}, "own": {def(own)}, "gone": {def("#ACSACL#-IP-GONE-1")}, "empty": {def("empty")}, "loop": {def("loop")},
		"bad": {def("bad")}, "twice": {def(long), def(own)}}
	s.pages = map[string][]string{long: {"ip:inacl#2=permit udp any any eq 53\nip:inacl#1=remark first", "ip:inacl#3=permit tcp any any eq 443"}, v6: {"ipv6:inacl#1=permit ipv6 any any"},
		own: {"ip:inacl#1=permit ip any any"}, "empty": {"x=y"}, "loop": {"ip:inacl#1=permit ip any any", "", ""}, "bad": {"ip:inacl#z=permit ip any any"}}
	s.mu.Unlock()
	ask := func(cl *dot1xClient, user string) (dot1xAnswer, int) {
		t.Helper()
		s.take()
		r := cl.ask(dot1xAsk{User: user, Port: "eth1", MAC: mac1x(1), PortMAC: mac1x(0), Session: "S"})
		if r.Code != radAccessAccept {
			t.Fatalf("%s: %+v", user, r)
		}
		return r, len(s.take()) - 1
	}
	for i, want := range []int{3, 0} {
		r, n := ask(cl, "long")
		if r.Err != "" || n != want || strings.Join(r.Grant.ACL4, "|") != "remark first|permit udp any any eq 53|permit tcp any any eq 443" || len(r.Grant.ACL6) != 1 {
			t.Errorf("login %d: %d requests for the lists, %+v", i, n, r)
		}
		if _, err := dot1xACLProgs(&Config{}, r.Grant); err != nil {
			t.Error(err)
		}
	}
	for range 2 { // the name does not say when it changes: asked each time
		if r, n := ask(cl, "own"); r.Err != "" || n != 1 {
			t.Errorf("%d requests, %+v", n, r)
		}
	}
	for user, want := range map[string]string{"gone": "does not have it", "empty": "no entries", "loop": "does not end", "bad": "bad attribute", "twice": "another list"} {
		if r, _ := ask(cl, user); !strings.Contains(r.Err, want) {
			t.Errorf("%s: %+v", user, r)
		}
	}
	// ignored without "aaa authorization network": then nobody asks for them
	if r, n := ask(client(text), "gone"); r.Err != "" || n != 0 {
		t.Errorf("%d requests, %+v", n, r)
	}
	g := dot1xGrant{DACL: []string{v6}}
	if err := cl.Download(&g); err != nil || len(g.ACL6) != 1 {
		t.Errorf("%v %+v", err, g)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.bad) > 0 {
		t.Error(s.bad)
	}
}

// The cache of lists has an end.
func TestDot1xDACLCache(t *testing.T) {
	c := newDot1xClient(nil)
	now := time.Now()
	for i := range 3 * dot1xDACLCache {
		c.keepList(fmt.Sprint(i), &dot1xDACL{used: now.Add(time.Duration(i) * time.Second)})
	}
	if len(c.lists) != dot1xDACLCache || c.lists["0"] != nil {
		t.Errorf("%d lists", len(c.lists))
	}
	c.keepList("late", &dot1xDACL{used: now.Add(3 * dot1xDACLKeep)})
	if len(c.lists) != 1 {
		t.Errorf("%d lists after hours", len(c.lists))
	}
}

// dot1xSeedAccept is an Access-Accept with everything a grant can hold.
func dot1xSeedAccept() []byte {
	p := &radiusPacket{Code: radAccessAccept, ID: 1, Attrs: []radiusAttr{{radUserName, []byte("u")}, {radTunnelType, []byte{1, 0, 0, 13}},
		{radTunnelMedium, []byte{1, 0, 0, 6}}, {radTunnelGroupID, []byte("\x0120")}, {radEAPMessage, []byte{3, 1, 0, 4}},
		{radVendorSpecific, radiusCiscoAVPair("ip:inacl#1=permit tcp any host 192.0.2.1 eq 80")}, {radSessionTimeout, []byte{0, 0, 0, 9}}}}
	b, err := p.marshal()
	if err != nil {
		panic(err)
	}
	return b
}
