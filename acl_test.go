package main

import (
	"encoding/binary"
	"errors"
	"fmt"
	"math/rand"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"testing"
)

const aclIOS = `router-id 1.1.1.1
ip access-list extended WAN-IN
 permit tcp any host 192.0.2.10 eq 443
 permit tcp 198.51.100.0 0.0.0.255 any range 1000 2000 established
 deny udp any eq 53 any log
 permit icmp any any echo
 permit icmp any any 3 4
 permit 47 any any
 deny ip any 10.0.0.0 0.255.255.255
 permit ip any any
access-list 101 deny tcp any any neq 22
access-list 101 permit ip any any
ipv6 access-list WAN6
 permit tcp any host 2001:db8::10 eq 443
 permit icmp any any echo-request
 deny ipv6 2001:db8:bad::/48 any
 permit ipv6 any any
interface eth0
 ip address 192.0.2.1/24
 ip access-group WAN-IN in
 ipv6 traffic-filter WAN6 in
 firewall acceleration flowtable
 firewall acceleration xdp
interface eth1
 ip address 10.1.0.1/24
 ip access-group 101 out
 firewall acceleration flowtable
 firewall acceleration xdp generic
firewall
 acceleration flowtable hardware-offload
 acceleration xdp
`

func aclConfig(t *testing.T, text string) *Config {
	t.Helper()
	c, err := parseIOS(text)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestACLIOSRoundTrip(t *testing.T) {
	c := aclConfig(t, aclIOS)
	f := c.Firewall
	if len(f.ExtAccessLists) != 2 || len(f.ExtAccessLists[0].Entries) != 8 || len(f.IPv6AccessLists[0].Entries) != 4 {
		t.Fatalf("lists %+v %+v", f.ExtAccessLists, f.IPv6AccessLists)
	}
	e := f.ExtAccessLists[0].Entries[1]
	if e.Protocol != "tcp" || e.Source != "198.51.100.0/24" || e.DestPort != "range 1000 2000" || !e.Established {
		t.Errorf("entry 2: %+v", e)
	}
	if e := f.ExtAccessLists[0].Entries[3]; e.ICMPType == nil || *e.ICMPType != 8 || e.ICMPCode != nil {
		t.Errorf("echo: %+v", e)
	}
	if e := f.ExtAccessLists[0].Entries[4]; *e.ICMPType != 3 || *e.ICMPCode != 4 {
		t.Errorf("3 4: %+v", e)
	}
	want := []AccessGroup{{"eth0", "WAN-IN", "in", false}, {"eth0", "WAN6", "in", true}, {"eth1", "101", "out", false}}
	if !reflect.DeepEqual(f.AccessGroups, want) {
		t.Errorf("groups %+v", f.AccessGroups)
	}
	if a := f.Acceleration; a == nil || !a.Flowtable || !a.HardwareOffload || !a.XDP {
		t.Errorf("acceleration %+v", a)
	}
	if !reflect.DeepEqual(f.AccelInterfaces, []FWAccelInterface{{"eth0", true, "auto"}, {"eth1", true, "generic"}}) {
		t.Errorf("interfaces %+v", f.AccelInterfaces)
	}
	out := renderIOS(c)
	wantLines(t, out, "ip access-list extended WAN-IN", " permit tcp any host 192.0.2.10 eq 443",
		" permit tcp 198.51.100.0 0.0.0.255 any range 1000 2000 established", " deny udp any eq 53 any log",
		" permit icmp any any echo", " permit icmp any any 3 4", " permit 47 any any", " deny ip any 10.0.0.0 0.255.255.255",
		"access-list 101 deny tcp any any neq 22", " permit tcp any host 2001:db8::10 eq 443", " permit icmp any any echo-request",
		" ip access-group WAN-IN in", " ipv6 traffic-filter WAN6 in", " ip access-group 101 out",
		" firewall acceleration flowtable", " firewall acceleration xdp", " firewall acceleration xdp generic",
		" acceleration flowtable hardware-offload", " acceleration xdp")
	d, err := parseIOS(out)
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if !reflect.DeepEqual(c, d) {
		t.Errorf("round trip differs:\n%s\n%s", out, renderIOS(d))
	}
}

func TestACLConfigErrors(t *testing.T) {
	for text, want := range map[string]string{
		"ip access-list extended X\n permit tcp 10.0.0.0 0.0.255.0 any\n":     "wildcard",
		"ip access-list extended X\n permit tcp any any range 20 10\n":        "range",
		"ip access-list standard X\n permit any\nip access-list extended X\n": "both standard and extended",
	} {
		_, err := parseIOS("router-id 1.1.1.1\n" + text)
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: %v, want %q", text, err, want)
		}
	}
	// a NAT64 list must match addresses only
	_, err := parseIOS(`router-id 1.1.1.1
interface eth0
 nat64 enable
ipv6 access-list L
 permit tcp any any eq 80
nat64 prefix stateful 64:ff9b::/96
nat64 v4 pool P 198.51.100.1 198.51.100.2
nat64 v6v4 list L pool P overload
`)
	if err == nil || !strings.Contains(err.Error(), "addresses only") {
		t.Errorf("nat64 list with ports: %v", err)
	}
}

func TestACLNftables(t *testing.T) {
	old := fwLinkPresent
	fwLinkPresent = func(n string) bool { return n != "eth9" }
	defer func() { fwLinkPresent = old }()
	// the outbound list on eth2, outside the flowtable (see TestACLFlowtableOutboundExcluded)
	text := strings.Replace(aclIOS, " ip access-group 101 out\n", "", 1)
	c := aclConfig(t, text+"interface eth2\n ip access-group 101 out\ninterface eth9\n firewall acceleration flowtable\n")
	s, pol, err := compileRouterFirewallOpts(c, fwCompileOpts{})
	if err != nil {
		t.Fatal(err)
	}
	wantLines(t, s,
		"  chain acl_in {", "    type filter hook prerouting priority raw; policy accept;",
		`    iifname "eth0" meta nfproto ipv4 jump acl0`, `    iifname "eth0" meta nfproto ipv6 jump acl1`,
		"  chain acl_out {", "    type filter hook postrouting priority srcnat + 10; policy accept;",
		`    oifname "eth2" meta nfproto ipv4 jump acl2`,
		`    ip daddr 192.0.2.10 tcp dport 443 counter accept comment "ip WAN-IN seq 10"`,
		`    ip saddr 198.51.100.0/24 tcp dport 1000-2000 tcp flags & (ack | rst) != 0 counter accept comment "ip WAN-IN seq 20"`,
		`    udp sport 53 log prefix "acl WAN-IN deny: " counter drop comment "ip WAN-IN seq 30"`,
		`    icmp type 8 counter accept comment "ip WAN-IN seq 40"`,
		`    icmp type 3 icmp code 4 counter accept comment "ip WAN-IN seq 50"`,
		`    meta l4proto 47 counter accept comment "ip WAN-IN seq 60"`,
		`    ip daddr 10.0.0.0/8 counter drop comment "ip WAN-IN seq 70"`,
		`    counter drop comment "ip WAN-IN implicit deny"`,
		`    icmpv6 type 135 counter accept comment "ipv6 WAN6 nd 135"`,
		`    tcp dport != 22 counter drop comment "ip 101 seq 10"`,
		"  flowtable ft {", "    hook ingress priority filter;", `    devices = { "eth1" };`, "    flags offload;", "    counter",
		"  chain ft_offload {", "    type filter hook forward priority filter + 10; policy accept;",
		`    ct direction original ct state established meta l4proto { tcp, udp } iifname { "eth1" } oifname vmap { "eth1" : goto ft_add }`,
		"  chain ft_add {", "    flow add @ft")
	// eth0's list logs and matches TCP flags: not a member; eth9 is missing
	if !slices.Equal(pol.Accel.FTMembers, []string{"eth1", "eth9"}) {
		t.Errorf("members %v", pol.Accel.FTMembers)
	}
	if len(pol.Accel.Excluded) != 2 || pol.Accel.Excluded[0].Interface != "eth0" || !strings.Contains(pol.Accel.Excluded[0].Reason, "TCP flags") ||
		pol.Accel.Excluded[1].Backend != "xdp" {
		t.Errorf("excluded %+v", pol.Accel.Excluded)
	}
	if len(pol.Accel.XDPIfaces) != 1 || pol.Accel.XDPIfaces[0].Iface != "eth0" {
		t.Errorf("xdp %+v", pol.Accel.XDPIfaces) // eth1 has no inbound list
	}
	// connections are offloaded only after the forward chain accepted a packet of
	// the original direction (TestFlowtableCannotBypassNewPolicy)
	if fwd := s[strings.Index(s, "chain forward {"):]; strings.Contains(fwd[:strings.Index(fwd, "\n  }")], "flow add") {
		t.Error("the forward chain offloads before its policy")
	}
	// without acceleration the ruleset is the same apart from the flowtable
	plain, _, err := compileRouterFirewallOpts(c, fwCompileOpts{NoFlowtable: true})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(plain, "flowtable") || strings.Contains(plain, "flow add") {
		t.Error("NoFlowtable still has the flowtable")
	}
	strip := func(x string) string {
		var keep []string
		in := false
		for _, l := range strings.Split(x, "\n") {
			switch {
			case strings.HasPrefix(l, "  flowtable"), strings.HasPrefix(l, "  chain ft_"), strings.HasPrefix(l, "  chain ftchk_"):
				in = true
			case in && l == "  }":
				in = false
			case !in && !strings.Contains(l, "flow add"):
				keep = append(keep, l)
			}
		}
		return strings.Join(keep, "\n")
	}
	if strip(s) != plain {
		t.Errorf("acceleration changed the policy:\n%s\n---\n%s", strip(s), plain)
	}
}

// An outbound list runs after the forward hook that offloads connections: after a
// change, a connection could be offloaded by a packet the new list then drops, and
// its later packets would skip the list. Such interfaces stay out of the flowtable.
func TestACLFlowtableOutboundExcluded(t *testing.T) {
	c := aclConfig(t, aclIOS)
	_, pol, err := compileRouterFirewallOpts(c, fwCompileOpts{})
	if err != nil {
		t.Fatal(err)
	}
	if slices.Contains(pol.Accel.FTMembers, "eth1") {
		t.Errorf("eth1 has an outbound list but is a member: %v", pol.Accel.FTMembers)
	}
	found := false
	for _, e := range pol.Accel.Excluded {
		if e.Interface == "eth1" && e.Backend == "flowtable" && strings.Contains(e.Reason, "outbound access list 101") {
			found = true
		}
	}
	if !found {
		t.Errorf("no reason for eth1: %+v", pol.Accel.Excluded)
	}
}

func TestACLFlowtableVRFExcluded(t *testing.T) {
	c := aclConfig(t, `router-id 1.1.1.1
vrf definition red
interface eth2
 vrf forwarding red
 ip address 10.2.0.1/24
 firewall acceleration flowtable
firewall
 acceleration flowtable
`)
	_, pol, err := compileRouterFirewallOpts(c, fwCompileOpts{})
	if err != nil {
		t.Fatal(err)
	}
	if len(pol.Accel.FTMembers) != 0 || len(pol.Accel.Excluded) != 1 || !strings.Contains(pol.Accel.Excluded[0].Reason, "vrf red") {
		t.Errorf("%+v", pol.Accel)
	}
}

// Acceleration is never on unless asked for: a full firewall with access lists, zones
// and NAT gets no flowtable and no XDP, and neither the global switch nor an interface
// line turns a backend on without the other.
func TestAccelOffByDefault(t *testing.T) {
	base := `router-id 1.1.1.1
ip access-list extended EDGE
 deny tcp any any eq 23
 permit ip any any
interface eth0
 ip address 192.0.2.1/24
 ip access-group EDGE in
 ip access-group EDGE out
 ip nat outside
interface eth1
 ip address 10.1.0.1/24
 ip access-group EDGE in
 ip nat inside
firewall
 input-policy drop
`
	ifOnly := strings.Replace(base, " ip nat outside\n", " ip nat outside\n firewall acceleration flowtable\n firewall acceleration xdp\n", 1)
	for name, cfg := range map[string]string{
		"nothing configured":     base,
		"interface lines only":   ifOnly,
		"global flowtable only":  base + " acceleration flowtable\n",
		"global xdp only":        base + " acceleration xdp\n",
		"global switches, no if": base + " acceleration flowtable\n acceleration xdp\n",
	} {
		c := aclConfig(t, cfg)
		script, pol, err := compileRouterFirewallOpts(c, fwCompileOpts{})
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if pol.Accel.used() || len(pol.Accel.FTMembers) > 0 || len(pol.Accel.XDPIfaces) > 0 {
			t.Errorf("%s: acceleration is on: %+v", name, pol.Accel)
		}
		if strings.Contains(script, "flowtable") || strings.Contains(script, "flow add") {
			t.Errorf("%s: the ruleset has a flowtable:\n%s", name, script)
		}
	}
}

func TestACLMissingListPermits(t *testing.T) {
	c := aclConfig(t, "router-id 1.1.1.1\ninterface eth0\n ip access-group NOPE in\n")
	s, err := compileRouterFirewall(c)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(s, "acl_in") {
		t.Errorf("a missing list must permit everything, as on IOS:\n%s", s)
	}
}

// ---------------------------------------------------------------------------
// packets

type pktOpt struct {
	frag, vlan, ext bool
	trunc           int // bytes cut from the end of the frame
	short           int // IP length claims this many bytes fewer
}

func buildFrame(k aclPkt, o pktOpt) []byte {
	var l4 []byte
	switch {
	case k.Proto == 6:
		l4 = make([]byte, 20)
		binary.BigEndian.PutUint16(l4[0:], uint16(k.SPort))
		binary.BigEndian.PutUint16(l4[2:], uint16(k.DPort))
		l4[12] = 5 << 4
		if k.TCPAckRst {
			l4[13] = 0x10
		} else {
			l4[13] = 0x02
		}
	case k.Proto == 17:
		l4 = make([]byte, 8)
		binary.BigEndian.PutUint16(l4[0:], uint16(k.SPort))
		binary.BigEndian.PutUint16(l4[2:], uint16(k.DPort))
	case k.ICMPType >= 0:
		l4 = []byte{byte(k.ICMPType), byte(k.ICMPCode), 0, 0, 0, 0, 0, 0}
	default:
		l4 = make([]byte, 8)
	}
	var ip []byte
	if !k.V6 {
		ip = make([]byte, 20)
		ip[0] = 0x45
		binary.BigEndian.PutUint16(ip[2:], uint16(20+len(l4)-o.short))
		if o.frag {
			ip[6] = 0x20 // more fragments
		}
		ip[8], ip[9] = 64, byte(k.Proto)
		copy(ip[12:], k.Src.AsSlice())
		copy(ip[16:], k.Dst.AsSlice())
	} else {
		ip = make([]byte, 40)
		ip[0] = 0x60
		nh := byte(k.Proto)
		if o.ext {
			l4 = append([]byte{nh, 0, 0, 0, 0, 0, 0, 0}, l4...)
			nh = 60
		}
		binary.BigEndian.PutUint16(ip[4:], uint16(len(l4)-o.short))
		ip[6], ip[7] = nh, 64
		copy(ip[8:], k.Src.AsSlice())
		copy(ip[24:], k.Dst.AsSlice())
	}
	eth := []byte{2, 0, 0, 0, 0, 1, 2, 0, 0, 0, 0, 2}
	if o.vlan {
		eth = append(eth, 0x81, 0, 0, 10)
	}
	if k.V6 {
		eth = append(eth, 0x86, 0xdd)
	} else {
		eth = append(eth, 0x08, 0x00)
	}
	f := append(append(eth, ip...), l4...)
	return f[:len(f)-o.trunc]
}

var (
	pool4 = []string{"0.0.0.0/0", "10.0.0.0/8", "10.1.0.0/16", "10.1.2.0/24", "10.1.2.3/32", "192.0.2.0/24", "192.0.2.10/32", "198.51.100.0/25"}
	pool6 = []string{"::/0", "2001:db8::/32", "2001:db8:1::/48", "2001:db8:1::5/128", "2001:db8:bad::/48", "fe80::/10"}
	ports = []string{"", "", "", "eq 80", "eq 443", "neq 53", "lt 1024", "gt 1023", "range 1000 2000", "range 0 0", "eq 65535", "lt 0"}
)

func randACE(r *rand.Rand, v6 bool) ACE {
	pool := pool4
	if v6 {
		pool = pool6
	}
	pick := func(s []string) string { return s[r.Intn(len(s))] }
	e := ACE{Action: pick([]string{"permit", "deny"}), Source: pick(pool), Destination: pick(pool)}
	if e.Source == pool[0] {
		e.Source = "any"
	}
	switch r.Intn(6) {
	case 0, 1:
		e.Protocol = "tcp"
		e.SourcePort, e.DestPort = pick(ports), pick(ports)
		e.Established = r.Intn(8) == 0
	case 2:
		e.Protocol = "udp"
		e.SourcePort, e.DestPort = pick(ports), pick(ports)
	case 3:
		e.Protocol = "icmp"
		if r.Intn(2) == 0 {
			ty := r.Intn(4)
			e.ICMPType = &ty
			if r.Intn(2) == 0 {
				co := r.Intn(3)
				e.ICMPCode = &co
			}
		}
	case 4:
		e.Protocol = pick([]string{"47", "gre", "50"})
	}
	e.Log = r.Intn(10) == 0
	return e
}

func randPkt(r *rand.Rand, v6 bool) aclPkt {
	pool := pool4
	if v6 {
		pool = pool6
	}
	addr := func() netip.Addr {
		p := netip.MustParsePrefix(pool[r.Intn(len(pool))])
		a := p.Addr().AsSlice()
		// keep the prefix, randomise a little below it
		for i := (p.Bits() + 7) / 8; i < len(a); i++ {
			if r.Intn(3) == 0 {
				a[i] = byte(r.Intn(256))
			}
		}
		x, _ := netip.AddrFromSlice(a)
		return x
	}
	k := aclPkt{V6: v6, Src: addr(), Dst: addr(), SPort: -1, DPort: -1, ICMPType: -1, ICMPCode: -1}
	icmp := 1
	if v6 {
		icmp = 58
	}
	interesting := []int{0, 22, 53, 80, 443, 999, 1000, 1023, 1024, 2000, 2001, 65535}
	switch r.Intn(5) {
	case 0, 1:
		k.Proto = 6
		k.TCPAckRst = r.Intn(2) == 0
	case 2:
		k.Proto = 17
	case 3:
		k.Proto = icmp
		k.ICMPType, k.ICMPCode = r.Intn(5), r.Intn(4)
	default:
		k.Proto = []int{47, 50, 89}[r.Intn(3)]
	}
	if k.Proto == 6 || k.Proto == 17 {
		k.SPort, k.DPort = interesting[r.Intn(len(interesting))], interesting[r.Intn(len(interesting))]
		if k.Proto == 17 && !v6 && k.SPort == 67 && k.DPort == 68 {
			k.DPort = 69
		}
	}
	return k
}

// xdpExpect is what the classifier must decide: the first rule that matches when
// TCP flags are ignored; a rule XDP defers passes the packet on.
func xdpExpect(p *aclProg, k aclPkt) (int, uint64, bool) {
	k.TCPAckRst = true // ignore "established"
	for i := range p.Rules {
		if p.Rules[i].match(k) {
			r := p.Rules[i]
			switch {
			case r.XDPDefer != "":
				return i, xdpPass, true
			case r.Permit:
				return i, xdpPass, false
			}
			return i, xdpDrop, false
		}
	}
	return len(p.Rules), xdpDrop, false
}

func randProg(r *rand.Rand, v6 bool, n int) *aclProg {
	p := &aclProg{Name: "R", V6: v6}
	for range n {
		rule, err := aceRule(randACE(r, v6), v6)
		if err != nil {
			panic(err)
		}
		p.Rules = append(p.Rules, rule)
	}
	if v6 {
		p.Rules = append(p.Rules, ndRules()...)
	}
	return p
}

// TestXDPClassifierMatchesReference runs random lists and packets through the
// reference semantics, the tables, and the generated program in the interpreter.
// It also checks the safety property directly: XDP drops only what the list denies.
func TestXDPClassifierMatchesReference(t *testing.T) {
	t.Parallel()
	r := rand.New(rand.NewSource(1))
	for round := range 60 {
		n := []int{1, 3, 10, 40, 70, 130}[round%6]
		in4, in6 := randProg(r, false, n), randProg(r, true, n)
		if round%5 == 4 {
			in6 = nil
		}
		tb, err := buildXDPTables(in4, in6)
		if err != nil {
			t.Fatal(err)
		}
		x, err := newVMXDP(tb)
		if err != nil {
			t.Fatal(err)
		}
		for range 300 {
			v6 := r.Intn(2) == 0
			k := randPkt(r, v6)
			prog := in4
			if v6 {
				prog = in6
			}
			got, err := x.run(buildFrame(k, pktOpt{}))
			if err != nil {
				t.Fatalf("round %d: %v", round, err)
			}
			if prog == nil {
				if got != xdpPass {
					t.Fatalf("no list for the family, but verdict %d", got)
				}
				continue
			}
			if v6 && k.Proto == 50 {
				// ESP and extension headers are left to nftables
				if got != xdpPass {
					t.Fatalf("IPv6 ESP not deferred")
				}
				continue
			}
			wantRule, want, _ := xdpExpect(prog, k)
			rule, verdict, _ := tb.classify(k)
			if verdict != int(want) || rule != wantRule {
				t.Fatalf("round %d %+v: tables say rule %d verdict %d, want rule %d verdict %d", round, k, rule, verdict, wantRule, want)
			}
			if got != want {
				t.Fatalf("round %d %+v: program %d, want %d (rule %d: %s)", round, k, got, want, wantRule, ruleText(prog, wantRule))
			}
			// the property that matters: a drop is always a deny
			if _, permit := prog.eval(k); got == xdpDrop && permit {
				t.Fatalf("round %d %+v: XDP drops a packet the list permits", round, k)
			}
			k.TCPAckRst = false
			if _, permit := prog.eval(k); got == xdpDrop && permit {
				t.Fatalf("round %d %+v: XDP drops a SYN the list permits", round, k)
			}
		}
	}
}

func ruleText(p *aclProg, i int) string {
	if i >= len(p.Rules) {
		return "implicit deny"
	}
	return p.Rules[i].Text
}

// TestXDPDefersWhatItCannotParse: packets XDP cannot classify exactly as
// nftables does are always passed on, whatever the list says.
func TestXDPDefersWhatItCannotParse(t *testing.T) {
	denyAll := func(v6 bool) *aclProg {
		r, _ := aceRule(ACE{Action: "deny", Source: "any", Destination: "any"}, v6)
		return &aclProg{Name: "D", V6: v6, Rules: []aclRule{r}}
	}
	tb, err := buildXDPTables(denyAll(false), denyAll(true))
	if err != nil {
		t.Fatal(err)
	}
	x, err := newVMXDP(tb)
	if err != nil {
		t.Fatal(err)
	}
	tcp4 := aclPkt{Src: netip.MustParseAddr("10.0.0.1"), Dst: netip.MustParseAddr("10.0.0.2"), Proto: 6, SPort: 1, DPort: 2, ICMPType: -1, ICMPCode: -1}
	tcp6 := tcp4
	tcp6.V6, tcp6.Src, tcp6.Dst = true, netip.MustParseAddr("2001:db8::1"), netip.MustParseAddr("2001:db8::2")
	dhcp := tcp4
	dhcp.Proto, dhcp.SPort, dhcp.DPort = 17, 67, 68
	for _, c := range []struct {
		name string
		k    aclPkt
		o    pktOpt
		stat int
	}{
		{"fragment", tcp4, pktOpt{frag: true}, xdpStatFragment},
		{"vlan tag", tcp4, pktOpt{vlan: true}, xdpStatVLAN},
		{"ipv6 extension header", tcp6, pktOpt{ext: true}, xdpStatExtHdr},
		{"truncated ipv4 header", tcp4, pktOpt{trunc: 30}, xdpStatMalformed},
		{"truncated tcp header", tcp4, pktOpt{trunc: 18}, xdpStatMalformed},
		{"ipv4 length without ports", tcp4, pktOpt{short: 18}, xdpStatMalformed},
		{"truncated ipv6 header", tcp6, pktOpt{trunc: 40}, xdpStatMalformed},
		{"dhcp reply to the client", dhcp, pktOpt{}, xdpStatDHCP},
	} {
		before := x.stat(c.stat)
		got, err := x.run(buildFrame(c.k, c.o))
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if got != xdpPass || x.stat(c.stat) != before+1 {
			t.Errorf("%s: verdict %d, counter %d -> %d", c.name, got, before, x.stat(c.stat))
		}
	}
	// a well-formed packet is dropped and counted
	if got, _ := x.run(buildFrame(tcp4, pktOpt{})); got != xdpDrop || x.stat(xdpStatDeny) != 1 {
		t.Errorf("deny: %d %d", got, x.stat(xdpStatDeny))
	}
	// short frames and ARP
	for _, f := range [][]byte{{1, 2, 3}, append(make([]byte, 12), 0x08, 0x06, 0, 1)} {
		if got, err := x.run(f); err != nil || got != xdpPass {
			t.Errorf("frame %x: %d %v", f, got, err)
		}
	}
	// a malformed IPv4 version or header length
	f := buildFrame(tcp4, pktOpt{})
	f[14] = 0x44
	if got, _ := x.run(f); got != xdpPass {
		t.Error("ihl 4 not deferred")
	}
	f[14] = 0x65
	if got, _ := x.run(f); got != xdpPass {
		t.Error("version 6 in an IPv4 frame not deferred")
	}
}

func TestXDPRuleCounters(t *testing.T) {
	r1, _ := aceRule(ACE{Action: "permit", Protocol: "tcp", Source: "any", Destination: "any", DestPort: "eq 80"}, false)
	r2, _ := aceRule(ACE{Action: "deny", Protocol: "udp", Source: "any", Destination: "any"}, false)
	tb, _ := buildXDPTables(&aclProg{Name: "C", Rules: []aclRule{r1, r2}}, nil)
	x, err := newVMXDP(tb)
	if err != nil {
		t.Fatal(err)
	}
	k := aclPkt{Src: netip.MustParseAddr("1.1.1.1"), Dst: netip.MustParseAddr("2.2.2.2"), Proto: 6, SPort: 5, DPort: 80, ICMPType: -1, ICMPCode: -1}
	f := buildFrame(k, pktOpt{})
	for range 3 {
		x.run(f)
	}
	k.Proto = 17
	x.run(buildFrame(k, pktOpt{}))
	k.Proto = 47
	x.run(buildFrame(k, pktOpt{}))
	cnt := x.vm.maps[vmCnt].arr
	get := func(i int) (uint64, uint64) {
		return binary.NativeEndian.Uint64(cnt[i]), binary.NativeEndian.Uint64(cnt[i][8:])
	}
	if p, b := get(0); p != 3 || b != uint64(3*len(f)) {
		t.Errorf("rule 1: %d packets %d bytes", p, b)
	}
	if p, _ := get(1); p != 1 {
		t.Errorf("rule 2: %d", p)
	}
	if p, _ := get(2); p != 1 {
		t.Errorf("implicit: %d", p)
	}
	if x.stat(xdpStatPermit) != 3 || x.stat(xdpStatDeny) != 1 || x.stat(xdpStatImplicit) != 1 || x.stat(xdpStatDropBytes) == 0 {
		t.Errorf("stats %d %d %d", x.stat(xdpStatPermit), x.stat(xdpStatDeny), x.stat(xdpStatImplicit))
	}
}

func TestXDPScales(t *testing.T) {
	t.Parallel()
	r := rand.New(rand.NewSource(2))
	for _, n := range []int{10, 100, 1000, 10000} {
		p := randProg(r, false, n)
		tb, err := buildXDPTables(p, nil)
		if err != nil {
			t.Fatal(err)
		}
		a := xdpACLProgram(xdpProgSpec{t: tb, lpm: 1, idx: 2, bm: 3, cnt: 4, stats: 5})
		if err := a.validate(); err != nil {
			t.Fatal(err)
		}
		t.Logf("%5d rules: %d words, %d instructions, %d LPM entries, %d bitmaps, %d index entries",
			n, tb.W, len(a.insns), len(tb.LPM), len(tb.BM), len(tb.Idx))
	}
	if _, err := buildXDPTables(randProg(r, false, xdpMaxWords*64+1), nil); err == nil {
		t.Error("too many rules accepted")
	}
}

func TestBPFValidateAndDisassemble(t *testing.T) {
	a := newBPFAsm()
	a.movK(r0, 2)
	a.jK(bpfJEQ, r1, 0, "out")
	a.ldImm64(r2, 0x0101010101010101)
	a.ldx(bpfH, r3, r1, 12)
	a.be(r3, 16)
	a.label("out")
	a.exit()
	if err := a.validate(); err != nil {
		t.Fatal(err)
	}
	d := strings.Join(a.disassemble(), "\n")
	for _, want := range []string{"r0 = 2", "if r1 == 0 goto pc+4 <out>", "r2 = 0x101010101010101 ll", "r3 = *(u16 *)(r1 +12)", "out:", "exit"} {
		if !strings.Contains(d, want) {
			t.Errorf("missing %q in\n%s", want, d)
		}
	}
	for name, f := range map[string]func(*bpfAsm){
		"r10 is read-only":     func(a *bpfAsm) { a.movK(rFP, 1); a.exit() },
		"undefined label":      func(a *bpfAsm) { a.ja("nowhere") },
		"past its last":        func(a *bpfAsm) { a.movK(r0, 1) },
		"no such register":     func(a *bpfAsm) { a.movK(bpfReg(11), 1); a.exit() },
		"lands outside":        func(a *bpfAsm) { a.ja("end"); a.label("end") },
		"64-bit load without ": func(a *bpfAsm) { a.exit(); a.emit(bpfInsn{op: bpfLD | bpfDW | bpfIMM}) },
	} {
		b := newBPFAsm()
		f(b)
		if err := b.validate(); err == nil || !strings.Contains(err.Error(), name) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// ---------------------------------------------------------------------------
// loading and the runtime

type fakeXDP struct {
	name   string
	idx    int
	closed *[]string
}

func (f *fakeXDP) Ifindex() int     { return f.idx }
func (f *fakeXDP) Mode() string     { return "native" }
func (f *fakeXDP) Info() XDPProgram { return XDPProgram{ProgID: 7} }
func (f *fakeXDP) Counters() (map[string]uint64, []uint64PairCount) {
	return map[string]uint64{"denied": 4}, make([]uint64PairCount, 20)
}
func (f *fakeXDP) Close() { *f.closed = append(*f.closed, f.name) }

type accelRig struct {
	attaches []string
	closed   []string
	failNext error
	index    map[string]int
	nft      []string
	nftErr   func(string) error
	devErr   map[string]error
}

func newAccelRig(t *testing.T) *accelRig {
	g := &accelRig{index: map[string]int{"eth0": 2, "eth1": 3}, devErr: map[string]error{}}
	saved := []any{xdpAttachFn, xdpLinkIndex, xdpCleanupFn, runNft, fwLinkPresent, kernelCapsFn, xdpDeviceFn}
	xdpDeviceFn = func(n string, _ int) error { return g.devErr[n] }
	xdpAttachFn = func(p xdpIfPlan, old xdpAttachment) (xdpAttachment, error) {
		if err := g.failNext; err != nil {
			g.failNext = nil
			return nil, err
		}
		g.attaches = append(g.attaches, p.Iface)
		if old != nil {
			old.(*fakeXDP).closed = new([]string) // replaced: not detached
		}
		return &fakeXDP{name: p.Iface, idx: g.index[p.Iface], closed: &g.closed}, nil
	}
	xdpLinkIndex = func(n string) (int, error) {
		if i, ok := g.index[n]; ok {
			return i, nil
		}
		return 0, errors.New("no such device")
	}
	xdpCleanupFn = func(map[string]bool) {}
	runNft = func(s string) error {
		if g.nftErr != nil {
			if err := g.nftErr(s); err != nil {
				return err
			}
		}
		g.nft = append(g.nft, s)
		return nil
	}
	fwLinkPresent = func(n string) bool { _, ok := g.index[n]; return ok }
	kernelCapsFn = func() map[string]string { return map[string]string{} }
	fwAccel = &fwAccelRT{xdp: map[string]*xdpIfState{}, resync: fwAccel.resync}
	t.Cleanup(func() {
		fwAccel.reset()
		xdpAttachFn = saved[0].(func(xdpIfPlan, xdpAttachment) (xdpAttachment, error))
		xdpLinkIndex = saved[1].(func(string) (int, error))
		xdpCleanupFn = saved[2].(func(map[string]bool))
		runNft = saved[3].(func(string) error)
		fwLinkPresent = saved[4].(func(string) bool)
		kernelCapsFn = saved[5].(func() map[string]string)
		xdpDeviceFn = saved[6].(func(string, int) error)
	})
	return g
}

const accelBase = `router-id 1.1.1.1
ip access-list extended IN
 deny tcp any any eq 23
 permit ip any any
interface eth0
 ip address 192.0.2.1/24
 ip access-group IN in
 firewall acceleration flowtable
 firewall acceleration xdp
interface eth1
 ip address 10.1.0.1/24
 firewall acceleration flowtable
firewall
 acceleration flowtable hardware-offload
 acceleration xdp
`

func TestAccelFallsBackToNftables(t *testing.T) {
	g := newAccelRig(t)
	// the devices refuse hardware offload, then the kernel the flowtable itself
	g.nftErr = func(s string) error {
		if strings.Contains(s, "flags offload") {
			return errors.New("Operation not supported")
		}
		if strings.Contains(s, "flowtable ft") {
			return errors.New("No such file or directory")
		}
		return nil
	}
	c := aclConfig(t, accelBase)
	if err := syncFirewall(c); err != nil {
		t.Fatal(err)
	}
	if len(g.nft) != 1 || strings.Contains(g.nft[0], "flowtable") || !strings.Contains(g.nft[0], "jump acl0") {
		t.Fatalf("loaded %q", g.nft)
	}
	st := fwAccel.status(false)
	if len(st.Errors) != 3 || !strings.Contains(st.Errors[0].Message, "hardware offload") || !strings.Contains(st.FT.Note, "refused") {
		t.Errorf("errors %+v note %q", st.Errors, st.FT.Note)
	}
	if !slices.Equal(st.Backends, []string{"nftables", "xdp (1 interface(s))"}) {
		t.Errorf("backends %v", st.Backends)
	}
	// only hardware offload refused: a software flowtable
	g.nft = nil
	g.nftErr = func(s string) error {
		if strings.Contains(s, "flags offload") {
			return errors.New("Operation not supported")
		}
		return nil
	}
	if err := syncFirewall(aclConfig(t, accelBase+" mss-clamp\n")); err != nil {
		t.Fatal(err)
	}
	if len(g.nft) != 1 || !strings.Contains(g.nft[0], "flowtable ft") || strings.Contains(g.nft[0], "flags offload") {
		t.Errorf("loaded %q", g.nft)
	}
	if st := fwAccel.status(false); !slices.Contains(st.Backends, "flowtable (software)") {
		t.Errorf("backends %v", st.Backends)
	}
	// a ruleset error is returned, not hidden by the fallbacks
	g.nftErr = func(string) error { return errors.New("syntax error") }
	if err := syncFirewall(aclConfig(t, accelBase+" mss-clamp\n input-policy drop\n")); err == nil {
		t.Error("a refused ruleset was accepted")
	}
}

// A VLAN on an interface that runs a program: the watcher detaches it, reports
// the reason once, and attaches again when the VLAN is gone. A failure that is
// not about the device is not retried every pass.
func TestAccelXDPUpperDevice(t *testing.T) {
	g := newAccelRig(t)
	if err := syncFirewall(aclConfig(t, accelBase)); err != nil {
		t.Fatal(err)
	}
	g.devErr["eth0"] = errors.New("has the upper device eth0.100 (VLAN, macvlan or similar)")
	fwAccel.check()
	fwAccel.check()
	if s := fwAccel.xdp["eth0"]; s.att != nil || !slices.Equal(g.closed, []string{"eth0"}) {
		t.Fatalf("still attached: %+v closed %v", s, g.closed)
	}
	st := fwAccel.status(false)
	if len(st.Errors) != 1 || !strings.Contains(st.Interfaces[0].Reason, "upper device eth0.100") {
		t.Errorf("errors %+v reason %q", st.Errors, st.Interfaces[0].Reason)
	}
	delete(g.devErr, "eth0")
	fwAccel.check()
	if s := fwAccel.xdp["eth0"]; s.att == nil || len(g.attaches) != 2 {
		t.Fatalf("not reattached: %+v %v", s, g.attaches)
	}
	// the driver refuses: recorded once, not retried until something changes
	g.failNext = errors.New("native: operation not supported")
	if err := syncFirewall(aclConfig(t, strings.Replace(accelBase, "eq 23", "eq 24", 1))); err != nil {
		t.Fatal(err)
	}
	n := len(g.attaches)
	fwAccel.check()
	fwAccel.check()
	if len(g.attaches) != n || len(fwAccel.status(false).Errors) != 2 {
		t.Errorf("retried: %v errors %+v", g.attaches, fwAccel.status(false).Errors)
	}
	// after a while it is tried again; the same failure is not recorded twice, and a
	// transient one clears
	saved := xdpRetryAfter
	xdpRetryAfter = 0
	defer func() { xdpRetryAfter = saved }()
	g.failNext = errors.New("native: operation not supported")
	fwAccel.check()
	if len(fwAccel.status(false).Errors) != 2 || fwAccel.xdp["eth0"].att != nil {
		t.Errorf("same failure again: errors %+v", fwAccel.status(false).Errors)
	}
	fwAccel.check()
	if fwAccel.xdp["eth0"].att == nil || len(g.attaches) != n+1 {
		t.Errorf("not attached after the failure cleared: %v", g.attaches)
	}
}

func TestAccelXDPIncremental(t *testing.T) {
	g := newAccelRig(t)
	c := aclConfig(t, accelBase)
	if err := syncFirewall(c); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(g.attaches, []string{"eth0"}) {
		t.Fatalf("attaches %v", g.attaches)
	}
	// a change elsewhere in the firewall keeps the program
	if err := syncFirewall(aclConfig(t, accelBase+" mss-clamp\n")); err != nil {
		t.Fatal(err)
	}
	if len(g.attaches) != 1 || len(g.closed) != 0 {
		t.Errorf("unchanged list reloaded: %v closed %v", g.attaches, g.closed)
	}
	// a changed list replaces it
	changed := strings.Replace(accelBase, "eq 23", "eq 2323", 1)
	if err := syncFirewall(aclConfig(t, changed)); err != nil {
		t.Fatal(err)
	}
	if len(g.attaches) != 2 || len(g.closed) != 0 {
		t.Errorf("changed list: attaches %v closed %v", g.attaches, g.closed)
	}
	// a failure to update detaches the old program: never an older list
	g.failNext = errors.New("bpf program load: permission denied: verifier log")
	if err := syncFirewall(aclConfig(t, accelBase)); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(g.closed, []string{"eth0"}) {
		t.Errorf("closed %v", g.closed)
	}
	st := fwAccel.status(false)
	if st.Errors[len(st.Errors)-1].Area != "verifier" || st.Interfaces[0].XDP != "fallback" {
		t.Errorf("status %+v", st)
	}
	// the watcher retries: the device is recreated with a new index
	g.index["eth0"] = 9
	fwAccel.check()
	if len(g.attaches) != 3 || fwAccel.xdp["eth0"].att == nil || fwAccel.xdp["eth0"].att.Ifindex() != 9 {
		t.Errorf("not reattached: %v", g.attaches)
	}
	// the device disappears: detached and waiting
	delete(g.index, "eth0")
	fwAccel.check()
	if s := fwAccel.xdp["eth0"]; s.att != nil || !strings.Contains(s.err, "not present") {
		t.Errorf("state %+v", s)
	}
	// removing the firewall detaches everything
	g.index["eth0"] = 2
	fwAccel.check()
	g.closed = nil
	if err := syncFirewall(&Config{}); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(g.closed, []string{"eth0"}) || len(fwAccel.xdp) != 0 {
		t.Errorf("closed %v", g.closed)
	}
}

func TestAccelFlowtableFollowsDevices(t *testing.T) {
	g := newAccelRig(t)
	delete(g.index, "eth1")
	if err := syncFirewall(aclConfig(t, accelBase)); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(g.nft[0], `devices = { "eth0" };`) {
		t.Fatalf("eth1 is missing, eth0 alone is a member: %s", g.nft[0])
	}
	g.index["eth1"] = 3
	fwAccel.check() // eth1 appeared: the ruleset is reloaded with it
	if len(g.nft) != 2 || !strings.Contains(g.nft[1], `devices = { "eth0", "eth1" }`) {
		t.Errorf("not reloaded: %d %q", len(g.nft), g.nft[len(g.nft)-1])
	}
	// eth1 is deleted and created again under the same name: reloaded to rejoin
	g.index["eth1"] = 30
	fwAccel.check()
	if len(g.nft) != 3 {
		t.Errorf("a recreated member was not added back: %d loads", len(g.nft))
	}
	fwAccel.check()
	if len(g.nft) != 3 {
		t.Errorf("reloaded without a change: %d loads", len(g.nft))
	}
	st := fwAccel.status(false)
	var lines []string
	for _, i := range st.Interfaces {
		lines = append(lines, fmt.Sprintf("%s %s %s", i.Name, i.Flowtable, i.XDP))
	}
	if !slices.Equal(lines, []string{"eth0 member native", "eth1 member -"}) {
		t.Errorf("%q", lines)
	}
}

func TestCTFlowParse(t *testing.T) {
	tuple := func(src, dst string, sp, dp uint16) []byte {
		var ip, pr []byte
		ip = rtattr(ip, ctaIPv4Src, netip.MustParseAddr(src).AsSlice())
		ip = rtattr(ip, ctaIPv4Dst, netip.MustParseAddr(dst).AsSlice())
		pr = rtattr(pr, ctaProtoNum, []byte{6})
		pr = rtattr(pr, ctaProtoSrcPort, binary.BigEndian.AppendUint16(nil, sp))
		pr = rtattr(pr, ctaProtoDstPort, binary.BigEndian.AppendUint16(nil, dp))
		var b []byte
		b = rtattr(b, ctaTupleIP|0x8000, ip)
		return rtattr(b, ctaTupleProto|0x8000, pr)
	}
	cnt := func(p, b uint64) []byte {
		var x []byte
		x = rtattr(x, 1, binary.BigEndian.AppendUint64(nil, p))
		return rtattr(x, 2, binary.BigEndian.AppendUint64(nil, b))
	}
	msg := func(status uint32) []byte {
		m := []byte{2, 0, 0, 0}
		m = rtattr(m, ctaTupleOrig|0x8000, tuple("10.1.0.2", "198.51.100.7", 40000, 443))
		m = rtattr(m, ctaTupleReply|0x8000, tuple("198.51.100.7", "192.0.2.1", 443, 40000))
		m = rtattr(m, ctaStatus, binary.BigEndian.AppendUint32(nil, status))
		m = rtattr(m, ctaCountersOrig|0x8000, cnt(10, 1000))
		return rtattr(m, ctaCountersRepl|0x8000, cnt(5, 500))
	}
	e, ok := parseCTFlow(msg(ipsOffload | ipsHWOffload | 0x8))
	want := FlowEntry{Proto: "tcp", Original: "10.1.0.2:40000 -> 198.51.100.7:443", Reply: "198.51.100.7:443 -> 192.0.2.1:40000", Hardware: true, Packets: 15, Bytes: 1500}
	if !ok || e != want {
		t.Errorf("%+v %v", e, ok)
	}
	if _, ok := parseCTFlow(msg(0x8)); ok {
		t.Error("a connection that is not offloaded was listed")
	}
}
