package main

import (
	"encoding/binary"
	"net"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// ---------------------------------------------------------------- DHCP server

type fakeClock struct{ t time.Time }

func (c *fakeClock) now() time.Time      { return c.t }
func (c *fakeClock) add(d time.Duration) { c.t = c.t.Add(d) }
func newClock() *fakeClock               { return &fakeClock{t: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)} }
func mustMAC(s string) net.HardwareAddr  { m, _ := net.ParseMAC(s); return m }
func ip4(s string) []byte                { a := netip.MustParseAddr(s).As4(); return a[:] }

func testPool(t *testing.T, clk *fakeClock, mod func(*DHCPIfaceConf)) *dhcpPool {
	t.Helper()
	c := DHCPIfaceConf{Name: "lan1", RangeStart: "10.50.0.100", RangeEnd: "10.50.0.102", DNS: []string{"10.50.0.1"},
		Domain: "lan", LeaseTime: 3600}
	if mod != nil {
		mod(&c)
	}
	p, err := newDHCPPool(c, netip.MustParseAddr("10.50.0.1"), netip.MustParsePrefix("10.50.0.0/24"))
	if err != nil {
		t.Fatal(err)
	}
	p.now = clk.now
	return p
}

func clientMsg(typ uint8, mac string, xid uint32, opts map[uint8][]byte) *dhcpPacket {
	p := &dhcpPacket{Op: 1, XID: xid, CHAddr: mustMAC(mac)}
	p.setOpt(optMsgType, []byte{typ})
	for k, v := range opts {
		p.setOpt(k, v)
	}
	// through the wire format, as the server sees it
	q, err := parseDHCP(p.encode())
	if err != nil {
		panic(err)
	}
	return q
}

func dora(t *testing.T, p *dhcpPool, mac, host string) netip.Addr {
	t.Helper()
	offer := p.handle(clientMsg(dhcpDiscover, mac, 1, map[uint8][]byte{optHostname: []byte(host)}))
	if offer == nil || offer.msgType() != dhcpOffer {
		t.Fatalf("no OFFER for %s", mac)
	}
	ack := p.handle(clientMsg(dhcpRequest, mac, 1, map[uint8][]byte{optRequested: ip4(offer.YIAddr.String()),
		optServerID: ip4("10.50.0.1"), optHostname: []byte(host)}))
	if ack == nil || ack.msgType() != dhcpAck || ack.YIAddr != offer.YIAddr {
		t.Fatalf("no ACK for %s: %+v", mac, ack)
	}
	return ack.YIAddr
}

func TestDHCPDORA(t *testing.T) {
	clk := newClock()
	p := testPool(t, clk, nil)
	offer := p.handle(clientMsg(dhcpDiscover, "02:00:00:00:00:01", 7, nil))
	if offer.YIAddr != netip.MustParseAddr("10.50.0.100") || offer.XID != 7 || offer.Op != 2 {
		t.Fatalf("offer %+v", offer)
	}
	checks := map[uint8][]byte{
		optSubnetMask: ip4("255.255.255.0"), optRouter: ip4("10.50.0.1"), optDNS: ip4("10.50.0.1"),
		optServerID: ip4("10.50.0.1"), optDomain: []byte("lan"),
		optLeaseTime: binary.BigEndian.AppendUint32(nil, 3600), optT1: binary.BigEndian.AppendUint32(nil, 1800),
		optT2: binary.BigEndian.AppendUint32(nil, 3150),
	}
	for code, want := range checks {
		if !bytesEqual(offer.Options[code], want) {
			t.Errorf("option %d = %v, want %v", code, offer.Options[code], want)
		}
	}
	a := dora(t, p, "02:00:00:00:00:01", "laptop")
	if a != offer.YIAddr {
		t.Fatalf("ack %s != offer %s", a, offer.YIAddr)
	}
	// a second client gets the next address; the first keeps its own on re-discover
	if b := dora(t, p, "02:00:00:00:00:02", ""); b != netip.MustParseAddr("10.50.0.101") {
		t.Fatalf("second client got %s", b)
	}
	if again := dora(t, p, "02:00:00:00:00:01", "laptop"); again != a {
		t.Fatalf("existing client moved from %s to %s", a, again)
	}
}

func TestDHCPRenewNakRelease(t *testing.T) {
	clk := newClock()
	p := testPool(t, clk, nil)
	a := dora(t, p, "02:00:00:00:00:01", "")
	// RENEWING: ciaddr set, no requested-IP / server-id
	renew := clientMsg(dhcpRequest, "02:00:00:00:00:01", 9, nil)
	renew.CIAddr = a
	clk.add(30 * time.Minute)
	if r := p.handle(renew); r == nil || r.msgType() != dhcpAck || r.YIAddr != a {
		t.Fatalf("renew: %+v", r)
	}
	if got := p.leases[a].Expiry; !got.Equal(clk.t.Add(time.Hour)) {
		t.Fatalf("lease not extended: %v", got)
	}
	// another client asking for that address is refused
	steal := clientMsg(dhcpRequest, "02:00:00:00:00:09", 3, map[uint8][]byte{optRequested: a.AsSlice()})
	if r := p.handle(steal); r == nil || r.msgType() != dhcpNak {
		t.Fatalf("expected NAK, got %+v", r)
	}
	// out of range request is refused
	oor := clientMsg(dhcpRequest, "02:00:00:00:00:09", 3, map[uint8][]byte{optRequested: ip4("10.50.0.50")})
	if r := p.handle(oor); r.msgType() != dhcpNak || r.YIAddr.IsValid() && !r.YIAddr.IsUnspecified() {
		t.Fatalf("expected NAK without yiaddr, got %+v", r)
	}
	// request for a different server drops nothing of ours but is silent
	other := clientMsg(dhcpRequest, "02:00:00:00:00:01", 4, map[uint8][]byte{optServerID: ip4("10.50.0.254"), optRequested: a.AsSlice()})
	if r := p.handle(other); r != nil {
		t.Fatalf("reply to a request for another server: %+v", r)
	}
	rel := clientMsg(dhcpRelease, "02:00:00:00:00:01", 5, nil)
	rel.CIAddr = a
	p.handle(rel)
	if _, ok := p.leases[a]; ok {
		t.Fatal("lease not released")
	}
}

func TestDHCPStaticExhaustDecline(t *testing.T) {
	clk := newClock()
	p := testPool(t, clk, func(c *DHCPIfaceConf) {
		c.Static = []DHCPStaticConf{{MAC: "02:00:00:00:00:aa", IP: "10.50.0.10"}, {MAC: "02:00:00:00:00:bb", IP: "10.50.0.101"}}
	})
	if a := dora(t, p, "02:00:00:00:00:aa", "nas"); a != netip.MustParseAddr("10.50.0.10") {
		t.Fatalf("static binding got %s", a)
	}
	if !p.leases[netip.MustParseAddr("10.50.0.10")].Static {
		t.Fatal("lease not marked static")
	}
	// a static client may not take another address
	r := p.handle(clientMsg(dhcpRequest, "02:00:00:00:00:aa", 2, map[uint8][]byte{optRequested: ip4("10.50.0.100")}))
	if r.msgType() != dhcpNak {
		t.Fatalf("static client got %v for a dynamic address", r.msgType())
	}
	// .101 is reserved for bb: dynamic clients get .100 and .102, then the pool is exhausted
	if a := dora(t, p, "02:00:00:00:00:01", ""); a.String() != "10.50.0.100" {
		t.Fatal(a)
	}
	// client 2 declines .102 (conflict): it is quarantined
	offer := p.handle(clientMsg(dhcpDiscover, "02:00:00:00:00:02", 3, nil))
	if offer.YIAddr.String() != "10.50.0.102" {
		t.Fatalf("offer %s", offer.YIAddr)
	}
	p.handle(clientMsg(dhcpDecline, "02:00:00:00:00:02", 3, map[uint8][]byte{optRequested: ip4("10.50.0.102")}))
	if r := p.handle(clientMsg(dhcpDiscover, "02:00:00:00:00:03", 4, nil)); r != nil {
		t.Fatalf("pool should be exhausted, got offer %s", r.YIAddr)
	}
	// once the quarantine and the tentative offer expire the address is reusable
	clk.add(11 * time.Minute)
	if r := p.handle(clientMsg(dhcpDiscover, "02:00:00:00:00:03", 5, nil)); r == nil || r.YIAddr.String() != "10.50.0.102" {
		t.Fatalf("expired quarantine not reused: %+v", r)
	}
}

func TestDHCPInformAndCodec(t *testing.T) {
	p := testPool(t, newClock(), nil)
	inf := clientMsg(dhcpInform, "02:00:00:00:00:01", 11, nil)
	inf.CIAddr = netip.MustParseAddr("10.50.0.77")
	r := p.handle(inf)
	if r.msgType() != dhcpAck || r.Options[optLeaseTime] != nil {
		t.Fatalf("INFORM reply must be an ACK without lease time: %+v", r.Options)
	}
	if b := r.encode(); len(b) < 300 {
		t.Fatalf("reply shorter than the BOOTP minimum: %d", len(b))
	}
	// long options are split and concatenated (RFC 3396)
	long := strings.Repeat("x", 600)
	q := &dhcpPacket{Op: 1, XID: 1, CHAddr: mustMAC("02:00:00:00:00:01")}
	q.setOpt(optDomain, []byte(long))
	back, err := parseDHCP(q.encode())
	if err != nil || string(back.Options[optDomain]) != long {
		t.Fatalf("long option round trip failed: %v", err)
	}
	if _, err := parseDHCP(make([]byte, 100)); err == nil {
		t.Fatal("short packet accepted")
	}
	if _, err := newDHCPPool(DHCPIfaceConf{Name: "x", RangeStart: "10.0.0.5", RangeEnd: "10.0.0.1"}, netip.MustParseAddr("10.0.0.1"),
		netip.MustParsePrefix("10.0.0.0/24")); err == nil {
		t.Fatal("reversed range accepted")
	}
	if _, err := newDHCPPool(DHCPIfaceConf{Name: "x", RangeStart: "10.0.1.5", RangeEnd: "10.0.1.9"}, netip.MustParseAddr("10.0.0.1"),
		netip.MustParsePrefix("10.0.0.0/24")); err == nil {
		t.Fatal("range outside subnet accepted")
	}
}

func TestDHCPLeasePersistenceAndHosts(t *testing.T) {
	clk := newClock()
	cfg := &DHCPConfig{LeasesFile: filepath.Join(t.TempDir(), "sub", "leases.json")}
	d := &DHCPServer{cfg: cfg, log: discardLogger(), dirty: make(chan struct{}, 1), pools: []*dhcpPool{testPool(t, clk, nil)}}
	d.attach()
	a := dora(t, d.pools[0], "02:00:00:00:00:01", "Laptop.home")
	select {
	case <-d.dirty:
	default:
		t.Fatal("ACK did not mark the lease database dirty")
	}
	d.pools[0].handle(clientMsg(dhcpDiscover, "02:00:00:00:00:02", 2, nil)) // offered only: not persisted
	if err := d.save(cfg.LeasesFile); err != nil {
		t.Fatal(err)
	}
	if h := d.Hosts(); h["Laptop.home"] != a || len(h) != 1 {
		t.Fatalf("hosts %v", h)
	}
	// a fresh server restores the binding
	d2 := &DHCPServer{cfg: cfg, log: discardLogger(), dirty: make(chan struct{}, 1), pools: []*dhcpPool{testPool(t, clk, nil)}}
	n, err := d2.load(cfg.LeasesFile)
	if err != nil || n != 1 {
		t.Fatalf("restored %d leases, err %v", n, err)
	}
	if l := d2.pools[0].leases[a]; l == nil || l.MAC != "02:00:00:00:00:01" || l.Hostname != "Laptop.home" {
		t.Fatalf("restored lease %+v", l)
	}
	// expired leases are not restored
	clk.add(2 * time.Hour)
	d3 := &DHCPServer{cfg: cfg, log: discardLogger(), pools: []*dhcpPool{testPool(t, clk, nil)}}
	if n, _ := d3.load(cfg.LeasesFile); n != 0 {
		t.Fatalf("restored %d expired leases", n)
	}
}

// ---------------------------------------------------------------- Router Advertisements

type raOpt struct {
	typ  byte
	data []byte
}

func parseRAOpts(t *testing.T, b []byte) []raOpt {
	t.Helper()
	var out []raOpt
	o := b[16:]
	for len(o) > 0 {
		if len(o) < 2 || o[1] == 0 || len(o) < int(o[1])*8 {
			t.Fatalf("malformed option at %x", o)
		}
		out = append(out, raOpt{o[0], o[2 : int(o[1])*8]})
		o = o[int(o[1])*8:]
	}
	return out
}

func testRA() *raIface {
	return &raIface{
		cfg: RAIfaceConf{Name: "lan1", Other: true},
		ifc: &ifaceInfo{Name: "lan1", MAC: mustMAC("02:11:22:33:44:55"),
			Addr6: []netip.Prefix{netip.MustParsePrefix("2001:db8:50::1/64")}},
		prefixes: []netip.Prefix{netip.MustParsePrefix("2001:db8:50::/64")},
		rdnss:    []netip.Addr{netip.MustParseAddr("2001:db8::53")},
		interval: 200 * time.Second, lifetime: 600, mtu: 1480,
	}
}

func TestRAPacket(t *testing.T) {
	b := testRA().buildRA()
	if b[0] != 134 || b[1] != 0 || b[4] != 64 || b[5] != 0x40 {
		t.Fatalf("header %x", b[:8])
	}
	if lt := binary.BigEndian.Uint16(b[6:]); lt != 600 {
		t.Fatalf("router lifetime %d", lt)
	}
	opts := parseRAOpts(t, b)
	if len(opts) != 4 {
		t.Fatalf("want SLLA, MTU, PIO, RDNSS; got %d options", len(opts))
	}
	if opts[0].typ != 1 || net.HardwareAddr(opts[0].data).String() != "02:11:22:33:44:55" {
		t.Errorf("SLLA %+v", opts[0])
	}
	if opts[1].typ != 5 || binary.BigEndian.Uint32(opts[1].data[2:]) != 1480 {
		t.Errorf("MTU %+v", opts[1])
	}
	pio := opts[2].data
	if opts[2].typ != 3 || pio[0] != 64 || pio[1] != 0xc0 || binary.BigEndian.Uint32(pio[2:]) != 2592000 ||
		binary.BigEndian.Uint32(pio[6:]) != 604800 || netip.AddrFrom16([16]byte(pio[14:30])).String() != "2001:db8:50::" {
		t.Errorf("prefix information %x", pio)
	}
	rd := opts[3].data
	if opts[3].typ != 25 || binary.BigEndian.Uint32(rd[2:]) != 600 || netip.AddrFrom16([16]byte(rd[6:22])).String() != "2001:db8::53" {
		t.Errorf("RDNSS %x", rd)
	}
}

func TestRADynamicPrefixes(t *testing.T) {
	r := testRA()
	r.rdnss, r.mtu = nil, 0
	r.cfg.RDNSSSelf = true
	now := time.Now()
	pd := netip.MustParsePrefix("2001:db8:aa00:1::/64")
	r.setDynamic(pd, time.Hour, 30*time.Minute, now)
	b := r.buildRAAt(now.Add(10 * time.Minute))
	opts := parseRAOpts(t, b)
	var pios [][]byte
	var rdnss []string
	for _, o := range opts {
		switch o.typ {
		case 3:
			pios = append(pios, o.data)
		case 25:
			for d := o.data[6:]; len(d) >= 16; d = d[16:] {
				rdnss = append(rdnss, netip.AddrFrom16([16]byte(d[:16])).String())
			}
		}
	}
	if len(pios) != 2 {
		t.Fatalf("want static + delegated prefix, got %d", len(pios))
	}
	if v, p := binary.BigEndian.Uint32(pios[1][2:]), binary.BigEndian.Uint32(pios[1][6:]); v != 3000 || p != 1200 {
		t.Fatalf("delegated lifetimes must count down: valid %d preferred %d", v, p)
	}
	if strings.Join(rdnss, ",") != "2001:db8:50::1,2001:db8:aa00:1::1" {
		t.Fatalf("rdnss_self addresses %v", rdnss)
	}
	// withdrawal: advertised with lifetime 0 three times, then gone
	r.setDynamic(pd, 0, 0, now)
	for i := 0; i < 3; i++ {
		opts := parseRAOpts(t, r.buildRAAt(now))
		found := false
		for _, o := range opts {
			if o.typ == 3 && netip.AddrFrom16([16]byte(o.data[14:30])) == pd.Addr() {
				found = true
				if binary.BigEndian.Uint32(o.data[2:]) != 0 || binary.BigEndian.Uint32(o.data[6:]) != 0 {
					t.Fatal("withdrawn prefix must have zero lifetimes")
				}
			}
		}
		if !found {
			t.Fatalf("withdrawn prefix missing from RA %d", i+1)
		}
	}
	if len(r.dynamic) != 0 {
		t.Fatal("withdrawn prefix not removed after 3 RAs")
	}
	// the setDynamic hook wakes the periodic sender
	r.kick = make(chan struct{}, 1)
	r.setDynamic(pd, time.Hour, time.Hour, now)
	select {
	case <-r.kick:
	default:
		t.Fatal("prefix change did not trigger an immediate RA")
	}
}

// ---------------------------------------------------------------- firewall

func TestFirewallCompile(t *testing.T) {
	c := &FirewallConfig{
		InputPolicy: "drop", ForwardPolicy: "drop", MSSClamp: true,
		LAN: []string{"lan1"}, WAN: []string{"eth0"},
		Rules: []FWRule{
			{Chain: "input", Action: "accept", In: "eth0", Proto: "tcp", DPort: "22", Comment: "ssh"},
			{Action: "drop", In: "lan1", Dst: "192.168.2.0/24"},
			{Action: "reject", Src: "2001:db8::/32", Proto: "udp", DPort: "1000-2000"},
		},
		AccessLists:  []AccessList{{Name: "1", Entries: []ACLEntry{{"permit", "10.50.0.0/24"}}}},
		SourceNAT:    []SourceNAT{{List: "1", Interface: "eth0"}},
		PortForwards: []StaticNAT{{In: "eth0", Proto: "tcp", DPort: 8080, To: "10.50.0.10:80"}},
	}
	s, err := compileFirewall(c)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		"table inet bgprouter {}\ndelete table inet bgprouter\n", // idempotent atomic replace
		"type filter hook input priority filter; policy drop;",
		"type filter hook forward priority filter; policy drop;",
		"ct state established ct direction reply accept",
		`iifname "lo" accept`,
		`iifname "eth0" tcp dport 22 counter accept comment "ssh"`,
		`iifname "lan1" ip daddr 192.168.2.0/24 counter drop`,
		`ip6 saddr 2001:db8::/32 udp dport 1000-2000 counter reject`,
		`iifname { "lan1" } counter accept comment "lan"`,
		`iifname { "eth0" } udp dport { 68, 546 } counter accept comment "dhcp client"`,
		`iifname { "eth0" } counter drop comment "wan"`,
		"tcp flags syn tcp option maxseg size set rt mtu",
		`iifname { "eth0" } meta nfproto ipv4 ct status dnat counter accept`,
		`iifname "eth0" fib daddr . iif type local tcp dport 8080 counter dnat to 10.50.0.10:80 comment "static 1 in"`,
		`ip saddr 10.50.0.0/24 counter masquerade comment "list 1 out"`,
		`iifname { "lan1" } oifname "eth0" jump list_1`,
	}
	for _, w := range want {
		if !strings.Contains(s, w) {
			t.Errorf("ruleset missing %q", w)
		}
	}
	// user rules come before the zone drop, MSS clamping before everything in forward
	if strings.Index(s, `tcp dport 22 counter accept`) > strings.Index(s, `counter drop comment "wan"`) {
		t.Error("user input rule placed after the WAN drop")
	}
	fwd := s[strings.Index(s, "chain forward"):]
	if strings.Index(fwd, "maxseg") > strings.Index(fwd, "ct state") {
		t.Error("MSS clamp must precede the established shortcut")
	}
	if strings.Count(s, "{") != strings.Count(s, "}") {
		t.Error("unbalanced braces")
	}
}

func TestFirewallRejectsBadInput(t *testing.T) {
	bad := []FirewallConfig{
		{InputPolicy: "maybe"},
		{Rules: []FWRule{{Action: "accept", In: `eth0" accept; flush ruleset; #`}}},
		{Rules: []FWRule{{Action: "accept", DPort: "22"}}},
		{Rules: []FWRule{{Action: "accept", Proto: "tcp", DPort: "70000"}}},
		{Rules: []FWRule{{Action: "accept", Proto: "gre", DPort: "47"}}},
		{Rules: []FWRule{{Action: "allow"}}},
		{Rules: []FWRule{{Chain: "prerouting", Action: "accept"}}},
		{Rules: []FWRule{{Action: "accept", Src: "10.0.0.0/33"}}},
		{PortForwards: []StaticNAT{{Proto: "tcp", DPort: 80, To: "10.0.0.1"}}},
		{PortForwards: []StaticNAT{{Proto: "icmp", DPort: 80, To: "10.0.0.1:80"}}},
		{PortForwards: []StaticNAT{{Proto: "tcp", DPort: 80, To: "[fe80::1]:80"}}},
		{Rules: []FWRule{{Action: "accept", Src: "10.0.0.0/24", Dst: "2001:db8::/64"}}},
		{Rules: []FWRule{{Action: "accept", Src: "10.0.0.0/24", Proto: "icmpv6"}}},
		{Rules: []FWRule{{Action: "accept", Dst: "2001:db8::/64", Proto: "icmp"}}},
		{WAN: []string{"a very long interface name"}},
		{LAN: []string{"lan;1"}},
	}
	for i, c := range bad {
		if _, err := compileFirewall(&c); err == nil {
			t.Errorf("case %d accepted: %+v", i, c)
		}
	}
}

func TestValidIfnameAllowList(t *testing.T) {
	for _, ok := range []string{"eth0", "eth0.100", "wg-mesh", "br_lan", "nat64-red", "Loopback0", "123456789012345"} {
		if err := validIfname(ok); err != nil {
			t.Errorf("%q refused: %v", ok, err)
		}
	}
	for _, bad := range []string{"", ".", "..", "1234567890123456", "eth0\n", "a#b", "a/b", "eth0:1", "a b", "a\"b",
		"a;b", "a{b", "a\\b", "a$b", "a*", "eth\x00", "é"} {
		if validIfname(bad) == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

// Only the client an address was offered or leased to may decline it, and only to us.
func TestDHCPDeclineOnlyOwnAddress(t *testing.T) {
	p := testPool(t, newClock(), func(c *DHCPIfaceConf) {
		c.Static = []DHCPStaticConf{{MAC: "02:00:00:00:00:aa", IP: "10.50.0.10"}}
	})
	a := dora(t, p, "02:00:00:00:00:01", "")
	dora(t, p, "02:00:00:00:00:aa", "")
	decline := func(mac string, addr string, sid string) {
		opts := map[uint8][]byte{optRequested: ip4(addr)}
		if sid != "" {
			opts[optServerID] = ip4(sid)
		}
		if r := p.handle(clientMsg(dhcpDecline, mac, 7, opts)); r != nil {
			t.Fatalf("a reply to DECLINE: %+v", r)
		}
	}
	decline("02:00:00:00:00:09", a.String(), "")            // someone else's lease
	decline("02:00:00:00:00:09", "10.50.0.10", "")          // someone's static binding
	decline("02:00:00:00:00:aa", "10.50.0.10", "")          // a static binding, by its owner
	decline("02:00:00:00:00:09", "10.50.0.101", "")         // a free address
	decline("02:00:00:00:00:01", a.String(), "10.50.0.254") // to another server
	if l := p.leases[a]; l == nil || l.MAC != "02:00:00:00:00:01" {
		t.Fatalf("lease taken by a DECLINE that was not the client's: %+v", l)
	}
	if l := p.leases[netip.MustParseAddr("10.50.0.10")]; l == nil || !l.Static {
		t.Fatalf("static lease: %+v", l)
	}
	if _, ok := p.leases[netip.MustParseAddr("10.50.0.101")]; ok {
		t.Fatal("a free address was quarantined")
	}
	decline("02:00:00:00:00:01", a.String(), "10.50.0.1") // the client's own, to us
	if l := p.leases[a]; l == nil || l.MAC != "declined" {
		t.Fatalf("the client's own DECLINE was not applied: %+v", l)
	}
}

// A relayed message for a network without a pool is not answered, and replies go to a
// ciaddr only on the subnet.
func TestDHCPNoRelayNoOffSubnetUnicast(t *testing.T) {
	p := testPool(t, newClock(), nil)
	d := &DHCPServer{cfg: &DHCPConfig{}, log: discardLogger(), dirty: make(chan struct{}, 1), pools: []*dhcpPool{p},
		byIf: map[string][]dhcpLink{"lan1": {{p, p.serverIP}}}, local: map[netip.Addr]bool{p.serverIP: true}}
	d.stats = DHCPStats{Received: map[string]uint64{}, Sent: map[string]uint64{}}
	relayed := clientMsg(dhcpDiscover, "02:00:00:00:00:01", 1, nil)
	relayed.GIAddr = netip.MustParseAddr("198.51.100.7")
	if r, _, _ := d.process(relayed, dhcpIn{ifname: "lan1", dst: netip.MustParseAddr("10.50.0.1")}); r != nil {
		t.Fatalf("relayed DISCOVER answered: %+v", r)
	}
	if len(p.leases) != 0 {
		t.Fatal("a relayed DISCOVER took an address")
	}
	inf := clientMsg(dhcpInform, "02:00:00:00:00:01", 2, nil)
	for ci, want := range map[string]string{"10.50.0.77": "10.50.0.77", "203.0.113.9": "255.255.255.255"} {
		inf.CIAddr = netip.MustParseAddr(ci)
		r := p.handle(inf)
		if got := replyDest(inf, r, p.prefix).IP.String(); got != want {
			t.Errorf("ciaddr %s: reply to %s, want %s", ci, got, want)
		}
	}
}
