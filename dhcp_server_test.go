package main

import (
	"encoding/binary"
	"encoding/json"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// dhcpTestServer builds a server from configuration without touching the kernel: the
// interface pools' interfaces are given as name -> address/prefix.
func dhcpTestServer(t *testing.T, cfg *DHCPConfig, ifs map[string]string, addrs map[string][]string, vrfOf map[string]string) *DHCPServer {
	t.Helper()
	env := dhcpEnv{
		vrfOf: func(n string) string { return vrfOf[n] },
		addrs: addrs,
		resolve: func(name, _ string) (*ifaceInfo, error) {
			p := netip.MustParsePrefix(ifs[name])
			return &ifaceInfo{Name: name, Addr: p.Addr(), Prefix: p.Masked()}, nil
		},
	}
	d, err := newDHCPServer(cfg, env)
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func setClock(d *DHCPServer, clk *fakeClock) {
	for _, p := range d.all() {
		p.now = clk.now
	}
}

// doraVia runs DISCOVER/REQUEST through the server as a client arriving in.
func doraVia(t *testing.T, d *DHCPServer, in dhcpIn, mac string, opts map[uint8][]byte, gi string) *dhcpPacket {
	t.Helper()
	disc := clientMsg(dhcpDiscover, mac, 9, opts)
	if gi != "" {
		disc.GIAddr = netip.MustParseAddr(gi)
	}
	offer, _, _ := d.process(disc, in)
	if offer == nil || offer.msgType() != dhcpOffer {
		t.Fatalf("no OFFER for %s: %+v", mac, offer)
	}
	ro := map[uint8][]byte{optRequested: ip4(offer.YIAddr.String()), optServerID: offer.Options[optServerID]}
	for k, v := range opts {
		ro[k] = v
	}
	req := clientMsg(dhcpRequest, mac, 9, ro)
	req.GIAddr = disc.GIAddr
	ack, _, _ := d.process(req, in)
	if ack == nil || ack.msgType() != dhcpAck || ack.YIAddr != offer.YIAddr {
		t.Fatalf("no ACK for %s: %+v", mac, ack)
	}
	return ack
}

func TestDHCPRangesExclusionsAndExhaustion(t *testing.T) {
	cfg := &DHCPConfig{Interfaces: []DHCPIfaceConf{{Name: "lan1", RangeStart: "10.1.0.10", RangeEnd: "10.1.0.12",
		Ranges: []DHCPRangeConf{{"10.1.0.20", "10.1.0.21"}}}},
		Excluded: []DHCPExcludeConf{{Start: "10.1.0.11"}, {Start: "10.1.0.20", End: "10.1.0.20"}}}
	d := dhcpTestServer(t, cfg, map[string]string{"lan1": "10.1.0.1/24"}, nil, nil)
	in := dhcpIn{ifname: "lan1"}
	var got []string
	for i := 1; i <= 3; i++ {
		got = append(got, doraVia(t, d, in, "02:00:00:00:00:0"+string(rune('0'+i)), nil, "").YIAddr.String())
	}
	if strings.Join(got, " ") != "10.1.0.10 10.1.0.12 10.1.0.21" {
		t.Fatalf("addresses %v: exclusions or ranges ignored", got)
	}
	if r, _, _ := d.process(clientMsg(dhcpDiscover, "02:00:00:00:00:09", 1, nil), in); r != nil {
		t.Fatalf("an exhausted pool offered %s", r.YIAddr)
	}
	st := d.Pools()[0]
	if st.Total != 3 || st.Leased != 3 || !st.Exhausted || st.Excluded != 2 || len(st.Ranges) != 2 {
		t.Fatalf("pool status %+v", st)
	}
	if s := d.Stats(); s.Exhausted != 1 || s.Received["DISCOVER"] != 4 || s.Sent["ACK"] != 3 {
		t.Fatalf("stats %+v", s)
	}
	// a requested excluded address is refused
	req := clientMsg(dhcpRequest, "02:00:00:00:00:09", 2, map[uint8][]byte{optRequested: ip4("10.1.0.11")})
	if r, _, _ := d.process(req, in); r == nil || r.msgType() != dhcpNak {
		t.Fatalf("excluded address acknowledged: %+v", r)
	}
}

func TestDHCPReservationByClientID(t *testing.T) {
	cfg := &DHCPConfig{Interfaces: []DHCPIfaceConf{{Name: "lan1", RangeStart: "10.1.0.100", RangeEnd: "10.1.0.110",
		Static: []DHCPStaticConf{{ClientID: "0100.1122.3344.55", IP: "10.1.0.5"}, {MAC: "02:00:00:00:00:77", IP: "10.1.0.6"}}}}}
	d := dhcpTestServer(t, cfg, map[string]string{"lan1": "10.1.0.1/24"}, nil, nil)
	in := dhcpIn{ifname: "lan1"}
	// the client identifier wins, whatever the MAC
	ack := doraVia(t, d, in, "02:aa:aa:aa:aa:aa", map[uint8][]byte{optClientID: {1, 0, 0x11, 0x22, 0x33, 0x44, 0x55}}, "")
	if ack.YIAddr.String() != "10.1.0.5" {
		t.Fatalf("client-id reservation gave %s", ack.YIAddr)
	}
	// the same MAC with another identifier is another client
	ack = doraVia(t, d, in, "02:aa:aa:aa:aa:aa", map[uint8][]byte{optClientID: {0, 'x'}}, "")
	if !d.pools[0].dynamic(ack.YIAddr) {
		t.Fatalf("another client identifier got %s", ack.YIAddr)
	}
	if ack := doraVia(t, d, in, "02:00:00:00:00:77", nil, ""); ack.YIAddr.String() != "10.1.0.6" {
		t.Fatalf("MAC reservation gave %s", ack.YIAddr)
	}
	// nobody else gets a reserved address, even by asking
	req := clientMsg(dhcpRequest, "02:00:00:00:00:01", 3, map[uint8][]byte{optRequested: ip4("10.1.0.6")})
	if r, _, _ := d.process(req, in); r == nil || r.msgType() != dhcpNak {
		t.Fatalf("reserved address given to another client: %+v", r)
	}
	ls := d.Leases()
	if len(ls) != 3 || ls[0].Type != "manual" || ls[0].ClientID != "01001122334455" || ls[2].Type != "automatic" {
		t.Fatalf("leases %+v", ls)
	}
}

func TestDHCPOptionsInReplies(t *testing.T) {
	cfg := &DHCPConfig{Interfaces: []DHCPIfaceConf{{Name: "lan1", RangeStart: "10.1.0.100", RangeEnd: "10.1.0.110",
		Router: "10.1.0.1", Routers: []string{"10.1.0.2"}, DomainSearch: []string{"lab.example", "example"},
		Routes:     []DHCPRouteConf{{Prefix: "10.0.0.0/8", Gateway: "10.1.0.254"}, {Prefix: "0.0.0.0/0", Gateway: "10.1.0.1"}},
		NextServer: "10.1.0.9", Bootfile: "pxelinux.0", ArchBootfile: []DHCPArchBoot{{Arch: 7, Bootfile: "efi/grubx64.efi"}},
		Options:   []DHCPOptionConf{{Code: 42, IP: []string{"10.1.0.123"}}, {Code: 66, ASCII: "tftp.lab"}, {Code: 43, Hex: "0104.c0a8.0001"}},
		LeaseTime: -1}}}
	d := dhcpTestServer(t, cfg, map[string]string{"lan1": "10.1.0.1/24"}, nil, nil)
	in := dhcpIn{ifname: "lan1"}
	ack := doraVia(t, d, in, "02:00:00:00:00:01", map[uint8][]byte{optParamList: {1, 3, 6, 67, 119, 121}}, "")
	want := map[uint8]string{
		optRouter:    "0a0100010a010002",
		optSearch:    "036c6162076578616d706c65000765" + "78616d706c6500",
		optClassless: "080a0a0100fe" + "000a010001",
		optNTP:       "0a01007b",
		66:           "746674702e6c6162",
		43:           "0104c0a80001",
		optBootfile:  "7078656c696e75782e30",
		optLeaseTime: "ffffffff",
	}
	for code, h := range want {
		if got := hexOf(ack.Options[code]); got != h {
			t.Errorf("option %d = %s, want %s", code, got, h)
		}
	}
	if _, ok := ack.Options[optT1]; ok {
		t.Error("an infinite lease has renewal times")
	}
	if ack.SIAddr.String() != "10.1.0.9" || ack.File != "pxelinux.0" {
		t.Errorf("siaddr %s file %q", ack.SIAddr, ack.File)
	}
	routes, err := decodeClassless(ack.Options[optClassless])
	if err != nil || len(routes) != 2 || routes[0].Prefix.String() != "10.0.0.0/8" || routes[1].Gateway.String() != "10.1.0.1" {
		t.Errorf("classless routes %v %v", routes, err)
	}
	names, err := decodeSearchList(ack.Options[optSearch])
	if err != nil || strings.Join(names, ",") != "lab.example,example" {
		t.Errorf("search list %v %v", names, err)
	}
	// UEFI x64 clients get their own boot file
	ack = doraVia(t, d, in, "02:00:00:00:00:02", map[uint8][]byte{optClientArch: {0, 7}}, "")
	if ack.File != "efi/grubx64.efi" {
		t.Errorf("arch 7 file %q", ack.File)
	}
	if l := d.Leases()[0]; l.Expires != "infinite" {
		t.Errorf("infinite lease shown as %q", l.Expires)
	}
}

func hexOf(b []byte) string {
	const digits = "0123456789abcdef"
	var s []byte
	for _, x := range b {
		s = append(s, digits[x>>4], digits[x&15])
	}
	return string(s)
}

// A reply larger than the client accepts loses the options it did not ask for.
func TestDHCPReplyFitsClientSize(t *testing.T) {
	var opts []DHCPOptionConf
	for c := 224; c < 230; c++ {
		opts = append(opts, DHCPOptionConf{Code: c, ASCII: strings.Repeat("x", 100)})
	}
	cfg := &DHCPConfig{Interfaces: []DHCPIfaceConf{{Name: "lan1", Options: opts}}}
	d := dhcpTestServer(t, cfg, map[string]string{"lan1": "10.1.0.1/24"}, nil, nil)
	ack := doraVia(t, d, dhcpIn{ifname: "lan1"}, "02:00:00:00:00:01", map[uint8][]byte{optParamList: {1, 3, 225}}, "")
	if n := len(ack.encode()); n > 548 {
		t.Fatalf("reply of %d bytes", n)
	}
	if _, ok := ack.Options[225]; !ok {
		t.Fatal("requested option dropped")
	}
	if _, ok := ack.Options[optSubnetMask]; !ok {
		t.Fatal("subnet mask dropped")
	}
	// the whole subnet is the range without "address range"
	if st := d.Pools()[0]; st.Total != 253 {
		t.Fatalf("whole subnet: %d addresses", st.Total)
	}
}

// Network pools serve their interfaces' clients and relay agents' clients; the relay
// gets the reply on port 67 with its relay agent information echoed.
func TestDHCPNetworkPoolsAndRelayedRequests(t *testing.T) {
	cfg := &DHCPConfig{Interfaces: []DHCPIfaceConf{
		{Name: "office", Network: "10.2.0.0/24", Router: "10.2.0.1", RangeStart: "10.2.0.50", RangeEnd: "10.2.0.60"},
		{Name: "secondary", Network: "10.3.0.0/24", RangeStart: "10.3.0.50", RangeEnd: "10.3.0.50"},
		{Name: "remote", Network: "172.16.5.0/24", VRF: "red", Router: "172.16.5.1"},
	}}
	addrs := map[string][]string{"lan2": {"10.2.0.1/24", "10.3.0.1/24"}, "core": {"192.0.2.1/30"}}
	d := dhcpTestServer(t, cfg, nil, addrs, map[string]string{"core": "red"})
	if len(d.pools) != 2 || len(d.remote) != 1 || len(d.byIf["lan2"]) != 2 || strings.Join(d.vrfs, ",") != ",red" {
		t.Fatalf("pools %d remote %d links %d vrfs %q", len(d.pools), len(d.remote), len(d.byIf["lan2"]), d.vrfs)
	}
	// link selection (RFC 3527) overrides giaddr
	ls := append(encodeRelayInfo("x", "y"), relaySubLinkSelection, 4, 10, 2, 0, 0)
	disc2 := clientMsg(dhcpDiscover, "02:00:00:00:05:02", 5, map[uint8][]byte{optRelayInfo: ls})
	disc2.GIAddr = netip.MustParseAddr("198.51.100.1")
	if r, _, _ := d.process(disc2, dhcpIn{dst: netip.MustParseAddr("10.2.0.1")}); r == nil || !netip.MustParsePrefix("10.2.0.0/24").Contains(r.YIAddr) {
		t.Fatalf("link selection: %+v", r)
	}
	d.pools[0].leases = map[netip.Addr]*dhcpLease{}
	lan := dhcpIn{ifname: "lan2"}
	if a := doraVia(t, d, lan, "02:00:00:00:00:01", nil, ""); a.YIAddr.String() != "10.2.0.50" || a.optAddr(optServerID).String() != "10.2.0.1" {
		t.Fatalf("first pool: %s from %s", a.YIAddr, a.optAddr(optServerID))
	}
	// the first pool's range is full after 11 clients: the secondary subnet takes over
	for i := 2; i <= 11; i++ {
		doraVia(t, d, lan, "02:00:00:00:01:"+hex2(i), nil, "")
	}
	a := doraVia(t, d, lan, "02:00:00:00:00:99", nil, "")
	if a.YIAddr.String() != "10.3.0.50" || a.optAddr(optServerID).String() != "10.3.0.1" {
		t.Fatalf("overflow pool: %s from %s", a.YIAddr, a.optAddr(optServerID))
	}
	// a client renewing in the first pool is not moved
	renew := clientMsg(dhcpRequest, "02:00:00:00:00:01", 3, nil)
	renew.CIAddr = netip.MustParseAddr("10.2.0.50")
	if r, to, _ := d.process(renew, lan); r == nil || r.msgType() != dhcpAck || to.Addr().String() != "10.2.0.50" {
		t.Fatalf("renewal: %+v to %s", r, to)
	}

	// relayed, in VRF red: giaddr selects the pool
	red := dhcpIn{vrf: "red", dst: netip.MustParseAddr("192.0.2.1")}
	ri := encodeRelayInfo("Gi0/1", "sw1")
	disc := clientMsg(dhcpDiscover, "02:00:00:00:05:01", 4, map[uint8][]byte{optRelayInfo: ri})
	disc.GIAddr, disc.Hops = netip.MustParseAddr("172.16.5.1"), 1
	offer, to, relay := d.process(disc, red)
	if offer == nil || !relay || to.String() != "172.16.5.1:67" || offer.optAddr(optServerID).String() != "192.0.2.1" ||
		!bytesEqual(offer.Options[optRelayInfo], ri) || offer.GIAddr != disc.GIAddr || offer.YIAddr.String() != "172.16.5.2" {
		t.Fatalf("relayed offer %+v to %s relay %v", offer, to, relay)
	}
	// the same giaddr in the default VRF has no pool
	if r, _, _ := d.process(disc, dhcpIn{dst: netip.MustParseAddr("192.0.2.1")}); r != nil {
		t.Fatal("a relayed request was served in the wrong VRF")
	}
	// a client behind the relay renews by unicast to the server identifier
	req := clientMsg(dhcpRequest, "02:00:00:00:05:01", 6, map[uint8][]byte{optRequested: ip4("172.16.5.2"), optServerID: ip4("192.0.2.1"), optRelayInfo: ri})
	req.GIAddr = disc.GIAddr
	if ack, _, _ := d.process(req, red); ack == nil || ack.msgType() != dhcpAck {
		t.Fatalf("relayed request: %+v", ack)
	}
	renew = clientMsg(dhcpRequest, "02:00:00:00:05:01", 7, nil)
	renew.CIAddr = netip.MustParseAddr("172.16.5.2")
	if r, to, relay := d.process(renew, red); r == nil || r.msgType() != dhcpAck || relay || to.String() != "255.255.255.255:68" && to.String() != "172.16.5.2:68" {
		t.Fatalf("unicast renewal: %+v to %s", r, to)
	}
	// the VRF socket ignores broadcasts from LANs
	if r, _, _ := d.process(clientMsg(dhcpDiscover, "02:00:00:00:05:09", 8, nil), dhcpIn{vrf: "red", dst: netip.MustParseAddr("255.255.255.255")}); r != nil {
		t.Fatal("VRF socket answered a broadcast")
	}
	// too many hops
	disc.Hops = 17
	if r, _, _ := d.process(disc, red); r != nil {
		t.Fatal("hop limit ignored")
	}
}

func hex2(i int) string { return string([]byte{"0123456789abcdef"[i>>4], "0123456789abcdef"[i&15]}) }

// A NAK through a relay asks the relay to broadcast it.
func TestDHCPRelayedNakBroadcast(t *testing.T) {
	cfg := &DHCPConfig{Interfaces: []DHCPIfaceConf{{Name: "remote", Network: "172.16.5.0/24"}}}
	d := dhcpTestServer(t, cfg, nil, nil, nil)
	req := clientMsg(dhcpRequest, "02:00:00:00:05:01", 1, map[uint8][]byte{optRequested: ip4("172.16.5.0")})
	req.GIAddr = netip.MustParseAddr("172.16.5.1")
	r, to, relay := d.process(req, dhcpIn{dst: netip.MustParseAddr("192.0.2.1")})
	if r == nil || r.msgType() != dhcpNak || r.Flags&0x8000 == 0 || !relay || to.Port() != 67 {
		t.Fatalf("NAK %+v to %s", r, to)
	}
}

func TestDHCPClearAndConflicts(t *testing.T) {
	clk := newClock()
	cfg := &DHCPConfig{Interfaces: []DHCPIfaceConf{{Name: "lan1", RangeStart: "10.1.0.10", RangeEnd: "10.1.0.20"}}}
	d := dhcpTestServer(t, cfg, map[string]string{"lan1": "10.1.0.1/24"}, nil, nil)
	setClock(d, clk)
	in := dhcpIn{ifname: "lan1"}
	a := doraVia(t, d, in, "02:00:00:00:00:01", nil, "").YIAddr
	b := doraVia(t, d, in, "02:00:00:00:00:02", nil, "").YIAddr
	dec := clientMsg(dhcpDecline, "02:00:00:00:00:02", 3, map[uint8][]byte{optRequested: ip4(b.String())})
	d.process(dec, in)
	if cs := d.Conflicts(); len(cs) != 1 || cs[0].IP != b.String() || cs[0].Reporter != "02:00:00:00:00:02" {
		t.Fatalf("conflicts %+v", cs)
	}
	if _, err := d.Clear("10.1.0", "", "", false); err == nil {
		t.Fatal("bad address accepted")
	}
	if n, _ := d.Clear(a.String(), "", "", false); n != 1 || len(d.Leases()) != 0 {
		t.Fatalf("cleared %d, left %+v", n, d.Leases())
	}
	if n, _ := d.Clear("*", "", "", true); n != 1 || len(d.Conflicts()) != 0 {
		t.Fatalf("cleared %d conflicts", n)
	}
	select {
	case <-d.dirty:
	default:
		t.Fatal("clearing did not save the lease database")
	}
}

// Leases survive a restart with their client identifiers; the database is written
// through a temporary file, so a reader never sees half of it.
func TestDHCPLeaseDatabaseClientID(t *testing.T) {
	clk := newClock()
	path := filepath.Join(t.TempDir(), "leases.json")
	cfg := &DHCPConfig{LeasesFile: path, Interfaces: []DHCPIfaceConf{{Name: "office", Network: "10.2.0.0/24"}}}
	addrs := map[string][]string{"lan2": {"10.2.0.1/24"}}
	d := dhcpTestServer(t, cfg, nil, addrs, nil)
	setClock(d, clk)
	a := doraVia(t, d, dhcpIn{ifname: "lan2"}, "02:00:00:00:00:01", map[uint8][]byte{optClientID: {0, 'p', 'c'}, optHostname: []byte("pc")}, "").YIAddr
	if err := d.save(path); err != nil {
		t.Fatal(err)
	}
	var saved []savedLease
	b, _ := os.ReadFile(path)
	if err := json.Unmarshal(b, &saved); err != nil || len(saved) != 1 || saved[0].ClientID != "007063" || saved[0].Interface != "office" {
		t.Fatalf("saved %s", b)
	}
	if ents, _ := os.ReadDir(filepath.Dir(path)); len(ents) != 1 {
		t.Fatalf("temporary files left: %v", ents)
	}
	d2 := dhcpTestServer(t, cfg, nil, addrs, nil)
	setClock(d2, clk)
	if n, err := d2.load(path); n != 1 || err != nil {
		t.Fatalf("loaded %d: %v", n, err)
	}
	if l := d2.Leases(); len(l) != 1 || l[0].IP != a.String() || l[0].ClientID != "007063" {
		t.Fatalf("restored %+v", l)
	}
	// the restored client gets its address back
	if got := doraVia(t, d2, dhcpIn{ifname: "lan2"}, "02:00:00:00:00:09", map[uint8][]byte{optClientID: {0, 'p', 'c'}}, "").YIAddr; got != a {
		t.Fatalf("restored client got %s, had %s", got, a)
	}
	if err := os.WriteFile(path, []byte("{broken"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := d2.load(path); err == nil {
		t.Fatal("a broken database loaded")
	}
}

// An expired lease is not handed to another client while unused addresses remain.
func TestDHCPExpiredLeaseKeptForItsClient(t *testing.T) {
	clk := newClock()
	cfg := &DHCPConfig{Interfaces: []DHCPIfaceConf{{Name: "lan1", RangeStart: "10.1.0.10", RangeEnd: "10.1.0.11", LeaseTime: 60}}}
	d := dhcpTestServer(t, cfg, map[string]string{"lan1": "10.1.0.1/24"}, nil, nil)
	setClock(d, clk)
	in := dhcpIn{ifname: "lan1"}
	a := doraVia(t, d, in, "02:00:00:00:00:01", nil, "").YIAddr
	clk.add(2 * time.Minute)
	if b := doraVia(t, d, in, "02:00:00:00:00:02", nil, "").YIAddr; b == a {
		t.Fatal("expired lease reused while a fresh address was free")
	}
	if c := doraVia(t, d, in, "02:00:00:00:00:01", nil, "").YIAddr; c != a {
		t.Fatalf("returning client got %s, not its old %s", c, a)
	}
	// with the pool full, the oldest expired lease is reused
	clk.add(2 * time.Minute)
	if c := doraVia(t, d, in, "02:00:00:00:00:03", nil, "").YIAddr; !c.IsValid() {
		t.Fatal("no address although leases expired")
	}
}

func TestDHCPMalformedInput(t *testing.T) {
	cfg := &DHCPConfig{Interfaces: []DHCPIfaceConf{{Name: "lan1"}}}
	d := dhcpTestServer(t, cfg, map[string]string{"lan1": "10.1.0.1/24"}, nil, nil)
	good := clientMsg(dhcpDiscover, "02:00:00:00:00:01", 1, map[uint8][]byte{optRelayInfo: {1, 200}, optParamList: nil}).encode()
	for i := 0; i < len(good); i++ {
		for _, cut := range []int{i} {
			p, err := parseDHCP(good[:cut])
			if err == nil {
				d.process(p, dhcpIn{ifname: "lan1"})
			}
		}
	}
	for _, b := range [][]byte{{}, make([]byte, 240), append(append(make([]byte, 236), dhcpMagic...), 53, 9)} {
		if _, err := parseDHCP(b); err == nil {
			t.Errorf("parsed %x", b)
		}
	}
	if parseRelayInfo([]byte{1, 5, 0}) != nil {
		t.Error("truncated relay information parsed")
	}
	for _, b := range [][]byte{{33}, {24, 10, 0}, {8, 10, 1, 2, 3}, {32, 1, 2, 3, 4, 1, 2, 3}, {9, 10, 64, 1, 2, 3, 4}} {
		if _, err := decodeClassless(b); err == nil {
			t.Errorf("classless %x accepted", b)
		}
	}
	for _, b := range [][]byte{{5, 'a'}, {0xc0}, {0xc0, 0}, {64}} {
		if _, err := decodeSearchList(b); err == nil {
			t.Errorf("search list %x accepted", b)
		}
	}
	_ = binary.BigEndian
}

// QA E1: after the range moves, a client whose lease is outside it gets a new address
// at once, not an OFFER of the old one followed by a NAK of its REQUEST, for ever.
// The running server takes the new range in place and keeps the other leases.
func TestDHCPRangeChangeInPlace(t *testing.T) {
	cfg := func(lo, hi string) *DHCPConfig {
		return &DHCPConfig{Interfaces: []DHCPIfaceConf{{Name: "lan1", Ranges: []DHCPRangeConf{{lo, hi}}},
			{Name: "lan2", Ranges: []DHCPRangeConf{{"10.2.0.100", "10.2.0.110"}}}}}
	}
	ifs := map[string]string{"lan1": "10.1.0.1/24", "lan2": "10.2.0.1/24"}
	d := dhcpTestServer(t, cfg("10.1.0.100", "10.1.0.110"), ifs, nil, nil)
	in := dhcpIn{ifname: "lan1"}
	if a := doraVia(t, d, in, "02:00:00:00:00:01", nil, "").YIAddr.String(); a != "10.1.0.100" {
		t.Fatal(a)
	}
	other := doraVia(t, d, dhcpIn{ifname: "lan2"}, "02:00:00:00:00:02", nil, "").YIAddr

	if r := dhcpRestartReason(&Config{DHCP: cfg("10.1.0.100", "10.1.0.110")}, &Config{DHCP: cfg("10.1.0.150", "10.1.0.160")}); r != "" {
		t.Fatalf("a range change restarts the server: %s", r)
	}
	moved := cfg("10.1.0.150", "10.1.0.160")
	moved.Interfaces[1].Name = "lan3"
	if dhcpRestartReason(&Config{DHCP: cfg("10.1.0.100", "10.1.0.110")}, &Config{DHCP: moved}) == "" {
		t.Fatal("a pool on another interface needs new sockets")
	}

	d.reconfigure(dhcpTestServer(t, cfg("10.1.0.150", "10.1.0.160"), ifs, nil, nil))
	// renewing the old address: NAK
	renew := clientMsg(dhcpRequest, "02:00:00:00:00:01", 3, nil)
	renew.CIAddr = netip.MustParseAddr("10.1.0.100")
	if rep, _, _ := d.process(renew, in); rep == nil || rep.msgType() != dhcpNak {
		t.Fatalf("renewal of an address outside the range: %+v", rep)
	}
	// a DISCOVER is offered an address in the new range, and the REQUEST is acknowledged
	if a := doraVia(t, d, in, "02:00:00:00:00:01", nil, "").YIAddr.String(); a != "10.1.0.150" {
		t.Fatalf("offered %s", a)
	}
	// the other pool kept its lease
	if a := doraVia(t, d, dhcpIn{ifname: "lan2"}, "02:00:00:00:00:02", nil, "").YIAddr; a != other {
		t.Fatalf("lease on lan2 moved from %s to %s", other, a)
	}
}
