package main

import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"
)

const raOptsText = `router-id 192.0.2.1
interface lan0
 ipv6 address 2001:db8:1::1/64
 ipv6 nd ra
 ipv6 nd ra interval 60 20
 ipv6 nd prefix 2001:db8:1::/64 3600 1800
 ipv6 nd prefix 2001:db8:2::/64 off-link
 ipv6 nd prefix 2001:db8:3::/56 infinite infinite no-autoconfig
 ipv6 nd router-preference high
 ipv6 nd ra dns search-list home.example
 ipv6 nd ra dns search-list example
 ipv6 nd ra route 2001:db8:100::/48 preference low lifetime 900
 ipv6 nd ra route ::/0 lifetime infinite
 ipv6 nd ra suppress
!
`

func TestRAOptionsIOSRoundTrip(t *testing.T) {
	c, err := parseIOS(raOptsText)
	if err != nil {
		t.Fatal(err)
	}
	r := c.RA.Interfaces[0]
	if r.Interval != 60 || r.MinInterval != 20 || r.Preference != "high" || r.Suppress != "periodic" || len(r.DNSSL) != 2 ||
		len(r.Routes) != 2 || len(r.PrefixOpts) != 3 || len(r.Prefixes) != 0 {
		t.Fatalf("%+v", r)
	}
	if o := r.PrefixOpts[2]; *o.Valid != raInfinite || !o.NoAutoconfig || o.OffLink {
		t.Errorf("%+v", o)
	}
	out := renderIOS(c)
	for _, l := range strings.Split(strings.TrimSpace(raOptsText), "\n")[2:] {
		if l != "!" && !strings.Contains(out, l+"\n") {
			t.Errorf("render lacks %q:\n%s", l, out)
		}
	}
	d, err := parseIOS(out)
	if err != nil || renderIOS(d) != out {
		t.Fatalf("round trip: %v\n%s", err, out)
	}
	// "ipv6 nd prefix P" without options is the plain form again
	c, _ = parseIOS(strings.Replace(raOptsText, "2001:db8:1::/64 3600 1800", "2001:db8:1::/64", 1))
	if r := c.RA.Interfaces[0]; len(r.Prefixes) != 1 || len(r.PrefixOpts) != 2 {
		t.Errorf("%+v %+v", r.Prefixes, r.PrefixOpts)
	}
}

func TestRAOptionsRejected(t *testing.T) {
	base := "router-id 192.0.2.1\ninterface lan0\n ipv6 address 2001:db8:1::1/64\n ipv6 nd ra\n"
	for extra, want := range map[string]string{
		" ipv6 nd prefix 2001:db8:1::/64 600 900\n":      "preferred lifetime longer",
		" ipv6 nd prefix 2001:db8:3::/56 off-link\n":     "needs a /64",
		" ipv6 nd ra interval 60 50\n":                   "minimum interval",
		" ipv6 nd ra dns search-list bad..example\n":     "search-list",
		" ipv6 nd ra interval 4 4\n":                     "minimum interval",
		" ipv6 nd ra route 2001:db8::/32 preference x\n": "",
	} {
		_, err := parseIOS(base + extra)
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: %v", extra, err)
		}
	}
}

// The options on the wire: flags, router preference, prefix lifetimes, route
// information and the search list.
func TestRAOptionsPacket(t *testing.T) {
	r := testRA()
	v, p := uint32(3600), uint32(1800)
	life := uint32(900)
	r.cfg.Preference = "low"
	if err := r.loadOptions(RAIfaceConf{
		PrefixOpts: []RAPrefixConf{{Prefix: "2001:db8:2::/64", Valid: &v, Preferred: &p, OffLink: true},
			{Prefix: "2001:db8:3::/56", NoAutoconfig: true}},
		Routes: []RARouteConf{{Prefix: "2001:db8:100::/48", Preference: "high", Lifetime: &life}, {Prefix: "::/0"},
			{Prefix: "2001:db8:100:1::1/128"}},
		DNSSL: []string{"home.example"},
	}); err != nil {
		t.Fatal(err)
	}
	b := r.buildRA()
	if b[5] != 0x40|3<<3 {
		t.Errorf("flags %08b", b[5])
	}
	var prefixes, routes [][]byte
	var dnssl []byte
	for _, o := range parseRAOpts(t, b) {
		switch o.typ {
		case 3:
			prefixes = append(prefixes, o.data)
		case 24:
			routes = append(routes, o.data)
		case 31:
			dnssl = o.data
		}
	}
	if len(prefixes) != 3 {
		t.Fatalf("prefixes %x", prefixes)
	}
	if x := prefixes[1]; x[1] != 0x40 || binary.BigEndian.Uint32(x[2:]) != 3600 || binary.BigEndian.Uint32(x[6:]) != 1800 {
		t.Errorf("off-link prefix %x", x)
	}
	if x := prefixes[2]; x[0] != 56 || x[1] != 0x80 || binary.BigEndian.Uint32(x[2:]) != raValidDefault {
		t.Errorf("no-autoconfig prefix %x", x)
	}
	if len(routes) != 3 {
		t.Fatalf("routes %x", routes)
	}
	if x := routes[0]; x[0] != 48 || x[1] != 1<<3 || binary.BigEndian.Uint32(x[2:]) != 900 || len(x) != 14 {
		t.Errorf("route %x", x)
	}
	if x := routes[1]; x[0] != 0 || len(x) != 6 || binary.BigEndian.Uint32(x[2:]) != 600 {
		t.Errorf("default route %x", x)
	}
	if x := routes[2]; len(x) != 22 {
		t.Errorf("host route %x", x)
	}
	// DNSSL: reserved, lifetime, names, padding to 8 bytes
	if len(dnssl)%8 != 6 || binary.BigEndian.Uint32(dnssl[2:]) != 600 || !bytes.HasPrefix(dnssl[6:], []byte("\x04home\x07example\x00")) {
		t.Errorf("dnssl %x", dnssl)
	}
	// no preference without a router lifetime (RFC 4191 2.2)
	r.lifetime = 0
	if b := r.buildRA(); b[5] != 0x40 {
		t.Errorf("flags without lifetime %08b", b[5])
	}
}

func TestRANextWait(t *testing.T) {
	r := &raIface{interval: 60 * time.Second, minInterval: 20 * time.Second}
	if w := r.nextWait(func(int64) int64 { return 0 }); w != 20*time.Second {
		t.Error(w)
	}
	if w := r.nextWait(func(n int64) int64 { return n - 1 }); w >= 60*time.Second || w < 59*time.Second {
		t.Error(w)
	}
	r.minInterval = 0
	if w := r.nextWait(func(int64) int64 { return 0 }); w != 20*time.Second {
		t.Error(w)
	}
}

func TestCLIShowRAOptions(t *testing.T) {
	c, out := newStatusCLI(t, map[string]any{"/api/ra": []RAStatus{{Interface: "lan0", Interval: "1m0s", Lifetime: 180,
		MinInterval: "20s", Preference: "high", Suppress: "periodic", DNSSL: []string{"home.example"},
		Routes: []string{"2001:db8:100::/48 preference low lifetime 900"}}}})
	cliRun(t, c, out, "show ipv6 ra")
	wantLines(t, out.String(), "  minimum interval 20s", "  router preference high",
		"  periodic advertisements suppressed: answering solicitations only", "  dns search-list home.example",
		"  route 2001:db8:100::/48 preference low lifetime 900")
}

// The DNS servers the RA names for the router itself are exactly what DNSAddrs gives
// the DNS forwarder, delegated prefixes included, and a change is announced.
func TestRADNSAddrsMatchRDNSS(t *testing.T) {
	r := testRA()
	r.rdnss, r.name = nil, "lan1"
	r.cfg.RDNSSSelf = true
	d := &RADaemon{ifaces: []*raIface{r}, now: time.Now, log: discardLogger()}
	changed := 0
	d.OnDNSChange = func() { changed++ }
	d.SetPrefix("lan1", netip.MustParsePrefix("2001:db8:77::/64"), time.Hour, time.Hour)
	got := d.DNSAddrs()["lan1"]
	var sent []netip.Addr
	for _, o := range parseRAOpts(t, r.buildRA()) {
		if o.typ == 25 {
			for i := 6; i+16 <= len(o.data); i += 16 {
				sent = append(sent, netip.AddrFrom16([16]byte(o.data[i:i+16])))
			}
		}
	}
	want := []netip.Addr{netip.MustParseAddr("2001:db8:50::1"), netip.MustParseAddr("2001:db8:77::1")}
	if !slices.Equal(got, want) || !slices.Equal(sent, want) || changed != 1 {
		t.Fatalf("DNSAddrs %v, RDNSS %v, changes %d", got, sent, changed)
	}
	d.SetPrefix("lan1", netip.MustParsePrefix("2001:db8:77::/64"), 0, 0)
	if got := d.DNSAddrs()["lan1"]; len(got) != 1 || changed != 2 {
		t.Fatalf("after withdrawal %v %d", got, changed)
	}
}
