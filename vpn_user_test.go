package main

import (
	"fmt"
	mrand "math/rand"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

func vpnAccept(attrs ...radiusAttr) *radiusPacket {
	return &radiusPacket{Code: radAccessAccept, ID: 1, Attrs: attrs}
}

func vpnAV(s string) radiusAttr { return radiusAttr{radVendorSpecific, radiusCiscoAVPair(s)} }

func vpnSeedAccept() []byte {
	b, err := vpnAccept(radiusAttr{radFramedIP, []byte{10, 9, 0, 50}}, radiusAttr{radFramedPrefix6, append([]byte{0, 64}, make([]byte, 8)...)}, radiusAttr{radFramedIfID, make([]byte, 8)},
		radiusAttr{radFramedPool, []byte("P")}, msVSA(radMSPrimaryDNS, []byte{10, 1, 0, 1}), radiusAttr{radDNS6, make([]byte, 16)}, vpnAV("ipsec:dns-servers=10.1.0.1 10.1.0.2")).marshal()
	if err != nil {
		panic(err)
	}
	return b
}

func TestVPNReadGrant(t *testing.T) {
	v6 := func(s string) []byte { return ip(s).AsSlice() }
	p6 := func(bits byte, s string, n int) radiusAttr {
		return radiusAttr{radFramedPrefix6, append([]byte{0, bits}, v6(s)[:n]...)}
	}
	for _, x := range []struct {
		name  string
		attrs []radiusAttr
		want  vpnGrant
		bad   string
	}{
		{name: "nothing"},
		{name: "IPv4", attrs: []radiusAttr{{radFramedIP, []byte{10, 9, 0, 50}}}, want: vpnGrant{Addr4: ip("10.9.0.50")}},
		{name: "the router chooses", attrs: []radiusAttr{{radFramedIP, []byte{255, 255, 255, 254}}}},
		{name: "the user chooses", attrs: []radiusAttr{{radFramedIP, []byte{255, 255, 255, 255}}}},
		{name: "IPv6", attrs: []radiusAttr{{radFramedIP6, v6("2001:db8::5")}, p6(64, "2001:db8:7::", 8)}, want: vpnGrant{Addr6: ip("2001:db8::5")}},
		{name: "prefix 128", attrs: []radiusAttr{p6(128, "2001:db8::5", 16)}, want: vpnGrant{Addr6: ip("2001:db8::5")}},
		{name: "prefix 64", attrs: []radiusAttr{p6(64, "2001:db8:7::", 8)}, want: vpnGrant{Addr6: ip("2001:db8:7::1")}},
		{name: "prefix and interface", attrs: []radiusAttr{{radFramedIfID, []byte{0, 0, 0, 0, 0, 0, 0, 9}}, p6(64, "2001:db8:7::", 8)}, want: vpnGrant{Addr6: ip("2001:db8:7::9")}},
		{name: "pools", attrs: []radiusAttr{{radFramedPool, []byte("A")}, {radFramedPool6, []byte("B")}}, want: vpnGrant{Pool4: "A", Pool6: "B"}},
		{name: "times", attrs: []radiusAttr{{radSessionTimeout, []byte{0, 0, 1, 0}}, {radIdleTimeout, []byte{0, 0, 0, 9}}, {radInterimEvery, []byte{0, 0, 0, 5}}},
			want: vpnGrant{Limit: 256 * time.Second, Idle: 9 * time.Second, Interim: time.Minute}},
		{name: "a strange interval", attrs: []radiusAttr{{radInterimEvery, []byte{5}}}},
		{name: "DNS", attrs: []radiusAttr{msVSA(radMSSecondaryDNS, []byte{10, 1, 0, 2}), msVSA(radMSPrimaryDNS, []byte{10, 1, 0, 1}), {radDNS6, v6("2001:db8::53")}},
			want: vpnGrant{DNS4: []netip.Addr{ip("10.1.0.1"), ip("10.1.0.2")}, DNS6: []netip.Addr{ip("2001:db8::53")}}},
		{name: "Cisco", attrs: []radiusAttr{vpnAV("ipsec:addr=10.9.0.51"), vpnAV("ipsec:addrv6=2001:db8::6"), vpnAV("ipsec:dns-servers=10.1.0.1 10.1.0.2"), vpnAV("ipsec:ipv6-dns-servers-addr=2001:db8::53"),
			vpnAV("ipsec:route-set=prefix 10.0.0.0/8"), vpnAV("shell:priv-lvl=15"), {radFilterID, []byte("acl.in")}},
			want: vpnGrant{Addr4: ip("10.9.0.51"), Addr6: ip("2001:db8::6"), DNS4: []netip.Addr{ip("10.1.0.1"), ip("10.1.0.2")}, DNS6: []netip.Addr{ip("2001:db8::53")}, Ignored: []string{"Filter-Id acl.in", "ipsec:route-set"}}},
		{name: "Cisco pools", attrs: []radiusAttr{vpnAV("ipsec:addr-pool=A"), vpnAV("ipsec:ipv6-addr-pool=B")}, want: vpnGrant{Pool4: "A", Pool6: "B"}},
		{name: "Class", attrs: []radiusAttr{{radClass, []byte("x")}, {radClass, []byte{0, 1}}}, want: vpnGrant{Class: [][]byte{[]byte("x"), {0, 1}}}},
		{name: "short", attrs: []radiusAttr{{radFramedIP, []byte{10, 9}}}, bad: "Framed-IP-Address with 2 bytes"},
		{name: "loopback", attrs: []radiusAttr{{radFramedIP, []byte{127, 0, 0, 1}}}, bad: "cannot be a client's address"},
		{name: "network 0", attrs: []radiusAttr{{radFramedIP, []byte{0, 0, 0, 1}}}, bad: "cannot be a client's address"},
		{name: "broken prefix", attrs: []radiusAttr{p6(64, "2001:db8:7::", 4)}, bad: "malformed Framed-IPv6-Prefix"},
		{name: "a pool with a line", attrs: []radiusAttr{{radFramedPool, []byte("A\nB")}}, bad: "not the name of a pool"},
		{name: "Cisco address", attrs: []radiusAttr{vpnAV("ipsec:addr=10.9.0")}, bad: "bad address in ipsec:addr"},
		{name: "Cisco no address", attrs: []radiusAttr{vpnAV("ipsec:dns-servers=")}, bad: "no address in ipsec:dns-servers"},
		{name: "many servers", attrs: []radiusAttr{vpnAV("ipsec:dns-servers=10.1.0.1 10.1.0.2 10.1.0.3 10.1.0.4 10.1.0.5")}, bad: "more than 4 DNS servers"},
	} {
		g := vpnReadGrant(vpnAccept(x.attrs...))
		if x.bad != "" {
			if !strings.Contains(g.Bad, x.bad) || strings.Contains(g.Bad, "\n") {
				t.Errorf("%s: %q", x.name, g.Bad)
			}
		} else if !reflect.DeepEqual(g, x.want) {
			t.Errorf("%s: %+v\nwant %+v", x.name, g, x.want)
		}
	}
}

// ---------------------------------------------------------------- configuration

const vpnUserLines = `aaa accounting network VPN start-stop group RAD
aaa accounting update periodic 15
aaa attribute list ALICE
 attribute type addr 10.9.0.50
 attribute type addrv6 2001:db8:9::50
 attribute type dns-servers 10.1.0.9 10.1.0.10
 attribute type ipv6-dns-servers-addr 2001:db8:1::9
 attribute type timeout 3600
 attribute type idletime 600
aaa attribute list STAFF
 attribute type addr-pool STAFF
 attribute type ipv6-addr-pool STAFF6
username alice aaa attribute list ALICE
username laptop.example.com aaa attribute list STAFF
`

var vpnUserConfig = func() string {
	s := strings.Replace(accessTestConfig, "aaa authentication login VPN local\n", "radius server A\n address ipv4 192.0.2.50 auth-port 1812 acct-port 1813\n key abcdefgh\n!\naaa group server radius RAD\n server name A\n!\naaa authentication login VPN local\n"+vpnUserLines, 1)
	s = strings.Replace(s, "ip local pool CERTS", "ip local pool STAFF 10.12.0.1 10.12.0.9\nipv6 local pool STAFF6 2001:db8:12::/112 128\nip local pool CERTS", 1)
	s = strings.Replace(s, " aaa authorization group eap list default CLIENTS\n", " aaa authorization group eap list default CLIENTS\n aaa authorization user eap cached\n aaa accounting eap VPN\n", 1)
	return strings.Replace(s, " aaa authorization group cert list default CERTS\n", " aaa authorization group cert list default CERTS\n aaa authorization user cert list default\n aaa accounting VPN\n", 1)
}()

func TestVPNUserConfig(t *testing.T) {
	c := ipsecParse(t, vpnUserConfig)
	text := renderIOS(c)
	again := ipsecParse(t, text)
	if !reflect.DeepEqual(c.IPsec, again.IPsec) || !reflect.DeepEqual(c.AAA, again.AAA) || !reflect.DeepEqual(c.PPPUsers, again.PPPUsers) {
		t.Fatalf("changed by a round trip:\n%s", text)
	}
	for _, l := range append(strings.Split(strings.TrimSpace(vpnUserLines), "\n"), " aaa authorization user eap cached", " aaa accounting eap VPN", " aaa authorization user cert list default", " aaa accounting VPN") {
		if !strings.Contains(text, l+"\n") {
			t.Errorf("not rendered: %q\n%s", l, text)
		}
	}
	conns, err := ipsecConns(c)
	if err != nil {
		t.Fatal(err)
	}
	a, b := conns[0].Access, conns[1].Access
	g := a.Users["alice"]
	if !a.UserAttrs || a.Acct != "VPN" || a.AcctEvery != 15*time.Minute || g.Addr4 != ip("10.9.0.50") || g.Addr6 != ip("2001:db8:9::50") || len(g.DNS4) != 2 || len(g.DNS6) != 1 ||
		g.Limit != time.Hour || g.Idle != 10*time.Minute || len(a.Pools4["STAFF"]) != 9 || !a.Pools6["STAFF6"].IsValid() {
		t.Errorf("%+v", a)
	}
	if b.Users["laptop.example.com"].Pool4 != "STAFF" || b.Acct != "VPN" {
		t.Errorf("%+v", b)
	}
	// a user without a password cannot log in, and has no place in pppd's file
	if s := pppSecretsBlock(c.PPPUsers); strings.Contains(s, "laptop") || !strings.Contains(s, "alice") {
		t.Error(s)
	}
	m, err := eapMethods(c, newAAAEngine(c, new(sync.Mutex), map[string]*aaaServerStats{}, map[string]*localFail{}), eapPeer{List: "VPN"})
	if err != nil || len(m) != 1 {
		t.Fatal(m, err)
	}
	conv := newEAPConv(func() ([]eapMethod, error) { return m, nil }, func(f func()) { f() }, func() {})
	if r, _ := eapAsk(t, conv, "laptop.example.com", ""); r.OK {
		t.Error("a user without a password logged in")
	}
	// the configuration as shown to others
	if s := redactIOS(text); strings.Contains(s, "wonder-land") || !strings.Contains(s, "username laptop.example.com aaa attribute list STAFF") {
		t.Error(s)
	}
	// without the lines nothing of it is there
	conns, _ = ipsecConns(ipsecParse(t, accessTestConfig))
	if n := conns[0].Access.ikeAccessNames; n.UserAttrs || n.Users != nil || n.Pools4 != nil || n.Pools6 != nil || n.PPPoE != nil || n.Acct != "" {
		t.Errorf("%+v", n)
	}
	// a change is seen by the unit
	base := ipsecAccessSpec(c)
	for _, x := range [][2]string{{"type addr 10.9.0.50", "type addr 10.9.0.51"}, {"periodic 15", "periodic 16"}, {" aaa accounting eap VPN\n", ""}, {"10.12.0.9", "10.12.0.8"}} {
		if reflect.DeepEqual(base, ipsecAccessSpec(ipsecParse(t, strings.Replace(vpnUserConfig, x[0], x[1], 1)))) {
			t.Errorf("a change of %q is not seen", x[0])
		}
	}
}

func TestVPNUserConfigRefuses(t *testing.T) {
	for _, x := range [][3]string{
		{" attribute type addr 10.9.0.50\n", " attribute type addr 224.0.0.1\n", "cannot be a client's address"},
		{" attribute type addr 10.9.0.50\n", " attribute type addr 10.9.0.50\n attribute type addr-pool STAFF\n", "an address and a pool"},
		{"dns-servers 10.1.0.9", "dns-servers 2001:db8::1", ""},
		{" aaa accounting eap VPN\n", " aaa accounting eap NONE\n", "no aaa accounting network NONE"},
		{" aaa accounting eap VPN\n", " aaa accounting cert VPN\n", "does not fit"},
		{" aaa authorization user eap cached\n", " aaa authorization user cert list default\n", "does not fit"},
		{"network VPN start-stop group RAD", "network VPN start-stop group tacacs+", "a RADIUS group is needed"},
	} {
		text := strings.Replace(vpnUserConfig, x[0], x[1], 1)
		if text == vpnUserConfig {
			t.Fatalf("%q is not in the configuration", x[0])
		}
		if _, err := parseIOS(text); err == nil || !strings.Contains(err.Error(), x[2]) {
			t.Errorf("%q -> %q: %v", x[0], x[1], err)
		}
	}
	w := func(from, to string) string {
		return strings.Join(ipsecWarnings(ipsecParse(t, strings.Replace(vpnUserConfig, from, to, 1))), "\n")
	}
	if s := w("", ""); strings.Contains(s, "user") {
		t.Error(s)
	}
	if s := w("username alice aaa attribute list ALICE", "username alice aaa attribute list NONE"); !strings.Contains(s, "username alice: no aaa attribute list NONE") {
		t.Error(s)
	}
	if s := w("list STAFF\n!", "list ALICE\n!"); s != "" && !strings.Contains(s, "same address") {
		t.Error(s)
	}
	if s := w("laptop.example.com aaa attribute list STAFF", "laptop.example.com aaa attribute list ALICE"); !strings.Contains(s, "users alice and laptop.example.com have the same address 10.9.0.50") {
		t.Error(s)
	}
}

// ---------------------------------------------------------------- addresses

func withUsers(edit func(a *ikeAccess)) func(*ikeConnConf) {
	return func(c *ikeConnConf) {
		c.Access.UserAttrs, c.Access.Acct = true, "VPN"
		if edit != nil {
			edit(c.Access)
		}
	}
}

func (r *accessRig) want(v *vpnClient, hosts ...string) {
	r.t.Helper()
	if got := fmt.Sprint(v.hosts); got != fmt.Sprint(hosts) {
		r.t.Errorf("addresses %s, want %v\n%s", got, hosts, r.log)
	}
}

// books checks the records of all sessions and returns them by session.
func (r *accessRig) books() map[string][]vpnRecord {
	r.t.Helper()
	out := map[string][]vpnRecord{}
	for _, x := range r.records {
		l := out[x.ID]
		if (x.Status == radAcctStart) != (len(l) == 0) || len(l) > 0 && l[len(l)-1].Status == radAcctStop || x.ID == "" {
			r.t.Errorf("session %q: record %d after %v", x.ID, x.Status, l)
		}
		if n := len(l); n > 0 {
			if p := l[n-1]; x.In.Bytes < p.In.Bytes || x.Out.Bytes < p.Out.Bytes || x.In.Packets < p.In.Packets || x.Out.Packets < p.Out.Packets || x.Seconds < p.Seconds || x.User != p.User || !slices.Equal(x.Hosts, p.Hosts) {
				r.t.Errorf("session %q goes back: %+v after %+v", x.ID, x, p)
			}
		}
		out[x.ID] = append(l, x)
	}
	open := map[string]bool{}
	for _, c := range r.e.conns {
		if c.client != nil && c.client.acct.ID != "" {
			open[c.client.acct.ID] = true
		}
	}
	for id, l := range out {
		if ended := l[len(l)-1].Status == radAcctStop; ended == open[id] {
			r.t.Errorf("session %s: ended %v, open %v", id, ended, open[id])
		}
	}
	return out
}

// last is the newest record of a user.
func (r *accessRig) last(user string) vpnRecord {
	for _, x := range slices.Backward(r.records) {
		if x.User == user {
			return x
		}
	}
	return vpnRecord{}
}

func TestVPNOwnAddress(t *testing.T) {
	r := newAccessRig(t, withUsers(func(a *ikeAccess) {
		a.Users = map[string]vpnGrant{"alice": {Addr4: ip("10.9.0.12"), DNS4: []netip.Addr{ip("10.1.0.9")}, Idle: time.Hour}, "bob": {Pool4: "STAFF", Addr6: ip("2001:db8:77::5")}}
		a.Pools4 = map[string][]netip.Addr{"STAFF": {ip("10.12.0.1"), ip("10.12.0.2")}}
	}))
	// nobody gets what belongs to alice from the pool: 10 and 13 are left
	for i := range 2 {
		v := r.client(fmt.Sprintf("198.51.100.%d:4500", 10+i), fmt.Sprint("d", i))
		v.want = []uint16{ikeCfgIP4}
		v.mustConnect("carol", rigUsers["carol"])
		r.want(v, []string{"10.9.0.10", "10.9.0.13"}[i])
	}
	v := r.client("198.51.100.12:4500", "d2")
	v.want = []uint16{ikeCfgIP4}
	if err := v.connect("carol", rigUsers["carol"]); err == nil {
		t.Errorf("got %v, which is alice's", v.hosts)
	}
	a := r.client("198.51.100.1:4500", "laptop")
	a.mustConnect("alice", "wonderland")
	r.want(a, "10.9.0.12", "2001:db8:9::1")
	dns := map[uint16]string{}
	for _, x := range a.cfg.Attrs {
		dns[x.Type] += fmt.Sprintf("%x ", x.Value)
	}
	if dns[ikeCfgIP4DNS] != "0a010009 " || dns[ikeCfgIP6DNS] != "20010db8000100000000000000000053 " {
		t.Errorf("DNS servers %v", dns)
	}
	if len(r.hosts) != 0 {
		t.Errorf("routes %v for addresses of the pool", r.hosts)
	}
	// a pool of its own, and an address outside of the pool: a route, while the session lasts
	b := r.client("198.51.100.2:4500", "phone")
	b.mustConnect("bob", "builder")
	r.want(b, "10.12.0.1", "2001:db8:77::5")
	if want := []accessRoute{{r.conn(b).conf.Name, "", pfx("10.12.0.1/32")}, {r.conn(b).conf.Name, "", pfx("2001:db8:77::5/128")}}; !reflect.DeepEqual(r.hosts, want) {
		t.Errorf("routes %v, want %v", r.hosts, want)
	}
	b.bye()
	r.run(time.Second)
	if len(r.hosts) != 0 {
		t.Errorf("routes left: %v", r.hosts)
	}
	b.mustConnect("bob", "builder") // the same device gets the same address
	r.want(b, "10.12.0.1", "2001:db8:77::5")

	// the second session of a user with an address of its own ends the first
	a2 := r.client("198.51.100.3:4500", "tablet")
	a2.mustConnect("alice", "wonderland")
	if a2.hosts[0] != ip("10.9.0.12") || a.linked() == nil {
		t.Errorf("%v, the first session: %v", a2.hosts, a.linked())
	}
	r.sessions()
	r.run(10 * time.Second)
	if c := r.stops("alice"); !slices.Equal(c, []uint32{radTermPreempted}) {
		t.Errorf("causes %v", c)
	}
	if st, _ := r.e.Status(); !slices.ContainsFunc(st, func(s IPsecTunnelStatus) bool { return s.User == "alice" && s.Idle == 3600 && s.Session != "" }) {
		t.Errorf("%+v", st)
	}
	// without the line in the profile everybody is the same
	r.configure(func(c *ikeConnConf) { c.Access.Pool4 = append(c.Access.Pool4, ip("10.9.0.14")) })
	w := r.client("198.51.100.3:4500", "tablet")
	r.grants = map[string]vpnGrant{"alice": {Addr4: ip("10.9.0.13"), Bad: "broken", Idle: 1}}
	w.want = []uint16{ikeCfgIP4}
	w.mustConnect("alice", "wonderland")
	if w.hosts[0] == ip("10.9.0.13") || r.conn(w).client.Idle != 0 {
		t.Errorf("%v although nothing says so", w.hosts)
	}
}

func (r *accessRig) conn(v *vpnClient) *ikeConn {
	for _, c := range r.e.conns {
		if c.client != nil && slices.Equal(c.client.Hosts, v.hosts) {
			return c
		}
	}
	r.t.Helper()
	r.t.Fatalf("no session with %v", v.hosts)
	return nil
}

func (r *accessRig) stops(user string) (out []uint32) {
	for _, x := range r.records {
		if x.User == user && x.Status == radAcctStop {
			out = append(out, x.Cause)
		}
	}
	return out
}

func TestVPNAddressCollisions(t *testing.T) {
	r := newAccessRig(t, withUsers(func(a *ikeAccess) {
		a.PPPoE = []netip.Addr{ip("10.13.0.1")}
		a.Pools4 = map[string][]netip.Addr{"ONE": {ip("10.12.0.1")}, "PPP": {ip("10.13.0.1")}}
	}))
	r.grants = map[string]vpnGrant{"bob": {Addr4: ip("10.9.0.10")}}
	v := r.client("198.51.100.1:4500", "a")
	v.mustConnect("alice", "wonderland") // it does not know yet that this one is bob's
	r.want(v, "10.9.0.10", "2001:db8:9::1")
	b := r.client("198.51.100.2:4500", "b")
	b.mustConnect("bob", "builder")
	r.want(b, "10.9.0.10", "2001:db8:9::2")
	if c := r.stops("alice"); !slices.Equal(c, []uint32{radTermPreempted}) || !strings.Contains(r.log.String(), vpnWhyTaken) {
		t.Errorf("causes %v\n%s", c, r.log)
	}
	v.mustConnect("alice", "wonderland") // from now on it does, also when bob is away
	if v.hosts[0] == ip("10.9.0.10") {
		t.Error("both have the address")
	}
	v.bye()
	b.bye()
	v.mustConnect("alice", "wonderland")
	if v.hosts[0] == ip("10.9.0.10") {
		t.Error("bob's address was given away")
	}
	b.mustConnect("bob", "builder")

	refused := func(why string, g vpnGrant) {
		t.Helper()
		r.log.Reset()
		r.grants["carol"] = g
		w := r.client("198.51.100.3:4500", "c")
		if err := w.connect("carol", rigUsers["carol"]); err == nil || err.Error() != "INTERNAL_ADDRESS_FAILURE" {
			t.Errorf("%s: %v %v", why, err, w.hosts)
		}
		if !strings.Contains(r.log.String(), why) {
			t.Errorf("no %q in\n%s", why, r.log)
		}
		w.receive() // the farewell
		r.run(time.Second)
		if b.linked() != nil || v.linked() != nil {
			t.Fatalf("%s: others were disturbed", why)
		}
	}
	refused("in use by user bob, who has the same one", vpnGrant{Addr4: ip("10.9.0.10")})
	refused("is the router's own", vpnGrant{Addr4: ip("10.9.0.11")})
	refused("belongs to the PPPoE server", vpnGrant{Addr4: ip("10.13.0.1")})
	refused("has addresses of the PPPoE server", vpnGrant{Pool4: "PPP"})
	refused("no ip local pool NONE", vpnGrant{Pool4: "NONE"})
	refused("no ipv6 local pool ONE", vpnGrant{Pool6: "ONE"})
	refused("cannot be used: a reason", vpnGrant{Bad: "a reason"})
	if n := len(r.stops("carol")); n != 0 {
		t.Errorf("%d records of refused logins", n)
	}
	// the pool of another Virtual-Template
	one := accessConf(withUsers(nil))
	two := accessConf(withUsers(func(a *ikeAccess) {
		a.Pool4, a.Pool6 = []netip.Addr{ip("10.14.0.1")}, netip.MustParsePrefix("2001:db8:14::/120")
	}))
	two.Name, two.IfID = "vtemplate2", 0x42000008
	r.e.env.Local = func(c *ikeConnConf) (netip.Addr, error) {
		if c.Name == "vtemplate2" {
			return ip("192.0.2.99"), nil
		}
		return ikeB, nil
	}
	conf := func(vrf string) {
		two.Access.VRF = vrf
		r.e.Configure([]ikeConnConf{one, two}, ikeGlobals{Keepalive: 20 * time.Second, FragSize: 1200})
	}
	conf("")
	refused("belongs to the pool of interface vtemplate2", vpnGrant{Addr4: ip("10.14.0.1")})
	refused("belongs to the pool of interface vtemplate2", vpnGrant{Addr6: ip("2001:db8:14::9")})
	conf("RED") // in another VRF it is another address
	r.grants["carol"] = vpnGrant{Addr4: ip("10.14.0.1")}
	w := r.client("198.51.100.3:4500", "c")
	w.mustConnect("carol", rigUsers["carol"])
	r.want(w, "10.14.0.1", w.hosts[1].String())

	// a pool with one address
	r = newAccessRig(t, withUsers(func(a *ikeAccess) {
		a.Pools4, a.Pool6 = map[string][]netip.Addr{"ONE": {ip("10.12.0.1")}}, netip.Prefix{}
	}))
	r.grants = map[string]vpnGrant{"alice": {Pool4: "ONE"}, "bob": {Pool4: "ONE"}, "carol": {Addr6: ip("2001:db8::7")}}
	x := r.client("198.51.100.1:4500", "a")
	x.mustConnect("alice", "wonderland")
	r.want(x, "10.12.0.1")
	if err := r.client("198.51.100.2:4500", "b").connect("bob", "builder"); err == nil || !strings.Contains(r.log.String(), "no free IPv4 address in the pool ONE") {
		t.Errorf("%v\n%s", err, r.log)
	}
	// the policy has no IPv6: the address is ignored, the user gets in
	y := r.client("198.51.100.3:4500", "c")
	y.mustConnect("carol", rigUsers["carol"])
	r.want(y, "10.9.0.10")
	if !strings.Contains(r.log.String(), "no pool of that IP version") {
		t.Error(r.log)
	}
}

func TestVPNIdentityUser(t *testing.T) {
	r := newAccessRig(t, func(c *ikeConnConf) {
		withUsers(func(a *ikeAccess) { a.Users = map[string]vpnGrant{"phone": {Addr4: ip("10.9.0.13")}} })(c)
		c.AuthRemote, c.Access.EAP = ikeAuthPSK, ""
		c.Ring = []ikeRingKey{{Name: "phone", ID: ikeIDMatch{ID: ikeID{ikeIDFQDN, "phone"}}, Remote: secretBytes("the phone's key")}}
	})
	v := r.client("198.51.100.7:40001", "phone")
	v.psk = "the phone's key"
	v.mustConnect("", "")
	r.want(v, "10.9.0.13", "2001:db8:9::1")
	if x := r.last("phone"); x.Status != radAcctStart || x.Authentic != radAuthenticLocal {
		t.Errorf("%+v", r.records)
	}
}

// ---------------------------------------------------------------- accounting

// carry has a client exchange something: 1000 bytes in and 3000 out per packet.
func (v *vpnClient) carry(n uint64) {
	v.r.t.Helper()
	in, out := v.r.k.use[xkey(ikeB, v.child.out)], v.r.k.use[xkey(v.at.Addr(), v.child.in)]
	if in == nil || out == nil {
		v.r.t.Fatal("no SAs")
	}
	in.add(espUsage{n, 1000 * n})
	out.add(espUsage{n, 3000 * n})
}

// keep lets time pass while the clients answer.
func (r *accessRig) keep(d time.Duration, vs ...*vpnClient) {
	for end := r.now.Add(d); r.now.Before(end); {
		r.run(time.Second)
		for _, v := range vs {
			for len(r.inbox[v.at]) > 0 {
				v.receive()
			}
		}
	}
}

func TestVPNAccountingRecords(t *testing.T) {
	r := newAccessRig(t, withUsers(func(a *ikeAccess) { a.AcctEvery = 0 }))
	r.grants = map[string]vpnGrant{"alice": {Class: [][]byte{[]byte("c1"), []byte("c2")}, Interim: 10 * time.Minute}}
	v := r.client("198.51.100.1:4500", "a")
	v.mustConnect("alice", "wonderland")
	s := r.last("alice")
	if s.Status != radAcctStart || s.List != "VPN" || s.Iface != r.conn(v).conf.Name || s.Remote != v.at.Addr() || s.Local != ikeB || !slices.Equal(s.Hosts, v.hosts) || len(s.Class) != 2 || s.Authentic != radAuthenticRADIUS {
		t.Errorf("start %+v", s)
	}
	total := uint64(0)
	for range 5 { // over rekeyings of both ends, with more than 32 bits
		v.carry(2_000_000)
		total += 2_000_000
		r.keep(20*time.Second, v)
		if err := v.rekeyChild(); err != nil {
			t.Fatal(err)
		}
		r.keep(61*time.Minute, v)
	}
	v.carry(1)
	total++
	v.bye()
	l := r.books()[s.ID]
	e := l[len(l)-1]
	if e.Status != radAcctStop || e.Cause != radTermUserRequest || e.In != (espUsage{total, total * 1000}) || e.Out != (espUsage{total, total * 3000}) || e.Seconds < 5*61*60 || len(e.Class) != 2 {
		t.Errorf("stop %+v, want %d packets", e, total)
	}
	if n := len(l) - 2; n < 29 || n > 31 {
		t.Errorf("%d interim records in %d s", n, e.Seconds)
	}

	// every way to end
	for _, x := range []struct {
		why   string
		cause uint32
		do    func(v *vpnClient)
	}{
		{"cleared", radTermAdminReset, func(v *vpnClient) { r.e.ClearUser("bob") }},
		{"dead", radTermLostCarrier, func(v *vpnClient) { r.run(10 * time.Minute) }},
		{"time", radTermSessTimeout, func(v *vpnClient) { r.keep(31*time.Minute, v) }},
		{"idle", radTermIdleTimeout, func(v *vpnClient) {
			for range 3 {
				v.carry(1)
				r.keep(8*time.Minute, v)
			}
			if r.sessions() != 1 {
				t.Error("ended although it carried something")
			}
			r.keep(4*time.Minute, v)
		}},
		{"changed", radTermAdminReset, func(v *vpnClient) {
			r.configure(func(c *ikeConnConf) { withUsers(nil)(c); c.Access.Nets = nil })
		}},
		{"stopping", radTermAdminReboot, func(v *vpnClient) { r.e.Shutdown() }},
	} {
		r.records = nil
		r.configure(withUsers(func(a *ikeAccess) { a.AcctEvery = time.Hour }))
		g := vpnGrant{}
		switch x.why {
		case "time":
			g.Limit = 30 * time.Minute
		case "idle":
			g.Idle = 10 * time.Minute
		}
		r.grants["bob"] = g
		w := r.client("198.51.100.2:4500", "b")
		w.mustConnect("bob", "builder")
		w.carry(7)
		x.do(w)
		e := r.last("bob")
		if e.Status != radAcctStop || e.Cause != x.cause || e.In.Packets < 7 {
			t.Errorf("%s: %+v\n%s", x.why, e, r.log)
		}
		r.books()
	}
}

func TestVPNDynRequest(t *testing.T) {
	r := newAccessRig(t, withUsers(nil))
	v, w := r.client("198.51.100.1:4500", "a"), r.client("198.51.100.2:4500", "b")
	v.mustConnect("alice", "wonderland")
	w.mustConnect("alice", "wonderland")
	id := r.records[0].ID
	secs := func(typ byte, n byte) radiusAttr { return radiusAttr{typ, []byte{0, 0, n, 0}} }
	user, sess := radiusAttr{radUserName, []byte("alice")}, radiusAttr{radAcctSessionID, []byte(id)}
	for _, x := range []struct {
		name  string
		code  byte
		attrs []radiusAttr
		want  byte
		cause uint32
		mine  bool
	}{
		{"a switch port", radDisconnectRequest, []radiusAttr{{radCallingStation, []byte("02-00-00-00-01-01")}}, 0, 0, false},
		{"nobody named", radDisconnectRequest, nil, 0, 0, false},
		{"another user", radDisconnectRequest, []radiusAttr{{radUserName, []byte("bob")}}, 0, 0, false},
		{"two sessions", radDisconnectRequest, []radiusAttr{user}, radDisconnectNAK, radErrMultiple, true},
		{"nothing to change", radCoARequest, []radiusAttr{sess}, radCoANAK, radErrMissingAttr, true},
		{"an address", radCoARequest, []radiusAttr{sess, {radFilterID, []byte("x")}}, radCoANAK, radErrUnsupportedAttr, true},
		{"a broken time", radCoARequest, []radiusAttr{sess, {radSessionTimeout, []byte{1}}}, radCoANAK, radErrInvalidValue, true},
		{"times", radCoARequest, []radiusAttr{sess, user, secs(radSessionTimeout, 8), secs(radIdleTimeout, 2)}, radCoAACK, 0, true},
		{"by address", radCoARequest, []radiusAttr{{radFramedIP, w.hosts[0].AsSlice()}, {radCallingStation, []byte("198.51.100.2")}, secs(radIdleTimeout, 1)}, radCoAACK, 0, true},
	} {
		code, cause, mine := r.e.dynRequest(&radiusPacket{Code: x.code, Attrs: x.attrs})
		if code != x.want || cause != x.cause || mine != x.mine {
			t.Errorf("%s: %d %d %v", x.name, code, cause, mine)
		}
	}
	if c := r.conn(v).client; !c.Until.Equal(r.now.Add(2048*time.Second)) || c.Idle != 512*time.Second {
		t.Errorf("%+v", c)
	}
	if code, _, mine := r.e.dynRequest(&radiusPacket{Code: radDisconnectRequest, Attrs: []radiusAttr{sess}}); code != radDisconnectACK || !mine {
		t.Error("not disconnected")
	}
	if x := r.stops("alice"); !slices.Equal(x, []uint32{radTermAdminReset}) {
		t.Errorf("causes %v", x)
	}
	r.books()
	r.configure(func(c *ikeConnConf) {}) // no accounting, no attributes: the user name is enough
	r.run(5 * time.Second)
	if code, cause, _ := r.e.dynRequest(&radiusPacket{Code: radCoARequest, Attrs: []radiusAttr{user, secs(radIdleTimeout, 1)}}); code != radCoAACK {
		t.Errorf("a session keeps the rules of its start: %d %d", code, cause)
	}
}

// TestVPNUsersRandom has users with and without addresses of their own come, go, vanish and
// rekey in any order. The rig checks the addresses, books the records.
func TestVPNUsersRandom(t *testing.T) {
	users := []string{"alice", "bob", "carol"}
	for seed := range int64(8) {
		r := newAccessRig(t, withUsers(func(a *ikeAccess) {
			a.AcctEvery = time.Minute
			a.Pools4 = map[string][]netip.Addr{"P": {ip("10.12.0.1"), ip("10.12.0.2")}}
			a.Pool4 = append(a.Pool4, ip("10.9.0.14"), ip("10.9.0.15"))
		}))
		r.rnd = mrand.New(mrand.NewSource(seed))
		r.e.env.Rand = r.rnd
		some := []vpnGrant{{}, {Addr4: ip("10.9.0.12")}, {Addr4: ip("10.20.0.1"), Addr6: ip("2001:db8:20::1")}, {Pool4: "P"}, {Idle: 90 * time.Second}, {Limit: 3 * time.Minute}, {Addr6: ip("2001:db8:9::2")}}
		r.grants = map[string]vpnGrant{}
		sent := map[string]uint64{}
		type dev struct {
			*vpnClient
			id string // accounting session
		}
		live := map[int]*dev{}
		for step := range 100 {
			if step%10 == 0 { // the server's data changes
				r.grants[users[r.rnd.Intn(3)]] = some[r.rnd.Intn(len(some))]
			}
			i := r.rnd.Intn(5)
			d := live[i]
			switch op := r.rnd.Intn(8); {
			case d == nil && op < 6:
				v := r.client(fmt.Sprintf("198.51.100.%d:%d", 1+i%3, 2000+step), fmt.Sprint("dev", i))
				u := users[i%3]
				if v.connect(u, rigUsers[u]) == nil {
					live[i] = &dev{v, r.conn(v).client.acct.ID}
				}
			case d == nil:
			case op == 0:
				d.bye()
			case op == 1:
				d.at = netip.AddrPortFrom(d.at.Addr(), 1)
				delete(live, i)
			case op == 2:
				if d.linked() == nil && d.rekeyChild() != nil {
					t.Fatal(seed, step)
				}
			}
			for range 1 + r.rnd.Intn(20) {
				r.run(time.Second)
				for i, d := range live {
					for len(r.inbox[d.at]) > 0 {
						d.receive()
					}
					if d.linked() != nil {
						delete(live, i) // preempted, idle or over
					} else if r.rnd.Intn(3) == 0 {
						d.carry(5)
						sent[d.id] += 5
					}
				}
			}
			r.sessions()
			for _, h := range r.hosts {
				if !slices.ContainsFunc(r.e.sessions(r.e.conns["vtemplate1"]), func(c *ikeConn) bool { return slices.Contains(c.client.Hosts, h.prefix.Addr()) }) {
					t.Errorf("a route to nobody: %v", h)
				}
			}
			for id, l := range r.books() {
				if e := l[len(l)-1]; e.Status == radAcctStop && (e.In.Packets != sent[id] || e.Out.Bytes != 3000*sent[id]) {
					t.Errorf("session %s of %s carried %d packets, not %+v", id, e.User, sent[id], e)
				}
			}
			if t.Failed() {
				t.Fatalf("seed %d step %d\n%s", seed, step, r.log)
			}
		}
		r.e.Shutdown()
		r.books()
		if len(r.k.sas)+len(r.k.policies) != 0 {
			t.Fatalf("seed %d: %d SAs left", seed, len(r.k.sas))
		}
	}
}

// ---------------------------------------------------------------- sending

func TestVPNAcctRequest(t *testing.T) {
	r := vpnRecord{Status: radAcctStop, ID: "S", User: "alice", Iface: "vtemplate1.1", Remote: ip("198.51.100.1"), Local: ip("192.0.2.1"), Hosts: []netip.Addr{ip("10.9.0.10"), ip("2001:db8:9::1")},
		Class: [][]byte{{1}, {2}}, Authentic: radAuthenticRADIUS, Seconds: 77, In: espUsage{5, 1 << 33}, Out: espUsage{6, 3<<32 + 9}, Cause: 4, At: time.Unix(1000, 0)}
	b, _, err := vpnAcctRequest(r, "gw", ip("192.0.2.1"), []byte("k"), time.Unix(1030, 0))
	if err != nil {
		t.Fatal(err)
	}
	p, err := parseRadius(b)
	if err != nil {
		t.Fatal(err)
	}
	for typ, want := range map[byte]uint32{radAcctStatusType: 2, radAcctInputOctets: 0, radAcctInputGiga: 2, radAcctInputPackets: 5, radAcctOutputOctets: 9, radAcctOutputGiga: 3, radAcctOutputPackets: 6,
		radAcctSessionTime: 77, radAcctTermCause: 4, radAcctDelay: 30, radEventTimestamp: 1000, radAcctAuthentic: 1, radServiceType: 2, radNASPortType: 5} {
		if got := radiusAttrUint(p, typ); got != want {
			t.Errorf("attribute %d: %d, want %d", typ, got, want)
		}
	}
	n := 0
	for _, a := range p.Attrs {
		n += int(b2i(a.Type == radClass))
	}
	if v, _ := p.get(radFramedIP6); n != 2 || len(v) != 16 {
		t.Errorf("%+v", p.Attrs)
	}
	r.Status = radAcctStart
	if b, _, err = vpnAcctRequest(r, "gw", ip("192.0.2.1"), []byte("k"), time.Unix(1030, 0)); err != nil {
		t.Fatal(err)
	}
	p, _ = parseRadius(b)
	for _, typ := range []byte{radAcctInputOctets, radAcctSessionTime, radAcctTermCause} {
		if _, ok := p.get(typ); ok {
			t.Errorf("a start with attribute %d", typ)
		}
	}
}

func TestVPNAcctSending(t *testing.T) {
	t.Parallel()
	a, b := newDot1xWireServer(t, "k1"), newDot1xWireServer(t, "k2")
	mute := func(s *dot1xWireServer, on bool) { s.mu.Lock(); s.mute = on; s.mu.Unlock() }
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
aaa accounting network VPN start-stop group G
aaa accounting network STOPS stop-only group G
`, a.port(), b.port()))
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	e := newAAAEngine(c, &mu, map[string]*aaaServerStats{}, map[string]*localFail{})
	x := newVPNAcct("ikev2", func() *aaaEngine { mu.Lock(); defer mu.Unlock(); return e })
	x.retry = 50 * time.Millisecond
	rec := func(list, id string, status uint32) vpnRecord {
		return vpnRecord{Status: status, List: list, ID: id, User: "u", Remote: ip("198.51.100.1"), Local: ip("192.0.2.1"), At: time.Now()}
	}
	idle := func() {
		t.Helper()
		for end := time.Now().Add(30 * time.Second); x.status().Waiting > 0; time.Sleep(5 * time.Millisecond) {
			if time.Now().After(end) {
				t.Fatal(x.status())
			}
		}
	}
	got := func(s *dot1xWireServer) (out []string) {
		for _, p := range s.take() {
			id, _ := p.get(radAcctSessionID)
			if n := fmt.Sprint(string(id), radiusAttrUint(p, radAcctStatusType)); len(out) == 0 || out[len(out)-1] != n { // not repetitions
				out = append(out, n)
			}
		}
		return out
	}
	for i := range 5 {
		x.Account(rec("VPN", fmt.Sprint("s", i), radAcctStart))
	}
	idle()
	if g := got(a); fmt.Sprint(g) != "[s01 s11 s21 s31 s41]" || len(got(b)) != 0 {
		t.Errorf("records %v", g)
	}
	// no server answers: the caller does not wait, and all but old interim records arrive later
	mute(a, true)
	mute(b, true)
	began := time.Now()
	x.Account(rec("VPN", "t", radAcctStart))
	for range 100 {
		x.Account(rec("VPN", "t", radAcctInterim))
	}
	x.Account(rec("VPN", "t", radAcctStop))
	if d := time.Since(began); d > time.Second {
		t.Errorf("the engine waited %v", d)
	}
	if n := x.status().Waiting; n != 2 {
		t.Errorf("%d records wait", n)
	}
	time.Sleep(100 * time.Millisecond)
	mute(b, false)
	idle()
	if g := got(b); fmt.Sprint(g) != "[t1 t2]" || x.status().Lost != 0 {
		t.Errorf("records %v, %+v", g, x.status())
	}
	mute(a, false)
	got(a)
	x.Account(rec("STOPS", "u", radAcctStart))
	x.Account(rec("STOPS", "u", radAcctStop))
	idle()
	if g := append(got(a), got(b)...); fmt.Sprint(g) != "[u2]" {
		t.Errorf("stop-only sends %v", g)
	}
	// a list that has gone since is still served, one that never was is not
	mu.Lock()
	old := e
	e = nil
	mu.Unlock()
	if err := x.send(vpnAcctItem{rec("VPN", "v", radAcctStop), old}); err != nil {
		t.Error(err)
	}
	if err := x.send(vpnAcctItem{rec("NONE", "v", radAcctStop), old}); err != errVPNNoList {
		t.Error(err)
	}
	mu.Lock()
	e = old
	mu.Unlock()
	// the router stops while nobody answers
	mute(a, true)
	mute(b, true)
	for i := range 50 {
		x.Account(rec("VPN", fmt.Sprint("w", i), radAcctStop))
	}
	began = time.Now()
	x.drain(500 * time.Millisecond)
	if d := time.Since(began); d > 5*time.Second {
		t.Errorf("stopping took %v", d)
	}
}

func TestVPNAcctQueueLimit(t *testing.T) {
	x := newVPNAcct("ikev2", func() *aaaEngine { return nil })
	stuck := &vpnAcctItem{r: vpnRecord{ID: "first"}}
	q := &vpnAcctQueue{kick: make(chan struct{}, 1), list: []*vpnAcctItem{stuck}} // one that is being sent for ever
	x.queues["L"] = q
	for i := range vpnAcctQueueMax + 500 {
		x.Account(vpnRecord{List: "L", ID: fmt.Sprint(i), Status: radAcctStart + uint32(i%2)}) // starts and stops
	}
	if len(q.list) != vpnAcctQueueMax || q.list[0].r.ID != "first" || x.status().Lost != 501 {
		t.Errorf("%d waiting, %+v", len(q.list), x.status())
	}

	// all sessions of a full router end while an interim record of each waits: every stop
	// record is kept, in place of the interim record
	x = newVPNAcct("subscribers", func() *aaaEngine { return nil })
	q = &vpnAcctQueue{kick: make(chan struct{}, 1), list: []*vpnAcctItem{stuck}}
	x.queues["L"] = q
	for _, status := range []uint32{radAcctStart, radAcctInterim, radAcctInterim, radAcctStop} {
		for i := range subMaxSess {
			x.Account(vpnRecord{List: "L", ID: fmt.Sprint(i), Status: status})
		}
	}
	n := map[uint32]int{}
	for _, it := range q.list[1:] {
		n[it.r.Status]++
	}
	if n[radAcctStart] != subMaxSess || n[radAcctStop] != subMaxSess || n[radAcctInterim] != 0 || len(q.interim) != 0 || x.status().Lost != 0 {
		t.Errorf("waiting %v, %d interim, %+v", n, len(q.interim), x.status())
	}

	// without room an interim record goes before any other
	q.list, x.lost = q.list[:1], 0
	x.Account(vpnRecord{List: "L", ID: "a", Status: radAcctStart})
	x.Account(vpnRecord{List: "L", ID: "a", Status: radAcctInterim})
	for i := range vpnAcctQueueMax - 2 {
		x.Account(vpnRecord{List: "L", ID: fmt.Sprint(i), Status: radAcctStop})
	}
	if q.list[1].r.Status != radAcctStart || q.list[2].r.Status != radAcctStop || len(q.interim) != 0 || x.lost != 1 {
		t.Errorf("%d waiting, %d lost", len(q.list), x.lost)
	}
}

func TestVPNHostRoutes(t *testing.T) {
	c := ipsecParse(t, accessTestConfig)
	conns, _ := ipsecConns(c)
	m := newMainRIB(newFakeFIB())
	index := map[string]int{"vtemplate1": 11, "vtemplate2": 12}
	a := accessRoutes{rib: func(v string) *MainRIB { return m }, ifindex: func(n string) int { return index[n] }}
	via := func(p string) int {
		for _, r := range m.Selected() {
			if r.Prefix == pfx(p) && r.Proto == protoIKEv2 {
				return r.Ifindex
			}
		}
		return 0
	}
	a.set(c, conns)
	host := accessRoute{"vtemplate1", "", pfx("10.77.0.5/32")}
	a.setHosts([]accessRoute{host})
	if via("10.77.0.5/32") != 11 || via("2001:db8:9::/112") != 11 {
		t.Errorf("%v", m.Selected())
	}
	a.set(c, conns) // a change of the configuration keeps it
	if via("10.77.0.5/32") != 11 {
		t.Error("lost by a change")
	}
	a.setHosts(nil)
	if via("10.77.0.5/32") != 0 || via("2001:db8:9::/112") != 11 {
		t.Errorf("%v", m.Selected())
	}
	a.setHosts([]accessRoute{host})
	a.set(nil, nil)
	if len(m.Selected()) != 0 {
		t.Errorf("left: %v", m.Selected())
	}
}

// The whole way of a grant: RADIUS server, EAP, engine.
func TestVPNGrantFromEAP(t *testing.T) {
	addr, _ := eapRadiusServer(t, "s3cret", func(code byte, attrs []radiusAttr) []radiusAttr {
		if code == radAccessAccept {
			attrs = append(attrs, radiusAttr{radFramedIP, []byte{10, 9, 0, 50}}, radiusAttr{radClass, []byte("cls")})
		}
		return attrs
	})
	c, err := parseIOS(fmt.Sprintf("router-id 192.0.2.254\naaa new-model\nradius server A\n address ipv4 127.0.0.1 auth-port %d acct-port 9\n key s3cret\naaa authentication login VPN group radius\n", addr.Port()))
	if err != nil {
		t.Fatal(err)
	}
	m, err := eapMethods(c, newAAAEngine(c, new(sync.Mutex), map[string]*aaaServerStats{}, map[string]*localFail{}), eapPeer{List: "VPN", Remote: ip("198.51.100.1"), Local: ip("192.0.2.1")})
	if err != nil {
		t.Fatal(err)
	}
	conv := newEAPConv(func() ([]eapMethod, error) { return m, nil }, func(f func()) { f() }, func() {})
	r, _ := eapAsk(t, conv, "alice", "wonderland")
	if !r.OK || r.Grant == nil || r.Grant.Addr4 != ip("10.9.0.50") || len(r.Grant.Class) != 1 || r.Grant.Limit == 0 {
		t.Errorf("%+v", r)
	}
}
