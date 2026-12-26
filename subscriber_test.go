package main

import (
	"encoding/binary"
	"encoding/json"
	"fmt"
	"maps"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// Subscriber sessions: the programs run in the interpreter, the servers are real RADIUS
// over 127.0.0.1, the rest of the kernel is subFake.

const subTestText = `aaa new-model
aaa group server radius SUBS
 server name R1
radius server R1
 address ipv4 127.0.0.1 auth-port 1812 acct-port 1813
 key radius-secret-1
 timeout 1
 retransmit 0
aaa authorization network AUTHOR group SUBS
aaa accounting network default start-stop group SUBS
policy-map type control SUBSCRIBERS
 class type control always event session-start
  10 authorize aaa list AUTHOR password lan-secret-1 identifier remote-id
  20 authorize aaa list AUTHOR password lan-secret-1 identifier mac-address
policy-map type control HOSTS
 class type control always event session-start
  10 authorize aaa list AUTHOR identifier source-ip-address
policy-map GOLD
 class class-default
  shape average 8000000
policy-map UP
 class class-default
  police cir 2000000
class-map match-any VOICE
 match dscp ef
policy-map MANY
 class VOICE
  shape average 1000000
 class class-default
  shape average 3000000
ip local pool HOMES 192.0.2.200 192.0.2.201
ip access-list extended KIDS
 10 deny tcp any any eq 25
 20 permit ip any any
interface eth0
 ip address 192.0.2.1/24
 ipv6 address 2001:db8:1::1/64
 service-policy type control SUBSCRIBERS
 ip subscriber l2-connected
  initiator dhcp
  initiator unclassified mac-address
interface eth1
 ip address 198.51.100.1/24
 service-policy type control HOSTS
 ip subscriber routed
  initiator unclassified ip-address
interface eth2
 ip address 203.0.113.1/24
 service-policy type control SUBSCRIBERS
 ip subscriber l2-connected
  initiator dhcp
`

type subFake struct {
	*fakePorts
	boot    string
	nets    map[string][]netip.Prefix
	mu      *sync.Mutex
	greets  []string
	acls    string
	aclFail error
	queues  map[string]map[uint32]uint64
	qFail   error
	raised  []string
	lowered []string
}

func (k *subFake) Now() uint64                     { return k.vm.now }
func (k *subFake) Boot() string                    { return k.boot }
func (k *subFake) Nets(port string) []netip.Prefix { return k.nets[port] }
func (k *subFake) Raise(p string) error            { k.raised = append(k.raised, p); return nil }
func (k *subFake) Lower(p string) error            { k.lowered = append(k.lowered, p); return nil }
func (k *subFake) Greet(p string, m [6]byte, a netip.Addr) {
	k.greets = append(k.greets, fmt.Sprint(p, " ", dotMAC(m), " ", a))
}
func (k *subFake) LoadACLs(s string) error {
	if k.aclFail == nil {
		k.acls = s
	}
	return k.aclFail
}
func (k *subFake) HasACLs() bool { return k.acls != "" }
func (k *subFake) Queues(dev string, set map[uint32]uint64, del []uint32, reset bool) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.qFail != nil {
		return k.qFail
	}
	if reset || k.queues[dev] == nil {
		k.queues[dev] = map[uint32]uint64{}
	}
	for _, n := range del {
		if k.queues[dev][n] == 0 {
			return fmt.Errorf("no class %d", n)
		}
		delete(k.queues[dev], n)
	}
	maps.Copy(k.queues[dev], set)
	return nil
}
func (k *subFake) NoQueues(dev string) { k.mu.Lock(); defer k.mu.Unlock(); delete(k.queues, dev) }

type subRig struct {
	testing.TB
	x    *subscribers
	k    *subFake
	s    *pppRadius
	c    *Config
	mu   sync.Mutex
	t    time.Time
	ribs map[string]*MainRIB
	dir  string
}

func (r *subRig) now() time.Time { r.mu.Lock(); defer r.mu.Unlock(); return r.t }

// add lets time pass, for the daemon and the programs, second by second.
func (r *subRig) add(d time.Duration) {
	for ; d > 0; d -= time.Second {
		r.mu.Lock()
		r.t = r.t.Add(min(d, time.Second))
		r.mu.Unlock()
		r.k.vm.now += uint64(min(d, time.Second))
		r.x.tick()
	}
}

func subParse(t testing.TB, text string) *Config {
	t.Helper()
	c, err := parseIOS("router-id 192.0.2.1\n" + text)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func newSubRig(t testing.TB, edit func(string) string, users map[string]pppRadUser) *subRig {
	s := newPPPRadius(t, "radius-secret-1")
	s.mu.Lock()
	s.users = users
	s.mu.Unlock()
	text := strings.Replace(subTestText, "auth-port 1812 acct-port 1813", fmt.Sprintf("auth-port %d acct-port %[1]d", s.conn.LocalAddr().(*net.UDPAddr).Port), 1)
	if edit != nil {
		text = edit(text)
	}
	r := &subRig{TB: t, s: s, c: subParse(t, text), t: time.Unix(1700000000, 0), ribs: map[string]*MainRIB{}, dir: t.TempDir()}
	r.k = &subFake{mu: new(sync.Mutex), fakePorts: newFakePorts(t, "eth0", "eth1", "eth2"), boot: "b1", nets: map[string][]netip.Prefix{}, queues: map[string]map[uint32]uint64{}}
	r.boot(r.c)
	return r
}

// boot starts a daemon on the same kernel.
func (r *subRig) boot(c *Config) {
	r.Helper()
	var mu sync.Mutex
	e := newAAAEngine(c, &mu, map[string]*aaaServerStats{}, map[string]*localFail{})
	r.x = newSubscribers(func() (subKernel, error) {
		k := *r.k
		b, _ := r.k.fakePorts.open()
		k.fakePorts = b.(*fakePorts)
		k.fakePorts.defs = nil // maps of its own
		r.k = &k
		return &k, nil
	}, func() *aaaEngine { return e })
	r.x.now, r.x.file = r.now, filepath.Join(r.dir, "subscribers.json")
	r.x.rib = func(vrf string) *MainRIB {
		if r.ribs[vrf] == nil {
			r.ribs[vrf] = newMainRIB(nil)
		}
		return r.ribs[vrf]
	}
	r.set(c)
	r.x.running, r.x.stop = true, make(chan struct{})
}

func (r *subRig) set(c *Config) {
	r.Helper()
	r.c = c
	if err := r.x.configure(c, planSubscribers(c)); err != nil {
		r.Fatal(err)
	}
}

// wait takes what the programs reported and waits for the servers' answers.
func (r *subRig) wait() {
	r.Helper()
	r.x.poll()
	pppWait(r, "the logins", func() bool { r.x.mu.Lock(); defer r.x.mu.Unlock(); return len(r.x.wait) == 0 })
	r.x.shape()
}

func pppWait(t testing.TB, what string, f func() bool) {
	t.Helper()
	for end := time.Now().Add(20 * time.Second); !f(); time.Sleep(2 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("%s: not after 20 s", what)
		}
	}
}

var subGW = [6]byte{2, 0, 0, 0, 0, 1}

func subMAC(n int) [6]byte { return [6]byte{2, 1, 0, byte(n >> 16), byte(n >> 8), byte(n)} }

func subEther(dst, src [6]byte, typ uint16, body []byte) []byte {
	return append(binary.BigEndian.AppendUint16(append(append([]byte(nil), dst[:]...), src[:]...), typ), body...)
}

func subARP(mac [6]byte, from, to string) []byte {
	b := []byte{0, 1, 8, 0, 6, 4, 0, 1}
	b = append(append(b, mac[:]...), netip.MustParseAddr(from).AsSlice()...)
	b = append(append(b, make([]byte, 6)...), netip.MustParseAddr(to).AsSlice()...)
	return subEther([6]byte{255, 255, 255, 255, 255, 255}, mac, 0x0806, append(b, make([]byte, 18)...))
}

func subIP(dst, src [6]byte, from, to string, proto byte, body []byte) []byte {
	a, b := netip.MustParseAddr(from), netip.MustParseAddr(to)
	if a.Is6() {
		h := make([]byte, 40)
		h[0], h[6], h[7] = 0x60, proto, 255
		binary.BigEndian.PutUint16(h[4:], uint16(len(body)))
		copy(h[8:], a.AsSlice())
		copy(h[24:], b.AsSlice())
		return subEther(dst, src, 0x86dd, append(h, body...))
	}
	h := make([]byte, 20)
	h[0], h[8], h[9] = 0x45, 64, proto
	binary.BigEndian.PutUint16(h[2:], uint16(20+len(body)))
	copy(h[12:], a.AsSlice())
	copy(h[16:], b.AsSlice())
	return subEther(dst, src, 0x0800, append(h, body...))
}

func subUDP(sport, dport uint16, body []byte) []byte {
	h := binary.BigEndian.AppendUint16(binary.BigEndian.AppendUint16(nil, sport), dport)
	return append(append(binary.BigEndian.AppendUint16(h, uint16(8+len(body))), 0, 0), body...)
}

// in is whether a frame of a host gets in.
func (r *subRig) in(port string, b []byte) bool {
	r.Helper()
	_, ok, _ := r.k.run(port, false, tcFrame{b: b, vlan: -1})
	return ok
}

func (r *subRig) out(port string, b []byte, from string) (tcFrame, bool) {
	r.Helper()
	fr, ok, _ := r.k.run(port, true, tcFrame{b: b, vlan: -1, iif: from})
	return fr, ok
}

func (r *subRig) session(port string, mac [6]byte) *subSess {
	r.x.mu.Lock()
	defer r.x.mu.Unlock()
	return r.x.sess[subKey{Port: port, MAC: mac}]
}

// logins are the requests that the server has seen, and what was wrong with them.
func (r *subRig) logins() ([]*radiusPacket, []string) {
	r.s.mu.Lock()
	defer r.s.mu.Unlock()
	return slices.Clone(r.s.logins), slices.Clone(r.s.bad)
}

func (r *subRig) asked() int { l, _ := r.logins(); return len(l) }

func (r *subRig) book(status uint32) (out []*radiusPacket) {
	r.s.mu.Lock()
	defer r.s.mu.Unlock()
	for _, p := range r.s.books {
		if radiusAttrUint(p, radAcctStatusType) == status {
			out = append(out, p)
		}
	}
	return out
}

func subYes(attrs ...radiusAttr) pppRadUser { return pppRadUser{pw: "lan-secret-1", attrs: attrs} }

func subInt(t byte, v uint32) radiusAttr { return radiusAttr{t, binary.BigEndian.AppendUint32(nil, v)} }

func subWISPr(t byte, bps uint32) radiusAttr {
	return radiusAttr{radVendorSpecific, append(binary.BigEndian.AppendUint32(nil, radVendorWISPr), append([]byte{t, 6}, subU32BE(bps)...)...)}
}
func subU32BE(v uint32) []byte { return binary.BigEndian.AppendUint32(nil, v) }

// ---------------------------------------------------------------- configuration

func TestSubscriberConfig(t *testing.T) {
	c := subParse(t, subTestText)
	text := renderIOS(c)
	back, err := parseIOS(text)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(c.Subscribers, back.Subscribers) {
		t.Errorf("\n%+v\n%+v", c.Subscribers, back.Subscribers)
	}
	for _, l := range []string{"ip subscriber l2-connected", "  initiator unclassified mac-address", " service-policy type control HOSTS",
		"  10 authorize aaa list AUTHOR password lan-secret-1 identifier remote-id"} {
		if !strings.Contains(text, l+"\n") {
			t.Errorf("not rendered: %q\n%s", l, text)
		}
	}
	if s := redactIOS(text); strings.Contains(s, "lan-secret-1") {
		t.Error("the password is shown", s)
	}
	p := planSubscribers(c)
	if l := p.Lines["eth0"]; l.Problem != "" || !l.DHCP || !l.Learn || len(l.Auth) != 2 || l.Auth[0].ID != subIDRemote || l.Auth[1].Password != "lan-secret-1" || l.Acct != "default" {
		t.Errorf("%+v", l)
	}
	if l := p.Lines["eth1"]; !l.Routed || !l.Learn || l.Auth[0].Password != "cisco" || !slices.Contains(l.Own, netip.MustParseAddr("192.0.2.1")) {
		t.Errorf("%+v", l)
	}
	if r := p.Rates["GOLD"]; r.Out != 8000000 || r.NoteOut != "" {
		t.Errorf("GOLD %+v", r)
	}
	if r := p.Rates["UP"]; r.In != 2000000 || r.NoteIn != "" {
		t.Errorf("UP %+v", r)
	}
	if r := p.Rates["MANY"]; r.Out != 4000000 || r.NoteOut == "" {
		t.Errorf("MANY %+v", r)
	}
}

func TestSubscriberConfigGaps(t *testing.T) {
	for _, tc := range []struct{ old, new, problem, note string }{
		{" service-policy type control SUBSCRIBERS\n", "", "service-policy type control", ""},
		{"SUBSCRIBERS\n ip subscriber l2", "NOBODY\n ip subscriber l2", "NOBODY", ""},
		{"aaa authorization network AUTHOR group SUBS\n", "", "aaa authorization network AUTHOR", ""},
		{"  initiator dhcp\n  initiator unclassified mac-address\n", "", "no initiator", ""},
		{"  initiator dhcp\n  init", "  initiator radius-proxy\n  init", "", "radius-proxy"},
		{"  initiator dhcp\n  init", "  initiator dhcp class-aware\n  init", "", "class-aware"},
		{" class type control always event session-start\n  10 authorize aaa list AUTHOR password", " class type control always event account-logon\n  10 service disconnect\n class type control always event session-start\n  5 collect identifier unauthenticated-username\n  10 authorize aaa list AUTHOR password", "", "account-logon"},
	} {
		text := strings.Replace(subTestText, tc.old, tc.new, 1)
		if text == subTestText {
			t.Fatalf("%q is not in the text", tc.old)
		}
		c := subParse(t, text)
		if back, err := parseIOS(renderIOS(c)); err != nil || !reflect.DeepEqual(back.Subscribers, c.Subscribers) {
			t.Errorf("%q: round trip %v", tc.new, err)
		}
		l := planSubscribers(c).Lines["eth0"]
		if (tc.problem == "") != (l.Problem == "") || !strings.Contains(l.Problem, tc.problem) || !strings.Contains(strings.Join(l.Notes, "\n"), tc.note) {
			t.Errorf("%q: problem %q, notes %q", tc.new, l.Problem, l.Notes)
		}
	}
	c := subParse(t, subTestText+"interface eth2\n vrrp 1 address-family ipv4\n  address 203.0.113.254 primary\n")
	if l := planSubscribers(c).Lines["eth2"]; !strings.Contains(strings.Join(l.Notes, "\n"), "VRRP or HSRP") {
		t.Errorf("%+v", l)
	}
	// VPP leaves these ports to the kernel
	c = subParse(t, "dataplane vpp\n port eth0 af-packet v0\n port eth1 af-packet v1\n port eth3 af-packet v3\n"+subTestText)
	if m := vppPortModes(c); !strings.Contains(m["eth0"], "subscriber sessions") || !strings.Contains(m["eth1"], "subscriber sessions") || m["eth3"] != "" {
		t.Errorf("port modes %q", m)
	}
}

// ---------------------------------------------------------------- hosts of a link

func TestSubscriberUnclassified(t *testing.T) {
	a, b, z := subMAC(1), subMAC(2), subMAC(3)
	r := newSubRig(t, nil, map[string]pppRadUser{dotMAC(a): subYes(), dotMAC(b): subYes()})
	if r.x.view.gate("eth0") != 10 || !slices.Contains(r.k.raised, "eth0") {
		t.Fatal("not closed", r.k.raised)
	}
	arp := subARP(a, "192.0.2.10", "192.0.2.1")
	ping := func(m [6]byte, from string) []byte { return subIP(subGW, m, from, "198.51.100.9", 1, make([]byte, 40)) }
	if r.in("eth0", arp) || r.in("eth0", ping(a, "192.0.2.10")) {
		t.Fatal("open to an unknown host")
	}
	if _, ok := r.out("eth0", subIP(a, subGW, "198.51.100.9", "192.0.2.10", 1, nil), "eth1"); ok {
		t.Error("a packet reaches a host without a session")
	}
	r.wait()
	if !slices.Equal(r.k.greets, []string{"eth0 0201.0000.0001 192.0.2.10"}) {
		t.Errorf("greetings %q", r.k.greets)
	}
	if !r.in("eth0", arp) || !r.in("eth0", ping(a, "192.0.2.10")) {
		t.Fatalf("no access after the login: %+v", r.x.status())
	}
	if _, ok := r.out("eth0", subIP(a, subGW, "198.51.100.9", "192.0.2.10", 1, nil), "eth1"); !ok {
		t.Error("nothing comes back")
	}
	l, wrong := r.logins()
	if u, _ := l[0].get(radUserName); string(u) != "0201.0000.0001" || radiusAttrUint(l[0], radServiceType) != 5 || len(wrong) > 0 {
		t.Errorf("login %q %q", u, wrong)
	}

	// what is not his
	for name, f := range map[string][]byte{
		"the router's address":     ping(a, "192.0.2.1"),
		"ARP for the router":       subARP(a, "192.0.2.1", "192.0.2.77"),
		"ARP with another MAC":     func() []byte { f := subARP(a, "192.0.2.10", "192.0.2.1"); f[27]++; return f }(),
		"a router advertisement":   subIP(subGW, a, "fe80::a", "ff02::1", 58, append([]byte{134}, make([]byte, 15)...)),
		"RA behind a header":       subIP(subGW, a, "fe80::a", "ff02::1", 60, append([]byte{58, 0, 1, 4, 0, 0, 0, 0, 134}, make([]byte, 15)...)),
		"an address from nowhere":  ping(a, "10.9.9.9"),
		"another type of Ethernet": subEther(subGW, a, 0x8847, make([]byte, 40)),
		"DHCP of another host":     subIP(subGW, a, "192.0.2.10", "192.0.2.1", 17, subUDP(68, 67, append(make([]byte, 28), append(b[:], make([]byte, 240)...)...))),
	} {
		if r.in("eth0", f) {
			t.Errorf("%s passes", name)
		}
	}
	r.wait()
	if s := r.session("eth0", a); len(s.Addrs) != 1 {
		t.Errorf("addresses %+v", s.Addrs)
	}

	// another host does not get his address, neither by asking for it nor by a login
	if r.in("eth0", subARP(b, "192.0.2.10", "192.0.2.1")) {
		t.Error("takes an address")
	}
	r.wait()
	if s := r.session("eth0", b); s == nil || len(s.Addrs) != 0 || len(s.notes) != 1 || !strings.Contains(s.notes[0], "0201.0000.0001") {
		t.Fatalf("%+v", s)
	}
	if r.in("eth0", ping(b, "192.0.2.10")) || !r.in("eth0", ping(a, "192.0.2.10")) {
		t.Error("the older session does not keep its address")
	}
	r.in("eth0", ping(b, "192.0.2.11"))
	r.wait()
	r.session("eth0", b).notes = nil // now with a session that is up
	if r.in("eth0", ping(b, "192.0.2.10")) {
		t.Error("a host with a session takes an address")
	}
	r.wait()
	if s := r.session("eth0", b); len(s.notes) != 1 || !strings.Contains(s.notes[0], "192.0.2.10/32 belongs to the session of 0201.0000.0001") {
		t.Errorf("the attempt does not show: %q", s.notes)
	}
	if !r.in("eth0", ping(a, "192.0.2.10")) {
		t.Error("the older session lost its address")
	}
	if !r.in("eth0", ping(b, "192.0.2.11")) {
		t.Error("a second address is not learned")
	}

	// a refused host is asked about once a minute
	for range 5 {
		r.in("eth0", subARP(z, "192.0.2.12", "192.0.2.1"))
		r.wait()
	}
	if n := r.asked(); n != 3 {
		t.Errorf("%d logins", n)
	}
	if f := r.x.status().Failures; len(f) != 1 || !strings.Contains(f[0].Reason, "refused by the RADIUS server R1") {
		t.Errorf("%+v", f)
	}
	r.s.mu.Lock()
	r.s.users[dotMAC(z)] = subYes()
	r.s.mu.Unlock()
	r.add(61 * time.Second)
	r.in("eth0", subARP(z, "192.0.2.12", "192.0.2.1"))
	r.wait()
	if !r.in("eth0", subARP(z, "192.0.2.12", "192.0.2.1")) {
		t.Error("not asked about again")
	}

	// without the daemon everything is closed after the lease
	r.k.vm.now += uint64(subLease) + 1
	if r.in("eth0", ping(a, "192.0.2.10")) {
		t.Error("open without a daemon")
	}
}

func TestSubscriberIPv6(t *testing.T) {
	a, b := subMAC(1), subMAC(2)
	r := newSubRig(t, nil, map[string]pppRadUser{dotMAC(a): subYes(), dotMAC(b): subYes()})
	r.k.nets["eth0"] = []netip.Prefix{netip.MustParsePrefix("2001:db8:1::/64")}
	ns := func(m [6]byte, from, target string) []byte {
		return subIP([6]byte{0x33, 0x33, 0xff, 0, 0, 1}, m, from, "ff02::1:ff00:1", 58, append([]byte{135, 0, 0, 0, 0, 0, 0, 0}, netip.MustParseAddr(target).AsSlice()...))
	}
	r.add(5 * time.Second)
	// the search for a duplicate of its link-local address is the first thing of a host
	if r.in("eth0", ns(a, "::", "fe80::a")) {
		t.Fatal("open")
	}
	r.wait()
	if s := r.session("eth0", a); s == nil || !s.Up.IsZero() {
		t.Fatalf("%+v", s)
	}
	r.in("eth0", ns(a, "::", "2001:db8:1::a"))
	r.wait()
	if s := r.session("eth0", a); s.Up.IsZero() || len(s.hosts()) != 1 {
		t.Fatalf("%+v", s.Addrs)
	}
	web := func(m [6]byte, from string) []byte {
		return subIP(subGW, m, from, "2001:db8:9::9", 6, make([]byte, 20))
	}
	if !r.in("eth0", web(a, "2001:db8:1::a")) || !r.in("eth0", ns(a, "fe80::a", "2001:db8:1::1")) {
		t.Error("no access")
	}
	r.in("eth0", ns(b, "::", "fe80::b"))
	r.wait()
	for name, f := range map[string][]byte{"source": web(b, "2001:db8:1::a"), "search": ns(b, "::", "2001:db8:1::a"),
		"advertisement": subIP(subGW, b, "fe80::b", "ff02::1", 58, append([]byte{136, 0, 0, 0, 0x20, 0, 0, 0}, netip.MustParseAddr("2001:db8:1::a").AsSlice()...)),
		"link-local":    subIP(subGW, b, "fe80::a", "2001:db8:1::1", 58, []byte{128, 0, 0, 0})} {
		if r.in("eth0", f) {
			t.Errorf("%s: takes an address of another session", name)
		}
	}
	r.in("eth0", web(b, "2001:db8:77::1"))
	r.wait()
	if r.in("eth0", web(b, "2001:db8:77::1")) {
		t.Error("an address of another network")
	}
	mld := subIP([6]byte{0x33, 0x33, 0, 0, 0, 0x16}, b, "fe80::b", "ff02::16", 0, []byte{58, 0, 5, 2, 0, 0, 1, 0, 143, 0, 0, 0, 0, 0, 0, 1})
	if !r.in("eth0", mld) {
		t.Error("a multicast listener report is dropped")
	}
}

// ---------------------------------------------------------------- DHCP

func subDHCP(typ byte, mac [6]byte, opts map[uint8][]byte) *dhcpPacket {
	p := &dhcpPacket{Op: 1, XID: 7, CHAddr: net.HardwareAddr(mac[:])}
	p.setOpt(optMsgType, []byte{typ})
	for k, v := range opts {
		p.setOpt(k, v)
	}
	return p
}

func TestSubscriberDHCP(t *testing.T) {
	a, b, z := subMAC(1), subMAC(2), subMAC(3)
	r := newSubRig(t, nil, map[string]pppRadUser{
		"line-7":  subYes(radiusAttr{radFramedIP, []byte{203, 0, 113, 50}}),
		dotMAC(b): subYes(),
	})
	old := subscriberRT
	subscriberRT = r.x
	defer func() { subscriberRT = old }()
	pool, err := newDHCPPool(DHCPIfaceConf{Name: "eth2", RangeStart: "203.0.113.10", RangeEnd: "203.0.113.12"}, netip.MustParseAddr("203.0.113.1"), netip.MustParsePrefix("203.0.113.0/24"))
	if err != nil {
		t.Fatal(err)
	}
	var got []*dhcpPacket
	again := make(chan *dhcpPacket, 16)
	var serve func(req *dhcpPacket)
	serve = func(req *dhcpPacket) { // what DHCPServer.receive does
		if !r.x.gate("eth2", req, func() { again <- req }) {
			return
		}
		rep := pool.handle(req)
		if rep == nil {
			return
		}
		if req.msgType() == dhcpRequest && rep.msgType() == dhcpAck && !r.x.bound("eth2", req.CHAddr, rep.YIAddr, dhcpLeaseOf(rep)) {
			return
		}
		got = append(got, rep)
	}
	admitted := func() { // the request comes again when the host is let in
		t.Helper()
		select {
		case req := <-again:
			serve(req)
		case <-time.After(20 * time.Second):
			t.Fatalf("not admitted: %+v", r.x.status().Failures)
		}
	}
	frame := func(m [6]byte, p *dhcpPacket) []byte {
		return subIP([6]byte{255, 255, 255, 255, 255, 255}, m, "0.0.0.0", "255.255.255.255", 17, subUDP(68, 67, p.encode()))
	}
	opt82 := encodeRelayInfo("port-1", "line-7")
	disc := subDHCP(dhcpDiscover, a, map[uint8][]byte{optRelayInfo: opt82})
	if !r.in("eth2", frame(a, disc)) || r.in("eth2", subARP(a, "203.0.113.50", "203.0.113.1")) || r.in("eth2", frame(b, disc)) {
		t.Fatal("what passes before a login is not DHCP alone")
	}
	serve(disc)
	if len(got) != 0 {
		t.Fatal("answered before the login")
	}
	r.wait()
	admitted()
	if len(got) != 1 || got[0].YIAddr != netip.MustParseAddr("203.0.113.50") {
		t.Fatalf("%+v %+v", got, r.x.status().Failures)
	}
	if r.in("eth2", subARP(a, "203.0.113.50", "203.0.113.1")) {
		t.Error("an offer is no address")
	}
	serve(subDHCP(dhcpRequest, a, map[uint8][]byte{optRequested: {203, 0, 113, 50}, optRelayInfo: opt82}))
	if len(got) != 2 || !r.in("eth2", subARP(a, "203.0.113.50", "203.0.113.1")) {
		t.Fatalf("no access with a lease: %+v", got)
	}
	if s := r.session("eth2", a); s.User != "line-7" || s.Up.IsZero() || s.Lease.IsZero() {
		t.Errorf("%+v", s)
	}
	// another address by hand
	r.in("eth2", subARP(a, "203.0.113.60", "203.0.113.1"))
	r.wait()
	if r.in("eth2", subARP(a, "203.0.113.60", "203.0.113.1")) {
		t.Error("an address that DHCP did not give")
	}
	for range 3 {
		serve(subDHCP(dhcpDiscover, z, nil))
		r.wait()
	}
	if len(got) != 2 || len(again) != 0 || r.session("eth2", z) != nil {
		t.Error("a refused host is served")
	}
	serve(subDHCP(dhcpDiscover, b, nil))
	r.wait()
	admitted()
	if len(got) != 3 || got[2].YIAddr != netip.MustParseAddr("203.0.113.10") {
		t.Fatalf("%+v", got)
	}
	r.x.released("eth2", a[:], netip.MustParseAddr("203.0.113.50"))
	if r.session("eth2", a) != nil || r.in("eth2", subARP(a, "203.0.113.50", "203.0.113.1")) {
		t.Error("a release does not end the session")
	}
	r.add(subNoAddress + 2*time.Second)
	if r.session("eth2", b) != nil {
		t.Error("a session without an address stays")
	}
}

func TestSubscriberPoolAndRoute(t *testing.T) {
	users := map[string]pppRadUser{}
	for i := 1; i <= 3; i++ {
		users[dotMAC(subMAC(i))] = subYes(radiusAttr{radFramedPool, []byte("HOMES")})
	}
	users[dotMAC(subMAC(9))] = subYes(radiusAttr{radFramedRoute, []byte("10.7.0.0/16 0.0.0.0 1")})
	r := newSubRig(t, nil, users)
	for i := 1; i <= 3; i++ {
		r.x.gate("eth0", subDHCP(dhcpDiscover, subMAC(i), nil), func() {})
		r.wait()
	}
	var have []string
	for i := 1; i <= 2; i++ {
		s := r.session("eth0", subMAC(i))
		if s == nil {
			t.Fatalf("%+v", r.x.status().Failures)
		}
		have = append(have, s.Grant.Addr4.String())
	}
	if !slices.Equal(have, []string{"192.0.2.200", "192.0.2.201"}) || r.session("eth0", subMAC(3)) != nil {
		t.Error(have)
	}
	m := subMAC(9)
	r.in("eth0", subARP(m, "192.0.2.9", "192.0.2.1"))
	r.wait()
	if !r.in("eth0", subIP(subGW, m, "10.7.3.3", "198.51.100.9", 6, make([]byte, 20))) {
		t.Error("a host behind the subscriber's router is dropped")
	}
	route := func() *Route {
		m := r.ribs[""]
		m.mu.Lock()
		defer m.mu.Unlock()
		return m.byProto[protoSub][netip.MustParsePrefix("10.7.0.0/16")]
	}
	if c := route(); c == nil || c.NextHop != netip.MustParseAddr("192.0.2.9") {
		t.Errorf("no route: %+v", c)
	}
	r.x.clear("", dotMAC(m), "", "")
	if route() != nil {
		t.Error("the route stays")
	}
}

// ---------------------------------------------------------------- routed

func TestSubscriberRouted(t *testing.T) {
	r := newSubRig(t, nil, map[string]pppRadUser{"10.5.0.1": {pw: "cisco"}, "2001:db8:5::/64": {pw: "cisco"}})
	via := subMAC(1)
	pk := func(from string) []byte {
		to := "192.0.2.77"
		if strings.Contains(from, ":") {
			to = "2001:db8:9::9"
		}
		return subIP(subGW, via, from, to, 6, make([]byte, 20))
	}
	if !r.in("eth1", subARP(via, "198.51.100.2", "198.51.100.1")) || r.in("eth1", pk("10.5.0.1")) || r.in("eth1", pk("10.5.0.2")) || r.in("eth1", pk("2001:db8:5::1")) {
		t.Fatal("before a login only ARP passes")
	}
	r.wait()
	if !r.in("eth1", pk("10.5.0.1")) || r.in("eth1", pk("10.5.0.2")) || !r.in("eth1", pk("2001:db8:5::1")) || !r.in("eth1", pk("2001:db8:5::2")) {
		t.Errorf("%+v", r.x.status())
	}
	back := func(to string) []byte { return subIP(via, subGW, "192.0.2.77", to, 6, make([]byte, 20)) }
	if _, ok := r.out("eth1", back("10.5.0.1"), "eth0"); !ok {
		t.Error("nothing comes back")
	}
	if _, ok := r.out("eth1", back("10.5.0.2"), "eth0"); ok {
		t.Error("a packet for a host without a session")
	}
	if _, ok := r.out("eth1", back("198.51.100.2"), ""); !ok {
		t.Error("the router cannot speak to its neighbor")
	}
}

// ---------------------------------------------------------------- floods

func TestSubscriberFlood(t *testing.T) {
	users := map[string]pppRadUser{}
	for i := range 20 {
		users[dotMAC(subMAC(1<<16+i))] = subYes()
	}
	r := newSubRig(t, nil, users)
	n, second := 0, uint64(1<<30)
	asked := 0
	for s := range 12 { // each second 3000 invented hosts, and the real ones try once
		for i := range 30 {
			for range 100 {
				n++
				r.in("eth0", subARP(subMAC(n), "192.0.2.99", "192.0.2.1"))
			}
			if i < 20 {
				r.in("eth0", subARP(subMAC(1<<16+i), fmt.Sprintf("192.0.2.%d", 100+i), "192.0.2.1"))
			}
			if i%3 == 0 {
				r.wait()
			}
		}
		r.k.vm.now += second
		r.mu.Lock()
		r.t = r.t.Add(time.Second)
		r.mu.Unlock()
		r.x.tick()
		if s == 2 {
			asked = r.asked()
		}
	}
	for i := range 20 {
		if r.session("eth0", subMAC(1<<16+i)) == nil {
			t.Errorf("host %d was pushed out by the flood", i)
		}
	}
	t.Logf("%d invented hosts: %d logins, %d in the first 3 s", n, r.asked(), asked)
	if r.asked() > 12*(subNewPerSec+subRepPerSec) {
		t.Error("the flood reaches the server")
	}
	if len(r.x.failures) > subFailMax || r.x.logged > 2000 {
		t.Error("lists grow")
	}
	if seen, _ := r.k.Dump(sbmSeen); len(seen) > 4096 {
		t.Error(len(seen))
	}
}

// ---------------------------------------------------------------- speed, lists, limits

func TestSubscriberSpeedAndList(t *testing.T) {
	a, b, m, bad := subMAC(1), subMAC(2), subMAC(3), subMAC(4)
	av := func(s string) radiusAttr { return radiusAttr{radVendorSpecific, radiusCiscoAVPair(s)} }
	r := newSubRig(t, nil, map[string]pppRadUser{
		dotMAC(a): subYes(av("ip:sub-qos-policy-in=UP"), av("ip:sub-qos-policy-out=GOLD"), radiusAttr{radFilterID, []byte("KIDS.in")}),
		dotMAC(b): subYes(subWISPr(radWISPrUp, 1000000), subWISPr(radWISPrDown, 5000000)),
		dotMAC(m): subYes(av("ip:sub-qos-policy-out=MANY")), dotMAC(bad): subYes(av("ip:sub-qos-policy-out=NONE")),
	})
	for i, h := range [][6]byte{a, b, m, bad} {
		r.in("eth0", subARP(h, fmt.Sprintf("192.0.2.%d", 10+i), "192.0.2.1"))
	}
	r.wait()
	if r.session("eth0", bad) != nil {
		t.Error("an unknown policy")
	}
	sa, sb, sm := r.session("eth0", a), r.session("eth0", b), r.session("eth0", m)
	want := map[uint32]uint64{sa.N: 8000000, sb.N: 5000000, sm.N: 4000000}
	if !reflect.DeepEqual(r.k.queues["eth0"], want) {
		t.Errorf("queues %v, not %v", r.k.queues, want)
	}
	if len(sm.notes) != 1 {
		t.Errorf("%q", sm.notes)
	}
	down := func(h [6]byte, to string) []byte { return subIP(h, subGW, "198.51.100.9", to, 6, make([]byte, 1400)) }
	if fr, ok := r.out("eth0", down(a, "192.0.2.10"), "eth1"); !ok || fr.prio != qosMajor<<16|sa.N {
		t.Errorf("class %x", fr.prio)
	}
	fr, ok, _ := r.k.run("eth0", false, tcFrame{b: subIP(subGW, a, "192.0.2.10", "198.51.100.9", 6, make([]byte, 20)), vlan: -1})
	if !ok || fr.prio>>16 != subACLMajor || !strings.Contains(r.k.acls, fmt.Sprintf("meta priority %x:%x goto l1", subACLMajor, fr.prio&0xffff)) {
		t.Errorf("list %x\n%s", fr.prio, r.k.acls)
	}

	// b sends for five seconds as fast as it can: 1 Mbit/s and one burst
	passed := 0
	up := subIP(subGW, b, "192.0.2.11", "198.51.100.9", 17, make([]byte, 1000))
	for range 50000 {
		if r.in("eth0", up) {
			passed += len(up)
		}
		r.k.vm.now += 100000
	}
	if bps := (passed - 25000) * 8 / 5; bps < 980000 || bps > 1020000 {
		t.Errorf("%d bit/s", bps)
	}

	// no queues: policed
	r.k.qFail = errNoIface
	r.x.mu.Lock()
	r.x.ports["eth0"].queues.dirty = true
	r.x.mu.Unlock()
	r.x.shape()
	if fr, _ := r.out("eth0", down(b, "192.0.2.11"), "eth1"); fr.prio != 0 {
		t.Error("a class that is not there")
	}
	passed = 0
	for range 50000 {
		if _, ok := r.out("eth0", down(b, "192.0.2.11"), "eth1"); ok {
			passed += 1454
		}
		r.k.vm.now += 100000
	}
	if bps := (passed - 125000) * 8 / 5; bps < 4900000 || bps > 5100000 {
		t.Errorf("%d bit/s", bps)
	}
	r.k.qFail = nil
	r.mu.Lock()
	r.t = r.t.Add(sessQoSRetry + time.Second)
	r.mu.Unlock()
	r.x.shape()
	if !sb.queued || !reflect.DeepEqual(r.k.queues["eth0"], want) {
		t.Errorf("queues do not come back: %v", r.k.queues)
	}

	// the server changes its mind
	coa := func(code byte, attrs ...radiusAttr) (byte, uint32) {
		c, cause, mine := r.x.dynRequest(&radiusPacket{Code: code, Attrs: append([]radiusAttr{{radUserName, []byte(dotMAC(b))}}, attrs...)})
		if !mine {
			t.Fatal("not found")
		}
		return c, cause
	}
	if c, _ := coa(radCoARequest, subWISPr(radWISPrDown, 9000000), radiusAttr{radFilterID, []byte("KIDS")}); c != radCoAACK {
		t.Error("CoA refused")
	}
	r.x.shape()
	if r.k.queues["eth0"][sb.N] != 9000000 || sb.Filter != "KIDS" || sb.rate.In != 1000000 {
		t.Errorf("%v %+v", r.k.queues, sb.rate)
	}
	if c, cause := coa(radCoARequest, radiusAttr{radFilterID, []byte("NOTHING")}); c != radCoANAK || cause != radErrInvalidValue || sb.Filter != "KIDS" {
		t.Error(c, cause)
	}
	if c, _ := coa(radDisconnectRequest); c != radDisconnectACK || r.session("eth0", b) != nil {
		t.Error("Disconnect")
	}
	r.x.shape()
	if r.k.queues["eth0"][sb.N] != 0 {
		t.Error("the class stays")
	}

	// a changed policy changes its sessions
	r.set(subParse(t, strings.Replace(subTestText, "shape average 8000000", "shape average 6000000", 1)))
	r.x.shape()
	if r.k.queues["eth0"][sa.N] != 6000000 {
		t.Error(r.k.queues)
	}
	// a list that goes leaves nobody without one
	r.set(subParse(t, strings.Replace(subTestText, "ip access-list extended KIDS", "ip access-list extended OTHER", 1)))
	if r.session("eth0", a) != nil || r.k.acls != "" {
		t.Error("open without its list")
	}
}

func TestSubscriberLimits(t *testing.T) {
	a, b := subMAC(1), subMAC(2)
	r := newSubRig(t, nil, map[string]pppRadUser{dotMAC(a): subYes(subInt(radIdleTimeout, 60)), dotMAC(b): subYes(subInt(radSessionTimeout, 100), subInt(radInterimEvery, 60))})
	r.in("eth0", subARP(a, "192.0.2.10", "192.0.2.1"))
	r.in("eth0", subARP(b, "192.0.2.11", "192.0.2.1"))
	r.wait()
	for i := range 4 {
		r.add(30 * time.Second)
		r.in("eth0", subIP(subGW, a, "192.0.2.10", "198.51.100.9", 6, make([]byte, 20)))
		r.x.flush(true)
		if i == 2 { // a Stop makes interim records that still wait needless
			pppWait(t, "the interim record", func() bool { return len(r.book(radAcctInterim)) == 1 })
		}
	}
	if r.session("eth0", a) == nil || r.session("eth0", b) != nil {
		t.Error("the session time, or an idle time in spite of traffic")
	}
	r.add(80 * time.Second)
	if r.session("eth0", a) != nil {
		t.Error("the idle time")
	}
	r.x.flush(true)
	pppWait(t, "the records", func() bool { return len(r.book(radAcctStop)) == 2 })
	for _, p := range r.book(radAcctStop) {
		u, _ := p.get(radUserName)
		cause, n := radiusAttrUint(p, radAcctTermCause), radiusAttrUint(p, radAcctInputPackets)
		if string(u) == dotMAC(a) && (cause != radTermIdleTimeout || n != 4) || string(u) == dotMAC(b) && (cause != radTermSessTimeout || radiusAttrUint(p, radAcctSessionTime) != 100) {
			t.Errorf("%s: cause %d, %d packets", u, cause, n)
		}
		if _, ok := p.get(radFramedProtocol); ok {
			t.Error("Framed-Protocol of a host without PPP")
		}
	}
	if len(r.book(radAcctStart)) != 2 || len(r.book(radAcctInterim)) != 1 {
		t.Error(len(r.book(radAcctStart)), len(r.book(radAcctInterim)))
	}
}

// ---------------------------------------------------------------- the daemon ends and starts

func TestSubscriberRestart(t *testing.T) {
	a, b := subMAC(1), subMAC(2)
	r := newSubRig(t, nil, map[string]pppRadUser{dotMAC(a): subYes(subWISPr(radWISPrDown, 5000000)), dotMAC(b): subYes()})
	r.in("eth0", subARP(a, "192.0.2.10", "192.0.2.1"))
	r.in("eth0", subARP(b, "192.0.2.11", "192.0.2.1"))
	r.wait()
	ping := func(m [6]byte, from string) bool {
		return r.in("eth0", subIP(subGW, m, from, "198.51.100.9", 1, make([]byte, 40)))
	}
	for range 7 {
		ping(a, "192.0.2.10")
	}
	id := r.session("eth0", a).ID
	r.x.halt(true)
	if !ping(a, "192.0.2.10") {
		t.Fatal("closed while the daemon is away")
	}
	b0, _ := os.ReadFile(r.x.file)
	if strings.Contains(string(b0), "lan-secret") {
		t.Error("a password in the file")
	}
	r.add(0)
	c := r.c
	r.t = r.t.Add(20 * time.Second)
	r.k.vm.now += uint64(20 * time.Second)
	r.boot(c)
	r.x.shape()
	s := r.session("eth0", a)
	if s == nil || s.ID != id || !ping(a, "192.0.2.10") || !ping(b, "192.0.2.11") || r.asked() != 2 {
		t.Fatalf("sessions are lost: %+v", r.x.status())
	}
	r.x.mu.Lock()
	r.x.look(s)
	r.x.mu.Unlock()
	if s.In.Packets != 8 || r.k.queues["eth0"][s.N] != 5000000 {
		t.Errorf("%+v %v", s.In, r.k.queues)
	}

	// a session whose interface went meanwhile is closed in the books
	r.x.halt(true)
	r.k.ifs["eth0"] = 77
	r.boot(c)
	if r.session("eth0", a) != nil {
		t.Error("a session on another interface")
	}
	r.x.flush(true)
	pppWait(t, "the stops", func() bool { return len(r.book(radAcctStop)) == 2 })
	if len(r.book(radAcctStart)) != 2 {
		t.Error("starts", len(r.book(radAcctStart)))
	}

	// a stop that no server took is sent by the next daemon, once
	r.in("eth0", subARP(a, "192.0.2.10", "192.0.2.1"))
	r.wait()
	r.x.flush(true)
	pppWait(t, "the start", func() bool { return len(r.book(radAcctStart)) == 3 })
	var f subSaved
	r.x.clear("", "", "", "")
	r.x.mu.Lock()
	rec := r.x.records[len(r.x.records)-1]
	r.x.records = nil // the daemon dies before it is sent
	r.x.ending[rec.ID] = rec
	r.x.dirty = true
	r.x.mu.Unlock()
	r.x.flush(true)
	raw, _ := os.ReadFile(r.x.file)
	if err := json.Unmarshal(raw, &f); err != nil || len(f.Ends) != 1 {
		t.Fatalf("%v %s", err, raw)
	}
	r.boot(c)
	r.x.flush(true)
	pppWait(t, "the stop of before", func() bool { return len(r.book(radAcctStop)) == 3 })
	pppWait(t, "that it is forgotten", func() bool { r.x.mu.Lock(); defer r.x.mu.Unlock(); return len(r.x.ending) == 0 })
}

func TestSubscriberIfaceComesAndGoes(t *testing.T) {
	a := subMAC(1)
	r := newSubRig(t, nil, map[string]pppRadUser{dotMAC(a): subYes()})
	r.in("eth0", subARP(a, "192.0.2.10", "192.0.2.1"))
	r.wait()
	r.k.raised = nil
	r.k.ifs["eth0"] = 99
	held := func() map[string]bool {
		old := subscriberRT
		defer func() { subscriberRT = old }()
		subscriberRT = r.x
		return subHeld(r.c, r.k.Index, nil)
	}
	if !held()["eth0"] || r.x.mayUp("eth0", 99) {
		t.Error("a new device may come up open")
	}
	for k := range r.k.on {
		if k.port == "eth0" {
			delete(r.k.on, k)
		}
	}
	r.add(time.Second)
	if held()["eth0"] || !slices.Contains(r.k.raised, "eth0") || r.session("eth0", a) != nil || r.in("eth0", subARP(a, "192.0.2.10", "192.0.2.1")) {
		t.Error("the new device is not closed")
	}
	// removed from the configuration: open, and nothing is left
	c := subParse(t, strings.Replace(subTestText, " ip subscriber l2-connected\n  initiator dhcp\n  initiator unclassified mac-address\n", "", 1))
	r.set(c)
	if !r.in("eth0", subARP(a, "192.0.2.10", "192.0.2.1")) {
		t.Error("still closed")
	}
	if len(held()) != 0 {
		t.Error(held())
	}
	r.x.halt(false)
	if got := r.k.attached(); len(got) != 0 {
		t.Error(got)
	}
	if _, err := os.Stat(r.x.file); err == nil {
		t.Error("the file stays")
	}
}

func TestSubscriberAccountingOn(t *testing.T) {
	r := newSubRig(t, nil, map[string]pppRadUser{dotMAC(subMAC(1)): subYes()})
	acctOn(r.x.client)
	r.in("eth0", subARP(subMAC(1), "192.0.2.10", "192.0.2.1"))
	r.wait()
	r.x.flush(true)
	pppWait(t, "a start", func() bool { return len(r.book(radAcctStart)) == 1 })
	r.s.mu.Lock()
	defer r.s.mu.Unlock()
	if len(r.s.books) != 2 || radiusAttrUint(r.s.books[0], radAcctStatusType) != radAcctOn {
		t.Error("Accounting-On is not first")
	}
}

func TestSubscriberGreeting(t *testing.T) {
	f := subGreeting(subMAC(1), subGW, netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("192.0.2.10"))
	if h, ok := parseARP(f); !ok || h.IP != netip.MustParseAddr("192.0.2.1") {
		t.Errorf("%x", f)
	}
	f = subGreeting(subMAC(1), subGW, netip.MustParseAddr("fe80::1"), netip.MustParseAddr("2001:db8::a"))
	if len(f) != 14+40+32 || vrrp6Checksum(netip.MustParseAddr("fe80::1"), netip.MustParseAddr("2001:db8::a"), 58, f[54:]) != 0 {
		t.Errorf("%x", f)
	}
}
