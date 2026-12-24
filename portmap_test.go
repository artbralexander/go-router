package main

import (
	"bufio"
	"context"
	"encoding/binary"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

const pmBase = `router-id 192.0.2.1
vrf definition guest
!
ip access-list extended MAP
 deny ip host 10.0.0.66 any
 deny tcp any any eq 7777
 permit ip any any
!
interface eth0
 ip address 203.0.113.2/24
 ip nat outside
!
interface lan0
 ip address 10.0.0.1/24
 ip nat inside
 ip nat port-mapping
!
interface dmz0
 ip address 10.0.9.1/24
 ip nat inside
!
ip nat inside source static tcp 10.0.0.9 80 interface eth0 8080
ip ssh server
`

// pmRig is an engine with a clock, a recorded kernel and one outside address.
type pmRig struct {
	t       *testing.T
	e       *pmEngine
	set     *pmSettings
	now     time.Time
	scripts []string
	fail    error
	busy    map[pmPortKey]bool
	news    []string
}

func newPMRig(t *testing.T, cfg string) *pmRig {
	t.Helper()
	x := &pmRig{t: t, e: newPMEngine(), now: time.Unix(1_800_000_000, 0), busy: map[pmPortKey]bool{}}
	x.e.now = func() time.Time { return x.now }
	x.e.sockets = func() (map[pmPortKey]bool, error) { return x.busy, nil }
	x.e.notify = func(vrf string, reset bool) { x.news = append(x.news, fmt.Sprint(vrf, reset)) }
	x.e.file = filepath.Join(t.TempDir(), "maps.json")
	old, oldDel := runNft, ctDeleteFn
	runNft = func(s string) error {
		if x.fail != nil {
			return x.fail
		}
		x.scripts = append(x.scripts, s)
		return nil
	}
	ctDeleteFn = func(CTFilter) (int, error) { return 0, nil }
	t.Cleanup(func() { runNft, ctDeleteFn = old, oldDel })
	x.config(cfg)
	x.wan("203.0.113.2")
	return x
}

func (x *pmRig) config(cfg string) {
	x.t.Helper()
	c := mustIOS(x.t, cfg)
	if err := bindObjectGroups(c); err != nil {
		x.t.Fatal(err)
	}
	x.set = pmSettingsOf(c)
	if err := x.e.configure(x.set); err != nil {
		x.t.Fatal(err)
	}
}

func (x *pmRig) wan(a string) {
	x.t.Helper()
	var addr netip.Addr
	if a != "" {
		addr = ip(a)
	}
	if err := x.e.setOutside("", "eth0", addr); err != nil {
		x.t.Fatal(err)
	}
}

func (x *pmRig) last() string {
	if len(x.scripts) == 0 {
		return ""
	}
	return x.scripts[len(x.scripts)-1]
}

func pmHost(a string) pmPeer { return pmPeer{Iface: "lan0", Host: ip(a)} }

func pmTCP(port, outside uint16) pmRequest {
	return pmRequest{Proto: 6, Port: port, Outside: outside, Exact: true, Source: "upnp"}
}

func TestPortMapConfigRoundTrip(t *testing.T) {
	text := pmBase + `ip nat port-mapping outside eth0
ip nat port-mapping access-list MAP
ip nat port-mapping ports 2000 3000
ip nat port-mapping lease 600
ip nat port-mapping limit host 5
ip nat port-mapping limit total 50
ip nat port-mapping protocol pcp
ip nat port-mapping protocol nat-pmp
ip nat port-mapping ipv6-pinhole
ip nat port-mapping upnp version 1
ip nat port-mapping upnp port 5000
`
	c := mustIOS(t, text)
	want := &PortMapConfig{Interfaces: []string{"lan0"}, Outside: []string{"eth0"}, AccessList: "MAP", FirstPort: 2000, LastPort: 3000, MaxLease: 600, HostLimit: 5, TotalLimit: 50,
		Protocols: []string{"pcp", "nat-pmp"}, Pinholes: true, IGDVersion: 1, HTTPPort: 5000}
	if !reflect.DeepEqual(c.PortMap, want) {
		t.Fatalf("%+v", c.PortMap)
	}
	out := renderIOS(c)
	d := mustIOS(t, out)
	if !reflect.DeepEqual(c.PortMap, d.PortMap) {
		t.Fatalf("%+v\n%s", d.PortMap, out)
	}
	for _, bad := range []string{"ports 0 5", "ports 9 5", "lease 5", "limit host 0", "limit total 99999", "protocol x", "upnp version 3", "upnp port 80"} {
		if _, err := parseIOS(pmBase + "ip nat port-mapping " + bad + "\n"); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	// a section without settings is the same as none
	for _, js := range []string{`{"router_id":"192.0.2.1","port_mapping":{}}`} {
		if c, err := parseConfig([]byte(js)); err != nil || c.PortMap != nil {
			t.Errorf("%v %+v", err, c)
		}
	}
	if c := mustIOS(t, natInterfaces); c.PortMap != nil {
		t.Error("on by default")
	}
}

// Nothing may listen on an outside interface, nor in a VRF without one.
func TestPortMapPlan(t *testing.T) {
	c := mustIOS(t, pmBase+`interface eth0
 ip nat port-mapping
interface g0
 vrf forwarding guest
 ip address 10.1.0.1/24
 ip nat inside
 ip nat port-mapping
interface x0
 ip nat port-mapping
`)
	p := planPortMap(c)
	if len(p.Realms) != 1 || !slices.Equal(p.Realms[0].In, []string{"lan0"}) || !slices.Equal(p.Realms[0].Out, []string{"eth0"}) {
		t.Fatalf("%+v", p)
	}
	for n, want := range map[string]string{"eth0": "outside interface", "g0": "no outside interface", "x0": "not an inside"} {
		if !strings.Contains(p.Idle[n], want) {
			t.Errorf("%s: %q", n, p.Idle[n])
		}
	}
	c.PortMap.Outside = []string{"eth7"}
	if p := planPortMap(c); len(p.Realms) != 0 || !strings.Contains(p.Idle["lan0"], "port-mapping outside") {
		t.Errorf("%+v", p)
	}
}

func TestPortMapRuleset(t *testing.T) {
	_, s := natRuleset(t, pmBase+"firewall\n input-policy drop\n")
	for _, want := range []string{`iifname { "lan0" } udp dport 5351`, `iifname { "lan0" } udp dport 1900`, `iifname { "lan0" } tcp dport 2869`, "set pm4 {",
		"ct status dnat ip daddr . meta l4proto . th dport @pm4 counter accept"} {
		if !strings.Contains(s, want) {
			t.Errorf("missing %q\n%s", want, s)
		}
	}
	if strings.Contains(s, "pm6") {
		t.Error("IPv6 without ipv6-pinhole")
	}
	for _, l := range strings.Split(s, "\n") {
		if strings.Contains(l, "5351") && strings.Contains(l, "eth0") {
			t.Errorf("open on the outside: %s", l)
		}
	}
	if _, s := natRuleset(t, natInterfaces); strings.Contains(s, "pm4") || strings.Contains(s, "5351") {
		t.Error("rules without the feature")
	}
}

func TestPortMapPolicy(t *testing.T) {
	x := newPMRig(t, pmBase+"ip nat port-mapping access-list MAP\nip nat port-mapping limit host 3\nip nat port-mapping limit total 4\nip nat port-mapping lease 1000\n")
	x.busy[pmPortKey{6, 6000}] = true
	try := func(name string, p pmPeer, r pmRequest, want error) pmMapping {
		t.Helper()
		m, err := x.e.request(p, r)
		if !errors.Is(err, want) || want == nil && err != nil {
			t.Errorf("%s: %v, want %v", name, err, want)
		}
		return m
	}
	a, b := pmHost("10.0.0.5"), pmHost("10.0.0.6")
	try("low port", a, pmTCP(80, 80), errPMRange)
	try("static NAT", a, pmTCP(80, 8080), errPMConflict)
	try("the router's upnp port", a, pmTCP(80, 2869), errPMRouter)
	try("a socket of the router", a, pmTCP(80, 6000), errPMRouter)
	try("denied port", a, pmTCP(80, 7777), errPMDenied)
	try("denied host", pmHost("10.0.0.66"), pmTCP(80, 5000), errPMDenied)
	try("another interface", pmPeer{Iface: "dmz0", Host: ip("10.0.9.5")}, pmTCP(80, 5000), errPMOff)
	try("another VRF", pmPeer{VRF: "guest", Iface: "g0", Host: ip("10.1.0.5")}, pmTCP(80, 5000), errPMOff)
	try("IPv6", pmHost("2001:db8::5"), pmTCP(80, 5000), errPMOff)
	try("another protocol", a, pmRequest{Proto: 47, Port: 1, Source: "pcp"}, errPMDenied)
	m := try("good", a, pmTCP(80, 5000), nil)
	if m.Lease != 1000*time.Second || !m.Expires.Equal(x.now.Add(1000*time.Second)) {
		t.Errorf("a permanent lease was not bounded: %+v", m)
	}
	s := strings.Join(x.scripts, "\n")
	for _, want := range []string{"203.0.113.2 . 5000 timeout 1003s : 10.0.0.5 . 80", "10.0.0.5 . 80 timeout 1003s : 203.0.113.2 . 5000", `iifname "eth0" meta l4proto tcp dnat ip to ip daddr . tcp dport map @t0_tcp_in`} {
		if !strings.Contains(s, want) {
			t.Errorf("missing %q in\n%s", want, s)
		}
	}
	try("the port of another host", b, pmTCP(80, 5000), errPMConflict)
	// NAT-PMP asks for it and gets another port
	if m := try("suggested", b, pmRequest{Proto: 6, Port: 5000, Outside: 5000, Source: "nat-pmp"}, nil); m.Outside == 5000 || m.Outside < 1024 {
		t.Errorf("%+v", m)
	}
	try("2nd", a, pmTCP(81, 5001), nil)
	try("3rd", a, pmTCP(82, 5002), nil)
	try("host limit", a, pmTCP(83, 5003), errPMHostLimit)
	try("renewal at the limit", a, pmTCP(82, 5002), nil)
	try("total limit", b, pmTCP(83, 5003), errPMFull)

	// another host cannot remove or see them
	if n, _ := x.e.remove(b, "", func(m *pmMapping) bool { return m.Outside == 5000 }); n != 0 {
		t.Error("removed another host's mapping")
	}
	if len(x.e.of(b)) != 1 {
		t.Errorf("%+v", x.e.of(b))
	}
	// the kernel refuses: nothing changes
	n := len(x.e.maps)
	if _, err := x.e.remove(a, "", func(m *pmMapping) bool { return m.Outside == 5002 }); err != nil || len(x.e.maps) != n-1 {
		t.Fatal(err)
	}
	x.fail = errors.New("no")
	try("kernel", a, pmTCP(90, 5009), errPMKernel)
	x.fail = nil
	if len(x.e.maps) != n-1 {
		t.Error("a mapping the kernel does not have")
	}
	// leases end
	x.now = x.now.Add(1001 * time.Second)
	x.e.expire(func(string, netip.Addr) bool { return true })
	if len(x.e.maps) != 0 || x.e.stats.Expired == 0 {
		t.Errorf("left: %+v", x.e.maps)
	}
	if s := x.last(); strings.Contains(s, "add element") || !strings.Contains(s, "delete table ip bgprouter_portmap") /* all of it, after the error */ {
		t.Errorf("%s", s)
	}
}

// A new outside address starts a new epoch; losing it for a while does not.
func TestPortMapOutsideChange(t *testing.T) {
	x := newPMRig(t, pmBase)
	a := pmHost("10.0.0.5")
	if _, err := x.e.request(a, pmTCP(80, 5000)); err != nil {
		t.Fatal(err)
	}
	x.now = x.now.Add(100 * time.Second)
	x.wan("")
	if _, err := x.e.request(a, pmTCP(80, 5001)); err != errPMNoAddress {
		t.Error(err)
	}
	if !strings.Contains(x.last(), "delete table ip bgprouter_portmap") {
		t.Error(x.last())
	}
	x.wan("203.0.113.2")
	if _, sec, _ := x.e.outside(""); sec != 100 {
		t.Errorf("epoch %d", sec)
	}
	x.news = nil
	x.wan("203.0.113.77")
	if _, sec, _ := x.e.outside(""); sec != 0 || !slices.Contains(x.news, "true") {
		t.Errorf("epoch %d, news %v", sec, x.news)
	}
	if s := x.last(); !strings.Contains(s, "203.0.113.77 . 5000 timeout") || !strings.Contains(s, "203.0.113.77 . 5000") || strings.Contains(s, "203.0.113.2 ") {
		t.Errorf("rules of the old address:\n%s", s)
	}
}

func TestPortMapRestart(t *testing.T) {
	x := newPMRig(t, pmBase)
	a := pmHost("10.0.0.5")
	x.now = x.now.Add(50 * time.Second)
	r := pmTCP(80, 5000)
	r.Lease, r.Nonce, r.Source, r.Desc = 100*time.Second, "\x00\x01nonce\xff56789", "pcp", "a \"quoted\" ; name\n"
	if _, err := x.e.request(a, r); err != nil {
		t.Fatal(err)
	}
	if _, err := x.e.request(a, pmTCP(81, 5001)); err != nil {
		t.Fatal(err)
	}
	x.e.save()
	uuid := x.e.id()
	e := newPMEngine()
	e.now, e.sockets, e.file = x.e.now, x.e.sockets, x.e.file
	x.now = x.now.Add(30 * time.Second)
	if err := e.configure(x.set); err != nil {
		t.Fatal(err)
	}
	if err := e.setOutside("", "eth0", ip("203.0.113.2")); err != nil {
		t.Fatal(err)
	}
	if len(e.maps) != 2 || e.id() != uuid || e.maps[0].Nonce != r.Nonce || !strings.Contains(x.last(), "5000 timeout 73s") {
		t.Fatalf("%+v\n%s", e.maps, x.last())
	}
	if _, sec, _ := e.outside(""); sec != 80 {
		t.Errorf("epoch %d: clients would think the router lost its state", sec)
	}
	// the policy changed in the meantime
	x.e = e
	x.config(pmBase + "ip nat port-mapping ports 5001 6000\n")
	if len(e.maps) != 1 || e.maps[0].Outside != 5001 {
		t.Errorf("%+v", e.maps)
	}
	// off: no table, no file
	if err := e.configure(nil); err != nil || len(e.maps) != 0 || !strings.Contains(x.last(), "delete table") {
		t.Error(err, x.last())
	}
	if m, _ := filepath.Glob(e.file); len(m) != 0 {
		t.Error("the state file stayed")
	}
}

// "show firewall explain" knows the ports that are open now.
func TestPortMapExplain(t *testing.T) {
	x := newPMRig(t, pmBase)
	old := portMaps
	portMaps = x.e
	defer func() { portMaps = old }()
	c := mustIOS(t, pmBase)
	k := FWPacket{In: "eth0", Out: "lan0", Proto: 6, Src: ip("198.51.100.1"), Dst: ip("10.0.0.5"), SPort: 1000, DPort: 80, ICMPType: -1, ICMPCode: -1}
	if r, err := explainFirewall(c, k); err != nil || r.Verdict != "drop" {
		t.Errorf("%+v %v", r, err)
	}
	if _, err := x.e.request(pmHost("10.0.0.5"), pmTCP(80, 5000)); err != nil {
		t.Fatal(err)
	}
	if r, err := explainFirewall(c, k); err != nil || r.Verdict != "accept" {
		t.Errorf("%+v %v", r, err)
	}
}

// A reload of the firewall gets the accept elements.
func TestPortMapKeep(t *testing.T) {
	x := newPMRig(t, pmBase)
	if _, err := x.e.request(pmHost("10.0.0.5"), pmTCP(80, 5000)); err != nil {
		t.Fatal(err)
	}
	if s := x.last(); strings.Contains(s, "inet bgprouter pm4") {
		t.Errorf("a set that is not there:\n%s", s)
	}
	_, script := natRuleset(t, pmBase)
	if s := x.e.keep(script); !strings.Contains(s, "add element inet bgprouter pm4 { 10.0.0.5 . tcp . 80 timeout ") {
		t.Errorf("%s", s)
	}
	if _, err := x.e.request(pmHost("10.0.0.5"), pmTCP(81, 5001)); err != nil || !strings.Contains(x.last(), "flush set inet bgprouter pm4") {
		t.Error(err, x.last())
	}
	x.e.noFirewall()
	if _, err := x.e.request(pmHost("10.0.0.5"), pmTCP(82, 5002)); err != nil || strings.Contains(x.last(), "inet bgprouter") {
		t.Error(err, x.last())
	}
}

var pmScriptRE = regexp.MustCompile(`^[a-zA-Z0-9_ .:;,{}@"&+=/\n-]*$`)

// Random requests of several hosts in all protocols: whatever they send, the table
// stays within the policy, and nothing of their text is in a script.
func TestPortMapRandomRequests(t *testing.T) {
	x := newPMRig(t, pmBase+"ip nat port-mapping access-list MAP\nip nat port-mapping ports 5000 5040\nip nat port-mapping limit host 8\nip nat port-mapping limit total 20\nip nat port-mapping ipv6-pinhole\nipv6 access-list MAP\n permit ipv6 any any\n")
	rng := rand.New(rand.NewPCG(1, 2))
	hosts := []string{"10.0.0.5", "10.0.0.6", "10.0.0.7", "10.0.0.66", "2001:db8::5", "2001:db8::6"}
	port := func() uint16 { return []uint16{0, 80, 5000, 5001, 5020, 5040, 5041, 7777, 8080, 65535}[rng.IntN(10)] }
	owner := map[string]string{}
	granted := 0
	for i := range 6000 {
		h := hosts[rng.IntN(len(hosts))]
		p := pmHost(h)
		life := []uint32{0, 1, 60, 7200, 0xffffffff}[rng.IntN(5)]
		switch rng.IntN(3) {
		case 0:
			b := binary.BigEndian.AppendUint32(binary.BigEndian.AppendUint16(binary.BigEndian.AppendUint16([]byte{0, byte(1 + rng.IntN(2)), 0, 0}, port()), port()), life)
			(&pmpHandler{x.e, x.set, p}).answer(b)
		case 1:
			client := h
			if rng.IntN(4) == 0 {
				client = hosts[rng.IntN(len(hosts))]
			}
			b := pcpMapReq(client, []string{"nonce-aaaaaa", "nonce-bbbbbb"}[rng.IntN(2)], byte([]int{0, 6, 17, 6}[rng.IntN(4)]), port(), port(), life)
			if rng.IntN(3) == 0 {
				b = append(b, pcpOptPreferFailure, 0, 0, 0)
			}
			(&pmpHandler{x.e, x.set, p}).answer(b)
		case 2:
			g := x.igd(p)
			if p.Host.Is6() {
				g.soapCall(igdFirewall6, igdFirewall6.urn(1)+"#AddPinhole", soapReq(igdFirewall6, "AddPinhole", "RemoteHost", "", "RemotePort", "0", "InternalClient", hosts[rng.IntN(len(hosts))],
					"InternalPort", fmt.Sprint(port()), "Protocol", "6", "LeaseTime", fmt.Sprint(life)))
				break
			}
			g.soapCall(igdIPConn, igdIPConn.urn(1)+"#AddPortMapping", soapReq(igdIPConn, "AddPortMapping", "NewRemoteHost", "", "NewExternalPort", fmt.Sprint(port()), "NewProtocol", "TCP",
				"NewInternalPort", fmt.Sprint(port()), "NewInternalClient", hosts[rng.IntN(len(hosts))], "NewEnabled", "1", "NewPortMappingDescription", "$(reboot); `x` } add rule", "NewLeaseDuration", fmt.Sprint(life)))
		}
		if i%50 == 0 {
			x.now = x.now.Add(time.Duration(rng.IntN(100)) * time.Second)
			x.e.expire(func(string, netip.Addr) bool { return true })
		}
		per, tot, ports := map[string]int{}, map[bool]int{}, map[string]bool{}
		cur := map[string]string{}
		for _, m := range x.e.maps {
			per[m.Host.String()]++
			tot[m.v6()]++
			k := fmt.Sprint(m.Proto, " ", m.Outside)
			if m.v6() {
				k += " " + m.Host.String()
			}
			if ports[k] {
				t.Fatalf("step %d: port %s twice", i, k)
			}
			ports[k], cur[k] = true, m.Host.String()
			if owner[k] != "" && owner[k] != m.Host.String() {
				t.Fatalf("step %d: %s went from %s to %s", i, k, owner[k], m.Host)
			}
			if m.Outside < 5000 || m.Outside > 5040 || m.Host == ip("10.0.0.66") || m.Expires.Sub(x.now) > pmMaxLease*time.Second {
				t.Fatalf("step %d: %+v", i, m)
			}
		}
		for h, n := range per {
			if n > 8 {
				t.Fatalf("step %d: %s has %d", i, h, n)
			}
		}
		if tot[false] > 20 || tot[true] > 20 {
			t.Fatalf("step %d: %v", i, tot)
		}
		owner = cur
		granted = max(granted, len(cur))
	}
	if granted < 15 {
		t.Errorf("only %d mappings at once: the test tests little", granted)
	}
	for _, s := range x.scripts {
		if !pmScriptRE.MatchString(s) || strings.Contains(s, "reboot") {
			t.Fatalf("text of a request in a script:\n%s", s)
		}
	}
}

// ---------------------------------------------------------------- NAT-PMP and PCP

func pcpMapReq(client, nonce string, proto byte, port, outside uint16, life uint32) []byte {
	b := binary.BigEndian.AppendUint32([]byte{2, pcpMap, 0, 0}, life)
	c := ip(client).As16()
	b = append(append(b, c[:]...), nonce...)
	b = binary.BigEndian.AppendUint16(binary.BigEndian.AppendUint16(append(b, proto, 0, 0, 0), port), outside)
	return append(b, make([]byte, 16)...)
}

func TestNATPMP(t *testing.T) {
	x := newPMRig(t, pmBase)
	x.now = x.now.Add(7 * time.Second)
	h := &pmpHandler{x.e, x.set, pmHost("10.0.0.5")}
	ask := func(req string, want string) {
		t.Helper()
		if got := h.answer(mustHex(req)); fmt.Sprintf("%x", got) != want {
			t.Errorf("%s: got %x, want %s", req, got, want)
		}
	}
	ask("0000", "0080000000000007cb007102")
	ask("00020000005013880000003c", "00820000000000070050"+"1388"+"0000003c")
	ask("0002000000500050ffffffff", "00820000000000070050"+"1388"+"00015180") // the port it has, a bounded lease
	r := h.answer(mustHex("0001000000500050000000ff"))                        // UDP, and the low port becomes another one
	if got := fmt.Sprintf("%x", r); got != "00810000000000070050"+fmt.Sprintf("%04x", h.of(17))+"000000ff" || h.of(17) < 1024 {
		t.Errorf("%s", got)
	}
	ask("00020000005000000000"+"0000", "0082000000000007"+"0050"+"0000"+"00000000")
	ask("0009", "0089000500000007")
	ask("00020000", "")
	ask("0082000000500050ffffffff", "") // an answer
	ask("01", "")
	if len(x.e.maps) != 1 || x.e.maps[0].Proto != 17 {
		t.Errorf("%+v", x.e.maps)
	}
	x.wan("")
	ask("0000", "008000030000000700000000")
}

func (h *pmpHandler) of(proto uint8) uint16 {
	for _, m := range h.eng.of(h.peer) {
		if m.Proto == proto {
			return m.Outside
		}
	}
	return 0
}

func TestPCP(t *testing.T) {
	x := newPMRig(t, pmBase+"ip nat port-mapping ipv6-pinhole\nip nat port-mapping limit host 2\n")
	h := &pmpHandler{x.e, x.set, pmHost("10.0.0.5")}
	code := func(name string, b []byte, want byte) []byte {
		t.Helper()
		r := h.answer(b)
		if len(r) < 24 || len(r)%4 != 0 || len(r) > pcpMaxLen || r[0] != 2 || r[1]&0x80 == 0 || r[3] != want {
			t.Errorf("%s: %x, want code %d", name, r, want)
			return make([]byte, 60)
		}
		return r
	}
	const n1, n2 = "aaaaaaaaaaaa", "bbbbbbbbbbbb"
	r := code("map", pcpMapReq("10.0.0.5", n1, 6, 80, 5000, 600), pcpSuccess)
	if string(r[24:36]) != n1 || binary.BigEndian.Uint16(r[42:]) != 5000 || netip.AddrFrom16([16]byte(r[44:60])).Unmap() != ip("203.0.113.2") || binary.BigEndian.Uint32(r[4:]) != 600 {
		t.Errorf("%x", r)
	}
	code("another client's nonce", pcpMapReq("10.0.0.5", n2, 6, 80, 5000, 600), pcpNotAuthorized)
	code("its deletion", pcpMapReq("10.0.0.5", n2, 6, 80, 0, 0), pcpNotAuthorized)
	code("another address", pcpMapReq("10.0.0.6", n1, 6, 81, 5001, 600), pcpAddressMismatch)
	third := append(pcpMapReq("10.0.0.5", n1, 6, 81, 5001, 600), 1, 0, 0, 16)
	code("THIRD_PARTY", append(third, make([]byte, 16)...), pcpUnsuppOption)
	code("FILTER", append(append(pcpMapReq("10.0.0.5", n1, 6, 81, 5001, 600), 3, 0, 0, 20), make([]byte, 20)...), pcpUnsuppOption)
	code("option cut short", append(pcpMapReq("10.0.0.5", n1, 6, 81, 5001, 600), 2, 0, 0, 9), pcpMalformedOption)
	code("optional option", append(pcpMapReq("10.0.0.5", n1, 6, 80, 5000, 600), 200, 0, 0, 0), pcpSuccess)
	prefer := func(port uint16) []byte {
		return append(pcpMapReq("10.0.0.5", n1, 6, 81, port, 600), pcpOptPreferFailure, 0, 0, 0)
	}
	code("prefer failure, low port", prefer(443), pcpCannotProvide)
	if r := code("prefer failure", prefer(5009), pcpSuccess); len(r) != 64 || r[60] != pcpOptPreferFailure {
		t.Errorf("option not repeated: %x", r)
	}
	code("quota", pcpMapReq("10.0.0.5", n1, 6, 82, 0, 600), pcpUserQuota)
	code("all ports", pcpMapReq("10.0.0.5", n1, 0, 0, 0, 600), pcpUnsuppProtocol)
	code("sctp", pcpMapReq("10.0.0.5", n1, 132, 5, 0, 600), pcpUnsuppProtocol)
	v1 := pcpMapReq("10.0.0.5", n1, 6, 80, 0, 600)
	v1[0] = 1
	code("version", v1, pcpUnsuppVersion)
	peer := pcpMapReq("10.0.0.5", n1, 6, 80, 0, 600)
	peer[1] = 2
	code("PEER", peer, pcpUnsuppOpcode)
	ann := pcpMapReq("10.0.0.5", n1, 6, 80, 0, 0)[:24]
	ann[1] = pcpAnnounce
	code("announce", ann, pcpSuccess)
	code("short", ann[:20], pcpMalformed)
	if r := h.answer([]byte{2, 0x81, 0, 0}); r != nil {
		t.Errorf("answered an answer: %x", r)
	}
	code("delete all", pcpMapReq("10.0.0.5", n1, 0, 0, 0, 0), pcpSuccess)
	if len(x.e.maps) != 0 {
		t.Errorf("%+v", x.e.maps)
	}
	// IPv6: the host's own address and port
	h.peer = pmHost("2001:db8::5")
	r = code("pinhole", pcpMapReq("2001:db8::5", n1, 17, 6000, 7000, 600), pcpSuccess)
	if binary.BigEndian.Uint16(r[42:]) != 6000 || netip.AddrFrom16([16]byte(r[44:60])) != ip("2001:db8::5") {
		t.Errorf("%x", r)
	}
	if m := x.e.maps; len(m) != 1 || !m[0].v6() {
		t.Errorf("%+v", m)
	}
}

// ---------------------------------------------------------------- UPnP

func soapReq(s *igdService, action string, kv ...string) []byte {
	b := `<?xml version="1.0"?><s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body><u:` + action + ` xmlns:u="` + s.urn(1) + `">`
	for i := 0; i < len(kv); i += 2 {
		b += "<" + kv[i] + ">" + xmlText(kv[i+1]) + "</" + kv[i] + ">"
	}
	return []byte(b + "</u:" + action + "></s:Body></s:Envelope>")
}

func (x *pmRig) igd(p pmPeer) *igdHost {
	return &igdHost{eng: x.e, set: x.set, peer: p, uuid: x.e.id(), version: x.set.conf.version(), traffic: func(string) (rx, tx [2]uint64) { return }}
}

func TestIGDActions(t *testing.T) {
	x := newPMRig(t, pmBase+"ip nat port-mapping ipv6-pinhole\n")
	g := x.igd(pmHost("10.0.0.5"))
	call := func(s *igdService, action string, want string, kv ...string) string {
		t.Helper()
		_, out := g.soapCall(s, `"`+s.urn(1)+"#"+action+`"`, soapReq(s, action, kv...))
		if !strings.Contains(out, want) {
			t.Errorf("%s %v: want %q in\n%s", action, kv, want, out)
		}
		if err := xml.Unmarshal([]byte(out), new(struct{ XMLName xml.Name })); err != nil {
			t.Errorf("%s: %v", action, err)
		}
		return out
	}
	add := func(ext, client, port string) []string {
		return []string{"NewRemoteHost", "", "NewExternalPort", ext, "NewProtocol", "TCP", "NewInternalPort", port, "NewInternalClient", client,
			"NewEnabled", "1", "NewPortMappingDescription", "<game> & \"co\"", "NewLeaseDuration", "0"}
	}
	key := func(ext string) []string {
		return []string{"NewRemoteHost", "", "NewExternalPort", ext, "NewProtocol", "TCP"}
	}
	c := igdIPConn
	call(c, "GetExternalIPAddress", "<NewExternalIPAddress>203.0.113.2</NewExternalIPAddress>")
	call(c, "GetStatusInfo", "Connected")
	call(c, "AddPortMapping", "AddPortMappingResponse", add("5000", "10.0.0.5", "80")...)
	call(c, "AddPortMapping", "<errorCode>606<", add("5001", "10.0.0.6", "80")...)
	call(c, "AddPortMapping", "<errorCode>606<", add("80", "10.0.0.5", "80")...)
	call(c, "AddPortMapping", "<errorCode>718<", add("8080", "10.0.0.5", "80")...)
	call(c, "AddPortMapping", "<errorCode>402<", add("x", "10.0.0.5", "80")...)
	call(c, "AddPortMapping", "<errorCode>402<", add("99999", "10.0.0.5", "80")...)
	call(c, "GetSpecificPortMappingEntry", "<NewLeaseDuration>86400</NewLeaseDuration>", key("5000")...)
	call(c, "GetSpecificPortMappingEntry", "&lt;game&gt;", key("5000")...)
	call(c, "GetGenericPortMappingEntry", "<NewExternalPort>5000<", "NewPortMappingIndex", "0")
	call(c, "GetGenericPortMappingEntry", "<errorCode>713<", "NewPortMappingIndex", "1")
	call(c, "AddAnyPortMapping", "NewReservedPort", add("80", "10.0.0.5", "81")...)
	call(c, "GetListOfPortMappings", "PortMappingEntry", "NewStartPort", "1", "NewEndPort", "65535", "NewProtocol", "TCP", "NewManage", "0", "NewNumberOfPorts", "0")
	call(c, "NoSuchAction", "<errorCode>401<")
	call(igdL3F, "GetDefaultConnectionService", "WANConnectionDevice:2")
	call(igdCommon, "GetTotalBytesSent", "<NewTotalBytesSent>0<")

	other := x.igd(pmHost("10.0.0.6"))
	if _, out := other.soapCall(c, c.urn(1)+"#DeletePortMapping", soapReq(c, "DeletePortMapping", key("5000")...)); !strings.Contains(out, "<errorCode>714<") {
		t.Errorf("another host's mapping: %s", out)
	}
	if _, out := other.soapCall(c, c.urn(1)+"#GetGenericPortMappingEntry", soapReq(c, "GetGenericPortMappingEntry", "NewPortMappingIndex", "0")); !strings.Contains(out, "<errorCode>713<") {
		t.Errorf("sees another host's mapping: %s", out)
	}
	call(c, "DeletePortMapping", "DeletePortMappingResponse", key("5000")...)
	if x.set.conf.IGDVersion = 1; true {
		g.version = 1
		call(c, "AddAnyPortMapping", "<errorCode>401<", add("80", "10.0.0.5", "81")...)
		g.version = 2
	}
	// pinholes
	g.peer = pmHost("2001:db8::5")
	pin := func(client, remote, lease string) []string {
		return []string{"RemoteHost", remote, "RemotePort", "0", "InternalClient", client, "InternalPort", "6000", "Protocol", "17", "LeaseTime", lease}
	}
	f := igdFirewall6
	out := call(f, "AddPinhole", "<UniqueID>", pin("2001:db8::5", "2001:db8:9::1", "600")...)
	id := regexp.MustCompile(`<UniqueID>(\d+)<`).FindStringSubmatch(out)[1]
	call(f, "AddPinhole", "<errorCode>606<", pin("2001:db8::6", "", "600")...)
	call(f, "AddPinhole", "<errorCode>402<", pin("2001:db8::5", "", "0")...)
	call(f, "UpdatePinhole", "UpdatePinholeResponse", "UniqueID", id, "NewLeaseTime", "700")
	call(f, "DeletePinhole", "DeletePinholeResponse", "UniqueID", id)
	call(f, "DeletePinhole", "<errorCode>704<", "UniqueID", id)
}

func TestIGDDescriptions(t *testing.T) {
	x := newPMRig(t, pmBase)
	for _, v := range []int{1, 2} {
		g := x.igd(pmHost("10.0.0.5"))
		g.version = v
		d := g.describe(true)
		if err := xml.Unmarshal([]byte(d), new(struct{ XMLName xml.Name })); err != nil {
			t.Error(err)
		}
		if !strings.Contains(d, fmt.Sprintf("InternetGatewayDevice:%d<", v)) || strings.Contains(d, "WANIPv6FirewallControl") != (v == 2) {
			t.Errorf("version %d:\n%s", v, d)
		}
		for _, s := range []*igdService{igdL3F, igdCommon, igdIPConn, igdFirewall6} {
			text := s.scpd(v)
			if err := xml.Unmarshal([]byte(text), new(struct{ XMLName xml.Name })); err != nil {
				t.Error(err)
			}
			// every argument has its variable
			for _, m := range regexp.MustCompile(`<relatedStateVariable>(\w+)<`).FindAllStringSubmatch(text, -1) {
				if !strings.Contains(text, "><name>"+m[1]+"</name><dataType>") {
					t.Errorf("%s version %d: no variable %s", s.kind, v, m[1])
				}
			}
			for _, e := range g.events(s) {
				if !strings.Contains(text, `sendEvents="yes"><name>`+e[0]+"<") {
					t.Errorf("%s version %d: event %s is not described", s.kind, v, e[0])
				}
			}
		}
	}
}

func TestSOAPParserRefuses(t *testing.T) {
	good := string(soapReq(igdIPConn, "X", "a", "1"))
	if a, args, err := parseSOAP([]byte(good)); err != nil || a != "X" || args["a"] != "1" {
		t.Fatal(a, args, err)
	}
	for name, s := range map[string]string{
		"empty": "", "not xml": "a=1", "doctype": strings.Replace(good, "?>", `?><!DOCTYPE x [<!ENTITY a "b">]>`, 1), "entity": strings.Replace(good, ">1<", ">&a;<", 1),
		"twice": strings.Replace(good, "<a>1</a>", "<a>1</a><a>2</a>", 1), "deep": strings.Replace(good, "<a>1</a>", "<a><b>1</b></a>", 1),
		"long": strings.Replace(good, ">1<", ">"+strings.Repeat("x", 2000)+"<", 1), "huge": good + strings.Repeat(" ", soapMaxBody), "cut": good[:len(good)-20],
		"many": strings.Replace(good, "<a>1</a>", strings.Repeat("<a/>", 600), 1),
	} {
		if _, _, err := parseSOAP([]byte(s)); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

func TestSSDPParse(t *testing.T) {
	msg := func(st string) []byte {
		return []byte("M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 90\r\nST: " + st + "\r\n\r\n")
	}
	q, ok := parseSSDP(msg("ssdp:all"))
	if !ok || q.MX != 5 || q.ST != "ssdp:all" {
		t.Errorf("%+v %v", q, ok)
	}
	for _, bad := range []string{"", "a b", strings.Repeat("x", 200), "a\x00"} {
		if _, ok := parseSSDP(msg(bad)); ok {
			t.Errorf("ST %q accepted", bad)
		}
	}
	all := ssdpTargets(igdTree(2, true), 2, "0b0c0d0e-0000-4000-8000-000000000000")
	for st, n := range map[string]int{"ssdp:all": len(all), "upnp:rootdevice": 1, upnpDevice + "InternetGatewayDevice:1": 1, upnpDevice + "InternetGatewayDevice:2": 1,
		upnpDevice + "InternetGatewayDevice:3": 0, upnpService + "WANIPConnection:1": 1, "urn:x:1": 0, "uuid:0b0c0d0e-0000-4000-8000-000000000000": 1} {
		if m := ssdpMatch(all, st); len(m) != n || n == 1 && m[0].nt != st {
			t.Errorf("%s: %+v", st, m)
		}
	}
}

// ---------------------------------------------------------------- the server

type pmPacket struct {
	b    []byte
	addr net.Addr
}

// pmConnFake is a packet socket in memory.
type pmConnFake struct {
	in, out chan pmPacket
	done    chan struct{}
	once    sync.Once
}

func newPMConn() *pmConnFake {
	return &pmConnFake{in: make(chan pmPacket, 16), out: make(chan pmPacket, 512), done: make(chan struct{})}
}
func (c *pmConnFake) ReadFrom(b []byte) (int, net.Addr, error) {
	select {
	case p := <-c.in:
		return copy(b, p.b), p.addr, nil
	case <-c.done:
		return 0, nil, net.ErrClosed
	}
}
func (c *pmConnFake) WriteTo(b []byte, a net.Addr) (int, error) {
	select {
	case c.out <- pmPacket{slices.Clone(b), a}:
	default:
	}
	return len(b), nil
}
func (c *pmConnFake) Close() error                     { c.once.Do(func() { close(c.done) }); return nil }
func (c *pmConnFake) LocalAddr() net.Addr              { return &net.UDPAddr{} }
func (c *pmConnFake) SetDeadline(time.Time) error      { return nil }
func (c *pmConnFake) SetReadDeadline(time.Time) error  { return nil }
func (c *pmConnFake) SetWriteDeadline(time.Time) error { return nil }

type pmListenerFake struct {
	done chan struct{}
	once sync.Once
}

func (l *pmListenerFake) Accept() (net.Conn, error) { <-l.done; return nil, net.ErrClosed }
func (l *pmListenerFake) Close() error              { l.once.Do(func() { close(l.done) }); return nil }
func (l *pmListenerFake) Addr() net.Addr            { return &net.TCPAddr{} }

type pmSrvRig struct {
	*pmRig
	s         *pmServer
	pmp, ssdp *pmConnFake
	info      pmIfInfo
	standby   bool
	vips      []netip.Addr
	out       string
	opens     int
	events    chan string // what a subscriber got
}

func newPMSrvRig(t *testing.T, cfg string) *pmSrvRig {
	x := &pmSrvRig{pmRig: newPMRig(t, cfg), out: "203.0.113.2", events: make(chan string, 16),
		info: pmIfInfo{Index: 3, Up: true, Addrs: []netip.Prefix{pfx("10.0.0.1/24"), pfx("fe80::1/64"), pfx("2001:db8::1/64")}}}
	x.s = newPMServer(x.e, pmEnv{
		iface:   func(string) (pmIfInfo, error) { return x.info, nil },
		outside: func(pmRealmPlan, string) (string, netip.Addr) { return "eth0", ip(x.out) },
		group:   func(string) (bool, []netip.Addr) { return x.standby, x.vips },
		traffic: func(string) (rx, tx [2]uint64) { return },
		listenPMP: func(_ string, v6 bool) (net.PacketConn, error) {
			c := newPMConn()
			if !v6 {
				x.pmp = c
				x.opens++
			}
			return c, nil
		},
		listenSD: func(_ string, _ int, v6 bool) (net.PacketConn, error) {
			c := newPMConn()
			if !v6 {
				x.ssdp = c
			}
			return c, nil
		},
		listenTCP: func(string, int, bool) (net.Listener, error) { return &pmListenerFake{done: make(chan struct{})}, nil },
		dial: func(_ context.Context, _ string, to netip.AddrPort) (net.Conn, error) {
			a, b := net.Pipe()
			go func() {
				defer b.Close()
				r, err := http.ReadRequest(bufio.NewReader(b))
				if err != nil {
					return
				}
				body, _ := io.ReadAll(r.Body)
				x.events <- fmt.Sprintf("%s %s %s seq %s %s", to, r.Method, r.URL.Path, r.Header.Get("SEQ"), body)
				_, _ = io.WriteString(b, "HTTP/1.1 200 OK\r\n\r\n")
			}()
			return a, nil
		},
	})
	x.s.now = x.e.now
	x.s.configure(x.set)
	x.s.refresh()
	t.Cleanup(x.s.close)
	return x
}

func (x *pmSrvRig) http(method, path, from, host string, body []byte, hdr ...string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, path, strings.NewReader(string(body)))
	r.RemoteAddr, r.Host = from, host
	r = r.WithContext(context.WithValue(r.Context(), http.LocalAddrContextKey, net.Addr(&net.TCPAddr{IP: net.IPv4(10, 0, 0, 1), Port: 2869})))
	for i := 0; i < len(hdr); i += 2 {
		r.Header.Set(hdr[i], hdr[i+1])
	}
	w := httptest.NewRecorder()
	x.s.igdServe("lan0", w, r)
	return w
}

// What a browser can be made to send opens nothing, and other hosts than those on the
// subnet get no answer.
func TestIGDHTTPAccess(t *testing.T) {
	x := newPMSrvRig(t, pmBase)
	const me, at = "10.0.0.5:40000", "10.0.0.1:2869"
	body := soapReq(igdIPConn, "AddPortMapping", "NewRemoteHost", "", "NewExternalPort", "5000", "NewProtocol", "TCP", "NewInternalPort", "80", "NewInternalClient", "10.0.0.5",
		"NewEnabled", "1", "NewPortMappingDescription", "x", "NewLeaseDuration", "0")
	act := []string{"Content-Type", `text/xml; charset="utf-8"`, "SOAPAction", `"` + igdIPConn.urn(1) + `#AddPortMapping"`}
	for _, c := range []struct {
		name, method, path, from, host string
		hdr                            []string
		code                           int
	}{
		{"rebound name", "POST", "/ctl/ipc", me, "evil.example:2869", act, 403},
		{"another address", "POST", "/ctl/ipc", me, "10.0.0.9:2869", act, 403},
		{"no host", "POST", "/ctl/ipc", me, "", act, 403},
		{"origin", "POST", "/ctl/ipc", me, at, append([]string{"Origin", "http://evil.example"}, act...), 403},
		{"null origin", "POST", "/ctl/ipc", me, at, append([]string{"Origin", "null"}, act...), 403},
		{"fetch", "GET", "/igd.xml", me, at, []string{"Sec-Fetch-Site", "cross-site"}, 403},
		{"form", "POST", "/ctl/ipc", me, at, []string{"Content-Type", "text/plain", "SOAPAction", act[3]}, 415},
		{"off link", "POST", "/ctl/ipc", "198.51.100.7:4000", at, act, 403},
		{"the router itself", "POST", "/ctl/ipc", "10.0.0.1:4000", at, act, 403},
		{"no such service", "POST", "/ctl/zzz", me, at, act, 404},
		{"no such page", "GET", "/../etc/passwd", me, at, nil, 404},
		{"method", "PUT", "/igd.xml", me, at, nil, 405},
	} {
		if w := x.http(c.method, c.path, c.from, c.host, body, c.hdr...); w.Code != c.code || len(x.e.maps) != 0 {
			t.Errorf("%s: %d, %d mappings", c.name, w.Code, len(x.e.maps))
		}
	}
	if w := x.http("POST", "/ctl/ipc", me, at, make([]byte, soapMaxBody+1), act...); w.Code != 413 {
		t.Errorf("large body: %d", w.Code)
	}
	if w := x.http("GET", "/igd.xml", me, at, nil); w.Code != 200 || !strings.Contains(w.Body.String(), "<SCPDURL>/ipc.xml<") {
		t.Errorf("%d %s", w.Code, w.Body)
	}
	if w := x.http("GET", "/ipc.xml", me, "10.0.0.1", nil); w.Code != 200 {
		t.Errorf("%d", w.Code)
	}
	if w := x.http("POST", "/ctl/ipc", me, at, body, act...); w.Code != 200 || len(x.e.maps) != 1 {
		t.Errorf("%d %s", w.Code, w.Body)
	}
	// too many requests
	for range pmBurst {
		x.http("GET", "/igd.xml", "10.0.0.7:1", at, nil)
	}
	if w := x.http("GET", "/igd.xml", "10.0.0.7:1", at, nil); w.Code != 503 {
		t.Errorf("no rate limit: %d", w.Code)
	}
}

func TestIGDEvents(t *testing.T) {
	x := newPMSrvRig(t, pmBase)
	const me, at = "10.0.0.5:40000", "10.0.0.1:2869"
	sub := func(cb string) *httptest.ResponseRecorder {
		return x.http("SUBSCRIBE", "/evt/ipc", me, at, nil, "CALLBACK", cb, "NT", "upnp:event", "TIMEOUT", "Second-infinite")
	}
	for _, bad := range []string{"", "http://10.0.0.5/x", "<http://10.0.0.6/x>", "<http://evil.example/x>", "<https://10.0.0.5/x>", "<ftp://10.0.0.5/x>", "<http://u:p@10.0.0.5/x>",
		"<http://10.0.0.5:99999/x>", "<http://127.0.0.1/x>", "<http://10.0.0.5.evil.example/>", "<http://10.0.0.5"} {
		if w := sub(bad); w.Code != 412 {
			t.Errorf("callback %q: %d", bad, w.Code)
		}
	}
	w := sub("<http://10.0.0.6/a><http://10.0.0.5:1234/ev?x=1>")
	sid := w.Header().Get("SID")
	if w.Code != 200 || sid == "" || w.Header().Get("TIMEOUT") != "Second-1800" {
		t.Fatalf("%d %v", w.Code, w.Header())
	}
	next := func() string {
		select {
		case s := <-x.events:
			return s
		case <-time.After(10 * time.Second):
			t.Fatal("no event")
			return ""
		}
	}
	if e := next(); !strings.HasPrefix(e, "10.0.0.5:1234 NOTIFY /ev seq 0 ") || !strings.Contains(e, "<ExternalIPAddress>203.0.113.2<") || !strings.Contains(e, "<PortMappingNumberOfEntries>0<") {
		t.Errorf("%s", e)
	}
	if _, err := x.e.request(pmHost("10.0.0.5"), pmTCP(80, 5000)); err != nil {
		t.Fatal(err)
	}
	x.s.refresh()
	if e := next(); !strings.Contains(e, "seq 1 ") || !strings.Contains(e, "<PortMappingNumberOfEntries>1<") {
		t.Errorf("%s", e)
	}
	x.out = "203.0.113.50"
	x.s.refresh()
	if e := next(); !strings.Contains(e, "<ExternalIPAddress>203.0.113.50<") {
		t.Errorf("%s", e)
	}
	if w := x.http("SUBSCRIBE", "/evt/ipc", "10.0.0.6:1", at, nil, "SID", sid); w.Code != 412 {
		t.Errorf("another host renewed: %d", w.Code)
	}
	if w := x.http("SUBSCRIBE", "/evt/ipc", me, at, nil, "SID", sid); w.Code != 200 {
		t.Errorf("renewal: %d", w.Code)
	}
	for i := range genaMaxHost + 2 {
		w = sub(fmt.Sprintf("<http://10.0.0.5:1234/%d>", i))
	}
	if w.Code != 503 || x.s.gena.count() != genaMaxHost {
		t.Errorf("%d, %d subscriptions", w.Code, x.s.gena.count())
	}
	if w := x.http("UNSUBSCRIBE", "/evt/ipc", me, at, nil, "SID", sid); w.Code != 200 || x.s.gena.count() != genaMaxHost-1 {
		t.Errorf("%d", w.Code)
	}
	x.now = x.now.Add(genaTimeout*time.Second + time.Second)
	if x.s.gena.list("", x.now) != nil && len(x.s.gena.list("", x.now)) != 0 {
		t.Error("subscriptions do not end")
	}
}

func (c *pmConnFake) wait(t *testing.T, f func(pmPacket) bool) pmPacket {
	t.Helper()
	end := time.After(10 * time.Second)
	for {
		select {
		case p := <-c.out:
			if f(p) {
				return p
			}
		case <-end:
			t.Fatal("no such packet")
		}
	}
}

func TestPortMapServer(t *testing.T) {
	x := newPMSrvRig(t, pmBase+"ip nat port-mapping access-list MAP\n")
	x.ssdp.wait(t, func(p pmPacket) bool {
		return strings.HasPrefix(string(p.b), "NOTIFY") && strings.Contains(string(p.b), "LOCATION: http://10.0.0.1:2869/igd.xml") && p.addr.String() == "239.255.255.250:1900"
	})
	udp := func(s string) net.Addr { return net.UDPAddrFromAddrPort(netip.MustParseAddrPort(s)) }
	search := []byte("M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 1\r\nST: upnp:rootdevice\r\n\r\n")
	for _, a := range []string{"198.51.100.7:1000", "10.0.0.66:1000", "10.0.0.1:1000", "10.0.0.255:1000", "10.0.0.5:1000"} {
		x.ssdp.in <- pmPacket{search, udp(a)}
	}
	got := x.ssdp.wait(t, func(p pmPacket) bool { return strings.HasPrefix(string(p.b), "HTTP/1.1 200") })
	if got.addr.String() != "10.0.0.5:1000" {
		t.Errorf("answered %s", got.addr)
	}
	// off-link, then on-link: only the second gets an answer
	x.pmp.in <- pmPacket{[]byte{0, 0}, udp("198.51.100.7:1000")}
	x.pmp.in <- pmPacket{[]byte{0, 0}, udp("10.0.0.5:1000")}
	if p := x.pmp.wait(t, func(pmPacket) bool { return true }); p.addr.String() != "10.0.0.5:1000" || len(p.b) != 12 {
		t.Errorf("%+v", p)
	}
	// a new address is announced
	x.out = "203.0.113.99"
	x.s.refresh()
	x.pmp.wait(t, func(p pmPacket) bool {
		return p.addr.String() == "224.0.0.1:5350" && len(p.b) == 12 && p.b[1] == 0x80 && p.b[11] == 99
	})
	x.pmp.wait(t, func(p pmPacket) bool { return p.addr.String() == "224.0.0.1:5350" && len(p.b) == 24 && p.b[0] == 2 })

	// the other router of the pair is active
	x.standby = true
	old := x.pmp
	x.s.refresh()
	select {
	case <-old.done:
	default:
		t.Error("the standby router listens")
	}
	if st := portMapStatus(x.e, x.s); st.Interfaces[0].Listening || !strings.Contains(st.Interfaces[0].Reason, "VRRP") {
		t.Errorf("%+v", st.Interfaces)
	}
	x.standby, x.vips = false, []netip.Addr{ip("10.0.0.254")}
	x.s.refresh()
	x.ssdp.wait(t, func(p pmPacket) bool { return strings.Contains(string(p.b), "http://10.0.0.254:2869/") })
	n := x.opens
	x.s.refresh()
	if x.opens != n {
		t.Error("sockets opened again without a reason")
	}
	x.info.Index++ // the device was recreated
	x.s.refresh()
	if x.opens != n+1 {
		t.Error("sockets of the old device")
	}
	if len(x.s.links) != 1 {
		t.Errorf("%v", x.s.links)
	}
	x.config(natInterfaces)
	x.s.configure(x.set)
	x.s.refresh()
	if len(x.s.links) != 0 {
		t.Error("still listening")
	}
}

func TestPortMapLimiter(t *testing.T) {
	var l pmLimiter
	now := time.Unix(1000, 0)
	n := 0
	for range 1000 {
		if l.allow(ip("10.0.0.5"), now) {
			n++
		}
	}
	if n != pmBurst || !l.allow(ip("10.0.0.6"), now) || !l.allow(ip("10.0.0.5"), now.Add(time.Second)) {
		t.Errorf("%d", n)
	}
	for i := range 3 * pmMaxHosts {
		l.allow(netip.AddrFrom4([4]byte{10, 1, byte(i >> 8), byte(i)}), now)
	}
	if len(l.hosts) > pmMaxHosts {
		t.Errorf("%d hosts", len(l.hosts))
	}
}

func TestPortMapChooseOutside(t *testing.T) {
	addrs := map[string]netip.Addr{"eth0": ip("203.0.113.2"), "eth1": ip("198.51.100.2")}
	addr := func(n string) netip.Addr { return addrs[n] }
	r := pmRealmPlan{Out: []string{"eth0", "eth1"}}
	for _, c := range []struct {
		now  string
		def  []string
		want string
	}{{"", nil, "eth0"}, {"", []string{"eth1"}, "eth1"}, {"eth1", []string{"eth0", "eth1"}, "eth1"}, {"eth1", []string{"eth0"}, "eth0"}, {"eth1", nil, "eth1"}, {"gone", []string{"gone"}, "eth0"}} {
		if n, a := pmChooseOutside(r, c.now, c.def, addr); n != c.want || a != addrs[n] {
			t.Errorf("%+v: %s", c, n)
		}
	}
	delete(addrs, "eth0")
	if n, _ := pmChooseOutside(r, "eth0", []string{"eth0"}, addr); n != "eth1" {
		t.Error(n)
	}
}

func TestCLIPortMapping(t *testing.T) {
	x := newPMSrvRig(t, pmBase+"ip nat port-mapping access-list NONE\n")
	x.config(pmBase + "ip nat port-mapping ipv6-pinhole\n")
	r := pmTCP(80, 5000)
	r.Desc = "game"
	if _, err := x.e.request(pmHost("10.0.0.5"), r); err != nil {
		t.Fatal(err)
	}
	if _, err := x.e.request(pmHost("2001:db8::5"), pmRequest{Proto: 17, Port: 6000, Source: "pcp"}); err != nil {
		t.Fatal(err)
	}
	st := portMapStatus(x.e, x.s)
	for i := range st.Mappings { // the CLI has the real clock
		st.Mappings[i].Expires = time.Now().Add(time.Hour + 30*time.Second)
	}
	var out strings.Builder
	c := &cliCtx{out: &out}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		if strings.HasSuffix(q.URL.Path, "/clear") {
			match, err := pmClearFilter(q.URL.Query())
			if err != nil {
				http.Error(w, err.Error(), 400)
				return
			}
			n, _ := x.e.clear(match)
			apiJSON(w, ctClearResult{n})
			return
		}
		apiJSON(w, st)
	}))
	defer srv.Close()
	c.api = strings.TrimPrefix(srv.URL, "http://")
	wantLines(t, cliRun(t, c, &out, "show ip nat port-mapping"), "203.0.113.2:5000", "10.0.0.5:80", "01:00:", "game", "[2001:db8::5]:6000", "Total number of port mappings: 2")
	wantLines(t, cliRun(t, c, &out, "show ip nat port-mapping statistics"), "lan0", "listening", "203.0.113.2 on eth0", "2 active")
	wantLines(t, cliRun(t, c, &out, "clear ip nat port-mapping tcp 5001"), "0 port mappings cleared")
	wantLines(t, cliRun(t, c, &out, "clear ip nat port-mapping host 10.0.0.5"), "1 port mappings cleared")
	wantLines(t, cliRun(t, c, &out, "clear ip nat port-mapping *"), "1 port mappings cleared")
	st = PortMapStatus{}
	wantLines(t, cliRun(t, c, &out, "show ip nat port-mapping"), "not enabled")
	if _, err := pmClearFilter(nil); err == nil {
		t.Error("cleared everything without being asked")
	}
}

// pmFuzz answers a datagram with an engine of its own that is on, but has no outside
// address, so that nothing reaches the kernel.
func pmFuzz(b []byte) {
	set := &pmSettings{conf: PortMapConfig{Interfaces: []string{"lan0"}, Pinholes: true}, plan: pmPlan{Realms: []pmRealmPlan{{In: []string{"lan0"}, Out: []string{"eth0"}}}}}
	e := newPMEngine()
	e.set, e.out = set, map[string]*pmOutside{"": {plan: set.plan.Realms[0], Epoch: time.Now()}}
	e.sockets = func() (map[pmPortKey]bool, error) { return nil, nil }
	if r := (&pmpHandler{e, set, pmHost("10.0.0.5")}).answer(b); len(r) > max(pcpHeader, len(b)+pcpMapLen) {
		panic("an answer much longer than the request")
	}
}
