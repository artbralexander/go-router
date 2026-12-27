package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"maps"
	"math/rand"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"
)

func hwaddr(s string) net.HardwareAddr {
	m, err := net.ParseMAC(s)
	if err != nil {
		panic(err)
	}
	return m
}

// ---------------------------------------------------------------- codecs

func TestEVPNMHRouteCodec(t *testing.T) {
	esi := esiType3(hwaddr("44:38:39:ff:ff:01"), 1)
	if esi.String() != "03:44:38:39:ff:ff:01:00:00:01" {
		t.Fatalf("esi %s", esi)
	}
	for _, r := range []*evpnRoute{
		{Type: evpnEthAD, RD: rdIP(ip("10.0.0.1"), 2), ESI: esi, EthTag: ethTagES, Labels: []uint32{0}},
		{Type: evpnEthAD, RD: rdIP(ip("10.0.0.1"), 100), ESI: esi, Labels: []uint32{10100}},
		{Type: evpnES, RD: rdIP(ip("10.0.0.1"), 1), ESI: esi, IP: ip("10.0.0.1")},
		{Type: evpnES, RD: rdIP(ip("10.0.0.1"), 1), ESI: esi, IP: ip("2001:db8::1")},
	} {
		n, extra := r.nlri()
		wire := appendEVPNNLRI(nil, n, extra)
		extras := map[nlri][]byte{}
		ns, err := decodeEVPNNLRI(wire, extras)
		if err != nil || len(ns) != 1 || ns[0] != n || !bytes.Equal(extras[n], extra) {
			t.Fatalf("%s: %v %v %x", r, ns, err, extras[n])
		}
		back, err := evpnFromKey(ns[0].EVPN, extras[n])
		if err != nil || back.String() != r.String() || back.label() != r.label() {
			t.Errorf("%s came back as %s (%v)", r, back, err)
		}
		// every truncation is an error, not a route
		for i := 2; i < len(wire); i++ {
			b := append([]byte{wire[0], byte(i - 2)}, wire[2:i]...)
			if _, err := decodeEVPNNLRI(b, nil); err == nil {
				t.Errorf("%s cut to %d octets was accepted", r, i-2)
			}
		}
	}
	// the label of an A-D route is not part of its key: a withdrawal may carry another
	a, _ := (&evpnRoute{Type: evpnEthAD, ESI: esi, Labels: []uint32{5}}).nlri()
	b, _ := (&evpnRoute{Type: evpnEthAD, ESI: esi}).nlri()
	if a != b {
		t.Error("the label is in the key of the Ethernet A-D route")
	}
	rnd := rand.New(rand.NewSource(1))
	for i := 0; i < 20000; i++ {
		b := make([]byte, rnd.Intn(40))
		rnd.Read(b)
		if len(b) > 1 {
			b[0], b[1] = []byte{1, 4}[rnd.Intn(2)], byte(len(b)-2)
		}
		if ns, err := decodeEVPNNLRI(b, nil); err == nil {
			for _, n := range ns {
				_ = n.String()
			}
		}
	}
}

func TestEVPNMHExtCommunities(t *testing.T) {
	esi := esiType3(hwaddr("44:38:39:ff:ff:01"), 1)
	for c, want := range map[uint64]string{
		esImportRT(esi):         "ES-Import-Rt:44:38:39:ff:ff:01",
		esiLabelEC(false):       "ESI-label-Rt:AA",
		esiLabelEC(true):        "ESI-label-Rt:SA",
		macMobilityEC(7, false): "MM:7",
		macMobilityEC(7, true):  "MM:7, sticky MAC",
		ndProxyEC():             "ND:Proxy",
	} {
		if got := extCommString(c); got != want {
			t.Errorf("%016x: %q, want %q", c, got, want)
		}
	}
	// octets as RFC 7432, 8584 and 9785 lay them out
	if c := esImportRT(esi); c != 0x0602443839ffff01 {
		t.Errorf("ES-import %016x", c)
	}
	if s, st := mobilityFromEC([]uint64{macMobilityEC(4000000000, true)}); s != 4000000000 || !st {
		t.Errorf("mobility %d %v", s, st)
	}
}

func TestEVPNMHNexthopMessages(t *testing.T) {
	b := fdbNexthopMsg(7, ip("10.0.0.2"))
	a := parseAttrs(b[8:])
	if b[0] != 2 || b[2] != rtprotEVPNMH || !bytes.Equal(a[nhaGateway], []byte{10, 0, 0, 2}) || !bytes.Equal(a[nhaID], nlU32(7)) {
		t.Errorf("%x", b)
	}
	if _, ok := a[nhaFDB]; !ok {
		t.Error("not an FDB next hop")
	}
	b = fdbGroupMsg(9, []uint32{7, 8})
	if a = parseAttrs(b[8:]); b[0] != 0 || len(a[nhaGroup]) != 16 || !bytes.Equal(a[nhaGroup][:4], nlU32(7)) || !bytes.Equal(a[nhaGroup][8:12], nlU32(8)) {
		t.Errorf("%x", b)
	}
}

// ---------------------------------------------------------------- election

func TestEVPNMHElection(t *testing.T) {
	c := func(a string, alg uint8, pref uint16) dfCandidate {
		return dfCandidate{Addr: ip(a), Alg: alg, Pref: pref}
	}
	for _, x := range []struct {
		name  string
		cands []dfCandidate
		vni   uint32
		want  string
		rule  string
	}{
		{"alone", []dfCandidate{c("10.0.0.9", 2, 1)}, 5, "10.0.0.9", "highest preference 1"},
		{"preference", []dfCandidate{c("10.0.0.1", 2, 100), c("10.0.0.2", 2, 200)}, 5, "10.0.0.2", "highest preference 200"},
		{"tie", []dfCandidate{c("10.0.0.2", 2, 100), c("10.0.0.1", 2, 100)}, 5, "10.0.0.1", "equal preference 100, lowest address"},
		{"tie below the winner", []dfCandidate{c("10.0.0.1", 2, 1), c("10.0.0.2", 2, 1), c("10.0.0.3", 2, 2)}, 5, "10.0.0.3", "highest preference 2"},
		{"modulo even", []dfCandidate{c("10.0.0.2", 0, 0), c("10.0.0.1", 0, 0)}, 10100, "10.0.0.1", "modulo: 10100 mod 2 VTEPs = 0"},
		{"modulo odd", []dfCandidate{c("10.0.0.2", 0, 0), c("10.0.0.1", 0, 0)}, 10101, "10.0.0.2", "modulo: 10101 mod 2 VTEPs = 1"},
		{"addresses in numeric order", []dfCandidate{c("10.0.0.10", 0, 0), c("10.0.0.9", 0, 0)}, 2, "10.0.0.9", "modulo"},
		{"no agreement", []dfCandidate{c("10.0.0.1", 2, 1), c("10.0.0.2", 0, 0)}, 3, "10.0.0.2", "the VTEPs announce different algorithms"},
	} {
		w, rule := electDF(x.cands, mhTestESI, x.vni)
		if w.Addr != ip(x.want) || !strings.Contains(rule, x.rule) {
			t.Errorf("%s: %s (%s)", x.name, w.Addr, rule)
		}
	}
	// every VTEP comes to the same result, whatever the order it heard of the others
	rnd := rand.New(rand.NewSource(2))
	for i := 0; i < 500; i++ {
		var cs []dfCandidate
		for j := 0; j < 1+rnd.Intn(5); j++ {
			cs = append(cs, dfCandidate{Addr: netip.AddrFrom4([4]byte{10, 0, 0, byte(j + 1)}), Alg: uint8(2 * rnd.Intn(2)), Pref: uint16(rnd.Intn(3))})
		}
		first, _ := electDF(cs, mhTestESI, uint32(i))
		rnd.Shuffle(len(cs), func(a, b int) { cs[a], cs[b] = cs[b], cs[a] })
		if again, _ := electDF(cs, mhTestESI, uint32(i)); again != first {
			t.Fatalf("%v: %v then %v", cs, first, again)
		}
	}
}

// ---------------------------------------------------------------- configuration

const mhTestConfig = `hostname leaf1
router-id 10.0.0.1
interface eth1
 evpn multihoming core-tracking
interface eth2
 channel-group 1 mode active
interface po1
 evpn ethernet-segment 1
interface po1.200
 encapsulation dot1q 200
router bgp 65001
 neighbor 10.99.0.1 remote-as 65000
 address-family l2vpn evpn
  neighbor 10.99.0.1 activate
l2vpn evpn
 vtep source 10.0.0.1
 ethernet-segment delay-restore time 20
 ethernet-segment mac-holdtime 600
 vni 10100
  member interface po1
 vni 10200
  member interface po1.200
l2vpn evpn ethernet-segment 1
 identifier type 3 system-mac 4438.39ff.ff01
 df-election preference 50000
 df-election wait-time 1
end
`

func TestIOSEVPNMultihoming(t *testing.T) {
	c, err := parseIOS(mhTestConfig)
	if err != nil {
		t.Fatal(err)
	}
	text := renderIOS(c)
	wantLines(t, text, "l2vpn evpn ethernet-segment 1", " identifier type 3 system-mac 44:38:39:ff:ff:01", " df-election preference 50000",
		" df-election wait-time 1", " ethernet-segment delay-restore time 20", " ethernet-segment mac-holdtime 600",
		" evpn ethernet-segment 1", " evpn multihoming core-tracking")
	d, err := parseIOS(text)
	if err != nil {
		t.Fatal(err)
	}
	if a, b := mhJSON(c), mhJSON(d); a != b {
		t.Errorf("round trip:\n%s\n%s", a, b)
	}
	p := planMH(c)
	if len(p.Segs) != 1 || p.Delay != 20 || p.Hold != 600 || !slices.Equal(p.Uplinks, []string{"eth1"}) {
		t.Fatalf("plan %+v", p)
	}
	s := p.Segs[0]
	if s.ESI.String() != "03:44:38:39:ff:ff:01:00:00:01" || s.Port != "po1" || !slices.Equal(s.Members, []string{"eth2"}) || !s.LACP ||
		s.Access[10100] != "po1" || s.Access[10200] != "po1.200" || s.Pref != 50000 || s.Alg != dfAlgPref || s.Wait != 1 {
		t.Errorf("segment %+v", s)
	}
	// the port-channel speaks LACP with the segment's system ID, set in place
	cmds, err := planL2(c, l2State{Links: map[string]l2Link{"po1": {Kind: "bond", Alias: l2Alias, BondMode: "802.3ad", LACPRate: "slow", Hash: "layer2+3", MIIMon: 100}}})
	if err != nil {
		t.Fatal(err)
	}
	if out := cmdText(cmds); !strings.Contains(out, "ip link set po1 type bond ad_actor_system 44:38:39:ff:ff:01") || strings.Contains(out, "del po1") {
		t.Errorf("commands:\n%s", out)
	}
	// leaving the segment needs a new bond, and its members come back into it
	c.L2.port("po1").EthernetSegment = 0
	cmds, _ = planL2(c, l2State{Links: map[string]l2Link{"po1": {Kind: "bond", Alias: l2Alias, BondMode: "802.3ad", LACPRate: "slow", Hash: "layer2+3", MIIMon: 100, SysMAC: "44:38:39:ff:ff:01"},
		"eth2": {Master: "po1"}}})
	if out := cmdText(cmds); !strings.Contains(out, "ip link del po1") || !strings.Contains(out, "ip link set eth2 master po1") {
		t.Errorf("commands:\n%s", out)
	}
}

func cmdText(cmds []l2Cmd) string {
	var b strings.Builder
	for _, c := range cmds {
		b.WriteString(c.String() + "\n")
	}
	return b.String()
}

func mhJSON(v any) string { b, _ := json.Marshal(v); return string(b) }

func TestConfigValidationEVPNMultihoming(t *testing.T) {
	edit := func(old, new string) string { return strings.Replace(mhTestConfig, old, new, 1) }
	for name, x := range map[string]struct{ cfg, err string }{
		"group MAC":       {edit("4438.39ff.ff01", "0100.0000.0001"), "multicast"},
		"zero ESI":        {edit("type 3 system-mac 4438.39ff.ff01", "type 0 00.00.00.00.00.00.00.00.00"), "single-homed"},
		"short ESI":       {edit("type 3 system-mac 4438.39ff.ff01", "type 0 00.11"), "9 octets"},
		"not a bundle":    {edit(" evpn multihoming core-tracking", " evpn ethernet-segment 1"), "port-channel"},
		"same identifier": {edit("end\n", "l2vpn evpn ethernet-segment 2\n identifier type 0 11.22.33.44.55.66.77.88.99\nl2vpn evpn ethernet-segment 3\n identifier type 0 11:22:33:44:55:66:77:88:99\nend\n"), "has the identifier"},
	} {
		if _, err := parseIOS(x.cfg); err == nil || !strings.Contains(err.Error(), x.err) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// lines in any order: what is not complete yet is idle, not an error
	c, err := parseIOS(edit(" identifier type 3 system-mac 4438.39ff.ff01\n", ""))
	if err != nil {
		t.Fatal(err)
	}
	if p := planMH(c); len(p.Segs) != 0 || len(p.Idle) != 1 || p.Idle[0].Why != "no identifier" {
		t.Errorf("plan %+v", p)
	}
	c, err = parseIOS(edit(" evpn ethernet-segment 1\n", " evpn ethernet-segment 7\n"))
	if err != nil {
		t.Fatal(err)
	}
	if p := planMH(c); len(p.Segs) != 0 || len(p.Idle) != 2 {
		t.Errorf("plan %+v", p)
	}
}

// ---------------------------------------------------------------- the filter program

func TestEVPNMHFilterProgram(t *testing.T) {
	const port, vx, mk = 7, 9, 0x5e01
	ports, peers, known := newVMHash(4, mhPortLen), newVMHash(mhPeerKeyLen, 4), newVMHash(mhKnownKeyLen, 4)
	vm := &bpfVM{maps: map[int]*vmMap{1: ports, 2: peers, 3: known, 4: gateLease(100)}, now: 50, progs: map[int]bool{5: true}}
	code, err := mhFilterProgram(1, 2, 3, 4, 5).assemble()
	if err != nil {
		t.Fatal(err)
	}
	host := hwaddr("02:00:00:00:00:01")
	known.hash[string(mhKnownKey(port, host))] = []byte{1, 0, 0, 0}
	peers.hash[string(mhPeerKey(port, mk))] = []byte{1, 0, 0, 0}
	frame := func(dst string) []byte {
		return append(append(hwaddr(dst), 2, 0, 0, 0, 0, 99, 8, 6), make([]byte, 46)...)
	}
	const bcast, unknown = "ff:ff:ff:ff:ff:ff", "02:00:00:00:00:77"
	for _, x := range []struct {
		name string
		dst  string
		df   bool
		in   int
		out  int
		mark uint32
		pass bool
	}{
		{"DF, broadcast from a remote VTEP", bcast, true, vx, port, 0, true},
		{"not DF, broadcast from a remote VTEP", bcast, false, vx, port, 0, false},
		{"not DF, unknown unicast", unknown, false, vx, port, 0, false},
		{"DF, unknown unicast", unknown, true, vx, port, 0, true},
		{"not DF, known unicast", host.String(), false, vx, port, 0, true},
		{"DF, broadcast from a VTEP of the segment", bcast, true, vx, port, mk, false},
		{"DF, unknown unicast from a VTEP of the segment", unknown, true, vx, port, mk, false},
		{"known unicast from a VTEP of the segment, whose link failed", host.String(), true, vx, port, mk, true},
		{"DF, broadcast from a VTEP of another segment", bcast, true, vx, port, mk + 1, true},
		{"not DF, broadcast from a local port", bcast, false, 3, port, mk, true},
		{"not DF, broadcast of the router itself", bcast, false, 0, port, 0, true},
		{"another port", bcast, false, vx, 8, mk, true},
	} {
		ports.hash[string(nlU32(port))] = mhPortValue(vx, x.df, 0)
		res, err := vm.runProg(code, vmRun{frame: frame(x.dst), tc: true, ifindex: x.out, iif: x.in, mark: x.mark})
		if err != nil {
			t.Fatalf("%s: %v", x.name, err)
		}
		if (int32(res.verdict) == tcActUnspec) != x.pass {
			t.Errorf("%s: verdict %d", x.name, res.verdict)
		}
	}
	// without its daemon the forwarder drops what it would send as such, and nothing else
	ports.hash[string(nlU32(port))] = mhPortValue(vx, true, 0)
	for _, dead := range []func(){func() { vm.now = 100 }, func() { vm.now, vm.progs[5] = 50, false }} {
		dead()
		for dst, want := range map[string]bool{bcast: false, unknown: false, host.String(): true} {
			res, err := vm.runProg(code, vmRun{frame: frame(dst), tc: true, ifindex: port, iif: vx})
			if err != nil || (int32(res.verdict) == tcActUnspec) != want {
				t.Errorf("no daemon, to %s: verdict %d %v, want pass %v", dst, res.verdict, err, want)
			}
		}
	}
	// a muted port: nothing that this VTEP's hosts send to a group, for a time
	vm.now, vm.progs[5] = 50, true
	ports.hash[string(nlU32(port))] = mhPortValue(vx, true, 60)
	for _, x := range []struct {
		dst  string
		in   int
		now  uint64
		pass bool
	}{
		{bcast, 3, 50, false}, {"01:00:5e:01:02:03", 3, 50, false}, {"33:33:00:00:00:16", 0, 50, false},
		{unknown, 3, 50, true}, {"01:80:c2:00:00:00", 0, 50, true}, {"01:00:0c:cc:cc:cc", 0, 50, true},
		{bcast, vx, 50, true}, {bcast, 3, 60, true},
	} {
		vm.now = x.now
		res, err := vm.runProg(code, vmRun{frame: frame(x.dst), tc: true, ifindex: port, iif: x.in})
		if err != nil || (int32(res.verdict) == tcActUnspec) != x.pass {
			t.Errorf("muted, %s from %d at %d: verdict %d %v, want pass %v", x.dst, x.in, x.now, res.verdict, err, x.pass)
		}
	}
	rules := mhRules(map[netip.Addr]uint32{ip("10.0.0.2"): 0x5e01, ip("10.0.0.10"): 0x5e02})
	if !strings.Contains(rules, "elements = { 10.0.0.2 : 0x5e01, 10.0.0.10 : 0x5e02 }") {
		t.Errorf("rules:\n%s", rules)
	}
	if r := mhRules(nil); strings.Contains(r, "chain") || !strings.Contains(r, "delete table") {
		t.Errorf("rules without peers:\n%s", r)
	}
}

// ---------------------------------------------------------------- several VTEPs

// mhBridge is a fake dataplane: the bridge table of each VNI and what the control
// plane wrote.
type mhBridge struct {
	*fakeDP
	table  map[uint32]map[string]localMAC // access port entries, learned or written
	born   map[string]time.Time
	groups map[uint32][]netip.Addr
	byNH   map[string]uint32 // MAC -> group
	filter map[string]mhFilterPort
	marks  map[netip.Addr]uint32
	known  map[string]bool
	links  map[string]bool
	noNH   bool
	static map[string]string // MAC -> port (evpn_mobility_test.go)
	up     map[string]bool   // carriers

	blocked   map[string]bool
	open      map[string]bool // through the gate
	lease     time.Time       // the end of the gate, if set
	dead      bool            // the process is gone, and the gate shut
	announced []string
	now       func() time.Time

	// neighbour table and gateway (evpn_irb_test.go)
	neigh    map[netip.Addr]hostNeigh
	asked    map[netip.Addr]bool // being probed
	silent   map[netip.Addr]bool // addresses that do not answer
	probes   int
	gateway  []netip.Addr
	suppress bool
}

func (d *mhBridge) StartMH([]string) error { return nil }
func (d *mhBridge) StopMH()                {}
func (d *mhBridge) LocalFDB(v *evpnVNI) (out []localMAC, _ error) {
	for m, l := range d.table[v.vni] {
		l.Age = d.now().Sub(d.born[m])
		out = append(out, l)
	}
	return out, nil
}
func (d *mhBridge) AddRemoteMAC(v *evpnVNI, m net.HardwareAddr, a netip.Addr) error {
	d.free(m)
	delete(d.table[v.vni], m.String())
	return d.fakeDP.AddRemoteMAC(v, m, a)
}
func (d *mhBridge) AddSegmentMAC(v *evpnVNI, port string, m net.HardwareAddr) error {
	d.free(m)
	d.table[v.vni][m.String()] = localMAC{MAC: m, Port: port, Ext: true}
	d.born[m.String()] = d.now()
	return nil
}
func (d *mhBridge) DelSegmentMAC(v *evpnVNI, _ string, m net.HardwareAddr) error {
	delete(d.table[v.vni], m.String())
	return nil
}
func (d *mhBridge) SetGroup(id uint32, vteps []netip.Addr) error {
	if d.noNH {
		return errNotLinuxTest
	}
	d.groups[id] = slices.Clone(vteps)
	return nil
}
func (d *mhBridge) DelGroup(id uint32) error {
	for m, g := range d.byNH {
		if g == id {
			panic("group deleted while " + m + " uses it")
		}
	}
	delete(d.groups, id)
	return nil
}
func (d *mhBridge) AddGroupMAC(v *evpnVNI, m net.HardwareAddr, id uint32) error {
	d.free(m)
	if d.groups[id] == nil {
		panic("entry with a group that does not exist")
	}
	delete(d.table[v.vni], m.String())
	d.byNH[m.String()] = id
	return nil
}
func (d *mhBridge) DelGroupMAC(_ *evpnVNI, m net.HardwareAddr) error {
	delete(d.byNH, m.String())
	return nil
}
func (d *mhBridge) SetLearning(*evpnVNI, bool) error { return nil }
func (d *mhBridge) SetFilter(ps []mhFilterPort, peers map[netip.Addr]uint32) error {
	d.filter, d.marks = map[string]mhFilterPort{}, peers
	for _, p := range ps {
		d.filter[p.Port] = p
	}
	return nil
}
func (d *mhBridge) SetKnown(_ string, m net.HardwareAddr, on bool) error {
	d.known[m.String()] = on
	return nil
}
func (d *mhBridge) FilterDrops(string) (uint64, uint64) { return 0, 0 }
func (d *mhBridge) SetBlocked(ps []mhBlock) error {
	d.blocked, d.open = map[string]bool{}, map[string]bool{}
	for _, p := range ps {
		if p.Open {
			d.open[p.Port] = true
			continue
		}
		d.blocked[p.Port] = true
		for _, t := range d.table { // flushed
			for m, l := range t {
				if l.Port == p.Port && !l.Ext {
					delete(t, m)
				}
			}
		}
	}
	return nil
}
func (d *mhBridge) SetLease(t time.Time) error { d.lease = t; return nil }
func (d *mhBridge) AnnounceMACs(port string, macs []net.HardwareAddr) error {
	for _, m := range macs {
		d.announced = append(d.announced, port+" "+m.String())
	}
	return nil
}
func (d *mhBridge) SetLinks(names []string, up bool) error {
	for _, n := range names {
		d.links[n] = up
	}
	return nil
}

var errNotLinuxTest = fmt.Errorf("not supported")

type mhNode struct {
	e      *EVPN
	dp     *mhBridge
	up     map[string]bool // carriers
	frozen bool
	seen   map[string]map[nlri]string
}

type mhRig struct {
	t     *testing.T
	clock time.Time
	nodes map[string]*mhNode
	off   map[string]bool // VTEPs whose sessions are down
	src   *session        // of the routes; nil: any
	step  func() bool     // what else moves; true: something did
}

const (
	mhVNI  = 10100
	mhHost = "02:00:00:00:00:aa"
)

// newMHRig is a set of VTEPs whose routes reach each other through the wire encoding.
// Those in on share segment 1 on po1.
func newMHRig(t *testing.T, vteps []string, on map[string]mhSegPlan) *mhRig {
	r := &mhRig{t: t, clock: time.Unix(1700000000, 0), nodes: map[string]*mhNode{}, off: map[string]bool{}}
	now := func() time.Time { return r.clock }
	for _, a := range vteps {
		b, _, _ := policyBGP(t, nil, NeighborConfig{})
		n := &mhNode{up: map[string]bool{"po1": true, "s1": true}, seen: map[string]map[nlri]string{}}
		n.dp = &mhBridge{fakeDP: newFakeDP(), table: map[uint32]map[string]localMAC{mhVNI: {}}, born: map[string]time.Time{}, groups: map[uint32][]netip.Addr{},
			byNH: map[string]uint32{}, known: map[string]bool{}, links: map[string]bool{}, now: now, static: map[string]string{}, up: n.up}
		e, err := newEVPN(&EVPNConfig{VTEP: a, VNIs: []EVPNVNIConf{{VNI: mhVNI, RouteTarget: "65000:10100", Ports: []IfaceRef{{Name: "po1"}, {Name: "s1"}}}}}, b, rigID(a), n.dp)
		if err != nil {
			t.Fatal(err)
		}
		e.log, e.now = discardLogger(), now
		e.mh.member = &mhLinkState{}
		e.mh.linkUp = func(name string) bool { return n.up[name] && !(name == "po1" && n.held(a)) }
		e.mh.lacpUp = func([]string) bool { return true }
		e.mh.speaks = func(time.Time) bool { return !r.off[a] }
		n.e = e
		p := mhPlan{Hold: 1080, Aging: 300}
		if s, ok := on[a]; ok {
			s.ID, s.ESI, s.Port, s.Members = 1, mhTestESI, "po1", []string{"m-" + a}
			s.Access = map[uint32]string{mhVNI: "po1"}
			p.Segs = []mhSegPlan{s}
		}
		e.mh.setPlan(p)
		e.mh.start()
		t.Cleanup(func() {
			if e.mh.timer != nil {
				e.mh.timer.Stop()
			}
		})
		r.nodes[a] = n
	}
	r.sync()
	return r
}

// held: the daemon keeps the member link of po1 down, and po1 with it.
func (n *mhNode) held(vtep string) bool {
	on, known := n.dp.links["m-"+vtep]
	return known && !on
}

// rigID is the router ID of a VTEP: its address, or one made from an IPv6 address.
func rigID(a string) netip.Addr {
	if x := ip(a); x.Is6() {
		return netip.AddrFrom4([4]byte{10, 0, 6, x.As16()[15]})
	}
	return ip(a)
}

var mhTestESI = esiType3(hwaddr("44:38:39:ff:ff:01"), 1)

// sync exchanges routes until nothing changes.
func (r *mhRig) sync() {
	r.t.Helper()
	src := r.src
	if src == nil {
		src = &session{}
	}
	for i := 0; i < 50; i++ {
		busy := r.step != nil && r.step()
		for _, from := range slices.Sorted(maps.Keys(r.nodes)) {
			now := map[nlri]*bgpPath{}
			f := r.nodes[from]
			f.e.bgp.mu.Lock()
			for n, d := range f.e.bgp.dests {
				if n.Fam == famEVPN && d.best != nil && !r.off[from] {
					now[n] = d.best
				}
			}
			f.e.bgp.mu.Unlock()
			for to, tn := range r.nodes {
				if to == from || tn.frozen {
					continue
				}
				seen := tn.seen[from]
				if seen == nil {
					seen = map[nlri]string{}
					tn.seen[from] = seen
				}
				for n := range seen {
					if now[n] == nil || r.off[to] {
						delete(seen, n)
						tn.e.process(evpnEvent{n, nil})
						busy = true
					}
				}
				for n, p := range now {
					sig := fmt.Sprint(p.Attrs.ExtCommunities, p.Attrs.PMSI, p.Attrs.PrefixSID, p.extra)
					if r.off[to] || seen[n] == sig {
						continue
					}
					seen[n] = sig
					extras := map[nlri][]byte{}
					ns, err := decodeEVPNNLRI(appendEVPNNLRI(nil, n, p.extra), extras)
					if err != nil {
						r.t.Fatal(err)
					}
					tn.e.process(evpnEvent{ns[0], &bgpPath{src: src, Attrs: p.Attrs, extra: extras[ns[0]]}})
					busy = true
				}
				tn.e.mh.run()
			}
		}
		if !busy {
			return
		}
	}
	r.t.Fatal("the VTEPs never settle: they keep sending each other routes")
}

func (r *mhRig) poll(d time.Duration) {
	for ; d > 0; d -= 2 * time.Second {
		r.clock = r.clock.Add(2 * time.Second)
		for _, n := range r.nodes {
			n.e.pollLocal()
		}
		r.sync()
	}
}

// hear is a frame of a host arriving on a port.
func (r *mhRig) hear(vtep, port, mac string) {
	d := r.nodes[vtep].dp
	if d.static[mac] != "" {
		return // the bridge does not move it
	}
	if l, ok := d.table[mhVNI][mac]; !ok || l.Port != port {
		d.table[mhVNI][mac] = localMAC{MAC: hwaddr(mac), Port: port}
	}
	d.born[mac] = r.clock
}

// age is the bridge forgetting a MAC it had learned.
func (r *mhRig) age(vtep, mac string) { delete(r.nodes[vtep].dp.table[mhVNI], mac) }

func (r *mhRig) link(vtep, port string, up bool) {
	n := r.nodes[vtep]
	n.up[port] = up
	if !up {
		for m, l := range n.dp.table[mhVNI] {
			if l.Port == port && !l.Ext {
				delete(n.dp.table[mhVNI], m)
			}
		}
	}
	n.e.mh.run()
	r.sync()
}

// where is the dataplane's answer for a MAC on a VTEP.
func (r *mhRig) where(vtep, mac string) string {
	d := r.nodes[vtep].dp
	var out []string
	if p, ok := d.static[mac]; ok {
		out = append(out, p+" (static)")
	}
	if l, ok := d.table[mhVNI][mac]; ok {
		s := l.Port
		if l.Ext {
			s += " (synced)"
		}
		out = append(out, s)
	}
	if a, ok := d.remote[mac]; ok {
		out = append(out, a.String())
	}
	if g, ok := d.byNH[mac]; ok {
		out = append(out, strings.Join(addrStrings(d.groups[g]), "+"))
	}
	return strings.Join(out, " and ")
}

func (r *mhRig) want(step string, want map[string]string) {
	r.t.Helper()
	for v, w := range want {
		if got := r.where(v, mhHost); got != w {
			r.t.Errorf("%s: on %s the host is at %q, want %q", step, v, got, w)
		}
	}
}

// df is who the forwarders are, once a role that is changing hands has done so.
func (r *mhRig) df() []string {
	r.pass0(mhGainMargin)
	return r.dfNow()
}

func (r *mhRig) dfNow() (out []string) {
	for _, a := range slices.Sorted(maps.Keys(r.nodes)) {
		if r.nodes[a].dp.filter["po1"].DF {
			out = append(out, a)
		}
	}
	return out
}

const vA, vB, vC = "10.0.0.1", "10.0.0.2", "10.0.0.3"

func prefSeg(p uint16) mhSegPlan { return mhSegPlan{Alg: dfAlgPref, Pref: p} }

func TestEVPNMHAliasingAndFailover(t *testing.T) {
	t.Run("ipv4", func(t *testing.T) { testMHFailover(t, vA, vB, vC) })
	t.Run("ipv6", func(t *testing.T) { testMHFailover(t, v6A, v6B, v6C) })
}

// While the others serve the segment in this VTEP's place, its port is quiet, and a moment
// longer; a daemon that dies leaves it so for a bounded time.
func TestEVPNMHMutedPort(t *testing.T) {
	r := newMHRig(t, []string{vA, vB, vC}, map[string]mhSegPlan{vA: prefSeg(100), vB: prefSeg(200)})
	left := func(v string) time.Duration { return max(0, r.nodes[v].dp.filter["po1"].Mute.Sub(r.clock)) }
	want := func(step, v string, lo, hi time.Duration) {
		t.Helper()
		if d := left(v); d < lo || d > hi {
			t.Errorf("%s: %s is muted for %v, want %v to %v", step, v, d, lo, hi)
		}
	}
	r.pass0(time.Second)
	want("both up", vA, 0, 0)
	want("both up", vB, 0, 0)
	r.link(vA, "po1", false)
	want("link down", vA, mhMuteFor/2, mhMuteFor)
	want("link down", vB, 0, 0)
	for range 12 {
		r.pass0(4 * time.Second)
		want("link down for long", vA, 1, mhMuteFor)
	}
	r.link(vA, "po1", true)
	want("link back", vA, 1, mhMuteGrace)
	r.pass0(mhMuteGrace)
	want("link back for a while", vA, 0, 0)
	for range 5 {
		r.pass0(4 * time.Second)
		want("still", vA, 0, 0)
	}
	// nobody else serves it: no moment is lost
	r.link(vB, "po1", false)
	r.link(vA, "po1", false)
	want("both down", vA, 0, 0)
	r.link(vA, "po1", true)
	want("the only one", vA, 0, 0)
}

func testMHFailover(t *testing.T, vA, vB, vC string) {
	r := newMHRig(t, []string{vA, vB, vC}, map[string]mhSegPlan{vA: prefSeg(100), vB: prefSeg(200)})
	if d := r.df(); !slices.Equal(d, []string{vB}) {
		t.Fatalf("DF %v", d)
	}
	if p := r.nodes[vA].dp.filter["po1"].Peers; len(p) != 1 || r.nodes[vA].dp.marks[ip(vB)] != p[0] {
		t.Errorf("split horizon peers of %s: %v %v", vA, p, r.nodes[vA].dp.marks)
	}
	// the server's frames hash to A only
	r.hear(vA, "po1", mhHost)
	r.poll(2 * time.Second)
	r.want("learned", map[string]string{vA: "po1", vB: "po1 (synced)", vC: vA + "+" + vB})
	if !r.nodes[vA].dp.known[mhHost] || !r.nodes[vB].dp.known[mhHost] {
		t.Error("the filters do not know the host")
	}
	routes := len(r.nodes[vC].e.vnis[mhVNI].routes[mhHost])
	if routes != 2 {
		t.Errorf("%d MAC routes for the host, want one from each VTEP of the segment", routes)
	}

	// A's link fails: C uses B alone, A reaches the host through B
	r.link(vA, "po1", false)
	r.want("link down", map[string]string{vA: vB, vB: "po1 (synced)", vC: vB})
	if d := r.df(); !slices.Equal(d, []string{vB}) {
		t.Errorf("DF %v", d)
	}
	r.poll(4 * time.Second)
	r.want("link down for a while", map[string]string{vA: vB, vB: "po1 (synced)", vC: vB})

	// B, the DF, fails instead: A takes over
	r.link(vA, "po1", true)
	r.want("link back", map[string]string{vC: vA + "+" + vB})
	r.link(vB, "po1", false)
	if d := r.df(); !slices.Equal(d, []string{vA}) {
		t.Errorf("DF %v after the loss of the other", d)
	}
	r.link(vB, "po1", true)
	if d := r.df(); !slices.Equal(d, []string{vB}) {
		t.Errorf("DF %v after the return", d)
	}

	// a VTEP disappears with its session
	r.hear(vB, "po1", mhHost)
	r.poll(2 * time.Second)
	r.off[vA] = true
	r.sync()
	r.want("VTEP lost", map[string]string{vB: "po1", vC: vB})
	r.off[vA] = false
	r.sync()
	r.want("VTEP back", map[string]string{vC: vA + "+" + vB})
}

// Without next hop groups each MAC uses one of the VTEPs, and moves when it is lost.
func TestEVPNMHWithoutGroups(t *testing.T) {
	r := newMHRig(t, []string{vA, vB, vC}, nil)
	r.nodes[vC].dp.noNH = true
	for a, p := range map[string]uint16{vA: 1, vB: 2} {
		s := prefSeg(p)
		s.ID, s.ESI, s.Port, s.Access = 1, mhTestESI, "po1", map[uint32]string{mhVNI: "po1"}
		r.nodes[a].e.SetMH(mhPlan{Hold: 1080, Aging: 300, Segs: []mhSegPlan{s}})
	}
	r.sync()
	r.hear(vA, "po1", mhHost)
	r.poll(2 * time.Second)
	at := r.where(vC, mhHost)
	if at != vA && at != vB {
		t.Fatalf("host at %q", at)
	}
	other := map[string]string{vA: vB, vB: vA}[at]
	r.link(at, "po1", false)
	r.want("the VTEP in use is lost", map[string]string{vC: other})
}

// The MAC ages out everywhere once no VTEP hears it: the VTEPs of a segment must not
// keep it alive for each other.
func TestEVPNMHAging(t *testing.T) {
	r := newMHRig(t, []string{vA, vB, vC}, map[string]mhSegPlan{vA: prefSeg(1), vB: prefSeg(1)})
	r.hear(vA, "po1", mhHost)
	r.poll(4 * time.Second)
	r.age(vA, mhHost)
	r.poll(1000 * time.Second)
	r.want("silent, within the hold time", map[string]string{vA: "po1 (synced)", vB: "po1 (synced)", vC: vA + "+" + vB})
	r.poll(100 * time.Second)
	r.want("silent, after it", map[string]string{vA: "", vB: "", vC: ""})
	if r.nodes[vA].dp.known[mhHost] || r.nodes[vB].dp.known[mhHost] {
		t.Error("the filters still know the host")
	}
	// traffic on the other link refreshes a synced entry
	r.hear(vA, "po1", mhHost)
	r.poll(2 * time.Second)
	r.age(vA, mhHost)
	for i := 0; i < 10; i++ {
		r.poll(200 * time.Second)
		r.hear(vB, "po1", mhHost)
	}
	r.want("heard by the other VTEP", map[string]string{vA: "po1 (synced)", vB: "po1 (synced)", vC: vA + "+" + vB})
}

func TestEVPNMACMobility(t *testing.T) {
	r := newMHRig(t, []string{vA, vB, vC}, map[string]mhSegPlan{vA: prefSeg(1), vB: prefSeg(1)})
	seq := func(v string) uint32 {
		if l := r.nodes[v].e.vnis[mhVNI].local[mhHost]; l != nil {
			return l.seq
		}
		return 99
	}
	r.hear(vC, "s1", mhHost)
	r.poll(2 * time.Second)
	r.want("single-homed", map[string]string{vA: vC, vB: vC, vC: "s1"})
	// it moves behind the segment
	r.hear(vB, "po1", mhHost)
	r.poll(2 * time.Second)
	r.want("moved to the segment", map[string]string{vA: "po1 (synced)", vB: "po1", vC: vA + "+" + vB})
	if seq(vA) != 1 || seq(vB) != 1 {
		t.Errorf("sequence %d and %d", seq(vA), seq(vB))
	}
	// the other link of the segment is no move
	r.hear(vA, "po1", mhHost)
	r.poll(4 * time.Second)
	if seq(vA) != 1 || seq(vB) != 1 {
		t.Errorf("sequence %d and %d after traffic on the other link", seq(vA), seq(vB))
	}
	// and back, to the VTEP with the highest address
	r.hear(vC, "s1", mhHost)
	r.poll(2 * time.Second)
	r.want("moved away", map[string]string{vA: vC, vB: vC, vC: "s1"})
	if seq(vC) != 2 {
		t.Errorf("sequence %d", seq(vC))
	}
	// from the segment to a single-homed port of the same VTEP
	r.hear(vA, "po1", mhHost)
	r.poll(2 * time.Second)
	r.hear(vA, "s1", mhHost)
	r.poll(2 * time.Second)
	r.want("moved on the VTEP", map[string]string{vA: "s1", vB: vA, vC: vA})
}

// Two hosts with one address: the VTEPs stop following it.
func TestEVPNMACDuplicate(t *testing.T) {
	r := newMHRig(t, []string{vA, vB}, nil)
	r.hear(vA, "s1", mhHost)
	r.poll(2 * time.Second)
	last := ""
	for i := 0; i < 40; i++ {
		v := []string{vB, vA}[i%2]
		r.hear(v, "s1", mhHost)
		r.poll(2 * time.Second)
		last = v
	}
	n := r.nodes[vA].e.vnis[mhVNI].moves[mhHost]
	m := r.nodes[vB].e.vnis[mhVNI].moves[mhHost]
	if (n == nil || n.frozen.IsZero()) && (m == nil || m.frozen.IsZero()) {
		t.Fatalf("never frozen (last heard on %s)", last)
	}
	seq := uint32(0)
	for _, x := range r.nodes {
		if l := x.e.vnis[mhVNI].local[mhHost]; l != nil {
			seq = max(seq, l.seq)
		}
	}
	if seq > 2*evpnMaxMoves+1 {
		t.Errorf("sequence %d: the moves were followed", seq)
	}
	if a, b := r.where(vA, mhHost), r.where(vB, mhHost); (a == "s1") == (b == "s1") {
		t.Errorf("the VTEPs disagree: %q and %q", a, b)
	}
}

func TestEVPNMHElectionWaitAndModulo(t *testing.T) {
	seg := mhSegPlan{Alg: dfAlgModulo, Wait: 3}
	r := newMHRig(t, []string{vA, vB}, map[string]mhSegPlan{vA: seg})
	if d := r.df(); len(d) != 0 {
		t.Errorf("DF %v before the wait is over", d)
	}
	if s := r.nodes[vA].e.MHStatus().Segments[0]; !strings.Contains(s.VNIs[0].Why, "waiting") || s.WaitLeft == 0 {
		t.Errorf("status %+v", s)
	}
	r.poll(4 * time.Second)
	if d := r.df(); !slices.Equal(d, []string{vA}) {
		t.Errorf("DF %v", d)
	}
	seg.ID, seg.ESI, seg.Port, seg.Access = 1, mhTestESI, "po1", map[uint32]string{mhVNI: "po1"}
	r.nodes[vB].e.SetMH(mhPlan{Segs: []mhSegPlan{seg}, Aging: 300})
	r.sync()
	// it has heard of A, so it need not wait; 10100 mod 2 = 0: the lowest address
	if d := r.df(); !slices.Equal(d, []string{vA}) {
		t.Errorf("DF %v", d)
	}
	if s := r.nodes[vB].e.MHStatus().Segments[0]; s.VNIs[0].Winner != vA || !strings.Contains(s.VNIs[0].Why, "modulo") {
		t.Errorf("status %+v", s)
	}
	// a segment taken out of the configuration leaves nothing behind
	r.nodes[vA].e.SetMH(mhPlan{Aging: 300})
	r.sync()
	for n := range r.nodes[vA].e.bgp.dests {
		if n.Fam == famEVPN && n.EVPN[0] != evpnIMET {
			t.Errorf("still advertised: %s", n)
		}
	}
	if d := r.df(); !slices.Equal(d, []string{vB}) {
		t.Errorf("DF %v", d)
	}
}

// The kernel shows the LACP state of before for a moment when a link returns.
func TestEVPNMHStaleLACP(t *testing.T) {
	seg := prefSeg(1)
	seg.LACP = true
	r := newMHRig(t, []string{vA, vB}, map[string]mhSegPlan{vA: seg})
	a := r.nodes[vA].e.mh
	ready := true
	a.lacpUp = func([]string) bool { return ready }
	step := func(d time.Duration, want bool, what string) {
		t.Helper()
		r.clock = r.clock.Add(d)
		a.run()
		if a.segs[0].up != want {
			t.Errorf("%s: up %v", what, a.segs[0].up)
		}
	}
	step(3*time.Second, true, "negotiated long ago")
	r.link(vA, "po1", false)
	r.link(vA, "po1", true)
	step(200*time.Millisecond, false, "the state of before")
	ready = false
	step(200*time.Millisecond, false, "negotiating")
	ready = true
	step(200*time.Millisecond, true, "negotiated")
}

func TestEVPNMHUplinkTracking(t *testing.T) {
	r := newMHRig(t, []string{vA, vB}, map[string]mhSegPlan{vA: prefSeg(2), vB: prefSeg(1)})
	a := r.nodes[vA]
	p := a.e.mh.plan
	p.Uplinks, p.Delay = []string{"u1", "u2"}, 60
	a.e.mh.member.until = r.clock // the start is long ago
	a.up["u1"], a.up["u2"] = true, true
	a.e.SetMH(p)
	r.sync()
	r.link(vA, "u1", false)
	if !a.e.mh.segs[0].up {
		t.Fatal("one uplink left, but the segment is down")
	}
	r.link(vA, "u2", false)
	if a.e.mh.segs[0].up || a.dp.links["m-"+vA] {
		t.Errorf("no uplink left: segment up %v, member up %v", a.e.mh.segs[0].up, a.dp.links["m-"+vA])
	}
	if d := r.df(); !slices.Equal(d, []string{vB}) {
		t.Errorf("DF %v", d)
	}
	if st := a.e.MHStatus(); !strings.Contains(st.Hold, "uplinks are down") || !strings.Contains(st.Segments[0].VNIs[0].Why, "uplinks") {
		t.Errorf("status %+v", st)
	}
	r.link(vA, "u1", true)
	if a.e.mh.segs[0].up || !strings.Contains(a.e.mh.hold, "delay") {
		t.Errorf("up before the delay is over (%s)", a.e.mh.hold)
	}
	r.poll(62 * time.Second)
	if !a.e.mh.segs[0].up || !a.dp.links["m-"+vA] {
		t.Error("not released after the delay")
	}
	if d := r.df(); !slices.Equal(d, []string{vA}) {
		t.Errorf("DF %v", d)
	}
}

func TestCLIEVPNMultihoming(t *testing.T) {
	r := newMHRig(t, []string{vA, vB, vC}, map[string]mhSegPlan{vA: prefSeg(100), vB: prefSeg(200)})
	r.hear(vA, "po1", mhHost)
	r.poll(2 * time.Second)
	node := vA
	mux := http.NewServeMux()
	mux.HandleFunc("/api/evpn/es", func(w http.ResponseWriter, _ *http.Request) { json.NewEncoder(w).Encode(r.nodes[node].e.MHStatus()) })
	srv := httptest.NewServer(mux)
	defer srv.Close()
	out := &strings.Builder{}
	c := &cliCtx{api: strings.TrimPrefix(srv.URL, "http://"), out: out, host: "r1", clock: func() time.Time { return testNow }}
	wantLines(t, cliRun(t, c, out, "show evpn es"), "03:44:38:39:ff:ff:01:00:00:01", "po1", "up", vB)
	wantLines(t, cliRun(t, c, out, "show evpn es detail"), "algorithm preference, preference 200; forwards", "not DF: 10.0.0.2 is (highest preference 200)")
	wantLines(t, cliRun(t, c, out, "show evpn es-evi"), "highest preference 200")
	r2 := newMHRig(t, []string{vA, vB}, map[string]mhSegPlan{vA: {Alg: dfAlgLowest, Pref: 9, NonRev: true, AC: true, Single: true}, vB: {Alg: dfAlgLowest, Pref: 1, AC: true}})
	r2.poll(4 * time.Second)
	r, r1 := r2, r
	wantLines(t, cliRun(t, c, out, "show evpn es detail"), "Single-active: only", "algorithm lowest-preference, preference 9, non-revertive, access-driven; single-active",
		"Warning: redundancy differs: 10.0.0.2 is all-active", "the port is blocked in both directions")
	r.nodes[vA].e.mh.watch = func(now time.Time) leaseEnd { return leaseEnd{now.Add(time.Hour), "BGP hold time of 192.0.2.1"} }
	r.nodes[vA].e.mh.renew(time.Now())
	wantLines(t, cliRun(t, c, out, "show evpn es detail"), "If this daemon stood still, its ports would stop forwarding for the segments in 59m59.", "(BGP hold time of 192.0.2.1)")
	r = r1
	node = vC
	wantLines(t, cliRun(t, c, out, "show evpn l2-nh"), vA+", "+vB, "per flow")
	wantLines(t, cliRun(t, c, out, "show l2vpn evpn ethernet-segment"), "remote")
}

// linkLog notes whether BGP was closing its sessions when links were changed.
type linkLog struct {
	*mhBridge
	bgp  *BGP
	late bool
}

func (d *linkLog) SetLinks(names []string, up bool) error {
	d.late = d.late || d.bgp.stopping.Load()
	return d.mhBridge.SetLinks(names, up)
}

// A router that stops takes the links of its segments down before it closes the BGP
// sessions. Afterwards it may have lost the routes that name the other VTEP: then the links
// stayed up, and the server's frames went to a router that forwards nothing.
func TestEVPNMHStopLeavesSegmentsFirst(t *testing.T) {
	for _, kind := range []string{"vxlan", "mpls"} {
		r := newMHRig(t, []string{vA, vB}, map[string]mhSegPlan{vA: prefSeg(200), vB: prefSeg(100)})
		n := r.nodes[vA]
		dp := &linkLog{mhBridge: n.dp, bgp: n.e.bgp}
		n.e.mh.dp = dp
		rt := &Router{bgp: n.e.bgp, mrib: newMainRIB(nil), rec: newReconciler(func(_, _ *Config) []*unit { return nil }), cancel: func() {}}
		if kind == "vxlan" {
			rt.evpn = n.e
		} else {
			rt.evpnMPLS = n.e
		}
		rt.stop()
		if up, set := dp.links["m-"+vA]; !set || up || dp.late {
			t.Errorf("%s: member link set %v, up %v, after BGP stopped %v", kind, set, up, dp.late)
		}
	}
}
