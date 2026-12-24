package main

import (
	"encoding/binary"
	"errors"
	"fmt"
	"math/rand"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"
)

const pmCGN = `router-id 192.0.2.1
interface eth0
 ip address 203.0.113.2/24
 ip nat outside
interface lan0
 ip address 10.0.0.1/16
 ip nat inside
 ip nat port-mapping
!
ip access-list standard SUBS
 permit 10.0.0.0 0.0.255.255
ip nat pool SUBS 198.51.100.1 198.51.100.2 prefix-length 24
ip nat inside source list SUBS pool SUBS overload
ip nat settings mode cgn
ip nat settings pap limit 30 bpa set-size 512 max-sets 2
`

const pmDet = `router-id 192.0.2.1
interface eth0
 ip address 203.0.113.2/24
 ip nat outside
interface lan0
 ip address 10.0.0.1/16
 ip nat inside
 ip nat port-mapping
!
ip nat pool DET 198.51.100.1 198.51.100.4 prefix-length 24
ip nat inside source deterministic 10.0.0.0/24 pool DET
`

// pmCGNRig is the port mapping engine on the engine of carrier-grade NAT.
func pmCGNRig(t *testing.T, cfg string) (*pmRig, *cgnRig) {
	t.Helper()
	c := newCGNRig(t, cfg)
	old := cgn
	cgn = c.g
	t.Cleanup(func() { cgn = old })
	x := newPMRig(t, cfg)
	c.now = x.now
	return x, c
}

// pins counts the reservations of the allocator.
func pmPins(g *cgnEngine) int {
	n := 0
	for _, p := range g.pools {
		for a := range p.blocks {
			for i := range p.blocks[a] {
				n += p.blocks[a][i].pins
			}
		}
	}
	return n
}

func TestPortMapBlocks(t *testing.T) {
	x, c := pmCGNRig(t, strings.Replace(pmCGN, "198.51.100.1 198.51.100.2", "198.51.100.1 198.51.100.1", 1)) // one address for both hosts
	a, b := pmHost("10.0.0.5"), pmHost("10.0.0.6")
	m, err := x.e.request(a, pmRequest{Proto: 6, Port: 80, Outside: 5000, Source: "nat-pmp"})
	if err != nil {
		t.Fatal(err)
	}
	p := c.g.pools["SUBS"]
	own := func(host string, m pmMapping) *cgnBlock {
		t.Helper()
		i, ok := p.index[addrToU32(m.Ext)]
		if !ok {
			t.Fatalf("not an address of the pool: %+v", m)
		}
		if b := p.blockAt(i, m.Outside); b != nil && b.sub != nil && b.sub.key == pmKey(ip(host)) {
			return b
		}
		t.Fatalf("%s got a port outside its blocks: %+v", host, m)
		return nil
	}
	blk := own("10.0.0.5", m)
	lo, hi := p.ports(blk)
	if s := x.last(); !strings.Contains(s, fmt.Sprintf("%s . %d timeout", m.Ext, m.Outside)) || !strings.Contains(s, fmt.Sprintf(": %s . %d", m.Ext, m.Outside)) {
		t.Errorf("rules:\n%s", s)
	}
	m2, err := x.e.request(b, pmRequest{Proto: 6, Port: 80, Source: "nat-pmp"})
	if err != nil {
		t.Fatal(err)
	}
	own("10.0.0.6", m2)
	// UPnP names a port: only its own will do
	if _, err := x.e.request(b, pmTCP(81, m.Outside)); !errors.Is(err, errPMConflict) {
		t.Errorf("a port another subscriber has opened: %v", err)
	}
	if _, err := x.e.request(a, pmTCP(81, uint16(hi+9))); !errors.Is(err, errPMForeign) {
		t.Errorf("a port of another's block: %v", err)
	}
	if _, err := x.e.request(a, pmTCP(81, uint16(hi))); err != nil {
		t.Errorf("a port of its own: %v", err)
	}
	// it moves the port to another inside port, and renews
	for range 2 {
		if _, err := x.e.request(a, pmTCP(82, uint16(hi))); err != nil {
			t.Error(err)
		}
	}
	if n := pmPins(c.g); n != 3 || len(x.e.maps) != 3 {
		t.Errorf("%d reservations for %d mappings", n, len(x.e.maps))
	}
	// what the protocols say
	h := &pmpHandler{x.e, x.set, a}
	if r := h.answer([]byte{0, 0}); len(r) != 12 || netip.AddrFrom4([4]byte(r[8:])) != m.Ext {
		t.Errorf("NAT-PMP address %x, want %s", r, m.Ext)
	}
	r := (&pmpHandler{x.e, x.set, b}).answer(append(pcpMapReq("10.0.0.6", "nonce-aaaaaa", 6, 90, m.Outside, 600), pcpOptPreferFailure, 0, 0, 0))
	if r[3] != pcpCannotProvide {
		t.Errorf("PCP code %d", r[3])
	}
	if _, s := x.igd(a).soapCall(igdIPConn, igdIPConn.urn(1)+"#GetExternalIPAddress", soapReq(igdIPConn, "GetExternalIPAddress")); !strings.Contains(s, m.Ext.String()) {
		t.Error(s)
	}
	// the kernel refuses: no reservation stays
	x.fail = errors.New("no")
	if _, err := x.e.request(a, pmTCP(83, uint16(lo+7))); err != errPMKernel {
		t.Error(err)
	}
	x.fail = nil
	if n := pmPins(c.g); n != 3 {
		t.Errorf("%d reservations after a refusal", n)
	}
	// the block stays while there is a mapping, and goes after the last
	c.now = c.now.Add(time.Hour)
	p.expire(c.now, cgnHold)
	own("10.0.0.5", m)
	x.now = x.now.Add(48 * time.Hour)
	x.e.expire(func(string, netip.Addr) bool { return true })
	if n := pmPins(c.g); n != 0 {
		t.Errorf("%d reservations without mappings", n)
	}
	c.now = c.now.Add(time.Hour)
	p.expire(c.now, cgnHold)
	c.g.flush(c.now)
	if len(p.subs) != 0 {
		t.Error("the blocks stay")
	}
	c.check()
}

// The pools are made anew: ports that are still the host's stay, others go, and the clients
// hear of it.
func TestPortMapBlocksRebuilt(t *testing.T) {
	x, c := pmCGNRig(t, pmCGN)
	a := pmHost("10.0.0.5")
	m, err := x.e.request(a, pmRequest{Proto: 17, Port: 80, Source: "pcp", Nonce: "nonce-aaaaaa"})
	if err != nil {
		t.Fatal(err)
	}
	tick := func() { x.e.expire(func(string, netip.Addr) bool { return true }) }
	c.configure(strings.Replace(pmCGN, "max-sets 2", "max-sets 4", 1))
	tick()
	if len(x.e.maps) != 1 || pmPins(c.g) != 1 {
		t.Fatalf("%d mappings, %d reservations", len(x.e.maps), pmPins(c.g))
	}
	// a restart of the program: the state files have both
	c.g.save()
	x.e.save()
	c.restart()
	cgn = c.g
	c.configure(pmCGN)
	e := newPMEngine()
	e.now, e.sockets, e.file, e.notify = x.e.now, x.e.sockets, x.e.file, x.e.notify
	x.e = e
	x.config(pmCGN)
	x.wan("203.0.113.2")
	if len(e.maps) != 1 || e.maps[0].Ext != m.Ext || e.maps[0].Outside != m.Outside || pmPins(c.g) != 1 {
		t.Fatalf("%+v, %d reservations", e.maps, pmPins(c.g))
	}
	// the same without the allocator's file: the free block becomes the host's again
	c.restart()
	cgn, e.cgn = c.g, c.g
	c.g.loaded, c.g.gen = true, 1000 // in a new process no mapping is held yet
	c.configure(pmCGN)
	tick()
	if len(e.maps) != 1 || pmPins(c.g) != 1 {
		t.Fatalf("%+v, %d reservations", e.maps, pmPins(c.g))
	}
	c.check()
	// another block size: the port may be anybody's
	x.news = nil
	x.now = x.now.Add(time.Minute)
	other := strings.Replace(pmCGN, "198.51.100.1 198.51.100.2", "198.51.100.7 198.51.100.8", 1)
	c.configure(other)
	tick()
	_, sec, _ := e.outside("")
	if len(e.maps) != 0 || !slices.Contains(x.news, "true") || sec != 0 {
		t.Errorf("%+v, news %v, epoch %d", e.maps, x.news, sec)
	}
	// and without carrier-grade NAT the mapping is on the interface's address
	x.config(pmBase)
	if m, err := x.e.request(a, pmTCP(80, 5000)); err != nil || m.Ext != ip("203.0.113.2") {
		t.Errorf("%+v %v", m, err)
	}
	x.config(pmCGN) // back: a port of the interface's address is not the host's
	if len(x.e.maps) != 0 {
		t.Errorf("%+v", x.e.maps)
	}
}

func TestPortMapDeterministic(t *testing.T) {
	x, _ := pmCGNRig(t, pmDet)
	a := pmHost("10.0.0.70")
	d := x.set.via("", "eth0", a.Host).det
	g, lo, hi, _ := d.Outside(a.Host)
	m, err := x.e.request(a, pmRequest{Proto: 6, Port: 80, Outside: 5000, Source: "nat-pmp"})
	if err != nil || m.Ext != g || int(m.Outside) < lo || int(m.Outside) > hi {
		t.Fatalf("%+v %v, want %s %d-%d", m, err, g, lo, hi)
	}
	if _, err := x.e.request(a, pmTCP(81, uint16(hi+1))); !errors.Is(err, errPMForeign) {
		t.Errorf("the next host's port: %v", err)
	}
	if m, err := x.e.request(a, pmTCP(81, uint16(hi))); err != nil || m.Ext != g {
		t.Errorf("%+v %v", m, err)
	}
	// the permitted range and the host's have nothing in common
	x.config(pmDet + "ip nat port-mapping ports 1024 1030\n")
	if len(x.e.maps) != 0 {
		t.Errorf("%+v", x.e.maps)
	}
	if _, err := x.e.request(a, pmRequest{Proto: 6, Port: 80, Source: "nat-pmp"}); !errors.Is(err, errPMRange) {
		t.Error(err)
	}
	// another prefix computes other ports
	x.config(pmDet)
	if _, err := x.e.request(a, pmTCP(81, uint16(hi))); err != nil {
		t.Error(err)
	}
	x.config(strings.Replace(pmDet, "10.0.0.0/24", "10.0.0.0/25", 1))
	if len(x.e.maps) != 0 {
		t.Errorf("%+v", x.e.maps)
	}
	// a host the statement does not have uses the interface
	if m, err := x.e.request(pmHost("10.0.7.1"), pmTCP(80, 5000)); err != nil || m.Ext != ip("203.0.113.2") {
		t.Errorf("%+v %v", m, err)
	}
}

// Which hosts carrier-grade NAT translates, and what is refused.
func TestPortMapCGNStatements(t *testing.T) {
	for _, tc := range []struct {
		name, edit, host string
		want             error
		pool             bool
	}{
		{"port blocks", "", "10.0.0.5", nil, true},
		{"a static address of its own", "ip nat inside source static 10.0.0.5 203.0.113.50\n", "10.0.0.5", nil, false},
		{"a list that denies it", "ip access-list standard SUBS\n no permit 10.0.0.0 0.0.255.255\n permit 10.0.1.0 0.0.0.255\n", "10.0.0.5", nil, false},
		{"an ordinary statement first", "ip access-list standard ONE\n permit 10.0.0.5\nip nat inside source list ONE interface eth0 overload\n", "10.0.0.5", nil, false},
		{"an ordinary one for some of it", "ip access-list extended DNS\n permit udp host 10.0.0.5 any eq 53\nip nat inside source list DNS interface eth0 overload\n", "10.0.0.5", nil, true},
		{"excluded", "nat source rule 5\n source address 10.0.0.5\n exclude\n", "10.0.0.5", nil, false},
		{"pairing without blocks", "no ip nat settings pap\nip nat settings pap limit 30\n", "10.0.0.5", errPMBlocks, false},
	} {
		text := pmCGN
		for _, l := range strings.SplitAfter(tc.edit, "\n") {
			switch {
			case strings.HasPrefix(l, "no ip nat settings pap"):
				text = strings.Replace(text, "ip nat settings pap limit 30 bpa set-size 512 max-sets 2\n", "", 1)
			case strings.HasPrefix(l, " no permit"):
				text = strings.Replace(text, " permit 10.0.0.0 0.0.255.255\n", "", 1)
			default:
				text += l
			}
		}
		t.Run(tc.name, func(t *testing.T) {
			x, _ := pmCGNRig(t, text)
			m, err := x.e.request(pmHost(tc.host), pmRequest{Proto: 6, Port: 80, Source: "nat-pmp"})
			if !errors.Is(err, tc.want) || tc.want == nil && err != nil || (m.Pool != "") != tc.pool {
				t.Errorf("%+v %v", m, err)
			}
		})
	}
	// the interface's address is in the pool: a host without a block gets none of its ports
	x, _ := pmCGNRig(t, strings.Replace(strings.Replace(pmCGN, "198.51.100.1 198.51.100.2", "203.0.113.2 203.0.113.3", 1), "permit 10.0.0.0 0.0.255.255", "permit 10.0.1.0 0.0.0.255", 1))
	if _, err := x.e.request(pmHost("10.0.0.5"), pmTCP(80, 5000)); !errors.Is(err, errPMBlocks) {
		t.Error(err)
	}
	if _, err := x.e.request(pmHost("10.0.1.5"), pmRequest{Proto: 6, Port: 80, Source: "nat-pmp"}); err != nil {
		t.Error(err)
	}
	// no block left
	x, c := pmCGNRig(t, strings.Replace(pmCGN, "198.51.100.1 198.51.100.2", "198.51.100.1 198.51.100.1", 1))
	for i := range 30 {
		if _, err := x.e.request(pmHost(fmt.Sprintf("10.0.1.%d", i+1)), pmRequest{Proto: 6, Port: 80, Source: "nat-pmp"}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := x.e.request(pmHost("10.0.2.1"), pmRequest{Proto: 6, Port: 80, Source: "nat-pmp"}); !errors.Is(err, errPMNoBlock) {
		t.Error(err)
	}
	if r := (&pmpHandler{x.e, x.set, pmHost("10.0.2.1")}).answer(pcpMapReq("10.0.2.1", "nonce-aaaaaa", 6, 90, 0, 600)); r[3] != pcpNoResources {
		t.Errorf("PCP code %d", r[3])
	}
	c.check()
}

// Whatever hosts ask for and however the pools change, a mapping is in a block of its
// host, and the allocator's books are right.
func TestPortMapBlocksRandom(t *testing.T) {
	x, c := pmCGNRig(t, pmCGN)
	rng := rand.New(rand.NewSource(3))
	variants := []string{pmCGN, strings.Replace(pmCGN, "max-sets 2", "max-sets 3", 1), strings.Replace(pmCGN, "set-size 512", "set-size 256", 1)}
	var conns []*CTEntry
	granted := 0
	for i := range 4000 {
		host := fmt.Sprintf("10.0.0.%d", 5+rng.Intn(12))
		switch n := rng.Intn(100); {
		case n < 60:
			life := []uint32{0, 60, 7200}[rng.Intn(3)]
			b := binary.BigEndian.AppendUint32(binary.BigEndian.AppendUint16(binary.BigEndian.AppendUint16([]byte{0, byte(1 + rng.Intn(2)), 0, 0}, uint16(80+rng.Intn(6))), uint16(rng.Intn(65536))), life)
			if r := (&pmpHandler{x.e, x.set, pmHost(host)}).answer(b); r[3] == 0 && life > 0 {
				granted++
			}
		case n < 65:
			if ms := x.e.of(pmHost("10.0.0.5")); len(ms) > 0 {
				_, _ = x.e.request(pmHost(host), pmTCP(99, ms[0].Outside))
			}
		case n < 85:
			if e := c.open(rng, host, 6); e != nil {
				conns = append(conns, e)
			}
		case n < 97 && len(conns) > 0:
			j := rng.Intn(len(conns))
			c.end(conns[j])
			conns = slices.Delete(conns, j, j+1)
		case n == 97:
			v := variants[rng.Intn(len(variants))]
			c.configure(v)
			x.config(v)
		default:
			d := time.Duration(rng.Intn(400)) * time.Second
			x.now, c.now = x.now.Add(d), c.now.Add(d)
			c.g.tick()
		}
		x.e.expire(func(string, netip.Addr) bool { return true })
		p := c.g.pools["SUBS"]
		seen := map[string]bool{}
		for _, m := range x.e.maps {
			k := fmt.Sprint(m.Ext, m.Proto, m.Outside)
			a, ok := p.index[addrToU32(m.Ext)]
			b := p.blockAt(a, m.Outside)
			if !ok || b == nil || b.sub == nil || b.sub.key != pmKey(m.Host) || b.pins == 0 || seen[k] {
				t.Fatalf("step %d: %+v is not in a block of its host", i, m)
			}
			seen[k] = true
		}
		if n := pmPins(c.g); n != len(x.e.maps) {
			t.Fatalf("step %d: %d reservations for %d mappings", i, n, len(x.e.maps))
		}
		if i%100 == 0 {
			c.g.flush(c.now)
			c.check()
		}
	}
	if granted < 300 {
		t.Errorf("only %d granted", granted)
	}
}

// Behind 464XLAT or DS-Lite the provider translates: IPv4 is refused with the reason, IPv6
// ports still open.
func TestPortMapSharedUplink(t *testing.T) {
	const text = `router-id 192.0.2.1
interface wan0
 ipv6 address 2001:db8:9::2/64
interface lan0
 ip address 10.0.0.1/24
 ipv6 address 2001:db8:1::1/64
 ip nat inside
 ip nat port-mapping
interface Tunnel1
 ip address 192.0.0.2 255.255.255.248
 tunnel mode ds-lite
 tunnel source wan0
 tunnel destination 2001:db8:9::1
ip nat port-mapping ipv6-pinhole
`
	c := mustIOS(t, text)
	p := planPortMap(c)
	if len(p.Realms) != 1 || len(p.Realms[0].Out) != 0 || len(p.Realms[0].Shared) != 1 {
		t.Fatalf("%+v", p)
	}
	tun := p.Realms[0].Shared[0]
	addr := func(string) netip.Addr { return ip("192.0.0.2") }
	if n, a := pmChooseOutside(p.Realms[0], "", []string{tun}, addr); n != tun || a.IsValid() {
		t.Errorf("%s %s", n, a)
	}
	// with another outside interface the default route decides
	two := pmRealmPlan{Out: []string{"eth0"}, Shared: []string{tun}}
	if n, a := pmChooseOutside(two, "eth0", []string{tun}, addr); n != tun || a.IsValid() {
		t.Errorf("%s %s", n, a)
	}
	if n, a := pmChooseOutside(two, "", []string{"eth0"}, addr); n != "eth0" || !a.IsValid() {
		t.Errorf("%s %s", n, a)
	}
	x := newPMRig(t, pmBase)
	x.config(text)
	if err := x.e.setOutside("", tun, netip.Addr{}); err != nil {
		t.Fatal(err)
	}
	a := pmHost("10.0.0.5")
	if _, err := x.e.request(a, pmTCP(80, 5000)); !errors.Is(err, errPMShared) {
		t.Error(err)
	}
	h := &pmpHandler{x.e, x.set, a}
	if r := h.answer([]byte{0, 0}); len(r) != 12 || r[3] != npNetwork {
		t.Errorf("NAT-PMP %x", r)
	}
	if r := h.answer(pcpMapReq("10.0.0.5", "nonce-aaaaaa", 6, 90, 0, 600)); r[3] != pcpNetworkFailure {
		t.Errorf("PCP code %d", r[3])
	}
	if err := igdError(errPMShared); !strings.Contains(err.Error(), "464XLAT or DS-Lite") {
		t.Error(err)
	}
	st := PortMapStatus{}
	x.e.status(&st)
	if len(st.Outside) != 1 || !strings.Contains(st.Outside[0].Reason, "the provider translates") {
		t.Errorf("%+v", st.Outside)
	}
	if r := (&pmpHandler{x.e, x.set, pmHost("2001:db8:1::5")}).answer(pcpMapReq("2001:db8:1::5", "nonce-aaaaaa", 6, 6000, 0, 600)); r[3] != pcpSuccess {
		t.Errorf("IPv6: PCP code %d", r[3])
	}
	if f := pmForwardOf(c); f == nil || !slices.Contains(f.Out, "wan0") {
		t.Errorf("%+v", f)
	}
	// an address of such a tunnel on any other interface means the same
	x.config(pmBase)
	x.wan("192.0.0.1")
	if _, err := x.e.request(a, pmTCP(80, 5000)); !errors.Is(err, errPMShared) {
		t.Error(err)
	}
	x.wan("203.0.113.2")
	if _, err := x.e.request(a, pmTCP(80, 5000)); err != nil {
		t.Error(err)
	}
}
