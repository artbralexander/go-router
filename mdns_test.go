package main

import (
	"bytes"
	"context"
	"net/netip"
	"os"
	"os/exec"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

// mdnsCfg is a configuration with the given interface groups.
func mdnsCfg(all bool, links map[string]int) *Config {
	c := &Config{BGP: &BGPConfig{MDNSAll: all}}
	for n, g := range links {
		c.Interfaces = append(c.Interfaces, InterfaceConf{Name: n, MDNSGroup: g})
	}
	return c
}

func TestMDNSConfig(t *testing.T) {
	text := "router-id 1.1.1.1\ninterface eth1\n mdns group 10\ninterface eth2\n mdns group 20\n" +
		"router bgp 65000\n neighbor EDGE peer-group\n neighbor EDGE remote-as 65002\n neighbor 192.0.2.6 peer-group EDGE\n" +
		" neighbor 192.0.2.1 remote-as 65001\n neighbor 192.0.2.9 remote-as 65003\n" +
		" address-family mdns\n  neighbor 192.0.2.1 activate\n  neighbor EDGE activate\n exit-address-family\n"
	c, err := parseIOS(text)
	if err != nil {
		t.Fatal(err)
	}
	got, err := parseIOS(renderIOS(c))
	if err != nil || renderIOS(got) != renderIOS(c) {
		t.Fatalf("%v: %s", err, renderIOS(c))
	}
	on := map[string]bool{}
	for _, n := range c.BGP.Neighbors {
		e := c.BGP.effective(n)
		on[n.Address] = e.MDNS
		if !reflect.DeepEqual(e.Families, []string{"ipv4", "ipv6"}) { // text without "bgp default ipv4-unicast": the old default
			t.Fatal("mdns activation changed the unicast families", e.Families)
		}
	}
	if want := map[string]bool{"192.0.2.1": true, "192.0.2.6": true, "192.0.2.9": false}; !reflect.DeepEqual(on, want) {
		t.Fatal(on)
	}
	for _, bad := range []string{
		"interface eth1\n mdns group 0\n mdns group 65536\n",
		"ip vrf red\n rd 1:1\ninterface eth1\n vrf forwarding red\n mdns group 1\n",
	} {
		if _, err := parseIOS("router-id 1.1.1.1\n" + bad); err == nil {
			t.Fatal("accepted", bad)
		}
	}
	// local reflection needs no BGP, and one member is valid while it is being typed
	local, err := parseIOS("router-id 1.1.1.1\ninterface eth1\n mdns group 1\n")
	if err != nil || newMDNS(local) == nil {
		t.Fatal(err)
	}
	if off, err := parseIOS("router-id 1.1.1.1\n"); err != nil || newMDNS(off) != nil {
		t.Fatal("mdns must be off by default", err)
	}
}

func TestMDNSPolicy(t *testing.T) {
	m := newMDNS(mdnsCfg(false, map[string]int{"a": 1, "b": 1, "c": 2}))
	b := &BGP{}
	peer := func(addr string, on bool) *Peer {
		return &Peer{addr: ip(addr), bgp: b, cfg: NeighborConfig{MDNS: on}}
	}
	from, other, off := peer("192.0.2.1", true), peer("192.0.2.2", true), peer("192.0.2.3", false)
	b.peers = map[netip.Addr]*Peer{from.addr: from, other.addr: other, off.addr: off}
	m.attach(b)
	var links []string
	var body []byte
	var sent []*Peer
	local := func(n string, _ bool, d []byte) { links = append(links, n) }
	remote := func(p *Peer, msg []byte) { sent, body = append(sent, p), msg[bgpHeaderLen:] }
	m.forward(mdnsPacket{group: 1, link: "a", data: make([]byte, 12), hops: mdnsHops}, local, remote)
	if !reflect.DeepEqual(links, []string{"b"}) || len(sent) != 2 || len(body) != 21 {
		t.Fatal(links, sent, body)
	}

	m.receive(off, body)
	m.receive(from, body[:19])
	if len(m.in) != 0 {
		t.Fatal("unexpected import")
	}
	m.receive(from, body)
	if len(m.in) != 1 {
		t.Fatal("missing import")
	}
	links, sent = nil, nil
	m.forward(<-m.in, local, remote)
	slices.Sort(links)
	if !reflect.DeepEqual(links, []string{"a", "b"}) || !reflect.DeepEqual(sent, []*Peer{other}) {
		t.Fatal(links, sent)
	}
}

func TestMDNSLive(t *testing.T) {
	pa, pb := freePort(t, "127.0.0.1"), freePort(t, "127.0.0.2")
	ribA, ribB := loopRIB(), loopRIB()
	a, err := newBGP(&BGPConfig{ASN: 65001, Listen: "127.0.0.1:" + strconv.Itoa(pa), HoldTime: 9, ConnectRetry: 1,
		Networks: []string{"10.10.0.0/16"},
		Neighbors: []NeighborConfig{{Address: "127.0.0.2", RemoteAS: 65002, Port: pb, LocalAddress: "127.0.0.1",
			NextHopIPv6: "2001:db8::a"}}}, ip("1.1.1.1"), ribA)
	if err != nil {
		t.Fatal(err)
	}
	b, err := newBGP(&BGPConfig{ASN: 65002, Listen: "127.0.0.2:" + strconv.Itoa(pb), HoldTime: 9, ConnectRetry: 1,
		Networks: []string{"10.20.0.0/16", "2001:db8:20::/48"},
		Neighbors: []NeighborConfig{{Address: "127.0.0.1", RemoteAS: 65001, Passive: true,
			NextHopIPv6: "2001:db8::b"}, {Address: "127.0.0.3", RemoteAS: 65003, Passive: true}}}, ip("2.2.2.2"), ribB)
	if err != nil {
		t.Fatal(err)
	}

	pc := freePort(t, "127.0.0.3")
	c, err := newBGP(&BGPConfig{ASN: 65003, Listen: "127.0.0.3:" + strconv.Itoa(pc), HoldTime: 9, ConnectRetry: 1,
		Neighbors: []NeighborConfig{{Address: "127.0.0.2", RemoteAS: 65002, Port: pb, LocalAddress: "127.0.0.3"}}}, ip("3.3.3.3"), loopRIB())
	if err != nil {
		t.Fatal(err)
	}
	c.log = discardLogger()
	// A activates one neighbor by name; B is a transit router with no groups.
	a.peerAt(ip("127.0.0.2")).cfg.MDNS = true
	newMDNS(mdnsCfg(true, map[string]int{"c": 1})).attach(c)
	a.mdns.Store(newMDNS(mdnsCfg(true, map[string]int{"a": 1})))
	a.mdns.Load().all = false
	newMDNS(mdnsCfg(true, nil)).attach(b)
	a.log, b.log = discardLogger(), discardLogger()
	ctxA, cancelA := context.WithCancel(context.Background())
	ctxB, cancelB := context.WithCancel(context.Background())
	defer cancelA()
	defer cancelB()
	a.mdns.Load().attach(a)
	go a.Run(ctxA)
	go b.Run(ctxB)
	go c.Run(ctxB)
	go b.mdns.Load().run(ctxB)
	waitFor(t, 10*time.Second, "second mDNS session", func() bool {
		p := b.peerAt(ip("127.0.0.3"))
		p.mu.Lock()
		defer p.mu.Unlock()
		return p.est != nil && p.est.mdns
	})

	waitFor(t, 10*time.Second, "routes from B", func() bool {
		return selected(ribA, "10.20.0.0/16") != nil && selected(ribA, "2001:db8:20::/48") != nil
	})

	query := []byte{0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 5, 'l', 'o', 'c', 'a', 'l', 0, 0, 12, 0, 1}

	a.mdns.Load().forward(mdnsPacket{group: 1, link: "a", data: query, v6: true, hops: mdnsHops}, nil, (*Peer).sendMDNS)
	select {
	case got := <-c.mdns.Load().in:
		if got.hops != mdnsHops-2 || !got.v6 || got.group != 1 || !bytes.Equal(got.data, query) {
			t.Fatal(got)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("no multicast query over BGP")
	}
}

// Run only inside a disposable Linux network namespace with iproute2 and NET_ADMIN.
func TestMDNSKernel(t *testing.T) {
	if os.Getenv("BGPROUTER_MDNS_LAB") != "1" {
		t.Skip("requires a disposable network namespace")
	}
	run := func(args ...string) {
		if out, err := exec.Command("ip", args...).CombinedOutput(); err != nil {
			t.Fatalf("ip %v: %v %s", args, err, out)
		}
	}
	for _, id := range []string{"1", "2"} {
		n := "lan" + id
		run("link", "add", n, "type", "veth", "peer", "name", "host"+id)
		t.Cleanup(func() { run("link", "del", n) })
		for i, prefix := range []string{"lan", "host"} {
			run("addr", "add", "10.0."+id+"."+strconv.Itoa(i+1)+"/24", "dev", prefix+id)
			run("link", "set", prefix+id, "up")
			run("-6", "addr", "add", "fe80::"+id+strconv.Itoa(i+1)+"/64", "dev", prefix+id, "nodad")
		}
	}
	for _, v6 := range []bool{false, true} {
		t.Run(strconv.FormatBool(v6), func(t *testing.T) {
			src, err := openMDNS(mdnsLink{"host1", v6})
			if err != nil {
				t.Fatal(err)
			}
			defer src.Close()
			dst, err := openMDNS(mdnsLink{"host2", v6})
			if err != nil {
				t.Fatal(err)
			}
			defer dst.Close()
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			m := newMDNS(mdnsCfg(false, map[string]int{"lan1": 1, "lan2": 1}))
			done := make(chan error, 1)
			go func() { done <- m.run(ctx) }()
			defer func() {
				cancel()
				if err := <-done; err != nil {
					t.Error(err)
				}
			}()
			query := []byte{0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 5, 'l', 'o', 'c', 'a', 'l', 0, 0, 12, 0, 1}
			buf := make([]byte, 512)
			for i := 0; i < 10; i++ {
				if _, err := src.WriteToUDP(query, mdnsLink{"host1", v6}.addr()); err != nil {
					t.Fatal(err)
				}
				dst.SetReadDeadline(time.Now().Add(250 * time.Millisecond))
				n, a, err := dst.ReadFromUDP(buf)
				if err == nil && a.Port == 5353 && (a.IP.To4() == nil) == v6 && bytes.Equal(query, buf[:n]) {
					return
				}
			}
			t.Fatal("no reflected query")
		})
	}
}

func TestCLIMDNS(t *testing.T) {
	f, c, out := newFakeRouter(t)
	apply := func(lines ...string) *Config {
		t.Helper()
		f.posted = nil
		got := configure(t, c, out, lines...)
		if len(f.posted) == 0 {
			t.Fatal(got)
		}
		f.config = f.posted[len(f.posted)-1]
		cfg, err := parseIOS(f.config)
		if err != nil {
			t.Fatalf("%v: %s", err, f.config)
		}
		return cfg
	}
	group := func(cfg *Config, name string) int { return cfg.ensureInterface(name).MDNSGroup }

	cfg := apply("interface eth0.10", "mdns group 10", "interface eth0.20", "mdns group 10", "exit",
		"router bgp 65001", "address-family mdns", "neighbor 9.9.9.9 activate", "neighbor all activate", "exit-address-family", "end")
	if group(cfg, "eth0.10") != 10 || group(cfg, "eth0.20") != 10 || !cfg.BGP.MDNSAll || !cfg.BGP.Neighbors[0].MDNS {
		t.Fatal(f.config)
	}
	cfg = apply("interface eth0.10", "mdns group 20", "interface eth0.20", "no mdns group", "end")
	if group(cfg, "eth0.10") != 20 || group(cfg, "eth0.20") != 0 {
		t.Fatal(f.config)
	}
	cfg = apply("router bgp 65001", "address-family mdns", "no neighbor all activate", "end")
	if cfg.BGP.MDNSAll || !cfg.BGP.Neighbors[0].MDNS {
		t.Fatal(f.config)
	}
	cfg = apply("router bgp 65001", "no address-family mdns", "end")
	if cfg.BGP.mdnsActive() || len(cfg.BGP.Neighbors) != 1 {
		t.Fatal(f.config)
	}
}

func TestMDNSAll(t *testing.T) {
	m := newMDNS(mdnsCfg(true, nil))
	peer := func(vrf string) *Peer {
		b := &BGP{vrf: vrf}
		p := &Peer{addr: ip("2001:db8::1"), bgp: b}
		b.peers = map[netip.Addr]*Peer{p.addr: p}
		m.attach(b)
		return p
	}
	a, b := peer(""), peer("red")
	if !m.enabled(a) || !m.enabled(b) {
		t.Fatal("missing speaker")
	}
	body := make([]byte, 21)
	m.receive(a, body) // group 0
	body[7], body[8] = 1, mdnsHops
	m.receive(a, body)
	body[5], body[8] = 1, 1 // group number out of range
	m.receive(a, body)
	if len(m.in) != 0 {
		t.Fatal("accepted a bad group or hop count")
	}
	body[5], body[8] = 0, 129
	m.receive(a, body)
	if len(m.in) != 1 {
		t.Fatal("missing v6 packet")
	}
	count := 0
	m.forward(<-m.in, nil, func(p *Peer, msg []byte) {
		if p != b || msg[bgpHeaderLen+8] != 128 {
			t.Fatal("incorrect transit")
		}
		count++
		m.receive(b, msg[bgpHeaderLen:])
	})
	if count != 1 || len(m.in) != 1 {
		t.Fatal("incorrect fanout")
	}
	m.forward(<-m.in, nil, nil) // exhausted hop count
}

func TestMDNSExamples(t *testing.T) {
	data, err := os.ReadFile("docs/configuration.md")
	if os.IsNotExist(err) {
		t.Skip("docs omitted from image build")
	}
	if err != nil {
		t.Fatal(err)
	}
	_, section, ok := strings.Cut(string(data), "### Three-router mDNS example")
	if !ok {
		t.Fatal("missing examples")
	}
	for i, want := range []int{2, 0, 1} {
		_, rest, _ := strings.Cut(section, "```text")
		example, tail, _ := strings.Cut(rest, "```")
		section = tail
		c, err := parseIOS(example)
		if err != nil {
			t.Fatal(err)
		}
		members := 0
		for _, ic := range c.Interfaces {
			if ic.MDNSGroup == 10 {
				members++
			}
		}
		if members != want || !c.BGP.mdnsActive() {
			t.Fatalf("R%d: %d members", i+1, members)
		}
		got, err := parseIOS(renderIOS(c))
		if err != nil || renderIOS(c) != renderIOS(got) {
			t.Fatal(err, renderIOS(c))
		}
	}
}

// dnssd builds an announcement of one instance of a service on a host, with the
// enumeration PTR and the host's address.
func dnssd(service, host string) *mdnsMsg {
	svc := []string{"_" + service, "_tcp", "local"}
	inst := append([]string{"Dr. " + service}, svc...) // a dot inside a label
	h := []string{host, "local"}
	return &mdnsMsg{id: []byte{0, 0}, flags: []byte{0x84, 0}, sections: [3][]mdnsRR{{
		{name: []string{"_services", "_dns-sd", "_udp", "local"}, typ: dnsTypePTR, class: 1, ttl: 120, target: svc},
		{name: svc, typ: dnsTypePTR, class: 1, ttl: 120, target: inst},
		{name: inst, typ: dnsTypeSRV, class: 1, ttl: 120, prefix: []byte{0, 0, 0, 0, 2, 119}, target: h},
		{name: inst, typ: dnsTypeTXT, class: 1, ttl: 120, data: []byte{3, 'a', '=', 'b'}},
	}, nil, {
		{name: h, typ: dnsTypeA, class: 1, ttl: 120, data: []byte{10, 0, 0, 1}},
	}}}
}

func TestMDNSFilter(t *testing.T) {
	c, err := parseIOS("router-id 1.1.1.1\nmdns service-list PRINTERS\n match printer\ninterface eth1\n mdns group 1\n mdns service-list PRINTERS in\n mdns service-list PRINTERS out\n")
	if err != nil {
		t.Fatal(err)
	}
	m := newMDNS(c)
	only := m.allow([]string{"PRINTERS"})
	printer, tv := dnssd("ipp", "laser").encode(), dnssd("airplay", "tv").encode()

	if got := m.filter(1, tv, nil); !bytes.Equal(got, tv) {
		t.Fatal("unfiltered packet changed")
	}
	// an address alone passes only once its host is known to offer an allowed service
	alone := dnssd("ipp", "laser")
	alone.sections[0] = nil
	if m.filter(1, alone.encode(), only) != nil {
		t.Fatal("unknown host passed")
	}
	for _, d := range [][]byte{printer, tv} {
		p := mdnsPacket{group: 1, data: d, link: "eth2"}
		if !m.admit(&p) || !bytes.Equal(p.data, d) {
			t.Fatal("unfiltered link changed the packet")
		}
	}
	if !bytes.Equal(m.filter(1, alone.encode(), only), alone.encode()) {
		t.Fatal("printer address dropped")
	}
	if m.filter(2, alone.encode(), only) != nil {
		t.Fatal("host leaked between groups")
	}
	if m.filter(1, tv, only) != nil {
		t.Fatal("airplay passed a printer list")
	}
	if got := m.filter(1, printer, only); !bytes.Equal(got, printer) {
		t.Fatal("printer announcement changed")
	}

	// a mixed packet keeps only the printer, and stays stable when filtered again
	mixed, other := dnssd("ipp", "laser"), dnssd("airplay", "tv")
	for i := range mixed.sections {
		mixed.sections[i] = append(mixed.sections[i], other.sections[i]...)
	}
	mixed.questions = []mdnsRR{{name: []string{"_airplay", "_tcp", "local"}, typ: dnsTypePTR, class: 1}}
	got := m.filter(1, mixed.encode(), only)
	msg, err := parseMDNS(got)
	if err != nil {
		t.Fatal(err)
	}
	if len(msg.questions) != 1 || len(msg.sections[0]) != 4 || len(msg.sections[2]) != 1 || msg.sections[0][1].target[0] != "Dr. ipp" || msg.sections[2][0].name[0] != "laser" {
		t.Fatalf("%+v", msg)
	}
	if !bytes.Equal(msg.encode(), got) || !bytes.Equal(m.filter(1, got, only), got) || len(got) >= len(mixed.encode()) {
		t.Fatal("unstable encoding")
	}
	hinfo := append([]byte{0, 0, 0x84, 0, 0, 0, 0, 1, 0, 0, 0, 0, 1, 'h', 0}, 0, 13, 0, 1, 0, 0, 0, 120, 0, 2, 0, 0)
	if m.filter(1, hinfo, only) != nil {
		t.Fatal("unparsed record type passed a filter")
	}
	// an empty list allows nothing, and junk does not pass a filter
	if m.filter(1, printer, m.allow([]string{"NONE"})) != nil || m.filter(1, []byte{1, 2, 3}, only) != nil {
		t.Fatal("not closed")
	}
}

func TestMDNSFilterPoints(t *testing.T) {
	text := "router-id 1.1.1.1\nmdns service-list PRINTERS\n match printer\n match _http._tcp\nmdns service-list NONE\n" +
		"interface eth1\n mdns group 1\n mdns service-list PRINTERS out\ninterface eth2\n mdns group 1\n mdns service-list NONE in\n" +
		"router bgp 65000\n neighbor 192.0.2.1 remote-as 65001\n address-family mdns\n  neighbor 192.0.2.1 activate\n" +
		"  neighbor 192.0.2.1 service-list PRINTERS in\n  neighbor 192.0.2.1 service-list NONE out\n exit-address-family\n"
	c, err := parseIOS(text)
	if err != nil {
		t.Fatal(err)
	}
	got, err := parseIOS(renderIOS(c))
	if err != nil || renderIOS(got) != renderIOS(c) || !reflect.DeepEqual(got.MDNSLists, c.MDNSLists) || !reflect.DeepEqual(got.Interfaces, c.Interfaces) {
		t.Fatal(err, renderIOS(c))
	}
	if _, err := parseIOS("router-id 1.1.1.1\ninterface eth1\n mdns service-list MISSING in\n"); err == nil {
		t.Fatal("accepted an undefined list")
	}
	if _, err := parseIOS("router-id 1.1.1.1\nmdns service-list X\n match nonsense\n"); err == nil {
		t.Fatal("accepted a bad match")
	}

	m := newMDNS(c)
	b := &BGP{}
	peer := &Peer{addr: ip("192.0.2.1"), bgp: b, cfg: c.BGP.Neighbors[0]}
	b.peers = map[netip.Addr]*Peer{peer.addr: peer}
	m.attach(b)
	printer, tv := dnssd("ipp", "laser").encode(), dnssd("airplay", "tv").encode()

	// in: interface and neighbor
	for _, x := range []struct {
		p    mdnsPacket
		want bool
	}{
		{mdnsPacket{group: 1, link: "eth1", data: tv}, true},
		{mdnsPacket{group: 1, link: "eth2", data: tv}, false},
		{mdnsPacket{group: 1, from: peer, data: tv}, false},
		{mdnsPacket{group: 1, from: peer, data: printer}, true},
	} {
		if m.admit(&x.p) != x.want {
			t.Fatal(x.p.link, x.p.from != nil, x.want)
		}
	}
	// out: interface and neighbor
	var links []string
	m.forward(mdnsPacket{group: 1, data: tv, hops: mdnsHops}, func(n string, _ bool, _ []byte) { links = append(links, n) },
		func(*Peer, []byte) { t.Fatal("sent to a neighbor that allows nothing") })
	if !reflect.DeepEqual(links, []string{"eth2"}) {
		t.Fatal(links)
	}
}

func TestCLIMDNSServiceList(t *testing.T) {
	f, c, out := newFakeRouter(t)
	apply := func(lines ...string) *Config {
		t.Helper()
		f.posted = nil
		got := configure(t, c, out, lines...)
		if len(f.posted) == 0 {
			t.Fatal(got)
		}
		f.config = f.posted[len(f.posted)-1]
		cfg, err := parseIOS(f.config)
		if err != nil {
			t.Fatalf("%v: %s", err, f.config)
		}
		return cfg
	}
	cfg := apply("mdns service-list PRINTERS", "match printer", "match airplay", "exit", "mdns service-list TV", "match airplay", "exit",
		"interface eth0.10", "mdns group 1", "mdns service-list PRINTERS out", "mdns service-list TV out", "end")
	ic := cfg.ensureInterface("eth0.10")
	if len(cfg.MDNSLists) != 2 || !reflect.DeepEqual(ic.MDNSOut, []string{"PRINTERS", "TV"}) {
		t.Fatal(f.config)
	}
	cfg = apply("mdns service-list PRINTERS", "no match airplay", "exit", "interface eth0.10", "no mdns service-list TV out", "exit", "no mdns service-list TV", "end")
	ic = cfg.ensureInterface("eth0.10")
	if len(cfg.MDNSLists) != 1 || !reflect.DeepEqual(cfg.MDNSLists[0].Match, []string{"printer"}) || !reflect.DeepEqual(ic.MDNSOut, []string{"PRINTERS"}) || ic.MDNSGroup != 1 {
		t.Fatal(f.config)
	}
}
