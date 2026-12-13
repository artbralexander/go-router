package main

import (
	"bytes"
	"context"
	"net/netip"
	"os"
	"os/exec"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestMDNSConfig(t *testing.T) {
	c, err := parseConfig([]byte(`{"router_id":"1.1.1.1","bgp":{"asn":65000,"neighbors":[{"address":"192.0.2.1","remote_as":65001}]},"mdns":[{"rd":"65000:1","interfaces":["eth1","eth2"],"peers":["192.0.2.1"]}]}`))
	if err != nil {
		t.Fatal(err)
	}
	got, err := parseIOS(renderIOS(c))
	if err != nil || !reflect.DeepEqual(got.MDNS, c.MDNS) {
		t.Fatalf("%v: %s", err, renderIOS(c))
	}
	for _, g := range []MDNSGroup{{"bad", []string{"a", "b"}, nil}, {"1:1", []string{"a", "a"}, nil}, {"1:2", []string{"a"}, []string{"192.0.2.2"}}} {
		c.MDNS = []MDNSGroup{g}
		if validateMDNS(c) == nil {
			t.Fatal(g)
		}
	}
}

func TestMDNSPolicy(t *testing.T) {
	m := newMDNS([]MDNSGroup{{"1:1", []string{"a", "b"}, []string{"192.0.2.1"}}, {"1:2", []string{"c", "d"}, nil}})
	rd, _ := parseRD("1:1")
	var links []string
	local := func(n string, _ bool, d []byte) { links = append(links, n) }
	peer := &Peer{addr: ip("192.0.2.1"), bgp: &BGP{}}
	peer.bgp.peers = map[netip.Addr]*Peer{peer.addr: peer}
	m.attach(peer.bgp)
	var body []byte
	m.forward(mdnsPacket{rd: rd, link: "a", data: make([]byte, 12), hops: mdnsHops}, local, func(a *Peer, msg []byte) { body = msg[bgpHeaderLen:] })
	if !reflect.DeepEqual(links, []string{"b"}) || len(body) != 21 {
		t.Fatal(links, body)
	}

	m.receive(&Peer{addr: ip("192.0.2.2"), bgp: peer.bgp}, body)
	m.receive(peer, body[:19])
	other, _ := parseRD("1:2")
	m.receive(peer, append(other[:], body[8:]...))
	if len(m.in) != 0 {
		t.Fatal("unexpected import")
	}
	m.receive(peer, body)
	if len(m.in) != 1 {
		t.Fatal("missing import")
	}
	links = nil
	m.forward(<-m.in, local, nil)
	if !reflect.DeepEqual(links, []string{"a", "b"}) {
		t.Fatal(links)
	}
}

func TestMDNSLive(t *testing.T) {
	pa, pb := freePort(t, "127.0.0.1"), freePort(t, "127.0.0.2")
	ribA, ribB := newMainRIB(nil), newMainRIB(nil)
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
		Neighbors: []NeighborConfig{{Address: "127.0.0.2", RemoteAS: 65002, Port: pb, LocalAddress: "127.0.0.3"}}}, ip("3.3.3.3"), newMainRIB(nil))
	if err != nil {
		t.Fatal(err)
	}
	c.log = discardLogger()
	newMDNS([]MDNSGroup{{"1:1", []string{"c"}, []string{"all"}}}).attach(c)
	a.mdns = newMDNS([]MDNSGroup{{"1:1", []string{"a"}, []string{"127.0.0.2"}}})
	newMDNS([]MDNSGroup{{"1:1", nil, []string{"all"}}}).attach(b)
	a.log, b.log = discardLogger(), discardLogger()
	ctxA, cancelA := context.WithCancel(context.Background())
	ctxB, cancelB := context.WithCancel(context.Background())
	defer cancelA()
	defer cancelB()
	a.mdns.attach(a)
	go a.Run(ctxA)
	go b.Run(ctxB)
	go c.Run(ctxB)
	go b.mdns.run(ctxB)
	waitFor(t, 10*time.Second, "second mDNS session", func() bool {
		p := b.peerAt(ip("127.0.0.3"))
		p.mu.Lock()
		defer p.mu.Unlock()
		return p.est != nil && p.est.mdns
	})

	waitFor(t, 10*time.Second, "routes from B", func() bool {
		return selected(ribA, "10.20.0.0/16") != nil && selected(ribA, "2001:db8:20::/48") != nil
	})

	rd, _ := parseRD("1:1")
	query := []byte{0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 5, 'l', 'o', 'c', 'a', 'l', 0, 0, 12, 0, 1}

	a.mdns.forward(mdnsPacket{rd: rd, link: "a", data: query, v6: true, hops: mdnsHops}, nil, (*Peer).sendMDNS)
	select {
	case got := <-c.mdns.in:
		if got.hops != mdnsHops-2 || !got.v6 || got.rd != rd || !bytes.Equal(got.data, query) {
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
			m := newMDNS([]MDNSGroup{{"1:1", []string{"lan1", "lan2"}, nil}})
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
	got := configure(t, c, out, "router bgp 65001", "address-family mdns", "rd 65000:1", "interface eth1", "interface eth2", "interface eth3", "no interface eth2", "neighbor all activate", "exit", "exit-address-family", "end")
	if len(f.posted) == 0 {
		t.Fatal(got)
	}
	cfg, err := parseIOS(f.posted[len(f.posted)-1])
	if err != nil || len(cfg.MDNS) != 1 || !cfg.MDNS[0].all() || !reflect.DeepEqual(cfg.MDNS[0].Interfaces, []string{"eth1", "eth3"}) {
		t.Fatalf("%v: %s", err, f.posted)
	}
}

func TestMDNSAll(t *testing.T) {
	cfg, err := parseIOS("router-id 1.1.1.1\nrouter bgp 65000\n address-family mdns\n  rd 1:1\n   neighbor all activate\n")
	if err != nil {
		t.Fatal(err)
	}
	got, err := parseIOS(renderIOS(cfg))
	if err != nil || !reflect.DeepEqual(got.MDNS, cfg.MDNS) {
		t.Fatal(err, renderIOS(cfg))
	}
	m := newMDNS(cfg.MDNS)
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
	rd, _ := parseRD("1:1")
	body := make([]byte, 21)
	m.receive(a, body)
	copy(body, rd[:])
	body[8] = mdnsHops
	m.receive(a, body)
	if len(m.in) != 0 {
		t.Fatal("accepted unknown RD or invalid hop count")
	}
	body[8] = 129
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
		if len(c.MDNS) != 1 || !c.MDNS[0].all() || len(c.MDNS[0].Interfaces) != want {
			t.Fatalf("R%d: %+v", i+1, c.MDNS)
		}
		got, err := parseIOS(renderIOS(c))
		if err != nil || !reflect.DeepEqual(c.MDNS, got.MDNS) {
			t.Fatal(err, renderIOS(c))
		}
	}
}

func TestCLIMDNSRemove(t *testing.T) {
	f, c, out := newFakeRouter(t)
	apply := func(want int, lines ...string) {
		t.Helper()
		f.posted = nil
		got := configure(t, c, out, append([]string{"router bgp 65001"}, lines...)...)
		if len(f.posted) == 0 {
			t.Fatal(got)
		}
		f.config = f.posted[len(f.posted)-1]
		cfg, err := parseIOS(f.config)
		if err != nil || len(cfg.MDNS) != want || cfg.BGP == nil || len(cfg.BGP.Neighbors) != 1 {
			t.Fatalf("%v: %s", err, f.config)
		}
	}
	apply(2, "address-family mdns", "rd 1:1", "interface eth1", "neighbor 9.9.9.9 activate", "exit", "rd 1:2", "neighbor all activate", "exit", "exit-address-family", "end")
	apply(1, "address-family mdns", "no rd 1:2", "end")
	apply(0, "no address-family mdns", "end")
}
