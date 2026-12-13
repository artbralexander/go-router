package main

import (
	"bytes"
	"context"
	"net/netip"
	"os"
	"os/exec"
	"reflect"
	"strconv"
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
	local := func(n string, d []byte) { links = append(links, n) }
	var body []byte
	m.forward(mdnsPacket{rd, "a", make([]byte, 12)}, local, func(a netip.Addr, msg []byte) { body = msg[bgpHeaderLen:] })
	if !reflect.DeepEqual(links, []string{"b"}) || len(body) != 20 {
		t.Fatal(links, body)
	}
	peer := ip("192.0.2.1")
	m.receive(ip("192.0.2.2"), body)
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
			NextHopIPv6: "2001:db8::b"}}}, ip("2.2.2.2"), ribB)
	if err != nil {
		t.Fatal(err)
	}

	a.mdns = newMDNS([]MDNSGroup{{"1:1", []string{"a"}, []string{"127.0.0.2"}}})
	b.mdns = newMDNS([]MDNSGroup{{"1:1", []string{"b"}, []string{"127.0.0.1"}}})
	a.log, b.log = discardLogger(), discardLogger()
	ctxA, cancelA := context.WithCancel(context.Background())
	ctxB, cancelB := context.WithCancel(context.Background())
	defer cancelA()
	defer cancelB()
	go a.Run(ctxA)
	go b.Run(ctxB)

	waitFor(t, 10*time.Second, "routes from B", func() bool {
		return selected(ribA, "10.20.0.0/16") != nil && selected(ribA, "2001:db8:20::/48") != nil
	})

	rd, _ := parseRD("1:1")
	query := []byte{0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 5, 'l', 'o', 'c', 'a', 'l', 0, 0, 12, 0, 1}
	a.mdns.forward(mdnsPacket{rd, "a", query}, nil, a.sendMDNS)
	select {
	case got := <-b.mdns.in:
		if got.rd != rd || !bytes.Equal(got.data, query) {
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
		}
	}
	src, err := openMDNS("host1")
	if err != nil {
		t.Fatal(err)
	}
	defer src.Close()
	dst, err := openMDNS("host2")
	if err != nil {
		t.Fatal(err)
	}
	defer dst.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	m := newMDNS([]MDNSGroup{{"1:1", []string{"lan1", "lan2"}, nil}})
	done := make(chan error, 1)
	go func() { done <- m.run(ctx, nil) }()
	defer func() {
		cancel()
		if err := <-done; err != nil {
			t.Error(err)
		}
	}()
	query := []byte{0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 5, 'l', 'o', 'c', 'a', 'l', 0, 0, 12, 0, 1}
	buf := make([]byte, 512)
	for i := 0; i < 10; i++ {
		if _, err := src.WriteToUDP(query, mdnsAddr); err != nil {
			t.Fatal(err)
		}
		dst.SetReadDeadline(time.Now().Add(250 * time.Millisecond))
		n, a, err := dst.ReadFromUDP(buf)
		if err == nil && a.String() == "10.0.2.1:5353" && bytes.Equal(query, buf[:n]) {
			return
		}
	}
	t.Fatal("no reflected query")
}

func TestCLIMDNS(t *testing.T) {
	f, c, out := newFakeRouter(t)
	got := configure(t, c, out, "ip mdns 65000:1 interface eth1", "ip mdns 65000:1 interface eth2", "ip mdns 65000:1 interface eth3", "no ip mdns 65000:1 interface eth2", "end")
	if len(f.posted) == 0 {
		t.Fatal(got)
	}
	cfg, err := parseIOS(f.posted[len(f.posted)-1])
	if err != nil || len(cfg.MDNS) != 1 || !reflect.DeepEqual(cfg.MDNS[0].Interfaces, []string{"eth1", "eth3"}) {
		t.Fatalf("%v: %s", err, f.posted)
	}
}
