package main

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"reflect"
	"strconv"
	"testing"
	"time"
)

func bmpRead(t *testing.T, c net.Conn) (byte, []byte) {
	t.Helper()
	c.SetReadDeadline(time.Now().Add(12 * time.Second))
	var h [6]byte
	if _, e := io.ReadFull(c, h[:]); e != nil {
		t.Fatal(e)
	}
	size := binary.BigEndian.Uint32(h[1:])
	if h[0] != 3 || size < 6 || size > 65535 {
		t.Fatal(h)
	}
	b := make([]byte, size-6)
	if _, e := io.ReadFull(c, b); e != nil {
		t.Fatal(e)
	}
	return h[5], b
}

func TestBMPLive(t *testing.T) {
	t.Parallel()
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	listener.(*net.TCPListener).SetDeadline(time.Now().Add(15 * time.Second))

	port := freePort(t, "127.0.0.2")
	mk := func(local, peer string, asn, remote uint32, passive bool) *BGP {
		n := NeighborConfig{Address: peer, LocalAddress: local, RemoteAS: remote, Passive: passive, Port: port, Families: []string{"ipv4"}}
		c := &BGPConfig{ASN: asn, HoldTime: 9, ConnectRetry: 1, Neighbors: []NeighborConfig{n}, Listen: local + ":" + strconv.Itoa(port)}
		if passive {
			c.BMPCollector = listener.Addr().String()
		} else {
			c.Networks = []string{"192.0.2.0/24"}
		}
		b, err := newBGP(c, ip(local), newMainRIB(nil))
		if err != nil {
			t.Fatal(err)
		}
		b.log = discardLogger()
		return b
	}
	a, b := mk("127.0.0.1", "127.0.0.2", 65001, 65002, false), mk("127.0.0.2", "127.0.0.1", 65002, 65001, true)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go b.Run(ctx)
	go a.Run(ctx)

	c, e := listener.Accept()
	if e != nil {
		t.Fatal(e)
	}
	defer c.Close()
	check := func(c net.Conn) {
		if k, _ := bmpRead(t, c); k != 4 {
			t.Fatal("init", k)
		}
		k, v := bmpRead(t, c)
		if k != 3 || len(v) < 104 || binary.BigEndian.Uint32(v[26:]) != 65001 || v[62+18] != bgpOpen {
			t.Fatal("peer up", k, v)
		}
		for j := 0; j < 5; j++ {
			k, v = bmpRead(t, c)
			if k != 0 || len(v) < 42+19 || v[42+18] != bgpUpdate {
				t.Fatal("monitoring", k, v)
			}
			u, e := decodeUpdate(v[42+19:], true)
			if e != nil {
				t.Fatal(e)
			}
			if len(u.NLRI) == 1 && u.NLRI[0] == pfx("192.0.2.0/24") {
				return
			}
		}
		t.Fatal("no route")
	}
	check(c)
	c.Close()
	c2, e := listener.Accept()
	if e != nil {
		t.Fatal(e)
	}
	defer c2.Close()
	check(c2)
	a.mu.Lock()
	a.removePath(prefixNLRI(pfx("192.0.2.0/24")), nil)
	a.mu.Unlock()
	for j := 0; j < 4; j++ {
		k, v := bmpRead(t, c2)
		if k != 0 {
			t.Fatal(k)
		}
		u, e := decodeUpdate(v[42+19:], true)
		if e != nil {
			t.Fatal(e)
		}
		if len(u.Withdrawn) > 0 {
			a.mu.Lock()
			for s := range a.sessions {
				s.conn.Close()
			}
			a.mu.Unlock()
			if k, _ := bmpRead(t, c2); k != 2 {
				t.Fatal("down", k)
			}
			return
		}
	}
	t.Fatal("withdrawal absent")
}
func TestBMPIOS(t *testing.T) {
	c, e := parseIOS("router-id 1.1.1.1\nrouter bgp 65000\n bgp bmp collector [::1]:11019\nend\n")
	if e != nil {
		t.Fatal(e)
	}
	s := renderIOS(c)
	d, e := parseIOS(s)
	if e != nil || !reflect.DeepEqual(c, d) || c.BGP.BMPCollector != "[::1]:11019" {
		t.Fatal(s, e)
	}
	b := &BGP{bmp: &bmpStream{events: make(chan []byte, 1), lost: make(chan struct{})}}
	b.bmpSend(nil)
	b.bmpSend(nil)
	if b.bmp != nil {
		t.Fatal("stalled consumer still registered")
	}
}
