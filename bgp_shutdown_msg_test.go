package main

import (
	"context"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestBGPShutdownMessageCodec(t *testing.T) {
	n := shutdownNotification("maintenance until 14:00, ticket 42")
	b := encodeNotification(n)
	got := decodeNotification(b[19:])
	if shutdownText(got) != "maintenance until 14:00, ticket 42" || got.Subcode != ceaseAdminShutdown {
		t.Fatal(got)
	}
	if e := got.Error(); e != `Cease (subcode 2): "maintenance until 14:00, ticket 42"` {
		t.Fatal(e)
	}
	for _, bad := range []*notifyError{notif(6, 2), notif(6, 2, 5, 'a'), notif(6, 3, 1, 'a'), notif(6, 4, 2, 0xff, 0xfe), notif(6, 2, 0)} {
		if shutdownText(bad) != "" {
			t.Error("accepted", bad.Data)
		}
	}
	last := (&receivedNotification{got}).Error()
	if keepShutdownText(last, "connection refused") != last || keepShutdownText("EOF", "connection refused") != "connection refused" {
		t.Error("keepShutdownText")
	}
	if shutdownText(notif(6, 4, 2, 'h', 'i')) != "hi" {
		t.Error("admin reset")
	}
}

func TestBGPShutdownMessageIOS(t *testing.T) {
	c, e := parseIOS(`router-id 1.1.1.1
router bgp 65001
 neighbor 192.0.2.2 remote-as 65002
 neighbor 192.0.2.2 shutdown message planned work, back at 14:00
 neighbor 192.0.2.3 remote-as 65003
 neighbor 192.0.2.3 shutdown
end
`)
	if e != nil {
		t.Fatal(e)
	}
	n := c.BGP.Neighbors[0]
	if !n.Shutdown || n.ShutdownMessage != "planned work, back at 14:00" || c.BGP.Neighbors[1].ShutdownMessage != "" {
		t.Fatalf("%+v", n)
	}
	text := renderIOS(c)
	if !strings.Contains(text, " neighbor 192.0.2.2 shutdown message planned work, back at 14:00\n") {
		t.Fatal(text)
	}
	if d, e := parseIOS(text); e != nil || !reflect.DeepEqual(c, d) {
		t.Fatal(text, e)
	}
	if _, e := parseIOS("router-id 1.1.1.1\nrouter bgp 65001\n neighbor 192.0.2.2 remote-as 65002\n neighbor 192.0.2.2 shutdown message " + strings.Repeat("x", 256) + "\nend\n"); e == nil {
		t.Error("256-byte message accepted")
	}
	if _, e := parseConfig([]byte(`{"router_id":"1.1.1.1","bgp":{"asn":65001,"neighbors":[{"address":"192.0.2.2","remote_as":65002,"shutdown_message":"x"}]}}`)); e == nil {
		t.Error("message without shutdown accepted")
	}
}

func TestBGPShutdownMessageLive(t *testing.T) {
	t.Parallel()
	pa, pb := freePort(t, "127.0.0.1"), freePort(t, "127.0.0.2")
	cfgA := &BGPConfig{ASN: 65001, Listen: "127.0.0.1:" + strconv.Itoa(pa), HoldTime: 9, ConnectRetry: 1,
		Neighbors: []NeighborConfig{{Address: "127.0.0.2", RemoteAS: 65002, Port: pb, LocalAddress: "127.0.0.1"}}}
	a, err := newBGP(cfgA, ip("1.1.1.1"), loopRIB())
	if err != nil {
		t.Fatal(err)
	}
	b, err := newBGP(&BGPConfig{ASN: 65002, Listen: "127.0.0.2:" + strconv.Itoa(pb), HoldTime: 9, ConnectRetry: 1,
		Neighbors: []NeighborConfig{{Address: "127.0.0.1", RemoteAS: 65001, Passive: true}}}, ip("2.2.2.2"), loopRIB())
	if err != nil {
		t.Fatal(err)
	}
	a.log, b.log = discardLogger(), discardLogger()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go a.Run(ctx)
	go b.Run(ctx)
	up := func(x *BGP) bool { st := x.NeighborStatus(); return len(st) == 1 && st[0].State == "Established" }
	waitFor(t, 10*time.Second, "session", func() bool { return up(a) && up(b) })

	next := *cfgA
	next.Neighbors = []NeighborConfig{cfgA.Neighbors[0]}
	next.Neighbors[0].Shutdown, next.Neighbors[0].ShutdownMessage = true, "fibre cut, ticket 42"
	if err := a.reconfigure(&next, a.pol, false); err != nil {
		t.Fatal(err)
	}
	waitFor(t, 10*time.Second, "communication received", func() bool {
		st := b.NeighborStatus()
		return len(st) == 1 && strings.Contains(st[0].LastError, `Cease (subcode 2): "fibre cut, ticket 42"`)
	})
	if up(a) {
		t.Fatal("shut neighbor still up")
	}
}
