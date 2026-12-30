package main

import (
	"context"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"testing"
	"time"
)

// A configuration of the time when discovery had a BGP session outside of WireGuard loads as
// it is, says what to write instead, and never makes that session. (That it is rendered as
// before is checked by TestOlderConfigurationsStillLoad.)
func TestWGOldConfigurationWarns(t *testing.T) {
	for _, tc := range []struct {
		file string
		want []string
	}{
		{"v0.5.0-wg-mesh-anchor.cfg", []string{"listen range with peer-group DISC: \"tunnel-encapsulation wireguard\" without", "listen range with peer-group VPN: this session with \"transport overlay\" brings no sites"}},
		{"v0.5.0-wg-mesh-spoke.cfg", []string{"neighbor 192.0.2.1: \"tunnel-encapsulation wireguard\" without", "neighbor 10.255.0.1: this session with \"transport overlay\" brings no sites"}},
	} {
		c, err := loadConfig("testdata/config-compat/" + tc.file)
		if err != nil {
			t.Fatal(err)
		}
		got := c.wgMeshWarnings()
		if len(got) != len(tc.want) {
			t.Fatalf("%s: warnings %q", tc.file, got)
		}
		for i, w := range tc.want {
			if !strings.Contains(strings.Join(got, "\n"), w) {
				t.Errorf("%s: no %q in %q", tc.file, w, got[i])
			}
		}
		// the firewall opens nothing for it
		for _, rule := range controlPlaneRules(c) {
			if strings.Contains(rule, "tcp dport 179") && !strings.Contains(rule, `iifname { "wg-ctl"`) {
				t.Errorf("%s: %s", tc.file, rule)
			}
		}
	}
}

func TestWGOldDiscoveryNeighborIsSilent(t *testing.T) {
	t.Parallel()
	port, there := freePort(t, "127.0.0.1"), freePort(t, "127.0.0.3")
	l, err := net.Listen("tcp", net.JoinHostPort("127.0.0.3", strconv.Itoa(there)))
	if err != nil {
		t.Skip(err)
	}
	defer l.Close()
	dialed := make(chan struct{}, 8)
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			c.Close()
			dialed <- struct{}{}
		}
	}()
	b, err := newBGP(&BGPConfig{ASN: 65001, Listen: net.JoinHostPort("127.0.0.1", strconv.Itoa(port)), HoldTime: 9, ConnectRetry: 1,
		PeerGroups:   map[string]NeighborConfig{"DISC": {RemoteASType: "external", Families: []string{"ipv4"}, WGDiscovery: []string{"ipv4"}}},
		ListenRanges: []ListenRange{{Prefix: "127.0.0.4/32", PeerGroup: "DISC"}},
		Neighbors:    []NeighborConfig{{Address: "127.0.0.3", RemoteAS: 65002, Port: there, LocalAddress: "127.0.0.1", Families: []string{"ipv4"}, WGDiscovery: []string{"ipv4"}}}}, ip("1.1.1.1"), loopRIB())
	if err != nil {
		t.Fatal(err)
	}
	b.log = discardLogger()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go b.Run(ctx)
	to := net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
	for _, from := range []string{"127.0.0.3", "127.0.0.4"} {
		d := net.Dialer{LocalAddr: &net.TCPAddr{IP: net.ParseIP(from)}, Timeout: 5 * time.Second}
		var c net.Conn
		eventually(t, 5*time.Second, "the listener", func() bool { c, err = d.Dial("tcp", to); return err == nil })
		c.SetReadDeadline(time.Now().Add(10 * time.Second))
		if n, err := c.Read(make([]byte, 64)); n != 0 || err == nil {
			t.Errorf("%s: a clear session was answered with %d octets", from, n)
		} else if ne, ok := err.(net.Error); ok && ne.Timeout() {
			t.Errorf("%s: a clear session was kept open", from)
		}
		c.Close()
		if from == "127.0.0.4" && b.peerMap()[netip.MustParseAddr(from)] != nil {
			t.Error("a dynamic neighbor was made")
		}
	}
	time.Sleep(2500 * time.Millisecond) // more than two retries
	select {
	case <-dialed:
		t.Error("the router called an ignored neighbor in clear")
	default:
	}
}
