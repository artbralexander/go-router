package main

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"strconv"
	"syscall"
	"testing"
	"time"
)

func listenerAO(ln net.Listener, peer netip.Addr, k *TCPAOConfig, remove bool) error {
	return listenerKeySetter(ln)(hostPrefix(peer), lnKey{AO: *k}, remove)
}

func TestTCPAOLive(t *testing.T) {
	if os.Getenv("AO_KERNEL") == "" {
		t.Skip("set AO_KERNEL=1 to require TCP-AO kernel support")
	}
	port := freePort(t, "127.0.0.2")
	mk := func(local, peer string, asn, remote uint32, passive bool) *BGP {
		n := NeighborConfig{Address: peer, LocalAddress: local, RemoteAS: remote, Passive: passive, Port: port, Families: []string{"ipv4"}}
		c := &BGPConfig{ASN: asn, HoldTime: 9, ConnectRetry: 1, Neighbors: []NeighborConfig{n}, Listen: local + ":" + strconv.Itoa(port)}
		nAO := &TCPAOConfig{"hmac-sha-1-96", 3, 7, "example-test-secret"}
		if passive {
			nAO.SendID, nAO.ReceiveID = 7, 3
		} else {
			c.Networks = []string{"192.0.2.0/24"}
		}
		c.Neighbors[0].TCPAO = nAO
		b, err := newBGP(c, ip(local), loopRIB())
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

	waitFor(t, 20*time.Second, "authenticated BGP", func() bool { return len(b.RIBStatus()) == 1 })
}
func TestTCPAOSockets(t *testing.T) {
	required := os.Getenv("AO_KERNEL") != ""
	for _, host := range []string{"127.0.0.1", "::1"} {
		for _, alg := range []string{"hmac-sha-1-96", "aes-128-cmac-96"} {
			t.Run(host+alg, func(t *testing.T) {
				l := net.ListenConfig{}
				l.SetMultipathTCP(false)
				c, err := l.Listen(context.Background(), "tcp", net.JoinHostPort(host, "0"))
				if err != nil {
					if !required {
						t.Skip(err)
					}
					t.Fatal(err)
				}
				defer c.Close()
				sk := &TCPAOConfig{alg, 5, 7, "example-test-key"}
				ck := &TCPAOConfig{alg, 7, 5, sk.Key}
				a := ip(host)
				if e := listenerAO(c, a, sk, false); e != nil {
					if required {
						t.Fatal(e)
					}
					if errors.Is(e, syscall.ENOPROTOOPT) || errors.Is(e, syscall.EPERM) || errors.Is(e, syscall.EINVAL) || errors.Is(e, syscall.ENOENT) {
						t.Skip(e)
					}
					t.Fatal(e)
				}
				dial := func(k *TCPAOConfig) (net.Conn, error) {
					d := net.Dialer{Timeout: time.Second, Control: bgpDialControl("", a, "", 0, 0, k)}
					d.SetMultipathTCP(false)
					return d.Dial("tcp", c.Addr().String())
				}
				if bad, e := dial(nil); e == nil {
					bad.Close()
					t.Fatal("unsigned connection accepted")
				}
				wrong := *ck
				wrong.Key = "incorrect"
				if bad, e := dial(&wrong); e == nil {
					bad.Close()
					t.Fatal("wrong key accepted")
				}
				client, e := dial(ck)
				if e != nil {
					t.Fatal(e)
				}
				defer client.Close()
				c.(*net.TCPListener).SetDeadline(time.Now().Add(3 * time.Second))
				server, e := c.Accept()
				if e != nil {
					t.Fatal(e)
				}
				defer server.Close()
				if e := checkAOConn(client, ck); e != nil {
					t.Fatal(e)
				}
				if e := checkAOConn(server, sk); e != nil {
					t.Fatal(e)
				}
				if e := listenerAO(c, a, sk, true); e != nil {
					t.Fatal(e)
				}
			})
		}
	}
}
