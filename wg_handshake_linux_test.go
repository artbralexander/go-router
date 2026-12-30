package main

import (
	"crypto/rand"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"syscall"
	"testing"
	"time"
)

// A loopback underlay is enough for real kernel handshakes. No host routes,
// external peers or assigned tunnel addresses are required.
func TestWGKernelHandshake(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs network administration privileges")
	}
	k, err := newWGKernel()
	if err != nil {
		t.Skipf("no WireGuard: %v", err)
	}
	defer k.Close()
	var ends [2]*wgDeviceState
	for i := range ends {
		name := fmt.Sprintf("wgh%d-%d", i, os.Getpid())
		if _, err := net.InterfaceByName(name); err == nil {
			t.Fatalf("test interface %s already exists", name)
		}
		if err := k.CreateDevice(name); err != nil {
			if errors.Is(err, syscall.EPERM) || errors.Is(err, syscall.EOPNOTSUPP) {
				t.Skipf("cannot create links: %v", err)
			}
			t.Fatal(err)
		}
		defer k.DeleteDevice(name)
		var priv secretKey
		if _, err := rand.Read(priv[:]); err != nil {
			t.Fatal(err)
		}
		if err := k.Configure(&wgDeviceChange{Name: name, PrivateKey: &priv}); err != nil {
			t.Fatal(err)
		}
		if err := k.SetLink(name, 0, 1420); err != nil {
			t.Fatal(err)
		}
		ends[i], err = k.Device(name)
		if err != nil || ends[i].ListenPort == 0 {
			t.Fatalf("listener %d: %v", i, err)
		}
	}
	// Install the responder first. Only the initiator sends keepalives.
	for i, local := range ends {
		remote := ends[1-i]
		peer := wgPeerChange{PublicKey: remote.PublicKey, Endpoint: netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), uint16(remote.ListenPort))}
		if i == 1 {
			seconds := 1
			peer.Keepalive = &seconds
		}
		if err := k.Configure(&wgDeviceChange{Name: local.Name, Peers: []wgPeerChange{peer}}); err != nil {
			t.Fatal(err)
		}
	}
	for _, local := range ends {
		deadline := time.Now().Add(10 * time.Second)
		for {
			d, err := k.Device(local.Name)
			if err != nil || len(d.Peers) != 1 {
				t.Fatalf("expected one peer on %s: %v", local.Name, err)
			}
			p := d.Peers[0]
			if !p.LastHandshake.IsZero() && p.RxBytes > 0 && p.TxBytes > 0 {
				t.Logf("%s handshake complete, rx %d tx %d", local.Name, p.RxBytes, p.TxBytes)
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("%s handshake timed out, rx %d tx %d", local.Name, p.RxBytes, p.TxBytes)
			}
			time.Sleep(50 * time.Millisecond)
		}
	}
	// wgPoke makes the kernel send at once, not after the interval (wgWorker.poke)
	idle := 3600
	quiet := &wgDeviceChange{Name: ends[1].Name, Peers: []wgPeerChange{{PublicKey: ends[0].PublicKey, UpdateOnly: true, Keepalive: &idle}}}
	if err := k.Configure(quiet); err != nil {
		t.Fatal(err)
	}
	time.Sleep(1200 * time.Millisecond) // the last keepalive of the old interval
	received := func() uint64 {
		d, err := k.Device(ends[0].Name)
		if err != nil || len(d.Peers) != 1 {
			t.Fatalf("responder: %v", err)
		}
		return d.Peers[0].RxBytes
	}
	before := received()
	for i := range 3 {
		if err := k.Configure(wgPoke(ends[1].Name, idle, [][32]byte{ends[0].PublicKey})); err != nil {
			t.Fatal(err)
		}
		for deadline := time.Now().Add(5 * time.Second); received() == before; time.Sleep(20 * time.Millisecond) {
			if time.Now().After(deadline) {
				t.Fatalf("poke %d sent nothing", i)
			}
		}
		before = received()
	}
}
