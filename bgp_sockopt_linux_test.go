//go:build linux

package main

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"syscall"
	"testing"
	"time"
)

// A listener with an MD5 key for 127.0.0.2 accepts only a client that signs its
// segments with the same key.
func TestTCPMD5Live(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Skip(err)
	}
	defer ln.Close()
	peer := netip.MustParseAddr("127.0.0.2")
	if err := listenerMD5(ln, peer, "s3cret"); err != nil {
		if errors.Is(err, syscall.ENOPROTOOPT) || errors.Is(err, syscall.EPERM) {
			t.Skip("kernel without TCP MD5:", err)
		}
		t.Fatal(err)
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	dial := func(key string) error {
		d := net.Dialer{Timeout: 1500 * time.Millisecond, LocalAddr: &net.TCPAddr{IP: net.ParseIP("127.0.0.2")},
			Control: bgpDialControl("", netip.MustParseAddr("127.0.0.1"), key, 0, 0)}
		// the key on the dialing side is for the *listener's* address
		c, err := d.DialContext(context.Background(), "tcp4", ln.Addr().String())
		if err == nil {
			c.Close()
		}
		return err
	}
	if err := dial("s3cret"); err != nil {
		t.Errorf("matching key: %v", err)
	}
	if err := dial("wrong"); err == nil {
		t.Error("wrong key accepted")
	}
	if err := dial(""); err == nil {
		t.Error("unsigned connection accepted")
	}
}

func TestTTLOptionsLive(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Skip(err)
	}
	defer ln.Close()
	go func() {
		c, err := ln.Accept()
		if err == nil {
			defer c.Close()
			buf := make([]byte, 1)
			c.Read(buf)
		}
	}()
	d := net.Dialer{Control: bgpDialControl("", netip.MustParseAddr("127.0.0.1"), "", 255, 60)}
	c, err := d.Dial("tcp4", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	rc, _ := c.(*net.TCPConn).SyscallConn()
	var ttl, min int
	rc.Control(func(fd uintptr) {
		ttl, _ = syscall.GetsockoptInt(int(fd), syscall.IPPROTO_IP, syscall.IP_TTL)
		min, _ = syscall.GetsockoptInt(int(fd), syscall.IPPROTO_IP, ipMinTTL)
	})
	if ttl != 255 || min != 60 {
		t.Errorf("ttl %d minttl %d", ttl, min)
	}
}
