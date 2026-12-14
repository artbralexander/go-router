//go:build linux

package main

import (
	"errors"
	"net"
	"net/netip"
	"syscall"
	"testing"
	"time"
)

// A configuration change closes a socket while its receive loop is blocked on it. The
// loop has to end there: one that stays blocked wakes on the next packet and goes on
// reading whatever socket has since been given the same descriptor number, taking
// hellos away from the circuit or interface that replaced it.
func TestCloseWakesRawSocketReceivers(t *testing.T) {
	lo, err := net.InterfaceByName("lo")
	if err != nil {
		t.Skip(err)
	}
	info := &ifaceInfo{Name: "lo", Index: lo.Index, Addr: netip.MustParseAddr("127.0.0.1"),
		MAC: make(net.HardwareAddr, 6)}

	type conn struct {
		recv  func() error
		close func() error
	}
	open := map[string]func() (conn, error){
		"ospf": func() (conn, error) {
			c, err := openOSPFSocket(info)
			if err != nil {
				return conn{}, err
			}
			return conn{func() error { _, _, _, err := c.Recv(make([]byte, 2048)); return err }, c.Close}, nil
		},
		"ospf6": func() (conn, error) {
			c, err := openOSPF6Socket(info)
			if err != nil {
				return conn{}, err
			}
			return conn{func() error { _, _, _, err := c.Recv(make([]byte, 2048)); return err }, c.Close}, nil
		},
		"pim": func() (conn, error) {
			c, err := openPIMSocket(info)
			if err != nil {
				return conn{}, err
			}
			return conn{func() error { _, _, _, err := c.Recv(make([]byte, 2048)); return err }, c.Close}, nil
		},
		"isis": func() (conn, error) {
			c, err := openISISSocket(info)
			if err != nil {
				return conn{}, err
			}
			return conn{func() error { _, _, err := c.Recv(make([]byte, 2048)); return err }, c.Close}, nil
		},
		"lldp": func() (conn, error) {
			c, err := openLLDPConn(lldpIface{Name: "lo"})
			if err != nil {
				return conn{}, err
			}
			return conn{func() error { _, err := c.Recv(make([]byte, 2048)); return err }, c.Close}, nil
		},
		"rstp": func() (conn, error) {
			c, err := (&linuxRSTPHost{}).Open(rstpPortInfo{Name: "lo"})
			if err != nil {
				return conn{}, err
			}
			return conn{func() error { _, err := c.Recv(); return err }, c.Close}, nil
		},
	}
	for name, f := range open {
		t.Run(name, func(t *testing.T) {
			c, err := f()
			if errors.Is(err, syscall.EPERM) || errors.Is(err, syscall.EAFNOSUPPORT) {
				t.Skip(err)
			}
			if err != nil {
				t.Fatal(err)
			}
			done := make(chan error, 1)
			go func() { done <- c.recv() }()
			time.Sleep(50 * time.Millisecond) // let it block
			c.close()
			select {
			case err := <-done:
				if err == nil {
					t.Error("receive returned a packet instead of ending")
				}
			case <-time.After(2 * time.Second):
				t.Error("receive is still blocked after Close")
			}
		})
	}
}
