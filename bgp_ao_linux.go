package main

import (
	"fmt"
	"net"
	"net/netip"
	"syscall"
	"unsafe"
)

func setTCPAO(fd int, peer netip.Addr, k *TCPAOConfig, v6, remove bool) error {
	data, e := tcpAOKey(peer, k, v6, remove)
	if e != nil {
		return e
	}
	defer clear(data)
	opt := 38
	if remove {
		opt = 39
	}
	if err := setsockoptBytes(fd, syscall.IPPROTO_TCP, opt, data); err != nil {
		return fmt.Errorf("TCP-AO key: %w", err)
	}
	return nil
}

func listenerAO(ln net.Listener, peer netip.Addr, k *TCPAOConfig, remove bool) error {
	l, ok := ln.(*net.TCPListener)
	if !ok {
		return fmt.Errorf("TCP-AO requires a TCP listener")
	}
	rc, e := l.SyscallConn()
	if e != nil {
		return e
	}
	v6 := l.Addr().(*net.TCPAddr).IP.To4() == nil
	var err error
	if e := rc.Control(func(fd uintptr) { err = setTCPAO(int(fd), peer, k, v6, remove) }); e != nil {
		return e
	}
	return err
}

// Check the established child, including connections queued before an AO
// key was installed. An unsigned connection must never reach the BGP FSM.
func checkAOConn(c net.Conn, k *TCPAOConfig) error {
	t, ok := c.(*net.TCPConn)
	if !ok {
		return fmt.Errorf("TCP-AO requires a TCP socket")
	}
	rc, e := t.SyscallConn()
	if e != nil {
		return e
	}
	var err error
	e = rc.Control(func(fd uintptr) {
		var info [48]byte
		n := uint32(len(info))
		_, _, eno := syscall.Syscall6(syscall.SYS_GETSOCKOPT, fd, syscall.IPPROTO_TCP, 40, uintptr(unsafe.Pointer(&info[0])), uintptr(unsafe.Pointer(&n)), 0)
		if eno != 0 {
			err = eno
			return
		}
		if n < 8 || info[6] != k.SendID || info[7] != k.ReceiveID {
			err = fmt.Errorf("TCP-AO key selection mismatch")
		}
	})
	if e != nil {
		return e
	}
	return err
}
