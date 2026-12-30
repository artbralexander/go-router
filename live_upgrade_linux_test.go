package main

import (
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// Without a readable handover the inherited sockets are closed: the neighbor must not see a
// session that nobody serves.
func TestLiveHandoverUnreadable(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	c, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	peer, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()
	fd, err := liveFDOf(c.(*net.TCPConn))
	c.Close()
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range liveEnviron(filepath.Join(t.TempDir(), "none"), map[int]bool{fd: true, -1: true}) {
		if k, v, _ := strings.Cut(e, "="); k == liveEnv || k == liveFDEnv {
			t.Setenv(k, v)
		}
	}
	if takeLiveHandover() != nil {
		t.Fatal("a handover from nowhere")
	}
	_ = peer.SetReadDeadline(time.Now().Add(10 * time.Second))
	if _, err := peer.Read(make([]byte, 1)); err != io.EOF {
		t.Errorf("the neighbor's session is still open: %v", err)
	}
	if os.Getenv(liveFDEnv) != "" {
		t.Error("the programs the router starts see the descriptors")
	}
}

// A gateway's descriptor must not reach the programs that the router starts.
func TestLiveGatewayDescriptor(t *testing.T) {
	defer setLiveKept(nil, nil)
	fd, err := syscall.Open("/dev/null", syscall.O_RDONLY, 0) // inherited: without close-on-exec
	if err != nil {
		t.Fatal(err)
	}
	setLiveKept([]liveGateway{{Key: "vrrp x", FD: fd}}, nil)
	if f, _, e := syscall.Syscall(syscall.SYS_FCNTL, uintptr(fd), syscall.F_GETFD, 0); e != 0 || f&syscall.FD_CLOEXEC == 0 {
		t.Errorf("flags %#x, %v", f, e)
	}
}
