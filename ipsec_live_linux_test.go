//go:build linux

package main

import (
	"fmt"
	"net"
	"net/netip"
	"os/exec"
	"syscall"
	"testing"
	"time"
)

// A socket of IKE in the next process is the same one: what has arrived waits in it, and
// the kernel still takes ESP out of its datagrams.
func TestLiveIKESocket(t *testing.T) {
	for _, v6 := range []bool{false, true} {
		at := netip.MustParseAddrPort("127.0.0.1:0")
		if v6 {
			at = netip.MustParseAddrPort("[::1]:0")
		}
		pc, err := listenIPsec(at, "", true)
		if err != nil {
			t.Logf("IPv6 %v: %v", v6, err) // no ESP in UDP, or no IPv6, in this kernel
			if pc, err = listenIPsec(at, "", false); err != nil {
				continue
			}
		}
		to := pc.LocalAddr().(*net.UDPAddr).AddrPort()
		encap := func(fd int) int {
			n, _ := syscall.GetsockoptInt(fd, solUDP, udpEncapOpt)
			return n
		}
		fd, err := liveUDPFDOf(pc)
		if err != nil {
			t.Fatal(err)
		}
		was := encap(fd)
		pc.Close() // execve does it
		peer, err := net.Dial("udp", to.String())
		if err != nil {
			t.Fatal(err)
		}
		if _, err := peer.Write([]byte("\x00\x00\x00\x00between")); err != nil {
			t.Fatal(err)
		}
		next, err := liveUDPOf(fd, v6, "")
		if err != nil {
			t.Fatal(err)
		}
		_ = next.SetReadDeadline(time.Now().Add(10 * time.Second))
		b := make([]byte, 100)
		n, from, err := next.ReadFrom(b)
		if err != nil || string(b[4:n]) != "between" {
			t.Fatalf("%q %v", b[:n], err)
		}
		if a, ok := from.(*svcAddr); !ok || a.local != to.Addr() {
			t.Errorf("the address asked is %v", from)
		}
		if _, err := next.WriteTo([]byte("answer"), from); err != nil {
			t.Fatal(err)
		}
		_ = peer.SetReadDeadline(time.Now().Add(10 * time.Second))
		if n, err := peer.Read(b); err != nil || string(b[:n]) != "answer" {
			t.Errorf("%q %v", b[:n], err)
		}
		raw, err := next.(*svcConn).SyscallConn()
		if err != nil {
			t.Fatal(err)
		}
		_ = raw.Control(func(f uintptr) {
			if got := encap(int(f)); got != was {
				t.Errorf("ESP in UDP is %d, was %d", got, was)
			}
			if fl, _, e := syscall.Syscall(syscall.SYS_FCNTL, f, syscall.F_GETFD, 0); e != 0 || fl&syscall.FD_CLOEXEC == 0 {
				t.Error("the programs the router starts see the socket")
			}
		})
		peer.Close()
		next.Close()
	}
	if _, err := liveUDPOf(-1, false, ""); err == nil {
		t.Error("no descriptor")
	}
}

// The policies of a tunnel interface are found by what the handover says of them.
func TestLiveIPsecPoliciesKernel(t *testing.T) {
	cmapKernelReady(t)
	_ = exec.Command("ip", "netns", "del", "li-a").Run()
	ipCmds(t, "netns add li-a")
	t.Cleanup(func() { _ = exec.Command("ip", "netns", "del", "li-a").Run() })
	at := netip.MustParseAddr
	inGRENetns(t, "li-a", func() error {
		k, err := newLinuxXFRM()
		if err != nil {
			return err
		}
		defer k.Close()
		for _, p := range []ipsecPolicies{
			{Tunnel: "Tunnel1", IfID: 0x42000001, Reqid: 1, Local: at("192.0.2.1"), Remote: at("198.51.100.1"), V4: true, V6: true},
			{Tunnel: "Virtual-Access1", IfID: 0x42000002, Reqid: 2, Local: at("2001:db8::1"), Remote: at("2001:db8::2"), V4: true, V6: true, Hosts: []netip.Addr{at("10.9.0.2"), at("2001:db8:9::2")}, Nets: []netip.Prefix{netip.MustParsePrefix("10.1.0.0/24"), netip.MustParsePrefix("2001:db8:1::/64")}},
		} {
			if err := k.SetPolicies(p); err != nil {
				return err
			}
			h := &liveIKE{Conns: []liveIKEConn{{Policies: &p}}}
			if n, err := cleanXFRMBut(h.keptXFRM()); n != 0 || err != nil {
				return fmt.Errorf("%s: removed %d: %v", p.Tunnel, n, err)
			}
			if n, err := cleanXFRMBut(&xfrmKept{}); n != 6 || err != nil {
				return fmt.Errorf("%s: a cleanup found %d, not 6: %v", p.Tunnel, n, err)
			}
		}
		return nil
	})
}
