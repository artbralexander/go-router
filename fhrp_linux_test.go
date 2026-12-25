//go:build linux

package main

import (
	"context"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"slices"
	"syscall"
	"testing"
	"time"
)

// TestFHRPOutlivesStuckKernel needs root and iproute2:
//
//	docker run --rm --privileged -v "$PWD:/src" -w /src IMAGE \
//	  env FHRP_KERNEL=1 go test -count=1 -run TestFHRPOutlivesStuckKernel .
//
// where IMAGE is golang:1.24 with iproute2 installed. FHRP_KERNEL=1 makes a missing requirement
// a failure. A group that holds its addresses goes on sending hellos while the questions about
// its interface have no answer: else the backup would take the addresses over.
func TestFHRPOutlivesStuckKernel(t *testing.T) {
	if _, err := exec.LookPath("ip"); os.Geteuid() != 0 || err != nil {
		if os.Getenv("FHRP_KERNEL") != "" {
			t.Fatal("needs root and iproute2")
		}
		t.Skip("needs root and iproute2")
	}
	_ = exec.Command("ip", "link", "del", "fha").Run()
	if out, err := exec.Command("ip", "link", "add", "fha", "type", "veth", "peer", "name", "fhb").CombinedOutput(); err != nil {
		t.Skip("no veth devices: ", string(out))
	}
	t.Cleanup(func() { _ = exec.Command("ip", "link", "del", "fha").Run() })
	ipCmds(t, "addr add 192.0.2.1/24 dev fha\nlink set fha up\nlink set fhb up")

	k := newStall(t)
	was := fhrpLook
	defer func() { fhrpLook = was }()
	fhrpLook = func(dev *net.Interface, vrf string, local netip.Addr) fhrpFacts {
		k.wait()
		return was(dev, vrf, local)
	}

	peer, err := net.InterfaceByName("fhb")
	if err != nil {
		t.Fatal(err)
	}
	for _, x := range []struct {
		name, conf string
		start      func(ctx context.Context, c *Config) (state func() string, stop func())
		active     string
		is         func(f []byte) bool
	}{
		{"vrrp", "interface fha\n ip address 192.0.2.1/24\n vrrp 1 address-family ipv4\n  address 192.0.2.254\n  timers advertise 300\n",
			func(ctx context.Context, c *Config) (func() string, func()) {
				m := newVRRPManager(ctx, func(int) bool { return true })
				m.configure(c)
				return func() string { return m.status("")[0].State }, m.stop
			}, "Master", func(f []byte) bool { return f[23] == 112 }},
		{"hsrp", "interface fha\n ip address 192.0.2.1/24\n standby version 2\n standby 1 ip 192.0.2.254\n standby 1 timers msec 300 msec 900\n",
			func(ctx context.Context, c *Config) (func() string, func()) {
				m := newHSRPManager(ctx, func(int) bool { return true })
				m.configure(c)
				return func() string { return m.status("")[0].State }, m.stop
			}, "Active", func(f []byte) bool { return f[23] == 17 && f[36] == 1985>>8 && f[37] == 1985&0xff }},
	} {
		t.Run(x.name, func(t *testing.T) {
			c, err := parseIOS("router-id 192.0.2.1\n" + x.conf)
			if err != nil {
				t.Fatal(err)
			}
			fd, err := syscall.Socket(syscall.AF_PACKET, syscall.SOCK_RAW|syscall.SOCK_CLOEXEC, int(htons(syscall.ETH_P_ALL)))
			if err != nil {
				t.Skip(err)
			}
			defer syscall.Close(fd)
			if err := syscall.Bind(fd, &syscall.SockaddrLinklayer{Ifindex: peer.Index, Protocol: htons(syscall.ETH_P_ALL)}); err != nil {
				t.Fatal(err)
			}
			_ = syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &syscall.Timeval{Usec: 50000})
			state, stop := x.start(t.Context(), c)
			defer stop()
			waitFor(t, 30*time.Second, x.active, func() bool { return state() == x.active })
			asked := k.asked.Load()
			k.stick()
			defer k.release()
			buf, last, gap, n := make([]byte, 2048), time.Now(), time.Duration(0), 0
			for end := time.Now().Add(6 * time.Second); time.Now().Before(end); {
				l, _, err := syscall.Recvfrom(fd, buf, 0)
				if err == nil && l > 40 && buf[12] == 8 && buf[13] == 0 && x.is(buf[:l]) {
					n, last = n+1, time.Now()
				}
				gap = max(gap, time.Since(last))
			}
			if k.asked.Load() == asked {
				t.Fatal("nobody asked the stuck kernel")
			}
			if n < 8 || gap > 850*time.Millisecond || state() != x.active {
				t.Errorf("%d hellos, the longest silence %v, state %s", n, gap, state())
			}
		})
	}
}

// A group that takes its addresses over waits until it has them: it must not tell anybody that
// it is there before. The other groups send their hellos meanwhile.
func TestFHRPOutlivesTakeoverOfAnother(t *testing.T) {
	if _, err := exec.LookPath("ip"); os.Geteuid() != 0 || err != nil {
		if os.Getenv("FHRP_KERNEL") != "" {
			t.Fatal("needs root and iproute2")
		}
		t.Skip("needs root and iproute2")
	}
	_ = exec.Command("ip", "link", "del", "fha").Run()
	if out, err := exec.Command("ip", "link", "add", "fha", "type", "veth", "peer", "name", "fhb").CombinedOutput(); err != nil {
		t.Skip("no veth devices: ", string(out))
	}
	t.Cleanup(func() { _ = exec.Command("ip", "link", "del", "fha").Run() })
	ipCmds(t, "addr add 192.0.2.1/24 dev fha\nlink set fha up\nlink set fhb up")
	k := newStall(t)
	was := vrrpIP
	defer func() { vrrpIP = was }()
	vrrpIP = func(args ...string) error {
		if slices.Contains(args, "192.0.2.253/32") {
			k.wait()
		}
		return was(args...)
	}
	for _, x := range []struct {
		name, conf string
		start      func(ctx context.Context, c *Config) (status func() []uint64, state func() []string, stop func())
		active     string
	}{
		{"vrrp", "interface fha\n ip address 192.0.2.1/24\n vrrp 1 address-family ipv4\n  address 192.0.2.254\n  timers advertise 300\n vrrp 2 address-family ipv4\n  address 192.0.2.253\n  timers advertise 300\n",
			func(ctx context.Context, c *Config) (func() []uint64, func() []string, func()) {
				m := newVRRPManager(ctx, func(int) bool { return true })
				m.configure(c)
				return func() (n []uint64) {
						for _, s := range m.status("") {
							n = append(n, s.AdvertsSent)
						}
						return
					}, func() (st []string) {
						for _, s := range m.status("") {
							st = append(st, s.State)
						}
						return
					}, m.stop
			}, "Master"},
		{"hsrp", "interface fha\n ip address 192.0.2.1/24\n standby version 2\n standby 1 ip 192.0.2.254\n standby 1 timers msec 300 msec 900\n standby 2 ip 192.0.2.253\n standby 2 timers msec 300 msec 900\n",
			func(ctx context.Context, c *Config) (func() []uint64, func() []string, func()) {
				m := newHSRPManager(ctx, func(int) bool { return true })
				m.configure(c)
				return func() (n []uint64) {
						for _, s := range m.status("") {
							n = append(n, s.Sent)
						}
						return
					}, func() (st []string) {
						for _, s := range m.status("") {
							st = append(st, s.State)
						}
						return
					}, m.stop
			}, "Active"},
	} {
		t.Run(x.name, func(t *testing.T) {
			c, err := parseIOS("router-id 192.0.2.1\n" + x.conf)
			if err != nil {
				t.Fatal(err)
			}
			k.stick()
			defer k.release()
			asked := k.asked.Load()
			sent, state, stop := x.start(t.Context(), c)
			defer stop()
			defer k.release()
			waitFor(t, 30*time.Second, "group 1 active, group 2 taking over", func() bool {
				return state()[0] == x.active && k.asked.Load() > asked
			})
			last, at, gap := sent()[0], time.Now(), time.Duration(0)
			for end := time.Now().Add(4 * time.Second); time.Now().Before(end); time.Sleep(5 * time.Millisecond) {
				if n := sent()[0]; n != last {
					last, at = n, time.Now()
				}
				gap = max(gap, time.Since(at))
			}
			if gap > 850*time.Millisecond || state()[0] != x.active || state()[1] == x.active {
				t.Errorf("the longest silence of group 1 is %v; states %v", gap, state())
			}
			start := time.Now()
			k.release()
			waitFor(t, 10*time.Second, "group 2 active", func() bool { return state()[1] == x.active })
			t.Logf("group 2 active %v after the kernel went on", time.Since(start).Round(time.Millisecond))
		})
	}
}
