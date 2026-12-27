//go:build linux

package main

import (
	"bufio"
	"encoding/binary"
	"net"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"testing"
	"time"
)

// TestEVPNLeaseChild is the daemon of TestEVPNLeaseKernel, in a process of its own.
func TestEVPNLeaseChild(t *testing.T) {
	port, addr := os.Getenv("EVPN_LEASE_PORT"), os.Getenv("EVPN_LEASE_ADDR")
	if port == "" {
		t.Skip("started by TestEVPNLeaseKernel")
	}
	c, err := net.Dial("tcp", addr) // a BGP session, so to say
	if err != nil {
		t.Fatal(err)
	}
	dp, err := newEVPNDataplane()
	if err != nil {
		t.Fatal(err)
	}
	d := dp.(*linuxEVPNDataplane)
	say := func(err error) {
		s := "ok\n"
		if err != nil {
			s = err.Error() + "\n"
		}
		_, _ = c.Write([]byte(s))
	}
	if err = d.SetBlocked([]mhBlock{{Port: port, Open: true}}); err == nil {
		err = d.SetLease(time.Now().Add(time.Hour))
	}
	say(err)
	for in := bufio.NewScanner(c); in.Scan(); {
		dur, _ := time.ParseDuration(in.Text())
		say(d.SetLease(time.Now().Add(dur)))
	}
}

// TestEVPNLeaseKernel: the port of a forwarder shuts when its process is killed, sooner
// than another VTEP takes over, and when nobody moves the end of its lease. Needs root and
// iproute2, as TestEVPNMHKernel.
func TestEVPNLeaseKernel(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root (run in a privileged container)")
	}
	run := func(cmd string) string {
		f := strings.Fields(cmd)
		out, err := exec.Command(f[0], f[1:]...).CombinedOutput()
		if err != nil && len(out) == 0 {
			return err.Error() // no such program, say
		}
		return string(out)
	}
	if out := run("ip link add po96 type veth peer name lek1"); out != "" {
		t.Skip("cannot create devices: " + out)
	}
	defer run("ip link del po96")
	for _, c := range []string{"ip link add lekbr type bridge", "ip link add lek2 type veth peer name lek3",
		"ip link set po96 master lekbr", "ip link set lek2 master lekbr", "ip link set po96 up", "ip link set lek1 up",
		"ip link set lek2 up", "ip link set lek3 up", "ip link set lekbr up"} {
		if out := run(c); out != "" {
			t.Fatalf("%s: %s", c, out)
		}
	}
	defer run("ip link del lekbr")
	defer run("ip link del lek2")
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	open := func(dev string) int {
		fd, err := syscall.Socket(syscall.AF_PACKET, syscall.SOCK_RAW, 0)
		must(err)
		idx, err := ifIndex(dev)
		must(err)
		must(syscall.Bind(fd, &syscall.SockaddrLinklayer{Protocol: htons(saTCProto), Ifindex: idx}))
		must(syscall.SetNonblock(fd, true))
		return fd
	}
	site, far := open("lek1"), open("lek3")
	defer syscall.Close(site)
	defer syscall.Close(far)
	n := uint32(0)
	// passes sends one frame in at each end and says whether the last ones came out
	passes := func(from, to int) bool {
		n++
		f := append([]byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 2, 0, 0, 0, 9, byte(from), 0x88, 0xb5}, make([]byte, 60)...)
		binary.BigEndian.PutUint32(f[14:], n)
		_, _ = syscall.Write(from, f)
		buf := make([]byte, 2048)
		for i := 0; i < 20; i++ { // veth delivers in a softirq of the sender, or soon after
			c, _, err := syscall.Recvfrom(to, buf, 0)
			if err == nil && c >= 18 && buf[10] == 9 && binary.BigEndian.Uint32(buf[14:]) == n {
				return true
			}
			if err != nil {
				time.Sleep(20 * time.Microsecond)
			}
		}
		return false
	}
	// both waits for a state of both directions
	both := func(want bool, limit time.Duration) (time.Duration, bool) {
		start, same := time.Now(), 0
		for time.Since(start) < limit {
			if passes(site, far) == want && passes(far, site) == want {
				if same++; same == 5 {
					return time.Since(start), true
				}
			} else {
				same = 0
			}
		}
		return limit, false
	}
	if _, ok := both(true, 10*time.Second); !ok {
		t.Fatal("no frame crosses the bridge")
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	must(err)
	defer l.Close()
	type daemon struct {
		cmd *exec.Cmd
		c   net.Conn
		in  *bufio.Reader
	}
	start := func() *daemon {
		t.Helper()
		cmd := exec.Command(os.Args[0], "-test.run=^TestEVPNLeaseChild$")
		cmd.Env = append(os.Environ(), "EVPN_LEASE_PORT=po96", "EVPN_LEASE_ADDR="+l.Addr().String())
		must(cmd.Start())
		c, err := l.Accept()
		must(err)
		d := &daemon{cmd, c, bufio.NewReader(c)}
		if s, err := d.in.ReadString('\n'); err != nil || s != "ok\n" {
			t.Fatalf("the daemon says %q, %v", s, err)
		}
		return d
	}

	var worst time.Duration
	for i := 0; i < 20; i++ {
		d := start()
		if _, ok := both(true, 5*time.Second); !ok {
			t.Fatalf("round %d: the forwarder's port is not open:\n%s", i, run("tc filter show dev po96 ingress"))
		}
		gone := make(chan time.Time, 1)
		go func() { // what a BGP neighbor sees
			_, _ = d.in.ReadByte()
			gone <- time.Now()
		}()
		must(d.cmd.Process.Kill())
		at, last := time.Time{}, time.Time{}
		for time.Since(at) < 200*time.Millisecond || at.IsZero() {
			if passes(site, far) || passes(far, site) {
				last = time.Now()
			}
			if at.IsZero() {
				select {
				case at = <-gone:
				default:
				}
			}
		}
		if last.After(at) {
			worst = max(worst, last.Sub(at))
		}
		_ = d.cmd.Wait()
		d.c.Close()
		if passes(site, far) || passes(far, site) {
			t.Fatalf("round %d: the port of the dead forwarder is open", i)
		}
	}
	t.Logf("the port was open for %v after the TCP session closed (worst of 20)", worst)
	if worst > mhLostMargin/3 { // the rest is for a machine under load
		t.Errorf("open for %v after the session closed: another VTEP takes over after %v", worst, mhLostMargin)
	}

	// the lease
	d := start()
	if _, ok := both(true, 5*time.Second); !ok {
		t.Fatal("not open")
	}
	_, _ = d.c.Write([]byte("300ms\n"))
	at := time.Now()
	_, err = d.in.ReadString('\n')
	must(err)
	if _, ok := both(false, 5*time.Second); !ok {
		t.Error("the port stays open after the end of the lease")
	} else if e := time.Since(at); e < 290*time.Millisecond || e > 2*time.Second {
		t.Errorf("shut after %v, want 300ms", e)
	}
	_, _ = d.c.Write([]byte("1h\n"))
	if _, ok := both(true, 5*time.Second); !ok {
		t.Error("the port does not open again")
	}
	_ = d.cmd.Process.Kill()
	_ = d.cmd.Wait()

	// the next daemon does not forward for the segment any more: nothing stays behind
	dp, err := newEVPNDataplane()
	must(err)
	must(dp.(*linuxEVPNDataplane).SetBlocked(nil))
	if _, ok := both(true, 5*time.Second); !ok {
		t.Errorf("the classifier of the dead daemon is still there:\n%s", run("tc filter show dev po96 ingress"))
	}
}
