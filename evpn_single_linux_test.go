//go:build linux

package main

import (
	"net"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"testing"
	"time"
)

// TestEVPNSingleKernel: a blocked port of a single-active segment passes nothing in either
// direction but the tags of its subinterfaces, what a crashed run left is removed, and the
// frames that announce moved hosts arrive. Needs root and iproute2, as TestEVPNMHKernel.
func TestEVPNSingleKernel(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root (run in a privileged container)")
	}
	for _, p := range []string{"ip", "tc", "bridge"} {
		if _, err := exec.LookPath(p); err != nil {
			t.Skip("needs " + p)
		}
	}
	run := func(cmd string) string {
		f := strings.Fields(cmd)
		out, _ := exec.Command(f[0], f[1:]...).CombinedOutput()
		return string(out)
	}
	if out := run("ip link add po97 type veth peer name sak1"); out != "" {
		t.Skip("cannot create devices: " + out)
	}
	defer run("ip link del po97")
	for _, c := range []string{"ip link add sakbr type bridge", "ip link add sak2 type veth peer name sak3",
		"ip link set po97 master sakbr", "ip link set sak2 master sakbr", "ip link set po97 up", "ip link set sak1 up",
		"ip link set sak2 up", "ip link set sak3 up", "ip link set sakbr up"} {
		if out := run(c); out != "" {
			t.Fatalf("%s: %s", c, out)
		}
	}
	defer run("ip link del sakbr")
	defer run("ip link del sak2")
	newDP := func() *linuxEVPNDataplane {
		dp, err := newEVPNDataplane()
		if err != nil {
			t.Fatal(err)
		}
		return dp.(*linuxEVPNDataplane)
	}
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	listen := func(dev string) int {
		fd, err := syscall.Socket(syscall.AF_PACKET, syscall.SOCK_RAW, 0)
		must(err)
		idx, err := ifIndex(dev)
		must(err)
		must(syscall.Bind(fd, &syscall.SockaddrLinklayer{Protocol: htons(saTCProto), Ifindex: idx}))
		tv := syscall.NsecToTimeval(int64(50 * time.Millisecond))
		must(syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &tv))
		return fd
	}
	site, far := listen("sak1"), listen("sak3")
	defer syscall.Close(site)
	defer syscall.Close(far)
	n := byte(0)
	// crosses sends a frame in at one end and says if it came out at the other
	crosses := func(from, to int, vlan uint16, wait time.Duration) bool {
		n++
		f := []byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 2, 0, 0, 0, 9, n}
		if vlan != 0 {
			f = append(f, 0x81, 0, byte(vlan>>8), byte(vlan))
		}
		f = append(append(f, 0x88, 0xb5), make([]byte, 60)...)
		_, err := syscall.Write(from, f)
		must(err)
		buf := make([]byte, 2048)
		for end := time.Now().Add(wait); time.Now().Before(end); {
			if c, _, err := syscall.Recvfrom(to, buf, 0); err == nil && c > 12 && buf[10] == 9 && buf[11] == n {
				return true
			}
		}
		return false
	}
	opens := func() bool { // the bridge port has to come up first
		for i := 0; i < 50; i++ {
			if crosses(site, far, 0, 100*time.Millisecond) {
				return true
			}
		}
		return false
	}
	if !opens() {
		t.Fatal("no frame crosses the bridge before anything is blocked")
	}

	d := newDP()
	must(d.SetBlocked([]mhBlock{{Port: "po97", Pass: []uint16{30}}}))
	for _, c := range []struct {
		vlan uint16
		pass bool
	}{{0, false}, {20, false}, {30, true}} {
		wait := 300 * time.Millisecond
		if c.pass {
			wait = 5 * time.Second
		}
		if got := crosses(site, far, c.vlan, wait); got != c.pass {
			t.Errorf("tag %d from the site: passes %v, want %v", c.vlan, got, c.pass)
		}
		if got := crosses(far, site, c.vlan, wait); got != c.pass {
			t.Errorf("tag %d to the site: passes %v, want %v", c.vlan, got, c.pass)
		}
	}
	must(d.SetBlocked([]mhBlock{{Port: "po97"}}))
	if crosses(site, far, 30, 300*time.Millisecond) {
		t.Error("the tag passes although its subinterface is gone")
	}

	// another engine of this process leaves it alone, a new process does not
	other := newDP()
	must(other.SetBlocked(nil))
	if crosses(site, far, 0, 300*time.Millisecond) {
		t.Error("another engine opened the port")
	}
	saBlocked.Lock()
	delete(saBlocked.on, "po97")
	saBlocked.Unlock()
	next := newDP()
	must(next.SetBlocked(nil))
	if !opens() {
		t.Errorf("a block of an earlier run is still there:\n%s", run("tc filter show dev po97 ingress"))
	}
	must(next.SetBlocked([]mhBlock{{Port: "po97"}}))
	must(next.SetBlocked(nil))
	if !opens() {
		t.Error("still blocked")
	}

	mac := net.HardwareAddr{2, 0, 0, 0, 0x77, 1}
	must(next.AnnounceMACs("po97", []net.HardwareAddr{mac}))
	buf, seen := make([]byte, 2048), false
	for end := time.Now().Add(5 * time.Second); !seen && time.Now().Before(end); {
		c, _, err := syscall.Recvfrom(site, buf, 0)
		seen = err == nil && c >= 60 && string(buf[:c]) == string(macMoveFrame(mac))
	}
	if !seen {
		t.Error("the announcement did not arrive at the site")
	}
}
