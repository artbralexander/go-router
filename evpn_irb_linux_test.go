//go:build linux

package main

import (
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

// TestEVPNIRBKernel runs the gateway and host part of the dataplane against a real kernel.
// Needs root and iproute2:
//
//	docker run --rm --privileged -v "$(pwd -W):/src" -w /src golang:1.24 sh -c \
//	  'apt-get -qq update; apt-get -qq install -y iproute2; go test -count=1 -run EVPNIRBKernel -v .'
func TestEVPNIRBKernel(t *testing.T) {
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
	if out := run("ip link add irk0 type veth peer name irk1"); out != "" {
		t.Skip("cannot create devices: " + out)
	}
	defer run("ip link del irk0")
	made, err := makeSVI("irbr")
	if err != nil || !made {
		t.Fatalf("bridge: %v %v", made, err)
	}
	defer run("ip link del irbr")
	if made, err = makeSVI("irbr"); err != nil || made {
		t.Errorf("a second time: %v %v", made, err)
	}
	for _, c := range []string{"ip link add irvx type vxlan id 77 local 127.0.0.1 dstport 4790 nolearning", "ip link set irvx master irbr", "ip link set irk0 master irbr",
		"ip link set irk0 up", "ip link set irk1 up", "ip link set irvx up", "ip link set irbr up", "ip addr add 192.0.2.1/24 dev irbr"} {
		if out := run(c); out != "" {
			t.Fatalf("%s: %s", c, out)
		}
	}
	defer run("ip link del irvx")
	dp, err := newEVPNDataplane()
	if err != nil {
		t.Fatal(err)
	}
	d := dp.(*linuxEVPNDataplane)
	v := &evpnVNI{vni: 77, bridge: "irbr", vxlan: "irvx", ports: []string{"irk0"}}
	v.vxIdx, _ = ifIndex("irvx")
	v.brIdx, _ = ifIndex("irbr")
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	wantCmd := func(cmd string, has bool, part string) {
		t.Helper()
		if out := run(cmd); strings.Contains(out, part) != has {
			t.Errorf("%s: %q present %v, want %v\n%s", cmd, part, !has, has, out)
		}
	}
	gw := hwaddr("02:00:5e:00:00:01")
	many := []netip.Addr{ip("192.0.2.1"), ip("2001:db8::1")}
	for len(many) < gwMaxAddrs {
		many = append(many, netip.AddrFrom4([4]byte{10, 1, 1, byte(len(many))}))
	}
	must(d.Gateway(v, gw, many))
	must(d.Gateway(v, gw, many[:2])) // replaced, not added
	for _, dir := range []string{"ingress", "egress"} {
		if out := run("tc filter show dev irvx " + dir); strings.Count(out, "handle 0x1 bgpr_evpn_gw") != 1 {
			t.Errorf("%s:\n%s", dir, out)
		}
	}
	must(d.Gateway(v, nil, nil))
	must(d.Gateway(v, nil, nil))
	wantCmd("tc filter show dev irvx egress", false, "bgpr_evpn_gw")

	must(d.Suppress(v, true))
	wantCmd("bridge -d link show dev irvx", true, "neigh_suppress on")
	must(d.Suppress(v, false))
	wantCmd("bridge -d link show dev irvx", true, "neigh_suppress off")

	a4, a6, m := ip("192.0.2.9"), ip("2001:db8::9"), hwaddr("02:00:00:00:00:09")
	find := func(a netip.Addr) *hostNeigh {
		t.Helper()
		hs, err := d.Hosts()
		must(err)
		for _, h := range hs[v.brIdx] {
			if h.IP == a {
				return &h
			}
		}
		return nil
	}
	for _, a := range []netip.Addr{a4, a6} {
		must(d.AddHost(v, a, m, a.Is6()))
		if h := find(a); h == nil || !h.Ext || h.MAC != m.String() || h.Router != a.Is6() {
			t.Errorf("remote %s: %+v", a, h)
		}
		must(d.LearnHost(v, a, m, false))
		if h := find(a); h == nil || h.Ext || !h.Stale {
			t.Errorf("learned %s: %+v", a, h)
		}
		must(d.AddHost(v, a, m, false))
		must(d.ProbeHost(v, a, m, false))
		if h := find(a); h == nil || h.Ext || !h.Probe {
			t.Errorf("probed %s: %+v", a, h)
		}
		must(d.AddHost(v, a, m, false))
		must(d.DelHost(v, a))
		if h := find(a); h != nil {
			t.Errorf("deleted %s: %+v", a, h)
		}
	}
	// nobody answers: the kernel gives up by itself
	must(d.ProbeHost(v, a4, m, false))
	for i := 0; find(a4) != nil; i++ {
		if i > 100 {
			t.Fatal("a host that does not answer stays")
		}
		time.Sleep(100 * time.Millisecond)
	}

	// what arrives on an access port, and only that
	var mu sync.Mutex
	got := map[string]int{}
	stop := d.Listen(v, func(h arpHeard) {
		mu.Lock()
		got[h.IP.String()+" "+h.MAC.String()]++
		mu.Unlock()
	})
	fd, err := syscall.Socket(syscall.AF_PACKET, syscall.SOCK_RAW, 0)
	must(err)
	defer syscall.Close(fd)
	peer, _ := ifIndex("irk1")
	send := func(b []byte) {
		syscall.Sendto(fd, b, 0, &syscall.SockaddrLinklayer{Ifindex: peer, Halen: 6})
	}
	wait := func(k string) {
		t.Helper()
		for i := 0; i < 100; i++ {
			send(arpFrame(1, "02:00:00:00:00:33", "192.0.2.33", "192.0.2.1"))
			send(ndFrame(135, "02:00:00:00:00:33", "2001:db8::33", "2001:db8::1"))
			mu.Lock()
			n := got[k]
			mu.Unlock()
			if n > 0 {
				return
			}
			time.Sleep(50 * time.Millisecond)
		}
		t.Errorf("%s was not heard: %v", k, got)
	}
	wait("192.0.2.33 02:00:00:00:00:33")
	wait("2001:db8::33 02:00:00:00:00:33")
	run("ip link set irk0 down")
	time.Sleep(200 * time.Millisecond)
	run("ip link set irk0 up")
	mu.Lock()
	clear(got)
	mu.Unlock()
	wait("192.0.2.33 02:00:00:00:00:33")
	stop()
}
