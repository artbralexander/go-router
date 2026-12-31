package main

import (
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

// TestSRv6PolicyKernel sends packets of a VRF through a policy in a real kernel, and looks
// at the wire. It needs root, iproute2 and tcpdump:
//
//	docker run --privileged -v ...:/src -w /src golang:1.24 sh -c \
//	  'apt-get -qq update; apt-get -qqy install iproute2 iputils-ping tcpdump iperf3 procps >/dev/null; SRV6_KERNEL=1 go test -run TestSRv6PolicyKernel -v .'
func TestSRv6PolicyKernel(t *testing.T) {
	if os.Getuid() != 0 || os.Getenv("SRV6_KERNEL") == "" {
		t.Skip("needs root in a disposable namespace")
	}
	try := func(cmd string) (string, error) {
		out, err := exec.Command("sh", "-c", cmd).CombinedOutput()
		return strings.TrimSpace(string(out)), err
	}
	sh := func(cmd string) string {
		t.Helper()
		out, err := try(cmd)
		if err != nil {
			t.Fatalf("%s: %v: %s", cmd, err, out)
		}
		return out
	}
	// cust - us - p1 - pe2: pe2 has the customer's other site behind an End.DT46
	sh("ip link add red type vrf table 1001 && ip link set red up")
	for _, n := range []string{"cust", "p1", "pe2"} {
		sh("ip netns add " + n + " && ip -n " + n + " link set lo up")
		sh("ip netns exec " + n + " sysctl -qw net.ipv6.conf.all.forwarding=1 net.ipv6.conf.default.accept_dad=0 net.ipv4.ip_forward=1 net.ipv4.conf.all.rp_filter=0 net.ipv4.conf.default.rp_filter=0 net.ipv6.conf.all.seg6_enabled=1 net.ipv6.conf.default.seg6_enabled=1")
	}
	t.Cleanup(func() {
		_, _ = try("for n in cust p1 pe2; do ip netns del $n; done; ip link del red; ip link del srv6pol")
	})
	sh("sysctl -qw net.ipv6.conf.all.forwarding=1 net.ipv6.conf.default.accept_dad=0 net.ipv4.ip_forward=1 net.ipv4.conf.all.rp_filter=0 net.ipv4.conf.default.rp_filter=0 net.ipv4.conf.red.rp_filter=0")
	sh("ip link add tcust type veth peer name e0 netns cust && ip link set tcust master red && ip link set tcust up && ip addr add 10.1.0.1/24 dev tcust && ip addr add fd01::1/64 dev tcust")
	sh("ip -n cust link set e0 up && ip -n cust addr add 10.1.0.2/24 dev e0 && ip -n cust addr add fd01::2/64 dev e0 && ip -n cust route add default via 10.1.0.1 && ip -n cust route add default via fd01::1")
	sh("ip link add tcore type veth peer name e0 netns p1 && ip link set tcore up && ip addr add fc01::1/64 dev tcore && ip -n p1 link set e0 up && ip -n p1 addr add fc01::2/64 dev e0")
	sh("ip -n p1 link add e1 type veth peer name e0 netns pe2 && ip -n p1 link set e1 up && ip -n p1 addr add fc02::1/64 dev e1 && ip -n pe2 link set e0 up && ip -n pe2 addr add fc02::2/64 dev e0")
	sh("ip -n pe2 link add red type vrf table 1001 && ip -n pe2 link set red up && ip -n pe2 addr add 10.2.0.1/24 dev red && ip -n pe2 addr add fd02::1/64 dev red nodad && ip netns exec pe2 sysctl -qw net.vrf.strict_mode=1")
	sh("ip -n p1 -6 route add fc00:0:1:1::/128 encap seg6local action End dev e0 && ip -n p1 -6 route add fc00:0:2::/48 via fc02::2 && ip -n p1 -6 route add fc00:0:9::/48 via fc01::1")
	sh("ip -n pe2 -6 route add fc00:0:2:1::/128 encap seg6local action End dev e0 && ip -n pe2 -6 route add fc00:0:2:40::/128 encap seg6local action End.DT46 vrftable 1001 dev red")
	sh("ip -n pe2 -6 route add default via fc02::1; ip -n pe2 route add vrf red 10.1.0.0/24 encap seg6 mode encap.red segs fc00:0:9:40:: via inet6 fc02::1 dev e0 && ip -n pe2 -6 route add vrf red fd01::/64 encap seg6 mode encap.red segs fc00:0:9:40:: via fc02::1 dev e0")
	sh("ip -6 route add fc00:0:1::/48 via fc01::2 && ip -6 route add fc00:0:2::/48 via fc01::2 && sysctl -qw net.vrf.strict_mode=1 && ip -6 route add fc00:0:9:40::/128 encap seg6local action End.DT46 vrftable 1001 dev red")

	x, err := openSRv6PolicyDP()
	if err != nil {
		t.Fatal(err)
	}
	defer x.Close()
	idx, err := x.Device(1300)
	if err != nil {
		t.Fatal(err)
	}
	src, svc := ip("fc01::1"), ip("fc00:0:2:40::")
	put := func(segs ...netip.Addr) {
		t.Helper()
		if err := x.Put(srv6PolKey(5, true), srv6PolBytes(src, []srv6Encap{{1, segs}}, true)); err != nil {
			t.Fatal(err)
		}
	}
	fib, err := newTableFIB(1001)
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{"10.2.0.0/24", "fd02::/64"} {
		r := &Route{Prefix: pfx(p), Ifindex: idx, SID: svc, pol: srv6PolKey(5, true), SIDSrc: src, Encap: "srv6"}
		if err := fib.Replace(r); err != nil {
			t.Fatal(err)
		}
	}
	t.Log(sh("ip route show vrf red; ip -6 route show vrf red; ip -d link show srv6pol; tc filter show dev srv6pol egress"))
	for _, c := range []struct {
		segs []netip.Addr
		want string
	}{
		{nil, "> fc00:0:2:40::: "},
		{[]netip.Addr{ip("fc00:0:1:1::")}, "> fc00:0:1:1::: "},
		{[]netip.Addr{ip("fc00:0:1:1::"), ip("fc00:0:2:1::")}, "> fc00:0:1:1::: "},
	} {
		put(c.segs...)
		cap := exec.Command("ip", "netns", "exec", "p1", "tcpdump", "-lnvi", "e0", "-c2", "ip6 dst net fc00::/32 and src host fc01::1")
		out := &strings.Builder{}
		cap.Stdout = out
		_ = cap.Start()
		time.Sleep(700 * time.Millisecond)
		for _, d := range []string{"10.2.0.1", "fd02::1"} {
			if o, err := try("ip netns exec cust ping -c2 -i0.2 -W1 " + d); err != nil {
				t.Errorf("%v: %s", c.segs, o)
			}
		}
		time.Sleep(300 * time.Millisecond)
		_ = cap.Process.Kill()
		_ = cap.Wait()
		t.Log(out.String())
		if !strings.Contains(out.String(), c.want) || !strings.Contains(out.String(), "hlim 64") {
			t.Errorf("%v: not %q on the wire", c.segs, c.want)
		}
	}
	// offloaded TCP: every segment on the wire must have the headers
	_, noIperf := exec.LookPath("iperf3") // the VM of lab/srv6 has none
	if noIperf != nil {
		t.Log("no iperf3: TCP is not tested")
	} else {
		sh("ip netns exec pe2 sysctl -qw net.ipv4.tcp_l3mdev_accept=1; ip -n cust link set e0 mtu 1300; ip netns exec pe2 iperf3 -s -D; sleep 1")
	}
	for _, d := range []string{"-4 -c 10.2.0.1", "-6 -c fd02::1"} {
		if noIperf != nil {
			break
		}
		out, err := try("ip netns exec cust timeout 20 iperf3 -t2 " + d)
		t.Log(out)
		if err != nil || strings.Contains(out, " 0.00 bits/sec") {
			t.Errorf("iperf3 %s: %v", d, err)
		}
	}
	_, _ = try("pkill iperf3")
	if b := x.Stats(srv6PolKey(5, true)); b[0] < 12 || b[2] != 0 {
		t.Errorf("counters %v", b)
	}
	// the device is recognized, by the next process too, and somebody else's is left alone
	if again, err := x.Device(1290); err != nil || again != idx || !strings.Contains(sh("ip link show srv6pol"), "mtu 1290") {
		t.Errorf("the second time: %d %v, was %d", again, err, idx)
	}
	left := srv6PolicyLeft()
	if left == nil {
		t.Fatal("the next process does not find the device")
	}
	if err := left.RemoveDevice(); err != nil {
		t.Error(err)
	}
	if out, err := try("ip link show srv6pol"); err == nil {
		t.Errorf("still there: %s", out)
	}
	sh("ip link add srv6pol type dummy")
	if _, err := x.Device(1300); err == nil || !strings.Contains(err.Error(), "another device") || srv6PolicyLeft() != nil {
		t.Errorf("somebody else's device: %v", err)
	}
}
