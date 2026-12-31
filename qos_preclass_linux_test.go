package main

// "qos pre-classify" in a real kernel: WireGuard, nftables, both classifiers and HTB, with
// packets of every kind. It needs root, iproute2, nftables, wireguard-tools and iperf3:
//
//	docker run --rm --privileged -v "$PWD:/src" -w /src golang:1.24 bash -c 'apt-get update &&
//	  apt-get -y install iproute2 nftables wireguard-tools iperf3 iputils-ping && go test -count=1 -v -run TestQoSPreKernel .'

import (
	"os"
	"os/exec"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestQoSPreKernel(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	for _, x := range []string{"ip", "tc", "nft", "wg", "ping", "iperf3"} {
		if _, err := exec.LookPath(x); err != nil {
			t.Skip("needs " + x)
		}
	}
	sh := func(s string) string {
		t.Helper()
		out, err := exec.Command("bash", "-ec", s).CombinedOutput()
		if err != nil {
			t.Fatalf("%s: %v\n%s", s, err, out)
		}
		return string(out)
	}
	if out, err := exec.Command("ip", "link", "add", "wg77", "type", "wireguard").CombinedOutput(); err != nil {
		t.Skipf("no WireGuard: %s", out)
	}
	t.Cleanup(func() {
		_ = exec.Command("sh", "-c", "ip link del wg77; ip link del qpa0; ip netns pids qpB | xargs -r kill; ip netns del qpB").Run()
	})
	sh(`ip netns add qpB; dir=$(mktemp -d)
ip link add qpa0 type veth peer name qpb0 netns qpB
ip addr add 192.0.2.1/24 dev qpa0; ip addr add 2001:db8::1/64 dev qpa0 nodad; ip link set qpa0 up
ip -n qpB addr add 192.0.2.2/24 dev qpb0; ip -n qpB addr add 2001:db8::2/64 dev qpb0 nodad; ip -n qpB link set qpb0 up; ip -n qpB link set lo up
wg genkey > $dir/a; wg genkey > $dir/b; ip -n qpB link add wg0 type wireguard
wg set wg77 listen-port 51820 private-key $dir/a peer $(wg pubkey < $dir/b) endpoint 192.0.2.2:51821 allowed-ips 0.0.0.0/0,::/0
ip netns exec qpB wg set wg0 listen-port 51821 private-key $dir/b peer $(wg pubkey < $dir/a) endpoint 192.0.2.1:51820 allowed-ips 0.0.0.0/0,::/0
ip addr add 198.51.100.1/24 dev wg77; ip link set wg77 mtu 1420 up
ip -n qpB addr add 198.51.100.2/24 dev wg0; ip -n qpB link set wg0 mtu 1420 up
ip netns exec qpB iperf3 -s -D; ip netns exec qpB iperf3 -s -D -p 5202; sleep 0.5; ping -c1 -W5 198.51.100.2`)

	text := `ip access-list extended MEDIA
 permit tcp any any eq 5201
class-map match-any VOICE
 match dscp ef
class-map match-any MEDIA
 match access-group name MEDIA
policy-map LINE
 class VOICE
  priority 5000
 class MEDIA
  bandwidth 10000
  excess-priority 1
  fair-queue
 class class-default
  fair-queue
policy-map WAN
 class class-default
  shape average 50000000 account user-defined 14
  service-policy LINE
interface qpa0
 service-policy output WAN
interface wg77
 wireguard private-key K
 wireguard listen-port 51820
 qos pre-classify
`
	r := &Router{st: newUnitState()}
	c := qosCfg(t, text)
	if err := r.startQoS(c); err != nil {
		t.Fatal(err)
	}
	defer r.stopUnit("qos")
	type count struct{ pkts, bytes uint64 }
	look := func() (map[string]count, qosIfView) {
		t.Helper()
		v := r.qos.report(c).Interfaces[0]
		if v.Problem != "" || len(v.Notes) > 0 {
			t.Fatalf("%s %v", v.Problem, v.Notes)
		}
		out := map[string]count{}
		for _, cl := range v.Classes {
			out[cl.Class] = count{cl.Queue.SentPkts, cl.Queue.SentBytes}
		}
		return out, v
	}
	// did sends something and wants at least min packets in the queue of class, and at most
	// a few of the kernel's own elsewhere
	did := func(what, class string, min uint64, cmd string) {
		t.Helper()
		was, _ := look()
		t.Log(what, lastLines(sh(cmd), 3))
		now, _ := look()
		for _, cl := range []string{"VOICE", "MEDIA", "class-default"} {
			n := now[cl].pkts - was[cl].pkts
			t.Logf("%s: %s +%d packets", what, cl, n)
			if cl == class && n < min || cl != class && cl != "class-default" && n > 0 || cl != class && n > 12+min/20 {
				t.Errorf("%s: %d packets in %s, wanted at least %d in %s", what, n, cl, min, class)
			}
		}
	}
	did("EF", "VOICE", 50, "ping -c50 -i0.01 -Q 0xb8 198.51.100.2")
	did("best effort", "class-default", 50, "ping -c50 -i0.01 198.51.100.2")
	did("EF in fragments", "VOICE", 150, "ping -c50 -i0.01 -s 3000 -Q 0xb8 198.51.100.2")
	did("TCP, four flows", "MEDIA", 1000, "iperf3 -c 198.51.100.2 -t 3 -P 4 | grep SUM")
	did("UDP", "VOICE", 300, "iperf3 -c 198.51.100.2 -p 5202 -u -b 4M -l 1000 -t 1 -S 0xb8 --cport 40000 | tail -3")
	sh("wg set wg77 peer $(wg show wg77 peers) endpoint [2001:db8::2]:51821; ping -c1 -W5 198.51.100.2")
	did("EF over IPv6", "VOICE", 50, "ping -c50 -i0.01 -Q 0xb8 198.51.100.2")

	// nothing of the class is visible outside
	if out := sh("ip netns exec qpB nft 'add table inet x; add chain inet x i { type filter hook input priority 0; }; add rule inet x i udp dport 51821 ip6 dscp != cs0 counter'; ping -c5 -i0.1 -Q 0xb8 198.51.100.2; ip netns exec qpB nft list table inet x"); !strings.Contains(out, "counter packets 0 bytes 0") {
		t.Errorf("the outer packets have a DSCP:\n%s", out)
	}

	// a change under traffic: queues stay, counters go on
	was, v0 := look()
	bg := exec.Command("iperf3", "-c", "198.51.100.2", "-t", "4")
	if err := bg.Start(); err != nil {
		t.Fatal(err)
	}
	time.Sleep(time.Second)
	c = qosCfg(t, strings.NewReplacer("average 50000000", "average 30000000", " class MEDIA\n  bandwidth", " class BULK\n  bandwidth 100\n class MEDIA\n  bandwidth", "class-map match-any MEDIA", "class-map match-any BULK\n match dscp cs1\nclass-map match-any MEDIA").Replace(text))
	if err := r.startQoS(c); err != nil {
		t.Fatal(err)
	}
	time.Sleep(time.Second)
	now, v := look()
	for _, cl := range []string{"VOICE", "MEDIA", "class-default"} {
		if now[cl].pkts < was[cl].pkts {
			t.Errorf("%s: the queue's counter went from %d to %d", cl, was[cl].pkts, now[cl].pkts)
		}
	}
	for _, old := range v0.Classes { // two are called class-default: the numbers tell them apart
		if !slices.ContainsFunc(v.Classes, func(cl qosClassView) bool {
			return cl.Class == old.Class && cl.Queue.ClassID == old.Queue.ClassID && cl.Packets >= old.Packets
		}) {
			t.Errorf("%s %s, %d packets: lost its number or its counter", old.Class, old.Queue.ClassID, old.Packets)
		}
	}
	time.Sleep(1200 * time.Millisecond)
	_, v = look()
	for _, cl := range v.Classes {
		t.Logf("%s %+v", cl.Class, *cl.Queue)
		if cl.Class == "MEDIA" && (cl.Queue.CurrentBps < 20_000_000 || cl.Queue.CurrentBps > 32_000_000) {
			t.Errorf("MEDIA sends %d bit/s, shaped to 30 Mbit/s", cl.Queue.CurrentBps)
		}
	}
	if err := bg.Wait(); err != nil {
		t.Errorf("the transfer did not survive the change: %v", err)
	}
	t.Log(sh("tc -s class show dev qpa0; tc -s qdisc show dev qpa0; tc filter show dev qpa0 egress; tc filter show dev wg77 egress"))
	// and nothing stays behind
	r.stopUnit("qos")
	if out := sh("tc filter show dev qpa0 egress; tc filter show dev wg77 egress; tc qdisc show dev qpa0 root; nft list tables"); strings.Contains(out, "qos_pre") || strings.Contains(out, "4242:") || strings.Contains(out, "bgprouter_qos") {
		t.Errorf("left behind:\n%s", out)
	}
}

func lastLines(s string, n int) string {
	l := strings.Split(strings.TrimSpace(s), "\n")
	return strings.Join(l[max(0, len(l)-n):], "\n")
}
