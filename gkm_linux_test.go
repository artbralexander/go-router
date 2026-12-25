//go:build linux

package main

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"slices"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

// The data path of two group members in a real kernel, with hosts behind them and a plain
// router between them, where every packet is looked at. Root, iproute2, nftables, ping:
//
//	docker run --rm --privileged -v "$PWD:/src" -w /src IMAGE \
//	  env GKM_KERNEL=1 go test -count=1 -run TestGKMKernel .
//
// GKM_KERNEL=1 makes a missing requirement a failure instead of a skip.

const gkmTestMember = "GKM_TEST_MEMBER"

var gkmTestEnd = time.Now().Add(time.Hour)

func gkmTestTEK(n int) gkmTEK {
	key := func(c byte, l int) secretBytes { return secretBytes(bytes.Repeat([]byte{c + byte(n)}, l)) }
	return gkmTEK{SPI: 0x11000000 + uint32(n), Suite: ikeSuite{Encr: ikeEncr{encrAESCBC, 256}, Integ: integSHA256},
		Encr: key(1, 32), Integ: key(101, 32), Expires: gkmTestEnd}
}

// gkmTestConf is a stage of the test: which keys are accepted, and which one is sent with.
func gkmTestConf(stage string) (c gkmPortConf) {
	c.Own = []netip.Addr{netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("192.0.2.5")}
	policy := []gkmItem{
		{Box: cmapBox{Local: any4, Remote: any4, Proto: protoTCP, RPort: 2222}},
		{Box: cmapBox{Local: any4, Remote: any4, Proto: protoTCP, LPort: 2222}},
		{Box: cmapBox{Local: netip.MustParsePrefix("10.0.0.0/8"), Remote: netip.MustParsePrefix("10.0.0.0/8")}, Act: gkmEncrypt},
	}
	flows := func(n int) []gkmFlow { return []gkmFlow{{policy[2].Box, gkmTestTEK(n).SPI}} }
	c.Items = policy
	switch stage {
	case "unregistered":
		c.Items, c.Default = gkmEarlier(nil), gkmDrop
	case "nokey":
	case "key1":
		c.Keys, c.Flows = []gkmTEK{gkmTestTEK(1)}, flows(1)
	case "both1":
		c.Keys, c.Flows = []gkmTEK{gkmTestTEK(1), gkmTestTEK(2)}, flows(1)
	case "both2":
		c.Keys, c.Flows = []gkmTEK{gkmTestTEK(1), gkmTestTEK(2)}, flows(2)
	case "key2":
		c.Keys, c.Flows = []gkmTEK{gkmTestTEK(2)}, flows(2)
	default:
		panic(stage)
	}
	return c
}

// TestGKMKernelMember is the member's side: a process in its network namespace.
func TestGKMKernelMember(t *testing.T) {
	if os.Getenv(gkmTestMember) == "" {
		t.Skip("part of TestGKMKernel")
	}
	runNft = func(script string) error {
		cmd := exec.Command("nft", "-f", "-")
		cmd.Stdin = strings.NewReader(script)
		if out, err := cmd.CombinedOutput(); err != nil {
			return fmt.Errorf("%w: %s", err, out)
		}
		return nil
	}
	ops, err := openGKMOps()
	if err != nil {
		t.Fatal(err)
	}
	be, err := openTCBackend()
	if err != nil {
		t.Fatal(err)
	}
	sh := &gkmShield{load: runNft}
	var d *gkmDP
	in := bufio.NewScanner(os.Stdin)
	for in.Scan() {
		var err error
		out := ""
		switch cmd := in.Text(); cmd {
		case "shield":
			err = sh.set([]string{"wan"}, true)
		case "tick":
			d.tick()
		case "counters":
			c, _, e := d.counters("wan")
			out, err = fmt.Sprint(c), e
		case "stop":
			d.stop(false)
		default:
			if d == nil {
				d = newGKMDP(ops, be, sh, time.Now)
			}
			err = d.set(map[string]gkmPortConf{"wan": gkmTestConf(cmd)})
		}
		fmt.Printf("\n@@ %v %s\n", err == nil, strings.ReplaceAll(fmt.Sprint(out, " ", err), "\n", "; "))
	}
}

type gkmTestProc struct {
	t   *testing.T
	ns  string
	in  io.Writer
	out *bufio.Scanner
}

func (p *gkmTestProc) do(cmd string) string {
	p.t.Helper()
	fmt.Fprintln(p.in, cmd)
	for p.out.Scan() {
		if s, ok := strings.CutPrefix(p.out.Text(), "@@ "); ok {
			s, ok := strings.CutPrefix(s, "true ")
			if !ok {
				p.t.Fatalf("%s: %s: %s", p.ns, cmd, s)
			}
			return s
		}
		p.t.Logf("%s: %s", p.ns, p.out.Text())
	}
	p.t.Fatalf("%s: %s: the member's process ended", p.ns, cmd)
	return ""
}

func TestGKMKernel(t *testing.T) {
	skip := func(why ...any) {
		t.Helper()
		if os.Getenv("GKM_KERNEL") != "" {
			t.Fatal(why...)
		}
		t.Skip(why...)
	}
	if os.Geteuid() != 0 || setnsNumber == 0 {
		skip("needs root on amd64 or arm64")
	}
	for _, p := range []string{"ip", "ping", "nft"} {
		if _, err := exec.LookPath(p); err != nil {
			skip(err)
		}
	}
	if out, err := exec.Command("ip", "netns", "add", "gk-try").CombinedOutput(); err != nil {
		skip("no namespaces: ", string(out))
	}
	_ = exec.Command("ip", "netns", "del", "gk-try").Run()
	all := []string{"gk-h1", "gk-m1", "gk-net", "gk-m2", "gk-h2"}
	down := func() {
		for _, n := range all {
			_ = exec.Command("ip", "netns", "del", n).Run()
		}
	}
	down()
	t.Cleanup(down)
	for _, n := range all {
		ipCmds(t, "netns add "+n+"\n-n "+n+" link set lo up")
		if out, err := exec.Command("ip", "netns", "exec", n, "sh", "-c",
			"echo 1 >/proc/sys/net/ipv4/ip_forward; echo 1 >/proc/sys/net/ipv4/conf/all/rp_filter").CombinedOutput(); err != nil {
			t.Fatal(string(out))
		}
	}
	ipCmds(t, `link add lan netns gk-m1 type veth peer name eth0 netns gk-h1
link add lan netns gk-m2 type veth peer name eth0 netns gk-h2
link add wan netns gk-m1 type veth peer name w1 netns gk-net
link add wan netns gk-m2 type veth peer name w2 netns gk-net
-n gk-h1 addr add 10.1.0.2/24 dev eth0
-n gk-h2 addr add 10.2.0.2/24 dev eth0
-n gk-m1 addr add 10.1.0.1/24 dev lan
-n gk-m2 addr add 10.2.0.1/24 dev lan
-n gk-m1 addr add 192.0.2.1/30 dev wan
-n gk-net addr add 192.0.2.2/30 dev w1
-n gk-m2 addr add 192.0.2.5/30 dev wan
-n gk-net addr add 192.0.2.6/30 dev w2
-n gk-h1 link set eth0 up
-n gk-h2 link set eth0 up
-n gk-m1 link set lan up
-n gk-m2 link set lan up
-n gk-m1 link set wan up
-n gk-m2 link set wan up
-n gk-net link set w1 up
-n gk-net link set w2 up
-n gk-h1 route add default via 10.1.0.1
-n gk-h2 route add default via 10.2.0.1
-n gk-m1 route add default via 192.0.2.2
-n gk-m2 route add default via 192.0.2.6
-n gk-net route add 10.1.0.0/24 via 192.0.2.1
-n gk-net route add 10.2.0.0/24 via 192.0.2.5`)

	// what arrives at the router between the members
	var clearPkts, esp, espFrags, sameIV, other atomic.Int64
	ivs := map[string]bool{}
	var bad atomic.Value
	inGRENetns(t, "gk-net", func() error {
		fd, err := syscall.Socket(syscall.AF_PACKET, syscall.SOCK_DGRAM|syscall.SOCK_CLOEXEC, 0x0300)
		if err != nil {
			return err
		}
		_ = syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_RCVBUF, 32<<20)
		_ = syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &syscall.Timeval{Usec: 100000})
		stop, gone := make(chan struct{}), make(chan struct{})
		t.Cleanup(func() { close(stop); <-gone; syscall.Close(fd) })
		go func() {
			defer close(gone)
			b := make([]byte, 70000)
			for {
				select {
				case <-stop:
					return
				default:
				}
				n, from, _ := syscall.Recvfrom(fd, b, 0)
				if ll, ok := from.(*syscall.SockaddrLinklayer); n < 20 || !ok || ll.Pkttype == syscall.PACKET_OUTGOING || b[0]>>4 != 4 {
					continue
				}
				inside := b[12] == 10 && b[16] == 10
				switch {
				case inside && b[9] == protoESP:
					esp.Add(1)
					if b[6]&0x3f|b[7] != 0 {
						espFrags.Add(1)
					} else if n >= 44 {
						if iv := string(b[28:44]); ivs[iv] {
							sameIV.Add(1)
						} else {
							ivs[iv] = true
						}
					}
				case inside && b[9] == protoTCP && (b[20] == 8 && b[21] == 0xae || b[22] == 8 && b[23] == 0xae): // 2222, exempted
					other.Add(1)
				case b[12] == 240 || b[16] == 240, inside:
					clearPkts.Add(1)
					bad.Store(fmt.Sprintf("% x", b[:min(n, 40)]))
				default:
					other.Add(1)
				}
			}
		}()
		return nil
	})
	member := func(ns string) *gkmTestProc {
		cmd := exec.Command("ip", "netns", "exec", ns, os.Args[0], "-test.run", "^TestGKMKernelMember$", "-test.v")
		cmd.Env = append(os.Environ(), gkmTestMember+"=1")
		cmd.Stderr = os.Stderr
		in, _ := cmd.StdinPipe()
		out, _ := cmd.StdoutPipe()
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { in.Close(); _ = cmd.Wait() })
		sc := bufio.NewScanner(out)
		sc.Buffer(nil, 1<<20)
		return &gkmTestProc{t, ns, in, sc}
	}
	m1, m2 := member("gk-m1"), member("gk-m2")
	both := func(cmd string) { t.Helper(); m1.do(cmd); m2.do(cmd) }
	ping := func(ns string, args ...string) (string, bool) {
		out, err := exec.Command("ip", append([]string{"netns", "exec", ns, "ping"}, args...)...).CombinedOutput()
		return string(out), err == nil
	}
	clean := func(when string) {
		t.Helper()
		time.Sleep(200 * time.Millisecond)
		if n := clearPkts.Load(); n > 0 {
			t.Fatalf("%s: %d packets in clear, the last: %v", when, n, bad.Load())
		}
	}
	dump := func() {
		for _, ns := range []string{"gk-m1", "gk-m2"} {
			for _, c := range []string{"ip -s xfrm state", "ip -s xfrm policy", "ip rule", "ip -s link", "cat /proc/net/xfrm_stat", "nft list ruleset"} {
				out, _ := exec.Command("ip", append([]string{"netns", "exec", ns}, strings.Fields(c)...)...).CombinedOutput()
				t.Logf("%s: %s\n%s", ns, c, out)
			}
		}
		t.Log("m1 ", m1.do("counters"))
		t.Log("m2 ", m2.do("counters"))
	}
	must := func(what, ns string, args ...string) string {
		t.Helper()
		out, ok := ping(ns, args...)
		if !ok {
			dump()
			t.Fatalf("%s: %s", what, out)
		}
		return out
	}
	mustNot := func(what, ns string, args ...string) {
		t.Helper()
		if out, ok := ping(ns, args...); ok {
			dump()
			t.Fatalf("%s: answered: %s", what, out)
		}
	}
	quick := []string{"-c", "3", "-i", "0.1", "-W", "1", "10.2.0.2"}

	if _, ok := ping("gk-h1", quick...); !ok {
		t.Fatal("the network of the test does not work")
	}
	time.Sleep(300 * time.Millisecond)
	clearPkts.Store(0)

	both("shield")
	mustNot("with the shield alone", "gk-h1", quick...)
	clean("with the shield alone")
	both("unregistered")
	mustNot("before the registration", "gk-h1", quick...)
	clean("before the registration")
	both("nokey")
	mustNot("without a key", "gk-h1", quick...)
	clean("without a key")
	if esp.Load() != 0 {
		t.Error("ESP without a key")
	}

	both("key1")
	must("with a key", "gk-h1", quick...)
	must("the other way", "gk-h2", "-c", "2", "-i", "0.1", "-W", "1", "10.1.0.2")
	must("from the router itself", "gk-m1", "-c", "2", "-i", "0.1", "-W", "1", "-I", "10.1.0.1", "10.2.0.1")
	must("fragments", "gk-h1", "-c", "2", "-i", "0.1", "-W", "1", "-s", "4000", "-M", "dont", "10.2.0.2")
	must("a size that fits only in clear", "gk-h1", "-c", "2", "-i", "0.1", "-W", "1", "-s", "1472", "-M", "dont", "10.2.0.2")
	if out, _ := ping("gk-h1", "-c", "2", "-i", "0.1", "-W", "1", "-s", "1472", "-M", "do", "10.2.0.2"); !strings.Contains(out, "mtu") {
		t.Errorf("no path MTU: %s", out)
	} else {
		t.Log(out)
	}
	clean("with a key")
	if out := must("ttl", "gk-h1", "-c", "1", "-t", "3", "10.2.0.2"); !strings.Contains(out, "ttl=62") {
		t.Errorf("the group device counts as a router: %s", out)
	}

	// TCP: segmentation offload, path MTU, and a port that is exempted
	for _, port := range []int{5001, 2222} {
		if err := gkmTestTCP(t, port, 64<<20); err != nil {
			dump()
			t.Fatalf("TCP port %d: %v", port, err)
		}
	}
	clean("TCP")
	if other.Load() < 10 {
		t.Error("the exempted connection was not seen in clear")
	}

	if n := espFrags.Load(); n > 0 {
		t.Errorf("%d ESP packets in fragments", n)
	}
	// a router on the way that has to fragment ESP: only the first fragment has the SPI
	ipCmds(t, "-n gk-net route replace 10.2.0.0/24 via 192.0.2.5 mtu lock 1000")
	must("ESP fragmented on the way", "gk-h1", "-c", "3", "-i", "0.1", "-W", "1", "-s", "1200", "-M", "dont", "10.2.0.2")
	if out, err := exec.Command("ip", "netns", "exec", "gk-net", "sh", "-c", "grep ^Ip: /proc/net/snmp").Output(); err != nil {
		t.Error(err)
	} else if l := strings.Split(string(out), "\n"); strings.Fields(l[1])[slices.Index(strings.Fields(l[0]), "FragCreates")] == "0" {
		t.Error("ESP was not fragmented")
	}
	ipCmds(t, "-n gk-net route replace 10.2.0.0/24 via 192.0.2.5")

	// a key change under traffic: nothing lost, nothing in clear
	flood := exec.Command("ip", "netns", "exec", "gk-h1", "ping", "-c", "2000", "-i", "0.005", "-W", "2", "-q", "10.2.0.2")
	var res bytes.Buffer
	flood.Stdout = &res
	if err := flood.Start(); err != nil {
		t.Fatal(err)
	}
	for _, s := range []func(){func() { m1.do("both1") }, func() { m2.do("both1") }, func() { m1.do("both2") }, func() { m2.do("both2") },
		func() { both("tick") }, func() { both("key2") }} {
		time.Sleep(700 * time.Millisecond)
		s()
	}
	time.Sleep(5 * time.Second)
	both("tick")
	_ = flood.Wait()
	if !strings.Contains(res.String(), " 0% packet loss") {
		dump()
		t.Errorf("rekey: %s", res.String())
	}
	clean("rekey")

	// an interface that is made anew is closed until the classifiers are on it
	ipCmds(t, `-n gk-m1 link del wan
link add wan netns gk-m1 type veth peer name w1 netns gk-net
-n gk-m1 addr add 192.0.2.1/30 dev wan
-n gk-net addr add 192.0.2.2/30 dev w1
-n gk-net link set w1 up
-n gk-m1 link set wan up
-n gk-m1 route add default via 192.0.2.2
-n gk-net route add 10.1.0.0/24 via 192.0.2.1`)
	mustNot("a new interface", "gk-h1", quick...)
	clean("a new interface")
	both("tick")
	must("after the interface came back", "gk-h1", quick...)
	clean("after the interface came back")

	if n := sameIV.Load(); n > 0 || len(ivs) < 10000 {
		t.Errorf("%d of %d ESP packets repeat an IV under one key", n, esp.Load())
	}
	both("nokey")
	mustNot("after the key", "gk-h1", quick...)
	clean("after the key")
	m1.do("key1")
	mustNot("with different keys", "gk-h1", quick...)
	t.Log("m1 ", m1.do("counters"))
	t.Log("m2 ", m2.do("counters"))
	clean("with different keys")
	m1.do("stop")
	mustNot("one end stopped", "gk-h2", "-c", "2", "-i", "0.1", "-W", "1", "10.1.0.2")
	clean("one end stopped")
	out, _ := exec.Command("ip", "netns", "exec", "gk-m1", "sh", "-c", "ip rule | grep -c 0x47; ip xfrm state; ip xfrm policy; ip link show gkm0").CombinedOutput()
	if strings.TrimSpace(string(out)) != "0\nDevice \"gkm0\" does not exist." {
		t.Errorf("left behind: %s", out)
	}
}

func gkmTestTCP(t *testing.T, port, size int) error {
	addr := fmt.Sprintf("10.2.0.2:%d", port)
	var l net.Listener
	inGRENetns(t, "gk-h2", func() (err error) { l, err = net.Listen("tcp4", addr); return err })
	defer l.Close()
	got := make(chan int64, 1)
	go func() {
		c, err := l.Accept()
		if err != nil {
			got <- -1
			return
		}
		_ = c.SetDeadline(time.Now().Add(30 * time.Second))
		n, _ := io.Copy(io.Discard, c)
		got <- n
	}()
	var c net.Conn
	var err error
	inGRENetns(t, "gk-h1", func() error { c, err = net.DialTimeout("tcp4", addr, 3*time.Second); return nil })
	if err != nil {
		return err
	}
	start := time.Now()
	_ = c.SetDeadline(start.Add(30 * time.Second))
	_, err = c.Write(make([]byte, size))
	c.Close()
	if err != nil {
		return err
	}
	if n := <-got; n != int64(size) {
		return fmt.Errorf("%d of %d octets arrived", n, size)
	}
	t.Logf("port %d: %d MB in %v", port, size>>20, time.Since(start).Round(time.Millisecond))
	return nil
}
