//go:build linux

package main

import (
	"bytes"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

// Protected GRE in a real kernel. It needs root, iproute2, ping and a kernel with XFRM,
// ESP, GRE and VRF devices:
//
//	docker run --rm --privileged -v "$PWD:/src" -w /src IMAGE \
//	  env GRE_KERNEL=1 go test -count=1 -run TestIPsecGREKernel .
//
// where IMAGE is golang:1.24 with iproute2 and iputils-ping. GRE_KERNEL=1 makes a missing
// requirement a failure instead of a skip.

var setnsNumber = map[string]uintptr{"amd64": 308, "arm64": 268}[runtime.GOARCH]

// inGRENetns runs f in a network namespace, on a thread that ends with it.
func inGRENetns(t *testing.T, ns string, f func() error) {
	t.Helper()
	done := make(chan error)
	go func() {
		runtime.LockOSThread() // never unlocked: the thread goes
		fd, err := syscall.Open("/run/netns/"+ns, syscall.O_RDONLY|syscall.O_CLOEXEC, 0)
		if err == nil {
			defer syscall.Close(fd)
			if _, _, no := syscall.RawSyscall(setnsNumber, uintptr(fd), syscall.CLONE_NEWNET, 0); no != 0 {
				err = no
			} else {
				err = f()
			}
		}
		done <- err
	}()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

type greEnd struct {
	ns         string
	k          *linuxXFRM
	clear, esp atomic.Int64 // sent to the wire
}

// sniff counts the GRE and ESP packets at the end's port.
func (d *greEnd) sniff(t *testing.T) {
	inGRENetns(t, d.ns, func() error {
		fd, err := syscall.Socket(syscall.AF_PACKET, syscall.SOCK_DGRAM|syscall.SOCK_CLOEXEC, 0x0300) // ETH_P_ALL
		if err != nil {
			return err
		}
		_ = syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &syscall.Timeval{Usec: 100000})
		stop := make(chan struct{})
		gone := make(chan struct{})
		t.Cleanup(func() { close(stop); <-gone; syscall.Close(fd) })
		go func() {
			defer close(gone)
			b := make([]byte, 2048)
			for {
				select {
				case <-stop:
					return
				default:
				}
				n, from, _ := syscall.Recvfrom(fd, b, 0)
				if ll, ok := from.(*syscall.SockaddrLinklayer); n < 40 || !ok || ll.Pkttype != syscall.PACKET_OUTGOING {
					continue // decrypted packets of tunnel mode appear as received ones
				}
				p := b[9]
				if b[0]>>4 == 6 {
					if p = b[6]; p == 60 { // destination options
						p = b[40]
					}
				}
				switch p {
				case protoGRE:
					d.clear.Add(1)
				case protoESP:
					d.esp.Add(1)
				}
			}
		}()
		return nil
	})
}

func TestIPsecGREKernel(t *testing.T) {
	skip := func(why ...any) {
		t.Helper()
		if os.Getenv("GRE_KERNEL") != "" {
			t.Fatal(why...)
		}
		t.Skip(why...)
	}
	if os.Geteuid() != 0 || setnsNumber == 0 {
		skip("needs root on amd64 or arm64")
	}
	for _, p := range []string{"ip", "ping"} {
		if _, err := exec.LookPath(p); err != nil {
			skip(err)
		}
	}
	k42 := uint32(42)
	// the image build runs as root, with an "ip" (BusyBox) that has no namespaces
	if out, err := exec.Command("ip", "netns", "add", "ig-try").CombinedOutput(); err != nil {
		skip("no namespaces: ", string(out))
	}
	_ = exec.Command("ip", "netns", "del", "ig-try").Run()
	for _, tc := range []struct {
		name            string
		outer6, multi   bool
		key             *uint32
		transport, vrf  bool
		inside          bool // the tunnel in a VRF of its own
		neighbourShield bool // a second multipoint shield with another key
		limit           bool // the encapsulation limit option before GRE
	}{
		{name: "transport", transport: true},
		{name: "tunnel mode"},
		{name: "transport with a key", transport: true, key: &k42},
		{name: "IPv6, transport", transport: true, outer6: true},
		{name: "IPv6, tunnel mode, key", outer6: true, key: &k42},
		{name: "IPv6, tunnel mode, key, extension header", outer6: true, key: &k42, limit: true},
		{name: "IPv6, transport, key, extension header", transport: true, outer6: true, key: &k42, limit: true},
		{name: "multipoint, transport", multi: true, transport: true, key: &k42, neighbourShield: true},
		{name: "multipoint, tunnel mode, no key", multi: true},
		{name: "front-door VRF, transport", vrf: true, transport: true, key: &k42},
		{name: "front-door VRF, tunnel mode, multipoint", vrf: true, multi: true, key: &k42},
		{name: "front-door and inside VRF, transport, multipoint", vrf: true, inside: true, multi: true, transport: true, key: &k42},
	} {
		t.Run(tc.name, func(t *testing.T) {
			addrs := []netip.Addr{netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("192.0.2.2")}
			mode, bits := "gre", 24
			if tc.outer6 {
				addrs = []netip.Addr{netip.MustParseAddr("2001:db8::1"), netip.MustParseAddr("2001:db8::2")}
				mode, bits = "ip6gre", 64
			}
			ends := []*greEnd{{ns: "ig-a"}, {ns: "ig-b"}}
			down := func() {
				for _, d := range ends {
					_ = exec.Command("ip", "netns", "del", d.ns).Run()
				}
			}
			down()
			t.Cleanup(down)
			for _, d := range ends {
				ipCmds(t, "netns add "+d.ns)
			}
			ipCmds(t, "link add iga0 netns ig-a type veth peer name iga0 netns ig-b")
			key := uint32(0)
			opt := ""
			if tc.key != nil {
				key, opt = *tc.key, fmt.Sprintf(" key %d", *tc.key)
			}
			shield := func(i int) ipsecShield {
				s := ipsecShield{Local: addrs[i], Remote: addrs[1-i], Key: key}
				if tc.multi {
					s.Remote = netip.Addr{}
				}
				return s
			}
			for i, d := range ends {
				n := "-n " + d.ns + " "
				ipCmds(t, n+"link set lo up")
				dev := ""
				if tc.vrf {
					ipCmds(t, n+"link add fvrf type vrf table 77\n"+n+"link set fvrf up\n"+n+"link set iga0 master fvrf")
					dev = " dev fvrf"
				}
				nodad := map[bool]string{true: " nodad"}[tc.outer6]
				ipCmds(t, fmt.Sprintf("%saddr add %s/%d dev iga0%s\n%slink set iga0 up", n, addrs[i], bits, nodad, n))
				inGRENetns(t, d.ns, func() (err error) {
					if d.k, err = newLinuxXFRM(); err != nil {
						return err
					}
					if tc.neighbourShield {
						if err := ipsecSetShield(ipsecShield{Local: addrs[i], Key: 43}, true); err != nil {
							return err
						}
					}
					return ipsecSetShield(shield(i), true)
				})
				defer d.k.Close()
				d.sniff(t)
				remote := " remote " + addrs[1-i].String()
				if tc.multi {
					remote = ""
				}
				if tc.outer6 && !tc.limit {
					remote += " encaplimit none"
				}
				ipCmds(t, fmt.Sprintf("%stunnel add Tunnel0 mode %s local %s%s%s ttl 64%s\n%saddr add 10.9.0.%d/24 dev Tunnel0\n%slink set Tunnel0 up mtu 1300",
					n, mode, addrs[i], remote, opt, dev, n, i+1, n))
				if tc.inside {
					ipCmds(t, n+"link add ivrf type vrf table 88\n"+n+"link set ivrf up\n"+n+"link set Tunnel0 master ivrf")
				}
				if tc.multi {
					ipCmds(t, fmt.Sprintf("%sneigh replace 10.9.0.%d lladdr %s nud permanent dev Tunnel0", n, 2-i, addrs[1-i]))
				}
			}
			oif := "Tunnel0"
			if tc.inside {
				oif = "ivrf"
			}
			ping := func(size int) bool {
				return exec.Command("ip", "netns", "exec", "ig-a", "ping", "-I", oif, "-c1", "-W1", "-s", fmt.Sprint(size), "10.9.0.2").Run() == nil
			}
			wire := func(d *greEnd) (int64, int64) { time.Sleep(50 * time.Millisecond); return d.clear.Load(), d.esp.Load() }

			// a shield alone: nothing goes out
			if ping(56) {
				t.Fatal("a ping got through without an SA")
			}
			if c, e := wire(ends[0]); c+e != 0 {
				t.Fatalf("%d clear and %d ESP packets left a shielded tunnel", c, e)
			}

			// SAs and protect policies, twice as after a rekey
			pol := make([]ipsecPolicies, 2)
			for i, d := range ends {
				req := uint32(0x42000010 + i)
				pol[i] = ipsecPolicies{Tunnel: "Tunnel0", GRE: true, Reqid: req, Transport: tc.transport, Local: addrs[i], Remote: addrs[1-i], Host: addrs[1-i],
					Keys: []uint32{key}, V4: !tc.outer6, V6: tc.outer6}
				for _, in := range []bool{true, false} {
					from, to := i, 1-i
					if in {
						from, to = to, from
					}
					s := espSA{Tunnel: "Tunnel0", Reqid: req, Transport: tc.transport, SelSrc: addrs[from], SelDst: addrs[to], In: in, Src: addrs[from], Dst: addrs[to],
						SPI: 0x1000 + uint32(from), Suite: ikeSuite{Encr: ikeEncr{encrAESGCM, 256}}, Encr: bytes.Repeat([]byte{byte(from + 1)}, 36), V4: !tc.outer6, V6: tc.outer6, Replay: 128, Life: time.Hour}
					if err := d.k.AddSA(s); err != nil {
						t.Fatal(err)
					}
				}
				for range 2 {
					if err := d.k.SetPolicies(pol[i]); err != nil {
						t.Fatal(err)
					}
				}
			}
			for _, size := range []int{56, 1200} {
				if !ping(size) && !ping(size) {
					out, _ := exec.Command("sh", "-c", "for n in ig-a ig-b; do ip -n $n xfrm policy; ip -n $n -s xfrm state; ip netns exec $n grep -v ' 0$' /proc/net/xfrm_stat; done").CombinedOutput()
					t.Fatalf("no ping of %d bytes\n%s", size, out)
				}
			}
			if c, e := wire(ends[0]); c != 0 || e < 2 {
				t.Fatalf("%d clear, %d ESP packets", c, e)
			}

			// "reload live": what the handover names stays, and nothing else of ours
			for i, d := range ends {
				own, far := netip.AddrPortFrom(addrs[i], 500), netip.AddrPortFrom(addrs[1-i], 500)
				h := &liveIKE{Conns: []liveIKEConn{{Policies: &pol[i], SAs: []liveSA{{Local: own, Remote: far, Children: []liveChild{
					{SPIIn: 0x1000 + uint32(1-i), SPIOut: 0x1000 + uint32(i), HasIn: true, HasOut: true}}}}}}}
				keep := h.keptXFRM()
				keep.shield(shield(i))
				if tc.neighbourShield {
					keep.shield(ipsecShield{Local: addrs[i], Key: 43})
				}
				inGRENetns(t, d.ns, func() error {
					if n, err := cleanXFRMBut(keep); err != nil || n != 0 {
						return fmt.Errorf("a live upgrade removed %d: %v", n, err)
					}
					return nil
				})
			}
			if !ping(56) && !ping(56) {
				t.Fatal("no ping after the cleanup of a live upgrade")
			}

			// clear GRE from the other end is refused, with protect policies and with the shield alone
			inGRENetns(t, "ig-b", func() error {
				if err := ends[1].k.DelPolicies(pol[1]); err != nil {
					return err
				}
				return ipsecSetShield(shield(1), false)
			})
			rx := func() string {
				out, _ := exec.Command("ip", "netns", "exec", "ig-a", "cat", "/sys/class/net/Tunnel0/statistics/rx_packets").Output()
				return strings.TrimSpace(string(out))
			}
			send := func() {
				_ = exec.Command("ip", "netns", "exec", "ig-b", "ping", "-I", oif, "-c2", "-i0.2", "-W1", "10.9.0.1").Run()
			}
			before := rx()
			send()
			if c, _ := wire(ends[1]); c == 0 {
				t.Fatal("this test sends nothing in clear")
			}
			if err := ends[0].k.DelPolicies(pol[0]); err != nil {
				t.Fatal(err)
			}
			send()
			if rx() != before {
				t.Error("clear GRE was accepted")
			}
			if ping(56) {
				t.Error("a ping without protect policies")
			}

			// all of it is found again, and somebody else's policy stays
			ipCmds(t, "-n ig-a xfrm policy add src 198.51.100.1 dst 198.51.100.2 proto gre dir out priority 7 action block")
			if err := ends[0].k.SetPolicies(pol[0]); err != nil {
				t.Fatal(err)
			}
			// a handover that cannot be used: only the shields stay, and the tunnel is closed
			inGRENetns(t, "ig-a", func() error {
				keep := &xfrmKept{policies: map[string]bool{}}
				keep.shield(shield(0))
				if tc.neighbourShield {
					keep.shield(ipsecShield{Local: addrs[0], Key: 43})
				}
				if n, err := cleanXFRMBut(keep); err != nil || n != 2+2 {
					return fmt.Errorf("cleaned %d, want 4: %v", n, err)
				}
				return nil
			})
			c0, _ := wire(ends[0])
			if ping(56) {
				t.Error("a ping with the shield alone")
			}
			if c, _ := wire(ends[0]); c != c0 {
				t.Errorf("%d packets in clear with the shield alone", c-c0)
			}
			inGRENetns(t, "ig-a", func() error {
				want := 2
				if tc.neighbourShield {
					want += 2
				}
				if n, err := cleanXFRM(); err != nil || n != want {
					return fmt.Errorf("cleaned %d, want %d: %v", n, want, err)
				}
				return nil
			})
			out, _ := exec.Command("sh", "-c", "ip -n ig-a xfrm policy; ip -n ig-a xfrm state").CombinedOutput()
			if strings.Count(string(out), "src ") != 1 || !strings.Contains(string(out), "198.51.100.1") {
				t.Errorf("left:\n%s", out)
			}
		})
	}
}
