//go:build linux

package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

// Crypto maps in a real kernel: two gateways with the engine, the kernel's policies and
// the nftables shield, hosts behind them that never stop sending, and a look at every
// packet that leaves a gateway. Only IKE itself does not go over the wire. It needs root,
// iproute2, nftables and a kernel with XFRM and ESP; GRE_KERNEL=1 makes a missing
// requirement a failure (ipsec_gre_linux_test.go has the command; add nftables).

type cmapKEnd struct {
	t        *testing.T
	ns       string
	addr     netip.Addr
	k        *linuxXFRM
	shield   *cmapShield
	log      lockedBuffer
	mu       sync.Mutex
	e        *ikeEngine // nil: the daemon does not run
	peer     *cmapKEnd
	clock    *atomic.Int64
	lan      netip.Prefix // what is behind it
	clear    atomic.Int64
	esp, got atomic.Int64
	sample   atomic.Pointer[string]
	reused   atomic.Int64 // ESP sequence numbers sent twice with one SA
}

type lockedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.String()
}

// cmapNSKernel looks interfaces up where the gateway is.
type cmapNSKernel struct {
	*linuxXFRM
	d *cmapKEnd
}

func (k cmapNSKernel) SetCryptoMaps(l []cmapTable) (err error) {
	inGRENetns(k.d.t, k.d.ns, func() error { err = k.linuxXFRM.SetCryptoMaps(l); return nil })
	return err
}

func (d *cmapKEnd) engine() *ikeEngine {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.e
}

func (d *cmapKEnd) setEngine(e *ikeEngine) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.e = e
}

// start is what the daemon does: the shield is there first, then what an earlier run left
// goes, then come the policies.
func (d *cmapKEnd) start(text string) { d.startWith(text, nil) }

// startWith may have the handover of the process before ("reload live").
func (d *cmapKEnd) startWith(text string, h *liveIKE) {
	d.t.Helper()
	d.shield = &cmapShield{load: d.nft}
	maps, conns := d.compile(text)
	if err := d.shield.set(maps, []netip.Addr{d.addr}); err != nil {
		d.t.Fatal(err)
	}
	var keep *xfrmKept
	if h != nil {
		keep = h.keptXFRM()
	}
	inGRENetns(d.t, d.ns, func() (err error) {
		if _, err = cleanXFRMBut(keep); err == nil {
			d.k, err = newLinuxXFRM()
		}
		return err
	})
	k := d.k
	d.t.Cleanup(func() { k.Close() })
	time.Sleep(200 * time.Millisecond) // a slow start
	e := newIKEEngine(ikeEnv{Now: func() time.Time { return time.Now().Add(time.Duration(d.clock.Load())) }, Rand: rand.Reader, Kernel: cmapNSKernel{k, d},
		Local: func(*ikeConnConf) (netip.Addr, error) { return d.addr, nil },
		Send: func(p ikePacket) {
			p = ikePacket{Local: p.Remote, Remote: p.Local, Data: bytes.Clone(p.Data)}
			go func() {
				if to := d.peer.engine(); to != nil && len(p.Data) > 0 {
					to.Input(p)
				}
			}()
		},
		Log: slog.New(slog.NewTextHandler(&d.log, nil))})
	g := ikeGlobals{CookieAt: 100, FragSize: 1200}
	if h == nil {
		e.Configure(conns, g)
		e.ConfigureMaps(maps)
	} else {
		if err := k.seedCryptoMaps(); err != nil {
			d.t.Fatal(err)
		}
		e.mu.Lock()
		e.takeOver(h, conns, g, maps)
		e.mu.Unlock()
	}
	d.setEngine(e)
}

// live replaces the process by one that gets its handover.
func (d *cmapKEnd) live(text string) {
	d.t.Helper()
	e := d.engine()
	d.setEngine(nil)
	e.mu.Lock() // for good
	b, err := json.Marshal(e.handOver())
	h := &liveIKE{}
	if err == nil {
		err = json.Unmarshal(b, h)
	}
	if err != nil {
		d.t.Fatal(err)
	}
	d.startWith(text, h)
}

// spis are the SAs that the kernel has.
func (d *cmapKEnd) spis() string {
	out, _ := exec.Command("sh", "-c", "ip -n "+d.ns+" xfrm state | grep -o 'spi 0x[0-9a-f]*' | grep -v 0x00000000 | sort").Output()
	return string(out)
}

func (d *cmapKEnd) nft(script string) error {
	cmd := exec.Command("ip", "netns", "exec", d.ns, "nft", "-f", "-")
	cmd.Stdin = strings.NewReader(script)
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("%v: %s", err, out)
	}
	return nil
}

func (d *cmapKEnd) compile(text string) ([]cmapConf, []ikeConnConf) {
	d.t.Helper()
	c, err := cmapParse(text)
	if err != nil {
		d.t.Fatalf("%v\n%s", err, text)
	}
	maps, _, err := cryptoMaps(c)
	conns, err2 := ipsecConns(c)
	if err != nil || err2 != nil || len(maps) == 0 {
		d.t.Fatal(err, err2, len(maps))
	}
	return maps, conns
}

// configure changes the running gateway, in the order of the units.
func (d *cmapKEnd) configure(text string) {
	d.t.Helper()
	maps, conns := d.compile(text)
	if err := d.shield.set(maps, []netip.Addr{d.addr}); err != nil {
		d.t.Fatal(err)
	}
	e := d.engine()
	e.Configure(conns, e.glob)
	e.ConfigureMaps(maps)
}

// watch looks at what leaves the gateway.
func (d *cmapKEnd) watch(ctx context.Context, wg *sync.WaitGroup) {
	inGRENetns(d.t, d.ns, func() error {
		fd, err := syscall.Socket(syscall.AF_PACKET, syscall.SOCK_DGRAM|syscall.SOCK_CLOEXEC, 0x0300) // ETH_P_ALL
		if err != nil {
			return err
		}
		i, err := net.InterfaceByName("eth0")
		if err != nil {
			return err
		}
		_ = syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_RCVBUF, 4<<20)
		_ = syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &syscall.Timeval{Usec: 100000})
		if err := syscall.Bind(fd, &syscall.SockaddrLinklayer{Protocol: 0x0300, Ifindex: i.Index}); err != nil {
			return err
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer syscall.Close(fd)
			b := make([]byte, 2048)
			seqs := map[[8]byte]bool{}
			for ctx.Err() == nil {
				n, from, _ := syscall.Recvfrom(fd, b, 0)
				if ll, ok := from.(*syscall.SockaddrLinklayer); n < 40 || !ok || ll.Pkttype != syscall.PACKET_OUTGOING {
					continue // decrypted packets appear again as received ones
				}
				var src netip.Addr
				proto := b[9]
				switch b[0] >> 4 {
				case 4:
					src = netip.AddrFrom4([4]byte(b[12:16]))
				case 6:
					src, proto = netip.AddrFrom16([16]byte(b[8:24])), b[6]
				}
				switch {
				case d.lan.Contains(src):
					d.clear.Add(1)
					s := fmt.Sprintf("%x", b[:min(n, 60)])
					d.sample.CompareAndSwap(nil, &s)
				case proto == protoESP:
					d.esp.Add(1)
					at := 40
					if b[0]>>4 == 4 {
						if at = 20; binary.BigEndian.Uint16(b[6:])&0x1fff != 0 {
							continue // a later fragment
						}
					}
					if id := [8]byte(b[at:]); seqs[id] {
						d.reused.Add(1)
					} else {
						seqs[id] = true
					}
				}
			}
		}()
		return nil
	})
}

// cmapBlast sends to a host behind the other gateway until ctx ends, some of it in fragments.
func cmapBlast(t *testing.T, ctx context.Context, wg *sync.WaitGroup, ns string, from, to netip.Addr) {
	var c *net.UDPConn
	inGRENetns(t, ns, func() (err error) {
		c, err = net.ListenUDP("udp", net.UDPAddrFromAddrPort(netip.AddrPortFrom(from, 0)))
		return err
	})
	wg.Add(1)
	go func() {
		defer wg.Done()
		defer c.Close()
		for i := 0; ctx.Err() == nil; i++ {
			size := 100
			if i%10 == 9 {
				size = 3000
			}
			_ = c.SetWriteDeadline(time.Now().Add(50 * time.Millisecond))
			_, _ = c.WriteToUDPAddrPort(make([]byte, size), netip.AddrPortFrom(to, 9999))
			time.Sleep(3 * time.Millisecond)
		}
	}()
}

func cmapCount(t *testing.T, ctx context.Context, wg *sync.WaitGroup, ns string, at netip.Addr, n *atomic.Int64) {
	var c *net.UDPConn
	inGRENetns(t, ns, func() (err error) {
		c, err = net.ListenUDP("udp", net.UDPAddrFromAddrPort(netip.AddrPortFrom(at, 9999)))
		return err
	})
	wg.Add(1)
	go func() {
		defer wg.Done()
		defer c.Close()
		b := make([]byte, 4096)
		for ctx.Err() == nil {
			_ = c.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
			if _, _, err := c.ReadFromUDPAddrPort(b); err == nil {
				n.Add(1)
			}
		}
	}()
}

func cmapKernelReady(t *testing.T) {
	t.Helper()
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
	for _, p := range []string{"ip", "nft"} {
		if _, err := exec.LookPath(p); err != nil {
			skip(err)
		}
	}
	if out, err := exec.Command("ip", "netns", "add", "cm-try").CombinedOutput(); err != nil {
		skip("no namespaces: ", string(out))
	}
	_ = exec.Command("ip", "netns", "del", "cm-try").Run()
}

func TestCMapKernel(t *testing.T) {
	cmapKernelReady(t)
	for _, v6 := range []bool{false, true} {
		t.Run(map[bool]string{false: "IPv4", true: "IPv6"}[v6], func(t *testing.T) { testCMapKernel(t, v6) })
	}
}

func testCMapKernel(t *testing.T, v6 bool) {
	at := netip.MustParseAddr
	wan := []netip.Addr{at("192.0.2.1"), at("192.0.2.2")}
	lan := []netip.Prefix{netip.MustParsePrefix("10.1.0.0/16"), netip.MustParsePrefix("10.2.0.0/16")}
	bits, wanBits, any := 24, 24, "0.0.0.0 0.0.0.0"
	if v6 {
		wan = []netip.Addr{at("2001:db8:f::1"), at("2001:db8:f::2")}
		lan = []netip.Prefix{netip.MustParsePrefix("2001:db8:1::/48"), netip.MustParsePrefix("2001:db8:2::/48")}
		bits, wanBits, any = 64, 64, "::/0"
	}
	host := func(i int, n byte) netip.Addr {
		b := lan[i].Addr().AsSlice()
		b[len(b)-1] = n
		a, _ := netip.AddrFromSlice(b)
		return a
	}
	// text is the configuration of gateway i; fine: the same networks in another way
	text := func(i int, fine bool) string {
		acl := func(from, to netip.Prefix) string {
			if v6 {
				return fmt.Sprintf(" permit ipv6 %s %s\n", from, to)
			}
			side := func(p netip.Prefix) string {
				var m [4]byte
				binary.BigEndian.PutUint32(m[:], ^uint32(0)>>p.Bits())
				return p.Addr().String() + " " + netip.AddrFrom4(m).String()
			}
			return fmt.Sprintf(" permit ip %s %s\n", side(from), side(to))
		}
		rules := acl(lan[i], lan[1-i])
		if fine {
			half := func(p netip.Prefix) netip.Prefix { return netip.PrefixFrom(p.Addr(), p.Bits()+1) }
			rules = acl(half(lan[i]), half(lan[1-i])) + rules
		}
		s := "ip access-list extended TO\n" + rules
		if v6 {
			s = "ipv6 access-list TO\n" + rules
		}
		s += strings.ReplaceAll(cmapTestIKE, "0.0.0.0 0.0.0.0", any)
		s += "crypto map " + map[bool]string{true: "ipv6 "}[v6] + "M 10 ipsec-isakmp\n match address TO\n set peer " + wan[1-i].String() + "\n set ikev2-profile P\ninterface eth0\n"
		if v6 {
			return s + fmt.Sprintf(" ipv6 address %s/%d\n ipv6 crypto map M\n", wan[i], wanBits)
		}
		return s + fmt.Sprintf(" ip address %s 255.255.255.0\n crypto map M\n", wan[i])
	}

	names := []string{"cm-a", "cm-b", "cm-ha", "cm-hb"}
	down := func() {
		for _, n := range names {
			_ = exec.Command("ip", "netns", "del", n).Run()
		}
	}
	down()
	t.Cleanup(down)
	for _, n := range names {
		ipCmds(t, "netns add "+n+"\n-n "+n+" link set lo up")
	}
	ipCmds(t, "-n cm-a link add eth0 type veth peer name eth0 netns cm-b")
	clock := &atomic.Int64{}
	ends := make([]*cmapKEnd, 2)
	for i, gw := range names[:2] {
		h := names[2+i]
		if out, err := exec.Command("ip", "netns", "exec", gw, "sh", "-c", "echo 1 > /proc/sys/net/ipv4/ip_forward; echo 1 > /proc/sys/net/ipv6/conf/all/forwarding").CombinedOutput(); err != nil {
			t.Fatal(string(out))
		}
		nodad := map[bool]string{true: " nodad"}[v6]
		ipCmds(t, fmt.Sprintf(`-n %[1]s link add lan0 type veth peer name lan0 netns %[2]s
-n %[1]s addr add %[3]s/%[4]d dev lan0%[7]s
-n %[2]s addr add %[5]s/%[4]d dev lan0%[7]s
-n %[1]s addr add %[6]s/%[8]d dev eth0%[7]s
-n %[1]s link set lan0 up
-n %[2]s link set lan0 up mtu 1400
-n %[1]s link set eth0 up`, gw, h, host(i, 1), bits, host(i, 2), wan[i], nodad, wanBits))
		ends[i] = &cmapKEnd{t: t, ns: gw, addr: wan[i], lan: lan[i], clock: clock}
	}
	for i, gw := range names[:2] {
		fam := map[bool]string{true: "-6 "}[v6]
		ipCmds(t, fmt.Sprintf("-n %s %sroute add %s via %s\n-n %s %sroute add default via %s", gw, fam, lan[1-i], wan[1-i], names[2+i], fam, host(i, 1)))
	}
	a, b := ends[0], ends[1]
	a.peer, b.peer = b, a

	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	t.Cleanup(func() { cancel(); wg.Wait() })
	dump := func() string {
		out, _ := exec.Command("sh", "-c", "for n in cm-a cm-b; do echo == $n; ip -n $n xfrm policy; ip -n $n -s xfrm state | grep -v 'enc\\|auth\\|aead'; ip netns exec $n grep -v ' 0$' /proc/net/xfrm_stat; ip netns exec $n nft list ruleset; done").CombinedOutput()
		return fmt.Sprintf("%s\n== log a\n%s\n== log b\n%s", out, a.log.String(), b.log.String())
	}
	quiet := func(stage string) {
		t.Helper()
		for _, d := range ends {
			if n := d.clear.Load(); n != 0 {
				t.Fatalf("%s: %d packets left %s in clear, the first %s\n%s", stage, n, d.ns, *d.sample.Load(), dump())
			}
			if n := d.reused.Load(); n != 0 {
				t.Fatalf("%s: %s sent %d sequence numbers twice", stage, d.ns, n)
			}
		}
		t.Logf("%s: nothing in clear; ESP %d and %d, delivered %d and %d", stage, a.esp.Load(), b.esp.Load(), b.got.Load(), a.got.Load())
	}
	flows := func(stage string) {
		t.Helper()
		x, y := a.got.Load(), b.got.Load()
		for end := time.Now().Add(20 * time.Second); a.got.Load() < x+50 || b.got.Load() < y+50; time.Sleep(20 * time.Millisecond) {
			if time.Now().After(end) {
				t.Fatalf("%s: nothing arrives\n%s", stage, dump())
			}
		}
		quiet(stage)
	}

	// before the daemon has read its keys: the shield alone
	for i, d := range ends {
		d.shield = &cmapShield{load: d.nft}
		maps, _ := d.compile(text(i, false))
		if err := d.shield.set(maps, []netip.Addr{d.addr}); err != nil {
			t.Fatal(err)
		}
		d.watch(ctx, &wg)
		cmapCount(t, ctx, &wg, names[2+i], host(i, 2), &d.got)
	}
	for i := range ends {
		cmapBlast(t, ctx, &wg, names[2+i], host(i, 2), host(1-i, 2)) // forwarded
		cmapBlast(t, ctx, &wg, names[i], host(i, 1), host(1-i, 2))   // the gateway's own
	}
	time.Sleep(500 * time.Millisecond)
	quiet("the shield alone")
	if a.got.Load()+b.got.Load() != 0 {
		t.Fatal("something arrived without IPsec")
	}

	for _, d := range ends {
		wg.Add(2)
		go func() { // a slow daemon
			defer wg.Done()
			for ctx.Err() == nil {
				if e := d.engine(); e != nil {
					e.Tick()
				}
				time.Sleep(50 * time.Millisecond)
			}
		}()
		go func() {
			defer wg.Done()
			inGRENetns(t, d.ns, func() error {
				return ipsecAcquires(ctx, func(reqid uint32, k cmapPkt) {
					if e := d.engine(); e != nil {
						e.Acquire(reqid, k)
					}
				})
			})
		}()
	}
	a.start(text(0, false))
	time.Sleep(300 * time.Millisecond)
	quiet("one end runs")
	b.start(text(1, false))
	flows("start")

	for range 3 {
		a.engine().Clear("", false)
		flows("clear crypto")
	}
	a.configure(text(0, true))
	b.configure(text(1, true))
	flows("policy change")
	a.configure(text(0, false))
	flows("policy change of one end")
	b.configure(text(1, false))
	flows("policy change of the other")

	for i := range 6 { // "reload live", of either end: the same SAs go on
		d, n := ends[i%2], i%2
		was := ""
		for range 20 { // what the steps before left ends
			now := d.spis()
			if now == was {
				break
			}
			was = now
			time.Sleep(2 * time.Second)
		}
		d.live(text(n, false))
		if now := d.spis(); was == "" || now != was {
			t.Fatalf("live %d: the SAs were\n%s\nand are\n%s\n%s", i, was, now, dump())
		}
		flows("reload live")
	}
	a.engine().Clear("", false) // and can be replaced
	flows("clear crypto after it")
	a.live(text(0, true))
	flows("reload live into another policy")
	a.live(text(0, false))
	flows("and back")
	b.live(text(1, false))

	// a handover that does not fit: nothing in clear, and a new negotiation
	e0 := a.engine()
	a.setEngine(nil)
	e0.mu.Lock()
	h0 := e0.handOver()
	for i := range h0.Conns {
		h0.Conns[i].Key = []byte("other")
	}
	a.startWith(text(0, false), h0)
	flows("reload live with a handover that does not fit")

	a.setEngine(nil) // a crash: the kernel goes on with what it has
	time.Sleep(300 * time.Millisecond)
	a.start(text(0, false))
	flows("restart after a crash")

	e := a.engine() // "service bgprouter restart": the SAs go, the policies stay
	a.setEngine(nil)
	e.Shutdown()
	time.Sleep(500 * time.Millisecond)
	quiet("stopped for a restart")
	a.start(text(0, false))
	flows("restart")

	b.setEngine(nil) // the peer is gone, and its kernel too: ESP from it would be a sign of life
	ipCmds(t, "-n cm-b xfrm state flush")
	for end := time.Now().Add(20 * time.Second); ; time.Sleep(50 * time.Millisecond) {
		clock.Add(int64(3 * time.Second))
		up := false
		st, _ := a.engine().Status()
		for _, s := range st {
			up = up || s.Up
		}
		if !up {
			break
		}
		if time.Now().After(end) {
			t.Fatalf("the peer is still believed\n%s", dump())
		}
	}
	time.Sleep(500 * time.Millisecond)
	quiet("peer lost")
	b.start(text(1, false))
	flows("peer back")

	// the interface goes down and up, as with another cable
	ipCmds(t, "-n cm-a link set eth0 down\n-n cm-a link set eth0 up")
	if v6 {
		ipCmds(t, fmt.Sprintf("-n cm-a addr replace %s/%d dev eth0 nodad", wan[0], wanBits))
	}
	ipCmds(t, fmt.Sprintf("-n cm-a %sroute replace %s via %s", map[bool]string{true: "-6 "}[v6], lan[1], wan[1]))
	flows("link down and up")

	// and this test does see packets in clear: take the map off
	e = a.engine()
	a.setEngine(nil)
	e.Shutdown()
	if err := e.dropMaps(); err != nil {
		t.Fatal(err)
	}
	quiet("without policies, the shield alone")
	if err := a.nft(cmapNftClear); err != nil {
		t.Fatal(err)
	}
	time.Sleep(500 * time.Millisecond)
	if a.clear.Load() == 0 {
		t.Error("this test would not see packets in clear")
	}
	if b.got.Load() == 0 || b.clear.Load() != 0 {
		t.Error("the other end sent in clear")
	}
}

// An SA that moves goes on where it was.
func TestMobikeKernel(t *testing.T) {
	cmapKernelReady(t)
	_ = exec.Command("ip", "netns", "del", "mob-a").Run()
	ipCmds(t, "netns add mob-a")
	t.Cleanup(func() { _ = exec.Command("ip", "netns", "del", "mob-a").Run() })
	var k *linuxXFRM
	inGRENetns(t, "mob-a", func() (err error) { k, err = newLinuxXFRM(); return err })
	defer k.Close()
	at := netip.MustParseAddr
	router, old, next := at("192.0.2.1"), at("198.51.100.7"), at("203.0.113.9")
	for _, window := range []int{0, 32, 1024} {
		for _, in := range []bool{true, false} {
			sa := espSA{Tunnel: "Virtual-Access1", IfID: 0x42000007, Reqid: 7, In: in, Src: router, Dst: old, SPI: 0x1234, Suite: ikeSuite{Encr: ikeEncr{encrAESGCM, 256}},
				Encr: bytes.Repeat([]byte{9}, 36), V4: true, Replay: window, Life: time.Hour, Encap: true, SPort: 4500, DPort: 40001}
			if in {
				sa.Src, sa.Dst, sa.SPort, sa.DPort = old, router, 40001, 4500
			}
			if err := k.AddSA(sa); err != nil {
				t.Fatal(err)
			}
			read := func(s espSA) *espCarry {
				t.Helper()
				b, err := k.nl.query(xfrmGetSA, xfrmSAID(s.Dst, s.SPI))
				if err != nil {
					t.Fatal(err)
				}
				c, err := xfrmCarry(b, true) // as it is
				if err != nil {
					t.Fatal(err)
				}
				return c
			}
			// as if it had been in use: the kernel gives back what it was given
			was := read(sa)
			for i := range was.replay {
				if was.replayType != xfrmaReplayESN || i >= 4 && i < 20 || i >= 24 {
					was.replay[i] = byte(i%7) + 1
				}
			}
			if was.replayType == xfrmaReplayESN {
				clear(was.replay[12:20]) // the high halves, without ESN
			}
			binary.NativeEndian.PutUint64(was.used, 123456)
			binary.NativeEndian.PutUint64(was.used[8:], 789)
			if err := k.DelSA(sa.Dst, sa.SPI); err != nil {
				t.Fatal(err)
			}
			sa.carry = was
			if err := k.AddSA(sa); err != nil {
				t.Fatal(err)
			}
			to := sa
			to.carry = nil
			if in {
				to.Src, to.SPort = next, 51000
			} else {
				to.Dst, to.DPort = next, 51000
			}
			if err := k.MoveSA(sa.Dst, sa.SPI, to); err != nil {
				t.Fatal(err)
			}
			got := read(to)
			if !in {
				o := map[uint16]int{xfrmaReplayVal: 0, xfrmaReplayESN: 4}[was.replayType]
				binary.NativeEndian.PutUint32(was.replay[o:], binary.NativeEndian.Uint32(was.replay[o:])+espSkip)
			}
			if got.replayType != was.replayType || !bytes.Equal(got.replay, was.replay) {
				t.Errorf("window %d in %v: replay state %x, was %x", window, in, got.replay, was.replay)
			}
			if u, err := k.Usage(to.Dst, to.SPI); err != nil || u.Bytes != 123456 || u.Packets != 789 || !bytes.Equal(got.used[16:24], was.used[16:24]) {
				t.Errorf("usage %+v %v, times %x and %x", u, err, got.used[16:], was.used[16:])
			}
			out, _ := exec.Command("ip", "-n", "mob-a", "xfrm", "state").CombinedOutput()
			if s := string(out); strings.Count(s, "proto esp") != 1 || !strings.Contains(s, next.String()) || !strings.Contains(s, "51000") || strings.Contains(s, old.String()) {
				t.Errorf("states:\n%s", s)
			}
			if err := k.DelSA(to.Dst, to.SPI); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := k.MoveSA(old, 0x9999, espSA{Dst: next, SPI: 0x9999}); err == nil {
		t.Error("an SA that is not there was moved")
	}
}
