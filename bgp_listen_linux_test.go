//go:build linux

package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// These tests need root, iproute2 and a kernel with VRF devices and TCP MD5:
//
//	docker run --rm --privileged -v "$PWD:/src" -w /src IMAGE \
//	  env KEYS_KERNEL=1 go test -count=1 -run TestBGPKeys .
//
// where IMAGE is golang:1.24 with iproute2 installed. KEYS_KERNEL=1 makes a missing
// requirement a failure instead of a skip.

// keyNet gives the default table, VRF red and VRF blue each a link to a network
// namespace of its own. All three links carry the same addresses: the router is
// 192.0.2.1 and 2001:db8:9::1, the neighbor .2 and ::2 (and .3, ::3). Only red's link
// also has 198.51.100.0/24.
func keyNet(t *testing.T) {
	t.Helper()
	skip := func(why ...any) {
		t.Helper()
		if os.Getenv("KEYS_KERNEL") != "" {
			t.Fatal(why...)
		}
		t.Skip(why...)
	}
	if os.Geteuid() != 0 {
		skip("needs root")
	}
	if _, err := exec.LookPath("ip"); err != nil {
		skip(err)
	}
	keyNetDown()
	t.Cleanup(keyNetDown)
	if out, err := exec.Command("ip", "link", "add", "kred", "type", "vrf", "table", "7101").CombinedOutput(); err != nil {
		skip("no VRF devices: ", string(out))
	}
	ipCmds(t, `link add kblue type vrf table 7102
link set kred up
link set kblue up`)
	for _, l := range []string{"def", "red", "blue"} {
		ipCmds(t, strings.ReplaceAll(`netns add kn-X
link add kr-X type veth peer name eth0 netns kn-X`, "X", l))
		if l != "def" {
			ipCmds(t, "link set kr-"+l+" master k"+l)
		}
		ipCmds(t, strings.ReplaceAll(`addr add 192.0.2.1/24 dev kr-X
addr add 2001:db8:9::1/64 dev kr-X nodad
link set kr-X up
-n kn-X addr add 192.0.2.2/24 dev eth0
-n kn-X addr add 192.0.2.3/24 dev eth0
-n kn-X addr add 2001:db8:9::2/64 dev eth0 nodad
-n kn-X addr add 2001:db8:9::3/64 dev eth0 nodad
-n kn-X link set lo up
-n kn-X link set eth0 up`, "X", l))
	}
	ipCmds(t, `addr add 198.51.100.1/24 dev kr-red
-n kn-red addr add 198.51.100.2/24 dev eth0`)
	for _, k := range []string{"net/ipv4/tcp_l3mdev_accept", "net/ipv4/udp_l3mdev_accept"} {
		if err := writeSysctl(k, "1"); err != nil {
			skip(err)
		}
	}
}

func keyNetDown() {
	for _, a := range []string{"link del kr-def", "link del kr-red", "link del kr-blue", "link del kred", "link del kblue",
		"netns del kn-def", "netns del kn-red", "netns del kn-blue"} {
		exec.Command("ip", strings.Fields(a)...).Run()
	}
}

func ipCmds(t *testing.T, cmds string) {
	t.Helper()
	for _, l := range strings.Split(cmds, "\n") {
		if out, err := exec.Command("ip", strings.Fields(l)...).CombinedOutput(); err != nil {
			t.Fatalf("ip %s: %v: %s", l, err, out)
		}
	}
}

// inNetns runs f on a thread in a network namespace; sockets f opens stay in it.
func inNetns(t *testing.T, ns string, f func()) {
	t.Helper()
	h, err := os.Open("/run/netns/" + ns)
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	done := make(chan error)
	go func() {
		runtime.LockOSThread() // never unlocked: the thread ends with the goroutine
		if err := syscallSetns(h.Fd()); err != nil {
			done <- err
			return
		}
		f()
		done <- nil
	}()
	if err := <-done; err != nil {
		t.Fatal("setns: ", err)
	}
}

func syscallSetns(fd uintptr) error {
	nr := map[string]uintptr{"amd64": 308, "arm64": 268}[runtime.GOARCH]
	if _, _, e := syscall.RawSyscall(nr, fd, syscall.CLONE_NEWNET, 0); e != 0 {
		return e
	}
	return nil
}

type keyDial struct {
	from     string // "def", "red", "blue"
	src      string // address; the router's follows its family
	password string
	ao       *TCPAOConfig
}

func (d keyDial) router() netip.Addr {
	if pfx("198.51.100.0/24").Contains(ip(d.src)) {
		return ip("198.51.100.1")
	}
	if ip(d.src).IsLinkLocalUnicast() {
		return ip("fe80::1")
	}
	if ip(d.src).Is4() {
		return ip("192.0.2.1")
	}
	return ip("2001:db8:9::1")
}

func (d keyDial) dial(t *testing.T) (c net.Conn, err error) {
	t.Helper()
	inNetns(t, "kn-"+d.from, func() {
		to := d.router()
		if to.IsLinkLocalUnicast() {
			ifc, err := net.InterfaceByName("eth0")
			if err != nil {
				t.Error(err)
				return
			}
			to = to.WithZone(strconv.Itoa(ifc.Index))
		}
		nd := net.Dialer{Timeout: 2500 * time.Millisecond, LocalAddr: &net.TCPAddr{IP: ip(d.src).AsSlice(), Zone: to.Zone()},
			Control: bgpDialControl("", d.router(), d.password, 0, 0, d.ao)}
		nd.SetMultipathTCP(false)
		c, err = nd.Dial("tcp", netip.AddrPortFrom(to, 179).String())
	})
	return c, err
}

// result says how far a connection got: "open" when the router sent its OPEN (the
// session was accepted), "closed" when it only completed the TCP handshake, "refused"
// or "dropped" (no answer: what a missing or wrong signature gives).
func (d keyDial) result(t *testing.T) string {
	t.Helper()
	c, err := d.dial(t)
	if err != nil {
		if errors.Is(err, syscall.ECONNREFUSED) {
			return "refused"
		}
		var ne net.Error
		if errors.As(err, &ne) && ne.Timeout() {
			return "dropped"
		}
		return err.Error()
	}
	defer c.Close()
	return readOpen(c)
}

func readOpen(c net.Conn) string {
	c.SetReadDeadline(time.Now().Add(3 * time.Second))
	b := make([]byte, 19)
	if _, err := io.ReadFull(c, b); err != nil {
		return "closed"
	}
	if b[18] == 1 {
		return "open"
	}
	return fmt.Sprintf("message type %d", b[18])
}

func (d keyDial) want(t *testing.T, want string) {
	t.Helper()
	if got := d.result(t); got != want {
		key := "no key"
		if d.password != "" {
			key = "password " + d.password
		}
		if d.ao != nil {
			key = "TCP-AO " + d.ao.Key
		}
		t.Errorf("%s from %s with %s: %s, want %s", d.src, d.from, key, got, want)
	}
}

// keyRouter runs a default BGP instance and one in each VRF, with these neighbors.
type keyRouter struct {
	def  *BGP
	vrf  map[string]*BGP
	cfgs map[string]*BGPConfig
}

func startKeyRouter(t *testing.T, cfgs map[string]*BGPConfig) *keyRouter {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	r := &keyRouter{vrf: map[string]*BGP{}, cfgs: cfgs}
	done := make(chan struct{}, 3)
	run := func(b *BGP) {
		go func() {
			if err := b.Run(ctx); err != nil {
				t.Error(err)
			}
			done <- struct{}{}
		}()
	}
	g := cfgs["def"]
	if g == nil {
		g = &BGPConfig{}
	}
	mk := func(c *BGPConfig) *BGP {
		c.ASN, c.HoldTime, c.ConnectRetry = 65001, 90, 1
		b, err := newBGP(c, ip("192.0.2.1"), loopRIB())
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	g.Listen = ":179"
	r.def = mk(g)
	m := newVRFs(r.def, nil, nil, netip.Addr{})
	for _, name := range []string{"red", "blue"} {
		if c := cfgs[name]; c != nil {
			b := mk(c)
			b.vrf, b.listenVia = "k"+name, r.def
			m.add(&VRF{name: "k" + name, p: &vrfParams{}, mrib: b.mrib, bgp: b})
			r.vrf[name] = b
		}
	}
	run(r.def)
	for _, b := range r.vrf {
		run(b)
	}
	t.Cleanup(func() {
		cancel()
		for range 1 + len(r.vrf) {
			<-done
		}
	})
	time.Sleep(1500 * time.Millisecond) // listeners and keys
	return r
}

func keyNbr(addr, password string) NeighborConfig {
	return NeighborConfig{Address: addr, RemoteAS: 65002, Passive: true, Password: password, Families: []string{"ipv4", "ipv6"}}
}

// A VRF neighbor's password protects the connections the neighbor opens, not only
// those this router opens.
func TestBGPKeysVRFInbound(t *testing.T) {
	keyNet(t)
	startKeyRouter(t, map[string]*BGPConfig{"red": {Neighbors: []NeighborConfig{
		keyNbr("192.0.2.2", "red-key"), keyNbr("2001:db8:9::2", "red-key6"), keyNbr("192.0.2.3", ""), keyNbr("198.51.100.2", "k")}}})
	keyDial{from: "red", src: "198.51.100.2"}.want(t, "dropped")
	keyDial{from: "red", src: "198.51.100.2", password: "k"}.want(t, "open")
	keyDial{from: "red", src: "192.0.2.2"}.want(t, "dropped")
	keyDial{from: "red", src: "192.0.2.2", password: "wrong"}.want(t, "dropped")
	keyDial{from: "red", src: "192.0.2.2", password: "red-key"}.want(t, "open")
	keyDial{from: "red", src: "2001:db8:9::2"}.want(t, "dropped")
	keyDial{from: "red", src: "2001:db8:9::2", password: "red-key6"}.want(t, "open")
	keyDial{from: "red", src: "192.0.2.3"}.want(t, "open")
}

// keyKinds runs a test with MD5 passwords and, where the kernel has it, TCP-AO. mk makes a
// neighbor with a key, by its name; sign makes the neighbor's side.
func keyKinds(t *testing.T, f func(t *testing.T, mk func(addr, key string) NeighborConfig, sign func(d keyDial, key string) keyDial)) {
	t.Run("md5", func(t *testing.T) {
		f(t, keyNbr, func(d keyDial, key string) keyDial { d.password = key; return d })
	})
	t.Run("ao", func(t *testing.T) {
		keyNet(t)
		ln, err := listenBGP(context.Background(), "127.0.0.1:0", "", false, false, nil) // not MPTCP
		if err != nil {
			t.Fatal(err)
		}
		err = listenerAO(ln, ip("127.0.0.2"), &TCPAOConfig{"hmac-sha-1-96", 1, 2, "k"}, false)
		ln.Close()
		if err != nil {
			if os.Getenv("AO_KERNEL") != "" {
				t.Fatal(err)
			}
			t.Skip("no TCP-AO: ", err)
		}
		f(t, func(addr, key string) NeighborConfig {
			n := keyNbr(addr, "")
			if key != "" {
				n.TCPAO = &TCPAOConfig{"hmac-sha-1-96", 1, 2, key}
			}
			return n
		}, func(d keyDial, key string) keyDial {
			d.ao = &TCPAOConfig{"hmac-sha-1-96", 2, 1, key}
			return d
		})
	})
}

// One address is a different neighbor, with another key, in the default table and in each
// VRF.
func TestBGPKeysPerVRF(t *testing.T) {
	keyKinds(t, func(t *testing.T, mk func(string, string) NeighborConfig, sign func(keyDial, string) keyDial) {
		keyNet(t)
		cfgs := map[string]*BGPConfig{}
		for _, v := range []string{"def", "red", "blue"} {
			cfgs[v] = &BGPConfig{Neighbors: []NeighborConfig{mk("192.0.2.2", v+"-4"), mk("2001:db8:9::2", v+"-6")}}
		}
		cfgs["blue"].Neighbors = append(cfgs["blue"].Neighbors, mk("192.0.2.3", ""))
		cfgs["red"].Neighbors = append(cfgs["red"].Neighbors, mk("192.0.2.3", "red-3"))
		r := startKeyRouter(t, cfgs)
		for _, v := range []string{"def", "red", "blue"} {
			for _, a := range [][2]string{{"192.0.2.2", "-4"}, {"2001:db8:9::2", "-6"}} {
				d := keyDial{from: v, src: a[0]}
				d.want(t, "dropped")
				sign(d, map[string]string{"def": "red", "red": "blue", "blue": "def"}[v]+a[1]).want(t, "dropped")
				sign(d, v+a[1]).want(t, "open")
			}
		}
		keyDial{from: "blue", src: "192.0.2.3"}.want(t, "open")
		keyDial{from: "red", src: "192.0.2.3"}.want(t, "dropped")
		keyDial{from: "def", src: "192.0.2.3"}.want(t, "closed") // not configured there
		for _, b := range []*BGP{r.def, r.vrf["red"], r.vrf["blue"]} {
			for _, st := range b.NeighborStatus() {
				if st.InboundRefused != "" {
					t.Errorf("%s %s: %s", b.vrf, st.Address, st.InboundRefused)
				}
			}
		}
	})
}

func TestBGPKeysListenRange(t *testing.T) {
	keyKinds(t, func(t *testing.T, mk func(string, string) NeighborConfig, sign func(keyDial, string) keyDial) {
		keyNet(t)
		grp := mk("", "range")
		grp.Passive = false
		mkCfg := func(g NeighborConfig) *BGPConfig {
			return &BGPConfig{Neighbors: []NeighborConfig{mk("192.0.2.3", "")}, PeerGroups: map[string]NeighborConfig{"G": g},
				ListenRanges: []ListenRange{{Prefix: "192.0.2.0/24", PeerGroup: "G"}, {Prefix: "2001:db8:9::/64", PeerGroup: "G"}}}
		}
		r := startKeyRouter(t, map[string]*BGPConfig{"def": mkCfg(grp)})
		for _, a := range []string{"192.0.2.2", "2001:db8:9::2"} {
			d := keyDial{from: "def", src: a}
			d.want(t, "dropped")
			sign(d, "wrong").want(t, "dropped")
			if r.def.peerAt(ip(a)) != nil {
				t.Error("an unsigned connection made a neighbor")
			}
			sign(d, "range").want(t, "open")
		}
		keyDial{from: "def", src: "192.0.2.3"}.want(t, "open") // the static neighbor has no key

		grp2 := mk("", "range2")
		grp2.Passive = false
		reconfigureKeys(t, r.def, mkCfg(grp2))
		d := keyDial{from: "def", src: "192.0.2.2"}
		sign(d, "range").want(t, "dropped")
		sign(d, "range2").want(t, "open")
	})
}

func reconfigureKeys(t *testing.T, b *BGP, c *BGPConfig) {
	t.Helper()
	c.ASN, c.HoldTime, c.ConnectRetry, c.Listen = b.cfg.ASN, b.cfg.HoldTime, b.cfg.ConnectRetry, b.cfg.Listen
	if err := b.reconfigure(c, nil, false); err != nil {
		t.Fatal(err)
	}
	time.Sleep(1200 * time.Millisecond) // right after a change a connection may be refused
}

// Keys follow the configuration of a running router.
func TestBGPKeysLiveChange(t *testing.T) {
	keyKinds(t, func(t *testing.T, mk func(string, string) NeighborConfig, sign func(keyDial, string) keyDial) {
		keyNet(t)
		cfg := func(keys ...string) *BGPConfig {
			c := &BGPConfig{}
			for i, k := range keys {
				if k != "gone" {
					c.Neighbors = append(c.Neighbors, mk([]string{"192.0.2.2", "192.0.2.3"}[i], k))
				}
			}
			return c
		}
		r := startKeyRouter(t, map[string]*BGPConfig{"def": cfg("a", "z"), "red": cfg("b", "z")})
		for v, b := range map[string]*BGP{"def": r.def, "red": r.vrf["red"]} {
			d := keyDial{from: v, src: "192.0.2.2"}
			reconfigureKeys(t, b, cfg("new", "z"))
			sign(d, map[string]string{"def": "a", "red": "b"}[v]).want(t, "dropped")
			sign(d, "new").want(t, "open")
			reconfigureKeys(t, b, cfg("", "z")) // password removed
			d.want(t, "open")
			reconfigureKeys(t, b, cfg("gone", "z")) // neighbor removed: its key too
			d.want(t, "closed")
			reconfigureKeys(t, b, cfg("back", "z"))
			d.want(t, "dropped")
			sign(d, "back").want(t, "open")
			sign(keyDial{from: v, src: "192.0.2.3"}, "z").want(t, "open") // never touched
		}
	})
}

// A VRF device that is created again has a new index; the old socket hears nothing more.
func TestBGPKeysVRFRecreated(t *testing.T) {
	keyNet(t)
	r := startKeyRouter(t, map[string]*BGPConfig{"red": {Neighbors: []NeighborConfig{keyNbr("192.0.2.2", "k")}}})
	d := keyDial{from: "red", src: "192.0.2.2", password: "k"}
	d.want(t, "open")
	ipCmds(t, "link del kred")
	waitFor(t, 5*time.Second, "the reason", func() bool {
		return strings.Contains(r.vrf["red"].NeighborStatus()[0].InboundRefused, "does not exist")
	})
	ipCmds(t, `link add kred type vrf table 7101
link set kred up
link set kr-red master kred
addr replace 2001:db8:9::1/64 dev kr-red nodad`)
	waitFor(t, 5*time.Second, "the listener", func() bool { return r.vrf["red"].NeighborStatus()[0].InboundRefused == "" })
	d.want(t, "open")
	d.password = ""
	d.want(t, "dropped")
}

// Connections that completed before the key was there are in the accept queue: the kernel
// lets them through, the router must not.
func TestBGPKeysQueuedConnection(t *testing.T) {
	keyKinds(t, func(t *testing.T, mk func(string, string) NeighborConfig, sign func(keyDial, string) keyDial) {
		keyNet(t)
		for _, vrf := range []string{"", "kred"} {
			var socks openSockets
			var l bgpListener
			if err := l.open(context.Background(), &socks, ":179", vrf, 0, nil, discardLogger()); err != nil {
				t.Fatal(err)
			}
			d := keyDial{from: map[string]string{"": "def", "kred": "red"}[vrf], src: "192.0.2.2"}
			cfg := mk("192.0.2.2", "k")
			k := neighborKey(&cfg)
			accept := func(what string, ok bool) {
				t.Helper()
				l.ln.(*net.TCPListener).SetDeadline(time.Now().Add(3 * time.Second))
				c, err := l.ln.Accept()
				if err != nil {
					t.Fatal(what, ": ", err)
				}
				defer c.Close()
				// long after the key: only the connection itself can tell
				if err := l.verify(c, ip("192.0.2.2"), k, time.Now().Add(time.Hour)); (err == nil) != ok {
					t.Errorf("%s in %q: %v", what, vrf, err)
				}
			}
			c, err := d.dial(t)
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			l.apply(map[netip.Prefix]lnKey{pfx("192.0.2.2/32"): k}, time.Now(), discardLogger())
			accept("unsigned", false)
			c2, err := sign(d, "k").dial(t)
			if err != nil {
				t.Fatal(err)
			}
			defer c2.Close()
			accept("signed", true)
			c3, err := sign(d, "k").dial(t)
			if err != nil {
				t.Fatal(err)
			}
			defer c3.Close()
			if !k.isAO() { // the socket does not tell a TCP-AO key: a time limit covers it
				k.Password = "k2"
				l.apply(map[netip.Prefix]lnKey{pfx("192.0.2.2/32"): k}, time.Now(), discardLogger())
				accept("signed with the old password", false)
			}
			l.close("")
		}
	})
}

// The listener's port stays protected: a second router on the host cannot share it, though
// the router's own sockets do.
func TestBGPKeysPortNotShared(t *testing.T) {
	keyNet(t)
	startKeyRouter(t, map[string]*BGPConfig{"red": {}, "blue": {}})
	if ln, err := listenBGP(context.Background(), ":179", "", false, false, nil); err == nil {
		ln.Close()
		t.Error("a second socket on the port")
	}
	if ln, err := listenBGP(context.Background(), ":179", "kred", false, false, nil); err == nil {
		ln.Close()
		t.Error("a second socket on the port in the VRF")
	}
}

// Two links, one in a VRF, whose neighbors have the same link-local address and different
// keys.
func TestBGPKeysInterfaceNeighbors(t *testing.T) {
	keyKinds(t, func(t *testing.T, mk func(string, string) NeighborConfig, sign func(keyDial, string) keyDial) {
		keyNet(t)
		for _, l := range []string{"def", "red", "blue"} {
			ipCmds(t, strings.ReplaceAll(`link set kr-X down
link set kr-X addrgenmode none
link set kr-X up
addr add fe80::1/64 dev kr-X nodad
-n kn-X link set eth0 down
-n kn-X link set eth0 addrgenmode none
-n kn-X link set eth0 up
-n kn-X addr add fe80::2/64 dev eth0 nodad`, "X", l))
		}
		nbr := func(link, key string) *BGPConfig {
			n := mk("kr-"+link, key)
			n.Interface = true
			return &BGPConfig{Neighbors: []NeighborConfig{n}}
		}
		startKeyRouter(t, map[string]*BGPConfig{"def": nbr("def", "one"), "red": nbr("red", "two"), "blue": nbr("blue", "")})
		time.Sleep(2 * time.Second)
		for _, l := range []string{"def", "red"} {
			d := keyDial{from: l, src: "fe80::2"}
			own, other := "one", "two"
			if l == "red" {
				own, other = other, own
			}
			d.want(t, "dropped")
			sign(d, other).want(t, "dropped")
			sign(d, own).want(t, "open")
		}
		keyDial{from: "blue", src: "fe80::2"}.want(t, "open")
	})
}

// The kernel limits the memory for a socket's keys. The neighbors whose keys do not fit are
// refused, with the reason, until there is room.
func TestBGPKeysOptionMemory(t *testing.T) {
	keyNet(t)
	const knob = "/proc/sys/net/core/optmem_max"
	was, err := os.ReadFile(knob)
	if err != nil {
		t.Skip(err)
	}
	if err := os.WriteFile(knob, []byte("20480"), 0o644); err != nil {
		t.Skip(err)
	}
	defer os.WriteFile(knob, was, 0o644)
	c := &BGPConfig{}
	for i := range 250 {
		c.Neighbors = append(c.Neighbors, keyNbr(fmt.Sprintf("198.51.100.%d", i+3), "k"))
	}
	r := startKeyRouter(t, map[string]*BGPConfig{"red": c})
	refused := func() (n int) {
		for _, st := range r.vrf["red"].NeighborStatus() {
			if strings.Contains(st.InboundRefused, "optmem_max") {
				n++
			}
		}
		return n
	}
	if n := refused(); n == 0 || n == 250 {
		t.Errorf("%d of 250 refused", n)
	}
	os.WriteFile(knob, []byte("262144"), 0o644)
	waitFor(t, keyRetry+5*time.Second, "the other keys", func() bool { return refused() == 0 })
}
