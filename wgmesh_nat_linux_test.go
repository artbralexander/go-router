package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"testing"
	"time"
)

// TestWGNATLab is not a test by itself: it is the program that lab/wgmesh/nat.sh runs in its
// network namespaces, as an anchor, a site, or a probe that looks at what a NAT does.
//
//	WGNAT='{"Mode":"site",...}' ./wgnat.test -test.run ^TestWGNATLab$
type natLab struct {
	Mode   string
	Name   string // site: a or b
	Status string // file for the state, as JSON
	Anchor netip.Addr
	Local  netip.Addr
	VRF    string
	Mark   uint32
	To     []netip.AddrPort // probe, flood, blast
	Echo   []netip.AddrPort
	Size   int
	Secs   int
	Delay  int
	TCP    netip.AddrPort
}

var labDevices = []string{"wg-red", "wg-blue"}

const labDevPort = 51821

func labKey(name string) (k secretKey, pub [32]byte) {
	k = secretKey(sha256.Sum256([]byte("lab key " + name)))
	pub, _ = wgPublicKey(k)
	return
}

func labSite(name string) netip.Addr {
	return ip(map[string]string{"a": "10.255.0.1", "b": "10.255.0.2"}[name])
}

func labRelayConf() *mnRelayConf {
	c := &mnRelayConf{FirstPort: defaultRelayPort, Ports: defaultRelayPorts, Forward: true}
	c.Priv, c.Pub = labKey("anchor")
	for _, n := range []string{"a", "b"} {
		_, pub := labKey(n)
		s := mnRelaySite{ID: labSite(n), Key: pub}
		for i := range labDevices {
			s.Devices = append(s.Devices, mnDevice{labDevPort + uint16(i), []uint64{uint64(i + 1)}})
		}
		c.Sites = append(c.Sites, s)
	}
	return c
}

func TestWGNATLab(t *testing.T) {
	env := os.Getenv("WGNAT")
	if env == "" {
		t.Skip("run by lab/wgmesh/nat.sh")
	}
	var c natLab
	if err := json.Unmarshal([]byte(env), &c); err != nil {
		t.Fatal(err)
	}
	run := map[string]func(natLab) error{"anchor": labAnchor, "site": labSiteRun, "echo": labEcho, "probe": labProbe, "flood": labFlood, "blast": labBlast, "sink": labSink, "tcp": labTCP}[c.Mode]
	if run == nil {
		t.Fatalf("mode %q", c.Mode)
	}
	if err := run(c); err != nil {
		t.Fatal(err)
	}
}

func labWrite(file string, v any) {
	b, _ := json.Marshal(v)
	_ = os.WriteFile(file+".new", b, 0o644)
	_ = os.Rename(file+".new", file)
}

func labAnchor(c natLab) error {
	s, err := startMNRelay(net.ListenConfig{}, labRelayConf(), []netip.Addr{c.Anchor})
	if err != nil {
		return err
	}
	defer s.Close()
	for {
		time.Sleep(200 * time.Millisecond)
		labWrite(c.Status, s.r.status4show())
	}
}

func labSiteRun(c natLab) error {
	k, err := newWGKernel()
	if err != nil {
		return err
	}
	other := map[string]string{"a": "b", "b": "a"}[c.Name]
	priv, pub := labKey(c.Name)
	_, peer := labKey(other)
	_, anchor := labKey("anchor")
	conf := &mnSiteConf{ID: labSite(c.Name), Priv: priv, Pub: pub, Local: []netip.Addr{c.Local}, Anchors: []mnAnchor{{ID: ip("10.255.0.101"), Key: anchor, Addr: netip.AddrPortFrom(c.Anchor, defaultRelayPort)}}}
	n := map[string]int{"a": 1, "b": 2}
	for i, dev := range labDevices {
		port, zero := labDevPort+i, 0
		conf.Pairs = append(conf.Pairs, mnPairConf{Device: dev, Port: uint16(port), Peer: labSite(other), PeerKey: peer, PeerPort: uint16(port)})
		if err := k.CreateDevice(dev); err != nil {
			return err
		}
		if err := k.Configure(&wgDeviceChange{Name: dev, PrivateKey: &priv, ListenPort: &port, FwMark: &c.Mark, Peers: []wgPeerChange{{PublicKey: peer, ReplaceIPs: true, Keepalive: &zero,
			AllowedIPs: []netip.Prefix{netip.MustParsePrefix(fmt.Sprintf("10.9.%d.%d/32", i, n[other]))}}}}); err != nil {
			return err
		}
		if out, err := exec.Command("ip", "addr", "add", fmt.Sprintf("10.9.%d.%d/24", i, n[c.Name]), "dev", dev).CombinedOutput(); err != nil {
			return fmt.Errorf("%s", out)
		}
		if err := k.SetLink(dev, 0, 1420); err != nil {
			return err
		}
	}
	raw, err := openMNRaw(c.VRF, c.Mark)
	if err != nil {
		return err
	}
	e := newMNPunch(func(port uint16, to netip.AddrPort, b []byte) {
		if err := raw.send(port, to, b); err != nil {
			fmt.Fprintln(os.Stderr, "send", to, err)
		}
	})
	kick := make(chan struct{}, 1)
	e.wake = func() {
		select {
		case kick <- struct{}{}:
		default:
		}
	}
	e.configure(conf, time.Now())
	if err := raw.hear(e.keyIDs()); err != nil {
		return err
	}
	go raw.serve(func(port uint16, from netip.AddrPort, b []byte) bool { return e.input(port, from, b, time.Now()) })
	last := time.Time{}
	for {
		now := time.Now()
		next := e.tick(now)
		if e.changing(now) || now.Sub(last) >= time.Second {
			last = now
			for _, dev := range labDevices {
				if err := mnApply(k, e, dev, conf.Pairs, 25, now); err != nil {
					return err
				}
			}
			labWrite(c.Status, e.status4show(now))
		}
		select {
		case <-kick:
			last = time.Time{}
		case <-time.After(min(max(time.Until(next), 10*time.Millisecond), 100*time.Millisecond)):
		}
	}
}

// labEcho answers "ask PORTINDEX DELAY" with the sender's address, from the socket and after
// the seconds that it asks for.
func labEcho(c natLab) error {
	var socks []*net.UDPConn
	for _, a := range c.Echo {
		u, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(a))
		if err != nil {
			return err
		}
		socks = append(socks, u)
	}
	for _, u := range socks {
		go func() {
			b := make([]byte, 100)
			for {
				n, from, err := u.ReadFromUDPAddrPort(b)
				if err != nil {
					return
				}
				var i, d int
				if _, err := fmt.Sscanf(string(b[:n]), "ask %d %d", &i, &d); err != nil || i >= len(socks) {
					continue
				}
				from = netip.AddrPortFrom(from.Addr().Unmap(), from.Port())
				time.AfterFunc(time.Duration(d)*time.Second, func() { _, _ = socks[i].WriteToUDPAddrPort([]byte(from.String()), from) })
			}
		}()
	}
	select {}
}

// labProbe says in the words of RFC 4787 what the NAT in front of this host does. Echo:
// address 1 port 1, address 1 port 2, address 2 port 1.
func labProbe(c natLab) error {
	u, err := net.ListenUDP("udp4", &net.UDPAddr{Port: labDevPort})
	if err != nil {
		return err
	}
	ask := func(to, answerer, delay int) string {
		for range 3 {
			_, _ = u.WriteToUDPAddrPort([]byte(fmt.Sprintf("ask %d %d", answerer, delay)), c.Echo[to])
			_ = u.SetReadDeadline(time.Now().Add(time.Duration(delay)*time.Second + 400*time.Millisecond))
			b := make([]byte, 100)
			for {
				n, from, err := u.ReadFromUDPAddrPort(b)
				if err != nil {
					break
				}
				if netip.AddrPortFrom(from.Addr().Unmap(), from.Port()) == c.Echo[answerer] {
					return string(b[:n])
				}
			}
			if delay > 0 {
				break
			}
		}
		return ""
	}
	if c.Delay > 0 { // is a mapping still there after that time?
		fmt.Printf("probe: after %d s: %v\n", c.Delay, ask(0, 0, c.Delay) != "")
		return nil
	}
	m := []string{ask(0, 0, 0), ask(1, 1, 0), ask(2, 2, 0)}
	mapping := "address-and-port-dependent"
	switch {
	case m[0] == "" || m[1] == "" || m[2] == "":
		mapping = "none"
	case m[0] == m[1] && m[0] == m[2]:
		mapping = "endpoint-independent"
	case m[0] == m[1]:
		mapping = "address-dependent"
	}
	// from a new port, so that no question has gone to the one that answers
	u.Close()
	if u, err = net.ListenUDP("udp4", &net.UDPAddr{Port: labDevPort + 1}); err != nil {
		return err
	}
	filtering := "address-and-port-dependent"
	if ask(0, 2, 0) != "" {
		filtering = "endpoint-independent"
	} else if ask(0, 1, 0) != "" {
		filtering = "address-dependent"
	}
	fmt.Printf("probe: mapping %s, filtering %s, %s\n", mapping, filtering, strings.Join(m, " "))
	return nil
}

// labFlood sends what looks like our messages, or empty WireGuard packets, as fast as it can.
func labFlood(c natLab) error {
	u, err := net.DialUDP("udp4", nil, net.UDPAddrFromAddrPort(c.To[0]))
	if err != nil {
		return err
	}
	b := append([]byte{'b', 'w', 'n', 1<<4 | mnPing}, make([]byte, mnPingLen-4)...)
	n := 0
	for end := time.Now().Add(time.Duration(c.Secs) * time.Second); time.Now().Before(end); {
		for range 64 {
			if _, err := u.Write(b); err == nil {
				n++
			}
		}
	}
	fmt.Printf("flood: %d packets a second\n", n/c.Secs)
	return nil
}

// labBlast registers two addresses of this host at the relay and sends as fast as it can from
// one to the other: what the relay forwards.
func labBlast(c natLab) error {
	type end struct {
		u    *net.UDPConn
		port uint16
	}
	ends := map[string]*end{}
	for _, me := range []string{"a", "b"} {
		other := map[string]string{"a": "b", "b": "a"}[me]
		k, pub := labKey(me)
		_, apub := labKey("anchor")
		send, recv, err := mnPairKeys(k, pub, apub)
		if err != nil {
			return err
		}
		u, err := net.ListenUDP("udp4", &net.UDPAddr{IP: c.Local.AsSlice()})
		if err != nil {
			return err
		}
		_ = u.SetReadBuffer(4 << 20)
		e := &end{u: u}
		var cookie [16]byte
		at := uint16(defaultRelayPort)
		b := make([]byte, 2048)
		for i := 0; ; i++ {
			if i > 20 {
				return fmt.Errorf("the relay does not answer")
			}
			m := mnRequest{Txn: uint64(time.Now().UnixNano()), Port: labDevPort, Peer: labSite(other), PeerPort: labDevPort, Cookie: cookie}
			_, _ = u.WriteToUDPAddrPort(send.seal(mnBind, m.bytes(), mnRelayPad), netip.AddrPortFrom(c.Anchor, at))
			_ = u.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
			n, _, err := u.ReadFromUDPAddrPort(b)
			if err != nil {
				continue
			}
			plain, err := recv.open(b[:n])
			if err != nil {
				continue
			}
			if mnKind(b[:n]) == mnChallenge {
				x, _ := parseMNCookie(plain)
				cookie = x.Cookie
				continue
			}
			st, err := parseMNState(plain)
			if err != nil || st.Refused != 0 {
				return fmt.Errorf("refused: %+v %v", st, err)
			}
			if st.RelayPort == at {
				e.port = at
				break
			}
			at = st.RelayPort
		}
		ends[me] = e
	}
	for _, size := range []int{96, 1452} {
		got := make(chan int)
		stop := time.Now().Add(time.Duration(c.Secs) * time.Second)
		go func() {
			b, n := make([]byte, 2048), 0
			_ = ends["b"].u.SetReadDeadline(stop)
			for {
				if x, _, err := ends["b"].u.ReadFromUDPAddrPort(b); err != nil {
					break
				} else if x == size {
					n++
				}
			}
			got <- n
		}()
		p, sent := wgTestPacket(size), 0
		for time.Now().Before(stop) {
			for range 32 {
				if _, err := ends["a"].u.WriteToUDPAddrPort(p, netip.AddrPortFrom(c.Anchor, ends["a"].port)); err == nil {
					sent++
				}
			}
		}
		n := <-got
		fmt.Printf("blast: %d octets: sent %d, forwarded %d packets a second (%d Mbit/s)\n", size, sent/c.Secs, n/c.Secs, n/c.Secs*size*8/1000000)
	}
	return nil
}

func labSink(c natLab) error {
	l, err := net.Listen("tcp4", c.TCP.String())
	if err != nil {
		return err
	}
	for {
		x, err := l.Accept()
		if err != nil {
			return err
		}
		go func() { _, _ = io.Copy(io.Discard, x); x.Close() }()
	}
}

func labTCP(c natLab) error {
	x, err := net.DialTimeout("tcp4", c.TCP.String(), 5*time.Second)
	if err != nil {
		return err
	}
	defer x.Close()
	b, n, began := make([]byte, 128<<10), 0, time.Now()
	_ = x.SetWriteDeadline(began.Add(time.Duration(c.Secs) * time.Second))
	for {
		w, err := x.Write(b)
		n += w
		if err != nil {
			break
		}
	}
	fmt.Printf("tcp: %d Mbit/s\n", int(float64(n)*8/1e6/time.Since(began).Seconds()))
	return nil
}

// The raw socket beside a normal one on the same port: what it sends has that source port, it
// hears our messages only, and the other socket hears everything.
func TestWGPunchRawSocket(t *testing.T) {
	for _, a := range []string{"127.0.0.1", "::1"} {
		raw, err := openMNRaw("", 0)
		if err != nil {
			t.Skipf("raw sockets: %v", err)
		}
		u, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(netip.AddrPortFrom(ip(a), 0)))
		if err != nil {
			raw.Close()
			t.Skip(err)
		}
		v, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(netip.AddrPortFrom(ip(a), 0)))
		if err != nil {
			t.Fatal(err)
		}
		port := func(c *net.UDPConn) uint16 { return c.LocalAddr().(*net.UDPAddr).AddrPort().Port() }
		type msg struct {
			port uint16
			from netip.AddrPort
			b    []byte
		}
		got := make(chan msg, 10)
		done := make(chan struct{})
		go func() {
			raw.serve(func(p uint16, from netip.AddrPort, b []byte) bool { got <- msg{p, from, bytes.Clone(b)}; return true })
			close(done)
		}()
		d, _ := mnDirection(make([]byte, 32), [32]byte{1}, [32]byte{2})
		m := d.seal(mnPing, []byte{1}, mnPingPad)
		many := make([]mnKeyID, mnFilterIDs-1, mnFilterIDs) // the last of the longest filter
		if err := raw.hear(append(many, d.id)); err != nil {
			t.Fatal(err)
		}
		stranger, _ := mnDirection(make([]byte, 32), [32]byte{3}, [32]byte{4})
		for _, b := range [][]byte{wgTestPacket(mnPingLen), stranger.seal(mnPing, []byte{1}, mnPingPad), []byte("bwn"), append(bytes.Clone(m), 0), m} {
			if err := raw.send(port(u), netip.AddrPortFrom(ip(a), port(v)), b); err != nil {
				t.Fatal(err)
			}
		}
		buf := make([]byte, 500)
		for range 5 {
			_ = v.SetReadDeadline(time.Now().Add(5 * time.Second))
			_, from, err := v.ReadFromUDPAddrPort(buf)
			if err != nil || from.Port() != port(u) {
				t.Fatalf("%s: from %v, want port %d: %v (is the checksum right?)", a, from, port(u), err)
			}
		}
		select {
		case x := <-got:
			if x.port != port(v) || x.from != netip.AddrPortFrom(ip(a), port(u)) || !bytes.Equal(x.b, m) {
				t.Errorf("%s: got %v %v, %d octets", a, x.port, x.from, len(x.b))
			}
		case <-time.After(5 * time.Second):
			t.Errorf("%s: the raw socket hears nothing", a)
		}
		if len(got) != 0 {
			t.Errorf("%s: the filter lets other packets through", a)
		}
		raw.Close()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Fatal("Close does not end the receive loops")
		}
		u.Close()
		v.Close()
	}
}

// WireGuard drops our messages: no session is disturbed and nothing is answered.
func TestWGPunchKernelIgnoresMessages(t *testing.T) {
	k, err := newWGKernel()
	if err != nil {
		t.Skipf("no WireGuard: %v", err)
	}
	defer k.Close()
	name := fmt.Sprintf("wgn%d", os.Getpid())
	if err := k.CreateDevice(name); err != nil {
		t.Skip(err)
	}
	defer k.DeleteDevice(name)
	priv, _ := labKey("a")
	if err := k.Configure(&wgDeviceChange{Name: name, PrivateKey: &priv}); err != nil {
		t.Fatal(err)
	}
	if err := k.SetLink(name, 0, 1420); err != nil {
		t.Fatal(err)
	}
	d, err := k.Device(name)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := openMNRaw("", 0)
	if err != nil {
		t.Skip(err)
	}
	defer raw.Close()
	got := make(chan []byte, 10)
	go raw.serve(func(_ uint16, _ netip.AddrPort, b []byte) bool { got <- bytes.Clone(b); return true })
	c, err := net.DialUDP("udp4", nil, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: d.ListenPort})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	x, _ := mnDirection(make([]byte, 32), [32]byte{1}, [32]byte{2})
	if err := raw.hear([]mnKeyID{x.id}); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Write(x.seal(mnBind, []byte{1}, mnRelayPad)); err != nil {
		t.Fatal(err)
	}
	select {
	case <-got:
	case <-time.After(5 * time.Second):
		t.Fatal("the raw socket does not hear what arrives at the port of a WireGuard device")
	}
	_ = c.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
	if n, err := c.Read(make([]byte, 100)); err == nil || errorsIsRefused(err) {
		t.Errorf("answered: %d %v", n, err)
	}
}

func errorsIsRefused(err error) bool {
	return strings.Contains(err.Error(), syscall.ECONNREFUSED.Error())
}
