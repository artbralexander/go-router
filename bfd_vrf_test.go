package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

// vrfBFD is an engine on a pretend host: eth1 is in VRF red, eth2 in blue, eth0 in none.
// Devices can be removed from the map. Dialled sockets are recorded by device.
type vrfBFD struct {
	*BFD
	devs   map[string]string // device -> its VRF
	dialed []string
}

func newVRFBFD(t *testing.T, cfg *BFDConfig) *vrfBFD {
	t.Helper()
	b := &vrfBFD{BFD: newBFD(cfg), devs: map[string]string{"eth0": "", "eth1": "red", "eth2": "blue", "red": "red", "blue": "blue"}}
	b.log = discardLogger()
	b.srcFor = func(netip.Addr, string) netip.Addr { return netip.Addr{} }
	b.vrfOf = func(dev string) (string, bool) { v, ok := b.devs[dev]; return v, ok }
	b.egress = nil
	b.dial = func(peer, local netip.Addr, iface string, multi bool) (bfdSender, error) {
		b.dialed = append(b.dialed, iface)
		return &bfdMemSender{w: &bfdWire{mgrs: map[netip.Addr]*BFD{}}, local: local, peer: peer, multi: multi}, nil
	}
	return b
}

// forget drops the remembered answers about devices, as a second passing does.
func (b *vrfBFD) forget() {
	b.facts.m = nil
}

func (b *vrfBFD) in(vrf string) bfdArrival { return bfdArrival{vrf: vrf, known: true} }

func (b *vrfBFD) states() string {
	var out []string
	for _, p := range b.Status().Peers {
		out = append(out, p.VRF+"/"+p.Interface+"="+p.State)
	}
	return strings.Join(out, " ")
}

// The same peer address in two VRFs and the default table is three sessions, and a packet
// only reaches the one of the VRF it arrived in, whatever discriminator it carries.
func TestBFDSamePeerInTwoVRFs(t *testing.T) {
	for _, multi := range []bool{false, true} {
		for _, addr := range []string{"192.0.2.2", "2001:db8::2"} {
			b := newVRFBFD(t, nil)
			peer := ip(addr)
			ups := map[string]int{}
			for _, dev := range []string{"", "red", "blue"} {
				b.Watch(peer, netip.Addr{}, dev, multi, "", func(up bool) { ups[dev]++ })
			}
			if fmt.Sprint(b.dialed) != "[ red blue]" {
				t.Fatalf("sockets bound to %q", b.dialed)
			}
			pkt := func(state uint8, your uint32) []byte {
				p := bfdPacket{Version: 1, State: state, DetectMult: 3, MyDisc: 99, YourDisc: your, DesiredMinTx: 1000000, RequiredMinRx: 1000000}
				return p.encode()
			}
			b.receiveIn(pkt(bfdDown, 0), peer, multi, 255, b.in("red"))
			if got := b.states(); got != "/=Down blue/=Down red/=Init" {
				t.Fatalf("multi %v %s: Down in red: %s", multi, addr, got)
			}
			disc := func(dev string) uint32 { return b.sessions[bfdKey{peer, netip.Addr{}, dev, multi}].myDisc }
			b.receiveIn(pkt(bfdInit, disc("blue")), peer, multi, 255, b.in("blue"))
			b.receiveIn(pkt(bfdInit, disc("")), peer, multi, 255, b.in(""))
			b.receiveIn(pkt(bfdInit, disc("red")), peer, multi, 255, b.in("red"))
			if got := b.states(); got != "/=Up blue/=Up red/=Up" || ups["red"] != 1 || ups["blue"] != 1 || ups[""] != 1 {
				t.Fatalf("all up: %s %v", got, ups)
			}
			for _, from := range []string{"", "blue"} {
				b.receiveIn(pkt(bfdDown, disc("red")), peer, multi, 255, b.in(from))
			}
			b.receiveIn(pkt(bfdDown, disc("")), peer, multi, 255, b.in("red"))
			b.receiveIn(pkt(bfdDown, 0), peer, multi, 255, b.in("green"))
			if got := b.states(); got != "/=Up blue/=Up red/=Up" {
				t.Fatalf("a packet of another VRF was accepted: %s", got)
			}
			b.receiveIn(pkt(bfdDown, disc("blue")), peer, multi, 255, b.in("blue"))
			if got := b.states(); got != "/=Up blue/=Down red/=Up" {
				t.Fatalf("Down in blue: %s", got)
			}
		}
	}
}

// A session named by an interface is in the interface's VRF, now and after it moves.
func TestBFDInterfaceSessionFollowsVRF(t *testing.T) {
	b := newVRFBFD(t, nil)
	peer := ip("fe80::2")
	b.Watch(peer, netip.Addr{}, "eth1", false, "", func(bool) {})
	b.Watch(peer, netip.Addr{}, "eth2", false, "", func(bool) {})
	pkt := (&bfdPacket{Version: 1, State: bfdDown, DetectMult: 3, MyDisc: 5}).encode()
	b.receiveIn(pkt, peer, false, 255, b.in("red"))
	if got := b.states(); got != "blue/eth2=Down red/eth1=Init" {
		t.Fatal(got)
	}
	b.devs["eth2"] = "green"
	b.forget()
	b.receiveIn(pkt, peer, false, 255, b.in("blue"))
	b.receiveIn(pkt, peer, false, 255, b.in("green"))
	if got := b.states(); got != "green/eth2=Init red/eth1=Init" {
		t.Fatal(got)
	}
	// the interface is gone: nothing that arrives can be for its session, not even in
	// the default table
	delete(b.devs, "eth1")
	b.forget()
	s := b.sessions[bfdKey{peer, netip.Addr{}, "eth1", false}]
	rx := s.rxCount
	b.receiveIn(pkt, peer, false, 255, b.in(""))
	b.receiveIn(pkt, peer, false, 255, b.in("red"))
	if s.rxCount != rx {
		t.Error("a session whose device is gone took a packet")
	}
	b.devs["eth1"] = "red"
	b.forget()
	b.receiveIn(pkt, peer, false, 255, b.in("red"))
	if s.rxCount != rx+1 {
		t.Error("the device returned, the session does not receive")
	}
}

// Route leaking: the default table reaches the peer through an interface in red, so the
// answers arrive in red. A session of red itself still comes first.
func TestBFDPeerThroughLeakedRoute(t *testing.T) {
	b := newVRFBFD(t, nil)
	b.egress = func(peer netip.Addr, vrf string) string {
		if vrf == "" && peer == ip("192.0.2.2") {
			return "eth1"
		}
		return ""
	}
	pkt := (&bfdPacket{Version: 1, State: bfdDown, DetectMult: 3, MyDisc: 5}).encode()
	b.Watch(ip("192.0.2.2"), netip.Addr{}, "", false, "", func(bool) {})
	b.receiveIn(pkt, ip("192.0.2.2"), false, 255, b.in("blue"))
	if got := b.states(); got != "/=Down" {
		t.Fatalf("a packet from blue: %s", got)
	}
	b.receiveIn(pkt, ip("192.0.2.2"), false, 255, b.in("red"))
	if got := b.states(); got != "/=Init" {
		t.Fatalf("the answer that arrives in red: %s", got)
	}
	b.Watch(ip("192.0.2.2"), netip.Addr{}, "red", false, "", func(bool) {})
	b.receiveIn(pkt, ip("192.0.2.2"), false, 255, b.in("red"))
	if got := b.states(); got != "/=Init red/=Init" {
		t.Fatalf("with a session in red: %s", got)
	}
}

func TestBFDEchoStaysInVRF(t *testing.T) {
	b := newVRFBFD(t, nil)
	b.Watch(ip("192.0.2.2"), netip.Addr{}, "red", false, "", func(bool) {})
	s := b.sessions[bfdKey{ip("192.0.2.2"), netip.Addr{}, "red", false}]
	s.echoActive = true
	b.receiveEcho(encodeEcho(s.myDisc, 1), b.in("blue"))
	b.receiveEcho(encodeEcho(s.myDisc, 1), b.in(""))
	if s.echoRxCnt != 0 {
		t.Error("an echo packet of another VRF counted")
	}
	b.receiveEcho(encodeEcho(s.myDisc, 1), b.in("red"))
	if s.echoRxCnt != 1 {
		t.Error("the session's own echo packet did not count")
	}
}

// The error of every attempt has another source port in it, yet it is one problem.
func TestBFDDialErrorLoggedOnce(t *testing.T) {
	b := newVRFBFD(t, nil)
	var log bytes.Buffer
	b.log = slog.New(slog.NewTextHandler(&log, nil))
	port, fail := 50000, error(syscall.EADDRNOTAVAIL)
	b.dial = func(peer, local netip.Addr, iface string, multi bool) (bfdSender, error) {
		if fail == nil {
			return &bfdMemSender{local: local, peer: peer, w: &bfdWire{}}, nil
		}
		port++
		return nil, fmt.Errorf("bfd dial %s: %w", peer, &net.OpError{Op: "dial", Net: "udp",
			Source: &net.UDPAddr{Port: port}, Err: os.NewSyscallError("bind", fail)})
	}
	now := time.Now()
	b.Watch(ip("192.0.2.2"), ip("192.0.2.1"), "red", false, "", func(bool) {})
	run := func(secs int) (n int) {
		log.Reset()
		for range secs {
			now = now.Add(time.Second)
			b.tick(now)
		}
		return strings.Count(log.String(), "cannot open session socket")
	}
	if n := strings.Count(log.String(), "cannot open"); n != 1 {
		t.Fatalf("first failure: %d lines", n)
	}
	if n := run(60); n != 0 || port < 50050 {
		t.Errorf("a minute of the same failure: %d lines, last port %d", n, port)
	}
	if n := run(600); n < 1 || n > 3 {
		t.Errorf("ten more minutes: %d lines, want a reminder now and then", n)
	}
	fail = syscall.ENODEV
	if n := run(5); n != 1 {
		t.Errorf("another problem: %d lines", n)
	}
	fail = nil
	if run(3); strings.Count(log.String(), "session socket open again") != 1 {
		t.Errorf("recovery is not logged: %s", log.String())
	}
	if k := bfdErrKind(errors.New("x")); k != "x" {
		t.Error(k)
	}
}

// A BGP neighbor's BFD sessions are in the VRF of its BGP instance, and follow the address
// of the update-source interface.
func TestBGPNeighborBFDInVRF(t *testing.T) {
	addrs := []netip.Addr{ip("192.0.2.1")}
	old := interfaceAddrs
	interfaceAddrs = func(name string) ([]netip.Addr, error) {
		if name != "eth1" || len(addrs) == 0 {
			return nil, fmt.Errorf("no interface %s", name)
		}
		return addrs, nil
	}
	defer func() { interfaceAddrs = old }()
	b := newVRFBFD(t, nil)
	p := &Peer{bgp: &BGP{bfd: b.BFD, vrf: "red", log: discardLogger()}, addr: ip("192.0.2.2"), cfg: NeighborConfig{BFD: true, LocalAddress: "eth1"}}
	p.startBFD()
	has := func(local string, multi bool) {
		t.Helper()
		if len(b.sessions) != 1 || b.sessions[bfdKey{p.addr, ip(local), "red", multi}] == nil {
			t.Fatalf("want one session from %s in red, have %v", local, b.states())
		}
	}
	has("192.0.2.1", false)
	p.syncBFD()
	has("192.0.2.1", false)
	addrs = nil // the interface is gone: the session waits for it
	p.syncBFD()
	has("192.0.2.1", false)
	addrs = []netip.Addr{ip("192.0.2.9")}
	p.syncBFD()
	has("192.0.2.9", false)
	p.endBFD()
	p.cfg.EBGPMultihop = 4
	p.startBFD()
	has("192.0.2.9", true)
	if p.endBFD(); len(b.sessions) != 0 {
		t.Error("sessions left behind")
	}
}

func TestBFDPeerVRFConfig(t *testing.T) {
	text := "router-id 1.1.1.1\nvrf definition red\n!\nbfd\n peer 192.0.2.2 vrf red\n  detect-multiplier 4\n" +
		" peer 192.0.2.2\n peer 192.0.2.3 interface eth1 vrf red\n peer 198.51.100.9 multihop local-address 192.0.2.1 vrf red\n  minimum-ttl 200\n"
	c, err := parseIOS(text)
	if err != nil {
		t.Fatal(err)
	}
	if len(c.BFD.Peers) != 4 || c.BFD.Peers[0].VRF != "red" || c.BFD.Peers[1].VRF != "" || c.BFD.Peers[3].VRF != "red" {
		t.Fatalf("%+v", c.BFD.Peers)
	}
	if got := renderIOS(c); !strings.Contains(got, "\n peer 192.0.2.3 interface eth1 vrf red\n") {
		t.Error(got)
	}
	back, err := parseIOS(renderIOS(c))
	if err != nil || renderIOS(back) != renderIOS(c) {
		t.Fatalf("round trip: %v", err)
	}
	b := newVRFBFD(t, c.BFD)
	b.init()
	if fmt.Sprint(b.dialed) != "[red  eth1 red]" {
		t.Errorf("bound to %q", b.dialed)
	}
	for _, bad := range []string{
		"router-id 1.1.1.1\nbfd\n peer 192.0.2.2 vrf red\n", // not defined
		// one session written twice: the VRF device used to be named as the interface
		"router-id 1.1.1.1\nvrf definition red\n!\nbfd\n peer 192.0.2.2 vrf red\n peer 192.0.2.2 interface red\n",
	} {
		if _, err := parseIOS(bad); err == nil {
			t.Errorf("accepted: %s", bad)
		}
	}
	// the old spelling alone still loads
	if _, err := parseIOS("router-id 1.1.1.1\nvrf definition red\n!\nbfd\n peer 192.0.2.2 interface red\n"); err != nil {
		t.Error(err)
	}
}

// Under input-policy drop a returned echo packet must be let in: its source is this router.
func TestFirewallAcceptsReturnedEcho(t *testing.T) {
	text := "router-id 1.1.1.1\nbfd\n profile fast\n  detect-multiplier 3\n"
	for _, echo := range []bool{false, true} {
		if echo {
			text += "  echo-mode\n"
		}
		c, err := parseIOS(text)
		if err != nil {
			t.Fatal(err)
		}
		if got := strings.Contains(strings.Join(controlPlaneRules(c), "\n"), "ip ttl 254-255 udp dport 3785"); got != echo {
			t.Errorf("echo %v: rule present %v", echo, got)
		}
	}
}

// BFD must run when only a VRF's neighbor, or only a peer group, asks for it.
func TestNeedBFDForVRFNeighborAndGroup(t *testing.T) {
	for _, body := range []string{
		" address-family ipv4 vrf red\n  neighbor 192.0.2.2 remote-as 65001\n  neighbor 192.0.2.2 bfd\n  neighbor 192.0.2.2 activate\n",
		" neighbor G peer-group\n neighbor G bfd\n neighbor 192.0.2.2 remote-as 65001\n neighbor 192.0.2.2 peer-group G\n",
		" neighbor G peer-group\n neighbor G remote-as 65001\n neighbor G bfd\n bgp listen range 192.0.2.0/24 peer-group G\n",
		"!\ninterface eth1\n vrf forwarding red\n ip ospf 2 area 0\n ip ospf bfd\n!\nrouter ospf 2 vrf red\n",
	} {
		c, err := parseIOS("router-id 1.1.1.1\nvrf definition red\n rd 65000:1\n!\nrouter bgp 65000\n" + body)
		if err != nil {
			t.Fatal(err)
		}
		if !needBFD(c) {
			t.Errorf("BFD is not started for\n%s", body)
		}
	}
}

func TestShowBFDVRF(t *testing.T) {
	st := BFDStatus{Peers: []BFDPeerStatus{
		{Peer: "192.0.2.2", Local: "192.0.2.1", State: "Up", LocalDisc: 1},
		{Peer: "192.0.2.2", Local: "192.0.2.1", State: "Down", LocalDisc: 2, VRF: "red", Multihop: true},
		{Peer: "fe80::2", State: "Up", LocalDisc: 3, VRF: "red", Interface: "eth1"},
	}}
	mux := http.NewServeMux()
	mux.HandleFunc("/api/bfd", func(w http.ResponseWriter, _ *http.Request) { json.NewEncoder(w).Encode(st) })
	srv := httptest.NewServer(mux)
	defer srv.Close()
	out := &strings.Builder{}
	c := &cliCtx{api: strings.TrimPrefix(srv.URL, "http://"), out: out, host: "r1"}
	wantLines(t, cliRun(t, c, out, "show bfd peers"),
		"peer 192.0.2.2 local-address 192.0.2.1 vrf default",
		"peer 192.0.2.2 multihop local-address 192.0.2.1 vrf red",
		"peer fe80::2 vrf red interface eth1")
	wantLines(t, cliRun(t, c, out, "show bfd peers brief"), "2          192.0.2.1     192.0.2.2    down    red")
	wantLines(t, cliRun(t, c, out, "show bfd peers counters"), "peer fe80::2 vrf red interface eth1")
}

// Two multihop sessions to one peer differ in their local address, and so does a session the
// peer has with another address of this router that we do not run: a first packet (no
// discriminator yet) belongs to the session with its destination address.
func TestBFDMultihopMatchesDestination(t *testing.T) {
	b := newVRFBFD(t, nil)
	peer, one, two, other := ip("192.0.2.2"), ip("198.51.100.1"), ip("198.51.100.2"), ip("198.51.100.3")
	b.Watch(peer, one, "red", true, "", func(bool) {})
	b.Watch(peer, two, "red", true, "", func(bool) {})
	send := func(dst netip.Addr) string {
		p := bfdPacket{Version: 1, State: bfdDown, DetectMult: 3, MyDisc: 99, DesiredMinTx: 1000000, RequiredMinRx: 1000000}
		in := b.in("red")
		in.dst = dst
		b.receiveIn(p.encode(), peer, true, 255, in)
		return fmt.Sprint(b.sessions[bfdKey{peer, one, "red", true}].state == bfdInit, b.sessions[bfdKey{peer, two, "red", true}].state == bfdInit)
	}
	if got := send(other); got != "false false" {
		t.Errorf("a packet to an address without a session reached one: %s", got)
	}
	if got := send(two); got != "false true" {
		t.Errorf("after a packet to the second address: %s", got)
	}
	if got := send(one); got != "true true" {
		t.Errorf("after a packet to the first address: %s", got)
	}
}

// The same link-local peer on a link in the default table and on two links of a VRF, and as
// a multihop-less neighbor bound to the VRF device: each packet goes to the session of its
// link, and one from a link with no session of its own to the VRF's.
func TestBFDLinkLocalPeersInVRFs(t *testing.T) {
	b := newBFD(nil)
	b.log = discardLogger()
	b.dial = func(netip.Addr, netip.Addr, string, bool) (bfdSender, error) { return nil, io.EOF }
	b.vrfOf = func(dev string) (string, bool) {
		return map[string]string{"eth1": "", "eth2": "red", "eth3": "red", "eth4": "red", "red": "red"}[dev], true
	}
	for _, i := range []string{"eth1", "eth2", "eth3", "red"} {
		defer b.Watch(ip("fe80::2"), netip.Addr{}, i, false, "", func(bool) {})()
	}
	pkt := (&bfdPacket{Version: bfdVersion, State: bfdDown, DetectMult: 3, MyDisc: 77, DesiredMinTx: 1000000, RequiredMinRx: 300000}).encode()
	for link, want := range map[string]string{"eth1": "eth1", "eth2": "eth2", "eth3": "eth3", "eth4": "red"} {
		vrf, _ := b.vrfOf(link)
		before := map[string]uint64{}
		for k, s := range b.sessions {
			before[k.iface] = s.rxCount
		}
		b.receiveIn(pkt, ip("fe80::2%"+link), false, 255, bfdArrival{vrf: vrf, known: true})
		for k, s := range b.sessions {
			if got := s.rxCount - before[k.iface]; (got == 1) != (k.iface == want) {
				t.Errorf("packet on %s: session on %s received %d", link, k.iface, got)
			}
		}
	}
}

// stuckKernel is a wire between two engines of which one asks a kernel that stops answering
// questions about devices, as it does while something else changes links.
func stuckKernel(t *testing.T) (a, b *BFD, stick func(), asked *atomic.Int32) {
	w := newBFDWire()
	mk := func(addr string) *BFD {
		e := newBFD(nil)
		e.log = discardLogger()
		e.srcFor = func(netip.Addr, string) netip.Addr { return netip.Addr{} }
		e.dial = func(peer, _ netip.Addr, _ string, multi bool) (bfdSender, error) {
			return &bfdMemSender{w: w, local: ip(addr), peer: peer, multi: multi}, nil
		}
		e.listen = func(int) (bfdListener, error) { return &bfdIdleListener{ch: make(chan struct{})}, nil }
		e.profiles["fast"] = BFDProfile{Name: "fast", MinRx: 50, MinTx: 50, DetectMult: 4}
		w.mgrs[ip(addr)] = e
		return e
	}
	a, b = mk("192.0.2.1"), mk("192.0.2.2")
	stuck, never := &atomic.Bool{}, make(chan struct{})
	t.Cleanup(func() { close(never) })
	asked = &atomic.Int32{}
	a.vrfOf = func(string) (string, bool) {
		if stuck.Load() {
			asked.Add(1)
			<-never
		}
		return "", true
	}
	dial := a.dial
	a.dial = func(peer, local netip.Addr, iface string, multi bool) (bfdSender, error) {
		if stuck.Load() {
			asked.Add(1)
			<-never
		}
		return dial(peer, local, iface, multi)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go a.Run(ctx)
	go b.Run(ctx)
	return a, b, func() { stuck.Store(true) }, asked
}

// Sessions stay up while the kernel does not answer: the questions about devices, and the
// sockets of other sessions, must not hold up what is sent and received.
func TestBFDSessionsOutliveStuckKernel(t *testing.T) {
	t.Parallel()
	steady(t, 200*time.Millisecond, 40*time.Millisecond, func() error {
		a, b, stick, asked := stuckKernel(t)
		var downs atomic.Int32
		note := func(up bool) {
			if !up {
				downs.Add(1)
			}
		}
		a.Watch(ip("192.0.2.2"), netip.Addr{}, "eth0", false, "fast", note)
		b.Watch(ip("192.0.2.1"), netip.Addr{}, "", false, "fast", note)
		bfdWaitState(t, a, "192.0.2.2", "Up", 15*time.Second)
		bfdWaitState(t, b, "192.0.2.1", "Up", 15*time.Second)

		stick()
		disc := bfdPeer(b, "192.0.2.1").LocalDisc
		pkt := (&bfdPacket{Version: 1, State: bfdUp, DetectMult: 4, MyDisc: disc, DesiredMinTx: 50000, RequiredMinRx: 50000}).encode()
		fed := make(chan struct{})
		go func() {
			defer close(fed)
			a.Watch(ip("192.0.2.9"), netip.Addr{}, "eth9", false, "fast", func(bool) {}) // its socket never opens
			for end := time.Now().Add(2500 * time.Millisecond); time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
				a.receiveIn(pkt, ip("192.0.2.2"), false, 255, bfdArrival{known: true}) // asks where eth0 is
			}
		}()
		select {
		case <-fed:
		case <-time.After(10 * time.Second):
			return errors.New("a new session or a received packet waits for the stuck kernel")
		}
		if asked.Load() < 2 {
			return fmt.Errorf("the test asked the stuck kernel only %d times", asked.Load())
		}
		if n := downs.Load(); n != 0 {
			return fmt.Errorf("%d sessions went down", n)
		}
		if s := bfdState(a, "192.0.2.9"); s != "Down" {
			return fmt.Errorf("the session without a socket: %s", s)
		}
		return nil
	})
}

// Many devices that came and went must not take the answers about those in use with them:
// without an answer the packets of a running session are dropped.
func TestBFDFactsInUseStay(t *testing.T) {
	var f bfdFacts
	ask := func(bfdFact) bfdFact { return bfdFact{vrf: "red", ok: true} }
	for i := range bfdFactsMax {
		f.fact(bfdQuestion{about: "index", idx: i}, true, ask)
	}
	for i := range 100 {
		f.m[bfdQuestion{about: "index", idx: i}].at = time.Now().Add(-time.Minute)
	}
	f.fact(bfdQuestion{about: "index", idx: bfdFactsMax}, true, ask)
	if len(f.m) != bfdFactsMax+1-100 {
		t.Errorf("%d answers", len(f.m))
	}
	never := func(bfdFact) bfdFact { select {} }
	if a := f.fact(bfdQuestion{about: "index", idx: 100}, false, never); !a.asked || a.vrf != "red" {
		t.Errorf("an answer in use is gone: %+v", a)
	}
}

// The first packets of a new interface wait for the answer about it, and only they do.
func TestBFDFirstPacketOfInterfaceWaits(t *testing.T) {
	b := newBFD(nil)
	b.log = discardLogger()
	b.running = true
	answer := make(chan string)
	b.vrfOf = func(string) (string, bool) { return <-answer, true }
	b.facts.m = map[bfdQuestion]*bfdFact{}
	q := bfdQuestion{about: "index", idx: 7}
	ask := func(bfdFact) (a bfdFact) { a.name = "eth7"; a.vrf, a.ok = b.vrfOf("eth7"); return a }
	b.facts.fact(q, false, ask) // what arrival asks, without a real interface

	got := make(chan bfdArrival, 200)
	start := time.Now()
	for range 100 {
		b.accept(7, func(in bfdArrival) { got <- in })
	}
	b.accept(0, func(in bfdArrival) { got <- in })
	if in := <-got; in.known || time.Since(start) > time.Second {
		t.Fatalf("a packet without an interface waited: %+v", in)
	}
	if len(got) != 0 {
		t.Fatal("a packet was accepted before its interface was known")
	}
	answer <- "red"
	for range 64 {
		if in := <-got; in.vrf != "red" || !in.known {
			t.Fatalf("arrived in %+v", in)
		}
	}
	if len(got) != 0 {
		t.Errorf("%d packets too many were kept", len(got))
	}
}
