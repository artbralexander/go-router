package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type bfdWire struct {
	mu   sync.Mutex
	mgrs map[netip.Addr]*BFD
	cut  bool
	sent atomic.Int64
	tap  func([]byte)
	q    chan func() // in-order asynchronous delivery, like a real network
}

type bfdMemSender struct {
	w           *bfdWire
	local, peer netip.Addr
	multi       bool
}

func (s *bfdMemSender) Send(b []byte) error {
	s.w.mu.Lock()
	cut, dst := s.w.cut, s.w.mgrs[s.peer]
	s.w.mu.Unlock()
	s.w.sent.Add(1)
	if dst == nil && s.w.tap != nil {
		s.w.tap(append([]byte(nil), b...))
	}
	if !cut && dst != nil {
		buf := append([]byte(nil), b...)
		s.w.q <- func() { dst.receive(buf, s.local, s.multi, 255) }
	}
	return nil
}
func (s *bfdMemSender) LocalAddr() netip.Addr { return s.local }
func (s *bfdMemSender) Close()                {}

type bfdIdleListener struct{ ch chan struct{} }

func (l *bfdIdleListener) Recv() ([]byte, netip.Addr, int, bfdTo, error) {
	<-l.ch
	return nil, netip.Addr{}, -1, bfdTo{}, context.Canceled
}
func (l *bfdIdleListener) Close() { close(l.ch) }

func (w *bfdWire) node(t *testing.T, addr string, cfg BFDConfig) *BFD {
	t.Helper()
	a := netip.MustParseAddr(addr)
	b := newBFD(&cfg)
	b.log = discardLogger()
	b.dial = func(peer, _ netip.Addr, _ string, multi bool) (bfdSender, error) {
		return &bfdMemSender{w: w, local: a, peer: peer, multi: multi}, nil
	}
	b.listen = func(int) (bfdListener, error) { return &bfdIdleListener{ch: make(chan struct{})}, nil }
	w.mu.Lock()
	w.mgrs[a] = b
	w.mu.Unlock()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	b.init()
	go b.Run(ctx)
	return b
}

func (w *bfdWire) setCut(cut bool) {
	w.mu.Lock()
	w.cut = cut
	w.mu.Unlock()
}

func newBFDWire() *bfdWire {
	w := &bfdWire{mgrs: map[netip.Addr]*BFD{}, q: make(chan func(), 4096)}
	go func() {
		for f := range w.q {
			f()
		}
	}()
	return w
}

func fastBFD(peer string) BFDPeerConf {
	return BFDPeerConf{Address: peer, BFDProfile: BFDProfile{MinRx: 50, MinTx: 50, DetectMult: 3}}
}

func bfdState(b *BFD, peer string) string {
	for _, p := range b.Status().Peers {
		if p.Peer == peer {
			return p.State
		}
	}
	return "none"
}

func bfdWaitState(t *testing.T, b *BFD, peer, want string, d time.Duration) {
	t.Helper()
	eventually(t, d, peer+" "+want, func() bool { return bfdState(b, peer) == want })
}

func TestBFDPacketRoundTrip(t *testing.T) {
	in := bfdPacket{Version: 1, Diag: bfdDiagTimeExpired, State: bfdUp, Poll: true, DetectMult: 5,
		MyDisc: 7, YourDisc: 9, DesiredMinTx: 300000, RequiredMinRx: 400000, EchoRx: 50000}
	out, err := parseBFD(in.encode())
	if err != nil || *out != in {
		t.Fatalf("round trip: %+v %v", out, err)
	}
	bad := map[string]func(b []byte){
		"version":  func(b []byte) { b[0] = 2 << 5 },
		"mult":     func(b []byte) { b[2] = 0 },
		"mydisc":   func(b []byte) { b[4], b[5], b[6], b[7] = 0, 0, 0, 0 },
		"yourdisc": func(b []byte) { b[8], b[9], b[10], b[11] = 0, 0, 0, 0 },
		"multi":    func(b []byte) { b[1] |= 1 },
		"length":   func(b []byte) { b[3] = 40 },
		"auth":     func(b []byte) { b[1] |= 4 },
	}
	for name, mut := range bad {
		b := in.encode()
		mut(b)
		if _, err := parseBFD(b); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := parseBFD(make([]byte, 10)); err == nil {
		t.Error("short packet accepted")
	}
	// A Down packet may carry a zero Your Discriminator.
	d := bfdPacket{Version: 1, State: bfdDown, DetectMult: 3, MyDisc: 1}
	if _, err := parseBFD(d.encode()); err != nil {
		t.Errorf("down with zero your-disc: %v", err)
	}
}

func TestBFDValidate(t *testing.T) {
	cases := map[string]BFDConfig{
		"bad addr":   {Peers: []BFDPeerConf{{Address: "x"}}},
		"mult 1":     {Peers: []BFDPeerConf{{Address: "10.0.0.1", BFDProfile: BFDProfile{DetectMult: 1}}}},
		"interval":   {Peers: []BFDPeerConf{{Address: "10.0.0.1", BFDProfile: BFDProfile{MinRx: 5}}}},
		"profile":    {Peers: []BFDPeerConf{{Address: "10.0.0.1", Profile: "nope"}}},
		"multi ifc":  {Peers: []BFDPeerConf{{Address: "10.0.0.1", Multihop: true, Interface: "eth0", LocalAddress: "10.0.0.2"}}},
		"multi nolo": {Peers: []BFDPeerConf{{Address: "10.0.0.1", Multihop: true}}},
		"ll noifc":   {Peers: []BFDPeerConf{{Address: "fe80::1"}}},
		"dup":        {Peers: []BFDPeerConf{{Address: "10.0.0.1"}, {Address: "10.0.0.1"}}},
		"local fam":  {Peers: []BFDPeerConf{{Address: "10.0.0.1", LocalAddress: "fd00::1"}}},
		"dup prof":   {Profiles: []BFDProfile{{Name: "a"}, {Name: "a"}}},
	}
	for n, c := range cases {
		if validateBFD(&c) == nil {
			t.Errorf("%s: accepted", n)
		}
	}
	ok := BFDConfig{Profiles: []BFDProfile{{Name: "fast", MinRx: 100}}, Peers: []BFDPeerConf{
		{Address: "10.0.0.1", Profile: "fast"}, {Address: "fe80::1", Interface: "eth0"},
		{Address: "10.0.0.1", Multihop: true, LocalAddress: "10.0.0.2"}}}
	if err := validateBFD(&ok); err != nil {
		t.Error(err)
	}
}

func TestBFDSessionUpAndDetect(t *testing.T) {
	t.Parallel()
	steady(t, 200*time.Millisecond, 40*time.Millisecond, func() error {
		w := newBFDWire()
		a := w.node(t, "10.0.0.1", BFDConfig{Peers: []BFDPeerConf{fastBFD("10.0.0.2")}})
		b := w.node(t, "10.0.0.2", BFDConfig{Peers: []BFDPeerConf{fastBFD("10.0.0.1")}})
		bothUp := func() error {
			return within(10*time.Second, "both ends up", func() bool {
				return bfdState(a, "10.0.0.2") == "Up" && bfdState(b, "10.0.0.1") == "Up"
			})
		}
		if err := bothUp(); err != nil {
			return err
		}
		// The poll sequence must lower the transmit rate from the 1 s start-up rate.
		if err := within(5*time.Second, "the detect time of the negotiated 150 ms", func() bool {
			p := a.Status().Peers[0]
			return p.DetectMs > 0 && p.DetectMs <= 160
		}); err != nil {
			return err
		}
		w.setCut(true)
		start := time.Now()
		if err := within(2*time.Second, "the failure", func() bool { return bfdState(a, "10.0.0.2") == "Down" }); err != nil {
			return err
		}
		if d := time.Since(start); d > time.Second {
			return fmt.Errorf("detection took %v", d)
		}
		if p := a.Status().Peers[0]; p.Diag != "Control Detection Time Expired" || p.DownCount != 1 {
			return fmt.Errorf("status %+v", p)
		}
		w.setCut(false)
		if err := bothUp(); err != nil {
			return err
		}
		if p := a.Status().Peers[0]; p.UpCount != 2 {
			return fmt.Errorf("up count %d", p.UpCount)
		}
		return nil
	})
}

func TestBFDNegotiatesSlowerPeer(t *testing.T) {
	w := newBFDWire()
	a := w.node(t, "10.0.0.1", BFDConfig{Peers: []BFDPeerConf{fastBFD("10.0.0.2")}})
	slow := fastBFD("10.0.0.1")
	slow.MinRx, slow.MinTx, slow.DetectMult = 200, 200, 4
	w.node(t, "10.0.0.2", BFDConfig{Peers: []BFDPeerConf{slow}})
	bfdWaitState(t, a, "10.0.0.2", "Up", 10*time.Second)
	// detect = remote multiplier 4 * max(our rx 50, remote tx 200) = 800 ms
	eventually(t, 5*time.Second, "detect time 800 ms", func() bool { return a.Status().Peers[0].DetectMs == 800 })
}

func TestBFDPassiveWaitsForPeer(t *testing.T) {
	t.Parallel()
	w := newBFDWire()
	pas := fastBFD("10.0.0.2")
	pas.Passive = true
	a := w.node(t, "10.0.0.1", BFDConfig{Peers: []BFDPeerConf{pas}})
	time.Sleep(1500 * time.Millisecond)
	if n := a.Status().Peers[0].TxPackets; n != 0 {
		t.Fatalf("passive session sent %d packets before hearing the peer", n)
	}
	w.node(t, "10.0.0.2", BFDConfig{Peers: []BFDPeerConf{fastBFD("10.0.0.1")}})
	bfdWaitState(t, a, "10.0.0.2", "Up", 10*time.Second)
}

func TestBFDShutdownSignalsPeer(t *testing.T) {
	t.Parallel()
	w := newBFDWire()
	a := w.node(t, "10.0.0.1", BFDConfig{Peers: []BFDPeerConf{fastBFD("10.0.0.2")}})
	sd := fastBFD("10.0.0.1")
	sd.Shutdown = true
	b := w.node(t, "10.0.0.2", BFDConfig{Peers: []BFDPeerConf{sd}})
	time.Sleep(1500 * time.Millisecond)
	if s := bfdState(b, "10.0.0.1"); s != "AdminDown" {
		t.Fatalf("shutdown session is %s", s)
	}
	if s := bfdState(a, "10.0.0.2"); s == "Up" || s == "Init" {
		t.Fatalf("peer came up against an admin-down session: %s", s)
	}
}

func TestBFDWatchCallbacks(t *testing.T) {
	t.Parallel()
	steady(t, 900*time.Millisecond, 400*time.Millisecond, func() error {
		w := newBFDWire()
		a := w.node(t, "10.0.0.1", BFDConfig{})
		w.node(t, "10.0.0.2", BFDConfig{Peers: []BFDPeerConf{fastBFD("10.0.0.1")}})
		var events []bool
		var mu sync.Mutex
		// Watch creates the session on demand using the default 300 ms timers.
		cancel := a.Watch(netip.MustParseAddr("10.0.0.2"), netip.Addr{}, "", false, "", func(up bool) {
			mu.Lock()
			events = append(events, up)
			mu.Unlock()
		})
		if err := within(15*time.Second, "Up", func() bool { return bfdState(a, "10.0.0.2") == "Up" }); err != nil {
			return err
		}
		w.setCut(true)
		if err := within(5*time.Second, "Down", func() bool { return bfdState(a, "10.0.0.2") == "Down" }); err != nil {
			return err
		}
		// the callbacks run beside the session
		told := func() bool { mu.Lock(); defer mu.Unlock(); return len(events) >= 2 }
		if err := within(2*time.Second, "the callbacks", told); err != nil {
			return err
		}
		mu.Lock()
		got := slices.Clone(events)
		mu.Unlock()
		if !slices.Equal(got, []bool{true, false}) {
			return fmt.Errorf("events %v", got)
		}
		if a.IsUp(netip.MustParseAddr("10.0.0.2"), netip.Addr{}, "", false) {
			return errors.New("IsUp after failure")
		}
		cancel()
		if len(a.Status().Peers) != 0 {
			return errors.New("watched-only session not removed after cancel")
		}
		return nil
	})
}

func TestBFDProfileDefaults(t *testing.T) {
	b := newBFD(&BFDConfig{Profiles: []BFDProfile{{Name: "p", DetectMult: 5, MinRx: 100}}})
	m, rx, tx, _, _ := b.resolveParams("p", BFDProfile{MinTx: 40})
	if m != 5 || rx != 100000 || tx != 40000 {
		t.Errorf("got %d %d %d", m, rx, tx)
	}
	m, rx, tx, _, _ = b.resolveParams("", BFDProfile{})
	if m != 3 || rx != 300000 || tx != 300000 {
		t.Errorf("defaults %d %d %d", m, rx, tx)
	}
}

func TestBFDIgnoresUnknownSource(t *testing.T) {
	w := newBFDWire()
	a := w.node(t, "10.0.0.1", BFDConfig{Peers: []BFDPeerConf{fastBFD("10.0.0.2")}})
	p := bfdPacket{Version: 1, State: bfdUp, DetectMult: 3, MyDisc: 5, YourDisc: 99, DesiredMinTx: 1000, RequiredMinRx: 1000}
	a.receive(p.encode(), netip.MustParseAddr("10.9.9.9"), false, 255)
	p.YourDisc = 0
	p.State = bfdDown
	a.receive(p.encode(), netip.MustParseAddr("10.9.9.9"), false, 255)
	if s := a.Status().Peers[0]; s.RxPackets != 0 {
		t.Errorf("accepted packets from a stranger: %+v", s)
	}
}

func TestBFDIOSRoundTrip(t *testing.T) {
	txt := `router-id 1.1.1.1
interface eth0
 ip address 10.0.0.1/24
 ip ospf 1 area 0
 ip ospf bfd
 ipv6 address 2001:db8::1/64
 ipv6 ospf 1 area 0
 ipv6 ospf bfd
 ip router isis
 isis bfd
router ospf 1
 router-id 1.1.1.1
ipv6 router ospf 1
router isis
 net 49.0001.0000.0000.0001.00
router bgp 65000
 neighbor 10.0.0.2 remote-as 65001
 neighbor 10.0.0.2 bfd
 neighbor 10.0.0.3 remote-as 65002
 neighbor 10.0.0.3 fall-over bfd profile fast
bfd
 profile fast
  detect-multiplier 5
  receive-interval 100
  transmit-interval 120
 peer 10.0.0.2 interface eth0
  profile fast
  passive-mode
 peer 10.9.9.9 multihop local-address 10.0.0.1
  minimum-ttl 250
  detect-multiplier 4
  shutdown
  description far router
 peer fe80::1 interface eth0
`
	c, err := parseIOS(txt)
	if err != nil {
		t.Fatal(err)
	}
	bf := c.BFD
	if bf == nil || len(bf.Profiles) != 1 || len(bf.Peers) != 3 {
		t.Fatalf("bfd %+v", bf)
	}
	if p := bf.Profiles[0]; p.Name != "fast" || p.DetectMult != 5 || p.MinRx != 100 || p.MinTx != 120 {
		t.Errorf("profile %+v", p)
	}
	p0, p1 := bf.Peers[0], bf.Peers[1]
	if p0.Interface != "eth0" || p0.Profile != "fast" || !p0.Passive {
		t.Errorf("peer0 %+v", p0)
	}
	if !p1.Multihop || p1.LocalAddress != "10.0.0.1" || p1.DetectMult != 4 || p1.MinimumTTL != 250 || !p1.Shutdown || p1.Description != "far router" {
		t.Errorf("peer1 %+v", p1)
	}
	n := c.BGP.Neighbors
	if !n[0].BFD || n[0].BFDProfile != "" || !n[1].BFD || n[1].BFDProfile != "fast" {
		t.Errorf("neighbors %+v", n)
	}
	if !c.OSPF.Interfaces[0].BFD || !c.OSPF6.Interfaces[0].BFD || !c.ISIS.Interfaces[0].BFD {
		t.Error("interface bfd flags lost")
	}
	if !needBFD(c) {
		t.Error("needBFD")
	}
	txt2 := renderIOS(c)
	c2, err := parseIOS(txt2)
	if err != nil {
		t.Fatalf("reparse: %v\n%s", err, txt2)
	}
	if txt3 := renderIOS(c2); txt3 != txt2 {
		t.Errorf("round trip differs:\n%s\n---\n%s", txt2, txt3)
	}
}

func TestBFDJSONConfig(t *testing.T) {
	js := `{"router_id":"1.1.1.1","bfd":{"profiles":[{"name":"p","detect_multiplier":4}],
	  "peers":[{"address":"10.0.0.2","profile":"p","interface":"eth0"}]}}`
	c, err := parseConfig([]byte(js))
	if err != nil {
		t.Fatal(err)
	}
	if len(c.BFD.Peers) != 1 || c.BFD.Peers[0].Profile != "p" {
		t.Errorf("%+v", c.BFD)
	}
	if _, err := parseConfig([]byte(`{"router_id":"1.1.1.1","bfd":{"peers":[{"address":"10.0.0.2","profile":"nope"}]}}`)); err == nil {
		t.Error("unknown profile accepted")
	}
}

func TestBFDCLIShow(t *testing.T) {
	_, c, out := newFakeRouter(t)
	st := BFDStatus{Peers: []BFDPeerStatus{{Peer: "10.0.0.2", Local: "10.0.0.1", Interface: "eth0", State: "Up", RemoteState: "Up",
		Diag: "No Diagnostic", RemoteDiag: "No Diagnostic", LocalDisc: 11, RemoteDisc: 22, DetectMult: 3, RemoteMult: 3,
		RxMs: 300, TxMs: 300, RemoteRxMs: 300, RemoteTxMs: 300, UptimeSec: 125, RxPackets: 50, TxPackets: 51, UpCount: 1}}}
	// the fake router has no /api/bfd; serve one next to it
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { json.NewEncoder(w).Encode(st) }))
	defer srv.Close()
	c.api = strings.TrimPrefix(srv.URL, "http://")
	got := cliRun(t, c, out, "show bfd peers")
	wantLines(t, got, "BFD Peers:", "peer 10.0.0.2 local-address 10.0.0.1 vrf default interface eth0", "ID: 11", "Remote ID: 22",
		"Status: up", "Uptime: 2 minute(s), 5 second(s)", "Diagnostics: ok", "Detect-multiplier: 3", "Receive interval: 300ms")
	wantLines(t, cliRun(t, c, out, "show bfd peers brief"), "Session count: 1", "SessionId", "11", "10.0.0.2", "up")
	wantLines(t, cliRun(t, c, out, "show bfd peers counters"), "Control packet input: 50 packets", "Control packet output: 51 packets", "Session up events: 1")
	wantLines(t, cliRun(t, c, out, "show bfd peer 10.0.0.2"), "peer 10.0.0.2")
	wantLines(t, cliRun(t, c, out, "show bfd peer 9.9.9.9"), "No BFD peer 9.9.9.9")
}

// Going Up must switch to the configured fast rate at once, even when the
// peer never answers the poll: its detect time shrinks as soon as it reads our
// new interval.
func TestBFDFastRateWithoutFinal(t *testing.T) {
	t.Parallel()
	steady(t, 700*time.Millisecond, 100*time.Millisecond, func() error {
		w := newBFDWire()
		var mu sync.Mutex
		var times []time.Time
		var disc uint32
		w.tap = func(b []byte) {
			p, err := parseBFD(b)
			if err != nil {
				return
			}
			mu.Lock()
			disc = p.MyDisc
			if p.State == bfdUp {
				times = append(times, time.Now())
			}
			mu.Unlock()
		}
		a := w.node(t, "10.0.0.1", BFDConfig{Peers: []BFDPeerConf{fastBFD("10.0.0.2")}})
		peer := netip.MustParseAddr("10.0.0.2")
		send := func(state uint8, your uint32) {
			p := bfdPacket{Version: 1, State: state, DetectMult: 3, MyDisc: 777, YourDisc: your, DesiredMinTx: 50000, RequiredMinRx: 50000}
			a.receive(p.encode(), peer, false, 255)
		}
		send(bfdDown, 0)
		send(bfdInit, a.Status().Peers[0].LocalDisc)
		if s := bfdState(a, "10.0.0.2"); s != "Up" {
			return fmt.Errorf("state %s", s)
		}
		// keep the session alive without ever answering the poll (no Final bit)
		end := time.Now().Add(700 * time.Millisecond)
		for time.Now().Before(end) {
			send(bfdUp, a.Status().Peers[0].LocalDisc)
			time.Sleep(30 * time.Millisecond)
		}
		mu.Lock()
		defer mu.Unlock()
		_ = disc
		if len(times) < 8 {
			return fmt.Errorf("only %d Up packets in 700 ms; the transmit rate stayed slow", len(times))
		}
		return nil
	})
}

func TestBFDTTLCheck(t *testing.T) {
	w := newBFDWire()
	mh := BFDPeerConf{Address: "10.0.0.3", Multihop: true, LocalAddress: "10.0.0.1", MinimumTTL: 250}
	a := w.node(t, "10.0.0.1", BFDConfig{Peers: []BFDPeerConf{fastBFD("10.0.0.2"), mh}})
	p := bfdPacket{Version: 1, State: bfdDown, DetectMult: 3, MyDisc: 5, DesiredMinTx: 1000000, RequiredMinRx: 1000000}
	rx := func(peer string) (n uint64, drops uint64) {
		for _, s := range a.Status().Peers {
			if s.Peer == peer {
				return s.RxPackets, s.TTLDrops
			}
		}
		return
	}
	a.receive(p.encode(), netip.MustParseAddr("10.0.0.2"), false, 254) // crossed a router
	if n, d := rx("10.0.0.2"); n != 0 || d != 1 {
		t.Errorf("single hop with TTL 254: rx %d drops %d", n, d)
	}
	a.receive(p.encode(), netip.MustParseAddr("10.0.0.2"), false, 255)
	a.receive(p.encode(), netip.MustParseAddr("10.0.0.2"), false, -1) // unknown: accepted
	if n, _ := rx("10.0.0.2"); n != 2 {
		t.Errorf("rx %d", n)
	}
	a.receive(p.encode(), netip.MustParseAddr("10.0.0.3"), true, 249)
	a.receive(p.encode(), netip.MustParseAddr("10.0.0.3"), true, 250)
	if n, d := rx("10.0.0.3"); n != 1 || d != 1 {
		t.Errorf("multihop: rx %d drops %d", n, d)
	}
	if err := validateBFD(&BFDConfig{Peers: []BFDPeerConf{{Address: "10.0.0.2", MinimumTTL: 5}}}); err == nil {
		t.Error("minimum-ttl accepted on a single-hop peer")
	}
}

// A peer that restarts (new discriminator, state Down) must pull an Up session down at once.
func TestBFDPeerRestartDetected(t *testing.T) {
	w := newBFDWire()
	a := w.node(t, "10.0.0.1", BFDConfig{Peers: []BFDPeerConf{fastBFD("10.0.0.2")}})
	peer := netip.MustParseAddr("10.0.0.2")
	send := func(state uint8, my, your uint32) {
		p := bfdPacket{Version: 1, State: state, DetectMult: 3, MyDisc: my, YourDisc: your, DesiredMinTx: 50000, RequiredMinRx: 50000}
		a.receive(p.encode(), peer, false, 255)
	}
	mine := a.Status().Peers[0].LocalDisc
	send(bfdDown, 100, 0)
	send(bfdInit, 100, mine)
	if s := bfdState(a, "10.0.0.2"); s != "Up" {
		t.Fatalf("state %s", s)
	}
	send(bfdDown, 200, 0) // the peer came back with a new discriminator
	if s := bfdState(a, "10.0.0.2"); s != "Down" {
		t.Fatalf("state %s after the peer restarted", s)
	}
	send(bfdInit, 200, mine)
	if s := bfdState(a, "10.0.0.2"); s != "Up" {
		t.Fatalf("state %s after the new handshake", s)
	}
	if p := a.Status().Peers[0]; p.RemoteDisc != 200 {
		t.Errorf("remote discriminator %d", p.RemoteDisc)
	}
}

func TestBFDStaticRouteIOS(t *testing.T) {
	txt := `router-id 1.1.1.1
ip route 10.20.0.0 255.255.0.0 192.168.1.254 bfd
ip route 10.21.0.0/16 192.168.1.253 5 bfd multi-hop source 192.168.1.1 profile fast
ip route 10.22.0.0/16 192.168.1.252 bfd profile fast source 192.168.1.1
ipv6 route 2001:db8:9::/48 fe80::1 bfd
bfd
 profile fast
`
	c, err := parseIOS(txt)
	if err != nil {
		t.Fatal(err)
	}
	r := c.StaticRoutes
	if len(r) != 4 || !r[0].BFD || r[0].Distance != 0 || r[0].BFDMultihop {
		t.Fatalf("routes %+v", r)
	}
	if !r[1].BFD || !r[1].BFDMultihop || r[1].BFDSource != "192.168.1.1" || r[1].BFDProfile != "fast" || r[1].Distance != 5 {
		t.Errorf("route 1 %+v", r[1])
	}
	if r[2].BFDProfile != "fast" || r[2].BFDSource != "192.168.1.1" {
		t.Errorf("route 2 %+v", r[2])
	}
	if !needBFD(c) {
		t.Error("needBFD ignores static routes")
	}
	out := renderIOS(c)
	c2, err := parseIOS(out)
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if renderIOS(c2) != out {
		t.Errorf("round trip differs\n%s", out)
	}
	for _, want := range []string{"ip route 10.20.0.0 255.255.0.0 192.168.1.254 bfd\n", "ip route 10.21.0.0 255.255.0.0 192.168.1.253 5 bfd multi-hop source 192.168.1.1 profile fast\n", "ipv6 route 2001:db8:9::/48 fe80::1 bfd\n"} {
		if !strings.Contains(out, want) {
			t.Errorf("render lacks %q\n%s", want, out)
		}
	}
	bad := `router-id 1.1.1.1
ip route 10.20.0.0/16 192.168.1.254 bfd multi-hop
`
	if _, err := parseIOS(bad); err == nil {
		t.Error("multihop without source accepted")
	}
}

func TestBFDStaticRouteFollowsSession(t *testing.T) {
	t.Parallel()
	w := newBFDWire()
	a := w.node(t, "10.0.0.1", BFDConfig{})
	w.node(t, "10.0.0.2", BFDConfig{Peers: []BFDPeerConf{fastBFD("10.0.0.1")}})
	rib := newMainRIB(nil)
	rib.Set(&Route{Prefix: netip.MustParsePrefix("10.0.0.0/24"), Proto: "connected", Distance: 0})
	cut := func(yes bool) {
		w.mu.Lock()
		defer w.mu.Unlock()
		w.cut = yes
	}
	cut(true) // the session cannot come up before the test has looked
	s := newStaticLinks(rib, func(string) (int, bool, string) { return 0, false, "" })
	s.bfd = func() *BFD { return a }
	s.set([]StaticRoute{{Prefix: "10.9.0.0/16", NextHop: "10.0.0.2", BFD: true}})
	has := func() bool {
		for _, x := range rib.Selected() {
			if x.Prefix == netip.MustParsePrefix("10.9.0.0/16") {
				return true
			}
		}
		return false
	}
	if has() {
		t.Fatal("route installed before BFD is up")
	}
	cut(false)
	eventually(t, 15*time.Second, "route installed once BFD is up", has)
	cut(true)
	eventually(t, 5*time.Second, "route withdrawn when BFD goes down", func() bool { return !has() })
}

// A client that names the local address and one that does not share one multihop session.
func TestBFDWatchSharesSession(t *testing.T) {
	w := newBFDWire()
	a := w.node(t, "10.0.0.1", BFDConfig{})
	a.srcFor = func(netip.Addr, string) netip.Addr { return netip.MustParseAddr("10.0.0.1") }
	peer := netip.MustParseAddr("10.0.0.2")
	c1 := a.Watch(peer, netip.Addr{}, "", true, "", func(bool) {})
	c2 := a.Watch(peer, netip.MustParseAddr("10.0.0.1"), "", true, "", func(bool) {})
	if n := len(a.Status().Peers); n != 1 {
		t.Fatalf("%d sessions, want one shared", n)
	}
	if p := a.Status().Peers[0]; p.Clients != 2 || p.Local != "10.0.0.1" {
		t.Errorf("%+v", p)
	}
	c1()
	if n := len(a.Status().Peers); n != 1 {
		t.Error("session removed while a client remains")
	}
	c2()
	if n := len(a.Status().Peers); n != 0 {
		t.Error("session kept with no clients")
	}
}

// ---- echo function and demand mode

// echoLoop is the fake echo path: a probe sent by one node is "forwarded back" by the
// peer's kernel to the same node, unless the path is cut.
type echoLoop struct {
	w   *bfdWire
	me  *BFD
	cut *atomic.Bool
}

func (e *echoLoop) SendEcho(p []byte) error {
	if e.cut.Load() {
		return nil
	}
	buf := append([]byte(nil), p...)
	e.w.q <- func() { e.me.receiveEcho(buf, bfdArrival{}) }
	return nil
}
func (e *echoLoop) Close() {}

func echoNode(t *testing.T, w *bfdWire, addr string, peers ...BFDPeerConf) (*BFD, *atomic.Bool) {
	cfg := BFDConfig{Peers: peers}
	cut := &atomic.Bool{}
	b := newBFD(&cfg)
	b.log = discardLogger()
	a := netip.MustParseAddr(addr)
	b.dial = func(peer, _ netip.Addr, _ string, multi bool) (bfdSender, error) {
		return &bfdMemSender{w: w, local: a, peer: peer, multi: multi}, nil
	}
	b.dialEcho = func(netip.Addr, netip.Addr, string) (bfdEchoer, error) { return &echoLoop{w: w, me: b, cut: cut}, nil }
	b.listen = func(int) (bfdListener, error) { return &bfdIdleListener{ch: make(chan struct{})}, nil }
	w.mu.Lock()
	w.mgrs[a] = b
	w.mu.Unlock()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	b.init()
	go b.Run(ctx)
	return b, cut
}

func bfdPeer(b *BFD, peer string) BFDPeerStatus {
	for _, p := range b.Status().Peers {
		if p.Peer == peer {
			return p
		}
	}
	return BFDPeerStatus{}
}

// echoPeer sends echo every 100 ms, so that a session goes down after 300 ms without one.
// At 20 ms a busy machine that did not run the test for 60 ms took the session down, and
// rightly so.
func echoPeer(peer string, demand bool) BFDPeerConf {
	c := fastBFD(peer)
	c.Echo, c.EchoTx, c.EchoRx, c.Demand = true, 100, 100, demand
	return c
}

func TestBFDEchoDetectsAFailureControlPacketsWouldMissSoon(t *testing.T) {
	t.Parallel()
	steady(t, 300*time.Millisecond, 60*time.Millisecond, func() error {
		w := newBFDWire()
		a, cutA := echoNode(t, w, "10.0.0.1", echoPeer("10.0.0.2", false))
		b, _ := echoNode(t, w, "10.0.0.2", echoPeer("10.0.0.1", false))
		bfdWaitState(t, a, "10.0.0.2", "Up", 5*time.Second)
		bfdWaitState(t, b, "10.0.0.1", "Up", 5*time.Second)
		eventually(t, 5*time.Second, "echo active on both", func() bool {
			return bfdPeer(a, "10.0.0.2").EchoActive && bfdPeer(b, "10.0.0.1").EchoActive
		})
		eventually(t, 5*time.Second, "echo flowing", func() bool {
			p := bfdPeer(a, "10.0.0.2")
			return p.EchoSent >= 5 && p.EchoReceived >= 5 && p.State == "Up"
		})
		// control packets are slow while echo runs: far fewer than one per 50 ms
		before := bfdPeer(a, "10.0.0.2").TxPackets
		time.Sleep(500 * time.Millisecond)
		if n := bfdPeer(a, "10.0.0.2").TxPackets - before; n > 3 {
			return fmt.Errorf("%d control packets in 500 ms while echo is active", n)
		}
		// the forwarding path drops echo packets: echo notices it (3 x 100 ms) long before the
		// control packets would (3 x the 1 s slow rate). The diagnostic proves which one did; the
		// bound is the control detection time, not a guess at scheduling, which a loaded
		// race-detector run stretched past an earlier 1.5 s limit.
		start := time.Now()
		cutA.Store(true)
		bfdWaitState(t, a, "10.0.0.2", "Down", 5*time.Second)
		if d, ctl := time.Since(start), 3*bfdSlowTx; d >= ctl {
			return fmt.Errorf("took %v, no faster than control packets (%v)", d, ctl)
		}
		if p := bfdPeer(a, "10.0.0.2"); p.Diag != bfdDiagName(bfdDiagEchoFailed) {
			return fmt.Errorf("diag %q", p.Diag)
		}
		return nil
	})
}

func TestBFDEchoNeedsPeerSupport(t *testing.T) {
	t.Parallel()
	w := newBFDWire()
	a, _ := echoNode(t, w, "10.0.0.1", echoPeer("10.0.0.2", false))
	// the peer has no echo configured: it advertises Required Min Echo RX = 0
	plain := w.node(t, "10.0.0.2", BFDConfig{Peers: []BFDPeerConf{fastBFD("10.0.0.1")}})
	bfdWaitState(t, a, "10.0.0.2", "Up", 5*time.Second)
	bfdWaitState(t, plain, "10.0.0.1", "Up", 5*time.Second)
	time.Sleep(500 * time.Millisecond)
	if p := bfdPeer(a, "10.0.0.2"); p.EchoActive || p.EchoSent != 0 {
		t.Errorf("echo ran against a peer that does not loop it: %+v", p)
	}
}

func TestBFDDemandMode(t *testing.T) {
	t.Parallel()
	steady(t, 300*time.Millisecond, 60*time.Millisecond, func() error {
		w := newBFDWire()
		a, cutA := echoNode(t, w, "10.0.0.1", echoPeer("10.0.0.2", true)) // a demands
		b, _ := echoNode(t, w, "10.0.0.2", echoPeer("10.0.0.1", false))
		bfdWaitState(t, a, "10.0.0.2", "Up", 5*time.Second)
		bfdWaitState(t, b, "10.0.0.1", "Up", 5*time.Second)
		if err := within(5*time.Second, "b sees the demand", func() bool { return bfdPeer(b, "10.0.0.1").PeerDemand }); err != nil {
			return err
		}
		// b sends no periodic control packets now (only answers to polls)
		time.Sleep(200 * time.Millisecond)
		before := bfdPeer(b, "10.0.0.1").TxPackets
		time.Sleep(1500 * time.Millisecond)
		if n := bfdPeer(b, "10.0.0.1").TxPackets - before; n > 4 {
			return fmt.Errorf("demanded side still sent %d control packets in 1.5 s", n)
		}
		// and the silence does not take either session down
		if bfdState(a, "10.0.0.2") != "Up" || bfdState(b, "10.0.0.1") != "Up" {
			return fmt.Errorf("sessions fell over: %s %s", bfdState(a, "10.0.0.2"), bfdState(b, "10.0.0.1"))
		}
		// a's echo path breaks: a goes Down, and tells b
		cutA.Store(true)
		bfdWaitState(t, a, "10.0.0.2", "Down", 3*time.Second)
		bfdWaitState(t, b, "10.0.0.1", "Down", 5*time.Second)
		return nil
	})
}

func TestBFDDemandNeedsEchoAndConfig(t *testing.T) {
	c := &BFDConfig{Peers: []BFDPeerConf{{Address: "10.0.0.2", BFDProfile: BFDProfile{Demand: true}}}}
	if validateBFD(c) == nil {
		t.Error("demand without echo accepted")
	}
	c = &BFDConfig{Peers: []BFDPeerConf{{Address: "10.0.0.2", Multihop: true, LocalAddress: "10.0.0.1", BFDProfile: BFDProfile{Echo: true}}}}
	if validateBFD(c) == nil {
		t.Error("echo on a multihop peer accepted")
	}
	c = &BFDConfig{Peers: []BFDPeerConf{{Address: "fe80::1", Interface: "eth0", BFDProfile: BFDProfile{Echo: true}}}}
	if validateBFD(c) == nil {
		t.Error("echo on IPv6 accepted")
	}
	text := "router-id 1.1.1.1\nbfd\n profile fast\n  echo-mode\n  echo transmit-interval 30\n  echo receive-interval 40\n  demand-mode\n"
	cfg, err := parseIOS(text)
	if err != nil {
		t.Fatal(err)
	}
	p := cfg.BFD.Profiles[0]
	if !p.Echo || p.EchoTx != 30 || p.EchoRx != 40 || !p.Demand {
		t.Fatalf("%+v", p)
	}
	back, err := parseIOS(renderIOS(cfg))
	if err != nil || renderIOS(back) != renderIOS(cfg) {
		t.Fatalf("round trip: %v\n%s", err, renderIOS(cfg))
	}
}

func TestBFDEchoPacketAndFrame(t *testing.T) {
	d, s, ok := decodeEcho(encodeEcho(77, 9))
	if !ok || d != 77 || s != 9 {
		t.Fatal("echo payload round trip")
	}
	if _, _, ok := decodeEcho([]byte("short")); ok {
		t.Error("garbage accepted")
	}
	fr := buildEchoFrame([6]byte{2, 0, 0, 0, 0, 1}, [6]byte{2, 0, 0, 0, 0, 2}, netip.MustParseAddr("10.0.0.1"), 50000, encodeEcho(1, 1))
	if len(fr) != 14+20+8+12 || fr[12] != 8 || fr[13] != 0 {
		t.Fatalf("frame %x", fr)
	}
	ip := fr[14:34]
	if ip[8] != 255 || ip[9] != 17 || string(ip[12:16]) != string(ip[16:20]) || ipChecksum(ip) != 0 {
		t.Errorf("IP header %x", ip)
	}
	if fr[14+20+2] != 0x0e || fr[14+20+3] != 0xc9 { // port 3785
		t.Errorf("UDP destination port %x", fr[36:38])
	}
}

func TestBFDGTSMInterop(t *testing.T) {
	for _, tc := range []struct {
		name  string
		hops  int
		multi bool
		ibgp  bool
		count int
	}{
		{"ios", 1, false, false, 2},
		{"frr", 1, true, false, 2},
		{"routed", 2, true, false, 1},
		{"ibgp", 1, true, true, 1},
		{"direct", 0, false, false, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := newBFD(nil)
			local := ip("192.0.2.1")
			b.srcFor = func(netip.Addr, string) netip.Addr { return local }
			b.dial = func(peer, _ netip.Addr, _ string, multi bool) (bfdSender, error) {
				return &bfdMemSender{local: local, peer: peer, multi: multi}, nil
			}
			conn, other := net.Pipe()
			defer conn.Close()
			defer other.Close()
			p := &Peer{bgp: &BGP{bfd: b, log: discardLogger()}, addr: ip("192.0.2.2"), cfg: NeighborConfig{TTLSecurity: tc.hops, BFD: true}, ibgp: tc.ibgp, est: &session{conn: conn}}
			p.startBFD()
			if len(b.sessions) != tc.count {
				t.Fatalf("got %d sessions", len(b.sessions))
			}
			var target *bfdSession
			for k, s := range b.sessions {
				if k.multi == tc.multi {
					target = s
				}
			}
			if target == nil {
				t.Fatal("missing peer session")
			}
			now := time.Now()
			runAll(b.setState(target, bfdUp, 0, now))
			if err := conn.SetDeadline(now.Add(time.Second)); err != nil {
				t.Fatal("reset on Up")
			}
			runAll(b.setState(target, bfdDown, 0, now))
			if err := conn.SetDeadline(now); err == nil {
				t.Fatal("BGP connection survived BFD failure")
			}
			p.endBFD()
			if len(b.sessions) != 0 {
				t.Fatal("orphaned BFD sessions")
			}
		})
	}
}
