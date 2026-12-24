package main

import (
	"context"
	"errors"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"
)

// l2tpBus joins the control sockets of several managers.
type l2tpBus struct {
	mu   sync.Mutex
	recv map[l2tpPath]func([]byte)
	fail error
}

type l2tpBusSock struct {
	bus  *l2tpBus
	path l2tpPath
}

func (b *l2tpBus) open(path l2tpPath, recv func([]byte)) (l2tpSock, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.fail != nil {
		return nil, b.fail
	}
	if b.recv == nil {
		b.recv = map[l2tpPath]func([]byte){}
	}
	b.recv[path] = recv
	return &l2tpBusSock{b, path}, nil
}

func (s *l2tpBusSock) Send(p []byte) error {
	s.bus.mu.Lock()
	r := s.bus.recv[l2tpPath{VRF: s.path.VRF, Local: s.path.Remote, Remote: s.path.Local}]
	s.bus.mu.Unlock()
	if r != nil {
		go r(p) // the network: the sender holds its engine's lock
	}
	return nil
}

func (s *l2tpBusSock) Close() error {
	s.bus.mu.Lock()
	defer s.bus.mu.Unlock()
	delete(s.bus.recv, s.path)
	return nil
}

func newL2TPTestPE(t *testing.T, bus *l2tpBus, text string) *l2vpnTestPE {
	t.Helper()
	cfg, err := parseIOS(text)
	if err != nil {
		t.Fatal(err)
	}
	p := &l2vpnTestPE{dp: newFakeL2DP()}
	p.m = newL2VPN(cfg, nil, nil, nil, p.dp, discardLogger())
	p.m.l2tp.open = bus.open
	addrs := map[string]netip.Addr{}
	for _, ic := range cfg.Interfaces {
		for _, a := range ic.Addresses {
			addrs[ic.Name] = netip.MustParsePrefix(a).Addr()
		}
	}
	p.m.localAddr = func(name string) (netip.Addr, string) {
		if a, ok := addrs[name]; ok {
			return a, ""
		}
		return netip.Addr{}, "no address on " + name
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { _ = p.m.Run(ctx); close(done) }()
	t.Cleanup(func() { cancel(); <-done; p.m.Stop() })
	return p
}

func l2tpPEText(local, body string) string {
	return "router-id " + local + "\nvrf definition red\nexit\ninterface Loopback0\n ip address " + local + " 255.255.255.255\n" +
		"l2tp-class K\n digest secret s hash sha\n cookie size 8\npseudowire-class X\n encapsulation l2tpv3\n protocol l2tpv3 K\n ip local interface Loopback0\n ip tos value 32\n" +
		"pseudowire-class T\n encapsulation l2tpv3\n protocol l2tpv3 K\n ip local interface Loopback0\n vc type vlan\n" + body + "end\n"
}

// The manager with L2TPv3 only: no MPLS, no LDP.
func TestL2VPNL2TPSignalled(t *testing.T) {
	t.Parallel()
	bus := &l2tpBus{}
	body := func(peer string) string {
		return "interface eth5\n xconnect " + peer + " 100 encapsulation l2tpv3 pw-class X\ninterface eth6.30\n encapsulation dot1q 30\n xconnect " + peer + " 101 encapsulation l2tpv3 pw-class T\n" +
			"l2vpn vfi context V\n vpn id 7\n member " + peer + " encapsulation l2tpv3 pw-class X\nbridge-domain 7\n member eth8\n member vfi V\n"
	}
	a := newL2TPTestPE(t, bus, l2tpPEText("192.0.2.1", body("192.0.2.2")))
	b := newL2TPTestPE(t, bus, l2tpPEText("192.0.2.2", body("192.0.2.1")))
	ids := []string{"xc:eth5", "xc:eth6.30", "vfi:V:192.0.2.2"}
	up := func() bool {
		for _, id := range ids {
			if s, _ := a.pw(id); !s.Up {
				return false
			}
			if s, _ := b.pw(strings.Replace(id, "192.0.2.2", "192.0.2.1", 1)); !s.Up {
				return false
			}
		}
		return true
	}
	ldpWait(t, "pseudowires up", up)
	pa, pb := a.plan("xc:eth5"), b.plan("xc:eth5")
	if pa.L2TP == nil || !pa.Up || pa.L2TP.LocalSID != pb.L2TP.RemoteSID || pa.L2TP.LocalCookie != pb.L2TP.RemoteCookie || len(pa.L2TP.LocalCookie) != 8 ||
		pa.L2TP.TOS != 32 || pa.L2TP.PushVLAN != 0 || len(pa.Tx.Labels) != 0 || pa.RxLabel != 0 {
		t.Errorf("plans\n%+v %+v\n%+v %+v", pa, pa.L2TP, pb, pb.L2TP)
	}
	if p := a.plan("xc:eth6.30"); p.L2TP.PushVLAN != 30 {
		t.Errorf("vlan plan %+v", p.L2TP)
	}
	if p := a.plan("vfi:V:192.0.2.2"); p.Bridge != 7 {
		t.Errorf("vfi plan %+v", p)
	}
	a.dp.mu.Lock()
	if a.dp.core != nil {
		t.Error("core interfaces without MPLS pseudowires", a.dp.core)
	}
	a.dp.mu.Unlock()
	n := a.m.syncs.Load()
	time.Sleep(time.Second)
	if d := a.m.syncs.Load() - n; d > 5 {
		t.Errorf("%d syncs in a second while idle", d)
	}
	// the attachment circuit fails: the peer hears it and stops sending
	a.dp.mu.Lock()
	a.dp.down["eth5"] = true
	a.dp.mu.Unlock()
	ldpWait(t, "remote circuit down", func() bool {
		s, _ := b.pw("xc:eth5")
		return !s.Up && s.Reason == "remote attachment circuit down" && !b.plan("xc:eth5").Up
	})
	if s, _ := a.pw("xc:eth5"); s.Up || s.Reason != "attachment circuit down" {
		t.Errorf("%+v", s)
	}
	a.dp.mu.Lock()
	a.dp.down["eth5"] = false
	a.dp.mu.Unlock()
	ldpWait(t, "up again", up)
	if st := a.m.Status(false); len(st.L2TPTunnels) != 1 || st.L2TPTunnels[0].Sessions != 3 || !st.L2TPTunnels[0].Digest {
		t.Errorf("%+v", st.L2TPTunnels)
	}
	// everything goes with the configuration
	cfg, _ := parseIOS("router-id 192.0.2.1\n")
	a.m.configure(cfg)
	ldpWait(t, "the peer's go down", func() bool { a.m.sync(); s, _ := b.pw("xc:eth5"); return !s.Up })
	a.dp.mu.Lock()
	defer a.dp.mu.Unlock()
	if len(a.dp.pws)+len(a.dp.xc) != 0 {
		t.Errorf("left %v %v", a.dp.pws, a.dp.xc)
	}
}

func TestL2VPNL2TPManual(t *testing.T) {
	t.Parallel()
	bus := &l2tpBus{}
	man := func(l, r, hello string) string {
		return "interface eth5\n xconnect 192.0.2." + map[string]string{"5": "2", "6": "1"}[l] + " 100 encapsulation l2tpv3 manual pw-class X\n  l2tp id " + l + " " + r +
			"\n  l2tp cookie local 4 " + l + "\n  l2tp cookie remote 4 " + r + "\n" + hello
	}
	a := newL2TPTestPE(t, bus, l2tpPEText("192.0.2.1", man("5", "6", "")))
	s, _ := a.pw("xc:eth5")
	p := a.plan("xc:eth5")
	if !s.Up || s.Signal != pwSignalL2TPManual || p.L2TP.LocalSID != 5 || p.L2TP.RemoteSID != 6 || p.L2TP.LocalCookie != "\x00\x00\x00\x05" || p.L2TP.RemoteCookie != "\x00\x00\x00\x06" {
		t.Errorf("%+v %+v", s, p.L2TP)
	}
	// with a keepalive it needs the peer
	cfg, err := parseIOS(l2tpPEText("192.0.2.1", man("5", "6", "  l2tp hello K\n")))
	if err != nil {
		t.Fatal(err)
	}
	a.m.configure(cfg)
	if s, _ := a.pw("xc:eth5"); s.Up || !strings.Contains(s.Reason, "no control connection") {
		t.Errorf("%+v", s)
	}
	newL2TPTestPE(t, bus, l2tpPEText("192.0.2.2", man("6", "5", "  l2tp hello K\n")))
	ldpWait(t, "keepalive", func() bool { s, _ := a.pw("xc:eth5"); return s.Up })
}

func TestL2VPNL2TPProblems(t *testing.T) {
	t.Parallel()
	bus := &l2tpBus{fail: errors.New("raw socket: refused")}
	for body, want := range map[string]string{
		"interface eth5\n xconnect 192.0.2.2 1 encapsulation l2tpv3 pw-class X\n":                                               "raw socket: refused",
		"interface eth5\n xconnect 192.0.2.1 1 encapsulation l2tpv3 pw-class X\n":                                               "the peer is this router",
		"interface eth5\n xconnect 192.0.2.2 1 encapsulation l2tpv3 manual pw-class X\n":                                        "no session IDs",
		"pseudowire-class X\n ip local interface eth9\ninterface eth5\n xconnect 192.0.2.2 1 encapsulation l2tpv3 pw-class X\n": "no address on eth9",
		"pseudowire-class X\n protocol none\ninterface eth5\n xconnect 192.0.2.2 1 encapsulation l2tpv3 pw-class X\n":           "needs \"manual\"",
	} {
		a := newL2TPTestPE(t, bus, l2tpPEText("192.0.2.1", body))
		if s, _ := a.pw("xc:eth5"); s.Up || !strings.Contains(s.Reason, want) {
			t.Errorf("%q: %+v", body, s)
		}
		if p := a.plan("xc:eth5"); p.Up {
			t.Errorf("%q: programmed", body)
		}
	}
}

// The control connection runs in the VRF of the local interface.
func TestL2VPNL2TPInVRF(t *testing.T) {
	t.Parallel()
	bus := &l2tpBus{}
	text := func(l, r string) string {
		return "router-id " + l + "\nvrf definition red\nexit\ninterface Loopback0\n vrf forwarding red\n ip address " + l + " 255.255.255.255\npseudowire-class X\n encapsulation l2tpv3\n ip local interface Loopback0\n" +
			"interface eth5\n xconnect " + r + " 1 encapsulation l2tpv3 pw-class X\n"
	}
	a, b := newL2TPTestPE(t, bus, text("192.0.2.1", "192.0.2.2")), newL2TPTestPE(t, bus, text("192.0.2.2", "192.0.2.1"))
	ldpWait(t, "up", func() bool {
		sa, _ := a.pw("xc:eth5")
		sb, _ := b.pw("xc:eth5")
		return sa.Up && sb.Up && sa.L2TP.VRF == "red"
	})
	if p := a.plan("xc:eth5"); p.L2TP.Path.VRF != "red" {
		t.Errorf("%+v", p.L2TP)
	}
}

func TestCLIShowL2TP(t *testing.T) {
	st := fakeL2VPNStatus()
	st.Pseudowires = append(st.Pseudowires, L2VPNPWStatus{ID: "xc:eth7", Kind: "xconnect", Owner: "eth7", Peer: "192.0.2.2", VCID: 55, Signal: pwSignalL2TP, Encap: "l2tpv3",
		Device: "l2pw9", Up: true, MTU: 1500, RemoteMTU: 1500, Type: "Ethernet", L2TP: &L2TPSessionStatus{Local: "192.0.2.1", LocalSession: 11, RemoteSession: 22,
			LocalCookieSize: 8, RemoteCookieSize: 4, Sublayer: true, SeqTx: true, Established: true, RemoteCircuitUp: true, TOS: 32, DF: true}, Counters: &l2PWCounters{TxPackets: 5}})
	st.L2TPTunnels = []L2TPTunnelStatus{{Local: "192.0.2.1", Remote: "192.0.2.2", State: "established", Class: "K", LocalID: 1001, RemoteID: 2002, RemoteName: "pe2", Vendor: "x",
		Digest: true, Hello: 60, Sessions: 1, Since: testNow.Add(-time.Minute), AuthFailed: 3}}
	c, out := newStatusCLI(t, map[string]any{"/api/l2vpn": st})
	wantLines(t, cliRun(t, c, out, "show l2tp"), "L2TP control connections: 1, 1 established", "1001", "est", "L2TP sessions: 1, 1 up", "55, eth7")
	wantLines(t, cliRun(t, c, out, "show l2tp tunnel all"), "Tunnel id 1001, established, remote id 2002, 1 active sessions", "opened by the peer",
		"L2TP class K, digest enabled, hidden AVPs disabled, hello 60 seconds", "failed authentication 3")
	got := cliRun(t, c, out, "show l2tp session all")
	wantLines(t, got, "Session ID: local 11, remote 22", "Cookie: local 8 bytes, remote 4 bytes", "L2-specific sublayer: enabled, sequencing: transmit",
		"Outer IP: tos 32, ttl default, DF bit enabled", "Signaling protocol: L2TPv3", "Remote circuit: up", "send 5")
	if strings.Contains(got, "label") {
		t.Errorf("labels of an L2TPv3 pseudowire:\n%s", got)
	}
	wantLines(t, cliRun(t, c, out, "show xconnect all"), "ac eth7(Ethernet)", "l2tp 192.0.2.2:55", "mpls 10.255.0.2:1000")
	wantLines(t, cliRun(t, c, out, "show l2vpn atom vc detail"), "Signaling protocol: L2TPv3", "imposed label stack {17 2000}")
}
