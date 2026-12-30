package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"
)

func init() {
	msdpAdvertise, msdpSAState = time.Second, 2500*time.Millisecond
	msdpKeep, msdpHold, msdpRetry = 300*time.Millisecond, 3*time.Second, 200*time.Millisecond
	msdpRegLife = 5 * time.Second
}

// msdpWire connects the routers of a test in memory.
type msdpWire struct {
	mu sync.Mutex
	ln map[netip.Addr]*wireListener
}

type wireListener struct {
	addr netip.Addr
	ch   chan net.Conn
	once sync.Once
	done chan struct{}
}

func (l *wireListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.ch:
		return c, nil
	case <-l.done:
		return nil, net.ErrClosed
	}
}
func (l *wireListener) Close() error { l.once.Do(func() { close(l.done) }); return nil }
func (l *wireListener) Addr() net.Addr {
	return net.TCPAddrFromAddrPort(netip.AddrPortFrom(l.addr, msdpPort))
}

type wireConn struct {
	net.Conn
	remote netip.Addr
}

func (c wireConn) RemoteAddr() net.Addr {
	return net.TCPAddrFromAddrPort(netip.AddrPortFrom(c.remote, 4000))
}

type wireEnd struct {
	w     *msdpWire
	local netip.Addr
}

func (e wireEnd) Listen() (net.Listener, error) {
	l := &wireListener{addr: e.local, ch: make(chan net.Conn, 4), done: make(chan struct{})}
	e.w.mu.Lock()
	e.w.ln[e.local] = l
	e.w.mu.Unlock()
	return l, nil
}
func (wireEnd) SetKey(net.Listener, netip.Addr, string) error { return nil }
func (e wireEnd) Local(netip.Addr, string) (netip.Addr, error) {
	return e.local, nil
}
func (wireEnd) Accepts(net.Conn, string) bool { return true }
func (e wireEnd) Dial(_ context.Context, local, remote netip.Addr, _ string) (net.Conn, error) {
	e.w.mu.Lock()
	l := e.w.ln[remote]
	e.w.mu.Unlock()
	if l == nil {
		return nil, errors.New("connection refused")
	}
	a, b := net.Pipe()
	select {
	case l.ch <- wireConn{b, local}:
		return a, nil
	case <-l.done:
		return nil, errors.New("connection refused")
	}
}

func msdpPeers(addrs ...string) *MSDPConfig {
	m := &MSDPConfig{}
	for _, a := range addrs {
		m.Peers = append(m.Peers, MSDPPeer{Address: a})
	}
	return m
}

// Two domains with an RP each: the source registers with R1, the receiver asks R2.
func TestMSDPTwoDomains(t *testing.T) {
	t.Parallel()
	// A source lives for 2.5 seconds and is announced every second, and a session ends after
	// 3 seconds without a message.
	steady(t, msdpHold, time.Second, func() error { return msdpTwoDomains(t) })
}

func msdpTwoDomains(t *testing.T) error {
	l := newPIMLab(t)
	a, b := PIMConfig{RPs: []PIMRPConf{{Address: "10.12.0.1"}}}, PIMConfig{RPs: []PIMRPConf{{Address: "10.12.0.2"}}}
	l.router("R0", "10.0.0.1", a, []pimRoute{pfxRoute("0.0.0.0/0", "10.1.0.1", "R0-b")},
		pimLabIf{seg: "src", addr: "10.0.0.1/24"}, pimLabIf{seg: "l01", addr: "10.1.0.9/24"})
	r1 := l.router("R1", "1.1.1.1", a, []pimRoute{pfxRoute("10.0.0.0/24", "10.1.0.9", "R1-a"), pfxRoute("10.23.0.0/24", "10.12.0.2", "R1-b"), pfxRoute("10.3.0.0/24", "10.12.0.2", "R1-b")},
		pimLabIf{seg: "l01", addr: "10.1.0.1/24"}, pimLabIf{seg: "l12", addr: "10.12.0.1/24"})
	r2 := l.router("R2", "2.2.2.2", b, []pimRoute{pfxRoute("10.0.0.0/23", "10.12.0.1", "R2-a"), pfxRoute("10.3.0.0/24", "10.23.0.3", "R2-b")},
		pimLabIf{seg: "l12", addr: "10.12.0.2/24"}, pimLabIf{seg: "l23", addr: "10.23.0.2/24"})
	l.router("R3", "3.3.3.3", b, []pimRoute{pfxRoute("0.0.0.0/0", "10.23.0.2", "R3-a")},
		pimLabIf{seg: "l23", addr: "10.23.0.3/24"}, pimLabIf{seg: "rcv", addr: "10.3.0.3/24"})
	w := &msdpWire{ln: map[netip.Addr]*wireListener{}}
	conf := func(r *pimLabRouter, m *MSDPConfig) error {
		r.pim.mu.Lock()
		r.pim.msdp.net = wireEnd{w, r.ifs[map[string]string{"R1": "R1-b", "R2": "R2-a"}[r.name]].Addr}
		c := *r.pim.cfg
		r.pim.mu.Unlock()
		c.MSDP = m
		return r.pim.Reconfigure(&c, r.pim.rid)
	}
	h := l.host("rcv", "10.3.0.100")
	h.join("239.1.1.1", false)
	l.stream("src", "10.0.0.100", "239.1.1.1")
	if err := within(10*time.Second, "the source at R1", func() bool { return r1.status().RegisterRx > 0 }); err != nil {
		return err
	}
	if h.got("10.0.0.100", "239.1.1.1") > 0 {
		return errors.New("traffic without MSDP: the domains are not apart")
	}
	if err := errors.Join(conf(r1, msdpPeers("10.12.0.2")), conf(r2, msdpPeers("10.12.0.1"))); err != nil {
		return err
	}
	if err := within(15*time.Second, "traffic from the other domain", func() bool { return h.got("10.0.0.100", "239.1.1.1") > 5 }); err != nil {
		return err
	}
	st := r2.pim.msdpStatus()
	if len(st.Sources) != 1 || st.Sources[0].RP != "10.12.0.1" || !st.Sources[0].Joined || st.Peers[0].State != "Up" || st.Peers[0].Sources != 1 {
		return fmt.Errorf("status of R2: %+v", st)
	}
	if st := r1.pim.msdpStatus(); len(st.Sources) != 1 || !st.Sources[0].Local {
		return fmt.Errorf("status of R1: %+v", st)
	}
	// longer than an announcement lives without refresh
	time.Sleep(msdpSAState + time.Second)
	if st := r2.pim.msdpStatus(); len(st.Sources) != 1 {
		return fmt.Errorf("the source ran out although it still sends: %+v", st)
	}
	// a session that ends comes back
	if _, err := r2.pim.msdpClear(ip("10.12.0.1"), false); err != nil {
		return err
	}
	if err := within(10*time.Second, "the session again", func() bool {
		p := r2.pim.msdpStatus().Peers[0]
		return p.State == "Up" && p.Resets == 1
	}); err != nil {
		return err
	}
	if err := conf(r1, nil); err != nil {
		return err
	}
	if err := within(10*time.Second, "the source to run out at R2", func() bool { return len(r2.pim.msdpStatus().Sources) == 0 }); err != nil {
		return err
	}
	if err := conf(r2, nil); err != nil {
		return err
	}
	return within(5*time.Second, "no listener without peers", func() bool {
		r2.pim.mu.Lock()
		defer r2.pim.mu.Unlock()
		return r2.pim.msdp.ln == nil
	})
}

// The rules that keep SA messages from looping, filters and limits, without sessions.
func TestMSDPForwarding(t *testing.T) {
	cfg := &PIMConfig{MSDP: msdpPeers("10.0.0.1", "10.0.0.2", "10.0.0.3", "10.0.0.4")}
	p, err := newPIM(cfg, ip("9.9.9.9"), nil)
	if err != nil {
		t.Fatal(err)
	}
	p.log = discardLogger()
	p.lookup = func(a netip.Addr) (Route, bool) { return Route{NextHop: ip("10.0.0.1")}, true }
	p.own = map[netip.Addr]bool{ip("9.9.9.9"): true}
	p.localAddrs = func() map[netip.Addr]bool { return p.own }
	for i := range cfg.MSDP.Peers {
		if i >= 2 {
			cfg.MSDP.Peers[i].MeshGroup = "M"
		}
	}
	p.msdpFollow(time.Now())
	peer := func(s string) *msdpPeer { return p.msdp.peers[ip(s)] }
	for _, x := range p.msdp.peers {
		c, _ := net.Pipe()
		x.conn, x.out = c, make(chan []byte, 100)
	}
	told := func() (out []string) {
		for _, a := range []string{"10.0.0.1", "10.0.0.2", "10.0.0.3", "10.0.0.4"} {
			for len(peer(a).out) > 0 {
				typ, v, err := readMSDP(bytes.NewReader(<-peer(a).out))
				rp, list, err2 := parseMSDPSA(v)
				if typ != msdpSA || err != nil || err2 != nil {
					t.Fatal(typ, err, err2)
				}
				for _, k := range list {
					out = append(out, a+":"+k.S.String()+"@"+rp.String())
				}
			}
		}
		return out
	}
	sa := func(from, rp, s, g string) []string {
		p.msdpReceive(peer(from), ip(rp), []sgKey{{ip(s), ip(g)}}, time.Now())
		return told()
	}
	want := func(what string, got []string, w ...string) {
		t.Helper()
		if !reflect.DeepEqual(got, w) && len(got)+len(w) > 0 {
			t.Errorf("%s: told %v, want %v", what, got, w)
		}
	}
	want("on the way to the RP", sa("10.0.0.1", "8.8.8.8", "1.1.1.1", "239.1.1.1"), "10.0.0.2:1.1.1.1@8.8.8.8", "10.0.0.3:1.1.1.1@8.8.8.8", "10.0.0.4:1.1.1.1@8.8.8.8")
	want("not on the way", sa("10.0.0.2", "8.8.8.8", "1.1.1.2", "239.1.1.1"))
	want("the peer is the RP", sa("10.0.0.2", "10.0.0.2", "1.1.1.3", "239.1.1.1"), "10.0.0.1:1.1.1.3@10.0.0.2", "10.0.0.3:1.1.1.3@10.0.0.2", "10.0.0.4:1.1.1.3@10.0.0.2")
	want("from the mesh group", sa("10.0.0.3", "7.7.7.7", "1.1.1.4", "239.1.1.1"), "10.0.0.1:1.1.1.4@7.7.7.7", "10.0.0.2:1.1.1.4@7.7.7.7")
	want("our own", sa("10.0.0.1", "9.9.9.9", "1.1.1.5", "239.1.1.1"))
	want("source-specific", sa("10.0.0.1", "8.8.8.8", "1.1.1.5", "232.1.1.1"))
	want("Auto-RP", sa("10.0.0.1", "8.8.8.8", "1.1.1.5", "224.0.1.39"))
	p.msdp.bgp = func(netip.Addr) msdpBGPPath { return msdpBGPPath{AS: 65002} }
	peer("10.0.0.2").cfg.RemoteAS = 65002
	want("in the AS on the way", sa("10.0.0.2", "6.6.6.6", "1.1.1.6", "239.1.1.1"), "10.0.0.1:1.1.1.6@6.6.6.6", "10.0.0.3:1.1.1.6@6.6.6.6", "10.0.0.4:1.1.1.6@6.6.6.6")
	deny := &mcastList{Name: "F", Rules: []mcastRule{{Deny: true, Grp: netip.MustParsePrefix("239.9.0.0/16")}, {}}}
	peer("10.0.0.1").cfg.in, peer("10.0.0.4").cfg.out = deny, &mcastList{Name: "none"}
	want("filter in", sa("10.0.0.1", "8.8.8.8", "1.1.1.7", "239.9.1.1"))
	want("filter out", sa("10.0.0.1", "8.8.8.8", "1.1.1.7", "239.1.1.1"), "10.0.0.2:1.1.1.7@8.8.8.8", "10.0.0.3:1.1.1.7@8.8.8.8")
	peer("10.0.0.1").cfg.SALimit = peer("10.0.0.1").count
	want("limit", sa("10.0.0.1", "8.8.8.8", "1.1.1.8", "239.1.1.1"))
	if n := len(sa("10.0.0.1", "8.8.8.8", "1.1.1.7", "239.1.1.1")); n != 2 {
		t.Errorf("a known source at the limit is refreshed, told to %d peers", n)
	}
}

func TestMSDPText(t *testing.T) {
	text := `hostname r1
router-id 1.1.1.1
vrf definition red
ip multicast-routing
ip multicast-routing vrf red
ip msdp peer 10.0.0.2 connect-source Loopback0 remote-as 65002
ip msdp description 10.0.0.2 the other domain
ip msdp password peer 10.0.0.2 example-key
ip msdp mesh-group M 10.0.0.2
ip msdp sa-filter in 10.0.0.2 list F
ip msdp sa-filter out 10.0.0.2 list F
ip msdp sa-limit 10.0.0.2 100
ip msdp keepalive 10.0.0.2 10 30
ip msdp peer 10.0.0.3
ip msdp default-peer 10.0.0.3
ip msdp shutdown 10.0.0.3
ip msdp originator-id Loopback0
ip msdp timer 10
ip msdp vrf red peer 10.0.0.4
interface Loopback0
 ip address 10.0.0.1 255.255.255.255
`
	c, err := parseIOS(text)
	if err != nil {
		t.Fatal(err)
	}
	out := renderIOS(c)
	for _, l := range strings.Split(text, "\n") {
		if strings.HasPrefix(l, "ip msdp") && !strings.Contains(out, l+"\n") {
			t.Errorf("not rendered: %q", l)
		}
	}
	again, err := parseIOS(out)
	if err != nil || !reflect.DeepEqual(c.PIM, again.PIM) || !reflect.DeepEqual(c.VRFs, again.VRFs) {
		t.Errorf("round trip: %v\n%s", err, out)
	}
	if s := redactIOS(out); strings.Contains(s, "example-key") {
		t.Error("the password is shown")
	}
	if len(c.PIM.MSDP.active()) != 1 {
		t.Error("a peer that is shut down counts as active")
	}
	bad := &PIMConfig{MSDP: msdpPeers("10.0.0.2", "10.0.0.2")}
	if bad.validate() == nil {
		t.Error("the same peer twice is accepted")
	}
}

func TestMSDPCLI(t *testing.T) {
	st := MSDPStatus{Peers: []MSDPPeerStatus{{Address: "10.0.0.2", State: "Up", AS: 65002, Since: "1m30s", Sources: 1, Local: "10.0.0.1", MeshGroup: "M"}},
		Sources: []MSDPSource{{Source: "10.5.0.1", Group: "239.1.1.1", RP: "10.0.0.2", Peer: "10.0.0.2", Uptime: "10s", Expires: "2m0s", Joined: true}}}
	mux := http.NewServeMux()
	mux.HandleFunc("/api/msdp", func(w http.ResponseWriter, _ *http.Request) { _ = json.NewEncoder(w).Encode(st) })
	srv := httptest.NewServer(mux)
	defer srv.Close()
	out := &strings.Builder{}
	c := &cliCtx{api: strings.TrimPrefix(srv.URL, "http://"), out: out, host: "r1"}
	wantLines(t, cliRun(t, c, out, "show ip msdp summary"), "10.0.0.2", "65002", "Up", "00:01:30")
	wantLines(t, cliRun(t, c, out, "show ip msdp peer 10.0.0.2"), "MSDP Peer 10.0.0.2, AS 65002", "Mesh group: M")
	wantLines(t, cliRun(t, c, out, "show ip msdp sa-cache 239.1.1.1"), "(10.5.0.1, 239.1.1.1), RP 10.0.0.2, Peer 10.0.0.2, 00:00:10/00:02:00, joined")
}

func TestMSDPCodec(t *testing.T) {
	in := []sgKey{{ip("10.0.0.1"), ip("239.1.1.1")}, {ip("10.0.0.2"), ip("239.1.1.2")}}
	typ, v, err := readMSDP(bytes.NewReader(encodeMSDPSA(ip("1.1.1.1"), in)))
	rp, out, err2 := parseMSDPSA(append(v, 0x45, 0)) // with a data packet
	if typ != msdpSA || err != nil || err2 != nil || rp != ip("1.1.1.1") || !reflect.DeepEqual(in, out) {
		t.Errorf("%v %v %v %v %v", typ, err, err2, rp, out)
	}
	if _, _, err := parseMSDPSA(v[:len(v)-1]); err == nil {
		t.Error("a cut message is accepted")
	}
	if _, _, err := readMSDP(bytes.NewReader([]byte{1, 0, 2})); err == nil {
		t.Error("a bad length is accepted")
	}
}

// Under "input-policy drop" the protocols still work.
func TestMulticastFirewallAllows(t *testing.T) {
	c, err := parseIOS("router-id 1.1.1.1\nip multicast-routing\nipv6 multicast-routing\nip msdp peer 192.0.2.2\nip msdp peer 192.0.2.3\nip msdp shutdown 192.0.2.3\n" +
		"interface eth0\n ip address 10.0.0.1 255.255.255.0\n ipv6 address 2001:db8::1/64\n ip pim sparse-mode\nend\n")
	if err != nil {
		t.Fatal(err)
	}
	a := &allowList{c: c, seen: map[string]bool{}}
	a.protocols()
	out := strings.Join(a.lines, "\n")
	for _, w := range []string{"l4proto { 2, 103 }", "nfproto ipv6 meta l4proto 103", "icmpv6 type { 130, 131, 132, 143 }", "ip saddr 192.0.2.2/32 tcp dport 639"} {
		if !strings.Contains(out, w) {
			t.Errorf("no rule %q in\n%s", w, out)
		}
	}
	if strings.Contains(out, "192.0.2.3") {
		t.Error("a peer that is shut down is let in")
	}
}
