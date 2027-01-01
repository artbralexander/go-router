package main

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"
)

const liveIPsecTest = cmapTestIKE + `crypto ipsec profile P
 set ikev2-profile P
interface eth0
 ip address 192.0.2.1 255.255.255.0
interface Tunnel1
 ip address 10.0.0.1 255.255.255.252
 tunnel source 192.0.2.1
 tunnel destination 198.51.100.1
 tunnel protection ipsec profile P
interface Tunnel2
 ip address 10.0.0.5 255.255.255.252
 tunnel source 192.0.2.1
 tunnel destination 198.51.100.2
 tunnel mode ipsec ipv4
 tunnel protection ipsec profile P
`

// resetLiveIPsec leaves the package as a start without a handover finds it.
func resetLiveIPsec(t *testing.T) {
	clean := func() {
		setLiveIPsec(nil, nil)
		setLiveTunnels(nil, &Config{})
	}
	clean()
	t.Cleanup(clean)
}

// What the handover names stays in the kernel; the shield of a device is never separated
// from it.
func TestLiveIPsecStart(t *testing.T) {
	c, err := cmapParse(liveIPsecTest)
	if err != nil {
		t.Fatal(err)
	}
	var gre GREConfig
	for _, ic := range c.Interfaces {
		if ic.GRE.greProtected() {
			if gre, err = protectedAsCreated(c, ic); err != nil {
				t.Fatal(err)
			}
		}
	}
	made := gre.tunnelCommands("Tunnel1")
	at := netip.MustParseAddr
	h := func() *liveIPsec {
		return &liveIPsec{IKE: &liveIKE{Conns: []liveIKEConn{{Name: "Tunnel2", Local: at("192.0.2.1"), Policies: &ipsecPolicies{IfID: 0x42000001, V4: true},
			SAs: []liveSA{{Local: netip.MustParseAddrPort("192.0.2.1:500"), Remote: netip.MustParseAddrPort("198.51.100.1:500"),
				Children: []liveChild{{SPIIn: 1, SPIOut: 2, HasIn: true, HasOut: true}}}}}}}}
	}
	has := func(k *xfrmKept, s ipsecShield) bool {
		return k.policy(xfrmPolicySel(shieldSelector(s, xfrmPolicyIn), xfrmPolicyIn)) && k.policy(xfrmPolicySel(shieldSelector(s, xfrmPolicyOut), xfrmPolicyOut))
	}
	for _, x := range []struct {
		name         string
		h            *liveIPsec
		made         string
		again        bool
		kept, device bool
	}{
		{"goes on", h(), made, false, true, true},
		{"nothing handed over", nil, made, false, false, false},
		{"another tunnel", h(), made + " ", false, true, false},
		{"a second start", h(), made, true, false, false},
	} {
		t.Run(x.name, func(t *testing.T) {
			resetLiveIPsec(t)
			setLiveIPsec(x.h, nil)
			setLiveTunnels(map[string]string{"Tunnel1": x.made}, c)
			if x.again {
				ipsecLiveStart(c)
			}
			k := ipsecLiveStart(c)
			if (k != nil) != x.kept || ipsecLiveOn() != x.kept {
				t.Fatalf("kept %v, waiting %v", k != nil, ipsecLiveOn())
			}
			if liveTunnel("Tunnel1") != x.device || x.kept && has(k, gre.shield()) != x.device {
				t.Errorf("device %v, shield %v", liveTunnel("Tunnel1"), k != nil && has(k, gre.shield()))
			}
			if k.sa(at("192.0.2.1"), 1) != x.kept || k.sa(at("198.51.100.1"), 2) != x.kept || k.sa(at("198.51.100.1"), 1) {
				t.Error("the SAs")
			}
			if k.policy(xfrmPolicyID(0x42000001, xfrmPolicyFwd, xfrmSelector(afINET))) != x.kept || k.policy(xfrmPolicyID(0x42000002, xfrmPolicyFwd, xfrmSelector(afINET))) {
				t.Error("the policies")
			}
			if got := len(ipsecLiveAddrs()) == 1; got != x.kept {
				t.Error("the addresses for the shield of crypto maps")
			}
			done := make(chan struct{})
			go func() { ipsecLiveWait(t.Context()); close(done) }()
			ipsecLiveSettle()
			select {
			case <-done:
			case <-time.After(10 * time.Second):
				t.Error("NHRP waits although nothing comes")
			}
		})
	}
	t.Run("no ipsec any more", func(t *testing.T) {
		resetLiveIPsec(t)
		setLiveIPsec(h(), nil)
		if none, _ := cmapParse("interface eth0\n ip address 192.0.2.1 255.255.255.0\n"); ipsecLiveStart(none) != nil || ipsecLiveOn() {
			t.Error("kept for nobody")
		}
	})
}

// A version that does not know the handover gets nothing of it, and the operator is told.
func TestLiveIPsecOlderVersion(t *testing.T) {
	c, err := cmapParse(liveIPsecTest)
	if err != nil {
		t.Fatal(err)
	}
	r := &Router{cfg: c, st: newUnitState()}
	x := newIPsecRunner(&fakeXFRM{}, func() {})
	r.st.ipsec.Store(x)
	var l liveHandover
	r.handOverIPsec(&l, []string{"something-else"}, map[int]bool{})
	if l.IPsec != nil || l.NHRP != nil || !x.engine.mu.TryLock() {
		t.Error("handed over, or the engine stands still")
	}
	x.engine.mu.Unlock()
	if w := strings.Join(ipsecLosses(c, nil), "\n"); !strings.Contains(w, "negotiated again") || !strings.Contains(w, "not sent in clear") {
		t.Errorf("warning %q", w)
	}
	if w := ipsecLosses(c, liveParts); len(w) != 0 {
		t.Errorf("warnings %q", w)
	}
	if w := ipsecLosses(&Config{}, nil); len(w) != 0 {
		t.Errorf("warnings without IPsec %q", w)
	}
	l.Tunnels = map[string]string{}
	r.handOverIPsec(&l, liveParts, map[int]bool{})
	if l.IPsec == nil || l.IPsec.IKE == nil || x.engine.mu.TryLock() {
		t.Error("not handed over, or the engine goes on")
	}
	// older versions read it without looking
	b, err := json.Marshal(l)
	if err != nil {
		t.Fatal(err)
	}
	var old struct {
		Format int `json:"format"`
	}
	if err := json.Unmarshal(b, &old); err != nil {
		t.Error(err)
	}
}

// A stuck engine does not hold up the upgrade: its tunnels begin anew.
func TestLiveIPsecStuck(t *testing.T) {
	t.Parallel()
	c, err := cmapParse(liveIPsecTest)
	if err != nil {
		t.Fatal(err)
	}
	r := &Router{cfg: c, st: newUnitState()}
	x := newIPsecRunner(&fakeXFRM{}, func() {})
	r.st.ipsec.Store(x)
	x.engine.mu.Lock()
	began := time.Now()
	if r.ipsecHandOver(map[int]bool{}) != nil {
		t.Error("a handover without the lock")
	}
	if d := time.Since(began); d < liveLockWait {
		t.Errorf("given up after %v", d)
	}
}

// No accounting record is lost: those that wait for a server go along.
func TestLiveIPsecAccounting(t *testing.T) {
	old := newVPNAcct("ikev2", func() *aaaEngine { return nil })
	at := time.Now().Add(-time.Minute).UTC()
	recs := []vpnRecord{{Status: radAcctStart, List: "A", ID: "s1", User: "alice", At: at}, {Status: radAcctInterim, List: "A", ID: "s1", User: "alice", In: espUsage{Bytes: 7}, At: at},
		{Status: radAcctStop, List: "B", ID: "s2", User: "bob", Class: [][]byte{{1, 2}}, Cause: 1, Hosts: []netip.Addr{netip.MustParseAddr("10.9.0.2")}, At: at}}
	old.mu.Lock() // as a queue whose server does not answer
	for _, r := range recs {
		q := old.queues[r.List]
		if q == nil {
			q = &vpnAcctQueue{kick: make(chan struct{}, 1)}
			old.queues[r.List] = q
		}
		q.list = append(q.list, &vpnAcctItem{r: r})
	}
	old.sent, old.lost = 5, 2
	old.mu.Unlock()
	l := &liveIPsec{}
	l.Acct, l.Sent, l.Lost = old.handOver()
	if old.mu.TryLock() {
		t.Error("the old one goes on")
	}
	b, err := json.Marshal(l)
	if err != nil {
		t.Fatal(err)
	}
	l = &liveIPsec{}
	if err := json.Unmarshal(b, l); err != nil {
		t.Fatal(err)
	}
	same := func(a, b vpnRecord) bool {
		x, _ := json.Marshal(a)
		y, _ := json.Marshal(b)
		return string(x) == string(y)
	}
	if !slices.EqualFunc(l.Acct, recs, same) || l.Sent != 5 || l.Lost != 2 {
		t.Errorf("%+v, sent %d, lost %d", l.Acct, l.Sent, l.Lost)
	}
}

// The next process uses the sockets that it inherits, and what came meanwhile is read with
// the SAs in place.
func TestLiveIPsecRunner(t *testing.T) {
	resetLiveIPsec(t)
	a, b := newIKEPair(t, 5, nil), 0
	a.until(20*time.Second, "tunnel", a.settled)
	d := a.ends[b]
	d.e.mu.Lock()
	h := &liveIPsec{IKE: d.e.handOver()}
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	lost, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	setLiveIPsec(h, nil)
	h.Socks = []liveIPsecSock{{Port: ikePort, conn: pc}, {Dev: "gone", Port: ikePort, conn: lost}}
	x := newIPsecRunner(d.k, func() {})
	x.engine.env = d.e.env
	opened := 0
	x.listen = func(netip.AddrPort, string, bool) (net.PacketConn, error) {
		opened++
		return nil, errors.New("a new socket")
	}
	x.takeLive()
	change := x.resume([]ikeConnConf{d.conf(nil)}, d.e.glob, nil)
	if x.engine.mu.TryLock() {
		t.Fatal("packets could come before the SAs")
	}
	if got, err := x.listen(netip.MustParseAddrPort("0.0.0.0:500"), "", false); got != pc || err != nil {
		t.Errorf("%v %v", got, err)
	}
	if got, err := x.listen(netip.MustParseAddrPort("0.0.0.0:500"), "", false); got != nil || err == nil || opened != 1 {
		t.Error("the same socket twice")
	}
	change()
	if !x.engine.mu.TryLock() {
		t.Fatal("still locked")
	}
	if len(x.engine.sas) != 1 || x.live != nil {
		t.Errorf("%d SAs", len(x.engine.sas))
	}
	x.engine.mu.Unlock()
	ipsecLiveSettle()
	if _, err := lost.WriteTo([]byte{1}, pc.LocalAddr()); !errors.Is(err, net.ErrClosed) {
		t.Errorf("a socket that nobody wants is still open: %v", err)
	}
	if err := pc.SetDeadline(time.Now()); err != nil {
		t.Errorf("the one in use was closed: %v", err)
	}
	pc.Close()
}

// The handover has keys; the log of neither process shows one.
func TestLiveIPsecSecrets(t *testing.T) {
	n := newIKEPair(t, 9, nil)
	n.until(20*time.Second, "tunnel", n.settled)
	d := n.ends[0]
	keys := [][]byte{d.conn().sas[0].keys.D}
	for _, k := range d.k.sas {
		keys = append(keys, k.Encr)
	}
	d.succeed(nil)
	n.run(3 * time.Minute)
	for _, k := range keys {
		if len(k) < 16 {
			t.Fatal("no key")
		}
		for _, s := range []string{string(k), hex.EncodeToString(k), base64.StdEncoding.EncodeToString(k), strings.Trim(fmt.Sprint(k), "[]")} {
			if strings.Contains(d.log.String(), s) {
				t.Error("a key in the log")
			}
		}
	}
}
