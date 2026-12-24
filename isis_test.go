package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/netip"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// ---- in-memory network of IS-IS speakers --------------------------------

type memFrame struct {
	pdu []byte
	src net.HardwareAddr
}

type memConn struct {
	hub    *memHub
	mac    net.HardwareAddr
	in     chan memFrame
	closed chan struct{}
	once   sync.Once
}

type memHub struct {
	mu    sync.Mutex
	conns []*memConn
}

func (c *memConn) Send(_ net.HardwareAddr, pdu []byte) error {
	c.hub.mu.Lock()
	peers := append([]*memConn(nil), c.hub.conns...)
	c.hub.mu.Unlock()
	for _, p := range peers {
		if p == c {
			continue
		}
		select {
		case p.in <- memFrame{append([]byte(nil), pdu...), c.mac}:
		default:
		}
	}
	return nil
}

func (c *memConn) Recv(buf []byte) ([]byte, net.HardwareAddr, error) {
	select {
	case f := <-c.in:
		n := copy(buf, f.pdu)
		return buf[:n], f.src, nil
	case <-c.closed:
		return nil, nil, io.EOF
	}
}

func (c *memConn) Close() error { c.once.Do(func() { close(c.closed) }); return nil }

type isisNet struct {
	t     *testing.T
	ctx   context.Context
	hubs  map[string]*memHub
	macs  byte
	rtrs  []*isisRouter
	mutex sync.Mutex
}

type isisRouter struct {
	s   *ISIS
	rib *MainRIB
}

func newISISNet(t *testing.T) *isisNet {
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	return &isisNet{t: t, ctx: ctx, hubs: map[string]*memHub{}}
}

// isisIf describes one interface of a test router: its link and address.
type isisIf struct {
	name, link, addr string // addr "10.0.12.1/24"; link "" for a loopback
}

func (n *isisNet) router(cfg ISISConfig, ifs ...isisIf) *isisRouter {
	n.t.Helper()
	rid := netip.MustParseAddr("10.255.0.1")
	mrib := newMainRIB(nil)
	s, err := newISIS(&cfg, rid, mrib)
	if err != nil {
		n.t.Fatal(err)
	}
	s.log = discardLogger()
	infos := map[string]*ifaceInfo{}
	links := map[string]string{}
	for i, f := range ifs {
		p := netip.MustParsePrefix(f.addr)
		n.macs++
		infos[f.name] = &ifaceInfo{Name: f.name, Index: i + 1, MTU: 1500, MAC: net.HardwareAddr{2, 0, 0, 0, 0, n.macs},
			Addr: p.Addr(), Prefix: p.Masked(), Bits: p.Bits(), Loop: f.link == ""}
		links[f.name] = f.link
	}
	s.resolve = func(name, _ string) (*ifaceInfo, error) {
		if i := infos[name]; i != nil {
			return i, nil
		}
		return nil, fmt.Errorf("no interface %s", name)
	}
	s.openSock = func(i *ifaceInfo) (frameConn, error) {
		n.mutex.Lock()
		defer n.mutex.Unlock()
		h := n.hubs[links[i.Name]]
		if h == nil {
			h = &memHub{}
			n.hubs[links[i.Name]] = h
		}
		c := &memConn{hub: h, mac: i.MAC, in: make(chan memFrame, 256), closed: make(chan struct{})}
		h.mu.Lock()
		h.conns = append(h.conns, c)
		h.mu.Unlock()
		return c, nil
	}
	r := &isisRouter{s: s, rib: mrib}
	n.rtrs = append(n.rtrs, r)
	return r
}

func (n *isisNet) start() {
	for _, r := range n.rtrs {
		go r.s.Run(n.ctx)
	}
}

func (r *isisRouter) route(p string) (Route, bool) {
	for _, x := range r.rib.Selected() {
		if x.Prefix == netip.MustParsePrefix(p) {
			return x, true
		}
	}
	return Route{}, false
}

func eventually(t *testing.T, d time.Duration, what string, f func() bool) {
	t.Helper()
	end := time.Now().Add(d)
	for time.Now().Before(end) {
		if f() {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatalf("timeout waiting for %s", what)
}

func isisCfg(host, sysid, isType string, ifs ...ISISIfaceConf) ISISConfig {
	return ISISConfig{NET: "49.0001.0000.0000." + sysid + ".00", Hostname: host, IsType: isType, Interfaces: ifs}
}

func fastIf(name string) ISISIfaceConf {
	return ISISIfaceConf{Name: name, HelloInterval: 1, HelloMultiplier: 5}
}

func wantRoute(t *testing.T, r *isisRouter, prefix, via string) {
	t.Helper()
	var last string
	defer func() {
		if t.Failed() {
			t.Logf("route %s: last seen %s; adjacencies %+v", prefix, last, r.s.Status().Adjacency)
		}
	}()
	eventually(t, 20*time.Second, "route "+prefix, func() bool {
		x, ok := r.route(prefix)
		last = fmt.Sprintf("%v %+v", ok, x)
		return ok && (via == "" || x.NextHop.String() == via)
	})
}

// ---- tests ----------------------------------------------------------------

// An interface that gets its IPv6 address after IS-IS started on it is advertised
// with it (the IS-IS side of TestOSPF6LateGlobalAddress).
func TestISISLateIPv6Address(t *testing.T) {
	t.Parallel()
	n := newISISNet(t)
	r1 := n.router(isisCfg("r1", "0000.0000.0001", "", fastIf("eth0"), ISISIfaceConf{Name: "lan", Passive: true}),
		isisIf{"eth0", "l12", "10.0.12.1/24"}, isisIf{"lan", "lan", "10.1.0.1/24"})
	r2 := n.router(isisCfg("r2", "0000.0000.0002", "", fastIf("eth0")), isisIf{"eth0", "l12", "10.0.12.2/24"})
	var late atomic.Bool
	inner := r1.s.resolve
	r1.s.resolve = func(name, addr string) (*ifaceInfo, error) {
		i, err := inner(name, addr)
		if err != nil {
			return nil, err
		}
		c := *i
		if name == "lan" && late.Load() {
			c.Addr6 = []netip.Prefix{netip.MustParsePrefix("2001:db8:1::1/64")}
		}
		return &c, nil
	}
	advertised := func() bool {
		r1.s.mu.Lock()
		defer r1.s.mu.Unlock()
		_, ok := r1.s.reachability(r1.s.lv[2])[netip.MustParsePrefix("2001:db8:1::/64")]
		return ok
	}
	n.start()
	wantRoute(t, r2, "10.1.0.0/24", "10.0.12.1")
	if advertised() {
		t.Fatal("advertised before the address")
	}
	late.Store(true)
	eventually(t, 20*time.Second, "the IPv6 prefix in r1's LSP", advertised)
	late.Store(false)
	eventually(t, 20*time.Second, "the IPv6 prefix withdrawn", func() bool { return !advertised() })
	if a := r1.s.Status().Adjacency; len(a) == 0 {
		t.Error("the address change dropped the adjacency")
	}
}

func TestISISPointToPointMetricStyles(t *testing.T) {
	for _, style := range []string{"wide", "narrow", "transition"} {
		t.Run(style, func(t *testing.T) {
			t.Parallel()
			n := newISISNet(t)
			c1 := isisCfg("r1", "0000.0000.0001", "", fastIf("eth0"), ISISIfaceConf{Name: "lo"})
			c2 := isisCfg("r2", "0000.0000.0002", "", fastIf("eth0"), ISISIfaceConf{Name: "lo"})
			c1.MetricStyle, c2.MetricStyle = style, style
			r1 := n.router(c1, isisIf{"eth0", "l12", "10.0.12.1/24"}, isisIf{"lo", "", "1.1.1.1/32"})
			r2 := n.router(c2, isisIf{"eth0", "l12", "10.0.12.2/24"}, isisIf{"lo", "", "2.2.2.2/32"})
			n.start()
			wantRoute(t, r1, "2.2.2.2/32", "10.0.12.2")
			wantRoute(t, r2, "1.1.1.1/32", "10.0.12.1")
			if x, _ := r1.route("2.2.2.2/32"); x.Metric != 10 {
				t.Errorf("metric %d, want 10 (link cost, loopback 0)", x.Metric)
			}
		})
	}
}

func TestISISAuthentication(t *testing.T) {
	t.Parallel()
	n := newISISNet(t)
	md5 := &ISISAuth{Type: "md5", Key: "secret"}
	e0 := func(a *ISISAuth) ISISIfaceConf { c := fastIf("eth0"); c.Auth = a; return c }
	e1 := func(a *ISISAuth) ISISIfaceConf { c := fastIf("eth1"); c.Auth = a; return c }
	c1 := isisCfg("r1", "0000.0000.0001", "", e0(md5), e1(&ISISAuth{Type: "clear", Key: "a"}), ISISIfaceConf{Name: "lo"})
	c1.DomainAuth = &ISISAuth{Type: "hmac-sha-256", Key: "domain", KeyID: 7}
	c2 := isisCfg("r2", "0000.0000.0002", "", e0(md5), ISISIfaceConf{Name: "lo"})
	c2.DomainAuth = c1.DomainAuth
	c3 := isisCfg("r3", "0000.0000.0003", "", e0(&ISISAuth{Type: "clear", Key: "WRONG"}), ISISIfaceConf{Name: "lo"})
	c3.DomainAuth = c1.DomainAuth
	r1 := n.router(c1, isisIf{"eth0", "l12", "10.0.12.1/24"}, isisIf{"eth1", "l13", "10.0.13.1/24"}, isisIf{"lo", "", "1.1.1.1/32"})
	r2 := n.router(c2, isisIf{"eth0", "l12", "10.0.12.2/24"}, isisIf{"lo", "", "2.2.2.2/32"})
	r3 := n.router(c3, isisIf{"eth0", "l13", "10.0.13.3/24"}, isisIf{"lo", "", "3.3.3.3/32"})
	n.start()
	wantRoute(t, r1, "2.2.2.2/32", "10.0.12.2") // MD5 hellos + SHA-256 LSPs
	wantRoute(t, r2, "1.1.1.1/32", "10.0.12.1")
	time.Sleep(4 * time.Second)
	if _, ok := r1.route("3.3.3.3/32"); ok {
		t.Error("adjacency formed despite a wrong hello password")
	}
	if _, ok := r3.route("1.1.1.1/32"); ok {
		t.Error("route learned despite a wrong hello password")
	}
}

func TestISISLevelsAttachedAndLeaking(t *testing.T) {
	t.Parallel()
	n := newISISNet(t)
	// r1 (L1, area 1) - r2 (L1/L2, area 1) - r3 (L2, area 2)
	c1 := isisCfg("r1", "0000.0000.0001", "level-1", fastIf("eth0"), ISISIfaceConf{Name: "lo"})
	c2 := isisCfg("r2", "0000.0000.0002", "level-1-2", fastIf("eth0"), fastIf("eth1"), ISISIfaceConf{Name: "lo"})
	c2.Interfaces[0].CircuitType, c2.Interfaces[1].CircuitType = "level-1", "level-2-only"
	c3 := isisCfg("r3", "0000.0000.0003", "level-2-only", fastIf("eth0"), ISISIfaceConf{Name: "lo"})
	c3.NET = "49.0002.0000.0000.0003.00"
	r1 := n.router(c1, isisIf{"eth0", "l12", "10.0.12.1/24"}, isisIf{"lo", "", "1.1.1.1/32"})
	r2 := n.router(c2, isisIf{"eth0", "l12", "10.0.12.2/24"}, isisIf{"eth1", "l23", "10.0.23.2/24"}, isisIf{"lo", "", "2.2.2.2/32"})
	r3 := n.router(c3, isisIf{"eth0", "l23", "10.0.23.3/24"}, isisIf{"lo", "", "3.3.3.3/32"})
	n.start()
	wantRoute(t, r1, "2.2.2.2/32", "10.0.12.2")
	wantRoute(t, r1, "0.0.0.0/0", "10.0.12.2") // default via the attached router
	wantRoute(t, r2, "3.3.3.3/32", "10.0.23.3")
	wantRoute(t, r3, "2.2.2.2/32", "10.0.23.2")
	wantRoute(t, r3, "1.1.1.1/32", "10.0.23.2") // Level-1 prefix leaked into Level 2
	if _, ok := r1.route("3.3.3.3/32"); ok {
		t.Error("Level-2 prefix leaked into Level 1 without leaking configured")
	}
	st := r2.s.Status()
	if len(st.Levels) != 2 || !st.Levels[0].Attached && !st.Levels[1].Attached {
		t.Errorf("levels %+v", st.Levels)
	}
}

func TestISISLeakLevel2IntoLevel1(t *testing.T) {
	t.Parallel()
	n := newISISNet(t)
	c1 := isisCfg("r1", "0000.0000.0001", "level-1", fastIf("eth0"), ISISIfaceConf{Name: "lo"})
	c1.IgnoreAttached = true
	c2 := isisCfg("r2", "0000.0000.0002", "level-1-2", fastIf("eth0"), fastIf("eth1"), ISISIfaceConf{Name: "lo"})
	c2.Interfaces[0].CircuitType, c2.Interfaces[1].CircuitType = "level-1", "level-2-only"
	c2.LeakL2L1 = true
	c3 := isisCfg("r3", "0000.0000.0003", "level-2-only", fastIf("eth0"), ISISIfaceConf{Name: "lo"})
	c3.NET = "49.0002.0000.0000.0003.00"
	r1 := n.router(c1, isisIf{"eth0", "l12", "10.0.12.1/24"}, isisIf{"lo", "", "1.1.1.1/32"})
	n.router(c2, isisIf{"eth0", "l12", "10.0.12.2/24"}, isisIf{"eth1", "l23", "10.0.23.2/24"}, isisIf{"lo", "", "2.2.2.2/32"})
	n.router(c3, isisIf{"eth0", "l23", "10.0.23.3/24"}, isisIf{"lo", "", "3.3.3.3/32"})
	n.start()
	wantRoute(t, r1, "3.3.3.3/32", "10.0.12.2")
	if _, ok := r1.route("0.0.0.0/0"); ok {
		t.Error("ignore-attached-bit still installed a default route")
	}
}

func TestISISBroadcastDIS(t *testing.T) {
	t.Parallel()
	n := newISISNet(t)
	mk := func(host, id string, prio int) ISISConfig {
		e := fastIf("eth0")
		e.Network = "broadcast"
		e.Priority = &prio
		return isisCfg(host, id, "level-1-2", e, ISISIfaceConf{Name: "lo"})
	}
	r1 := n.router(mk("r1", "0000.0000.0001", 10), isisIf{"eth0", "lan", "10.0.0.1/24"}, isisIf{"lo", "", "1.1.1.1/32"})
	r2 := n.router(mk("r2", "0000.0000.0002", 100), isisIf{"eth0", "lan", "10.0.0.2/24"}, isisIf{"lo", "", "2.2.2.2/32"})
	r3 := n.router(mk("r3", "0000.0000.0003", 10), isisIf{"eth0", "lan", "10.0.0.3/24"}, isisIf{"lo", "", "3.3.3.3/32"})
	n.start()
	wantRoute(t, r1, "3.3.3.3/32", "10.0.0.3")
	wantRoute(t, r3, "1.1.1.1/32", "10.0.0.1")
	wantRoute(t, r2, "1.1.1.1/32", "10.0.0.1")
	eventually(t, 10*time.Second, "r2 elected DIS on both levels", func() bool {
		d := r2.s.Status().Circuits[0].DIS
		return strings.Contains(d, "L1: r2.01 (self)") && strings.Contains(d, "L2: r2.01 (self)")
	})
	for _, r := range []*isisRouter{r1, r3} {
		var d string
		defer func() {
			if t.Failed() {
				t.Logf("DIS as seen by a non-DIS router: %q", d)
			}
		}()
		// by its ID until the LSP with r2's hostname arrives
		eventually(t, 10*time.Second, "the others see r2 as DIS, by name", func() bool {
			d = r.s.Status().Circuits[0].DIS
			return strings.Contains(d, "L1: r2.01") && strings.Contains(d, "L2: r2.01") && !strings.Contains(d, "self")
		})
	}
	// the pseudonode LSP exists in every database
	eventually(t, 10*time.Second, "pseudonode LSP", func() bool {
		for _, l := range r1.s.Status().LSDB {
			if l.Level == 2 && strings.HasPrefix(l.ID, "r2.01-00") {
				return true
			}
		}
		return false
	})
}

func TestISISLSPFragmentation(t *testing.T) {
	t.Parallel()
	n := newISISNet(t)
	c1 := isisCfg("r1", "0000.0000.0001", "", fastIf("eth0"), ISISIfaceConf{Name: "lo"})
	c1.LSPMTU = 300
	c2 := isisCfg("r2", "0000.0000.0002", "", fastIf("eth0"), ISISIfaceConf{Name: "lo"})
	r1 := n.router(c1, isisIf{"eth0", "l12", "10.0.12.1/24"}, isisIf{"lo", "", "1.1.1.1/32"})
	r2 := n.router(c2, isisIf{"eth0", "l12", "10.0.12.2/24"}, isisIf{"lo", "", "2.2.2.2/32"})
	r1.s.cfg.Redistribute = []string{"static"}
	testConnected(r1.rib, "192.0.2.0/24")
	for i := 0; i < 200; i++ {
		r1.rib.Set(&Route{Prefix: netip.MustParsePrefix(fmt.Sprintf("172.16.%d.0/24", i)), NextHop: ip("192.0.2.1"), Proto: "static", Distance: 1})
	}
	n.start()
	wantRoute(t, r2, "172.16.0.0/24", "10.0.12.1")
	wantRoute(t, r2, "172.16.199.0/24", "10.0.12.1")
	frags := 0
	for _, l := range r2.s.Status().LSDB {
		if strings.HasPrefix(l.ID, "r1.00-") {
			frags++
			if l.Length > 300 {
				t.Errorf("fragment %s is %d bytes, over the LSP MTU", l.ID, l.Length)
			}
		}
	}
	if frags < 5 {
		t.Errorf("only %d fragments of r1", frags)
	}
}

func TestISISOverloadBit(t *testing.T) {
	t.Parallel()
	n := newISISNet(t)
	c2 := isisCfg("r2", "0000.0000.0002", "", fastIf("eth0"), fastIf("eth1"), ISISIfaceConf{Name: "lo"})
	c2.SetOverload = true
	r1 := n.router(isisCfg("r1", "0000.0000.0001", "", fastIf("eth0"), ISISIfaceConf{Name: "lo"}),
		isisIf{"eth0", "l12", "10.0.12.1/24"}, isisIf{"lo", "", "1.1.1.1/32"})
	r2 := n.router(c2, isisIf{"eth0", "l12", "10.0.12.2/24"}, isisIf{"eth1", "l23", "10.0.23.2/24"}, isisIf{"lo", "", "2.2.2.2/32"})
	n.router(isisCfg("r3", "0000.0000.0003", "", fastIf("eth0"), ISISIfaceConf{Name: "lo"}),
		isisIf{"eth0", "l23", "10.0.23.3/24"}, isisIf{"lo", "", "3.3.3.3/32"})
	n.start()
	wantRoute(t, r1, "2.2.2.2/32", "10.0.12.2") // the overloaded router itself is reachable
	time.Sleep(4 * time.Second)
	if _, ok := r1.route("3.3.3.3/32"); ok {
		t.Error("traffic is routed through an overloaded router")
	}
	if !r2.s.Status().Overload {
		t.Error("status does not report overload")
	}
}

func TestISISAuthPrimitives(t *testing.T) {
	for _, typ := range []string{"clear", "md5", "hmac-sha-1", "hmac-sha-256", "hmac-sha-384", "hmac-sha-512"} {
		a := &ISISAuth{Type: typ, Key: "k3y", KeyID: 9}
		pdu := isisHeader(isisL2LSP, 27)
		pdu = append(pdu, make([]byte, 19)...)
		pdu = appendAuth(pdu, a)
		pdu = appendTLV(pdu, tlvHostname, []byte("r1"))
		sealAuth(pdu, 27, a, true)
		if !verifyAuth(pdu, 27, a, true) {
			t.Errorf("%s: valid PDU rejected", typ)
		}
		if got := len(appendAuth(nil, a)); got != a.tlvLen() {
			t.Errorf("%s: tlvLen %d, encoded %d", typ, a.tlvLen(), got)
		}
		if typ != "clear" {
			// lifetime and checksum are not covered, the rest is
			binary := append([]byte(nil), pdu...)
			binary[10], binary[24] = 0x12, 0x34
			if !verifyAuth(binary, 27, a, true) {
				t.Errorf("%s: LSP lifetime/checksum must not affect the digest", typ)
			}
			binary[len(binary)-1] ^= 1
			if verifyAuth(binary, 27, a, true) {
				t.Errorf("%s: tampered PDU accepted", typ)
			}
		}
		if verifyAuth(pdu, 27, &ISISAuth{Type: typ, Key: "other", KeyID: 9}, true) {
			t.Errorf("%s: wrong key accepted", typ)
		}
		if verifyAuth(isisHeader(isisL2LSP, 27), 27, a, true) {
			t.Errorf("%s: PDU without authentication accepted", typ)
		}
		if !verifyAuth(pdu, 27, nil, true) {
			t.Errorf("%s: no key configured must accept everything", typ)
		}
	}
}

func TestISISConfigValidation(t *testing.T) {
	bad := map[string]func(c *ISISConfig){
		"is-type":        func(c *ISISConfig) { c.IsType = "level-3" },
		"metric-style":   func(c *ISISConfig) { c.MetricStyle = "huge" },
		"auth type":      func(c *ISISConfig) { c.AreaAuth = &ISISAuth{Type: "rot13", Key: "x"} },
		"empty key":      func(c *ISISConfig) { c.DomainAuth = &ISISAuth{Type: "md5"} },
		"refresh":        func(c *ISISConfig) { c.LSPRefresh = 2000 },
		"lsp-mtu":        func(c *ISISConfig) { c.LSPMTU = 10 },
		"circuit-type":   func(c *ISISConfig) { c.Interfaces[0].CircuitType = "level-1" },
		"network":        func(c *ISISConfig) { c.Interfaces[0].Network = "token-ring" },
		"priority":       func(c *ISISConfig) { p := 200; c.Interfaces[0].Priority = &p },
		"hello-interval": func(c *ISISConfig) { c.Interfaces[0].HelloInterval = 9999 },
	}
	for name, mut := range bad {
		cfg := &Config{ISIS: &ISISConfig{NET: "49.0001.0000.0000.0001.00", Interfaces: []ISISIfaceConf{{Name: "eth0"}}}}
		mut(cfg.ISIS)
		if err := cfg.validateISIS(); err == nil {
			t.Errorf("%s: invalid configuration accepted", name)
		}
	}
	ok := &Config{ISIS: &ISISConfig{NET: "49.0001.0000.0000.0001.00", IsType: "level-1-2", MetricStyle: "transition",
		AreaAuth: &ISISAuth{Type: "md5", Key: "x"}, Interfaces: []ISISIfaceConf{{Name: "eth0", CircuitType: "level-2-only", Network: "broadcast"}}}}
	if err := ok.validateISIS(); err != nil {
		t.Errorf("valid configuration rejected: %v", err)
	}
}

const isisFullIOS = `hostname r1
router-id 10.255.0.1
!
interface eth0
 ip address 10.0.12.1 255.255.255.0
 ip router isis
 isis metric 20
 isis circuit-type level-1-2
 isis network broadcast
 isis hello-interval 2
 isis hello-multiplier 4
 isis csnp-interval 5
 isis priority 80
 isis password hmac-sha-256 s3cret key-id 12
 isis hello-padding disable
 isis prefix-suppression
!
interface lo
 ip address 1.1.1.1 255.255.255.255
 ip router isis
!
router isis
 net 49.0001.0000.0000.0001.00
 hostname r1
 is-type level-1-2
 metric-style transition
 set-overload-bit on-startup 300
 default-information originate
 area-password md5 areakey
 domain-password clear domkey
 lsp-mtu 1200
 lsp-refresh-interval 600
 max-lsp-lifetime 1500
 lsp-gen-interval 5
 spf-interval 3
 maximum-paths 4
 advertise passive-only
 set-attached-bit
 ignore-lsp-errors
 redistribute isis level-2 into level-1
 passive-interface lo
 redistribute static
!
end
`

func TestISISIOSRoundTrip(t *testing.T) {
	c, err := parseIOS(isisFullIOS)
	if err != nil {
		t.Fatal(err)
	}
	is := c.ISIS
	if is.IsType != "level-1-2" || is.MetricStyle != "transition" || is.OverloadOnStartup != 300 || !is.DefaultOriginate ||
		is.AreaAuth == nil || is.AreaAuth.Type != "md5" || is.DomainAuth.Key != "domkey" || is.LSPMTU != 1200 ||
		is.LSPRefresh != 600 || is.LSPLife != 1500 || is.LSPGen != 5 || is.SPFInt != 3 || is.MaxPaths != 4 || !is.AdvertisePassiveOnly ||
		!is.SetAttached || !is.IgnoreLSPError || !is.LeakL2L1 {
		t.Fatalf("router isis not parsed: %+v", is)
	}
	var e0 ISISIfaceConf
	for _, i := range is.Interfaces {
		if i.Name == "eth0" {
			e0 = i
		}
	}
	if e0.Metric != 20 || e0.CircuitType != "level-1-2" || e0.Network != "broadcast" || e0.HelloInterval != 2 || e0.HelloMultiplier != 4 ||
		e0.CSNPInterval != 5 || e0.Priority == nil || *e0.Priority != 80 || e0.Auth == nil || e0.Auth.KeyID != 12 ||
		e0.Auth.Type != "hmac-sha-256" || e0.HelloPadding == nil || *e0.HelloPadding || !e0.PrefixSuppress {
		t.Fatalf("isis interface not parsed: %+v", e0)
	}
	text := renderIOS(c)
	back, err := parseIOS(text)
	if err != nil {
		t.Fatalf("rendered configuration does not parse: %v\n%s", err, text)
	}
	if !reflect.DeepEqual(c.ISIS, back.ISIS) {
		t.Fatalf("round trip changed the IS-IS configuration:\n%+v\n%+v\n%s", c.ISIS, back.ISIS, text)
	}
	if renderIOS(back) != text {
		t.Error("rendering is not stable")
	}
	for _, want := range []string{" is-type level-1-2", " isis password hmac-sha-256 s3cret key-id 12", " set-overload-bit on-startup 300",
		" redistribute isis level-2 into level-1", " isis network broadcast"} {
		if !strings.Contains(text, want) {
			t.Errorf("rendering lacks %q", want)
		}
	}
	if _, err := parseIOS("router isis\n net 49.0001.0000.0000.0001.00\n is-type level-3\n"); err == nil {
		t.Error("bad is-type accepted")
	}
	if _, err := parseIOS("router isis\n net 49.0001.0000.0000.0001.00\n area-password rot13 x\n"); err == nil {
		t.Error("bad password type accepted")
	}
}

func TestISISEqualCostMultipath(t *testing.T) {
	t.Parallel()
	n := newISISNet(t)
	// r1 reaches r4 through r2 and r3 at the same cost
	r1 := n.router(isisCfg("r1", "0000.0000.0001", "", fastIf("eth0"), fastIf("eth1"), ISISIfaceConf{Name: "lo"}),
		isisIf{"eth0", "l12", "10.0.12.1/24"}, isisIf{"eth1", "l13", "10.0.13.1/24"}, isisIf{"lo", "", "1.1.1.1/32"})
	n.router(isisCfg("r2", "0000.0000.0002", "", fastIf("eth0"), fastIf("eth1")),
		isisIf{"eth0", "l12", "10.0.12.2/24"}, isisIf{"eth1", "l24", "10.0.24.2/24"})
	n.router(isisCfg("r3", "0000.0000.0003", "", fastIf("eth0"), fastIf("eth1")),
		isisIf{"eth0", "l13", "10.0.13.3/24"}, isisIf{"eth1", "l34", "10.0.34.3/24"})
	r4cfg := isisCfg("r4", "0000.0000.0004", "", fastIf("eth0"), fastIf("eth1"), ISISIfaceConf{Name: "lo"})
	n.router(r4cfg, isisIf{"eth0", "l24", "10.0.24.4/24"}, isisIf{"eth1", "l34", "10.0.34.4/24"}, isisIf{"lo", "", "4.4.4.4/32"})
	n.start()
	eventually(t, 20*time.Second, "two equal-cost paths to 4.4.4.4", func() bool {
		x, ok := r1.route("4.4.4.4/32")
		return ok && len(x.Alt) == 1
	})
	x, _ := r1.route("4.4.4.4/32")
	got := map[string]bool{x.NextHop.String(): true, x.Alt[0].Addr.String(): true}
	if !got["10.0.12.2"] || !got["10.0.13.3"] {
		t.Errorf("paths %v, want both r2 and r3", got)
	}
	if x.Metric != 20 {
		t.Errorf("metric %d, want 20", x.Metric)
	}
	// maximum-paths 1 turns ECMP off
	r1.s.cfg.MaxPaths = 1
	r1.s.mu.Lock()
	r1.s.markSPF()
	r1.s.mu.Unlock()
	eventually(t, 10*time.Second, "single path with maximum-paths 1", func() bool {
		x, ok := r1.route("4.4.4.4/32")
		return ok && len(x.Alt) == 0
	})
}

func TestRouteMsgMultipath(t *testing.T) {
	r := &Route{Prefix: pfx("10.9.0.0/24"), NextHop: ip("10.0.12.2"), Ifindex: 3, Proto: "isis",
		Alt: []PathNH{{Addr: ip("10.0.13.3"), Ifindex: 4}}}
	b := routeMsg(rtmNewRoute, r, rtTableMain)
	single := routeMsg(rtmNewRoute, &Route{Prefix: r.Prefix, NextHop: r.NextHop, Ifindex: 3, Proto: "isis"}, rtTableMain)
	if len(b) <= len(single) {
		t.Fatalf("multipath message (%d bytes) not larger than single path (%d)", len(b), len(single))
	}
	mp := multipathNHs(r)
	// two entries of rtnexthop(8) + RTA_GATEWAY(8)
	if len(mp) != 32 || binary.NativeEndian.Uint16(mp[0:]) != 16 || binary.NativeEndian.Uint32(mp[4:]) != 3 ||
		binary.NativeEndian.Uint32(mp[20:]) != 4 || !bytes.Equal(mp[12:16], []byte{10, 0, 12, 2}) || !bytes.Equal(mp[28:32], []byte{10, 0, 13, 3}) {
		t.Errorf("rtnexthop encoding: % x", mp)
	}
	if !r.same(&Route{Prefix: r.Prefix, NextHop: r.NextHop, Ifindex: 3, Proto: "isis", Alt: []PathNH{{Addr: ip("10.0.13.3"), Ifindex: 4}}}) {
		t.Error("identical multipath routes differ")
	}
	if r.same(&Route{Prefix: r.Prefix, NextHop: r.NextHop, Ifindex: 3, Proto: "isis"}) {
		t.Error("multipath route equals a single-path route")
	}
}

// A router that joins a LAN with an elected DIS: the DIS stays, and its pseudonode LSP must
// name the new router all the same, or nobody finds a path to it. Likewise when a neighbor
// stops seeing us.
func TestISISLateJoinOnLAN(t *testing.T) {
	t.Parallel()
	n := newISISNet(t)
	mk := func(host, id string, prio int) ISISConfig {
		e := fastIf("eth0")
		e.Network = "broadcast"
		e.Priority = &prio
		return isisCfg(host, id, "level-2-only", e, ISISIfaceConf{Name: "lo"})
	}
	r1 := n.router(mk("r1", "0000.0000.0001", 10), isisIf{"eth0", "lan", "10.0.0.1/24"}, isisIf{"lo", "", "1.1.1.1/32"})
	r2 := n.router(mk("r2", "0000.0000.0002", 100), isisIf{"eth0", "lan", "10.0.0.2/24"}, isisIf{"lo", "", "2.2.2.2/32"})
	n.start()
	wantRoute(t, r1, "2.2.2.2/32", "10.0.0.2")
	wantRoute(t, r2, "1.1.1.1/32", "10.0.0.1")
	time.Sleep(3 * time.Second) // nothing left to originate from the start
	n.rtrs = nil
	r3 := n.router(mk("r3", "0000.0000.0003", 10), isisIf{"eth0", "lan", "10.0.0.3/24"}, isisIf{"lo", "", "3.3.3.3/32"})
	n.start()
	wantRoute(t, r1, "3.3.3.3/32", "10.0.0.3")
	wantRoute(t, r2, "3.3.3.3/32", "10.0.0.3")
	wantRoute(t, r3, "1.1.1.1/32", "10.0.0.1")

	// a hello from r3 that no longer lists r2: the adjacency is one-way
	r2.s.mu.Lock()
	defer r2.s.mu.Unlock()
	c := r2.s.circuits[0]
	for _, a := range c.adjs {
		if a.sys == r3.s.sys {
			r2.s.lv[2].dirty, r2.s.lv[2].spfDirty = false, false
			b := isisHeader(isisLANHello2, 27)
			b = append(b, 2)
			b = append(b, a.sys[:]...)
			b = append(b, 0, 5, 0, 27, 10)
			b = append(b, a.lanID[:]...)
			r2.s.recvLANHello(c, 2, b, a.mac)
			if a.state != adjInit || !r2.s.lv[2].dirty || !r2.s.lv[2].spfDirty {
				t.Errorf("one-way hello: state %s, dirty %v, spf %v", adjStateNm[a.state], r2.s.lv[2].dirty, r2.s.lv[2].spfDirty)
			}
		}
	}
}
