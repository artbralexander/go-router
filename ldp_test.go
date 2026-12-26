package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestLDPPDURoundTrip(t *testing.T) {
	id := ldpID{LSR: netip.MustParseAddr("10.255.0.1")}
	peer := ldpID{LSR: netip.MustParseAddr("10.255.0.2")}
	hello := ldpHello{HoldTime: 45, Targeted: true, Request: true, Transport: id.LSR}
	init := ldpSessionParams{Version: 1, Keepalive: 180, MaxPDU: 4096, Receiver: peer}
	addrs := []netip.Addr{netip.MustParseAddr("10.0.0.1"), netip.MustParseAddr("10.0.1.1")}
	fecs := []ldpFEC{{Prefix: netip.MustParsePrefix("10.1.2.0/23")}, {Prefix: netip.MustParsePrefix("0.0.0.0/0")}, {Prefix: netip.MustParsePrefix("10.0.0.1/32")}}
	b := ldpPDU(id, hello.msg(1), init.msg(2), ldpAddressMsg(ldpMsgAddress, 3, addrs),
		ldpLabelMsg(ldpMsgLabelMapping, 4, fecs, 1000), ldpLabelMsg(ldpMsgLabelWithdraw, 5, []ldpFEC{{Wildcard: true}}, -1),
		ldpNotification(6, ldpStatusFatal|ldpStatusShutdown, 7, ldpMsgInit))
	// version 1, length of what follows, LSR ID, label space
	if b[0] != 0 || b[1] != 1 || int(b[2])<<8|int(b[3]) != len(b)-4 || b[4] != 10 || b[5] != 255 {
		t.Fatalf("bad header % x", b[:10])
	}
	got, msgs, err := ldpParsePDU(b)
	if err != nil || got != id || len(msgs) != 6 {
		t.Fatalf("parse: %v %v %d", err, got, len(msgs))
	}
	if h, err := ldpParseHello(&msgs[0]); err != nil || h != hello {
		t.Errorf("hello = %+v, %v", h, err)
	}
	if p, err := ldpParseInit(&msgs[1]); err != nil || p != init {
		t.Errorf("init = %+v, %v", p, err)
	}
	if a, err := ldpParseAddresses(&msgs[2]); err != nil || !slices.Equal(a, addrs) {
		t.Errorf("addresses = %v, %v", a, err)
	}
	if f, l, err := ldpParseLabelMsg(&msgs[3]); err != nil || l != 1000 || !slices.Equal(f, fecs) {
		t.Errorf("mapping = %v %d %v", f, l, err)
	}
	if f, l, err := ldpParseLabelMsg(&msgs[4]); err != nil || l != -1 || len(f) != 1 || !f[0].Wildcard {
		t.Errorf("withdraw = %v %d %v", f, l, err)
	}
	if c, ok := ldpParseStatus(&msgs[5]); !ok || c != ldpStatusFatal|ldpStatusShutdown {
		t.Errorf("status = %x %v", c, ok)
	}
}

func TestLDPParseErrors(t *testing.T) {
	id := ldpID{LSR: netip.MustParseAddr("1.1.1.1")}
	good := ldpPDU(id, ldpMsg{Type: ldpMsgKeepalive, ID: 1})
	for name, b := range map[string][]byte{
		"short":       good[:6],
		"truncated":   good[:len(good)-1],
		"version":     append([]byte{0, 2}, good[2:]...),
		"msg length":  append(append([]byte{}, good[:12]...), 0, 200, 0, 0, 0, 1),
		"empty FEC":   nil,
		"bad message": append(append([]byte{}, good[:2]...), 0, 7, 1, 1, 1, 1, 0, 0, 9),
	} {
		if b == nil {
			continue
		}
		if _, _, err := ldpParsePDU(b); err == nil {
			t.Errorf("%s: parsed", name)
		}
	}
	if _, err := ldpParseFEC([]byte{2, 0, 1, 33, 1, 2, 3, 4, 5}); err == nil {
		t.Error("a /33 FEC parsed")
	}
	// elements we do not know end the list without an error
	if f, err := ldpParseFEC([]byte{ldpFECPrefix, 0, 1, 32, 1, 2, 3, 4, 0x83, 9, 9}); err != nil || len(f) != 1 {
		t.Errorf("unknown element: %v %v", f, err)
	}
}

func TestLDPPDUsSplit(t *testing.T) {
	id := ldpID{LSR: netip.MustParseAddr("1.1.1.1")}
	var msgs []ldpMsg
	for i := range 500 {
		p := netip.PrefixFrom(netip.AddrFrom4([4]byte{10, 0, byte(i >> 8), byte(i)}), 32)
		msgs = append(msgs, ldpLabelMsg(ldpMsgLabelMapping, uint32(i), []ldpFEC{{Prefix: p}}, int64(16+i)))
	}
	b := ldpPDUs(id, 512, msgs)
	n, pdus := 0, 0
	for len(b) > 0 {
		l, err := ldpPDULen(b)
		if err != nil || l > 512+4 {
			t.Fatalf("PDU of %d octets: %v", l, err)
		}
		_, m, err := ldpParsePDU(b[:l])
		if err != nil {
			t.Fatal(err)
		}
		n, pdus, b = n+len(m), pdus+1, b[l:]
	}
	if n != 500 || pdus < 20 {
		t.Fatalf("%d messages in %d PDUs", n, pdus)
	}
}

func TestLFIBMsg(t *testing.T) {
	// ip -f mpls route add 100 as 200 via inet 10.0.0.2 dev ifindex 3
	b := lfibMsg(100, []lfibPath{{NextHop: netip.MustParseAddr("10.0.0.2"), Ifindex: 3, Out: []uint32{200}}})
	want := []byte{28, 20, 0, 0, 254, rtprotLDP, 0, 1, 0, 0, 0, 0}
	want = rtattr(want, 1, []byte{0, 6, 0x41, 0}) // label 100, bottom of stack
	want = rtattr(want, 18, []byte{2, 0, 10, 0, 0, 2})
	want = rtattr(want, 19, []byte{0, 0x0C, 0x81, 0})
	want = rtattr(want, 4, nlU32(3))
	if !slices.Equal(b, want) {
		t.Errorf("swap:\n got % x\nwant % x", b, want)
	}
	// popping carries no new destination
	if b := lfibMsg(100, []lfibPath{{NextHop: netip.MustParseAddr("10.0.0.2"), Ifindex: 3}}); len(b) != len(want)-8 {
		t.Errorf("pop message is %d bytes, want %d", len(b), len(want)-8)
	}
	// two paths use RTA_MULTIPATH; a delete carries only the label
	two := lfibMsg(100, []lfibPath{{NextHop: netip.MustParseAddr("10.0.0.2"), Ifindex: 3}, {NextHop: netip.MustParseAddr("10.0.1.2"), Ifindex: 4}})
	if !strings.Contains(string(two), string([]byte{10, 0, 1, 2})) || len(two) <= len(b) {
		t.Error("multipath message")
	}
	if del := lfibMsg(100, nil); len(del) != 12+8 {
		t.Errorf("delete = % x", del)
	}
}

func TestRouteMsgLabels(t *testing.T) {
	r := &Route{Prefix: netip.MustParsePrefix("10.255.0.3/32"), NextHop: netip.MustParseAddr("10.0.1.2"), Ifindex: 2,
		Proto: "ospf", Labels: []uint32{300}}
	encap := rtattr(nil, mplsIPTunnelDst, mplsLabelStack([]uint32{300}))
	if b := routeMsg(rtmNewRoute, r, rtTableMain); !strings.Contains(string(b), string(encap)) {
		t.Errorf("no label in % x", b)
	}
	r.Alt = []PathNH{{Addr: netip.MustParseAddr("10.0.2.2"), Ifindex: 3, Labels: []uint32{400}}}
	b := routeMsg(rtmNewRoute, r, rtTableMain)
	for _, l := range []uint32{300, 400} {
		if !strings.Contains(string(b), string(rtattr(nil, mplsIPTunnelDst, mplsLabelStack([]uint32{l})))) {
			t.Errorf("multipath lacks label %d: % x", l, b)
		}
	}
}

func TestMPLSConfigValidate(t *testing.T) {
	for name, c := range map[string]MPLSConfig{
		"router id":  {RouterID: "x"},
		"transport":  {TransportAddress: "2001:db8::1"},
		"range":      {LabelMin: 100, LabelMax: 50},
		"reserved":   {LabelMin: 3},
		"holdtime":   {Holdtime: 2},
		"duplicate":  {Interfaces: []string{"eth0", "eth0"}},
		"neighbor":   {Neighbors: []LDPNeighbor{{Address: "nope"}}},
		"two of one": {Neighbors: []LDPNeighbor{{Address: "1.1.1.1"}, {Address: "1.1.1.1"}}},
		"password":   {Neighbors: []LDPNeighbor{{Address: "1.1.1.1", Password: strings.Repeat("x", 81)}}},
	} {
		if err := c.validate(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if err := (&MPLSConfig{Interfaces: []string{"eth0"}, Holdtime: 30}).validate(); err != nil {
		t.Error(err)
	}
	_, err := parseConfig([]byte(`{"router_id":"1.1.1.1","mpls":{"interfaces":["eth0"]},
		"vrfs":[{"name":"a","rd":"1:1"}],"interfaces":[{"name":"eth0","vrf":"a"}]}`))
	if err == nil || !strings.Contains(err.Error(), "default table") {
		t.Errorf("mpls on a vrf interface: %v", err)
	}
}

// ---------------------------------------------------------------- a small network

type ldpTestBus struct {
	mu     sync.Mutex
	links  map[string][]*ldpTestHello // link name -> attached sockets
	nodes  map[netip.Addr]*ldpTestHello
	listen map[netip.Addr]string // transport -> real TCP address
}

type ldpTestHello struct {
	bus  *ldpTestBus
	link string
	src  netip.Addr
	in   chan struct {
		b    []byte
		from netip.Addr
	}
	done chan struct{}
	once sync.Once
}

func (h *ldpTestHello) Send(dst netip.Addr, b []byte) error {
	h.bus.mu.Lock()
	defer h.bus.mu.Unlock()
	deliver := func(to *ldpTestHello) {
		if to == nil {
			return
		}
		select {
		case to.in <- struct {
			b    []byte
			from netip.Addr
		}{slices.Clone(b), h.src}:
		default:
		}
	}
	if dst == ldpAllRouters {
		for _, o := range h.bus.links[h.link] {
			if o != h {
				deliver(o)
			}
		}
		return nil
	}
	deliver(h.bus.nodes[dst])
	return nil
}

func (h *ldpTestHello) Recv(b []byte) (int, netip.Addr, error) {
	select {
	case p := <-h.in:
		return copy(b, p.b), p.from, nil
	case <-h.done:
		return 0, netip.Addr{}, net.ErrClosed
	}
}

func (h *ldpTestHello) Close() error {
	h.once.Do(func() {
		close(h.done)
		h.bus.mu.Lock()
		defer h.bus.mu.Unlock()
		h.bus.links[h.link] = slices.DeleteFunc(h.bus.links[h.link], func(o *ldpTestHello) bool { return o == h })
	})
	return nil
}

type ldpTestNet struct {
	kernel    stall // late_igp_test.go
	bus       *ldpTestBus
	transport netip.Addr
	ifaces    map[string]netip.Addr // interface name (also the link name) -> address
	mu        sync.Mutex
	md5       map[netip.Addr]string
	// hideIfAddrs leaves the interface addresses out of the LDP address
	// message, as a neighbor with a sparse address list does
	hideIfAddrs bool
}

func (n *ldpTestNet) OpenHello(ifname string, local netip.Addr) (ldpHelloConn, error) {
	h := &ldpTestHello{bus: n.bus, link: ifname, src: local, done: make(chan struct{})}
	h.in = make(chan struct {
		b    []byte
		from netip.Addr
	}, 64)
	n.bus.mu.Lock()
	defer n.bus.mu.Unlock()
	if ifname == "" {
		n.bus.nodes[local] = h
	} else {
		n.bus.links[ifname] = append(n.bus.links[ifname], h)
	}
	return h, nil
}

func (n *ldpTestNet) Listen(local netip.Addr) (net.Listener, error) {
	ln, err := net.Listen("tcp4", local.String()+":0")
	if err != nil {
		return nil, err
	}
	n.bus.mu.Lock()
	n.bus.listen[local] = ln.Addr().String()
	n.bus.mu.Unlock()
	return ln, nil
}

func (n *ldpTestNet) Dial(ctx context.Context, local, remote netip.Addr, _ string) (net.Conn, error) {
	n.bus.mu.Lock()
	addr := n.bus.listen[remote]
	n.bus.mu.Unlock()
	if addr == "" {
		return nil, errors.New("nobody listens")
	}
	d := net.Dialer{LocalAddr: &net.TCPAddr{IP: local.AsSlice()}}
	return d.DialContext(ctx, "tcp4", addr)
}

func (n *ldpTestNet) SetMD5(_ net.Listener, peer netip.Addr, pw string) error {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.md5[peer] = pw
	return nil
}

func (n *ldpTestNet) Interface(name string) (int, bool, []netip.Addr) {
	n.kernel.wait()
	n.mu.Lock()
	defer n.mu.Unlock()
	a, ok := n.ifaces[name]
	if !ok {
		return 0, false, nil
	}
	return int(a.As4()[2]), true, []netip.Addr{a}
}

func (n *ldpTestNet) Addresses() []netip.Addr {
	n.kernel.wait()
	n.mu.Lock()
	defer n.mu.Unlock()
	out := []netip.Addr{n.transport}
	for _, a := range n.ifaces {
		if !n.hideIfAddrs {
			out = append(out, a)
		}
	}
	slices.SortFunc(out, netip.Addr.Compare)
	return out
}

type fakeLFIB struct {
	mu sync.Mutex
	m  map[uint32]string
}

func (f *fakeLFIB) Replace(label uint32, paths []lfibPath) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	var s []string
	for _, p := range paths {
		out := "pop"
		if len(p.Out) > 0 {
			out = fmt.Sprint("swap ", p.Out[0])
		}
		s = append(s, out+" via "+p.NextHop.String())
	}
	f.m[label] = strings.Join(s, ", ")
	return nil
}

func (f *fakeLFIB) Delete(label uint32) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.m, label)
	return nil
}

func (f *fakeLFIB) get(label uint32) string { f.mu.Lock(); defer f.mu.Unlock(); return f.m[label] }
func (f *fakeLFIB) size() int               { f.mu.Lock(); defer f.mu.Unlock(); return len(f.m) }

// lockedFIB records programmed routes; the tests read it while LDP writes.
type lockedFIB struct {
	mu     sync.Mutex
	routes map[netip.Prefix]Route
}

func newFakeFIB() *lockedFIB { return &lockedFIB{routes: map[netip.Prefix]Route{}} }

func (f *lockedFIB) Replace(r *Route) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.routes[r.Prefix] = *r
	return nil
}

func (f *lockedFIB) Delete(r *Route) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.routes, r.Prefix)
	return nil
}

func (f *lockedFIB) get(p netip.Prefix) (Route, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	r, ok := f.routes[p]
	return r, ok
}

type ldpTestRouter struct {
	l    *LDP
	rib  *MainRIB
	fib  *lockedFIB
	lfib *fakeLFIB
	net  *ldpTestNet
	stop func()
}

func newLDPTestRouter(t *testing.T, bus *ldpTestBus, cfg MPLSConfig, lsr string, ifaces map[string]string) *ldpTestRouter {
	t.Helper()
	id := netip.MustParseAddr(lsr)
	n := &ldpTestNet{bus: bus, transport: id, ifaces: map[string]netip.Addr{}, md5: map[netip.Addr]string{}}
	fib := newFakeFIB()
	rib := newMainRIB(fib)
	rib.Set(&Route{Prefix: netip.PrefixFrom(id, 32), Proto: "connected", Ifindex: 1})
	for name, addr := range ifaces {
		p := netip.MustParsePrefix(addr)
		n.ifaces[name] = p.Addr()
		cfg.Interfaces = append(cfg.Interfaces, name)
		rib.Set(&Route{Prefix: p.Masked(), Proto: "connected", Ifindex: int(p.Addr().As4()[2])})
	}
	cfg.HelloInterval = 1
	lf := &fakeLFIB{m: map[uint32]string{}}
	l := newLDP(&cfg, id, rib, n, lf, nil)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- l.Run(ctx) }()
	var once sync.Once
	stop := func() {
		once.Do(func() {
			cancel()
			select {
			case err := <-done:
				if err != nil {
					t.Skipf("cannot run LDP on %s: %v", lsr, err)
				}
			case <-time.After(10 * time.Second):
				t.Error("LDP did not stop")
			}
		})
	}
	t.Cleanup(stop)
	return &ldpTestRouter{l, rib, fib, lf, n, stop}
}

// ospf installs an IGP route toward prefix through gateway.
func (r *ldpTestRouter) ospf(prefix, gw string, alt ...string) {
	g := netip.MustParseAddr(gw)
	rt := &Route{Prefix: netip.MustParsePrefix(prefix), NextHop: g, Ifindex: int(g.As4()[2]), Proto: "ospf", Distance: distOSPF}
	for _, a := range alt {
		x := netip.MustParseAddr(a)
		rt.Alt = append(rt.Alt, PathNH{Addr: x, Ifindex: int(x.As4()[2])})
	}
	r.rib.Set(rt)
}

func (r *ldpTestRouter) labelsTo(prefix string) string {
	rt, ok := r.fib.get(netip.MustParsePrefix(prefix))
	if !ok {
		return "no route"
	}
	var s []string
	for _, p := range rt.paths() {
		s = append(s, fmt.Sprint(p.Labels))
	}
	return strings.Join(s, " ")
}

func (r *ldpTestRouter) binding(prefix string) uint32 {
	for _, b := range r.l.Status().Bindings {
		if b.Prefix.String() == prefix && b.Local != nil {
			return *b.Local
		}
	}
	return 0
}

func ldpWait(t *testing.T, what string, f func() bool) {
	t.Helper()
	for end := time.Now().Add(8 * time.Second); time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
		if f() {
			return
		}
	}
	t.Fatalf("timed out: %s", what)
}

func newLDPBus() *ldpTestBus {
	return &ldpTestBus{links: map[string][]*ldpTestHello{}, nodes: map[netip.Addr]*ldpTestHello{}, listen: map[netip.Addr]string{}}
}

// A - B - C, loopbacks 127.0.1.N: the middle router swaps and pops.
func TestLDPNetwork(t *testing.T) {
	if ln, err := net.Listen("tcp4", "127.0.1.1:0"); err != nil {
		t.Skip("no extra loopback addresses: ", err)
	} else {
		ln.Close()
	}
	bus := newLDPBus()
	a := newLDPTestRouter(t, bus, MPLSConfig{}, "127.0.1.1", map[string]string{"ab": "10.0.1.1/24"})
	b := newLDPTestRouter(t, bus, MPLSConfig{}, "127.0.1.2", map[string]string{"ab": "10.0.1.2/24", "bc": "10.0.2.1/24"})
	c := newLDPTestRouter(t, bus, MPLSConfig{}, "127.0.1.3", map[string]string{"bc": "10.0.2.2/24"})
	a.ospf("127.0.1.2/32", "10.0.1.2")
	a.ospf("127.0.1.3/32", "10.0.1.2")
	a.ospf("10.0.2.0/24", "10.0.1.2")
	b.ospf("127.0.1.1/32", "10.0.1.1")
	b.ospf("127.0.1.3/32", "10.0.2.2")
	c.ospf("127.0.1.1/32", "10.0.2.1")
	c.ospf("127.0.1.2/32", "10.0.2.1")

	var bLabel uint32
	ldpWait(t, "A pushes B's label toward C", func() bool {
		bLabel = b.binding("127.0.1.3/32")
		return bLabel >= 16 && a.labelsTo("127.0.1.3/32") == fmt.Sprintf("[%d]", bLabel)
	})
	// C is one hop beyond B, which pops (implicit null); B's own routes are unlabelled
	ldpWait(t, "B pops toward C", func() bool { return b.lfib.get(bLabel) == "pop via 10.0.2.2" })
	if got := a.labelsTo("127.0.1.2/32"); got != "[]" {
		t.Errorf("A -> B's loopback: %s, want no label", got)
	}
	aLabel := a.binding("127.0.1.3/32")
	ldpWait(t, "A swaps toward C", func() bool { return a.lfib.get(aLabel) == fmt.Sprintf("swap %d via 10.0.1.2", bLabel) })

	// a BGP route over the loopback is carried by the LSP
	a.rib.Set(&Route{Prefix: netip.MustParsePrefix("192.0.2.0/24"), NextHop: netip.MustParseAddr("127.0.1.3"), Proto: "bgp", Distance: distIBGP})
	ldpWait(t, "BGP route is labelled", func() bool { return a.labelsTo("192.0.2.0/24") == fmt.Sprintf("[%d]", bLabel) })
	// as are VPN routes' transport
	if p := a.rib.Transport(netip.MustParseAddr("127.0.1.3")); len(p) != 1 || !slices.Equal(p[0].Labels, []uint32{bLabel}) {
		t.Errorf("transport to C = %+v", p)
	}
	if p := a.rib.Transport(netip.MustParseAddr("127.0.1.2")); len(p) != 1 || len(p[0].Labels) != 0 {
		t.Errorf("transport to B = %+v, want one unlabelled path", p)
	}
	st := a.l.Status()
	if len(st.Neighbors) != 1 || st.Neighbors[0].State != "operational" || !slices.Contains(st.Neighbors[0].Addresses, "10.0.1.2") {
		t.Errorf("neighbors = %+v", st.Neighbors)
	}
	if len(st.Discovery) != 1 || st.Discovery[0].Interface != "ab" {
		t.Errorf("discovery = %+v", st.Discovery)
	}

	// the route goes away: B withdraws its label and A stops pushing it
	b.rib.Delete("ospf", netip.MustParsePrefix("127.0.1.3/32"))
	ldpWait(t, "A drops the withdrawn label", func() bool { return a.labelsTo("127.0.1.3/32") == "[]" })
	ldpWait(t, "B removes the LFIB entry", func() bool { return b.lfib.get(bLabel) == "" })
	if p := a.rib.Transport(netip.MustParseAddr("127.0.1.3")); len(p) != 0 {
		t.Errorf("a broken LSP must not be used for VPN routes: %+v", p)
	}
	b.ospf("127.0.1.3/32", "10.0.2.2")
	ldpWait(t, "labels come back", func() bool {
		v := b.binding("127.0.1.3/32")
		return v != 0 && a.labelsTo("127.0.1.3/32") == fmt.Sprintf("[%d]", v)
	})

	// B stops: its neighbors drop the session and every label from it. A keeps
	// its own label for C's loopback and forwards what arrives with it
	// unlabelled, as IOS does ("No Label")
	b.stop()
	ldpWait(t, "A forgets B's labels", func() bool {
		return a.labelsTo("127.0.1.3/32") == "[]" && a.lfib.get(aLabel) == "pop via 10.0.1.2"
	})
	for _, e := range a.l.Status().Forwarding {
		if e.Label == aLabel && (len(e.Paths) != 1 || !e.Paths[0].Untagged) {
			t.Errorf("A's entry is not marked untagged: %+v", e)
		}
	}
	if b.lfib.size() != 0 {
		t.Errorf("B left %d LFIB entries behind", b.lfib.size())
	}
}

// Targeted hellos form a session without a shared link, explicit null keeps a
// label to the egress, and ECMP routes get one label per path.
func TestLDPTargetedExplicitNullECMP(t *testing.T) {
	t.Parallel()
	if ln, err := net.Listen("tcp4", "127.0.2.1:0"); err != nil {
		t.Skip("no extra loopback addresses: ", err)
	} else {
		ln.Close()
	}
	bus := newLDPBus()
	a := newLDPTestRouter(t, bus, MPLSConfig{Neighbors: []LDPNeighbor{{Address: "127.0.2.4", Targeted: true, Password: "s3cret"}}},
		"127.0.2.1", map[string]string{"ab": "10.1.1.1/24", "ac": "10.1.3.1/24"})
	b := newLDPTestRouter(t, bus, MPLSConfig{}, "127.0.2.2", map[string]string{"ab": "10.1.1.2/24"})
	c := newLDPTestRouter(t, bus, MPLSConfig{ExplicitNull: true}, "127.0.2.3", map[string]string{"ac": "10.1.3.2/24"})
	d := newLDPTestRouter(t, bus, MPLSConfig{AcceptTargeted: true}, "127.0.2.4", nil)
	a.ospf("127.0.2.9/32", "10.1.1.2", "10.1.3.2")
	b.rib.Set(&Route{Prefix: netip.MustParsePrefix("127.0.2.9/32"), Proto: "connected", Ifindex: 9})
	c.ospf("127.0.2.9/32", "10.1.3.1")
	// C has its own route to it through A, so it binds a real label
	a.ospf("127.0.2.3/32", "10.1.3.2")
	ldpWait(t, "ECMP labels: implicit null from B, C's label on the other path", func() bool {
		v := c.binding("127.0.2.9/32")
		return v != 0 && a.labelsTo("127.0.2.9/32") == fmt.Sprintf("[] [%d]", v)
	})
	aLabel := a.binding("127.0.2.9/32")
	ldpWait(t, "A's LFIB has both paths", func() bool {
		return a.lfib.get(aLabel) == fmt.Sprintf("pop via 10.1.1.2, swap %d via 10.1.3.2", c.binding("127.0.2.9/32"))
	})
	ldpWait(t, "explicit null is pushed", func() bool { return a.labelsTo("127.0.2.3/32") == "[0]" })
	ldpWait(t, "targeted session", func() bool {
		for _, n := range a.l.Status().Neighbors {
			if n.Peer == "127.0.2.4:0" && n.State == "operational" && n.MD5 && slices.Equal(n.Sources, []string{"targeted"}) {
				return true
			}
		}
		return false
	})
	a.net.mu.Lock()
	defer a.net.mu.Unlock()
	if a.net.md5[netip.MustParseAddr("127.0.2.4")] != "s3cret" {
		t.Errorf("md5 keys = %v", a.net.md5)
	}
	_ = d
}

// A neighbor that skips discovery is refused.
func TestLDPRejectsUnknownSession(t *testing.T) {
	if ln, err := net.Listen("tcp4", "127.0.3.1:0"); err != nil {
		t.Skip("no extra loopback addresses: ", err)
	} else {
		ln.Close()
	}
	bus := newLDPBus()
	a := newLDPTestRouter(t, bus, MPLSConfig{}, "127.0.3.1", map[string]string{"x": "10.3.0.1/24"})
	var addr string
	ldpWait(t, "listening", func() bool {
		bus.mu.Lock()
		defer bus.mu.Unlock()
		addr = bus.listen[a.net.transport]
		return addr != ""
	})
	conn, err := net.Dial("tcp4", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	me := ldpID{LSR: netip.MustParseAddr("9.9.9.9")}
	init := ldpSessionParams{Version: 1, Keepalive: 30, Receiver: a.l.id}
	if _, err := conn.Write(ldpPDU(me, init.msg(5))); err != nil {
		t.Fatal(err)
	}
	_ = conn.SetReadDeadline(time.Now().Add(ldpEarlyWait + 10*time.Second)) // its Hello may be late
	pdu, err := ldpReadPDU(conn)
	if err != nil {
		t.Fatal(err)
	}
	_, msgs, err := ldpParsePDU(pdu)
	if err != nil || len(msgs) != 1 {
		t.Fatal(msgs, err)
	}
	if code, ok := ldpParseStatus(&msgs[0]); !ok || code != ldpStatusFatal|ldpStatusNoHello {
		t.Errorf("status %x", code)
	}
}

func TestVRFFIBPushesTransportAndVPNLabels(t *testing.T) {
	g := newMainRIB(nil)
	g.Set(&Route{Prefix: netip.MustParsePrefix("10.0.0.0/24"), Proto: "connected", Ifindex: 2})
	g.Set(&Route{Prefix: netip.MustParsePrefix("10.255.0.2/32"), NextHop: netip.MustParseAddr("10.0.0.2"), Ifindex: 2, Proto: "ospf", Distance: distOSPF})
	bound := map[netip.Addr]uint32{}
	g.SetLabeler(func(_ netip.Prefix, nh netip.Addr) (uint32, bool) { v, ok := bound[nh]; return v, ok })
	inner := newFakeFIB()
	f := &vrfFIB{inner: inner, global: g, mpls: true}
	m := newMainRIB(f)
	p := netip.MustParsePrefix("192.0.2.0/24")
	r := &Route{Prefix: p, NextHop: netip.MustParseAddr("10.255.0.2"), Proto: "bgp", Distance: distIBGP, Encap: "mpls", Labels: []uint32{1000}}
	m.Set(r)
	if _, ok := inner.get(p); ok {
		t.Fatal("installed without a label switched path")
	}
	for label, want := range map[uint32][]uint32{500: {500, 1000}, ldpImplicitNull: {1000}} {
		bound[netip.MustParseAddr("10.0.0.2")] = label
		m.ResyncMPLS()
		got, ok := inner.get(p)
		if !ok || !slices.Equal(got.Labels, want) || got.NextHop.String() != "10.0.0.2" || got.Ifindex != 2 || !got.Onlink {
			t.Errorf("label %d: %+v", label, got)
		}
	}
	// an unrelated change in the default table rewrites nothing
	delete(inner.routes, p)
	m.ResyncMPLS()
	if _, ok := inner.get(p); ok {
		t.Error("an unchanged route was written again")
	}
	inner.routes[p] = *r
	delete(bound, netip.MustParseAddr("10.0.0.2"))
	m.ResyncMPLS()
	if _, ok := inner.get(p); ok {
		t.Error("route left in the kernel after the LSP broke")
	}
	// a PE that is a neighbor needs only the VPN label
	r2 := *r
	r2.NextHop = netip.MustParseAddr("10.0.0.9")
	m.Set(&r2)
	if got, ok := inner.get(p); !ok || !slices.Equal(got.Labels, []uint32{1000}) || got.NextHop.String() != "10.0.0.9" {
		t.Errorf("directly connected PE: %+v", got)
	}
}

// flakyLFIB fails each install a set number of times.
type flakyLFIB struct {
	fail      int
	installed map[uint32]bool
}

func (f *flakyLFIB) Replace(label uint32, _ []lfibPath) error {
	if f.fail > 0 {
		f.fail--
		return errors.New("resource temporarily unavailable")
	}
	f.installed[label] = true
	return nil
}

func (f *flakyLFIB) Delete(label uint32) error { delete(f.installed, label); return nil }

func TestLFIBInstallIsRetried(t *testing.T) {
	dp := &flakyLFIB{fail: 1, installed: map[uint32]bool{}}
	l := &LDP{dp: dp, log: slog.Default(), lfib: map[uint32]lfibEntry{}}
	want := map[uint32]lfibEntry{17: {Label: 17}}
	l.syncLFIB(want)
	if dp.installed[17] || l.lfibFail[17] != 1 {
		t.Fatalf("after a failure: installed %v, tries %v", dp.installed, l.lfibFail)
	}
	l.syncLFIB(l.lfibWant) // what the timer does
	if !dp.installed[17] || len(l.lfibFail) != 0 {
		t.Fatalf("after the retry: installed %v, tries %v", dp.installed, l.lfibFail)
	}
	// a label no longer wanted is forgotten, so the timer stops retrying
	dp.fail = 1
	l.syncLFIB(map[uint32]lfibEntry{18: {Label: 18}})
	l.syncLFIB(nil)
	if len(l.lfibFail) != 0 {
		t.Errorf("tries left %v", l.lfibFail)
	}
}

// The connection of a neighbor can be faster than its Hello. It must wait, not be refused.
func TestLDPConnectionBeforeHello(t *testing.T) {
	if ln, err := net.Listen("tcp4", "127.0.14.1:0"); err != nil {
		t.Skip("no extra loopback addresses: ", err)
	} else {
		ln.Close()
	}
	bus := newLDPBus()
	a := newLDPTestRouter(t, bus, MPLSConfig{Neighbors: []LDPNeighbor{{Address: "9.9.9.8", Password: "s3cret"}}},
		"127.0.14.1", map[string]string{"x": "10.4.0.1/24"})
	var addr string
	ldpWait(t, "listening", func() bool {
		bus.mu.Lock()
		defer bus.mu.Unlock()
		addr = bus.listen[a.net.transport]
		return addr != ""
	})
	hello := func(lsr, from string) {
		a.l.mu.Lock()
		defer a.l.mu.Unlock()
		a.l.hello("x", ldpID{LSR: ip(lsr)}, ip("10.4.0.9"), ldpHello{HoldTime: 15, Transport: ip(from)}, time.Now())
	}
	connect := func(lsr, from string) net.Conn {
		t.Helper()
		d := net.Dialer{LocalAddr: &net.TCPAddr{IP: net.ParseIP(from)}}
		c, err := d.Dial("tcp4", addr)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() })
		init := ldpSessionParams{Version: 1, Keepalive: 30, Receiver: a.l.id}
		if _, err := c.Write(ldpPDU(ldpID{LSR: ip(lsr)}, init.msg(5))); err != nil {
			t.Fatal(err)
		}
		return c
	}
	// what the router answers first
	answer := func(step string, c net.Conn, refused bool) {
		t.Helper()
		_ = c.SetReadDeadline(time.Now().Add(20 * time.Second))
		pdu, err := ldpReadPDU(c)
		if err != nil {
			t.Fatal(step, err)
		}
		_, msgs, err := ldpParsePDU(pdu)
		if err != nil || len(msgs) == 0 {
			t.Fatal(step, msgs, err)
		}
		if code, _ := ldpParseStatus(&msgs[0]); refused != (msgs[0].Type != ldpMsgInit) || refused && code != ldpStatusFatal|ldpStatusNoHello {
			t.Errorf("%s: message %x, status %x", step, msgs[0].Type, code)
		}
	}
	waiting := func(n int) {
		t.Helper()
		ldpWait(t, fmt.Sprint(n, " waiting connections"), func() bool {
			a.l.mu.Lock()
			defer a.l.mu.Unlock()
			return len(a.l.early) == n
		})
	}
	c := connect("9.9.9.1", "127.0.14.11")
	waiting(1)
	hello("9.9.9.1", "127.0.14.11")
	answer("connection, then Hello", c, false)
	waiting(0)

	hello("9.9.9.2", "127.0.14.12")
	answer("Hello, then connection", connect("9.9.9.2", "127.0.14.12"), false)

	old := connect("9.9.9.3", "127.0.14.13")
	waiting(1)
	c = connect("9.9.9.3", "127.0.14.13")
	answer("replaced by a newer connection", old, true)
	hello("9.9.9.4", "127.0.14.14") // of somebody else
	answer("no Hello at all", c, true)

	// its key belongs to another address: the connection had none
	c = connect("9.9.9.8", "127.0.14.18")
	answer("a connection that nothing has authenticated", c, true)

	var cs []net.Conn
	for i := 0; i < ldpEarlyMax; i++ {
		cs = append(cs, connect("9.9.9.20", fmt.Sprintf("127.0.14.%d", 100+i)))
	}
	waiting(ldpEarlyMax)
	begin := time.Now()
	answer("one too many", connect("9.9.9.20", "127.0.14.200"), true)
	if d := time.Since(begin); d > ldpEarlyWait/2 {
		t.Errorf("refused after %v", d)
	}
	for _, c := range cs {
		c.Close()
	}
}
