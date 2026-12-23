package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestLLDPCodecRoundTrip(t *testing.T) {
	d := &LLDPDU{ChassisSub: chassisSubMAC, ChassisID: []byte{2, 0, 0, 0, 0, 1}, PortSub: portSubIfName, PortID: []byte("eth0"), TTL: 120,
		PortDesc: "uplink", SysName: "r1", SysDesc: "bgprouter test", Caps: capRouter | capBridge, CapsEnabled: capRouter, MgmtAddr: netip.MustParseAddr("10.0.0.1")}
	b := d.Encode()
	got, err := ParseLLDPDU(b)
	if err != nil {
		t.Fatal(err)
	}
	if got.SysName != "r1" || got.PortDesc != "uplink" || got.SysDesc != "bgprouter test" || got.TTL != 120 || got.Caps != capRouter|capBridge ||
		got.CapsEnabled != capRouter || got.MgmtAddr != d.MgmtAddr || string(got.PortID) != "eth0" || !bytes.Equal(got.ChassisID, d.ChassisID) {
		t.Errorf("%+v", got)
	}
	// IPv6 management address
	d.MgmtAddr = netip.MustParseAddr("2001:db8::1")
	if got, err = ParseLLDPDU(d.Encode()); err != nil || got.MgmtAddr != d.MgmtAddr {
		t.Errorf("v6 mgmt %v %v", got, err)
	}
	// optional TLVs are optional
	min := (&LLDPDU{ChassisSub: chassisSubMAC, ChassisID: []byte{1, 2, 3, 4, 5, 6}, PortSub: portSubIfName, PortID: []byte("p1"), TTL: 5}).Encode()
	if got, err = ParseLLDPDU(min); err != nil || got.SysName != "" || got.TTL != 5 {
		t.Errorf("minimal %v %v", got, err)
	}
	// the first bytes are known: chassis ID TLV, type 1, length 7
	if b[0] != 0x02 || b[1] != 0x07 || b[2] != chassisSubMAC {
		t.Errorf("header % x", b[:3])
	}
	if !bytes.HasSuffix(b, []byte{0, 0}) {
		t.Error("PDU must end with the End TLV")
	}
}

func TestLLDPParseRejects(t *testing.T) {
	good := (&LLDPDU{ChassisSub: 4, ChassisID: []byte{1, 2, 3, 4, 5, 6}, PortSub: 5, PortID: []byte("p"), TTL: 10}).Encode()
	for name, b := range map[string][]byte{
		"empty":          nil,
		"truncated":      good[:5],
		"port first":     lldpTLV(nil, tlvPortID, []byte{5, 'x'}),
		"missing ttl":    append(lldpTLV(lldpTLV(nil, tlvChassisID, []byte{4, 1, 2, 3, 4, 5, 6}), tlvPortID, []byte{5, 'x'}), 0, 0),
		"short TLV":      {0x02, 0x40, 4},
		"bad ttl length": lldpTLV(lldpTLV(lldpTLV(nil, tlvChassisID, []byte{4, 1, 2, 3, 4, 5, 6}), tlvPortID, []byte{5, 'x'}), tlvTTL, []byte{1}),
		"empty chassis":  lldpTLV(nil, tlvChassisID, []byte{4}),
	} {
		if _, err := ParseLLDPDU(b); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	// unknown optional TLVs are skipped
	unknown := append(append([]byte(nil), good[:len(good)-2]...), lldpTLV(nil, 127, []byte{0, 0x80, 0xc2, 1, 9})...)
	unknown = append(unknown, 0, 0)
	if d, err := ParseLLDPDU(unknown); err != nil || d.TTL != 10 {
		t.Errorf("unknown TLV: %v %v", d, err)
	}
}

func TestLLDPFrame(t *testing.T) {
	src := net.HardwareAddr{2, 0, 0, 0, 0, 9}
	f := EncodeLLDPFrame(src, []byte{1, 2})
	if !bytes.Equal(f[:6], lldpMulticast) || !bytes.Equal(f[6:12], src) || f[12] != 0x88 || f[13] != 0xcc || len(f) != 16 {
		t.Errorf("% x", f)
	}
}

func TestLLDPIDStringAndCaps(t *testing.T) {
	if idString(chassisSubMAC, []byte{2, 0, 0, 0, 0, 1}, true) != "02:00:00:00:00:01" || idString(portSubIfName, []byte("eth0"), false) != "eth0" ||
		idString(chassisSubNetAddr, []byte{1, 10, 0, 0, 1}, true) != "10.0.0.1" {
		t.Error("idString")
	}
	if got := strings.Join(capNames(capRouter|capBridge|capStation), ","); got != "bridge,router,station" {
		t.Error(got)
	}
}

// hub joins fake interfaces: whatever one sends, every other one receives.
type lldpHub struct {
	mu    sync.Mutex
	conns map[string]*hubConn
	links map[string]string   // port -> peer port
	early map[string][][]byte // frames for a port that is not open yet, which gets them then
}

type hubConn struct {
	hub      *lldpHub
	name     string
	in       chan []byte
	done     chan struct{}
	sent     [][]byte
	failNext int // receive errors to return first (a link flap)
}

func (h *lldpHub) open(i lldpIface) (lldpConn, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	c := &hubConn{hub: h, name: i.Name, in: make(chan []byte, 32), done: make(chan struct{})}
	h.conns[i.Name] = c
	for _, pdu := range h.early[i.Name] {
		c.in <- pdu
	}
	delete(h.early, i.Name)
	return c, nil
}

func (c *hubConn) Send(pdu []byte) error {
	c.hub.mu.Lock()
	c.sent = append(c.sent, append([]byte(nil), pdu...))
	to := c.hub.links[c.name]
	peer := c.hub.conns[to]
	if peer == nil && to != "" && len(c.hub.early[to]) < 8 {
		// The agents start at the same time. A frame lost because the other one was a
		// moment later would only be repeated after "lldp timer", 5 s.
		if c.hub.early == nil {
			c.hub.early = map[string][][]byte{}
		}
		c.hub.early[to] = append(c.hub.early[to], append([]byte(nil), pdu...))
	}
	c.hub.mu.Unlock()
	if peer != nil {
		select {
		case peer.in <- append([]byte(nil), pdu...):
		default:
		}
	}
	return nil
}

func (c *hubConn) Recv(buf []byte) (int, error) {
	c.hub.mu.Lock()
	if c.failNext > 0 {
		c.failNext--
		c.hub.mu.Unlock()
		return 0, fmt.Errorf("network is down")
	}
	c.hub.mu.Unlock()
	select {
	case b := <-c.in:
		return copy(buf, b), nil
	case <-c.done:
		return 0, fmt.Errorf("closed")
	}
}

func (c *hubConn) Close() error {
	select {
	case <-c.done:
	default:
		close(c.done)
	}
	return nil
}

func lldpAgent(t *testing.T, host, ifname string, mac byte, ios string, hub *lldpHub) (*LLDP, context.CancelFunc) {
	t.Helper()
	cfg, err := parseIOS("hostname " + host + "\nrouter-id 1.1.1." + fmt.Sprint(mac) + "\nlldp run\nlldp timer 5\nlldp holdtime 20\n" + ios + "end\n")
	if err != nil {
		t.Fatal(err)
	}
	l := newLLDP(cfg)
	l.open = hub.open
	l.ifaces = func() []lldpIface {
		return []lldpIface{{Name: ifname, MAC: net.HardwareAddr{2, 0, 0, 0, 0, mac}, Up: true, IPv4: netip.MustParseAddr(fmt.Sprintf("10.0.0.%d", mac))}}
	}
	l.scan = 50 * time.Millisecond
	ctx, cancel := context.WithCancel(context.Background())
	go l.Run(ctx)
	return l, cancel
}

func lldpWait(t *testing.T, what string, f func() bool) {
	t.Helper()
	for i := 0; i < 200; i++ {
		if f() {
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("timeout waiting for %s", what)
}

func TestLLDPNeighborDiscovery(t *testing.T) {
	t.Parallel()
	hub := &lldpHub{conns: map[string]*hubConn{}, links: map[string]string{"a-eth0": "b-eth0", "b-eth0": "a-eth0"}}
	a, stopA := lldpAgent(t, "ra", "a-eth0", 1, "interface a-eth0\n description to-rb\n", hub)
	b, stopB := lldpAgent(t, "rb", "b-eth0", 2, "interface b-eth0\n switchport\n", hub)
	defer stopA()
	defer stopB()
	lldpWait(t, "a sees b", func() bool { return len(a.Status().Neighbors) == 1 })
	lldpWait(t, "b sees a", func() bool { return len(b.Status().Neighbors) == 1 })
	n := a.Status().Neighbors[0]
	if n.SysName != "rb" || n.PortID != "b-eth0" || n.LocalPort != "a-eth0" || n.ChassisID != "02:00:00:00:00:02" || n.MgmtAddr != "10.0.0.2" ||
		strings.Join(n.Capabilities, ",") != "bridge,router" || n.TTL != 20 || n.HoldTime < 18 || n.HoldTime > 20 || !strings.HasPrefix(n.SysDesc, "bgprouter") {
		t.Errorf("neighbor %+v", n)
	}
	if m := b.Status().Neighbors[0]; m.PortDesc != "to-rb" || strings.Join(m.Capabilities, ",") != "router" {
		t.Errorf("b's neighbor %+v", m)
	}
	st := a.Status()
	if !st.Enabled || st.Interval != 5 || st.Holdtime != 20 || len(st.Ports) != 1 || st.Ports[0].Tx < 1 || st.Ports[0].Rx < 1 {
		t.Errorf("status %+v", st)
	}
}

func TestLLDPGoodbyeAndExpiry(t *testing.T) {
	t.Parallel()
	hub := &lldpHub{conns: map[string]*hubConn{}, links: map[string]string{"a-eth0": "b-eth0", "b-eth0": "a-eth0"}}
	a, stopA := lldpAgent(t, "ra", "a-eth0", 1, "", hub)
	_, stopB := lldpAgent(t, "rb", "b-eth0", 2, "", hub)
	defer stopA()
	lldpWait(t, "neighbor", func() bool { return len(a.Status().Neighbors) == 1 })
	stopB() // shutdown sends TTL 0
	lldpWait(t, "goodbye removes the neighbor", func() bool { return len(a.Status().Neighbors) == 0 })
	// expiry: a clock jump past the TTL drops a neighbor that stayed silent
	hub2 := &lldpHub{conns: map[string]*hubConn{}, links: map[string]string{"c-eth0": "d-eth0"}}
	c, stopC := lldpAgent(t, "rc", "c-eth0", 3, "", hub2)
	defer stopC()
	lldpWait(t, "port open", func() bool { return len(c.Status().Ports) == 1 })
	p := c.ports["c-eth0"]
	c.handle(p, (&LLDPDU{ChassisSub: 4, ChassisID: []byte{2, 0, 0, 0, 0, 7}, PortSub: 5, PortID: []byte("x"), TTL: 10}).Encode())
	if len(c.Status().Neighbors) != 1 {
		t.Fatal("manually injected neighbor")
	}
	c.mu.Lock()
	c.now = func() time.Time { return time.Now().Add(time.Minute) }
	c.mu.Unlock()
	lldpWait(t, "expired", func() bool { return len(c.Status().Neighbors) == 0 })
}

func TestLLDPPerInterfaceControls(t *testing.T) {
	hub := &lldpHub{conns: map[string]*hubConn{}, links: map[string]string{"a-eth0": "b-eth0", "b-eth0": "a-eth0"}}
	a, stopA := lldpAgent(t, "ra", "a-eth0", 1, "interface a-eth0\n no lldp transmit\n", hub)
	b, stopB := lldpAgent(t, "rb", "b-eth0", 2, "interface b-eth0\n no lldp receive\n", hub)
	defer stopA()
	defer stopB()
	lldpWait(t, "a hears b", func() bool { return len(a.Status().Neighbors) == 1 })
	time.Sleep(200 * time.Millisecond)
	if n := len(b.Status().Neighbors); n != 0 {
		t.Errorf("no lldp receive: b learned %d neighbors", n)
	}
	hub.mu.Lock()
	sent := len(hub.conns["a-eth0"].sent)
	hub.mu.Unlock()
	if sent != 0 {
		t.Errorf("no lldp transmit: a sent %d frames", sent)
	}
}

func TestLLDPIgnoresOwnFrames(t *testing.T) {
	hub := &lldpHub{conns: map[string]*hubConn{}, links: map[string]string{"a-eth0": "a-eth0"}} // looped back
	a, stop := lldpAgent(t, "ra", "a-eth0", 1, "", hub)
	defer stop()
	lldpWait(t, "frames flow", func() bool { s := a.Status(); return len(s.Ports) == 1 && s.Ports[0].Rx > 0 })
	if n := len(a.Status().Neighbors); n != 0 {
		t.Errorf("a system must not become its own neighbor (%d)", n)
	}
}

func TestLLDPMalformedCounted(t *testing.T) {
	hub := &lldpHub{conns: map[string]*hubConn{}, links: map[string]string{}}
	a, stop := lldpAgent(t, "ra", "a-eth0", 1, "", hub)
	defer stop()
	lldpWait(t, "port", func() bool { return len(a.Status().Ports) == 1 })
	a.handle(a.ports["a-eth0"], []byte{1, 2, 3})
	if st := a.Status(); st.Ports[0].Bad != 1 || len(st.Neighbors) != 0 {
		t.Errorf("%+v", st)
	}
}

func TestLLDPInterfaceFilter(t *testing.T) {
	for _, n := range []string{"sw0", "bg1", "vlan10", "po2"} {
		if !managedRE.MatchString(n) {
			t.Errorf("%s should be excluded from LLDP", n)
		}
	}
}

func lldpCLI(t *testing.T, st LLDPStatus) (*cliCtx, *strings.Builder) {
	mux := http.NewServeMux()
	mux.HandleFunc("/api/lldp", func(w http.ResponseWriter, _ *http.Request) { json.NewEncoder(w).Encode(st) })
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	out := &strings.Builder{}
	return &cliCtx{api: strings.TrimPrefix(srv.URL, "http://"), out: out, host: "r1", clock: func() time.Time { return testNow }}, out
}

func TestCLIShowLLDP(t *testing.T) {
	st := LLDPStatus{Enabled: true, Interval: 30, Holdtime: 120, Chassis: "02:00:00:00:00:01",
		Ports: []LLDPPortStatus{{Name: "eth0", Tx: 5, Rx: 4, Bad: 1}},
		Neighbors: []LLDPNeighbor{
			{LocalPort: "eth0", ChassisID: "02:00:00:00:00:02", PortID: "eth7", SysName: "sw-core", SysDesc: "Linux switch", Capabilities: []string{"bridge", "router"}, MgmtAddr: "10.0.0.2", HoldTime: 100, TTL: 120},
			{LocalPort: "eth1", ChassisID: "02:00:00:00:00:03", PortID: "Gi0/1", HoldTime: 90, TTL: 120},
		}}
	c, out := lldpCLI(t, st)
	got := cliRun(t, c, out, "show lldp neighbors")
	wantLines(t, got, "Device ID", "Local Intf", "Hold-time", "Capability", "sw-core", "eth0", "100", "B,R", "eth7", "02:00:00:00:00:03", "Total entries displayed: 2")
	got = cliRun(t, c, out, "show lldp neighbors detail")
	wantLines(t, got, "Local Intf: eth0", "Chassis id: 02:00:00:00:00:02", "Port id: eth7", "System Name: sw-core", "Linux switch", "Time remaining: 100 seconds",
		"System Capabilities: bridge,router", "IP: 10.0.0.2", "Total entries displayed: 2")
	got = cliRun(t, c, out, "show lldp neighbors eth1")
	wantLines(t, got, "02:00:00:00:00:03", "Total entries displayed: 1")
	if strings.Contains(got, "sw-core") {
		t.Errorf("interface filter:\n%s", got)
	}
	got = cliRun(t, c, out, "show lldp")
	wantLines(t, got, "LLDP advertisements are sent every 30 seconds", "hold time advertised is 120 seconds", "Chassis ID: 02:00:00:00:00:01", "eth0", "5", "4")
	c2, out2 := lldpCLI(t, LLDPStatus{})
	if got = cliRun(t, c2, out2, "show lldp neighbors"); !strings.Contains(got, "LLDP is not enabled") {
		t.Errorf("disabled: %s", got)
	}
}

func TestLLDPSurvivesReceiveErrors(t *testing.T) {
	hub := &lldpHub{conns: map[string]*hubConn{}, links: map[string]string{"a-eth0": "b-eth0", "b-eth0": "a-eth0"}}
	a, stopA := lldpAgent(t, "ra", "a-eth0", 1, "", hub)
	_, stopB := lldpAgent(t, "rb", "b-eth0", 2, "", hub)
	defer stopA()
	defer stopB()
	lldpWait(t, "neighbor", func() bool { return len(a.Status().Neighbors) == 1 })
	// a link flap: the socket errors once, then works again; the agent must keep listening
	hub.mu.Lock()
	hub.conns["a-eth0"].failNext = 2
	hub.mu.Unlock()
	hub.conns["a-eth0"].in <- (&LLDPDU{ChassisSub: 4, ChassisID: []byte{2, 0, 0, 0, 0, 9}, PortSub: 5, PortID: []byte("z"), TTL: 30}).Encode()
	lldpWait(t, "neighbor learned after the receive errors", func() bool {
		for _, n := range a.Status().Neighbors {
			if n.PortID == "z" {
				return true
			}
		}
		return false
	})
}

// A device recreated between two looks at the interfaces gets a new socket.
func TestLLDPRecreatedInterface(t *testing.T) {
	opened := 0
	hub := &lldpHub{conns: map[string]*hubConn{}, links: map[string]string{}}
	cfg, err := parseIOS("router-id 1.1.1.1\nlldp run\n")
	if err != nil {
		t.Fatal(err)
	}
	l := newLLDP(cfg)
	l.open = func(i lldpIface) (lldpConn, error) { opened++; return hub.open(i) }
	index := 4
	l.ifaces = func() []lldpIface {
		return []lldpIface{{Name: "eth0", Index: index, MAC: net.HardwareAddr{2, 0, 0, 0, 0, 1}, Up: true}}
	}
	defer l.shutdown()
	l.reconcile()
	l.reconcile()
	if opened != 1 {
		t.Fatalf("opened %d times", opened)
	}
	index = 7
	l.reconcile()
	if opened != 2 || len(l.Status().Ports) != 1 {
		t.Errorf("opened %d times, ports %+v", opened, l.Status().Ports)
	}
}
