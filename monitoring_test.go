package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"net"
	"net/netip"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

const monConfig = `hostname edge
router-id 192.0.2.1
access-list 10 permit 192.0.2.0 0.0.0.255
ipv6 access-list MGR6
 permit ipv6 2001:db8::/32 any
ip http server 0.0.0.0:8080
username admin secret adminpw
snmp-server engineID local 80001f8804626770726f75746572
snmp-server community public ro 10
snmp-server community other ro ipv6 MGR6 10
snmp-server group OPS v3 priv access 10
snmp-server group RO v3 auth
snmp-server user alice OPS v3 auth sha alicepass1 priv aes 128 aliceprivpw
snmp-server user bob RO v3 auth md5 bobpass123
snmp-server location Rack 4, Room 2
snmp-server contact noc@example.net
snmp-server enable traps snmp linkdown linkup coldstart
snmp-server enable traps bgp
snmp-server trap-source eth0
snmp-server host 192.0.2.50 traps version 2c trapcomm udp-port 1162
snmp-server host 2001:db8::50 traps version 3 priv alice
ip http metrics
flow record R4
 description IPv4 five-tuple
 match ipv4 source address
 match ipv4 destination address
 match ipv4 protocol
 match transport source-port
 match transport destination-port
 collect interface input
 collect interface output
 collect counter bytes long
 collect counter packets long
 collect timestamp absolute first
 collect timestamp absolute last
 collect flow direction
flow exporter COLL
 destination 192.0.2.60
 source eth0
 transport udp 2055
 export-protocol ipfix
 template data timeout 60
 dscp 10
flow monitor M4
 record R4
 exporter COLL
 cache timeout active 60
flow monitor M6
 record netflow ipv6 original-input
 exporter COLL
interface eth0
 ip address 192.0.2.1/24
 ip flow monitor M4 input
 ip flow monitor M4 output
 ipv6 flow monitor M6 input
`

func TestMonitoringIOSRoundTrip(t *testing.T) {
	c, err := parseIOS(monConfig)
	if err != nil {
		t.Fatal(err)
	}
	s := c.SNMP
	if len(s.Communities) != 2 || s.Communities[1].ACL != "10" || s.Communities[1].ACL6 != "MGR6" || s.Location != "Rack 4, Room 2" {
		t.Fatalf("snmp: %+v", s)
	}
	if u := s.user("alice"); u == nil || u.Auth != "sha" || u.Priv != "aes128" || u.PrivPass != "aliceprivpw" {
		t.Fatalf("user: %+v", u)
	}
	if !slices.Equal(s.Traps, []string{"bgp", "coldstart", "linkdown", "linkup"}) {
		t.Fatalf("traps %v", s.Traps)
	}
	if h := s.Hosts[0]; h.Port != 1162 || h.Community != "trapcomm" || s.Hosts[1].Level != "priv" {
		t.Fatalf("hosts %+v", s.Hosts)
	}
	f := c.Flow
	if len(f.Interfaces) != 3 || f.Exporters[0].Protocol != "ipfix" || f.Exporters[0].DSCP != 10 || f.Monitors[1].Record != "netflow ipv6 original-input" {
		t.Fatalf("flow %+v", f)
	}
	if c.Metrics == nil {
		t.Fatal("ip http metrics lost")
	}
	text := renderIOS(c)
	again, err := parseIOS(text)
	if err != nil {
		t.Fatalf("%v\n%s", err, text)
	}
	if !jsonEqual(canonicalConfig(c), canonicalConfig(again)) {
		t.Errorf("round trip differs:\n%s", text)
	}
	for _, l := range []string{"snmp-server community other ro ipv6 MGR6 10", "snmp-server enable traps snmp coldstart linkdown linkup",
		" collect counter bytes long", " ip flow monitor M4 output", "snmp-server host 2001:db8::50 traps version 3 priv alice"} {
		if !strings.Contains(text, l+"\n") {
			t.Errorf("rendering lacks %q", l)
		}
	}
}

func TestMonitoringValidation(t *testing.T) {
	base := "router-id 192.0.2.1\n"
	for name, text := range map[string]string{
		"short password":       "snmp-server group G v3 auth\nsnmp-server user u G v3 auth sha short\n",
		"no group":             "snmp-server user u NOPE v3 auth sha longenough\n",
		"level below group":    "snmp-server group G v3 priv\nsnmp-server user u G v3 auth sha longenough\n",
		"host user unknown":    "snmp-server host 192.0.2.9 traps version 3 auth nobody\n",
		"host level too high":  "snmp-server group G v3 auth\nsnmp-server user u G v3 auth sha longenough\nsnmp-server host 192.0.2.9 traps version 3 priv u\n",
		"community acl absent": "snmp-server community public ro 99\n",
		"bad engine id":        "snmp-server community public ro\nsnmp-server engineID local 12\n",
		"record mixes":         "flow record R\n match ipv4 source address\n match ipv6 destination address\n",
		"monitor no record":    "flow monitor M\ninterface eth0\n ip flow monitor M input\n",
		"wrong family":         "flow monitor M\n record netflow ipv6 original-input\ninterface eth0\n ip flow monitor M input\n",
		"exporter missing":     "flow monitor M\n record netflow ipv4 original-input\n exporter X\n",
		"metrics without web":  "ip http metrics\n",
	} {
		if _, err := parseIOS(base + text); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// monAgent is an agent over a made-up router.
func monAgent(t *testing.T, text string) *snmpAgent {
	t.Helper()
	snmpStateFile = filepath.Join(t.TempDir(), "engine")
	c, err := parseIOS(text)
	if err != nil {
		t.Fatal(err)
	}
	in := mibInput{Descr: "test router", Name: "edge", Forwarding: true, Routes: 12, BGPAS: 65001,
		RouterID: netip.MustParseAddr("192.0.2.1"),
		Interfaces: []mibIface{
			{ifaceView: ifaceView{Name: "lo", Index: 1, Up: true, MTU: 65536, Oper: "unknown"}},
			{ifaceView: ifaceView{Name: "eth0", Index: 2, Up: true, MTU: 1500, MAC: "52:54:00:12:34:56", Physical: true, Oper: "up",
				Addrs: []string{"192.0.2.1/24", "2001:db8::1/64"}, RxBytes: 5 << 32, RxPackets: 100, RxMulticast: 10, TxBytes: 77, Speed: 1000}, Alias: "uplink"},
		},
		BGPPeers: []BGPNeighborStatus{{Address: "192.0.2.2", RemoteAS: 65002, State: "Established", RouterID: "192.0.2.2", MsgIn: 9},
			{Address: "2001:db8::2", RemoteAS: 65003, State: "Active"}},
		Res: &SystemResources{Uptime: 100, Load: [3]float64{0.5, 0.25, 0.125}, Memory: MemoryStatus{Total: 1 << 30, Available: 1 << 29}},
	}
	return newSNMPAgent(c.SNMP, c, func() mibInput { return in })
}

func snmpAsk(t *testing.T, a *snmpAgent, from string, community string, p snmpPDU, version int) (snmpPDU, bool) {
	t.Helper()
	out := a.process(encodeCommunity(version, []byte(community), p), netip.MustParseAddr(from))
	if out == nil {
		return snmpPDU{}, false
	}
	m, err := decodeSNMP(out)
	if err != nil {
		t.Fatal(err)
	}
	return m.PDU, true
}

func TestSNMPAgentCommunity(t *testing.T) {
	a := monAgent(t, monConfig)
	get := func(oids ...string) snmpPDU {
		p := snmpPDU{Type: pduGet, RequestID: 1}
		for _, o := range oids {
			p.VarBinds = append(p.VarBinds, varBind{mustOID(o), snmpValue{Type: berNull}})
		}
		r, ok := snmpAsk(t, a, "192.0.2.7", "public", p, 1)
		if !ok {
			t.Fatal("no answer")
		}
		return r
	}
	r := get("1.3.6.1.2.1.1.5.0", "1.3.6.1.2.1.1.6.0", "1.3.6.1.2.1.31.1.1.1.6.2", "1.3.6.1.2.1.2.2.1.10.2", "1.3.6.1.2.1.15.3.1.2.192.0.2.2", "1.3.6.1.2.1.1.99.0", "1.3.6.1.2.1.2.2.1.2.9")
	want := []string{`"edge"`, `"Rack 4, Room 2"`, "21474836480", "0", "6", "noSuchObject", "noSuchInstance"}
	for i, w := range want {
		if got := r.VarBinds[i].Value.String(); got != w {
			t.Errorf("varbind %d (%s) = %s, want %s", i, r.VarBinds[i].Name, got, w)
		}
	}
	// a walk visits every object once and in order
	var last oid
	cur := mustOID("1.3")
	n := 0
	for {
		r, _ := snmpAsk(t, a, "192.0.2.7", "public", snmpPDU{Type: pduGetNext, RequestID: 2, VarBinds: []varBind{{cur, snmpValue{Type: berNull}}}}, 1)
		vb := r.VarBinds[0]
		if vb.Value.Type == berEndOfMibView {
			break
		}
		if last != nil && vb.Name.cmp(last) <= 0 {
			t.Fatalf("walk went backwards at %s", vb.Name)
		}
		last, cur = vb.Name, vb.Name
		n++
	}
	if n < 60 {
		t.Errorf("walk found only %d objects", n)
	}
	// GETBULK agrees with the walk
	r, _ = snmpAsk(t, a, "192.0.2.7", "public", snmpPDU{Type: pduGetBulk, RequestID: 3, ErrorStatus: 1, ErrorIndex: 5,
		VarBinds: []varBind{{mustOID("1.3.6.1.2.1.1.3"), snmpValue{Type: berNull}}, {mustOID("1.3.6.1.2.1.2.2.1.2"), snmpValue{Type: berNull}}}}, 1)
	if len(r.VarBinds) != 6 || r.VarBinds[1].Value.String() != `"lo"` || r.VarBinds[2].Value.String() != `"eth0"` {
		t.Errorf("bulk: %v", r.VarBinds)
	}
	// SNMPv1 skips Counter64 objects
	r, _ = snmpAsk(t, a, "192.0.2.7", "public", snmpPDU{Type: pduGetNext, RequestID: 4, VarBinds: []varBind{{mustOID("1.3.6.1.2.1.31.1.1.1.2.2"), snmpValue{Type: berNull}}}}, 0)
	if r.VarBinds[0].Value.Type == berCounter64 {
		t.Error("SNMPv1 got a Counter64")
	}
	// sets are refused
	r, _ = snmpAsk(t, a, "192.0.2.7", "public", snmpPDU{Type: pduSet, RequestID: 5, VarBinds: []varBind{{mustOID("1.3.6.1.2.1.1.5.0"), vStr("x")}}}, 1)
	if r.ErrorStatus != snmpNoAccess {
		t.Errorf("set: error %d", r.ErrorStatus)
	}
	// wrong community, refused source
	if _, ok := snmpAsk(t, a, "192.0.2.7", "wrong", snmpPDU{Type: pduGet}, 1); ok {
		t.Error("wrong community answered")
	}
	if _, ok := snmpAsk(t, a, "198.51.100.7", "public", snmpPDU{Type: pduGet}, 1); ok {
		t.Error("access list ignored")
	}
	if _, ok := snmpAsk(t, a, "2001:db8::9", "other", snmpPDU{Type: pduGet}, 1); !ok {
		t.Error("IPv6 access list refused a permitted manager")
	}
	if st := a.status(); st.Counters.BadCommunityNames != 2 {
		t.Errorf("bad community count %d", st.Counters.BadCommunityNames)
	}
}

// v3ask plays a manager: discovery, then an authenticated (and encrypted) request.
func TestSNMPAgentUSM(t *testing.T) {
	a := monAgent(t, monConfig)
	from := netip.MustParseAddr("192.0.2.7")
	// discovery: no engine ID, no user
	disc, _ := encodeV3(&snmpMessage{Version: 3, MsgID: 1, MaxSize: 1500, Flags: flagReportable, PDU: snmpPDU{Type: pduGet, RequestID: 1}}, nil, nil)
	rep, err := decodeSNMP(a.process(disc, from))
	if err != nil || rep.PDU.Type != pduReport || rep.PDU.VarBinds[0].Name.cmp(oidUSMStats.add(usmUnknownEngineIDs, 0)) != 0 {
		t.Fatalf("discovery: %+v %v", rep, err)
	}
	engine, boots, etime := rep.Sec.EngineID, rep.Sec.Boots, rep.Sec.Time
	if hex.EncodeToString(engine) != "80001f8804626770726f75746572" {
		t.Fatalf("engine ID %x", engine)
	}
	ask := func(user, auth, authPass, privPass string, flags byte, boots int32) snmpMessage {
		ap, _ := usmAuthByName(auth)
		keys := newUSMKeys(ap, authPass, privPass != "", privPass, engine)
		m := &snmpMessage{Version: 3, MsgID: 2, MaxSize: 1500, Flags: flags | flagReportable,
			Sec:       usmParams{EngineID: engine, Boots: boots, Time: etime, User: []byte(user)},
			ContextID: engine, PDU: snmpPDU{Type: pduGet, RequestID: 7, VarBinds: []varBind{{mustOID("1.3.6.1.2.1.1.5.0"), snmpValue{Type: berNull}}}}}
		raw, err := encodeV3(m, keys, []byte{9, 9, 9, 9, 9, 9, 9, 9})
		if err != nil {
			t.Fatal(err)
		}
		out := a.process(raw, from)
		if out == nil {
			return snmpMessage{}
		}
		r, err := decodeSNMP(out)
		if err != nil {
			t.Fatal(err)
		}
		if r.Flags&flagAuth != 0 && !keys.authenticate(out, r.authOff) {
			t.Fatal("answer does not authenticate")
		}
		if r.Flags&flagPriv != 0 {
			plain, err := aesCFB(keys.privKey, r.Sec.Boots, r.Sec.Time, r.Sec.PrivParams, r.Encrypted, true)
			if err != nil || r.decodeScopedPDU(plain) != nil {
				t.Fatal("cannot decrypt the answer")
			}
		}
		return r
	}
	r := ask("alice", "sha", "alicepass1", "aliceprivpw", flagAuth|flagPriv, boots)
	if r.PDU.Type != pduResponse || r.PDU.VarBinds[0].Value.String() != `"edge"` || r.Flags&flagPriv == 0 {
		t.Fatalf("authPriv get: %+v", r.PDU)
	}
	if r := ask("bob", "md5", "bobpass123", "", flagAuth, boots); r.PDU.VarBinds[0].Value.String() != `"edge"` {
		t.Fatalf("authNoPriv get: %+v", r.PDU)
	}
	for name, c := range map[string]struct {
		r    snmpMessage
		stat uint32
	}{
		"wrong password": {ask("alice", "sha", "wrongpass1", "aliceprivpw", flagAuth|flagPriv, boots), usmWrongDigests},
		"unknown user":   {ask("mallory", "sha", "alicepass1", "", flagAuth, boots), usmUnknownUserNames},
		"stale boots":    {ask("bob", "md5", "bobpass123", "", flagAuth, boots-1), usmNotInTimeWindows},
	} {
		if c.r.PDU.Type != pduReport || c.r.PDU.VarBinds[0].Name.cmp(oidUSMStats.add(c.stat, 0)) != 0 {
			t.Errorf("%s: %+v", name, c.r.PDU)
		}
	}
	// a group that needs privacy refuses an authNoPriv request from its user
	if r := ask("alice", "sha", "alicepass1", "", flagAuth, boots); r.PDU.ErrorStatus != snmpAuthorization {
		t.Errorf("level below the group's: %+v", r.PDU)
	}
	// boots grow across restarts
	b := newSNMPAgent(a.cfg, &Config{}, a.input)
	if b.boots != a.boots+1 || !bytes.Equal(b.engineID, a.engineID) {
		t.Errorf("restart: boots %d -> %d", a.boots, b.boots)
	}
}

func TestSNMPTraps(t *testing.T) {
	a := monAgent(t, monConfig)
	got := make(chan []byte, 8)
	od := snmpDialTrap
	defer func() { snmpDialTrap = od }()
	snmpDialTrap = func(h SNMPHost, source string) (net.Conn, error) {
		if source != "eth0" {
			t.Errorf("trap source %q", source)
		}
		c1, c2 := net.Pipe()
		go func() {
			b := make([]byte, 4096)
			n, _ := c2.Read(b)
			got <- b[:n]
			c2.Close()
		}()
		return c1, nil
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go a.sendTraps(ctx)
	a.linkChanged("eth0", 2, true, false)
	a.authFailure() // not enabled: nothing sent
	var v2, v3 bool
	for range 2 {
		var raw []byte
		select {
		case raw = <-got:
		case <-time.After(5 * time.Second):
			t.Fatal("no trap")
		}
		m, err := decodeSNMP(raw)
		if err != nil {
			t.Fatal(err)
		}
		switch m.Version {
		case 1:
			v2 = true
			if string(m.Community) != "trapcomm" || m.PDU.Type != pduTrapV2 || m.PDU.VarBinds[1].Value.OID.cmp(oidLinkDown) != 0 ||
				m.PDU.VarBinds[4].Value.Int != 2 {
				t.Errorf("v2c trap %+v", m.PDU)
			}
		case 3:
			v3 = true
			if m.Flags != flagAuth|flagPriv || string(m.Sec.User) != "alice" || !bytes.Equal(m.Sec.EngineID, a.engineID) {
				t.Errorf("v3 trap header %+v", m)
			}
			keys := a.keys["alice"]
			if !keys.authenticate(raw, m.authOff) {
				t.Error("v3 trap does not authenticate")
			}
		}
	}
	if !v2 || !v3 {
		t.Error("missing a trap version")
	}
	select {
	case <-got:
		t.Error("authentication trap sent although not enabled")
	case <-time.After(200 * time.Millisecond):
	}
	// BGP: established and backward transitions of IPv4 peers
	a.bgpChanged(netip.MustParseAddr("192.0.2.2"), 3, 6, nil)
	m, _ := decodeSNMP(<-got)
	<-got
	if m.Version == 1 && m.PDU.VarBinds[1].Value.OID.cmp(oidBGPEstab) != 0 {
		t.Errorf("bgp trap %v", m.PDU.VarBinds[1].Value)
	}
}

func TestFlowExport(t *testing.T) {
	c, err := parseIOS(monConfig)
	if err != nil {
		t.Fatal(err)
	}
	for _, proto := range []string{"ipfix", ""} {
		c.Flow.Exporters[0].Protocol = proto
		var (
			mu   sync.Mutex
			sent [][]byte
		)
		g := newFlowEngine(time.Unix(1000, 0))
		g.ifindex = func(n string) uint32 { return map[string]uint32{"eth0": 2, "eth1": 3}[n] }
		g.dial = func(FlowExporter) (net.Conn, error) {
			c1, c2 := net.Pipe()
			go func() {
				b := make([]byte, 65536)
				for {
					n, err := c2.Read(b)
					if err != nil {
						return
					}
					mu.Lock()
					sent = append(sent, slices.Clone(b[:n]))
					mu.Unlock()
				}
			}()
			return c1, nil
		}
		g.configure(c.Flow)
		labels := make([]byte, 16)
		labels[0] = 1 // slot 0 (eth0) input: the connection arrived on eth0
		e := CTEntry{ID: 42, Family: "ipv4", ProtoNum: 6, Proto: "tcp",
			Original: CTTuple{Src: netip.MustParseAddr("198.51.100.9"), Dst: netip.MustParseAddr("10.0.0.5"), SPort: 40000, DPort: 443},
			Reply:    CTTuple{Src: netip.MustParseAddr("10.0.0.5"), Dst: netip.MustParseAddr("198.51.100.9"), SPort: 443, DPort: 40000}}
		t0 := time.Unix(2000, 0)
		g.onEvent(e, labels, false, t0)
		// a long connection is reported after the active timeout with what it sent so far
		e.OrigPackets, e.OrigBytes, e.ReplyPackets, e.ReplyBytes = 10, 1000, 8, 6000
		g.onDump([]ctLabeled{{e, labels}}, t0.Add(61*time.Second))
		e.OrigPackets, e.OrigBytes = 15, 1500
		g.onEvent(e, nil, true, t0.Add(70*time.Second))
		time.Sleep(50 * time.Millisecond)
		var col flowCollector
		var recs []string
		mu.Lock()
		got := slices.Clone(sent)
		mu.Unlock()
		for _, b := range got {
			d, err := col.decode(b)
			if err != nil {
				t.Fatal(err)
			}
			if want := map[string]uint16{"ipfix": 10, "": 9}[proto]; d.Version != want {
				t.Fatalf("version %d", d.Version)
			}
			for _, r := range d.Records {
				recs = append(recs, flowRecString(r))
			}
		}
		want := []string{
			// M4 input on eth0: the original direction entered eth0
			"src=198.51.100.9 dst=10.0.0.5 proto=6 sport=40000 dport=443 in=2 out=0 bytes=1000 packets=10 dir=0",
			// M4 output on eth0: the reply left through eth0
			"src=10.0.0.5 dst=198.51.100.9 proto=6 sport=443 dport=40000 in=0 out=2 bytes=6000 packets=8 dir=1",
			"src=198.51.100.9 dst=10.0.0.5 proto=6 sport=40000 dport=443 in=2 out=0 bytes=500 packets=5 dir=0",
		}
		for _, w := range want {
			if !slices.Contains(recs, w) {
				t.Errorf("%q: missing %s in\n%s", proto, w, strings.Join(recs, "\n"))
			}
		}
		if len(recs) != 3 {
			t.Errorf("%q: %d records:\n%s", proto, len(recs), strings.Join(recs, "\n"))
		}
		if st := g.status(t0, 10); st.Tracked != 0 || st.Exporters[0].Records != 3 {
			t.Errorf("status %+v", st)
		}
		g.close()
	}
	// connections without our labels are ignored
	g := newFlowEngine(time.Now())
	g.configure(c.Flow)
	g.onEvent(CTEntry{ID: 1, Family: "ipv4"}, make([]byte, 16), false, time.Now())
	if len(g.flows) != 0 {
		t.Error("unlabelled connection tracked")
	}
}

func TestFlowScriptAndLabels(t *testing.T) {
	b := make([]byte, 16)
	b[0] = 0b10
	if hostLittleEndian && (!flowSlotBit(b, 1) || flowSlotBit(b, 0)) {
		t.Error("label bit order")
	}
	if got := flowSlots(&FlowConfig{Interfaces: []FlowInterface{{Interface: "eth1"}, {Interface: "eth0"}, {Interface: "eth1"}}}); !slices.Equal(got, []string{"eth0", "eth1"}) {
		t.Errorf("slots %v", got)
	}
}

func TestFlowCollectorRejectsGarbage(t *testing.T) {
	var c flowCollector
	for _, b := range [][]byte{{}, make([]byte, 20), {0, 9, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 3}} {
		_, _ = c.decode(b) // must not panic
	}
	if _, err := c.decode([]byte{0, 5, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}); err == nil {
		t.Error("NetFlow v5 accepted")
	}
}

func TestMetricsExposition(t *testing.T) {
	in := metricsInput{
		Interfaces: []mibIface{{ifaceView: ifaceView{Name: "eth0", Index: 2, Up: true, Oper: "up", RxBytes: 100, TxPackets: 3}, Alias: `up"link`}},
		VPPPorts:   map[string]bool{"eth0": true},
		BGP:        map[string][]BGPNeighborStatus{"default": {{Address: "192.0.2.2", RemoteAS: 65002, State: "Established", PfxRcvd: map[string]int{"ipv4": 7}}}},
		OSPF:       []OSPFNeighborStatus{{RouterID: "1.1.1.1", Interface: "eth0", State: "Full/DR"}},
		ISIS:       []ISISAdjStatus{{System: "r2", Interface: "eth1", State: "Up", Level: "L2"}},
		Routes:     map[string]map[string]int{"default": {"bgp": 7, "connected": 2}},
		CTCount:    5, CTMax: 1000, DHCPLeases: map[string]int{"LAN": 3},
		Res:          &SystemResources{Load: [3]float64{1, 2, 3}},
		AddressLists: []AddressListStatus{{ListStatus: ListStatus{Name: "DROP", Entries: 9, Failures: 2, LastOK: "2026-01-02T03:04:05Z"}, Ranges4: 5, Ranges6: 1}},
		DNSBlock: &DNSBlockStatus{Lists: []DNSBlocklistStatus{{ListStatus: ListStatus{Name: "ADS", Failures: 1}, Names: 12, Blocked: 3}},
			Filters: []DNSFilterStatus{{Name: "F", Queries: 8, Blocked: 3, PausedFor: 5}}},
	}
	out := renderMetrics(in)
	for _, l := range []string{
		`bgprouter_interface_receive_bytes_total{interface="eth0"} 100`,
		`bgprouter_interface_info{interface="eth0",ifindex="2",description="up\"link",dataplane="vpp"} 1`,
		`bgprouter_bgp_neighbor_up{vrf="default",neighbor="192.0.2.2",remote_as="65002"} 1`,
		`bgprouter_bgp_neighbor_prefixes_received{vrf="default",neighbor="192.0.2.2",remote_as="65002",family="ipv4"} 7`,
		`bgprouter_ospf_neighbor_full{version="2",neighbor="1.1.1.1",interface="eth0"} 1`,
		`bgprouter_isis_adjacency_up{system="r2",interface="eth1",level="L2"} 1`,
		`bgprouter_rib_routes{vrf="default",protocol="bgp"} 7`,
		`bgprouter_conntrack_entries 5`, `bgprouter_dhcp_leases{pool="LAN"} 3`,
		`bgprouter_load_average{minutes="15"} 3`,
		`bgprouter_address_list_entries{list="DROP"} 9`, `bgprouter_address_list_ranges{list="DROP",family="ipv4"} 5`,
		`bgprouter_address_list_failures_total{list="DROP"} 2`, `bgprouter_address_list_last_success_timestamp_seconds{list="DROP"} 1.767323045e+09`,
		`bgprouter_dns_blocklist_names{list="ADS"} 12`, `bgprouter_dns_blocklist_blocked_total{list="ADS"} 3`,
		`bgprouter_dns_filter_queries_total{filter="F"} 8`, `bgprouter_dns_filter_paused{filter="F"} 1`,
		"# TYPE bgprouter_interface_receive_bytes_total counter",
	} {
		if !strings.Contains(out, l+"\n") {
			t.Errorf("missing %s", l)
		}
	}
	if strings.Count(out, "# HELP bgprouter_interface_admin_up ") != 1 {
		t.Error("HELP repeated")
	}
}

func TestVPPInterfaceCounters(t *testing.T) {
	text := `              Name               Idx    State  MTU (L3/IP4/IP6/MPLS)     Counter          Count
GigabitEthernet0/8/0              1      up          9000/0/0/0     rx packets                  6
                                                                    rx bytes                  360
                                                                    tx packets                  4
                                                                    tx bytes                  240
                                                                    drops                       2
local0                            0     down          0/0/0/0
`
	m := parseVPPInterfaces(text)
	if c := m["GigabitEthernet0/8/0"]; c.RxPackets != 6 || c.RxBytes != 360 || c.TxBytes != 240 || c.Drops != 2 {
		t.Errorf("counters %+v", c)
	}
	if _, ok := m["local0"]; !ok {
		t.Error("local0 missing")
	}
	views := []ifaceView{{Name: "eth1", RxBytes: 1}}
	applyVPPCounters(views, map[string]vppIfCounters{"eth1": m["GigabitEthernet0/8/0"]})
	if views[0].RxBytes != 360 {
		t.Error("VPP counters not applied")
	}
	c := &Config{VPP: &VPPConfig{Ports: []VPPPort{{Name: "eth1"}}}, Flow: &FlowConfig{Interfaces: []FlowInterface{{Interface: "eth1.10"}}}}
	if why := vppPortModes(c)["eth1"]; !strings.Contains(why, "flow monitor") {
		t.Errorf("port mode %q", why)
	}
}

func TestMonitoringSecretsRedacted(t *testing.T) {
	c, err := parseIOS(monConfig)
	if err != nil {
		t.Fatal(err)
	}
	text := renderIOS(c)
	red := redactIOS(text)
	// community lines stay readable, as on IOS: the string names the entry
	if !strings.Contains(red, "snmp-server community public ro") {
		t.Error("community line hidden")
	}
	for _, s := range []string{"alicepass1", "aliceprivpw", "bobpass123", "trapcomm"} {
		if strings.Contains(red, " "+s) {
			t.Errorf("%s visible", s)
		}
	}
	back, err := restoreIOSSecrets(red, text)
	if err != nil || back != text {
		t.Errorf("restore: %v\n%s", err, back)
	}
	rc := redactedConfig(c)
	if rc.SNMP.Users[0].PrivPass != redacted || rc.SNMP.Communities[0].Community != "public" {
		t.Error("JSON not redacted")
	}

}

// A community can be removed in "configure terminal": its line is shown as written, so
// "no snmp-server community NAME" finds it, and the access list it used can go too
// (QA phase 3, defect 4).
func TestSNMPCommunityRemovable(t *testing.T) {
	e := newE2ERig(t, "router-id 1.1.1.1\naccess-list 20 permit 10.10.0.50\nsnmp-server community qa-ro ro 20\nsnmp-server community other ro\n")
	if got := e.session(t, "no snmp-server community qa-ro", "no access-list 20", "end"); strings.Contains(got, "% Nothing") || strings.Contains(got, "% Configuration rejected") {
		t.Fatalf("session output:\n%s", got)
	}
	s := e.r.config().SNMP
	if s == nil || len(s.Communities) != 1 || s.Communities[0].Community != "other" {
		t.Fatalf("communities after removal: %+v", s)
	}
}

// As on IOS, a receiver's own community is enough to send notifications, and it opens
// nothing: no port, no firewall rule, no answer.
func TestSNMPTrapsWithoutCommunity(t *testing.T) {
	const base = "router-id 192.0.2.1\nip http server 0.0.0.0:8080\nusername admin secret adminpw\n"
	const host = "snmp-server host 192.0.2.50 traps version 2c trapcomm\n"
	const traps = "snmp-server enable traps snmp linkdown\n"
	for _, tt := range []struct {
		text         string
		runs, listen bool
	}{
		{base, false, false},
		{base + host, false, false}, // nothing enabled: nothing to send
		{base + traps, false, false},
		{base + host + traps, true, false},
		{base + "snmp-server community public ro\n", true, true},
		{base + host + traps + "snmp-server community public ro\n", true, true},
	} {
		c, err := parseIOS(tt.text)
		if err != nil {
			t.Fatal(err)
		}
		if c.SNMP.runs() != tt.runs || c.SNMP.enabled() != tt.listen {
			t.Errorf("runs %v, listens %v, want %v and %v:\n%s", c.SNMP.runs(), c.SNMP.enabled(), tt.runs, tt.listen, tt.text)
		}
		a := &allowList{c: c, seen: map[string]bool{}}
		a.monitoring()
		if open := len(a.lines) > 0; open != tt.listen {
			t.Errorf("firewall opens the port: %v, want %v:\n%s", open, tt.listen, tt.text)
		}
	}

	a := monAgent(t, base+host+traps)
	if !a.status().TrapsOnly {
		t.Error("the status does not say that the agent only sends")
	}
	if _, ok := snmpAsk(t, a, "192.0.2.50", "trapcomm", snmpPDU{Type: pduGet, RequestID: 1, VarBinds: []varBind{{mustOID("1.3.6.1.2.1.1.5.0"), snmpValue{Type: berNull}}}}, 1); ok {
		t.Error("the receiver's community reads the router")
	}
	a.linkChanged("eth0", 2, true, false)
	if len(a.traps) != 1 {
		t.Errorf("%d notifications queued, want 1", len(a.traps))
	}
}
