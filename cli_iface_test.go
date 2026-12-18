package main

import (
	"strings"
	"testing"
	"time"
)

func TestCLIIfaceSettingsSession(t *testing.T) {
	e := newE2ERig(t, "router-id 1.1.1.1\ninterface eth1\n ip address 10.0.0.1 255.255.255.0\nend\n")
	e.mustApply(t, "interface eth1", "shutdown", "mac-address 0200.0000.0001", "speed 100", "duplex full", "ip proxy-arp", "end")
	ic := e.r.config().ifaceByName("eth1")
	if !ic.Shutdown || ic.MACAddress != "02:00:00:00:00:01" || ic.Speed != 100 || ic.Duplex != "full" || !ic.ProxyARP {
		t.Fatalf("%+v", *ic)
	}
	// "speed auto" and "no shutdown" put the defaults back; a second encapsulation
	// replaces the first
	e.mustApply(t, "interface eth1", "no shutdown", "speed auto", "no duplex", "no mac-address", "end")
	e.mustApply(t, "interface eth1.100", "encapsulation dot1q 100", "encapsulation dot1q 100 second-dot1q 7", "end")
	e.mustApply(t, "arp 10.0.0.9 0011.2233.4455 arpa", "ipv6 neighbor 2001:db8::9 eth1 0011.2233.4456", "end")
	cfg := e.r.config()
	ic = cfg.ifaceByName("eth1")
	if ic.Shutdown || ic.MACAddress != "" || ic.Speed != 0 || ic.Duplex != "" || !ic.ProxyARP {
		t.Fatalf("after no: %+v", *ic)
	}
	if q := cfg.ifaceByName("eth1.100"); q == nil || q.VLANID != 100 || q.InnerVLAN != 7 {
		t.Fatalf("subinterface %+v", q)
	}
	run := e.r.runningIOS()
	if strings.Count(run, "encapsulation") != 1 || len(cfg.Neighbors) != 2 {
		t.Errorf("running configuration:\n%s", run)
	}
	e.mustApply(t, "no arp 10.0.0.9 0011.2233.4455 arpa", "interface eth1", "no ip proxy-arp", "end")
	if cfg := e.r.config(); len(cfg.Neighbors) != 1 || cfg.ifaceByName("eth1").ProxyARP {
		t.Errorf("after removal: %+v %+v", cfg.Neighbors, cfg.ifaceByName("eth1"))
	}
	// a setting the configuration refuses is reported
	got := e.session(t, "interface eth1.100", "speed 1000", "end")
	wantLines(t, got, "Ethernet ports only")
}

func TestCLIIfaceCountersClear(t *testing.T) {
	e := newE2ERig(t, "router-id 1.1.1.1\n")
	rx := uint64(1000)
	e.r.inventory = func() ([]ifaceView, error) {
		return []ifaceView{{Name: "eth1", Index: 2, Up: true, Oper: "up", Physical: true, RxPackets: rx, RxBytes: rx * 100, TxPackets: 10, TxBytes: 1000,
			RxErrors: 3, RxCRCErrors: 2, Speed: 1000, Duplex: "full", Autoneg: true}}, nil
	}
	defer func() { ifStats = newIfStats(time.Now) }()
	now := time.Unix(1000000, 0)
	ifStats = newIfStats(func() time.Time { return now })
	vs, _ := e.r.allInterfaceViews()
	ifStats.sample(vs)
	now = now.Add(100 * time.Second)
	rx = 2000
	vs, _ = e.r.allInterfaceViews()
	ifStats.sample(vs)

	got := cliRun(t, e.c, e.out, "show interfaces counters")
	wantLines(t, got, "eth1", "200000", "8000") // 100 000 bytes in 100 s: 8000 bit/s
	got = cliRun(t, e.c, e.out, "show interfaces counters errors")
	wantLines(t, got, "FCS-Err", "eth1  3        0         2")
	got = cliRun(t, e.c, e.out, "show interfaces eth1")
	wantLines(t, got, "Full-duplex, 1000Mb/s, link autonegotiation on", "5 minute input rate 8000 bits/sec, 10 packets/sec",
		"Last clearing of \"show interface\" counters never")

	got = cliRun(t, e.c, e.out, "clear counters eth1")
	if strings.Contains(got, "%") || strings.Contains(got, "rror") {
		t.Fatal(got)
	}
	now = now.Add(5 * time.Second)
	rx = 2005
	got = cliRun(t, e.c, e.out, "show interfaces eth1")
	wantLines(t, got, "5 packets input, 500 bytes", "0 input errors", "counters 00:00:05")
	got = cliRun(t, e.c, e.out, "clear counters eth9")
	wantLines(t, got, "no interface eth9")
	// a recreated device (new index, smaller counters) drops the offset
	e.r.inventory = func() ([]ifaceView, error) {
		return []ifaceView{{Name: "eth1", Index: 7, RxPackets: 4, Physical: true}}, nil
	}
	got = cliRun(t, e.c, e.out, "show interfaces eth1")
	wantLines(t, got, "4 packets input", "counters never")
}

func TestLinkHistory(t *testing.T) {
	now := time.Unix(1000, 0)
	s := newIfStats(func() time.Time { return now })
	s.observe("eth1", 2, true, true)
	now = now.Add(time.Minute)
	s.observe("eth1", 2, true, false)
	s.observe("eth1", 2, true, true)
	s.observe("eth1", 2, false, true) // admin down: the link is down too
	now = now.Add(30 * time.Second)
	vs := []ifaceView{{Name: "eth1", Index: 2}, {Name: "eth2", Index: 3}}
	s.decorate(vs)
	if vs[0].Flaps != 1 || !vs[0].LinkChanged || vs[0].LastChangeSecs != 30 { // "shutdown" is no flap
		t.Errorf("history %+v", vs[0])
	}
	// a link event for a recreated device starts a new history
	s.observe("eth1", 9, true, true)
	vs = []ifaceView{{Name: "eth1", Index: 9}}
	s.decorate(vs)
	if vs[0].Flaps != 0 || vs[0].LinkChanged {
		t.Errorf("recreated %+v", vs[0])
	}
}

func TestParseLinkEvent(t *testing.T) {
	// ifinfomsg: family, pad, type, index 5, flags UP|LOWER_UP, change; IFLA_IFNAME "eth1",
	// IFLA_OPERSTATE down (2)
	b := []byte{0, 0, 1, 0, 5, 0, 0, 0, 0x01, 0, 0x01, 0, 0, 0, 0, 0,
		9, 0, 3, 0, 'e', 't', 'h', '1', 0, 0, 0, 0,
		5, 0, 16, 0, 2, 0, 0, 0}
	ev, ok := parseLinkEvent(rtmNewLink, b)
	if !ok || ev.name != "eth1" || ev.index != 5 || !ev.admin || ev.up {
		t.Errorf("%+v %v", ev, ok)
	}
	b[32] = 6 // IF_OPER_UP
	if ev, _ := parseLinkEvent(rtmNewLink, b); !ev.up {
		t.Errorf("oper up: %+v", ev)
	}
	if _, ok := parseLinkEvent(rtmNewLink, b[:10]); ok {
		t.Error("short message accepted")
	}
	if ev, ok := parseLinkEvent(rtmDelLink, b); !ok || !ev.gone {
		t.Error("delete")
	}
	// a malformed attribute length stops the walk without a panic
	bad := append([]byte(nil), b...)
	bad[16] = 200
	parseLinkEvent(rtmNewLink, bad)
}

func TestFilterNeighbors(t *testing.T) {
	c := &Config{VRFs: []VRFConfig{{Name: "red"}}}
	links := map[string]l2Link{"eth1": {}, "eth5": {Master: "red"}, "eth6": {Master: "sw0"}, "sw0": {}, "vlan10": {Master: "red"}}
	ns := []NeighborEntry{{Address: "10.0.0.1", Interface: "eth1"}, {Address: "10.9.0.1", Interface: "eth5"},
		{Address: "10.0.1.1", Interface: "eth6"}, {Address: "10.10.0.1", Interface: "vlan10"}}
	if got := filterNeighbors(ns, links, c, "", ""); len(got) != 2 || got[0].Interface != "eth1" || got[1].Interface != "eth6" {
		t.Errorf("default: %+v", got)
	}
	if got := filterNeighbors(ns, links, c, "red", ""); len(got) != 2 {
		t.Errorf("red: %+v", got)
	}
	if got := filterNeighbors(ns, links, c, "red", "eth5"); len(got) != 1 {
		t.Errorf("red eth5: %+v", got)
	}
}
