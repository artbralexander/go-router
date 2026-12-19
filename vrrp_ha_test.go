package main

import (
	"context"
	"net/netip"
	"testing"
	"time"
)

func TestVRRPSplitBrainDetector(t *testing.T) {
	var d vrrpSplit
	now := time.Now()
	w := 3 * time.Second
	other := netip.MustParseAddr("192.0.2.2")
	// one advertisement of a preempted master is normal
	d.foreign(now, w, nil, other)
	d.tick(now.Add(4*time.Second), w, nil)
	if d.active || d.events != 0 {
		t.Fatal("one advertisement is a split brain")
	}
	// three within the window are
	for i := range 3 {
		d.foreign(now.Add(time.Duration(10+i)*time.Second), w, nil, other)
	}
	if !d.active || d.events != 1 {
		t.Fatalf("%+v", d)
	}
	d.foreign(now.Add(13*time.Second), w, nil, other)
	if d.events != 1 {
		t.Fatal("counted twice")
	}
	d.tick(now.Add(14*time.Second), w, nil)
	if !d.active {
		t.Fatal("over too soon")
	}
	d.tick(now.Add(17*time.Second), w, nil)
	if d.active {
		t.Fatal("not over")
	}
	// spaced out further than the window: never
	for i := range 5 {
		d.foreign(now.Add(time.Duration(30+4*i)*time.Second), w, nil, other)
	}
	if d.active || d.events != 1 {
		t.Fatalf("%+v", d)
	}
}

func TestVRRPDelaysAndHooks(t *testing.T) {
	c, err := parseIOS(haBase + "interface eth0\n vrrp delay minimum 20 reload 3600\n vrrp 1 address-family ipv4\n  address 192.0.2.254\n  sync-group LAN\n")
	if err != nil {
		t.Fatal(err)
	}
	m := newVRRPManager(context.Background(), nil)
	m.ha.configure(c)
	g := c.VRRP[0]
	r := &vrrpRun{m: m}
	r.cfg.Store(&g)
	// measured from the process start, not from now: the suite may run for minutes first
	wait, why := r.holdFor(vrrpBoot.Add(10 * time.Second))
	if why != "vrrp delay reload" || wait != 3590*time.Second {
		t.Fatalf("%s %s", wait, why)
	}
	// after the reload delay, only a fault holds a group back
	later := vrrpBoot.Add(2 * time.Hour)
	if wait, _ := r.holdFor(later); wait != 0 {
		t.Fatalf("held %s", wait)
	}
	r.faulted.Store(true)
	if wait, why := r.holdFor(later); wait != 20*time.Second || why != "vrrp delay minimum" {
		t.Fatalf("%s %s", wait, why)
	}
	// the transition hook runs once per takeover and resignation
	var calls []bool
	m.ha.onTransition = func(sg string, master bool) {
		if sg != "LAN" {
			t.Errorf("sync group %q", sg)
		}
		calls = append(calls, master)
	}
	m.groups[g.key()] = r
	r.becoming()
	if !m.groupMaster("LAN") || !m.groupMaster("") || m.groupMaster("WAN") {
		t.Fatal("groupMaster")
	}
	r.resigned()
	r.resigned()
	if len(calls) != 2 || !calls[0] || calls[1] || m.groupMaster("LAN") {
		t.Fatalf("calls %v", calls)
	}
	// the history keeps the last transitions
	for i := range vrrpHistoryLen + 5 {
		m.ha.record(VRRPStatus{Interface: "eth0", ID: i, State: "Master"}, "Backup")
	}
	m.ha.record(VRRPStatus{State: "Init"}, "")
	h := m.ha.history()
	if len(h) != vrrpHistoryLen || h[len(h)-1].ID != vrrpHistoryLen+4 {
		t.Fatalf("history %d", len(h))
	}
}

func TestCLIShowRedundancy(t *testing.T) {
	now := time.Now()
	red := RedundancyStatus{
		Groups: []VRRPStatus{{Interface: "eth0", ID: 1, Family: "ipv4", VRF: "default", State: "Master", EffectivePriority: 150,
			SyncGroup: "LAN", LastChange: now.Add(-time.Minute), SplitBrain: true}},
		SyncGroups:  []SyncGroupState{{Name: "LAN", State: "Master", Members: []string{"eth0/1/IPv4"}}},
		Delays:      []VRRPDelay{{Interface: "eth0", Reload: 60}},
		BootTime:    now.Add(-time.Hour),
		Transitions: []VRRPTransition{{Time: now, Interface: "eth0", ID: 1, Family: "ipv4", From: "Backup", To: "Master"}},
		Sync: &CTSyncStatus{Interface: "eth3", Transport: "unicast 10.255.0.2", Master: true, Peer: "up", CacheEntries: 12, Synced: true,
			LastCommit: &CTSyncCommit{At: now, Entries: 12, Created: 11, Updated: 1}},
	}
	sync := CTSyncStatus{Interface: "eth3", Transport: "unicast 10.255.0.2", Port: 3780, Group: "LAN", Node: "0000abcd", Master: true,
		Peer: "up", PeerNode: "0000beef", PeerAddress: "10.255.0.2", Synced: true, CacheEntries: 12, ResyncSec: 300,
		SplitBrain: true, Stats: CTSyncStats{TxMessages: 7, LostMessages: 2},
		LastCommit: &CTSyncCommit{At: now, Entries: 12, Created: 11, Updated: 1}}
	e := ctsTestEntry4()
	cache := []CTEntry{e.ctEntry()}
	c, out := newStatusCLI(t, map[string]any{"/api/redundancy": red, "/api/conntrack/sync": sync, "/api/conntrack/sync/cache": cache})
	wantLines(t, cliRun(t, c, out, "show redundancy"), "eth0", "MASTER", "split-brain", "Sync group LAN: MASTER (eth0/1/IPv4)",
		"VRRP delay on eth0: minimum 0s, reload 60s", "Conntrack sync on eth3 (unicast 10.255.0.2): master, peer up, cache 12 connections, synchronised",
		"11 created, 1 already present", "Last transitions:", "Backup -> Master")
	wantLines(t, cliRun(t, c, out, "show conntrack sync"), "Conntrack sync on eth3, unicast 10.255.0.2, UDP port 3780",
		"Node 0000abcd, master (sync group LAN)", "Peer up: node 0000beef at 10.255.0.2, backup", "Synchronised: yes; cache 12 connections",
		"SPLIT BRAIN", "Lost messages", "Last commit")
	wantLines(t, cliRun(t, c, out, "show conntrack sync statistics"), "Messages sent", "7")
	wantLines(t, cliRun(t, c, out, "show conntrack sync cache"), "tcp", "10.1.0.10:40000 -> 198.51.100.7:443", "ESTABLISHED", "1001", "1 connections")
}

// A NAT pool address that is a VRRP address gets no proxy ARP: only the master answers for it.
func TestNATGlobalsLeaveVRRPAddresses(t *testing.T) {
	c, err := parseIOS(`router-id 192.0.2.1
interface eth0
 ip address 10.1.0.1 255.255.255.0
 ip nat inside
interface wan
 ip address 203.0.113.2 255.255.255.0
 ip nat outside
 vrrp 2 address-family ipv4
  address 203.0.113.1 primary
access-list 1 permit 10.1.0.0 0.0.0.255
ip nat pool PUB 203.0.113.1 203.0.113.9 netmask 255.255.255.0
ip nat inside source list 1 pool PUB overload
`)
	if err != nil {
		t.Fatal(err)
	}
	g := natGlobals(c)
	if _, ok := g["203.0.113.1 wan"]; ok {
		t.Fatal("proxy ARP for the VRRP address")
	}
	if _, ok := g["203.0.113.9 wan"]; !ok {
		t.Fatalf("other pool addresses lost their proxy ARP: %v", g)
	}
}
