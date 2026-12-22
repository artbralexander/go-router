package main

import (
	"net/netip"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestLDPIGPSyncIOS(t *testing.T) {
	c, e := parseIOS(`router-id 10.0.0.1
mpls ldp igp sync holddown 3000
interface eth1
 ip address 10.0.12.1 255.255.255.0
 mpls ip
 no mpls ldp igp sync
interface eth2
 ip address 10.0.13.1 255.255.255.0
 mpls ip
router ospf 1
 mpls ldp sync
 network 10.0.0.0 0.255.255.255 area 0
end
`)
	if e != nil {
		t.Fatal(e)
	}
	if !c.OSPF.LDPSync || c.MPLS.IGPSyncHolddown != 3000 || !reflect.DeepEqual(c.MPLS.IGPSyncOff, []string{"eth1"}) {
		t.Fatalf("%+v %+v", c.OSPF, c.MPLS)
	}
	text := renderIOS(c)
	for _, l := range []string{"mpls ldp igp sync holddown 3000\n", " no mpls ldp igp sync\n", " mpls ldp sync\n"} {
		if !strings.Contains(text, l) {
			t.Errorf("missing %q in\n%s", l, text)
		}
	}
	if d, e := parseIOS(text); e != nil || !reflect.DeepEqual(c, d) {
		t.Fatal(text, e)
	}
	// the settings are the IGP's: they must not restart LDP
	if !reflect.DeepEqual(c.MPLS.ldpOnly(), (&MPLSConfig{Interfaces: c.MPLS.Interfaces, RouterID: c.MPLS.RouterID}).ldpOnly()) {
		t.Fatalf("%+v", c.MPLS.ldpOnly())
	}
}

func TestLDPPublishSync(t *testing.T) {
	defer ldpSyncState.Store(nil)
	p1, p2 := ldpID{LSR: netip.MustParseAddr("10.0.0.2")}, ldpID{LSR: netip.MustParseAddr("10.0.0.3")}
	l := &LDP{cfg: &MPLSConfig{Interfaces: []string{"eth1", "eth2", "eth3"}},
		adjs: map[ldpAdjKey]*ldpAdj{
			{"eth1", p1}: {}, {"eth2", p1}: {}, {"eth2", p2}: {}, {"", p2}: {},
		},
		sessions: map[ldpID]*ldpSession{p1: {state: "operational"}, p2: {state: "opensent"}}}
	l.publishSync()
	got := *ldpSyncState.Load()
	// eth1: its one peer is up; eth2: one of two is not; eth3: nobody heard
	if want := map[string]bool{"eth1": true, "eth2": false, "eth3": false}; !reflect.DeepEqual(got, want) {
		t.Fatal(got)
	}
}

// routerLSALinks is the router LSA o originates, decoded.
func routerLSALinks(o *OSPF) []routerLink {
	o.mu.Lock()
	defer o.mu.Unlock()
	for k, l := range o.lsdb {
		if k.Type == 1 && k.Adv == o.rid {
			_, links := decodeRouterLSA(l.raw[20:])
			return links
		}
	}
	return nil
}

func linkMetric(o *OSPF, typ uint8) uint16 {
	for _, l := range routerLSALinks(o) {
		if l.Type == typ {
			return l.Metric
		}
	}
	return 0
}

// TestLDPIGPSyncLab: not parallel, it sets the LDP snapshot every OSPF reads.
func TestLDPIGPSyncLab(t *testing.T) {
	defer ldpSyncState.Store(nil)
	defer setLDPSyncConf(nil)
	unsynced := map[string]bool{"r1-a": false}
	ldpSyncState.Store(&unsynced)
	setLDPSyncConf(nil)

	l := newOSPFLab(t)
	r1 := l.router("r1", "1.1.1.1", OSPFConfig{LDPSync: true}, labIf{seg: "s12", addr: "10.0.12.1/24", cost: 10})
	r2 := l.router("r2", "2.2.2.2", OSPFConfig{}, labIf{seg: "s12", addr: "10.0.12.2/24", cost: 10})
	eventually(t, 30*time.Second, "max metric while LDP is down", func() bool { return linkMetric(r1, linkP2P) == ospfMaxLinkMetric })
	// r2 reaches Full, and with it advertises the link, a moment after r1 or before it
	eventually(t, 10*time.Second, "r2 advertises the link", func() bool { return linkMetric(r2, linkP2P) != 0 })
	if m := linkMetric(r2, linkP2P); m != 10 {
		t.Fatal("r2 has no LDP sync but metric", m)
	}
	st := r1.Status()
	if len(st.Interfaces) == 0 || st.Interfaces[0].LDPSync != "LDP-IGP sync not achieved: maximum metric" {
		t.Fatalf("%+v", st.Interfaces)
	}
	for _, l := range routerLSALinks(r1) { // the stub keeps its cost
		if l.Type == linkStub && l.Metric != 10 {
			t.Fatal("stub", l)
		}
	}

	synced := map[string]bool{"r1-a": true}
	ldpSyncState.Store(&synced)
	eventually(t, 10*time.Second, "configured metric once LDP is up", func() bool { return linkMetric(r1, linkP2P) == 10 })

	// "no mpls ldp igp sync" on the interface: normal metric although LDP is down
	ldpSyncState.Store(&unsynced)
	setLDPSyncConf(&MPLSConfig{IGPSyncOff: []string{"r1-a"}})
	time.Sleep(1500 * time.Millisecond)
	if m := linkMetric(r1, linkP2P); m != 10 {
		t.Fatal("disabled interface got", m)
	}
	// holddown: maximum metric at first, then the normal one
	setLDPSyncConf(&MPLSConfig{IGPSyncHolddown: 2500})
	eventually(t, 10*time.Second, "max metric during holddown", func() bool { return linkMetric(r1, linkP2P) == ospfMaxLinkMetric })
	eventually(t, 10*time.Second, "holddown expired", func() bool { return linkMetric(r1, linkP2P) == 10 })

	// LDP not running at all: nothing to wait for
	setLDPSyncConf(nil)
	ldpSyncState.Store(nil)
	time.Sleep(1500 * time.Millisecond)
	if m := linkMetric(r1, linkP2P); m != 10 {
		t.Fatal("without LDP", m)
	}
}
