package main

import (
	"strings"
	"testing"
	"time"
)

func TestOSPFAutoCost(t *testing.T) {
	for _, c := range []struct {
		ref   uint32
		speed int
		want  uint16
	}{{100, 1000, 1}, {100000, 1000, 100}, {100000, 10000, 10}, {100000, 0, 10000}, {4294967, 1, 65535}, {100, 100000, 1}, {40000, 25000, 1}} {
		if got := ospfCostFor(c.ref, c.speed); got != c.want {
			t.Errorf("ref %d speed %d: %d, want %d", c.ref, c.speed, got, c.want)
		}
	}
	if ospfIfCost(25, "nonexistent0", 100000) != 25 || ospfIfCost(0, "nonexistent0", 0) != 10 || ospfIfCost(0, "nonexistent0", 1000) != 100 {
		t.Error("configured cost, default, unknown speed")
	}
	c, err := parseIOS("router-id 1.1.1.1\nrouter ospf 1\n auto-cost reference-bandwidth 100000\nipv6 router ospf 1\n auto-cost reference-bandwidth 40000\n")
	if err != nil {
		t.Fatal(err)
	}
	if c.OSPF.RefBandwidth != 100000 || c.OSPF6.RefBandwidth != 40000 {
		t.Fatalf("%d %d", c.OSPF.RefBandwidth, c.OSPF6.RefBandwidth)
	}
	text := renderIOS(c)
	if !strings.Contains(text, " auto-cost reference-bandwidth 100000\n") || !strings.Contains(text, " auto-cost reference-bandwidth 40000\n") {
		t.Error(text)
	}
	if back, err := parseIOS(text); err != nil || renderIOS(back) != text {
		t.Errorf("round trip %v", err)
	}
	for _, bad := range []string{"0", "4294968"} {
		if _, err := parseIOS("router-id 1.1.1.1\nrouter ospf 1\n auto-cost reference-bandwidth " + bad + "\n"); err == nil {
			t.Errorf("reference bandwidth %s accepted", bad)
		}
	}
	if _, err := parseConfig([]byte(`{"router_id":"1.1.1.1","ospf":{"area":"0.0.0.0","auto_cost_reference_bandwidth":5000000}}`)); err == nil {
		t.Error("JSON reference bandwidth out of range accepted")
	}
	if ospfRestartReason(&OSPFConfig{}, &OSPFConfig{IGPOptions: IGPOptions{RefBandwidth: 1000}}) != "" {
		t.Error("auto-cost restarts OSPF")
	}
}

// The lab interfaces report no speed (10 Mbit/s): reference 1000 gives cost 100,
// changed in place.
func TestOSPFAutoCostLab(t *testing.T) {
	t.Parallel()
	l := newOSPFLab(t)
	cfg := OSPFConfig{}
	cfg.RefBandwidth = 1000
	r1 := l.router("r1", "1.1.1.1", cfg, labIf{seg: "s", addr: "10.0.12.1/24"}, labIf{seg: "x", addr: "10.0.98.1/24"})
	r2 := l.router("r2", "2.2.2.2", OSPFConfig{}, labIf{seg: "s", addr: "10.0.12.2/24", cost: 10})
	eventually(t, 30*time.Second, "full", func() bool { return len(r2.Status().Neighbors) == 1 && r2.Status().Neighbors[0].State == "Full" })
	ospfWantRoute(t, r2, "10.0.98.0/24", 110)
	cfg2 := *r1.cfg
	cfg2.RefBandwidth = 0
	r1.reconfigure(&cfg2)
	ospfWantRoute(t, r2, "10.0.98.0/24", 20)
	for _, i := range r1.Status().Interfaces {
		if i.Cost != 10 {
			t.Errorf("%s cost %d after removing auto-cost", i.Name, i.Cost)
		}
	}
}

func TestCLIConfigureAutoCost(t *testing.T) {
	e := newE2ERig(t, "router-id 1.1.1.1\nrouter ospf 1\n network 10.0.0.0 0.0.0.255 area 0\nend\n")
	e.mustApply(t, "router ospf 1", "auto-cost reference-bandwidth 1000", "end")
	if c := e.r.config(); c.OSPF.RefBandwidth != 1000 {
		t.Fatalf("%d", c.OSPF.RefBandwidth)
	}
	e.mustApply(t, "router ospf 1", "no auto-cost reference-bandwidth", "end")
	if c := e.r.config(); c.OSPF.RefBandwidth != 0 {
		t.Fatalf("no form left %d", c.OSPF.RefBandwidth)
	}
	e.mustApply(t, "router bgp 65000", "bgp graceful-shutdown", "end")
	if c := e.r.config(); c.BGP == nil || !c.BGP.GracefulShutdown {
		t.Fatal("bgp graceful-shutdown")
	}
	e.mustApply(t, "router bgp 65000", "no bgp graceful-shutdown", "end")
	if c := e.r.config(); c.BGP.GracefulShutdown {
		t.Fatal("no bgp graceful-shutdown")
	}
}
