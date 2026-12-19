package main

import (
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestOSPF6MaxMetricIOS(t *testing.T) {
	for _, line := range []string{"max-metric router-lsa", "max-metric router-lsa on-startup 300"} {
		c, e := parseIOS("router-id 1.1.1.1\nipv6 router ospf 1\n " + line + "\nend\n")
		if e != nil || c.OSPF6.MaxMetric == nil {
			t.Fatal(line, e)
		}
		text := renderIOS(c)
		if !strings.Contains(text, " "+line+"\n") {
			t.Fatal(text)
		}
		if d, e := parseIOS(text); e != nil || !reflect.DeepEqual(c, d) {
			t.Fatal(text, e)
		}
	}
	if _, e := parseConfig([]byte(`{"router_id":"1.1.1.1","ospf6":{"area":"0.0.0.0","max_metric":{"on_startup":2}}}`)); e == nil {
		t.Fatal("on-startup 2 accepted")
	}
}

// r2 - r1 - r3: with max-metric on r1, r2 reaches r3's loopback only through
// the maximum metric of r1's link, and back to normal when it is removed.
func TestOSPF6MaxMetricLab(t *testing.T) {
	t.Parallel()
	l := newOSPF6Lab(t)
	cfg := OSPF6Config{MaxMetric: &OSPFMaxMetric{Administrative: true}}
	r1 := l.router("r1", "1.1.1.1", cfg, labIf6{seg: "a", addr: "2001:db8:a::1/64", ll: "fe80::a1", cost: 10},
		labIf6{seg: "b", addr: "2001:db8:b::1/64", ll: "fe80::b1", cost: 10})
	r2 := l.router("r2", "2.2.2.2", OSPF6Config{}, labIf6{seg: "a", addr: "2001:db8:a::2/64", ll: "fe80::a2", cost: 10})
	l.router("r3", "3.3.3.3", OSPF6Config{}, labIf6{seg: "b", addr: "2001:db8:b::3/64", ll: "fe80::b3", cost: 10},
		labIf6{addr: "2001:db8:99::3/128", loop: true})
	metric := func() uint32 {
		r, ok := r2.route("2001:db8:99::3/128")
		if !ok {
			return 0
		}
		return r.Metric
	}
	eventually(t, 30*time.Second, "route through the max metric", func() bool { return metric() > ospfMaxLinkMetric })
	if st := r1.Status(); !st.MaxMetric {
		t.Fatal("status")
	}
	r1.mu.Lock()
	c := *r1.cfg
	r1.mu.Unlock()
	c.MaxMetric = nil
	r1.reconfigure(&c)
	eventually(t, 30*time.Second, "normal metric", func() bool { m := metric(); return m > 0 && m < 100 })
}
