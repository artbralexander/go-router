package main

import (
	"testing"
	"time"
)

func ospf6Nbrs(o *OSPF6) (n int, helping bool) {
	o.mu.Lock()
	defer o.mu.Unlock()
	for _, i := range o.ifaces {
		for _, x := range i.nbrs {
			n++
			helping = helping || x.helper
		}
	}
	return
}

// r1 announces a restart (Grace-LSA, RFC 5187) and goes silent: r2 keeps the adjacency and
// the routes until the grace period ends. Without the LSA, or with helper mode disabled, the
// same silence kills the neighbor within the dead interval.
func TestOSPF6GracefulRestartHelper(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name     string
		grace    uint32
		disabled bool
		survives bool
	}{{"helps", 12, false, true}, {"no grace LSA", 0, false, false}, {"helper disabled", 12, true, false}} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			l := newOSPF6Lab(t)
			r1 := l.router("r1", "1.1.1.1", OSPF6Config{},
				labIf6{seg: "s", addr: "2001:db8:12::1/64", ll: "fe80::1", cost: 10}, labIf6{addr: "2001:db8:1::1/128", loop: true})
			r2 := l.router("r2", "2.2.2.2", OSPF6Config{GRHelperDisable: tc.disabled},
				labIf6{seg: "s", addr: "2001:db8:12::2/64", ll: "fe80::2", cost: 10})
			ospf6WantRoute(t, r2, "2001:db8:1::1/128", 10)
			eventually(t, 15*time.Second, "full adjacency", func() bool { return ospf6Full(r2) == 1 })
			if tc.grace > 0 {
				r1.mu.Lock()
				id := r1.ifaces[0].id
				ok := r1.originate(lsa6Key{Type: lsa6Grace, ID: id, Adv: r1.rid, Scope: id}, graceLSABody(tc.grace))
				r1.mu.Unlock()
				if !ok {
					t.Fatal("grace LSA not originated")
				}
				time.Sleep(500 * time.Millisecond)
			}
			l.setDown("r1-a", true)
			time.Sleep(7 * time.Second)
			_, have := r2.route("2001:db8:1::1/128")
			if have != tc.survives {
				t.Fatalf("route present %v, want %v", have, tc.survives)
			}
			n, helping := ospf6Nbrs(r2)
			if tc.survives {
				if n != 1 || !helping {
					t.Fatalf("neighbors %d helping %v", n, helping)
				}
				eventually(t, 15*time.Second, "helper mode ends", func() bool {
					_, have := r2.route("2001:db8:1::1/128")
					n, _ := ospf6Nbrs(r2)
					return !have && n == 0
				})
			} else if n != 0 {
				t.Fatalf("silent neighbor kept")
			}
		})
	}
}

func TestOSPF6HelperDisableConfig(t *testing.T) {
	c, err := parseIOS("router-id 1.1.1.1\nipv6 router ospf 1\n graceful-restart helper disable\n")
	if err != nil || !c.OSPF6.GRHelperDisable {
		t.Fatalf("%v %+v", err, c.OSPF6)
	}
	back, err := parseIOS(renderIOS(c))
	if err != nil || !back.OSPF6.GRHelperDisable {
		t.Fatalf("round trip: %v", err)
	}
}
