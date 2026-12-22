package main

import (
	"encoding/binary"
	"testing"
	"time"
)

// graceLSABody is a Grace-LSA body: grace period and restart reason (RFC 3623 appendix A).
func graceLSABody(period uint32) []byte {
	b := binary.BigEndian.AppendUint16(nil, graceTLVPeriod)
	b = binary.BigEndian.AppendUint16(b, 4)
	b = binary.BigEndian.AppendUint32(b, period)
	b = binary.BigEndian.AppendUint16(b, 2)
	b = binary.BigEndian.AppendUint16(b, 1)
	return append(b, 1, 0, 0, 0) // reason: software restart, padded
}

func TestOSPFGraceLSACodec(t *testing.T) {
	if p, ok := gracePeriod(graceLSABody(120)); !ok || p != 120 {
		t.Fatalf("period %d %v", p, ok)
	}
	// the period TLV need not come first
	b := append(binary.BigEndian.AppendUint32(nil, 2<<16|1), 1, 0, 0, 0)
	b = append(b, graceLSABody(77)...)
	if p, ok := gracePeriod(b); !ok || p != 77 {
		t.Fatalf("period after another TLV: %d %v", p, ok)
	}
	if _, ok := gracePeriod([]byte{0, 1, 0, 9, 0}); ok {
		t.Error("a truncated TLV must be refused")
	}
	if !validLSAType(lsaOpaqueLink) || validLSAType(6) || !validLSAType(10) || validLSAType(12) {
		t.Error("LSA type validity")
	}
}

// r1 announces a restart and goes silent: r2 keeps the adjacency and the routes until the
// grace period ends, then drops them. Without the grace LSA the same silence kills the
// neighbor within the dead interval.
func TestOSPFGracefulRestartHelper(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name     string
		grace    uint32
		disabled bool
		survives bool
	}{{"helps", 12, false, true}, {"no grace LSA", 0, false, false}, {"helper disabled", 12, true, false}} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			l := newOSPFLab(t)
			r1 := l.router("r1", "1.1.1.1", OSPFConfig{},
				labIf{seg: "s", addr: "10.0.0.1/24", cost: 10}, labIf{addr: "10.1.1.1/32", loop: true})
			r2 := l.router("r2", "2.2.2.2", OSPFConfig{GRHelperDisable: tc.disabled}, labIf{seg: "s", addr: "10.0.0.2/24", cost: 10})
			ospfWantRoute(t, r2, "10.1.1.1/32", 10)
			eventually(t, 15*time.Second, "full adjacency", func() bool {
				n := r2.Status().Neighbors
				return len(n) == 1 && n[0].State == "Full"
			})
			if tc.grace > 0 {
				r1.mu.Lock()
				k := lsaKey{Type: lsaOpaqueLink, ID: graceOpaqueID, Adv: r1.rid, Area: 10}
				ok := r1.originateOpts(k, optO, graceLSABody(tc.grace))
				r1.mu.Unlock()
				if !ok {
					t.Fatal("grace LSA not originated")
				}
				time.Sleep(500 * time.Millisecond)
			}
			l.setDown("r1-a", true)     // r1 stops talking
			time.Sleep(7 * time.Second) // well past the 4 s dead interval
			_, have := r2.route("10.1.1.1/32")
			if have != tc.survives {
				t.Fatalf("route present %v, want %v", have, tc.survives)
			}
			st := r2.Status()
			if tc.survives {
				if len(st.Neighbors) != 1 || !st.Neighbors[0].Helper {
					t.Fatalf("neighbors %+v", st.Neighbors)
				}
				// after the grace period the neighbor is declared dead
				eventually(t, 15*time.Second, "helper mode ends", func() bool {
					_, have := r2.route("10.1.1.1/32")
					return !have && len(r2.Status().Neighbors) == 0
				})
			} else if len(st.Neighbors) != 0 {
				t.Fatalf("silent neighbor kept: %+v", st.Neighbors)
			}
		})
	}
}

func TestOSPFHelperDisableConfig(t *testing.T) {
	c, err := parseIOS("router-id 1.1.1.1\nrouter ospf 1\n graceful-restart helper disable\n")
	if err != nil || !c.OSPF.GRHelperDisable {
		t.Fatalf("%v %+v", err, c.OSPF)
	}
	back, err := parseIOS(renderIOS(c))
	if err != nil || !back.OSPF.GRHelperDisable {
		t.Fatalf("round trip: %v", err)
	}
}
