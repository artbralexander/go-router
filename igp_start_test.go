package main

import (
	"testing"
	"time"
)

// A configuration change can reach an IGP that was just started before its own goroutine
// runs. It queues every interface, and the start opened them once more: two sockets, two
// adjacencies per neighbor and each interface twice in the show commands.
func TestIGPChangeBeforeStartOpensInterfacesOnce(t *testing.T) {
	t.Parallel()
	twice := func(names []string) bool {
		seen := map[string]bool{}
		for _, n := range names {
			if seen[n] {
				return true
			}
			seen[n] = true
		}
		return false
	}
	check := func(t *testing.T, want int, ifaces func() (open []string, waiting int)) {
		t.Helper()
		// the queue is looked at in the first round of the timers, and every 2 s
		eventually(t, 10*time.Second, "the interfaces", func() bool { n, _ := ifaces(); return len(n) >= want })
		for end := time.Now().Add(2500 * time.Millisecond); time.Now().Before(end); time.Sleep(50 * time.Millisecond) {
			if n, w := ifaces(); len(n) != want || w != 0 || twice(n) {
				t.Fatalf("interfaces %v, %d waiting", n, w)
			}
		}
	}
	t.Run("ospf", func(t *testing.T) {
		t.Parallel()
		l := newOSPFLab(t)
		l.prep = func(o *OSPF) { o.reconf(func(c *OSPFConfig) {}) }
		o := l.router("r1", "1.1.1.1", OSPFConfig{}, labIf{seg: "s", addr: "10.0.12.1/24", cost: 10}, labIf{addr: "10.1.1.1/32", loop: true})
		check(t, 2, func() (n []string, w int) {
			o.mu.Lock()
			defer o.mu.Unlock()
			for _, i := range o.ifaces {
				n = append(n, i.ifc.Name)
			}
			return n, len(o.pending)
		})
	})
	t.Run("ospf6", func(t *testing.T) {
		t.Parallel()
		l := newOSPF6Lab(t)
		l.prep = func(o *OSPF6) { c := *o.cfg; o.reconfigure(&c) }
		o := l.router("r1", "1.1.1.1", OSPF6Config{}, labIf6{seg: "s", addr: "2001:db8:12::1/64", ll: "fe80::1"})
		check(t, 1, func() (n []string, w int) {
			o.mu.Lock()
			defer o.mu.Unlock()
			for _, i := range o.ifaces {
				n = append(n, i.ifc.Name)
			}
			return n, len(o.pending)
		})
	})
	t.Run("isis", func(t *testing.T) {
		t.Parallel()
		l := newISISNet(t)
		s := l.router(isisCfg("r1", "0001", "level-2", ISISIfaceConf{Name: "e1"}, ISISIfaceConf{Name: "lo1"}),
			isisIf{"e1", "l", "10.0.12.1/24"}, isisIf{"lo1", "", "10.1.1.1/32"}).s
		c := *s.cfg
		s.reconfigure(&c)
		l.start()
		check(t, 2, func() (n []string, w int) {
			s.mu.Lock()
			defer s.mu.Unlock()
			for _, i := range s.circuits {
				n = append(n, i.ifc.Name)
			}
			return n, len(s.pending)
		})
	})
}
