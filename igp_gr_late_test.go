package main

import (
	"testing"
	"time"
)

// A kernel that answers late when the router starts: the interfaces are not open yet, and
// the restart must wait for them. It once ended at once, with nothing to wait for, and
// deleted the routes that it is there to keep.

// lateRestart checks that the restart goes on while the kernel says nothing, and ends for
// the right reason when it does. status must not be called before the instance runs.
func lateRestart(t *testing.T, k *stall, status func() *IGPGRStatus, reason string) {
	t.Helper()
	eventually(t, 20*time.Second, "the router to ask the kernel", func() bool { return k.asked.Load() > 0 })
	for end := time.Now().Add(3 * time.Second); time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
		if st := status(); !st.Restarting {
			t.Fatalf("the restart ended before the kernel told about the interfaces: %q", st.ExitReason)
		}
	}
	k.release()
	eventually(t, 30*time.Second, "restart over", func() bool { return !status().Restarting })
	if st := status(); st.ExitReason != reason {
		t.Errorf("restart ended: %q, want %q", st.ExitReason, reason)
	}
}

func TestOSPFGracefulRestartLateKernel(t *testing.T) {
	t.Parallel()
	l := newOSPFLab(t)
	r2 := l.router("r2", "2.2.2.2", OSPFConfig{}, labIf{seg: "s", addr: "10.0.0.2/24", cost: 10}, labIf{addr: "10.2.2.2/32", loop: true})
	gr := &OSPFGRConfig{Restart: true, GracePeriod: 60}
	mk := func(l *ospfLab) *OSPF {
		return l.router("r1", "3.3.3.3", OSPFConfig{GR: gr}, labIf{seg: "s", addr: "10.0.0.1/24", cost: 10}, labIf{addr: "10.1.1.1/32", loop: true})
	}
	l1, stop := grSubLab(t, l)
	r1 := mk(l1)
	ospfWantRoute(t, r2, "10.1.1.1/32", 10)
	ospfWantRoute(t, r1, "10.2.2.2/32", 10)
	r1.graceStop(gr.period(), graceReasonRestart, time.Second)
	stop()
	l1.wg.Wait()
	k := newStall(t)
	k.stick()
	l2, _ := grSubLab(t, l)
	l2.prep = func(o *OSPF) {
		o.gr.begin(&igpBoot{until: time.Now().Add(gr.period()), sweep: newIGPSweep("ospf", nil, nil)}, discardLogger())
		resolve := o.resolve
		o.resolve = func(n, a string) (*ifaceInfo, error) { k.wait(); return resolve(n, a) }
	}
	r1b := mk(l2)
	lateRestart(t, k, func() *IGPGRStatus { return r1b.Status().GR }, "adjacencies re-formed")
	ospfWantRoute(t, r1b, "10.2.2.2/32", 10)
}

func TestOSPF6GracefulRestartLateKernel(t *testing.T) {
	t.Parallel()
	l := newOSPF6Lab(t)
	r2 := l.router("r2", "2.2.2.2", OSPF6Config{},
		labIf6{seg: "s", addr: "2001:db8:12::2/64", ll: "fe80::2", cost: 10}, labIf6{addr: "2001:db8:2::2/128", loop: true})
	gr := &OSPFGRConfig{Restart: true, GracePeriod: 60}
	mk := func(l *ospf6Lab) *OSPF6 {
		return l.router("r1", "1.1.1.1", OSPF6Config{GR: gr},
			labIf6{seg: "s", addr: "2001:db8:12::1/64", ll: "fe80::1", cost: 10}, labIf6{addr: "2001:db8:1::1/128", loop: true})
	}
	l1, stop := grSubLab6(t, l)
	r1 := mk(l1)
	ospf6WantRoute(t, r2, "2001:db8:1::1/128", 10)
	ospf6WantRoute(t, r1, "2001:db8:2::2/128", 10)
	r1.graceStop(gr.period(), graceReasonRestart, time.Second)
	stop()
	l1.wg.Wait()
	k := newStall(t)
	k.stick()
	l2, _ := grSubLab6(t, l)
	l2.prep = func(o *OSPF6) {
		o.gr.begin(&igpBoot{until: time.Now().Add(gr.period()), sweep: newIGPSweep("ospf6", nil, nil)}, discardLogger())
		resolve := o.resolve
		o.resolve = func(n string) (*ifaceInfo, error) { k.wait(); return resolve(n) }
	}
	r1b := mk(l2)
	lateRestart(t, k, func() *IGPGRStatus { return r1b.Status().GR }, "adjacencies re-formed")
	ospf6WantRoute(t, r1b, "2001:db8:2::2/128", 10)
}

func TestISISGracefulRestartLateKernel(t *testing.T) {
	t.Parallel()
	g := newGRRig(t, "", true)
	k := newStall(t)
	k.stick()
	g.r2.s.graceStop(60*time.Second, 1, time.Second)
	g.stop()
	time.Sleep(300 * time.Millisecond)
	r := g.newR2(g.network)
	resolve := r.s.resolve
	r.s.resolve = func(n, a string) (*ifaceInfo, error) { k.wait(); return resolve(n, a) }
	r.s.gr.begin(&igpBoot{until: time.Now().Add(60 * time.Second), sweep: newIGPSweep("isis", nil, nil)}, discardLogger())
	go r.s.Run(g.n.ctx)
	lateRestart(t, k, func() *IGPGRStatus { return r.s.Status().GR }, "databases synchronized")
	wantRoute(t, r, "3.3.3.3/32", "10.0.23.3")
}
