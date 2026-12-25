package main

import (
	"testing"
	"time"
)

// A restart is not over while the kernel has not told yet which interfaces there are: the sweep
// would delete every route that the stop has kept.

func lateBoot() *igpBoot {
	return &igpBoot{until: time.Now().Add(time.Minute), sweep: newIGPSweep("isis", nil, nil)}
}

func restartWaits(t *testing.T, k *stall, restarting func() bool) {
	t.Helper()
	time.Sleep(1500 * time.Millisecond) // a few ticks
	if k.asked.Load() == 0 {
		t.Fatal("nobody asked the stuck kernel")
	}
	if !restarting() {
		t.Error("the restart ended before the interfaces were there")
	}
	k.release()
}

func TestISISRestartWaitsForStuckKernel(t *testing.T) {
	t.Parallel()
	k := newStall(t)
	k.stick()
	g := &grRig{n: newISISNet(t)}
	r := g.n.router(isisCfg("r1", "0000.0000.0001", "level-1-2", fastIf("eth0")), isisIf{"eth0", "l12", "10.0.12.1/24"})
	resolve := r.s.resolve
	r.s.resolve = func(n, a string) (*ifaceInfo, error) { k.wait(); return resolve(n, a) }
	r.s.gr.begin(lateBoot(), discardLogger())
	go r.s.Run(g.n.ctx)
	restartWaits(t, k, func() bool { return r.s.Status().GR.Restarting })
	r2 := g.n.router(isisCfg("r2", "0000.0000.0002", "level-1-2", fastIf("eth0")), isisIf{"eth0", "l12", "10.0.12.2/24"})
	go r2.s.Run(g.n.ctx)
	eventually(t, 40*time.Second, "the restart to end", func() bool {
		st := r.s.Status().GR
		return !st.Restarting && st.ExitReason == "databases synchronized"
	})
}

func TestOSPFRestartWaitsForStuckKernel(t *testing.T) {
	t.Parallel()
	k := newStall(t)
	k.stick()
	l := newOSPFLab(t)
	l.prep = func(o *OSPF) {
		resolve := o.resolve
		o.resolve = func(n, a string) (*ifaceInfo, error) { k.wait(); return resolve(n, a) }
		o.gr.begin(lateBoot(), discardLogger())
	}
	r := l.router("r1", "1.1.1.1", OSPFConfig{}, labIf{seg: "s", addr: "10.0.12.1/24", cost: 10})
	l.prep = nil
	restartWaits(t, k, func() bool { r.mu.Lock(); defer r.mu.Unlock(); return r.gr.restarting })
	l.router("r2", "2.2.2.2", OSPFConfig{}, labIf{seg: "s", addr: "10.0.12.2/24", cost: 10})
	eventually(t, 40*time.Second, "the restart to end", func() bool { r.mu.Lock(); defer r.mu.Unlock(); return !r.gr.restarting })
}

func TestOSPF6RestartWaitsForStuckKernel(t *testing.T) {
	t.Parallel()
	k := newStall(t)
	k.stick()
	l := newOSPF6Lab(t)
	l.prep = func(o *OSPF6) {
		resolve := o.resolve
		o.resolve = func(n string) (*ifaceInfo, error) { k.wait(); return resolve(n) }
		o.gr.begin(lateBoot(), discardLogger())
	}
	r := l.router("r1", "1.1.1.1", OSPF6Config{}, labIf6{seg: "s", addr: "2001:db8:12::1/64", ll: "fe80::1", cost: 10})
	l.prep = nil
	restartWaits(t, k, func() bool { r.mu.Lock(); defer r.mu.Unlock(); return r.gr.restarting })
	l.router("r2", "2.2.2.2", OSPF6Config{}, labIf6{seg: "s", addr: "2001:db8:12::2/64", ll: "fe80::2", cost: 10})
	eventually(t, 40*time.Second, "the restart to end", func() bool { r.mu.Lock(); defer r.mu.Unlock(); return !r.gr.restarting })
}
