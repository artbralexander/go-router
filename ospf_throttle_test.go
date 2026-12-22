package main

import (
	"fmt"
	"net/netip"
	"testing"
	"time"
)

// The back-off itself: continuous events run at START, then HOLD, 2*HOLD, ... MAX
// apart; after twice MAX without a run it starts again at START.
func TestOSPFThrottleBackoff(t *testing.T) {
	tt := &OSPFThrottleTimers{Start: 50, Hold: 200, Max: 800}
	var th ospfThrottler
	t0 := time.Unix(1000, 0)
	now := t0
	var runs []time.Duration
	// an event every 10 ms for 4 s
	for now.Before(t0.Add(4 * time.Second)) {
		if th.spfReady(tt, now) {
			th.spfRan(tt, now)
			runs = append(runs, now.Sub(t0))
		}
		now = now.Add(10 * time.Millisecond)
	}
	want := []time.Duration{50, 250, 650, 1450, 2250, 3050, 3850}
	if len(runs) != len(want) {
		t.Fatalf("runs at %v, want %v ms", runs, want)
	}
	for i, w := range want {
		if runs[i] != w*time.Millisecond {
			t.Fatalf("run %d at %v, want %v ms (all: %v)", i, runs[i], w, runs)
		}
	}
	// the last events are pending until MAX after the last run
	if th.spfReady(tt, t0.Add(4649*time.Millisecond)) || !th.spfReady(tt, t0.Add(4650*time.Millisecond)) {
		t.Fatalf("pending SPF due at %v", th.spfDue.Sub(t0))
	}
	th.spfRan(tt, t0.Add(4650*time.Millisecond))
	// quiet for twice MAX: the next event waits only START, and the hold is HOLD again
	now = t0.Add(4650*time.Millisecond + 1600*time.Millisecond)
	if th.spfReady(tt, now) {
		t.Fatal("ran without the start delay")
	}
	if !th.spfReady(tt, now.Add(50*time.Millisecond)) {
		t.Fatal("not ready after the start delay")
	}
	th.spfRan(tt, now.Add(50*time.Millisecond))
	if th.spf.wait != 200*time.Millisecond {
		t.Fatalf("hold after reset %v", th.spf.wait)
	}
	// just under twice MAX: no reset, the wait doubles
	now = now.Add(50*time.Millisecond + 1500*time.Millisecond)
	th.spfReady(tt, now)
	if d := th.spfDue.Sub(now); d != 50*time.Millisecond {
		t.Fatalf("due in %v", d)
	}
	th.spfRan(tt, th.spfDue)
	if th.spf.wait != 400*time.Millisecond {
		t.Fatalf("hold did not double: %v", th.spf.wait)
	}

	// LSAs: per LSA, HOLD then doubling to MAX; others are not affected
	lt := &OSPFThrottleTimers{Start: 0, Hold: 100, Max: 300}
	var lth ospfThrottler
	k1, k2 := lsaKey{Type: lsaRouter, ID: 1}, lsaKey{Type: lsaRouter, ID: 2}
	now = t0
	last := time.Time{}
	var gens []time.Duration
	for now.Before(t0.Add(time.Second)) {
		if last.IsZero() || lth.lsaAllowed(lt, k1, last, now) {
			lth.lsaOriginated(lt, k1, now)
			last = now
			gens = append(gens, now.Sub(t0))
		}
		now = now.Add(5 * time.Millisecond)
	}
	if fmt.Sprint(gens) != "[0s 100ms 300ms 600ms 900ms]" {
		t.Errorf("LSA generations at %v", gens)
	}
	if !lth.lsaAllowed(lt, k2, t0, t0.Add(time.Millisecond)) {
		t.Error("another LSA was throttled")
	}
	// without LSA throttling: MinLSInterval, as before
	if (&ospfThrottler{}).lsaAllowed(nil, k1, t0, t0.Add(minLSInterval-time.Millisecond)) {
		t.Error("MinLSInterval not applied")
	}
}

func TestOSPFThrottleIOS(t *testing.T) {
	text := "router-id 1.1.1.1\nrouter ospf 1\n timers throttle spf 50 200 5000\n timers throttle lsa 0 100 2000\n timers lsa arrival 80\n!\n" +
		"ipv6 router ospf 1\n timers throttle spf 10 100 1000\n!\n"
	c, err := parseIOS(text)
	if err != nil {
		t.Fatal(err)
	}
	if s := c.OSPF.SPFThrottle; s == nil || *s != (OSPFThrottleTimers{50, 200, 5000}) || *c.OSPF.LSAThrottle != (OSPFThrottleTimers{0, 100, 2000}) || *c.OSPF.LSAArrival != 80 {
		t.Fatalf("%+v", c.OSPF.IGPOptions)
	}
	if s := c.OSPF6.SPFThrottle; s == nil || s.Max != 1000 {
		t.Fatalf("ospf6 %+v", c.OSPF6.IGPOptions)
	}
	out := renderIOS(c)
	wantLines(t, out, " timers throttle spf 50 200 5000", " timers throttle lsa 0 100 2000", " timers lsa arrival 80", " timers throttle spf 10 100 1000")
	back, err := parseIOS(out)
	if err != nil {
		t.Fatal(err)
	}
	if renderIOS(back) != out {
		t.Error("round trip differs")
	}
	for _, bad := range []string{"timers throttle spf 50 2000 1000", "timers throttle lsa 0 0 700000", "timers lsa arrival 600001"} {
		if _, err := parseIOS("router-id 1.1.1.1\nrouter ospf 1\n " + bad + "\n!\n"); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	if _, err := parseConfig([]byte(`{"router_id":"1.1.1.1","ospf":{"area":"0.0.0.0","timers_throttle_spf":{"start":1,"hold":5,"max":2}}}`)); err == nil {
		t.Error("JSON hold > max accepted")
	}
}

// spfRuns follows an instance's SPF runs: it polls until stop and returns the
// times of the runs it saw.
// throttleWatch records when a throttled action ran, until n runs were seen, while the
// caller keeps wanting it. How late a run comes depends on how busy the machine is, so
// the times have no upper limit; what must hold on any machine is checked instead: no
// run comes before the back-off allows it (replayed through backoff, which
// TestOSPFThrottleBackoff checks with a clock of its own), and whatever is pending has the
// right deadline and a wake-up timer armed for it.
func throttleWatch(t *testing.T, tt *OSPFThrottleTimers, n int, look func() (last, due, timerAt time.Time)) (gaps []time.Duration) {
	t.Helper()
	var b backoff
	start := time.Now()
	for time.Since(start) < 60*time.Second {
		last, due, timerAt := look()
		switch {
		case b.last.IsZero(): // the run before the churn
			b.ran(tt, last)
		case !last.Equal(b.last):
			if at := b.last.Add(b.wait); !b.quiet(tt, last) && last.Before(at) {
				t.Errorf("run %d came %v after the previous, %v too early (gaps before it %v)", len(gaps)+1, last.Sub(b.last), at.Sub(last), gaps)
			}
			gaps = append(gaps, last.Sub(b.last))
			b.ran(tt, last)
			if len(gaps) == n {
				return gaps
			}
		}
		if limit := last.Add(ms(tt.Max)); !due.IsZero() && time.Since(last) < ms(tt.Max) && due.After(limit) {
			t.Errorf("the pending run is due %v after the last, the maximum is %v", due.Sub(last), ms(tt.Max))
		}
		if !due.IsZero() && (timerAt.IsZero() || timerAt.After(due)) && time.Now().Before(due) {
			t.Errorf("a run is due at %v, but the timer is set for %v", due, timerAt)
		}
		time.Sleep(2 * time.Millisecond)
	}
	t.Fatalf("%d runs in a minute, want %d: %v", len(gaps), n, gaps)
	return nil
}

// In a running lab: R1 redistributes a new static route every 20 ms. Without
// throttling R2 would run SPF on every 50 ms tick; with "timers throttle spf 20
// 300 1200" the runs back off to 300, 600 and 1200 ms apart, and the last change
// is still in R2's table soon after the churn stops.
func TestOSPFThrottleSPFLab(t *testing.T) {
	t.Parallel()
	l := newOSPFLab(t)
	r1 := l.router("r1", "1.1.1.1", OSPFConfig{Redistribute: []string{"static"}}, labIf{seg: "s12", addr: "10.0.12.1/24", cost: 10})
	cfg2 := OSPFConfig{}
	cfg2.SPFThrottle = &OSPFThrottleTimers{Start: 20, Hold: 300, Max: 1200}
	r2 := l.router("r2", "2.2.2.2", cfg2, labIf{seg: "s12", addr: "10.0.12.2/24", cost: 10})
	addStatic(r1, "172.16.0.0/16")
	ospfWantRoute(t, r2, "172.16.0.0/16", 0)
	time.Sleep(2500 * time.Millisecond) // quiet for twice MAX: the back-off starts over

	stop, done := make(chan struct{}), make(chan struct{})
	lastNet := 0
	go func() {
		defer close(done)
		for i := 0; ; i++ {
			lastNet = i % 250
			r1.mrib.Set(&Route{Prefix: netip.MustParsePrefix(fmt.Sprintf("172.17.%d.0/24", lastNet)), NextHop: ip("192.0.2.1"), Proto: "static", Distance: 1 + uint8(i/250)})
			select {
			case <-stop:
				return
			case <-time.After(20 * time.Millisecond):
			}
		}
	}()
	runs := throttleWatch(t, cfg2.SPFThrottle, 5, func() (time.Time, time.Time, time.Time) {
		r2.mu.Lock()
		defer r2.mu.Unlock()
		return r2.thr.lastRun, r2.thr.spfDue, r2.thr.timerAt
	})
	close(stop)
	<-done
	ospfWantRoute(t, r2, fmt.Sprintf("172.17.%d.0/24", lastNet), 0)
	st := r2.Status().SPF
	if st == nil || st.Throttle == nil || st.Runs < len(runs) {
		t.Errorf("status %+v", st)
	}

	// removing the command goes back to the tick at once
	r2.mu.Lock()
	cfg2 = *r2.cfg
	r2.mu.Unlock()
	cfg2.SPFThrottle = nil
	r2.reconfigure(&cfg2)
	r1.mrib.Set(&Route{Prefix: netip.MustParsePrefix("172.18.0.0/24"), NextHop: ip("192.0.2.1"), Proto: "static", Distance: 1})
	ospfWantRoute(t, r2, "172.18.0.0/24", 0)
}

// LSA throttling: R1's external LSA for one prefix changes every 10 ms (its
// metric); with "timers throttle lsa 0 100 400" R1 originates it 100, 200, 400 ms
// apart and finally with the last metric.
func TestOSPFThrottleLSALab(t *testing.T) {
	t.Parallel()
	l := newOSPFLab(t)
	cfg1 := OSPFConfig{Redistribute: []string{"static"}}
	cfg1.LSAThrottle = &OSPFThrottleTimers{Start: 0, Hold: 100, Max: 400}
	r1 := l.router("r1", "1.1.1.1", cfg1, labIf{seg: "s12", addr: "10.0.12.1/24", cost: 10})
	r2 := l.router("r2", "2.2.2.2", OSPFConfig{}, labIf{seg: "s12", addr: "10.0.12.2/24", cost: 10})
	addStatic(r1, "172.16.0.0/16")
	ospfWantRoute(t, r2, "172.16.0.0/16", 0)
	time.Sleep(time.Second) // quiet: the back-off starts over

	k := lsaKey{lsaExternal, addrToU32(netip.MustParseAddr("172.16.0.0")), addrToU32(netip.MustParseAddr("1.1.1.1")), 0}
	r1.mu.Lock()
	base := *r1.cfg
	r1.mu.Unlock()
	stop, done := make(chan struct{}), make(chan struct{})
	metric := func(m uint32) {
		c := base
		c.RedistOptions = map[string]IGPRedist{"static": {Metric: &m}}
		r1.reconfigure(&c)
	}
	go func() {
		defer close(done)
		for i := uint32(1); ; i++ {
			metric(1000 + i)
			select {
			case <-stop:
				metric(999) // the last change
				return
			case <-time.After(10 * time.Millisecond):
			}
		}
	}()
	throttleWatch(t, base.LSAThrottle, 5, func() (time.Time, time.Time, time.Time) {
		r1.mu.Lock()
		defer r1.mu.Unlock()
		return r1.lastOrig[k], r1.thr.origDue, r1.thr.timerAt
	})
	close(stop)
	<-done
	eventually(t, 10*time.Second, "metric 999 at R2", func() bool {
		r, ok := r2.route("172.16.0.0/16")
		return ok && r.Metric == 999
	})
}

// OSPFv3 takes the same commands: under churn from R1, R2 runs SPF a few times
// with the back-off, and still ends with every route.
func TestOSPF6ThrottleSPFLab(t *testing.T) {
	t.Parallel()
	l := newOSPF6Lab(t)
	r1 := l.router("r1", "1.1.1.1", OSPF6Config{Redistribute: []string{"static"}}, labIf6{seg: "a", addr: "2001:db8:a::1/64", ll: "fe80::a1", cost: 10}, labIf6{addr: "2001:db8:99::1/128", loop: true})
	cfg2 := OSPF6Config{}
	cfg2.SPFThrottle = &OSPFThrottleTimers{Start: 20, Hold: 400, Max: 1600}
	cfg2.LSAThrottle = &OSPFThrottleTimers{Start: 10, Hold: 100, Max: 400}
	r2 := l.router("r2", "2.2.2.2", cfg2, labIf6{seg: "a", addr: "2001:db8:a::2/64", ll: "fe80::a2", cost: 10})
	testConnected(r1.mrib, "2001:db8:ff::/64")
	ospf6WantRoute(t, r2, "2001:db8:99::1/128", 0)
	time.Sleep(3500 * time.Millisecond) // quiet: the back-off starts over
	r2.mu.Lock()
	before := r2.thr.runs
	r2.mu.Unlock()
	for i := 0; i < 100; i++ { // 2 s of churn
		r1.mrib.Set(&Route{Prefix: netip.MustParsePrefix(fmt.Sprintf("2001:db8:1:%x::/64", i)), NextHop: ip("2001:db8:ff::1"), Proto: "static", Distance: 1})
		time.Sleep(20 * time.Millisecond)
	}
	r2.mu.Lock()
	n := r2.thr.runs - before
	r2.mu.Unlock()
	if n < 2 || n > 5 { // 20 ms, +400, +800 (and perhaps +1600): not one per tick
		t.Errorf("%d SPF runs during 2 s of churn", n)
	}
	ospf6WantRoute(t, r2, "2001:db8:1:63::/64", 0)
}
