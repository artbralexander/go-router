package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math"
	"math/rand"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"
)

const historyIOS = `router-id 1.1.1.1
vrf definition red
interface eth1
 vrf forwarding red
 ip address 192.0.2.1 255.255.255.0
history
 max-series 2000
 save-interval 360
 exclude interface veth*
 exclude interface eth9
`

func TestHistoryIOSRoundTrip(t *testing.T) {
	c, err := parseIOS(historyIOS)
	if err != nil {
		t.Fatal(err)
	}
	want := &HistoryConfig{MaxSeries: 2000, SaveInterval: 360, ExcludeInterfaces: []string{"veth*", "eth9"}}
	if !reflect.DeepEqual(c.History, want) {
		t.Fatalf("%+v", c.History)
	}
	text := renderIOS(c)
	c2, err := parseIOS(text)
	if err != nil || !reflect.DeepEqual(c2.History, want) {
		t.Fatalf("%v\n%s", err, text)
	}
	if c, err = parseIOS("router-id 1.1.1.1\nhistory\n"); err != nil || c.History == nil || !strings.Contains(renderIOS(c), "\nhistory\n") {
		t.Fatalf("plain history: %v", err)
	}
	if c, _ = parseIOS("router-id 1.1.1.1\n"); c.History != nil {
		t.Fatal("on by default")
	}
	for _, bad := range []HistoryConfig{{MaxSeries: 1}, {SaveInterval: 5}, {ExcludeInterfaces: []string{"["}}} {
		if bad.validate() == nil {
			t.Errorf("%+v accepted", bad)
		}
	}
	if !want.excluded("veth12") || !want.excluded("eth9") || want.excluded("eth1") {
		t.Error("patterns")
	}
}

func TestHistoryValueEncoding(t *testing.T) {
	for n := 0; n <= 2048; n++ {
		if v := histDecode(histEncode(float64(n))); v != float64(n) {
			t.Fatalf("%d comes back as %v", n, v)
		}
	}
	r := rand.New(rand.NewSource(1))
	for range 100000 {
		v := math.Exp(r.Float64()*41 - 9) // 1e-4 .. 8e13
		if got := histDecode(histEncode(v)); math.Abs(got-v)/v > 0.0005 {
			t.Fatalf("%g comes back as %g", v, got)
		}
	}
	if !math.IsNaN(histDecode(histEncode(math.NaN()))) || histDecode(histEncode(-3)) != 0 || histDecode(histEncode(1e-9)) != 0 {
		t.Error("NaN, negative or tiny")
	}
	if v := histDecode(histEncode(1e30)); v < 1e14 || math.IsInf(v, 0) {
		t.Errorf("too large: %g", v)
	}
	for c := 1024; c < 1<<16; c++ { // every code is one value
		if got := histEncode(histDecode(uint16(c))); got != uint16(c) {
			t.Fatalf("code %d comes back as %d", c, got)
		}
	}
}

var histT0 = time.Date(2026, 3, 10, 12, 0, 0, 0, time.UTC).Unix()

func histPut(st *histStore, t int64, metric, obj string, v float64) {
	st.begin(t)
	st.add([]histSample{{Key: histKey{metric, obj, ""}, Value: v}})
}

func histVals(d HistoryData, i int) string {
	var b []string
	for _, v := range d.Series[i].Avg {
		if math.IsNaN(float64(v)) {
			b = append(b, "-")
		} else {
			b = append(b, histNum(float64(v)))
		}
	}
	return strings.Join(b, " ")
}

func TestHistoryLevelsGapsAndMaximum(t *testing.T) {
	st := newHistStore(10)
	// two hours at 10 s: a value of 10, and one peak of 100; nothing from 30 to 40 min
	for s := int64(0); s < 7200; s += 10 {
		v := 10.0
		if s == 6000 {
			v = 100
		}
		if s < 1800 || s >= 2400 {
			histPut(st, histT0+s, "cpu", "", v)
		}
	}
	end := histT0 + 7200
	q := histSelect{Metrics: []string{"cpu"}}
	d := st.query(q, end-60, end, 100, 0)
	if d.Step != 10 || d.Count != 6 || histVals(d, 0) != "10 10 10 10 10 10" {
		t.Fatalf("last minute: %+v", d)
	}
	// two hours back only the minutes are kept
	d = st.query(q, histT0, end, 200, 0)
	if d.Step != 60 || d.Count != 120 {
		t.Fatalf("step %d, %d points", d.Step, d.Count)
	}
	for i, v := range d.Series[0].Avg {
		if gap := i >= 30 && i < 40; gap != math.IsNaN(float64(v)) {
			t.Fatalf("minute %d: %v", i, v)
		}
	}
	if a, m := d.Series[0].Avg[100], d.Series[0].Max[100]; math.Abs(float64(a)-25) > .1 || math.Abs(float64(m)-100) > .1 {
		t.Fatalf("the peak: average %v maximum %v", a, m)
	}
	// ten-minute steps out of minutes: the gap is one empty step
	d = st.query(q, histT0, end, 12, 600)
	if d.Step != 600 || histVals(d, 0) != "10 10 10 - 10 10 10 10 10 10 11.5 10" {
		t.Fatalf("%d: %s", d.Step, histVals(d, 0))
	}
	// the coarsest level holds the same
	d = st.query(q, end-20*86400, end, 5000, 0)
	if d.Step != 600 || d.Series[0].Avg[d.Count-1] != 10 || !math.IsNaN(float64(d.Series[0].Avg[0])) {
		t.Fatalf("month: step %d", d.Step)
	}
	// what is older than a level's span has left it
	histPut(st, end+20*86400, "cpu", "", 7)
	histPut(st, end+40*86400, "cpu", "", 7)
	d = st.query(q, histT0-86400, end+40*86400+10, 5000, 0)
	seen := 0
	for _, v := range d.Series[0].Avg {
		if !math.IsNaN(float64(v)) {
			seen++
		}
	}
	if seen != 2 {
		t.Fatalf("%d values after 40 days", seen)
	}
}

// The ring against a plain map, with random jumps of the clock both ways.
func TestHistoryAgainstModel(t *testing.T) {
	for seed := range int64(30) {
		r := rand.New(rand.NewSource(seed))
		st, model, now := newHistStore(5), map[int64]float64{}, histT0
		for range 400 {
			switch x := r.Intn(100); {
			case x < 5:
				now -= 10 * int64(1+r.Intn(300))
			case x < 10:
				now += 10 * int64(1+r.Intn(300))
			default:
				now += 10
			}
			b := now / 10
			for k := range model {
				if k >= b || k <= b-360 {
					delete(model, k)
				}
			}
			v := float64(r.Intn(1000))
			model[b] = v
			histPut(st, now, "cpu", "", v)
			// every bucket of the level, at every step
			d := st.query(histSelect{}, now-3590, now+1, 1000, 0)
			for i, v := range d.Series[0].Avg {
				want, ok := model[d.Start/10+int64(i)]
				if ok == math.IsNaN(float64(v)) || ok && float64(v) != want {
					t.Fatalf("seed %d, step %d: %v, want %v (%v)", seed, i, v, want, ok)
				}
			}
		}
	}
}

func TestHistorySeriesLimit(t *testing.T) {
	st := newHistStore(3)
	st.begin(histT0)
	key := func(n string) histSample { return histSample{Key: histKey{"rx-bps", n, ""}, Value: 1} }
	st.add([]histSample{key("a"), key("b"), key("c"), key("d")})
	if len(st.series) != 3 || !st.refused[histKey{"rx-bps", "d", ""}] {
		t.Fatalf("%d series, refused %v", len(st.series), st.refused)
	}
	// a and b go on, c is gone: after ten minutes d gets its place
	for s := int64(10); s <= 700; s += 10 {
		st.begin(histT0 + s)
		st.add([]histSample{key("a"), key("b"), key("d")})
	}
	if st.series[histKey{"rx-bps", "d", ""}] == nil || st.series[histKey{"rx-bps", "c", ""}] != nil || len(st.refused) != 0 {
		t.Fatal("the unused series was not replaced")
	}
	st.setLimit(1)
	if len(st.series) != 1 {
		t.Fatal("setLimit")
	}
	// a series nobody has seen for a month is forgotten
	st.begin(histT0 + 40*86400)
	if len(st.series) != 0 {
		t.Fatal("an old series is kept")
	}
}

func TestHistoryClock(t *testing.T) {
	at := func(s int64) time.Time { return time.Unix(histT0+s, 0) }
	sec := func(n int64) time.Duration { return time.Duration(n) * time.Second }
	var g histClock
	if !g.ok(at(0), 0, 0) || !g.ok(at(10), sec(10), histT0) {
		t.Fatal("normal")
	}
	if !g.ok(at(-300), sec(20), histT0+10) {
		t.Fatal("five minutes back is a correction")
	}
	// boot with the clock in 1970 and a saved history: wait for NTP
	g = histClock{}
	if g.ok(time.Unix(30, 0), sec(1), histT0) || g.ok(time.Unix(600, 0), sec(570), histT0) {
		t.Fatal("recorded in 1970 over what was saved")
	}
	if !g.ok(at(3600), sec(580), histT0) {
		t.Fatal("NTP has set the clock")
	}
	// it is never set: after 15 minutes the clock is what there is
	g = histClock{}
	if g.ok(time.Unix(30, 0), 0, histT0) || !g.ok(time.Unix(960, 0), sec(930), histT0) {
		t.Fatal("does not give up")
	}
	// recorded in 1970, then set: nothing worth waiting for
	g = histClock{}
	if !g.ok(time.Unix(30, 0), 0, 0) || !g.ok(at(0), sec(10), 30) {
		t.Fatal("from 1970 to now")
	}
	// a wrong date, corrected ten minutes later: nothing was lost
	g = histClock{}
	g.ok(at(0), 0, histT0-10)
	if g.ok(at(400*86400), sec(10), histT0) || g.ok(at(400*86400+600), sec(610), histT0) || !g.ok(at(620), sec(620), histT0) {
		t.Fatal("jump ahead")
	}
	// the router was off for a month: there is no jump in this run
	g = histClock{}
	if !g.ok(at(30*86400), 0, histT0) {
		t.Fatal("after a month off")
	}
}

func TestHistoryRates(t *testing.T) {
	t0 := time.Unix(histT0, 0)
	a := histCounters{at: t0, src: "kernel", rxB: 1000, txB: 2000, rxP: 10, txP: 20, errs: 5, drop: 5}
	b := histCounters{at: t0.Add(10 * time.Second), src: "kernel", rxB: 2000, txB: 4000, rxP: 20, txP: 40, errs: 15, drop: 5}
	rx, tx, rxp, txp, e, d, ok := histRates(a, b)
	if !ok || rx != 800 || tx != 1600 || rxp != 1 || txp != 2 || e != 1 || d != 0 {
		t.Fatal(rx, tx, rxp, txp, e, d, ok)
	}
	bad := map[string]func(c *histCounters){
		"counter went back":         func(c *histCounters) { c.rxB = 10 },
		"kernel to VPP":             func(c *histCounters) { c.src = "vpp" },
		"VPP did not answer":        func(c *histCounters) { c.at = t0 },
		"too far apart":             func(c *histCounters) { c.at = t0.Add(time.Minute) },
		"packets of a new device":   func(c *histCounters) { c.txP = 0 },
		"transmitted bytes go back": func(c *histCounters) { c.txB = 0 },
	}
	for name, f := range bad {
		c := b
		f(&c)
		if _, _, _, _, _, _, ok := histRates(a, c); ok {
			t.Errorf("%s: gives a rate", name)
		}
	}
}

const netDevText = `Inter-|   Receive                                                |  Transmit
 face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed
    lo:  100      1    0    0    0     0          0         0   100       1    0    0    0     0       0          0
  eth0:%d 20 1 2 0 0 0 0 5000 40 3 4 0 0 0 0
  eth1: 7 1 0 0 0 0 0 0 7 1 0 0 0 0 0 0
veth0a: 7 1 0 0 0 0 0 0 7 1 0 0 0 0 0 0
  gre0: 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0
`

func TestHistoryParseNetDev(t *testing.T) {
	m := parseNetDev(fmt.Appendf(nil, netDevText, 1234), time.Time{})
	if len(m) != 5 || m["eth0"].rxB != 1234 || m["eth0"].txB != 5000 || m["eth0"].errs != 4 || m["eth0"].drop != 6 || m["eth0"].txP != 40 {
		t.Fatalf("%+v", m)
	}
	r := rand.New(rand.NewSource(1))
	for range 2000 {
		b := fmt.Appendf(nil, netDevText, 1)
		for range 1 + r.Intn(20) {
			b[r.Intn(len(b))] = byte(r.Intn(256))
		}
		parseNetDev(b[:r.Intn(len(b))], time.Time{})
	}
}

func histTestRouter(t testing.TB, text string) *Router {
	c, err := parseIOS(text)
	if err != nil {
		t.Fatal(err)
	}
	return &Router{cfg: c, mrib: newMainRIB(nil), started: time.Now()}
}

func TestHistoryReader(t *testing.T) {
	r := histTestRouter(t, historyIOS)
	k := newHistReader(r)
	now, bytes := time.Unix(histT0, 0), 1000
	k.now = func() time.Time { return now }
	k.netdev = func() ([]byte, error) { return fmt.Appendf(nil, netDevText, bytes), nil }
	find := func(ss []histSample, metric, obj string) *histSample {
		for i := range ss {
			if ss[i].Key.Metric == metric && ss[i].Key.Object == obj {
				return &ss[i]
			}
		}
		return nil
	}
	s, _ := k.read()
	if find(s, "rx-bps", "eth0") != nil {
		t.Fatal("a rate from one reading")
	}
	if x := find(s, "routes", "default"); x == nil || x.Value != 0 {
		t.Fatalf("routes: %+v", s)
	}
	now, bytes = now.Add(10*time.Second), 2000
	s, _ = k.read()
	if x := find(s, "rx-bps", "eth0"); x == nil || x.Value != 800 {
		t.Fatalf("%+v", x)
	}
	if x := find(s, "tx-bps", "eth1"); x == nil || x.VRF != "red" || x.Value != 0 {
		t.Fatalf("vrf: %+v", x)
	}
	if find(s, "rx-bps", "veth0a") != nil || find(s, "rx-bps", "lo") != nil || find(s, "rx-bps", "gre0") != nil {
		t.Fatal("excluded interfaces are recorded")
	}
	now, bytes = now.Add(10*time.Second), 5
	if s, _ = k.read(); find(s, "rx-bps", "eth0") != nil || find(s, "rx-bps", "eth1") == nil {
		t.Fatal("a counter that went back gives a value")
	}
}

// The counters of a VPP port are VPP's, not those of its mirror in the kernel.
func TestHistoryReaderVPP(t *testing.T) {
	k := newHistReader(histTestRouter(t, "router-id 1.1.1.1\nhistory\n"))
	now, hang := time.Unix(histT0, 0), make(chan struct{})
	k.now = func() time.Time { return now }
	k.netdev = func() ([]byte, error) { return fmt.Appendf(nil, netDevText, 1), nil }
	c, stuck := vppIfCounters{RxBytes: 1000, Drops: 3}, false
	var mu sync.Mutex
	set := func(f func()) { mu.Lock(); defer mu.Unlock(); f() }
	k.vppRead = func() (v map[string]vppIfCounters, at time.Time) {
		wait := false
		set(func() { v, at, wait = map[string]vppIfCounters{"eth0": c}, now, stuck })
		if wait {
			<-hang
		}
		return v, at
	}
	step := func(limit time.Duration) float64 {
		set(func() { now = now.Add(10 * time.Second) })
		k.readVPP(limit)
		s, _ := k.read()
		for _, x := range s {
			if x.Key.Metric == "rx-bps" && x.Key.Object == "eth0" {
				return x.Value
			}
		}
		return -1
	}
	step(time.Minute)
	if set(func() { c.RxBytes = 11000 }); step(time.Minute) != 8000 {
		t.Fatal("not VPP's rate")
	}
	if set(func() { c.RxBytes = 50 }); step(time.Minute) != -1 {
		t.Fatal("a restart of VPP gives a value")
	}
	// VPP hangs: the other interfaces go on, and there is only one request outstanding
	set(func() { stuck = true })
	if step(time.Millisecond) != -1 || step(time.Millisecond) != -1 || k.vppWait == nil {
		t.Fatal("a value without an answer")
	}
	close(hang)
	set(func() { stuck = false })
	step(time.Minute)
	step(time.Minute)
	if step(time.Minute) < 0 {
		t.Fatal("not recorded again")
	}
}

func TestHistorySLAReadings(t *testing.T) {
	now := time.Unix(histT0, 0)
	tr := newTracker(t.Context(), func(string) *MainRIB { return nil })
	op := &slaOp{cfg: IPSLAConfig{ID: 7, Type: "icmp-echo", Target: "192.0.2.9"}}
	op.st = SLAStatus{ID: 7, Type: "icmp-echo", Target: "192.0.2.9", State: "active", Frequency: 60, Timeout: 1000}
	tr.mu.Lock()
	tr.slas[7] = op
	tr.mu.Unlock()
	if len(tr.histReadings(now)) != 0 {
		t.Fatal("a reading before the first probe")
	}
	tr.record(op, now, slaResult{rtt: 1500 * time.Microsecond, code: slaOK})
	tr.record(op, now, slaResult{rtt: 2500 * time.Microsecond, code: slaOK})
	tr.record(op, now, slaResult{code: slaTimeout})
	tr.record(op, now, slaResult{code: slaTimeout})
	x := tr.histReadings(now)
	if len(x) != 1 || x[0].RTT != 2 || x[0].MaxRTT != 2.5 || x[0].Loss != 50 {
		t.Fatalf("%+v", x)
	}
	if y := tr.histReadings(now.Add(50 * time.Second)); len(y) != 1 || y[0] != x[0] {
		t.Fatalf("not held between two probes: %+v", y)
	}
	if y := tr.histReadings(now.Add(5 * time.Minute)); len(y) != 0 {
		t.Fatalf("held for ever: %+v", y)
	}
	tr.record(op, now, slaResult{code: slaTimeout})
	if y := tr.histReadings(now); y[0].Loss != 100 || y[0].RTT >= 0 {
		t.Fatalf("%+v", y)
	}
	c := &Config{Tracks: []TrackConfig{{ID: 1, Type: "ip-sla", SLA: 7}}, MultiWAN: &MultiWANConfig{Uplinks: []WANUplink{{Name: "FIBRE", Track: 1}, {Name: "LTE"}}}}
	if u := slaUplinks(c); len(u) != 1 || u[7] != "FIBRE" {
		t.Fatalf("%v", u)
	}
}

// The cheap counter agrees with the count of the table that "show ip bgp" makes.
func TestHistoryPrefixCounts(t *testing.T) {
	b, s, _ := policyBGP(t, nil, NeighborConfig{})
	b.sessions[s] = struct{}{}
	for i := range 5 {
		b.addPath(s, prefixNLRI(pfx(fmt.Sprintf("10.%d.0.0/16", i))), apAttrs("10.0.0.2", 65002), nil)
	}
	b.withdrawPath(s, prefixNLRI(pfx("10.1.0.0/16")))
	if n := b.receivedCounts()[s.peer.name()]; n != 4 {
		t.Fatalf("%d prefixes", n)
	}
}

func histFilled(series int) *histStore {
	st := newHistStore(series)
	r := rand.New(rand.NewSource(3))
	for s := int64(0); s < 5400; s += 10 {
		var x []histSample
		for i := range series {
			x = append(x, histSample{Key: histKey{"rx-bps", fmt.Sprintf("eth%d", i), ""}, Label: "port", VRF: "red", Value: r.Float64() * 1e9})
		}
		st.begin(histT0 + s)
		st.add(x)
	}
	st.event(histEvent{Time: histT0 + 100, Kind: "link", Object: "eth0", VRF: "red", Up: true, Text: "Interface eth0 is up"})
	return st
}

func TestHistoryFile(t *testing.T) {
	st := histFilled(4)
	path := filepath.Join(t.TempDir(), "sub", "history.db")
	n, err := st.save(path)
	if err != nil || n == 0 {
		t.Fatal(n, err)
	}
	got, err := loadHistory(path, 4)
	if err != nil {
		t.Fatal(err)
	}
	q := func(st *histStore, back int64) string {
		b, _ := json.Marshal(st.query(histSelect{}, st.time-back, st.time+10, 5000, 0))
		return string(b)
	}
	for _, back := range []int64{3500, 80000, 2000000} {
		if q(st, back) != q(got, back) {
			t.Fatalf("%d s back: what was read differs from what was written", back)
		}
	}
	if got, err = loadHistory(path, 2); err != nil || len(got.series) != 2 {
		t.Fatalf("limit: %v", err)
	}
	// recording goes on after a restart, with a gap between
	histPut(got, histT0+5420, "rx-bps", "eth0", 5)
	d := got.query(histSelect{Object: "eth0"}, histT0+5380, histT0+5430, 1000, 0)
	if v := histVals(d, 0); !strings.HasSuffix(v, " - - 5") || strings.HasPrefix(v, "-") {
		t.Fatalf("after a restart: %s", v)
	}
	// a damaged file is refused, or reads as what was written (a flipped bit in the
	// padding of the compressed stream), never as something else
	var b bytes.Buffer
	one := histFilled(1)
	_ = one.encode(&b)
	r := rand.New(rand.NewSource(5))
	for i := range 300 {
		x := bytes.Clone(b.Bytes())
		if i%3 == 0 {
			x = x[:r.Intn(len(x))]
		} else {
			x[r.Intn(len(x))] ^= byte(1 + r.Intn(255))
		}
		if y, err := decodeHistory(bytes.NewReader(x), 10); err == nil && q(y, 80000) != q(one, 80000) {
			t.Fatalf("damaged file %d read as something else", i)
		}
	}
	if _, err := decodeHistory(strings.NewReader("no such thing"), 10); err == nil {
		t.Fatal("text accepted")
	}
}

func histTestEngine(t *testing.T, c *HistoryConfig) {
	t.Helper()
	old := historyFile
	historyFile = filepath.Join(t.TempDir(), "history.db")
	history.configure(c)
	t.Cleanup(func() { history.configure(nil); historyFile = old })
}

func TestHistoryEngineRestartAndClear(t *testing.T) {
	c := &HistoryConfig{SaveInterval: 60}
	histTestEngine(t, c)
	var clk histClock
	at := time.Unix(histT0+5, 0)
	sample := []histSample{{Key: histKey{"cpu", "", ""}, Value: 12}}
	history.load()
	history.record(&clk, at, 0, sample, nil, true)
	history.save()
	history.configure(nil) // "no history": the memory is free, the file stays
	if s := history.status(); s.Configured || s.Series != 0 {
		t.Fatalf("%+v", s)
	}
	history.configure(c)
	history.load()
	if s := history.status(); s.Series != 1 || s.Newest != histT0 || s.SavedBytes == 0 || s.Oldest != histT0 {
		t.Fatalf("not loaded: %+v", s)
	}
	// the clock is in 1970 after the restart: nothing recorded, nothing lost
	clk = histClock{}
	history.record(&clk, time.Unix(100, 0), 0, sample, nil, true)
	if s := history.status(); !s.ClockHeld || s.Newest != histT0 {
		t.Fatalf("%+v", s)
	}
	history.record(&clk, at.Add(time.Hour), 10*time.Second, sample, []histEvent{{Time: histT0 + 3600, Kind: "link", Object: "eth0", Text: "Interface eth0 is down"}}, false)
	if s := history.status(); s.ClockHeld || s.Newest != histT0+3600 {
		t.Fatalf("%+v", s)
	}
	// five minutes back: marked, and what was recorded in them goes
	history.record(&clk, at.Add(55*time.Minute), 20*time.Second, sample, nil, false)
	d, err := history.data(url.Values{"group": {"events"}, "range": {"2h"}}, at.Add(time.Hour))
	if err != nil || len(d.Events) != 2 || d.Events[0].Kind != "start" || d.Events[1].Kind != "clock" {
		t.Fatalf("%v %+v", err, d.Events)
	}
	if err := history.clear(); err != nil || history.status().Series != 0 {
		t.Fatal("clear")
	}
	if _, err := loadHistory(historyFile, 10); err == nil {
		t.Fatal("the file is still there")
	}
}

// A save that waits while the history is cleared must not write the old one back.
func TestHistoryClearDuringSave(t *testing.T) {
	histTestEngine(t, &HistoryConfig{SaveInterval: 60})
	var clk histClock
	history.record(&clk, time.Unix(histT0+5, 0), 0, []histSample{{Key: histKey{"cpu", "", ""}, Value: 12}}, nil, true)
	history.saving.Lock() // clear() is at work
	done := make(chan struct{})
	go func() { history.save(); close(done) }()
	time.Sleep(20 * time.Millisecond)
	history.mu.Lock()
	history.st = newHistStore(10)
	history.mu.Unlock()
	history.saving.Unlock()
	<-done
	if _, err := os.Stat(historyFile); err == nil {
		t.Fatal("the cleared history was written")
	}
}

func histServer(t *testing.T) *httptest.Server {
	mux := http.NewServeMux()
	registerHistoryAPI(mux)
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

func TestHistoryAPI(t *testing.T) {
	srv := histServer(t)
	get := func(path string) (int, string) { return webReq(t, "GET", srv.URL+path, "", false, false) }
	if code, _ := get("/api/history/data?metric=cpu"); code != 404 {
		t.Fatalf("not configured: %d", code)
	}
	histTestEngine(t, &HistoryConfig{})
	st, _ := history.store()
	now := time.Now().Unix()
	st.begin(now - 20)
	st.add([]histSample{{Key: histKey{"rx-bps", "eth0", ""}, VRF: "red", Value: 5}, {Key: histKey{"rx-bps", "eth1", ""}, Value: 6},
		{Key: histKey{"bgp-up", "192.0.2.1", "red"}, Value: 1}})
	st.event(histEvent{Time: now - 20, Kind: "link", Object: "eth0", VRF: "red", Text: "x"})
	st.event(histEvent{Time: now - 20, Kind: "bgp", Object: "192.0.2.1", VRF: "red", Text: "y"})
	for _, x := range []struct {
		q              string
		series, events int
	}{
		{"metric=rx-bps", 2, 1}, {"metric=rx-bps&vrf=red", 1, 1}, {"interface=eth1", 1, 0}, {"group=bgp", 1, 1}, {"vrf=default", 1, 0},
		{"", 3, 2}, {"group=system", 0, 0}, {"metric=rx-bps&object=eth0", 1, 1}, {"group=events", 0, 2},
	} {
		code, body := get("/api/history/data?" + x.q)
		var d HistoryData
		if err := json.Unmarshal([]byte(body), &d); code != 200 || err != nil || len(d.Series) != x.series || len(d.Events) != x.events {
			t.Errorf("%s: %d %v %.300s", x.q, code, err, body)
		}
	}
	for _, q := range []string{"metric=nope", "from=9&to=5", "points=0", "points=x", "range=5", "range=0h", "to=-1", "step=-1"} {
		if code, _ := get("/api/history/data?" + q); code != 400 {
			t.Errorf("%s: %d", q, code)
		}
	}
	// an endless range is answered in bounded time and size
	if code, body := get("/api/history/data?from=0&points=5000"); code != 200 || len(body) > 1<<20 {
		t.Errorf("from 0: %d, %d bytes", code, len(body))
	}
	if code, body := get("/api/history/series?group=interface"); code != 200 || strings.Count(body, `"rx-bps"`) != 2 {
		t.Errorf("series: %s", body)
	}
	if code, _ := webReq(t, "POST", srv.URL+"/api/history/clear", "", false, true); code != 403 {
		t.Errorf("clear from the network: %d", code)
	}
}

func TestHistoryGraphText(t *testing.T) {
	nan := histValue(math.NaN())
	d := HistoryData{Start: histT0, Step: 60, Count: 12}
	s := HistoryDataSeries{HistorySeriesInfo: HistorySeriesInfo{Metric: "rx-bps", Unit: "bit/s", Object: "eth0", Group: "interface"},
		Avg: []histValue{0, 1e6, 2e6, 3e6, 4e6, 5e6, 5e6, nan, nan, 5e6, 0, 1e6}, Max: []histValue{0, 1e6, 2e6, 8e6, 4e6, 5e6, 5e6, nan, nan, 5e6, 0, 1e6}}
	out := &strings.Builder{}
	histGraph(out, "eth0", d, s)
	t.Log("\n" + out.String())
	wantLines(t, out.String(), "8 M |   *", "|   * ##  #", "| ######..# #", "last 1 Mbit/s, average 2.6 Mbit/s, lowest 0 bit/s, maximum 8 Mbit/s", "1 column = 1 min")
	s.Unit, s.Avg = "up", []histValue{1, 1, 0.5, 0, nan, 1}
	out.Reset()
	histGraph(out, "peer", HistoryData{Start: histT0, Step: 60, Count: 6}, s)
	wantLines(t, out.String(), "up |##/_.#", "up 70% of the time")
	for v, want := range map[float64]string{0: "0 bit/s", 999: "999 bit/s", 1234: "1.23 kbit/s", 45.6e6: "45.6 Mbit/s", 0.1: "0.1 bit/s", 999.8e3: "1 Mbit/s", 5.0012e6: "5 Mbit/s", 9.87e9: "9.87 Gbit/s"} {
		if got := histSI(v, "bit/s"); got != want {
			t.Errorf("%v: %q, want %q", v, got, want)
		}
	}
	for v, want := range map[float64]float64{0: 1, 1: 1, 1.1: 1.5, 7e6: 8e6, 9.5: 10, 0.03: 0.03} {
		if got := histNiceTop(v, "ms"); math.Abs(got-want) > want*1e-9 {
			t.Errorf("top of %v: %v", v, got)
		}
	}
}

func TestCLIHistory(t *testing.T) {
	histTestEngine(t, &HistoryConfig{SaveInterval: 60})
	st, _ := history.store()
	now := time.Now().Unix()
	for s := now - 1800; s < now; s += 10 {
		st.begin(s)
		st.add([]histSample{{Key: histKey{"cpu", "", ""}, Value: 40}, {Key: histKey{"rx-bps", "eth0", ""}, Value: 5e6, Label: "to the lab"}, {Key: histKey{"tx-bps", "eth0", ""}, Value: 1e6},
			{Key: histKey{"bgp-up", "192.0.2.1", "red"}, Value: 1}, {Key: histKey{"bgp-prefixes", "192.0.2.1", "red"}, Value: 100}, {Key: histKey{"sla-rtt", "7", ""}, Value: 3.2}})
	}
	st.event(histEvent{Time: now - 600, Kind: "bgp", Object: "192.0.2.1", VRF: "red", Text: "BGP neighbor 192.0.2.1 in vrf red went down and up"})
	srv := histServer(t)
	out := &strings.Builder{}
	c := &cliCtx{api: strings.TrimPrefix(srv.URL, "http://"), out: out, host: "r1"}
	for cmd, want := range map[string][]string{
		"show history":                         {"Recording 6 series (0.1 MB of memory), at most 1000 (24.3 MB)", "one value every 10 min for 31 d", "Saved to disk every 60 minutes, last never", "sla-rtt"},
		"show history cpu":                     {"CPU use, last 1h", "100 |", "last 40 %, average 40 %"},
		"show history interface eth0":          {": Input rate (to the lab), last 1h", ": Output rate", "average 5 Mbit/s"},
		"show history interface eth0 packets":  {"Nothing recorded"},
		"show history bgp vrf red last 2h":     {"192.0.2.1: BGP session established, vrf red, last 2h", "up 100% of the time", "went down and up"},
		"show history bgp 192.0.2.1 last 30m":  {"Prefixes received", "last 100 prefixes"},
		"show history ip-sla 7":                {"7: Round trip time", "3.2 ms"},
		"show history events":                  {"went down and up"},
		"show history series":                  {"bgp-prefixes", "to the lab"},
		"show processes cpu history":           {"CPU% per 10 s (last 10 minutes)", "CPU% per 1 min (last 60 minutes)", "CPU% per 1 h (last 72 hours)"},
		"show history interface eth0 last 10m": {"1 column = 10 s"},
	} {
		text := cliRun(t, c, out, cmd)
		wantLines(t, text, want...)
		if cmd == "show history interface eth0" {
			t.Log("\n" + text)
		}
	}
	history.configure(nil)
	wantLines(t, cliRun(t, c, out, "show history"), "not configured")
}

// The unit on a running router: configured, changed and removed.
func TestHistoryUnit(t *testing.T) {
	e := newE2ERig(t, "router-id 1.1.1.1\n")
	e.r.st, e.r.ctx = newUnitState(), t.Context()
	histTestEngine(t, nil)
	u := e.r.historyUnit()
	c, _ := parseIOS(historyIOS)
	if u.spec(&Config{}) != nil || u.spec(c) == nil {
		t.Fatal("spec")
	}
	if err := u.start(c); err != nil || !history.status().Configured {
		t.Fatal(err)
	}
	c2, _ := parseIOS("router-id 1.1.1.1\nhistory\n max-series 60\n")
	if err := u.update(c, c2); err != nil || history.status().MaxSeries != 60 {
		t.Fatal(err)
	}
	e.r.stopUnit("history")
	if history.status().Configured {
		t.Fatal("still recording")
	}
}

// What docs/monitoring.md says about memory and CPU: 100 interfaces and what goes with them.
func BenchmarkHistoryRecord(b *testing.B) {
	r := histTestRouter(b, "router-id 1.1.1.1\nhistory\n")
	k := newHistReader(r)
	now, n := time.Unix(histT0, 0), 0
	k.now = func() time.Time { return now }
	k.netdev = func() ([]byte, error) {
		var x bytes.Buffer
		for i := range 100 {
			fmt.Fprintf(&x, "eth%d: %d %d 0 0 0 0 0 0 %d %d 0 0 0 0 0 0\n", i, n*1e6, n*1000, n*2e6, n*2000)
		}
		return x.Bytes(), nil
	}
	st := newHistStore(1000)
	b.ReportAllocs()
	for b.Loop() {
		n++
		now = now.Add(10 * time.Second)
		s, _ := k.read()
		st.begin(now.Unix())
		st.add(s)
	}
	b.ReportMetric(float64(len(st.series)*histSeriesBytes)/1e6, "MB")
	b.ReportMetric(float64(len(st.series)), "series")
}

func BenchmarkHistorySave(b *testing.B) {
	st := histFilled(600)
	for b.Loop() {
		var x bytes.Buffer
		if err := st.encode(&x); err != nil {
			b.Fatal(err)
		}
		b.ReportMetric(float64(x.Len())/1e6, "MB")
	}
}

func BenchmarkHistoryQuery(b *testing.B) {
	st := histFilled(100)
	for b.Loop() {
		st.query(histSelect{Object: "eth5"}, st.time-31*86400, st.time, 400, 0)
	}
}
