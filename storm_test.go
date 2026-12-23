package main

import (
	"errors"
	"fmt"
	"math"
	"math/rand"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestStormLevels(t *testing.T) {
	for _, x := range []struct {
		unit, in string
		v        uint64
		out      string
	}{
		{"", "50", 5000, "50.00"}, {"", "0.05", 5, "0.05"}, {"", "100.00", 10000, "100.00"}, {"", "7.5", 750, "7.50"},
		{"bps", "10m", 10_000_000, "10m"}, {"bps", "1.5m", 1_500_000, "1500k"}, {"pps", "999", 999, "999"}, {"pps", "0", 0, "0"}, {"bps", "2G", 2_000_000_000, "2g"},
	} {
		v, err := parseStormLevel(x.unit, x.in)
		if err != nil || v != x.v || stormLevelText(x.unit, v) != x.out {
			t.Errorf("%s %s: %d %v %s", x.unit, x.in, v, err, stormLevelText(x.unit, v))
		}
	}
	for _, x := range [][2]string{{"", "100.01"}, {"", "1.234"}, {"", ""}, {"", "."}, {"", "-1"}, {"bps", "m"}, {"pps", "0.5"}, {"bps", "9999g"}, {"bps", "1.k"}} {
		if v, err := parseStormLevel(x[0], x[1]); err == nil {
			t.Errorf("%q accepted as %d", x, v)
		}
	}
}

const stormTestConfig = swHead + `interface eth1
 storm-control broadcast level 1.00 0.50
 storm-control multicast level pps 100 50
 storm-control unicast level bps 1m
 storm-control action trap
!
interface eth2
 storm-control broadcast level pps 10
 storm-control action shutdown
!
errdisable recovery cause storm-control
errdisable recovery interval 60
`

func TestStormIOS(t *testing.T) {
	text := iosAgain(t, mustIOS(t, stormTestConfig))
	for _, l := range []string{" storm-control broadcast level 1.00 0.50\n", " storm-control multicast level pps 100 50\n", " storm-control unicast level bps 1m\n",
		" storm-control action shutdown\n", "errdisable recovery cause storm-control\n", "errdisable recovery interval 60\n"} {
		if !strings.Contains(text, l) {
			t.Errorf("%q is missing in\n%s", l, text)
		}
	}
	for _, bad := range []string{
		"interface eth1\n storm-control broadcast level 10 20\n",
		"interface vlan10\n storm-control broadcast level 10\n",
		"interface eth1\n channel-group 1 mode active\n storm-control broadcast level 10\n",
		"errdisable recovery interval 5\n",
	} {
		if _, err := parseIOS(swHead + bad); err == nil {
			t.Errorf("accepted: %s", bad)
		}
	}
}

type stormRig struct {
	*stormEngine
	f      *fakePorts
	down   map[string]int
	shut   map[string]bool
	enable int
}

func newStormRig(t *testing.T, conf string, ports ...string) *stormRig {
	r := &stormRig{f: newFakePorts(t, ports...), down: map[string]int{}, shut: map[string]bool{}}
	r.stormEngine = newStormEngine(r.f.open)
	r.now = func() int64 { return int64(r.f.vm.now) }
	r.speed = func(string) int { return 1000 }
	r.stormEngine.disable = func(i, _, _ string) error { r.down[i]++; r.shut[i] = true; return nil }
	r.stormEngine.enable = func(i, _ string) error { delete(r.shut, i); return nil }
	if err := r.configure(mustIOS(t, conf)); err != nil {
		t.Fatal(err)
	}
	return r
}

// offer sends n frames spread over one second and returns how many passed.
func (r *stormRig) offer(port string, frame []byte, n int) (passed int) {
	for range n {
		if _, ok, _ := r.f.run(port, false, tcFrame{b: frame, vlan: -1}); ok {
			passed++
		}
		r.f.vm.now += uint64(time.Second) / uint64(n)
	}
	return
}

func TestStormDrops(t *testing.T) {
	r := newStormRig(t, stormTestConfig, "eth1", "eth2")
	mcast := testFrame("01:00:5e:00:00:05", "02:00:00:00:00:02", 0x0800)
	if n := r.offer("eth1", mcast, 100); n != 100 {
		t.Errorf("at the limit: %d of 100 passed", n)
	}
	r.f.vm.now += uint64(time.Second)
	r.offer("eth1", mcast, 200) // the storm starts
	if n := r.offer("eth1", mcast, 80); n != 0 {
		t.Errorf("above the falling threshold %d frames passed", n)
	}
	r.tick()
	st := r.status()[1]
	if st.State != "blocking" || st.Traffic != "multicast" || st.Storms != 1 || st.Dropped < 150 {
		t.Errorf("%+v", st)
	}
	// 40 a second: the window with 40 has to end first
	r.offer("eth1", mcast, 40)
	if n := r.offer("eth1", mcast, 40); n != 40 {
		t.Errorf("after the storm %d of 40 passed", n)
	}
	if r.tick(); r.status()[1].State == "blocking" {
		t.Error("still blocking")
	}
	// control protocols pass at any rate, and other kinds are counted on their own
	r.offer("eth1", mcast, 300)
	for _, dst := range []string{"01:80:c2:00:00:00", "01:80:c2:00:00:0e", "01:00:0c:cc:cc:cc", "01:00:0c:cc:cc:cd", "02:00:00:00:00:01"} {
		if n := r.offer("eth1", testFrame(dst, "02:00:00:00:00:02", 0x88cc), 300); n != 300 {
			t.Errorf("%s: %d of 300 passed", dst, n)
		}
	}
	if n := r.offer("eth1", testFrame("01:80:c2:00:00:10", "02:00:00:00:00:02", 0x0800), 300); n == 300 {
		t.Error("01:80:c2:00:00:10 is not a control protocol")
	}
	// 1 Mb/s of 60 octets are 2083 frames
	if n := r.offer("eth1", testFrame("02:00:00:00:00:01", "02:00:00:00:00:02", 0x0800), 4000); n < 2000 || n > 2100 {
		t.Errorf("unicast: %d frames passed", n)
	}
	// 1 percent of 1 Gb/s is 1.25 MB: 20833 frames; a frame count that follows the speed
	r.speed = func(string) int { return 100 }
	r.tick()
	if n := r.offer("eth1", testFrame("ff:ff:ff:ff:ff:ff", "02:00:00:00:00:02", 0x0806), 4000); n < 2050 || n > 2100 {
		t.Errorf("broadcast on 100 Mb/s: %d frames passed", n)
	}
}

func TestStormShutdown(t *testing.T) {
	r := newStormRig(t, stormTestConfig, "eth1", "eth2")
	bcast := testFrame("ff:ff:ff:ff:ff:ff", "02:00:00:00:00:02", 0x0806)
	r.offer("eth2", bcast, 50)
	r.tick()
	r.tick()
	if r.down["eth2"] != 1 {
		t.Errorf("err-disabled %d times", r.down["eth2"])
	}
	r.recovered("eth2") // and the storm goes on
	r.offer("eth2", bcast, 50)
	if r.tick(); r.down["eth2"] != 2 {
		t.Errorf("after recovery: err-disabled %d times", r.down["eth2"])
	}
	// without "action shutdown" the port comes back
	if err := r.configure(mustIOS(t, swHead+"interface eth2\n storm-control broadcast level pps 10\n")); err != nil {
		t.Fatal(err)
	}
	if r.shut["eth2"] {
		t.Error("the port stayed down")
	}
	if got := r.f.attached(); !slices.Equal(got, []string{"eth2 bgpr_storm"}) {
		t.Errorf("programs: %v", got)
	}
	r.start()
	r.shutdown(false)
	if len(r.f.on) != 0 {
		t.Errorf("left: %v", r.f.attached())
	}
}

// TestStormRandom compares the program with the same rules in Go.
func TestStormRandom(t *testing.T) {
	rng := rand.New(rand.NewSource(2))
	for round := range 30 {
		hi := 1 + rng.Intn(50)
		lo := rng.Intn(hi + 1)
		r := newStormRig(t, fmt.Sprintf("%sinterface eth1\n storm-control unicast level pps %d %d\n", swHead, hi, lo), "eth1")
		fr := testFrame("02:00:00:00:00:01", "02:00:00:00:00:02", 0x0800)
		start, count, blocked := uint64(0), 0, false
		for i := range 2000 {
			r.f.vm.now += uint64(rng.Intn(60)) * uint64(time.Millisecond)
			if rng.Intn(200) == 0 {
				r.f.vm.now += uint64(rng.Intn(3000)) * uint64(time.Millisecond)
			}
			if age := r.f.vm.now - start; age >= stormWindow {
				if age >= 2*stormWindow {
					count = 0
				}
				if count <= lo {
					blocked = false
				}
				start, count = r.f.vm.now, 0
			}
			count++
			blocked = blocked || count > hi
			if _, ok, _ := r.f.run("eth1", false, tcFrame{b: fr, vlan: -1}); ok == blocked {
				t.Fatalf("round %d frame %d: passed %v, want %v", round, i, ok, !blocked)
			}
		}
	}
	if hi, _, _ := (&StormLevel{Rising: 10000, Falling: 10000}).perSecond(10); hi != math.MaxUint64 {
		t.Error("100 percent is a limit")
	}
}

type errDisRig struct {
	*errDisable
	t     time.Time
	at    time.Time
	f     func()
	links []string
}

func newErrDisRig() *errDisRig {
	r := &errDisRig{t: time.Unix(1e9, 0)}
	r.errDisable = newErrDisable(func(i string, up bool) error { r.links = append(r.links, fmt.Sprint(i, " ", up)); return nil })
	r.now = func() time.Time { return r.t }
	r.after = func(d time.Duration, f func()) func() { r.at, r.f = r.t.Add(d), f; return func() { r.f = nil } }
	return r
}

func (r *errDisRig) run(d time.Duration) {
	end := r.t.Add(d)
	for r.f != nil && !r.at.After(end) {
		f := r.f
		r.t, r.f = r.at, nil
		f()
	}
	r.t = end
}

func (r *errDisRig) took() string {
	s := strings.Join(r.links, ", ")
	r.links = nil
	return s
}

func TestErrDisable(t *testing.T) {
	r := newErrDisRig()
	var told []string
	r.onRecover(errStorm, func(i string) { told = append(told, i); _ = r.has(i, errStorm) })
	_ = r.disable("eth1", errStorm, "test")
	_ = r.disable("eth1", errPortSec, "test")
	if err := r.clear("eth1", errPortSec); err != nil || r.took() != "eth1 false, eth1 false" {
		t.Error("the port came up with a cause left")
	}
	r.run(time.Hour)
	if r.took() != "" {
		t.Error("recovered without being told to")
	}
	r.configure(&ErrDisableConfig{Recovery: []string{errStorm}, Interval: 60}, nil)
	r.run(0)
	if s := r.took(); s != "eth1 true" || !slices.Equal(told, []string{"eth1"}) {
		t.Errorf("recovery of an old cause: %q, told %v", s, told)
	}
	_ = r.disable("eth2", errStorm, "test")
	r.run(59 * time.Second)
	st := r.status()
	if len(st.Ports) != 1 || st.Ports[0].Recovers != 1 || !r.held()["eth2"] {
		t.Errorf("%+v", st)
	}
	r.run(time.Second)
	if s := r.took(); s != "eth2 false, eth2 true" {
		t.Error(s)
	}
	_ = r.disable("eth3", errPortSec, "test")
	r.took()
	r.configure(nil, []string{"eth3"})
	if s := r.took(); s != "" || len(r.held()) != 0 {
		t.Errorf("shutdown: links %q, held %v", s, r.held())
	}
	if err := r.clear("eth3", errPortSec); err != nil || r.took() != "" {
		t.Error("the feature brought an administratively down port up")
	}
}

type portSecFake struct {
	portSecKernel
	flushed []string
}

func (f *portSecFake) flush(set string, _ []string) error {
	f.flushed = append(f.flushed, set)
	return nil
}
func (f *portSecFake) load(string) error          { return nil }
func (f *portSecFake) remove() error              { return nil }
func (f *portSecFake) list() ([]byte, error)      { return nil, errors.New("no table") }
func (f *portSecFake) setLink(string, bool) error { return nil }

func TestPortSecurityRecovers(t *testing.T) {
	f := &portSecFake{}
	s := newPortSec(f)
	if err := s.configure(mustIOS(t, swHead+"interface eth1\n switchport mode access\n switchport port-security\n")); err != nil {
		t.Fatal(err)
	}
	s.recovered("eth1") // it was not down
	s.errdis["eth1"] = time.Now()
	s.recovered("eth1")
	if len(s.errdis) != 0 || !slices.Equal(f.flushed, []string{"s0"}) {
		t.Errorf("err-disabled %v, flushed %v", s.errdis, f.flushed)
	}
}
