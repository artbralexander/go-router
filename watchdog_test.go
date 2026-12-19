package main

import (
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type fakeWD struct {
	mu      sync.Mutex
	kicks   int
	tmo     int
	magic   bool
	closed  bool
	setErr  error
	keepErr error
}

func (f *fakeWD) keepalive() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.keepErr != nil {
		return f.keepErr
	}
	f.kicks++
	return nil
}
func (f *fakeWD) setTimeout(s int) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.setErr != nil {
		return 0, f.setErr
	}
	f.tmo = s
	return s, nil
}
func (f *fakeWD) timeout() (int, error) { f.mu.Lock(); defer f.mu.Unlock(); return f.tmo, nil }
func (f *fakeWD) identity() string      { return "Software Watchdog" }
func (f *fakeWD) magicClose() error     { f.mu.Lock(); defer f.mu.Unlock(); f.magic, f.closed = true, true; return nil }
func (f *fakeWD) close() error          { f.mu.Lock(); defer f.mu.Unlock(); f.closed = true; return nil }
func (f *fakeWD) kickCount() int        { f.mu.Lock(); defer f.mu.Unlock(); return f.kicks }

func withFakeWD(t *testing.T, dev *fakeWD) *[]string {
	t.Helper()
	var opened []string
	old := openWatchdog
	openWatchdog = func(p string) (wdDevice, error) {
		opened = append(opened, p)
		if dev == nil {
			return nil, errors.New("no such device")
		}
		return dev, nil
	}
	t.Cleanup(func() { openWatchdog = old })
	return &opened
}

func TestWatchdogConfig(t *testing.T) {
	c, err := parseIOS("router-id 1.1.1.1\nwatchdog device /dev/watchdog1 timeout 30\n")
	if err != nil {
		t.Fatal(err)
	}
	if w := c.System.Watchdog; w == nil || w.Device != "/dev/watchdog1" || w.Timeout != 30 {
		t.Fatalf("%+v", c.System.Watchdog)
	}
	for _, text := range []string{"watchdog\n", "watchdog timeout 60\n", "watchdog device /dev/watchdog0\n"} {
		c, err := parseIOS("router-id 1.1.1.1\n" + text)
		if err != nil {
			t.Fatal(text, err)
		}
		out := renderIOS(c)
		if !strings.Contains(out, text) {
			t.Fatalf("%q not in\n%s", text, out)
		}
		back, err := parseIOS(out)
		if err != nil || renderIOS(back) != out {
			t.Fatalf("round trip %q: %v", text, err)
		}
	}
	for _, bad := range []string{"watchdog timeout 2\n", "watchdog timeout 4000\n", "watchdog device /etc/passwd\n", "watchdog device /dev/../etc/x\n"} {
		if _, err := parseIOS("router-id 1.1.1.1\n" + bad); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}

func TestWatchdogFeedsWhileHealthy(t *testing.T) {
	dev := &fakeWD{tmo: 60}
	opened := withFakeWD(t, dev)
	w := &watchdog{now: time.Now}
	var mu sync.Mutex
	var pending atomic.Bool
	if err := w.start(&WatchdogConfig{Timeout: 15}, []healthCheck{lockFree("rib", &mu, &pending)}); err != nil {
		t.Fatal(err)
	}
	if (*opened)[0] != "/dev/watchdog" || dev.tmo != 15 {
		t.Fatalf("opened %v timeout %d", *opened, dev.tmo)
	}
	// the first keep-alive is immediate
	deadline := time.Now().Add(2 * time.Second)
	for dev.kickCount() == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if dev.kickCount() == 0 {
		t.Fatal("no keep-alive")
	}
	s := w.status()
	if !s.Armed || !s.Healthy || s.Timeout != 15 || s.Identity != "Software Watchdog" || s.Kicks == 0 || len(s.Checks) != 1 {
		t.Fatalf("%+v", s)
	}
	// a held lock (a deadlock) stops the keep-alives
	wdCheckWait.Store(50 * time.Millisecond)
	mu.Lock()
	before := dev.kickCount()
	w.tick()
	if dev.kickCount() != before {
		t.Fatal("fed while the RIB lock was held")
	}
	s = w.status()
	if s.Healthy || len(s.Failing) != 1 || !strings.Contains(s.Failing[0], "rib lock held") {
		t.Fatalf("%+v", s)
	}
	// a second check while the first probe still waits fails too, without a new probe
	w.tick()
	if s := w.status(); !strings.Contains(s.Failing[0], "still held") {
		t.Fatalf("%+v", s)
	}
	mu.Unlock()
	deadline = time.Now().Add(2 * time.Second)
	for pending.Load() && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	w.tick()
	if dev.kickCount() != before+1 || !w.status().Healthy {
		t.Fatal("not fed after recovery")
	}
	// a timeout change is applied in place
	if err := w.update(&WatchdogConfig{Timeout: 30}, nil); err != nil || dev.tmo != 30 || len(*opened) != 1 || w.status().Timeout != 30 {
		t.Fatalf("%v tmo %d opened %v", err, dev.tmo, *opened)
	}
	// stop disarms with the magic close
	w.stop()
	if !dev.magic || w.status().Configured {
		t.Fatal("not disarmed")
	}
	wdCheckWait.Store(10 * time.Second)
}

func TestWatchdogMissingDevice(t *testing.T) {
	withFakeWD(t, nil)
	w := &watchdog{now: time.Now}
	err := w.start(&WatchdogConfig{Device: "/dev/watchdog3"}, nil)
	if err == nil || !strings.Contains(err.Error(), "/dev/watchdog3") {
		t.Fatal(err)
	}
	if s := w.status(); !s.Configured || s.Armed || s.Error == "" {
		t.Fatalf("%+v", s)
	}
	w.stop()
}

func TestWatchdogDriverTimeout(t *testing.T) {
	dev := &fakeWD{tmo: 0, setErr: errors.New("EINVAL")}
	withFakeWD(t, dev)
	w := &watchdog{now: time.Now}
	if err := w.start(&WatchdogConfig{Timeout: 7}, nil); err != nil {
		t.Fatal(err)
	}
	defer w.stop()
	if s := w.status(); s.Timeout != 60 {
		t.Fatalf("a driver that cannot tell its timeout: %+v", s)
	}
}
