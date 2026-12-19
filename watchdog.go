package main

// Watchdog (docs/system.md#watchdog): the daemon keeps a hardware or software watchdog
// device (/dev/watchdog: a board's timer, i6300esb in QEMU, or the kernel's softdog)
// alive while its own health checks pass:
//
//	watchdog [device /dev/watchdog1] [timeout 60]
//
// The command is our own, in the IOS style (IOS has no equivalent; VyOS leaves it to
// systemd). Opening the device arms it. Every timeout/3 the daemon runs its checks and,
// if they all pass, writes a keep-alive. A check that fails, a deadlocked daemon or a
// daemon that died stops the keep-alives, and the device resets the system when the
// timeout runs out. "no watchdog" and a clean daemon stop close the device with the
// magic character 'V', which disarms it (unless the driver was loaded with
// nowayout=1, which the status shows).
//
// The checks are what a hung router looks like from inside: the main RIB's and BGP's
// locks must be free within half the timeout (a deadlock holds them forever), and the
// Go runtime must schedule the watchdog goroutine at all.

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// WatchdogConfig is "watchdog [device PATH] [timeout SECONDS]".
type WatchdogConfig struct {
	Device  string `json:"device,omitempty"`  // default /dev/watchdog
	Timeout int    `json:"timeout,omitempty"` // seconds; 0: the driver's
}

const defaultWatchdogDevice = "/dev/watchdog"

func (w *WatchdogConfig) device() string {
	if w.Device == "" {
		return defaultWatchdogDevice
	}
	return w.Device
}

func (w *WatchdogConfig) validate() error {
	if w == nil {
		return nil
	}
	if w.Device != "" && (!strings.HasPrefix(w.Device, "/dev/") || strings.ContainsAny(w.Device, " \t\"") || strings.Contains(w.Device, "..")) {
		return fmt.Errorf("watchdog device %q: must be a /dev/ path", w.Device)
	}
	if w.Timeout != 0 && (w.Timeout < 5 || w.Timeout > 3600) {
		return fmt.Errorf("watchdog timeout %d: must be 5 to 3600 seconds", w.Timeout)
	}
	return nil
}

// wdDevice is an open watchdog device.
type wdDevice interface {
	keepalive() error
	setTimeout(sec int) (int, error) // returns what the driver set
	timeout() (int, error)
	identity() string
	magicClose() error // write 'V', close: disarms unless nowayout
	close() error      // close without disarming
}

// openWatchdog opens a watchdog device (watchdog_linux.go); replaced in tests.
var openWatchdog = openWatchdogDevice

// healthCheck is one of the daemon's checks; it returns within d or is reported stuck.
type healthCheck struct {
	name string
	run  func() error
}

// lockFree reports whether a lock can be taken within d. A probe that does not finish
// keeps waiting in the background; a second probe is not started while one waits.
func lockFree(name string, l sync.Locker, pending *atomic.Bool) healthCheck {
	return healthCheck{name: name, run: func() error {
		if !pending.CompareAndSwap(false, true) {
			return fmt.Errorf("%s lock still held since an earlier check", name)
		}
		done := make(chan struct{})
		go func() {
			l.Lock()
			l.Unlock() //nolint:staticcheck // the point is to take the lock once
			pending.Store(false)
			close(done)
		}()
		select {
		case <-done:
			return nil
		case <-time.After(wdCheckWait.Load().(time.Duration)):
			return fmt.Errorf("%s lock held for more than %s", name, wdCheckWait.Load().(time.Duration))
		}
	}}
}

// wdCheckWait is how long a lock check waits (half the timeout, set by the watchdog).
var wdCheckWait atomic.Value

func init() { wdCheckWait.Store(10 * time.Second) }

// WatchdogStatus is "show watchdog".
type WatchdogStatus struct {
	Configured bool      `json:"configured"`
	Device     string    `json:"device,omitempty"`
	Identity   string    `json:"identity,omitempty"`
	Timeout    int       `json:"timeout,omitempty"` // seconds, as the driver set it
	Armed      bool      `json:"armed"`
	Healthy    bool      `json:"healthy"`
	Failing    []string  `json:"failing,omitempty"`
	Kicks      uint64    `json:"keepalives"`
	LastKick   time.Time `json:"last_keepalive,omitzero"`
	Error      string    `json:"error,omitempty"`
	Checks     []string  `json:"checks,omitempty"`
}

// watchdog drives a device.
type watchdog struct {
	mu     sync.Mutex
	cfg    WatchdogConfig
	dev    wdDevice
	st     WatchdogStatus
	checks []healthCheck
	cancel context.CancelFunc
	done   chan struct{}
	now    func() time.Time
}

var wd = &watchdog{now: time.Now}

// start opens the device and starts feeding it.
func (w *watchdog) start(c *WatchdogConfig, checks []healthCheck) error {
	w.stop()
	dev, err := openWatchdog(c.device())
	w.mu.Lock()
	defer w.mu.Unlock()
	w.cfg, w.checks = *c, checks
	w.st = WatchdogStatus{Configured: true, Device: c.device(), Checks: checkNames(checks)}
	if err != nil {
		w.st.Error = err.Error()
		return fmt.Errorf("watchdog %s: %w", c.device(), err)
	}
	w.dev = dev
	w.st.Armed, w.st.Identity = true, dev.identity()
	if err := w.applyTimeout(); err != nil {
		slog.Warn("watchdog: cannot set the timeout; the driver's is used", "device", c.device(), "err", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	w.cancel, w.done = cancel, make(chan struct{})
	go w.loop(ctx, w.done)
	slog.Info("watchdog armed", "device", c.device(), "identity", w.st.Identity, "timeout", w.st.Timeout)
	return nil
}

// applyTimeout sets the configured timeout (or reads the driver's); w.mu is held.
func (w *watchdog) applyTimeout() error {
	var err error
	t := 0
	if w.cfg.Timeout > 0 {
		t, err = w.dev.setTimeout(w.cfg.Timeout)
	}
	if t == 0 {
		t, _ = w.dev.timeout()
	}
	if t <= 0 {
		t = 60 // a driver that cannot tell: kick often enough for anything sane
	}
	w.st.Timeout = t
	wdCheckWait.Store(time.Duration(t) * time.Second / 2)
	return err
}

// update changes the timeout and checks in place; a different device reopens.
func (w *watchdog) update(c *WatchdogConfig, checks []healthCheck) error {
	w.mu.Lock()
	if w.dev == nil || c.device() != w.cfg.device() {
		w.mu.Unlock()
		return w.start(c, checks)
	}
	w.checks = checks
	w.st.Checks = checkNames(checks)
	var err error
	if c.Timeout != w.cfg.Timeout {
		w.cfg = *c
		err = w.applyTimeout()
	}
	w.mu.Unlock()
	return err
}

// stop disarms the device with the magic close.
func (w *watchdog) stop() {
	w.mu.Lock()
	cancel, done, dev := w.cancel, w.done, w.dev
	w.cancel, w.done, w.dev = nil, nil, nil
	w.st = WatchdogStatus{}
	w.mu.Unlock()
	if cancel != nil {
		cancel()
		<-done
	}
	if dev != nil {
		if err := dev.magicClose(); err != nil {
			slog.Warn("watchdog: magic close failed; the system may reset", "err", err)
		} else {
			slog.Info("watchdog disarmed")
		}
	}
}

func (w *watchdog) loop(ctx context.Context, done chan struct{}) {
	defer close(done)
	w.tick()
	for {
		w.mu.Lock()
		period := time.Duration(w.st.Timeout) * time.Second / 3
		w.mu.Unlock()
		select {
		case <-ctx.Done():
			return
		case <-time.After(max(period, time.Second)):
			w.tick()
		}
	}
}

// tick runs the checks and feeds the device if they pass.
func (w *watchdog) tick() {
	w.mu.Lock()
	checks, dev := w.checks, w.dev
	w.mu.Unlock()
	if dev == nil {
		return
	}
	var failing []string
	for _, c := range checks {
		if err := c.run(); err != nil {
			failing = append(failing, c.name+": "+err.Error())
		}
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.dev != dev {
		return
	}
	wasHealthy := w.st.Healthy || w.st.Kicks == 0
	w.st.Failing, w.st.Healthy = failing, len(failing) == 0
	if len(failing) > 0 {
		if wasHealthy {
			slog.Error("WATCHDOG: health check failed, keep-alives stopped: the system resets unless it recovers",
				"failing", strings.Join(failing, "; "), "timeout", w.st.Timeout)
		}
		return
	}
	if !wasHealthy {
		slog.Warn("watchdog: health checks pass again, keep-alives resumed")
	}
	if err := dev.keepalive(); err != nil {
		w.st.Error = err.Error()
		slog.Warn("watchdog keep-alive failed", "err", err)
		return
	}
	w.st.Error = ""
	w.st.Kicks++
	w.st.LastKick = w.now()
}

func (w *watchdog) status() WatchdogStatus {
	w.mu.Lock()
	defer w.mu.Unlock()
	s := w.st
	s.Failing = append([]string(nil), s.Failing...)
	return s
}

func checkNames(cs []healthCheck) []string {
	var out []string
	for _, c := range cs {
		out = append(out, c.name)
	}
	return out
}

// errNoWatchdog is returned on systems without the device API.
var errNoWatchdog = errors.New("watchdog devices need Linux")

// watchdogChecks are the router's health checks, built when the unit starts or its
// dependencies change, so that they hold the current RIB and BGP instance.
func (r *Router) watchdogChecks() []healthCheck {
	var cs []healthCheck
	if r.mrib != nil {
		cs = append(cs, lockFree("rib", &r.mrib.mu, &wdPending[0]))
	}
	if r.bgp != nil {
		cs = append(cs, lockFree("bgp", &r.bgp.mu, &wdPending[1]))
	}
	return cs
}

// wdPending marks a lock check still waiting, per check.
var wdPending [2]atomic.Bool
