package main

// The system clock has one owner at a time (docs/ptp.md#who-sets-the-system-clock). NTP is the
// default. PTP takes the clock with "clock protocol ptp" and only while it follows a master;
// NTP goes on measuring meanwhile and gets the clock back when PTP has lost its master.
//
// Locks: the PTP engine's, then the NTP engine's, then sysClock's. Neither engine is called
// with sysClock.mu held, and NTP reads PTP's reference from an atomic pointer.

import (
	"errors"
	"fmt"
	"log/slog"
	"math"
	"sync"
	"sync/atomic"
	"time"
)

// steerableClock is what PTP needs besides NTP's steps and slews.
type steerableClock interface {
	clockControl
	Freq(ppb float64) error // the correction of the clock's rate; it stays until changed
	Rate() float64          // the correction in effect
	// Status tells the kernel that the clock is right; leap is +1 or -1 on the day of a leap second.
	Status(leap int, maxErr, estErr time.Duration) error
}

// clockRef is the time that PTP gives, for the NTP server's answers.
type clockRef struct {
	Stratum uint8
	ID      string // reference ID, four letters at most
	Delay   float64
	Disp    float64
	At      time.Time
}

const ptpClaimSteady = 30 * time.Second // the offset must be small for so long before PTP takes a clock that is right

type sysClock struct {
	kern steerableClock
	// right: the clock is synchronised by somebody else: NTP, or a program outside
	right func() bool
	// changed is told that the clock was stepped or has another owner: what NTP measured is void
	changed func()

	mu    sync.Mutex
	ptp   bool // PTP owns it
	Since time.Time
	Takes int

	ref atomic.Pointer[clockRef]
}

func newSysClock(kern steerableClock) *sysClock {
	return &sysClock{kern: kern, right: func() bool { return false }, changed: func() {}}
}

func (s *sysClock) ownedByPTP() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.ptp
}

// claim asks for the clock for PTP: off is how far it is from the master, in ns, and steady for
// how long that has been so. The answer says why not, "" is yes. right reports whether the
// clock had been right before, so that it must not be stepped.
func (s *sysClock) claim(off float64, steady time.Duration, force bool) (why string, right bool) {
	if s.ownedByPTP() {
		return "", false
	}
	right = s.right()
	if right && !force {
		if math.Abs(off) > ptpJump {
			return fmt.Sprintf("the master is %s away from the system clock, which is synchronised already: not followed (\"ptp clock step\" accepts its time once)", ptpDuration(off)), true
		}
		if steady < ptpClaimSteady {
			return fmt.Sprintf("the system clock is synchronised already: PTP takes it when its offset has been small for %s", ptpClaimSteady), true
		}
	}
	s.mu.Lock()
	s.ptp, s.Since = true, time.Now()
	s.Takes++
	s.mu.Unlock()
	_ = s.kern.Slew(0) // ends a slew that NTP started
	slog.Info("clock: PTP sets the system clock from now on", "proto", "ptp", "offset", ptpDuration(off))
	s.changed()
	return "", right
}

// release gives the clock back to NTP.
func (s *sysClock) release(why string) {
	s.ref.Store(nil)
	s.mu.Lock()
	was := s.ptp
	s.ptp, s.Since = false, time.Now()
	s.mu.Unlock()
	if was {
		slog.Warn("clock: PTP no longer sets the system clock", "proto", "ptp", "why", why)
		s.changed()
	}
}

// ptpSysSteer is the system clock for a ptpDisc.
type ptpSysSteer struct{ s *sysClock }

func (c ptpSysSteer) Step(d float64) error {
	if !c.s.ownedByPTP() {
		return errClockHeld
	}
	if err := c.s.kern.Step(time.Duration(d)); err != nil {
		return err
	}
	slog.Warn("clock: stepped by PTP", "proto", "ptp", "offset", time.Duration(d))
	c.s.changed()
	return nil
}

func (c ptpSysSteer) Freq(ppb float64) error {
	if !c.s.ownedByPTP() {
		return errClockHeld
	}
	return c.s.kern.Freq(ppb)
}

func (c ptpSysSteer) MaxPPB() float64 { return ptpSlewMax }

var errClockHeld = errors.New("another protocol sets the system clock")

// ntpClock is the system clock for the NTP engine.
type ntpClock struct{ s *sysClock }

func (c ntpClock) held() bool { return c.s.ownedByPTP() }

func (c ntpClock) do(f func() error) error {
	c.s.mu.Lock()
	defer c.s.mu.Unlock()
	if c.s.ptp {
		return errClockHeld
	}
	return f()
}

func (c ntpClock) Step(d time.Duration) error {
	return c.do(func() error { return c.s.kern.Step(d) })
}
func (c ntpClock) Slew(d time.Duration) error {
	return c.do(func() error { return c.s.kern.Slew(d) })
}
func (c ntpClock) Synced(maxErr, estErr time.Duration) error {
	return c.do(func() error { return c.s.kern.Synced(maxErr, estErr) })
}

// clockOf is the owner of the system clock, made when it is first asked for.
func (r *Router) sysClock() *sysClock {
	r.sys.clockOnce.Do(func() {
		s := newSysClock(newKernelClock())
		s.right = func() bool {
			if e := r.ntpEngine(); e != nil && e.status().Synchronized {
				return true
			}
			synced, _, ok := kernelClockState()
			return ok && synced
		}
		s.changed = func() {
			if e := r.ntpEngine(); e != nil {
				e.clockChanged()
			}
		}
		r.sys.clock = s
	})
	return r.sys.clock
}

// newNTP is an NTP engine on the system clock, which it shares with PTP.
func (r *Router) newNTP(cfg *NTPConfig) *ntpEngine {
	s := r.sysClock()
	e := newNTPEngine(cfg, ntpClock{s})
	e.ref = s.ref.Load
	return e
}
