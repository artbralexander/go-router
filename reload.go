package main

// Scheduled reloads (docs/system.md#reload): "reload in", "reload at", "reload
// cancel" and "show reload". The timer runs in the daemon, so the schedule outlives
// the CLI session that set it; it is kept in /run, so it also outlives a restart of
// the daemon (not of the machine, which is the point). Warnings are logged as the
// time comes closer. A reload while a confirmed commit is on trial boots the saved
// configuration, which drops the trial: scheduling then says so, and the reload logs it.

import (
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// ReloadSchedule is a pending reload.
type ReloadSchedule struct {
	At      time.Time `json:"at"`
	Reason  string    `json:"reason,omitempty"`
	By      string    `json:"by,omitempty"`
	Created time.Time `json:"created"`
}

// ReloadStatus is what "show reload" prints.
type ReloadStatus struct {
	Scheduled *ReloadSchedule `json:"scheduled,omitempty"`
	InSeconds int             `json:"in_seconds,omitempty"`
	Trial     bool            `json:"trial,omitempty"` // a confirmed commit is on trial
	Note      string          `json:"note,omitempty"`
}

const maxReloadDelay = 24 * 24 * time.Hour // as IOS: at most 24 days ahead

type reloadScheduler struct {
	mu     sync.Mutex
	cur    *ReloadSchedule
	timers []*time.Timer
	now    func() time.Time
	after  func(d time.Duration, f func()) *time.Timer
	// fire reboots the machine; check refuses on a system that cannot reboot itself
	fire  func(reason string) error
	check func() error
	trial func() bool
	state string // file that keeps the schedule across a daemon restart
}

var reloads = &reloadScheduler{now: time.Now, after: time.AfterFunc, state: "/run/bgprouter/reload.json",
	fire: func(reason string) error { linkOAMRT.gasp(); return system.run(nil, "reboot") },
	check: func() error {
		_, err := system.running()
		if err != nil {
			return fmt.Errorf("reload needs the VM or installed image: %w", err)
		}
		return nil
	},
	trial: func() bool { return false }}

// schedule arms a reload at the given time.
func (s *reloadScheduler) schedule(at time.Time, reason, by string) (*ReloadSchedule, error) {
	if err := s.check(); err != nil {
		return nil, err
	}
	now := s.now()
	if !at.After(now) {
		return nil, errors.New("the reload time is in the past")
	}
	if at.Sub(now) > maxReloadDelay {
		return nil, errors.New("a reload can be scheduled at most 24 days ahead")
	}
	if len(reason) > 255 {
		return nil, errors.New("the reason is longer than 255 characters")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.disarm()
	s.cur = &ReloadSchedule{At: at.Truncate(time.Second), Reason: reason, By: by, Created: now}
	s.arm()
	s.save()
	slog.Warn("reload scheduled", "at", s.cur.At.In(sysLocation()).Format(time.RFC3339), "by", by, "reason", reason)
	return s.cur, nil
}

// cancel drops the pending reload.
func (s *reloadScheduler) cancel(by string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.cur == nil {
		return errors.New("no reload is scheduled")
	}
	slog.Warn("scheduled reload cancelled", "at", s.cur.At.In(sysLocation()).Format(time.RFC3339), "by", by)
	s.disarm()
	s.cur = nil
	s.save()
	return nil
}

func (s *reloadScheduler) status() ReloadStatus {
	s.mu.Lock()
	defer s.mu.Unlock()
	st := ReloadStatus{Trial: s.trial()}
	if s.cur != nil {
		c := *s.cur
		st.Scheduled = &c
		st.InSeconds = int(c.At.Sub(s.now()).Seconds())
		if st.Trial {
			st.Note = "a confirmed commit is on trial: the reload boots the saved configuration, which drops the trial"
		}
	}
	return st
}

func (s *reloadScheduler) disarm() {
	for _, t := range s.timers {
		t.Stop()
	}
	s.timers = nil
}

// arm sets the warnings and the reload itself (s.mu held).
func (s *reloadScheduler) arm() {
	cur := s.cur
	left := cur.At.Sub(s.now())
	for _, w := range []time.Duration{time.Hour, 30 * time.Minute, 10 * time.Minute, 5 * time.Minute, time.Minute} {
		if left > w {
			s.timers = append(s.timers, s.after(left-w, func() {
				slog.Warn(fmt.Sprintf("SHUTDOWN in %d minutes: scheduled reload", int(w.Minutes())), "reason", cur.Reason)
			}))
		}
	}
	s.timers = append(s.timers, s.after(left, func() { s.reloadNow(cur) }))
}

func (s *reloadScheduler) reloadNow(cur *ReloadSchedule) {
	s.mu.Lock()
	if s.cur != cur { // cancelled or replaced meanwhile
		s.mu.Unlock()
		return
	}
	s.cur = nil
	s.timers = nil
	s.save()
	s.mu.Unlock()
	if s.trial() {
		slog.Warn("scheduled reload during a confirmed-commit trial: the saved configuration starts, the trial is dropped")
	}
	slog.Warn("scheduled reload now", "reason", cur.Reason, "by", cur.By)
	if err := s.fire(cur.Reason); err != nil {
		slog.Error("scheduled reload failed", "err", err)
	}
}

func (s *reloadScheduler) save() {
	if s.state == "" {
		return
	}
	if s.cur == nil {
		os.Remove(s.state)
		return
	}
	b, _ := json.Marshal(s.cur)
	_ = os.MkdirAll(filepath.Dir(s.state), 0o755)
	_ = os.WriteFile(s.state, b, 0o600)
}

// restore re-arms a schedule an earlier run of the daemon left (/run is emptied at
// boot, so one from before a reboot is never seen).
func (s *reloadScheduler) restore() {
	b, err := os.ReadFile(s.state)
	if err != nil {
		return
	}
	var cur ReloadSchedule
	if json.Unmarshal(b, &cur) != nil || cur.At.IsZero() {
		os.Remove(s.state)
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.cur != nil {
		return
	}
	if !cur.At.After(s.now()) {
		// the daemon was down when it was due: reload now rather than never
		cur.At = s.now().Add(time.Minute)
		slog.Warn("a scheduled reload fell due while the router was restarting: reloading in a minute")
	}
	s.cur = &cur
	s.arm()
}

// parseReloadIn reads "reload in" times: MMM or HHH:MM.
func parseReloadIn(s string) (time.Duration, error) {
	var h, m int
	if n, _ := fmt.Sscanf(s, "%d:%d", &h, &m); n == 2 && validClockText(s) {
		if h < 0 || m < 0 || m > 59 {
			return 0, fmt.Errorf("bad time %q", s)
		}
		return time.Duration(h)*time.Hour + time.Duration(m)*time.Minute, nil
	}
	if n, _ := fmt.Sscanf(s, "%d", &m); n == 1 && validClockText(s) && m > 0 {
		return time.Duration(m) * time.Minute, nil
	}
	return 0, fmt.Errorf("bad delay %q: minutes, or hours:minutes", s)
}

func validClockText(s string) bool {
	for _, r := range s {
		if (r < '0' || r > '9') && r != ':' {
			return false
		}
	}
	return s != ""
}

// parseReloadAt reads "reload at HH:MM [DAY MONTH | MONTH DAY]" in the router's time
// zone. Without a date the next such time is meant.
func parseReloadAt(now time.Time, hhmm string, date []string) (time.Time, error) {
	loc := sysLocation()
	now = now.In(loc)
	t, err := time.ParseInLocation("15:04", hhmm, loc)
	if err != nil {
		return time.Time{}, fmt.Errorf("bad time %q (HH:MM)", hhmm)
	}
	at := time.Date(now.Year(), now.Month(), now.Day(), t.Hour(), t.Minute(), 0, 0, loc)
	switch len(date) {
	case 0:
		if !at.After(now) {
			at = at.AddDate(0, 0, 1)
		}
		return at, nil
	case 2:
		day, mon := date[0], date[1]
		if _, err := time.Parse("2", day); err != nil {
			day, mon = mon, day
		}
		d, err1 := time.Parse("2", day)
		m, err2 := time.Parse("Jan", titleMonth(mon))
		if err1 != nil || err2 != nil {
			return time.Time{}, fmt.Errorf("bad date %q (DAY MONTH, such as 24 Dec)", date)
		}
		at = time.Date(now.Year(), m.Month(), d.Day(), t.Hour(), t.Minute(), 0, 0, loc)
		if at.Day() != d.Day() {
			return time.Time{}, fmt.Errorf("bad date %q", date)
		}
		if !at.After(now) {
			at = at.AddDate(1, 0, 0)
		}
		return at, nil
	}
	return time.Time{}, errors.New("a date is DAY MONTH")
}

func titleMonth(s string) string {
	if len(s) < 3 {
		return s
	}
	b := []byte(s[:3])
	for i := range b {
		if b[i] >= 'A' && b[i] <= 'Z' {
			b[i] += 'a' - 'A'
		}
	}
	b[0] -= 'a' - 'A'
	return string(b)
}
