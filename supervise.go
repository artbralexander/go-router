package main

import (
	"context"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"time"
)

// A supervisor runs the router's components (one protocol or service each) so that a
// failure stays inside the component: a Run that returns an error is started again
// with a growing delay while everything else keeps running.
//
// The exception is strict mode, used while a configuration that was just applied
// starts up. There the error is passed to fatal, so the router goes back to the
// previous configuration instead of running a broken one.
//
// The supervisor does not recover panics in Run: the protocol loops hold locks that a
// panic would leave held. The service manager restarts the daemon instead.
type supervisor struct {
	strict   bool
	fatal    chan error
	grace    time.Duration // how long after its first start a component can still be fatal in strict mode
	minDelay time.Duration
	maxDelay time.Duration

	mu    sync.Mutex
	comps map[string]*componentStatus
}

// Component states.
const (
	compRunning  = "running"
	compRetrying = "retrying" // Run failed and will be started again
	compFailed   = "failed"   // could not be created; only a new configuration retries it
	compStopped  = "stopped"  // Run finished by itself
)

type componentStatus struct {
	Name      string    `json:"name"`
	State     string    `json:"state"`
	Restarts  int       `json:"restarts"`
	LastError string    `json:"last_error,omitempty"`
	Since     time.Time `json:"since"`
}

func newSupervisor(strict bool) *supervisor {
	return &supervisor{strict: strict, fatal: make(chan error, 1), grace: 10 * time.Second,
		minDelay: time.Second, maxDelay: time.Minute, comps: map[string]*componentStatus{}}
}

func (s *supervisor) set(name, state string, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	c := s.comps[name]
	if c == nil {
		c = &componentStatus{Name: name}
		s.comps[name] = c
	}
	if state == compRunning && c.State == compRetrying {
		c.Restarts++
	}
	c.State, c.Since = state, time.Now()
	if err != nil {
		c.LastError = err.Error()
	}
}

// Status lists the components by name.
func (s *supervisor) Status() []componentStatus {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]componentStatus, 0, len(s.comps))
	for _, c := range s.comps {
		out = append(out, *c)
	}
	slices.SortFunc(out, func(a, b componentStatus) int { return strings.Compare(a.Name, b.Name) })
	return out
}

// degraded names the components that are configured but not working.
func (s *supervisor) degraded() []string {
	out := []string{}
	for _, c := range s.Status() {
		if c.State == compRetrying || c.State == compFailed {
			out = append(out, c.Name)
		}
	}
	return out
}

// troubled is degraded, and the components that have failed and run again for less than
// the longest pause between two attempts: they may be about to fail once more.
func (s *supervisor) troubled() []string {
	var out []string
	for _, c := range s.Status() {
		if c.State == compRetrying || c.State == compFailed ||
			c.State == compRunning && c.LastError != "" && time.Since(c.Since) < s.maxDelay {
			out = append(out, c.Name)
		}
	}
	return out
}

// unavailable records a component that could not be created. In strict mode it returns
// the error, which must abort the start; otherwise the router runs without it.
func (s *supervisor) unavailable(name string, err error) error {
	if s.strict {
		return err
	}
	slog.Error("component disabled, the rest of the router keeps running", "component", name, "err", err)
	s.set(name, compFailed, err)
	return nil
}

// start runs a component until ctx ends or stop is called. Each attempt gets its own
// context, cancelled when run returns, so goroutines and sockets of a failed attempt
// are released before the next one. stop waits for run to return.
func (s *supervisor) start(ctx context.Context, name string, run func(context.Context) error) (stop func()) {
	ctx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	s.mu.Lock()
	strict := s.strict
	s.mu.Unlock()
	s.set(name, compRunning, nil)
	go func() {
		defer close(done)
		first, delay := time.Now(), s.minDelay
		for {
			began := time.Now()
			attempt, end := context.WithCancel(ctx)
			err := run(attempt)
			end()
			if ctx.Err() != nil {
				return
			}
			if err == nil {
				s.set(name, compStopped, nil)
				return
			}
			s.set(name, compRetrying, err)
			if strict && time.Since(first) < s.grace {
				select {
				case s.fatal <- err:
				default:
				}
				return
			}
			if time.Since(began) > s.maxDelay {
				delay = s.minDelay // it had been working: retry promptly
			}
			slog.Error("component failed, restarting it", "component", name, "err", err, "in", delay)
			select {
			case <-ctx.Done():
				return
			case <-time.After(delay):
			}
			delay = min(2*delay, s.maxDelay)
			s.set(name, compRunning, nil)
		}
	}()
	return func() {
		cancel()
		<-done
		s.mu.Lock()
		delete(s.comps, name)
		s.mu.Unlock()
	}
}

func (s *supervisor) setStrict(strict bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.strict = strict
}
