package main

import (
	"context"
	"log/slog"
	"strings"
	"sync"
)

// logBuffer keeps the most recent log lines for "show logging", up to
// "logging buffered SIZE" bytes (syslog.go).
var logBuffer = &logRing{maxBytes: defaultLogBuffer}

type logRing struct {
	mu       sync.Mutex
	max      int // lines, 0: no limit
	maxBytes int // bytes, 0: no limit
	bytes    int
	lines    []string
	part     string
}

// resize sets the byte limit and drops what no longer fits.
func (r *logRing) resize(n int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.maxBytes = n
	r.trim()
}

// size returns the limit and the bytes held.
func (r *logRing) size() (limit, used int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.maxBytes, r.bytes
}

func (r *logRing) clear() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.lines, r.bytes = nil, 0
}

func (r *logRing) trim() {
	drop := 0
	if r.max > 0 && len(r.lines) > r.max {
		drop = len(r.lines) - r.max
	}
	used := r.bytes
	for _, l := range r.lines[:drop] {
		used -= len(l) + 1
	}
	for r.maxBytes > 0 && used > r.maxBytes && drop < len(r.lines) {
		used -= len(r.lines[drop]) + 1
		drop++
	}
	if drop > 0 {
		r.lines = append([]string(nil), r.lines[drop:]...)
	}
	r.bytes = used
}

// Write splits the text handler's output into lines.
func (r *logRing) Write(p []byte) (int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	s := r.part + string(p)
	parts := strings.Split(s, "\n")
	r.part = parts[len(parts)-1]
	for _, l := range parts[:len(parts)-1] {
		if l != "" {
			r.lines = append(r.lines, l)
			r.bytes += len(l) + 1
		}
	}
	r.trim()
	return len(p), nil
}

// Last returns up to n of the newest lines, oldest first (n <= 0: all).
func (r *logRing) Last(n int) []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	l := r.lines
	if n > 0 && len(l) > n {
		l = l[len(l)-n:]
	}
	return append([]string{}, l...)
}

// teeHandler sends every record to two handlers.
type teeHandler struct{ a, b slog.Handler }

func newTeeHandler(a, b slog.Handler) slog.Handler { return &teeHandler{a, b} }

func (t *teeHandler) Enabled(ctx context.Context, l slog.Level) bool {
	return t.a.Enabled(ctx, l) || t.b.Enabled(ctx, l)
}

func (t *teeHandler) Handle(ctx context.Context, r slog.Record) error {
	if t.a.Enabled(ctx, r.Level) {
		_ = t.a.Handle(ctx, r.Clone())
	}
	if t.b.Enabled(ctx, r.Level) {
		_ = t.b.Handle(ctx, r.Clone())
	}
	return nil
}

func (t *teeHandler) WithAttrs(as []slog.Attr) slog.Handler {
	return &teeHandler{t.a.WithAttrs(as), t.b.WithAttrs(as)}
}

func (t *teeHandler) WithGroup(n string) slog.Handler {
	return &teeHandler{t.a.WithGroup(n), t.b.WithGroup(n)}
}
