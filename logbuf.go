package main

import (
	"context"
	"log/slog"
	"strings"
	"sync"
)

// logBuffer keeps the most recent log lines for "show logging".
var logBuffer = &logRing{max: 2000}

type logRing struct {
	mu    sync.Mutex
	max   int
	lines []string
	part  string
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
		}
	}
	if extra := len(r.lines) - r.max; extra > 0 {
		r.lines = append([]string(nil), r.lines[extra:]...)
	}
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
