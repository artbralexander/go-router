package main

import (
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"
)

// stuckWriter is a terminal or a disk that takes nothing for a while.
type stuckWriter struct {
	*stall
	mu sync.Mutex
	b  strings.Builder
}

func (w *stuckWriter) Write(p []byte) (int, error) {
	w.wait()
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.b.Write(p)
}

// A console that takes nothing stops nobody who logs, and tells what it lost.
func TestLogDoesNotWaitForConsole(t *testing.T) {
	con := &stuckWriter{stall: newStall(t)}
	h := newLogHub(con, &logRing{max: 1 << 20})
	log := slog.New(h.handler(slog.LevelInfo))
	log.Info("first")
	con.mu.Lock()
	if !strings.Contains(con.b.String(), "first") {
		t.Error("a console that works has the line when Info returns")
	}
	con.mu.Unlock()
	con.stick()
	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := 0; i < logQueue+500; i++ {
			log.Info("line", "n", i)
		}
		h.status()
	}()
	select {
	case <-done:
	case <-time.After(20 * time.Second):
		t.Fatal("whoever logs waits for the console")
	}
	con.release()
	h.conq.w.flush()
	log.Info("last")
	con.mu.Lock()
	defer con.mu.Unlock()
	out := con.b.String()
	a, b, c := strings.Index(out, "n=0\n"), strings.Index(out, "lines=500\n"), strings.Index(out, "msg=last")
	if a < 0 || b < a || c < b || strings.Count(out, "\n") != logQueue+3 {
		t.Errorf("%d lines, positions %d %d %d", strings.Count(out, "\n"), a, b, c)
	}
}
