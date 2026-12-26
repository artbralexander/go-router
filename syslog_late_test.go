package main

import (
	"bytes"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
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
	h.conq.w.flush() // Info does not wait for ever, and this machine may be slow
	con.mu.Lock()
	defer con.mu.Unlock()
	out := con.b.String()
	a, b, c := strings.Index(out, "n=0\n"), strings.Index(out, "lines=500\n"), strings.Index(out, "msg=last")
	if a < 0 || b < a || c < b || strings.Count(out, "\n") != logQueue+3 {
		t.Errorf("%d lines, positions %d %d %d", strings.Count(out, "\n"), a, b, c)
	}
}

// slowWriter takes a line now and then.
type slowWriter struct{ io.Writer }

func (w slowWriter) Write(p []byte) (int, error) {
	time.Sleep(3 * time.Millisecond)
	return w.Writer.Write(p)
}

// The end of the process waits for the lines on their way, but not for a console that takes
// nothing.
func TestLogFlushAtExit(t *testing.T) {
	con := &stuckWriter{stall: newStall(t)}
	h := newLogHub(con, &logRing{max: 1 << 20})
	log := slog.New(h.handler(slog.LevelInfo))
	if err := h.setPersistent(&LogPersistent{Path: t.TempDir()}); err != nil {
		t.Fatal(err)
	}
	defer h.setPersistent(nil)
	con.stick()
	log.Error("why it ends")
	start := time.Now()
	h.flush(200 * time.Millisecond)
	if d := time.Since(start); d < 150*time.Millisecond || d > 5*time.Second {
		t.Errorf("a blocked console: flush took %v", d)
	}
	if lines, err := h.persistentLines(10); err != nil || !strings.Contains(strings.Join(lines, "\n"), "why it ends") {
		t.Errorf("the file has %q, %v", lines, err)
	}
	con.release()
	h.flush(10 * time.Second)
	con.mu.Lock()
	defer con.mu.Unlock()
	if !strings.Contains(con.b.String(), "why it ends") {
		t.Errorf("the console has %q", con.b.String())
	}
}

// What a process logs right before it ends, by itself or by a panic, is on the console and in
// the file, in order.
func TestLogLastWords(t *testing.T) {
	const lines = 100
	if how := os.Getenv("LOG_LAST_WORDS"); how != "" {
		if how == "exit" {
			logs.console = slowWriter{os.Stderr} // most lines are still on their way at the end
		}
		log := slog.New(logs.handler(slog.LevelInfo))
		if err := logs.setPersistent(&LogPersistent{Path: os.Getenv("LOG_LAST_DIR")}); err != nil {
			t.Fatal(err)
		}
		for i := 0; i < lines; i++ {
			log.Info("line", "n", i)
		}
		log.Error("last words")
		if how == "exit" {
			logs.exit(3)
		}
		go panic("something broke")
		select {}
	}
	for _, how := range []string{"exit", "panic"} {
		dir := t.TempDir()
		cmd := exec.Command(os.Args[0], "-test.run=^TestLogLastWords$")
		cmd.Env = append(os.Environ(), "LOG_LAST_WORDS="+how, "LOG_LAST_DIR="+dir)
		var con bytes.Buffer
		cmd.Stderr = &con
		if err := cmd.Run(); err == nil {
			t.Fatalf("%s: the process ended well", how)
		}
		file, err := os.ReadFile(filepath.Join(dir, persistName))
		if err != nil {
			t.Fatal(err)
		}
		for where, out := range map[string]string{"console": con.String(), "file": string(file)} {
			at := -1
			want := []string{"n=0\n", "n=50\n", "n=99\n", "last words"}
			if how == "panic" {
				want = append(want, "panic: something broke", "goroutine ")
			}
			for _, w := range want {
				i := strings.Index(out, w)
				if i <= at {
					t.Errorf("%s, %s: %q is at %d, after %d", how, where, w, i, at)
				}
				at = i
			}
			if n := strings.Count(out, "msg=line"); n != lines {
				t.Errorf("%s, %s: %d lines, want %d", how, where, n, lines)
			}
		}
	}
}
