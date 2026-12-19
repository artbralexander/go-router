package main

import (
	"bytes"
	"log/slog"
	"strings"
	"testing"
	"time"
)

func TestServiceTimestamps(t *testing.T) {
	text := "router-id 1.1.1.1\nservice timestamps debug uptime msec\nservice timestamps log datetime msec localtime show-timezone year\n"
	c, err := parseIOS(text)
	if err != nil {
		t.Fatal(err)
	}
	if v := c.System.Timestamps["log"]; !v.Msec || !v.Localtime || !v.ShowTZ || !v.Year || v.Uptime {
		t.Fatalf("%+v", c.System.Timestamps)
	}
	if v := c.System.Timestamps["debug"]; !v.Uptime || !v.Msec {
		t.Fatalf("%+v", c.System.Timestamps)
	}
	out := renderIOS(c)
	if !strings.Contains(out, text[len("router-id 1.1.1.1\n"):]) {
		t.Fatalf("render:\n%s", out)
	}
	if back, err := parseIOS(out); err != nil || renderIOS(back) != out {
		t.Fatalf("round trip %v", err)
	}
	if _, err := parseIOS("router-id 1.1.1.1\nservice timestamps log datetime year msec\n"); err != nil {
		t.Fatal("options in another order:", err)
	}
	ts := time.Date(2026, 12, 19, 10, 2, 3, 456e6, time.UTC)
	if got := (&LogTimestamps{Msec: true, ShowTZ: true}).render(ts); got != "Dec 19 10:02:03.456 UTC" {
		t.Error(got)
	}
	if got := (&LogTimestamps{Year: true}).render(ts); got != "Dec 19 2026 10:02:03" {
		t.Error(got)
	}
	if got := (&LogTimestamps{Uptime: true}).render(logStart.Add(26*time.Hour + 61*time.Second)); got != "1d 02:01:01" {
		t.Error(got)
	}
	// applied to log lines, debug lines separately
	setLogTimestamps(c.System.Timestamps)
	defer setLogTimestamps(nil)
	var console bytes.Buffer
	h := newLogHub(&console, &logRing{max: 10})
	l := slog.New(h.handler(slog.LevelDebug))
	h.configure(&LoggingConfig{Console: "debugging"}, "r1")
	l.Info("info line")
	l.Debug("debug line")
	lines := h.ring.Last(10)
	if len(lines) != 2 || !strings.Contains(lines[0], `time="`) || !strings.Contains(lines[0], time.Now().Format("2006")) || strings.Contains(lines[1], time.Now().Format("2006")) {
		t.Fatalf("%q", lines)
	}
}
