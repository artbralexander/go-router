package main

// "service timestamps log|debug datetime [msec] [localtime] [show-timezone] [year]" and
// "service timestamps log|debug uptime": how log lines (buffer, console, persistent
// files, the text of syslog messages) write their time. Without the command the time
// is RFC 3339 with milliseconds in the router's time zone (clock timezone). "debug"
// applies to debug-level lines, "log" to the others. The RFC 5424 header of a remote
// syslog message keeps its own standard timestamp.

import (
	"fmt"
	"log/slog"
	"sync/atomic"
	"time"
)

// LogTimestamps is one "service timestamps" line.
type LogTimestamps struct {
	Uptime    bool `json:"uptime,omitempty"` // time since the daemon started; else datetime
	Msec      bool `json:"msec,omitempty"`
	Localtime bool `json:"localtime,omitempty"` // the router's time zone; else UTC
	ShowTZ    bool `json:"show_timezone,omitempty"`
	Year      bool `json:"year,omitempty"`
}

type logTimestampSet struct{ log, debug *LogTimestamps }

var (
	logTimestamps atomic.Pointer[logTimestampSet]
	logStart      = time.Now()
)

// render formats t the way the line asks.
func (s *LogTimestamps) render(t time.Time) string {
	if s.Uptime {
		d := t.Sub(logStart)
		if d < 0 {
			d = 0
		}
		days, rest := int(d/(24*time.Hour)), d%(24*time.Hour)
		out := fmt.Sprintf("%02d:%02d:%02d", int(rest/time.Hour), int(rest%time.Hour/time.Minute), int(rest%time.Minute/time.Second))
		if days > 0 {
			out = fmt.Sprintf("%dd ", days) + out
		}
		if s.Msec {
			out += fmt.Sprintf(".%03d", int(rest%time.Second/time.Millisecond))
		}
		return out
	}
	loc := time.UTC
	if s.Localtime {
		loc = sysLocation()
	}
	layout := "Jan _2 15:04:05"
	if s.Year {
		layout = "Jan _2 2006 15:04:05"
	}
	if s.Msec {
		layout += ".000"
	}
	if s.ShowTZ {
		layout += " MST"
	}
	return t.In(loc).Format(layout)
}

// logTimeAttr is the time attribute of a log line at a level.
func logTimeAttr(t time.Time, debug bool) slog.Attr {
	if set := logTimestamps.Load(); set != nil {
		s := set.log
		if debug && set.debug != nil {
			s = set.debug
		}
		if s != nil {
			return slog.String(slog.TimeKey, s.render(t))
		}
	}
	return slog.Time(slog.TimeKey, t.In(sysLocation()))
}

func setLogTimestamps(m map[string]LogTimestamps) {
	if len(m) == 0 {
		logTimestamps.Store(nil)
		return
	}
	set := &logTimestampSet{}
	if v, ok := m["log"]; ok {
		set.log = &v
	}
	if v, ok := m["debug"]; ok {
		set.debug = &v
	}
	logTimestamps.Store(set)
}
