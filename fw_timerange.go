package main

// Time ranges, as on IOS: "time-range NAME" with "periodic" and "absolute" lines.
// An access-list entry that names one matches only while the range is active.
// nftables does the matching itself (meta day, meta hour, meta time), in the
// router's local time zone at the moment the ruleset is loaded.

import (
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"
)

// TimeRange is "time-range NAME".
type TimeRange struct {
	Name     string         `json:"name"`
	Periodic []TimePeriodic `json:"periodic,omitempty"`
	// absolute start / end, "2006-01-02 15:04" local time; either may be empty
	Start string `json:"start,omitempty"`
	End   string `json:"end,omitempty"`
}

// TimePeriodic is "periodic DAYS HH:MM to HH:MM".
type TimePeriodic struct {
	Days []string `json:"days"` // monday..sunday, daily, weekdays, weekend
	From string   `json:"from"` // HH:MM
	To   string   `json:"to"`   // HH:MM; before From: the range runs past midnight
}

var weekdayNames = []string{"sunday", "monday", "tuesday", "wednesday", "thursday", "friday", "saturday"}

const timeLayout = "2006-01-02 15:04"

// dayset expands day words into weekday numbers (0 Sunday).
func dayset(days []string) ([]int, error) {
	var out []int
	for _, d := range days {
		switch d = strings.ToLower(d); d {
		case "daily":
			out = append(out, 0, 1, 2, 3, 4, 5, 6)
		case "weekdays":
			out = append(out, 1, 2, 3, 4, 5)
		case "weekend":
			out = append(out, 0, 6)
		default:
			i := slices.Index(weekdayNames, d)
			if i < 0 {
				return nil, fmt.Errorf("bad day %q", d)
			}
			out = append(out, i)
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("periodic needs a day")
	}
	slices.Sort(out)
	return slices.Compact(out), nil
}

// clockMinutes reads H:MM or HH:MM.
func clockMinutes(s string) (int, error) {
	h, m, ok := strings.Cut(s, ":")
	hh, err1 := strconv.Atoi(h)
	mm, err2 := strconv.Atoi(m)
	if !ok || err1 != nil || err2 != nil || hh < 0 || hh > 23 || mm < 0 || mm > 59 || len(m) != 2 {
		return 0, fmt.Errorf("bad time %q (HH:MM)", s)
	}
	return hh*60 + mm, nil
}

func (t *TimeRange) check() error {
	if err := validObjName(t.Name); err != nil {
		return fmt.Errorf("time-range: %w", err)
	}
	for _, p := range t.Periodic {
		if _, err := dayset(p.Days); err != nil {
			return fmt.Errorf("time-range %s: %w", t.Name, err)
		}
		a, err1 := clockMinutes(p.From)
		b, err2 := clockMinutes(p.To)
		if err1 != nil || err2 != nil {
			return fmt.Errorf("time-range %s: bad periodic times %s to %s", t.Name, p.From, p.To)
		}
		if a == b {
			return fmt.Errorf("time-range %s: periodic %s to %s is empty", t.Name, p.From, p.To)
		}
	}
	var s, e time.Time
	var err error
	if t.Start != "" {
		if s, err = time.ParseInLocation(timeLayout, t.Start, time.Local); err != nil {
			return fmt.Errorf("time-range %s: bad start %q", t.Name, t.Start)
		}
	}
	if t.End != "" {
		if e, err = time.ParseInLocation(timeLayout, t.End, time.Local); err != nil {
			return fmt.Errorf("time-range %s: bad end %q", t.Name, t.End)
		}
	}
	if t.Start != "" && t.End != "" && !e.After(s) {
		return fmt.Errorf("time-range %s: ends before it starts", t.Name)
	}
	return nil
}

// active tells whether the range includes a moment.
func (t *TimeRange) active(now time.Time) bool {
	now = now.In(time.Local)
	if t.Start != "" {
		if s, err := time.ParseInLocation(timeLayout, t.Start, time.Local); err == nil && now.Before(s) {
			return false
		}
	}
	if t.End != "" {
		if e, err := time.ParseInLocation(timeLayout, t.End, time.Local); err == nil && !now.Before(e) {
			return false
		}
	}
	if len(t.Periodic) == 0 {
		return true
	}
	min := now.Hour()*60 + now.Minute()
	day := int(now.Weekday())
	for _, p := range t.Periodic {
		days, _ := dayset(p.Days)
		a, _ := clockMinutes(p.From)
		b, _ := clockMinutes(p.To)
		if a < b {
			if slices.Contains(days, day) && min >= a && min < b {
				return true
			}
			continue
		}
		// past midnight: from a on a listed day until b on the next day
		if slices.Contains(days, day) && min >= a || slices.Contains(days, (day+6)%7) && min < b {
			return true
		}
	}
	return false
}

// nftAlternatives are the nftables matches for a range, one rule each.
func (t *TimeRange) nftAlternatives() []string {
	var abs []string
	if t.Start != "" {
		abs = append(abs, fmt.Sprintf("meta time >= %q", t.Start))
	}
	if t.End != "" {
		abs = append(abs, fmt.Sprintf("meta time < %q", t.End))
	}
	base := strings.Join(abs, " ")
	join := func(parts ...string) string {
		var out []string
		for _, p := range parts {
			if p != "" {
				out = append(out, p)
			}
		}
		return strings.Join(out, " ")
	}
	if len(t.Periodic) == 0 {
		return []string{base}
	}
	daySet := func(d []int) string {
		s := make([]string, len(d))
		for i, x := range d {
			s[i] = strconv.Itoa(x)
		}
		if len(s) == 7 {
			return ""
		}
		return "meta day { " + strings.Join(s, ", ") + " }"
	}
	hhmm := func(m int) string { return fmt.Sprintf("%02d:%02d", m/60, m%60) }
	var out []string
	for _, p := range t.Periodic {
		days, _ := dayset(p.Days)
		a, _ := clockMinutes(p.From)
		b, _ := clockMinutes(p.To)
		if a < b {
			out = append(out, join(base, daySet(days), fmt.Sprintf("meta hour %q-%q", hhmm(a), hhmm(b-1)+":59")))
			continue
		}
		next := make([]int, len(days))
		for i, d := range days {
			next[i] = (d + 1) % 7
		}
		slices.Sort(next)
		out = append(out, join(base, daySet(days), fmt.Sprintf("meta hour %q-%q", hhmm(a), "23:59:59")))
		if b > 0 {
			out = append(out, join(base, daySet(next), fmt.Sprintf("meta hour %q-%q", "00:00", hhmm(b-1)+":59")))
		}
	}
	return slices.Compact(out)
}

// periodicText is the IOS spelling of a periodic line.
func (p TimePeriodic) text() string {
	return fmt.Sprintf("periodic %s %s to %s", strings.Join(p.Days, " "), p.From, p.To)
}

// absText writes "08:00 01 January 2026" from "2026-01-01 08:00".
func absText(s string) string {
	t, err := time.Parse(timeLayout, s)
	if err != nil {
		return s
	}
	return t.Format("15:04 02 January 2006")
}

func (f *FirewallConfig) timeRange(name string) *TimeRange {
	for i := range f.TimeRanges {
		if f.TimeRanges[i].Name == name {
			return &f.TimeRanges[i]
		}
	}
	return nil
}

// fwLogLevels are the syslog levels nftables' log statement takes.
var fwLogLevels = []string{"emerg", "alert", "crit", "err", "warn", "notice", "info", "debug"}

// fwLogStmt is a log statement with a prefix (at most 127 bytes in the kernel).
func fwLogStmt(prefix, level string) string {
	if len(prefix) > 120 {
		prefix = prefix[:120]
	}
	s := "log prefix " + nftQuote(prefix)
	if level != "" && level != "warn" {
		s += " level " + level
	}
	return s
}
