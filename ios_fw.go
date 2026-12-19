package main

// IOS grammar of the firewall's global settings: time-range, and the "log-level"
// of firewall mode.

import (
	"fmt"
	"slices"
	"strings"
	"time"
)

const modeTimeRange = "config-time-range"

func init() { modePrompt[modeTimeRange] = "config-time-range" }

func (b *iosB) timeRange() *TimeRange { return b.fw().timeRange(b.fwst.timeR) }

var monthNames = []string{"january", "february", "march", "april", "may", "june", "july", "august", "september",
	"october", "november", "december"}

// addFWGrammar adds the firewall's global commands.
func addFWGrammar(g map[string]*cliNode) {
	addZoneGrammar(g)
	addBridgeFWGrammar(g)
	for _, c := range g[modeIf].children {
		switch c.word {
		case "ip":
			c.children = append(c.children, verifyGrammar(false))
		case "ipv6":
			c.children = append(c.children, verifyGrammar(true))
		case "firewall":
			c.children = append(c.children, kw("drop-bogons", "Drop packets from special-use and private sources (extension)").set(func(b *iosB, _ []string) error {
				f := b.fw()
				if !slices.Contains(f.DropBogons, b.iface) {
					f.DropBogons = append(f.DropBogons, b.iface)
				}
				return nil
			}))
		}
	}
	g[modeGlobal].children = append(g[modeGlobal].children,
		kw("time-range", "Define a time range",
			param("WORD", "Time range name").enter(modeTimeRange).set(func(b *iosB, t []string) error {
				if err := validObjName(t[1]); err != nil {
					return err
				}
				b.fwst.timeR = t[1]
				if b.timeRange() == nil {
					f := b.fw()
					f.TimeRanges = append(f.TimeRanges, TimeRange{Name: t[1]})
				}
				return nil
			})))

	// periodic DAY... HH:MM to HH:MM
	periodic := func(b *iosB, t []string) error {
		n := len(t)
		p := TimePeriodic{Days: t[1 : n-3], From: t[n-3], To: t[n-1]}
		tr := b.timeRange()
		tr.Periodic = append(tr.Periodic, p)
		return tr.check()
	}
	to := kw("to", "End of the period", param("hh:mm", "End time").set(periodic).many())
	start := param("hh:mm", "Start time", to)
	var days []*cliNode
	for _, d := range append(append([]string{}, weekdayNames...), "daily", "weekdays", "weekend") {
		days = append(days, kw(d, "Day: "+d))
	}
	for _, d := range days {
		d.children = append(append(d.children, days...), start)
	}
	// absolute [start hh:mm DD MONTH YYYY] [end hh:mm DD MONTH YYYY]
	absolute := func(b *iosB, t []string) error {
		tr := b.timeRange()
		tr.Start, tr.End = "", ""
		for i := 1; i+4 < len(t); i += 5 {
			m := 0
			for k, n := range monthNames {
				if n == t[i+3] {
					m = k + 1
				}
			}
			v := fmt.Sprintf("%s-%02d-%02d %s", t[i+4], m, atoi(t[i+2]), clockText(t[i+1]))
			if _, err := time.Parse(timeLayout, v); err != nil {
				return fmt.Errorf("bad date %s", strings.Join(t[i+1:i+5], " "))
			}
			if t[i] == "start" {
				tr.Start = v
			} else {
				tr.End = v
			}
		}
		return tr.check()
	}
	date := func(next ...*cliNode) *cliNode {
		var months []*cliNode
		for _, m := range monthNames {
			months = append(months, kw(m, "Month", param("<1993-2035>", "Year").set(absolute).with(next...)))
		}
		return param("hh:mm", "Time", param("<1-31>", "Day of the month", months...))
	}
	end := kw("end", "Ending time and date", date())
	g[modeTimeRange] = kw("", "",
		kw("periodic", "Periodic time and date", days...),
		kw("absolute", "Absolute time and date",
			kw("start", "Starting time and date", date(end)), end).key(1),
	)
	g[modeFW].children = append(g[modeFW].children,
		kw("log-level", "Syslog level of the firewall's log messages (default warn)", fwLevelNodes()...))
}

func fwLevelNodes() []*cliNode {
	var out []*cliNode
	for _, l := range fwLogLevels {
		out = append(out, kw(l, "Level "+l).set(func(b *iosB, t []string) error { b.fw().LogLevel = t[1]; return nil }))
	}
	return out
}

// verifyGrammar is "ip|ipv6 verify unicast source reachable-via rx|any allow-default".
func verifyGrammar(v6 bool) *cliNode {
	set := func(b *iosB, t []string) error {
		v := VerifyUnicast{Interface: b.iface, IPv6: v6, Mode: t[5], AllowDefault: t[len(t)-1] == "allow-default"}
		f := b.fw()
		f.VerifyUnicast = append(slices.DeleteFunc(f.VerifyUnicast, func(x VerifyUnicast) bool {
			return x.Interface == v.Interface && x.IPv6 == v6
		}), v)
		return nil
	}
	mode := func(word, help string) *cliNode {
		return kw(word, help, kw("allow-default", "Accept a source reachable only through the default route").set(set)).set(set)
	}
	return kw("verify", "Enable per packet validation",
		kw("unicast", "Enable per packet validation for unicast",
			kw("source", "Validation by source address",
				kw("reachable-via", "Specify the reachability check",
					mode("rx", "The source is reachable through the input interface (strict)"),
					mode("any", "The source is reachable through any interface (loose)")))))
}

// clockText pads H:MM to HH:MM.
func clockText(s string) string {
	if len(s) == 4 {
		return "0" + s
	}
	return s
}

// renderTimeRanges writes the time ranges.
func renderTimeRanges(f *FirewallConfig, w func(int, string, ...any), sep func()) {
	for _, t := range f.TimeRanges {
		w(0, "time-range %s", t.Name)
		if t.Start != "" || t.End != "" {
			line := "absolute"
			if t.Start != "" {
				line += " start " + strings.ToLower(absText(t.Start))
			}
			if t.End != "" {
				line += " end " + strings.ToLower(absText(t.End))
			}
			w(1, "%s", line)
		}
		for _, p := range t.Periodic {
			w(1, "%s", p.text())
		}
	}
	if len(f.TimeRanges) > 0 {
		sep()
	}
}

// fwModeUsed tells whether firewall mode holds one of the firewall agent's settings.
func fwModeUsed(f *FirewallConfig) bool { return f.LogLevel != "" }

// renderFWMode writes those settings.
func renderFWMode(f *FirewallConfig, w func(int, string, ...any)) {
	if f.LogLevel != "" {
		w(1, "log-level %s", f.LogLevel)
	}
}
