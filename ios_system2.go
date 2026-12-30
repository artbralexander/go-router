package main

// IOS grammar and rendering of the system area's wave B settings (docs/system.md):
//
//	watchdog [device PATH] [timeout <5-3600>]
//	kron policy-list NAME
//	 cli COMMAND
//	kron occurrence NAME in [[DD:]HH:]MM|at HH:MM [DAY] oneshot|recurring
//	 policy-list NAME

import (
	"fmt"
	"slices"
	"strings"
)

const (
	modeKronPL  = "config-kron-policy"
	modeKronOcc = "config-kron-occurrence"
)

func init() {
	modePrompt[modeKronPL] = "config-kron-policy"
	modePrompt[modeKronOcc] = "config-kron-occurrence"
}

func (b *iosB) kronCfg() *KronConfig {
	s := b.sysCfg()
	if s.Kron == nil {
		s.Kron = &KronConfig{}
	}
	return s.Kron
}

func addKronGrammar(g map[string]*cliNode) *cliNode {
	occApply := func(b *iosB, t []string) error {
		// kron occurrence NAME [user U] in TIME|at HH:MM [DAY] oneshot|recurring
		o := KronOccurrence{Name: t[2]}
		i := 3
		if t[i] == "user" {
			i += 2 // IOS's user is accepted and ignored: commands run as the router
		}
		switch t[i] {
		case "in":
			n, err := parseKronIn(t[i+1])
			if err != nil {
				return fmt.Errorf("kron occurrence %s: %w", o.Name, err)
			}
			o.In = n
			i += 2
		case "at":
			o.At = t[i+1]
			i += 2
			if i < len(t)-1 {
				o.Day = strings.ToLower(t[i])
				i++
			}
		}
		o.Recurring = t[len(t)-1] == "recurring"
		k := b.kronCfg()
		for j := range k.Occurrences {
			if k.Occurrences[j].Name == o.Name {
				o.PolicyLists = k.Occurrences[j].PolicyLists
				k.Occurrences[j] = o
				b.sysst.kronOcc = o.Name
				return nil
			}
		}
		k.Occurrences = append(k.Occurrences, o)
		b.sysst.kronOcc = o.Name
		return nil
	}
	kinds := func() []*cliNode {
		return []*cliNode{
			kw("oneshot", "Run once").enter(modeKronOcc).set(occApply),
			kw("recurring", "Run again and again").enter(modeKronOcc).set(occApply),
		}
	}
	day := func() *cliNode {
		return param("DAY", "Day of the week: sun, mon, tue, wed, thu, fri or sat", kinds()...)
	}
	when := func() []*cliNode {
		return []*cliNode{
			kw("in", "Run after an interval", param("[[DD:]HH:]MM", "Interval: minutes, hours:minutes or days:hours:minutes", kinds()...)),
			kw("at", "Run at a time of day (the router's time zone)", param("HH:MM", "Time of day", append(kinds(), day())...)),
		}
	}
	g[modeKronPL] = kw("", "",
		kw("cli", "An exec command to run", param("LINE", "The command, as typed at the prompt").set(func(b *iosB, t []string) error {
			k := b.kronCfg()
			for j := range k.PolicyLists {
				if k.PolicyLists[j].Name == b.sysst.kronPL {
					k.PolicyLists[j].Commands = append(k.PolicyLists[j].Commands, t[1])
				}
			}
			return nil
		}).many()))
	g[modeKronOcc] = kw("", "",
		kw("policy-list", "A policy list to run", param("WORD", "Policy list name").set(func(b *iosB, t []string) error {
			k := b.kronCfg()
			for j := range k.Occurrences {
				if k.Occurrences[j].Name == b.sysst.kronOcc && !slices.Contains(k.Occurrences[j].PolicyLists, t[1]) {
					k.Occurrences[j].PolicyLists = append(k.Occurrences[j].PolicyLists, t[1])
				}
			}
			return nil
		}).many()))
	return kw("kron", "Command scheduler",
		kw("policy-list", "A list of exec commands to run", param("WORD", "Policy list name").enter(modeKronPL).set(func(b *iosB, t []string) error {
			k := b.kronCfg()
			b.sysst.kronPL = t[2]
			if !slices.ContainsFunc(k.PolicyLists, func(p KronPolicyList) bool { return p.Name == t[2] }) {
				k.PolicyLists = append(k.PolicyLists, KronPolicyList{Name: t[2]})
			}
			return nil
		})),
		kw("occurrence", "When to run policy lists",
			param("WORD", "Occurrence name", append(when(), kw("user", "User (accepted; commands run as the router)", param("WORD", "User name", when()...)))...)))
}

// timestampsNodes is "service timestamps log|debug datetime [msec] [localtime]
// [show-timezone] [year] | uptime [msec]".
func timestampsNodes() []*cliNode {
	apply := func(b *iosB, t []string) error {
		s := b.sysCfg()
		if s.Timestamps == nil {
			s.Timestamps = map[string]LogTimestamps{}
		}
		var v LogTimestamps
		for _, w := range t[4:] {
			switch w {
			case "msec":
				v.Msec = true
			case "localtime":
				v.Localtime = true
			case "show-timezone":
				v.ShowTZ = true
			case "year":
				v.Year = true
			}
		}
		v.Uptime = t[3] == "uptime"
		s.Timestamps[t[2]] = v
		return nil
	}
	opts := func() *cliNode {
		n := kw("", "")
		for _, o := range []struct{ w, h string }{{"msec", "Include milliseconds"}, {"localtime", "Use the router's time zone (default UTC)"},
			{"show-timezone", "Add the time zone name"}, {"year", "Include the year"}} {
			n.children = append(n.children, kw(o.w, o.h).set(apply))
		}
		for _, c := range n.children {
			c.children = n.children
		}
		return n
	}
	var out []*cliNode
	for _, k := range []struct{ w, h string }{{"log", "Timestamps of log lines"}, {"debug", "Timestamps of debug lines"}} {
		out = append(out, kw(k.w, k.h,
			kw("datetime", "Date and time", opts().children...).set(apply),
			kw("uptime", "Time since the router started", kw("msec", "Include milliseconds").set(apply)).set(apply)))
	}
	return out
}

func addSystem2Grammar(g map[string]*cliNode) {
	global := g[modeGlobal]
	service := childNamed(global, "service")
	service.children = append(service.children, kw("timestamps", "Timestamps of log lines", timestampsNodes()...))
	global.children = append(global.children, addKronGrammar(g), systemModeNode(),
		kw("security", "Infrastructure security",
			kw("passwords", "Password security",
				kw("min-length", "Minimum length of new secrets (web and SSH users)",
					param("<1-64>", "Characters").set(func(b *iosB, t []string) error { b.sysCfg().PasswordMinLength = atoi(t[3]); return nil })))),
		kw("login", "Login policy",
			kw("block-for", "Refuse a source address after repeated failed web UI logins",
				param("<1-65535>", "Seconds to refuse it",
					kw("attempts", "Failed logins",
						param("<1-65535>", "Number of failures",
							kw("within", "Time window",
								param("<1-65535>", "Seconds").set(func(b *iosB, t []string) error {
									b.sysCfg().LoginBlock = &LoginBlock{BlockFor: atoi(t[2]), Attempts: atoi(t[4]), Within: atoi(t[6])}
									return nil
								}))))))))
	setWD := func(b *iosB, t []string) error {
		w := &WatchdogConfig{}
		for i := 1; i+1 < len(t); i += 2 {
			switch t[i] {
			case "device":
				w.Device = t[i+1]
			case "timeout":
				w.Timeout = atoi(t[i+1])
			}
		}
		b.sysCfg().Watchdog = w
		return nil
	}
	wdTimeout := func(next ...*cliNode) *cliNode {
		return kw("timeout", "Seconds without a keep-alive before the system resets (default: the driver's)",
			param("<5-3600>", "Seconds", next...).set(setWD))
	}
	global.children = append(global.children,
		kw("watchdog", "Keep a hardware or software watchdog alive while the daemon is healthy",
			kw("device", "Watchdog device (default /dev/watchdog)",
				param("PATH", "Device path", wdTimeout()).set(setWD)),
			wdTimeout(),
		).set(setWD))
}

func renderSystem2(w func(depth int, f string, a ...any), c *Config) {
	s := c.System
	if s == nil {
		return
	}
	if s.Maintenance {
		w(0, "system mode maintenance")
	}
	if wd := s.Watchdog; wd != nil {
		line := "watchdog"
		if wd.Device != "" {
			line += " device " + wd.Device
		}
		if wd.Timeout != 0 {
			line += fmt.Sprintf(" timeout %d", wd.Timeout)
		}
		w(0, "%s", line)
	}
	for _, k := range []string{"debug", "log"} {
		v, ok := s.Timestamps[k]
		if !ok {
			continue
		}
		line := "service timestamps " + k
		if v.Uptime {
			line += " uptime"
		} else {
			line += " datetime"
		}
		for _, o := range []struct {
			on bool
			w  string
		}{{v.Msec, "msec"}, {v.Localtime, "localtime"}, {v.ShowTZ, "show-timezone"}, {v.Year, "year"}} {
			if o.on {
				line += " " + o.w
			}
		}
		w(0, "%s", line)
	}
	if s.PasswordMinLength != 0 {
		w(0, "security passwords min-length %d", s.PasswordMinLength)
	}
	if l := s.LoginBlock; l != nil {
		w(0, "login block-for %d attempts %d within %d", l.BlockFor, l.Attempts, l.Within)
	}
	if k := s.Kron; k != nil {
		for _, p := range k.PolicyLists {
			w(0, "kron policy-list %s", p.Name)
			for _, c := range p.Commands {
				w(1, "cli %s", c)
			}
		}
		for _, o := range k.Occurrences {
			w(0, "kron occurrence %s %s", o.Name, o.schedule())
			for _, p := range o.PolicyLists {
				w(1, "policy-list %s", p)
			}
		}
	}
}

// validateSystem2 checks the wave B settings.
func (s *SystemConfig) validateSystem2(c *Config) error {
	if err := s.Watchdog.validate(); err != nil {
		return err
	}
	if err := s.Kron.validate(); err != nil {
		return err
	}
	if s.PasswordMinLength < 0 || s.PasswordMinLength > 64 {
		return fmt.Errorf("security passwords min-length %d: must be 1-64", s.PasswordMinLength)
	}
	if err := s.LoginBlock.validate(); err != nil {
		return err
	}
	for k, v := range s.Timestamps {
		if k != "log" && k != "debug" {
			return fmt.Errorf("service timestamps %s: log or debug", k)
		}
		if v.Uptime && (v.Localtime || v.ShowTZ || v.Year) {
			return fmt.Errorf("service timestamps %s uptime: only msec applies", k)
		}
	}
	return nil
}
