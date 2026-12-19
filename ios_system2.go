package main

// IOS grammar and rendering of the system area's wave B settings (docs/system.md):
//
//	watchdog [device PATH] [timeout <5-3600>]

import (
	"fmt"
	"strings"
)

func addSystem2Grammar(g map[string]*cliNode) {
	global := g[modeGlobal]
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
}

// validateSystem2 checks the wave B settings.
func (s *SystemConfig) validateSystem2(c *Config) error {
	if err := s.Watchdog.validate(); err != nil {
		return err
	}
	_ = strings.TrimSpace
	return nil
}
