package main

// IOS grammar of the event manager (eem.go):
//
//	event manager applet NAME
//	 description LINE
//	 event syslog pattern "REGEXP" [occurs N] [period S] [maxrun S]
//	 event track N state up|down|any [maxrun S]
//	 event ipsla operation-id N [reaction-type ELEMENT] [maxrun S]
//	 event none [maxrun S]
//	 action LABEL cli command "LINE"
//	 action LABEL syslog msg "LINE"
//	 action LABEL wait SECONDS
//	 action LABEL script PATH [ARG...]        (extension)

import (
	"fmt"
	"slices"
	"strconv"
	"strings"
)

const modeEEM = "config-applet"

func init() { modePrompt[modeEEM] = "config-applet" }

func (b *iosB) eemApplet() *EEMApplet {
	if b.c.EventManager == nil {
		return nil
	}
	for i := range b.c.EventManager.Applets {
		if b.c.EventManager.Applets[i].Name == b.eem {
			return &b.c.EventManager.Applets[i]
		}
	}
	return nil
}

// eemUnquote removes one pair of surrounding double quotes.
func eemUnquote(s string) string {
	s = strings.TrimSpace(s)
	if len(s) >= 2 && s[0] == '"' && s[len(s)-1] == '"' {
		return s[1 : len(s)-1]
	}
	return s
}

// parseEEMSyslog reads `"REGEXP" [occurs N] [period S] [maxrun S]` (or an unquoted
// pattern without options).
func parseEEMSyslog(s string) (*EEMEvent, error) {
	e := &EEMEvent{Type: "syslog"}
	s = strings.TrimSpace(s)
	if !strings.HasPrefix(s, `"`) {
		e.Pattern = s
		return e, nil
	}
	end := strings.IndexByte(s[1:], '"')
	if end < 0 {
		return nil, fmt.Errorf("event syslog pattern: missing closing quote")
	}
	e.Pattern = s[1 : end+1]
	opts := strings.Fields(s[end+2:])
	if len(opts)%2 != 0 {
		return nil, fmt.Errorf("event syslog pattern: options occurs N, period S, maxrun S")
	}
	for i := 0; i < len(opts); i += 2 {
		n, err := strconv.Atoi(opts[i+1])
		if err != nil || n < 1 {
			return nil, fmt.Errorf("event syslog pattern: %s %q: a positive number", opts[i], opts[i+1])
		}
		switch opts[i] {
		case "occurs":
			e.Occurs = n
		case "period":
			e.Period = n
		case "maxrun":
			e.MaxRun = n
		default:
			return nil, fmt.Errorf("event syslog pattern: unknown option %q (occurs, period, maxrun)", opts[i])
		}
	}
	return e, nil
}

func addEEMGrammar(g map[string]*cliNode) {
	setEvent := func(f func(t []string) (*EEMEvent, error)) func(b *iosB, t []string) error {
		return func(b *iosB, t []string) error {
			a := b.eemApplet()
			if a == nil {
				return fmt.Errorf("event outside an applet")
			}
			e, err := f(t)
			if err != nil {
				return err
			}
			a.Event = e
			return nil
		}
	}
	maxrun := func(f func(b *iosB, t []string) error) *cliNode {
		return kw("maxrun", "Seconds the applet may run (default 20)", param("<1-31536000>", "Seconds").set(f))
	}
	maxrunOf := func(t []string) int {
		if i := slices.Index(t, "maxrun"); i >= 0 && i+1 < len(t) {
			return atoi(t[i+1])
		}
		return 0
	}
	trackSet := setEvent(func(t []string) (*EEMEvent, error) {
		return &EEMEvent{Type: "track", Track: atoi(t[2]), State: t[4], MaxRun: maxrunOf(t)}, nil
	})
	noneSet := setEvent(func(t []string) (*EEMEvent, error) { return &EEMEvent{Type: "none", MaxRun: maxrunOf(t)}, nil })
	state := func(s, help string) *cliNode { return kw(s, help, maxrun(trackSet)).set(trackSet) }
	event := kw("event", "The event that runs the applet (one per applet)",
		kw("syslog", "A log line of the router",
			kw("pattern", "Regular expression the line must match",
				param("LINE", `"REGEXP" [occurs N] [period SECONDS] [maxrun SECONDS]`).set(setEvent(func(t []string) (*EEMEvent, error) {
					return parseEEMSyslog(t[3])
				})))),
		kw("track", "A track object changes state",
			param("<1-1000>", "Track object number",
				kw("state", "The state change",
					state("up", "Goes up"), state("down", "Goes down"), state("any", "Either")))),
		slaEEMNode(setEvent, maxrun, maxrunOf),
		kw("none", "Run by hand only (event manager run NAME)", maxrun(noneSet)).set(noneSet),
	).key(1)
	addAction := func(kind string, at int, unq bool) func(b *iosB, t []string) error {
		return func(b *iosB, t []string) error {
			a := b.eemApplet()
			if a == nil {
				return fmt.Errorf("action outside an applet")
			}
			arg := strings.Join(t[at:], " ")
			if unq {
				arg = eemUnquote(arg)
			}
			ac := EEMAction{Label: t[1], Kind: kind, Arg: arg}
			a.Actions = append(slices.DeleteFunc(a.Actions, func(x EEMAction) bool { return x.Label == ac.Label }), ac)
			slices.SortStableFunc(a.Actions, func(x, y EEMAction) int { return eemLabelCmp(x.Label, y.Label) })
			return nil
		}
	}
	action := kw("action", "An action, run in label order",
		param("LABEL", "Label: numbers separated by dots, for example 1.0",
			kw("cli", "Run a CLI command",
				kw("command", "The command", param("LINE", `"COMMAND" as typed at the prompt`).set(addAction("cli", 4, true)))),
			kw("syslog", "Write a log line",
				kw("msg", "The message", param("LINE", `"TEXT"`).set(addAction("syslog", 4, true)))),
			kw("wait", "Pause", param("<1-31536000>", "Seconds").set(addAction("wait", 3, false))),
			kw("script", "Run a program: absolute path and arguments (extension)",
				param("LINE", "PATH [ARGUMENT...]").set(addAction("script", 3, false))),
		).many().key(2))
	g[modeEEM] = kw("", "",
		kw("description", "Applet description", param("LINE", "Up to 240 characters").set(func(b *iosB, t []string) error {
			if a := b.eemApplet(); a != nil {
				a.Description = t[1]
			}
			return nil
		})),
		event, action)
	g[modeGlobal].children = append(g[modeGlobal].children,
		kw("event", "Event manager",
			kw("manager", "Event manager",
				kw("applet", "An applet: an event and its actions",
					param("WORD", "Applet name").enter(modeEEM).set(func(b *iosB, t []string) error {
						if b.c.EventManager == nil {
							b.c.EventManager = &EEMConfig{}
						}
						b.eem = t[3]
						if b.eemApplet() == nil {
							b.c.EventManager.Applets = append(b.c.EventManager.Applets, EEMApplet{Name: t[3]})
						}
						return nil
					})))))
}

func renderEEM(w func(depth int, f string, a ...any), c *Config) {
	if c.EventManager == nil {
		return
	}
	for _, a := range c.EventManager.Applets {
		w(0, "event manager applet %s", a.Name)
		if a.Description != "" {
			w(1, "description %s", a.Description)
		}
		if a.Event != nil {
			w(1, "event %s", a.Event.text())
		}
		acts := slices.Clone(a.Actions)
		slices.SortStableFunc(acts, func(x, y EEMAction) int { return eemLabelCmp(x.Label, y.Label) })
		for _, ac := range acts {
			switch ac.Kind {
			case "cli":
				w(1, `action %s cli command "%s"`, ac.Label, ac.Arg)
			case "syslog":
				w(1, `action %s syslog msg "%s"`, ac.Label, ac.Arg)
			default:
				w(1, "action %s %s %s", ac.Label, ac.Kind, ac.Arg)
			}
		}
	}
}
