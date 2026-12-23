package main

// IOS grammar of the history (history.go). IOS has no such command; the mode follows its
// style:
//
//	history
//	 max-series N
//	 save-interval MINUTES
//	 exclude interface NAME

import "slices"

const modeHistory = "config-history"

func init() { modePrompt[modeHistory] = "config-history" }

func (b *iosB) history() *HistoryConfig {
	if b.c.History == nil {
		b.c.History = &HistoryConfig{}
	}
	return b.c.History
}

func addHistoryGrammar(g map[string]*cliNode) {
	g[modeHistory] = kw("", "",
		kw("max-series", "Series kept at most (default 1000); each takes 24 KB of memory",
			param("<50-10000>", "Series").set(func(b *iosB, t []string) error { b.history().MaxSeries = atoi(t[1]); return nil })),
		kw("save-interval", "Write the history to disk this often, and at an orderly stop (default: never)",
			param("<30-10080>", "Minutes; every save writes the whole file").set(func(b *iosB, t []string) error { b.history().SaveInterval = atoi(t[1]); return nil })),
		kw("exclude", "What not to record",
			kw("interface", "An interface, or several with a pattern",
				interfaceParam("Interface name; * and ? match").set(func(b *iosB, t []string) error {
					if h, n := b.history(), linuxName(t[2]); !slices.Contains(h.ExcludeInterfaces, n) {
						h.ExcludeInterfaces = append(h.ExcludeInterfaces, n)
					}
					return nil
				}).many())),
	)
	g[modeGlobal].children = append(g[modeGlobal].children,
		kw("history", "Record traffic, load, sessions and probes for the graphs").enter(modeHistory).set(func(b *iosB, _ []string) error {
			b.history()
			return nil
		}))
}

func renderHistory(w func(indent int, format string, a ...any), sep func(), c *Config) {
	h := c.History
	if h == nil {
		return
	}
	sep()
	w(0, "history")
	if h.MaxSeries != 0 {
		w(1, "max-series %d", h.MaxSeries)
	}
	if h.SaveInterval != 0 {
		w(1, "save-interval %d", h.SaveInterval)
	}
	for _, n := range h.ExcludeInterfaces {
		w(1, "exclude interface %s", n)
	}
}
