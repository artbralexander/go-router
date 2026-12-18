package main

import "strconv"

// IOS grammar of the configuration management settings:
//
//	archive
//	 path /var/lib/bgprouter/archive
//	 maximum 50
//	configuration mode exclusive

const modeArchive = "config-archive"

func init() { modePrompt[modeArchive] = "config-archive" }

func (b *iosB) cfgMgmt() *CfgMgmtConfig {
	if b.c.ConfigMgmt == nil {
		b.c.ConfigMgmt = &CfgMgmtConfig{}
	}
	return b.c.ConfigMgmt
}

func addCfgMgmtGrammar(g map[string]*cliNode) {
	g[modeGlobal].children = append(g[modeGlobal].children,
		kw("archive", "Archive the configuration").enter(modeArchive).set(func(*iosB, []string) error { return nil }),
		kw("configuration", "Configuration access",
			kw("mode", "Configuration mode",
				kw("exclusive", `Every "configure terminal" session locks the configuration`).
					set(func(b *iosB, _ []string) error { b.cfgMgmt().Exclusive = true; return nil }))))
	g[modeArchive] = kw("", "",
		kw("path", "Directory of the configuration revisions (default: archive next to the configuration file)",
			param("WORD", "Absolute directory path").set(func(b *iosB, t []string) error {
				b.cfgMgmt().ArchivePath = t[1]
				return nil
			})),
		kw("maximum", "How many revisions to keep (default 100)",
			param("<1-1000>", "Number of revisions").set(func(b *iosB, t []string) error {
				b.cfgMgmt().ArchiveMaximum = atoi(t[1])
				return nil
			})))
}

func renderCfgMgmt(w func(depth int, f string, a ...any), m *CfgMgmtConfig) {
	if m == nil {
		return
	}
	if m.Exclusive {
		w(0, "configuration mode exclusive")
	}
	if m.ArchivePath != "" || m.ArchiveMaximum != 0 {
		w(0, "archive")
		if m.ArchivePath != "" {
			w(1, "path %s", m.ArchivePath)
		}
		if m.ArchiveMaximum != 0 {
			w(1, "maximum %s", strconv.Itoa(m.ArchiveMaximum))
		}
	}
}
