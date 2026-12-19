package main

import (
	"fmt"
	"net/url"
	"strconv"
	"strings"
)

// IOS grammar of the configuration management settings:
//
//	archive
//	 path /var/lib/bgprouter/archive
//	 maximum 50
//	 path https://user:PASSWORD@backup.example.net/cfg/$h-$t [vrf NAME] [include-secrets]
//	 write-memory
//	 time-period 1440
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
		kw("path", "Directory of the configuration revisions, or a URL to copy the configuration to",
			param("WORD", "Absolute directory path, or scp://, sftp://, http:// or https:// URL of a file ($h host name, $t time)",
				kw("vrf", "Upload through a VRF", param("NAME", "VRF name",
					kw("include-secrets", "Upload the configuration with its secrets").set(setArchivePath)).set(setArchivePath)),
				kw("include-secrets", "Upload the configuration with its secrets").set(setArchivePath),
			).set(setArchivePath)),
		kw("write-memory", "Copy the configuration to the remote path at every \"write memory\"").
			set(func(b *iosB, _ []string) error { b.cfgMgmt().WriteMemory = true; return nil }),
		kw("time-period", "Copy the configuration to the remote path periodically, when it changed",
			param("<1-525600>", "Minutes").set(func(b *iosB, t []string) error {
				b.cfgMgmt().TimePeriod = atoi(t[1])
				return nil
			})),
		kw("maximum", "How many revisions to keep (default 100)",
			param("<1-1000>", "Number of revisions").set(func(b *iosB, t []string) error {
				b.cfgMgmt().ArchiveMaximum = atoi(t[1])
				return nil
			})))
}

// setArchivePath reads "path DIR" or "path URL [vrf NAME] [include-secrets]".
func setArchivePath(b *iosB, t []string) error {
	m := b.cfgMgmt()
	if !isBackupURL(t[1]) {
		if len(t) > 2 {
			return fmt.Errorf("archive path %s: vrf and include-secrets apply to a URL", t[1])
		}
		m.ArchivePath = t[1]
		return nil
	}
	u, err := url.Parse(t[1])
	if err != nil {
		return fmt.Errorf("archive path: %v", err)
	}
	m.BackupPassword = ""
	if pw, ok := u.User.Password(); ok {
		m.BackupPassword = pw
		u.User = url.User(u.User.Username())
	}
	m.BackupURL = strings.Replace(u.String(), "%24", "$", -1)
	m.BackupVRF, m.BackupSecrets = "", false
	for i := 2; i < len(t); i++ {
		switch t[i] {
		case "vrf":
			i++
			m.BackupVRF = t[i]
		case "include-secrets":
			m.BackupSecrets = true
		}
	}
	return nil
}

// backupURLText is the URL with its password, as "path" takes it.
func backupURLText(m *CfgMgmtConfig) string {
	if m.BackupPassword == "" {
		return m.BackupURL
	}
	u, err := url.Parse(m.BackupURL)
	if err != nil || u.User == nil {
		return m.BackupURL
	}
	u.User = url.UserPassword(u.User.Username(), m.BackupPassword)
	return strings.Replace(u.String(), "%24", "$", -1)
}

func renderCfgMgmt(w func(depth int, f string, a ...any), m *CfgMgmtConfig) {
	if m == nil {
		return
	}
	if m.Exclusive {
		w(0, "configuration mode exclusive")
	}
	if m.ArchivePath != "" || m.ArchiveMaximum != 0 || m.BackupURL != "" || m.WriteMemory || m.TimePeriod != 0 {
		w(0, "archive")
		if m.ArchivePath != "" {
			w(1, "path %s", m.ArchivePath)
		}
		if m.ArchiveMaximum != 0 {
			w(1, "maximum %s", strconv.Itoa(m.ArchiveMaximum))
		}
		if m.BackupURL != "" {
			line := "path " + backupURLText(m)
			if m.BackupVRF != "" {
				line += " vrf " + m.BackupVRF
			}
			if m.BackupSecrets {
				line += " include-secrets"
			}
			w(1, "%s", line)
		}
		if m.WriteMemory {
			w(1, "write-memory")
		}
		if m.TimePeriod != 0 {
			w(1, "time-period %d", m.TimePeriod)
		}
	}
}
