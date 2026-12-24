package main

// Connection tracking settings: "ip nat translation ..." timeouts and the size of
// the table. Linux keeps one connection table for NAT and the stateful firewall,
// so these apply to every tracked connection, not only translated ones. They are
// written to the kernel's sysctls; the values found before the first change are
// remembered in a file under /run, so that removing a setting puts back what the
// system had, also across a restart of the daemon (a reboot clears both).

import (
	"encoding/json"
	"fmt"
	"log/slog"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
)

// ConntrackConfig is "ip nat translation ...". Zero means the kernel's value.
type ConntrackConfig struct {
	Timeout       int `json:"timeout,omitempty"`        // other protocols
	TCPTimeout    int `json:"tcp_timeout,omitempty"`    // established TCP
	UDPTimeout    int `json:"udp_timeout,omitempty"`    // UDP, one-way and both ways
	ICMPTimeout   int `json:"icmp_timeout,omitempty"`   // ICMP and ICMPv6
	FinRstTimeout int `json:"finrst_timeout,omitempty"` // TCP closing states
	SynTimeout    int `json:"syn_timeout,omitempty"`    // TCP opening states
	MaxEntries    int `json:"max_entries,omitempty"`    // nf_conntrack_max
}

// ctSetting is one "ip nat translation" keyword and the sysctls it sets.
type ctSetting struct {
	word, help string
	field      func(*ConntrackConfig) *int
	sysctls    []string
	max        int
}

const ctMaxTimeout = 2147483 // seconds; the kernel keeps timeouts in jiffies

var ctSettings = []ctSetting{
	{"timeout", "Timeout for protocols without their own (generic)", func(c *ConntrackConfig) *int { return &c.Timeout },
		[]string{"nf_conntrack_generic_timeout"}, ctMaxTimeout},
	{"tcp-timeout", "Timeout for established TCP connections", func(c *ConntrackConfig) *int { return &c.TCPTimeout },
		[]string{"nf_conntrack_tcp_timeout_established"}, ctMaxTimeout},
	{"udp-timeout", "Timeout for UDP flows", func(c *ConntrackConfig) *int { return &c.UDPTimeout },
		[]string{"nf_conntrack_udp_timeout", "nf_conntrack_udp_timeout_stream"}, ctMaxTimeout},
	{"icmp-timeout", "Timeout for ICMP and ICMPv6", func(c *ConntrackConfig) *int { return &c.ICMPTimeout },
		[]string{"nf_conntrack_icmp_timeout", "nf_conntrack_icmpv6_timeout"}, ctMaxTimeout},
	{"finrst-timeout", "Timeout for TCP connections after a FIN or RST", func(c *ConntrackConfig) *int { return &c.FinRstTimeout },
		[]string{"nf_conntrack_tcp_timeout_fin_wait", "nf_conntrack_tcp_timeout_close_wait", "nf_conntrack_tcp_timeout_last_ack",
			"nf_conntrack_tcp_timeout_time_wait", "nf_conntrack_tcp_timeout_close"}, ctMaxTimeout},
	{"syn-timeout", "Timeout for TCP connections being opened", func(c *ConntrackConfig) *int { return &c.SynTimeout },
		[]string{"nf_conntrack_tcp_timeout_syn_sent", "nf_conntrack_tcp_timeout_syn_recv"}, ctMaxTimeout},
	{"max-entries", "Size of the connection table", func(c *ConntrackConfig) *int { return &c.MaxEntries },
		[]string{"nf_conntrack_max"}, 1<<31 - 1},
}

func (c *ConntrackConfig) validate() error {
	if c == nil {
		return nil
	}
	for _, s := range ctSettings {
		if v := *s.field(c); v < 0 || v > s.max {
			return fmt.Errorf("ip nat translation %s: %d is out of range 1-%d", s.word, v, s.max)
		}
	}
	return nil
}

// sysctls is what the configuration asks the kernel for.
func (c *ConntrackConfig) sysctls() map[string]string {
	out := map[string]string{}
	if c == nil {
		return out
	}
	for _, s := range ctSettings {
		if v := *s.field(c); v > 0 {
			for _, k := range s.sysctls {
				out[k] = strconv.Itoa(v)
			}
		}
	}
	return out
}

// natTranslationGrammar is "ip nat translation ...".
func natTranslationGrammar() *cliNode {
	var ch []*cliNode
	for _, s := range ctSettings {
		ch = append(ch, kw(s.word, s.help,
			param(fmt.Sprintf("<1-%d>", s.max), map[bool]string{true: "Entries", false: "Seconds"}[s.word == "max-entries"]).set(func(b *iosB, t []string) error {
				if b.c.Conntrack == nil {
					b.c.Conntrack = &ConntrackConfig{}
				}
				*s.field(b.c.Conntrack) = atoi(t[4])
				return nil
			})))
	}
	ch[len(ch)-1].with(cgnMaxEntriesGrammar()...) // max-entries of hosts and VRFs (ios_cgnat.go)
	return kw("translation", "NAT translation and connection tracking timeouts and limits", ch...)
}

// renderConntrack writes the "ip nat translation" lines.
func renderConntrack(c *ConntrackConfig, w func(int, string, ...any), sep func()) {
	if c == nil {
		return
	}
	n := 0
	for _, s := range ctSettings {
		if v := *s.field(c); v > 0 {
			w(0, "ip nat translation %s %d", s.word, v)
			n++
		}
	}
	if n > 0 {
		sep()
	}
}

// ---------------------------------------------------------------- runtime

var (
	ctMu sync.Mutex
	// ctSaved is where the values found before the first change are kept.
	ctSaved = "/run/bgprouter/conntrack-sysctl.json"
	// ctProc is where the sysctls are; tests point it elsewhere.
	ctProc = "/proc/sys/net/netfilter"
	// ctErrors are the settings the kernel refused at the last apply.
	ctErrors = map[string]string{}
)

func ctRead(name string) (string, error) {
	b, err := os.ReadFile(filepath.Join(ctProc, name))
	return strings.TrimSpace(string(b)), err
}

func ctWrite(name, val string) error {
	if cur, err := ctRead(name); err == nil && cur == val {
		return nil
	}
	return os.WriteFile(filepath.Join(ctProc, name), []byte(val), 0o644)
}

// ctApply makes the kernel's connection tracking settings match c, and puts
// back the original value of each setting that is no longer configured. A
// setting the kernel refuses (no conntrack module, or a container that cannot
// write /proc/sys) is logged and shown by "show conntrack statistics"; the
// rest still applies.
func ctApply(c *ConntrackConfig) { ctApplyExtra(c, nil) }

// ctApplyExtra is ctApply with further settings other features need (the SYN
// proxy's nf_conntrack_tcp_loose), saved and restored the same way.
func ctApplyExtra(c *ConntrackConfig, extra map[string]string) {
	ctMu.Lock()
	defer ctMu.Unlock()
	saved := map[string]string{}
	if b, err := os.ReadFile(ctSaved); err == nil {
		if err := json.Unmarshal(b, &saved); err != nil {
			slog.Warn("conntrack: ignoring a damaged file of saved settings", "file", ctSaved, "err", err)
			saved = map[string]string{}
		}
	}
	want := c.sysctls()
	maps.Copy(want, extra)
	errs := map[string]string{}
	for _, k := range slices.Sorted(maps.Keys(want)) {
		if _, ok := saved[k]; !ok {
			cur, err := ctRead(k)
			if err != nil {
				errs[k] = err.Error()
				slog.Warn("conntrack: cannot read setting", "sysctl", k, "err", err)
				continue
			}
			saved[k] = cur
		}
		if err := ctWrite(k, want[k]); err != nil {
			errs[k] = err.Error()
			slog.Warn("conntrack: kernel refused setting", "sysctl", k, "value", want[k], "err", err)
		}
	}
	for _, k := range slices.Sorted(maps.Keys(saved)) {
		if _, ok := want[k]; ok {
			continue
		}
		if err := ctWrite(k, saved[k]); err != nil {
			errs[k] = err.Error()
			slog.Warn("conntrack: cannot restore setting", "sysctl", k, "value", saved[k], "err", err)
			continue
		}
		delete(saved, k)
	}
	if len(saved) == 0 {
		os.Remove(ctSaved)
	} else if b, err := json.Marshal(saved); err == nil {
		if err := os.MkdirAll(filepath.Dir(ctSaved), 0o755); err == nil {
			err = os.WriteFile(ctSaved, b, 0o644)
		}
		if err != nil {
			slog.Warn("conntrack: cannot remember the original settings", "file", ctSaved, "err", err)
		}
	}
	ctErrors = errs
}

// ConntrackSetting is one setting as the kernel has it now.
type ConntrackSetting struct {
	Command    string `json:"command"` // ip nat translation WORD
	Sysctl     string `json:"sysctl"`
	Value      string `json:"value"`
	Configured int    `json:"configured,omitempty"`
	Error      string `json:"error,omitempty"`
}

// ctSettingsStatus reads every setting back from the kernel.
func ctSettingsStatus(c *ConntrackConfig) []ConntrackSetting {
	ctMu.Lock()
	defer ctMu.Unlock()
	var out []ConntrackSetting
	for _, s := range ctSettings {
		for _, k := range s.sysctls {
			st := ConntrackSetting{Command: s.word, Sysctl: k, Error: ctErrors[k]}
			if c != nil {
				st.Configured = *s.field(c)
			}
			v, err := ctRead(k)
			if err != nil {
				v = "-"
			}
			st.Value = v
			out = append(out, st)
		}
	}
	return out
}
