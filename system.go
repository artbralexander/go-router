package main

// System management (docs/system.md): the host name, the time zone, login banners and
// the router's own name resolution. NTP is in ntp.go, logging in syslog.go, scheduled
// reloads in reload.go, users and management access in mgmt.go, system resources in
// sysinfo.go.
//
// The router drives standard files of the operating system instead of running daemons
// of its own: /etc/hostname, /etc/localtime, /etc/motd, /etc/issue, /etc/resolv.conf
// and a marked block of /etc/hosts. The first time it replaces one, it keeps the
// original under /var/lib/bgprouter/orig, and puts it back when the setting is
// removed, so that "no clock timezone" leaves the system as it found it.

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
	_ "time/tzdata" // the image has no zoneinfo: "clock timezone Europe/Berlin" needs the database
)

// SystemConfig is the system area's part of the configuration.
type SystemConfig struct {
	Timezone *ClockTimezone `json:"timezone,omitempty"`
	// "clock protocol ntp|ptp": who sets the system clock; "" is ntp (ptp_config.go)
	ClockProtocol string `json:"clock_protocol,omitempty"`
	// DomainLookup makes the router manage /etc/resolv.conf and its /etc/hosts entries
	// ("ip domain lookup"): its own name lookups then use the configured DNS.
	DomainLookup bool           `json:"domain_lookup,omitempty"`
	Banners      *BannerConfig  `json:"banners,omitempty"`
	NTP          *NTPConfig     `json:"ntp,omitempty"`
	Logging      *LoggingConfig `json:"logging,omitempty"`
	Lines        *LinesConfig   `json:"lines,omitempty"`
	// wave B (system2.go): watchdog
	Watchdog *WatchdogConfig `json:"watchdog,omitempty"`
	Kron     *KronConfig     `json:"kron,omitempty"` // command scheduler (kron.go)
	// Maintenance is "system mode maintenance" (maintenance.go)
	Maintenance bool `json:"maintenance,omitempty"`
	// login.go: "security passwords min-length N", "login block-for ..."
	PasswordMinLength int         `json:"password_min_length,omitempty"`
	LoginBlock        *LoginBlock `json:"login_block,omitempty"`
	// "service timestamps log|debug ..." (log_timestamps.go), by "log" or "debug"
	Timestamps map[string]LogTimestamps `json:"timestamps,omitempty"`
}

// ClockTimezone is "clock timezone NAME [HOURS [MINUTES]]": an IANA zone, or a fixed
// offset from UTC with a name, as on IOS.
type ClockTimezone struct {
	Name    string `json:"name"`
	Fixed   bool   `json:"fixed,omitempty"`   // the offset below, no daylight saving time
	Hours   int    `json:"hours,omitempty"`   // -23..23
	Minutes int    `json:"minutes,omitempty"` // 0..59
}

// BannerConfig holds the texts shown around a login.
type BannerConfig struct {
	MOTD  string `json:"motd,omitempty"`  // after login, also on the console (/etc/motd)
	Login string `json:"login,omitempty"` // before the password prompt (SSH banner, /etc/issue)
	Exec  string `json:"exec,omitempty"`  // when the CLI starts
}

func (s *SystemConfig) empty() bool {
	return s == nil || (!s.Maintenance && s.Timezone == nil && s.ClockProtocol == "" && !s.DomainLookup && s.Banners == nil && s.NTP == nil && s.Logging == nil && s.Lines == nil && s.Watchdog == nil && s.Kron == nil && s.PasswordMinLength == 0 && s.LoginBlock == nil && len(s.Timestamps) == 0)
}

// hostnameRE is what IOS and RFC 1123 allow in a host name: one label.
var hostnameRE = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?$`)

func validHostname(h string) error {
	if !hostnameRE.MatchString(h) {
		return fmt.Errorf("hostname %q: use letters, digits and hyphens, at most 63, not starting or ending with a hyphen", h)
	}
	return nil
}

// validateSystem checks the system area's settings; it runs from validateServices.
func (c *Config) validateSystem() error {
	if c.Hostname != "" {
		if err := validHostname(c.Hostname); err != nil {
			return err
		}
	}
	s := c.System
	if s == nil {
		return nil
	}
	if tz := s.Timezone; tz != nil {
		if _, err := tz.location(); err != nil {
			return err
		}
	}
	if b := s.Banners; b != nil {
		for _, t := range []string{b.MOTD, b.Login, b.Exec} {
			if len(t) > 4096 {
				return fmt.Errorf("banner: longer than 4096 characters")
			}
			if strings.ContainsAny(t, "\x00\r") {
				return fmt.Errorf("banner: control characters are not allowed")
			}
		}
		if *b == (BannerConfig{}) {
			s.Banners = nil
		}
	}
	if err := s.NTP.validate(c); err != nil {
		return fmt.Errorf("ntp: %w", err)
	}
	if err := s.Logging.validate(c); err != nil {
		return fmt.Errorf("logging: %w", err)
	}
	if err := s.validateSystem2(c); err != nil {
		return err
	}
	if err := s.Lines.validate(c); err != nil {
		return err
	}
	if s.empty() {
		c.System = nil
	}
	return nil
}

// ---------------------------------------------------------------- time zone

var tzNameRE = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_+/-]{0,63}$`)

// location returns the zone. A fixed zone needs a name of 3 to 6 letters, as IOS does.
func (tz *ClockTimezone) location() (*time.Location, error) {
	if tz.Fixed {
		if !regexp.MustCompile(`^[A-Za-z]{3,6}$`).MatchString(tz.Name) {
			return nil, fmt.Errorf("clock timezone %q: the name of a fixed zone is 3 to 6 letters", tz.Name)
		}
		if tz.Hours < -23 || tz.Hours > 23 || tz.Minutes < 0 || tz.Minutes > 59 {
			return nil, fmt.Errorf("clock timezone %s: offset must be -23..23 hours and 0..59 minutes", tz.Name)
		}
		return time.FixedZone(tz.Name, tz.offset()), nil
	}
	if !tzNameRE.MatchString(tz.Name) || strings.Contains(tz.Name, "..") || tz.Name == "Local" {
		return nil, fmt.Errorf("clock timezone %q: not a time zone name", tz.Name)
	}
	if tz.Hours != 0 || tz.Minutes != 0 {
		return nil, fmt.Errorf("clock timezone %s: an offset needs a fixed zone", tz.Name)
	}
	loc, err := time.LoadLocation(tz.Name)
	if err != nil {
		return nil, fmt.Errorf("clock timezone %q: unknown zone (use a name such as Europe/London, or NAME HOURS [MINUTES])", tz.Name)
	}
	return loc, nil
}

// offset is the fixed zone's offset in seconds; the minutes take the sign of the hours.
func (tz *ClockTimezone) offset() int {
	off := tz.Hours*3600 + tz.Minutes*60
	if tz.Hours < 0 {
		off = tz.Hours*3600 - tz.Minutes*60
	}
	return off
}

// systemZone is the zone the daemon shows times in (logs, show clock). time.Local is
// left alone: other goroutines read it, and changing it is not safe.
var systemZone atomic.Pointer[time.Location]

func sysLocation() *time.Location {
	if l := systemZone.Load(); l != nil {
		return l
	}
	return time.Local
}

// tzif renders a zone as a TZif version 2 file (RFC 8536), which /etc/localtime is:
// musl and busybox read it. The transitions are found by sampling the zone from 1970
// to 2100 and bisecting each change to the second; a fixed zone has none and a POSIX
// TZ footer instead.
func tzif(loc *time.Location, fixed *ClockTimezone) []byte {
	type ttinfo struct {
		off  int32
		dst  bool
		abbr string
	}
	zoneAt := func(t int64) ttinfo {
		tt := time.Unix(t, 0).In(loc)
		name, off := tt.Zone()
		return ttinfo{int32(off), tt.IsDST(), name}
	}
	var trans []int64
	var idx []uint8
	var types []ttinfo
	typeOf := func(z ttinfo) uint8 {
		for i, t := range types {
			if t == z {
				return uint8(i)
			}
		}
		types = append(types, z)
		return uint8(len(types) - 1)
	}
	start := time.Date(1970, 1, 1, 0, 0, 0, 0, time.UTC).Unix()
	end := time.Date(2100, 1, 1, 0, 0, 0, 0, time.UTC).Unix()
	cur := zoneAt(start)
	typeOf(cur)
	const step = 6 * 3600
	if fixed == nil {
		for t := start + step; t <= end && len(types) < 255; t += step {
			z := zoneAt(t)
			if z == cur {
				continue
			}
			lo, hi := t-step, t // zone(lo) == cur, zone(hi) != cur
			for hi-lo > 1 {
				mid := (lo + hi) / 2
				if zoneAt(mid) == cur {
					lo = mid
				} else {
					hi = mid
				}
			}
			trans = append(trans, hi)
			idx = append(idx, typeOf(z))
			cur = z
		}
	}
	var chars []byte
	abbrIdx := make([]uint8, len(types))
	for i, t := range types {
		if j := bytes.Index(chars, append([]byte(t.abbr), 0)); j >= 0 {
			abbrIdx[i] = uint8(j)
			continue
		}
		abbrIdx[i] = uint8(len(chars))
		chars = append(append(chars, t.abbr...), 0)
	}
	header := func(b *bytes.Buffer, timecnt, typecnt, charcnt int) {
		b.WriteString("TZif2")
		b.Write(make([]byte, 15))
		for _, n := range []int{0, 0, 0, timecnt, typecnt, charcnt} { // isut, isstd, leap, time, type, char
			_ = binary.Write(b, binary.BigEndian, uint32(n))
		}
	}
	var b bytes.Buffer
	// version 1 block: the first type only (readers of version 2 skip it)
	header(&b, 0, 1, len(types[0].abbr)+1)
	_ = binary.Write(&b, binary.BigEndian, types[0].off)
	b.WriteByte(map[bool]byte{false: 0, true: 1}[types[0].dst])
	b.WriteByte(0)
	b.WriteString(types[0].abbr)
	b.WriteByte(0)
	// version 2 block, 64-bit times
	header(&b, len(trans), len(types), len(chars))
	for _, t := range trans {
		_ = binary.Write(&b, binary.BigEndian, t)
	}
	b.Write(idx)
	for i, t := range types {
		_ = binary.Write(&b, binary.BigEndian, t.off)
		b.WriteByte(map[bool]byte{false: 0, true: 1}[t.dst])
		b.WriteByte(abbrIdx[i])
	}
	b.Write(chars)
	footer := ""
	if fixed != nil {
		footer = posixTZ(fixed)
	}
	b.WriteString("\n" + footer + "\n")
	return b.Bytes()
}

// posixTZ is the TZ string of a fixed zone: POSIX counts west of UTC as positive.
func posixTZ(tz *ClockTimezone) string {
	off := -tz.offset()
	sign := ""
	if off < 0 {
		sign, off = "-", -off
	}
	s := fmt.Sprintf("<%s>%s%d", tz.Name, sign, off/3600)
	if m := off % 3600 / 60; m != 0 {
		s += fmt.Sprintf(":%02d", m)
	}
	return s
}

// ---------------------------------------------------------------- managed files

// sysRoot is where the system files live; tests point it at a temporary directory.
var sysRoot = "/"

const sysStateDir = "var/lib/bgprouter/orig"

func sysPath(p string) string { return filepath.Join(sysRoot, p) }

// origPath is where the original of a managed file is kept.
func origPath(p string) string {
	return filepath.Join(sysRoot, sysStateDir, strings.ReplaceAll(strings.TrimPrefix(p, "/"), "/", "_"))
}

// writeSysFile replaces a system file, keeping the original the first time. A file
// that did not exist is remembered as such and removed again by restoreSysFile.
func writeSysFile(p string, data []byte, mode os.FileMode) error {
	target, orig := sysPath(p), origPath(p)
	if _, err := os.Lstat(orig); errors.Is(err, os.ErrNotExist) {
		if err := os.MkdirAll(filepath.Dir(orig), 0o700); err != nil {
			return err
		}
		old, rerr := os.ReadFile(target)
		switch {
		case rerr == nil:
			if err := os.WriteFile(orig, old, 0o600); err != nil {
				return err
			}
		case errors.Is(rerr, os.ErrNotExist):
			if err := os.WriteFile(orig+".absent", nil, 0o600); err != nil {
				return err
			}
			if err := os.WriteFile(orig, nil, 0o600); err != nil {
				return err
			}
		default:
			return rerr
		}
	}
	if cur, err := os.ReadFile(target); err == nil && bytes.Equal(cur, data) {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
		return err
	}
	// /etc/localtime is often a symbolic link into zoneinfo: replace the link, never
	// write through it
	tmp := target + ".bgprouter-tmp"
	if err := os.WriteFile(tmp, data, mode); err != nil {
		// a bind-mounted file (Docker's /etc/hosts, /etc/resolv.conf, /etc/hostname)
		// cannot be renamed over: write it in place
		return os.WriteFile(target, data, mode)
	}
	if err := os.Rename(tmp, target); err != nil {
		os.Remove(tmp)
		return os.WriteFile(target, data, mode)
	}
	return nil
}

// restoreSysFile puts back what writeSysFile replaced, if it replaced anything.
func restoreSysFile(p string) error {
	target, orig := sysPath(p), origPath(p)
	old, err := os.ReadFile(orig)
	if errors.Is(err, os.ErrNotExist) {
		return nil // never touched
	}
	if err != nil {
		return err
	}
	if _, err := os.Stat(orig + ".absent"); err == nil {
		if err := os.Remove(target); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		os.Remove(orig + ".absent")
	} else if cur, err := os.ReadFile(target); err != nil || !bytes.Equal(cur, old) {
		if err := os.WriteFile(target, old, 0o644); err != nil {
			return err
		}
	}
	return os.Remove(orig)
}

// ---------------------------------------------------------------- banners

// bannerText turns the "\n" of a one-line banner into line breaks, as the files and
// the CLI show it.
func bannerText(s string) string {
	if s == "" {
		return ""
	}
	t := strings.ReplaceAll(s, `\n`, "\n")
	if !strings.HasSuffix(t, "\n") {
		t += "\n"
	}
	return t
}

// ---------------------------------------------------------------- name resolution

const hostsBegin, hostsEnd = "# bgprouter begin (managed: changes are overwritten)", "# bgprouter end"

// resolvConf is /etc/resolv.conf for the router's own lookups: the forwarder on the
// loopback when it listens there, else the upstream servers; the domain and search
// list of the DNS configuration.
func resolvConf(c *Config, learned []netip.Addr) string {
	var sb strings.Builder
	sb.WriteString("# managed by bgprouter (ip domain lookup) - changes are overwritten\n")
	var servers []string
	if d := c.DNS; d != nil {
		if dnsListensOnLoopback(d) {
			servers = []string{"127.0.0.1"}
			if slices.Contains(d.Listen, "::1") || len(d.Listen) == 0 {
				servers = append(servers, "::1")
			}
		} else {
			servers = slices.Clone(d.Upstreams)
		}
	} else if c.WAN != nil {
		servers = slices.Clone(c.WAN.DNS)
	}
	if len(servers) == 0 {
		for _, a := range learned {
			servers = append(servers, a.String())
		}
	}
	if len(servers) > 3 {
		servers = servers[:3] // the resolver reads three
	}
	var search []string
	if d := c.DNS; d != nil {
		if d.Domain != "" {
			search = append(search, d.Domain)
		}
		for _, s := range d.Search {
			search = appendUnique(search, s)
		}
		if len(d.Search) == 0 && d.Domain == "" {
			search = append(search, "lan") // the forwarder's default domain
		}
	}
	if len(search) > 0 {
		fmt.Fprintf(&sb, "search %s\n", strings.Join(search, " "))
	}
	for _, s := range servers {
		fmt.Fprintf(&sb, "nameserver %s\n", s)
	}
	if d := c.DNS; d != nil && d.Timeout > 0 {
		fmt.Fprintf(&sb, "options timeout:%d\n", d.Timeout)
	}
	return sb.String()
}

func dnsListensOnLoopback(d *DNSConfig) bool {
	if len(d.Listen) == 0 && len(d.ListenInterfaces) == 0 {
		return true // the default listeners include 127.0.0.1 and ::1
	}
	for _, l := range d.Listen {
		if ap, err := dnsListenAddr(l); err == nil && ap.Addr().IsLoopback() && ap.Port() == 53 {
			return true
		}
	}
	return false
}

// hostsBlock lists the router's own name and the "ip host" addresses (A and AAAA,
// global records only) for the marked block of /etc/hosts.
func hostsBlock(c *Config) string {
	var lines []string
	if h := c.Hostname; h != "" {
		names := h
		if c.DNS != nil && c.DNS.Domain != "" {
			names = h + "." + c.DNS.Domain + " " + h
		}
		lines = append(lines, "127.0.1.1\t"+names)
	}
	if d := c.DNS; d != nil {
		var names []string
		for n := range d.Hosts {
			names = append(names, n)
		}
		sort.Strings(names)
		for _, n := range names {
			if strings.HasPrefix(n, "*") {
				continue
			}
			full := n
			if !strings.Contains(n, ".") && d.Domain != "" {
				full = n + "." + d.Domain + " " + n
			}
			for _, a := range strings.Fields(d.Hosts[n]) {
				if ip, err := netip.ParseAddr(a); err == nil {
					lines = append(lines, ip.String()+"\t"+full)
				}
			}
		}
	}
	return strings.Join(lines, "\n")
}

// mergeHosts replaces the marked block of an /etc/hosts text (or appends one).
func mergeHosts(old, block string) string {
	var out []string
	in := false
	for _, l := range strings.Split(strings.TrimRight(old, "\n"), "\n") {
		switch {
		case l == hostsBegin:
			in = true
		case l == hostsEnd:
			in = false
		case !in:
			out = append(out, l)
		}
	}
	for len(out) > 0 && out[len(out)-1] == "" {
		out = out[:len(out)-1]
	}
	if block != "" {
		out = append(out, hostsBegin, block, hostsEnd)
	}
	if len(out) == 0 {
		return ""
	}
	return strings.Join(out, "\n") + "\n"
}

// fmtUptime prints a duration as IOS does: "2 days, 3 hours, 4 minutes".
func fmtUptime(d time.Duration) string {
	d = d.Round(time.Minute)
	days := int(d / (24 * time.Hour))
	h := int(d % (24 * time.Hour) / time.Hour)
	m := int(d % time.Hour / time.Minute)
	var parts []string
	plural := func(n int, w string) {
		if n == 1 {
			parts = append(parts, "1 "+w)
		} else {
			parts = append(parts, strconv.Itoa(n)+" "+w+"s")
		}
	}
	if days > 0 {
		plural(days, "day")
	}
	if days > 0 || h > 0 {
		plural(h, "hour")
	}
	plural(m, "minute")
	return strings.Join(parts, ", ")
}
