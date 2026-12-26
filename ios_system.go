package main

// IOS grammar and rendering of the system area (docs/system.md):
//
//	clock timezone CET 1 0 | clock timezone Europe/Berlin
//	ip domain lookup
//	banner motd ^CAuthorised access only^C
//	ntp server [vrf V] HOST [key N] [prefer] [source IF] [version N] [iburst] [minpoll N] [maxpoll N]
//	ntp authentication-key N md5|sha1|sha256 KEY / ntp authenticate / ntp trusted-key N
//	ntp source IF / ntp access-group serve-only ACL / ntp master [STRATUM] / no ntp update-clock
//	logging host ADDRESS|NAME [vrf V] [transport udp|tcp|tls [port N] [ca-file PATH]]
//	logging trap|console LEVEL / logging buffered [SIZE] [LEVEL] / logging facility localN
//	logging source-interface IF / logging persistent [url DIR] [size N] [filesize N]
//	logging level SUBSYSTEM LEVEL
//	username NAME privilege N secret PASSWORD / username NAME ssh privilege N
//	ip http access-class [ipv6] ACL / ip http vrf NAME
//	line vty 0 4 / line console 0
//	 exec-timeout MIN [SEC] / access-class ACL in / ipv6 access-class ACL in

import (
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"sort"
	"strconv"
	"strings"
)

const modeLine = "config-line"

func init() { modePrompt[modeLine] = "config-line" }

// iosSystem is the parser state of the system area.
type iosSystem struct {
	line    string // current "line": vty or console
	kronPL  string // current "kron policy-list" (ios_system2.go)
	kronOcc string // current "kron occurrence"
}

func (b *iosB) sysCfg() *SystemConfig {
	if b.c.System == nil {
		b.c.System = &SystemConfig{}
	}
	return b.c.System
}

func (b *iosB) ntpCfg() *NTPConfig {
	s := b.sysCfg()
	if s.NTP == nil {
		s.NTP = &NTPConfig{}
	}
	return s.NTP
}

func (b *iosB) logCfg() *LoggingConfig {
	s := b.sysCfg()
	if s.Logging == nil {
		s.Logging = &LoggingConfig{}
	}
	return s.Logging
}

func (b *iosB) lineCfg() *LineSettings {
	s := b.sysCfg()
	if s.Lines == nil {
		s.Lines = &LinesConfig{}
	}
	if b.sysst.line == "console" {
		if s.Lines.Console == nil {
			s.Lines.Console = &LineSettings{}
		}
		return s.Lines.Console
	}
	if s.Lines.VTY == nil {
		s.Lines.VTY = &LineSettings{}
	}
	return s.Lines.VTY
}

func (b *iosB) web() *WebConfig {
	if b.c.Web == nil {
		b.c.Web = &WebConfig{}
	}
	return b.c.Web
}

// webUser adds a web UI user: the first is Web.Username, the others Web.Users.
func (b *iosB) webUser(name, secret string, priv int) {
	w := b.web()
	if priv == privAdmin {
		priv = 0
	}
	if w.Username == "" || w.Username == name {
		w.Username, w.Password, w.Privilege, w.View = name, secret, priv, ""
		return
	}
	for i := range w.Users {
		if w.Users[i].Name == name {
			w.Users[i].Password, w.Users[i].Privilege, w.Users[i].View = secret, priv, ""
			return
		}
	}
	w.Users = append(w.Users, WebUser{Name: name, Password: secret, Privilege: priv})
}

var severityWords = func() []*cliNode {
	help := []string{"Immediate action needed", "Immediate action needed", "Critical conditions", "Error conditions",
		"Warning conditions", "Normal but significant conditions", "Informational messages", "Debugging messages"}
	var out []*cliNode
	for i, l := range logLevels {
		out = append(out, kw(l, fmt.Sprintf("%s (severity=%d)", help[i], i)))
	}
	return out
}

// levelNodes are the severity keywords and numbers, each applying f with the token.
func severityNodes(f func(b *iosB, level string, t []string) error, children ...*cliNode) []*cliNode {
	var out []*cliNode
	for _, n := range severityWords() {
		word := n.word
		n.children = children
		out = append(out, n.set(func(b *iosB, t []string) error { return f(b, word, t) }))
	}
	out = append(out, param("<0-7>", "Logging severity level", children...).set(func(b *iosB, t []string) error {
		n, _ := strconv.Atoi(t[len(t)-1])
		return f(b, logLevels[n], t)
	}))
	return out
}

// ntpServerNodes is HOST and its options, in any order; keyLen identifies the line.
func ntpServerNodes(keyLen int) []*cliNode {
	apply := func(b *iosB, t []string) error {
		s, err := parseNTPServerTokens(t)
		if err != nil {
			return err
		}
		n := b.ntpCfg()
		for i := range n.Servers {
			if n.Servers[i].Host == s.Host && n.Servers[i].VRF == s.VRF {
				n.Servers[i] = s
				return nil
			}
		}
		n.Servers = append(n.Servers, s)
		return nil
	}
	var opts []*cliNode
	leaf := func(n *cliNode) *cliNode { return n.set(apply).many().key(keyLen) }
	opts = []*cliNode{
		kw("key", "Authentication key", leaf(param("<1-65535>", "Key number"))),
		leaf(kw("prefer", "Prefer this server")),
		kw("source", "Interface for the source address", leaf(newIfaceParam("Interface name"))),
		kw("version", "NTP version", leaf(param("<3-4>", "Version number"))),
		leaf(kw("iburst", "Four quick exchanges at the start")),
		kw("minpoll", "Shortest poll interval", leaf(param("<4-17>", "log2 seconds"))),
		kw("maxpoll", "Longest poll interval", leaf(param("<4-17>", "log2 seconds"))),
	}
	for _, o := range opts {
		if o.apply != nil {
			o.children = opts
		} else {
			o.children[0].children = opts
		}
	}
	host := func(word, help string) *cliNode { return leaf(param(word, help, opts...)) }
	return []*cliNode{host("WORD", "Server address (IPv4 or IPv6) or host name")}
}

// parseNTPServerTokens reads "ntp server [vrf V] HOST [options]".
func parseNTPServerTokens(t []string) (NTPServer, error) {
	var s NTPServer
	i := 2
	if i < len(t) && t[i] == "vrf" {
		if i+1 >= len(t) {
			return s, fmt.Errorf("ntp server vrf: no name")
		}
		s.VRF = t[i+1]
		i += 2
	}
	if i >= len(t) {
		return s, fmt.Errorf("ntp server: no address")
	}
	s.Host = t[i]
	for i++; i < len(t); i++ {
		arg := func() int {
			if i+1 < len(t) {
				i++
				return atoi(t[i])
			}
			return 0
		}
		switch t[i] {
		case "key":
			s.Key = arg()
		case "prefer":
			s.Prefer = true
		case "source":
			if i+1 < len(t) {
				i++
				s.Source = t[i]
			}
		case "version":
			s.Version = arg()
		case "iburst":
			s.IBurst = true
		case "minpoll":
			s.MinPoll = arg()
		case "maxpoll":
			s.MaxPoll = arg()
		}
	}
	return s, nil
}

// loggingHostNodes is "ADDRESS|NAME [transport udp|tcp|tls [port N] [ca-file PATH]]".
func loggingHostNodes(keyLen int) []*cliNode {
	var apply func(b *iosB, t []string) error
	tlsCA := func() *cliNode {
		return kw("ca-file", "Verify the server with these CA certificates instead of the system's (PEM)",
			param("PATH", "Absolute path of a PEM file").set(func(b *iosB, t []string) error { return apply(b, t) }).many().key(keyLen))
	}
	tlsTP := func() *cliNode { // PKI (pki.go)
		return kw("trustpoint", "Verify the server with a trustpoint's CA certificates and present its certificate",
			param("WORD", "Trustpoint name").set(func(b *iosB, t []string) error { return apply(b, t) }).many().key(keyLen))
	}
	apply = func(b *iosB, t []string) error {
		h := SyslogHost{}
		i := 2
		if t[i] == "ipv6" {
			i++
		}
		if t[i] == "vrf" {
			h.VRF = t[i+1]
			i += 2
		}
		if t[i] == "ipv6" { // logging host vrf V ipv6 ADDRESS
			i++
		}
		h.Host = t[i]
		for i++; i < len(t); i++ {
			switch t[i] {
			case "vrf":
				h.VRF = t[i+1]
				i++
			case "transport":
				h.Transport = t[i+1]
				i++
			case "port":
				h.Port = atoi(t[i+1])
				i++
			case "ca-file":
				h.CAFile = t[i+1]
				i++
			case "trustpoint": // PKI (pki.go)
				h.TrustPoint = t[i+1]
				i++
			}
		}
		l := b.logCfg()
		for j := range l.Hosts {
			if l.Hosts[j].Host == h.Host && l.Hosts[j].VRF == h.VRF {
				l.Hosts[j] = h
				return nil
			}
		}
		l.Hosts = append(l.Hosts, h)
		return nil
	}
	leaf := func(n *cliNode) *cliNode { return n.set(apply).many().key(keyLen) }
	transports := func() *cliNode {
		return kw("transport", "Transport protocol",
			leaf(kw("udp", "UDP (default port 514)", kw("port", "Port", leaf(param("<1-65535>", "Port number"))))),
			leaf(kw("tcp", "TCP with octet counting (RFC 6587)", kw("port", "Port", leaf(param("<1-65535>", "Port number"))))),
			leaf(kw("tls", "TLS (RFC 5425, default port 6514); the server certificate is verified",
				kw("port", "Port", leaf(param("<1-65535>", "Port number", tlsCA(), tlsTP()))), tlsCA(), tlsTP())))
	}
	transport := transports()
	vrf := func() *cliNode {
		return kw("vrf", "VRF the server is reached in", leaf(param("WORD", "VRF name", transport)))
	}
	host := func(word, help string) *cliNode { return leaf(param(word, help, vrf(), transport)) }
	v4 := host("WORD", "Syslog server address (IPv4 or IPv6) or host name")
	keyLen++ // for the word "ipv6"
	transport = transports()
	return []*cliNode{v4, kw("ipv6", "IPv6 syslog server", host("X:X::X", "Syslog server address"))}
}

func addSystemGrammar(g map[string]*cliNode) {
	global := g[modeGlobal]
	tzMinutes := param("<0-59>", "Minutes offset from UTC").set(func(b *iosB, t []string) error {
		b.sysCfg().Timezone = &ClockTimezone{Name: t[2], Fixed: true, Hours: atoi(t[3]), Minutes: atoi(t[4])}
		return nil
	})
	tzHours := param("HOURS", "Hours offset from UTC (-23 to 23)", tzMinutes).set(func(b *iosB, t []string) error {
		h, err := strconv.Atoi(t[3])
		if err != nil {
			return fmt.Errorf("clock timezone: %q is not a number of hours", t[3])
		}
		b.sysCfg().Timezone = &ClockTimezone{Name: t[2], Fixed: true, Hours: h}
		return nil
	})
	banner := func(word, help string, set func(*BannerConfig, string)) *cliNode {
		return kw(word, help, param("LINE", "c banner-text c, where 'c' is a delimiting character (\\n for a new line)").set(func(b *iosB, t []string) error {
			text, err := parseBanner(t[2])
			if err != nil {
				return err
			}
			s := b.sysCfg()
			if s.Banners == nil {
				s.Banners = &BannerConfig{}
			}
			set(s.Banners, text)
			return nil
		}))
	}
	global.children = append(global.children,
		kw("clock", "Configure time-of-day clock", clockProtocolNode(), // ios_ptp.go
			kw("timezone", "Configure time zone",
				param("WORD", "Zone name: Europe/Berlin, or a short name with an offset (CET 1 0)", tzHours).set(func(b *iosB, t []string) error {
					b.sysCfg().Timezone = &ClockTimezone{Name: t[2]}
					return nil
				}))),
		kw("banner", "Define a login banner",
			banner("motd", "Message of the day: after login, on SSH and the console", func(c *BannerConfig, s string) { c.MOTD = s }),
			banner("login", "Before the password prompt (SSH and console)", func(c *BannerConfig, s string) { c.Login = s }),
			banner("exec", "When the CLI starts", func(c *BannerConfig, s string) { c.Exec = s })),
		kw("ntp", "Configure NTP",
			kw("server", "Configure NTP server", append(ntpServerNodes(3),
				kw("vrf", "VRF the server is reached in", param("WORD", "VRF name", ntpServerNodes(5)...)))...),
			kw("authentication-key", "Authentication key for trusted time sources",
				param("<1-65535>", "Key number",
					kw("md5", "MD5 authentication", param("WORD", "Key (1-64 characters)").set(ntpKeyApply).many().key(3)),
					kw("sha1", "SHA-1 authentication", param("WORD", "Key (1-64 characters)").set(ntpKeyApply).many().key(3)),
					kw("sha256", "SHA-256 authentication", param("WORD", "Key (1-64 characters)").set(ntpKeyApply).many().key(3)))),
			kw("authenticate", "Use only authenticated time sources").set(func(b *iosB, _ []string) error {
				b.ntpCfg().Authenticate = true
				return nil
			}),
			kw("trusted-key", "Key that may authenticate a time source",
				param("<1-65535>", "Key number").set(func(b *iosB, t []string) error {
					n := b.ntpCfg()
					if id := atoi(t[2]); !slices.Contains(n.TrustedKeys, id) {
						n.TrustedKeys = append(n.TrustedKeys, id)
					}
					return nil
				}).many()),
			kw("source", "Interface for the source address of every server",
				newIfaceParam("Interface name").set(func(b *iosB, t []string) error { b.ntpCfg().Source = t[2]; return nil })),
			svcVRFNode("The router's NTP server answers only in this VRF (repeat for more)", func(b *iosB, v string) {
				b.ntpCfg().VRFs = appendUnique(b.ntpCfg().VRFs, v)
			}),
			kw("access-group", "Control access to the router's NTP server",
				kw("serve-only", "Answer time requests from the permitted clients",
					param("WORD", "Standard or IPv6 access list").set(func(b *iosB, t []string) error { b.ntpCfg().ServeACL = t[3]; return nil }))),
			kw("master", "Serve time even when not synchronised",
				param("<1-15>", "Stratum (default 8)").set(func(b *iosB, t []string) error { b.ntpCfg().Master = atoi(t[2]); return nil })).
				set(func(b *iosB, _ []string) error { b.ntpCfg().Master = 8; return nil }),
			kw("update-clock", "Set the system clock from NTP (default; \"no\" only measures)").negatable().
				set(func(b *iosB, t []string) error { b.ntpCfg().NoUpdateTime = t[0] == "no"; return nil })),
		kw("logging", "Modify message logging facilities",
			kw("host", "Set syslog server address and parameters", append(loggingHostNodes(3),
				kw("vrf", "VRF the server is reached in", param("WORD", "VRF name", loggingHostNodes(5)...)))...),
			kw("trap", "Severity sent to syslog servers (default informational)",
				severityNodes(func(b *iosB, l string, _ []string) error { b.logCfg().Trap = l; return nil })...),
			kw("console", "Severity written to the console log (default informational)",
				severityNodes(func(b *iosB, l string, _ []string) error { b.logCfg().Console = l; return nil })...),
			kw("buffered", "Buffer for \"show logging\"",
				append(severityNodes(bufferedApply),
					param("<4096-67108864>", "Buffer size in bytes (default 262144)", severityNodes(bufferedApply)...).
						set(func(b *iosB, t []string) error { return bufferedApply(b, "", t) }))...),
			kw("facility", "Facility of the messages sent to syslog servers",
				param("WORD", "local0 to local7 (default local7)").set(func(b *iosB, t []string) error { b.logCfg().Facility = t[2]; return nil })),
			kw("source-interface", "Interface for the source address of syslog messages",
				newIfaceParam("Interface name").set(func(b *iosB, t []string) error { b.logCfg().Source = t[2]; return nil })),
			persistentNode(),
			kw("level", "Severity a subsystem generates (default informational)",
				param("WORD", "Subsystem: bgp, ospf, isis, bfd, dhcp, dns, ssh, ntp, ...",
					severityNodes(func(*iosB, string, []string) error { return nil })...))),
		kw("line", "Configure a terminal line",
			kw("vty", "Virtual terminal (SSH)",
				param("<0-15>", "First line number", param("<0-15>", "Last line number").enter(modeLine).set(lineEnter("vty"))).
					enter(modeLine).set(lineEnter("vty"))),
			kw("console", "Primary terminal line",
				param("<0-0>", "Line number").enter(modeLine).set(lineEnter("console")))),
	)
	// "logging level WORD LEVEL": the level nodes need the subsystem token
	for _, n := range childNamed(childNamed(global, "logging"), "level").children[0].children {
		word := n.word
		n.apply = func(b *iosB, t []string) error {
			l := b.logCfg()
			if l.Levels == nil {
				l.Levels = map[string]string{}
			}
			lvl := word
			if n, err := strconv.Atoi(t[3]); err == nil && n >= 0 && n <= 7 {
				lvl = logLevels[n]
			}
			l.Levels[strings.ToLower(t[2])] = lvl
			return nil
		}
		n.multi, n.keyLen = true, 3
	}
	// username NAME privilege N secret PASSWORD, username NAME ssh privilege N
	user := childNamed(global, "username").children[0]
	user.children = append(user.children, kw("privilege", "Set user privilege level",
		param("<0-15>", "User privilege level: 15 changes the configuration, lower only looks",
			kw("secret", "Specify the password (web UI)",
				param("LINE", "The password, or a $6$ hash").set(func(b *iosB, t []string) error {
					b.webUser(t[1], t[5], atoi(t[3]))
					return nil
				}).key(2)))))
	ssh := childNamed(user, "ssh")
	ssh.children = append(ssh.children, kw("privilege", "Privilege level of the SSH user's CLI",
		param("<1-15>", "15 changes the configuration, lower only looks").set(func(b *iosB, t []string) error {
			u := b.sshUser(t[1])
			u.Privilege = atoi(t[4])
			if u.Privilege == privAdmin {
				u.Privilege = 0
			}
			return nil
		})))
	// ip domain lookup: the router's own resolver (the DNS area owns the rest of "ip domain")
	ip := childNamed(global, "ip")
	lookup := childNamed(childNamed(ip, "domain"), "lookup")
	lookup.set(func(b *iosB, _ []string) error { b.sysCfg().DomainLookup = true; return nil }).many()
	lookup.help = "The router's own name lookups use the configured DNS (writes /etc/resolv.conf)"
	// ip http access-class [ipv6] ACL, ip http vrf NAME
	http := childNamed(ip, "http")
	http.children = append(http.children,
		kw("access-class", "Restrict access to the web UI by source address",
			param("WORD", "Standard access list").set(func(b *iosB, t []string) error { b.web().AccessClass = t[3]; return nil }),
			kw("ipv6", "IPv6 access list", param("WORD", "IPv6 access list").set(func(b *iosB, t []string) error { b.web().AccessClass6 = t[4]; return nil }))),
		svcVRFNode("Serve the web UI only in this VRF (repeat for more)", func(b *iosB, v string) {
			b.web().VRFs = appendUnique(b.web().VRFs, v)
		}))
	g[modeLine] = kw("", "",
		kw("exec-timeout", "Log out after this long without input (default: never)",
			param("<0-35791>", "Minutes", param("<0-2147483>", "Seconds").set(func(b *iosB, t []string) error {
				b.lineCfg().ExecTimeout = atoi(t[1])*60 + atoi(t[2])
				return nil
			})).set(func(b *iosB, t []string) error { b.lineCfg().ExecTimeout = atoi(t[1]) * 60; return nil })),
		kw("session-limit", "At most this many CLI sessions at once (vty; root on the console or API socket is never refused)",
			param("<1-64>", "Sessions").set(func(b *iosB, t []string) error { b.lineCfg().SessionLimit = atoi(t[1]); return nil })),
		kw("access-class", "Filter SSH logins by source address",
			param("WORD", "Standard access list", kw("in", "Incoming connections").set(func(b *iosB, t []string) error {
				b.lineCfg().AccessClass = t[1]
				return nil
			}))),
		kw("ipv6", "IPv6 options", kw("access-class", "Filter SSH logins by IPv6 source address",
			param("WORD", "IPv6 access list", kw("in", "Incoming connections").set(func(b *iosB, t []string) error {
				b.lineCfg().AccessClass6 = t[2]
				return nil
			})))))
}

// bufferedApply reads the whole "logging buffered [SIZE] [LEVEL]" line.
func bufferedApply(b *iosB, level string, t []string) error {
	l := b.logCfg()
	l.BufferedSize, l.BufferedLevel = 0, level
	if len(t) > 2 {
		if n, err := strconv.Atoi(t[2]); err == nil && n >= 4096 {
			l.BufferedSize = n
		}
	}
	return nil
}

func lineEnter(kind string) func(b *iosB, t []string) error {
	return func(b *iosB, _ []string) error {
		b.sysst.line = kind
		return nil
	}
}

func ntpKeyApply(b *iosB, t []string) error {
	n := b.ntpCfg()
	k := NTPKey{ID: atoi(t[2]), Type: t[3], Secret: t[4]}
	for i := range n.Keys {
		if n.Keys[i].ID == k.ID {
			n.Keys[i] = k
			return nil
		}
	}
	n.Keys = append(n.Keys, k)
	return nil
}

func persistentNode() *cliNode {
	apply := func(b *iosB, t []string) error {
		p := &LogPersistent{}
		for i := 2; i+1 < len(t); i += 2 {
			switch t[i] {
			case "url":
				p.Path = t[i+1]
			case "size":
				p.Size = atoi(t[i+1])
			case "filesize":
				p.FileSize = atoi(t[i+1])
			}
		}
		b.logCfg().Persistent = p
		return nil
	}
	var opts []*cliNode
	opts = []*cliNode{
		kw("url", "Directory of the log files (default /var/log/bgprouter)", param("WORD", "Absolute path").set(apply)),
		kw("size", "All files together (default 10485760)", param("<8192-4294967295>", "Bytes").set(apply)),
		kw("filesize", "One file before it rotates (default 1048576)", param("<4096-1073741824>", "Bytes").set(apply)),
	}
	for _, o := range opts {
		o.children[0].children = opts
	}
	return kw("persistent", "Keep the log in files that survive a reboot", opts...).set(apply)
}

// parseBanner reads "cTEXTc": c is the first character, or "^C" as IOS prints it.
func parseBanner(s string) (string, error) {
	if s == "" {
		return "", fmt.Errorf("banner: no text")
	}
	d := s[:1]
	if strings.HasPrefix(s, "^") && len(s) > 1 && s[1] >= 'A' && s[1] <= 'Z' {
		d = s[:2]
	}
	rest := s[len(d):]
	i := strings.Index(rest, d)
	if i < 0 {
		return "", fmt.Errorf("banner: end the text with the delimiter %q (banners are one line; \\n starts a new one)", d)
	}
	if strings.TrimSpace(rest[i+len(d):]) != "" {
		return "", fmt.Errorf("banner: text after the closing delimiter %q", d)
	}
	return rest[:i], nil
}

// bannerDelim picks a delimiter that the text does not contain.
func bannerDelim(text string) string {
	for _, d := range []string{"^C", "#", "%", "@", "~", "|", "$"} {
		if !strings.Contains(text, d) {
			return d
		}
	}
	return "\x03"
}

func renderSystem(w func(depth int, f string, a ...any), c *Config) {
	if wc := c.Web; wc != nil {
		for _, u := range wc.Users {
			if u.View != "" { // ios_roles.go
				w(0, "username %s view %s secret %s", u.Name, u.View, u.Password)
				continue
			}
			if u.Privilege == 0 { // 15: the same text whichever user comes first
				w(0, "username %s secret %s", u.Name, u.Password)
				continue
			}
			w(0, "username %s privilege %d secret %s", u.Name, u.Privilege, u.Password)
		}
		if wc.AccessClass != "" {
			w(0, "ip http access-class %s", wc.AccessClass)
		}
		if wc.AccessClass6 != "" {
			w(0, "ip http access-class ipv6 %s", wc.AccessClass6)
		}
		for _, v := range wc.bind() {
			w(0, "ip http vrf %s", v)
		}
	}
	for _, u := range c.sshUsers() {
		if u.Privilege != 0 {
			w(0, "username %s ssh privilege %d", u.Name, u.Privilege)
		}
		if u.View != "" { // ios_roles.go
			w(0, "username %s ssh view %s", u.Name, u.View)
		}
	}
	s := c.System
	if s == nil {
		return
	}
	if tz := s.Timezone; tz != nil {
		if tz.Fixed {
			w(0, "clock timezone %s %d %d", tz.Name, tz.Hours, tz.Minutes)
		} else {
			w(0, "clock timezone %s", tz.Name)
		}
	}
	if s.ClockProtocol != "" {
		w(0, "clock protocol %s", s.ClockProtocol)
	}
	if s.DomainLookup {
		w(0, "ip domain lookup")
	}
	if b := s.Banners; b != nil {
		for _, x := range []struct{ kind, text string }{{"motd", b.MOTD}, {"login", b.Login}, {"exec", b.Exec}} {
			if x.text != "" {
				d := bannerDelim(x.text)
				w(0, "banner %s %s%s%s", x.kind, d, x.text, d)
			}
		}
	}
	if n := s.NTP; n != nil {
		keys := slices.Clone(n.Keys)
		sort.Slice(keys, func(i, j int) bool { return keys[i].ID < keys[j].ID })
		for _, k := range keys {
			w(0, "ntp authentication-key %d %s %s", k.ID, k.Type, k.Secret)
		}
		tk := slices.Clone(n.TrustedKeys)
		slices.Sort(tk)
		for _, id := range tk {
			w(0, "ntp trusted-key %d", id)
		}
		if n.Authenticate {
			w(0, "ntp authenticate")
		}
		if n.Source != "" {
			w(0, "ntp source %s", n.Source)
		}
		for _, sv := range n.Servers {
			w(0, "%s", ntpServerLine(sv))
		}
		if n.ServeACL != "" {
			w(0, "ntp access-group serve-only %s", n.ServeACL)
		}
		for _, v := range n.VRFs {
			w(0, "ntp vrf %s", v)
		}
		if n.Master != 0 {
			w(0, "ntp master %d", n.Master)
		}
		if n.NoUpdateTime {
			w(0, "no ntp update-clock")
		}
	}
	if l := s.Logging; l != nil {
		if l.Console != "" {
			w(0, "logging console %s", l.Console)
		}
		if l.BufferedSize != 0 || l.BufferedLevel != "" {
			line := "logging buffered"
			if l.BufferedSize != 0 {
				line += " " + strconv.Itoa(l.BufferedSize)
			}
			if l.BufferedLevel != "" {
				line += " " + l.BufferedLevel
			}
			w(0, "%s", line)
		}
		if p := l.Persistent; p != nil {
			line := "logging persistent"
			if p.Path != "" {
				line += " url " + p.Path
			}
			if p.Size != 0 {
				line += " size " + strconv.Itoa(p.Size)
			}
			if p.FileSize != 0 {
				line += " filesize " + strconv.Itoa(p.FileSize)
			}
			w(0, "%s", line)
		}
		for _, k := range slices.Sorted(maps.Keys(l.Levels)) {
			w(0, "logging level %s %s", k, l.Levels[k])
		}
		if l.Trap != "" {
			w(0, "logging trap %s", l.Trap)
		}
		if l.Facility != "" {
			w(0, "logging facility %s", l.Facility)
		}
		if l.Source != "" {
			w(0, "logging source-interface %s", l.Source)
		}
		for _, h := range l.Hosts {
			line := "logging host "
			if a, err := netip.ParseAddr(h.Host); err == nil && a.Is6() {
				line += "ipv6 "
			}
			line += h.Host
			if h.VRF != "" {
				line += " vrf " + h.VRF
			}
			if h.Transport != "" || h.Port != 0 {
				line += " transport " + orStr(h.Transport, "udp")
				if h.Port != 0 {
					line += " port " + strconv.Itoa(h.Port)
				}
				if h.CAFile != "" {
					line += " ca-file " + h.CAFile
				}
				if h.TrustPoint != "" { // PKI (pki.go)
					line += " trustpoint " + h.TrustPoint
				}
			}
			w(0, "%s", line)
		}
	}
	if ls := s.Lines; ls != nil {
		for _, x := range []struct {
			head string
			s    *LineSettings
		}{{"line console 0", ls.Console}, {"line vty 0 4", ls.VTY}} {
			if x.s == nil {
				continue
			}
			w(0, "%s", x.head)
			if t := x.s.ExecTimeout; t != 0 {
				if t%60 == 0 {
					w(1, "exec-timeout %d", t/60)
				} else {
					w(1, "exec-timeout %d %d", t/60, t%60)
				}
			}
			if x.s.AccessClass != "" {
				w(1, "access-class %s in", x.s.AccessClass)
			}
			if x.s.AccessClass6 != "" {
				w(1, "ipv6 access-class %s in", x.s.AccessClass6)
			}
			if x.s.SessionLimit != 0 {
				w(1, "session-limit %d", x.s.SessionLimit)
			}
		}
	}
}

// ntpServerLine is the configuration line of an NTP server.
func ntpServerLine(sv NTPServer) string {
	line := "ntp server "
	if sv.VRF != "" {
		line += "vrf " + sv.VRF + " "
	}
	line += sv.Host
	if sv.Key != 0 {
		line += fmt.Sprintf(" key %d", sv.Key)
	}
	if sv.Prefer {
		line += " prefer"
	}
	if sv.Source != "" {
		line += " source " + sv.Source
	}
	if sv.Version != 0 {
		line += fmt.Sprintf(" version %d", sv.Version)
	}
	if sv.IBurst {
		line += " iburst"
	}
	if sv.MinPoll != 0 {
		line += fmt.Sprintf(" minpoll %d", sv.MinPoll)
	}
	if sv.MaxPoll != 0 {
		line += fmt.Sprintf(" maxpoll %d", sv.MaxPoll)
	}
	return line
}
