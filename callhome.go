package main

// Alerts (docs/monitoring.md#alerts): the router tells the operator by webhook and
// e-mail when something goes wrong, and when it is over. The grammar is IOS XE's
// "call-home": of everything IOS has, that is the feature that sends messages about
// events, by alert group and severity, to named profiles of HTTP and e-mail
// destinations over a list of mail servers. The messages are not Cisco's (its XML is
// meant for its support centre): a webhook gets JSON or a body of the operator's own,
// and an e-mail is readable text.
//
//	call-home
//	 sender from router@example.com
//	 mail-server mail.example.com priority 1 secure starttls username router password PW
//	 vrf mgmt
//	 profile NOC
//	  destination address email noc@example.com
//	  destination address http https://hooks.example.com/services/abc
//	  body {"text":"$text"}
//	  subscribe-to-alert-group all
//
// This file has the model and its validation. callhome_collect.go reads the router's
// state, callhome_engine.go decides what is worth a message, callhome_send.go delivers.

import (
	"encoding/json"
	"fmt"
	"net/mail"
	"net/url"
	"path"
	"regexp"
	"slices"
	"strings"
	"time"
)

// CallHomeConfig is "call-home".
type CallHomeConfig struct {
	Sender      string         `json:"sender_from,omitempty"`
	ReplyTo     string         `json:"sender_reply_to,omitempty"`
	MailServers []CHMailServer `json:"mail_servers,omitempty"`
	VRF         string         `json:"vrf,omitempty"`
	Source      string         `json:"source_interface,omitempty"`
	TrustPoint  string         `json:"trustpoint,omitempty"` // its CAs are trusted besides the system's
	// HoldTime: a problem must last this long before it is reported, and be over this
	// long before the recovery is (seconds; nil: 30)
	HoldTime *int `json:"hold_time,omitempty"`
	// GroupDelay: how long a message waits for further alerts (seconds; nil: 10)
	GroupDelay *int `json:"group_delay,omitempty"`
	RateLimit  int  `json:"rate_limit,omitempty"` // messages an hour to one destination (default 60)
	// Thresholds of the environment and certificate groups
	Disk        int         `json:"threshold_disk,omitempty"`        // percent used (default 90)
	Memory      int         `json:"threshold_memory,omitempty"`      // percent used (default 90)
	Temperature int         `json:"threshold_temperature,omitempty"` // degrees Celsius (default: the sensor's own limits, or 85)
	Certificate int         `json:"threshold_certificate,omitempty"` // days left (default 30)
	Excludes    []CHExclude `json:"excludes,omitempty"`
	Profiles    []CHProfile `json:"profiles,omitempty"`
}

// CHMailServer is "mail-server HOST priority N [port P] [secure none|starttls|tls]
// [username U password PW]". Servers are tried in order of priority, lowest first.
type CHMailServer struct {
	Address  string `json:"address"`
	Priority int    `json:"priority"`
	Port     int    `json:"port,omitempty"`   // default 587, 465 for tls, 25 for none
	Secure   string `json:"secure,omitempty"` // starttls (default; required, not opportunistic), tls or none
	Username string `json:"username,omitempty"`
	Password string `json:"password,omitempty"`
}

// CHExclude is "exclude GROUP OBJECT": no alerts about these objects (* and ? match).
type CHExclude struct {
	Group  string `json:"group"`
	Object string `json:"object"`
}

// CHProfile is "profile NAME": destinations and what they are told.
type CHProfile struct {
	Name     string   `json:"name"`
	Inactive bool     `json:"inactive,omitempty"` // "no active"
	Email    []string `json:"email,omitempty"`
	HTTP     *CHHTTP  `json:"http,omitempty"`
	// Body replaces the JSON document a webhook gets; $name variables are filled in
	Body        string           `json:"body,omitempty"`
	ContentType string           `json:"content_type,omitempty"` // default application/json
	Groups      []CHSubscription `json:"alert_groups,omitempty"`
}

// CHHTTP is "destination address http URL". The path of a webhook usually is its
// credential, so it is kept apart and hidden like a password.
type CHHTTP struct {
	Server  string     `json:"server"`         // https://hooks.example.com
	Path    string     `json:"path,omitempty"` // without the leading slash, with the query
	Headers []CHHeader `json:"headers,omitempty"`
	Token   string     `json:"token,omitempty"` // $token in the body
}

type CHHeader struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

// CHSubscription is "subscribe-to-alert-group GROUP [severity LEVEL] [pattern RE]".
type CHSubscription struct {
	Group    string `json:"group"`
	Severity string `json:"severity,omitempty"` // this one or worse (default notifications, for syslog informational)
	Pattern  string `json:"pattern,omitempty"`  // syslog: regular expression
}

// chGroups are the alert groups and what they report.
var chGroups = []struct{ name, help string }{
	{"bgp", "BGP sessions down and up"},
	{"igp", "OSPF, OSPFv3 and IS-IS adjacencies lost and back"},
	{"interface", "Interfaces that go down by themselves"},
	{"wan", "WAN uplinks failing and recovering"},
	{"vrrp", "VRRP state changes and split brain"},
	{"track", "Track objects (ip sla, routes, interfaces) down and up"},
	{"ip-sla", "IP SLA reactions with a trap action (thresholds crossed, timeouts)"},
	{"environment", "Disk nearly full, high memory use or temperature"},
	{"certificate", "Certificates about to expire"},
	{"component", "Parts of the router that fail and are restarted"},
	{"configuration", "Changes of the running configuration"},
	{"login", "Sources and users locked out after failed logins"},
	{"system", "The router started"},
	{"syslog", "The router's log lines that match a pattern (not part of \"all\")"},
}

func chGroupKnown(g string) bool {
	return slices.ContainsFunc(chGroups, func(x struct{ name, help string }) bool { return x.name == g })
}

const (
	chDefaultHold   = 30
	chDefaultGroup  = 10
	chDefaultRate   = 60
	chDefaultDisk   = 90
	chDefaultMemory = 90
	chDefaultTemp   = 85
	chDefaultCert   = 30
	chMaxBody       = 4096
)

var (
	chHeaderRE = regexp.MustCompile(`^[A-Za-z0-9-]{1,64}$`)
	chTypeRE   = regexp.MustCompile(`^[a-z0-9.+-]+/[a-z0-9.+-]+$`)
)

func (k *CallHomeConfig) hold() time.Duration {
	if k.HoldTime == nil {
		return chDefaultHold * time.Second
	}
	return time.Duration(*k.HoldTime) * time.Second
}

func (k *CallHomeConfig) groupDelay() time.Duration {
	if k.GroupDelay == nil {
		return chDefaultGroup * time.Second
	}
	return time.Duration(*k.GroupDelay) * time.Second
}

// active reports whether any profile can send something.
func (k *CallHomeConfig) active() bool {
	return k != nil && slices.ContainsFunc(k.Profiles, func(p CHProfile) bool { return p.sends() })
}

func (p *CHProfile) sends() bool {
	return !p.Inactive && (len(p.Email) > 0 || p.webhook()) && len(p.Groups) > 0
}

func (p *CHProfile) webhook() bool { return p.HTTP != nil && p.HTTP.Server != "" }

// subscription is the line that decides about a group: its own, or "all".
func (p *CHProfile) subscription(group string) *CHSubscription {
	var all *CHSubscription
	for i := range p.Groups {
		switch p.Groups[i].Group {
		case group:
			return &p.Groups[i]
		case "all":
			all = &p.Groups[i]
		}
	}
	if group == "syslog" {
		return nil
	}
	return all
}

// chSeverityOf is a group's severity when none is configured. A log line is chosen by
// its pattern, and most lines are informational.
func chSeverityOf(group string) string {
	if group == "syslog" {
		return "informational"
	}
	return "notifications"
}

func (s *CHSubscription) severity() int {
	return max(slices.Index(logLevels, orStr(s.Severity, chSeverityOf(s.Group))), 0)
}

func (m CHMailServer) port() int {
	switch {
	case m.Port != 0:
		return m.Port
	case m.Secure == "tls":
		return 465
	case m.Secure == "none":
		return 25
	}
	return 587
}

// excluded reports whether the operator does not want to hear about an object.
func (k *CallHomeConfig) excluded(group, object string) bool {
	return slices.ContainsFunc(k.Excludes, func(x CHExclude) bool {
		if x.Group != group {
			return false
		}
		if x.Object == object {
			return true
		}
		// path.Match stops at "/", which mount points contain
		ok, err := path.Match(strings.ReplaceAll(x.Object, "/", "\x01"), strings.ReplaceAll(object, "/", "\x01"))
		return err == nil && ok
	})
}

// chAddr checks a bare e-mail address.
func chAddr(s string) error {
	a, err := mail.ParseAddress(s)
	if err != nil || a.Address != s || a.Name != "" || strings.ContainsAny(s, " \t\r\n<>\"") {
		return fmt.Errorf("%q is not an e-mail address", s)
	}
	return nil
}

func (k *CallHomeConfig) validate() error {
	if k == nil {
		return nil
	}
	for _, a := range []string{k.Sender, k.ReplyTo} {
		if a != "" {
			if err := chAddr(a); err != nil {
				return fmt.Errorf("call-home sender: %w", err)
			}
		}
	}
	for _, r := range []struct {
		name      string
		v, lo, hi int
	}{{"rate-limit", k.RateLimit, 1, 3600}, {"threshold disk", k.Disk, 1, 100}, {"threshold memory", k.Memory, 1, 100},
		{"threshold temperature", k.Temperature, 1, 200}, {"threshold certificate", k.Certificate, 1, 365}} {
		if r.v != 0 && (r.v < r.lo || r.v > r.hi) {
			return fmt.Errorf("call-home %s: %d-%d", r.name, r.lo, r.hi)
		}
	}
	if k.HoldTime != nil && (*k.HoldTime < 0 || *k.HoldTime > 3600) {
		return fmt.Errorf("call-home hold-time: 0-3600 seconds")
	}
	if k.GroupDelay != nil && (*k.GroupDelay < 0 || *k.GroupDelay > 3600) {
		return fmt.Errorf("call-home group-delay: 0-3600 seconds")
	}
	if k.VRF != "" && validName(k.VRF) != nil {
		return fmt.Errorf("call-home vrf %q: bad VRF name", k.VRF)
	}
	if k.Source != "" {
		if err := validIfname(k.Source); err != nil {
			return fmt.Errorf("call-home source-interface: %w", err)
		}
	}
	if strings.ContainsAny(k.TrustPoint, " \t\r\n") {
		return fmt.Errorf("call-home trustpoint: bad name %q", k.TrustPoint)
	}
	seen := map[string]bool{}
	for i := range k.MailServers {
		m := &k.MailServers[i]
		where := "call-home mail-server " + m.Address
		if checkNTPHost(m.Address) != nil {
			return fmt.Errorf("call-home mail-server %q: neither an address nor a host name", m.Address)
		}
		if seen[m.Address] {
			return fmt.Errorf("%s is configured twice", where)
		}
		seen[m.Address] = true
		if m.Priority < 1 || m.Priority > 100 {
			return fmt.Errorf("%s: priority 1-100", where)
		}
		if m.Port < 0 || m.Port > 65535 {
			return fmt.Errorf("%s: bad port", where)
		}
		if m.Secure == "starttls" {
			m.Secure = ""
		}
		if m.Secure != "" && m.Secure != "tls" && m.Secure != "none" {
			return fmt.Errorf("%s: secure must be none, starttls or tls", where)
		}
		if (m.Username == "") != (m.Password == "") {
			return fmt.Errorf("%s: a user name and a password go together", where)
		}
		if strings.ContainsAny(m.Username+m.Password, " \t\r\n") {
			return fmt.Errorf("%s: no spaces in the user name and password", where)
		}
		if m.Username != "" && m.Secure == "none" {
			return fmt.Errorf("%s: a password is not sent without encryption (secure starttls or tls)", where)
		}
	}
	for _, x := range k.Excludes {
		if !chGroupKnown(x.Group) || x.Object == "" || strings.ContainsAny(x.Object, " \t\r\n") {
			return fmt.Errorf("call-home exclude %s %s: an alert group and an object", x.Group, x.Object)
		}
		if _, err := path.Match(x.Object, ""); err != nil {
			return fmt.Errorf("call-home exclude %s %s: %w", x.Group, x.Object, err)
		}
	}
	names := map[string]bool{}
	for i := range k.Profiles {
		p := &k.Profiles[i]
		where := "call-home profile " + p.Name
		if !kronNameRE.MatchString(p.Name) {
			return fmt.Errorf("call-home profile %q: name of 1-32 letters, digits, '.', '_' or '-'", p.Name)
		}
		if names[p.Name] {
			return fmt.Errorf("%s is configured twice", where)
		}
		names[p.Name] = true
		if len(p.Email) > 20 {
			return fmt.Errorf("%s: at most 20 e-mail addresses", where)
		}
		for _, a := range p.Email {
			if err := chAddr(a); err != nil {
				return fmt.Errorf("%s: %w", where, err)
			}
		}
		if h := p.HTTP; h != nil && h.Server == "" && len(h.Headers) == 0 && h.Token == "" {
			p.HTTP = nil
		}
		if err := p.HTTP.validate(); err != nil {
			return fmt.Errorf("%s: %w", where, err)
		}
		if p.ContentType != "" && !chTypeRE.MatchString(p.ContentType) {
			return fmt.Errorf("%s: content-type %q: type/subtype", where, p.ContentType)
		}
		if err := p.checkBody(); err != nil {
			return fmt.Errorf("%s: body: %w", where, err)
		}
		groups := map[string]bool{}
		for _, s := range p.Groups {
			if s.Group != "all" && !chGroupKnown(s.Group) {
				return fmt.Errorf("%s: unknown alert group %q", where, s.Group)
			}
			if groups[s.Group] {
				return fmt.Errorf("%s: alert group %s is subscribed twice", where, s.Group)
			}
			groups[s.Group] = true
			if s.Severity != "" && !slices.Contains(logLevels, s.Severity) {
				return fmt.Errorf("%s: unknown severity %q (%s)", where, s.Severity, strings.Join(logLevels, ", "))
			}
			if s.Group != "syslog" && s.Pattern != "" {
				return fmt.Errorf("%s: a pattern belongs to alert group syslog", where)
			}
			if s.Group == "syslog" {
				if s.Pattern == "" || strings.ContainsAny(s.Pattern, "\"\r\n") {
					return fmt.Errorf("%s: alert group syslog needs a pattern of one line, without '\"'", where)
				}
				if _, err := regexp.Compile(s.Pattern); err != nil {
					return fmt.Errorf("%s: pattern: %w", where, err)
				}
			}
		}
	}
	return nil
}

func (h *CHHTTP) validate() error {
	if h == nil {
		return nil
	}
	u, err := url.Parse(h.url())
	if h.Server == "" {
		// headers without an address: the lines may come in any order
	} else if err != nil || u.Scheme != "http" && u.Scheme != "https" || u.Host == "" || u.Path != "" && u.Path[0] != '/' ||
		u.User != nil || u.Fragment != "" || strings.ContainsAny(h.url(), " \t\r\n\"") || strings.Contains(strings.TrimPrefix(strings.TrimPrefix(h.Server, "https://"), "http://"), "/") {
		return fmt.Errorf("destination address http: an http:// or https:// URL without user name and fragment (credentials: destination http-header)")
	}
	if h.Server != "" && checkNTPHost(u.Hostname()) != nil {
		return fmt.Errorf("destination address http: bad host name")
	}
	seen := map[string]bool{}
	for _, x := range h.Headers {
		l := strings.ToLower(x.Name)
		if !chHeaderRE.MatchString(x.Name) || seen[l] || slices.Contains([]string{"host", "content-type", "content-length", "transfer-encoding", "connection"}, l) {
			return fmt.Errorf("destination http-header %q: bad, repeated or reserved name", x.Name)
		}
		seen[l] = true
		if x.Value == "" || len(x.Value) > 1024 || strings.ContainsFunc(x.Value, func(r rune) bool { return r < ' ' || r > '~' }) {
			return fmt.Errorf("destination http-header %s: a value of up to 1024 printable characters", x.Name)
		}
	}
	if len(h.Token) > 1024 || strings.ContainsAny(h.Token, " \t\r\n") {
		return fmt.Errorf("destination token: up to 1024 characters without spaces")
	}
	return nil
}

func (h *CHHTTP) url() string {
	if h.Path == "" {
		return h.Server
	}
	return h.Server + "/" + h.Path
}

// setURL splits a URL into its server and its path.
func (h *CHHTTP) setURL(s string) {
	i := strings.Index(s, "://")
	j := -1
	if i >= 0 {
		j = strings.IndexByte(s[i+3:], '/')
	}
	if j < 0 {
		h.Server, h.Path = s, ""
		return
	}
	h.Server, h.Path = s[:i+3+j], s[i+3+j+1:]
}

// ---------------------------------------------------------------- body templates

// chVars are the variables of a body template.
var chVars = []string{"alerts", "count", "group", "hostname", "object", "severity", "status", "subject", "text", "time", "token"}

var chVarRE = regexp.MustCompile(`\$([a-z]+)`)

func (p *CHProfile) isJSON() bool {
	return p.ContentType == "" || p.ContentType == "application/json" || strings.HasSuffix(p.ContentType, "+json")
}

// expandBody fills in a template. In a JSON body a value is escaped for use inside a
// string; $alerts is a JSON array in any body.
func (p *CHProfile) expandBody(vars map[string]string) string {
	return chVarRE.ReplaceAllStringFunc(p.Body, func(m string) string {
		v, ok := vars[m[1:]]
		if !ok {
			return m
		}
		if m != "$alerts" && p.isJSON() {
			b, _ := json.Marshal(v)
			v = string(b[1 : len(b)-1])
		}
		return v
	})
}

// checkBody refuses unknown variables and a JSON body that is not JSON once filled in.
func (p *CHProfile) checkBody() error {
	if p.Body == "" {
		return nil
	}
	if len(p.Body) > chMaxBody || strings.ContainsAny(p.Body, "\r\n") {
		return fmt.Errorf("one line of up to %d characters", chMaxBody)
	}
	for _, m := range chVarRE.FindAllStringSubmatch(p.Body, -1) {
		if !slices.Contains(chVars, m[1]) {
			return fmt.Errorf("unknown variable %s (known: $%s)", m[0], strings.Join(chVars, ", $"))
		}
	}
	return nil
}

// problems says why a profile that validates does not work as it stands. These are not
// errors: the lines of a configuration may be typed in any order.
func (k *CallHomeConfig) problems(p *CHProfile) []string {
	var out []string
	if len(p.Email) == 0 && !p.webhook() {
		out = append(out, "no destination address")
	}
	if len(p.Groups) == 0 {
		out = append(out, "no subscribe-to-alert-group: nothing is sent")
	}
	if len(p.Email) > 0 && len(k.MailServers) == 0 {
		out = append(out, "no mail-server for the e-mail destinations")
	}
	if p.Body != "" && p.isJSON() {
		vars := map[string]string{"alerts": "[]"}
		for _, v := range chVars[1:] {
			vars[v] = "1"
		}
		if !json.Valid([]byte(p.expandBody(vars))) {
			out = append(out, "the body is not valid JSON (use content-type for a body of another kind)")
		}
	}
	return out
}
