package main

// IOS grammar of the alerts (callhome.go), after IOS XE's call-home configuration:
//
//	call-home
//	 sender from|reply-to ADDRESS
//	 mail-server HOST priority N [port P] [secure none|starttls|tls] [username U password PW]
//	 vrf NAME
//	 source-interface IF
//	 rate-limit N
//	 trustpoint NAME                                             (extension from here on)
//	 hold-time SECONDS
//	 group-delay SECONDS
//	 threshold disk|memory|temperature|certificate N
//	 exclude GROUP OBJECT
//	 profile NAME
//	  [no] active
//	  destination address email ADDRESS
//	  destination address http URL
//	  destination http-header NAME VALUE                         (extension)
//	  destination token TOKEN                                    (extension)
//	  content-type TYPE                                          (extension)
//	  body TEMPLATE                                              (extension)
//	  subscribe-to-alert-group GROUP [severity LEVEL] [pattern "REGEXP"]

import (
	"fmt"
	"slices"
	"strings"
)

const (
	modeCallHome   = "cfg-call-home"
	modeCHProfile  = "cfg-call-home-profile"
	chPatternUsage = `syslog: "REGEXP" the log line must match`
)

func init() {
	modePrompt[modeCallHome], modePrompt[modeCHProfile] = "cfg-call-home", "cfg-call-home-profile"
}

func (b *iosB) callHome() *CallHomeConfig {
	if b.c.CallHome == nil {
		b.c.CallHome = &CallHomeConfig{}
	}
	return b.c.CallHome
}

// chProfile is the profile of the current block.
func (b *iosB) chProfile() *CHProfile {
	k := b.callHome()
	for i := range k.Profiles {
		if k.Profiles[i].Name == b.chProf {
			return &k.Profiles[i]
		}
	}
	k.Profiles = append(k.Profiles, CHProfile{Name: b.chProf})
	return &k.Profiles[len(k.Profiles)-1]
}

func (p *CHProfile) http() *CHHTTP {
	if p.HTTP == nil {
		p.HTTP = &CHHTTP{}
	}
	return p.HTTP
}

func addCallHomeGrammar(g map[string]*cliNode) {
	home := func(f func(k *CallHomeConfig, t []string)) func(b *iosB, t []string) error {
		return func(b *iosB, t []string) error { f(b.callHome(), t); return nil }
	}
	prof := func(f func(p *CHProfile, t []string)) func(b *iosB, t []string) error {
		return func(b *iosB, t []string) error { f(b.chProfile(), t); return nil }
	}

	// mail-server HOST priority N [port P] [secure S] [username U password PW]
	setMail := home(func(k *CallHomeConfig, t []string) {
		m := CHMailServer{Address: t[1]}
		for i := 2; i+1 < len(t); i += 2 {
			switch t[i] {
			case "priority":
				m.Priority = atoi(t[i+1])
			case "port":
				m.Port = atoi(t[i+1])
			case "secure":
				m.Secure = t[i+1]
			case "username":
				m.Username = t[i+1]
			case "password":
				m.Password = t[i+1]
			}
		}
		k.MailServers = append(slices.DeleteFunc(k.MailServers, func(x CHMailServer) bool { return x.Address == m.Address }), m)
	})
	leaf := func(n *cliNode) *cliNode { return n.set(setMail).many().key(2) }
	user := func() *cliNode {
		return kw("username", "Log in to the server", param("WORD", "User name",
			kw("password", "Password", leaf(param("WORD", "The password")))))
	}
	secure := func() *cliNode {
		return kw("secure", "Encryption (default starttls)",
			leaf(kw("none", "None: port 25, and no password")),
			leaf(kw("starttls", "STARTTLS, required: port 587", user())),
			leaf(kw("tls", "TLS from the start: port 465", user())))
	}
	mailServer := kw("mail-server", "Server for e-mail alerts; several are tried in order of priority",
		param("WORD", "Address or host name",
			kw("priority", "Order in which the servers are tried",
				leaf(param("<1-100>", "Priority, 1 first",
					kw("port", "TCP port", leaf(param("<1-65535>", "Port", secure(), user()))), secure(), user())))))

	threshold := func(word, rng, help string, f func(k *CallHomeConfig) *int) *cliNode {
		return kw(word, help, param(rng, help).set(home(func(k *CallHomeConfig, t []string) { *f(k) = atoi(t[2]) })))
	}
	var excludes []*cliNode
	for _, x := range chGroups {
		if x.name == "syslog" || x.name == "system" {
			continue
		}
		excludes = append(excludes, kw(x.name, x.help, param("WORD", "Object as \"show call-home alerts\" names it; * and ? match").set(
			home(func(k *CallHomeConfig, t []string) {
				if e := (CHExclude{Group: t[1], Object: t[2]}); !slices.Contains(k.Excludes, e) {
					k.Excludes = append(k.Excludes, e)
				}
			})).many()))
	}
	g[modeCallHome] = kw("", "",
		kw("sender", "Addresses of the e-mails",
			kw("from", "From address (default router@HOSTNAME)", param("WORD", "E-mail address").set(home(func(k *CallHomeConfig, t []string) { k.Sender = t[2] }))),
			kw("reply-to", "Reply-To address", param("WORD", "E-mail address").set(home(func(k *CallHomeConfig, t []string) { k.ReplyTo = t[2] })))),
		mailServer,
		kw("vrf", "Send from a VRF", param("WORD", "VRF name").set(home(func(k *CallHomeConfig, t []string) { k.VRF = t[1] }))),
		kw("source-interface", "Interface whose address the messages come from",
			interfaceParam("Interface name").set(home(func(k *CallHomeConfig, t []string) { k.Source = linuxName(t[1]) }))),
		kw("trustpoint", "Trust servers certified by a trustpoint's CA, besides the system's CAs",
			param("WORD", "Trustpoint name").set(home(func(k *CallHomeConfig, t []string) { k.TrustPoint = t[1] }))),
		kw("rate-limit", "Messages an hour to one destination (default 60); what exceeds it goes into the next message",
			param("<1-3600>", "Messages per hour").set(home(func(k *CallHomeConfig, t []string) { k.RateLimit = atoi(t[1]) }))),
		kw("hold-time", "How long a problem must last before it is reported, and be over before the recovery is (default 30)",
			param("<0-3600>", "Seconds").set(home(func(k *CallHomeConfig, t []string) { n := atoi(t[1]); k.HoldTime = &n }))),
		kw("group-delay", "How long a message waits for further alerts (default 10)",
			param("<0-3600>", "Seconds").set(home(func(k *CallHomeConfig, t []string) { n := atoi(t[1]); k.GroupDelay = &n }))),
		kw("threshold", "When the environment and certificate groups report",
			threshold("disk", "<1-100>", "Percent of a file system used (default 90)", func(k *CallHomeConfig) *int { return &k.Disk }),
			threshold("memory", "<1-100>", "Percent of the memory used (default 90)", func(k *CallHomeConfig) *int { return &k.Memory }),
			threshold("temperature", "<1-200>", "Degrees Celsius (default: the sensor's limits, or 85)", func(k *CallHomeConfig) *int { return &k.Temperature }),
			threshold("certificate", "<1-365>", "Days before a certificate expires (default 30)", func(k *CallHomeConfig) *int { return &k.Certificate })),
		kw("exclude", "No alerts about an object", excludes...),
		kw("profile", "Destinations and the alerts they get",
			param("WORD", "Profile name").enter(modeCHProfile).set(func(b *iosB, t []string) error {
				b.chProf = t[1]
				b.chProfile()
				return nil
			})),
	)

	var groups []*cliNode
	sub := prof(func(p *CHProfile, t []string) {
		s := CHSubscription{Group: t[1]}
		for i := 2; i+1 < len(t); i += 2 {
			switch t[i] {
			case "severity":
				s.Severity = t[i+1]
			case "pattern":
				s.Pattern = eemUnquote(t[i+1])
			}
		}
		if s.Severity == chSeverityOf(s.Group) {
			s.Severity = ""
		}
		p.Groups = append(slices.DeleteFunc(p.Groups, func(x CHSubscription) bool { return x.Group == s.Group }), s)
	})
	pattern := func() *cliNode {
		return kw("pattern", "Regular expression the log line must match", param("LINE", chPatternUsage).set(sub).many().key(2))
	}
	sevs := func(syslog bool) *cliNode {
		n := kw("severity", "This severity or worse (default notifications; syslog: informational)")
		for _, l := range logLevels {
			s := kw(l, "Severity "+l)
			if syslog {
				s.children = []*cliNode{pattern()}
			} else {
				s.set(sub).many().key(2)
			}
			n.children = append(n.children, s)
		}
		return n
	}
	groups = append(groups, kw("all", "Every group except syslog", sevs(false)).set(sub).many().key(2))
	for _, x := range chGroups {
		if x.name == "syslog" {
			groups = append(groups, kw(x.name, x.help, sevs(true), pattern()))
			continue
		}
		groups = append(groups, kw(x.name, x.help, sevs(false)).set(sub).many().key(2))
	}
	g[modeCHProfile] = kw("", "",
		kw("active", "Send alerts to this profile (the default)").negatable().set(func(b *iosB, t []string) error {
			b.chProfile().Inactive = t[0] == "no"
			return nil
		}),
		kw("destination", "Where the alerts go",
			kw("address", "Address",
				kw("email", "E-mail (needs mail-server)", param("WORD", "E-mail address").set(prof(func(p *CHProfile, t []string) {
					p.Email = appendUnique(p.Email, t[3])
				})).many()),
				kw("http", "Webhook: HTTP POST", param("WORD", "http:// or https:// URL").set(prof(func(p *CHProfile, t []string) { p.http().setURL(t[3]) })))),
			kw("http-header", "Header of the webhook's requests, for example Authorization",
				param("WORD", "Header name", param("LINE", "Value").set(prof(func(p *CHProfile, t []string) {
					h := p.http()
					h.Headers = append(slices.DeleteFunc(h.Headers, func(x CHHeader) bool { return strings.EqualFold(x.Name, t[2]) }), CHHeader{t[2], t[3]})
				})).many().key(3))),
			kw("token", "Secret the body takes in with $token", param("WORD", "The token").set(prof(func(p *CHProfile, t []string) { p.http().Token = t[2] })))),
		kw("content-type", "Type of the webhook's body (default application/json)",
			param("WORD", "type/subtype, for example text/plain").set(prof(func(p *CHProfile, t []string) { p.ContentType = t[1] }))),
		kw("body", "Body of the webhook's requests instead of the router's JSON document",
			param("LINE", `Template with $text, $subject, ..., for example {"text":"$text"}`).set(prof(func(p *CHProfile, t []string) { p.Body = t[1] }))),
		kw("subscribe-to-alert-group", "What the profile is told", groups...),
	)
	g[modeGlobal].children = append(g[modeGlobal].children,
		kw("call-home", "Alerts by webhook and e-mail").enter(modeCallHome).set(func(b *iosB, _ []string) error { b.callHome(); return nil }))
}

// isCallHomeText tells the lines whose text is not to be searched for interface names.
func isCallHomeText(l string) bool {
	for _, p := range []string{"destination address http ", "destination http-header ", "destination token ", "body "} {
		if strings.HasPrefix(l, p) {
			return true
		}
	}
	return false
}

func (m CHMailServer) line() string {
	s := fmt.Sprintf("mail-server %s priority %d", m.Address, m.Priority)
	if m.Port != 0 {
		s += fmt.Sprintf(" port %d", m.Port)
	}
	if m.Secure != "" {
		s += " secure " + m.Secure
	}
	if m.Username != "" {
		s += " username " + m.Username + " password " + m.Password
	}
	return s
}

func (s CHSubscription) line() string {
	l := "subscribe-to-alert-group " + s.Group
	if s.Severity != "" {
		l += " severity " + s.Severity
	}
	if s.Pattern != "" {
		l += ` pattern "` + s.Pattern + `"`
	}
	return l
}

func renderCallHome(w func(depth int, f string, a ...any), c *Config) {
	k := c.CallHome
	if k == nil {
		return
	}
	w(0, "call-home")
	str := func(f, v string) {
		if v != "" {
			w(1, f, v)
		}
	}
	num := func(f string, v int) {
		if v != 0 {
			w(1, f, v)
		}
	}
	str("sender from %s", k.Sender)
	str("sender reply-to %s", k.ReplyTo)
	for _, m := range k.MailServers {
		w(1, "%s", m.line())
	}
	str("vrf %s", k.VRF)
	str("source-interface %s", k.Source)
	str("trustpoint %s", k.TrustPoint)
	num("rate-limit %d", k.RateLimit)
	if k.HoldTime != nil {
		w(1, "hold-time %d", *k.HoldTime)
	}
	if k.GroupDelay != nil {
		w(1, "group-delay %d", *k.GroupDelay)
	}
	num("threshold disk %d", k.Disk)
	num("threshold memory %d", k.Memory)
	num("threshold temperature %d", k.Temperature)
	num("threshold certificate %d", k.Certificate)
	for _, x := range k.Excludes {
		w(1, "exclude %s %s", x.Group, x.Object)
	}
	for _, p := range k.Profiles {
		w(1, "profile %s", p.Name)
		if p.Inactive {
			w(2, "no active")
		}
		for _, a := range p.Email {
			w(2, "destination address email %s", a)
		}
		if h := p.HTTP; h != nil {
			if h.Server != "" {
				w(2, "destination address http %s", h.url())
			}
			for _, x := range h.Headers {
				w(2, "destination http-header %s %s", x.Name, x.Value)
			}
			if h.Token != "" {
				w(2, "destination token %s", h.Token)
			}
		}
		if p.ContentType != "" {
			w(2, "content-type %s", p.ContentType)
		}
		if p.Body != "" {
			w(2, "body %s", p.Body)
		}
		for _, s := range p.Groups {
			w(2, "%s", s.line())
		}
	}
}
