package main

// The router as an 802.1X supplicant: it logs in at the switch or the provider it is
// connected to. Model, checks, IOS grammar and rendering (dot1x_supp.go, eap_client.go).

import (
	"fmt"
	"slices"
	"strings"
)

// SupplicantConfig is everything about the router's own logins.
type SupplicantConfig struct {
	Credentials []Dot1xCredentials `json:"credentials,omitempty"`
	Profiles    []EAPProfile       `json:"eap_profiles,omitempty"`
	Ports       []SupplicantPort   `json:"ports,omitempty"`
}

// Dot1xCredentials is "dot1x credentials NAME".
type Dot1xCredentials struct {
	Name        string `json:"name"`
	Username    string `json:"username,omitempty"`
	Password    string `json:"password,omitempty"`
	AnonymousID string `json:"anonymous_id,omitempty"` // the name sent outside of the tunnel
}

// EAPProfile is "eap profile NAME".
type EAPProfile struct {
	Name       string   `json:"name"`
	Methods    []string `json:"methods,omitempty"` // tls, peap
	TrustPoint string   `json:"trustpoint,omitempty"`
	ServerName string   `json:"server_name,omitempty"`
}

// SupplicantPort is an interface with "dot1x pae supplicant" or settings for it.
type SupplicantPort struct {
	Interface   string `json:"interface"`
	PAE         bool   `json:"pae,omitempty"`
	Credentials string `json:"credentials,omitempty"`
	Profile     string `json:"eap_profile,omitempty"`
	StartPeriod int    `json:"start_period,omitempty"`
	HeldPeriod  int    `json:"held_period,omitempty"`
	AuthPeriod  int    `json:"auth_period,omitempty"`
	MaxStart    int    `json:"max_start,omitempty"`
}

var eapProfileMethods = map[string]byte{"tls": eapTLS, "peap": eapPEAP}

func suppFind[T any](list []T, name string, of func(*T) string) *T {
	for i := range list {
		if of(&list[i]) == name {
			return &list[i]
		}
	}
	return nil
}

func (s *SupplicantConfig) credentials(name string) *Dot1xCredentials {
	return suppFind(s.Credentials, name, func(x *Dot1xCredentials) string { return x.Name })
}

func (s *SupplicantConfig) profile(name string) *EAPProfile {
	return suppFind(s.Profiles, name, func(x *EAPProfile) string { return x.Name })
}

// suppPorts are the interfaces the router logs in on. Port access control on the same
// port wins: a port cannot be on both ends.
func suppPorts(c *Config) (out []string) {
	if c.Supplicant == nil {
		return nil
	}
	closed := dot1xEnforced(c)
	for _, p := range c.Supplicant.Ports {
		if p.PAE && !slices.Contains(closed, p.Interface) {
			out = append(out, p.Interface)
		}
	}
	slices.Sort(out)
	return out
}

// suppProblem says what keeps a port from logging in, "" for nothing.
func suppProblem(c *Config, p *SupplicantPort) string {
	s := c.Supplicant
	cr, pr := s.credentials(p.Credentials), s.profile(p.Profile)
	switch {
	case slices.Contains(dot1xEnforced(c), p.Interface):
		return "the port has port access control itself (authentication port-control)"
	case p.Credentials == "":
		return "no \"dot1x credentials NAME\" on the interface"
	case cr == nil:
		return "dot1x credentials " + p.Credentials + " are not defined"
	case cr.Username == "":
		return "dot1x credentials " + p.Credentials + " have no username"
	case p.Profile == "":
		return "no \"dot1x supplicant eap profile NAME\" on the interface"
	case pr == nil:
		return "eap profile " + p.Profile + " is not defined"
	case len(pr.Methods) == 0:
		return "eap profile " + p.Profile + " has no method"
	case pr.TrustPoint == "":
		return "eap profile " + p.Profile + " has no pki-trustpoint: the server could not be checked"
	case c.trustPoint(pr.TrustPoint) == nil:
		return "trustpoint " + pr.TrustPoint + " is not defined"
	case slices.Contains(pr.Methods, "peap") && !slices.Contains(pr.Methods, "tls") && cr.Password == "":
		return "dot1x credentials " + p.Credentials + " have no password"
	}
	return ""
}

func validateSupplicant(c *Config) error {
	s := c.Supplicant
	if s == nil {
		return nil
	}
	s.Ports = slices.DeleteFunc(s.Ports, func(p SupplicantPort) bool { return p == SupplicantPort{Interface: p.Interface} })
	if len(s.Ports)+len(s.Credentials)+len(s.Profiles) == 0 {
		c.Supplicant = nil
		return nil
	}
	text := func(v string) bool {
		return len(v) <= eapMaxIdentity && !strings.ContainsFunc(v, func(r rune) bool { return r < ' ' || r == 0x7f })
	}
	seen := map[string]bool{}
	for _, x := range s.Credentials {
		switch err := validObjName(x.Name); {
		case err != nil:
			return fmt.Errorf("dot1x credentials %q: %w", x.Name, err)
		case seen[x.Name]:
			return fmt.Errorf("dot1x credentials %s: defined twice", x.Name)
		case !text(x.Username) || strings.Contains(x.Username, " "):
			return fmt.Errorf("dot1x credentials %s: username: up to %d characters without spaces", x.Name, eapMaxIdentity)
		case !text(x.AnonymousID) || strings.Contains(x.AnonymousID, " "):
			return fmt.Errorf("dot1x credentials %s: anonymous-id: up to %d characters without spaces", x.Name, eapMaxIdentity)
		case !text(x.Password) || strings.TrimSpace(x.Password) != x.Password || strings.Contains(x.Password, "  "):
			return fmt.Errorf("dot1x credentials %s: password: up to %d characters, single spaces inside only", x.Name, eapMaxIdentity)
		}
		seen[x.Name] = true
	}
	seen = map[string]bool{}
	for _, x := range s.Profiles {
		if err := validObjName(x.Name); err != nil {
			return fmt.Errorf("eap profile %q: %w", x.Name, err)
		}
		if seen[x.Name] {
			return fmt.Errorf("eap profile %s: defined twice", x.Name)
		}
		seen[x.Name] = true
		had := map[string]bool{}
		for _, m := range x.Methods {
			if eapProfileMethods[m] == 0 || had[m] {
				return fmt.Errorf("eap profile %s: method %q: tls or peap, each once", x.Name, m)
			}
			had[m] = true
		}
		if x.ServerName != "" && !validDNSName(x.ServerName) {
			return fmt.Errorf("eap profile %s: server-name %q is no DNS name", x.Name, x.ServerName)
		}
		if strings.ContainsAny(x.TrustPoint, " \t\r\n") {
			return fmt.Errorf("eap profile %s: bad trustpoint name", x.Name)
		}
	}
	seen = map[string]bool{}
	for _, p := range s.Ports {
		if err := validIfname(p.Interface); err != nil {
			return fmt.Errorf("dot1x: %w", err)
		}
		if seen[p.Interface] {
			return fmt.Errorf("dot1x: interface %s twice", p.Interface)
		}
		seen[p.Interface] = true
		if p.PAE && (spanNotEthernet(c, p.Interface) != "" || managedRE.MatchString(p.Interface) || spanIfRE.MatchString(p.Interface)) {
			return fmt.Errorf("interface %s: dot1x pae supplicant needs a physical port", p.Interface)
		}
		if strings.ContainsAny(p.Credentials+p.Profile, " \t\r\n") {
			return fmt.Errorf("interface %s: dot1x: bad name", p.Interface)
		}
		for _, n := range []int{p.StartPeriod, p.HeldPeriod, p.AuthPeriod} {
			if n < 0 || n > 65535 {
				return fmt.Errorf("interface %s: dot1x timeout: 1-65535 seconds", p.Interface)
			}
		}
		if p.MaxStart < 0 || p.MaxStart > 10 {
			return fmt.Errorf("interface %s: dot1x max-start: 1-10", p.Interface)
		}
	}
	return nil
}

// ---------------------------------------------------------------- grammar

const (
	modeDot1xCred  = "config-dot1x-creden"
	modeEAPProfile = "config-eap-profile"
)

// iosSupp is the parser's position.
type iosSupp struct{ cred, profile string }

func (b *iosB) supplicant() *SupplicantConfig {
	if b.c.Supplicant == nil {
		b.c.Supplicant = &SupplicantConfig{}
	}
	return b.c.Supplicant
}

func (b *iosB) suppPort() *SupplicantPort {
	s := b.supplicant()
	if p := suppFind(s.Ports, b.iface, func(x *SupplicantPort) string { return x.Interface }); p != nil {
		return p
	}
	s.Ports = append(s.Ports, SupplicantPort{Interface: b.iface})
	return &s.Ports[len(s.Ports)-1]
}

func (b *iosB) suppCred() *Dot1xCredentials {
	s := b.supplicant()
	if x := s.credentials(b.supp.cred); x != nil {
		return x
	}
	s.Credentials = append(s.Credentials, Dot1xCredentials{Name: b.supp.cred})
	return &s.Credentials[len(s.Credentials)-1]
}

func (b *iosB) eapProfile() *EAPProfile {
	s := b.supplicant()
	if x := s.profile(b.supp.profile); x != nil {
		return x
	}
	s.Profiles = append(s.Profiles, EAPProfile{Name: b.supp.profile})
	return &s.Profiles[len(s.Profiles)-1]
}

// addSupplicantGrammar extends the "dot1x" commands of ios_dot1x.go.
func addSupplicantGrammar(g map[string]*cliNode) {
	modePrompt[modeDot1xCred] = "config-dot1x-creden"
	modePrompt[modeEAPProfile] = "config-eap-profile"
	glob, ifc := g[modeGlobal], childNamed(g[modeIf], "dot1x")
	port := func(f func(p *SupplicantPort, v string)) func(b *iosB, t []string) error {
		return func(b *iosB, t []string) error { f(b.suppPort(), t[len(t)-1]); return nil }
	}
	d := childNamed(glob, "dot1x")
	d.children = append(d.children, kw("credentials", "Name and password the router logs in with", param("WORD", "Name of the credentials").enter(modeDot1xCred).
		set(func(b *iosB, t []string) error {
			if err := validObjName(t[2]); err != nil {
				return err
			}
			b.supp.cred = t[2]
			b.suppCred()
			return nil
		})))
	glob.children = append(glob.children, kw("eap", "Extensible Authentication Protocol", kw("profile", "How the router logs in",
		param("WORD", "Name of the profile").enter(modeEAPProfile).set(func(b *iosB, t []string) error {
			if err := validObjName(t[2]); err != nil {
				return err
			}
			b.supp.profile = t[2]
			b.eapProfile()
			return nil
		}))))
	pw := func(b *iosB, t []string) error {
		// LINE is one token: "0 SECRET" says that SECRET is in clear
		b.suppCred().Password = strings.TrimPrefix(t[1], "0 ")
		return nil
	}
	g[modeDot1xCred] = kw("", "",
		kw("username", "User name", param("WORD", "User name").set(func(b *iosB, t []string) error { b.suppCred().Username = t[1]; return nil })),
		kw("password", "Password", param("LINE", "The password, in clear").set(pw)),
		kw("anonymous-id", "Name sent before the connection is encrypted", param("WORD", "Name").set(func(b *iosB, t []string) error { b.suppCred().AnonymousID = t[1]; return nil })))
	method := func(b *iosB, t []string) error {
		p := b.eapProfile()
		if !slices.Contains(p.Methods, t[1]) {
			p.Methods = append(p.Methods, t[1])
		}
		return nil
	}
	g[modeEAPProfile] = kw("", "",
		kw("method", "EAP method; the first line is preferred",
			kw("tls", "EAP-TLS: the router has a certificate").set(method), kw("peap", "PEAP with MSCHAPv2: name and password").set(method)),
		kw("pki-trustpoint", "The CAs the server's certificate must chain to, and the router's certificate", param("WORD", "crypto pki trustpoint name").set(func(b *iosB, t []string) error {
			b.eapProfile().TrustPoint = t[1]
			return nil
		})),
		kw("server-name", "Name the server's certificate must have", param("WORD", "DNS name").set(func(b *iosB, t []string) error {
			b.eapProfile().ServerName = t[1]
			return nil
		})))
	pae := childNamed(ifc, "pae")
	pae.children = append(pae.children, kw("supplicant", "Log in at the switch on the other end").set(port(func(p *SupplicantPort, _ string) { p.PAE = true })))
	to := childNamed(ifc, "timeout")
	secs := func(name, help string, f func(p *SupplicantPort) *int) *cliNode {
		return kw(name, help, param("<1-65535>", "Seconds").set(port(func(p *SupplicantPort, v string) { *f(p) = atoi(v) })))
	}
	to.children = append(to.children,
		secs("start-period", "Supplicant: time between two starts (default 30)", func(p *SupplicantPort) *int { return &p.StartPeriod }),
		secs("held-period", "Supplicant: pause after a refused login (default 60)", func(p *SupplicantPort) *int { return &p.HeldPeriod }),
		secs("auth-period", "Supplicant: time the switch has for its next request (default 30)", func(p *SupplicantPort) *int { return &p.AuthPeriod }))
	ifc.children = append(ifc.children,
		kw("credentials", "Supplicant: what to log in with", param("WORD", "Name of dot1x credentials").set(port(func(p *SupplicantPort, v string) { p.Credentials = v }))),
		kw("supplicant", "Supplicant", kw("eap", "How to log in", kw("profile", "EAP profile",
			param("WORD", "Name of an eap profile").set(port(func(p *SupplicantPort, v string) { p.Profile = v }))))),
		kw("max-start", "Supplicant: starts before the switch counts as one without 802.1X",
			param("<1-10>", "Number (default 3)").set(port(func(p *SupplicantPort, v string) { p.MaxStart = atoi(v) }))))
}

func renderSupplicant(s *SupplicantConfig, w func(int, string, ...any), sep func()) {
	if s == nil {
		return
	}
	line := func(k, v string) {
		if v != "" {
			w(1, "%s %s", k, v)
		}
	}
	for _, x := range s.Credentials {
		w(0, "dot1x credentials %s", x.Name)
		line("username", x.Username)
		if x.Password == "0" || strings.HasPrefix(x.Password, "0 ") {
			line("password 0", x.Password)
		} else {
			line("password", x.Password)
		}
		line("anonymous-id", x.AnonymousID)
		sep()
	}
	for _, x := range s.Profiles {
		w(0, "eap profile %s", x.Name)
		for _, m := range x.Methods {
			line("method", m)
		}
		line("pki-trustpoint", x.TrustPoint)
		line("server-name", x.ServerName)
		sep()
	}
}

func supplicantInterfaceLines(s *SupplicantConfig, add func(ref, line string)) {
	if s == nil {
		return
	}
	for _, p := range s.Ports {
		if p.PAE {
			add(p.Interface, "dot1x pae supplicant")
		}
		for _, x := range []struct{ k, v string }{{"dot1x credentials", p.Credentials}, {"dot1x supplicant eap profile", p.Profile}} {
			if x.v != "" {
				add(p.Interface, x.k+" "+x.v)
			}
		}
		for _, x := range []struct {
			k string
			n int
		}{{"dot1x timeout start-period", p.StartPeriod}, {"dot1x timeout held-period", p.HeldPeriod}, {"dot1x timeout auth-period", p.AuthPeriod}, {"dot1x max-start", p.MaxStart}} {
			if x.n != 0 {
				add(p.Interface, fmt.Sprintf("%s %d", x.k, x.n))
			}
		}
	}
}
