package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"reflect"
	"regexp"
	"strings"
)

// =====================================================================// Secrets in configuration output.
//
// "show running-config", "show startup-config", the configuration API, diffs and
// exports print every reversible secret (BGP and LDP passwords, TCP-AO, OSPF, OSPFv3
// and IS-IS keys) and the web login hash as "********". A client may post such text
// back: each "********" is replaced with the secret the running configuration holds
// on the same line, and a configuration that still holds one after that is refused, so
// that the placeholder never becomes a password. The archive and the startup file keep
// the secrets; "more system:running-config", exports with secrets and "copy
// running-config FILE" write them out for backups.
//
// SSH user secrets are crypt(3) hashes and stay visible, as IOS shows "secret 9".
// =====================================================================
// secretLineRE matches configuration lines that carry a secret, with the secret as the
// first group. The text is the line without its indentation.
var secretLineRE = []*regexp.Regexp{
	regexp.MustCompile(`^username \S+ secret (.+)$`),
	regexp.MustCompile(`^username \S+ privilege \d+ secret (.+)$`), // system area: web users
	regexp.MustCompile(`^username \S+ view \S+ secret (.+)$`),      // roles (roles.go)
	regexp.MustCompile(`^enable secret (?:level \d+ )?(.+)$`),
	regexp.MustCompile(`^secret (.+)$`),                                          // parser view
	regexp.MustCompile(`^ntp authentication-key \d+ (?:md5|sha1|sha256) (\S+)$`), // system area
	regexp.MustCompile(`^neighbor \S+ password (.+)$`),
	regexp.MustCompile(`^neighbor \S+ tcp-ao \S+ \d+ \d+ (\S+)$`),
	regexp.MustCompile(`^password (.+)$`),            // BGP peer-session template (bgp_template.go)
	regexp.MustCompile(`^tcp-ao \S+ \d+ \d+ (\S+)$`), // BGP peer-session template
	regexp.MustCompile(`^mpls ldp neighbor \S+ password (.+)$`),
	regexp.MustCompile(`^authentication mode hmac-sha-256 (.+)$`), // EIGRP af-interface
	regexp.MustCompile(`^ip msdp (?:vrf \S+ )?password peer \S+ (.+)$`),
	regexp.MustCompile(`^ip ospf authentication-key (.+)$`),
	regexp.MustCompile(`^ip ospf message-digest-key \d+ md5 (.+)$`),
	regexp.MustCompile(`^area \S+ (?:virtual-link \S+|sham-link \S+ \S+) (?:.* )?authentication-key (\S+)$`),
	regexp.MustCompile(`^area \S+ (?:virtual-link \S+|sham-link \S+ \S+) (?:.* )?message-digest-key \d+ md5 (\S+)$`),
	regexp.MustCompile(`^area \S+ (?:virtual-link \S+|sham-link \S+ \S+) (?:.* )?authentication key-id \d+ hash-algo \S+ key (\S+)$`),
	regexp.MustCompile(`^ipv6 ospf authentication key-id \d+ hash-algo \S+ key (\S+)$`),
	regexp.MustCompile(`^ospfv3 (?:\d+ )?(?:ipv[46] )?authentication key-id \d+ hash-algo \S+ key (\S+)$`), // ios_ospfv3.go
	regexp.MustCompile(`^(?:area-password|domain-password|isis password) \S+ (\S+)(?: key-id \d+)?$`),
	regexp.MustCompile(`^key \S+ hmac-\S+ (\S+)$`), // ip ddns update method: TSIG
	// ip ddns update method: the password in an HTTP update URL (only in IOS text; the
	// JSON model keeps the URL as one string)
	regexp.MustCompile(`^add [a-zA-Z][a-zA-Z0-9+.-]*://[^/@:\s]*:([^/@\s]+)@\S*$`),
	// monitoring: SNMPv3 passwords and trap host communities (snmp_config.go). A
	// community line stays readable, as on IOS: its string is also its name, so a
	// hidden one could not be told apart from another or removed with "no".
	regexp.MustCompile(`^snmp-server user \S+ \S+ v3 auth (?:md5|sha|sha-224|sha-256|sha-384|sha-512) (\S+)(?: priv aes 128 (\S+))?$`),
	regexp.MustCompile(`^snmp-server host \S+ (?:vrf \S+ )?(?:traps|informs) version 2c (\S+)(?: udp-port \d+)?$`),
	regexp.MustCompile(`^conntrack sync key (\S+)$`),                                                 // HA (ctsync.go)
	regexp.MustCompile(`^etr map-server \S+ key (?:0 )?(\S+)(?: hash-function \S+)?$`),               // router lisp (ios_lisp.go)
	regexp.MustCompile(`^authentication-key (?:0 )?(\S+)(?: hash-function \S+)?$`),                   // router lisp: a site
	regexp.MustCompile(`^config sync key (\S+)$`),                                                    // HA (cfgsync.go)
	regexp.MustCompile(`^standby (?:\d+ )?authentication md5 key-string (\S+)(?: timeout \d+)?$`),    // HSRP (ios_hsrp.go)
	regexp.MustCompile(`^ip nhrp authentication (\S+)$`),                                             // tunnels (nhrp.go)
	regexp.MustCompile(`^path [a-z]+://[^/@:\s]*:([^/@\s]+)@\S*(?: vrf \S+)?(?: include-secrets)?$`), // archive remote backup (cfgmgmt_backup.go)
	regexp.MustCompile(`^key-string (.+)$`),                                                          // protocols area: key chain (keychain.go)
	regexp.MustCompile(`^key (\S+)$`),                                                                // AAA area: radius server / tacacs server key (ios_aaa.go)
	regexp.MustCompile(`^username \S+ password (?:0 )?(\S+)$`),                                       // PPPoE server users (pppoe_server.go)
	regexp.MustCompile(`^pre-shared-key (?:local |remote )?(?:hex )?(\S+)$`),                         // IPsec: crypto ikev2 keyring (ios_ipsec.go)
	regexp.MustCompile(`^authentication bearer (\S+)$`),                                              // lists from URLs (listfetch.go)
	regexp.MustCompile(`^authentication (?:basic|header|query) \S+ (.+)$`),
	regexp.MustCompile(`^ppp chap password (?:0 )?(\S+)$`),         // PPPoE client secret (pppoe_server.go)
	regexp.MustCompile(`^enrollment protocol acme eab \S+ (\S+)$`), // PKI: ACME external account (ios_pki.go)
	// alerts (callhome.go): the path of a webhook usually is its credential
	regexp.MustCompile(`^mail-server \S+ .*\bpassword (\S+)$`),
	regexp.MustCompile(`^destination address http [a-z]+://[^/\s]+/(\S+)$`),
	regexp.MustCompile(`^destination http-header \S+ (.+)$`),
	regexp.MustCompile(`^destination token (\S+)$`),
	regexp.MustCompile(`^digest secret (\S+)(?: hash \S+)?$`),        // l2tp-class (ios_l2tp.go)
	regexp.MustCompile(`^l2tp cookie (?:local|remote) [48] (\S.*)$`), // xconnect ... manual
	regexp.MustCompile(`^l2tp tunnel password (?:0 )?(\S+)$`),        // vpdn-group (vpdn.go)
	// AAA: radius dynamic-author (ios_dot1x.go)
	regexp.MustCompile(`^client \S+ (?:vrf \S+ )?server-key (\S+)$`),
	regexp.MustCompile(`^server-key (\S+)$`),
	regexp.MustCompile(`^\d+ auth\S* .*?\bpassword (\S+)(?: .*)?$`), // policy-map type control (subscriber_config.go)
}

// secretFields are the same secrets in the model, by struct type and field.
var secretFields = map[reflect.Type][]string{
	reflect.TypeOf(NeighborConfig{}):   {"Password"},
	reflect.TypeOf(WebConfig{}):        {"Password"},
	reflect.TypeOf(LDPNeighbor{}):      {"Password"},
	reflect.TypeOf(MSDPPeer{}):         {"Password"},
	reflect.TypeOf(TCPAOConfig{}):      {"Key"},
	reflect.TypeOf(EIGRPIface{}):       {"Key"},
	reflect.TypeOf(OSPFAuth{}):         {"Key"},
	reflect.TypeOf(OSPFMD5Key{}):       {"Key"},
	reflect.TypeOf(OSPF6Auth{}):        {"Key"},
	reflect.TypeOf(ISISAuth{}):         {"Key"},
	reflect.TypeOf(DDNSUpdate{}):       {"Secret"},
	reflect.TypeOf(NTPKey{}):           {"Secret"},                       // system area
	reflect.TypeOf(WebUser{}):          {"Password"},                     // system area
	reflect.TypeOf(SNMPUser{}):         {"AuthPass", "PrivPass"},         // monitoring
	reflect.TypeOf(SNMPHost{}):         {"Community"},                    // monitoring
	reflect.TypeOf(CTSyncConfig{}):     {"Key"},                          // HA (ctsync.go)
	reflect.TypeOf(CfgSyncConfig{}):    {"Key"},                          // HA (cfgsync.go)
	reflect.TypeOf(VPCDomain{}):        {"Key"},                          // vpc domain (mlag_config.go)
	reflect.TypeOf(NHRPConfig{}):       {"Auth"},                         // tunnels (nhrp.go)
	reflect.TypeOf(RadiusServer{}):     {"Key"},                          // AAA area
	reflect.TypeOf(TacacsServer{}):     {"Key"},                          // AAA area
	reflect.TypeOf(CfgMgmtConfig{}):    {"BackupPassword"},               // archive remote backup
	reflect.TypeOf(KeyChainKey{}):      {"KeyString"},                    // key chain (keychain.go)
	reflect.TypeOf(Dot1xCredentials{}): {"Password"},                     // dot1x credentials (dot1x_supp_config.go)
	reflect.TypeOf(MACsecKey{}):        {"CAK"},                          // MACsec (macsec_config.go)
	reflect.TypeOf(ListAuth{}):         {"Secret"},                       // lists from URLs (listfetch.go)
	reflect.TypeOf(PPPUser{}):          {"Password"},                     // PPPoE server users (pppoe_server.go)
	reflect.TypeOf(IKEPeer{}):          {"Key", "KeyLocal", "KeyRemote"}, // IPsec: crypto ikev2 keyring (ipsec_config.go)
	reflect.TypeOf(PPPoEConfig{}):      {"Password"},                     // PPPoE client secret (pppoe_server.go)
	reflect.TypeOf(CHMailServer{}):     {"Password"},                     // alerts (callhome.go)
	reflect.TypeOf(CHHTTP{}):           {"Path", "Token"},                // alerts: a webhook's path is its credential
	reflect.TypeOf(CHHeader{}):         {"Value"},                        // alerts
	reflect.TypeOf(ACMEConfig{}):       {"EABKey"},                       // PKI: ACME external account (acme_run.go)
	reflect.TypeOf(EnableSecret{}):     {"Secret"},                       // roles
	reflect.TypeOf(ParserView{}):       {"Secret"},                       // roles
	reflect.TypeOf(HSRPGroup{}):        {"AuthKey"},                      // HSRP (hsrp.go)
	reflect.TypeOf(LISPMapServer{}):    {"Key"},                          // router lisp (lisp_config.go)
	reflect.TypeOf(LISPSite{}):         {"Key"},                          // router lisp
	reflect.TypeOf(VPDNGroup{}):        {"Password"},                     // l2tp tunnel password (vpdn.go)

	reflect.TypeOf(RadiusDynAuthor{}): {"Key"}, // AAA: dot1x_coa.go
	reflect.TypeOf(RadiusDynClient{}): {"Key"},
	reflect.TypeOf(ControlAction{}):   {"Password"}, // subscriber_config.go
	reflect.TypeOf(L2TPClassConfig{}): {"Password"}, // l2tp-class (l2tp_config.go)
	reflect.TypeOf(L2TPDigest{}):      {"Secret"},
	reflect.TypeOf(L2TPCookie{}):      {"Value"},
}

// redactLine returns a line with its secret replaced, and whether it had one.
func redactLine(line string) (string, bool) { return redactLineIn(line, "") }

// redactLineIn is redactLine for a line inside the top-level block top ("" when
// unknown): "key N" in a "key chain" block is a key id, not an AAA server key.
func redactLineIn(line, top string) (string, bool) {
	trimmed := strings.TrimLeft(line, " \t")
	if isKeyID(top, trimmed) || strings.HasPrefix(top, macroHead) { // keychain.go; a macro has no secrets (climacro.go)
		return line, false
	}
	for _, re := range secretLineRE {
		if m := re.FindStringSubmatchIndex(trimmed); m != nil {
			indent := line[:len(line)-len(trimmed)]
			// every group that matched is a secret (SNMPv3 users carry two)
			out, last := "", 0
			for g := 2; g+1 < len(m); g += 2 {
				if m[g] >= 0 {
					out += trimmed[last:m[g]] + redacted
					last = m[g+1]
				}
			}
			return indent + out + trimmed[last:], true
		}
	}
	return line, false
}

// redactIOS hides the secrets in configuration text.
func redactIOS(text string) string {
	lines := strings.Split(text, "\n")
	top := ""
	for i, l := range lines {
		top = topLine(top, l)
		lines[i], _ = redactLineIn(l, top)
	}
	return strings.Join(lines, "\n")
}

// redactedLines lists the lines whose secret is the placeholder.
func redactedLines(text string) []string {
	var out []string
	top := ""
	for _, l := range strings.Split(text, "\n") {
		top = topLine(top, l)
		trimmed := strings.TrimSpace(l)
		if isKeyID(top, trimmed) || strings.HasPrefix(top, macroHead) { // keychain.go, climacro.go
			continue
		}
		for _, re := range secretLineRE {
			if m := re.FindStringSubmatch(trimmed); m != nil && m[1] == redacted {
				out = append(out, trimmed)
			}
		}
	}
	return out
}

// restoreIOSSecrets puts the running configuration's secrets back where posted text
// carries the placeholder: on the line that reads the same once redacted, under the
// same enclosing lines.
func restoreIOSSecrets(posted, running string) (string, error) {
	if !strings.Contains(posted, redacted) {
		return posted, nil
	}
	known := map[string][]string{} // lines that read the same once redacted, in order
	var walk func(ls []*cfgLine, path, top string)
	walk = func(ls []*cfgLine, path, top string) {
		for _, l := range ls {
			if path == "" {
				top = l.text
			}
			if r, ok := redactLineIn(l.text, top); ok {
				known[path+"\x00"+r] = append(known[path+"\x00"+r], l.text)
			}
			walk(l.children, path+"\x00"+l.text, top)
		}
	}
	walk(parseCfgTree(running), "", "")
	type frame struct {
		indent int
		path   string
	}
	stack := []frame{{-1, ""}}
	lines := strings.Split(posted, "\n")
	for i, raw := range lines {
		trimmed := strings.TrimSpace(strings.TrimSuffix(raw, "\r"))
		if trimmed == "" || strings.HasPrefix(trimmed, "!") {
			continue
		}
		indent := len(raw) - len(strings.TrimLeft(raw, " \t"))
		for len(stack) > 1 && indent <= stack[len(stack)-1].indent {
			stack = stack[:len(stack)-1]
		}
		parent := stack[len(stack)-1].path
		top := trimmed
		if len(stack) > 1 {
			top, _, _ = strings.Cut(strings.TrimPrefix(stack[1].path, "\x00"), "\x00")
		}
		if r, ok := redactLineIn(trimmed, top); ok && r == trimmed && strings.Contains(trimmed, redacted) {
			queue := known[parent+"\x00"+trimmed]
			found := len(queue) > 0
			orig := ""
			if found {
				orig = queue[0]
				known[parent+"\x00"+trimmed] = queue[1:]
			}
			if !found {
				return "", fmt.Errorf("line %d: %q: the secret is hidden (%s) and the running configuration has no such line to take it from; type the secret", i+1, trimmed, redacted)
			}
			lines[i] = raw[:indent] + orig
			trimmed = orig
		}
		stack = append(stack, frame{indent, parent + "\x00" + trimmed})
	}
	return strings.Join(lines, "\n"), nil
}

// walkSecrets calls f with every secret field in v, which must be addressable.
func walkSecrets(v reflect.Value, f func(field reflect.Value)) {
	switch v.Kind() {
	case reflect.Pointer, reflect.Interface:
		if !v.IsNil() {
			walkSecrets(v.Elem(), f)
		}
	case reflect.Struct:
		for _, name := range secretFields[v.Type()] {
			f(v.FieldByName(name))
		}
		for i := range v.NumField() {
			if v.Type().Field(i).IsExported() {
				walkSecrets(v.Field(i), f)
			}
		}
	case reflect.Slice, reflect.Array:
		for i := range v.Len() {
			walkSecrets(v.Index(i), f)
		}
	case reflect.Map:
		for _, k := range v.MapKeys() {
			e := reflect.New(v.Type().Elem()).Elem()
			e.Set(v.MapIndex(k))
			walkSecrets(e, f)
			v.SetMapIndex(k, e)
		}
	}
}

// redactedConfig returns a copy of c with its secrets hidden, for display.
func redactedConfig(c *Config) *Config {
	b, err := json.Marshal(c)
	if err != nil {
		return &Config{}
	}
	var out Config
	if json.Unmarshal(b, &out) != nil {
		return &Config{}
	}
	walkSecrets(reflect.ValueOf(&out), func(f reflect.Value) {
		if f.String() != "" {
			f.SetString(redacted)
		}
	})
	return &out
}

// configJSON renders a configuration as JSON without the fields it leaves unset.
func configJSON(c *Config) []byte {
	b, _ := json.Marshal(c)
	var m map[string]any
	if json.Unmarshal(b, &m) != nil {
		return b
	}
	for k, v := range m {
		if v == nil {
			delete(m, k)
		}
	}
	out, _ := json.MarshalIndent(m, "", "  ")
	return out
}

// restoreJSONSecrets puts the running configuration's secrets back into a posted JSON
// configuration where it holds the placeholder. Lists are matched by their elements'
// address or name where they have one, otherwise by position.
func restoreJSONSecrets(posted []byte, running *Config) ([]byte, error) {
	if !bytes.Contains(posted, []byte(redacted)) || running == nil {
		return posted, nil
	}
	// unknown fields must still be refused: check before the lenient decode
	var strict Config
	dec := json.NewDecoder(bytes.NewReader(posted))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&strict); err != nil {
		return nil, fmt.Errorf("parse: %w", err)
	}
	var have Config
	if b, err := json.Marshal(running); err == nil {
		_ = json.Unmarshal(b, &have)
	}
	if strict.Web != nil && have.Web == nil { // the users move when a web server comes or goes (web_users.go)
		have.Web = have.idleWeb()
	} else if len(strict.Users) > 0 && have.Web != nil {
		have.Users = append(have.Users, webUsersOf(have.Web)...)
	}
	restoreSecretsIn(reflect.ValueOf(&strict).Elem(), reflect.ValueOf(&have).Elem())
	return json.MarshalIndent(&strict, "", "  ")
}

func restoreSecretsIn(p, r reflect.Value) {
	switch p.Kind() {
	case reflect.Pointer:
		if p.IsNil() {
			return
		}
		if r.IsValid() && r.Kind() == reflect.Pointer && !r.IsNil() {
			restoreSecretsIn(p.Elem(), r.Elem())
		} else {
			restoreSecretsIn(p.Elem(), reflect.Value{})
		}
	case reflect.Struct:
		for _, name := range secretFields[p.Type()] {
			if f := p.FieldByName(name); f.String() == redacted && r.IsValid() {
				f.SetString(r.FieldByName(name).String())
			}
		}
		for i := range p.NumField() {
			if !p.Type().Field(i).IsExported() {
				continue
			}
			var rf reflect.Value
			if r.IsValid() {
				rf = r.Field(i)
			}
			restoreSecretsIn(p.Field(i), rf)
		}
	case reflect.Slice:
		for i := range p.Len() {
			restoreSecretsIn(p.Index(i), matchElem(p.Index(i), r, i))
		}
	case reflect.Map:
		for _, k := range p.MapKeys() {
			e := reflect.New(p.Type().Elem()).Elem()
			e.Set(p.MapIndex(k))
			var re reflect.Value
			if r.IsValid() && r.Kind() == reflect.Map {
				if x := r.MapIndex(k); x.IsValid() {
					re = reflect.New(x.Type()).Elem()
					re.Set(x)
				}
			}
			restoreSecretsIn(e, re)
			p.SetMapIndex(k, e)
		}
	}
}

// matchElem finds the running list's element that corresponds to a posted one.
func matchElem(p, r reflect.Value, i int) reflect.Value {
	if !r.IsValid() || r.Kind() != reflect.Slice {
		return reflect.Value{}
	}
	id := func(v reflect.Value) string {
		for v.Kind() == reflect.Pointer {
			if v.IsNil() {
				return ""
			}
			v = v.Elem()
		}
		if v.Kind() != reflect.Struct {
			return ""
		}
		if x, ok := v.Interface().(interface{ secretID() string }); ok { // several entries of one name
			return x.secretID()
		}
		for _, n := range []string{"Address", "Name", "Interface"} {
			if f := v.FieldByName(n); f.IsValid() && f.Kind() == reflect.String && f.String() != "" {
				return n + "=" + f.String()
			}
		}
		return ""
	}
	if key := id(p); key != "" {
		for j := range r.Len() {
			if id(r.Index(j)) == key {
				return r.Index(j)
			}
		}
		return reflect.Value{}
	}
	if i < r.Len() {
		return r.Index(i)
	}
	return reflect.Value{}
}

// placeholderSecrets lists the secret fields of a model that still hold the placeholder.
func placeholderSecrets(c *Config) int {
	n := 0
	cp := *c
	walkSecrets(reflect.ValueOf(&cp), func(f reflect.Value) {
		if f.String() == redacted {
			n++
		}
	})
	return n
}

// restoreSecrets is what the configuration API does to a posted configuration before it
// parses it: secrets hidden by an earlier GET are put back from the running
// configuration, and one that cannot be is an error.
func (r *Router) restoreSecrets(body []byte) ([]byte, error) {
	run := r.config()
	if isJSONConfig(body) {
		out, err := restoreJSONSecrets(body, run)
		if err != nil {
			return nil, err
		}
		var probe Config
		if json.Unmarshal(out, &probe) == nil && placeholderSecrets(&probe) > 0 {
			return nil, fmt.Errorf("the configuration holds a hidden secret (%s) that the running configuration cannot fill in; give the secret", redacted)
		}
		return out, nil
	}
	text := string(body)
	if run != nil {
		var err error
		if text, err = restoreIOSSecrets(text, renderIOS(run)); err != nil {
			return nil, err
		}
	}
	if run != nil {
		text = stableSecrets(text, renderIOS(run)) // cfgmerge.go
	}
	if bad := redactedLines(text); len(bad) > 0 {
		return nil, fmt.Errorf("%q: the secret is hidden (%s); type the secret", bad[0], redacted)
	}
	return []byte(text), nil
}
