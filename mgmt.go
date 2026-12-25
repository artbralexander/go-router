package main

// Management access (docs/system.md#users-and-access): local users and their
// privilege levels, "line vty" and "line console" settings, access classes for SSH
// and the web UI, and the web UI's management VRF.
//
// Privilege: 15 may change the configuration; 0 to 14 may only look (GET). The web
// UI's users and SSH users each carry a level. The local API socket checks the peer's
// credentials: root and members of group bgprouter are 15, except the SSH users
// configured with a lower level (their CLI logs in through the same socket).
//
// Access classes are enforced twice: by the router's own nftables table
// (inet bgprouter_mgmt, at a priority before the firewall's), so a refused address
// never reaches sshd, and, for the web UI, again in the HTTP handler.

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"os/user"
	"slices"
	"strconv"
	"strings"
)

// WebUser is a further web UI login: "username NAME privilege N secret PASSWORD".
type WebUser struct {
	Name      string `json:"name"`
	Password  string `json:"password"`            // a $6$ hash once parsed
	Privilege int    `json:"privilege,omitempty"` // 1-15; 0 means 15
	View      string `json:"view,omitempty"`      // parser view the user is limited to (roles.go)
}

// LinesConfig is "line vty" and "line console".
type LinesConfig struct {
	VTY     *LineSettings `json:"vty,omitempty"`
	Console *LineSettings `json:"console,omitempty"`
}

// LineSettings apply to every line of a kind (all vty lines share them).
type LineSettings struct {
	ExecTimeout  int    `json:"exec_timeout,omitempty"`      // seconds without input before the CLI exits; 0: never
	AccessClass  string `json:"access_class,omitempty"`      // IPv4 standard access list for SSH
	AccessClass6 string `json:"ipv6_access_class,omitempty"` // IPv6 access list for SSH
	SessionLimit int    `json:"session_limit,omitempty"`     // concurrent CLI sessions (vty); 0: no limit (login.go)
}

const privAdmin = 15

func (l *LinesConfig) validate(c *Config) error {
	if l == nil {
		return nil
	}
	for _, x := range []struct {
		name string
		s    *LineSettings
	}{{"line vty", l.VTY}, {"line console", l.Console}} {
		s := x.s
		if s == nil {
			continue
		}
		if s.ExecTimeout < 0 || s.ExecTimeout > 35791*60 {
			return fmt.Errorf("%s: exec-timeout must be 0-35791 minutes", x.name)
		}
		if s.SessionLimit < 0 || s.SessionLimit > 64 || s.SessionLimit > 0 && x.s == l.Console {
			return fmt.Errorf("%s: session-limit must be 1-64, on line vty", x.name)
		}
		if s.AccessClass != "" {
			if _, err := compileMgmtACL(c, s.AccessClass, false); err != nil {
				return fmt.Errorf("%s: access-class: %w", x.name, err)
			}
		}
		if s.AccessClass6 != "" {
			if _, err := compileMgmtACL(c, s.AccessClass6, true); err != nil {
				return fmt.Errorf("%s: ipv6 access-class: %w", x.name, err)
			}
		}
		if (s.AccessClass != "" || s.AccessClass6 != "") && x.s == l.Console {
			return fmt.Errorf("line console: access-class applies to vty lines only")
		}
	}
	if l.VTY != nil && *l.VTY == (LineSettings{}) {
		l.VTY = nil
	}
	if l.Console != nil && *l.Console == (LineSettings{}) {
		l.Console = nil
	}
	if l.VTY == nil && l.Console == nil {
		c.System.Lines = nil
	}
	return nil
}

// validateWebUsers checks the web UI's extra users, hashing plain passwords.
func (w *WebConfig) validateUsers(c *Config) error {
	if w.Privilege < 0 || w.Privilege > privAdmin {
		return fmt.Errorf("web: privilege must be 0-15")
	}
	if w.Privilege == privAdmin {
		w.Privilege = 0 // the default, one canonical form
	}
	seen := map[string]bool{w.Username: true}
	for i := range w.Users {
		u := &w.Users[i]
		if !sshNameRE.MatchString(u.Name) {
			return fmt.Errorf("username %q: lowercase letters, digits, - and _", u.Name)
		}
		if seen[u.Name] {
			return fmt.Errorf("username %s is defined twice", u.Name)
		}
		seen[u.Name] = true
		if u.Privilege < 0 || u.Privilege > privAdmin {
			return fmt.Errorf("username %s: privilege must be 1-15", u.Name)
		}
		if u.Privilege == privAdmin {
			u.Privilege = 0 // the default, one canonical form
		}
		if u.Password == "" || strings.ContainsAny(u.Password, "\r\n") {
			return fmt.Errorf("username %s: a one-line secret is required", u.Name)
		}
		if u.Password != redacted && !strings.HasPrefix(u.Password, "$6$") {
			if err := c.passwordPolicy("username "+u.Name, u.Password); err != nil { // login.go
				return err
			}
			h, err := hashSecret(u.Password)
			if err != nil {
				return err
			}
			u.Password = h
		}
	}
	for _, x := range []struct {
		name string
		v6   bool
	}{{w.AccessClass, false}, {w.AccessClass6, true}} {
		if x.name == "" {
			continue
		}
		if _, err := compileMgmtACL(c, x.name, x.v6); err != nil {
			return fmt.Errorf("ip http access-class: %w", err)
		}
	}
	return settleSvcVRFs("ip http", &w.VRF, &w.VRFs)
}

// port is the web UI's TCP port, 0 when the listen address has none.
func (w *WebConfig) port() int {
	_, ps, _ := strings.Cut(w.Listen, "]:")
	if ps == "" {
		_, ps, _ = strings.Cut(w.Listen, ":")
	}
	port, _ := strconv.Atoi(ps)
	return port
}

// webPrivilege is the level of a web user (the first user's is Web.Privilege).
func (w *WebConfig) privilegeOf(name string) int {
	if name == w.Username {
		return orInt(w.Privilege, privAdmin)
	}
	for _, u := range w.Users {
		if u.Name == name {
			return orInt(u.Privilege, privAdmin)
		}
	}
	return 0
}

// viewOf is the parser view of a web user, "" when it has none.
func (w *WebConfig) viewOf(name string) string {
	if name == w.Username {
		return w.View
	}
	for _, u := range w.Users {
		if u.Name == name {
			return u.View
		}
	}
	return ""
}

// sshPrivilege is the level of an SSH user, 15 when it is not one.
func (c *Config) sshPrivilege(name string) int {
	if c.SSH != nil {
		for _, u := range c.SSH.Users {
			if u.Name == name && u.Privilege != 0 {
				return u.Privilege
			}
		}
	}
	return privAdmin
}

// ---------------------------------------------------------------- access lists

// mgmtACL is a source-address list: first match wins, nothing matched is denied.
type mgmtACL struct {
	v6    bool
	rules []mgmtRule
}

type mgmtRule struct {
	permit bool
	any    bool
	p      netip.Prefix
}

func (a *mgmtACL) permits(x netip.Addr) bool {
	x = x.Unmap()
	if x.IsLoopback() {
		return true // the router itself is never locked out
	}
	for _, r := range a.rules {
		if r.any || r.p.Contains(x) {
			return r.permit
		}
	}
	return false
}

// hasAccessList reports whether a standard or IPv6 access list exists.
func (c *Config) hasAccessList(name string) bool {
	f := c.Firewall
	return f != nil && (slices.ContainsFunc(f.AccessLists, func(l AccessList) bool { return l.Name == name }) ||
		slices.ContainsFunc(f.IPv6AccessLists, func(l IPv6AccessList) bool { return l.Name == name }))
}

// compileMgmtACL builds the source list of a standard (IPv4) or IPv6 access list.
// Only the source of an entry is used; an IPv6 entry that matches more than that is
// refused rather than silently widened.
func compileMgmtACL(c *Config, name string, v6 bool) (*mgmtACL, error) {
	f := c.Firewall
	if f == nil {
		return nil, fmt.Errorf("no access list %s", name)
	}
	a := &mgmtACL{v6: v6}
	add := func(action, src string) error {
		r := mgmtRule{permit: action == "permit"}
		if src == "any" || src == "" {
			r.any = true
		} else {
			p, err := netip.ParsePrefix(src)
			if err != nil {
				ad, err2 := netip.ParseAddr(src)
				if err2 != nil {
					return fmt.Errorf("access list %s: bad source %q", name, src)
				}
				p = netip.PrefixFrom(ad, ad.BitLen())
			}
			if p.Addr().Is6() != v6 {
				return fmt.Errorf("access list %s: %s is not an IPv%s prefix", name, src, map[bool]string{false: "4", true: "6"}[v6])
			}
			r.p = p.Masked()
		}
		a.rules = append(a.rules, r)
		return nil
	}
	if !v6 {
		i := slices.IndexFunc(f.AccessLists, func(l AccessList) bool { return l.Name == name })
		if i < 0 {
			return nil, fmt.Errorf("no standard access list %s", name)
		}
		for _, e := range f.AccessLists[i].Entries {
			if e.Action != "permit" && e.Action != "deny" {
				continue
			}
			if err := add(e.Action, e.Source); err != nil {
				return nil, err
			}
		}
		return a, nil
	}
	i := slices.IndexFunc(f.IPv6AccessLists, func(l IPv6AccessList) bool { return l.Name == name })
	if i < 0 {
		return nil, fmt.Errorf("no ipv6 access list %s", name)
	}
	for _, e := range f.IPv6AccessLists[i].Entries {
		if e.Remark != "" || e.Inactive || e.Action != "permit" && e.Action != "deny" {
			continue
		}
		if (e.Protocol != "" && e.Protocol != "ipv6") || (e.Destination != "" && e.Destination != "any") || e.DestPort != "" ||
			e.SourcePort != "" || e.SourceGroup != "" || e.DestGroup != "" || e.ServiceGroup != "" ||
			len(aceExtText(e)) > 0 {
			return nil, fmt.Errorf("ipv6 access list %s: an access class uses the source address only", name)
		}
		if err := add(e.Action, e.Source); err != nil {
			return nil, err
		}
	}
	return a, nil
}

// nft renders the list as rules for one port: each entry accepts or drops in order,
// and what none matched is dropped. Accepting here only leaves this table: the
// firewall still decides afterwards.
func (a *mgmtACL) nft(proto string, port int, comment string) []string {
	fam := "ip"
	if a.v6 {
		fam = "ip6"
	}
	match := fmt.Sprintf("meta nfproto ipv%s %s dport %d", map[bool]string{false: "4", true: "6"}[a.v6], proto, port)
	var out []string
	for _, r := range a.rules {
		verdict := "drop"
		if r.permit {
			verdict = "accept"
		}
		if r.any {
			out = append(out, fmt.Sprintf("%s counter %s comment %s", match, verdict, nftQuote(comment)))
			return out
		}
		out = append(out, fmt.Sprintf("%s %s saddr %s counter %s comment %s", match, fam, r.p, verdict, nftQuote(comment)))
	}
	return append(out, fmt.Sprintf("%s counter drop comment %s", match, nftQuote(comment+" implicit deny")))
}

const mgmtTable = "bgprouter_mgmt"

// mgmtRules lists the rules of table inet bgprouter_mgmt; none means no table.
func mgmtRules(c *Config) ([]string, error) {
	var rules []string
	if s := c.SSH; s != nil && c.System != nil && c.System.Lines != nil && c.System.Lines.VTY != nil {
		v := c.System.Lines.VTY
		for _, x := range []struct {
			name string
			v6   bool
		}{{v.AccessClass, false}, {v.AccessClass6, true}} {
			if x.name == "" {
				continue
			}
			a, err := compileMgmtACL(c, x.name, x.v6)
			if err != nil {
				return nil, err
			}
			rules = append(rules, a.nft("tcp", s.port(), "line vty access-class "+x.name)...)
			if c.Netconf.on() && c.Netconf.port() != s.port() { // NETCONF's port of the same sshd
				rules = append(rules, a.nft("tcp", c.Netconf.port(), "line vty access-class "+x.name)...)
			}
		}
	}
	if w := c.Web; w != nil {
		port := w.port()
		for _, x := range []struct {
			name string
			v6   bool
		}{{w.AccessClass, false}, {w.AccessClass6, true}} {
			if x.name == "" || port == 0 {
				continue
			}
			a, err := compileMgmtACL(c, x.name, x.v6)
			if err != nil {
				return nil, err
			}
			rules = append(rules, a.nft("tcp", port, "ip http access-class "+x.name)...)
		}
	}
	if g := c.GNMI; g.secure() {
		r, err := gnmiACLRules(c)
		if err != nil {
			return nil, err
		}
		rules = append(rules, r...)
	}
	return rules, nil
}

func mgmtScript(rules []string) string {
	var sb strings.Builder
	fmt.Fprintf(&sb, "table inet %s\ndelete table inet %s\n", mgmtTable, mgmtTable)
	if len(rules) == 0 {
		return sb.String()
	}
	fmt.Fprintf(&sb, "table inet %s {\n\tchain input {\n\t\ttype filter hook input priority filter - 10; policy accept;\n", mgmtTable)
	sb.WriteString("\t\tiif \"lo\" accept\n")
	for _, r := range rules {
		sb.WriteString("\t\t" + r + "\n")
	}
	sb.WriteString("\t}\n}\n")
	return sb.String()
}

// ---------------------------------------------------------------- who is asking

type privKey struct{}

// requestPrivilege is the level a request was authenticated with (15 when unknown:
// a router built without users, or a test).
func requestPrivilege(req *http.Request) (int, string) {
	if v, ok := req.Context().Value(privKey{}).(privInfo); ok {
		return v.level, v.user
	}
	return privAdmin, ""
}

type privInfo struct {
	level int
	user  string
	view  string      // parser view (roles.go)
	sess  *aaaSession // AAA area: the web login's session (aaa_session.go)
}

func withPrivilege(ctx context.Context, level int, user string) context.Context {
	return context.WithValue(ctx, privKey{}, privInfo{level: level, user: user})
}

// readOnlyAllowed lists the POSTs a read-only user may make: none change the router.
func readOnlyAllowed(req *http.Request) bool {
	return req.Method == http.MethodGet || req.Method == http.MethodHead ||
		netconfPost(req) || // NETCONF: each operation is decided on by itself (netconf.go)
		cliHostPost(req) || // roles: each line is decided on by itself (cli_host.go)
		aaaSessionPost(req) // AAA area: a session's own start, stop and command checks (aaa_session.go)
}

// ---------------------------------------------------------------- web UI unit

// webRestartReason: only the listener's address and TLS need a new listener; the
// VRFs change in place (svc_vrf.go).
func webRestartReason(old, new *Config) string {
	a, b := old.Web, new.Web
	if a == nil || b == nil {
		return "web UI added or removed"
	}
	if a.Listen != b.Listen || a.TLS != b.TLS || old.Hostname != new.Hostname && b.TLS {
		return "listen address or TLS changed"
	}
	if a.TrustPoint != b.TrustPoint { // PKI (pki.go); a renewed certificate is served without a restart
		return "HTTPS trustpoint changed"
	}
	return ""
}

// updateWeb gives the running web UI its new users, privileges and access classes.
func (r *Router) updateWeb(c *Config) error {
	if a := r.sys.webAuth.Load(); a != nil {
		a.setConfig(c.Web, webAllow(c))
		telemetryLogins.Add(1) // open event streams log in again (telemetry.go)
	}
	if b := r.webBind.Load(); b != nil {
		b.set(c.Web.bind())
	}
	return nil
}

// webAllow is the web UI's access class as a function (nil: everyone).
func webAllow(c *Config) func(netip.Addr) bool {
	w := c.Web
	if w == nil || w.AccessClass == "" && w.AccessClass6 == "" {
		return nil
	}
	var v4, v6 *mgmtACL
	if w.AccessClass != "" {
		v4, _ = compileMgmtACL(c, w.AccessClass, false)
	}
	if w.AccessClass6 != "" {
		v6, _ = compileMgmtACL(c, w.AccessClass6, true)
	}
	return func(a netip.Addr) bool {
		a = a.Unmap()
		if a.IsLoopback() {
			return true
		}
		if a.Is4() {
			return v4 == nil || v4.permits(a)
		}
		return v6 == nil || v6.permits(a)
	}
}

// markAPISocketPeer marks a connection on the local API socket and remembers the
// peer's user ID (SO_PEERCRED) for its privilege.
func markAPISocketPeer(ctx context.Context, c net.Conn) context.Context {
	ctx = context.WithValue(ctx, peerPIDKey{}, peerPID(c)) // AAA area: the CLI session's process (aaa_session.go)
	return context.WithValue(markAPISocket(ctx, c), peerUIDKey{}, peerUID(c))
}

type peerUIDKey struct{}

// socketLevel is the privilege of a request on the socket.
func socketLevel(req *http.Request) (int, string) {
	uid, ok := req.Context().Value(peerUIDKey{}).(int)
	if !ok || uid < 0 {
		return privAdmin, ""
	}
	if uid == 0 {
		return privAdmin, "root"
	}
	u, err := user.LookupId(strconv.Itoa(uid))
	if err != nil {
		return privAdmin, strconv.Itoa(uid)
	}
	if m := sshPrivileges.Load(); m != nil {
		if lvl, ok := (*m)[u.Username]; ok {
			return lvl, u.Username
		}
	}
	return privAdmin, u.Username
}
