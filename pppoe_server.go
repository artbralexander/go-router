package main

// PPPoE server completeness: local users, address pools, authentication and session
// limits, the session table and clearing sessions. The concentrator stays rp-pppoe's
// pppoe-server with pppd per session (pppoe.go, pppoe_linux.go); nothing here adds a
// daemon.
//
//	username NAME password [0] SECRET          PPP user (CHAP and PAP), not a login
//	ip local pool NAME FIRST [LAST]            repeated: more ranges
//	pppoe server IF LOCAL pool NAME [ipv6 ...] [vrf V]
//	pppoe server IF ppp authentication chap|pap|chap pap|pap chap
//	pppoe server IF ppp timeout idle SECONDS
//	pppoe server IF ppp timeout absolute MINUTES
//	pppoe server IF sessions per-mac limit N
//	pppoe server IF ac name NAME
//	pppoe server IF service name NAME
//	interface DIALER / ppp chap password [0] SECRET   (the client's own secret)
//
// pppd reads secrets only from /etc/ppp/chap-secrets and /etc/ppp/pap-secrets. The
// router owns a marked block in each file and leaves the operator's lines alone.

import (
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

// PPPUser is "username NAME password SECRET".
type PPPUser struct {
	Name     string `json:"name"`
	Password string `json:"password"`
	AttrList string `json:"aaa_attribute_list,omitempty"` // for VPN clients (vpn_user.go)
}

// IPPool is "ip local pool NAME FIRST [LAST]".
type IPPool struct {
	Name   string        `json:"name"`
	Ranges []IPPoolRange `json:"ranges"`
}

type IPPoolRange struct {
	First string `json:"first"`
	Last  string `json:"last,omitempty"` // "" means First alone
}

const pppPoolMax = 4096

// pppSecretRE: printable, no blanks, quotes or backslashes (the secrets files are
// whitespace separated and pppd reads backslash escapes and quotes).
var pppSecretRE = regexp.MustCompile(`^[!#-\[\]-~]{1,128}$`)

var pppPoolNameRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,31}$`)

// addrs lists a pool's addresses in order.
func (p IPPool) addrs() ([]netip.Addr, error) {
	var out []netip.Addr
	for _, r := range p.Ranges {
		first, err := netip.ParseAddr(r.First)
		if err != nil || !first.Is4() || !first.IsGlobalUnicast() {
			return nil, fmt.Errorf("ip local pool %s: %q is not a unicast IPv4 address", p.Name, r.First)
		}
		last := first
		if r.Last != "" {
			if last, err = netip.ParseAddr(r.Last); err != nil || !last.Is4() || last.Less(first) {
				return nil, fmt.Errorf("ip local pool %s: %s-%s is not a range", p.Name, r.First, r.Last)
			}
		}
		for a := first; ; a = a.Next() {
			if len(out) >= pppPoolMax {
				return nil, fmt.Errorf("ip local pool %s: more than %d addresses", p.Name, pppPoolMax)
			}
			if slices.Contains(out, a) {
				return nil, fmt.Errorf("ip local pool %s: %s is in two ranges", p.Name, a)
			}
			out = append(out, a)
			if a == last {
				break
			}
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("ip local pool %s: no addresses", p.Name)
	}
	return out, nil
}

func (c *Config) ipPool(name string) *IPPool {
	for i := range c.IPLocalPools {
		if c.IPLocalPools[i].Name == name {
			return &c.IPLocalPools[i]
		}
	}
	return nil
}

// subscriberAddrs are the addresses a concentrator gives out, in slot order.
func (p PPPoEConfig) subscriberAddrs() []netip.Addr {
	if len(p.poolAddrs) > 0 {
		return p.poolAddrs
	}
	first, err := netip.ParseAddr(p.First)
	if err != nil {
		return nil
	}
	var out []netip.Addr
	for a, i := first, 0; i < p.Sessions && a.IsValid(); a, i = a.Next(), i+1 {
		out = append(out, a)
	}
	return out
}

// resolvePool fills a server's pool addresses and session count (pppSessions).
func (c *Config) resolvePool(p *PPPoEConfig) error {
	if p.Role != "server" || p.Pool == "" {
		return nil
	}
	if p.First != "" || p.Sessions != 0 {
		return fmt.Errorf("pppoe server %s: give either a first address and a count or a pool", p.Interface)
	}
	pool := c.ipPool(p.Pool)
	if pool == nil {
		return fmt.Errorf("pppoe server %s: no ip local pool %s", p.Interface, p.Pool)
	}
	addrs, err := pool.addrs()
	if err != nil {
		return err
	}
	p.poolAddrs, p.Sessions = addrs, len(addrs)
	return nil
}

func validatePPPServer(c *Config) error {
	seen := map[string]bool{}
	for _, u := range c.PPPUsers {
		if !pppoeUser.MatchString(u.Name) || seen[u.Name] {
			return fmt.Errorf("username %q: invalid or duplicate PPP user", u.Name)
		}
		seen[u.Name] = true
		if u.Password == "" && u.AttrList != "" {
			continue // no login, only attributes
		}
		if !pppSecretRE.MatchString(u.Password) || u.Password == redacted {
			return fmt.Errorf("username %s password: 1-128 printable characters without blanks, quotes or backslashes", u.Name)
		}
	}
	for _, w := range c.WebUsers() {
		if seen[w] {
			return fmt.Errorf("username %s: a PPP user (password) and a login user (secret) cannot share a name", w)
		}
	}
	pools := map[string]bool{}
	for _, p := range c.IPLocalPools {
		if !pppPoolNameRE.MatchString(p.Name) || pools[p.Name] {
			return fmt.Errorf("ip local pool %q: invalid or duplicate name", p.Name)
		}
		pools[p.Name] = true
		if _, err := p.addrs(); err != nil {
			return err
		}
	}
	for _, p := range c.PPPoE {
		if p.Role == "client" {
			if p.Password != "" && (!pppSecretRE.MatchString(p.Password) || p.Password == redacted) {
				return fmt.Errorf("interface %s: ppp chap password: 1-128 printable characters without blanks, quotes or backslashes", p.Device)
			}
			if p.Auth != "" || p.PPPLists != (PPPLists{}) || p.Pool != "" || p.MaxPerMAC != 0 || p.IdleTimeout != 0 || p.SessionTimeout != 0 || p.ACName != "" || p.ServiceName != "" {
				return fmt.Errorf("pppoe client %s: server options on a client", p.Interface)
			}
			continue
		}
		if p.Password != "" {
			return fmt.Errorf("pppoe server %s: a password is a client setting", p.Interface)
		}
		if err := validPPPAuth(p.Auth); err != nil {
			return fmt.Errorf("pppoe server %s: %w", p.Interface, err)
		}
		if err := p.PPPLists.validate(); err != nil {
			return fmt.Errorf("pppoe server %s: %w", p.Interface, err)
		}
		if p.MaxPerMAC < 0 || p.MaxPerMAC > pppPoolMax || p.IdleTimeout < 0 || p.IdleTimeout > 86400*7 || p.SessionTimeout < 0 || p.SessionTimeout > 60*24*365 {
			return fmt.Errorf("pppoe server %s: limits out of range", p.Interface)
		}
		for _, n := range []string{p.ACName, p.ServiceName} {
			if n != "" && !pppPoolNameRE.MatchString(n) {
				return fmt.Errorf("pppoe server %s: AC and service names are 1-32 letters, digits, '.', '_' or '-'", p.Interface)
			}
		}
	}
	return nil
}

// WebUsers lists the login user names (web UI and SSH), which PPP users must not
// shadow: "username X secret" and "username X password" are different users here.
func (c *Config) WebUsers() []string {
	var out []string
	if c.Web != nil {
		if c.Web.Username != "" {
			out = append(out, c.Web.Username)
		}
		for _, u := range c.Web.Users {
			out = append(out, u.Name)
		}
	}
	for _, u := range c.Users { // web_users.go
		out = append(out, u.Name)
	}
	return out
}

// pppSecretsBlock is the router's block in chap-secrets or pap-secrets.
func pppSecretsBlock(users []PPPUser) string {
	if len(users) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteString(pppSecretsBegin + "\n")
	for _, u := range users {
		if u.Password == "" {
			continue
		}
		fmt.Fprintf(&b, "%s * \"%s\" *\n", u.Name, u.Password)
	}
	b.WriteString(pppSecretsEnd + "\n")
	return b.String()
}

const (
	pppSecretsBegin = "# BEGIN bgprouter: username ... password (generated, do not edit)"
	pppSecretsEnd   = "# END bgprouter"
)

// withSecretsBlock replaces the router's block in a secrets file's text.
func withSecretsBlock(text, block string) string {
	var keep []string
	in := false
	for _, l := range strings.SplitAfter(text, "\n") {
		switch strings.TrimRight(l, "\r\n") {
		case pppSecretsBegin:
			in = true
			continue
		case pppSecretsEnd:
			if in {
				in = false
				continue
			}
		}
		if !in && l != "" {
			keep = append(keep, l)
		}
	}
	out := strings.Join(keep, "")
	if out != "" && !strings.HasSuffix(out, "\n") {
		out += "\n"
	}
	return out + block
}

// ---- grammar and rendering

func (b *iosB) pppServer(ifn string) *PPPoEConfig {
	for i := range b.c.PPPoE {
		if p := &b.c.PPPoE[i]; p.Role == "server" && p.Interface == ifn {
			return p
		}
	}
	b.c.PPPoE = append(b.c.PPPoE, PPPoEConfig{Role: "server", Interface: ifn})
	return &b.c.PPPoE[len(b.c.PPPoE)-1]
}

// pppServerOptionNodes are the "pppoe server IF <option>" lines.
func pppServerOptionNodes() []*cliNode {
	opt := func(f func(p *PPPoEConfig, t []string)) func(b *iosB, t []string) error {
		return func(b *iosB, t []string) error { f(b.pppServer(t[2]), t); return nil }
	}
	return []*cliNode{
		kw("ppp", "PPP options of the sessions", append(pppListNodes(4, func(b *iosB, t []string) (*string, *PPPLists) {
			p := b.pppServer(t[2])
			return &p.Auth, &p.PPPLists
		}),
			kw("timeout", "Session timeouts",
				kw("idle", "Hang up a session idle this long",
					param("<1-604800>", "Seconds").set(opt(func(p *PPPoEConfig, t []string) { p.IdleTimeout = atoi(t[6]) })).key(6)),
				kw("absolute", "Hang up a session after this long",
					param("<1-525600>", "Minutes").set(opt(func(p *PPPoEConfig, t []string) { p.SessionTimeout = atoi(t[6]) })).key(6))))...),
		kw("sessions", "Session limits",
			kw("per-mac", "Sessions from one MAC address",
				kw("limit", "Maximum",
					param("<1-4096>", "Sessions").set(opt(func(p *PPPoEConfig, t []string) { p.MaxPerMAC = atoi(t[6]) })).key(6)))),
		kw("ac", "Access concentrator",
			kw("name", "AC-Name tag (default: the host name)",
				param("WORD", "Name").set(opt(func(p *PPPoEConfig, t []string) { p.ACName = t[5] })).key(5))),
		kw("service", "Service",
			kw("name", "Service-Name to offer (default: any)",
				param("WORD", "Name").set(opt(func(p *PPPoEConfig, t []string) { p.ServiceName = t[5] })).key(5))),
	}
}

func (p PPPoEConfig) serverOptionLines() []string {
	pre := "pppoe server " + p.Interface + " "
	var out []string
	if p.VPDNGroup != "" { // vpdn.go
		out = append(out, pre+"vpdn-group "+p.VPDNGroup)
	}
	for _, l := range p.PPPLists.lines(p.Auth) {
		out = append(out, pre+l)
	}
	if p.IdleTimeout != 0 {
		out = append(out, pre+"ppp timeout idle "+strconv.Itoa(p.IdleTimeout))
	}
	if p.SessionTimeout != 0 {
		out = append(out, pre+"ppp timeout absolute "+strconv.Itoa(p.SessionTimeout))
	}
	if p.MaxPerMAC != 0 {
		out = append(out, pre+"sessions per-mac limit "+strconv.Itoa(p.MaxPerMAC))
	}
	if p.ACName != "" {
		out = append(out, pre+"ac name "+p.ACName)
	}
	if p.ServiceName != "" {
		out = append(out, pre+"service name "+p.ServiceName)
	}
	return out
}

func addPPPServerGrammar(g map[string]*cliNode) {
	// username NAME password [0] SECRET
	if u := childNamed(g[modeGlobal], "username"); u != nil && len(u.children) > 0 {
		set := func(b *iosB, t []string) error {
			pw := t[len(t)-1]
			if i := slices.IndexFunc(b.c.PPPUsers, func(u PPPUser) bool { return u.Name == t[1] }); i >= 0 {
				b.c.PPPUsers[i].Password = pw
			} else {
				b.c.PPPUsers = append(b.c.PPPUsers, PPPUser{Name: t[1], Password: pw})
			}
			return nil
		}
		u.children[0].children = append(u.children[0].children, kw("password", "PPP password (CHAP, PAP) for the PPPoE server; not a login",
			kw("0", "The password follows unencrypted", param("WORD", "The password").set(set).key(2)),
			param("WORD", "The password").set(set).key(2)), userAttrNode())
	}
	// ip local pool NAME FIRST [LAST]
	for _, n := range g[modeGlobal].children {
		if n.word == "ip" && !n.param {
			poolSet := func(b *iosB, t []string) error {
				var pool *IPPool
				if pool = b.c.ipPool(t[3]); pool == nil {
					b.c.IPLocalPools = append(b.c.IPLocalPools, IPPool{Name: t[3]})
					pool = &b.c.IPLocalPools[len(b.c.IPLocalPools)-1]
				}
				r := IPPoolRange{First: t[4]}
				if len(t) > 5 {
					r.Last = t[5]
				}
				pool.Ranges = append(pool.Ranges, r)
				return nil
			}
			local := childNamed(n, "local") // "ip local policy" (pbr.go) may have made it
			if local == nil {
				local = kw("local", "Local address pools")
				n.children = append(n.children, local)
			}
			local.children = append(local.children, kw("pool", "IPv4 address pool for PPP subscribers",
				param("WORD", "Pool name",
					param("A.B.C.D", "First address",
						param("A.B.C.D", "Last address").set(poolSet).many()).set(poolSet).many())))
			break
		}
	}
	// pppoe server IF LOCAL pool NAME ..., and the server option lines
	pppoe := childNamed(g[modeGlobal], "pppoe")
	if pppoe == nil {
		return
	}
	server := childNamed(pppoe, "server")
	ifp := server.children[0]
	local := ifp.children[0] // LOCAL; its child is FIRST
	first := local.children[0]
	count := first.children[0]
	var ipv6, vrf *cliNode
	for _, ch := range count.children {
		switch ch.word {
		case "ipv6":
			ipv6 = ch
		case "vrf":
			vrf = ch
		}
	}
	local.children = append(local.children, kw("pool", "Subscriber addresses from an ip local pool",
		param("WORD", "ip local pool name", ipv6, vrf).set(count.apply).many().key(3)))
	ifp.children = append(ifp.children, pppServerOptionNodes()...)
}

func renderPPPServer(c *Config, w func(int, string, ...any), sep func()) {
	for _, p := range c.IPLocalPools {
		for _, r := range p.Ranges {
			if r.Last != "" {
				w(0, "ip local pool %s %s %s", p.Name, r.First, r.Last)
			} else {
				w(0, "ip local pool %s %s", p.Name, r.First)
			}
		}
	}
	for _, u := range c.PPPUsers {
		if u.Password != "" {
			w(0, "username %s password 0 %s", u.Name, u.Password)
		}
		if u.AttrList != "" {
			w(0, "username %s aaa attribute list %s", u.Name, u.AttrList)
		}
	}
	if len(c.IPLocalPools)+len(c.PPPUsers) > 0 {
		sep()
	}
}

// ---- runtime files

// Only the kernel plugin handles session traffic. pppd reads credentials from
// /etc/ppp/chap-secrets and pap-secrets on both ends.
const pppoeServerOptions = `name bgprouter
nodefaultroute6
nodefaultroute
lcp-echo-interval 10
lcp-echo-failure 3
`

// pppSecretsDir holds chap-secrets and pap-secrets. Replaced by tests.
var pppSecretsDir = "/etc/ppp"

// serverOptions are the pppd options of a concentrator's sessions.
func (p PPPoEConfig) serverOptions() string {
	s := pppoeServerOptions
	for _, a := range strings.Fields(orStr(p.Auth, "chap")) {
		s += "require-" + strings.Replace(a, "ms-chap", "mschap", 1) + "\n"
	}
	for _, a := range p.DNS {
		s += "ms-dns " + a + "\n"
	}
	if p.aaa { // the daemon looks after them: the RADIUS server can change them
		return s
	}
	if p.IdleTimeout > 0 {
		s += fmt.Sprintf("idle %d\n", p.IdleTimeout)
	}
	if p.SessionTimeout > 0 {
		s += fmt.Sprintf("maxconnect %d\n", p.SessionTimeout*60)
	}
	return s
}

// maxSessions: with method lists the pool does not limit the sessions, for a user can have
// an address of his own.
func (p PPPoEConfig) maxSessions() int {
	if p.aaa && p.Pool != "" {
		return pppPoolMax
	}
	return p.Sessions
}

// serverArgs are pppoe-server's arguments after the local address and session count.
func (p PPPoEConfig) serverArgs(options string) []string {
	var args []string
	if p.VPDNGroup != "" || p.aaa && p.Pool != "" { // the daemon gives the addresses
	} else if p.Pool != "" {
		args = append(args, "-p", options+"-pool")
	} else {
		args = append(args, "-R", p.First)
	}
	if p.MaxPerMAC > 0 {
		args = append(args, "-x", strconv.Itoa(p.MaxPerMAC))
	}
	if p.ACName != "" {
		args = append(args, "-C", p.ACName)
	}
	if p.ServiceName != "" {
		args = append(args, "-S", p.ServiceName)
	}
	return args
}

// pppSessionScripts record each session in dir: user, peer address, pppd PID, peer
// MAC (when the plugin exports it) and start time, one per line, in a file named
// after the PPP device. ip-down removes it unless a newer session owns the name.
func pppSessionScripts(dir string) (up, down string) {
	head := "#!/bin/sh\nPATH=/usr/sbin:/usr/bin:/sbin:/bin\nd='" + dir + "'\nf=\"$d/$IFNAME\"\n"
	up = head + "umask 077\nprintf '%s\\n' \"$PEERNAME\" \"$IPREMOTE\" \"$PPPD_PID\" \"${MACREMOTE:-$REMOTENUMBER}\" \"$(date +%s)\" >\"$f.tmp\" && mv \"$f.tmp\" \"$f\"\n"
	down = head + "[ \"$(sed -n 3p \"$f\" 2>/dev/null)\" = \"$PPPD_PID\" ] && rm -f \"$f\"\nexit 0\n"
	return
}

// writeServerFiles writes the pool file, the session scripts and their directory.
func (p PPPoEConfig) writeServerFiles(base string) error {
	if p.Pool != "" {
		var b strings.Builder
		for _, a := range p.subscriberAddrs() {
			b.WriteString(a.String() + "\n")
		}
		if err := os.WriteFile(base+"-pool", []byte(b.String()), 0o600); err != nil {
			return err
		}
	}
	dir := base + "-sessions"
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	up, down := pppSessionScripts(dir)
	if err := os.WriteFile(base+"-ip-up", []byte(up), 0o700); err != nil {
		return err
	}
	return os.WriteFile(base+"-ip-down", []byte(down), 0o700)
}

// ensurePPPSecretsFiles creates empty secrets files: pppd refuses to start without.
func ensurePPPSecretsFiles() error {
	if err := os.MkdirAll(pppSecretsDir, 0o755); err != nil {
		return err
	}
	for _, name := range []string{"chap-secrets", "pap-secrets"} {
		f, err := os.OpenFile(filepath.Join(pppSecretsDir, name), os.O_CREATE|os.O_RDONLY, 0o600)
		if err != nil {
			return err
		}
		f.Close()
	}
	return nil
}

// writePPPSecrets puts the users' block into both secrets files (an empty list
// removes it), keeping the operator's lines. The files stay 0600.
func writePPPSecrets(users []PPPUser) error {
	if err := ensurePPPSecretsFiles(); err != nil {
		return err
	}
	for _, name := range []string{"chap-secrets", "pap-secrets"} {
		path := filepath.Join(pppSecretsDir, name)
		old, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		text := withSecretsBlock(string(old), pppSecretsBlock(users))
		if text == string(old) {
			continue
		}
		if err := atomicWriteFile(path, []byte(text), 0o600); err != nil {
			return err
		}
	}
	return nil
}

// ---- sessions

// PPPSession is one subscriber session in "show pppoe server sessions".
type PPPSession struct {
	Interface string `json:"interface"` // the concentrator's port
	Device    string `json:"device"`    // pppN
	User      string `json:"user"`
	Address   string `json:"address"`
	MAC       string `json:"mac,omitempty"`
	PID       int    `json:"pid"`
	Since     string `json:"since"`
	Uptime    int64  `json:"uptime_seconds"`
}

// readPPPSessions reads the records of the sessions whose pppd still runs.
func readPPPSessions(workers []*pppoeWorker, now time.Time, alive func(pid int) bool) []PPPSession {
	out := []PPPSession{}
	for _, w := range workers {
		if w.config.Role != "server" || w.sessions() == "" {
			continue
		}
		ents, _ := os.ReadDir(w.sessions())
		for _, e := range ents {
			if e.IsDir() || strings.HasSuffix(e.Name(), ".tmp") {
				continue
			}
			b, err := os.ReadFile(filepath.Join(w.sessions(), e.Name()))
			if err != nil {
				continue
			}
			f := strings.Split(strings.TrimRight(string(b), "\n"), "\n")
			if len(f) < 5 {
				continue
			}
			pid, _ := strconv.Atoi(f[2])
			if pid <= 0 || !alive(pid) {
				continue
			}
			s := PPPSession{Interface: w.config.Interface, Device: e.Name(), User: f[0], Address: f[1], MAC: f[3], PID: pid}
			if t, err := strconv.ParseInt(f[4], 10, 64); err == nil {
				s.Since = time.Unix(t, 0).UTC().Format(time.RFC3339)
				s.Uptime = int64(now.Sub(time.Unix(t, 0)).Seconds())
			}
			out = append(out, s)
		}
	}
	slices.SortFunc(out, func(a, b PPPSession) int { return strings.Compare(a.Device, b.Device) })
	return out
}

// pppSessionsToClear picks sessions: all, by device (pppN) or by user.
func pppSessionsToClear(sessions []PPPSession, all bool, device, user string) []PPPSession {
	var out []PPPSession
	for _, s := range sessions {
		if all || (device != "" && s.Device == device) || (user != "" && s.User == user) {
			out = append(out, s)
		}
	}
	return out
}

// pppdAlive: the PID is a running pppd (not a reused number).
func pppdAlive(pid int) bool {
	b, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/comm")
	return err == nil && strings.TrimSpace(string(b)) == "pppd"
}

func (r *Router) registerPPPServerAPI(mux *apiMux) {
	js := func(w http.ResponseWriter, v any) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(v)
	}
	mux.HandleFunc("GET /api/pppoe/sessions", func(w http.ResponseWriter, _ *http.Request) {
		js(w, readPPPSessions(r.pppoe, time.Now(), pppdAlive))
	})
	mux.HandleFunc("POST /api/pppoe/sessions/clear", func(w http.ResponseWriter, req *http.Request) {
		q := req.URL.Query()
		all, device, user := q.Get("all") == "1", q.Get("device"), q.Get("user")
		if !all && device == "" && user == "" {
			http.Error(w, "give all, device or user", http.StatusBadRequest)
			return
		}
		n := 0
		for _, s := range pppSessionsToClear(readPPPSessions(r.pppoe, time.Now(), pppdAlive), all, device, user) {
			if err := killPPPD(s.PID); err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}
			slog.Info("PPPoE session cleared", "device", s.Device, "user", s.User, "address", s.Address)
			n++
		}
		js(w, map[string]any{"cleared": n})
	})
}
