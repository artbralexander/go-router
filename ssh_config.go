package main

import (
	"context"
	"crypto/rand"
	"crypto/sha512"
	"encoding/base64"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

// SSHConfig enables the system SSH server (OpenSSH's sshd) and the accounts that may
// log in. Each account's login shell is the router CLI.
type SSHConfig struct {
	Port int `json:"port,omitempty"` // default 22
	// Listen restricts sshd to these addresses (default: all).
	Listen []string `json:"listen,omitempty"`
	// NoPassword disables password authentication (public keys only).
	NoPassword bool      `json:"no_password,omitempty"`
	Retries    int       `json:"retries,omitempty"` // authentication attempts per connection (default 3)
	Timeout    int       `json:"timeout,omitempty"` // seconds allowed for login (default 120)
	Users      []SSHUser `json:"users,omitempty"`
	// VRF is "ip ssh server vrf NAME" (AAA area, management VRF): sshd listens only in
	// this VRF (OpenSSH's "ListenAddress ... rdomain", SO_BINDTODEVICE on the VRF device).
	// VRFs holds several, or "default" for the global table (svc_vrf.go).
	VRF  string   `json:"vrf,omitempty"`
	VRFs []string `json:"vrfs,omitempty"`

	// LoginBanner is derived from "banner login" (system area), not configured here:
	// sshd shows /etc/issue before the password prompt.
	LoginBanner bool `json:"-"`
	// Netconf is the port of "netconf-yang", 0 when it is off; not configured here either.
	Netconf int `json:"-"`
}

// sshWithBanner is the SSH configuration with the login banner from the system area.
func sshWithBanner(c *Config) *SSHConfig {
	if c.SSH == nil {
		return nil
	}
	s := *c.SSH
	if c.Netconf.on() {
		s.Netconf = c.Netconf.port()
	}
	s.LoginBanner = c.System != nil && c.System.Banners != nil && c.System.Banners.Login != ""
	return &s
}

// SSHUser is one account. Secret is a SHA-512 crypt hash ("$6$..."): plaintext given in
// JSON or IOS text is hashed when the configuration is read.
type SSHUser struct {
	Name   string   `json:"name"`
	Secret string   `json:"secret,omitempty"`
	Keys   []string `json:"keys,omitempty"`
	// Privilege 1-14 makes the user's CLI read-only (mgmt.go); 0 means 15.
	Privilege int `json:"privilege,omitempty"`
	// View limits the user to a parser view (roles.go).
	View string `json:"view,omitempty"`
}

var sshNameRE = regexp.MustCompile(`^[a-z_][a-z0-9_-]{0,31}$`)

var sshKeyTypes = map[string]bool{
	"ssh-ed25519": true, "ssh-rsa": true, "ecdsa-sha2-nistp256": true, "ecdsa-sha2-nistp384": true,
	"ecdsa-sha2-nistp521": true, "sk-ssh-ed25519@openssh.com": true, "sk-ecdsa-sha2-nistp256@openssh.com": true,
}

func (c *SSHConfig) port() int { return orInt(c.Port, 22) }

// checkSSHKey validates one authorized_keys public key line (type, base64, optional comment).
func checkSSHKey(k string) error {
	f := strings.Fields(k)
	if len(f) < 2 {
		return fmt.Errorf("public key must be \"type base64 [comment]\"")
	}
	if !sshKeyTypes[f[0]] {
		return fmt.Errorf("unsupported key type %q", f[0])
	}
	b, err := base64.StdEncoding.DecodeString(f[1])
	if err != nil || len(b) < 8 {
		return fmt.Errorf("public key is not valid base64")
	}
	return nil
}

func (c *SSHConfig) validate() error {
	if c.Port < 0 || c.Port > 65535 {
		return fmt.Errorf("port %d out of range", c.Port)
	}
	if c.Retries < 0 || c.Retries > 6 {
		return fmt.Errorf("authentication-retries must be 1-6")
	}
	if c.Timeout < 0 || c.Timeout > 600 {
		return fmt.Errorf("time-out must be 1-600 seconds")
	}
	if err := settleSvcVRFs("ip ssh server", &c.VRF, &c.VRFs); err != nil {
		return err
	}
	for _, l := range c.Listen {
		if _, err := netip.ParseAddr(l); err != nil {
			if _, _, err2 := net.SplitHostPort(l); err2 != nil {
				return fmt.Errorf("listen address %q is not an IP address", l)
			}
		}
	}
	if err := checkSSHUsers(c.Users); err != nil { // ssh_users.go
		return err
	}
	// no users is allowed: "ip ssh server" is accepted on its own, as on IOS, and nobody can
	// log in until a user is defined (applySSH keeps sshd stopped meanwhile)
	return nil
}

// sshListener is one ListenAddress of sshd; vrf is empty for a socket bound to none.
type sshListener struct{ addr, vrf string }

// sshListeners are the ListenAddress lines for the VRFs chosen: one set per VRF, or
// unbound ones when the global table is among them (svc_vrf.go says why). VRFs that do
// not exist and listen addresses that are in none of the tables are left out until they
// appear; sshd would log an error for them and never look again. sig changes when
// sshd must be started again.
//
// Without a choice of VRFs, an address is listened on in the table that has it: an
// unbound socket cannot use an address of a VRF. devs names the VRFs the kernel has.
func sshListeners(c *SSHConfig, devs func() []string, index func(vrf string) int, canBind func(vrf, addr string) bool) (ls []sshListener, sig string) {
	b := c.bind()
	if len(b) == 0 {
		var used, idx []string
		for _, l := range c.Listen {
			if canBind("", l) {
				ls = append(ls, sshListener{addr: l}) // also takes the packets of the VRFs
				continue
			}
			if sshWildcard(c, l) {
				continue // an unbound socket for every address has the port already
			}
			for _, v := range devs() {
				if canBind(v, l) {
					ls = append(ls, sshListener{l, v})
					used = appendUnique(used, v)
				}
			}
		}
		for _, v := range used {
			idx = append(idx, fmt.Sprintf("%s=%d", v, index(v)))
		}
		return ls, strings.Join(idx, " ")
	}
	var there []string // the VRFs that exist
	var idx []string
	for _, v := range b.named() {
		if i := index(v); i != 0 {
			there = append(there, v)
			idx = append(idx, fmt.Sprintf("%s=%d", v, i))
		}
	}
	addrs := c.Listen
	if len(addrs) == 0 {
		addrs = []string{"0.0.0.0", "::"}
	}
	bound := false
	for _, a := range addrs {
		if b.global() && (len(c.Listen) == 0 || canBind("", a)) {
			ls = append(ls, sshListener{addr: a}) // also takes the packets of the VRFs
			continue
		}
		for _, v := range there {
			if len(c.Listen) == 0 || canBind(v, a) {
				ls = append(ls, sshListener{a, v})
				bound = true
			}
		}
	}
	if bound { // a VRF device created anew needs new sockets
		sig = strings.Join(idx, " ")
	}
	return ls, sig
}

// sshWildcard reports whether another listen address stands for every address of l's
// family on the same port.
func sshWildcard(c *SSHConfig, l string) bool {
	port := func(l string) string {
		if sshListenHost(l) != l {
			return l[strings.LastIndexByte(l, ':')+1:]
		}
		return strconv.Itoa(c.port())
	}
	a, err := netip.ParseAddr(sshListenHost(l))
	return err == nil && slices.ContainsFunc(c.Listen, func(o string) bool {
		w, err := netip.ParseAddr(sshListenHost(o))
		return err == nil && w.IsUnspecified() && w.Is4() == a.Is4() && port(o) == port(l)
	})
}

// sshListenHost is the address of a listen address, which may have a port of its own.
func sshListenHost(l string) string {
	if _, err := netip.ParseAddr(l); err == nil {
		return l
	}
	if h, _, err := net.SplitHostPort(l); err == nil {
		return h
	}
	return l
}

// svcCanBind reports whether an address belongs to a VRF ("": the global table) and is
// ready for use, by binding a socket to it.
func svcCanBind(vrf, addr string) bool {
	h := sshListenHost(addr)
	if _, err := netip.ParseAddr(h); err != nil {
		return true // a name: sshd resolves it
	}
	lc := net.ListenConfig{}
	if vrf != "" {
		lc.Control = bindToDevice(vrf)
	}
	c, err := lc.ListenPacket(context.Background(), "udp", net.JoinHostPort(h, "0"))
	if err != nil {
		return false
	}
	c.Close()
	return true
}

// sshListenState is where sshd answers, for "show ip ssh".
func sshListenState(c *SSHConfig, running bool, devs func() []string, index func(string) int, canBind func(vrf, addr string) bool) []SvcListener {
	if c == nil {
		return nil
	}
	up := "listening"
	if !running {
		up = "sshd is not running"
	}
	b := c.bind()
	if len(b) == 0 {
		ls, _ := sshListeners(c, devs, index, canBind)
		var missing []string
		for _, a := range c.Listen {
			if !sshWildcard(c, a) && !slices.ContainsFunc(ls, func(l sshListener) bool { return l.addr == a }) {
				missing = append(missing, sshListenHost(a))
			}
		}
		switch {
		case len(missing) == 0:
		case len(ls) == 0:
			up = "waiting: no interface has " + strings.Join(missing, " or ")
		default:
			up += ", but no interface has " + strings.Join(missing, " or ")
		}
		return []SvcListener{{VRF: "all", State: up}}
	}
	var out []SvcListener
	for _, v := range b {
		l := SvcListener{VRF: v, State: up}
		dev := v
		if v == svcVRFDefault {
			dev = ""
		}
		switch {
		case dev != "" && index(dev) == 0:
			l.State = svcNoVRF
		case len(c.Listen) > 0 && !slices.ContainsFunc(c.Listen, func(a string) bool { return canBind(dev, a) }):
			l.State = "waiting: none of the listen addresses is in this table"
		}
		out = append(out, l)
	}
	return out
}

// startSSH configures sshd, and keeps its listeners in step with VRFs and addresses
// that appear, vanish or are created anew. Sessions survive a new sshd: only the
// listening process is replaced.
func (r *Router) startSSH(c *SSHConfig) {
	if err := applySSH(c); err != nil {
		slog.Warn("ssh server not configured", "proto", "ssh", "err", err)
	}
	if c == nil || len(c.Users) == 0 || len(c.bind().named()) == 0 && len(c.Listen) == 0 || r.super == nil || r.ctx == nil {
		return
	}
	last := sshPlan(c)
	r.launch("ssh", "ssh-listeners", func(ctx context.Context) error {
		t := time.NewTicker(2 * time.Second)
		defer t.Stop()
		tried := time.Now()
		for {
			select {
			case <-ctx.Done():
				return nil
			case <-t.C:
			}
			now := sshPlan(c)
			if now == last && (now == "" || sshRunning() || time.Since(tried) < 30*time.Second) {
				continue
			}
			last, tried = now, time.Now()
			if err := applySSHListen(c); err != nil {
				slog.Warn("ssh server not restarted", "proto", "ssh", "err", err)
			}
		}
	})
}

// sshPlan is what startSSH watches: "" when there is nowhere to listen.
func sshPlan(c *SSHConfig) string {
	ls, sig := sshListeners(c, vrfDeviceNames, vrfDeviceIndex, svcCanBind)
	if len(ls) == 0 {
		return ""
	}
	return fmt.Sprint(ls, sig)
}

// sshdConfig is sshd_config with every configured VRF in place.
func sshdConfig(c *SSHConfig) string {
	ls, _ := sshListeners(c, func() []string { return nil }, func(string) int { return 1 }, func(string, string) bool { return true })
	return sshdConfigFor(c, ls, "")
}

// sshdConfigFor renders /etc/ssh/sshd_config.
func sshdConfigFor(c *SSHConfig, ls []sshListener, sig string) string {
	var sb strings.Builder
	w := func(f string, a ...any) { fmt.Fprintf(&sb, f+"\n", a...) }
	w("# managed by bgprouter - changes are overwritten")
	w("Port %d", c.port())
	own := c.Netconf != 0 && c.Netconf != c.port() // NETCONF has a port of its own
	if own {
		w("Port %d", c.Netconf)
	}
	if sig != "" {
		w("# vrf devices: %s", sig)
	}
	listen := func(addr, vrf string) {
		if vrf != "" {
			w("ListenAddress %s rdomain %s", addr, vrf)
		} else {
			w("ListenAddress %s", addr)
		}
	}
	for _, l := range ls {
		listen(l.addr, l.vrf)
		// an address without a port is for every "Port"; one with a port needs NETCONF's too
		if h := sshListenHost(l.addr); own && h != l.addr {
			if a := net.JoinHostPort(h, strconv.Itoa(c.Netconf)); a != l.addr {
				listen(a, l.vrf)
			}
		}
	}
	var names []string
	for _, u := range c.Users {
		names = append(names, u.Name)
	}
	w("AllowUsers %s", strings.Join(names, " "))
	w("PermitRootLogin no")
	w("PermitEmptyPasswords no")
	if c.NoPassword {
		w("PasswordAuthentication no")
	} else {
		w("PasswordAuthentication yes")
	}
	w("KbdInteractiveAuthentication no")
	w("PubkeyAuthentication yes")
	w("AuthorizedKeysFile /etc/ssh/authorized_keys/%%u")
	w("MaxAuthTries %d", orInt(c.Retries, 3))
	w("LoginGraceTime %d", orInt(c.Timeout, 120))
	w("UsePAM no")
	w("X11Forwarding no")
	w("AllowTcpForwarding no")
	w("AllowStreamLocalForwarding no") // the API socket is not for programs on the client
	w("AllowAgentForwarding no")
	w("PrintMotd yes")
	if c.LoginBanner {
		w("Banner /etc/issue")
	}
	if c.Netconf != 0 { // the users' login shell, the CLI, knows the command (netconf_unit.go)
		w("Subsystem netconf %s", ncShellCommand)
	}
	if own {
		// a Match block goes on to the end of the file
		w("Match LocalPort %d", c.Netconf)
		w("	ForceCommand %s", ncShellCommand)
		w("	PermitTTY no")
		// a client that vanished must not keep its locks
		w("	ClientAliveInterval 30")
		w("	ClientAliveCountMax 4")
	}
	return sb.String()
}

// writeSSHFiles writes sshd_config and the per-user authorized_keys files under root
// (normally "/"), and removes authorized_keys files of users that are gone.
func writeSSHFiles(root string, c *SSHConfig, text string) error {
	dir := filepath.Join(root, "etc", "ssh")
	keys := filepath.Join(dir, "authorized_keys")
	if err := os.MkdirAll(keys, 0o755); err != nil {
		return err
	}
	want := map[string]bool{}
	for _, u := range c.Users {
		want[u.Name] = true
		p := filepath.Join(keys, u.Name)
		if len(u.Keys) == 0 {
			os.Remove(p)
			continue
		}
		if err := os.WriteFile(p, []byte(strings.Join(u.Keys, "\n")+"\n"), 0o644); err != nil {
			return err
		}
	}
	if ents, err := os.ReadDir(keys); err == nil {
		for _, e := range ents {
			if !want[e.Name()] {
				os.Remove(filepath.Join(keys, e.Name()))
			}
		}
	}
	return os.WriteFile(filepath.Join(dir, "sshd_config"), []byte(text), 0o644)
}

// ---------------------------------------------------------------- SHA-512 crypt

const cryptB64 = "./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"

func hashSecret(pw string) (string, error) {
	raw := make([]byte, 12)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	salt := make([]byte, 16)
	for i := range salt {
		salt[i] = cryptB64[int(raw[i%12])&63]
	}
	return sha512Crypt(pw, string(salt)), nil
}

// sha512Crypt is crypt(3) with the $6$ scheme (5000 rounds), as Drepper specified it.
func sha512Crypt(pw, salt string) string {
	if len(salt) > 16 {
		salt = salt[:16]
	}
	p, s := []byte(pw), []byte(salt)
	h := func(parts ...[]byte) []byte {
		d := sha512.New()
		for _, x := range parts {
			d.Write(x)
		}
		return d.Sum(nil)
	}
	rep := func(b []byte, n int) []byte {
		out := make([]byte, 0, n)
		for len(out) < n {
			out = append(out, b...)
		}
		return out[:n]
	}
	b := h(p, s, p)
	ctx := sha512.New()
	ctx.Write(p)
	ctx.Write(s)
	ctx.Write(rep(b, len(p)))
	for i := len(p); i > 0; i >>= 1 {
		if i&1 != 0 {
			ctx.Write(b)
		} else {
			ctx.Write(p)
		}
	}
	a := ctx.Sum(nil)
	var dp []byte
	for i := 0; i < len(p); i++ {
		dp = append(dp, p...)
	}
	pp := rep(h(dp), len(p))
	var ds []byte
	for i := 0; i < 16+int(a[0]); i++ {
		ds = append(ds, s...)
	}
	ss := rep(h(ds), len(s))
	for i := 0; i < 5000; i++ {
		c := sha512.New()
		if i&1 != 0 {
			c.Write(pp)
		} else {
			c.Write(a)
		}
		if i%3 != 0 {
			c.Write(ss)
		}
		if i%7 != 0 {
			c.Write(pp)
		}
		if i&1 != 0 {
			c.Write(a)
		} else {
			c.Write(pp)
		}
		a = c.Sum(nil)
	}
	var sb strings.Builder
	sb.WriteString("$6$" + salt + "$")
	enc := func(b2, b1, b0 byte, n int) {
		v := uint(b2)<<16 | uint(b1)<<8 | uint(b0)
		for ; n > 0; n-- {
			sb.WriteByte(cryptB64[v&63])
			v >>= 6
		}
	}
	order := [][3]int{{0, 21, 42}, {22, 43, 1}, {44, 2, 23}, {3, 24, 45}, {25, 46, 4}, {47, 5, 26}, {6, 27, 48}, {28, 49, 7},
		{50, 8, 29}, {9, 30, 51}, {31, 52, 10}, {53, 11, 32}, {12, 33, 54}, {34, 55, 13}, {56, 14, 35}, {15, 36, 57},
		{37, 58, 16}, {59, 17, 38}, {18, 39, 60}, {40, 61, 19}, {62, 20, 41}}
	for _, o := range order {
		enc(a[o[0]], a[o[1]], a[o[2]], 4)
	}
	enc(0, 0, a[63], 2)
	return sb.String()
}

// SSHStatus is what "show ip ssh" prints.
type SSHStatus struct {
	Enabled    bool     `json:"enabled"`
	Running    bool     `json:"running"`
	Port       int      `json:"port"`
	Listen     []string `json:"listen,omitempty"`
	Retries    int      `json:"retries"`
	Timeout    int      `json:"timeout"`
	NoPassword bool     `json:"no_password"`
	Users      []string `json:"users,omitempty"`
	// Listeners are the VRFs it answers in, filled in by the daemon.
	Listeners []SvcListener `json:"listeners,omitempty"`
}

func sshStatus(c *SSHConfig, running bool) SSHStatus {
	if c == nil {
		return SSHStatus{}
	}
	st := SSHStatus{Enabled: true, Running: running, Port: c.port(), Listen: c.Listen, Retries: orInt(c.Retries, 3),
		Timeout: orInt(c.Timeout, 120), NoPassword: c.NoPassword}
	for _, u := range c.Users {
		st.Users = append(st.Users, u.Name)
	}
	return st
}

// sshAccountArgv is the command that manages a local account: BusyBox's adduser,
// addgroup and deluser (Alpine, the VM image) unless shadow-utils' useradd is
// installed (Debian and Ubuntu, where FD.io ships VPP, and where adduser is a
// different program that refuses BusyBox's flags). op is "group" (create the
// system group arg[0]), "user" (create user arg[0] with login shell arg[1]),
// "member" (add user arg[0] to group arg[1]) or "del" (delete user arg[0]).
func sshAccountArgv(shadow bool, op string, arg ...string) []string {
	switch {
	case op == "group" && shadow:
		return []string{"groupadd", "-r", arg[0]}
	case op == "group":
		return []string{"addgroup", "-S", arg[0]}
	case op == "user" && shadow:
		return []string{"useradd", "-m", "-s", arg[1], arg[0]}
	case op == "user":
		return []string{"adduser", "-D", "-s", arg[1], arg[0]}
	case op == "member" && shadow:
		return []string{"usermod", "-a", "-G", arg[1], arg[0]}
	case op == "member":
		return []string{"addgroup", arg[0], arg[1]}
	case op == "del" && shadow:
		return []string{"userdel", arg[0]}
	default:
		return []string{"deluser", arg[0]}
	}
}
