package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const testEd25519 = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl admin@lab"

func TestSHA512CryptVectors(t *testing.T) {
	// reference values from OpenSSL 3.2 (openssl passwd -6 -salt ...)
	for _, v := range []struct{ pw, salt, want string }{
		{"Hello world!", "saltstring", "$6$saltstring$svn8UoSVapNtMuq1ukKS4tPQd8iKwSMHWjl/O817G3uBnIFNjnQJuesI68u4OTLiBFdcbYEdFCoEOfaS35inz1"},
		{"a longer secret pw", "abcdefghijklmnop", "$6$abcdefghijklmnop$wvqLbrM2MpEIwpdAKmxc/IMvsNtVETk2B3sSnQITzWQgObKr2hn1Uwmry8laUQTiiPJnYGJKV0Ac1I3rN7Jl60"},
		{"x", "s", "$6$s$SBlV1TrR7m/.1RRLMAAvh/x6acOyBKfXVqXOixcaFNbUhqE84RFnq6y5mvfWTW8EA6yIr1RuWU8IRsKA/9jfE."},
	} {
		if got := sha512Crypt(v.pw, v.salt); got != v.want {
			t.Errorf("%q/%q:\n got %s\nwant %s", v.pw, v.salt, got, v.want)
		}
	}
	if got := sha512Crypt("pw", "abcdefghijklmnopqrstuvwxyz"); !strings.HasPrefix(got, "$6$abcdefghijklmnop$") {
		t.Errorf("salt is cut to 16 characters: %s", got)
	}
}

func TestHashSecret(t *testing.T) {
	a, err := hashSecret("pw")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := hashSecret("pw")
	if a == b {
		t.Error("salts must differ")
	}
	if !strings.HasPrefix(a, "$6$") || len(a) != 3+16+1+86 {
		t.Errorf("%s (%d)", a, len(a))
	}
	salt := strings.Split(a, "$")[2]
	if sha512Crypt("pw", salt) != a {
		t.Error("hash does not verify")
	}
}

func TestSSHValidate(t *testing.T) {
	ok := func() *SSHConfig { return &SSHConfig{Users: []SSHUser{{Name: "admin", Secret: "pw"}}} }
	if err := ok().validate(); err != nil {
		t.Fatal(err)
	}
	c := ok()
	c.validate()
	if !strings.HasPrefix(c.Users[0].Secret, "$6$") {
		t.Error("plaintext secret is hashed on validation")
	}
	h := c.Users[0].Secret
	c.validate()
	if c.Users[0].Secret != h {
		t.Error("a hash is kept as is")
	}
	bad := map[string]func(*SSHConfig){
		"port":          func(c *SSHConfig) { c.Port = 70000 },
		"retries":       func(c *SSHConfig) { c.Retries = 9 },
		"time-out":      func(c *SSHConfig) { c.Timeout = 9999 },
		"listen":        func(c *SSHConfig) { c.Listen = []string{"nope"} },
		"user name":     func(c *SSHConfig) { c.Users[0].Name = "Bad Name" },
		"empty name":    func(c *SSHConfig) { c.Users[0].Name = "" },
		"duplicate":     func(c *SSHConfig) { c.Users = append(c.Users, c.Users[0]) },
		"no credential": func(c *SSHConfig) { c.Users[0].Secret = "" },
		"newline":       func(c *SSHConfig) { c.Users[0].Secret = "a\nb" },
		"bad key":       func(c *SSHConfig) { c.Users[0].Keys = []string{"ssh-ed25519 !!!"} },
		"key type":      func(c *SSHConfig) { c.Users[0].Keys = []string{"ssh-foo AAAAC3NzaC1lZDI1NTE5AAAA"} },
	}
	for name, f := range bad {
		c := ok()
		f(c)
		if err := c.validate(); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	c = &SSHConfig{Port: 2222, Listen: []string{"10.0.0.1", "[::1]:22"}, Users: []SSHUser{{Name: "k", Keys: []string{testEd25519}}}}
	if err := c.validate(); err != nil {
		t.Errorf("key-only user and listen addresses: %v", err)
	}
}

func TestSSHDConfig(t *testing.T) {
	c := &SSHConfig{Port: 2222, Listen: []string{"10.0.0.1"}, NoPassword: true, Retries: 4, Timeout: 30,
		Users: []SSHUser{{Name: "admin", Secret: "$6$x$y"}, {Name: "ops", Keys: []string{testEd25519}}}}
	got := sshdConfig(c)
	for _, want := range []string{"Port 2222", "ListenAddress 10.0.0.1", "AllowUsers admin ops", "PasswordAuthentication no",
		"MaxAuthTries 4", "LoginGraceTime 30", "PermitRootLogin no", "PubkeyAuthentication yes", "AuthorizedKeysFile /etc/ssh/authorized_keys/%u",
		"AllowTcpForwarding no", "AllowStreamLocalForwarding no"} {
		if !strings.Contains(got, want+"\n") {
			t.Errorf("sshd_config lacks %q:\n%s", want, got)
		}
	}
	d := sshdConfig(&SSHConfig{Users: []SSHUser{{Name: "a", Secret: "$6$x$y"}}})
	for _, want := range []string{"Port 22", "PasswordAuthentication yes", "MaxAuthTries 3", "LoginGraceTime 120"} {
		if !strings.Contains(d, want+"\n") {
			t.Errorf("defaults lack %q", want)
		}
	}
	if strings.Contains(d, "ListenAddress") {
		t.Error("no ListenAddress by default")
	}
}

func TestWriteSSHFiles(t *testing.T) {
	root := t.TempDir()
	c := &SSHConfig{Users: []SSHUser{{Name: "admin", Secret: "$6$x$y"}, {Name: "ops", Keys: []string{testEd25519, testEd25519 + "2"}}}}
	if err := writeSSHFiles(root, c, sshdConfig(c)); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(filepath.Join(root, "etc/ssh/authorized_keys/ops"))
	if strings.Count(string(b), "ssh-ed25519") != 2 {
		t.Errorf("ops keys: %q", b)
	}
	if _, err := os.Stat(filepath.Join(root, "etc/ssh/authorized_keys/admin")); err == nil {
		t.Error("a user without keys has no authorized_keys file")
	}
	if b, _ := os.ReadFile(filepath.Join(root, "etc/ssh/sshd_config")); !strings.Contains(string(b), "AllowUsers admin ops") {
		t.Errorf("sshd_config: %s", b)
	}
	// a removed user's file disappears
	c.Users = c.Users[:1]
	if err := writeSSHFiles(root, c, sshdConfig(c)); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(root, "etc/ssh/authorized_keys/ops")); err == nil {
		t.Error("stale authorized_keys kept")
	}
}

const sshIOS = `hostname r1
router-id 10.0.0.1
ip ssh server
ip ssh port 2222
ip ssh listen-address 10.0.0.1
ip ssh authentication-retries 4
ip ssh time-out 60
no ip ssh password-authentication
username admin ssh secret $6$abc$def
username admin ssh public-key ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl admin@lab
username ops ssh secret hunter2
end
`

func TestIOSSSHRoundTrip(t *testing.T) {
	c, err := parseIOS(sshIOS)
	if err != nil {
		t.Fatal(err)
	}
	s := c.SSH
	if s == nil || s.Port != 2222 || s.Retries != 4 || s.Timeout != 60 || !s.NoPassword || len(s.Listen) != 1 || len(s.Users) != 2 {
		t.Fatalf("%+v", s)
	}
	if s.Users[0].Secret != "$6$abc$def" || len(s.Users[0].Keys) != 1 || !strings.HasPrefix(s.Users[1].Secret, "$6$") || s.Users[1].Secret == "hunter2" {
		t.Errorf("users %+v", s.Users)
	}
	text := renderIOS(c)
	for _, want := range []string{"ip ssh server\n", "ip ssh port 2222\n", "ip ssh listen-address 10.0.0.1\n", "ip ssh authentication-retries 4\n",
		"ip ssh time-out 60\n", "no ip ssh password-authentication\n", "username admin ssh secret $6$abc$def\n", "username admin ssh public-key ssh-ed25519 "} {
		if !strings.Contains(text, want) {
			t.Errorf("rendered config lacks %q:\n%s", want, text)
		}
	}
	if strings.Contains(text, "hunter2") {
		t.Error("plaintext password leaked into the rendered configuration")
	}
	c2, err := parseIOS(text)
	if err != nil {
		t.Fatal(err)
	}
	j1, _ := json.Marshal(c.SSH)
	j2, _ := json.Marshal(c2.SSH)
	if string(j1) != string(j2) {
		t.Errorf("round trip:\n%s\n%s", j1, j2)
	}
	if renderIOS(c2) != text {
		t.Error("second render differs")
	}
}

func TestIOSSSHDefaultsAndErrors(t *testing.T) {
	c, err := parseIOS("router-id 1.1.1.1\nip ssh server\nusername a ssh secret pw\nend\n")
	if err != nil {
		t.Fatal(err)
	}
	txt := renderIOS(c)
	if strings.Contains(txt, "ip ssh port") || strings.Contains(txt, "time-out") {
		t.Errorf("defaults are not rendered:\n%s", txt)
	}
	for _, bad := range []string{
		"router-id 1.1.1.1\nip ssh server\nusername a ssh secret pw\nusername a ssh public-key junk\nend\n",
		"router-id 1.1.1.1\nip ssh port 99999\nusername a ssh secret pw\nend\n",
		"router-id 1.1.1.1\nip ssh server\nusername BAD ssh secret pw\nend\n",
	} {
		if _, err := parseIOS(bad); err == nil {
			t.Errorf("accepted:\n%s", bad)
		}
	}
	// settings without "ip ssh server" are ignored (as after "no ip ssh server")
	c, err = parseIOS("router-id 1.1.1.1\nip ssh port 2222\nno ip ssh password-authentication\nend\n")
	if err != nil || c.SSH != nil {
		t.Errorf("orphan ssh lines: %+v %v", c.SSH, err)
	}
	// the web UI's "username X secret" is unchanged and independent
	c, err = parseIOS("router-id 1.1.1.1\nip http server 127.0.0.1:8080\nusername web secret pw\nend\n")
	if err != nil || c.Web == nil || c.Web.Username != "web" || c.SSH != nil {
		t.Errorf("web username: %+v %v", c.Web, err)
	}
}

func TestJSONSSHConfig(t *testing.T) {
	c, err := parseConfig([]byte(`{"router_id":"1.1.1.1","ssh":{"port":2200,"users":[{"name":"a","secret":"pw"}]}}`))
	if err != nil {
		t.Fatal(err)
	}
	if c.SSH.Port != 2200 || !strings.HasPrefix(c.SSH.Users[0].Secret, "$6$") {
		t.Errorf("%+v", c.SSH)
	}
	// the server alone is accepted (IOS lets you enable it before defining users)
	if c, err := parseIOS("router-id 1.1.1.1\nip ssh server\nend\n"); err != nil || c.SSH == nil || len(c.SSH.Users) != 0 {
		t.Errorf("ip ssh server alone: %+v %v", c, err)
	}
	if _, err := parseConfig([]byte(`{"router_id":"1.1.1.1","ssh":{"users":[]}}`)); err != nil {
		t.Errorf("ssh without users: %v", err)
	}
}

func TestSSHStatusAndCLI(t *testing.T) {
	st := sshStatus(nil, false)
	if st.Enabled {
		t.Error("disabled")
	}
	var sb strings.Builder
	c := &cliCtx{out: &sb}
	writeSSHStatus(c, st)
	if !strings.Contains(sb.String(), "SSH Disabled") {
		t.Error(sb.String())
	}
	sb.Reset()
	writeSSHStatus(c, sshStatus(&SSHConfig{Port: 2222, NoPassword: true, Listen: []string{"10.0.0.1"}, Users: []SSHUser{{Name: "a"}, {Name: "b"}}}, true))
	for _, w := range []string{"SSH Enabled - version 2.0", "Port: 2222", "Listening on: 10.0.0.1", "Authentication methods: public-key",
		"Authentication timeout: 120 secs; Authentication retries: 3", "Users: a, b"} {
		if !strings.Contains(sb.String(), w) {
			t.Errorf("lacks %q:\n%s", w, sb.String())
		}
	}
	sb.Reset()
	writeSSHStatus(c, sshStatus(&SSHConfig{Users: []SSHUser{{Name: "a"}}}, false))
	if !strings.Contains(sb.String(), "Enabled (not running)") {
		t.Error(sb.String())
	}
}

// Account commands: BusyBox's on Alpine, shadow-utils' where useradd exists
// (Debian and Ubuntu, whose adduser refuses -D).
func TestSSHAccountArgv(t *testing.T) {
	for _, c := range []struct {
		shadow bool
		op     string
		arg    []string
		want   string
	}{
		{false, "group", []string{"bgprouter"}, "addgroup -S bgprouter"},
		{true, "group", []string{"bgprouter"}, "groupadd -r bgprouter"},
		{false, "user", []string{"ops", "/bin/rs"}, "adduser -D -s /bin/rs ops"},
		{true, "user", []string{"ops", "/bin/rs"}, "useradd -m -s /bin/rs ops"},
		{false, "member", []string{"ops", "bgprouter"}, "addgroup ops bgprouter"},
		{true, "member", []string{"ops", "bgprouter"}, "usermod -a -G bgprouter ops"},
		{false, "del", []string{"ops"}, "deluser ops"},
		{true, "del", []string{"ops"}, "userdel ops"},
	} {
		if got := strings.Join(sshAccountArgv(c.shadow, c.op, c.arg...), " "); got != c.want {
			t.Errorf("shadow=%v %s %v: %q, want %q", c.shadow, c.op, c.arg, got, c.want)
		}
	}
}
