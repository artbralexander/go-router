package main

import (
	"encoding/json"
	"strings"
	"testing"
)

// SSH users may be typed in a session of their own before the server, and stay when the
// server goes. Without it nobody can log in with them.
func TestSSHUsersWithoutServer(t *testing.T) {
	g := newModelRig(t, "router-id 1.1.1.1\nparser view OPS\n secret x\n commands exec include show\n", "eth0")
	g.mustApply(t, "username ann ssh secret first-pw", "end")
	g.mustApply(t, "username ann ssh privilege 5", "end")
	g.mustApply(t, "username bob ssh public-key "+testEd25519, "username bob ssh view OPS", "end")
	c := g.r.config()
	if c.SSH != nil || len(c.SSHUsers) != 2 || c.hasSSHUser("ann") || sshStatus(c.SSH, false).Enabled {
		t.Fatalf("ssh %+v users %+v", c.SSH, c.SSHUsers)
	}
	before := runningText(c)
	if strings.Contains(before, "ip ssh") || strings.Contains(before, "first-pw") {
		t.Errorf("a server or a clear password in:\n%s", before)
	}
	b, _ := json.Marshal(c)
	for _, again := range []func() (*Config, error){
		func() (*Config, error) { return parseIOS(before) },
		func() (*Config, error) { return parseConfig(b) },
	} {
		if x, err := again(); err != nil || runningText(x) != before {
			t.Errorf("round trip: %v\n%s", err, runningText(x))
		}
	}
	if s := maskLowPriv(before) + string(maskLowPrivJSON(b)); strings.Contains(s, c.SSHUsers[0].Secret) {
		t.Error("a hash is shown below privilege 15")
	}

	g.mustApply(t, "ip ssh server", "end")
	c = g.r.config()
	if c.SSH == nil || len(c.SSHUsers) != 0 || len(c.SSH.Users) != 2 || c.sshPrivilege("ann") != 5 || c.SSH.Users[1].View != "OPS" {
		t.Fatalf("with a server: %+v users %+v", c.SSH, c.SSHUsers)
	}
	g.mustApply(t, "no ip ssh server", "end")
	if s := runningText(g.r.config()); s != before || g.r.config().SSH != nil {
		t.Errorf("without the server again:\n%s\nwant\n%s", s, before)
	}
	g.mustApply(t, "no username ann", "no username bob", "end")
	if c = g.r.config(); c.SSH != nil || c.SSHUsers != nil {
		t.Errorf("left over: %+v %+v", c.SSH, c.SSHUsers)
	}
}

// Older releases ignored SSH users without a server, right or wrong: such a
// configuration loads, and a user that is not right is left out as a whole.
func TestSSHUsersOldConfiguration(t *testing.T) {
	for _, l := range []string{
		"username BAD ssh secret pw",
		"username a ssh public-key junk",
		"username a ssh privilege 5",
		"username a ssh secret pw\nusername a ssh view NONE",
		"security passwords min-length 10\nusername a ssh secret short\nusername a ssh public-key " + testEd25519,
	} {
		c, err := parseIOS("router-id 1.1.1.1\nip ssh port 2222\n" + l + "\nusername ok ssh secret long-enough\n")
		if err != nil {
			t.Errorf("%s: %v", l, err)
			continue
		}
		if c.SSH != nil || len(c.SSHUsers) != 1 || c.SSHUsers[0].Name != "ok" {
			t.Errorf("%s: %+v %+v", l, c.SSH, c.SSHUsers)
		}
		if _, err := parseIOS("router-id 1.1.1.1\nip ssh server\n" + l + "\n"); err == nil {
			t.Errorf("accepted with a server: %s", l)
		}
	}
	// JSON never had them, so it is checked; the server's own users win
	if _, err := parseConfig([]byte(`{"router_id":"1.1.1.1","ssh_users":[{"name":"a"}]}`)); err == nil {
		t.Error("a user without a secret in JSON")
	}
	c, err := parseConfig([]byte(`{"router_id":"1.1.1.1","ssh":{"users":[{"name":"a","secret":"$6$one"}]},
	 "ssh_users":[{"name":"a","secret":"$6$two"},{"name":"b","secret":"$6$three"}]}`))
	if err != nil || c.SSHUsers != nil || len(c.SSH.Users) != 2 || c.SSH.Users[0].Secret != "$6$one" {
		t.Errorf("%v %+v", err, c)
	}
}

// Who types a user that is not kept is told so, once.
func TestSSHUsersTypedWrong(t *testing.T) {
	g := newModelRig(t, "router-id 1.1.1.1\n", "eth0")
	out := g.session(t, "username BAD ssh secret pw", "hostname r1", "end")
	if strings.Count(out, "% Warning: username BAD ssh is not kept") != 1 {
		t.Errorf("output:\n%s", out)
	}
	if out = g.session(t, "username good ssh secret pw", "end"); strings.Contains(out, "Warning") {
		t.Errorf("output:\n%s", out)
	}
}

// Naming the default of a carrier-grade NAT setting starts no firewall.
func TestCGNDefaultStartsNoFirewall(t *testing.T) {
	const line = "ip nat settings support mapping outside"
	g := newModelRig(t, "router-id 1.1.1.1\n", "eth0")
	g.mustApply(t, "no "+line, "end")
	if f := g.r.config().Firewall; f == nil || f.CGN == nil || !f.CGN.EndpointIndependent {
		t.Fatalf("%+v", f)
	}
	g.mustApply(t, line, "end")
	if c := g.r.config(); c.Firewall != nil {
		t.Errorf("left behind:\n%s", runningText(c))
	}
	// a firewall of its own stays
	c, err := parseIOS("router-id 1.1.1.1\nfirewall\n" + line + "\n")
	if err != nil || c.Firewall == nil {
		t.Errorf("%v %+v", err, c)
	}
}
