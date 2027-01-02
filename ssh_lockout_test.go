package main

import (
	"strings"
	"testing"
)

const sshLockText = `ip ssh server
username op ssh secret op-password1
vrf definition mgmt
!
vrf definition lab
!
interface eth1
 ip address 192.0.2.1 255.255.255.0
interface eth2
 vrf forwarding mgmt
 ip address 198.51.100.1 255.255.255.0
 ipv6 address 2001:db8:1::1/64
`

func TestSSHLockoutNotes(t *testing.T) {
	const viaMgmt, viaGlobal, viaV6 = "198.51.100.9 50000 198.51.100.1 22", "192.0.2.9 50000 192.0.2.1 22", "2001:db8:1::9 50000 2001:db8:1::1 22"
	for _, c := range []struct{ name, lines, conn, want string }{
		{"answers everywhere", "", viaMgmt, ""},
		{"not an SSH session", "ip ssh listen-address 192.0.2.1\n", "", ""},
		{"listen address of this session", "ip ssh listen-address 192.0.2.1\nip ssh listen-address 198.51.100.1\n", viaMgmt, ""},
		{"another listen address", "ip ssh listen-address 192.0.2.1\n", viaMgmt, "came in on 198.51.100.1, where no new one will be accepted: it is none of the listen addresses"},
		{"every address", "ip ssh listen-address 0.0.0.0\n", viaMgmt, ""},
		{"every IPv4 address, and the session is IPv6", "ip ssh listen-address 0.0.0.0\n", viaV6, "none of the listen addresses"},
		{"the VRF of this session", "ip ssh server vrf mgmt\n", viaMgmt, ""},
		{"another VRF", "ip ssh server vrf lab\n", viaMgmt, "SSH does not answer in VRF mgmt"},
		{"a VRF, and the session is in the global table", "ip ssh server vrf mgmt\n", viaGlobal, "SSH does not answer in the global table"},
		{"with the global table", "ip ssh server vrf mgmt\nip ssh server vrf default\n", viaGlobal, ""},
		{"an address the configuration does not know", "ip ssh server vrf mgmt\n", "203.0.113.9 1 203.0.113.1 22", ""},
	} {
		got := strings.Join(sshLockoutNote(parseCfgTree(sshLockText+c.lines), c.conn), "\n")
		if (c.want == "") != (got == "") || !strings.Contains(got, c.want) {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
	if got := sshLockoutNote(parseCfgTree(strings.Replace(sshLockText, "ip ssh server\n", "", 1)), viaMgmt); len(got) != 1 || !strings.Contains(got[0], "server is off") {
		t.Errorf("no ip ssh server: %q", got)
	}

	for _, c := range []struct{ lines, want string }{
		{"ip ssh listen-address 192.0.2.1\nip ssh listen-address 198.51.100.1\nip ssh listen-address 0.0.0.0:2222\n", ""},
		{"ip ssh listen-address 2001:db8:1::1\nip ssh listen-address 203.0.113.1\n", "ip ssh listen-address 203.0.113.1: no interface in this configuration has the address; SSH answers there once one does"},
		{"ip ssh listen-address 203.0.113.1:2222\n", "and until then NOWHERE"},
	} {
		got := strings.Join(sshListenNotes(parseCfgTree(sshLockText+c.lines)), "\n")
		if (c.want == "") != (got == "") || !strings.Contains(got, c.want) || strings.Contains(got, "NOWHERE") != strings.Contains(c.want, "NOWHERE") {
			t.Errorf("%q: %q, want %q", c.lines, got, c.want)
		}
	}
}

// The operator sees the warning when he types the line, and not again at every later one.
func TestCLISSHLockoutWarning(t *testing.T) {
	e := newE2ERig(t, "router-id 192.0.2.1\n"+sshLockText)
	t.Setenv("SSH_CONNECTION", "198.51.100.9 50000 198.51.100.1 22")
	out := e.session(t, "ip ssh listen-address 192.0.2.1", "ip ssh port 2022", "ip ssh listen-address 198.51.100.1", "end")
	if n := strings.Count(out, "% Warning: this SSH session came in on 198.51.100.1"); n != 1 {
		t.Errorf("%d warnings:\n%s", n, out)
	}
}
