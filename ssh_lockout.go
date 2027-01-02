package main

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"
)

// Warnings for an operator who is about to lock himself out of SSH. They are given while
// the configuration is typed and refuse nothing: the addresses may come later, and the
// change may be wanted. "configure terminal revert timer" is the way back.

// ifaceWith is the table ("" is the global one) of the interface that has address a in a
// configuration, and whether one has it.
func ifaceWith(tree []*cfgLine, a netip.Addr) (vrf string, found bool) {
	for _, l := range tree {
		if !strings.HasPrefix(l.text, "interface ") {
			continue
		}
		in, has := "", false
		for _, ch := range l.children {
			f := strings.Fields(ch.text)
			switch {
			case strings.HasPrefix(ch.text, "vrf forwarding ") && len(f) == 3:
				in = f[2]
			case len(f) > 2 && f[1] == "address" && (f[0] == "ip" || f[0] == "ipv6"):
				s, _, _ := strings.Cut(f[2], "/")
				if x, err := netip.ParseAddr(s); err == nil && x == a {
					has = true
				}
			}
		}
		if has {
			return in, true
		}
	}
	return "", false
}

// sshLines are the operands of the lines that begin with cmd.
func sshLines(tree []*cfgLine, cmd string) (out []string) {
	for _, l := range tree {
		if v, ok := strings.CutPrefix(l.text, cmd+" "); ok {
			out = append(out, v)
		}
	}
	return out
}

// sshListenNotes names the SSH listen addresses that no interface of the configuration has.
func sshListenNotes(tree []*cfgLine) []string {
	all := sshLines(tree, "ip ssh listen-address")
	var missing []string
	for _, l := range all {
		a, err := netip.ParseAddr(sshListenHost(l))
		if err != nil || a.IsUnspecified() || a.IsLoopback() {
			continue
		}
		if _, ok := ifaceWith(tree, a); !ok {
			missing = append(missing, l)
		}
	}
	if len(missing) == 0 {
		return nil
	}
	s := fmt.Sprintf("ip ssh listen-address %s: no interface in this configuration has the address; SSH answers there once one does", strings.Join(missing, ", "))
	if len(missing) == len(all) {
		s += ", and until then NOWHERE"
	}
	return []string{s}
}

// sshRefuses says why a configuration does not let SSH answer on address a; "" when it
// does, or when the configuration does not say.
func sshRefuses(tree []*cfgLine, a netip.Addr) string {
	if !slices.ContainsFunc(tree, func(l *cfgLine) bool {
		return l.text == "ip ssh server" || strings.HasPrefix(l.text, "ip ssh server ")
	}) {
		return "the SSH server is off"
	}
	if ls := sshLines(tree, "ip ssh listen-address"); len(ls) > 0 && !slices.ContainsFunc(ls, func(l string) bool {
		x, err := netip.ParseAddr(sshListenHost(l))
		return err != nil || x == a || x.IsUnspecified() && x.Is4() == a.Is4()
	}) {
		return "it is none of the listen addresses"
	}
	if vs := sshLines(tree, "ip ssh server vrf"); len(vs) > 0 {
		if v, ok := ifaceWith(tree, a); ok && !slices.Contains(vs, orStr(v, svcVRFDefault)) {
			return "SSH does not answer in " + sshTableText(v)
		}
	}
	return ""
}

func sshTableText(vrf string) string {
	if vrf == "" {
		return "the global table"
	}
	return "VRF " + vrf
}

// sshSessionAddr is the address of the router that an SSH session was made to, from
// sshd's SSH_CONNECTION ("client port server port").
func sshSessionAddr(conn string) netip.Addr {
	f := strings.Fields(conn)
	if len(f) != 4 {
		return netip.Addr{}
	}
	a, _ := netip.ParseAddr(f[2])
	return a.Unmap().WithZone("")
}

// sshLockoutNote warns when SSH does not answer on the address this very session uses. The
// session itself goes on, so the operator would notice only at the next login.
func sshLockoutNote(tree []*cfgLine, conn string) []string {
	a := sshSessionAddr(conn)
	if !a.IsValid() {
		return nil
	}
	why := sshRefuses(tree, a)
	if why == "" {
		return nil
	}
	return []string{fmt.Sprintf("this SSH session came in on %s, where no new one will be accepted: %s. Keep it open until another login works; \"configure terminal revert timer MINUTES\" takes changes back by itself", a, why)}
}
