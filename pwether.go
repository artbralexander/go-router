package main

import (
	"fmt"
	"log/slog"
	"maps"
	"regexp"
	"runtime"
	"slices"
	"strings"
)

// "interface pw-etherN" ends a pseudowire in the router itself: an Ethernet
// interface that takes addresses, a VRF, an MTU and routing protocols like any
// other, and whose frames are the pseudowire's. It is the inner end of a veth pair
// whose outer end, pw-etherNo, carries the pseudowire's encapsulation program, as
// the outer end of every pseudowire does (l2vpn_linux.go). So there is no
// cross-connect, and no namespace or extra veth for a CE.
//
// This file makes the pairs: they exist from startup, with their addresses, even
// while the pseudowire is down. The L2VPN dataplane only programs them and sets the
// outer end up or down, so the interface has a carrier exactly when its pseudowire
// is up.

var pwEtherRE = regexp.MustCompile(`^pw-ether([1-9][0-9]{0,3})$`)

// isPWEther reports whether name is a pseudowire Ethernet interface (pw-ether1 to
// pw-ether9999).
func isPWEther(name string) bool { return pwEtherRE.MatchString(name) }

// pwEtherOuter is the hidden outer end of pw-etherN's veth pair.
func pwEtherOuter(name string) string { return name + "o" }

// pwEtherAlias marks the pairs the router made; only those are ever deleted.
const pwEtherAlias = "bgprouter:pw-ether"

// pwEtherOuterMTU never limits a frame: the interface's own MTU does.
const pwEtherOuterMTU = 9238

func pwEtherNames(interfaces []InterfaceConf) []string {
	var names []string
	for _, ic := range interfaces {
		if isPWEther(ic.Name) {
			names = append(names, ic.Name)
		}
	}
	slices.Sort(names)
	return names
}

func vethLinks(run l2Runner) (map[string]l2Link, error) {
	out, err := run("ip", "-j", "-d", "link", "show", "type", "veth")
	if err != nil {
		return nil, fmt.Errorf("list veth links: %w: %s", err, out)
	}
	return parseIPLinks(out)
}

// startPWEthers creates the configured pairs, after removing any a previous run
// left behind that the configuration no longer has.
func startPWEthers(interfaces []InterfaceConf, run l2Runner) (func(), error) {
	names := pwEtherNames(interfaces)
	if runtime.GOOS != "linux" && len(names) == 0 {
		return func() {}, nil
	}
	if err := syncPWEthers(interfaces, run); err != nil {
		return nil, err
	}
	return func() {
		if err := syncPWEthers(nil, run); err != nil {
			slog.Warn("pw-ether cleanup", "err", err)
		}
	}, nil
}

// syncPWEthers makes the pairs match the configuration. A pair that stays is not
// touched, so its addresses and routes stay. A pw-etherN that exists without our
// alias is refused: it is someone else's device.
func syncPWEthers(interfaces []InterfaceConf, run l2Runner) error {
	want := map[string]bool{}
	for _, n := range pwEtherNames(interfaces) {
		want[n] = true
	}
	links, err := vethLinks(run)
	if err != nil {
		if len(want) == 0 {
			return nil
		}
		return err
	}
	for _, name := range slices.Sorted(maps.Keys(links)) {
		if isPWEther(name) && links[name].Alias == pwEtherAlias && !want[name] {
			if err := greLink(run, "delete", "dev", name); err != nil { // takes the outer end too
				return err
			}
		}
	}
	for _, name := range slices.Sorted(maps.Keys(want)) {
		outer := pwEtherOuter(name)
		in, haveIn := links[name]
		_, haveOut := links[outer]
		if haveIn && in.Alias != pwEtherAlias {
			return fmt.Errorf("interface %s: a device of that name exists and is not managed by the router", name)
		}
		if haveIn && haveOut {
			continue
		}
		if haveIn { // half a pair: start again
			if err := greLink(run, "delete", "dev", name); err != nil {
				return err
			}
		}
		if haveOut {
			if links[outer].Alias != pwEtherAlias {
				return fmt.Errorf("interface %s: a device named %s exists and is not managed by the router", name, outer)
			}
			if err := greLink(run, "delete", "dev", outer); err != nil {
				return err
			}
		}
		if err := greLink(run, "add", name, "type", "veth", "peer", "name", outer); err != nil {
			return fmt.Errorf("interface %s: %w", name, err)
		}
		// the outer end stays down until the pseudowire is up: no carrier on name
		err := greLink(run, "set", "dev", outer, "alias", pwEtherAlias, "mtu", fmt.Sprint(pwEtherOuterMTU))
		if err == nil {
			err = greLink(run, "set", "dev", name, "alias", pwEtherAlias, "up")
		}
		if err != nil {
			_ = greLink(run, "delete", "dev", name) // not marked yet: cleanup would miss it
			return fmt.Errorf("interface %s: %w", name, err)
		}
	}
	return nil
}

// validatePWEthers checks the interfaces named pw-ether*: only pw-ether1 to
// pw-ether9999, no subinterfaces, and not a tunnel or a switch port.
func (c *Config) validatePWEthers() error {
	for _, ic := range c.Interfaces {
		if !strings.HasPrefix(ic.Name, "pw-ether") {
			continue
		}
		switch {
		case !isPWEther(ic.Name):
			return fmt.Errorf("interface %s: want pw-ether1 to pw-ether9999 (no subinterfaces)", ic.Name)
		case ic.GRE != nil || ic.WireGuard != nil || c.L2.port(ic.Name) != nil:
			return fmt.Errorf("interface %s: a pseudowire interface cannot be a tunnel or a switch port", ic.Name)
		}
	}
	return nil
}
