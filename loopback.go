package main

import (
	"fmt"
	"log/slog"
	"maps"
	"regexp"
	"runtime"
	"slices"
)

// "interface LoopbackN" is a dummy device the router creates, as a loopback is on IOS.
// Unlike Linux's own "lo" it can be put in a VRF, and there can be many of them.

var loopbackRE = regexp.MustCompile(`^Loopback(0|[1-9][0-9]{0,6})$`)

// isLoopback reports whether name is a loopback: the protocols advertise its addresses
// as host routes and do not look for neighbors on it.
func isLoopback(name string) bool { return name == "lo" || loopbackRE.MatchString(name) }

// internalDevices names the devices of ERSPAN sessions and those behind a VRF: the VRF device itself and the bridge
// and VXLAN device of its L3VNI. IOS has no such interfaces, so they are never listed
// and cannot be configured.
func (c *Config) internalDevices() map[string]bool {
	out := map[string]bool{}
	for _, v := range c.VRFs {
		out[v.Name] = true
		for _, vni := range []uint32{v.VNI, v.externalVNI()} {
			if vni != 0 {
				br, vx := l3vniNames(vni)
				out[br], out[vx] = true, true
			}
		}
	}
	for _, p := range macsecPorts(c) { // macsec.go
		n := macsecDevices(p)
		out[n.Outer], out[n.Inner], out[n.Crypt] = true, true, true
	}
	for _, s := range c.MonitorSessions { // ERSPAN devices (span.go)
		if s.Type != "" {
			out[spanDevice(s.ID)] = true
		}
	}
	if c.CFM != nil && c.CFM.Enabled { // Ethernet OAM (oam_dev.go)
		out[oamDevName] = true
	}
	if c.SRv6 != nil {
		out[srv6Device], out[srv6PolicyDevice] = true, true // srv6.go, srv6_policy.go
	}
	return out
}

func (c *Config) validateLoopbacks() error {
	for _, v := range c.VRFs {
		if isLoopback(v.Name) {
			return fmt.Errorf("vrf %s: the name is reserved for a loopback interface", v.Name)
		}
	}
	internal := c.internalDevices()
	for _, ic := range c.Interfaces {
		switch {
		case internal[ic.Name]:
			return fmt.Errorf("interface %s: this is the internal device of a vrf and cannot be configured", ic.Name)
		case ic.Name == "lo" && ic.VRF != "":
			return fmt.Errorf("interface lo: the system loopback cannot join a vrf, use an interface LoopbackN")
		case loopbackRE.MatchString(ic.Name) && (ic.GRE != nil || ic.WireGuard != nil || c.L2.port(ic.Name) != nil):
			return fmt.Errorf("interface %s: a loopback cannot be a tunnel or a switch port", ic.Name)
		}
	}
	return nil
}

// loopbackAlias marks the devices this daemon created; only those are ever deleted.
const loopbackAlias = "bgprouter:loopback"

func dummyLinks(run l2Runner) (map[string]l2Link, error) {
	out, err := run("ip", "-j", "-d", "link", "show", "type", "dummy")
	if err != nil {
		return nil, fmt.Errorf("list dummy links: %w: %s", err, out)
	}
	return parseIPLinks(out)
}

func cleanLoopbacks(run l2Runner) error {
	links, err := dummyLinks(run)
	if err != nil {
		return err
	}
	for name, link := range links {
		if link.Alias == loopbackAlias {
			if err := greLink(run, "delete", "dev", name); err != nil {
				return err
			}
		}
	}
	return nil
}

// startLoopbacks creates the configured LoopbackN devices. One that something else
// already created is used as it is, and left in place on shutdown.
func startLoopbacks(interfaces []InterfaceConf, run l2Runner) (func(), error) {
	var names []string
	for _, ic := range interfaces {
		if loopbackRE.MatchString(ic.Name) {
			names = append(names, ic.Name)
		}
	}
	if runtime.GOOS != "linux" && len(names) == 0 {
		return func() {}, nil
	}
	err := cleanLoopbacks(run) // also removes leftovers after a crash
	if len(names) == 0 {
		return func() {}, nil
	}
	if err != nil {
		return nil, err
	}
	stop := func() {
		if err := cleanLoopbacks(run); err != nil {
			slog.Warn("loopback cleanup", "err", err)
		}
	}
	existing, err := dummyLinks(run)
	if err != nil {
		return nil, err
	}
	for _, name := range names {
		if _, ok := existing[name]; ok {
			err = greLink(run, "set", "dev", name, "up")
		} else if err = greLink(run, "add", "name", name, "type", "dummy"); err == nil {
			if err = greLink(run, "set", "dev", name, "alias", loopbackAlias, "up"); err != nil {
				_ = greLink(run, "delete", "dev", name) // not marked yet: cleanup would miss it
			}
		}
		if err != nil {
			stop()
			return nil, err
		}
	}
	return stop, nil
}

// syncLoopbacks makes the devices of a running router match the configuration: those
// that stay are not touched, so their addresses and whatever uses them stay up.
func syncLoopbacks(interfaces []InterfaceConf, run l2Runner) error {
	want := map[string]bool{}
	for _, ic := range interfaces {
		if loopbackRE.MatchString(ic.Name) {
			want[ic.Name] = true
		}
	}
	links, err := dummyLinks(run)
	if err != nil {
		if len(want) == 0 {
			return nil
		}
		return err
	}
	for _, name := range slices.Sorted(maps.Keys(links)) {
		if links[name].Alias == loopbackAlias && !want[name] {
			if err := greLink(run, "delete", "dev", name); err != nil {
				return err
			}
		}
	}
	for _, name := range slices.Sorted(maps.Keys(want)) {
		if _, ok := links[name]; ok {
			err = greLink(run, "set", "dev", name, "up")
		} else if err = greLink(run, "add", "name", name, "type", "dummy"); err == nil {
			if err = greLink(run, "set", "dev", name, "alias", loopbackAlias, "up"); err != nil {
				_ = greLink(run, "delete", "dev", name)
			}
		}
		if err != nil {
			return err
		}
	}
	return nil
}
