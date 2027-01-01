package main

import (
	"maps"
	"strings"
	"sync"
)

// Live upgrade: tunnel devices that the previous process made with the very commands this
// one would use are taken as they are (live_upgrade.go). Any difference makes them anew.

var liveTunnels struct {
	sync.Mutex
	made map[string]string // device -> the commands that made it
	left map[string]string // of the previous process, not taken yet
}

// tunnelCommands are the commands that make the device.
func (g *GREConfig) tunnelCommands(name string) string {
	var all []string
	_ = g.make(name, func(args ...string) ([]byte, error) {
		all = append(all, strings.Join(args, " "))
		return nil, nil
	})
	return strings.Join(all, "\n")
}

// create makes the tunnel's device, or takes over the one that is there.
func (g *GREConfig) create(name string, run l2Runner) error {
	cmds := g.tunnelCommands(name)
	t := &liveTunnels
	t.Lock()
	had, ok := t.left[name]
	delete(t.left, name)
	t.Unlock()
	switch {
	case ok && had == cmds:
		if _, err := run("ip", "link", "show", "dev", name); err == nil {
			noteTunnel(name, cmds)
			return nil
		}
	case ok:
		_ = greLink(run, "delete", "dev", name)
	}
	if err := g.make(name, run); err != nil {
		return err
	}
	noteTunnel(name, cmds)
	return nil
}

func noteTunnel(name, cmds string) {
	liveTunnels.Lock()
	defer liveTunnels.Unlock()
	if liveTunnels.made == nil {
		liveTunnels.made = map[string]string{}
	}
	liveTunnels.made[name] = cmds
}

// tunnelsToHandOver are the tunnels that can go on. A protected one only goes on with its
// SAs, and handOverIPsec adds it.
func tunnelsToHandOver(c *Config) map[string]string {
	return tunnelsMade(c, func(g *GREConfig) bool { return !g.greProtected() })
}

func tunnelsMade(c *Config, which func(*GREConfig) bool) map[string]string {
	liveTunnels.Lock()
	defer liveTunnels.Unlock()
	out := map[string]string{}
	for _, ic := range c.Interfaces {
		if cmds := liveTunnels.made[ic.Name]; ic.GRE != nil && cmds != "" && which(ic.GRE) {
			out[ic.Name] = cmds
		}
	}
	return out
}

// allLiveTunnels are the tunnels of this process and those it has not come to. Who takes
// them over leaves out the ones that cannot go on (setLiveTunnels).
func allLiveTunnels() map[string]string {
	liveTunnels.Lock()
	defer liveTunnels.Unlock()
	out := maps.Clone(liveTunnels.left)
	if out == nil {
		out = map[string]string{}
	}
	maps.Copy(out, liveTunnels.made)
	return out
}

// setLiveTunnels notes what the previous process left, of the tunnels c still has.
func setLiveTunnels(m map[string]string, c *Config) {
	ipsec := ipsecLiveOn()
	liveTunnels.Lock()
	defer liveTunnels.Unlock()
	liveTunnels.left = map[string]string{}
	for _, ic := range c.Interfaces {
		if cmds := m[ic.Name]; ic.GRE != nil && cmds != "" && (ipsec || !ic.GRE.greProtected()) {
			liveTunnels.left[ic.Name] = cmds
		}
	}
}

// liveTunnel reports whether the device waits to be taken over: the cleanup at a start
// leaves it alone.
func liveTunnel(name string) bool {
	liveTunnels.Lock()
	defer liveTunnels.Unlock()
	_, ok := liveTunnels.left[name]
	return ok
}

// liveTunnelIs: the device waits, and these commands made it.
func liveTunnelIs(name, cmds string) bool {
	liveTunnels.Lock()
	defer liveTunnels.Unlock()
	had, ok := liveTunnels.left[name]
	return ok && had == cmds
}

// dropLiveTunnel has the cleanup remove the device.
func dropLiveTunnel(name string) {
	liveTunnels.Lock()
	defer liveTunnels.Unlock()
	delete(liveTunnels.left, name)
}
