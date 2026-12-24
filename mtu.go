package main

import (
	"cmp"
	"context"
	"fmt"
	"log/slog"
	"net"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Interface MTU ("mtu N" under "interface"). The configured value is put on the kernel
// device and kept there: interfaces that appear later, or are recreated, get it on the
// next pass. A PPPoE dialer is the exception, because pppd creates that device and is
// given the value as its MTU and MRU instead (pppoe.go).

const (
	minLinkMTU = 68
	maxLinkMTU = 9216
	ethMTU     = 1500
	// pppoeOverhead is the PPPoE and PPP header in front of every session packet.
	pppoeOverhead = 8
	// pppoeMTU is the session MTU when nothing is configured.
	pppoeMTU = ethMTU - pppoeOverhead
)

// validateMTU checks the "mtu" settings against each other.
func (c *Config) validateMTU() error {
	set := map[string]int{}
	for _, ic := range c.Interfaces {
		if ic.MTU != 0 {
			set[ic.Name] = ic.MTU
		}
	}
	if len(set) == 0 {
		return nil
	}
	for _, ic := range c.Interfaces {
		m := ic.MTU
		if m == 0 {
			continue
		}
		fail := func(format string, a ...any) error {
			return fmt.Errorf("interface %s: "+format, append([]any{ic.Name}, a...)...)
		}
		min := minLinkMTU
		for _, a := range ic.Addresses {
			if strings.Contains(a, ":") {
				min = 1280
			}
		}
		if m < min || m > maxLinkMTU {
			return fail("mtu must be %d-%d", min, maxLinkMTU)
		}
		if ic.GRE != nil && ic.GRE.MTU != 0 && ic.GRE.MTU != m {
			return fail("mtu %d conflicts with tunnel mtu %d", m, ic.GRE.MTU)
		}
		if ic.WireGuard != nil && ic.WireGuard.MTU != 0 && ic.WireGuard.MTU != m {
			return fail("mtu %d conflicts with wireguard mtu %d", m, ic.WireGuard.MTU)
		}
		if p := c.L2.port(ic.Name); p != nil && p.ChannelGroup != 0 {
			return fail("set the mtu on port-channel %d, not on its member", p.ChannelGroup)
		}
		if c.WGMesh != nil && c.meshDevice(ic.Name) {
			return fail("the WireGuard mesh sets this MTU; use \"mtu\" in its VRF settings")
		}
		// An 802.1Q device cannot exceed its parent.
		if parent, _, ok := subInterface(ic.Name); ok {
			p := set[parent]
			if p == 0 && m > ethMTU {
				return fail("mtu %d needs \"mtu %d\" or more on %s", m, m, parent)
			}
			if p != 0 && m > p {
				return fail("mtu %d is larger than the mtu %d of %s", m, p, parent)
			}
		}
	}
	for _, p := range c.PPPoE {
		if p.Role != "client" || set[p.Device] == 0 {
			continue
		}
		m := set[p.Device]
		if m < 128 {
			return fmt.Errorf("interface %s: PPPoE mtu must be at least 128", p.Device)
		}
		// Above the usual 1492 the Ethernet port must make room for the headers (RFC 4638).
		if under := set[p.Interface]; m > pppoeMTU && under < m+pppoeOverhead {
			return fmt.Errorf("interface %s: mtu %d needs \"mtu %d\" or more on %s", p.Device, m, m+pppoeOverhead, p.Interface)
		} else if under != 0 && m > under-pppoeOverhead {
			return fmt.Errorf("interface %s: mtu %d does not fit in the mtu %d of %s (8 bytes of PPPoE)", p.Device, m, under, p.Interface)
		}
	}
	for _, p := range c.PPPoE {
		if p.Role == "server" && set[p.Interface] != 0 && set[p.Interface] < 128+pppoeOverhead {
			return fmt.Errorf("interface %s: a PPPoE server needs an mtu of at least %d", p.Interface, 128+pppoeOverhead)
		}
	}
	return nil
}

// meshDevice reports whether name is one of the WireGuard mesh devices.
func (c *Config) meshDevice(name string) bool {
	if name == "wg-ctl" {
		return true
	}
	for _, v := range c.VRFs {
		if v.WG != nil && name == "wg-"+v.Name {
			return true
		}
	}
	return false
}

// kernelMTUs is what each configured kernel device should have. PPPoE dialers are left
// to pppd.
func (c *Config) kernelMTUs() map[string]int {
	want := map[string]int{}
	for _, ic := range c.Interfaces {
		if ic.MTU != 0 && !c.dialDevice(ic.Name) {
			want[ic.Name] = ic.MTU
		}
	}
	for _, p := range macsecPorts(c) { // room for the encryption (macsec_config.go)
		if m := macsecMTU(c, p, want[p]); m != 0 {
			want[p] = m
		}
		if !macsecRouted(c, p) {
			continue
		}
		most := cmp.Or(want[p], ethMTU) - macsecOverhead // of a subinterface, a device of its own
		for _, ic := range c.Interfaces {
			if parent, _, ok := subInterface(ic.Name); ok && parent == p && (want[ic.Name] == 0 || want[ic.Name] > most) {
				want[ic.Name] = most
			}
		}
	}
	return want
}

// selfManaged names the interfaces whose creator resets their MTU when the setting goes
// away (tunnels), so there is no earlier value to remember.
func (c *Config) selfManaged() map[string]bool {
	out := map[string]bool{}
	for _, ic := range c.Interfaces {
		if ic.GRE != nil || ic.WireGuard != nil {
			out[ic.Name] = true
		}
	}
	return out
}

type linkMTU struct{ index, mtu int }

// mtuKeeper remembers what each device had before "mtu" changed it, so that removing
// the command puts it back. It lives as long as the process, across reloads.
type mtuKeeper struct {
	mu     sync.Mutex
	get    func(name string) (linkMTU, bool)
	run    l2Runner
	before map[string]linkMTU
	failed map[string]string // the last error per device, to log it once
}

func newMTUKeeper(get func(string) (linkMTU, bool), run l2Runner) *mtuKeeper {
	return &mtuKeeper{get: get, run: run, before: map[string]linkMTU{}, failed: map[string]string{}}
}

var kernelMTU = newMTUKeeper(func(name string) (linkMTU, bool) {
	i, err := net.InterfaceByName(name)
	if err != nil {
		return linkMTU{}, false
	}
	return linkMTU{i.Index, i.MTU}, true
}, execRunner)

// mtuRank orders devices so that each comes after those that limit its MTU: ports and
// port-channels, then bridges, then VLAN devices.
func mtuRank(name string) int {
	if _, _, ok := subInterface(name); ok || sviRE.MatchString(name) {
		return 2
	}
	if name == switchBridge || bgIfRE.MatchString(name) {
		return 1
	}
	return 0
}

func mtuOrder(names map[string]int) []string {
	out := make([]string, 0, len(names))
	for n := range names {
		out = append(out, n)
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := mtuRank(out[i]), mtuRank(out[j])
		if a != b {
			return a < b
		}
		return out[i] < out[j]
	})
	return out
}

// apply brings the devices to the wanted MTUs and restores those no longer configured.
// A device that does not exist is skipped; a later pass picks it up.
func (k *mtuKeeper) apply(want map[string]int, selfManaged map[string]bool) {
	k.mu.Lock()
	defer k.mu.Unlock()
	restore := map[string]int{}
	for name, old := range k.before {
		if _, ok := want[name]; ok {
			continue
		}
		// a device that was recreated since has its own default
		if cur, ok := k.get(name); ok && cur.index == old.index {
			restore[name] = old.mtu
		}
		delete(k.before, name)
		delete(k.failed, name)
	}
	for _, name := range mtuOrder(restore) {
		k.set(name, restore[name])
	}
	// all of them first: the kernel lowers a subinterface with its parent
	for name, mtu := range want {
		cur, ok := k.get(name)
		if old, had := k.before[name]; ok && (!had || old.index != cur.index) && !selfManaged[name] && cur.mtu != mtu {
			k.before[name] = cur
		}
	}
	for _, name := range mtuOrder(want) {
		cur, ok := k.get(name)
		if !ok {
			continue
		}
		if cur.mtu == want[name] {
			delete(k.failed, name)
			continue
		}
		// An SVI cannot exceed the switch bridge, whose MTU follows its smallest port.
		if sviRE.MatchString(name) {
			if sw, ok := k.get(switchBridge); ok && sw.mtu < want[name] {
				k.set(switchBridge, want[name])
			}
		}
		k.set(name, want[name])
	}
}

// adoptMACsec is for a router that started again with MACsec: the ports have the MTU of the
// earlier run, which must not be taken for their own. Nobody typed it, so without MACsec
// they get the default back.
func (k *mtuKeeper) adoptMACsec(c *Config) {
	k.mu.Lock()
	defer k.mu.Unlock()
	want := c.kernelMTUs()
	for _, p := range macsecPorts(c) {
		for name, mtu := range want {
			if parent, _, sub := subInterface(name); name != p && (!sub || parent != p) {
				continue
			}
			if cur, ok := k.get(name); ok && cur.mtu == mtu && mtu != ethMTU && k.before[name].index != cur.index {
				k.before[name] = linkMTU{cur.index, ethMTU}
			}
		}
	}
}

func (k *mtuKeeper) set(name string, mtu int) {
	out, err := k.run("ip", "link", "set", "dev", name, "mtu", strconv.Itoa(mtu))
	if err == nil {
		delete(k.failed, name)
		slog.Info("interface MTU set", "interface", name, "mtu", mtu)
		return
	}
	msg := fmt.Sprintf("mtu %d: %v: %s", mtu, err, strings.TrimSpace(string(out)))
	if k.failed[name] != msg {
		k.failed[name] = msg
		slog.Warn("cannot set interface MTU", "interface", name, "err", msg)
	}
}

// watch re-applies the MTUs, for devices that appear or are recreated while running.
func (k *mtuKeeper) watch(ctx context.Context, want map[string]int, selfManaged map[string]bool) {
	tick := time.NewTicker(5 * time.Second)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			k.apply(want, selfManaged)
		}
	}
}
