package main

import (
	"context"
	"fmt"
	"log/slog"
	"maps"
	"net"
	"slices"
	"strings"
	"sync"
	"time"
)

// The "links" unit: administrative state ("shutdown"), MAC address overrides and link
// speed, duplex and autonegotiation. Like the MTU keeper (mtu.go) it remembers what a
// device had before the router changed it and puts that back when the setting goes,
// unless the device was recreated in between, and it re-applies the settings every few
// seconds for devices that appear late or are recreated.

type linkWant struct {
	Down   bool   `json:",omitempty"`
	MAC    string `json:",omitempty"`
	Speed  int    `json:",omitempty"`
	Duplex string `json:",omitempty"`
	NoNeg  bool   `json:",omitempty"`
}

func (w linkWant) eth() bool { return w.Speed != 0 || w.Duplex != "" || w.NoNeg }

// wantLinks is the link settings of every configured interface that has any.
func wantLinks(c *Config) map[string]linkWant {
	out := map[string]linkWant{}
	for _, ic := range c.Interfaces {
		w := linkWant{Down: ic.Shutdown, MAC: ic.MACAddress, Speed: ic.Speed, Duplex: ic.Duplex, NoNeg: ic.NoNegotiation}
		if w != (linkWant{}) {
			out[ic.Name] = w
		}
	}
	return out
}

// linkInfo is what the keeper reads of a device.
type linkInfo struct {
	index int
	up    bool
	mac   string
}

// linkOps is the kernel side of the keeper; tests replace it.
type linkOps interface {
	get(name string) (linkInfo, bool)
	setUp(name string, up bool) error
	setMAC(name, mac string) error
	getEth(name string) (ethSettings, error)
	setEth(name string, s ethSettings) error
}

type savedMAC struct {
	index int
	mac   string
}

type savedEth struct {
	index int
	s     ethSettings
}

type linkKeeper struct {
	mu     sync.Mutex
	ops    linkOps
	want   map[string]linkWant
	down   map[string]int // devices this keeper took down, by ifindex
	mac    map[string]savedMAC
	eth    map[string]savedEth
	failed map[string]string // last error per device and setting, logged once
	notes  map[string]string // what "show interfaces" should say about a setting not in effect
}

func newLinkKeeper(ops linkOps) *linkKeeper {
	return &linkKeeper{ops: ops, down: map[string]int{}, mac: map[string]savedMAC{}, eth: map[string]savedEth{},
		failed: map[string]string{}, notes: map[string]string{}}
}

var kernelLinks = newLinkKeeper(kernelLinkOps{})

func (k *linkKeeper) set(want map[string]linkWant) {
	k.mu.Lock()
	k.want = want
	k.mu.Unlock()
}

func (k *linkKeeper) fail(name, what string, err error) {
	key := name + " " + what
	msg := err.Error()
	k.notes[key] = msg
	if k.failed[key] != msg {
		k.failed[key] = msg
		slog.Warn("cannot set "+what, "interface", name, "err", msg)
	}
}

func (k *linkKeeper) ok(name, what string) {
	delete(k.failed, name+" "+what)
	delete(k.notes, name+" "+what)
}

// note is the error that keeps a setting from taking effect, if any.
func (k *linkKeeper) note(name string) string {
	k.mu.Lock()
	defer k.mu.Unlock()
	var out []string
	for _, key := range slices.Sorted(maps.Keys(k.notes)) {
		if n, what, _ := strings.Cut(key, " "); n == name {
			out = append(out, what+": "+k.notes[key])
		}
	}
	return strings.Join(out, "; ")
}

// apply makes the devices match the wanted settings and restores what is no longer
// configured.
func (k *linkKeeper) apply() {
	k.mu.Lock()
	defer k.mu.Unlock()
	want := k.want
	// ---- restore what is no longer configured
	for _, name := range slices.Sorted(maps.Keys(k.down)) {
		if want[name].Down {
			continue
		}
		idx := k.down[name]
		delete(k.down, name)
		k.ok(name, "admin state")
		if cur, ok := k.ops.get(name); ok && cur.index == idx {
			if err := k.ops.setUp(name, true); err != nil {
				k.fail(name, "admin state", err)
			} else {
				slog.Info("interface enabled", "interface", name)
			}
		}
	}
	for _, name := range slices.Sorted(maps.Keys(k.mac)) {
		if want[name].MAC != "" {
			continue
		}
		old := k.mac[name]
		delete(k.mac, name)
		k.ok(name, "mac-address")
		if cur, ok := k.ops.get(name); ok && cur.index == old.index && cur.mac != old.mac {
			if err := k.ops.setMAC(name, old.mac); err != nil {
				k.fail(name, "mac-address", err)
			}
		}
	}
	for _, name := range slices.Sorted(maps.Keys(k.eth)) {
		if want[name].eth() {
			continue
		}
		old := k.eth[name]
		delete(k.eth, name)
		k.ok(name, "link settings")
		if cur, ok := k.ops.get(name); ok && cur.index == old.index {
			if err := k.ops.setEth(name, old.s); err != nil {
				k.fail(name, "link settings", err)
			}
		}
	}
	// ---- apply what is configured
	for _, name := range slices.Sorted(maps.Keys(want)) {
		w := want[name]
		cur, ok := k.ops.get(name)
		if !ok {
			continue // not there (yet): a later pass
		}
		if w.MAC != "" && !strings.EqualFold(cur.mac, w.MAC) {
			if old, saved := k.mac[name]; !saved || old.index != cur.index {
				k.mac[name] = savedMAC{cur.index, cur.mac}
			}
			if err := k.ops.setMAC(name, w.MAC); err != nil {
				k.fail(name, "mac-address", err)
			} else {
				k.ok(name, "mac-address")
				slog.Info("interface MAC address set", "interface", name, "mac", w.MAC)
			}
		}
		if w.eth() {
			k.applyEth(name, cur, w)
		}
		if w.Down {
			k.down[name] = cur.index
			if cur.up {
				if err := k.ops.setUp(name, false); err != nil {
					k.fail(name, "admin state", err)
				} else {
					k.ok(name, "admin state")
					slog.Info("interface administratively down", "interface", name)
				}
			}
		}
	}
}

func (k *linkKeeper) applyEth(name string, cur linkInfo, w linkWant) {
	s, err := k.ops.getEth(name)
	if err != nil {
		k.fail(name, "link settings", fmt.Errorf("read: %w", err))
		return
	}
	t, err := ethTarget(s, w.Speed, w.Duplex, w.NoNeg)
	if err != nil {
		k.fail(name, "link settings", err)
		return
	}
	if old, saved := k.eth[name]; !saved || old.index != cur.index {
		k.eth[name] = savedEth{cur.index, s}
	}
	if t.same(s) {
		k.ok(name, "link settings")
		return
	}
	if err := k.ops.setEth(name, t); err != nil {
		k.fail(name, "link settings", err)
		return
	}
	k.ok(name, "link settings")
	slog.Info("interface link settings set", "interface", name, "speed", t.Speed, "duplex", t.duplexName(), "autoneg", t.Autoneg == 1)
}

// watch re-applies the settings until ctx ends.
func (k *linkKeeper) watch(ctx context.Context) {
	tick := time.NewTicker(5 * time.Second)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			k.apply()
		}
	}
}

// startLinks is the "links" unit's start and update.
func (r *Router) startLinks(c *Config) error {
	kernelLinks.set(wantLinks(c))
	kernelLinks.apply()
	r.syncVPPIfaces(c) // a VPP port's admin state
	// The unit only stops with the router: the devices keep their settings then, as
	// they keep their addresses.
	if r.st.stops["links"] == nil {
		r.launch("links", "links", func(ctx context.Context) error { kernelLinks.watch(ctx); return nil })
	}
	return nil
}

// kernelLinkOps reads devices with the net package and changes them with iproute2.
type kernelLinkOps struct{}

func (kernelLinkOps) get(name string) (linkInfo, bool) {
	i, err := net.InterfaceByName(name)
	if err != nil {
		return linkInfo{}, false
	}
	return linkInfo{index: i.Index, up: i.Flags&net.FlagUp != 0, mac: i.HardwareAddr.String()}, true
}

func (kernelLinkOps) setUp(name string, up bool) error {
	state := "down"
	if up {
		state = "up"
	}
	return ipCmd("link", "set", "dev", name, state)
}

func (kernelLinkOps) setMAC(name, mac string) error {
	return ipCmd("link", "set", "dev", name, "address", mac)
}

func (kernelLinkOps) getEth(name string) (ethSettings, error) { return ethtoolGet(name) }

func (kernelLinkOps) setEth(name string, s ethSettings) error { return ethtoolSet(name, s) }

func ipCmd(args ...string) error {
	out, err := execRunner(append([]string{"ip"}, args...)...)
	if err != nil {
		return fmt.Errorf("%w: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}
