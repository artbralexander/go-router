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
//
// It also looks after two things about addresses that depend on the link's state:
//
//   - Linux goes on answering for the addresses of an interface that is down, on every
//     other interface. A shut interface's addresses stay configured, but the "local"
//     routes that make them the router's own are removed; the kernel adds them again
//     when the link comes up;
//   - an interface with IPv6 needs a link-local address (neighbor discovery and router
//     advertisements use it). The kernel removes it whenever the link goes down, and
//     makes no new one if a network manager turned that off (addr_gen_mode none).

type linkWant struct {
	Down   bool   `json:",omitempty"`
	MAC    string `json:",omitempty"`
	Speed  int    `json:",omitempty"`
	Duplex string `json:",omitempty"`
	NoNeg  bool   `json:",omitempty"`
	// Gateway: an EVPN anycast gateway. MAC is the fabric's, and the link-local address
	// made from it is the only one (evpn_irb_config.go).
	Gateway bool `json:",omitempty"`
}

func (w linkWant) eth() bool { return w.Speed != 0 || w.Duplex != "" || w.NoNeg }

// wantLinks is the link settings of every configured interface that has any.
func wantLinks(c *Config) map[string]linkWant {
	out := map[string]linkWant{}
	for _, ic := range c.Interfaces {
		w := linkWant{Down: ic.Shutdown, MAC: ic.MACAddress, Speed: ic.Speed, Duplex: ic.Duplex, NoNeg: ic.NoNegotiation}
		if gw, _ := c.anycastGateway(ic); gw {
			w.MAC, w.Gateway = c.gatewayMAC(), true
		}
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

// quietLinks are the interfaces whose addresses must not answer while they are down: the
// shut ones and the subinterfaces of a shut port, each with the tables their "local"
// routes can be in.
func quietLinks(c *Config, table func(vrf string) uint32) map[string][]uint32 {
	const local = 255 // RT_TABLE_LOCAL
	out := map[string][]uint32{}
	for _, ic := range c.Interfaces {
		parent, _, sub := subInterface(ic.Name)
		if !ic.Shutdown && !(sub && c.ifaceShutdown(parent)) {
			continue
		}
		out[ic.Name] = []uint32{local}
		if ic.VRF != "" {
			out[ic.Name] = append(out[ic.Name], table(ic.VRF))
		}
	}
	return out
}

// ipv6Links are the interfaces configured with an IPv6 address.
func ipv6Links(c *Config) (out []string) {
	for _, ic := range c.Interfaces {
		if slices.ContainsFunc(ic.Addresses, func(a string) bool { return strings.Contains(a, ":") }) {
			out = append(out, ic.Name)
		}
	}
	return out
}

// linkOps is the kernel side of the keeper; tests replace it.
type linkOps interface {
	get(name string) (linkInfo, bool)
	setUp(name string, up bool) error
	setMAC(name, mac string) error
	getEth(name string) (ethSettings, error)
	setEth(name string, s ethSettings) error
	// silence removes the "local" routes of a device's addresses from tables
	silence(name string, tables []uint32) error
	// linkLocal gives a device that is up its link-local address if it has none and
	// the kernel does not make one
	linkLocal(name string) error
	// moveLinkLocal replaces the link-local address made from one MAC by that of another
	moveLinkLocal(name, from, to string) error
	// followMAC does that where the device has the first of the two
	followMAC(name, from, to string) error
	// subs lists the subinterfaces of a port
	subs(port string) []string
}

type savedMAC struct {
	index   int
	mac     string
	gateway bool
}

type savedEth struct {
	index int
	s     ethSettings
}

type linkKeeper struct {
	mu     sync.Mutex
	ops    linkOps
	want   map[string]linkWant
	quiet  map[string][]uint32 // quietLinks
	ipv6   []string            // ipv6Links
	down   map[string]int      // devices this keeper took down, by ifindex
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

func (k *linkKeeper) set(want map[string]linkWant, quiet map[string][]uint32, ipv6 []string) {
	k.mu.Lock()
	k.want, k.quiet, k.ipv6 = want, quiet, ipv6
	k.mu.Unlock()
}

// shut reports whether an interface is configured "shutdown".
func (k *linkKeeper) shut(name string) bool {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.want[name].Down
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
			} else if old.gateway {
				_ = k.ops.moveLinkLocal(name, cur.mac, old.mac)
			} else {
				k.followMAC(name, cur, old.mac)
				k.subsFollowMAC(name, cur.mac, old.mac)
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
				k.mac[name] = savedMAC{cur.index, cur.mac, w.Gateway}
			}
			if err := k.ops.setMAC(name, w.MAC); err != nil {
				k.fail(name, "mac-address", err)
			} else {
				k.ok(name, "mac-address")
				slog.Info("interface MAC address set", "interface", name, "mac", w.MAC)
				if !w.Gateway {
					k.followMAC(name, cur, w.MAC)
					k.subsFollowMAC(name, cur.mac, w.MAC)
				}
			}
		}
		if old := k.mac[name]; w.MAC != "" && old.mac != "" && old.index == cur.index && (w.Gateway || old.gateway) {
			if w.Gateway {
				old.gateway = true
				k.mac[name] = old
			}
			// also when it is done already: a link that went down and up lost the address
			if err := k.ops.moveLinkLocal(name, cur.mac, w.MAC); err != nil {
				k.fail(name, "link-local address", err)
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
	// ---- addresses that follow the link's state
	for _, name := range slices.Sorted(maps.Keys(k.quiet)) {
		if cur, ok := k.ops.get(name); ok && !cur.up {
			if err := k.ops.silence(name, k.quiet[name]); err != nil {
				k.fail(name, "addresses of a shut interface", err)
			} else {
				k.ok(name, "addresses of a shut interface")
			}
		}
	}
	for _, name := range k.ipv6 {
		if cur, ok := k.ops.get(name); ok && cur.up {
			if err := k.ops.linkLocal(name); err != nil {
				k.fail(name, "link-local address", err)
			} else {
				k.ok(name, "link-local address")
			}
		}
	}
}

// followMAC gives a device the link-local address of its new MAC address in place of the
// old one's. The kernel does it only when the link goes down and up, so the address would
// depend on what happened to the interface: a change of VRF, for one, left it with both.
// subsFollowMAC gives the subinterfaces that had their port's address the new one, as they
// have it when they are made after it. Linux leaves the old one on them.
func (k *linkKeeper) subsFollowMAC(port, from, to string) {
	for _, sub := range k.ops.subs(port) {
		cur, ok := k.ops.get(sub)
		if !ok || k.want[sub].MAC != "" || !strings.EqualFold(cur.mac, from) {
			continue
		}
		if err := k.ops.setMAC(sub, to); err != nil {
			k.fail(sub, "mac-address", err)
			continue
		}
		k.ok(sub, "mac-address")
		k.followMAC(sub, cur, to)
	}
}

func (k *linkKeeper) followMAC(name string, was linkInfo, mac string) {
	if !was.up {
		return // the kernel makes the new one when it comes up
	}
	if err := k.ops.followMAC(name, was.mac, mac); err != nil {
		k.fail(name, "link-local address", err)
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
	kernelLinks.set(wantLinks(c), quietLinks(c, c.vrfTable), ipv6Links(c))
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

func (kernelLinkOps) subs(port string) (out []string) {
	ifs, _ := net.Interfaces()
	for _, i := range ifs {
		if p, _, ok := subInterface(i.Name); ok && p == port {
			out = append(out, i.Name)
		}
	}
	return out
}

func (kernelLinkOps) getEth(name string) (ethSettings, error) { return ethtoolGet(name) }

func (kernelLinkOps) setEth(name string, s ethSettings) error { return ethtoolSet(name, s) }

func (kernelLinkOps) silence(name string, tables []uint32) error {
	i, err := net.InterfaceByName(name)
	if err != nil {
		return err
	}
	return localRoutesDelete(i.Index, kernelMember{}.addrs(name), tables)
}

func (kernelLinkOps) linkLocal(name string) error {
	i, err := net.InterfaceByName(name)
	if err != nil {
		return err
	}
	ll, ok := eui64LinkLocal(i.HardwareAddr)
	if !ok || !noAddrGen(name) || len(linkLocalAddrs(name)) > 0 {
		return nil
	}
	if v, err := readSysctl("net/ipv6/conf/" + name + "/disable_ipv6"); err != nil || v != "0" {
		return nil
	}
	slog.Info("interface has no link-local address and the kernel makes none: adding it", "interface", name, "address", ll)
	return addrReplace(name, ll, 0, 0)
}

func (kernelLinkOps) moveLinkLocal(name, from, to string) error {
	if v, err := readSysctl("net/ipv6/conf/" + name + "/disable_ipv6"); err != nil || strings.TrimSpace(v) != "0" {
		return nil
	}
	have := linkLocalAddrs(name)
	if hw, err := net.ParseMAC(to); err == nil {
		if ll, ok := eui64LinkLocal(hw); ok && !slices.Contains(have, ll) {
			if err := addrReplace(name, ll, 0, 0); err != nil {
				return err
			}
		}
	}
	if hw, err := net.ParseMAC(from); err == nil && !strings.EqualFold(from, to) {
		if ll, ok := eui64LinkLocal(hw); ok && slices.Contains(have, ll) {
			return addrDelete(name, ll)
		}
	}
	return nil
}

func (o kernelLinkOps) followMAC(name, from, to string) error {
	if hw, err := net.ParseMAC(from); err == nil {
		if ll, ok := eui64LinkLocal(hw); ok && slices.Contains(linkLocalAddrs(name), ll) {
			return o.moveLinkLocal(name, from, to)
		}
	}
	return nil // set by hand, or made in another way
}

func ipCmd(args ...string) error {
	out, err := execRunner(append([]string{"ip"}, args...)...)
	if err != nil {
		return fmt.Errorf("%w: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}
