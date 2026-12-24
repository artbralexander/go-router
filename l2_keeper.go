package main

import (
	"context"
	"log/slog"
	"maps"
	"net"
	"runtime"
	"slices"
	"strconv"
	"sync"
	"time"
)

// Layer 2 ports that disappear and come back (a USB or hot-plugged adapter, a driver
// reload, a virtual machine's or container's interface): the kernel forgets their bridge
// or bond, VLANs, spanning tree settings and static MAC addresses with the device. The
// keeper of the "layer2" unit watches for them and runs the commands planL2 has for these
// ports, and only those: the other ports see nothing of it.
//
// As with VRF membership (vrf_member.go), what somebody else did with a device on purpose
// is respected between configuration changes: a new device that is already a port of a
// bridge, bond or VRF the router did not make is left there, and so is a device the router
// set up that was taken out by hand. The next configuration change puts both back
// (l2Drift), because the configuration says where they belong.

// portWatch remembers which device it is that was set up under each port's name.
type portWatch struct {
	what string            // "layer 2 port" or "interface", for the log
	seen map[string]int    // port -> ifindex of the device that is set up
	told map[string]string // port -> what was logged about it
}

func newPortWatch(what string) *portWatch {
	return &portWatch{what: what, seen: map[string]int{}, told: map[string]string{}}
}

// once reports whether msg is news about the port.
func (w *portWatch) once(port, msg string) bool {
	if w.told[port] == msg {
		return false
	}
	w.told[port] = msg
	return true
}

func (w *portWatch) done(port string, index int) {
	w.seen[port] = index
	delete(w.told, port)
}

// check lists the ports to set up: those whose device is not the one that was set up, and
// that nobody else has put to use. want is each port's bridge or bond, links the
// interfaces there are with their index, ours tells the router's own bridges and bonds. For
// a routed interface (iface_keeper.go) it is its VRF or "", and the router's own VRFs.
func (w *portWatch) check(want map[string]string, links map[string]int, master func(string) string, ours func(string) bool) (todo []string) {
	for _, port := range slices.Sorted(maps.Keys(want)) {
		index, ok := links[port]
		if !ok {
			delete(w.seen, port)
			continue
		}
		if w.seen[port] == index || want[port] != "" && links[want[port]] == 0 {
			continue
		}
		if m := master(port); m != "" && m != want[port] && !ours(m) {
			if w.once(port, strconv.Itoa(index)+" in "+m) {
				slog.Warn(w.what+" is in use elsewhere: left there until the next configuration change",
					"interface", port, "master", m, "configured", want[port])
			}
			continue
		}
		todo = append(todo, port)
	}
	return todo
}

func linkIndexes() map[string]int {
	out := map[string]int{}
	ifs, _ := net.Interfaces()
	for _, i := range ifs {
		out[i.Name] = i.Index
	}
	return out
}

// l2Mu keeps the keeper and a configuration change from working on the ports together.
var l2Mu sync.Mutex

// keptL2Ports is the bridge or bond of every port that belongs to layer 2 alone. A
// configuration can also name a switch port as an EVPN access port or give it a VRF: these
// are applied after layer 2 and have the port in the end, so it is theirs to keep.
func keptL2Ports(c *Config) map[string]string {
	out := c.L2.masters()
	if c.EVPN != nil {
		for _, v := range c.EVPN.VNIs {
			for _, p := range v.Ports {
				delete(out, p.Name)
			}
		}
	}
	for _, ic := range c.Interfaces {
		if ic.VRF != "" {
			delete(out, ic.Name)
		}
	}
	return out
}

type l2Keeper struct {
	cfg    *Config
	want   map[string]string
	links  func() map[string]int
	master func(string) string
	alias  func(string) string
	run    l2Runner
	watch  *portWatch
	info   bridgeInfo // nil: not asked
}

func newL2Keeper(cfg *Config) *l2Keeper {
	return &l2Keeper{cfg: cfg, want: keptL2Ports(cfg), links: linkIndexes, master: ifaceMaster, run: execRunner, watch: newPortWatch("layer 2 port"), info: sysfsBridges{},
		alias: func(dev string) string { return readTrim("/sys/class/net/" + dev + "/ifalias") }}
}

// ours reports whether dev is a bridge or bond the layer 2 code made.
func (k *l2Keeper) ours(dev string) bool {
	return managedRE.MatchString(dev) && k.alias(dev) == l2Alias
}

// applied notes the devices that are in place after the configuration was applied.
func (k *l2Keeper) applied() {
	links := k.links()
	for port, m := range k.want {
		if i := links[port]; i != 0 && k.master(port) == m {
			k.watch.seen[port] = i
		}
	}
}

// lostSubs are the subinterfaces, layer 2 ports or routed, that went with the device under
// them, which is back, with the devices that carry the outer tag of QinQ ones. (VPP makes
// the routed ones on its ports.)
func (k *l2Keeper) lostSubs(links map[string]int) (ports, devs []string) {
	for _, ic := range k.cfg.Interfaces {
		parent, _, sub := subInterface(ic.Name)
		if !sub || k.want[ic.Name] == "" && k.cfg.VPP != nil || links[ic.Name] != 0 || links[parent] == 0 {
			continue
		}
		ports = append(ports, ic.Name)
		if outer, _, qinq := ic.qinqOuter(); qinq {
			devs = append(devs, outer)
		}
	}
	return ports, append(devs, ports...)
}

// pass sets up the ports that came back, and reports which.
func (k *l2Keeper) pass() []string {
	l2Mu.Lock()
	defer l2Mu.Unlock()
	links := k.links()
	todo, devs := k.lostSubs(links)
	back := k.watch.check(k.want, links, k.master, k.ours)
	todo, devs = append(todo, back...), append(devs, back...)
	if len(todo) == 0 {
		return nil
	}
	fail := func(port string, err error) {
		if k.watch.once(port, err.Error()) {
			slog.Warn("layer 2 port came back but cannot be set up, will retry", "proto", "l2", "interface", port, "err", err)
		}
	}
	dot1xL2.Lock()
	defer dot1xL2.Unlock()
	st, err := readL2State(k.run)
	var cmds []l2Cmd
	if err == nil {
		cmds, err = planL2Held(k.cfg, st, func(port string) int { return links[port] })
	}
	if err != nil {
		fail(todo[0], err)
		return nil
	}
	if len(devs) > len(back) { // the QinQ devices under the ports first
		sub := slices.DeleteFunc(slices.Clone(cmds), func(c l2Cmd) bool { return !slices.Contains(devs, c.Dev) || slices.Contains(todo, c.Dev) })
		if err := execL2(sub, k.run, slog.Debug); err != nil {
			fail(todo[0], err)
		}
	}
	var done []string
	for _, port := range todo {
		// one port at a time, so that a bad one does not hold up the others
		own := slices.DeleteFunc(slices.Clone(cmds), func(c l2Cmd) bool { return c.Dev != port })
		if err := execL2(own, k.run, slog.Debug); err != nil {
			fail(port, err)
			continue
		}
		index := links[port]
		if index == 0 {
			index = k.links()[port]
		}
		k.watch.done(port, index)
		done = append(done, port)
		if m := k.want[port]; m != "" {
			slog.Info("layer 2 port is back: set up again", "proto", "l2", "interface", port, "master", m)
		} else {
			slog.Info("subinterface made again: the interface under it is back", "proto", "l2", "interface", port)
		}
	}
	if len(done) > 0 && k.info != nil {
		keepBridgeMACs(k.info, k.run) // these may be the bridge's first ports
	}
	return done
}

const (
	l2KeeperEvery  = 5 * time.Second
	l2KeeperSettle = 300 * time.Millisecond // whoever makes a device may rename or place it
)

func (k *l2Keeper) Run(ctx context.Context) error {
	return followLinks(ctx, func() { k.pass() })
}

// followLinks calls pass after link notifications, and every few seconds in case one was
// lost.
func followLinks(ctx context.Context, pass func()) error {
	events := make(chan linkEvent, 64)
	go func() {
		if err := readLinkEvents(ctx, events); err != nil && ctx.Err() == nil {
			slog.Debug("recreated interfaces: no link notifications, polling only", "err", err)
		}
	}()
	tick := time.NewTicker(l2KeeperEvery)
	defer tick.Stop()
	var settle <-chan time.Time
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-events:
			if settle == nil {
				settle = time.After(l2KeeperSettle)
			}
		case <-settle:
			settle = nil
			pass()
		case <-tick.C:
			pass()
		}
	}
}

// startL2 is the "layer2" unit's start and update.
func (r *Router) startL2(c *Config) error {
	r.stopUnit("layer2")
	if err := applyL2(c); err != nil {
		slog.Warn("layer 2 configuration incomplete", "proto", "l2", "err", err)
	}
	if k := newL2Keeper(c); runtime.GOOS == "linux" && (len(k.want) > 0 || slices.ContainsFunc(c.Interfaces, func(ic InterfaceConf) bool {
		_, _, sub := subInterface(ic.Name)
		return sub
	})) {
		k.applied()
		r.launch("layer2", "layer2-ports", k.Run)
	}
	return nil
}

// l2Drift says which port is not in the bridge or bond the configuration gives it; "" when
// all are. The reconciler asks when the layer 2 configuration did not change (vrf_member.go
// does the same for VRFs).
func (r *Router) l2Drift(c *Config) string {
	want := keptL2Ports(c)
	for _, port := range slices.Sorted(maps.Keys(want)) {
		if r.st.member.exists(port) && r.st.member.master(port) != want[port] {
			return port + " is not in " + want[port] + " in the kernel"
		}
	}
	return ""
}
