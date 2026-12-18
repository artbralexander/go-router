package main

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"maps"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"
)

// The "neighbors" unit: proxy ARP, proxy ND and static ARP and IPv6 neighbor entries.
// Everything is written with sysctls and iproute2 ("ip neigh replace ... nud permanent",
// "ip -6 neigh add proxy"), and re-applied every few seconds, because the kernel drops a
// device's entries and sysctls when the device goes away and comes back.

type neighSpec struct {
	ProxyARP []string          `json:",omitempty"` // interfaces
	ProxyND  map[string]string `json:",omitempty"` // "dev|addr" -> dev
	Static   map[string]string `json:",omitempty"` // "dev|addr" -> mac
}

func (s neighSpec) empty() bool {
	return len(s.ProxyARP) == 0 && len(s.ProxyND) == 0 && len(s.Static) == 0
}

func wantNeighbors(c *Config) neighSpec {
	s := neighSpec{ProxyND: map[string]string{}, Static: map[string]string{}}
	for _, ic := range c.Interfaces {
		if ic.ProxyARP {
			s.ProxyARP = append(s.ProxyARP, ic.Name)
		}
		for _, a := range ic.ProxyND {
			s.ProxyND[ic.Name+"|"+a] = ic.Name
		}
	}
	for _, n := range c.Neighbors {
		dev, err := c.neighborInterface(n)
		if err != nil {
			continue // validation refuses this
		}
		s.Static[dev+"|"+n.Address] = n.MAC
	}
	slices.Sort(s.ProxyARP)
	return s
}

// neighOps is the kernel side; tests replace it.
type neighOps interface {
	exists(dev string) bool
	sysctl(key, val string) error
	run(args ...string) error
}

type neighKeeper struct {
	mu     sync.Mutex
	ops    neighOps
	want   neighSpec
	have   neighSpec // what was applied, to take back
	failed map[string]string
}

func newNeighKeeper(ops neighOps) *neighKeeper {
	return &neighKeeper{ops: ops, failed: map[string]string{}}
}

var kernelNeighbors = newNeighKeeper(kernelNeighOps{})

func (k *neighKeeper) set(s neighSpec) {
	k.mu.Lock()
	k.want = s
	k.mu.Unlock()
}

func (k *neighKeeper) report(what string, err error) {
	if err == nil {
		delete(k.failed, what)
		return
	}
	if k.failed[what] != err.Error() {
		k.failed[what] = err.Error()
		slog.Warn("cannot set neighbor setting", "what", what, "err", err)
	}
}

func splitKey(k string) (dev, addr string) { dev, addr, _ = strings.Cut(k, "|"); return }

// apply takes back what is no longer wanted, then (re)writes what is.
func (k *neighKeeper) apply() {
	k.mu.Lock()
	defer k.mu.Unlock()
	w, h := k.want, k.have
	for _, dev := range h.ProxyARP {
		if !slices.Contains(w.ProxyARP, dev) && k.ops.exists(dev) {
			k.report("proxy-arp "+dev, k.ops.sysctl("net/ipv4/conf/"+dev+"/proxy_arp", "0"))
		}
	}
	for _, key := range slices.Sorted(maps.Keys(h.ProxyND)) {
		if _, ok := w.ProxyND[key]; ok {
			continue
		}
		dev, addr := splitKey(key)
		if k.ops.exists(dev) {
			_ = k.ops.run("-6", "neigh", "del", "proxy", addr, "dev", dev)
		}
	}
	ndDevs := func(s neighSpec) map[string]bool {
		out := map[string]bool{}
		for _, dev := range s.ProxyND {
			out[dev] = true
		}
		return out
	}
	wantND := ndDevs(w)
	for dev := range ndDevs(h) {
		if !wantND[dev] && k.ops.exists(dev) {
			k.report("proxy-nd "+dev, k.ops.sysctl("net/ipv6/conf/"+dev+"/proxy_ndp", "0"))
		}
	}
	for _, key := range slices.Sorted(maps.Keys(h.Static)) {
		if _, ok := w.Static[key]; ok {
			continue
		}
		dev, addr := splitKey(key)
		if k.ops.exists(dev) {
			_ = k.ops.run("neigh", "del", addr, "dev", dev)
		}
	}
	// ---- what is configured
	for _, dev := range w.ProxyARP {
		if k.ops.exists(dev) {
			k.report("proxy-arp "+dev, k.ops.sysctl("net/ipv4/conf/"+dev+"/proxy_arp", "1"))
		}
	}
	for _, dev := range slices.Sorted(maps.Keys(wantND)) {
		if k.ops.exists(dev) {
			k.report("proxy-nd "+dev, k.ops.sysctl("net/ipv6/conf/"+dev+"/proxy_ndp", "1"))
		}
	}
	for _, key := range slices.Sorted(maps.Keys(w.ProxyND)) {
		dev, addr := splitKey(key)
		if k.ops.exists(dev) {
			k.report("ipv6 nd proxy "+addr, k.ops.run("-6", "neigh", "replace", "proxy", addr, "dev", dev))
		}
	}
	for _, key := range slices.Sorted(maps.Keys(w.Static)) {
		dev, addr := splitKey(key)
		if k.ops.exists(dev) {
			k.report("static neighbor "+addr, k.ops.run("neigh", "replace", addr, "lladdr", w.Static[key], "dev", dev, "nud", "permanent"))
		}
	}
	k.have = w
}

func (k *neighKeeper) watch(ctx context.Context) {
	tick := time.NewTicker(10 * time.Second)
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

// startNeighbors is the "neighbors" unit's start and update.
func (r *Router) startNeighbors(c *Config) error {
	kernelNeighbors.set(wantNeighbors(c))
	kernelNeighbors.apply()
	if r.st.stops["neighbors"] == nil {
		r.launch("neighbors", "neighbors", func(ctx context.Context) error { kernelNeighbors.watch(ctx); return nil })
		r.onStop("neighbors", func() {
			kernelNeighbors.set(neighSpec{})
			kernelNeighbors.apply()
		})
	}
	return nil
}

type kernelNeighOps struct{}

func (kernelNeighOps) exists(dev string) bool { _, err := net.InterfaceByName(dev); return err == nil }
func (kernelNeighOps) sysctl(key, val string) error {
	return writeSysctl(key, val)
}
func (kernelNeighOps) run(args ...string) error { return ipCmd(args...) }

// ---------------------------------------------------------------- neighbor tables

// NeighborEntry is one ARP or ND table entry, for "show ip arp" and "show ipv6 neighbors".
type NeighborEntry struct {
	Address   string   `json:"address"`
	MAC       string   `json:"mac,omitempty"`
	Interface string   `json:"interface"`
	State     []string `json:"state,omitempty"`
	Router    bool     `json:"router,omitempty"`
	Proxy     bool     `json:"proxy,omitempty"`
}

// parseIPNeigh reads "ip -j neigh show" output. Flags such as "router" and "proxy"
// appear as keys with a null value.
func parseIPNeigh(b []byte) ([]NeighborEntry, error) {
	var raw []map[string]json.RawMessage
	if err := json.Unmarshal(b, &raw); err != nil {
		return nil, fmt.Errorf("ip neigh output: %w", err)
	}
	str := func(m map[string]json.RawMessage, k string) string {
		var s string
		_ = json.Unmarshal(m[k], &s)
		return s
	}
	out := make([]NeighborEntry, 0, len(raw))
	for _, r := range raw {
		e := NeighborEntry{Address: str(r, "dst"), MAC: str(r, "lladdr"), Interface: str(r, "dev")}
		if _, err := netip.ParseAddr(e.Address); err != nil {
			continue
		}
		_ = json.Unmarshal(r["state"], &e.State)
		_, e.Router = r["router"]
		_, e.Proxy = r["proxy"]
		out = append(out, e)
	}
	return out, nil
}
