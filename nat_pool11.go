package main

// Dynamic one-to-one NAT: "ip nat inside source list L pool P" without "overload",
// as on IOS. Each inside host gets an address of the pool to itself, kept while it has
// connections and for "ip nat translation timeout" seconds (24 hours by default) after
// the last one; when every address is taken, new hosts are not translated and their
// packets are dropped (a "miss").
//
// nftables cannot allocate from a pool, so the router does it. The pool's chain in
// table ip bgprouter_nat translates through a map (inside -> global) that the router
// fills; a host without an entry is put in a request set and its packet is dropped.
// The binder polls the request set (every 250 ms while such a pool exists), gives the
// host the lowest free address and adds the entry, so the host's retransmission goes
// out translated. Every 10 s it reads conntrack and releases bindings that have been
// idle for the timeout. The bindings live in the router, so a reload of the ruleset
// writes them into the new map (natPoolKeep).

import (
	"encoding/json"
	"fmt"
	"log/slog"
	"net/netip"
	"os/exec"
	"slices"
	"strings"
	"sync"
	"time"
)

// natPool11 is the state of one one-to-one pool.
type natPool11 struct {
	idx    int // the pool's index in NATPools: names its map, set and chain
	addrs  []netip.Addr
	bind   map[netip.Addr]netip.Addr // inside local -> inside global
	last   map[netip.Addr]time.Time  // when the binding was last seen in use
	misses uint64                    // requests no address was free for
}

type natBinder struct {
	mu      sync.Mutex
	pools   map[string]*natPool11 // by pool name
	timeout time.Duration
	stop    chan struct{}
}

var natBind = &natBinder{pools: map[string]*natPool11{}}

// The kernel side, replaced by tests.
var (
	natPoolNft  = runNft
	natPoolWant = natPoolWantList
	natPoolNow  = time.Now
)

func natPoolMap(idx int) string     { return fmt.Sprintf("np%d", idx) }
func natPoolWantSet(idx int) string { return fmt.Sprintf("np%d_want", idx) }

// natOneToOnePools are the pools used without overload.
func natOneToOnePools(f *FirewallConfig) map[string]bool {
	out := map[string]bool{}
	for _, r := range f.SourceNAT {
		if r.NoOverload && r.Pool != "" {
			out[r.Pool] = true
		}
	}
	return out
}

// checkNATOneToOne validates the statements without overload.
func checkNATOneToOne(f *FirewallConfig) error {
	one := natOneToOnePools(f)
	for _, r := range f.SourceNAT {
		switch {
		case r.NoOverload && r.Pool == "":
			return fmt.Errorf("ip nat inside source list %s interface %s: an interface's address needs overload", r.List, r.Interface)
		case r.NoOverload && r.VRF != "":
			return fmt.Errorf("ip nat inside source list %s pool %s vrf %s: one-to-one pools (without overload) are not supported with vrf", r.List, r.Pool, r.VRF)
		case r.NoOverload && r.RouteMap != "":
			return fmt.Errorf("ip nat inside source route-map %s: a route-map needs overload", r.RouteMap)
		case !r.NoOverload && r.Pool != "" && one[r.Pool]:
			return fmt.Errorf("nat pool %s is used with and without overload", r.Pool)
		}
	}
	return nil
}

// natPoolChain is the nftables declarations and chain of a one-to-one pool.
func natPoolChain(idx int, name string) string {
	m, want := natPoolMap(idx), natPoolWantSet(idx)
	return strings.Join([]string{
		fmt.Sprintf("map %s { type ipv4_addr : ipv4_addr; }", m),
		fmt.Sprintf("set %s { type ipv4_addr; flags dynamic,timeout; timeout 30s; size 65535; }", want),
		fmt.Sprintf("chain %s {", m),
		fmt.Sprintf("  snat to ip saddr map @%s", m),
		fmt.Sprintf("  update @%s { ip saddr } %s", want, natRule("", "drop", "pool "+name+" miss")),
		"}"}, "\n    ")
}

// sync follows the configuration: pools that went away or changed lose their
// bindings; the poller runs while a one-to-one pool exists.
func (nb *natBinder) sync(c *Config) {
	nb.mu.Lock()
	defer nb.mu.Unlock()
	want := map[string]*natPool11{}
	if f := c.Firewall; f != nil {
		one := natOneToOnePools(f)
		for i, p := range f.NATPools {
			if !one[p.Name] {
				continue
			}
			addrs, err := poolAddrs(p)
			if err != nil {
				continue
			}
			np := nb.pools[p.Name]
			if np == nil || !slices.Equal(np.addrs, addrs) {
				np = &natPool11{bind: map[netip.Addr]netip.Addr{}, last: map[netip.Addr]time.Time{}}
			}
			np.idx, np.addrs = i, addrs
			want[p.Name] = np
		}
	}
	nb.pools = want
	nb.timeout = natIdleTimeout(c)
	switch {
	case len(want) > 0 && nb.stop == nil:
		nb.stop = make(chan struct{})
		go nb.run(nb.stop)
	case len(want) == 0 && nb.stop != nil:
		close(nb.stop)
		nb.stop = nil
	}
}

// keep adds the current bindings to a ruleset about to be loaded.
func (nb *natBinder) keep(script string) string {
	nb.mu.Lock()
	defer nb.mu.Unlock()
	var b strings.Builder
	for _, name := range sortedKeys(nb.pools) {
		np := nb.pools[name]
		if len(np.bind) == 0 || !strings.Contains(script, "map "+natPoolMap(np.idx)+" {") {
			continue
		}
		var el []string
		for _, in := range sortedAddrKeys(np.bind) {
			el = append(el, in.String()+" : "+np.bind[in].String())
		}
		fmt.Fprintf(&b, "add element ip bgprouter_nat %s { %s }\n", natPoolMap(np.idx), strings.Join(el, ", "))
	}
	if b.Len() == 0 {
		return script
	}
	if !strings.HasSuffix(script, "\n") {
		script += "\n"
	}
	return script + b.String()
}

func sortedAddrKeys(m map[netip.Addr]netip.Addr) []netip.Addr {
	out := make([]netip.Addr, 0, len(m))
	for a := range m {
		out = append(out, a)
	}
	slices.SortFunc(out, func(a, b netip.Addr) int { return a.Compare(b) })
	return out
}

func (nb *natBinder) run(stop chan struct{}) {
	t := time.NewTicker(250 * time.Millisecond)
	defer t.Stop()
	n := 0
	for {
		select {
		case <-stop:
			return
		case <-t.C:
		}
		nb.serve()
		if n++; n%40 == 0 {
			nb.expire(false)
		}
	}
}

// serve gives the hosts in the request sets an address.
func (nb *natBinder) serve() {
	nb.mu.Lock()
	var pools []*natPool11
	for _, name := range sortedKeys(nb.pools) {
		pools = append(pools, nb.pools[name])
	}
	nb.mu.Unlock()
	for _, np := range pools {
		hosts, err := natPoolWant(np.idx)
		if err != nil || len(hosts) == 0 {
			continue
		}
		nb.mu.Lock()
		var b strings.Builder
		for _, in := range hosts {
			if g, ok := np.bind[in]; ok { // bound since, or the map was reloaded without it
				fmt.Fprintf(&b, "add element ip bgprouter_nat %s { %s : %s }\n", natPoolMap(np.idx), in, g)
			} else if g, ok := np.free(); ok {
				np.bind[in], np.last[in] = g, natPoolNow()
				slog.Info("nat: one-to-one pool binding", "inside", in, "global", g)
				fmt.Fprintf(&b, "add element ip bgprouter_nat %s { %s : %s }\n", natPoolMap(np.idx), in, g)
			} else {
				np.misses++ // one per request: the request is removed, the next packet asks again
				slog.Debug("nat: one-to-one pool exhausted", "inside", in)
			}
			fmt.Fprintf(&b, "delete element ip bgprouter_nat %s { %s }\n", natPoolWantSet(np.idx), in)
		}
		nb.mu.Unlock()
		if b.Len() > 0 {
			if err := natPoolNft(b.String()); err != nil {
				slog.Warn("nat: one-to-one pool binding not installed", "err", err)
			}
		}
	}
}

// free is the lowest address of the pool no host has.
func (np *natPool11) free() (netip.Addr, bool) {
	used := map[netip.Addr]bool{}
	for _, g := range np.bind {
		used[g] = true
	}
	for _, a := range np.addrs {
		if !used[a] {
			return a, true
		}
	}
	return netip.Addr{}, false
}

// expire releases the bindings without connections for the timeout (now, with
// force: after "clear ip nat translation").
func (nb *natBinder) expire(force bool) {
	es, err := ctDumpFn("ipv4")
	for i := 0; err != nil && i < 3; i++ { // a dump right after deletions can be interrupted
		time.Sleep(100 * time.Millisecond)
		es, err = ctDumpFn("ipv4")
	}
	if err != nil {
		slog.Warn("nat: one-to-one pools: cannot read conntrack, bindings kept", "err", err)
		return
	}
	now := natPoolNow()
	nb.mu.Lock()
	defer nb.mu.Unlock()
	for _, np := range nb.pools {
		inUse := map[netip.Addr]bool{}
		for i := range es {
			if il, ig, _, ok := es[i].natAddrs(); ok && np.bind[il.Addr()] == ig.Addr() {
				inUse[il.Addr()] = true
			}
		}
		var b strings.Builder
		for in := range np.bind {
			if inUse[in] {
				np.last[in] = now
				continue
			}
			if force || now.Sub(np.last[in]) >= nb.timeout {
				slog.Info("nat: one-to-one pool binding released", "inside", in, "global", np.bind[in])
				fmt.Fprintf(&b, "delete element ip bgprouter_nat %s { %s }\n", natPoolMap(np.idx), in)
				delete(np.bind, in)
				delete(np.last, in)
			}
		}
		if b.Len() > 0 {
			if err := natPoolNft(b.String()); err != nil {
				slog.Debug("nat: one-to-one pool release", "err", err)
			}
		}
	}
}

// NATBinding is one host's address of a one-to-one pool.
type NATBinding struct {
	Inside string `json:"inside,omitempty"`
	Global string `json:"global,omitempty"`
	// of a pool of "ip nat outside source list" (nat_outside_run.go)
	Outside string `json:"outside,omitempty"` // the host's own address
	Local   string `json:"local,omitempty"`   // the pool's address
	Idle    int    `json:"idle_seconds"`      // since its last connection ended (0 while in use)
}

// stats fills the one-to-one fields of the pools' statistics.
func (nb *natBinder) stats(pools []NATPoolStats) {
	nb.mu.Lock()
	defer nb.mu.Unlock()
	now := natPoolNow()
	for i := range pools {
		np := nb.pools[pools[i].Name]
		if np == nil {
			continue
		}
		p := &pools[i]
		p.Type, p.Allocated, p.Misses = "one-to-one", len(np.bind), np.misses
		for _, in := range sortedAddrKeys(np.bind) {
			p.Bindings = append(p.Bindings, NATBinding{Inside: in.String(), Global: np.bind[in].String(),
				Idle: int(now.Sub(np.last[in]).Seconds())})
		}
	}
}

// natPoolWantList reads a request set.
func natPoolWantList(idx int) ([]netip.Addr, error) {
	out, err := exec.Command("nft", "-j", "list", "set", "ip", "bgprouter_nat", natPoolWantSet(idx)).Output()
	if err != nil {
		return nil, err
	}
	return parseNatWant(out), nil
}

// parseNatWant reads the elements of "nft -j list set": plain addresses, or
// {"elem": {"val": ADDR, "expires": ...}} for sets with timeouts.
func parseNatWant(data []byte) []netip.Addr {
	var doc struct {
		Nftables []struct {
			Set *struct {
				Elem []json.RawMessage `json:"elem"`
			} `json:"set"`
		} `json:"nftables"`
	}
	if json.Unmarshal(data, &doc) != nil {
		return nil
	}
	var out []netip.Addr
	for _, o := range doc.Nftables {
		if o.Set == nil {
			continue
		}
		for _, raw := range o.Set.Elem {
			var s string
			if json.Unmarshal(raw, &s) != nil {
				var e struct {
					Elem struct {
						Val string `json:"val"`
					} `json:"elem"`
				}
				if json.Unmarshal(raw, &e) != nil {
					continue
				}
				s = e.Elem.Val
			}
			if a, err := netip.ParseAddr(s); err == nil && a.Is4() {
				out = append(out, a)
			}
		}
	}
	return out
}
