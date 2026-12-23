package main

// The runtime of outside NAT: the translators on the outside interfaces, the dynamic
// translations, and the host routes of "add-route".
//
// Dynamic translations work as one-to-one pools do (nat_pool11.go): a host that the
// access list permits and that has no address is put in a request set by nftables and
// its packet dropped; the router gives it the lowest free address of the pool, and
// the retransmission is translated. A translation without connections is released after
// "ip nat translation timeout" (24 hours by default) or by "clear ip nat translation".
// They live in the router: a reload of the ruleset does not lose them.

import (
	"fmt"
	"log/slog"
	"net/netip"
	"os/exec"
	"slices"
	"strings"
	"sync"
	"time"
)

type natOutBinding struct {
	og, ol netip.Addr
	last   time.Time // when a connection was last seen
}

type natOutPool struct {
	natOutList
	table  string
	bind   map[netip.Addr]*natOutBinding // by outside global address
	misses uint64
}

// natOutBackend is the kernel side; tests replace it.
type natOutBackend interface {
	// load replaces the translators; maps[i] has the addresses of ctxs[i]
	load(ctxs []natOutCtx, maps []*natOutMapper) error
	// set adds or removes one address in both directions
	set(table string, og, ol netip.Addr, on bool) error
	// attach puts the translators on interfaces that appeared
	attach()
}

type natOutside struct {
	mu      sync.Mutex
	backend natOutBackend
	ctxs    []natOutCtx
	pools   map[string]*natOutPool // by pool name
	timeout time.Duration
	stop    chan struct{}
	poke    map[string]func() // table -> its static route manager looks again
}

var natOut = &natOutside{pools: map[string]*natOutPool{}, poke: map[string]func(){}, backend: newNATOutBackend()}

// The kernel side of the request sets, replaced by tests.
var (
	natOutWant = func(id int) ([]netip.Addr, error) {
		out, err := exec.Command("nft", "-j", "list", "set", "ip", "bgprouter_nat", natOutWantSet(id)).Output()
		if err != nil {
			return nil, err
		}
		return parseNatWant(out), nil
	}
	natOutNft = runNft
)

// natOutSpec is what the nat-outside unit is built from.
type natOutSpec struct {
	Ctxs    []natOutCtx
	Timeout time.Duration
}

func natOutUnitSpec(c *Config) any {
	if c.Firewall == nil {
		return nil
	}
	if c.Firewall.natVRFs == nil {
		bindNATVRFs(c)
	}
	ctxs, err := c.Firewall.natOutCtxs()
	if err != nil || len(ctxs) == 0 {
		return nil
	}
	return natOutSpec{ctxs, natIdleTimeout(c)}
}

// natIdleTimeout is how long a dynamic one-to-one translation outlives its connections.
func natIdleTimeout(c *Config) time.Duration {
	if ct := c.Conntrack; ct != nil && ct.Timeout > 0 {
		return time.Duration(ct.Timeout) * time.Second
	}
	return 24 * time.Hour
}

// sync makes the kernel translate what spec says (nothing for a zero spec). Pools that
// stay as they are keep their translations.
func (n *natOutside) sync(spec natOutSpec) error {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.stop != nil {
		close(n.stop)
		n.stop = nil
	}
	pools := map[string]*natOutPool{}
	var maps []*natOutMapper
	for _, x := range spec.Ctxs {
		m := newNATOutMapper(x)
		for _, l := range x.Lists {
			np := n.pools[l.Pool]
			if np == nil || np.table != x.Table || !slices.Equal(np.Addrs, l.Addrs) || np.List != l.List {
				np = &natOutPool{bind: map[netip.Addr]*natOutBinding{}}
			}
			np.natOutList, np.table = l, x.Table
			for og, b := range np.bind {
				if x.taken(og, b.ol) { // a static statement has one of them now
					delete(np.bind, og)
					continue
				}
				m.set(og, b.ol, 0, 0, 0)
			}
			pools[l.Pool] = np
		}
		maps = append(maps, m)
	}
	n.ctxs, n.pools, n.timeout = spec.Ctxs, pools, spec.Timeout
	err := n.backend.load(spec.Ctxs, maps)
	if len(spec.Ctxs) > 0 {
		n.stop = make(chan struct{})
		go n.run(n.stop)
	}
	n.pokeRoutes()
	return err
}

// taken: a static statement for all of a host uses the global or the local address.
func (x natOutCtx) taken(og, ol netip.Addr) bool {
	return slices.ContainsFunc(x.Rules, func(r natOutRule) bool {
		return r.OL.Contains(ol) || r.Proto == 0 && r.OG.Contains(og)
	})
}

func (n *natOutside) run(stop chan struct{}) {
	t := time.NewTicker(250 * time.Millisecond)
	defer t.Stop()
	for i := 1; ; i++ {
		select {
		case <-stop:
			return
		case <-t.C:
		}
		n.serve()
		if i%8 == 0 {
			n.mu.Lock()
			if n.stop == stop {
				n.backend.attach()
			}
			n.mu.Unlock()
		}
		if i%40 == 0 {
			n.expire(false, nil)
		}
	}
}

// serve gives the hosts in the request sets an address.
func (n *natOutside) serve() {
	n.mu.Lock()
	var pools []*natOutPool
	for _, name := range sortedKeys(n.pools) {
		pools = append(pools, n.pools[name])
	}
	n.mu.Unlock()
	for _, np := range pools {
		hosts, err := natOutWant(np.ID)
		if err != nil || len(hosts) == 0 {
			continue
		}
		var b strings.Builder
		n.mu.Lock()
		if n.pools[np.Pool] != np {
			n.mu.Unlock()
			continue
		}
		for _, og := range hosts {
			fmt.Fprintf(&b, "delete element ip bgprouter_nat %s { %s }\n", natOutWantSet(np.ID), og)
			if np.bind[og] != nil {
				continue
			}
			ol, ok := n.free(np)
			if !ok {
				np.misses++
				slog.Debug("nat: outside pool exhausted", "pool", np.Pool, "outside", og)
				continue
			}
			if err := n.backend.set(np.table, og, ol, true); err != nil {
				slog.Warn("nat: outside translation not installed", "outside_global", og, "err", err)
				continue
			}
			np.bind[og] = &natOutBinding{og, ol, natPoolNow()}
			slog.Info("nat: outside translation", "outside_global", og, "outside_local", ol, "pool", np.Pool)
		}
		if np.AddRoute {
			n.pokeRoutes()
		}
		n.mu.Unlock()
		if err := natOutNft(b.String()); err != nil { // the elements expire by themselves too
			slog.Debug("nat: outside requests", "err", err)
		}
	}
}

// free is the lowest address of the pool that stands for no host.
func (n *natOutside) free(np *natOutPool) (netip.Addr, bool) {
	used := map[netip.Addr]bool{}
	for _, b := range np.bind {
		used[b.ol] = true
	}
	for _, a := range np.Addrs {
		if used[a] || slices.ContainsFunc(n.ctxs, func(x natOutCtx) bool { return x.Table == np.table && x.taken(netip.Addr{}, a) }) {
			continue
		}
		return a, true
	}
	return netip.Addr{}, false
}

// expire releases the translations without connections for the timeout; with force at
// once. which chooses among them, by the statement's VRF too (nil: all). It returns
// how many.
func (n *natOutside) expire(force bool, which func(vrf string, b *natOutBinding) bool) int {
	n.mu.Lock()
	idle := true
	for _, np := range n.pools {
		idle = idle && len(np.bind) == 0
	}
	n.mu.Unlock()
	if idle {
		return 0
	}
	es, err := ctDumpFn("ipv4")
	for i := 0; err != nil && i < 3; i++ { // a dump right after deletions can be interrupted
		time.Sleep(100 * time.Millisecond)
		es, err = ctDumpFn("ipv4")
	}
	if err != nil {
		slog.Warn("nat: outside pools: cannot read conntrack, translations kept", "err", err)
		return 0
	}
	used := map[netip.Addr]bool{}
	for i := range es {
		for _, a := range []netip.Addr{es[i].Original.Src, es[i].Original.Dst, es[i].Reply.Src, es[i].Reply.Dst} {
			used[a] = true
		}
	}
	now, released := natPoolNow(), 0
	n.mu.Lock()
	defer n.mu.Unlock()
	for _, np := range n.pools {
		for og, b := range np.bind {
			if used[b.ol] {
				b.last = now
				continue
			}
			if which != nil && !which(np.VRF, b) || !force && now.Sub(b.last) < n.timeout {
				continue
			}
			if err := n.backend.set(np.table, og, b.ol, false); err != nil {
				slog.Debug("nat: outside release", "err", err)
			}
			slog.Info("nat: outside translation released", "outside_global", og, "outside_local", b.ol)
			delete(np.bind, og)
			released++
		}
	}
	if released > 0 {
		n.pokeRoutes()
	}
	return released
}

// bindings are a pool's dynamic translations, by local address.
func (n *natOutside) bindings(pool string) []natOutBinding {
	n.mu.Lock()
	defer n.mu.Unlock()
	var out []natOutBinding
	if np := n.pools[pool]; np != nil {
		for _, b := range np.bind {
			out = append(out, *b)
		}
	}
	slices.SortFunc(out, func(a, b natOutBinding) int { return a.ol.Compare(b.ol) })
	return out
}

func (n *natOutside) stats(pools []NATPoolStats) {
	for i := range pools {
		p := &pools[i]
		n.mu.Lock()
		np := n.pools[p.Name]
		if np != nil {
			p.Misses = np.misses
		}
		n.mu.Unlock()
		if np == nil {
			continue
		}
		p.Type = "outside"
		for _, b := range n.bindings(p.Name) {
			p.Bindings = append(p.Bindings, NATBinding{Outside: b.og.String(), Local: b.ol.String(), Idle: int(natPoolNow().Sub(b.last).Seconds())})
		}
		p.Allocated = len(p.Bindings)
		p.InUse = p.Allocated
	}
}

// ---------------------------------------------------------------- add-route

// routes are the host routes of the statements with add-route in a table: to the local
// address by way of the global one, as if they were static routes.
func (n *natOutside) routes(vrf string) []StaticRoute {
	n.mu.Lock()
	defer n.mu.Unlock()
	var out []StaticRoute
	add := func(table, stmtVRF string, og, ol netip.Addr) {
		if stmtVRF != vrf {
			return
		}
		sr := StaticRoute{Prefix: ol.String() + "/32", NextHop: og.String(), Name: "nat-outside"}
		if table != vrf {
			sr.NextHopVRF = "default"
		}
		if !slices.Contains(out, sr) {
			out = append(out, sr)
		}
	}
	for _, x := range n.ctxs {
		for _, r := range x.Rules {
			if r.AddRoute {
				add(x.Table, r.VRF, r.OG.Addr(), r.OL.Addr())
			}
		}
	}
	for _, name := range sortedKeys(n.pools) {
		if np := n.pools[name]; np.AddRoute {
			for _, og := range sortedAddrs(np.bind) {
				add(np.table, np.VRF, og, np.bind[og].ol)
			}
		}
	}
	return out
}

func sortedAddrs[V any](m map[netip.Addr]V) []netip.Addr {
	out := make([]netip.Addr, 0, len(m))
	for a := range m {
		out = append(out, a)
	}
	slices.SortFunc(out, netip.Addr.Compare)
	return out
}

// watch registers a table's static route manager.
func (n *natOutside) watch(vrf string, poke func()) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.poke[vrf] = poke
}

// pokeRoutes makes the managers look at the routes again. n.mu is held.
func (n *natOutside) pokeRoutes() {
	for _, f := range n.poke {
		f()
	}
}
