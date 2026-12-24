package main

// The engine of carrier-grade NAT (cgnat.go): keeps the kernel's table, follows the
// connections, serves subscribers that ask for a block, saves the state, and the unit.

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"time"
)

var cgnStateFile = "/var/lib/bgprouter/cgnat.json"

// cgnBackend is the kernel side; tests replace it.
type cgnBackend interface {
	// objects lists what is in the table, nothing when there is no table
	objects() ([]nftObject, error)
	load(script string) error
	elements(ops []nftSetOp) error
	// asking are the subscribers in a request set
	asking(set string) ([]uint32, error)
	dump() ([]CTEntry, error)
}

// cgnConnKey names a connection. The kernel's id alone is a 32-bit hash.
type cgnConnKey struct {
	id    uint32
	port  uint16 // the outside port
	iport uint16
}

type cgnConn struct {
	pool  *cgnPool
	sub   *cgnSub
	block *cgnBlock
	port  uint16
	zone  uint16
	proto uint8
	log   *cgnEvent // the session, when its end has to be logged
}

type cgnEngine struct {
	mu      sync.Mutex
	backend cgnBackend
	plan    *cgnPlan
	pools   map[string]*cgnPool
	byAddr  map[uint32]*cgnPool
	det     map[uint32]bool // addresses of deterministic pools
	conns   map[cgnConnKey]cgnConn
	// while a listing of the table is under way: what began and ended meanwhile
	began, ended map[cgnConnKey]bool

	gen uint64 // changes when the pools are made anew: reservations of ports are gone (portmap_cgn.go)

	zoneConns map[uint16]int
	zoneFull  map[uint16]bool // what the kernel's sets say
	refill    bool            // the maps have to be written from nothing
	loaded    bool            // the state file was read
	quiet     bool            // connections found now are not new: no session log
	quietSync bool            // the same for those the next listing finds
	filled    map[string]bool // deterministic maps written by this process
	changed   bool            // the state differs from the file
	savedAt   time.Time
	expiredAt time.Time
	syncedAt  time.Time

	events, lost, foreign uint64
	kernelErr             string

	logger *cgnLogger
	stops  []func()
	now    func() time.Time
}

func newCGNEngine(b cgnBackend) *cgnEngine {
	g := &cgnEngine{backend: b, now: time.Now, plan: &cgnPlan{}}
	g.logger = newCGNLogger()
	g.reset()
	return g
}

func (g *cgnEngine) reset() {
	g.gen++
	g.pools, g.byAddr, g.det = map[string]*cgnPool{}, map[uint32]*cgnPool{}, map[uint32]bool{}
	g.conns, g.zoneConns, g.zoneFull = map[cgnConnKey]cgnConn{}, map[uint16]int{}, map[uint16]bool{}
}

func (g *cgnEngine) sessions() bool { return g.plan.Syslog || len(g.plan.Exports) > 0 }

func (g *cgnEngine) note(e cgnEvent) {
	g.changed = true
	g.logger.put(e)
}

func ip4Key(ip uint32) []byte { return binary.BigEndian.AppendUint32(nil, ip) }

func (v *cgnView) mapName(blocks bool) string {
	if v.Det == nil && !blocks {
		return "p_" + v.ID
	}
	return "m_" + v.ID
}

// configure moves to a plan. Subscribers keep their address and blocks as far as the new
// plan has them.
func (g *cgnEngine) configure(plan *cgnPlan) error {
	if plan == nil {
		plan = &cgnPlan{}
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	now := g.now()
	old := g.plan
	rebuild := !g.loaded || !reflect.DeepEqual(old.Pools, plan.Pools) || !reflect.DeepEqual(old.Views, plan.Views) || !reflect.DeepEqual(old.ZoneLimits, plan.ZoneLimits)
	var state cgnState
	if rebuild {
		state = g.snapshot(now)
	}
	g.plan = plan
	if g.sessions() { // else it is told below, after what the change releases
		g.logger.configure(plan)
	}
	if rebuild {
		if err := g.rebuild(state, now); err != nil {
			slog.Warn("cgnat: cannot read the connection table; blocks of running connections may be unknown for up to two minutes", "err", err)
		}
	} else if g.sessions() {
		g.syncedAt = time.Time{} // connections nobody needed so far
		g.quietSync = true
	}
	g.logger.configure(plan)
	return g.loadTable(now)
}

// rebuild makes the pools of the plan and puts in them the subscribers of before and
// those the connection table shows.
func (g *cgnEngine) rebuild(state cgnState, now time.Time) error {
	if !g.loaded {
		g.loaded = true
		switch s, err := loadCGNState(cgnStateFile); {
		case err == nil:
			state = s
		case !errors.Is(err, fs.ErrNotExist):
			slog.Warn("cgnat: the saved port blocks cannot be used", "file", cgnStateFile, "err", err)
		}
	}
	g.reset()
	for _, pp := range g.plan.Pools {
		p := newCGNPool(pp, g.note)
		g.pools[pp.Name] = p
		for _, a := range pp.Addrs {
			g.byAddr[addrToU32(a)] = p
		}
	}
	zones := map[string]uint16{}
	for _, v := range g.plan.Views {
		zones[v.VRF] = v.Zone
		if v.Det != nil {
			for _, a := range v.Det.Outs {
				g.det[addrToU32(a)] = true
			}
		}
	}
	for _, s := range state.Subscribers {
		p, zone, known := g.pools[s.Pool], uint16(0), false
		if zone, known = zones[s.VRF]; p != nil && known {
			k := cgnKey{zone, addrToU32(s.Inside)}
			if len(s.Blocks) == 0 && p.per > 0 { // only the address it had
				if a, ok := p.index[addrToU32(s.Address)]; ok && len(p.last) < cgnLastMax {
					p.last[k] = a
				}
			} else {
				p.restore(k, s.Address, s.Blocks, now)
			}
		}
		for _, b := range s.Blocks {
			if p != nil && known && b.Size == p.plan.Size {
				if a, ok := p.index[addrToU32(b.Global)]; ok {
					if x := p.blockAt(a, uint16(b.First)); x != nil && x.sub != nil && x.sub.key == (cgnKey{zone, addrToU32(s.Inside)}) {
						continue
					}
				}
			}
			g.note(cgnEvent{Kind: "block-free", Time: now, Zone: zone, Inside: s.Inside, Global: b.Global, Lo: b.First, Hi: b.First + b.Size - 1, Pool: s.Pool})
		}
	}
	if g.plan.empty() {
		return nil
	}
	es, err := g.backend.dump()
	if err != nil {
		return err
	}
	// a block of the new layout may have connections of several subscribers of the old one
	owner := map[*cgnBlock]cgnKey{}
	for i := range es {
		il, ig, _, ok := es[i].natAddrs()
		if !ok || !il.Addr().Is4() {
			continue
		}
		if p := g.byAddr[addrToU32(ig.Addr())]; p != nil && p.per > 0 {
			k := cgnKey{es[i].zoneID(), addrToU32(il.Addr())}
			if b := p.blockAt(p.index[addrToU32(ig.Addr())], ig.Port()); b != nil && b.sub == nil {
				if o, had := owner[b]; had && o != k {
					p.share(b)
				}
				owner[b] = k
			}
		}
	}
	g.quiet = true
	for i := range es {
		g.open(&es[i], now)
	}
	g.quiet = false
	g.syncedAt = now
	return nil
}

// loadTable brings the kernel's table in line with the plan. Maps that are there already
// stay, with the endpoint-independent mappings and connection counts in them.
func (g *cgnEngine) loadTable(now time.Time) error {
	p := g.plan
	objs, err := g.backend.objects()
	if err != nil {
		return err
	}
	if p.Rules == "" {
		if objs == nil {
			return nil
		}
		return g.backend.load("table ip " + cgnTable + " {}\ndelete table ip " + cgnTable + "\n")
	}
	have := map[string]bool{}
	for _, o := range objs {
		have[o.Kind+" "+o.Name] = true
	}
	var b strings.Builder
	fmt.Fprintf(&b, "table ip %s {\n", cgnTable)
	fresh := map[string]bool{}
	for _, s := range p.Sets {
		if !have[s.Kind+" "+s.Name] {
			fresh[s.Name] = true
			fmt.Fprintf(&b, "  %s %s { %s }\n", s.Kind, s.Name, s.Decl)
		}
	}
	b.WriteString("}\n")
	if len(fresh) > 0 || objs == nil {
		if err := g.backend.load(b.String()); err != nil {
			return fmt.Errorf("cgnat: %w", err)
		}
	}
	// the maps are filled before a rule reads them
	if err := g.fill(func(v *cgnView) bool { return v.Det == nil || fresh[v.mapName(true)] || !g.filled[v.ID] }, now); err != nil {
		return fmt.Errorf("cgnat: %w", err)
	}
	drop, err := emptyTable("ip", cgnTable, objs, func(name string) bool {
		return slices.ContainsFunc(p.Sets, func(s cgnSet) bool { return s.Name == name })
	})
	if err != nil {
		return fmt.Errorf("cgnat: %w", err)
	}
	if objs == nil {
		drop = ""
	}
	if err := g.backend.load(drop + "table ip " + cgnTable + " {\n" + p.Rules + "}\n"); err != nil {
		return fmt.Errorf("cgnat: %w", err)
	}
	g.kernelErr = ""
	return nil
}

// fill writes the chosen maps from nothing.
func (g *cgnEngine) fill(which func(v *cgnView) bool, now time.Time) error {
	var ops []nftSetOp
	for i := range g.plan.Views {
		v := &g.plan.Views[i]
		if !which(v) {
			continue
		}
		op := nftSetOp{Family: "ip", Table: cgnTable, Set: v.mapName(true), Flush: true}
		if v.Det != nil {
			first := addrToU32(v.Det.In.Addr())
			for n := range v.Det.Hosts() {
				in := u32Addr(first + uint32(n))
				a, lo, hi, _ := v.Det.Outside(in)
				op.AddKeys = append(op.AddKeys, nftKV{ip4Key(first + uint32(n)), cgnRangeData(a, lo, hi)})
			}
			ops = append(ops, op)
			continue
		}
		p := g.pools[v.Pool]
		op.Set = v.mapName(p.per > 0)
		for k, s := range p.subs {
			if k.zone != v.Zone {
				continue
			}
			s.written = ""
			if d := p.value(s); d != nil {
				op.AddKeys = append(op.AddKeys, nftKV{ip4Key(k.ip), d})
				s.written, s.writtenAt = string(d), now
			}
			delete(p.dirty, s)
		}
		p.gone = slices.DeleteFunc(p.gone, func(k cgnKey) bool { return k.zone == v.Zone })
		ops = append(ops, op)
	}
	for _, l := range g.plan.ZoneLimits {
		op := nftSetOp{Family: "ip", Table: cgnTable, Set: fmt.Sprintf("full_%d", l.Zone), Flush: true}
		if g.zoneFull[l.Zone] = g.zoneConns[l.Zone] >= l.Max; g.zoneFull[l.Zone] {
			op.Add = []ipSpan{{ip128{}, ipLast(false)}}
		}
		ops = append(ops, op)
	}
	if err := g.backend.elements(ops); err != nil {
		return err
	}
	g.filled = map[string]bool{}
	for _, v := range g.plan.Views {
		g.filled[v.ID] = true
	}
	return nil
}

// flush tells the kernel what changed.
func (g *cgnEngine) flush(now time.Time) {
	if g.refill {
		if err := g.fill(func(*cgnView) bool { return true }, now); err != nil {
			g.kernelErr = err.Error()
			return // the next tick tries again
		}
		slog.Info("cgnat: the kernel's maps are written again")
		g.refill, g.kernelErr = false, ""
		return
	}
	var ops []nftSetOp
	for i := range g.plan.Views {
		v := &g.plan.Views[i]
		p := g.pools[v.Pool]
		if v.Det != nil || p == nil || len(p.dirty)+len(p.gone) == 0 {
			continue
		}
		op := nftSetOp{Family: "ip", Table: cgnTable, Set: v.mapName(p.per > 0)}
		p.gone = slices.DeleteFunc(p.gone, func(k cgnKey) bool {
			if k.zone != v.Zone {
				return false
			}
			op.DelKeys = append(op.DelKeys, nftKV{Key: ip4Key(k.ip)})
			return true
		})
		for s := range p.dirty {
			if s.key.zone != v.Zone {
				continue
			}
			delete(p.dirty, s)
			d := p.value(s)
			if string(d) == s.written {
				continue
			}
			if s.written != "" && !slices.ContainsFunc(op.DelKeys, func(x nftKV) bool { return binary.BigEndian.Uint32(x.Key) == s.key.ip }) {
				op.DelKeys = append(op.DelKeys, nftKV{Key: ip4Key(s.key.ip)})
			}
			if d != nil {
				op.AddKeys = append(op.AddKeys, nftKV{ip4Key(s.key.ip), d})
			}
			s.written, s.writtenAt = string(d), now
		}
		if len(op.DelKeys)+len(op.AddKeys) > 0 {
			ops = append(ops, op)
		}
	}
	for _, l := range g.plan.ZoneLimits {
		full := g.zoneConns[l.Zone] >= l.Max
		if full == g.zoneFull[l.Zone] {
			continue
		}
		g.zoneFull[l.Zone] = full
		op := nftSetOp{Family: "ip", Table: cgnTable, Set: fmt.Sprintf("full_%d", l.Zone)}
		all := []ipSpan{{ip128{}, ipLast(false)}}
		if full {
			op.Add = all
			slog.Warn("cgnat: a VRF has all its translations", "vrf", l.VRF, "max", l.Max)
		} else {
			op.Del = all
		}
		ops = append(ops, op)
	}
	if len(ops) == 0 {
		return
	}
	if err := g.backend.elements(ops); err != nil {
		slog.Warn("cgnat: the kernel refused a change of its maps; writing them again", "err", err)
		g.kernelErr, g.refill = err.Error(), true
	}
}

// event is a conntrack event: a new connection, or one that ended.
func (g *cgnEngine) event(e *CTEntry, ended bool, now time.Time) {
	g.events++
	if ended {
		g.close(e, now)
	} else {
		g.open(e, now)
	}
}

func cgnKeyOf(e *CTEntry, il, ig netip.AddrPort) cgnConnKey {
	return cgnConnKey{e.ID, ig.Port(), il.Port()}
}

// open counts a connection, if it is not known.
func (g *cgnEngine) open(e *CTEntry, now time.Time) {
	il, ig, out, ok := e.natAddrs()
	if !ok || !il.Addr().Is4() || nat64Range.Contains(e.Original.Src) {
		return
	}
	key := cgnKeyOf(e, il, ig)
	if g.began != nil {
		g.began[key] = true
	}
	if _, known := g.conns[key]; known {
		return
	}
	zone, gip := e.zoneID(), addrToU32(ig.Addr())
	c := cgnConn{zone: zone, proto: uint8(e.ProtoNum), port: ig.Port()}
	need := false
	if p := g.byAddr[gip]; p != nil {
		c.pool = p
		c.sub, c.block = p.open(cgnKey{zone, addrToU32(il.Addr())}, p.index[gip], e.ProtoNum, ig.Port(), now)
		need = c.sub != nil || c.block != nil
		if c.block != nil && (c.sub == nil || c.block.sub != c.sub) {
			g.foreign++
		}
	}
	if g.sessions() && c.block == nil && !g.det[gip] {
		// not covered by a block's log line: the connection has its own
		c.log = &cgnEvent{Kind: "session", Time: now, Zone: zone, Inside: il.Addr(), Global: ig.Addr(), Proto: e.ProtoNum,
			InPort: il.Port(), GPort: ig.Port(), Outside: out}
		if !g.quiet {
			g.logger.put(*c.log)
		}
		need = true
	}
	for _, l := range g.plan.ZoneLimits {
		need = need || l.Zone == zone
	}
	if need {
		g.conns[key] = c
		g.zoneConns[zone]++
	}
}

func (g *cgnEngine) close(e *CTEntry, now time.Time) {
	il, ig, _, ok := e.natAddrs()
	if !ok || !il.Addr().Is4() {
		return
	}
	key := cgnKeyOf(e, il, ig)
	if g.ended != nil {
		g.ended[key] = true
	}
	g.forget(key, now)
}

func (g *cgnEngine) forget(key cgnConnKey, now time.Time) {
	c, known := g.conns[key]
	if !known {
		return
	}
	delete(g.conns, key)
	g.zoneConns[c.zone]--
	if c.pool != nil && (c.sub != nil || c.block != nil) {
		c.pool.close(c.sub, c.block, int(c.proto), c.port, now)
	}
	if c.log != nil {
		c.log.Kind, c.log.Time = "session-end", now
		g.logger.put(*c.log)
	}
}

// resync compares what is known with a listing of the connection table. Events can be
// lost, and connections from before the router listened end without one.
func (g *cgnEngine) resync() {
	g.mu.Lock()
	if g.plan.empty() {
		g.mu.Unlock()
		return
	}
	g.began, g.ended = map[cgnConnKey]bool{}, map[cgnConnKey]bool{}
	g.syncedAt = g.now()
	g.mu.Unlock()
	es, err := g.backend.dump()
	g.mu.Lock()
	defer g.mu.Unlock()
	began, ended := g.began, g.ended
	g.began, g.ended = nil, nil
	if err != nil {
		slog.Warn("cgnat: cannot read the connection table", "err", err)
		return
	}
	now := g.now()
	present := make(map[cgnConnKey]bool, len(es))
	g.quiet, g.quietSync = g.quietSync, false
	for i := range es {
		il, ig, _, ok := es[i].natAddrs()
		if !ok || !il.Addr().Is4() {
			continue
		}
		key := cgnKeyOf(&es[i], il, ig)
		present[key] = true
		if !ended[key] {
			g.open(&es[i], now)
		}
	}
	g.quiet = false
	for key := range g.conns {
		if !present[key] && !began[key] {
			g.lost++
			g.forget(key, now)
		}
	}
	g.flush(now)
}

// due makes the next tick compare with the connection table.
func (g *cgnEngine) due() {
	g.mu.Lock()
	g.syncedAt = time.Time{}
	g.mu.Unlock()
}

// serve gives the subscribers that asked a block.
func (g *cgnEngine) serve() {
	type ask struct {
		pool string
		zone uint16
		set  string
	}
	g.mu.Lock()
	var asks []ask
	for _, v := range g.plan.Views {
		if v.Det == nil {
			asks = append(asks, ask{v.Pool, v.Zone, "w_" + v.ID})
		}
	}
	g.mu.Unlock()
	for _, a := range asks {
		hosts, err := g.backend.asking(a.set)
		if err != nil || len(hosts) == 0 {
			continue // the table is being replaced: they ask again
		}
		g.mu.Lock()
		now := g.now()
		if p := g.pools[a.pool]; p != nil {
			for _, h := range hosts {
				k := cgnKey{a.zone, h}
				if s := p.subs[k]; s != nil && s.written != "" && now.Sub(s.writtenAt) > 3*time.Second {
					// it has one, and still asks: the kernel lost the element
					g.refill = true
				}
				p.assign(k, now)
			}
			g.flush(now)
		}
		g.mu.Unlock()
	}
}

// tick does what is due: once a second.
func (g *cgnEngine) tick() {
	g.mu.Lock()
	now := g.now()
	if now.Sub(g.expiredAt) >= 5*time.Second {
		g.expiredAt = now
		for _, p := range g.pools {
			p.expire(now, cgnHold)
		}
	}
	g.flush(now)
	due := now.Sub(g.syncedAt) >= 2*time.Minute
	save := g.changed && now.Sub(g.savedAt) >= 10*time.Second
	g.mu.Unlock()
	if due {
		g.resync()
	}
	if save {
		g.save()
	}
}

// ---------------------------------------------------------------- the state file

type cgnState struct {
	Saved       time.Time       `json:"saved"`
	Subscribers []cgnSavedOwner `json:"subscribers"`
}

type cgnSavedOwner struct {
	Pool    string          `json:"pool"`
	VRF     string          `json:"vrf,omitempty"`
	Inside  netip.Addr      `json:"inside"`
	Address netip.Addr      `json:"address"`
	Blocks  []cgnSavedBlock `json:"blocks,omitempty"` // none: the address it had before
}

func (g *cgnEngine) snapshot(now time.Time) cgnState {
	st := cgnState{Saved: now}
	vrfs := map[uint16]string{}
	for _, v := range g.plan.Views {
		vrfs[v.Zone] = v.VRF
	}
	for _, name := range sortedKeys(g.pools) {
		p := g.pools[name]
		for k, s := range p.subs {
			st.Subscribers = append(st.Subscribers, cgnSavedOwner{name, cgnZoneName(vrfs, g.plan.Zones, k.zone), k.addr(), p.plan.Addrs[s.addr], p.saved(s)})
		}
		if p.per > 0 {
			for k, a := range p.last {
				st.Subscribers = append(st.Subscribers, cgnSavedOwner{Pool: name, VRF: cgnZoneName(vrfs, g.plan.Zones, k.zone), Inside: k.addr(), Address: p.plan.Addrs[a]})
			}
		}
	}
	return st
}

func cgnZoneName(views, all map[uint16]string, z uint16) string {
	if n, ok := views[z]; ok {
		return n
	}
	return all[z]
}

func (g *cgnEngine) save() {
	g.mu.Lock()
	st := g.snapshot(g.now())
	g.changed, g.savedAt = false, st.Saved
	g.mu.Unlock()
	data, err := json.Marshal(st)
	if err == nil {
		_ = os.MkdirAll(filepath.Dir(cgnStateFile), 0o755) // a failure shows in the write
		err = atomicWriteFile(cgnStateFile, data, 0o600)
	}
	if err != nil {
		slog.Warn("cgnat: the port blocks cannot be saved", "file", cgnStateFile, "err", err)
	}
}

func loadCGNState(file string) (cgnState, error) {
	data, err := os.ReadFile(file)
	if err != nil {
		return cgnState{}, err
	}
	return decodeCGNState(data)
}

func decodeCGNState(data []byte) (st cgnState, err error) {
	defer recoverInput("cgnat state file", &err)
	if err := json.Unmarshal(data, &st); err != nil {
		return st, err
	}
	st.Subscribers = slices.DeleteFunc(st.Subscribers, func(s cgnSavedOwner) bool {
		return !s.Inside.Is4() || !s.Address.Is4() || slices.ContainsFunc(s.Blocks, func(b cgnSavedBlock) bool {
			return !b.Global.Is4() || b.First < cgnFirstPort || b.Size < 1 || b.First+b.Size > 65536 || b.Since.IsZero()
		})
	})
	return st, nil
}

// ---------------------------------------------------------------- the unit

var cgn = newCGNEngine(cgnKernel{})

type cgnSpec struct {
	Plan *cgnPlan
	Err  string
}

func cgnUnitSpec(c *Config) any {
	p, err := planCGN(c)
	s := cgnSpec{Plan: p}
	if err != nil {
		s.Err = err.Error()
	}
	return s
}

// cgnUnit is always there, so that a table of an earlier run is removed. When the router
// stops, the table stays: subscribers with a block go on.
func (r *Router) cgnUnit() *unit {
	u := &unit{name: "cgnat", class: classUpdate, deps: nil, spec: cgnUnitSpec,
		stop: func() { cgn.shutdown() }}
	u.start = func(c *Config) error {
		p, err := planCGN(c)
		if err != nil {
			return err
		}
		return cgn.apply(p, func(name string, run func(context.Context) error) func() { return r.super.start(r.ctx, name, run) })
	}
	u.update = func(_, c *Config) error { return u.start(c) }
	return u
}

// apply configures the engine and starts or stops its loops.
func (g *cgnEngine) apply(p *cgnPlan, launch func(string, func(context.Context) error) func()) error {
	if p.empty() && g.idle() {
		// nothing now and before: only a table of an earlier run may be there
		if _, err := exec.LookPath("nft"); err != nil {
			return nil
		}
	}
	unused := p.empty() && g.idle()
	if err := g.configure(p); err != nil {
		if !unused {
			return err
		}
		// nobody uses it: what an earlier run left must not keep the router from starting
		slog.Warn("cgnat: cannot look for the table of an earlier run", "err", err)
	}
	if p.empty() {
		g.stopLoops()
		_ = os.Remove(cgnStateFile)
		g.mu.Lock()
		g.loaded = false
		g.mu.Unlock()
		return nil
	}
	if g.stops == nil {
		g.stops = append(g.stops,
			launch("cgnat-log", g.logger.run),
			launch("cgnat-events", func(ctx context.Context) error { return runCGNEvents(ctx, g) }),
			launch("cgnat", g.run))
		slog.Info("carrier-grade NAT started", "pools", len(p.Pools), "views", len(p.Views))
	}
	return nil
}

func (g *cgnEngine) idle() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.plan.empty()
}

func (g *cgnEngine) stopLoops() {
	for i := len(g.stops) - 1; i >= 0; i-- {
		g.stops[i]()
	}
	g.stops = nil
}

// shutdown ends the loops when the router stops, and keeps the kernel's table.
func (g *cgnEngine) shutdown() {
	g.stopLoops()
	if !g.idle() {
		g.save()
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	g.plan, g.loaded = &cgnPlan{}, false
	g.reset()
}

func (g *cgnEngine) run(ctx context.Context) error {
	t := time.NewTicker(50 * time.Millisecond)
	defer t.Stop()
	for n := 1; ; n++ {
		select {
		case <-ctx.Done():
			return nil
		case <-t.C:
		}
		g.serve()
		if n%20 == 0 {
			g.tick()
		}
	}
}
