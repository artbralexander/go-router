package main

// Live upgrade: protocols that go on where they were (igp_live.go).
//
// RIP, RIPng, EIGRP and Babel have no graceful restart that their neighbors would take part
// in. So the old process hands over the state of each instance, and the new one continues
// with it: the same neighbors, sequence numbers and promises. The neighbors see one hello
// that comes a little late.
//
//   - handOver freezes the instance under its lock: from then on it neither sends nor takes
//     anything, so nothing that a neighbor was told is missing in what it returns. No
//     goodbye is sent.
//   - The new instance takes the state when it begins (liveState). The interfaces are there
//     at once, as they were; the scans and sockets, which answer later, find them. One that is
//     gone is closed like any other.
//   - Its routes are written again, and the kernel routes of the old process that are not
//     go once the interfaces have answered (liveState.over, done).
//
// State that cannot be read or does not fit the configuration is ignored: the instance starts
// like a new one, and the old routes forward for liveFreshWait meanwhile.

import (
	"encoding/json"
	"fmt"
	"log/slog"
	"runtime"
	"strings"
	"sync"
	"time"
)

const (
	liveSettle    = 5 * time.Second  // before routes that did not come back are deleted
	liveFreshWait = 30 * time.Second // the same when the instance had to start anew
	liveSettleMax = time.Minute      // whatever is still awaited
)

// liveState is what an instance takes over.
type liveState struct {
	key     string
	raw     json.RawMessage
	sweep   *igpSweep
	counted bool // BGP waits for it (igpRestartBegin)

	began time.Time
	fresh bool
	once  sync.Once
}

var liveStates struct {
	sync.Mutex
	m map[string]*liveState
}

func setLiveStates(m map[string]json.RawMessage) {
	liveStates.Lock()
	defer liveStates.Unlock()
	liveStates.m = map[string]*liveState{}
	for k, raw := range m {
		liveStates.m[k] = &liveState{key: k, raw: raw}
	}
}

// liveStatesPrepare reads which kernel routes the old instances left. It runs before this
// process writes any route.
func liveStatesPrepare(c *Config, kernel func(table uint32) func(proto string) ([]grKey, error), del func(proto string) func(grKey) error) {
	liveStates.Lock()
	defer liveStates.Unlock()
	for _, k := range sortedKeys(liveStates.m) {
		proto, vrf, _ := strings.Cut(k, " vrf ")
		table := uint32(rtTableMain)
		if vrf != "" {
			if c.vrfConf(vrf) == nil {
				continue // its table is gone with it
			}
			table = c.vrfTable(vrf)
		}
		ks, err := kernel(table)(proto)
		if err != nil {
			slog.Warn("live upgrade: cannot read the kernel routes", "proto", k, "err", err)
			continue
		}
		liveStates.m[k].sweep = newIGPSweep(proto, ks, del(proto))
	}
}

// takeLiveState hands a starting instance its predecessor's state, once; nil without one.
func takeLiveState(key string) *liveState {
	liveStates.Lock()
	defer liveStates.Unlock()
	l := liveStates.m[key]
	delete(liveStates.m, key)
	if l != nil {
		l.counted = true
		igpRestartBegin()
		time.AfterFunc(2*liveSettleMax, func() { l.done(nil) }) // whatever becomes of the instance
	}
	return l
}

// dvLiveState is takeLiveState for an instance of proto in a table. Without routes that the
// state looks after, whatever the kernel still has is from a process that crashed.
func dvLiveState(c *Config, proto, vrf string) *liveState {
	return dvLiveStateIn(c, proto, vrf, igpKernelRoutes, igpKernelDeleter)
}

func dvLiveStateIn(c *Config, proto, vrf string, kernel func(table uint32) func(proto string) ([]grKey, error), del func(proto string) func(grKey) error) *liveState {
	name, table := proto, uint32(rtTableMain)
	if vrf != "" {
		name, table = proto+" vrf "+vrf, c.vrfTable(vrf)
	}
	l := takeLiveState(name)
	if (l == nil || l.sweep == nil) && (c.InstallRoutes == nil || *c.InstallRoutes) {
		igpDropLeftovers(proto, table, kernel(table), del(proto))
	}
	return l
}

// igpDropLeftovers deletes the kernel routes that a process which crashed has left in a table.
// Nobody would ever withdraw those whose destination has gone meanwhile, and the others may lead
// back to a neighbor that has found another way since: the new process does not know them, so it
// could not tell its neighbors either.
func igpDropLeftovers(proto string, table uint32, kernel func(string) ([]grKey, error), del func(grKey) error) {
	ks, err := kernel(proto)
	if err != nil {
		if runtime.GOOS == "linux" {
			slog.Warn("routes of an earlier process not looked for", "proto", proto, "table", table, "err", err)
		}
		return
	}
	gone, failed := 0, 0
	for _, k := range ks {
		if del(k) != nil {
			failed++
		} else {
			gone++
		}
	}
	if gone+failed > 0 {
		slog.Info("removed the routes of an earlier process", "proto", proto, "table", table, "routes", gone, "failed", failed)
	}
}

// dropLiveStates ends what no instance has taken, once all have started: the protocol is no
// longer configured.
func dropLiveStates() {
	liveStates.Lock()
	m := liveStates.m
	liveStates.m = nil
	liveStates.Unlock()
	for _, k := range sortedKeys(m) {
		m[k].done(nil)
	}
}

// restore calls f with the state's text and reports whether the instance goes on with it.
// undo takes back what f may have done before it failed.
func (l *liveState) restore(now time.Time, log *slog.Logger, f func(raw []byte) error, undo func()) bool {
	if l == nil || !l.began.IsZero() {
		return false // a supervised restart begins from nothing
	}
	l.began = now
	err := error(nil)
	func() {
		defer recoverInput("live upgrade state", &err)
		err = f(l.raw)
	}()
	l.raw = nil
	if l.fresh = err != nil; l.fresh {
		log.Warn("live upgrade: starting anew", "reason", err)
		undo()
		return false
	}
	return true
}

// over tells whether the routes that did not come back can go. waiting: an interface has no
// socket yet.
func (l *liveState) over(now time.Time, waiting bool) bool {
	if l == nil || l.began.IsZero() {
		return false
	}
	d := now.Sub(l.began)
	return d >= liveSettleMax || l.fresh && d >= liveFreshWait || !l.fresh && !waiting && d >= liveSettle
}

// done deletes the old kernel routes that rib has not written again. It does not wait.
func (l *liveState) done(rib *MainRIB) {
	if l == nil {
		return
	}
	l.once.Do(func() {
		go func() {
			if rib != nil {
				rib.flushFIB()
			}
			if l.sweep != nil {
				swept, failed := l.sweep.run()
				slog.Info("live upgrade: routes confirmed", "proto", l.key, "stale_routes_deleted", swept, "not_deleted", failed)
			}
			if l.counted {
				igpRestartEnd()
			}
		}()
	})
}

// liveTime makes a time of the old process one of this: with now's monotonic clock, so that
// a later step of the system clock does not change it.
func liveTime(now, t time.Time) time.Time {
	if t.IsZero() {
		return t
	}
	return now.Add(t.Sub(now.Round(0)))
}

// liveUnit is the name of an instance's unit.
func liveUnit(proto, vrf string) string { return igpBootKey(proto, vrf) }

// statesHandOver freezes the instances and returns their state.
func (r *Router) statesHandOver() map[string]json.RawMessage {
	out := map[string]json.RawMessage{}
	put := func(proto, vrf string, f func() any) {
		v := f()
		if v == nil {
			return
		}
		b, err := json.Marshal(v)
		if err != nil {
			slog.Warn("live upgrade: the protocol will start anew", "proto", liveUnit(proto, vrf), "err", err)
			return
		}
		out[liveUnit(proto, vrf)] = b
	}
	each := func(vrf string, d dvIGP, babel *Babel) {
		if d.rip != nil {
			put("rip", vrf, d.rip.handOver)
		}
		if d.ripng != nil {
			put("ripng", vrf, d.ripng.handOver)
		}
		if d.eigrp != nil {
			put("eigrp", vrf, d.eigrp.handOver)
		}
		if d.eigrp6 != nil {
			put("eigrp6", vrf, d.eigrp6.handOver)
		}
		if babel != nil {
			put("babel", vrf, babel.handOver)
		}
	}
	each("", r.dvIGP, r.babel)
	for _, vrf := range sortedKeys(r.vrfIGPs) {
		h := r.vrfIGPs[vrf]
		each(vrf, h.dv, h.babel)
	}
	return out
}

// liveFit returns an error when the old instance was something else than the new one is.
func liveFit(what string, old, new any) error {
	if a, b := marshal(old), marshal(new); a != b {
		return fmt.Errorf("%s was %s and is %s", what, a, b)
	}
	return nil
}
