package main

// LDP-IGP synchronization (RFC 5443) for OSPFv2 (for IS-IS: isis_ldpsync.go): with "mpls ldp sync" under
// router ospf, a link on which LDP runs keeps the maximum metric (65535) in the
// router LSA until LDP is up across it, so traffic does not take a path whose
// labels are missing and gets dropped or sent unlabelled.
//
// LDP publishes, per LDP interface, whether it is synchronized: at least one
// link adjacency there, and an operational session with every peer it sees on
// the link. OSPF reads that snapshot on its one-second tick. Neither engine
// calls the other, so their locks never meet.

import (
	"fmt"
	"log/slog"
	"slices"
	"strconv"
	"sync/atomic"
	"time"
)

// ldpSyncState is LDP's snapshot: LDP interface -> synchronized. nil while LDP
// does not run, which turns synchronization off (as on IOS: no LDP, no wait).
var ldpSyncState atomic.Pointer[map[string]bool]

// ldpSyncConf is the global and per-interface synchronization configuration,
// set by the "ldp-igp-sync" unit, so that changing it restarts neither LDP nor OSPF.
type ldpSyncConf struct {
	off      map[string]bool // "no mpls ldp igp sync" on the interface
	holddown time.Duration   // 0: wait for LDP for ever
}

var ldpSyncCfg atomic.Pointer[ldpSyncConf]

func setLDPSyncConf(m *MPLSConfig) {
	c := &ldpSyncConf{off: map[string]bool{}}
	if m != nil {
		for _, n := range m.IGPSyncOff {
			c.off[n] = true
		}
		c.holddown = time.Duration(m.IGPSyncHolddown) * time.Millisecond
	}
	ldpSyncCfg.Store(c)
}

func ldpSyncSpec(c *Config) any {
	if c.MPLS == nil {
		return nil
	}
	return struct {
		Off  []string
		Hold int
	}{c.MPLS.IGPSyncOff, c.MPLS.IGPSyncHolddown}
}

// publishSync stores the synchronization of every LDP interface. l.mu is held.
func (l *LDP) publishSync() {
	st := map[string]bool{}
	for _, name := range l.cfg.Interfaces {
		n, ok := 0, true
		for k := range l.adjs {
			if k.iface != name {
				continue
			}
			n++
			if s := l.sessions[k.peer]; s == nil || s.state != "operational" {
				ok = false
			}
		}
		st[name] = n > 0 && ok
	}
	ldpSyncState.Store(&st)
}

// ospfLDPSync is an IGP instance's side, guarded by its lock.
type ospfLDPSync struct {
	since map[string]time.Time // when the interface started waiting for LDP
	max   map[string]bool      // interfaces advertised with the maximum metric
}

// ldpSyncWanted says, for one interface, whether it must carry the maximum
// metric now and what show prints for it ("" when synchronization is off there).
func (o *OSPF) ldpSyncWanted(i *ospfIface, now time.Time) (bool, string) {
	if !o.cfg.LDPSync || i.passive || i.virt != nil {
		return false, ""
	}
	return o.ldps.wanted(i.ifc.Name, now)
}

// wanted is ldpSyncWanted for the interface name of any IGP.
func (d *ospfLDPSync) wanted(name string, now time.Time) (bool, string) {
	sp := ldpSyncState.Load()
	if sp == nil {
		return false, ""
	}
	synced, ldp := (*sp)[name]
	if !ldp {
		return false, ""
	}
	conf := ldpSyncCfg.Load()
	if conf != nil && conf.off[name] {
		return false, "LDP-IGP sync disabled on this interface"
	}
	if synced {
		delete(d.since, name)
		return false, "LDP-IGP sync achieved"
	}
	if d.since == nil {
		d.since = map[string]time.Time{}
	}
	t, ok := d.since[name]
	if !ok {
		t = now
		d.since[name] = t
	}
	if conf != nil && conf.holddown > 0 && now.Sub(t) >= conf.holddown {
		return false, "LDP-IGP sync not achieved, holddown expired: normal metric"
	}
	return true, "LDP-IGP sync not achieved: maximum metric"
}

// ldpSyncTick re-originates the router LSAs when an interface's metric changes.
func (o *OSPF) ldpSyncTick(now time.Time) {
	max := map[string]bool{}
	for _, i := range o.ifaces {
		if on, _ := o.ldpSyncWanted(i, now); on {
			max[i.ifc.Name] = true
		}
	}
	if o.ldps.change(max, o.log) {
		o.dirty = true
	}
}

// change takes over the set of waiting interfaces and reports whether it is another one.
func (d *ospfLDPSync) change(max map[string]bool, log *slog.Logger) bool {
	if mapsEqualBool(max, d.max) {
		return false
	}
	for n := range max {
		if !d.max[n] {
			log.Info("LDP not synchronized: advertising the maximum metric", "interface", n)
		}
	}
	for n := range d.max {
		if !max[n] {
			log.Info("LDP synchronized: advertising the configured metric", "interface", n)
		}
	}
	d.max = max
	return true
}

func mapsEqualBool(a, b map[string]bool) bool {
	for k, v := range a {
		if b[k] != v {
			return false
		}
	}
	return len(a) == len(b)
}

// ldpSyncLinks gives the transit and point-to-point links of every waiting
// interface the maximum metric; their stub links keep their cost (RFC 5443).
func (o *OSPF) ldpSyncLinks(a *ospfArea, links []routerLink) []routerLink {
	for _, i := range a.ifaces {
		if !o.ldps.max[i.ifc.Name] {
			continue
		}
		addr := addrToU32(i.ifc.Addr)
		for k := range links {
			if links[k].Type != linkStub && links[k].Type != linkVirtual && links[k].Data == addr {
				links[k].Metric = ospfMaxLinkMetric
			}
		}
	}
	return links
}

// ---- grammar

// ldpIGPSyncGlobal is "mpls ldp igp sync holddown MS".
func ldpIGPSyncGlobal() *cliNode {
	return kw("igp", "LDP-IGP interaction", kw("sync", "LDP-IGP synchronization",
		kw("holddown", "How long the IGP waits for LDP before using the normal metric",
			param("<1-2147483647>", "Milliseconds").set(func(b *iosB, t []string) error {
				v, err := strconv.Atoi(t[5])
				if err != nil || v < 1 {
					return fmt.Errorf("holddown: 1-2147483647 milliseconds")
				}
				b.mpls().IGPSyncHolddown = v
				return nil
			}))))
}

// ldpIGPSyncInterface is "no mpls ldp igp sync" in interface mode; the positive
// form is the default and clears it.
func ldpIGPSyncInterface() *cliNode {
	return kw("ldp", "LDP on this interface", kw("igp", "LDP-IGP interaction",
		kw("sync", "LDP-IGP synchronization (on by default where the IGP asks for it)").negatable().set(func(b *iosB, t []string) error {
			name, _ := ifRef(b.iface)
			m := b.mpls()
			m.IGPSyncOff = slices.DeleteFunc(m.IGPSyncOff, func(s string) bool { return s == name })
			if t[0] == "no" {
				m.IGPSyncOff = append(m.IGPSyncOff, name)
			}
			return nil
		})))
}

// ospfLDPSyncNode is "mpls ldp sync" under router ospf.
func ospfLDPSyncNode() *cliNode {
	return kw("mpls", "MPLS interaction", kw("ldp", "LDP", kw("sync", "Advertise the maximum metric on a link until LDP is up across it").set(func(b *iosB, _ []string) error {
		b.ospf().LDPSync = true
		return nil
	})))
}

func (m *MPLSConfig) validateIGPSync() error {
	if m.IGPSyncHolddown < 0 {
		return fmt.Errorf("mpls ldp igp sync holddown must be positive")
	}
	return nil
}
