package main

// Interface counters of VPP's ports for SNMP and the metrics endpoint. Under
// "dataplane vpp" the kernel only sees what VPP punts to a port's mirror, so the
// counters come from VPP itself: "show interface" through the VPP control path
// (vppctl). VPP's binary API has no interface counters (they live in the stats
// segment), hence the text.

import (
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

// vppIfCounters are the counters "show interface" prints for one interface.
type vppIfCounters struct {
	RxPackets, RxBytes, TxPackets, TxBytes, Drops, RxErrors, TxErrors uint64
}

var vppCounterRE = regexp.MustCompile(`(rx packets|rx bytes|tx packets|tx bytes|drops|rx-error|tx-error)\s+(\d+)\s*$`)

// parseVPPInterfaces reads "show interface" output, by VPP interface name.
func parseVPPInterfaces(text string) map[string]vppIfCounters {
	out := map[string]vppIfCounters{}
	name := ""
	for _, line := range strings.Split(text, "\n") {
		if line == "" {
			continue
		}
		if line[0] != ' ' && line[0] != '\t' {
			f := strings.Fields(line)
			if len(f) < 2 || f[0] == "Name" {
				name = ""
				continue
			}
			name = f[0]
			out[name] = vppIfCounters{}
		}
		if name == "" {
			continue
		}
		m := vppCounterRE.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		n, _ := strconv.ParseUint(m[2], 10, 64)
		c := out[name]
		switch m[1] {
		case "rx packets":
			c.RxPackets = n
		case "rx bytes":
			c.RxBytes = n
		case "tx packets":
			c.TxPackets = n
		case "tx bytes":
			c.TxBytes = n
		case "drops":
			c.Drops = n
		case "rx-error":
			c.RxErrors = n
		case "tx-error":
			c.TxErrors = n
		}
		out[name] = c
	}
	return out
}

var vppCountersCache struct {
	sync.Mutex
	at  time.Time
	val map[string]vppIfCounters
}

// vppPortCounters are VPP's counters of the configured ports, by the port's
// (kernel mirror's) name; nil without VPP. Cached for five seconds.
func (r *Router) vppPortCounters() map[string]vppIfCounters {
	val, _ := r.vppPortCountersAt(5 * time.Second)
	return val
}

// vppPortCountersAt returns counters read at most maxAge ago, and when that was; older
// ones if VPP does not answer.
func (r *Router) vppPortCountersAt(maxAge time.Duration) (map[string]vppIfCounters, time.Time) {
	rt := r.vpp.Load()
	c := r.config()
	if rt == nil || c == nil || c.VPP == nil {
		return nil, time.Time{}
	}
	vppCountersCache.Lock()
	defer vppCountersCache.Unlock()
	if time.Since(vppCountersCache.at) < maxAge {
		return vppCountersCache.val, vppCountersCache.at
	}
	text, err := rt.cli("show interface")
	if err != nil {
		return vppCountersCache.val, vppCountersCache.at
	}
	byVPP := parseVPPInterfaces(text)
	out := map[string]vppIfCounters{}
	for _, p := range c.VPP.Ports {
		if v, ok := byVPP[p.vppName()]; ok {
			out[p.Name] = v
		}
	}
	vppCountersCache.at, vppCountersCache.val = time.Now(), out
	return out, vppCountersCache.at
}

// applyVPPCounters puts VPP's counters on the views of VPP ports.
func applyVPPCounters(views []ifaceView, vc map[string]vppIfCounters) {
	for i := range views {
		v := &views[i]
		c, ok := vc[v.Name]
		if !ok {
			continue
		}
		v.RxPackets, v.RxBytes, v.TxPackets, v.TxBytes = c.RxPackets, c.RxBytes, c.TxPackets, c.TxBytes
		v.RxDropped, v.RxErrors, v.TxErrors, v.RxMulticast = c.Drops, c.RxErrors, c.TxErrors, 0
	}
}
