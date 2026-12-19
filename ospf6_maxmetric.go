package main

// OSPFv3 stub router (RFC 6987): "max-metric router-lsa [on-startup SECONDS]"
// under "ipv6 router ospf" gives every link of the router LSAs the maximum
// metric, so traffic avoids the router while its prefixes stay reachable (in
// OSPFv3 prefixes live in intra-area-prefix LSAs, which keep their cost).

import (
	"strconv"
	"time"
)

// ospf6MaxMetric is the engine state, guarded by OSPF6.mu.
type ospf6MaxMetric struct {
	started time.Time
	on      bool
}

func (o *OSPF6) maxMetricWanted() bool {
	m := o.cfg.MaxMetric
	if m == nil {
		return false
	}
	if o.mm.started.IsZero() {
		o.mm.started = time.Now()
	}
	return m.Administrative || time.Since(o.mm.started) < time.Duration(m.OnStartup)*time.Second
}

// maxMetricTick re-originates the router LSAs when max-metric starts or ends.
func (o *OSPF6) maxMetricTick() {
	if on := o.maxMetricWanted(); on != o.mm.on {
		o.mm.on = on
		o.dirty = true
		o.log.Info("max-metric router-lsa", "active", on)
	}
}

func (o *OSPF6) maxMetricLinks(links []router6Link) []router6Link {
	o.mm.on = o.maxMetricWanted()
	if o.mm.on {
		for i := range links {
			links[i].Metric = ospfMaxLinkMetric
		}
	}
	return links
}

func ospf6MaxMetricGrammar() *cliNode {
	return kw("max-metric", "Set maximum metric",
		kw("router-lsa", "Maximum metric in self-originated router-LSAs",
			kw("on-startup", "Set maximum metric temporarily after reboot",
				param("<5-86400>", "Time, in seconds, router-LSAs are originated with max-metric").set(func(b *iosB, t []string) error {
					v, _ := strconv.Atoi(t[3])
					b.ospf6().MaxMetric = &OSPFMaxMetric{OnStartup: v}
					return nil
				}).key(2)),
		).set(func(b *iosB, _ []string) error {
			b.ospf6().MaxMetric = &OSPFMaxMetric{Administrative: true}
			return nil
		}).key(2))
}

func renderMaxMetric(w func(depth int, f string, a ...any), m *OSPFMaxMetric) {
	switch {
	case m == nil:
	case m.OnStartup > 0:
		w(1, "max-metric router-lsa on-startup %d", m.OnStartup)
	default:
		w(1, "max-metric router-lsa")
	}
}
