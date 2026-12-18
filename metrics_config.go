package main

// Monitoring area configuration glue: "ip http metrics" (metrics.go serves it)
// and the grammar and rendering hooks of the whole area.

import "fmt"

// MetricsConfig is "ip http metrics": the Prometheus text exposition at /metrics
// on the web listener, with its logins and access classes.
type MetricsConfig struct{}

func (c *Config) validateMetrics() error {
	if c.Metrics != nil && c.Web == nil {
		return fmt.Errorf("ip http metrics: needs the web listener (ip http server)")
	}
	return nil
}

func addMonitoringGrammar(g map[string]*cliNode) {
	addSNMPGrammar(g)
	addFlowGrammar(g)
	http := childNamed(childNamed(g[modeGlobal], "ip"), "http")
	http.children = append(http.children, kw("metrics", "Serve Prometheus metrics at /metrics (web logins and access class apply)").
		set(func(b *iosB, _ []string) error { b.c.Metrics = &MetricsConfig{}; return nil }))
}

func renderMonitoring(w func(depth int, f string, a ...any), sep func(), c *Config) {
	renderSNMP(w, c)
	if c.Metrics != nil {
		w(0, "ip http metrics")
	}
	if c.SNMP != nil || c.Metrics != nil {
		sep()
	}
	renderFlow(w, sep, c)
}
