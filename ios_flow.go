package main

// IOS grammar of flow export (flow_config.go), after IOS Flexible NetFlow:
// "flow record", "flow exporter", "flow monitor" and "ip|ipv6 flow monitor NAME
// input|output" under an interface.

import (
	"fmt"
	"slices"
	"sort"
	"strings"
)

const (
	modeFlowRecord   = "config-flow-record"
	modeFlowExporter = "config-flow-exporter"
	modeFlowMonitor  = "config-flow-monitor"
)

func init() {
	modePrompt[modeFlowRecord] = "config-flow-record"
	modePrompt[modeFlowExporter] = "config-flow-exporter"
	modePrompt[modeFlowMonitor] = "config-flow-monitor"
}

// iosMon is the parser state of the monitoring area.
type iosMon struct {
	record, exporter, monitor string // the flow record, exporter or monitor being configured
}

func (b *iosB) flow() *FlowConfig {
	if b.c.Flow == nil {
		b.c.Flow = &FlowConfig{}
	}
	return b.c.Flow
}

func (b *iosB) flowRecord() *FlowRecord {
	f := b.flow()
	for i := range f.Records {
		if f.Records[i].Name == b.mon.record {
			return &f.Records[i]
		}
	}
	f.Records = append(f.Records, FlowRecord{Name: b.mon.record})
	return &f.Records[len(f.Records)-1]
}

func (b *iosB) flowExporter() *FlowExporter {
	f := b.flow()
	if e := f.exporter(b.mon.exporter); e != nil {
		return e
	}
	f.Exporters = append(f.Exporters, FlowExporter{Name: b.mon.exporter})
	return &f.Exporters[len(f.Exporters)-1]
}

func (b *iosB) flowMonitor() *FlowMonitor {
	f := b.flow()
	if m := f.monitor(b.mon.monitor); m != nil {
		return m
	}
	f.Monitors = append(f.Monitors, FlowMonitor{Name: b.mon.monitor})
	return &f.Monitors[len(f.Monitors)-1]
}

// fieldTree builds the keyword tree of the fields a record may match or collect;
// apply receives the field's canonical name.
func fieldTree(match bool, apply func(b *iosB, field string) error) []*cliNode {
	help := map[string]string{
		"ipv4": "IPv4 fields", "ipv6": "IPv6 fields", "source": "Source address", "destination": "Destination address",
		"address": "Address", "protocol": "Protocol number", "transport": "Transport layer fields",
		"source-port": "Source port (ICMP: 0)", "destination-port": "Destination port (ICMP: type * 256 + code)",
		"interface": "Interface fields", "input": "Input interface (ifIndex)", "output": "Output interface (ifIndex)",
		"flow": "Flow fields", "direction": "Ingress (0) or egress (1) monitor", "counter": "Counters",
		"bytes": "Bytes", "packets": "Packets", "long": "64-bit counter", "timestamp": "Timestamps",
		"sys-uptime": "Milliseconds since the exporter started", "absolute": "Milliseconds since 1970",
		"first": "First packet", "last": "Last packet (when connection tracking ended the flow)",
	}
	var roots []*cliNode
	add := func(field string, words []string) {
		level := &roots
		for i, w := range words {
			var n *cliNode
			for _, c := range *level {
				if c.word == w {
					n = c
				}
			}
			if n == nil {
				n = kw(w, help[w])
				*level = append(*level, n)
			}
			if i == len(words)-1 {
				f := field
				n.set(func(b *iosB, _ []string) error { return apply(b, f) })
			}
			level = &n.children
		}
	}
	names := make([]string, 0, len(flowFields))
	for name := range flowFields {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		ff := flowFields[name]
		if match && !ff.match || !match && !ff.collect {
			continue
		}
		add(name, strings.Fields(name))
		// "counter bytes" is accepted for "counter bytes long": the counters are 64-bit
		if strings.HasSuffix(name, " long") {
			add(name, strings.Fields(strings.TrimSuffix(name, " long")))
		}
	}
	return roots
}

func addFlowGrammar(g map[string]*cliNode) {
	desc := func(set func(b *iosB, s string)) *cliNode {
		return kw("description", "Provide a description",
			param("LINE", "Description").set(func(b *iosB, t []string) error { set(b, t[1]); return nil }))
	}
	g[modeGlobal].children = append(g[modeGlobal].children, kw("flow", "Flexible NetFlow",
		kw("record", "Define a flow record",
			param("WORD", "Record name").enter(modeFlowRecord).set(func(b *iosB, t []string) error {
				b.mon.record = t[2]
				b.flowRecord()
				return nil
			})),
		kw("exporter", "Define a flow exporter",
			param("WORD", "Exporter name").enter(modeFlowExporter).set(func(b *iosB, t []string) error {
				b.mon.exporter = t[2]
				b.flowExporter()
				return nil
			})),
		kw("monitor", "Define a flow monitor",
			param("WORD", "Monitor name").enter(modeFlowMonitor).set(func(b *iosB, t []string) error {
				b.mon.monitor = t[2]
				b.flowMonitor()
				return nil
			}))))

	g[modeFlowRecord] = kw("", "",
		desc(func(b *iosB, s string) { b.flowRecord().Description = s }),
		kw("match", "Key field: flows differ in it", fieldTree(true, func(b *iosB, f string) error {
			r := b.flowRecord()
			if !slices.Contains(r.Match, f) {
				r.Match = append(r.Match, f)
			}
			return nil
		})...),
		kw("collect", "Non-key field: reported for each flow", fieldTree(false, func(b *iosB, f string) error {
			r := b.flowRecord()
			if !slices.Contains(r.Collect, f) {
				r.Collect = append(r.Collect, f)
			}
			return nil
		})...))

	g[modeFlowExporter] = kw("", "",
		desc(func(b *iosB, s string) { b.flowExporter().Description = s }),
		kw("destination", "Export destination",
			param("WORD", "Collector address (IPv4 or IPv6)",
				kw("vrf", "VRF of the collector", param("WORD", "VRF name").set(func(b *iosB, t []string) error {
					e := b.flowExporter()
					e.Destination, e.VRF = t[1], t[3]
					return nil
				}))).set(func(b *iosB, t []string) error {
				e := b.flowExporter()
				e.Destination, e.VRF = t[1], ""
				return nil
			})),
		kw("source", "Originating interface",
			interfaceParam("Interface name").set(func(b *iosB, t []string) error { b.flowExporter().Source = t[1]; return nil })),
		kw("transport", "Transport protocol",
			kw("udp", "UDP transport protocol",
				param("<1-65535>", "Port value (default 9995)").set(func(b *iosB, t []string) error {
					b.flowExporter().Port = atoi(t[2])
					return nil
				}))),
		kw("export-protocol", "Export protocol version",
			kw("netflow-v9", "NetFlow Version 9 (RFC 3954; the default)").set(func(b *iosB, _ []string) error {
				b.flowExporter().Protocol = ""
				return nil
			}),
			kw("ipfix", "IPFIX (RFC 7011)").set(func(b *iosB, _ []string) error { b.flowExporter().Protocol = "ipfix"; return nil })),
		kw("template", "Flow exporter template configuration",
			kw("data", "Data template configuration",
				kw("timeout", "Resend the templates periodically",
					param("<1-86400>", "Seconds (default 600)").set(func(b *iosB, t []string) error {
						b.flowExporter().TemplateTimeout = atoi(t[3])
						return nil
					})))),
		kw("dscp", "Optional DSCP value",
			param("<0-63>", "DSCP").set(func(b *iosB, t []string) error { b.flowExporter().DSCP = atoi(t[1]); return nil })))

	g[modeFlowMonitor] = kw("", "",
		desc(func(b *iosB, s string) { b.flowMonitor().Description = s }),
		kw("record", "Flow record to use to define the cache",
			kw("netflow", "Predefined NetFlow records",
				kw("ipv4", "IPv4 records", kw("original-input", "Traditional IPv4 input NetFlow").set(func(b *iosB, _ []string) error {
					b.flowMonitor().Record = "netflow ipv4 original-input"
					return nil
				})),
				kw("ipv6", "IPv6 records", kw("original-input", "Traditional IPv6 input NetFlow").set(func(b *iosB, _ []string) error {
					b.flowMonitor().Record = "netflow ipv6 original-input"
					return nil
				}))),
			param("WORD", "Flow record name").set(func(b *iosB, t []string) error { b.flowMonitor().Record = t[1]; return nil })),
		kw("exporter", "Add an exporter to use to export records",
			param("WORD", "Exporter name").set(func(b *iosB, t []string) error {
				m := b.flowMonitor()
				if !slices.Contains(m.Exporters, t[1]) {
					m.Exporters = append(m.Exporters, t[1])
				}
				return nil
			}).many()),
		kw("cache", "Configure Flow Cache parameters",
			kw("timeout", "Cache timeout",
				kw("active", "Report long-lived flows this often",
					param("<60-604800>", "Seconds (default 1800)").set(func(b *iosB, t []string) error {
						b.flowMonitor().ActiveTimeout = atoi(t[3])
						return nil
					})))))

	attach := func(v6 bool) *cliNode {
		dir := func(d string) *cliNode {
			return kw(d, map[string]string{"input": "Apply on input traffic", "output": "Apply on output traffic"}[d]).set(func(b *iosB, t []string) error {
				f := b.flow()
				a := FlowInterface{Interface: b.iface, Monitor: t[3], Direction: d, IPv6: v6}
				if !slices.Contains(f.Interfaces, a) {
					f.Interfaces = append(f.Interfaces, a)
				}
				return nil
			}).many()
		}
		return kw("flow", "NetFlow related commands",
			kw("monitor", "Apply a Flow Monitor", param("WORD", "Flow monitor name", dir("input"), dir("output"))))
	}
	childNamed(g[modeIf], "ip").children = append(childNamed(g[modeIf], "ip").children, attach(false))
	childNamed(g[modeIf], "ipv6").children = append(childNamed(g[modeIf], "ipv6").children, attach(true))
}

// renderFlow writes the flow records, exporters and monitors.
func renderFlow(w func(depth int, f string, a ...any), sep func(), c *Config) {
	f := c.Flow
	if f == nil {
		return
	}
	for _, r := range f.Records {
		w(0, "flow record %s", r.Name)
		if r.Description != "" {
			w(1, "description %s", r.Description)
		}
		for _, m := range r.Match {
			w(1, "match %s", m)
		}
		for _, m := range r.Collect {
			w(1, "collect %s", m)
		}
		sep()
	}
	for _, e := range f.Exporters {
		w(0, "flow exporter %s", e.Name)
		if e.Description != "" {
			w(1, "description %s", e.Description)
		}
		if e.Destination != "" {
			if e.VRF != "" {
				w(1, "destination %s vrf %s", e.Destination, e.VRF)
			} else {
				w(1, "destination %s", e.Destination)
			}
		}
		if e.Source != "" {
			w(1, "source %s", e.Source)
		}
		if e.Port != 0 {
			w(1, "transport udp %d", e.Port)
		}
		if e.Protocol != "" {
			w(1, "export-protocol %s", e.Protocol)
		}
		if e.TemplateTimeout != 0 {
			w(1, "template data timeout %d", e.TemplateTimeout)
		}
		if e.DSCP != 0 {
			w(1, "dscp %d", e.DSCP)
		}
		sep()
	}
	for _, m := range f.Monitors {
		w(0, "flow monitor %s", m.Name)
		if m.Description != "" {
			w(1, "description %s", m.Description)
		}
		if m.Record != "" {
			w(1, "record %s", m.Record)
		}
		for _, x := range m.Exporters {
			w(1, "exporter %s", x)
		}
		if m.ActiveTimeout != 0 {
			w(1, "cache timeout active %d", m.ActiveTimeout)
		}
		sep()
	}
}

// renderFlowInterface writes "ip|ipv6 flow monitor" into the interface blocks.
func renderFlowInterface(c *Config, add func(iface, line string)) {
	if c.Flow == nil {
		return
	}
	for _, a := range c.Flow.Interfaces {
		add(a.Interface, fmt.Sprintf("%s flow monitor %s %s", map[bool]string{false: "ip", true: "ipv6"}[a.IPv6], a.Monitor, a.Direction))
	}
}
