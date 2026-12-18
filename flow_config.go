package main

// Flow export configuration (docs/monitoring.md#flow-export), after IOS Flexible
// NetFlow: "flow record" chooses the fields, "flow exporter" where and how the
// records go, "flow monitor" ties a record to exporters, and "ip flow monitor" or
// "ipv6 flow monitor" attaches a monitor to an interface.

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"
)

// FlowConfig is every flow record, exporter, monitor and attachment.
type FlowConfig struct {
	Records    []FlowRecord    `json:"records,omitempty"`
	Exporters  []FlowExporter  `json:"exporters,omitempty"`
	Monitors   []FlowMonitor   `json:"monitors,omitempty"`
	Interfaces []FlowInterface `json:"interfaces,omitempty"`
}

// FlowRecord is "flow record NAME": key fields (match) and non-key fields (collect),
// each in its IOS spelling, such as "ipv4 source address" or "counter bytes long".
type FlowRecord struct {
	Name        string   `json:"name"`
	Description string   `json:"description,omitempty"`
	Match       []string `json:"match,omitempty"`
	Collect     []string `json:"collect,omitempty"`
}

// FlowExporter is "flow exporter NAME".
type FlowExporter struct {
	Name            string `json:"name"`
	Description     string `json:"description,omitempty"`
	Destination     string `json:"destination"`
	VRF             string `json:"vrf,omitempty"`              // destination ADDR vrf NAME
	Source          string `json:"source,omitempty"`           // interface whose address the packets come from
	Port            int    `json:"port,omitempty"`             // transport udp N; 0 means 9995 (as IOS)
	Protocol        string `json:"protocol,omitempty"`         // netflow-v9 (default) or ipfix
	TemplateTimeout int    `json:"template_timeout,omitempty"` // seconds between template refreshes; 0 means 600
	DSCP            int    `json:"dscp,omitempty"`
}

// FlowMonitor is "flow monitor NAME".
type FlowMonitor struct {
	Name          string   `json:"name"`
	Description   string   `json:"description,omitempty"`
	Record        string   `json:"record"` // a flow record, or "netflow ipv4|ipv6 original-input"
	Exporters     []string `json:"exporters,omitempty"`
	ActiveTimeout int      `json:"active_timeout,omitempty"` // cache timeout active; 0 means 1800
}

// FlowInterface is "ip flow monitor NAME input|output" or "ipv6 flow monitor ...".
type FlowInterface struct {
	Interface string `json:"interface"`
	Monitor   string `json:"monitor"`
	Direction string `json:"direction"` // input or output
	IPv6      bool   `json:"ipv6,omitempty"`
}

// flowField is a field a record can hold: its IPFIX information element (the
// NetFlow v9 field type is the same number) and its length.
type flowField struct {
	ie      uint16
	length  uint16
	match   bool // may be a key field
	collect bool // may be a non-key field
	family  int  // 4 or 6 when the field belongs to one family
}

var flowFields = map[string]flowField{
	"ipv4 source address":        {8, 4, true, false, 4},
	"ipv4 destination address":   {12, 4, true, false, 4},
	"ipv4 protocol":              {4, 1, true, false, 4},
	"ipv6 source address":        {27, 16, true, false, 6},
	"ipv6 destination address":   {28, 16, true, false, 6},
	"ipv6 protocol":              {4, 1, true, false, 6},
	"transport source-port":      {7, 2, true, false, 0},
	"transport destination-port": {11, 2, true, false, 0},
	"interface input":            {10, 4, true, true, 0},
	"interface output":           {14, 4, true, true, 0},
	"flow direction":             {61, 1, true, true, 0},
	"counter bytes long":         {1, 8, false, true, 0},
	"counter packets long":       {2, 8, false, true, 0},
	"timestamp sys-uptime first": {22, 4, false, true, 0},
	"timestamp sys-uptime last":  {21, 4, false, true, 0},
	"timestamp absolute first":   {152, 8, false, true, 0},
	"timestamp absolute last":    {153, 8, false, true, 0},
}

// flowPredefined are the records "record netflow ipv4|ipv6 original-input" names.
func flowPredefined(name string) (FlowRecord, bool) {
	var fam string
	switch name {
	case "netflow ipv4 original-input":
		fam = "ipv4"
	case "netflow ipv6 original-input":
		fam = "ipv6"
	default:
		return FlowRecord{}, false
	}
	return FlowRecord{Name: name,
		Match: []string{fam + " source address", fam + " destination address", fam + " protocol",
			"transport source-port", "transport destination-port", "interface input"},
		Collect: []string{"interface output", "counter bytes long", "counter packets long",
			"timestamp sys-uptime first", "timestamp sys-uptime last"}}, true
}

func (f *FlowConfig) record(name string) (FlowRecord, bool) {
	if r, ok := flowPredefined(name); ok {
		return r, true
	}
	if f == nil {
		return FlowRecord{}, false
	}
	i := slices.IndexFunc(f.Records, func(r FlowRecord) bool { return r.Name == name })
	if i < 0 {
		return FlowRecord{}, false
	}
	return f.Records[i], true
}

func (f *FlowConfig) monitor(name string) *FlowMonitor {
	if f == nil {
		return nil
	}
	for i := range f.Monitors {
		if f.Monitors[i].Name == name {
			return &f.Monitors[i]
		}
	}
	return nil
}

func (f *FlowConfig) exporter(name string) *FlowExporter {
	if f == nil {
		return nil
	}
	for i := range f.Exporters {
		if f.Exporters[i].Name == name {
			return &f.Exporters[i]
		}
	}
	return nil
}

// family is the address family of a record's key fields: 4, 6, or 0 if it has none
// or mixes them.
func (r FlowRecord) family() int {
	fam := 0
	for _, f := range append(slices.Clone(r.Match), r.Collect...) {
		if x := flowFields[f].family; x != 0 {
			if fam != 0 && fam != x {
				return -1
			}
			fam = x
		}
	}
	return fam
}

// fields lists the record's fields in template order: keys first.
func (r FlowRecord) fields() []string { return append(slices.Clone(r.Match), r.Collect...) }

// maxFlowSlots is how many interfaces can carry a monitor: each takes two
// conntrack label bits (flow_linux.go), and there are 128.
const maxFlowSlots = 64

var flowNameRE = func(s string) bool {
	return s != "" && len(s) <= 64 && !strings.ContainsAny(s, " \t\"\\")
}

func (f *FlowConfig) validate(c *Config) error {
	seen := map[string]bool{}
	for i := range f.Records {
		r := &f.Records[i]
		if !flowNameRE(r.Name) || strings.HasPrefix(r.Name, "netflow") {
			return fmt.Errorf("flow record %q: bad name", r.Name)
		}
		if seen[r.Name] {
			return fmt.Errorf("flow record %s: configured twice", r.Name)
		}
		seen[r.Name] = true
		if len(r.Match) == 0 {
			return fmt.Errorf("flow record %s: needs at least one match field", r.Name)
		}
		all := map[string]bool{}
		for _, m := range r.Match {
			ff, ok := flowFields[m]
			if !ok || !ff.match {
				return fmt.Errorf("flow record %s: cannot match %q", r.Name, m)
			}
			all[m] = true
		}
		for _, m := range r.Collect {
			if ff, ok := flowFields[m]; !ok || !ff.collect {
				return fmt.Errorf("flow record %s: cannot collect %q", r.Name, m)
			}
			if all[m] {
				return fmt.Errorf("flow record %s: %q is both a match and a collect field", r.Name, m)
			}
			all[m] = true
		}
		if r.family() <= 0 {
			return fmt.Errorf("flow record %s: match the addresses or protocol of exactly one family (ipv4 or ipv6)", r.Name)
		}
	}
	clear(seen)
	for i := range f.Exporters {
		e := &f.Exporters[i]
		if !flowNameRE(e.Name) {
			return fmt.Errorf("flow exporter %q: bad name", e.Name)
		}
		if seen[e.Name] {
			return fmt.Errorf("flow exporter %s: configured twice", e.Name)
		}
		seen[e.Name] = true
		a, err := netip.ParseAddr(e.Destination)
		if err != nil || a.Zone() != "" {
			return fmt.Errorf("flow exporter %s: destination must be an IP address", e.Name)
		}
		if e.VRF != "" && !slices.ContainsFunc(c.VRFs, func(v VRFConfig) bool { return v.Name == e.VRF }) {
			return fmt.Errorf("flow exporter %s: no VRF %s", e.Name, e.VRF)
		}
		if e.Source != "" {
			if err := validIfname(e.Source); err != nil {
				return fmt.Errorf("flow exporter %s: source: %w", e.Name, err)
			}
		}
		if e.Port == 9995 {
			e.Port = 0
		}
		if e.Port < 0 || e.Port > 65535 {
			return fmt.Errorf("flow exporter %s: bad port", e.Name)
		}
		if e.Protocol == "netflow-v9" {
			e.Protocol = ""
		}
		if e.Protocol != "" && e.Protocol != "ipfix" {
			return fmt.Errorf("flow exporter %s: export-protocol must be netflow-v9 or ipfix", e.Name)
		}
		if e.TemplateTimeout == 600 {
			e.TemplateTimeout = 0
		}
		if e.TemplateTimeout < 0 || e.TemplateTimeout > 86400 || e.TemplateTimeout > 0 && e.TemplateTimeout < 1 {
			return fmt.Errorf("flow exporter %s: template data timeout must be 1-86400 seconds", e.Name)
		}
		if e.DSCP < 0 || e.DSCP > 63 {
			return fmt.Errorf("flow exporter %s: dscp must be 0-63", e.Name)
		}
	}
	clear(seen)
	for i := range f.Monitors {
		m := &f.Monitors[i]
		if !flowNameRE(m.Name) {
			return fmt.Errorf("flow monitor %q: bad name", m.Name)
		}
		if seen[m.Name] {
			return fmt.Errorf("flow monitor %s: configured twice", m.Name)
		}
		seen[m.Name] = true
		if m.Record == "" {
			return fmt.Errorf("flow monitor %s: no record (record NAME)", m.Name)
		}
		if _, ok := f.record(m.Record); !ok {
			return fmt.Errorf("flow monitor %s: no flow record %s", m.Name, m.Record)
		}
		for _, x := range m.Exporters {
			if f.exporter(x) == nil {
				return fmt.Errorf("flow monitor %s: no flow exporter %s", m.Name, x)
			}
		}
		if m.ActiveTimeout == 1800 {
			m.ActiveTimeout = 0
		}
		if m.ActiveTimeout != 0 && (m.ActiveTimeout < 60 || m.ActiveTimeout > 604800) {
			return fmt.Errorf("flow monitor %s: cache timeout active must be 60-604800 seconds", m.Name)
		}
	}
	slots := map[string]bool{}
	for i, a := range f.Interfaces {
		if err := validIfname(a.Interface); err != nil {
			return fmt.Errorf("ip flow monitor: %w", err)
		}
		m := f.monitor(a.Monitor)
		if m == nil {
			return fmt.Errorf("interface %s: no flow monitor %s", a.Interface, a.Monitor)
		}
		if a.Direction != "input" && a.Direction != "output" {
			return fmt.Errorf("interface %s: flow monitor direction must be input or output", a.Interface)
		}
		r, _ := f.record(m.Record)
		if want := map[bool]int{false: 4, true: 6}[a.IPv6]; r.family() != want {
			return fmt.Errorf("interface %s: flow monitor %s has an IPv%d record; use \"%s flow monitor\"",
				a.Interface, m.Name, r.family(), map[int]string{4: "ip", 6: "ipv6"}[r.family()])
		}
		for _, o := range f.Interfaces[:i] {
			if o.Interface == a.Interface && o.Monitor == a.Monitor && o.Direction == a.Direction && o.IPv6 == a.IPv6 {
				return fmt.Errorf("interface %s: flow monitor %s %s configured twice", a.Interface, a.Monitor, a.Direction)
			}
		}
		slots[a.Interface] = true
	}
	if len(slots) > maxFlowSlots {
		return fmt.Errorf("flow monitors on %d interfaces: at most %d are supported", len(slots), maxFlowSlots)
	}
	return nil
}

// validateMonitoring checks the monitoring area: SNMP, flow export and metrics.
func (c *Config) validateMonitoring() error {
	if err := c.validateSNMP(); err != nil {
		return err
	}
	if f := c.Flow; f != nil {
		if len(f.Records) == 0 && len(f.Exporters) == 0 && len(f.Monitors) == 0 && len(f.Interfaces) == 0 {
			c.Flow = nil
		} else if err := f.validate(c); err != nil {
			return err
		}
	}
	return c.validateMetrics()
}
