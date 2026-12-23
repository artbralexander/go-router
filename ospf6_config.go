package main

import (
	"fmt"
	"net/netip"
)

// OSPF6Config configures OSPFv3 (RFC 5340): one instance, interface based.
type OSPF6Config struct {
	// Process and RouterID: as in OSPFConfig, for an instance in a VRF.
	Process    int    `json:"process,omitempty"`
	RouterID   string `json:"router_id,omitempty"`
	InstanceID int    `json:"instance_id,omitempty"`
	// GRHelperDisable turns off graceful restart helper mode (RFC 5187), on by default.
	GRHelperDisable bool             `json:"graceful_restart_helper_disable,omitempty"`
	Area            string           `json:"area"` // default area for interfaces that name none
	HelloInterval   int              `json:"hello_interval"`
	DeadInterval    int              `json:"dead_interval"`
	Redistribute    []string         `json:"redistribute"`
	Interfaces      []OSPF6IfaceConf `json:"interfaces"`
	Areas           []OSPF6AreaConf  `json:"areas,omitempty"`
	IGPOptions                       // protocols area (igp_policy.go)
	OSPF6Options                     // ospf6_opts.go
	GR              *OSPFGRConfig    `json:"graceful_restart,omitempty"` // restarting side (igp_gr.go)

	// v3: resolved from "router ospfv3"; v4: the IPv4 address family (ospfv3_config.go).
	v3, v4 bool

	// MaxMetric is "max-metric router-lsa [on-startup S]" (ospf6_maxmetric.go).
	MaxMetric *OSPFMaxMetric `json:"max_metric,omitempty"`
}

type OSPF6IfaceConf struct {
	BFD           bool   `json:"bfd,omitempty"`
	Name          string `json:"name"`
	Area          string `json:"area,omitempty"`
	Network       string `json:"network,omitempty"` // "" or "broadcast", "point-to-point", or as in ospf_p2mp.go
	Cost          int    `json:"cost,omitempty"`
	Priority      *int   `json:"priority,omitempty"`
	Passive       bool   `json:"passive,omitempty"`
	HelloInterval int    `json:"hello_interval,omitempty"`
	DeadInterval  int    `json:"dead_interval,omitempty"`
	// MTUIgnore ("ipv6 ospf mtu-ignore"): as in OSPFIfaceConf.
	MTUIgnore bool `json:"mtu_ignore,omitempty"`
	// Auth enables the RFC 7166 authentication trailer on the interface.
	Auth *OSPF6Auth `json:"auth,omitempty"`
	// Inactive: settings only ("ipv6 ospf cost" without "ipv6 ospf 1 area"); OSPFv3
	// does not run on the interface (protocols area).
	Inactive bool `json:"inactive,omitempty"`
	// InstanceID is "ipv6 ospf N area A instance ID"; 0: the instance's.
	InstanceID     int `json:"instance_id,omitempty"`
	OSPF6IfaceOpts     // ospf6_ifopts.go
}

// OSPF6AreaConf holds the area range summarization of an area.
type OSPF6AreaConf struct {
	ID string `json:"id"`
	// Type is "" (normal), "stub" or "nssa" (RFC 3101).
	Type string `json:"type,omitempty"`
	// NoSummary makes a stub area totally stubby: the ABR sends only a default route.
	NoSummary bool `json:"no_summary,omitempty"`
	// DefaultCost is the metric of the default route an ABR injects (default 1).
	DefaultCost int `json:"default_cost,omitempty"`
	// DefaultOriginate makes an NSSA ASBR inject a type 7 default route (an NSSA ABR
	// always does).
	DefaultOriginate bool        `json:"default_originate,omitempty"`
	Ranges           []OSPFRange `json:"ranges,omitempty"`
	// ospf6_opts.go
	NSSA         *OSPFNSSAConf `json:"nssa,omitempty"`
	FilterIn     string        `json:"filter_list_in,omitempty"`
	FilterOut    string        `json:"filter_list_out,omitempty"`
	AuthKeyChain string        `json:"authentication_key_chain,omitempty"` // of interfaces without their own; "router ospfv3" only
	// ShamLinks join the area to another PE of the VPN (ospf6_sham.go).
	ShamLinks []OSPFShamConf `json:"sham_links,omitempty"`
	// VirtualLinks join the backbone through this area (ospf6_vlink.go).
	VirtualLinks []OSPF6VLinkConf `json:"virtual_links,omitempty"`
}

func (c *Config) validateOSPF6() error {
	o := c.OSPF6
	if o == nil {
		return nil
	}
	if o.Area == "" {
		o.Area = "0.0.0.0"
	}
	if a, err := netip.ParseAddr(o.Area); err != nil || !a.Is4() {
		return fmt.Errorf("ospf6 area %q: not a dotted-quad area id", o.Area)
	}
	if o.InstanceID < 0 || o.InstanceID > 255 {
		return fmt.Errorf("ospf6 instance id must be 0-255")
	}
	if o.HelloInterval == 0 {
		o.HelloInterval = 10
	}
	if o.DeadInterval == 0 {
		o.DeadInterval = 4 * o.HelloInterval
	}
	if o.InstanceID != 0 { // the text has it on the interfaces ("instance N")
		for i := range o.Interfaces {
			if oi := &o.Interfaces[i]; oi.InstanceID == 0 && !oi.Inactive {
				oi.InstanceID = o.InstanceID
			}
		}
		o.InstanceID = 0
	}
	seen := map[string]bool{}
	for i := range o.Interfaces {
		oi := &o.Interfaces[i]
		if oi.InstanceID < 0 || oi.InstanceID > 255 {
			return fmt.Errorf("ospf6 interface %s: instance id must be 0-255", oi.Name)
		}
		if oi.Name == "" {
			return fmt.Errorf("ospf6 interface %d: name required", i)
		}
		if seen[oi.Name] {
			return fmt.Errorf("ospf6 interface %s listed twice", oi.Name)
		}
		seen[oi.Name] = true
		switch oi.Network {
		case "broadcast":
			oi.Network = ""
		default:
			if !validOSPFNetwork(oi.Network) { // ospf_p2mp.go
				return fmt.Errorf("ospf6 interface %s: unknown network type %q", oi.Name, oi.Network)
			}
		}
		if oi.Area == o.Area {
			oi.Area = ""
		} else if oi.Area != "" {
			if a, err := netip.ParseAddr(oi.Area); err != nil || !a.Is4() {
				return fmt.Errorf("ospf6 interface %s: bad area %q", oi.Name, oi.Area)
			}
		}
		if oi.Priority != nil && (*oi.Priority < 0 || *oi.Priority > 255) {
			return fmt.Errorf("ospf6 interface %s: priority must be 0-255", oi.Name)
		}
		if err := oi.Auth.validate("ospf6 interface " + oi.Name); err != nil {
			return err
		}
		if oi.Cost < 0 || oi.Cost > 65535 || oi.HelloInterval < 0 || oi.DeadInterval < 0 {
			return fmt.Errorf("ospf6 interface %s: bad cost or timer", oi.Name)
		}
	}
	shams := map[[2]string]bool{}
	for _, a := range o.Areas {
		if err := validateShams("ospf6 area "+a.ID, a.ShamLinks, true, shams); err != nil { // ospf_sham.go
			return err
		}
		if id, err := netip.ParseAddr(a.ID); err != nil || !id.Is4() {
			return fmt.Errorf("ospf6 area %q: not a dotted-quad area id", a.ID)
		}
		switch a.Type {
		case "", "stub", "nssa":
		default:
			return fmt.Errorf("ospf6 area %s: type must be stub or nssa", a.ID)
		}
		if a.Type == "" && (a.NoSummary || a.DefaultCost != 0) {
			return fmt.Errorf("ospf6 area %s: no-summary and default-cost need a stub or nssa area", a.ID)
		}
		if a.DefaultOriginate && a.Type != "nssa" {
			return fmt.Errorf("ospf6 area %s: default-information-originate needs an nssa area", a.ID)
		}
		if a.Type != "" && (a.ID == "0.0.0.0" || a.ID == "0") {
			return fmt.Errorf("ospf6 area %s: the backbone cannot be a stub or nssa area", a.ID)
		}
		if a.DefaultCost < 0 || a.DefaultCost > 0xffffff {
			return fmt.Errorf("ospf6 area %s: default-cost must be 0-16777215", a.ID)
		}
		for _, r := range a.Ranges {
			if p, err := netip.ParsePrefix(r.Prefix); err != nil || p.Addr().Is4() != o.v4 {
				return fmt.Errorf("ospf6 area %s: bad range %q", a.ID, r.Prefix)
			}
		}
	}
	return nil
}
