package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"os"
)

// Config is the top-level router configuration (JSON).
type Config struct {
	Hostname      string          `json:"hostname,omitempty"`
	RouterID      string          `json:"router_id"`
	API           string          `json:"api"`
	InstallRoutes *bool           `json:"install_routes"`
	BGP           *BGPConfig      `json:"bgp"`
	OSPF          *OSPFConfig     `json:"ospf"`
	ISIS          *ISISConfig     `json:"isis"`
	EVPN          *EVPNConfig     `json:"evpn"`
	DHCP          *DHCPConfig     `json:"dhcp"`
	RA            *RAConfig       `json:"ra"`
	Firewall      *FirewallConfig `json:"firewall"`
	WAN           *WANConfig      `json:"wan"`
	DNS           *DNSConfig      `json:"dns"`
	StaticRoutes  []StaticRoute   `json:"static_routes"`
	IPForwarding  *bool           `json:"ip_forwarding"`
	Web           *WebConfig      `json:"web"`
	Interfaces    []InterfaceConf `json:"interfaces,omitempty"`
	Policy        *PolicyConfig   `json:"policy,omitempty"`
	VRFs          []VRFConfig     `json:"vrfs,omitempty"`

	routerID netip.Addr
	policy   *routePolicy
}

type BGPConfig struct {
	ASN          uint32           `json:"asn"`
	Listen       string           `json:"listen"`
	HoldTime     int              `json:"hold_time"`
	ConnectRetry int              `json:"connect_retry"`
	Networks     []string         `json:"networks"`
	Redistribute []string         `json:"redistribute"`
	Neighbors    []NeighborConfig `json:"neighbors"`
	// route-maps applied at origination: per network prefix and per redistributed protocol
	NetworkRouteMap map[string]string `json:"network_route_maps,omitempty"`
	RedistRouteMap  map[string]string `json:"redistribute_route_maps,omitempty"`
}

type NeighborConfig struct {
	Address       string   `json:"address"`
	RemoteAS      uint32   `json:"remote_as"`
	Port          int      `json:"port"`
	Passive       bool     `json:"passive"`
	NextHopSelf   bool     `json:"next_hop_self"`
	LocalAddress  string   `json:"local_address"`
	Families      []string `json:"families"`
	NextHopIPv6   string   `json:"next_hop_ipv6"`
	Description   string   `json:"description"`
	RouteMapIn    string   `json:"route_map_in,omitempty"`
	RouteMapOut   string   `json:"route_map_out,omitempty"`
	PrefixListIn  string   `json:"prefix_list_in,omitempty"`
	PrefixListOut string   `json:"prefix_list_out,omitempty"`
	// NoSendCommunity lists community types not sent: standard, extended, large
	NoSendCommunity []string `json:"no_send_community,omitempty"`
	Weight          uint32   `json:"weight,omitempty"`
	// SoftReconfigIn keeps the unfiltered routes from this neighbor so inbound
	// policy can be re-applied without asking the peer to resend them.
	SoftReconfigIn bool `json:"soft_reconfiguration_inbound,omitempty"`
}

type OSPFConfig struct {
	Area          string          `json:"area"`
	HelloInterval int             `json:"hello_interval"`
	DeadInterval  int             `json:"dead_interval"`
	Redistribute  []string        `json:"redistribute"`
	Interfaces    []OSPFIfaceConf `json:"interfaces"`
}

type OSPFIfaceConf struct {
	Name     string `json:"name"`
	Address  string `json:"address"`
	Network  string `json:"network"` // "broadcast" (default) or "point-to-point"
	Cost     int    `json:"cost"`
	Priority *int   `json:"priority"`
	Passive  bool   `json:"passive"`
}

type ISISConfig struct {
	NET          string          `json:"net"`
	Hostname     string          `json:"hostname"`
	Redistribute []string        `json:"redistribute"`
	Interfaces   []ISISIfaceConf `json:"interfaces"`
}

type ISISIfaceConf struct {
	Name    string `json:"name"`
	Address string `json:"address"`
	Metric  int    `json:"metric"`
	Passive bool   `json:"passive"`
}

// StaticRoute is a manually configured route (administrative distance 1 by default).
type StaticRoute struct {
	Prefix   string `json:"prefix"`
	NextHop  string `json:"next_hop"`
	Distance int    `json:"distance"`
}

// InterfaceConf holds addresses the router assigns to an interface itself.
type InterfaceConf struct {
	Name        string   `json:"name"`
	Description string   `json:"description,omitempty"`
	Addresses   []string `json:"addresses,omitempty"` // CIDR, IPv4 and IPv6
	VRF         string   `json:"vrf,omitempty"`       // "vrf forwarding NAME"
}

// WebConfig enables the web UI (and the API) on a non-loopback address.
type WebConfig struct {
	Listen   string `json:"listen"`
	Username string `json:"username"`
	Password string `json:"password"`
}

func loadConfig(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	c, err := configFromBytes(data)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return c, nil
}

// parseConfig decodes and validates a configuration, applying defaults.
func parseConfig(data []byte) (*Config, error) {
	var c Config
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&c); err != nil {
		return nil, fmt.Errorf("parse: %w", err)
	}
	var err error
	c.routerID, err = netip.ParseAddr(c.RouterID)
	if err != nil || !c.routerID.Is4() {
		return nil, fmt.Errorf("router_id must be an IPv4 address, got %q", c.RouterID)
	}
	if c.API == "" {
		c.API = "127.0.0.1:8179"
	}
	if c.InstallRoutes == nil {
		t := true
		c.InstallRoutes = &t
	}
	if b := c.BGP; b != nil {
		if b.ASN == 0 {
			return nil, fmt.Errorf("bgp.asn is required")
		}
		if b.Listen == "" {
			b.Listen = ":179"
		}
		if b.HoldTime == 0 {
			b.HoldTime = 90
		}
		if b.ConnectRetry == 0 {
			b.ConnectRetry = 5
		}
	}
	if o := c.OSPF; o != nil {
		if o.Area == "" {
			o.Area = "0.0.0.0"
		}
		if o.HelloInterval == 0 {
			o.HelloInterval = 10
		}
		if o.DeadInterval == 0 {
			o.DeadInterval = 4 * o.HelloInterval
		}
		for i := range o.Interfaces {
			if o.Interfaces[i].Network == "broadcast" {
				o.Interfaces[i].Network = "" // the default; one canonical form for JSON and IOS
			}
		}
	}
	if c.EVPN != nil && c.BGP == nil {
		return nil, fmt.Errorf("evpn requires bgp")
	}
	if i := c.ISIS; i != nil && i.NET == "" {
		return nil, fmt.Errorf("isis.net is required")
	}
	if err := c.validateServices(); err != nil {
		return nil, err
	}
	if err := c.validateVRFs(); err != nil {
		return nil, err
	}
	if err := c.validatePolicy(); err != nil {
		return nil, err
	}
	return &c, nil
}

func contains(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

// validateServices checks the home-router sections without touching the system.
func (c *Config) validateServices() error {
	for i, ic := range c.Interfaces {
		if err := validIfname(ic.Name); err != nil {
			return fmt.Errorf("interfaces[%d]: %w", i, err)
		}
		if _, err := netip.ParseAddr(ic.Name); err == nil && len(ic.Addresses) > 0 {
			return fmt.Errorf("interface %s: addresses need an interface name, not an address", ic.Name)
		}
		for _, a := range ic.Addresses {
			if _, err := netip.ParsePrefix(a); err != nil {
				return fmt.Errorf("interface %s: bad address %q", ic.Name, a)
			}
		}
	}
	for i, sr := range c.StaticRoutes {
		p, err := netip.ParsePrefix(sr.Prefix)
		if err != nil {
			return fmt.Errorf("static_routes[%d]: bad prefix %q", i, sr.Prefix)
		}
		nh, err := netip.ParseAddr(sr.NextHop)
		if err != nil || nh.Is4() != p.Addr().Is4() {
			return fmt.Errorf("static_routes[%d]: bad next_hop %q", i, sr.NextHop)
		}
		if sr.Distance < 0 || sr.Distance > 255 {
			return fmt.Errorf("static_routes[%d]: distance must be 0-255", i)
		}
	}
	if c.Firewall != nil {
		if _, err := compileFirewall(c.Firewall); err != nil {
			return fmt.Errorf("firewall: %w", err)
		}
	}
	if c.DHCP != nil {
		for i, d := range c.DHCP.Interfaces {
			if d.Name == "" && d.Address == "" {
				return fmt.Errorf("dhcp.interfaces[%d]: name or address required", i)
			}
			for _, a := range append([]string{d.RangeStart, d.RangeEnd}, d.DNS...) {
				if x, err := netip.ParseAddr(a); err != nil || !x.Is4() {
					return fmt.Errorf("dhcp.interfaces[%d]: bad address %q", i, a)
				}
			}
		}
	}
	if w := c.WAN; w != nil {
		if err := w.validate(); err != nil {
			return fmt.Errorf("wan: %w", err)
		}
	}
	if d := c.DNS; d != nil {
		if err := d.validate(); err != nil {
			return fmt.Errorf("dns: %w", err)
		}
	}
	if w := c.Web; w != nil {
		host, _, err := net.SplitHostPort(w.Listen)
		if err != nil {
			return fmt.Errorf("web.listen: %w", err)
		}
		if a, err := netip.ParseAddr(host); (err != nil || !a.IsLoopback()) && w.Password == "" {
			return fmt.Errorf("web: a password is required when listening on %s", w.Listen)
		}
		if w.Username == "" {
			w.Username = "admin"
		}
	}
	if c.IPForwarding == nil {
		f := c.WAN != nil || c.DHCP != nil || c.Firewall != nil
		c.IPForwarding = &f
	}
	return nil
}

// validatePolicy compiles the routing policy and checks every reference to it.
func (c *Config) validatePolicy() error {
	var asn uint32
	if c.BGP != nil {
		asn = c.BGP.ASN
	}
	p, err := compilePolicy(c.Policy, asn)
	if err != nil {
		return err
	}
	c.policy = p
	rm := func(where, name string) error {
		if _, ok := p.rm[name]; name != "" && !ok {
			return fmt.Errorf("%s: route-map %q is not defined", where, name)
		}
		return nil
	}
	pl := func(where, name string) error {
		_, a := p.pl[name]
		_, b := p.pl6[name]
		if name != "" && !a && !b {
			return fmt.Errorf("%s: prefix-list %q is not defined", where, name)
		}
		return nil
	}
	for _, v := range c.VRFs {
		if err := rm("vrf "+v.Name+" import map", v.ImportMap); err != nil {
			return err
		}
		if err := rm("vrf "+v.Name+" export map", v.ExportMap); err != nil {
			return err
		}
		if v.BGP != nil {
			for _, n := range v.BGP.Neighbors {
				w := "vrf " + v.Name + " neighbor " + n.Address
				for _, err := range []error{rm(w, n.RouteMapIn), rm(w, n.RouteMapOut), pl(w, n.PrefixListIn), pl(w, n.PrefixListOut)} {
					if err != nil {
						return err
					}
				}
			}
			for _, name := range v.BGP.NetworkRouteMap {
				if err := rm("vrf "+v.Name+" network", name); err != nil {
					return err
				}
			}
			for _, name := range v.BGP.RedistRouteMap {
				if err := rm("vrf "+v.Name+" redistribute", name); err != nil {
					return err
				}
			}
		}
	}
	if c.BGP == nil {
		return nil
	}
	for _, n := range c.BGP.Neighbors {
		w := "neighbor " + n.Address
		for _, err := range []error{rm(w, n.RouteMapIn), rm(w, n.RouteMapOut), pl(w, n.PrefixListIn), pl(w, n.PrefixListOut)} {
			if err != nil {
				return err
			}
		}
		for _, t := range n.NoSendCommunity {
			if t != "standard" && t != "extended" && t != "large" {
				return fmt.Errorf("%s: no_send_community must be standard, extended or large", w)
			}
		}
	}
	for pfx, name := range c.BGP.NetworkRouteMap {
		if !contains(c.BGP.Networks, pfx) {
			return fmt.Errorf("network %s route-map: no such network statement", pfx)
		}
		if err := rm("network "+pfx, name); err != nil {
			return err
		}
	}
	for proto, name := range c.BGP.RedistRouteMap {
		if !contains(c.BGP.Redistribute, proto) {
			return fmt.Errorf("redistribute %s route-map: protocol is not redistributed", proto)
		}
		if err := rm("redistribute "+proto, name); err != nil {
			return err
		}
	}
	return nil
}
