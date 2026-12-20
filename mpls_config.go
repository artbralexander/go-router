package main

import (
	"fmt"
	"net/netip"
)

// MPLSConfig enables MPLS forwarding and LDP (RFC 5036) label distribution on
// interfaces. LDP advertises a label for every IPv4 route of the IGPs, static
// routes and connected networks in the default table.
type MPLSConfig struct {
	// Interfaces run LDP and accept labelled packets.
	Interfaces []string `json:"interfaces,omitempty"`
	// RouterID is the LSR ID (default: the router ID). TransportAddress is the
	// address LDP's TCP sessions use (default: the LSR ID); it must be an address
	// of this router that peers can reach.
	RouterID         string `json:"router_id,omitempty"`
	TransportAddress string `json:"transport_address,omitempty"`
	// LabelMin and LabelMax bound the labels LDP allocates (default 16-1048575).
	LabelMin uint32 `json:"label_min,omitempty"`
	LabelMax uint32 `json:"label_max,omitempty"`
	// Seconds. Defaults: hello 5 and hold 15 on links; targeted hold 45; session
	// keepalive hold 180.
	HelloInterval  int `json:"hello_interval,omitempty"`
	HelloHoldtime  int `json:"hello_holdtime,omitempty"`
	TargetHoldtime int `json:"targeted_holdtime,omitempty"`
	Holdtime       int `json:"holdtime,omitempty"`
	// ExplicitNull advertises label 0 instead of implicit null (3) for our own
	// networks, so the previous hop keeps a label on the packet.
	ExplicitNull bool `json:"explicit_null,omitempty"`
	// HostRoutesOnly allocates labels only for /32 prefixes.
	HostRoutesOnly bool `json:"host_routes_only,omitempty"`
	// LabelAlloc filters which eligible prefixes get labels ("mpls ldp label" /
	// "allocate global prefix-list", ldp_label.go). Changed in place.
	LabelAlloc *LDPLabelAlloc `json:"label_allocation,omitempty"`
	// NoPropagateTTL hides the MPLS core from traceroute: labelled packets get
	// TTL 255 instead of the IP packet's TTL.
	NoPropagateTTL bool `json:"no_propagate_ttl,omitempty"`
	// AcceptTargeted answers targeted hellos from unconfigured neighbors.
	AcceptTargeted bool          `json:"accept_targeted,omitempty"`
	Neighbors      []LDPNeighbor `json:"neighbors,omitempty"`
	// Backend forwards labelled packets: linux (the default, the kernel's MPLS
	// code) or one of the experimental eBPF fast paths ebpf-tc, ebpf-xdp and
	// hybrid, which hand the kernel every packet they cannot forward exactly as it
	// would (mpls_fwd.go). IfBackends overrides it per receiving interface.
	Backend      string          `json:"forwarding_backend,omitempty"`
	XDPMode      string          `json:"forwarding_xdp_mode,omitempty"` // auto (default), native, generic
	AccelEntries int             `json:"forwarding_entries,omitempty"`  // size of the fast path's label map
	IfBackends   []MPLSIfBackend `json:"interface_backends,omitempty"`

	// LDP-IGP synchronization (ldp_igp_sync.go): interfaces with "no mpls ldp
	// igp sync", and how long the IGP waits for LDP (milliseconds, 0: for ever).
	IGPSyncOff      []string `json:"igp_sync_disabled,omitempty"`
	IGPSyncHolddown int      `json:"igp_sync_holddown,omitempty"`
	// SessionProtection keeps sessions over targeted hellos (ldp_protect.go)
	SessionProtection *LDPSessionProtection `json:"session_protection,omitempty"`
}

// LDPNeighbor holds per-neighbor settings, keyed by the neighbor's LSR ID.
type LDPNeighbor struct {
	Address string `json:"address"`
	// Targeted sends targeted hellos to the address, forming a session with a
	// router that need not be directly connected.
	Targeted bool `json:"targeted,omitempty"`
	// Password is the TCP MD5 signature key of the session.
	Password string `json:"password,omitempty"`
}

const (
	mplsLabelMin = 16
	mplsLabelMax = 1<<20 - 1
)

func (c *MPLSConfig) lsrID(routerID netip.Addr) netip.Addr {
	if a, err := netip.ParseAddr(c.RouterID); err == nil {
		return a
	}
	return routerID
}

func (c *MPLSConfig) transport(routerID netip.Addr) netip.Addr {
	if a, err := netip.ParseAddr(c.TransportAddress); err == nil {
		return a
	}
	return c.lsrID(routerID)
}

func (c *MPLSConfig) labelRange() (uint32, uint32) {
	lo, hi := c.LabelMin, c.LabelMax
	if lo == 0 {
		lo = mplsLabelMin
	}
	if hi == 0 {
		hi = mplsLabelMax
	}
	return lo, hi
}

func orDefault(v, d int) int {
	if v == 0 {
		return d
	}
	return v
}

func (c *MPLSConfig) validate() error {
	if err := c.validateIGPSync(); err != nil { // ldp_igp_sync.go
		return err
	}
	for _, a := range []struct{ name, v string }{{"router_id", c.RouterID}, {"transport_address", c.TransportAddress}} {
		if a.v == "" {
			continue
		}
		if p, err := netip.ParseAddr(a.v); err != nil || !p.Is4() {
			return fmt.Errorf("mpls.%s must be an IPv4 address, got %q", a.name, a.v)
		}
	}
	seen := map[string]bool{}
	for _, n := range c.Interfaces {
		if err := validIfname(n); err != nil {
			return fmt.Errorf("mpls interface: %w", err)
		}
		if seen[n] {
			return fmt.Errorf("mpls interface %s is listed twice", n)
		}
		seen[n] = true
	}
	lo, hi := c.labelRange()
	if lo < mplsLabelMin || hi > mplsLabelMax || lo > hi {
		return fmt.Errorf("mpls label range %d-%d must be within %d-%d", lo, hi, mplsLabelMin, mplsLabelMax)
	}
	for _, t := range []struct {
		name string
		v    int
	}{{"hello_interval", c.HelloInterval}, {"hello_holdtime", c.HelloHoldtime}, {"targeted_holdtime", c.TargetHoldtime}, {"holdtime", c.Holdtime}} {
		if t.v < 0 || t.v > 65535 {
			return fmt.Errorf("mpls.%s must be 0-65535 seconds", t.name)
		}
	}
	if err := validateMPLSForwarding(c); err != nil {
		return err
	}
	if c.Holdtime != 0 && c.Holdtime < 3 {
		return fmt.Errorf("mpls.holdtime must be at least 3 seconds")
	}
	nbr := map[netip.Addr]bool{}
	for _, n := range c.Neighbors {
		a, err := netip.ParseAddr(n.Address)
		if err != nil || !a.Is4() {
			return fmt.Errorf("mpls neighbor: bad IPv4 address %q", n.Address)
		}
		if nbr[a] {
			return fmt.Errorf("mpls neighbor %s is listed twice", n.Address)
		}
		nbr[a] = true
		if !n.Targeted && n.Password == "" {
			return fmt.Errorf("mpls neighbor %s: set targeted or a password", n.Address)
		}
		if len(n.Password) > tcpMD5MaxKey {
			return fmt.Errorf("mpls neighbor %s: password is longer than %d bytes", n.Address, tcpMD5MaxKey)
		}
	}
	return nil
}
