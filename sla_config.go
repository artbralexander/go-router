package main

// The part of the "ip sla" model that the UDP, DNS, ICMP jitter and path operations, the
// statistics, the reactions and the responder added (see track.go for the rest, and
// docs/policy-routing.md).

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"
)

// SLAOptions are the settings of an operation that only some types have, and those kept
// apart from its result.
type SLAOptions struct {
	SourcePort int `json:"source_port,omitempty"` // udp-echo, udp-jitter, dns
	// NoControl ("control disable") sends to the port without asking the responder first
	NoControl bool `json:"control_disabled,omitempty"`
	// NumPackets and Interval (milliseconds) of the jitter types; 0: 10 packets, 20 ms
	NumPackets int `json:"num_packets,omitempty"`
	Interval   int `json:"interval_ms,omitempty"`
	// Codec simulates a voice codec and turns MOS and ICPIF on
	Codec           string `json:"codec,omitempty"`
	AdvantageFactor int    `json:"advantage_factor,omitempty"`
	NameServer      string `json:"name_server,omitempty"` // dns
	RequestSize     int    `json:"request_data_size,omitempty"`
	TOS             int    `json:"tos,omitempty"` // IPv4 TOS or IPv6 traffic class
	VerifyData      bool   `json:"verify_data,omitempty"`
	// Stateless: a twamp-light reflector that returns the sender's sequence numbers, so
	// that nothing is known about the direction of a loss
	Stateless bool   `json:"stateless_reflector,omitempty"`
	Tag       string `json:"tag,omitempty"`
	// HoursKept is how many hours the aggregated statistics go back (0: 2)
	HoursKept int `json:"hours_of_statistics_kept,omitempty"`
	// LivesKept turns the history on (0: off); BucketsKept is its length (0: 15) and
	// HistoryFilter what goes in: "" or "none" (nothing), "all", "overThreshold", "failures"
	LivesKept     int    `json:"history_lives_kept,omitempty"`
	BucketsKept   int    `json:"history_buckets_kept,omitempty"`
	HistoryFilter string `json:"history_filter,omitempty"`
	// Ethernet is what the Ethernet operations measure (sla_ethernet.go)
	Ethernet *SLAEthernet `json:"ethernet,omitempty"`
}

// SLAReaction is "ip sla reaction-configuration N react ELEMENT ...".
type SLAReaction struct {
	SLA     int    `json:"ip_sla"`
	Element string `json:"react"`
	Upper   *int   `json:"threshold_upper,omitempty"` // nil: the element's defaults
	Lower   int    `json:"threshold_lower,omitempty"`
	// Type is "" or "never", "immediate", "consecutive" (X), "xOfy" (X of Y), "average" (X)
	Type string `json:"threshold_type,omitempty"`
	X    int    `json:"x,omitempty"`
	Y    int    `json:"y,omitempty"`
	// Action is "" or "none", "trapOnly", "triggerOnly" or "trapAndTrigger"
	Action string `json:"action_type,omitempty"`
}

// SLATrigger is "ip sla reaction-trigger N M": operation N starts the pending operation M.
type SLATrigger struct {
	SLA    int `json:"ip_sla"`
	Target int `json:"target"`
}

// SLAResponderConfig is "ip sla responder".
type SLAResponderConfig struct {
	Enabled bool     `json:"enabled,omitempty"`
	VRF     string   `json:"vrf,omitempty"`
	VRFs    []string `json:"vrfs,omitempty"`
	// Ports are open without a control message
	Ports []SLAResponderPort `json:"ports,omitempty"`
}

// SLAResponderPort is "ip sla responder udp-echo|tcp-connect ipaddress A port P [vrf V]".
type SLAResponderPort struct {
	Type    string `json:"type"` // udp-echo or tcp-connect
	Address string `json:"address,omitempty"`
	Port    int    `json:"port"`
	VRF     string `json:"vrf,omitempty"`
}

func (r *SLAResponderConfig) bind() svcVRFs { return svcVRFsOf(r.VRF, r.VRFs) }

const (
	slaDefaultPackets  = 10
	slaDefaultInterval = 20
	slaDefaultHours    = 2
	slaDefaultBuckets  = 15
	slaMaxSize         = 16384
	slaMaxPackets      = 60000
)

func (s IPSLAConfig) isJitter() bool {
	return s.Type == "udp-jitter" || s.Type == "icmp-jitter" || s.isTWAMP() || s.isEthernet()
}
func (s IPSLAConfig) isUDP() bool { return s.Type == "udp-jitter" || s.Type == "udp-echo" }

func (s IPSLAConfig) packets() int {
	switch {
	case !s.isJitter():
		return 1
	case s.Ethernet != nil:
		return s.Ethernet.frames()
	case s.NumPackets != 0:
		return s.NumPackets
	case s.Codec != "":
		return slaCodecPackets
	}
	return slaDefaultPackets
}

func (s IPSLAConfig) interval() time.Duration {
	if s.Ethernet != nil {
		return s.Ethernet.interval()
	}
	ms := s.Interval
	if ms == 0 {
		ms = slaDefaultInterval
		if c, ok := slaCodecs[s.Codec]; ok {
			ms = c.interval
		}
	}
	return time.Duration(ms) * time.Millisecond
}

// size is the data of a packet, without the UDP or ICMP header.
func (s IPSLAConfig) size() int {
	n := s.RequestSize
	if n == 0 {
		n = 32
		if c, ok := slaCodecs[s.Codec]; ok {
			n = c.size
		}
	}
	if s.isUDP() {
		n = max(n, slaMeasureMin)
	}
	switch s.Type { // the payload of the UDP packets (twamp_msg.go)
	case "twamp":
		n = max(n, stampLen)
	case "twamp-light":
		n = stampPad(n)
	}
	return n
}

// stream is how long sending takes.
func (s IPSLAConfig) stream() time.Duration {
	return time.Duration(s.packets()-1) * s.interval()
}

// probeTime is the longest an operation may take: the control exchange, the packets, and
// waiting for the last answer.
func (s IPSLAConfig) probeTime() time.Duration {
	if s.isUDP() && !s.NoControl || s.Type == "twamp" {
		return s.stream() + 2*s.timeout()
	}
	return s.stream() + s.timeout()
}

// life is how long the operation runs once it started; 0 is forever.
func (s IPSLAConfig) life() time.Duration {
	if s.Schedule == nil { // started by a trigger
		return slaDefaultLife * time.Second
	}
	return time.Duration(s.Schedule.Life) * time.Second
}

func (o SLAOptions) hours() int   { return orInt(o.HoursKept, slaDefaultHours) }
func (o SLAOptions) buckets() int { return orInt(o.BucketsKept, slaDefaultBuckets) }

// checkType validates the types of this file; v6 tells the family of the target.
func (s IPSLAConfig) checkType(where string) (v6 bool, err error) {
	family := s.Target
	switch s.Type {
	case "twamp":
		if s.Port < 0 || s.Port > 65535 {
			return false, fmt.Errorf("%s: control-port must be 1-65535", where)
		}
	case "udp-echo", "udp-jitter", "twamp-light":
		if s.Port < 1 || s.Port > 65535 {
			return false, fmt.Errorf("%s: %s needs a port 1-65535", where, s.Type)
		}
	case "icmp-jitter", "path-echo":
		if s.Port != 0 {
			return false, fmt.Errorf("%s: %s has no port", where, s.Type)
		}
	case "dns":
		family = s.NameServer
		if _, err := s.dnsQuestion(); err != nil {
			return false, fmt.Errorf("%s: %w", where, err)
		}
		if s.Port != 0 {
			return false, fmt.Errorf("%s: dns has no port", where)
		}
	default:
		return false, fmt.Errorf("%s: unknown operation type %q", where, s.Type)
	}
	a, err := netip.ParseAddr(family)
	if err != nil || a.IsUnspecified() || a.IsMulticast() || a.Zone() != "" {
		what := "target"
		if s.Type == "dns" {
			what = "name-server"
		}
		return false, fmt.Errorf("%s: bad %s address %q", where, what, family)
	}
	return a.Is6(), nil
}

func (s IPSLAConfig) checkOptions(where string) error {
	if s.Ethernet != nil && !s.isEthernet() {
		return fmt.Errorf("%s: ethernet does not apply to %s", where, s.Type)
	}
	only := func(set bool, what string, types ...string) error {
		if set && !slices.Contains(types, s.Type) {
			return fmt.Errorf("%s: %s does not apply to %s", where, what, s.Type)
		}
		return nil
	}
	udp := []string{"udp-echo", "udp-jitter"}
	for _, e := range []error{
		only(s.SourcePort != 0, "source-port", "udp-echo", "udp-jitter", "dns", "twamp", "twamp-light"),
		only(s.Stateless, "reflector-mode stateless", "twamp-light"),
		only(s.NoControl, "control disable", udp...),
		only(s.NumPackets != 0 || s.Interval != 0, "num-packets and interval", "udp-jitter", "icmp-jitter", "twamp", "twamp-light"),
		only(s.Codec != "" || s.AdvantageFactor != 0, "codec", "udp-jitter"),
		only(s.NameServer != "", "name-server", "dns"),
		only(s.RequestSize != 0, "request-data-size", "icmp-echo", "udp-echo", "udp-jitter", "path-echo", "twamp", "twamp-light"),
		only(s.VerifyData, "verify-data", "icmp-echo", "udp-echo", "udp-jitter"),
		only(s.TOS != 0, "tos", "icmp-echo", "udp-echo", "udp-jitter", "icmp-jitter", "path-echo", "tcp-connect", "twamp", "twamp-light"),
	} {
		if e != nil {
			return e
		}
	}
	rng := func(v, lo, hi int, what string) error {
		if v != 0 && (v < lo || v > hi) {
			return fmt.Errorf("%s: %s must be %d-%d", where, what, lo, hi)
		}
		return nil
	}
	for _, e := range []error{
		rng(s.SourcePort, 1, 65535, "source-port"),
		rng(s.NumPackets, 1, slaMaxPackets, "num-packets"),
		rng(s.Interval, 4, 60000, "interval"),
		rng(s.AdvantageFactor, 0, 20, "advantage-factor"),
		rng(s.RequestSize, 1, slaMaxSize, "request-data-size"),
		rng(s.TOS, 0, 255, "tos"),
		rng(s.HoursKept, 1, 25, "history hours-of-statistics-kept"),
		rng(s.LivesKept, 1, 2, "history lives-kept"),
		rng(s.BucketsKept, 1, 60, "history buckets-kept"),
	} {
		if e != nil {
			return e
		}
	}
	if s.Codec != "" && !slices.Contains(slaCodecNames, s.Codec) {
		return fmt.Errorf("%s: codec must be one of %s", where, strings.Join(slaCodecNames, ", "))
	}
	if s.AdvantageFactor != 0 && s.Codec == "" {
		return fmt.Errorf("%s: advantage-factor needs a codec", where)
	}
	if !slices.Contains([]string{"", "none", "all", "overThreshold", "failures"}, s.HistoryFilter) {
		return fmt.Errorf("%s: history filter must be none, all, overThreshold or failures", where)
	}
	if len(s.Tag) > 128 || strings.ContainsAny(s.Tag, "\r\n") || strings.TrimSpace(s.Tag) != s.Tag {
		return fmt.Errorf("%s: tag of up to 128 characters", where)
	}
	return nil
}

// validateSLA checks the reactions, triggers and the responder against the operations.
func validateSLA(c *Config) error {
	ops := map[int]*IPSLAConfig{}
	for i := range c.IPSLA {
		ops[c.IPSLA[i].ID] = &c.IPSLA[i]
	}
	seen := map[string]bool{}
	for i := range c.SLAReactions {
		r := &c.SLAReactions[i]
		where := fmt.Sprintf("ip sla reaction-configuration %d react %s", r.SLA, r.Element)
		op := ops[r.SLA]
		if op == nil {
			return fmt.Errorf("%s: ip sla %d is not configured", where, r.SLA)
		}
		e, ok := slaElements[r.Element]
		if !ok {
			return fmt.Errorf("ip sla reaction-configuration %d: unknown element %q", r.SLA, r.Element)
		}
		k := fmt.Sprint(r.SLA, r.Element)
		if seen[k] {
			return fmt.Errorf("%s: configured twice", where)
		}
		seen[k] = true
		if op.Type != "" && !e.fits(op) {
			return fmt.Errorf("%s: a %s operation does not measure that", where, op.Type)
		}
		if e.event && (r.Upper != nil || r.Lower != 0) {
			return fmt.Errorf("%s: takes no threshold-value", where)
		}
		if up := r.Upper; up == nil && r.Lower != 0 || up != nil && (*up < 0 || *up > 60000000 || r.Lower < 0 || r.Lower > *up) {
			return fmt.Errorf("%s: threshold-value UPPER LOWER, the lower one not above the upper", where)
		}
		switch r.Type {
		case "", "never", "immediate":
			ok = r.X == 0 && r.Y == 0
		case "consecutive", "average":
			ok = r.X >= 1 && r.X <= 16 && r.Y == 0
		case "xOfy":
			ok = r.X >= 1 && r.X <= 16 && r.Y >= r.X && r.Y <= 16
		default:
			return fmt.Errorf("%s: threshold-type must be never, immediate, consecutive, xOfy or average", where)
		}
		if !ok {
			return fmt.Errorf("%s: threshold-type %s: counts of 1-16, X not above Y", where, r.Type)
		}
		if r.Type == "average" && e.event {
			return fmt.Errorf("%s: has no average", where)
		}
		if !slices.Contains([]string{"", "none", "trapOnly", "triggerOnly", "trapAndTrigger"}, r.Action) {
			return fmt.Errorf("%s: action-type must be none, trapOnly, triggerOnly or trapAndTrigger", where)
		}
	}
	trig := map[SLATrigger]bool{}
	for _, t := range c.SLATriggers {
		where := fmt.Sprintf("ip sla reaction-trigger %d %d", t.SLA, t.Target)
		if ops[t.SLA] == nil || ops[t.Target] == nil {
			return fmt.Errorf("%s: both operations must be configured", where)
		}
		if t.SLA == t.Target {
			return fmt.Errorf("%s: an operation cannot start itself", where)
		}
		if trig[t] {
			return fmt.Errorf("%s: configured twice", where)
		}
		trig[t] = true
	}
	if c.SLAKeyChain != "" {
		if err := validObjName(c.SLAKeyChain); err != nil {
			return fmt.Errorf("ip sla key-chain %q: %v", c.SLAKeyChain, err)
		}
	}
	r := c.SLAResponder
	if r == nil {
		return nil
	}
	if err := settleSvcVRFs("ip sla responder", &r.VRF, &r.VRFs); err != nil {
		return err
	}
	ports := map[string]bool{}
	for _, p := range r.Ports {
		where := fmt.Sprintf("ip sla responder %s port %d", p.Type, p.Port)
		if p.Type != "udp-echo" && p.Type != "tcp-connect" {
			return fmt.Errorf("%s: udp-echo or tcp-connect", where)
		}
		if p.Port < 1 || p.Port > 65535 || p.Type == "udp-echo" && p.Port == slaControlPort {
			return fmt.Errorf("%s: a port 1-65535 other than %d", where, slaControlPort)
		}
		if p.Address != "" {
			if a, err := netip.ParseAddr(p.Address); err != nil || a.IsMulticast() || a.Zone() != "" {
				return fmt.Errorf("%s: bad address %q", where, p.Address)
			}
		}
		if p.VRF != "" {
			if err := validIfname(p.VRF); err != nil {
				return fmt.Errorf("%s vrf: %w", where, err)
			}
		}
		k := fmt.Sprint(p.Type, p.Address, p.Port, p.VRF)
		if ports[k] {
			return fmt.Errorf("%s: configured twice", where)
		}
		ports[k] = true
	}
	if !r.Enabled && len(r.Ports) == 0 && len(r.bind()) == 0 {
		c.SLAResponder = nil
	}
	return nil
}
