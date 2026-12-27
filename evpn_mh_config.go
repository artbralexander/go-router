package main

import (
	"fmt"
	"maps"
	"net"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// EVPN multihoming: the model, its validation, the IOS grammar and what the EVPN
// instance is given to run (mhPlan). See docs/evpn-multihoming.md.
//
// The syntax is Cisco IOS XE's: "l2vpn evpn ethernet-segment N" describes a segment
// and "evpn ethernet-segment N" on a port-channel attaches it. FRR's names for the
// same settings (evpn mh es-id, es-sys-mac, es-df-pref, uplink) are in the document.

const modeEVPNES = "config-evpn-es"

func init() { modePrompt[modeEVPNES] = "config-evpn-es" }

// EVPNSegment is an Ethernet segment: the links of one switch or server to several
// VTEPs. All VTEPs of a segment are configured with the same identifier.
type EVPNSegment struct {
	ID int `json:"id"`
	// The identifier: a system MAC (type 3, with ID as the local discriminator) or
	// 9 octets (type 0).
	SystemMAC string `json:"system_mac,omitempty"`
	ESIValue  string `json:"esi_value,omitempty"`
	// LACPSystemMAC is the LACP system ID the port-channel uses, the same on all
	// VTEPs of the segment. Default: SystemMAC.
	LACPSystemMAC string `json:"lacp_system_mac,omitempty"`
	// DFAlgorithm is preference (default), lowest-preference, hrw or modulo (evpn_df.go).
	DFAlgorithm string `json:"df_algorithm,omitempty"`
	DFPref      *int   `json:"df_preference,omitempty"` // default 32767; the highest is the DF
	DFWait      *int   `json:"df_wait,omitempty"`       // seconds, default 3
	// DFNonRevertive: do not take the role back from the VTEP that has it. DFAccessDriven:
	// count only VTEPs that have the VNI on the segment.
	DFNonRevertive bool `json:"df_non_revertive,omitempty"`
	DFAccessDriven bool `json:"df_access_driven,omitempty"`
	// Redundancy is "all-active" (default) or "single-active" (evpn_single.go, evpn_vpws.go).
	Redundancy string `json:"redundancy,omitempty"`
}

const (
	mhDelayDefault = 180  // seconds, as FRR's "evpn mh startup-delay"
	mhHoldDefault  = 1080 // seconds, as FRR's "evpn mh mac-holdtime"
	mhWaitDefault  = 3    // seconds, RFC 7432 section 8.5
)

func intOr(p *int, d int) int {
	if p == nil {
		return d
	}
	return *p
}

func (s EVPNSegment) complete() bool { return s.SystemMAC != "" || s.ESIValue != "" }

func (s EVPNSegment) esi() (e esiID, err error) {
	if s.ESIValue != "" {
		v, err := parseESIValue(s.ESIValue)
		if err != nil {
			return e, err
		}
		copy(e[1:], v[:])
		return e, nil
	}
	mac, err := net.ParseMAC(s.SystemMAC)
	if err != nil {
		return e, err
	}
	return esiType3(mac, uint32(s.ID)), nil
}

func (s EVPNSegment) lacpMAC() string { return orStr(s.LACPSystemMAC, s.SystemMAC) }

// validateMH checks the Ethernet segments. A segment without an identifier, and a
// port-channel in a segment that is not described, are left idle ("show evpn es"
// says so), so that the lines can be entered in any order.
func (c *Config) validateMH() error {
	esis := map[esiID]int{}
	if e := c.EVPN; e != nil {
		if e.DelayRestore != nil && (*e.DelayRestore < 0 || *e.DelayRestore > 3600) {
			return fmt.Errorf("evpn: ethernet-segment delay-restore time must be 0-3600 seconds")
		}
		if e.MACHold != nil && (*e.MACHold < 0 || *e.MACHold > 86400) {
			return fmt.Errorf("evpn: ethernet-segment mac-holdtime must be 0-86400 seconds")
		}
		ids := map[int]bool{}
		for _, s := range e.Segments {
			if s.ID < 1 || s.ID > 65535 || ids[s.ID] {
				return fmt.Errorf("evpn ethernet-segment %d is outside 1-65535 or defined twice", s.ID)
			}
			ids[s.ID] = true
			bad := func(err error) error { return fmt.Errorf("evpn ethernet-segment %d: %w", s.ID, err) }
			if s.SystemMAC != "" && s.ESIValue != "" {
				return bad(fmt.Errorf("identifier is type 0 or type 3, not both"))
			}
			for _, m := range []string{s.SystemMAC, s.LACPSystemMAC} {
				if m != "" {
					if err := unicastMAC(m); err != nil {
						return bad(err)
					}
				}
			}
			switch s.DFAlgorithm {
			case "", "preference", "lowest-preference", "hrw", "modulo":
			default:
				return bad(fmt.Errorf("df-election algorithm must be preference, lowest-preference, hrw or modulo"))
			}
			if p := intOr(s.DFPref, 0); p < 0 || p > 65535 {
				return bad(fmt.Errorf("df-election preference must be 0-65535"))
			}
			if w := intOr(s.DFWait, 0); w < 0 || w > 300 {
				return bad(fmt.Errorf("df-election wait-time must be 0-300 seconds"))
			}
			if s.complete() {
				esi, err := s.esi()
				if err != nil {
					return bad(err)
				}
				if o, dup := esis[esi]; dup {
					return bad(fmt.Errorf("has the identifier of ethernet-segment %d", o))
				}
				esis[esi] = s.ID
			}
		}
	}
	if c.L2 != nil {
		used := map[int]string{}
		for _, p := range c.L2.Ports {
			if p.EthernetSegment == 0 {
				continue
			}
			if !poIfRE.MatchString(p.Name) {
				return fmt.Errorf("interface %s: evpn ethernet-segment belongs on a port-channel interface (po1, po2, ...)", p.Name)
			}
			if o := used[p.EthernetSegment]; o != "" {
				return fmt.Errorf("interface %s: evpn ethernet-segment %d is on %s already", p.Name, p.EthernetSegment, o)
			}
			used[p.EthernetSegment] = p.Name
		}
	}
	return nil
}

func (e *EVPNConfig) segment(id int) *EVPNSegment {
	if e == nil {
		return nil
	}
	for i := range e.Segments {
		if e.Segments[i].ID == id {
			return &e.Segments[i]
		}
	}
	return nil
}

// segmentOf is the described segment a port-channel is in.
func (c *Config) segmentOf(port string) *EVPNSegment {
	if p := c.L2.port(port); p != nil && p.EthernetSegment != 0 {
		if s := c.EVPN.segment(p.EthernetSegment); s != nil && s.complete() {
			return s
		}
	}
	return nil
}

// hasSegments: a port-channel is attached to an Ethernet segment.
func (c *Config) hasSegments() bool {
	return c.L2 != nil && slices.ContainsFunc(c.L2.Ports, func(p L2Port) bool { return c.segmentOf(p.Name) != nil })
}

// mhSegPlan is one attached segment as the EVPN instance runs it.
type mhSegPlan struct {
	ID      int
	ESI     esiID
	Port    string   // the port-channel
	Members []string // its member links
	Shut    []string // members configured "shutdown": never brought up
	LACP    bool
	LACPMAC string
	Alg     uint8
	Pref    uint16
	Wait    int
	Access  map[uint32]string // VNI -> access port (the port-channel or a subinterface of it)
	Single  bool              // single-active
	NonRev  bool              // df-election non-revertive
	AC      bool              // df-election access-driven
	// SubVLANs are the tags of the port-channel's subinterfaces
	SubVLANs []uint16
	Tags     map[uint32]uint32 // MPLS: instance -> Ethernet tag of the modulo election
}

// tag is the number the modulo election takes for a VNI.
func (s *mhSegPlan) tag(vni uint32) uint32 {
	if t, ok := s.Tags[vni]; ok {
		return t
	}
	return vni
}

// mhPlan is the multihoming part of a configuration.
type mhPlan struct {
	Segs    []mhSegPlan
	Idle    []mhIdle
	Uplinks []string // interfaces with core-tracking
	Delay   int      // seconds the member links stay down after a start or a return of the uplinks
	Hold    int      // seconds a MAC no VTEP hears any more stays on its segment
	Aging   int      // seconds after which a silent MAC counts as not heard
}

// mhIdle is a segment or a port that is configured but not in use, and why.
type mhIdle struct {
	ID   int    `json:"id"`
	Port string `json:"port,omitempty"`
	Why  string `json:"why"`
}

func planMH(c *Config) mhPlan {
	p := planSegments(c)
	if c.EVPN != nil && len(c.EVPN.Instances) > 0 { // those of EVPN over MPLS (evpn_mpls_config.go)
		mpls := planMHMPLS(c)
		p.Segs = slices.DeleteFunc(p.Segs, func(s mhSegPlan) bool {
			return slices.ContainsFunc(mpls.Segs, func(m mhSegPlan) bool { return m.ESI == s.ESI })
		})
	}
	return p
}

func planSegments(c *Config) mhPlan {
	p := mhPlan{Delay: mhDelayDefault, Hold: mhHoldDefault, Aging: 300}
	if c.EVPN == nil {
		return p
	}
	p.Delay, p.Hold = intOr(c.EVPN.DelayRestore, mhDelayDefault), intOr(c.EVPN.MACHold, mhHoldDefault)
	port := map[int]string{}
	if c.L2 != nil {
		for _, lp := range c.L2.Ports {
			if lp.CoreTracking {
				p.Uplinks = append(p.Uplinks, lp.Name)
			}
			if lp.EthernetSegment != 0 {
				port[lp.EthernetSegment] = lp.Name
				if c.EVPN.segment(lp.EthernetSegment) == nil {
					p.Idle = append(p.Idle, mhIdle{lp.EthernetSegment, lp.Name, "the segment is not described (l2vpn evpn ethernet-segment)"})
				}
			}
		}
	}
	for _, s := range c.EVPN.Segments {
		name := port[s.ID]
		switch {
		case !s.complete():
			p.Idle = append(p.Idle, mhIdle{s.ID, name, "no identifier"})
			continue
		case name == "":
			p.Idle = append(p.Idle, mhIdle{s.ID, "", "no port-channel is in the segment"})
			continue
		}
		esi, err := s.esi()
		if err != nil {
			continue // validateMH refused it
		}
		sp := mhSegPlan{ID: s.ID, ESI: esi, Port: name, LACPMAC: s.lacpMAC(), Alg: dfAlgPref,
			Pref: uint16(intOr(s.DFPref, dfPrefDefault)), Wait: intOr(s.DFWait, mhWaitDefault), Access: map[uint32]string{}, Tags: map[uint32]uint32{}}
		switch s.DFAlgorithm {
		case "modulo":
			sp.Alg = dfAlgModulo
		case "hrw":
			sp.Alg = dfAlgHRW
		case "lowest-preference":
			sp.Alg = dfAlgLowest
		}
		sp.NonRev, sp.AC = s.DFNonRevertive, s.DFAccessDriven
		for _, ic := range c.Interfaces {
			if parent, _, sub := subInterface(ic.Name); sub && parent == name {
				sp.SubVLANs = append(sp.SubVLANs, uint16(ic.vlan()))
			}
		}
		slices.Sort(sp.SubVLANs)
		sp.SubVLANs = slices.Compact(sp.SubVLANs)
		if s.Redundancy == "single-active" {
			// a server or switch that saw one LACP partner would use both links
			sp.Single, sp.LACPMAC = true, s.LACPSystemMAC
		}
		for _, lp := range c.L2.Ports {
			if lp.ChannelGroup != 0 && channelDev(lp.ChannelGroup) == name {
				sp.Members = append(sp.Members, lp.Name)
				sp.LACP = lp.ChannelMode != "on"
				if c.ifaceShutdown(lp.Name) {
					sp.Shut = append(sp.Shut, lp.Name)
				}
			}
		}
		for _, v := range c.EVPN.VNIs {
			for _, ap := range v.Ports {
				if parent, _, sub := subInterface(ap.Name); ap.Name == name || sub && parent == name {
					sp.Access[v.VNI] = ap.Name
				}
			}
		}
		p.Segs = append(p.Segs, sp)
	}
	return p
}

// ---------------------------------------------------------------- links held down

// A VTEP that cannot forward yet (it has just started, or lost its uplinks) keeps the
// member links of its segments down, so that the server or switch uses the other
// VTEPs. The layer 2 unit runs before EVPN and brings the members up; it asks here
// first (planL2).
var (
	mhProcStart = time.Now()
	mhLinks     mhLinkState
	mhLinksMPLS mhLinkState // of the instances over MPLS

	// The units of the router are being started. This may take longer than the start-up
	// delay, which says nothing then.
	routerStarting atomic.Bool
)

type mhLinkState struct {
	sync.Mutex
	set   bool            // EVPN runs and decides
	held  map[string]bool // members it keeps down
	until time.Time       // start-up delay in progress, kept across restarts of the unit
}

// mhHeld are the member links the layer 2 unit must leave down.
func mhHeld(c *Config) map[string]bool {
	out := mhLinks.heldFor(c, planMH)
	if c.EVPN != nil && len(c.EVPN.Instances) > 0 {
		if m := mhLinksMPLS.heldFor(c, planMHMPLS); out == nil {
			out = m
		} else {
			maps.Copy(out, m)
		}
	}
	return out
}

func (l *mhLinkState) heldFor(c *Config, plan func(*Config) mhPlan) map[string]bool {
	l.Lock()
	defer l.Unlock()
	if l.set {
		out := map[string]bool{}
		for n := range l.held {
			out[n] = true
		}
		return out
	}
	if !c.hasSegments() {
		return nil
	}
	p := plan(c)
	if p.Delay == 0 || !routerStarting.Load() && time.Since(mhProcStart) >= time.Duration(p.Delay)*time.Second {
		return nil
	}
	out := map[string]bool{}
	for _, s := range p.Segs {
		for _, m := range s.Members {
			out[m] = true
		}
	}
	return out
}

// ---------------------------------------------------------------- grammar

func (b *iosB) evpnConf() *EVPNConfig {
	if b.c.EVPN == nil {
		b.c.EVPN = &EVPNConfig{}
	}
	return b.c.EVPN
}

// evpnSegmentNode is "l2vpn evpn ethernet-segment N", which enters the segment's mode.
func evpnSegmentNode() *cliNode {
	return kw("ethernet-segment", "Ethernet segment: one port-channel shared with other VTEPs",
		param("<1-65535>", "Segment number, the same on every VTEP of the segment").enter(modeEVPNES).set(func(b *iosB, t []string) error {
			e := b.evpnConf()
			b.evpnES = atoi(t[3])
			if e.segment(b.evpnES) == nil {
				e.Segments = append(e.Segments, EVPNSegment{ID: b.evpnES})
			}
			return nil
		}))
}

// evpnSegmentGlobals are the lines of "l2vpn evpn" mode about all segments.
func evpnSegmentGlobals() *cliNode {
	return kw("ethernet-segment", "Settings of all Ethernet segments",
		kw("delay-restore", "Keep the segments' links down after a start and after the uplinks return",
			kw("time", "Delay",
				param("<0-3600>", "Seconds (default 180)").set(func(b *iosB, t []string) error {
					v := atoi(t[3])
					b.evpnConf().DelayRestore = &v
					return nil
				}))),
		kw("mac-holdtime", "How long a MAC that no VTEP of its segment hears any more is kept",
			param("<0-86400>", "Seconds (default 1080)").set(func(b *iosB, t []string) error {
				v := atoi(t[2])
				b.evpnConf().MACHold = &v
				return nil
			})))
}

func evpnSegmentMode() *cliNode {
	seg := func(f func(s *EVPNSegment, t []string) error) func(b *iosB, t []string) error {
		return func(b *iosB, t []string) error { return f(b.c.EVPN.segment(b.evpnES), t) }
	}
	mac := func(s string) (string, error) {
		if err := unicastMAC(s); err != nil {
			return "", err
		}
		m, _ := net.ParseMAC(s)
		return m.String(), nil
	}
	num := func(dst func(s *EVPNSegment) **int) func(b *iosB, t []string) error {
		return seg(func(s *EVPNSegment, t []string) error { v := atoi(t[2]); *dst(s) = &v; return nil })
	}
	return kw("", "",
		kw("identifier", "Ethernet segment identifier (ESI), the same on every VTEP of the segment",
			kw("type", "ESI type",
				kw("0", "Nine octets chosen by the operator",
					param("WORD", "00.11.22.33.44.55.66.77.88").set(seg(func(s *EVPNSegment, t []string) error {
						v, err := parseESIValue(t[3])
						if err != nil {
							return err
						}
						o := strings.Split(esiID(append([]byte{0}, v[:]...)).String(), ":")
						s.ESIValue, s.SystemMAC = strings.Join(o[1:], "."), ""
						return nil
					})).key(1)),
				kw("3", "Made from a system MAC address and the segment number",
					kw("system-mac", "System MAC address, the same on every VTEP; also the LACP system ID",
						param("H.H.H", "MAC address").set(seg(func(s *EVPNSegment, t []string) (err error) {
							s.ESIValue = ""
							s.SystemMAC, err = mac(t[4])
							return err
						})).key(1))))),
		kw("lacp", "LACP settings of the segment's port-channel",
			kw("system-mac", "LACP system ID (default: the system MAC of a type 3 identifier)",
				param("H.H.H", "MAC address").set(seg(func(s *EVPNSegment, t []string) (err error) {
					s.LACPSystemMAC, err = mac(t[2])
					return err
				})))),
		kw("redundancy", "How many VTEPs forward for the segment",
			kw("all-active", "All of them (default)").set(seg(func(s *EVPNSegment, _ []string) error { s.Redundancy = "all-active"; return nil })).key(1),
			kw("single-active", "Only the designated forwarder of each VNI, bridge domain or service").set(seg(func(s *EVPNSegment, _ []string) error { s.Redundancy = "single-active"; return nil })).key(1)),
		kw("df-election", "Designated forwarder election (who sends broadcasts to the segment)",
			kw("algorithm", "Election algorithm",
				kw("preference", "The highest preference wins, then the lowest address (default)").set(seg(func(s *EVPNSegment, _ []string) error { s.DFAlgorithm = "preference"; return nil })).key(2),
				kw("lowest-preference", "The lowest preference wins, then the lowest address").set(seg(func(s *EVPNSegment, _ []string) error { s.DFAlgorithm = "lowest-preference"; return nil })).key(2),
				kw("hrw", "Highest random weight (RFC 8584): spreads the VNIs, and moves only those of a lost VTEP").set(seg(func(s *EVPNSegment, _ []string) error { s.DFAlgorithm = "hrw"; return nil })).key(2),
				kw("modulo", "RFC 7432 service carving: by VNI").set(seg(func(s *EVPNSegment, _ []string) error { s.DFAlgorithm = "modulo"; return nil })).key(2)),
			kw("preference", "Preference of this VTEP",
				param("<0-65535>", "Preference (default 32767)").set(num(func(s *EVPNSegment) **int { return &s.DFPref }))),
			kw("non-revertive", "Do not take the role back from the VTEP that has it (with a preference algorithm)").set(seg(func(s *EVPNSegment, _ []string) error { s.DFNonRevertive = true; return nil })),
			kw("access-driven", "Count only the VTEPs that have the VNI on the segment; on every VTEP of it").set(seg(func(s *EVPNSegment, _ []string) error { s.DFAccessDriven = true; return nil })),
			kw("wait-time", "Time to hear of the other VTEPs before the first election",
				param("<0-300>", "Seconds (default 3)").set(num(func(s *EVPNSegment) **int { return &s.DFWait })))),
	)
}

// evpnInterfaceNode is "evpn ..." in interface configuration mode.
func evpnInterfaceNode() *cliNode {
	return kw("evpn", "EVPN multihoming",
		kw("ethernet-segment", "Put the port-channel into an Ethernet segment",
			param("<1-65535>", "Segment number").set(func(b *iosB, t []string) error {
				b.l2Port(b.iface).EthernetSegment = atoi(t[2])
				return nil
			})),
		kw("multihoming", "EVPN multihoming",
			kw("core-tracking", "This is an uplink: when all of them are down, the segments' links are taken down").set(func(b *iosB, _ []string) error {
				b.l2Port(b.iface).CoreTracking = true
				return nil
			})))
}

func evpnInterfaceLines(p L2Port) (out []string) {
	if p.EthernetSegment != 0 {
		out = append(out, fmt.Sprintf("evpn ethernet-segment %d", p.EthernetSegment))
	}
	if p.CoreTracking {
		out = append(out, "evpn multihoming core-tracking")
	}
	return out
}

// onlyBlocks: nothing but instances and segments is configured.
func (e *EVPNConfig) onlyBlocks() bool {
	return len(e.Instances)+len(e.Segments) > 0 && e.VTEP == "" && len(e.VNIs) == 0 &&
		e.RouterID == "" && e.DelayRestore == nil && e.MACHold == nil && e.MACDuplication == nil && e.IPDuplication == nil
}

func renderEVPNGlobals(w func(int, string, ...any), e *EVPNConfig) {
	if e.RouterID != "" {
		w(1, "router-id %s", e.RouterID)
	}
	if e.DelayRestore != nil {
		w(1, "ethernet-segment delay-restore time %d", *e.DelayRestore)
	}
	if e.MACHold != nil {
		w(1, "ethernet-segment mac-holdtime %d", *e.MACHold)
	}
	if d := e.MACDuplication; d != nil {
		w(1, "%s", d.line("mac"))
	}
	if d := e.IPDuplication; d != nil {
		w(1, "%s", d.line("ip"))
	}
}

func renderEVPNSegments(w func(int, string, ...any), sep func(), e *EVPNConfig) {
	for _, s := range e.Segments {
		w(0, "l2vpn evpn ethernet-segment %d", s.ID)
		if s.ESIValue != "" {
			w(1, "identifier type 0 %s", s.ESIValue)
		}
		if s.SystemMAC != "" {
			w(1, "identifier type 3 system-mac %s", s.SystemMAC)
		}
		if s.LACPSystemMAC != "" {
			w(1, "lacp system-mac %s", s.LACPSystemMAC)
		}
		if s.Redundancy != "" {
			w(1, "redundancy %s", s.Redundancy)
		}
		if s.DFAlgorithm != "" {
			w(1, "df-election algorithm %s", s.DFAlgorithm)
		}
		if s.DFPref != nil {
			w(1, "df-election preference %d", *s.DFPref)
		}
		if s.DFNonRevertive {
			w(1, "df-election non-revertive")
		}
		if s.DFAccessDriven {
			w(1, "df-election access-driven")
		}
		if s.DFWait != nil {
			w(1, "df-election wait-time %d", *s.DFWait)
		}
		sep()
	}
}
