package main

// Quality of service, configured as on IOS (Modular QoS CLI): class-maps classify,
// policy-maps act on the classes, and "service-policy input|output" attaches a
// policy to an interface. See docs/qos.md.
//
//   class-map match-any VOICE
//    match dscp ef
//   policy-map CHILD
//    class VOICE
//     priority 1000
//    class class-default
//     fair-queue
//   policy-map WAN
//    class class-default
//     shape average 20000000
//     service-policy CHILD
//   interface eth0
//    service-policy output WAN
//
// This file is the model and its validation; qos_plan.go turns it into nftables
// (classification, policing, marking) and tc (queues) and qos_unit.go applies it.

import (
	"errors"
	"fmt"
	"slices"
)

// QoSConfig is the "qos" section of the configuration.
type QoSConfig struct {
	ClassMaps  []QoSClassMap  `json:"class_maps,omitempty"`
	PolicyMaps []QoSPolicyMap `json:"policy_maps,omitempty"`
	Interfaces []QoSInterface `json:"interfaces,omitempty"`
	// ControlPlane is "control-plane / service-policy input NAME" (copp.go)
	ControlPlane string `json:"control_plane,omitempty"`
}

// QoSClassMap is "class-map [match-any|match-all] NAME". IOS's default is match-all.
type QoSClassMap struct {
	Name     string     `json:"name"`
	MatchAny bool       `json:"match_any,omitempty"`
	Matches  []QoSMatch `json:"matches,omitempty"`
}

// QoSMatch is one "match [not] ..." line; exactly one criterion is set.
type QoSMatch struct {
	Not         bool   `json:"not,omitempty"`
	Any         bool   `json:"any,omitempty"`
	DSCP        []int  `json:"dscp,omitempty"`
	Precedence  []int  `json:"precedence,omitempty"`
	AccessGroup string `json:"access_group,omitempty"` // an IPv4 and/or IPv6 access list
	Protocol    string `json:"protocol,omitempty"`     // ip, ipv6 or an application (nbar_config.go)
	ServerName  string `json:"server_name,omitempty"`  // "match protocol tls server-name NAME" (qos_tune.go)
	LengthMin   int    `json:"length_min,omitempty"`   // "match packet length min N max M"
	LengthMax   int    `json:"length_max,omitempty"`
	// qos_vlan.go
	InputInterface string `json:"input_interface,omitempty"` // "match input-interface IF"
	VLANs          []int  `json:"vlans,omitempty"`           // "match vlan N N-M", sorted
	CoS            []int  `json:"cos,omitempty"`             // "match cos N...": 802.1p of the received frame
}

// QoSPolicyMap is "policy-map NAME". Default is "class class-default", which takes
// what no other class matched.
type QoSPolicyMap struct {
	Name    string     `json:"name"`
	Classes []QoSClass `json:"classes,omitempty"`
	Default *QoSClass  `json:"class_default,omitempty"`
}

// QoSClass is a class in a policy-map and its actions.
type QoSClass struct {
	Class string `json:"class,omitempty"` // empty for class-default

	BandwidthKbps      uint64     `json:"bandwidth_kbps,omitempty"`      // bandwidth N
	BandwidthPercent   int        `json:"bandwidth_percent,omitempty"`   // bandwidth percent N
	BandwidthRemaining int        `json:"bandwidth_remaining,omitempty"` // bandwidth remaining percent N
	PriorityKbps       uint64     `json:"priority_kbps,omitempty"`       // priority N [BURST]
	PriorityPercent    int        `json:"priority_percent,omitempty"`    // priority percent N [BURST]
	PriorityBurst      uint64     `json:"priority_burst,omitempty"`      // bytes
	ShapeBps           uint64     `json:"shape_bps,omitempty"`           // shape average N
	ShapePercent       int        `json:"shape_percent,omitempty"`       // shape average percent N
	ShapeOverhead      int        `json:"shape_overhead,omitempty"`      // ... account user-defined N (qos_tune.go)
	ShapeATM           bool       `json:"shape_atm,omitempty"`           // ... atm
	ExcessPriority     int        `json:"excess_priority,omitempty"`     // 1 borrows first ... 7 last
	FairQueue          string     `json:"fair_queue,omitempty"`          // fq-codel ("fair-queue") or cake
	CakeNAT            bool       `json:"cake_nat,omitempty"`
	CakeHosts          string     `json:"cake_hosts,omitempty"`    // dual-srchost ...; "" is cake's default
	CakeOverhead       int        `json:"cake_overhead,omitempty"` // bytes, from the IP packet
	QueueLimit         int        `json:"queue_limit,omitempty"`   // packets
	RandomDetect       bool       `json:"random_detect,omitempty"`
	Police             *QoSPolice `json:"police,omitempty"`
	SetDSCP            *int       `json:"set_dscp,omitempty"`
	SetPrecedence      *int       `json:"set_precedence,omitempty"`
	SetCoS             *int       `json:"set_cos,omitempty"`        // 802.1p of the sent frame (qos_vlan.go)
	ServicePolicy      string     `json:"service_policy,omitempty"` // child policy
}

// QoSPolice is "police cir BPS [bc BYTES] [pir BPS] [be BYTES] conform-action A
// exceed-action A [violate-action A]", or in packets "police rate N pps [burst N
// packets] [peak-rate N pps] [peak-burst N packets] ..." (qos_police.go).
// Actions: transmit, drop, set-dscp-transmit and set-prec-transmit (both keep the
// DSCP value; a precedence is the class selector of eight times its value).
type QoSPolice struct {
	CIR uint64 `json:"cir,omitempty"` // bits per second, or packets per second with PPS
	Bc  uint64 `json:"bc,omitempty"`  // bytes; default max(1500, CIR/8/4); packets with PPS
	// PIR makes it the two-rate policer of RFC 2698; without it, Be or Violate
	// make it the single-rate three-colour policer of RFC 2697.
	PIR         uint64 `json:"pir,omitempty"`
	Be          uint64 `json:"be,omitempty"` // excess burst, or peak burst with PIR
	PPS         bool   `json:"pps,omitempty"`
	Conform     string `json:"conform,omitempty"`
	ConformDSCP int    `json:"conform_dscp,omitempty"`
	Exceed      string `json:"exceed,omitempty"`
	ExceedDSCP  int    `json:"exceed_dscp,omitempty"`
	Violate     string `json:"violate,omitempty"` // "" is the exceed action, as on IOS
	ViolateDSCP int    `json:"violate_dscp,omitempty"`
}

// QoSInterface is "service-policy input|output NAME" on an interface.
type QoSInterface struct {
	Name   string `json:"name"`
	Input  string `json:"input,omitempty"`
	Output string `json:"output,omitempty"`
	// PreClassify is "qos pre-classify" on a WireGuard interface (qos_preclass.go)
	PreClassify bool `json:"pre_classify,omitempty"`
}

const qosClassDefault = "class-default"

// qosMaxClasses bounds the classes of one attached policy tree.
const qosMaxClasses = 500

func (q *QoSConfig) classMap(name string) *QoSClassMap {
	for i := range q.ClassMaps {
		if q.ClassMaps[i].Name == name {
			return &q.ClassMaps[i]
		}
	}
	return nil
}

func (q *QoSConfig) policyMap(name string) *QoSPolicyMap {
	for i := range q.PolicyMaps {
		if q.PolicyMaps[i].Name == name {
			return &q.PolicyMaps[i]
		}
	}
	return nil
}

func (q *QoSConfig) iface(name string) *QoSInterface {
	for i := range q.Interfaces {
		if q.Interfaces[i].Name == name {
			return &q.Interfaces[i]
		}
	}
	return nil
}

// all lists the classes of a policy, class-default last (always present).
func (pm *QoSPolicyMap) all() []QoSClass {
	out := slices.Clone(pm.Classes)
	if pm.Default != nil {
		d := *pm.Default
		d.Class = qosClassDefault
		return append(out, d)
	}
	return append(out, QoSClass{Class: qosClassDefault})
}

// queuing says whether a class asks for a queue of its own (tc), not only for
// classification, policing or marking (nftables).
func (cl *QoSClass) queuing() bool {
	return cl.BandwidthKbps != 0 || cl.BandwidthPercent != 0 || cl.BandwidthRemaining != 0 ||
		cl.PriorityKbps != 0 || cl.PriorityPercent != 0 || cl.ShapeBps != 0 || cl.ShapePercent != 0 ||
		cl.FairQueue != "" || cl.QueueLimit != 0 || cl.RandomDetect || cl.ExcessPriority != 0
}

// queuing says whether a policy (with its children) needs queues on the interface.
func (q *QoSConfig) queuing(pm *QoSPolicyMap) bool {
	for _, cl := range pm.all() {
		if cl.queuing() {
			return true
		}
		if cl.ServicePolicy != "" {
			if ch := q.policyMap(cl.ServicePolicy); ch != nil && q.queuing(ch) {
				return true
			}
		}
	}
	return false
}

func validDSCP(v int) error {
	if v < 0 || v > 63 {
		return fmt.Errorf("DSCP %d is out of range (0-63)", v)
	}
	return nil
}

func validatePoliceAction(what, a string, dscp int) error {
	switch a {
	case "", "transmit", "drop":
		return nil
	case "set-dscp-transmit":
		return validDSCP(dscp)
	case "set-prec-transmit":
		if dscp%8 != 0 {
			return fmt.Errorf("%s set-prec-transmit: DSCP %d is not a precedence (a multiple of 8)", what, dscp)
		}
		return validDSCP(dscp)
	}
	return fmt.Errorf("%s %q: transmit, drop, set-dscp-transmit or set-prec-transmit", what, a)
}

func validateQoSMatch(c *Config, cm *QoSClassMap, m QoSMatch) error {
	n := 0
	for _, set := range []bool{m.Any, len(m.DSCP) > 0, len(m.Precedence) > 0, m.AccessGroup != "", m.Protocol != "", m.ServerName != "", m.LengthMin != 0 || m.LengthMax != 0,
		m.InputInterface != "", len(m.VLANs) > 0, len(m.CoS) > 0} {
		if set {
			n++
		}
	}
	if n != 1 {
		return errors.New("a match line needs exactly one criterion")
	}
	if len(m.DSCP) > 8 || len(m.Precedence) > 8 {
		return errors.New("match dscp/precedence takes at most 8 values")
	}
	for _, v := range m.DSCP {
		if err := validDSCP(v); err != nil {
			return err
		}
	}
	for _, v := range m.Precedence {
		if v < 0 || v > 7 {
			return fmt.Errorf("precedence %d is out of range (0-7)", v)
		}
	}
	switch m.Protocol {
	case "", "ip", "ipv6":
	default: // an application (nbar_config.go)
		if err := nbarKnown(c, m.Protocol); err != nil {
			return err
		}
	}
	if m.ServerName != "" {
		if err := validNBARPattern(m.ServerName); err != nil {
			return err
		}
	}
	if m.LengthMin != 0 || m.LengthMax != 0 {
		if m.LengthMin < 0 || m.LengthMax < 0 || m.LengthMin > 65535 || m.LengthMax > 65535 ||
			(m.LengthMax != 0 && m.LengthMax < m.LengthMin) {
			return errors.New("match packet length: min and max must be 1-65535 with min <= max")
		}
	}
	if m.AccessGroup != "" {
		if m.Not {
			return errors.New("match not access-group is not supported: put the deny entries in the access list")
		}
		if c.Firewall == nil || !aclExists(c.Firewall, m.AccessGroup) {
			return fmt.Errorf("access list %s is not configured", m.AccessGroup)
		}
		if _, err := qosACLRules(c, m.AccessGroup); err != nil {
			return err
		}
	}
	if err := validateQoSMatchL2(m); err != nil { // qos_vlan.go
		return err
	}
	if m.Any && m.Not {
		return errors.New("match not any matches nothing")
	}
	return nil
}

func validateQoSClass(q *QoSConfig, pm *QoSPolicyMap, cl QoSClass) error {
	name := cl.Class
	if name == "" {
		name = qosClassDefault
	}
	where := fmt.Sprintf("policy-map %s class %s", pm.Name, name)
	bw := 0
	for _, set := range []bool{cl.BandwidthKbps != 0, cl.BandwidthPercent != 0, cl.BandwidthRemaining != 0, cl.PriorityKbps != 0, cl.PriorityPercent != 0} {
		if set {
			bw++
		}
	}
	if bw > 1 {
		return fmt.Errorf("%s: bandwidth and priority exclude each other (one of them, once)", where)
	}
	if cl.PriorityBurst != 0 && cl.PriorityKbps == 0 && cl.PriorityPercent == 0 {
		return fmt.Errorf("%s: a priority burst needs a priority rate", where)
	}
	for _, p := range []int{cl.BandwidthPercent, cl.BandwidthRemaining, cl.PriorityPercent, cl.ShapePercent} {
		if p < 0 || p > 100 {
			return fmt.Errorf("%s: percent must be 1-100", where)
		}
	}
	if cl.ShapeBps != 0 && cl.ShapePercent != 0 {
		return fmt.Errorf("%s: one shape average", where)
	}
	if cl.ShapeBps != 0 && cl.ShapeBps < 8000 {
		return fmt.Errorf("%s: shape average must be at least 8000 bit/s", where)
	}
	if cl.BandwidthKbps != 0 && cl.BandwidthKbps < 8 || cl.PriorityKbps != 0 && cl.PriorityKbps < 8 {
		return fmt.Errorf("%s: bandwidth and priority are at least 8 kbit/s", where)
	}
	switch cl.FairQueue {
	case "", "fq-codel", "cake":
	default:
		return fmt.Errorf("%s: fair-queue %q: fq-codel or cake", where, cl.FairQueue)
	}
	if cl.FairQueue != "" && cl.RandomDetect {
		return fmt.Errorf("%s: fair-queue and random-detect exclude each other", where)
	}
	if err := validateQoSTuning(&cl); err != nil { // qos_tune.go
		return fmt.Errorf("%s: %w", where, err)
	}
	if cl.FairQueue == "cake" && cl.QueueLimit != 0 {
		return fmt.Errorf("%s: cake has no queue-limit in packets", where)
	}
	if cl.QueueLimit < 0 || cl.QueueLimit > 65535 {
		return fmt.Errorf("%s: queue-limit must be 1-65535 packets", where)
	}
	if p := cl.Police; p != nil {
		if err := p.validateRates(); err != nil { // qos_police.go
			return fmt.Errorf("%s: %w", where, err)
		}
		if err := validatePoliceAction("conform-action", p.Conform, p.ConformDSCP); err != nil {
			return fmt.Errorf("%s: %w", where, err)
		}
		if err := validatePoliceAction("exceed-action", p.Exceed, p.ExceedDSCP); err != nil {
			return fmt.Errorf("%s: %w", where, err)
		}
		if err := validatePoliceAction("violate-action", p.Violate, p.ViolateDSCP); err != nil {
			return fmt.Errorf("%s: %w", where, err)
		}
	}
	if cl.SetDSCP != nil && cl.SetPrecedence != nil {
		return fmt.Errorf("%s: set dscp and set precedence exclude each other", where)
	}
	if cl.SetDSCP != nil {
		if err := validDSCP(*cl.SetDSCP); err != nil {
			return fmt.Errorf("%s: %w", where, err)
		}
	}
	if cl.SetPrecedence != nil && (*cl.SetPrecedence < 0 || *cl.SetPrecedence > 7) {
		return fmt.Errorf("%s: set precedence must be 0-7", where)
	}
	if cl.SetCoS != nil && (*cl.SetCoS < 0 || *cl.SetCoS > 7) {
		return fmt.Errorf("%s: set cos must be 0-7", where)
	}
	if cl.ServicePolicy != "" {
		ch := q.policyMap(cl.ServicePolicy)
		switch {
		case ch == nil:
			return fmt.Errorf("%s: service-policy %s is not configured", where, cl.ServicePolicy)
		}
		if q.queuing(ch) && cl.ShapeBps == 0 && cl.ShapePercent == 0 && cl.BandwidthKbps == 0 && cl.BandwidthPercent == 0 && cl.BandwidthRemaining == 0 {
			return fmt.Errorf("%s: a child policy with queuing actions needs \"shape average\" or \"bandwidth\" in the parent class", where)
		}
		if cl.FairQueue != "" || cl.RandomDetect || cl.QueueLimit != 0 {
			return fmt.Errorf("%s: a class with a child policy has no queue of its own (move fair-queue, random-detect and queue-limit into the child)", where)
		}
	}
	return nil
}

func qosClassPtrs(cls []QoSClass) []*QoSClass {
	out := make([]*QoSClass, len(cls))
	for i := range cls {
		out[i] = &cls[i]
	}
	return out
}

// validatePolicyRates checks what can be checked without the link rate.
func validatePolicyRates(pm *QoSPolicyMap) error {
	var pct, rem int
	var abs, rel, remUsed, absBW bool
	for _, cl := range pm.all() {
		pct += cl.BandwidthPercent + cl.PriorityPercent
		rem += cl.BandwidthRemaining
		abs = abs || cl.BandwidthKbps != 0 || cl.PriorityKbps != 0
		absBW = absBW || cl.BandwidthKbps != 0 || cl.BandwidthPercent != 0
		rel = rel || cl.BandwidthPercent != 0 || cl.PriorityPercent != 0
		remUsed = remUsed || cl.BandwidthRemaining != 0
	}
	if abs && rel {
		return fmt.Errorf("policy-map %s: use either kbit/s or percent for bandwidth and priority, not both", pm.Name)
	}
	if remUsed && absBW {
		return fmt.Errorf("policy-map %s: bandwidth remaining percent cannot be mixed with bandwidth", pm.Name)
	}
	if pct > 100 {
		return fmt.Errorf("policy-map %s: bandwidth and priority add up to %d%%", pm.Name, pct)
	}
	if rem > 100 {
		return fmt.Errorf("policy-map %s: bandwidth remaining adds up to %d%%", pm.Name, rem)
	}
	return nil
}

// qosMaxLevels is how deep policies nest, as on IOS.
const qosMaxLevels = 3

// levels is the depth of a policy tree, qosMaxLevels+1 when it is deeper (or a
// loop). It runs before everything that walks the tree.
func (q *QoSConfig) levels(pm *QoSPolicyMap, limit int) int {
	if limit == 0 {
		return 1
	}
	n := 0
	for _, cl := range pm.all() {
		if ch := q.policyMap(cl.ServicePolicy); ch != nil {
			n = max(n, q.levels(ch, limit-1))
		}
	}
	return n + 1
}

func (q *QoSConfig) treeSize(pm *QoSPolicyMap) int {
	n := 0
	for _, cl := range pm.all() {
		n++
		if ch := q.policyMap(cl.ServicePolicy); ch != nil {
			n += q.treeSize(ch)
		}
	}
	return n
}

// validateQoS checks the qos section.
func validateQoS(c *Config) error {
	q := c.QoS
	if q == nil {
		return nil
	}
	seen := map[string]bool{}
	for i := range q.ClassMaps {
		cm := &q.ClassMaps[i]
		if err := validObjName(cm.Name); err != nil {
			return fmt.Errorf("class-map: %w", err)
		}
		if cm.Name == qosClassDefault {
			return errors.New("class-map class-default is built in")
		}
		if seen[cm.Name] {
			return fmt.Errorf("class-map %s is configured twice", cm.Name)
		}
		seen[cm.Name] = true
		if len(cm.Matches) == 0 {
			return fmt.Errorf("class-map %s has no match line", cm.Name)
		}
		acls := 0
		for _, m := range cm.Matches {
			if err := validateQoSMatch(c, cm, m); err != nil {
				return fmt.Errorf("class-map %s: %w", cm.Name, err)
			}
			if m.AccessGroup != "" {
				acls++
			}
		}
		if !cm.MatchAny && acls > 1 {
			return fmt.Errorf("class-map %s: a match-all class-map takes one access-group", cm.Name)
		}
	}
	for i := range q.PolicyMaps { // before what walks the trees
		pm := &q.PolicyMaps[i]
		for _, cl := range pm.all() {
			if cl.ServicePolicy == pm.Name {
				return fmt.Errorf("policy-map %s class %s: a policy cannot contain itself", pm.Name, cl.Class)
			}
		}
		if q.levels(pm, qosMaxLevels) > qosMaxLevels {
			return fmt.Errorf("policy-map %s: its child policies are nested too deeply (three levels at most)", pm.Name)
		}
	}
	seen = map[string]bool{}
	for i := range q.PolicyMaps {
		pm := &q.PolicyMaps[i]
		for _, cl := range append(qosClassPtrs(pm.Classes), pm.Default) {
			if cl != nil && cl.Police != nil { // the defaults are stored as ""
				if cl.Police.Conform == "transmit" {
					cl.Police.Conform = ""
				}
				if cl.Police.Exceed == "drop" {
					cl.Police.Exceed = ""
				}
			}
		}
		if err := validObjName(pm.Name); err != nil {
			return fmt.Errorf("policy-map: %w", err)
		}
		if seen[pm.Name] {
			return fmt.Errorf("policy-map %s is configured twice", pm.Name)
		}
		seen[pm.Name] = true
		classes := map[string]bool{}
		for _, cl := range pm.Classes {
			if cl.Class == "" || cl.Class == qosClassDefault {
				return fmt.Errorf("policy-map %s: class-default goes in class_default", pm.Name)
			}
			if q.classMap(cl.Class) == nil {
				return fmt.Errorf("policy-map %s: class-map %s is not configured", pm.Name, cl.Class)
			}
			if classes[cl.Class] {
				return fmt.Errorf("policy-map %s: class %s appears twice", pm.Name, cl.Class)
			}
			classes[cl.Class] = true
		}
		for _, cl := range pm.all() {
			if err := validateQoSClass(q, pm, cl); err != nil {
				return err
			}
		}
		if err := validatePolicyRates(pm); err != nil {
			return err
		}
		if q.treeSize(pm) > qosMaxClasses {
			return fmt.Errorf("policy-map %s: more than %d classes", pm.Name, qosMaxClasses)
		}
	}
	seen = map[string]bool{}
	for _, qi := range q.Interfaces {
		if err := validIfname(qi.Name); err != nil {
			return fmt.Errorf("service-policy: %w", err)
		}
		if seen[qi.Name] {
			return fmt.Errorf("service-policy: interface %s appears twice", qi.Name)
		}
		seen[qi.Name] = true
		if err := q.validatePre(c, qi); err != nil {
			return err
		}
		if qi.Input == "" && qi.Output == "" && !qi.PreClassify {
			return fmt.Errorf("interface %s: service-policy without a policy", qi.Name)
		}
		for _, p := range []string{qi.Input, qi.Output} {
			if p != "" && q.policyMap(p) == nil {
				return fmt.Errorf("interface %s: service-policy %s: policy-map is not configured", qi.Name, p)
			}
		}
		if err := q.validateDirection(qi.Name, qi.Input, "input"); err != nil { // qos_vlan.go
			return err
		}
		if err := q.validateDirection(qi.Name, qi.Output, "output"); err != nil {
			return err
		}
	}
	return q.validateControlPlane() // copp.go
}

// qosVPPModes puts the ports with a service-policy in kernel mode: the queues,
// policers and markings are the kernel's (tc and nftables).
func qosVPPModes(c *Config, set func(name, why string)) {
	if c.QoS == nil {
		return
	}
	for _, qi := range c.QoS.Interfaces {
		if qi.Input == "" && qi.Output == "" {
			set(qi.Name, "qos pre-classify")
			continue
		}
		set(qi.Name, "service-policy (QoS)")
	}
}
