package main

// The QoS matches and actions that need the link the packet came from or goes to:
// "match input-interface", "match vlan", "match cos" and "set cos".
//
// Which packets a policy sees. A policy on an interface sees the packets of that
// device. On IOS a policy on a trunk's main interface covers its subinterfaces too;
// Linux has a device per VLAN, so a policy that uses vlan or cos also takes the
// packets of the port's subinterfaces (eth0.10 for eth0), except those with a policy
// of their own in that direction. Policies without these keywords are not changed.
//
// 802.1p. The kernel's VLAN device translates between the tag's priority and the
// packet's priority (skb->priority) with two maps, and nftables reads and sets the
// latter ("meta priority"). So:
//
//	match cos   ingress-qos-map PCP:4245:x0 on the VLAN devices; prerouting matches
//	            the value
//	set cos     without queues: meta priority 4244:x0, egress-qos-map 4244:x0:COS;
//	            with queues, the priority must name the HTB class (4242:N), so the
//	            class's own value is mapped to its cos
//
// The low digit of these values is 0: a default qdisc (pfifo_fast) takes its band
// from the low bits, and they must not move a packet out of the normal band.
//
// Input interface of a sent packet. nftables knows it in postrouting ("iifname"),
// but for a packet that came through a VRF it is the VRF device by then. The forward
// chain still knows the member ("meta sdifname"), and notes it in the priority
// (4243:x0), which postrouting matches.

import (
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os/exec"
	"slices"
	"strconv"
	"strings"
)

const (
	qosMajorIif = 0x4243 // the VRF member a packet arrived on
	qosMajorCoS = 0x4244 // "set cos" without queues
	qosMajorPCP = 0x4245 // the received tag's priority
)

// the directions of an attachment, as counters name them
const (
	qosDirIn  = "in"
	qosDirOut = "out"
	qosDirCP  = "cp"
	qosDirIFB = "ifb" // selecting the queue of received packets (qos_ingress.go)
)

type qosDev struct {
	name string
	vlan int // 0: untagged
}

// qosWhere is one attachment: its direction, interface and the devices it covers.
type qosWhere struct {
	c     *Config
	dir   string
	iface string
	devs  []qosDev
}

// set is the devices for iifname or oifname.
func (at *qosWhere) set() string {
	if len(at.devs) == 1 {
		return nftQuote(at.devs[0].name)
	}
	var names []string
	for _, d := range at.devs {
		names = append(names, nftQuote(d.name))
	}
	return "{ " + strings.Join(names, ", ") + " }"
}

// qosVLANOf is the VLAN whose tag an interface's packets carry, 0 for none.
func qosVLANOf(c *Config, name string) int {
	for _, ic := range c.Interfaces {
		if ic.Name == name && ic.vlan() != 0 {
			return ic.vlan()
		}
	}
	if m := sviRE.FindStringSubmatch(name); m != nil {
		return atoi(m[1])
	}
	_, v, _ := subInterface(name)
	return v
}

// qosUses says whether a policy tree has a class for which f holds.
func (q *QoSConfig) uses(pm *QoSPolicyMap, f func(cl *QoSClass, cm *QoSClassMap) bool) bool {
	if pm == nil {
		return false
	}
	for _, cl := range pm.all() {
		if f(&cl, q.classMap(cl.Class)) || cl.ServicePolicy != "" && q.uses(q.policyMap(cl.ServicePolicy), f) {
			return true
		}
	}
	return false
}

// matches makes a test on match lines one on classes.
func qosMatches(f func(m QoSMatch) bool) func(*QoSClass, *QoSClassMap) bool {
	return func(_ *QoSClass, cm *QoSClassMap) bool { return cm != nil && slices.ContainsFunc(cm.Matches, f) }
}

var (
	qosHasVLAN  = qosMatches(func(m QoSMatch) bool { return len(m.VLANs) > 0 })
	qosHasCoS   = qosMatches(func(m QoSMatch) bool { return len(m.CoS) > 0 })
	qosSetsCoS  = func(cl *QoSClass, _ *QoSClassMap) bool { return cl.SetCoS != nil }
	qosAnyQueue = func(cl *QoSClass, _ *QoSClassMap) bool { return cl.queuing() }
)

// qosAt is a policy's attachment to an interface.
func qosAt(c *Config, pm *QoSPolicyMap, dir, iface string) *qosWhere {
	at := &qosWhere{c: c, dir: dir, iface: iface, devs: []qosDev{{iface, qosVLANOf(c, iface)}}}
	q := c.QoS
	if !q.uses(pm, qosHasVLAN) && !q.uses(pm, qosHasCoS) && !q.uses(pm, qosSetsCoS) {
		return at
	}
	for _, ic := range c.Interfaces {
		if parent, _, ok := subInterface(ic.Name); !ok || parent != iface {
			continue
		}
		if own := q.iface(ic.Name); own != nil && (dir == qosDirOut && own.Output != "" || dir != qosDirOut && own.Input != "") {
			continue
		}
		at.devs = append(at.devs, qosDev{ic.Name, ic.vlan()})
	}
	return at
}

// qosTag is a priority value with a minor number whose low digit is 0.
func qosTag(major uint32, n int) string { return fmt.Sprintf("%x:%d0", major, n) }

func qosCoSPrio(major uint32, cos int) string { return qosTag(major, cos+1) }

// qosTagValue is the same value as a number, for "ip link".
func qosTagValue(major uint32, n int) uint32 {
	v, _ := strconv.ParseUint(strconv.Itoa(n)+"0", 16, 16)
	return major<<16 | uint32(v)
}

func qosLengthL3(neg string, lo, hi int) []qosCond {
	out := []qosCond{{"4", fmt.Sprintf("ip length %s%d-%d", neg, lo, hi)}}
	switch { // an IPv6 header holds the length without itself
	case hi >= 40:
		out = append(out, qosCond{"6", fmt.Sprintf("ip6 length %s%d-%d", neg, max(lo-40, 0), hi-40)})
	case neg != "":
		out = append(out, qosCond{"6", ""})
	}
	return out
}

// linkConds are the conditions of the matches of this file.
func (w *qosNftWriter) linkConds(m QoSMatch, at *qosWhere) []qosCond {
	neg := ""
	if m.Not {
		neg = "!= "
	}
	// a condition that is known now
	static := func(holds bool) []qosCond {
		if holds != m.Not {
			return []qosCond{{"", ""}}
		}
		return nil
	}
	switch {
	case m.InputInterface != "":
		member := at.c.vrfOf(m.InputInterface) != ""
		name := nftQuote(m.InputInterface)
		switch {
		case at.dir == qosDirIFB:
			return static(m.InputInterface == at.iface)
		case at.dir == qosDirCP && member:
			return []qosCond{{"", "meta sdifname " + neg + name}}
		case at.dir == qosDirOut && member:
			i := slices.Index(w.stash, m.InputInterface)
			if i < 0 {
				i = len(w.stash)
				w.stash = append(w.stash, m.InputInterface)
			}
			return []qosCond{{"", "meta priority " + neg + qosTag(qosMajorIif, i+1)}}
		}
		return []qosCond{{"", "iifname " + neg + name}}
	case len(m.VLANs) > 0:
		if at.dir == qosDirIFB {
			if v := at.devs[0].vlan; v != 0 { // the device took the tag off
				return static(slices.Contains(m.VLANs, v))
			}
			return []qosCond{{"", "vlan id { " + strings.ReplaceAll(formatVLANList(m.VLANs), ",", ", ") + " }"}}
		}
		var in []string
		for _, d := range at.devs {
			if d.vlan != 0 && slices.Contains(m.VLANs, d.vlan) {
				in = append(in, nftQuote(d.name))
			}
		}
		if len(in) == 0 {
			return static(false)
		}
		word := "iifname "
		if at.dir == qosDirOut {
			word = "oifname "
		}
		return []qosCond{{"", word + neg + "{ " + strings.Join(in, ", ") + " }"}}
	case len(m.CoS) > 0:
		if at.dir == qosDirIFB && at.devs[0].vlan == 0 { // the tag is still there
			var s []string
			for _, v := range m.CoS {
				s = append(s, strconv.Itoa(v))
			}
			return []qosCond{{"", "vlan pcp { " + strings.Join(s, ", ") + " }"}}
		}
		var out []qosCond
		all := qosCond{}
		for _, v := range m.CoS {
			e := "meta priority " + neg + qosCoSPrio(qosMajorPCP, v)
			out = append(out, qosCond{"", e})
			all.expr = strings.TrimSpace(all.expr + " " + e)
		}
		if m.Not {
			return []qosCond{all}
		}
		return out
	}
	return nil
}

// stashRules note the VRF member a forwarded packet arrived on.
func (w *qosNftWriter) stashRules() []string {
	var out []string
	for i, n := range w.stash {
		out = append(out, "meta sdifname "+nftQuote(n)+" meta priority set "+qosTag(qosMajorIif, i+1))
	}
	return out
}

// ---------------------------------------------------------------- validation

func validateQoSMatchL2(m QoSMatch) error {
	if m.InputInterface != "" {
		if err := validIfname(m.InputInterface); err != nil {
			return fmt.Errorf("match input-interface: %w", err)
		}
	}
	last := 0
	for _, v := range m.VLANs {
		if v < 1 || v > 4094 || v <= last {
			return fmt.Errorf("match vlan: %d: the VLANs must be 1-4094, in order", v)
		}
		last = v
	}
	if len(m.CoS) > 8 {
		return errors.New("match cos takes at most 8 values")
	}
	for i, v := range m.CoS {
		if v < 0 || v > 7 || slices.Contains(m.CoS[:i], v) {
			return fmt.Errorf("match cos: %d: values are 0-7, each once", v)
		}
	}
	return nil
}

// validateDirection refuses what a policy cannot do in the direction it is attached.
func (q *QoSConfig) validateDirection(iface, name, dir string) error {
	pm := q.policyMap(name)
	if pm == nil {
		return nil
	}
	fail := func(why string) error {
		return fmt.Errorf("interface %s: service-policy %s %s: %s", iface, dir, name, why)
	}
	if dir == "output" {
		if q.uses(pm, qosHasCoS) {
			return fail("match cos reads the tag of a received frame: use it in an input policy (and set dscp there, to match it on output)")
		}
		return nil
	}
	if q.uses(pm, qosSetsCoS) {
		return fail("set cos writes the tag of a sent frame: use it in an output policy")
	}
	if q.uses(pm, qosAnyQueue) && q.uses(pm, qosMatches(func(m QoSMatch) bool { return m.Not && (len(m.VLANs) > 0 || len(m.CoS) > 0) })) {
		return fail("match not vlan and match not cos cannot select a queue of received traffic")
	}
	return nil
}

// ---------------------------------------------------------------- grammar

func qosInputInterfaceNode(set func(b *iosB, t []string) error) *cliNode {
	return kw("input-interface", "Match the interface the packet arrived on", interfaceParam("Interface name").set(set).many())
}

func qosVLANNode(set func(b *iosB, t []string) error) *cliNode {
	return kw("vlan", "Match VLANs of a trunk", param("VLANS", "A VLAN or a range (1-4094, 10-20)").set(set).many().repeat())
}

func qosCoSNode(set func(b *iosB, t []string) error) *cliNode {
	return kw("cos", "Match the 802.1p priority of received frames", param("<0-7>", "Class of service").set(set).many().repeat())
}

// ---------------------------------------------------------------- the devices' maps

// qosVLANMap is what a VLAN device's priority maps must hold.
type qosVLANMap struct {
	Egress  map[uint32]int // packet priority -> cos
	Ingress bool           // cos -> packet priority
}

// qosVLANMaps are the maps every policy needs, by device.
func qosVLANMaps(c *Config) map[string]*qosVLANMap { return qosVLANMapsAt(c, nil) }

func qosVLANMapsAt(c *Config, st *qosState) map[string]*qosVLANMap {
	out := map[string]*qosVLANMap{}
	q := c.QoS
	if q == nil {
		return out
	}
	get := func(d qosDev) *qosVLANMap {
		if out[d.name] == nil {
			out[d.name] = &qosVLANMap{Egress: map[uint32]int{}}
		}
		return out[d.name]
	}
	for _, qi := range q.Interfaces {
		if pm := q.policyMap(qi.Input); q.uses(pm, qosHasCoS) {
			for _, d := range qosAt(c, pm, qosDirIn, qi.Name).devs {
				if d.vlan != 0 {
					get(d).Ingress = true
				}
			}
		}
		pm := q.policyMap(qi.Output)
		if !q.uses(pm, qosSetsCoS) {
			continue
		}
		want := map[uint32]int{}
		queued := qosQueued(q, pm)
		var walk func(nodes []*qosNode, cos *int)
		walk = func(nodes []*qosNode, cos *int) {
			for _, nd := range nodes {
				eff := cos
				if nd.Class.SetCoS != nil {
					eff = nd.Class.SetCoS
				}
				switch {
				case !nd.leaf():
					walk(nd.Children, eff)
				case eff == nil:
				case queued:
					want[qosMajor<<16|nd.Minor] = *eff
				default:
					want[qosTagValue(qosMajorCoS, *eff+1)] = *eff
				}
			}
		}
		walk(st.tree(q, pm, qosDirOut, qi.Name), nil)
		for _, d := range qosAt(c, pm, qosDirOut, qi.Name).devs {
			if d.vlan != 0 {
				for k, v := range want {
					get(d).Egress[k] = v
				}
			}
		}
	}
	return out
}

// qosNoTag says why vlan and cos have no effect on an attachment ("" when they have).
func qosNoTag(c *Config, pm *QoSPolicyMap, dir, iface string) string {
	q := c.QoS
	var what []string
	for _, u := range []struct {
		word string
		f    func(*QoSClass, *QoSClassMap) bool
	}{{"match vlan", qosHasVLAN}, {"match cos", qosHasCoS}, {"set cos", qosSetsCoS}} {
		if q.uses(pm, u.f) {
			what = append(what, u.word)
		}
	}
	if len(what) == 0 || slices.ContainsFunc(qosAt(c, pm, dir, iface).devs, func(d qosDev) bool { return d.vlan != 0 }) {
		return ""
	}
	return fmt.Sprintf("%s: %s has no VLAN tag and no configured dot1q subinterface", strings.Join(what, ", "), iface)
}

// qosIPRun runs ip(8); tests replace it.
var qosIPRun = func(args ...string) ([]byte, error) {
	out, err := exec.Command("ip", args...).CombinedOutput()
	if err != nil {
		return out, fmt.Errorf("ip %s: %s", strings.Join(args, " "), strings.TrimSpace(string(out)))
	}
	return out, nil
}

type qosVLANLink struct {
	Name string `json:"ifname"`
	Info struct {
		Data struct {
			Ingress []qosMapEntry `json:"ingress_qos"`
			Egress  []qosMapEntry `json:"egress_qos"`
		} `json:"info_data"`
	} `json:"linkinfo"`
}

type qosMapEntry struct {
	From uint32 `json:"from"`
	To   uint32 `json:"to"`
}

// qosOurPrio says whether a packet priority is one of ours.
func qosOurPrio(v uint32) bool { return v>>16 >= qosMajor && v>>16 <= qosMajorPCP }

// planQoSVLAN are the "ip link" arguments that bring the devices' maps in line; only
// entries with our priorities are ever changed.
func planQoSVLAN(links []qosVLANLink, want map[string]*qosVLANMap) [][]string {
	var out [][]string
	for _, l := range links {
		w := want[l.Name]
		if w == nil {
			w = &qosVLANMap{}
		}
		have := map[uint32]int{}
		for _, e := range l.Info.Data.Egress {
			if qosOurPrio(e.From) {
				have[e.From] = int(e.To)
			}
		}
		var eg, ing []string
		for _, k := range sortedPrios(w.Egress) {
			if have[k] != w.Egress[k] { // an absent entry is 0
				eg = append(eg, fmt.Sprintf("%d:%d", k, w.Egress[k]))
			}
		}
		for _, k := range sortedPrios(have) {
			if _, ok := w.Egress[k]; !ok && have[k] != 0 {
				eg = append(eg, fmt.Sprintf("%d:0", k))
			}
		}
		in := map[uint32]uint32{}
		for _, e := range l.Info.Data.Ingress {
			in[e.From] = e.To
		}
		for cos := range uint32(8) {
			v := qosTagValue(qosMajorPCP, int(cos)+1)
			switch {
			case w.Ingress && in[cos] != v:
				ing = append(ing, fmt.Sprintf("%d:%d", cos, v))
			case !w.Ingress && qosOurPrio(in[cos]):
				ing = append(ing, fmt.Sprintf("%d:0", cos))
			}
		}
		if len(eg)+len(ing) == 0 {
			continue
		}
		args := []string{"link", "set", "dev", l.Name, "type", "vlan"}
		if len(ing) > 0 {
			args = append(append(args, "ingress-qos-map"), ing...)
		}
		if len(eg) > 0 {
			args = append(append(args, "egress-qos-map"), eg...)
		}
		out = append(out, args)
	}
	return out
}

func sortedPrios(m map[uint32]int) []uint32 {
	out := make([]uint32, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}

// syncVLAN applies the maps. rt.mu is held.
func (rt *qosRuntime) syncVLAN(c *Config) {
	want := qosVLANMapsAt(c, rt.state)
	if len(want) == 0 && rt.vlanClean {
		return
	}
	data, err := qosIPRun("-d", "-j", "link", "show", "type", "vlan")
	if err != nil {
		if len(want) > 0 {
			slog.Warn("qos: cannot list the VLAN devices", "err", err)
		}
		return
	}
	var links []qosVLANLink
	if len(strings.TrimSpace(string(data))) > 0 {
		if err := json.Unmarshal(data, &links); err != nil {
			slog.Warn("qos: cannot read the VLAN devices", "err", err)
			return
		}
	}
	rt.vlanClean = len(want) == 0
	for _, args := range planQoSVLAN(links, want) {
		if _, err := qosIPRun(args...); err != nil {
			slog.Warn("qos: 802.1p map not applied", "interface", args[3], "err", err)
			rt.vlanClean = false
		}
	}
}
