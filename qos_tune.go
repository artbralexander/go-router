package main

// What tunes the queues of a class beyond IOS's rates (docs/qos.md): who borrows spare
// bandwidth first (excess-priority), what a packet costs on the line (shape average ...
// account user-defined), cake's options, and "match protocol tls server-name".

import (
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
)

const (
	qosExcessLevels  = 7 // HTB has 8 priorities; 0 is the priority classes'
	qosExcessDefault = 4 // classes without a level, when another class has one
	qosMaxOverhead   = 63
)

// qosCakeHosts are cake's ways to share between hosts and flows, with IOS-style help.
var qosCakeHosts = [][2]string{
	{"triple-isolate", "Fair between hosts on both sides, then between flows (cake's default)"},
	{"dual-srchost", "Fair between source hosts, then between flows: for upload"},
	{"dual-dsthost", "Fair between destination hosts, then between flows: for download"},
	{"srchost", "Fair between source hosts only"},
	{"dsthost", "Fair between destination hosts only"},
	{"hosts", "Fair between pairs of hosts only"},
	{"flows", "Fair between flows only"},
}

func qosHasExcess(nodes []*qosNode) bool {
	return slices.ContainsFunc(nodes, func(nd *qosNode) bool { return nd.Class.ExcessPriority != 0 || qosHasExcess(nd.Children) })
}

// validateQoSTuning checks the options of this file.
func validateQoSTuning(cl *QoSClass) error {
	if cl.ExcessPriority < 0 || cl.ExcessPriority > qosExcessLevels {
		return fmt.Errorf("excess-priority must be 1-%d", qosExcessLevels)
	}
	if cl.ExcessPriority != 0 && (cl.PriorityKbps != 0 || cl.PriorityPercent != 0) {
		return errors.New("a priority class never borrows, so it takes no excess-priority")
	}
	if cl.ShapeOverhead < 0 || cl.ShapeOverhead > qosMaxOverhead || cl.CakeOverhead < 0 || cl.CakeOverhead > qosMaxOverhead {
		return fmt.Errorf("the overhead of a packet must be 1-%d bytes", qosMaxOverhead)
	}
	if cl.ShapeATM && cl.ShapeOverhead == 0 {
		return errors.New("shape average: atm needs account user-defined")
	}
	if (cl.ShapeOverhead != 0 || cl.CakeOverhead != 0) && cl.ShapeBps == 0 && cl.ShapePercent == 0 {
		return errors.New("an overhead needs shape average in the same class")
	}
	if cl.ShapeOverhead != 0 && cl.CakeOverhead != 0 {
		return errors.New("give the overhead once: shape average ... account user-defined, or fair-queue cake overhead")
	}
	if (cl.CakeNAT || cl.CakeHosts != "" || cl.CakeOverhead != 0) && cl.FairQueue != "cake" {
		return errors.New("nat, overhead and the fairness between hosts are options of fair-queue cake")
	}
	if cl.CakeHosts != "" && !slices.ContainsFunc(qosCakeHosts, func(h [2]string) bool { return h[0] == cl.CakeHosts }) {
		return fmt.Errorf("fair-queue cake: unknown option %q", cl.CakeHosts)
	}
	return nil
}

// qosLinkHeader is the length of the link header that the kernel counts in a packet's
// size on a device: that of Ethernet, none on PPP and tunnels. Tests replace it.
var qosLinkHeader = func(dev string) int {
	b, err := os.ReadFile("/sys/class/net/" + dev + "/type")
	if err == nil && strings.TrimSpace(string(b)) == "1" {
		return 14
	}
	return 0
}

// qosCost is what a shaper adds to every packet, on top of what the interface counts.
type qosCost struct {
	bytes int
	atm   bool
}

// cost is the overhead a class configures, inherited from its parent when it has none.
// cake counts from the IP packet, HTB from the frame without its checksum.
func (cl *QoSClass) cost(parent qosCost, header int) qosCost {
	switch {
	case cl.ShapeOverhead != 0:
		return qosCost{cl.ShapeOverhead, cl.ShapeATM}
	case cl.CakeOverhead != 0:
		return qosCost{max(cl.CakeOverhead-header, 0), false}
	}
	return parent
}

func (x qosCost) htb() string {
	s := ""
	if x.bytes != 0 {
		s = fmt.Sprintf(" overhead %d", x.bytes)
	}
	if x.atm {
		s += " linklayer atm"
	}
	return s
}

// cakeOptions follow "cake bandwidth N" or "cake unlimited".
func (cl *QoSClass) cakeOptions() string {
	s := ""
	if cl.CakeNAT {
		s += " nat"
	}
	if cl.CakeHosts != "" {
		s += " " + cl.CakeHosts
	}
	return s
}

// cakeOverhead is for a cake that shapes by itself.
func (cl *QoSClass) cakeOverhead(header int) string {
	switch {
	case cl.ShapeOverhead != 0:
		s := fmt.Sprintf(" overhead %d", cl.ShapeOverhead+header)
		if cl.ShapeATM {
			s += " atm"
		}
		return s
	case cl.CakeOverhead != 0:
		return fmt.Sprintf(" overhead %d", cl.CakeOverhead)
	}
	return ""
}

// ---------------------------------------------------------------- grammar

// qosShapeAccount are the words after the rate of "shape average".
func qosShapeAccount(set func(b *iosB, t []string) error) *cliNode {
	return kw("account", "Count what the line adds to every packet",
		kw("user-defined", "A number of bytes",
			param(fmt.Sprintf("<1-%d>", qosMaxOverhead), "Bytes on top of what the interface counts (26 for PPPoE over Ethernet, on the PPPoE interface)",
				kw("atm", "The line sends ATM cells (ADSL)").set(set)).set(set)))
}

// parseShape reads "shape average BPS | percent N [account user-defined N [atm]]".
func parseShape(cl *QoSClass, t []string) error {
	cl.ShapeBps, cl.ShapePercent, cl.ShapeOverhead, cl.ShapeATM = 0, 0, 0, false
	rest := t[3:]
	if t[2] == "percent" {
		cl.ShapePercent, rest = atoi(t[3]), t[4:]
	} else {
		var v uint64
		if _, err := fmt.Sscan(t[2], &v); err != nil {
			return fmt.Errorf("bad rate %q", t[2])
		}
		cl.ShapeBps = v
	}
	if len(rest) > 2 {
		cl.ShapeOverhead, cl.ShapeATM = atoi(rest[2]), len(rest) > 3
	}
	return nil
}

func (cl *QoSClass) shapeAccountText() string {
	if cl.ShapeOverhead == 0 {
		return ""
	}
	s := fmt.Sprintf(" account user-defined %d", cl.ShapeOverhead)
	if cl.ShapeATM {
		s += " atm"
	}
	return s
}

// parseFairQueue reads "fair-queue [cake [nat] [HOSTS] [overhead N]]".
func parseFairQueue(cl *QoSClass, t []string) error {
	cl.FairQueue, cl.CakeNAT, cl.CakeHosts, cl.CakeOverhead = "fq-codel", false, "", 0
	if len(t) < 2 {
		return nil
	}
	cl.FairQueue = "cake"
	for i := 2; i < len(t); i++ {
		switch t[i] {
		case "nat":
			cl.CakeNAT = true
		case "overhead":
			i++
			cl.CakeOverhead = atoi(t[i])
		default:
			cl.CakeHosts = t[i]
		}
	}
	return nil
}

// qosCakeNode is "cake" with its options, each once and in any order.
func qosCakeNode(set func(b *iosB, t []string) error) *cliNode {
	var opts func(nat, hosts, overhead bool) []*cliNode
	opts = func(nat, hosts, overhead bool) []*cliNode {
		var out []*cliNode
		if nat {
			out = append(out, kw("nat", "Tell inside hosts apart behind NAT", opts(false, hosts, overhead)...).set(set))
		}
		if hosts {
			for _, h := range qosCakeHosts {
				out = append(out, kw(h[0], h[1], opts(nat, false, overhead)...).set(set))
			}
		}
		if overhead {
			out = append(out, kw("overhead", "Bytes the line adds to every IP packet",
				param(fmt.Sprintf("<1-%d>", qosMaxOverhead), "Bytes, counted from the IP packet", opts(nat, hosts, false)...).set(set)))
		}
		return out
	}
	return kw("cake", "Use cake instead of fq_codel (extension)", opts(true, true, true)...).set(set)
}

func (cl *QoSClass) fairQueueText() string {
	if cl.FairQueue != "cake" {
		return "fair-queue"
	}
	s := "fair-queue cake" + cl.cakeOptions()
	if cl.CakeOverhead != 0 {
		s += fmt.Sprintf(" overhead %d", cl.CakeOverhead)
	}
	return s
}

// ---------------------------------------------------------------- server names

// nbarSitePrefix marks the application that recognition makes for a server name of a
// class-map. No name of an operator's own application contains a colon.
const nbarSitePrefix = "site:"

// nbarSites are the server names that class-maps match, each once, in order.
func nbarSites(c *Config) []string {
	if c.QoS == nil {
		return nil
	}
	var out []string
	for _, cm := range c.QoS.ClassMaps {
		for _, m := range cm.Matches {
			if m.ServerName != "" {
				out = append(out, m.ServerName)
			}
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// nbarConfig is the "nbar" section with an application for every server name that a
// class-map matches: a connection carries it like any other application.
func (c *Config) nbarConfig() *NBARConfig {
	sites := nbarSites(c)
	if len(sites) == 0 {
		return c.NBAR
	}
	n := &NBARConfig{Discovery: c.NBAR.discovery()}
	if c.NBAR != nil {
		n.Custom = slices.Clone(c.NBAR.Custom)
	}
	for _, s := range sites {
		n.Custom = append(n.Custom, NBARCustom{Name: nbarSitePrefix + s, ServerNames: []string{s}})
	}
	return n
}

// validateNBARSites: a connection has one application, so a server name leads to one.
func validateNBARSites(c *Config) error {
	sites := nbarSites(c)
	if n := c.NBAR; n != nil {
		for _, a := range n.Custom {
			for _, s := range a.ServerNames {
				if slices.Contains(sites, s) {
					return fmt.Errorf("match protocol tls server-name %s: this name belongs to ip nbar custom %s: use match protocol %s", s, a.Name, a.Name)
				}
			}
		}
		if len(sites)+len(n.Custom) > nbarCustomLast-nbarCustomFirst+1 {
			return fmt.Errorf("ip nbar custom and match protocol tls server-name: at most %d together", nbarCustomLast-nbarCustomFirst+1)
		}
	} else if len(sites) > nbarCustomLast-nbarCustomFirst+1 {
		return fmt.Errorf("match protocol tls server-name: at most %d names", nbarCustomLast-nbarCustomFirst+1)
	}
	return nil
}

// app is the application a match line names, "" when it names none.
func (m QoSMatch) app() string {
	switch {
	case m.ServerName != "":
		return nbarSitePrefix + m.ServerName
	case nbarIsApp(m.Protocol):
		return m.Protocol
	}
	return ""
}
