package main

// Queues for received traffic: an input policy with shape, bandwidth, priority or the
// other queuing actions. Linux has no queue on the receiving side, so the port's
// packets take a detour through an intermediate functional block (ifb) device:
//
//	eth0 ingress -- tc: matchall, mirred redirect --> ifb-eth0 (the HTB or cake tree)
//	             <-- back into the receive path once the tree lets them out --
//
// The tree is the one an output policy gets (planQoSTC). Which queue a packet takes is
// decided before anything of the router has seen it, by nftables on the ifb's egress
// hook (table netdev bgprouter_ifb_N: the same class rules, but they only set the
// queue); policing and marking stay in prerouting, after the queues.
//
// The redirect is written last and removed first: without it the ifb gets nothing,
// and a tree that cannot be built leaves the port unshaped, never cut off. The filter
// has the last priority on the clsact qdisc, after LAN guard and the translators.
// Packets that an eBPF or XDP fast path takes at the port do not reach it.

import (
	"encoding/json"
	"fmt"
	"hash/crc32"
	"log/slog"
	"os"
	"strings"
)

const (
	qosIFBAlias = "bgprouter:qos:" // then the interface it serves
	qosIFBPref  = "61680"          // 0xf0f0
)

func qosIFBSum(iface string) string {
	return fmt.Sprintf("%08x", crc32.ChecksumIEEE([]byte(iface)))
}

// qosIFBName is the ifb of an interface; device names have at most 15 characters.
func qosIFBName(iface string) string {
	if n := "ifb-" + iface; len(n) <= 15 {
		return n
	}
	return "ifb-" + qosIFBSum(iface)
}

func qosIFBTable(iface string) string { return "bgprouter_ifb_" + qosIFBSum(iface) }

// qosTarget is a device with queues: the output of iface, or the ifb of its input.
type qosTarget struct {
	dev   string
	iface string
	pm    *QoSPolicyMap
}

// qosTargets lists the policies that need queues, by device.
func qosTargets(c *Config) map[string]qosTarget {
	out := map[string]qosTarget{}
	q := c.QoS
	if q == nil {
		return out
	}
	for _, qi := range q.Interfaces {
		if pm := q.policyMap(qi.Output); pm != nil && q.queuing(pm) {
			out[qi.Name] = qosTarget{qi.Name, qi.Name, pm}
		}
		if pm := q.policyMap(qi.Input); pm != nil && q.queuing(pm) {
			dev := qosIFBName(qi.Name)
			out[dev] = qosTarget{dev, qi.Name, pm}
		}
	}
	return out
}

func (t qosTarget) ingress() bool { return t.dev != t.iface }

// qosIFBScript is the table that selects the queues on an ifb, "" when there is only
// one queue.
func qosIFBScript(c *Config, t qosTarget) (string, error) {
	q := c.QoS
	nodes := qosTree(q, t.pm)
	if !qosQueued(q, t.pm) || len(nodes) == 1 && nodes[0].leaf() {
		return "", nil
	}
	w := &qosNftWriter{c: c}
	top := w.policyChain("q", qosAt(c, t.pm, qosDirIFB, t.iface), nodes, true)
	if w.err != nil {
		return "", w.err
	}
	var b strings.Builder
	b.WriteString(qosIFBClear(t.iface))
	fmt.Fprintf(&b, "table netdev %s {\n", qosIFBTable(t.iface))
	for _, ch := range w.chains {
		fmt.Fprintf(&b, "  chain %s {\n", ch.name)
		for _, r := range ch.rules {
			fmt.Fprintf(&b, "    %s\n", r)
		}
		b.WriteString("  }\n")
	}
	fmt.Fprintf(&b, "  chain select {\n    type filter hook egress device %s priority 0; policy accept;\n    jump %s\n  }\n}\n", nftQuote(t.dev), top)
	return b.String(), nil
}

func qosIFBClear(iface string) string {
	t := qosIFBTable(iface)
	return "table netdev " + t + "\ndelete table netdev " + t + "\n"
}

// qosDevExists is replaced by the tests.
var qosDevExists = func(dev string) bool {
	_, err := os.Stat("/sys/class/net/" + dev)
	return err == nil
}

type qosIFBLink struct {
	Name  string `json:"ifname"`
	Alias string `json:"ifalias"`
}

// qosIFBs lists our ifb devices and the interface each serves.
func qosIFBs() (map[string]string, error) {
	data, err := qosIPRun("-d", "-j", "link", "show", "type", "ifb")
	if err != nil {
		return nil, err
	}
	var links []qosIFBLink
	if s := strings.TrimSpace(string(data)); s != "" {
		if err := json.Unmarshal([]byte(s), &links); err != nil {
			return nil, err
		}
	}
	out := map[string]string{}
	for _, l := range links {
		if iface, ok := strings.CutPrefix(l.Alias, qosIFBAlias); ok {
			out[l.Name] = iface
		}
	}
	return out, nil
}

// qosRedirected says whether the interface's packets go to the ifb.
func qosRedirected(iface, ifb string) bool {
	out, err := qosTCRun("filter", "show", "dev", iface, "ingress", "pref", qosIFBPref)
	return err == nil && strings.Contains(string(out), "mirred") && strings.Contains(string(out), ifb+")")
}

func qosUnredirect(iface string) {
	if qosDevExists(iface) { // no filter there is not an error
		_, _ = qosTCRun("filter", "del", "dev", iface, "ingress", "pref", qosIFBPref)
	}
}

// dropIFB takes an interface's detour away: the redirect first.
func (rt *qosRuntime) dropIFB(dev, iface string) {
	qosUnredirect(iface)
	if err := qosNftLoad(qosIFBClear(iface)); err != nil {
		slog.Debug("qos: no input queue table to remove", "interface", iface, "err", err)
	}
	if _, err := qosIPRun("link", "del", "dev", dev); err != nil {
		slog.Warn("qos: removing the input queues", "interface", iface, "err", err)
	}
	delete(rt.applied, dev)
	delete(rt.plans, dev)
	delete(rt.selects, dev)
}

// dropStaleIFBs removes the detours no policy wants. rt.mu is held.
func (rt *qosRuntime) dropStaleIFBs(want map[string]qosTarget) {
	have, err := qosIFBs()
	if err != nil {
		slog.Debug("qos: cannot list the ifb devices", "err", err)
		return
	}
	for dev, iface := range have {
		if t, ok := want[dev]; !ok || t.iface != iface {
			rt.dropIFB(dev, iface)
		}
	}
}

// applyIngress builds the detour of an input policy, or what is missing of it.
func (rt *qosRuntime) applyIngress(c *Config, t qosTarget) {
	if !qosDevExists(t.iface) {
		rt.fail(t.dev, fmt.Errorf("interface %s does not exist yet", t.iface))
		return
	}
	have, err := qosIFBs()
	if err != nil {
		rt.fail(t.dev, err)
		return
	}
	if _, ok := have[t.dev]; !ok {
		if qosDevExists(t.dev) {
			rt.fail(t.dev, fmt.Errorf("a device named %s exists and is not the router's", t.dev))
			return
		}
		delete(rt.applied, t.dev)
		delete(rt.selects, t.dev)
		// the queues without a limit of their own take the device's length
		_, err = qosIPRun("link", "add", "name", t.dev, "txqueuelen", "1000", "type", "ifb")
		if err == nil {
			_, err = qosIPRun("link", "set", "dev", t.dev, "alias", qosIFBAlias+t.iface, "addrgenmode", "none", "up")
			if err != nil {
				_, _ = qosIPRun("link", "del", "dev", t.dev) // not marked: cleanup would miss it
			}
		}
		if err != nil {
			rt.fail(t.dev, fmt.Errorf("queues for received traffic need an ifb device: %w", err))
			return
		}
	}
	script, err := qosIFBScript(c, t)
	if err == nil {
		if rt.applyDev(c.QoS, t, false); rt.errs[t.dev] != "" {
			rt.dropIFB(t.dev, t.iface)
			return
		}
		if old, ok := rt.selects[t.dev]; !ok || old != script {
			load := script
			if load == "" {
				load = qosIFBClear(t.iface)
			}
			if err = qosNftLoad(load); err == nil {
				rt.selects[t.dev] = script
			}
		}
	}
	if err == nil && !qosRedirected(t.iface, t.dev) {
		_, _ = qosTCRun("qdisc", "add", "dev", t.iface, "clsact") // there already: fine
		qosUnredirect(t.iface)                                    // a matchall filter cannot be replaced
		_, err = qosTCRun("filter", "add", "dev", t.iface, "ingress", "protocol", "all", "pref", qosIFBPref,
			"matchall", "action", "mirred", "egress", "redirect", "dev", t.dev)
	}
	if err != nil {
		rt.fail(t.dev, err)
		rt.dropIFB(t.dev, t.iface)
	}
}
