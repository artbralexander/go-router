package main

// Queues for received traffic: an input policy with shape, bandwidth, priority or the
// other queuing actions. Linux has no queue on the receiving side, so the port's
// packets take a detour through an intermediate functional block (ifb) device:
//
//	eth0 ingress hook -- class rules, fwd --> ifb-eth0 (the HTB or cake tree)
//	                  <-- back into the receive path once the tree lets them out --
//
// The tree is the one an output policy gets (planQueues). Which queue a packet takes is
// decided by nftables on the port's own ingress hook (table netdev bgprouter_ifb_N: the
// same class rules, but they only choose the queue); policing and marking stay in
// prerouting, after the queues.
//
// Why there: tc redirects packets before that hook, and the kernel shows a packet that tc
// has redirected to no netfilter hook of a device again (nf_skip_egress), so a chain on
// the ifb's egress never sees one. The packets come back behind the ingress hook. So this
// chain is the last of the router's on it (qosIFBHook): the access lists of port access
// control and of subscribers are before it, the flowtable, which would forward the packet
// without the queue, after it. tc's programs (LAN guard, the translators) are before all
// of them. Packets that an eBPF or XDP fast path takes at the port do not reach it.
//
// A kernel without nftables' fwd gets the redirect of tc instead: the tree works, but
// everything waits in the queue of class-default, which "show" tells. Not on ports with
// access control, whose access lists it would pass by: they stay without queues.

import (
	"encoding/json"
	"fmt"
	"hash/crc32"
	"log/slog"
	"os"
	"os/exec"
	"slices"
	"strings"
)

const (
	qosIFBAlias = "bgprouter:qos:" // then the interface it serves
	qosIFBPref  = "61680"          // 0xf0f0
	qosIFBHook  = -5               // after dot1xHook and the others, before the flowtable (0)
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

func (t qosTarget) ids() qosIDs {
	if t.ingress() {
		return qosIFBIDs
	}
	return qosOutIDs
}

// oneQueue: there is no class to choose.
func (t qosTarget) oneQueue(q *QoSConfig) bool {
	if !qosQueued(q, t.pm) {
		return true
	}
	nodes := qosTree(q, t.pm)
	return len(nodes) == 1 && nodes[0].leaf()
}

// qosIFBScript is the table that sends a port's packets to the queues of its ifb.
func qosIFBScript(c *Config, t qosTarget, st *qosState) (string, error) {
	w := &qosNftWriter{c: c}
	rule := "fwd to " + nftQuote(t.dev)
	if !t.oneQueue(c.QoS) {
		rule = "jump " + w.policyChain("q", qosAt(c, t.pm, qosDirIFB, t.iface), st.tree(c.QoS, t.pm, qosDirIn, t.iface), true)
	}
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
	fmt.Fprintf(&b, "  chain select {\n    type filter hook ingress device %s priority %d; policy accept;\n    %s\n  }\n}\n", nftQuote(t.iface), qosIFBHook, rule)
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

// qosNftSelect reads the chain on a port's ingress hook; the tests replace it.
var qosNftSelect = func(iface string) string {
	out, err := exec.Command("nft", "list", "chain", "netdev", qosIFBTable(iface), "select").Output()
	if err != nil {
		return ""
	}
	return string(out)
}

// qosSelected says whether the chain is on the port: it goes with the device.
func qosSelected(iface string) bool { return strings.Contains(qosNftSelect(iface), nftQuote(iface)) }

// qosRedirected says whether tc sends the interface's packets to the ifb.
func qosRedirected(iface, ifb string) bool {
	out, err := qosTCRun("filter", "show", "dev", iface, "ingress", "pref", qosIFBPref)
	return err == nil && strings.Contains(string(out), "mirred") && strings.Contains(string(out), ifb+")")
}

func qosUnredirect(iface string) {
	if qosDevExists(iface) { // no filter there is not an error
		_, _ = qosTCRun("filter", "del", "dev", iface, "ingress", "pref", qosIFBPref)
	}
}

// noDetour lets an interface's packets pass by its ifb.
func (rt *qosRuntime) noDetour(dev, iface string) {
	if err := qosNftLoad(qosIFBClear(iface)); err != nil {
		slog.Debug("qos: no input queue table to remove", "interface", iface, "err", err)
	}
	qosUnredirect(iface)
	delete(rt.selects, dev)
}

// dropIFB takes an interface's detour away: what sends packets there first.
func (rt *qosRuntime) dropIFB(dev, iface string) {
	rt.noDetour(dev, iface)
	if _, err := qosIPRun("link", "del", "dev", dev); err != nil {
		slog.Warn("qos: removing the input queues", "interface", iface, "err", err)
	}
	delete(rt.applied, dev)
	delete(rt.plans, dev)
	delete(rt.notes, dev)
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
	script, err := qosIFBScript(c, t, rt.state)
	if err == nil {
		if rt.applyDev(c.QoS, t, false); rt.errs[t.dev] != "" {
			rt.dropIFB(t.dev, t.iface)
			return
		}
		err = rt.detour(c, t, script)
	}
	if err != nil {
		rt.fail(t.dev, err)
		rt.dropIFB(t.dev, t.iface)
	}
}

// detour sends the port's packets to the ifb, whose tree is there.
func (rt *qosRuntime) detour(c *Config, t qosTarget, script string) error {
	if old, ok := rt.selects[t.dev]; ok && old == script && qosSelected(t.iface) {
		return nil
	}
	delete(rt.selects, t.dev)
	nftErr := qosNftLoad(script)
	if nftErr == nil {
		rt.selects[t.dev] = script
		delete(rt.notes, t.dev)
		qosUnredirect(t.iface) // an older release's, or the one of below
		return nil
	}
	if slices.Contains(dot1xEnforced(c), t.iface) || c.Subscribers.iface(t.iface) != nil {
		// tc is before the access lists of the port's hosts: they would see nothing
		return fmt.Errorf("queues for received packets on a port with access control need nftables' fwd (kernel module nft_fwd_netdev): %w", nftErr)
	}
	if !qosRedirected(t.iface, t.dev) {
		_, _ = qosTCRun("qdisc", "add", "dev", t.iface, "clsact") // there already: fine
		qosUnredirect(t.iface)                                    // a matchall filter cannot be replaced
		if _, err := qosTCRun("filter", "add", "dev", t.iface, "ingress", "protocol", "all", "pref", qosIFBPref,
			"matchall", "action", "mirred", "egress", "redirect", "dev", t.dev); err != nil {
			return fmt.Errorf("received packets cannot be sent to the queues: %w; %w", nftErr, err)
		}
	}
	if note := "all received packets wait in the queue of class-default: choosing a class needs nftables' fwd (kernel module nft_fwd_netdev): " + nftErr.Error(); !t.oneQueue(c.QoS) && rt.notes[t.dev] != note {
		slog.Warn("qos: "+note, "interface", t.iface)
		rt.notes[t.dev] = note
	}
	return nil
}
