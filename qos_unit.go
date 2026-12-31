package main

// The qos unit: loads table inet bgprouter_qos and builds the queues of output
// policies with tc (iproute2, as the layer 2 code uses ip and bridge). It only
// ever removes a root qdisc with the handle qosMajor or qosMajorIFB, so a qdisc someone else
// installed stays. A keeper puts the queues back on a device that was recreated
// (PPP, WireGuard, a VLAN) or that appeared after the policy was applied.

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"maps"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"time"
)

// qosRuntime is the applied state, kept on the Router across changes.
type qosRuntime struct {
	mu      sync.Mutex
	applied map[string]string     // device -> the tc batch on it
	plans   map[string]*qosTCPlan // device -> its tree with rates
	errs    map[string]string     // device -> why its queues are not in place
	selects map[string]string     // ifb device -> the table that sends packets to it
	notes   map[string]string     // ifb device -> what of the policy is missing
	policy  map[string]string     // device -> the policy-map its queues are of
	cancel  context.CancelFunc    // the keeper and the guard's loop
	// vlanClean: no VLAN device has a priority map of ours (qos_vlan.go)
	vlanClean bool
	guard     map[string]bool // the control plane guard's set elements (copp.go)
	// qos_inplace.go: the attached policies, and what their classes have
	policies map[string]string
	state    *qosState
	pre      qosPreRT // qos_preclass.go
	rates    qosRateBook
}

// Tests replace these.
var (
	qosNftLoad = func(s string) error { return runNft(s) }
	qosTCRun   = func(args ...string) ([]byte, error) {
		out, err := exec.Command("tc", args...).CombinedOutput()
		if err != nil {
			return out, fmt.Errorf("tc %s: %s", strings.Join(args, " "), strings.TrimSpace(string(out)))
		}
		return out, nil
	}
	qosTCBatch = func(lines []string) error {
		cmd := exec.Command("tc", "-batch", "-")
		cmd.Stdin = strings.NewReader(strings.Join(lines, "\n") + "\n")
		if out, err := cmd.CombinedOutput(); err != nil {
			return fmt.Errorf("tc: %s", strings.TrimSpace(string(out)))
		}
		return nil
	}
	// qosLinkRate is a device's speed in bit/s, 0 when it has none (virtual devices).
	qosLinkRate = func(dev string) uint64 {
		b, err := os.ReadFile("/sys/class/net/" + dev + "/speed")
		if err != nil {
			return 0
		}
		v, err := strconv.ParseInt(strings.TrimSpace(string(b)), 10, 64)
		if err != nil || v <= 0 {
			return 0
		}
		return uint64(v) * 1_000_000
	}
	qosKeeperEvery = 10 * time.Second
)

// qosRootQdisc is a root qdisc as "tc -j qdisc show" lists it.
type qosRootQdisc struct {
	Kind   string `json:"kind"`
	Handle string `json:"handle"`
	Root   bool   `json:"root"`
	Dev    string `json:"dev"`
}

var qosHandle = qosOutIDs.handle()

// qosOurRoots lists the devices whose root qdisc is ours; dev "" lists all.
func qosOurRoots(dev string) (map[string]bool, error) {
	args := []string{"-j", "qdisc", "show"}
	if dev != "" {
		args = append(args, "dev", dev, "root")
	}
	out, err := qosTCRun(args...)
	if err != nil {
		return nil, err
	}
	var qs []qosRootQdisc
	if err := json.Unmarshal(bytes.TrimSpace(out), &qs); err != nil && len(bytes.TrimSpace(out)) > 0 {
		return nil, fmt.Errorf("tc: unexpected output: %w", err)
	}
	ours := map[string]bool{}
	for _, q := range qs {
		if q.Root && (q.Handle == qosHandle || q.Handle == qosIFBIDs.handle()) {
			d := q.Dev
			if d == "" {
				d = dev
			}
			ours[d] = true
		}
	}
	return ours, nil
}

func qosDelRoot(dev string) error {
	_, err := qosTCRun("qdisc", "del", "dev", dev, "root")
	return err
}

// applyDev builds a device's queues if they differ from what is there.
func (rt *qosRuntime) applyDev(q *QoSConfig, t qosTarget, force bool) {
	dev, pm := t.dev, t.pm
	dir := qosDirOut
	if t.ingress() {
		dir = qosDirIn
	}
	plan, err := planQueues(pm, rt.state.tree(q, pm, dir, t.iface), dev, qosLinkRate(t.iface), qosLinkHeader(t.iface), t.ids())
	if err != nil {
		rt.fail(dev, err)
		return
	}
	batch := strings.Join(plan.Batch, "\n")
	ours, err := qosOurRoots(dev)
	if err != nil {
		rt.fail(dev, fmt.Errorf("device %s: %w", dev, err))
		return
	}
	if !force && ours[dev] && rt.applied[dev] == batch {
		rt.plans[dev], rt.policy[dev] = plan, pm.Name
		delete(rt.errs, dev)
		return
	}
	if old := rt.applied[dev]; !force && ours[dev] && old != "" && rt.policy[dev] == pm.Name {
		if change, ok := qosTCChange(dev, strings.Split(old, "\n"), plan.Batch); ok {
			err := qosTCBatch(change)
			if err == nil {
				rt.applied[dev], rt.plans[dev] = batch, plan
				delete(rt.errs, dev)
				slog.Info("qos: queues changed in place", "interface", dev, "policy", pm.Name, "changes", len(change))
				return
			}
			slog.Debug("qos: building the queues anew", "interface", dev, "err", err)
		}
	}
	if ours[dev] {
		if t.ingress() {
			// a device drops what it gets while its root changes. The packets need not go there:
			// they pass unshaped until applyIngress sends them to the new tree
			rt.noDetour(dev, t.iface)
		}
		if err := qosDelRoot(dev); err != nil {
			rt.fail(dev, err)
			return
		}
	}
	delete(rt.applied, dev)
	if err := qosTCBatch(plan.Batch); err != nil {
		rt.fail(dev, err)
		_ = qosDelRoot(dev) // no half-built tree
		return
	}
	rt.applied[dev], rt.plans[dev], rt.policy[dev] = batch, plan, pm.Name
	delete(rt.errs, dev)
	slog.Info("qos: queues applied", "interface", dev, "policy", pm.Name, "classes", len(plan.Batch)-1)
}

func (rt *qosRuntime) fail(dev string, err error) {
	if rt.errs[dev] != err.Error() {
		slog.Warn("qos: queues not applied", "interface", dev, "err", err)
	}
	rt.errs[dev] = err.Error()
	delete(rt.plans, dev)
}

// sync brings every device in line with the configuration and removes our
// queues where no policy wants them.
func (rt *qosRuntime) sync(c *Config) {
	rt.mu.Lock()
	defer rt.mu.Unlock()
	if rt.applied == nil {
		rt.applied, rt.plans, rt.errs = map[string]string{}, map[string]*qosTCPlan{}, map[string]string{}
		rt.selects, rt.notes, rt.policy = map[string]string{}, map[string]string{}, map[string]string{}
	}
	want := qosTargets(c)
	if ours, err := qosOurRoots(""); err == nil {
		rt.dropStaleIFBs(want) // before their queues: the redirect goes first
		for dev := range ours {
			if _, session := sessQoSDevs.Load(dev); session { // qos_session.go
				continue
			}
			if _, ok := want[dev]; !ok && qosRootLeft(dev) {
				if err := qosDelRoot(dev); err != nil {
					slog.Warn("qos: removing queues", "interface", dev, "err", err)
				}
			}
		}
	} else if len(want) > 0 || len(rt.applied) > 0 {
		slog.Warn("qos: cannot list qdiscs", "err", err)
	}
	gone := func(dev string) bool { _, ok := want[dev]; return !ok }
	maps.DeleteFunc(rt.applied, func(dev, _ string) bool { return gone(dev) })
	maps.DeleteFunc(rt.plans, func(dev string, _ *qosTCPlan) bool { return gone(dev) })
	maps.DeleteFunc(rt.errs, func(dev, _ string) bool { return gone(dev) })
	maps.DeleteFunc(rt.selects, func(dev, _ string) bool { return gone(dev) })
	maps.DeleteFunc(rt.notes, func(dev, _ string) bool { return gone(dev) })
	for _, dev := range sortedKeys(want) {
		if t := want[dev]; t.ingress() {
			rt.applyIngress(c, t)
		} else {
			rt.applyDev(c.QoS, t, false)
		}
	}
	rt.syncVLAN(c)
	rt.syncPre()
}

// syncPre brings the classifiers of "qos pre-classify" in line. rt.mu is held.
func (rt *qosRuntime) syncPre() {
	if rt.state == nil || rt.state.pre == nil {
		rt.pre.close()
		return
	}
	rt.pre.sync(rt.state.pre, func(iface, path string) uint32 { return rt.state.minors[qosAttach(qosDirOut, iface)][path] })
}

// qosRootLeft says whether a listed root is still there (an ifb goes with its own).
func qosRootLeft(dev string) bool {
	ours, err := qosOurRoots(dev)
	return err == nil && ours[dev]
}

// clear removes our table and every queue of ours.
func (rt *qosRuntime) clear() {
	rt.mu.Lock()
	rt.policies, rt.state = nil, nil
	rt.mu.Unlock()
	rt.sync(&Config{})
	if _, err := exec.LookPath("nft"); err == nil {
		if err := qosNftLoad(qosNftClear); err != nil {
			slog.Debug("no QoS table to remove", "err", err)
		}
	}
}

// startQoS is the qos unit; it also serves as its update.
func (r *Router) startQoS(c *Config) error {
	if _, err := qosNftScript(c); err != nil {
		return fmt.Errorf("qos: %w", err)
	}
	rt := &r.qos
	if rt.cancel != nil {
		rt.cancel()
		rt.cancel = nil
	}
	delete(r.st.stops, "qos")
	if len(qosPolicies(c)) == 0 {
		rt.clear()
		return nil
	}
	rt.mu.Lock()
	st := rt.next(c) // qos_inplace.go
	if st.pre = planQoSPre(c); st.pre != nil && len(st.pre.Fields) > 0 && rt.pre.open() != nil {
		st.pre.Fields = nil // the encrypted packets take the policy as they are
	}
	rt.mu.Unlock()
	script, err := qosNftScriptAt(c, st)
	if err != nil {
		return fmt.Errorf("qos: %w", err)
	}
	copp := c.QoS.ControlPlane != ""
	var guard map[string]bool
	if copp { // the sessions that are up are in the sets from the first packet on
		guard, _ = r.coppElements(true)
		script += coppDiff(nil, guard, true)
	}
	rt.mu.Lock()
	err = qosNftLoad(script)
	if err == nil {
		rt.guard, rt.state, rt.policies = guard, st, qosPolicies(c)
	}
	rt.mu.Unlock()
	if err != nil {
		return fmt.Errorf("qos: %w", err)
	}
	rt.sync(c)
	ctx, cancel := context.WithCancel(context.Background())
	rt.cancel = cancel
	if len(qosTargets(c))+len(qosVLANMaps(c)) > 0 {
		go rt.keep(ctx, c)
	}
	if copp {
		go rt.followSessions(ctx, r)
	}
	r.onStop("qos", func() {
		cancel()
		rt.clear()
	})
	return nil
}

// restore puts back what is missing. rt.mu is held.
func (rt *qosRuntime) restore(c *Config) {
	for dev, t := range qosTargets(c) {
		if t.ingress() {
			rt.applyIngress(c, t)
		} else if ours, err := qosOurRoots(dev); err != nil || !ours[dev] {
			rt.applyDev(c.QoS, t, true)
		}
	}
	rt.syncVLAN(c)
	rt.syncPre()
}

// keep reapplies queues that went missing (a device recreated or late).
func (rt *qosRuntime) keep(ctx context.Context, c *Config) {
	t := time.NewTicker(qosKeeperEvery)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		rt.mu.Lock()
		if ctx.Err() == nil { // a newer configuration has taken over
			rt.restore(c)
		}
		rt.mu.Unlock()
	}
}
