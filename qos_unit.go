package main

// The qos unit: loads table inet bgprouter_qos and builds the queues of output
// policies with tc (iproute2, as the layer 2 code uses ip and bridge). It only
// ever removes a root qdisc with the handle qosMajor, so a qdisc someone else
// installed stays. A keeper puts the queues back on a device that was recreated
// (PPP, WireGuard, a VLAN) or that appeared after the policy was applied.

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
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
	cancel  context.CancelFunc    // the keeper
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

var qosHandle = fmt.Sprintf("%x:", qosMajor)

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
		if q.Root && q.Handle == qosHandle {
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

// qosOutputs lists the output policies that need queues, by device.
func qosOutputs(c *Config) map[string]*QoSPolicyMap {
	out := map[string]*QoSPolicyMap{}
	if q := c.QoS; q != nil {
		for _, qi := range q.Interfaces {
			if pm := q.policyMap(qi.Output); pm != nil && q.queuing(pm) {
				out[qi.Name] = pm
			}
		}
	}
	return out
}

// applyDev builds a device's queues if they differ from what is there.
func (rt *qosRuntime) applyDev(q *QoSConfig, dev string, pm *QoSPolicyMap, force bool) {
	plan, err := planQoSTC(q, pm, dev, qosLinkRate(dev))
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
		rt.plans[dev] = plan
		return
	}
	if ours[dev] {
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
	rt.applied[dev], rt.plans[dev] = batch, plan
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
	}
	want := qosOutputs(c)
	if ours, err := qosOurRoots(""); err == nil {
		for dev := range ours {
			if want[dev] == nil {
				if err := qosDelRoot(dev); err != nil {
					slog.Warn("qos: removing queues", "interface", dev, "err", err)
				}
			}
		}
	} else if len(want) > 0 || len(rt.applied) > 0 {
		slog.Warn("qos: cannot list qdiscs", "err", err)
	}
	for dev := range rt.applied {
		if want[dev] == nil {
			delete(rt.applied, dev)
		}
	}
	for dev := range rt.plans {
		if want[dev] == nil {
			delete(rt.plans, dev)
		}
	}
	for dev := range rt.errs {
		if want[dev] == nil {
			delete(rt.errs, dev)
		}
	}
	for _, dev := range sortedKeys(want) {
		rt.applyDev(c.QoS, dev, want[dev], false)
	}
}

// clear removes our table and every queue of ours.
func (rt *qosRuntime) clear() {
	rt.sync(&Config{})
	if _, err := exec.LookPath("nft"); err == nil {
		if err := qosNftLoad(qosNftClear); err != nil {
			slog.Debug("no QoS table to remove", "err", err)
		}
	}
}

// startQoS is the qos unit; it also serves as its update.
func (r *Router) startQoS(c *Config) error {
	script, err := qosNftScript(c)
	if err != nil {
		return fmt.Errorf("qos: %w", err)
	}
	rt := &r.qos
	if rt.cancel != nil {
		rt.cancel()
		rt.cancel = nil
	}
	delete(r.st.stops, "qos")
	if script == "" {
		rt.clear()
		return nil
	}
	if err := qosNftLoad(script); err != nil {
		return fmt.Errorf("qos: %w", err)
	}
	rt.sync(c)
	ctx, cancel := context.WithCancel(context.Background())
	rt.cancel = cancel
	if len(qosOutputs(c)) > 0 {
		go rt.keep(ctx, c)
	}
	r.onStop("qos", func() {
		cancel()
		rt.clear()
	})
	return nil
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
			for dev, pm := range qosOutputs(c) {
				if ours, err := qosOurRoots(dev); err != nil || !ours[dev] {
					rt.applyDev(c.QoS, dev, pm, true)
				}
			}
		}
		rt.mu.Unlock()
	}
}
