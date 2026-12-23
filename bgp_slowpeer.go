package main

// Slow peers (IOS "bgp slow-peer"): a neighbor that reads its updates more slowly than
// this router produces them. Every session has its own queue here, so a slow neighbor
// delays nobody else; what it costs is memory (each change of a flapping prefix is
// queued again), and a session reset once bgpMaxQueue is reached.
//
//	detection             the oldest message in the queue is older than the threshold
//	                      (300 s): log it, show it, count it
//	split-update-group    there are no update groups to split. What it stands for is
//	                      done instead: updates for a slow neighbor are no longer
//	                      queued one by one. The prefixes that changed are remembered,
//	                      and each is sent once, as it is then, when the queue has
//	                      drained. "static" does this always, "permanent" from the first
//	                      detection until the session ends.

import (
	"context"
	"fmt"
	"slices"
	"sort"
	"strings"
	"text/tabwriter"
	"time"
)

const (
	slowPeerThreshold = 300  // seconds, the IOS default
	slowPeerBatch     = 5000 // prefixes sent at once to a slow neighbor
)

// BGPSlowPeer is "bgp slow-peer ..." or "neighbor X slow-peer ...". Of a neighbor, what
// is empty comes from the speaker's.
type BGPSlowPeer struct {
	Detect    string `json:"detection,omitempty"`          // "on" or, for a neighbor, "off"
	Threshold int    `json:"threshold,omitempty"`          // seconds; 0 is the default
	Split     string `json:"split_update_group,omitempty"` // "dynamic", or for a neighbor "static" or "off"
	Permanent bool   `json:"permanent,omitempty"`          // of "dynamic"
}

func (s *BGPSlowPeer) validate(where string) error {
	if s == nil {
		return nil
	}
	speaker := where == "bgp"
	switch {
	case s.Detect != "" && s.Detect != "on" && (s.Detect != "off" || speaker):
		return fmt.Errorf("%s: slow_peer.detection %q", where, s.Detect)
	case s.Threshold != 0 && (s.Threshold < 5 || s.Threshold > 3600):
		return fmt.Errorf("%s: slow-peer detection threshold must be 5-3600 seconds", where)
	case s.Split != "" && s.Split != "dynamic" && (speaker || s.Split != "static" && s.Split != "off"):
		return fmt.Errorf("%s: slow_peer.split_update_group %q", where, s.Split)
	}
	if s.Detect != "on" {
		s.Threshold = 0
	}
	if s.Split != "dynamic" {
		s.Permanent = false
	}
	return nil
}

// merge fills what s leaves open from g: a peer group's or the speaker's.
func (s *BGPSlowPeer) merge(g *BGPSlowPeer) *BGPSlowPeer {
	if s == nil || g == nil {
		if s == nil {
			return g
		}
		return s
	}
	o := *s
	if o.Detect == "" {
		o.Detect, o.Threshold = g.Detect, g.Threshold
	}
	if o.Split == "" {
		o.Split, o.Permanent = g.Split, g.Permanent
	}
	return &o
}

// lines is the configuration after "bgp" or "neighbor X".
func (s *BGPSlowPeer) lines() []string {
	if s == nil {
		return nil
	}
	var out []string
	switch {
	case s.Detect == "off":
		out = append(out, "slow-peer detection disable")
	case s.Detect == "on" && s.Threshold != 0:
		out = append(out, fmt.Sprintf("slow-peer detection threshold %d", s.Threshold))
	case s.Detect == "on":
		out = append(out, "slow-peer detection")
	}
	switch {
	case s.Split == "off":
		out = append(out, "slow-peer split-update-group dynamic disable")
	case s.Split == "dynamic" && s.Permanent:
		out = append(out, "slow-peer split-update-group dynamic permanent")
	case s.Split != "":
		out = append(out, "slow-peer split-update-group "+s.Split)
	}
	return out
}

// slowPeerNodes is the grammar after "bgp" (base 1) or "neighbor X" (base 2). get
// returns the setting to change.
func slowPeerNodes(base int, get func(b *iosB, t []string) *BGPSlowPeer) []*cliNode {
	set := func(f func(s *BGPSlowPeer, t []string)) func(b *iosB, t []string) error {
		return func(b *iosB, t []string) error { f(get(b, t), t); return nil }
	}
	key := base + 2
	detect := kw("detection", "Report the neighbor when its updates wait longer than the threshold",
		kw("threshold", "Age of the oldest waiting update",
			param("<5-3600>", "Seconds (default 300)").set(set(func(s *BGPSlowPeer, t []string) { s.Detect, s.Threshold = "on", atoi(t[len(t)-1]) })).key(key))).
		set(set(func(s *BGPSlowPeer, _ []string) { s.Detect, s.Threshold = "on", 0 })).key(key)
	dynamic := kw("dynamic", "While the neighbor is detected as slow",
		kw("permanent", "Until the session ends").set(set(func(s *BGPSlowPeer, _ []string) { s.Split, s.Permanent = "dynamic", true })).key(key)).
		set(set(func(s *BGPSlowPeer, _ []string) { s.Split, s.Permanent = "dynamic", false })).key(key)
	split := kw("split-update-group", "Send a slow neighbor only the latest state of each prefix", dynamic)
	if base > 1 { // a neighbor
		detect.with(kw("disable", "Not for this neighbor").set(set(func(s *BGPSlowPeer, _ []string) { s.Detect, s.Threshold = "off", 0 })).key(key))
		dynamic.with(kw("disable", "Not for this neighbor").set(set(func(s *BGPSlowPeer, _ []string) { s.Split, s.Permanent = "off", false })).key(key))
		split.with(kw("static", "Always: the neighbor is known to be slow").set(set(func(s *BGPSlowPeer, _ []string) { s.Split, s.Permanent = "static", false })).key(key))
	}
	return []*cliNode{kw("slow-peer", "Neighbors that read their updates too slowly", detect, split)}
}

// slowSettings is what is in effect for a neighbor.
type slowSettings struct {
	threshold        time.Duration // 0: no detection
	split, permanent bool
	static           bool
}

func (b *BGP) slowSettings(n *NeighborConfig) slowSettings {
	p := n.SlowPeer
	if b.cfg != nil {
		p = p.merge(b.cfg.SlowPeer)
	}
	if p == nil {
		return slowSettings{}
	}
	o := *p
	st := slowSettings{split: o.Split == "dynamic", permanent: o.Permanent, static: o.Split == "static"}
	if o.Detect == "on" || st.split { // splitting needs to know who is slow
		st.threshold = time.Duration(orInt(o.Threshold, slowPeerThreshold)) * time.Second
	}
	return st
}

// slowState is a session's part, guarded by BGP.mu.
type slowState struct {
	slow     bool
	since    time.Time
	times    int               // detections on this session
	pending  map[nlri]struct{} // prefixes to send when the queue is empty
	flushing bool
	// merged counts the updates that were replaced by a later one
	merged uint64
}

// slowHold reports whether the update of n for s must wait, and remembers it. Caller
// holds mu.
func (b *BGP) slowHold(s *session, n nlri) bool {
	if s.slow.flushing {
		return false
	}
	st := b.slowSettings(&s.peer.cfg)
	if !st.static && !(st.split && s.slow.slow) {
		return false
	}
	if s.slow.pending == nil {
		if s.queued() == 0 {
			return false // nothing waits: send it now
		}
		s.slow.pending = map[nlri]struct{}{}
	}
	if _, ok := s.slow.pending[n]; ok {
		s.slow.merged++
	}
	s.slow.pending[n] = struct{}{}
	return true
}

// slowFlush sends what waits for s if its queue has drained. Caller holds mu.
func (b *BGP) slowFlush(s *session) {
	if s.slow.pending == nil || s.queued() > 0 {
		return
	}
	ns := make([]nlri, 0, len(s.slow.pending))
	for n := range s.slow.pending {
		ns = append(ns, n)
	}
	sort.Slice(ns, func(i, j int) bool { return nlriLess(ns[i], ns[j]) })
	ns = ns[:min(len(ns), slowPeerBatch)]
	for _, n := range ns {
		delete(s.slow.pending, n)
	}
	if len(s.slow.pending) == 0 {
		s.slow.pending = nil
	}
	s.slow.flushing = true
	b.exportMany(s, ns)
	s.slow.flushing = false
}

// slowScan looks at every session's queue. Caller holds mu.
func (b *BGP) slowScan(now time.Time) {
	for s := range b.sessions {
		st := b.slowSettings(&s.peer.cfg)
		age := s.queueAge(now)
		switch {
		case s.slow.slow && (st.threshold == 0 || age == 0 && !(st.split && st.permanent)):
			s.slow.slow = false
			b.log.Info("slow peer recovered", "peer", s.peer.name(), "after", now.Sub(s.slow.since).Round(time.Second))
		case !s.slow.slow && st.threshold > 0 && age >= st.threshold:
			s.slow.slow, s.slow.since = true, now
			s.slow.times++
			n, size := s.queueSize()
			b.log.Warn("slow peer detected: it reads its updates too slowly", "peer", s.peer.name(),
				"oldest_update", age.Round(time.Second), "messages", n, "bytes", size)
		}
		b.slowFlush(s)
	}
}

// slowLoop runs slowScan every second, and sends what waits for a session as soon as
// its queue has drained.
func (b *BGP) slowLoop(ctx context.Context) {
	t := time.NewTicker(time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-t.C:
			b.mu.Lock()
			b.slowScan(now)
			b.mu.Unlock()
		case <-b.slowKick:
			b.mu.Lock()
			for s := range b.sessions {
				b.slowFlush(s)
			}
			b.mu.Unlock()
		}
	}
}

// ClearSlow forgets that a neighbor ("*": all) was slow: "clear ip bgp * slow".
func (b *BGP) ClearSlow(target string) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	found := false
	for a, p := range b.peerMap() {
		if target != "*" && peerName(a) != target {
			continue
		}
		found = true
		for s := range b.sessions {
			if s.peer == p && s.slow.slow {
				s.slow.slow = false
				b.log.Info("slow peer state cleared", "peer", p.name())
			}
		}
	}
	if !found {
		return fmt.Errorf("no such neighbor %s", target)
	}
	return nil
}

// ---------------------------------------------------------------- the queue

// queued is the number of messages not yet written.
func (s *session) queued() int {
	n, _ := s.queueSize()
	return n
}

func (s *session) queueSize() (msgs, bytes int) {
	s.qmu.Lock()
	defer s.qmu.Unlock()
	return len(s.queue) + s.qwriting, s.qbytes + s.qwbytes
}

// queueAge is how long the oldest message has been waiting.
func (s *session) queueAge(now time.Time) time.Duration {
	s.qmu.Lock()
	defer s.qmu.Unlock()
	at := s.qwAt // being written: older than all in the queue
	if n := len(s.queue); at.IsZero() && n > 0 && len(s.qat) >= n {
		at = s.qat[len(s.qat)-n]
	}
	if at.IsZero() {
		return 0
	}
	return max(now.Sub(at), 1)
}

// takeQueue hands the queue to the writer, with the time each message was put in.
func (s *session) takeQueue() ([][]byte, []time.Time) {
	s.qmu.Lock()
	defer s.qmu.Unlock()
	q, at := s.queue, s.qat
	s.qwriting, s.qwbytes = len(q), s.qbytes
	s.queue, s.qat, s.qbytes = nil, nil, 0
	if len(at) > 0 {
		s.qwAt = at[0]
	}
	return q, at
}

// written notes that message i of the batch has left; the queue of a slow neighbor that
// is empty now takes the updates kept back meanwhile.
func (s *session) written(q [][]byte, at []time.Time, i int) {
	s.qmu.Lock()
	s.qwriting--
	s.qwbytes -= len(q[i])
	s.qwAt = time.Time{}
	if i+1 < len(at) {
		s.qwAt = at[i+1]
	}
	empty := len(s.queue) == 0 && s.qwriting == 0
	s.qmu.Unlock()
	if empty && s.peer != nil && s.peer.bgp != nil {
		select {
		case s.peer.bgp.slowKick <- struct{}{}:
		default:
		}
	}
}

// ---------------------------------------------------------------- status

// BGPNeighborSlow is the output queue of a neighbor and its slow peer state.
type BGPNeighborSlow struct {
	Slow      bool   `json:"slow"`
	Since     string `json:"since,omitempty"`
	Times     int    `json:"detected,omitempty"`
	Threshold int    `json:"threshold,omitempty"` // seconds; 0 without detection
	Split     string `json:"split_update_group,omitempty"`
	Messages  int    `json:"queued_messages"`
	Bytes     int    `json:"queued_bytes"`
	Oldest    string `json:"oldest,omitempty"`
	Pending   int    `json:"pending_prefixes,omitempty"`
	Merged    uint64 `json:"updates_merged,omitempty"`
}

// slowStatus describes s, or is nil when nothing is configured and nothing waits.
// Caller holds b.mu.
func (b *BGP) slowStatus(s *session, now time.Time) *BGPNeighborSlow {
	st := b.slowSettings(&s.peer.cfg)
	msgs, bytes := s.queueSize()
	if st.threshold == 0 && !st.static && msgs == 0 {
		return nil
	}
	out := &BGPNeighborSlow{Slow: s.slow.slow, Times: s.slow.times, Threshold: int(st.threshold / time.Second),
		Messages: msgs, Bytes: bytes, Pending: len(s.slow.pending), Merged: s.slow.merged}
	switch {
	case st.static:
		out.Split = "static"
	case st.split && st.permanent:
		out.Split = "dynamic permanent"
	case st.split:
		out.Split = "dynamic"
	}
	if s.slow.slow {
		out.Since = now.Sub(s.slow.since).Round(time.Second).String()
	}
	if age := s.queueAge(now); age > 0 {
		out.Oldest = age.Round(time.Second).String()
	}
	return out
}

func (c *cliCtx) showNeighborSlow(s *BGPNeighborSlow) {
	if s == nil {
		return
	}
	var opts []string
	if s.Threshold > 0 {
		opts = append(opts, fmt.Sprintf("detection threshold %d s", s.Threshold))
	}
	if s.Split != "" {
		opts = append(opts, "split-update-group "+s.Split)
	}
	if len(opts) > 0 {
		state := "not slow"
		if s.Slow {
			state = "slow for " + s.Since
		}
		fmt.Fprintf(c.out, "  Slow peer: %s (%s), detected %d time(s)\n", state, strings.Join(opts, ", "), s.Times)
	}
	fmt.Fprintf(c.out, "  Output queue: %d messages, %d bytes", s.Messages, s.Bytes)
	if s.Oldest != "" {
		fmt.Fprintf(c.out, ", oldest %s", s.Oldest)
	}
	fmt.Fprintln(c.out)
	if s.Pending > 0 || s.Merged > 0 {
		fmt.Fprintf(c.out, "    %d prefixes wait for the queue to drain, %d updates replaced by later ones\n", s.Pending, s.Merged)
	}
}

// showBGPSlow is "show ip bgp summary slow".
func (c *cliCtx) showBGPSlow() error {
	var ns []BGPNeighborStatus
	if err := c.get("/api/bgp/neighbors", &ns); err != nil {
		return err
	}
	ns = slices.DeleteFunc(ns, func(n BGPNeighborStatus) bool { return n.Slow == nil || !n.Slow.Slow })
	if len(ns) == 0 {
		fmt.Fprintln(c.out, "No slow neighbors")
		return nil
	}
	w := tabwriter.NewWriter(c.out, 0, 0, 2, ' ', 0)
	fmt.Fprintln(w, "Neighbor\tAS\tSlow for\tOldest update\tMessages\tBytes\tPending prefixes")
	for _, n := range ns {
		s := n.Slow
		fmt.Fprintf(w, "%s\t%d\t%s\t%s\t%d\t%d\t%d\n", n.Address, n.RemoteAS, s.Since, orDash(s.Oldest), s.Messages, s.Bytes, s.Pending)
	}
	return w.Flush()
}
