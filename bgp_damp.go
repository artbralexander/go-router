package main

import (
	"bytes"
	"context"
	"fmt"
	"math"
	"net/netip"
	"slices"
	"sort"
	"time"
)

// Route flap dampening (RFC 2439) for eBGP-learned prefixes, with FRR's
// penalties: 1000 per withdrawal, 500 per attribute change. A route whose
// penalty reaches the suppress limit is kept but not used or advertised until
// the penalty decays below the reuse limit.

const (
	dampWithdrawPenalty = 1000
	dampAttrPenalty     = 500
)

// DampeningConfig holds the dampening parameters; zero fields take FRR's defaults.
type DampeningConfig struct {
	HalfLife    int `json:"half_life,omitempty"`    // minutes (default 15)
	Reuse       int `json:"reuse,omitempty"`        // penalty (default 750)
	Suppress    int `json:"suppress,omitempty"`     // penalty (default 2000)
	MaxSuppress int `json:"max_suppress,omitempty"` // minutes (default 60)
}

func (d *DampeningConfig) withDefaults() DampeningConfig {
	c := *d
	if c.HalfLife == 0 {
		c.HalfLife = 15
	}
	if c.Reuse == 0 {
		c.Reuse = 750
	}
	if c.Suppress == 0 {
		c.Suppress = 2000
	}
	if c.MaxSuppress == 0 {
		c.MaxSuppress = 60
	}
	return c
}

func (d *DampeningConfig) validate() error {
	c := d.withDefaults()
	switch {
	case c.HalfLife < 1 || c.HalfLife > 45:
		return fmt.Errorf("dampening half-life must be 1-45 minutes")
	case c.Reuse < 1 || c.Reuse > 20000:
		return fmt.Errorf("dampening reuse limit must be 1-20000")
	case c.Suppress < 1 || c.Suppress > 20000:
		return fmt.Errorf("dampening suppress limit must be 1-20000")
	case c.Suppress <= c.Reuse:
		return fmt.Errorf("dampening suppress limit (%d) must exceed the reuse limit (%d)", c.Suppress, c.Reuse)
	case c.MaxSuppress < 1 || c.MaxSuppress > 255:
		return fmt.Errorf("dampening max-suppress must be 1-255 minutes")
	case c.MaxSuppress < c.HalfLife:
		return fmt.Errorf("dampening max-suppress must not be below the half-life")
	}
	return nil
}

// dampKey is one path's flap history: a neighbor with ADD-PATH sends several
// paths per prefix, and each flaps on its own.
type dampKey struct {
	peer netip.Addr
	n    nlri
	id   uint32
}

type dampState struct {
	penalty    float64
	at         time.Time
	flaps      int
	first      time.Time
	suppressed bool
}

type dampStatus struct {
	cfg     DampeningConfig
	ceiling float64
	state   map[dampKey]*dampState
	now     func() time.Time
}

func newDamp(c *DampeningConfig) *dampStatus {
	cfg := c.withDefaults()
	return &dampStatus{
		cfg:     cfg,
		ceiling: float64(cfg.Reuse) * math.Exp2(float64(cfg.MaxSuppress)/float64(cfg.HalfLife)),
		state:   map[dampKey]*dampState{},
		now:     time.Now,
	}
}

func (d *dampStatus) decay(s *dampState, now time.Time) {
	dt := now.Sub(s.at).Minutes()
	if dt > 0 {
		s.penalty *= math.Exp2(-dt / float64(d.cfg.HalfLife))
	}
	s.at = now
}

// penalize adds penalty to a route's history and reports whether it is now suppressed.
func (d *dampStatus) penalize(k dampKey, pts float64) bool {
	now := d.now()
	s := d.state[k]
	if s == nil {
		s = &dampState{at: now, first: now}
		d.state[k] = s
	}
	d.decay(s, now)
	s.penalty = math.Min(s.penalty+pts, d.ceiling)
	s.flaps++
	if s.penalty >= float64(d.cfg.Suppress) {
		s.suppressed = true
	}
	return s.suppressed
}

// isSuppressed reports whether a route returning now stays suppressed.
func (d *dampStatus) isSuppressed(k dampKey) bool {
	s := d.state[k]
	if s == nil {
		return false
	}
	d.decay(s, d.now())
	if s.suppressed && s.penalty < float64(d.cfg.Reuse) {
		s.suppressed = false
	}
	return s.suppressed
}

func (b *BGP) dampOn(s *session, n nlri) bool {
	return b.damp != nil && !s.peer.ibgp && n.Fam.isPrefix()
}

func attrsSame(a, b *pathAttrs) bool {
	if a == b {
		return true
	}
	if a == nil || b == nil {
		return false
	}
	// field by field: encoding would need the family (an IPv6 next hop has no
	// NEXT_HOP attribute) and skips fields that never go on the wire
	return a.mplsLabel == b.mplsLabel && sameOSPFInfo(a.ospf, b.ospf) && a.Origin == b.Origin && a.site == b.site &&
		a.NextHop == b.NextHop && a.LinkLocal == b.LinkLocal &&
		a.MED == b.MED && a.HasMED == b.HasMED && a.LocalPref == b.LocalPref && a.HasLocalPref == b.HasLocalPref &&
		a.AtomicAggregate == b.AtomicAggregate && a.AggregatorAS == b.AggregatorAS && a.AggregatorAddr == b.AggregatorAddr &&
		a.OriginatorID == b.OriginatorID && a.OTC == b.OTC && a.HasOTC == b.HasOTC && a.OTCPartial == b.OTCPartial && a.AIGP == b.AIGP && a.HasAIGP == b.HasAIGP && a.aigpSet == b.aigpSet && a.TunnelEncapPartial == b.TunnelEncapPartial &&
		slices.EqualFunc(a.ASPath, b.ASPath, func(x, y asSegment) bool { return x.Type == y.Type && slices.Equal(x.ASNs, y.ASNs) }) &&
		slices.Equal(a.Communities, b.Communities) && slices.Equal(a.ExtCommunities, b.ExtCommunities) &&
		slices.Equal(a.LargeCommunities, b.LargeCommunities) && slices.Equal(a.ClusterList, b.ClusterList) &&
		sameDPath(a, b) && bytes.Equal(a.PMSI, b.PMSI) && bytes.Equal(a.TunnelEncap, b.TunnelEncap) && bytes.Equal(a.LinkState, b.LinkState) &&
		bytes.Equal(a.PrefixSID, b.PrefixSID) && a.PrefixSIDPartial == b.PrefixSIDPartial &&
		slices.EqualFunc(a.Unknown, b.Unknown, func(x, y rawAttr) bool {
			return x.Flags == y.Flags && x.Type == y.Type && bytes.Equal(x.Value, y.Value)
		})
}

// dampWithdraw records an explicit withdrawal of a route we hold. Caller holds mu.
func (b *BGP) dampWithdraw(s *session, n nlri, id uint32) {
	if !b.dampOn(s, n) {
		return
	}
	d := b.dests[n]
	if d == nil {
		return
	}
	for _, x := range d.paths {
		if x.src == s && x.rid == id {
			b.damp.penalize(dampKey{s.peer.addr, n, id}, dampWithdrawPenalty)
			return
		}
	}
}

// dampImport returns whether a path arriving from s must be suppressed. old is
// the path it replaces, if any. Caller holds mu.
func (b *BGP) dampImport(s *session, n nlri, old *bgpPath, np *bgpPath) bool {
	if !b.dampOn(s, n) {
		return false
	}
	k := dampKey{s.peer.addr, n, np.rid}
	if old != nil && !attrsSame(old.Attrs, np.Attrs) {
		return b.damp.penalize(k, dampAttrPenalty)
	}
	return b.damp.isSuppressed(k)
}

// dampLoop releases suppressed routes whose penalty decayed below the reuse limit.
func (b *BGP) dampLoop(ctx context.Context, every time.Duration) {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			b.mu.Lock()
			b.dampSweep()
			b.mu.Unlock()
		}
	}
}

func (b *BGP) dampSweep() {
	if b.damp == nil {
		return
	}
	now := b.damp.now()
	for k, s := range b.damp.state {
		b.damp.decay(s, now)
		if s.suppressed && s.penalty < float64(b.damp.cfg.Reuse) {
			s.suppressed = false
			if d := b.dests[k.n]; d != nil {
				for _, x := range d.paths {
					if x.damped && x.src != nil && x.src.peer.addr == k.peer && x.rid == k.id {
						x.damped = false
						b.recompute(k.n)
					}
				}
			}
		}
		if !s.suppressed && s.penalty < float64(b.damp.cfg.Reuse)/2 {
			delete(b.damp.state, k)
		}
	}
}

// ---------------------------------------------------------------- status

type DampenedPath struct {
	Family   string `json:"family"`
	Prefix   string `json:"prefix"`
	Peer     string `json:"peer"`
	Penalty  int    `json:"penalty"`
	Flaps    int    `json:"flaps"`
	Duration string `json:"duration"`
	Reuse    string `json:"reuse_in,omitempty"` // time until the route is usable again
	Damped   bool   `json:"suppressed"`
}

// DampeningStatus lists routes with a flap history; only the suppressed ones
// have a reuse time.
func (b *BGP) DampeningStatus() []DampenedPath {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.damp == nil {
		return nil
	}
	now := b.damp.now()
	var out []DampenedPath
	for k, s := range b.damp.state {
		b.damp.decay(s, now)
		p := DampenedPath{Family: k.n.Fam.String(), Prefix: k.n.Prefix.String(), Peer: k.peer.String(),
			Penalty: int(s.penalty), Flaps: s.flaps, Duration: now.Sub(s.first).Round(time.Second).String(), Damped: s.suppressed}
		if s.suppressed && s.penalty > float64(b.damp.cfg.Reuse) {
			mins := float64(b.damp.cfg.HalfLife) * math.Log2(s.penalty/float64(b.damp.cfg.Reuse))
			p.Reuse = (time.Duration(mins * float64(time.Minute))).Round(time.Second).String()
		}
		out = append(out, p)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Prefix != out[j].Prefix {
			return out[i].Prefix < out[j].Prefix
		}
		return out[i].Peer < out[j].Peer
	})
	return out
}
