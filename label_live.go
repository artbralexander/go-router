package main

import (
	"maps"
	"slices"
	"time"
)

// ============================================================================
// Live upgrade: the label space that outlives the process (live_upgrade.go, label_alloc.go).
//
// The neighbors go on sending the labels that the previous process gave out, and the
// kernel's table has them. Until every protocol has had the time to ask for its own again,
// nobody else gets one of them. An owner that names what a label is for (AllocFor) gets the
// number it had.
// ============================================================================

// liveLabel is a label in the handover.
type liveLabel struct {
	Label uint32 `json:"label"`
	Owner string `json:"owner"`
	Use   string `json:"use,omitempty"` // what it is for, if the owner said so
}

// liveLabels is the label space in the handover.
type liveLabels struct {
	Cursor uint32      `json:"cursor"`
	Held   []liveLabel `json:"held"`
}

type labelUse struct{ owner, use string }

// labelSpaceLive is the part of labelSpace that follows the labels over a live upgrade.
type labelSpaceLive struct {
	use  map[uint32]string    // what a label is for
	old  map[uint32]liveLabel // of the previous process, not asked for yet
	mine map[labelUse]uint32  // the same by use
}

// take marks a label of the previous process as asked for.
func (v *labelSpaceLive) take(label uint32) {
	if o, ok := v.old[label]; ok {
		delete(v.old, label)
		delete(v.mine, labelUse{o.Owner, o.Use})
	}
}

// AllocFor is Alloc for a purpose that has the same name in every process: after a live
// upgrade it returns the label that the previous one had for it.
func (a *labelSpace) AllocFor(owner, use string) (uint32, bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	v, ok := a.live.mine[labelUse{owner, use}]
	if ok {
		a.live.take(v)
		_, used := a.used[v]
		ok = !used && a.blockOf(v) == nil && v >= a.lo && v <= a.hi
	}
	if ok {
		a.used[v] = owner
	} else if v, ok = a.alloc(owner); !ok {
		return 0, false
	}
	if a.live.use == nil {
		a.live.use = map[uint32]string{}
	}
	a.live.use[v] = use
	return v, true
}

// handOver returns the labels held, those of the process before this one included when
// nobody has asked for them yet.
func (a *labelSpace) handOver() *liveLabels {
	a.mu.Lock()
	defer a.mu.Unlock()
	h := &liveLabels{Cursor: a.cursor}
	for l, o := range a.used {
		h.Held = append(h.Held, liveLabel{l, o, a.live.use[l]})
	}
	h.Held = slices.AppendSeq(h.Held, maps.Values(a.live.old))
	slices.SortFunc(h.Held, func(x, y liveLabel) int { return int(x.Label) - int(y.Label) })
	return h
}

// adoptLive sets the labels of the previous process aside.
func (a *labelSpace) adoptLive(h *liveLabels) {
	if h == nil {
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	a.live.old, a.live.mine = map[uint32]liveLabel{}, map[labelUse]uint32{}
	for _, l := range h.Held {
		if _, used := a.used[l.Label]; used || l.Label < mplsLabelMin || l.Label > mplsLabelMax {
			continue
		}
		a.live.old[l.Label] = l
		if l.Use != "" {
			a.live.mine[labelUse{l.Owner, l.Use}] = l.Label
		}
	}
	if h.Cursor >= mplsLabelMin && h.Cursor <= mplsLabelMax {
		a.cursor = h.Cursor // a label freed a moment ago is not the next one
	}
}

// dropLive frees what nobody has asked for.
func (a *labelSpace) dropLive() {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.live.old, a.live.mine = nil, nil
}

// liveLabelsKept is how long they stay aside: as long as the kernel keeps the entries that
// nobody has written again (mplsFwd.sweep), and a moment more.
func liveLabelsKept(c *Config) time.Duration { return c.labelsKept() + 10*time.Second }
