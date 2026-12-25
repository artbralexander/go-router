package main

import (
	"fmt"
	"slices"
	"sort"
)

// Label blocks: the parts of the label space (label_alloc.go) segment routing sets
// aside as a whole. Labels of a block mean the same on every router (the global
// block), so they cannot be handed out one by one. A block is taken only when nobody
// holds a label in it. Until then it waits: labels in use keep their meaning, new
// dynamic labels are taken elsewhere, and the holders are reported
// (show segment-routing mpls state).

const (
	labelOwnerSRGlobal = "sr-global"
	labelOwnerSRLocal  = "sr-local"
	labelOwnerSRAdj    = "sr-adj"
)

type labelBlock struct {
	SRBlock
	owner string
	held  bool // false: waiting for the labels in it
}

// blockOf returns the block that contains a label. Caller holds a.mu.
func (a *labelSpace) blockOf(label uint32) *labelBlock {
	for i := range a.blocks {
		if b := &a.blocks[i]; label >= b.Lo && label <= b.Hi {
			return b
		}
	}
	return nil
}

// TakeBlock sets labels lo-hi aside for owner, which has one block at most: another
// range replaces it. It returns who is in the way, or nothing when the block is held.
func (a *labelSpace) TakeBlock(owner string, want SRBlock) []string {
	a.mu.Lock()
	defer a.mu.Unlock()
	i := slices.IndexFunc(a.blocks, func(b labelBlock) bool { return b.owner == owner })
	if i >= 0 && a.blocks[i].SRBlock == want && a.blocks[i].held {
		return nil
	}
	if i >= 0 {
		a.blocks = slices.Delete(a.blocks, i, i+1)
	}
	var conflicts []string
	for _, b := range a.blocks {
		if b.overlaps(want) {
			return []string{fmt.Sprintf("%s holds %s", b.owner, b.SRBlock)}
		}
	}
	n := map[string][]uint32{}
	for l, o := range a.used {
		if l >= want.Lo && l <= want.Hi {
			n[o] = append(n[o], l)
		}
	}
	for o, ls := range n {
		slices.Sort(ls)
		s := fmt.Sprintf("%s holds label %d", o, ls[0])
		if len(ls) > 1 {
			s = fmt.Sprintf("%s holds %d labels from %d", o, len(ls), ls[0])
		}
		conflicts = append(conflicts, s)
	}
	sort.Strings(conflicts)
	a.blocks = append(a.blocks, labelBlock{SRBlock: want, owner: owner, held: len(conflicts) == 0})
	return conflicts
}

// FreeBlock gives owner's block back.
func (a *labelSpace) FreeBlock(owner string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.blocks = slices.DeleteFunc(a.blocks, func(b labelBlock) bool { return b.owner == owner })
}

// LabelBlockStatus is a block for "show mpls label table".
type LabelBlockStatus struct {
	Start uint32 `json:"start"`
	End   uint32 `json:"end"`
	Owner string `json:"owner"`
	Held  bool   `json:"held"` // false: waiting for labels in use
}

// Blocks lists the blocks in order.
func (a *labelSpace) Blocks() []LabelBlockStatus {
	a.mu.Lock()
	defer a.mu.Unlock()
	var out []LabelBlockStatus
	for _, b := range a.blocks {
		out = append(out, LabelBlockStatus{b.Lo, b.Hi, b.owner, b.held})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Start < out[j].Start })
	return out
}
