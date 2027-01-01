package main

import (
	"sort"
	"strings"
	"sync"
)

// The router's one MPLS label space. Every protocol that binds local labels
// takes them here, so a label is never given to two owners: LDP's FEC labels,
// BGP's labels for VPN and labeled unicast routes it advertises with itself as
// next hop, the VRFs' VPN labels and L2VPN's pseudowire labels and VPLS blocks.
// The allocator lives on the Router and outlives the protocols: a protocol that
// stops gives its labels back with FreeOwner.
//
// Owners are strings. The kinds in use:
//
//	ldp            LDP FEC and pseudowire labels
//	bgp-vpn        BGP: VPNv4/VPNv6 routes re-advertised with next hop self (option B)
//	bgp-lu         BGP: labeled unicast routes re-advertised with next hop self (option C)
//	vrf:NAME       the VPN label of a VRF (a fixed number from the configuration)
//	mvpn           multicast VPNs: one per VRF, and one per VRF and sending PE
//	l2vpn          pseudowires and VPLS label blocks
//	sr-global      segment routing's global block, held as a whole (sr_block.go)
//	sr-local       its local block
//	sr-adj         adjacency SIDs, dynamic labels
//
// Dynamic labels come from the range of "mpls label range" (default 16-1048575).
// Fixed labels (Reserve) may lie outside it.

const (
	labelOwnerLDP    = "ldp"
	labelOwnerBGPVPN = "bgp-vpn"
	labelOwnerBGPLU  = "bgp-lu"
	labelOwnerL2VPN  = "l2vpn"
	labelOwnerEVPN   = "evpn"
	labelOwnerMVPN   = "mvpn"
)

// labelOwnerVRF is the owner of a VRF's VPN label.
func labelOwnerVRF(name string) string { return "vrf:" + name }

type labelSpace struct {
	mu     sync.Mutex
	lo, hi uint32
	used   map[uint32]string // label -> owner
	cursor uint32
	blocks []labelBlock   // segment routing's (sr_block.go): no other owner gets a label in them
	live   labelSpaceLive // labels of the process before a live upgrade (label_live.go)
}

func newLabelSpace() *labelSpace {
	return &labelSpace{lo: mplsLabelMin, hi: mplsLabelMax, cursor: mplsLabelMin, used: map[uint32]string{}}
}

// SetRange sets the range dynamic labels come from. Labels already held keep
// their numbers, inside the range or not.
func (a *labelSpace) SetRange(lo, hi uint32) {
	if lo < mplsLabelMin || hi > mplsLabelMax || lo > hi {
		lo, hi = mplsLabelMin, mplsLabelMax
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	a.lo, a.hi = lo, hi
	if a.cursor < lo || a.cursor > hi {
		a.cursor = lo
	}
}

// Range returns the range dynamic labels come from.
func (a *labelSpace) Range() (uint32, uint32) {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.lo, a.hi
}

// Alloc takes a free label for owner. It walks the range round robin, so a
// label just freed is not given out again soon (a neighbor may still use it).
func (a *labelSpace) Alloc(owner string) (uint32, bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.alloc(owner)
}

// alloc is Alloc; the caller holds a.mu. It takes a label of the process before a live
// upgrade only when there is no other.
func (a *labelSpace) alloc(owner string) (uint32, bool) {
	for _, last := range []bool{false, true} {
		if last && len(a.live.old) == 0 {
			break
		}
		for n := uint32(0); n <= a.hi-a.lo; n++ {
			v := a.cursor
			if a.cursor++; a.cursor > a.hi {
				a.cursor = a.lo
			}
			if a.blockOf(v) != nil { // sr_block.go
				continue
			}
			if _, old := a.live.old[v]; old && !last {
				continue
			}
			if _, ok := a.used[v]; !ok {
				a.live.take(v)
				a.used[v] = owner
				return v, true
			}
		}
	}
	return 0, false
}

// AllocBlock takes n consecutive free labels (a VPLS label block) and returns
// the first.
func (a *labelSpace) AllocBlock(owner string, n int) (uint32, bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if n <= 0 || uint32(n) > a.hi-a.lo+1 {
		return 0, false
	}
	for base := a.lo; base+uint32(n)-1 <= a.hi; base++ {
		free := true
		for i := uint32(0); i < uint32(n); i++ {
			_, old := a.live.old[base+i]
			if _, ok := a.used[base+i]; ok || old || a.blockOf(base+i) != nil {
				free, base = false, base+i
				break
			}
		}
		if free {
			for i := uint32(0); i < uint32(n); i++ {
				a.used[base+i] = owner
			}
			return base, true
		}
	}
	return 0, false
}

// Reserve takes a fixed label for owner (a VRF's configured label). It reports
// false when another owner holds it; taking a label owner already holds is fine.
func (a *labelSpace) Reserve(owner string, label uint32) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	if o, ok := a.used[label]; ok {
		return o == owner
	}
	if b := a.blockOf(label); b != nil && b.held {
		return false
	}
	a.live.take(label)
	a.used[label] = owner
	return true
}

// Free gives a label back. Only its owner can.
func (a *labelSpace) Free(owner string, label uint32) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.used[label] == owner {
		delete(a.used, label)
		delete(a.live.use, label)
	}
}

// FreeOwner gives back every label owner holds, when the protocol stops.
// An owner ending in ":" frees every owner with that prefix ("vrf:").
func (a *labelSpace) FreeOwner(owner string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	for l, o := range a.used {
		if o == owner || strings.HasSuffix(owner, ":") && strings.HasPrefix(o, owner) {
			delete(a.used, l)
			delete(a.live.use, l)
		}
	}
}

// Owner returns who holds a label.
func (a *labelSpace) Owner(label uint32) (string, bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	o, ok := a.used[label]
	if b := a.blockOf(label); !ok && b != nil && b.held {
		return b.owner, true
	}
	return o, ok
}

// Held lists the labels an owner holds, in order.
func (a *labelSpace) Held(owner string) []uint32 {
	a.mu.Lock()
	defer a.mu.Unlock()
	var out []uint32
	for l, o := range a.used {
		if o == owner {
			out = append(out, l)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}

// LabelOwnership is one label of the space, for "show mpls label table".
type LabelOwnership struct {
	Label uint32 `json:"label"`
	Owner string `json:"owner"`
}

// Snapshot lists every label held.
func (a *labelSpace) Snapshot() []LabelOwnership {
	a.mu.Lock()
	defer a.mu.Unlock()
	out := make([]LabelOwnership, 0, len(a.used))
	for l, o := range a.used {
		out = append(out, LabelOwnership{l, o})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Label < out[j].Label })
	return out
}

// labelOwnerView is the label space as one owner sees it. It has the methods
// L2VPN takes its VPLS label blocks through (l2vpn.go's labelAllocator).
type labelOwnerView struct {
	s     *labelSpace
	owner string
}

// For returns the space as owner sees it.
func (a *labelSpace) For(owner string) labelOwnerView { return labelOwnerView{a, owner} }

func (v labelOwnerView) Alloc() (uint32, bool)     { return v.s.Alloc(v.owner) }
func (v labelOwnerView) Free(label uint32)         { v.s.Free(v.owner, label) }
func (v labelOwnerView) Reserve(label uint32) bool { return v.s.Reserve(v.owner, label) }
func (v labelOwnerView) AllocLabels(n int) (uint32, bool) {
	return v.s.AllocBlock(v.owner, n)
}
func (v labelOwnerView) FreeLabels(base uint32, n int) {
	for i := uint32(0); i < uint32(n); i++ {
		v.s.Free(v.owner, base+i)
	}
}
