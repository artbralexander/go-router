package main

// SRv6 segment identifiers: how a SID is composed, what it does, and who has which.
//
// A SID is LOCATOR:FUNCTION:ARGUMENT (RFC 8986 section 3.1). The locator is routed to this
// router; the function says what to do with the packet. srv6Alloc hands out functions to
// owners ("the VRF red", "the adjacency on eth1 to that neighbor"). An owner keeps its
// function when it goes and comes back, and across restarts, through a small file next to
// the configuration: other routers hold a VRF's SID in their tables, and one that meant
// another VRF after a restart would deliver a customer's packets to the wrong customer
// until BGP has converged.

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net/netip"
	"os"
	"slices"
	"sync"
)

// Endpoint behaviors: the numbers of IANA's "SRv6 Endpoint Behaviors" registry.
const (
	sidEnd      uint16 = 1
	sidEndX     uint16 = 5
	sidEndDX6   uint16 = 16
	sidEndDX4   uint16 = 17
	sidEndDT6   uint16 = 18
	sidEndDT4   uint16 = 19
	sidEndDT46  uint16 = 20
	sidEndDX2   uint16 = 21
	sidEndDX2V  uint16 = 22
	sidEndDT2U  uint16 = 23
	sidEndDT2M  uint16 = 24
	sidEndB6    uint16 = 14 // End.B6.Encaps, the binding SID of a policy (srv6_policy.go)
	sidEndB6Red uint16 = 27
	sidUN       uint16 = 43 // End with NEXT-CSID
	sidUNPSP    uint16 = 44
	sidUA       uint16 = 52 // End.X with NEXT-CSID
	sidUDX6     uint16 = 60
	sidUDX4     uint16 = 61
	sidUDT6     uint16 = 62
	sidUDT4     uint16 = 63
	sidUDT46    uint16 = 64
	sidUDX2     uint16 = 65
	sidUDX2V    uint16 = 66
	sidUDT2U    uint16 = 67
	sidUDT2M    uint16 = 68
	sidOpaque   uint16 = 0xffff
)

var sidNames = map[uint16]string{
	sidEndB6: "End.B6.Encaps", sidEndB6Red: "End.B6.Encaps.Red",
	sidEnd: "End", 2: "End (PSP)", 3: "End (USP)", 4: "End (PSP, USP)",
	sidEndX: "End.X", 6: "End.X (PSP)", 7: "End.X (USP)", 8: "End.X (PSP, USP)",
	sidEndDX6: "End.DX6", sidEndDX4: "End.DX4", sidEndDT6: "End.DT6", sidEndDT4: "End.DT4", sidEndDT46: "End.DT46",
	sidEndDX2: "End.DX2", sidEndDX2V: "End.DX2V", sidEndDT2U: "End.DT2U", sidEndDT2M: "End.DT2M",
	28: "End (USD)", 29: "End (PSP, USD)", 30: "End (USP, USD)", 31: "End (PSP, USP, USD)",
	32: "End.X (USD)", 33: "End.X (PSP, USD)", 34: "End.X (USP, USD)", 35: "End.X (PSP, USP, USD)",
	sidUN: "uN", sidUNPSP: "uN (PSP)", 45: "uN (USP)", 46: "uN (PSP, USP)", 47: "uN (USD)", 48: "uN (PSP, USD)", 49: "uN (USP, USD)", 50: "uN (PSP, USP, USD)",
	sidUA: "uA", 53: "uA (PSP)", 54: "uA (USP)", 55: "uA (PSP, USP)", 56: "uA (USD)", 57: "uA (PSP, USD)", 58: "uA (USP, USD)", 59: "uA (PSP, USP, USD)",
	sidUDX6: "uDX6", sidUDX4: "uDX4", sidUDT6: "uDT6", sidUDT4: "uDT4", sidUDT46: "uDT46",
	sidUDX2: "uDX2", sidUDX2V: "uDX2V", sidUDT2U: "uDT2U", sidUDT2M: "uDT2M",
	sidOpaque: "opaque",
}

func sidBehaviorName(b uint16) string {
	if n := sidNames[b]; n != "" {
		return n
	}
	return fmt.Sprintf("behavior %d", b)
}

// The functions of a locator. Low ones are for SIDs set by hand, as on other routers; with
// micro-SIDs, 0xe000 and up is the part of the block that has a meaning on one router only.
const (
	sidFuncEnd     = 1
	sidFuncDynamic = 0x40
	sidFuncUSID    = 0xe000
	sidFuncUSIDSet = 0xfe00 // and of that, from here on by hand
)

// sid is the locator with a function.
func (l srv6Loc) sid(fn uint32) netip.Addr {
	return sidPutBits(l.Prefix.Addr(), l.Prefix.Bits(), l.Func, fn)
}

func (l srv6Loc) funcOf(a netip.Addr) uint32 { return sidGetBits(a, l.Prefix.Bits(), l.Func) }

// end is the SID of the router itself: the locator as a whole with micro-SIDs.
func (l srv6Loc) end() (netip.Addr, uint16) {
	if l.USID {
		return l.Prefix.Addr(), sidUN
	}
	return l.sid(sidFuncEnd), sidEnd
}

func (l srv6Loc) dynamic() (lo, hi uint32) {
	if l.USID {
		if l.Func == 16 {
			return sidFuncUSID, sidFuncUSIDSet - 1
		}
		return sidFuncUSID, 1<<l.Func - 1
	}
	return sidFuncDynamic, 1<<l.Func - 1
}

// behavior is the number of a behavior in this locator's format.
func (l srv6Loc) behavior(b uint16) uint16 {
	if l.USID {
		switch b {
		case sidEnd:
			return sidUN
		case sidEndX:
			return sidUA
		case sidEndDT4:
			return sidUDT4
		case sidEndDT6:
			return sidUDT6
		case sidEndDT46:
			return sidUDT46
		case sidEndDX2:
			return sidUDX2
		case sidEndDT2U:
			return sidUDT2U
		case sidEndDT2M:
			return sidUDT2M
		}
	}
	return b
}

// sidPutBits writes the n low bits of v at bit offset off (n at most 32).
func sidPutBits(a netip.Addr, off, n int, v uint32) netip.Addr {
	b := a.As16()
	for i := 0; i < n; i++ {
		p := off + i
		if p > 127 {
			break
		}
		bit := byte(0x80 >> (p % 8))
		b[p/8] &^= bit
		if v>>(n-1-i)&1 == 1 {
			b[p/8] |= bit
		}
	}
	return netip.AddrFrom16(b)
}

func sidGetBits(a netip.Addr, off, n int) (v uint32) {
	b := a.As16()
	for p := off; p < off+n && p < 128; p++ {
		v = v<<1 | uint32(b[p/8]>>(7-p%8)&1)
	}
	return v
}

// ---------------------------------------------------------------- allocation

type srv6AllocKey struct{ loc, owner string }

type srv6AllocEntry struct {
	fn   uint32
	used bool
	seq  uint64 // when it was released: the longest unused goes first
}

// srv6Alloc gives functions to owners.
type srv6Alloc struct {
	mu    sync.Mutex
	path  string // "" keeps nothing
	have  map[srv6AllocKey]*srv6AllocEntry
	seq   uint64
	dirty bool
	log   *slog.Logger
}

// srv6AllocFile is the file's form.
type srv6AllocFile struct {
	SIDs []srv6AllocLine `json:"sids"`
}

type srv6AllocLine struct {
	Locator  string `json:"locator"`
	Owner    string `json:"owner"`
	Function uint32 `json:"function"`
}

// srv6AllocKeep limits how many released functions are remembered.
const srv6AllocKeep = 1024

func newSRv6Alloc(path string) *srv6Alloc {
	a := &srv6Alloc{path: path, have: map[srv6AllocKey]*srv6AllocEntry{}, log: slog.With("proto", "srv6")}
	if path == "" {
		return a
	}
	b, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return a
	}
	var f srv6AllocFile
	if err == nil {
		err = json.Unmarshal(b, &f)
	}
	if err != nil {
		a.log.Warn("the remembered SIDs cannot be read, new ones are allocated", "file", path, "err", err)
		return a
	}
	taken := map[string]map[uint32]bool{}
	for _, l := range f.SIDs {
		k := srv6AllocKey{l.Locator, l.Owner}
		if taken[l.Locator] == nil {
			taken[l.Locator] = map[uint32]bool{}
		}
		if l.Owner == "" || l.Function == 0 || a.have[k] != nil || taken[l.Locator][l.Function] || len(a.have) >= 1<<20 {
			continue
		}
		taken[l.Locator][l.Function] = true
		a.have[k] = &srv6AllocEntry{fn: l.Function}
	}
	return a
}

// get gives owner its function in the locator, the one it had before if there is one.
func (a *srv6Alloc) get(l srv6Loc, owner string) (netip.Addr, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	k := srv6AllocKey{l.Name, owner}
	lo, hi := l.dynamic()
	if e := a.have[k]; e != nil && e.fn >= lo && e.fn <= hi {
		e.used = true
		return l.sid(e.fn), nil
	}
	taken := map[uint32]srv6AllocKey{}
	for x, e := range a.have {
		if x.loc == l.Name && x != k {
			taken[e.fn] = x
		}
	}
	fn, ok := uint32(0), false
	for f := lo; f <= hi; f++ {
		if _, t := taken[f]; !t {
			fn, ok = f, true
			break
		}
	}
	if !ok { // the space is full: take the function that has been free the longest
		var old *srv6AllocEntry
		for f, x := range taken {
			if e := a.have[x]; !e.used && f >= lo && f <= hi && (old == nil || e.seq < old.seq) {
				old, fn, ok = e, f, true
			}
		}
		if !ok {
			return netip.Addr{}, fmt.Errorf("locator %s has no function left", l.Name)
		}
		delete(a.have, taken[fn])
	}
	a.have[k] = &srv6AllocEntry{fn: fn, used: true}
	a.save()
	return l.sid(fn), nil
}

// release gives a function back. It stays with its owner until another needs the space.
func (a *srv6Alloc) release(loc, owner string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	e := a.have[srv6AllocKey{loc, owner}]
	if e == nil || !e.used {
		return
	}
	a.seq++
	e.used, e.seq = false, a.seq
	free, oldest, at := 0, uint64(0), srv6AllocKey{}
	for k, x := range a.have {
		if !x.used {
			if free++; free == 1 || x.seq < oldest {
				oldest, at = x.seq, k
			}
		}
	}
	if free > srv6AllocKeep {
		delete(a.have, at)
		a.save()
	}
}

// count is how many functions have an owner, in use or remembered.
func (a *srv6Alloc) count() int {
	a.mu.Lock()
	defer a.mu.Unlock()
	return len(a.have)
}

// save writes the file; caller holds mu. A router that cannot write it works on, and may
// give other SIDs after its next start.
func (a *srv6Alloc) save() {
	if a.path == "" {
		return
	}
	f := srv6AllocFile{SIDs: []srv6AllocLine{}}
	for k, e := range a.have {
		f.SIDs = append(f.SIDs, srv6AllocLine{k.loc, k.owner, e.fn})
	}
	slices.SortFunc(f.SIDs, func(x, y srv6AllocLine) int {
		if x.Locator != y.Locator {
			if x.Locator < y.Locator {
				return -1
			}
			return 1
		}
		return int(int64(x.Function) - int64(y.Function))
	})
	b, _ := json.MarshalIndent(f, "", " ")
	if err := atomicWriteFile(a.path, append(b, '\n'), 0o600); err != nil {
		if !a.dirty {
			a.log.Warn("the SIDs cannot be remembered: they may change at the next start", "file", a.path, "err", err)
		}
		a.dirty = true
		return
	}
	a.dirty = false
}
