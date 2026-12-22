package main

// What a router remembers about configuration synchronisation, in a file next to the
// configuration (mode 0600: it holds the synchronised text, secrets included).
//
// For every item: the text both routers last agreed on (Base) with a number that grows
// with every synchronisation, and whether the running configuration has been changed
// since. Comparing two routers' (hash, number, changed) tells who changed what without
// clocks:
//
//	here changed, there not   -> a change to copy
//	both changed              -> a conflict
//	neither, numbers differ   -> one of them missed a synchronisation
//
// A router that restarts goes back to its saved configuration, which may be older than
// Base. That is not a change: Saved is the agreed state the startup file holds, and the
// router then takes it as its base again.

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"log/slog"
	"os"
	"slices"
	"sync"
	"time"
)

type csBase struct {
	Seq  uint64 `json:"seq,omitempty"`
	Hash string `json:"hash,omitempty"`
	Text string `json:"text,omitempty"`
}

type csItem struct {
	Base  csBase `json:"base"`
	Saved csBase `json:"saved"`
	// Seen is the item's hash when it was last looked at.
	Seen string `json:"seen"`
	// Auth: the change since Base was made while this router was the source, so it is
	// copied even if the other router is the source by now.
	Auth bool `json:"auth,omitempty"`
}

// csItemState is an item as one router tells the other.
type csItemState struct {
	Hash  string `json:"hash"`
	Seq   uint64 `json:"seq"`
	Dirty bool   `json:"dirty,omitempty"`
	Auth  bool   `json:"auth,omitempty"`
	Empty bool   `json:"empty,omitempty"`
	Saved string `json:"saved,omitempty"` // hash in the startup configuration
}

// CfgSyncLast is the last synchronisation.
type CfgSyncLast struct {
	Time      time.Time `json:"time"`
	Direction string    `json:"direction"` // sent, received
	User      string    `json:"user,omitempty"`
	Items     []string  `json:"items"`
	Revision  int       `json:"revision,omitempty"` // on this router
}

type csFile struct {
	Node    string             `json:"node"`
	Peer    string             `json:"peer,omitempty"`
	Version string             `json:"version"`
	Items   map[string]*csItem `json:"items"`
	Last    *CfgSyncLast       `json:"last,omitempty"`
}

type csStore struct {
	path string

	mu     sync.Mutex
	f      csFile
	disk   string // what the file holds, or is about to
	queued []byte // waiting for the writer
	// writer is closed when the running writer is done, nil without one
	writer chan struct{}
	writef func(path string, data []byte, perm os.FileMode) error
	booted bool

	snap     *csSnap
	startRaw string // startup file the hashes below were made from
	startup  map[string]string
}

// csSnap is a configuration taken apart, with hashes.
type csSnap struct {
	cfg   *Config
	parts csParts
	hash  map[string]string
	all   string // hash of the whole configuration
}

func newCSSnap(c *Config) *csSnap {
	s := &csSnap{cfg: c, parts: csSplit(c), hash: map[string]string{}, all: configHash(runningText(c))}
	for item, t := range s.parts.items {
		s.hash[item] = configHash(t)
	}
	return s
}

func newCSStore(cfgPath string) *csStore {
	s := &csStore{f: csFile{Items: map[string]*csItem{}}, writef: atomicWriteFile}
	if cfgPath != "" {
		s.path = cfgPath + ".config-sync"
		if b, err := os.ReadFile(s.path); err == nil {
			var f csFile
			if err := json.Unmarshal(b, &f); err != nil || f.Items == nil || f.Node == "" {
				slog.Warn("config sync: the state file is damaged: the routers are compared from scratch", "file", s.path, "err", err)
			} else {
				for k, it := range f.Items {
					if it == nil {
						delete(f.Items, k)
					}
				}
				s.f, s.disk = f, string(b)
			}
		}
	}
	return s
}

func (s *csStore) exists() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.f.Items) > 0
}

func newCSNode() string {
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// write saves the state if it changed. Called with mu held, and often with the
// configuration lock too, so the disk is left to another goroutine: a slow one must
// not stop the router's API or its answers to the peer. A crash before the file is
// written costs nothing: with equal texts the routers agree again, and otherwise the
// older state only makes them more careful.
func (s *csStore) write() {
	if s.path == "" {
		return
	}
	b, err := json.Marshal(&s.f)
	if err != nil || string(b) == s.disk {
		return
	}
	s.disk, s.queued = string(b), b
	if s.writer == nil {
		s.writer = make(chan struct{})
		go s.writeQueued()
	}
}

func (s *csStore) writeQueued() {
	s.mu.Lock()
	defer s.mu.Unlock()
	for s.queued != nil {
		b := s.queued
		s.queued = nil
		s.mu.Unlock()
		err := s.writef(s.path, b, 0o600)
		s.mu.Lock()
		if err != nil {
			slog.Error("config sync: cannot write the state file: after a restart the routers may not know who changed what", "err", err)
			if s.queued == nil {
				s.disk = "" // the next look at the configuration tries again
			}
		}
	}
	close(s.writer)
	s.writer = nil
}

// flush waits until the file is written, but not longer than d.
func (s *csStore) flush(d time.Duration) {
	s.mu.Lock()
	w := s.writer
	s.mu.Unlock()
	if w == nil {
		return
	}
	select {
	case <-w:
	case <-time.After(d):
	}
}

// observe looks at the running configuration: it notes what changed, and returns its
// snapshot and state. source tells whether this router is the source now. During a
// confirmed commit (trial) nothing is recorded: it may be rolled back.
func (s *csStore) observe(c *Config, source, trial bool) (*csSnap, map[string]csItemState) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.snap == nil || s.snap.cfg != c {
		s.snap = newCSSnap(c)
	}
	snap := s.snap
	s.readStartup()
	if s.f.Node == "" {
		s.f.Node = newCSNode()
	}
	if !s.booted {
		s.booted = true
		s.boot(snap)
	}
	if !trial {
		for item := range s.f.Items {
			if _, ok := snap.hash[item]; !ok {
				delete(s.f.Items, item) // the interface is gone
			}
		}
	}
	out := map[string]csItemState{}
	for item, h := range snap.hash {
		it := s.f.Items[item]
		if it == nil {
			it = &csItem{}
			if !trial {
				s.f.Items[item] = it
			}
		}
		if !trial {
			if it.Seen != h {
				it.Seen, it.Auth = h, source && h != it.Base.Hash
			}
			if it.Base.Seq > 0 && s.startup[item] == it.Base.Hash {
				it.Saved = it.Base
			}
		}
		out[item] = csItemState{Hash: h, Seq: it.Base.Seq, Dirty: it.Base.Seq > 0 && h != it.Base.Hash, Auth: it.Auth && h != it.Base.Hash,
			Empty: snap.parts.items[item] == "", Saved: s.startup[item]}
	}
	s.write()
	return snap, out
}

// boot settles the state after a restart of the process. Called with mu held.
func (s *csStore) boot(snap *csSnap) {
	if s.f.Version != version {
		s.rebase(snap)
		s.f.Version = version
	}
	for item, it := range s.f.Items {
		h := snap.hash[item]
		if h != it.Seen && h != it.Base.Hash && it.Saved.Seq > 0 && h == it.Saved.Hash {
			it.Base, it.Auth, it.Seen = it.Saved, false, h
		}
	}
}

// rebase rewrites the remembered texts as this version of the software writes them, so
// that an upgrade does not look like a change. A text it cannot read stays as it was.
func (s *csStore) rebase(snap *csSnap) {
	fresh := func(pick func(*csItem) *csBase) {
		texts := map[string]string{}
		for item, it := range s.f.Items {
			if _, ok := snap.hash[item]; ok && pick(it).Seq > 0 {
				texts[item] = pick(it).Text
			}
		}
		cfg, err := csMergeQuick(snap.cfg, texts)
		if err != nil {
			slog.Warn("config sync: the last synchronised configuration does not load with this version: its sections may show as changed", "err", err)
			return
		}
		now := newCSSnap(cfg)
		for item := range texts {
			it, h := s.f.Items[item], now.hash[item]
			b := pick(it)
			if it.Seen == b.Hash {
				it.Seen = h
			}
			b.Hash, b.Text = h, now.parts.items[item]
		}
	}
	fresh(func(it *csItem) *csBase { return &it.Saved })
	fresh(func(it *csItem) *csBase { return &it.Base })
}

// readStartup hashes the items of the startup file when it changed. Called with mu held.
func (s *csStore) readStartup() {
	if s.path == "" {
		return
	}
	b, err := os.ReadFile(s.path[:len(s.path)-len(".config-sync")])
	if err != nil {
		s.startRaw, s.startup = "", nil
		return
	}
	if raw := string(b); raw != s.startRaw || s.startup == nil {
		s.startRaw, s.startup = raw, map[string]string{}
		if c, err := configFromBytes(b); err == nil {
			s.startup = newCSSnap(c).hash
		}
	}
}

// pair binds the state to the other router. Another one than last time shares no
// history with this one.
func (s *csStore) pair(node string) (reset bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.f.Peer == node {
		return false
	}
	reset = s.f.Peer != ""
	if reset {
		s.f.Items = map[string]*csItem{}
		s.f.Last = nil
	}
	s.f.Peer = node
	s.write()
	return reset
}

func (s *csStore) node() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.f.Node
}

// agree records that both routers have the texts. seq is per item.
func (s *csStore) agree(texts map[string]string, seq map[string]uint64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for item, t := range texts {
		it := s.f.Items[item]
		if it == nil {
			it = &csItem{}
			s.f.Items[item] = it
		}
		h := configHash(t)
		if it.Base.Seq >= seq[item] && it.Base.Hash == h {
			continue
		}
		it.Base, it.Auth = csBase{Seq: max(seq[item], 1), Hash: h, Text: t}, false
		if s.startup[item] == h {
			it.Saved = it.Base
		}
	}
	s.write()
}

func (s *csStore) setLast(l CfgSyncLast) {
	s.mu.Lock()
	defer s.mu.Unlock()
	slices.Sort(l.Items)
	s.f.Last = &l
	s.write()
}

func (s *csStore) last() *CfgSyncLast {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.f.Last
}

// forget drops the history and takes a new identity.
func (s *csStore) forget() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.f = csFile{Node: newCSNode(), Version: version, Items: map[string]*csItem{}}
	s.write()
}

// ---------------------------------------------------------------- comparison

const (
	csInSync      = "in-sync"
	csHere        = "changed-here"
	csThere       = "changed-there"
	csConflict    = "conflict"
	csNever       = "never-synchronised"
	csOnlyHere    = "only-here"
	csOnlyThere   = "only-on-peer"
	csUnread      = "peer-cannot-read"
	csNotIncluded = "not-synchronised"
)

// csCompare judges one item from this router's side. missed tells that neither side
// changed it, one only missed a synchronisation (it restarted without having saved).
func csCompare(here, there csItemState, sameVersion bool) (status string, missed bool) {
	switch {
	case here.Hash == there.Hash:
		return csInSync, false
	case here.Seq == 0 || there.Seq == 0:
		return csNever, false
	case here.Dirty && there.Dirty,
		here.Dirty && there.Seq > here.Seq,
		there.Dirty && here.Seq > there.Seq:
		return csConflict, false
	case here.Dirty:
		return csHere, false
	case there.Dirty:
		return csThere, false
	case here.Seq > there.Seq:
		return csHere, true
	case here.Seq < there.Seq:
		return csThere, true
	case !sameVersion:
		return csInSync, false // the same agreed text, as two versions write it
	}
	return csConflict, false
}

// csLoses tells whether replacing the item on the side "there" would lose something
// that was configured on it.
func csLoses(status string, there csItemState) bool {
	switch status {
	case csThere, csConflict:
		return true
	case csNever:
		return !there.Empty
	}
	return false
}
