package main

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

// ============================================================================
// Configuration storage: crash-safe file writes and the archive of configuration
// revisions.
//
// Every change to the running configuration is kept as a revision: the whole
// configuration in IOS text, with who made it, when, from where and why. Revisions
// are files in the archive directory (default: "archive" next to the configuration
// file), one per revision, written atomically, so that a crash leaves either the
// old set of files or the new one. The header of each file is two "!" comment lines,
// which IOS text ignores: a revision file is itself a configuration that "configure
// replace" can load.
// ============================================================================

// atomicWriteFile replaces path with data so that a crash or a power cut leaves the old
// file or the new one, never a mixture or an empty file: the data goes to a temporary
// file in the same directory, which is flushed to disk, renamed over the old name, and
// the directory is flushed so that the rename itself is durable.
func atomicWriteFile(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	f, err := os.CreateTemp(dir, "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	ok := false
	defer func() {
		if !ok {
			f.Close()
			os.Remove(tmp)
		}
	}()
	if _, err := f.Write(data); err != nil {
		return err
	}
	if err := syncFile(f); err != nil {
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Chmod(tmp, perm); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		return err
	}
	ok = true
	syncDir(dir)
	return nil
}

// syncFile flushes a file to the disk. The tests replace it: they write thousands of
// configurations, no crash follows them, and a flush costs milliseconds each.
var syncFile = (*os.File).Sync

// syncDir flushes a directory, which makes a rename or unlink in it durable. Not every
// system can open a directory for this (Windows cannot); the data itself is already safe.
func syncDir(dir string) {
	if d, err := os.Open(dir); err == nil {
		_ = syncFile(d)
		d.Close()
	}
}

// configHash identifies a configuration's content. Clients send the hash of the
// configuration they edited, so that a change made by someone else in the meantime is
// noticed instead of being overwritten.
func configHash(text string) string {
	sum := sha256.Sum256([]byte(text))
	return hex.EncodeToString(sum[:8])
}

// revision describes one archived configuration.
type revision struct {
	ID      int       `json:"id"`
	Time    time.Time `json:"time"`
	User    string    `json:"user,omitempty"`
	Session string    `json:"session,omitempty"`
	// Source says how the change was made: cli, commit, web, api, rollback, replace,
	// merge, revert, boot, sighup, write-memory, erase, recovery.
	Source  string `json:"source"`
	Comment string `json:"comment,omitempty"`
	// Saved: this text was written to the startup configuration.
	Saved bool   `json:"saved,omitempty"`
	Hash  string `json:"hash"`
	Size  int    `json:"size"`
}

const (
	revisionMagic         = "! bgprouter configuration revision "
	defaultArchiveMaximum = 100
	maxArchiveMaximum     = 1000
)

// archive is the revision store. With no directory it keeps revisions in memory (a
// router without a configuration file, the tests).
type archive struct {
	mu   sync.Mutex
	dir  string
	max  int
	revs []revision // oldest first
	mem  map[int]string
	next int
	// keep returns revision IDs that must not be pruned (a pending confirmed commit's
	// checkpoint).
	keep func() []int
}

func newArchive(dir string, max int) *archive {
	a := &archive{max: max, mem: map[int]string{}, next: 1}
	a.setDir(dir)
	return a
}

// setDir switches to a directory and reads the revisions it holds. Files that do not
// parse are skipped with a warning and left for the operator.
func (a *archive) setDir(dir string) {
	a.dir, a.revs, a.mem = dir, nil, map[int]string{}
	if dir == "" {
		return
	}
	es, err := os.ReadDir(dir)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			slog.Warn("configuration archive unreadable", "dir", dir, "err", err)
		}
		return
	}
	for _, e := range es {
		if !strings.HasPrefix(e.Name(), "config-") || !strings.HasSuffix(e.Name(), ".cfg") {
			continue
		}
		b, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			slog.Warn("configuration archive: unreadable revision", "file", e.Name(), "err", err)
			continue
		}
		rev, _, err := parseRevisionFile(b)
		if err != nil || e.Name() != revisionFile(rev.ID) {
			slog.Warn("configuration archive: not a revision, skipped", "file", e.Name(), "err", err)
			continue
		}
		a.revs = append(a.revs, rev)
	}
	slices.SortFunc(a.revs, func(x, y revision) int { return x.ID - y.ID })
	if n := len(a.revs); n > 0 && a.revs[n-1].ID >= a.next {
		a.next = a.revs[n-1].ID + 1
	}
}

func revisionFile(id int) string { return fmt.Sprintf("config-%d.cfg", id) }

func (a *archive) pathOf(id int) string { return filepath.Join(a.dir, revisionFile(id)) }

// renderRevisionFile is the header and the configuration.
func renderRevisionFile(rev revision, text string) []byte {
	meta, _ := json.Marshal(rev)
	var b bytes.Buffer
	fmt.Fprintf(&b, "%s%d\n! %s\n", revisionMagic, rev.ID, meta)
	b.WriteString(text)
	return b.Bytes()
}

func parseRevisionFile(b []byte) (revision, string, error) {
	var rev revision
	sc := bufio.NewReader(bytes.NewReader(b))
	l1, err1 := sc.ReadString('\n')
	l2, err2 := sc.ReadString('\n')
	if err1 != nil || err2 != nil || !strings.HasPrefix(l1, revisionMagic) || !strings.HasPrefix(l2, "! ") {
		return rev, "", errors.New("no revision header")
	}
	id, err := strconv.Atoi(strings.TrimSpace(strings.TrimPrefix(l1, revisionMagic)))
	if err != nil {
		return rev, "", errors.New("bad revision number")
	}
	if err := json.Unmarshal([]byte(strings.TrimSpace(l2[2:])), &rev); err != nil || rev.ID != id {
		return rev, "", errors.New("bad revision header")
	}
	text := string(b[len(l1)+len(l2):])
	if configHash(text) != rev.Hash {
		return rev, "", errors.New("content does not match its hash")
	}
	return rev, text, nil
}

// add stores a configuration as the newest revision and prunes the oldest beyond the
// maximum. A failure to write is returned: the change it records has already been made,
// so callers log it rather than undo the change.
func (a *archive) add(rev revision, text string) (revision, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	rev.ID, rev.Hash, rev.Size = a.next, configHash(text), len(text)
	if rev.Time.IsZero() {
		rev.Time = time.Now()
	}
	if a.dir == "" {
		a.mem[rev.ID] = text
	} else {
		if err := os.MkdirAll(a.dir, 0o700); err != nil {
			return rev, err
		}
		if err := atomicWriteFile(a.pathOf(rev.ID), renderRevisionFile(rev, text), 0o600); err != nil {
			return rev, err
		}
	}
	a.next++
	a.revs = append(a.revs, rev)
	a.prune()
	return rev, nil
}

// prune removes the oldest revisions beyond the maximum. The newest saved revision and
// any revision a pending confirmed commit goes back to are kept.
func (a *archive) prune() {
	keep := map[int]bool{}
	if a.keep != nil {
		for _, id := range a.keep() {
			keep[id] = true
		}
	}
	for i := len(a.revs) - 1; i >= 0; i-- {
		if a.revs[i].Saved {
			keep[a.revs[i].ID] = true
			break
		}
	}
	if len(a.revs) > 0 {
		keep[a.revs[len(a.revs)-1].ID] = true
	}
	for excess := len(a.revs) - a.max; excess > 0; {
		i := slices.IndexFunc(a.revs, func(r revision) bool { return !keep[r.ID] })
		if i < 0 {
			return
		}
		id := a.revs[i].ID
		if a.dir != "" {
			if err := os.Remove(a.pathOf(id)); err != nil && !errors.Is(err, os.ErrNotExist) {
				slog.Warn("configuration archive: cannot remove an old revision", "id", id, "err", err)
				return
			}
		}
		delete(a.mem, id)
		a.revs = slices.Delete(a.revs, i, i+1)
		excess--
	}
	if a.dir != "" {
		syncDir(a.dir)
	}
}

// setMax changes the maximum and prunes at once.
func (a *archive) setMax(n int) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if n != a.max {
		a.max = n
		a.prune()
	}
}

func (a *archive) list() []revision {
	a.mu.Lock()
	defer a.mu.Unlock()
	return slices.Clone(a.revs)
}

func (a *archive) latest() (revision, bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if len(a.revs) == 0 {
		return revision{}, false
	}
	return a.revs[len(a.revs)-1], true
}

func (a *archive) get(id int) (revision, string, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	i := slices.IndexFunc(a.revs, func(r revision) bool { return r.ID == id })
	if i < 0 {
		return revision{}, "", fmt.Errorf("no configuration revision %d in the archive", id)
	}
	if a.dir == "" {
		return a.revs[i], a.mem[id], nil
	}
	b, err := os.ReadFile(a.pathOf(id))
	if err != nil {
		return revision{}, "", err
	}
	rev, text, err := parseRevisionFile(b)
	if err != nil {
		return revision{}, "", fmt.Errorf("revision %d: %v", id, err)
	}
	return rev, text, nil
}

// markSaved records that a revision's text is now the startup configuration.
func (a *archive) markSaved(id int) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	i := slices.IndexFunc(a.revs, func(r revision) bool { return r.ID == id })
	if i < 0 || a.revs[i].Saved {
		return nil
	}
	if a.dir != "" {
		b, err := os.ReadFile(a.pathOf(id))
		if err != nil {
			return err
		}
		rev, text, err := parseRevisionFile(b)
		if err != nil {
			return err
		}
		rev.Saved = true
		if err := atomicWriteFile(a.pathOf(id), renderRevisionFile(rev, text), 0o600); err != nil {
			return err
		}
	}
	a.revs[i].Saved = true
	return nil
}

func (a *archive) nextID() int {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.next
}
