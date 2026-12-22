package main

import (
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

// syncHook sees every file the tests would have flushed to the disk.
var syncHook atomic.Pointer[func(name string)]

func init() {
	syncFile = func(f *os.File) error {
		if h := syncHook.Load(); h != nil {
			(*h)(f.Name())
		}
		return nil
	}
}

// The tests do not flush, so that the flush itself needs a test: the data has to be on
// the disk before the rename makes it the configuration.
func TestAtomicWriteFlushesBeforeTheRename(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "startup.cfg")
	if err := os.WriteFile(path, []byte("old"), 0o600); err != nil {
		t.Fatal(err)
	}
	var flushed atomic.Int32
	h := func(name string) {
		if filepath.Dir(name) != dir || !strings.Contains(filepath.Base(name), ".tmp-") {
			return // another test's file, or the directory after the rename
		}
		flushed.Add(1)
		if b, _ := os.ReadFile(path); string(b) != "old" {
			t.Errorf("flushed after the rename: the file already reads %q", b)
		}
		if b, _ := os.ReadFile(name); string(b) != "new" {
			t.Errorf("flushed before the data was written: %q", b)
		}
	}
	syncHook.Store(&h)
	defer syncHook.Store(nil)
	if err := atomicWriteFile(path, []byte("new"), 0o600); err != nil {
		t.Fatal(err)
	}
	if flushed.Load() != 1 {
		t.Fatalf("the temporary file was flushed %d times, want once", flushed.Load())
	}
}

// haveDocs: the Docker image build runs the tests without docs/ (it copies only what the
// router is made of, so that a changed document does not rebuild it).
func haveDocs() bool { _, err := os.Stat("docs"); return err == nil }

func needDocs(t *testing.T) {
	t.Helper()
	if !haveDocs() {
		t.Skip("docs/ is not part of this build context (the Docker image build)")
	}
}
