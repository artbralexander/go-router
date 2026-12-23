package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

// The kernel asks the helper for every bridge whose spanning tree is switched on: it says
// yes for the switch bridge only, and is gone when bgprouter runs no spanning tree.
func TestBridgeSTPHelper(t *testing.T) {
	path := filepath.Join(t.TempDir(), "bridge-stp")
	asks := func(bridge string, want bool) {
		t.Helper()
		if err := exec.Command("sh", path, bridge, "start").Run(); (err == nil) != want {
			t.Errorf("%s: %v", bridge, err)
		}
	}
	// what older releases installed said yes to every bridge
	old := "#!/bin/sh\n# installed by bgprouter: its own RSTP engine runs the spanning tree\nexit 0\n"
	if err := os.WriteFile(path, []byte(old), 0o755); err != nil {
		t.Fatal(err)
	}
	asks("bg1", true)
	for range 2 {
		if err := setBridgeSTPHelper(path, true); err != nil {
			t.Fatal(err)
		}
		asks(switchBridge, true)
		asks("bg1", false)
	}
	for range 2 {
		if err := setBridgeSTPHelper(path, false); err != nil {
			t.Fatal(err)
		}
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Errorf("the helper stays: %v", err)
		}
	}
	// somebody else's is not removed
	if err := os.WriteFile(path, []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := setBridgeSTPHelper(path, false); err != nil {
		t.Fatal(err)
	}
	asks("br1", true)
}
