package main

import (
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// TestLiveHang is the whole way: a process that has taken over and then hangs becomes the
// previous version, the same process, with the handover and without the inherited sockets.
func TestLiveHang(t *testing.T) {
	if os.Getenv("LIVE_HANG") != "" {
		liveStepMax = 2 * time.Second
		takeLiveHandover()
		liveStarting(&Config{API: filepath.Join(os.Getenv("LIVE_HANG"), "api.sock"), BGP: &BGPConfig{}})
		live.st.State = "on trial"
		select {}
	}
	dir := t.TempDir()
	prev := filepath.Join(dir, "previous")
	if err := os.WriteFile(prev, []byte("#!/bin/sh\necho pid $$\ncat \"$BGPROUTER_LIVE\"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(dir, "live-handover.json")
	if err := os.WriteFile(file, []byte(`{"format":1,"from":"0.1.0","previous":"`+prev+`","target":"/x/bgprouter"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestLiveHang$")
	cmd.Env = append(os.Environ(), "LIVE_HANG="+dir, liveEnv+"="+file)
	var out strings.Builder
	cmd.Stdout, cmd.Stderr = &out, io.Discard
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	kill := time.AfterFunc(60*time.Second, func() { _ = cmd.Process.Kill() })
	defer kill.Stop()
	if err := cmd.Wait(); err != nil {
		t.Fatalf("%v: it does not go back: %s", err, out.String())
	}
	for _, want := range []string{"pid " + strconv.Itoa(cmd.Process.Pid), "hangs while it starts", `"target":"/x/bgprouter"`} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("no %q in %s", want, out.String())
		}
	}
	if !grTakeMarker(filepath.Join(dir, "api.sock")) {
		t.Error("BGP's routes are not kept")
	}
}
