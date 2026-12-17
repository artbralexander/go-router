package main

import (
	"fmt"
	"log/slog"
	"os"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// vppProcAttr: VPP dies with the router, so a crashed router leaves no VPP
// holding the NICs and the mirror names.
func vppProcAttr() *syscall.SysProcAttr {
	return &syscall.SysProcAttr{Pdeathsig: syscall.SIGTERM}
}

// vppKillStale stops a VPP an earlier run of the router left (its pid file
// names it, and it must still be a "vpp" process).
func vppKillStale(pidFile string) error {
	b, err := os.ReadFile(pidFile)
	if err != nil {
		return nil
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(b)))
	if err != nil || pid <= 1 {
		return nil
	}
	comm, err := os.ReadFile(fmt.Sprintf("/proc/%d/comm", pid))
	if err != nil || strings.TrimSpace(string(comm)) != "vpp" {
		return nil
	}
	slog.Warn("vpp: stopping the VPP an earlier run left", "proto", "vpp", "pid", pid)
	_ = syscall.Kill(pid, syscall.SIGTERM)
	for i := 0; i < 50; i++ {
		if syscall.Kill(pid, 0) != nil {
			return nil
		}
		time.Sleep(100 * time.Millisecond)
	}
	_ = syscall.Kill(pid, syscall.SIGKILL)
	time.Sleep(200 * time.Millisecond)
	if syscall.Kill(pid, 0) == nil {
		return fmt.Errorf("a VPP from an earlier run (pid %d) does not stop", pid)
	}
	return nil
}
