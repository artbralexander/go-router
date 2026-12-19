package main

import (
	"net"
	"os"
	"strconv"
	"syscall"
)

// peerPID is the process ID of the peer of a Unix socket connection (SO_PEERCRED).
func peerPID(c net.Conn) int {
	uc, ok := c.(*net.UnixConn)
	if !ok {
		return -1
	}
	raw, err := uc.SyscallConn()
	if err != nil {
		return -1
	}
	pid := -1
	_ = raw.Control(func(fd uintptr) {
		if cred, err := syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED); err == nil {
			pid = int(cred.Pid)
		}
	})
	return pid
}

// processAlive reports whether a process still exists.
func processAlive(pid int) bool {
	_, err := os.Stat("/proc/" + strconv.Itoa(pid))
	return err == nil
}

// killSession hangs up a CLI session's process, as a dropped line would.
func killSession(pid int) { _ = syscall.Kill(pid, syscall.SIGHUP) }
