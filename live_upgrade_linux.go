package main

import (
	"fmt"
	"net"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
)

// detach gives a command a session of its own, so that it outlives this process.
func detach(cmd *exec.Cmd) { cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true} }

func liveCloseFD(fd int)     { _ = syscall.Close(fd) }
func liveCloseOnExec(fd int) { syscall.CloseOnExec(fd) }

// liveSelf is the file this process runs from.
func liveSelf() string {
	p, err := os.Executable()
	if err != nil {
		return "/usr/local/bin/bgprouter"
	}
	return strings.TrimSuffix(p, " (deleted)")
}

// liveFDOf returns a descriptor of c that survives until the exec: the connection itself
// is closed when Go's poller drops it.
func liveFDOf(c *net.TCPConn) (int, error) {
	f, err := c.File()
	if err != nil {
		return -1, err
	}
	fd, err := syscall.Dup(int(f.Fd()))
	f.Close()
	return fd, err
}

func liveConnOf(fd int) (*net.TCPConn, error) {
	if fd < 3 {
		return nil, fmt.Errorf("no connection")
	}
	syscall.CloseOnExec(fd)
	f := os.NewFile(uintptr(fd), "bgp")
	defer f.Close()
	c, err := net.FileConn(f)
	if err != nil {
		return nil, err
	}
	t, ok := c.(*net.TCPConn)
	if !ok {
		c.Close()
		return nil, fmt.Errorf("descriptor %d is not a TCP connection", fd)
	}
	return t, nil
}

// liveExec becomes program. Only the descriptors in keep, and the standard ones, stay open:
// a listening socket or a program array that stays would be one of a router that is gone.
func liveExec(program string, args, env []string, keep map[int]bool) error {
	ds, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		return err
	}
	for _, d := range ds {
		if fd, err := strconv.Atoi(d.Name()); err == nil && fd > 2 {
			if keep[fd] {
				_, _, _ = syscall.Syscall(syscall.SYS_FCNTL, uintptr(fd), syscall.F_SETFD, 0)
			} else {
				syscall.CloseOnExec(fd)
			}
		}
	}
	return syscall.Exec(program, args, env)
}

// liveAdoptChildren waits for the programs the previous process started: nobody else does,
// and they would stay as zombies. Those in kept are waited for by who takes them over; a
// PPP program that nobody can take over must end, or its session blocks the next one.
func liveAdoptChildren(kept map[int]bool) {
	b, err := os.ReadFile(fmt.Sprintf("/proc/self/task/%d/children", os.Getpid()))
	if err != nil {
		return
	}
	for _, f := range strings.Fields(string(b)) {
		if pid, err := strconv.Atoi(f); err == nil && !kept[pid] {
			switch readTrimmed("/proc/" + f + "/comm") {
			case "pppd", "pppoe-server":
				_ = syscall.Kill(pid, syscall.SIGTERM)
			}
			go func() {
				var st syscall.WaitStatus
				for {
					if _, err := syscall.Wait4(pid, &st, 0, nil); err != syscall.EINTR {
						return
					}
				}
			}()
		}
	}
}
