package main

// The engine's process on Linux: an unprivileged user who may only use netfilter's queues,
// in a control group that limits its memory and gives it less CPU than the router.

import (
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
)

const capNetAdmin = 12

func utdProcAttr(b *utdBox) *syscall.SysProcAttr {
	a := &syscall.SysProcAttr{Setpgid: true, Pdeathsig: syscall.SIGKILL, AmbientCaps: []uintptr{capNetAdmin},
		Credential: &syscall.Credential{Uid: utdUser, Gid: utdUser}}
	if b != nil && b.fd != nil {
		a.UseCgroupFD, a.CgroupFD = true, int(b.fd.Fd())
	}
	return a
}

// utdBeNice: the router comes first, for the CPU and when memory runs out.
func utdBeNice(pid int) {
	_ = syscall.Setpriority(syscall.PRIO_PROCESS, pid, 5)
	_ = os.WriteFile(fmt.Sprintf("/proc/%d/oom_score_adj", pid), []byte("1000"), 0o644)
}

// utdBox is a control group (version 2) for one process.
type utdBox struct {
	dir string
	fd  *os.File
}

var utdBoxes struct {
	sync.Mutex
	n      int
	warned bool
}

// utdCgroupRoot finds the system's control groups, or mounts them for the router alone.
func utdCgroupRoot() (string, error) {
	b, err := os.ReadFile("/proc/self/mountinfo")
	if err != nil {
		return "", err
	}
	for l := range strings.Lines(string(b)) {
		// ID PARENT MAJ:MIN ROOT MOUNTPOINT OPTIONS ... - TYPE SOURCE SUPEROPTIONS
		left, right, ok := strings.Cut(l, " - ")
		f := strings.Fields(left)
		if ok && len(f) > 5 && strings.HasPrefix(right, "cgroup2 ") && strings.HasPrefix(f[5], "rw") {
			return f[4], nil
		}
	}
	d := filepath.Join(utdRunDir, "cgroup")
	if err := os.MkdirAll(d, 0o700); err != nil {
		return "", err
	}
	return d, syscall.Mount("none", d, "cgroup2", syscall.MS_NOSUID|syscall.MS_NODEV|syscall.MS_NOEXEC, "")
}

// newUTDBox makes a control group with the limits; nil where that is not possible, and the
// runtime, which looks at the memory every second, is then the only limit.
func newUTDBox(limitMB int) *utdBox {
	utdBoxes.Lock()
	defer utdBoxes.Unlock()
	b, err := func() (*utdBox, error) {
		root, err := utdCgroupRoot()
		if err != nil {
			return nil, err
		}
		if old, _ := filepath.Glob(filepath.Join(root, "bgprouter-utd-*")); len(old) > 0 {
			for _, d := range old {
				_ = syscall.Rmdir(d) // refused while there is a process in it
			}
		}
		have, _ := os.ReadFile(filepath.Join(root, "cgroup.subtree_control"))
		for _, c := range []string{"memory", "cpu"} {
			if !strings.Contains(" "+strings.TrimSpace(string(have))+" ", " "+c+" ") {
				if err := os.WriteFile(filepath.Join(root, "cgroup.subtree_control"), []byte("+"+c), 0o644); err != nil && c == "memory" {
					return nil, err
				}
			}
		}
		utdBoxes.n++
		b := &utdBox{dir: filepath.Join(root, fmt.Sprintf("bgprouter-utd-%d-%d", os.Getpid(), utdBoxes.n))}
		if err := os.Mkdir(b.dir, 0o755); err != nil {
			return nil, err
		}
		if err := os.WriteFile(filepath.Join(b.dir, "memory.max"), []byte(strconv.Itoa(limitMB<<20)), 0o644); err != nil {
			_ = syscall.Rmdir(b.dir)
			return nil, err
		}
		for f, v := range map[string]string{"memory.swap.max": "0", "memory.oom.group": "1", "cpu.weight": "50"} {
			_ = os.WriteFile(filepath.Join(b.dir, f), []byte(v), 0o644) // not every kernel has them
		}
		if b.fd, err = os.Open(b.dir); err != nil {
			_ = syscall.Rmdir(b.dir)
			return nil, err
		}
		return b, nil
	}()
	if err != nil && !utdBoxes.warned {
		utdBoxes.warned = true
		slog.Info("intrusion detection: no control group for the engine; its memory is checked every second instead", "err", err)
	}
	return b
}

func (b *utdBox) started() {
	if b != nil && b.fd != nil {
		b.fd.Close()
		b.fd = nil
	}
}

func (b *utdBox) outOfMemory() bool {
	if b == nil {
		return false
	}
	s, _ := os.ReadFile(filepath.Join(b.dir, "memory.events"))
	for l := range strings.Lines(string(s)) {
		if f := strings.Fields(l); len(f) == 2 && f[0] == "oom_kill" {
			return f[1] != "0"
		}
	}
	return false
}

func (b *utdBox) remove() {
	if b != nil {
		_ = syscall.Rmdir(b.dir)
	}
}
