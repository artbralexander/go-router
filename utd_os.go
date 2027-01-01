package main

// The system under intrusion detection: the engine's process, its directories and the
// kernel's tables. What only Linux has is in utd_linux.go.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"
)

// utdBinary is the engine.
var utdBinary = "suricata"

// utdUser is the user and group that the engine runs as. It needs no entry in /etc/passwd.
const utdUser = 965

const (
	utdMaxOutput = 8 << 20 // of a check: a line for each refused signature
	utdLastLines = 30
)

type utdSystem struct{}

func (utdSystem) Installed() error {
	if _, err := exec.LookPath(utdBinary); err != nil {
		return errors.New("the engine is not installed (no program " + utdBinary + ")")
	}
	return nil
}

func (utdSystem) Version() string {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, utdBinary, "-V").Output()
	if err != nil {
		return ""
	}
	s := strings.TrimSpace(string(out))
	return printable(strings.TrimPrefix(s, "This is "))
}

func (utdSystem) CPUs() int { return utdCPUs() }

func (utdSystem) Memory() (total, available int) {
	m := readProcMeminfo(procRoot)
	return int(m["MemTotal"] >> 20), int(m["MemAvailable"] >> 20)
}

// Prepare makes the directories. The engine writes into two of them only, and reads the
// others, for which the directories above must let it pass.
func (utdSystem) Prepare(files map[string]string) error {
	// the engine has no right to load them; what is missing shows when it does not get ready
	_ = exec.Command("modprobe", "-a", "-q", "nfnetlink_queue", "nfnetlink_log", "nft_queue", "nft_log").Run()
	var errs []error
	for _, d := range []string{utdRunDir, utdState} {
		errs = append(errs, os.MkdirAll(d, 0o755), os.Chmod(d, 0o755))
		up := filepath.Dir(d)
		if st, err := os.Stat(up); err == nil && st.Mode().Perm()&0o011 != 0o011 {
			errs = append(errs, os.Chmod(up, st.Mode().Perm()|0o011))
		}
	}
	d := filepath.Join(utdRunDir, "engine")
	errs = append(errs, os.MkdirAll(d, 0o750), os.Chown(d, utdUser, utdUser))
	if old, _ := filepath.Glob(filepath.Join(utdState, "rules.new-*")); len(old) > 0 {
		for _, f := range old {
			_ = os.Remove(f) // of a router that stopped during a check
		}
	}
	for n, s := range files {
		errs = append(errs, atomicWriteFile(filepath.Join(utdRunDir, n), []byte(s), 0o644))
	}
	return errors.Join(errs...)
}

// utdTail keeps the last lines that a program writes, or, for a check, all up to a limit.
type utdTail struct {
	mu    sync.Mutex
	all   *bytes.Buffer // nil: the last lines only
	part  []byte
	lines []string
}

func (t *utdTail) Write(b []byte) (int, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.all != nil {
		t.all.Write(b[:min(len(b), max(utdMaxOutput-t.all.Len(), 0))])
		return len(b), nil
	}
	for _, c := range b {
		if c != '\n' {
			if len(t.part) < 500 {
				t.part = append(t.part, c)
			}
			continue
		}
		if len(t.part) > 0 {
			if len(t.lines) == utdLastLines {
				t.lines = append(t.lines[:0], t.lines[1:]...)
			}
			t.lines = append(t.lines, string(t.part))
		}
		t.part = t.part[:0]
	}
	return len(b), nil
}

// utdChild is a run of the engine.
type utdChild struct {
	cmd  *exec.Cmd
	out  *utdTail
	box  *utdBox // limits; may be nil
	done chan struct{}
	why  string // after done
	err  error
}

// utdRun starts the engine. The thread that starts it stays until it ends: the kernel
// kills the engine when that thread is gone, and so the engine never outlives the router.
func utdRun(args []string, limitMB int, all bool) (*utdChild, error) {
	c := &utdChild{cmd: exec.Command(utdBinary, args...), out: &utdTail{}, done: make(chan struct{})}
	if all {
		c.out.all = &bytes.Buffer{}
	}
	c.cmd.Stdout, c.cmd.Stderr, c.cmd.Dir = c.out, c.out, "/"
	c.cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL=C"}
	started := make(chan error)
	go func() {
		runtime.LockOSThread() // never unlocked: the thread ends with this goroutine
		c.box = newUTDBox(limitMB)
		c.cmd.SysProcAttr = utdProcAttr(c.box)
		err := c.cmd.Start()
		c.box.started()
		if err != nil {
			c.box.remove()
			started <- err
			return
		}
		utdBeNice(c.cmd.Process.Pid)
		started <- nil
		c.err = c.cmd.Wait()
		c.why = "it exited"
		if c.err != nil {
			c.why = c.err.Error()
		}
		if c.box.outOfMemory() {
			c.why = fmt.Sprintf("it needed more than the memory limit of %d MB", limitMB)
		}
		c.box.remove()
		close(c.done)
	}()
	if err := <-started; err != nil {
		return nil, err
	}
	return c, nil
}

func (utdSystem) Start(s utdSetup, rules string) (utdProc, error) {
	_ = os.Remove(filepath.Join(s.Engine, "command.sock"))
	c, err := utdRun(s.args(rules, false), s.LimitMB, false)
	if err != nil {
		return nil, err
	}
	return c, nil
}

func (utdSystem) Check(ctx context.Context, s utdSetup, rules string) (string, error) {
	c, err := utdRun(s.args(rules, true), s.LimitMB, true)
	if err != nil {
		return "", err
	}
	t := time.NewTicker(time.Second)
	defer t.Stop()
	for {
		select {
		case <-c.done:
			if c.err != nil {
				return c.out.all.String(), errors.New(c.why)
			}
			return "", nil
		case <-ctx.Done():
			c.Stop(true)
			<-c.done
			return "", ctx.Err()
		case <-t.C:
			if c.MemoryMB() > s.LimitMB+32 {
				c.Stop(true)
				<-c.done
				return "", fmt.Errorf("it needed more than the memory limit of %d MB", s.LimitMB)
			}
		}
	}
}

func (c *utdChild) PID() int { return c.cmd.Process.Pid }

func (c *utdChild) Stop(kill bool) {
	sig := os.Interrupt
	if kill {
		sig = os.Kill
	}
	if err := c.cmd.Process.Signal(sig); err != nil && !errors.Is(err, os.ErrProcessDone) {
		slog.Debug("intrusion detection: cannot signal the engine", "err", err)
	}
}

func (c *utdChild) Exited() (bool, string) {
	select {
	case <-c.done:
		return true, c.why
	default:
		return false, ""
	}
}

func (c *utdChild) Output() []string {
	c.out.mu.Lock()
	defer c.out.mu.Unlock()
	return append([]string{}, c.out.lines...)
}

// MemoryMB is the memory that the process has to itself.
func (c *utdChild) MemoryMB() int {
	b, _ := os.ReadFile(fmt.Sprintf("/proc/%d/status", c.PID()))
	return parseUTDMemory(string(b))
}

func parseUTDMemory(status string) int {
	kb := 0
	for l := range strings.Lines(status) {
		if f := strings.Fields(l); len(f) >= 2 && (f[0] == "RssAnon:" || f[0] == "RssShmem:") {
			n, _ := strconv.Atoi(f[1])
			kb += n
		}
	}
	return kb / 1024
}

func (utdSystem) Listen() (net.Listener, error) {
	p := filepath.Join(utdRunDir, "eve.sock")
	if err := os.MkdirAll(utdRunDir, 0o755); err != nil {
		return nil, err
	}
	_ = os.Remove(p)
	l, err := net.Listen("unix", p)
	if err != nil {
		return nil, err
	}
	if err := errors.Join(os.Chmod(p, 0o600), os.Chown(p, utdUser, utdUser)); err != nil {
		l.Close()
		return nil, err
	}
	return l, nil
}

func (utdSystem) Listeners() (queues, logs map[int]utdListener) {
	q, _ := os.ReadFile(filepath.Join(procRoot, "net/netfilter/nfnetlink_queue"))
	l, _ := os.ReadFile(filepath.Join(procRoot, "net/netfilter/nfnetlink_log"))
	return parseNFQueues(string(q)), parseNFLogs(string(l))
}

func (utdSystem) LoadNFT(script string) error { return applyFirewall(script) }

func (utdSystem) Seen() (packets, bytes uint64, err error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	b, err := exec.CommandContext(ctx, "nft", "-j", "list", "counters", "table", "inet", utdTable).Output()
	if err != nil {
		return 0, 0, err
	}
	c := parseNBARCounters(b)["seen"]
	return c[0], c[1], nil
}

func (utdSystem) Command(command string, timeout time.Duration) (json.RawMessage, error) {
	return utdCommand(filepath.Join(utdRunDir, "engine", "command.sock"), command, timeout)
}
