package main

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"strconv"
	"sync"
	"syscall"
	"time"
)

func kernelPPPoE() string {
	data, _ := os.ReadFile("/proc/net/pppoe")
	return string(data)
}

// Only the kernel plugin handles session traffic. pppd reads credentials
// directly from /etc/ppp/chap-secrets on both ends.
const pppoeServerOptions = `name bgprouter
require-chap
mtu 1492
mru 1492
noipv6
nodefaultroute
lcp-echo-interval 10
lcp-echo-failure 3
`

func (p PPPoEConfig) command(pppd, options string) []string {
	if p.Role == "server" {
		return []string{"pppoe-server", "-F", "-k", "-g", "pppoe.so",
			"-q", pppd, "-I", p.Interface, "-O", options,
			"-L", p.Local, "-R", p.First, "-N", strconv.Itoa(p.Sessions)}
	}
	args := []string{pppd, "nodetach", "plugin", "pppoe.so", "nic-" + p.Interface,
		"ifname", p.Device, "user", p.Username, "noauth",
		"refuse-pap", "refuse-eap", "refuse-mschap", "refuse-mschap-v2",
		"noipdefault", "noipv6", "mtu", "1492", "mru", "1492",
		"lcp-echo-interval", "10", "lcp-echo-failure", "3"}
	if p.DefaultRoute {
		return append(args, "defaultroute")
	}
	return append(args, "nodefaultroute")
}

func startPPPoE(parent context.Context, entries []PPPoEConfig) ([]*pppoeWorker, func(), error) {
	for _, path := range []string{"/dev/ppp", "/etc/ppp/chap-secrets"} {
		if _, err := os.Stat(path); err != nil {
			return nil, nil, fmt.Errorf("pppoe: %w", err)
		}
	}
	// Some builds of pppoe-server use execv without a PATH search.
	pppd, err := exec.LookPath("pppd")
	if err != nil {
		return nil, nil, err
	}
	options := ""
	for _, p := range entries {
		if p.Role != "server" {
			continue
		}
		if _, err := exec.LookPath("pppoe-server"); err != nil {
			return nil, nil, err
		}
		f, err := os.CreateTemp("", "bgprouter-pppoe-*")
		if err != nil {
			return nil, nil, err
		}
		options = f.Name()
		_, err = f.WriteString(pppoeServerOptions)
		if closeErr := f.Close(); err == nil {
			err = closeErr
		}
		if err != nil {
			os.Remove(options)
			return nil, nil, err
		}
		break
	}
	ctx, cancel := context.WithCancel(parent)
	var wg sync.WaitGroup
	var workers []*pppoeWorker
	for _, p := range entries {
		w := &pppoeWorker{config: p}
		workers = append(workers, w)
		wg.Add(1)
		go func() { defer wg.Done(); w.run(ctx, pppd, options) }()
	}
	return workers, func() {
		cancel()
		wg.Wait()
		if options != "" {
			os.Remove(options)
		}
	}, nil
}

func (w *pppoeWorker) run(ctx context.Context, pppd, options string) {
	args := w.config.command(pppd, options)
	for ctx.Err() == nil {
		cmd := exec.CommandContext(ctx, args[0], args[1:]...)
		cmd.Stderr = os.Stderr
		cmd.Stdout = os.Stderr
		cmd.Cancel = func() error { return cmd.Process.Signal(syscall.SIGTERM) }
		cmd.WaitDelay = 5 * time.Second
		err := cmd.Start()
		if err == nil {
			w.running.Store(true)
			err = cmd.Wait()
			w.running.Store(false)
		}
		if ctx.Err() != nil {
			return
		}
		slog.Warn("PPPoE helper exited, retrying", "interface", w.config.Interface, "role", w.config.Role, "err", err)
		select {
		case <-ctx.Done():
			return
		case <-time.After(5 * time.Second):
		}
	}
}
