package main

import (
	"bytes"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"os/user"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const (
	sshStateFile = "/var/lib/bgprouter/ssh-users"
	routerShell  = "/usr/local/bin/routershell"
)

func sshCmd(stdin string, name string, args ...string) error {
	c := exec.Command(name, args...)
	if stdin != "" {
		c.Stdin = strings.NewReader(stdin)
	}
	var out bytes.Buffer
	c.Stdout, c.Stderr = &out, &out
	if err := c.Run(); err != nil {
		return fmt.Errorf("%s: %w: %s", name, err, strings.TrimSpace(out.String()))
	}
	return nil
}

// inGroup reports whether a user is a member of a group.
func inGroup(name, group string) bool {
	u, err := user.Lookup(name)
	if err != nil {
		return false
	}
	g, err := user.LookupGroup(group)
	if err != nil {
		return false
	}
	ids, _ := u.GroupIds()
	return slices.Contains(ids, g.Gid)
}

func sshManaged() map[string]bool {
	m := map[string]bool{}
	if b, err := os.ReadFile(sshStateFile); err == nil {
		for _, n := range strings.Fields(string(b)) {
			m[n] = true
		}
	}
	return m
}

func sshSaveManaged(m map[string]bool) {
	var ns []string
	for n := range m {
		ns = append(ns, n)
	}
	_ = os.MkdirAll("/var/lib/bgprouter", 0o755)
	_ = os.WriteFile(sshStateFile, []byte(strings.Join(ns, "\n")+"\n"), 0o600)
}

func sshService(action string) error {
	if p, err := exec.LookPath("rc-service"); err == nil {
		return sshCmd("", p, "sshd", action)
	}
	if p, err := exec.LookPath("systemctl"); err == nil {
		if err := sshCmd("", p, action, "sshd"); err != nil {
			return sshCmd("", p, action, "ssh")
		}
		return nil
	}
	return sshDirect(action)
}

// sshDirect runs sshd without a service manager (a container): stop kills the daemon
// from its PID file, restart starts a new one, which writes the file.
func sshDirect(action string) error {
	for _, p := range []string{"/run/sshd.pid", "/var/run/sshd.pid"} {
		if b, err := os.ReadFile(p); err == nil {
			if pid, err := strconv.Atoi(strings.TrimSpace(string(b))); err == nil && pid > 1 {
				_ = syscall.Kill(pid, syscall.SIGTERM)
				for range 50 {
					if _, err := os.Stat("/proc/" + strconv.Itoa(pid)); err != nil {
						break
					}
					time.Sleep(20 * time.Millisecond)
				}
			}
			os.Remove(p)
		}
	}
	if action == "stop" {
		return nil
	}
	p, err := exec.LookPath("sshd")
	if err != nil {
		return fmt.Errorf("no service manager found to %s sshd", action)
	}
	return sshCmd("", p)
}

// sshRunning reports whether sshd is up.
func sshRunning() bool {
	for _, p := range []string{"/run/sshd.pid", "/var/run/sshd.pid"} {
		if b, err := os.ReadFile(p); err == nil {
			if _, err := os.Stat("/proc/" + strings.TrimSpace(string(b))); err == nil {
				return true
			}
		}
	}
	return false
}

// applySSH makes the system match the configuration: accounts whose login shell is the
// router CLI, sshd_config, authorized keys, and the sshd service. nil stops what an
// earlier configuration started and removes the accounts it created.
func applySSH(c *SSHConfig) error {
	managed := sshManaged()
	if c == nil {
		if len(managed) == 0 {
			return nil
		}
		_ = sshService("stop")
		for n := range managed {
			_ = sshCmd("", "deluser", n)
		}
		sshSaveManaged(map[string]bool{})
		return nil
	}
	if _, err := exec.LookPath("sshd"); err != nil {
		return fmt.Errorf("sshd is not installed (apk add openssh-server)")
	}
	if _, err := os.Stat(routerShell); err != nil {
		self, _ := os.Executable()
		script := "#!/bin/sh\nexec " + self + " cli \"$@\"\n"
		if err := os.WriteFile(routerShell, []byte(script), 0o755); err != nil {
			return err
		}
	}
	now := map[string]bool{}
	if len(c.Users) > 0 {
		// the CLI these users log in to reaches the daemon through its socket
		if _, ok := lookupGID(apiGroup); !ok {
			if err := sshCmd("", "addgroup", "-S", apiGroup); err != nil {
				return err
			}
		}
		regroupAPISocket()
	}
	for _, u := range c.Users {
		now[u.Name] = true
		if _, err := user.Lookup(u.Name); err != nil {
			if err := sshCmd("", "adduser", "-D", "-s", routerShell, u.Name); err != nil {
				return err
			}
			managed[u.Name] = true
		}
		if !inGroup(u.Name, apiGroup) {
			if err := sshCmd("", "addgroup", u.Name, apiGroup); err != nil {
				return err
			}
		}
		hash := u.Secret
		if hash == "" {
			hash = "*" // key-only: not locked, but no password matches
		}
		if err := sshCmd(u.Name+":"+hash+"\n", "chpasswd", "-e"); err != nil {
			return err
		}
	}
	for n := range managed {
		if !now[n] {
			_ = sshCmd("", "deluser", n)
			delete(managed, n)
		}
	}
	sshSaveManaged(managed)
	if len(c.Users) == 0 {
		_ = sshService("stop") // AllowUsers cannot be empty; no users, no logins
		return nil
	}
	if err := writeSSHFiles("/", c); err != nil {
		return err
	}
	_ = sshCmd("", "ssh-keygen", "-A")
	if err := sshCmd("", "sshd", "-t"); err != nil {
		return fmt.Errorf("sshd rejected the configuration: %w", err)
	}
	if err := sshService("restart"); err != nil {
		return err
	}
	slog.Info("ssh server configured", "proto", "ssh", "port", c.port(), "users", len(c.Users))
	return nil
}
