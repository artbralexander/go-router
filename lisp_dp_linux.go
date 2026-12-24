package main

import (
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
)

type lispKernel struct{}

func newLISPOps() lispOps { return lispKernel{} }

func (lispKernel) backend() (tcBackend, error) { return openTCBackend() }
func (lispKernel) ip(args ...string) error     { return ipCmd(args...) }
func (lispKernel) nft(script string) error     { return applyFirewall(script) }

func (lispKernel) batch(v6 bool, lines []string) error {
	fam := "-4"
	if v6 {
		fam = "-6"
	}
	cmd := exec.Command("ip", fam, "-force", "-batch", "-")
	cmd.Stdin = strings.NewReader(strings.Join(lines, "\n") + "\n")
	if out, err := cmd.CombinedOutput(); err != nil {
		first, _, _ := strings.Cut(strings.TrimSpace(string(out)), "\n")
		return fmt.Errorf("ip %s: %w: %s", fam, err, first)
	}
	return nil
}

func (lispKernel) sysctl(path, val string) error               { return writeSysctl(path, val) }
func (lispKernel) tun(name string) (io.ReadWriteCloser, error) { return openTUNDevice(name) }

func (lispKernel) inject(ifindex int, p []byte) error {
	proto := htons(syscall.ETH_P_IP)
	if p[0]>>4 == 6 {
		proto = htons(syscall.ETH_P_IPV6)
	}
	fd, err := syscall.Socket(syscall.AF_PACKET, syscall.SOCK_DGRAM|syscall.SOCK_CLOEXEC, 0) // receives nothing
	if err != nil {
		return err
	}
	defer syscall.Close(fd)
	return syscall.Sendto(fd, p, 0, &syscall.SockaddrLinklayer{Protocol: proto, Ifindex: ifindex})
}

func lispSysfs(dev, file string) string {
	b, _ := os.ReadFile("/sys/class/net/" + dev + "/" + file)
	return strings.TrimSpace(string(b))
}

func (lispKernel) ether(n string) bool { return lispSysfs(n, "type") == "1" }

func (lispKernel) mtu(n string) int {
	v, _ := strconv.Atoi(lispSysfs(n, "mtu"))
	return v
}

func (lispKernel) master(n string) string {
	m, err := os.Readlink("/sys/class/net/" + n + "/master")
	if err != nil {
		return ""
	}
	return filepath.Base(m)
}

func (lispKernel) members(vrf string) (out []string) {
	ifs, err := net.Interfaces()
	if err != nil {
		return nil
	}
	for _, i := range ifs {
		if _, in := svcMasters.vrfOf(i.Index); in == vrf && i.Name != vrf {
			out = append(out, i.Name)
		}
	}
	return out
}

// lispCleanupStale removes what a crash left, when LISP is not configured any more.
func lispCleanupStale() {
	k := lispKernel{}
	if lispSysfs(lispEncapDev, "ifindex") == "" {
		return
	}
	_ = k.ip("link", "del", lispEncapDev)
	lispClearRoutes(k, false)
	lispClearRoutes(k, true)
	if nl, err := newNLSock(); err == nil {
		for _, p := range lispProgs {
			tcSweep(nl, p.name, p.egress, nil)
		}
		nl.Close()
	}
	_ = exec.Command("nft", "delete", "table", "inet", "bgprouter_lisp").Run()
}
