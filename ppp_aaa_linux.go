package main

// The Linux side of AAA for PPP users (ppp_aaa_run.go).

import (
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
)

type linuxPPP struct{}

func newPPPKernel() pppKernel { return linuxPPP{} }

func (linuxPPP) Listen() (net.PacketConn, error) {
	have := false
	for _, g := range []string{"/usr/lib/pppd/*/radius.so", "/usr/lib64/pppd/*/radius.so", "/usr/lib/*/pppd/*/radius.so"} {
		m, _ := filepath.Glob(g)
		have = have || len(m) > 0
	}
	if !have {
		return nil, errors.New("pppd has no plugin radius.so, which method lists for PPP users need (package ppp-radius)")
	}
	return net.ListenPacket("udp4", "127.0.0.1:0")
}

// PID reads the file that pppd writes as soon as it has a device.
func (linuxPPP) PID(device string) int {
	for _, d := range []string{"/run/pppd", "/run/ppp", "/run", "/var/run/pppd", "/var/run"} {
		b, err := os.ReadFile(filepath.Join(d, device+".pid"))
		if err != nil {
			continue
		}
		f, _, _ := strings.Cut(strings.TrimSpace(string(b)), "\n")
		if pid, err := strconv.Atoi(f); err == nil && pid > 1 && pppdAlive(pid) {
			return pid
		}
	}
	return 0
}

func (linuxPPP) Alive(pid int) bool { return pppdAlive(pid) }

func (linuxPPP) Hangup(pid int) error {
	if !pppdAlive(pid) {
		return syscall.ESRCH
	}
	return killPPPD(pid)
}

func (linuxPPP) Index(device string) int {
	i, err := kernelIfIndex(device)
	if err != nil {
		return 0
	}
	return i
}

func (linuxPPP) LowerMTU(device string, mtu int) error {
	ifc, err := net.InterfaceByName(device)
	if err != nil || ifc.MTU <= mtu { // what the peer negotiated may be lower still
		return err
	}
	if out, err := exec.Command("ip", "link", "set", "dev", device, "mtu", strconv.Itoa(mtu)).CombinedOutput(); err != nil {
		return fmt.Errorf("%w %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

func (linuxPPP) Counters(device string) (in, out espUsage, ok bool) {
	read := func(n string) uint64 {
		b, err := os.ReadFile("/sys/class/net/" + device + "/statistics/" + n)
		v, err2 := strconv.ParseUint(strings.TrimSpace(string(b)), 10, 64)
		if err != nil || err2 != nil {
			ok = false
		}
		return v
	}
	ok = true
	in = espUsage{Packets: read("rx_packets"), Bytes: read("rx_bytes")}
	out = espUsage{Packets: read("tx_packets"), Bytes: read("tx_bytes")}
	return in, out, ok
}
