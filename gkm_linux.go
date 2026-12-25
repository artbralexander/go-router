package main

// The system under the data path of GETVPN group members (gkm_dp.go).

import (
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"syscall"
)

type gkmKernel struct{ x *linuxXFRM }

func openGKMOps() (gkmOps, error) {
	x, err := newLinuxXFRM()
	if err != nil {
		return nil, err
	}
	return gkmKernel{x}, nil
}

func (gkmKernel) ip(args ...string) error {
	if out, err := execRunner(append([]string{"ip"}, args...)...); err != nil {
		return fmt.Errorf("ip %s: %w: %s", strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}

func (gkmKernel) sysctl(path, val string) error { return writeSysctl(path, val) }

func (gkmKernel) mac(dev string) (m [6]byte, err error) {
	i, err := net.InterfaceByName(dev)
	if err != nil {
		return m, err
	}
	if copy(m[:], i.HardwareAddr) != 6 {
		return m, errors.New(dev + " has no Ethernet address")
	}
	return m, nil
}

func (gkmKernel) sys(dev, file string) string {
	b, _ := os.ReadFile("/sys/class/net/" + dev + "/" + file)
	return strings.TrimSpace(string(b))
}

func (k gkmKernel) mtu(dev string) int {
	n, _ := strconv.Atoi(k.sys(dev, "mtu"))
	return n
}

func (k gkmKernel) alias(dev string) string { return k.sys(dev, "ifalias") }

func (k gkmKernel) addSA(s espSA) error                    { return k.x.AddSA(s) }
func (k gkmKernel) delSA(dst netip.Addr, spi uint32) error { return k.x.DelSA(dst, spi) }

func (k gkmKernel) policy(del bool, body []byte) error {
	if del {
		if err := k.x.nl.request(xfrmDelPolicy, 0, gkmPolicyID(body)); err != nil && !errors.Is(err, syscall.ENOENT) {
			return err
		}
		return nil
	}
	return xfrmErr(k.x.nl.request(xfrmUpdPolicy, syscall.NLM_F_CREATE|syscall.NLM_F_REPLACE, body))
}

func (gkmKernel) nft(script string) error { return runNft(script) }

func (k gkmKernel) close() { k.x.Close() }

// gkmCleanup removes what an earlier run left: devices and programs of interfaces that have
// no group any more, all SAs and policies, and the shield when keep is empty. The programs
// that stay pass nothing on that should be encrypted and is not.
func gkmCleanup(keep map[string]bool) {
	if _, err := os.Stat("/sys/module/nf_tables"); len(keep) == 0 && err == nil {
		if err := runNft(gkmNftClear); err != nil {
			slog.Debug("getvpn cleanup", "err", err)
		}
	}
	ifs, err := net.Interfaces()
	if err != nil {
		return
	}
	var stale []int
	any := false
	for _, i := range ifs {
		num, ok := strings.CutPrefix(i.Name, gkmDevPrefix)
		n, err := strconv.Atoi(num)
		if !ok || err != nil || n < 0 || n >= gkmMaxPorts {
			continue
		}
		if of, ok := strings.CutPrefix(gkmKernel{}.alias(i.Name), gkmAlias); ok {
			any = true
			if !keep[of] {
				stale = append(stale, n)
			}
		}
	}
	if !any {
		return
	}
	nl, err := newNLSock()
	if err != nil {
		return
	}
	defer nl.Close()
	tcSweep(nl, "bgkm_tx", true, keep)
	tcSweep(nl, "bgkm_rx", false, keep)
	x, err := newLinuxXFRM()
	if err != nil {
		return
	}
	defer x.Close()
	mine := func(reqid uint32) bool { return reqid&^(gkmMaxPorts-1) == gkmReqid }
	if msgs, err := x.nl.dump(xfrmGetSA, nil); err == nil {
		for _, m := range msgs {
			if e, err := parseXfrmSA(m.Data); err == nil && e.IfID == 0 && mine(e.Req) {
				_ = x.DelSA(e.Dst, e.SPI)
			}
			clear(m.Data)
		}
	}
	if msgs, err := x.nl.dump(xfrmGetPolicy, nil); err == nil {
		for _, m := range msgs {
			if b := m.Data; len(b) >= xfrmPolInfoLen && binary.NativeEndian.Uint32(b[152:])&ipsecIfIDMask == gkmPrioBase {
				_ = gkmKernel{x}.policy(true, b)
			}
		}
	}
	for _, n := range stale {
		gkmDropDevice(gkmKernel{x}, n)
	}
}
