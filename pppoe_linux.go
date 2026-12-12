package main

import (
	"context"
	"encoding/binary"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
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
nodefaultroute6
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
		"noipdefault", "mtu", "1492", "mru", "1492",
		"lcp-echo-interval", "10", "lcp-echo-failure", "3"}
	if p.IPv6 {
		args = append(args, "+ipv6", "ipv6cp-accept-local")
		if p.DefaultRoute {
			args = append(args, "defaultroute6")
		} else {
			args = append(args, "nodefaultroute6")
		}
	} else {
		args = append(args, "noipv6")
	}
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
	options := make(map[bool]string)
	cleanup := func() {
		for _, name := range options {
			if name != "" {
				os.Remove(name)
			}
		}
	}
	for _, p := range entries {
		if p.Role != "server" {
			continue
		}
		dual := p.IPv6Pool != ""
		mode := "noipv6"
		if dual {
			mode = "+ipv6"
		}
		if options[dual] != "" {
			continue
		}
		if _, err := exec.LookPath("pppoe-server"); err != nil {
			cleanup()
			return nil, nil, err
		}
		f, err := os.CreateTemp("", "bgprouter-pppoe-*")
		if err != nil {
			cleanup()
			return nil, nil, err
		}
		options[dual] = f.Name()
		_, err = f.WriteString(pppoeServerOptions + mode + "\n")
		if closeErr := f.Close(); err == nil {
			err = closeErr
		}
		if err != nil {
			cleanup()
			return nil, nil, err
		}
	}
	ctx, cancel := context.WithCancel(parent)
	var wg sync.WaitGroup
	var workers []*pppoeWorker
	for _, p := range entries {
		w := &pppoeWorker{config: p}
		workers = append(workers, w)
		dual := p.IPv6Pool != ""
		wg.Add(1)
		go func() { defer wg.Done(); w.run(ctx, pppd, options[dual]) }()
		if p.IPv6 || dual {
			wg.Add(1)
			go func() { defer wg.Done(); w.watchIPv6(ctx) }()
		}
	}
	return workers, func() {
		cancel()
		wg.Wait()
		cleanup()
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

// PPP interfaces appear after discovery and disappear at hangup. Match a
// concentrator's IPCP endpoints, since pppN numbers can change on redial.
func (w *pppoeWorker) watchIPv6(ctx context.Context) {
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	p := w.config
	var clientIndex int
	next := map[int]time.Time{}
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-tick.C:
			if !w.running.Load() {
				continue
			}
			if p.IPv6 {
				dev, err := net.InterfaceByName(p.Device)
				if err == nil && dev.Flags&net.FlagPointToPoint != 0 && dev.Index != clientIndex {
					clientIndex = dev.Index
					enablePPPSLAAC(p.Device)
				}
			} else {
				p.refreshIPv6(next, now)
			}
		}
	}
}

func enablePPPSLAAC(device string) {
	// pppd owns the default route. Accept prefix information even on a forwarding router.
	path := "net/ipv6/conf/" + device + "/"
	if err := writeSysctl(path+"accept_ra_defrtr", "0"); err != nil {
		slog.Warn("PPPoE RA default route setting", "device", device, "err", err)
	}
	if err := writeSysctl(path+"accept_ra", "2"); err != nil {
		slog.Warn("PPPoE SLAAC unavailable", "device", device, "err", err)
	}
}

func (p PPPoEConfig) refreshIPv6(next map[int]time.Time, now time.Time) {
	links, err := p.ipv6Links()
	if err != nil {
		slog.Warn("PPPoE session lookup", "err", err)
		return
	}
	for idx := range next {
		if _, ok := links[idx]; !ok {
			delete(next, idx)
		}
	}
	for idx, prefix := range links {
		if now.Before(next[idx]) {
			continue
		}
		dev, err := net.InterfaceByIndex(idx)
		if err != nil || dev.Flags&net.FlagPointToPoint == 0 {
			continue
		}
		info, err := resolveIface(dev.Name, p.Local)
		if err != nil || info.Index != idx || !info.LL.IsValid() {
			continue
		}
		if next[idx].IsZero() {
			if err := addrReplace(dev.Name, netip.PrefixFrom(prefix.Addr().Next(), 64), 0, 0); err != nil {
				slog.Warn("PPPoE IPv6 address", "device", dev.Name, "err", err)
				continue
			}
		}
		if err := advertisePPP(info, prefix); err != nil {
			slog.Warn("PPPoE router advertisement", "device", dev.Name, "err", err)
			continue
		}
		next[idx] = now.Add(10 * time.Second)
	}
}

// Read both IFA_LOCAL and IFA_ADDRESS. net.Interface.Addrs omits the peer.
func (p PPPoEConfig) ipv6Links() (map[int]netip.Prefix, error) {
	data, err := syscall.NetlinkRIB(syscall.RTM_GETADDR, syscall.AF_INET)
	if err != nil {
		return nil, err
	}
	msgs, err := syscall.ParseNetlinkMessage(data)
	if err != nil {
		return nil, err
	}
	local := netip.MustParseAddr(p.Local)
	first := netip.MustParseAddr(p.First).As4()
	pool := netip.MustParsePrefix(p.IPv6Pool)
	links := map[int]netip.Prefix{}
	for _, msg := range msgs {
		if msg.Header.Type != syscall.RTM_NEWADDR || len(msg.Data) < syscall.SizeofIfAddrmsg || msg.Data[0] != syscall.AF_INET {
			continue
		}
		attrs, err := syscall.ParseNetlinkRouteAttr(&msg)
		if err != nil {
			return nil, err
		}
		var addr, peer netip.Addr
		for _, a := range attrs {
			switch a.Attr.Type {
			case syscall.IFA_LOCAL:
				addr, _ = netip.AddrFromSlice(a.Value)
			case syscall.IFA_ADDRESS:
				peer, _ = netip.AddrFromSlice(a.Value)
			}
		}
		if addr != local || !peer.Is4() {
			continue
		}
		ip := peer.As4()
		slot := binary.BigEndian.Uint32(ip[:]) - binary.BigEndian.Uint32(first[:])
		if slot >= uint32(p.Sessions) {
			continue
		}
		idx := int(binary.NativeEndian.Uint32(msg.Data[4:8]))
		links[idx], _ = subPrefix(pool, slot)
	}
	return links, nil
}

func advertisePPP(info *ifaceInfo, prefix netip.Prefix) error {
	conn, err := openICMPv6Socket(info)
	if err != nil {
		return err
	}
	defer conn.Close()
	r := raIface{ifc: info, prefixes: []netip.Prefix{prefix}, mtu: 1492, lifetime: 60}
	return conn.Send(allNodes, r.buildRA())
}
