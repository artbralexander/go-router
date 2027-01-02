package main

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

func kernelPPPoE() string {
	data, _ := os.ReadFile("/proc/net/pppoe")
	return string(data)
}

func (p PPPoEConfig) command(pppd, options string) []string {
	if p.relay != "" { // sessions go to an L2TP network server; the addresses are never used
		args := []string{"pppoe-server", "-F", "-k", "-g", "pppoe.so", "-q", p.relay, "-I", p.Interface, "-O", "/dev/null", "-L", "192.0.0.8", "-N", strconv.Itoa(pppPoolMax)}
		return append(args, p.serverArgs(options)...)
	}
	if p.Role == "server" {
		args := []string{"pppoe-server", "-F", "-k", "-g", "pppoe.so",
			"-q", pppd, "-I", p.Interface, "-O", options,
			"-L", p.Local, "-N", strconv.Itoa(p.maxSessions())}
		return append(args, p.serverArgs(options)...) // -R or the pool, limits, names (pppoe_server.go)
	}
	mtu := strconv.Itoa(p.sessionMTU())
	args := []string{pppd, "nodetach", "plugin", "pppoe.so", "nic-" + p.Interface,
		"ifname", p.Device, "user", p.Username, "noauth",
		"refuse-pap", "refuse-eap", "refuse-mschap", "refuse-mschap-v2",
		"noipdefault", "mtu", mtu, "mru", mtu,
		"lcp-echo-interval", "10", "lcp-echo-failure", "3"}
	if p.RejectDNS {
		args = append(args, "noresolvconf")
	}
	if options != "" {
		args = append(args, "file", options)
	}
	if p.IPv6 {
		args = append(args, "+ipv6", "ipv6cp-accept-local")
		if p.pppdDefault && p.DefaultRoute && p.VRF == "" {
			args = append(args, "defaultroute6")
		} else {
			args = append(args, "nodefaultroute6")
		}
	} else {
		args = append(args, "noipv6")
	}
	if p.pppdDefault && p.DefaultRoute && p.VRF == "" {
		return append(args, "defaultroute")
	}
	return append(args, "nodefaultroute")
}

// pppd runs net-pre-up synchronously before IPCP and IPv6CP, including
// each concentrator redial. The default routes are the RIB's (pppoe_route.go); only
// with "no fib-install" does pppd, or a hook for a VRF, install them.
func (p PPPoEConfig) writeOptions(base string) (string, error) {
	opts := ""
	if p.Role == "server" {
		opts = p.serverOptions() + fmt.Sprintf("mtu %d\nmru %d\n", p.sessionMTU(), p.sessionMTU()) // pppoe_server.go
		if err := p.writeServerFiles(base); err != nil {
			return "", err
		}
		opts += fmt.Sprintf("ip-up-script %s-ip-up\nip-down-script %s-ip-down\n", base, base)
		if p.IPv6Pool != "" {
			opts += "+ipv6\n"
		} else {
			opts += "noipv6\n"
		}
		if p.aaa {
			if p.line == nil { // never without the lists: pppd would ask its secrets files
				return "", errors.New("the users of this server need AAA, which does not run")
			}
			opts += p.line.options
		}
	}
	if p.VRF != "" {
		hook := func(name, body string) error {
			path := base + "-" + name
			opts += name + "-script " + path + "\n"
			return os.WriteFile(path, []byte("#!/bin/sh\nPATH=/usr/sbin:/usr/bin:/sbin:/bin\n"+body+"\n"), 0700)
		}
		// validIfname excludes single quotes.
		vrf := "'" + p.VRF + "'"
		if err := hook("net-pre-up", `ip link set dev "$IFNAME" master `+vrf+` || kill -TERM "$PPPD_PID"`); err != nil {
			return "", err
		}
		if p.pppdDefault && p.DefaultRoute {
			for name, family := range map[string]string{"ip-up": "-4", "ipv6-up": "-6"} {
				if family == "-6" && !p.IPv6 {
					continue
				}
				if err := hook(name, "ip "+family+` route add default dev "$IFNAME" vrf `+vrf); err != nil {
					return "", err
				}
			}
		}
	}
	if p.Role == "client" && p.Password != "" { // ppp chap password (pppoe_server.go); the file is 0600
		opts += "password \"" + p.Password + "\"\n"
	}
	if opts == "" {
		return "", nil
	}
	return base, os.WriteFile(base, []byte(opts), 0600)
}

func startPPPoE(parent context.Context, entries []PPPoEConfig) ([]*pppoeWorker, func(), error) {
	if _, err := os.Stat("/dev/ppp"); err != nil {
		return nil, nil, fmt.Errorf("pppoe: %w", err)
	}
	if err := ensurePPPSecretsFiles(); err != nil { // pppoe_server.go: pppd needs them, even empty
		return nil, nil, fmt.Errorf("pppoe: %w", err)
	}
	// Some builds of pppoe-server use execv without a PATH search.
	pppd, err := exec.LookPath("pppd")
	if err != nil {
		return nil, nil, err
	}
	dir, err := os.MkdirTemp("", "bgprouter-pppoe-")
	if err != nil {
		return nil, nil, err
	}
	cleanup := func() { _ = os.RemoveAll(dir) }
	options := map[string]string{}
	sessDirs := map[string]string{}
	for i, p := range entries {
		if p.Role == "server" {
			if _, err := exec.LookPath("pppoe-server"); err != nil {
				cleanup()
				return nil, nil, err
			}
		}
		file, err := p.writeOptions(dir + "/" + strconv.Itoa(i))
		if err != nil {
			cleanup()
			return nil, nil, err
		}
		options[p.Interface] = file
		sessDirs[p.Interface] = dir + "/" + strconv.Itoa(i) + "-sessions"
	}
	ctx, cancel := context.WithCancel(parent)
	var wg sync.WaitGroup
	var workers []*pppoeWorker
	for _, p := range entries {
		w := &pppoeWorker{config: p, sessDir: sessDirs[p.Interface], dir: dir, spec: p.liveSpec(pppd, dir, options[p.Interface])}
		old, adopted := takeLivePPP(w.liveName())
		if adopted && old.Spec != w.spec {
			endPPP(old)
			adopted = false
		}
		if adopted {
			w.keptSess = old.SessDir
			w.kept.Store(true)
		}
		workers = append(workers, w)
		dual := p.Role == "server" && p.IPv6Pool != ""
		wg.Add(1)
		go func() { defer wg.Done(); w.run(ctx, pppd, options[p.Interface], old, adopted) }()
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

func (w *pppoeWorker) liveName() string {
	return w.config.Interface + " " + w.config.Role + " " + w.config.Device
}

// liveSpec is a hash of the command and the files in dir, whose name does not count.
func (p PPPoEConfig) liveSpec(pppd, dir, options string) string {
	h := sha256.New()
	add := func(s string) { fmt.Fprintf(h, "%q\n", strings.ReplaceAll(s, dir, "DIR")) }
	for _, a := range p.command(pppd, options) {
		add(a)
	}
	es, _ := os.ReadDir(dir) // sorted
	for _, e := range es {
		if b, err := os.ReadFile(dir + "/" + e.Name()); err == nil {
			add(e.Name())
			add(string(b))
		}
	}
	return fmt.Sprintf("%x", h.Sum(nil))
}

// endPPP ends a program of the previous process that does not fit any more.
func endPPP(p livePPP) {
	slog.Warn("PPPoE: the session starts again", "for", p.Name)
	_ = syscall.Kill(p.PID, syscall.SIGTERM)
	done := make(chan struct{})
	go func() { _ = waitPID(p.PID); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		_ = syscall.Kill(p.PID, syscall.SIGKILL)
		<-done
	}
	_ = os.RemoveAll(p.Dir)
}

func waitPID(pid int) error {
	var st syscall.WaitStatus
	for {
		if _, err := syscall.Wait4(pid, &st, 0, nil); err != syscall.EINTR {
			if err == nil && st.ExitStatus() != 0 {
				err = fmt.Errorf("exit status %d", st.ExitStatus())
			}
			return err
		}
	}
}

// follow waits for a program that a live upgrade handed over.
func (w *pppoeWorker) follow(ctx context.Context, p livePPP) {
	liveHoldPPP(p)
	w.running.Store(true)
	done := make(chan error, 1)
	go func() { done <- waitPID(p.PID) }()
	select {
	case err := <-done:
		slog.Warn("PPPoE helper exited, retrying", "interface", w.config.Interface, "role", w.config.Role, "err", err)
	case <-ctx.Done():
		_ = syscall.Kill(p.PID, syscall.SIGTERM)
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			_ = syscall.Kill(p.PID, syscall.SIGKILL)
			<-done
		}
	}
	w.running.Store(false)
	w.kept.Store(false)
	liveDropPPP(p.Name)
	_ = os.RemoveAll(p.Dir)
}

func (w *pppoeWorker) run(ctx context.Context, pppd, options string, old livePPP, adopted bool) {
	args := w.config.command(pppd, options)
	if adopted {
		w.follow(ctx, old)
	}
	for ctx.Err() == nil {
		cmd := exec.CommandContext(ctx, args[0], args[1:]...)
		cmd.Stderr = os.Stderr
		cmd.Stdout = os.Stderr
		cmd.Cancel = func() error { return cmd.Process.Signal(syscall.SIGTERM) }
		cmd.WaitDelay = 5 * time.Second
		err := cmd.Start()
		if err == nil {
			w.running.Store(true)
			liveHoldPPP(livePPP{Name: w.liveName(), PID: cmd.Process.Pid, Spec: w.spec, Dir: w.dir, SessDir: w.sessDir})
			err = cmd.Wait()
			liveDropPPP(w.liveName())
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
	servers := map[int]func(){}
	defer func() {
		for _, stop := range servers {
			stop()
		}
	}()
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
				p.refreshIPv6(next, servers, now)
			}
		}
	}
}

func enablePPPSLAAC(device string) {
	// The RIB owns the default route. Accept prefix information even on a forwarding router.
	path := "net/ipv6/conf/" + device + "/"
	if err := writeSysctl(path+"accept_ra_defrtr", "0"); err != nil {
		slog.Warn("PPPoE RA default route setting", "device", device, "err", err)
	}
	// The session was up before it was found here: an advertisement may have arrived under the
	// old setting, and its default route would stay beside the RIB's until it expires.
	if out, err := exec.Command("ip", "-6", "route", "flush", "table", "all", "exact", "default", "proto", "ra", "dev", device).CombinedOutput(); err != nil {
		slog.Warn("PPPoE: a default route from a router advertisement stays until it expires", "device", device, "err", err, "output", strings.TrimSpace(string(out)))
	}
	if err := writeSysctl(path+"accept_ra", "2"); err != nil {
		slog.Warn("PPPoE SLAAC unavailable", "device", device, "err", err)
	}
}

func (p PPPoEConfig) refreshIPv6(next map[int]time.Time, servers map[int]func(), now time.Time) {
	links, err := p.ipv6Links()
	if err != nil {
		slog.Warn("PPPoE session lookup", "err", err)
		return
	}
	for idx, stop := range servers {
		if _, ok := links[idx]; !ok {
			stop()
			delete(servers, idx)
		}
	}
	for idx := range next {
		if _, ok := links[idx]; !ok {
			delete(next, idx)
		}
	}
	for idx, v := range links {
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
		if v.PD.IsValid() && servers[idx] == nil {
			stop, err := p.startPDServer(info, v.PD)
			if err != nil {
				slog.Warn("PPPoE DHCPv6 PD", "device", dev.Name, "err", err)
			} else {
				servers[idx] = stop
			}
		}
		if next[idx].IsZero() {
			if err := addrReplace(dev.Name, netip.PrefixFrom(v.Net6.Addr().Next(), 64), 0, 0); err != nil {
				slog.Warn("PPPoE IPv6 address", "device", dev.Name, "err", err)
				continue
			}
		}
		if err := advertisePPP(info, v); err != nil {
			slog.Warn("PPPoE router advertisement", "device", dev.Name, "err", err)
			continue
		}
		next[idx] = now.Add(10 * time.Second)
	}
}

// ipv6Links are the sessions that are up, by the index of their device. Without AAA the
// place of a session's IPv4 address in the pool tells its prefixes.
func (p PPPoEConfig) ipv6Links() (map[int]pppV6, error) {
	links := map[int]pppV6{}
	if p.line != nil {
		for d, v := range p.line.ipv6() {
			if ifc, err := net.InterfaceByName(d); err == nil {
				links[ifc.Index] = v
			}
		}
		return links, nil
	}
	// Read both IFA_LOCAL and IFA_ADDRESS. net.Interface.Addrs omits the peer.
	data, err := syscall.NetlinkRIB(syscall.RTM_GETADDR, syscall.AF_INET)
	if err != nil {
		return nil, err
	}
	msgs, err := syscall.ParseNetlinkMessage(data)
	if err != nil {
		return nil, err
	}
	local := netip.MustParseAddr(p.Local)
	slots := map[netip.Addr]uint32{} // first and sessions, or the pool (pppoe_server.go)
	for i, a := range p.subscriberAddrs() {
		slots[a] = uint32(i)
	}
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
		slot, ok := slots[peer]
		if !ok {
			continue
		}
		idx := int(binary.NativeEndian.Uint32(msg.Data[4:8]))
		v := pppV6{MTU: p.sessionMTU()}
		v.Net6, _ = subPrefix(netip.MustParsePrefix(p.IPv6Pool), slot)
		if p.PDPool != "" {
			v.PD = p.delegatedPrefix(slot)
		}
		links[idx] = v
	}
	return links, nil
}

func advertisePPP(info *ifaceInfo, v pppV6) error {
	conn, err := openICMPv6Socket(info)
	if err != nil {
		return err
	}
	defer conn.Close()
	r := raIface{ifc: info, prefixes: []netip.Prefix{v.Net6}, mtu: uint32(v.MTU), lifetime: 60, rdnss: v.DNS}
	return conn.Send(allNodes, r.buildRA())
}

// pdDUID names the server toward the clients: the port's address, or for a
// Virtual-Template, which has none, one that stays the same.
func (p PPPoEConfig) pdDUID() []byte {
	if ifc, err := net.InterfaceByName(p.Interface); err == nil && len(ifc.HardwareAddr) == 6 {
		return duidLL(ifc.HardwareAddr)
	}
	host, _ := os.Hostname()
	h := sha256.Sum256([]byte("bgprouter ppp " + host + " " + p.Interface))
	h[0] = h[0]&^1 | 2 // locally administered
	return duidLL(h[:6])
}

// Bind UDP 547 to the subscriber device so simultaneous links can use the
// same multicast address and service port without sharing lease state.
func (p PPPoEConfig) startPDServer(info *ifaceInfo, prefix netip.Prefix) (func(), error) {
	conn, err := listenDHCP6Server(info)
	if err != nil {
		return nil, err
	}
	lease := &pppPDLease{prefix: prefix, server: p.pdDUID()}
	lease.route = func(add bool) error {
		if p.line != nil { // a route of the RIB as long as the session is up (syncRoutes)
			return nil
		}
		dev, err := net.InterfaceByIndex(info.Index)
		if err != nil || dev.Name != info.Name {
			if !add { // link deletion already removed its routes
				return nil
			}
			return fmt.Errorf("PPP device disappeared")
		}
		op := "del"
		if add {
			op = "add"
		}
		out, err := pppRoute(p.VRF, op, lease.prefix.String(), "dev", info.Name, "proto", "static", "metric", "1024").CombinedOutput()
		if err != nil {
			return fmt.Errorf("ip route %s %s: %w %s", op, lease.prefix, err, out)
		}
		return nil
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer lease.remove()
		buf := make([]byte, 4096)
		for {
			deadline := time.Time{}
			if lease.client != nil {
				deadline = lease.expires
			}
			conn.SetReadDeadline(deadline)
			n, from, err := conn.ReadFrom(buf)
			if err != nil {
				if os.IsTimeout(err) {
					if err := lease.remove(); err != nil {
						slog.Warn("PD expiry", "err", err)
						lease.expires = time.Now().Add(time.Second)
					}
					continue
				}
				return
			}
			src := from.(*net.UDPAddr)
			if src.Port != 546 || !src.IP.IsLinkLocalUnicast() {
				continue
			}
			msg, err := parseDH6(buf[:n])
			if err != nil {
				continue
			}
			reply, err := lease.reply(msg, time.Now())
			if err != nil {
				slog.Warn("PPPoE PD route", "err", err)
				continue
			}
			if reply != nil {
				src.Zone = strconv.Itoa(info.Index)
				if _, err := conn.WriteTo(reply.encode(), src); err != nil {
					slog.Warn("PPPoE PD reply", "err", err)
				}
			}
		}
	}()
	return func() { conn.Close(); <-done }, nil
}

func pppRoute(vrf string, args ...string) *exec.Cmd {
	if vrf != "" {
		args = append(args, "vrf", vrf)
	}
	return exec.Command("ip", append([]string{"-6", "route"}, args...)...)
}

func pppPDDiscard(prefix netip.Prefix, add bool, vrf string) error {
	op := "del"
	if add {
		op = "add"
	}
	out, err := pppRoute(vrf, op, "unreachable", prefix.String(), "proto", "static", "metric", "42760").CombinedOutput()
	if err != nil {
		return fmt.Errorf("ip route %s: %w %s", op, err, out)
	}
	return nil
}

// killPPPD ends one session (clear pppoe session, pppoe_server.go).
func killPPPD(pid int) error { return syscall.Kill(pid, syscall.SIGTERM) }

// claimRoute adds r, a default route of a session, to a kernel table unless the table has one
// that is not ours: false.
func claimRoute(r *Route, table uint32) bool {
	nl, err := newNLSock()
	if err != nil {
		return true
	}
	defer nl.Close()
	err = nl.request(syscall.RTM_NEWROUTE, syscall.NLM_F_CREATE|syscall.NLM_F_EXCL, routeMsg(syscall.RTM_NEWROUTE, r, table))
	if !errors.Is(err, syscall.EEXIST) {
		return true // anything else: the RIB tries, and retries
	}
	family := byte(afINET)
	if r.Prefix.Addr().Is6() {
		family = afINET6
	}
	msgs, err := nl.dump(syscall.RTM_GETROUTE, append([]byte{family}, make([]byte, 11)...))
	if err != nil {
		return false
	}
	var dump [][]byte
	for _, m := range msgs {
		if m.Header.Type == syscall.RTM_NEWROUTE {
			dump = append(dump, m.Data)
		}
	}
	return pppDefaultLeft(dump, r, table)
}
