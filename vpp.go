package main

// Running VPP for "dataplane vpp" (vpp_config.go): the router writes VPP's
// startup files, runs VPP as a supervised child process, waits until every
// port's TAP mirror exists, and puts back what the kernel lost when a VPP that
// exited is started again (addresses, routes, labels). See docs/vpp.md.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

var (
	vppRunDir       = "/run/bgprouter/vpp"
	vppStartTimeout = 90 * time.Second
	vppPCIRoot      = "/sys/bus/pci"
)

// vppShow are the VPP commands "show dataplane vpp WORD" passes through.
var vppShow = map[string]string{
	"interfaces": "show interface",
	"hardware":   "show hardware-interfaces",
	"lcp":        "show lcp",
	"errors":     "show errors",
	"mpls":       "show mpls fib",
	"ip":         "show ip fib summary",
	"ipv6":       "show ip6 fib summary",
	"runtime":    "show runtime",
	"version":    "show version",
}

type VPPStatus struct {
	Running   bool              `json:"running"`
	PID       int               `json:"pid,omitempty"`
	Version   string            `json:"version,omitempty"`
	Starts    int               `json:"starts"`
	Since     string            `json:"since,omitempty"`
	LastError string            `json:"last_error,omitempty"`
	Startup   string            `json:"startup_conf"`
	CLISocket string            `json:"cli_socket"`
	Ports     []VPPPortStatus   `json:"ports"`
	Tunnels   []VPPTunnelStatus `json:"tunnels,omitempty"`
	// EVPN: whether VPP forwards it (EVPNKernel says why not) and each VNI's
	// bridge domain
	EVPNInVPP  bool            `json:"evpn_in_vpp,omitempty"`
	CoPP       string          `json:"control_plane_policing,omitempty"` // who does it, and why
	EVPNKernel string          `json:"evpn_kernel,omitempty"`
	EVPN       []VPPEVPNStatus `json:"evpn,omitempty"`
	FIB        *VPPFIBStatus   `json:"fib,omitempty"`
}

// VPPTunnelStatus is a GRE or WireGuard interface under "dataplane vpp".
type VPPTunnelStatus struct {
	Name   string `json:"name"`
	Kind   string `json:"kind"`             // gre, wireguard
	Kernel string `json:"kernel,omitempty"` // why the kernel carries it
	VPP    string `json:"vpp,omitempty"`    // its VPP interface, or why it is not there yet
}

type VPPPortStatus struct {
	Name    string `json:"name"`
	Driver  string `json:"driver"`
	Device  string `json:"device"`
	VPPName string `json:"vpp_interface"`
	Mirror  bool   `json:"mirror"`          // the TAP exists in Linux
	Kernel  string `json:"kernel_driver"`   // a DPDK NIC's driver before VPP took it
	Table   uint32 `json:"table,omitempty"` // its VRF's table
	Error   string `json:"error,omitempty"`
	LinkUp  bool   `json:"link_up"`               // the mirror's state
	Ifindex int    `json:"ifindex,omitempty"`     // the mirror's
	Mode    string `json:"kernel_mode,omitempty"` // why the kernel handles its traffic
	Door    bool   `json:"door,omitempty"`        // VPP hands its table's kernel routes to its mirror
	Bridge  uint32 `json:"bridge,omitempty"`      // EVPN access port: the VNI whose bridge domain it is in
	// Service: the bridge-domain or point-to-point service it is the attachment circuit of
	Service string `json:"service,omitempty"`
}

type vppRuntime struct {
	cfg    *VPPConfig
	paths  vppPaths
	vppBin string
	ctlBin string
	exec   func(args ...string) ([]byte, error)
	// mirror reports whether a port's TAP exists in Linux
	mirror func(name string) bool
	// ready runs every time VPP is up with its ports; n counts the starts. An
	// error counts as a failed start.
	ready func(n int) error
	// down runs when VPP has exited
	down func()
	// startErr receives the error of a first start that failed
	startErr chan error

	mu      sync.Mutex
	pid     int
	starts  int
	since   time.Time
	lastErr string
	version string
	drivers map[string]string // PCI address -> kernel driver it had
	ok      bool              // it has been up once
	links   *vppLinks         // vpp_link.go
}

func newVPPRuntime(cfg *VPPConfig) *vppRuntime {
	return &vppRuntime{cfg: cfg, paths: newVPPPaths(vppRunDir), exec: execRunner,
		mirror:   func(name string) bool { _, err := net.InterfaceByName(name); return err == nil },
		startErr: make(chan error, 1), drivers: map[string]string{}, links: newVPPLinks()}
}

// cli runs one VPP command through vppctl.
func (v *vppRuntime) cli(cmd string) (string, error) {
	out, err := v.exec(append([]string{v.ctlBin, "-s", v.paths.CLI}, strings.Fields(cmd)...)...)
	return string(out), err
}

// prepare finds VPP, writes its files and readies the devices.
// vppDefaultMTU is a port's MTU, in VPP and on its mirror, when the interface
// has no mtu of its own.
const vppDefaultMTU = 1500

// vppVhostNet is the device linux-cp opens for every mirror tap; "" skips the
// check (tests).
var vppVhostNet = "/dev/vhost-net"

// vppCheckVhost loads vhost_net if needed: without /dev/vhost-net linux-cp
// cannot create a single mirror, and VPP would only report missing ports.
func vppCheckVhost(dev string, run func(args ...string) ([]byte, error)) error {
	if dev == "" {
		return nil
	}
	if _, err := os.Stat(dev); err == nil {
		return nil
	}
	_, _ = run("modprobe", "vhost_net")
	if _, err := os.Stat(dev); err != nil {
		return fmt.Errorf("dataplane vpp: linux-cp needs %s (kernel module vhost_net): %w", dev, err)
	}
	return nil
}

func (v *vppRuntime) prepare() error {
	var err error
	if v.vppBin, err = exec.LookPath("vpp"); err != nil {
		return fmt.Errorf("vpp is not installed: %w", err)
	}
	if v.ctlBin, err = exec.LookPath("vppctl"); err != nil {
		return fmt.Errorf("vppctl is not installed: %w", err)
	}
	if err := vppMkdir(v.paths.Dir); err != nil {
		return err
	}
	if err := os.WriteFile(v.paths.Conf, []byte(vppStartupConf(v.cfg, v.paths)), 0o640); err != nil {
		return err
	}
	// a VPP left from an earlier run holds the NICs, the mirror names and the
	// sockets: it is stopped, and this one starts clean
	if err := vppKillStale(v.paths.PID); err != nil {
		return err
	}
	if err := os.WriteFile(v.paths.Setup, []byte(vppSetup(v.cfg, kernelMAC)), 0o640); err != nil {
		return err
	}
	if v.cfg.Hugepages > 0 {
		if err := writeSysctl("vm/nr_hugepages", strconv.Itoa(v.cfg.Hugepages)); err != nil {
			slog.Warn("vpp: cannot reserve huge pages", "proto", "vpp", "err", err)
		}
	}
	if v.cfg.dpdk() {
		_, _ = v.exec("modprobe", "vfio-pci")
	}
	if err := vppCheckVhost(vppVhostNet, v.exec); err != nil {
		return err
	}
	for _, p := range v.cfg.Ports {
		switch {
		case p.PCI != "":
			v.drivers[p.PCI] = pciDriver(p.PCI)
			// DPDK skips a NIC whose kernel interface is up
			if dev := pciNetdev(p.PCI); dev != "" {
				_, _ = v.exec("ip", "link", "set", "dev", dev, "down")
			}
		default:
			if err := v.takeAFPacket(p); err != nil {
				return err
			}
		}
	}
	return nil
}

// takeAFPacket readies the kernel device of an AF_PACKET port. VPP reads only a
// device that is up. The kernel must not answer ARP on it: the port's address is on
// the mirror, but Linux answers for a local address on every interface, with this
// device's MAC. A neighbour that took that answer sent its traffic to the kernel,
// around VPP and into the main table whatever the port's VRF.
func (v *vppRuntime) takeAFPacket(p VPPPort) error {
	if out, err := v.exec("ip", "link", "set", "dev", p.AFPacket, "arp", "off", "up"); err != nil {
		return fmt.Errorf("dataplane vpp port %s: af-packet device %s: %s", p.Name, p.AFPacket, strings.TrimSpace(string(out)))
	}
	return nil
}

// vppStopDelay is how long VPP has to exit after SIGTERM before it is killed.
var vppStopDelay = 10 * time.Second

// run is one life of the VPP process, under the supervisor: it returns when VPP
// exits, and the supervisor starts it again.
func (v *vppRuntime) run(ctx context.Context) error {
	logf, err := os.OpenFile(filepath.Join(v.paths.Dir, "vpp.out"), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o640)
	if err != nil {
		return err
	}
	defer logf.Close()
	cmd := exec.CommandContext(ctx, v.vppBin, "-c", v.paths.Conf)
	cmd.Stdout, cmd.Stderr = logf, logf
	cmd.SysProcAttr = vppProcAttr()
	cmd.Cancel = func() error { return cmd.Process.Signal(syscall.SIGTERM) }
	cmd.WaitDelay = vppStopDelay
	if err := cmd.Start(); err != nil {
		return v.failed(fmt.Errorf("start vpp: %w", err))
	}
	_ = os.WriteFile(v.paths.PID, []byte(strconv.Itoa(cmd.Process.Pid)), 0o640)
	defer os.Remove(v.paths.PID)
	exited := make(chan error, 1)
	go func() { exited <- cmd.Wait() }()
	if v.down != nil {
		defer v.down()
	}
	deadline := time.NewTimer(vppStartTimeout)
	defer deadline.Stop()
	tick := time.NewTicker(250 * time.Millisecond)
	defer tick.Stop()
	for !v.up() {
		select {
		case err := <-exited:
			return v.failed(fmt.Errorf("vpp exited while starting (%v): see %s and %s/vpp.out", err, v.paths.Log, v.paths.Dir))
		case <-deadline.C:
			_ = cmd.Process.Kill()
			<-exited
			return v.failed(fmt.Errorf("vpp did not bring up its ports within %s: missing %s (see %s)", vppStartTimeout, strings.Join(v.missing(), ", "), v.paths.Log))
		case <-ctx.Done():
			<-exited
			return nil
		case <-tick.C:
		}
	}
	// Without lcp-sync nothing brings the mirrors up, and the protocols cannot
	// use a mirror that is down. linux-cp gives a mirror the MTU VPP reports for
	// the port (9000 for af-packet), which OSPF neighbours refuse: start from the
	// default, and the mtu unit sets a configured one. VPP's side is set by vppDP.
	for _, p := range v.cfg.Ports {
		if out, err := v.exec("ip", "link", "set", "dev", p.Name, "mtu", strconv.Itoa(vppDefaultMTU), "up"); err != nil {
			slog.Warn("vpp: cannot bring the mirror up", "proto", "vpp", "port", p.Name, "err", strings.TrimSpace(string(out)))
		}
	}
	ver, _ := v.cli("show version")
	v.mu.Lock()
	v.pid, v.since, v.lastErr, v.version = cmd.Process.Pid, time.Now(), "", strings.TrimSpace(ver)
	v.starts++
	n := v.starts
	v.mu.Unlock()
	slog.Info("vpp running", "proto", "vpp", "pid", cmd.Process.Pid, "start", n, "ports", len(v.cfg.Ports))
	if v.ready != nil {
		if err := v.ready(n); err != nil {
			_ = cmd.Process.Kill()
			<-exited
			v.mu.Lock()
			v.pid = 0
			v.mu.Unlock()
			return v.failed(fmt.Errorf("vpp api: %w", err))
		}
	}
	v.mu.Lock()
	v.ok = true
	v.mu.Unlock()
	err = <-exited
	v.mu.Lock()
	v.pid = 0
	v.mu.Unlock()
	if ctx.Err() != nil {
		return nil
	}
	return v.failed(fmt.Errorf("vpp exited: %v", err))
}

func (v *vppRuntime) failed(err error) error {
	v.mu.Lock()
	v.lastErr = err.Error()
	first := !v.ok
	v.mu.Unlock()
	if first {
		select {
		case v.startErr <- err:
		default:
		}
	}
	return err
}

// up: VPP answers and every port's mirror exists.
func (v *vppRuntime) up() bool {
	if _, err := os.Stat(v.paths.CLI); err != nil {
		return false
	}
	if out, err := v.cli("show version"); err != nil || !strings.Contains(out, "vpp") {
		return false
	}
	return len(v.missing()) == 0
}

func (v *vppRuntime) missing() []string {
	var out []string
	for _, p := range v.cfg.Ports {
		if !v.mirror(p.Name) {
			out = append(out, p.Name)
		}
	}
	return out
}

// restoreNICs gives the DPDK NICs back to the kernel drivers they had, so that
// removing the dataplane brings the interfaces back without a reboot, and lets the
// kernel answer ARP on the AF_PACKET devices again.
func (v *vppRuntime) restoreNICs() {
	for _, p := range v.cfg.Ports {
		if p.AFPacket != "" {
			_, _ = v.exec("ip", "link", "set", "dev", p.AFPacket, "arp", "on")
		}
	}
	for pci, drv := range v.drivers {
		if drv == "" || drv == "vfio-pci" || drv == "uio_pci_generic" || drv == "igb_uio" {
			continue
		}
		dev := filepath.Join(vppPCIRoot, "devices", pci)
		if cur := pciDriver(pci); cur != "" && cur != drv {
			_ = os.WriteFile(filepath.Join(dev, "driver", "unbind"), []byte(pci), 0o200)
		}
		_ = os.WriteFile(filepath.Join(dev, "driver_override"), []byte("\n"), 0o200)
		if err := os.WriteFile(filepath.Join(vppPCIRoot, "drivers_probe"), []byte(pci), 0o200); err != nil {
			slog.Warn("vpp: cannot give the NIC back to the kernel", "proto", "vpp", "pci", pci, "driver", drv, "err", err)
		}
	}
}

func pciDriver(pci string) string {
	l, err := os.Readlink(filepath.Join(vppPCIRoot, "devices", pci, "driver"))
	if err != nil {
		return ""
	}
	return filepath.Base(l)
}

func pciNetdev(pci string) string {
	ents, err := os.ReadDir(filepath.Join(vppPCIRoot, "devices", pci, "net"))
	if err != nil || len(ents) == 0 {
		return ""
	}
	return ents[0].Name()
}

func (v *vppRuntime) Status() VPPStatus {
	v.mu.Lock()
	st := VPPStatus{Running: v.pid != 0, PID: v.pid, Version: v.version, Starts: v.starts, LastError: v.lastErr,
		Startup: v.paths.Conf, CLISocket: v.paths.CLI}
	if !v.since.IsZero() && v.pid != 0 {
		st.Since = v.since.UTC().Format(time.RFC3339)
	}
	drivers := maps.Clone(v.drivers)
	v.mu.Unlock()
	for _, p := range v.cfg.Ports {
		ps := VPPPortStatus{Name: p.Name, Driver: p.driver(), Device: p.PCI, VPPName: p.vppName()}
		if p.AFPacket != "" {
			ps.Device = p.AFPacket
		}
		ps.Kernel = drivers[p.PCI]
		if ifi, err := net.InterfaceByName(p.Name); err == nil {
			ps.Mirror, ps.Ifindex, ps.LinkUp = true, ifi.Index, ifi.Flags&net.FlagUp != 0
		} else if st.Running {
			ps.Error = "no TAP mirror in Linux"
		}
		st.Ports = append(st.Ports, ps)
	}
	return st
}

// ---------------------------------------------------------------- the unit

// startVPPUnit runs VPP, waits until its ports are mirrored into Linux, and
// connects to its API, which brings VPP's interfaces and FIB in line with the
// router (vpp_fib.go). The units after it then find the interfaces.
func (r *Router) startVPPUnit(c *Config) error {
	vc := *c.VPP
	vc.plugins = vppPlugins(c)
	rt := newVPPRuntime(&vc)
	if err := rt.prepare(); err != nil {
		return r.optional("vpp", fmt.Errorf("dataplane vpp: %w", err))
	}
	var names []string
	for _, p := range c.VPP.Ports {
		names = append(names, p.Name)
	}
	// stops run last-added first: the NICs go back to the kernel after VPP exited
	r.onStop("vpp", func() { r.vppdp.configure(nil) })
	r.onStop("vpp", rt.restoreNICs)
	r.vppdp.configure(names)
	r.vppdp.setOSI(slices.Contains(vc.plugins, "osi"))
	r.vppdp.setEVPN(slices.Contains(vc.plugins, "vxlan"))
	r.onStop("vpp", func() { r.vppdp.setEVPN(false) })
	r.syncVPPIfaces(c)
	firstUp := make(chan struct{}, 1)
	mk := func(p *mplsAccelPlan) (mplsAccel, error) { return newVPPMPLS(p, r.vppdp) }
	rt.ready = func(n int) error {
		api, err := dialVPPAPI(rt.paths.API)
		if err != nil {
			return err
		}
		if err := r.vppdp.connect(api); err != nil {
			return err
		}
		rt.links.learn(vc.Ports)
		rt.links.watch(rt.paths.API, r.vppdp.mirrorOf, r.portLinkChanged)
		if n == 1 {
			firstUp <- struct{}{}
			return nil
		}
		// VPP came back: its mirrors are new devices, empty of what the router
		// had put on them
		go r.afterVPPRestart(rt, mk)
		return nil
	}
	rt.down = func() {
		rt.links.close()
		r.vppdp.disconnect()
		r.mfwd.setVPP(nil)
	}
	r.launch("vpp", "vpp", rt.run)
	select {
	case <-firstUp:
	case err := <-rt.startErr:
		r.stopUnit("vpp")
		return r.optional("vpp", fmt.Errorf("dataplane vpp: %w", err))
	case <-r.ctx.Done():
		return r.ctx.Err()
	}
	r.vpp.Store(rt)
	r.mfwd.setVPP(mk)
	r.vppdp.l2SetCLI(rt.cli)
	r.onStop("vpp", func() { r.vppdp.l2SetCLI(nil) })
	r.onStop("vpp", func() { r.mfwd.setVPP(nil); r.vpp.CompareAndSwap(rt, nil) })
	// VPP started by a change: the kernel dropped the routes through the old
	// mirrors (or VPP is new, and has none yet); "interfaces" puts them back
	// after the addresses, and the tee gives them to VPP. At boot too: the RIB
	// may have found subnets (a loopback's) while VPP was starting, which the
	// tee dropped.
	r.st.reinstall = true
	return nil
}

// syncVPPIfaces gives the ports their VRF tables, addresses and MTUs in VPP.
func (r *Router) syncVPPIfaces(c *Config) {
	if c.VPP == nil || r.vppdp == nil {
		return
	}
	r.vppdp.setIfaces(vppIfWants(c, func(vrf string) uint32 { return r.vrfTable(c, vrf) }))
}

// vppPrepDoor readies a door's mirror for the traffic VPP hands the kernel:
// it arrives from sources behind other ports (loose reverse-path filter), and
// may carry labels.
func vppPrepDoor(name string) {
	_ = writeSysctl("net/ipv4/conf/"+name+"/rp_filter", "2")
	_ = writeSysctl("net/mpls/conf/"+name+"/input", "1")
}

// vppMirrorUp brings up the Linux mirror of a tunnel VPP has just created.
func vppMirrorUp(name string, mtu int) {
	args := []string{"link", "set", "dev", name, "up"}
	if mtu > 0 { // 0: as VPP made it (a BVI's mirror)
		args = append(args, "mtu", strconv.Itoa(mtu))
	}
	if out, err := exec.Command("ip", args...).CombinedOutput(); err != nil {
		slog.Warn("vpp: cannot bring the tunnel mirror up", "proto", "vpp", "if", name, "err", strings.TrimSpace(string(out)))
	}
}

// vppIfWants is what VPP should have on each port: the VRF's table, the
// addresses, and the MTU (vppDefaultMTU unless the interface has one), or,
// for a port the kernel must handle, why.
func vppIfWants(c *Config, table func(vrf string) uint32) map[string]vppIfWant {
	mtus := c.kernelMTUs()
	modes := vppPortModes(c)
	ifs := map[string]vppIfWant{}
	for _, p := range c.VPP.Ports {
		mtu := mtus[p.Name]
		if mtu == 0 {
			mtu = vppDefaultMTU
		}
		ifs[p.Name] = vppIfWant{MTU: mtu, Kernel: modes[p.Name], Down: c.ifaceShutdown(p.Name)}
	}
	// the tunnels VPP carries are ports too, once created (vpp_tunnel.go)
	for name, why := range vppTunnelModes(c) {
		i := slices.IndexFunc(c.Interfaces, func(ic InterfaceConf) bool { return ic.Name == name })
		if why == "" && i >= 0 {
			ifs[name] = vppIfWant{MTU: vppTunnelMTU(c.Interfaces[i])}
		}
	}
	// with EVPN in VPP, access ports are bridge-domain members, and each L2
	// VNI's BVI mirror is a port once created (vpp_evpn.go)
	if on, _ := vppEVPN(c); on {
		for name, vni := range vppEVPNAccess(c) {
			if w, ok := ifs[name]; ok {
				w.Bridge = vni
				ifs[name] = w
			}
		}
		for _, name := range vppEVPNBridges(c) {
			ifs[name] = vppIfWant{MTU: mtus[name]}
		}
	}
	// L2VPN and EVPN over MPLS likewise (vpp_l2_dp.go)
	for name, bd := range vppL2Access(c) {
		if w, ok := ifs[name]; ok {
			w.Bridge = bd
			ifs[name] = w
		}
	}
	for _, name := range vppL2Mirrors(c) {
		ifs[name] = vppIfWant{MTU: mtus[name]}
	}
	for _, ic := range c.Interfaces {
		w, ok := ifs[ic.Name]
		if !ok {
			continue
		}
		if ic.VRF != "" {
			w.Table = table(ic.VRF)
		}
		for _, a := range ic.Addresses {
			if p, err := netip.ParsePrefix(a); err == nil {
				w.Addrs = append(w.Addrs, p)
			}
		}
		ifs[ic.Name] = w
	}
	// IPv4 with IPv6 next hops comes in on links without an IPv4 address
	for _, name := range c.interfaceNeighbors() {
		if w, ok := ifs[name]; ok && w.Kernel == "" && w.Bridge == 0 {
			w.IP4 = true
			ifs[name] = w
		}
	}
	return ifs
}

// vrfTable is the kernel table of a VRF in c.
func (r *Router) vrfTable(c *Config, vrf string) uint32 {
	i := slices.IndexFunc(c.VRFs, func(v VRFConfig) bool { return v.Name == vrf })
	if i < 0 {
		return 0
	}
	return c.VRFs[i].tableID(r.st.slot(vrf, i))
}

// afterVPPRestart puts back what the kernel dropped with the old mirrors: VLAN
// subinterfaces, addresses and VRF membership, MTUs, routes, and VPP's labels.
func (r *Router) afterVPPRestart(rt *vppRuntime, mk func(*mplsAccelPlan) (mplsAccel, error)) {
	r.stateMu.Lock()
	defer r.stateMu.Unlock()
	if r.vpp.Load() != rt {
		return // stopped meanwhile
	}
	c := canonicalConfig(r.config())
	slog.Warn("vpp restarted: restoring interfaces, routes and labels", "proto", "vpp")
	if err := applyL2(c); err != nil {
		slog.Warn("vpp restart: layer 2", "proto", "vpp", "err", err)
	}
	r.st.reinstall = true
	// the tunnels come back with their mirrors before those get their addresses
	r.vppdp.waitTunnels()
	if err := r.applyIfaces(c); err != nil {
		slog.Warn("vpp restart: interfaces", "proto", "vpp", "err", err)
	}
	kernelMTU.apply(c.kernelMTUs(), c.selfManaged())
	r.mfwd.setVPP(mk)
}

// vppMirrorAdded gives a mirror that VPP created late (a VNI's BVI, created
// by the evpn unit after the interfaces unit ran) its addresses and VRF.
func (r *Router) vppMirrorAdded(name string) {
	r.stateMu.Lock()
	defer r.stateMu.Unlock()
	if r.vpp.Load() == nil {
		return // stopped meanwhile
	}
	if err := r.applyIfaces(canonicalConfig(r.config())); err != nil {
		slog.Warn("vpp: interfaces after a new mirror", "proto", "vpp", "if", name, "err", err)
	}
}

func (r *Router) handleVPP(w http.ResponseWriter, req *http.Request) {
	js := func(w http.ResponseWriter, v any) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(v)
	}
	rt := r.vpp.Load()
	if rt == nil {
		if r.config().VPP == nil {
			http.Error(w, "dataplane vpp not configured", 404)
		} else {
			http.Error(w, "vpp is not running: see show logging", 503)
		}
		return
	}
	what := req.URL.Query().Get("show")
	switch what {
	case "":
		st := rt.Status()
		fib := r.vppdp.Status()
		st.FIB = &fib
		c := r.config()
		for name, why := range vppTunnelModes(c) {
			ic := c.Interfaces[slices.IndexFunc(c.Interfaces, func(ic InterfaceConf) bool { return ic.Name == name })]
			kind := "gre"
			if ic.WireGuard != nil {
				kind = "wireguard"
			}
			st.Tunnels = append(st.Tunnels, VPPTunnelStatus{Name: name, Kind: kind, Kernel: why, VPP: fib.Tunnels[name]})
		}
		slices.SortFunc(st.Tunnels, func(a, b VPPTunnelStatus) int { return strings.Compare(a.Name, b.Name) })
		if c.QoS != nil && c.QoS.ControlPlane != "" {
			st.CoPP = coppVPPNote
		}
		access := map[string]uint32{}
		if c.EVPN != nil {
			st.EVPNInVPP, st.EVPNKernel = vppEVPN(c)
			if st.EVPNInVPP {
				st.EVPN, access = fib.EVPN, vppEVPNAccess(c)
			}
		}
		circuits := vppL2Access(c)
		for i := range st.Ports {
			p := &st.Ports[i]
			if bd := circuits[p.Name]; bd >= vppL2WireBase {
				p.Service = "point-to-point service"
			} else if bd != 0 {
				p.Service = fmt.Sprintf("bridge-domain %d", bd-vppL2BDBase)
			}
			p.Table = r.vppdp.table(p.Name)
			p.Mode = fib.Modes[p.Name]
			p.Bridge = access[p.Name]
			for _, d := range fib.Doors {
				p.Door = p.Door || d == p.Name
			}
		}
		js(w, st)
		return
	case "fib":
		r.vppdp.sync()
		js(w, r.vppdp.Status())
		return
	}
	cmd, ok := vppShow[what]
	if !ok {
		http.Error(w, "unknown vpp show: use one of "+strings.Join(slices.Sorted(maps.Keys(vppShow)), ", "), 400)
		return
	}
	out, err := rt.cli(cmd)
	if err != nil {
		http.Error(w, errors.Join(err, errors.New(strings.TrimSpace(out))).Error(), 502)
		return
	}
	js(w, map[string]string{"command": cmd, "output": out})
}

// vppTee puts a VPP tee in front of a VRF's kernel table.
func (r *Router) vppTee(inner FIB, table uint32) FIB {
	if r.vppdp == nil {
		return inner
	}
	return &vppTeeFIB{inner: inner, dp: r.vppdp, table: table}
}

// vppMkdir creates VPP's run directory. Its parent, /run/bgprouter, also holds the
// API socket, which members of the group bgprouter (SSH users' CLI) must reach: VPP
// starts before the API listens, so creating the parent here with VPP's own 0750
// locked them out. The parent gets the socket's 0755; VPP's files stay 0750.
func vppMkdir(dir string) error {
	if err := os.MkdirAll(filepath.Dir(dir), 0o755); err != nil {
		return err
	}
	return os.MkdirAll(dir, 0o750)
}
