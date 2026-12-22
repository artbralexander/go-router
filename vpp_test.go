package main

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

const vppIOS = `hostname pe1
router-id 10.255.0.1
!
interface eth1
 ip address 10.1.0.1/24
 mpls ip
!
interface eth2
 vrf forwarding red
 ip address 10.2.0.1/24
!
vrf definition red
!
dataplane vpp
 cpu main-core 1
 cpu workers 2
 buffers 65536
 hugepages 1024
 port eth1 dpdk 0000:00:08.0 rx-queues 2
 port eth2 dpdk 0000:00:09.0
 port lab3 af-packet veth3
!
mpls forwarding backend vpp
!
end
`

func vppCfg(t *testing.T, text string) *Config {
	t.Helper()
	c, err := parseIOS(text)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestIOSVPPRoundTrip(t *testing.T) {
	c := vppCfg(t, vppIOS)
	v := c.VPP
	if v == nil || v.MainCore == nil || *v.MainCore != 1 || v.Workers != 2 || v.Buffers != 65536 || v.Hugepages != 1024 {
		t.Fatalf("parsed %+v", v)
	}
	want := []VPPPort{{Name: "eth1", PCI: "0000:00:08.0", RxQueues: 2}, {Name: "eth2", PCI: "0000:00:09.0"}, {Name: "lab3", AFPacket: "veth3"}}
	if !reflect.DeepEqual(v.Ports, want) {
		t.Fatalf("ports %+v", v.Ports)
	}
	text := renderIOS(c)
	for _, l := range []string{"dataplane vpp", " port eth1 dpdk 0000:00:08.0 rx-queues 2", " port lab3 af-packet veth3", " cpu workers 2", "mpls forwarding backend vpp"} {
		if !strings.Contains(text, l+"\n") {
			t.Errorf("rendered text lacks %q:\n%s", l, text)
		}
	}
	again := vppCfg(t, text)
	if !reflect.DeepEqual(again.VPP, c.VPP) || !reflect.DeepEqual(again.MPLS, c.MPLS) {
		t.Errorf("round trip changed\n%+v\n%+v", c.VPP, again.VPP)
	}
	// a port line replaces the earlier one of the same name
	c = vppCfg(t, "router-id 1.1.1.1\ndataplane vpp\n port eth1 dpdk 0000:00:08.0\n port eth1 af-packet veth1\n")
	if !reflect.DeepEqual(c.VPP.Ports, []VPPPort{{Name: "eth1", AFPacket: "veth1"}}) {
		t.Errorf("replaced port %+v", c.VPP.Ports)
	}
}

func TestVPPValidation(t *testing.T) {
	for _, bad := range []string{
		"dataplane vpp\n",                            // no port
		"dataplane vpp\n port eth1 dpdk 00:08.0\n",   // short PCI address
		"dataplane vpp\n port eth1 af-packet eth1\n", // the mirror takes the name
		"dataplane vpp\n port eth1 af-packet v1\n port eth2 af-packet v1\n",
		"dataplane vpp\n port eth1 af-packet eth2\n port eth2 af-packet v2\n", // a device is another port's mirror
		"dataplane vpp\n port eth1 dpdk 0000:00:08.0\n port eth2 dpdk 0000:00:08.0\n",
		"dataplane vpp\n port eth1 dpdk 0000:00:08.0\n buffers 10\n",
		"mpls forwarding backend vpp\ninterface eth1\n mpls ip\n", // no VPP
		// vpp only on VPP ports, and not mixed with eBPF
		"dataplane vpp\n port eth1 dpdk 0000:00:08.0\ninterface eth2\n mpls ip\n mpls forwarding backend vpp\n",
		"dataplane vpp\n port eth1 dpdk 0000:00:08.0\nmpls forwarding backend hybrid\ninterface eth1\n mpls ip\n mpls forwarding backend vpp\ninterface eth2\n mpls ip\n",
	} {
		if _, err := parseIOS("router-id 1.1.1.1\n" + bad); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
	// the global vpp backend leaves the kernel's own interfaces to the kernel
	c := vppCfg(t, "router-id 1.1.1.1\ndataplane vpp\n port eth1 dpdk 0000:00:08.0\nmpls forwarding backend vpp\ninterface eth1\n mpls ip\ninterface eth2\n mpls ip\n")
	p := planMPLSAccel(c)
	if p == nil || !p.VPP || !reflect.DeepEqual(p.Ifaces, []mplsIfPlan{{Iface: "eth1", Backend: "vpp", VPPName: "eth1"}}) {
		t.Errorf("plan %+v", p)
	}
	// the firewall's input side protects the router and is allowed
	vppCfg(t, "router-id 1.1.1.1\ndataplane vpp\n port eth1 dpdk 0000:00:08.0\nfirewall\n input-policy drop\n")
}

func TestVPPStartupFiles(t *testing.T) {
	c := vppCfg(t, vppIOS)
	paths := newVPPPaths("/run/x")
	conf := vppStartupConf(c.VPP, paths)
	for _, l := range []string{
		"  cli-listen /run/x/cli.sock", "  startup-config /run/x/setup.vpp", "api-segment { prefix bgprouter }",
		"  main-core 1", "  workers 2", "  buffers-per-numa 65536",
		"  plugin default { disable }", "  plugin linux_cp_plugin.so { enable }", "  plugin tap_plugin.so { enable }",
		"  plugin af_packet_plugin.so { enable }", "  plugin dpdk_plugin.so { enable }",
		"  dev 0000:00:08.0 { name eth1 num-rx-queues 2 }", "  dev 0000:00:09.0 { name eth2 }",
	} {
		if !strings.Contains(conf, l+"\n") {
			t.Errorf("startup.conf lacks %q:\n%s", l, conf)
		}
	}
	if strings.Contains(conf, "lcp-sync") || strings.Contains(conf, "linux-nl") || strings.Contains(conf, "linux_nl") {
		t.Errorf("bgprouter must be the only writer of VPP's state:\n%s", conf)
	}
	if strings.Contains(conf, "dpdk_plugin.so { disable }") || strings.Contains(conf, "page-size 4k") {
		t.Errorf("DPDK disabled with DPDK ports:\n%s", conf)
	}
	// AF_PACKET alone: no DPDK, no huge pages
	lab := vppCfg(t, "router-id 1.1.1.1\ndataplane vpp\n port eth1 af-packet veth1\n").VPP
	conf = vppStartupConf(lab, paths)
	if strings.Contains(conf, "dpdk_plugin") || !strings.Contains(conf, "page-size 4k") || strings.Contains(conf, "dpdk {") {
		t.Errorf("af-packet startup.conf:\n%s", conf)
	}

	veth3 := net.HardwareAddr{0x0e, 1, 2, 3, 4, 5}
	macOf := func(dev string) net.HardwareAddr {
		if dev == "veth3" {
			return veth3
		}
		return nil
	}
	got := strings.Split(strings.TrimSpace(vppSetup(c.VPP, macOf)), "\n")
	want := []string{
		"lcp create eth1 host-if eth1",
		"lcp create eth2 host-if eth2",
		"create host-interface name veth3 hw-addr " + vppAFPacketMAC("veth3", veth3).String(),
		"lcp create host-veth3 host-if lab3",
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("setup script\n got %q\nwant %q", got, want)
	}
}

// The kernel is silent on an AF_PACKET port's device while VPP has it, and answers
// ARP there again afterwards.
func TestVPPAFPacketARP(t *testing.T) {
	v := newVPPRuntime(&VPPConfig{Ports: []VPPPort{{Name: "eth1", AFPacket: "veth1"}, {Name: "eth2", PCI: "0000:00:08.0"}}})
	var ran []string
	v.exec = func(args ...string) ([]byte, error) { ran = append(ran, strings.Join(args, " ")); return nil, nil }
	if err := v.takeAFPacket(v.cfg.Ports[0]); err != nil {
		t.Fatal(err)
	}
	v.restoreNICs()
	if want := []string{"ip link set dev veth1 arp off up", "ip link set dev veth1 arp on"}; !reflect.DeepEqual(ran, want) {
		t.Errorf("ran %q, want %q", ran, want)
	}
	v.exec = func(...string) ([]byte, error) { return []byte("Cannot find device\n"), os.ErrNotExist }
	if err := v.takeAFPacket(v.cfg.Ports[0]); err == nil || !strings.Contains(err.Error(), "af-packet device veth1: Cannot find device") {
		t.Errorf("missing device: %v", err)
	}
}

// An AF_PACKET port keeps its MAC across VPP restarts, so that its neighbours'
// ARP and ND entries stay right; it is never the device's own, which would make the
// kernel forward the frames too.
func TestVPPAFPacketMAC(t *testing.T) {
	own := net.HardwareAddr{0x0e, 1, 2, 3, 4, 5}
	a := vppAFPacketMAC("veth3", own)
	if len(a) != 6 || a[0]&3 != 2 || a.String() == own.String() {
		t.Errorf("MAC %s: want a local unicast address other than the device's", a)
	}
	if b := vppAFPacketMAC("veth3", own); b.String() != a.String() {
		t.Errorf("MAC changed between starts: %s, %s", a, b)
	}
	if b := vppAFPacketMAC("veth4", own); b.String() == a.String() {
		t.Error("two devices with one MAC (VLAN or bridge siblings) share a port MAC")
	}
	if b := vppAFPacketMAC("veth3", net.HardwareAddr{0x0e, 1, 2, 3, 4, 6}); b.String() == a.String() {
		t.Error("the same device name on two machines gives one port MAC")
	}
	if b := vppAFPacketMAC("veth3", nil); b != nil {
		t.Errorf("no device address: %s", b)
	}
	c := vppCfg(t, "router-id 1.1.1.1\ndataplane vpp\n port eth1 af-packet veth1\n").VPP
	if s := vppSetup(c, func(string) net.HardwareAddr { return nil }); !strings.HasPrefix(s, "create host-interface name veth1\n") {
		t.Errorf("setup without a device address:\n%s", s)
	}
}

// Changing the VPP dataplane restarts VPP and the units that configure its
// mirrors, not the routing protocols.
func TestVPPUnits(t *testing.T) {
	r := &Router{mfwd: newMPLSFwd(), st: newUnitState()}
	base := "router-id 10.0.0.1\ninterface eth1\n ip address 10.1.0.1/24\n mpls ip\n ip ospf 1 area 0\nrouter ospf 1\nmpls forwarding backend vpp\n"
	old := vppCfg(t, base+"dataplane vpp\n port eth1 af-packet veth1\n")
	next := vppCfg(t, base+"dataplane vpp\n port eth1 af-packet veth1\n cpu workers 1\n")
	var changed []string
	deps := map[string][]string{}
	for _, u := range r.units(old, next) {
		if !reflect.DeepEqual(u.spec(old), u.spec(next)) {
			changed = append(changed, u.name)
		}
		deps[u.name] = u.deps
	}
	if !reflect.DeepEqual(changed, []string{"vpp"}) {
		t.Errorf("changed %v", changed)
	}
	for _, u := range []string{"layer2", "interfaces", "mtu", "mpls-forwarding"} {
		if !slices.Contains(deps[u], "vpp") {
			t.Errorf("%s does not follow vpp: %v", u, deps[u])
		}
	}
}

// ---------------------------------------------------------------- the process

// A fake VPP: the test binary started with BGPR_FAKE_VPP makes the CLI socket
// file VPP would and lives for BGPR_FAKE_VPP ms (0: exits failing at once).
func init() {
	vppVhostNet = ""
	life := os.Getenv("BGPR_FAKE_VPP")
	if life == "" {
		return
	}
	ms, _ := strconv.Atoi(life)
	if ms == 0 {
		fmt.Fprintln(os.Stderr, "vpp: failed to map huge pages")
		os.Exit(1)
	}
	conf, _ := os.ReadFile(os.Args[len(os.Args)-1])
	for _, l := range strings.Split(string(conf), "\n") {
		if s, ok := strings.CutPrefix(strings.TrimSpace(l), "cli-listen "); ok {
			_ = os.WriteFile(s, nil, 0o600)
		}
	}
	time.Sleep(time.Duration(ms) * time.Millisecond)
	os.Exit(2)
}

func fakeVPPRuntime(t *testing.T, life string) *vppRuntime {
	t.Setenv("BGPR_FAKE_VPP", life)
	dir := t.TempDir()
	v := newVPPRuntime(&VPPConfig{Ports: []VPPPort{{Name: "eth1", AFPacket: "veth1"}}})
	v.paths = newVPPPaths(filepath.ToSlash(dir))
	v.vppBin, v.ctlBin = os.Args[0], "vppctl"
	v.exec = func(args ...string) ([]byte, error) {
		if _, err := os.Stat(v.paths.CLI); err != nil {
			return []byte("connect: no such file"), err
		}
		return []byte("vpp v24.10-release built by test\n"), nil
	}
	v.mirror = func(string) bool { return true }
	if err := os.WriteFile(v.paths.Conf, []byte(vppStartupConf(v.cfg, v.paths)), 0o600); err != nil {
		t.Fatal(err)
	}
	return v
}

func TestVPPProcess(t *testing.T) {
	v := fakeVPPRuntime(t, "400")
	var ready []int
	// the mirrors are brought up before the API client is told
	ups := 0
	inner := v.exec
	v.exec = func(args ...string) ([]byte, error) {
		if strings.Join(args, " ") == "ip link set dev eth1 mtu 1500 up" {
			ups++
			return nil, nil
		}
		return inner(args...)
	}
	v.ready = func(n int) error {
		if ups != n {
			t.Errorf("start %d: mirror brought up %d times", n, ups)
		}
		ready = append(ready, n)
		return nil
	}
	for i := 0; i < 2; i++ {
		_ = os.Remove(v.paths.CLI)
		err := v.run(context.Background())
		if err == nil || !strings.Contains(err.Error(), "vpp exited") {
			t.Errorf("run %d: %v", i, err)
		}
	}
	if !reflect.DeepEqual(ready, []int{1, 2}) {
		t.Errorf("ready %v", ready)
	}
	st := v.Status()
	if st.Running || st.Starts != 2 || !strings.Contains(st.Version, "v24.10") || !strings.Contains(st.LastError, "vpp exited") {
		t.Errorf("status %+v", st)
	}

	// stopping it is not a failure; where there is no SIGTERM (Windows) it is killed
	// after the delay
	defer func(d time.Duration) { vppStopDelay = d }(vppStopDelay)
	vppStopDelay = 200 * time.Millisecond
	v = fakeVPPRuntime(t, "60000")
	ctx, cancel := context.WithCancel(context.Background())
	v.ready = func(int) error { cancel(); return nil }
	if err := v.run(ctx); err != nil {
		t.Errorf("stopped: %v", err)
	}
}

func TestVPPProcessStartFailure(t *testing.T) {
	v := fakeVPPRuntime(t, "0")
	err := v.run(context.Background())
	if err == nil || !strings.Contains(err.Error(), "exited while starting") {
		t.Fatalf("run: %v", err)
	}
	select {
	case e := <-v.startErr:
		if e.Error() != err.Error() {
			t.Errorf("start error %v", e)
		}
	default:
		t.Error("first start failure not reported")
	}
	// ports that never appear
	v = fakeVPPRuntime(t, "60000")
	v.mirror = func(string) bool { return false }
	defer func(d time.Duration) { vppStartTimeout = d }(vppStartTimeout)
	vppStartTimeout = 700 * time.Millisecond
	if err := v.run(context.Background()); err == nil || !strings.Contains(err.Error(), "missing eth1") {
		t.Errorf("no mirror: %v", err)
	}
}

// Without /dev/vhost-net linux-cp makes no mirrors: prepare says so, after
// trying to load the module.
func TestVPPVhostCheck(t *testing.T) {
	var ran []string
	run := func(args ...string) ([]byte, error) { ran = append(ran, strings.Join(args, " ")); return nil, nil }
	dev := filepath.Join(t.TempDir(), "vhost-net")
	err := vppCheckVhost(dev, run)
	if err == nil || !strings.Contains(err.Error(), "vhost_net") {
		t.Fatalf("missing device: %v", err)
	}
	if len(ran) != 1 || ran[0] != "modprobe vhost_net" {
		t.Fatalf("ran %q", ran)
	}
	if err := os.WriteFile(dev, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	ran = nil
	if err := vppCheckVhost(dev, run); err != nil || len(ran) != 0 {
		t.Fatalf("present: %v %q", err, ran)
	}
}

// Each port's VRF table, addresses and MTU: a port with no mtu gets
// vppDefaultMTU, so that VPP and the mirror agree with the neighbours.
func TestVPPIfWants(t *testing.T) {
	c := vppCfg(t, strings.Replace(vppIOS, " mpls ip\n", " mpls ip\n mtu 9000\n", 1))
	got := vppIfWants(c, func(vrf string) uint32 {
		if vrf != "red" {
			t.Errorf("table of %q", vrf)
		}
		return 1001
	})
	want := map[string]vppIfWant{
		"eth1": {Addrs: []netip.Prefix{netip.MustParsePrefix("10.1.0.1/24")}, MTU: 9000},
		"eth2": {Table: 1001, Addrs: []netip.Prefix{netip.MustParsePrefix("10.2.0.1/24")}, MTU: vppDefaultMTU},
		"lab3": {MTU: vppDefaultMTU},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %+v", got)
	}
}

// Parity with the kernel dataplane: a port whose traffic the kernel must see
// is handed to it, with the reason, instead of the feature being refused.
func TestVPPPortModes(t *testing.T) {
	base := "router-id 1.1.1.1\ndataplane vpp\n port eth1 dpdk 0000:00:08.0\n port eth2 dpdk 0000:00:09.0\n port eth3 af-packet v3\n"
	for _, tc := range []struct {
		extra string
		want  map[string]string
	}{
		{"", map[string]string{}},
		{"firewall\n forward-policy drop\n", map[string]string{"eth1": "forward-policy drop", "eth2": "forward-policy drop", "eth3": "forward-policy drop"}},
		{"ip nat pool p 192.0.2.1 192.0.2.9 prefix-length 24\n", map[string]string{"eth1": "NAT", "eth2": "NAT", "eth3": "NAT"}},
		// ip nat outside also makes eth1 a WAN zone member: the reason names NAT (lab/vpp/services.sh)
		{"access-list 1 permit 10.0.0.0 0.255.255.255\ninterface eth1\n ip address 192.0.2.1/24\n ip nat outside\ninterface eth2\n ip address 10.0.0.1/24\n ip nat inside\nip nat inside source list 1 interface eth1 overload\n",
			map[string]string{"eth1": "NAT", "eth2": "NAT", "eth3": "NAT"}},
		{"interface eth1\n ip nat outside\n", map[string]string{"eth1": "a WAN zone (ip nat outside)", "eth2": "a WAN zone (ip nat outside)", "eth3": "a WAN zone (ip nat outside)"}},
		{"zone security A\ninterface eth1\n zone-member security A\n", map[string]string{"eth1": "the zone-based firewall", "eth2": "the zone-based firewall", "eth3": "the zone-based firewall"}},
		{"interface eth1\n ip verify unicast source reachable-via rx allow-default\n", map[string]string{"eth1": "ip verify unicast", "eth2": "ip verify unicast", "eth3": "ip verify unicast"}},
		{"firewall\n rule forward accept proto tcp\n", map[string]string{"eth1": "a forward rule", "eth2": "a forward rule", "eth3": "a forward rule"}},
		{"interface eth2.10\n ip address 10.10.0.1/24\n", map[string]string{"eth2": "VLAN subinterface eth2.10"}},
		{"interface eth1\n mpls ip\n", map[string]string{"eth1": "mpls forwarding backend linux"}},
		{"mpls forwarding backend vpp\ninterface eth1\n mpls ip\n", map[string]string{}},
		{"mpls forwarding backend vpp\nmpls ldp router-id 10.255.0.1\ninterface eth1\n ip address 10.0.1.1/24\n mpls ip\ninterface eth3.20\n xconnect 10.255.0.2 1000 encapsulation mpls\n",
			map[string]string{"eth1": "L2VPN pseudowire core (decapsulation in the kernel)", "eth3": "L2VPN attachment circuit"}},
		{"mpls forwarding backend vpp\nmpls ldp router-id 10.255.0.1\ninterface eth1\n ip address 10.0.1.1/24\n mpls ip\ninterface eth2\n xconnect 10.255.0.2 1000 encapsulation mpls\n",
			map[string]string{"eth1": "L2VPN pseudowire core (decapsulation in the kernel)", "eth2": "L2VPN attachment circuit"}},
		{"interface eth3\n ip address 10.3.0.1/24\n ip router isis\nrouter isis\n net 49.0001.0000.0000.0001.00\n", map[string]string{}}, // IS-IS frames are punted (lcp_osi_proto_enable)
	} {
		c := vppCfg(t, base+tc.extra)
		if got := vppPortModes(c); !reflect.DeepEqual(got, tc.want) {
			t.Errorf("%q: modes %v, want %v", tc.extra, got, tc.want)
		}
	}
	// the modes reach VPP with the ports' other settings
	c := vppCfg(t, base+"interface eth2.10\n ip address 10.10.0.1/24\n")
	if w := vppIfWants(c, func(string) uint32 { return 0 }); w["eth2"].Kernel == "" || w["eth1"].Kernel != "" {
		t.Errorf("wants %+v", w)
	}
}

// VPP's run directory is made before the API socket's: its parent must stay
// traversable, or SSH users (group bgprouter) cannot reach the socket
// (lab/vpp/services.sh found "no permission to use /run/bgprouter/api.sock").
func TestVPPMkdirKeepsParentOpen(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("no Unix permissions")
	}
	base := t.TempDir() + "/run/bgprouter"
	if err := vppMkdir(base + "/vpp"); err != nil {
		t.Fatal(err)
	}
	for dir, want := range map[string]os.FileMode{base: 0o755, base + "/vpp": 0o750} {
		fi, err := os.Stat(dir)
		if err != nil {
			t.Fatal(err)
		}
		if got := fi.Mode().Perm() &^ 0o022; got != want&^0o022 || fi.Mode().Perm()&0o001 != want&0o001 {
			t.Errorf("%s: mode %v, want %v", dir, fi.Mode().Perm(), want)
		}
	}
}
