package main

import (
	"reflect"
	"slices"
	"strings"
	"testing"
)

func TestLoopbackNames(t *testing.T) {
	for in, want := range map[string]string{
		"lo0": "Loopback0", "Lo12": "Loopback12", "loopback3": "Loopback3", "Loopback0": "Loopback0",
		"lo": "lo", "loop0": "loop0",
	} {
		if got := linuxName(in); got != want {
			t.Errorf("linuxName(%q) = %q, want %q", in, got, want)
		}
	}
	if !validNewInterface("Loopback0", nil) || validNewInterface("Loopback01", nil) || validNewInterface("Loopback12345678", nil) {
		t.Error("new loopback names")
	}
}

func TestLoopbackConfig(t *testing.T) {
	c, err := parseIOS("router-id 1.1.1.1\nvrf definition red\ninterface lo0\ninterface loopback 1\n vrf forwarding red\n ip address 10.9.0.1 255.255.255.255\n")
	if err != nil {
		t.Fatal(err)
	}
	// an empty block is kept: it is what creates the device
	if len(c.Interfaces) != 2 || c.Interfaces[0].Name != "Loopback0" || c.Interfaces[1].VRF != "red" {
		t.Fatalf("%+v", c.Interfaces)
	}
	d, err := parseIOS(renderIOS(c))
	if err != nil || !reflect.DeepEqual(c.Interfaces, d.Interfaces) {
		t.Fatal(err, renderIOS(c))
	}
	if !strings.Contains(configuredText(renderIOS(c)), "interface Loopback0") {
		t.Error("an empty loopback is a setting")
	}
	for name, text := range map[string]string{
		"system loopback": "vrf definition red\ninterface lo\n vrf forwarding red\n",
		"vrf name":        "vrf definition lo0\n",
		"vrf device":      "vrf definition red\ninterface red\n ip address 10.0.0.1 255.255.255.0\n",
		"tunnel":          "interface lo0\n tunnel source 192.0.2.1\n tunnel destination 192.0.2.2\n",
	} {
		if _, err := parseIOS("router-id 1.1.1.1\n" + text); err == nil {
			t.Error(name + ": accepted")
		}
	}
}

func TestStartLoopbacks(t *testing.T) {
	var cmds []string
	run := func(args ...string) ([]byte, error) {
		if slices.Contains(args, "show") {
			return []byte(`[{"ifname":"Loopback7","linkinfo":{"info_kind":"dummy"}},
				{"ifname":"Loopback9","ifalias":"bgprouter:loopback","linkinfo":{"info_kind":"dummy"}}]`), nil
		}
		cmds = append(cmds, strings.Join(args, " "))
		return nil, nil
	}
	stop, err := startLoopbacks([]InterfaceConf{{Name: "eth0"}, {Name: "lo"}, {Name: "Loopback0"}, {Name: "Loopback7"}}, run)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		"ip link delete dev Loopback9", // left over from an earlier run
		"ip link add name Loopback0 type dummy",
		"ip link set dev Loopback0 alias bgprouter:loopback up",
		"ip link set dev Loopback7 up", // made by someone else: used, not replaced
	}
	if !slices.Equal(cmds, want) {
		t.Fatalf("%q", cmds)
	}
	cmds = nil
	stop()
	if !slices.Equal(cmds, []string{"ip link delete dev Loopback9"}) {
		t.Fatalf("stop: %q", cmds)
	}
}

func TestVRFDevicesHidden(t *testing.T) {
	e := newE2ERig(t, "router-id 1.1.1.1\nvrf definition red\n")
	e.r.cfg.VRFs[0].VNI = 5000
	e.r.inventory = func() ([]ifaceView, error) {
		return []ifaceView{{Name: "eth0", Physical: true}, {Name: "red"}, {Name: "l3br5000"}, {Name: "l3vx5000"}, {Name: "Loopback0"}}, nil
	}
	views, err := e.r.interfaceViews()
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, v := range views {
		names = append(names, v.Name)
	}
	if !slices.Equal(names, []string{"eth0", "Loopback0"}) {
		t.Fatalf("listed %q", names)
	}
}

// The L2VPN dataplane's veth pairs and bridges are internal: never listed, so
// never written into the configuration as interfaces.
func TestL2VPNDevicesHidden(t *testing.T) {
	e := newE2ERig(t, "router-id 1.1.1.1\n")
	e.r.inventory = func() ([]ifaceView, error) {
		return []ifaceView{{Name: "eth0", Physical: true}, {Name: "l2pw0i"}, {Name: "l2pw0o"}, {Name: "l2pw12i"}, {Name: "l2bd200"}, {Name: "l2pwx"}, {Name: "ac-ce1"}}, nil
	}
	views, err := e.r.interfaceViews()
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, v := range views {
		names = append(names, v.Name)
	}
	if !slices.Equal(names, []string{"eth0", "l2pwx", "ac-ce1"}) {
		t.Fatalf("listed %q", names)
	}
	if run := e.r.runningIOS(); strings.Contains(run, "l2pw0") || strings.Contains(run, "l2bd") {
		t.Fatalf("internal device in the configuration:\n%s", run)
	}
}

func TestCLILoopbackInVRF(t *testing.T) {
	e := newE2ERig(t, "router-id 1.1.1.1\nvrf definition red\n")
	e.r.inventory = func() ([]ifaceView, error) {
		return []ifaceView{{Name: "eth0", Physical: true}, {Name: "red"}}, nil
	}
	got := e.session(t, "interface red", "end")
	wantLines(t, got, `% Invalid interface "red"`)

	e.mustApply(t, "interface lo0", "end")
	wantLines(t, e.r.runningIOS(), "interface Loopback0")
	e.mustApply(t, "int loopback 0", "vrf forwarding red", "ip address 10.9.0.1 255.255.255.255", "end")
	run := e.r.runningIOS()
	if strings.Count(run, "interface Loopback0") != 1 {
		t.Fatalf("spellings made two blocks:\n%s", run)
	}
	wantLines(t, run, " vrf forwarding red", " ip address 10.9.0.1 255.255.255.255")

	e.mustApply(t, "no interface lo0", "end")
	if strings.Contains(e.r.runningIOS(), "Loopback") {
		t.Fatalf("not removed:\n%s", e.r.runningIOS())
	}
}

// A live change creates and removes only the loopbacks that differ.
func TestSyncLoopbacksKeepsTheOthers(t *testing.T) {
	var ran []string
	run := func(args ...string) ([]byte, error) {
		cmd := strings.Join(args, " ")
		if strings.Contains(cmd, "show type dummy") {
			return []byte(`[{"ifname":"Loopback0","ifalias":"bgprouter:loopback"},{"ifname":"Loopback1","ifalias":"bgprouter:loopback"},{"ifname":"other0"}]`), nil
		}
		ran = append(ran, cmd)
		return nil, nil
	}
	if err := syncLoopbacks([]InterfaceConf{{Name: "Loopback0"}, {Name: "Loopback2"}}, run); err != nil {
		t.Fatal(err)
	}
	got := strings.Join(ran, "\n")
	for _, want := range []string{"delete dev Loopback1", "add name Loopback2 type dummy"} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in:\n%s", want, got)
		}
	}
	if strings.Contains(got, "delete dev Loopback0") || strings.Contains(got, "other0") {
		t.Errorf("touched a device that stays:\n%s", got)
	}
}
