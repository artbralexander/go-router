package main

import (
	"strings"
	"testing"
)

func TestL2ChooseHook(t *testing.T) {
	nic := l2CorePort{driver: "ice", known: true}
	with := func(f func(p *l2CorePort)) l2CorePort { p := nic; f(&p); return p }
	for _, c := range []struct {
		name, mode string
		p          l2CorePort
		hook, why  string
	}{
		{"card", "", nic, l2HookNative, "driver supports"},
		{"card, generic", "generic", nic, l2HookGeneric, "configured"},
		{"card, native", "native", nic, l2HookNative, "configured"},
		{"VLAN parent", "native", with(func(p *l2CorePort) { p.tagged = true }), l2HookTC, "VLAN"},
		{"MACsec", "generic", with(func(p *l2CorePort) { p.secured = true }), l2HookTC, "MACsec"},
		{"virtio", "", with(func(p *l2CorePort) { p.driver = "virtio_net" }), l2HookNative, "driver supports"},
		{"virtio, native", "native", with(func(p *l2CorePort) { p.driver = "virtio_net" }), l2HookNative, "configured"},
		{"veth", "", l2CorePort{known: true}, l2HookGeneric, "software"},
		{"veth, native", "native", l2CorePort{known: true}, l2HookNative, "configured"},
		{"old kernel", "", with(func(p *l2CorePort) { p.known = false }), l2HookGeneric, "Linux 6.3"},
		{"old kernel, native", "native", with(func(p *l2CorePort) { p.known = false }), l2HookNative, "configured"},
		{"pairs that take nothing", "native", with(func(p *l2CorePort) { p.ends = "no frames" }), l2HookGeneric, "no frames"},
	} {
		if hook, why := l2ChooseHook(c.mode, c.p); hook != c.hook || !strings.Contains(why, c.why) {
			t.Errorf("%s: %s (%s), want %s (%s)", c.name, hook, why, c.hook, c.why)
		}
	}
}

func TestIOSL2VPNXDPMode(t *testing.T) {
	for _, m := range []string{"auto", "native", "generic"} {
		c, err := parseIOS("router-id 192.0.2.1\nl2vpn xdp-mode " + m + "\n")
		if err != nil {
			t.Fatal(err)
		}
		if want := m; c.L2VPNXDP != want && !(m == "auto" && c.L2VPNXDP == "") {
			t.Errorf("%s: %q", m, c.L2VPNXDP)
		}
		if got := strings.Contains(renderIOS(c), "l2vpn xdp-mode"); got != (m != "auto") {
			t.Errorf("%s rendered: %v", m, got)
		}
	}
	if _, err := parseConfig([]byte(`{"router_id": "192.0.2.1", "l2vpn_xdp_mode": "driver"}`)); err == nil || !strings.Contains(err.Error(), "xdp-mode") {
		t.Error("an unknown mode:", err)
	}
}

// fakeXDPDP is a dataplane that takes the mode.
type fakeXDPDP struct {
	*fakeL2DP
	mode string
}

func (f *fakeXDPDP) SetXDPMode(m string) error { f.mode = m; return nil }
func (f *fakeXDPDP) CoreHooks() []L2CoreHook {
	return []L2CoreHook{{Interface: "eth1", Hook: l2HookNative, Driver: "ice", Reason: "the driver supports it"}}
}

func TestCLIL2VPNCore(t *testing.T) {
	dp := &fakeXDPDP{fakeL2DP: newFakeL2DP()}
	s := &l2Share{open1: func() (l2Dataplane, error) { return dp, nil }}
	if err := s.setXDPMode("native"); err != nil || len(s.coreStatus().Ports) != 0 {
		t.Error("without a dataplane", err)
	}
	u, err := s.open()
	if err != nil {
		t.Fatal(err)
	}
	defer u.Close()
	if dp.mode != "native" {
		t.Errorf("a dataplane opened later has mode %q", dp.mode)
	}
	if st := s.coreStatus(); st.Mode != "native" || len(st.Ports) != 1 || st.Ports[0].Driver != "ice" {
		t.Errorf("%+v", st)
	}
	if _ = s.setXDPMode(""); dp.mode != "" || s.coreStatus().Mode != "auto" {
		t.Errorf("back to auto: %q", dp.mode)
	}
}
