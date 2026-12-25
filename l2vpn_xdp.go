package main

// Which hook takes the received pseudowire and EVPN frames off a core interface
// (docs/l2vpn.md, "The hook of the decapsulation"): the network card's driver, the
// kernel's generic XDP hook, or tc. The programs are in l2vpn_bpf.go; l2vpn_xdp_linux.go
// attaches them.

import (
	"fmt"
	"net/http"
	"strings"
)

const (
	l2HookNative  = "xdp-native"
	l2HookGeneric = "xdp-generic"
	l2HookTC      = "tc"
)

// L2CoreHook says where the decapsulation runs on a core interface, and why there.
type L2CoreHook struct {
	Interface string `json:"interface"`
	Hook      string `json:"hook"`
	Reason    string `json:"reason"`
	Driver    string `json:"driver,omitempty"`
}

// L2CoreStatus is /api/l2vpn/core.
type L2CoreStatus struct {
	Mode  string       `json:"mode"`
	Ports []L2CoreHook `json:"ports"`
}

// l2CorePort is what the choice depends on.
type l2CorePort struct {
	tagged  bool   // it has VLAN subinterfaces
	secured bool   // MACsec
	driver  string // of the hardware; "" for a software device
	// ends: why the pseudowires' devices cannot take frames from a driver's hook; "" if
	// they can. known: the kernel tells.
	ends  string
	known bool
}

// l2ChooseHook picks the hook of a core interface. The driver may still refuse.
func l2ChooseHook(mode string, p l2CorePort) (hook, reason string) {
	switch {
	case p.tagged:
		return l2HookTC, "it has VLAN subinterfaces"
	case p.secured:
		return l2HookTC, "MACsec"
	case mode == "generic":
		return l2HookGeneric, "configured"
	case p.ends != "":
		return l2HookGeneric, p.ends
	case mode == "native":
		return l2HookNative, "configured"
	case p.driver == "":
		return l2HookGeneric, "a software device"
	case p.driver == "virtio_net":
		return l2HookGeneric, "virtio: XDP in the driver turns off its receive offloads, for all traffic"
	case !p.known:
		return l2HookGeneric, "the kernel does not say which devices take redirected frames (Linux 6.3)"
	}
	return l2HookNative, "the driver supports it"
}

// l2XDP is what a dataplane has for this besides (the kernel's).
type l2XDP interface {
	SetXDPMode(mode string) error
	CoreHooks() []L2CoreHook
}

// setXDPMode takes the configured mode; it is kept for a dataplane opened later.
func (s *l2Share) setXDPMode(mode string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.xdpMode = mode
	if x, ok := s.dp.(l2XDP); ok {
		return x.SetXDPMode(mode)
	}
	return nil
}

func (s *l2Share) coreStatus() L2CoreStatus {
	s.mu.Lock()
	defer s.mu.Unlock()
	st := L2CoreStatus{Mode: orStr(s.xdpMode, "auto"), Ports: []L2CoreHook{}}
	if x, ok := s.dp.(l2XDP); ok {
		st.Ports = append(st.Ports, x.CoreHooks()...)
	}
	return st
}

func (s *splitL2DP) SetXDPMode(mode string) error {
	if x, ok := s.k.(l2XDP); ok {
		return x.SetXDPMode(mode)
	}
	return nil
}

func (s *splitL2DP) CoreHooks() []L2CoreHook {
	if x, ok := s.k.(l2XDP); ok {
		return x.CoreHooks()
	}
	return nil
}

// l2vpnXDPUnit applies "l2vpn xdp-mode" in place.
func (r *Router) l2vpnXDPUnit() *unit {
	set := func(c *Config) error { return r.optional("l2vpn-xdp", r.l2share.setXDPMode(c.L2VPNXDP)) }
	return &unit{name: "l2vpn-xdp", class: classProtocol,
		spec: func(c *Config) any {
			if c.L2VPNXDP == "" {
				return nil
			}
			return c.L2VPNXDP
		},
		start: func(c *Config) error {
			r.onStop("l2vpn-xdp", func() { _ = r.l2share.setXDPMode("") })
			return set(c)
		},
		update: func(_, c *Config) error { return set(c) }}
}

func (r *Router) l2coreAPI(mux *apiMux, js func(http.ResponseWriter, any)) {
	mux.HandleFunc("/api/l2vpn/core", func(w http.ResponseWriter, _ *http.Request) { js(w, r.l2share.coreStatus()) })
}

func l2vpnXDPNode() *cliNode {
	mode := func(word, help string) *cliNode {
		return kw(word, help).set(func(b *iosB, _ []string) error {
			b.c.L2VPNXDP = word
			if word == "auto" {
				b.c.L2VPNXDP = ""
			}
			return nil
		}).key(2)
	}
	return kw("xdp-mode", "Where received pseudowire and EVPN frames are taken off a core interface",
		mode("auto", "In the network card's driver if that is safe, else in the generic hook (default)"),
		mode("native", "In the driver, also of virtual devices"),
		mode("generic", "In the kernel's generic XDP hook"))
}

func validateL2VPNXDP(c *Config) error {
	switch c.L2VPNXDP {
	case "", "native", "generic":
		return nil
	case "auto":
		c.L2VPNXDP = ""
		return nil
	}
	return fmt.Errorf("l2vpn xdp-mode %q: use auto, native or generic", c.L2VPNXDP)
}

func (c *cliCtx) showL2VPNCore() error {
	var st L2CoreStatus
	if err := c.get("/api/l2vpn/core", &st); err != nil {
		return err
	}
	fmt.Fprintf(c.out, "Mode: %s\n", st.Mode)
	if len(st.Ports) == 0 {
		fmt.Fprintln(c.out, "No core interface takes pseudowire or EVPN frames in the kernel")
		return nil
	}
	w := c.tab()
	fmt.Fprintln(w, "Interface\tHook\tDriver\tReason")
	for _, p := range st.Ports {
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\n", p.Interface, strings.TrimPrefix(p.Hook, "xdp-"), orDash(p.Driver), p.Reason)
	}
	return w.Flush()
}
