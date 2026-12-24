package main

// "show tunnel": the tunnel interfaces (gre.go) as configured and as the kernel has
// them, and the TCP MSS clamping rules (tcp_mss.go) with their counters.
// GET /api/tunnels serves it.

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os/exec"
	"strconv"
)

type tunnelStatus struct {
	Interface   string  `json:"interface"`
	Mode        string  `json:"mode"` // the words after "tunnel mode"
	Kind        string  `json:"kind"` // Linux link kind
	Source      string  `json:"source"`
	Destination string  `json:"destination"`
	VRF         string  `json:"vrf,omitempty"` // transport VRF
	Key         *uint32 `json:"key,omitempty"`
	TTL         int     `json:"ttl,omitempty"` // 0: inherited
	TOS         int     `json:"tos,omitempty"`
	PMTUD       bool    `json:"path_mtu_discovery"`
	MTU         int     `json:"mtu,omitempty"` // the device's
	State       string  `json:"state,omitempty"`
	Dataplane   string  `json:"dataplane"`        // kernel or vpp
	Reason      string  `json:"reason,omitempty"` // why the kernel carries it under VPP
	Problem     string  `json:"problem,omitempty"`
	// tunnels area, wave B (tunnel_l2.go, gre_keepalive.go)
	VNI       uint32         `json:"vni,omitempty"`
	Peers     []string       `json:"peers,omitempty"`
	Group     string         `json:"group,omitempty"`
	Port      int            `json:"port,omitempty"`
	Keepalive *GREKeepalive  `json:"keepalive,omitempty"`
	Runtime   *tunnelRuntime `json:"runtime,omitempty"`
	Access    *accessStatus  `json:"access,omitempty"` // 464XLAT, DS-Lite, MAP and 6rd (v6access.go)
}

type tunnelsReport struct {
	Tunnels    []tunnelStatus  `json:"tunnels"`
	MSS        []tcpMSSCounter `json:"tcp_adjust_mss"`
	MSSProblem string          `json:"tcp_adjust_mss_problem,omitempty"`
}

// tunnelLinkState reads a device's state and MTU; tests replace it.
var tunnelLinkState = func(name string) (state string, mtu int, err error) {
	out, err := exec.Command("ip", "-j", "link", "show", "dev", name).Output()
	if err != nil {
		return "", 0, fmt.Errorf("no device %s", name)
	}
	var l []struct {
		State string `json:"operstate"`
		MTU   int    `json:"mtu"`
	}
	if err := json.Unmarshal(out, &l); err != nil || len(l) != 1 {
		return "", 0, fmt.Errorf("ip link: unexpected output")
	}
	return l[0].State, l[0].MTU, nil
}

func tunnelsStatus(c *Config, counters func() ([]tcpMSSCounter, error)) tunnelsReport {
	rep := tunnelsReport{Tunnels: []tunnelStatus{}, MSS: []tcpMSSCounter{}}
	modes := vppTunnelModes(c)
	for _, ic := range c.Interfaces {
		g := ic.GRE
		if g == nil {
			continue
		}
		m := g.mode()
		st := tunnelStatus{Interface: ic.Name, Mode: m.words, Kind: m.kind, Destination: g.Destination, VRF: g.VRF,
			Key: g.Key, TTL: g.TTL, TOS: g.TOS, PMTUD: !g.NoPMTUDisc, Dataplane: "kernel"}
		st.Source, _ = g.resolveSource(c.Interfaces)
		if (st.Source == "" || g.Mode == mode6RD) && (isIPsecMode(g.Mode) || g.access()) {
			st.Source = g.Source // an address from DHCP or PPP
		}
		if st.Access = accessStatusOf(ic.Name); g.access() {
			if st.Kind = m.kind; g.accessTUN(c) {
				st.Kind = "tun"
			}
		}
		st.VNI, st.Peers, st.Group, st.Keepalive = g.VNI, g.Peers, g.Group, g.Keepalive
		if m.udp != 0 {
			st.Port = g.port()
		}
		if rt, ok := tunnelRuntimeOf(ic.Name); ok {
			st.Runtime = &rt
		}
		if why, ok := modes[ic.Name]; ok {
			if why == "" {
				st.Dataplane, st.Kind = "vpp", "vpp gre"
			}
			st.Reason = why
		}
		var err error
		if st.State, st.MTU, err = tunnelLinkState(ic.Name); err != nil {
			st.Problem = err.Error()
		}
		rep.Tunnels = append(rep.Tunnels, st)
	}
	if tcpMSSScript(c) != "" {
		cs, err := counters()
		if err != nil {
			rep.MSSProblem = err.Error()
		}
		rep.MSS = append(rep.MSS, cs...)
	}
	return rep
}

func (r *Router) registerTunnels(mux *apiMux) {
	mux.HandleFunc("GET /api/tunnels", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(tunnelsStatus(r.config(), tcpMSSCounters))
	})
}

func (c *cliCtx) showTunnels() error {
	var rep tunnelsReport
	if err := c.get("/api/tunnels", &rep); err != nil {
		return err
	}
	dash := func(s string) string {
		if s == "" {
			return "-"
		}
		return s
	}
	num := func(n int) string {
		if n == 0 {
			return "-"
		}
		return strconv.Itoa(n)
	}
	if len(rep.Tunnels) == 0 {
		fmt.Fprintln(c.out, "No tunnel interfaces")
	} else {
		w := c.tab()
		fmt.Fprintln(w, "Interface\tMode\tSource\tDestination\tVRF\tKey\tTTL\tTOS\tPMTUD\tMTU\tState\tDataplane")
		for _, t := range rep.Tunnels {
			key, pmtud, state := "-", "no", dash(t.State)
			if t.Key != nil {
				key = strconv.FormatUint(uint64(*t.Key), 10)
			}
			if t.PMTUD {
				pmtud = "yes"
			}
			if t.Problem != "" {
				state = "missing"
			}
			ttl := num(t.TTL)
			if t.TTL == 0 {
				ttl = "inherit"
			}
			fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n", displayName(t.Interface, c.cisco), t.Mode, dash(t.Source), dash(tunnelDestText(t)),
				dash(t.VRF), key, ttl, num(t.TOS), pmtud, num(t.MTU), state, t.Dataplane)
		}
		_ = w.Flush()
		for _, t := range rep.Tunnels {
			if t.Problem != "" {
				fmt.Fprintf(c.out, "%s: %s\n", displayName(t.Interface, c.cisco), t.Problem)
			}
			if t.Reason != "" {
				fmt.Fprintf(c.out, "%s: carried by the kernel: %s\n", displayName(t.Interface, c.cisco), t.Reason)
			}
			for _, l := range tunnelExtraLines(t) { // tunnels area, wave B (cli_nhrp.go)
				fmt.Fprintf(c.out, "%s: %s\n", displayName(t.Interface, c.cisco), l)
			}
		}
	}
	if len(rep.MSS) > 0 || rep.MSSProblem != "" {
		fmt.Fprintln(c.out, "\nTCP MSS clamping (ip/ipv6 tcp adjust-mss)")
		if rep.MSSProblem != "" {
			fmt.Fprintf(c.out, "  not loaded: %s\n", rep.MSSProblem)
		}
		w := c.tab()
		fmt.Fprintln(w, "Interface\tFamily\tDirection\tMSS\tSYNs clamped")
		for _, m := range rep.MSS {
			fmt.Fprintf(w, "%s\t%s\t%s\t%d\t%d\n", displayName(m.Interface, c.cisco), m.Family, m.Direction, m.MSS, m.Packets)
		}
		_ = w.Flush()
	}
	return nil
}
