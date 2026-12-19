package main

// ============================================================================
// Connection tracking helpers (application-level gateways), configured with the
// IOS command for NAT ALGs:
//
//	ip nat service ftp                    ! the standard port, tcp 21
//	ip nat service ftp tcp port 2121      ! another port
//	ip nat service sip udp port 5070
//
// IOS runs its ALGs by default; here nothing runs until it is configured, as the
// kernel no longer assigns helpers by port on its own. Each line becomes an
// nftables "ct helper" object in table inet bgprouter and a rule that attaches it
// to new connections to that port, in prerouting after destination NAT. The
// helper reads the control connection, expects the data connections it
// announces (FTP PORT/PASV, SIP media, H.245, PPTP GRE, TFTP data), and with
// NAT the kernel's NAT helper rewrites the addresses in the payload. The
// firewall accepts the expected connections as "related" (fwStateRules), before
// any access list of the forward path.
//
// A helper reads payloads in the kernel: it needs kernel connection tracking, so
// under VPP the ports go to the kernel (vppFirewallConflict).
// ============================================================================

import (
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"runtime"
	"slices"
	"strings"
	"sync"
)

// CTHelper is one "ip nat service" line.
type CTHelper struct {
	Service string `json:"service"`            // ftp, tftp, sip, h323, pptp, irc
	Proto   string `json:"protocol,omitempty"` // tcp or udp, with Port
	Port    int    `json:"port,omitempty"`     // 0: the service's standard ports
}

// ctHelperKind is a kernel helper: its nftables type name for a protocol.
type ctHelperKind struct {
	Std   []ctHelperPort // standard ports
	Types map[string]string
}

type ctHelperPort struct {
	Proto string
	Port  int
}

var ctHelperKinds = map[string]ctHelperKind{
	"ftp":  {[]ctHelperPort{{"tcp", 21}}, map[string]string{"tcp": "ftp"}},
	"tftp": {[]ctHelperPort{{"udp", 69}}, map[string]string{"udp": "tftp"}},
	"sip":  {[]ctHelperPort{{"udp", 5060}, {"tcp", 5060}}, map[string]string{"udp": "sip", "tcp": "sip"}},
	"h323": {[]ctHelperPort{{"tcp", 1720}, {"udp", 1719}}, map[string]string{"tcp": "Q.931", "udp": "RAS"}},
	"pptp": {[]ctHelperPort{{"tcp", 1723}}, map[string]string{"tcp": "pptp"}},
	"irc":  {[]ctHelperPort{{"tcp", 6667}}, map[string]string{"tcp": "irc"}},
}

// ctHelperRule is one helper object and the rule that assigns it.
type ctHelperRule struct {
	Service, Type, Proto string
	Port                 int
}

func (r ctHelperRule) obj() string { return fmt.Sprintf("%s_%s_%d", r.Service, r.Proto, r.Port) }
func (r ctHelperRule) key() string {
	return fmt.Sprintf("nat service %s %s %d", r.Service, r.Proto, r.Port)
}

// text is the IOS line.
func (h CTHelper) text() string {
	if h.Port == 0 {
		return "ip nat service " + h.Service
	}
	return fmt.Sprintf("ip nat service %s %s port %d", h.Service, h.Proto, h.Port)
}

// planCTHelpers checks the lines and expands them, one rule per protocol and port.
func planCTHelpers(hs []CTHelper) ([]ctHelperRule, error) {
	var out []ctHelperRule
	seen := map[string]bool{}
	for _, h := range hs {
		k, ok := ctHelperKinds[h.Service]
		if !ok {
			return nil, fmt.Errorf("ip nat service %s: unknown service (ftp, tftp, sip, h323, pptp, irc)", h.Service)
		}
		ports := k.Std
		if h.Port != 0 || h.Proto != "" {
			if h.Port < 1 || h.Port > 65535 {
				return nil, fmt.Errorf("%s: bad port %d", h.text(), h.Port)
			}
			if k.Types[h.Proto] == "" {
				return nil, fmt.Errorf("%s: %s runs over %s", h.text(), h.Service, strings.Join(sortedKeys(k.Types), " or "))
			}
			ports = []ctHelperPort{{h.Proto, h.Port}}
		}
		for _, p := range ports {
			id := p.Proto + fmt.Sprint(p.Port)
			if seen[id] {
				return nil, fmt.Errorf("%s: %s port %d already has a service", h.text(), p.Proto, p.Port)
			}
			seen[id] = true
			out = append(out, ctHelperRule{Service: h.Service, Type: k.Types[p.Proto], Proto: p.Proto, Port: p.Port})
		}
	}
	return out, nil
}

// nftCTHelpers writes the helper objects and their chain into table inet bgprouter.
func nftCTHelpers(hs []CTHelper, w func(string, ...any)) error {
	rules, err := planCTHelpers(hs)
	if err != nil || len(rules) == 0 {
		return err
	}
	for _, r := range rules {
		w("  ct helper %s { type %s protocol %s; l3proto inet; }", r.obj(), nftQuote(r.Type), r.Proto)
	}
	w("  chain ct_helpers {")
	// after destination NAT (-100), so a port forward's inside port counts, and
	// before the connection is confirmed
	w("    type filter hook prerouting priority filter; policy accept;")
	for _, r := range rules {
		w("    meta l4proto %s th dport %d ct state new counter ct helper set %s comment %s", r.Proto, r.Port, nftQuote(r.obj()), nftQuote(r.key()))
	}
	w("  }")
	return nil
}

// CTHelperView is one helper in "show conntrack helpers".
type CTHelperView struct {
	Service     string `json:"service"`
	Helper      string `json:"helper"` // the kernel's helper name
	Protocol    string `json:"protocol"`
	Port        int    `json:"port"`
	Connections uint64 `json:"connections"` // connections it was attached to
	// NAT is whether the kernel's NAT part of the helper (nf_nat_SERVICE) is loaded
	NAT bool `json:"nat"`
}

// CTHelpersView is "show conntrack helpers".
type CTHelpersView struct {
	Helpers      []CTHelperView `json:"helpers"`
	Expectations []string       `json:"expectations"` // /proc/net/nf_conntrack_expect
}

func ctHelpersView(c *Config, cnt map[string]fwCount) CTHelpersView {
	v := CTHelpersView{Helpers: []CTHelperView{}, Expectations: []string{}}
	if c.Firewall != nil {
		rules, _ := planCTHelpers(c.Firewall.NATServices)
		for _, r := range rules {
			v.Helpers = append(v.Helpers, CTHelperView{Service: r.Service, Helper: r.Type, Protocol: r.Proto, Port: r.Port, Connections: cnt[r.key()].Packets,
				NAT: ctModuleLoaded(ctHelperModule(r.Service, "nat"))})
		}
	}
	if data, err := os.ReadFile("/proc/net/nf_conntrack_expect"); err == nil {
		for _, l := range strings.Split(strings.TrimSpace(string(data)), "\n") {
			if l != "" {
				v.Expectations = append(v.Expectations, strings.Join(strings.Fields(l), " "))
			}
		}
	}
	return v
}

// ctHelperGrammar is "ip nat service SERVICE [tcp|udp port N]".
func ctHelperGrammar() *cliNode {
	set := func(b *iosB, t []string) error {
		h := CTHelper{Service: t[3]}
		if len(t) == 7 {
			h.Proto, h.Port = t[4], atoi(t[6])
		}
		if _, err := planCTHelpers([]CTHelper{h}); err != nil {
			return err
		}
		f := b.fw()
		if slices.Contains(f.NATServices, h) {
			return nil
		}
		f.NATServices = append(f.NATServices, h)
		return nil
	}
	var svcs []*cliNode
	for _, s := range sortedKeys(ctHelperKinds) {
		var protos []*cliNode
		for _, p := range sortedKeys(ctHelperKinds[s].Types) {
			protos = append(protos, kw(p, strings.ToUpper(p)+" port", kw("port", "Port number", param("<1-65535>", "Port").set(set).many())))
		}
		svcs = append(svcs, kw(s, strings.ToUpper(s)+" helper on its standard ports", protos...).set(set).many())
	}
	return kw("service", "Connection tracking helpers (ALGs), off by default", svcs...)
}

func renderCTHelpers(f *FirewallConfig, w func(int, string, ...any)) {
	for _, h := range f.NATServices {
		w(0, "%s", h.text())
	}
}

func (c *cliCtx) showCTHelpers() error {
	var v CTHelpersView
	if err := c.get("/api/conntrack/helpers", &v); err != nil {
		return err
	}
	if len(v.Helpers) == 0 {
		fmt.Fprintln(c.out, "No connection tracking helpers configured (ip nat service)")
	} else {
		t := c.tab()
		fmt.Fprintln(t, "Service\tHelper\tProtocol\tPort\tConnections\tNAT")
		for _, h := range v.Helpers {
			nat := "yes"
			if !h.NAT {
				nat = "no (nf_nat_" + h.Service + " not loaded)"
			}
			fmt.Fprintf(t, "%s\t%s\t%s\t%d\t%d\t%s\n", h.Service, h.Helper, h.Protocol, h.Port, h.Connections, nat)
		}
		t.Flush()
	}
	fmt.Fprintf(c.out, "\nExpected connections: %d\n", len(v.Expectations))
	for _, e := range v.Expectations {
		fmt.Fprintf(c.out, "  %s\n", e)
	}
	return nil
}

// ctHelperModule is the kernel module of a service's helper: "conntrack" reads
// the control connection, "nat" rewrites the addresses in it. The kernel loads
// the first itself when the ct helper object is created; the second only when
// asked, and without it FTP through NAT announces the inside address.
func ctHelperModule(svc, part string) string {
	return "nf_" + part + "_" + svc
}

// ctModuleLoaded reports whether a module is in the kernel.
func ctModuleLoaded(m string) bool {
	_, err := os.Stat("/sys/module/" + m)
	return err == nil
}

var ctModuleWarned sync.Map

// loadCTHelperModules loads the NAT part of each configured helper, best effort:
// a module that cannot be loaded is warned about once and shown in "show
// conntrack helpers", and the helper still tracks the connections it expects.
func loadCTHelperModules(c *Config) {
	if c.Firewall == nil || runtime.GOOS != "linux" {
		return
	}
	for m, err := range ctLoadModules(c.Firewall.NATServices, ctModuleLoaded, func(m string) error { return exec.Command("modprobe", m).Run() }) {
		if _, done := ctModuleWarned.LoadOrStore(m, true); !done {
			slog.Warn("conntrack helper: the kernel cannot rewrite addresses for this service behind NAT",
				"module", m, "err", err)
		}
	}
}

// ctLoadModules loads the missing NAT modules of the helpers, each once, and
// returns those that are still missing, with the error modprobe gave.
func ctLoadModules(hs []CTHelper, loaded func(string) bool, modprobe func(string) error) map[string]error {
	missing := map[string]error{}
	seen := map[string]bool{}
	for _, h := range hs {
		m := ctHelperModule(h.Service, "nat")
		if seen[m] || loaded(m) {
			continue
		}
		seen[m] = true
		err := modprobe(m)
		if err == nil && !loaded(m) {
			err = fmt.Errorf("modprobe %s succeeded but the module is not loaded", m)
		}
		if err != nil {
			missing[m] = err
		}
	}
	return missing
}
