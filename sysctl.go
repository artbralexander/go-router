package main

// ============================================================================
// Kernel parameters (VyOS "system sysctl parameter"; IOS has none, so the
// command is an extension):
//
//	sysctl net.ipv4.tcp_syncookies 1
//	sysctl net.core.rmem_max 8388608
//	sysctl net.ipv4.ip_local_port_range 32768 60999
//	sysctl net/ipv4/conf/eth0.100/arp_filter 1     ! slashes when a name has a dot
//
// Each setting is written to /proc/sys when it is configured. The value found
// before the first change is kept next to the API socket (api.sock.sysctl-saved.json), so that
// removing the setting puts it back, also after a daemon restart (a reboot
// clears both). Parameters the router itself manages (forwarding, rp_filter,
// conntrack, MPLS, proxy ARP, ...) are refused, naming the command that owns
// them: two owners would undo each other's writes.
// ============================================================================

import (
	"encoding/json"
	"fmt"
	"log/slog"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
)

// SysctlSetting is one "sysctl NAME VALUE".
type SysctlSetting struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

var sysctlNameRE = regexp.MustCompile(`^(net|kernel|vm|fs|dev|user|abi)([./][A-Za-z0-9_@:+-]+(\.[0-9]+)*)+$`)

// sysctlManaged are the parameters the router sets itself: a pattern on the
// slash form ("*" is one path element) and the command that owns it.
var sysctlManaged = []struct{ pattern, owner string }{
	{"net/ipv4/ip_forward", "ip routing"},
	{"net/ipv4/conf/*/forwarding", "ip routing"},
	{"net/ipv6/conf/*/forwarding", "ipv6 unicast-routing"},
	{"net/ipv4/conf/*/rp_filter", "VRF, VPP door and MAP border relay interfaces"},
	{"net/ipv4/conf/*/accept_local", "VRF interfaces"},
	{"net/ipv4/conf/*/proxy_arp", "ip proxy-arp"},
	{"net/ipv4/conf/*/arp_ignore", "VRRP, anycast gateways"},
	{"net/ipv4/conf/*/arp_announce", "VRRP, anycast gateways"},
	{"net/ipv4/conf/*/send_redirects", "ip redirects"},
	{"net/ipv6/conf/*/accept_ra", "ipv6 address autoconfig"},
	{"net/ipv6/conf/*/proxy_ndp", "ipv6 nd proxy"},
	{"net/ipv6/conf/*/keep_addr_on_down", "interfaces"},
	{"net/ipv6/conf/*/disable_ipv6", "interfaces"},
	{"net/ipv4/tcp_l3mdev_accept", "VRFs"},
	{"net/ipv4/udp_l3mdev_accept", "VRFs"},
	{"net/ipv4/raw_l3mdev_accept", "VRFs"},
	{"net/mpls/**", "mpls ip"},
	{"net/netfilter/**", "ip nat translation and the firewall"},
	{"net/core/bpf_jit_enable", "eBPF fast paths"},
	{"vm/nr_hugepages", "dataplane vpp"},
	{"kernel/hostname", "hostname"},
	{"kernel/domainname", "ip domain name"},
}

// sysctlPath is the parameter's path under /proc/sys.
func sysctlPath(name string) string {
	if strings.Contains(name, "/") {
		return name
	}
	return strings.ReplaceAll(name, ".", "/")
}

// sysctlOwner names who manages the parameter ("" if nobody).
func sysctlOwner(path string) string {
	el := strings.Split(path, "/")
	for _, m := range sysctlManaged {
		pe := strings.Split(m.pattern, "/")
		ok := true
		for i, p := range pe {
			if p == "**" {
				ok = len(el) > i
				break
			}
			if i >= len(el) || p != "*" && p != el[i] || i == len(pe)-1 && len(el) != len(pe) {
				ok = false
				break
			}
		}
		if ok {
			return m.owner
		}
	}
	return ""
}

// sysctlValue is the value as the kernel prints it, for comparison: fields
// separated by one space.
func sysctlValue(v string) string { return strings.Join(strings.Fields(v), " ") }

func validateSysctls(list []SysctlSetting) error {
	seen := map[string]bool{}
	for _, s := range list {
		if !sysctlNameRE.MatchString(s.Name) || strings.Contains(s.Name, "..") || strings.Contains(s.Name, "//") {
			return fmt.Errorf("sysctl %q: not a kernel parameter name (net., kernel., vm., fs., dev., user., abi.)", s.Name)
		}
		p := sysctlPath(s.Name)
		if seen[p] {
			return fmt.Errorf("sysctl %s is configured twice", s.Name)
		}
		seen[p] = true
		if o := sysctlOwner(p); o != "" {
			return fmt.Errorf("sysctl %s: managed by the router (%s), not settable here", s.Name, o)
		}
		if v := sysctlValue(s.Value); v == "" || len(v) > 256 || strings.IndexFunc(v, func(r rune) bool { return r < ' ' || r == 0x7f }) >= 0 {
			return fmt.Errorf("sysctl %s: bad value %q", s.Name, s.Value)
		}
	}
	return nil
}

// sysctlGrammar is "sysctl NAME VALUE".
func sysctlGrammar() *cliNode {
	return kw("sysctl", "Set a kernel parameter (extension)",
		param("WORD", "Parameter, as net.ipv4.tcp_syncookies (slashes if a name has a dot)",
			param("LINE", "Value").set(func(b *iosB, t []string) error {
				s := SysctlSetting{Name: t[1], Value: sysctlValue(t[2])}
				b.c.Sysctls = append(slices.DeleteFunc(b.c.Sysctls, func(x SysctlSetting) bool {
					return sysctlPath(x.Name) == sysctlPath(s.Name)
				}), s)
				return nil
			}).many()))
}

func renderSysctls(c *Config, w func(int, string, ...any), sep func()) {
	for _, s := range c.Sysctls {
		w(0, "sysctl %s %s", s.Name, s.Value)
	}
	if len(c.Sysctls) > 0 {
		sep()
	}
}

// ---------------------------------------------------------------- runtime

var (
	sysctlMu sync.Mutex
	// sysctlRoot is /proc/sys; tests point it elsewhere
	sysctlRoot = "/proc/sys"
	// sysctlSaved keeps the values found before the first change. It sits next to the
	// instance's API socket (sysctlUseAPI), so two daemons on one filesystem (a lab
	// with a peer in a network namespace) do not restore and delete each other's.
	sysctlSaved = defaultAPISocket + ".sysctl-saved.json"
	// sysctlErrs are the settings the kernel refused at the last apply
	sysctlErrs = map[string]string{}
)

// sysctlOldSaved is where releases before the per-socket file kept the saved values.
const sysctlOldSaved = "/run/bgprouter/sysctl-saved.json"

// sysctlUseAPI keeps the saved values next to the API socket api. A daemon on the
// default socket takes over a file left at the old place (an upgrade without reboot).
func sysctlUseAPI(api string) {
	sysctlMu.Lock()
	defer sysctlMu.Unlock()
	sysctlSaved = api + ".sysctl-saved.json"
	if api == defaultAPISocket {
		if _, err := os.Stat(sysctlSaved); os.IsNotExist(err) {
			_ = os.Rename(sysctlOldSaved, sysctlSaved)
		}
	}
}

func sysctlRead(path string) (string, error) {
	b, err := os.ReadFile(filepath.Join(sysctlRoot, path))
	return sysctlValue(string(b)), err
}

func sysctlWrite(path, val string) error {
	if cur, err := sysctlRead(path); err == nil && cur == sysctlValue(val) {
		return nil
	}
	return os.WriteFile(filepath.Join(sysctlRoot, path), []byte(val), 0o644)
}

// sysctlApply makes the kernel match the list and restores what is no longer
// configured. A parameter the kernel refuses (absent, read-only in a container)
// is logged and shown; the others still apply.
func sysctlApply(list []SysctlSetting) {
	sysctlMu.Lock()
	defer sysctlMu.Unlock()
	saved := map[string]string{}
	if b, err := os.ReadFile(sysctlSaved); err == nil {
		if json.Unmarshal(b, &saved) != nil {
			slog.Warn("sysctl: ignoring a damaged file of saved values", "file", sysctlSaved)
			saved = map[string]string{}
		}
	}
	want := map[string]string{}
	for _, s := range list {
		want[sysctlPath(s.Name)] = s.Value
	}
	errs := map[string]string{}
	for _, k := range slices.Sorted(maps.Keys(want)) {
		if _, ok := saved[k]; !ok {
			cur, err := sysctlRead(k)
			if err != nil {
				errs[k] = err.Error()
				slog.Warn("sysctl: cannot read parameter", "sysctl", k, "err", err)
				continue
			}
			saved[k] = cur
		}
		if err := sysctlWrite(k, want[k]); err != nil {
			errs[k] = err.Error()
			slog.Warn("sysctl: kernel refused value", "sysctl", k, "value", want[k], "err", err)
		} else {
			slog.Info("sysctl: set", "sysctl", k, "value", want[k])
		}
	}
	for _, k := range slices.Sorted(maps.Keys(saved)) {
		if _, ok := want[k]; ok {
			continue
		}
		if err := sysctlWrite(k, saved[k]); err != nil {
			slog.Warn("sysctl: cannot restore parameter", "sysctl", k, "value", saved[k], "err", err)
			if os.IsNotExist(err) {
				delete(saved, k) // the device is gone: nothing to restore
			}
			continue
		}
		slog.Info("sysctl: restored", "sysctl", k, "value", saved[k])
		delete(saved, k)
	}
	if len(saved) == 0 {
		os.Remove(sysctlSaved)
	} else if b, err := json.Marshal(saved); err == nil {
		if err := os.MkdirAll(filepath.Dir(sysctlSaved), 0o755); err == nil {
			err = os.WriteFile(sysctlSaved, b, 0o644)
		}
		if err != nil {
			slog.Warn("sysctl: cannot remember the original values", "file", sysctlSaved, "err", err)
		}
	}
	sysctlErrs = errs
}

// SysctlView is one row of "show sysctl".
type SysctlView struct {
	Name     string `json:"name"`
	Value    string `json:"value"`              // configured
	Current  string `json:"current"`            // in the kernel now
	Original string `json:"original,omitempty"` // restored on removal
	Error    string `json:"error,omitempty"`
}

func sysctlViews(list []SysctlSetting) []SysctlView {
	sysctlMu.Lock()
	defer sysctlMu.Unlock()
	saved := map[string]string{}
	if b, err := os.ReadFile(sysctlSaved); err == nil {
		json.Unmarshal(b, &saved)
	}
	out := []SysctlView{}
	for _, s := range list {
		p := sysctlPath(s.Name)
		v := SysctlView{Name: s.Name, Value: s.Value, Original: saved[p], Error: sysctlErrs[p]}
		if cur, err := sysctlRead(p); err == nil {
			v.Current = cur
		} else if v.Error == "" {
			v.Error = err.Error()
		}
		out = append(out, v)
	}
	return out
}

func (r *Router) sysctlAPI(mux *apiMux, js func(http.ResponseWriter, any)) {
	mux.HandleFunc("/api/system/sysctl", func(w http.ResponseWriter, _ *http.Request) {
		js(w, sysctlViews(r.config().Sysctls))
	})
}

func (c *cliCtx) showSysctl() error {
	var vs []SysctlView
	if err := c.get("/api/system/sysctl", &vs); err != nil {
		return err
	}
	if len(vs) == 0 {
		fmt.Fprintln(c.out, "No kernel parameters configured")
		return nil
	}
	fmt.Fprintf(c.out, "%-40s %-20s %-20s %s\n", "Parameter", "Configured", "Kernel", "Original")
	for _, v := range vs {
		state := v.Original
		if v.Error != "" {
			state = "error: " + v.Error
		} else if v.Current != v.Value {
			state += " (differs)"
		}
		fmt.Fprintf(c.out, "%-40s %-20s %-20s %s\n", v.Name, v.Value, v.Current, state)
	}
	return nil
}
