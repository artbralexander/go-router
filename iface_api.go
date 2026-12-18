package main

import (
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"sort"
	"strconv"
	"strings"
)

// The interfaces area's endpoints: clearing counters, and the ARP and ND tables.

func (r *Router) ifaceAPI(mux *http.ServeMux, js func(http.ResponseWriter, any)) {
	mux.HandleFunc("/api/interfaces/clear-counters", func(w http.ResponseWriter, req *http.Request) {
		if req.Method != http.MethodPost {
			http.Error(w, "POST only", http.StatusMethodNotAllowed)
			return
		}
		all, err := r.allInterfaceViews()
		if err != nil {
			http.Error(w, err.Error(), 500)
			return
		}
		name := req.URL.Query().Get("interface")
		n := ifStats.clear(all, name)
		if name != "" && n == 0 {
			http.Error(w, "no interface "+name, 404)
			return
		}
		js(w, map[string]int{"cleared": n})
	})
	neighbors := func(w http.ResponseWriter, req *http.Request) ([]NeighborEntry, string, bool) {
		q := req.URL.Query()
		fam := q.Get("family")
		if fam != "ipv4" && fam != "ipv6" {
			http.Error(w, "family must be ipv4 or ipv6", 400)
			return nil, "", false
		}
		vrf := q.Get("vrf")
		if vrf != "" && !slices.ContainsFunc(r.config().VRFs, func(v VRFConfig) bool { return v.Name == vrf }) {
			http.Error(w, "no vrf "+vrf, 404)
			return nil, "", false
		}
		ns, err := readNeighbors(fam, vrf, q.Get("interface"), r.config())
		if err != nil {
			http.Error(w, err.Error(), 500)
			return nil, "", false
		}
		return ns, fam, true
	}
	mux.HandleFunc("/api/neighbors", func(w http.ResponseWriter, req *http.Request) {
		if ns, _, ok := neighbors(w, req); ok {
			js(w, ns)
		}
	})
	mux.HandleFunc("/api/neighbors/clear", func(w http.ResponseWriter, req *http.Request) {
		if req.Method != http.MethodPost {
			http.Error(w, "POST only", http.StatusMethodNotAllowed)
			return
		}
		ns, fam, ok := neighbors(w, req)
		if !ok {
			return
		}
		devs := map[string]bool{}
		for _, n := range ns {
			devs[n.Interface] = true
		}
		if dev := req.URL.Query().Get("interface"); dev != "" {
			devs = map[string]bool{dev: true}
		}
		flag := "-4"
		if fam == "ipv6" {
			flag = "-6"
		}
		names := make([]string, 0, len(devs))
		for d := range devs {
			names = append(names, d)
		}
		sort.Strings(names)
		for _, d := range names {
			// "flush" leaves permanent (static) entries alone
			if err := ipCmd(flag, "neigh", "flush", "dev", d); err != nil {
				http.Error(w, err.Error(), 500)
				return
			}
		}
		js(w, map[string]int{"interfaces": len(names)})
	})
	mux.HandleFunc("/api/l2/clear-mac", func(w http.ResponseWriter, req *http.Request) {
		if req.Method != http.MethodPost {
			http.Error(w, "POST only", http.StatusMethodNotAllowed)
			return
		}
		q := req.URL.Query()
		vlan := 0
		if v := q.Get("vlan"); v != "" {
			if vlan = atoiDef(v); vlan < 1 || vlan > 4094 {
				http.Error(w, "vlan must be 1-4094", 400)
				return
			}
		}
		cmds, err := planClearMAC(managedBridges(r.config()), bridgeMaster, vlan, q.Get("interface"))
		if err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		for _, c := range cmds {
			if out, err := execRunner(c...); err != nil {
				http.Error(w, fmt.Sprintf("%s: %v: %s", strings.Join(c, " "), err, out), 500)
				return
			}
		}
		js(w, map[string]int{"bridges": len(cmds)})
	})
}

// managedBridges are the bridges whose MAC tables "clear mac address-table" flushes:
// the switch bridge and the bridge groups that exist.
func managedBridges(c *Config) []string {
	var out []string
	if c.L2 == nil {
		return nil
	}
	cand := []string{switchBridge}
	for _, b := range c.L2.Bridges {
		cand = append(cand, bridgeDev(b.ID))
	}
	for _, b := range cand {
		if _, err := os.Stat("/sys/class/net/" + b + "/bridge"); err == nil {
			out = append(out, b)
		}
	}
	return out
}

// bridgeMaster is the bridge a port belongs to, or "".
func bridgeMaster(dev string) string {
	t, err := os.Readlink("/sys/class/net/" + dev + "/master")
	if err != nil {
		return ""
	}
	return filepath.Base(t)
}

// planClearMAC returns the commands that flush the learned (dynamic) entries of the
// managed bridges, optionally of one VLAN or one port. Static entries stay.
func planClearMAC(bridges []string, master func(string) string, vlan int, dev string) ([][]string, error) {
	if dev != "" {
		br := master(dev)
		if !slices.Contains(bridges, br) {
			return nil, fmt.Errorf("%s is not a port of a switch or bridge group", dev)
		}
		bridges = []string{br}
	}
	if len(bridges) == 0 {
		return nil, fmt.Errorf("no switch or bridge group is configured")
	}
	var out [][]string
	for _, br := range bridges {
		c := []string{"bridge", "fdb", "flush", "dev", br}
		if dev != "" {
			c = append(c, "brport", dev)
		}
		if vlan != 0 {
			c = append(c, "vlan", strconv.Itoa(vlan))
		}
		out = append(out, append(c, "dynamic"))
	}
	return out, nil
}

// readNeighbors lists one family's neighbor table in one routing table: the devices in
// the VRF, or for the default table the devices in no VRF.
func readNeighbors(family, vrf, dev string, c *Config) ([]NeighborEntry, error) {
	if runtime.GOOS != "linux" {
		return nil, fmt.Errorf("neighbor tables are only available on Linux")
	}
	flag := "-4"
	if family == "ipv6" {
		flag = "-6"
	}
	out, err := execRunner("ip", "-j", flag, "neigh", "show")
	if err != nil {
		return nil, fmt.Errorf("ip neigh: %v: %s", err, out)
	}
	ns, err := parseIPNeigh(out)
	if err != nil {
		return nil, err
	}
	links := map[string]l2Link{}
	if b, err := execRunner("ip", "-j", "-d", "link", "show"); err == nil {
		links, _ = parseIPLinks(b)
	}
	return filterNeighbors(ns, links, c, vrf, dev), nil
}

// filterNeighbors keeps the entries on the given device, or on the devices of a VRF.
func filterNeighbors(ns []NeighborEntry, links map[string]l2Link, c *Config, vrf, dev string) []NeighborEntry {
	isVRF := map[string]bool{}
	for _, v := range c.VRFs {
		isVRF[v.Name] = true
	}
	for n, l := range links {
		if l.Kind == "vrf" {
			isVRF[n] = true
		}
	}
	// a bridge port's master is the bridge: follow it to the VRF
	vrfOf := func(d string) string {
		for i := 0; i < 4 && d != ""; i++ {
			m := links[d].Master
			if isVRF[m] {
				return m
			}
			d = m
		}
		return ""
	}
	out := []NeighborEntry{}
	for _, n := range ns {
		if dev != "" && n.Interface != dev || vrfOf(n.Interface) != vrf {
			continue
		}
		out = append(out, n)
	}
	return out
}
