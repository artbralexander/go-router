package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"os"
	"os/exec"
	"runtime"
	"slices"
	"strings"
)

type l2Runner func(args ...string) ([]byte, error)

// execRunner runs a command. It returns standard output only, unless the
// command fails: then standard error too, for the message. Notices on
// standard error must not reach a parser: Ubuntu's iproute2 prints "info:
// Using default fan map value" whenever a VXLAN device exists, in the middle
// of "ip -j link" output.
func execRunner(args ...string) ([]byte, error) {
	var stdout, stderr bytes.Buffer
	cmd := exec.Command(args[0], args[1:]...)
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		return append(stdout.Bytes(), stderr.Bytes()...), err
	}
	return stdout.Bytes(), nil
}

// applyL2 makes the kernel match the layer 2 configuration.
func applyL2(cfg *Config) error {
	if runtime.GOOS != "linux" {
		if cfg.L2 != nil {
			return fmt.Errorf("layer 2 configuration is only supported on Linux")
		}
		return nil
	}
	l2Mu.Lock()
	defer l2Mu.Unlock()
	stpBeforeL2(cfg)
	defer stpAfterL2(cfg)
	defer keepBridgeMACs(sysfsBridges{}, execRunner) // before spanning tree reads them
	return applyL2With(cfg, execRunner)
}

// bridgeInfo reads the kernel's bridges for keepBridgeMACs.
type bridgeInfo interface {
	names() []string              // of all interfaces
	attr(dev, file string) string // /sys/class/net/DEV/FILE
	ports(dev string) int
}

type sysfsBridges struct{}

func (sysfsBridges) names() []string { return slices.Sorted(maps.Keys(linkIndexes())) }
func (sysfsBridges) attr(dev, file string) string {
	return readTrim("/sys/class/net/" + dev + "/" + file)
}
func (sysfsBridges) ports(dev string) int {
	l, _ := os.ReadDir("/sys/class/net/" + dev + "/brif")
	return len(l)
}

const netAddrSet = "3" // addr_assign_type of an address that somebody set

// keepBridgeMACs fixes the MAC address of the switch and of the bridge groups. A bridge has
// the lowest one of its ports, and another one when a port comes or goes; with it change the
// VLAN interfaces, which are the hosts' gateways, and the bridge's ID in the spanning tree.
// The address it has with its first ports is set as its own, which lasts until the bridge is
// made again. That of a bridge without ports is random and not worth keeping.
func keepBridgeMACs(b bridgeInfo, run l2Runner) {
	for _, dev := range b.names() {
		if dev != switchBridge && !bgIfRE.MatchString(dev) || b.attr(dev, "ifalias") != l2Alias ||
			b.attr(dev, "addr_assign_type") == netAddrSet || b.ports(dev) == 0 {
			continue
		}
		mac := b.attr(dev, "address")
		if out, err := run("ip", "link", "set", "dev", dev, "address", mac); err != nil {
			slog.Warn("the bridge's MAC address may change with its ports", "proto", "l2", "bridge", dev, "err", strings.TrimSpace(string(out)))
			continue
		}
		slog.Info("bridge keeps its MAC address", "proto", "l2", "bridge", dev, "mac", mac)
	}
}

func applyL2With(cfg *Config, run l2Runner) error {
	dot1xL2.Lock() // port access control changes VLANs, errdisable.go links
	defer dot1xL2.Unlock()
	st, err := readL2State(run)
	if err != nil {
		if cfg.L2 == nil && !slices.ContainsFunc(cfg.Interfaces, func(ic InterfaceConf) bool {
			_, _, ok := subInterface(ic.Name)
			return ok
		}) {
			return nil // nothing to clean up and no tools: not a layer 2 system
		}
		return err // subinterfaces to create
	}
	cmds, err := planL2Held(cfg, st, sysfsIfindex)
	if err != nil {
		return err
	}
	return runL2(cmds, run)
}

// planL2Held is planL2 with what is decided while the router runs: the VLANs of authorized
// hosts, the private VLAN ports that are guarded, and the ports that must stay down. The
// caller holds dot1xL2 until the commands have run.
func planL2Held(cfg *Config, st l2State, index func(string) int) ([]l2Cmd, error) {
	cfg = dot1xOverlay(cfg)
	st.Held, st.Fenced = dot1xHeld(cfg, index, vpcHeld(cfg, mhHeld(cfg))), pvlanFence.get()
	st.Rings = erpsFence.get(index)
	for p := range errDisabled.held() { // errdisable.go
		if st.Held == nil {
			st.Held = map[string]bool{}
		}
		st.Held[p] = true
	}
	st.UserSTPRefused = stpUserRefused()
	return planL2(cfg, st)
}

// runL2 runs every command; failures are collected so one bad port does not stop the rest.
func runL2(cmds []l2Cmd, run l2Runner) error { return execL2(cmds, run, slog.Warn) }

// execL2 is runL2 with a choice of how loud a failure is.
func execL2(cmds []l2Cmd, run l2Runner, log func(string, ...any)) error {
	var errs []error
	for _, c := range cmds {
		out, err := run(c.Args...)
		if err == nil {
			continue
		}
		msg := strings.TrimSpace(string(out))
		if strings.Contains(msg, "File exists") || strings.Contains(msg, "already") && strings.Contains(msg, "exist") {
			continue
		}
		if c.Soft {
			log("layer 2 command failed", "proto", "l2", "cmd", c.String(), "err", msg)
			continue
		}
		errs = append(errs, fmt.Errorf("%s: %w: %s", c, err, msg))
		log("layer 2 command failed", "proto", "l2", "cmd", c.String(), "err", msg)
	}
	return errors.Join(errs...)
}

// ---------------------------------------------------------------- reading the kernel

func readL2State(run l2Runner) (l2State, error) {
	st := l2State{Links: map[string]l2Link{}, PortVLANs: map[string]map[int]vlanFlags{}, StaticFDB: map[string]bool{}}
	out, err := run("ip", "-j", "-d", "link", "show")
	if err != nil {
		return st, fmt.Errorf("ip link: %w", err)
	}
	if st.Links, err = parseIPLinks(out); err != nil {
		return st, err
	}
	if out, err = run("bridge", "-j", "vlan", "show"); err == nil {
		st.PortVLANs, _ = parseBridgeVLANs(out)
	}
	if out, err = run("bridge", "-j", "fdb", "show"); err == nil {
		fdb, _ := parseFDB(out)
		for _, e := range fdb {
			if e.State == "static" && managedRE.MatchString(e.Master) && st.Links[e.Master].Alias == l2Alias {
				st.StaticFDB[fdbKey(e.MAC, e.VLAN, e.Dev)] = true
			}
		}
	}
	return st, nil
}

func parseIPLinks(b []byte) (map[string]l2Link, error) {
	var raw []struct {
		Name     string `json:"ifname"`
		Master   string `json:"master"`
		Alias    string `json:"ifalias"`
		LinkInfo struct {
			Kind string `json:"info_kind"`
			Data struct {
				Mode     string   `json:"mode"`
				LACPRate string   `json:"ad_lacp_rate"`
				Hash     string   `json:"xmit_hash_policy"`
				VLANID   int      `json:"id"`
				Protocol string   `json:"protocol"`
				MIIMon   int      `json:"miimon"`
				ARPInt   int      `json:"arp_interval"`
				ARPTgt   []string `json:"arp_ip_target"`
				MinLinks int      `json:"min_links"`
				Primary  string   `json:"primary"`
				SysPrio  int      `json:"ad_actor_sys_prio"`
				SysMAC   string   `json:"ad_actor_system"`
				PortKey  int      `json:"ad_user_port_key"`
				Snoop    *int     `json:"mcast_snooping"`
				Querier  int      `json:"mcast_querier"`
				STP      int      `json:"stp_state"`
			} `json:"info_data"`
		} `json:"linkinfo"`
		Link string `json:"link"`
	}
	if err := json.Unmarshal(b, &raw); err != nil {
		return nil, fmt.Errorf("ip link output: %w", err)
	}
	out := map[string]l2Link{}
	for _, r := range raw {
		out[r.Name] = l2Link{Kind: r.LinkInfo.Kind, Master: r.Master, Alias: r.Alias,
			BondMode: r.LinkInfo.Data.Mode, LACPRate: r.LinkInfo.Data.LACPRate, Hash: r.LinkInfo.Data.Hash,
			VLAN: r.LinkInfo.Data.VLANID, Parent: r.Link, Proto: r.LinkInfo.Data.Protocol,
			MIIMon: r.LinkInfo.Data.MIIMon, ARPInterval: r.LinkInfo.Data.ARPInt, ARPTargets: r.LinkInfo.Data.ARPTgt,
			MinLinks: r.LinkInfo.Data.MinLinks, Primary: r.LinkInfo.Data.Primary, SysPrio: r.LinkInfo.Data.SysPrio, SysMAC: r.LinkInfo.Data.SysMAC, PortKey: r.LinkInfo.Data.PortKey,
			SnoopOff: r.LinkInfo.Data.Snoop != nil && *r.LinkInfo.Data.Snoop == 0, Querier: r.LinkInfo.Data.Querier == 1,
			STP: r.LinkInfo.Data.STP}
	}
	return out, nil
}

func parseBridgeVLANs(b []byte) (map[string]map[int]vlanFlags, error) {
	var raw []struct {
		Name  string `json:"ifname"`
		VLANs []struct {
			VLAN  int      `json:"vlan"`
			End   int      `json:"vlanEnd"`
			Flags []string `json:"flags"`
		} `json:"vlans"`
	}
	if err := json.Unmarshal(b, &raw); err != nil {
		return nil, err
	}
	out := map[string]map[int]vlanFlags{}
	for _, r := range raw {
		m := out[r.Name]
		if m == nil {
			m = map[int]vlanFlags{}
			out[r.Name] = m
		}
		for _, v := range r.VLANs {
			var f vlanFlags
			for _, fl := range v.Flags {
				switch fl {
				case "PVID":
					f.PVID = true
				case "Egress Untagged":
					f.Untagged = true
				}
			}
			for id := v.VLAN; id <= max(v.End, v.VLAN); id++ {
				m[id] = f
			}
		}
	}
	return out, nil
}

type fdbEntry struct {
	MAC    string   `json:"mac"`
	Dev    string   `json:"ifname"`
	VLAN   int      `json:"vlan"`
	Master string   `json:"master"`
	State  string   `json:"state"`
	Flags  []string `json:"flags"`
}

func parseFDB(b []byte) ([]fdbEntry, error) {
	var raw []fdbEntry
	if err := json.Unmarshal(b, &raw); err != nil {
		return nil, err
	}
	return raw, nil
}
