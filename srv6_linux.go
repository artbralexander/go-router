package main

// The kernel side of SRv6 (srv6.go).

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
)

const (
	srv6StrictPath = "net/vrf/strict_mode"
	srv6SavedFile  = "/run/bgprouter/srv6-strict-mode"
)

type srv6Kernel struct {
	nl  *nlSock
	mtu int
	big map[string]*srv6BigPort // srv6_mtu_linux.go
}

func openSRv6Dataplane() (srv6Dataplane, error) {
	nl, err := newNLSock()
	if err != nil {
		return nil, err
	}
	return &srv6Kernel{nl: nl}, nil
}

func (k *srv6Kernel) Close() error { return k.nl.Close() }

func (k *srv6Kernel) Guard(script string) error { return runNft(script) }

func srv6IP(args ...string) ([]byte, error) {
	out, err := exec.Command("ip", args...).Output()
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		return nil, fmt.Errorf("ip %s: %s", strings.Join(args, " "), strings.TrimSpace(string(ee.Stderr)))
	}
	return out, err
}

// Device creates the encapsulation device. A device of that name that is something else
// is not touched.
func (k *srv6Kernel) Device(mtu int) (int, error) {
	ifc, err := net.InterfaceByName(srv6Device)
	if err != nil {
		if _, err := srv6IP("link", "add", srv6Device, "type", "ip6tnl", "external"); err != nil {
			return 0, err
		}
		k.mtu = 0
		if ifc, err = net.InterfaceByName(srv6Device); err != nil {
			return 0, err
		}
	} else if out, err := srv6IP("-d", "-j", "link", "show", "dev", srv6Device); err != nil {
		return 0, err
	} else if !srv6OwnDevice(out) {
		return 0, fmt.Errorf("there is another device with this name")
	}
	if k.mtu != mtu || ifc.MTU != mtu || ifc.Flags&net.FlagUp == 0 {
		// no address of its own, so nothing is ever sent from or to it but by a route
		_ = writeSysctl("net/ipv6/conf/"+srv6Device+"/addr_gen_mode", "1")
		if _, err := srv6IP("link", "set", "dev", srv6Device, "mtu", strconv.Itoa(mtu), "up"); err != nil {
			return 0, err
		}
		k.mtu = mtu
	}
	return ifc.Index, nil
}

// srv6OwnDevice reads "ip -d -j link show": an ip6tnl in external mode.
func srv6OwnDevice(out []byte) bool {
	var ls []struct {
		Info struct {
			Kind string `json:"info_kind"`
			Data struct {
				External bool `json:"external"`
			} `json:"info_data"`
		} `json:"linkinfo"`
	}
	return json.Unmarshal(out, &ls) == nil && len(ls) == 1 && ls[0].Info.Kind == "ip6tnl" && ls[0].Info.Data.External
}

func (k *srv6Kernel) RemoveDevice() error {
	if _, err := net.InterfaceByName(srv6Device); err != nil {
		return nil
	}
	out, err := srv6IP("-d", "-j", "link", "show", "dev", srv6Device)
	if err != nil || !srv6OwnDevice(out) {
		return err
	}
	_, err = srv6IP("link", "del", "dev", srv6Device)
	return err
}

// StrictMode remembers the value it found, also across a restart that keeps the SIDs.
func (k *srv6Kernel) StrictMode(on bool) error {
	if !on {
		old, err := os.ReadFile(srv6SavedFile)
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		if err != nil {
			return err
		}
		_ = os.Remove(srv6SavedFile)
		return writeSysctl(srv6StrictPath, strings.TrimSpace(string(old)))
	}
	old, err := readSysctl(srv6StrictPath)
	if err != nil {
		return fmt.Errorf("%w (the kernel has no VRF devices?)", err)
	}
	if old == "1" {
		return nil
	}
	_ = os.MkdirAll("/run/bgprouter", 0o755)
	if err := os.WriteFile(srv6SavedFile, []byte(old), 0o600); err != nil {
		return err
	}
	return writeSysctl(srv6StrictPath, "1")
}

func (k *srv6Kernel) Links() map[string]srv6Link {
	out := map[string]srv6Link{}
	ifs, _ := net.Interfaces()
	for _, i := range ifs {
		out[i.Name] = srv6Link{Index: i.Index, MTU: i.MTU, Up: i.Flags&net.FlagUp != 0}
	}
	return out
}

func (k *srv6Kernel) Routes() (map[netip.Prefix][3]uint64, error) {
	msgs, err := k.nl.dump(syscall.RTM_GETROUTE, []byte{afINET6, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0})
	if err != nil {
		return nil, err
	}
	out := map[netip.Prefix][3]uint64{}
	for _, m := range msgs {
		if m.Header.Type == syscall.RTM_NEWROUTE {
			if p, c, ok := parseSRv6Route(m.Data); ok {
				out[p] = c
			}
		}
	}
	return out, nil
}

func (k *srv6Kernel) SetRoute(r srv6Route) error {
	msg := seg6LocalMsg(rtmNewRoute, r.Dst, srv6Table, r.Oif, r.Act)
	if r.Gateway.IsValid() {
		msg = srv6NeighMsg(rtmNewRoute, r.Dst.Addr(), srv6Table, r.Gateway, r.Oif)
	}
	err := k.nl.request(syscall.RTM_NEWROUTE, syscall.NLM_F_CREATE|syscall.NLM_F_REPLACE, msg)
	if errors.Is(err, syscall.EOPNOTSUPP) || errors.Is(err, syscall.EPROTONOSUPPORT) {
		return fmt.Errorf("the kernel has no SRv6 (CONFIG_IPV6_SEG6_LWTUNNEL): %w", err)
	}
	return err
}

func (k *srv6Kernel) DelRoute(p netip.Prefix) error {
	err := k.nl.request(syscall.RTM_DELROUTE, 0, rtmsg6(rtmDelRoute, p, srv6Table))
	if errors.Is(err, syscall.ESRCH) {
		return nil
	}
	return err
}

func (k *srv6Kernel) Rules() ([]string, error) {
	out, err := srv6IP("-6", "-j", "rule", "show", "pref", strconv.Itoa(srv6RulePref))
	if err != nil {
		return nil, err
	}
	return parseSRv6Rules(out)
}

func (k *srv6Kernel) SetRule(iface string, on bool) error {
	verb := "del"
	if on {
		verb = "add"
	}
	_, err := srv6IP("-6", "rule", verb, "pref", strconv.Itoa(srv6RulePref), "iif", iface, "lookup", strconv.Itoa(srv6Table))
	return err
}

// srv6CleanupStale takes away what a run that was killed left, when SRv6 is not configured
// any more.
func srv6CleanupStale(c *Config) {
	if c.SRv6 != nil {
		return
	}
	k := &srv6Kernel{}
	rules, err := k.Rules()
	if pdp := srv6PolicyLeft(); pdp != nil {
		_ = pdp.Source(netip.Addr{})
		_ = pdp.RemoveDevice()
	}
	if _, no := net.InterfaceByName(srv6Device); no != nil && (err != nil || len(rules) == 0) {
		return
	}
	dp, err := openSRv6Dataplane()
	if err != nil {
		return
	}
	s := newSRv6(dp, newSRv6Alloc(""))
	s.strict = true
	s.stop(false)
}
