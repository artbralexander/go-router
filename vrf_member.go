package main

import (
	"encoding/hex"
	"fmt"
	"log/slog"
	"maps"
	"net"
	"net/netip"
	"os"
	"runtime"
	"slices"
	"strconv"
	"strings"
)

// VRF membership of the configured interfaces. It follows the kernel's state, not only
// the difference between two configurations: an interface configured without
// "vrf forwarding" leaves any VRF device of this router it is found in, however it got
// there, and one configured with it joins its VRF when it is found elsewhere. Interfaces
// something else enslaved (a bridge, a bond, a VRF the router did not make) are left alone.

// memberOps is what changing the membership reads and writes in the kernel, apart from
// the enslaving itself (vrfDataplane.Enslave); tests replace it.
type memberOps interface {
	exists(name string) bool
	up(name string) bool
	master(name string) string
	addrs(name string) []netip.Prefix // IPv4 and IPv6, link-local ones included
	// lostLinkLocal are the link-local addresses the kernel will not make again by
	// itself after the link went down
	lostLinkLocal(name string) []netip.Prefix
	addAddr(name string, p netip.Prefix) error
	delAddr(name string, p netip.Prefix) error
	// keepAddr is keep_addr_on_down, an error when the device has no IPv6
	keepAddr(name string) (string, error)
	setKeepAddr(name, val string) error
}

// ownsVRF reports whether dev is a VRF device this router runs.
func (r *Router) ownsVRF(dev string) bool {
	_, ok := r.st.vrfIdx[dev]
	return ok && dev != ""
}

// strayMember names the VRF device of this router that an interface configured without
// a VRF is found in, or "".
func (r *Router) strayMember(c *Config, ic InterfaceConf) string {
	if ic.VRF != "" || c.dialDevice(ic.Name) { // pppd's scripts move dialers
		return ""
	}
	if m := r.st.member.master(ic.Name); r.ownsVRF(m) {
		return m
	}
	return ""
}

// leftBehind reports whether an interface the configuration no longer mentions is still
// in the VRF the router put it into.
func (r *Router) leftBehind(c *Config, name string) bool {
	vrf := r.st.ifaces[name].VRF
	return c.ifaceByName(name) == nil && r.ownsVRF(vrf) && r.st.member.master(name) == vrf
}

// ifaceDrift says which interface is not in the VRF the configuration gives it; "" when
// all are. The reconciler asks when the configuration did not change.
func (r *Router) ifaceDrift(c *Config) string {
	for _, ic := range c.Interfaces {
		if m := r.strayMember(c, ic); m != "" {
			return ic.Name + " is still in VRF " + m + " in the kernel"
		}
		if ic.VRF != "" && !c.dialDevice(ic.Name) && r.st.member.exists(ic.Name) && r.st.member.master(ic.Name) != ic.VRF {
			return ic.Name + " is not in VRF " + ic.VRF + " in the kernel"
		}
	}
	for _, name := range slices.Sorted(maps.Keys(r.st.ifaces)) {
		if r.leftBehind(c, name) {
			return name + " is still in VRF " + r.st.ifaces[name].VRF + " in the kernel"
		}
	}
	return ""
}

// moveMember puts an interface into a VRF (idx is its device), or takes it out (idx 0).
// addrs are the addresses the router sets on it; the caller sets them again afterwards.
//
// Linux moves the addresses along badly in two cases, so these are removed first:
//   - IPv6 addresses kept over the link's down and up (keep_addr_on_down) can lose
//     their "local" route on a device without neighbor discovery (a loopback, a
//     tunnel): the address is there, but the router does not answer for it;
//   - an interface that is down keeps the IPv4 "local" route in the table it leaves.
//
// The cycle also removes link-local addresses. The kernel makes its own again, but not
// one that was set by hand, and none at all with addr_gen_mode none.
func (r *Router) moveMember(dp vrfDataplane, name string, idx int, addrs []string, up bool) error {
	ops := r.st.member
	if idx != 0 && r.st.vrfIdx[ops.master(name)] == idx {
		// already there (kept over a graceful restart): leave its addresses alone
		return dp.Enslave(name, idx, up)
	}
	present := ops.addrs(name)
	down := !ops.up(name)
	for _, a := range addrs {
		p, err := netip.ParsePrefix(a)
		if err != nil || !slices.Contains(present, p) || p.Addr().Is4() && !down {
			continue
		}
		if err := ops.delAddr(name, p); err != nil {
			slog.Debug("remove interface address before a VRF change", "if", name, "addr", a, "err", err)
		}
	}
	ll := ops.lostLinkLocal(name)
	err := dp.Enslave(name, idx, up)
	for _, p := range ll {
		if err := ops.addAddr(name, p); err != nil {
			slog.Warn("restore the link-local address", "if", name, "addr", p, "err", err)
		}
	}
	return err
}

// leaveVRF takes an interface out of a VRF and reports whether that worked.
func (r *Router) leaveVRF(name, vrf string, addrs []string) bool {
	dp, err := r.vrfDP()
	if err == nil {
		err = r.moveMember(dp, name, 0, addrs, false)
	}
	if err != nil {
		slog.Warn("cannot take the interface out of the VRF, will retry with the next change", "if", name, "vrf", vrf, "err", err)
		return false
	}
	slog.Info("interface left the VRF", "if", name, "vrf", vrf)
	return true
}

// keepIPv6 sets keep_addr_on_down while an interface has IPv6 addresses, and puts the
// original value back afterwards.
func (r *Router) keepIPv6(want map[string]appliedIface) {
	has6 := func(w appliedIface) bool {
		return slices.ContainsFunc(w.Addrs, func(a string) bool { return strings.Contains(a, ":") })
	}
	for _, name := range slices.Sorted(maps.Keys(r.st.keepAddr)) {
		if !has6(want[name]) {
			_ = r.st.member.setKeepAddr(name, r.st.keepAddr[name]) // fails when the device is gone
			delete(r.st.keepAddr, name)
		}
	}
	for name, w := range want {
		if !has6(w) {
			continue
		}
		// Linux flushes IPv6 addresses when the link goes down and does not give them
		// back when it comes up (IPv4 addresses stay): without this a cable pulled and
		// plugged back leaves the interface without them until the next reload
		old, err := r.st.member.keepAddr(name)
		if err == nil && old != "1" {
			if _, saved := r.st.keepAddr[name]; !saved {
				r.st.keepAddr[name] = old
			}
			err = r.st.member.setKeepAddr(name, "1")
		}
		if err != nil {
			slog.Debug("keep IPv6 addresses on link down", "if", name, "err", err)
		}
	}
}

// ---------------------------------------------------------------- link-local addresses

// eui64LinkLocal is the link-local address the kernel derives from a MAC address.
func eui64LinkLocal(mac net.HardwareAddr) (netip.Prefix, bool) {
	if len(mac) != 6 {
		return netip.Prefix{}, false
	}
	a := [16]byte{0: 0xfe, 1: 0x80, 8: mac[0] ^ 2, 9: mac[1], 10: mac[2], 11: 0xff, 12: 0xfe, 13: mac[3], 14: mac[4], 15: mac[5]}
	return netip.PrefixFrom(netip.AddrFrom16(a), 64), true
}

// parseIfInet6 reads the permanent link-local addresses of a device from the text of
// /proc/net/if_inet6 (address, ifindex, prefix length, scope and flags in hex, name).
func parseIfInet6(text, dev string) (out []netip.Prefix) {
	const permanent = 0x80 // IFA_F_PERMANENT
	for _, line := range strings.Split(text, "\n") {
		f := strings.Fields(line)
		if len(f) != 6 || f[5] != dev || len(f[0]) != 32 {
			continue
		}
		var a [16]byte
		ok := true
		for i := range a {
			b, err := strconv.ParseUint(f[0][2*i:2*i+2], 16, 8)
			ok = ok && err == nil
			a[i] = byte(b)
		}
		bits, err1 := strconv.ParseUint(f[2], 16, 8)
		flags, err2 := strconv.ParseUint(f[4], 16, 32)
		addr := netip.AddrFrom16(a)
		if ok && err1 == nil && err2 == nil && bits <= 128 && flags&permanent != 0 && addr.IsLinkLocalUnicast() {
			out = append(out, netip.PrefixFrom(addr, int(bits)))
		}
	}
	return out
}

func linkLocalAddrs(dev string) []netip.Prefix {
	b, _ := os.ReadFile("/proc/net/if_inet6")
	return parseIfInet6(string(b), dev)
}

// addrTentative reports whether duplicate address detection still runs for an address, or
// failed: nothing can be sent from it.
func addrTentative(dev string, a netip.Addr) bool {
	b, _ := os.ReadFile("/proc/net/if_inet6")
	return tentativeIn(string(b), dev, a)
}

func tentativeIn(text, dev string, a netip.Addr) bool {
	const dadFailed, optimistic, tentative = 0x08, 0x04, 0x40 // IFA_F_*
	for _, line := range strings.Split(text, "\n") {
		f := strings.Fields(line)
		if len(f) != 6 || f[5] != dev || f[0] != fmt.Sprintf("%x", a.AsSlice()) {
			continue
		}
		flags, err := strconv.ParseUint(f[4], 16, 32)
		return err == nil && (flags&dadFailed != 0 || flags&tentative != 0 && flags&optimistic == 0)
	}
	return false
}

// anycastAtRisk reports whether deleting the IPv6 address p now would take its subnet's
// anycast address (the prefix with zeros, RFC 4291 2.6.1) along, though another address of the
// subnet stays. A router that forwards counts the addresses that need it: one joins when
// duplicate address detection ends, about two seconds after it was set, but leaves whenever it
// is deleted (seen on Linux 6.12). text is /proc/net/if_inet6.
func anycastAtRisk(text, dev string, p netip.Prefix) bool {
	const dadFailed, tentative = 0x08, 0x40 // IFA_F_*
	if !p.Addr().Is6() || p.Bits() >= 127 { // those have none
		return false
	}
	checking, other := false, false
	for _, line := range strings.Split(text, "\n") {
		f := strings.Fields(line)
		if len(f) != 6 || f[5] != dev || f[2] != fmt.Sprintf("%02x", p.Bits()) {
			continue
		}
		b, err := hex.DecodeString(f[0])
		flags, err2 := strconv.ParseUint(f[4], 16, 32)
		a, ok := netip.AddrFromSlice(b)
		switch {
		case err != nil || err2 != nil || !ok:
		case a == p.Addr():
			checking = flags&tentative != 0 && flags&dadFailed == 0
		case p.Contains(a) && flags&tentative == 0:
			other = true
		}
	}
	return checking && other
}

// noAddrGen reports whether the kernel makes no link-local addresses for a device
// (addr_gen_mode none, as network managers that make them themselves set it).
func noAddrGen(dev string) bool {
	v, err := readSysctl("net/ipv6/conf/" + dev + "/addr_gen_mode")
	return err == nil && strings.TrimSpace(v) == "1"
}

// kernelMember is memberOps on the running kernel.
type kernelMember struct{}

func (kernelMember) exists(name string) bool {
	_, err := net.InterfaceByName(name)
	return runtime.GOOS == "linux" && err == nil
}

func (kernelMember) up(name string) bool {
	i, err := net.InterfaceByName(name)
	return err == nil && i.Flags&net.FlagUp != 0
}

func (kernelMember) master(name string) string { return ifaceMaster(name) }

func (kernelMember) addrs(name string) (out []netip.Prefix) {
	i, err := net.InterfaceByName(name)
	if err != nil {
		return nil
	}
	as, _ := i.Addrs()
	for _, a := range as {
		if p, err := netip.ParsePrefix(a.String()); err == nil {
			out = append(out, p)
		}
	}
	return out
}

func (kernelMember) lostLinkLocal(name string) []netip.Prefix {
	i, err := net.InterfaceByName(name)
	if err != nil {
		return nil
	}
	own, _ := eui64LinkLocal(i.HardwareAddr)
	generates := !noAddrGen(name)
	return slices.DeleteFunc(linkLocalAddrs(name), func(p netip.Prefix) bool { return generates && p == own })
}

func (kernelMember) addAddr(name string, p netip.Prefix) error { return addrReplace(name, p, 0, 0) }
func (kernelMember) delAddr(name string, p netip.Prefix) error { return addrDelete(name, p) }

func (kernelMember) keepAddr(name string) (string, error) {
	return readSysctl("net/ipv6/conf/" + name + "/keep_addr_on_down")
}

func (kernelMember) setKeepAddr(name, val string) error {
	return writeSysctl("net/ipv6/conf/"+name+"/keep_addr_on_down", val)
}
