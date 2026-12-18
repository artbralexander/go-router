package main

// The kernel side of multi-WAN (mwan.go): nft(8) for the marking table, ip(8)
// for the rules and the per-uplink tables, conntrack over netlink.

import (
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
)

type mwanKernel struct{}

func newMWANBackend() mwanBackend { return mwanKernel{} }

func (mwanKernel) Load(script string) error { return applyFirewall(script) }

func (mwanKernel) DeleteTable() error {
	out, err := exec.Command("nft", "delete", "table", "inet", mwanNftTable).CombinedOutput()
	if err != nil && !strings.Contains(string(out), "No such file") {
		return fmt.Errorf("nft: %s", strings.TrimSpace(string(out)))
	}
	return nil
}

func (mwanKernel) Rules() ([]mwanRule, error) {
	var out []mwanRule
	for _, v6 := range []bool{false, true} {
		s, err := pbrIP(v6, "-j", "rule", "show")
		if err != nil {
			return nil, err
		}
		rs, err := parseMWANRules(s, v6)
		if err != nil {
			return nil, err
		}
		out = append(out, rs...)
	}
	return out, nil
}

func (mwanKernel) AddRule(r mwanRule) error {
	_, err := pbrIP(r.V6, append([]string{"rule", "add"}, r.args()...)...)
	return err
}

func (mwanKernel) DelRule(r mwanRule) error {
	_, err := pbrIP(r.V6, append([]string{"rule", "del"}, r.args()...)...)
	return err
}

func (mwanKernel) SetRoute(v6 bool, table uint32, gw netip.Addr, dev string) error {
	args := []string{"route", "replace", "default"}
	if gw.IsValid() {
		args = append(args, "via", gw.String())
	}
	args = append(args, "dev", dev, "table", strconv.FormatUint(uint64(table), 10))
	if _, err := pbrIP(v6, args...); err != nil {
		if !gw.IsValid() {
			return err
		}
		// a gateway outside the interface's subnet (some DHCP servers): on-link
		if _, err2 := pbrIP(v6, append(args, "onlink")...); err2 != nil {
			return err
		}
	}
	return nil
}

func (mwanKernel) FlushTable(v6 bool, table uint32) error {
	out, err := pbrIP(v6, "route", "flush", "table", strconv.FormatUint(uint64(table), 10))
	if err != nil && (strings.Contains(out, "does not exist") || strings.Contains(out, "No such")) {
		return nil
	}
	return err
}

func (mwanKernel) Link(dev string) (int, bool, netip.Addr) {
	ifc, err := net.InterfaceByName(dev)
	if err != nil {
		return 0, false, netip.Addr{}
	}
	up := ifc.Flags&net.FlagUp != 0 && ifc.Flags&net.FlagRunning != 0
	var a4 netip.Addr
	if as, err := ifc.Addrs(); err == nil {
		for _, a := range as {
			if p, err := netip.ParsePrefix(a.String()); err == nil && p.Addr().Is4() && p.Bits() < 32 {
				a4 = p.Addr()
				break
			}
		}
	}
	return ifc.Index, up, a4
}

func (mwanKernel) RAGateway(dev string) netip.Addr {
	s, err := pbrIP(true, "-j", "route", "show", "default", "dev", dev)
	if err != nil {
		return netip.Addr{}
	}
	return parseRAGateway(s)
}

func (mwanKernel) FlushConns(mark uint32, addr netip.Addr) (int, error) {
	n, err := conntrackDelete(CTFilter{Zone: -1, Mark: mark, MarkMask: mwanMarkMask})
	if addr.IsValid() {
		m, err2 := conntrackDelete(CTFilter{Zone: -1, Addr: netip.PrefixFrom(addr, addr.BitLen())})
		n += m
		if err == nil {
			err = err2
		}
	}
	return n, err
}

// mwanCounters reads the new connections per uplink from the conn chains' counters.
func mwanCounters() map[int]uint64 {
	out, err := exec.Command("nft", "list", "table", "inet", mwanNftTable).CombinedOutput()
	if err != nil {
		return nil
	}
	return parseMWANCounters(string(out))
}

var mwanCounterRe = regexp.MustCompile(`chain conn(\d+) \{[^}]*counter packets (\d+)`)

func parseMWANCounters(s string) map[int]uint64 {
	out := map[int]uint64{}
	for _, m := range mwanCounterRe.FindAllStringSubmatch(s, -1) {
		n, _ := strconv.Atoi(m[1])
		v, _ := strconv.ParseUint(m[2], 10, 64)
		out[n] = v
	}
	return out
}

// parseRAGateway picks the gateway of a default route learned from router
// advertisements out of "ip -j -6 route show default dev X".
func parseRAGateway(s string) netip.Addr {
	var raw []map[string]any
	if json.Unmarshal([]byte(s), &raw) != nil {
		return netip.Addr{}
	}
	for _, r := range raw {
		if p, _ := r["protocol"].(string); p != "ra" {
			continue
		}
		if g, ok := r["gateway"].(string); ok {
			if a, err := netip.ParseAddr(g); err == nil {
				return a
			}
		}
	}
	return netip.Addr{}
}
