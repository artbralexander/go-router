package main

import (
	"os"
	"strconv"
	"strings"
)

// "auto-cost reference-bandwidth MBPS" (OSPFv2 and OSPFv3, IOS and FRR): an
// interface without "ip ospf cost" / "ipv6 ospf cost" gets the cost
// REFERENCE / SPEED (at least 1, at most 65535), with the link speed the kernel
// reports in /sys/class/net/IF/speed. A link that reports no speed (veth, tun,
// most virtual NICs) counts as 10 Mbit/s, as on FRR. Without the command every
// interface keeps cost 10 unless configured, as before.

const ospfDefaultCost = 10

// linkSpeedMbps is the speed of an interface in Mbit/s, 0 when unknown. Tests replace it.
var linkSpeedMbps = func(name string) int {
	b, err := os.ReadFile("/sys/class/net/" + name + "/speed")
	if err != nil {
		return 0
	}
	n, err := strconv.Atoi(strings.TrimSpace(string(b)))
	if err != nil || n <= 0 {
		return 0
	}
	return n
}

// ospfIfCost is the cost of an interface: configured, derived from the
// reference bandwidth, or 10.
func ospfIfCost(configured int, ifname string, ref uint32) uint16 {
	if configured > 0 {
		return uint16(configured)
	}
	if ref == 0 {
		return ospfDefaultCost
	}
	speed, _ := lateSpeeds.ask(ifname, func() int { return linkSpeedMbps(ifname) })
	return ospfCostFor(ref, speed)
}

// lateSpeeds remembers the speeds: the kernel may take long to tell one (late.go).
var lateSpeeds late[string, int]

// ospfCostFor is REFERENCE / SPEED in [1, 65535]; an unknown speed (0) is 10 Mbit/s.
func ospfCostFor(ref uint32, speed int) uint16 {
	if speed <= 0 {
		speed = 10
	}
	c := uint64(ref) / uint64(speed)
	return uint16(min(max(c, 1), 65535))
}

// autoCostGrammar is "auto-cost reference-bandwidth <1-4294967>" in router ospf / ospfv3.
func autoCostGrammar(opts func(b *iosB) *IGPOptions) *cliNode {
	return kw("auto-cost", "Calculate OSPF interface cost according to bandwidth",
		kw("reference-bandwidth", "Use reference bandwidth method to assign OSPF cost",
			param("<1-4294967>", "The reference bandwidth in terms of Mbits per second").set(func(b *iosB, t []string) error {
				v, err := strconv.ParseUint(t[2], 10, 32)
				if err != nil || v < 1 || v > 4294967 {
					return errBadRefBandwidth
				}
				opts(b).RefBandwidth = uint32(v)
				return nil
			})))
}
