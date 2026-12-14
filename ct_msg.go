package main

// The ctnetlink messages "show firewall acceleration flows" reads: a conntrack
// entry's tuples, status and counters. Portable, so it is tested everywhere.

import (
	"encoding/binary"
	"fmt"
	"net/netip"
)

const (
	ctaTupleOrig    = 1
	ctaTupleReply   = 2
	ctaStatus       = 3
	ctaCountersOrig = 9
	ctaCountersRepl = 10
	ctaTupleIP      = 1
	ctaTupleProto   = 2
	ctaIPv4Src      = 1
	ctaIPv4Dst      = 2
	ctaIPv6Src      = 3
	ctaIPv6Dst      = 4
	ctaProtoNum     = 1
	ctaProtoSrcPort = 2
	ctaProtoDstPort = 3

	ipsOffload   = 1 << 14
	ipsHWOffload = 1 << 15
)

// ctTuple renders a tuple as "src:port -> dst:port" and returns its protocol.
func ctTuple(b []byte) (string, int) {
	a := parseAttrs(b)
	ipa := parseAttrs(a[ctaTupleIP])
	pa := parseAttrs(a[ctaTupleProto])
	var src, dst netip.Addr
	if v, ok := ipa[ctaIPv4Src]; ok && len(v) == 4 {
		src = netip.AddrFrom4([4]byte(v))
		dst, _ = netip.AddrFromSlice(ipa[ctaIPv4Dst])
	} else if v, ok := ipa[ctaIPv6Src]; ok && len(v) == 16 {
		src = netip.AddrFrom16([16]byte(v))
		dst, _ = netip.AddrFromSlice(ipa[ctaIPv6Dst])
	}
	proto := 0
	if v := pa[ctaProtoNum]; len(v) == 1 {
		proto = int(v[0])
	}
	port := func(t uint16) uint16 {
		if v := pa[t]; len(v) == 2 {
			return binary.BigEndian.Uint16(v)
		}
		return 0
	}
	return fmt.Sprintf("%s -> %s", netip.AddrPortFrom(src, port(ctaProtoSrcPort)), netip.AddrPortFrom(dst, port(ctaProtoDstPort))), proto
}

func ctCounters(b []byte) (uint64, uint64) {
	a := parseAttrs(b)
	v := func(t uint16) uint64 {
		if x := a[t]; len(x) == 8 {
			return binary.BigEndian.Uint64(x)
		}
		return 0
	}
	return v(1), v(2)
}

// parseCTFlow reads one IPCTNL_MSG_CT_NEW message (after nlmsghdr); ok only for
// an offloaded connection.
func parseCTFlow(msg []byte) (FlowEntry, bool) {
	if len(msg) < 4 {
		return FlowEntry{}, false
	}
	a := parseAttrs(msg[4:])
	st, ok := a[ctaStatus]
	if !ok || len(st) != 4 {
		return FlowEntry{}, false
	}
	status := binary.BigEndian.Uint32(st)
	if status&ipsOffload == 0 {
		return FlowEntry{}, false
	}
	e := FlowEntry{Hardware: status&ipsHWOffload != 0}
	var proto int
	e.Original, proto = ctTuple(a[ctaTupleOrig])
	e.Reply, _ = ctTuple(a[ctaTupleReply])
	e.Proto = map[int]string{6: "tcp", 17: "udp"}[proto]
	if e.Proto == "" {
		e.Proto = fmt.Sprint(proto)
	}
	p1, b1 := ctCounters(a[ctaCountersOrig])
	p2, b2 := ctCounters(a[ctaCountersRepl])
	e.Packets, e.Bytes = p1+p2, b1+b2
	return e, true
}
