package main

// The objects the SNMP agent serves (docs/monitoring.md#mibs): a snapshot of the
// router built from its status, sorted by OID, that GET, GETNEXT and GETBULK read.
// Building it is pure, so tests feed it a made-up router.

import (
	"net/netip"
	"slices"
	"strconv"
	"strings"
)

// Object identifiers the agent serves or sends.
var (
	oidSystem       = mustOID("1.3.6.1.2.1.1")
	oidSysUpTime    = mustOID("1.3.6.1.2.1.1.3.0")
	oidIfNumber     = mustOID("1.3.6.1.2.1.2.1.0")
	oidIfEntry      = mustOID("1.3.6.1.2.1.2.2.1")
	oidIfXEntry     = mustOID("1.3.6.1.2.1.31.1.1.1")
	oidIP           = mustOID("1.3.6.1.2.1.4")
	oidIPAddrEntry  = mustOID("1.3.6.1.2.1.4.20.1")
	oidCidrRouteNum = mustOID("1.3.6.1.2.1.4.24.6.0")
	oidOSPFRouterID = mustOID("1.3.6.1.2.1.14.1.1.0")
	oidOSPFNbrEntry = mustOID("1.3.6.1.2.1.14.10.1")
	oidBGP          = mustOID("1.3.6.1.2.1.15")
	oidBGPPeerEntry = mustOID("1.3.6.1.2.1.15.3.1")
	oidSNMPGroup    = mustOID("1.3.6.1.2.1.11")
	oidHRSystem     = mustOID("1.3.6.1.2.1.25.1.1.0")
	oidHRMemory     = mustOID("1.3.6.1.2.1.25.2.2.0")
	oidUCDMem       = mustOID("1.3.6.1.4.1.2021.4")
	oidUCDLaEntry   = mustOID("1.3.6.1.4.1.2021.10.1")
	oidEngine       = mustOID("1.3.6.1.6.3.10.2.1")
	oidUSMStats     = mustOID("1.3.6.1.6.3.15.1.1")
	oidSnmpTrapOID  = mustOID("1.3.6.1.6.3.1.1.4.1.0")
	oidColdStart    = mustOID("1.3.6.1.6.3.1.1.5.1")
	oidLinkDown     = mustOID("1.3.6.1.6.3.1.1.5.3")
	oidLinkUp       = mustOID("1.3.6.1.6.3.1.1.5.4")
	oidAuthFailure  = mustOID("1.3.6.1.6.3.1.1.5.5")
	oidBGPEstab     = mustOID("1.3.6.1.2.1.15.0.1")
	oidBGPBackward  = mustOID("1.3.6.1.2.1.15.0.2")
	// sysObjectID: the identifier Linux agents built on net-snmp report
	oidSysObject = mustOID("1.3.6.1.4.1.8072.3.2.10")
)

// usmStats* are the counters of RFC 3414 section 5, by their last arc.
const (
	usmUnsupportedSecLevels = 1
	usmNotInTimeWindows     = 2
	usmUnknownUserNames     = 3
	usmUnknownEngineIDs     = 4
	usmWrongDigests         = 5
	usmDecryptionErrors     = 6
)

// mibInput is what the snapshot is built from.
type mibInput struct {
	Descr, Name, Contact, Location string
	UpTicks                        uint64 // hundredths of a second since the agent started
	Interfaces                     []mibIface
	Forwarding                     bool
	Routes                         int // selected routes of the default table
	BGPAS                          uint32
	RouterID                       netip.Addr
	BGPPeers                       []BGPNeighborStatus
	OSPFRouterID                   netip.Addr
	OSPFNeighbors                  []OSPFNeighborStatus
	Res                            *SystemResources
	Agent                          snmpCounters
	EngineID                       []byte
	Boots, EngineTime              int32
	AuthTraps                      bool
	Scoped                         bool // a VRF's context: nothing about the whole router's state
}

// mibIface is one interface for IF-MIB and IP-MIB.
type mibIface struct {
	ifaceView
	Alias      string
	LastChange uint64 // sysUpTime of the last state change; 0 if before the agent started
}

// snmpCounters are the agent's own counters (SNMPv2-MIB snmp group, USM stats).
type snmpCounters struct {
	InPkts, OutPkts, BadVersions, BadCommunityNames, BadCommunityUses, ParseErrs, SilentDrops uint64
	OutTraps, UnknownContexts                                                                 uint64
	USM                                                                                       [7]uint64 // by usm* constant
}

// snmpIfType guesses IANAifType from the device.
func snmpIfType(v ifaceView) int64 {
	switch {
	case v.Name == "lo":
		return 24 // softwareLoopback
	case strings.Contains(v.Name, "."):
		return 135 // l2vlan
	case v.Physical:
		return 6 // ethernetCsmacd
	}
	for _, p := range []string{"wg", "gre", "ip6gre", "tun", "sit", "ipip", "ip6tnl", "vxlan"} {
		if strings.HasPrefix(v.Name, p) {
			return 131 // tunnel
		}
	}
	return 53 // propVirtual
}

// snmpIfOper maps the kernel's operstate to ifOperStatus.
func snmpIfOper(v ifaceView) int64 {
	if !v.Up {
		return 2
	}
	switch v.Oper {
	case "up", "unknown", "":
		return 1 // a loopback or dummy says unknown while it works
	case "dormant":
		return 5
	case "notpresent":
		return 6
	case "lowerlayerdown":
		return 7
	case "testing":
		return 3
	}
	return 2
}

func ip4Arcs(a netip.Addr) []uint32 {
	b := a.As4()
	return []uint32{uint32(b[0]), uint32(b[1]), uint32(b[2]), uint32(b[3])}
}

func ip4Value(a netip.Addr) snmpValue {
	if !a.Is4() {
		return vIP([4]byte{})
	}
	return vIP(a.As4())
}

// bgpStateNum is bgpPeerState: idle(1) to established(6).
func bgpStateNum(s string) int64 {
	for i, p := range []string{"Idle", "Connect", "Active", "OpenSent", "OpenConfirm", "Established"} {
		if strings.HasPrefix(s, p) {
			return int64(i + 1)
		}
	}
	return 1
}

// ospfStateNum is ospfNbrState: down(1) to full(8).
func ospfStateNum(s string) int64 {
	s = strings.ToLower(s)
	for i, p := range []string{"down", "attempt", "init", "2-way", "exstart", "exchange", "loading", "full"} {
		if strings.HasPrefix(s, p) || p == "2-way" && strings.HasPrefix(s, "twoway") {
			return int64(i + 1)
		}
	}
	return 1
}

// buildMIB returns every object and the extra ones, sorted by OID.
func buildMIB(in mibInput, extra ...varBind) []varBind {
	out := extra
	put := func(o oid, v snmpValue) { out = append(out, varBind{o, v}) }

	// SNMPv2-MIB system group
	put(oidSystem.add(1, 0), vStr(in.Descr))
	put(oidSystem.add(2, 0), vOID(oidSysObject))
	put(oidSystem.add(3, 0), vTicks(in.UpTicks))
	put(oidSystem.add(4, 0), vStr(in.Contact))
	put(oidSystem.add(5, 0), vStr(in.Name))
	put(oidSystem.add(6, 0), vStr(in.Location))
	put(oidSystem.add(7, 0), vInt(78)) // layers 2, 3, 4 and 7

	// IF-MIB
	put(oidIfNumber, vInt(int64(len(in.Interfaces))))
	for _, i := range in.Interfaces {
		x := uint32(i.Index)
		col := func(c uint32, v snmpValue) { put(oidIfEntry.add(c, x), v) }
		xcol := func(c uint32, v snmpValue) { put(oidIfXEntry.add(c, x), v) }
		admin := int64(2)
		if i.Up {
			admin = 1
		}
		speed := uint64(i.Speed) * 1000000
		mac, _ := parseMACBytes(i.MAC)
		inUcast := i.RxPackets - min(i.RxMulticast, i.RxPackets)
		col(1, vInt(int64(i.Index)))
		col(2, vStr(i.Name))
		col(3, vInt(snmpIfType(i.ifaceView)))
		col(4, vInt(int64(i.MTU)))
		col(5, vGauge(speed))
		col(6, vBytes(mac))
		col(7, vInt(admin))
		col(8, vInt(snmpIfOper(i.ifaceView)))
		col(9, vTicks(i.LastChange))
		col(10, vCounter32(i.RxBytes))
		col(11, vCounter32(inUcast))
		col(13, vCounter32(i.RxDropped))
		col(14, vCounter32(i.RxErrors))
		col(16, vCounter32(i.TxBytes))
		col(17, vCounter32(i.TxPackets))
		col(19, vCounter32(i.TxDropped))
		col(20, vCounter32(i.TxErrors))
		xcol(1, vStr(i.Name))
		xcol(2, vCounter32(i.RxMulticast))
		xcol(6, vCounter64(i.RxBytes))
		xcol(7, vCounter64(inUcast))
		xcol(8, vCounter64(i.RxMulticast))
		xcol(10, vCounter64(i.TxBytes))
		xcol(11, vCounter64(i.TxPackets))
		xcol(15, vGauge(uint64(i.Speed)))
		xcol(18, vStr(i.Alias))
		// IP-MIB ipAddrTable (IPv4)
		for _, s := range i.Addrs {
			p, err := netip.ParsePrefix(s)
			if err != nil || !p.Addr().Is4() {
				continue
			}
			idx := ip4Arcs(p.Addr())
			mask := netip.PrefixFrom(netip.IPv4Unspecified(), 0)
			if m, err := netip.ParseAddr(maskString(p.Bits())); err == nil {
				mask = netip.PrefixFrom(m, 32)
			}
			put(oidIPAddrEntry.add(1).add(idx...), ip4Value(p.Addr()))
			put(oidIPAddrEntry.add(2).add(idx...), vInt(int64(i.Index)))
			put(oidIPAddrEntry.add(3).add(idx...), ip4Value(mask.Addr()))
			put(oidIPAddrEntry.add(4).add(idx...), vInt(1))
		}
	}

	// IP-MIB scalars and IP-FORWARD-MIB
	fwd := int64(2)
	if in.Forwarding {
		fwd = 1
	}
	put(oidIP.add(1, 0), vInt(fwd))
	put(oidIP.add(2, 0), vInt(64))
	put(oidCidrRouteNum, vGauge(uint64(in.Routes)))

	// SNMPv2-MIB snmp group
	a := in.Agent
	if !in.Scoped {
		put(oidSNMPGroup.add(1, 0), vCounter32(a.InPkts))
		put(oidSNMPGroup.add(2, 0), vCounter32(a.OutPkts))
		put(oidSNMPGroup.add(3, 0), vCounter32(a.BadVersions))
		put(oidSNMPGroup.add(4, 0), vCounter32(a.BadCommunityNames))
		put(oidSNMPGroup.add(5, 0), vCounter32(a.BadCommunityUses))
		put(oidSNMPGroup.add(6, 0), vCounter32(a.ParseErrs))
		auth := int64(2)
		if in.AuthTraps {
			auth = 1
		}
		put(oidSNMPGroup.add(30, 0), vInt(auth))
		put(oidSNMPGroup.add(31, 0), vCounter32(a.SilentDrops))
		put(oidSNMPGroup.add(32, 0), vCounter32(0))
	}

	// OSPF-MIB
	if in.OSPFRouterID.IsValid() {
		put(oidOSPFRouterID, ip4Value(in.OSPFRouterID))
		for _, n := range in.OSPFNeighbors {
			addr, err := netip.ParseAddr(n.Address)
			if err != nil || !addr.Is4() || n.MultiArea { // the index is the address: the interface's own neighbor has it
				continue
			}
			idx := append(ip4Arcs(addr), 0)
			rid, _ := netip.ParseAddr(n.RouterID)
			put(oidOSPFNbrEntry.add(1).add(idx...), ip4Value(addr))
			put(oidOSPFNbrEntry.add(2).add(idx...), vInt(0))
			put(oidOSPFNbrEntry.add(3).add(idx...), ip4Value(rid))
			put(oidOSPFNbrEntry.add(5).add(idx...), vInt(int64(n.Priority)))
			put(oidOSPFNbrEntry.add(6).add(idx...), vInt(ospfStateNum(n.State)))
		}
	}

	// BGP4-MIB (IPv4 peers: the MIB indexes peers by an IPv4 address)
	if in.BGPAS != 0 {
		put(oidBGP.add(1, 0), vBytes([]byte{0x10})) // version 4
		as := int64(in.BGPAS)
		if as > 65535 {
			as = 23456 // AS_TRANS
		}
		put(oidBGP.add(2, 0), vInt(as))
		for _, p := range in.BGPPeers {
			addr, err := netip.ParseAddr(p.Address)
			if err != nil || !addr.Unmap().Is4() {
				continue
			}
			addr = addr.Unmap()
			idx := ip4Arcs(addr)
			rid, _ := netip.ParseAddr(p.RouterID)
			st := bgpStateNum(p.State)
			ver := int64(0)
			if st == 6 {
				ver = 4
			}
			ras := int64(p.RemoteAS)
			if ras > 65535 {
				ras = 23456
			}
			put(oidBGPPeerEntry.add(1).add(idx...), ip4Value(rid))
			put(oidBGPPeerEntry.add(2).add(idx...), vInt(st))
			put(oidBGPPeerEntry.add(3).add(idx...), vInt(2)) // start
			put(oidBGPPeerEntry.add(4).add(idx...), vInt(ver))
			put(oidBGPPeerEntry.add(7).add(idx...), ip4Value(addr))
			put(oidBGPPeerEntry.add(9).add(idx...), vInt(ras))
			put(oidBGPPeerEntry.add(12).add(idx...), vCounter32(p.MsgIn))
			put(oidBGPPeerEntry.add(13).add(idx...), vCounter32(p.MsgOut))
		}
		put(oidBGP.add(4, 0), ip4Value(in.RouterID))
	}

	// HOST-RESOURCES-MIB and UCD-SNMP-MIB
	if r := in.Res; r != nil {
		put(oidHRSystem, vTicks(uint64(r.Uptime*100)))
		put(oidHRMemory, vInt(int64(r.Memory.Total/1024)))
		put(oidUCDMem.add(5, 0), vInt(int64(r.Memory.Total/1024)))
		put(oidUCDMem.add(6, 0), vInt(int64(r.Memory.Available/1024)))
		for i, name := range []string{"Load-1", "Load-5", "Load-15"} {
			x := uint32(i + 1)
			put(oidUCDLaEntry.add(1, x), vInt(int64(x)))
			put(oidUCDLaEntry.add(2, x), vStr(name))
			put(oidUCDLaEntry.add(3, x), vStr(strconv.FormatFloat(r.Load[i], 'f', 2, 64)))
		}
	}

	// SNMP-FRAMEWORK-MIB and SNMP-USER-BASED-SM-MIB statistics
	if len(in.EngineID) > 0 {
		put(oidEngine.add(1, 0), vBytes(in.EngineID))
		put(oidEngine.add(2, 0), vInt(int64(in.Boots)))
		put(oidEngine.add(3, 0), vInt(int64(in.EngineTime)))
		put(oidEngine.add(4, 0), vInt(snmpMaxMsg))
		for i := 1; i <= 6 && !in.Scoped; i++ {
			put(oidUSMStats.add(uint32(i), 0), vCounter32(a.USM[i]))
		}
	}
	slices.SortFunc(out, func(x, y varBind) int { return x.Name.cmp(y.Name) })
	return slices.CompactFunc(out, func(x, y varBind) bool { return x.Name.cmp(y.Name) == 0 })
}

func parseMACBytes(s string) ([]byte, bool) {
	if s == "" {
		return []byte{}, false
	}
	var out []byte
	for _, p := range strings.Split(s, ":") {
		n, err := strconv.ParseUint(p, 16, 8)
		if err != nil {
			return []byte{}, false
		}
		out = append(out, byte(n))
	}
	return out, true
}

// mibView answers lookups on a snapshot.
type mibView []varBind

// get is the exact object, or the exception SNMPv2 reports for it.
func (m mibView) get(o oid) snmpValue {
	i, ok := slices.BinarySearchFunc(m, o, func(v varBind, t oid) int { return v.Name.cmp(t) })
	if ok {
		return m[i].Value
	}
	// an instance of an object that exists is noSuchInstance
	if len(o) > 1 {
		parent := o[:len(o)-1]
		if i < len(m) && m[i].Name.hasPrefix(parent) || i > 0 && m[i-1].Name.hasPrefix(parent) {
			return vException(berNoSuchInstance)
		}
	}
	return vException(berNoSuchObject)
}

// next is the first object after o; ok is false at the end of the view. With v1
// set, Counter64 objects are skipped (SNMPv1 has no such type).
func (m mibView) next(o oid, v1 bool) (varBind, bool) {
	i, ok := slices.BinarySearchFunc(m, o, func(v varBind, t oid) int { return v.Name.cmp(t) })
	if ok {
		i++
	}
	for ; i < len(m); i++ {
		if v1 && m[i].Value.Type == berCounter64 {
			continue
		}
		return m[i], true
	}
	return varBind{}, false
}
