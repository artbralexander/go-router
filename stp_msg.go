package main

import "encoding/binary"

// Rtnetlink messages of the spanning tree: port states, port states per VLAN and the
// flush of what a port learned in one VLAN. Portable, so the bytes are tested everywhere.
//
// The kernel has two ways to give a port different states in different VLANs: per VLAN
// (RTM_NEWVLAN with BRIDGE_VLANDB_ENTRY_STATE, since 5.6) and per MST instance
// (mst_enabled, since 5.18). bgprouter uses the first for both MST and Rapid PVST+: it
// needs no switch on the bridge that the kernel refuses to turn while ports have VLANs,
// it has no limit on instances, and both modes share one path. A range of VLANs is one
// message, so an instance with a thousand VLANs changes at once.

const (
	stpAFBridge    = 7
	rtmSetLinkSTP  = 19
	rtmDelNeighSTP = 29
	rtmNewVLAN     = 112
	rtmGetVLAN     = 114
	nlmFBulk       = 0x200

	stpLinkProtinfo  = 12 // IFLA_PROTINFO
	stpBrportState   = 1  // IFLA_BRPORT_STATE
	vlandbEntry      = 1
	vlandbEntryInfo  = 1
	vlandbEntryRange = 2
	vlandbEntryState = 3
	vlanInfoOnlyOpts = 1 << 6

	stpNdaVLAN      = 5
	stpNdaIfindex   = 8
	stpNdaStateMask = 16
	stpNdaFlagsMask = 17
	stpNtfMaster    = 0x04
	stpNtfExtLearn  = 0x10
	stpNudStatic    = 0x40 | 0x80 // NUD_NOARP and NUD_PERMANENT
)

// vlanState is the state of a port in a range of VLANs.
type vlanState struct{ From, To, State int }

func vlanDumpBody(ifindex int) []byte {
	b := make([]byte, 8)
	b[0] = stpAFBridge
	binary.NativeEndian.PutUint32(b[4:], uint32(ifindex))
	return b
}

// vlanStateBody sets the state of a port in VLANs it carries (RTM_NEWVLAN).
func vlanStateBody(ifindex int, s vlanState) []byte {
	info := append(nlU16(vlanInfoOnlyOpts), nlU16(uint16(s.From))...)
	e := rtattr(nil, vlandbEntryInfo, info)
	if s.To > s.From {
		e = rtattr(e, vlandbEntryRange, nlU16(uint16(s.To)))
	}
	e = rtattr(e, vlandbEntryState, []byte{uint8(s.State)})
	return rtattr(vlanDumpBody(ifindex), vlandbEntry|nlaFNested, e)
}

// parseVLANStates reads one message of an RTM_GETVLAN dump.
func parseVLANStates(b []byte) (ifindex int, out []vlanState) {
	if len(b) < 8 {
		return 0, nil
	}
	ifindex = int(binary.NativeEndian.Uint32(b[4:]))
	for a := b[8:]; len(a) >= 4; {
		l, typ := int(binary.NativeEndian.Uint16(a)), binary.NativeEndian.Uint16(a[2:])&0x3fff
		if l < 4 || l > len(a) {
			break
		}
		if typ == vlandbEntry {
			e := parseAttrs(a[4:l])
			if i := e[vlandbEntryInfo]; len(i) >= 4 {
				s := vlanState{From: int(binary.NativeEndian.Uint16(i[2:])), State: -1}
				s.To = s.From
				if r := e[vlandbEntryRange]; len(r) >= 2 {
					s.To = int(binary.NativeEndian.Uint16(r))
				}
				if st := e[vlandbEntryState]; len(st) >= 1 {
					s.State = int(st[0])
				}
				if s.To >= s.From && s.From >= 1 && s.To <= 4095 {
					out = append(out, s)
				}
			}
		}
		a = a[min(len(a), (l+3)&^3):]
	}
	return ifindex, out
}

// portStateBody sets a bridge port's state (RTM_SETLINK).
func portStateBody(ifindex, state int) []byte {
	b := make([]byte, 16) // struct ifinfomsg
	b[0] = stpAFBridge
	binary.NativeEndian.PutUint32(b[4:], uint32(ifindex))
	return rtattr(b, stpLinkProtinfo|nlaFNested, rtattr(nil, stpBrportState, []byte{uint8(state)}))
}

// fdbFlushBody deletes what a port learned in a VLAN (RTM_DELNEIGH with NLM_F_BULK, since
// 5.19): not permanent, static or externally learned entries.
func fdbFlushBody(ifindex, vlan int) []byte {
	b := make([]byte, 12) // struct ndmsg
	b[0] = stpAFBridge
	binary.NativeEndian.PutUint32(b[4:], uint32(ifindex))
	b[10] = stpNtfMaster
	b = rtattr(b, stpNdaVLAN, nlU16(uint16(vlan)))
	b = rtattr(b, stpNdaIfindex, nlU32(uint32(ifindex)))
	b = rtattr(b, stpNdaStateMask, nlU16(stpNudStatic))
	return rtattr(b, stpNdaFlagsMask, []byte{stpNtfExtLearn})
}

// stateRanges joins neighboring VLANs with the same state into ranges. They hold only VLANs
// in ids: the kernel refuses a range with a VLAN the port does not carry.
func stateRanges(ids []int, state func(v int) int) []vlanState {
	var out []vlanState
	for _, v := range ids {
		s := state(v)
		if n := len(out); n > 0 && out[n-1].To == v-1 && out[n-1].State == s {
			out[n-1].To = v
			continue
		}
		out = append(out, vlanState{v, v, s})
	}
	return out
}

const sstpTable = "bgprouter_sstp"

// sstpFilterProg is the classic BPF filter of the SSTP sockets: frames to 01:00:0c:cc:cc:cd.
// Each row is code, jt, jf, k.
var sstpFilterProg = [][4]uint32{
	{0x20, 0, 0, 0},          // ld [0]
	{0x15, 0, 3, 0x01000ccc}, // jeq, else drop
	{0x28, 0, 0, 4},          // ldh [4]
	{0x15, 0, 1, 0xcccd},     // jeq, else drop
	{0x06, 0, 0, 0xffff},     // ret all
	{0x06, 0, 0, 0},          // ret 0
}

// sstpDropScript keeps the bridge from forwarding other switches' SSTP frames in mode
// rapid-pvst: they are for this switch, which sends its own. Packet sockets read a frame
// before this table sees it.
func sstpDropScript(on bool) string {
	t := "table bridge " + sstpTable
	s := t + "\ndelete " + t + "\n"
	if on {
		s += t + " {\n\tchain prerouting {\n\t\ttype filter hook prerouting priority -300; policy accept;\n" +
			"\t\tmeta ibrname \"" + switchBridge + "\" ether daddr 01:00:0c:cc:cc:cd drop\n\t}\n}\n"
	}
	return s
}

func seqInts(a, z int) []int {
	out := make([]int, 0, max(z-a+1, 0))
	for v := a; v <= z; v++ {
		out = append(out, v)
	}
	return out
}
