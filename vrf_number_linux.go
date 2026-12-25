package main

import (
	"encoding/binary"
	"syscall"
)

// linkVRFTable is the table of a VRF device, from the attributes of its link message.
func linkVRFTable(attrs []byte) (uint32, bool) {
	if linkKind(attrs) != "vrf" {
		return 0, false
	}
	data := parseAttrs(parseAttrs(attrs)[syscall.IFLA_LINKINFO])[iflaInfoData]
	if t := parseAttrs(data)[iflaVrfTable]; len(t) == 4 {
		return binary.NativeEndian.Uint32(t), true
	}
	return 0, false
}

// vrfDeviceTables are the VRF devices of this network namespace with their tables.
func vrfDeviceTables() map[string]uint32 {
	data, err := syscall.NetlinkRIB(syscall.RTM_GETLINK, syscall.AF_UNSPEC)
	if err != nil {
		return nil
	}
	msgs, err := syscall.ParseNetlinkMessage(data)
	if err != nil {
		return nil
	}
	out := map[string]uint32{}
	for _, m := range msgs {
		if m.Header.Type != syscall.RTM_NEWLINK || len(m.Data) < syscall.SizeofIfInfomsg {
			continue
		}
		attrs := m.Data[syscall.SizeofIfInfomsg:]
		name := parseAttrs(attrs)[syscall.IFLA_IFNAME]
		if t, ok := linkVRFTable(attrs); ok && len(name) > 1 {
			out[string(name[:len(name)-1])] = t
		}
	}
	return out
}
