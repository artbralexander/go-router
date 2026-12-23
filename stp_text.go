package main

import (
	"fmt"
	"strings"
)

// bpduText describes a BPDU for "debug spanning-tree bpdu".
func bpduText(raw []byte) string {
	m, err := decodeMSTBPDU(raw)
	if err != nil {
		return err.Error()
	}
	if m.Type == bpduTCN {
		return "STP topology change notification"
	}
	kind := "STP"
	switch {
	case m.MST:
		kind = "MST"
	case m.Type == bpduRST:
		kind = "RST"
	}
	s := fmt.Sprintf("%s root %s cost %d bridge %s port %04x age %d flags %s", kind, m.Root, m.Cost, m.Bridge, m.Port, secs(m.MsgAge), bpduFlagText(m.Flags))
	if !m.MST {
		return s
	}
	s += fmt.Sprintf(" region %q revision %d digest %x sender %s cost %d hops %d", m.ConfigID.nameText(), m.ConfigID.Revision, m.ConfigID.Digest, m.CISTBr, m.IntCost, m.Hops)
	for i := range m.MSTIs {
		t := &m.MSTIs[i]
		s += fmt.Sprintf(" MST%d root %s cost %d hops %d flags %s", t.MSTID(), t.Root, t.Cost, t.Hops, bpduFlagText(t.Flags))
	}
	return s
}

func bpduFlagText(f uint8) string {
	var out []string
	for _, x := range []struct {
		bit  uint8
		name string
	}{{0x01, "tc"}, {0x02, "proposal"}, {0x10, "learning"}, {0x20, "forwarding"}, {0x40, "agreement"}} {
		if f&x.bit != 0 {
			out = append(out, x.name)
		}
	}
	out = append(out, [4]string{"unknown", "alternate", "root", "designated"}[f>>2&3])
	return strings.Join(out, ",")
}
