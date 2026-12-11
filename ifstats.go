package main

import (
	"os"
	"strconv"
	"strings"
)

// fillIfaceCounters reads the kernel's operstate and packet counters from sysfs;
// on systems without it the fields stay zero.
func fillIfaceCounters(v *ifaceView) {
	base := "/sys/class/net/" + v.Name + "/"
	if b, err := os.ReadFile(base + "operstate"); err == nil {
		v.Oper = strings.TrimSpace(string(b))
	}
	rd := func(name string) uint64 {
		b, err := os.ReadFile(base + "statistics/" + name)
		if err != nil {
			return 0
		}
		n, _ := strconv.ParseUint(strings.TrimSpace(string(b)), 10, 64)
		return n
	}
	v.RxPackets, v.RxBytes, v.RxErrors, v.RxDropped = rd("rx_packets"), rd("rx_bytes"), rd("rx_errors"), rd("rx_dropped")
	v.TxPackets, v.TxBytes, v.TxErrors, v.TxDropped = rd("tx_packets"), rd("tx_bytes"), rd("tx_errors"), rd("tx_dropped")
}
