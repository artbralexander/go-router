package main

// rttMonNotification of CISCO-RTTMON-MIB for the reactions of the IP SLA operations
// ("snmp-server enable traps ipsla").

import "net/netip"

var (
	oidRttMonNotification  = mustOID("1.3.6.1.4.1.9.9.42.2.0.5")
	oidRttMonAdminTag      = mustOID("1.3.6.1.4.1.9.9.42.1.2.1.1.3")
	oidRttMonCollectionAdr = mustOID("1.3.6.1.4.1.9.9.42.1.4.1.1.5")
	oidRttMonReactEntry    = mustOID("1.3.6.1.4.1.9.9.42.1.2.19.1")
)

// slaReaction sends the notification for a reaction that occurred or cleared.
func (a *snmpAgent) slaReaction(ev SLAReactEvent) {
	n := uint32(ev.SLA)
	el := slaElements[ev.Element]
	idx := []uint32{n, uint32(el.num)}
	var dst []byte
	if ip, err := netip.ParseAddr(ev.Target); err == nil {
		dst = ip.Unmap().AsSlice()
	} else {
		dst = []byte(ev.Target)
	}
	occurred := int64(2)
	if ev.Occurred {
		occurred = 1
	}
	a.notify("ipsla", oidRttMonNotification,
		varBind{oidRttMonAdminTag.add(n), vStr(ev.Tag)},
		varBind{oidRttMonCollectionAdr.add(n, 1, 1, 1), vBytes(dst)},
		varBind{oidRttMonReactEntry.add(2).add(idx...), vInt(int64(el.num))},
		varBind{oidRttMonReactEntry.add(10).add(idx...), vInt(occurred)},
		varBind{oidRttMonReactEntry.add(9).add(idx...), vInt(int64(ev.Value))},
		varBind{oidRttMonReactEntry.add(5).add(idx...), vInt(int64(ev.Upper))},
		varBind{oidRttMonReactEntry.add(6).add(idx...), vInt(int64(ev.Lower))})
}
