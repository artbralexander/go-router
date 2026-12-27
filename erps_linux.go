package main

import "errors"

// erpsBridge talks to the bridge as the spanning tree agent does.
var erpsBridge = &linuxRSTPHost{bridge: switchBridge}

// Forwarding undoes what a spanning tree in user space left on a ring port: the kernel
// itself starts a port in state blocking then, after every loss of the link.
func (sysERPS) Forwarding(port string) error {
	if snapSysfs(switchBridge, "bridge/stp_state") == "1" {
		return nil // the kernel's own spanning tree sets the state; it hears nobody there, and forwards
	}
	var errs []error
	if st := snapSysfs(port, "brport/state"); st != "" && kstateOf[st] != kForwarding {
		errs = append(errs, erpsBridge.SetState(port, kForwarding))
	}
	vlans, err := erpsBridge.PortVLANs()
	if err != nil {
		return errors.Join(append(errs, err)...)
	}
	for _, v := range vlans[port] {
		if v.State != kForwarding {
			v.State = kForwarding
			errs = append(errs, erpsBridge.SetVLANState(port, v))
		}
	}
	return errors.Join(errs...)
}

func (sysERPS) Flush(port string, vlans []int) error {
	if ifaceMaster(port) == "" {
		return nil
	}
	return erpsBridge.FlushVLANs(port, vlans)
}
