package main

import "fmt"

// mvDataplane is what a multicast VPN (mvpn.go) needs of the kernel, besides the VRF's
// multicast table. The maps and programs behind it are in mvpn_bpf.go; fakeMVDP in the
// tests simulates the core between several PEs.
type mvDataplane interface {
	SetCore(ifaces []string) error
	// SetVRF makes the device of a VRF, and returns the end that is in its multicast table.
	SetVRF(p mvDevPlan) (ifindex int, err error)
	DelVRF(table uint32) error
	// VRFReady reports whether the device is as SetVRF left it: a VRF that was made again
	// has lost it.
	VRFReady(p mvDevPlan) bool
	// SetLabel lets packets with a label into the VRF, marked as the sender's.
	SetLabel(label, table, sender uint32) error
	DelLabel(label uint32)
	LabelCounters(label uint32) l2PWCounters
	// SetCopy programs the encapsulation toward one PE under a number; nil removes it.
	SetCopy(id uint32, v *pwTxValue) error
	CopyCounters(id uint32) l2PWCounters
	// SetSend names the copies of a flow that leaves the VRF through the device; without
	// an entry (nil) its packets are dropped.
	SetSend(table uint32, f sgKey, copies []uint32) error
	// SetTake names the senders a flow is taken from; nil: from nobody.
	SetTake(table uint32, f sgKey, t *mvTake) error
	FlowCounters(table uint32, f sgKey) mvFlowCounters
	Unjoined(table uint32) uint64
	CloseMVPN()
}

type mvDevPlan struct {
	Table uint32
	VRF   string
	MTU   int
}

// mvTake are the senders of a flow: usually one, and a second while the flow moves.
type mvTake struct{ From, From2 uint32 }

type mvFlowCounters struct {
	TxPackets uint64 `json:"tx_packets"`
	TxBytes   uint64 `json:"tx_bytes"`
	RxPackets uint64 `json:"rx_packets"`
	WrongPE   uint64 `json:"rx_wrong_pe"` // from another PE than the one joined
}

func mvInnerName(table uint32) string { return fmt.Sprintf("mv%di", table) }
func mvOuterName(table uint32) string { return fmt.Sprintf("mv%do", table) }

// mvL2 is the view of the shared dataplane for multicast VPNs.
type mvL2 struct {
	*l2User
	mvDataplane
}

func (m *mvL2) SetCore(ifaces []string) error { return m.l2User.SetCore(ifaces) }

func (m *mvL2) CloseMVPN() {
	m.l2User.s.mu.Lock()
	m.mvDataplane.CloseMVPN()
	m.l2User.s.mu.Unlock()
	m.l2User.Close()
}

func (s *l2Share) openMVPN() (*mvL2, error) {
	u, err := s.open()
	if err != nil {
		return nil, err
	}
	x, ok := u.l2Dataplane.(mvDataplane)
	if !ok {
		u.Close()
		return nil, fmt.Errorf("this dataplane cannot run multicast VPNs")
	}
	return &mvL2{u, x}, nil
}
