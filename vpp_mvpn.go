package main

import "errors"

// Multicast VPNs with the VPP dataplane: the kernel forwards the multicast, as everywhere
// (vppModeReasons), so its programs make and take the labelled packets too. VPP hands it
// the labels, as it does for pseudowires that stay in the kernel.

var errMVNoKernel = errors.New("the kernel's dataplane has no multicast VPNs")

func (s *splitL2DP) mvKernel() mvDataplane {
	k, _ := s.k.(mvDataplane)
	return k
}

func (s *splitL2DP) SetVRF(p mvDevPlan) (int, error) {
	if k := s.mvKernel(); k != nil {
		return k.SetVRF(p)
	}
	return 0, errMVNoKernel
}

func (s *splitL2DP) DelVRF(table uint32) error {
	if k := s.mvKernel(); k != nil {
		return k.DelVRF(table)
	}
	return nil
}

func (s *splitL2DP) VRFReady(p mvDevPlan) bool {
	k := s.mvKernel()
	return k != nil && k.VRFReady(p)
}

func (s *splitL2DP) SetLabel(label, table, sender uint32) error {
	k := s.mvKernel()
	if k == nil {
		return errMVNoKernel
	}
	if err := k.SetLabel(label, table, sender); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.mvpn == nil {
		s.mvpn = map[uint32]bool{}
	}
	s.mvpn[label] = true
	s.handed()
	return nil
}

func (s *splitL2DP) DelLabel(label uint32) {
	s.mu.Lock()
	if s.mvpn[label] {
		delete(s.mvpn, label)
		s.handed()
	}
	s.mu.Unlock()
	if k := s.mvKernel(); k != nil {
		k.DelLabel(label)
	}
}

func (s *splitL2DP) LabelCounters(label uint32) (c l2PWCounters) {
	if k := s.mvKernel(); k != nil {
		c = k.LabelCounters(label)
	}
	return c
}

func (s *splitL2DP) SetCopy(id uint32, v *pwTxValue) error {
	if k := s.mvKernel(); k != nil {
		return k.SetCopy(id, v)
	}
	return errMVNoKernel
}

func (s *splitL2DP) CopyCounters(id uint32) (c l2PWCounters) {
	if k := s.mvKernel(); k != nil {
		c = k.CopyCounters(id)
	}
	return c
}

func (s *splitL2DP) SetSend(table uint32, f sgKey, copies []uint32) error {
	if k := s.mvKernel(); k != nil {
		return k.SetSend(table, f, copies)
	}
	return errMVNoKernel
}

func (s *splitL2DP) SetTake(table uint32, f sgKey, t *mvTake) error {
	if k := s.mvKernel(); k != nil {
		return k.SetTake(table, f, t)
	}
	return errMVNoKernel
}

func (s *splitL2DP) FlowCounters(table uint32, f sgKey) (c mvFlowCounters) {
	if k := s.mvKernel(); k != nil {
		c = k.FlowCounters(table, f)
	}
	return c
}

func (s *splitL2DP) Unjoined(table uint32) uint64 {
	if k := s.mvKernel(); k != nil {
		return k.Unjoined(table)
	}
	return 0
}

func (s *splitL2DP) CloseMVPN() {
	s.mu.Lock()
	s.mvpn = nil
	s.handed()
	s.mu.Unlock()
	if k := s.mvKernel(); k != nil {
		k.CloseMVPN()
	}
}
