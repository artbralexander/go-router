package main

import (
	"errors"
	"strings"
	"sync"
)

// Segment routing's label table on its way to the kernel (late.go). OSPF, IS-IS and LDP
// take SR.mu in the loops that send their hellos, so nothing asks or orders the kernel
// with it held: syncLFIB works out the difference under the lock and gives the orders
// after it. Only Run (and finish, at its end) calls it, so the orders keep their order;
// lateWriter carries them out one by one, whichever backend takes the labels.

// srRefusals has the reasons of refusals that came after syncLFIB had gone on; which of
// them still count is what lateWriter knows.
type srRefusals struct {
	mu  sync.Mutex
	why map[uint32]error
}

func (r *srRefusals) put(label uint32, err error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.why == nil {
		r.why = map[uint32]error{}
	}
	r.why[label] = err
}

func (r *srRefusals) take() map[uint32]error {
	r.mu.Lock()
	defer r.mu.Unlock()
	w := r.why
	r.why = nil
	return w
}

// orderEnded is told of the orders that took long. A refused label is tried again at the
// next tick of Run: not at once, or a kernel that refuses all would be asked all the time.
func (s *SR) orderEnded(label uint32, sets bool, err error) {
	switch {
	case err == nil:
	case sets:
		s.refusals.put(label, err)
	default:
		s.log.Warn("label delete", "label", label, "err", err)
	}
}

// deleteLabel orders a label out of the kernel, unless it is somebody else's by then: the
// label space may have given it to LDP or a VPN since.
func (s *SR) deleteLabel(l uint32) {
	ours := func() bool {
		o, held := s.labels.Owner(l)
		return !held || strings.HasPrefix(o, "sr-")
	}
	err := s.dpw.do(l, false, func() error {
		if d, ok := s.dp.(labelDeleter); ok {
			return d.DeleteIf(l, ours)
		}
		return s.dp.Delete(l) // a table of our own
	})
	if err != nil {
		s.log.Warn("label delete", "label", l, "err", err)
	}
}

// syncLFIB programs the difference to the label table. Entries the kernel refused are
// tried again at every call. The caller holds no lock.
func (s *SR) syncLFIB(want map[uint32]lfibEntry) {
	if s.dp == nil {
		return
	}
	var gone []uint32
	var set []lfibEntry
	s.mu.Lock()
	for l := range s.failed {
		if _, ok := s.lfib[l]; ok && !s.dpw.pending(l) { // written late, unless its refusal follows
			delete(s.failed, l)
		}
	}
	why := s.refusals.take()
	for _, l := range s.dpw.allRefused() { // and no newer order given since
		if _, ok := s.lfib[l]; ok {
			err := why[l]
			if err == nil {
				err = errors.New("refused by the kernel")
			}
			s.refused(l, err)
			gone = append(gone, l) // the kernel may hold the old entry
		}
	}
	for l := range s.lfib {
		if _, ok := want[l]; !ok {
			gone = append(gone, l)
			delete(s.lfib, l)
		}
	}
	for l := range s.failed {
		if _, ok := want[l]; !ok {
			delete(s.failed, l)
		}
	}
	for l, e := range want {
		if old, ok := s.lfib[l]; !ok || !old.equal(e) {
			e.Label = l
			set = append(set, e)
			s.lfib[l] = e
		}
	}
	s.mu.Unlock()

	for _, l := range gone {
		s.deleteLabel(l)
	}
	for _, e := range set {
		err := s.dpw.do(e.Label, true, func() error { return s.dp.Replace(e.Label, e.Paths) })
		if err != nil {
			s.deleteLabel(e.Label) // the kernel may hold the old entry
		}
		s.mu.Lock()
		if err != nil {
			s.refused(e.Label, err)
		} else if !s.dpw.pending(e.Label) {
			delete(s.failed, e.Label)
		}
		s.mu.Unlock()
	}
}

// refused notes that a label is not in the kernel, and why. Caller holds mu.
func (s *SR) refused(l uint32, err error) {
	if s.failed[l] != err.Error() {
		s.log.Debug("label not installed", "label", l, "prefix", s.lfib[l].FEC, "err", err)
	}
	s.failed[l] = err.Error()
	delete(s.lfib, l)
}
