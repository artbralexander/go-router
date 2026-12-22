package main

import "time"

// lastSeqs remembers the sequence numbers of this router's flushed LSAs (OSPFv2 and
// OSPFv3). A flushed LSA leaves the database once every neighbor has acknowledged it, but
// a neighbor may keep its copy at MaxAge for a minute (FRR does), and a new instance that
// starts at the initial sequence number again is older than that copy: the neighbor
// ignores it. Announcing the LSA again therefore continues the old numbering.
type lastSeqs[K comparable] map[K]lastSeq

type lastSeq struct {
	seq int32
	at  time.Time
}

// flushed records that the LSA k left the database with sequence number seq.
func (m *lastSeqs[K]) flushed(k K, seq int32, now time.Time) {
	if *m == nil {
		*m = lastSeqs[K]{}
	}
	for x, s := range *m { // nobody keeps a copy longer than MaxAge
		if now.Sub(s.at) > maxAge*time.Second {
			delete(*m, x)
		}
	}
	(*m)[k] = lastSeq{seq, now}
}

// next is the sequence number of a new LSA k that is not in the database.
func (m lastSeqs[K]) next(k K) int32 {
	s, ok := m[k]
	if !ok || s.seq < initialSeq || s.seq == maxSeq {
		return initialSeq
	}
	return s.seq + 1
}
