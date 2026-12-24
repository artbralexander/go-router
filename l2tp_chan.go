package main

import "time"

// Reliable delivery of L2TP control messages (RFC 3931 section 4.2, RFC 2661 section
// 5.8): sequence numbers, a sliding window with slow start (appendix A),
// retransmission with exponential backoff, and in-order delivery. It is pure: the
// owner calls recv and tick with the time, and flush hands out what to send.
type l2tpChan struct {
	// what the class sets
	Retries            int
	RTOMin, RTOMax     time.Duration
	Window             int // receive window: how far ahead a message is kept
	ns, nr             uint16
	queue              []*l2tpMsg // not acknowledged; the first inflight ones are sent
	inflight           int
	sentMax            uint16 // the Ns after the highest one ever sent
	peerWindow         int
	cwnd, ssthresh, ca int
	tries              int
	rto                time.Duration
	deadline           time.Time
	ackDue             bool
	ahead              map[uint16]*l2tpMsg // received out of order
	lastRx             time.Time

	Retransmits, Duplicates uint64
}

const (
	l2tpDefaultPeerWindow = 4 // without a Receive Window Size AVP
	l2tpMaxQueue          = 8192
)

func newL2TPChan(retries int, rtoMin, rtoMax time.Duration, window int, now time.Time) *l2tpChan {
	return &l2tpChan{Retries: retries, RTOMin: rtoMin, RTOMax: rtoMax, Window: window, peerWindow: l2tpDefaultPeerWindow,
		cwnd: 1, ssthresh: l2tpDefaultPeerWindow, rto: rtoMin, ahead: map[uint16]*l2tpMsg{}, lastRx: now}
}

// seqDiff is a-b in sequence space.
func l2tpSeqDiff(a, b uint16) int { return int(int16(a - b)) }

func (c *l2tpChan) setPeerWindow(n uint16) {
	if n > 0 {
		c.peerWindow = min(int(n), 1024)
		c.ssthresh = c.peerWindow
	}
}

// push queues a message and gives it its sequence number.
func (c *l2tpChan) push(m *l2tpMsg) {
	m.Ns = c.ns
	c.ns++
	c.queue = append(c.queue, m)
}

// recv takes a received message: its acknowledgment, and the messages that are now in
// order. A message whose Nr acknowledges what was never sent is ignored altogether.
func (c *l2tpChan) recv(m *l2tpMsg, now time.Time) []*l2tpMsg {
	if len(c.queue) > 0 {
		first := c.queue[0].Ns
		if d := l2tpSeqDiff(m.Nr, first); d > 0 {
			if d > l2tpSeqDiff(c.sentMax, first) {
				return nil
			}
			c.queue = c.queue[d:]
			c.inflight = max(0, c.inflight-d)
			c.tries, c.rto = 0, c.RTOMin
			c.deadline = now.Add(c.rto)
			for range d {
				if c.cwnd < c.ssthresh {
					c.cwnd++
				} else if c.ca++; c.ca >= c.cwnd {
					c.cwnd, c.ca = min(c.cwnd+1, c.peerWindow), 0
				}
			}
		}
	} else if l2tpSeqDiff(m.Nr, c.ns) > 0 {
		return nil
	}
	c.lastRx = now
	if m.isAck() {
		return nil
	}
	if len(c.queue) > l2tpMaxQueue {
		return nil // a peer that asks and never acknowledges the answers has to wait
	}
	c.ackDue = true
	d := l2tpSeqDiff(m.Ns, c.nr)
	switch {
	case d < 0:
		c.Duplicates++
		return nil
	case d > 0:
		if d < c.Window {
			c.ahead[m.Ns] = m
		}
		return nil
	}
	out := []*l2tpMsg{m}
	c.nr++
	for {
		n := c.ahead[c.nr]
		if n == nil {
			return out
		}
		delete(c.ahead, c.nr)
		out = append(out, n)
		c.nr++
	}
}

// flush sends what the windows allow. It returns whether an acknowledgment is still
// owed because no message carried it.
func (c *l2tpChan) flush(now time.Time, send func(*l2tpMsg)) (ackOwed bool) {
	for c.inflight < len(c.queue) && c.inflight < min(c.cwnd, c.peerWindow) {
		m := c.queue[c.inflight]
		if c.inflight == 0 {
			c.deadline = now.Add(c.rto)
		}
		c.inflight++
		c.transmit(m, send)
	}
	ackOwed, c.ackDue = c.ackDue, false
	return ackOwed
}

func (c *l2tpChan) transmit(m *l2tpMsg, send func(*l2tpMsg)) {
	m.Nr = c.nr
	if n := m.Ns + 1; l2tpSeqDiff(n, c.sentMax) > 0 {
		c.sentMax = n
	}
	c.ackDue = false
	send(m)
}

// tick sends the oldest message again when its time has come. It reports false when
// the peer has not answered the last try: the connection is dead.
func (c *l2tpChan) tick(now time.Time, send func(*l2tpMsg)) bool {
	if c.inflight == 0 || now.Before(c.deadline) {
		return true
	}
	if c.tries >= c.Retries {
		return false
	}
	c.tries++
	c.Retransmits++
	c.ssthresh = max(1, c.cwnd/2)
	c.cwnd, c.ca = 1, 0
	c.inflight = 1 // the others follow as the window opens again
	c.rto = min(2*c.rto, c.RTOMax)
	c.deadline = now.Add(c.rto)
	c.transmit(c.queue[0], send)
	return true
}
