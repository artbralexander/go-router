package main

// The arithmetic of the jitter operations: from what was sent and what came back to
// round trip time, delay variation and loss per direction, one-way delay, and the voice
// quality estimates. Pure functions; every time is in microseconds.

import (
	"math"
	"slices"
	"time"
)

// SLAAgg is the minimum, average and maximum of a set of values.
type SLAAgg struct {
	N   int64 `json:"n"`
	Min int64 `json:"min"`
	Max int64 `json:"max"`
	Sum int64 `json:"sum"`
}

func (a *SLAAgg) add(v int64) {
	if a.N == 0 || v < a.Min {
		a.Min = v
	}
	if a.N == 0 || v > a.Max {
		a.Max = v
	}
	a.N++
	a.Sum += v
}

func (a *SLAAgg) merge(b SLAAgg) {
	if b.N == 0 {
		return
	}
	if a.N == 0 {
		*a = b
		return
	}
	a.Min, a.Max = min(a.Min, b.Min), max(a.Max, b.Max)
	a.N += b.N
	a.Sum += b.Sum
}

func (a SLAAgg) avg() int64 {
	if a.N == 0 {
		return 0
	}
	return a.Sum / a.N
}

// SLAJitter is what a jitter operation measured, or the sum of several. Times are in
// microseconds. SD is from this router (the source) to the destination, DS the way back.
type SLAJitter struct {
	Sent     int64  `json:"packets_sent"`
	Received int64  `json:"packets_received"`
	RTT      SLAAgg `json:"rtt_us"`
	// delay variation between packets that arrived one after the other
	PosSD SLAAgg `json:"positive_sd_us"`
	NegSD SLAAgg `json:"negative_sd_us"`
	PosDS SLAAgg `json:"positive_ds_us"`
	NegDS SLAAgg `json:"negative_ds_us"`
	// RTJitter is the variation of the round trip, when the directions are not known
	RTJitter SLAAgg `json:"round_trip_jitter_us"`
	// OneWay* need both clocks synchronised
	OneWaySD SLAAgg `json:"one_way_sd_us"`
	OneWayDS SLAAgg `json:"one_way_ds_us"`
	// LossSD and LossDS are packets known to be lost on the way there or back, MIA
	// (missing in action) those where it cannot be told
	LossSD   int64 `json:"loss_sd"`
	LossDS   int64 `json:"loss_ds"`
	MIA      int64 `json:"loss_unknown"`
	SeqSD    int64 `json:"out_of_sequence_sd"`
	SeqDS    int64 `json:"out_of_sequence_ds"`
	Late     int64 `json:"late"`
	MaxBurst int64 `json:"successive_loss_max"`
	// MOS is the mean opinion score times 100, ICPIF the calculated planning
	// impairment factor; one value per operation
	MOS   SLAAgg `json:"mos_x100"`
	ICPIF SLAAgg `json:"icpif"`
	// Resolution is the unit of the far end's time stamps in microseconds (0: finer)
	Resolution int64 `json:"resolution_us,omitempty"`
}

func (j *SLAJitter) merge(b *SLAJitter) {
	if b == nil {
		return
	}
	j.Sent += b.Sent
	j.Received += b.Received
	for _, p := range [][2]*SLAAgg{{&j.RTT, &b.RTT}, {&j.PosSD, &b.PosSD}, {&j.NegSD, &b.NegSD}, {&j.PosDS, &b.PosDS}, {&j.NegDS, &b.NegDS},
		{&j.RTJitter, &b.RTJitter}, {&j.OneWaySD, &b.OneWaySD}, {&j.OneWayDS, &b.OneWayDS}, {&j.MOS, &b.MOS}, {&j.ICPIF, &b.ICPIF}} {
		p[0].merge(*p[1])
	}
	j.LossSD += b.LossSD
	j.LossDS += b.LossDS
	j.MIA += b.MIA
	j.SeqSD += b.SeqSD
	j.SeqDS += b.SeqDS
	j.Late += b.Late
	j.MaxBurst = max(j.MaxBurst, b.MaxBurst)
	j.Resolution = max(j.Resolution, b.Resolution)
}

// jitterSD and the like: the average variation, positive and negative together.
func (j *SLAJitter) jitterSD() (int64, bool) { return slaMean(j.PosSD, j.NegSD) }
func (j *SLAJitter) jitterDS() (int64, bool) { return slaMean(j.PosDS, j.NegDS) }
func (j *SLAJitter) jitterAvg() (int64, bool) {
	if j.RTJitter.N > 0 {
		return j.RTJitter.avg(), true
	}
	return slaMean(j.PosSD, j.NegSD, j.PosDS, j.NegDS)
}

func slaMean(as ...SLAAgg) (int64, bool) {
	var n, s int64
	for _, a := range as {
		n += a.N
		s += a.Sum
	}
	if n == 0 {
		return 0, false
	}
	return s / n, true
}

// slaSample is one packet of a stream.
type slaSample struct {
	sent    time.Duration // since the start of the stream, by the monotonic clock
	back    time.Duration // when the answer arrived
	got     bool
	late    bool // the answer came after the timeout: counted as lost
	order   int  // the order of arrival
	stamped bool // t2 and t3 are valid
	t1      int64
	t2, t3  int64 // the far end's receive and send time, any epoch, microseconds
	t4      int64 // our wall clock at arrival (t1: at sending), same epoch as t2 if synchronised
	respSeq uint32
}

// slaStream turns a stream into the numbers. seqs: the far end numbers what it receives,
// which tells the loss of the two directions apart. sync: both clocks are synchronised.
func slaStream(ss []slaSample, seqs, sync bool) *SLAJitter {
	j := &SLAJitter{Sent: int64(len(ss))}
	last, burst := -1, int64(0) // the last packet that came back
	var topResp uint32
	var prev *slaSample
	for i := range ss {
		s := &ss[i]
		if s.late {
			j.Late++
		}
		if !s.got || s.late {
			burst++
			j.MaxBurst = max(j.MaxBurst, burst)
			prev = nil
			continue
		}
		burst, last = 0, i
		j.Received++
		topResp = max(topResp, s.respSeq)
		rtt := (s.back - s.sent).Microseconds()
		if s.stamped {
			if hold := s.t3 - s.t2; hold > 0 && hold < rtt {
				rtt -= hold // the time the far end needed to answer
			}
		}
		j.RTT.add(rtt)
		if sync && s.stamped {
			sd, ds := s.t2-s.t1, s.t4-s.t3
			// clocks that claim to be right but are not give a negative time in one direction
			if sd >= 0 && ds >= 0 {
				j.OneWaySD.add(sd)
				j.OneWayDS.add(ds)
			}
		}
		if prev != nil {
			if s.stamped && prev.stamped {
				slaVary(&j.PosSD, &j.NegSD, (s.t2-prev.t2)-(s.sent-prev.sent).Microseconds())
				slaVary(&j.PosDS, &j.NegDS, (s.back-prev.back).Microseconds()-(s.t3-prev.t3))
			} else {
				d := ((s.back - s.sent) - (prev.back - prev.sent)).Microseconds()
				j.RTJitter.add(max(d, -d))
			}
		}
		prev = s
	}
	if sync && j.OneWaySD.N != j.Received { // some were impossible: trust none
		j.OneWaySD, j.OneWayDS = SLAAgg{}, SLAAgg{}
	}
	lost := j.Sent - j.Received - j.Late
	if !seqs {
		j.MIA = lost
		return j
	}
	// after the last answer nobody knows where a packet was lost
	tail := int64(0)
	for i := last + 1; i < len(ss); i++ {
		if !ss[i].late {
			tail++
		}
	}
	j.MIA = tail
	j.LossSD = min(max(int64(last+1)-int64(topResp), 0), lost-tail)
	j.LossDS = lost - tail - j.LossSD
	j.SeqSD, j.SeqDS = slaDisorder(ss)
	return j
}

func slaVary(pos, neg *SLAAgg, d int64) {
	switch {
	case d > 0:
		pos.add(d)
	case d < 0:
		neg.add(-d)
	default: // no variation counts for the average, on neither side in particular
		pos.add(0)
	}
}

// slaDisorder counts packets that arrived after one sent later, per direction.
func slaDisorder(ss []slaSample) (sd, ds int64) {
	type p struct {
		seq  int
		resp uint32
		ord  int
	}
	var ps []p
	for i, s := range ss {
		if s.got && !s.late {
			ps = append(ps, p{i, s.respSeq, s.order})
		}
	}
	slices.SortStableFunc(ps, func(a, b p) int { return int(int64(a.resp) - int64(b.resp)) })
	top := -1
	for _, x := range ps {
		if x.seq < top {
			sd++
		}
		top = max(top, x.seq)
	}
	slices.SortStableFunc(ps, func(a, b p) int { return a.ord - b.ord })
	var topR uint32
	for _, x := range ps {
		if x.resp < topR {
			ds++
		}
		topR = max(topR, x.resp)
	}
	return sd, ds
}

// slaCodec is a voice codec "udp-jitter ... codec" simulates.
type slaCodec struct {
	size     int // bytes of a packet: voice and 12 of RTP
	interval int // milliseconds
	ie, k, b float64
}

var slaCodecs = map[string]slaCodec{
	"g711alaw": {172, 20, 0, 30, 15},
	"g711ulaw": {172, 20, 0, 30, 15},
	"g729a":    {32, 20, 11, 40, 10},
}

var slaCodecNames = []string{"g711alaw", "g711ulaw", "g729a"}

const slaCodecPackets = 1000

// slaVoice adds MOS and ICPIF for a codec. The formula is the simplified E-model of ITU-T
// G.107: Id = 0.024 d + 0.11 (d - 177.3) over 177.3 ms, Ie = ie + k ln(1 + b loss),
// ICPIF = Id + Ie - A, R = 94.2 - ICPIF. Cisco works with tables: small differences are
// normal.
func slaVoice(j *SLAJitter, codec string, advantage int) {
	c, ok := slaCodecs[codec]
	if !ok || j.Sent == 0 {
		return
	}
	loss := float64(j.Sent-j.Received) / float64(j.Sent)
	d := float64(j.RTT.avg()) / 2000 // one way, milliseconds
	if j.OneWaySD.N > 0 {
		d = float64(j.OneWaySD.avg()) / 1000
	}
	id := 0.024 * d
	if d > 177.3 {
		id += 0.11 * (d - 177.3)
	}
	ie := c.ie + c.k*math.Log(1+c.b*loss)
	icpif := max(id+ie-float64(advantage), 0)
	r := 94.2 - icpif
	mos := 1 + 0.035*r + 7e-6*r*(r-60)*(100-r)
	switch {
	case r <= 0 || j.Received == 0:
		mos = 1
	case mos > 5:
		mos = 5
	}
	j.MOS.add(int64(math.Round(max(mos, 1) * 100)))
	j.ICPIF.add(int64(math.Round(icpif)))
}
