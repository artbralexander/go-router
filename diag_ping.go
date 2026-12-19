package main

// ping: ICMP echo from the daemon, IOS semantics. Probes go one at a time: the next is
// sent when the previous one is answered or timed out (and the interval has passed).

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"net/netip"
	"strconv"
	"strings"
	"syscall"
	"time"
)

type pingReq struct {
	diagTarget
	Repeat   int    `json:"repeat,omitempty"`   // default 5
	Size     int    `json:"size,omitempty"`     // datagram size with the IP header, default 100
	Timeout  *int   `json:"timeout,omitempty"`  // seconds to wait for each answer, default 2
	Interval int    `json:"interval,omitempty"` // milliseconds between probes (at least), default 0
	DF       bool   `json:"df_bit,omitempty"`
	TTL      int    `json:"ttl,omitempty"`
	TOS      int    `json:"tos,omitempty"`
	Data     string `json:"data,omitempty"` // 16-bit pattern in hex, default ABCD
}

// pingEvent is one line of the stream: "start", "probe" or "done".
type pingEvent struct {
	Type     string `json:"type"`
	Dest     string `json:"dest,omitempty"`
	Addr     string `json:"addr,omitempty"`
	Source   string `json:"source,omitempty"`
	VRF      string `json:"vrf,omitempty"`
	Size     int    `json:"size,omitempty"`
	Repeat   int    `json:"repeat,omitempty"`
	Timeout  int    `json:"timeout,omitempty"`
	Seq      int    `json:"seq,omitempty"`
	Code     string `json:"code,omitempty"` // ! . U M Q & ?
	From     string `json:"from,omitempty"`
	RTTus    int64  `json:"rtt_us,omitempty"`
	Message  string `json:"message,omitempty"`
	Sent     int    `json:"sent,omitempty"`
	Received int    `json:"received,omitempty"`
	MinUs    int64  `json:"min_us,omitempty"`
	AvgUs    int64  `json:"avg_us,omitempty"`
	MaxUs    int64  `json:"max_us,omitempty"`
	Error    string `json:"error,omitempty"`
}

const pingDefaultPattern = 0xABCD

// check validates the options and fills in the defaults; v6 decides the size limits.
func (p *pingReq) check() error {
	if p.Repeat == 0 {
		p.Repeat = 5
	}
	if p.Repeat < 1 || p.Repeat > 2147483647 {
		return errors.New("repeat count must be 1-2147483647")
	}
	if p.Size == 0 {
		p.Size = 100
	}
	if p.Size < 36 || p.Size > 18024 {
		return errors.New("datagram size must be 36-18024")
	}
	if p.Timeout == nil {
		t := 2
		p.Timeout = &t
	}
	if *p.Timeout < 0 || *p.Timeout > 3600 {
		return errors.New("timeout must be 0-3600 seconds")
	}
	if p.Interval < 0 || p.Interval > 3600000 {
		return errors.New("interval must be 0-3600000 milliseconds")
	}
	if p.TTL < 0 || p.TTL > 255 {
		return errors.New("ttl must be 1-255")
	}
	if p.TOS < 0 || p.TOS > 255 {
		return errors.New("type of service must be 0-255")
	}
	if _, err := pingPattern(p.Data); err != nil {
		return err
	}
	return nil
}

func pingPattern(s string) (uint16, error) {
	if s == "" {
		return pingDefaultPattern, nil
	}
	v, err := strconv.ParseUint(strings.TrimPrefix(strings.ToLower(s), "0x"), 16, 16)
	if err != nil {
		return 0, fmt.Errorf("data pattern must be a 16-bit hexadecimal number, not %q", s)
	}
	return uint16(v), nil
}

// runPing sends the probes and reports each answer through emit. It stops when ctx ends.
func runPing(ctx context.Context, env diagEnv, p pingReq, emit func(pingEvent) error) error {
	if err := p.check(); err != nil {
		return err
	}
	r, err := env.resolve(ctx, p.diagTarget)
	if err != nil {
		return err
	}
	hdr := 28
	if r.V6 {
		hdr = 48
		if p.Size < 48 {
			return errors.New("IPv6 datagram size must be 48-18024")
		}
	}
	pattern, _ := pingPattern(p.Data)
	conn, err := openDiagICMP(ctx, diagSockOpts{V6: r.V6, Device: r.Device, Src: r.Src, TTL: p.TTL, TOS: p.TOS, DF: p.DF})
	if err != nil {
		return err
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { _ = conn.SetReadDeadline(time.Unix(1, 0)) })
	defer stop()
	start := pingEvent{Type: "start", Dest: p.Dest, Addr: r.Dst.String(), VRF: p.VRF, Size: p.Size, Repeat: p.Repeat, Timeout: *p.Timeout}
	if r.Src.IsValid() {
		start.Source = r.Src.String()
	}
	if err := emit(start); err != nil {
		return err
	}
	id := uint16(rand.N(65536))
	timeout := time.Duration(*p.Timeout) * time.Second
	interval := time.Duration(p.Interval) * time.Millisecond
	var sent, got int
	var minRTT, maxRTT, sumRTT time.Duration
	buf := make([]byte, 65536)
	for i := 0; i < p.Repeat && ctx.Err() == nil; i++ {
		seq := uint16(i)
		began := time.Now()
		ev := pingEvent{Type: "probe", Seq: i, Code: "."}
		werr := conn.WriteTo(icmpEchoPayload(r.V6, id, seq, p.Size-hdr, pattern), r.Dst)
		sent++
		switch {
		case errors.Is(werr, syscall.EMSGSIZE):
			ev.Code, ev.Message = "M", "packet too big for the outgoing interface with DF set"
		case errors.Is(werr, syscall.ENETUNREACH), errors.Is(werr, syscall.EHOSTUNREACH):
			ev.Code, ev.Message = "U", "no route to host"
		case errors.Is(werr, syscall.EACCES), errors.Is(werr, syscall.EPERM):
			ev.Code, ev.Message = "U", "sending prohibited (firewall)"
		case werr != nil:
			ev.Code, ev.Message = "?", werr.Error()
		default:
			_ = conn.SetReadDeadline(began.Add(timeout))
			for ctx.Err() == nil {
				n, from, err := conn.ReadFrom(buf)
				if err != nil {
					break // timeout: "."
				}
				a, ok := parseICMP(buf[:n], r.V6)
				if !ok || a.ID != id || a.Seq != seq {
					continue
				}
				if a.Kind == icmpEchoReplyKind && from != r.Dst {
					continue
				}
				if a.Kind != icmpEchoReplyKind && (a.Kind == icmpOther || a.OrigDst != r.Dst) {
					continue
				}
				ev.Code, ev.From = a.iosCode(), from.String()
				if a.Kind == icmpEchoReplyKind {
					rtt := time.Since(began)
					ev.RTTus = max(rtt.Microseconds(), 1)
					got++
					sumRTT += rtt
					if got == 1 || rtt < minRTT {
						minRTT = rtt
					}
					maxRTT = max(maxRTT, rtt)
				} else if a.Kind == icmpTooBig && a.MTU > 0 {
					ev.Message = fmt.Sprintf("fragmentation needed, MTU %d", a.MTU)
				}
				break
			}
		}
		if ctx.Err() != nil && ev.Code == "." {
			sent-- // aborted while waiting: not counted, as IOS does
			break
		}
		if err := emit(ev); err != nil {
			return err
		}
		if i+1 < p.Repeat {
			if wait := interval - time.Since(began); wait > 0 {
				select {
				case <-ctx.Done():
				case <-time.After(wait):
				}
			}
		}
	}
	done := pingEvent{Type: "done", Sent: sent, Received: got}
	if got > 0 {
		done.MinUs, done.MaxUs = max(minRTT.Microseconds(), 1), max(maxRTT.Microseconds(), 1)
		done.AvgUs = max((sumRTT / time.Duration(got)).Microseconds(), 1)
	}
	return emit(done)
}

// ---------------------------------------------------------------- client side

// pingSummary is IOS's last line.
func pingSummary(ev pingEvent) string {
	pct := 0
	if ev.Sent > 0 {
		pct = ev.Received * 100 / ev.Sent
	}
	s := fmt.Sprintf("Success rate is %d percent (%d/%d)", pct, ev.Received, ev.Sent)
	if ev.Received > 0 {
		s += fmt.Sprintf(", round-trip min/avg/max = %s/%s/%s ms", msec(ev.MinUs), msec(ev.AvgUs), msec(ev.MaxUs))
	}
	return s
}

// msec prints microseconds as IOS's whole milliseconds, with a decimal under 10 ms.
func msec(us int64) string {
	if us < 10000 {
		return strconv.FormatFloat(float64(us)/1000, 'f', 1, 64)
	}
	return strconv.FormatInt((us+500)/1000, 10)
}

// pingHeader is IOS's first lines.
func pingHeader(ev pingEvent) string {
	var sb strings.Builder
	sb.WriteString("Type escape sequence to abort.\n")
	dest := ev.Addr
	if ev.Dest != ev.Addr && ev.Dest != "" {
		dest = fmt.Sprintf("%s (%s)", ev.Dest, ev.Addr)
	}
	fmt.Fprintf(&sb, "Sending %d, %d-byte ICMP Echos to %s, timeout is %d seconds:\n", ev.Repeat, ev.Size, dest, ev.Timeout)
	if ev.Source != "" {
		fmt.Fprintf(&sb, "Packet sent with a source address of %s\n", ev.Source)
	}
	return sb.String()
}

// diagFamily is "ip" or "ipv6" for an address string ("" for a name).
func diagFamily(s string) string {
	a, err := netip.ParseAddr(s)
	switch {
	case err != nil:
		return ""
	case a.Unmap().Is4():
		return "ip"
	}
	return "ipv6"
}
