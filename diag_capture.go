package main

// "monitor capture": embedded packet capture after IOS XE. A capture point names
// interfaces and directions, a filter and limits; "start" opens a packet socket per
// interface, keeps matching packets in memory until a limit is reached or "stop", and
// the buffer is shown decoded or exported as a pcap file (LINKTYPE_LINUX_SLL, so that
// tunnels without an Ethernet header are captured too). There is no libpcap: the
// filter is a small language of our own (capFilter), evaluated in the daemon on
// every packet of the interface; see docs/diagnostics.md for its cost.

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// ---------------------------------------------------------------- filter

// capFilter is a conjunction of terms.
type capFilter struct {
	Text  string
	terms []capTerm
}

type capTerm struct {
	kind  string // etype, host, net, proto, port
	dir   string // "", src, dst
	etype uint16
	pfx   netip.Prefix
	num   int
}

var capProtos = map[string]int{"icmp": 1, "igmp": 2, "tcp": 6, "udp": 17, "gre": 47, "esp": 50, "icmp6": 58, "ospf": 89, "pim": 103, "vrrp": 112}

// parseCapFilter parses "any" or terms joined by spaces or "and": ip, ip6, arp,
// [src|dst] host ADDR, [src|dst] net PREFIX, proto NAME|N, [src|dst] port N.
func parseCapFilter(s string) (capFilter, error) {
	f := capFilter{Text: strings.Join(strings.Fields(s), " ")}
	w := strings.Fields(strings.ToLower(s))
	if len(w) == 0 || len(w) == 1 && w[0] == "any" {
		f.Text = "any"
		return f, nil
	}
	for i := 0; i < len(w); i++ {
		t := capTerm{}
		if w[i] == "and" {
			continue
		}
		if w[i] == "src" || w[i] == "dst" {
			t.dir = w[i]
			i++
			if i >= len(w) || (w[i] != "host" && w[i] != "net" && w[i] != "port") {
				return f, fmt.Errorf("%s must be followed by host, net or port", t.dir)
			}
		}
		val := func() (string, error) {
			if i+1 >= len(w) {
				return "", fmt.Errorf("%s needs a value", w[i])
			}
			i++
			return w[i], nil
		}
		switch w[i] {
		case "ip", "ipv4":
			t.kind, t.etype = "etype", 0x0800
		case "ip6", "ipv6":
			t.kind, t.etype = "etype", 0x86dd
		case "arp":
			t.kind, t.etype = "etype", 0x0806
		case "host":
			v, err := val()
			if err != nil {
				return f, err
			}
			a, err := netip.ParseAddr(v)
			if err != nil {
				return f, fmt.Errorf("bad host %q", v)
			}
			t.kind, t.pfx = "net", netip.PrefixFrom(a.Unmap(), a.Unmap().BitLen())
		case "net":
			v, err := val()
			if err != nil {
				return f, err
			}
			p, err := netip.ParsePrefix(v)
			if err != nil {
				return f, fmt.Errorf("bad net %q: want ADDRESS/LENGTH", v)
			}
			t.kind, t.pfx = "net", p.Masked()
		case "proto":
			v, err := val()
			if err != nil {
				return f, err
			}
			n, ok := capProtos[v]
			if !ok {
				if n, err = strconv.Atoi(v); err != nil || n < 0 || n > 255 {
					return f, fmt.Errorf("bad protocol %q", v)
				}
			}
			t.kind, t.num = "proto", n
		case "port":
			v, err := val()
			if err != nil {
				return f, err
			}
			n, err := strconv.Atoi(v)
			if err != nil || n < 0 || n > 65535 {
				return f, fmt.Errorf("bad port %q", v)
			}
			t.kind, t.num = "port", n
		case "tcp", "udp", "icmp", "icmp6":
			t.kind, t.num = "proto", capProtos[w[i]]
		default:
			return f, fmt.Errorf("unknown filter word %q (use ip, ip6, arp, host, net, proto, port, src, dst)", w[i])
		}
		f.terms = append(f.terms, t)
	}
	return f, nil
}

// capPacket is what a filter needs from a packet.
type capPacket struct {
	etype            uint16
	src, dst         netip.Addr
	proto            int // -1: not IP
	sport, dport     int // -1: no ports
	ok               bool
	tcpFlags         byte
	icmpType, icmpCd byte
	l4len            int
}

// dissect reads the addresses, protocol and ports of an L3 packet.
func dissect(etype uint16, b []byte) capPacket {
	p := capPacket{etype: etype, proto: -1, sport: -1, dport: -1}
	var l4 []byte
	switch etype {
	case 0x0800:
		if len(b) < 20 || b[0]>>4 != 4 {
			return p
		}
		ihl := int(b[0]&0xf) * 4
		if ihl < 20 || len(b) < ihl {
			return p
		}
		p.src, p.dst = netip.AddrFrom4([4]byte(b[12:16])), netip.AddrFrom4([4]byte(b[16:20]))
		p.proto = int(b[9])
		if binary.BigEndian.Uint16(b[6:])&0x1fff == 0 { // first fragment only has ports
			l4 = b[ihl:]
		}
	case 0x86dd:
		if len(b) < 40 || b[0]>>4 != 6 {
			return p
		}
		p.src, p.dst = netip.AddrFrom16([16]byte(b[8:24])), netip.AddrFrom16([16]byte(b[24:40]))
		p.proto = int(b[6])
		l4 = b[40:]
	case 0x0806:
		if len(b) >= 28 && binary.BigEndian.Uint16(b[2:]) == 0x0800 {
			p.src, p.dst = netip.AddrFrom4([4]byte(b[14:18])), netip.AddrFrom4([4]byte(b[24:28]))
		}
		p.ok = true
		return p
	default:
		p.ok = true
		return p
	}
	p.ok = true
	p.l4len = len(l4)
	switch p.proto {
	case 6, 17:
		if len(l4) >= 4 {
			p.sport, p.dport = int(binary.BigEndian.Uint16(l4)), int(binary.BigEndian.Uint16(l4[2:]))
		}
		if p.proto == 6 && len(l4) >= 14 {
			p.tcpFlags = l4[13]
		}
	case 1, 58:
		if len(l4) >= 2 {
			p.icmpType, p.icmpCd = l4[0], l4[1]
		}
	}
	return p
}

func (f capFilter) match(etype uint16, b []byte) bool {
	if len(f.terms) == 0 {
		return true
	}
	p := dissect(etype, b)
	for _, t := range f.terms {
		var ok bool
		switch t.kind {
		case "etype":
			ok = etype == t.etype
		case "net":
			s, d := p.src.IsValid() && t.pfx.Contains(p.src), p.dst.IsValid() && t.pfx.Contains(p.dst)
			ok = t.dir == "src" && s || t.dir == "dst" && d || t.dir == "" && (s || d)
		case "proto":
			ok = p.proto == t.num
		case "port":
			s, d := p.sport == t.num, p.dport == t.num
			ok = t.dir == "src" && s || t.dir == "dst" && d || t.dir == "" && (s || d)
		}
		if !ok {
			return false
		}
	}
	return true
}

// ---------------------------------------------------------------- packets and pcap

// capFrame is one captured packet: the L3 packet and what the packet socket said.
type capFrame struct {
	Time    time.Time
	Iface   string
	Out     bool
	Etype   uint16
	Hatype  uint16
	Addr    []byte // link-layer source (received) or destination
	Data    []byte // possibly cut to the packet length limit
	OrigLen int
}

// writePcap writes frames as a pcap file with the Linux cooked header.
func writePcap(w io.Writer, frames []capFrame, snap int) error {
	h := make([]byte, 24)
	binary.LittleEndian.PutUint32(h[0:], 0xa1b2c3d4)
	binary.LittleEndian.PutUint16(h[4:], 2)
	binary.LittleEndian.PutUint16(h[6:], 4)
	binary.LittleEndian.PutUint32(h[16:], uint32(snap+16))
	binary.LittleEndian.PutUint32(h[20:], 113) // LINKTYPE_LINUX_SLL
	if _, err := w.Write(h); err != nil {
		return err
	}
	for _, f := range frames {
		sll := make([]byte, 16)
		pt := uint16(0) // to us
		if f.Out {
			pt = 4
		}
		binary.BigEndian.PutUint16(sll[0:], pt)
		binary.BigEndian.PutUint16(sll[2:], f.Hatype)
		binary.BigEndian.PutUint16(sll[4:], uint16(min(len(f.Addr), 8)))
		copy(sll[6:14], f.Addr)
		binary.BigEndian.PutUint16(sll[14:], f.Etype)
		r := make([]byte, 16)
		binary.LittleEndian.PutUint32(r[0:], uint32(f.Time.Unix()))
		binary.LittleEndian.PutUint32(r[4:], uint32(f.Time.Nanosecond()/1000))
		binary.LittleEndian.PutUint32(r[8:], uint32(16+len(f.Data)))
		binary.LittleEndian.PutUint32(r[12:], uint32(16+f.OrigLen))
		if _, err := w.Write(append(append(r, sll...), f.Data...)); err != nil {
			return err
		}
	}
	return nil
}

var tcpFlagNames = []struct {
	bit  byte
	name string
}{{0x02, "S"}, {0x10, "."}, {0x01, "F"}, {0x04, "R"}, {0x08, "P"}}

// summary is one line of "show monitor capture NAME buffer brief".
func (f capFrame) summary() string {
	p := dissect(f.Etype, f.Data)
	ep := func(a netip.Addr, port int) string {
		if port < 0 {
			return a.String()
		}
		if a.Is6() {
			return fmt.Sprintf("[%s]:%d", a, port)
		}
		return fmt.Sprintf("%s:%d", a, port)
	}
	switch {
	case f.Etype == 0x0806:
		if len(f.Data) >= 8 && binary.BigEndian.Uint16(f.Data[6:]) == 2 {
			return fmt.Sprintf("ARP reply %s is-at %x", p.src, f.Data[8:min(14, len(f.Data))])
		}
		return fmt.Sprintf("ARP who-has %s tell %s", p.dst, p.src)
	case !p.src.IsValid():
		return fmt.Sprintf("ethertype 0x%04x, %d bytes", f.Etype, f.OrigLen)
	}
	s := fmt.Sprintf("%s > %s", ep(p.src, p.sport), ep(p.dst, p.dport))
	switch p.proto {
	case 6:
		flags := ""
		for _, fl := range tcpFlagNames {
			if p.tcpFlags&fl.bit != 0 {
				flags += fl.name
			}
		}
		s += " TCP [" + flags + "]"
	case 17:
		s += " UDP"
	case 1:
		s += " ICMP " + map[byte]string{0: "echo reply", 3: "unreachable", 8: "echo request", 11: "time exceeded"}[p.icmpType]
	case 58:
		s += " ICMPv6 " + map[byte]string{1: "unreachable", 2: "packet too big", 3: "time exceeded", 128: "echo request", 129: "echo reply", 133: "router solicitation", 134: "router advertisement", 135: "neighbor solicitation", 136: "neighbor advertisement"}[p.icmpType]
	default:
		s += fmt.Sprintf(" proto %d", p.proto)
	}
	return strings.TrimSpace(s) + fmt.Sprintf(", length %d", f.OrigLen)
}

// ---------------------------------------------------------------- capture points

// CapIface is one interface of a capture point.
type CapIface struct {
	Name string `json:"name"`
	Dir  string `json:"direction"` // in, out, both
}

// CapPoint is a capture point and its state.
type CapPoint struct {
	Name       string     `json:"name"`
	Interfaces []CapIface `json:"interfaces"`
	Match      string     `json:"match"`
	Packets    int        `json:"limit_packets"`  // default 1000
	Duration   int        `json:"limit_duration"` // seconds, 0: none
	PacketLen  int        `json:"packet_len"`     // bytes kept of each packet, default 1514
	State      string     `json:"state"`          // inactive, active
	Captured   int        `json:"captured"`
	Seen       uint64     `json:"seen"` // packets read from the sockets, matching or not
	Started    time.Time  `json:"started,omitempty"`
	StopReason string     `json:"stop_reason,omitempty"`
	Error      string     `json:"error,omitempty"`

	filter capFilter
	frames []capFrame
	stop   func()
	done   chan struct{}
}

// capSource reads packets from one interface; capOpen opens it (diag_capture_linux.go).
type capSource interface {
	Read() (capFrame, error)
	Close() error
}

var capOpen = openCapSource

const (
	capMaxPoints  = 8
	capMaxPackets = 100000
	capMaxBytes   = 64 << 20 // per capture point
)

var capNameRE = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,32}$`)

// capManager holds the capture points.
type capManager struct {
	mu     sync.Mutex
	points map[string]*CapPoint
	now    func() time.Time
}

var captures = &capManager{points: map[string]*CapPoint{}, now: time.Now}

// CapRequest is the body of POST /api/diag/capture.
type CapRequest struct {
	Name      string `json:"name"`
	Action    string `json:"action"` // interface, match, limit, start, stop, clear, delete, export
	Interface string `json:"interface,omitempty"`
	Direction string `json:"direction,omitempty"`
	Match     string `json:"match,omitempty"`
	Packets   int    `json:"limit_packets,omitempty"`
	Duration  int    `json:"limit_duration,omitempty"`
	PacketLen int    `json:"packet_len,omitempty"`
	File      string `json:"file,omitempty"`
}

// do applies one request. exists tells whether an interface exists.
func (m *capManager) do(r CapRequest, exists func(string) bool, export func(path string, data []byte) error) (string, error) {
	if !capNameRE.MatchString(r.Name) {
		return "", fmt.Errorf("bad capture name %q", r.Name)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	p := m.points[r.Name]
	define := r.Action == "interface" || r.Action == "match" || r.Action == "limit"
	if p == nil {
		if !define {
			return "", fmt.Errorf("no capture point %s", r.Name)
		}
		if len(m.points) >= capMaxPoints {
			return "", fmt.Errorf("at most %d capture points", capMaxPoints)
		}
		p = &CapPoint{Name: r.Name, Match: "any", Packets: 1000, PacketLen: 1514, State: "inactive"}
		m.points[r.Name] = p
	}
	if define && p.State == "active" {
		return "", fmt.Errorf("capture %s is active: stop it first", r.Name)
	}
	switch r.Action {
	case "interface":
		if !exists(r.Interface) {
			return "", fmt.Errorf("no interface %s", r.Interface)
		}
		if r.Direction != "in" && r.Direction != "out" && r.Direction != "both" {
			return "", errors.New("direction must be in, out or both")
		}
		for i, c := range p.Interfaces {
			if c.Name == r.Interface {
				p.Interfaces[i].Dir = r.Direction
				return "", nil
			}
		}
		if len(p.Interfaces) >= 16 {
			return "", errors.New("at most 16 interfaces")
		}
		p.Interfaces = append(p.Interfaces, CapIface{r.Interface, r.Direction})
	case "match":
		f, err := parseCapFilter(r.Match)
		if err != nil {
			return "", err
		}
		p.Match, p.filter = f.Text, f
	case "limit":
		switch {
		case r.Packets != 0:
			if r.Packets < 1 || r.Packets > capMaxPackets {
				return "", fmt.Errorf("packets must be 1-%d", capMaxPackets)
			}
			p.Packets = r.Packets
		case r.Duration != 0:
			if r.Duration < 1 || r.Duration > 86400 {
				return "", errors.New("duration must be 1-86400 seconds")
			}
			p.Duration = r.Duration
		case r.PacketLen != 0:
			if r.PacketLen < 64 || r.PacketLen > 9216 {
				return "", errors.New("packet-len must be 64-9216")
			}
			p.PacketLen = r.PacketLen
		default:
			return "", errors.New("limit needs packets, duration or packet-len")
		}
	case "start":
		if p.State == "active" {
			return "", fmt.Errorf("capture %s is already active", r.Name)
		}
		if len(p.Interfaces) == 0 {
			return "", fmt.Errorf("capture %s has no interface: monitor capture %s interface IFNAME both", r.Name, r.Name)
		}
		return "Started capture point : " + r.Name, m.start(p)
	case "stop":
		if p.State != "active" {
			return "", fmt.Errorf("capture %s is not active", r.Name)
		}
		stop, done := p.stop, p.done
		m.mu.Unlock()
		stop()
		<-done
		m.mu.Lock()
		return "Stopped capture point : " + r.Name, nil
	case "clear":
		p.frames, p.Captured, p.Seen = nil, 0, 0
		return "Capture buffer cleared", nil
	case "delete":
		if p.State == "active" {
			stop, done := p.stop, p.done
			m.mu.Unlock()
			stop()
			<-done
			m.mu.Lock()
		}
		delete(m.points, r.Name)
		return "", nil
	case "export":
		var buf bytes.Buffer
		_ = writePcap(&buf, p.frames, p.PacketLen)
		if err := export(r.File, buf.Bytes()); err != nil {
			return "", err
		}
		return fmt.Sprintf("Exported %d packets to %s", len(p.frames), r.File), nil
	default:
		return "", fmt.Errorf("unknown action %q", r.Action)
	}
	return "", nil
}

// start opens the sockets and runs a reader per interface (m.mu held).
func (m *capManager) start(p *CapPoint) error {
	var srcs []capSource
	for _, c := range p.Interfaces {
		s, err := capOpen(c.Name, p.PacketLen)
		if err != nil {
			for _, o := range srcs {
				o.Close()
			}
			return fmt.Errorf("%s: %v", c.Name, err)
		}
		srcs = append(srcs, s)
	}
	p.frames, p.Captured, p.Seen, p.StopReason, p.Error = nil, 0, 0, "", ""
	p.State, p.Started = "active", m.now()
	done := make(chan struct{})
	var once sync.Once
	var timer *time.Timer
	stop := func() {
		once.Do(func() {
			if timer != nil {
				timer.Stop()
			}
			for _, s := range srcs {
				s.Close()
			}
		})
	}
	p.stop, p.done = stop, done
	if p.Duration > 0 {
		timer = time.AfterFunc(time.Duration(p.Duration)*time.Second, func() {
			m.mu.Lock()
			if p.StopReason == "" {
				p.StopReason = "duration limit"
			}
			m.mu.Unlock()
			stop()
		})
	}
	var wg sync.WaitGroup
	for i, s := range srcs {
		dir := p.Interfaces[i].Dir
		wg.Add(1)
		go func() {
			defer wg.Done()
			kept := 0
			for {
				f, err := s.Read()
				if err != nil {
					return
				}
				if dir == "in" && f.Out || dir == "out" && !f.Out {
					continue
				}
				m.mu.Lock()
				p.Seen++
				if p.filter.match(f.Etype, f.Data) {
					p.frames = append(p.frames, f)
					p.Captured++
					kept += len(f.Data)
					if p.Captured >= p.Packets || kept >= capMaxBytes {
						p.StopReason = "packet limit"
						if kept >= capMaxBytes {
							p.StopReason = "buffer full"
						}
						m.mu.Unlock()
						stop()
						return
					}
				}
				m.mu.Unlock()
			}
		}()
	}
	go func() {
		wg.Wait()
		m.mu.Lock()
		p.State = "inactive"
		if p.StopReason == "" {
			p.StopReason = "stopped"
		}
		m.mu.Unlock()
		close(done)
	}()
	return nil
}

// list returns the capture points (copies, without packets).
func (m *capManager) list() []CapPoint {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := []CapPoint{}
	for _, p := range m.points {
		c := *p
		c.Interfaces = append([]CapIface(nil), p.Interfaces...)
		c.frames, c.stop, c.done = nil, nil, nil
		out = append(out, c)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// CapLine is one packet of the buffer as the API returns it.
type CapLine struct {
	N       int     `json:"n"`
	Time    float64 `json:"time"` // seconds since the start
	Iface   string  `json:"interface"`
	Dir     string  `json:"direction"`
	Summary string  `json:"summary"`
	Hex     string  `json:"hex,omitempty"`
}

func (m *capManager) buffer(name string, hexdump bool) ([]CapLine, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	p := m.points[name]
	if p == nil {
		return nil, fmt.Errorf("no capture point %s", name)
	}
	out := []CapLine{}
	for i, f := range p.frames {
		l := CapLine{N: i + 1, Time: f.Time.Sub(p.Started).Seconds(), Iface: f.Iface, Dir: map[bool]string{true: "out", false: "in"}[f.Out], Summary: f.summary()}
		if hexdump {
			l.Hex = hexDump(f.Data)
		}
		out = append(out, l)
	}
	return out, nil
}

func (m *capManager) pcap(name string, w io.Writer) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	p := m.points[name]
	if p == nil {
		return fmt.Errorf("no capture point %s", name)
	}
	return writePcap(w, p.frames, p.PacketLen)
}

func hexDump(b []byte) string {
	var sb strings.Builder
	for i := 0; i < len(b); i += 16 {
		fmt.Fprintf(&sb, "  %04x ", i)
		for j := i; j < i+16; j++ {
			if j < len(b) {
				fmt.Fprintf(&sb, " %02x", b[j])
			} else {
				sb.WriteString("   ")
			}
		}
		sb.WriteString("  ")
		for j := i; j < i+16 && j < len(b); j++ {
			c := b[j]
			if c < 32 || c > 126 {
				c = '.'
			}
			sb.WriteByte(c)
		}
		sb.WriteByte('\n')
	}
	return sb.String()
}
