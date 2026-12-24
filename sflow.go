package main

// sFlow v5 agent (NX-OS "sflow ..." commands): packet sampling on the configured
// data sources and periodic interface counters, sent to one collector over UDP.
// See docs/monitoring.md#sflow.
//
// Sampling is done in the kernel: each data source has an AF_PACKET socket with a
// classic BPF filter that keeps 1 in N received frames (SKF_AD_RANDOM modulo N) and
// truncates it to the header size, so only sampled frames are copied to the daemon.
// The original length comes from PACKET_AUXDATA.

import (
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

// SFlowConfig is the "sflow ..." lines.
type SFlowConfig struct {
	Collector    string   `json:"collector,omitempty"`       // sflow collector-ip A [vrf V]
	VRF          string   `json:"vrf,omitempty"`             // collector VRF ("default" or empty: the global table)
	Port         int      `json:"port,omitempty"`            // sflow collector-port N (6343)
	SamplingRate int      `json:"sampling_rate,omitempty"`   // sflow sampling-rate N (4096)
	PollInterval int      `json:"poll_interval,omitempty"`   // sflow counter-poll-interval S (20; 0 is off with NoPoll)
	MaxHeader    int      `json:"max_header,omitempty"`      // sflow max-sampled-size B (128)
	MaxDatagram  int      `json:"max_datagram,omitempty"`    // sflow max-datagram-size B (1400)
	AgentIP      string   `json:"agent_ip,omitempty"`        // sflow agent-ip A
	Interfaces   []string `json:"data_sources,omitempty"`    // sflow data-source interface IF
	NoPoll       bool     `json:"no_counter_poll,omitempty"` // sflow counter-poll-interval 0
}

func (s *SFlowConfig) rate() int     { return orInt(s.SamplingRate, 4096) }
func (s *SFlowConfig) header() int   { return orInt(s.MaxHeader, 128) }
func (s *SFlowConfig) port() int     { return orInt(s.Port, 6343) }
func (s *SFlowConfig) datagram() int { return orInt(s.MaxDatagram, 1400) }
func (s *SFlowConfig) poll() int {
	if s.NoPoll {
		return 0
	}
	return orInt(s.PollInterval, 20)
}

// active reports whether the agent runs: a collector and at least one data source.
func (s *SFlowConfig) active() bool {
	return s != nil && s.Collector != "" && len(s.Interfaces) > 0
}

func (s *SFlowConfig) validate(c *Config) error {
	if s == nil {
		return nil
	}
	if s.Collector != "" {
		if _, err := netip.ParseAddr(s.Collector); err != nil {
			return fmt.Errorf("sflow collector-ip: bad address %q", s.Collector)
		}
	}
	if s.AgentIP != "" {
		if _, err := netip.ParseAddr(s.AgentIP); err != nil {
			return fmt.Errorf("sflow agent-ip: bad address %q", s.AgentIP)
		}
	}
	if s.VRF != "" && s.VRF != "default" && !slices.ContainsFunc(c.VRFs, func(v VRFConfig) bool { return v.Name == s.VRF }) {
		return fmt.Errorf("sflow collector-ip: vrf %s is not defined", s.VRF)
	}
	switch {
	case s.SamplingRate != 0 && (s.SamplingRate < 1 || s.SamplingRate > 1<<30):
		return fmt.Errorf("sflow sampling-rate must be 1-%d", 1<<30)
	case s.MaxHeader != 0 && (s.MaxHeader < 64 || s.MaxHeader > 256):
		return fmt.Errorf("sflow max-sampled-size must be 64-256")
	case s.MaxDatagram != 0 && (s.MaxDatagram < 200 || s.MaxDatagram > 9000):
		return fmt.Errorf("sflow max-datagram-size must be 200-9000")
	case s.PollInterval < 0 || s.PollInterval > 3600:
		return fmt.Errorf("sflow counter-poll-interval must be 0-3600")
	case s.Port < 0 || s.Port > 65535:
		return fmt.Errorf("sflow collector-port must be 1-65535")
	}
	return nil
}

// --------------------------------------------------------------- wire format

// sflowIfCounters is the generic interface counters record (format 1).
type sflowIfCounters struct {
	Index, Type          uint32
	Speed                uint64
	Direction, Status    uint32
	InOctets             uint64
	InUcast, InMcast     uint32
	InBcast, InDiscards  uint32
	InErrors, InUnknown  uint32
	OutOctets            uint64
	OutUcast, OutMcast   uint32
	OutBcast, OutDiscard uint32
	OutErrors, Promisc   uint32
}

type xdr struct{ b []byte }

func (x *xdr) u32(v uint32) { x.b = binary.BigEndian.AppendUint32(x.b, v) }
func (x *xdr) u64(v uint64) { x.b = binary.BigEndian.AppendUint64(x.b, v) }
func (x *xdr) opaque(p []byte) {
	x.u32(uint32(len(p)))
	x.b = append(x.b, p...)
	for len(x.b)%4 != 0 {
		x.b = append(x.b, 0)
	}
}

// sflowFlowSample encodes a flow sample (format 1) with one raw packet header record.
func sflowFlowSample(seq, ifIndex, rate, pool, drops uint32, frameLen int, hdr []byte) []byte {
	var rec xdr
	rec.u32(1)                    // header protocol: Ethernet
	rec.u32(uint32(frameLen + 4)) // frame length, FCS included
	rec.u32(4)                    // stripped: the FCS
	rec.opaque(hdr)
	var s xdr
	s.u32(seq)
	s.u32(ifIndex) // source id: type 0 (ifIndex)
	s.u32(rate)
	s.u32(pool)
	s.u32(drops)
	s.u32(ifIndex) // input
	s.u32(0)       // output: not known when sampling on input
	s.u32(1)       // records
	s.u32(1)       // raw packet header
	s.opaque(rec.b)
	var out xdr
	out.u32(1) // flow sample
	out.opaque(s.b)
	return out.b
}

// sflowCounterSample encodes a counters sample (format 2) with the generic record.
func sflowCounterSample(seq uint32, c sflowIfCounters) []byte {
	var r xdr
	r.u32(c.Index)
	r.u32(c.Type)
	r.u64(c.Speed)
	r.u32(c.Direction)
	r.u32(c.Status)
	r.u64(c.InOctets)
	for _, v := range []uint32{c.InUcast, c.InMcast, c.InBcast, c.InDiscards, c.InErrors, c.InUnknown} {
		r.u32(v)
	}
	r.u64(c.OutOctets)
	for _, v := range []uint32{c.OutUcast, c.OutMcast, c.OutBcast, c.OutDiscard, c.OutErrors, c.Promisc} {
		r.u32(v)
	}
	var s xdr
	s.u32(seq)
	s.u32(c.Index)
	s.u32(1) // records
	s.u32(1) // generic interface counters
	s.opaque(r.b)
	var out xdr
	out.u32(2) // counters sample
	out.opaque(s.b)
	return out.b
}

// sflowDatagram wraps samples into one sFlow v5 datagram.
func sflowDatagram(agent netip.Addr, seq, uptimeMS uint32, samples [][]byte) []byte {
	var x xdr
	x.u32(5)
	if agent.Is4() {
		x.u32(1)
		x.b = append(x.b, agent.AsSlice()...)
	} else {
		x.u32(2)
		x.b = append(x.b, agent.AsSlice()...)
	}
	x.u32(0) // sub-agent
	x.u32(seq)
	x.u32(uptimeMS)
	x.u32(uint32(len(samples)))
	for _, s := range samples {
		x.b = append(x.b, s...)
	}
	return x.b
}

// sflowFilter is the classic BPF program of a data source: drop outgoing frames,
// keep 1 in rate of the others, truncated to snap bytes.
func sflowFilter(rate, snap int) [][4]uint32 {
	const (
		ldAbsW = 0x20 // BPF_LD|BPF_W|BPF_ABS
		jeqK   = 0x15 // BPF_JMP|BPF_JEQ|BPF_K
		modK   = 0x94 // BPF_ALU|BPF_MOD|BPF_K
		retK   = 0x06 // BPF_RET|BPF_K
		adOff  = 0xfffff000
	)
	if rate <= 1 {
		return [][4]uint32{
			{ldAbsW, 0, 0, adOff + 4}, // pkttype
			{jeqK, 1, 0, 4},           // PACKET_OUTGOING
			{retK, 0, 0, uint32(snap)},
			{retK, 0, 0, 0},
		}
	}
	return [][4]uint32{
		{ldAbsW, 0, 0, adOff + 4},  // pkttype
		{jeqK, 4, 0, 4},            // PACKET_OUTGOING: drop
		{ldAbsW, 0, 0, adOff + 56}, // random
		{modK, 0, 0, uint32(rate)},
		{jeqK, 0, 1, 0},
		{retK, 0, 0, uint32(snap)},
		{retK, 0, 0, 0},
	}
}

// --------------------------------------------------------------- the agent

// sflowSource delivers the sampled frames of one interface.
type sflowSource interface {
	Read() (hdr []byte, origLen int, err error)
	Close() error
}

type sflowAgent struct {
	mu       sync.Mutex
	cfg      *SFlowConfig
	open     func(iface string, rate, snap int) (sflowSource, error)
	ifindex  func(iface string) uint32 // 0: no such interface
	dial     func(c *SFlowConfig) (net.Conn, error)
	counters func(iface string) (sflowIfCounters, error)
	conn     net.Conn
	agent    netip.Addr
	start    time.Time
	srcs     map[string]*sflowDS
	pending  [][]byte
	pendLen  int
	seq      uint32
	stats    SFlowStatus
	stop     chan struct{}
	wg       sync.WaitGroup
}

type sflowDS struct {
	name     string
	index    uint32
	src      sflowSource
	samples  uint32
	ctrSeq   uint32
	err      string
	pool0    uint64 // rx_packets when sampling started
	poolSeen uint32
}

// SFlowStatus is /api/sflow.
type SFlowStatus struct {
	Running      bool              `json:"running"`
	Collector    string            `json:"collector,omitempty"`
	VRF          string            `json:"vrf,omitempty"`
	Port         int               `json:"port,omitempty"`
	AgentIP      string            `json:"agent_ip,omitempty"`
	SamplingRate int               `json:"sampling_rate,omitempty"`
	PollInterval int               `json:"poll_interval"`
	MaxHeader    int               `json:"max_header,omitempty"`
	Datagrams    uint64            `json:"datagrams"`
	FlowSamples  uint64            `json:"flow_samples"`
	CtrSamples   uint64            `json:"counter_samples"`
	SendErrors   uint64            `json:"send_errors"`
	Error        string            `json:"error,omitempty"`
	Sources      []SFlowSourceStat `json:"data_sources"`
}

type SFlowSourceStat struct {
	Interface string `json:"interface"`
	IfIndex   uint32 `json:"ifindex"`
	Samples   uint32 `json:"samples"`
	Error     string `json:"error,omitempty"`
}

var sflow = &sflowAgent{open: sflowOpen, ifindex: sflowIfindex, dial: sflowDial, counters: sflowReadCounters}

func sflowDial(c *SFlowConfig) (net.Conn, error) {
	addr, err := netip.ParseAddr(c.Collector)
	if err != nil {
		return nil, err
	}
	vrf := c.VRF
	if vrf == "default" {
		vrf = ""
	}
	d := net.Dialer{Timeout: 3 * time.Second, Control: flowSockControl(vrf, 0, addr.Is6())}
	return d.Dial("udp", netip.AddrPortFrom(addr, uint16(c.port())).String())
}

// sysfsU64 reads one counter of /sys/class/net/IF.
func sysfsU64(iface, file string) uint64 {
	b, err := os.ReadFile("/sys/class/net/" + iface + "/" + file)
	if err != nil {
		return 0
	}
	v, _ := strconv.ParseInt(strings.TrimSpace(string(b)), 10, 64)
	if v < 0 {
		return 0
	}
	return uint64(v)
}

func sflowReadCounters(iface string) (sflowIfCounters, error) {
	ifc, err := net.InterfaceByName(iface)
	if err != nil {
		return sflowIfCounters{}, err
	}
	st := func(f string) uint64 { return sysfsU64(iface, "statistics/"+f) }
	c := sflowIfCounters{Index: uint32(ifc.Index), Type: 6, Direction: 1,
		Speed: sysfsU64(iface, "speed") * 1000000, InOctets: st("rx_bytes"), OutOctets: st("tx_bytes")}
	if ifc.Flags&net.FlagUp != 0 {
		c.Status |= 1
	}
	if ifc.Flags&net.FlagRunning != 0 {
		c.Status |= 2
	}
	mc := st("multicast")
	c.InUcast = uint32(st("rx_packets") - min(mc, st("rx_packets")))
	c.InMcast = uint32(mc)
	c.InDiscards, c.InErrors = uint32(st("rx_dropped")), uint32(st("rx_errors"))
	c.OutUcast = uint32(st("tx_packets"))
	c.OutDiscard, c.OutErrors = uint32(st("tx_dropped")), uint32(st("tx_errors"))
	return c, nil
}

// configure (re)starts the agent for a configuration; nil or inactive stops it.
func (a *sflowAgent) configure(c *Config) {
	a.shutdown()
	cfg := c.SFlow
	a.mu.Lock()
	defer a.mu.Unlock()
	a.stats = SFlowStatus{}
	if !cfg.active() {
		a.cfg = nil
		return
	}
	cp := *cfg
	a.cfg = &cp
	a.stats = SFlowStatus{Running: true, Collector: cp.Collector, VRF: cp.VRF, Port: cp.port(), SamplingRate: cp.rate(),
		PollInterval: cp.poll(), MaxHeader: cp.header()}
	conn, err := a.dial(&cp)
	if err != nil {
		a.stats.Error = "collector: " + err.Error()
		slog.Warn("sflow: cannot open the collector socket", "err", err)
	}
	a.conn = conn
	a.agent = netip.Addr{}
	if cp.AgentIP != "" {
		a.agent, _ = netip.ParseAddr(cp.AgentIP)
	} else if conn != nil {
		if ua, ok := conn.LocalAddr().(*net.UDPAddr); ok {
			a.agent, _ = netip.AddrFromSlice(ua.IP)
			a.agent = a.agent.Unmap()
		}
	}
	if !a.agent.IsValid() {
		a.agent = netip.IPv4Unspecified()
	}
	a.stats.AgentIP = a.agent.String()
	a.start = time.Now()
	a.srcs = map[string]*sflowDS{}
	a.stop = make(chan struct{})
	for _, name := range cp.Interfaces {
		a.startLocked(&sflowDS{name: name}, a.ifindex(name))
	}
	a.wg.Add(1)
	go a.tick(a.stop, cp.poll())
}

func sflowIfindex(name string) uint32 {
	ifc, err := net.InterfaceByName(name)
	if err != nil {
		return 0
	}
	return uint32(ifc.Index)
}

// startLocked makes ds the data source of its interface and starts sampling.
func (a *sflowAgent) startLocked(ds *sflowDS, index uint32) {
	a.srcs[ds.name] = ds
	ds.index = index
	ds.pool0 = sysfsU64(ds.name, "statistics/rx_packets") - uint64(ds.poolSeen)
	src, err := a.open(ds.name, a.cfg.rate(), a.cfg.header())
	if err != nil {
		if ds.err != err.Error() { // tried every second: say it once
			slog.Warn("sflow: cannot sample", "interface", ds.name, "err", err)
		}
		ds.err = err.Error()
		return
	}
	ds.src, ds.err = src, ""
	a.wg.Add(1)
	go a.read(ds, src)
}

// followLocked opens the sockets of interfaces that appeared, were deleted and
// created again, or whose socket failed. The numbers of the samples continue.
func (a *sflowAgent) followLocked() {
	for _, ds := range a.srcs {
		index := a.ifindex(ds.name)
		if index == 0 || ds.src != nil && index == ds.index {
			continue
		}
		if ds.src != nil {
			ds.src.Close()
		}
		// a new data source: the old one's reader sees that it was replaced
		a.startLocked(&sflowDS{name: ds.name, samples: ds.samples, ctrSeq: ds.ctrSeq, poolSeen: ds.poolSeen, err: ds.err}, index)
	}
}

func (a *sflowAgent) shutdown() {
	a.mu.Lock()
	stop := a.stop
	a.stop = nil
	for _, ds := range a.srcs {
		if ds.src != nil {
			ds.src.Close()
		}
	}
	a.mu.Unlock()
	if stop != nil {
		close(stop)
	}
	a.wg.Wait()
	a.mu.Lock()
	defer a.mu.Unlock()
	a.flushLocked()
	if a.conn != nil {
		a.conn.Close()
		a.conn = nil
	}
	a.srcs, a.pending, a.pendLen = nil, nil, 0
}

func (a *sflowAgent) read(ds *sflowDS, src sflowSource) {
	defer a.wg.Done()
	for {
		hdr, orig, err := src.Read()
		if err != nil {
			a.mu.Lock()
			if a.stop != nil && a.srcs[ds.name] == ds {
				slog.Warn("sflow: sampling failed, opening the socket again", "interface", ds.name, "err", err)
				src.Close()
				ds.src, ds.err = nil, err.Error()
			}
			a.mu.Unlock()
			return
		}
		a.mu.Lock()
		if a.cfg == nil || a.srcs[ds.name] != ds {
			a.mu.Unlock()
			return
		}
		ds.samples++
		rate := uint32(a.cfg.rate())
		// the sample pool: frames seen since sampling started, from the interface's
		// counter; at least what the samples stand for
		pool := uint32(sysfsU64(ds.name, "statistics/rx_packets") - ds.pool0)
		pool = max(pool, ds.samples*rate, ds.poolSeen)
		ds.poolSeen = pool
		a.addLocked(sflowFlowSample(ds.samples, ds.index, rate, pool, 0, orig, hdr))
		a.stats.FlowSamples++
		a.mu.Unlock()
	}
}

// tick sends what is pending every second and the counters every poll seconds.
func (a *sflowAgent) tick(stop chan struct{}, poll int) {
	defer a.wg.Done()
	t := time.NewTicker(time.Second)
	defer t.Stop()
	n := 0
	for {
		select {
		case <-stop:
			return
		case <-t.C:
		}
		n++
		a.mu.Lock()
		if a.stop != stop { // stopping
			a.mu.Unlock()
			return
		}
		a.followLocked()
		if poll > 0 && n%poll == 0 {
			names := make([]string, 0, len(a.srcs))
			for k := range a.srcs {
				names = append(names, k)
			}
			slices.Sort(names)
			for _, name := range names {
				ds := a.srcs[name]
				c, err := a.counters(name)
				if err != nil {
					continue
				}
				ds.ctrSeq++
				a.addLocked(sflowCounterSample(ds.ctrSeq, c))
				a.stats.CtrSamples++
			}
		}
		a.flushLocked()
		a.mu.Unlock()
	}
}

// addLocked queues a sample and sends the datagram when the next would not fit.
func (a *sflowAgent) addLocked(s []byte) {
	if a.cfg != nil && a.pendLen+len(s)+28+16 > a.cfg.datagram() {
		a.flushLocked()
	}
	a.pending = append(a.pending, s)
	a.pendLen += len(s)
}

func (a *sflowAgent) flushLocked() {
	if len(a.pending) == 0 {
		return
	}
	a.seq++
	d := sflowDatagram(a.agent, a.seq, uint32(time.Since(a.start)/time.Millisecond), a.pending)
	a.pending, a.pendLen = nil, 0
	if a.conn == nil {
		a.stats.SendErrors++
		return
	}
	_, err := a.conn.Write(d)
	if errors.Is(err, syscall.ECONNREFUSED) {
		// the error is the ICMP port unreachable an earlier datagram drew (nothing
		// listened then); this datagram was not sent: send it again
		_, err = a.conn.Write(d)
	}
	if err != nil {
		a.stats.SendErrors++
		return
	}
	a.stats.Datagrams++
}

func (a *sflowAgent) status() SFlowStatus {
	a.mu.Lock()
	defer a.mu.Unlock()
	st := a.stats
	st.Sources = []SFlowSourceStat{}
	for _, ds := range a.srcs {
		st.Sources = append(st.Sources, SFlowSourceStat{Interface: ds.name, IfIndex: ds.index, Samples: ds.samples, Error: ds.err})
	}
	slices.SortFunc(st.Sources, func(x, y SFlowSourceStat) int { return strings.Compare(x.Interface, y.Interface) })
	return st
}

// sflowVPPModes keeps the data sources in the kernel under "dataplane vpp": the
// sampling sockets see only what the kernel forwards.
func sflowVPPModes(c *Config, set func(name, why string)) {
	if !c.SFlow.active() {
		return
	}
	for _, n := range c.SFlow.Interfaces {
		set(n, "sFlow data source (sampled by a kernel packet socket)")
	}
}
