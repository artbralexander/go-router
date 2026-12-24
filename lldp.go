package main

import (
	"context"
	"log/slog"
	"net"
	"net/netip"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// lldpConn sends and receives LLDPDUs on one interface (the Ethernet header is the
// socket's business).
type lldpConn interface {
	Send(pdu []byte) error
	Recv(buf []byte) (int, error)
	Close() error
}

type lldpIface struct {
	Name  string
	Index int // another device under the same name needs a new socket
	MAC   net.HardwareAddr
	Up    bool
	IPv4  netip.Addr
}

// LLDP is the 802.1AB agent: it advertises this system on every Ethernet interface and
// keeps a table of neighbors.
type LLDP struct {
	cfg  *Config
	conf LLDPConfig
	// newer is what setConfig was given
	newer atomic.Pointer[Config]

	open   func(lldpIface) (lldpConn, error)
	ifaces func() []lldpIface
	now    func() time.Time
	// scan is how often the interface list is re-read.
	scan time.Duration
	fast time.Duration // between the messages of the fast start

	mu      sync.Mutex
	ports   map[string]*lldpPort
	nbrs    map[lldpKey]*lldpNeighbor
	chassis net.HardwareAddr
}

// config is the configuration in effect: names, descriptions and what each port
// announces change without a restart.
func (l *LLDP) config() *Config {
	if c := l.newer.Load(); c != nil {
		return c
	}
	return l.cfg
}

// setConfig takes a configuration with the same timers, and announces the news.
func (l *LLDP) setConfig(c *Config) {
	l.newer.Store(c)
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, p := range l.ports {
		select {
		case p.kick <- struct{}{}:
		default:
		}
	}
}

type lldpKey struct{ port, chassis, portID string }

type lldpPort struct {
	iface lldpIface
	conn  lldpConn
	stop  chan struct{}
	tx    uint64
	rx    uint64
	bad   uint64
	med   bool          // an endpoint that speaks LLDP-MED was heard
	kick  chan struct{} // announce it to it at once
}

type lldpNeighbor struct {
	d       *LLDPDU
	port    string
	updated time.Time
	expires time.Time
}

// LLDPNeighbor is one row of "show lldp neighbors".
type LLDPNeighbor struct {
	LocalPort    string   `json:"local_port"`
	ChassisID    string   `json:"chassis_id"`
	PortID       string   `json:"port_id"`
	PortDesc     string   `json:"port_description,omitempty"`
	SysName      string   `json:"system_name,omitempty"`
	SysDesc      string   `json:"system_description,omitempty"`
	Capabilities []string `json:"capabilities,omitempty"`
	MgmtAddr     string   `json:"management_address,omitempty"`
	MED          *LLDPMED `json:"med,omitempty"`
	HoldTime     int      `json:"hold_time"` // seconds left
	TTL          int      `json:"ttl"`
}

type LLDPPortStatus struct {
	Name string `json:"name"`
	Tx   uint64 `json:"tx"`
	Rx   uint64 `json:"rx"`
	Bad  uint64 `json:"discarded"`
}

type LLDPStatus struct {
	Enabled   bool             `json:"enabled"`
	Interval  int              `json:"interval"`
	Holdtime  int              `json:"holdtime"`
	Chassis   string           `json:"chassis"`
	Ports     []LLDPPortStatus `json:"ports"`
	Neighbors []LLDPNeighbor   `json:"neighbors"`
}

func (c *LLDPConfig) interval() int { return orInt(c.Interval, 30) }
func (c *LLDPConfig) holdtime() int { return orInt(c.Holdtime, 120) }

func newLLDP(cfg *Config) *LLDP {
	return &LLDP{cfg: cfg, conf: *cfg.L2.LLDP, open: openLLDPConn, ifaces: lldpPorts(cfg), now: time.Now, scan: 5 * time.Second, fast: time.Second,
		ports: map[string]*lldpPort{}, nbrs: map[lldpKey]*lldpNeighbor{}}
}

// lldpPorts is lldpSystemIfaces without the devices behind the VRFs.
func lldpPorts(cfg *Config) func() []lldpIface {
	internal := cfg.internalDevices()
	return func() []lldpIface {
		return slices.DeleteFunc(lldpSystemIfaces(), func(i lldpIface) bool { return internal[i.Name] })
	}
}

// lldpSystemIfaces lists the Ethernet interfaces LLDP runs on: physical-style ports, not
// loopback, bridges, VLAN devices or bonds (their member ports speak LLDP).
func lldpSystemIfaces() []lldpIface {
	ifs, err := net.Interfaces()
	if err != nil {
		return nil
	}
	var out []lldpIface
	for _, i := range ifs {
		if i.Flags&net.FlagLoopback != 0 || isLoopback(i.Name) || len(i.HardwareAddr) != 6 || managedRE.MatchString(i.Name) ||
			strings.HasPrefix(i.Name, "vxlan") || strings.HasPrefix(i.Name, "pimreg") || strings.HasPrefix(i.Name, "docker") {
			continue
		}
		li := lldpIface{Name: i.Name, Index: i.Index, MAC: i.HardwareAddr, Up: i.Flags&net.FlagUp != 0}
		if addrs, err := i.Addrs(); err == nil {
			for _, a := range addrs {
				if ipn, ok := a.(*net.IPNet); ok {
					if ip, ok := netip.AddrFromSlice(ipn.IP.To4()); ok && !ip.IsLinkLocalUnicast() {
						li.IPv4 = ip
						break
					}
				}
			}
		}
		out = append(out, li)
	}
	return out
}

func (l *LLDP) portConf(name string) (tx, rx bool) {
	tx, rx = true, true
	if l.config().L2 != nil {
		if p := l.config().L2.port(name); p != nil {
			tx, rx = !p.NoLLDPTx, !p.NoLLDPRx
		}
	}
	return
}

// buildPDU is what we advertise on one port.
func (l *LLDP) buildPDU(i lldpIface, ttl uint16) *LLDPDU {
	d := &LLDPDU{ChassisSub: chassisSubMAC, ChassisID: l.chassis, PortSub: portSubIfName, PortID: []byte(i.Name), TTL: ttl,
		SysName: orStr(l.config().Hostname, "bgprouter"), SysDesc: "bgprouter " + version, Caps: capRouter, CapsEnabled: capRouter, MgmtAddr: i.IPv4}
	if l.config().L2 != nil {
		if p := l.config().L2.port(i.Name); p != nil && (p.isSwitchport() || p.BridgeGroup != 0 || p.ChannelGroup != 0) {
			d.Caps |= capBridge
			d.CapsEnabled |= capBridge
		}
		for _, ic := range l.config().Interfaces {
			if ic.Name == i.Name {
				d.PortDesc = ic.Description
			}
		}
	}
	return d
}

func (l *LLDP) Run(ctx context.Context) error {
	var chassis net.HardwareAddr
	for _, i := range l.ifaces() { // chassis ID: the lowest interface MAC, stable across restarts
		if chassis == nil || i.MAC.String() < chassis.String() {
			chassis = i.MAC
		}
	}
	if chassis == nil {
		chassis = net.HardwareAddr{0, 0, 0, 0, 0, 0}
	}
	l.mu.Lock()
	l.chassis = chassis
	l.mu.Unlock()
	t := time.NewTicker(l.scan)
	defer t.Stop()
	sweep := time.NewTicker(time.Second)
	defer sweep.Stop()
	l.reconcile()
	for {
		select {
		case <-ctx.Done():
			l.shutdown()
			return nil
		case <-t.C:
			l.reconcile()
		case <-sweep.C:
			l.expire()
		}
	}
}

// reconcile starts agents on new interfaces and stops them on vanished ones.
func (l *LLDP) reconcile() {
	have := map[string]lldpIface{}
	for _, i := range l.ifaces() {
		if i.Up {
			have[i.Name] = i
		}
	}
	l.mu.Lock()
	for name, p := range l.ports {
		if i, ok := have[name]; !ok || i.Index != p.iface.Index {
			l.dropPortLocked(name, p)
		}
	}
	var start []lldpIface
	for name, i := range have {
		if _, ok := l.ports[name]; !ok {
			start = append(start, i)
		}
	}
	l.mu.Unlock()
	sort.Slice(start, func(i, j int) bool { return start[i].Name < start[j].Name })
	for _, i := range start {
		conn, err := l.open(i)
		if err != nil {
			slog.Debug("lldp: cannot open interface", "proto", "lldp", "if", i.Name, "err", err)
			continue
		}
		p := &lldpPort{iface: i, conn: conn, stop: make(chan struct{}), kick: make(chan struct{}, 1)}
		l.mu.Lock()
		l.ports[i.Name] = p
		l.mu.Unlock()
		go l.txLoop(p)
		go l.rxLoop(p)
		slog.Info("lldp started", "proto", "lldp", "if", i.Name)
	}
}

func (l *LLDP) dropPortLocked(name string, p *lldpPort) {
	close(p.stop)
	if tx, _ := l.portConf(name); tx {
		_ = p.conn.Send(l.buildPDU(p.iface, 0).Encode()) // goodbye: TTL 0
	}
	_ = p.conn.Close()
	delete(l.ports, name)
	for k := range l.nbrs {
		if k.port == name {
			delete(l.nbrs, k)
		}
	}
}

func (l *LLDP) shutdown() {
	l.mu.Lock()
	defer l.mu.Unlock()
	for name, p := range l.ports {
		l.dropPortLocked(name, p)
	}
}

func (l *LLDP) txLoop(p *lldpPort) {
	send := func() {
		if tx, _ := l.portConf(p.iface.Name); !tx {
			return
		}
		d := l.buildPDU(p.iface, uint16(l.conf.holdtime()))
		l.mu.Lock()
		med := p.med
		l.mu.Unlock()
		if med {
			d.MED = medFor(l.config().L2.port(p.iface.Name))
		}
		if err := p.conn.Send(d.Encode()); err == nil {
			l.mu.Lock()
			p.tx++
			l.mu.Unlock()
		}
	}
	send()
	t := time.NewTicker(time.Duration(l.conf.interval()) * time.Second)
	defer t.Stop()
	fast, left := time.NewTicker(l.fast), 0 // MED's fast start: a telephone waits for its VLAN
	defer fast.Stop()
	for {
		select {
		case <-p.stop:
			return
		case <-t.C:
			send()
		case <-p.kick:
			send()
			left = 2
		case <-fast.C:
			if left > 0 {
				left--
				send()
			}
		}
	}
}

func (l *LLDP) rxLoop(p *lldpPort) {
	buf := make([]byte, 9216)
	for {
		n, err := p.conn.Recv(buf)
		if err != nil {
			select {
			case <-p.stop:
				return
			default:
			}
			// a link flap makes the packet socket report ENETDOWN once; it works again when
			// the link returns, so keep reading
			slog.Debug("lldp: receive failed", "proto", "lldp", "if", p.iface.Name, "err", err)
			select {
			case <-p.stop:
				return
			case <-time.After(200 * time.Millisecond):
			}
			continue
		}
		l.handle(p, buf[:n])
	}
}

// handle processes one received LLDPDU.
func (l *LLDP) handle(p *lldpPort, pdu []byte) {
	if _, rx := l.portConf(p.iface.Name); !rx {
		return
	}
	d, err := ParseLLDPDU(pdu)
	l.mu.Lock()
	defer l.mu.Unlock()
	if err != nil {
		p.bad++
		return
	}
	p.rx++
	if string(d.ChassisID) == string(l.chassis) && d.ChassisSub == chassisSubMAC {
		return // our own frame (looped back)
	}
	k := lldpKey{p.iface.Name, string(d.ChassisID), string(d.PortID)}
	if d.TTL == 0 {
		delete(l.nbrs, k)
		return
	}
	if d.MED != nil && d.MED.Class != medClassNet && l.nbrs[k] == nil {
		p.med = true
		select {
		case p.kick <- struct{}{}:
		default:
		}
	}
	now := l.now()
	l.nbrs[k] = &lldpNeighbor{d: d, port: p.iface.Name, updated: now, expires: now.Add(time.Duration(d.TTL) * time.Second)}
}

func (l *LLDP) expire() {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	for k, n := range l.nbrs {
		if !n.expires.After(now) {
			delete(l.nbrs, k)
		}
	}
}

func (l *LLDP) Status() LLDPStatus {
	l.mu.Lock()
	defer l.mu.Unlock()
	st := LLDPStatus{Enabled: true, Interval: l.conf.interval(), Holdtime: l.conf.holdtime(), Chassis: l.chassis.String()}
	now := l.now()
	for name, p := range l.ports {
		st.Ports = append(st.Ports, LLDPPortStatus{Name: name, Tx: p.tx, Rx: p.rx, Bad: p.bad})
	}
	sort.Slice(st.Ports, func(i, j int) bool { return st.Ports[i].Name < st.Ports[j].Name })
	for _, n := range l.nbrs {
		d := n.d
		nb := LLDPNeighbor{LocalPort: n.port, ChassisID: idString(d.ChassisSub, d.ChassisID, true), PortID: idString(d.PortSub, d.PortID, false),
			PortDesc: d.PortDesc, SysName: d.SysName, SysDesc: d.SysDesc, Capabilities: capNames(d.Caps), TTL: int(d.TTL), MED: d.MED,
			HoldTime: int(n.expires.Sub(now).Round(time.Second) / time.Second)}
		if d.MgmtAddr.IsValid() {
			nb.MgmtAddr = d.MgmtAddr.String()
		}
		st.Neighbors = append(st.Neighbors, nb)
	}
	sort.Slice(st.Neighbors, func(i, j int) bool {
		a, b := st.Neighbors[i], st.Neighbors[j]
		if a.LocalPort != b.LocalPort {
			return a.LocalPort < b.LocalPort
		}
		return a.ChassisID < b.ChassisID
	})
	return st
}
