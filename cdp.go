package main

import (
	"fmt"
	"log/slog"
	"maps"
	"net/netip"
	"slices"
	"strings"
	"time"
)

// Cisco Discovery Protocol, version 2 (IOS "cdp run"). See docs/switching.md. The engine
// is pure: snap.go gives it the ports, the received messages and the time, and sends what
// it answers.

// CDPConfig is "cdp run" and the lines around it. Ports holds "cdp enable" (true) and
// "no cdp enable" (false) of interfaces; the others follow "cdp run".
type CDPConfig struct {
	Run      bool            `json:"run,omitempty"`
	Interval int             `json:"interval,omitempty"` // seconds, default 60
	Holdtime int             `json:"holdtime,omitempty"` // seconds, default 180
	V1       bool            `json:"version1,omitempty"` // "no cdp advertise-v2"
	Ports    map[string]bool `json:"ports,omitempty"`
}

const (
	cdpDefInterval = 60
	cdpDefHoldtime = 180
	cdpMaxNbrs     = 256 // on one port: what a flood of made-up neighbors can take
	cdpFast        = 3   // announcements a second apart when a port comes up
)

func (c *CDPConfig) validate() error {
	if c == nil {
		return nil
	}
	if c.Interval != 0 && (c.Interval < 5 || c.Interval > 254) {
		return fmt.Errorf("cdp timer must be 5-254 seconds")
	}
	if c.Holdtime != 0 && (c.Holdtime < 10 || c.Holdtime > 255) {
		return fmt.Errorf("cdp holdtime must be 10-255 seconds")
	}
	return nil
}

func (c *CDPConfig) empty() bool {
	return !c.Run && c.Interval == 0 && c.Holdtime == 0 && !c.V1 && len(c.Ports) == 0
}

func (c *CDPConfig) running() bool { return c != nil && c.Run }

// on reports whether CDP runs on a port.
func (c *CDPConfig) on(port string) bool {
	if !c.running() {
		return false
	}
	on, set := c.Ports[port]
	return on || !set
}

type cdpEngine struct {
	cfg   *Config
	send  func(port string, pid uint16, payload []byte)
	ports map[string]*cdpPort
	tx, rx, bad,
	txV1, rxV1 uint64
	full uint64 // neighbors not taken because the table was full
}

type cdpPort struct {
	iface snapIface
	up    bool
	fast  int
	next  time.Time
	told  time.Time // when a telephone got its answer
	nbrs  map[string]*cdpNbr
}

type cdpNbr struct {
	m       *CDPMsg
	expires time.Time
	warned  string
}

func newCDPEngine(send func(string, uint16, []byte)) *cdpEngine {
	return &cdpEngine{send: send, ports: map[string]*cdpPort{}, cfg: &Config{}}
}

// configure takes the configuration; the ports follow with the next setPorts.
func (e *cdpEngine) configure(c *Config, now time.Time) {
	old := e.cfg.CDP
	e.cfg = c
	for name, p := range e.ports {
		if !c.CDP.on(name) {
			e.goodbye(old, p)
			delete(e.ports, name)
			continue
		}
		if p.up { // names, VLANs and timers may have changed
			p.next = now
			for _, n := range p.nbrs {
				n.warned = e.mismatch(name, p, n)
			}
		}
	}
}

func (e *cdpEngine) setPorts(ifs map[string]snapIface, now time.Time) {
	for name := range e.ports {
		if _, ok := ifs[name]; !ok {
			delete(e.ports, name)
		}
	}
	for name, i := range ifs {
		if !e.cfg.CDP.on(name) {
			continue
		}
		p := e.ports[name]
		if p == nil {
			p = &cdpPort{nbrs: map[string]*cdpNbr{}}
			e.ports[name] = p
		}
		if i.Up && (!p.up || i.Flaps != p.iface.Flaps) {
			p.fast, p.next = cdpFast, now
			clear(p.nbrs)
		} else if !i.Up {
			clear(p.nbrs)
		}
		p.iface, p.up = i, i.Up
	}
}

// cdpNative is the VLAN of a switch port's untagged frames.
func cdpNative(c *Config, port string) (int, bool) {
	if c.L2 == nil {
		return 0, false
	}
	p := c.L2.port(port)
	if p != nil && p.ChannelGroup != 0 {
		p = c.L2.port(channelDev(p.ChannelGroup))
	}
	if p == nil || !p.isSwitchport() {
		return 0, false
	}
	if p.Mode == "trunk" {
		return p.native(), true
	}
	return p.access(), p.access() != 0
}

func (e *cdpEngine) message(conf *CDPConfig, p *cdpPort, ttl int) *CDPMsg {
	c := e.cfg
	m := &CDPMsg{Version: 2, TTL: byte(ttl), DeviceID: orStr(c.Hostname, "bgprouter"), PortID: p.iface.Name, Caps: cdpCapRouter,
		SoftVer: "bgprouter " + version, Platform: "bgprouter", Addrs: p.iface.Addrs, Duplex: p.iface.Duplex}
	if len(m.Addrs) > 8 {
		m.Addrs = m.Addrs[:8]
	}
	if conf != nil && conf.V1 {
		m.Version = 1
	}
	if len(m.Addrs) > 0 {
		m.MgmtAddrs = m.Addrs[:1]
	}
	m.NativeVLAN, m.HasNative = cdpNative(c, p.iface.Name)
	if c.L2 != nil {
		if x := c.L2.port(p.iface.Name); x != nil {
			if x.isSwitchport() || x.BridgeGroup != 0 || x.ChannelGroup != 0 {
				m.Caps |= cdpCapSwitch
			}
			m.VoiceVLAN, m.HasVoice = x.cdpVoice()
		}
	}
	return m
}

func (e *cdpEngine) emit(conf *CDPConfig, p *cdpPort, ttl int) {
	m := e.message(conf, p, ttl)
	e.tx++
	if m.Version == 1 {
		e.txV1++
	}
	e.send(p.iface.Name, snapCDP, m.Encode())
}

func (e *cdpEngine) goodbye(conf *CDPConfig, p *cdpPort) {
	if p.up {
		e.emit(conf, p, 0)
	}
}

// stop says goodbye on every port.
func (e *cdpEngine) stop() {
	for _, p := range e.ports {
		e.goodbye(e.cfg.CDP, p)
	}
}

func (e *cdpEngine) tick(now time.Time) {
	conf := e.cfg.CDP
	for _, p := range e.ports {
		for k, n := range p.nbrs {
			if !n.expires.After(now) {
				delete(p.nbrs, k)
			}
		}
		if !p.up || now.Before(p.next) {
			continue
		}
		e.emit(conf, p, orInt(conf.Holdtime, cdpDefHoldtime))
		if p.fast > 1 {
			p.fast--
			p.next = now.Add(time.Second)
		} else {
			p.fast = 0
			p.next = now.Add(time.Duration(orInt(conf.Interval, cdpDefInterval)) * time.Second)
		}
	}
}

func (e *cdpEngine) receive(port string, b []byte, now time.Time) {
	p := e.ports[port]
	if p == nil || !p.up {
		return
	}
	m, err := ParseCDP(b)
	if err != nil {
		e.bad++
		return
	}
	e.rx++
	if m.Version == 1 {
		e.rxV1++
	}
	key := m.DeviceID + "\x00" + m.PortID
	old := p.nbrs[key]
	if m.TTL == 0 {
		delete(p.nbrs, key)
		return
	}
	if old == nil && len(p.nbrs) >= cdpMaxNbrs {
		e.full++
		return
	}
	n := &cdpNbr{m: m, expires: now.Add(time.Duration(m.TTL) * time.Second)}
	if old != nil {
		n.warned = old.warned
	} else {
		slog.Info("CDP neighbor", "proto", "cdp", "if", port, "device", m.DeviceID, "port", m.PortID, "platform", m.Platform)
	}
	p.nbrs[key] = n
	n.warned = e.mismatch(port, p, n)
	if m.VoiceQuery && now.Sub(p.told) >= 2*time.Second {
		p.told = now // it waits for the answer before it starts
		e.emit(e.cfg.CDP, p, orInt(e.cfg.CDP.Holdtime, cdpDefHoldtime))
	}
}

// mismatch logs what the two ends of the link disagree about, once per change.
func (e *cdpEngine) mismatch(port string, p *cdpPort, n *cdpNbr) string {
	var w []string
	if v, ok := cdpNative(e.cfg, port); ok && n.m.HasNative && v != n.m.NativeVLAN {
		w = append(w, fmt.Sprintf("native VLAN %d here, %d there", v, n.m.NativeVLAN))
	}
	if p.iface.Duplex != "" && n.m.Duplex != "" && n.m.Duplex != p.iface.Duplex {
		w = append(w, fmt.Sprintf("%s duplex here, %s there", p.iface.Duplex, n.m.Duplex))
	}
	s := strings.Join(w, "; ")
	if s != "" && s != n.warned {
		slog.Warn("CDP: the ends of the link disagree", "proto", "cdp", "if", port, "device", n.m.DeviceID, "port", n.m.PortID, "mismatch", s)
	}
	return s
}

// CDPStatus is /api/cdp.
type CDPStatus struct {
	Enabled   bool          `json:"enabled"`
	Interval  int           `json:"interval"`
	Holdtime  int           `json:"holdtime"`
	Version   int           `json:"version"`
	DeviceID  string        `json:"device_id"`
	Tx        uint64        `json:"tx"`
	Rx        uint64        `json:"rx"`
	TxV1      uint64        `json:"tx_v1"`
	RxV1      uint64        `json:"rx_v1"`
	Bad       uint64        `json:"bad"`
	Full      uint64        `json:"table_full"`
	Ports     []CDPPort     `json:"ports"`
	Neighbors []CDPNeighbor `json:"neighbors"`
}

type CDPPort struct {
	Interface string `json:"interface"`
	Up        bool   `json:"up"`
	Note      string `json:"note,omitempty"`
}

type CDPNeighbor struct {
	LocalPort  string   `json:"local_port"`
	DeviceID   string   `json:"device_id"`
	PortID     string   `json:"port_id"`
	Platform   string   `json:"platform,omitempty"`
	Version    string   `json:"version,omitempty"` // of its software
	Advertised int      `json:"advertisement_version"`
	Caps       []string `json:"capabilities,omitempty"`
	CapLetters string   `json:"capability_letters,omitempty"`
	Addresses  []string `json:"addresses,omitempty"`
	Management []string `json:"management_addresses,omitempty"`
	VTPDomain  string   `json:"vtp_domain,omitempty"`
	NativeVLAN int      `json:"native_vlan,omitempty"`
	VoiceVLAN  *int     `json:"voice_vlan,omitempty"`
	Duplex     string   `json:"duplex,omitempty"`
	PowerMW    int      `json:"power_mw,omitempty"`
	Mismatch   string   `json:"mismatch,omitempty"`
	HoldTime   int      `json:"hold_time"` // seconds left
}

func (e *cdpEngine) status(now time.Time) CDPStatus {
	conf := e.cfg.CDP
	if !conf.running() {
		return CDPStatus{Ports: []CDPPort{}, Neighbors: []CDPNeighbor{}}
	}
	st := CDPStatus{Enabled: true, Interval: orInt(conf.Interval, cdpDefInterval), Holdtime: orInt(conf.Holdtime, cdpDefHoldtime), Version: 2,
		DeviceID: orStr(e.cfg.Hostname, "bgprouter"), Tx: e.tx, Rx: e.rx, TxV1: e.txV1, RxV1: e.rxV1, Bad: e.bad, Full: e.full,
		Ports: []CDPPort{}, Neighbors: []CDPNeighbor{}}
	if conf.V1 {
		st.Version = 1
	}
	text := func(l []netip.Addr) (out []string) {
		for _, a := range l {
			out = append(out, a.String())
		}
		return
	}
	for name, p := range e.ports {
		st.Ports = append(st.Ports, CDPPort{Interface: name, Up: p.up})
		for _, n := range p.nbrs {
			m := n.m
			x := CDPNeighbor{LocalPort: name, DeviceID: m.DeviceID, PortID: m.PortID, Platform: m.Platform, Version: m.SoftVer, Advertised: int(m.Version),
				Addresses: text(m.Addrs), Management: text(m.MgmtAddrs), VTPDomain: m.VTPDomain, NativeVLAN: m.NativeVLAN, Duplex: m.Duplex,
				PowerMW: m.PowerMW, Mismatch: n.warned, HoldTime: int(n.expires.Sub(now).Round(time.Second) / time.Second)}
			if m.HasVoice {
				x.VoiceVLAN = &m.VoiceVLAN
			}
			var letters []string
			for _, c := range cdpCapNames {
				if m.Caps&c.bit != 0 {
					x.Caps, letters = append(x.Caps, c.name), append(letters, c.letter)
				}
			}
			x.CapLetters = strings.Join(letters, " ")
			st.Neighbors = append(st.Neighbors, x)
		}
	}
	slices.SortFunc(st.Ports, func(a, b CDPPort) int { return ifaceCmp(a.Interface, b.Interface) })
	slices.SortFunc(st.Neighbors, func(a, b CDPNeighbor) int {
		if c := ifaceCmp(a.LocalPort, b.LocalPort); c != 0 {
			return c
		}
		return strings.Compare(a.DeviceID+"\x00"+a.PortID, b.DeviceID+"\x00"+b.PortID)
	})
	return st
}

func ifaceCmp(a, b string) int { return int(b2i(ifaceLess(b, a)) - b2i(ifaceLess(a, b))) }

// ---------------------------------------------------------------- grammar

func (b *iosB) cdp() *CDPConfig {
	if b.c.CDP == nil {
		b.c.CDP = &CDPConfig{}
	}
	return b.c.CDP
}

func cdpGrammar() *cliNode {
	return kw("cdp", "Global CDP configuration",
		kw("run", "Enable CDP on every Ethernet port").set(func(b *iosB, _ []string) error { b.cdp().Run = true; return nil }),
		kw("timer", "How often the router announces itself",
			param("<5-254>", "Seconds (default 60)").set(func(b *iosB, t []string) error { b.cdp().Interval = atoi(t[2]); return nil })),
		kw("holdtime", "How long neighbors keep what they heard",
			param("<10-255>", "Seconds (default 180)").set(func(b *iosB, t []string) error { b.cdp().Holdtime = atoi(t[2]); return nil })),
		kw("advertise-v2", "Send version 2 announcements (default)").negatable().set(func(b *iosB, t []string) error {
			b.cdp().V1 = t[0] == "no"
			return nil
		}))
}

func cdpInterfaceGrammar() *cliNode {
	return kw("cdp", "CDP interface subcommands",
		kw("enable", "Enable CDP on this interface (with \"cdp run\")").negatable().set(func(b *iosB, t []string) error {
			c := b.cdp()
			if c.Ports == nil {
				c.Ports = map[string]bool{}
			}
			c.Ports[b.iface] = t[0] != "no"
			return nil
		}))
}

func renderCDP(w func(depth int, f string, a ...any), sep func(), c *CDPConfig) {
	if c == nil {
		return
	}
	n := 0
	line := func(on bool, f string, a ...any) {
		if on {
			w(0, f, a...)
			n++
		}
	}
	line(c.Run, "cdp run")
	line(c.Interval != 0, "cdp timer %d", c.Interval)
	line(c.Holdtime != 0, "cdp holdtime %d", c.Holdtime)
	line(c.V1, "no cdp advertise-v2")
	if n > 0 {
		sep()
	}
}

func cdpInterfaceLines(c *Config, add func(ref, line string)) {
	if c.CDP == nil {
		return
	}
	for _, p := range slices.Sorted(maps.Keys(c.CDP.Ports)) {
		if c.CDP.Ports[p] {
			add(p, "cdp enable")
		} else {
			add(p, "no cdp enable")
		}
	}
}

// ---------------------------------------------------------------- show

func cdpShowNode() *cliNode {
	nbrs := func(detail bool) func(c *cliCtx, a []string) error {
		return func(c *cliCtx, a []string) error {
			iface := ""
			if len(a) > 0 {
				iface = a[0]
			}
			return c.showCDPNeighbors(iface, "", detail)
		}
	}
	detail := func() *cliNode { return kw("detail", "Everything they announce").do(nbrs(true)) }
	return kw("cdp", "CDP information",
		kw("neighbors", "CDP neighbors", detail(), interfaceParam("Interface name", detail()).do(nbrs(false))).do(nbrs(false)),
		kw("entry", "One neighbor", param("WORD", "Device ID, or * for all").do(func(c *cliCtx, a []string) error {
			return c.showCDPNeighbors("", strings.TrimSuffix(a[0], "*"), true)
		})),
		kw("interface", "CDP on the interfaces", interfaceParam("Interface name").do(func(c *cliCtx, a []string) error { return c.showCDPInterfaces(a[0]) })).
			do(func(c *cliCtx, _ []string) error { return c.showCDPInterfaces("") }),
		kw("traffic", "CDP counters").do(func(c *cliCtx, _ []string) error {
			st, err := c.cdpStatus()
			if err != nil || !st.Enabled {
				return err
			}
			fmt.Fprintf(c.out, "CDP counters :\n        Total packets output: %d, Input: %d\n        Not understood: %d, Neighbor table full: %d\n", st.Tx, st.Rx, st.Bad, st.Full)
			fmt.Fprintf(c.out, "        CDP version 1 advertisements output: %d, Input: %d\n        CDP version 2 advertisements output: %d, Input: %d\n", st.TxV1, st.RxV1, st.Tx-st.TxV1, st.Rx-st.RxV1)
			return nil
		})).do(func(c *cliCtx, _ []string) error {
		st, err := c.cdpStatus()
		if err != nil || !st.Enabled {
			return err
		}
		v2 := "enabled"
		if st.Version == 1 {
			v2 = "not enabled"
		}
		fmt.Fprintf(c.out, "Global CDP information:\n        Sending CDP packets every %d seconds\n        Sending a holdtime value of %d seconds\n        Sending CDPv2 advertisements is %s\n", st.Interval, st.Holdtime, v2)
		return nil
	})
}

func cdpClearNode() *cliNode {
	return kw("cdp", "CDP",
		kw("table", "Forget the neighbors").do(func(c *cliCtx, _ []string) error { return c.post("/api/cdp/clear?what=table") }),
		kw("counters", "Counters").do(func(c *cliCtx, _ []string) error { return c.post("/api/cdp/clear?what=counters") }))
}

func (c *cliCtx) cdpStatus() (CDPStatus, error) {
	var st CDPStatus
	err := c.get("/api/cdp", &st)
	if err == nil && !st.Enabled {
		fmt.Fprintln(c.out, "% CDP is not enabled (configure: cdp run)")
	}
	return st, err
}

func (c *cliCtx) showCDPInterfaces(iface string) error {
	st, err := c.cdpStatus()
	if err != nil || !st.Enabled {
		return err
	}
	for _, p := range st.Ports {
		if iface != "" && p.Interface != iface {
			continue
		}
		state := "up"
		if !p.Up {
			state = "down"
		}
		fmt.Fprintf(c.out, "%s is %s\n  Sending CDP packets every %d seconds\n  Holdtime is %d seconds\n", p.Interface, state, st.Interval, st.Holdtime)
		if p.Note != "" {
			fmt.Fprintf(c.out, "  %s\n", p.Note)
		}
	}
	return nil
}

func (c *cliCtx) showCDPNeighbors(iface, device string, detail bool) error {
	st, err := c.cdpStatus()
	if err != nil || !st.Enabled {
		return err
	}
	l := slices.DeleteFunc(st.Neighbors, func(n CDPNeighbor) bool {
		return iface != "" && n.LocalPort != iface || device != "" && n.DeviceID != device
	})
	if !detail {
		fmt.Fprint(c.out, "Capability Codes: R - Router, T - Trans Bridge, B - Source Route Bridge\n                  S - Switch, H - Host, I - IGMP, r - Repeater, P - Phone\n\n")
		w := c.tab()
		fmt.Fprintln(w, "Device ID\tLocal Intrfce\tHoldtme\tCapability\tPlatform\tPort ID")
		for _, n := range l {
			fmt.Fprintf(w, "%s\t%s\t%d\t%s\t%s\t%s\n", n.DeviceID, n.LocalPort, n.HoldTime, n.CapLetters, strings.ReplaceAll(n.Platform, "\n", " "), n.PortID)
		}
		if err := w.Flush(); err != nil {
			return err
		}
		fmt.Fprintf(c.out, "\nTotal cdp entries displayed : %d\n", len(l))
		return nil
	}
	for _, n := range l {
		w := c.out
		fmt.Fprintf(w, "-------------------------\nDevice ID: %s\nEntry address(es):\n", n.DeviceID)
		addrs := func(l []string) {
			for _, a := range l {
				if strings.Contains(a, ":") {
					fmt.Fprintf(w, "  IPv6 address: %s\n", a)
				} else {
					fmt.Fprintf(w, "  IP address: %s\n", a)
				}
			}
		}
		addrs(n.Addresses)
		fmt.Fprintf(w, "Platform: %s,  Capabilities: %s\nInterface: %s,  Port ID (outgoing port): %s\nHoldtime : %d sec\n\n", n.Platform, strings.Join(n.Caps, " "), n.LocalPort, n.PortID, n.HoldTime)
		fmt.Fprintf(w, "Version :\n%s\n\nadvertisement version: %d\n", n.Version, n.Advertised)
		if n.VTPDomain != "" {
			fmt.Fprintf(w, "VTP Management Domain: '%s'\n", n.VTPDomain)
		}
		if n.NativeVLAN != 0 {
			fmt.Fprintf(w, "Native VLAN: %d\n", n.NativeVLAN)
		}
		if n.VoiceVLAN != nil {
			fmt.Fprintf(w, "Voice VLAN: %d\n", *n.VoiceVLAN)
		}
		if n.Duplex != "" {
			fmt.Fprintf(w, "Duplex: %s\n", n.Duplex)
		}
		if n.PowerMW != 0 {
			fmt.Fprintf(w, "Power drawn: %d.%03d Watts\n", n.PowerMW/1000, n.PowerMW%1000)
		}
		if len(n.Management) > 0 {
			fmt.Fprintln(w, "Management address(es):")
			addrs(n.Management)
		}
		if n.Mismatch != "" {
			fmt.Fprintf(w, "Mismatch: %s\n", n.Mismatch)
		}
		fmt.Fprintln(w)
	}
	fmt.Fprintf(c.out, "\nTotal cdp entries displayed : %d\n", len(l))
	return nil
}
