package main

// ============================================================================
// The VRFs a service of the router answers in ("ip ssh server vrf NAME", "ip dns
// server vrf NAME", "ntp vrf NAME", "ip http vrf NAME", "snmp-server vrf NAME",
// "tftp-server vrf NAME"; docs/system.md, "Services in VRFs").
//
// Each line names one VRF, or "default" for the global table, and can be repeated.
// Without any, a service answers wherever it always did: everywhere, because the
// router runs with net.ipv4.{tcp,udp}_l3mdev_accept=1, which hands packets that
// arrive in a VRF to sockets bound to no device.
//
// That sysctl also decides how the choice is enforced:
//
//   - only VRFs: one socket per VRF, bound to the VRF device. The kernel gives it
//     packets of that VRF and no others.
//   - the global table, alone or with VRFs: one unbound socket, plus rules (table
//     inet bgprouter_svcvrf) that drop what arrives for its port in any VRF that was
//     not chosen. No socket can be bound to "no VRF", and with l3mdev_accept a TCP
//     listener per VRF cannot coexist with an unbound one on the same port. The
//     rules match every VRF device ("meta iifkind vrf"), so a VRF created later is
//     closed from its first packet.
//
// vrfBinder keeps the sockets: it opens and closes only those that changed, and
// follows VRF devices that appear, vanish or are created anew.
// ============================================================================

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"slices"
	"strings"
	"sync"
	"time"
)

// svcVRFDefault names the global table; validateVRFs has always refused a VRF of
// that name, so it cannot be one.
const svcVRFDefault = "default"

// svcVRFs is where a service answers: nil means everywhere.
type svcVRFs []string

// svcVRFsOf joins the two JSON fields: "vrf" (a single VRF, the older form) and "vrfs".
func svcVRFsOf(vrf string, vrfs []string) svcVRFs {
	var out svcVRFs
	if vrf != "" {
		out = append(out, vrf)
	}
	for _, v := range vrfs {
		out = appendUnique(out, v)
	}
	return out
}

// settleSvcVRFs checks the names and brings the fields into one form: a single VRF is
// in "vrf", where older releases read it, anything else in "vrfs".
func settleSvcVRFs(what string, vrf *string, vrfs *[]string) error {
	b := svcVRFsOf(*vrf, *vrfs)
	for _, v := range b {
		if err := validIfname(v); err != nil {
			return fmt.Errorf("%s vrf: %w", what, err)
		}
	}
	*vrf, *vrfs = "", nil
	if len(b) == 1 && b[0] != svcVRFDefault {
		*vrf = b[0]
	} else if len(b) > 0 {
		*vrfs = b
	}
	return nil
}

// settleVRFList is settleSvcVRFs for a service that never had the single field.
func settleVRFList(what string, vrfs *[]string) error {
	b := svcVRFsOf("", *vrfs)
	*vrfs = b
	for _, v := range b {
		if err := validIfname(v); err != nil {
			return fmt.Errorf("%s vrf: %w", what, err)
		}
	}
	return nil
}

func (b svcVRFs) global() bool { return slices.Contains(b, svcVRFDefault) }

// named are the VRFs, without the global table.
func (b svcVRFs) named() []string {
	return slices.DeleteFunc(slices.Clone(b), func(v string) bool { return v == svcVRFDefault })
}

// has reports whether the service answers in a VRF ("": the global table).
func (b svcVRFs) has(vrf string) bool {
	return len(b) == 0 || slices.Contains(b, orStr(vrf, svcVRFDefault))
}

// devices are what the sockets are bound to; "" is a socket bound to nothing.
func (b svcVRFs) devices() []string {
	if len(b) == 0 || b.global() {
		return []string{""}
	}
	return b.named()
}

func (c *SSHConfig) bind() svcVRFs        { return svcVRFsOf(c.VRF, c.VRFs) }
func (c *WebConfig) bind() svcVRFs        { return svcVRFsOf(c.VRF, c.VRFs) }
func (s *SNMPConfig) bind() svcVRFs       { return svcVRFsOf(s.VRF, s.VRFs) }
func (t *TFTPServerConfig) bind() svcVRFs { return svcVRFsOf(t.VRF, t.VRFs) }
func (n *NTPConfig) bind() svcVRFs        { return svcVRFs(n.VRFs) }
func (d *DNSConfig) bind() svcVRFs        { return svcVRFs(d.VRFs) }

// svcBinding is one service with its choice, for the rules and the warnings.
type svcBinding struct {
	name  string
	vrfs  svcVRFs
	tcp   []int
	udp   []int
	line  string // the command, without the VRF
	other string // what losing every VRF means
}

// svcBindings lists the configured services that name the VRFs they answer in.
func svcBindings(c *Config) []svcBinding {
	var out []svcBinding
	add := func(b svcBinding) {
		if len(b.vrfs) > 0 {
			out = append(out, b)
		}
	}
	if s := c.SSH; s != nil {
		ports := []int{s.port()}
		for _, l := range s.Listen {
			if _, p, err := net.SplitHostPort(l); err == nil && atoi(p) > 0 && !slices.Contains(ports, atoi(p)) {
				ports = append(ports, atoi(p))
			}
		}
		add(svcBinding{name: "ssh", vrfs: s.bind(), tcp: ports, line: "ip ssh server vrf", other: "nobody can log in over SSH"})
	}
	if d := c.DNS; d != nil {
		ports := []int{53}
		for _, l := range d.Listen {
			if ap, err := dnsListenAddr(l); err == nil && !slices.Contains(ports, int(ap.Port())) {
				ports = append(ports, int(ap.Port()))
			}
		}
		add(svcBinding{name: "dns", vrfs: d.bind(), tcp: ports, udp: ports, line: "ip dns server vrf"})
	}
	if c.System != nil && c.System.NTP != nil && c.System.NTP.ServeACL != "" {
		add(svcBinding{name: "ntp", vrfs: c.System.NTP.bind(), udp: []int{ntpPort}, line: "ntp vrf"})
	}
	if w := c.Web; w != nil {
		b := svcBinding{name: "web", vrfs: w.bind(), line: "ip http vrf", other: "nobody can open the web UI"}
		if p := w.port(); p != 0 {
			b.tcp = []int{p}
		}
		add(b)
	}
	if g := c.GNMI; g.secure() {
		add(svcBinding{name: "gnmi", vrfs: g.bind(), tcp: []int{g.tlsPort()}, line: "gnxi vrf"})
	}
	if c.SNMP.enabled() {
		add(svcBinding{name: "snmp", vrfs: c.SNMP.bind(), udp: []int{snmpAgentPort}, line: "snmp-server vrf"})
	}
	for _, b := range append(slaSvcBindings(c), twampSvcBindings(c)...) {
		add(b)
	}
	if t := c.TFTPServer; t != nil && len(t.Files) > 0 {
		add(svcBinding{name: "tftp", vrfs: t.bind(), udp: []int{tftpPort}, line: "tftp-server vrf"})
	}
	if d := c.dynAuthor(); d != nil {
		add(svcBinding{name: "radius dynamic-author", vrfs: d.bind(), udp: []int{d.port()}, line: "client vrf"})
	}
	return out
}

// svcVRFWarnings names the bindings to VRFs that are not configured. They are not
// errors: the service starts there when the VRF appears.
func svcVRFWarnings(c *Config) []string {
	var out []string
	for _, b := range svcBindings(c) {
		missing := slices.DeleteFunc(b.vrfs.named(), func(v string) bool {
			return slices.ContainsFunc(c.VRFs, func(x VRFConfig) bool { return x.Name == v })
		})
		if len(missing) == 0 {
			continue
		}
		s := fmt.Sprintf("%s %s: no such vrf; the service answers there once it is configured", b.line, strings.Join(missing, ", "))
		if len(missing) == len(b.vrfs) {
			s += ", and until then nowhere"
			if b.other != "" {
				s += ": " + b.other
			}
		}
		out = append(out, s)
	}
	return out
}

// ---------------------------------------------------------------- grammar

// svcVRFNode is "vrf NAME|default", one line per VRF.
func svcVRFNode(help string, add func(b *iosB, vrf string)) *cliNode {
	n := param("WORD", "VRF name, or \"default\" for the global table").set(func(b *iosB, t []string) error {
		add(b, t[len(t)-1])
		return nil
	}).many()
	n.vrfArg = true
	return kw("vrf", help, n)
}

// vrfNames are the VRFs of the configuration being edited, or of the running one, for
// Tab completion.
func (c *cliCtx) vrfNames() []string {
	var tree []*cfgLine
	if c.candidate != nil {
		tree = c.candidate.tree
	} else if text, err := c.getText("/api/config/ios"); err == nil {
		tree = parseCfgTree(text)
	}
	out := []string{svcVRFDefault}
	for _, l := range tree {
		if n, ok := strings.CutPrefix(l.text, "vrf definition "); ok {
			out = append(out, n)
		}
	}
	return out
}

// sessionNotes are the warnings about a configuration being edited.
func sessionNotes(tree []*cfgLine) []string {
	return slices.Concat(svcVRFNotes(tree), sshListenNotes(tree), sshUserNotes(tree), vrfGroupNotes(tree))
}

// sessionNote tells the operator at once when lines bind services to VRFs that are not
// configured, or define SSH users that cannot be kept. before holds the notes already given.
func (s *cfgSession) sessionNote(before []string) {
	for _, n := range s.notes() {
		if !slices.Contains(before, n) {
			fmt.Fprintf(s.c.out, "%% Warning: %s\n", n)
		}
	}
}

// notes are the sessionNotes, with what only this session's operator has to know.
func (s *cfgSession) notes() []string {
	out := sessionNotes(s.tree)
	if !s.offline && s.c.hosted == nil { // the daemon's environment says nothing about the user
		out = append(out, sshLockoutNote(s.tree, os.Getenv("SSH_CONNECTION"))...)
	}
	return out
}

// svcVRFLines are the commands that choose a service's VRFs.
var svcVRFLines = []string{"ip ssh server vrf ", "ip dns server vrf ", "ntp vrf ", "ip http vrf ", "snmp-server vrf ", "tftp-server vrf ", "ip sla responder vrf "}

func svcVRFNotes(tree []*cfgLine) []string {
	has := func(name string) bool {
		return slices.ContainsFunc(tree, func(l *cfgLine) bool { return l.text == "vrf definition "+name })
	}
	var out []string
	for _, p := range svcVRFLines {
		var bound, missing []string
		for _, l := range tree {
			if n, ok := strings.CutPrefix(l.text, p); ok {
				bound = append(bound, n)
				if n != svcVRFDefault && !has(n) {
					missing = append(missing, n)
				}
			}
		}
		if len(missing) == 0 {
			continue
		}
		s := fmt.Sprintf("%s%s: VRF not configured; the service answers there once it is", p, strings.Join(missing, ", "))
		if len(missing) == len(bound) {
			s = fmt.Sprintf("%s%s: VRF not configured; the service answers NOWHERE until it is", p, strings.Join(missing, ", "))
		}
		out = append(out, s)
	}
	return out
}

// ---------------------------------------------------------------- nftables

const svcVRFTable = "bgprouter_svcvrf"

// svcVRFRules drops what arrives in a VRF that was not chosen for the port of a
// service that listens in the global table. Only the first packet of a TCP connection
// is matched: taking a VRF away does not cut the sessions open in it.
func svcVRFRules(c *Config) []string {
	var out []string
	for _, b := range svcBindings(c) {
		if !b.vrfs.global() {
			continue
		}
		in := `meta iifkind "vrf" `
		if named := b.vrfs.named(); len(named) > 0 {
			in += "iifname != " + nftNames(named) + " "
		}
		for _, p := range b.udp {
			out = append(out, fmt.Sprintf("%sudp dport %d counter drop comment %s", in, p, nftQuote(b.name+": vrf not selected")))
		}
		for _, p := range b.tcp {
			out = append(out, fmt.Sprintf("%stcp dport %d tcp flags & (syn | ack) == syn counter drop comment %s", in, p, nftQuote(b.name+": vrf not selected")))
		}
	}
	return out
}

func nftNames(names []string) string {
	var q []string
	for _, n := range names {
		q = append(q, nftQuote(n))
	}
	return "{ " + strings.Join(q, ", ") + " }"
}

func svcVRFScript(rules []string) string {
	var sb strings.Builder
	fmt.Fprintf(&sb, "table inet %s\ndelete table inet %s\n", svcVRFTable, svcVRFTable)
	if len(rules) == 0 {
		return sb.String()
	}
	fmt.Fprintf(&sb, "table inet %s {\n\tchain input {\n\t\ttype filter hook input priority filter - 11; policy accept;\n", svcVRFTable)
	for _, r := range rules {
		sb.WriteString("\t\t" + r + "\n")
	}
	sb.WriteString("\t}\n}\n")
	return sb.String()
}

var applySvcVRFRules = func(rules []string) error {
	if _, err := exec.LookPath("nft"); err != nil {
		if len(rules) == 0 {
			return nil
		}
		return fmt.Errorf("a service in \"vrf default\" needs nftables to stay out of the other VRFs: %w", err)
	}
	return applyFirewall(svcVRFScript(rules))
}

// svcVRFUnit loads the rules before the services open their sockets, and warns about
// VRFs that do not exist.
func (r *Router) svcVRFUnit() *unit {
	u := &unit{name: "service-vrfs", class: classUpdate,
		spec: func(c *Config) any {
			if len(svcBindings(c)) == 0 {
				return nil
			}
			return struct{ Rules, Warn []string }{svcVRFRules(c), svcVRFWarnings(c)}
		},
		start: func(c *Config) error {
			for _, w := range svcVRFWarnings(c) {
				slog.Warn("service bound to a vrf that does not exist", "line", w)
			}
			rules := svcVRFRules(c)
			if err := applySvcVRFRules(rules); err != nil {
				if len(rules) == 0 {
					slog.Debug("service vrf rules", "err", err)
					return nil
				}
				return r.optional("service-vrfs", err)
			}
			delete(r.st.stops, "service-vrfs") // an update: one stop is enough
			if len(rules) > 0 {
				r.onStop("service-vrfs", func() {
					if err := applySvcVRFRules(nil); err != nil {
						slog.Warn("cannot remove the service vrf rules", "err", err)
					}
				})
			}
			return nil
		}}
	u.update = func(_, c *Config) error { return u.start(c) }
	return u
}

// boundMatches are the input matches of an accept rule for a service: one per kind of
// place it answers in (firewall_allow.go).
func (a *allowList) boundMatches(b svcVRFs) []string {
	if len(b) == 0 {
		return []string{a.notWAN()}
	}
	var out []string
	if b.global() {
		var all []string
		for _, v := range a.c.VRFs {
			all = append(all, v.Name)
		}
		m := a.notWAN()
		if len(all) > 0 {
			m = "iifname != " + nftNames(all) + " " + m
		}
		out = append(out, m)
	}
	if named := b.named(); len(named) > 0 {
		out = append(out, "iifname "+nftNames(named)+" "+a.notWAN())
	}
	return out
}

// ---------------------------------------------------------------- sockets

// vrfBinder keeps a service's sockets, one set per device it is bound to.
type vrfBinder struct {
	name string
	// open starts serving on a device ("": none). It returns what closes the sockets;
	// failed tells the binder that they died and must be opened again.
	open func(dev string, failed func(error)) (func(), error)
	// index is the ifindex of a VRF device, 0 when there is none; tests replace it.
	index func(dev string) int
	poll  time.Duration

	mu    sync.Mutex
	want  []string
	socks map[string]*vrfSock
}

type vrfSock struct {
	idx   int
	close func()
	err   string // why it is not open
	since time.Time
}

// SvcListener is where a service listens, in the show commands.
type SvcListener struct {
	VRF   string `json:"vrf"`   // "all", "default", or a VRF
	State string `json:"state"` // listening, or why not
}

const svcNoVRF = "waiting: no such VRF"

func newVRFBinder(name string, b svcVRFs, open func(string, func(error)) (func(), error)) *vrfBinder {
	return &vrfBinder{name: name, open: open, index: vrfDeviceIndex, poll: 2 * time.Second, want: b.devices(),
		socks: map[string]*vrfSock{}}
}

// vrfDeviceIndex is the ifindex of a VRF device, 0 if there is none of that name.
func vrfDeviceIndex(dev string) int {
	ifc, err := net.InterfaceByName(dev)
	if err != nil || !isVRFDevice(dev) {
		return 0
	}
	return ifc.Index
}

// set changes where the service listens; sockets that stay are not touched.
func (b *vrfBinder) set(v svcVRFs) {
	b.mu.Lock()
	b.want = v.devices()
	b.mu.Unlock()
	_ = b.sync()
}

// sync opens and closes what differs from what is wanted. The error is that of a
// socket that should open; a VRF that does not exist is only waited for.
func (b *vrfBinder) sync() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	for dev, s := range b.socks {
		if !slices.Contains(b.want, dev) {
			if s.close != nil {
				s.close()
				slog.Info("service stopped listening", "service", b.name, "vrf", orStr(dev, svcVRFDefault))
			}
			delete(b.socks, dev)
		}
	}
	var errs []error
	for _, dev := range b.want {
		idx := 0
		if dev != "" {
			idx = b.index(dev)
		}
		s := b.socks[dev]
		if s != nil && s.close != nil {
			if s.idx == idx {
				continue
			}
			s.close() // bound to a device that is gone
		}
		n := &vrfSock{idx: idx, since: time.Now()}
		if dev != "" && idx == 0 {
			n.err = svcNoVRF
		} else {
			cl, err := b.open(dev, func(err error) { b.lost(dev, n, err) })
			if err != nil {
				n.err = err.Error()
				errs = append(errs, err)
			} else {
				n.close = cl
			}
		}
		if s == nil || s.err != n.err {
			if n.err != "" {
				slog.Warn("service is not listening", "service", b.name, "vrf", orStr(dev, svcVRFDefault), "why", n.err)
			} else if dev != "" {
				slog.Info("service listening", "service", b.name, "vrf", dev)
			}
		}
		b.socks[dev] = n
	}
	return errors.Join(errs...)
}

// lost notes that sockets stopped working; the next sync opens them again.
func (b *vrfBinder) lost(dev string, s *vrfSock, err error) {
	go func() { // the caller may hold what close waits for
		b.mu.Lock()
		defer b.mu.Unlock()
		if b.socks[dev] != s || s.close == nil {
			return // closed on purpose
		}
		s.close()
		s.close, s.err = nil, err.Error()
		slog.Warn("service lost its socket", "service", b.name, "vrf", orStr(dev, svcVRFDefault), "err", err)
	}()
}

// run follows the VRF devices until ctx ends.
func (b *vrfBinder) run(ctx context.Context) error {
	t := time.NewTicker(b.poll)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-t.C:
			_ = b.sync()
		}
	}
}

func (b *vrfBinder) closeAll() {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.want = nil
	for dev, s := range b.socks {
		if s.close != nil {
			s.close()
		}
		delete(b.socks, dev)
	}
}

// listeners is the state for the show commands. v is the configured choice: the VRFs
// that share the unbound socket are listed one by one.
func (b *vrfBinder) listeners(v svcVRFs) []SvcListener {
	return svcListeners(v, b.index, func(dev string) string {
		b.mu.Lock()
		defer b.mu.Unlock()
		if s := b.socks[dev]; s == nil {
			return "not listening"
		} else if s.err != "" {
			return s.err
		}
		return "listening"
	})
}

// svcListeners lists the places of a choice with their state.
func svcListeners(v svcVRFs, index func(string) int, state func(dev string) string) []SvcListener {
	if len(v) == 0 {
		return []SvcListener{{VRF: "all", State: state("")}}
	}
	var out []SvcListener
	for _, n := range v {
		l := SvcListener{VRF: n}
		switch {
		case n == svcVRFDefault:
			l.State = state("")
		case index(n) == 0:
			l.State = svcNoVRF
		case v.global():
			l.State = state("")
		default:
			l.State = state(n)
		}
		out = append(out, l)
	}
	return out
}

// svcListenText is the listeners on one line.
func svcListenText(ls []SvcListener) string {
	var out []string
	for _, l := range ls {
		s := l.VRF
		switch s {
		case "all":
			s = "every VRF"
		case svcVRFDefault:
			s = "default (global table)"
		}
		if l.State != "listening" {
			s += " (" + l.State + ")"
		}
		out = append(out, s)
	}
	return strings.Join(out, ", ")
}

// startBinder opens the sockets and keeps them until the unit stops. A socket that
// cannot be opened refuses a live change, as before; at boot it is tried again.
func (r *Router) startBinder(unit string, b *vrfBinder) error {
	err := b.sync()
	r.onStop(unit, b.closeAll)
	if err != nil {
		if err = r.optional(unit, fmt.Errorf("%s server: %w", b.name, err)); err != nil {
			return err
		}
	}
	r.launch(unit, unit+"-listeners", b.run)
	return nil
}

// ---------------------------------------------------------------- UDP

// svcAddr is the source of a datagram with what its answer needs: the address that
// was asked, and the VRF it came in by when the socket is bound to none.
type svcAddr struct {
	*net.UDPAddr
	local   netip.Addr // invalid: leave the source to the kernel
	ifindex int        // of the VRF, or the link of a link-local client; 0: route normally
	vrf     string     // the VRF device, for a socket made to answer
}

// udpSource is the client's address of a datagram read from a service socket.
func udpSource(a net.Addr) (*net.UDPAddr, bool) {
	switch x := a.(type) {
	case *svcAddr:
		return x.UDPAddr, true
	case *net.UDPAddr:
		return x, true
	}
	return nil, false
}

// svcReplyDialer makes sockets that answer a client from the address it asked, in the
// VRF it asked in (the TFTP server's transfers).
func svcReplyDialer(a net.Addr) *net.Dialer {
	d := &net.Dialer{}
	if s, ok := a.(*svcAddr); ok {
		if s.vrf != "" {
			d.Control = bindToDevice(s.vrf)
		}
		if s.local.IsValid() {
			d.LocalAddr = &net.UDPAddr{IP: s.local.AsSlice(), Zone: s.Zone}
		}
	}
	return d
}

// listenSvc opens a UDP service on a device ("": none). ":PORT" means every address:
// an IPv4 and an IPv6 socket that answer from the address asked. It fails only when
// neither opens (a router without IPv6 serves IPv4).
func listenSvc(dev, addr string) ([]net.PacketConn, error) {
	port, ok := strings.CutPrefix(addr, ":")
	if !ok {
		lc := net.ListenConfig{}
		if dev != "" {
			lc.Control = bindToDevice(dev)
		}
		c, err := lc.ListenPacket(context.Background(), "udp", addr)
		if err != nil {
			return nil, err
		}
		return []net.PacketConn{c}, nil
	}
	var out []net.PacketConn
	var errs []error
	for _, a := range []netip.Addr{netip.IPv4Unspecified(), netip.IPv6Unspecified()} {
		c, err := listenSvcUDP(netip.AddrPortFrom(a, uint16(atoi(port))), dev, false)
		if err != nil {
			slog.Debug("udp service socket", "addr", a, "port", port, "vrf", dev, "err", err)
			errs = append(errs, err)
			continue
		}
		out = append(out, c)
	}
	if len(out) == 0 {
		return nil, errors.Join(errs...)
	}
	return out, nil
}

// udpOpener is the open function of a vrfBinder for a UDP service: serve runs on each
// socket until it is closed.
func udpOpener(listen func(dev string) ([]net.PacketConn, error), serve func(net.PacketConn) error) func(string, func(error)) (func(), error) {
	return func(dev string, failed func(error)) (func(), error) {
		conns, err := listen(dev)
		if err != nil {
			return nil, err
		}
		var wg sync.WaitGroup
		for _, c := range conns {
			wg.Add(1)
			go func() {
				defer wg.Done()
				if err := serve(c); err != nil && !errors.Is(err, net.ErrClosed) {
					failed(err)
				}
			}()
		}
		return func() {
			for _, c := range conns {
				c.Close()
			}
			wg.Wait()
		}, nil
	}
}
