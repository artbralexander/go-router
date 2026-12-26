package main

import (
	"context"
	"log/slog"
	"net/netip"
	"os"
	"slices"
	"strings"
	"sync"
	"time"
)

// L2TPv3 pseudowires in the L2VPN manager (l2vpn.go): the runner that gives the
// protocol engine (l2tp3.go) its sockets and its time, what a pseudowire of the
// configuration asks of it, and the forwarding state for the dataplane (l2tp_linux.go).

// l2tpSock sends and receives the control messages of one path.
type l2tpSock interface {
	Send(b []byte) error
	Close() error
}

// l2tpOpener opens the socket of a path. recv is called with each control message,
// without the four zero octets of IP encapsulation, until Close.
type l2tpOpener func(path l2tpPath, recv func([]byte)) (l2tpSock, error)

type l2tpRunner struct {
	log  *slog.Logger
	eng  *l2tp3Engine
	open l2tpOpener
	wake chan struct{}
	mu   sync.Mutex // socks and errs; taken with the engine's lock held, so never the other way
	sock map[l2tpPath]l2tpSock
	errs map[l2tpPath]string
}

func newL2TPRunner(log *slog.Logger, notify func()) *l2tpRunner {
	r := &l2tpRunner{log: log, open: openL2TPSocket, wake: make(chan struct{}, 1), sock: map[l2tpPath]l2tpSock{}, errs: map[l2tpPath]string{}}
	r.eng = newL2TP3Engine(log, r.send, notify)
	return r
}

func (r *l2tpRunner) send(path l2tpPath, b []byte) {
	r.mu.Lock()
	s := r.sock[path]
	r.mu.Unlock()
	if s != nil {
		_ = s.Send(b) // a lost message is sent again
	}
}

// Set gives the engine its pseudowires, and opens and closes sockets to match. It is
// called on every pass of the manager, which also retries what failed.
func (r *l2tpRunner) Set(wants []l2tpWant, reserved []uint32, rid netip.Addr, host string) {
	r.sync(wants) // sockets first: the engine starts to send at once
	r.eng.SetWants(wants, reserved, rid, host, time.Now())
	r.sync(nil)
	select {
	case r.wake <- struct{}{}:
	default:
	}
}

func (r *l2tpRunner) sync(more []l2tpWant) {
	want := map[l2tpPath]bool{}
	for _, p := range r.eng.Paths() {
		want[p] = true
	}
	for _, w := range more {
		want[w.Path] = true
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	for p, s := range r.sock {
		if !want[p] {
			s.Close()
			delete(r.sock, p)
		}
	}
	for p := range r.errs {
		if !want[p] {
			delete(r.errs, p)
		}
	}
	for p := range want {
		if r.sock[p] != nil {
			continue
		}
		s, err := r.open(p, func(b []byte) { r.eng.Input(p, b, time.Now()) })
		if err != nil {
			if r.errs[p] != err.Error() {
				r.log.Warn("l2tp: control socket", "path", p, "err", err)
			}
			r.errs[p] = err.Error()
			continue
		}
		r.sock[p] = s
		delete(r.errs, p)
	}
}

// States returns the pseudowires' states, and why a path has no socket.
func (r *l2tpRunner) States() (map[string]l2tpSessState, map[l2tpPath]string) {
	st := r.eng.States()
	r.mu.Lock()
	defer r.mu.Unlock()
	errs := map[l2tpPath]string{}
	for p, e := range r.errs {
		errs[p] = e
	}
	return st, errs
}

// Run drives the timers while there is a connection.
func (r *l2tpRunner) Run(ctx context.Context) {
	for {
		var tick <-chan time.Time
		if len(r.eng.Paths()) > 0 {
			tick = time.After(200 * time.Millisecond)
		}
		select {
		case <-ctx.Done():
			return
		case <-r.wake:
		case <-tick:
			r.eng.Tick(time.Now())
		}
	}
}

func (r *l2tpRunner) Close() {
	r.goodbye() // igp_goodbye.go
	r.eng.Close(time.Now())
	r.sync(nil)
}

// ---------------------------------------------------------------- pseudowires

const (
	pwSignalL2TP       = "l2tpv3"
	pwSignalL2TPManual = "l2tpv3-manual"
)

// l2pwL2TP is the L2TPv3 part of a pseudowire.
type l2pwL2TP struct {
	class   PWClassConfig
	manual  *L2TPManual
	path    l2tpPath
	problem string // why it cannot run: something is missing in the configuration
	state   l2tpSessState
}

func (p *l2pw) isL2TP() bool { return p.l2tp != nil }

// isLDP reports a pseudowire that LDP signals.
func (p *l2pw) isLDP() bool { return p.Signal == "ldp-128" || p.Signal == "ldp-129" }

// localIPv4 is the primary IPv4 address of an interface, now.
func localIPv4(name string) (netip.Addr, string) {
	if name == "" {
		return netip.Addr{}, "the pseudowire-class has no \"ip local interface\""
	}
	addrs, err := interfaceAddrs(name)
	if err != nil {
		return netip.Addr{}, "ip local interface: " + err.Error()
	}
	for _, a := range addrs {
		if a.Is4() {
			return a, ""
		}
	}
	return netip.Addr{}, "ip local interface: " + name + " has no IPv4 address"
}

// setL2TP makes p an L2TPv3 pseudowire. Caller holds mu.
func (l *L2VPN) setL2TP(p *l2pw, class PWClassConfig, manual *L2TPManual) {
	t := &l2pwL2TP{class: class, manual: manual}
	p.l2tp, p.Signal = t, pwSignalL2TP
	if manual != nil {
		p.Signal = pwSignalL2TPManual
	}
	p.spec.FEC.Type = pwTypeOf(class)
	t.path = l2tpPath{VRF: l.ifVRF[class.LocalInterface], Remote: p.Peer}
	t.path.Local, t.problem = l.localAddr(class.LocalInterface)
	switch {
	case t.problem != "":
	case manual == nil && class.Protocol == "none":
		t.problem = "protocol none: the xconnect needs \"manual\" and its session IDs"
	case manual != nil && (manual.LocalSession == 0 || manual.RemoteSession == 0):
		t.problem = "no session IDs (l2tp id LOCAL REMOTE)"
	case t.path.Local == p.Peer:
		t.problem = "the peer is this router"
	}
}

// l2tpWants lists what the engine must signal, and the session IDs it must not use.
// Caller holds mu.
func (l *L2VPN) l2tpWants(pws map[string]*l2pw) (wants []l2tpWant, reserved []uint32) {
	for _, p := range pws {
		t := p.l2tp
		if t == nil {
			continue
		}
		if t.manual != nil && t.manual.LocalSession != 0 {
			reserved = append(reserved, t.manual.LocalSession)
		}
		if t.problem != "" {
			continue
		}
		w := l2tpWant{Key: p.ID, Path: t.path, VCID: p.VCID, PWType: p.spec.FEC.Type, MTU: p.MTU,
			Active: p.Kind != "xconnect" || l.acUp[p.Owner],
			SeqTx:  t.class.Sequencing == "transmit" || t.class.Sequencing == "both",
			SeqRx:  t.class.Sequencing == "receive" || t.class.Sequencing == "both"}
		switch {
		case t.manual == nil:
			w.Class = l.cfg.l2tpClass(t.class.L2TPClass)
		case t.manual.HelloClass != "":
			w.Class, w.KeepaliveOnly = l.cfg.l2tpClass(t.manual.HelloClass), true
		default:
			continue
		}
		wants = append(wants, w)
	}
	return wants, reserved
}

// resolveL2TP fills in the state of an L2TPv3 pseudowire. Caller holds mu.
func (l *L2VPN) resolveL2TP(p *l2pw, states map[string]l2tpSessState, errs map[l2tpPath]string) {
	t := p.l2tp
	p.Up, p.Reason = false, t.problem
	if t.problem != "" {
		return
	}
	st, signalled := states[p.ID]
	switch {
	case t.manual != nil:
		if signalled && !st.Up { // the keepalive
			p.Reason = st.Reason
			if e := errs[t.path]; e != "" {
				p.Reason = e
			}
		}
		seq := t.class.Sequencing
		st = l2tpSessState{Up: p.Reason == "", LocalSID: t.manual.LocalSession, RemoteSID: t.manual.RemoteSession,
			Sublayer: seq != "", SeqTx: seq == "transmit" || seq == "both", SeqRx: seq == "receive" || seq == "both"}
		st.LocalCookie, _ = t.manual.LocalCookie.encode()
		st.RemoteCookie, _ = t.manual.RemoteCookie.encode()
	case errs[t.path] != "":
		p.Reason = errs[t.path]
	case !signalled:
		p.Reason = "not signalled yet"
	default:
		p.Reason = st.Reason
	}
	t.state = st
	p.Up = st.Up && p.Reason == ""
	if p.Up && p.Kind == "xconnect" && !l.acUp[p.Owner] {
		p.Up, p.Reason = false, "attachment circuit down"
	}
}

// l2tpDPPlan is the forwarding state of an L2TPv3 session. It is comparable: a plan
// that is equal needs no work.
type l2tpDPPlan struct {
	Path                      l2tpPath
	LocalSID, RemoteSID       uint32
	LocalCookie, RemoteCookie string // expected, and sent
	Sublayer, SeqTx, SeqRx    bool
	TOS, TTL                  int
	DF                        bool
	PushVLAN                  uint16 // VLAN pseudowire: the tag added on sending, removed on receipt
}

func (p *l2pw) planL2TP(plan *l2PWPlan) {
	t := p.l2tp
	d := &l2tpDPPlan{TOS: t.class.TOS, TTL: t.class.TTL, DF: t.class.PMTU || t.class.DFBit}
	plan.L2TP = d
	if t.problem != "" {
		return
	}
	d.Path = t.path
	if p.spec.FEC.Type == pwTypeEthVLAN {
		d.PushVLAN = p.pushVLAN
	}
	if plan.Up = p.Up; !p.Up {
		return // the IDs of a session that is coming up are no reason to program it
	}
	st := t.state
	d.LocalSID, d.RemoteSID, d.LocalCookie, d.RemoteCookie = st.LocalSID, st.RemoteSID, st.LocalCookie, st.RemoteCookie
	d.Sublayer, d.SeqTx, d.SeqRx = st.Sublayer, st.SeqTx, st.SeqRx
}

func l2tpPlanEqual(a, b *l2tpDPPlan) bool {
	if a == nil || b == nil {
		return a == b
	}
	return *a == *b
}

// L2TPSessionStatus is the L2TPv3 part of a pseudowire's status. Cookies are secrets
// against data injection: only their lengths are told.
type L2TPSessionStatus struct {
	Local            string `json:"local_address,omitempty"`
	VRF              string `json:"vrf,omitempty"`
	Class            string `json:"l2tp_class,omitempty"`
	LocalSession     uint32 `json:"local_session,omitempty"`
	RemoteSession    uint32 `json:"remote_session,omitempty"`
	LocalCookieSize  int    `json:"local_cookie_size"`
	RemoteCookieSize int    `json:"remote_cookie_size"`
	Sublayer         bool   `json:"l2_specific_sublayer"`
	SeqTx            bool   `json:"sequencing_transmit"`
	SeqRx            bool   `json:"sequencing_receive"`
	RemoteCircuitUp  bool   `json:"remote_circuit_up"`
	Established      bool   `json:"established"`
	TOS              int    `json:"tos,omitempty"`
	TTL              int    `json:"ttl,omitempty"`
	DF               bool   `json:"df_bit,omitempty"`
}

func (p *l2pw) statusL2TP(s *L2VPNPWStatus) {
	t := p.l2tp
	s.Encap = "l2tpv3"
	s.RemoteMTU = uint16(t.state.RemoteMTU)
	x := &L2TPSessionStatus{VRF: t.path.VRF, Class: t.class.L2TPClass, LocalSession: t.state.LocalSID, RemoteSession: t.state.RemoteSID,
		LocalCookieSize: len(t.state.LocalCookie), RemoteCookieSize: len(t.state.RemoteCookie), Sublayer: t.state.Sublayer,
		SeqTx: t.state.SeqTx, SeqRx: t.state.SeqRx, RemoteCircuitUp: t.state.RemoteActive, Established: t.state.Established,
		TOS: t.class.TOS, TTL: t.class.TTL, DF: t.class.PMTU || t.class.DFBit}
	if t.manual != nil {
		x.Class = t.manual.HelloClass
	}
	if t.path.Local.IsValid() {
		x.Local = t.path.Local.String()
	}
	s.L2TP = x
}

// l2vpnSpec is what the "l2vpn" unit depends on: its section, and what it takes from the
// interfaces and the host name.
type l2vpnSpec struct {
	L     *L2VPNConfig
	Host  string
	VRF   map[string]string // of the local interfaces
	MTU   map[string]int    // of the pw-ether interfaces
	Homes *vppL2Homes       // what VPP has (vpp_l2_dp.go)
}

func l2vpnSpecOf(c *Config) l2vpnSpec {
	s := l2vpnSpec{L: c.pseudowires(), VRF: map[string]string{}, MTU: map[string]int{}, Homes: c.vppL2Homes()}
	if c.L2VPN.usesL2TP() {
		s.Host = c.Hostname
	}
	for _, k := range c.L2VPN.Classes {
		if k.LocalInterface != "" {
			s.VRF[k.LocalInterface] = c.vrfOf(k.LocalInterface)
		}
	}
	for _, ic := range c.Interfaces {
		if isPWEther(ic.Name) {
			s.MTU[ic.Name] = ic.MTU
		}
	}
	return s
}

// l2tpHostname is the name this router gives itself in the control protocol.
func l2tpHostname(cfg *Config) string {
	if cfg.Hostname != "" {
		return cfg.Hostname
	}
	h, _ := os.Hostname()
	return h
}

// l2tpNFT is the nftables table that goes with the kernel's sessions; "" removes it.
// The kernel takes a data packet by its session ID whatever its source, so what is not
// from a configured peer is dropped here (the cookie is the protection against a
// forged source). With path MTU discovery the outer packets get the DF bit, which the
// kernel's L2TP never sets: a router on the path then reports its MTU, and this router
// fragments to it. Kernels from 7.3 on refuse that rule; l2tp_df.go does it there.
func l2tpNFT(plans []l2tpDPPlan) string {
	const head = "table ip bgprouter_l2tp\ndelete table ip bgprouter_l2tp\n"
	var pairs, locals, df []string
	for _, p := range plans {
		if !p.Path.Local.Is4() || !p.Path.Remote.Is4() {
			continue
		}
		pairs = appendUnique(pairs, p.Path.Remote.String()+" . "+p.Path.Local.String())
		locals = appendUnique(locals, p.Path.Local.String())
		if p.DF {
			df = appendUnique(df, p.Path.Local.String()+" . "+p.Path.Remote.String())
		}
	}
	if len(pairs) == 0 {
		return head
	}
	for _, s := range [][]string{pairs, locals, df} {
		slices.Sort(s)
	}
	var b strings.Builder
	b.WriteString(head + "table ip bgprouter_l2tp {\n\tchain input {\n\t\ttype filter hook input priority -10; policy accept;\n")
	b.WriteString("\t\tip protocol 115 ip saddr . ip daddr { " + strings.Join(pairs, ", ") + " } accept\n")
	b.WriteString("\t\tip protocol 115 ip daddr { " + strings.Join(locals, ", ") + " } counter drop comment \"not an L2TPv3 peer\"\n\t}\n")
	if len(df) > 0 {
		b.WriteString("\tchain output {\n\t\ttype filter hook output priority -150; policy accept;\n")
		b.WriteString("\t\tip protocol 115 ip saddr . ip daddr { " + strings.Join(df, ", ") + " } ip frag-off set 0x4000\n\t}\n")
	}
	b.WriteString("}\n")
	return b.String()
}
