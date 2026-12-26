package main

// Subscriber sessions as others see them: what a RADIUS server asks for a session (RFC
// 5176), the API, the show and clear commands, and the units.

import (
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"time"
)

// ---------------------------------------------------------------- units

// subscriberUnit closes the interfaces, before anything brings them up.
func (r *Router) subscriberUnit() *unit {
	x := subscriberRT
	type spec struct {
		Plan *subPlan
		Shut []string
	}
	// a kernel that cannot do it must not stop the router: the interfaces are kept down,
	// and the error is logged and shown
	set := func(c *Config) {
		if err := x.configure(c, planSubscribers(c)); err != nil {
			slog.Error("subscribers: interfaces are not under control", "err", err)
		}
	}
	u := &unit{name: "subscribers", class: classUpdate,
		spec: func(c *Config) any {
			p := planSubscribers(c)
			if p == nil {
				return nil
			}
			s := spec{Plan: p}
			for n := range p.Lines {
				if c.ifaceShutdown(n) {
					s.Shut = append(s.Shut, n)
				}
			}
			slices.Sort(s.Shut)
			return s
		},
		start: func(c *Config) error {
			x.mu.Lock()
			x.rib = r.ribOf
			x.mu.Unlock()
			set(c)
			// no target: the router stops, and the sessions go on
			r.onStop("subscribers", func() { x.halt(r.target == nil || restarting.Load()) })
			return nil
		}}
	u.update = func(_, c *Config) error { set(c); return nil }
	return u
}

// subscriberRunUnit talks to hosts and servers, when there are interfaces and routes to
// reach a server.
func (r *Router) subscriberRunUnit() *unit {
	return &unit{name: "subscriber-sessions", class: classUpdate, deps: []string{"subscribers"},
		spec: func(c *Config) any {
			if planSubscribers(c) == nil {
				return nil
			}
			return true
		},
		start: func(*Config) error {
			if bootFirst.Swap(false) {
				acctOn(subscriberRT.client)
			}
			subscriberRT.start()
			return nil
		},
		stop: subscriberRT.pauseLogins}
}

// pauseLogins stops the loops. The unit "subscribers" ends or keeps the sessions.
func (x *subscribers) pauseLogins() {
	x.mu.Lock()
	if x.running {
		x.running = false
		close(x.stop)
	}
	x.mu.Unlock()
	x.done.Wait()
}

// ---------------------------------------------------------------- the RADIUS server

// dynRequest carries out a request about a session; mine is false when it is about none.
func (x *subscribers) dynRequest(p *radiusPacket) (code byte, cause uint32, mine bool) {
	if !x.any.Load() {
		return 0, 0, false
	}
	var match []func(s *subSess) bool
	named, other, filter, hasFilter := false, false, "", false
	var speed speedAttrs
	var badSpeed error
	add := func(names bool, f func(s *subSess) bool) { match, named = append(match, f), named || names }
	for _, a := range p.Attrs {
		v := string(a.Value)
		switch a.Type {
		case radAcctSessionID:
			add(true, func(s *subSess) bool { return s.ID == v })
		case radUserName:
			add(true, func(s *subSess) bool { return s.User == v })
		case radFramedIP, radFramedIP6:
			h, _ := netip.AddrFromSlice(a.Value)
			add(true, func(s *subSess) bool { return slices.Contains(s.hosts(), h) })
		case radCallingStation:
			add(true, func(s *subSess) bool { return pppSameStation(s.Key.String(), v) })
		case radNASPortID:
			add(false, func(s *subSess) bool { return s.Key.Port == v || ciscoName(s.Key.Port) == v })
		case radFilterID:
			filter, hasFilter = subFilterName(v), true
		case radSessionTimeout, radIdleTimeout, radNASIPAddress, radNASIPv6Address, radNASIdentifier, radNASPortType, radCalledStation, radMessageAuth,
			radEventTimestamp, radClass, radServiceType, 33:
		case radVendorSpecific:
			rest, about, err := speed.add(a)
			if err != nil {
				badSpeed = err
			}
			other = other || !about || len(rest) > 0
		default:
			other = true
		}
	}
	other = len(speed.settle()) > 0 || other
	if !named {
		return 0, 0, false
	}
	ack, nak := byte(radCoAACK), byte(radCoANAK)
	if p.Code == radDisconnectRequest {
		ack, nak = radDisconnectACK, radDisconnectNAK
	}
	x.mu.Lock()
	defer x.mu.Unlock()
	var hit []*subSess
	for _, s := range x.sess {
		if !slices.ContainsFunc(match, func(f func(*subSess) bool) bool { return !f(s) }) {
			hit = append(hit, s)
		}
	}
	switch {
	case len(hit) == 0:
		return 0, 0, false
	case len(hit) > 1:
		return nak, radErrMultiple, true
	case other:
		return nak, radErrUnsupportedAttr, true
	}
	s := hit[0]
	slog.Info("subscribers: request of the RADIUS server", "user", s.User, "host", s.Key.String(), "disconnect", p.Code == radDisconnectRequest)
	if p.Code == radDisconnectRequest {
		x.end(s, vpnWhyServer)
		return ack, 0, true
	}
	limit, hasLimit := p.get(radSessionTimeout)
	idle, hasIdle := p.get(radIdleTimeout)
	switch {
	case !hasLimit && !hasIdle && !hasFilter && !speed.HasIn && !speed.HasOut:
		return nak, radErrMissingAttr, true
	case hasLimit && len(limit) != 4 || hasIdle && len(idle) != 4 || badSpeed != nil:
		return nak, radErrInvalidValue, true
	}
	if speed.HasIn || speed.HasOut || hasFilter {
		next := *s
		if speed.HasIn {
			next.Speed.In = speed.In
		}
		if speed.HasOut {
			next.Speed.Out = speed.Out
		}
		if hasFilter {
			next.Filter = filter
		}
		err := x.settle(&next)
		old := *s
		if err == nil {
			s.Speed, s.Filter, s.rate, s.notes = next.Speed, next.Filter, next.rate, next.notes
			if err = x.put(s); err != nil {
				s.Speed, s.Filter, s.rate, s.notes = old.Speed, old.Filter, old.rate, old.notes
				_ = x.put(s)
			}
		}
		if err != nil {
			slog.Warn("subscribers: a request of the RADIUS server is refused", "user", s.User, "err", err)
			return nak, radErrInvalidValue, true
		}
	}
	now := x.now()
	if hasLimit {
		s.Limit, s.Until = time.Duration(radiusAttrUint(p, radSessionTimeout))*time.Second, time.Time{}
		if s.Limit > 0 {
			s.Until = now.Add(s.Limit)
		}
	}
	if hasIdle {
		s.Idle, s.Active = time.Duration(radiusAttrUint(p, radIdleTimeout))*time.Second, now
	}
	x.dirty = true
	return ack, 0, true
}

// clear ends sessions: all, or those that every argument fits.
func (x *subscribers) clear(iface, host, id, user string) (n int, err error) {
	x.mu.Lock()
	defer x.mu.Unlock()
	if len(x.ports) == 0 {
		return 0, errNoSubscribers
	}
	a, aerr := netip.ParseAddr(host)
	for _, s := range x.sess {
		if iface != "" && s.Key.Port != iface || id != "" && s.ID != id || user != "" && s.User != user {
			continue
		}
		if host != "" && !pppSameStation(s.Key.String(), host) &&
			(aerr != nil || !slices.ContainsFunc(s.Addrs, func(o subAddr) bool { return o.How != "route" && o.P.Contains(a) })) {
			continue
		}
		x.end(s, ikeWhyCleared)
		n++
	}
	for k := range x.held { // who was refused may try again at once
		if (iface == "" || k.Port == iface) && id == "" && user == "" && (host == "" || pppSameStation(k.String(), host)) {
			x.release(k)
		}
	}
	return n, nil
}

// ---------------------------------------------------------------- status

// SubscriberStatus is /api/subscribers.
type SubscriberStatus struct {
	Error      string                  `json:"error,omitempty"`
	Interfaces []SubscriberIfaceStatus `json:"interfaces"`
	Sessions   []SubscriberSession     `json:"sessions"`
	Failures   []SubFailure            `json:"failures"` // hosts that were refused, the latest last
	Waiting    int                     `json:"logins_waiting"`
	Held       int                     `json:"refused_hosts"` // left alone for a minute
	Limit      int                     `json:"session_limit"`
	Accounting VPNAcctStatus           `json:"accounting"`
}

type SubscriberIfaceStatus struct {
	Interface string   `json:"interface"`
	Mode      string   `json:"mode"`
	State     string   `json:"state"` // closed, down, absent or idle
	Problem   string   `json:"problem,omitempty"`
	Notes     []string `json:"notes,omitempty"` // configuration without effect
	VRF       string   `json:"vrf,omitempty"`
	Initiator []string `json:"initiators"`
	Authorize []string `json:"authorize"`
	Acct      string   `json:"accounting_list,omitempty"`
	Queues    string   `json:"queues,omitempty"` // why there are none
	Sessions  int      `json:"sessions"`
	Waiting   int      `json:"logins_waiting"`
}

type SubscriberSession struct {
	ID        string   `json:"id"` // also the accounting ID
	State     string   `json:"state"`
	Interface string   `json:"interface"`
	VRF       string   `json:"vrf,omitempty"`
	Host      string   `json:"host"` // MAC address, or address of a routed host
	Hostname  string   `json:"hostname,omitempty"`
	User      string   `json:"user"`
	By        string   `json:"admitted_by"`
	Addresses []string `json:"addresses"`
	Routes    []string `json:"routes,omitempty"`
	RemoteID  string   `json:"remote_id,omitempty"`
	CircuitID string   `json:"circuit_id,omitempty"`

	AccessList string   `json:"access_list,omitempty"`
	SpeedIn    string   `json:"speed_in,omitempty"` // for what the host sends: a policy or a rate
	SpeedOut   string   `json:"speed_out,omitempty"`
	RateIn     uint64   `json:"rate_in_bps,omitempty"` // in force
	RateOut    uint64   `json:"rate_out_bps,omitempty"`
	Queued     bool     `json:"queued,omitempty"` // otherwise what goes to the host is policed
	Notes      []string `json:"notes,omitempty"`

	Login       string `json:"login"`
	Uptime      int64  `json:"uptime_seconds"`
	Left        int64  `json:"session_seconds_left,omitempty"`
	LeaseLeft   int64  `json:"lease_seconds_left,omitempty"`
	IdleTimeout int64  `json:"idle_timeout_seconds,omitempty"`
	Idle        int64  `json:"idle_seconds"`

	InBytes    uint64 `json:"in_bytes"` // from the host
	InPackets  uint64 `json:"in_packets"`
	OutBytes   uint64 `json:"out_bytes"`
	OutPackets uint64 `json:"out_packets"`

	AcctList    string   `json:"accounting_list,omitempty"`
	AcctInterim int64    `json:"accounting_interim_seconds,omitempty"`
	Class       []string `json:"class,omitempty"`
	Ignored     []string `json:"ignored_attributes,omitempty"`
}

func (x *subscribers) status() SubscriberStatus {
	out := SubscriberStatus{Interfaces: []SubscriberIfaceStatus{}, Sessions: []SubscriberSession{}, Limit: subMaxSess, Accounting: x.acct.status()}
	x.mu.Lock()
	defer x.mu.Unlock()
	now := x.now()
	out.Error, out.Waiting, out.Held = x.err, len(x.wait), len(x.held)
	out.Failures = append([]SubFailure{}, x.failures...)
	count := map[string]int{}
	secs := func(d time.Duration) int64 { return max(int64(d/time.Second), 0) }
	for _, s := range x.sess {
		x.look(s)
		count[s.Key.Port]++
		v := SubscriberSession{ID: s.ID, State: "up", Interface: ciscoName(s.Key.Port), VRF: s.VRF, Host: s.Key.String(), Hostname: s.Name, User: s.User, By: s.Method,
			Addresses: []string{}, RemoteID: s.Remote, CircuitID: s.Circuit, AccessList: s.Filter, SpeedIn: s.Speed.In.String(), SpeedOut: s.Speed.Out.String(),
			RateIn: s.rate.In, RateOut: s.rate.Out, Queued: s.queued, Notes: s.notes, Login: s.Begun.UTC().Format(time.RFC3339), Uptime: secs(now.Sub(s.Begun)),
			IdleTimeout: secs(s.Idle), Idle: secs(now.Sub(s.Active)), InBytes: s.In.Bytes, InPackets: s.In.Packets, OutBytes: s.Out.Bytes, OutPackets: s.Out.Packets,
			AcctList: s.Acct.List, AcctInterim: secs(s.Acct.Every), Ignored: s.Grant.Ignored}
		if s.Up.IsZero() {
			v.State = "waits for an address"
		}
		for _, a := range s.Addrs {
			switch {
			case a.How == "route":
				v.Routes = append(v.Routes, a.P.String())
			case a.P.IsSingleIP():
				v.Addresses = append(v.Addresses, a.P.Addr().String())
			default:
				v.Addresses = append(v.Addresses, a.P.String())
			}
		}
		if !s.Until.IsZero() {
			v.Left = secs(s.Until.Sub(now))
		}
		if !s.Lease.IsZero() {
			v.LeaseLeft = secs(s.Lease.Sub(now))
		}
		for _, c := range s.Grant.Class {
			v.Class = append(v.Class, ikePrintable(string(c)))
		}
		out.Sessions = append(out.Sessions, v)
	}
	slices.SortFunc(out.Sessions, func(a, b SubscriberSession) int {
		return strings.Compare(a.Interface+" "+a.Host, b.Interface+" "+b.Host)
	})
	for _, n := range sortedKeys(x.ports) {
		p := x.ports[n]
		l := p.line
		v := SubscriberIfaceStatus{Interface: l.title(), Mode: subL2, State: "closed", Problem: l.Problem, Notes: l.Notes, VRF: l.VRF, Initiator: []string{}, Authorize: []string{},
			Acct: l.Acct, Sessions: count[n], Waiting: p.waiting}
		if l.Routed {
			v.Mode = subRouted
		}
		if l.DHCP {
			v.Initiator = append(v.Initiator, "dhcp")
		}
		if l.Learn {
			v.Initiator = append(v.Initiator, map[bool]string{false: "unclassified mac-address", true: "unclassified ip-address"}[l.Routed])
		}
		for _, a := range l.Auth {
			v.Authorize = append(v.Authorize, a.ID+", list "+a.List.Name)
		}
		switch {
		case p.err != "":
			v.State, v.Problem = "down", p.err
		case p.idx == 0:
			v.State = "absent"
		case !p.attached:
			v.State = "down"
		}
		if l.Queue {
			v.Queues = "the interface has a service-policy output"
		} else if p.queues != nil {
			v.Queues = p.queues.err
		}
		out.Interfaces = append(out.Interfaces, v)
	}
	for _, n := range sortedKeys(x.plan.Idle) {
		out.Interfaces = append(out.Interfaces, SubscriberIfaceStatus{Interface: ciscoName(n), State: "idle", Problem: x.plan.Idle[n], Initiator: []string{}, Authorize: []string{}})
	}
	return out
}

func registerSubscriberAPI(mux *apiMux) {
	mux.HandleFunc("GET /api/subscribers", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(subscriberRT.status())
	})
	mux.Handle("POST /api/subscribers/clear", localOnly(func(w http.ResponseWriter, req *http.Request) {
		q := req.URL.Query()
		n, err := subscriberRT.clear(q.Get("interface"), q.Get("host"), q.Get("id"), q.Get("user"))
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]int{"cleared": n})
	}))
}

// ---------------------------------------------------------------- commands

func subscriberShowNode() *cliNode {
	show := func(f func(out io.Writer, st SubscriberStatus, ppp PPPStatus, a []string) error) func(c *cliCtx, a []string) error {
		return func(c *cliCtx, a []string) error {
			var st SubscriberStatus
			if err := c.get("/api/subscribers", &st); err != nil {
				return err
			}
			var ppp PPPStatus // for one list of everybody
			if err := c.get("/api/ppp/sessions", &ppp); err != nil {
				return err
			}
			return f(c.out, st, ppp, a)
		}
	}
	one := func(what string, is func(s SubscriberSession, a string) bool) func(c *cliCtx, a []string) error {
		return show(func(out io.Writer, st SubscriberStatus, _ PPPStatus, a []string) error {
			n := 0
			for _, s := range st.Sessions {
				if is(s, a[0]) {
					showSubscriber(out, s)
					n++
				}
			}
			if n == 0 {
				return fmt.Errorf("%% no session with %s %s", what, a[0])
			}
			return nil
		})
	}
	return kw("subscriber", "Subscriber sessions (ip subscriber)",
		kw("session", "Sessions",
			kw("detail", "Everything about each session").do(show(func(out io.Writer, st SubscriberStatus, _ PPPStatus, _ []string) error {
				for _, s := range st.Sessions {
					showSubscriber(out, s)
				}
				return nil
			})),
			kw("identifier", "Some sessions",
				kw("mac-address", "Of a host", param("H.H.H", "MAC address").do(one("MAC address", func(s SubscriberSession, a string) bool { return pppSameStation(s.Host, a) }))),
				kw("source-ip-address", "With an address", param("ADDRESS", "IPv4 or IPv6 address").do(one("address", func(s SubscriberSession, a string) bool {
					ip, err := netip.ParseAddr(a)
					return err == nil && slices.ContainsFunc(s.Addresses, func(o string) bool {
						if p, err := netip.ParsePrefix(o); err == nil {
							return p.Contains(ip)
						}
						return o == ip.String()
					})
				}))),
				kw("authenticated-username", "Of a user name", param("WORD", "User name").do(one("user name", func(s SubscriberSession, a string) bool { return s.User == a })))),
		).do(show(func(out io.Writer, st SubscriberStatus, ppp PPPStatus, _ []string) error {
			showSubscribers(out, st, ppp)
			return nil
		})),
		kw("interface", "Interfaces with ip subscriber, and what does nothing there").do(show(func(out io.Writer, st SubscriberStatus, _ PPPStatus, _ []string) error {
			showSubscriberIfaces(out, st)
			return nil
		})))
}

func subTrouble(out io.Writer, st SubscriberStatus) {
	if st.Error != "" {
		fmt.Fprintf(out, "%% Not fully in effect: %s\n", st.Error)
	}
	for _, i := range st.Interfaces {
		if i.Problem != "" {
			fmt.Fprintf(out, "%% %s: %s: %s\n", i.Interface, map[bool]string{true: "ip subscriber does nothing", false: "nobody is admitted"}[i.State == "idle"], i.Problem)
		}
	}
}

func showSubscribers(out io.Writer, st SubscriberStatus, ppp PPPStatus) {
	if len(st.Interfaces) == 0 && len(ppp.Sessions) == 0 {
		fmt.Fprintln(out, "No interface has subscribers (ip subscriber)")
		return
	}
	subTrouble(out, st)
	fmt.Fprintf(out, "Current Subscriber Information: Total sessions %d\n\n", len(st.Sessions)+len(ppp.Sessions))
	line := func(a ...any) { fmt.Fprintf(out, "%-5s %-18s %-20s %-24s %-24s %s\n", a...) }
	line("Type", "Interface", "Host", "User", "Address", "Up for")
	for _, s := range st.Sessions {
		addr := "-"
		if len(s.Addresses) > 0 {
			addr = s.Addresses[0]
			for _, a := range s.Addresses { // the one that tells most
				if !strings.HasPrefix(a, "fe80") {
					addr = a
					break
				}
			}
		}
		up := time.Duration(s.Uptime) * time.Second
		line("IP", s.Interface, s.Host, s.User, addr, up)
	}
	for _, s := range ppp.Sessions {
		line("PPP", s.Device, orStr(s.Calling, "-"), s.User, orStr(s.Address, "-"), time.Duration(s.Uptime)*time.Second)
	}
	if st.Waiting > 0 {
		fmt.Fprintf(out, "\n%d host(s) wait for a server\n", st.Waiting)
	}
	if len(st.Failures) > 0 {
		fmt.Fprintln(out, "\nRefused lately:")
		for _, f := range st.Failures {
			fmt.Fprintf(out, "  %s  %s %s: %s\n", f.Time.Local().Format("Jan _2 15:04:05"), f.Interface, f.Host, f.Reason)
		}
	}
	if st.Accounting.Waiting > 0 || st.Accounting.Lost > 0 {
		fmt.Fprintf(out, "\nAccounting: %d record(s) wait for a server, %d lost\n", st.Accounting.Waiting, st.Accounting.Lost)
	}
}

func showSubscriber(out io.Writer, s SubscriberSession) {
	line := func(k, f string, a ...any) { fmt.Fprintf(out, "  %-18s %s\n", k+":", fmt.Sprintf(f, a...)) }
	fmt.Fprintf(out, "Session %s on %s, %s\n", s.ID, s.Interface, s.State)
	line("Host", "%s", strings.TrimSpace(s.Host+" "+s.Hostname))
	line("User", "%s, admitted by %s", s.User, s.By)
	if s.VRF != "" {
		line("VRF", "%s", s.VRF)
	}
	line("Addresses", "%s", orStr(strings.Join(s.Addresses, ", "), "none"))
	for _, x := range [][2]string{{"Routes", strings.Join(s.Routes, ", ")}, {"Remote ID", s.RemoteID}, {"Circuit ID", s.CircuitID}, {"Access list", s.AccessList}, {"Class", strings.Join(s.Class, ", ")}} {
		if x[1] != "" {
			line(x[0], "%s", x[1])
		}
	}
	rate := func(k, name string, bps uint64, how string) {
		if name == "" {
			return
		}
		if bps == 0 {
			line(k, "%s: no limit", name)
			return
		}
		line(k, "%s: %d bit/s, %s", name, bps, how)
	}
	rate("Speed from host", s.SpeedIn, s.RateIn, "policed")
	rate("Speed to host", s.SpeedOut, s.RateOut, map[bool]string{true: "queued", false: "policed"}[s.Queued])
	line("Up for", "%s", time.Duration(s.Uptime)*time.Second)
	if s.Left > 0 {
		line("Session ends in", "%s", time.Duration(s.Left)*time.Second)
	}
	if s.LeaseLeft > 0 {
		line("Lease ends in", "%s", time.Duration(s.LeaseLeft)*time.Second)
	}
	if s.IdleTimeout > 0 {
		line("Idle", "%s of %s", time.Duration(s.Idle)*time.Second, time.Duration(s.IdleTimeout)*time.Second)
	}
	line("From the host", "%d packets, %d bytes", s.InPackets, s.InBytes)
	line("To the host", "%d packets, %d bytes", s.OutPackets, s.OutBytes)
	if s.AcctList != "" {
		line("Accounting", "list %s", s.AcctList)
	}
	if len(s.Ignored) > 0 {
		line("Ignored", "%s", strings.Join(s.Ignored, ", "))
	}
	for _, n := range s.Notes {
		line("Note", "%s", n)
	}
	fmt.Fprintln(out)
}

func showSubscriberIfaces(out io.Writer, st SubscriberStatus) {
	if len(st.Interfaces) == 0 {
		fmt.Fprintln(out, "No interface has subscribers (ip subscriber)")
		return
	}
	if st.Error != "" {
		fmt.Fprintf(out, "%% Not fully in effect: %s\n", st.Error)
	}
	for _, i := range st.Interfaces {
		if i.State == "idle" {
			fmt.Fprintf(out, "%s: ip subscriber does nothing: %s\n", i.Interface, i.Problem)
			continue
		}
		state := map[string]string{"closed": "closed to every host without a session, for the router's own services too", "down": "kept down", "absent": "not there"}[i.State]
		fmt.Fprintf(out, "%s: ip subscriber %s, %s\n", i.Interface, i.Mode, state)
		line := func(k, v string) { fmt.Fprintf(out, "  %-12s %s\n", k+":", v) }
		if i.Problem != "" {
			line("Problem", i.Problem)
		}
		line("Initiators", orStr(strings.Join(i.Initiator, ", "), "none"))
		line("Authorize", orStr(strings.Join(i.Authorize, "; "), "nothing"))
		line("Accounting", orStr(i.Acct, "none (aaa accounting network default)"))
		line("Sessions", fmt.Sprintf("%d of %d for all interfaces, %d waiting", i.Sessions, st.Limit, i.Waiting))
		if i.Queues != "" {
			line("No queues", i.Queues)
		}
		for _, n := range i.Notes {
			line("Note", n)
		}
	}
}

func subscriberClearNode() *cliNode {
	do := func(key string) func(c *cliCtx, a []string) error {
		return func(c *cliCtx, a []string) error {
			var kv []string
			if key != "" {
				v := a[0]
				if key == "interface" {
					v = linuxName(v)
				}
				kv = []string{key, v}
			}
			var res apiCleared
			if err := c.postJSON(pkiQuery("/api/subscribers/clear", kv...), "", &res); err != nil {
				return err
			}
			fmt.Fprintf(c.out, "%d session(s) ended\n", res.Cleared)
			return nil
		}
	}
	return kw("subscriber", "Subscriber sessions", kw("session", "End sessions; the hosts have to begin again",
		kw("all", "All sessions").do(do("")),
		kw("identifier", "Some sessions",
			kw("mac-address", "Of a host", param("H.H.H", "MAC address").do(do("host"))),
			kw("source-ip-address", "With an address", param("ADDRESS", "IPv4 or IPv6 address").do(do("host"))),
			kw("authenticated-username", "Of a user name", param("WORD", "User name").do(do("user"))),
			kw("session-id", "By ID", param("WORD", "ID of show subscriber session detail").do(do("id")))),
		kw("interface", "Of an interface", interfaceParam("Interface").do(do("interface")))))
}
