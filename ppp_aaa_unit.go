package main

// The unit "ppp-aaa", /api/ppp/sessions and "show ppp" (docs/aaa.md, "PPP users").

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/netip"
	"os"
	"slices"
	"strings"
	"time"
)

func (r *Router) pppAAAUnit() *unit {
	u := &unit{name: "ppp-aaa", class: classUpdate,
		spec: func(c *Config) any {
			if p := planPPP(c); p != nil {
				return p
			}
			return nil
		}}
	u.start = func(c *Config) error {
		dir, err := os.MkdirTemp("", "bgprouter-ppp-")
		if err != nil {
			return err
		}
		x := newPPPAAA(newPPPKernel(), func() *aaaEngine { return aaaRT.engine() }, dir)
		x.rib = r.ribOf
		x.configure(planPPP(c))
		r.st.ppp.Store(x)
		r.onStop("ppp-aaa", func() {
			r.st.ppp.Store(nil)
			x.close()
			_ = os.RemoveAll(dir)
			pppOwnName(false)
		})
		pppOwnName(true)
		r.launch("ppp-aaa", "ppp-aaa", x.run)
		r.launch("ppp-aaa", "ppp-aaa-speed", x.speed.run)
		r.launch("ppp-aaa", "ppp-aaa-hosts", func(ctx context.Context) error {
			for {
				select {
				case <-ctx.Done():
					return nil
				case <-time.After(time.Minute):
					pppOwnName(true)
				}
			}
		})
		return nil
	}
	u.update = func(_, c *Config) error {
		if x := r.st.ppp.Load(); x != nil {
			x.configure(planPPP(c))
			return nil
		}
		return u.start(c)
	}
	return u
}

// openPPPLine is how a server whose users method lists admit starts.
func (r *Router) openPPPLine(line string) (*pppLineConn, error) {
	x := r.st.ppp.Load()
	if x == nil {
		return nil, errors.New("AAA for PPP users does not run")
	}
	return x.open(line)
}

const pppHostsMark = "# bgprouter: pppd's RADIUS plugin looks the router's own name up for each user"

// pppHosts is the text of /etc/hosts with an address for the router's name. Without one the
// plugin asks the name servers for it at each login, and waits when they do not answer.
func pppHosts(text, host string, add bool) string {
	var out []string
	have := false
	for _, l := range strings.Split(strings.TrimRight(text, "\n"), "\n") {
		if strings.HasSuffix(l, pppHostsMark) {
			continue
		}
		out = append(out, l)
		entry, _, _ := strings.Cut(l, "#")
		if f := strings.Fields(entry); len(f) > 1 && slices.Contains(f[1:], host) {
			if a, err := netip.ParseAddr(f[0]); err == nil && a.Is4() {
				have = true
			}
		}
	}
	if add && !have && host != "" {
		out = append(out, "127.0.1.1\t"+host+"\t"+pppHostsMark)
	}
	if len(out) == 1 && out[0] == "" {
		return ""
	}
	return strings.TrimPrefix(strings.Join(out, "\n")+"\n", "\n")
}

func pppOwnName(add bool) {
	host, err := os.Hostname()
	if err != nil {
		return
	}
	path := sysPath("/etc/hosts")
	old, err := os.ReadFile(path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return
	}
	if text := pppHosts(string(old), host, add); text != string(old) {
		if err := os.WriteFile(path, []byte(text), 0o644); err != nil {
			slog.Warn("ppp: the router's name is not in /etc/hosts: logins may wait for the name servers", "err", err)
		}
	}
}

// ---------------------------------------------------------------- status

// PPPUserStatus is a session in /api/ppp/sessions: also the record for whatever will apply a
// policy to subscribers.
type PPPUserStatus struct {
	ID      string `json:"id"`
	State   string `json:"state"` // starting, up, down or ending
	Reason  string `json:"reason,omitempty"`
	User    string `json:"user"`
	Kind    string `json:"kind"` // PPPoE or L2TP
	Line    string `json:"line"`
	Device  string `json:"device"`
	Port    int    `json:"port"`
	PID     int    `json:"pid"`
	VRF     string `json:"vrf,omitempty"`
	Calling string `json:"calling,omitempty"` // MAC address, or address of the L2TP peer
	Auth    string `json:"authentication"`
	By      string `json:"admitted_by"`

	Address      string   `json:"address,omitempty"`
	Prefix       string   `json:"ipv6_prefix,omitempty"`
	PD           string   `json:"delegated_prefix,omitempty"`
	Routes       []string `json:"routes,omitempty"`
	DNS          []string `json:"dns,omitempty"`
	MTU          int      `json:"mtu"`
	SpeedIn      string   `json:"speed_in,omitempty"` // for what the user sends: a policy or a rate
	SpeedOut     string   `json:"speed_out,omitempty"`
	SpeedProblem string   `json:"speed_problem,omitempty"` // why the session does not have it
	SpeedNote    string   `json:"speed_note,omitempty"`    // which traffic does not meet all of it

	Login       string `json:"login"`
	Since       string `json:"since,omitempty"`
	Uptime      int64  `json:"uptime_seconds"`
	Left        int64  `json:"session_seconds_left,omitempty"`
	IdleTimeout int64  `json:"idle_timeout_seconds,omitempty"`
	Idle        int64  `json:"idle_seconds"`

	InBytes    uint64 `json:"in_bytes"` // from the user
	InPackets  uint64 `json:"in_packets"`
	OutBytes   uint64 `json:"out_bytes"`
	OutPackets uint64 `json:"out_packets"`

	AcctList    string   `json:"accounting_list,omitempty"`
	AcctID      string   `json:"accounting_id,omitempty"`
	AcctInterim int64    `json:"accounting_interim_seconds,omitempty"`
	Class       []string `json:"class,omitempty"`
	Ignored     []string `json:"ignored_attributes,omitempty"`
}

// PPPLineStatus is a server whose users method lists admit.
type PPPLineStatus struct {
	Name     string   `json:"name"`
	Kind     string   `json:"kind"`
	Problem  string   `json:"problem,omitempty"`
	Auth     []string `json:"authentication"`
	Author   []string `json:"authorization,omitempty"`
	Acct     string   `json:"accounting,omitempty"`
	Sessions int      `json:"sessions"`
}

// PPPStatus is /api/ppp/sessions.
type PPPStatus struct {
	Lines    []PPPLineStatus `json:"lines"`
	Sessions []PPPUserStatus `json:"sessions"`
	Failures []PPPFailure    `json:"failures"` // logins that were refused, the latest last
	Waiting  int             `json:"logins_waiting"`
}

func (x *pppAAA) status() PPPStatus {
	out := PPPStatus{Lines: []PPPLineStatus{}, Sessions: []PPPUserStatus{}, Failures: []PPPFailure{}, Waiting: len(x.asking)}
	x.mu.Lock()
	defer x.mu.Unlock()
	now := x.now()
	stamp := func(t time.Time) string {
		if t.IsZero() {
			return ""
		}
		return t.UTC().Format(time.RFC3339)
	}
	str := func(p netip.Prefix) string {
		if !p.IsValid() {
			return ""
		}
		return p.String()
	}
	count := map[string]int{}
	for _, s := range x.sess {
		x.look(s)
		count[s.Line.Name]++
		v := PPPUserStatus{ID: s.ID, State: "up", Reason: s.why, User: s.User, Kind: s.Line.kind(), Line: s.Line.title(), Device: s.Device, Port: s.Port, PID: s.PID, VRF: s.Line.VRF,
			Calling: s.Calling, Auth: s.Kind, By: s.Method, Prefix: str(s.Net6.P), PD: str(s.PD.P), MTU: s.MTU, Login: stamp(s.Begun), Since: stamp(s.Up),
			IdleTimeout: int64(s.Idle / time.Second), InBytes: s.In.Bytes, InPackets: s.In.Packets, OutBytes: s.Out.Bytes, OutPackets: s.Out.Packets,
			AcctList: s.Line.Acct, AcctID: s.Acct.ID, AcctInterim: int64(s.Acct.Every / time.Second), Ignored: s.Grant.Ignored,
			SpeedIn: s.Speed.In.String(), SpeedOut: s.Speed.Out.String(), SpeedProblem: orStr(s.slow, x.speed.problem(s.Device)), SpeedNote: sessPassedBy(x.plan.QoS, s.Speed, x.plan.Queued)}
		if s.Addr.P.IsValid() {
			v.Address = s.Addr.P.Addr().String()
		}
		for _, r := range s.Routes {
			v.Routes = append(v.Routes, r.Prefix.String())
		}
		for _, d := range slices.Concat(s.Grant.DNS4, s.Grant.DNS6) {
			v.DNS = append(v.DNS, d.String())
		}
		for _, c := range s.Grant.Class {
			v.Class = append(v.Class, ikePrintable(string(c)))
		}
		switch {
		case s.why != "":
			v.State = "ending"
		case s.Up.IsZero() && s.Acct.Last.IsZero():
			v.State = "starting"
		case s.Up.IsZero():
			v.State = "down"
		}
		if !s.Up.IsZero() {
			v.Uptime, v.Idle = int64(now.Sub(s.Up)/time.Second), int64(now.Sub(s.Active)/time.Second)
			if !s.Until.IsZero() {
				v.Left = max(int64(s.Until.Sub(now)/time.Second), 0)
			}
		}
		out.Sessions = append(out.Sessions, v)
	}
	slices.SortFunc(out.Sessions, func(a, b PPPUserStatus) int {
		if c := strings.Compare(a.Kind, b.Kind); c != 0 {
			return c
		}
		if a.Port != b.Port {
			return a.Port - b.Port
		}
		return strings.Compare(a.Device, b.Device)
	})
	for _, n := range sortedKeys(x.plan.Lines) {
		l := x.plan.Lines[n]
		v := PPPLineStatus{Name: l.title(), Kind: l.kind(), Problem: l.Problem, Auth: orEmpty(l.Auth.Methods), Acct: l.Acct, Sessions: count[n]}
		if l.Author != nil {
			v.Author = l.Author.Methods
		}
		out.Lines = append(out.Lines, v)
	}
	out.Failures = append(out.Failures, x.failures...)
	return out
}

func orEmpty(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

func (r *Router) registerPPPAPI(mux *apiMux) {
	mux.HandleFunc("GET /api/ppp/sessions", func(w http.ResponseWriter, _ *http.Request) {
		st := PPPStatus{Lines: []PPPLineStatus{}, Sessions: []PPPUserStatus{}, Failures: []PPPFailure{}}
		if x := r.st.ppp.Load(); x != nil {
			st = x.status()
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(st)
	})
}

// pppShowNode is "show ppp".
func pppShowNode() *cliNode {
	show := func(f func(out io.Writer, st PPPStatus, a []string) error) func(c *cliCtx, a []string) error {
		return func(c *cliCtx, a []string) error {
			var st PPPStatus
			if err := c.get("/api/ppp/sessions", &st); err != nil {
				return err
			}
			return f(c.out, st, a)
		}
	}
	return kw("ppp", "PPP users that aaa method lists admit (PPPoE server and L2TP)",
		kw("all", "Servers, sessions and refused logins").do(show(func(out io.Writer, st PPPStatus, _ []string) error { showPPPAll(out, st); return nil })),
		kw("interface", "One session in detail", param("WORD", "pppN or vtN-SLOT").do(show(func(out io.Writer, st PPPStatus, a []string) error {
			for _, s := range st.Sessions {
				if s.Device == a[0] {
					showPPPUser(out, s)
					return nil
				}
			}
			return fmt.Errorf("%% no session of an AAA user on %s", a[0])
		}))),
		kw("username", "The sessions of a user", param("WORD", "User name").do(show(func(out io.Writer, st PPPStatus, a []string) error {
			n := 0
			for _, s := range st.Sessions {
				if s.User == a[0] {
					showPPPUser(out, s)
					n++
				}
			}
			if n == 0 {
				return fmt.Errorf("%% user %s has no session", a[0])
			}
			return nil
		}))))
}

func showPPPAll(out io.Writer, st PPPStatus) {
	if len(st.Lines) == 0 {
		fmt.Fprintln(out, "No server admits PPP users by aaa method lists")
		return
	}
	for _, l := range st.Lines {
		if l.Problem != "" {
			fmt.Fprintf(out, "%s (%s): nobody is admitted: %s\n", l.Name, l.Kind, l.Problem)
			continue
		}
		fmt.Fprintf(out, "%s (%s): authentication %s; authorization %s; accounting %s; %d session(s)\n", l.Name, l.Kind,
			strings.Join(l.Auth, ", "), orStr(strings.Join(l.Author, ", "), "none"), orStr(l.Acct, "none"), l.Sessions)
	}
	if st.Waiting > 0 {
		fmt.Fprintf(out, "%d login(s) wait for a server\n", st.Waiting)
	}
	if len(st.Sessions) > 0 {
		fmt.Fprintf(out, "\n%-10s %-20s %-15s %-9s %-10s %s\n", "Device", "User", "Address", "State", "Uptime", "Admitted by")
		for _, s := range st.Sessions {
			up := "-"
			if s.Since != "" {
				up = fmtSecs(s.Uptime)
			}
			fmt.Fprintf(out, "%-10s %-20s %-15s %-9s %-10s %s\n", s.Device, s.User, orStr(s.Address, "-"), s.State, up, s.By)
		}
	}
	if len(st.Failures) > 0 {
		fmt.Fprintln(out, "\nRefused logins:")
		for _, f := range st.Failures {
			fmt.Fprintf(out, "  %s %s user %s", f.Time.UTC().Format("2006-01-02 15:04:05Z"), f.Line, f.User)
			if f.From != "" {
				fmt.Fprintf(out, " from %s", f.From)
			}
			fmt.Fprintf(out, ": %s\n", f.Reason)
		}
	}
}

func fmtSecs(n int64) string {
	t := time.Unix(1, 0)
	return fmtAge(t, t.Add(time.Duration(n)*time.Second))
}

func showPPPUser(out io.Writer, s PPPUserStatus) {
	line := func(name, format string, a ...any) {
		if v := fmt.Sprintf(format, a...); v != "" {
			fmt.Fprintf(out, "  %-17s %s\n", name+":", v)
		}
	}
	fmt.Fprintf(out, "%s: user %s, %s", s.Device, s.User, s.State)
	if s.Reason != "" {
		fmt.Fprintf(out, " (%s)", s.Reason)
	}
	fmt.Fprintln(out)
	line("Server", "%s (%s), port %d, pppd %d", s.Line, s.Kind, s.Port, s.PID)
	line("From", "%s", s.Calling)
	line("VRF", "%s", s.VRF)
	line("Admitted by", "%s, %s", s.By, s.Auth)
	line("Address", "%s", s.Address)
	line("IPv6 prefix", "%s", s.Prefix)
	line("Delegated prefix", "%s", s.PD)
	line("Routes", "%s", strings.Join(s.Routes, ", "))
	line("DNS servers", "%s", strings.Join(s.DNS, ", "))
	line("MTU", "%d", s.MTU)
	line("Speed from him", "%s", s.SpeedIn)
	line("Speed to him", "%s", s.SpeedOut)
	line("Speed problem", "%s", s.SpeedProblem)
	line("Speed note", "%s", s.SpeedNote)
	if s.Since != "" {
		line("Up", "%s, idle %s", fmtSecs(s.Uptime), fmtSecs(s.Idle))
	}
	if s.Left > 0 {
		line("Time left", "%s", fmtSecs(s.Left))
	}
	if s.IdleTimeout > 0 {
		line("Idle timeout", "%d s", s.IdleTimeout)
	}
	line("From the user", "%d packets, %d bytes", s.InPackets, s.InBytes)
	line("To the user", "%d packets, %d bytes", s.OutPackets, s.OutBytes)
	if s.AcctID != "" {
		every := "no interim records"
		if s.AcctInterim > 0 {
			every = fmt.Sprintf("a record every %d s", s.AcctInterim)
		}
		line("Accounting", "list %s, session %s, %s", s.AcctList, s.AcctID, every)
	}
	line("Class", "%s", strings.Join(s.Class, ", "))
	line("Ignored", "%s", strings.Join(s.Ignored, ", "))
}
