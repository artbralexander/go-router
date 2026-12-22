package main

// The unit, endpoints, exec and show commands of the alerts (callhome.go).

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"
	"time"
)

func chHostname(c *Config) string {
	if c.Hostname != "" {
		return c.Hostname
	}
	if h, err := os.Hostname(); err == nil && h != "" {
		return h
	}
	return "router"
}

// callHomeUnit runs the engine. It does not depend on its VRF's unit: a delivery opens
// its own socket, and one that fails is tried again.
func (r *Router) callHomeUnit() *unit {
	u := &unit{name: "call-home", class: classUpdate,
		spec: func(c *Config) any {
			if c.CallHome == nil {
				return nil
			}
			return struct {
				K    CallHomeConfig
				Host string
			}{*c.CallHome, c.Hostname}
		},
		start: func(c *Config) error {
			callHome.configure(c.CallHome, chHostname(c), time.Now())
			r.onStop("call-home", func() {
				if r.ctx == nil || r.ctx.Err() == nil { // removed, not a restart of the router
					callHome.configure(nil, "", time.Time{})
				}
			})
			if r.super == nil || r.ctx == nil {
				return nil
			}
			if time.Since(r.started) < 3*time.Minute {
				callHome.note(chPoint{Group: "system", Object: "start", Severity: sevNotice, Text: "The router started, version " + version})
			}
			r.launch("call-home", "call-home", func(ctx context.Context) error { return callHome.run(ctx, newCHCollector(r).read) })
			return nil
		}}
	u.update = func(_, c *Config) error {
		callHome.configure(c.CallHome, chHostname(c), time.Now())
		return nil
	}
	return u
}

// chFHRP is what tells an HSRP group from the VRRP group of the same number.
func chFHRP(protocol string) string {
	if protocol == "" {
		return ""
	}
	return "hsrp/"
}

// vrrpNote reports a transition: a new master, a master that no longer is, a fault.
func (e *chEngine) vrrpNote(s VRRPStatus, was string) {
	if !slices.Contains([]string{"Master", "Active", "Fault"}, s.State) && was != "Master" && was != "Active" {
		return
	}
	p := chPoint{Group: "vrrp", Object: fmt.Sprintf("%s%s/%d/%s", chFHRP(s.Protocol), s.Interface, s.ID, s.Family), Interface: s.Interface, Severity: sevNotice}
	if s.VRF != "default" {
		p.VRF = s.VRF
	}
	p.Text = fmt.Sprintf(orStr(s.Protocol, "VRRP")+" group %d (%s) on %s is now %s, was %s", s.ID, s.Family, s.Interface, s.State, orStr(was, "Init"))
	if s.State == "Fault" {
		p.Severity = sevError
	}
	if s.Reason != "" {
		p.Text += ": " + chClip(s.Reason)
	}
	e.note(p)
}

func registerCallHomeAPI(mux *http.ServeMux) {
	js := func(w http.ResponseWriter, v any) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(v)
	}
	mux.HandleFunc("GET /api/call-home", func(w http.ResponseWriter, _ *http.Request) { js(w, callHome.status()) })
	mux.HandleFunc("GET /api/call-home/history", func(w http.ResponseWriter, _ *http.Request) { js(w, callHome.history()) })
	mux.Handle("POST /api/call-home/test", localOnly(func(w http.ResponseWriter, req *http.Request) {
		res, err := callHome.test(req.Context(), req.URL.Query().Get("profile"), req.URL.Query().Get("message"))
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		js(w, res)
	}))
	mux.Handle("POST /api/call-home/clear", localOnly(func(w http.ResponseWriter, req *http.Request) {
		switch what := req.URL.Query().Get("what"); what {
		case "alerts":
			js(w, map[string]int{"cleared": callHome.forget()})
		case "queue":
			js(w, map[string]int{"cleared": callHome.drop()})
		default:
			http.Error(w, "what=alerts or what=queue", http.StatusBadRequest)
		}
	}))
}

// ---------------------------------------------------------------- commands

func callHomeShowNodes() []*cliNode {
	return []*cliNode{
		kw("call-home", "Alerts by webhook and e-mail: settings, destinations and deliveries",
			kw("alerts", "Problems that are reported or about to be").do(func(c *cliCtx, _ []string) error { return c.showCallHomeAlerts() }),
			kw("history", "Recent alerts and the messages that carried them").do(func(c *cliCtx, _ []string) error { return c.showCallHomeHistory() }),
		).do(func(c *cliCtx, _ []string) error { return c.showCallHome() }),
	}
}

func callHomeExecNodes() []*cliNode {
	run := func(profile, msg string) func(c *cliCtx, a []string) error {
		return func(c *cliCtx, a []string) error {
			q := url.Values{}
			i := 0
			if profile != "" {
				q.Set("profile", a[i])
				i++
			}
			if msg != "" {
				q.Set("message", eemUnquote(a[i]))
			}
			return c.callHomeTest(q)
		}
	}
	return []*cliNode{
		kw("call-home", "Alerts by webhook and e-mail",
			kw("test", "Send a test message now, and show what each destination answers",
				kw("profile", "Only to one profile",
					param("WORD", "Profile name", kw("message", "Text of the message", param("LINE", "Text").do(run("p", "m")))).do(run("p", ""))),
				kw("message", "Text of the message", param("LINE", "Text").do(run("", "m"))),
			).do(run("", ""))),
	}
}

func callHomeClearNode() *cliNode {
	clr := func(what, text string) func(c *cliCtx, _ []string) error {
		return func(c *cliCtx, _ []string) error {
			var res map[string]int
			if err := c.postJSON("/api/call-home/clear?what="+what, "", &res); err != nil {
				return err
			}
			fmt.Fprintf(c.out, text+"\n", res["cleared"])
			return nil
		}
	}
	return kw("call-home", "Alerts",
		kw("alerts", "Stop waiting for lost neighbors and interfaces that will not come back").do(clr("alerts", "%d objects forgotten")),
		kw("queue", "Drop the alerts that wait for delivery").do(clr("queue", "%d alerts dropped")))
}

func (c *cliCtx) callHomeTest(q url.Values) error {
	var res []AlertTestResult
	if err := c.postJSON("/api/call-home/test?"+q.Encode(), "", &res); err != nil {
		return err
	}
	for _, r := range res {
		if r.OK {
			fmt.Fprintf(c.out, "Profile %s, %s %s: sent (%d ms)\n", r.Profile, r.Type, r.Destination, r.Millis)
		} else {
			fmt.Fprintf(c.out, "%% Profile %s, %s %s: failed: %s\n", r.Profile, r.Type, r.Destination, r.Error)
		}
	}
	return nil
}

func chWhen(t time.Time) string {
	if t.IsZero() {
		return "never"
	}
	return t.Local().Format("2006-01-02 15:04:05")
}

func (c *cliCtx) showCallHome() error {
	var st AlertStatus
	if err := c.get("/api/call-home", &st); err != nil {
		return err
	}
	w := c.out
	if !st.Configured {
		fmt.Fprintln(w, "Call-home is not configured.")
		return nil
	}
	fmt.Fprintf(w, "Hold time %d s, group delay %d s, at most %d messages an hour to a destination\n", st.HoldTime, st.GroupDelay, st.RateLimit)
	from := "Sender " + st.Sender
	if st.VRF != "" {
		from += ", vrf " + st.VRF
	}
	if st.Source != "" {
		from += ", source interface " + st.Source
	}
	fmt.Fprintln(w, from)
	for _, m := range st.MailServers {
		fmt.Fprintf(w, "Mail server %s\n", m)
	}
	fmt.Fprintf(w, "%d conditions watched, %d active alerts, messages held back by the rate limit %d\n", st.Watched, len(st.Active), st.RateLimited)
	for _, p := range st.Profiles {
		state := "active"
		if !p.Active {
			state = "not active"
		}
		fmt.Fprintf(w, "\nProfile %s (%s)\n", p.Name, state)
		if len(p.Groups) > 0 {
			fmt.Fprintf(w, "  Alert groups: %s\n", strings.Join(p.Groups, ", "))
		}
		for _, x := range p.Problems {
			fmt.Fprintf(w, "  %% %s\n", x)
		}
		for _, r := range st.Receivers {
			if r.Profile != p.Name {
				continue
			}
			fmt.Fprintf(w, "  %s %s\n", r.Type, r.Destination)
			fmt.Fprintf(w, "    Sent %d messages with %d alerts, last %s; queued %d alerts\n", r.Sent, r.Alerts, chWhen(r.LastSent), r.Queued)
			if r.Failures > 0 {
				fmt.Fprintf(w, "    Failed attempts %d, messages given up %d, alerts dropped %d\n", r.Failures, r.GivenUp, r.Dropped)
				fmt.Fprintf(w, "    Last error %s: %s\n", chWhen(r.LastErrorAt), r.LastError)
			}
			if !r.NextTry.IsZero() {
				fmt.Fprintf(w, "    Next attempt %s\n", chWhen(r.NextTry))
			}
		}
	}
	return nil
}

func (c *cliCtx) showCallHomeAlerts() error {
	var st AlertStatus
	if err := c.get("/api/call-home", &st); err != nil {
		return err
	}
	if len(st.Active) == 0 {
		fmt.Fprintln(c.out, "No active alerts.")
		return nil
	}
	w := c.tab()
	fmt.Fprintln(w, "Since\tState\tSeverity\tGroup\tObject\tCount\tAlert")
	for _, a := range st.Active {
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%d\t%s\n", chWhen(a.Since), a.State, a.Severity, a.Group, a.Object, a.Count, a.Text)
	}
	return w.Flush()
}

func (c *cliCtx) showCallHomeHistory() error {
	var h AlertHistory
	if err := c.get("/api/call-home/history", &h); err != nil {
		return err
	}
	if len(h.Alerts) == 0 && len(h.Deliveries) == 0 {
		fmt.Fprintln(c.out, "No alerts yet.")
		return nil
	}
	w := c.tab()
	fmt.Fprintln(w, "Time\tStatus\tSeverity\tGroup\tAlert")
	for i := len(h.Alerts) - 1; i >= 0; i-- {
		a := h.Alerts[i]
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\n", chWhen(a.Time), a.Status, a.Severity, a.Group, a.Text)
	}
	if err := w.Flush(); err != nil {
		return err
	}
	fmt.Fprintln(c.out, "\nMessages:")
	w = c.tab()
	fmt.Fprintln(w, "First attempt\tDelivered\tProfile\tType\tAlerts\tAttempts\tResult")
	for i := len(h.Deliveries) - 1; i >= 0; i-- {
		d := h.Deliveries[i]
		done := "-"
		if d.Result == "sent" {
			done = chWhen(d.Done)
		}
		res := d.Result
		if d.Error != "" {
			res += ": " + d.Error
		}
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%d\t%d\t%s\n", chWhen(d.Time), done, d.Profile, d.Type, d.Alerts, d.Attempts, res)
	}
	return w.Flush()
}
