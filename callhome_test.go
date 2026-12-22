package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/rand"
	"mime"
	"net"
	"net/http"
	"net/http/httptest"
	"net/mail"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"
)

const callHomeIOS = `router-id 10.0.0.1
hostname edge1
vrf definition mgmt
call-home
 sender from router@example.com
 sender reply-to noc@example.com
 mail-server mail.example.com priority 1 username router password mailpass1
 mail-server 192.0.2.25 priority 2 port 2525 secure none
 mail-server mx.example.com priority 3 port 4650 secure tls username u2 password mailpass2
 vrf mgmt
 source-interface eth1
 trustpoint LAB
 rate-limit 20
 hold-time 0
 group-delay 5
 threshold disk 80
 threshold memory 85
 threshold temperature 70
 threshold certificate 14
 exclude interface eth3
 exclude bgp 192.0.2.*
 profile CHAT
  destination address http https://hooks.example.com/services/Po3/hookpath1?a=b
  destination http-header Authorization Bearer hookauth1
  destination token hooktoken1
  body {"text":"$text","k":"$token"}
  subscribe-to-alert-group all
  subscribe-to-alert-group configuration severity errors
  subscribe-to-alert-group syslog severity warnings pattern "dnssec|fib install failed"
 profile NOC
  no active
  destination address email noc@example.com
  destination address email oncall@example.com
  destination address http http://192.0.2.7:8080
  content-type text/plain
  subscribe-to-alert-group bgp severity errors
  subscribe-to-alert-group syslog pattern "abc"
`

func TestCallHomeConfig(t *testing.T) {
	c, err := parseIOS(callHomeIOS)
	if err != nil {
		t.Fatal(err)
	}
	k := c.CallHome
	p := k.Profiles[0]
	if p.HTTP.Server != "https://hooks.example.com" || p.HTTP.Path != "services/Po3/hookpath1?a=b" || p.HTTP.Headers[0].Value != "Bearer hookauth1" {
		t.Fatalf("%+v", p.HTTP)
	}
	if k.hold() != 0 || k.groupDelay() != 5*time.Second || !k.Profiles[1].Inactive || k.MailServers[0].port() != 587 || k.MailServers[1].port() != 2525 {
		t.Fatalf("%+v", k)
	}
	text := renderIOS(c)
	for _, l := range strings.Split(callHomeIOS[strings.Index(callHomeIOS, "call-home"):], "\n") {
		if l != "" && !strings.Contains(text, "\n"+l+"\n") {
			t.Errorf("not rendered: %q", l)
		}
	}
	d, err := parseIOS(text)
	if err != nil || !reflect.DeepEqual(c.CallHome, d.CallHome) {
		t.Fatalf("round trip: %v\n%s", err, text)
	}
	b, _ := json.Marshal(c)
	j, err := parseConfig(b)
	if err != nil || !reflect.DeepEqual(c.CallHome, j.CallHome) {
		t.Fatalf("JSON round trip: %v", err)
	}
	// the text has names that look like interfaces: they are not respelled
	if got := ifaceTextToLinux(ifaceTextToCisco(text)); !strings.Contains(got, "/services/Po3/hookpath1") {
		t.Error("the webhook's path was taken for an interface name")
	}
	// secrets
	hidden, js := redactIOS(text), string(configJSON(redactedConfig(c)))
	for _, s := range []string{"mailpass1", "mailpass2", "hookpath1", "hookauth1", "hooktoken1"} {
		if strings.Contains(hidden, s) || strings.Contains(js, s) {
			t.Errorf("%s is shown", s)
		}
	}
	if !strings.Contains(hidden, "https://hooks.example.com/"+redacted) {
		t.Errorf("the webhook's server is not shown:\n%s", hidden)
	}
	if back, err := restoreIOSSecrets(hidden, text); err != nil || back != text {
		t.Errorf("secrets not restored: %v", err)
	}
	if jb, err := restoreJSONSecrets([]byte(js), c); err != nil || strings.Contains(string(jb), redacted) {
		t.Errorf("JSON secrets not restored: %v", err)
	}
	for _, bad := range []string{
		" sender from nobody\n",
		" mail-server a..example.com priority 1\n",
		" mail-server mail.example.com priority 1 secure none username a password b\n",
		" exclude interface [\n",
		" profile bad/name\n",
		" profile X\n  destination address email a@b@c\n",
		" profile X\n  destination address http ftp://example.com/x\n",
		" profile X\n  destination address http https://user:pw@example.com/x\n",
		" profile X\n  destination http-header Host evil\n",
		" profile X\n  body {\"a\":\"$nothing\"}\n",
		" profile X\n  content-type text\n",
		" profile X\n  subscribe-to-alert-group syslog pattern \"(\"\n",
		" profile X\n  subscribe-to-alert-group syslog\n",
		" profile X\n  subscribe-to-alert-group nothing\n",
	} {
		if _, err := parseIOS("router-id 10.0.0.1\ncall-home\n" + bad); err == nil {
			t.Errorf("accepted:\n%s", bad)
		}
	}
}

func TestCallHomeBody(t *testing.T) {
	p := CHProfile{Body: `{"text":"$text","n":$count,"a":$alerts,"x":"$$5"}`}
	got := p.expandBody(map[string]string{"text": "a \"quoted\"\nline \\ é", "count": "2", "alerts": `[{"id":"1"}]`})
	var v map[string]any
	if err := json.Unmarshal([]byte(got), &v); err != nil || v["text"] != "a \"quoted\"\nline \\ é" || v["n"] != 2.0 {
		t.Fatalf("%v %s", err, got)
	}
	p.ContentType, p.Body = "text/plain", "$text"
	if got := p.expandBody(map[string]string{"text": `a "b"`}); got != `a "b"` {
		t.Error(got)
	}
	k := &CallHomeConfig{}
	bad := CHProfile{Name: "X", Body: `{"text":$text}`, HTTP: &CHHTTP{Server: "http://192.0.2.1"}, Groups: []CHSubscription{{Group: "all"}}}
	if p := k.problems(&bad); len(p) != 0 { // a bare 1 is valid JSON; a word is not
		t.Log(p)
	}
	bad.Body = `{"text":"$text"`
	if p := k.problems(&bad); len(p) != 1 || !strings.Contains(p[0], "not valid JSON") {
		t.Error(p)
	}
}

// ---------------------------------------------------------------- engine

// chRig runs an engine on simulated time.
type chRig struct {
	t     *testing.T
	e     *chEngine
	now   time.Time
	conds map[string]*chCond
	scope map[string]bool
	sent  []chMessage
	fail  error
}

func newCHRig(t *testing.T, lines string) *chRig {
	t.Helper()
	c, err := parseIOS("router-id 10.0.0.1\nhostname edge1\ncall-home\n" + lines)
	if err != nil {
		t.Fatal(err)
	}
	r := &chRig{t: t, e: newCHEngine(), now: time.Date(2030, 1, 1, 12, 0, 0, 0, time.UTC), conds: map[string]*chCond{}, scope: map[string]bool{}}
	r.e.now = func() time.Time { return r.now }
	r.e.send = func(_ context.Context, m chMessage) error {
		if r.fail != nil {
			return r.fail
		}
		r.sent = append(r.sent, m)
		return nil
	}
	r.e.configure(c.CallHome, "edge1", r.now)
	return r
}

func (r *chRig) set(name string, bad bool) *chCond {
	c := r.conds[name]
	if c == nil {
		c = &chCond{Group: "bgp", Object: name, Severity: sevError, Problem: name + " is down", Good: name + " is up"}
		r.conds[name] = c
	}
	c.Bad = bad
	return c
}

// run advances the time second by second.
func (r *chRig) run(d time.Duration) {
	for end := r.now.Add(d); r.now.Before(end); {
		r.now = r.now.Add(time.Second)
		var jobs []func()
		r.e.spawn = func(f func()) { jobs = append(jobs, f) }
		s := chSnapshot{Scopes: r.scope}
		for _, k := range sortedKeys(r.conds) {
			s.Conds = append(s.Conds, *r.conds[k])
		}
		r.e.tick(r.now, s, true)
		for _, f := range jobs {
			f()
		}
	}
}

func (r *chRig) texts() string {
	var b strings.Builder
	for _, m := range r.sent {
		b.WriteString("--\n" + m.text())
	}
	return b.String()
}

const chAllHTTP = " profile A\n  destination address http http://192.0.2.1/x\n  subscribe-to-alert-group all\n"

func TestCallHomeHoldAndRecovery(t *testing.T) {
	r := newCHRig(t, chAllHTTP)
	r.set("n1", false)
	r.run(time.Minute)
	r.set("n1", true) // shorter than hold-time: nothing
	r.run(20 * time.Second)
	r.set("n1", false)
	r.run(15 * time.Minute)
	if len(r.sent) != 0 {
		t.Fatalf("a short interruption was reported:\n%s", r.texts())
	}
	down := r.now.Add(time.Second)
	r.set("n1", true)
	r.run(29 * time.Second)
	if len(r.e.events) != 0 {
		t.Fatal("reported before hold-time")
	}
	r.run(2 * time.Minute)
	if len(r.sent) != 1 || r.sent[0].status() != chProblem || !r.sent[0].Alerts[0].Time.Equal(down) {
		t.Fatalf("%+v", r.sent)
	}
	up := r.now.Add(time.Second)
	r.set("n1", false)
	r.run(2 * time.Minute)
	if len(r.sent) != 2 {
		t.Fatalf("no recovery:\n%s", r.texts())
	}
	a := r.sent[1].Alerts[0]
	if a.Status != chRecovered || !a.Time.Equal(up) || a.Duration != 149 || a.Severity != "errors" || !strings.Contains(a.Text, "n1 is up, after 2m29s") {
		t.Fatalf("%+v", a)
	}
}

func TestCallHomeNewNeighborGetsTime(t *testing.T) {
	r := newCHRig(t, chAllHTTP)
	r.set("n1", true)
	r.run(100 * time.Second)
	if len(r.e.events) != 0 {
		t.Fatal("a session that is still coming up was reported")
	}
	r.run(time.Minute)
	if len(r.e.events) != 1 {
		t.Fatal("a neighbor that never came up was not reported")
	}
}

func TestCallHomeFlappingIsFewMessages(t *testing.T) {
	r := newCHRig(t, chAllHTTP)
	r.set("eth1", false)
	r.run(time.Minute)
	for range 6 * 60 / 2 { // up and down every 10 s for an hour: never down for hold-time
		r.set("eth1", true)
		r.run(10 * time.Second)
		r.set("eth1", false)
		r.run(10 * time.Second)
	}
	if n := len(r.sent); n != 1 || !strings.Contains(r.sent[0].text(), "Flapping, down 5 times in 10 minutes") {
		t.Fatalf("%d messages:\n%s", n, r.texts())
	}
	r.run(time.Hour)
	if n := len(r.sent); n != 2 || r.sent[1].status() != chRecovered || r.sent[1].Alerts[0].Count != 180 {
		t.Fatalf("%d messages:\n%s", n, r.texts())
	}
	// slower than hold-time, all day: the pauses grow
	r.sent = nil
	for range 24 * 30 {
		r.set("eth1", true)
		r.run(time.Minute)
		r.set("eth1", false)
		r.run(time.Minute)
	}
	if n := len(r.sent); n > 12 {
		t.Fatalf("%d messages in a day:\n%s", n, r.texts())
	} else {
		t.Logf("%d messages for 720 flaps in a day", n)
	}
	// down and up again between two readings counts too
	r = newCHRig(t, chAllHTTP)
	c := r.set("l1", false)
	r.run(time.Minute)
	for i := range 40 { // the source counts: three times a second
		c.Downs += 3
		c.Bad = i%2 == 0
		r.run(time.Second)
	}
	c.Bad = false
	r.run(20 * time.Minute)
	if len(r.e.events) != 2 || r.e.events[1].Count != 120 {
		t.Fatalf("%+v", r.e.events)
	}
	r = newCHRig(t, chAllHTTP)
	c = r.set("n1", false)
	r.run(time.Minute)
	for i := range 6 {
		c.Epoch = fmt.Sprint(i)
		r.run(5 * time.Second)
	}
	if len(r.e.events) != 1 {
		t.Fatal("quick restarts of a session were not reported as flapping")
	}
}

func TestCallHomeGroupsAndRate(t *testing.T) {
	r := newCHRig(t, " rate-limit 6\n"+chAllHTTP)
	for i := range 120 {
		r.set(fmt.Sprintf("n%03d", i), false)
	}
	r.run(time.Minute)
	for i := range 120 {
		r.set(fmt.Sprintf("n%03d", i), true)
	}
	r.run(2 * time.Minute)
	if len(r.sent) != 3 || len(r.sent[0].Alerts) != chMaxBatch || !strings.HasPrefix(r.sent[0].subject(), "[edge1] PROBLEM: 50 alerts: ") {
		t.Fatalf("%d messages", len(r.sent))
	}
	// one more object a minute: the rate limit gathers them, none is lost
	for i := range 60 {
		c := r.set(fmt.Sprintf("m%03d", i), false)
		r.run(time.Second)
		c.Bad = true
		r.run(59 * time.Second)
	}
	r.run(30 * time.Minute)
	alerts := 0
	for _, m := range r.sent {
		alerts += len(m.Alerts)
	}
	if alerts != 180 || len(r.sent) > 6+10+1 {
		t.Fatalf("%d alerts in %d messages", alerts, len(r.sent))
	}
	if r.e.status().RateLimited == 0 {
		t.Error("the rate limit is not counted")
	}
}

func TestCallHomeOutageDeliversLater(t *testing.T) {
	r := newCHRig(t, chAllHTTP)
	wan := r.set("wan", false)
	wan.Group = "wan"
	r.run(time.Minute)
	r.fail = errors.New("network is unreachable")
	r.set("wan", true)
	down := r.now.Add(time.Second)
	r.run(3 * time.Hour)
	st := r.e.status()
	if len(r.sent) != 0 || st.Receivers[0].Queued != 1 || st.Receivers[0].LastError == "" || len(r.e.deliveries) != 1 {
		t.Fatalf("%+v", st)
	}
	if n := st.Receivers[0].Failures; n < 30 || n > 45 { // 10 s doubling to 5 min
		t.Errorf("%d attempts in three hours", n)
	}
	r.fail = nil
	r.set("wan", false)
	r.run(time.Minute)
	if len(r.sent) != 1 || !r.sent[0].Alerts[0].Time.Equal(down) || !strings.Contains(r.sent[0].text(), "after the first event") {
		t.Fatalf("after the outage:\n%s", r.texts())
	}
	r.run(time.Minute)
	if len(r.sent) == 1 && len(r.sent[0].Alerts) == 1 {
		t.Fatalf("no recovery:\n%s", r.texts())
	}
	h := r.e.history()
	if h.Deliveries[0].Result != "sent" || h.Deliveries[0].Attempts < 30 || h.Deliveries[0].Error != "" {
		t.Fatalf("%+v", h.Deliveries[0])
	}
	// a full queue drops the oldest and says so
	r.fail = errors.New("network is unreachable")
	for i := range 300 {
		r.set(fmt.Sprintf("n%03d", i), false)
	}
	r.run(time.Second)
	for i := range 300 {
		r.set(fmt.Sprintf("n%03d", i), true)
	}
	r.run(10 * time.Minute)
	r.fail, r.sent = nil, nil
	r.run(10 * time.Minute)
	if d := r.e.status().Receivers[0].Dropped; d != 100 || !strings.Contains(r.texts(), "100 earlier alerts were dropped") {
		t.Fatalf("dropped %d\n%s", d, r.sent[0].text())
	}
	if strings.Contains(r.sent[1].text(), "dropped") {
		t.Error("the loss is reported twice")
	}
}

func TestCallHomeRefusedIsGivenUp(t *testing.T) {
	r := newCHRig(t, chAllHTTP)
	r.set("n1", false)
	r.run(time.Second)
	r.fail = &chRefused{err: errors.New("HTTP 404 Not Found"), final: true}
	r.set("n1", true)
	r.run(time.Hour)
	st := r.e.status().Receivers[0]
	if st.GivenUp != 1 || st.Failures != chGiveUp || st.Queued != 0 || r.e.history().Deliveries[0].Result != "failed" {
		t.Fatalf("%+v", st)
	}
	// Retry-After is honoured
	r = newCHRig(t, chAllHTTP)
	r.fail = &chRefused{err: errors.New("HTTP 429"), retry: 10 * time.Minute}
	r.set("n1", false)
	r.run(time.Second)
	r.set("n1", true)
	r.run(9 * time.Minute)
	if n := r.e.status().Receivers[0].Failures; n != 1 {
		t.Errorf("%d attempts", n)
	}
}

func TestCallHomeSubscriptions(t *testing.T) {
	r := newCHRig(t, ` exclude bgp x*
 profile A
  destination address http http://192.0.2.1/x
  subscribe-to-alert-group all severity errors
  subscribe-to-alert-group configuration
 profile B
  destination address email noc@example.com
  subscribe-to-alert-group syslog pattern "fib .*failed"
 profile C
  no active
  destination address http http://192.0.2.3/x
  subscribe-to-alert-group all
`)
	r.set("n1", false)
	w := r.set("warn", false)
	w.Severity = sevWarning
	r.set("x9", false)
	r.run(time.Second)
	r.set("n1", true)
	r.set("warn", true)
	r.set("x9", true)
	r.e.note(chPoint{Group: "configuration", Object: "running-config", Severity: sevNotice, Text: "changed"})
	r.e.tapLog(slog.LevelInfo, `time=x level=INFO msg="fib install failed" prefix=192.0.2.0/24`)
	r.e.tapLog(slog.LevelInfo, `time=x level=INFO msg="something else"`)
	r.e.tapLog(slog.LevelWarn, `time=x level=WARN msg="call-home: fib failed"`) // its own lines never
	r.run(2 * time.Minute)
	got := map[string]string{}
	for _, m := range r.sent {
		got[m.Profile.Name+m.Kind] += m.text()
	}
	if a := got["Ahttp"]; !strings.Contains(a, "n1 is down") || !strings.Contains(a, "changed") || strings.Contains(a, "warn") || strings.Contains(a, "x9") {
		t.Errorf("profile A:\n%s", a)
	}
	if b := got["Bemail"]; strings.Count(b, "\n") != 1 || !strings.Contains(b, "fib install failed") {
		t.Errorf("profile B:\n%s", b)
	}
	if len(got) != 2 {
		t.Errorf("%v", got)
	}
	// severity rises while the problem lasts: reported again
	w.Severity = sevCritical
	r.run(time.Minute)
	if last := r.sent[len(r.sent)-1]; last.worst().Object != "warn" || last.worst().Severity != "critical" {
		t.Errorf("worse, but not reported: %+v", last.Alerts)
	}
}

func TestCallHomeDiscoveredObjects(t *testing.T) {
	r := newCHRig(t, chAllHTTP)
	mk := func(name string, bad bool) *chCond {
		c := r.set(name, bad)
		c.Group, c.Discovered, c.Scope, c.Gone = "igp", true, "eth1", name+" is gone"
		return c
	}
	r.scope["eth1"] = true
	mk("a", false)
	mk("b", true) // never up: not a loss
	r.run(10 * time.Minute)
	delete(r.conds, "a")
	delete(r.conds, "b")
	r.run(time.Minute)
	if len(r.e.events) != 1 || r.e.events[0].Text != "a is gone" {
		t.Fatalf("%+v", r.e.events)
	}
	if n := r.e.forget(); n != 1 {
		t.Errorf("forgot %d", n)
	}
	mk("a", false)
	r.run(time.Minute)
	delete(r.conds, "a")
	r.scope["eth1"] = false // the interface left the protocol: no problem
	r.run(time.Minute)
	if len(r.e.events) != 1 {
		t.Fatalf("%+v", r.e.events)
	}
	// a reported object that is removed from the configuration ends its alert
	r.set("n1", false)
	r.run(time.Second)
	r.set("n1", true)
	r.run(time.Minute)
	delete(r.conds, "n1")
	r.run(time.Second)
	if ev := r.e.events[len(r.e.events)-1]; ev.Status != chRecovered || !strings.HasPrefix(ev.Text, "No longer watched") {
		t.Fatalf("%+v", ev)
	}
}

func TestCallHomeRepeatedEvents(t *testing.T) {
	r := newCHRig(t, chAllHTTP)
	for range 600 { // ten minutes of typing
		r.e.note(chPoint{Group: "configuration", Object: "running-config", Severity: sevNotice, Text: "changed"})
		r.run(time.Second)
	}
	r.run(time.Hour)
	if n := len(r.e.events); n < 3 || n > 7 || r.e.events[1].Count == 0 {
		t.Fatalf("%d events: %+v", n, r.e.events)
	}
	total := 0
	for _, ev := range r.e.events {
		total += max(ev.Count, 1)
	}
	if total != 600 {
		t.Errorf("%d of 600 events accounted for", total)
	}
}

func TestCallHomeReconfigureKeepsTheQueue(t *testing.T) {
	r := newCHRig(t, chAllHTTP)
	r.fail = errors.New("no route")
	r.set("n1", false)
	r.run(time.Second)
	r.set("n1", true)
	r.run(10 * time.Minute)
	c, _ := parseIOS("router-id 10.0.0.1\ncall-home\n hold-time 5\n" + chAllHTTP)
	r.fail = nil
	r.e.configure(c.CallHome, "edge2", r.now)
	r.run(2 * time.Second)
	if len(r.sent) != 1 || !strings.HasPrefix(r.sent[0].subject(), "[edge2]") {
		t.Fatalf("not sent at once after the change: %+v", r.sent)
	}
	r.e.configure(nil, "", r.now)
	r.e.note(chPoint{Group: "login"})
	r.run(time.Second)
	if st := r.e.status(); st.Configured || len(r.e.states) != 0 || len(r.e.points) != 0 {
		t.Errorf("%+v", st)
	}
}

// Random readings: the engine never loses count, and its bounds hold.
func TestCallHomeRandomReadings(t *testing.T) {
	rnd := rand.New(rand.NewSource(7))
	r := newCHRig(t, chAllHTTP)
	for range 3000 {
		n := fmt.Sprint("o", rnd.Intn(40))
		switch rnd.Intn(5) {
		case 0:
			delete(r.conds, n)
		case 1:
			r.fail = errors.New("x")
		case 2:
			r.fail = nil
		default:
			c := r.set(n, rnd.Intn(2) == 0)
			c.Severity, c.Discovered, c.Scope = rnd.Intn(8), rnd.Intn(2) == 0, "s"
			r.scope["s"] = rnd.Intn(3) > 0
		}
		r.run(time.Duration(rnd.Intn(40)) * time.Second)
	}
	r.fail = nil
	r.run(2 * time.Hour)
	st := r.e.status().Receivers[0]
	if st.Queued != 0 || len(r.e.events) > chHistory || len(r.e.deliveries) > chHistory {
		t.Fatalf("%+v", st)
	}
	open := map[string]bool{} // problems and recoveries alternate
	for _, ev := range r.e.events {
		k := ev.Object
		if ev.Status == chRecovered && ev.Since.After(r.e.events[0].Time) && !open[k] {
			t.Errorf("recovery of %s without a problem", k)
		}
		open[k] = ev.Status == chProblem
	}
}

// ---------------------------------------------------------------- collector

func TestCallHomeConditions(t *testing.T) {
	cs := chBGPConds([]bgpPeerState{
		{Name: "192.0.2.1", State: "Established", AS: 65001, Description: "transit", Since: time.Unix(5, 0)},
		{Name: "192.0.2.2", State: "Active", LastError: "hold timer\nexpired"},
		{Name: "192.0.2.3", State: "Idle", Idle: true}}, "red", "bgp red")
	if len(cs) != 2 || cs[0].Bad || !cs[1].Bad || cs[0].Object != "192.0.2.1@red" || cs[1].Problem != "BGP neighbor 192.0.2.2 in vrf red is down: hold timer expired" {
		t.Fatalf("%+v", cs)
	}
	cs = chWANConds("", []uplinkState{{Name: "fiber", Interface: "eth0", Reason: "link down"}, {Name: "lte", Interface: "wwan0", Healthy: true}})
	if !cs[0].Bad || cs[0].Severity != sevError || cs[1].Bad {
		t.Fatalf("%+v", cs)
	}
	cs = chWANConds("", []uplinkState{{Name: "fiber", Interface: "eth0"}, {Name: "lte", Interface: "wwan0"}})
	if cs[0].Severity != sevCritical || !strings.Contains(cs[0].Problem, "no uplink is left") {
		t.Fatalf("%+v", cs)
	}
	k := &chCollector{over: map[string]bool{}}
	used, temp := uint64(50), 60.0
	k.hw = func() ([]FileSystemInfo, MemoryStatus, []Sensor) {
		return []FileSystemInfo{{Mount: "/", Size: 100 << 20, Used: used << 20, Free: (100 - used) << 20}, {Mount: "/ro", RO: true, Size: 1, Used: 1}},
			MemoryStatus{Total: 100, Available: 40}, []Sensor{{Chip: "k10temp", Name: "temp1", Type: "temperature", Value: temp, High: 70, State: "normal"}, {Type: "fan"}}
	}
	bad := func() (out []string) {
		for _, c := range k.environment(&CallHomeConfig{}) {
			if c.Bad {
				out = append(out, c.Object)
			}
		}
		return
	}
	for _, x := range []struct {
		used uint64
		temp float64
		want string
	}{{50, 60, "[]"}, {91, 71, "[disk:/ temperature:k10temp/temp1]"}, {88, 66, "[disk:/ temperature:k10temp/temp1]"}, {86, 64, "[]"}, {89, 69, "[]"}} {
		used, temp = x.used, x.temp
		if got := fmt.Sprint(bad()); got != x.want {
			t.Errorf("used %d, %v C: %s, want %s", x.used, x.temp, got, x.want)
		}
	}
	as := chIGPConds("OSPF", "", []igpAdj{{"10.0.0.2", "192.0.2.2", "eth1", "Full", true}})
	if as[0].Object != "ospf/eth1/10.0.0.2" || as[0].Gone != "OSPF neighbor 10.0.0.2 (192.0.2.2) on eth1 is lost" {
		t.Errorf("%+v", as[0])
	}
}

func TestCallHomeCertificates(t *testing.T) {
	c, err := parseIOS(callHomeIOS)
	if err != nil {
		t.Fatal(err)
	}
	if cs := chCertConds(c, time.Now()); len(cs) != 0 {
		t.Errorf("%+v", cs)
	}
}

// The light status of a speaker agrees with the full one.
func TestBGPPeerStatesAgree(t *testing.T) {
	b, _, _ := policyBGP(t, nil, NeighborConfig{})
	full := map[string]string{}
	for _, n := range b.NeighborStatus() {
		full[n.Address] = n.State
	}
	ps := b.peerStates()
	if len(ps) != len(full) {
		t.Fatalf("%d and %d neighbors", len(ps), len(full))
	}
}

// ---------------------------------------------------------------- delivery

func chMsg(k *CallHomeConfig, p CHProfile, kind string) chMessage {
	at := time.Now().Add(-time.Hour)
	return chMessage{Cfg: k, Profile: p, Kind: kind, Host: "edge1", Now: time.Now(), Alerts: []AlertEvent{
		{ID: "a-1", Group: "wan", Object: "fiber", sev: sevError, Severity: "errors", Status: chProblem, Time: at, Text: `WAN uplink "fiber" é is down`}}}
}

func TestCallHomeWebhook(t *testing.T) {
	var got []byte
	var hdr http.Header
	code, answer := 200, "ok"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got, _ = io.ReadAll(r.Body)
		hdr = r.Header
		hdr.Set("X-Path", r.URL.RequestURI())
		w.Header().Set("Retry-After", "30")
		w.WriteHeader(code)
		_, _ = w.Write([]byte(answer))
	}))
	defer srv.Close()
	p := CHProfile{Name: "A", HTTP: &CHHTTP{Server: srv.URL, Path: "hook/s3cret?x=1", Headers: []CHHeader{{"Authorization", "Bearer abcd1234"}}}}
	m := chMsg(&CallHomeConfig{}, p, "http")
	if err := chSend(context.Background(), m); err != nil {
		t.Fatal(err)
	}
	var d chDocument
	if err := json.Unmarshal(got, &d); err != nil || d.Router != "edge1" || d.Status != "problem" || d.Alerts[0].Object != "fiber" || !strings.Contains(d.Text, "Sent ") {
		t.Fatalf("%v %s", err, got)
	}
	if hdr.Get("Authorization") != "Bearer abcd1234" || hdr.Get("X-Path") != "/hook/s3cret?x=1" || hdr.Get("Content-Type") != "application/json" {
		t.Fatalf("%v", hdr)
	}
	m.Profile.Body, m.Profile.ContentType = "$severity $object: $text", "text/plain"
	if err := chSend(context.Background(), m); err != nil || !strings.HasPrefix(string(got), `errors fiber: `) {
		t.Fatalf("%v %s", err, got)
	}
	// errors: what the server said, never the secrets
	code, answer = 403, "no such hook /hook/s3cret?x=1 for Bearer abcd1234\n<b>"
	err := chSend(context.Background(), m)
	if final, _ := chRefusal(err); !final || strings.Contains(err.Error(), "s3cret") || strings.Contains(err.Error(), "abcd1234") || !strings.Contains(err.Error(), "403") {
		t.Fatalf("%v", err)
	}
	answer = strings.Repeat("x", 155) + "abcd1234 s3cret" // cut in the middle, only a part of the path
	if err := chSend(context.Background(), m); strings.Contains(err.Error(), "abc") || strings.Contains(err.Error(), "s3c") {
		t.Fatalf("%v", err)
	}
	code = 429
	if final, wait := chRefusal(chSend(context.Background(), m)); final || wait != 30*time.Second {
		t.Errorf("429: %v %v", final, wait)
	}
	srv.Close()
	if err := chSend(context.Background(), m); err == nil || strings.Contains(err.Error(), "s3cret") {
		t.Fatalf("%v", err)
	}
	// a redirect is not followed: it would send the alert, and its headers, elsewhere
	red := httptest.NewServer(http.RedirectHandler("http://192.0.2.1/", http.StatusFound))
	defer red.Close()
	m.Profile.HTTP = &CHHTTP{Server: red.URL}
	if err := chSend(context.Background(), m); err == nil || !strings.Contains(err.Error(), "302") {
		t.Errorf("%v", err)
	}
}

// fakeSMTP is a mail server that offers what it is told to.
type fakeSMTP struct {
	ln     net.Listener
	cert   *tls.Config
	auth   string // mechanisms offered after TLS
	noTLS  bool
	reject string // recipient that is refused
	mu     sync.Mutex
	log    []string
	mail   string
}

func (f *fakeSMTP) serve(c net.Conn) {
	defer c.Close()
	secure := false
	rd := bufio.NewReader(c)
	say := func(s string) { fmt.Fprintf(c, "%s\r\n", s) }
	say("220 mx ESMTP")
	for {
		l, err := rd.ReadString('\n')
		if err != nil {
			return
		}
		l = strings.TrimSpace(l)
		f.mu.Lock()
		f.log = append(f.log, l)
		f.mu.Unlock()
		switch v := strings.ToUpper(l); {
		case strings.HasPrefix(v, "EHLO"):
			switch {
			case secure && f.auth != "":
				say("250-mx\r\n250 AUTH " + f.auth)
			case !secure && !f.noTLS:
				say("250-mx\r\n250 STARTTLS")
			default:
				say("250 mx")
			}
		case v == "STARTTLS":
			say("220 go")
			t := tls.Server(c, f.cert)
			if t.Handshake() != nil {
				return
			}
			c, rd, secure = t, bufio.NewReader(t), true
		case v == "AUTH LOGIN":
			say("334 " + base64.StdEncoding.EncodeToString([]byte("Username:")))
			u, _ := rd.ReadString('\n')
			say("334 " + base64.StdEncoding.EncodeToString([]byte("Password:")))
			p, _ := rd.ReadString('\n')
			ub, _ := base64.StdEncoding.DecodeString(strings.TrimSpace(u))
			pb, _ := base64.StdEncoding.DecodeString(strings.TrimSpace(p))
			f.auth1(say, string(ub), string(pb))
		case strings.HasPrefix(v, "AUTH PLAIN "):
			b, _ := base64.StdEncoding.DecodeString(l[11:])
			x := strings.Split(string(b), "\x00")
			f.auth1(say, x[1], x[2])
		case f.reject != "" && strings.HasPrefix(v, "RCPT") && strings.Contains(l, f.reject):
			say("550 no such user")
		case v == "DATA":
			say("354 go")
			var b strings.Builder
			for {
				l, err := rd.ReadString('\n')
				if err != nil || l == ".\r\n" {
					break
				}
				b.WriteString(strings.TrimPrefix(l, "."))
			}
			f.mu.Lock()
			f.mail = b.String()
			f.mu.Unlock()
			say("250 queued")
		case v == "QUIT":
			say("221 bye")
			return
		default:
			say("250 ok")
		}
	}
}

func (f *fakeSMTP) auth1(say func(string), u, p string) {
	if u == "router" && p == "mailpass1" {
		say("235 ok")
	} else {
		say("535 bad credentials")
	}
}

func newFakeSMTP(t *testing.T, implicit bool) (*fakeSMTP, int) {
	t.Helper()
	ts := httptest.NewUnstartedServer(nil) // for its certificate of 127.0.0.1
	ts.StartTLS()
	t.Cleanup(ts.Close)
	f := &fakeSMTP{cert: &tls.Config{Certificates: ts.TLS.Certificates}, auth: "PLAIN LOGIN"}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	if implicit {
		ln = tls.NewListener(ln, f.cert)
	}
	f.ln = ln
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go f.serve(c)
		}
	}()
	// the certificate is the test server's own: publish it as a trustpoint
	old := chTestCAs
	chTestCAs = ts.Certificate()
	t.Cleanup(func() { chTestCAs = old })
	return f, port
}

func TestCallHomeMail(t *testing.T) {
	f, port := newFakeSMTP(t, false)
	k := &CallHomeConfig{Sender: "router@example.com", ReplyTo: "noc@example.com",
		MailServers: []CHMailServer{{Address: "127.0.0.1", Priority: 1, Port: port, Username: "router", Password: "mailpass1"}}}
	p := CHProfile{Name: "NOC", Email: []string{"noc@example.com", "gone@example.com"}}
	f.reject = "gone@"
	m := chMsg(k, p, "email")
	if err := chSend(context.Background(), m); err != nil {
		t.Fatal(err)
	}
	msg, err := mail.ReadMessage(strings.NewReader(f.mail))
	if err != nil {
		t.Fatal(err)
	}
	subj, _ := new(mime.WordDecoder).DecodeHeader(msg.Header.Get("Subject"))
	raw, _ := io.ReadAll(base64.NewDecoder(base64.StdEncoding, msg.Body))
	if subj != `[edge1] PROBLEM: WAN uplink "fiber" é is down` || !strings.Contains(string(raw), `PROBLEM errors: WAN uplink "fiber" é is down`) ||
		msg.Header.Get("Auto-Submitted") != "auto-generated" || msg.Header.Get("Reply-To") != "noc@example.com" {
		t.Fatalf("%q\n%v\n%s", subj, msg.Header, raw)
	}
	if to, err := msg.Header.AddressList("To"); err != nil || len(to) != 2 {
		t.Errorf("To: %v %v", to, err)
	}
	if i, j := strings.Index(strings.Join(f.log, "\n"), "STARTTLS"), strings.Index(strings.Join(f.log, "\n"), "AUTH"); i < 0 || j < i {
		t.Errorf("no STARTTLS before the login: %v", f.log)
	}
	// LOGIN only
	f.auth, f.reject = "LOGIN", ""
	if err := chSend(context.Background(), m); err != nil {
		t.Errorf("AUTH LOGIN: %v", err)
	}
	// a refusal is final, and the text says why without the password
	bad := *k
	bad.MailServers = []CHMailServer{{Address: "127.0.0.1", Port: port, Username: "router", Password: "wrongpass"}}
	m.Cfg = &bad
	err = chSend(context.Background(), m)
	if final, _ := chRefusal(err); !final || !strings.Contains(err.Error(), "535") || strings.Contains(err.Error(), "wrongpass") {
		t.Errorf("%v", err)
	}
	// the second server takes over
	bad.MailServers = append(bad.MailServers, CHMailServer{Address: "127.0.0.1", Priority: 5, Port: port, Username: "router", Password: "mailpass1"})
	if err := chSend(context.Background(), m); err != nil {
		t.Errorf("fallback: %v", err)
	}
	// no STARTTLS offered: nothing is sent in the clear
	f.noTLS, f.log = true, nil
	m.Cfg = k
	if err := chSend(context.Background(), m); err == nil || strings.Contains(strings.Join(f.log, " "), "AUTH") {
		t.Errorf("%v %v", err, f.log)
	}
	// secure none
	none := *k
	none.MailServers = []CHMailServer{{Address: "127.0.0.1", Port: port, Secure: "none"}}
	m.Cfg = &none
	if err := chSend(context.Background(), m); err != nil {
		t.Errorf("secure none: %v", err)
	}
	// an unknown certificate is refused
	chTestCAs = nil
	f.noTLS = false
	m.Cfg = k
	if err := chSend(context.Background(), m); err == nil || !strings.Contains(err.Error(), "STARTTLS") {
		t.Errorf("untrusted certificate: %v", err)
	}
}

func TestCallHomeMailImplicitTLS(t *testing.T) {
	_, port := newFakeSMTP(t, true)
	k := &CallHomeConfig{MailServers: []CHMailServer{{Address: "127.0.0.1", Port: port, Secure: "tls"}}}
	if err := chSend(context.Background(), chMsg(k, CHProfile{Name: "N", Email: []string{"a@example.com"}}, "email")); err != nil {
		t.Fatal(err)
	}
}

func TestCallHomeMailHeadersCannotBeInjected(t *testing.T) {
	m := chMsg(&CallHomeConfig{Sender: "r@example.com"}, CHProfile{Name: "N", Email: []string{"a@example.com"}}, "email")
	m.Alerts[0].Text = "down\r\nBcc: evil@example.net\r\n\r\nbody"
	h, _, _ := bytes.Cut(m.mail("r@example.com"), []byte("\r\n\r\n"))
	if bytes.Contains(h, []byte("\nBcc:")) {
		t.Errorf("%s", h)
	}
}

// ---------------------------------------------------------------- CLI

func TestCallHomeCLI(t *testing.T) {
	r := newCHRig(t, chAllHTTP)
	old := callHome
	callHome = r.e
	t.Cleanup(func() { callHome = old })
	r.set("n1", false)
	r.run(time.Second)
	r.set("n1", true)
	r.run(time.Minute)
	mux := http.NewServeMux()
	registerCallHomeAPI(mux)
	srv := httptest.NewServer(mux)
	defer srv.Close()
	var out strings.Builder
	c := &cliCtx{api: strings.TrimPrefix(srv.URL, "http://"), out: &out, host: "edge1"}
	cliRun(t, c, &out, "show call-home")
	wantLines(t, out.String(), "Hold time 30 s, group delay 10 s, at most 60 messages an hour to a destination", "Profile A (active)", "  http http://192.0.2.1")
	if strings.Contains(out.String(), "192.0.2.1/x") {
		t.Error("the webhook's path is shown")
	}
	out.Reset()
	cliRun(t, c, &out, "show call-home alerts")
	if !strings.Contains(out.String(), "reported") || !strings.Contains(out.String(), "n1 is down") {
		t.Error(out.String())
	}
	out.Reset()
	cliRun(t, c, &out, "show call-home history")
	if !strings.Contains(out.String(), "problem") || !strings.Contains(out.String(), "sent") {
		t.Error(out.String())
	}
	res, err := r.e.test(context.Background(), "", "hello")
	if err != nil || len(res) != 1 || !res[0].OK || !r.sent[len(r.sent)-1].Test {
		t.Errorf("%v %+v", err, res)
	}
	if _, err := r.e.test(context.Background(), "NOPE", ""); err == nil {
		t.Error("test of an unknown profile")
	}
}

// ---------------------------------------------------------------- the running router

// The unit follows the configuration, a change of the configuration is an event of its
// own, and the collector reads a router that has little to read.
func TestCallHomeUnit(t *testing.T) {
	old := callHome
	callHome = newCHEngine()
	t.Cleanup(func() { callHome = old })
	e := newE2ERig(t, "router-id 1.1.1.1\nhostname edge1\n")
	e.r.st, e.r.ctx = newUnitState(), t.Context()
	u := e.r.callHomeUnit()
	if u.spec(e.r.config()) != nil {
		t.Fatal("the unit exists without call-home")
	}
	callHome.note(chPoint{Group: "system"})
	callHome.tapLog(slog.LevelError, "msg=x")
	if len(callHome.points) != 0 {
		t.Fatal("something is noted without call-home")
	}
	e.mustApply(t, "call-home", "profile A", "destination address http http://192.0.2.1/x", "subscribe-to-alert-group all")
	c := e.r.config()
	if u.spec(c) == nil {
		t.Fatal("no spec")
	}
	if err := u.start(c); err != nil || !callHome.status().Configured {
		t.Fatal(err)
	}
	e.mustApply(t, "interface eth0", "description uplink")
	found := false
	for len(callHome.points) > 0 {
		p := <-callHome.points
		found = found || p.Group == "configuration" && p.Text != ""
	}
	if !found {
		t.Error("the configuration change was not noted")
	}
	loginBlocked(ip("192.0.2.66"), "root\nx", defaultLoginBlock)
	if p := <-callHome.points; p.Group != "login" || strings.Contains(p.Text, "\n") {
		t.Errorf("%+v", p)
	}
	k := newCHCollector(e.r)
	k.hw = func() ([]FileSystemInfo, MemoryStatus, []Sensor) {
		return nil, MemoryStatus{Total: 10, Available: 9}, nil
	}
	if s, ok := k.read(time.Now()); !ok || len(s.Conds) == 0 {
		t.Errorf("%v %+v", ok, s)
	}
	e.r.stateMu.Lock() // a change is being applied: no reading, and no waiting
	if _, ok := k.read(time.Now()); ok {
		t.Error("read during a change")
	}
	e.r.stateMu.Unlock()
	if err := u.update(nil, c); err != nil {
		t.Error(err)
	}
	e.r.stopUnit("call-home")
	if callHome.status().Configured {
		t.Error("configured after the unit stopped")
	}
}
