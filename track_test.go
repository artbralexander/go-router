package main

import (
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

const trackIOS = `router-id 1.1.1.1
vrf definition red
!
ip sla 1
 icmp-echo 192.0.2.1 source-interface eth0
  frequency 10
  timeout 1000
  threshold 500
!
ip sla 2
 tcp-connect 2001:db8::1 443 source-ip 2001:db8::2
  vrf red
!
ip sla 3
 http get http://192.0.2.80/health
!
ip sla 4
 icmp-echo 198.51.100.1
ip sla schedule 1 life forever start-time now
ip sla schedule 2 life 600 start-time after 00:01:30
ip sla schedule 3
!
track 1 ip sla 1 reachability
 delay up 5 down 10
!
track 2 ip sla 2 state
track 3 interface eth1 line-protocol
 delay down 3
!
track 4 ip route 10.0.0.0 255.0.0.0 reachability
 ip vrf red
!
track 5 ipv6 route 2001:db8::/32 reachability
track 6 list boolean or
 object 1
 object 3 not
!
`

func TestTrackIOSRoundTrip(t *testing.T) {
	c, err := parseIOS(trackIOS)
	if err != nil {
		t.Fatal(err)
	}
	if len(c.IPSLA) != 4 || len(c.Tracks) != 6 {
		t.Fatalf("slas %d tracks %d", len(c.IPSLA), len(c.Tracks))
	}
	s1 := c.IPSLA[0]
	if s1.Type != "icmp-echo" || s1.Target != "192.0.2.1" || s1.SourceInterface != "eth0" || s1.Frequency != 10 ||
		s1.Timeout != 1000 || s1.Threshold != 500 || s1.Schedule == nil || s1.Schedule.Life != 0 || s1.Schedule.Start != "now" {
		t.Errorf("sla 1: %+v %+v", s1, s1.Schedule)
	}
	s2 := c.IPSLA[1]
	if s2.Type != "tcp-connect" || s2.Port != 443 || s2.SourceIP != "2001:db8::2" || s2.VRF != "red" ||
		s2.Schedule.Life != 600 || s2.Schedule.Start != "after" || s2.Schedule.StartAfter != 90 {
		t.Errorf("sla 2: %+v %+v", s2, s2.Schedule)
	}
	if s3 := c.IPSLA[2]; s3.Type != "http-get" || s3.Target != "http://192.0.2.80/health" || s3.Schedule.Life != slaDefaultLife || s3.Schedule.Start != "" {
		t.Errorf("sla 3 (IOS defaults: life 3600, pending): %+v %+v", s3, s3.Schedule)
	}
	if c.IPSLA[3].Schedule != nil {
		t.Error("sla 4 has a schedule")
	}
	tr := c.Tracks
	if tr[0].Type != "ip-sla" || tr[0].SLA != 1 || tr[0].DelayUp != 5 || tr[0].DelayDown != 10 || tr[0].SLAMode != "" {
		t.Errorf("track 1 %+v", tr[0])
	}
	if tr[1].SLAMode != "state" || tr[2].Interface != "eth1" || tr[2].DelayDown != 3 {
		t.Errorf("tracks 2/3 %+v %+v", tr[1], tr[2])
	}
	if tr[3].Route != "10.0.0.0/8" || tr[3].VRF != "red" || tr[4].Route != "2001:db8::/32" {
		t.Errorf("route tracks %+v %+v", tr[3], tr[4])
	}
	if tr[5].ListOp != "or" || len(tr[5].Objects) != 2 || !tr[5].Objects[1].Not {
		t.Errorf("list %+v", tr[5])
	}
	out := renderIOS(c)
	for _, l := range []string{"ip sla 1\n icmp-echo 192.0.2.1 source-interface eth0\n  frequency 10\n  timeout 1000\n  threshold 500\n",
		"ip sla schedule 2 life 600 start-time after 00:01:30\n", "ip sla schedule 3 life 3600 start-time pending\n",
		"track 1 ip sla 1 reachability\n delay up 5 down 10\n", "track 4 ip route 10.0.0.0 255.0.0.0 reachability\n ip vrf red\n",
		"track 6 list boolean or\n object 1\n object 3 not\n", " http get http://192.0.2.80/health\n"} {
		if !strings.Contains(out, l) {
			t.Errorf("render lacks %q\n%s", l, out)
		}
	}
	c2, err := parseIOS(out)
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if renderIOS(c2) != out {
		t.Errorf("round trip differs:\n%s\n---\n%s", out, renderIOS(c2))
	}
}

func TestTrackValidation(t *testing.T) {
	base := "router-id 1.1.1.1\n"
	for _, bad := range []string{
		"track 1 ip sla 9 reachability\n",                                           // no such operation
		"ip sla 1\n icmp-echo 192.0.2.1\n  timeout 70000\n",                         // longer than the frequency
		"ip sla 1\n icmp-echo 192.0.2.1\n  timeout 1000\n  threshold 2000\n",        // threshold above timeout
		"ip sla 1\n icmp-echo 192.0.2.1\n  vrf nope\n",                              // undefined VRF
		"ip sla 1\n http get ftp://x/\n",                                            // not http
		"ip sla 1\n http get http:///nohost\n",                                      // no host
		"ip sla 1\n icmp-echo 192.0.2.1 source-ip 2001:db8::1\n",                    // family mismatch
		"ip sla 1\n icmp-echo 192.0.2.1\n icmp-echo 192.0.2.2\n",                    // two operations
		"ip sla schedule 1 life forever start-time now\n",                           // schedule without operation
		"track 1 list boolean and\n object 2\ntrack 2 list boolean or\n object 1\n", // cycle
		"track 1 list boolean and\n object 7\n",                                     // missing member
		"track 1 interface eth0 line-protocol\n ip vrf red\n",                       // vrf on an interface track
		"track 1 interface eth0 line-protocol\ntrack 1 interface eth1 line-protocol\n",
		"track 1 interface eth0 line-protocol\n object 2\ntrack 2 interface eth1 line-protocol\n",
		"track 1 ip route 10.0.0.0 255.0.0.0 reachability\n ip vrf nope\n",
	} {
		if _, err := parseIOS(base + bad); err == nil {
			t.Errorf("accepted:\n%s", bad)
		} else {
			t.Logf("%q: %v", bad, err)
		}
	}
	for _, bad := range []string{
		`{"router_id":"1.1.1.1","ip_sla":[{"id":1,"type":"icmp-echo","target":"x"}]}`,
		`{"router_id":"1.1.1.1","ip_sla":[{"id":1,"type":"tcp-connect","target":"192.0.2.1"}]}`,
		`{"router_id":"1.1.1.1","ip_sla":[{"id":1,"type":"icmp-echo","target":"192.0.2.1","schedule":{"start":"later"}}]}`,
		`{"router_id":"1.1.1.1","ip_sla":[{"id":0,"type":"icmp-echo","target":"192.0.2.1"}]}`,
		`{"router_id":"1.1.1.1","tracks":[{"id":1,"type":"interface","interface":"eth0","delay_up":500}]}`,
		`{"router_id":"1.1.1.1","tracks":[{"id":1,"type":"bogus"}]}`,
		`{"router_id":"1.1.1.1","tracks":[{"id":1,"type":"ip-route","route":"300.0.0.0/8"}]}`,
		`{"router_id":"1.1.1.1","tracks":[{"id":2000,"type":"interface","interface":"eth0"}]}`,
	} {
		if _, err := parseConfig([]byte(bad)); err == nil {
			t.Errorf("accepted %s", bad)
		}
	}
}

// fakeTrackEnv drives a Tracker by hand: probes, links, RIB and clock.
type fakeTrackEnv struct {
	mu    sync.Mutex
	codes map[int]slaResult
	links map[string]bool
	now   time.Time
}

func newFakeTracker(t *testing.T, rib *MainRIB) (*Tracker, *fakeTrackEnv) {
	env := &fakeTrackEnv{codes: map[int]slaResult{}, links: map[string]bool{}, now: time.Unix(1_000_000, 0)}
	tr := newTracker(t.Context(), func(vrf string) *MainRIB {
		if vrf == "" {
			return rib
		}
		return nil
	})
	tr.mu.Lock()
	tr.links.wait = time.Minute // the test has its own clock
	tr.prober = func(_ context.Context, c IPSLAConfig) slaResult {
		env.mu.Lock()
		defer env.mu.Unlock()
		if r, ok := env.codes[c.ID]; ok {
			return r
		}
		return slaResult{code: slaTimeout}
	}
	tr.link = func(n string) (bool, bool) {
		env.mu.Lock()
		defer env.mu.Unlock()
		up, ok := env.links[n]
		return ok, up
	}
	tr.now = func() time.Time {
		env.mu.Lock()
		defer env.mu.Unlock()
		return env.now
	}
	tr.mu.Unlock()
	return tr, env
}

func (e *fakeTrackEnv) advance(d time.Duration) {
	e.mu.Lock()
	e.now = e.now.Add(d)
	e.mu.Unlock()
}

func TestTrackerStates(t *testing.T) {
	rib := newMainRIB(nil)
	tr, env := newFakeTracker(t, rib)
	var mu sync.Mutex
	var events []string
	tr.Subscribe(1, "test", func(up bool) {
		mu.Lock()
		events = append(events, fmt.Sprint("1:", up))
		mu.Unlock()
	})
	tr.Subscribe(6, "test", func(up bool) {
		mu.Lock()
		events = append(events, fmt.Sprint("6:", up))
		mu.Unlock()
	})
	// operations are fed by hand through record; none is scheduled
	tr.Configure([]IPSLAConfig{{ID: 1, Type: "icmp-echo", Target: "192.0.2.1", Threshold: 100, Timeout: 200}, {ID: 2, Type: "icmp-echo", Target: "192.0.2.2"}},
		[]TrackConfig{
			{ID: 1, Type: "ip-sla", SLA: 1, DelayUp: 5, DelayDown: 10},
			{ID: 2, Type: "ip-sla", SLA: 1, SLAMode: "state"},
			{ID: 3, Type: "interface", Interface: "eth1"},
			{ID: 4, Type: "ip-route", Route: "10.1.0.0/16"},
			{ID: 5, Type: "list", ListOp: "and", Objects: []TrackListObject{{ID: 2}, {ID: 3}}},
			{ID: 6, Type: "list", ListOp: "or", Objects: []TrackListObject{{ID: 4}, {ID: 3, Not: true}}},
		})
	feed := func(id int, rtt time.Duration, code string) {
		tr.mu.Lock()
		op := tr.slas[id]
		tr.mu.Unlock()
		tr.record(op, tr.now(), slaResult{rtt: rtt, code: code})
	}
	up := func(id int) bool { return tr.Up(id) }
	tr.Evaluate()
	if up(1) || up(2) || up(3) || up(4) || up(5) {
		t.Fatal("objects start down")
	}
	if !up(6) {
		t.Fatal("list or with \"not\" of a missing link is up")
	}
	// over threshold: reachability is up (after its delay), state is not
	feed(1, 150*time.Millisecond, slaOK)
	if up(1) {
		t.Fatal("delay up ignored")
	}
	if up(2) {
		t.Fatal("state track up while over threshold")
	}
	env.advance(4 * time.Second)
	tr.Evaluate()
	if up(1) {
		t.Fatal("up before the delay")
	}
	env.advance(time.Second)
	tr.Evaluate()
	if !up(1) {
		t.Fatal("not up after the delay")
	}
	// a failure shorter than the down delay is never reported
	feed(1, 0, slaTimeout)
	env.advance(9 * time.Second)
	tr.Evaluate()
	feed(1, 10*time.Millisecond, slaOK)
	env.advance(5 * time.Second)
	tr.Evaluate()
	if !up(1) || !up(2) {
		t.Fatal("flap within the hold-down")
	}
	st := tr.TrackStatus()
	if st[0].Changes != 1 {
		t.Errorf("changes %d", st[0].Changes)
	}
	// interface and list
	env.mu.Lock()
	env.links["eth1"] = true
	env.mu.Unlock()
	tr.Evaluate()
	if !up(3) || !up(5) {
		t.Fatal("interface or and-list not up")
	}
	if up(6) {
		t.Fatal("or-list still up: route missing and eth1 up")
	}
	// route: a covering route counts, a Null0 route does not
	rib.Set(&Route{Prefix: netip.MustParsePrefix("10.0.0.0/8"), Proto: "static", Type: "blackhole", Distance: 1})
	tr.Evaluate()
	if up(4) {
		t.Fatal("a blackhole route made the prefix reachable")
	}
	rib.Set(&Route{Prefix: netip.MustParsePrefix("10.0.0.0/8"), Proto: "static", Ifindex: 3, Distance: 1})
	tr.Evaluate()
	if !up(4) || !up(6) {
		t.Fatal("covering route not seen")
	}
	rib.Set(&Route{Prefix: netip.MustParsePrefix("10.1.2.0/24"), Proto: "static", Ifindex: 3, Distance: 1})
	rib.Delete("static", netip.MustParsePrefix("10.0.0.0/8"))
	tr.Evaluate()
	if up(4) {
		t.Fatal("a more specific route does not cover the prefix")
	}
	// removing an object that is up tells its subscribers it is down
	tr.Configure([]IPSLAConfig{{ID: 1, Type: "icmp-echo", Target: "192.0.2.1", Threshold: 100, Timeout: 200}, {ID: 2, Type: "icmp-echo", Target: "192.0.2.2"}},
		[]TrackConfig{{ID: 6, Type: "list", ListOp: "or", Objects: []TrackListObject{{ID: 6 + 1}}}, {ID: 7, Type: "interface", Interface: "eth9"}})
	if tr.Up(1) || tr.Configured(1) {
		t.Fatal("removed object still there")
	}
	const want = "6:true 1:true 6:false 6:true 6:false 1:false"
	got := func() string {
		mu.Lock()
		defer mu.Unlock()
		return strings.Join(events, " ")
	}
	for end := time.Now().Add(10 * time.Second); got() != want && time.Now().Before(end); {
		time.Sleep(20 * time.Millisecond)
	}
	if g := got(); g != want {
		t.Fatalf("events %q, want %q", g, want)
	}
}

// An operation or object whose configuration did not change keeps its statistics and state.
func TestTrackerConfigureKeepsState(t *testing.T) {
	tr, _ := newFakeTracker(t, newMainRIB(nil))
	slas := []IPSLAConfig{{ID: 1, Type: "icmp-echo", Target: "192.0.2.1"}, {ID: 2, Type: "icmp-echo", Target: "192.0.2.2"}}
	tracks := []TrackConfig{{ID: 1, Type: "ip-sla", SLA: 1}, {ID: 2, Type: "ip-sla", SLA: 2}}
	tr.Configure(slas, tracks)
	for id := 1; id <= 2; id++ {
		tr.mu.Lock()
		op := tr.slas[id]
		tr.mu.Unlock()
		tr.record(op, tr.now(), slaResult{code: slaOK})
	}
	if !tr.Up(1) || !tr.Up(2) {
		t.Fatal("not up")
	}
	slas[1].Frequency = 30
	tracks[0].DelayDown = 10 // only a delay: the object keeps its state
	tr.Configure(slas, tracks)
	if !tr.Up(1) {
		t.Fatal("a delay change reset the object")
	}
	st := tr.SLAStatus()
	if st[0].Successes != 1 || st[1].Successes != 0 || st[1].Code != slaUnknown {
		t.Errorf("statistics: %+v", st)
	}
	tr.Evaluate()
	if tr.Up(2) {
		t.Error("track of a restarted operation still up")
	}
}

// Scheduled operations run on their own and stop at the end of their life.
func TestTrackerRunsScheduledOperation(t *testing.T) {
	tr, env := newFakeTracker(t, newMainRIB(nil))
	tr.mu.Lock()
	tr.now = time.Now
	tr.mu.Unlock()
	env.codes[1] = slaResult{code: slaOK, rtt: time.Millisecond}
	tr.Configure([]IPSLAConfig{
		{ID: 1, Type: "icmp-echo", Target: "192.0.2.1", Frequency: 1, Timeout: 100, Threshold: 100, Schedule: &IPSLASchedule{Start: "now", Life: 1}},
		{ID: 2, Type: "icmp-echo", Target: "192.0.2.2", Frequency: 1, Timeout: 100, Threshold: 100, Schedule: &IPSLASchedule{Life: 0}},
	}, []TrackConfig{{ID: 1, Type: "ip-sla", SLA: 1}})
	eventually(t, 3*time.Second, "track up from the scheduled probe", func() bool { return tr.Up(1) })
	eventually(t, 4*time.Second, "operation finished after its life", func() bool { return tr.SLAStatus()[0].State == "finished" })
	if s := tr.SLAStatus()[1]; s.State != "pending" || s.Successes+s.Failures != 0 {
		t.Errorf("pending operation ran: %+v", s)
	}
	tr.Close()
	if len(tr.SLAStatus()) != 0 {
		t.Error("operations left after Close")
	}
}

func TestICMPEchoCodec(t *testing.T) {
	b := icmpEcho(false, 0x1234, 7, []byte("abcd"))
	if b[0] != 8 || inetChecksum(b) != 0 {
		t.Fatalf("v4 echo % x (checksum %x)", b, inetChecksum(b))
	}
	reply := append([]byte(nil), b...)
	reply[0] = 0
	if !isEchoReply(reply, false, 0x1234, 7) || isEchoReply(reply, false, 0x1234, 8) || isEchoReply(b, false, 0x1234, 7) {
		t.Error("v4 reply matching")
	}
	b6 := icmpEcho(true, 1, 2, nil)
	if b6[0] != 128 || binary.BigEndian.Uint16(b6[2:]) != 0 {
		t.Errorf("v6 echo % x", b6)
	}
	r6 := []byte{129, 0, 0, 0, 0, 1, 0, 2}
	if !isEchoReply(r6, true, 1, 2) || isEchoReply(r6[:7], true, 1, 2) {
		t.Error("v6 reply matching")
	}
}

func TestSLAProbesTCPAndHTTP(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	port := ln.Addr().(*net.TCPAddr).Port
	ctx := t.Context()
	if r := runSLAProbe(ctx, IPSLAConfig{Type: "tcp-connect", Target: "127.0.0.1", Port: port, Timeout: 1000}); r.code != slaOK {
		t.Errorf("tcp-connect to a listener: %+v", r)
	}
	ln.Close()
	if r := runSLAProbe(ctx, IPSLAConfig{Type: "tcp-connect", Target: "127.0.0.1", Port: port, Timeout: 1000}); r.code != slaNoConnection {
		t.Errorf("tcp-connect to a closed port: %+v", r)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/bad" {
			http.Error(w, "no", 503)
			return
		}
		if r.URL.Path == "/move" {
			http.Redirect(w, r, "/bad", http.StatusFound)
			return
		}
		w.Write([]byte("ok"))
	}))
	defer srv.Close()
	for path, want := range map[string]string{"/ok": slaOK, "/bad": slaHTTPError, "/move": slaOK} {
		if r := runSLAProbe(ctx, IPSLAConfig{Type: "http-get", Target: srv.URL + path, Timeout: 2000}); r.code != want {
			t.Errorf("http get %s: %+v, want %s", path, r, want)
		}
	}
	slow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-time.After(2 * time.Second):
		case <-r.Context().Done():
		}
	}))
	defer slow.Close()
	pctx, cancel := context.WithTimeout(ctx, 200*time.Millisecond)
	defer cancel()
	if r := runSLAProbe(pctx, IPSLAConfig{Type: "http-get", Target: slow.URL, Timeout: 200}); r.code != slaTimeout {
		t.Errorf("slow server: %+v", r)
	}
}

func TestTrackUnitAndShow(t *testing.T) {
	r := &Router{mrib: newMainRIB(nil), st: newUnitState(), ctx: t.Context()}
	c, err := parseIOS(trackIOS)
	if err != nil {
		t.Fatal(err)
	}
	u := r.trackUnit()
	if err := u.start(c); err != nil {
		t.Fatal(err)
	}
	if st := r.tracker().TrackStatus(); len(st) != 6 {
		t.Fatalf("tracks %d", len(st))
	}
	cancel := r.tracker().Subscribe(3, "static route 10.0.0.0/8", func(bool) {})
	defer cancel()
	srv := httptest.NewServer(r.apiHandler())
	defer srv.Close()
	out := &strings.Builder{}
	cc := &cliCtx{api: strings.TrimPrefix(srv.URL, "http://"), out: out, host: "r", clock: time.Now}
	got := cliRun(t, cc, out, "show track 3")
	wantLines(t, got, "Track 3", "interface eth1 line-protocol", "Line protocol is Down", "Delay up 0 secs, down 3 secs", "Tracked by:", "static route 10.0.0.0/8")
	got = cliRun(t, cc, out, "show track brief")
	wantLines(t, got, "Track Type", "1     ip sla      1", "4     ip route    10.0.0.0/8 vrf red", "6     list")
	got = cliRun(t, cc, out, "show ip sla statistics 2")
	wantLines(t, got, "IPSLA operation id: 2", "tcp-connect, target 2001:db8::1, vrf red", "Latest operation return code: Unknown", "Operation time to live: 600 secs")
	if strings.Contains(got, "operation id: 1") {
		t.Error("statistics 2 shows operation 1")
	}
	got = cliRun(t, cc, out, "show ip sla summary")
	wantLines(t, got, "icmp-echo", "http-get", "pending")
	r.stopUnit("track")
	if st := r.tracker().TrackStatus(); len(st) != 0 {
		t.Fatalf("tracks left after stop: %d", len(st))
	}
	_ = strconv.Itoa
}

// "configure terminal": sub-modes, replacing a setting, and the "no" forms.
func TestTrackConfigureTerminal(t *testing.T) {
	e := newE2ERig(t, "router-id 1.1.1.1\n")
	e.session(t, "ip sla 7", "icmp-echo 192.0.2.1 source-ip 192.0.2.2", "frequency 5", "timeout 2000", "exit", "exit",
		"ip sla schedule 7 life forever start-time now",
		"track 3 ip sla 7 state", "delay up 5", "delay down 3", "exit",
		"track 4 list boolean or", "object 3", "object 3 not", "end")
	c := e.r.config()
	if len(c.IPSLA) != 1 || c.IPSLA[0].Frequency != 5 || c.IPSLA[0].Timeout != 2000 || c.IPSLA[0].Schedule == nil {
		t.Fatalf("sla %+v", c.IPSLA)
	}
	if len(c.Tracks) != 2 || c.Tracks[0].DelayDown != 3 || c.Tracks[0].DelayUp != 0 || c.Tracks[0].SLAMode != "state" {
		t.Fatalf("delay lines must replace each other: %+v", c.Tracks)
	}
	if o := c.Tracks[1].Objects; len(o) != 1 || !o[0].Not {
		t.Fatalf("object lines must replace each other: %+v", o)
	}
	got := e.session(t, "no track 4", "no ip sla schedule 7", "track 3 ip sla 7 state", "no delay", "end")
	c = e.r.config()
	if len(c.Tracks) != 1 || c.Tracks[0].DelayDown != 0 || c.IPSLA[0].Schedule != nil {
		t.Fatalf("no forms: %+v %+v\n%s", c.Tracks, c.IPSLA, got)
	}
	// an operation still used by a track cannot go
	got = e.session(t, "no ip sla 7", "end")
	if len(e.r.config().IPSLA) != 1 || !strings.Contains(got, "ip sla 7 is not configured") {
		t.Fatalf("removed an operation a track uses:\n%s", got)
	}
}

// A link nobody can tell about holds up no other object, and does not count as down.
func TestTrackerDoesNotWaitForKernel(t *testing.T) {
	tr, env := newFakeTracker(t, newMainRIB(nil))
	k := newStall(t)
	env.links["eth1"] = true
	tr.mu.Lock()
	link := tr.link
	tr.link = func(n string) (bool, bool) { k.wait(); return link(n) }
	tr.links.wait = 0
	tr.mu.Unlock()
	tr.Configure([]IPSLAConfig{{ID: 1, Type: "icmp-echo", Target: "192.0.2.1"}},
		[]TrackConfig{{ID: 1, Type: "ip-sla", SLA: 1}, {ID: 2, Type: "interface", Interface: "eth1"}})
	waitFor(t, 5*time.Second, "eth1", func() bool { return tr.Up(2) })
	k.stick()
	tr.mu.Lock()
	op := tr.slas[1]
	tr.mu.Unlock()
	done := make(chan struct{})
	go func() { defer close(done); tr.record(op, tr.now(), slaResult{code: slaOK}) }()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("the result of a probe waits for the kernel")
	}
	if !tr.Up(1) || !tr.Up(2) {
		t.Error(tr.Up(1), tr.Up(2))
	}
}

// A link the kernel has not told about yet is neither up nor down: a list with "not" must not
// come up because of it.
func TestTrackListWaitsForLateKernel(t *testing.T) {
	tr, env := newFakeTracker(t, nil)
	k := newStall(t)
	k.stick()
	defer k.release()
	tr.mu.Lock()
	tr.links.wait = 0
	link := tr.link
	tr.link = func(n string) (bool, bool) { k.wait(); return link(n) }
	tr.mu.Unlock()
	env.mu.Lock()
	env.links["eth1"] = true
	env.mu.Unlock()
	var ups atomic.Int32
	tr.Subscribe(2, "test", func(up bool) { ups.Add(1) })
	tr.Configure(nil, []TrackConfig{
		{ID: 1, Type: "interface", Interface: "eth1"},
		{ID: 2, Type: "list", ListOp: "and", Objects: []TrackListObject{{ID: 1, Not: true}}},
		{ID: 3, Type: "list", ListOp: "or", Objects: []TrackListObject{{ID: 2, Not: true}}},
		{ID: 4, Type: "ip-sla", SLA: 1},
		{ID: 5, Type: "list", ListOp: "or", Objects: []TrackListObject{{ID: 1}, {ID: 4, Not: true}}},
	})
	tr.Evaluate()
	if !tr.Up(5) {
		t.Error("the other object decides this list")
	}
	if tr.Up(1) || tr.Up(2) || tr.Up(3) {
		t.Error("an object is up, and the kernel has said nothing")
	}
	k.release()
	eventually(t, 10*time.Second, "the link", func() bool { tr.Evaluate(); return tr.Up(1) })
	if tr.Up(2) || !tr.Up(3) || ups.Load() != 0 {
		t.Errorf("lists: %v %v, %d events", tr.Up(2), tr.Up(3), ups.Load())
	}
}
