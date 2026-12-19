package main

import (
	"context"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"
)

const eemIOS = `router-id 10.0.0.1
event manager applet VRRP-MASTER
 description takeover
 event syslog pattern "VRRP state.*state=master" occurs 2 period 60 maxrun 30
 action 1.0 syslog msg "became master: $_syslog_msg"
 action 2.0 cli command "show vrrp"
 action 10.0 script /usr/local/bin/master.sh $_event_type
 action 3 wait 1
event manager applet UPLINK
 event track 7 state down
 action 1.0 cli command "clear ip nat translation *"
event manager applet BYHAND
 event none maxrun 5
 action 1 cli command "show version"
`

func TestEEMConfig(t *testing.T) {
	c, err := parseIOS(eemIOS)
	if err != nil {
		t.Fatal(err)
	}
	a := c.EventManager.Applets[0]
	if a.Event.Pattern != "VRRP state.*state=master" || a.Event.Occurs != 2 || a.Event.Period != 60 || a.Event.MaxRun != 30 || len(a.Actions) != 4 {
		t.Fatalf("%+v %+v", a, a.Event)
	}
	if a.Actions[1].Arg != "show vrrp" || a.Actions[0].Arg != "became master: $_syslog_msg" {
		t.Errorf("actions %+v", a.Actions)
	}
	text := renderIOS(c)
	wantLines(t, text, "event manager applet VRRP-MASTER", ` event syslog pattern "VRRP state.*state=master" occurs 2 period 60 maxrun 30`,
		` action 2.0 cli command "show vrrp"`, " event track 7 state down", " event none maxrun 5", " action 10.0 script /usr/local/bin/master.sh $_event_type")
	// labels in numeric order: 3 before 10.0
	if strings.Index(text, "action 3 wait 1") > strings.Index(text, "action 10.0 script") {
		t.Errorf("label order:\n%s", text)
	}
	d, err := parseIOS(text)
	if err != nil || !reflect.DeepEqual(c.EventManager, d.EventManager) {
		t.Fatalf("round trip: %v\n%s", err, text)
	}
	for _, bad := range []string{
		"event manager applet X\n action 1 cli command \"show version\"\n",              // no event
		"event manager applet X\n event syslog pattern \"(\"\n",                         // bad regexp
		"event manager applet X\n event none\n action x cli command \"show version\"\n", // bad label
		"event manager applet X\n event none\n action 1 script relative.sh\n",           // relative path
		"event manager applet X\n event syslog pattern \"a\" occurs\n",                  // option without value
		"event manager applet X\n event syslog pattern \"a\" bogus 3\n",                 // unknown option
		"event manager applet X\n event syslog pattern \"a\n",                           // unclosed quote
		"event manager applet bad/name\n event none\n",                                  // name
	} {
		if _, err := parseIOS("router-id 10.0.0.1\n" + bad); err == nil {
			t.Errorf("accepted:\n%s", bad)
		}
	}
	// a new event line replaces the old one
	c2, err := parseIOS("router-id 10.0.0.1\nevent manager applet X\n event none\n event track 3 state any\n")
	if err != nil || c2.EventManager.Applets[0].Event.Type != "track" {
		t.Fatalf("%v %+v", err, c2.EventManager)
	}
}

type eemRig struct {
	mu      sync.Mutex
	cli     [][]string
	scripts [][]string
	envs    [][]string
	cb      map[int]func(bool)
}

func newEEMRig(t *testing.T, text string) (*eemEngine, *eemRig) {
	t.Helper()
	c, err := parseIOS(text)
	if err != nil {
		t.Fatal(err)
	}
	rig := &eemRig{cb: map[int]func(bool){}}
	e := &eemEngine{applets: map[string]*eemApplet{}, now: time.Now}
	e.exec = func(_ context.Context, argv, env []string) (string, error) {
		rig.mu.Lock()
		defer rig.mu.Unlock()
		rig.scripts, rig.envs = append(rig.scripts, argv), append(rig.envs, env)
		return "script ran\n", nil
	}
	e.configure(c.EventManager, func(ctx context.Context, cmds []string) (string, error) {
		rig.mu.Lock()
		defer rig.mu.Unlock()
		rig.cli = append(rig.cli, cmds)
		return "ok\n", nil
	}, func(id int, _ string, cb func(bool)) func() {
		rig.mu.Lock()
		defer rig.mu.Unlock()
		rig.cb[id] = cb
		return func() { rig.mu.Lock(); delete(rig.cb, id); rig.mu.Unlock() }
	})
	t.Cleanup(func() { e.configure(nil, nil, nil) })
	return e, rig
}

func eemWaitRuns(t *testing.T, e *eemEngine, name string, n int) EEMStatus {
	t.Helper()
	for i := 0; i < 300; i++ {
		for _, s := range e.status() {
			if s.Name == name && s.Runs >= n && !s.Running {
				return s
			}
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("%s did not run %d times: %+v", name, n, e.status())
	return EEMStatus{}
}

func TestEEMSyslogTrigger(t *testing.T) {
	text := strings.Replace(eemIOS, " action 3 wait 1\n", "", 1)
	e, rig := newEEMRig(t, text)
	line := `time=2026-12-19T10:00:00Z level=INFO msg="VRRP state" interface=eth0 group=1 state=master was=backup`
	e.match(line)
	time.Sleep(50 * time.Millisecond)
	if s := e.status(); s[2].Runs != 0 {
		t.Fatalf("ran after one match of occurs 2: %+v", s)
	}
	e.match(`level=INFO msg="eem: VRRP state state=master"`) // the engine's own lines never count
	e.match(line)
	s := eemWaitRuns(t, e, "VRRP-MASTER", 1)
	if s.LastResult != "ok" {
		t.Fatalf("%+v", s)
	}
	rig.mu.Lock()
	defer rig.mu.Unlock()
	if len(rig.cli) != 1 || !reflect.DeepEqual(rig.cli[0], []string{"show vrrp"}) {
		t.Errorf("cli %v", rig.cli)
	}
	if len(rig.scripts) != 1 || !reflect.DeepEqual(rig.scripts[0], []string{"/usr/local/bin/master.sh", "syslog"}) {
		t.Errorf("scripts %v", rig.scripts)
	}
	env := strings.Join(rig.envs[0], "\n")
	if !strings.Contains(env, "EEM_APPLET=VRRP-MASTER") || !strings.Contains(env, `EEM_SYSLOG_MSG=msg="VRRP state" interface=eth0`) {
		t.Errorf("env %v", rig.envs[0])
	}
	h := e.history()
	if len(h) != 1 || !strings.HasPrefix(h[0].Trigger, `syslog: msg="VRRP state"`) || !strings.Contains(h[0].Output, "script ran") {
		t.Errorf("history %+v", h)
	}
}

func TestEEMPeriod(t *testing.T) {
	e, _ := newEEMRig(t, eemIOS)
	now := time.Unix(1000, 0)
	e.mu.Lock()
	e.now = func() time.Time { return now }
	e.mu.Unlock()
	line := `msg="VRRP state" state=master`
	e.match(line)
	now = now.Add(61 * time.Second) // the first match is out of the period
	e.match(line)
	time.Sleep(50 * time.Millisecond)
	for _, s := range e.status() {
		if s.Name == "VRRP-MASTER" && (s.Runs != 0 || s.Running) {
			t.Fatalf("ran with matches 61 s apart: %+v", s)
		}
	}
}

func TestEEMTrackAndByHand(t *testing.T) {
	e, rig := newEEMRig(t, eemIOS)
	rig.mu.Lock()
	cb := rig.cb[7]
	rig.mu.Unlock()
	if cb == nil {
		t.Fatal("track 7 not subscribed")
	}
	cb(true) // up: not the state the applet waits for
	time.Sleep(30 * time.Millisecond)
	cb(false)
	eemWaitRuns(t, e, "UPLINK", 1)
	if err := e.runByHand("UPLINK"); err == nil {
		t.Error("an applet with a track event ran by hand")
	}
	if err := e.runByHand("NONE"); err == nil {
		t.Error("an unknown applet ran")
	}
	if err := e.runByHand("BYHAND"); err != nil {
		t.Fatal(err)
	}
	eemWaitRuns(t, e, "BYHAND", 1)
	rig.mu.Lock()
	if len(rig.cli) != 2 || rig.cli[0][0] != "clear ip nat translation *" || rig.cli[1][0] != "show version" {
		t.Errorf("cli %v", rig.cli)
	}
	rig.mu.Unlock()
	// removing the applet unsubscribes
	e.configure(&EEMConfig{}, nil, nil)
	rig.mu.Lock()
	defer rig.mu.Unlock()
	if _, ok := rig.cb[7]; ok {
		t.Error("track subscription kept")
	}
}

func TestEEMMaxRunAndSkip(t *testing.T) {
	e, _ := newEEMRig(t, "router-id 10.0.0.1\nevent manager applet SLOW\n event none maxrun 1\n action 1 wait 30\n action 2 cli command \"show version\"\n")
	if err := e.runByHand("SLOW"); err != nil {
		t.Fatal(err)
	}
	if err := e.runByHand("SLOW"); err == nil {
		t.Error("ran twice at once")
	}
	start := time.Now()
	s := eemWaitRuns(t, e, "SLOW", 1)
	if !strings.Contains(s.LastResult, "maxrun") || s.Failures != 1 || s.Skipped != 1 || time.Since(start) > 2500*time.Millisecond {
		t.Errorf("%+v after %s", s, time.Since(start))
	}
}

func TestEEMExpandAndCLIError(t *testing.T) {
	got := eemExpand("track $_track_number is $_track_state ($_track)", map[string]string{"_track_number": "7", "_track_state": "down", "_track": "X"})
	if got != "track 7 is down (X)" {
		t.Errorf("%q", got)
	}
	if eemCLIError("Enter configuration commands\n% The running configuration differs from the saved one - use \"write memory\"\n") {
		t.Error("the unsaved-configuration reminder is an error")
	}
	if !eemCLIError("r#show x\n% Invalid input detected\n") {
		t.Error("an error was missed")
	}
}
