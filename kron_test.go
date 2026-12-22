package main

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"
)

const kronText = `router-id 1.1.1.1
kron policy-list BACKUP
 cli write memory
 cli archive config
kron policy-list SHOW
 cli show version
kron occurrence NIGHTLY at 02:30 recurring
 policy-list BACKUP
 policy-list SHOW
kron occurrence HOURLY in 1:00 recurring
 policy-list SHOW
kron occurrence SAT at 23:05 sat oneshot
 policy-list SHOW
kron occurrence WEEK in 7:00:00 oneshot
 policy-list SHOW
`

func TestKronConfig(t *testing.T) {
	c, err := parseIOS(kronText)
	if err != nil {
		t.Fatal(err)
	}
	k := c.System.Kron
	if len(k.PolicyLists) != 2 || len(k.PolicyLists[0].Commands) != 2 || len(k.Occurrences) != 4 {
		t.Fatalf("%+v", k)
	}
	if o := k.Occurrences[0]; o.At != "02:30" || !o.Recurring || len(o.PolicyLists) != 2 {
		t.Fatalf("%+v", o)
	}
	if o := k.Occurrences[1]; o.In != 60 || !o.Recurring {
		t.Fatalf("%+v", o)
	}
	if o := k.Occurrences[2]; o.Day != "sat" || o.Recurring {
		t.Fatalf("%+v", o)
	}
	if o := k.Occurrences[3]; o.In != 7*24*60 {
		t.Fatalf("%+v", o)
	}
	out := renderIOS(c)
	if !strings.Contains(out, kronText[len("router-id 1.1.1.1\n"):]) {
		t.Fatalf("render:\n%s", out)
	}
	if back, err := parseIOS(out); err != nil || renderIOS(back) != out {
		t.Fatalf("round trip %v", err)
	}
	// IOS's user keyword is accepted
	if c, err := parseIOS("router-id 1.1.1.1\nkron policy-list P\n cli show clock\nkron occurrence O user admin in 10 recurring\n policy-list P\n"); err != nil || c.System.Kron.Occurrences[0].In != 10 {
		t.Fatal(err)
	}
	for _, bad := range []string{
		"kron policy-list P\n cli configure terminal\nkron occurrence O in 5 oneshot\n policy-list P\n",
		"kron policy-list P\n cli conf t\n",
		"kron occurrence O in 5 oneshot\n policy-list NOPE\n",
		"kron policy-list P\n cli show clock\nkron occurrence O in 5 oneshot\n",
		"kron policy-list P\n cli show clock\nkron occurrence O at 25:00 oneshot\n policy-list P\n",
		"kron policy-list P\n cli show clock\nkron occurrence O at 10:00 someday oneshot\n policy-list P\n",
		"kron policy-list P\n cli show clock\nkron occurrence O in 0 oneshot\n policy-list P\n",
		"kron policy-list P\n cli show clock\nkron occurrence O in 32:00:00 oneshot\n policy-list P\n",
	} {
		if _, err := parseIOS("router-id 1.1.1.1\n" + bad); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}

func TestKronNext(t *testing.T) {
	loc := time.UTC
	now := time.Date(2026, 12, 19, 10, 0, 0, 0, loc) // a Saturday
	at := func(o KronOccurrence) string { return o.next(now, now, loc).Format("Mon 2006-01-02 15:04") }
	for _, c := range []struct {
		o    KronOccurrence
		want string
	}{
		{KronOccurrence{At: "02:30"}, "Sun 2026-12-20 02:30"},
		{KronOccurrence{At: "10:30"}, "Sat 2026-12-19 10:30"},
		{KronOccurrence{At: "10:00"}, "Sun 2026-12-20 10:00"},
		{KronOccurrence{At: "09:00", Day: "sat"}, "Sat 2026-12-26 09:00"},
		{KronOccurrence{At: "09:00", Day: "mon"}, "Mon 2026-12-21 09:00"},
		{KronOccurrence{In: 90}, "Sat 2026-12-19 11:30"},
	} {
		if got := at(c.o); got != c.want {
			t.Errorf("%+v: %s, want %s", c.o, got, c.want)
		}
	}
	if kronInText(90) != "1:30" || kronInText(5) != "5" || kronInText(24*60+61) != "1:01:01" {
		t.Error("kronInText")
	}
}

func TestKronEngineRuns(t *testing.T) {
	// Every wait gets a channel of its own: with one for all, the recurring occurrence can
	// come round and take the tick meant for the other one.
	waits := make(chan chan time.Time, 10)
	e := &kronEngine{occ: map[string]*kronTimer{}, now: time.Now, wait: func(time.Duration) <-chan time.Time {
		c := make(chan time.Time, 1)
		waits <- c
		return c
	}}
	nextWait := func() chan time.Time {
		t.Helper()
		select {
		case c := <-waits:
			return c
		case <-time.After(30 * time.Second):
			t.Fatal("no occurrence is waiting for its time")
			return nil
		}
	}
	var mu sync.Mutex
	var ran [][]string
	fail := false
	run := func(_ context.Context, cmds []string) (string, error) {
		mu.Lock()
		defer mu.Unlock()
		ran = append(ran, cmds)
		if fail {
			return "% Invalid input\n", errors.New("a command reported an error")
		}
		return "ok\n", nil
	}
	c, _ := parseIOS(kronText)
	k := c.System.Kron
	k.Occurrences = k.Occurrences[:2] // NIGHTLY, HOURLY
	k.Occurrences[1].Recurring = false
	e.configure(k, run)
	first, second := nextWait(), nextWait()
	first <- time.Now()
	second <- time.Now()
	again := nextWait() // the recurring one has run, noted the result and waits again
	st := e.status()
	if len(st) != 2 {
		t.Fatalf("%+v", st)
	}
	var hourly, nightly KronStatus
	for _, s := range st {
		if s.Name == "HOURLY" {
			hourly = s
		} else {
			nightly = s
		}
	}
	// the oneshot is done after one run; the recurring one waits for its next run
	eventually(t, 30*time.Second, "the oneshot to be done", func() bool {
		for _, s := range e.status() {
			if s.Name == "HOURLY" {
				hourly = s
			}
		}
		return hourly.Done
	})
	if !hourly.Done || hourly.Runs != 1 || hourly.LastResult != "ok" || nightly.Schedule != "at 02:30 recurring" {
		t.Fatalf("%+v %+v", hourly, nightly)
	}
	mu.Lock()
	fail = true
	mu.Unlock()
	again <- time.Now()
	nextWait()
	for _, s := range e.status() {
		if s.Name == "NIGHTLY" && (s.Failures != 1 || !strings.HasPrefix(s.LastResult, "failed") || s.LastOutput == "") {
			t.Fatalf("%+v", s)
		}
	}
	mu.Lock()
	if strings.Join(ran[2], ";") != "write memory;archive config;show version" {
		t.Fatalf("%q", ran[2])
	}
	mu.Unlock()
	// removal stops everything
	e.configure(nil, nil)
	if len(e.status()) != 0 {
		t.Fatal("occurrences left")
	}
}
