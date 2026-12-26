package main

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

// TestClockStepsDoNotAge: an age or a deadline that comes from a time kept as Unix
// nanoseconds jumps with the system clock. sinceStart is there for that.
func TestClockStepsDoNotAge(t *testing.T) {
	bad := regexp.MustCompile(`time\.(Since|Until)\(time\.Unix(Milli)?\(|last\.Store\(time\.Now\(\)\.Unix`)
	files, _ := filepath.Glob("*.go")
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for i, l := range strings.Split(string(b), "\n") {
			if bad.MatchString(l) {
				t.Errorf("%s:%d: use sinceStart: %s", f, i+1, strings.TrimSpace(l))
			}
		}
	}
	now := time.Now()
	if d := sinceStart(now.Add(time.Second)) - sinceStart(now); d != 1e9 {
		t.Errorf("a second is %d ns", d)
	}
}
