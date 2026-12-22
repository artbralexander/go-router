package main

import (
	"os"
	"regexp"
	"strings"
	"testing"
)

// TestLabImagePackages: the image of the lab endpoints installs the router's packages
// itself (its packages are kept apart from the router, so that a build needs no network).
// The two lists have to stay the same, or the labs test a router with other tools.
func TestLabImagePackages(t *testing.T) {
	re := regexp.MustCompile(`(?m)^RUN apk add --no-cache ([^\n\\]*)`)
	lists := map[string]string{}
	for _, f := range []string{"Dockerfile", "lab/scenarios/Dockerfile"} {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Skipf("%v (the image build copies no Dockerfile)", err)
		}
		m := re.FindSubmatch(b)
		if m == nil {
			t.Fatalf("%s: no apk line", f)
		}
		lists[f] = strings.TrimSpace(string(m[1]))
	}
	if a, b := lists["Dockerfile"], lists["lab/scenarios/Dockerfile"]; a != b {
		t.Errorf("router image:   %s\nendpoint image: %s", a, b)
	}
}
