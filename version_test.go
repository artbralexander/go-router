package main

import (
	"regexp"
	"testing"
)

// Releases, tags and images are named by it (docs/releases.md).
func TestVersionIsPlain(t *testing.T) {
	if !regexp.MustCompile(`^\d+\.\d+\.\d+$`).MatchString(version) {
		t.Errorf("version %q: X.Y.Z, without commit or date", version)
	}
}
